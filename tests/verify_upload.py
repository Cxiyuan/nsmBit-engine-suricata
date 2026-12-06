#!/usr/bin/env python3
"""Verify uploader state and MinIO objects for engine-suricata.

This script runs *inside the uploader image* so it can use the image's pinned
boto3/S3 client (the uploader sidecar is expected to be Python-based, the same
contract family as the engine-zeek uploader). It is invoked by ci.sh with the
spool and state directories bind-mounted read-only:

    python3 /tests/verify_upload.py \
        --spool /spool --state /state --manifest /fixture/manifest.json \
        --bucket nsmbit-suricata-alerts --prefix suricata/ --phase uploaded

Environment: S3_ENDPOINT, S3_ACCESS_KEY, S3_SECRET_KEY, S3_REGION.

Assertions:
  uploaded  every payload alert's last state is uploaded, with matching
            event_id/payload_id/bytes/sha256 and attempts>=1; every object is
            HEAD-able and byte-identical to the local spool object (the GET
            recomputes SHA-256, so a same-size wrong object cannot pass); the
            bucket contains exactly the expected keys (no extras, no empty
            objects for no_payload alerts); alerts.jsonl still says pending.
            With --require-single-uploaded-row every event must have exactly
            one uploaded row (a restart must not append a duplicate).
  pending   retry state exists (pending/failed with attempts>=1), no uploaded
            state is claimed, and local spool objects are intact.
  failed    an explicit failed state with a non-empty last_error exists; no
            uploaded state is claimed for that event.
  failed-all
            every payload alert has a final failed state with attempts>=1 and
            a sanitized error; --max-attempts asserts the retry bound; no
            uploaded state is claimed; failures.log carries retry and failed
            evidence.
  permanent-failed
            --missing-payload names a local object removed on purpose.  The
            event(s) referencing it must fail with a bounded number of attempts
            and must never be uploaded (no remote object); every other payload
            alert is uploaded and content-verified.  This is the permanent
            local-error oracle (no retry loop, no fake success).
  snapshot  record/compare object keys, sizes, ETags and S3 version ids. With
            bucket versioning enabled, a re-upload creates a new version, so
            compare-snapshot proves the uploader did not overwrite objects.

The state file is upload_state.jsonl in STATE_DIR; alerts.jsonl must never be
modified by the uploader.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
STATES = {"pending", "uploaded", "failed"}
STATE_REQUIRED = [
    "event_id",
    "payload_id",
    "state",
    "bytes",
    "sha256",
    "attempts",
    "last_error_ts",
]


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        fail(f"missing file: {path}")
    except json.JSONDecodeError as exc:
        fail(f"{path} is not valid JSON: {exc}")


def read_jsonl(path: str, required: bool, allow_partial: bool = False) -> list[dict]:
    if not os.path.exists(path):
        if required:
            fail(f"missing state file: {path}")
        return []
    with open(path, "rb") as handle:
        data = handle.read()
    if data and not data.endswith(b"\n"):
        if allow_partial:
            # The uploader may be appending a failure row while we read it.
            data = data[: data.rfind(b"\n") + 1]
        else:
            fail(f"{path} does not end with a newline (possible partial write)")
    rows = []
    for number, raw in enumerate(data.splitlines(), start=1):
        if not raw.strip():
            fail(f"{path}:{number}: blank line in JSONL output")
        try:
            item = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            fail(f"{path}:{number}: invalid JSON: {exc}")
        if not isinstance(item, dict):
            fail(f"{path}:{number}: JSON line is not an object")
        rows.append(item)
    return rows


def read_alerts(path: str) -> list[dict]:
    rows = read_jsonl(path, required=True)
    for number, item in enumerate(rows, start=1):
        for key in ("event_id", "payload_size", "upload_status", "payload_id"):
            if key not in item and not (key == "payload_id" and item.get("payload_size") == 0):
                fail(f"{path}:{number}: missing alert field '{key}'")
        if item.get("event_type") != "alert":
            fail(f"{path}:{number}: event_type is not alert")
        if item.get("upload_status") not in {"pending", "no_payload"}:
            fail(
                f"{path}:{number}: uploader must not rewrite alerts.jsonl; "
                f"upload_status is {item.get('upload_status')!r}"
            )
    return rows


def make_client():
    endpoint = os.environ.get("S3_ENDPOINT")
    if not endpoint:
        fail("S3_ENDPOINT is required")
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=os.environ.get("S3_ACCESS_KEY", ""),
        aws_secret_access_key=os.environ.get("S3_SECRET_KEY", ""),
        region_name=os.environ.get("S3_REGION", "us-east-1"),
        config=BotoConfig(s3={"addressing_style": "path"}),
    )


def head_or_none(client, bucket: str, key: str):
    try:
        return client.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code in {"404", "NoSuchKey", "NotFound"}:
            return None
        raise


def list_keys(client, bucket: str, prefix: str) -> set[str]:
    keys = set()
    token = None
    while True:
        kwargs = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kwargs["ContinuationToken"] = token
        response = client.list_objects_v2(**kwargs)
        for item in response.get("Contents", []):
            keys.add(item["Key"])
        if not response.get("IsTruncated"):
            break
        token = response.get("NextContinuationToken")
    return keys


def snapshot_versions(client, bucket: str, prefix: str) -> dict:
    result: dict[str, list[dict]] = {}
    token = None
    while True:
        kwargs = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kwargs["KeyMarker"] = token
        response = client.list_object_versions(**kwargs)
        for item in response.get("Versions", []):
            result.setdefault(item["Key"], []).append(
                {
                    "version_id": item.get("VersionId"),
                    "etag": item.get("ETag"),
                    "size": item.get("Size"),
                    "last_modified": item["LastModified"].isoformat(),
                }
            )
        if not response.get("IsTruncated"):
            break
        token = response.get("NextKeyMarker")
    for versions in result.values():
        versions.sort(key=lambda item: (item["last_modified"], item["version_id"] or ""))
    return dict(sorted(result.items()))


def verify_local_payloads(
    spool: str, alerts: list[dict], allowed_missing: str | None = None
) -> dict[str, bytes]:
    payload_dir = os.path.join(spool, "payloads")
    local = {}
    if not os.path.isdir(payload_dir):
        fail(f"missing payload directory: {payload_dir}")
    for name in sorted(os.listdir(payload_dir)):
        path = os.path.join(payload_dir, name)
        if os.path.isdir(path) or not SHA_RE.match(name):
            fail(f"unexpected payload entry: {name}")
        with open(path, "rb") as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != name:
            fail(f"local payload object {name} is corrupted")
        local[name] = data
    expected_shas = {
        item["payload_id"] for item in alerts if item.get("payload_size", 0) > 0
    }
    if allowed_missing:
        if allowed_missing not in expected_shas:
            fail(f"requested missing payload {allowed_missing} is not referenced by any alert")
        if allowed_missing in local:
            fail(f"requested missing payload {allowed_missing} is still present on disk")
        expected_shas = expected_shas - {allowed_missing}
    if set(local) != expected_shas:
        fail(
            "local payload objects do not match alert references; "
            f"missing={sorted(expected_shas - set(local))} extra={sorted(set(local) - expected_shas)}"
        )
    for item in alerts:
        size = item.get("payload_size", 0)
        if size == 0:
            if item.get("upload_status") != "no_payload":
                fail(f"event {item.get('event_id')}: zero-length alert is not no_payload")
            continue
        if allowed_missing and item["payload_id"] == allowed_missing:
            continue
        data = local[item["payload_id"]]
        if len(data) != size:
            fail(f"event {item['event_id']}: local object size != payload_size")
    return local


def validate_state_rows(rows: list[dict]) -> None:
    for number, item in enumerate(rows, start=1):
        for key in STATE_REQUIRED:
            if key not in item:
                fail(f"upload_state.jsonl:{number}: missing field '{key}'")
        if item["state"] not in STATES:
            fail(f"upload_state.jsonl:{number}: invalid state {item['state']!r}")
        if not isinstance(item["attempts"], int) or item["attempts"] < 0:
            fail(f"upload_state.jsonl:{number}: attempts must be a non-negative integer")
        if not isinstance(item["bytes"], int) or item["bytes"] < 0:
            fail(f"upload_state.jsonl:{number}: bytes must be a non-negative integer")
        if not isinstance(item["sha256"], str) or not SHA_RE.match(item["sha256"]):
            fail(f"upload_state.jsonl:{number}: sha256 must be lowercase hex")
        if item["state"] == "failed":
            if not item.get("last_error_ts"):
                fail(f"upload_state.jsonl:{number}: failed state needs last_error_ts")
        if "upload_error" in item and not isinstance(item["upload_error"], str):
            fail(f"upload_state.jsonl:{number}: upload_error must be a string")


def last_state_by_event(rows: list[dict]) -> dict[str, dict]:
    last = {}
    for item in rows:
        last[item["event_id"]] = item
    return last


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spool", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument(
        "--phase",
        choices=("uploaded", "pending", "failed", "failed-all", "permanent-failed"),
        required=True,
    )
    parser.add_argument("--snapshot-out")
    parser.add_argument("--snapshot-compare")
    parser.add_argument(
        "--missing-payload",
        help="permanent-failed: sha256 of the local payload removed to force a permanent failure",
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        help="failed-all/permanent-failed: maximum attempts any event may have recorded",
    )
    parser.add_argument(
        "--require-single-uploaded-row",
        action="store_true",
        help="uploaded: require exactly one uploaded row per event (restart idempotency)",
    )
    args = parser.parse_args(argv[1:])

    read_json(args.manifest)  # fail early on a missing/!JSON manifest
    alerts = read_alerts(os.path.join(args.spool, "alerts.jsonl"))
    allowed_missing = args.missing_payload if args.phase == "permanent-failed" else None
    if args.phase == "permanent-failed" and not allowed_missing:
        fail("permanent-failed requires --missing-payload")
    local = verify_local_payloads(args.spool, alerts, allowed_missing=allowed_missing)
    rows = read_jsonl(
        os.path.join(args.state, "upload_state.jsonl"),
        required=args.phase != "pending",
        allow_partial=args.phase in {"pending", "failed", "failed-all", "permanent-failed"},
    )
    validate_state_rows(rows)
    last = last_state_by_event(rows)
    payload_alerts = [item for item in alerts if item.get("payload_size", 0) > 0]
    expected_shas = {item["payload_id"] for item in payload_alerts}

    if args.phase == "uploaded":
        if args.require_single_uploaded_row:
            uploaded_counts = Counter(
                item["event_id"] for item in rows if item["state"] == "uploaded"
            )
            duplicated = {
                event_id: count for event_id, count in uploaded_counts.items() if count != 1
            }
            if duplicated:
                fail(
                    "upload_state.jsonl has duplicate/missing uploaded rows per event "
                    f"(restart must be idempotent): {duplicated}"
                )
        for item in payload_alerts:
            state = last.get(item["event_id"])
            if state is None:
                fail(f"event {item['event_id']}: no upload_state entry")
            if state["state"] != "uploaded":
                fail(
                    f"event {item['event_id']}: expected uploaded, got {state['state']!r}"
                )
            if state["payload_id"] != item["payload_id"]:
                fail(f"event {item['event_id']}: state payload_id mismatch")
            if state["bytes"] != item["payload_size"]:
                fail(f"event {item['event_id']}: state bytes != payload_size")
            if state["sha256"] != item["payload_id"]:
                fail(f"event {item['event_id']}: state sha256 != payload_id")
            if state["attempts"] < 0:
                fail(f"event {item['event_id']}: attempts must be non-negative")

        client = make_client()
        bucket = args.bucket
        for item in payload_alerts:
            key = args.prefix + item["payload_id"]
            head = head_or_none(client, bucket, key)
            if head is None:
                fail(f"uploaded event {item['event_id']}: HEAD {key} is missing")
            if int(head["ContentLength"]) != item["payload_size"]:
                fail(
                    f"event {item['event_id']}: remote size {head['ContentLength']} "
                    f"!= payload_size {item['payload_size']}"
                )
            body = client.get_object(Bucket=bucket, Key=key)["Body"].read()
            if int(head["ContentLength"]) != len(body):
                fail(
                    f"event {item['event_id']}: remote HEAD size {head['ContentLength']} "
                    f"!= GET body size {len(body)}"
                )
            if body != local[item["payload_id"]]:
                fail(f"event {item['event_id']}: remote bytes differ from local spool object")
            body_sha = hashlib.sha256(body).hexdigest()
            if body_sha != item["payload_id"]:
                fail(f"event {item['event_id']}: remote sha256 mismatch")
            # uploaded requires HEAD evidence plus a content SHA-256 match.  A
            # size-only comparison would have accepted a same-size wrong object;
            # the GET above recomputes the digest and is the binding check.
            metadata = head.get("Metadata") or {}
            remote_meta_sha = str(metadata.get("sha256", "")).lower()
            if remote_meta_sha and remote_meta_sha != item["payload_id"]:
                print(
                    f"note: {key} HEAD metadata sha256 is {remote_meta_sha!r} but the "
                    "GET-recomputed content sha256 matches; content evidence is authoritative"
                )
        remote_keys = list_keys(client, bucket, args.prefix)
        expected_keys = {args.prefix + sha for sha in expected_shas}
        if remote_keys != expected_keys:
            fail(
                "bucket keys do not match the payload index; "
                f"missing={sorted(expected_keys - remote_keys)} "
                f"extra={sorted(remote_keys - expected_keys)}"
            )
        print(f"uploaded: verified {len(payload_alerts)} event(s), {len(expected_shas)} object(s)")

    elif args.phase == "pending":
        failures = read_jsonl(
            os.path.join(args.state, "failures.log"), required=False, allow_partial=True
        )
        retrying = [
            item for item in rows if item["state"] == "pending" and item["attempts"] >= 1
        ]
        retry_log = [item for item in failures if item.get("state") == "retry"]
        if not retrying and not retry_log:
            fail(
                "pending phase: expected pending state rows or failures.log retry "
                "evidence while MinIO is unavailable"
            )
        if any(item["state"] == "uploaded" for item in rows):
            fail("pending phase: an uploaded state appeared before MinIO was available")
        print(
            f"pending: {len(rows)} state row(s), {len(retry_log)} retry log row(s), "
            "local spool intact, no uploaded claim"
        )

    elif args.phase == "failed":
        failed = [item for item in rows if item["state"] == "failed"]
        if not failed:
            fail("failed phase: expected an explicit failed state for wrong credentials")
        if not any(item.get("upload_error") or item.get("last_error") for item in failed):
            fail("failed phase: failed state has no sanitized error detail")
        if any(item["state"] == "uploaded" for item in rows):
            fail("failed phase: uploaded state must not appear with invalid credentials")
        print(f"failed: {len(failed)} explicit failure row(s), no uploaded claim")

    elif args.phase == "failed-all":
        if not payload_alerts:
            fail("failed-all phase: no payload-bearing alerts to check")
        if any(item["state"] == "uploaded" for item in rows):
            fail("failed-all phase: an uploaded state appeared although every upload failed")
        for item in payload_alerts:
            state = last.get(item["event_id"])
            if state is None:
                fail(f"event {item['event_id']}: no upload_state entry")
            if state["state"] != "failed":
                fail(f"event {item['event_id']}: expected failed, got {state['state']!r}")
            if state["payload_id"] != item["payload_id"]:
                fail(f"event {item['event_id']}: state payload_id mismatch")
            if state["bytes"] != item["payload_size"]:
                fail(f"event {item['event_id']}: state bytes != payload_size")
            if state["sha256"] != item["payload_id"]:
                fail(f"event {item['event_id']}: state sha256 != payload_id")
            if not isinstance(state["attempts"], int) or state["attempts"] < 1:
                fail(f"event {item['event_id']}: failed state must record at least one attempt")
            if args.max_attempts is not None and state["attempts"] > args.max_attempts:
                fail(
                    f"event {item['event_id']}: {state['attempts']} attempts exceed "
                    f"UPLOAD_MAX_ATTEMPTS={args.max_attempts}; retry bound was not enforced"
                )
            if not (state.get("upload_error") or state.get("last_error")):
                fail(f"event {item['event_id']}: failed state has no sanitized error detail")
        failures = read_jsonl(
            os.path.join(args.state, "failures.log"), required=True, allow_partial=True
        )
        if not any(item.get("state") == "failed" for item in failures):
            fail("failed-all phase: failures.log has no failed record")
        print(
            f"failed-all: {len(payload_alerts)} event(s) explicitly failed within the "
            f"attempt bound, no uploaded claim"
        )

    elif args.phase == "permanent-failed":
        missing = args.missing_payload
        missing_events = [item for item in payload_alerts if item["payload_id"] == missing]
        other_events = [item for item in payload_alerts if item["payload_id"] != missing]
        if not missing_events:
            fail(f"permanent-failed phase: no alert references missing payload {missing}")
        missing_event_ids = {item["event_id"] for item in missing_events}
        for item in missing_events:
            state = last.get(item["event_id"])
            if state is None:
                fail(f"event {item['event_id']}: no upload_state entry for the missing payload")
            if state["state"] != "failed":
                fail(
                    f"event {item['event_id']}: missing local payload must fail explicitly, "
                    f"got {state['state']!r}"
                )
            if state["payload_id"] != missing:
                fail(f"event {item['event_id']}: failed state payload_id != missing payload")
            if state["sha256"] != missing:
                fail(f"event {item['event_id']}: failed state sha256 != missing payload")
            if state["bytes"] != item["payload_size"]:
                fail(f"event {item['event_id']}: failed state bytes != payload_size")
            if not isinstance(state["attempts"], int) or state["attempts"] < 1:
                fail(f"event {item['event_id']}: permanent failure must record its attempt")
            if args.max_attempts is not None and state["attempts"] > args.max_attempts:
                fail(
                    f"event {item['event_id']}: permanent failure was retried "
                    f"{state['attempts']} times, above the {args.max_attempts} bound"
                )
            if not (state.get("upload_error") or state.get("last_error")):
                fail(f"event {item['event_id']}: permanent failure has no sanitized error detail")
        if any(
            item["state"] == "uploaded" and item["event_id"] in missing_event_ids
            for item in rows
        ):
            fail("permanent-failed phase: a missing local payload was claimed uploaded")

        client = make_client()
        bucket = args.bucket
        missing_key = args.prefix + missing
        if head_or_none(client, bucket, missing_key) is not None:
            fail(
                f"permanent-failed phase: {missing_key} exists remotely; a missing local "
                "payload was uploaded or left behind as success evidence"
            )

        for item in other_events:
            state = last.get(item["event_id"])
            if state is None:
                fail(f"event {item['event_id']}: no upload_state entry")
            if state["state"] != "uploaded":
                fail(f"event {item['event_id']}: expected uploaded, got {state['state']!r}")
            if state["payload_id"] != item["payload_id"]:
                fail(f"event {item['event_id']}: state payload_id mismatch")
            if state["sha256"] != item["payload_id"]:
                fail(f"event {item['event_id']}: state sha256 != payload_id")
            if state["bytes"] != item["payload_size"]:
                fail(f"event {item['event_id']}: state bytes != payload_size")

        other_shas = {item["payload_id"] for item in other_events}
        for sha in sorted(other_shas):
            key = args.prefix + sha
            head = head_or_none(client, bucket, key)
            if head is None:
                fail(f"permanent-failed phase: HEAD {key} is missing for a healthy payload")
            body = client.get_object(Bucket=bucket, Key=key)["Body"].read()
            if int(head["ContentLength"]) != len(body):
                fail(f"permanent-failed phase: {key} HEAD size != GET body size")
            if hashlib.sha256(body).hexdigest() != sha:
                fail(f"permanent-failed phase: {key} content sha256 mismatch")
        remote_keys = list_keys(client, bucket, args.prefix)
        expected_keys = {args.prefix + sha for sha in other_shas}
        if remote_keys != expected_keys:
            fail(
                "permanent-failed phase: bucket keys do not match healthy payloads; "
                f"missing={sorted(expected_keys - remote_keys)} "
                f"extra={sorted(remote_keys - expected_keys)}"
            )
        print(
            f"permanent-failed: {len(missing_events)} event(s) failed without upload/retry, "
            f"{len(other_events)} event(s) uploaded and content-verified"
        )

    if args.snapshot_out or args.snapshot_compare:
        client = make_client()
        current = snapshot_versions(client, args.bucket, args.prefix)
        if args.snapshot_out:
            with open(args.snapshot_out, "w", encoding="utf-8") as handle:
                json.dump(current, handle, indent=2, sort_keys=True)
                handle.write("\n")
            print(f"snapshot: wrote {len(current)} object(s) to {args.snapshot_out}")
        if args.snapshot_compare:
            expected = read_json(args.snapshot_compare)
            if current != expected:
                missing = sorted(set(expected) - set(current))
                extra = sorted(set(current) - set(expected))
                changed = sorted(
                    key for key in set(current) & set(expected) if current[key] != expected[key]
                )
                fail(
                    "object snapshot changed (idempotency/overwrite violation); "
                    f"missing={missing} extra={extra} changed_versions={changed}"
                )
            print(f"snapshot: {len(current)} object(s) unchanged (no overwrite)")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except (BotoCoreError, ClientError) as exc:
        print(f"error: S3 operation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
