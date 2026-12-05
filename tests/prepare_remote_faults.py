#!/usr/bin/env python3
"""Prepare remote S3 objects that probe the uploader's content verification.

Runs on the GitHub Actions host with the Python standard library only.  It
reads an engine spool (alerts.jsonl + payloads/) and writes tampered bodies plus
a tab-separated plan that ci.sh feeds to tests/minio_admin.py inside the
uploader image.

The four probes directly target the "size-only is not enough" rule (P1):

  bogus_metadata_wrong_content   same size, wrong bytes, HEAD metadata sha256
                                 set to a different valid digest
  missing_metadata_wrong_content same size, wrong bytes, no HEAD metadata
  missing_metadata_ok_content    correct bytes, no HEAD metadata
  bogus_metadata_ok_content      correct bytes, HEAD metadata sha256 set to a
                                 different valid digest

For the wrong-byte probes, a size-only uploader would mark `uploaded` while the
remote bytes differ from the local spool object; verify_upload.py then fails.
For the metadata-missing/mismatched probes with correct bytes, an uploader that
refuses to proceed instead of GET-recomputing or re-uploading leaves the state
pending and times out.

Plan columns (tab separated, no spaces in values):
  role  payload_id  minio_key  body_path_in_container  metadata_sha256_or_-
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_alerts(path: str) -> list[dict]:
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        fail(f"missing alerts file: {path}")
    if not data:
        fail(f"alerts file is empty: {path}")
    if not data.endswith(b"\n"):
        fail(f"alerts file does not end with a newline (partial write): {path}")
    rows = []
    for number, raw in enumerate(data.splitlines(), start=1):
        if not raw.strip():
            fail(f"{path}:{number}: blank line")
        try:
            item = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            fail(f"{path}:{number}: invalid JSON: {exc}")
        if not isinstance(item, dict):
            fail(f"{path}:{number}: JSON line is not an object")
        rows.append(item)
    return rows


def read_payload(payload_dir: str, payload_id: str) -> bytes:
    path = os.path.join(payload_dir, payload_id)
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        fail(f"missing local payload object: {path}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != payload_id:
        fail(f"local payload {payload_id} has sha256 {digest}; content-addressing is broken")
    return data


def flip_byte(data: bytes, label: str) -> bytes:
    if not data:
        fail(f"cannot tamper an empty payload for {label}")
    tampered = bytes([data[0] ^ 0xFF]) + data[1:]
    if tampered == data:
        fail(f"tampering did not change the payload for {label}")
    if len(tampered) != len(data):
        fail(f"tampering changed the payload size for {label}")
    return tampered


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spool", required=True)
    parser.add_argument("--host-out", required=True)
    parser.add_argument(
        "--container-out",
        required=True,
        help="path of --host-out inside the minio_admin container (for example /out/remote-faults)",
    )
    parser.add_argument("--plan", required=True)
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args(argv[1:])

    alerts = read_alerts(os.path.join(args.spool, "alerts.jsonl"))
    payload_dir = os.path.join(args.spool, "payloads")

    # First alert record per distinct payload, in file order, for determinism.
    chosen: list[dict] = []
    seen: set[str] = set()
    for item in alerts:
        size = item.get("payload_size", 0)
        if not isinstance(size, int) or size <= 0:
            continue
        payload_id = item.get("payload_id")
        if not isinstance(payload_id, str) or not SHA_RE.match(payload_id):
            fail("payload-bearing alert has an invalid payload_id")
        if payload_id in seen:
            continue
        key = item.get("minio_key")
        bucket = item.get("minio_bucket")
        if not isinstance(key, str) or not key:
            fail(f"payload alert {payload_id} has no minio_key")
        if not isinstance(bucket, str) or not bucket:
            fail(f"payload alert {payload_id} has no minio_bucket")
        seen.add(payload_id)
        chosen.append(item)
        if len(chosen) == 4:
            break

    if len(chosen) < 4:
        fail(
            "remote-fault probes need at least 4 distinct payload-bearing alerts; "
            f"the spool has {len(chosen)}"
        )

    os.makedirs(args.host_out, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.plan)), exist_ok=True)

    roles = [
        ("bogus_metadata_wrong_content", chosen[0], "00" * 32, "wrong"),
        ("missing_metadata_wrong_content", chosen[1], None, "wrong"),
        ("missing_metadata_ok_content", chosen[2], None, "ok"),
        ("bogus_metadata_ok_content", chosen[3], "11" * 32, "ok"),
    ]

    plan_lines: list[str] = []
    summary: dict[str, dict] = {}
    for role, item, metadata_sha, kind in roles:
        payload_id = item["payload_id"]
        local = read_payload(payload_dir, payload_id)
        body = local if kind == "ok" else flip_byte(local, role)
        body_path = os.path.join(args.host_out, f"{role}.bin")
        with open(body_path, "wb") as handle:
            handle.write(body)
        container_path = f"{args.container_out.rstrip('/')}/{role}.bin"
        plan_lines.append(
            "\t".join(
                [
                    role,
                    payload_id,
                    item["minio_key"],
                    container_path,
                    metadata_sha if metadata_sha else "-",
                ]
            )
        )
        summary[role] = {
            "bucket": item["minio_bucket"],
            "payload_id": payload_id,
            "minio_key": item["minio_key"],
            "local_size": len(local),
            "local_sha256": payload_id,
            "body_size": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "metadata_sha256": metadata_sha,
        }

    with open(args.plan, "w", encoding="utf-8", newline="\n") as handle:
        for line in plan_lines:
            handle.write(line + "\n")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=2, sort_keys=True)
            handle.write("\n")

    print(f"wrote remote-fault plan: {args.plan} ({len(plan_lines)} probes)")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
