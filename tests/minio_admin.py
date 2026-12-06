#!/usr/bin/env python3
"""Small MinIO/S3 administration helper for the engine-suricata CI.

Runs inside the uploader image (boto3 is available there) on the Actions
runner with --network host:

    python3 minio_admin.py ensure-bucket --bucket nsmbit-suricata-alerts
    python3 minio_admin.py watch-snapshot --bucket ... --prefix suricata/ \
        --snapshot /out/objects.json --duration 15

Bucket versioning is enabled so a re-upload is observable as a new object
version. That makes the uploader restart/idempotency test a real overwrite
check rather than a byte comparison that identical content would pass.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def client():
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


def snapshot_versions(s3, bucket: str, prefix: str) -> dict:
    result: dict[str, list[dict]] = {}
    key_marker = None
    version_marker = None
    while True:
        kwargs = {"Bucket": bucket, "Prefix": prefix}
        if key_marker:
            kwargs["KeyMarker"] = key_marker
        if version_marker:
            kwargs["VersionIdMarker"] = version_marker
        response = s3.list_object_versions(**kwargs)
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
        key_marker = response.get("NextKeyMarker")
        version_marker = response.get("NextVersionIdMarker")
    for versions in result.values():
        versions.sort(key=lambda item: (item["last_modified"], item["version_id"] or ""))
    return dict(sorted(result.items()))


def ensure_bucket(s3, bucket: str) -> None:
    try:
        s3.head_bucket(Bucket=bucket)
        print(f"bucket exists: {bucket}")
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code not in {"404", "NoSuchBucket", "NotFound"}:
            raise
        s3.create_bucket(Bucket=bucket)
        print(f"bucket created: {bucket}")
    s3.put_bucket_versioning(
        Bucket=bucket, VersioningConfiguration={"Status": "Enabled"}
    )
    versioning = s3.get_bucket_versioning(Bucket=bucket)
    if versioning.get("Status") != "Enabled":
        fail(f"bucket versioning is not enabled: {versioning!r}")
    print(f"bucket versioning enabled: {bucket}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    ensure = sub.add_parser("ensure-bucket")
    ensure.add_argument("--bucket", required=True)

    watch = sub.add_parser("watch-snapshot")
    watch.add_argument("--bucket", required=True)
    watch.add_argument("--prefix", required=True)
    watch.add_argument("--snapshot", required=True)
    watch.add_argument("--duration", type=float, default=15.0)
    watch.add_argument("--interval", type=float, default=1.0)

    current = sub.add_parser("snapshot")
    current.add_argument("--bucket", required=True)
    current.add_argument("--prefix", required=True)
    current.add_argument("--out", required=True)

    put = sub.add_parser("put-object")
    put.add_argument("--bucket", required=True)
    put.add_argument("--key", required=True)
    put.add_argument("--body-file", required=True)
    put.add_argument(
        "--metadata",
        action="append",
        default=[],
        help="KEY=VALUE metadata entry; repeat for multiple entries",
    )

    head = sub.add_parser("head-object")
    head.add_argument("--bucket", required=True)
    head.add_argument("--key", required=True)

    delete = sub.add_parser("delete-object")
    delete.add_argument("--bucket", required=True)
    delete.add_argument("--key", required=True)

    exists = sub.add_parser("object-exists")
    exists.add_argument("--bucket", required=True)
    exists.add_argument("--key", required=True)

    bucket = sub.add_parser("bucket-exists")
    bucket.add_argument("--bucket", required=True)

    args = parser.parse_args(argv[1:])
    s3 = client()

    if args.command == "ensure-bucket":
        ensure_bucket(s3, args.bucket)
        return 0

    if args.command == "bucket-exists":
        try:
            s3.head_bucket(Bucket=args.bucket)
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"404", "NoSuchBucket", "NotFound"}:
                print("absent")
                return 0
            raise
        print("present")
        return 0

    if args.command == "snapshot":
        data = snapshot_versions(s3, args.bucket, args.prefix)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print(f"snapshot: {len(data)} object(s) -> {args.out}")
        return 0

    if args.command == "put-object":
        metadata = {}
        for item in args.metadata:
            if "=" not in item:
                fail(f"--metadata must be KEY=VALUE, got {item!r}")
            key, value = item.split("=", 1)
            if not key or not value:
                fail(f"--metadata must be KEY=VALUE with non-empty parts, got {item!r}")
            metadata[key] = value
        try:
            with open(args.body_file, "rb") as handle:
                body = handle.read()
        except OSError as exc:
            fail(f"cannot read --body-file {args.body_file}: {exc}")
        kwargs = {"Bucket": args.bucket, "Key": args.key, "Body": body}
        if metadata:
            kwargs["Metadata"] = metadata
        s3.put_object(**kwargs)
        result = s3.head_object(Bucket=args.bucket, Key=args.key)
        print(
            json.dumps(
                {
                    "key": args.key,
                    "size": result.get("ContentLength"),
                    "metadata": result.get("Metadata", {}),
                    "version_id": result.get("VersionId"),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "head-object":
        try:
            result = s3.head_object(Bucket=args.bucket, Key=args.key)
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            fail(f"HEAD {args.bucket}/{args.key} failed: {code or exc}")
        print(
            json.dumps(
                {
                    "key": args.key,
                    "size": result.get("ContentLength"),
                    "metadata": result.get("Metadata", {}),
                    "etag": result.get("ETag"),
                    "version_id": result.get("VersionId"),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "delete-object":
        s3.delete_object(Bucket=args.bucket, Key=args.key)
        print(f"deleted: {args.bucket}/{args.key}")
        return 0

    if args.command == "object-exists":
        try:
            s3.head_object(Bucket=args.bucket, Key=args.key)
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"404", "NoSuchKey", "NotFound"}:
                print("absent")
                return 0
            raise
        print("present")
        return 0

    with open(args.snapshot, "r", encoding="utf-8") as handle:
        expected = json.load(handle)
    started = time.monotonic()
    checks = 0
    while True:
        observed = snapshot_versions(s3, args.bucket, args.prefix)
        checks += 1
        if observed != expected:
            missing = sorted(set(expected) - set(observed))
            extra = sorted(set(observed) - set(expected))
            changed = sorted(
                key for key in set(expected) & set(observed) if expected[key] != observed[key]
            )
            fail(
                "uploader overwrote/re-uploaded objects while it should be idle; "
                f"missing={missing} extra={extra} changed_versions={changed}"
            )
        elapsed = time.monotonic() - started
        if elapsed >= args.duration:
            break
        time.sleep(args.interval)
    print(
        f"watch-snapshot: {len(expected)} object(s) unchanged for "
        f"{args.duration:.1f}s ({checks} checks)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except (BotoCoreError, ClientError) as exc:
        print(f"error: S3 operation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
