#!/usr/bin/env python3
"""Create a deterministic uploader-only spool with many payload alerts.

Used by ci.sh for the bounded-queue / NoSuchBucket / restart-idempotency
scenarios.  These tests exercise the uploader sidecar independently of the
engine, so the spool is generated directly with the same alert contract the
plugin writes (content-addressed payload + pending index).

    python3 tests/make_uploader_spool.py \
        --out tests/out/spool-queue --bucket nsmbit-suricata-alerts \
        --prefix suricata/ --count 8

Runs on the GitHub Actions host with the Python standard library only.  No
network and no build products are involved.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument(
        "--payload-size",
        type=int,
        default=96,
        help="fixed extra filler bytes per payload (default 96)",
    )
    parser.add_argument(
        "--repeat-first",
        type=int,
        default=0,
        help="make the first N alerts share one payload (exercises the queued-event bound)",
    )
    args = parser.parse_args(argv[1:])

    if args.count <= 0:
        fail("--count must be positive")
    if args.payload_size < 0:
        fail("--payload-size must be >= 0")
    if args.repeat_first < 0 or args.repeat_first > args.count:
        fail("--repeat-first must be between 0 and --count")
    prefix = args.prefix.strip("/")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in prefix):
        fail("--prefix contains whitespace or control characters")

    payload_dir = os.path.join(args.out, "payloads")
    os.makedirs(payload_dir, exist_ok=True)
    alerts_path = os.path.join(args.out, "alerts.jsonl")

    total_bytes = 0
    with open(alerts_path, "w", encoding="utf-8", newline="\n") as handle:
        for index in range(args.count):
            if index < args.repeat_first:
                payload_index = 0
            else:
                payload_index = index - args.repeat_first + 1
            filler = bytes([65 + (payload_index % 26)]) * args.payload_size
            data = (
                f"NSMBIT-SUR|UPLOADER_QUEUE_TOKEN|payload={payload_index:04d}|"
                .encode("ascii")
                + filler
            )
            payload_id = hashlib.sha256(data).hexdigest()
            with open(os.path.join(payload_dir, payload_id), "wb") as payload:
                payload.write(data)
            total_bytes += len(data)
            key = f"{prefix}/{payload_id}" if prefix else payload_id
            item = {
                "event_type": "alert",
                "event_id": f"spool-event-{index:04d}-{payload_id[:8]}",
                "upload_status": "pending",
                "payload_id": payload_id,
                "payload_sha256": payload_id,
                "payload_size": len(data),
                "payload_minio_path": f"s3://{args.bucket}/{key}",
                "minio_bucket": args.bucket,
                "minio_key": key,
            }
            handle.write(json.dumps(item, separators=(",", ":")) + "\n")

    print(
        f"wrote uploader spool {args.out}: {args.count} alert(s), "
        f"{total_bytes} payload bytes, bucket={args.bucket} prefix={prefix!r}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
