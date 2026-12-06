#!/usr/bin/env python3
"""Generate a large (but deterministic) alerts.jsonl for startup-bound tests.

The plugin's startup tail cleanup must find the last complete line by scanning
backwards in fixed-size blocks, never by allocating the whole file.  ci.sh
seeds a spool with this file (plus an optional partial tail) and runs the
engine; a full-file malloc/read regression should be visible as a failed or
timed-out startup, and the byte-preservation oracle catches deleted history.

    python3 tests/make_large_alerts.py \
        --out tests/out/large-tail/spool/alerts.jsonl \
        --complete-count 200000 --partial

Standard library only; runs on the GitHub Actions host.
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def line_for(index: int) -> bytes:
    item = {
        "event_type": "alert",
        "event_id": f"large-tail-event-{index:08d}",
        "payload_size": 0,
        "upload_status": "no_payload",
        "schema_version": "1",
        "note": "startup-bound fixture; not a real alert",
    }
    return (json.dumps(item, separators=(",", ":")) + "\n").encode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--complete-count", type=int, required=True)
    parser.add_argument(
        "--partial",
        action="store_true",
        help="append a final line without a newline to exercise truncation",
    )
    args = parser.parse_args(argv[1:])

    if args.complete_count <= 0:
        fail("--complete-count must be positive")
    directory = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(directory, exist_ok=True)

    total = 0
    with open(args.out, "wb") as handle:
        for index in range(args.complete_count):
            line = line_for(index)
            handle.write(line)
            total += len(line)
        if args.partial:
            partial = b'{"event_type":"alert","event_id":"large-tail-partial-no-newline"'
            handle.write(partial)
            total += len(partial)

    size = os.path.getsize(args.out)
    if size != total:
        fail(f"short write: expected {total} bytes, got {size}")
    if not args.partial and size <= 0:
        fail("generated file is empty")
    print(
        f"wrote large alerts fixture {args.out}: {args.complete_count} complete line(s), "
        f"{size} bytes, partial_tail={args.partial}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
