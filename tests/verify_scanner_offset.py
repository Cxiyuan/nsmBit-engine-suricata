#!/usr/bin/env python3
"""Verify the uploader's durable scanner offset file (line-aligned resume).

Runs on the GitHub Actions host with the Python standard library only.  The
uploader writes STATE_DIR/scanner.offset as a single JSON line; this oracle
checks that it exists, is valid, names the expected container spool path, and
that its offset matches the current alerts.jsonl size (no line skipped, no
uncommitted tail treated as done).

    python3 tests/verify_scanner_offset.py \
        --state-dir tests/out/uploader-state-restart-window \
        --alerts tests/out/spool-state-restart/alerts.jsonl \
        --container-alerts /spool/alerts.jsonl --expect eof

An offset that lags EOF after the uploader settled is a failure: the next
restart would replay already-complete lines (or, worse, a wrong offset could
skip an accepted line).  The uploader's own load path validates inode/device
and line alignment; this test only needs the durable value.
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--alerts", required=True)
    parser.add_argument("--container-alerts", required=True)
    parser.add_argument(
        "--expect",
        choices=("eof",),
        default="eof",
        help="eof: persisted offset must equal the current alerts.jsonl size",
    )
    args = parser.parse_args(argv[1:])

    path = os.path.join(args.state_dir, "scanner.offset")
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        fail(f"missing durable scanner offset: {path}")
    if not data.endswith(b"\n"):
        fail(f"{path} does not end with a newline (partial write)")
    try:
        item = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"{path} is not valid JSON: {exc}")

    if item.get("version") != 1:
        fail(f"{path}: unsupported version {item.get('version')!r}")
    if item.get("alerts_path") != args.container_alerts:
        fail(
            f"{path}: alerts_path is {item.get('alerts_path')!r}, expected "
            f"{args.container_alerts!r}"
        )
    offset = item.get("offset")
    if not isinstance(offset, int) or offset < 0:
        fail(f"{path}: offset must be a non-negative integer, got {offset!r}")
    for key in ("inode", "device"):
        value = item.get(key)
        if not isinstance(value, int) or value < 0:
            fail(f"{path}: {key} must be a non-negative integer, got {value!r}")

    try:
        size = os.path.getsize(args.alerts)
    except OSError as exc:
        fail(f"cannot stat alerts file {args.alerts}: {exc}")
    if args.expect == "eof" and offset != size:
        fail(
            f"{path}: offset {offset} != alerts.jsonl size {size}; the uploader did "
            "not durably consume every complete line (restart would replay or skip)"
        )
    if offset > size:
        fail(f"{path}: offset {offset} is beyond alerts.jsonl size {size}")
    if offset > 0:
        with open(args.alerts, "rb") as handle:
            handle.seek(offset - 1)
            preceding = handle.read(1)
        if preceding != b"\n":
            fail(f"{path}: offset {offset} is not line-aligned in {args.alerts}")

    tmp = path + ".tmp"
    if os.path.exists(tmp):
        fail(f"crash-left scanner offset temp file is still present: {tmp}")
    print(
        f"scanner offset verified: offset={offset} size={size} "
        f"path={args.container_alerts}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
