#!/usr/bin/env python3
"""Wait until an uploader state file stops changing (bounded idle window).

This is not a fixed "sleep hoping the race passes": it observes the durable
state file and only succeeds after it has been byte-stable (size + mtime) for
the requested quiet window, or fails with the current rows on timeout.  It is
used after an uploader restart so the verifier inspects the settled result.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_rows(path: str) -> list[dict]:
    rows = []
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        fail(f"state file is missing: {path}")
    for number, raw in enumerate(data.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            item = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            fail(f"{path}:{number}: invalid JSON while observing state: {exc}")
        if isinstance(item, dict):
            rows.append(item)
    return rows


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--quiet-seconds", type=float, default=3.0)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--interval", type=float, default=0.1)
    args = parser.parse_args(argv[1:])

    if args.quiet_seconds <= 0 or args.timeout <= args.quiet_seconds:
        fail("--timeout must be greater than a positive --quiet-seconds")

    started = time.monotonic()
    last_signature = None
    stable_since = None
    while True:
        try:
            stat = os.stat(args.state)
            signature = (stat.st_size, stat.st_mtime_ns)
        except FileNotFoundError:
            signature = None
        now = time.monotonic()
        if signature is not None and signature == last_signature:
            if stable_since is None:
                stable_since = now
            if now - stable_since >= args.quiet_seconds:
                rows = read_rows(args.state)
                print(
                    f"state settled: {stat.st_size} bytes, {len(rows)} row(s), "
                    f"stable for {args.quiet_seconds:.1f}s"
                )
                return 0
        else:
            last_signature = signature
            stable_since = now if signature is not None else None
        if now - started >= args.timeout:
            rows = read_rows(args.state)
            print(f"last state rows ({len(rows)}):", file=sys.stderr)
            for row in rows[-20:]:
                print(json.dumps(row, sort_keys=True), file=sys.stderr)
            fail(
                f"state file {args.state} did not settle within {args.timeout}s "
                f"(last signature {last_signature!r})"
            )
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
