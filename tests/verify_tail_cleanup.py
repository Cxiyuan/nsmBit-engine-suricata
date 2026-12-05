#!/usr/bin/env python3
"""Verify the native plugin's alerts.jsonl partial-tail cleanup.

Runs on the GitHub Actions host (Python standard library only) after the engine
image has started against a pre-seeded spool:

    python3 tests/verify_tail_cleanup.py \
        --spool tests/out/tail-cleanup/spool \
        --expected-complete tests/out/tail-cleanup/seed/expected.jsonl

The plugin's startup path must truncate only a trailing line that lacks '\n'.
Contract (P1):
  * complete lines are preserved byte-for-byte (no line is deleted);
  * the partial tail is removed;
  * the file ends with '\n' and contains no NUL bytes or blank lines;
  * every remaining line is a JSON object;
  * no temporary files are left behind.

fsync cannot be observed directly from another process; the assertion here is
that the truncated bytes are what the host bind mount sees after the engine
container exits, and the caller re-runs the engine to prove the cleaned file is
stable (idempotent).  A crash/durability oracle is therefore out of scope and
is reported as an unobservable gap rather than claimed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_SPOOL = {"alerts.jsonl", "payloads", ".plugin-ready"}


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except FileNotFoundError:
        fail(f"missing file: {path}")


def check_spool_entries(spool: str) -> None:
    if not os.path.isdir(spool):
        fail(f"spool directory is missing: {spool}")
    entries = set(os.listdir(spool))
    unexpected = entries - ALLOWED_SPOOL
    if unexpected:
        fail(f"spool contains unexpected entries (temp/leak files): {sorted(unexpected)}")
    ready = os.path.join(spool, ".plugin-ready")
    if not os.path.isfile(ready):
        fail(
            f"missing plugin readiness marker: {ready}; the alert plugin did not "
            "initialize, so tail cleanup was not exercised"
        )


def check_payloads(spool: str) -> None:
    payload_dir = os.path.join(spool, "payloads")
    if not os.path.isdir(payload_dir):
        fail(f"payload directory is missing: {payload_dir}")
    names = sorted(os.listdir(payload_dir))
    for name in names:
        path = os.path.join(payload_dir, name)
        if os.path.isdir(path):
            fail(f"payloads directory contains a subdirectory: {name}")
        if not SHA_RE.match(name):
            fail(f"payloads directory contains a non-sha256 entry (temp/leak): {name}")
    if names:
        fail(
            "tail-cleanup case must not persist payload objects for a zero-alert pcap; "
            f"found {names}"
        )


def check_lines(data: bytes) -> int:
    if not data:
        return 0
    if not data.endswith(b"\n"):
        fail("alerts.jsonl does not end with a newline after tail cleanup (partial line remains)")
    if b"\x00" in data:
        fail("alerts.jsonl contains NUL bytes after tail cleanup (complete lines were damaged)")
    lines = data.splitlines()
    for number, raw in enumerate(lines, start=1):
        if not raw.strip():
            fail(f"alerts.jsonl:{number}: blank line after tail cleanup")
        try:
            item = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            fail(f"alerts.jsonl:{number}: invalid JSON after tail cleanup: {exc}")
        if not isinstance(item, dict):
            fail(f"alerts.jsonl:{number}: JSON line is not an object")
    return len(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spool", required=True)
    parser.add_argument("--expected-complete", required=True)
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="the seeded file contains only a partial line, so an empty result is expected",
    )
    args = parser.parse_args(argv[1:])

    expected = read_bytes(args.expected_complete)
    check_spool_entries(args.spool)
    check_payloads(args.spool)

    alerts_path = os.path.join(args.spool, "alerts.jsonl")
    if os.path.exists(alerts_path):
        if not os.path.isfile(alerts_path):
            fail(f"{alerts_path} is not a regular file")
        actual = read_bytes(alerts_path)
    else:
        actual = b""

    if args.allow_empty:
        if actual:
            fail(
                "expected an empty alerts.jsonl after removing a file that held only a "
                f"partial line, found {len(actual)} byte(s): {actual[:120]!r}"
            )
        expected = b""
    else:
        if not os.path.exists(alerts_path):
            fail(f"expected alerts.jsonl in {args.spool}, but it is missing")
        if actual != expected:
            fail(
                "complete alert lines were not preserved byte-for-byte; "
                f"expected {len(expected)} bytes (sha256 {hashlib.sha256(expected).hexdigest()}), "
                f"got {len(actual)} bytes (sha256 {hashlib.sha256(actual).hexdigest()})"
            )

    lines = check_lines(actual)
    print(
        f"tail cleanup verified: {lines} complete line(s), {len(actual)} bytes, "
        f"sha256 {hashlib.sha256(actual).hexdigest()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
