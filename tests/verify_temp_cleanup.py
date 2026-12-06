#!/usr/bin/env python3
"""Verify startup cleanup of crash-left payload temp files.

Runs on the GitHub Actions host after the engine has started against a spool
where payloads/ was pre-seeded with:

  * this plugin's own temp names (``.tmp-<digits>-<digits>``) that must be
    removed on startup;
  * non-matching names that must be preserved (another tool's temp file, an
    unrelated file, and a valid content-addressed object).

    python3 tests/verify_temp_cleanup.py \
        --spool tests/out/temp-cleanup/spool \
        --removed .tmp-999-1 \
        --preserved .tmp-abc-1 --preserved keep.bin --preserved <sha256>

The plugin must never delete a content-addressed object or a file it did not
create.  Spool-root temp files written for .plugin-ready / write-probe are a
separate, still-open gap (recorded in coverage-gaps.txt), not silently ignored
here.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_SPOOL = {"alerts.jsonl", "payloads", ".plugin-ready"}


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spool", required=True)
    parser.add_argument("--removed", action="append", default=[])
    parser.add_argument("--preserved", action="append", default=[])
    args = parser.parse_args(argv[1:])

    if not args.removed:
        fail("at least one --removed temp name is required")

    spool = args.spool
    if not os.path.isdir(spool):
        fail(f"spool directory is missing: {spool}")
    unexpected_spool = set(os.listdir(spool)) - ALLOWED_SPOOL
    if unexpected_spool:
        fail(f"spool contains unexpected entries: {sorted(unexpected_spool)}")
    for name in os.listdir(spool):
        if name.startswith(".write-probe-") or name.startswith(".tmp-"):
            fail(f"spool root still contains a crash-left temp file: {name}")
    if not os.path.isfile(os.path.join(spool, ".plugin-ready")):
        fail("missing .plugin-ready marker; plugin init did not complete")

    payload_dir = os.path.join(spool, "payloads")
    if not os.path.isdir(payload_dir):
        fail(f"payload directory is missing: {payload_dir}")
    actual = set(os.listdir(payload_dir))

    for name in args.removed:
        if name in actual:
            fail(f"startup cleanup did not remove this plugin's temp payload: {name}")
    for name in args.preserved:
        if name not in actual:
            fail(f"startup cleanup removed a file it does not own: {name}")
    expected = set(args.preserved)
    if actual != expected:
        fail(
            "payload directory does not match the preserved set; "
            f"unexpected={sorted(actual - expected)} missing={sorted(expected - actual)}"
        )

    for name in sorted(actual):
        path = os.path.join(payload_dir, name)
        if os.path.isdir(path):
            fail(f"payloads directory contains a subdirectory: {name}")
        if SHA_RE.match(name):
            with open(path, "rb") as handle:
                data = handle.read()
            digest = hashlib.sha256(data).hexdigest()
            if digest != name:
                fail(f"preserved content-addressed object {name} is corrupt")

    alerts_path = os.path.join(spool, "alerts.jsonl")
    if os.path.exists(alerts_path):
        with open(alerts_path, "rb") as handle:
            data = handle.read()
        if data.strip():
            fail(
                "the negative pcap unexpectedly produced alert lines; "
                f"{len(data)} byte(s) present"
            )

    print(
        f"temp cleanup: removed {sorted(args.removed)}, preserved "
        f"{sorted(args.preserved)} (content-addressed objects untouched)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
