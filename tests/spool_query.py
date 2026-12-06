#!/usr/bin/env python3
"""Small, deterministic queries over an engine spool for CI fault injection.

Runs on the GitHub Actions host (standard library only).

  pick-unique-payload --alerts PATH
      Print the payload_id referenced by exactly one alert, in first-appearance
      order.  ci.sh uses it to choose an object whose remote deletion/local
      removal affects exactly one event (the permanent-failure probe).

A spool whose alerts.jsonl is partial or non-JSON is rejected: the oracle must
not silently pick a payload from a corrupt index.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter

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


def pick_unique_payload(alerts: list[dict]) -> str:
    counts: Counter = Counter()
    first_seen: list[str] = []
    for item in alerts:
        size = item.get("payload_size", 0)
        if not isinstance(size, int) or size <= 0:
            continue
        payload_id = item.get("payload_id")
        if not isinstance(payload_id, str) or not SHA_RE.match(payload_id):
            fail("payload-bearing alert has an invalid payload_id")
        if payload_id not in counts:
            first_seen.append(payload_id)
        counts[payload_id] += 1
    for payload_id in first_seen:
        if counts[payload_id] == 1:
            return payload_id
    fail("no payload_id is referenced by exactly one alert; cannot isolate a permanent failure")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    pick = sub.add_parser("pick-unique-payload")
    pick.add_argument("--alerts", required=True)
    args = parser.parse_args(argv[1:])

    if args.command == "pick-unique-payload":
        print(pick_unique_payload(read_alerts(args.alerts)))
        return 0
    fail(f"unknown command: {args.command}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
