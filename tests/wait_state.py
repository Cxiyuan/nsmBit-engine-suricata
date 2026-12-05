#!/usr/bin/env python3
"""Wait for an uploader state file to reach a required condition, with timeout.

Runs inside the uploader image (standard library only) with the spool and state
directories mounted read-only. This replaces fixed sleeps: CI waits for a real
state transition, and a timeout prints the state/alerts so the failure is
diagnosable.

Conditions:
  uploaded-all   every payload-bearing alert has a final uploaded state
  any-failed     at least one state row is failed
  failed-all     every payload-bearing alert has a final failed state and no
                 uploaded state is claimed
  all-final      every payload-bearing alert has a final uploaded or failed
                 state (used by the permanent-local-error probe)
  pending-retry  nothing is claimed uploaded, every payload alert still says
                 pending, and a retry is visible either as a pending state row
                 with attempts>=1 or as a failures.log row with state=retry

Usage:
  python3 tests/wait_state.py --state /state/upload_state.jsonl \
      --alerts /spool/alerts.jsonl --failures /state/failures.log \
      --condition uploaded-all --timeout 180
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


def read_jsonl(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, "rb") as handle:
        data = handle.read()
    for number, raw in enumerate(data.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            item = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            # A concurrently-appended line can be seen mid-write; keep polling.
            print(f"note: ignoring incomplete state line {number}: {exc}", file=sys.stderr)
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def read_payload_events(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and item.get("payload_size", 0) > 0:
                rows.append(item)
    return rows


def condition_met(condition: str, rows: list[dict], alerts: list[dict],
                  failures: list[dict]) -> bool:
    last = {}
    for item in rows:
        if "event_id" in item:
            last[item["event_id"]] = item
    if condition == "uploaded-all":
        if not alerts:
            return False
        for event in alerts:
            state = last.get(event["event_id"])
            if state is None or state.get("state") != "uploaded":
                return False
        return True
    if condition == "any-failed":
        return any(item.get("state") == "failed" for item in rows)
    if condition == "failed-all":
        if not alerts:
            return False
        if any(item.get("state") == "uploaded" for item in rows):
            return False
        for event in alerts:
            state = last.get(event["event_id"])
            if state is None or state.get("state") != "failed":
                return False
        return True
    if condition == "all-final":
        if not alerts:
            return False
        for event in alerts:
            state = last.get(event["event_id"])
            if state is None or state.get("state") not in {"uploaded", "failed"}:
                return False
        return True
    if condition == "pending-retry":
        if any(item.get("state") == "uploaded" for item in rows):
            return False
        if any(event.get("upload_status") != "pending" for event in alerts):
            return False
        pending_rows = [
            item
            for item in rows
            if item.get("state") == "pending"
            and isinstance(item.get("attempts"), int)
            and item["attempts"] >= 1
        ]
        retry_rows = [item for item in failures if item.get("state") == "retry"]
        return bool(pending_rows or retry_rows)
    raise SystemExit(f"unknown condition: {condition}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--alerts", required=True)
    parser.add_argument("--failures", default=None)
    parser.add_argument(
        "--condition",
        choices=("uploaded-all", "any-failed", "failed-all", "all-final", "pending-retry"),
        required=True,
    )
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--interval", type=float, default=0.5)
    args = parser.parse_args(argv[1:])

    started = time.monotonic()
    rows: list[dict] = []
    alerts: list[dict] = []
    failures: list[dict] = []
    while True:
        alerts = read_payload_events(args.alerts)
        rows = read_jsonl(args.state)
        failures = read_jsonl(args.failures) if args.failures else []
        if condition_met(args.condition, rows, alerts, failures):
            print(
                f"wait_state: condition {args.condition!r} met after "
                f"{time.monotonic() - started:.1f}s ({len(rows)} state rows, "
                f"{len(failures)} failure-log rows, {len(alerts)} payload alerts)"
            )
            return 0
        if time.monotonic() - started >= args.timeout:
            print(f"timed out waiting for {args.condition}: state={args.state}", file=sys.stderr)
            print(f"alerts={args.alerts} payload_events={len(alerts)}", file=sys.stderr)
            for line in rows[-50:]:
                print(json.dumps(line, sort_keys=True), file=sys.stderr)
            for line in failures[-20:]:
                print(json.dumps(line, sort_keys=True), file=sys.stderr)
            fail(
                f"condition {args.condition!r} not met within {args.timeout}s; "
                f"state rows={len(rows)} failure rows={len(failures)} "
                f"payload alerts={len(alerts)}"
            )
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
