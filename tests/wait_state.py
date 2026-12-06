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
  retry-bound    no uploaded/failed state; the set of distinct payload ids with
                 retry/failed failures.log rows stays between
                 --min-distinct-payloads and --max-distinct-payloads for
                 --settle-seconds (bounded queue backpressure evidence)
  failure-pattern  at least one failures.log row contains --failure-pattern
                 (for example NoSuchBucket)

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


def retry_payload_ids(failures: list[dict]) -> set[str]:
    ids = set()
    for item in failures:
        if item.get("state") not in {"retry", "failed"}:
            continue
        payload_id = item.get("payload_id")
        if isinstance(payload_id, str) and payload_id:
            ids.add(payload_id)
    return ids


def condition_met(condition: str, rows: list[dict], alerts: list[dict],
                  failures: list[dict], args) -> bool:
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
    if condition == "retry-bound":
        if any(item.get("state") in {"uploaded", "failed"} for item in rows):
            return False
        if not any(item.get("state") == "retry" for item in failures):
            return False
        count = len(retry_payload_ids(failures))
        return args.min_distinct_payloads <= count <= args.max_distinct_payloads
    if condition == "failure-pattern":
        if not args.failure_pattern:
            return False
        return any(
            args.failure_pattern in (item.get("error") or "") for item in failures
        )
    raise SystemExit(f"unknown condition: {condition}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--alerts", required=True)
    parser.add_argument("--failures", default=None)
    parser.add_argument(
        "--condition",
        choices=(
            "uploaded-all",
            "any-failed",
            "failed-all",
            "all-final",
            "pending-retry",
            "retry-bound",
            "failure-pattern",
        ),
        required=True,
    )
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--failure-pattern")
    parser.add_argument("--max-distinct-payloads", type=int)
    parser.add_argument("--min-distinct-payloads", type=int, default=1)
    parser.add_argument("--settle-seconds", type=float, default=0.0)
    args = parser.parse_args(argv[1:])
    if args.condition == "retry-bound":
        if args.max_distinct_payloads is None:
            fail("--condition retry-bound requires --max-distinct-payloads")
        if args.min_distinct_payloads < 1:
            fail("--min-distinct-payloads must be >= 1")
        if args.max_distinct_payloads < args.min_distinct_payloads:
            fail("--max-distinct-payloads must be >= --min-distinct-payloads")
        if args.settle_seconds < 0:
            fail("--settle-seconds must be >= 0")
    if args.condition == "failure-pattern" and not args.failure_pattern:
        fail("--condition failure-pattern requires --failure-pattern")

    started = time.monotonic()
    rows: list[dict] = []
    alerts: list[dict] = []
    failures: list[dict] = []
    stable_signature = None
    stable_since = None
    while True:
        alerts = read_payload_events(args.alerts)
        rows = read_jsonl(args.state)
        failures = read_jsonl(args.failures) if args.failures else []
        if condition_met(args.condition, rows, alerts, failures, args):
            if args.condition == "retry-bound" and args.settle_seconds > 0:
                signature = tuple(sorted(retry_payload_ids(failures)))
                now = time.monotonic()
                if signature != stable_signature:
                    stable_signature = signature
                    stable_since = now
                elif stable_since is not None and now - stable_since >= args.settle_seconds:
                    print(
                        f"wait_state: condition {args.condition!r} met and stable for "
                        f"{args.settle_seconds:.1f}s after "
                        f"{time.monotonic() - started:.1f}s ({len(rows)} state rows, "
                        f"{len(failures)} failure-log rows, {len(alerts)} payload alerts, "
                        f"distinct retry payloads={len(signature)})"
                    )
                    return 0
            else:
                print(
                    f"wait_state: condition {args.condition!r} met after "
                    f"{time.monotonic() - started:.1f}s ({len(rows)} state rows, "
                    f"{len(failures)} failure-log rows, {len(alerts)} payload alerts)"
                )
                return 0
        else:
            stable_signature = None
            stable_since = None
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
