#!/usr/bin/env python3
"""Unit-level contract checks for the uploader's bounded state machinery.

Runs inside the uploader image (it needs boto3/fcntl to import the real
uploader module) with only a temporary writable work directory:

    python3 /tests/verify_bounded_state.py \
        --uploader /usr/local/bin/nsmbit-suricata-uploader \
        --workdir /out/bounded-state

These are behavioural checks against the real classes, not mocks of the system
under test.  They cover P1-6 / the task's bounded-state item:

  * FAILURES_MAX_BYTES keeps the active failures.log bounded and rotates the
    excess to failures.log.rotated-*, retaining the latest
    FAILURES_ROTATED_FILES distinct files (history is not silently overwritten);
  * UPLOAD_STATE_BUFFER bounds the in-memory uploaded membership (only the most
    recent N events are remembered without a remote re-check);
  * UPLOAD_STATE_SCAN_WINDOW bounds the startup tail replay; a large state file
    keeps its complete append-only history and only a genuinely partial tail
    line is removed.

fsync cannot be observed from another process; the durable file contents after
close are the observable proxy.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import sys
import traceback

ROTATED_RE = re.compile(r"\.rotated-.+$")


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_uploader(path: str):
    if not os.path.isfile(path):
        fail(f"uploader module not found in the image: {path}")
    name = "nsmbit_uploader_under_test"
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        fail(f"cannot build an import spec for {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def make_config(module, base: str, **overrides):
    values = {
        "s3_endpoint": "http://127.0.0.1:9000",
        "s3_bucket": "nsmbit-suricata-alerts",
        "s3_prefix": "suricata",
        "s3_access_key": "testaccess",
        "s3_secret_key": "testsecret",
        "s3_region": "us-east-1",
        "s3_secure": False,
        "s3_verify": False,
        "spool_dir": os.path.join(base, "spool"),
        "state_dir": os.path.join(base, "state"),
        "check_remote": True,
        "delete_after_upload": False,
        "upload_max_attempts": 0,
        "poll_interval": 1,
        "upload_base_backoff": 1.0,
        "upload_max_backoff": 2.0,
        "state_buffer": 1000,
        "state_scan_window": 1 << 20,
        "failures_max_bytes": 10 * 1024 * 1024,
        "failures_rotated_files": 5,
    }
    values.update(overrides)
    return module.Config(**values)


def sha_for(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def uploaded_row(event_id: str, payload_id: str) -> dict:
    return {
        "event_id": event_id,
        "payload_id": payload_id,
        "state": "uploaded",
        "bytes": 32,
        "sha256": payload_id,
        "attempts": 0,
        "last_error_ts": None,
    }


def write_jsonl(path: str, rows: list[dict]) -> bytes:
    data = b"".join(
        (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8") for row in rows
    )
    with open(path, "wb") as handle:
        handle.write(data)
    return data


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def parse_lines(path: str) -> list[dict]:
    data = read_bytes(path)
    if data and not data.endswith(b"\n"):
        fail(f"{path} does not end with a newline (partial write)")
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


def subdir(base: str, name: str) -> str:
    path = os.path.join(base, name)
    os.makedirs(path, exist_ok=True)
    return path


def test_failures_rotation(module, base: str) -> None:
    work = subdir(base, "failures-rotation")
    cfg = make_config(
        module,
        work,
        failures_max_bytes=1024,
        failures_rotated_files=3,
    )
    path = os.path.join(work, "failures.log")
    log = module.FailureLog(path, cfg)
    total = 300
    try:
        for index in range(total):
            log.record(f"event-{index:04d}", sha_for(f"p-{index}"), "failed", f"boom-{index}")
    finally:
        log.close()

    active_size = os.path.getsize(path)
    if active_size > cfg.failures_max_bytes:
        fail(
            f"active failures.log is {active_size} bytes, above FAILURES_MAX_BYTES="
            f"{cfg.failures_max_bytes}"
        )
    rotated = sorted(glob.glob(f"{path}.rotated-*"))
    for name in rotated:
        if not ROTATED_RE.search(name):
            fail(f"unexpected rotated failures log name: {name}")
        size = os.path.getsize(name)
        if size > cfg.failures_max_bytes:
            fail(f"rotated failures log {name} is {size} bytes, above the bound")
    if len(rotated) != cfg.failures_rotated_files:
        fail(
            "failures.log rotation did not retain FAILURES_ROTATED_FILES distinct files; "
            f"expected {cfg.failures_rotated_files}, found {len(rotated)}: {rotated}"
        )
    if len(set(rotated)) != len(rotated):
        fail(f"rotated failures log paths are not distinct: {rotated}")

    retained_total = 0
    all_event_ids: set[str] = set()
    for name in [path] + rotated:
        rows = parse_lines(name)
        if rows:
            retained_total += len(rows)
            all_event_ids.update(
                row.get("event_id") for row in rows if isinstance(row.get("event_id"), str)
            )
        elif name != path:
            fail(f"rotated failures log {name} is empty; evidence was lost")
    if f"event-{total - 1:04d}" not in all_event_ids:
        fail("the newest failure record was not retained in any failures.log file")
    for name in [path] + rotated:
        for row in parse_lines(name):
            if row.get("state") != "failed" or not row.get("error"):
                fail(f"{name}: failure row lacks state=failed/error")
    print(
        f"failures rotation: active={active_size}B, rotated={len(rotated)} files, "
        f"retained_rows={retained_total} (bound={cfg.failures_max_bytes}B, "
        f"keep={cfg.failures_rotated_files})"
    )


def test_state_buffer(module, base: str) -> None:
    work = subdir(base, "state-buffer")
    path = os.path.join(work, "upload_state.jsonl")
    rows = [uploaded_row(f"event-{index:03d}", sha_for(f"payload-{index:03d}")) for index in range(100)]
    original = write_jsonl(path, rows)
    cfg = make_config(module, work, state_buffer=10)
    store = module.StateStore(path, cfg)
    try:
        if not store.has_uploaded("event-099"):
            fail("the most recent uploaded event is missing from the bounded index")
        if store.has_uploaded("event-000"):
            fail("UPLOAD_STATE_BUFFER=10 still remembers event-000; the index is unbounded")
        if not store.has_uploaded_payload(sha_for("payload-099")):
            fail("the most recent uploaded payload is missing from the bounded index")
        if store.has_uploaded_payload(sha_for("payload-000")):
            fail("UPLOAD_STATE_BUFFER=10 still remembers payload-000; the index is unbounded")
        new_sha = sha_for("payload-new")
        store.record("event-new", new_sha, "uploaded", 32, new_sha, 0, None)
        if not store.has_uploaded("event-new"):
            fail("a freshly recorded uploaded event is not in the bounded index")
    finally:
        store.close()
    after = read_bytes(path)
    if len(after) <= len(original):
        fail("recording a state row did not append to the state file")
    if read_bytes(path).count(b"\n") != 101:
        fail("state file is not append-only; previous rows were modified or removed")
    print("state buffer: bounded to the most recent 10 uploaded events/payloads, file append-only")


def test_scan_window(module, base: str) -> None:
    work = subdir(base, "state-scan-window")
    path = os.path.join(work, "upload_state.jsonl")
    rows = [uploaded_row("early-event", sha_for("early-payload"))]
    rows.extend(
        uploaded_row(f"fill-{index:03d}", sha_for(f"fill-payload-{index:03d}"))
        for index in range(200)
    )
    rows.append(uploaded_row("late-event", sha_for("late-payload")))
    original = write_jsonl(path, rows)
    if len(original) <= 4096:
        fail(f"scan-window fixture is only {len(original)} bytes; it must exceed the window")
    cfg = make_config(module, work, state_buffer=1000, state_scan_window=4096)
    store = module.StateStore(path, cfg)
    try:
        if store.has_uploaded("early-event"):
            fail("startup replay was not bounded by UPLOAD_STATE_SCAN_WINDOW (early row loaded)")
        if not store.has_uploaded("late-event"):
            fail("the most recent event was not replayed from the bounded tail window")
    finally:
        store.close()
    if read_bytes(path) != original:
        fail("bounded startup replay modified or truncated the durable state history")
    print(f"state scan window: replayed only the last 4096 bytes (file={len(original)} bytes)")


def test_partial_tail_large(module, base: str) -> None:
    work = subdir(base, "state-partial-large")
    path = os.path.join(work, "upload_state.jsonl")
    rows = [uploaded_row(f"event-{index:03d}", sha_for(f"pl-{index}")) for index in range(200)]
    complete = write_jsonl(path, rows)
    with open(path, "ab") as handle:
        handle.write(b'{"event_id":"partial-tail-no-newline","payload_id":"')
    cfg = make_config(module, work, state_buffer=1000, state_scan_window=4096)
    store = module.StateStore(path, cfg)
    try:
        if not store.has_uploaded("event-199"):
            fail("the last complete state row was not replayed from the tail window")
    finally:
        store.close()
    after = read_bytes(path)
    if after != complete:
        fail(
            "partial-tail cleanup destroyed complete state history when the file exceeded "
            f"the scan window; expected {len(complete)} bytes, got {len(after)}"
        )
    if b"partial-tail-no-newline" in after:
        fail("the partial trailing state line was not removed")
    print(
        f"state partial tail (large file): preserved {len(complete)} bytes of complete "
        "history and removed only the partial tail"
    )


def test_partial_tail_small(module, base: str) -> None:
    work = subdir(base, "state-partial-small")
    path = os.path.join(work, "upload_state.jsonl")
    rows = [uploaded_row(f"event-{index}", sha_for(f"small-{index}")) for index in range(2)]
    complete = write_jsonl(path, rows)
    with open(path, "ab") as handle:
        handle.write(b'{"event_id":"partial')
    cfg = make_config(module, work, state_buffer=1000, state_scan_window=1 << 20)
    store = module.StateStore(path, cfg)
    try:
        if not store.has_uploaded("event-0") or not store.has_uploaded("event-1"):
            fail("complete rows were lost while removing a small partial tail")
    finally:
        store.close()
    after = read_bytes(path)
    if after != complete:
        fail(
            f"small partial-tail cleanup changed complete history; expected {len(complete)} "
            f"bytes, got {len(after)}"
        )
    if b"partial" in after:
        fail("the small partial trailing state line was not removed")
    print("state partial tail (small file): complete rows preserved, partial tail removed")


def run(name: str, fn) -> None:
    print(f"== {name}")
    try:
        fn()
    except Exception:
        traceback.print_exc()
        fail(f"{name} failed")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--uploader", required=True)
    parser.add_argument("--workdir", required=True)
    args = parser.parse_args(argv[1:])

    os.makedirs(args.workdir, exist_ok=True)
    if not os.access(args.workdir, os.W_OK):
        fail(f"workdir is not writable: {args.workdir}")

    try:
        module = load_uploader(args.uploader)
    except Exception:
        traceback.print_exc()
        fail(
            "cannot import the uploader module under test; the shipped uploader is "
            "not importable/startable"
        )

    run("failures.log rotation retention", lambda: test_failures_rotation(module, args.workdir))
    run("UPLOAD_STATE_BUFFER membership bound", lambda: test_state_buffer(module, args.workdir))
    run("UPLOAD_STATE_SCAN_WINDOW replay bound", lambda: test_scan_window(module, args.workdir))
    run("partial tail with large state file", lambda: test_partial_tail_large(module, args.workdir))
    run("partial tail with small state file", lambda: test_partial_tail_small(module, args.workdir))
    print("bounded-state: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
