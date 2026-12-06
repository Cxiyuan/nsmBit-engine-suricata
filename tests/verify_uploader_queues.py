#!/usr/bin/env python3
"""Behavioural checks for the uploader's bounded queues and fair rotation.

Runs inside the uploader image (it imports the real uploader module and needs
boto3/fcntl) with a writable work directory:

    python3 /tests/verify_uploader_queues.py \
        --uploader /usr/local/bin/nsmbit-suricata-uploader \
        --workdir /out/uploader-queues

The uploader logic under test is real: AlertScanner, StateStore, FailureLog,
_queue_alert, _scan_alerts, _process_pending_job and BoundedSet.  Only the S3
client is an in-memory test double, because the external object store is not
part of the uploader logic (the MinIO integration scenarios in ci.sh exercise
the real client and server).

Assertions:
  * BoundedSet evicts oldest entries at its bound;
  * UPLOAD_MAX_PENDING_JOBS and UPLOAD_MAX_QUEUED_EVENTS reject a new alert at
    the bound instead of growing memory;
  * _scan_alerts leaves AlertScanner.offset on the first rejected line, and a
    later scan after capacity is freed accepts exactly that line (backpressure
    does not lose or skip an alert);
  * one payload that keeps failing transiently does not stop other payloads
    from being uploaded in the same sweep, and its per-job backoff is set;
  * a bounded retry count ends in an explicit failed row, not an endless loop.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import sys
import time
import traceback
from collections import OrderedDict

from botocore.exceptions import ClientError


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_uploader(path: str):
    if not os.path.isfile(path):
        fail(f"uploader module not found in the image: {path}")
    name = "nsmbit_uploader_queues_under_test"
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        fail(f"cannot build an import spec for {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def sha_for(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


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
        "upload_base_backoff": 0.05,
        "upload_max_backoff": 0.1,
        "state_buffer": 100,
        "state_scan_window": 1 << 20,
        "failures_max_bytes": 10 * 1024 * 1024,
        "failures_rotated_files": 5,
        "max_pending_jobs": 1000,
        "max_queued_events": 10000,
        "verified_buffer": 1000,
    }
    values.update(overrides)
    return module.Config(**values)


def subdir(base: str, name: str) -> str:
    path = os.path.join(base, name)
    os.makedirs(os.path.join(path, "spool", "payloads"), exist_ok=True)
    os.makedirs(os.path.join(path, "state"), exist_ok=True)
    return path


def write_payload(cfg, data: bytes) -> str:
    payload_id = hashlib.sha256(data).hexdigest()
    path = os.path.join(cfg.payload_dir, payload_id)
    with open(path, "wb") as handle:
        handle.write(data)
    return payload_id


def alert_line(cfg, event_id: str, payload_id: str, size: int) -> bytes:
    item = {
        "event_type": "alert",
        "event_id": event_id,
        "upload_status": "pending",
        "payload_id": payload_id,
        "payload_sha256": payload_id,
        "payload_size": size,
        "minio_bucket": cfg.s3_bucket,
        "minio_key": cfg.key_for(payload_id),
        "payload_minio_path": cfg.uri_for(payload_id),
    }
    return (json.dumps(item, separators=(",", ":")) + "\n").encode("utf-8")


def alert_record(module, cfg, event_id: str, payload_id: str, size: int):
    return module.AlertRecord(
        event_id=event_id,
        payload_id=payload_id,
        payload_size=size,
        minio_bucket=cfg.s3_bucket,
        minio_key=cfg.key_for(payload_id),
        payload_minio_path=cfg.uri_for(payload_id),
    )


class FakeBody:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def read(self, amount: int | None = None) -> bytes:
        if amount is None:
            chunk = self._data[self._pos:]
            self._pos = len(self._data)
            return chunk
        chunk = self._data[self._pos:self._pos + amount]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        return None


class FakeS3:
    """In-memory S3 double; only external I/O is faked, not uploader logic."""

    def __init__(self, transient_payload_ids=()) -> None:
        self.objects: dict[str, tuple[bytes, dict]] = {}
        self.transient = set(transient_payload_ids)
        self.put_calls: list[str] = []

    def _payload_id(self, key: str) -> str:
        return key.rsplit("/", 1)[-1]

    def _maybe_fail(self, key: str) -> None:
        if self._payload_id(key) in self.transient:
            raise ClientError(
                {
                    "Error": {
                        "Code": "ServiceUnavailable",
                        "Message": "injected transient failure",
                    },
                    "ResponseMetadata": {"HTTPStatusCode": 503},
                },
                "PutObject",
            )

    def head_object(self, Bucket: str, Key: str):  # noqa: N803 - boto3 signature
        del Bucket
        if Key not in self.objects:
            raise ClientError(
                {
                    "Error": {"Code": "404", "Message": "not found"},
                    "ResponseMetadata": {"HTTPStatusCode": 404},
                },
                "HeadObject",
            )
        data, metadata = self.objects[Key]
        return {
            "ContentLength": len(data),
            "Metadata": metadata,
        }

    def put_object(self, Bucket: str, Key: str, Body, ContentLength: int,
                   ContentType: str, Metadata: dict):  # noqa: N803
        del Bucket, ContentType
        self._maybe_fail(Key)
        data = Body.read()
        if len(data) != ContentLength:
            fail(f"fake S3 received {len(data)} bytes but ContentLength={ContentLength}")
        self.objects[Key] = (data, dict(Metadata or {}))
        self.put_calls.append(Key)
        return {}

    def get_object(self, Bucket: str, Key: str):  # noqa: N803
        del Bucket
        if Key not in self.objects:
            raise ClientError(
                {
                    "Error": {"Code": "NoSuchKey", "Message": "not found"},
                    "ResponseMetadata": {"HTTPStatusCode": 404},
                },
                "GetObject",
            )
        data, _metadata = self.objects[Key]
        return {"Body": FakeBody(data)}


def new_runtime(module, base: str, **overrides):
    cfg = make_config(module, base, **overrides)
    state = module.StateStore(cfg.state_path, cfg)
    failures = module.FailureLog(cfg.failures_path, cfg)
    return cfg, state, failures


def test_bounded_set(module, base: str) -> None:
    del base
    bounded = module.BoundedSet(3)
    for item in ("a", "b", "c", "d"):
        bounded.add(item)
    if len(bounded) != 3:
        fail(f"BoundedSet(3) length is {len(bounded)}, expected 3")
    if "a" in bounded:
        fail("BoundedSet did not evict the oldest entry at its bound")
    for item in ("b", "c", "d"):
        if item not in bounded:
            fail(f"BoundedSet lost recently added entry {item}")
    print("bounded set: oldest-first eviction at the configured bound")


def test_queue_limits(module, base: str) -> None:
    work = subdir(base, "queue-limits")
    cfg = make_config(module, work, max_pending_jobs=2, max_queued_events=3)
    pending: OrderedDict = OrderedDict()
    queued: set[str] = set()
    payload_a = sha_for("queue-a")
    payload_b = sha_for("queue-b")
    payload_c = sha_for("queue-c")

    def rec(event_id, payload_id):
        return alert_record(module, cfg, event_id, payload_id, 16)

    if not module._queue_alert(cfg, pending, queued, rec("a-1", payload_a)):
        fail("first alert was rejected below the queue bounds")
    if not module._queue_alert(cfg, pending, queued, rec("a-2", payload_a)):
        fail("a second event for an already pending payload was rejected")
    if not module._queue_alert(cfg, pending, queued, rec("b-1", payload_b)):
        fail("alert below UPLOAD_MAX_QUEUED_EVENTS was rejected")
    if module._queue_alert(cfg, pending, queued, rec("c-1", payload_c)):
        fail(
            "UPLOAD_MAX_QUEUED_EVENTS=3 accepted a fourth event; the queue is not bounded"
        )
    if len(queued) != 3 or len(pending) != 2:
        fail(f"queue bounds not enforced: queued={len(queued)} pending={len(pending)}")

    # The pending-job bound is independent: with room for events but no room for
    # a new payload, a new payload must be rejected while the existing job can
    # still accept another event.
    cfg2 = make_config(module, work, max_pending_jobs=1, max_queued_events=100)
    pending2: OrderedDict = OrderedDict()
    queued2: set[str] = set()
    if not module._queue_alert(cfg2, pending2, queued2, rec("a-1", payload_a)):
        fail("first job was rejected below UPLOAD_MAX_PENDING_JOBS")
    if not module._queue_alert(cfg2, pending2, queued2, rec("a-2", payload_a)):
        fail("existing job could not accept another event below the event bound")
    if module._queue_alert(cfg2, pending2, queued2, rec("b-1", payload_b)):
        fail(
            "UPLOAD_MAX_PENDING_JOBS=1 accepted a second payload; the pending job set "
            "is unbounded"
        )
    print("queue limits: pending-job and queued-event bounds reject before growing")


def test_scanner_backpressure(module, base: str) -> None:
    work = subdir(base, "scanner-backpressure")
    cfg = make_config(module, work, max_pending_jobs=1, max_queued_events=2)
    _, state, failures = new_runtime(
        module, work, max_pending_jobs=1, max_queued_events=2
    )
    payload_a = write_payload(cfg, b"queue-backpressure-a")
    payload_b = write_payload(cfg, b"queue-backpressure-b")
    payload_c = write_payload(cfg, b"queue-backpressure-c")
    lines = [
        alert_line(cfg, "event-a1", payload_a, len(b"queue-backpressure-a")),
        alert_line(cfg, "event-a2", payload_a, len(b"queue-backpressure-a")),
        alert_line(cfg, "event-b1", payload_b, len(b"queue-backpressure-b")),
        alert_line(cfg, "event-c1", payload_c, len(b"queue-backpressure-c")),
    ]
    with open(cfg.alerts_path, "wb") as handle:
        for line in lines:
            handle.write(line)
    offset_after_two = len(lines[0]) + len(lines[1])

    scanner = module.AlertScanner(cfg)
    pending: OrderedDict = OrderedDict()
    queued: set[str] = set()
    verified = module.BoundedSet(10)
    client = FakeS3()
    accepted, blocked = module._scan_alerts(
        cfg, client, state, failures, scanner, pending, queued, verified
    )
    if not accepted or not blocked:
        fail(f"expected accepted=True blocked=True, got accepted={accepted} blocked={blocked}")
    if scanner.offset != offset_after_two:
        fail(
            "scanner offset advanced past the rejected line: "
            f"expected {offset_after_two}, got {scanner.offset}"
        )
    if list(pending) != [payload_a] or queued != {"event-a1", "event-a2"}:
        fail(f"unexpected queued state: pending={list(pending)} queued={sorted(queued)}")

    # Free capacity by really processing the accepted job, then scan again.
    module._process_pending_job(
        cfg, client, state, failures, pending, queued, verified, scanner, payload_a
    )
    if pending:
        fail("successful job was not removed from the pending set")
    accepted2, blocked2 = module._scan_alerts(
        cfg, client, state, failures, scanner, pending, queued, verified
    )
    if not accepted2:
        fail("no alert was accepted after capacity was freed")
    if scanner.offset <= offset_after_two:
        fail("scanner did not resume at the previously rejected line")
    if payload_b not in pending:
        fail("the rejected line was skipped instead of being accepted after backpressure")
    if blocked2 and scanner.offset != offset_after_two + len(lines[2]):
        # With max_pending_jobs=1, line 4 must be the next blocked line.
        fail(
            "scanner stopped somewhere other than the next bounded line: "
            f"offset={scanner.offset}"
        )
    print(
        "scanner backpressure: offset kept on the rejected line, then resumed without "
        "loss"
    )


def test_fair_rotation(module, base: str) -> None:
    work = subdir(base, "fair-rotation")
    cfg = make_config(module, work, upload_max_attempts=0)
    _, state, failures = new_runtime(module, work, upload_max_attempts=0)
    payload_a = write_payload(cfg, b"fair-healthy-a")
    payload_b = write_payload(cfg, b"fair-transient-b")
    payload_c = write_payload(cfg, b"fair-healthy-c")
    pending: OrderedDict = OrderedDict()
    queued: set[str] = set()
    for payload_id, size in (
        (payload_a, len(b"fair-healthy-a")),
        (payload_b, len(b"fair-transient-b")),
        (payload_c, len(b"fair-healthy-c")),
    ):
        event_id = f"event-{payload_id[:8]}"
        if not module._queue_alert(
            cfg, pending, queued,
            alert_record(module, cfg, event_id, payload_id, size),
        ):
            fail("fair-rotation setup could not queue a job below the bounds")
    verified = module.BoundedSet(10)
    client = FakeS3(transient_payload_ids={payload_b})
    scanner = module.AlertScanner(cfg)

    # One sweep in insertion order: A and C succeed even though B fails.
    for payload_id in list(pending.keys()):
        module._process_pending_job(
            cfg, client, state, failures, pending, queued, verified, scanner, payload_id
        )

    if list(pending) != [payload_b]:
        fail(f"only the persistently failing job should remain, pending={list(pending)}")
    if state.has_uploaded_payload(payload_a) is False:
        fail("healthy payload A was not uploaded in the same sweep as the failing job")
    if state.has_uploaded_payload(payload_c) is False:
        fail("healthy payload C was not uploaded in the same sweep as the failing job")
    if state.has_uploaded_payload(payload_b):
        fail("transiently failing payload B was marked uploaded")
    job_b = pending[payload_b]
    if job_b.attempts != 1:
        fail(f"failing job attempts={job_b.attempts}, expected 1")
    if job_b.next_attempt <= time.monotonic():
        fail("failing job has no future retry deadline; the scheduler would spin")
    expected_queued = {f"event-{payload_b[:8]}"}
    if queued != expected_queued:
        fail(
            "successful jobs did not release their queued events, or the failing job "
            f"lost its event: queued={sorted(queued)} expected={sorted(expected_queued)}"
        )

    # Simulate the backoff elapsing and the transient condition clearing.
    job_b.next_attempt = 0.0
    client.transient.clear()
    module._process_pending_job(
        cfg, client, state, failures, pending, queued, verified, scanner, payload_b
    )
    if pending:
        fail("recovered job was not removed after a successful retry")
    if not state.has_uploaded_payload(payload_b):
        fail("recovered job was not marked uploaded")
    print("fair rotation: a persistently failing job did not starve healthy jobs")


def test_bounded_attempts(module, base: str) -> None:
    work = subdir(base, "bounded-attempts")
    cfg = make_config(module, work, upload_max_attempts=2)
    _, state, failures = new_runtime(module, work, upload_max_attempts=2)
    payload = write_payload(cfg, b"bounded-failure-payload")
    pending: OrderedDict = OrderedDict()
    queued: set[str] = set()
    module._queue_alert(
        cfg, pending, queued,
        alert_record(module, cfg, "event-bounded", payload, len(b"bounded-failure-payload")),
    )
    verified = module.BoundedSet(10)
    client = FakeS3(transient_payload_ids={payload})
    scanner = module.AlertScanner(cfg)
    module._process_pending_job(
        cfg, client, state, failures, pending, queued, verified, scanner, payload
    )
    if pending[payload].attempts != 1:
        fail("first transient attempt was not recorded")
    pending[payload].next_attempt = 0.0
    module._process_pending_job(
        cfg, client, state, failures, pending, queued, verified, scanner, payload
    )
    if pending:
        fail("job still pending after reaching UPLOAD_MAX_ATTEMPTS")
    if state.has_uploaded_payload(payload):
        fail("a permanently failing payload was marked uploaded")
    failures_rows = []
    with open(cfg.failures_path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                failures_rows.append(json.loads(line))
    if not any(row.get("state") == "failed" for row in failures_rows):
        fail("bounded retry never recorded an explicit failed state")
    print("bounded attempts: transient failure ends in an explicit failed state")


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
        fail("cannot import the uploader module under test")

    run("BoundedSet bound", lambda: test_bounded_set(module, args.workdir))
    run("queue bounds", lambda: test_queue_limits(module, args.workdir))
    run("scanner backpressure", lambda: test_scanner_backpressure(module, args.workdir))
    run("fair rotation", lambda: test_fair_rotation(module, args.workdir))
    run("bounded attempts", lambda: test_bounded_attempts(module, args.workdir))
    print("uploader queues: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
