#!/usr/bin/env python3
"""nsmBit Suricata payload uploader sidecar.

Watches the Suricata spool written by the native alert plugin and uploads the
content-addressed payload objects to S3/MinIO:

    <SPOOL_DIR>/alerts.jsonl          append-only alert index (read-only)
    <SPOOL_DIR>/payloads/<sha256>     current-packet application payloads
    <STATE_DIR>/scanner.offset        durable, line-aligned resume offset

For every alert with upload_status=pending it verifies the local object size
and SHA-256, uploads it to ``s3://<S3_BUCKET>/<S3_PREFIX>/<sha256>``, verifies
the object with HEAD (size and the sha256 metadata written on upload), and only
then appends an ``uploaded`` state row to ``upload_state.jsonl``.  The alert
file itself is never modified.

Failure behaviour:
  * MinIO/S3 unavailable: the object stays pending, local data is kept and the
    upload is retried with exponential backoff (UPLOAD_MAX_ATTEMPTS=0 means
    retry forever).
  * Wrong credentials: a failed state row and failures.log entry are written
    explicitly; retries continue so fixing credentials recovers without data
    loss.  Secrets never appear in logs.
  * Corrupt/missing local payload: explicit failed state row, never uploaded.
  * CHECK_REMOTE=true makes restarts and duplicate alerts idempotent by HEADing
    the content-addressed object before uploading.
  * CHECK_REMOTE=false with DELETE_AFTER_UPLOAD=true is rejected at startup
    (ConfigError): the combination would silently allow re-uploads on restart,
    so it is never accepted.
  * State index bounds: upload_state.jsonl stays append-only; in-memory index
    membership and tail scans are bounded by UPLOAD_STATE_BUFFER and
    UPLOAD_STATE_SCAN_WINDOW, and failures.log is bounded by
    FAILURES_MAX_BYTES with rotation keeping the last
    FAILURES_ROTATED_FILES distinct rotated files (one increasing suffix per
    rotation, so history is never overwritten).
  * Queue bounds: pending payload jobs, queued alert events and the verified
    payload cache are bounded by UPLOAD_MAX_PENDING_JOBS,
    UPLOAD_MAX_QUEUED_EVENTS and UPLOAD_VERIFIED_BUFFER.  When adding a new
    alert would exceed either queue bound, scanning stops at that line and the
    in-memory scanner offset is kept there, so backpressure never loses the
    alert or grows memory with the backlog.  Pending jobs are retried in a fair
    rotation with per-job exponential backoff; one payload that keeps failing
    transiently cannot starve the other jobs.
  * Restart resume: the scanner offset is persisted to
    STATE_DIR/scanner.offset (temp file + fsync + rename + directory fsync).
    It only advances over a contiguous prefix of lines whose work is durably
    terminal, so an alert accepted into an in-memory job but not yet uploaded
    is not skipped: after a restart the reader resumes at the earliest
    un-finished line and replays it.  Resuming is accepted only when the
    persisted path, inode and device still match alerts.jsonl and the offset
    is within its size; a replaced/shrunk/unreadable file or offset resets to
    0 with an explicit log (never silently).  A failure to persist the offset
    raises StateWriteError and the uploader exits non-zero; it never silently
    skips the accepted line.  upload_state.jsonl remains append-only; events
    already recorded as uploaded in the bounded state index are skipped
    without appending a duplicate uploaded row.  Spool/state retention is a
    deployment responsibility (see README); the uploader does not delete or
    rotate alerts.jsonl/upload_state.jsonl.
  * remote content verification: uploaded requires HEAD success with a
    sha256 metadata equal to the local payload digest. A missing or
    mismatched sha256 is re-GET-computed and compared before marking uploaded;
    only on a real content match does uploaded proceed.
  * A missing bucket (NoSuchBucket) is treated as transient so the uploader
    recovers automatically when MinIO finishes starting and the bucket is
    created.  A permanently wrong bucket name therefore retries until
    UPLOAD_MAX_ATTEMPTS (0 = forever); this is the deliberate trade-off that
    makes "MinIO comes back, evidence catches up" true without operator action.

Environment:
  S3_ENDPOINT              required, e.g. http://minio:9000
  S3_BUCKET                default nsmbit-alerts (must match the engine)
  S3_PREFIX                default suricata (must match the engine)
  S3_ACCESS_KEY            required (Secret)
  S3_SECRET_KEY            required (Secret)
  S3_REGION                default us-east-1
  S3_SECURE                default true (used when endpoint has no scheme)
  S3_VERIFY                default true
  S3_CA_BUNDLE             optional CA bundle path
  SPOOL_DIR                default /var/lib/suricata/spool (read-only)
  STATE_DIR                default /var/lib/suricata/state (read-write)
  CHECK_REMOTE             default true
  DELETE_AFTER_UPLOAD      default false
  UPLOAD_MAX_ATTEMPTS      default 0 (0 = retry forever)
  POLL_INTERVAL            default 5 (seconds)
  UPLOAD_BASE_BACKOFF      default 1 (seconds)
  UPLOAD_MAX_BACKOFF       default 60 (seconds)
  UPLOAD_STATE_BUFFER      default 1000 (in-memory state index bound)
  UPLOAD_STATE_SCAN_WINDOW default 1048576 (in-memory index scan bound)
  UPLOAD_MAX_PENDING_JOBS  default 1000 (distinct pending payload jobs)
  UPLOAD_MAX_QUEUED_EVENTS default 10000 (alert events held across all jobs)
  UPLOAD_VERIFIED_BUFFER   default 1000 (verified remote payload ids cached)
  FAILURES_MAX_BYTES       default 10485760 (failures.log bounded size)
  FAILURES_ROTATED_FILES   default 5 (rotated failures.log files retained)
  LOG_LEVEL                default INFO
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import re
import signal
import sys
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    HTTPClientError,
    ReadTimeoutError,
)

LOG = logging.getLogger("nsmbit-suricata-uploader")

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
BUCKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,254}$")
AUTH_CODES = {
    "AccessDenied",
    "AccountProblem",
    "AllAccessDisabled",
    "AuthorizationHeaderMalformed",
    "ExpiredToken",
    "InvalidAccessKeyId",
    "InvalidToken",
    "SignatureDoesNotMatch",
}
TRANSIENT_CODES = {
    "InternalError",
    "RequestTimeout",
    "RequestTimeTooSkewed",
    "ServiceUnavailable",
    "SlowDown",
    "Throttling",
    "TooManyRequests",
}


class ConfigError(Exception):
    """Unusable configuration.  Messages must never contain secret values."""


class TransientError(Exception):
    """Retryable upload/verify failure."""


class AuthError(Exception):
    """Credentials rejected; explicit failed state, keep retrying."""


class PermanentError(Exception):
    """Non-retryable problem for this object/event in this process."""


class StateWriteError(Exception):
    """State cannot be made durable; the sidecar must exit non-zero."""


_stop = False


def _handle_signal(signum: int, _frame: object) -> None:
    global _stop
    _stop = True
    LOG.info("signal %d received; stopping after the current record", signum)


def _env(name: str, default: Optional[str] = None) -> Optional[str]:
    value = os.environ.get(name)
    if value is None:
        return default
    return value


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be a boolean")


def _env_path(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None:
        raw = default
    if not raw.strip():
        raise ConfigError(f"{name} must not be empty")
    if not raw.startswith("/"):
        raise ConfigError(f"{name} must be an absolute path")
    return os.path.abspath(raw)


def _normalize_prefix(raw: str) -> str:
    value = raw.strip("/")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in value):
        raise ConfigError("S3_PREFIX contains whitespace or control characters")
    if len(value) > 500:
        raise ConfigError("S3_PREFIX is too long")
    return value


def _validate_bucket(bucket: str) -> str:
    if not BUCKET_RE.match(bucket):
        raise ConfigError("S3_BUCKET is not a valid bucket name")
    return bucket


def _normalize_endpoint(raw: str, secure: bool) -> str:
    endpoint = raw.strip()
    if "://" not in endpoint:
        endpoint = ("https://" if secure else "http://") + endpoint
    parts = urlsplit(endpoint)
    if parts.scheme not in {"http", "https"}:
        raise ConfigError("S3_ENDPOINT must use http or https")
    if parts.username or parts.password:
        raise ConfigError("S3_ENDPOINT must not embed credentials")
    if not parts.hostname:
        raise ConfigError("S3_ENDPOINT has no host")
    return endpoint


def _safe_endpoint(endpoint: str) -> str:
    parts = urlsplit(endpoint)
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


@dataclass
class Config:
    s3_endpoint: str
    s3_bucket: str
    s3_prefix: str
    s3_access_key: str
    s3_secret_key: str
    s3_region: str
    s3_secure: bool
    s3_verify: object
    spool_dir: str
    state_dir: str
    check_remote: bool
    delete_after_upload: bool
    upload_max_attempts: int
    poll_interval: int
    upload_base_backoff: float
    upload_max_backoff: float
    # State index bounds (the state file itself stays append-only and durable;
    # these bounds only cap in-memory membership and tail scans).
    state_buffer: int
    state_scan_window: int
    failures_max_bytes: int
    failures_rotated_files: int
    # Queue bounds.  Defaults keep Config constructible from tests/embedders
    # that only pass the original fields.
    max_pending_jobs: int = 1000
    max_queued_events: int = 10000
    verified_buffer: int = 1000

    @property
    def payload_dir(self) -> str:
        return os.path.join(self.spool_dir, "payloads")

    @property
    def alerts_path(self) -> str:
        return os.path.join(self.spool_dir, "alerts.jsonl")

    @property
    def state_path(self) -> str:
        return os.path.join(self.state_dir, "upload_state.jsonl")

    @property
    def failures_path(self) -> str:
        return os.path.join(self.state_dir, "failures.log")

    @property
    def scanner_offset_path(self) -> str:
        return os.path.join(self.state_dir, "scanner.offset")

    def key_for(self, payload_id: str) -> str:
        return f"{self.s3_prefix}/{payload_id}" if self.s3_prefix else payload_id

    def uri_for(self, payload_id: str) -> str:
        return f"s3://{self.s3_bucket}/{self.key_for(payload_id)}"

    @classmethod
    def from_env(cls) -> "Config":
        endpoint_raw = _env("S3_ENDPOINT")
        if not endpoint_raw:
            raise ConfigError("S3_ENDPOINT is required")
        secure = _env_bool("S3_SECURE", True)
        endpoint = _normalize_endpoint(endpoint_raw, secure)

        access_key = _env("S3_ACCESS_KEY")
        secret_key = _env("S3_SECRET_KEY")
        if not access_key or not secret_key:
            raise ConfigError("S3_ACCESS_KEY and S3_SECRET_KEY are required")

        spool_dir = _env_path("SPOOL_DIR", "/var/lib/suricata/spool")
        state_dir = _env_path("STATE_DIR", "/var/lib/suricata/state")

        verify: object = _env_bool("S3_VERIFY", True)
        ca_bundle = _env("S3_CA_BUNDLE")
        if ca_bundle:
            if not os.path.isfile(ca_bundle):
                raise ConfigError("S3_CA_BUNDLE does not exist or is not a file")
            verify = ca_bundle

        max_attempts = _env_int("UPLOAD_MAX_ATTEMPTS", 0)
        if max_attempts < 0:
            raise ConfigError("UPLOAD_MAX_ATTEMPTS must be >= 0")
        poll_interval = _env_int("POLL_INTERVAL", 5)
        if poll_interval < 1:
            raise ConfigError("POLL_INTERVAL must be >= 1")
        base_backoff = float(_env_int("UPLOAD_BASE_BACKOFF", 1))
        max_backoff = float(_env_int("UPLOAD_MAX_BACKOFF", 60))
        if base_backoff <= 0 or max_backoff < base_backoff:
            raise ConfigError("UPLOAD_BASE_BACKOFF must be > 0 and <= UPLOAD_MAX_BACKOFF")

        # Bounded state index bounds.
        state_buffer = _env_int("UPLOAD_STATE_BUFFER", 1000)
        if state_buffer <= 0:
            raise ConfigError("UPLOAD_STATE_BUFFER must be positive")
        state_scan_window = _env_int("UPLOAD_STATE_SCAN_WINDOW", 1 << 20)
        if state_scan_window < 4096:
            raise ConfigError("UPLOAD_STATE_SCAN_WINDOW must be >= 4096")
        failures_max_bytes = _env_int("FAILURES_MAX_BYTES", 10 * 1024 * 1024)
        if failures_max_bytes <= 0:
            raise ConfigError("FAILURES_MAX_BYTES must be positive")
        failures_rotated = _env_int("FAILURES_ROTATED_FILES", 5)
        if failures_rotated <= 0:
            raise ConfigError("FAILURES_ROTATED_FILES must be positive")

        # Queue bounds.  These cap what the run loop may hold in memory; they
        # are not disk retention settings.
        max_pending_jobs = _env_int("UPLOAD_MAX_PENDING_JOBS", 1000)
        if max_pending_jobs <= 0:
            raise ConfigError("UPLOAD_MAX_PENDING_JOBS must be positive")
        max_queued_events = _env_int("UPLOAD_MAX_QUEUED_EVENTS", 10000)
        if max_queued_events <= 0:
            raise ConfigError("UPLOAD_MAX_QUEUED_EVENTS must be positive")
        verified_buffer = _env_int("UPLOAD_VERIFIED_BUFFER", 1000)
        if verified_buffer <= 0:
            raise ConfigError("UPLOAD_VERIFIED_BUFFER must be positive")

        check_remote = _env_bool("CHECK_REMOTE", True)
        delete_after_upload = _env_bool("DELETE_AFTER_UPLOAD", False)
        # Combination check: with remote checks disabled and local objects
        # deleted after upload, a restart could not prove an object already
        # exists and would silently re-upload it (losing versioning/overwrite
        # guarantees).  Reject it at startup instead of degrading.
        if not check_remote and delete_after_upload:
            raise ConfigError(
                "CHECK_REMOTE=false with DELETE_AFTER_UPLOAD=true is not allowed: the "
                "idempotency guarantee would silently depend on object retention; "
                "set CHECK_REMOTE=true or leave DELETE_AFTER_UPLOAD=false"
            )

        return cls(
            s3_endpoint=endpoint,
            s3_bucket=_validate_bucket(_env("S3_BUCKET", "nsmbit-alerts") or ""),
            s3_prefix=_normalize_prefix(_env("S3_PREFIX", "suricata") or ""),
            s3_access_key=access_key,
            s3_secret_key=secret_key,
            s3_region=_env("S3_REGION", "us-east-1") or "us-east-1",
            s3_secure=secure,
            s3_verify=verify,
            spool_dir=spool_dir,
            state_dir=state_dir,
            check_remote=check_remote,
            delete_after_upload=delete_after_upload,
            upload_max_attempts=max_attempts,
            poll_interval=poll_interval,
            upload_base_backoff=base_backoff,
            upload_max_backoff=max_backoff,
            state_buffer=state_buffer,
            state_scan_window=state_scan_window,
            failures_max_bytes=failures_max_bytes,
            failures_rotated_files=failures_rotated,
            max_pending_jobs=max_pending_jobs,
            max_queued_events=max_queued_events,
            verified_buffer=verified_buffer,
        )


def _sanitize(cfg: Config, exc: BaseException) -> str:
    message = f"{type(exc).__name__}: {exc}"
    message = re.sub(r"//[^/@\s]+@", "//[redacted]@", message)
    for secret in (cfg.s3_access_key, cfg.s3_secret_key):
        if secret:
            message = message.replace(secret, "[redacted]")
    return message[:500]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class FailureLog:
    """Append-only, fsynced failure log with bounded size and rotation.

    Records are appended and fsynced.  Once the configured maximum size is
    exceeded, the current log is closed, renamed to a rotated failure file
    (failures.log.rotated-<n>) and a fresh bounded log is opened at the active
    path.  Older rotated files beyond FAILURES_ROTATED_FILES are removed; the
    latest FAILURES_ROTATED_FILES are retained so failure evidence stays
    bounded on disk while never being silently dropped in the active log.
    Only sanitized error messages are written here; secrets never appear.
    """

    def __init__(self, path: str, cfg: "Config") -> None:
        self.cfg = cfg
        self.path = path
        self.fd: Optional[int] = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o640
        )
        existing = self._existing_rotated_files()
        self._rotation_counter = existing[-1][0] + 1 if existing else 0
        self._rotated_files: list[str] = [rotated for _index, rotated in existing]
        # A previous run may have left more rotated files than the configured
        # bound (for example after the bound was lowered); prune on startup so
        # the on-disk evidence is bounded from the first rotation onwards.
        self._prune_rotated()

    def _existing_rotated_files(self) -> list[tuple[int, str]]:
        """Return (index, path) for existing rotated logs, oldest first."""
        directory = os.path.dirname(self.path) or "."
        prefix = os.path.basename(self.path) + ".rotated-"
        try:
            entries = os.listdir(directory)
        except OSError as exc:
            raise StateWriteError(
                f"cannot list failures log directory {directory}: {exc}"
            ) from exc
        found: list[tuple[int, str]] = []
        for name in entries:
            if not name.startswith(prefix):
                continue
            suffix = name[len(prefix):]
            if not suffix.isdigit():
                continue
            found.append((int(suffix), os.path.join(directory, name)))
        found.sort(key=lambda item: item[0])
        return found

    def _prune_rotated(self) -> None:
        while len(self._rotated_files) > self.cfg.failures_rotated_files:
            oldest = self._rotated_files.pop(0)
            try:
                os.unlink(oldest)
            except FileNotFoundError:
                LOG.warning("rotated failure file %s already gone", oldest)
            except OSError as exc:
                LOG.warning("cannot remove rotated failure file %s: %s", oldest, exc)

    def _write(self, line: bytes) -> None:
        _write_all(self.fd, line)
        os.fsync(self.fd)

    def record(self, event_id: Optional[str], payload_id: Optional[str], state: str,
               error: str) -> None:
        entry = {
            "ts": _utc_now(),
            "event_id": event_id,
            "payload_id": payload_id,
            "state": state,
            "error": error,
        }
        line = (json.dumps(entry, separators=(",", ":")) + "\n").encode()
        try:
            size = os.path.getsize(self.path)
        except OSError:
            size = 0
        if size + len(line) > self.cfg.failures_max_bytes:
            self._rotate()
        self._write(line)

    def _rotate(self) -> None:
        """Close the active log, rotate it to a fresh distinct path, retain the
        latest FAILURES_ROTATED_FILES rotated files.

        Every rotation uses a monotonically increasing suffix, so a second
        rotation never renames onto (and silently overwrites) an existing
        historical file.  Only the oldest rotated files beyond the configured
        bound are removed.
        """
        if self.fd is not None:
            try:
                os.fsync(self.fd)
            except OSError as exc:
                try:
                    os.close(self.fd)
                except OSError as close_exc:
                    LOG.warning("cannot close failures log %s: %s", self.path, close_exc)
                self.fd = None
                raise StateWriteError(f"cannot fsync failures log {self.path}: {exc}") from exc
            try:
                os.close(self.fd)
            except OSError as exc:
                self.fd = None
                raise StateWriteError(f"cannot close failures log {self.path}: {exc}") from exc
            self.fd = None

        rotated = f"{self.path}.rotated-{self._rotation_counter:05d}"
        self._rotation_counter += 1
        try:
            os.rename(self.path, rotated)
        except OSError as exc:
            raise StateWriteError(f"cannot rotate failures log {self.path}: {exc}") from exc
        self._rotated_files.append(rotated)
        self._prune_rotated()
        # Reopen the active path as a fresh bounded log.
        self.fd = os.open(
            self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o640
        )
        LOG.info("failures.log rotated to %s (bounded at %d bytes); retained %d rotated file(s)",
                rotated, self.cfg.failures_max_bytes, len(self._rotated_files))

    def close(self) -> None:
        fd = self.fd
        if fd is None:
            return
        self.fd = None
        try:
            os.fsync(fd)
        except OSError as exc:
            try:
                os.close(fd)
            except OSError as close_exc:
                LOG.warning("cannot close failures log %s: %s", self.path, close_exc)
            raise StateWriteError(f"cannot fsync failures log {self.path}: {exc}") from exc
        try:
            os.close(fd)
        except OSError as exc:
            raise StateWriteError(f"cannot close failures log {self.path}: {exc}") from exc


def _read_at(fd: int, offset: int, length: int) -> bytes:
    """Read exactly up to ``length`` bytes at ``offset`` using pread."""
    chunks: list[bytes] = []
    remaining = length
    position = offset
    while remaining > 0:
        chunk = os.pread(fd, remaining, position)
        if not chunk:
            break
        chunks.append(chunk)
        position += len(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _last_complete_offset(fd: int, size: int, block: int = 65536) -> Optional[int]:
    """Return the offset just past the last newline, scanning backwards from EOF.

    Returns 0 when the file contains no newline at all (it holds only a partial
    line).  This never relies on a read window, so a large state file cannot
    cause the tail cleanup to delete complete history before the window.
    """
    end = size
    while end > 0:
        start = max(0, end - block)
        chunk = _read_at(fd, start, end - start)
        if len(chunk) != end - start:
            raise StateWriteError(
                f"short read while scanning state file tail (wanted {end - start} bytes, "
                f"got {len(chunk)})"
            )
        index = chunk.rfind(b"\n")
        if index != -1:
            return start + index + 1
        end = start
    return 0


def _truncate_state_file(path: str, length: int) -> None:
    """Truncate the state file in place to ``length`` and fsync it."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
    except OSError as exc:
        raise StateWriteError(f"cannot open state file {path} for truncation: {exc}") from exc
    try:
        os.ftruncate(fd, length)
        os.fsync(fd)
    except OSError as exc:
        try:
            os.close(fd)
        except OSError as close_exc:
            LOG.warning("cannot close state file %s: %s", path, close_exc)
        raise StateWriteError(f"cannot truncate state file {path}: {exc}") from exc
    try:
        os.close(fd)
    except OSError as exc:
        raise StateWriteError(f"cannot close state file {path}: {exc}") from exc


class StateStore:
    """Append-only durable state plus bounded in-memory index.

    The state file itself is append-only and fsynced.  In-memory membership
    sets are bounded so a burst of alerts cannot exhaust memory; records are
    only replayed in bounded tail scans.  Failed records are allowed to be
    appended; they are not modified retroactively and do not make an event
    appear uploaded.
    """

    def __init__(self, path: str, cfg: "Config") -> None:
        self.path = path
        self.cfg = cfg
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o640)
        # Initialize the bounded membership sets *before* replaying the state
        # file: _load() populates them and must never see an unset attribute.
        self.uploaded_events: "deque[str]" = deque(maxlen=cfg.state_buffer)
        self.uploaded_payloads: "deque[str]" = deque(maxlen=cfg.state_buffer)
        self._load()

    def _load(self) -> None:
        # Step 1: remove only a genuinely partial trailing line.  The last
        # newline is located by scanning backwards from EOF, never from a
        # window-relative offset, so complete history before the scan window
        # is preserved.
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise StateWriteError(f"cannot read state file {self.path}: {exc}") from exc
        try:
            size = os.fstat(fd).st_size
            if size <= 0:
                return
            last_complete = _last_complete_offset(fd, size)
        except OSError as exc:
            raise StateWriteError(f"cannot inspect state file {self.path}: {exc}") from exc
        finally:
            try:
                os.close(fd)
            except OSError as exc:
                LOG.warning("cannot close state file %s after reading: %s", self.path, exc)

        if last_complete == 0:
            LOG.warning("state file %s contains no complete line; removing the partial tail",
                        self.path)
            _truncate_state_file(self.path, 0)
            return
        if last_complete < size:
            LOG.warning(
                "state file %s has a partial trailing line; truncating %d trailing byte(s)",
                self.path, size - last_complete,
            )
            _truncate_state_file(self.path, last_complete)

        # Step 2: replay only the bounded tail window of complete lines.  The
        # window may start mid-line, so the first fragment is dropped; every
        # remaining line is complete because the file was cleaned above.
        window = self.cfg.state_scan_window
        try:
            with open(self.path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                start = max(0, size - window)
                fh.seek(start)
                data = fh.read()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise StateWriteError(f"cannot read state file {self.path}: {exc}") from exc

        if start > 0:
            first_newline = data.find(b"\n")
            if first_newline == -1:
                return
            data = data[first_newline + 1:]

        for lineno, raw in enumerate(data.splitlines(), start=1):
            if not raw.strip():
                continue
            try:
                item = json.loads(raw)
            except json.JSONDecodeError:
                LOG.error("state file %s line %d is not valid JSON; ignoring", self.path, lineno)
                continue
            if item.get("state") != "uploaded":
                continue
            event_id = item.get("event_id")
            payload_id = item.get("payload_id")
            if isinstance(event_id, str):
                self.uploaded_events.append(event_id)
            if isinstance(payload_id, str) and SHA256_RE.match(payload_id):
                self.uploaded_payloads.append(payload_id)

    def has_uploaded(self, event_id: str) -> bool:
        """Bounded check: only scan the bounded in-memory deque."""
        for item in self.uploaded_events:
            if item == event_id:
                return True
        return False

    def has_uploaded_payload(self, payload_id: str) -> bool:
        for item in self.uploaded_payloads:
            if item == payload_id:
                return True
        return False

    def record(self, event_id: str, payload_id: str, state: str, size: int, digest: str,
               attempts: int, error: Optional[str]) -> None:
        entry = {
            "event_id": event_id,
            "payload_id": payload_id,
            "state": state,
            "bytes": size,
            "sha256": digest,
            "attempts": attempts,
            "last_error_ts": int(time.time()) if error else None,
        }
        if error:
            entry["upload_error"] = error
        line = (json.dumps(entry, separators=(",", ":")) + "\n").encode()
        try:
            _write_all(self.fd, line)
            os.fsync(self.fd)
        except OSError as exc:
            raise StateWriteError(f"cannot persist state row to {self.path}: {exc}") from exc
        if state == "uploaded":
            self.uploaded_events.append(event_id)
            self.uploaded_payloads.append(payload_id)

    def close(self) -> None:
        os.close(self.fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written == 0:
            raise OSError("short write")
        view = view[written:]


def _fsync_dir(path: str) -> None:
    """Fsync a directory so a rename into it is durable across power loss."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class AlertScanner:
    """Incremental reader for append-only alerts.jsonl with a durable offset.

    ``scan()`` yields ``(line, end_offset)`` and does not advance anything
    itself.  The caller reports every consumed line through one of:

      * ``commit_done(end_offset)`` -- the line needs no further work (already
        uploaded, duplicate, no payload, unusable) or its terminal state row
        has just been fsynced;
      * ``commit_deferred(end_offset)`` -- the line was accepted into an
        in-memory upload job whose durable state row does not exist yet;
      * ``complete_deferred(end_offset)`` -- a previously deferred line reached
        a durably recorded terminal state (uploaded or final failed).

    The persisted offset never passes a line that is not durably complete:
    while any deferred line exists the durable offset stays at the start of
    the earliest one, so a restart replays accepted-but-not-uploaded alerts
    instead of losing them.  When no deferred line remains, the durable offset
    moves to the current read position, which turns a restart into a no-op for
    already-processed history.

    The offset file is a single small JSON line:

        {"version":1,"alerts_path":"...","inode":N,"device":N,
         "offset":N,"updated_ts":"..."}

    It is replaced atomically (same-directory temp file, fsync, rename,
    directory fsync).  A failure to write it raises StateWriteError: the
    uploader never silently skips a line it accepted.
    """

    OFFSET_VERSION = 1

    def __init__(self, cfg: "Config") -> None:
        self.cfg = cfg
        self.path = cfg.alerts_path
        self.offset = 0
        # Last offset that is known to be durable on disk.  Never advances past
        # the start of an un-finished (deferred) alert line.
        self.durable_offset = 0
        self.inode: Optional[int] = None
        self.device: Optional[int] = None
        # end_offset -> start_offset for alert lines accepted into upload jobs
        # that have not reached a durable terminal state yet.  Insertion order
        # is scan order, so the first entry holds the earliest start offset.
        self._deferred: "OrderedDict[int, int]" = OrderedDict()
        self._load_offset()

    def _load_offset(self) -> None:
        path = self.cfg.scanner_offset_path
        try:
            with open(path, "rb") as fh:
                raw = fh.read(65536)
        except FileNotFoundError:
            LOG.info("no persisted scanner offset at %s; starting at 0", path)
            return
        except OSError as exc:
            LOG.warning("cannot read persisted scanner offset %s (%s); starting at 0",
                        path, exc)
            return
        try:
            item = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            LOG.warning("persisted scanner offset %s is not valid JSON (%s); starting at 0",
                        path, exc)
            return
        if not isinstance(item, dict):
            LOG.warning("persisted scanner offset %s is not a JSON object; starting at 0",
                        path)
            return
        if item.get("version") != self.OFFSET_VERSION:
            LOG.warning("persisted scanner offset %s has unsupported version %r; starting at 0",
                        path, item.get("version"))
            return
        stored_path = item.get("alerts_path")
        stored_inode = item.get("inode")
        stored_device = item.get("device")
        stored_offset = item.get("offset")
        if (not isinstance(stored_path, str)
                or not isinstance(stored_inode, int)
                or not isinstance(stored_device, int)
                or not isinstance(stored_offset, int)
                or stored_offset < 0):
            LOG.warning("persisted scanner offset %s lacks valid path/inode/device/offset; "
                        "starting at 0", path)
            return
        if stored_path != self.path:
            LOG.warning("persisted scanner offset is for %s, not %s; starting at 0",
                        stored_path, self.path)
            return
        try:
            stat = os.stat(self.path)
        except FileNotFoundError:
            LOG.warning("persisted scanner offset %d exists but %s is missing; starting at 0",
                        stored_offset, self.path)
            return
        except OSError as exc:
            LOG.warning("cannot stat %s to validate the persisted offset (%s); starting at 0",
                        self.path, exc)
            return
        if stat.st_ino != stored_inode or stat.st_dev != stored_device:
            LOG.warning(
                "alert file %s was replaced (inode/device %d/%d, persisted %d/%d); "
                "starting at 0", self.path, stat.st_ino, stat.st_dev,
                stored_inode, stored_device,
            )
            return
        if stored_offset > stat.st_size:
            LOG.warning("alert file %s shrank to %d bytes, below persisted offset %d; "
                        "starting at 0", self.path, stat.st_size, stored_offset)
            return
        if stored_offset > 0:
            try:
                with open(self.path, "rb") as fh:
                    fh.seek(stored_offset - 1)
                    preceding = fh.read(1)
            except OSError as exc:
                LOG.warning("cannot verify line alignment of persisted offset %d (%s); "
                            "starting at 0", stored_offset, exc)
                return
            if preceding != b"\n":
                LOG.warning("persisted offset %d is not line-aligned in %s; starting at 0",
                            stored_offset, self.path)
                return
        self.offset = stored_offset
        self.durable_offset = stored_offset
        self.inode = stat.st_ino
        self.device = stat.st_dev
        LOG.info("resuming alerts at persisted offset %d", stored_offset)

    def _reset_file(self) -> None:
        """Forget the current file identity and deferred tracking after a
        replacement/shrink.  Queued jobs still upload their payload; the new
        file is scanned from 0."""
        self.offset = 0
        self.durable_offset = 0
        self._deferred.clear()
        self.inode = None
        self.device = None

    def scan(self) -> Iterable[tuple[bytes, int]]:
        try:
            stat = os.stat(self.path)
        except FileNotFoundError:
            return
        except OSError as exc:
            LOG.warning("cannot stat alert file %s: %s", self.path, exc)
            return
        if self.inode is not None and stat.st_ino != self.inode:
            LOG.warning("alert file replaced/rotated; restarting from offset 0")
            self._reset_file()
        if self.device is not None and stat.st_dev != self.device:
            LOG.warning("alert file moved to another device; restarting from offset 0")
            self._reset_file()
        self.inode = stat.st_ino
        self.device = stat.st_dev
        if stat.st_size < self.offset:
            LOG.warning("alert file shrank; restarting from offset 0")
            self._reset_file()
            self.inode = stat.st_ino
            self.device = stat.st_dev
        with open(self.path, "rb") as fh:
            fh.seek(self.offset)
            while True:
                line = fh.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    # The plugin writes complete lines under a mutex and
                    # fsyncs them.  A line without '\n' is still being
                    # written; do not advance past it.
                    break
                yield line, fh.tell()

    def commit_done(self, end_offset: int) -> None:
        """Mark a read line as durably complete (no further work needed)."""
        if end_offset <= self.offset:
            return
        self.offset = end_offset
        self._persist_durable()

    def commit_deferred(self, end_offset: int) -> None:
        """Mark a read line as accepted into an in-memory upload job."""
        if end_offset <= self.offset:
            return
        start = self.offset
        self.offset = end_offset
        self._deferred[end_offset] = start
        # The durable offset stays at the start of this (and any earlier)
        # deferred line, so a restart replays it instead of skipping it.

    def complete_deferred(self, end_offset: int) -> None:
        """Mark a previously deferred line as durably terminal."""
        if self._deferred.pop(end_offset, None) is None:
            LOG.warning("durable completion reported for untracked alert offset %d",
                        end_offset)
            return
        self._persist_durable()

    def _persist_durable(self) -> None:
        if self._deferred:
            candidate = next(iter(self._deferred.values()))
        else:
            candidate = self.offset
        if candidate <= self.durable_offset:
            return
        self._write_offset(candidate)
        self.durable_offset = candidate

    def _write_offset(self, offset: int) -> None:
        inode = self.inode
        device = self.device
        if inode is None or device is None:
            try:
                stat = os.stat(self.path)
            except OSError as exc:
                raise StateWriteError(
                    f"cannot stat alert file {self.path} before persisting offset: {exc}"
                ) from exc
            inode, device = stat.st_ino, stat.st_dev
            self.inode, self.device = inode, device
        entry = {
            "version": self.OFFSET_VERSION,
            "alerts_path": self.path,
            "inode": inode,
            "device": device,
            "offset": offset,
            "updated_ts": _utc_now(),
        }
        data = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
        path = self.cfg.scanner_offset_path
        directory = os.path.dirname(path) or "."
        tmp = path + ".tmp"
        fd: Optional[int] = None
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o640)
            _write_all(fd, data)
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(tmp, path)
            _fsync_dir(directory)
        except OSError as exc:
            raise StateWriteError(
                f"cannot persist scanner offset to {path}: {exc}"
            ) from exc
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError as close_exc:
                    LOG.warning("cannot close scanner offset temp %s: %s", tmp, close_exc)
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            except OSError as exc:
                LOG.warning("cannot remove scanner offset temp %s: %s", tmp, exc)


@dataclass(frozen=True)
class AlertRecord:
    event_id: str
    payload_id: str
    payload_size: int
    minio_bucket: str
    minio_key: str
    payload_minio_path: str
    # End offset of this alert line in alerts.jsonl; used to mark the scanner
    # line durably complete once the event reaches a terminal state.
    end_offset: int = 0


@dataclass
class UploadJob:
    payload_id: str
    payload_size: int
    digest: str
    events: list[AlertRecord] = field(default_factory=list)
    attempts: int = 0
    auth_reported: bool = False
    # Monotonic time before which this job must not be retried.  Set after a
    # transient/auth failure so the fair scheduler can skip it without
    # blocking other jobs.
    next_attempt: float = 0.0


class BoundedSet:
    """Insertion-ordered membership set with a hard upper bound.

    Used for the per-process "remote payload already verified" cache so a
    long run cannot grow memory with every uploaded payload id.  Eviction is
    oldest-first; a later alert whose payload id was evicted is re-verified
    against remote HEAD (idempotent, content-addressed) instead of being
    trusted from an unbounded cache.
    """

    def __init__(self, maxlen: int) -> None:
        self.maxlen = maxlen
        self._items: "OrderedDict[str, None]" = OrderedDict()

    def add(self, item: str) -> None:
        if item in self._items:
            self._items.move_to_end(item)
            return
        self._items[item] = None
        while len(self._items) > self.maxlen:
            self._items.popitem(last=False)

    def __contains__(self, item: object) -> bool:
        return item in self._items

    def __len__(self) -> int:
        return len(self._items)


def _client_error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))


def _client_error_status(exc: ClientError) -> int:
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return int(status) if isinstance(status, int) else 0


def _classify_client_error(exc: ClientError) -> Exception:
    code = _client_error_code(exc)
    status = _client_error_status(exc)
    if code in AUTH_CODES or status in (401, 403):
        return AuthError(f"{code or 'HTTP ' + str(status)}")
    if code == "NoSuchBucket":
        # A bucket can legitimately be absent while MinIO is starting or the
        # bucket is created just after the uploader.  Treat it as recoverable
        # so evidence catches up once the bucket exists.  A genuinely wrong
        # bucket name keeps retrying (or ends in failed when
        # UPLOAD_MAX_ATTEMPTS is set); that trade-off is documented in the
        # README.
        return TransientError(f"{code or 'HTTP ' + str(status)}")
    if code in TRANSIENT_CODES or status >= 500 or status == 429 or status == 0:
        return TransientError(f"{code or 'HTTP ' + str(status)}")
    return TransientError(f"{code or 'HTTP ' + str(status)}")


def _head(client: object, cfg: Config, key: str) -> Optional[dict]:
    try:
        return client.head_object(Bucket=cfg.s3_bucket, Key=key)
    except ClientError as exc:
        code = _client_error_code(exc)
        if code in {"404", "NoSuchKey", "NotFound"} or _client_error_status(exc) == 404:
            return None
        raise _classify_client_error(exc) from exc
    except (BotoCoreError, HTTPClientError, EndpointConnectionError, ConnectTimeoutError,
            ReadTimeoutError) as exc:
        raise TransientError(str(exc)) from exc


def _remote_matches(head: dict, size: int, digest: str) -> bool:
    """Remote HEAD evidence must include the sha256 metadata and match.

    Only the object size alone is never accepted as uploaded evidence: the
    content-addressed key makes size collision a correctness/security risk,
    so the sha256 metadata written at PUT time must be present and equal.
    """
    if int(head.get("ContentLength", -1)) != size:
        return False
    metadata = head.get("Metadata") or {}
    remote_sha = str(metadata.get("sha256", "")).lower()
    if not remote_sha:
        return False
    return remote_sha == digest


def _remote_get(client: object, cfg: Config, key: str) -> bytes:
    """GET the object body for remote content comparison.

    boto3's ``get_object`` returns a mapping whose ``Body`` is a
    ``StreamingBody``; the response itself is not a context manager.  The
    stream is closed explicitly after reading.
    """
    try:
        response = client.get_object(Bucket=cfg.s3_bucket, Key=key)
    except ClientError as exc:
        raise _classify_client_error(exc) from exc
    except (BotoCoreError, HTTPClientError, EndpointConnectionError, ConnectTimeoutError,
            ReadTimeoutError) as exc:
        raise TransientError(str(exc)) from exc
    body = response["Body"]
    try:
        return body.read()
    except (BotoCoreError, HTTPClientError, EndpointConnectionError, ConnectTimeoutError,
            ReadTimeoutError) as exc:
        raise TransientError(str(exc)) from exc
    finally:
        body.close()


def _local_payload_path(cfg: Config, payload_id: str) -> str:
    """Single source of truth for the local spool object path.

    ``payload_id`` is the content's SHA-256 digest, never a filesystem path.
    The spooled object always lives at ``cfg.payload_dir/<payload_id>``; every
    reader of the local payload must construct the path through this helper so
    the digest can never be mistaken for a path.
    """
    return os.path.join(cfg.payload_dir, payload_id)


def _remote_content_matches(client: object, head: dict, key: str, cfg: Config,
                            payload_id: str, expected_size: int) -> bool:
    """Verify remote object content equals the local spool object.

    Used when the HEAD sha256 metadata is missing or disagrees with the local
    digest: GET the object and recompute its SHA-256 before accepting it as
    uploaded.  Size is still compared first to avoid a large transfer for a
    mismatched object.  Only on a real content match is the event marked
    uploaded; a mismatch is retried later and never marked uploaded.

    ``payload_id`` is the content digest; the local path is derived from
    ``cfg.payload_dir`` so callers never pass an id where a path is expected.
    """
    if int(head.get("ContentLength", -1)) != expected_size:
        return False
    local_path = _local_payload_path(cfg, payload_id)
    try:
        size, expected_sha = _sha256_file(local_path)
    except OSError as exc:
        raise PermanentError(
            f"cannot read local payload {local_path} for comparison: {exc}"
        ) from exc
    if size != expected_size:
        return False
    try:
        body = _remote_get(client, cfg, key)
    except TransientError as exc:
        # Remote read failure: cannot verify; leave pending and retry.
        LOG.error("remote content verification GET failed for %s: %s", key, exc)
        raise
    if len(body) != expected_size:
        return False
    actual = hashlib.sha256(body).hexdigest()
    return actual == expected_sha


def _sha256_file(path: str) -> tuple[int, str]:
    hasher = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            hasher.update(chunk)
    return size, hasher.hexdigest()


def _verify_local(cfg: Config, payload_id: str, expected_size: int) -> str:
    path = _local_payload_path(cfg, payload_id)
    if not os.path.isfile(path):
        raise PermanentError(f"local payload missing: {path}")
    try:
        size, digest = _sha256_file(path)
    except OSError as exc:
        raise PermanentError(f"local payload unreadable: {path}: {exc}") from exc
    if size != expected_size:
        raise PermanentError(f"local payload size mismatch: {size} != {expected_size}")
    if digest != payload_id:
        raise PermanentError("local payload sha256 mismatch")
    return path


def _put_object(client: object, cfg: Config, key: str, path: str, size: int, digest: str) -> None:
    try:
        with open(path, "rb") as fh:
            client.put_object(
                Bucket=cfg.s3_bucket,
                Key=key,
                Body=fh,
                ContentLength=size,
                ContentType="application/octet-stream",
                Metadata={"sha256": digest, "schema": "nsmbit-suricata-payload-v1"},
            )
    except OSError as exc:
        raise PermanentError(f"local payload disappeared before upload: {exc}") from exc
    except ClientError as exc:
        raise _classify_client_error(exc) from exc
    except (BotoCoreError, HTTPClientError, EndpointConnectionError, ConnectTimeoutError,
            ReadTimeoutError) as exc:
        raise TransientError(str(exc)) from exc


def _mark_uploaded(cfg: Config, state: StateStore, job: UploadJob) -> None:
    for event in job.events:
        # A restart or duplicate line can present an event that already has a
        # durable uploaded row.  Never append a second uploaded row for it.
        if state.has_uploaded(event.event_id):
            continue
        state.record(event.event_id, job.payload_id, "uploaded", job.payload_size, job.digest,
                     job.attempts, None)


def _mark_failed(cfg: Config, state: StateStore, failures: FailureLog, job: UploadJob,
                 error: str, permanent: bool) -> None:
    for event in job.events:
        # Do not append a failure after an event was already recorded uploaded.
        if state.has_uploaded(event.event_id):
            continue
        state.record(event.event_id, job.payload_id, "failed", job.payload_size, job.digest,
                     job.attempts, error)
        failures.record(event.event_id, job.payload_id, "failed", error)
    if permanent:
        LOG.error("payload %s failed permanently: %s", job.payload_id, error)
    else:
        LOG.error("payload %s recorded as failed: %s", job.payload_id, error)


def _backoff(cfg: Config, attempts: int) -> float:
    delay = cfg.upload_base_backoff * (2 ** max(0, attempts - 1))
    return min(delay, cfg.upload_max_backoff)


def _sleep(seconds: float) -> bool:
    """Sleep unless a stop signal arrived.  Returns False when stopping."""
    global _stop
    end = time.monotonic() + seconds
    while not _stop:
        remaining = end - time.monotonic()
        if remaining <= 0:
            return True
        time.sleep(min(remaining, 0.5))
    return False


def _process_job(cfg: Config, client: object, state: StateStore, failures: FailureLog,
                 job: UploadJob, verified: "BoundedSet") -> bool:
    """Process one payload job.

    Returns True when the job must be dropped (uploaded or permanent failure),
    False when it should be retried later.

    Uploaded evidence requires:
      * HEAD present, size equal, and a sha256 metadata equal to local digest
        (or, if the HEAD sha256 is missing/mismatched, a GET-based content
        comparison with a recomputed SHA-256), so uploaded is only marked
        after remote content matches.
    """
    key = cfg.key_for(job.payload_id)
    job.attempts += 1

    if cfg.check_remote:
        head = _head(client, cfg, key)
        if head is not None:
            if _remote_matches(head, job.payload_size, job.digest):
                _mark_uploaded(cfg, state, job)
                verified.add(job.payload_id)
                LOG.info("payload %s already present remotely; marked uploaded", job.payload_id)
                return True
            # HEAD present but sha256 metadata missing/mismatched: verify content
            # by GET before trusting it.
            if _remote_content_matches(client, head, key, cfg, job.payload_id,
                                       job.payload_size):
                _mark_uploaded(cfg, state, job)
                verified.add(job.payload_id)
                LOG.info("payload %s present remotely with mismatched HEAD sha256; "
                         "content verified by GET", job.payload_id)
                return True
        # HEAD missing or unreadable: upload.

    path = _verify_local(cfg, job.payload_id, job.payload_size)
    _put_object(client, cfg, key, path, job.payload_size, job.digest)

    # HEAD after PUT is always required: "uploaded" must have remote evidence.
    head = _head(client, cfg, key)
    if head is None:
        raise TransientError("HEAD after upload did not find the object")
    # The PUT writes Metadata={"sha256": digest}, so a normal upload satisfies
    # the metadata check without a GET.  Only when the HEAD metadata is missing
    # or disagrees do we fetch the object and recompute its SHA-256; the event is
    # never marked uploaded on a size-only or metadata-only match.
    if not _remote_matches(head, job.payload_size, job.digest):
        if not _remote_content_matches(client, head, key, cfg, job.payload_id,
                                       job.payload_size):
            raise TransientError("remote content after upload does not match local spool object")

    _mark_uploaded(cfg, state, job)
    verified.add(job.payload_id)
    if cfg.delete_after_upload:
        try:
            os.unlink(path)
        except OSError as exc:
            LOG.warning("DELETE_AFTER_UPLOAD could not remove %s: %s", path, exc)
    LOG.info("uploaded payload %s (%d bytes)", job.payload_id, job.payload_size)
    return True


def _parse_alert(cfg: Config, raw: bytes, end_offset: int) -> Optional[AlertRecord]:
    """Parse one alert line.  Raises PermanentError for unusable records."""
    try:
        item = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise PermanentError("alert line is not valid JSON") from exc
    if not isinstance(item, dict):
        raise PermanentError("alert line is not a JSON object")
    if item.get("event_type") != "alert":
        return None
    event_id = item.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise PermanentError("alert lacks event_id")
    status = item.get("upload_status")
    if status == "no_payload":
        return None
    if status != "pending":
        raise PermanentError(f"unexpected upload_status: {status!r}")

    payload_id = item.get("payload_id") or item.get("payload_sha256")
    payload_sha256 = item.get("payload_sha256")
    if payload_sha256 and payload_id and payload_sha256 != payload_id:
        raise PermanentError("alert payload_id and payload_sha256 disagree")
    if not isinstance(payload_id, str) or not SHA256_RE.match(payload_id):
        raise PermanentError("alert lacks a valid payload_id/payload_sha256")
    payload_size = item.get("payload_size")
    if not isinstance(payload_size, int) or payload_size <= 0:
        raise PermanentError("alert has invalid payload_size")

    bucket = item.get("minio_bucket")
    key = item.get("minio_key")
    uri = item.get("payload_minio_path")
    expected_key = cfg.key_for(payload_id)
    expected_uri = cfg.uri_for(payload_id)
    if bucket != cfg.s3_bucket:
        raise PermanentError("alert minio_bucket does not match this uploader")
    if key != expected_key:
        raise PermanentError("alert minio_key does not match the content-addressed key")
    if uri != expected_uri:
        raise PermanentError("alert payload_minio_path does not match bucket/key")

    return AlertRecord(
        event_id=event_id,
        payload_id=payload_id,
        payload_size=payload_size,
        minio_bucket=bucket,
        minio_key=key,
        payload_minio_path=uri,
        end_offset=end_offset,
    )


def _build_client(cfg: Config) -> object:
    return boto3.client(
        "s3",
        endpoint_url=cfg.s3_endpoint,
        region_name=cfg.s3_region,
        aws_access_key_id=cfg.s3_access_key,
        aws_secret_access_key=cfg.s3_secret_key,
        use_ssl=cfg.s3_endpoint.startswith("https://"),
        verify=cfg.s3_verify,
        config=BotoConfig(
            signature_version="s3v4",
            retries={"max_attempts": 1, "mode": "standard"},
            connect_timeout=10,
            read_timeout=30,
            s3={"addressing_style": "path"},
        ),
    )


def _lock_state_dir(state_dir: str) -> int:
    lock_path = os.path.join(state_dir, ".uploader.lock")
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o640)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise ConfigError("another uploader holds the state directory lock") from exc
    return fd


def _prepare_state_dir(path: str) -> None:
    try:
        os.makedirs(path, mode=0o750, exist_ok=True)
    except OSError as exc:
        raise ConfigError(f"cannot create STATE_DIR {path}: {exc}") from exc
    if not os.path.isdir(path):
        raise ConfigError(f"STATE_DIR is not a directory: {path}")
    if not os.access(path, os.W_OK | os.X_OK):
        raise ConfigError(f"STATE_DIR is not writable: {path}")


def _queue_alert(cfg: Config, pending: "OrderedDict[str, UploadJob]",
                 queued_events: set[str], alert: AlertRecord) -> bool:
    """Queue one alert without exceeding the configured memory bounds.

    Returns False when accepting the alert would exceed
    UPLOAD_MAX_PENDING_JOBS (for a new payload) or UPLOAD_MAX_QUEUED_EVENTS
    (total events).  The caller then stops scanning and leaves the scanner
    offset on the unaccepted line so it is retried later, not lost.
    """
    job = pending.get(alert.payload_id)
    if len(queued_events) >= cfg.max_queued_events:
        return False
    if job is None:
        if len(pending) >= cfg.max_pending_jobs:
            return False
        job = UploadJob(alert.payload_id, alert.payload_size, alert.payload_id)
        pending[alert.payload_id] = job
    job.events.append(alert)
    queued_events.add(alert.event_id)
    return True


def _record_size_conflict(cfg: Config, state: StateStore, failures: FailureLog,
                          alert: AlertRecord) -> None:
    """Record one alert whose payload_size disagrees with the queued job."""
    error = "conflicting payload_size for the same payload_id"
    failures.record(alert.event_id, alert.payload_id, "failed", error)
    state.record(alert.event_id, alert.payload_id, "failed", alert.payload_size,
                 alert.payload_id, 0, error)


def _consume_known_uploaded(cfg: Config, client: object, state: StateStore,
                            failures: FailureLog, alert: AlertRecord, verified: BoundedSet,
                            pending: "OrderedDict[str, UploadJob]",
                            queued_events: set[str]) -> str:
    """Handle an alert whose payload is already known/verified uploaded.

    Records ``uploaded`` immediately when the durable state row or the bounded
    verified cache proves it.  With CHECK_REMOTE the payload is re-checked once
    per process before the first such event is trusted.

    Returns ``"done"`` when the line is durably complete, ``"deferred"`` when
    the alert was queued for retry (its offset must stay deferrable), and
    ``"blocked"`` when the bounded queue is full (the caller must not commit
    the line).  An event that already has an uploaded row is skipped without
    appending a duplicate row.
    """
    payload_id = alert.payload_id
    if state.has_uploaded(alert.event_id):
        return "done"
    job = pending.get(payload_id)
    if job is not None and job.payload_size != alert.payload_size:
        _record_size_conflict(cfg, state, failures, alert)
        return "done"
    if cfg.check_remote and payload_id not in verified:
        try:
            head = _head(client, cfg, cfg.key_for(payload_id))
        except PermanentError as exc:
            error = _sanitize(cfg, exc)
            failures.record(alert.event_id, payload_id, "failed", error)
            state.record(alert.event_id, payload_id, "failed", alert.payload_size,
                         payload_id, 0, error)
            return "done"
        except (TransientError, AuthError):
            # Cannot verify right now: queue this event so it is retried and
            # eventually gets an uploaded row.
            if not _queue_alert(cfg, pending, queued_events, alert):
                return "blocked"
            return "deferred"
        if head is None or not _remote_matches(head, alert.payload_size, payload_id):
            # Durable state says uploaded but remote evidence disagrees (or is
            # gone): re-upload through the normal job path.
            if not _queue_alert(cfg, pending, queued_events, alert):
                return "blocked"
            return "deferred"
        verified.add(payload_id)
    state.record(alert.event_id, payload_id, "uploaded", alert.payload_size,
                 payload_id, 0, None)
    return "done"


def _scan_alerts(cfg: Config, client: object, state: StateStore, failures: FailureLog,
                 scanner: AlertScanner, pending: "OrderedDict[str, UploadJob]",
                 queued_events: set[str], verified: BoundedSet) -> tuple[bool, bool]:
    """Consume alert lines from the spool up to the memory bounds.

    Returns ``(accepted, blocked)``: ``accepted`` is True when at least one
    event was queued; ``blocked`` is True when scanning stopped because a queue
    bound was reached.  The blocked line is not committed, so the next scan
    starts there.  Already-uploaded, duplicate and unusable lines are consumed
    immediately and do not consume the bounded queues.  Lines queued into an
    upload job are committed as deferred; the durable scanner offset only
    passes them after ``_process_pending_job`` records their terminal state.
    """
    accepted = False
    for raw, end_offset in scanner.scan():
        if _stop:
            break
        try:
            alert = _parse_alert(cfg, raw, end_offset)
        except PermanentError as exc:
            error = _sanitize(cfg, exc)
            failures.record(None, None, "failed", error)
            LOG.error("skipping unusable alert line: %s", error)
            scanner.commit_done(end_offset)
            continue
        if alert is None:
            scanner.commit_done(end_offset)
            continue
        if state.has_uploaded(alert.event_id) or alert.event_id in queued_events:
            scanner.commit_done(end_offset)
            continue

        payload_id = alert.payload_id
        if payload_id in state.uploaded_payloads or payload_id in verified:
            action = _consume_known_uploaded(cfg, client, state, failures, alert, verified,
                                             pending, queued_events)
            if action == "blocked":
                return accepted, True
            if action == "deferred":
                scanner.commit_deferred(end_offset)
                accepted = True
                continue
            scanner.commit_done(end_offset)
            continue

        job = pending.get(payload_id)
        if job is not None and job.payload_size != alert.payload_size:
            _record_size_conflict(cfg, state, failures, alert)
            scanner.commit_done(end_offset)
            continue

        if not _queue_alert(cfg, pending, queued_events, alert):
            # Backpressure: keep the offset on this line, do not consume it.
            return accepted, True
        scanner.commit_deferred(end_offset)
        accepted = True
    return accepted, False


def _process_pending_job(cfg: Config, client: object, state: StateStore,
                         failures: FailureLog, pending: "OrderedDict[str, UploadJob]",
                         queued_events: set[str], verified: BoundedSet,
                         scanner: AlertScanner, payload_id: str) -> None:
    """Process one pending job; remove it on success/permanent failure.

    On a retryable failure the job stays in the pending set, its per-job
    ``next_attempt`` is pushed out by its own exponential backoff and it is
    moved to the back of the rotation, so a payload that keeps failing cannot
    starve the other jobs.
    """
    job = pending[payload_id]
    first_event_id = job.events[0].event_id if job.events else None
    try:
        done = _process_job(cfg, client, state, failures, job, verified)
    except PermanentError as exc:
        error = _sanitize(cfg, exc)
        _mark_failed(cfg, state, failures, job, error, permanent=True)
        done = True
    except AuthError as exc:
        error = _sanitize(cfg, exc)
        if not job.auth_reported:
            _mark_failed(cfg, state, failures, job, error, permanent=False)
            job.auth_reported = True
        else:
            failures.record(first_event_id, payload_id, "retry", error)
        done = False
    except TransientError as exc:
        error = _sanitize(cfg, exc)
        failures.record(first_event_id, payload_id, "retry", error)
        if cfg.upload_max_attempts and job.attempts >= cfg.upload_max_attempts:
            _mark_failed(cfg, state, failures, job, error, permanent=False)
            done = True
        else:
            done = False

    if done:
        for event in job.events:
            queued_events.discard(event.event_id)
        pending.pop(payload_id, None)
        # The state rows are already fsynced: the alert lines can now be
        # passed by the durable scanner offset.
        for event in job.events:
            scanner.complete_deferred(event.end_offset)
        return

    job.next_attempt = time.monotonic() + _backoff(cfg, job.attempts)
    pending.move_to_end(payload_id)


def run(cfg: Config) -> int:
    _prepare_state_dir(cfg.state_dir)
    lock_fd: Optional[int] = None
    failures: Optional[FailureLog] = None
    state: Optional[StateStore] = None
    try:
        lock_fd = _lock_state_dir(cfg.state_dir)
        failures = FailureLog(cfg.failures_path, cfg)
        state = StateStore(cfg.state_path, cfg)
    except OSError as exc:
        raise ConfigError(f"cannot initialize state directory {cfg.state_dir}: {exc}") from exc
    scanner = AlertScanner(cfg)
    try:
        client = _build_client(cfg)
    except (BotoCoreError, ValueError) as exc:
        raise ConfigError(f"cannot create S3 client: {exc}") from exc

    LOG.info("started endpoint=%s bucket=%s prefix=%s spool=%s state=%s check_remote=%s",
             _safe_endpoint(cfg.s3_endpoint), cfg.s3_bucket, cfg.s3_prefix, cfg.spool_dir,
             cfg.state_dir, cfg.check_remote)

    pending: "OrderedDict[str, UploadJob]" = OrderedDict()
    queued_events: set[str] = set()
    verified = BoundedSet(cfg.verified_buffer)

    try:
        while not _stop:
            did_work, blocked = _scan_alerts(cfg, client, state, failures, scanner, pending,
                                             queued_events, verified)

            if _stop:
                break

            # Fair rotation: every due job gets one attempt per sweep.  A job
            # that fails transiently is moved to the back and skipped until
            # its own backoff deadline, so it cannot block the others.
            now = time.monotonic()
            for payload_id in list(pending.keys()):
                if _stop:
                    break
                job = pending.get(payload_id)
                if job is None or job.next_attempt > now:
                    continue
                _process_pending_job(cfg, client, state, failures, pending,
                                     queued_events, verified, scanner, payload_id)

            if _stop:
                break

            if pending:
                # Sleep only until the earliest retry deadline, capped by
                # POLL_INTERVAL so new spooled alerts are picked up promptly.
                now = time.monotonic()
                soonest = min(job.next_attempt for job in pending.values())
                delay = min(max(0.0, soonest - now), float(cfg.poll_interval))
                if delay > 0 and not _sleep(delay):
                    break
            elif not did_work and not blocked:
                if not _sleep(cfg.poll_interval):
                    break
    finally:
        if state is not None:
            state.close()
        if failures is not None:
            failures.close()
        if lock_fd is not None:
            os.close(lock_fd)

    LOG.info("stopped")
    return 0


def main() -> int:
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        cfg = Config.from_env()
    except ConfigError as exc:
        LOG.error("configuration error: %s", exc)
        return 2

    try:
        return run(cfg)
    except ConfigError as exc:
        LOG.error("startup error: %s", exc)
        return 2
    except StateWriteError as exc:
        LOG.error("fatal state error: %s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
