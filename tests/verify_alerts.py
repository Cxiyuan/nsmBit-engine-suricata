#!/usr/bin/env python3
"""Verify engine-suricata spool output against the product contract.

Runs on the GitHub Actions host with the repository's Python standard library
only (no container, no network):

    python3 tests/verify_alerts.py \
        --case basic \
        --spool  tests/out/engine-basic/spool \
        --logdir tests/out/engine-basic/logs \
        --manifest tests/fixtures/generated/manifest.json \
        --bucket nsmbit-suricata-alerts --prefix suricata/

It asserts, per 01-需求说明.md §16.2-16.4 and 02-功能规划.md 附 E:
  * only alerts.jsonl is a data-plane output; no EVE/fast/stats/http/dns/tls/
    flow/fileinfo/anomaly/unified2 files exist in the Suricata log directory;
  * exactly the expected number of lines, each event_type=alert, schema
    complete and EVE-alert compatible;
  * no payload-less alert creates an object; payload alerts carry a pending
    upload_status and a consistent bucket/key/s3 path;
  * evidence source is explicit: UDP/packet-level alerts are
    payload_source=packet with the current packet payload bytes; TCP
    stream/state alerts are payload_source=stream with the reassembled stream
    in the direction the rule inspected (stream_direction), not the alert
    packet's flowflags when the two disagree; only when both sources are empty
    is payload_source=none and upload_status=no_payload;
  * packet evidence is byte-identical to the current-packet application payload
    (including >4 KiB jumbo); stream evidence is byte-identical to the
    manifest's reassembled stream, not a single packet and not an arrival-order
    concatenation;
  * same-packet multi alerts share one object with distinct event ids;
  * retransmission/out-of-order behaviour follows what Suricata actually
    alerts on (one stream inspection per flow), not a fabricated duplicate;
  * capped stream evidence sets payload_truncated=true and stores exactly the
    configured number of bytes from the stream base; the matched token may be
    inside the retained window (stream_limit) or beyond the cap
    (stream_limit_after_cap, where the token must NOT be present);
  * the ack_state case fixes the actual, verified placement: an HTTP
    app-layer STATE_MATCH raised on the client ACK (wire client:40032 ->
    server:80, direction=to_server, pcap_cnt=7) after the request/response
    exchange.  It requires the inspected request evidence (method/URI token),
    match_type=state, payload_source=stream and stream_direction=to_server, and
    fails (never skips) if the alert lands elsewhere or the response/None is
    stored instead.  A server ACK (to_client packet) raising STATE_MATCH is NOT
    constructed or verified; that reverse placement is a recorded coverage gap.
    server ACK (to_client) 反向触发 STATE_MATCH 未构造/未验证；#11 残余风险，不得宣称已证明.
  * flow-timeout and to_client alerts are raised on Suricata's pseudo packet
    (pkt_src contains "stream (flow timeout)", pcap_cnt=0) and carry the
    reassembled stream (gaps rendered as "[N bytes missing]");
  * app-layer STATE_MATCH alerts keep the app-layer proof: DNS uses
    payload_source=packet with app_proto=dns, HTTP uses payload_source=stream
    with app_proto=http;
  * non TCP/UDP (ICMP) matches are payload_source=none / no_payload with no
    object even when the ICMP packet carries bytes;
  * spool contains no unexpected files and no temporary payload files.

Known runtime gap: direction="unknown" requires an alert on a packet with no
flow.  Suricata creates a flow for every IP packet, and ARP has no alert rule
protocol, so no deterministic pcap can produce it.  ci.sh statically asserts
that the plugin's no-flow branch writes "unknown" (never a default
to_client); the runtime branch is recorded as uncovered, not silently skipped.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections import Counter

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
EVENT_ID_RE = re.compile(r"^[0-9]+-[0-9]+-[0-9]+-[0-9]+-[0-9]+$")
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}[+-][0-9]{4}$")
FORBIDDEN_LOG_RE = re.compile(
    r"^(eve|fast|stats|http|dns|tls|flow|fileinfo|anomaly|unified2|alert|pcap)",
    re.IGNORECASE,
)
ALLOWED_LOG_RE = re.compile(r"^suricata\.log(?:\.[0-9]+)?$")
ALLOWED_SPOOL = {"alerts.jsonl", "payloads", ".plugin-ready"}
TEST_NET = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
]
TOP_REQUIRED = [
    "timestamp",
    "event_type",
    "src_ip",
    "dest_ip",
    "proto",
    "flow_id",
    "direction",
    "pcap_cnt",
    "pkt_src",
    "schema_version",
    "event_id",
    "payload_source",
    "payload_size",
    "upload_status",
    "alert",
]
ALERT_REQUIRED = [
    "gid",
    "signature_id",
    "rev",
    "signature",
    "category",
    "severity",
    "action",
]
PAYLOAD_SOURCES = {"packet", "stream", "none"}
STREAM_DIRECTIONS = {"to_server", "to_client", "unknown"}
MATCH_TYPES = {"packet", "stream", "state", "flow_timeout"}
ALLOWED_PROTOS = {"TCP", "UDP", "ICMP"}


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        fail(f"missing file: {path}")
    except json.JSONDecodeError as exc:
        fail(f"{path} is not valid JSON: {exc}")


def read_alerts(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    with open(path, "rb") as handle:
        data = handle.read()
    if data and not data.endswith(b"\n"):
        fail(f"{path} does not end with a newline (possible partial write)")
    if b"\x00" in data:
        fail(f"{path} contains NUL bytes")
    alerts = []
    for number, raw in enumerate(data.splitlines(), start=1):
        if not raw.strip():
            fail(f"{path}:{number}: blank line in JSONL output")
        try:
            item = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            fail(f"{path}:{number}: invalid JSON line: {exc}")
        if not isinstance(item, dict):
            fail(f"{path}:{number}: JSON line is not an object")
        alerts.append(item)
    return alerts


def require(mapping: dict, key: str, ctx: str):
    if key not in mapping:
        fail(f"{ctx}: missing required field '{key}'")
    return mapping[key]


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_alert(item: dict, number: int, bucket: str, prefix: str) -> None:
    ctx = f"alerts.jsonl line {number}"
    for key in TOP_REQUIRED:
        require(item, key, ctx)
    if item["event_type"] != "alert":
        fail(f"{ctx}: event_type must be 'alert', got {item['event_type']!r}")
    schema = item["schema_version"]
    if schema != "1" and schema != 1:
        fail(f"{ctx}: schema_version must be '1', got {schema!r}")
    event_id = item["event_id"]
    if not isinstance(event_id, str) or not EVENT_ID_RE.match(event_id):
        fail(f"{ctx}: event_id does not match <epoch_usec>-<flow_id>-<sid>-<rev>-<seq>: {event_id!r}")
    if not isinstance(item["timestamp"], str) or not TIMESTAMP_RE.match(item["timestamp"]):
        fail(f"{ctx}: timestamp is not ISO-8601 with microseconds and offset: {item['timestamp']!r}")
    for key in ("src_ip", "dest_ip"):
        value = item[key]
        if not isinstance(value, str):
            fail(f"{ctx}: {key} must be a string")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            fail(f"{ctx}: {key} is not an IP address: {value!r}")
        if not any(address in network for network in TEST_NET):
            fail(f"{ctx}: {key} is not TEST-NET traffic: {value}")
    proto = item["proto"]
    if proto not in ALLOWED_PROTOS:
        fail(f"{ctx}: proto must be TCP/UDP/ICMP, got {proto!r}")
    if proto in {"TCP", "UDP"}:
        for key in ("src_port", "dest_port"):
            if key not in item:
                fail(f"{ctx}: {proto} alert is missing required field '{key}'")
            if not is_int(item[key]) or not (0 <= item[key] <= 65535):
                fail(f"{ctx}: {key} must be an integer port")
    else:
        # EVE only emits src_port/dest_port for port-based protocols.  A
        # non-TCP/UDP alert that starts carrying ports is a schema regression.
        for key in ("src_port", "dest_port"):
            if key in item:
                fail(f"{ctx}: {proto} alert must not carry '{key}'")
    pkt_src = item["pkt_src"]
    if not isinstance(pkt_src, str) or not pkt_src:
        fail(f"{ctx}: pkt_src must be a non-empty string")
    if "app_proto" in item:
        app_proto = item["app_proto"]
        if not isinstance(app_proto, str) or not app_proto:
            fail(f"{ctx}: app_proto must be a non-empty string when present")
    if not is_int(item["flow_id"]) or item["flow_id"] < 0:
        fail(f"{ctx}: flow_id must be a non-negative integer")
    if "tx_id" in item and (not is_int(item["tx_id"]) or item["tx_id"] < 0):
        fail(f"{ctx}: tx_id must be a non-negative integer when present")
    if item["direction"] not in {"to_server", "to_client", "unknown"}:
        fail(f"{ctx}: direction must be to_server/to_client/unknown, got {item['direction']!r}")
    if not is_int(item["pcap_cnt"]) or item["pcap_cnt"] < 0:
        fail(f"{ctx}: pcap_cnt must be a non-negative integer in pcap mode")
    source = item["payload_source"]
    if source not in PAYLOAD_SOURCES:
        fail(f"{ctx}: payload_source must be packet/stream/none, got {source!r}")
    if "match_type" in item and item["match_type"] not in MATCH_TYPES:
        fail(
            f"{ctx}: match_type must be one of {sorted(MATCH_TYPES)}, "
            f"got {item['match_type']!r}"
        )
    truncated = item.get("payload_truncated", False)
    if not isinstance(truncated, bool):
        fail(f"{ctx}: payload_truncated must be a boolean when present")
    if source == "stream":
        if "payload_truncated" not in item:
            fail(f"{ctx}: stream evidence must carry payload_truncated")
        if item.get("stream_direction") not in STREAM_DIRECTIONS:
            fail(
                f"{ctx}: stream evidence must carry stream_direction "
                f"(to_server/to_client/unknown), got {item.get('stream_direction')!r}"
            )
        stream_offset = item.get("stream_offset")
        if not is_int(stream_offset) or stream_offset < 0:
            fail(f"{ctx}: stream evidence must carry a non-negative integer stream_offset")
    else:
        if "stream_direction" in item:
            fail(f"{ctx}: stream_direction is only valid for payload_source=stream")
        if truncated:
            fail(f"{ctx}: payload_truncated must be false for payload_source={source}")
    size = item["payload_size"]
    if not is_int(size) or size < 0:
        fail(f"{ctx}: payload_size must be a non-negative integer")
    status = item["upload_status"]
    if status not in {"pending", "uploaded", "failed", "no_payload"}:
        fail(f"{ctx}: invalid upload_status {status!r}")
    alert = item["alert"]
    if not isinstance(alert, dict):
        fail(f"{ctx}: alert must be an object")
    for key in ALERT_REQUIRED:
        require(alert, key, ctx + ".alert")
    if not is_int(alert["gid"]) or alert["gid"] < 1:
        fail(f"{ctx}.alert: gid must be a positive integer")
    if not is_int(alert["signature_id"]) or alert["signature_id"] <= 0:
        fail(f"{ctx}.alert: signature_id must be a positive integer")
    if not is_int(alert["rev"]) or alert["rev"] < 1:
        fail(f"{ctx}.alert: rev must be a positive integer")
    if not isinstance(alert["signature"], str) or not alert["signature"]:
        fail(f"{ctx}.alert: signature must be a non-empty string")
    if not isinstance(alert["category"], str) or not alert["category"]:
        fail(f"{ctx}.alert: category must be a non-empty string")
    if not is_int(alert["severity"]) or not (1 <= alert["severity"] <= 3):
        fail(f"{ctx}.alert: severity must be 1..3")
    if not isinstance(alert["action"], str) or not alert["action"]:
        fail(f"{ctx}.alert: action must be a non-empty string")

    if source == "none":
        if size != 0:
            fail(f"{ctx}: payload_source=none requires payload_size=0, got {size}")
        if status != "no_payload":
            fail(f"{ctx}: no evidence must use upload_status=no_payload, got {status!r}")
        for key in ("payload_id", "payload_sha256", "minio_bucket", "minio_key", "payload_minio_path"):
            if key in item:
                fail(f"{ctx}: no_payload alert must omit '{key}'")
    else:
        if size == 0:
            fail(
                f"{ctx}: payload_source={source} requires non-empty evidence; "
                "both sources empty must be payload_source=none"
            )
        if status != "pending":
            fail(f"{ctx}: alert written by the engine must be pending, got {status!r}")
        payload_id = item.get("payload_id")
        if not isinstance(payload_id, str) or not SHA_RE.match(payload_id):
            fail(f"{ctx}: payload_id must be a lowercase sha256")
        if "payload_sha256" in item:
            payload_sha256 = item["payload_sha256"]
            if not isinstance(payload_sha256, str) or not SHA_RE.match(payload_sha256):
                fail(f"{ctx}: payload_sha256 must be a lowercase sha256")
            if payload_sha256 != payload_id:
                fail(
                    f"{ctx}: payload_sha256 {payload_sha256!r} disagrees with "
                    f"payload_id {payload_id!r}"
                )
        if item.get("minio_bucket") != bucket:
            fail(f"{ctx}: minio_bucket must be {bucket!r}, got {item.get('minio_bucket')!r}")
        expected_key = f"{prefix}{payload_id}"
        if item.get("minio_key") != expected_key:
            fail(f"{ctx}: minio_key must be {expected_key!r}, got {item.get('minio_key')!r}")
        expected_path = f"s3://{bucket}/{expected_key}"
        if item.get("payload_minio_path") != expected_path:
            fail(f"{ctx}: payload_minio_path must be {expected_path!r}, got {item.get('payload_minio_path')!r}")


def load_objects(payload_dir: str) -> dict[str, bytes]:
    if not os.path.isdir(payload_dir):
        return {}
    objects = {}
    for name in sorted(os.listdir(payload_dir)):
        path = os.path.join(payload_dir, name)
        if os.path.isdir(path):
            fail(f"payloads directory contains an unexpected subdirectory: {name}")
        if not SHA_RE.match(name):
            fail(f"payloads directory contains a non-sha256 entry (temp file or leak): {name}")
        with open(path, "rb") as handle:
            data = handle.read()
        actual = hashlib.sha256(data).hexdigest()
        if actual != name:
            fail(f"payload object {name} has sha256 {actual}; content-addressing is broken")
        objects[name] = data
    return objects


def check_log_dir(logdir: str) -> None:
    if not os.path.isdir(logdir):
        fail(f"log directory is missing: {logdir}")
    for root, _dirs, files in os.walk(logdir):
        for name in files:
            if FORBIDDEN_LOG_RE.match(name):
                fail(f"forbidden data-plane output present: {os.path.join(root, name)}")
            if not ALLOWED_LOG_RE.match(name):
                fail(f"unexpected Suricata log file: {os.path.join(root, name)}")


def check_ready_marker(spool: str, bucket: str, prefix: str) -> None:
    """The plugin's control-plane readiness marker must describe this run.

    It is not a data-plane alert source, but it proves the plugin initialized
    with the expected spool/bucket/prefix before any alert was written.
    """
    path = os.path.join(spool, ".plugin-ready")
    if not os.path.isfile(path):
        fail(f"missing plugin readiness marker: {path}")
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                if "=" not in line:
                    fail(f"{path}: malformed readiness line: {line!r}")
                key, value = line.split("=", 1)
                values[key] = value
    except UnicodeDecodeError as exc:
        fail(f"{path}: not valid UTF-8: {exc}")
    if values.get("schema_version") != "1":
        fail(f"{path}: schema_version must be 1, got {values.get('schema_version')!r}")
    if values.get("bucket") != bucket:
        fail(f"{path}: bucket must be {bucket!r}, got {values.get('bucket')!r}")
    normalized_prefix = prefix.strip("/")
    if values.get("prefix") != normalized_prefix:
        fail(
            f"{path}: prefix must be the normalized {normalized_prefix!r}, "
            f"got {values.get('prefix')!r}"
        )
    if not values.get("suricata_version"):
        fail(f"{path}: suricata_version is missing")
    if not values.get("spool", "").startswith("/"):
        fail(f"{path}: spool must be an absolute path, got {values.get('spool')!r}")
    print(f"plugin readiness: {values}")


def check_spool(spool: str, expect_any: bool) -> None:
    if not os.path.isdir(spool):
        fail(f"spool directory is missing: {spool}")
    entries = set(os.listdir(spool))
    unexpected = entries - ALLOWED_SPOOL
    if unexpected:
        fail(f"spool contains unexpected entries: {sorted(unexpected)}")
    alerts = os.path.join(spool, "alerts.jsonl")
    if expect_any and not os.path.isfile(alerts):
        fail(f"expected alerts.jsonl in {spool}, but it is missing")
    if os.path.exists(alerts) and not os.path.isfile(alerts):
        fail(f"{alerts} is not a regular file")
    payloads = os.path.join(spool, "payloads")
    if os.path.exists(payloads) and not os.path.isdir(payloads):
        fail(f"{payloads} is not a directory")
    ready = os.path.join(spool, ".plugin-ready")
    if os.path.exists(ready) and not os.path.isfile(ready):
        fail(f"{ready} is not a regular file")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", required=True)
    parser.add_argument("--spool", required=True)
    parser.add_argument("--logdir", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--prefix", required=True)
    args = parser.parse_args(argv[1:])

    manifest = read_json(args.manifest)
    if args.case not in manifest["cases"]:
        fail(f"case {args.case!r} is not present in the fixture manifest")
    case = manifest["cases"][args.case]
    payload_meta = manifest["payloads"]
    expected_alerts = case["expect_alerts"]

    check_spool(args.spool, bool(expected_alerts))
    check_ready_marker(args.spool, args.bucket, args.prefix)
    check_log_dir(args.logdir)

    alerts = read_alerts(os.path.join(args.spool, "alerts.jsonl"))
    if len(alerts) != len(expected_alerts):
        fail(
            f"case {args.case}: expected {len(expected_alerts)} alert line(s), "
            f"got {len(alerts)}; lines={json.dumps(alerts, ensure_ascii=False)[:2000]}"
        )
    for index, item in enumerate(alerts, start=1):
        validate_alert(item, index, args.bucket, args.prefix)

    event_ids = [item["event_id"] for item in alerts]
    if len(set(event_ids)) != len(event_ids):
        fail(f"case {args.case}: duplicate event_id values: {event_ids}")

    objects = load_objects(os.path.join(args.spool, "payloads"))
    expected_shas: set[str] = set()
    for item in expected_alerts:
        payload_name = item["payload"]
        if payload_name is None:
            continue
        meta = payload_meta[payload_name]
        expected_shas.add(meta["sha256"])

    actual_shas = set(objects)
    if actual_shas != expected_shas:
        fail(
            f"case {args.case}: payload object set mismatch; "
            f"missing={sorted(expected_shas - actual_shas)} extra={sorted(actual_shas - expected_shas)}"
        )

    for sha, data in objects.items():
        matching = [meta for meta in payload_meta.values() if meta["sha256"] == sha]
        if not matching:
            fail(f"case {args.case}: object {sha} does not match any expected fixture payload")
        meta = matching[0]
        if len(data) != meta["size"]:
            fail(f"case {args.case}: object {sha} size {len(data)} != expected {meta['size']}")
        if base64.b64decode(meta["b64"]) != data:
            fail(f"case {args.case}: object {sha} bytes differ from the expected fixture payload")

    # Exact expected alert multiset, including the evidence source contract:
    # (sid, payload sha or None, ports, proto, payload_source, truncated,
    #  stream_direction).
    def alert_key(item: dict):
        return (
            item["alert"]["signature_id"],
            item.get("payload_id"),
            item.get("src_port"),
            item.get("dest_port"),
            item["proto"],
            item["payload_source"],
            bool(item.get("payload_truncated", False)),
            item.get("stream_direction"),
        )

    expected_counter: Counter = Counter()
    for item in expected_alerts:
        payload_name = item["payload"]
        sha = payload_meta[payload_name]["sha256"] if payload_name else None
        expected_counter[
            (
                item["sid"],
                sha,
                item["src_port"],
                item["dst_port"],
                item["proto"],
                item["payload_source"],
                bool(item.get("payload_truncated", False)),
                item.get("stream_direction"),
            )
        ] += 1
    actual_counter = Counter(alert_key(item) for item in alerts)
    if actual_counter != expected_counter:
        missing = expected_counter - actual_counter
        extra = actual_counter - expected_counter
        fail(
            f"case {args.case}: unexpected alert multiset (sid/sha/ports/proto/"
            f"source/truncated/stream_direction); missing={dict(missing)} extra={dict(extra)}"
        )

    by_sid: dict[int, list[dict]] = {}
    for item in alerts:
        by_sid.setdefault(item["alert"]["signature_id"], []).append(item)

    # Every non-empty evidence object must match payload_size and its own sha.
    for item in alerts:
        if item["payload_source"] == "none":
            continue
        data = objects[item["payload_id"]]
        if len(data) != item["payload_size"]:
            fail(
                f"event {item['event_id']}: payload_size {item['payload_size']} "
                f"!= object size {len(data)}"
            )
        if hashlib.sha256(data).hexdigest() != item["payload_id"]:
            fail(f"event {item['event_id']}: payload_id is not the object sha256")

    sids = manifest["rules_sids"]

    def expected_bytes(name: str) -> bytes:
        return base64.b64decode(payload_meta[name]["b64"])

    def assert_flow_timeout_pseudo(item: dict, ctx: str) -> None:
        """An alert raised on Suricata's flow-timeout pseudo packet.

        Suricata marks those packets with pkt_src "stream (flow timeout)"
        (PKT_SRC_FFR; decode.c PktSrcToString) and they are not part of the
        capture, so pcap_cnt is 0 (the plugin writes it explicitly because
        CreateEveHeader omits a zero counter).  If an alert lands on the wire
        packet instead, the flow-timeout evidence path was not exercised and
        this must fail rather than silently pass.
        """
        pkt_src = item.get("pkt_src")
        if not isinstance(pkt_src, str) or "stream (flow timeout)" not in pkt_src:
            fail(
                f"{ctx}: expected a flow-timeout pseudo packet "
                f"(pkt_src contains 'stream (flow timeout)'), got pkt_src={pkt_src!r} "
                f"pcap_cnt={item.get('pcap_cnt')!r}"
            )
        if item.get("pcap_cnt") != 0:
            fail(
                f"{ctx}: flow-timeout pseudo packet must carry pcap_cnt=0, "
                f"got {item.get('pcap_cnt')!r}"
            )

    def assert_wire_packet(item: dict, ctx: str) -> None:
        pkt_src = item.get("pkt_src")
        if not isinstance(pkt_src, str) or "wire" not in pkt_src:
            fail(
                f"{ctx}: expected a captured wire packet (pkt_src 'wire/pcap'), "
                f"got {pkt_src!r}"
            )
        if not is_int(item.get("pcap_cnt")) or item["pcap_cnt"] <= 0:
            fail(f"{ctx}: wire packet must carry a positive pcap_cnt, got {item.get('pcap_cnt')!r}")

    def assert_stream_evidence(item: dict, direction: str, ctx: str) -> None:
        if item["payload_source"] != "stream":
            fail(f"{ctx}: expected payload_source=stream, got {item['payload_source']!r}")
        if item.get("stream_direction") != direction:
            fail(
                f"{ctx}: expected stream_direction={direction}, "
                f"got {item.get('stream_direction')!r}"
            )
        if item.get("payload_truncated") is not False:
            fail(f"{ctx}: a short/flush-time stream must not be marked truncated")

    if args.case == "basic":
        # Short TCP flows have no ACKed bytes while the data packet is being
        # inspected (the server ACK arrives after it), so raw detection only
        # runs when the flow is flushed at pcap end.  Every stream-evidence
        # alert in this case must therefore come from the flow-timeout pseudo
        # packet; a wire/packet placement means the pseudo path was not
        # exercised and must not silently pass.
        for item in alerts:
            if item["payload_source"] == "stream":
                assert_flow_timeout_pseudo(
                    item,
                    f"basic sid {item['alert']['signature_id']}",
                )

        # UDP is a packet-level hit: current datagram payload, marked packet.
        udp = by_sid.get(sids["udp_hit"], [])
        if len(udp) != 1:
            fail(f"basic: expected 1 UDP alert, got {len(udp)}")
        if udp[0]["payload_source"] != "packet":
            fail("basic: UDP alert must be payload_source=packet")
        if "stream_direction" in udp[0]:
            fail("basic: packet evidence must not carry stream_direction")
        if objects[udp[0]["payload_id"]] != expected_bytes("udp_hit"):
            fail("basic: UDP object is not the current datagram payload")

        # TCP single-packet rule: Suricata inspects the stream, so the evidence
        # is the reassembled to-server stream from its base.
        single = by_sid.get(sids["tcp_single"], [])
        if len(single) != 1:
            fail(f"basic: expected 1 TCP single alert, got {len(single)}")
        if single[0]["payload_source"] != "stream":
            fail("basic: TCP single alert must be payload_source=stream")
        if single[0].get("stream_direction") != "to_server":
            fail("basic: TCP single stream_direction must be to_server")
        if single[0].get("payload_truncated") is not False:
            fail("basic: TCP single evidence must not be truncated")
        if objects[single[0]["payload_id"]] != expected_bytes("stream_single"):
            fail("basic: TCP single object is not the reassembled to-server stream")
        if b"TCP_SINGLE_TOKEN" not in objects[single[0]["payload_id"]]:
            fail("basic: TCP single evidence does not contain the hit token")

        # Same stream inspection, two rules: one shared object, distinct events.
        multi = by_sid.get(sids["multi_a"], []) + by_sid.get(sids["multi_b"], [])
        if len(multi) != 2:
            fail(f"basic: expected 2 same-packet alerts, got {len(multi)}")
        for item in multi:
            if item["payload_source"] != "stream":
                fail("basic: multi-alert evidence must be payload_source=stream")
            if item.get("stream_direction") != "to_server":
                fail("basic: multi-alert stream_direction must be to_server")
        if multi[0]["payload_id"] != multi[1]["payload_id"]:
            fail("basic: same-packet alerts must share one content-addressed object")
        if multi[0]["flow_id"] != multi[1]["flow_id"]:
            fail("basic: same-packet alerts must share the flow_id")
        if multi[0]["event_id"] == multi[1]["event_id"]:
            fail("basic: same-packet alerts must have distinct event_id values")
        if len({item["alert"]["signature_id"] for item in multi}) != 2:
            fail("basic: same-packet alerts must come from two different sids")
        if objects[multi[0]["payload_id"]] != expected_bytes("stream_multi"):
            fail("basic: multi object is not the reassembled to-server stream")
        if b"MULTI_ALERT_TOKEN" not in objects[multi[0]["payload_id"]]:
            fail("basic: multi evidence does not contain the hit token")

        # Retransmission: Suricata inspects the resulting stream once.  Do not
        # manufacture a second alert that the engine does not emit.
        retx = by_sid.get(sids["retx"], [])
        if len(retx) != 1:
            fail(
                f"basic: expected 1 retransmission alert (one stream inspection), "
                f"got {len(retx)}"
            )
        if retx[0]["payload_source"] != "stream":
            fail("basic: retransmission alert must be payload_source=stream")
        retx_bytes = objects[retx[0]["payload_id"]]
        if retx_bytes != expected_bytes("stream_retx"):
            fail("basic: retransmission evidence is not the reassembled stream")
        if retx_bytes == expected_bytes("stream_retx") * 2:
            fail("basic: retransmission evidence was duplicated/concatenated")
        if b"RETX_PAYLOAD_TOKEN" not in retx_bytes:
            fail("basic: retransmission evidence does not contain the hit token")

        # Out-of-order: the evidence is the reassembled to-server stream in
        # sequence order (seg1 then seg2), not the first-arriving segment.
        ooo = by_sid.get(sids["ooo"], [])
        if len(ooo) != 1:
            fail(f"basic: expected 1 out-of-order alert, got {len(ooo)}")
        if ooo[0]["payload_source"] != "stream":
            fail("basic: out-of-order alert must be payload_source=stream")
        if ooo[0].get("stream_direction") != "to_server":
            fail("basic: out-of-order stream_direction must be to_server")
        ooo_bytes = objects[ooo[0]["payload_id"]]
        seg1 = expected_bytes("ooo_seg1")
        seg2 = expected_bytes("ooo_seg2")
        if ooo_bytes != expected_bytes("stream_ooo"):
            fail(
                "basic: out-of-order evidence is not the sequence-order reassembled "
                "to-server stream"
            )
        if ooo_bytes in (seg1, seg2, seg2 + seg1):
            fail(
                "basic: out-of-order evidence took a single segment or the arrival-order "
                "concatenation instead of the reassembled stream"
            )
        if b"OOO_PAYLOAD_TOKEN" not in ooo_bytes:
            fail("basic: out-of-order evidence does not contain the hit token")

        # No-payload hit (pure SYN): both sources are empty, so no_payload with
        # payload_source=none and no empty object.
        syn = by_sid.get(sids["syn_no_payload"], [])
        if len(syn) != 1:
            fail(f"basic: expected 1 no-payload SYN alert, got {len(syn)}")
        if syn[0]["payload_source"] != "none":
            fail("basic: SYN alert must be payload_source=none")
        if syn[0]["payload_size"] != 0 or syn[0]["upload_status"] != "no_payload":
            fail("basic: SYN alert must be payload_size=0 and upload_status=no_payload")
        if "payload_id" in syn[0] or "minio_key" in syn[0]:
            fail("basic: SYN alert must not reference a payload object")

    if args.case == "stream":
        stream_alerts = by_sid.get(sids["tcp_stream"], [])
        if len(stream_alerts) != 1:
            fail(f"stream: expected exactly 1 stream alert, got {len(stream_alerts)}")
        item = stream_alerts[0]
        if item["payload_source"] != "stream":
            fail("stream: TCP stream alert must be payload_source=stream")
        if item.get("stream_direction") != "to_server":
            fail("stream: stream_direction must be to_server")
        if item.get("payload_truncated") is not False:
            fail("stream: a small stream must not be marked truncated")
        assert_flow_timeout_pseudo(item, "stream")
        data = objects[item["payload_id"]]
        seg1 = expected_bytes("stream_seg1")
        seg2 = expected_bytes("stream_seg2")
        if data != expected_bytes("stream_boundary"):
            fail(
                "stream: TCP stream alert must store the reassembled to-server stream "
                "from the stream base"
            )
        if data in (seg1, seg2):
            fail("stream: alert stored one segment instead of the reassembled stream")
        if b"CROSS_BOUNDARY_TOKEN" not in data:
            fail("stream: reassembled evidence does not contain the cross-boundary token")

    if args.case == "jumbo":
        jumbo = by_sid.get(sids["jumbo"], [])
        if len(jumbo) != 1:
            fail(f"jumbo: expected 1 alert, got {len(jumbo)}")
        if jumbo[0]["payload_source"] != "packet":
            fail("jumbo: UDP alert must be payload_source=packet")
        size = jumbo[0]["payload_size"]
        if size <= 4096:
            fail(f"jumbo: payload_size {size} does not prove the absence of a 4 KiB cap")
        if size != len(expected_bytes("jumbo")):
            fail("jumbo: payload_size does not match the 6000-byte fixture payload")
        if objects[jumbo[0]["payload_id"]] != expected_bytes("jumbo"):
            fail("jumbo: packet evidence is not the full 6000-byte datagram payload")

    if args.case in {"stress", "stress_workers"}:
        label = args.case
        if len(alerts) != 100:
            fail(f"{label}: expected 100 alert lines, got {len(alerts)}")
        if any(item["payload_source"] != "packet" for item in alerts):
            fail(f"{label}: every stress alert must be payload_source=packet")
        if len({item["payload_id"] for item in alerts}) != 100:
            fail(f"{label}: expected 100 distinct content objects")
        if len({item["event_id"] for item in alerts}) != 100:
            fail(f"{label}: expected 100 unique event_id values under concurrent writes")
        if len(objects) != 100:
            fail(f"{label}: expected 100 payload objects, got {len(objects)}")

    if args.case in {"stream_limit", "stream_limit_after_cap"}:
        limit_case = case.get("stream_limit")
        if not isinstance(limit_case, dict):
            fail(f"{args.case}: manifest is missing the stream_limit cap metadata")
        limit = limit_case.get("limit")
        if not is_int(limit) or limit <= 0:
            fail(f"{args.case}: invalid cap in manifest: {limit!r}")
        full = expected_bytes(limit_case["full_stream"])
        prefix = expected_bytes(
            "stream_limit_prefix"
            if args.case == "stream_limit"
            else "stream_limit_after_cap_prefix"
        )
        if len(full) <= limit:
            fail(
                f"{args.case}: fixture stream is only {len(full)} bytes; it must exceed "
                f"the {limit}-byte cap"
            )
        if prefix != full[:limit]:
            fail(f"{args.case}: manifest prefix is not the stream base up to the cap")
        stream_alerts = by_sid.get(sids["stream_limit" if args.case == "stream_limit"
                                            else "stream_limit_after_cap"], [])
        if len(stream_alerts) != 1:
            fail(f"{args.case}: expected 1 alert, got {len(stream_alerts)}")
        item = stream_alerts[0]
        if item["payload_source"] != "stream":
            fail(f"{args.case}: capped evidence must be payload_source=stream")
        if item.get("payload_truncated") is not True:
            fail(f"{args.case}: evidence reaching the cap must set payload_truncated=true")
        if item.get("stream_direction") != "to_server":
            fail(f"{args.case}: stream_direction must be to_server")
        data = objects[item["payload_id"]]
        if len(data) > limit:
            fail(f"{args.case}: stored {len(data)} bytes, above the {limit}-byte cap")
        if len(data) != limit:
            fail(
                f"{args.case}: truncation must store exactly the cap ({limit} bytes), "
                f"got {len(data)}"
            )
        if item["payload_size"] != limit:
            fail(f"{args.case}: payload_size {item['payload_size']} != cap {limit}")
        if data != prefix:
            fail(f"{args.case}: stored bytes are not the stream base prefix")
        if data == full:
            fail(f"{args.case}: the full stream was stored despite the cap")
        token = limit_case["token"].encode("ascii")
        token_offset = limit_case.get("token_offset")
        if not is_int(token_offset) or token_offset < 0:
            fail(f"{args.case}: invalid token_offset in manifest: {token_offset!r}")
        token_inside = token_offset < limit
        if bool(limit_case.get("token_inside_cap", token_inside)) != token_inside:
            fail(
                f"{args.case}: manifest token_inside_cap disagrees with "
                f"token_offset={token_offset} and limit={limit}"
            )
        if token_inside:
            # The token is inside the retained window; this case proves the
            # evidence can still locate a match that fell inside the cap.
            if token not in data:
                fail(f"{args.case}: retained prefix does not contain the in-cap hit token")
        else:
            # Token-after-cap: detection matched beyond the cap, but the stored
            # stream window must not contain it.  This is the explicit boundary
            # that stream evidence does not always locate the hit token.
            if token in full[:limit]:
                fail(f"{args.case}: invalid fixture; token is inside the retained prefix")
            if token in data:
                fail(
                    f"{args.case}: evidence contains the hit token even though it starts "
                    f"at offset {token_offset}, beyond the {limit}-byte cap"
                )
            if token not in full:
                fail(f"{args.case}: invalid fixture; token is not in the full stream")
        print(
            f"{args.case}: token_offset={token_offset} cap={limit} "
            f"token_inside_cap={token_inside}"
        )

    if args.case == "flow_timeout":
        meta = case.get("flow_timeout")
        if not isinstance(meta, dict):
            fail("flow_timeout: manifest is missing the flow-timeout metadata")
        items = by_sid.get(sids["flow_timeout"], [])
        if len(items) != 1:
            fail(f"flow_timeout: expected 1 alert, got {len(items)}")
        item = items[0]
        assert_flow_timeout_pseudo(item, "flow_timeout")
        if item.get("direction") != "to_server":
            fail(f"flow_timeout: direction must be to_server, got {item.get('direction')!r}")
        assert_stream_evidence(item, "to_server", "flow_timeout")
        data = objects[item["payload_id"]]
        if data != expected_bytes(meta["evidence"]):
            fail(
                "flow_timeout: evidence is not seg1 + gap marker + reassembled tail; "
                f"got {len(data)} bytes"
            )
        if data != expected_bytes(meta["seg1"]) + (
            f"[{meta['gap_bytes']} bytes missing]".encode("ascii")
        ) + expected_bytes(meta["seg2"]):
            fail("flow_timeout: evidence does not use the explicit gap-marker form")
        token = meta["token"].encode("ascii")
        if token not in data:
            fail("flow_timeout: evidence does not contain the post-gap hit token")
        if token in expected_bytes(meta["seg1"]):
            fail("flow_timeout: fixture is invalid; token must not be in the pre-gap segment")
        if len(data) >= 2560:
            fail(
                "flow_timeout: fixture must stay below the 2560-byte chunk size to "
                "exercise the flow-flush path"
            )

    if args.case == "app_state":
        meta = case.get("app_state")
        if not isinstance(meta, dict):
            fail("app_state: manifest is missing the app-layer metadata")

        # UDP DNS app-layer rule: detected on the wire packet, evidence is the
        # current DNS payload (payload_source=packet).
        dns_items = by_sid.get(sids["dns_state"], [])
        if len(dns_items) != 1:
            fail(f"app_state: expected 1 DNS alert, got {len(dns_items)}")
        dns_item = dns_items[0]
        if dns_item["proto"] != "UDP":
            fail(f"app_state: DNS alert proto must be UDP, got {dns_item['proto']!r}")
        if dns_item["payload_source"] != "packet":
            fail("app_state: DNS app-layer alert must use payload_source=packet")
        if dns_item.get("app_proto") != "dns":
            fail(
                "app_state: DNS alert must report app_proto=dns (proves the "
                f"app-layer state match), got {dns_item.get('app_proto')!r}"
            )
        if "stream_direction" in dns_item:
            fail("app_state: packet evidence must not carry stream_direction")
        assert_wire_packet(dns_item, "app_state DNS")
        dns_bytes = objects[dns_item["payload_id"]]
        if dns_bytes != expected_bytes("dns_state"):
            fail("app_state: DNS evidence is not the DNS query payload")
        if meta["dns_token"].encode("ascii") not in dns_bytes:
            fail("app_state: DNS evidence does not contain the dns.query token")

        # TCP HTTP app-layer rule: the request is parsed when the flow is
        # flushed, so STATE_MATCH runs on the to_server pseudo packet and the
        # evidence is the reassembled client stream.
        http_items = by_sid.get(sids["http_state"], [])
        if len(http_items) != 1:
            fail(f"app_state: expected 1 HTTP alert, got {len(http_items)}")
        http_item = http_items[0]
        if http_item["proto"] != "TCP":
            fail(f"app_state: HTTP alert proto must be TCP, got {http_item['proto']!r}")
        if http_item.get("direction") != "to_server":
            fail(
                f"app_state: HTTP request direction must be to_server, "
                f"got {http_item.get('direction')!r}"
            )
        if http_item.get("app_proto") != "http":
            fail(
                "app_state: HTTP alert must report app_proto=http (proves the "
                f"app-layer state match), got {http_item.get('app_proto')!r}"
            )
        assert_flow_timeout_pseudo(http_item, "app_state HTTP")
        assert_stream_evidence(http_item, "to_server", "app_state HTTP")
        http_bytes = objects[http_item["payload_id"]]
        if http_bytes != expected_bytes("http_state"):
            fail("app_state: HTTP evidence is not the reassembled request stream")
        if meta["http_token"].encode("ascii") not in http_bytes:
            fail("app_state: HTTP evidence does not contain the http.uri token")
        if meta["http_method"].encode("ascii") not in http_bytes:
            fail("app_state: HTTP evidence does not contain the http.method token")

    if args.case == "ack_state":
        meta = case.get("ack_state")
        if not isinstance(meta, dict):
            fail("ack_state: manifest is missing the client-ACK metadata")

        expected_direction = meta.get("expected_packet_direction")
        if expected_direction != "to_server":
            fail(
                "ack_state: manifest must record the actual client-ACK placement "
                f"(expected_packet_direction=to_server), got {expected_direction!r}"
            )
        expected_pcap_cnt = meta.get("expected_pcap_cnt")
        if not is_int(expected_pcap_cnt) or expected_pcap_cnt <= 0:
            fail(
                "ack_state: manifest expected_pcap_cnt must be a positive integer, "
                f"got {expected_pcap_cnt!r}"
            )

        items = by_sid.get(sids["ack_state"], [])
        if len(items) != 1:
            fail(f"ack_state: expected 1 alert, got {len(items)}")
        item = items[0]
        if item["proto"] != "TCP":
            fail(f"ack_state: alert proto must be TCP, got {item['proto']!r}")
        if item.get("app_proto") != "http":
            fail(
                "ack_state: alert must report app_proto=http (proves the "
                f"app-layer state match), got {item.get('app_proto')!r}"
            )

        # This case fixes the placement the fixture actually produces: the HTTP
        # app-layer STATE_MATCH is raised on the client ACK (wire packet
        # client:40032 -> server:80, direction=to_server, pcap_cnt=7) after the
        # request/response exchange, while the rule inspected the to_server
        # request stream.  If the alert lands on the request packet, the server
        # ACK, or the flow-timeout pseudo packet, this run did not exercise the
        # client-ACK placement: fail rather than silently passing.  A server ACK
        # (to_client) raising STATE_MATCH is NOT covered by this fixture.
        assert_wire_packet(item, "ack_state")
        if item.get("src_port") != meta.get("sport") or item.get("dest_port") != meta.get("dport"):
            fail(
                "ack_state: alert tuple must be client:40032 -> server:80, "
                f"got {item.get('src_port')}->{item.get('dest_port')}"
            )
        if item.get("direction") != expected_direction:
            fail(
                "ack_state: the alert packet direction is "
                f"{item.get('direction')!r}, not the expected client ACK direction "
                f"{expected_direction!r} (client:40032 -> server:80). This fixture did "
                "not exercise the client-ACK STATE_MATCH placement; this is a hard "
                "failure, not a skip."
            )
        if item.get("pcap_cnt") != expected_pcap_cnt:
            fail(
                "ack_state: expected the STATE_MATCH on the client ACK at "
                f"pcap_cnt={expected_pcap_cnt}, got pcap_cnt={item.get('pcap_cnt')!r}. "
                "The alert landed on another packet, so the client-ACK placement is "
                "not covered by this run (hard failure, not a skip)."
            )

        if item.get("match_type") != "state":
            fail(
                "ack_state: match_type must be 'state' for an app-layer STATE_MATCH, "
                f"got {item.get('match_type')!r}; without it a stream alert would not "
                "prove the app-layer state path"
            )
        if item["payload_source"] != "stream":
            fail(
                "ack_state: the rule inspected the to_server stream, so evidence must be "
                f"payload_source=stream, got {item['payload_source']!r} (no_payload or "
                "packet evidence is wrong here)"
            )
        if item.get("stream_direction") != meta.get("expected_stream_direction", "to_server"):
            fail(
                "ack_state: stream_direction must be the inspected to_server direction, "
                f"got {item.get('stream_direction')!r}"
            )
        if item.get("payload_truncated") is not False:
            fail("ack_state: a short request stream must not be marked truncated")
        stream_offset = item.get("stream_offset")
        if not is_int(stream_offset) or stream_offset < 0:
            fail(f"ack_state: invalid stream_offset: {stream_offset!r}")

        data = objects[item["payload_id"]]
        request = expected_bytes("ack_state_request")
        if data != request:
            fail(
                "ack_state: evidence is not the inspected request stream; the response "
                f"or another stream was selected (got {len(data)} bytes)"
            )
        method = meta["http_method"].encode("ascii")
        token = meta["http_token"].encode("ascii")
        if method not in data:
            fail("ack_state: request evidence does not contain the http.method token")
        if token not in data:
            fail("ack_state: request evidence does not contain the http.uri token")
        response_token = meta["response_token"].encode("ascii")
        if response_token in data:
            fail("ack_state: evidence contains the server response bytes, not the request")
        print(
            "ack_state: client-ACK STATE_MATCH verified "
            f"(wire direction=to_server, pcap_cnt={expected_pcap_cnt}, "
            "stream_direction=to_server, match_type=state, "
            f"{len(data)} request bytes)"
        )

    if args.case == "to_client":
        items = by_sid.get(sids["to_client"], [])
        if len(items) != 1:
            fail(f"to_client: expected 1 alert, got {len(items)}")
        item = items[0]
        if item.get("direction") != "to_client":
            fail(f"to_client: direction must be to_client, got {item.get('direction')!r}")
        if item.get("src_port") != 10014 or item.get("dest_port") != 40014:
            fail(
                "to_client: alert tuple must be server:10014 -> client:40014, "
                f"got {item.get('src_port')}->{item.get('dest_port')}"
            )
        assert_flow_timeout_pseudo(item, "to_client")
        assert_stream_evidence(item, "to_client", "to_client")
        data = objects[item["payload_id"]]
        if data != expected_bytes("to_client_response"):
            fail("to_client: evidence is not the reassembled server response stream")
        if b"TO_CLIENT_TOKEN" not in data:
            fail("to_client: evidence does not contain the to_client hit token")

    if args.case == "icmp_no_payload":
        meta = case.get("icmp")
        if not isinstance(meta, dict):
            fail("icmp_no_payload: manifest is missing the ICMP metadata")
        items = by_sid.get(sids["icmp_no_payload"], [])
        if len(items) != 2:
            fail(f"icmp_no_payload: expected 2 alerts, got {len(items)}")
        for item in items:
            if item["proto"] != "ICMP":
                fail(f"icmp_no_payload: proto must be ICMP, got {item['proto']!r}")
            if item["payload_source"] != "none":
                fail(
                    "icmp_no_payload: non TCP/UDP match must be payload_source=none, "
                    f"got {item['payload_source']!r}"
                )
            if item["payload_size"] != 0:
                fail(
                    f"icmp_no_payload: payload_size must be 0, got {item['payload_size']}"
                )
            if item["upload_status"] != "no_payload":
                fail(
                    "icmp_no_payload: upload_status must be no_payload, "
                    f"got {item['upload_status']!r}"
                )
            if item.get("direction") != "to_server":
                fail(
                    f"icmp_no_payload: direction must be to_server, "
                    f"got {item.get('direction')!r}"
                )
            for key in (
                "src_port",
                "dest_port",
                "payload_id",
                "payload_sha256",
                "minio_bucket",
                "minio_key",
                "payload_minio_path",
                "stream_direction",
            ):
                if key in item:
                    fail(f"icmp_no_payload: ICMP alert must omit '{key}'")
            assert_wire_packet(item, "icmp_no_payload")
        if objects:
            fail(
                "icmp_no_payload: ICMP payload bytes must never be stored; "
                f"found objects {sorted(objects)}"
            )
        if meta.get("matched_payload_bytes", 0) <= 0:
            fail("icmp_no_payload: fixture must include an ICMP packet with payload bytes")

    strict = []
    for item in alerts:
        strict.append(
            {
                "event_id": item["event_id"],
                "sid": item["alert"]["signature_id"],
                "payload_id": item.get("payload_id"),
                "payload_size": item["payload_size"],
                "payload_source": item["payload_source"],
                "payload_truncated": bool(item.get("payload_truncated", False)),
                "stream_direction": item.get("stream_direction"),
                "match_type": item.get("match_type"),
                "upload_status": item["upload_status"],
                "pkt_src": item.get("pkt_src"),
                "pcap_cnt": item.get("pcap_cnt"),
                "src": f"{item['src_ip']}:{item.get('src_port')}",
                "dst": f"{item['dest_ip']}:{item.get('dest_port')}",
                "proto": item["proto"],
            }
        )
    print(f"case {args.case}: verified {len(alerts)} alert(s), {len(objects)} object(s)")
    print(json.dumps(strict, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
