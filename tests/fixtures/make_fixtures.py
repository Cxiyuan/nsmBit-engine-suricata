#!/usr/bin/env python3
"""Generate deterministic TEST-NET pcaps, Suricata rules, and a manifest.

Everything here is produced from source so no opaque binary fixture is
committed. Only the Python standard library is used; the script runs on a
stock GitHub Actions runner from the repository root:

    python3 tests/fixtures/make_fixtures.py tests/fixtures/generated

Scenarios (one pcap per scenario):
  basic      UDP hit, TCP single-packet hit, no-payload SYN hit, same-packet
             two-alert hit, out-of-order segment hit, retransmitted packet hit.
  stream     TCP stream rule whose content spans two segments; the alert must
             store the second (current/triggering) packet payload, not the
             reassembled stream and not the concatenation.
  jumbo      One 6000-byte UDP application payload (single Ethernet frame).
  stress     100 independent UDP alerts, one per packet, for JSONL integrity.
  negative   Benign UDP/TCP traffic that matches no rule (zero alerts).

The manifest records the exact expected payload bytes (base64), sha256, size,
rules and per-case expected alerts; tests/verify_alerts.py is the oracle.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import struct
import sys

# Fixed time base keeps pcaps byte-for-byte reproducible.
BASE_TS = 1704067200  # 2024-01-01T00:00:00Z
PCAP_MAGIC = 0xA1B2C3D4
PCAP_SNAPLEN = 262144
LINKTYPE_ETHERNET = 1

SRC_MAC = bytes.fromhex("020000000001")
DST_MAC = bytes.fromhex("020000000002")
CLIENT_IP = ipaddress.IPv4Address("192.0.2.10").packed  # TEST-NET-1
SERVER_IP = ipaddress.IPv4Address("198.51.100.10").packed  # TEST-NET-2
CLIENT_IP_STR = "192.0.2.10"
SERVER_IP_STR = "198.51.100.10"

IPPROTO_TCP = 6
IPPROTO_UDP = 17

# TCP flag bits.
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10

# Rule sids. Keep in sync with the expected alerts below.
SID_UDP_HIT = 1000101
SID_TCP_SINGLE = 1000102
SID_TCP_STREAM = 1000103
SID_JUMBO = 1000104
SID_SYN_NO_PAYLOAD = 1000105
SID_MULTI_A = 1000106
SID_MULTI_B = 1000107
SID_OOO = 1000108
SID_RETX = 1000109
SID_STRESS = 1000110

# Application payloads. Every marker is unique per scenario so a stray match
# is immediately visible.
PAYLOAD_UDP_HIT = b"NSMBIT-SUR|UDP_HIT_TOKEN|udp-application-payload|" + b"u" * 24
PAYLOAD_TCP_SINGLE = b"NSMBIT-SUR|TCP_SINGLE_TOKEN|one-packet-rule|" + b"t" * 32
PAYLOAD_MULTI = b"NSMBIT-SUR|MULTI_ALERT_TOKEN|shared-content-object|" + b"m" * 12
PAYLOAD_OOO_SEG1 = b"NSMBIT-SUR|OOO_FIRST_SEGMENT_NO_MATCH|" + b"a" * 12
PAYLOAD_OOO_SEG2 = b"NSMBIT-SUR|OOO_PAYLOAD_TOKEN|arrives-first|" + b"b" * 12
PAYLOAD_RETX = b"NSMBIT-SUR|RETX_PAYLOAD_TOKEN|retransmitted-packet|" + b"r" * 12
PAYLOAD_STREAM_SEG1 = b"NSMBIT-SUR|CROSS_"
PAYLOAD_STREAM_SEG2 = b"BOUNDARY_TOKEN|stream-tail|" + b"s" * 24
PAYLOAD_NEGATIVE_UDP = b"NSMBIT-SUR|BENIGN_UDP|no-rule-matches-this|" + b"n" * 16
PAYLOAD_NEGATIVE_TCP = b"NSMBIT-SUR|BENIGN_TCP|no-rule-matches-this|" + b"z" * 16

JUMBO_PREFIX = b"NSMBIT-SUR|JUMBO|"
JUMBO_MARKER = b"JUMBO_END_TOKEN"
JUMBO_SIZE = 6000
PAYLOAD_JUMBO = (
    JUMBO_PREFIX
    + b"J" * (JUMBO_SIZE - len(JUMBO_PREFIX) - len(JUMBO_MARKER))
    + JUMBO_MARKER
)

STRESS_COUNT = 100
STRESS_PORT = 10010


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for (word,) in struct.iter_unpack("!H", data):
        total += word
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def l4_checksum(src_ip: bytes, dst_ip: bytes, proto: int, segment: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, proto, len(segment))
    value = checksum(pseudo + segment)
    return value if value != 0 else 0xFFFF


def ethernet_ipv4(
    src_ip: bytes,
    dst_ip: bytes,
    proto: int,
    l4: bytes,
    ip_id: int,
) -> bytes:
    total_length = 20 + len(l4)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # version 4, IHL 5
        0,
        total_length,
        ip_id & 0xFFFF,
        0x4000,  # don't fragment
        64,
        proto,
        0,
        src_ip,
        dst_ip,
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return DST_MAC + SRC_MAC + struct.pack("!H", 0x0800) + header + l4


def udp_packet(
    src_port: int,
    dst_port: int,
    payload: bytes,
    ip_id: int,
    src_ip: bytes = CLIENT_IP,
    dst_ip: bytes = SERVER_IP,
) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", src_port, dst_port, length, 0)
    value = l4_checksum(src_ip, dst_ip, IPPROTO_UDP, header + payload)
    header = struct.pack("!HHHH", src_port, dst_port, length, value)
    return ethernet_ipv4(src_ip, dst_ip, IPPROTO_UDP, header + payload, ip_id)


def tcp_packet(
    src_ip: bytes,
    dst_ip: bytes,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    ip_id: int,
    window: int = 64240,
) -> bytes:
    data_offset_flags = (5 << 12) | flags
    header = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset_flags,
        window,
        0,
        0,
    )
    segment = header + payload
    value = l4_checksum(src_ip, dst_ip, IPPROTO_TCP, segment)
    segment = segment[:16] + struct.pack("!H", value) + segment[18:]
    return ethernet_ipv4(src_ip, dst_ip, IPPROTO_TCP, segment, ip_id)


class Builder:
    def __init__(self) -> None:
        self.frames: list[bytes] = []
        self.ip_id = 0x2000
        self.seq = 1000

    def next_ip_id(self) -> int:
        value = self.ip_id
        self.ip_id += 1
        return value

    def append(self, frame: bytes) -> None:
        self.frames.append(frame)

    def handshake(self, sport: int, dport: int) -> tuple[int, int]:
        """Client/server handshake; returns (client_next_seq, server_next_seq)."""
        cseq = 1000 + (sport % 1000)
        sseq = 5000 + (dport % 1000)
        self.append(
            tcp_packet(
                CLIENT_IP, SERVER_IP, sport, dport, cseq, 0, SYN, b"", self.next_ip_id()
            )
        )
        self.append(
            tcp_packet(
                SERVER_IP,
                CLIENT_IP,
                dport,
                sport,
                sseq,
                cseq + 1,
                SYN | ACK,
                b"",
                self.next_ip_id(),
            )
        )
        self.append(
            tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                sport,
                dport,
                cseq + 1,
                sseq + 1,
                ACK,
                b"",
                self.next_ip_id(),
            )
        )
        return cseq + 1, sseq + 1

    def tcp_data(
        self,
        sport: int,
        dport: int,
        seq: int,
        ack: int,
        payload: bytes,
        flags: int = PSH | ACK,
    ) -> bytes:
        frame = tcp_packet(
            CLIENT_IP,
            SERVER_IP,
            sport,
            dport,
            seq,
            ack,
            flags,
            payload,
            self.next_ip_id(),
        )
        self.append(frame)
        return frame

    def write(self, path: str) -> None:
        global_header = struct.pack(
            "<IHHIIII",
            PCAP_MAGIC,
            2,
            4,
            0,
            0,
            PCAP_SNAPLEN,
            LINKTYPE_ETHERNET,
        )
        chunks = [global_header]
        for index, frame in enumerate(self.frames):
            usec = (index * 1000) % 1_000_000
            sec = BASE_TS + (index * 1000) // 1_000_000
            chunks.append(
                struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
            )
        data = b"".join(chunks)
        with open(path, "wb") as handle:
            handle.write(data)
        with open(path, "rb") as handle:
            written = handle.read()
        if written != data:
            raise RuntimeError(f"short read/write while generating {path}")
        print(f"wrote {path}: {len(self.frames)} packets, {len(data)} bytes")


def rules_text() -> str:
    return "\n".join(
        [
            'alert udp any any -> any 10001 (msg:"NSMBIT SUR UDP HIT"; '
            'content:"UDP_HIT_TOKEN"; sid:1000101; rev:1; '
            "classtype:protocol-command-decode;)",
            'alert tcp any any -> any 10003 (msg:"NSMBIT SUR TCP SINGLE"; '
            'flow:stateless; content:"TCP_SINGLE_TOKEN"; sid:1000102; rev:1; '
            "classtype:protocol-command-decode;)",
            'alert tcp any any -> any 10004 (msg:"NSMBIT SUR TCP STREAM"; '
            'flow:to_server,established; content:"CROSS_BOUNDARY_TOKEN"; '
            "sid:1000103; rev:1; classtype:protocol-command-decode;)",
            'alert udp any any -> any 10005 (msg:"NSMBIT SUR JUMBO"; '
            'content:"JUMBO_END_TOKEN"; sid:1000104; rev:1; '
            "classtype:protocol-command-decode;)",
            'alert tcp any any -> any 10006 (msg:"NSMBIT SUR SYN NO PAYLOAD"; '
            "flags:S; sid:1000105; rev:1; classtype:attempted-recon;)",
            'alert tcp any any -> any 10007 (msg:"NSMBIT SUR MULTI A"; '
            'flow:stateless; content:"MULTI_ALERT_TOKEN"; sid:1000106; rev:1; '
            "classtype:misc-activity;)",
            'alert tcp any any -> any 10007 (msg:"NSMBIT SUR MULTI B"; '
            'flow:stateless; content:"MULTI_ALERT_TOKEN"; sid:1000107; rev:1; '
            "classtype:misc-activity;)",
            'alert tcp any any -> any 10008 (msg:"NSMBIT SUR OOO"; '
            'flow:stateless; content:"OOO_PAYLOAD_TOKEN"; sid:1000108; rev:1; '
            "classtype:misc-activity;)",
            'alert tcp any any -> any 10009 (msg:"NSMBIT SUR RETX"; '
            'flow:stateless; content:"RETX_PAYLOAD_TOKEN"; sid:1000109; rev:1; '
            "classtype:misc-activity;)",
            'alert udp any any -> any 10010 (msg:"NSMBIT SUR STRESS"; '
            'content:"STRESS_TOKEN"; sid:1000110; rev:1; '
            "classtype:misc-activity;)",
            "",
        ]
    )


def payload_entry(data: bytes) -> dict:
    return {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "b64": base64.b64encode(data).decode("ascii"),
    }


def expected(sid: int, payload_name, sport: int, dport: int, proto: str) -> dict:
    return {
        "sid": sid,
        "payload": payload_name,
        "src_port": sport,
        "dst_port": dport,
        "proto": proto,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("outdir")
    args = parser.parse_args(argv[1:])
    outdir = args.outdir
    os.makedirs(outdir, exist_ok=True)

    payloads = {
        "udp_hit": payload_entry(PAYLOAD_UDP_HIT),
        "tcp_single": payload_entry(PAYLOAD_TCP_SINGLE),
        "multi": payload_entry(PAYLOAD_MULTI),
        "ooo_seg1": payload_entry(PAYLOAD_OOO_SEG1),
        "ooo_seg2": payload_entry(PAYLOAD_OOO_SEG2),
        "retx": payload_entry(PAYLOAD_RETX),
        "stream_seg1": payload_entry(PAYLOAD_STREAM_SEG1),
        "stream_seg2": payload_entry(PAYLOAD_STREAM_SEG2),
        "jumbo": payload_entry(PAYLOAD_JUMBO),
        "negative_udp": payload_entry(PAYLOAD_NEGATIVE_UDP),
        "negative_tcp": payload_entry(PAYLOAD_NEGATIVE_TCP),
    }
    stress_payloads = []
    for index in range(STRESS_COUNT):
        data = (
            f"NSMBIT-SUR|STRESS_TOKEN|index={index:03d}|".encode("ascii")
            + bytes([65 + (index % 26)]) * (64 + index)
        )
        name = f"stress_{index:03d}"
        payloads[name] = payload_entry(data)
        stress_payloads.append(name)

    # --- basic.pcap ---------------------------------------------------------
    basic = Builder()
    # UDP hit.
    basic.append(udp_packet(40001, 10001, PAYLOAD_UDP_HIT, basic.next_ip_id()))
    # TCP one-packet rule hit.
    seq, ack = basic.handshake(40003, 10003)
    basic.tcp_data(40003, 10003, seq, ack, PAYLOAD_TCP_SINGLE)
    # SYN-only hit: no application payload, no object may be created.
    basic.append(
        tcp_packet(
            CLIENT_IP, SERVER_IP, 40006, 10006, 7777, 0, SYN, b"", basic.next_ip_id()
        )
    )
    # Same packet triggers two rules (two sids, one shared object).
    seq, ack = basic.handshake(40007, 10007)
    basic.tcp_data(40007, 10007, seq, ack, PAYLOAD_MULTI)
    # Out-of-order: the later segment (with the marker) arrives first.
    seq, ack = basic.handshake(40008, 10008)
    basic.tcp_data(40008, 10008, seq + len(PAYLOAD_OOO_SEG1), ack, PAYLOAD_OOO_SEG2)
    basic.tcp_data(40008, 10008, seq, ack, PAYLOAD_OOO_SEG1)
    # Retransmission: the exact same frame is sent twice.
    seq, ack = basic.handshake(40009, 10009)
    retx_frame = basic.tcp_data(40009, 10009, seq, ack, PAYLOAD_RETX)
    basic.append(retx_frame)
    basic.write(os.path.join(outdir, "basic.pcap"))

    # --- stream.pcap --------------------------------------------------------
    stream = Builder()
    seq, ack = stream.handshake(40004, 10004)
    stream.tcp_data(40004, 10004, seq, ack, PAYLOAD_STREAM_SEG1)
    stream.tcp_data(
        40004, 10004, seq + len(PAYLOAD_STREAM_SEG1), ack, PAYLOAD_STREAM_SEG2
    )
    stream.write(os.path.join(outdir, "stream.pcap"))

    # --- jumbo.pcap ---------------------------------------------------------
    jumbo = Builder()
    jumbo.append(udp_packet(40005, 10005, PAYLOAD_JUMBO, jumbo.next_ip_id()))
    jumbo.write(os.path.join(outdir, "jumbo.pcap"))

    # --- stress.pcap --------------------------------------------------------
    stress = Builder()
    for index, name in enumerate(stress_payloads):
        data = base64.b64decode(payloads[name]["b64"])
        stress.append(udp_packet(41000 + index, STRESS_PORT, data, stress.next_ip_id()))
    stress.write(os.path.join(outdir, "stress.pcap"))

    # --- negative.pcap ------------------------------------------------------
    negative = Builder()
    negative.append(
        udp_packet(40002, 10002, PAYLOAD_NEGATIVE_UDP, negative.next_ip_id())
    )
    negative.append(udp_packet(40012, 10012, b"", negative.next_ip_id()))
    seq, ack = negative.handshake(40011, 10011)
    negative.tcp_data(40011, 10011, seq, ack, PAYLOAD_NEGATIVE_TCP)
    negative.write(os.path.join(outdir, "negative.pcap"))

    with open(os.path.join(outdir, "rules.rules"), "w", encoding="ascii") as handle:
        handle.write(rules_text())

    cases = {
        "basic": {
            "pcap": "basic.pcap",
            "expect_alerts": [
                expected(SID_UDP_HIT, "udp_hit", 40001, 10001, "UDP"),
                expected(SID_TCP_SINGLE, "tcp_single", 40003, 10003, "TCP"),
                expected(SID_SYN_NO_PAYLOAD, None, 40006, 10006, "TCP"),
                expected(SID_MULTI_A, "multi", 40007, 10007, "TCP"),
                expected(SID_MULTI_B, "multi", 40007, 10007, "TCP"),
                expected(SID_OOO, "ooo_seg2", 40008, 10008, "TCP"),
                expected(SID_RETX, "retx", 40009, 10009, "TCP"),
                expected(SID_RETX, "retx", 40009, 10009, "TCP"),
            ],
        },
        "stream": {
            "pcap": "stream.pcap",
            "expect_alerts": [
                expected(SID_TCP_STREAM, "stream_seg2", 40004, 10004, "TCP"),
            ],
        },
        "jumbo": {
            "pcap": "jumbo.pcap",
            "expect_alerts": [
                expected(SID_JUMBO, "jumbo", 40005, 10005, "UDP"),
            ],
        },
        "stress": {
            "pcap": "stress.pcap",
            "expect_alerts": [
                expected(SID_STRESS, name, 41000 + index, STRESS_PORT, "UDP")
                for index, name in enumerate(stress_payloads)
            ],
        },
        "negative": {
            "pcap": "negative.pcap",
            "expect_alerts": [],
        },
    }

    manifest = {
        "test_net": [CLIENT_IP_STR, SERVER_IP_STR],
        "bucket": "nsmbit-suricata-alerts",
        "prefix": "suricata/",
        "rules_sids": {
            "udp_hit": SID_UDP_HIT,
            "tcp_single": SID_TCP_SINGLE,
            "tcp_stream": SID_TCP_STREAM,
            "jumbo": SID_JUMBO,
            "syn_no_payload": SID_SYN_NO_PAYLOAD,
            "multi_a": SID_MULTI_A,
            "multi_b": SID_MULTI_B,
            "ooo": SID_OOO,
            "retx": SID_RETX,
            "stress": SID_STRESS,
        },
        "payloads": payloads,
        "cases": cases,
    }
    with open(os.path.join(outdir, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")

    print(
        "wrote manifest: cases="
        + ",".join(sorted(cases))
        + f" payloads={len(payloads)} alerts="
        + ",".join(f"{name}:{len(case['expect_alerts'])}" for name, case in sorted(cases.items()))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
