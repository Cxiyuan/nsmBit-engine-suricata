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
             store the reassembled to-server stream evidence from the stream
             base, not a single packet and not an arrival-order concatenation.
  stream_limit  One TCP stream larger than the configured stream-evidence cap;
             the alert must store a truncated prefix and set payload_truncated.
             token-in-prefix: the match token is before the cap, so the retained
             prefix still contains it (the rule matched inside the stored bytes).
  stream_limit_after_cap  Same cap, but the match token is AFTER the cap.  The
             evidence must still be truncated at the cap and must NOT contain
             the token; stream evidence is a window, not a guarantee that the
             matched token is present.
  ack_state  HTTP request followed by a server ACK and a response, then the
             client ACK.  In this fixture Suricata raises the HTTP rule's
             app-layer STATE_MATCH on that client ACK: a wire packet
             client:40032 -> server:80 with direction=to_server and
             pcap_cnt=7.  The rule inspected the to_server request stream, so
             the evidence must be the request bytes (method/URI token), never
             the response.  This does NOT exercise a server ACK (to_client)
             raising STATE_MATCH; that reverse placement is a recorded
             coverage gap, not a claim.
  flow_timeout  Short TCP flow with a permanent gap: only the flow-timeout
             pseudo packet can inspect the token-bearing tail, so pkt_src must
             be "stream (flow timeout)", pcap_cnt must be 0, and the evidence
             must be seg1 + "[N bytes missing]" + seg2.
  app_state  DNS app-layer query (STATE_MATCH, UDP packet evidence) and an HTTP
             app-layer request (STATE_MATCH, TCP stream evidence parsed on the
             flow-timeout pseudo packet).
  to_client  Server-to-client response hit, only inspectable on the to_client
             flow-timeout pseudo packet; stream_direction must be to_client.
  icmp_no_payload  ICMP echo hits with and without payload bytes; non TCP/UDP
             matches must be payload_source=none with no object.
  jumbo      One 6000-byte UDP application payload (single Ethernet frame).
  stress     100 independent UDP alerts, one per packet, for JSONL integrity.
  stress_workers  The same frames, run by CI with --runmode autofp and more
             than one FlowWorker thread to exercise the alert-writer mutex.
  negative   Benign UDP/TCP traffic that matches no rule (zero alerts).

Evidence contract (D-074):
  * UDP/packet-level hits store the current packet application payload and are
    marked payload_source=packet.
  * TCP hits are inspected by Suricata's stream engine.  TCP data flows are
    acknowledged by the server (ACK of the highest contiguous client byte) so
    the reassembled stream is available to StreamReassembleLog().  With the
    deterministic 2560-byte chunk size, short flows are inspected on the
    flow-timeout pseudo packet at pcap end; that is the expected placement and
    the verifier asserts the pseudo-packet fields there, not a packet payload.
  * Stream evidence is a capped window, not a guarantee that the matched token
    is inside the stored bytes.  stream_limit puts the token inside the retained
    prefix; stream_limit_after_cap puts it beyond the cap and requires the
    evidence to omit it while still reporting payload_truncated=true.
  * In ack_state the app-layer STATE_MATCH is raised on the client ACK (a wire
    to_server packet) after the request/response exchange; the alert packet
    direction is therefore to_server and agrees with the inspected request
    stream.  The fixture still requires the request evidence (method/URI
    token), never the response.  A server ACK (to_client packet) raising
    STATE_MATCH is NOT constructed by this fixture and is recorded as a
    coverage gap, not silently treated as covered.
  * A pure SYN hit has neither stream nor packet payload, so it must be
    payload_source=none / upload_status=no_payload.
  * Non TCP/UDP hits (ICMP) are explicitly no_payload even when the packet
    carries bytes, because only TCP/UDP application payload may be stored.

The manifest records the exact expected evidence bytes (base64), sha256, size,
the evidence source/direction/truncation, rules and per-case expected alerts;
tests/verify_alerts.py is the oracle.  All addresses remain RFC 5737 TEST-NET.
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
IPPROTO_ICMP = 1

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
SID_STREAM_LIMIT = 1000111
SID_STREAM_LIMIT_AFTER_CAP = 1000112
SID_FLOW_TIMEOUT = 1000120
SID_DNS_STATE = 1000121
SID_HTTP_STATE = 1000122
SID_TO_CLIENT = 1000123
SID_ICMP = 1000124
SID_ACK_STATE = 1000125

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

# Stream-evidence cap fixture.  The plugin cap is supplied through
# EVIDENCE_STREAM_MAX_BYTES by ci.sh; STREAM_LIMIT_BYTES below must match the
# value ci.sh passes.  The stream is 1024 bytes, twice the cap, and the match
# token sits at offset 100 so the truncated prefix still contains it.
STREAM_LIMIT_PORT = 10013
STREAM_LIMIT_BYTES = 512
STREAM_LIMIT_STREAM_SIZE = 1024
STREAM_LIMIT_TOKEN_OFFSET = 100
PAYLOAD_STREAM_LIMIT_TOKEN = b"LIMIT_TRUNC_TOKEN"
PAYLOAD_STREAM_LIMIT = (
    b"L" * STREAM_LIMIT_TOKEN_OFFSET
    + PAYLOAD_STREAM_LIMIT_TOKEN
    + b"M"
    * (STREAM_LIMIT_STREAM_SIZE - STREAM_LIMIT_TOKEN_OFFSET - len(PAYLOAD_STREAM_LIMIT_TOKEN))
)
if len(PAYLOAD_STREAM_LIMIT) != STREAM_LIMIT_STREAM_SIZE:
    raise RuntimeError("stream-limit fixture payload has the wrong size")

# Second cap fixture: the match token is intentionally placed AFTER the cap.
# The rule still matches (detection reads the full stream), but the stored
# stream-window evidence is the capped prefix and must not contain the token.
# This is the oracle for "stream evidence does not always locate the hit token".
STREAM_LIMIT_AFTER_CAP_PORT = 10015
STREAM_LIMIT_AFTER_CAP_BYTES = 512
STREAM_LIMIT_AFTER_CAP_STREAM_SIZE = 1024
STREAM_LIMIT_AFTER_CAP_TOKEN_OFFSET = 700
PAYLOAD_STREAM_LIMIT_AFTER_CAP_TOKEN = b"LIMIT_AFTER_CAP_TOKEN"
PAYLOAD_STREAM_LIMIT_AFTER_CAP = (
    b"L" * STREAM_LIMIT_AFTER_CAP_TOKEN_OFFSET
    + PAYLOAD_STREAM_LIMIT_AFTER_CAP_TOKEN
    + b"M"
    * (
        STREAM_LIMIT_AFTER_CAP_STREAM_SIZE
        - STREAM_LIMIT_AFTER_CAP_TOKEN_OFFSET
        - len(PAYLOAD_STREAM_LIMIT_AFTER_CAP_TOKEN)
    )
)
if len(PAYLOAD_STREAM_LIMIT_AFTER_CAP) != STREAM_LIMIT_AFTER_CAP_STREAM_SIZE:
    raise RuntimeError("stream-limit-after-cap fixture payload has the wrong size")
if STREAM_LIMIT_AFTER_CAP_TOKEN_OFFSET < STREAM_LIMIT_AFTER_CAP_BYTES:
    raise RuntimeError("after-cap token must start at or beyond the configured cap")
if PAYLOAD_STREAM_LIMIT_AFTER_CAP_TOKEN in PAYLOAD_STREAM_LIMIT_AFTER_CAP[
    :STREAM_LIMIT_AFTER_CAP_BYTES
]:
    raise RuntimeError("after-cap token must not be inside the retained prefix")

# --- flow-timeout pseudo-packet fixture ------------------------------------
# A short to-server flow (well below the 2560-byte chunk size) whose tail sits
# beyond a permanent sequence gap and is only ACKed up to the first segment.
# Raw reassembly can inspect the first segment but not the token segment until
# the flow is flushed, so the alert must be raised on a flow-timeout pseudo
# packet (pkt_src "stream (flow timeout)", pcap_cnt 0) and the stream evidence
# must be seg1 + "[<gap> bytes missing]" + seg2 from the stream base.
FLOW_TIMEOUT_DPORT = 10020
FLOW_TIMEOUT_GAP_BYTES = 40
PAYLOAD_FLOW_TIMEOUT_SEG1 = b"NSMBIT-SUR|FLOW_TIMEOUT_SEG1|" + b"a" * 12
PAYLOAD_FLOW_TIMEOUT_SEG2 = b"NSMBIT-SUR|FLOW_TIMEOUT_TOKEN|" + b"b" * 12
GAP_MARKER = f"[{FLOW_TIMEOUT_GAP_BYTES} bytes missing]".encode("ascii")
PAYLOAD_FLOW_TIMEOUT_EVIDENCE = (
    PAYLOAD_FLOW_TIMEOUT_SEG1 + GAP_MARKER + PAYLOAD_FLOW_TIMEOUT_SEG2
)
if b"FLOW_TIMEOUT_TOKEN" not in PAYLOAD_FLOW_TIMEOUT_SEG2:
    raise RuntimeError("flow-timeout token must live in the post-gap segment")
if b"FLOW_TIMEOUT_TOKEN" in PAYLOAD_FLOW_TIMEOUT_SEG1:
    raise RuntimeError("flow-timeout token must not live in the pre-gap segment")

# --- app-layer state-match fixtures ---------------------------------------
DNS_STATE_DPORT = 53
DNS_STATE_NAME = "nsmbit-state-token.example.test"
HTTP_STATE_DPORT = 80
PAYLOAD_HTTP_STATE = (
    b"PUT /nsmbit-state-token HTTP/1.1\r\n"
    b"Host: state.example.test\r\n"
    b"User-Agent: nsmbit-ci\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)
if b"/nsmbit-state-token" not in PAYLOAD_HTTP_STATE:
    raise RuntimeError("HTTP state fixture must contain the rule token")

# --- client-ACK app-layer state fixture ------------------------------------
# The HTTP request is followed by a server ACK, a response with a distinct
# token, and finally the client ACK.  In this fixture Suricata raises the HTTP
# app-layer STATE_MATCH on that client ACK (wire 40032 -> 80, to_server), after
# the request/response exchange.  The rule inspected the to_server request
# stream, so the oracle requires the request bytes, not the response.  A server
# ACK (to_client) raising STATE_MATCH is NOT exercised here; that reverse
# placement remains a recorded coverage gap.
ACK_STATE_SPORT = 40032
ACK_STATE_DPORT = HTTP_STATE_DPORT
PAYLOAD_HTTP_ACK_STATE = (
    b"PUT /nsmbit-ack-state-token HTTP/1.1\r\n"
    b"Host: state.example.test\r\n"
    b"User-Agent: nsmbit-ci\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)
if b"/nsmbit-ack-state-token" not in PAYLOAD_HTTP_ACK_STATE:
    raise RuntimeError("client-ACK HTTP fixture must contain its own rule token")
if b"/nsmbit-state-token" in PAYLOAD_HTTP_ACK_STATE:
    raise RuntimeError("client-ACK request must not match the app_state HTTP rule")
PAYLOAD_ACK_STATE_RESPONSE = (
    b"NSMBIT-SUR|ACK_STATE_RESPONSE_TOKEN|server-response-not-evidence|" + b"v" * 8
)
if b"ACK_STATE_RESPONSE_TOKEN" in PAYLOAD_HTTP_ACK_STATE:
    raise RuntimeError("client-ACK response token must not appear in the request")

# --- to-client direction fixture ------------------------------------------
TO_CLIENT_DPORT = 10014
PAYLOAD_TO_CLIENT_REQUEST = b"NSMBIT-SUR|TO_CLIENT_REQUEST_NO_TOKEN|" + b"q" * 10
PAYLOAD_TO_CLIENT_RESPONSE = b"NSMBIT-SUR|TO_CLIENT_TOKEN|server-response|" + b"r" * 16

# --- non TCP/UDP fixture ---------------------------------------------------
ICMP_ID = 4242
PAYLOAD_ICMP = b"NSMBIT-SUR|ICMP_PAYLOAD_NOT_STORED|" + b"i" * 8


def dns_query_payload(name: str, txid: int = 0x4E53) -> bytes:
    """A minimal standard DNS query; the qname carries the rule token."""
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".")
    )
    qname += b"\x00"
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE A, QCLASS IN
    return header + question


PAYLOAD_DNS_STATE = dns_query_payload(DNS_STATE_NAME)
if b"nsmbit-state-token" not in PAYLOAD_DNS_STATE:
    raise RuntimeError("DNS state fixture must contain the rule token")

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


def icmp_echo_request(
    src_ip: bytes,
    dst_ip: bytes,
    ident: int,
    seq: int,
    payload: bytes,
    ip_id: int,
) -> bytes:
    """IPv4 ICMP echo request (type 8).  It is deliberately not TCP/UDP and
    may carry payload bytes that the plugin must never treat as evidence."""
    header = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    message = header + payload
    value = checksum(message)
    message = message[:2] + struct.pack("!H", value) + message[4:]
    return ethernet_ipv4(src_ip, dst_ip, IPPROTO_ICMP, message, ip_id)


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

    def server_data(
        self,
        sport: int,
        dport: int,
        seq: int,
        ack: int,
        payload: bytes,
        flags: int = PSH | ACK,
    ) -> bytes:
        """Server-to-client data (to_client direction)."""
        frame = tcp_packet(
            SERVER_IP,
            CLIENT_IP,
            dport,
            sport,
            seq,
            ack,
            flags,
            payload,
            self.next_ip_id(),
        )
        self.append(frame)
        return frame

    def server_ack(
        self,
        sport: int,
        dport: int,
        client_next_seq: int,
        server_seq: int,
    ) -> bytes:
        """Server ACK of the highest contiguous client byte.

        Suricata inspects TCP data on stream/ACK boundaries.  Without a server
        ACK the client data stays unacknowledged, so a short flow is only
        inspected on the payload-less "stream (flow timeout)" pseudo packet and
        no stream evidence is available at alert time.  This ACK is what makes
        the reassembled to-server stream observable when detection runs.
        """
        frame = tcp_packet(
            SERVER_IP,
            CLIENT_IP,
            dport,
            sport,
            server_seq,
            client_next_seq,
            ACK,
            b"",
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
            'alert tcp any any -> any 10013 (msg:"NSMBIT SUR STREAM LIMIT"; '
            'flow:to_server,established; content:"LIMIT_TRUNC_TOKEN"; sid:1000111; rev:1; '
            "classtype:misc-activity;)",
            'alert tcp any any -> any 10015 (msg:"NSMBIT SUR STREAM LIMIT AFTER CAP"; '
            'flow:to_server,established; content:"LIMIT_AFTER_CAP_TOKEN"; sid:1000112; '
            "rev:1; classtype:misc-activity;)",
            'alert tcp any any -> any 10020 (msg:"NSMBIT SUR FLOW TIMEOUT"; '
            'flow:to_server,established; content:"FLOW_TIMEOUT_TOKEN"; sid:1000120; rev:1; '
            "classtype:misc-activity;)",
            'alert dns any any -> any any (msg:"NSMBIT SUR DNS STATE"; '
            'dns.query; content:"nsmbit-state-token"; sid:1000121; rev:1; '
            "classtype:misc-activity;)",
            'alert http any any -> any any (msg:"NSMBIT SUR HTTP STATE"; '
            'flow:to_server,established; http.method; content:"PUT"; '
            'http.uri; content:"/nsmbit-state-token"; sid:1000122; rev:1; '
            "classtype:misc-activity;)",
            'alert http any any -> any any (msg:"NSMBIT SUR ACK STATE"; '
            'flow:to_server,established; http.method; content:"PUT"; '
            'http.uri; content:"/nsmbit-ack-state-token"; sid:1000125; rev:1; '
            "classtype:misc-activity;)",
            'alert tcp any 10014 -> any any (msg:"NSMBIT SUR TO CLIENT"; '
            'flow:to_client,established; content:"TO_CLIENT_TOKEN"; sid:1000123; rev:1; '
            "classtype:misc-activity;)",
            'alert icmp any any -> any any (msg:"NSMBIT SUR ICMP NO PAYLOAD"; '
            "icmp_id:4242; sid:1000124; rev:1; classtype:misc-activity;)",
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


def expected(
    sid: int,
    payload_name,
    sport,
    dport,
    proto: str,
    source: str,
    stream_direction=None,
    truncated: bool = False,
) -> dict:
    """One expected alert, including the evidence source contract.

    source is "packet", "stream" or "none".  stream_direction is only filled
    for stream evidence (the direction whose reassembled bytes are stored).
    payload_truncated is always recorded so a packet/none alert cannot silently
    claim stream truncation.

    TCP/UDP alerts must carry source/destination ports.  Non TCP/UDP protocols
    (for example ICMP) have no EVE ports at all, so sport/dport must be None
    and the evidence source is always "none" (no application payload is
    persisted for them).
    """
    if source not in {"packet", "stream", "none"}:
        raise RuntimeError(f"invalid payload_source {source!r}")
    if source != "stream" and stream_direction is not None:
        raise RuntimeError("stream_direction is only valid for stream evidence")
    if source != "stream" and truncated:
        raise RuntimeError("payload_truncated is only valid for stream evidence")
    if proto in {"TCP", "UDP"}:
        if sport is None or dport is None:
            raise RuntimeError(f"{proto} alert must carry source/destination ports")
    else:
        if sport is not None or dport is not None:
            raise RuntimeError(f"{proto} alert must not carry source/destination ports")
        if source != "none":
            raise RuntimeError(f"{proto} alert must not claim payload evidence")
    item = {
        "sid": sid,
        "payload": payload_name,
        "src_port": sport,
        "dst_port": dport,
        "proto": proto,
        "payload_source": source,
        "payload_truncated": truncated,
    }
    if stream_direction is not None:
        item["stream_direction"] = stream_direction
    return item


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
        # Reassembled to-server stream evidence (sequence order, from base).
        # These are the bytes StreamReassembleLog must yield at alert time.
        "stream_single": payload_entry(PAYLOAD_TCP_SINGLE),
        "stream_multi": payload_entry(PAYLOAD_MULTI),
        "stream_ooo": payload_entry(PAYLOAD_OOO_SEG1 + PAYLOAD_OOO_SEG2),
        "stream_retx": payload_entry(PAYLOAD_RETX),
        "stream_boundary": payload_entry(PAYLOAD_STREAM_SEG1 + PAYLOAD_STREAM_SEG2),
        # 1024-byte stream with a 512-byte configured cap: the stored object is
        # the prefix from the stream base and payload_truncated must be true.
        "stream_limit_prefix": payload_entry(PAYLOAD_STREAM_LIMIT[:STREAM_LIMIT_BYTES]),
        "stream_limit_full": payload_entry(PAYLOAD_STREAM_LIMIT),
        # Token-after-cap fixture: the rule matches the token, but the stored
        # evidence is the capped prefix and must not contain it.
        "stream_limit_after_cap_prefix": payload_entry(
            PAYLOAD_STREAM_LIMIT_AFTER_CAP[:STREAM_LIMIT_AFTER_CAP_BYTES]
        ),
        "stream_limit_after_cap_full": payload_entry(PAYLOAD_STREAM_LIMIT_AFTER_CAP),
        # Flow-timeout evidence: seg1 + "[N bytes missing]" + seg2.
        "flow_timeout_seg1": payload_entry(PAYLOAD_FLOW_TIMEOUT_SEG1),
        "flow_timeout_seg2": payload_entry(PAYLOAD_FLOW_TIMEOUT_SEG2),
        "flow_timeout_evidence": payload_entry(PAYLOAD_FLOW_TIMEOUT_EVIDENCE),
        # App-layer state-match evidence (DNS packet payload, HTTP stream).
        "dns_state": payload_entry(PAYLOAD_DNS_STATE),
        "http_state": payload_entry(PAYLOAD_HTTP_STATE),
        # Client-ACK state-match: request stream evidence + a response token
        # that must never be selected as evidence.
        "ack_state_request": payload_entry(PAYLOAD_HTTP_ACK_STATE),
        "ack_state_response": payload_entry(PAYLOAD_ACK_STATE_RESPONSE),
        # to_client stream evidence.
        "to_client_request": payload_entry(PAYLOAD_TO_CLIENT_REQUEST),
        "to_client_response": payload_entry(PAYLOAD_TO_CLIENT_RESPONSE),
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
    # UDP hit: packet-level evidence (current datagram payload).
    basic.append(udp_packet(40001, 10001, PAYLOAD_UDP_HIT, basic.next_ip_id()))
    # TCP one-packet rule hit.  The server ACK makes the to-server stream
    # observable when Suricata inspects it, so the alert carries stream evidence.
    seq, ack = basic.handshake(40003, 10003)
    basic.tcp_data(40003, 10003, seq, ack, PAYLOAD_TCP_SINGLE)
    basic.server_ack(40003, 10003, seq + len(PAYLOAD_TCP_SINGLE), ack)
    # SYN-only hit: no application payload and no stream data, so no object may
    # be created (payload_source=none, upload_status=no_payload).
    basic.append(
        tcp_packet(
            CLIENT_IP, SERVER_IP, 40006, 10006, 7777, 0, SYN, b"", basic.next_ip_id()
        )
    )
    # Same packet triggers two rules (two sids, one shared evidence object).
    seq, ack = basic.handshake(40007, 10007)
    basic.tcp_data(40007, 10007, seq, ack, PAYLOAD_MULTI)
    basic.server_ack(40007, 10007, seq + len(PAYLOAD_MULTI), ack)
    # Out-of-order: the later segment (with the marker) arrives first, the first
    # segment fills the gap, then the server ACKs the highest contiguous byte.
    # The reassembled to-server stream is seg1 || seg2 in sequence order.
    seq, ack = basic.handshake(40008, 10008)
    basic.tcp_data(40008, 10008, seq + len(PAYLOAD_OOO_SEG1), ack, PAYLOAD_OOO_SEG2)
    basic.tcp_data(40008, 10008, seq, ack, PAYLOAD_OOO_SEG1)
    basic.server_ack(
        40008,
        10008,
        seq + len(PAYLOAD_OOO_SEG1) + len(PAYLOAD_OOO_SEG2),
        ack,
    )
    # Retransmission: the exact same frame is sent twice, then ACKed once.
    # Suricata inspects the resulting stream once; the fixture must not demand a
    # duplicate alert that the engine does not actually produce.
    seq, ack = basic.handshake(40009, 10009)
    retx_frame = basic.tcp_data(40009, 10009, seq, ack, PAYLOAD_RETX)
    basic.append(retx_frame)
    basic.server_ack(40009, 10009, seq + len(PAYLOAD_RETX), ack)
    basic.write(os.path.join(outdir, "basic.pcap"))

    # --- stream.pcap --------------------------------------------------------
    stream = Builder()
    seq, ack = stream.handshake(40004, 10004)
    stream.tcp_data(40004, 10004, seq, ack, PAYLOAD_STREAM_SEG1)
    stream.tcp_data(
        40004, 10004, seq + len(PAYLOAD_STREAM_SEG1), ack, PAYLOAD_STREAM_SEG2
    )
    stream.server_ack(
        40004,
        10004,
        seq + len(PAYLOAD_STREAM_SEG1) + len(PAYLOAD_STREAM_SEG2),
        ack,
    )
    stream.write(os.path.join(outdir, "stream.pcap"))

    # --- stream_limit.pcap --------------------------------------------------
    # One 1024-byte to-server stream, larger than the configured 512-byte cap.
    # The match token is at offset 100, inside the retained prefix.  ci.sh runs
    # this case unconditionally: if the plugin stops honoring
    # EVIDENCE_STREAM_MAX_BYTES or stops truncating, the verifier fails.
    stream_limit = Builder()
    seq, ack = stream_limit.handshake(40013, STREAM_LIMIT_PORT)
    stream_limit.tcp_data(40013, STREAM_LIMIT_PORT, seq, ack, PAYLOAD_STREAM_LIMIT)
    stream_limit.server_ack(
        40013,
        STREAM_LIMIT_PORT,
        seq + len(PAYLOAD_STREAM_LIMIT),
        ack,
    )
    stream_limit.write(os.path.join(outdir, "stream_limit.pcap"))

    # --- stream_limit_after_cap.pcap ---------------------------------------
    # Same 1024-byte stream and 512-byte cap, but the rule token is at offset
    # 700.  Detection still matches (it reads the whole stream); evidence is
    # the capped prefix and must not contain the token.
    stream_limit_after_cap = Builder()
    seq, ack = stream_limit_after_cap.handshake(40015, STREAM_LIMIT_AFTER_CAP_PORT)
    stream_limit_after_cap.tcp_data(
        40015, STREAM_LIMIT_AFTER_CAP_PORT, seq, ack, PAYLOAD_STREAM_LIMIT_AFTER_CAP
    )
    stream_limit_after_cap.server_ack(
        40015,
        STREAM_LIMIT_AFTER_CAP_PORT,
        seq + len(PAYLOAD_STREAM_LIMIT_AFTER_CAP),
        ack,
    )
    stream_limit_after_cap.write(os.path.join(outdir, "stream_limit_after_cap.pcap"))

    # --- flow_timeout.pcap ---------------------------------------------------
    # Short (< 2560 byte) to-server flow with a permanent gap.  seg1 is ACKed,
    # the token-bearing seg2 is not contiguous and cannot be raw-inspected
    # before the flow is flushed.  The alert must therefore come from the
    # flow-timeout pseudo packet (PKT_SRC_FFR) and its stream evidence must be
    # the reassembled seg1 + gap marker + seg2.  This stays deterministic even
    # if the deployment chunk size is 0 (immediate inspection) because the
    # post-gap segment is unreachable for inline raw inspection in either
    # configuration.
    flow_timeout = Builder()
    ft_client_seq, ft_server_seq = flow_timeout.handshake(40020, FLOW_TIMEOUT_DPORT)
    flow_timeout.tcp_data(
        40020,
        FLOW_TIMEOUT_DPORT,
        ft_client_seq,
        ft_server_seq,
        PAYLOAD_FLOW_TIMEOUT_SEG1,
    )
    flow_timeout.tcp_data(
        40020,
        FLOW_TIMEOUT_DPORT,
        ft_client_seq + len(PAYLOAD_FLOW_TIMEOUT_SEG1) + FLOW_TIMEOUT_GAP_BYTES,
        ft_server_seq,
        PAYLOAD_FLOW_TIMEOUT_SEG2,
    )
    # ACK only the contiguous first segment; the gap stays un-filled and the
    # tail stays un-ACKed, so the only inspection point is the flow flush.
    flow_timeout.server_ack(
        40020,
        FLOW_TIMEOUT_DPORT,
        ft_client_seq + len(PAYLOAD_FLOW_TIMEOUT_SEG1),
        ft_server_seq,
    )
    flow_timeout.write(os.path.join(outdir, "flow_timeout.pcap"))

    # --- app_state.pcap ------------------------------------------------------
    # UDP DNS query (app-layer rule, STATE_MATCH on the wire packet) plus an
    # unACKed TCP HTTP request (app-layer rule, STATE_MATCH raised when the
    # request is parsed on the flow-timeout pseudo packet).
    app_state = Builder()
    app_state.append(
        udp_packet(40030, DNS_STATE_DPORT, PAYLOAD_DNS_STATE, app_state.next_ip_id())
    )
    http_cseq, http_sseq = app_state.handshake(40031, HTTP_STATE_DPORT)
    app_state.tcp_data(40031, HTTP_STATE_DPORT, http_cseq, http_sseq, PAYLOAD_HTTP_STATE)
    app_state.write(os.path.join(outdir, "app_state.pcap"))

    # --- ack_state.pcap ------------------------------------------------------
    # Client-ACK app-layer STATE_MATCH: the client sends the request, the server
    # ACKs it, sends a response with its own token, and the client ACKs the
    # response.  In this fixture Suricata raises the HTTP STATE_MATCH on that
    # final client ACK (wire 40032 -> 80, to_server, pcap_cnt=7), after the
    # request/response exchange; the rule still inspected the to_server request
    # stream.  The response token lets the verifier prove the evidence is the
    # request, not the response.  This does NOT construct a server ACK
    # (to_client) raising STATE_MATCH; that reverse placement is a coverage gap.
    ack_state = Builder()
    ack_cseq, ack_sseq = ack_state.handshake(ACK_STATE_SPORT, ACK_STATE_DPORT)
    ack_state.tcp_data(
        ACK_STATE_SPORT, ACK_STATE_DPORT, ack_cseq, ack_sseq, PAYLOAD_HTTP_ACK_STATE
    )
    ack_state.server_ack(
        ACK_STATE_SPORT,
        ACK_STATE_DPORT,
        ack_cseq + len(PAYLOAD_HTTP_ACK_STATE),
        ack_sseq,
    )
    ack_state.server_data(
        ACK_STATE_SPORT,
        ACK_STATE_DPORT,
        ack_sseq,
        ack_cseq + len(PAYLOAD_HTTP_ACK_STATE),
        PAYLOAD_ACK_STATE_RESPONSE,
    )
    ack_state.append(
        tcp_packet(
            CLIENT_IP,
            SERVER_IP,
            ACK_STATE_SPORT,
            ACK_STATE_DPORT,
            ack_cseq + len(PAYLOAD_HTTP_ACK_STATE),
            ack_sseq + len(PAYLOAD_ACK_STATE_RESPONSE),
            ACK,
            b"",
            ack_state.next_ip_id(),
        )
    )
    ack_state.write(os.path.join(outdir, "ack_state.pcap"))

    # --- to_client.pcap ------------------------------------------------------
    # Server-to-client response data, never ACKed.  The to_client pseudo packet
    # at flow flush is the only inspection point, so stream_direction must be
    # to_client and the evidence must be the server stream.
    to_client = Builder()
    tc_cseq, tc_sseq = to_client.handshake(40014, TO_CLIENT_DPORT)
    to_client.tcp_data(40014, TO_CLIENT_DPORT, tc_cseq, tc_sseq, PAYLOAD_TO_CLIENT_REQUEST)
    to_client.server_data(
        40014,
        TO_CLIENT_DPORT,
        tc_sseq,
        tc_cseq + len(PAYLOAD_TO_CLIENT_REQUEST),
        PAYLOAD_TO_CLIENT_RESPONSE,
    )
    to_client.write(os.path.join(outdir, "to_client.pcap"))

    # --- icmp_no_payload.pcap ------------------------------------------------
    # Two ICMP echo requests match one packet-level rule.  One carries payload
    # bytes, one carries none; neither may produce a payload object because the
    # evidence contract only stores TCP/UDP application payload.
    icmp = Builder()
    icmp.append(
        icmp_echo_request(
            CLIENT_IP, SERVER_IP, ICMP_ID, 1, PAYLOAD_ICMP, icmp.next_ip_id()
        )
    )
    icmp.append(
        icmp_echo_request(CLIENT_IP, SERVER_IP, ICMP_ID, 2, b"", icmp.next_ip_id())
    )
    icmp.write(os.path.join(outdir, "icmp_no_payload.pcap"))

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
    # Same frames; CI runs this copy with --runmode autofp and an explicit
    # detect-thread-ratio so several FlowWorker threads write alerts at once.
    stress.write(os.path.join(outdir, "stress_workers.pcap"))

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
                expected(SID_UDP_HIT, "udp_hit", 40001, 10001, "UDP", "packet"),
                expected(
                    SID_TCP_SINGLE,
                    "stream_single",
                    40003,
                    10003,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
                expected(SID_SYN_NO_PAYLOAD, None, 40006, 10006, "TCP", "none"),
                expected(
                    SID_MULTI_A,
                    "stream_multi",
                    40007,
                    10007,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
                expected(
                    SID_MULTI_B,
                    "stream_multi",
                    40007,
                    10007,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
                expected(
                    SID_OOO,
                    "stream_ooo",
                    40008,
                    10008,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
                # One retransmitted frame is inspected once by the stream
                # engine; observe the run's actual alert count instead of
                # inventing a duplicate.
                expected(
                    SID_RETX,
                    "stream_retx",
                    40009,
                    10009,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
            ],
        },
        "stream": {
            "pcap": "stream.pcap",
            "expect_alerts": [
                expected(
                    SID_TCP_STREAM,
                    "stream_boundary",
                    40004,
                    10004,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
            ],
        },
        "stream_limit": {
            "pcap": "stream_limit.pcap",
            "stream_limit": {
                "env": "EVIDENCE_STREAM_MAX_BYTES",
                "limit": STREAM_LIMIT_BYTES,
                "full_stream": "stream_limit_full",
                "full_size": len(PAYLOAD_STREAM_LIMIT),
                "token": PAYLOAD_STREAM_LIMIT_TOKEN.decode("ascii"),
                "token_offset": STREAM_LIMIT_TOKEN_OFFSET,
                "token_inside_cap": STREAM_LIMIT_TOKEN_OFFSET < STREAM_LIMIT_BYTES,
            },
            "expect_alerts": [
                expected(
                    SID_STREAM_LIMIT,
                    "stream_limit_prefix",
                    40013,
                    STREAM_LIMIT_PORT,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                    truncated=True,
                ),
            ],
        },
        "stream_limit_after_cap": {
            "pcap": "stream_limit_after_cap.pcap",
            "stream_limit": {
                "env": "EVIDENCE_STREAM_MAX_BYTES",
                "limit": STREAM_LIMIT_AFTER_CAP_BYTES,
                "full_stream": "stream_limit_after_cap_full",
                "full_size": len(PAYLOAD_STREAM_LIMIT_AFTER_CAP),
                "token": PAYLOAD_STREAM_LIMIT_AFTER_CAP_TOKEN.decode("ascii"),
                "token_offset": STREAM_LIMIT_AFTER_CAP_TOKEN_OFFSET,
                "token_inside_cap": (
                    STREAM_LIMIT_AFTER_CAP_TOKEN_OFFSET < STREAM_LIMIT_AFTER_CAP_BYTES
                ),
            },
            "expect_alerts": [
                expected(
                    SID_STREAM_LIMIT_AFTER_CAP,
                    "stream_limit_after_cap_prefix",
                    40015,
                    STREAM_LIMIT_AFTER_CAP_PORT,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                    truncated=True,
                ),
            ],
        },
        "flow_timeout": {
            "pcap": "flow_timeout.pcap",
            "flow_timeout": {
                "gap_bytes": FLOW_TIMEOUT_GAP_BYTES,
                "token": "FLOW_TIMEOUT_TOKEN",
                "seg1": "flow_timeout_seg1",
                "seg2": "flow_timeout_seg2",
                "evidence": "flow_timeout_evidence",
            },
            "expect_alerts": [
                expected(
                    SID_FLOW_TIMEOUT,
                    "flow_timeout_evidence",
                    40020,
                    FLOW_TIMEOUT_DPORT,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
            ],
        },
        "app_state": {
            "pcap": "app_state.pcap",
            "app_state": {
                "dns_token": "nsmbit-state-token",
                "http_token": "/nsmbit-state-token",
                "http_method": "PUT",
            },
            "expect_alerts": [
                expected(
                    SID_DNS_STATE,
                    "dns_state",
                    40030,
                    DNS_STATE_DPORT,
                    "UDP",
                    "packet",
                ),
                expected(
                    SID_HTTP_STATE,
                    "http_state",
                    40031,
                    HTTP_STATE_DPORT,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
            ],
        },
        "ack_state": {
            "pcap": "ack_state.pcap",
            "ack_state": {
                "http_token": "/nsmbit-ack-state-token",
                "http_method": "PUT",
                "response_token": "ACK_STATE_RESPONSE_TOKEN",
                # Actual, repeatedly verifiable placement: the alert is raised
                # on the client ACK (wire 40032 -> 80, to_server, pcap_cnt=7).
                # A server ACK (to_client) placement is NOT exercised.
                "expected_packet_direction": "to_server",
                "expected_pcap_cnt": 7,
                "expected_stream_direction": "to_server",
                "sport": ACK_STATE_SPORT,
                "dport": ACK_STATE_DPORT,
            },
            "expect_alerts": [
                expected(
                    SID_ACK_STATE,
                    "ack_state_request",
                    # The alert packet is the client ACK: client:40032 -> server:80.
                    ACK_STATE_SPORT,
                    ACK_STATE_DPORT,
                    "TCP",
                    "stream",
                    stream_direction="to_server",
                ),
            ],
        },
        "to_client": {
            "pcap": "to_client.pcap",
            "expect_alerts": [
                expected(
                    SID_TO_CLIENT,
                    "to_client_response",
                    TO_CLIENT_DPORT,
                    40014,
                    "TCP",
                    "stream",
                    stream_direction="to_client",
                ),
            ],
        },
        "icmp_no_payload": {
            "pcap": "icmp_no_payload.pcap",
            "icmp": {"ident": ICMP_ID, "matched_payload_bytes": len(PAYLOAD_ICMP)},
            "expect_alerts": [
                expected(SID_ICMP, None, None, None, "ICMP", "none"),
                expected(SID_ICMP, None, None, None, "ICMP", "none"),
            ],
        },
        "jumbo": {
            "pcap": "jumbo.pcap",
            "expect_alerts": [
                expected(SID_JUMBO, "jumbo", 40005, 10005, "UDP", "packet"),
            ],
        },
        "stress": {
            "pcap": "stress.pcap",
            "expect_alerts": [
                expected(SID_STRESS, name, 41000 + index, STRESS_PORT, "UDP", "packet")
                for index, name in enumerate(stress_payloads)
            ],
        },
        "stress_workers": {
            "pcap": "stress_workers.pcap",
            "expect_alerts": [
                expected(SID_STRESS, name, 41000 + index, STRESS_PORT, "UDP", "packet")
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
            "stream_limit": SID_STREAM_LIMIT,
            "stream_limit_after_cap": SID_STREAM_LIMIT_AFTER_CAP,
            "flow_timeout": SID_FLOW_TIMEOUT,
            "dns_state": SID_DNS_STATE,
            "http_state": SID_HTTP_STATE,
            "ack_state": SID_ACK_STATE,
            "to_client": SID_TO_CLIENT,
            "icmp_no_payload": SID_ICMP,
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
