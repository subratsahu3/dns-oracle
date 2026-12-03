"""Minimal RFC 1035 DNS wire-format parser and local UDP sinkhole proxy."""

from __future__ import annotations

import socket
import socketserver
import struct

from .analyzer import analyze_domain


def parse_dns_qname(packet: bytes) -> tuple[str, int]:
    """Extract the first QNAME string and offset after QNAME from a raw DNS UDP packet."""
    if len(packet) < 13:
        raise ValueError("DNS packet shorter than 12-byte header")
    idx = 12
    labels: list[str] = []
    while idx < len(packet):
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        if idx + length > len(packet):
            raise ValueError("Truncated DNS QNAME label")
        labels.append(packet[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
    return ".".join(labels), idx


def build_nxdomain_reply(query_packet: bytes) -> bytes:
    """Construct an NXDOMAIN (RCODE=3) DNS response for a given query packet."""
    if len(query_packet) < 12:
        raise ValueError("DNS packet shorter than 12-byte header")
    tx_id = query_packet[:2]
    flags_req = struct.unpack("!H", query_packet[2:4])[0]
    rd = flags_req & 0x0100
    resp_flags = 0x8000 | rd | 0x0080 | 0x0003  # QR=1, RA=1, RCODE=3 (NXDOMAIN)
    qdcount = query_packet[4:6]
    header = tx_id + struct.pack("!H", resp_flags) + qdcount + b"\x00\x00\x00\x00\x00\x00"
    _, qname_end = parse_dns_qname(query_packet)
    question_end = min(len(query_packet), qname_end + 4)
    return header + query_packet[12:question_end]


def serve_udp_proxy(
    listen_host: str = "127.0.0.1",
    listen_port: int = 5354,
    upstream_dns: str = "1.1.1.1",
    block_threshold: float = 60.0,
) -> None:
    """Run a local UDP DNS firewall blocking domains above block_threshold."""

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data, sock = self.request
            try:
                qname, _ = parse_dns_qname(data)
                verdict = analyze_domain(qname)
                if verdict.risk_score >= block_threshold:
                    print(f"[BLOCK] {qname} (score={verdict.risk_score}) -> {verdict.reasons[0]}")
                    sock.sendto(build_nxdomain_reply(data), self.client_address)
                    return
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                    up.settimeout(3.0)
                    up.sendto(data, (upstream_dns, 53))
                    reply, _ = up.recvfrom(4096)
                sock.sendto(reply, self.client_address)
            except OSError:
                pass

    with socketserver.ThreadingUDPServer((listen_host, listen_port), Handler) as srv:
        print(f"DNS Oracle listening on {listen_host}:{listen_port} (upstream={upstream_dns})")
        srv.serve_forever()
