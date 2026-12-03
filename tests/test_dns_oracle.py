"""Tests for dns-oracle domain forensics and RFC 1035 packet parser."""

from __future__ import annotations

import json
import struct

from dns_oracle.analyzer import analyze_batch, analyze_domain
from dns_oracle.cli import main
from dns_oracle.proxy import build_nxdomain_reply, parse_dns_qname


def _make_dns_query(domain: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    qtype_qclass = struct.pack("!HH", 1, 1)
    return header + qname + qtype_qclass


def test_detects_dga_homograph_typosquat_and_tunneling() -> None:
    clean = analyze_domain("docs.python.org")
    assert clean.verdict == "ALLOW"

    typosquat = analyze_domain("g00gle.com")
    assert typosquat.risk_score >= 30.0

    puny = analyze_domain("xn--pple-43d.com")
    assert puny.homograph_risk is True

    dga = analyze_domain("x9k4m2p8q7z1w3v5.tk")
    assert dga.verdict == "BLOCK"

    tunnel = analyze_domain("4f9a8c12e7b31029384756abcdef0123.exfil.example.com")
    assert tunnel.tunneling_risk is True

    cloaked = analyze_domain("metrics.shop.example", cname_chain=["trk.omtrdc.net"])
    assert cloaked.tracker_risk is True


def test_dns_wire_parser_and_nxdomain_builder() -> None:
    pkt = _make_dns_query("api.github.com")
    qname, _ = parse_dns_qname(pkt)
    assert qname == "api.github.com"
    reply = build_nxdomain_reply(pkt)
    assert reply[:2] == b"\x12\x34"
    flags = struct.unpack("!H", reply[2:4])[0]
    assert (flags & 0x000F) == 3  # NXDOMAIN


def test_batch_and_cli_json(capsys) -> None:
    batch = analyze_batch(["github.com", "xk9q2m8z7p4w1v3.top"])
    assert batch[0].domain == "xk9q2m8z7p4w1v3.top"

    rc = main(["check", "github.com", "paypa1.com", "--format", "json"])
    assert rc == 0
    arr = json.loads(capsys.readouterr().out)
    assert len(arr) == 2
