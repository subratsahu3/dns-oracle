"""CLI for DNS Oracle."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .analyzer import analyze_batch, analyze_domain
from .proxy import serve_udp_proxy


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dns-oracle", description="Explainable DNS DGA, homograph & tunneling analyzer.")
    sub = parser.add_subparsers(dest="command")

    chk = sub.add_parser("check", help="Score one or more domains.")
    chk.add_argument("domains", nargs="+")
    chk.add_argument("--cname", action="append", default=[], help="Optional CNAME target(s) for cloaking check.")
    chk.add_argument("--format", choices=("text", "json"), default="text")

    scan = sub.add_parser("scan-file", help="Score a newline-separated file of domains.")
    scan.add_argument("file")
    scan.add_argument("--format", choices=("text", "json"), default="text")

    srv = sub.add_parser("serve", help="Start local UDP DNS firewall proxy.")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=5354)
    srv.add_argument("--upstream", default="1.1.1.1")
    srv.add_argument("--block-above", type=float, default=60.0)

    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if not args.command:
        parser.print_help()
        return 0

    if args.command == "serve":
        serve_udp_proxy(args.host, args.port, args.upstream, args.block_above)
        return 0

    if args.command == "check":
        verdicts = [analyze_domain(d, cname_chain=args.cname) for d in args.domains]
    else:
        lines = Path(args.file).read_text(encoding="utf-8").splitlines()
        verdicts = analyze_batch(lines)

    if args.format == "json":
        print(json.dumps([v.to_dict() for v in verdicts], indent=2))
    else:
        for v in verdicts:
            print(f"[{v.verdict:<5}] {v.risk_score:5.1f}/100  ent={v.entropy:4.2f}  {v.domain}")
            for r in v.reasons:
                print(f"         -> {r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
