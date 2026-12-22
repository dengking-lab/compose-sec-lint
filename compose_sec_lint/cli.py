"""CLI for compose-sec-lint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .mcp_server import serve_stdio
from .report import render_json, render_markdown, render_sarif
from .scanner import HARDENED_COMPOSE_TEMPLATE, SEVERITY_RANK, scan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="compose-sec-lint", description="Zero-dependency Dockerfile & docker-compose.yml security linter.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan one or more Dockerfile/compose paths.")
    scan.add_argument("targets", nargs="*", default=["."], help="Files or directories to scan.")
    scan.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    scan.add_argument("--lang", choices=["en", "zh"], default="en")
    scan.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    scan.add_argument("-o", "--output", help="Write report output to a file path.")

    init_p = sub.add_parser("init-hardened", help="Print or save a hardened docker-compose.yml template.")
    init_p.add_argument("-o", "--output", help="Destination path.")

    sub.add_parser("mcp", help="Run stdio MCP server.")
    args = parser.parse_args(argv)

    try:
        if args.command == "mcp":
            return serve_stdio()
        if args.command == "init-hardened":
            if args.output:
                Path(args.output).write_text(HARDENED_COMPOSE_TEMPLATE, encoding="utf-8")
            else:
                sys.stdout.write(HARDENED_COMPOSE_TEMPLATE)
            return 0
        if args.command == "scan":
            reports = []
            for t in (args.targets or ["."]):
                reports.extend(scan_path(t))
            out = render_json(reports) if args.format == "json" else (render_sarif(reports) if args.format == "sarif" else render_markdown(reports, lang=args.lang))
            if args.output:
                Path(args.output).write_text(out, encoding="utf-8")
            else:
                sys.stdout.write(out)
            threshold = SEVERITY_RANK[args.fail_on]
            if threshold > 0 and max((SEVERITY_RANK.get(r.max_severity, 0) for r in reports), default=0) >= threshold:
                return 2
            return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0
