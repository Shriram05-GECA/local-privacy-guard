"""Unified CLI entrypoint for Local Privacy Guard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from privacy_guard.adapters import local_http, mcp_stdio
from privacy_guard.config import load_config
from privacy_guard.scrubber import PrivacyGuard


def main(argv: Sequence[str] | None = None) -> int:
    parser_kwargs: dict[str, object] = {}
    if sys.version_info >= (3, 14):
        parser_kwargs["color"] = False
    parser = argparse.ArgumentParser(
        prog="local-privacy-guard",
        description="Local Privacy Guard & Redaction Middleware CLI.",
        **parser_kwargs,  # type: ignore[arg-type]
    )
    parser.add_argument("--version", action="version", version="local-privacy-guard 0.1.0")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # mcp-stdio subcommand
    mcp_parser = subparsers.add_parser(
        "mcp-stdio",
        help="Wrap a downstream MCP stdio server with PrivacyGuard.",
    )
    mcp_parser.add_argument("--config", default=None, help="Path to JSON/YAML GuardConfig file.")
    mcp_parser.add_argument("--local-only", action="store_true", help="Enable strict local_only mode.")
    mcp_parser.add_argument(
        "--no-scrub-responses",
        action="store_true",
        help="Disable scrubbing of downstream MCP server responses.",
    )
    mcp_parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Downstream MCP server command (prefix with --).",
    )

    # http subcommand
    http_parser = subparsers.add_parser(
        "http",
        help="Run the local 127.0.0.1 HTTP JSON proxy.",
    )
    http_parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    http_parser.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")
    http_parser.add_argument("--config", default=None, help="Path to JSON/YAML GuardConfig file.")
    http_parser.add_argument("--local-only", action="store_true", help="Enable strict local_only mode.")
    http_parser.add_argument("--target", default=None, help="Optional default upstream target URL.")

    # check subcommand
    check_parser = subparsers.add_parser(
        "check",
        help="Inspect and scrub a text or JSON string from the command line.",
    )
    check_parser.add_argument("--config", default=None, help="Path to JSON/YAML GuardConfig file.")
    check_parser.add_argument("--local-only", action="store_true", help="Enable strict local_only mode.")
    check_parser.add_argument("--external", action="store_true", help="Treat payload as outbound/external.")
    check_parser.add_argument("--text", default=None, help="Text to inspect (reads stdin if omitted).")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.subcommand == "mcp-stdio":
        forwarded: list[str] = []
        if args.config:
            forwarded.extend(["--config", args.config])
        if args.local_only:
            forwarded.append("--local-only")
        if args.no_scrub_responses:
            forwarded.append("--no-scrub-responses")
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            mcp_parser.error("Provide a downstream MCP command after '--'.")
        forwarded.append("--")
        forwarded.extend(cmd)
        return mcp_stdio.main(forwarded)

    if args.subcommand == "http":
        forwarded = ["--host", args.host, "--port", str(args.port)]
        if args.config:
            forwarded.extend(["--config", args.config])
        if args.local_only:
            forwarded.append("--local-only")
        if args.target:
            forwarded.extend(["--target", args.target])
        return local_http.main(forwarded)

    if args.subcommand == "check":
        cfg = load_config(args.config)
        if args.local_only:
            cfg.local_only = True
        guard = PrivacyGuard(config=cfg)
        raw_text = args.text if args.text is not None else sys.stdin.read()
        result = guard.evaluate(raw_text, adapter="cli", is_external=args.external)
        print(
            json.dumps(
                {
                    "decision": result.decision,
                    "reason": result.reason,
                    "rules_matched": result.rules_matched,
                    "payload": result.payload,
                },
                ensure_ascii=False,
            )
        )
        return 2 if result.blocked else 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
