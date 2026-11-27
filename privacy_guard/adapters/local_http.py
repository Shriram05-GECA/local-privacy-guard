"""Lightweight local HTTP proxy on 127.0.0.1 for JSON tool/API payloads."""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.parse
import urllib.request
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Sequence

from privacy_guard.config import GuardConfig, load_config
from privacy_guard.scrubber import PrivacyGuard


def process_http_request(
    guard: PrivacyGuard,
    *,
    method: str,
    path: str,
    headers: dict[str, str],
    raw_body: bytes,
    default_target_url: str | None = None,
    timeout_seconds: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    """Process an HTTP request through PrivacyGuard and optionally forward it.

    Returns (status_code, response_headers, response_body_bytes).
    """
    if method == "GET" and path == "/health":
        payload = {"status": "ok", "local_only": guard.config.local_only}
        return 200, {"Content-Type": "application/json; charset=utf-8"}, json.dumps(payload).encode("utf-8")

    # Normalize header lookup case-insensitively.
    norm_headers = {k.lower(): v for k, v in headers.items()}

    parsed_body: Any = None
    if raw_body:
        try:
            parsed_body = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            err = json.dumps({"error": "Only UTF-8 JSON payloads are supported."}).encode("utf-8")
            return 400, {"Content-Type": "application/json; charset=utf-8"}, err

    target_url = norm_headers.get("x-target-url") or default_target_url
    if not target_url and isinstance(parsed_body, dict) and "target_url" in parsed_body:
        target_url = str(parsed_body["target_url"])

    tool_name = norm_headers.get("x-tool-name") or path
    target_host: str | None = None
    is_external = False
    if target_url:
        parsed_url = urllib.parse.urlparse(target_url)
        target_host = parsed_url.hostname
        is_external = not guard.config.is_local_host(target_host)

    result = guard.evaluate(
        parsed_body,
        adapter="local_http",
        tool_name=tool_name,
        is_external=is_external,
        target_host=target_host,
    )

    if result.blocked:
        body = json.dumps(
            {
                "blocked": True,
                "reason": result.reason,
                "rules_matched": result.rules_matched,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        return (
            403,
            {
                "Content-Type": "application/json; charset=utf-8",
                "X-Privacy-Guard-Decision": "block",
            },
            body,
        )

    if not target_url:
        body = json.dumps(
            {
                "decision": result.decision,
                "payload": result.payload,
                "rules_matched": result.rules_matched,
                "is_external": result.is_external,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        return (
            200,
            {
                "Content-Type": "application/json; charset=utf-8",
                "X-Privacy-Guard-Decision": result.decision,
            },
            body,
        )

    forward_bytes = (
        json.dumps(result.payload, ensure_ascii=False).encode("utf-8")
        if result.payload is not None
        else None
    )
    req = urllib.request.Request(
        url=target_url,
        data=forward_bytes,
        method=method,
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            return (
                resp.status,
                {
                    "Content-Type": resp.headers.get(
                        "Content-Type", "application/json; charset=utf-8"
                    ),
                    "X-Privacy-Guard-Decision": result.decision,
                },
                resp.read(),
            )
    except urllib.error.HTTPError as exc:
        return (
            exc.code,
            {"X-Privacy-Guard-Decision": result.decision},
            exc.read(),
        )
    except urllib.error.URLError as exc:
        err = json.dumps(
            {"error": "Upstream request failed", "detail": str(exc.reason)},
            ensure_ascii=False,
        ).encode("utf-8")
        return (
            502,
            {
                "Content-Type": "application/json; charset=utf-8",
                "X-Privacy-Guard-Decision": result.decision,
            },
            err,
        )


class _PrivacyHTTPHandler(BaseHTTPRequestHandler):
    """HTTP request handler that inspects JSON payloads and enforces local_only rules."""

    def __init__(
        self,
        *args: Any,
        guard: PrivacyGuard,
        default_target_url: str | None = None,
        timeout_seconds: float = 15.0,
        **kwargs: Any,
    ) -> None:
        self.guard = guard
        self.default_target_url = default_target_url
        self.timeout_seconds = timeout_seconds
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep stdout/stderr clean; decisions are recorded by AuditLogger.
        return

    def do_GET(self) -> None:  # noqa: N802
        self._handle_request("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle_request("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_request("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_request("PATCH")

    def _handle_request(self, method: str) -> None:
        content_length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        status, resp_headers, resp_body = process_http_request(
            self.guard,
            method=method,
            path=self.path,
            headers=dict(self.headers.items()),
            raw_body=raw_body,
            default_target_url=self.default_target_url,
            timeout_seconds=self.timeout_seconds,
        )
        self.send_response(status)
        self.send_header("Content-Length", str(len(resp_body)))
        for k, v in resp_headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(resp_body)


class LocalHTTPProxy:
    """Wrapper managing a ThreadingHTTPServer bound to 127.0.0.1."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8787,
        guard: PrivacyGuard | None = None,
        default_target_url: str | None = None,
    ) -> None:
        self.guard = guard or PrivacyGuard()
        handler = partial(
            _PrivacyHTTPHandler,
            guard=self.guard,
            default_target_url=default_target_url,
        )
        self.server = ThreadingHTTPServer((host, port), handler)
        self.host, self.port = self.server.server_address[:2]

    def serve_forever(self) -> None:
        self.server.serve_forever()

    def shutdown(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def create_http_proxy(
    host: str = "127.0.0.1",
    port: int = 8787,
    guard: PrivacyGuard | None = None,
    default_target_url: str | None = None,
) -> LocalHTTPProxy:
    """Create a configured LocalHTTPProxy instance."""
    return LocalHTTPProxy(
        host=host,
        port=port,
        guard=guard,
        default_target_url=default_target_url,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local Privacy Guard HTTP proxy (127.0.0.1).")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")
    parser.add_argument("--config", default=None, help="Path to JSON/YAML GuardConfig file.")
    parser.add_argument("--local-only", action="store_true", help="Enable strict local_only mode.")
    parser.add_argument("--target", default=None, help="Optional default upstream target URL.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    config: GuardConfig = load_config(args.config)
    if args.local_only:
        config.local_only = True

    proxy = create_http_proxy(
        host=args.host,
        port=args.port,
        guard=PrivacyGuard(config=config),
        default_target_url=args.target,
    )
    print(f"PrivacyGuard HTTP proxy listening on http://{proxy.host}:{proxy.port}", flush=True)
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        proxy.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
