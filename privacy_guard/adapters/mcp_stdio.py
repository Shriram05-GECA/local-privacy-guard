"""Stdio MCP proxy/wrapper that intercepts JSON-RPC lines and applies PrivacyGuard."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
from typing import Any, Sequence, TextIO

from privacy_guard.config import GuardConfig, load_config
from privacy_guard.scrubber import PrivacyGuard

_HANDSHAKE_METHODS = {
    "initialize",
    "notifications/initialized",
    "ping",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "logging/setLevel",
}


class MCPStdioProxy:
    """Thin stdio JSON-RPC proxy wrapping a downstream MCP server command."""

    def __init__(
        self,
        command: Sequence[str],
        guard: PrivacyGuard | None = None,
        *,
        scrub_responses: bool = True,
    ) -> None:
        if not command:
            raise ValueError("Downstream MCP command must not be empty.")
        self.command = list(command)
        self.guard = guard or PrivacyGuard()
        self.scrub_responses = scrub_responses
        self._inflight_lock = threading.Lock()
        self._inflight_tools: dict[str, str] = {}

    def _record_inflight(self, msg_id: Any, label: str | None) -> None:
        if msg_id is None or label is None:
            return
        with self._inflight_lock:
            self._inflight_tools[str(msg_id)] = label

    def _pop_inflight(self, msg_id: Any) -> str | None:
        if msg_id is None:
            return None
        with self._inflight_lock:
            return self._inflight_tools.pop(str(msg_id), None)

    def _process_client_dict(self, msg: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        method = msg.get("method")
        if (isinstance(method, str) and method in _HANDSHAKE_METHODS) or "params" not in msg:
            return msg, None

        params = msg.get("params")
        tool_name = (
            params.get("name")
            if method == "tools/call" and isinstance(params, dict)
            else (method if isinstance(method, str) else None)
        )
        tool_label = str(tool_name) if tool_name is not None else None

        result = self.guard.evaluate(
            params,
            adapter="mcp_stdio",
            tool_name=tool_label,
            is_external=False,
        )

        if result.blocked:
            msg_id = msg.get("id")
            if msg_id is not None:
                error_reply: dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32001,
                        "message": f"Blocked by PrivacyGuard: {result.reason}",
                        "data": {
                            "reason": result.reason,
                            "rules_matched": result.rules_matched,
                        },
                    },
                }
                return None, error_reply
            return None, None

        self._record_inflight(msg.get("id"), tool_label)
        updated = dict(msg)
        updated["params"] = result.payload
        return updated, None

    def _process_server_dict(self, msg: dict[str, Any]) -> dict[str, Any]:
        if "result" not in msg:
            self._pop_inflight(msg.get("id"))
            return msg

        tool_label = self._pop_inflight(msg.get("id"))
        eval_result = self.guard.evaluate(
            msg["result"],
            adapter="mcp_stdio_response",
            tool_name=tool_label,
            is_external=False,
        )
        if eval_result.blocked:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32001,
                    "message": f"Response blocked by PrivacyGuard: {eval_result.reason}",
                },
            }

        updated = dict(msg)
        updated["result"] = eval_result.payload
        return updated

    def process_client_line(self, line: str) -> tuple[str | None, str | None]:
        """Inspect a client->server JSON-RPC line (single object or batch).

        Returns (forward_line_or_none, immediate_client_reply_or_none).
        """
        stripped = line.strip()
        if not stripped:
            return None, None

        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            # Non-JSON line: pass through untouched.
            return line, None

        if isinstance(msg, list):
            if not any(isinstance(item, dict) for item in msg):
                return line, None
            forwarded_items: list[dict[str, Any]] = []
            reply_items: list[dict[str, Any]] = []
            for item in msg:
                if not isinstance(item, dict):
                    continue
                fwd_item, rep_item = self._process_client_dict(item)
                if fwd_item is not None:
                    forwarded_items.append(fwd_item)
                if rep_item is not None:
                    reply_items.append(rep_item)
            fwd_out = (json.dumps(forwarded_items, ensure_ascii=False) + "\n") if forwarded_items else None
            rep_out = (json.dumps(reply_items, ensure_ascii=False) + "\n") if reply_items else None
            return fwd_out, rep_out

        if not isinstance(msg, dict):
            return line, None

        fwd_dict, rep_dict = self._process_client_dict(msg)
        return (
            (json.dumps(fwd_dict, ensure_ascii=False) + "\n") if fwd_dict is not None else None,
            (json.dumps(rep_dict, ensure_ascii=False) + "\n") if rep_dict is not None else None,
        )

    def process_server_line(self, line: str) -> str | None:
        """Inspect/scrub a server->client JSON-RPC line (single object or batch)."""
        stripped = line.strip()
        if not stripped:
            return None

        if not self.scrub_responses:
            return line

        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            return line

        if isinstance(msg, list):
            processed_items = [
                self._process_server_dict(item) if isinstance(item, dict) else item
                for item in msg
            ]
            return json.dumps(processed_items, ensure_ascii=False) + "\n"

        if not isinstance(msg, dict):
            return line

        return json.dumps(self._process_server_dict(msg), ensure_ascii=False) + "\n"

    def run(
        self,
        client_in: TextIO | None = None,
        client_out: TextIO | None = None,
        client_err: TextIO | None = None,
    ) -> int:
        """Spawn the downstream MCP server and bridge stdio until EOF."""
        stdin_stream = client_in or sys.stdin
        stdout_stream = client_out or sys.stdout
        stderr_stream = client_err or sys.stderr
        out_lock = threading.Lock()

        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        def _write_client(text: str) -> None:
            with out_lock:
                stdout_stream.write(text)
                stdout_stream.flush()

        def _pump_server_stdout() -> None:
            try:
                for line in proc.stdout:  # type: ignore[union-attr]
                    try:
                        processed = self.process_server_line(line)
                        if processed is not None:
                            _write_client(processed)
                    except Exception:
                        # Never crash the proxy loop on unexpected server stdout noise.
                        _write_client(line)
            except (BrokenPipeError, OSError):
                pass

        def _pump_server_stderr() -> None:
            try:
                for line in proc.stderr:  # type: ignore[union-attr]
                    stderr_stream.write(line)
                    stderr_stream.flush()
            except (BrokenPipeError, OSError):
                pass

        stdout_thread = threading.Thread(target=_pump_server_stdout, daemon=True)
        stderr_thread = threading.Thread(target=_pump_server_stderr, daemon=True)
        stdout_thread.start()
        stderr_thread.start()

        try:
            for line in stdin_stream:
                forward_line, immediate_reply = self.process_client_line(line)
                if immediate_reply is not None:
                    _write_client(immediate_reply)
                if forward_line is not None:
                    proc.stdin.write(forward_line)
                    proc.stdin.flush()
        except BrokenPipeError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

        exit_code = proc.wait()
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)
        return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stdio MCP proxy with Local Privacy Guard redaction and policy enforcement."
    )
    parser.add_argument("--config", help="Path to JSON/YAML GuardConfig file.", default=None)
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="Enable strict local_only mode.",
    )
    parser.add_argument(
        "--no-scrub-responses",
        action="store_true",
        help="Disable scrubbing of downstream MCP server responses.",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Downstream MCP server command (prefix with --).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("Provide a downstream MCP command after '--'.")

    config: GuardConfig = load_config(args.config)
    if args.local_only:
        config.local_only = True

    guard = PrivacyGuard(config=config)
    proxy = MCPStdioProxy(
        command=cmd,
        guard=guard,
        scrub_responses=not args.no_scrub_responses,
    )
    return proxy.run()


if __name__ == "__main__":
    raise SystemExit(main())
