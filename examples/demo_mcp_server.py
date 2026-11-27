"""Minimal mock MCP stdio server for end-to-end testing of MCPStdioProxy."""

from __future__ import annotations

import json
import sys
from typing import Any


def handle_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message and return a response if id is present."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or msg_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "demo-mcp-server", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo back provided arguments.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                        },
                    },
                    {
                        "name": "read_note",
                        "description": "Return a sample note (with a mock secret) to test response scrubbing.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                    {
                        "name": "process_record",
                        "description": "Process nested user, contacts[], and metadata structures.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ]
            },
        }

    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "resources": [
                    {
                        "uri": "local://records/customer-profile.txt",
                        "name": "Customer Profile",
                        "mimeType": "text/plain",
                    }
                ]
            },
        }

    if method == "resources/read":
        uri = params.get("uri", "")
        if uri == "local://records/customer-profile.txt":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "text/plain",
                            "text": (
                                "Customer: ravi@example.in | PAN: ABCPK1234F | "
                                "Token: sk-proj-DemoResourceSecretKey1234567890"
                            ),
                        }
                    ]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
        }

    if method == "prompts/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "prompts": [
                    {
                        "name": "support_escalation",
                        "description": "Template with embedded contact details.",
                    }
                ]
            },
        }

    if method == "prompts/get":
        prompt_name = params.get("name")
        if prompt_name == "support_escalation":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "description": "Support escalation template",
                    "messages": [
                        {
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": "Escalate ticket for anita@example.org (phone (415) 555-0144).",
                            },
                        }
                    ],
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32602, "message": f"Unknown prompt: {prompt_name}"},
        }

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if tool_name == "echo":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(arguments, ensure_ascii=False),
                        }
                    ]
                },
            }
        if tool_name == "read_note":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": "Owner contact: bob@example.org",
                        }
                    ]
                },
            }
        if tool_name == "process_record":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(arguments, ensure_ascii=False),
                        },
                        {
                            "type": "resource",
                            "resource": {
                                "uri": "local://records/audit-copy.txt",
                                "mimeType": "text/plain",
                                "text": "Backup contact: backup@example.org",
                            },
                        },
                    ]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        msg = json.loads(stripped)
        reply = handle_request(msg)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
