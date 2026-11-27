"""Automated tests for Local Privacy Guard."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from privacy_guard import (
    Detector,
    GuardConfig,
    PolicyBlockedError,
    PrivacyGuard,
    ToolPolicy,
    guard_payload,
    guard_tool,
    load_config,
    pan_holder_type,
    verhoeff_valid,
)
from privacy_guard.adapters.local_http import create_http_proxy, process_http_request
from privacy_guard.adapters.mcp_stdio import MCPStdioProxy

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_SERVER = PROJECT_ROOT / "examples" / "demo_mcp_server.py"


def test_detector_finds_pii_keys_and_entropy() -> None:
    detector = Detector()
    sample = (
        "Email alice@example.com, phone (415) 555-1234, "
        "OpenAI sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456, "
        "GitHub ghp_1234567890abcdef1234567890abcdef1234, "
        "random secret X9kLm2PqR8vT4wZ7nB5cF1hJ3yD6gA0s"
    )
    matches = detector.detect_text(sample)
    categories = {m.category for m in matches}
    rules = {m.rule_name for m in matches}

    assert "EMAIL" in categories
    assert "PHONE" in categories
    assert "API_KEY" in categories
    assert "SECRET" in categories
    assert "OPENAI_KEY" in rules
    assert "GITHUB_TOKEN" in rules
    assert "HIGH_ENTROPY_SECRET" in rules


def test_detector_ignores_clean_text_and_invalid_luhn() -> None:
    detector = Detector()
    clean = "Summarize the quarterly architecture notes in C:\\projects\\notes.md on port 8080. Ref: 1234567890123456"
    matches = detector.detect_text(clean)
    assert matches == []


def test_masking_preserves_structure_and_session_consistency(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    guard = PrivacyGuard(GuardConfig(audit_log_path=log_path))

    payload = {
        "action": "send_summary",
        "count": 3,
        "tags": ["finance", "q4"],
        "body": "Contact alice@example.com and cc alice@example.com or bob@example.org.",
    }
    result = guard.evaluate(payload, adapter="hook", tool_name="summarize")

    assert result.decision == "mask"
    assert result.payload["action"] == "send_summary"
    assert result.payload["count"] == 3
    assert result.payload["tags"] == ["finance", "q4"]
    assert "[EMAIL_1]" in result.payload["body"]
    assert "[EMAIL_2]" in result.payload["body"]
    assert result.payload["body"].count("[EMAIL_1]") == 2
    assert "alice@example.com" not in result.payload["body"]
    assert "bob@example.org" not in result.payload["body"]

    # Local in-memory unmasking restores exact values.
    restored = guard.token_map.unmask_payload(result.payload)
    assert restored == payload


def test_local_only_blocks_external_calls_and_audit_has_no_raw_secrets(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    raw_email = "secret.user@corp.example"
    raw_key = "sk-proj-SecretKeyValue1234567890abcdef"

    config = GuardConfig(local_only=True, audit_log_path=log_path)
    guard = PrivacyGuard(config=config)

    # Local clean call passes through.
    local_res = guard.evaluate({"query": "status"}, adapter="hook", tool_name="local_db", is_external=False)
    assert local_res.decision == "allow"

    # External call with sensitive data is blocked.
    ext_res = guard.evaluate(
        {"email": raw_email, "key": raw_key},
        adapter="local_http",
        tool_name="web_post",
        target_host="api.external.example",
    )
    assert ext_res.decision == "block"
    assert ext_res.blocked is True
    assert ext_res.payload is None
    assert ext_res.reason == "local_only_external_blocked"

    # Verify audit log contains all decisions and zero raw secrets.
    log_text = log_path.read_text(encoding="utf-8")
    assert raw_email not in log_text
    assert raw_key not in log_text

    entries = guard.audit.read_entries()
    assert len(entries) == 2
    assert entries[0]["action"] == "allow"
    assert entries[1]["action"] == "block"
    assert entries[1]["rules_matched"]["EMAIL"] == 1
    assert entries[1]["rules_matched"]["OPENAI_KEY"] == 1


def test_hook_and_decorator_with_tool_policy(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    config = GuardConfig(
        audit_log_path=log_path,
        tool_policies={
            "blocked_tool": ToolPolicy(mode="block"),
        },
    )
    guard = PrivacyGuard(config=config)

    res = guard_payload(
        {"msg": "Call (212) 555-0199"},
        guard=guard,
        tool_name="safe_tool",
    )
    assert res.decision == "mask"
    assert res.payload["msg"] == "Call [PHONE_1]"

    @guard_tool(tool_name="blocked_tool", guard=guard)
    def dangerous_tool(text: str) -> str:
        return text

    with pytest.raises(PolicyBlockedError):
        dangerous_tool("alice@example.com")


def test_config_loader_json(tmp_path: Path) -> None:
    cfg_file = tmp_path / "guard.json"
    cfg_file.write_text(
        json.dumps(
            {
                "local_only": True,
                "entropy_threshold": 4.5,
                "custom_rules": [
                    {
                        "name": "INTERNAL_ID",
                        "category": "ID",
                        "pattern": r"\bEMP-\d{6}\b",
                        "priority": 90,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.local_only is True
    assert cfg.entropy_threshold == 4.5
    guard = PrivacyGuard(cfg)
    res = guard.evaluate({"emp": "EMP-123456"})
    assert res.decision == "mask"
    assert res.payload["emp"] == "[ID_1]"


def test_mcp_stdio_proxy_end_to_end(tmp_path: Path) -> None:
    cfg_file = tmp_path / "mcp_guard.json"
    log_path = tmp_path / "mcp_audit.jsonl"
    cfg_file.write_text(
        json.dumps(
            {
                "audit_log_path": str(log_path),
                "tool_policies": {
                    "forbidden_tool": {"mode": "block"},
                },
            }
        ),
        encoding="utf-8",
    )

    cmd = [
        sys.executable,
        "-m",
        "privacy_guard.adapters.mcp_stdio",
        "--config",
        str(cfg_file),
        "--",
        sys.executable,
        str(DEMO_SERVER),
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "echo",
                "arguments": {
                    "note": "Send to alice@example.com with key sk-proj-TestKey1234567890abcdef1234",
                    "safe": "hello",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_note",
                "arguments": {},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "forbidden_tool",
                "arguments": {"secret": "alice@example.com"},
            },
        },
    ]

    stdin_data = "".join(json.dumps(r) + "\n" for r in requests)
    stdout_data, stderr_data = proc.communicate(input=stdin_data, timeout=10)
    assert proc.returncode == 0, f"stderr: {stderr_data}"

    responses = [json.loads(line) for line in stdout_data.splitlines() if line.strip()]
    by_id = {resp["id"]: resp for resp in responses}

    # 1. Handshake succeeded untouched.
    assert by_id[1]["result"]["serverInfo"]["name"] == "demo-mcp-server"

    # 2. Echoed arguments were masked before reaching demo_mcp_server.
    echo_text = by_id[2]["result"]["content"][0]["text"]
    echoed_args = json.loads(echo_text)
    assert echoed_args["safe"] == "hello"
    assert "[EMAIL_1]" in echoed_args["note"]
    assert "[API_KEY_1]" in echoed_args["note"]
    assert "alice@example.com" not in echo_text
    assert "sk-proj-TestKey" not in echo_text

    # 3. Server response containing PII was also scrubbed.
    note_text = by_id[3]["result"]["content"][0]["text"]
    assert "[EMAIL_2]" in note_text
    assert "bob@example.org" not in note_text

    # 4. Forbidden tool was blocked by proxy with JSON-RPC error.
    assert "error" in by_id[4]
    assert by_id[4]["error"]["code"] == -32001

    # 5. Audit log has no raw secrets.
    audit_text = log_path.read_text(encoding="utf-8")
    assert "alice@example.com" not in audit_text
    assert "bob@example.org" not in audit_text
    assert "sk-proj-TestKey" not in audit_text


def test_local_http_proxy_mask_and_local_only_block(tmp_path: Path) -> None:
    log_path = tmp_path / "http_audit.jsonl"
    guard = PrivacyGuard(GuardConfig(local_only=True, audit_log_path=log_path))

    # Health check returns 200.
    status_health, _, body_health = process_http_request(
        guard,
        method="GET",
        path="/health",
        headers={},
        raw_body=b"",
    )
    assert status_health == 200
    assert json.loads(body_health.decode("utf-8"))["local_only"] is True

    # Dry-run inspection (local): masks email and returns 200.
    status_local, headers_local, body_local = process_http_request(
        guard,
        method="POST",
        path="/inspect",
        headers={"Content-Type": "application/json"},
        raw_body=json.dumps({"message": "Reach me at alice@example.com"}).encode("utf-8"),
    )
    assert status_local == 200
    assert headers_local["X-Privacy-Guard-Decision"] == "mask"
    parsed_local = json.loads(body_local.decode("utf-8"))
    assert parsed_local["decision"] == "mask"
    assert parsed_local["payload"]["message"] == "Reach me at [EMAIL_1]"

    # External target in local_only mode: blocked with 403.
    status_ext, headers_ext, body_ext = process_http_request(
        guard,
        method="POST",
        path="/forward",
        headers={
            "Content-Type": "application/json",
            "X-Target-URL": "https://api.example.com/v1/upload",
        },
        raw_body=json.dumps({"message": "hello"}).encode("utf-8"),
    )
    assert status_ext == 403
    assert headers_ext["X-Privacy-Guard-Decision"] == "block"
    err_body = json.loads(body_ext.decode("utf-8"))
    assert err_body["blocked"] is True
    assert err_body["reason"] == "local_only_external_blocked"


def test_pan_card_detection_and_config_toggle(tmp_path: Path) -> None:
    detector = Detector()
    assert pan_holder_type("ABCDE1234F") is None  # 'D' is not a standard holder code
    assert pan_holder_type("ABCPK1234F") == "Individual"

    valid_matches = detector.detect_text("PAN: ABCPK1234F and ABCDE1234F")
    assert [m.rule_name for m in valid_matches] == ["PAN_CARD", "PAN_CARD"]
    assert all(m.priority == 85 for m in valid_matches)

    # Invalid PAN formats should not trigger PAN_CARD.
    invalid_matches = detector.detect_text("Not PAN: ABCD12345F abcpk1234f ABCDE123F")
    assert all(m.rule_name != "PAN_CARD" for m in invalid_matches)

    # Disabling PAN_CARD via config works cleanly.
    cfg = GuardConfig.from_dict({"disabled_rules": ["PAN_CARD"], "audit_log_path": str(tmp_path / "a.jsonl")})
    guard = PrivacyGuard(cfg)
    res = guard.evaluate({"pan": "ABCPK1234F"})
    assert res.decision == "allow"


def test_aadhaar_verhoeff_and_context_fallback(tmp_path: Path) -> None:
    # Build a valid 12-digit Verhoeff number starting with 2-9 by finding the check digit.
    prefix = "23456789012"
    valid_aadhaar = next(prefix + str(d) for d in range(10) if verhoeff_valid(prefix + str(d)))
    invalid_aadhaar = prefix + str((int(valid_aadhaar[-1]) + 1) % 10)
    assert verhoeff_valid(valid_aadhaar) is True
    assert verhoeff_valid(invalid_aadhaar) is False
    assert verhoeff_valid("123456789012") is False  # cannot start with 1

    # Default config has aadhaar_context_fallback=False (strict Verhoeff only).
    default_cfg = GuardConfig(audit_log_path=tmp_path / "strict.jsonl")
    assert default_cfg.aadhaar_context_fallback is False
    detector = Detector(default_cfg)

    # Valid Verhoeff Aadhaar (even with spaces) is detected without keywords.
    spaced = f"{valid_aadhaar[:4]} {valid_aadhaar[4:8]} {valid_aadhaar[8:]}"
    m_valid = detector.detect_text(f"ID is {spaced}")
    assert [m.rule_name for m in m_valid] == ["AADHAAR"]

    # Random 12-digit number failing Verhoeff is ignored even with keywords when fallback is False.
    assert detector.detect_text(f"Order number {invalid_aadhaar}") == []
    assert detector.detect_text(f"UIDAI Aadhaar ref: {invalid_aadhaar}") == []

    # When aadhaar_context_fallback=True, nearby keywords catch it, distant ones do not.
    fallback_cfg = GuardConfig(aadhaar_context_fallback=True, audit_log_path=tmp_path / "fb.jsonl")
    fb_detector = Detector(fallback_cfg)
    m_ctx = fb_detector.detect_text(f"UIDAI Aadhaar ref: {invalid_aadhaar}")
    assert [m.rule_name for m in m_ctx] == ["AADHAAR"]
    distant_text = f"UIDAI notice {'x' * 60} order {invalid_aadhaar}"
    assert fb_detector.detect_text(distant_text) == []


def test_multiturn_no_double_mask_and_controlled_restore(tmp_path: Path) -> None:
    log_path = tmp_path / "multiturn_audit.jsonl"
    guard = PrivacyGuard(
        GuardConfig(
            audit_log_path=log_path,
            tool_policies={"no_restore_tool": ToolPolicy(allow_restore=False)},
        )
    )

    pan = "ABCPK1234F"
    email = "meera@example.in"

    # Turn 1: mask email and PAN.
    t1 = guard.evaluate({"text": f"User {email} PAN {pan}"}, tool_name="chat")
    assert t1.decision == "mask"
    assert t1.payload["text"] == "User [EMAIL_1] PAN [ID_1]"

    # Turn 2: feed already-masked text back in alongside the same email again.
    t2 = guard.evaluate(
        {"text": f"{t1.payload['text']} and again {email}"},
        tool_name="chat",
    )
    assert t2.decision == "mask"
    assert t2.payload["text"] == "User [EMAIL_1] PAN [ID_1] and again [EMAIL_1]"

    # Turn 3: only already-masked placeholders -> clean pass-through (no double-masking).
    t3 = guard.evaluate({"text": t1.payload["text"]}, tool_name="chat")
    assert t3.decision == "allow"
    assert t3.payload["text"] == "User [EMAIL_1] PAN [ID_1]"

    # Controlled restore: allowed locally, denied for external or allow_restore=False.
    assert guard.restore_text(t1.payload["text"], is_external=False) == f"User {email} PAN {pan}"
    assert guard.restore_text(t1.payload["text"], is_external=True) == "User [EMAIL_1] PAN [ID_1]"
    assert guard.unmask_text(t1.payload["text"], is_external=True) == "User [EMAIL_1] PAN [ID_1]"
    assert (
        guard.restore_text(t1.payload["text"], tool_name="no_restore_tool")
        == "User [EMAIL_1] PAN [ID_1]"
    )
    assert (
        guard.unmask_payload({"text": t1.payload["text"]}, tool_name="no_restore_tool")
        == {"text": "User [EMAIL_1] PAN [ID_1]"}
    )

    # Audit log must never contain raw PII.
    audit_text = log_path.read_text(encoding="utf-8")
    assert pan not in audit_text
    assert email not in audit_text


def test_mcp_stdio_malformed_and_noisy_lines(tmp_path: Path) -> None:
    guard = PrivacyGuard(GuardConfig(audit_log_path=tmp_path / "noisy_mcp.jsonl"))
    proxy = MCPStdioProxy(command=[sys.executable, str(DEMO_SERVER)], guard=guard)

    # Malformed JSON passes through without crashing.
    fwd_bad, reply_bad = proxy.process_client_line("{not valid json")
    assert fwd_bad == "{not valid json"
    assert reply_bad is None

    # Non-dict JSON passes through without crashing.
    fwd_list, reply_list = proxy.process_client_line("[1, 2, 3]")
    assert fwd_list == "[1, 2, 3]"
    assert reply_list is None

    # Non-JSON server stdout noise passes through untouched.
    assert proxy.process_server_line("WARN: server starting up\n") == "WARN: server starting up\n"


def test_live_http_proxy_socket_roundtrip(tmp_path: Path) -> None:
    log_path = tmp_path / "live_http_audit.jsonl"
    guard = PrivacyGuard(GuardConfig(local_only=True, audit_log_path=log_path))
    try:
        proxy = create_http_proxy(host="127.0.0.1", port=0, guard=guard)
    except PermissionError as exc:
        pytest.skip(f"Socket binding disallowed in this environment: {exc}")

    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{proxy.port}"
        req_local = urllib.request.Request(
            f"{base_url}/inspect",
            data=json.dumps({"pan": "ABCPK1234F"}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req_local, timeout=5) as resp:
                assert resp.status == 200
                body = json.loads(resp.read().decode("utf-8"))
                assert body["decision"] == "mask"
                assert body["payload"]["pan"] == "[ID_1]"
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, PermissionError):
                pytest.skip(f"Socket connect disallowed in this environment: {exc.reason}")
            raise
    finally:
        proxy.shutdown()


def test_cli_check_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    from privacy_guard.cli import main as cli_main

    code = cli_main(["check", "--text", "Contact meera@example.in PAN ABCPK1234F"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "mask"
    assert out["payload"] == "Contact [EMAIL_1] PAN [ID_1]"

    code_block = cli_main(["check", "--local-only", "--external", "--text", "hello"])
    assert code_block == 2
    out_block = json.loads(capsys.readouterr().out)
    assert out_block["decision"] == "block"


def test_mcp_stdio_nested_resources_prompts_and_batches(tmp_path: Path) -> None:
    cfg_file = tmp_path / "mcp_full.json"
    log_path = tmp_path / "mcp_full_audit.jsonl"
    cfg_file.write_text(
        json.dumps({"audit_log_path": str(log_path)}),
        encoding="utf-8",
    )

    cmd = [
        sys.executable,
        "-m",
        "privacy_guard.adapters.mcp_stdio",
        "--config",
        str(cfg_file),
        "--",
        sys.executable,
        str(DEMO_SERVER),
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )

    raw_secrets = [
        "nested.user@example.in",
        "contact.one@example.org",
        "ABCPK1234F",
        "ravi@example.in",
        "sk-proj-DemoResourceSecretKey1234567890",
        "anita@example.org",
        "(415) 555-0144",
        "backup@example.org",
    ]

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
        {"jsonrpc": "2.0", "id": 4, "method": "prompts/list"},
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "process_record",
                "arguments": {
                    "user": {"email": "nested.user@example.in", "pan": "ABCPK1234F"},
                    "contacts": [{"email": "contact.one@example.org"}],
                    "metadata": {"region": "in-west", "retry": 1},
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "resources/read",
            "params": {"uri": "local://records/customer-profile.txt"},
        },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "prompts/get",
            "params": {"name": "support_escalation"},
        },
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "resources/read",
            "params": {"uri": "local://records/missing.txt"},
        },
    ]

    stdin_data = "".join(json.dumps(r) + "\n" for r in requests)
    stdout_data, stderr_data = proc.communicate(input=stdin_data, timeout=10)
    assert proc.returncode == 0, f"stderr: {stderr_data}"

    by_id = {
        resp["id"]: resp
        for resp in (json.loads(line) for line in stdout_data.splitlines() if line.strip())
    }

    # Discovery methods pass through cleanly.
    assert any(t["name"] == "process_record" for t in by_id[2]["result"]["tools"])
    assert by_id[3]["result"]["resources"][0]["uri"] == "local://records/customer-profile.txt"
    assert by_id[4]["result"]["prompts"][0]["name"] == "support_escalation"

    # Nested tools/call arguments AND multi-block content (text + embedded resource) are masked.
    content_blocks = by_id[5]["result"]["content"]
    assert len(content_blocks) == 2
    echoed = json.loads(content_blocks[0]["text"])
    assert echoed["metadata"] == {"region": "in-west", "retry": 1}
    assert echoed["user"]["email"].startswith("[EMAIL_")
    assert echoed["user"]["pan"].startswith("[ID_")
    assert echoed["contacts"][0]["email"].startswith("[EMAIL_")
    assert content_blocks[1]["resource"]["text"].startswith("Backup contact: [EMAIL_")

    # resources/read contents[].text is masked.
    res_text = by_id[6]["result"]["contents"][0]["text"]
    assert "[EMAIL_" in res_text
    assert "[ID_" in res_text
    assert "[API_KEY_" in res_text

    # prompts/get messages[].content.text is masked.
    prompt_text = by_id[7]["result"]["messages"][0]["content"]["text"]
    assert "[EMAIL_" in prompt_text
    assert "[PHONE_" in prompt_text

    # JSON-RPC error response passes through cleanly.
    assert by_id[8]["error"]["code"] == -32602

    # Batch frame handling on MCPStdioProxy.
    proxy = MCPStdioProxy(command=[sys.executable, str(DEMO_SERVER)], guard=PrivacyGuard(GuardConfig(audit_log_path=log_path)))
    batch_line = json.dumps([
        {"jsonrpc": "2.0", "id": 10, "method": "ping"},
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "echo", "arguments": {"email": "batch@example.com"}}},
    ])
    fwd_batch, rep_batch = proxy.process_client_line(batch_line)
    assert rep_batch is None
    assert fwd_batch is not None
    parsed_batch = json.loads(fwd_batch)
    assert len(parsed_batch) == 2
    assert parsed_batch[1]["params"]["arguments"]["email"] == "[EMAIL_1]"

    # Audit log must never contain any raw secret or PII.
    audit_text = log_path.read_text(encoding="utf-8")
    for secret in raw_secrets + ["batch@example.com"]:
        assert secret not in audit_text


def test_external_mcp_server_smoke(tmp_path: Path) -> None:
    candidate = shutil.which("mcp-server-everything") or shutil.which("mcp-server-filesystem")
    if not candidate:
        pytest.skip("No external MCP server binary installed on PATH in this test environment.")

    cmd = [
        sys.executable,
        "-m",
        "privacy_guard.adapters.mcp_stdio",
        "--",
        candidate,
    ]
    if candidate.endswith("mcp-server-filesystem"):
        cmd.append(str(tmp_path))

    proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    init_req = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0.1.0"}},
    }) + "\n"
    stdout_data, _ = proc.communicate(input=init_req, timeout=10)
    resp = json.loads(stdout_data.splitlines()[0])
    assert "result" in resp
