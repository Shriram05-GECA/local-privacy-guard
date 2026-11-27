# Local Privacy Guard & Redaction Middleware

A lightweight, single-machine **Local Privacy Guard & Redaction Middleware** for AI agents, tool calls, local HTTP payloads, and MCP (`stdio`) servers. It protects against accidental PII, credential, and secret leakage using **fast, deterministic rules**—with **zero LLM decision overhead** and **zero cloud dependency**.

---

## What It Is

When AI agents interact with local files, APIs, or Model Context Protocol (MCP) servers, sensitive data (API keys, emails, phone numbers, payment cards, Indian PAN/Aadhaar IDs, or high-entropy secrets) can easily leak into prompts, tool arguments, or outbound HTTP requests.

**Local Privacy Guard** solves this locally on a single PC without heavy enterprise gateways or putting another LLM in the loop:
- **Deterministic Detection**: Compiled regexes, Luhn card validation, Verhoeff checksum validation, and Shannon entropy checks.
- **Zero Runtime Dependencies**: Built entirely on the Python standard library (`>=3.11`).

---

## What It Does & How It Works

1. **Fast-Path Pass-Through & `[TYPE_N]` Masking**
   - Clean payloads pass through untouched.
   - Sensitive values are replaced in-memory with deterministic session placeholders (`[EMAIL_1]`, `[PHONE_1]`, `[API_KEY_1]`, `[ID_1]`, `[SECRET_1]`).
   - Existing `[TYPE_N]` placeholders are explicitly excluded from re-detection so multi-turn conversations never double-redact or corrupt tokens.
2. **Controlled Local Restore**
   - `SessionTokenMap` maintains a thread-safe in-memory mapping for the active session.
   - `PrivacyGuard.restore_text()` / `restore_payload()` (and `unmask_text()` / `unmask_payload()`) **only** restore placeholders for permitted local calls (`is_external=False` and `policy.allow_restore=True`), keeping placeholders masked on outbound/external calls or restricted tools.
3. **`local_only` / Zero-Egress Enforcement**
   - When `local_only=True` (globally or per-tool), outbound external requests (`is_external=True` or non-loopback `target_host`) are blocked (`403` in HTTP proxy, JSON-RPC `-32001` in MCP `stdio`, `PolicyBlockedError` in Python hooks) while local workflows continue smoothly.
4. **Safe Append-Only Audit Logging**
   - Every decision (`allow`, `mask`, `block`, `restore`, `keep_masked`) is appended to a local JSONL file (`privacy_guard_audit.jsonl`) with timestamps, adapter/tool names, matched rule counts, and actions—**never** raw secrets or PII.

---

## Architecture & Adapters

```text
local-privacy-guard/
├── privacy_guard/
│   ├── __init__.py              # Public exports
│   ├── config.py                # GuardConfig, ToolPolicy, RuleConfig, load_config()
│   ├── detector.py              # Regex, Luhn, Verhoeff, and Shannon entropy detectors
│   ├── scrubber.py              # SessionTokenMap, Scrubber, PrivacyGuard policy engine
│   ├── audit.py                 # Thread-safe append-only JSONL AuditLogger
│   ├── hook.py                  # Drop-in guard_payload() and @guard_tool() helpers
│   ├── cli.py                   # Unified `local-privacy-guard` CLI entrypoint
│   └── adapters/
│       ├── mcp_stdio.py         # Stdio MCP JSON-RPC proxy wrapper
│       └── local_http.py        # 127.0.0.1 HTTP JSON proxy & process_http_request()
├── examples/
│   └── demo_mcp_server.py       # Minimal mock MCP stdio server for E2E testing
├── tests/
│   └── test_privacy_guard.py    # Unit and integration tests
├── pyproject.toml
├── run_guard.bat                # One-click Windows launcher
└── .gitignore
```

---

## Installation & Quick Start

### Option 1: One-Click Windows Launcher (`run_guard.bat`)

From the project root on Windows, `run_guard.bat` automatically creates `.venv`, installs the package in editable mode, and forwards arguments to `local-privacy-guard`:

```bat
run_guard.bat --help
run_guard.bat check --text "Contact meera@example.in PAN ABCPK1234F"
'{"email": "meera@example.in"}' | .\run_guard.bat check
run_guard.bat http --host 127.0.0.1 --port 8787 --local-only
run_guard.bat mcp-stdio --local-only -- python examples\demo_mcp_server.py
```

### Option 2: Virtual Environment & `pip`

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

pip install -e .
# Or with test dependencies:
pip install -e ".[dev]"
```

Run the CLI:

```bash
local-privacy-guard --help
local-privacy-guard check --text "Email alice@example.com key sk-proj-ExampleSecretKey1234567890"
```

### Running the Test Suite

```bash
pytest -v
```

*(Note: `test_live_http_proxy_socket_roundtrip` automatically skips if the execution environment disallows local socket binding, while `test_local_http_proxy_mask_and_local_only_block` verifies the full HTTP handler in-process.)*

---

## Attaching to MCP Clients & Python Agents

### MCP `stdio` Client Config

Wrap any downstream MCP server command with `local-privacy-guard mcp-stdio` (or `python -m privacy_guard.adapters.mcp_stdio`):

```json
{
  "mcpServers": {
    "demo-guarded": {
      "command": "local-privacy-guard",
      "args": [
        "mcp-stdio",
        "--local-only",
        "--",
        "python",
        "examples/demo_mcp_server.py"
      ]
    }
  }
}
```

### Drop-In Python Hook

```python
from privacy_guard import GuardConfig, PrivacyGuard, guard_payload

guard = PrivacyGuard(GuardConfig(local_only=True))
result = guard_payload(
    {"note": "Owner: alice@example.com, PAN: ABCPK1234F"},
    guard=guard,
    tool_name="draft_note",
)
print(result.decision)  # "mask"
print(result.payload)   # {'note': 'Owner: [EMAIL_1], PAN: [ID_1]'}
```

---

## Tested MCP Methods & Transports (v0.1.0)

| Transport / Method | Coverage in v0.1.0 | Behavior |
| :--- | :--- | :--- |
| **MCP `stdio` (`initialize`, `notifications/initialized`, `ping`)** | Verified | Fast-path pass-through without breaking MCP handshakes |
| **MCP `stdio` (`tools/list`, `resources/list`, `prompts/list`)** | Verified | Fast-path discovery pass-through |
| **MCP `stdio` (`tools/call`)** | Verified | Recursively masks nested dicts/lists in `params.arguments` and multi-block `result.content` (`text` & embedded `resource.text`); blocks on policy |
| **MCP `stdio` (`resources/read`)** | Verified | Scrubs `result.contents[].text` before returning to client |
| **MCP `stdio` (`prompts/get`)** | Verified | Scrubs `result.messages[].content` before returning to client |
| **MCP `stdio` (JSON-RPC batches & `error` frames)** | Verified | Handled cleanly without crashing the proxy loop |
| **Local HTTP (`127.0.0.1`)** | Verified | Inspects/forwards JSON payloads; returns `403` on blocked external targets in `local_only` mode |

---

## Security Notes & Limitations

- **Strict Aadhaar Validation (`aadhaar_context_fallback=False`)**: `GuardConfig.aadhaar_context_fallback` defaults to `False` so only 12-digit numbers passing the deterministic Verhoeff checksum (`verhoeff_valid()`) are flagged as `AADHAAR`. Keep this `False` for strict compliance demos to avoid false positives on 12-digit order or reference IDs; set `aadhaar_context_fallback=True` only if you want unvalidated 12-digit numbers near `aadhaar` / `uidai` keywords to be masked as well.
- **Deterministic Scope**: Detectors target structured patterns (API keys, JWTs, emails, phones, SSNs, Luhn payment cards, PAN, Aadhaar, and high-entropy tokens). Unstructured free-text secrets (e.g., arbitrary prose passwords or confidential project descriptions) and binary/image payloads are outside deterministic regex/entropy scope.
- **Audit Log Safety**: `AuditLogger` only records rule names and match counts—never raw matched values. Keep `*.jsonl` audit logs local and excluded from version control (already configured in `.gitignore`).
