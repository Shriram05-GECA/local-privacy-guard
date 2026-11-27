"""Configuration loader and policy dataclasses for Local Privacy Guard."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

ActionMode = Literal["allow", "mask", "block"]


@dataclass(frozen=True)
class RuleConfig:
    """Configuration for a single deterministic detection rule."""

    name: str
    category: str
    pattern: str
    priority: int = 50
    enabled: bool = True
    validator: str | None = None  # e.g., "luhn", "verhoeff"
    action: ActionMode | None = None
    context_keywords: tuple[str, ...] = ()


@dataclass
class ToolPolicy:
    """Per-tool or per-endpoint policy override."""

    mode: ActionMode = "mask"
    local_only: bool | None = None
    allow_restore: bool = True
    skip_fields: set[str] = field(default_factory=set)
    block_fields: set[str] = field(default_factory=set)


def default_rules() -> list[RuleConfig]:
    """Return built-in deterministic regex rules."""
    return [
        RuleConfig(
            name="OPENAI_KEY",
            category="API_KEY",
            pattern=r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b",
            priority=100,
        ),
        RuleConfig(
            name="ANTHROPIC_KEY",
            category="API_KEY",
            pattern=r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
            priority=100,
        ),
        RuleConfig(
            name="AWS_ACCESS_KEY",
            category="API_KEY",
            pattern=r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            priority=100,
        ),
        RuleConfig(
            name="GITHUB_TOKEN",
            category="API_KEY",
            pattern=r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b",
            priority=100,
        ),
        RuleConfig(
            name="GOOGLE_API_KEY",
            category="API_KEY",
            pattern=r"\bAIza[0-9A-Za-z_-]{35}\b",
            priority=100,
        ),
        RuleConfig(
            name="SLACK_TOKEN",
            category="API_KEY",
            pattern=r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
            priority=100,
        ),
        RuleConfig(
            name="STRIPE_KEY",
            category="API_KEY",
            pattern=r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b",
            priority=100,
        ),
        RuleConfig(
            name="BEARER_JWT",
            category="API_KEY",
            pattern=r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            priority=95,
        ),
        RuleConfig(
            name="PAN_CARD",
            category="ID",
            pattern=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
            priority=85,
            context_keywords=("pan", "permanent account"),
        ),
        RuleConfig(
            name="AADHAAR",
            category="ID",
            pattern=r"\b[2-9]\d{3}(?:[ -]?\d{4}){2}\b",
            priority=82,
            validator="verhoeff",
            context_keywords=("aadhaar", "aadhar", "uidai"),
        ),
        RuleConfig(
            name="EMAIL",
            category="EMAIL",
            pattern=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            priority=80,
        ),
        RuleConfig(
            name="SSN",
            category="ID",
            pattern=r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
            priority=75,
        ),
        RuleConfig(
            name="CREDIT_CARD",
            category="PAYMENT",
            pattern=r"\b(?:\d[ -]*?){13,19}\b",
            priority=70,
            validator="luhn",
        ),
        RuleConfig(
            name="PHONE",
            category="PHONE",
            pattern=r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)",
            priority=60,
        ),
    ]


@dataclass
class GuardConfig:
    """Top-level configuration for PrivacyGuard."""

    local_only: bool = False
    block_external_with_sensitive: bool = True
    block_all_external_in_local_only: bool = True
    entropy_enabled: bool = True
    entropy_threshold: float = 4.2
    min_entropy_length: int = 20
    # False by default so only Verhoeff-valid 12-digit numbers match AADHAAR (recommended for strict compliance demos).
    aadhaar_context_fallback: bool = False
    audit_log_path: str | Path = "privacy_guard_audit.jsonl"
    audit_enabled: bool = True
    skip_fields: set[str] = field(default_factory=lambda: {"jsonrpc", "id", "method"})
    rules: list[RuleConfig] = field(default_factory=default_rules)
    tool_policies: dict[str, ToolPolicy] = field(default_factory=dict)
    local_hosts: set[str] = field(
        default_factory=lambda: {"127.0.0.1", "localhost", "::1", "0.0.0.0"}
    )

    def get_tool_policy(self, tool_name: str | None) -> ToolPolicy:
        """Return the policy for a specific tool, or a default mask policy."""
        if tool_name and tool_name in self.tool_policies:
            return self.tool_policies[tool_name]
        return ToolPolicy()

    def is_local_host(self, host: str | None) -> bool:
        """Return True if host is considered local/loopback."""
        if not host:
            return True
        normalized = host.strip().lower().split(":")[0]
        return normalized in self.local_hosts

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GuardConfig:
        """Build a GuardConfig from a dictionary (e.g. parsed JSON/YAML)."""
        rules = default_rules()
        disabled_rules = set(data.get("disabled_rules", []))
        rule_overrides: dict[str, dict[str, Any]] = data.get("rule_overrides", {})
        if disabled_rules or rule_overrides:
            updated_rules: list[RuleConfig] = []
            for r in rules:
                override = rule_overrides.get(r.name, {})
                updated_rules.append(
                    RuleConfig(
                        name=r.name,
                        category=override.get("category", r.category),
                        pattern=override.get("pattern", r.pattern),
                        priority=int(override.get("priority", r.priority)),
                        enabled=bool(
                            override.get("enabled", r.name not in disabled_rules)
                        ),
                        validator=override.get("validator", r.validator),
                        action=override.get("action", r.action),
                        context_keywords=tuple(
                            override.get("context_keywords", r.context_keywords)
                        ),
                    )
                )
            rules = updated_rules

        for custom in data.get("custom_rules", []):
            rules.append(
                RuleConfig(
                    name=custom["name"],
                    category=custom.get("category", "SECRET"),
                    pattern=custom["pattern"],
                    priority=int(custom.get("priority", 90)),
                    enabled=bool(custom.get("enabled", True)),
                    validator=custom.get("validator"),
                    action=custom.get("action"),
                    context_keywords=tuple(custom.get("context_keywords", ())),
                )
            )

        tool_policies: dict[str, ToolPolicy] = {}
        for tool_name, policy_data in data.get("tool_policies", {}).items():
            tool_policies[tool_name] = ToolPolicy(
                mode=policy_data.get("mode", "mask"),
                local_only=policy_data.get("local_only"),
                allow_restore=bool(policy_data.get("allow_restore", True)),
                skip_fields=set(policy_data.get("skip_fields", [])),
                block_fields=set(policy_data.get("block_fields", [])),
            )

        skip_fields = set(data.get("skip_fields", {"jsonrpc", "id", "method"}))
        local_hosts = set(
            data.get("local_hosts", {"127.0.0.1", "localhost", "::1", "0.0.0.0"})
        )

        return cls(
            local_only=bool(data.get("local_only", False)),
            block_external_with_sensitive=bool(
                data.get("block_external_with_sensitive", True)
            ),
            block_all_external_in_local_only=bool(
                data.get("block_all_external_in_local_only", True)
            ),
            entropy_enabled=bool(data.get("entropy_enabled", True)),
            entropy_threshold=float(data.get("entropy_threshold", 4.2)),
            min_entropy_length=int(data.get("min_entropy_length", 20)),
            aadhaar_context_fallback=bool(data.get("aadhaar_context_fallback", False)),
            audit_log_path=data.get("audit_log_path", "privacy_guard_audit.jsonl"),
            audit_enabled=bool(data.get("audit_enabled", True)),
            skip_fields=skip_fields,
            rules=rules,
            tool_policies=tool_policies,
            local_hosts=local_hosts,
        )


def load_config(path: str | Path | None = None) -> GuardConfig:
    """Load GuardConfig from a JSON (or YAML if PyYAML is installed) file."""
    if path is None:
        return GuardConfig()

    config_path = Path(path)
    raw_text = config_path.read_text(encoding="utf-8")
    suffix = config_path.suffix.lower()

    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError as exc:
            raise RuntimeError(
                "PyYAML is required to load .yaml/.yml config files; use JSON or install pyyaml."
            ) from exc
        data = yaml.safe_load(raw_text) or {}
    else:
        data = json.loads(raw_text)

    if not isinstance(data, dict):
        raise ValueError("Configuration root must be a JSON/YAML object.")
    return GuardConfig.from_dict(data)
