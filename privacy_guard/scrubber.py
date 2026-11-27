"""Deterministic masking/tokenization engine and policy evaluator."""

from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Literal

from privacy_guard.audit import AuditLogger
from privacy_guard.config import GuardConfig, ToolPolicy
from privacy_guard.detector import Detector

Decision = Literal["allow", "mask", "block"]


class SessionTokenMap:
    """Thread-safe in-memory session map from raw sensitive values to placeholders."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._raw_to_token: dict[str, str] = {}
        self._token_to_raw: dict[str, str] = {}
        self._counters: Counter[str] = Counter()

    def get_or_create(self, category: str, raw_value: str) -> str:
        """Return an existing placeholder for raw_value or allocate a new [CATEGORY_N] token."""
        with self._lock:
            existing = self._raw_to_token.get(raw_value)
            if existing is not None:
                return existing
            self._counters[category] += 1
            token = f"[{category}_{self._counters[category]}]"
            self._raw_to_token[raw_value] = token
            self._token_to_raw[token] = raw_value
            return token

    def restore_text(self, text: str) -> str:
        """Restore placeholders in text using the local in-memory session map."""
        with self._lock:
            items = list(self._token_to_raw.items())
        result = text
        for token, raw in items:
            if token in result:
                result = result.replace(token, raw)
        return result

    def restore_payload(self, payload: Any) -> Any:
        """Recursively restore placeholders in a Python structure."""
        if isinstance(payload, str):
            return self.restore_text(payload)
        if isinstance(payload, list):
            return [self.restore_payload(item) for item in payload]
        if isinstance(payload, tuple):
            return tuple(self.restore_payload(item) for item in payload)
        if isinstance(payload, dict):
            return {k: self.restore_payload(v) for k, v in payload.items()}
        return payload

    def unmask_text(self, text: str) -> str:
        """Alias for restore_text()."""
        return self.restore_text(text)

    def unmask_payload(self, payload: Any) -> Any:
        """Alias for restore_payload()."""
        return self.restore_payload(payload)

    def stats(self) -> dict[str, int]:
        """Return counts of tokenized values per category."""
        with self._lock:
            return dict(self._counters)


@dataclass
class GuardResult:
    """Result of evaluating and/or scrubbing a payload."""

    decision: Decision
    payload: Any
    reason: str
    rules_matched: dict[str, int] = field(default_factory=dict)
    total_matches: int = 0
    is_external: bool = False
    adapter: str = "hook"
    tool_name: str | None = None

    @property
    def blocked(self) -> bool:
        return self.decision == "block"


class Scrubber:
    """Applies deterministic detection and placeholder tokenization across nested payloads."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        detector: Detector | None = None,
        token_map: SessionTokenMap | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        self.detector = detector or Detector(self.config)
        self.token_map = token_map or SessionTokenMap()

    def scrub_text(self, text: str) -> tuple[str, Counter[str]]:
        """Scrub a single string, returning (scrubbed_text, rule_counts)."""
        scrubbed, counts, _ = self.scrub_text_with_actions(text)
        return scrubbed, counts

    def scrub_text_with_actions(self, text: str) -> tuple[str, Counter[str], bool]:
        """Scrub a single string, returning (scrubbed_text, rule_counts, has_block_rule)."""
        matches = self.detector.detect_text(text)
        if not matches:
            return text, Counter(), False

        parts: list[str] = []
        cursor = 0
        counts: Counter[str] = Counter()
        has_block_rule = False

        for match in matches:
            parts.append(text[cursor : match.start])
            placeholder = self.token_map.get_or_create(match.category, match.value)
            parts.append(placeholder)
            cursor = match.end
            counts[match.rule_name] += 1
            if match.action == "block":
                has_block_rule = True

        parts.append(text[cursor:])
        return "".join(parts), counts, has_block_rule

    def scrub_payload(
        self,
        payload: Any,
        *,
        skip_fields: set[str] | None = None,
        block_fields: set[str] | None = None,
    ) -> tuple[Any, Counter[str], list[str]]:
        """Recursively scrub a payload, returning (scrubbed, rule_counts, blocked_field_hits)."""
        scrubbed, counts, blocked_hits, _ = self.scrub_payload_with_actions(
            payload, skip_fields=skip_fields, block_fields=block_fields
        )
        return scrubbed, counts, blocked_hits

    def scrub_payload_with_actions(
        self,
        payload: Any,
        *,
        skip_fields: set[str] | None = None,
        block_fields: set[str] | None = None,
    ) -> tuple[Any, Counter[str], list[str], bool]:
        """Recursively scrub a payload, also reporting if any rule with action='block' matched."""
        effective_skip = self.config.skip_fields | (skip_fields or set())
        effective_block = block_fields or set()
        total_counts: Counter[str] = Counter()
        blocked_hits: list[str] = []
        block_rule_hit = False

        def _walk(value: Any, field_name: str | None = None) -> Any:
            nonlocal block_rule_hit
            if field_name is not None and field_name in effective_skip:
                return value

            if isinstance(value, str):
                scrubbed, counts, has_block = self.scrub_text_with_actions(value)
                total_counts.update(counts)
                if has_block:
                    block_rule_hit = True
                if counts and field_name is not None and field_name in effective_block:
                    blocked_hits.append(field_name)
                return scrubbed

            if isinstance(value, list):
                return [_walk(item, field_name) for item in value]

            if isinstance(value, tuple):
                return tuple(_walk(item, field_name) for item in value)

            if isinstance(value, dict):
                out: dict[Any, Any] = {}
                for k, v in value.items():
                    key_str = str(k)
                    out[k] = _walk(v, key_str)
                return out

            return value

        scrubbed_payload = _walk(payload)
        return scrubbed_payload, total_counts, blocked_hits, block_rule_hit


class PrivacyGuard:
    """Shared core engine combining config, detector, scrubber, session map, and audit logger."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        self.detector = Detector(self.config)
        self.token_map = SessionTokenMap()
        self.scrubber = Scrubber(
            config=self.config,
            detector=self.detector,
            token_map=self.token_map,
        )
        self.audit = audit_logger or AuditLogger(
            log_path=self.config.audit_log_path,
            enabled=self.config.audit_enabled,
        )

    def evaluate(
        self,
        payload: Any,
        *,
        adapter: str = "hook",
        tool_name: str | None = None,
        is_external: bool = False,
        target_host: str | None = None,
        local_only: bool | None = None,
    ) -> GuardResult:
        """Inspect, evaluate policy, scrub/block, and audit a payload."""
        policy: ToolPolicy = self.config.get_tool_policy(tool_name)

        effective_external = is_external or (
            target_host is not None and not self.config.is_local_host(target_host)
        )
        effective_local_only = (
            local_only
            if local_only is not None
            else (
                policy.local_only
                if policy.local_only is not None
                else self.config.local_only
            )
        )

        # Fast-path explicit allow override when not in strict local-only external block.
        if policy.mode == "allow" and not (effective_local_only and effective_external):
            self.audit.log_event(
                adapter=adapter,
                action="allow",
                tool_name=tool_name,
                rules_matched={},
                is_external=effective_external,
                reason="tool_policy_allow",
            )
            return GuardResult(
                decision="allow",
                payload=payload,
                reason="tool_policy_allow",
                is_external=effective_external,
                adapter=adapter,
                tool_name=tool_name,
            )

        # Strict local_only enforcement on external calls regardless of payload contents.
        if (
            effective_local_only
            and effective_external
            and self.config.block_all_external_in_local_only
        ):
            # Still scan to record rule counts safely in audit log.
            _, counts, _ = self.scrubber.scrub_payload(
                payload,
                skip_fields=policy.skip_fields,
                block_fields=policy.block_fields,
            )
            counts_dict = dict(counts)
            reason = "local_only_external_blocked"
            self.audit.log_event(
                adapter=adapter,
                action="block",
                tool_name=tool_name,
                rules_matched=counts_dict,
                is_external=True,
                reason=reason,
            )
            return GuardResult(
                decision="block",
                payload=None,
                reason=reason,
                rules_matched=counts_dict,
                total_matches=sum(counts_dict.values()),
                is_external=True,
                adapter=adapter,
                tool_name=tool_name,
            )

        scrubbed_payload, counts, blocked_hits, block_rule_hit = (
            self.scrubber.scrub_payload_with_actions(
                payload,
                skip_fields=policy.skip_fields,
                block_fields=policy.block_fields,
            )
        )
        counts_dict = dict(counts)
        total_matches = sum(counts_dict.values())

        if total_matches == 0:
            self.audit.log_event(
                adapter=adapter,
                action="allow",
                tool_name=tool_name,
                rules_matched={},
                is_external=effective_external,
                reason="clean",
            )
            return GuardResult(
                decision="allow",
                payload=payload,
                reason="clean",
                rules_matched={},
                total_matches=0,
                is_external=effective_external,
                adapter=adapter,
                tool_name=tool_name,
            )

        # Sensitive data was detected. Decide between block and mask.
        should_block = (
            policy.mode == "block"
            or block_rule_hit
            or bool(blocked_hits)
            or (effective_external and self.config.block_external_with_sensitive)
        )
        if should_block:
            reason = (
                "blocked_sensitive_field"
                if blocked_hits
                else (
                    "rule_action_block"
                    if block_rule_hit
                    else (
                        "external_sensitive_blocked"
                        if effective_external
                        else "tool_policy_block"
                    )
                )
            )
            self.audit.log_event(
                adapter=adapter,
                action="block",
                tool_name=tool_name,
                rules_matched=counts_dict,
                is_external=effective_external,
                reason=reason,
            )
            return GuardResult(
                decision="block",
                payload=None,
                reason=reason,
                rules_matched=counts_dict,
                total_matches=total_matches,
                is_external=effective_external,
                adapter=adapter,
                tool_name=tool_name,
            )

        self.audit.log_event(
            adapter=adapter,
            action="mask",
            tool_name=tool_name,
            rules_matched=counts_dict,
            is_external=effective_external,
            reason="sensitive_masked",
        )
        return GuardResult(
            decision="mask",
            payload=scrubbed_payload,
            reason="sensitive_masked",
            rules_matched=counts_dict,
            total_matches=total_matches,
            is_external=effective_external,
            adapter=adapter,
            tool_name=tool_name,
        )

    def restore_payload(
        self,
        payload: Any,
        *,
        adapter: str = "hook",
        tool_name: str | None = None,
        is_external: bool = False,
        target_host: str | None = None,
    ) -> Any:
        """Controlled restore: unmask placeholders only for permitted local calls."""
        policy = self.config.get_tool_policy(tool_name)
        effective_external = is_external or (
            target_host is not None and not self.config.is_local_host(target_host)
        )
        if effective_external or not policy.allow_restore:
            self.audit.log_event(
                adapter=adapter,
                action="keep_masked",
                tool_name=tool_name,
                rules_matched={},
                is_external=effective_external,
                reason="external_restore_denied" if effective_external else "tool_restore_denied",
            )
            return payload

        restored = self.token_map.restore_payload(payload)
        self.audit.log_event(
            adapter=adapter,
            action="restore",
            tool_name=tool_name,
            rules_matched={},
            is_external=False,
            reason="local_restore",
        )
        return restored

    def restore_text(
        self,
        text: str,
        *,
        adapter: str = "hook",
        tool_name: str | None = None,
        is_external: bool = False,
        target_host: str | None = None,
    ) -> str:
        """Controlled restore for a single string."""
        return str(
            self.restore_payload(
                text,
                adapter=adapter,
                tool_name=tool_name,
                is_external=is_external,
                target_host=target_host,
            )
        )

    def unmask_payload(
        self,
        payload: Any,
        *,
        adapter: str = "hook",
        tool_name: str | None = None,
        is_external: bool = False,
        target_host: str | None = None,
    ) -> Any:
        """Controlled alias for restore_payload()."""
        return self.restore_payload(
            payload,
            adapter=adapter,
            tool_name=tool_name,
            is_external=is_external,
            target_host=target_host,
        )

    def unmask_text(
        self,
        text: str,
        *,
        adapter: str = "hook",
        tool_name: str | None = None,
        is_external: bool = False,
        target_host: str | None = None,
    ) -> str:
        """Controlled alias for restore_text()."""
        return self.restore_text(
            text,
            adapter=adapter,
            tool_name=tool_name,
            is_external=is_external,
            target_host=target_host,
        )
