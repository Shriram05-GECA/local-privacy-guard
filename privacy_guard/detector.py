"""Fast, deterministic sensitive-data detector using regexes, validators, and Shannon entropy."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from privacy_guard.config import ActionMode, GuardConfig, RuleConfig


@dataclass(frozen=True)
class Match:
    """Represents a single sensitive span detected in text."""

    rule_name: str
    category: str
    start: int
    end: int
    value: str
    priority: int
    entropy: float | None = None
    action: ActionMode | None = None


@dataclass(frozen=True)
class _CompiledRule:
    config: RuleConfig
    regex: re.Pattern[str]


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def luhn_valid(raw: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_PAN_HOLDER_TYPES = {
    "P": "Individual",
    "C": "Company",
    "H": "HUF",
    "F": "Firm",
    "A": "AOP",
    "T": "Trust",
    "B": "BOI",
    "L": "Local Authority",
    "J": "Artificial Juridical Person",
    "G": "Government",
}


def verhoeff_valid(raw: str) -> bool:
    """Validate a 12-digit Aadhaar-like number using the Verhoeff checksum."""
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if len(digits) != 12 or digits[0] < 2:
        return False
    checksum = 0
    for idx, digit in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][digit]]
    return checksum == 0


def pan_holder_type(pan: str) -> str | None:
    """Return the Indian PAN holder type description for the 4th character, if valid."""
    cleaned = pan.strip().upper()
    if len(cleaned) != 10:
        return None
    return _PAN_HOLDER_TYPES.get(cleaned[3])


_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_ALREADY_MASKED_RE = re.compile(r"^\[[A-Z0-9_]+_\d+\]$")
_MASKED_SPAN_RE = re.compile(r"\[[A-Z0-9_]+_\d+\]")


class Detector:
    """Deterministic detector combining compiled regexes, format validators, and entropy checks."""

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self._compiled_rules: list[_CompiledRule] = [
            _CompiledRule(config=rule, regex=re.compile(rule.pattern))
            for rule in self.config.rules
            if rule.enabled
        ]

    @staticmethod
    def _is_likely_secret_token(token: str) -> bool:
        """Filter out plain words, repeated chars, and obvious non-secret identifiers."""
        if _ALREADY_MASKED_RE.match(token):
            return False
        has_upper = any(c.isupper() for c in token)
        has_lower = any(c.islower() for c in token)
        has_digit = any(c.isdigit() for c in token)
        # Require at least two character classes (e.g., upper+digit or lower+digit+upper)
        classes = int(has_upper) + int(has_lower) + int(has_digit)
        return classes >= 2

    def _validate_match(
        self, rule: RuleConfig, value: str, text: str, start: int, end: int
    ) -> bool:
        if rule.validator == "luhn":
            return luhn_valid(value)
        if rule.validator == "verhoeff":
            if verhoeff_valid(value):
                return True
            if self.config.aadhaar_context_fallback and rule.context_keywords:
                window = text[max(0, start - 40) : min(len(text), end + 40)].lower()
                return any(
                    re.search(rf"\b{re.escape(kw.lower())}\b", window) is not None
                    for kw in rule.context_keywords
                )
            return False
        return True

    def detect_text(self, text: str) -> list[Match]:
        """Return non-overlapping sensitive matches sorted by start offset."""
        if not text:
            return []

        masked_spans = [(m.start(), m.end()) for m in _MASKED_SPAN_RE.finditer(text)]

        def _inside_masked_span(s: int, e: int) -> bool:
            return any(not (e <= ms or s >= me) for ms, me in masked_spans)

        candidates: list[Match] = []

        for compiled in self._compiled_rules:
            for m in compiled.regex.finditer(text):
                if _inside_masked_span(m.start(), m.end()):
                    continue
                value = m.group(0)
                if not self._validate_match(
                    compiled.config, value, text, m.start(), m.end()
                ):
                    continue
                candidates.append(
                    Match(
                        rule_name=compiled.config.name,
                        category=compiled.config.category,
                        start=m.start(),
                        end=m.end(),
                        value=value,
                        priority=compiled.config.priority,
                        action=compiled.config.action,
                    )
                )

        if self.config.entropy_enabled and len(text) >= self.config.min_entropy_length:
            for m in _TOKEN_RE.finditer(text):
                if _inside_masked_span(m.start(), m.end()):
                    continue
                token = m.group(0)
                if len(token) < self.config.min_entropy_length:
                    continue
                if not self._is_likely_secret_token(token):
                    continue
                ent = shannon_entropy(token)
                if ent >= self.config.entropy_threshold:
                    candidates.append(
                        Match(
                            rule_name="HIGH_ENTROPY_SECRET",
                            category="SECRET",
                            start=m.start(),
                            end=m.end(),
                            value=token,
                            priority=40,
                            entropy=round(ent, 3),
                        )
                    )

        if not candidates:
            return []

        # Sort by highest priority first, then longest span, then earliest start.
        candidates.sort(key=lambda item: (-item.priority, -(item.end - item.start), item.start))

        selected: list[Match] = []
        for cand in candidates:
            overlaps = any(
                not (cand.end <= kept.start or cand.start >= kept.end) for kept in selected
            )
            if not overlaps:
                selected.append(cand)

        selected.sort(key=lambda item: item.start)
        return selected
