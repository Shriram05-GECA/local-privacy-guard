"""Local append-only JSONL audit logger that never records raw sensitive values."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    """Thread-safe JSONL audit logger for privacy guard decisions."""

    def __init__(self, log_path: str | Path = "privacy_guard_audit.jsonl", enabled: bool = True) -> None:
        self.log_path = Path(log_path)
        self.enabled = enabled
        self._lock = threading.Lock()

    def log_event(
        self,
        *,
        adapter: str,
        action: str,
        tool_name: str | None = None,
        rules_matched: dict[str, int] | None = None,
        is_external: bool = False,
        reason: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a single structured audit record without raw PII or secrets."""
        counts = dict(rules_matched or {})
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "adapter": adapter,
            "tool_name": tool_name,
            "action": action,
            "rules_matched": counts,
            "total_matches": sum(counts.values()),
            "is_external": is_external,
            "reason": reason,
        }
        if metadata:
            entry["metadata"] = metadata

        if not self.enabled:
            return entry

        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return entry

    def read_entries(self) -> list[dict[str, Any]]:
        """Read all logged audit entries from disk."""
        if not self.log_path.exists():
            return []
        with self._lock:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]
