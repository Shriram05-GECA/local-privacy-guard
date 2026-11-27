"""Drop-in Python hook and decorator for guarding tool calls and agent payloads."""

from __future__ import annotations

import functools
from typing import Any, Callable, TypeVar

from privacy_guard.config import GuardConfig
from privacy_guard.scrubber import GuardResult, PrivacyGuard

F = TypeVar("F", bound=Callable[..., Any])

_DEFAULT_GUARD: PrivacyGuard | None = None


def _get_default_guard() -> PrivacyGuard:
    global _DEFAULT_GUARD
    if _DEFAULT_GUARD is None:
        _DEFAULT_GUARD = PrivacyGuard()
    return _DEFAULT_GUARD


class PolicyBlockedError(RuntimeError):
    """Raised when a guarded payload or tool call is blocked by PrivacyGuard policy."""

    def __init__(self, result: GuardResult) -> None:
        self.result = result
        super().__init__(
            f"Blocked by PrivacyGuard ({result.reason}) for tool={result.tool_name!r}"
        )


def guard_payload(
    payload: Any,
    *,
    guard: PrivacyGuard | None = None,
    config: GuardConfig | None = None,
    tool_name: str | None = None,
    is_external: bool = False,
    target_host: str | None = None,
    local_only: bool | None = None,
    raise_on_block: bool = False,
) -> GuardResult:
    """Evaluate and scrub a payload using PrivacyGuard.

    Pass an existing `guard` instance to share a session token map and audit logger,
    or let it use a default/config-backed instance.
    """
    active_guard = guard or (PrivacyGuard(config=config) if config is not None else _get_default_guard())
    result = active_guard.evaluate(
        payload,
        adapter="hook",
        tool_name=tool_name,
        is_external=is_external,
        target_host=target_host,
        local_only=local_only,
    )
    if raise_on_block and result.blocked:
        raise PolicyBlockedError(result)
    return result


def guard_tool(
    *,
    tool_name: str | None = None,
    guard: PrivacyGuard | None = None,
    config: GuardConfig | None = None,
    is_external: bool = False,
    target_host: str | None = None,
    local_only: bool | None = None,
) -> Callable[[F], F]:
    """Decorator that scrubs tool arguments before execution and blocks on policy violation."""

    def decorator(func: F) -> F:
        effective_name = tool_name or func.__name__

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bundle = {"args": list(args), "kwargs": kwargs}
            result = guard_payload(
                bundle,
                guard=guard,
                config=config,
                tool_name=effective_name,
                is_external=is_external,
                target_host=target_host,
                local_only=local_only,
                raise_on_block=True,
            )
            scrubbed = result.payload
            return func(*scrubbed["args"], **scrubbed["kwargs"])

        return wrapper  # type: ignore[return-value]

    return decorator
