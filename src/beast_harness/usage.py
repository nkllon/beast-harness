"""Normalize a harness session's model spend from its audit events (#14).

codex-app-server and claude-sdk record ``token_usage`` events, kiro-cli records metering
credits in ``metadata`` events, and every driver records tool calls. input_tokens includes
cached input (OpenAI semantics); the Claude driver adds cache reads/writes in to match.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

TOKEN_FIELDS = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_tokens")
TOOL_CALL_EVENT_TYPES = frozenset(
    {
        "tool_call",  # kiro-cli
        "tool_use",  # claude-sdk
        "commandExecution",  # codex-app-server
        "fileChange",
        "mcpToolCall",
        "dynamicToolCall",
        "webSearch",
    }
)
BUDGET_UNITS = ("tokens", "credits")


def _nonneg_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if value >= 0 else None


def usage_from_audit(audit_events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Normalize one session's spend from its audit events.

    Fields nobody reported stay absent (never zero-filled); tool_calls is always present.
    """
    usage: dict[str, Any] = {}
    tool_calls = 0
    for ev in audit_events:
        if not isinstance(ev, Mapping):
            continue
        ev_type = ev.get("type")
        if ev_type in TOOL_CALL_EVENT_TYPES:
            tool_calls += 1
        elif ev_type == "token_usage":
            for key in (*TOKEN_FIELDS, "cost_usd"):
                num = _nonneg_number(ev.get(key))
                if num is not None:
                    usage[key] = usage.get(key, 0) + (num if key == "cost_usd" else int(num))
        elif ev_type == "metadata":
            metering = ev.get("metering_usage")
            items = metering if isinstance(metering, list) else [metering]
            for item in items:
                if not isinstance(item, Mapping):
                    continue
                unit = str(item.get("unit") or "").strip().lower()
                num = _nonneg_number(item.get("value"))
                if num is not None and unit in {"credit", "credits"}:
                    usage["credits"] = round(usage.get("credits", 0.0) + num, 6)
    usage["tool_calls"] = tool_calls
    return usage


def billable_tokens(usage: Mapping[str, Any]) -> int:
    """Tokens counted against a token budget: non-cached input plus output.

    Reasoning tokens are reported inside output_tokens by Codex, so they are not added again.
    """
    total_in = int(usage.get("input_tokens", 0))
    cached = int(usage.get("cached_input_tokens", 0))
    return max(0, total_in - cached) + int(usage.get("output_tokens", 0))


def usage_in_unit(usage: Mapping[str, Any], unit: str) -> float | None:
    if unit == "tokens":
        if not any(k in usage for k in ("input_tokens", "output_tokens")):
            return None
        return float(billable_tokens(usage))
    if unit == "credits":
        return float(usage["credits"]) if "credits" in usage else None
    raise ValueError(f"unknown budget unit {unit!r}")
