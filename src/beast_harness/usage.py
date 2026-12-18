"""Normalize a harness session's model spend from its audit events (#14).

codex-app-server and claude-sdk record ``token_usage`` events, kiro-cli records metering
credits in ``metadata`` events, and every driver records tool calls. input_tokens includes
cached input (OpenAI semantics); the Claude driver adds cache reads/writes in to match.

A ``token_usage`` event marked ``cumulative`` (Codex thread totals) is a snapshot: only the
latest one counts, however many the ledger kept. Unmarked events (one Claude query each)
are added up.
"""

from __future__ import annotations

import math
import re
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

# Metric labels for `model` (#14 round 1, finding 8): request facets are caller input, so a
# label is only ever one of these (or an operator-added id), "default" or "other".
DEFAULT_MODEL_LABELS = frozenset(
    {
        "auto",
        "gpt-5.6-luna",
        "gpt-5.6-terra",
        "gpt-5.6-sol",
        "gpt-5.5-codex",
        "claude-haiku-5.5",
        "claude-sonnet-5.5",
        "claude-opus-5.5",
        "claude-fable-5.2",
        "gemini-3.8-flash",
        "gemini-3.8-pro",
        "grok-4.7",
        "qwen3-coder-next",
    }
)
MODEL_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")


def nonneg_number(value: Any) -> float | None:
    """A finite number >= 0, else None (bools, NaN and infinities are not usage)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        num = float(value)
    except OverflowError:  # an int too large for a float is not plausible usage
        return None
    if not math.isfinite(num) or num < 0:
        return None
    return num


def usage_from_audit(audit_events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Normalize one session's spend from its audit events.

    Fields nobody reported stay absent (never zero-filled); tool_calls is always present.
    """
    summed: dict[str, Any] = {}
    snapshot: dict[str, Any] = {}
    credits: float | None = None
    tool_calls = 0
    for ev in audit_events:
        if not isinstance(ev, Mapping):
            continue
        ev_type = ev.get("type")
        if ev_type in TOOL_CALL_EVENT_TYPES:
            tool_calls += 1
        elif ev_type == "token_usage":
            values: dict[str, Any] = {}
            for key in (*TOKEN_FIELDS, "cost_usd"):
                num = nonneg_number(ev.get(key))
                if num is not None:
                    values[key] = num if key == "cost_usd" else int(num)
            if ev.get("cumulative") is True:
                if values:
                    snapshot = values  # the latest thread total replaces earlier ones
            else:
                for key, value in values.items():
                    summed[key] = summed.get(key, 0) + value
        elif ev_type == "metadata":
            metering = ev.get("metering_usage")
            items = metering if isinstance(metering, list) else [metering]
            for item in items:
                if not isinstance(item, Mapping):
                    continue
                unit = str(item.get("unit") or "").strip().lower()
                num = nonneg_number(item.get("value"))
                if num is not None and unit in {"credit", "credits"}:
                    credits = round((credits or 0.0) + num, 6)
    usage: dict[str, Any] = dict(summed)
    for key, value in snapshot.items():
        usage[key] = usage.get(key, 0) + value
    if credits is not None:
        usage["credits"] = credits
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
    """Spend in a budget unit, or None when the session reported nothing in that unit."""
    if unit == "tokens":
        if not any(k in usage for k in ("input_tokens", "output_tokens")):
            return None
        return float(billable_tokens(usage))
    if unit == "credits":
        return float(usage["credits"]) if "credits" in usage else None
    raise ValueError(f"unknown budget unit {unit!r}")
