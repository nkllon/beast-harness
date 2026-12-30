"""Metadata-only OTLP/HTTP trace exporter and Prometheus metrics registry for beast-harness."""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import os
import queue
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)

_CURRENT_TRACE_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "beast_harness_trace_id",
    default=None,
)
_CURRENT_SPAN_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "beast_harness_span_id",
    default=None,
)

ALLOWED_SPAN_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "service.name",
        "session_id",
        "endpoint_id",
        "driver_id",
        "model",
        "repo_url",
        "ref",
        "base_ref",
        "commit_sha",
        "base_sha",
        "exit_code",
        "error_class",
        "error_reason",
        "prompt_bytes",
        "estimated_tokens",
        "http_status",
        "retry_reason",
        "retry_count",
        "phase",
        "status",
        "turn_timeout_seconds",
        "duration_seconds",
        "cache_hit",
        "recovered",
        "step_count",
        "tool_call_count",
        "worktree_mode",
        # peer_hook_report (#34): fixed words and counts only, never a peer or doorbell id.
        "family",
        "trigger",
        "outcome",
        "count",
        "doorbells_shown",
        "hook_failures",
    }
)

_FETCH_DURATION_BUCKETS: tuple[float, ...] = (0.1, 0.5, 1.0, 5.0, 15.0, 30.0, 60.0, 120.0)
_TURN_DURATION_BUCKETS: tuple[float, ...] = (
    1.0,
    5.0,
    15.0,
    30.0,
    60.0,
    120.0,
    300.0,
    600.0,
    1200.0,
)


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


def _is_valid_hex(value: str | None, expected_len: int) -> bool:
    if not isinstance(value, str) or len(value) != expected_len:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return value != ("0" * expected_len)


def ensure_trace_id(trace_id: str | None = None) -> str:
    if _is_valid_hex(trace_id, 32):
        assert trace_id is not None
        return trace_id.lower()
    existing = _CURRENT_TRACE_ID.get()
    if _is_valid_hex(existing, 32):
        assert existing is not None
        return existing.lower()
    return new_trace_id()


def get_current_trace_id() -> str | None:
    return _CURRENT_TRACE_ID.get()


def get_current_span_id() -> str | None:
    return _CURRENT_SPAN_ID.get()


@contextlib.contextmanager
def bind_trace_context(
    trace_id: str | None = None,
    parent_span_id: str | None = None,
) -> Iterator[str]:
    resolved_trace = ensure_trace_id(trace_id)
    tok_trace = _CURRENT_TRACE_ID.set(resolved_trace)
    tok_span = _CURRENT_SPAN_ID.set(
        parent_span_id if _is_valid_hex(parent_span_id, 16) else _CURRENT_SPAN_ID.get()
    )
    try:
        yield resolved_trace
    finally:
        _CURRENT_SPAN_ID.reset(tok_span)
        _CURRENT_TRACE_ID.reset(tok_trace)


_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*:\s*(?:basic|bearer)\s+)[^\s\"']+")
_URL_USERINFO_RE = re.compile(r"(https?://)([^/@\s]+@)")
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|"
    r"github_pat_[A-Za-z0-9_]{12,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b"
)


def redact_secrets(text: str, secret_values: Sequence[str] = ()) -> str:
    """Redact explicit secret values, auth headers, URL userinfo, and known token formats."""
    cleaned = str(text)
    if not cleaned:
        return ""
    for secret in sorted((s for s in secret_values if s), key=len, reverse=True):
        cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub("[REDACTED]", cleaned)
    return cleaned


def sanitize_repo_url(url: str) -> str:
    """Strip any embedded credentials/userinfo from a repository URL."""
    cleaned = url.strip()
    if "://" not in cleaned:
        return cleaned[:256]
    parsed = urlsplit(cleaned)
    host = parsed.hostname or ""
    if parsed.port is not None:
        netloc = f"{host}:{parsed.port}"
    else:
        netloc = host
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))[:256]


def sanitize_attributes(
    attributes: Mapping[str, Any] | None,
) -> dict[str, str | int | float | bool]:
    """Keep only allowlisted metadata-only attributes (never prompts, diffs, or secrets)."""
    if not attributes:
        return {}
    out: dict[str, str | int | float | bool] = {}
    for key, val in attributes.items():
        if key not in ALLOWED_SPAN_ATTRIBUTES or val is None:
            continue
        if isinstance(val, bool):
            out[key] = val
        elif isinstance(val, int):
            out[key] = val
        elif isinstance(val, float):
            out[key] = val
        else:
            sval = str(val).strip()
            if key == "repo_url":
                sval = sanitize_repo_url(sval)
            else:
                sval = sval[:256]
            if sval:
                out[key] = sval
    return out


def _to_otlp_attributes(attrs: Mapping[str, str | int | float | bool]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for k, v in sorted(attrs.items()):
        if isinstance(v, bool):
            items.append({"key": k, "value": {"boolValue": v}})
        elif isinstance(v, int):
            items.append({"key": k, "value": {"intValue": str(v)}})
        elif isinstance(v, float):
            items.append({"key": k, "value": {"doubleValue": v}})
        else:
            items.append({"key": k, "value": {"stringValue": str(v)}})
    return items


def resolve_otlp_endpoint(env: Mapping[str, str] | None = None) -> str | None:
    source = os.environ if env is None else env
    raw = (
        source.get("BEAST_HARNESS_OTLP_ENDPOINT")
        or source.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        or source.get("OTEL_EXPORTER_OTLP_ENDPOINT")
        or ""
    ).strip()
    if not raw:
        return None
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    if raw.endswith("/v1/traces"):
        return raw
    return f"{raw.rstrip('/')}/v1/traces"


def resolve_service_name(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    raw = (
        source.get("BEAST_HARNESS_OTLP_SERVICE_NAME")
        or source.get("OTEL_SERVICE_NAME")
        or "beast-harness-mcp"
    ).strip()
    return raw or "beast-harness-mcp"


@dataclass
class SpanHandle:
    name: str
    trace_id: str
    span_id: str
    parent_span_id: str | None
    start_time_unix_nano: int
    attributes: dict[str, str | int | float | bool] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    status_code: int = 1  # OTLP STATUS_CODE_OK
    status_message: str = ""

    def set_attribute(self, key: str, value: Any) -> None:
        cleaned = sanitize_attributes({key: value})
        self.attributes.update(cleaned)

    def set_attributes(self, attrs: Mapping[str, Any]) -> None:
        self.attributes.update(sanitize_attributes(attrs))

    def add_event(self, name: str, attributes: Mapping[str, Any] | None = None) -> None:
        self.events.append(
            {
                "name": str(name)[:128],
                "timeUnixNano": str(time.time_ns()),
                "attributes": _to_otlp_attributes(sanitize_attributes(attributes)),
            }
        )

    def set_error(self, error_class: str, reason: str | None = None) -> None:
        self.status_code = 2  # OTLP STATUS_CODE_ERROR
        self.status_message = str(reason or error_class)[:256]
        self.set_attribute("error_class", error_class)
        if reason:
            self.set_attribute("error_reason", reason)

    def to_otlp_span(self, end_time_unix_nano: int) -> dict[str, Any]:
        span: dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": 1,  # SPAN_KIND_INTERNAL
            "startTimeUnixNano": str(self.start_time_unix_nano),
            "endTimeUnixNano": str(end_time_unix_nano),
            "attributes": _to_otlp_attributes(self.attributes),
            "status": {"code": self.status_code},
        }
        if self.parent_span_id:
            span["parentSpanId"] = self.parent_span_id
        if self.status_message:
            span["status"]["message"] = self.status_message
        if self.events:
            span["events"] = list(self.events)
        return span


class _OtlpSpanExporter:
    """Bounded, non-blocking background OTLP/HTTP JSON span exporter."""

    def __init__(self, *, max_queue_size: int = 512, timeout_seconds: float = 3.0) -> None:
        self._queue: queue.Queue[tuple[str, str, dict[str, Any]]] = queue.Queue(
            maxsize=max_queue_size
        )
        self._timeout = timeout_seconds
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                return
            self._worker = threading.Thread(
                target=self._run,
                name="beast-harness-otlp-exporter",
                daemon=True,
            )
            self._worker.start()

    def enqueue(self, endpoint: str, service_name: str, otlp_span: dict[str, Any]) -> None:
        self._ensure_worker()
        item = (endpoint, service_name, otlp_span)
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            with contextlib.suppress(queue.Empty):
                self._queue.get_nowait()
                self._queue.task_done()
            with contextlib.suppress(queue.Full):
                self._queue.put_nowait(item)

    def flush(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + max(0.05, timeout)
        while time.monotonic() < deadline:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.02)
        return self._queue.unfinished_tasks == 0

    def _send(self, endpoint: str, service_name: str, otlp_span: dict[str, Any]) -> None:
        payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": _to_otlp_attributes({"service.name": service_name}),
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "beast_harness", "version": "0.2.0"},
                            "spans": [otlp_span],
                        }
                    ],
                }
            ]
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        try:
            parsed = urlsplit(endpoint)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                return
            req = urllib.request.Request(
                endpoint,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                resp.read(1024)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            logger.debug("OTLP span export to %s failed: %s", sanitize_repo_url(endpoint), exc)

    def _run(self) -> None:
        while True:
            endpoint, service_name, otlp_span = self._queue.get()
            try:
                self._send(endpoint, service_name, otlp_span)
            except Exception as exc:
                logger.debug("OTLP span exporter worker caught unexpected error: %s", exc)
            finally:
                self._queue.task_done()


_OTLP_EXPORTER = _OtlpSpanExporter()


def flush_spans(timeout: float = 5.0) -> bool:
    return _OTLP_EXPORTER.flush(timeout=timeout)


@contextlib.contextmanager
def start_span(
    name: str,
    *,
    attributes: Mapping[str, Any] | None = None,
    trace_id: str | None = None,
    parent_span_id: str | None = None,
) -> Iterator[SpanHandle]:
    resolved_trace = ensure_trace_id(trace_id)
    resolved_parent = (
        parent_span_id if _is_valid_hex(parent_span_id, 16) else _CURRENT_SPAN_ID.get()
    )
    span_id = new_span_id()
    handle = SpanHandle(
        name=name,
        trace_id=resolved_trace,
        span_id=span_id,
        parent_span_id=resolved_parent,
        start_time_unix_nano=time.time_ns(),
        attributes=sanitize_attributes(attributes),
    )
    tok_trace = _CURRENT_TRACE_ID.set(resolved_trace)
    tok_span = _CURRENT_SPAN_ID.set(span_id)
    try:
        yield handle
    except BaseException as exc:
        handle.set_error(
            type(exc).__name__, getattr(exc, "error_reason", None) or type(exc).__name__
        )
        raise
    finally:
        _CURRENT_SPAN_ID.reset(tok_span)
        _CURRENT_TRACE_ID.reset(tok_trace)
        end_ns = time.time_ns()
        endpoint = resolve_otlp_endpoint()
        if endpoint:
            _OTLP_EXPORTER.enqueue(endpoint, resolve_service_name(), handle.to_otlp_span(end_ns))


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: Sequence[tuple[str, str]]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape_prom_label(v)}"' for k, v in labels)
    return f"{{{inner}}}"


@dataclass
class _HistogramSeries:
    buckets: tuple[float, ...]
    counts: list[int] = field(default_factory=list)
    total_count: int = 0
    total_sum: float = 0.0

    def __post_init__(self) -> None:
        if not self.counts:
            self.counts = [0] * len(self.buckets)

    def observe(self, value: float) -> None:
        v = max(0.0, float(value))
        self.total_count += 1
        self.total_sum += v
        for idx, upper in enumerate(self.buckets):
            if v <= upper:
                self.counts[idx] += 1


# Failures that alarms watch are shown as 0 from the start: a counter that only appears with its
# first failure starts at 1, and `increase(...) > 0` never sees that one (#45).
_FETCH_ERROR_REASONS = (
    "timeout",
    "os_error",
    "auth_failed",
    "ref_not_found",
    "lock_contention",
    "corrupt_cache",
    "git_error",
)
_DRIVER_RETRY_REASONS = ("timeout", "rate_limit_429", "overloaded_529")
_REVIEW_REFUSAL_REASONS = (
    "missing_pr",
    "pr_mismatch",
    "no_repo",
    "round_cap",
    "not_delta",
    "head_session_cap",
    "daily_budget",
    "lease_expired",
)


class MetricsRegistry:
    """Thread-safe in-process Prometheus exposition registry (metadata-only)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._worktree_fetches: dict[tuple[str, str], int] = {}
        self._worktree_fetch_durations: dict[tuple[str], _HistogramSeries] = {}
        self._sessions_active: dict[str, int] = {}
        self._driver_turn_durations: dict[tuple[str, str], _HistogramSeries] = {}
        self._driver_retries: dict[tuple[str, str], int] = {}
        self._driver_tool_call_limits: dict[str, int] = {}
        self._review_tokens: dict[tuple[str, str, str], int] = {}
        self._review_credits: dict[tuple[str, str], float] = {}
        self._review_tool_calls: dict[tuple[str, str], int] = {}
        self._review_usage_missing: dict[str, int] = {}
        self._review_admitted: dict[str, int] = {}
        self._review_rounds_opened: dict[str, int] = {}
        self._review_refusals: dict[str, int] = {}
        self._review_reservations_expired = 0
        self._verdicts_published: dict[str, int] = {}
        self._verdict_refusals: dict[str, int] = {}
        self._collectors: dict[str, Callable[[], list[str]]] = {}

    def register_collector(self, name: str, collector: Callable[[], list[str]]) -> None:
        """Register a render-time collector returning Prometheus exposition lines.

        Collectors compute gauges from durable state (for example the peer doorbell
        store) at scrape time. Registering the same name again replaces the previous one.
        """
        with self._lock:
            self._collectors[name] = collector

    def unregister_collector(self, name: str) -> None:
        with self._lock:
            self._collectors.pop(name, None)

    def reset(self) -> None:
        with self._lock:
            self._worktree_fetches.clear()
            self._worktree_fetch_durations.clear()
            self._sessions_active.clear()
            self._driver_turn_durations.clear()
            self._driver_retries.clear()
            self._driver_tool_call_limits.clear()
            self._review_tokens.clear()
            self._review_credits.clear()
            self._review_tool_calls.clear()
            self._review_usage_missing.clear()
            self._review_admitted.clear()
            self._review_rounds_opened.clear()
            self._review_refusals.clear()
            self._review_reservations_expired = 0
            self._verdicts_published.clear()
            self._verdict_refusals.clear()

    def register_endpoint(self, endpoint: str) -> None:
        cleaned = endpoint.strip()
        if not cleaned:
            return
        with self._lock:
            self._sessions_active.setdefault(cleaned, 0)
            self._driver_tool_call_limits.setdefault(cleaned, 0)

    def inc_worktree_fetch(
        self, *, result: str, reason: str, duration_seconds: float | None = None
    ) -> None:
        r = (result or "unknown").strip()
        rsn = (reason or "unknown").strip()
        with self._lock:
            key = (r, rsn)
            self._worktree_fetches[key] = self._worktree_fetches.get(key, 0) + 1
            if duration_seconds is not None:
                hkey = (r,)
                series = self._worktree_fetch_durations.get(hkey)
                if series is None:
                    series = _HistogramSeries(buckets=_FETCH_DURATION_BUCKETS)
                    self._worktree_fetch_durations[hkey] = series
                series.observe(duration_seconds)

    def inc_sessions_active(self, endpoint: str) -> None:
        ep = (endpoint or "unknown").strip()
        with self._lock:
            self._sessions_active[ep] = self._sessions_active.get(ep, 0) + 1

    def dec_sessions_active(self, endpoint: str) -> None:
        ep = (endpoint or "unknown").strip()
        with self._lock:
            self._sessions_active[ep] = max(0, self._sessions_active.get(ep, 0) - 1)

    def observe_driver_turn(self, *, endpoint: str, status: str, duration_seconds: float) -> None:
        ep = (endpoint or "unknown").strip()
        st = (status or "unknown").strip()
        with self._lock:
            key = (ep, st)
            series = self._driver_turn_durations.get(key)
            if series is None:
                series = _HistogramSeries(buckets=_TURN_DURATION_BUCKETS)
                self._driver_turn_durations[key] = series
            series.observe(duration_seconds)

    def inc_driver_retry(self, *, endpoint: str, reason: str) -> None:
        ep = (endpoint or "unknown").strip()
        rsn = (reason or "unknown").strip()
        with self._lock:
            key = (ep, rsn)
            self._driver_retries[key] = self._driver_retries.get(key, 0) + 1

    def inc_driver_tool_call_limit(self, *, endpoint: str) -> None:
        ep = (endpoint or "unknown").strip()
        with self._lock:
            self._driver_tool_call_limits[ep] = self._driver_tool_call_limits.get(ep, 0) + 1

    def record_review_usage(self, *, endpoint: str, model: str, usage: Mapping[str, Any]) -> None:
        """Add one finished review session's normalized usage (beast_harness.usage, #14)."""
        ep = (endpoint or "unknown").strip()
        mdl = (model or "default").strip()
        token_kinds = (
            ("input", "input_tokens"),
            ("cached_input", "cached_input_tokens"),
            ("output", "output_tokens"),
            ("reasoning", "reasoning_tokens"),
        )
        with self._lock:
            reported = False
            for kind, key in token_kinds:
                value = usage.get(key)
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                    tkey = (ep, mdl, kind)
                    self._review_tokens[tkey] = self._review_tokens.get(tkey, 0) + value
                    reported = True
            credits = usage.get("credits")
            if isinstance(credits, int | float) and not isinstance(credits, bool):
                ckey = (ep, mdl)
                self._review_credits[ckey] = self._review_credits.get(ckey, 0.0) + float(credits)
                reported = True
            calls = usage.get("tool_calls")
            if isinstance(calls, int) and not isinstance(calls, bool):
                ckey = (ep, mdl)
                self._review_tool_calls[ckey] = self._review_tool_calls.get(ckey, 0) + calls
            if not reported:
                self._review_usage_missing[ep] = self._review_usage_missing.get(ep, 0) + 1

    def inc_review_admitted(self, round_number: int, *, new_round: bool) -> None:
        key = str(int(round_number))
        with self._lock:
            self._review_admitted[key] = self._review_admitted.get(key, 0) + 1
            if new_round:
                self._review_rounds_opened[key] = self._review_rounds_opened.get(key, 0) + 1

    def inc_review_reservations_expired(self, count: int) -> None:
        with self._lock:
            self._review_reservations_expired += max(0, int(count))

    def inc_review_refusal(self, reason: str) -> None:
        rsn = (reason or "unknown").strip()
        with self._lock:
            self._review_refusals[rsn] = self._review_refusals.get(rsn, 0) + 1

    def inc_verdict_published(self, verdict: str) -> None:
        with self._lock:
            self._verdicts_published[verdict] = self._verdicts_published.get(verdict, 0) + 1

    def inc_verdict_refusal(self, reason: str) -> None:
        with self._lock:
            self._verdict_refusals[reason] = self._verdict_refusals.get(reason, 0) + 1

    def _review_lines(self) -> list[str]:
        lines: list[str] = []

        def _header(name: str, help_text: str, kind: str = "counter") -> None:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} {kind}")

        name = "beast_harness_review_tokens_total"
        _header(name, "Model tokens used by finished independent review sessions (#14).")
        for (ep, mdl, kind), count in sorted(self._review_tokens.items()):
            lbl = _format_labels((("endpoint", ep), ("model", mdl), ("kind", kind)))
            lines.append(f"{name}{lbl} {count}")
        name = "beast_harness_review_credits_total"
        _header(name, "Metering credits (Kiro) used by finished independent review sessions.")
        for (ep, mdl), credits in sorted(self._review_credits.items()):
            lbl = _format_labels((("endpoint", ep), ("model", mdl)))
            lines.append(f"{name}{lbl} {round(credits, 6)}")
        name = "beast_harness_review_tool_calls_total"
        _header(name, "Tool calls made by finished independent review sessions.")
        for (ep, mdl), count in sorted(self._review_tool_calls.items()):
            lbl = _format_labels((("endpoint", ep), ("model", mdl)))
            lines.append(f"{name}{lbl} {count}")
        name = "beast_harness_review_usage_missing_total"
        _header(name, "Finished review sessions whose driver reported no token or credit usage.")
        for ep, count in sorted(self._review_usage_missing.items()):
            lines.append(f"{name}{_format_labels((('endpoint', ep),))} {count}")
        name = "beast_harness_review_sessions_admitted_total"
        _header(name, "Review sessions admitted by the per-PR caps, by round number.")
        for rnd, count in sorted(self._review_admitted.items()):
            lines.append(f"{name}{_format_labels((('round', rnd),))} {count}")
        name = "beast_harness_review_rounds_opened_total"
        _header(name, "Review rounds opened (a PR's first session on a new head), by round.")
        for rnd, count in sorted(self._review_rounds_opened.items()):
            lines.append(f"{name}{_format_labels((('round', rnd),))} {count}")
        name = "beast_harness_review_reservations_expired_total"
        _header(name, "Orphaned review reservations reaped after their lease (never dispatched).")
        lines.append(f"{name} {self._review_reservations_expired}")
        name = "beast_harness_review_refusals_total"
        _header(name, "Reviews refused by a spend or round cap, by reason (fail closed).")
        for rsn in sorted(set(self._review_refusals) | set(_REVIEW_REFUSAL_REASONS)):
            count = self._review_refusals.get(rsn, 0)
            lines.append(f"{name}{_format_labels((('reason', rsn),))} {count}")
        name = "beast_harness_verdicts_published_total"
        _header(name, "Review verdicts published to GitHub as the App bot, by verdict (#19).")
        for verdict, count in sorted(self._verdicts_published.items()):
            lines.append(f"{name}{_format_labels((('verdict', verdict),))} {count}")
        name = "beast_harness_verdict_refusals_total"
        _header(name, "Verdicts not published, or not confirmed, by reason (fail closed, #19).")
        for rsn, count in sorted(self._verdict_refusals.items()):
            lines.append(f"{name}{_format_labels((('reason', rsn),))} {count}")
        return lines

    def render_prometheus_text(self) -> str:
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP beast_harness_up Beast Harness MCP server liveness indicator.")
            lines.append("# TYPE beast_harness_up gauge")
            lines.append("beast_harness_up 1")

            lines.append(
                "# HELP beast_harness_worktree_fetch_total "
                "Total git worktree fetch attempts by result and reason."
            )
            lines.append("# TYPE beast_harness_worktree_fetch_total counter")
            fetches = {("error", rsn): 0 for rsn in _FETCH_ERROR_REASONS} | self._worktree_fetches
            for (result, reason), count in sorted(fetches.items()):
                lbl = _format_labels((("result", result), ("reason", reason)))
                lines.append(f"beast_harness_worktree_fetch_total{lbl} {count}")

            fetch_dur = "beast_harness_worktree_fetch_duration_seconds"
            lines.append(f"# HELP {fetch_dur} Git worktree fetch duration in seconds.")
            lines.append(f"# TYPE {fetch_dur} histogram")
            for (result,), series in sorted(self._worktree_fetch_durations.items()):
                for upper, cnt in zip(series.buckets, series.counts, strict=True):
                    lbl = _format_labels((("result", result), ("le", f"{upper:g}")))
                    lines.append(f"{fetch_dur}_bucket{lbl} {cnt}")
                inf_lbl = _format_labels((("result", result), ("le", "+Inf")))
                base_lbl = _format_labels((("result", result),))
                lines.append(f"{fetch_dur}_bucket{inf_lbl} {series.total_count}")
                lines.append(f"{fetch_dur}_sum{base_lbl} {series.total_sum:.6f}")
                lines.append(f"{fetch_dur}_count{base_lbl} {series.total_count}")

            lines.append(
                "# HELP beast_harness_sessions_active "
                "Currently active in-flight sessions per endpoint."
            )
            lines.append("# TYPE beast_harness_sessions_active gauge")
            for endpoint, active in sorted(self._sessions_active.items()):
                lbl = _format_labels((("endpoint", endpoint),))
                lines.append(f"beast_harness_sessions_active{lbl} {active}")

            turn_dur = "beast_harness_driver_turn_duration_seconds"
            lines.append(f"# HELP {turn_dur} Completed driver turn duration in seconds.")
            lines.append(f"# TYPE {turn_dur} histogram")
            turns = {
                (ep, "finished"): _HistogramSeries(buckets=_TURN_DURATION_BUCKETS)
                for ep in self._sessions_active
            } | self._driver_turn_durations
            for (endpoint, status), series in sorted(turns.items()):
                for upper, cnt in zip(series.buckets, series.counts, strict=True):
                    lbl = _format_labels(
                        (("endpoint", endpoint), ("status", status), ("le", f"{upper:g}"))
                    )
                    lines.append(f"{turn_dur}_bucket{lbl} {cnt}")
                inf_lbl = _format_labels(
                    (("endpoint", endpoint), ("status", status), ("le", "+Inf"))
                )
                base_lbl = _format_labels((("endpoint", endpoint), ("status", status)))
                lines.append(f"{turn_dur}_bucket{inf_lbl} {series.total_count}")
                lines.append(f"{turn_dur}_sum{base_lbl} {series.total_sum:.6f}")
                lines.append(f"{turn_dur}_count{base_lbl} {series.total_count}")

            lines.append(
                "# HELP beast_harness_driver_retries_total "
                "Driver retries, timeouts, and stalls by endpoint and reason."
            )
            lines.append("# TYPE beast_harness_driver_retries_total counter")
            zeros = {(ep, rsn): 0 for ep in self._sessions_active for rsn in _DRIVER_RETRY_REASONS}
            for (endpoint, reason), count in sorted((zeros | self._driver_retries).items()):
                lbl = _format_labels((("endpoint", endpoint), ("reason", reason)))
                lines.append(f"beast_harness_driver_retries_total{lbl} {count}")

            lines.append(
                "# HELP beast_harness_driver_tool_call_limit_total "
                "Driver turns aborted because they exceeded max_tool_calls (#46)."
            )
            lines.append("# TYPE beast_harness_driver_tool_call_limit_total counter")
            for endpoint, count in sorted(self._driver_tool_call_limits.items()):
                lbl = _format_labels((("endpoint", endpoint),))
                lines.append(f"beast_harness_driver_tool_call_limit_total{lbl} {count}")
            lines.extend(self._review_lines())
            collectors = list(self._collectors.items())

        for name, collector in collectors:
            try:
                lines.extend(collector())
            except Exception as exc:  # a broken collector must never break /metrics
                logger.warning("Metrics collector %r failed: %s", name, exc)

        return "\n".join(lines) + "\n"


METRICS = MetricsRegistry()


def render_prometheus_metrics() -> str:
    return METRICS.render_prometheus_text()
