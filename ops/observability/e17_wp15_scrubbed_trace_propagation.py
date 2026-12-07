"""Scrubbed trace propagation policy evaluator and local synthetic recorder (UAD-E17-WP15-T01, #1292).

Links synthetic collector ingress, queue consumption, and PostgreSQL database work
using export-safe W3C Trace Context and allowlisted Baggage propagation, with
parent-based head/tail sampling, strict baggage filtering, fail-closed scrubbing,
new-safe-root handling on missing context, deduplicated async links, and bounded
exporter failure isolation.

Python 3.12+ standard library only; 100% offline; synthetic fixtures only.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = REPO_ROOT / "ops" / "observability" / "trace-policy.yaml"
DEFAULT_FIXTURE_PATH = REPO_ROOT / "ops" / "observability" / "synthetic-trace-fixture.json"

THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
REQUIRED_BOUNDARIES: tuple[str, ...] = (
    "collector_ingress",
    "queue_consumption",
    "database_work",
)
TRACEPARENT_RE = re.compile(
    r"^(?P<version>[0-9a-f]{2})-(?P<trace_id>[0-9a-f]{32})-(?P<span_id>[0-9a-f]{16})-(?P<flags>[0-9a-f]{2})$"
)
TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")

SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|bearer)\b\s*[:=]\s*(?!<redacted>)\S+"
        ),
    ),
    ("uuid", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("hex_digest_32_plus", re.compile(r"\b(?:sha256:)?[0-9a-fA-F]{32,}\b")),
    (
        "sql_literal_or_dml",
        re.compile(
            r"(?i)(?:\bINSERT\s+INTO\b|\bSELECT\b.+\bFROM\b|\bUPDATE\b.+\bSET\b|\bDELETE\s+FROM\b|\bVALUES\s*\(|\bWHERE\b\s+\w+\s*=)"
        ),
    ),
)

SCRUB_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "<redacted_key>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "<redacted_jwt>"),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|bearer)\b\s*[:=]?\s*\S+"
        ),
        r"\1=<redacted>",
    ),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<email>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b(?:sha256:)?[0-9a-fA-F]{32,}\b"), "<digest>"),
    (
        re.compile(
            r"(?i)(?:\bINSERT\s+INTO\b|\bSELECT\b.+\bFROM\b|\bUPDATE\b.+\bSET\b|\bDELETE\s+FROM\b|\bVALUES\s*\(|\bWHERE\b\s+\w+\s*=).*"
        ),
        "<sql_redacted>",
    ),
)


class TracePolicyError(ValueError):
    """Raised when a trace policy, context, or span violates propagation safety rules."""


# ---------------------------------------------------------------------------
# Stdlib YAML subset parser (supports trace-policy.yaml without PyYAML)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_yaml_scalar(raw: str) -> Any:
    token = raw.strip()
    if token == "[]":
        return []
    if token == "{}":
        return {}
    if token in ("null", "~", ""):
        return None
    if token == "true":
        return True
    if token == "false":
        return False
    if (token.startswith('"') and token.endswith('"')) or (
        token.startswith("'") and token.endswith("'")
    ):
        if token.startswith('"'):
            return json.loads(token)
        return token[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", token):
        return int(token)
    if re.fullmatch(r"-?\d+\.\d+", token):
        return float(token)
    return token


def _split_top_key_value(content: str) -> tuple[str, str | None]:
    in_single = False
    in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip()
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = _parse_yaml_scalar(key)
                rest = content[idx + 1 :].strip()
                return str(key), (rest if rest != "" else None)
    raise TracePolicyError(f"Invalid YAML mapping line: {content!r}")


def parse_trace_policy_yaml(text: str) -> dict[str, Any]:
    """Parse JSON or indentation-based YAML subset into a Python dictionary."""
    stripped = text.strip()
    if not stripped:
        raise TracePolicyError("Trace policy YAML must not be empty.")
    if stripped.startswith("{"):
        loaded = json.loads(stripped)
        if not isinstance(loaded, dict):
            raise TracePolicyError("Trace policy root must be a mapping.")
        return loaded

    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if "\t" in cleaned[:indent]:
            raise TracePolicyError("Tabs are not allowed in YAML indentation.")
        tokens.append((indent, cleaned[indent:]))

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if index >= len(tokens):
            return {}, index
        indent, content = tokens[index]
        if indent < expected_indent:
            return {}, index
        if content.startswith("- ") or content == "-":
            return parse_sequence(index, indent)
        return parse_mapping(index, indent)

    def parse_sequence(index: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(tokens):
            indent, content = tokens[index]
            if indent < seq_indent:
                break
            if indent != seq_indent or not (content.startswith("- ") or content == "-"):
                break
            after_dash = content[1:].strip() if content != "-" else ""
            if not after_dash:
                index += 1
                if index < len(tokens) and tokens[index][0] > seq_indent:
                    nested, index = parse_block(index, tokens[index][0])
                    items.append(nested)
                else:
                    items.append(None)
                continue
            if ":" in after_dash and (
                ": " in after_dash or after_dash.endswith(":")
            ):
                key, rest = _split_top_key_value(after_dash)
                item_map: dict[str, Any] = {}
                item_indent = seq_indent + 2
                if rest is not None:
                    item_map[key] = _parse_yaml_scalar(rest)
                    index += 1
                else:
                    index += 1
                    if index < len(tokens) and tokens[index][0] > item_indent:
                        nested, index = parse_block(index, tokens[index][0])
                        item_map[key] = nested
                    else:
                        item_map[key] = {}
                while index < len(tokens):
                    next_indent, next_content = tokens[index]
                    if next_indent < item_indent:
                        break
                    if next_indent == seq_indent and (
                        next_content.startswith("- ") or next_content == "-"
                    ):
                        break
                    if next_indent != item_indent:
                        raise TracePolicyError(
                            f"Unexpected indentation in sequence mapping: {next_content!r}"
                        )
                    k2, r2 = _split_top_key_value(next_content)
                    if r2 is not None:
                        item_map[k2] = _parse_yaml_scalar(r2)
                        index += 1
                    else:
                        index += 1
                        if index < len(tokens) and tokens[index][0] > item_indent:
                            nested, index = parse_block(index, tokens[index][0])
                            item_map[k2] = nested
                        else:
                            item_map[k2] = {}
                items.append(item_map)
            else:
                items.append(_parse_yaml_scalar(after_dash))
                index += 1
        return items, index

    def parse_mapping(index: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(tokens):
            indent, content = tokens[index]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise TracePolicyError(f"Unexpected indentation: {content!r}")
            if content.startswith("- ") or content == "-":
                break
            key, rest = _split_top_key_value(content)
            if rest is not None:
                mapping[key] = _parse_yaml_scalar(rest)
                index += 1
            else:
                index += 1
                if index < len(tokens) and tokens[index][0] > map_indent:
                    nested, index = parse_block(index, tokens[index][0])
                    mapping[key] = nested
                else:
                    mapping[key] = {}
        return mapping, index

    parsed, final_idx = parse_block(0, tokens[0][0])
    if final_idx != len(tokens) or not isinstance(parsed, dict):
        raise TracePolicyError("Trace policy YAML root must be a single mapping.")
    return parsed


def load_trace_policy(path: Path | str = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    """Load and validate ``ops/observability/trace-policy.yaml``."""
    policy_path = Path(path)
    text = policy_path.read_text(encoding="utf-8")
    policy = parse_trace_policy_yaml(text)
    violations = validate_trace_policy(policy)
    if violations:
        raise TracePolicyError("Invalid trace policy: " + "; ".join(violations))
    return policy


def validate_trace_policy(policy: Mapping[str, Any]) -> list[str]:
    """Return a list of schema/safety violations for a parsed trace policy."""
    violations: list[str] = []
    if not isinstance(policy, Mapping):
        return ["policy_must_be_mapping"]

    if policy.get("synthetic_only") is not True:
        violations.append("synthetic_only_must_be_true")
    if policy.get("operational_approval_granted") is not False:
        violations.append("operational_approval_granted_must_be_false")

    inv = policy.get("architectural_invariants")
    if not isinstance(inv, Mapping):
        violations.append("missing_architectural_invariants")
    else:
        if tuple(inv.get("three_collections") or ()) != THREE_COLLECTIONS:
            violations.append("three_collections_mismatch")
        if inv.get("unit_records_confined_to") != "user_data":
            violations.append("unit_records_must_be_confined_to_user_data")
        if inv.get("passive_discovery_only") is not True:
            violations.append("passive_discovery_only_must_be_true")
        if inv.get("compute_opt_in_required") is not True:
            violations.append("compute_opt_in_required_must_be_true")
        if inv.get("compute_execution_controls_present") is not False:
            violations.append("compute_execution_controls_must_be_absent")

    boundaries = policy.get("boundaries")
    if not isinstance(boundaries, list):
        violations.append("boundaries_must_be_list")
    else:
        seen_ids = [b.get("boundary_id") for b in boundaries if isinstance(b, Mapping)]
        if tuple(seen_ids) != REQUIRED_BOUNDARIES:
            violations.append(f"boundaries_must_equal_{REQUIRED_BOUNDARIES}")
        for b in boundaries:
            if not isinstance(b, Mapping):
                violations.append("boundary_entry_must_be_mapping")
                continue
            bid = b.get("boundary_id")
            if b.get("missing_context_behavior") != "new_safe_root":
                violations.append(f"{bid}:missing_context_behavior_must_be_new_safe_root")
            allowed_attrs = b.get("allowed_attributes")
            if not isinstance(allowed_attrs, list) or not allowed_attrs:
                violations.append(f"{bid}:allowed_attributes_required")
            if bid == "queue_consumption":
                if b.get("async_link_on_handoff") is not True:
                    violations.append("queue_consumption:async_link_on_handoff_must_be_true")
                if b.get("deduplicate_parent_links") is not True:
                    violations.append("queue_consumption:deduplicate_parent_links_must_be_true")
            if bid == "database_work":
                if tuple(b.get("allowed_collections") or ()) != THREE_COLLECTIONS:
                    violations.append("database_work:allowed_collections_mismatch")

    sampling = policy.get("sampling")
    if not isinstance(sampling, Mapping):
        violations.append("missing_sampling")
    else:
        default_ratio = sampling.get("default_ratio")
        if not isinstance(default_ratio, (int, float)) or not (0.0 <= float(default_ratio) <= 1.0):
            violations.append("sampling_default_ratio_out_of_bounds")
        env_ratios = sampling.get("environment_ratios")
        if not isinstance(env_ratios, Mapping) or not env_ratios:
            violations.append("sampling_environment_ratios_required")
        else:
            for env_name, ratio in env_ratios.items():
                if not isinstance(ratio, (int, float)) or not (0.0 <= float(ratio) <= 1.0):
                    violations.append(f"sampling_ratio_invalid:{env_name}")
        for int_key in (
            "max_spans_per_trace",
            "max_attributes_per_span",
            "max_attribute_value_length",
            "rate_limit_spans_per_second",
        ):
            val = sampling.get(int_key)
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                violations.append(f"sampling_{int_key}_must_be_positive_int")

    baggage = policy.get("baggage_filtering")
    if not isinstance(baggage, Mapping):
        violations.append("missing_baggage_filtering")
    else:
        if baggage.get("mode") != "strict_allowlist_fail_closed":
            violations.append("baggage_mode_must_be_strict_allowlist_fail_closed")
        if baggage.get("strip_before_propagation") is not True:
            violations.append("baggage_strip_before_propagation_required")
        if baggage.get("strip_before_export") is not True:
            violations.append("baggage_strip_before_export_required")
        allowed_keys = baggage.get("allowed_keys")
        if not isinstance(allowed_keys, Mapping) or not allowed_keys:
            violations.append("baggage_allowed_keys_required")
        forbidden_keys = set(baggage.get("forbidden_keys") or [])
        if isinstance(allowed_keys, Mapping) and (set(allowed_keys) & forbidden_keys):
            violations.append("baggage_allowed_and_forbidden_overlap")
        if not {"tenant_id", "device_id", "sql_values", "raw_body"} <= forbidden_keys:
            violations.append("baggage_forbidden_keys_incomplete")

    scrubbing = policy.get("scrubbing")
    if not isinstance(scrubbing, Mapping):
        violations.append("missing_scrubbing")
    else:
        for flag in (
            "fail_closed_export_gate",
            "forbid_sql_values",
            "forbid_raw_source_bodies",
            "forbid_tenant_identifiers",
            "forbid_untrusted_baggage",
        ):
            if scrubbing.get(flag) is not True:
                violations.append(f"scrubbing_{flag}_must_be_true")

    exporter = policy.get("exporter")
    if not isinstance(exporter, Mapping):
        violations.append("missing_exporter")
    else:
        if exporter.get("fail_open_on_exporter_error") is not True:
            violations.append("exporter_fail_open_must_be_true")
        if exporter.get("retry_ingestion_on_export_failure") is not False:
            violations.append("exporter_must_never_retry_ingestion")
        max_q = exporter.get("max_queue_size")
        if not isinstance(max_q, int) or isinstance(max_q, bool) or max_q <= 0:
            violations.append("exporter_max_queue_size_must_be_positive_int")

    return violations


# ---------------------------------------------------------------------------
# W3C Trace Context, Baggage Filtering, Sampling, and Scrubbing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TraceContext:
    """Export-safe W3C Trace Context + filtered Baggage."""

    trace_id: str
    span_id: str
    trace_flags: str = "01"
    tracestate: dict[str, str] = field(default_factory=dict)
    baggage: dict[str, str] = field(default_factory=dict)
    dropped_baggage_count: int = 0
    is_new_safe_root: bool = False
    root_reason: str | None = None

    @property
    def sampled(self) -> bool:
        return (int(self.trace_flags, 16) & 0x01) == 0x01

    def to_traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{self.trace_flags}"

    def to_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"traceparent": self.to_traceparent()}
        if self.tracestate:
            headers["tracestate"] = ",".join(
                f"{k}={v}" for k, v in sorted(self.tracestate.items())
            )
        if self.baggage:
            headers["baggage"] = ",".join(
                f"{k}={v}" for k, v in sorted(self.baggage.items())
            )
        return headers


def generate_safe_trace_id(seed_label: str | None = None, process_key: bytes | None = None) -> str:
    """Generate a non-zero 128-bit W3C trace_id without embedding raw identifiers."""
    if seed_label is not None and process_key is not None:
        digest = hmac.new(process_key, seed_label.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        if digest != "0" * 32:
            return digest
    while True:
        candidate = secrets.token_hex(16)
        if candidate != "0" * 32:
            return candidate


def generate_safe_span_id() -> str:
    """Generate a non-zero 64-bit W3C span_id."""
    while True:
        candidate = secrets.token_hex(8)
        if candidate != "0" * 16:
            return candidate


def parse_traceparent(header: str | None) -> tuple[str, str, str, str] | None:
    """Parse and validate W3C traceparent; return None if missing or malformed."""
    if not isinstance(header, str):
        return None
    match = TRACEPARENT_RE.fullmatch(header.strip().lower())
    if match is None:
        return None
    version = match.group("version")
    trace_id = match.group("trace_id")
    span_id = match.group("span_id")
    flags = match.group("flags")
    if version == "ff" or trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return version, trace_id, span_id, flags


def _parse_kv_header(raw: str | Mapping[str, Any] | None) -> list[tuple[str, str]]:
    if raw is None:
        return []
    if isinstance(raw, Mapping):
        return [(str(k).strip(), str(v).strip()) for k, v in raw.items()]
    if not isinstance(raw, str) or not raw.strip():
        return []
    pairs: list[tuple[str, str]] = []
    for item in raw.split(","):
        entry = item.split(";", 1)[0].strip()
        if not entry or "=" not in entry:
            continue
        k, v = entry.split("=", 1)
        pairs.append((k.strip(), v.strip()))
    return pairs


def filter_baggage(
    raw_baggage: str | Mapping[str, Any] | None,
    policy: Mapping[str, Any],
) -> tuple[dict[str, str], int]:
    """Filter W3C baggage using strict closed-set allowlist; strip untrusted keys."""
    cfg = policy["baggage_filtering"]
    allowed_keys: Mapping[str, list[Any]] = cfg["allowed_keys"]
    forbidden_keys = {k.lower() for k in cfg.get("forbidden_keys", ())}
    forbidden_prefixes = tuple(p.lower() for p in cfg.get("forbidden_key_prefixes", ()))
    max_entries = int(cfg.get("max_entries", 8))
    max_bytes = int(cfg.get("max_bytes", 512))

    filtered: dict[str, str] = {}
    dropped = 0
    total_bytes = 0

    for key, val in _parse_kv_header(raw_baggage):
        lowered = key.lower()
        if (
            lowered in forbidden_keys
            or any(lowered.startswith(prefix) for prefix in forbidden_prefixes)
            or key not in allowed_keys
        ):
            dropped += 1
            continue
        allowed_values = {str(v) for v in allowed_keys[key]}
        if val not in allowed_values or _contains_sensitive_text(val):
            dropped += 1
            continue
        entry_bytes = len(key.encode("utf-8")) + len(val.encode("utf-8")) + 2
        if key not in filtered and (
            len(filtered) >= max_entries or total_bytes + entry_bytes > max_bytes
        ):
            dropped += 1
            continue
        filtered[key] = val
        total_bytes += entry_bytes

    return filtered, dropped


def filter_tracestate(
    raw_tracestate: str | Mapping[str, Any] | None,
    policy: Mapping[str, Any],
) -> dict[str, str]:
    """Filter W3C tracestate to allowlisted vendor-neutral UAD keys only."""
    cfg = policy["context_propagation"]["tracestate"]
    allowed = set(cfg.get("allowed_vendor_keys", ()))
    max_entries = int(cfg.get("max_entries", 4))
    max_bytes = int(cfg.get("max_bytes", 128))
    cleaned: dict[str, str] = {}
    used_bytes = 0
    for key, val in _parse_kv_header(raw_tracestate):
        if key not in allowed or not re.fullmatch(r"[A-Za-z0-9._-]+", val):
            continue
        if _contains_sensitive_text(val):
            continue
        entry_bytes = len(key) + len(val) + 2
        if len(cleaned) >= max_entries or used_bytes + entry_bytes > max_bytes:
            break
        cleaned[key] = val
        used_bytes += entry_bytes
    return cleaned


def _contains_sensitive_text(text: str) -> bool:
    for _, rx in SENSITIVE_PATTERNS:
        if rx.search(text):
            return True
    return False


def scrub_text(value: Any, max_length: int = 120) -> str:
    """Scrub sensitive patterns (UUIDs, emails, IPs, credentials, SQL DML) and truncate."""
    text = str(value)
    for rx, replacement in SCRUB_REPLACEMENTS:
        text = rx.sub(replacement, text)
    if len(text) > max_length:
        return text[: max_length - 3] + "..."
    return text


def evaluate_sampling_decision(
    *,
    parent_sampled: bool | None,
    environment: str,
    outcome: str,
    trace_id: str,
    policy: Mapping[str, Any],
) -> bool:
    """Decide whether a span should be sampled using parent-based head/tail-safe policy."""
    cfg = policy["sampling"]
    if cfg.get("error_tail_override") and outcome in ("error", "rejected", "dead_lettered"):
        return True
    if parent_sampled is not None and cfg.get("respect_parent_sampled_flag", True):
        return parent_sampled
    env_ratios = cfg.get("environment_ratios", {})
    ratio = float(env_ratios.get(environment, cfg.get("default_ratio", 0.1)))
    if ratio <= 0.0:
        return False
    if ratio >= 1.0:
        return True
    bucket = int(hashlib.sha256(trace_id.encode("utf-8")).hexdigest()[:8], 16) / 0xFFFFFFFF
    return bucket < ratio


def extract_or_create_safe_context(
    headers: Mapping[str, Any] | None,
    *,
    environment: str,
    outcome: str,
    policy: Mapping[str, Any],
    process_key: bytes | None = None,
) -> tuple[TraceContext, str | None]:
    """Extract W3C context and strip untrusted baggage; create a safe root if missing/invalid.

    Returns ``(inbound_context, parent_span_id)``. When incoming context is missing or
    malformed, returns a brand-new safe root with ``parent_span_id=None``.
    """
    hdrs = {str(k).lower(): v for k, v in (headers or {}).items()}
    parsed = parse_traceparent(hdrs.get("traceparent"))
    filtered_baggage, dropped_baggage = filter_baggage(hdrs.get("baggage"), policy)
    filtered_state = filter_tracestate(hdrs.get("tracestate"), policy)

    if parsed is None:
        trace_id = generate_safe_trace_id(process_key=process_key)
        span_id = generate_safe_span_id()
        sampled = evaluate_sampling_decision(
            parent_sampled=None,
            environment=environment,
            outcome=outcome,
            trace_id=trace_id,
            policy=policy,
        )
        ctx = TraceContext(
            trace_id=trace_id,
            span_id=span_id,
            trace_flags="01" if sampled else "00",
            tracestate=filtered_state,
            baggage=filtered_baggage,
            dropped_baggage_count=dropped_baggage,
            is_new_safe_root=True,
            root_reason="missing_or_invalid_incoming_context",
        )
        return ctx, None

    _, trace_id, incoming_parent_id, flags = parsed
    parent_sampled = (int(flags, 16) & 0x01) == 0x01
    sampled = evaluate_sampling_decision(
        parent_sampled=parent_sampled,
        environment=environment,
        outcome=outcome,
        trace_id=trace_id,
        policy=policy,
    )
    ctx = TraceContext(
        trace_id=trace_id,
        span_id=generate_safe_span_id(),
        trace_flags="01" if sampled else "00",
        tracestate=filtered_state,
        baggage=filtered_baggage,
        dropped_baggage_count=dropped_baggage,
        is_new_safe_root=False,
        root_reason=None,
    )
    return ctx, incoming_parent_id


# ---------------------------------------------------------------------------
# Span Construction, Validation, Local Recorder, and Synthetic 3-Boundary Flow
# ---------------------------------------------------------------------------


def _boundary_policy(policy: Mapping[str, Any], boundary_id: str) -> Mapping[str, Any]:
    for entry in policy["boundaries"]:
        if entry["boundary_id"] == boundary_id:
            return entry
    raise TracePolicyError(f"Unknown boundary: {boundary_id!r}")


def sanitize_span_attributes(
    raw_attributes: Mapping[str, Any],
    *,
    boundary_id: str,
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Filter span attributes against boundary allowlist and scrub any string values."""
    b_policy = _boundary_policy(policy, boundary_id)
    allowed = set(b_policy["allowed_attributes"])
    forbidden = {k.lower() for k in policy["scrubbing"]["forbidden_attribute_keys"]}
    max_attrs = int(policy["sampling"].get("max_attributes_per_span", 16))
    max_len = int(policy["sampling"].get("max_attribute_value_length", 120))

    clean: dict[str, Any] = {}
    for key, value in raw_attributes.items():
        if key.lower() in forbidden or key not in allowed:
            continue
        if len(clean) >= max_attrs:
            break
        if isinstance(value, (bool, int, float)) or value is None:
            clean[key] = value
        else:
            clean[key] = scrub_text(str(value), max_length=max_len)

    if boundary_id == "database_work":
        if "db.schema" in clean and clean["db.schema"] not in b_policy["allowed_collections"]:
            raise TracePolicyError(f"Disallowed db.schema: {clean['db.schema']!r}")
        if "db.operation" in clean and clean["db.operation"] not in b_policy["allowed_db_operations"]:
            raise TracePolicyError(f"Disallowed db.operation: {clean['db.operation']!r}")
        if "db.table" in clean and clean["db.table"] not in b_policy["allowed_tables"]:
            raise TracePolicyError(f"Disallowed db.table: {clean['db.table']!r}")

    return clean


ALLOWED_SPAN_TOP_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "boundary",
        "span_kind",
        "trace_id",
        "span_id",
        "parent_span_id",
        "links",
        "baggage",
        "tracestate",
        "attributes",
    }
)


def _scan_value_for_sensitive(path: str, val: Any, violations: list[str]) -> None:
    if isinstance(val, Mapping):
        for k, v in val.items():
            for label, rx in SENSITIVE_PATTERNS:
                if rx.search(str(k)):
                    violations.append(f"sensitive_pattern_in_{path}_key:{k}:{label}")
            _scan_value_for_sensitive(f"{path}.{k}", v, violations)
    elif isinstance(val, list):
        for idx, item in enumerate(val):
            _scan_value_for_sensitive(f"{path}[{idx}]", item, violations)
    elif isinstance(val, str):
        for label, rx in SENSITIVE_PATTERNS:
            if rx.search(val):
                violations.append(f"sensitive_pattern_in_{path}:{label}")


def validate_emitted_span(span: Mapping[str, Any], policy: Mapping[str, Any]) -> list[str]:
    """Validate that an emitted span satisfies all scrubbing, link, and schema invariants."""
    violations: list[str] = []
    if not isinstance(span, Mapping):
        return ["span_must_be_mapping"]

    unexpected_top = sorted(set(span.keys()) - ALLOWED_SPAN_TOP_KEYS)
    if unexpected_top:
        violations.append(f"unexpected_span_keys:{','.join(unexpected_top)}")

    trace_id = span.get("trace_id")
    span_id = span.get("span_id")
    parent_span_id = span.get("parent_span_id")
    boundary_id = span.get("boundary")

    if not isinstance(trace_id, str) or not TRACE_ID_RE.fullmatch(trace_id) or trace_id == "0" * 32:
        violations.append("invalid_trace_id")
    if not isinstance(span_id, str) or not SPAN_ID_RE.fullmatch(span_id) or span_id == "0" * 16:
        violations.append("invalid_span_id")
    if parent_span_id is not None and (
        not isinstance(parent_span_id, str)
        or not SPAN_ID_RE.fullmatch(parent_span_id)
        or parent_span_id == "0" * 16
    ):
        violations.append("invalid_parent_span_id")
    if boundary_id not in REQUIRED_BOUNDARIES:
        violations.append(f"invalid_boundary:{boundary_id!r}")
        return violations

    b_policy = _boundary_policy(policy, boundary_id)
    allowed_attrs = set(b_policy["allowed_attributes"])
    forbidden_attr_keys = {k.lower() for k in policy["scrubbing"]["forbidden_attribute_keys"]}
    forbidden_baggage_keys = {k.lower() for k in policy["baggage_filtering"]["forbidden_keys"]}
    forbidden_baggage_prefixes = tuple(
        p.lower() for p in policy["baggage_filtering"].get("forbidden_key_prefixes", ())
    )
    allowed_baggage_keys = policy["baggage_filtering"]["allowed_keys"]
    allowed_tracestate_keys = set(
        policy["context_propagation"]["tracestate"].get("allowed_vendor_keys", ())
    )

    _scan_value_for_sensitive("name", span.get("name", ""), violations)

    attrs = span.get("attributes")
    if not isinstance(attrs, Mapping):
        violations.append("attributes_must_be_mapping")
    else:
        for k, v in attrs.items():
            kl = str(k).lower()
            if kl in forbidden_attr_keys:
                violations.append(f"forbidden_attribute_key:{k}")
            elif k not in allowed_attrs:
                violations.append(f"disallowed_attribute_key:{k}")
            _scan_value_for_sensitive(f"attributes.{k}", v, violations)

    baggage = span.get("baggage")
    if not isinstance(baggage, Mapping):
        violations.append("baggage_must_be_mapping")
    else:
        for bk, bv in baggage.items():
            bkl = str(bk).lower()
            if (
                bkl in forbidden_baggage_keys
                or any(bkl.startswith(p) for p in forbidden_baggage_prefixes)
                or bk not in allowed_baggage_keys
            ):
                violations.append(f"untrusted_baggage_key:{bk}")
            elif str(bv) not in {str(x) for x in allowed_baggage_keys[bk]}:
                violations.append(f"disallowed_baggage_value:{bk}")
            _scan_value_for_sensitive(f"baggage.{bk}", bv, violations)

    tracestate = span.get("tracestate", {})
    if not isinstance(tracestate, Mapping):
        violations.append("tracestate_must_be_mapping")
    else:
        for tk, tv in tracestate.items():
            if tk not in allowed_tracestate_keys:
                violations.append(f"disallowed_tracestate_key:{tk}")
            _scan_value_for_sensitive(f"tracestate.{tk}", tv, violations)

    links = span.get("links", [])
    if not isinstance(links, list):
        violations.append("links_must_be_list")
    else:
        seen_links: set[tuple[str, str]] = set()
        for link in links:
            if not isinstance(link, Mapping):
                violations.append("link_must_be_mapping")
                continue
            l_trace = link.get("trace_id")
            l_span = link.get("span_id")
            if not isinstance(l_trace, str) or not TRACE_ID_RE.fullmatch(l_trace) or l_trace == "0" * 32:
                violations.append("invalid_link_trace_id")
            if not isinstance(l_span, str) or not SPAN_ID_RE.fullmatch(l_span) or l_span == "0" * 16:
                violations.append("invalid_link_span_id")
            pair = (str(l_trace or ""), str(l_span or ""))
            if pair in seen_links:
                violations.append(f"duplicate_parent_link:{pair[0]}:{pair[1]}")
            seen_links.add(pair)
            _scan_value_for_sensitive("link.relationship", link.get("relationship", ""), violations)

    return violations


def parse_emitted_spans(
    raw_spans: str | list[dict[str, Any]],
    policy: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Parse emitted JSON/NDJSON or list spans and fail closed on any safety violation."""
    if isinstance(raw_spans, str):
        stripped = raw_spans.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            spans = json.loads(stripped)
        else:
            spans = [json.loads(line) for line in stripped.splitlines() if line.strip()]
    else:
        spans = list(raw_spans)

    all_violations: list[str] = []
    for idx, span in enumerate(spans):
        for issue in validate_emitted_span(span, policy):
            all_violations.append(f"span[{idx}]:{issue}")
    if all_violations:
        raise TracePolicyError("; ".join(all_violations))
    return spans


@dataclass
class LocalTraceRecorder:
    """In-memory offline span recorder with bounded fail-open exporter semantics."""

    policy: Mapping[str, Any]
    block_export: bool = False
    recorded_spans: list[dict[str, Any]] = field(default_factory=list)
    export_attempts: int = 0
    dropped_export_count: int = 0
    exporter_error_count: int = 0
    committed_events_count: int = 0
    ingestion_retry_count: int = 0

    def record_span(self, span: dict[str, Any]) -> bool:
        """Validate and attempt bounded export; never raise or retry ingestion on export failure."""
        violations = validate_emitted_span(span, self.policy)
        if violations:
            raise TracePolicyError("; ".join(violations))

        max_q = int(self.policy["exporter"]["max_queue_size"])
        self.export_attempts += 1
        if self.block_export:
            self.exporter_error_count += 1
            self.dropped_export_count += 1
            return False

        if len(self.recorded_spans) >= max_q:
            # Bounded drop_oldest_and_count policy
            self.recorded_spans.pop(0)
            self.dropped_export_count += 1
        self.recorded_spans.append(span)
        return True

    def export_ndjson(self) -> str:
        return "\n".join(json.dumps(span, sort_keys=True) for span in self.recorded_spans)


def _dedup_links(links: list[dict[str, str]], max_links: int) -> list[dict[str, str]]:
    deduped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for link in links:
        key = (link["trace_id"], link["span_id"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append({"trace_id": link["trace_id"], "span_id": link["span_id"], "relationship": link.get("relationship", "async_producer")})
        if len(deduped) >= max_links:
            break
    return deduped


def run_synthetic_three_boundary_trace(
    *,
    policy: Mapping[str, Any],
    recorder: LocalTraceRecorder,
    synthetic_event: Mapping[str, Any],
    incoming_headers: Mapping[str, Any] | None = None,
    environment: str = "local_lab_synthetic",
    queue_delay_ms: int = 25,
    redelivery_count: int = 0,
    process_key: bytes | None = None,
) -> dict[str, Any]:
    """Execute synthetic ingress -> queue consumption -> database work with scrubbed propagation.

    ``synthetic_event`` may contain sensitive fields (``tenant_id``, ``device_id``,
    ``raw_body``, ``sql_values``) to prove that boundaries keep them out of propagated
    context and exported spans. Exporter failure never retries ingestion.
    """
    source_ns = str(synthetic_event.get("source_namespace", "boinc"))
    if source_ns not in policy["baggage_filtering"]["allowed_keys"]["uad.source_namespace"]:
        source_ns = "other"
    schema_version = str(synthetic_event.get("schema_version", "v1"))
    outcome = str(synthetic_event.get("outcome", "accepted"))
    db_schema = str(synthetic_event.get("db_schema", "user_data"))
    db_operation = str(synthetic_event.get("db_operation", "INSERT"))
    db_table = str(synthetic_event.get("db_table", "user_data.raw_envelopes"))

    # 1. Boundary 1: collector_ingress (TZ-2)
    ingress_ctx, ingress_parent_id = extract_or_create_safe_context(
        incoming_headers,
        environment=environment,
        outcome=outcome,
        policy=policy,
        process_key=process_key,
    )
    ingress_attrs = sanitize_span_attributes(
        {
            "uad.boundary": "collector_ingress",
            "uad.stage": "receive_validate_seal",
            "uad.outcome": outcome,
            "uad.source_namespace": source_ns,
            "uad.schema_version": schema_version,
            "uad.root_reason": ingress_ctx.root_reason or "propagated_parent",
            "uad.sampled": ingress_ctx.sampled,
            "uad.baggage_dropped_count": ingress_ctx.dropped_baggage_count,
            "uad.synthetic_only": True,
            # Intentionally supplied sensitive fields that MUST be stripped:
            "tenant_id": synthetic_event.get("tenant_id"),
            "device_id": synthetic_event.get("device_id"),
            "raw_body": synthetic_event.get("raw_body"),
            "sql_values": synthetic_event.get("sql_values"),
        },
        boundary_id="collector_ingress",
        policy=policy,
    )
    ingress_span = {
        "name": "uad.collector_ingress.receive",
        "boundary": "collector_ingress",
        "span_kind": "SERVER",
        "trace_id": ingress_ctx.trace_id,
        "span_id": ingress_ctx.span_id,
        "parent_span_id": ingress_parent_id,
        "links": [],
        "baggage": dict(ingress_ctx.baggage),
        "tracestate": dict(ingress_ctx.tracestate),
        "attributes": ingress_attrs,
    }
    if ingress_ctx.sampled:
        recorder.record_span(ingress_span)

    # Propagated queue envelope headers contain ONLY export-safe context
    queue_headers = ingress_ctx.to_headers()

    # 2. Boundary 2: queue_consumption (TZ-3), including optional delayed ingestion & redelivery
    max_links = int(policy["context_propagation"]["async_continuity"]["max_links_per_span"])
    consumer_ctx, queue_parent_id = extract_or_create_safe_context(
        queue_headers,
        environment=environment,
        outcome=outcome,
        policy=policy,
        process_key=process_key,
    )
    raw_links = []
    if queue_parent_id is not None:
        # Simulate duplicate delivery metadata on redelivery; _dedup_links ensures zero duplicates.
        for _ in range(1 + max(0, redelivery_count)):
            raw_links.append(
                {
                    "trace_id": consumer_ctx.trace_id,
                    "span_id": queue_parent_id,
                    "relationship": "async_producer",
                }
            )
    deduped_links = _dedup_links(raw_links, max_links=max_links)
    queue_attrs = sanitize_span_attributes(
        {
            "uad.boundary": "queue_consumption",
            "uad.stage": "durable_queue_consume",
            "uad.outcome": outcome,
            "uad.source_namespace": source_ns,
            "uad.schema_version": schema_version,
            "uad.queue_delay_ms": max(0, int(queue_delay_ms)),
            "uad.root_reason": consumer_ctx.root_reason or "async_queue_link",
            "uad.sampled": consumer_ctx.sampled,
            "uad.baggage_dropped_count": consumer_ctx.dropped_baggage_count,
            "uad.synthetic_only": True,
            "raw_payload": synthetic_event.get("raw_body"),
            "tenant_id": synthetic_event.get("tenant_id"),
        },
        boundary_id="queue_consumption",
        policy=policy,
    )
    queue_span = {
        "name": "uad.queue_consumption.consume",
        "boundary": "queue_consumption",
        "span_kind": "CONSUMER",
        "trace_id": consumer_ctx.trace_id,
        "span_id": consumer_ctx.span_id,
        "parent_span_id": None,
        "links": deduped_links,
        "baggage": dict(consumer_ctx.baggage),
        "tracestate": dict(consumer_ctx.tracestate),
        "attributes": queue_attrs,
    }
    if consumer_ctx.sampled:
        recorder.record_span(queue_span)

    # 3. Boundary 3: database_work (TZ-5)
    db_headers = consumer_ctx.to_headers()
    db_ctx, db_parent_id = extract_or_create_safe_context(
        db_headers,
        environment=environment,
        outcome=outcome,
        policy=policy,
        process_key=process_key,
    )
    db_attrs = sanitize_span_attributes(
        {
            "uad.boundary": "database_work",
            "uad.stage": "postgres_persist",
            "uad.outcome": outcome,
            "uad.source_namespace": source_ns,
            "db.system": "postgresql",
            "db.schema": db_schema,
            "db.operation": db_operation,
            "db.table": db_table,
            "uad.root_reason": db_ctx.root_reason or "propagated_parent",
            "uad.sampled": db_ctx.sampled,
            "uad.baggage_dropped_count": db_ctx.dropped_baggage_count,
            "uad.synthetic_only": True,
            "db.statement": f"INSERT INTO {db_table} VALUES ('{synthetic_event.get('sql_values', '')}')",
            "db.bind_values": synthetic_event.get("sql_values"),
            "tenant_id": synthetic_event.get("tenant_id"),
        },
        boundary_id="database_work",
        policy=policy,
    )
    db_span = {
        "name": "uad.database_work.execute",
        "boundary": "database_work",
        "span_kind": "CLIENT",
        "trace_id": db_ctx.trace_id,
        "span_id": db_ctx.span_id,
        "parent_span_id": db_parent_id,
        "links": [],
        "baggage": dict(db_ctx.baggage),
        "tracestate": dict(db_ctx.tracestate),
        "attributes": db_attrs,
    }
    if db_ctx.sampled:
        recorder.record_span(db_span)

    # Ingestion commits independently of trace exporter health (never retries ingestion on export failure).
    recorder.committed_events_count += 1

    return {
        "committed": True,
        "committed_events_count": recorder.committed_events_count,
        "ingestion_retry_count": recorder.ingestion_retry_count,
        "boundaries_traversed": ["collector_ingress", "queue_consumption", "database_work"],
        "propagated_queue_headers": queue_headers,
        "propagated_db_headers": db_headers,
        "ingress_trace_id": ingress_ctx.trace_id,
        "queue_trace_id": consumer_ctx.trace_id,
        "db_trace_id": db_ctx.trace_id,
        "dropped_baggage_count": ingress_ctx.dropped_baggage_count,
        "exported_span_count": len(recorder.recorded_spans),
        "dropped_export_count": recorder.dropped_export_count,
    }
