"""Owner-routed service and privacy alarms contract validator, offline rules
evaluator, deduplication/recovery state machine, and notification privacy guard
(UAD-E17-WP17-T01 #1294, ST01 #1317).

Python 3.12+ standard library only, 100% offline, synthetic fixtures only.

Key invariants:
- Validates `ops/observability/alerts.yaml` for required signals:
  sustained ingestion failures, queue saturation, unsafe export marker, and
  stale backup signals.
- Every rule must define threshold, window, recovery, severity, owner, runbook,
  idle-source suppression, no-data policy, and bounded allowed labels.
- Idle sources never page; short spikes enter `pending` and clear without paging;
  sustained outages emit one deterministic `incident_id` routed to the rule owner.
- Repeated firing windows deduplicate under the same `incident_id` (zero
  duplicate pages); cleared metrics emit a recovery notice.
- Missing/stale telemetry never coerces to zero and never reports healthy.
- Shared notifications reject tenant/device identifiers, raw payloads, SQL
  values, and sensitive patterns fail-closed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ALERTS_PATH = Path(__file__).resolve().with_name("alerts.yaml")
DEFAULT_FIXTURE_PATH = Path(__file__).resolve().with_name("e17-wp17-alerts-fixtures.json")

THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
REQUIRED_SIGNAL_TYPES: frozenset[str] = frozenset(
    {
        "sustained_ingestion_failures",
        "queue_saturation",
        "unsafe_export_marker",
        "stale_backup",
    }
)
ALLOWED_OPERATORS: frozenset[str] = frozenset({"gt", "gte", "lt", "lte", "eq"})
ALLOWED_CATEGORIES: frozenset[str] = frozenset({"service", "privacy"})
ESSENTIAL_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "tenant",
        "device_id",
        "device_uuid",
        "serial",
        "serial_number",
        "user_id",
        "subject_id",
        "receipt_id",
        "source_record_id",
        "observation_id",
        "email",
        "ip_address",
        "hostname",
        "raw_value",
        "sql_values",
    }
)
FORBIDDEN_TEMPLATE_TOKENS: tuple[str, ...] = (
    "{tenant",
    "{device",
    "{serial",
    "{user",
    "{subject",
    "{email",
    "{ip_address",
    "{hostname",
    "{raw_",
    "{sql",
    "{receipt",
    "{observation",
)


class AlertsParseError(ValueError):
    """Raised when an alerts YAML document cannot be parsed safely."""


class AlertsContractError(ValueError):
    """Raised when alerts contract structure or rules fail validation."""


class AlertPrivacyError(ValueError):
    """Raised fail-closed when a notification leaks tenant/device or secret data."""


# ---------------------------------------------------------------------------
# Deterministic Python stdlib YAML subset parser
# ---------------------------------------------------------------------------


def _strip_inline_comment(line: str) -> str:
    """Strip `#` comments only when outside single or double quotes."""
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
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, delimiter: str = ",") -> list[str]:
    """Split flow collections by delimiter outside quotes and nested brackets."""
    parts: list[str] = []
    current: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in text:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            current.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            current.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
            continue
        if not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
                if depth < 0:
                    raise AlertsParseError(f"Unbalanced closing bracket in {text!r}")
            elif ch == delimiter and depth == 0:
                parts.append("".join(current).strip())
                current = []
                continue
        current.append(ch)
    if in_single or in_double or depth != 0:
        raise AlertsParseError(f"Unterminated quote or bracket in {text!r}")
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value(content: str) -> tuple[str, str]:
    """Split `key: value` outside quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                raw_key = content[:idx].strip()
                raw_val = content[idx + 1 :].strip()
                if not raw_key:
                    raise AlertsParseError(f"Empty mapping key in {content!r}")
                return raw_key, raw_val
    raise AlertsParseError(f"Expected 'key: value' mapping entry, got {content!r}")


def _has_mapping_colon(content: str) -> bool:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                return True
    return False


def _parse_scalar_or_flow(token: str) -> Any:
    """Parse YAML scalar, quoted string, or inline flow value."""
    text = token.strip()
    if text == "":
        return ""
    if text.startswith('"'):
        if not text.endswith('"') or len(text) < 2:
            raise AlertsParseError(f"Unterminated double-quoted string {text!r}")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise AlertsParseError(f"Invalid double-quoted string {text!r}: {exc}") from exc
    if text.startswith("'"):
        if not text.endswith("'") or len(text) < 2:
            raise AlertsParseError(f"Unterminated single-quoted string {text!r}")
        return text[1:-1].replace("''", "'")
    if text.startswith("["):
        if not text.endswith("]"):
            raise AlertsParseError(f"Unterminated flow sequence {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar_or_flow(item) for item in _split_top_level(inner)]
    if text.startswith("{"):
        if not text.endswith("}"):
            raise AlertsParseError(f"Unterminated flow mapping {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_top_level(inner):
            k_raw, v_raw = _split_key_value(item)
            key = str(_parse_scalar_or_flow(k_raw))
            if key in result:
                raise AlertsParseError(f"Duplicate flow key {key!r}")
            result[key] = _parse_scalar_or_flow(v_raw)
        return result
    lower = text.lower()
    if lower in ("null", "~"):
        return None
    if lower == "true":
        return True
    if lower == "false":
        return False
    if re.fullmatch(r"[-+]?\d+", text):
        return int(text)
    if re.fullmatch(r"[-+]?(?:\d+\.\d*|\.\d+|\d+[eE][-+]?\d+|\d+\.\d*[eE][-+]?\d+)", text):
        return float(text)
    return text


def _tokenize_yaml_lines(text: str) -> list[tuple[int, int, str]]:
    """Return `(lineno, indent, content)` tuples for meaningful YAML lines."""
    if text.startswith("\ufeff"):
        text = text[1:]
    tokens: list[tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise AlertsParseError(f"Line {lineno}: tabs are not allowed for YAML indentation")
        stripped = _strip_inline_comment(raw_line)
        if not stripped or stripped in ("---", "..."):
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        tokens.append((lineno, indent, stripped.lstrip(" ")))
    return tokens


def _parse_block(tokens: list[tuple[int, int, str]], pos: int, expected_indent: int) -> tuple[Any, int]:
    if pos >= len(tokens):
        raise AlertsParseError("Unexpected end of YAML document")
    lineno, indent, content = tokens[pos]
    if indent != expected_indent:
        raise AlertsParseError(f"Line {lineno}: expected indent {expected_indent}, got {indent}")
    if content == "-" or content.startswith("- "):
        return _parse_sequence(tokens, pos, expected_indent)
    return _parse_mapping(tokens, pos, expected_indent)


def _parse_sequence(
    tokens: list[tuple[int, int, str]], pos: int, seq_indent: int
) -> tuple[list[Any], int]:
    items: list[Any] = []
    while pos < len(tokens):
        lineno, indent, content = tokens[pos]
        if indent < seq_indent:
            break
        if indent > seq_indent:
            raise AlertsParseError(f"Line {lineno}: unexpected indentation inside sequence")
        if not (content == "-" or content.startswith("- ")):
            break
        after_dash = content[1:].strip() if content != "-" else ""
        if not after_dash:
            pos += 1
            if pos >= len(tokens) or tokens[pos][1] <= seq_indent:
                items.append(None)
            else:
                val, pos = _parse_block(tokens, pos, tokens[pos][1])
                items.append(val)
            continue

        if _has_mapping_colon(after_dash):
            k_raw, v_raw = _split_key_value(after_dash)
            key = str(_parse_scalar_or_flow(k_raw))
            item_map: dict[str, Any] = {}
            item_indent = seq_indent + (len(content) - len(content[1:].lstrip(" ")))
            pos += 1
            if v_raw:
                item_map[key] = _parse_scalar_or_flow(v_raw)
            else:
                if pos < len(tokens) and tokens[pos][1] > item_indent:
                    nested, pos = _parse_block(tokens, pos, tokens[pos][1])
                    item_map[key] = nested
                else:
                    item_map[key] = None
            if pos < len(tokens) and tokens[pos][1] == item_indent and not (
                tokens[pos][2] == "-" or tokens[pos][2].startswith("- ")
            ):
                tail_map, pos = _parse_mapping(tokens, pos, item_indent)
                for tk, tv in tail_map.items():
                    if tk in item_map:
                        raise AlertsParseError(f"Line {lineno}: duplicate key {tk!r} in sequence mapping")
                    item_map[tk] = tv
            items.append(item_map)
            continue

        items.append(_parse_scalar_or_flow(after_dash))
        pos += 1
    return items, pos


def _parse_mapping(
    tokens: list[tuple[int, int, str]], pos: int, map_indent: int
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while pos < len(tokens):
        lineno, indent, content = tokens[pos]
        if indent < map_indent:
            break
        if indent > map_indent:
            raise AlertsParseError(f"Line {lineno}: unexpected indentation inside mapping")
        if content == "-" or content.startswith("- "):
            break
        k_raw, v_raw = _split_key_value(content)
        key = str(_parse_scalar_or_flow(k_raw))
        if key in mapping:
            raise AlertsParseError(f"Line {lineno}: duplicate mapping key {key!r}")
        pos += 1
        if v_raw:
            mapping[key] = _parse_scalar_or_flow(v_raw)
        else:
            if pos < len(tokens) and tokens[pos][1] > map_indent:
                nested, pos = _parse_block(tokens, pos, tokens[pos][1])
                mapping[key] = nested
            elif pos < len(tokens) and tokens[pos][1] == map_indent and (
                tokens[pos][2] == "-" or tokens[pos][2].startswith("- ")
            ):
                nested, pos = _parse_sequence(tokens, pos, map_indent)
                mapping[key] = nested
            else:
                mapping[key] = None
    return mapping, pos


def parse_yaml_text(text: str) -> Any:
    """Parse YAML (or JSON) text strictly using Python stdlib only."""
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise AlertsParseError(f"Invalid JSON-formatted YAML: {exc}") from exc
    tokens = _tokenize_yaml_lines(text)
    if not tokens:
        raise AlertsParseError("YAML document is empty")
    parsed, next_pos = _parse_block(tokens, 0, tokens[0][1])
    if next_pos != len(tokens):
        raise AlertsParseError(f"Line {tokens[next_pos][0]}: trailing unparsed content")
    return parsed


# ---------------------------------------------------------------------------
# Contract validation
# ---------------------------------------------------------------------------


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_pos_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_nonneg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _compile_patterns(raw_patterns: dict[str, Any]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for pname, pat in raw_patterns.items():
        if isinstance(pat, str):
            compiled.append((pname, re.compile(pat)))
    return tuple(compiled)


def load_alerts_config(path: Path | str = DEFAULT_ALERTS_PATH) -> dict[str, Any]:
    """Load and structurally validate `ops/observability/alerts.yaml`."""
    raw = Path(path).read_text(encoding="utf-8")
    doc = parse_yaml_text(raw)
    if not isinstance(doc, dict):
        raise AlertsContractError("Alerts config root must be a YAML mapping")
    errors = validate_alerts_contract(doc)
    if errors:
        raise AlertsContractError("; ".join(errors))
    return doc


def _validate_rule(
    rule: Any,
    *,
    seen_ids: set[str],
    allowed_severities: set[str],
    allowed_owners: set[str],
    forbidden_keys: set[str],
    allowlist: dict[str, Any],
    compiled_patterns: tuple[tuple[str, re.Pattern[str]], ...],
) -> list[str]:
    errors: list[str] = []
    if not isinstance(rule, dict):
        return ["each rule entry must be a mapping"]

    rule_id = rule.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id:
        return ["rule missing non-empty string 'rule_id'"]
    if rule_id in seen_ids:
        errors.append(f"duplicate rule_id {rule_id!r}")
    seen_ids.add(rule_id)

    category = rule.get("category")
    if category not in ALLOWED_CATEGORIES:
        errors.append(f"{rule_id}: invalid category {category!r}")

    sig_type = rule.get("signal_type")
    if not isinstance(sig_type, str) or not sig_type:
        errors.append(f"{rule_id}: missing non-empty 'signal_type'")

    metric = rule.get("metric")
    if not isinstance(metric, str) or not metric:
        errors.append(f"{rule_id}: missing non-empty 'metric'")

    threshold = rule.get("threshold")
    if not isinstance(threshold, dict):
        errors.append(f"{rule_id}: 'threshold' must be a mapping")
    else:
        if threshold.get("operator") not in ALLOWED_OPERATORS:
            errors.append(f"{rule_id}: threshold.operator must be one of {sorted(ALLOWED_OPERATORS)}")
        if not _is_number(threshold.get("value")):
            errors.append(f"{rule_id}: threshold.value must be a finite number")
        if not isinstance(threshold.get("unit"), str) or not threshold.get("unit"):
            errors.append(f"{rule_id}: threshold.unit must be a non-empty string")
        if not _is_nonneg_int(threshold.get("min_active_events")):
            errors.append(f"{rule_id}: threshold.min_active_events must be a non-negative integer")

    window = rule.get("window")
    if not isinstance(window, dict):
        errors.append(f"{rule_id}: 'window' must be a mapping")
    else:
        for wkey in (
            "evaluation_window_seconds",
            "for_duration_seconds",
            "evaluation_interval_seconds",
            "sustained_periods",
        ):
            if not _is_pos_int(window.get(wkey)):
                errors.append(f"{rule_id}: window.{wkey} must be a positive integer")

    recovery = rule.get("recovery")
    if not isinstance(recovery, dict):
        errors.append(f"{rule_id}: 'recovery' must be a mapping")
    else:
        if recovery.get("operator") not in ALLOWED_OPERATORS:
            errors.append(f"{rule_id}: recovery.operator must be one of {sorted(ALLOWED_OPERATORS)}")
        if not _is_number(recovery.get("recovery_threshold")):
            errors.append(f"{rule_id}: recovery.recovery_threshold must be a finite number")
        if not _is_pos_int(recovery.get("consecutive_ok_windows")):
            errors.append(f"{rule_id}: recovery.consecutive_ok_windows must be a positive integer")
        if not _is_nonneg_int(recovery.get("resolve_after_seconds")):
            errors.append(f"{rule_id}: recovery.resolve_after_seconds must be a non-negative integer")
        if recovery.get("emit_recovery_notice") is not True:
            errors.append(f"{rule_id}: recovery.emit_recovery_notice must be true")
        if recovery.get("auto_resolve") is not True:
            errors.append(f"{rule_id}: recovery.auto_resolve must be true")

    severity = rule.get("severity")
    if severity not in allowed_severities:
        errors.append(f"{rule_id}: severity {severity!r} not in allowed_severities")

    owner = rule.get("owner")
    if owner not in allowed_owners:
        errors.append(f"{rule_id}: owner {owner!r} not in allowed_owners")

    owner_route = rule.get("owner_route")
    if not isinstance(owner_route, str) or not owner_route:
        errors.append(f"{rule_id}: missing non-empty 'owner_route'")

    runbook = rule.get("runbook")
    if not isinstance(runbook, str) or "#" not in runbook or not runbook.strip():
        errors.append(f"{rule_id}: 'runbook' must be a non-empty link with section anchor")

    idle = rule.get("idle_source_policy")
    if not isinstance(idle, dict):
        errors.append(f"{rule_id}: 'idle_source_policy' must be a mapping")
    else:
        if idle.get("page_on_idle") is not False:
            errors.append(f"{rule_id}: idle_source_policy.page_on_idle must be false")
        if idle.get("suppress_when_source_idle") is not True:
            errors.append(f"{rule_id}: idle_source_policy.suppress_when_source_idle must be true")

    nodata = rule.get("no_data_policy")
    if not isinstance(nodata, dict):
        errors.append(f"{rule_id}: 'no_data_policy' must be a mapping")
    else:
        if nodata.get("never_coerce_missing_to_zero") is not True:
            errors.append(f"{rule_id}: no_data_policy.never_coerce_missing_to_zero must be true")
        if nodata.get("treat_missing_as_healthy") is not False:
            errors.append(f"{rule_id}: no_data_policy.treat_missing_as_healthy must be false")
        if not _is_pos_int(nodata.get("staleness_ttl_seconds")):
            errors.append(f"{rule_id}: no_data_policy.staleness_ttl_seconds must be a positive integer")
        if nodata.get("no_data_state") != "missing_or_stale":
            errors.append(f"{rule_id}: no_data_policy.no_data_state must be 'missing_or_stale'")

    allowed_labels = rule.get("allowed_labels")
    if not isinstance(allowed_labels, list) or not allowed_labels:
        errors.append(f"{rule_id}: allowed_labels must be a non-empty list")
        allowed_label_set: set[str] = set()
    else:
        allowed_label_set = set(allowed_labels)
        for lk in allowed_labels:
            if lk in forbidden_keys:
                errors.append(f"{rule_id}: forbidden label key {lk!r} in allowed_labels")
            if lk not in allowlist:
                errors.append(f"{rule_id}: allowed_label {lk!r} missing from label_allowlist")

    dedup = rule.get("deduplication")
    if not isinstance(dedup, dict):
        errors.append(f"{rule_id}: 'deduplication' must be a mapping")
    else:
        key_labels = dedup.get("incident_key_labels")
        if not isinstance(key_labels, list) or not key_labels:
            errors.append(f"{rule_id}: deduplication.incident_key_labels must be non-empty")
        elif not set(key_labels).issubset(allowed_label_set):
            errors.append(f"{rule_id}: deduplication.incident_key_labels must be a subset of allowed_labels")
        if dedup.get("suppress_duplicate_pages") is not True:
            errors.append(f"{rule_id}: deduplication.suppress_duplicate_pages must be true")

    tmpl = rule.get("notification_template")
    if not isinstance(tmpl, dict):
        errors.append(f"{rule_id}: 'notification_template' must be a mapping")
    else:
        if tmpl.get("include_tenant_or_device_data") is not False:
            errors.append(f"{rule_id}: notification_template.include_tenant_or_device_data must be false")
        for field_name in ("summary", "description"):
            val = tmpl.get(field_name)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{rule_id}: notification_template.{field_name} must be non-empty string")
                continue
            lower_val = val.lower()
            for tok in FORBIDDEN_TEMPLATE_TOKENS:
                if tok in lower_val:
                    errors.append(f"{rule_id}: notification_template.{field_name} references forbidden token {tok!r}")
            for pname, rx in compiled_patterns:
                if rx.search(val):
                    errors.append(f"{rule_id}: notification_template.{field_name} matches forbidden pattern {pname!r}")

    return errors


def validate_alerts_contract(config: dict[str, Any]) -> list[str]:
    """Validate structural, routing, privacy, recovery, and no-data invariants."""
    errors: list[str] = []
    required_top = (
        "schema_version",
        "contract_id",
        "work_item",
        "issue_number",
        "parent_issue",
        "synthetic_only",
        "operational_approval_granted",
        "three_collections_policy",
        "passive_discovery_policy",
        "notification_privacy_policy",
        "rules",
    )
    for key in required_top:
        if key not in config:
            errors.append(f"missing required top-level key {key!r}")
    if errors:
        return errors

    if config.get("synthetic_only") is not True:
        errors.append("synthetic_only must be true")
    if config.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted must be false")

    tcp = config["three_collections_policy"]
    if not isinstance(tcp, dict):
        errors.append("three_collections_policy must be a mapping")
    else:
        if tuple(tcp.get("independent_schemas", ())) != THREE_COLLECTIONS:
            errors.append("three_collections_policy.independent_schemas must equal user_data/hardware_catalog/software_catalog")
        if tcp.get("unit_records_collection") != "user_data":
            errors.append("unit_records_collection must be 'user_data'")
        if tcp.get("export_unit_identifiers_to_notifications") is not False:
            errors.append("export_unit_identifiers_to_notifications must be false")
        if tcp.get("preserve_source_payload_lineage") is not True:
            errors.append("preserve_source_payload_lineage must be true")
        if tcp.get("keep_unverified_fields_explicit") is not True:
            errors.append("keep_unverified_fields_explicit must be true")

    pdp = config["passive_discovery_policy"]
    if not isinstance(pdp, dict):
        errors.append("passive_discovery_policy must be a mapping")
    else:
        if pdp.get("passive_discovery_only") is not True:
            errors.append("passive_discovery_only must be true")
        if pdp.get("compute_opt_in_required") is not True:
            errors.append("compute_opt_in_required must be true")
        if pdp.get("compute_execution_controls_present") is not False:
            errors.append("compute_execution_controls_present must be false")

    npp = config["notification_privacy_policy"]
    if not isinstance(npp, dict):
        errors.append("notification_privacy_policy must be a mapping")
        return errors

    if npp.get("allow_tenant_or_device_data") is not False:
        errors.append("notification_privacy_policy.allow_tenant_or_device_data must be false")
    if npp.get("fail_closed_scrubbing") is not True:
        errors.append("notification_privacy_policy.fail_closed_scrubbing must be true")

    allowed_severities_raw = npp.get("allowed_severities", [])
    allowed_owners_raw = npp.get("allowed_owners", [])
    allowed_severities = set(allowed_severities_raw) if isinstance(allowed_severities_raw, list) else set()
    allowed_owners = set(allowed_owners_raw) if isinstance(allowed_owners_raw, list) else set()
    if not allowed_severities:
        errors.append("notification_privacy_policy.allowed_severities must be non-empty")
    if not allowed_owners:
        errors.append("notification_privacy_policy.allowed_owners must be non-empty")

    forbidden_keys_raw = npp.get("forbidden_notification_keys", [])
    if not isinstance(forbidden_keys_raw, list) or not all(isinstance(x, str) for x in forbidden_keys_raw):
        errors.append("forbidden_notification_keys must be a list of strings")
        forbidden_keys: set[str] = set()
    else:
        forbidden_keys = set(forbidden_keys_raw)
        missing_essential = sorted(ESSENTIAL_FORBIDDEN_KEYS - forbidden_keys)
        if missing_essential:
            errors.append(f"forbidden_notification_keys missing required keys: {missing_essential}")

    patterns_raw = npp.get("forbidden_value_patterns", {})
    compiled_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    if not isinstance(patterns_raw, dict) or not patterns_raw:
        errors.append("forbidden_value_patterns must be a non-empty mapping")
    else:
        bad_pattern = False
        for pname, pat in patterns_raw.items():
            if not isinstance(pat, str):
                errors.append(f"forbidden_value_patterns[{pname!r}] must be a string")
                bad_pattern = True
                continue
            try:
                re.compile(pat)
            except re.error as exc:
                errors.append(f"forbidden_value_patterns[{pname!r}] invalid regex: {exc}")
                bad_pattern = True
        if not bad_pattern:
            compiled_patterns = _compile_patterns(patterns_raw)

    allowlist = npp.get("label_allowlist", {})
    if not isinstance(allowlist, dict) or not allowlist:
        errors.append("label_allowlist must be a non-empty mapping")
        allowlist = {}
    else:
        for lk, lvals in allowlist.items():
            if lk in forbidden_keys:
                errors.append(f"label_allowlist cannot contain forbidden key {lk!r}")
            if not isinstance(lvals, list) or not lvals or not all(isinstance(v, str) and v for v in lvals):
                errors.append(f"label_allowlist[{lk!r}] must be a non-empty list of strings")

    rules = config["rules"]
    if not isinstance(rules, list) or not rules:
        errors.append("rules must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    seen_signals: set[str] = set()
    for rule in rules:
        if isinstance(rule, dict) and isinstance(rule.get("signal_type"), str):
            seen_signals.add(rule["signal_type"])
        errors.extend(
            _validate_rule(
                rule,
                seen_ids=seen_ids,
                allowed_severities=allowed_severities,
                allowed_owners=allowed_owners,
                forbidden_keys=forbidden_keys,
                allowlist=allowlist,
                compiled_patterns=compiled_patterns,
            )
        )

    missing_signals = sorted(REQUIRED_SIGNAL_TYPES - seen_signals)
    if missing_signals:
        errors.append(f"rules missing required signal types: {missing_signals}")

    return errors


def validate_runbook_links(config: dict[str, Any], repo_root: Path = REPO_ROOT) -> list[str]:
    """Verify every rule's runbook path and markdown anchor resolve inside the repo."""
    errors: list[str] = []
    for rule in config.get("rules", []):
        rule_id = rule.get("rule_id", "<unknown>")
        runbook = rule.get("runbook", "")
        if "#" not in runbook:
            errors.append(f"{rule_id}: runbook {runbook!r} missing #anchor")
            continue
        rel_path, anchor = runbook.split("#", 1)
        doc_path = repo_root / rel_path
        if not doc_path.is_file():
            errors.append(f"{rule_id}: runbook file {rel_path!r} does not exist")
            continue
        doc_text = doc_path.read_text(encoding="utf-8")
        if f"{{#{anchor}}}" not in doc_text:
            errors.append(f"{rule_id}: runbook anchor {{#{anchor}}} missing from {rel_path}")
    return errors


# ---------------------------------------------------------------------------
# Notification privacy validator
# ---------------------------------------------------------------------------


def _scan_object_for_privacy(
    obj: Any,
    *,
    path: str,
    forbidden_keys: frozenset[str],
    compiled_patterns: tuple[tuple[str, re.Pattern[str]], ...],
    findings: list[str],
) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            key_lower = key_str.lower()
            if key_lower in forbidden_keys:
                findings.append(f"{path}.{key_str}: forbidden identifier key {key_str!r}")
            _scan_object_for_privacy(
                v,
                path=f"{path}.{key_str}",
                forbidden_keys=forbidden_keys,
                compiled_patterns=compiled_patterns,
                findings=findings,
            )
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_object_for_privacy(
                item,
                path=f"{path}[{idx}]",
                forbidden_keys=forbidden_keys,
                compiled_patterns=compiled_patterns,
                findings=findings,
            )
    elif isinstance(obj, str):
        for pname, rx in compiled_patterns:
            if rx.search(obj):
                findings.append(f"{path}: value matched forbidden pattern {pname!r}")


def validate_notification_payload(
    notification: dict[str, Any],
    config: dict[str, Any],
    *,
    rule: dict[str, Any] | None = None,
) -> list[str]:
    """Validate a candidate shared notification for zero tenant/device/secret leaks."""
    npp = config["notification_privacy_policy"]
    forbidden_keys = frozenset(k.lower() for k in npp["forbidden_notification_keys"])
    compiled_patterns = _compile_patterns(npp["forbidden_value_patterns"])
    allowlist = npp["label_allowlist"]

    findings: list[str] = []
    _scan_object_for_privacy(
        notification,
        path="notification",
        forbidden_keys=forbidden_keys,
        compiled_patterns=compiled_patterns,
        findings=findings,
    )

    labels = notification.get("labels", {})
    if not isinstance(labels, dict):
        findings.append("notification.labels must be a mapping")
    else:
        allowed_for_rule = set(rule["allowed_labels"]) if rule is not None else set(allowlist.keys())
        for lk, lv in labels.items():
            if lk not in allowed_for_rule:
                findings.append(f"notification.labels.{lk}: label key outside rule allowed_labels")
            elif lk not in allowlist or lv not in allowlist[lk]:
                findings.append(f"notification.labels.{lk}: value {lv!r} outside bounded allowlist")

    max_summary = int(npp.get("max_summary_length", 160))
    max_desc = int(npp.get("max_description_length", 320))
    summary = notification.get("summary", "")
    desc = notification.get("description", "")
    if not isinstance(summary, str) or not summary.strip():
        findings.append("notification.summary must be a non-empty string")
    elif len(summary) > max_summary:
        findings.append(f"notification.summary exceeds max length {max_summary}")
    if not isinstance(desc, str) or not desc.strip():
        findings.append("notification.description must be a non-empty string")
    elif len(desc) > max_desc:
        findings.append(f"notification.description exceeds max length {max_desc}")

    if not notification.get("owner"):
        findings.append("notification.owner is required")
    if not notification.get("runbook"):
        findings.append("notification.runbook is required")

    return findings


# ---------------------------------------------------------------------------
# Offline rules evaluator, deduplication, recovery, and mock sink
# ---------------------------------------------------------------------------


def _compare_metric(value: float, operator: str, threshold: float) -> bool:
    if operator == "gt":
        return value > threshold
    if operator == "gte":
        return value >= threshold
    if operator == "lt":
        return value < threshold
    if operator == "lte":
        return value <= threshold
    if operator == "eq":
        return value == threshold
    raise AlertsContractError(f"Unsupported comparison operator {operator!r}")


def _canonical_labels(labels: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    return tuple((str(k), str(labels[k])) for k in sorted(labels))


def _derive_incident_id(rule_id: str, dedup_labels: tuple[tuple[str, str], ...]) -> str:
    joined = "&".join(f"{k}={v}" for k, v in dedup_labels)
    digest = hashlib.sha256(f"{rule_id}|{joined}".encode("utf-8")).hexdigest()[:16]
    return f"inc-{digest}"


@dataclass
class SeriesAlertState:
    """Mutable evaluation state for one `(rule_id, canonical_labels)` series."""

    rule_id: str
    labels: tuple[tuple[str, str], ...]
    incident_id: str
    state: str = "normal"  # normal | pending | firing | resolved | idle_suppressed | no_data
    breach_streak: int = 0
    ok_streak: int = 0
    first_breach_at: float | None = None
    last_seen_at: float | None = None
    last_value: float | None = None
    active_incident: bool = False
    occurrence_count: int = 0
    pages_emitted: int = 0
    duplicates_suppressed: int = 0
    recoveries_emitted: int = 0


@dataclass
class MockNotificationSink:
    """In-memory mock sink recording emitted pages, duplicates, and recoveries."""

    emitted: list[dict[str, Any]] = field(default_factory=list)
    suppressed_duplicates: list[dict[str, Any]] = field(default_factory=list)
    blocked_violations: list[dict[str, Any]] = field(default_factory=list)

    def pages(self, incident_id: str | None = None) -> list[dict[str, Any]]:
        return [
            e for e in self.emitted
            if e["event_type"] == "page"
            and (incident_id is None or e["incident_id"] == incident_id)
        ]

    def recoveries(self, incident_id: str | None = None) -> list[dict[str, Any]]:
        return [
            e for e in self.emitted
            if e["event_type"] == "recovery"
            and (incident_id is None or e["incident_id"] == incident_id)
        ]


class AlertRulesEvaluator:
    """Deterministic offline evaluator for `ops/observability/alerts.yaml`."""

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        *,
        sink: MockNotificationSink | None = None,
    ) -> None:
        self.config = config if config is not None else load_alerts_config()
        errors = validate_alerts_contract(self.config)
        if errors:
            raise AlertsContractError("; ".join(errors))

        self.rules: dict[str, dict[str, Any]] = {
            r["rule_id"]: r for r in self.config["rules"]
        }
        npp = self.config["notification_privacy_policy"]
        self.forbidden_keys: frozenset[str] = frozenset(
            k.lower() for k in npp["forbidden_notification_keys"]
        )
        self.allowlist: dict[str, tuple[str, ...]] = {
            k: tuple(v) for k, v in npp["label_allowlist"].items()
        }
        self.compiled_patterns: tuple[tuple[str, re.Pattern[str]], ...] = _compile_patterns(
            npp["forbidden_value_patterns"]
        )
        self.sink = sink if sink is not None else MockNotificationSink()
        self.series_states: dict[tuple[str, tuple[tuple[str, str], ...]], SeriesAlertState] = {}

    def _validate_sample_labels(
        self, rule: dict[str, Any], raw_labels: Any
    ) -> tuple[tuple[str, str], ...]:
        rule_id = rule["rule_id"]
        if not isinstance(raw_labels, dict):
            raise AlertPrivacyError(f"{rule_id}: sample labels must be a dictionary")

        allowed = set(rule["allowed_labels"])
        for k, v in raw_labels.items():
            if str(k).lower() in self.forbidden_keys:
                raise AlertPrivacyError(
                    f"{rule_id}: forbidden identifier label {k!r} rejected fail-closed"
                )
            if k not in allowed:
                raise AlertPrivacyError(
                    f"{rule_id}: unapproved label {k!r}; allowed={sorted(allowed)}"
                )
            if not isinstance(v, str) or not v:
                raise AlertPrivacyError(f"{rule_id}: label {k!r} must be a non-empty string")
            for pname, rx in self.compiled_patterns:
                if rx.search(v):
                    raise AlertPrivacyError(
                        f"{rule_id}: label {k!r} matched forbidden pattern {pname!r}"
                    )
            if v not in self.allowlist[k]:
                raise AlertPrivacyError(
                    f"{rule_id}: label {k}={v!r} is outside bounded allowlist"
                )

        dedup_keys = rule["deduplication"]["incident_key_labels"]
        missing_dedup = [k for k in dedup_keys if k not in raw_labels]
        if missing_dedup:
            raise AlertsContractError(
                f"{rule_id}: sample missing required deduplication labels {missing_dedup}"
            )
        return _canonical_labels(raw_labels)

    def _build_notification(
        self,
        rule: dict[str, Any],
        state: SeriesAlertState,
        *,
        event_type: str,
        timestamp: float,
        value: float | None,
        extra_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        labels_dict = dict(state.labels)
        tmpl = rule["notification_template"]
        fmt_ctx = {
            "component": labels_dict.get("component", "unknown"),
            "stage": labels_dict.get("stage", "all"),
            "source_namespace": labels_dict.get("source_namespace", "all"),
            "queue_name": labels_dict.get("queue_name", "all"),
            "export_boundary": labels_dict.get("export_boundary", "all"),
            "backup_tier": labels_dict.get("backup_tier", "all"),
        }
        summary_body = tmpl["summary"].format(**fmt_ctx)
        prefix = "[RECOVERY] " if event_type == "recovery" else ""
        max_sum = int(self.config["notification_privacy_policy"].get("max_summary_length", 160))
        summary = f"{prefix}{summary_body}"[:max_sum]

        payload: dict[str, Any] = {
            "event_type": event_type,
            "incident_id": state.incident_id,
            "rule_id": rule["rule_id"],
            "category": rule["category"],
            "signal_type": rule["signal_type"],
            "severity": rule["severity"],
            "owner": rule["owner"],
            "owner_route": rule["owner_route"],
            "runbook": rule["runbook"],
            "labels": labels_dict,
            "summary": summary,
            "description": tmpl["description"],
            "timestamp": float(timestamp),
            "observed_value": value,
            "occurrence_count": state.occurrence_count,
        }
        if extra_context:
            payload["extra_context"] = extra_context
        return payload

    def _emit_checked(
        self,
        rule: dict[str, Any],
        notification: dict[str, Any],
    ) -> None:
        violations = validate_notification_payload(notification, self.config, rule=rule)
        if violations:
            self.sink.blocked_violations.append(
                {
                    "rule_id": rule["rule_id"],
                    "incident_id": notification.get("incident_id"),
                    "violations": violations,
                }
            )
            raise AlertPrivacyError("; ".join(violations))
        self.sink.emitted.append(notification)

    def _get_or_create_state(
        self, rule: dict[str, Any], label_tuple: tuple[tuple[str, str], ...]
    ) -> SeriesAlertState:
        rule_id = rule["rule_id"]
        key = (rule_id, label_tuple)
        if key not in self.series_states:
            label_dict = dict(label_tuple)
            dedup_tuple = tuple(
                (k, label_dict[k]) for k in sorted(rule["deduplication"]["incident_key_labels"])
            )
            self.series_states[key] = SeriesAlertState(
                rule_id=rule_id,
                labels=label_tuple,
                incident_id=_derive_incident_id(rule_id, dedup_tuple),
            )
        return self.series_states[key]

    def evaluate_sample(self, sample: dict[str, Any]) -> dict[str, Any]:
        """Evaluate a single synthetic metric sample against its rule."""
        if not isinstance(sample, dict):
            raise AlertsContractError("sample must be a mapping")
        rule_id = sample.get("rule_id")
        if rule_id not in self.rules:
            raise AlertsContractError(f"Unknown rule_id {rule_id!r}")
        rule = self.rules[rule_id]

        # Reject extra forbidden keys directly on sample payload too if someone tries to inject
        extra_meta = sample.get("notification_metadata")
        if isinstance(extra_meta, dict):
            probe = {
                "event_type": "page",
                "incident_id": "inc-probe",
                "owner": rule["owner"],
                "runbook": rule["runbook"],
                "labels": {},
                "summary": "probe",
                "description": "probe",
                "extra_context": extra_meta,
            }
            violations = validate_notification_payload(probe, self.config, rule=rule)
            if violations:
                self.sink.blocked_violations.append(
                    {"rule_id": rule_id, "violations": violations}
                )
                raise AlertPrivacyError("; ".join(violations))

        label_tuple = self._validate_sample_labels(rule, sample.get("labels", {}))
        state = self._get_or_create_state(rule, label_tuple)

        ts = sample.get("timestamp")
        if not _is_number(ts):
            raise AlertsContractError(f"{rule_id}: sample.timestamp must be a finite number")
        timestamp = float(ts)

        raw_val = sample.get("value")
        is_missing = bool(sample.get("is_missing", False)) or raw_val is None or sample.get("source_state") == "missing"

        # 1. Missing / no-data check BEFORE idle or recovery checks:
        #    Never coerce missing to 0 and never return healthy=True on missing data.
        if is_missing:
            state.state = "no_data"
            state.breach_streak = 0
            state.ok_streak = 0
            state.first_breach_at = None
            return {
                "rule_id": rule_id,
                "incident_id": state.incident_id,
                "state": "no_data",
                "no_data_state": rule["no_data_policy"]["no_data_state"],
                "healthy": False,
                "paged": False,
                "active_incident": state.active_incident,
                "owner": rule["owner"],
                "timestamp": timestamp,
            }

        if not _is_number(raw_val):
            raise AlertsContractError(f"{rule_id}: sample.value must be a finite number or None")
        value = float(raw_val)
        state.last_seen_at = timestamp
        state.last_value = value

        # 2. Idle source suppression: an idle or below-min-activity source never pages.
        active_events = sample.get("active_events", rule["threshold"]["min_active_events"])
        if not _is_nonneg_int(active_events):
            raise AlertsContractError(f"{rule_id}: active_events must be a non-negative integer")
        source_state = sample.get("source_state", "active")
        min_active = int(rule["threshold"]["min_active_events"])
        is_idle = (
            source_state == "idle"
            or (min_active > 0 and active_events < min_active)
        )
        if is_idle and rule["idle_source_policy"]["suppress_when_source_idle"]:
            # If an incident was already active and traffic went idle cleanly without breach,
            # check recovery below only if value is within recovery threshold; otherwise suppress paging.
            if not state.active_incident:
                state.state = "idle_suppressed"
                state.breach_streak = 0
                state.first_breach_at = None
                return {
                    "rule_id": rule_id,
                    "incident_id": state.incident_id,
                    "state": "idle_suppressed",
                    "healthy": True,
                    "paged": False,
                    "active_incident": False,
                    "owner": rule["owner"],
                    "timestamp": timestamp,
                }

        # 3. Evaluate threshold breach vs recovery
        thresh = rule["threshold"]
        breached = _compare_metric(value, thresh["operator"], float(thresh["value"]))
        if breached and not is_idle:
            state.ok_streak = 0
            state.breach_streak += 1
            if state.first_breach_at is None:
                state.first_breach_at = timestamp

            sustained_periods = int(rule["window"]["sustained_periods"])
            if state.breach_streak < sustained_periods:
                state.state = "pending"
                return {
                    "rule_id": rule_id,
                    "incident_id": state.incident_id,
                    "state": "pending",
                    "healthy": False,
                    "paged": False,
                    "active_incident": False,
                    "breach_streak": state.breach_streak,
                    "sustained_periods": sustained_periods,
                    "owner": rule["owner"],
                    "timestamp": timestamp,
                }

            # Sustained breach -> firing
            state.state = "firing"
            state.occurrence_count += 1
            if not state.active_incident:
                state.active_incident = True
                state.pages_emitted += 1
                notif = self._build_notification(
                    rule, state, event_type="page", timestamp=timestamp, value=value
                )
                self._emit_checked(rule, notif)
                return {
                    "rule_id": rule_id,
                    "incident_id": state.incident_id,
                    "state": "firing",
                    "healthy": False,
                    "paged": True,
                    "deduplicated": False,
                    "active_incident": True,
                    "occurrence_count": state.occurrence_count,
                    "owner": rule["owner"],
                    "owner_route": rule["owner_route"],
                    "runbook": rule["runbook"],
                    "severity": rule["severity"],
                    "timestamp": timestamp,
                }

            # Already active -> deduplicate!
            state.duplicates_suppressed += 1
            self.sink.suppressed_duplicates.append(
                {
                    "rule_id": rule_id,
                    "incident_id": state.incident_id,
                    "timestamp": timestamp,
                    "occurrence_count": state.occurrence_count,
                }
            )
            return {
                "rule_id": rule_id,
                "incident_id": state.incident_id,
                "state": "firing",
                "healthy": False,
                "paged": False,
                "deduplicated": True,
                "active_incident": True,
                "occurrence_count": state.occurrence_count,
                "owner": rule["owner"],
                "timestamp": timestamp,
            }

        # Not breached (or recovered)
        state.breach_streak = 0
        state.first_breach_at = None

        if state.active_incident:
            rec = rule["recovery"]
            within_recovery = _compare_metric(
                value, rec["operator"], float(rec["recovery_threshold"])
            )
            if within_recovery:
                state.ok_streak += 1
                if state.ok_streak >= int(rec["consecutive_ok_windows"]):
                    state.active_incident = False
                    state.state = "resolved"
                    state.recoveries_emitted += 1
                    state.ok_streak = 0
                    if rec["emit_recovery_notice"]:
                        notif = self._build_notification(
                            rule, state, event_type="recovery", timestamp=timestamp, value=value
                        )
                        self._emit_checked(rule, notif)
                    return {
                        "rule_id": rule_id,
                        "incident_id": state.incident_id,
                        "state": "resolved",
                        "healthy": True,
                        "paged": False,
                        "recovery_emitted": True,
                        "active_incident": False,
                        "owner": rule["owner"],
                        "timestamp": timestamp,
                    }
            else:
                state.ok_streak = 0

            # Still awaiting consecutive ok windows or hysteresis recovery threshold
            return {
                "rule_id": rule_id,
                "incident_id": state.incident_id,
                "state": "firing",
                "healthy": False,
                "paged": False,
                "recovery_pending": True,
                "ok_streak": state.ok_streak,
                "active_incident": True,
                "owner": rule["owner"],
                "timestamp": timestamp,
            }

        state.state = "normal"
        return {
            "rule_id": rule_id,
            "incident_id": state.incident_id,
            "state": "normal",
            "healthy": True,
            "paged": False,
            "active_incident": False,
            "owner": rule["owner"],
            "timestamp": timestamp,
        }

    def check_staleness(
        self,
        rule_id: str,
        labels: dict[str, Any],
        *,
        now_timestamp: float,
    ) -> dict[str, Any]:
        """Check whether a series is missing or stale relative to `now_timestamp`."""
        if rule_id not in self.rules:
            raise AlertsContractError(f"Unknown rule_id {rule_id!r}")
        rule = self.rules[rule_id]
        label_tuple = self._validate_sample_labels(rule, labels)
        key = (rule_id, label_tuple)
        ttl = float(rule["no_data_policy"]["staleness_ttl_seconds"])
        state = self.series_states.get(key)
        if state is None or state.last_seen_at is None:
            return {
                "rule_id": rule_id,
                "state": "no_data",
                "reason": "missing_never_seen",
                "healthy": False,
                "no_data_state": rule["no_data_policy"]["no_data_state"],
            }
        age = float(now_timestamp) - state.last_seen_at
        if age > ttl:
            state.state = "no_data"
            return {
                "rule_id": rule_id,
                "incident_id": state.incident_id,
                "state": "no_data",
                "reason": "stale_beyond_ttl",
                "age_seconds": age,
                "staleness_ttl_seconds": ttl,
                "healthy": False,
                "no_data_state": rule["no_data_policy"]["no_data_state"],
            }
        return {
            "rule_id": rule_id,
            "incident_id": state.incident_id,
            "state": state.state,
            "healthy": not state.active_incident and state.state in {"normal", "resolved", "idle_suppressed"},
            "age_seconds": age,
        }

    def evaluate_series(self, samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Evaluate an ordered sequence of synthetic samples."""
        return [self.evaluate_sample(sample) for sample in samples]


# ---------------------------------------------------------------------------
# Offline fixture runner and CLI
# ---------------------------------------------------------------------------


def run_fixture_suite(
    fixture_path: Path | str = DEFAULT_FIXTURE_PATH,
    alerts_path: Path | str = DEFAULT_ALERTS_PATH,
) -> dict[str, Any]:
    """Run all synthetic scenarios and negative controls from the fixture JSON."""
    config = load_alerts_config(alerts_path)
    fixture = json.loads(Path(fixture_path).read_text(encoding="utf-8"))

    failures: list[str] = []
    scenario_results: list[dict[str, Any]] = []

    for scenario in fixture.get("scenarios", []):
        sid = scenario["scenario_id"]
        sink = MockNotificationSink()
        evaluator = AlertRulesEvaluator(config, sink=sink)
        outcomes = evaluator.evaluate_series(scenario["samples"])

        staleness_res = None
        if "staleness_check" in scenario:
            sc = scenario["staleness_check"]
            staleness_res = evaluator.check_staleness(
                sc["rule_id"],
                sc["labels"],
                now_timestamp=float(sc["now_timestamp"]),
            )

        expected = scenario["expected"]
        actual_pages = len(sink.pages())
        actual_recoveries = len(sink.recoveries())
        actual_suppressed = len(sink.suppressed_duplicates)
        unique_incidents = sorted({e["incident_id"] for e in sink.emitted})
        last_outcome = outcomes[-1] if outcomes else {}

        if actual_pages != expected["pages_emitted"]:
            failures.append(f"{sid}: expected pages_emitted={expected['pages_emitted']}, got {actual_pages}")
        if actual_recoveries != expected["recoveries_emitted"]:
            failures.append(f"{sid}: expected recoveries_emitted={expected['recoveries_emitted']}, got {actual_recoveries}")
        if "duplicates_suppressed" in expected and actual_suppressed != expected["duplicates_suppressed"]:
            failures.append(
                f"{sid}: expected duplicates_suppressed={expected['duplicates_suppressed']}, got {actual_suppressed}"
            )
        if "unique_incident_count" in expected and len(unique_incidents) != expected["unique_incident_count"]:
            failures.append(
                f"{sid}: expected unique_incident_count={expected['unique_incident_count']}, got {len(unique_incidents)}"
            )
        if "final_state" in expected and last_outcome.get("state") != expected["final_state"]:
            failures.append(f"{sid}: expected final_state={expected['final_state']!r}, got {last_outcome.get('state')!r}")
        if "final_healthy" in expected and last_outcome.get("healthy") is not expected["final_healthy"]:
            failures.append(f"{sid}: expected final_healthy={expected['final_healthy']}, got {last_outcome.get('healthy')}")
        if "expected_owner" in expected:
            owners = {e["owner"] for e in sink.pages()}
            if owners != {expected["expected_owner"]}:
                failures.append(f"{sid}: expected owner {expected['expected_owner']!r}, got {owners}")
        if staleness_res is not None and "staleness_expected_healthy" in expected:
            if staleness_res["healthy"] is not expected["staleness_expected_healthy"]:
                failures.append(
                    f"{sid}: expected staleness healthy={expected['staleness_expected_healthy']}, got {staleness_res['healthy']}"
                )

        # Every emitted notification must pass privacy validation
        for note in sink.emitted:
            p_errs = validate_notification_payload(note, config, rule=evaluator.rules[note["rule_id"]])
            if p_errs:
                failures.append(f"{sid}: emitted notification failed privacy check: {p_errs}")

        scenario_results.append(
            {
                "scenario_id": sid,
                "pages_emitted": actual_pages,
                "recoveries_emitted": actual_recoveries,
                "duplicates_suppressed": actual_suppressed,
                "unique_incidents": unique_incidents,
                "final_state": last_outcome.get("state"),
                "final_healthy": last_outcome.get("healthy"),
            }
        )

    neg_results: list[dict[str, Any]] = []
    for neg in fixture.get("negative_controls", []):
        nid = neg["control_id"]
        kind = neg["kind"]
        blocked = False
        detail = ""
        if kind == "forbidden_label_in_sample":
            evaluator = AlertRulesEvaluator(config)
            try:
                evaluator.evaluate_sample(neg["sample"])
            except AlertPrivacyError as exc:
                blocked = True
                detail = str(exc)
        elif kind == "forbidden_notification_payload":
            errs = validate_notification_payload(neg["notification"], config)
            blocked = len(errs) > 0
            detail = "; ".join(errs)
        elif kind == "invalid_rule_contract":
            mutated = json.loads(json.dumps(config))
            mutated["rules"][0].pop(neg["drop_field"], None)
            errs = validate_alerts_contract(mutated)
            blocked = len(errs) > 0
            detail = "; ".join(errs)
        else:
            failures.append(f"{nid}: unknown negative control kind {kind!r}")

        if not blocked:
            failures.append(f"{nid}: negative control was NOT blocked fail-closed")
        neg_results.append({"control_id": nid, "blocked": blocked, "detail": detail})

    return {
        "work_item": config["work_item"],
        "issue_number": config["issue_number"],
        "rule_count": len(config["rules"]),
        "scenario_count": len(scenario_results),
        "negative_control_count": len(neg_results),
        "scenarios": scenario_results,
        "negative_controls": neg_results,
        "passed": len(failures) == 0,
        "failures": failures,
    }


def main() -> int:
    summary = run_fixture_suite()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
