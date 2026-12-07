"""Low-cardinality operations metrics registry, bounded emitter, missingness tracker,
and cardinality/exposition verifier (UAD-E17-WP14-T01 #1291, ST01 #1314).

Python 3.12+ standard library only, 100% offline, synthetic fixtures only.

Key invariants:
- Counts ingestion outcomes, source capability categories, queue depth, and
  stage latencies using strictly bounded closed-set labels.
- Refuses tenant, device, serial, receipt, and user identifiers fail-closed.
- Caps active series count per metric family (`series_cap`) and globally
  (`max_total_series`), counting refused new label sets under overflow without
  creating unbounded series.
- Distinguishes numerical zero (`observed_zero`) from missing/unreported
  (`missing_never_seen`) and stale/lost (`lost_stale`) series; never coerces
  missingness to numerical zero.
"""
from __future__ import annotations

from collections import defaultdict
import json
import math
from pathlib import Path
import re
from typing import Any

DEFAULT_REGISTRY_PATH = Path(__file__).resolve().with_name("metrics-registry.yaml")
DEFAULT_FIXTURE_PATH = Path(__file__).resolve().with_name(
    "e17-wp14-low-cardinality-operations-metrics-fixtures.json"
)

METRIC_TYPES: frozenset[str] = frozenset({"counter", "gauge", "histogram"})
ESSENTIAL_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "serial",
        "serial_number",
        "user_id",
        "receipt_id",
        "source_record_id",
        "observation_id",
        "email",
        "ip_address",
        "hostname",
    }
)
REQUIRED_METRIC_FAMILIES: frozenset[str] = frozenset(
    {
        "uad_ops_ingestion_outcomes_total",
        "uad_ops_source_capability_total",
        "uad_ops_queue_depth",
        "uad_ops_stage_latency_seconds",
        "uad_ops_series_presence_state",
    }
)
THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)

_SAMPLE_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?(?:\d+(?:\.\d+)?(?:[eE][-+]?\d+)?|NaN|Inf))\s*$"
)
_LABEL_PAIR_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


class RegistryParseError(ValueError):
    """Raised when a YAML metrics registry document cannot be parsed safely."""


class MetricsContractError(ValueError):
    """Raised when a metric label, value, or registry contract invariant fails."""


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
    """Split flow collections by comma outside quotes and nested brackets."""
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
                    raise RegistryParseError(f"Unbalanced closing bracket in {text!r}")
            elif ch == delimiter and depth == 0:
                parts.append("".join(current).strip())
                current = []
                continue
        current.append(ch)
    if in_single or in_double or depth != 0:
        raise RegistryParseError(f"Unterminated quote or bracket in {text!r}")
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
                    raise RegistryParseError(f"Empty mapping key in {content!r}")
                return raw_key, raw_val
    raise RegistryParseError(f"Expected 'key: value' mapping entry, got {content!r}")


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
    """Parse YAML scalar, quoted string, or inline JSON-style flow value."""
    text = token.strip()
    if text == "":
        return ""
    if text.startswith('"'):
        if not text.endswith('"') or len(text) < 2:
            raise RegistryParseError(f"Unterminated double-quoted string {text!r}")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise RegistryParseError(f"Invalid double-quoted string {text!r}: {exc}") from exc
    if text.startswith("'"):
        if not text.endswith("'") or len(text) < 2:
            raise RegistryParseError(f"Unterminated single-quoted string {text!r}")
        return text[1:-1].replace("''", "'")
    if text.startswith("["):
        if not text.endswith("]"):
            raise RegistryParseError(f"Unterminated flow sequence {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar_or_flow(item) for item in _split_top_level(inner)]
    if text.startswith("{"):
        if not text.endswith("}"):
            raise RegistryParseError(f"Unterminated flow mapping {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_top_level(inner):
            k_raw, v_raw = _split_key_value(item)
            key = str(_parse_scalar_or_flow(k_raw))
            if key in result:
                raise RegistryParseError(f"Duplicate flow key {key!r}")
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
            raise RegistryParseError(f"Line {lineno}: tabs are not allowed for YAML indentation")
        stripped = _strip_inline_comment(raw_line)
        if not stripped or stripped in ("---", "..."):
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        tokens.append((lineno, indent, stripped.lstrip(" ")))
    return tokens


def _parse_block(tokens: list[tuple[int, int, str]], pos: int, expected_indent: int) -> tuple[Any, int]:
    """Parse a YAML block mapping or block sequence starting at `pos`."""
    if pos >= len(tokens):
        raise RegistryParseError("Unexpected end of YAML document")
    _, indent, content = tokens[pos]
    if indent != expected_indent:
        raise RegistryParseError(
            f"Line {tokens[pos][0]}: expected indent {expected_indent}, got {indent}"
        )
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
            raise RegistryParseError(f"Line {lineno}: unexpected indentation inside sequence")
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
            # Sequence item starts a mapping on the same line, e.g. `- name: foo`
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
                        raise RegistryParseError(f"Line {lineno}: duplicate key {tk!r} in sequence mapping")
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
            raise RegistryParseError(f"Line {lineno}: unexpected indentation inside mapping")
        if content == "-" or content.startswith("- "):
            break
        k_raw, v_raw = _split_key_value(content)
        key = str(_parse_scalar_or_flow(k_raw))
        if key in mapping:
            raise RegistryParseError(f"Line {lineno}: duplicate mapping key {key!r}")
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
            raise RegistryParseError(f"Invalid JSON-formatted YAML: {exc}") from exc
    tokens = _tokenize_yaml_lines(text)
    if not tokens:
        raise RegistryParseError("YAML document is empty")
    parsed, next_pos = _parse_block(tokens, 0, tokens[0][1])
    if next_pos != len(tokens):
        raise RegistryParseError(f"Line {tokens[next_pos][0]}: trailing unparsed content")
    return parsed


def load_metrics_registry(path: Path | str = DEFAULT_REGISTRY_PATH) -> dict[str, Any]:
    """Load and structurally validate `ops/observability/metrics-registry.yaml`."""
    raw = Path(path).read_text(encoding="utf-8")
    doc = parse_yaml_text(raw)
    if not isinstance(doc, dict):
        raise MetricsContractError("Metrics registry root must be a YAML mapping")
    errors = validate_registry_contract(doc)
    if errors:
        raise MetricsContractError("; ".join(errors))
    return doc


def validate_registry_contract(registry: dict[str, Any]) -> list[str]:
    """Validate structural, cardinality, privacy, and missingness invariants of a registry."""
    errors: list[str] = []
    required_top = (
        "schema_version",
        "contract_id",
        "work_item",
        "issue_number",
        "three_collections_policy",
        "passive_discovery_policy",
        "global_limits",
        "forbidden_label_keys",
        "forbidden_value_patterns",
        "label_allowlist",
        "metrics",
        "alerts",
    )
    for key in required_top:
        if key not in registry:
            errors.append(f"missing required top-level key {key!r}")
    if errors:
        return errors

    tcp = registry["three_collections_policy"]
    if not isinstance(tcp, dict):
        errors.append("three_collections_policy must be a mapping")
    else:
        if tuple(tcp.get("independent_schemas", ())) != THREE_COLLECTIONS:
            errors.append("three_collections_policy.independent_schemas must equal user_data/hardware_catalog/software_catalog")
        if tcp.get("unit_records_collection") != "user_data":
            errors.append("unit_records_collection must be 'user_data'")
        if tcp.get("export_unit_identifiers_to_metrics") is not False:
            errors.append("export_unit_identifiers_to_metrics must be false")
        if tcp.get("preserve_source_payload_lineage") is not True:
            errors.append("preserve_source_payload_lineage must be true")
        if tcp.get("keep_unverified_fields_explicit") is not True:
            errors.append("keep_unverified_fields_explicit must be true")

    pdp = registry["passive_discovery_policy"]
    if not isinstance(pdp, dict):
        errors.append("passive_discovery_policy must be a mapping")
    else:
        if pdp.get("passive_discovery_only") is not True:
            errors.append("passive_discovery_only must be true")
        if pdp.get("compute_opt_in_required") is not True:
            errors.append("compute_opt_in_required must be true")

    limits = registry["global_limits"]
    if not isinstance(limits, dict):
        errors.append("global_limits must be a mapping")
        max_total = 0
        max_labels = 0
    else:
        max_total = limits.get("max_total_series", 0)
        max_labels = limits.get("max_labels_per_metric", 0)
        if not isinstance(max_total, int) or max_total <= 0:
            errors.append("global_limits.max_total_series must be a positive integer")
        if not isinstance(max_labels, int) or max_labels <= 0:
            errors.append("global_limits.max_labels_per_metric must be a positive integer")
        if limits.get("allow_unknown_label_keys") is not False:
            errors.append("global_limits.allow_unknown_label_keys must be false")
        if limits.get("allow_unknown_label_values") is not False:
            errors.append("global_limits.allow_unknown_label_values must be false")
        if limits.get("reject_identifying_values") is not True:
            errors.append("global_limits.reject_identifying_values must be true")

    forbidden_keys_raw = registry["forbidden_label_keys"]
    if not isinstance(forbidden_keys_raw, list) or not all(isinstance(x, str) for x in forbidden_keys_raw):
        errors.append("forbidden_label_keys must be a list of strings")
        forbidden_keys: set[str] = set()
    else:
        forbidden_keys = set(forbidden_keys_raw)
        missing_forbidden = sorted(ESSENTIAL_FORBIDDEN_KEYS - forbidden_keys)
        if missing_forbidden:
            errors.append(f"forbidden_label_keys missing required entries: {missing_forbidden}")

    patterns = registry["forbidden_value_patterns"]
    if not isinstance(patterns, dict) or not patterns:
        errors.append("forbidden_value_patterns must be a non-empty mapping")
    else:
        for pname, pat in patterns.items():
            if not isinstance(pat, str):
                errors.append(f"forbidden_value_patterns[{pname!r}] must be a string")
                continue
            try:
                re.compile(pat)
            except re.error as exc:
                errors.append(f"forbidden_value_patterns[{pname!r}] invalid regex: {exc}")

    allowlist = registry["label_allowlist"]
    if not isinstance(allowlist, dict) or not allowlist:
        errors.append("label_allowlist must be a non-empty mapping")
        allowlist = {}
    else:
        for lkey, lvals in allowlist.items():
            if lkey in forbidden_keys:
                errors.append(f"label_allowlist cannot contain forbidden key {lkey!r}")
            if not isinstance(lvals, list) or not lvals or not all(isinstance(v, str) and v for v in lvals):
                errors.append(f"label_allowlist[{lkey!r}] must be a non-empty list of strings")

    metrics = registry["metrics"]
    if not isinstance(metrics, list) or not metrics:
        errors.append("metrics must be a non-empty list")
        metrics = []

    seen_names: set[str] = set()
    for metric in metrics:
        if not isinstance(metric, dict):
            errors.append("each metric entry must be a mapping")
            continue
        name = metric.get("name")
        if not isinstance(name, str) or not name:
            errors.append("metric missing valid string name")
            continue
        if name in seen_names:
            errors.append(f"duplicate metric name {name!r}")
        seen_names.add(name)

        mtype = metric.get("type")
        if mtype not in METRIC_TYPES:
            errors.append(f"{name}: invalid metric type {mtype!r}")

        allowed_labels = metric.get("allowed_labels")
        if not isinstance(allowed_labels, list) or not allowed_labels:
            errors.append(f"{name}: allowed_labels must be a non-empty list")
            allowed_labels = []
        else:
            if max_labels and len(allowed_labels) > max_labels:
                errors.append(f"{name}: len(allowed_labels)={len(allowed_labels)} exceeds max_labels_per_metric={max_labels}")
            for lk in allowed_labels:
                if lk in forbidden_keys:
                    errors.append(f"{name}: forbidden label key {lk!r} in allowed_labels")
                if lk not in allowlist:
                    errors.append(f"{name}: allowed_label {lk!r} missing from label_allowlist")

        cap = metric.get("series_cap")
        if not isinstance(cap, int) or cap <= 0:
            errors.append(f"{name}: series_cap must be a positive integer")
        elif max_total and cap > max_total:
            errors.append(f"{name}: series_cap={cap} exceeds max_total_series={max_total}")

        if mtype == "histogram":
            buckets = metric.get("buckets")
            if not isinstance(buckets, list) or not buckets:
                errors.append(f"{name}: histogram requires non-empty buckets")
            else:
                prev = 0.0
                for b in buckets:
                    if not isinstance(b, (int, float)) or isinstance(b, bool) or b <= prev or not math.isfinite(b):
                        errors.append(f"{name}: histogram buckets must be strictly increasing finite positive numbers")
                        break
                    prev = float(b)

        mp = metric.get("missingness_policy")
        if not isinstance(mp, dict):
            errors.append(f"{name}: missingness_policy must be a mapping")
        else:
            if mp.get("never_coerce_missing_to_zero") is not True:
                errors.append(f"{name}: missingness_policy.never_coerce_missing_to_zero must be true")
            ttl = mp.get("staleness_ttl_seconds")
            if not isinstance(ttl, (int, float)) or isinstance(ttl, bool) or ttl <= 0:
                errors.append(f"{name}: staleness_ttl_seconds must be > 0")

        baseline = metric.get("expected_baseline_series", [])
        if not isinstance(baseline, list):
            errors.append(f"{name}: expected_baseline_series must be a list")
        else:
            for entry in baseline:
                if not isinstance(entry, dict) or set(entry.keys()) != set(allowed_labels):
                    errors.append(f"{name}: baseline series {entry!r} keys must match allowed_labels {allowed_labels}")
                    continue
                for lk, lv in entry.items():
                    if lk in allowlist and lv not in allowlist[lk]:
                        errors.append(f"{name}: baseline series value {lk}={lv!r} not in allowlist")

    missing_families = sorted(REQUIRED_METRIC_FAMILIES - seen_names)
    if missing_families:
        errors.append(f"registry missing required metric families: {missing_families}")

    alerts = registry["alerts"]
    if not isinstance(alerts, list) or not alerts:
        errors.append("alerts must be a non-empty list")
    else:
        for alert in alerts:
            if not isinstance(alert, dict) or not alert.get("name"):
                errors.append("each alert must be a mapping with a name")
            elif alert.get("ignore_numerical_zero") is not True:
                errors.append(f"alert {alert.get('name')!r}: ignore_numerical_zero must be true")

    return errors


# ---------------------------------------------------------------------------
# Bounded Low-Cardinality Operations Metrics Engine
# ---------------------------------------------------------------------------


def _labels_tuple(labels: dict[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple((k, labels[k]) for k in sorted(labels))


def _format_labels(label_tuple: tuple[tuple[str, str], ...]) -> str:
    if not label_tuple:
        return ""
    parts = []
    for k, v in label_tuple:
        escaped = v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        parts.append(f'{k}="{escaped}"')
    return "{" + ",".join(parts) + "}"


class OperationsMetricsEngine:
    """In-memory bounded-cardinality metrics engine with missingness separation."""

    def __init__(
        self,
        registry: dict[str, Any] | None = None,
        *,
        family_caps_override: dict[str, int] | None = None,
        expected_series_override: dict[str, list[dict[str, str]]] | None = None,
    ) -> None:
        self.registry = registry if registry is not None else load_metrics_registry()
        contract_errors = validate_registry_contract(self.registry)
        if contract_errors:
            raise MetricsContractError("; ".join(contract_errors))

        self.limits: dict[str, Any] = self.registry["global_limits"]
        self.forbidden_keys: frozenset[str] = frozenset(self.registry["forbidden_label_keys"])
        self.allowlist: dict[str, tuple[str, ...]] = {
            k: tuple(v) for k, v in self.registry["label_allowlist"].items()
        }
        self.forbidden_patterns: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
            (name, re.compile(pat))
            for name, pat in self.registry["forbidden_value_patterns"].items()
        )
        self.families: dict[str, dict[str, Any]] = {
            m["name"]: m for m in self.registry["metrics"]
        }
        self.family_caps: dict[str, int] = {
            name: m["series_cap"] for name, m in self.families.items()
        }
        if family_caps_override:
            for fname, cap in family_caps_override.items():
                if fname not in self.families:
                    raise MetricsContractError(f"Unknown metric family in cap override: {fname!r}")
                if not isinstance(cap, int) or cap <= 0:
                    raise MetricsContractError(f"Override cap for {fname!r} must be a positive int")
                self.family_caps[fname] = min(cap, self.families[fname]["series_cap"])

        self.expected_series: dict[str, list[tuple[tuple[str, str], ...]]] = {}
        for name, fam in self.families.items():
            raw_list = (
                expected_series_override[name]
                if expected_series_override and name in expected_series_override
                else fam.get("expected_baseline_series", [])
            )
            self.expected_series[name] = [
                self.validate_labels(name, entry) for entry in raw_list
            ]

        self.counters: dict[tuple[str, tuple[tuple[str, str], ...]], int] = {}
        self.gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self.histograms: dict[tuple[str, tuple[tuple[str, str], ...]], dict[str, Any]] = {}
        self.last_seen_at: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self.active_series_by_family: dict[str, set[tuple[tuple[str, str], ...]]] = defaultdict(set)
        self.family_overflow: dict[str, int] = defaultdict(int)
        self.forbidden_label_rejections: int = 0

    def validate_labels(
        self, family_name: str, labels: dict[str, Any]
    ) -> tuple[tuple[str, str], ...]:
        """Validate label keys and values strictly against the registry allowlist."""
        if family_name not in self.families:
            raise MetricsContractError(f"Unknown metric family {family_name!r}")
        if not isinstance(labels, dict):
            raise MetricsContractError("labels must be a dictionary")

        family = self.families[family_name]
        allowed_keys = tuple(family["allowed_labels"])
        for key in labels:
            if key in self.forbidden_keys:
                self.forbidden_label_rejections += 1
                raise MetricsContractError(
                    f"Forbidden identifier label {key!r} disallowed on {family_name}"
                )
            if key not in allowed_keys:
                self.forbidden_label_rejections += 1
                raise MetricsContractError(
                    f"Unapproved label key {key!r} for {family_name}; allowed={allowed_keys}"
                )

        missing = [k for k in allowed_keys if k not in labels]
        if missing:
            raise MetricsContractError(f"{family_name}: missing required labels {missing}")

        max_len = int(self.limits["max_label_value_length"])
        cleaned: dict[str, str] = {}
        for key in allowed_keys:
            val = labels[key]
            if not isinstance(val, str) or not val:
                raise MetricsContractError(f"{family_name}: label {key!r} must be a non-empty string")
            if len(val) > max_len:
                raise MetricsContractError(
                    f"{family_name}: label {key}={val!r} exceeds max_label_value_length={max_len}"
                )
            for pat_name, rx in self.forbidden_patterns:
                if rx.search(val):
                    self.forbidden_label_rejections += 1
                    raise MetricsContractError(
                        f"{family_name}: label {key!r} matched forbidden pattern {pat_name!r}"
                    )
            if val not in self.allowlist[key]:
                self.forbidden_label_rejections += 1
                raise MetricsContractError(
                    f"{family_name}: label {key}={val!r} is outside bounded allowlist"
                )
            cleaned[key] = val

        return _labels_tuple(cleaned)

    def total_active_series(self) -> int:
        return sum(len(s) for s in self.active_series_by_family.values())

    def family_series_count(self, family_name: str) -> int:
        return len(self.active_series_by_family.get(family_name, ()))

    def _acquire_series_slot(
        self, family_name: str, label_tuple: tuple[tuple[str, str], ...]
    ) -> bool:
        active = self.active_series_by_family[family_name]
        if label_tuple in active:
            return True
        if len(active) >= self.family_caps[family_name]:
            self.family_overflow[family_name] += 1
            return False
        if self.total_active_series() >= int(self.limits["max_total_series"]):
            self.family_overflow[family_name] += 1
            return False
        active.add(label_tuple)
        return True

    def inc_counter(
        self,
        family_name: str,
        labels: dict[str, Any],
        amount: int = 1,
        *,
        timestamp: float = 0.0,
    ) -> bool:
        if self.families.get(family_name, {}).get("type") != "counter":
            raise MetricsContractError(f"{family_name!r} is not a counter family")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount < 0:
            raise MetricsContractError(f"Counter increment must be a non-negative integer, got {amount!r}")
        label_tuple = self.validate_labels(family_name, labels)
        if not self._acquire_series_slot(family_name, label_tuple):
            return False
        key = (family_name, label_tuple)
        self.counters[key] = self.counters.get(key, 0) + amount
        self.last_seen_at[key] = float(timestamp)
        return True

    def set_gauge(
        self,
        family_name: str,
        labels: dict[str, Any],
        value: int | float,
        *,
        timestamp: float = 0.0,
    ) -> bool:
        if self.families.get(family_name, {}).get("type") != "gauge":
            raise MetricsContractError(f"{family_name!r} is not a gauge family")
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(value)
            or value < 0
        ):
            raise MetricsContractError(f"Gauge value must be a finite non-negative number, got {value!r}")
        label_tuple = self.validate_labels(family_name, labels)
        if not self._acquire_series_slot(family_name, label_tuple):
            return False
        key = (family_name, label_tuple)
        self.gauges[key] = int(value) if isinstance(value, int) else float(value)
        self.last_seen_at[key] = float(timestamp)
        return True

    def observe_histogram(
        self,
        family_name: str,
        labels: dict[str, Any],
        value: int | float,
        *,
        timestamp: float = 0.0,
    ) -> bool:
        fam = self.families.get(family_name)
        if not fam or fam.get("type") != "histogram":
            raise MetricsContractError(f"{family_name!r} is not a histogram family")
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(value)
            or value < 0
        ):
            raise MetricsContractError(f"Histogram observation must be finite and >= 0, got {value!r}")
        label_tuple = self.validate_labels(family_name, labels)
        if not self._acquire_series_slot(family_name, label_tuple):
            return False
        key = (family_name, label_tuple)
        buckets = [float(b) for b in fam["buckets"]]
        if key not in self.histograms:
            self.histograms[key] = {
                "buckets": buckets,
                "bucket_counts": [0] * (len(buckets) + 1),  # last slot is +Inf
                "sum": 0.0,
                "count": 0,
            }
        hist = self.histograms[key]
        val = float(value)
        for idx, bound in enumerate(buckets):
            if val <= bound:
                hist["bucket_counts"][idx] += 1
        hist["bucket_counts"][-1] += 1  # cumulative +Inf
        hist["sum"] += val
        hist["count"] += 1
        self.last_seen_at[key] = float(timestamp)
        return True

    # Typed convenience wrappers
    def record_ingestion_outcome(
        self,
        *,
        stage: str,
        outcome: str,
        source_namespace: str,
        amount: int = 1,
        timestamp: float = 0.0,
    ) -> bool:
        return self.inc_counter(
            "uad_ops_ingestion_outcomes_total",
            {
                "stage": stage,
                "outcome": outcome,
                "source_namespace": source_namespace,
            },
            amount=amount,
            timestamp=timestamp,
        )

    def record_source_capability(
        self,
        *,
        source_namespace: str,
        capability_category: str,
        capability_state: str,
        amount: int = 1,
        timestamp: float = 0.0,
    ) -> bool:
        return self.inc_counter(
            "uad_ops_source_capability_total",
            {
                "source_namespace": source_namespace,
                "capability_category": capability_category,
                "capability_state": capability_state,
            },
            amount=amount,
            timestamp=timestamp,
        )

    def record_queue_depth(
        self,
        *,
        queue_name: str,
        queue_state: str,
        depth: int | float,
        timestamp: float = 0.0,
    ) -> bool:
        return self.set_gauge(
            "uad_ops_queue_depth",
            {"queue_name": queue_name, "queue_state": queue_state},
            depth,
            timestamp=timestamp,
        )

    def record_stage_latency(
        self,
        *,
        stage: str,
        source_namespace: str,
        latency_seconds: float,
        timestamp: float = 0.0,
    ) -> bool:
        return self.observe_histogram(
            "uad_ops_stage_latency_seconds",
            {"stage": stage, "source_namespace": source_namespace},
            latency_seconds,
            timestamp=timestamp,
        )

    def _bounded_namespace(self, raw_namespace: Any) -> str:
        if not isinstance(raw_namespace, str) or not raw_namespace:
            return "other"
        if raw_namespace in self.allowlist["source_namespace"]:
            return raw_namespace
        for _, rx in self.forbidden_patterns:
            if rx.search(raw_namespace):
                raise MetricsContractError("Identifying pattern inside event source_namespace")
        return "other"

    def ingest_event(self, event: dict[str, Any], *, timestamp: float | None = None) -> dict[str, bool]:
        """Project a synthetic `user_data` event into bounded operations metrics.

        Unit-specific fields (`tenant_id`, `device_id`, `device_uuid`, `serial`,
        `receipt_id`) remain inside `user_data` and are stripped before metrics
        recording so tenant/device cardinality never leaks into exported series.
        """
        if not isinstance(event, dict):
            raise MetricsContractError("event must be a dictionary")

        ts = float(timestamp if timestamp is not None else event.get("timestamp", 0.0))
        if event.get("direct_labels") is not None:
            # Explicit negative-control path: caller attempted to attach raw labels directly.
            family_name = event.get("metric_family", "uad_ops_ingestion_outcomes_total")
            self.validate_labels(family_name, event["direct_labels"])

        namespace = self._bounded_namespace(event.get("source_namespace", "other"))
        recorded: dict[str, bool] = {}

        if "stage" in event and "outcome" in event:
            outcome = event["outcome"]
            if event.get("capability_category") == "compute_opt_in" and event.get("compute_opt_in") is not True:
                outcome = "denied"
            recorded["ingestion_outcome"] = self.record_ingestion_outcome(
                stage=event["stage"],
                outcome=outcome,
                source_namespace=namespace,
                amount=int(event.get("amount", 1)),
                timestamp=ts,
            )

        if "capability_category" in event and "capability_state" in event:
            cap_cat = event["capability_category"]
            cap_state = event["capability_state"]
            if cap_cat == "compute_opt_in" and event.get("compute_opt_in") is not True:
                cap_state = "denied"
            recorded["source_capability"] = self.record_source_capability(
                source_namespace=namespace,
                capability_category=cap_cat,
                capability_state=cap_state,
                amount=int(event.get("capability_amount", 1)),
                timestamp=ts,
            )

        if "queue_name" in event and "queue_state" in event and "queue_depth" in event:
            recorded["queue_depth"] = self.record_queue_depth(
                queue_name=event["queue_name"],
                queue_state=event["queue_state"],
                depth=event["queue_depth"],
                timestamp=ts,
            )

        if "stage" in event and "latency_seconds" in event and event["latency_seconds"] is not None:
            recorded["stage_latency"] = self.record_stage_latency(
                stage=event["stage"],
                source_namespace=namespace,
                latency_seconds=float(event["latency_seconds"]),
                timestamp=ts,
            )

        return recorded

    def _current_value(self, family_name: str, label_tuple: tuple[tuple[str, str], ...]) -> float | int:
        fam_type = self.families[family_name]["type"]
        key = (family_name, label_tuple)
        if fam_type == "counter":
            return self.counters[key]
        if fam_type == "gauge":
            return self.gauges[key]
        return self.histograms[key]["count"]

    def evaluate_series_states(self, now_timestamp: float = 0.0) -> dict[str, Any]:
        """Classify active and expected series, separating zeros from missing/stale series."""
        records: list[dict[str, Any]] = []
        summary_by_family: dict[str, dict[str, Any]] = {}
        alerts: list[dict[str, Any]] = []

        for family_name, fam in self.families.items():
            if family_name == "uad_ops_series_presence_state":
                continue
            ttl = float(fam["missingness_policy"]["staleness_ttl_seconds"])
            active = self.active_series_by_family.get(family_name, set())
            expected = set(self.expected_series.get(family_name, ()))
            all_series = sorted(active | expected)

            counts = {
                "present": 0,
                "observed_zero": 0,
                "missing_never_seen": 0,
                "lost_stale": 0,
                "overflow_dropped": self.family_overflow.get(family_name, 0),
            }

            for label_tuple in all_series:
                labels_dict = dict(label_tuple)
                if label_tuple not in active:
                    state = "missing_never_seen"
                    value: float | int | None = None
                    last_seen: float | None = None
                    is_zero = False
                    is_missing = True
                else:
                    last_seen = self.last_seen_at[(family_name, label_tuple)]
                    value = self._current_value(family_name, label_tuple)
                    if float(now_timestamp) - last_seen > ttl:
                        state = "lost_stale"
                        is_zero = False
                        is_missing = True
                    elif value == 0:
                        state = "observed_zero"
                        is_zero = True
                        is_missing = False
                    else:
                        state = "present"
                        is_zero = False
                        is_missing = False

                counts[state] += 1
                records.append(
                    {
                        "metric_family": family_name,
                        "type": fam["type"],
                        "labels": labels_dict,
                        "value": value,
                        "last_seen_at": last_seen,
                        "missingness_state": state,
                        "is_numerical_zero": is_zero,
                        "is_missing": is_missing,
                    }
                )
                if state == "missing_never_seen":
                    alerts.append(
                        {
                            "alert": "OperationsMetricSeriesMissingNeverSeen",
                            "severity": "warning",
                            "metric_family": family_name,
                            "labels": labels_dict,
                            "missingness_state": state,
                            "is_numerical_zero": False,
                        }
                    )
                elif state == "lost_stale":
                    alerts.append(
                        {
                            "alert": "OperationsMetricSeriesLostStale",
                            "severity": "critical",
                            "metric_family": family_name,
                            "labels": labels_dict,
                            "missingness_state": state,
                            "is_numerical_zero": False,
                        }
                    )

            overflow_count = self.family_overflow.get(family_name, 0)
            if overflow_count > 0:
                alerts.append(
                    {
                        "alert": "OperationsMetricSeriesCapOverflow",
                        "severity": "critical",
                        "metric_family": family_name,
                        "overflow_count": overflow_count,
                        "series_cap": self.family_caps[family_name],
                        "is_numerical_zero": False,
                    }
                )

            summary_by_family[family_name] = {
                "active_series_count": len(active),
                "series_cap": self.family_caps[family_name],
                "series_overflow": overflow_count,
                "states": counts,
            }

        if self.forbidden_label_rejections > 0:
            alerts.append(
                {
                    "alert": "OperationsMetricForbiddenLabelRejected",
                    "severity": "critical",
                    "forbidden_label_rejections": self.forbidden_label_rejections,
                    "is_numerical_zero": False,
                }
            )

        return {
            "now_timestamp": float(now_timestamp),
            "series": records,
            "summary_by_family": summary_by_family,
            "total_active_series": self.total_active_series(),
            "max_total_series": int(self.limits["max_total_series"]),
            "total_overflow": sum(self.family_overflow.values()),
            "forbidden_label_rejections": self.forbidden_label_rejections,
            "alerts": alerts,
        }

    def render_exposition(
        self, *, now_timestamp: float = 0.0, include_presence_metric: bool = True
    ) -> str:
        """Render Prometheus text exposition; observed zeros emit 0 while missing/stale series are omitted."""
        evaluation = self.evaluate_series_states(now_timestamp=now_timestamp)
        by_family: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in evaluation["series"]:
            if not item["is_missing"]:
                by_family[item["metric_family"]].append(item)

        lines: list[str] = []
        for family_name, fam in self.families.items():
            if family_name == "uad_ops_series_presence_state":
                continue
            lines.append(f"# HELP {family_name} {fam['help']}")
            lines.append(f"# TYPE {family_name} {fam['type']}")
            for item in by_family.get(family_name, ()):
                label_tuple = _labels_tuple(item["labels"])
                if fam["type"] in ("counter", "gauge"):
                    lbl_str = _format_labels(label_tuple)
                    lines.append(f"{family_name}{lbl_str} {item['value']}")
                else:
                    hist = self.histograms[(family_name, label_tuple)]
                    for bound, bcount in zip(hist["buckets"], hist["bucket_counts"][:-1]):
                        b_labels = _labels_tuple({**item["labels"], "le": str(bound)})
                        lines.append(f"{family_name}_bucket{_format_labels(b_labels)} {bcount}")
                    inf_labels = _labels_tuple({**item["labels"], "le": "+Inf"})
                    lines.append(
                        f"{family_name}_bucket{_format_labels(inf_labels)} {hist['bucket_counts'][-1]}"
                    )
                    lbl_str = _format_labels(label_tuple)
                    lines.append(f"{family_name}_sum{lbl_str} {round(hist['sum'], 6)}")
                    lines.append(f"{family_name}_count{lbl_str} {hist['count']}")

        if include_presence_metric:
            pfam = self.families["uad_ops_series_presence_state"]
            lines.append(f"# HELP uad_ops_series_presence_state {pfam['help']}")
            lines.append(f"# TYPE uad_ops_series_presence_state {pfam['type']}")
            for fam_name, fam_summary in evaluation["summary_by_family"].items():
                for mstate, mcount in fam_summary["states"].items():
                    if mcount > 0:
                        lbl_str = _format_labels(
                            _labels_tuple(
                                {"metric_family": fam_name, "missingness_state": mstate}
                            )
                        )
                        lines.append(f"uad_ops_series_presence_state{lbl_str} {mcount}")

        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Exposition / Allowlist Cardinality Verifier
# ---------------------------------------------------------------------------


def _parse_exposition_labels(raw_labels: str | None) -> dict[str, str]:
    if not raw_labels:
        return {}
    labels: dict[str, str] = {}
    pos = 0
    raw = raw_labels.strip()
    while pos < len(raw):
        m = _LABEL_PAIR_RE.match(raw, pos)
        if not m:
            raise MetricsContractError(f"Malformed Prometheus label selector near {raw[pos:]!r}")
        key = m.group(1)
        val = m.group(2).replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n")
        if key in labels:
            raise MetricsContractError(f"Duplicate label key {key!r} in exposition line")
        labels[key] = val
        pos = m.end()
        if pos < len(raw):
            if raw[pos] != ",":
                raise MetricsContractError(f"Expected comma between labels near {raw[pos:]!r}")
            pos += 1
            while pos < len(raw) and raw[pos].isspace():
                pos += 1
    return labels


def verify_exposition(
    exposition_text: str,
    registry: dict[str, Any] | None = None,
    *,
    family_caps_override: dict[str, int] | None = None,
) -> list[str]:
    """Compare exported Prometheus exposition lines against the registry allowlist and caps."""
    reg = registry if registry is not None else load_metrics_registry()
    families = {m["name"]: m for m in reg["metrics"]}
    allowlist = {k: set(v) for k, v in reg["label_allowlist"].items()}
    forbidden_keys = set(reg["forbidden_label_keys"])
    patterns = [(n, re.compile(p)) for n, p in reg["forbidden_value_patterns"].items()]
    max_len = int(reg["global_limits"]["max_label_value_length"])
    max_total = int(reg["global_limits"]["max_total_series"])

    violations: list[str] = []
    family_series: dict[str, set[tuple[tuple[str, str], ...]]] = defaultdict(set)

    for lineno, raw_line in enumerate(exposition_text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SAMPLE_LINE_RE.match(line)
        if not m:
            violations.append(f"line {lineno}: invalid exposition sample syntax {line!r}")
            continue
        metric_name, raw_labels, _ = m.groups()
        try:
            labels = _parse_exposition_labels(raw_labels)
        except MetricsContractError as exc:
            violations.append(f"line {lineno}: {exc}")
            continue

        base_name = metric_name
        is_hist_bucket = False
        if metric_name not in families:
            for suffix in ("_bucket", "_sum", "_count"):
                if metric_name.endswith(suffix):
                    candidate = metric_name[: -len(suffix)]
                    if candidate in families and families[candidate]["type"] == "histogram":
                        base_name = candidate
                        is_hist_bucket = suffix == "_bucket"
                        break
        if base_name not in families:
            violations.append(f"line {lineno}: unapproved metric family {metric_name!r}")
            continue

        fam = families[base_name]
        allowed_keys = set(fam["allowed_labels"])
        for k, v in labels.items():
            if k in forbidden_keys:
                violations.append(f"line {lineno}: forbidden identifier label {k!r}")
                continue
            if k == "le" and is_hist_bucket:
                if v != "+Inf":
                    try:
                        float(v)
                    except ValueError:
                        violations.append(f"line {lineno}: invalid histogram le={v!r}")
                continue
            if k not in allowed_keys:
                violations.append(f"line {lineno}: unapproved label key {k!r} for {base_name}")
                continue
            if len(v) > max_len:
                violations.append(f"line {lineno}: label {k!r} exceeds max length {max_len}")
            for pname, rx in patterns:
                if rx.search(v):
                    violations.append(f"line {lineno}: label {k!r} matched forbidden pattern {pname!r}")
            if v not in allowlist.get(k, set()):
                violations.append(f"line {lineno}: label {k}={v!r} not in allowlist")

        missing_keys = allowed_keys - set(labels)
        if missing_keys:
            violations.append(f"line {lineno}: {base_name} missing required labels {sorted(missing_keys)}")

        series_labels = _labels_tuple({k: v for k, v in labels.items() if k != "le"})
        family_series[base_name].add(series_labels)

    total_non_presence = 0
    for fname, series_set in family_series.items():
        cap = (
            family_caps_override[fname]
            if family_caps_override and fname in family_caps_override
            else families[fname]["series_cap"]
        )
        if len(series_set) > cap:
            violations.append(f"{fname}: exported {len(series_set)} series exceeding cap {cap}")
        if fname != "uad_ops_series_presence_state":
            total_non_presence += len(series_set)

    if total_non_presence > max_total:
        violations.append(f"total exported series {total_non_presence} exceeds max_total_series={max_total}")

    return violations


# ---------------------------------------------------------------------------
# Synthetic Fixture Scenario Runner
# ---------------------------------------------------------------------------


def run_fixture_suite(
    fixture_path: Path | str = DEFAULT_FIXTURE_PATH,
    registry_path: Path | str = DEFAULT_REGISTRY_PATH,
) -> dict[str, Any]:
    """Replay synthetic scenarios and return detailed verification results."""
    registry = load_metrics_registry(registry_path)
    fixture = json.loads(Path(fixture_path).read_text(encoding="utf-8"))

    scenario_results: list[dict[str, Any]] = []
    failures: list[str] = []

    for scenario in fixture.get("scenarios", []):
        sname = scenario["name"]
        engine = OperationsMetricsEngine(
            registry,
            family_caps_override=scenario.get("family_caps_override"),
            expected_series_override=scenario.get("expected_series_override"),
        )
        rejected_events = 0
        for event in scenario.get("events", []):
            try:
                engine.ingest_event(event)
                if event.get("expect_error"):
                    failures.append(f"{sname}: expected MetricsContractError for event {event!r}")
            except MetricsContractError:
                rejected_events += 1
                if not event.get("expect_error"):
                    failures.append(f"{sname}: unexpected MetricsContractError for event {event!r}")

        now_ts = float(scenario.get("now_timestamp", 0.0))
        evaluation = engine.evaluate_series_states(now_timestamp=now_ts)
        exposition = engine.render_exposition(now_timestamp=now_ts)
        expo_violations = verify_exposition(
            exposition,
            registry,
            family_caps_override=scenario.get("family_caps_override"),
        )
        if expo_violations:
            failures.append(f"{sname}: exposition violations {expo_violations}")

        expect = scenario.get("expect", {})
        if "rejected_events" in expect and rejected_events != expect["rejected_events"]:
            failures.append(f"{sname}: rejected_events={rejected_events} != {expect['rejected_events']}")
        if "total_active_series" in expect and evaluation["total_active_series"] != expect["total_active_series"]:
            failures.append(
                f"{sname}: total_active_series={evaluation['total_active_series']} != {expect['total_active_series']}"
            )
        if "max_total_active_series" in expect and evaluation["total_active_series"] > expect["max_total_active_series"]:
            failures.append(
                f"{sname}: total_active_series={evaluation['total_active_series']} > {expect['max_total_active_series']}"
            )
        if "total_overflow" in expect and evaluation["total_overflow"] != expect["total_overflow"]:
            failures.append(f"{sname}: total_overflow={evaluation['total_overflow']} != {expect['total_overflow']}")
        for check in expect.get("counter_checks", []):
            fam = check["family"]
            lbl = _labels_tuple(check["labels"])
            actual = engine.counters.get((fam, lbl), 0)
            if actual != check["value"]:
                failures.append(f"{sname}: counter {fam}{check['labels']}={actual} != {check['value']}")
        for check in expect.get("gauge_checks", []):
            fam = check["family"]
            lbl = _labels_tuple(check["labels"])
            actual = engine.gauges.get((fam, lbl))
            if actual != check["value"]:
                failures.append(f"{sname}: gauge {fam}{check['labels']}={actual} != {check['value']}")
        for expected_alert in expect.get("required_alerts", []):
            if not any(a["alert"] == expected_alert for a in evaluation["alerts"]):
                failures.append(f"{sname}: missing expected alert {expected_alert!r}")
        for forbidden_substr in expect.get("never_exported_substrings", []):
            if forbidden_substr in exposition:
                failures.append(f"{sname}: forbidden substring {forbidden_substr!r} appeared in exposition")

        scenario_results.append(
            {
                "name": sname,
                "rejected_events": rejected_events,
                "total_active_series": evaluation["total_active_series"],
                "total_overflow": evaluation["total_overflow"],
                "alerts": evaluation["alerts"],
            }
        )

    return {
        "contract_id": registry["contract_id"],
        "scenario_count": len(scenario_results),
        "scenarios": scenario_results,
        "failures": failures,
        "passed": not failures,
    }


if __name__ == "__main__":
    import sys

    summary = run_fixture_suite()
    print(json.dumps(summary, indent=2, sort_keys=True))
    sys.exit(0 if summary["passed"] else 1)
