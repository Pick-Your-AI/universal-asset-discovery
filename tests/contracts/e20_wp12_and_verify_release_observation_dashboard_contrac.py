"""Release observation dashboard contract evaluator (UAD-E20-WP12-T01, #1479).

Implements deterministic, offline verification for `docs/release/monitoring.md` and
`tests/fixtures/release/e20-wp12/receipt.json` covering UAD-E20-WP12-T01, ST01
(#1507), and ST02 (#1508).

Ties release monitoring to five bounded-cardinality signals:
1. `ingestion_lag` (`uad_release_ingestion_lag_p95_seconds`)
2. `error_rate` (`uad_release_ingest_error_rate`)
3. `staleness` (`uad_release_source_staleness_seconds`)
4. `consent_failures` (`uad_release_consent_failures_total`)
5. `schema_compatibility` (`uad_release_schema_compatibility_failures_total`)

Python 3.12+ standard library only. Uses disposable synthetic evidence only; never
emits payloads, UUIDs, per-device labels, or private inventory, and never grants
operational approval.
"""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import re
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[2]
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

VALID_DISPOSITIONS = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)
DISPOSABLE_ENVIRONMENTS = ("local_lab_synthetic", "staging_disposable")
THREE_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")
MAX_SERIES = 128

SIGNAL_CATEGORIES = (
    "ingestion_lag",
    "error_rate",
    "staleness",
    "consent_failures",
    "schema_compatibility",
)

COMPONENTS = ("ingest", "collector", "consent_gate", "schema_registry")

ALLOWED_LABEL_VOCABULARY: dict[str, tuple[str, ...]] = {
    "component": COMPONENTS,
    "stage": (
        "receive",
        "validate_seal",
        "persist_raw",
        "queue_publish",
        "normalize",
        "project",
        "dead_letter",
    ),
    "source_namespace": ("boinc", "fah", "osquery", "fleet", "other"),
    "error_class": (
        "schema_violation",
        "auth_failure",
        "digest_mismatch",
        "consent_denied",
        "consent_revoked",
        "consent_expired",
        "retry_exhausted",
        "store_unavailable",
        "other",
    ),
    "compatibility_state": (
        "compatible",
        "additive_expand",
        "incompatible_contract",
        "retired_version",
        "unknown_version",
    ),
    "window_interval": ("300s", "3600s"),
    "environment": DISPOSABLE_ENVIRONMENTS,
}

FORBIDDEN_LABEL_KEYS = frozenset({
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "subject_id",
    "observation_id",
    "receipt_id",
    "source_record_id",
    "source_id",
    "serial_number",
    "unit_serial",
    "hostname",
    "mac_address",
    "ip_address",
    "email",
    "username",
    "raw_value",
    "normalized_value",
    "private_inventory",
    "command_line",
    "window_title",
    "free_form_label",
    "payload",
    "secret",
    "token",
    "password",
    "api_key",
})

REQUIRED_INPUT_PATHS = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
    "docs/architecture/contracts/e12-19-observability-metrics.md",
    "docs/security/telemetry.md",
    "docs/security/consent.md",
    "docs/release/versioning.md",
    "services/ingest/observability/metrics/ingest_metrics.py",
)

METRIC_DEFINITIONS: dict[str, dict[str, Any]] = {
    "uad_release_ingestion_lag_p95_seconds": {
        "metric_id": "uad_release_ingestion_lag_p95_seconds",
        "signal_category": "ingestion_lag",
        "component": "ingest",
        "window_seconds": 300,
        "window": "300s",
        "comparator": "gt",
        "threshold": 30.0,
        "unit": "seconds",
        "severity": "critical",
        "owner": "DATA_INGESTION_ENGINEER",
        "linked_runbook": "docs/release/monitoring.md#runbook-ingestion-lag",
        "allowed_labels": ("component", "stage", "source_namespace", "window_interval"),
    },
    "uad_release_ingest_error_rate": {
        "metric_id": "uad_release_ingest_error_rate",
        "signal_category": "error_rate",
        "component": "ingest",
        "window_seconds": 300,
        "window": "300s",
        "comparator": "gt",
        "threshold": 0.05,
        "unit": "ratio",
        "severity": "critical",
        "owner": "SRE_ENGINEER",
        "linked_runbook": "docs/release/monitoring.md#runbook-error-rate",
        "allowed_labels": ("component", "stage", "error_class", "window_interval"),
    },
    "uad_release_source_staleness_seconds": {
        "metric_id": "uad_release_source_staleness_seconds",
        "signal_category": "staleness",
        "component": "collector",
        "window_seconds": 3600,
        "window": "3600s",
        "comparator": "gt",
        "threshold": 3600.0,
        "unit": "seconds",
        "severity": "warning",
        "owner": "COLLECTOR_RUNTIME_ENGINEER",
        "linked_runbook": "docs/release/monitoring.md#runbook-source-staleness",
        "allowed_labels": ("component", "source_namespace", "window_interval"),
    },
    "uad_release_consent_failures_total": {
        "metric_id": "uad_release_consent_failures_total",
        "signal_category": "consent_failures",
        "component": "consent_gate",
        "window_seconds": 300,
        "window": "300s",
        "comparator": "gte",
        "threshold": 1,
        "unit": "count",
        "severity": "critical",
        "owner": "PRIVACY_ENGINEER",
        "linked_runbook": "docs/release/monitoring.md#runbook-consent-failures",
        "allowed_labels": ("component", "source_namespace", "error_class", "window_interval"),
    },
    "uad_release_schema_compatibility_failures_total": {
        "metric_id": "uad_release_schema_compatibility_failures_total",
        "signal_category": "schema_compatibility",
        "component": "schema_registry",
        "window_seconds": 300,
        "window": "300s",
        "comparator": "gte",
        "threshold": 1,
        "unit": "count",
        "severity": "critical",
        "owner": "DATABASE_ENGINEER",
        "linked_runbook": "docs/release/monitoring.md#runbook-schema-compatibility",
        "allowed_labels": ("component", "compatibility_state", "window_interval"),
    },
}

SENSITIVE_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "uuid"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "email"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "ipv4"),
    (re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|bearer)\b\s*[:=]"), "credential_assignment"),
    (re.compile(r"(?i)\b(?:raw_value|private_inventory|unit_serial|installed_packages)\b"), "private_payload_marker"),
)


class MonitoringContractError(ValueError):
    """Fail-closed exception for monitoring label or governance violations."""


def sha256_of_bytes(data: bytes) -> str:
    """Return canonical 'sha256:<64-hex>' digest for raw bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_path(path: Path) -> str:
    """Return canonical 'sha256:<64-hex>' digest for a file path."""
    return sha256_of_bytes(path.read_bytes())


def parse_monitoring_metrics_table(markdown_text: str) -> list[dict[str, str]]:
    """Parse the marker-delimited monitoring metrics table from docs/release/monitoring.md."""
    match = re.search(
        r"<!--\s*BEGIN monitoring-metrics\s*-->(.*?)<!--\s*END monitoring-metrics\s*-->",
        markdown_text,
        re.DOTALL,
    )
    if not match:
        return []
    rows: list[dict[str, str]] = []
    for raw_line in match.group(1).splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != 8 or cells[0] == "Metric ID" or set(cells[0]) <= {"-", " "}:
            continue
        rows.append(
            {
                "metric_id": cells[0],
                "signal_category": cells[1],
                "component": cells[2],
                "window": cells[3],
                "threshold": cells[4],
                "owner": cells[5],
                "linked_runbook": cells[6],
                "allowed_labels": cells[7],
            }
        )
    return rows


def _format_threshold(metric: dict[str, Any]) -> str:
    comp = metric.get("comparator")
    threshold = metric.get("threshold")
    unit = metric.get("unit", "")
    suffix = "s" if unit == "seconds" else ""
    return f"{comp} {threshold}{suffix}"


def validate_metric_definition(
    metric: dict[str, Any],
    *,
    root: Path = ROOT,
) -> list[str]:
    """Verify a metric declares window, threshold, owner, linked runbook, and closed labels."""
    problems: list[str] = []
    if not isinstance(metric, dict):
        return ["metric_must_be_object"]

    metric_id = str(metric.get("metric_id", "")).strip()
    if not metric_id:
        problems.append("missing_metric_id")

    category = metric.get("signal_category")
    if category not in SIGNAL_CATEGORIES:
        problems.append(f"unknown_signal_category:{category}")

    component = metric.get("component")
    if component not in COMPONENTS:
        problems.append(f"unknown_component:{component}")

    window_seconds = metric.get("window_seconds")
    if not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or window_seconds <= 0:
        problems.append("missing_or_invalid_window")

    comparator = metric.get("comparator")
    if comparator not in ("gt", "gte"):
        problems.append("missing_or_invalid_comparator")

    threshold = metric.get("threshold")
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or threshold < 0:
        problems.append("missing_or_invalid_threshold")

    owner = str(metric.get("owner", "")).strip()
    if not owner:
        problems.append("missing_owner")

    runbook = str(metric.get("linked_runbook", "")).strip()
    if not runbook:
        problems.append("missing_linked_runbook")
    else:
        rel_path = runbook.split("#", 1)[0]
        if not (root / rel_path).is_file():
            problems.append(f"runbook_target_missing:{rel_path}")

    allowed_labels = metric.get("allowed_labels")
    if not isinstance(allowed_labels, (list, tuple)) or not allowed_labels:
        problems.append("missing_allowed_labels")
    else:
        for key in allowed_labels:
            if key in FORBIDDEN_LABEL_KEYS or key not in ALLOWED_LABEL_VOCABULARY:
                problems.append(f"invalid_allowed_label:{key}")

    return problems


def scan_for_sensitive_disclosure(
    payload: Any,
    *,
    forbidden_strings: Iterable[str] = (),
) -> list[str]:
    """Recursively scan an emitted metric/alert payload for sensitive fields or patterns."""
    findings: list[str] = []
    sentinels = [s for s in forbidden_strings if isinstance(s, str) and s]

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                key_str = str(key)
                if key_str in FORBIDDEN_LABEL_KEYS:
                    findings.append(f"{path}.{key_str}:forbidden_key")
                _walk(val, f"{path}.{key_str}")
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            for pattern, label in SENSITIVE_VALUE_PATTERNS:
                if pattern.search(node):
                    findings.append(f"{path}:sensitive_pattern_{label}")
            lower_val = node.lower()
            for sentinel in sentinels:
                if sentinel.lower() in lower_val:
                    findings.append(f"{path}:disclosed_sensitive_sentinel")

    _walk(payload, "root")
    return findings


def validate_labels(
    labels: dict[str, Any],
    allowed_keys: Iterable[str],
) -> dict[str, str]:
    """Validate label keys and values against the closed-set vocabulary."""
    if not isinstance(labels, dict):
        raise MonitoringContractError("labels_must_be_object")
    allowed_set = set(allowed_keys)
    cleaned: dict[str, str] = {}
    for key, value in sorted(labels.items()):
        if key in FORBIDDEN_LABEL_KEYS:
            raise MonitoringContractError(f"forbidden_label:{key}")
        if key not in allowed_set or key not in ALLOWED_LABEL_VOCABULARY:
            raise MonitoringContractError(f"unsupported_label_key:{key}")
        val_str = str(value)
        if val_str not in ALLOWED_LABEL_VOCABULARY[key]:
            raise MonitoringContractError(f"unsupported_label_value:{key}={val_str}")
        cleaned[key] = val_str
    return cleaned


class BoundedSeriesRegistry:
    """In-memory bounded-cardinality counter registry (zero per-device labels)."""

    def __init__(self, max_series: int = MAX_SERIES) -> None:
        self.max_series = max_series
        self.series: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self.series_overflow = 0

    def record(self, metric_id: str, labels: dict[str, Any], value: float) -> bool:
        metric = METRIC_DEFINITIONS.get(metric_id)
        if not metric:
            raise MonitoringContractError(f"unknown_metric:{metric_id}")
        clean_labels = validate_labels(labels, metric["allowed_labels"])
        key = (metric_id, tuple(sorted(clean_labels.items())))
        if key not in self.series and len(self.series) >= self.max_series:
            self.series_overflow += 1
            return False
        self.series[key] = float(value)
        return True


def _breaches_threshold(observed: float, comparator: str, threshold: float) -> bool:
    if comparator == "gt":
        return observed > threshold
    if comparator == "gte":
        return observed >= threshold
    return False


def _metric_by_category(
    definitions: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    return {spec["signal_category"]: spec for spec in definitions.values()}


def _build_redacted_alert(
    metric: dict[str, Any],
    observed_value: float,
    labels: dict[str, str],
) -> dict[str, Any]:
    return {
        "alert_id": f"alert-{metric['signal_category']}-{metric['component']}",
        "metric_id": metric["metric_id"],
        "signal_category": metric["signal_category"],
        "component": metric["component"],
        "severity": metric.get("severity", "critical"),
        "window_seconds": metric["window_seconds"],
        "comparator": metric["comparator"],
        "threshold": metric["threshold"],
        "observed_value": observed_value,
        "owner": metric["owner"],
        "linked_runbook": metric["linked_runbook"],
        "labels": labels,
        "summary": (
            f"{metric['component']} breached {metric['signal_category']} threshold "
            f"({observed_value} vs {metric['comparator']} {metric['threshold']} "
            f"over {metric['window_seconds']}s)"
        ),
    }


def evaluate_dashboard_telemetry(
    scenario: dict[str, Any],
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Evaluate a release observation monitoring scenario deterministically.

    Pure and side-effect free: never emits payloads, UUIDs, or private inventory,
    and always returns `operational_approval_granted=False`.
    """
    if not isinstance(scenario, dict):
        return {
            "decision": "block_invalid_input",
            "disposition_class": "expected_fail_blocked",
            "violations": ["invalid_scenario"],
            "alerts": [],
            "payloads_emitted": 0,
            "operational_approval_granted": False,
            "implicit_approval_allowed": False,
        }

    env = scenario.get("environment")
    if env not in DISPOSABLE_ENVIRONMENTS:
        return {
            "decision": "block_out_of_scope",
            "disposition_class": "not_supported",
            "violations": [f"unsupported_environment:{env}"],
            "alerts": [],
            "payloads_emitted": 0,
            "operational_approval_granted": False,
            "implicit_approval_allowed": False,
        }

    if scenario.get("input_digests_verified") is not True:
        return {
            "decision": "block_invalid_input",
            "disposition_class": "expected_fail_blocked",
            "violations": ["input_digest_mismatch"],
            "alerts": [],
            "payloads_emitted": 0,
            "operational_approval_granted": False,
            "implicit_approval_allowed": False,
        }

    definitions = copy.deepcopy(METRIC_DEFINITIONS)
    override = scenario.get("metric_governance_override")
    if override is not None:
        if not isinstance(override, dict) or not override:
            return {
                "decision": "block_incomplete_metric_contract",
                "disposition_class": "expected_fail_blocked",
                "violations": ["invalid_metric_governance_override"],
                "alerts": [],
                "payloads_emitted": 0,
                "operational_approval_granted": False,
                "implicit_approval_allowed": False,
            }
        for metric_id, spec in override.items():
            definitions[metric_id] = spec

    gov_problems: list[str] = []
    for metric_id, spec in definitions.items():
        for prob in validate_metric_definition(spec, root=root):
            gov_problems.append(f"{metric_id}:{prob}")
    if gov_problems:
        return {
            "decision": "block_incomplete_metric_contract",
            "disposition_class": "expected_fail_blocked",
            "violations": gov_problems,
            "alerts": [],
            "payloads_emitted": 0,
            "operational_approval_granted": False,
            "implicit_approval_allowed": False,
        }

    requested_disp = scenario.get("requested_disposition")
    if requested_disp is not None and requested_disp not in VALID_DISPOSITIONS:
        return {
            "decision": "block_unknown_contract",
            "disposition_class": "expected_fail_blocked",
            "violations": [f"unknown_disposition:{requested_disp}"],
            "alerts": [],
            "payloads_emitted": 0,
            "operational_approval_granted": False,
            "implicit_approval_allowed": False,
        }

    samples = scenario.get("samples") or []
    if not isinstance(samples, list):
        return {
            "decision": "block_invalid_input",
            "disposition_class": "expected_fail_blocked",
            "violations": ["samples_must_be_list"],
            "alerts": [],
            "payloads_emitted": 0,
            "operational_approval_granted": False,
            "implicit_approval_allowed": False,
        }

    sentinels = list(scenario.get("injected_sensitive_strings") or [])
    candidate_alert = scenario.get("candidate_alert_payload")
    if candidate_alert is not None:
        leak_findings = scan_for_sensitive_disclosure(
            candidate_alert, forbidden_strings=sentinels
        )
        if leak_findings:
            return {
                "decision": "block_sensitive_disclosure",
                "disposition_class": "expected_fail_blocked",
                "violations": leak_findings,
                "alerts": [],
                "payloads_emitted": 0,
                "operational_approval_granted": False,
                "implicit_approval_allowed": False,
            }

    by_category = _metric_by_category(definitions)
    registry = BoundedSeriesRegistry()
    alerts: list[dict[str, Any]] = []

    for sample in samples:
        if not isinstance(sample, dict):
            return {
                "decision": "block_invalid_input",
                "disposition_class": "expected_fail_blocked",
                "violations": ["sample_must_be_object"],
                "alerts": [],
                "payloads_emitted": 0,
                "operational_approval_granted": False,
                "implicit_approval_allowed": False,
            }
        category = sample.get("signal_category")
        if category not in SIGNAL_CATEGORIES:
            return {
                "decision": "block_unknown_contract",
                "disposition_class": "expected_fail_blocked",
                "violations": [f"unknown_signal_category:{category}"],
                "alerts": [],
                "payloads_emitted": 0,
                "operational_approval_granted": False,
                "implicit_approval_allowed": False,
            }
        metric = by_category[category]
        raw_labels = dict(sample.get("labels") or {})
        raw_labels.setdefault("component", metric["component"])
        raw_labels.setdefault("window_interval", metric["window"])
        try:
            clean_labels = validate_labels(raw_labels, metric["allowed_labels"])
        except MonitoringContractError as exc:
            return {
                "decision": "block_forbidden_label",
                "disposition_class": "expected_fail_blocked",
                "violations": [str(exc)],
                "alerts": [],
                "payloads_emitted": 0,
                "operational_approval_granted": False,
                "implicit_approval_allowed": False,
            }

        observed_value = float(sample.get("observed_value", 0.0))
        registry.record(metric["metric_id"], clean_labels, observed_value)
        if _breaches_threshold(observed_value, metric["comparator"], float(metric["threshold"])):
            alert = _build_redacted_alert(metric, observed_value, clean_labels)
            alerts.append(alert)

    # Final fail-closed scan on every emitted alert and label set.
    emitted_findings = scan_for_sensitive_disclosure(alerts, forbidden_strings=sentinels)
    if emitted_findings:
        return {
            "decision": "block_sensitive_disclosure",
            "disposition_class": "expected_fail_blocked",
            "violations": emitted_findings,
            "alerts": [],
            "payloads_emitted": 0,
            "operational_approval_granted": False,
            "implicit_approval_allowed": False,
        }

    decision = "alert_fired_redacted" if alerts else "healthy_no_alert"
    return {
        "decision": decision,
        "disposition_class": "observed_pass",
        "violations": [],
        "alerts": alerts,
        "series_count": len(registry.series),
        "series_overflow": registry.series_overflow,
        "payloads_emitted": 0,
        "operational_approval_granted": False,
        "implicit_approval_allowed": False,
    }


def _verify_digest_map(
    digest_map: dict[str, Any],
    required_paths: Iterable[str],
    prefix: str,
    root: Path,
    violations: list[str],
) -> None:
    if not isinstance(digest_map, dict):
        violations.append(f"{prefix}:must_be_object")
        return
    for rel_path in required_paths:
        recorded = digest_map.get(rel_path)
        if not recorded:
            violations.append(f"{prefix}:missing:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"{prefix}:missing_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of_path(target) != recorded:
            violations.append(f"{prefix}:digest_mismatch:{rel_path}")


def evaluate_monitoring_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
    monitoring_doc_text: str | None = None,
) -> dict[str, Any]:
    """Independently verify receipt.json against docs/release/monitoring.md."""
    violations: list[str] = []
    if not isinstance(receipt, dict):
        return {
            "status": "rejected",
            "overall_decision": "receipt_rejected",
            "operational_approval_granted": False,
            "violations": ["receipt_must_be_object"],
        }

    if receipt.get("owner") != "RELEASE_MANAGER":
        violations.append("invalid_owner")
    if not str(receipt.get("version", "")).strip():
        violations.append("missing_version")
    if not str(receipt.get("candidate_version", "")).strip():
        violations.append("missing_candidate_version")
    if receipt.get("environment") not in DISPOSABLE_ENVIRONMENTS:
        violations.append("non_disposable_environment")
    if receipt.get("operational_approval_granted") is not False:
        violations.append("operational_approval_not_permitted")
    if receipt.get("implicit_approval_allowed") is not False:
        violations.append("implicit_approval_not_permitted")

    commit_sha = str((receipt.get("source") or {}).get("commit_sha", ""))
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        violations.append("invalid_source_commit_sha")

    _verify_digest_map(
        receipt.get("input_digests") or {},
        REQUIRED_INPUT_PATHS,
        "input_digests",
        root,
        violations,
    )

    artifact_paths = (
        "docs/release/monitoring.md",
        "tests/contracts/e20_wp12_and_verify_release_observation_dashboard_contrac.py",
    )
    _verify_digest_map(
        receipt.get("artifact_hashes") or {},
        artifact_paths,
        "artifact_hashes",
        root,
        violations,
    )

    invariants = receipt.get("architectural_invariants") or {}
    if tuple(invariants.get("three_collections") or ()) != THREE_COLLECTIONS:
        violations.append("invalid_three_collections")
    for flag in (
        "unit_records_isolated_in_user_data",
        "source_payload_lineage_preserved",
        "unverified_fields_explicit",
        "passive_discovery_separate_from_compute_opt_in",
        "per_device_labels_forbidden",
        "payloads_uuids_private_inventory_never_emitted",
    ):
        if invariants.get(flag) is not True:
            violations.append(f"invariant_false:{flag}")

    doc_text = (
        monitoring_doc_text
        if monitoring_doc_text is not None
        else (root / "docs" / "release" / "monitoring.md").read_text(encoding="utf-8")
    )
    doc_rows = parse_monitoring_metrics_table(doc_text)
    doc_by_id = {row["metric_id"]: row for row in doc_rows}
    metrics_contract = receipt.get("metrics_contract") or []
    if not isinstance(metrics_contract, list) or not metrics_contract:
        violations.append("missing_metrics_contract")
    else:
        seen_categories: set[str] = set()
        for metric in metrics_contract:
            metric_id = str(metric.get("metric_id", ""))
            for prob in validate_metric_definition(metric, root=root):
                violations.append(f"metric:{metric_id}:{prob}")
            seen_categories.add(str(metric.get("signal_category", "")))
            doc_row = doc_by_id.get(metric_id)
            if not doc_row:
                violations.append(f"metric_missing_in_doc:{metric_id}")
            else:
                if doc_row["signal_category"] != metric.get("signal_category"):
                    violations.append(f"doc_sync_category:{metric_id}")
                if doc_row["component"] != metric.get("component"):
                    violations.append(f"doc_sync_component:{metric_id}")
                if doc_row["window"] != metric.get("window"):
                    violations.append(f"doc_sync_window:{metric_id}")
                if doc_row["threshold"] != _format_threshold(metric):
                    violations.append(f"doc_sync_threshold:{metric_id}")
                if doc_row["owner"] != metric.get("owner"):
                    violations.append(f"doc_sync_owner:{metric_id}")
                if doc_row["linked_runbook"] != metric.get("linked_runbook"):
                    violations.append(f"doc_sync_runbook:{metric_id}")
                if doc_row["allowed_labels"] != ",".join(metric.get("allowed_labels") or []):
                    violations.append(f"doc_sync_labels:{metric_id}")
        missing_cats = set(SIGNAL_CATEGORIES) - seen_categories
        for cat in sorted(missing_cats):
            violations.append(f"missing_signal_category:{cat}")

    checks = receipt.get("checks") or []
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
    else:
        non_covered = " ".join(str(x) for x in (receipt.get("non_covered_cases") or ())).lower()
        has_positive = False
        has_negative = False
        for check in checks:
            cid = str(check.get("id", "<unnamed>"))
            kind = check.get("kind")
            exp_disp = check.get("expected_disposition")
            act_disp = check.get("actual_disposition")
            if exp_disp not in VALID_DISPOSITIONS:
                violations.append(f"unknown_expected_disposition:{cid}:{exp_disp}")
                continue
            if act_disp not in VALID_DISPOSITIONS:
                violations.append(f"unknown_actual_disposition:{cid}:{act_disp}")
                continue
            if exp_disp != act_disp:
                violations.append(f"disposition_mismatch:{cid}:{exp_disp}!={act_disp}")
            if check.get("operational_approval_granted") is not False:
                violations.append(f"check_approval_must_be_false:{cid}")

            if kind == "positive":
                has_positive = True
                if act_disp != "observed_pass":
                    violations.append(f"positive_not_passed:{cid}:{act_disp}")
            elif kind == "negative_control":
                has_negative = True
                if act_disp != "expected_fail_blocked":
                    violations.append(f"negative_control_failed:{cid}:{act_disp}")
            elif kind in ("deferred", "out_of_scope"):
                expected_state = "not_run" if kind == "deferred" else "not_supported"
                if act_disp != expected_state:
                    violations.append(f"non_covered_disposition_invalid:{cid}:{act_disp}")
                if cid.lower() not in non_covered and expected_state not in non_covered:
                    violations.append(f"undocumented_non_covered_case:{cid}")

            scenario = check.get("input_scenario")
            if scenario is not None:
                outcome = evaluate_dashboard_telemetry(scenario, root=root)
                if outcome["decision"] != check.get("expected_decision"):
                    violations.append(
                        f"scenario_expected_decision_mismatch:{cid}:{outcome['decision']}!={check.get('expected_decision')}"
                    )
                if outcome["decision"] != check.get("observed_decision"):
                    violations.append(
                        f"scenario_observed_decision_mismatch:{cid}:{outcome['decision']}!={check.get('observed_decision')}"
                    )
                if outcome["disposition_class"] != act_disp:
                    violations.append(
                        f"scenario_disposition_mismatch:{cid}:{outcome['disposition_class']}!={act_disp}"
                    )
                expected_components = check.get("expected_alert_components")
                if expected_components is not None:
                    actual_components = [a["component"] for a in outcome["alerts"]]
                    if actual_components != expected_components:
                        violations.append(
                            f"alert_components_mismatch:{cid}:{actual_components}!={expected_components}"
                        )
                if "observed_alerts" in check and outcome["alerts"] != check["observed_alerts"]:
                    violations.append(f"observed_alerts_mismatch:{cid}")
            if scan_for_sensitive_disclosure(check.get("observed_alerts") or []):
                violations.append(f"sensitive_disclosure_in_receipt_alerts:{cid}")

        if not has_positive:
            violations.append("missing_positive_checks")
        if not has_negative:
            violations.append("missing_negative_controls")

    if not receipt.get("non_covered_cases"):
        violations.append("missing_non_covered_cases")

    # Also scan emitted receipt top-level alert summaries for sensitive leaks.
    if scan_for_sensitive_disclosure(
        [c.get("observed_alerts") or [] for c in (checks if isinstance(checks, list) else [])]
    ):
        violations.append("sensitive_disclosure_in_receipt")

    if violations:
        return {
            "status": "rejected",
            "overall_decision": "receipt_rejected",
            "operational_approval_granted": False,
            "violations": violations,
        }

    return {
        "status": "verified",
        "overall_decision": "synthetic_monitoring_evidence_recorded_no_operational_approval",
        "operational_approval_granted": False,
        "violations": [],
    }
