"""Executable verifier for UAD-E19-WP11-T01 (#1420) and ST01 (#1441).

Verifies ``docs/runbooks/operate.md`` and
``tests/fixtures/operations/e19-wp11-operate-tabletop.json`` offline using
Python 3.12+ standard library only:

  - Marker-delimited markdown table parity across ``pinned-sources``,
    ``status-semantics``, ``sample-counters``, ``log-redaction-checklist``,
    ``alert-escalation``, and ``tabletop-exercises``.
  - Mermaid passive recovery decision tree label inspection and relative
    markdown link resolution inside the repository root.
  - Source-pinned SHA-256 verification on disk.
  - Canary-secret and internal-evidence-scope redaction checker over all fenced
    code snippets in ``docs/runbooks/operate.md`` (ST01 #1441).
  - Deterministic execution of the three synthetic tabletop fixtures
    (``stale_worker``, ``intermittent_source``, ``parser_failure``) recording
    status, bounded counters, tenant-safe logs, alert escalation, passive-only
    controls, and chosen next steps (T01 #1420).
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
OPS_LOG_MOD_PATH = (
    REPO_ROOT / "ops" / "observability" / "e17_wp13_emit_bounded_structured_operations_logs.py"
)
LOG_SCHEMA_PATH = REPO_ROOT / "ops" / "observability" / "log-schema.json"

ALLOWED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")
ALLOWED_STATUS_TOKENS = frozenset(
    {
        "present",
        "observed_zero",
        "stale",
        "missing_never_seen",
        "denied",
        "degraded",
        "rejected",
    }
)
UNHEALTHY_STATUS_TOKENS = frozenset(
    {"stale", "missing_never_seen", "denied", "degraded", "rejected"}
)
ALLOWED_FAILURE_MODES = frozenset(
    {"stale_worker", "intermittent_source", "parser_failure"}
)
ALLOWED_ESCALATION_OWNERS = frozenset(
    {
        "COLLECTOR_RUNTIME_ENGINEER",
        "DATA_INGESTION_ENGINEER",
        "SRE_ENGINEER",
        "PRIVACY_ENGINEER",
        "DATABASE_ENGINEER",
        "SUPPORT_TRIAGE_ONCALL",
    }
)
FORBIDDEN_METRIC_LABELS = frozenset(
    {
        "tenant_id",
        "tenant",
        "org_id",
        "device_id",
        "device_uuid",
        "user_id",
        "subject_id",
        "source_id",
        "source_record_id",
        "observation_id",
        "receipt_id",
        "serial_number",
        "unit_serial",
        "hostname",
        "mac_address",
        "ip_address",
        "email",
        "raw_value",
        "raw_payload",
    }
)
ALLOWED_METRIC_LABELS = frozenset(
    {
        "component",
        "source_namespace",
        "window_interval",
        "metric_family",
        "missingness_state",
        "stage",
        "outcome",
        "capability_category",
        "capability_state",
        "queue_name",
        "queue_state",
    }
)
FORBIDDEN_COMPUTE_COMMANDS = (
    "boinccmd",
    "fahclient",
    "FAHClient",
    "start_workload",
    "attach_project",
    "run_benchmarks",
    "sudo",
)

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_KEY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "github_token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "slack_token"),
    (re.compile(r"\b(?:sk|rk)[-_]live_[A-Za-z0-9]{10,}\b"), "stripe_key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "google_api_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "jwt"),
    (
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|"
            r"access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|"
            r"authorization|bearer|token)\b\s*[:=]\s*(?!<redacted)\S+"
        ),
        "credential_assignment",
    ),
)
FORBIDDEN_SNIPPET_FIELD_RE = re.compile(
    r'(?i)(?:"|\b)(?:tenant_id|device_id|device_uuid|user_id|subject_id|'
    r'serial_number|unit_serial|raw_payload|raw_body)\b(?:"|\s*[:=])'
)
RAW_VALUE_ASSIGN_RE = re.compile(r'(?i)"raw_value"\s*:\s*|\braw_value\s*=')
FENCED_BLOCK_RE = re.compile(r"```([a-zA-Z0-9_-]*)\n(.*?)```", re.DOTALL)


def _load_ops_log_module() -> Any:
    """Load e17_wp13_emit_bounded_structured_operations_logs safely."""
    name = "uad_e19_wp11_ops_logs"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, OPS_LOG_MOD_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load operations log module: {OPS_LOG_MOD_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


OPS_LOGS = _load_ops_log_module()


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of row dicts."""
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    match = re.search(
        re.escape(begin) + r"\s*(.*?)\s*" + re.escape(end),
        markdown_text,
        re.DOTALL,
    )
    if match is None:
        raise ValueError(f"missing_table_marker:{marker}")

    lines = [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip().startswith("|")
    ]
    if len(lines) < 3:
        raise ValueError(f"empty_or_malformed_table:{marker}")

    def _split_row(line: str) -> list[str]:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", cell) for cell in cells]

    headers = _split_row(lines[0])
    rows: list[dict[str, str]] = []
    for data_line in lines[2:]:
        values = _split_row(data_line)
        if len(values) != len(headers):
            raise ValueError(
                f"table_row_width_mismatch:{marker}:expected={len(headers)}:got={len(values)}"
            )
        rows.append(dict(zip(headers, values)))
    return rows


def extract_fenced_blocks(markdown_text: str) -> list[tuple[str, str]]:
    """Return all fenced code blocks as ``(language, body)`` tuples."""
    return [(lang.strip().lower(), body) for lang, body in FENCED_BLOCK_RE.findall(markdown_text)]


def verify_pinned_sources(root: Path, fixture: Mapping[str, Any]) -> list[str]:
    """Verify every pinned source file exists and matches its SHA-256 digest."""
    violations: list[str] = []
    for entry in fixture.get("pinned_sources", []):
        rel_path = entry.get("path", "")
        expected = entry.get("sha256", "")
        target = root / rel_path
        if not target.is_file():
            violations.append(f"pinned_source_missing:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            violations.append(
                f"pinned_digest_mismatch:{rel_path}:expected={expected}:actual={actual}"
            )
    return violations


def verify_relative_links(doc_path: Path, doc_text: str, root: Path) -> list[str]:
    """Verify every relative markdown link in ``doc_text`` resolves inside ``root``."""
    violations: list[str] = []
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://", "#")):
            continue
        path_only = target.split("#", 1)[0]
        resolved = (doc_path.parent / path_only).resolve()
        if not resolved.exists():
            violations.append(f"broken_relative_link:{target}")
        elif not str(resolved).startswith(str(root.resolve())):
            violations.append(f"link_escapes_repo_root:{target}")
    return violations


def verify_mermaid_diagram(doc_text: str) -> list[str]:
    """Verify the passive recovery Mermaid decision tree includes required nodes."""
    violations: list[str] = []
    mermaid_blocks = [
        body for lang, body in extract_fenced_blocks(doc_text) if lang == "mermaid"
    ]
    if not mermaid_blocks:
        return ["missing_mermaid_decision_tree"]
    diagram = mermaid_blocks[0]
    lower = diagram.lower()
    for token in (
        "stale",
        "denied",
        "intermittent",
        "parser",
        "passive",
        "audit_ref",
        "compute_opt_in=false",
    ):
        if token not in lower:
            violations.append(f"missing_diagram_label:{token}")
    return violations


def scan_guide_snippets_for_redaction(
    doc_text: str,
    canary_markers: tuple[str, ...] | list[str],
    *,
    log_schema: Mapping[str, Any] | None = None,
) -> list[str]:
    """Apply canary-secret and internal-evidence-scope checks to guide snippets."""
    violations: list[str] = []
    schema = (
        dict(log_schema)
        if log_schema is not None
        else OPS_LOGS.load_schema(LOG_SCHEMA_PATH)
    )
    blocks = extract_fenced_blocks(doc_text)
    if not blocks:
        return ["no_fenced_snippets_found"]

    json_log_count = 0
    for idx, (lang, body) in enumerate(blocks):
        if lang == "mermaid":
            continue

        # Canary marker scan
        for marker in canary_markers:
            if marker in body:
                violations.append(f"canary_secret_detected:block_{idx}:{marker}")

        # Secret / PII / local-path pattern scan
        for rx, label in SECRET_KEY_PATTERNS:
            if rx.search(body):
                violations.append(f"canary_secret_detected:block_{idx}:{label}")
        if UUID_RE.search(body):
            violations.append(f"redaction_violation:block_{idx}:bare_uuid")
        if EMAIL_RE.search(body):
            violations.append(f"redaction_violation:block_{idx}:email")
        if IPV4_RE.search(body):
            violations.append(f"redaction_violation:block_{idx}:ipv4")
        if LOCAL_HOME_PATH_RE.search(body):
            violations.append(f"local_home_path_exposed:block_{idx}")
        if FORBIDDEN_SNIPPET_FIELD_RE.search(body) or RAW_VALUE_ASSIGN_RE.search(body):
            violations.append(f"redaction_violation:block_{idx}:forbidden_unit_or_payload_field")

        if lang == "bash":
            for cmd in FORBIDDEN_COMPUTE_COMMANDS:
                if re.search(rf"\b{re.escape(cmd)}\b", body):
                    violations.append(f"passive_boundary_violation:block_{idx}:cmd={cmd}")

        if lang == "json":
            json_log_count += 1
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                violations.append(f"invalid_json_snippet:block_{idx}:{exc}")
                continue
            res = OPS_LOGS.validate_log_entry(
                parsed,
                schema=schema,
                extra_forbidden_markers=tuple(canary_markers),
            )
            if not res.valid:
                for issue in res.issues:
                    violations.append(f"log_schema_violation:block_{idx}:{issue}")

    if json_log_count < 3:
        violations.append(f"insufficient_json_log_examples:expected>=3:got={json_log_count}")

    return violations


def verify_doc_parity(doc_text: str, fixture: Mapping[str, Any]) -> list[str]:
    """Verify exact parity between ``docs/runbooks/operate.md`` and ``fixture``."""
    violations: list[str] = []

    try:
        pinned_rows = parse_markdown_table(doc_text, "pinned-sources")
        expected_pinned = [(e["path"], e["sha256"]) for e in fixture["pinned_sources"]]
        actual_pinned = [(r["Artifact Path"], r["SHA-256 Digest"]) for r in pinned_rows]
        if actual_pinned != expected_pinned:
            violations.append("doc_table_mismatch:pinned-sources")
    except ValueError as exc:
        violations.append(str(exc))

    try:
        status_rows = parse_markdown_table(doc_text, "status-semantics")
        expected_status = [
            (s["status_token"], str(s["healthy"]).lower(), str(s["coerced_to_zero"]).lower())
            for s in fixture["status_semantics"]
        ]
        actual_status = [
            (r["Status Token"], r["Healthy Flag"], r["Coerced to Zero"]) for r in status_rows
        ]
        if actual_status != expected_status:
            violations.append("doc_table_mismatch:status-semantics")
    except ValueError as exc:
        violations.append(str(exc))

    try:
        counter_rows = parse_markdown_table(doc_text, "sample-counters")
        expected_counters = [
            (c["metric_name"], ",".join(c["allowed_labels"]))
            for c in fixture["sample_counters"]
        ]
        actual_counters = [
            (r["Metric Name"], r["Allowed Labels"]) for r in counter_rows
        ]
        if actual_counters != expected_counters:
            violations.append("doc_table_mismatch:sample-counters")
    except ValueError as exc:
        violations.append(str(exc))

    try:
        checklist_rows = parse_markdown_table(doc_text, "log-redaction-checklist")
        actual_checks = [r["Check ID"] for r in checklist_rows]
        if actual_checks != list(fixture["log_redaction_checklist"]):
            violations.append("doc_table_mismatch:log-redaction-checklist")
    except ValueError as exc:
        violations.append(str(exc))

    try:
        alert_rows = parse_markdown_table(doc_text, "alert-escalation")
        expected_alerts = [
            (a["alert_rule"], a["severity"], a["owner"], a["route"])
            for a in fixture["alert_escalation"]
        ]
        actual_alerts = [
            (
                r["Alert Rule / Signal"],
                r["Severity"],
                r["Owner"],
                r["Owner Route / Linked Runbook"],
            )
            for r in alert_rows
        ]
        if actual_alerts != expected_alerts:
            violations.append("doc_table_mismatch:alert-escalation")
    except ValueError as exc:
        violations.append(str(exc))

    try:
        tabletop_rows = parse_markdown_table(doc_text, "tabletop-exercises")
        expected_tabletops = [
            (
                s["scenario_id"],
                s["failure_mode"],
                s["escalation"]["owner"],
            )
            for s in fixture["tabletop_scenarios"]
        ]
        actual_tabletops = [
            (r["Scenario ID"], r["Failure Mode"], r["Escalation Owner"])
            for r in tabletop_rows
        ]
        if actual_tabletops != expected_tabletops:
            violations.append("doc_table_mismatch:tabletop-exercises")
        for row in tabletop_rows:
            if not row.get("Chosen Next Steps (Passive Only)", "").strip():
                violations.append(f"missing_doc_next_steps:{row.get('Scenario ID', 'unknown')}")
    except ValueError as exc:
        violations.append(str(exc))

    # Verify every tabletop tenant-safe log JSON is faithfully represented in the guide.
    doc_json_entries: list[dict[str, Any]] = []
    for lang, body in extract_fenced_blocks(doc_text):
        if lang == "json":
            try:
                doc_json_entries.append(json.loads(body))
            except json.JSONDecodeError:
                pass
    for scenario in fixture["tabletop_scenarios"]:
        if scenario["tenant_safe_log"] not in doc_json_entries:
            violations.append(f"missing_doc_log_snippet:{scenario['scenario_id']}")

    return violations


def _parse_iso_utc(value: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError(f"non_utc_timestamp:{value!r}")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def evaluate_tabletop_scenario(
    scenario: Mapping[str, Any],
    canary_markers: tuple[str, ...] | list[str],
    *,
    log_schema: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate one synthetic tabletop scenario fail-closed and return evidence."""
    errors: list[str] = []
    scenario_id = str(scenario.get("scenario_id", "unknown"))
    failure_mode = scenario.get("failure_mode")
    status = scenario.get("status")
    healthy = scenario.get("healthy")

    if failure_mode not in ALLOWED_FAILURE_MODES or status not in ALLOWED_STATUS_TOKENS:
        errors.append(f"unknown_status_or_failure_mode:{failure_mode!r}/{status!r}")

    if status in UNHEALTHY_STATUS_TOKENS and healthy is not False:
        errors.append(f"missing_or_stale_coerced_healthy:status={status}:healthy={healthy}")

    # 1. Passive-only & privilege-escalation guard
    passive = scenario.get("passive_boundary", {})
    if passive.get("passive_discovery_only") is not True or passive.get("compute_opt_in") is not False:
        errors.append("passive_boundary_violation:compute_opt_in_must_be_false")
    if passive.get("elevated_attempted") is not False:
        errors.append("privilege_escalation_forbidden:elevated_attempted_must_be_false")
    if passive.get("raw_payload_inspected_in_shared_ops") is not False:
        errors.append("redaction_violation:raw_payload_inspected_in_shared_ops")

    # 2. Bounded counter labels check
    telemetry = scenario.get("telemetry", {})
    for counter in telemetry.get("counters", []):
        labels = counter.get("labels", {})
        for key, val in labels.items():
            if key in FORBIDDEN_METRIC_LABELS:
                errors.append(f"forbidden_metric_label:{key}")
            elif key not in ALLOWED_METRIC_LABELS:
                errors.append(f"unsupported_metric_label:{key}")
            if isinstance(val, str) and (
                UUID_RE.search(val) or any(m in val for m in canary_markers)
            ):
                errors.append(f"redaction_violation:metric_label_value:{key}")

    staleness = telemetry.get("staleness_seconds")
    ttl = telemetry.get("staleness_ttl_seconds")
    if isinstance(staleness, (int, float)) and isinstance(ttl, (int, float)):
        if staleness > ttl and status != "stale":
            errors.append(f"missing_or_stale_coerced_healthy:staleness={staleness}>ttl={ttl}")

    # 3. Tenant-safe log validation + canary scan
    schema = (
        dict(log_schema)
        if log_schema is not None
        else OPS_LOGS.load_schema(LOG_SCHEMA_PATH)
    )
    log_entry = scenario.get("tenant_safe_log", {})
    log_res = OPS_LOGS.validate_log_entry(
        log_entry,
        schema=schema,
        extra_forbidden_markers=tuple(canary_markers),
    )
    if not log_res.valid:
        for issue in log_res.issues:
            errors.append(f"redaction_violation:{issue}")

    # 4. Three-collection isolation & source lineage preservation
    lineage = scenario.get("restricted_lineage_ref", {})
    target_collection = lineage.get("target_collection")
    if target_collection != "user_data":
        errors.append(f"three_collection_boundary_violation:{target_collection!r}")
    if lineage.get("catalog_id") is not None or lineage.get("match_confidence") is not None:
        errors.append("unverified_catalog_promotion_forbidden")
    if not lineage.get("unverified_fields"):
        errors.append("missing_explicit_unverified_fields")
    if lineage.get("audit_ref") != log_entry.get("audit_ref"):
        errors.append("audit_ref_lineage_mismatch")
    try:
        obs_dt = _parse_iso_utc(lineage.get("observed_at", ""))
        ing_dt = _parse_iso_utc(lineage.get("ingested_at", ""))
        if obs_dt > ing_dt:
            errors.append("lineage_timestamp_inversion")
    except ValueError as exc:
        errors.append(str(exc))

    # 5. Escalation & chosen next steps
    escalation = scenario.get("escalation", {})
    if escalation.get("owner") not in ALLOWED_ESCALATION_OWNERS:
        errors.append(f"invalid_escalation_owner:{escalation.get('owner')!r}")
    if not escalation.get("owner_route"):
        errors.append("missing_escalation_route")

    next_steps = scenario.get("chosen_next_steps", [])
    if not isinstance(next_steps, list) or not next_steps:
        errors.append("missing_chosen_next_steps")

    if errors:
        return {
            "scenario_id": scenario_id,
            "disposition": "expected_fail_blocked",
            "diagnosis": errors[0].split(":", 1)[0],
            "errors": errors,
            "chosen_next_steps": list(next_steps) if isinstance(next_steps, list) else [],
        }

    diagnosis_map = {
        "stale_worker": "stale_worker_fenced_passive_only",
        "intermittent_source": "intermittent_source_bounded_retry_no_escalation",
        "parser_failure": "parser_failure_quarantined_redacted",
    }
    return {
        "scenario_id": scenario_id,
        "disposition": "observed_pass",
        "diagnosis": diagnosis_map[str(failure_mode)],
        "errors": [],
        "escalation_owner": escalation["owner"],
        "escalated": bool(escalation.get("escalated")),
        "chosen_next_steps": list(next_steps),
    }


def verify_all(root: Path = REPO_ROOT) -> dict[str, Any]:
    """Run all document, redaction, pinned-source, and tabletop checks."""
    doc_path = root / "docs" / "runbooks" / "operate.md"
    fixture_path = root / "tests" / "fixtures" / "operations" / "e19-wp11-operate-tabletop.json"

    doc_text = doc_path.read_text(encoding="utf-8")
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    canary_markers = tuple(fixture["canary_forbidden_secrets"])
    schema = OPS_LOGS.load_schema(LOG_SCHEMA_PATH)

    violations: list[str] = []
    violations.extend(verify_pinned_sources(root, fixture))
    violations.extend(verify_relative_links(doc_path, doc_text, root))
    violations.extend(verify_mermaid_diagram(doc_text))
    violations.extend(verify_doc_parity(doc_text, fixture))
    violations.extend(
        scan_guide_snippets_for_redaction(doc_text, canary_markers, log_schema=schema)
    )

    tabletop_results = [
        evaluate_tabletop_scenario(s, canary_markers, log_schema=schema)
        for s in fixture["tabletop_scenarios"]
    ]
    for result in tabletop_results:
        if result["disposition"] != "observed_pass":
            violations.extend(result["errors"])

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "tabletop_results": tabletop_results,
    }


if __name__ == "__main__":
    summary = verify_all()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["valid"] else 1)
