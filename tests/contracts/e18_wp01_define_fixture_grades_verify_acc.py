"""Offline stdlib-only verifier for UAD-E18-WP01-T01 (#1343).

Verifies fixture tiers (F0-F3), evidence grades (offline-synthetic,
offline-replay, emulator, approved-native), gate ownership, failure
dispositions, explicit unsupported input handling, human-independent vs
advisory-AI approval boundaries, and PostgreSQL three-collection /
passive-discovery invariants across:
  - docs/quality/strategy.md (baseline pinned policy matrix)
  - docs/quality/define-fixture-grades-verify-acc.md (T01 companion spec)
  - tests/fixtures/quality/e18-wp01-fixture-grades-gate-matrix.json
  - project/source-matrix.yaml and project/platform-matrix.yaml
  - schemas/observations/v1.json and tests/fixtures/observations/dual-source.json
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

VALID_TIERS = frozenset({"F0", "F1", "F2", "F3"})
VALID_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "emulator", "approved-native"}
)
TIER_TO_GRADE: dict[str, str] = {
    "F0": "offline-synthetic",
    "F1": "offline-replay",
    "F2": "emulator",
    "F3": "approved-native",
}
TIER_TO_ENV: dict[str, str] = {
    "F0": "offline",
    "F1": "offline",
    "F2": "emulator",
    "F3": "approved-native-host",
}
VALID_ACTUAL_ENVS = frozenset({"offline", "emulator", "approved-native-host"})
VALID_DISPOSITIONS = frozenset(
    {"block-merge", "block-release", "quarantine-unverified", "fail-closed"}
)
VALID_COVERAGES = frozenset({"complete", "partial", "not_run"})
VALID_STATUSES = frozenset({"pass", "fail", "unsupported", "not_run"})
UNSUPPORTED_INPUT_STATUSES = frozenset(
    {
        "unsupported",
        "os-permission-limited",
        "requires-mdm",
        "requires-enterprise-enrollment",
        "requires-additional-collector",
    }
)
REQUIRED_INVARIANTS = frozenset(
    {
        "INV-THREE-SCHEMAS",
        "INV-PASSIVE-DISCOVERY",
        "INV-PROVENANCE-LINEAGE",
        "INV-TENANT-ISOLATION",
        "INV-UNPRIVILEGED-CI",
    }
)
REQUIRED_6A_GATES = frozenset({"6A-SEC", "6A-ARCH", "6A-SRE", "6A-QA"})
FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "serial_number",
        "unit_serial",
        "raw_value",
        "raw_payload",
        "mac_address",
        "hostname",
    }
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class PolicyMatrixError(ValueError):
    """Fail-closed validation error carrying a deterministic error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def sha256_prefixed(path: Path) -> str:
    """Return 'sha256:<hex>' digest of path."""
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def extract_strategy_policy_matrix(strategy_text: str) -> dict[str, Any]:
    """Extract the embedded JSON gate policy matrix from docs/quality/strategy.md."""
    match = re.search(r"```json\s*(\{.*?\})\s*```", strategy_text, flags=re.DOTALL)
    if match is None:
        raise PolicyMatrixError(
            "missing_strategy_matrix",
            "Embedded JSON policy matrix not found in docs/quality/strategy.md",
        )
    return json.loads(match.group(1))


def parse_markdown_table(doc_text: str, block_name: str) -> list[dict[str, str]]:
    """Parse a pipe-delimited markdown table bounded by BEGIN/END HTML markers."""
    begin = f"<!-- BEGIN {block_name} -->"
    end = f"<!-- END {block_name} -->"
    if doc_text.count(begin) != 1 or doc_text.count(end) != 1:
        raise PolicyMatrixError(
            "missing_markdown_block",
            f"Markdown block {block_name!r} missing or duplicated",
        )
    block = doc_text.split(begin, 1)[1].split(end, 1)[0].strip()
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise PolicyMatrixError(
            "malformed_markdown_table",
            f"Markdown table {block_name!r} requires header, separator, and data rows",
        )

    def _cells(row_line: str) -> list[str]:
        parts = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", part) for part in parts]

    headers = _cells(lines[0])
    rows: list[dict[str, str]] = []
    for line in lines[2:]:
        values = _cells(line)
        if len(values) != len(headers):
            raise PolicyMatrixError(
                "malformed_markdown_table",
                f"Table {block_name!r} row column count {len(values)} != {len(headers)}",
            )
        rows.append(dict(zip(headers, values)))
    return rows


def verify_pinned_inputs(root: Path, pinned_inputs: dict[str, str]) -> list[str]:
    """Verify every pinned file exists on disk and matches its SHA-256 digest."""
    errors: list[str] = []
    if not pinned_inputs:
        return ["missing_pinned_inputs"]
    for rel_path, expected in sorted(pinned_inputs.items()):
        target = root / rel_path
        if not target.is_file():
            errors.append(f"missing_pinned_file:{rel_path}")
            continue
        actual = sha256_prefixed(target)
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}")
    return errors


def _validate_owner(record: dict[str, Any], root: Path) -> list[str]:
    owner = str(record.get("owner", "")).strip()
    if not owner:
        return ["missing_owner"]
    if not (root / "prompts" / "roles" / f"{owner}.md").is_file():
        return [f"unknown_owner_role:{owner}"]
    return []


def _validate_tier_grade_env(record: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    tier = record.get("tier")
    grade = record.get("evidence_grade")
    actual_env = record.get("actual_environment")

    if tier not in VALID_TIERS:
        errors.append(f"invalid_tier:{tier}")
    if grade not in VALID_GRADES:
        errors.append(f"invalid_evidence_grade:{grade}")
    if actual_env is not None and actual_env not in VALID_ACTUAL_ENVS:
        errors.append(f"invalid_actual_environment:{actual_env}")

    if tier in TIER_TO_GRADE and grade in VALID_GRADES and TIER_TO_GRADE[tier] != grade:
        errors.append("tier_grade_mismatch")

    if grade == "approved-native" and actual_env is not None and actual_env != "approved-native-host":
        errors.append("emulator_labeled_native")

    if tier in TIER_TO_ENV and actual_env in VALID_ACTUAL_ENVS and TIER_TO_ENV[tier] != actual_env:
        if grade != "approved-native" or actual_env == "approved-native-host":
            errors.append("tier_environment_mismatch")

    return errors


def _validate_freshness_and_versions(
    record: dict[str, Any],
    max_age_days: int,
    active_schema_version: str,
    superseded_collectors: frozenset[str],
) -> list[str]:
    errors: list[str] = []
    age = record.get("evidence_age_days", 0)
    if isinstance(age, bool) or not isinstance(age, int) or age < 0 or age > max_age_days:
        errors.append("stale_or_invalid_evidence")

    schema_ver = record.get("schema_version")
    if schema_ver is not None and schema_ver != active_schema_version:
        errors.append("superseded_schema_version")

    collector_ver = record.get("collector_version")
    if collector_ver is not None:
        if not isinstance(collector_ver, str) or not collector_ver.strip() or collector_ver in superseded_collectors:
            errors.append("superseded_collector_version")
    return errors


def _validate_status_and_coverage(record: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    status = record.get("status")
    coverage = record.get("coverage")

    if status not in VALID_STATUSES:
        errors.append(f"invalid_status:{status}")
    if coverage not in VALID_COVERAGES:
        errors.append(f"invalid_coverage:{coverage}")

    is_unsupported = (
        record.get("unsupported_capability") is True
        or record.get("input_status") in UNSUPPORTED_INPUT_STATUSES
    )
    if is_unsupported and status == "pass":
        errors.append("unsupported_marked_as_pass")

    if coverage == "not_run" and status == "pass":
        errors.append("not_run_marked_as_pass")

    if coverage == "not_run" or status in ("not_run", "unsupported") or is_unsupported:
        if not str(record.get("reason", "")).strip():
            errors.append("not_run_missing_reason")
        if not str(record.get("next_action", "")).strip():
            errors.append("not_run_missing_next_action")

    return errors


def _validate_approval_and_passive_boundaries(record: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if record.get("approved") is True:
        approval_source = record.get("approval_source")
        if approval_source == "advisory-ai" or record.get("advisory_only") is True:
            errors.append("advisory_ai_cannot_approve")
        author_id = str(record.get("author_id", "")).strip()
        reviewer_id = str(record.get("reviewer_id", "")).strip()
        if not reviewer_id or (author_id and reviewer_id == author_id):
            errors.append("self_approval_forbidden")

    if record.get("passive_only") is True and record.get("compute_opt_in_granted") is True:
        errors.append("compute_opt_in_violation")
    return errors


def evaluate_gate_record(
    record: dict[str, Any],
    root: Path,
    *,
    max_age_days: int = 30,
    active_schema_version: str = "1.0.0",
    superseded_collectors: frozenset[str] = frozenset({"fixture-0", "0.0.1-superseded"}),
) -> list[str]:
    """Validate a single acceptance gate or fixture evidence record fail-closed."""
    errors: list[str] = []
    errors.extend(_validate_owner(record, root))
    errors.extend(_validate_tier_grade_env(record))

    if record.get("failure_disposition") not in VALID_DISPOSITIONS:
        errors.append("invalid_failure_disposition")

    errors.extend(
        _validate_freshness_and_versions(
            record,
            max_age_days=max_age_days,
            active_schema_version=active_schema_version,
            superseded_collectors=superseded_collectors,
        )
    )
    errors.extend(_validate_status_and_coverage(record))
    errors.extend(_validate_approval_and_passive_boundaries(record))
    return errors


def verify_matrix_completeness(
    gates: list[dict[str, Any]],
    source_matrix: dict[str, Any],
    platform_matrix: dict[str, Any],
) -> list[str]:
    """Ensure every source, platform row, safety invariant, and 6A gate is mapped."""
    errors: list[str] = []
    expected_sources = {src["id"] for src in source_matrix.get("sources", [])}
    mapped_sources = {g["target"] for g in gates if g.get("category") == "source"}
    for missing_src in sorted(expected_sources - mapped_sources):
        errors.append(f"unmapped_source:{missing_src}")

    expected_platforms = {p["platform"] for p in platform_matrix.get("platforms", [])}
    mapped_platforms: set[str] = set()
    for gate in gates:
        if gate.get("category") == "platform":
            mapped_platforms.update(gate.get("platforms", []))
    for missing_plat in sorted(expected_platforms - mapped_platforms):
        errors.append(f"unmapped_platform:{missing_plat}")
    for phantom_plat in sorted(mapped_platforms - expected_platforms):
        errors.append(f"phantom_platform:{phantom_plat}")

    gate_ids = {g.get("id") for g in gates}
    for inv in sorted(REQUIRED_INVARIANTS - gate_ids):
        errors.append(f"missing_invariant:{inv}")
    for gate_6a in sorted(REQUIRED_6A_GATES - gate_ids):
        errors.append(f"missing_6a_gate:{gate_6a}")
    return errors


def evaluate_acceptance_gate_suite(
    records: list[dict[str, Any]],
    root: Path,
    *,
    max_age_days: int = 30,
    active_schema_version: str = "1.0.0",
    superseded_collectors: frozenset[str] = frozenset({"fixture-0", "0.0.1-superseded"}),
    source_matrix: dict[str, Any] | None = None,
    platform_matrix: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a list of gate records and optional source/platform completeness."""
    violations: list[dict[str, Any]] = []
    for idx, rec in enumerate(records):
        rec_errors = evaluate_gate_record(
            rec,
            root,
            max_age_days=max_age_days,
            active_schema_version=active_schema_version,
            superseded_collectors=superseded_collectors,
        )
        if rec_errors:
            violations.append({"index": idx, "id": rec.get("id"), "errors": rec_errors})

    completeness_errors: list[str] = []
    if source_matrix is not None and platform_matrix is not None:
        completeness_errors = verify_matrix_completeness(records, source_matrix, platform_matrix)

    return {
        "passed": len(violations) == 0 and len(completeness_errors) == 0,
        "violations": violations,
        "completeness_errors": completeness_errors,
    }


def _find_forbidden_keys(obj: Any, forbidden: frozenset[str], prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if key in forbidden:
                hits.append(path)
            hits.extend(_find_forbidden_keys(val, forbidden, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_forbidden_keys(item, forbidden, f"{prefix}[{idx}]"))
    return hits


def verify_three_collections_boundary(
    bundle: dict[str, Any],
    obs_schema: dict[str, Any],
) -> list[str]:
    """Verify PostgreSQL three-collection separation, provenance, and passive mode."""
    errors: list[str] = []
    if bundle.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_must_be_true")
    if bundle.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_must_be_false")
    if bundle.get("operational_approval_granted") is not False:
        errors.append("operational_approval_must_be_false")

    required_obs_fields = set(obs_schema.get("required", []))
    user_obs = bundle.get("user_data_observations", [])
    if not user_obs:
        errors.append("missing_user_data_observations")
    for idx, obs in enumerate(user_obs):
        missing = sorted(required_obs_fields - set(obs.keys()))
        if missing:
            errors.append(f"user_data_obs[{idx}]_missing:{','.join(missing)}")
        for uuid_field in ("source_id", "device_id", "observation_id"):
            val = obs.get(uuid_field)
            if not isinstance(val, str) or not UUID_RE.fullmatch(val):
                errors.append(f"user_data_obs[{idx}]_invalid_uuid:{uuid_field}")
        if obs.get("schema_version") != obs_schema["properties"]["schema_version"]["const"]:
            errors.append(f"user_data_obs[{idx}]_schema_version_mismatch")
        if obs.get("catalog_id") is None and obs.get("match_confidence") is not None:
            errors.append(f"user_data_obs[{idx}]_unmatched_nonzero_confidence")

    for schema_key in ("hardware_catalog_records", "software_catalog_records"):
        records = bundle.get(schema_key, [])
        if not records:
            errors.append(f"missing_{schema_key}")
            continue
        for idx, rec in enumerate(records):
            leaked = _find_forbidden_keys(rec, FORBIDDEN_CATALOG_UNIT_KEYS)
            for path in leaked:
                errors.append(f"catalog_unit_leak:{schema_key}[{idx}].{path}")

    return errors


def verify_doc_parity(
    companion_doc_text: str,
    strategy_text: str,
    fixture: dict[str, Any],
) -> list[str]:
    """Verify markdown tables in companion doc match strategy.md and JSON fixture."""
    errors: list[str] = []
    strategy_matrix = extract_strategy_policy_matrix(strategy_text)

    pinned_rows = parse_markdown_table(companion_doc_text, "pinned-inputs")
    doc_pins: dict[str, str] = {}
    for row in pinned_rows:
        match = re.search(r"\[`([^`]+)`\]", row["Artifact Path"])
        if not match:
            errors.append(f"malformed_pinned_path:{row['Artifact Path']}")
            continue
        doc_pins[match.group(1)] = row["SHA-256 Digest"]
    if doc_pins != fixture.get("pinned_inputs"):
        errors.append("pinned_inputs_table_mismatch")

    tier_rows = parse_markdown_table(companion_doc_text, "fixture-tiers")
    doc_tiers = [
        {
            "tier": r["Tier"],
            "name": r["Tier Name"],
            "evidence_grade": r["Evidence Grade"],
            "required_actual_environment": r["Required Actual Environment"],
        }
        for r in tier_rows
    ]
    fixture_tiers = [
        {
            "tier": t["tier"],
            "name": t["name"],
            "evidence_grade": t["evidence_grade"],
            "required_actual_environment": t["required_actual_environment"],
        }
        for t in fixture.get("fixture_tiers", [])
    ]
    if doc_tiers != fixture_tiers:
        errors.append("fixture_tiers_table_mismatch")

    gate_rows = parse_markdown_table(companion_doc_text, "gate-matrix")
    doc_gates = [
        {
            "id": r["Gate ID"],
            "category": r["Category"],
            "target": r["Target"],
            "owner": r["Owner Role"],
            "tier": r["Tier"],
            "evidence_grade": r["Evidence Grade"],
            "failure_disposition": r["Failure Disposition"],
        }
        for r in gate_rows
    ]
    strategy_gates = [
        {
            "id": g["id"],
            "category": g["category"],
            "target": g["target"],
            "owner": g["owner"],
            "tier": g["tier"],
            "evidence_grade": g["evidence_grade"],
            "failure_disposition": g["failure_disposition"],
        }
        for g in strategy_matrix.get("gates", [])
    ]
    if doc_gates != strategy_gates:
        errors.append("gate_matrix_doc_strategy_mismatch")

    unsupported_rows = parse_markdown_table(companion_doc_text, "unsupported-dispositions")
    doc_unsupported = [
        {
            "input_status": r["Platform / Input Status"],
            "recorded_status": r["Recorded Gate Status"],
            "counts_as_pass": r["Counts As Pass"] == "true",
        }
        for r in unsupported_rows
    ]
    fixture_unsupported = [
        {
            "input_status": u["input_status"],
            "recorded_status": u["recorded_status"],
            "counts_as_pass": u["counts_as_pass"],
        }
        for u in fixture.get("unsupported_dispositions", [])
    ]
    if doc_unsupported != fixture_unsupported:
        errors.append("unsupported_dispositions_table_mismatch")

    arch_rows = parse_markdown_table(companion_doc_text, "architectural-boundaries")
    if [r["PostgreSQL Schema"] for r in arch_rows] != [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]:
        errors.append("architectural_boundaries_schema_mismatch")

    return errors


def verify_deliverable(root: Path) -> dict[str, Any]:
    """Run full offline verification for UAD-E18-WP01-T01 (#1343)."""
    strategy_path = root / "docs" / "quality" / "strategy.md"
    companion_path = root / "docs" / "quality" / "define-fixture-grades-verify-acc.md"
    fixture_path = (
        root / "tests" / "fixtures" / "quality" / "e18-wp01-fixture-grades-gate-matrix.json"
    )
    source_matrix_path = root / "project" / "source-matrix.yaml"
    platform_matrix_path = root / "project" / "platform-matrix.yaml"
    obs_schema_path = root / "schemas" / "observations" / "v1.json"

    strategy_text = strategy_path.read_text(encoding="utf-8")
    companion_text = companion_path.read_text(encoding="utf-8")
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    source_matrix = json.loads(source_matrix_path.read_text(encoding="utf-8"))
    platform_matrix = json.loads(platform_matrix_path.read_text(encoding="utf-8"))
    obs_schema = json.loads(obs_schema_path.read_text(encoding="utf-8"))

    strategy_matrix = extract_strategy_policy_matrix(strategy_text)
    max_age = strategy_matrix["max_evidence_age_days"]

    pin_errors = verify_pinned_inputs(root, fixture.get("pinned_inputs", {}))
    parity_errors = verify_doc_parity(companion_text, strategy_text, fixture)
    completeness_errors = verify_matrix_completeness(
        strategy_matrix["gates"], source_matrix, platform_matrix
    )
    boundary_errors = verify_three_collections_boundary(
        fixture.get("three_collections_boundary", {}), obs_schema
    )
    positive_result = evaluate_acceptance_gate_suite(
        fixture.get("positive_gate_records", []),
        root,
        max_age_days=max_age,
        source_matrix=source_matrix,
        platform_matrix=platform_matrix,
    )

    all_errors = (
        pin_errors
        + parity_errors
        + completeness_errors
        + boundary_errors
        + ([] if positive_result["passed"] else ["positive_gate_suite_failed"])
    )
    return {
        "valid": len(all_errors) == 0,
        "errors": all_errors,
        "gate_count": len(strategy_matrix["gates"]),
        "source_count": len(source_matrix["sources"]),
        "platform_count": len(platform_matrix["platforms"]),
    }
