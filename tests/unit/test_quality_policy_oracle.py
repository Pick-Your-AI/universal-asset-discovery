"""Offline QA policy oracle tests for docs/quality/strategy.md.

Enforces the fixture-grade, evidence-grade, negative-control and approval
policies in the quality strategy: matrix rules (owner, tier, grade,
disposition, staleness, emulator-vs-native, unsupported-is-never-pass) and
the mandatory negative controls, with hand-curated invalid cases.
Python 3.12 standard library + pytest only.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
STRATEGY_PATH = ROOT / "docs" / "quality" / "strategy.md"
VALID_TIERS = {"F0", "F1", "F2", "F3"}
VALID_GRADES = {"offline-synthetic", "offline-replay", "emulator", "approved-native"}
VALID_DISPOSITIONS = {"block-merge", "block-release", "quarantine-unverified", "fail-closed"}


def load_strategy_text() -> str:
    return STRATEGY_PATH.read_text(encoding="utf-8")


def load_policy_matrix() -> dict:
    text = load_strategy_text()
    match = re.search(r"```json\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    assert match is not None, "Embedded JSON policy matrix not found in docs/quality/strategy.md"
    return json.loads(match.group(1))


def evaluate_policy_record(record: dict, max_age_days: int = 30) -> list[str]:
    """Validate a single QA gate or fixture coverage record; return list of violation codes."""
    errors: list[str] = []
    owner = str(record.get("owner", "")).strip()
    if not owner:
        errors.append("missing_owner")
    elif not (ROOT / "prompts" / "roles" / f"{owner}.md").is_file():
        errors.append(f"unknown_owner_role:{owner}")

    tier = record.get("tier")
    if tier not in VALID_TIERS:
        errors.append(f"invalid_tier:{tier}")

    grade = record.get("evidence_grade")
    if grade not in VALID_GRADES:
        errors.append(f"invalid_evidence_grade:{grade}")

    if record.get("failure_disposition") not in VALID_DISPOSITIONS:
        errors.append("invalid_failure_disposition")

    age = record.get("evidence_age_days", 0)
    if isinstance(age, bool) or not isinstance(age, int) or age < 0 or age > max_age_days:
        errors.append("stale_or_invalid_evidence")

    actual_env = record.get("actual_environment")
    if grade == "approved-native" and actual_env is not None and actual_env != "approved-native-host":
        errors.append("emulator_labeled_native")

    status = record.get("status")
    coverage = record.get("coverage")
    if record.get("unsupported_capability") is True and status == "pass":
        errors.append("unsupported_marked_as_pass")

    if coverage == "not_run" or status == "not_run":
        if not str(record.get("reason", "")).strip():
            errors.append("not_run_missing_reason")
        if not str(record.get("next_action", "")).strip():
            errors.append("not_run_missing_next_action")

    return errors


def evaluate_policy_suite(records: list[dict], max_age_days: int = 30) -> dict:
    """Evaluate a suite of coverage/gate records; fail if any record has violations."""
    violations: list[dict] = []
    for idx, rec in enumerate(records):
        rec_errors = evaluate_policy_record(rec, max_age_days=max_age_days)
        if rec_errors:
            violations.append({"index": idx, "id": rec.get("id"), "errors": rec_errors})
    return {"passed": len(violations) == 0, "violations": violations}


def test_strategy_matrix_covers_all_sources_safety_invariants_and_6a_gates() -> None:
    matrix = load_policy_matrix()
    gates = matrix["gates"]
    source_matrix = json.loads((ROOT / "project" / "source-matrix.yaml").read_text(encoding="utf-8"))
    expected_sources = {src["id"] for src in source_matrix["sources"]}
    mapped_sources = {g["target"] for g in gates if g["category"] == "source"}
    assert expected_sources <= mapped_sources

    gate_ids = {g["id"] for g in gates}
    assert {"6A-SEC", "6A-ARCH", "6A-SRE", "6A-QA"} <= gate_ids
    assert {
        "INV-THREE-SCHEMAS",
        "INV-PASSIVE-DISCOVERY",
        "INV-PROVENANCE-LINEAGE",
        "INV-TENANT-ISOLATION",
        "INV-UNPRIVILEGED-CI",
    } <= gate_ids

    for gate in gates:
        env = "approved-native-host" if gate["evidence_grade"] == "approved-native" else gate["evidence_grade"]
        rec = {
            **gate,
            "actual_environment": env,
            "evidence_age_days": 0,
            "coverage": "complete",
            "status": "pass",
        }
        assert evaluate_policy_record(rec, max_age_days=matrix["max_evidence_age_days"]) == []


def test_strategy_matrix_maps_every_platform_row() -> None:
    matrix = load_policy_matrix()
    gates = matrix["gates"]
    platform_matrix = json.loads(
        (ROOT / "project" / "platform-matrix.yaml").read_text(encoding="utf-8")
    )
    expected = {platform["platform"] for platform in platform_matrix["platforms"]}
    mapped: set[str] = set()
    for gate in gates:
        if gate["category"] == "platform":
            mapped |= set(gate.get("platforms", []))
    assert expected <= mapped, f"unmapped platform rows: {sorted(expected - mapped)}"
    assert mapped <= expected, f"phantom platform rows: {sorted(mapped - expected)}"


def test_oracle_rejects_missing_owner_stale_evidence_emulator_native_and_unsupported_pass() -> None:
    base = {
        "id": "CASE-BASE",
        "owner": "QA_ENGINEER",
        "tier": "F2",
        "evidence_grade": "emulator",
        "actual_environment": "emulator",
        "failure_disposition": "block-release",
        "evidence_age_days": 1,
        "coverage": "complete",
        "status": "pass",
    }

    missing_owner = {**base, "owner": ""}
    assert "missing_owner" in evaluate_policy_record(missing_owner)

    stale = {**base, "evidence_age_days": 45}
    assert "stale_or_invalid_evidence" in evaluate_policy_record(stale)

    emulator_as_native = {
        **base,
        "evidence_grade": "approved-native",
        "actual_environment": "emulator",
    }
    assert "emulator_labeled_native" in evaluate_policy_record(emulator_as_native)

    unsupported_pass = {**base, "unsupported_capability": True, "status": "pass"}
    assert "unsupported_marked_as_pass" in evaluate_policy_record(unsupported_pass)


def test_policy_fixture_three_invalid_records_fail_and_valid_mixed_coverage_passes() -> None:
    invalid_records = [
        {
            "id": "BAD-1-MISSING-OWNER",
            "owner": "",
            "tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "failure_disposition": "block-merge",
            "evidence_age_days": 0,
            "coverage": "complete",
            "status": "pass",
        },
        {
            "id": "BAD-2-STALE-AND-EMULATOR-NATIVE",
            "owner": "APPLE_MDM_ENGINEER",
            "tier": "F3",
            "evidence_grade": "approved-native",
            "actual_environment": "emulator",
            "failure_disposition": "block-release",
            "evidence_age_days": 60,
            "coverage": "partial",
            "status": "pass",
        },
        {
            "id": "BAD-3-NOT-RUN-NO-REASON-OR-NEXT-ACTION",
            "owner": "PLATFORM_COMPATIBILITY_ENGINEER",
            "tier": "F2",
            "evidence_grade": "emulator",
            "actual_environment": "emulator",
            "failure_disposition": "quarantine-unverified",
            "evidence_age_days": 2,
            "coverage": "not_run",
            "status": "not_run",
            "reason": "",
            "next_action": "",
        },
    ]
    invalid_result = evaluate_policy_suite(invalid_records)
    assert invalid_result["passed"] is False
    assert len(invalid_result["violations"]) == 3

    valid_mixed_coverage = [
        {
            "id": "GOOD-1-COMPLETE",
            "owner": "BOINC_ENGINEER",
            "tier": "F1",
            "evidence_grade": "offline-replay",
            "actual_environment": "offline",
            "failure_disposition": "block-merge",
            "evidence_age_days": 1,
            "coverage": "complete",
            "status": "pass",
        },
        {
            "id": "GOOD-2-PARTIAL",
            "owner": "LINUX_ENGINEER",
            "tier": "F2",
            "evidence_grade": "emulator",
            "actual_environment": "emulator",
            "failure_disposition": "block-release",
            "evidence_age_days": 5,
            "coverage": "partial",
            "status": "pass",
        },
        {
            "id": "GOOD-3-NOT-RUN-EXPLICIT",
            "owner": "APPLE_MDM_ENGINEER",
            "tier": "F3",
            "evidence_grade": "approved-native",
            "actual_environment": "approved-native-host",
            "failure_disposition": "quarantine-unverified",
            "evidence_age_days": 0,
            "coverage": "not_run",
            "status": "not_run",
            "reason": "Approved isolated Apple MDM enrollment lab unavailable in offline CI",
            "next_action": "Execute F3 MDM suite on enrolled test hardware during 6A-QA gate",
        },
    ]
    valid_result = evaluate_policy_suite(valid_mixed_coverage)
    assert valid_result["passed"] is True
    assert valid_result["violations"] == []


def test_negative_control_matrix_is_complete_and_well_formed() -> None:
    text = load_strategy_text()
    rows = [
        line.strip()
        for line in text.splitlines()
        if line.strip().startswith("| `NC-")
    ]
    assert len(rows) == 7, f"expected 7 negative controls, found {len(rows)}"

    control_ids: list[str] = []
    for row in rows:
        fields = [field.strip() for field in row.strip().strip("|").split("|")]
        assert len(fields) == 4, f"malformed negative-control row: {row}"
        control_id, scenario, expected, disposition = fields
        control_id = control_id.strip("`")
        disposition = disposition.strip("`")
        assert re.fullmatch(r"NC-\d{2}", control_id)
        assert scenario and expected, f"empty scenario/expected in {control_id}"
        assert disposition in VALID_DISPOSITIONS, f"invalid disposition in {control_id}"
        control_ids.append(control_id)

    assert control_ids == [f"NC-{i:02d}" for i in range(1, 8)]
    assert len(set(control_ids)) == len(control_ids)
    # The oracle itself must be a negative control: policy records that break
    # matrix rules are rejected at block-release severity.
    assert "NC-07" in control_ids


def test_strategy_distinguishes_human_approval_from_advisory_ai_checks() -> None:
    text = load_strategy_text().lower()
    assert "human-independent approval vs. advisory ai checks" in text
    assert re.search(r"never satisfy, approve, or close a gate", text)
    assert re.search(r"not the author", text)
    assert re.search(r"approval from someone other than the author", text)
    assert re.search(r"ai checks cannot move state", text)
