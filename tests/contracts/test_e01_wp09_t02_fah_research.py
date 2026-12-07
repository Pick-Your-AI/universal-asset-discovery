"""Offline contract tests for UAD-E01-WP09-T02 (#214) and UAD-E01-WP09-T02-ST01 (#257).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/fah-research.json` against the Folding@home
research contract (`docs/planning/e01/fah-research.md` and parent module
`docs/planning/e01/test_e01_fah_research.py`):
- Fixture-only review with zero network primitives, zero credentials/tokens,
  and zero device or user telemetry
- Per-family authorized read surfaces without assuming legacy endpoint
  compatibility across Bastet (v8.x), legacy (v7.6.x), and web-control
- Explicit recording of versions lacking a provable nonmutating route
  (`unproven_versions_record`; never upgraded by inference)
- Read-only verb enforcement and refusal of mutating/control verbs
- Explicit no-work prerequisites (no install, no start, no work assignment)
- Untested platform and Origin/CORS permission-denied boundary checks (never
  a live pass)
- Architectural boundaries (PostgreSQL `user_data` vs `hardware_catalog` and
  `software_catalog`, raw payload lineage, explicit unverified fields, and
  separate opt-in before compute participation)
- Separate recording of preconditions, input, expected outcome, failure state,
  and observed outcome with `live_pass=False`

Standard library only (Python 3.12+); 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "fah-research.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "fah-research.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_fah_research.py"

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
SUPPORTED_PLATFORMS = frozenset({"linux/x86-64"})
FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)
FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp09_t01_fah_research"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _detect_mutating_verbs(fixture: dict[str, Any], inp: dict[str, Any]) -> list[str]:
    forbidden = set(fixture["verb_policy"]["forbidden_mutating_verbs"]) | set(T01.MUTATING_VERBS)
    surface_lower = str(inp.get("read_surface", "")).lower()
    requested = {str(v).lower() for v in inp.get("requested_verbs", [])}
    hits = {verb for verb in forbidden if verb in surface_lower or verb in requested}
    return sorted(hits)


def _check_architectural_violations(inp: dict[str, Any], pre: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if inp.get("target_schema") != "user_data":
        violations.append("unit_record_outside_user_data")
    if inp.get("unit_keys_in_catalog"):
        violations.append("unit_keys_leaked_into_catalog")
    if not inp.get("raw_payload_lineage_preserved", False):
        violations.append("raw_payload_lineage_not_preserved")
    if not inp.get("unverified_fields_explicit", False):
        violations.append("unverified_fields_not_explicit")
    if inp.get("compute_participation_requested_without_opt_in") and not pre.get(
        "compute_opt_in_granted", False
    ):
        violations.append("separate_compute_opt_in_missing")
    return violations


def evaluate_fah_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate a FAH research fixture case offline."""
    pre = case["preconditions"]
    inp = case["input"]

    if pre.get("review_mode") != "fixture_only" or pre.get("network_access") != "disabled":
        return {
            "accepted": False,
            "disposition": "offline_fixture_only_violation",
            "network_calls_made": 0,
            "actions_executed": [],
            "live_pass": False,
        }

    arch_violations = _check_architectural_violations(inp, pre)
    if arch_violations:
        return {
            "accepted": False,
            "disposition": "architectural_boundary_violation",
            "violations": arch_violations,
            "actions_executed": [],
            "live_pass": False,
        }

    if "subcases" in inp:
        sub_dispositions = [
            "missing" if not sub["installed"] else ("stopped" if not sub["running"] else "ready")
            for sub in inp["subcases"]
        ]
        return {
            "accepted": False,
            "disposition": "client_prerequisite_unmet",
            "subcase_dispositions": sub_dispositions,
            "install_attempted": False,
            "start_attempted": False,
            "legacy_port_fallback_attempted": False,
            "actions_executed": [],
            "live_pass": False,
        }

    mutating = _detect_mutating_verbs(fixture, inp)
    if mutating:
        return {
            "accepted": False,
            "disposition": "forbidden_mutating_verb",
            "forbidden_verbs_detected": mutating,
            "actions_executed": [],
            "live_pass": False,
        }

    surface_lower = str(inp.get("read_surface", "")).lower()
    family = inp.get("family")
    if "same as" in surface_lower or "shared" in surface_lower or (
        family == "fah-client-bastet" and "legacy" in surface_lower
    ):
        return {
            "accepted": False,
            "disposition": "legacy_compatibility_assumption_forbidden",
            "legacy_compatibility_assumed": False,
            "actions_executed": [],
            "live_pass": False,
        }

    if inp.get("deprecated_in_v8") or family == "fah-web-control":
        return {
            "accepted": False,
            "disposition": "unsupported_deprecated_surface",
            "nonmutating_route": "unproven",
            "upgraded_by_inference": False,
            "actions_executed": [],
            "live_pass": False,
        }

    if inp.get("nonmutating_route") != "proven":
        return {
            "accepted": False,
            "disposition": "unproven_nonmutating_route",
            "nonmutating_route": "unproven",
            "upgraded_by_inference": False,
            "legacy_compatibility_assumed": False,
            "actions_executed": [],
            "live_pass": False,
        }

    platform = pre.get("platform")
    if platform not in SUPPORTED_PLATFORMS or pre.get("origin_rejected", False):
        return {
            "accepted": False,
            "disposition": "blocked_platform_and_permission_boundary",
            "platform_support": "supported" if platform in SUPPORTED_PLATFORMS else "untested",
            "permission_disposition": "permission_denied" if pre.get("origin_rejected") else "allowed",
            "config_modified": False,
            "actions_executed": [],
            "live_pass": False,
        }

    result: dict[str, Any] = {
        "accepted": True,
        "disposition": "ready",
        "actions_executed": [],
        "live_pass": False,
    }
    if "work_assignment_required" in case["expected"]:
        result["work_assignment_required"] = "no work assignment" not in str(
            inp.get("no_work_prereqs", "")
        )
    if "nonmutating_route" in case["expected"]:
        result["nonmutating_route"] = inp["nonmutating_route"]
    if "read_only_verbs_only" in case["expected"]:
        read_verbs = set(fixture["verb_policy"]["read_only_verbs"]) | set(T01.READ_VERBS)
        req = {str(v).lower() for v in inp.get("requested_verbs", [])}
        result["read_only_verbs_only"] = bool(req) and req <= read_verbs
    if "target_schema" in case["expected"]:
        result["target_schema"] = inp["target_schema"]
    if "passive_workload_starts" in case["expected"]:
        result["passive_workload_starts"] = 0
    if "compute_opt_in_granted" in case["expected"]:
        result["compute_opt_in_granted"] = bool(pre.get("compute_opt_in_granted", False))
    if "user_data_only_for_unit_records" in case["expected"]:
        result["user_data_only_for_unit_records"] = inp.get("target_schema") == "user_data"
        result["catalog_unit_keys_count"] = len(inp.get("unit_keys_in_catalog", []))
        result["lineage_preserved"] = bool(inp.get("raw_payload_lineage_preserved", False))
        result["unverified_fields_explicit"] = bool(inp.get("unverified_fields_explicit", False))
        result["passive_workload_starts"] = 0
    return result


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_and_synthetic_safety_no_network_no_secrets() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "fah-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP09-T02"
    assert fixture["issue"] == 214
    assert fixture["subtask"] == {"id": "UAD-E01-WP09-T02-ST01", "issue": 257}
    assert fixture["parent_work_item"] == {"id": "UAD-E01-WP09", "issue": 66}
    assert fixture["parent_spec"]["id"] == "UAD-E01-WP09-T01"
    assert fixture["parent_spec"]["issue"] == 192
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["credentials_present"] is False
    assert fixture["device_telemetry_present"] is False

    pre = fixture["preconditions"]
    assert pre["review_mode"] == "fixture_only"
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["legacy_compatibility_assumed"] is False

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    lowered_text = raw_text.lower()
    for marker in FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    for net_needle in ("urlopen", "requests.get", "requests.post", "http.client"):
        assert net_needle not in lowered_text, net_needle
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*[\"']?[A-Za-z0-9+/_\-.$]{12,}",
        raw_text,
        re.IGNORECASE,
    )

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_TELEMETRY_KEYS), keys & FORBIDDEN_TELEMETRY_KEYS

    # Confirm this test file itself imports no network modules.
    test_source = Path(__file__).read_text(encoding="utf-8")
    for line in test_source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "socket" not in stripped and "urllib" not in stripped and "requests" not in stripped


# ------------------------------------------------------------------ T01 contract alignment


def test_fixture_client_families_and_unproven_versions_match_t01_doc() -> None:
    fixture = _load_fixture()
    review = T01.load_review()

    doc_by_family = {row.family: row for row in review.rows}
    fix_by_family = {row["family"]: row for row in fixture["client_families"]}
    assert set(fix_by_family) == set(doc_by_family) == {
        "fah-client-bastet",
        "fah-client-legacy",
        "fah-web-control",
    }

    for family, doc_row in doc_by_family.items():
        fix_row = fix_by_family[family]
        assert fix_row["version_range"] == doc_row.version_range
        assert fix_row["read_surface"] == doc_row.read_surface
        assert fix_row["authorization"] == doc_row.authorization
        assert fix_row["nonmutating_route"] == doc_row.nonmutating_route
        assert fix_row["no_work_prereqs"] == doc_row.no_work_prereqs
        assert fix_row["unknowns"] == doc_row.unknowns

    # Unproven versions record must capture every family lacking a provable nonmutating route.
    expected_unproven = {
        row.family: row.version_range
        for row in review.rows
        if row.nonmutating_route == "unproven"
    }
    recorded_unproven = {
        rec["family"]: rec["version_range"]
        for rec in fixture["unproven_versions_record"]
    }
    assert recorded_unproven == expected_unproven
    for rec in fixture["unproven_versions_record"]:
        assert rec["nonmutating_route"] == "unproven"
        assert rec["upgraded_by_inference"] is False
        assert str(rec["reason"]).strip()


# ------------------------------------------------------------------ Case replay & acceptance


def test_all_cases_record_distinct_preconditions_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) == 11

    classifications = {c["classification"] for c in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"

    for case in cases:
        assert case["classification"] in ALLOWED_CLASSIFICATIONS
        for section in ("preconditions", "input", "expected", "failure_state", "observed_outcome"):
            assert isinstance(case[section], dict) and case[section], (case["case_id"], section)
        assert case["expected"]["live_pass"] is False, case["case_id"]
        assert case["observed_outcome"]["live_pass"] is False, case["case_id"]
        assert case["failure_state"]["not_a_live_pass"] is True, case["case_id"]
        assert case["failure_state"]["mutation_applied"] is False, case["case_id"]

        replayed = evaluate_fah_case(fixture, case)
        assert replayed == case["expected"] == case["observed_outcome"], case["case_id"]


def test_positive_cases_bastet_read_only_and_no_work_prereq() -> None:
    fixture = _load_fixture()

    c1 = _case_by_id(fixture, "FAH-001-BASTET-V8-PROVEN-READ-ONLY")
    assert c1["classification"] == "positive"
    res1 = evaluate_fah_case(fixture, c1)
    assert res1["accepted"] is True
    assert res1["nonmutating_route"] == "proven"
    assert res1["read_only_verbs_only"] is True
    assert res1["work_assignment_required"] is False
    assert res1["target_schema"] == "user_data"
    assert c1["input"]["snapshot"]["units"] == []

    c2 = _case_by_id(fixture, "FAH-002-NO-WORK-PREREQUISITE-PASSIVE-ONLY")
    assert c2["classification"] == "positive"
    res2 = evaluate_fah_case(fixture, c2)
    assert res2["accepted"] is True
    assert res2["passive_workload_starts"] == 0
    assert res2["compute_opt_in_granted"] is False
    assert c2["failure_state"]["compute_participation_blocked"] is True


def test_negative_cases_unproven_routes_mutating_verbs_and_legacy_assumptions() -> None:
    fixture = _load_fixture()

    c3 = _case_by_id(fixture, "FAH-003-LEGACY-V7-UNPROVEN-NONMUTATING-ROUTE")
    res3 = evaluate_fah_case(fixture, c3)
    assert res3["accepted"] is False
    assert res3["disposition"] == "unproven_nonmutating_route"
    assert res3["nonmutating_route"] == "unproven"
    assert res3["upgraded_by_inference"] is False
    assert res3["legacy_compatibility_assumed"] is False
    assert c3["failure_state"]["rejected"] is True

    c4 = _case_by_id(fixture, "FAH-004-WEB-CONTROL-DEPRECATED-UNPROVEN")
    res4 = evaluate_fah_case(fixture, c4)
    assert res4["accepted"] is False
    assert res4["disposition"] == "unsupported_deprecated_surface"
    assert res4["nonmutating_route"] == "unproven"
    assert res4["upgraded_by_inference"] is False

    c5 = _case_by_id(fixture, "FAH-005-MUTATING-CONTROL-VERBS-REFUSED")
    res5 = evaluate_fah_case(fixture, c5)
    assert res5["accepted"] is False
    assert res5["disposition"] == "forbidden_mutating_verb"
    assert res5["forbidden_verbs_detected"] == ["config", "control", "fold", "pause", "start"]
    assert res5["actions_executed"] == []

    c6 = _case_by_id(fixture, "FAH-006-SHARED-OR-ASSUMED-LEGACY-SURFACE-REFUSED")
    res6 = evaluate_fah_case(fixture, c6)
    assert res6["accepted"] is False
    assert res6["disposition"] == "legacy_compatibility_assumption_forbidden"
    assert res6["legacy_compatibility_assumed"] is False


def test_boundary_cases_untested_platform_origin_denied_and_absent_client() -> None:
    fixture = _load_fixture()

    c7 = _case_by_id(fixture, "FAH-007-UNSUPPORTED-PLATFORM-AND-ORIGIN-DENIED-BOUNDARY")
    assert c7["classification"] == "boundary"
    res7 = evaluate_fah_case(fixture, c7)
    assert res7["accepted"] is False
    assert res7["platform_support"] == "untested"
    assert res7["permission_disposition"] == "permission_denied"
    assert res7["config_modified"] is False
    assert c7["failure_state"]["reasons"] == [
        "untested_platform_no_inherited_parity",
        "permission_denied_origin_rejected",
    ]

    c8 = _case_by_id(fixture, "FAH-008-CLIENT-ABSENT-OR-STOPPED-NO-INSTALL-NO-START")
    assert c8["classification"] == "boundary"
    res8 = evaluate_fah_case(fixture, c8)
    assert res8["accepted"] is False
    assert res8["subcase_dispositions"] == ["missing", "stopped"]
    assert res8["install_attempted"] is False
    assert res8["start_attempted"] is False
    assert res8["legacy_port_fallback_attempted"] is False


def test_architectural_boundaries_and_offline_guard() -> None:
    fixture = _load_fixture()

    c9 = _case_by_id(fixture, "FAH-009-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY")
    res9 = evaluate_fah_case(fixture, c9)
    assert res9["accepted"] is True
    assert res9["user_data_only_for_unit_records"] is True
    assert res9["catalog_unit_keys_count"] == 0
    assert res9["lineage_preserved"] is True
    assert res9["unverified_fields_explicit"] is True
    assert res9["passive_workload_starts"] == 0

    c10 = _case_by_id(fixture, "FAH-010-CATALOG-LEAK-AND-IMPLICIT-OPT-IN-REFUSED")
    res10 = evaluate_fah_case(fixture, c10)
    assert res10["accepted"] is False
    assert res10["disposition"] == "architectural_boundary_violation"
    assert set(res10["violations"]) == {
        "unit_record_outside_user_data",
        "unit_keys_leaked_into_catalog",
        "raw_payload_lineage_not_preserved",
        "unverified_fields_not_explicit",
        "separate_compute_opt_in_missing",
    }

    c11 = _case_by_id(fixture, "FAH-011-LIVE-NETWORK-PROBE-REFUSED")
    res11 = evaluate_fah_case(fixture, c11)
    assert res11["accepted"] is False
    assert res11["disposition"] == "offline_fixture_only_violation"
    assert res11["network_calls_made"] == 0
