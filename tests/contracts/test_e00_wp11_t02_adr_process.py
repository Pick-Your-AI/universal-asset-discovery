"""Offline contract tests for UAD-E00-WP11-T02 (#171) and ST01 (#203).

Validates synthetic positive, negative, and boundary acceptance cases in
tests/fixtures/planning/e00/adr-process.json against the parent T01 ADR process
contract in docs/planning/e00/test_e00_adr_process.py and
docs/planning/e00/adr-process.md:
- Preservation of T01 top-level keys (`contract_version == "1.0.0"`, 3 valid ADRs)
- Lint rejection of missing alternatives (empty list or omitted field)
- Lint rejection of broken supersedes chains and supersedes cycles (2-node and self)
- Lint rejection of invalid statuses and deterministic multi-defect reporting
- Valid supersession chain (`supersedes` + `superseded_by`) and ordered ADR-NNNN index
- Status transition rubric (proposed->accepted, accepted->superseded, accepted->rejected)
- Separate unresolved licensing and privilege ADRs (refusing combined ADRs)
- Separate recording of inputs/preconditions, expected outcomes, failure states, and
  observed outcomes with explicit non-live unsupported platform/permission boundaries.

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "adr-process.json"
PARENT_CONTRACT_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_adr_process.py"
ADR_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "adr-process.md"

_REQUIRED_ADR_FIELDS = {
    "adr_id",
    "title",
    "status",
    "decision_date",
    "alternatives",
    "criteria",
    "owners",
    "review_state",
    "supersedes",
    "evidence_links",
}
_FORBIDDEN_SECRET_MARKERS = ("ghp_", "github_pat_", "BEGIN PRIVATE KEY")
_FORBIDDEN_TELEMETRY_KEYS = {
    "device_id",
    "mac_address",
    "serial_number",
    "hardware_serial",
    "hostname",
    "user_email",
    "ip_address",
}


def _load_parent_contract() -> Any:
    """Load the parent T01 ADR process module with sys.modules registered pre-exec."""
    mod_name = "e00_wp11_t01_adr_process_contract"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _resolve_case_adrs(fixture: dict[str, Any], case: dict[str, Any]) -> list[dict[str, Any]]:
    case_input = case["input"]
    if case_input.get("adrs_source") == "top_level_adrs":
        return copy.deepcopy(fixture["adrs"])
    return copy.deepcopy(case_input["adrs"])


def _evaluate_status_transition(transition: dict[str, Any]) -> str:
    """Evaluate a status transition against docs/planning/e00/adr-process.md Section 5."""
    pair = (transition.get("from_status"), transition.get("to_status"))
    has_date = bool(transition.get("decision_date"))
    has_owners = bool(transition.get("owners"))
    has_evidence = bool(transition.get("evidence_links"))
    has_supersedes = bool(transition.get("superseded_by_supersedes_recorded"))

    if pair == ("proposed", "accepted"):
        if has_date and has_owners and has_evidence:
            return "accepted"
        return "refused:missing_acceptance_requirements"
    if pair == ("accepted", "superseded"):
        if has_supersedes:
            return "accepted"
        return "refused:missing_superseding_adr_reference"
    if pair == ("accepted", "rejected"):
        if has_owners and has_evidence:
            return "accepted"
        return "refused:missing_rejection_requirements"
    return "refused:transition_outside_rubric"


def _check_decision_separation(adrs: list[dict[str, Any]]) -> str | None:
    """Ensure unresolved licensing and privileges are kept as separate ADRs."""
    for adr in adrs:
        domains = {str(d).lower() for d in adr.get("decision_domains", [])}
        if {"licensing", "privileges"} <= domains:
            return "combined_licensing_and_privileges_refused"
    return None


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k))
            keys.update(_collect_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_CONTRACT_PATH.is_file()
    assert ADR_DOC_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs" / "planning" / "e00",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_architectural_constraints_and_no_secrets_or_telemetry() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "adr-process.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E00-WP11-T02"
    assert fixture["issue"] == 171
    assert fixture["subtask"] == {"id": "UAD-E00-WP11-T02-ST01", "issue": 203}
    assert fixture["parent_issue"] == 54
    assert fixture["parent_contract"] == "docs/planning/e00/adr-process.md"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["passive_discovery_only"] is True
    assert fixture["compute_opt_in_default"] is False
    assert fixture["collection_isolation"] == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
        "governance_only": True,
    }

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["validator_mode"] == "read_only"
    assert pre["supported_statuses"] == ["proposed", "accepted", "superseded", "rejected"]
    assert "live_github_write" in pre["unsupported_operations"]

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)

    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), found_keys & _FORBIDDEN_TELEMETRY_KEYS


def test_t01_baseline_adrs_preserved_and_pass_parent_lint() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    baseline = fixture["adrs"]

    assert len(baseline) == 3
    assert [adr["adr_id"] for adr in baseline] == ["ADR-0001", "ADR-0002", "ADR-0003"]
    for adr in baseline:
        assert _REQUIRED_ADR_FIELDS <= adr.keys(), adr["adr_id"]
        assert re.fullmatch(r"ADR-\d{4}", adr["adr_id"]), adr["adr_id"]
    assert parent.lint(baseline) == []


def test_cases_cover_positive_negative_and_boundary_with_valid_preconditions() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids))
    assert {c["kind"] for c in cases} == {"positive", "negative", "boundary"}

    for case in cases:
        assert {"case_id", "kind", "description", "preconditions", "input", "expected", "failure_state", "observed"} <= case.keys()
        pre = case["preconditions"]
        assert pre["read_only"] is True, case["case_id"]
        assert pre["live_operations_allowed"] is False, case["case_id"]
        assert pre["network_access"] == "disabled", case["case_id"]
        assert case["observed"]["live_pass_claimed"] is False, case["case_id"]
        assert case["observed"]["live_operations_executed"] == 0, case["case_id"]
        assert case["failure_state"]["apply_blocked"] is True, case["case_id"]


def test_every_lint_and_transition_case_matches_parent_contract() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()

    for case in fixture["cases"]:
        cid = case["case_id"]
        expected = case["expected"]
        observed = case["observed"]

        if "transitions" in case["input"]:
            actual_results = [
                _evaluate_status_transition(item) for item in case["input"]["transitions"]
            ]
            assert actual_results == expected["transition_results"], cid
            assert actual_results == observed["transition_results"], cid
            continue

        adrs = _resolve_case_adrs(fixture, case)
        actual_errors = parent.lint(adrs)
        assert actual_errors == expected["lint_errors"], cid
        assert actual_errors == observed["lint_errors"], cid

        separation_error = _check_decision_separation(adrs)
        if "separation_error" in expected:
            assert separation_error == expected["separation_error"], cid
            assert separation_error == observed["separation_error"], cid
        else:
            assert separation_error is None, cid

        if "ordered_index" in expected:
            assert [adr["adr_id"] for adr in adrs] == expected["ordered_index"], cid


def test_lint_rejects_missing_alternatives_broken_supersedes_and_cycles() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    by_id = {c["case_id"]: c for c in fixture["cases"]}

    empty_alt = by_id["ADR-05-NEG-MISSING-ALTERNATIVES-EMPTY-LIST"]
    assert parent.lint(_resolve_case_adrs(fixture, empty_alt)) == ["ADR-9001: missing_alternatives"]

    omitted_alt = by_id["ADR-06-NEG-MISSING-ALTERNATIVES-KEY-OMITTED"]
    assert parent.lint(_resolve_case_adrs(fixture, omitted_alt)) == ["ADR-9002: missing_alternatives"]

    broken = by_id["ADR-07-NEG-BROKEN-SUPERSEDES-CHAIN"]
    assert parent.lint(_resolve_case_adrs(fixture, broken)) == [
        "ADR-9003: broken_supersedes_chain:ADR-9999"
    ]

    cycle = by_id["ADR-08-NEG-SUPERSEDES-CYCLE"]
    assert parent.lint(_resolve_case_adrs(fixture, cycle)) == [
        "supersedes_cycle:ADR-9004<->ADR-9005",
        "supersedes_cycle:ADR-9005<->ADR-9004",
    ]

    self_cycle = by_id["ADR-14-BND-SELF-SUPERSEDES-CYCLE"]
    assert parent.lint(_resolve_case_adrs(fixture, self_cycle)) == [
        "supersedes_cycle:ADR-9010<->ADR-9010"
    ]

    combined = by_id["ADR-10-NEG-COMBINED-LINT-FAILURES"]
    assert parent.lint(_resolve_case_adrs(fixture, combined)) == [
        "ADR-9007: broken_supersedes_chain:ADR-9998",
        "ADR-9007: invalid_status",
        "ADR-9007: missing_alternatives",
    ]


def test_valid_supersession_chain_and_proposed_null_date_boundary() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    by_id = {c["case_id"]: c for c in fixture["cases"]}

    chain_case = by_id["ADR-02-POS-VALID-SUPERSESSION-CHAIN"]
    chain_adrs = _resolve_case_adrs(fixture, chain_case)
    assert parent.lint(chain_adrs) == []
    assert chain_adrs[0]["status"] == "superseded"
    assert chain_adrs[0]["superseded_by"] == "ADR-0102"
    assert chain_adrs[1]["status"] == "accepted"
    assert chain_adrs[1]["supersedes"] == ["ADR-0101"]

    proposed_case = by_id["ADR-13-BND-PROPOSED-NULL-DECISION-DATE-VALID"]
    proposed_adrs = _resolve_case_adrs(fixture, proposed_case)
    assert proposed_adrs[0]["status"] == "proposed"
    assert proposed_adrs[0]["decision_date"] is None
    assert parent.lint(proposed_adrs) == []


def test_licensing_and_privileges_separation_and_status_rubric() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    by_id = {c["case_id"]: c for c in fixture["cases"]}

    separate = by_id["ADR-03-POS-SEPARATE-LICENSING-AND-PRIVILEGE-ADRS"]
    separate_adrs = _resolve_case_adrs(fixture, separate)
    assert len(separate_adrs) == 2
    assert {adr["decision_domain"] for adr in separate_adrs} == {"licensing", "privileges"}
    assert parent.lint(separate_adrs) == []
    assert _check_decision_separation(separate_adrs) is None

    combined = by_id["ADR-12-NEG-COMBINED-LICENSING-AND-PRIVILEGES-REFUSED"]
    combined_adrs = _resolve_case_adrs(fixture, combined)
    assert parent.lint(combined_adrs) == []
    assert _check_decision_separation(combined_adrs) == "combined_licensing_and_privileges_refused"


def test_unsupported_platforms_and_missing_permissions_not_claimed_as_live_pass() -> None:
    parent = _load_parent_contract()
    fixture = _load_fixture()
    by_id = {c["case_id"]: c for c in fixture["cases"]}

    boundary = by_id["ADR-15-BND-UNSUPPORTED-PLATFORM-AND-MISSING-PERMISSIONS-NOT-LIVE-PASS"]
    pre = boundary["preconditions"]
    assert pre["unsupported_platforms"] == ["windows_unverified_offline_runner"]
    assert pre["missing_permissions"] == ["write:repo_protected_branch"]
    assert pre["compute_opt_in"] is False
    assert pre["passive_discovery_only"] is True
    assert boundary["expected"]["live_pass_claimed"] is False
    assert boundary["expected"]["unsupported_platforms_status"] == "not_run"
    assert boundary["expected"]["missing_permissions_status"] == "blocked_without_permission"
    assert boundary["observed"]["status"] == "not_live_pass"
    assert boundary["observed"]["live_pass_claimed"] is False
    assert boundary["observed"]["live_operations_executed"] == 0
    assert parent.lint(_resolve_case_adrs(fixture, boundary)) == []


def test_observed_outcomes_recorded_separately_for_all_cases() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    outcomes = fixture["observed_outcomes"]

    assert set(outcomes) == {c["case_id"] for c in cases}
    for case in cases:
        cid = case["case_id"]
        record = outcomes[cid]
        assert record["input_summary"]
        assert record["expected"]["disposition"] == case["expected"]["disposition"], cid
        assert record["observed_outcome"]["disposition"] == case["observed"]["disposition"], cid
        assert record["observed_outcome"]["read_only_enforced"] is True, cid
        assert record["observed_outcome"]["live_pass_claimed"] is False, cid
        assert record["observed_outcome"]["live_operations_executed"] == 0, cid
        assert record["failure_state"]["apply_blocked"] is True, cid
        if case["expected"]["disposition"] == "refused":
            assert record["failure_state"]["rejected"] is True, cid
        else:
            assert record["failure_state"]["rejected"] is False, cid


def test_validation_is_pure_and_fixture_digest_is_unchanged() -> None:
    parent = _load_parent_contract()
    before_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    for case in fixture["cases"]:
        if "transitions" in case["input"]:
            for item in case["input"]["transitions"]:
                _evaluate_status_transition(item)
        else:
            adrs = _resolve_case_adrs(fixture, case)
            parent.lint(adrs)
            _check_decision_separation(adrs)

    assert fixture == snapshot
    after_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert before_digest == after_digest
