"""Offline contract tests for UAD-E02-WP16-T02 (#285) and UAD-E02-WP16-T02-ST01 (#324).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/confidence.json` against the confidence and
verification contract (`packages/uad_confidence/confidence_model.py` and
`docs/planning/e02/confidence.md`):
- Preserved T01 contract metadata and all 17 core cases (CONF-001..CONF-017)
  plus additive boundary/refusal cases (CONF-018..CONF-022)
- Evidence tiers (unknown, evidence_backed, public_spec, verified) with zero
  invented numeric probability anywhere in the model or fixture
- No evidence can never become verified, even with unverified claims
- Two dependent reports (same source_id as spec, or derived_from any spec
  entry) do not count as independent and never promote past public_spec
- Independent observations or unpaired confirmations without a public_spec stay
  evidence_backed; public_spec plus a truly independent confirmation verifies
- Source and field granularity: duplicate (source_id, kind) counts once;
  assess_record isolates each field with zero cross-field bleed
- Claims (submitted, observed, inferred) remain unverified_claims and never
  raise the tier; tier-based calibration ownership is enforced
- Architectural boundaries (PostgreSQL three collections, unit-specific records
  in user_data, source payload lineage, explicit unverified fields, separate
  compute opt-in) and ST01 separate input/expected/failure/observed evidence
  with unsupported platform/permission diagnostics and `live_pass=False`

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "confidence.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "confidence.md"
MODULE_PATH = ROOT / "packages" / "uad_confidence" / "confidence_model.py"
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_confidence" / "tests" / "test_confidence_verification.py"
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

_FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
    }
)

_UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

_SYNTHETIC_MARKERS = ("syn", "synthetic", "example", "placeholder", "fake", "test")


def _load_confidence_module() -> Any:
    """Load the parent T01 confidence_model module with sys.modules registered pre-exec."""
    mod_name = "e02_wp16_t01_confidence_model"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cm = _load_confidence_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(c for c in fixture["cases"] if c["name"] == name)


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _walk_items(node: Any) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            items.append((str(k).lower(), v))
            items.extend(_walk_items(v))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            strings.append(str(k))
            strings.extend(_walk_strings(v))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unexpected_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.confidence-verification.v1"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["work_item"] == "UAD-E02-WP16-T02"
    assert fixture["issue"] == 285
    assert fixture["parent"] == {"id": "UAD-E02-WP16", "issue": 91}
    assert fixture["subtask"] == {"id": "UAD-E02-WP16-T02-ST01", "issue": 324}
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["numeric_probability_allowed"] is False
    assert tuple(pre["ordered_tiers"]) == cm.TIERS == (
        "unknown",
        "evidence_backed",
        "public_spec",
        "verified",
    )

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    for key, _ in _walk_items(fixture):
        assert key not in _FORBIDDEN_CREDENTIAL_KEYS, f"forbidden key in fixture: {key}"

    for text in _walk_strings(fixture):
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, (pattern, text)
        assert not _UNDASHED_HEX_RE.search(text), text

    for case in fixture["cases"]:
        inp = case.get("input", {})
        for ev in inp.get("evidence", []) if isinstance(inp.get("evidence"), list) else []:
            if isinstance(ev, dict) and isinstance(ev.get("source_id"), str):
                assert any(m in ev["source_id"].lower() for m in _SYNTHETIC_MARKERS), ev


# ------------------------------------------------------------------ T01 parity replay


def test_all_fixture_cases_replay_cleanly_including_preserved_t01_cases() -> None:
    fixture = _load_fixture()
    names = [c["name"] for c in fixture["cases"]]
    assert len(names) == len(set(names))
    for i in range(1, 18):
        prefix = f"CONF-{i:03d}-"
        assert any(n.startswith(prefix) for n in names), f"missing preserved T01 case {prefix}"

    failures = cm.run_fixture(FIXTURE_PATH)
    assert not failures, "\n".join(failures)


# ------------------------------------------------------------------ core #285 invariants


def test_no_evidence_can_never_become_verified() -> None:
    fixture = _load_fixture()

    c1 = _case(fixture, "CONF-001-NO-EVIDENCE-CANNOT-BE-VERIFIED")
    r1 = cm.apply(copy.deepcopy(c1["input"]))
    assert r1["disposition"] == "accepted"
    a1 = r1["assessment"]
    assert a1["tier"] == "unknown"
    assert a1["verification_state"] == "unknown"
    assert a1["calibration_owner"] == "agent"
    assert a1["derived_rule"] == "no_evidence"
    assert a1["evidence_count"] == 0
    assert a1["verified_fields"] == []
    assert a1["unverified_claims"] == []
    assert "probability" not in a1

    c18 = _case(fixture, "CONF-018-NO-EVIDENCE-WITH-CLAIMS-STAYS-UNKNOWN")
    r18 = cm.apply(copy.deepcopy(c18["input"]))
    assert r18["disposition"] == "accepted"
    a18 = r18["assessment"]
    assert a18["tier"] == "unknown"
    assert a18["verification_state"] == "unknown"
    assert a18["calibration_owner"] == "agent"
    assert a18["derived_rule"] == "no_evidence"
    assert a18["evidence_count"] == 0
    assert a18["verified_fields"] == []
    assert len(a18["unverified_claims"]) == 1

    bc1 = _boundary_case(fixture, "CONF-BC-001-NO-EVIDENCE-CANNOT-BE-VERIFIED")
    rbc1 = cm.apply(copy.deepcopy(bc1["input"]))
    abc1 = rbc1["assessment"]
    assert abc1["tier"] == bc1["expected"]["tier"] == "unknown"
    assert abc1["verification_state"] == bc1["expected"]["verification_state"] == "unknown"
    assert abc1["calibration_owner"] == bc1["expected"]["calibration_owner"] == "agent"
    assert abc1["derived_rule"] == bc1["expected"]["derived_rule"] == "no_evidence"
    assert abc1["evidence_count"] == bc1["expected"]["evidence_count"] == 0
    assert abc1["verified_fields"] == bc1["expected"]["verified_fields"] == []
    assert len(abc1["unverified_claims"]) == bc1["expected"]["unverified_claims_count"] == 1
    assert bc1["failure_state"]["verified_promotion_blocked"] is True
    assert bc1["observed_outcome"]["live_pass"] is False


def test_two_dependent_reports_do_not_count_as_independent() -> None:
    fixture = _load_fixture()

    for name in (
        "CONF-006-SAME-SOURCE-CONFIRMATION-NOT-INDEPENDENT",
        "CONF-007-CONFIRMATION-DERIVED-FROM-SPEC-NOT-INDEPENDENT",
        "CONF-008-CONFIRMATION-DERIVED-FROM-ANY-SPEC-ENTRY-NOT-INDEPENDENT",
        "CONF-019-MULTIPLE-SPECS-CONFIRMATION-DERIVED-FROM-SECOND-SPEC",
    ):
        case = _case(fixture, name)
        res = cm.apply(copy.deepcopy(case["input"]))
        assert res["disposition"] == "accepted", name
        assessment = res["assessment"]
        assert assessment["tier"] == "public_spec", name
        assert assessment["verification_state"] == "unverified", name
        assert assessment["calibration_owner"] == "data_architect", name
        assert assessment["derived_rule"] == "public_spec_without_independent_confirmation", name
        assert assessment["verified_fields"] == [], name

    bc2 = _boundary_case(fixture, "CONF-BC-002-TWO-DEPENDENT-REPORTS-NOT-INDEPENDENT")
    same_res = cm.apply(copy.deepcopy(bc2["input"]["same_source_pair"]))["assessment"]
    derived_res = cm.apply(copy.deepcopy(bc2["input"]["derived_from_pair"]))["assessment"]

    assert same_res["tier"] == bc2["expected"]["same_source_tier"] == "public_spec"
    assert same_res["verification_state"] == bc2["expected"]["same_source_state"] == "unverified"
    assert same_res["verified_fields"] == bc2["expected"]["same_source_verified_fields"] == []

    assert derived_res["tier"] == bc2["expected"]["derived_from_tier"] == "public_spec"
    assert derived_res["verification_state"] == bc2["expected"]["derived_from_state"] == "unverified"
    assert derived_res["verified_fields"] == bc2["expected"]["derived_from_verified_fields"] == []
    assert bc2["failure_state"]["independent_confirmation_rejected"] is True
    assert bc2["failure_state"]["promoted_to_verified"] is False
    assert bc2["observed_outcome"]["live_pass"] is False


def test_independent_observations_or_unpaired_confirmations_never_verify_without_spec() -> None:
    fixture = _load_fixture()

    for name in (
        "CONF-002-SINGLE-OBSERVATION-EVIDENCE-BACKED",
        "CONF-003-DUPLICATE-SAME-SOURCE-COUNTS-ONCE",
        "CONF-009-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC",
        "CONF-010-CONFIRMATION-WITHOUT-SPEC-NEVER-VERIFIED",
    ):
        case = _case(fixture, name)
        res = cm.apply(copy.deepcopy(case["input"]))["assessment"]
        assert res["tier"] == "evidence_backed", name
        assert res["verification_state"] == "unverified", name
        assert res["calibration_owner"] == "agent", name
        assert res["derived_rule"] == "observations_without_public_spec", name
        assert res["verified_fields"] == [], name

    bc3 = _boundary_case(fixture, "CONF-BC-003-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC")
    rbc3 = cm.apply(copy.deepcopy(bc3["input"]))["assessment"]
    assert rbc3["tier"] == bc3["expected"]["tier"] == "evidence_backed"
    assert rbc3["verification_state"] == bc3["expected"]["verification_state"] == "unverified"
    assert rbc3["evidence_count"] == bc3["expected"]["evidence_count"] == 2
    assert rbc3["verified_fields"] == bc3["expected"]["verified_fields"] == []


def test_public_spec_with_independent_confirmation_verifies_even_with_extra_dependent_report() -> None:
    fixture = _load_fixture()

    for name in (
        "CONF-005-SPEC-PLUS-INDEPENDENT-CONFIRMATION",
        "CONF-020-DEPENDENT-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES",
    ):
        case = _case(fixture, name)
        res = cm.apply(copy.deepcopy(case["input"]))["assessment"]
        assert res["tier"] == "verified", name
        assert res["verification_state"] == "verified", name
        assert res["calibration_owner"] == "data_architect", name
        assert res["derived_rule"] == "public_spec_with_independent_confirmation", name
        assert res["verified_fields"] == [case["input"]["field_id"]], name

    bc4 = _boundary_case(fixture, "CONF-BC-004-SPEC-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES")
    rbc4 = cm.apply(copy.deepcopy(bc4["input"]))["assessment"]
    assert rbc4["tier"] == bc4["expected"]["tier"] == "verified"
    assert rbc4["verification_state"] == bc4["expected"]["verification_state"] == "verified"
    assert rbc4["verified_fields"] == bc4["expected"]["verified_fields"] == ["hw.pci_id"]


def test_source_and_field_granularity_determinism_and_claims_isolation() -> None:
    fixture = _load_fixture()

    c3 = _case(fixture, "CONF-003-DUPLICATE-SAME-SOURCE-COUNTS-ONCE")
    r3 = cm.apply(copy.deepcopy(c3["input"]))["assessment"]
    assert r3["evidence_count"] == 1
    assert r3["independent_sources"] == ["collector-syn-a"]

    c11 = _case(fixture, "CONF-011-CLAIMS-NEVER-RAISE-TIER")
    r11 = cm.apply(copy.deepcopy(c11["input"]))["assessment"]
    assert r11["tier"] == "public_spec"
    assert r11["verification_state"] == "unverified"
    assert r11["verified_fields"] == []
    assert len(r11["unverified_claims"]) == 1
    assert r11["unverified_claims"][0]["claim_origin"] == "submitted"

    c12 = _case(fixture, "CONF-012-FIELD-GRANULARITY-NO-CROSS-FIELD-BLEED")
    r12 = cm.apply(copy.deepcopy(c12["input"]))
    assert r12["disposition"] == "accepted"
    assert [a["tier"] for a in r12["assessments"]] == ["verified", "unknown"]
    assert r12["assessments"][0]["verified_fields"] == ["hw.pci_id"]
    assert r12["assessments"][1]["verified_fields"] == []

    # Permutation invariance: reversing evidence list produces identical assessment.
    c20 = _case(fixture, "CONF-020-DEPENDENT-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES")
    forward = cm.apply(copy.deepcopy(c20["input"]))
    reversed_input = copy.deepcopy(c20["input"])
    reversed_input["evidence"] = list(reversed(reversed_input["evidence"]))
    backward = cm.apply(reversed_input)
    assert forward == backward


def test_calibration_owners_and_all_contract_refusals() -> None:
    fixture = _load_fixture()

    c17 = _case(fixture, "CONF-017-CALIBRATION-OWNERS")
    r17 = cm.apply(copy.deepcopy(c17["input"]))
    assert r17 == {
        "disposition": "accepted",
        "reason": "ok",
        "calibration_owners": {
            "unknown": "agent",
            "evidence_backed": "agent",
            "public_spec": "data_architect",
            "verified": "data_architect",
        },
    }

    expected_refusals = {
        "CONF-013-INVALID-EVIDENCE-KIND": "invalid_evidence_kind",
        "CONF-014-INVALID-EVIDENCE-SHAPE": "invalid_evidence_shape",
        "CONF-015-INVALID-CLAIM-SHAPE": "invalid_claim_shape",
        "CONF-016-MISSING-FIELD-ID": "missing_field_id",
        "CONF-021-EVIDENCE-FIELD-MISMATCH-REFUSED": "invalid_evidence_shape",
        "CONF-022-UNKNOWN-OPERATION-REFUSED": "unknown_operation",
    }
    for name, expected_reason in expected_refusals.items():
        res = cm.apply(copy.deepcopy(_case(fixture, name)["input"]))
        assert res["disposition"] == "refused", name
        assert res["reason"] == expected_reason, name

    assert set(expected_refusals.values()) == set(cm.REFUSALS)
    assert cm.apply({"operation": "assess_record", "fields": "not-a-list"}) == {
        "disposition": "refused",
        "reason": "invalid_evidence_shape",
    }
    assert cm.apply({"operation": "assess_record", "fields": [{"evidence": []}]}) == {
        "disposition": "refused",
        "reason": "missing_field_id",
    }


def test_architectural_boundaries_and_unsupported_platform_or_permission() -> None:
    fixture = _load_fixture()

    bc5 = _boundary_case(fixture, "CONF-BC-005-ARCHITECTURAL-BOUNDARIES-AND-COMPUTE-OPT-IN")
    inp5 = bc5["input"]
    assert inp5["target_schema"] == "user_data"
    assert inp5["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert inp5["unit_keys_in_catalog"] == []
    assert inp5["raw_payload_lineage_preserved"] is True
    assert inp5["unverified_fields"] == {"hw.family": None, "match_confidence": None}
    assert inp5["passive_discovery_enabled"] is True
    assert inp5["compute_opt_in"] is False
    assert bc5["expected"]["compute_workload_allowed"] is False
    assert bc5["failure_state"]["compute_rejected"] is True
    assert bc5["failure_state"]["reason"] == "compute_opt_in_required"
    assert bc5["observed_outcome"]["live_pass"] is False

    bc6 = _boundary_case(fixture, "CONF-BC-006-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED")
    p_probe = bc6["input"]["platform_probe"]
    perm_probe = bc6["input"]["permission_probe"]
    assert p_probe["platform"] not in p_probe["supported_platforms"]
    assert perm_probe["collector_permission"] == "denied"
    assert bc6["expected"]["platform_status"] == "unsupported"
    assert bc6["expected"]["platform_failure_state"] == "unsupported_platform"
    assert bc6["expected"]["permission_status"] == "inaccessible"
    assert bc6["expected"]["permission_failure_state"] == "permission_denied"
    assert bc6["expected"]["actions_executed"] == []
    assert bc6["expected"]["live_pass"] is False
    assert bc6["failure_state"]["rejected"] is True
    assert bc6["failure_state"]["not_a_live_pass"] is True
    assert bc6["failure_state"]["mutation_applied"] is False
    assert bc6["observed_outcome"]["actions_executed"] == []
    assert bc6["observed_outcome"]["mutation_applied"] is False
    assert bc6["observed_outcome"]["live_pass"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E02-WP16-T02"
    assert ev["issue"] == 285
    assert ev["subtask"] == {"id": "UAD-E02-WP16-T02-ST01", "issue": 324}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["numeric_probability_allowed"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    case_names = [c["name"] for c in fixture["cases"]]
    case_obs = ev["case_observations"]
    assert [o["name"] for o in case_obs] == case_names
    for obs in case_obs:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["name"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["name"], section)
        assert obs["observed_outcome"].get("live_pass") is False, obs["name"]
        assert obs["observed_outcome"].get("telemetry_present") is False, obs["name"]
        assert obs["observed_outcome"].get("credentials_present") is False, obs["name"]

    boundary_ids = [c["case_id"] for c in fixture["boundary_cases"]]
    assert len(boundary_ids) == len(set(boundary_ids))
    bound_obs = ev["boundary_case_observations"]
    assert [o["case_id"] for o in bound_obs] == boundary_ids

    expected_by_id = {c["case_id"]: c["expected"] for c in fixture["boundary_cases"]}
    for obs in bound_obs:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["case_id"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["case_id"], section)
        assert obs["expected_outcome"] == expected_by_id[obs["case_id"]], obs["case_id"]
        assert obs["observed_outcome"].get("live_pass") is False, obs["case_id"]
        assert obs["observed_outcome"].get("telemetry_present") is False, obs["case_id"]
        assert obs["observed_outcome"].get("credentials_present") is False, obs["case_id"]


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
