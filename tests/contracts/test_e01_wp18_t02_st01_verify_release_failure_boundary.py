"""Failure and boundary contract replay tests for UAD-E01-WP18-T02-ST01 (#266).

Replays every negative and boundary release-readiness case in
`tests/fixtures/planning/e01/release.json` against the parent T01 contract
module (`docs/planning/e01/test_e01_specify_acceptance_and_release_requirements_inpu.py`),
parent T01 contract doc (`docs/planning/e01/release.md`), and parent T02 contract
suite (`tests/contracts/test_e01_wp18_t02_release.py`).

Verifies:
- Unique `sys.modules` keys (`uad_e01_wp18_t02_st01_*`) registered prior to
  `exec_module`, with zero `tests/contracts/__init__.py`.
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`, `telemetry_present=False`, `credentials_present=False`).
- Explicit identification of unsupported platforms and permissions (live
  endpoint telemetry, automatic rollout/implicit deploy, unqualified or
  inherited-parity platforms, absent/revoked consent proof, absent/incomplete
  provenance proof, compute participation without separate opt-in, unit keys in
  catalog schemas, and self-approval across owner gates).
- Fail-closed blocking across all five mandatory gate dimensions (verified
  version, law/license/approval, isolation, synthetic tests, owner signoff) and
  predecessor/shape/unknown-phase boundaries.
- Three-collections architectural separation (`user_data`, `hardware_catalog`,
  `software_catalog`), preserved source payload lineage, explicit unverified
  fields, and separate compute opt-in gating.

Python 3.12+ stdlib + pytest only; 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "release.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "release.md"
PARENT_T01_MODULE_PATH = (
    ROOT
    / "docs"
    / "planning"
    / "e01"
    / "test_e01_specify_acceptance_and_release_requirements_inpu.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp18_t02_release.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP18-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e01_wp18_t02_st01_parent_t01_release"
T02_SYS_MODULE_KEY = "uad_e01_wp18_t02_st01_parent_t02_release"

NEGATIVE_CASE_IDS = (
    "REL-004-BLOCK-ABSENT-CONSENT-PROOF",
    "REL-005-BLOCK-REVOKED-OR-COMPUTE-PURPOSE-CONSENT",
    "REL-006-BLOCK-ABSENT-PROVENANCE-PROOF",
    "REL-007-BLOCK-INCOMPLETE-PROVENANCE-AND-DESTROYED-RAW",
    "REL-008-BLOCK-UNQUALIFIED-PLATFORM-UNTESTED-AND-OPEN-GATE",
    "REL-011-BLOCK-UNVERIFIED-VERSION-AND-PLACEHOLDER-DIGEST",
    "REL-012-BLOCK-LAW-LICENSE-AND-LEGAL-PENDING",
    "REL-013-BLOCK-THREE-COLLECTIONS-ISOLATION-AND-COMPUTE-OPT-IN",
    "REL-014-BLOCK-LIVE-USER-DATA-AND-FAILED-SYNTHETIC-TESTS",
    "REL-015-BLOCK-AUTOMATIC-ROLLOUT-AND-SELF-APPROVAL",
    "REL-016-BLOCK-MISSING-OWNER-SIGNOFF",
)

BOUNDARY_CASE_IDS = (
    "REL-009-BLOCK-INHERITED-PARITY-PLATFORM",
    "REL-010-BLOCK-EMPTY-PLATFORM-LIST",
    "REL-017-BLOCK-MISSING-PREDECESSOR-PHASE",
    "REL-018-BOUNDARY-UNKNOWN-PHASE",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "REL-004-BLOCK-ABSENT-CONSENT-PROOF",
    "REL-005-BLOCK-REVOKED-OR-COMPUTE-PURPOSE-CONSENT",
    "REL-006-BLOCK-ABSENT-PROVENANCE-PROOF",
    "REL-007-BLOCK-INCOMPLETE-PROVENANCE-AND-DESTROYED-RAW",
    "REL-008-BLOCK-UNQUALIFIED-PLATFORM-UNTESTED-AND-OPEN-GATE",
    "REL-009-BLOCK-INHERITED-PARITY-PLATFORM",
    "REL-010-BLOCK-EMPTY-PLATFORM-LIST",
    "REL-011-BLOCK-UNVERIFIED-VERSION-AND-PLACEHOLDER-DIGEST",
    "REL-012-BLOCK-LAW-LICENSE-AND-LEGAL-PENDING",
    "REL-013-BLOCK-THREE-COLLECTIONS-ISOLATION-AND-COMPUTE-OPT-IN",
    "REL-014-BLOCK-LIVE-USER-DATA-AND-FAILED-SYNTHETIC-TESTS",
    "REL-015-BLOCK-AUTOMATIC-ROLLOUT-AND-SELF-APPROVAL",
    "REL-016-BLOCK-MISSING-OWNER-SIGNOFF",
    "REL-017-BLOCK-MISSING-PREDECESSOR-PHASE",
    "REL-018-BOUNDARY-UNKNOWN-PHASE",
)

EXPECTED_UNSUPPORTED_OR_BLOCKED_KEYS = {
    "live_endpoint_telemetry": "unsupported_offline_only",
    "automatic_rollout_or_implicit_deploy": "forbidden_owner_signoff_violation",
    "unqualified_or_inherited_parity_platform": "blocked_unqualified_platform",
    "absent_or_revoked_consent_proof": "blocked_missing_consent_proof",
    "absent_or_incomplete_provenance_proof": "blocked_missing_provenance_proof",
    "compute_participation_without_separate_opt_in": "blocked_isolation_violation",
    "unit_keys_in_catalog_schemas": "blocked_isolation_violation",
    "self_approval_across_owner_gates": "blocked_owner_signoff_violation",
}

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp18_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["case_id"]: obs
        for obs in fixture["acceptance_evidence"]["case_observations"]
    }


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for val in node.values():
            strings.extend(_walk_strings(val))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one release case against PARENT_T01 and separate input/expected/observed."""
    case = _cases_by_id(fixture)[case_id]
    obs_entry = _observations_by_id(fixture)[case_id]
    replayed = PARENT_T01.evaluate_release_readiness(copy.deepcopy(case["input"]))

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "input_preconditions": copy.deepcopy(obs_entry["input_preconditions"]),
            "payload": copy.deepcopy(case["input"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "expected_from_evidence": copy.deepcopy(obs_entry["expected_outcome"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observation_failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "case_observed": copy.deepcopy(case["observed_outcome"]),
            "evidence_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed": replayed,
            "live_pass": False,
            "synthetic_only": True,
        },
    }


# ------------------------------------------------------------------ layout & module registration


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp18_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp18_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert PARENT_T01.__name__ == T01_SYS_MODULE_KEY
    assert PARENT_T02.__name__ == T02_SYS_MODULE_KEY
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "PHASES",
        "PHASE_PREDECESSORS",
        "REQUIRED_PHASE_OWNERS",
        "evaluate_release_readiness",
        "load_phase_gates",
        "load_traceability",
        "_make_valid_candidate",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in ("_load_fixture", "_case_by_id", "t01"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    for path in (
        FIXTURE_PATH,
        PARENT_T01_DOC_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T02_MODULE_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path


# ------------------------------------------------------------------ preconditions, safety & boundaries


def test_fixture_preconditions_unsupported_permissions_and_doc_alignment() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "release.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP18-T02"
    assert fixture["issue"] == 232
    assert fixture["parent"] == {"id": "UAD-E01-WP18", "issue": 75}
    assert fixture["subtask"] == {"id": "UAD-E01-WP18-T02-ST01", "issue": 266}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["automatic_rollout_allowed"] is False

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

    assert pre["unsupported_platforms_or_permissions"] == EXPECTED_UNSUPPORTED_OR_BLOCKED_KEYS

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E01-WP18-T02"
    assert ev["issue"] == 232
    assert ev["subtask"] == {"id": "UAD-E01-WP18-T02-ST01", "issue": 266}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["automatic_rollout"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|passwd|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    rel_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in rel_doc, schema_name
        assert schema_name in st01_prompt, schema_name
    for token in (
        "missing_consent_proof",
        "missing_provenance_proof",
        "unqualified_platform",
        "no_automatic_rollout",
    ):
        assert token in rel_doc, token


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    observations = _observations_by_id(fixture)

    assert set(cases) == set(observations)
    assert len(cases) == 18

    discovered_negative = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] == "negative"
    )
    discovered_boundary = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] == "boundary"
    )
    discovered_all = tuple(
        c["case_id"]
        for c in fixture["cases"]
        if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_negative == NEGATIVE_CASE_IDS
    assert discovered_boundary == BOUNDARY_CASE_IDS
    assert discovered_all == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        obs = observations[case_id]

        assert obs["classification"] == case["kind"], case_id
        assert isinstance(case["preconditions"], dict) and case["preconditions"], case_id
        assert isinstance(case["input"], dict) and case["input"], case_id
        assert isinstance(case["expected"], dict) and case["expected"], case_id
        assert isinstance(case["failure_state"], dict) and case["failure_state"], case_id
        assert isinstance(case["observed_outcome"], dict) and case["observed_outcome"], case_id
        assert isinstance(obs["input_preconditions"], dict) and obs["input_preconditions"], case_id
        assert isinstance(obs["expected_outcome"], dict) and obs["expected_outcome"], case_id
        assert isinstance(obs["failure_state"], dict) and obs["failure_state"], case_id
        assert isinstance(obs["observed_outcome"], dict) and obs["observed_outcome"], case_id

        assert case["expected"] is not case["observed_outcome"], case_id
        assert obs["expected_outcome"] is not obs["observed_outcome"], case_id
        assert obs["expected_outcome"] == case["expected"], case_id
        assert case["failure_state"]["blocked"] is True, case_id
        assert case["failure_state"]["rollout_executed"] is False, case_id
        assert obs["failure_state"].items() <= case["failure_state"].items(), case_id
        assert case["observed_outcome"]["live_pass"] is False, case_id
        assert case["observed_outcome"]["telemetry_present"] is False, case_id
        assert case["observed_outcome"]["credentials_present"] is False, case_id
        assert obs["observed_outcome"]["live_pass"] is False, case_id
        assert obs["observed_outcome"].items() <= case["observed_outcome"].items(), case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["kind"] in {"negative", "boundary"}
    assert record["classification"] == record["kind"]
    assert record["expected"] is not record["observed"]
    assert record["input"] is not record["expected"]
    assert record["expected"] == record["expected_from_evidence"]

    expected = record["expected"]
    replayed = record["observed"]["replayed"]
    case_observed = record["observed"]["case_observed"]
    evidence_observed = record["observed"]["evidence_observed"]

    assert replayed == expected, case_id
    assert replayed["decision"] == "blocked", case_id
    assert replayed["automatic_rollout"] is False, case_id
    assert len(replayed["blocking_reasons"]) >= 1, case_id

    assert record["failure_state"]["blocked"] is True
    assert record["failure_state"]["rollout_executed"] is False
    assert case_observed["live_pass"] is False
    assert case_observed["telemetry_present"] is False
    assert case_observed["credentials_present"] is False
    assert evidence_observed["live_pass"] is False

    case_obs_core = {
        k: v
        for k, v in case_observed.items()
        if k not in {"live_pass", "telemetry_present", "credentials_present"}
    }
    evidence_obs_core = {
        k: v for k, v in evidence_observed.items() if k != "live_pass"
    }
    assert case_obs_core == expected, case_id
    assert evidence_obs_core == expected, case_id

    # Mutating a copy of observed must never alter expected or input.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["case_observed"]["live_pass"] = True
    observed_probe["replayed"]["decision"] = "ready"
    assert record["expected"] == _cases_by_id(fixture)[case_id]["expected"]


# ------------------------------------------------------------------ targeted boundary & failure checks


def test_consent_and_provenance_proof_block_readiness_fail_closed() -> None:
    fixture = _load_fixture()

    c4 = _replay_case(fixture, "REL-004-BLOCK-ABSENT-CONSENT-PROOF")
    assert c4["observed"]["replayed"]["blocking_reasons"] == ["missing_consent_proof"]
    assert c4["failure_state"]["reason"] == "missing_consent_proof"
    assert c4["live_pass"] is False

    c5 = _replay_case(fixture, "REL-005-BLOCK-REVOKED-OR-COMPUTE-PURPOSE-CONSENT")
    assert c5["observed"]["replayed"]["blocking_reasons"] == [
        "missing_consent_proof:not_granted",
        "missing_consent_proof:invalid_purpose",
        "missing_consent_proof:per_source_consent_required",
    ]
    assert c5["live_pass"] is False

    c6 = _replay_case(fixture, "REL-006-BLOCK-ABSENT-PROVENANCE-PROOF")
    assert c6["observed"]["replayed"]["blocking_reasons"] == ["missing_provenance_proof"]
    assert c6["failure_state"]["reason"] == "missing_provenance_proof"
    assert c6["live_pass"] is False

    c7 = _replay_case(fixture, "REL-007-BLOCK-INCOMPLETE-PROVENANCE-AND-DESTROYED-RAW")
    assert c7["observed"]["replayed"]["blocking_reasons"] == [
        "missing_provenance_proof:fields:observed_at,source_record_id",
        "missing_provenance_proof:raw_lineage_missing",
        "isolation_violation:unverified_fields_must_be_explicit",
    ]
    assert c7["live_pass"] is False

    # Direct fail-closed contract probes on a valid baseline candidate.
    for envelope_field in PARENT_T01.CANONICAL_ENVELOPE_FIELDS:
        candidate = copy.deepcopy(PARENT_T01._make_valid_candidate("phase_1_source_acceptance"))
        candidate["provenance_proof"]["envelope_fields"].pop(envelope_field)
        res = PARENT_T01.evaluate_release_readiness(candidate)
        assert res["decision"] == "blocked"
        assert f"missing_provenance_proof:fields:{envelope_field}" in res["blocking_reasons"]


def test_unqualified_inherited_parity_and_empty_platforms_block_readiness() -> None:
    fixture = _load_fixture()

    c8 = _replay_case(fixture, "REL-008-BLOCK-UNQUALIFIED-PLATFORM-UNTESTED-AND-OPEN-GATE")
    assert c8["observed"]["replayed"]["blocking_reasons"] == [
        "unqualified_platform:Linux ARM64",
        "unqualified_platform:Android",
    ]
    assert c8["failure_state"]["unqualified_platforms"] == ["Linux ARM64", "Android"]
    assert c8["live_pass"] is False

    c9 = _replay_case(fixture, "REL-009-BLOCK-INHERITED-PARITY-PLATFORM")
    assert c9["observed"]["replayed"]["blocking_reasons"] == [
        "unqualified_platform:macOS Apple Silicon:inherited_parity_forbidden"
    ]
    assert c9["live_pass"] is False

    c10 = _replay_case(fixture, "REL-010-BLOCK-EMPTY-PLATFORM-LIST")
    assert c10["observed"]["replayed"]["blocking_reasons"] == [
        "unqualified_platform:empty_platform_list"
    ]
    assert c10["live_pass"] is False

    # Non-dict platform entry is also rejected fail-closed.
    candidate = copy.deepcopy(PARENT_T01._make_valid_candidate("phase_2_dual_source_unification"))
    candidate["platform_qualifications"].append("invalid-platform-entry")
    res = PARENT_T01.evaluate_release_readiness(candidate)
    assert res["decision"] == "blocked"
    assert "unqualified_platform:invalid_entry" in res["blocking_reasons"]


def test_version_legal_isolation_synthetic_signoff_and_phase_boundaries() -> None:
    fixture = _load_fixture()

    c11 = _replay_case(fixture, "REL-011-BLOCK-UNVERIFIED-VERSION-AND-PLACEHOLDER-DIGEST")
    assert c11["observed"]["replayed"]["blocking_reasons"] == [
        "unverified_version:invalid_commit_sha",
        "unverified_version:unverified_artifact_digest",
    ]

    c12 = _replay_case(fixture, "REL-012-BLOCK-LAW-LICENSE-AND-LEGAL-PENDING")
    assert c12["observed"]["replayed"]["blocking_reasons"] == [
        "law_license_approval_pending:license_not_cleared",
        "law_license_approval_pending:legal_pending",
        "law_license_approval_pending:privacy_review_open",
    ]

    c13 = _replay_case(fixture, "REL-013-BLOCK-THREE-COLLECTIONS-ISOLATION-AND-COMPUTE-OPT-IN")
    assert c13["observed"]["replayed"]["blocking_reasons"] == [
        "isolation_violation:tenant_scoping_missing",
        "isolation_violation:unit_keys_in_catalog",
        "isolation_violation:leaked_catalog_keys:device_uuid,serial_number",
        "isolation_violation:separate_compute_opt_in_required",
        "isolation_violation:passive_workload_starts_nonzero",
    ]

    c14 = _replay_case(fixture, "REL-014-BLOCK-LIVE-USER-DATA-AND-FAILED-SYNTHETIC-TESTS")
    assert c14["observed"]["replayed"]["blocking_reasons"] == [
        "synthetic_test_gate_failed:live_user_data_forbidden",
        "synthetic_test_gate_failed:suite_failed",
        "synthetic_test_gate_failed:negative_controls_unblocked",
        "synthetic_test_gate_failed:perf_budget_exceeded",
    ]

    c15 = _replay_case(fixture, "REL-015-BLOCK-AUTOMATIC-ROLLOUT-AND-SELF-APPROVAL")
    assert c15["observed"]["replayed"]["blocking_reasons"] == [
        "owner_signoff_violation:automatic_rollout_forbidden",
        "owner_signoff_violation:self_approval_forbidden:release-owner=independent-ops",
    ]

    c16 = _replay_case(fixture, "REL-016-BLOCK-MISSING-OWNER-SIGNOFF")
    assert c16["observed"]["replayed"]["blocking_reasons"] == [
        "owner_signoff_violation:missing_owner_signoff:catalog-curator"
    ]

    c17 = _replay_case(fixture, "REL-017-BLOCK-MISSING-PREDECESSOR-PHASE")
    assert c17["observed"]["replayed"]["blocking_reasons"] == [
        "missing_predecessor_phase:phase_1_source_acceptance"
    ]

    c18 = _replay_case(fixture, "REL-018-BOUNDARY-UNKNOWN-PHASE")
    assert c18["observed"]["replayed"] == {
        "phase_id": "phase_99_automatic_example",
        "decision": "blocked",
        "blocking_reasons": ["unknown_release_phase"],
        "automatic_rollout": False,
        "trace_links": [],
    }

    for invalid_candidate in ("not-a-dict", None, []):
        res = PARENT_T01.evaluate_release_readiness(invalid_candidate)  # type: ignore[arg-type]
        assert res == {
            "phase_id": None,
            "decision": "blocked",
            "blocking_reasons": ["invalid_candidate_shape"],
            "automatic_rollout": False,
            "trace_links": [],
        }


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
