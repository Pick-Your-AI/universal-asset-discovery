"""Offline contract tests for UAD-E01-WP18-T02 (#232) and UAD-E01-WP18-T02-ST01 (#266).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/release.json` against the release-readiness
contract (`docs/planning/e01/release.md` and parent module
`docs/planning/e01/test_e01_specify_acceptance_and_release_requirements_inpu.py`):
- Phase traceability from Phase 1 source acceptance (M1) through dual-source
  unification (M2-M3) to later expansion (M4-M6) with no automatic rollout
- Five mandatory gate dimensions (verified version, law/license/approval,
  isolation, synthetic tests, owner signoff)
- Fail-closed blocking when consent proof is absent/revoked, provenance proof
  is absent/incomplete, or any in-scope platform remains unqualified (including
  untested, open_owner_gate, inherited_parity, or empty platform list)
- Architectural boundaries: PostgreSQL three collections (user_data,
  hardware_catalog, software_catalog), source payload lineage, explicit
  unverified fields, and separate compute opt-in gate
- Separate recording of fixture input/preconditions, expected outcomes, failure
  states, and observed outcomes with live_pass=False and zero real telemetry
  or credentials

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "release.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "release.md"
PARENT_TEST_PATH = (
    ROOT
    / "docs"
    / "planning"
    / "e01"
    / "test_e01_specify_acceptance_and_release_requirements_inpu.py"
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)

_TELEMETRY_VALUES_RE = re.compile(
    r"(password|token|client_secret|api_key)\s*[:=]\s*\S+",
    re.IGNORECASE,
)


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp18_t01_release"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["cases"] if c["case_id"] == case_id)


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


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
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

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_endpoint_telemetry"] == "unsupported_offline_only"
    assert "owner_signoff_violation" in unsupported["automatic_rollout_or_implicit_deploy"]
    assert "unqualified_platform" in unsupported["unqualified_or_inherited_parity_platform"]
    assert "missing_consent_proof" in unsupported["absent_or_revoked_consent_proof"]
    assert "missing_provenance_proof" in unsupported["absent_or_incomplete_provenance_proof"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not _TELEMETRY_VALUES_RE.search(raw_text)
    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val


# ------------------------------------------------------------------ phase & doc sync


def test_fixture_phases_and_traceability_align_with_release_contract() -> None:
    fixture = _load_fixture()
    phase_gates = t01.load_phase_gates()
    trace_rows = t01.load_traceability()

    fixture_phases = {p["phase_id"]: p for p in fixture["phases"]}
    assert tuple(fixture_phases.keys()) == t01.PHASES

    for phase_id in t01.PHASES:
        entry = fixture_phases[phase_id]
        doc_spec = phase_gates[phase_id]
        expected_pred = t01.PHASE_PREDECESSORS[phase_id]
        assert entry["milestone"] == doc_spec.milestone
        assert entry["predecessor"] == expected_pred
        assert entry["rollout_policy"] == doc_spec.rollout_policy == "no_automatic_rollout"
        assert tuple(entry["required_owners"]) == t01.REQUIRED_PHASE_OWNERS[phase_id]
        expected_traces = [r.trace_id for r in trace_rows if r.phase_id == phase_id]
        assert entry["trace_links"] == expected_traces


# ------------------------------------------------------------------ replay positive cases


def test_replay_positive_phase_readiness_cases_without_auto_rollout() -> None:
    fixture = _load_fixture()
    positive_ids = (
        "REL-001-PHASE1-SOURCE-ACCEPTANCE-READY",
        "REL-002-PHASE2-DUAL-SOURCE-UNIFICATION-READY",
        "REL-003-PHASE3-LATER-EXPANSION-READY",
    )
    for case_id in positive_ids:
        case = _case_by_id(fixture, case_id)
        assert case["kind"] == "positive"
        result = t01.evaluate_release_readiness(copy.deepcopy(case["input"]))
        assert result == case["expected"], case_id
        assert result["decision"] == "ready"
        assert result["blocking_reasons"] == []
        assert result["automatic_rollout"] is False
        assert case["failure_state"]["blocked"] is False
        assert case["observed_outcome"]["live_pass"] is False


# ------------------------------------------------------------------ core T02 negative & boundary cases


def test_replay_blocks_absent_or_revoked_consent_proof() -> None:
    fixture = _load_fixture()
    for case_id in (
        "REL-004-BLOCK-ABSENT-CONSENT-PROOF",
        "REL-005-BLOCK-REVOKED-OR-COMPUTE-PURPOSE-CONSENT",
    ):
        case = _case_by_id(fixture, case_id)
        assert case["kind"] == "negative"
        result = t01.evaluate_release_readiness(copy.deepcopy(case["input"]))
        assert result == case["expected"], case_id
        assert result["decision"] == "blocked"
        assert result["automatic_rollout"] is False
        assert any(r.startswith("missing_consent_proof") for r in result["blocking_reasons"])
        assert case["failure_state"]["blocked"] is True
        assert case["failure_state"]["rollout_executed"] is False
        assert case["observed_outcome"]["live_pass"] is False


def test_replay_blocks_absent_or_incomplete_provenance_proof() -> None:
    fixture = _load_fixture()
    for case_id in (
        "REL-006-BLOCK-ABSENT-PROVENANCE-PROOF",
        "REL-007-BLOCK-INCOMPLETE-PROVENANCE-AND-DESTROYED-RAW",
    ):
        case = _case_by_id(fixture, case_id)
        assert case["kind"] == "negative"
        result = t01.evaluate_release_readiness(copy.deepcopy(case["input"]))
        assert result == case["expected"], case_id
        assert result["decision"] == "blocked"
        assert result["automatic_rollout"] is False
        assert any(r.startswith("missing_provenance_proof") for r in result["blocking_reasons"])
        assert case["failure_state"]["blocked"] is True
        assert case["failure_state"]["rollout_executed"] is False
        assert case["observed_outcome"]["live_pass"] is False


def test_replay_blocks_unqualified_inherited_parity_and_empty_platforms() -> None:
    fixture = _load_fixture()
    for case_id in (
        "REL-008-BLOCK-UNQUALIFIED-PLATFORM-UNTESTED-AND-OPEN-GATE",
        "REL-009-BLOCK-INHERITED-PARITY-PLATFORM",
        "REL-010-BLOCK-EMPTY-PLATFORM-LIST",
    ):
        case = _case_by_id(fixture, case_id)
        result = t01.evaluate_release_readiness(copy.deepcopy(case["input"]))
        assert result == case["expected"], case_id
        assert result["decision"] == "blocked"
        assert result["automatic_rollout"] is False
        assert any(r.startswith("unqualified_platform:") for r in result["blocking_reasons"])
        assert case["failure_state"]["blocked"] is True
        assert case["failure_state"]["rollout_executed"] is False
        assert case["observed_outcome"]["live_pass"] is False


def test_replay_blocks_version_legal_isolation_synthetic_signoff_and_boundary_cases() -> None:
    fixture = _load_fixture()
    gate_cases = (
        ("REL-011-BLOCK-UNVERIFIED-VERSION-AND-PLACEHOLDER-DIGEST", "unverified_version:"),
        ("REL-012-BLOCK-LAW-LICENSE-AND-LEGAL-PENDING", "law_license_approval_pending:"),
        ("REL-013-BLOCK-THREE-COLLECTIONS-ISOLATION-AND-COMPUTE-OPT-IN", "isolation_violation:"),
        ("REL-014-BLOCK-LIVE-USER-DATA-AND-FAILED-SYNTHETIC-TESTS", "synthetic_test_gate_failed:"),
        ("REL-015-BLOCK-AUTOMATIC-ROLLOUT-AND-SELF-APPROVAL", "owner_signoff_violation:"),
        ("REL-016-BLOCK-MISSING-OWNER-SIGNOFF", "owner_signoff_violation:missing_owner_signoff:"),
        ("REL-017-BLOCK-MISSING-PREDECESSOR-PHASE", "missing_predecessor_phase:"),
        ("REL-018-BOUNDARY-UNKNOWN-PHASE", "unknown_release_phase"),
    )
    for case_id, reason_prefix in gate_cases:
        case = _case_by_id(fixture, case_id)
        result = t01.evaluate_release_readiness(copy.deepcopy(case["input"]))
        assert result == case["expected"], case_id
        assert result["decision"] == "blocked"
        assert result["automatic_rollout"] is False
        assert any(r.startswith(reason_prefix) for r in result["blocking_reasons"]), (
            case_id,
            result["blocking_reasons"],
        )
        assert case["failure_state"]["blocked"] is True
        assert case["failure_state"]["rollout_executed"] is False
        assert case["observed_outcome"]["live_pass"] is False

    invalid_shape = t01.evaluate_release_readiness("invalid-candidate-example")  # type: ignore[arg-type]
    assert invalid_shape["decision"] == "blocked"
    assert invalid_shape["blocking_reasons"] == ["invalid_candidate_shape"]
    assert invalid_shape["automatic_rollout"] is False


def test_all_fixture_cases_replay_and_match_observed_outcomes() -> None:
    fixture = _load_fixture()
    assert len(fixture["cases"]) == 18
    for case in fixture["cases"]:
        result = t01.evaluate_release_readiness(copy.deepcopy(case["input"]))
        assert result == case["expected"], case["case_id"]
        obs = dict(case["observed_outcome"])
        assert obs.pop("live_pass") is False
        assert obs.pop("telemetry_present") is False
        assert obs.pop("credentials_present") is False
        assert obs == case["expected"], case["case_id"]


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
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

    case_ids = [c["case_id"] for c in fixture["cases"]]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in cases"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(case_ids)

    expected_by_id = {c["case_id"]: c["expected"] for c in fixture["cases"]}
    for obs in observations:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["case_id"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["case_id"], section)
        assert obs["observed_outcome"].get("live_pass") is False, obs["case_id"]
        assert obs["expected_outcome"] == expected_by_id[obs["case_id"]], obs["case_id"]


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
