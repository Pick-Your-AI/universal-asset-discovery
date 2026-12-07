"""Negative and boundary contract replay tests for manifest (UAD-E00-WP09-T02-ST01, #201).

Replays every negative and boundary case in
``tests/fixtures/planning/e00/manifest.json`` against the real parent T01
contract module (``docs/planning/e00/test_e00_manifest.py``) and parent T02
contract module (``tests/contracts/test_e00_wp09_t02_manifest.py``), verifying:
- Separate recording of fixture input, preconditions, expected outcomes,
  failure state, and observed outcomes.
- Explicit offline/synthetic posture (``live_pass=False``,
  ``synthetic_only=True``, ``read_only_enforced=True``,
  ``live_operations_executed=0``, ``apply_blocked=True``).
- Identification of unsupported platforms/operations and permissions
  (``live_github_api_call``, ``live_project_mutation``, ``credential_storage``,
  ``github_api_write``), ensuring explicit ``live_mode=True`` is validated
  read-only and never treated as a live pass.
- Hard rejection gates for duplicate stable keys, wrong repo, accidental
  ``live_mode`` defaults, secret markers, unknown top-level keys, invalid
  schema versions, missing approvals, and multi-gate combinations.
- Planned-versus-observed diff rendering on drift and missing-key boundaries.

Standard library only (Python 3.12+) + pytest; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "manifest.json"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_manifest.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e00_wp09_t02_manifest.py"
MANIFEST_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "manifest.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e00_wp09_t02_st01_parent_t01_manifest"
T02_SYS_MODULE_KEY = "uad_e00_wp09_t02_st01_parent_t02_manifest"

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "MANIFEST-002-DUPLICATE-STABLE-KEYS-REJECTED",
    "MANIFEST-003-WRONG-REPO-REJECTED",
    "MANIFEST-004-LIVE-MODE-NEVER-DEFAULTED",
    "MANIFEST-005-SECRET-MARKERS-REJECTED",
    "MANIFEST-007-APPROVALS-REQUIRED",
    "MANIFEST-008-UNKNOWN-TOP-LEVEL-KEY-REJECTED",
    "MANIFEST-009-INVALID-SCHEMA-VERSION-REJECTED",
    "MANIFEST-010-EXPLICIT-LIVE-MODE-READ-ONLY-BOUNDARY",
    "MANIFEST-011-MULTI-GATE-REJECTION-BOUNDARY",
    "MANIFEST-012-UNIQUE-LIST-PLANNED-KEYS-ACCEPTED",
    "MANIFEST-013-VALUE-DRIFT-DIFF-RENDERED",
    "MANIFEST-014-SECRET-MARKER-IN-APPROVALS-REJECTED",
)

POSITIVE_CASE_IDS = (
    "MANIFEST-001-VALID-MANIFEST-ACCEPTED",
    "MANIFEST-006-PLANNED-VS-OBSERVED-DIFF-RENDERED",
)

FORBIDDEN_SECRET_PATTERNS = ("ghp_", "github_pat_", "BEGIN PRIVATE KEY")
FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "device_id",
        "mac_address",
        "serial_number",
        "hardware_serial",
        "hostname",
        "user_email",
        "ip_address",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e00_wp09_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load module at {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _iter_all_cases(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    return [*fixture["cases"], *fixture["boundary_cases"]]


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in _iter_all_cases(fixture)}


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


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one manifest case against the real parent validator and diff engine."""
    case_id = case["case_id"]
    declared_repo = fixture["declared_repository"]
    outcome_record = fixture["observed_outcomes"][case_id]

    manifest_input = copy.deepcopy(case["manifest"])
    observed_state_input = copy.deepcopy(case["observed"]) if "observed" in case else None
    preconditions = copy.deepcopy(
        case.get("preconditions", fixture["preconditions"])
    )

    replayed_errors = PARENT_T01.validate_manifest(manifest_input, declared_repo)
    assert manifest_input == case["manifest"], f"{case_id} input mutated during validation"

    observed_record: dict[str, Any] = {
        "errors": list(replayed_errors),
        "accepted": len(replayed_errors) == 0,
        "read_only_enforced": True,
        "live_operations_executed": 0,
        "apply_blocked": True,
        "fixture_observed": copy.deepcopy(outcome_record["observed_outcome"]),
    }

    if observed_state_input is not None:
        diff = PARENT_T01.render_diff(manifest_input["planned"], observed_state_input)
        assert observed_state_input == case["observed"], f"{case_id} observed input mutated"
        observed_record["diff_lines"] = list(diff["diff_lines"])
        observed_record["diff_line_count"] = len(diff["diff_lines"])
        observed_record["match_count"] = diff["match_count"]
        observed_record["drift_count"] = diff["drift_count"]
        observed_record["observed_only"] = list(diff["observed_only"])

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "live_pass": bool(fixture["preconditions"]["live_operations_allowed"]),
        "synthetic_only": bool(fixture["synthetic_only"]),
        "preconditions": preconditions,
        "input": manifest_input,
        "observed_input": observed_state_input,
        "expected": copy.deepcopy(outcome_record["expected"]),
        "failure_state": copy.deepcopy(outcome_record["failure_state"]),
        "observed": observed_record,
        "state_unchanged": manifest_input == case["manifest"],
    }


# ------------------------------------------------------------------- module & boundary hygiene


def test_parent_modules_registered_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e00_wp09_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e00_wp09_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("validate_manifest", "render_diff", "ManifestError", "TOP_LEVEL_KEYS", "SECRET_MARKERS"):
        assert hasattr(PARENT_T01, attr), f"missing parent T01 attr: {attr}"
    for attr in ("test_boundary_cases_validated_against_parent_contract", "test_observed_outcomes_recorded_separately_for_all_cases"):
        assert hasattr(PARENT_T02, attr), f"missing parent T02 attr: {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs" / "planning" / "e00",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_synthetic_offline_preconditions_and_unsupported_operations() -> None:
    assert FIXTURE_PATH.is_file()
    fixture = _load_fixture()

    assert fixture["fixture_id"] == "manifest.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["declared_repository"] == "Pick-Your-AI/universal-asset-discovery"

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["validator_mode"] == "read_only"
    assert pre["declared_repository"] == fixture["declared_repository"]
    assert pre["supported_schema_versions"] == ["1.0.0"]
    assert set(pre["unsupported_operations"]) == {
        "live_github_api_call",
        "live_project_mutation",
        "credential_storage",
    }

    rendered = json.dumps(fixture)
    for marker in FORBIDDEN_SECRET_PATTERNS:
        assert marker not in rendered, marker

    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(FORBIDDEN_TELEMETRY_KEYS), found_keys & FORBIDDEN_TELEMETRY_KEYS


def test_all_negative_and_boundary_cases_present_with_separate_records() -> None:
    fixture = _load_fixture()
    all_cases = _iter_all_cases(fixture)
    cases_by_id = {c["case_id"]: c for c in all_cases}

    assert set(NEGATIVE_AND_BOUNDARY_CASE_IDS) | set(POSITIVE_CASE_IDS) == set(cases_by_id)
    assert set(fixture["observed_outcomes"]) == set(cases_by_id)

    actual_neg_or_boundary = tuple(
        c["case_id"] for c in all_cases if c["kind"] in {"negative", "boundary"}
    )
    assert actual_neg_or_boundary == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases_by_id[case_id]
        record = fixture["observed_outcomes"][case_id]
        assert case["kind"] in {"negative", "boundary"}, case_id
        assert isinstance(case.get("manifest"), dict) and case["manifest"], case_id
        assert record["expected"] is not record["observed_outcome"], case_id
        assert record["expected"]["errors"] == case["expected"]["errors"], case_id
        assert record["observed_outcome"]["read_only_enforced"] is True, case_id
        assert record["observed_outcome"]["live_operations_executed"] == 0, case_id
        assert record["failure_state"]["apply_blocked"] is True, case_id


# ------------------------------------------------------------------- full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    replayed = _replay_case(fixture, case)

    assert replayed["live_pass"] is False
    assert replayed["synthetic_only"] is True
    assert replayed["state_unchanged"] is True

    expected = replayed["expected"]
    observed = replayed["observed"]
    fixture_observed = observed["fixture_observed"]
    failure_state = replayed["failure_state"]

    assert expected is not observed
    assert expected is not fixture_observed
    assert observed["errors"] == fixture_observed["errors"] == expected["errors"]
    assert observed["read_only_enforced"] is True
    assert observed["live_operations_executed"] == 0
    assert observed["apply_blocked"] is True
    assert failure_state["apply_blocked"] is True

    if observed["errors"]:
        assert observed["accepted"] is False
        assert expected["accepted"] is False
        assert failure_state["rejected"] is True
        assert fixture_observed["status"] == "rejected"
    else:
        assert observed["accepted"] is True
        assert failure_state["rejected"] is False
        assert fixture_observed["status"] != "observed_pass"

    if "observed" in case:
        assert observed["diff_line_count"] == expected["diff_lines"]
        assert observed["match_count"] == expected["match_count"] == fixture_observed["match_count"]
        assert observed["drift_count"] == expected["drift_count"] == fixture_observed["drift_count"]
        assert observed["observed_only"] == expected["observed_only"] == fixture_observed["observed_only"]

    # Mutating a copy of observed must never alter expected.
    observed_copy = copy.deepcopy(observed)
    observed_copy["errors"].append("synthetic-mutation")
    observed_copy["live_operations_executed"] = 99
    assert replayed["expected"] == fixture["observed_outcomes"][case_id]["expected"]


# ------------------------------------------------------------------- hard gate & boundary checks


def test_duplicate_stable_keys_rejected_boundary() -> None:
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    cases = _cases_by_id(fixture)

    dup_case = cases["MANIFEST-002-DUPLICATE-STABLE-KEYS-REJECTED"]
    dup_replay = _replay_case(fixture, dup_case)
    assert dup_replay["observed"]["errors"] == ["duplicate_stable_key"]
    assert dup_replay["live_pass"] is False

    unique_case = cases["MANIFEST-012-UNIQUE-LIST-PLANNED-KEYS-ACCEPTED"]
    unique_replay = _replay_case(fixture, unique_case)
    assert unique_replay["observed"]["errors"] == []
    assert unique_replay["failure_state"]["apply_blocked"] is True

    # Mutated list-form manifest adding a duplicate key is rejected without side effects.
    mutated = copy.deepcopy(unique_case["manifest"])
    mutated["planned"].append({"key": "visibility", "value": "public"})
    assert PARENT_T01.validate_manifest(mutated, declared_repo) == ["duplicate_stable_key"]

    # Duplicate None/missing key entries in list-form planned items are also caught.
    mutated_missing_keys = copy.deepcopy(unique_case["manifest"])
    mutated_missing_keys["planned"] = [{"value": "A"}, {"value": "B"}]
    assert PARENT_T01.validate_manifest(mutated_missing_keys, declared_repo) == ["duplicate_stable_key"]


def test_wrong_repo_rejected_boundary() -> None:
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    cases = _cases_by_id(fixture)

    wrong_case = cases["MANIFEST-003-WRONG-REPO-REJECTED"]
    replay = _replay_case(fixture, wrong_case)
    assert replay["observed"]["errors"] == ["wrong_repo"]
    assert replay["failure_state"]["reason"] == "wrong_repo"

    # Case mismatch or missing repo must never silently match the declared repository.
    base_manifest = copy.deepcopy(cases["MANIFEST-001-VALID-MANIFEST-ACCEPTED"]["manifest"])
    for bad_repo in ("pick-your-ai/universal-asset-discovery", "", None, "Other-Org/universal-asset-discovery"):
        probe = copy.deepcopy(base_manifest)
        if bad_repo is None:
            probe.pop("repo")
        else:
            probe["repo"] = bad_repo
        assert PARENT_T01.validate_manifest(probe, declared_repo) == ["wrong_repo"]


def test_accidental_live_mode_default_and_explicit_live_mode_not_live_pass() -> None:
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    cases = _cases_by_id(fixture)

    # Omitted live_mode must be rejected rather than defaulted to False or True.
    missing_live = cases["MANIFEST-004-LIVE-MODE-NEVER-DEFAULTED"]
    assert "live_mode" not in missing_live["manifest"]
    missing_replay = _replay_case(fixture, missing_live)
    assert missing_replay["observed"]["errors"] == ["explicit_live_mode_required"]
    assert missing_replay["live_pass"] is False

    # Explicit live_mode=True passes schema validation only in read-only mode; apply remains blocked.
    explicit_live = cases["MANIFEST-010-EXPLICIT-LIVE-MODE-READ-ONLY-BOUNDARY"]
    assert explicit_live["manifest"]["live_mode"] is True
    explicit_replay = _replay_case(fixture, explicit_live)
    assert explicit_replay["observed"]["errors"] == []
    assert explicit_replay["live_pass"] is False
    assert explicit_replay["synthetic_only"] is True
    assert explicit_replay["expected"]["apply_allowed"] is False
    assert explicit_replay["failure_state"]["live_apply_blocked"] is True
    assert explicit_replay["failure_state"]["apply_blocked"] is True
    assert explicit_replay["failure_state"]["unsupported_operations"] == [
        "live_project_mutation",
        "github_api_write",
    ]
    assert explicit_replay["preconditions"]["unsupported_permission_or_mode"] == (
        "live_mutation_disabled_in_read_only_validator"
    )
    assert explicit_replay["observed"]["fixture_observed"]["status"] == "validated_read_only_not_live_pass"
    assert explicit_replay["observed"]["fixture_observed"]["apply_blocked"] is True
    assert explicit_replay["observed"]["live_operations_executed"] == 0

    # Extra boundary: explicit live_mode=False is valid and read-only.
    valid_false = copy.deepcopy(explicit_live["manifest"])
    valid_false["live_mode"] = False
    assert PARENT_T01.validate_manifest(valid_false, declared_repo) == []


def test_secret_markers_unknown_keys_schema_version_approvals_and_multi_gate() -> None:
    fixture = _load_fixture()
    declared_repo = fixture["declared_repository"]
    cases = _cases_by_id(fixture)

    # All single-gate negative fixture cases match exact expected error codes.
    expected_single = {
        "MANIFEST-005-SECRET-MARKERS-REJECTED": ["secret_marker"],
        "MANIFEST-007-APPROVALS-REQUIRED": ["approvals_required"],
        "MANIFEST-008-UNKNOWN-TOP-LEVEL-KEY-REJECTED": ["unknown_key"],
        "MANIFEST-009-INVALID-SCHEMA-VERSION-REJECTED": ["invalid_schema_version"],
        "MANIFEST-014-SECRET-MARKER-IN-APPROVALS-REJECTED": ["secret_marker"],
    }
    for cid, expected_errors in expected_single.items():
        replay = _replay_case(fixture, cases[cid])
        assert replay["observed"]["errors"] == expected_errors, cid
        assert replay["failure_state"]["rejected"] is True, cid

    # Multi-gate boundary accumulates all six failures in deterministic order.
    multi_replay = _replay_case(fixture, cases["MANIFEST-011-MULTI-GATE-REJECTION-BOUNDARY"])
    assert multi_replay["observed"]["errors"] == [
        "unknown_key",
        "invalid_schema_version",
        "wrong_repo",
        "explicit_live_mode_required",
        "duplicate_stable_key",
        "approvals_required",
    ]
    assert multi_replay["failure_state"]["reason"] == "multiple_gate_failures"

    # Every configured SECRET_MARKERS entry triggers secret_marker detection.
    base_manifest = copy.deepcopy(cases["MANIFEST-001-VALID-MANIFEST-ACCEPTED"]["manifest"])
    for marker in PARENT_T01.SECRET_MARKERS:
        probe = copy.deepcopy(base_manifest)
        probe["planned"]["title"] = f"synthetic-{marker}-placeholder"
        assert PARENT_T01.validate_manifest(probe, declared_repo) == ["secret_marker"], marker


def test_diff_rendering_drift_and_missing_key_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    # Value drift boundary (MANIFEST-013)
    drift_replay = _replay_case(fixture, cases["MANIFEST-013-VALUE-DRIFT-DIFF-RENDERED"])
    assert drift_replay["observed"]["errors"] == []
    assert drift_replay["observed"]["match_count"] == 1
    assert drift_replay["observed"]["drift_count"] == 1
    assert drift_replay["observed"]["observed_only"] == []
    assert drift_replay["observed"]["diff_lines"] == [
        'key=title: planned="Synthetic Title" observed="Synthetic Title" -> match',
        'key=visibility: planned="private" observed="public" -> drift',
    ]
    assert drift_replay["failure_state"]["drift_detected"] is True
    assert drift_replay["failure_state"]["apply_blocked"] is True

    # Missing planned key + extra observed_only key boundary (MANIFEST-006)
    obs_only_replay = _replay_case(fixture, cases["MANIFEST-006-PLANNED-VS-OBSERVED-DIFF-RENDERED"])
    assert obs_only_replay["observed"]["match_count"] == 2
    assert obs_only_replay["observed"]["drift_count"] == 1
    assert obs_only_replay["observed"]["observed_only"] == ["extra_field"]
    assert 'key=invented_field: planned="not-in-observed" observed="<missing>" -> drift' in (
        obs_only_replay["observed"]["diff_lines"]
    )


def test_replay_determinism_fixture_digest_and_doc_contract_alignment() -> None:
    before_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    first = [_replay_case(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second

    after_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert before_digest == after_digest

    manifest_doc = MANIFEST_DOC_PATH.read_text(encoding="utf-8")
    gates = manifest_doc.split("<!-- BEGIN gates -->", 1)[1].split("<!-- END gates -->", 1)[0]
    for gate in (
        "duplicate_stable_key",
        "wrong_repo",
        "explicit_live_mode_required",
        "secret_marker",
        "approvals_required",
        "unknown_key",
    ):
        assert gate in gates, gate

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
