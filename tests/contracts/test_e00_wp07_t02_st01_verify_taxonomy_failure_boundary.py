"""Failure and boundary contract replay tests for UAD-E00-WP07-T02-ST01 (#199).

Replays every negative and boundary taxonomy case in
``tests/fixtures/planning/e00/taxonomy.json`` against the parent taxonomy module
(``docs/planning/e00/test_e00_taxonomy.py``), parent T02 contract module
(``tests/contracts/test_e00_wp07_t02_taxonomy.py``), and specification docs
(``docs/planning/e00/taxonomy.md`` and ``docs/architecture/three-collections.md``).

Verifies:
- Separate recording of fixture ``preconditions``, ``input``, ``expected``,
  ``failure_state``, and ``observed`` outcomes.
- Explicit offline/synthetic posture (``synthetic_only=True``, ``live_pass=False``,
  ``live_operations_performed=False``) and fail-closed identification of
  unsupported platforms or missing permissions (``not_run``, never claimed as a
  live pass).
- Exhaustive exclusive status and risk pair rejection, duplicate slug
  detection across both ``org_type`` and ``repo_label`` namespaces, and
  cross-placement rejection.
- Legacy-name migration boundary: known names map deterministically while
  unknown types (alone or mixed) route to ``manual_approval`` without guessing
  or silent drops.
- Preservation of the three-collections data-plane boundary (``user_data``,
  ``hardware_catalog``, ``software_catalog``).

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import copy
import importlib.util
import itertools
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "taxonomy.json"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_taxonomy.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e00_wp07_t02_taxonomy.py"
TAXONOMY_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "taxonomy.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_MODULE_KEY = "uad_e00_wp07_t02_st01_parent_t01_taxonomy"
T02_MODULE_KEY = "uad_e00_wp07_t02_st01_parent_t02_taxonomy"


def _load_module(module_key: str, module_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e00_wp07_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_MODULE_KEY, PARENT_T02_MODULE_PATH)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "tx-03-exclusive-status-pairs",
    "tx-04-exclusive-risk-labels",
    "tx-05-duplicate-slug-detection",
    "tx-07-unknown-legacy-manual-approval",
    "tx-10-cross-placement-rejected",
    "tx-11-duplicate-repo-slug-detection",
    "tx-12-mixed-legacy-known-and-unknown-boundary",
    "tx-13-live-mutation-unsupported-permission-boundary",
)

EXPECTED_FAILURE_STATES = {
    "tx-03-exclusive-status-pairs": ("rejected", "conflicting_statuses"),
    "tx-04-exclusive-risk-labels": ("rejected", "conflicting_risk"),
    "tx-05-duplicate-slug-detection": ("rejected", "duplicate_slug"),
    "tx-07-unknown-legacy-manual-approval": ("manual_approval_required", None),
    "tx-10-cross-placement-rejected": ("rejected", "cross_placement"),
    "tx-11-duplicate-repo-slug-detection": ("rejected", "duplicate_slug"),
    "tx-12-mixed-legacy-known-and-unknown-boundary": ("manual_approval_required", None),
    "tx-13-live-mutation-unsupported-permission-boundary": ("not_run", None),
}

SECRET_PATTERNS = (
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    r"AKIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.",
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _resolve_case_record(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Return the full case record (from cases or acceptance_evidence) for case_id."""
    cases = {case["case_id"]: case for case in fixture["cases"]}
    evidence = {rec["case_id"]: rec for rec in fixture["acceptance_evidence"]}
    if case_id in evidence:
        return evidence[case_id]
    if case_id in cases:
        return cases[case_id]
    raise AssertionError(f"Missing case_id: {case_id}")


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay a negative or boundary taxonomy case and separate all outcome fields."""
    record = copy.deepcopy(_resolve_case_record(fixture, case_id))
    inputs = copy.deepcopy(record["inputs"])
    preconditions = copy.deepcopy(record["preconditions"])

    if case_id in ("tx-03-exclusive-status-pairs", "tx-04-exclusive-risk-labels"):
        try:
            PARENT_T01.validate_assignment(inputs["assigned"])
        except PARENT_T01.TaxonomyError as exc:
            replayed_observed: dict[str, Any] = {
                "valid": False,
                "error": str(exc),
                "disposition": "expected_fail_blocked",
            }
        else:  # pragma: no cover - conflict refusal is mandatory
            raise AssertionError(f"{case_id} unexpectedly passed validate_assignment")

    elif case_id in ("tx-05-duplicate-slug-detection", "tx-11-duplicate-repo-slug-detection"):
        try:
            PARENT_T01._build_registry(inputs["extra_specs"])
        except PARENT_T01.TaxonomyError as exc:
            replayed_observed = {
                "valid": False,
                "error": str(exc),
                "disposition": "expected_fail_blocked",
            }
        else:  # pragma: no cover - duplicate rejection is mandatory
            raise AssertionError(f"{case_id} unexpectedly passed _build_registry")

    elif case_id in (
        "tx-07-unknown-legacy-manual-approval",
        "tx-12-mixed-legacy-known-and-unknown-boundary",
    ):
        migration = PARENT_T01.migrate_legacy(inputs["legacy"])
        replayed_observed = {
            "mapped": list(migration.mapped),
            "manual_approval": list(migration.manual_approval),
            "disposition": "observed_pass",
        }

    elif case_id == "tx-10-cross-placement-rejected":
        errors = PARENT_T02._validate_namespace_placement(
            inputs["org_types"], inputs["repo_labels"]
        )
        replayed_observed = {
            "valid": False,
            "error": errors[0] if errors else None,
            "errors": errors,
            "disposition": "expected_fail_blocked",
        }

    elif case_id == "tx-13-live-mutation-unsupported-permission-boundary":
        replayed_observed = PARENT_T02._evaluate_live_mutation_boundary(
            {"preconditions": preconditions, "inputs": inputs}
        )

    else:  # pragma: no cover - exhaustive case dispatch
        raise AssertionError(f"Unsupported negative/boundary case_id: {case_id}")

    return {
        "case_id": case_id,
        "kind": record["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(fixture["live_operations_performed"]),
        "preconditions": preconditions,
        "input": inputs,
        "expected": copy.deepcopy(record["expected"]),
        "failure_state": copy.deepcopy(record["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(record["observed"]),
            "replayed": replayed_observed,
        },
    }


def test_modules_loaded_under_unique_sys_modules_keys() -> None:
    assert T01_MODULE_KEY in sys.modules
    assert T02_MODULE_KEY in sys.modules
    assert sys.modules[T01_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_MODULE_KEY] is PARENT_T02

    for attr in (
        "Spec",
        "TaxonomyError",
        "_build_registry",
        "EXCLUSIVE_GROUPS",
        "LEGACY_MIGRATION",
        "ORG_TYPE_PREFIXES",
        "REPO_LABEL_PREFIXES",
        "AssignmentResult",
        "validate_assignment",
        "migrate_legacy",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in ("_validate_namespace_placement", "_evaluate_live_mutation_boundary"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"


def test_fixture_offline_synthetic_posture_and_unsupported_surfaces() -> None:
    fixture = _load_fixture()
    synthetic_only = fixture["synthetic_only"]
    live_pass = fixture["live_operations_performed"]

    assert fixture["schema_version"] == "1.0.0"
    assert synthetic_only is True
    assert live_pass is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["offline_only"] is True
    assert pre["network_required"] is False
    assert pre["live_github_api"] == "forbidden"
    assert pre["three_collections_untouched"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    unsupported_surfaces = {
        item["surface"]: item for item in pre["unsupported_or_unavailable"]
    }
    assert set(unsupported_surfaces) == {
        "github_org_issue_types_api",
        "github_repo_labels_api",
    }
    for surface in unsupported_surfaces.values():
        assert surface["disposition"] == "not_run"
        assert surface["reason"]

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in SECRET_PATTERNS:
        assert not re.search(pattern, raw), pattern
    assert not re.search(
        r"\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b", raw, re.IGNORECASE
    )


def test_all_negative_and_boundary_cases_have_separate_records() -> None:
    fixture = _load_fixture()
    discovered_ids = tuple(
        rec["case_id"]
        for rec in (*fixture["acceptance_evidence"], *fixture["cases"])
        if rec.get("kind") in {"negative", "boundary"}
    )
    assert discovered_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        rec = _resolve_case_record(fixture, case_id)
        assert rec["expected"] is not rec["observed"], case_id
        assert rec["inputs"] is not rec["expected"], case_id
        assert isinstance(rec["preconditions"], dict) and rec["preconditions"], case_id
        assert isinstance(rec["failure_state"], dict) and rec["failure_state"], case_id
        assert rec["observed"].get("live_pass_claimed") is not True, case_id


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_negative_and_boundary_case_replay(case_id: str) -> None:
    fixture = _load_fixture()
    replay = _replay_case(fixture, case_id)

    assert replay["synthetic_only"] is True
    assert replay["live_pass"] is False
    assert replay["preconditions"]["offline_only"] is True

    expected = replay["expected"]
    failure_state = replay["failure_state"]
    fixture_observed = replay["observed"]["fixture_observed"]
    replayed = replay["observed"]["replayed"]

    expected_state, expected_reason = EXPECTED_FAILURE_STATES[case_id]
    assert failure_state["state"] == expected_state
    if expected_reason is not None:
        assert failure_state["reason"] == expected_reason

    for key, expected_val in expected.items():
        if key == "valid":
            assert replayed["valid"] is expected_val is False
            assert fixture_observed["valid"] is expected_val is False
            continue
        assert replayed[key] == expected_val, f"{case_id}: replayed[{key!r}] mismatch"
        assert (
            fixture_observed[key] == expected_val
        ), f"{case_id}: fixture_observed[{key!r}] mismatch"

    assert fixture_observed["disposition"] == replayed["disposition"]
    if replay["kind"] == "negative":
        assert fixture_observed["disposition"] == "expected_fail_blocked"
    elif case_id == "tx-13-live-mutation-unsupported-permission-boundary":
        assert fixture_observed["disposition"] == "not_run"
        assert fixture_observed["live_pass_claimed"] is False
        assert replayed["live_pass_claimed"] is False
        assert (
            failure_state["missing_permissions"]
            == replayed["missing_permissions"]
            == replay["preconditions"]["required_permissions"]
        )
    else:
        assert failure_state["state"] == "manual_approval_required"
        assert failure_state["unmapped_items"] == replayed["manual_approval"]


def test_exclusive_status_and_risk_pairs_and_valid_boundary() -> None:
    fixture = _load_fixture()
    valid_case = _resolve_case_record(fixture, "tx-09-valid-assignment-boundary")
    assigned = list(valid_case["inputs"]["assigned"])
    PARENT_T01.validate_assignment(assigned)
    _, namespaces = PARENT_T01._build_registry()
    assert [s for s in assigned if namespaces[s] == "org_type"] == valid_case["expected"]["org_types"]
    assert [s for s in assigned if namespaces[s] == "repo_label"] == valid_case["expected"]["repo_labels"]

    status_pairs = list(
        itertools.combinations(sorted(PARENT_T01.EXCLUSIVE_GROUPS["statuses"]), 2)
    )
    assert len(status_pairs) == 15
    for left, right in status_pairs:
        with pytest.raises(PARENT_T01.TaxonomyError, match=r"^conflicting_statuses$"):
            PARENT_T01.validate_assignment(["kind-task", left, right, "phase-foundation"])

    risk_pairs = list(
        itertools.combinations(sorted(PARENT_T01.EXCLUSIVE_GROUPS["risk"]), 2)
    )
    assert len(risk_pairs) == 6
    for left, right in risk_pairs:
        with pytest.raises(PARENT_T01.TaxonomyError, match=r"^conflicting_risk$"):
            PARENT_T01.validate_assignment(["kind-task", "status-ready", left, right])


def test_duplicate_slug_detection_across_both_namespaces() -> None:
    specs, namespaces = PARENT_T01._build_registry()
    assert len(specs) == 23
    assert sum(1 for ns in namespaces.values() if ns == "org_type") == 12
    assert sum(1 for ns in namespaces.values() if ns == "repo_label") == 11

    for slug, spec in specs.items():
        with pytest.raises(PARENT_T01.TaxonomyError) as exc_info:
            PARENT_T01._build_registry(
                [
                    {
                        "slug": slug,
                        "name": f"Duplicate {spec.name}",
                        "color": "000000",
                        "description": "synthetic duplicate probe",
                    }
                ]
            )
        assert str(exc_info.value) == f"duplicate_slug:{slug}"


def test_cross_placement_and_namespace_disjointness_boundary() -> None:
    specs, namespaces = PARENT_T01._build_registry()
    org_slugs = sorted(s for s, ns in namespaces.items() if ns == "org_type")
    repo_slugs = sorted(s for s, ns in namespaces.items() if ns == "repo_label")

    for slug in org_slugs:
        assert slug.startswith(PARENT_T01.ORG_TYPE_PREFIXES)
        assert not slug.startswith(PARENT_T01.REPO_LABEL_PREFIXES)
        errors = PARENT_T02._validate_namespace_placement([], [slug])
        assert errors == [f"cross_placement:{slug}"]

    for slug in repo_slugs:
        assert slug.startswith(PARENT_T01.REPO_LABEL_PREFIXES)
        assert not slug.startswith(PARENT_T01.ORG_TYPE_PREFIXES)
        errors = PARENT_T02._validate_namespace_placement([slug], [])
        assert errors == [f"cross_placement:{slug}"]

    # Unknown slug placed in either namespace fails placement even without a registry hit.
    assert PARENT_T02._validate_namespace_placement(["unknown-synthetic"], []) == [
        "cross_placement:unknown-synthetic"
    ]
    assert PARENT_T02._validate_namespace_placement([], ["unknown-synthetic"]) == [
        "cross_placement:unknown-synthetic"
    ]
    assert set(org_slugs).isdisjoint(repo_slugs)
    assert set(org_slugs) | set(repo_slugs) == set(specs)


def test_legacy_migration_unknown_types_and_case_sensitivity_boundary() -> None:
    specs, _ = PARENT_T01._build_registry()
    for target_slug in PARENT_T01.LEGACY_MIGRATION.values():
        assert target_slug in specs, f"migration target missing from registry: {target_slug}"

    empty = PARENT_T01.migrate_legacy([])
    assert empty.mapped == []
    assert empty.manual_approval == []

    # Case mismatches and unrecognized legacy labels must never be guessed or dropped.
    unrecognized = [
        "type:Task",
        "status: backlog",
        "phase:Foundation",
        "risk:critical",
        "type:unknown-synthetic",
        "type:unknown-synthetic",
    ]
    mixed = PARENT_T01.migrate_legacy(["type:task", *unrecognized, "Status: Done"])
    assert mixed.mapped == ["kind-task", "status-done"]
    assert mixed.manual_approval == unrecognized


def test_unsupported_platforms_and_permissions_fail_closed() -> None:
    scenarios = [
        (
            {
                "offline_only": True,
                "required_permissions": ["organization_issue_types:write"],
                "granted_permissions": ["organization_issue_types:write"],
            },
            ["organization_issue_types:write"],
            False,
            "not_run",
            [],
        ),
        (
            {
                "offline_only": False,
                "required_permissions": [
                    "organization_issue_types:write",
                    "repository_labels:write",
                ],
                "granted_permissions": ["organization_issue_types:write"],
            },
            None,
            False,
            "not_run",
            ["repository_labels:write"],
        ),
        (
            {
                "offline_only": False,
                "required_permissions": [
                    "organization_issue_types:write",
                    "repository_labels:write",
                ],
                "granted_permissions": [],
            },
            None,
            False,
            "not_run",
            ["organization_issue_types:write", "repository_labels:write"],
        ),
    ]
    for preconditions, _, exp_executed, exp_disp, exp_missing in scenarios:
        outcome = PARENT_T02._evaluate_live_mutation_boundary(
            {"preconditions": preconditions}
        )
        assert outcome["executed"] is exp_executed is False
        assert outcome["disposition"] == exp_disp == "not_run"
        assert outcome["live_pass_claimed"] is False
        assert outcome["reason"] == "unsupported_offline_or_missing_permissions"
        assert outcome["missing_permissions"] == exp_missing


def test_replay_determinism_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case(fixture, cid) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cid) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot

    taxonomy_doc = TAXONOMY_DOC_PATH.read_text(encoding="utf-8")
    three_collections_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in taxonomy_doc
        assert schema_name in three_collections_doc
    for contract_term in (
        "conflicting_statuses",
        "conflicting_risk",
        "Duplicate slugs",
        "manual approval",
        "Org types vs repo labels",
    ):
        assert contract_term in taxonomy_doc
