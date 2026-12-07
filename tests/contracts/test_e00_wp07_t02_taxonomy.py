"""Offline acceptance contract tests for UAD-E00-WP07-T02 (#163) and ST01 (#199).

Validates synthetic acceptance evidence in tests/fixtures/planning/e00/taxonomy.json
against the parent taxonomy contract (docs/planning/e00/test_e00_taxonomy.py and
docs/planning/e00/taxonomy.md):
  - Positive definitions (work kind, status, phase, source, risk, colors, slugs)
    and valid multi-label assignment boundaries.
  - Negative enforcement of exclusive status pairs (all pairs), exclusive risk
    pairs (all pairs), duplicate slug detection across both namespaces, and
    org-type vs repo-label cross-placement rejection.
  - Boundary handling of legacy migration: known names migrate deterministically;
    unknown types (alone or mixed) route to manual_approval without dropping or
    guessing.
  - Separate input, preconditions, expected, observed, and failure_state records,
    including non-live / missing-permission boundaries marked not_run rather than
    claimed as a live pass.
  - Zero network calls, zero credentials, zero telemetry, three-collections intact.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "taxonomy.json"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_taxonomy.py"
TAXONOMY_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "taxonomy.md"


def _load_parent_taxonomy():
    spec = importlib.util.spec_from_file_location("e00_taxonomy_contract", PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


tx = _load_parent_taxonomy()


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id() -> dict[str, dict]:
    return {case["case_id"]: case for case in _load_fixture()["cases"]}


def _validate_namespace_placement(org_types: list[str], repo_labels: list[str]) -> list[str]:
    """Validate that org_types and repo_labels strictly respect namespace separation."""
    _, namespaces = tx._build_registry()
    errors: list[str] = []
    for slug in org_types:
        if namespaces.get(slug) != "org_type":
            errors.append(f"cross_placement:{slug}")
    for slug in repo_labels:
        if namespaces.get(slug) != "repo_label":
            errors.append(f"cross_placement:{slug}")
    tx.validate_assignment(org_types + repo_labels)
    return errors


def _evaluate_live_mutation_boundary(case: dict) -> dict:
    """Fail-closed evaluation for live GitHub operations when offline or unpermitted."""
    pre = case["preconditions"]
    missing = [
        perm
        for perm in pre.get("required_permissions", [])
        if perm not in pre.get("granted_permissions", [])
    ]
    if pre.get("offline_only") or missing:
        return {
            "executed": False,
            "disposition": "not_run",
            "reason": "unsupported_offline_or_missing_permissions",
            "live_pass_claimed": False,
            "missing_permissions": missing,
        }
    return {
        "executed": True,
        "disposition": "observed_pass",
        "reason": "ok",
        "live_pass_claimed": True,
        "missing_permissions": [],
    }


# --- 1. Fixture hygiene, preconditions, and separate outcome recording -------


def test_fixture_is_synthetic_offline_and_free_of_secrets_or_telemetry() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations_performed"] is False

    pre = fixture["preconditions"]
    assert pre["offline_only"] is True
    assert pre["network_required"] is False
    assert pre["live_github_api"] == "forbidden"
    assert pre["three_collections_untouched"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert len(pre["unsupported_or_unavailable"]) >= 2
    for surface in pre["unsupported_or_unavailable"]:
        assert surface["disposition"] == "not_run"

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in (
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
        r"AKIA[0-9A-Z]{16}",
        r"gh[pousr]_[A-Za-z0-9]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.",
    ):
        assert not re.search(pattern, raw), pattern


def test_t01_cases_preserved_and_acceptance_evidence_records_separate_fields() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id()
    t01_ids = [
        "tx-01-kind-types-defined",
        "tx-02-status-phase-risk-defined",
        "tx-03-exclusive-status-pairs",
        "tx-04-exclusive-risk-labels",
        "tx-05-duplicate-slug-detection",
        "tx-06-legacy-migration",
        "tx-07-unknown-legacy-manual-approval",
        "tx-08-org-vs-repo-separation",
    ]
    evidence_by_id = {rec["case_id"]: rec for rec in fixture["acceptance_evidence"]}
    for cid in t01_ids:
        assert cid in cases, f"missing T01 case {cid}"
        assert cid in evidence_by_id, f"missing acceptance_evidence for {cid}"
        rec = evidence_by_id[cid]
        for required_key in ("kind", "preconditions", "inputs", "expected", "observed", "failure_state"):
            assert required_key in rec, f"{cid} missing {required_key}"
        assert rec["expected"] == cases[cid]["expected"]
        assert rec["observed"] is not rec["expected"]

    for cid in (
        "tx-09-valid-assignment-boundary",
        "tx-10-cross-placement-rejected",
        "tx-11-duplicate-repo-slug-detection",
        "tx-12-mixed-legacy-known-and-unknown-boundary",
        "tx-13-live-mutation-unsupported-permission-boundary",
    ):
        assert cid in cases, f"missing T02 case {cid}"
        case = cases[cid]
        for required_key in ("kind", "preconditions", "inputs", "expected", "observed", "failure_state"):
            assert required_key in case, f"{cid} missing {required_key}"


# --- 2. T02 fixture positive, negative, and boundary acceptance cases --------


def test_tx09_valid_assignment_boundary_passes_and_separates_namespaces() -> None:
    case = _cases_by_id()["tx-09-valid-assignment-boundary"]
    assigned = case["inputs"]["assigned"]
    tx.validate_assignment(assigned)
    _, namespaces = tx._build_registry()

    org_types = [slug for slug in assigned if namespaces[slug] == "org_type"]
    repo_labels = [slug for slug in assigned if namespaces[slug] == "repo_label"]

    assert org_types == case["expected"]["org_types"]
    assert repo_labels == case["expected"]["repo_labels"]
    assert case["observed"]["valid"] == case["expected"]["valid"] is True
    assert case["observed"]["disposition"] == "observed_pass"
    assert case["failure_state"] is None


def test_tx10_cross_placement_is_rejected() -> None:
    case = _cases_by_id()["tx-10-cross-placement-rejected"]
    errors = _validate_namespace_placement(
        case["inputs"]["org_types"],
        case["inputs"]["repo_labels"],
    )
    assert errors == case["expected"]["errors"]
    assert errors[0] == case["expected"]["error"]
    assert case["observed"]["errors"] == errors
    assert case["observed"]["disposition"] == "expected_fail_blocked"
    assert case["failure_state"]["state"] == "rejected"
    assert case["failure_state"]["reason"] == "cross_placement"
    assert case["failure_state"]["rejected_slugs"] == ["phase-foundation", "status-ready"]


def test_tx11_duplicate_repo_slug_is_detected() -> None:
    case = _cases_by_id()["tx-11-duplicate-repo-slug-detection"]
    with pytest.raises(tx.TaxonomyError) as exc_info:
        tx._build_registry(case["inputs"]["extra_specs"])
    assert str(exc_info.value) == case["expected"]["error"]
    assert case["observed"]["error"] == str(exc_info.value)
    assert case["observed"]["disposition"] == "expected_fail_blocked"
    assert case["failure_state"]["state"] == "rejected"
    assert case["failure_state"]["conflicting_slug"] == "risk-high"


def test_tx12_mixed_legacy_known_and_unknown_routes_unknowns_to_manual_approval() -> None:
    case = _cases_by_id()["tx-12-mixed-legacy-known-and-unknown-boundary"]
    result = tx.migrate_legacy(case["inputs"]["legacy"])
    assert result.mapped == case["expected"]["mapped"]
    assert result.manual_approval == case["expected"]["manual_approval"]
    assert case["observed"]["mapped"] == result.mapped
    assert case["observed"]["manual_approval"] == result.manual_approval
    assert case["failure_state"]["state"] == "manual_approval_required"
    assert case["failure_state"]["unmapped_items"] == result.manual_approval


def test_tx13_live_mutation_unsupported_or_unpermitted_is_not_run() -> None:
    case = _cases_by_id()["tx-13-live-mutation-unsupported-permission-boundary"]
    outcome = _evaluate_live_mutation_boundary(case)
    assert outcome["executed"] is False
    assert outcome["disposition"] == case["expected"]["disposition"] == "not_run"
    assert outcome["reason"] == case["expected"]["reason"]
    assert outcome["live_pass_claimed"] is False
    assert case["observed"]["disposition"] == "not_run"
    assert case["observed"]["live_pass_claimed"] is False
    assert case["failure_state"]["missing_permissions"] == outcome["missing_permissions"]


# --- 3. Exhaustive contract invariants against parent taxonomy module --------


def test_every_exclusive_status_and_risk_pair_is_rejected() -> None:
    for left, right in itertools.combinations(sorted(tx.EXCLUSIVE_GROUPS["statuses"]), 2):
        with pytest.raises(tx.TaxonomyError, match=r"^conflicting_statuses$"):
            tx.validate_assignment([left, right])

    for left, right in itertools.combinations(sorted(tx.EXCLUSIVE_GROUPS["risk"]), 2):
        with pytest.raises(tx.TaxonomyError, match=r"^conflicting_risk$"):
            tx.validate_assignment([left, right])


def test_every_registered_slug_rejects_duplicate_injection() -> None:
    specs, namespaces = tx._build_registry()
    assert len(specs) == 23
    for slug, spec in specs.items():
        assert spec.name
        assert re.fullmatch(r"[0-9a-f]{6}", spec.color), slug
        assert spec.description
        assert namespaces[slug] in {"org_type", "repo_label"}
        with pytest.raises(tx.TaxonomyError) as exc_info:
            tx._build_registry([
                {
                    "slug": slug,
                    "name": f"Synthetic Duplicate {spec.name}",
                    "color": "000000",
                    "description": "synthetic duplicate slug probe",
                }
            ])
        assert str(exc_info.value) == f"duplicate_slug:{slug}"


def test_legacy_migration_exhaustive_and_unknowns_never_guessed() -> None:
    known_inputs = list(tx.LEGACY_MIGRATION.keys())
    known_result = tx.migrate_legacy(known_inputs)
    assert known_result.mapped == [tx.LEGACY_MIGRATION[k] for k in known_inputs]
    assert known_result.manual_approval == []

    unknown_inputs = [
        "type:unknown-synthetic",
        "Status: Placeholder",
        "phase:example-fake",
        "risk:dummy",
    ]
    unknown_result = tx.migrate_legacy(unknown_inputs)
    assert unknown_result.mapped == []
    assert unknown_result.manual_approval == unknown_inputs


def test_doc_contract_mentions_three_collections_and_taxonomy_rules() -> None:
    doc = TAXONOMY_DOC_PATH.read_text(encoding="utf-8")
    for required_term in (
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "conflicting_statuses",
        "manual approval",
    ):
        assert required_term in doc, required_term
