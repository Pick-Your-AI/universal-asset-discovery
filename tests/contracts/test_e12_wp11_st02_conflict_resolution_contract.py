"""Offline stdlib-only contract verification suite for UAD-E12-WP11-T01-ST02 (#924).

Verifies the ingest matching conflict resolution contract
(``docs/architecture/contracts/e12-11-matching-conflicts.md``) and parent T01
module (``services/ingest/matching/conflicts/matching_conflicts.py``, #903)
against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e12/matching/conflicts/``, #923) and parent T01 fixtures
(``services/ingest/matching/conflicts/matching-conflicts-fixtures.json``).

Package-specific invariant:
  Rank confidence/freshness per field with reversible decisions; ties remain
  explicit; original evidence never overwritten.

Python 3.12+ standard library only (plus pytest test runner), 100% offline,
zero network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import contextlib
import copy
import dataclasses
import importlib.util
import inspect
import itertools
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_confidence import confidence_model as cm  # noqa: E402
from uad_conflict_resolution import conflict_resolution as cr  # noqa: E402

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "matching" / "conflicts"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp11_st01_conflict_resolution.py"

PARENT_DIR = ROOT / "services" / "ingest" / "matching" / "conflicts"
PARENT_MOD_PATH = PARENT_DIR / "matching_conflicts.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "matching-conflicts-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_ingest_matching_conflicts.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-11-matching-conflicts.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP11-T01-ST02.md"

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_module(path: Path, name: str) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered first."""
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


matching_conflicts = _load_module(PARENT_MOD_PATH, "e12_wp11_st02_matching_conflicts")

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_RESOLUTION_CASES: list[dict[str, Any]] = ST01_CASES_DATA["resolution_cases"]
ST01_STORE_CASES: list[dict[str, Any]] = ST01_CASES_DATA["store_cases"]
ST01_REFUSAL_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["refusal_controls"]
ST01_INVARIANT_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["invariant_controls"]
ST01_REGRESSION_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["policy_regression_controls"]
PARENT_SCENARIOS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["scenarios"]

ST01_RESOLUTION_BY_ID: dict[str, dict[str, Any]] = {c["case_id"]: c for c in ST01_RESOLUTION_CASES}
ST01_STORE_BY_ID: dict[str, dict[str, Any]] = {c["case_id"]: c for c in ST01_STORE_CASES}

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-CONFIDENCE-TIER-UNKNOWN-IN-ST01",
        "area": "uad_confidence.TIERS['unknown'] ranking & empty claim list",
        "verified_offline": False,
        "reason": (
            "ST01 resolution_cases and store_cases only populate tiers "
            "['evidence_backed', 'public_spec', 'verified']; 'unknown' tier ranking "
            "and empty-claim resolution are absent from ST01 fixtures (verified here via isolated synthetic probes)."
        ),
    },
    {
        "capability_id": "UNEXERCISED-STATELESS-USER-CORRECTION-AUTHORITY",
        "area": "resolve_matching_conflict(source_kind='user_correction')",
        "verified_offline": False,
        "reason": (
            "ST01 uses 'user_correction' only through MatchingConflictStore.adjudicate(corrected_value=...); "
            "stateless resolve_matching_conflict ranking of source_authority['user_correction']=100 is absent from ST01."
        ),
    },
    {
        "capability_id": "UNEXERCISED-STORE-LEVEL-SOURCE-REVOCATION",
        "area": "MatchingConflictStore.view(..., revoked_sources=...)",
        "verified_offline": False,
        "reason": (
            "MatchingConflictStore inherits ClaimStore.view(tenant_id, device_id, field) without a "
            "revoked_sources filter or revocation ledger; source revocation is stateless-only in T01."
        ),
    },
    {
        "capability_id": "UNEXERCISED-MULTI-FIELD-SAME-DEVICE-AND-STORE-TIE-IN-ST01",
        "area": "MatchingConflictStore per-field independence & store-level tie flag",
        "verified_offline": False,
        "reason": (
            "ST01 store_cases test one field per (tenant_id, device_id) and do not assert "
            "conflict['tie'] transitions across adjudicate/revert (verified here via isolated synthetic probes)."
        ),
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-USER-DATA-PERSISTENCE",
        "area": "PostgreSQL user_data / hardware_catalog / software_catalog separation",
        "verified_offline": False,
        "reason": (
            "MatchingConflictStore is an in-memory reference store; live PostgreSQL append-only "
            "claim/adjudication tables, SQL constraints, and RLS boundaries are unexercised offline."
        ),
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-OPT-IN-AND-UPSTREAM-MATCHING-IO",
        "area": "E12-09/E12-10 catalog matchers & passive compute opt-in gating",
        "verified_offline": False,
        "reason": (
            "Upstream hardware/software matching pipelines and separate passive-discovery compute "
            "opt-in enforcement are outside matching_conflicts.py and unexercised here."
        ),
    },
)


@contextlib.contextmanager
def _offline_guard():
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline-only: no sockets")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline-only: no network")
        ),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("offline-only: no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("offline-only: no subprocess")),
    ):
        yield


def _assert_resolution_matches(result: Any, expected: dict[str, Any], label: str) -> None:
    assert result.preferred_claim_id == expected["preferred_claim_id"], label
    assert result.decided_by == expected["decided_by"], label
    assert result.tie is expected["tie"], label
    assert result.supporting_claim_ids == tuple(expected["supporting_claim_ids"]), label
    assert result.all_claim_ids == tuple(expected["all_claim_ids"]), label
    assert result.revoked_claim_ids == tuple(expected["revoked_claim_ids"]), label
    assert [step["criterion"] for step in result.trace] == expected["trace_criteria"], label


def _run_store_steps(store: Any, steps: list[dict[str, Any]]) -> None:
    for index, step in enumerate(steps):
        op = step["op"]
        if op == "claim":
            store.add_claim(copy.deepcopy(step["claim"]))
        elif op == "adjudicate":
            store.adjudicate(
                step["tenant_id"],
                step["device_id"],
                step["field"],
                step["adjudication_id"],
                step["actor"],
                step["reason"],
                copy.deepcopy(step["evidence"]),
                step["at"],
                chosen_claim_id=step.get("chosen_claim_id"),
                corrected_value=step.get("corrected_value"),
                correction_claim_id=step.get("correction_claim_id"),
            )
        elif op == "revert":
            store.revert(
                step["tenant_id"],
                step["device_id"],
                step["field"],
                step["adjudication_id"],
                step["revert_id"],
                step["actor"],
                step["reason"],
                step["at"],
            )
        elif op == "view":
            view = store.view(step["tenant_id"], step["device_id"], step["field"])
            assert view is not None, f"step {index}: view returned None"
            conflict = view["conflict"]
            observed = {
                "value": view["value"],
                "quality_state": view["quality"]["state"],
                "preferred_claim_id": conflict["preferred_claim_id"] if conflict else None,
                "status": conflict["status"] if conflict else None,
                "decided_by": conflict["decided_by"] if conflict else None,
                "policy_choice": conflict["policy_choice"] if conflict else None,
                "claim_ids": conflict["claim_ids"] if conflict else view["supporting_claims"],
                "history_actions": [entry["action"] for entry in conflict["history"]] if conflict else [],
            }
            assert observed == step["expect"], f"step {index}: {observed} != {step['expect']}"
        elif op == "claim_count":
            assert len(store.claims) == step["expect"], f"step {index}: claim_count mismatch"
        else:
            raise AssertionError(f"unknown store step op: {op}")


def build_contract_verification_report() -> dict[str, Any]:
    """Build a structured ST02 contract verification report with unexercised items."""
    return {
        "work_item": "UAD-E12-WP11-T01-ST02",
        "issue": 924,
        "parent_issue": 903,
        "fixture_issue": 923,
        "contract": ST01_CASES_DATA["contract"],
        "contract_version": matching_conflicts.CONTRACT_VERSION_STR,
        "policy_version": cr.POLICY["id"],
        "offline_only": True,
        "synthetic_only": True,
        "exercised_invariants": [
            "confidence_authority_precision_freshness_per_field_ranking",
            "per_field_isolation_on_shared_device",
            "explicit_ties_across_resolution_and_store_lifecycle",
            "reversible_adjudication_and_user_correction_append_only_history",
            "revoked_sources_excluded_without_deleting_evidence",
            "original_evidence_and_input_non_mutation",
            "replay_reproducibility_across_all_permutations",
            "fail_closed_refusals_and_policy_regression_guards",
        ],
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def _synthetic_claim(
    claim_id: str,
    value: Any,
    *,
    tenant_id: str = "00000000-0000-4000-8000-000000000901",
    device_id: str = "00000000-0000-4000-8000-000000000902",
    field: str = "hardware_catalog_id",
    source_kind: str = "boinc",
    confidence_tier: str = "evidence_backed",
    precision: str = "exact",
    observed_at: str | None = "2026-02-01T00:00:00+00:00",
    digest_byte: str = "a",
) -> dict[str, Any]:
    return {
        "claim_id": claim_id,
        "tenant_id": tenant_id,
        "device_id": device_id,
        "field": field,
        "value": value,
        "source_kind": source_kind,
        "confidence_tier": confidence_tier,
        "precision": precision,
        "observed_at": observed_at,
        "raw_digest": f"sha256:{digest_byte * 64}",
    }


# --- 1. Contract layout, metadata, synthetic boundaries, and import audit -----------------------

def test_contract_artifacts_layout_metadata_and_import_audit() -> None:
    for path in (
        WORK_ITEM_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PARENT_MOD_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
    ):
        assert path.exists(), f"Missing contract artifact: {path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    found_self = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert len(found_self) == 1, found_self

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "1.0.0",
        "confidence_tier",
        "source_authority",
        "precision",
        "freshness",
        "tie_break",
        "revoked_sources",
        "MatchingConflictStore",
        "adjudicate",
        "revert",
        "Replay reproducibility",
    ):
        assert token in contract_doc, f"Contract doc missing '{token}'"

    assert matching_conflicts.CONTRACT_VERSION == (1, 0, 0)
    assert matching_conflicts.CONTRACT_VERSION_STR == "1.0.0"
    assert ST01_CASES_DATA["contract"] == "uad.e12.matching.conflicts"
    assert ST01_CASES_DATA["contract_version"] == "1.0.0"
    assert ST01_CONTROLS_DATA["contract_version"] == "1.0.0"
    assert PARENT_FIXTURE_DATA["contract_version"] == "1.0.0"
    assert ST01_CASES_DATA["policy_version"] == cr.POLICY["id"] == "uad.conflict-policy@1.0.0"
    assert ST01_CONTROLS_DATA["policy_version"] == cr.POLICY["id"]
    assert PARENT_FIXTURE_DATA["policy_version"] == cr.POLICY["id"]

    assert ST01_CASES_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert all(c.get("synthetic") is True for c in (*ST01_RESOLUTION_CASES, *ST01_STORE_CASES))
    assert all(
        c.get("synthetic") is True
        for c in (*ST01_REFUSAL_CONTROLS, *ST01_INVARIANT_CONTROLS, *ST01_REGRESSION_CONTROLS)
    )

    for fixture_file in (ST01_CASES_PATH, ST01_CONTROLS_PATH, ST01_README_PATH, PARENT_FIXTURE_PATH):
        raw = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{fixture_file.name}: matched {rx.pattern}"

    # Verify parent T01 module imports only Python stdlib + repo-local uad_conflict_resolution.
    tree = ast.parse(PARENT_MOD_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    allowed = set(sys.stdlib_module_names) | {"uad_conflict_resolution"}
    assert imported_roots <= allowed, f"Unexpected imports: {imported_roots - allowed}"


# --- 2. Positive contract verification across ST01 and parent T01 fixtures ----------------------

@pytest.mark.parametrize(
    "case",
    ST01_RESOLUTION_CASES,
    ids=[c["case_id"] for c in ST01_RESOLUTION_CASES],
)
def test_st01_resolution_cases_contract(case: dict[str, Any]) -> None:
    with _offline_guard():
        before = copy.deepcopy(case["claims"])
        revoked = frozenset(case["revoked_sources"])
        result = matching_conflicts.resolve_matching_conflict(
            case["claims"],
            revoked_sources=revoked,
        )
        _assert_resolution_matches(result, case["expected"], case["case_id"])
        assert case["claims"] == before

        reversed_result = matching_conflicts.resolve_matching_conflict(
            list(reversed(case["claims"])),
            revoked_sources=revoked,
        )
        assert reversed_result == result, case["case_id"]


def test_st01_replay_reproducibility_all_permutations() -> None:
    case = ST01_RESOLUTION_BY_ID["ST01-REPLAY-MULTI-STEP-PERMUTATIONS"]
    revoked = frozenset(case["revoked_sources"])
    with _offline_guard():
        baseline = matching_conflicts.resolve_matching_conflict(
            case["claims"],
            revoked_sources=revoked,
        )
        _assert_resolution_matches(baseline, case["expected"], case["case_id"])
        permutations = list(itertools.permutations(case["claims"]))
        assert len(permutations) == 24
        for ordered in permutations:
            outcome = matching_conflicts.resolve_matching_conflict(
                list(ordered),
                revoked_sources=revoked,
            )
            assert outcome == baseline


@pytest.mark.parametrize(
    "case",
    ST01_STORE_CASES,
    ids=[c["case_id"] for c in ST01_STORE_CASES],
)
def test_st01_store_cases_contract(case: dict[str, Any]) -> None:
    with _offline_guard():
        store_a = matching_conflicts.MatchingConflictStore()
        store_b = matching_conflicts.MatchingConflictStore()
        _run_store_steps(store_a, case["steps"])
        _run_store_steps(store_b, case["steps"])
        assert store_a.claims == store_b.claims
        assert store_a.adjudications == store_b.adjudications
        for step in case["steps"]:
            if step["op"] == "view":
                assert store_a.view(step["tenant_id"], step["device_id"], step["field"]) == store_b.view(
                    step["tenant_id"], step["device_id"], step["field"]
                )


@pytest.mark.parametrize(
    "scenario",
    PARENT_SCENARIOS,
    ids=[s["case_id"] for s in PARENT_SCENARIOS],
)
def test_parent_t01_fixture_scenarios_parity(scenario: dict[str, Any]) -> None:
    with _offline_guard():
        before = copy.deepcopy(scenario["claims"])
        result = matching_conflicts.resolve_matching_conflict(
            scenario["claims"],
            revoked_sources=frozenset(scenario["revoked_sources"]),
        )
        expected = scenario["expected"]
        assert result.preferred_claim_id == expected["preferred_claim_id"], scenario["case_id"]
        assert result.decided_by == expected["decided_by"], scenario["case_id"]
        assert result.tie is expected["tie"], scenario["case_id"]
        assert result.all_claim_ids == tuple(expected["all_claim_ids"]), scenario["case_id"]
        assert result.revoked_claim_ids == tuple(expected["revoked_claim_ids"]), scenario["case_id"]
        assert scenario["claims"] == before


# --- 3. Package-specific invariant verification -------------------------------------------------

def test_invariant_confidence_freshness_ranking_hierarchy_and_probes() -> None:
    assert cr.POLICY["criteria"] == ["confidence_tier", "source_authority", "precision", "freshness"]
    assert cr.TIERS == cm.TIERS == ("unknown", "evidence_backed", "public_spec", "verified")
    assert cr.POLICY["source_authority"] == {
        "user_correction": 100,
        "mdm": 30,
        "fleet": 20,
        "osquery": 20,
        "boinc": 10,
        "fah": 10,
    }
    assert cr.POLICY["precision"] == {"exact": 2, "rounded": 1, "unknown": 0}

    # Isolated synthetic probe: confidence_tier='unknown' loses even when newer & from higher authority.
    unknown_vs_evidence = [
        _synthetic_claim(
            "syn-probe-unk",
            "hw-catalog-example-unk",
            source_kind="mdm",
            confidence_tier="unknown",
            observed_at="2026-02-20T00:00:00+00:00",
        ),
        _synthetic_claim(
            "syn-probe-ev",
            "hw-catalog-example-ev",
            source_kind="boinc",
            confidence_tier="evidence_backed",
            observed_at="2026-02-01T00:00:00+00:00",
        ),
    ]
    res_tier = matching_conflicts.resolve_matching_conflict(unknown_vs_evidence)
    assert res_tier.preferred_claim_id == "syn-probe-ev"
    assert res_tier.decided_by == "confidence_tier"
    assert res_tier.tie is False

    # Isolated synthetic probe: stateless resolve_matching_conflict ranks user_correction > mdm.
    user_corr_vs_mdm = [
        _synthetic_claim(
            "syn-probe-mdm",
            "hw-catalog-example-mdm",
            source_kind="mdm",
            confidence_tier="evidence_backed",
            observed_at="2026-02-20T00:00:00+00:00",
        ),
        _synthetic_claim(
            "syn-probe-uc",
            "hw-catalog-example-uc",
            source_kind="user_correction",
            confidence_tier="evidence_backed",
            observed_at="2026-02-01T00:00:00+00:00",
        ),
    ]
    res_auth = matching_conflicts.resolve_matching_conflict(user_corr_vs_mdm)
    assert res_auth.preferred_claim_id == "syn-probe-uc"
    assert res_auth.decided_by == "source_authority"
    assert res_auth.tie is False


def test_invariant_per_field_independence_on_shared_device() -> None:
    """Ranking and adjudication on one field never affect or overwrite another field on the same device."""
    tenant = "00000000-0000-4000-8000-000000000911"
    device = "00000000-0000-4000-8000-000000000912"
    store = matching_conflicts.MatchingConflictStore()

    store.add_claim(
        _synthetic_claim(
            "syn-pf-hw-1",
            "hw-catalog-example-one",
            tenant_id=tenant,
            device_id=device,
            field="hardware_catalog_id",
            source_kind="mdm",
            confidence_tier="verified",
        )
    )
    store.add_claim(
        _synthetic_claim(
            "syn-pf-hw-2",
            "hw-catalog-example-two",
            tenant_id=tenant,
            device_id=device,
            field="hardware_catalog_id",
            source_kind="boinc",
            confidence_tier="evidence_backed",
            observed_at="2026-02-10T00:00:00+00:00",
        )
    )
    store.add_claim(
        _synthetic_claim(
            "syn-pf-sw-1",
            "sw-catalog-example-alpha",
            tenant_id=tenant,
            device_id=device,
            field="software_catalog_id",
            source_kind="osquery",
            confidence_tier="evidence_backed",
            observed_at="2026-02-05T00:00:00+00:00",
        )
    )
    store.add_claim(
        _synthetic_claim(
            "syn-pf-sw-2",
            "sw-catalog-example-beta",
            tenant_id=tenant,
            device_id=device,
            field="software_catalog_id",
            source_kind="boinc",
            confidence_tier="evidence_backed",
            observed_at="2026-02-15T00:00:00+00:00",
        )
    )

    hw_cid = store.conflict_id(tenant, device, "hardware_catalog_id")
    sw_cid = store.conflict_id(tenant, device, "software_catalog_id")
    assert hw_cid != sw_cid

    store.adjudicate(
        tenant,
        device,
        "hardware_catalog_id",
        "syn-pf-adj-1",
        "synthetic-reviewer",
        "synthetic per-field adjudication",
        [{"source": "synthetic-ticket-pf"}],
        "2026-02-20T00:00:00+00:00",
        chosen_claim_id="syn-pf-hw-2",
    )

    hw_view = store.view(tenant, device, "hardware_catalog_id")
    sw_view = store.view(tenant, device, "software_catalog_id")
    assert hw_view is not None and sw_view is not None
    assert hw_view["conflict"]["status"] == "adjudicated"
    assert hw_view["conflict"]["preferred_claim_id"] == "syn-pf-hw-2"
    assert sw_view["conflict"]["status"] == "resolved_by_policy"
    assert sw_view["conflict"]["preferred_claim_id"] == "syn-pf-sw-1"
    assert sw_view["conflict"]["decided_by"] == "source_authority"
    assert sw_view["conflict"]["history"] == []

    store.revert(
        tenant,
        device,
        "hardware_catalog_id",
        "syn-pf-adj-1",
        "syn-pf-rev-1",
        "synthetic-reviewer",
        "synthetic revert",
        "2026-02-21T00:00:00+00:00",
    )
    hw_reverted = store.view(tenant, device, "hardware_catalog_id")
    assert hw_reverted is not None
    assert hw_reverted["conflict"]["status"] == "resolved_by_policy"
    assert hw_reverted["conflict"]["preferred_claim_id"] == "syn-pf-hw-1"
    assert store.view(tenant, device, "software_catalog_id") == sw_view


def test_invariant_ties_remain_explicit_and_reversible_across_cycles() -> None:
    """Ties stay explicit (tie=True, decided_by='tie_break') and survive adjudicate/revert cycles."""
    tenant = "00000000-0000-4000-8000-000000000921"
    device = "00000000-0000-4000-8000-000000000922"
    field = "hardware_catalog_id"

    tie_claims = [
        _synthetic_claim(
            "syn-tie-z",
            "hw-catalog-example-z",
            tenant_id=tenant,
            device_id=device,
            field=field,
            source_kind="osquery",
            confidence_tier="public_spec",
            observed_at=None,
        ),
        _synthetic_claim(
            "syn-tie-a",
            "hw-catalog-example-a",
            tenant_id=tenant,
            device_id=device,
            field=field,
            source_kind="fleet",
            confidence_tier="public_spec",
            observed_at=None,
        ),
    ]

    store = matching_conflicts.MatchingConflictStore()
    for item in tie_claims:
        store.add_claim(item)

    initial = store.view(tenant, device, field)
    assert initial is not None
    assert initial["conflict"]["tie"] is True
    assert initial["conflict"]["decided_by"] == "tie_break"
    assert initial["conflict"]["preferred_claim_id"] == "syn-tie-a"

    # Cycle 1: adjudicate to syn-tie-z -> revert restores explicit tie.
    store.adjudicate(
        tenant,
        device,
        field,
        "syn-cyc-adj-1",
        "synthetic-reviewer",
        "synthetic cycle 1",
        [{"source": "synthetic-ticket-c1"}],
        "2026-02-02T00:00:00+00:00",
        chosen_claim_id="syn-tie-z",
    )
    adj1 = store.view(tenant, device, field)
    assert adj1 is not None
    assert adj1["conflict"]["tie"] is False
    assert adj1["conflict"]["decided_by"] == "adjudication"
    assert adj1["conflict"]["preferred_claim_id"] == "syn-tie-z"

    store.revert(
        tenant,
        device,
        field,
        "syn-cyc-adj-1",
        "syn-cyc-rev-1",
        "synthetic-reviewer",
        "synthetic revert cycle 1",
        "2026-02-03T00:00:00+00:00",
    )
    rev1 = store.view(tenant, device, field)
    assert rev1 is not None
    assert rev1["conflict"]["tie"] is True
    assert rev1["conflict"]["decided_by"] == "tie_break"
    assert rev1["conflict"]["preferred_claim_id"] == "syn-tie-a"

    # Cycle 2: user_correction -> revert restores explicit tie and full 4-entry append-only history.
    store.adjudicate(
        tenant,
        device,
        field,
        "syn-cyc-adj-2",
        "synthetic-reviewer",
        "synthetic cycle 2 correction",
        [{"source": "synthetic-ticket-c2"}],
        "2026-02-04T00:00:00+00:00",
        corrected_value="hw-catalog-example-corrected",
        correction_claim_id="syn-tie-user-corr",
    )
    adj2 = store.view(tenant, device, field)
    assert adj2 is not None
    assert adj2["value"] == "hw-catalog-example-corrected"
    assert adj2["conflict"]["status"] == "adjudicated"
    assert adj2["conflict"]["policy_choice"] == "syn-tie-a"

    store.revert(
        tenant,
        device,
        field,
        "syn-cyc-adj-2",
        "syn-cyc-rev-2",
        "synthetic-reviewer",
        "synthetic revert cycle 2",
        "2026-02-05T00:00:00+00:00",
    )
    rev2 = store.view(tenant, device, field)
    assert rev2 is not None
    assert rev2["conflict"]["tie"] is True
    assert rev2["conflict"]["decided_by"] == "tie_break"
    assert rev2["conflict"]["preferred_claim_id"] == "syn-tie-a"
    assert rev2["conflict"]["claim_ids"] == ["syn-tie-a", "syn-tie-user-corr", "syn-tie-z"]
    assert [h["action"] for h in rev2["conflict"]["history"]] == [
        "adjudicate",
        "revert",
        "adjudicate",
        "revert",
    ]
    assert len(store.claims) == 3

    # Permuted insertion order into an independent store yields identical policy_choice and claim_ids.
    reordered_store = matching_conflicts.MatchingConflictStore()
    for item in reversed(tie_claims):
        reordered_store.add_claim(item)
    reordered_view = reordered_store.view(tenant, device, field)
    assert reordered_view is not None
    assert reordered_view["conflict"]["policy_choice"] == initial["conflict"]["policy_choice"]
    assert reordered_view["conflict"]["tie"] is True


def test_invariant_evidence_preservation_immutability_and_unverified_tiers() -> None:
    """Original evidence is never overwritten; MatchResolution is frozen; unverified tiers stay explicit."""
    res = matching_conflicts.resolve_matching_conflict(
        ST01_RESOLUTION_BY_ID["ST01-REVOKED-MULTI-CLAIM-PRESERVES-ALL"]["claims"],
        revoked_sources=frozenset({"boinc"}),
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        res.preferred_claim_id = "tamper-id"  # type: ignore[misc]

    # Mutating caller dictionaries after store.add_claim never alters stored claims.
    store = matching_conflicts.MatchingConflictStore()
    caller_claim = _synthetic_claim(
        "syn-immut-1",
        "hw-catalog-example-orig",
        confidence_tier="public_spec",
    )
    expected_digest = caller_claim["raw_digest"]
    store.add_claim(caller_claim)
    caller_claim["value"] = "mutated-by-caller"
    caller_claim["confidence_tier"] = "verified"
    caller_claim["raw_digest"] = "sha256:" + "0" * 64

    stored = store.claims[0]
    assert stored["value"] == "hw-catalog-example-orig"
    assert stored["confidence_tier"] == "public_spec"
    assert stored["raw_digest"] == expected_digest

    # Unverified confidence tiers remain explicit and are never promoted by conflict resolution.
    assert cm.VERIFICATION_STATE_BY_TIER["unknown"] == "unknown"
    assert cm.VERIFICATION_STATE_BY_TIER["evidence_backed"] == "unverified"
    assert cm.VERIFICATION_STATE_BY_TIER["public_spec"] == "unverified"
    assert cm.VERIFICATION_STATE_BY_TIER["verified"] == "verified"


# --- 4. Negative controls, boundary refusals, and policy regression guards ----------------------

@pytest.mark.parametrize(
    "control",
    ST01_REFUSAL_CONTROLS,
    ids=[c["control_id"] for c in ST01_REFUSAL_CONTROLS],
)
def test_st01_refusal_negative_controls(control: dict[str, Any]) -> None:
    store = matching_conflicts.MatchingConflictStore()
    for claim in control["setup_claims"]:
        store.add_claim(copy.deepcopy(claim))
    claims_before = copy.deepcopy(store.claims)
    adjudications_before = copy.deepcopy(store.adjudications)

    error_map = {
        "ValueError": ValueError,
        "AdjudicationRefused": cr.AdjudicationRefused,
    }
    expected_exc = error_map[control["expect_error"]]

    with pytest.raises(expected_exc):
        op = control["op"]
        if op == "claim":
            store.add_claim(copy.deepcopy(control["claim"]))
        elif op == "adjudicate":
            store.adjudicate(
                control["tenant_id"],
                control["device_id"],
                control["field"],
                control["adjudication_id"],
                control["actor"],
                control["reason"],
                copy.deepcopy(control["evidence"]),
                control["at"],
                chosen_claim_id=control.get("chosen_claim_id"),
                corrected_value=control.get("corrected_value"),
                correction_claim_id=control.get("correction_claim_id"),
            )
        elif op == "revert":
            store.revert(
                control["tenant_id"],
                control["device_id"],
                control["field"],
                control["adjudication_id"],
                control["revert_id"],
                control["actor"],
                control["reason"],
                control["at"],
            )
        else:
            raise AssertionError(f"unknown refusal op: {op}")

    assert len(store.claims) == control["expect_claim_count"], control["control_id"]
    assert store.claims == claims_before
    assert store.adjudications == adjudications_before


@pytest.mark.parametrize(
    "control",
    ST01_INVARIANT_CONTROLS,
    ids=[c["control_id"] for c in ST01_INVARIANT_CONTROLS],
)
def test_st01_invariant_negative_controls(control: dict[str, Any]) -> None:
    case = ST01_RESOLUTION_BY_ID[control["target_case_id"]]
    claims = copy.deepcopy(case["claims"])
    before = copy.deepcopy(claims)
    revoked = frozenset(control["revoked_sources"])

    result = matching_conflicts.resolve_matching_conflict(claims, revoked_sources=revoked)
    assert claims == before

    if control["control_id"] == "NC-UNINVOLVED-SOURCE-REVOCATION":
        assert result.revoked_claim_ids == ()
        _assert_resolution_matches(result, case["expected"], control["control_id"])
    elif control["control_id"] == "NC-INPUT-NON-MUTATION":
        expected_revoked = tuple(sorted(c["claim_id"] for c in claims if c["source_kind"] in revoked))
        assert result.all_claim_ids == tuple(case["expected"]["all_claim_ids"])
        assert result.revoked_claim_ids == expected_revoked
        assert result.preferred_claim_id == "syn-claim-m-act-3"
    else:
        raise AssertionError(f"unknown invariant control: {control['control_id']}")


@pytest.mark.parametrize(
    "control",
    ST01_REGRESSION_CONTROLS,
    ids=[c["control_id"] for c in ST01_REGRESSION_CONTROLS],
)
def test_st01_policy_regression_controls(control: dict[str, Any]) -> None:
    mutation = control["mutation"]
    target_id = control["target_case_id"]

    if mutation == "freshness_first":
        case = ST01_RESOLUTION_BY_ID[target_id]
        original = list(cr.POLICY["criteria"])
        cr.POLICY["criteria"] = ["freshness", "confidence_tier", "source_authority", "precision"]
        try:
            mutated = matching_conflicts.resolve_matching_conflict(
                case["claims"],
                revoked_sources=frozenset(case["revoked_sources"]),
            )
            with pytest.raises(AssertionError):
                _assert_resolution_matches(mutated, case["expected"], control["control_id"])
        finally:
            cr.POLICY["criteria"] = original

    elif mutation == "arrival_order_tie_break":
        case = ST01_RESOLUTION_BY_ID[target_id]
        original_arbitrate = matching_conflicts.arbitrate

        def order_dependent(claims):
            res = original_arbitrate(claims)
            if res["tie"]:
                res = dict(res)
                res["claim_id"] = claims[0]["claim_id"]
            return res

        matching_conflicts.arbitrate = order_dependent
        try:
            mutated = matching_conflicts.resolve_matching_conflict(
                case["claims"],
                revoked_sources=frozenset(case["revoked_sources"]),
            )
            with pytest.raises(AssertionError):
                _assert_resolution_matches(mutated, case["expected"], control["control_id"])
        finally:
            matching_conflicts.arbitrate = original_arbitrate

    elif mutation == "drop_revoked_from_all_claim_ids":
        case = ST01_RESOLUTION_BY_ID[target_id]
        res = matching_conflicts.resolve_matching_conflict(
            case["claims"],
            revoked_sources=frozenset(case["revoked_sources"]),
        )
        mutated = matching_conflicts.MatchResolution(
            preferred_claim_id=res.preferred_claim_id,
            decided_by=res.decided_by,
            tie=res.tie,
            supporting_claim_ids=res.supporting_claim_ids,
            all_claim_ids=tuple(cid for cid in res.all_claim_ids if cid not in res.revoked_claim_ids),
            revoked_claim_ids=res.revoked_claim_ids,
            trace=res.trace,
        )
        with pytest.raises(AssertionError):
            _assert_resolution_matches(mutated, case["expected"], control["control_id"])

    elif mutation == "erase_history_on_revert":
        case = ST01_STORE_BY_ID[target_id]
        original_revert = matching_conflicts.MatchingConflictStore.revert

        def erase_revert(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at):
            original_revert(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at)
            self.adjudications = []

        matching_conflicts.MatchingConflictStore.revert = erase_revert
        try:
            store = matching_conflicts.MatchingConflictStore()
            with pytest.raises(AssertionError):
                _run_store_steps(store, case["steps"])
        finally:
            matching_conflicts.MatchingConflictStore.revert = original_revert
    else:
        raise AssertionError(f"unknown regression mutation: {mutation}")


def test_additional_fail_closed_boundaries_and_criterion_regressions() -> None:
    # 1. Empty claims list resolves cleanly as no_active_source.
    empty_res = matching_conflicts.resolve_matching_conflict([])
    assert empty_res == matching_conflicts.MatchResolution(
        preferred_claim_id=None,
        decided_by="no_active_source",
        tie=False,
        supporting_claim_ids=(),
        all_claim_ids=(),
        revoked_claim_ids=(),
        trace=(),
    )

    # 2. Missing value key or empty required string fields fail closed in MatchingConflictStore.
    store = matching_conflicts.MatchingConflictStore()
    missing_val = _synthetic_claim("syn-bad-val", "x")
    del missing_val["value"]
    with pytest.raises(ValueError, match="observed_at.*value"):
        store.add_claim(missing_val)

    for required_key in ("claim_id", "tenant_id", "device_id", "field", "source_kind", "precision", "raw_digest"):
        bad = _synthetic_claim(f"syn-bad-{required_key}", "x")
        bad[required_key] = ""
        with pytest.raises(ValueError, match=required_key):
            store.add_claim(bad)
    assert store.claims == []

    # 3. Double revert, missing revert actor/reason, and cross-field/unknown chosen_claim_id are refused.
    tenant = "00000000-0000-4000-8000-000000000931"
    device = "00000000-0000-4000-8000-000000000932"
    store.add_claim(
        _synthetic_claim("syn-b-1", "hw-a", tenant_id=tenant, device_id=device, field="hardware_catalog_id")
    )
    store.add_claim(
        _synthetic_claim("syn-b-2", "hw-b", tenant_id=tenant, device_id=device, field="hardware_catalog_id")
    )
    store.add_claim(
        _synthetic_claim("syn-b-other-field", "sw-a", tenant_id=tenant, device_id=device, field="software_catalog_id")
    )

    with pytest.raises(cr.AdjudicationRefused):
        store.adjudicate(
            tenant,
            device,
            "hardware_catalog_id",
            "syn-bad-adj-cross",
            "synthetic-reviewer",
            "cross field claim",
            [{"source": "synthetic-ticket"}],
            "2026-02-01T00:00:00+00:00",
            chosen_claim_id="syn-b-other-field",
        )

    store.adjudicate(
        tenant,
        device,
        "hardware_catalog_id",
        "syn-b-adj-1",
        "synthetic-reviewer",
        "valid adj",
        [{"source": "synthetic-ticket"}],
        "2026-02-02T00:00:00+00:00",
        chosen_claim_id="syn-b-2",
    )
    with pytest.raises(cr.AdjudicationRefused):
        store.revert(
            tenant,
            device,
            "hardware_catalog_id",
            "syn-b-adj-1",
            "syn-b-rev-bad-actor",
            "",
            "missing actor",
            "2026-02-03T00:00:00+00:00",
        )
    store.revert(
        tenant,
        device,
        "hardware_catalog_id",
        "syn-b-adj-1",
        "syn-b-rev-1",
        "synthetic-reviewer",
        "valid revert",
        "2026-02-03T00:00:00+00:00",
    )
    # Double revert of an already reverted adjudication must be refused.
    with pytest.raises(cr.AdjudicationRefused):
        store.revert(
            tenant,
            device,
            "hardware_catalog_id",
            "syn-b-adj-1",
            "syn-b-rev-2",
            "synthetic-reviewer",
            "double revert",
            "2026-02-04T00:00:00+00:00",
        )
    assert [e["action"] for e in store.adjudications] == ["adjudicate", "revert"]

    # 4. Swapping source_authority or precision order must be caught by ST01 cases.
    original_criteria = list(cr.POLICY["criteria"])
    try:
        cr.POLICY["criteria"] = ["source_authority", "confidence_tier", "precision", "freshness"]
        case_tier = ST01_RESOLUTION_BY_ID["ST01-DISAGREE-CONFIDENCE-BEATS-FRESHNESS"]
        # Create a probe where boinc has higher confidence_tier than mdm to prove confidence_tier precedes authority.
        probe = [
            _synthetic_claim("syn-reg-1", "v1", source_kind="mdm", confidence_tier="evidence_backed"),
            _synthetic_claim("syn-reg-2", "v2", source_kind="boinc", confidence_tier="verified"),
        ]
        assert matching_conflicts.resolve_matching_conflict(probe).preferred_claim_id == "syn-reg-1"
        cr.POLICY["criteria"] = original_criteria
        assert matching_conflicts.resolve_matching_conflict(probe).preferred_claim_id == "syn-reg-2"
        assert case_tier["expected"]["decided_by"] == "confidence_tier"
    finally:
        cr.POLICY["criteria"] = original_criteria


def test_offline_zero_network_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("live network access is forbidden in conflict resolution contract tests")

    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket.socket, "connect", _forbid)

    for case in ST01_RESOLUTION_CASES:
        res = matching_conflicts.resolve_matching_conflict(
            case["claims"],
            revoked_sources=frozenset(case["revoked_sources"]),
        )
        _assert_resolution_matches(res, case["expected"], case["case_id"])

    for case in ST01_STORE_CASES:
        store = matching_conflicts.MatchingConflictStore()
        _run_store_steps(store, case["steps"])


# --- 5. Explicit verification report and unexercised capability ledger --------------------------

def test_verification_report_and_unexercised_capabilities_ledger() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP11-T01-ST02"
    assert report["issue"] == 924
    assert report["parent_issue"] == 903
    assert report["fixture_issue"] == 923
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert len(report["exercised_invariants"]) == 8

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({entry["capability_id"] for entry in unexercised}) == len(unexercised)
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["capability_id"]
        assert entry["area"]
        assert entry["reason"]

    # Confirm documented ST01 fixture gaps accurately match the fixture JSON contents.
    res_tiers = {c["confidence_tier"] for case in ST01_RESOLUTION_CASES for c in case["claims"]}
    res_sources = {c["source_kind"] for case in ST01_RESOLUTION_CASES for c in case["claims"]}
    assert "unknown" not in res_tiers
    assert "user_correction" not in res_sources

    view_params = inspect.signature(matching_conflicts.MatchingConflictStore.view).parameters
    assert "revoked_sources" not in view_params

    for case in ST01_STORE_CASES:
        fields_per_device: dict[tuple[str, str], set[str]] = {}
        for step in case["steps"]:
            if step["op"] == "claim":
                c = step["claim"]
                fields_per_device.setdefault((c["tenant_id"], c["device_id"]), set()).add(c["field"])
        assert all(len(fields) == 1 for fields in fields_per_device.values()), case["case_id"]
