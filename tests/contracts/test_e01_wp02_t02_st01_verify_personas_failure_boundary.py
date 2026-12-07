"""Offline stdlib-only contract replay tests for UAD-E01-WP02-T02-ST01 (#207).

Replays every negative and boundary case in
``tests/fixtures/planning/e01/personas.json`` against the real persona
visibility contract module (``docs/planning/e01/test_e01_personas.py``) and
cross-checks ``docs/planning/e01/personas.md`` and the parent contract suite
(``tests/contracts/test_e01_wp02_t02_personas.py``).

Verifies:
- Separate ``input``, ``expected``, and ``observed`` blocks with parity against
  offline replayed execution.
- Explicit synthetic bounds (``synthetic_only=True``, ``live_pass=False``,
  ``live_operations=False``, ``compute_opt_in=False``, and
  ``synthetic_offline_replay_only_not_live_pass``).
- Unsupported platforms/permissions are identified explicitly in
  ``expected["unsupported_or_denied_permissions"]``.
- Non-member and catalog-curator fixtures cannot view tenant observations across
  any observation scope and have zero access to ``user_data``.
- Device-owner cross-user/fleet boundaries, fleet-admin cross-tenant boundary,
  auditor read-only no-mutation boundary, and unknown-persona fail-closed
  boundary all refuse as expected.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import importlib.util
import json
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "personas.json"
PERSONAS_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "personas.md"
PERSONAS_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_personas.py"
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e01_wp02_t02_personas.py"

PERSONAS_MOD_KEY = "uad_e01_wp02_t02_st01_personas"
PARENT_CONTRACT_MOD_KEY = "uad_e01_wp02_t02_st01_parent_contract"

STATUS_NOTE = "synthetic_offline_replay_only_not_live_pass"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a repo module cleanly, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PERSONAS_MOD = _load_module(PERSONAS_MOD_KEY, PERSONAS_MODULE_PATH)
PARENT_CONTRACT_MOD = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
PERSONAS_BY_NAME: dict[str, dict[str, Any]] = {
    entry["persona"]: entry for entry in FIXTURE["personas"]
}
NEGATIVE_CASES: list[dict[str, Any]] = [
    case for case in CASES if case["kind"] == "negative"
]
BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in CASES if case["kind"] == "boundary"
]
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in CASES if case["kind"] in ("negative", "boundary")
]


def _replay_offline(case: dict[str, Any]) -> dict[str, str]:
    """Replay a fixture case offline against docs/planning/e01/test_e01_personas.py."""
    inp = case["input"]
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        if inp["visibility_gate_applicable"]:
            return PERSONAS_MOD.can_view_tenant_observations(
                inp["persona"],
                inp["observation_scope"],
            )

        # Mutation operations bypass the read visibility gate and are governed by
        # the persona manifest constraints in personas.md.
        review = PERSONAS_MOD.load_review()
        row = review.by_name(inp["persona"])
        assert row is not None, f"missing persona row for {inp['persona']}"
        if inp["operation"] == "mutate_observation" and "no mutation" in row.constraints:
            return {"disposition": "refused", "reason": "read_only_audit_no_mutation"}
        raise AssertionError(f"unhandled non-visibility operation: {case['case_id']}")


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Modules register under unique uad_e01_wp02_t02_st01_* keys without __init__.py."""
    assert PERSONAS_MOD_KEY in sys.modules
    assert PARENT_CONTRACT_MOD_KEY in sys.modules
    assert sys.modules[PERSONAS_MOD_KEY] is PERSONAS_MOD
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT_MOD
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()


def test_fixture_synthetic_only_non_live_and_separate_outcome_blocks() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and separate outcome schemas."""
    assert FIXTURE["fixture_id"] == "planning.e01.personas.v1"
    assert FIXTURE["issue"] == "UAD-E01-WP02-T02"
    assert FIXTURE["parent_issue"] == "UAD-E01-WP02"
    assert FIXTURE["subtask_issue"] == "UAD-E01-WP02-T02-ST01"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["live_operations"] is False
    assert tuple(FIXTURE["collections"]) == PARENT_CONTRACT_MOD.EXPECTED_COLLECTIONS

    top_pre = FIXTURE["preconditions"]
    assert top_pre["offline_replay_only"] is True
    assert top_pre["live_operations"] is False
    assert top_pre["credentials_committed"] is False
    assert top_pre["device_or_user_telemetry"] is False
    assert top_pre["compute_opt_in_required_separately"] is True
    assert top_pre["tenant_isolation_enforced"] is True
    declared_denials = set(top_pre["unsupported_platforms_or_permissions"])

    assert len(NEGATIVE_CASES) == 5
    assert len(BOUNDARY_CASES) == 4
    assert len(NEGATIVE_AND_BOUNDARY_CASES) == 9
    assert len(CASES) == len(CASES_BY_ID) == 13

    for case in NEGATIVE_AND_BOUNDARY_CASES:
        case_id = case["case_id"]
        inp = case["input"]
        preconditions = inp["preconditions"]
        expected = case["expected"]
        observed = case["observed"]

        assert preconditions["offline_replay_only"] is True, case_id
        assert preconditions["live_operations"] is False, case_id
        assert preconditions["compute_opt_in"] is False, case_id
        assert preconditions["auth_mode"] == "synthetic_in_memory_example", case_id
        assert inp["target_collection"] == "user_data", case_id

        # Expected and observed are recorded as distinct blocks with distinct schemas.
        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert "mutation_permitted" in expected, case_id
        assert "allowed_collections" in expected, case_id
        assert expected["unsupported_or_denied_permissions"], case_id
        assert set(expected["unsupported_or_denied_permissions"]) <= declared_denials, case_id

        assert "mutation_executed" in observed, case_id
        assert "live_operations_executed" in observed, case_id
        assert observed["live_operations_executed"] is False, case_id
        assert observed["live_pass"] is False, case_id
        assert observed["status_note"] == STATUS_NOTE, case_id


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_CASES],
)
def test_replay_negative_and_boundary_case_matches_expected_and_observed(
    case: dict[str, Any],
) -> None:
    """Every negative/boundary case replays deterministically and matches expected and observed."""
    case_id = case["case_id"]
    expected = case["expected"]
    observed = case["observed"]

    replayed = _replay_offline(case)

    # Separate parity check against expected outcome block.
    assert replayed["disposition"] == expected["disposition"] == "refused", case_id
    assert replayed["reason"] == expected["reason"], case_id
    assert expected["tenant_observations_visible"] is False, case_id
    assert expected["own_observations_visible"] is False, case_id
    assert expected["mutation_permitted"] is False, case_id
    assert expected["unsupported_or_denied_permissions"], case_id

    # Separate parity check against recorded observed outcome block.
    assert replayed["disposition"] == observed["disposition"] == "refused", case_id
    assert replayed["reason"] == observed["reason"], case_id
    assert observed["tenant_observations_visible"] is False, case_id
    assert observed["own_observations_visible"] is False, case_id
    assert observed["mutation_executed"] is False, case_id
    assert observed["live_operations_executed"] is False, case_id
    assert observed["live_pass"] is False, case_id
    assert observed["status_note"] == STATUS_NOTE, case_id


@pytest.mark.parametrize("persona", ("non-member", "catalog-curator"))
def test_non_member_and_curator_cannot_view_tenant_observations(persona: str) -> None:
    """Non-member and catalog-curator fixtures never view tenant or own observations."""
    entry = PERSONAS_BY_NAME[persona]
    assert entry["can_view_tenant_observations"] is False
    assert entry["can_mutate_observations"] is False
    assert entry["observation_scope"] == "none"
    assert "user_data" not in entry["allowed_collections"]

    if persona == "non-member":
        assert entry["allowed_collections"] == []
        case_ids = (
            "per-05-non-member-denied-tenant-observations",
            "per-10-non-member-denied-own-observation-boundary",
        )
        expected_perm = ["non_member_any_observation_scope"]
    else:
        assert entry["allowed_collections"] == ["hardware_catalog", "software_catalog"]
        case_ids = (
            "per-06-catalog-curator-denied-tenant-observations",
            "per-11-catalog-curator-denied-own-observation-boundary",
        )
        expected_perm = ["catalog_curator_tenant_observations"]

    for case_id in case_ids:
        case = CASES_BY_ID[case_id]
        replayed = _replay_offline(case)
        assert replayed == {"disposition": "refused", "reason": "tenant_observation_denied"}
        assert case["expected"]["unsupported_or_denied_permissions"] == expected_perm
        assert case["observed"]["live_pass"] is False

    for scope in ("own", "other", "tenant", "none", ""):
        res = PERSONAS_MOD.can_view_tenant_observations(persona, scope)
        assert res == {"disposition": "refused", "reason": "tenant_observation_denied"}, (
            persona,
            scope,
        )


def test_owner_admin_auditor_and_unknown_persona_boundaries() -> None:
    """Verify cross-user, cross-tenant, auditor mutation, and unknown-persona boundaries."""
    # Device owner: other-user and tenant-wide fleet scopes both refuse with cross_user_denied.
    for case_id in (
        "per-07-device-owner-denied-other-user-observation",
        "per-12-device-owner-denied-tenant-fleet-scope-boundary",
    ):
        case = CASES_BY_ID[case_id]
        replayed = _replay_offline(case)
        assert replayed == {"disposition": "refused", "reason": "cross_user_denied"}, case_id
        assert case["expected"]["unsupported_or_denied_permissions"] == [
            "device_owner_cross_user_or_fleet_scope"
        ]
    assert PERSONAS_MOD.can_view_tenant_observations("device-owner", "own") == {
        "disposition": "accepted",
        "reason": "ok",
    }

    # Fleet admin: cross-tenant read refuses with cross_tenant_denied.
    per08 = CASES_BY_ID["per-08-fleet-admin-denied-cross-tenant-read"]
    assert per08["input"]["synthetic_tenant_ref"] != per08["input"]["target_tenant_ref"]
    assert _replay_offline(per08) == {
        "disposition": "refused",
        "reason": "cross_tenant_denied",
    }
    assert per08["expected"]["unsupported_or_denied_permissions"] == [
        "fleet_admin_cross_tenant_read"
    ]

    # Auditor: tenant visibility is accepted for read-only audit, but mutation is refused.
    per09 = CASES_BY_ID["per-09-auditor-denied-observation-mutation"]
    assert per09["input"]["visibility_gate_applicable"] is False
    assert PERSONAS_MOD.can_view_tenant_observations("auditor", "tenant") == {
        "disposition": "accepted",
        "reason": "ok",
    }
    assert _replay_offline(per09) == {
        "disposition": "refused",
        "reason": "read_only_audit_no_mutation",
    }
    assert per09["expected"]["unsupported_or_denied_permissions"] == [
        "auditor_observation_mutation"
    ]
    assert per09["observed"]["mutation_executed"] is False

    # Unknown persona placeholder: fails closed with unknown_persona.
    per13 = CASES_BY_ID["per-13-unknown-persona-refused-boundary"]
    assert per13["input"]["persona"] not in PERSONAS_BY_NAME
    assert _replay_offline(per13) == {
        "disposition": "refused",
        "reason": "unknown_persona",
    }
    assert per13["expected"]["allowed_collections"] == []
    assert per13["expected"]["unsupported_or_denied_permissions"] == [
        "unknown_persona_access"
    ]


def test_personas_doc_and_fixture_offline_safety_invariants() -> None:
    """personas.md and personas.json preserve gate rules with zero secrets or telemetry."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in PARENT_CONTRACT_MOD.FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern

    leaked_keys = (
        set(PARENT_CONTRACT_MOD._walk_keys(FIXTURE))
        & PARENT_CONTRACT_MOD.FORBIDDEN_SECRET_AND_TELEMETRY_KEYS
    )
    assert not leaked_keys, f"forbidden keys in fixture: {sorted(leaked_keys)}"

    doc = PERSONAS_DOC_PATH.read_text(encoding="utf-8")
    for marker in (
        "Non-members hold no visibility",
        "tenant_observation_denied",
        "no cross-tenant reads",
        "no mutation",
        "no other user's observations",
        "curate software_catalog and hardware_catalog",
    ):
        assert marker in doc, marker
