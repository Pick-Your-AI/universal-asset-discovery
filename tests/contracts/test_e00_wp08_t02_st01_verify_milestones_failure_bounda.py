"""Negative and boundary contract replay tests for milestones (UAD-E00-WP08-T02-ST01, #200).

Replays every negative and boundary case in
``tests/fixtures/planning/e00/milestones.json`` against the real parent T01
milestone contract module (``docs/planning/e00/test_e00_milestones.py``) and
parent T02 contract module (``tests/contracts/test_e00_wp08_t02_milestones.py``).

Verifies:
- Separate recording of fixture ``input``, ``expected``, and ``observed`` outcomes.
- Explicit synthetic/offline posture (``synthetic_only=True``, ``live_pass=False``),
  identifying unsupported platforms (``not_run``) and missing permissions
  (``blocked_without_opt_in``) without claiming a live pass.
- Gate refusal when P2 is requested without accepted passive P1 evidence
  (``gate_passive_p1_evidence_missing``), even when unrelated exits are present.
- Gate refusal when phase keys or required milestone/evidence fields are missing
  (``missing_phase_key``).
- Sequential P1 -> P4 exit-evidence gate boundaries
  (``gate_p2_exit_evidence_missing``, ``gate_p3_exit_evidence_missing``).
- Three-collections isolation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), passive-only defaults, unset dates, no issue
  assignments, and zero credentials or real telemetry.

Standard library only (Python 3.12+) + pytest; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "milestones.json"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_milestones.py"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "milestones.md"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e00_wp08_t02_milestones.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e00_wp08_t02_st01_parent_t01_milestones"
T02_SYS_MODULE_KEY = "uad_e00_wp08_t02_st01_parent_t02_milestones"

POSITIVE_CASE_IDS = (
    "MS-01-POS-P1-BASELINE-OPENS",
    "MS-02-POS-P2-OPENS-WITH-ACCEPTED-PASSIVE-P1",
    "MS-03-POS-P3-OPENS-WITH-P1-P2-EXITS",
    "MS-04-POS-P4-OPENS-WITH-ALL-EARLIER-EXITS",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "MS-05-NEG-P2-REJECTED-WITHOUT-ACCEPTED-PASSIVE-P1",
    "MS-06-NEG-P2-REJECTED-WITH-NON-P1-EXIT-ONLY",
    "MS-07-NEG-MISSING-TARGET-PHASE-KEY",
    "MS-08-NEG-MISSING-EARLIER-PHASE-KEY-IN-CHAIN",
    "MS-09-NEG-EMPTY-MILESTONE-FIELDS-REJECTED",
    "MS-10-NEG-P4-REJECTED-WITHOUT-P3-EXIT",
    "MS-11-BND-P3-REJECTED-WHEN-ONLY-P1-ACCEPTED",
    "MS-12-BND-EMPTY-EARLIER-EXIT-EVIDENCE",
    "MS-13-BND-UNSUPPORTED-PLATFORMS-AND-PERMISSIONS-NOT-LIVE-PASS",
)


def _load_module(module_key: str, module_path: Path) -> Any:
    """Load target module using a unique sys.modules key before exec_module."""
    assert module_key.startswith("uad_e00_wp08_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, module_path)
    assert spec is not None and spec.loader is not None, f"cannot load module at {module_path}"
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


def _build_t01_registry(fixture: dict[str, Any], case_input: dict[str, Any]) -> Any:
    """Build a MilestoneRegistry directly via PARENT_T01 types from case input."""
    omit = set(case_input.get("omit_phases", ()))
    overrides = case_input.get("row_overrides", {})
    rows = []
    for raw_row in fixture["baseline_rows"]:
        phase = raw_row["phase"]
        if phase in omit:
            continue
        merged = {**raw_row, **overrides.get(phase, {})}
        rows.append(
            PARENT_T01.MilestoneRow(
                phase=merged["phase"],
                milestone_key=merged["milestone_key"],
                scope=merged["scope"],
                entry_evidence=merged["entry_evidence"],
                exit_evidence=merged["exit_evidence"],
                dates=merged["dates"],
            )
        )
    return PARENT_T01.MilestoneRegistry(
        rows=rows,
        accepted_exits=set(case_input.get("accepted_exits", ())),
    )


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one negative or boundary case and separate input, expected, and observed."""
    case_input = copy.deepcopy(case["input"])
    t01_registry = _build_t01_registry(fixture, case_input)
    t02_registry = PARENT_T02._build_registry(case_input)

    before_t01_rows = copy.deepcopy(t01_registry.rows)
    before_t01_exits = set(t01_registry.accepted_exits)

    replayed_gate_t01 = t01_registry.open_gate(case_input["target_phase"])
    replayed_gate_t02 = t02_registry.open_gate(case_input["target_phase"])
    assert replayed_gate_t01 == replayed_gate_t02

    state_unchanged = (
        t01_registry.rows == before_t01_rows
        and t01_registry.accepted_exits == before_t01_exits
    )

    observed_record: dict[str, Any] = {
        "fixture_observed": copy.deepcopy(case["observed"]),
        "replayed_gate": replayed_gate_t01,
    }
    if "unsupported_platforms" in case_input or "missing_permissions" in case_input:
        unsupported_platforms = list(case_input.get("unsupported_platforms", ()))
        missing_permissions = list(case_input.get("missing_permissions", ()))
        compute_opt_in = bool(case_input.get("compute_opt_in", False))
        observed_record["boundary_flags"] = {
            "live_pass_claimed": False,
            "unsupported_platforms_status": "not_run" if unsupported_platforms else "none",
            "missing_permissions_status": (
                "blocked_without_opt_in"
                if (missing_permissions and not compute_opt_in)
                else "none"
            ),
        }

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(fixture["contains_live_operations"]),
        "input": case_input,
        "expected": copy.deepcopy(case["expected"]),
        "observed": observed_record,
        "state_unchanged": state_unchanged,
    }


def test_parent_modules_registered_under_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e00_wp08_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e00_wp08_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "PHASE_ORDER",
        "PHASE_SCOPE_NEEDLES",
        "MilestoneRow",
        "MilestoneRegistry",
        "parse_manifest",
        "load_registry",
    ):
        assert hasattr(PARENT_T01, attr), f"missing parent T01 attribute: {attr}"
    assert hasattr(PARENT_T02, "_build_registry")


def test_fixture_synthetic_boundaries_and_architectural_constraints() -> None:
    assert FIXTURE_PATH.is_file()
    fixture = _load_fixture()

    assert fixture["fixture_id"] == "milestones.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E00-WP08-T02"
    assert fixture["issue"] == 165
    assert fixture["parent_issue"] == 51
    assert fixture["parent_contract"] == "docs/planning/e00/milestones.md"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["passive_discovery_only"] is True
    assert fixture["compute_opt_in_default"] is False
    assert fixture["collection_isolation"] == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
    }

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
    assert not re.search(r"20\d{2}-\d{2}-\d{2}", raw)

    for row in fixture["baseline_rows"]:
        assert row["dates"] == "unset"
        for field_name in ("milestone_key", "scope", "entry_evidence", "exit_evidence", "dates"):
            assert not re.search(r"#\d+", row[field_name]), f"{row['phase']}.{field_name} has issue ref"


def test_negative_and_boundary_cases_record_separate_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(POSITIVE_CASE_IDS) | set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)
    assert len(cases) == len(POSITIVE_CASE_IDS) + len(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    neg_or_boundary_ids = [
        case["case_id"]
        for case in fixture["cases"]
        if case["kind"] in {"negative", "boundary"}
    ]
    assert neg_or_boundary_ids == list(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["kind"] in {"negative", "boundary"}, case_id
        assert isinstance(case.get("input"), dict) and case["input"], case_id
        assert isinstance(case.get("expected"), dict) and case["expected"], case_id
        assert isinstance(case.get("observed"), dict) and case["observed"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["input"]["live_operations"] is False, case_id
        assert case["observed"]["status"] != "live_pass", case_id
        if case["expected"]["disposition"] == "refused":
            assert case["observed"]["status"] == "expected_fail_refused", case_id
        else:
            assert case["observed"]["status"] == "synthetic_offline_boundary_only", case_id


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _replay_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["state_unchanged"] is True
    assert record["expected"] is not record["observed"]
    assert record["input"] == case["input"]
    assert record["expected"] == case["expected"]

    replayed_gate = record["observed"]["replayed_gate"]
    fixture_observed = record["observed"]["fixture_observed"]
    expected = record["expected"]

    assert replayed_gate["disposition"] == expected["disposition"] == fixture_observed["disposition"]
    assert replayed_gate["reason"] == expected["reason"] == fixture_observed["reason"]
    if "phase" in expected:
        assert replayed_gate.get("phase") == expected["phase"] == fixture_observed.get("phase")
    assert fixture_observed["status"] != "live_pass"

    if "boundary_flags" in record["observed"]:
        flags = record["observed"]["boundary_flags"]
        assert flags["live_pass_claimed"] is False
        assert expected["live_pass_claimed"] is False
        assert fixture_observed["live_pass_claimed"] is False
        assert flags["unsupported_platforms_status"] == expected["unsupported_platforms_status"] == fixture_observed["unsupported_platforms_status"] == "not_run"
        assert flags["missing_permissions_status"] == expected["missing_permissions_status"] == fixture_observed["missing_permissions_status"] == "blocked_without_opt_in"
        assert record["input"]["passive_discovery_only"] is True
        assert record["input"]["compute_opt_in"] is False

    # Mutating a copy of observed must never alter expected.
    observed_copy = copy.deepcopy(record["observed"])
    observed_copy["replayed_gate"]["disposition"] = "mutated"
    assert record["expected"] == case["expected"]


def test_p2_gate_rejects_without_accepted_passive_p1_evidence() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    for case_id in (
        "MS-05-NEG-P2-REJECTED-WITHOUT-ACCEPTED-PASSIVE-P1",
        "MS-06-NEG-P2-REJECTED-WITH-NON-P1-EXIT-ONLY",
    ):
        record = _replay_case(fixture, cases[case_id])
        assert record["live_pass"] is False
        assert record["synthetic_only"] is True
        assert record["input"]["passive_p1_evidence_accepted"] is False
        assert record["observed"]["replayed_gate"] == {
            "disposition": "refused",
            "reason": "gate_passive_p1_evidence_missing",
        }

    # Probe parent manifest directly with unrelated exits and without P1 exit.
    doc_registry = PARENT_T01.load_registry()
    assert doc_registry.open_gate("P2") == {
        "disposition": "refused",
        "reason": "gate_passive_p1_evidence_missing",
    }
    doc_registry.accepted_exits.update(
        {
            "fleet-osquery-adapters-accepted",
            "unified-model-accepted",
            "extended-collectors-accepted",
        }
    )
    assert doc_registry.open_gate("P2") == {
        "disposition": "refused",
        "reason": "gate_passive_p1_evidence_missing",
    }

    doc_registry.accepted_exits.add("passive-baseline-accepted")
    assert doc_registry.open_gate("P2") == {
        "disposition": "accepted",
        "reason": "ok",
        "phase": "P2",
    }


def test_missing_phase_keys_and_empty_required_fields_rejected() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    for case_id in (
        "MS-07-NEG-MISSING-TARGET-PHASE-KEY",
        "MS-08-NEG-MISSING-EARLIER-PHASE-KEY-IN-CHAIN",
        "MS-09-NEG-EMPTY-MILESTONE-FIELDS-REJECTED",
        "MS-12-BND-EMPTY-EARLIER-EXIT-EVIDENCE",
    ):
        record = _replay_case(fixture, cases[case_id])
        assert record["live_pass"] is False
        assert record["synthetic_only"] is True
        assert record["observed"]["replayed_gate"] == {
            "disposition": "refused",
            "reason": "missing_phase_key",
        }

    # Empty registry and unknown phase keys fail closed with missing_phase_key.
    empty_registry = PARENT_T01.MilestoneRegistry()
    for phase in (*PARENT_T01.PHASE_ORDER, "P99"):
        assert empty_registry.open_gate(phase) == {
            "disposition": "refused",
            "reason": "missing_phase_key",
        }

    # Missing prerequisite phase key across the chain always returns missing_phase_key.
    for omitted_phase, target_phase in (("P1", "P2"), ("P1", "P4"), ("P2", "P4"), ("P3", "P4")):
        registry = PARENT_T01.load_registry()
        registry.accepted_exits.update(
            {
                "passive-baseline-accepted",
                "fleet-osquery-adapters-accepted",
                "unified-model-accepted",
            }
        )
        registry.rows = [row for row in registry.rows if row.phase != omitted_phase]
        assert registry.open_gate(target_phase) == {
            "disposition": "refused",
            "reason": "missing_phase_key",
        }

    # Each individual required metadata/evidence field on target P2 rejects as missing_phase_key.
    for blank_field in ("milestone_key", "scope", "entry_evidence", "exit_evidence"):
        registry = PARENT_T01.load_registry()
        registry.accepted_exits.add("passive-baseline-accepted")
        p2_row = registry.by_phase("P2")
        assert p2_row is not None
        setattr(p2_row, blank_field, "")
        assert registry.open_gate("P2") == {
            "disposition": "refused",
            "reason": "missing_phase_key",
        }

    # Empty exit_evidence on any prerequisite phase rejects as missing_phase_key.
    for earlier_phase, target_phase in (("P1", "P2"), ("P2", "P3"), ("P3", "P4")):
        registry = PARENT_T01.load_registry()
        registry.accepted_exits.update(
            {
                "passive-baseline-accepted",
                "fleet-osquery-adapters-accepted",
                "unified-model-accepted",
            }
        )
        earlier_row = registry.by_phase(earlier_phase)
        assert earlier_row is not None
        earlier_row.exit_evidence = ""
        assert registry.open_gate(target_phase) == {
            "disposition": "refused",
            "reason": "missing_phase_key",
        }


def test_sequential_phase_exit_gating_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    p4_missing_p3 = _replay_case(fixture, cases["MS-10-NEG-P4-REJECTED-WITHOUT-P3-EXIT"])
    assert p4_missing_p3["observed"]["replayed_gate"] == {
        "disposition": "refused",
        "reason": "gate_p3_exit_evidence_missing",
    }

    p3_missing_p2 = _replay_case(fixture, cases["MS-11-BND-P3-REJECTED-WHEN-ONLY-P1-ACCEPTED"])
    assert p3_missing_p2["observed"]["replayed_gate"] == {
        "disposition": "refused",
        "reason": "gate_p2_exit_evidence_missing",
    }

    # P4 stops at the earliest unaccepted prerequisite exit in sequence (P1 -> P2 -> P3).
    registry = PARENT_T01.load_registry()
    assert registry.open_gate("P4") == {
        "disposition": "refused",
        "reason": "gate_p1_exit_evidence_missing",
    }
    registry.accepted_exits.add("passive-baseline-accepted")
    assert registry.open_gate("P4") == {
        "disposition": "refused",
        "reason": "gate_p2_exit_evidence_missing",
    }
    registry.accepted_exits.add("unified-model-accepted")
    assert registry.open_gate("P4") == {
        "disposition": "refused",
        "reason": "gate_p2_exit_evidence_missing",
    }
    registry.accepted_exits.add("fleet-osquery-adapters-accepted")
    assert registry.open_gate("P4") == {
        "disposition": "accepted",
        "reason": "ok",
        "phase": "P4",
    }


def test_unsupported_platforms_and_permissions_boundary_never_claims_live_pass() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["MS-13-BND-UNSUPPORTED-PLATFORMS-AND-PERMISSIONS-NOT-LIVE-PASS"]
    record = _replay_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"]["unsupported_platforms"] == [
        "synthetic-live-mdm-hardware-lab",
        "synthetic-unprivileged-kernel-extension",
    ]
    assert record["input"]["missing_permissions"] == [
        "live_project_write_not_granted",
        "compute_execution_opt_in_not_granted",
    ]
    assert record["input"]["passive_discovery_only"] is True
    assert record["input"]["compute_opt_in"] is False
    assert record["input"]["live_operations"] is False

    assert record["expected"]["live_pass_claimed"] is False
    assert record["expected"]["unsupported_platforms_status"] == "not_run"
    assert record["expected"]["missing_permissions_status"] == "blocked_without_opt_in"
    assert record["observed"]["fixture_observed"]["status"] == "synthetic_offline_boundary_only"
    assert record["observed"]["boundary_flags"] == {
        "live_pass_claimed": False,
        "unsupported_platforms_status": "not_run",
        "missing_permissions_status": "blocked_without_opt_in",
    }
    assert record["observed"]["replayed_gate"] == {
        "disposition": "accepted",
        "reason": "ok",
        "phase": "P4",
    }


def test_replay_determinism_and_doc_contract_alignment() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    first = [_replay_case(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second

    milestones_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    three_collections_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in milestones_doc
        assert schema_name in three_collections_doc

    for marker in (
        "gate_passive_p1_evidence_missing",
        "missing_phase_key",
        "BOINC/FAH",
        "Fleet/osquery",
        "unified model",
        "extended collectors",
        "unset",
    ):
        assert marker in milestones_doc, f"missing contract marker in milestones.md: {marker}"
