"""Tests for the overall architecture contract (UAD-E02-WP01-T01).

Standard library only; compatible with Python 3.12+. pytest-style plain
functions; no pytest imports (repo convention). The module under test lives in
a hyphenated directory and imports the merged sibling three-collection
contract flat, so both directories are inserted into sys.path before import.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "docs" / "architecture" / "three-collections.md").is_file(), "repo root resolution is off"

SIBLING_DIR = MODULE_DIR.parent / "three-collection-architecture"
for entry in (str(MODULE_DIR), str(SIBLING_DIR)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from overall_architecture import (  # noqa: E402
    apply,
    load_contract,
    run_fixture,
    validate_cross_plane_foreign_keys,
    validate_plane_rules,
)

CONTRACT = load_contract()
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e02" / "overall-architecture.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_replay_expectations() -> None:
    failures = run_fixture(FIXTURE_PATH)
    assert not failures, "\n".join(failures)


def test_contract_structural_invariants() -> None:
    planes = CONTRACT["control_planes"]
    assert planes["passive_discovery"]["remote_command_channel"] == "forbidden"
    assert planes["passive_discovery"]["inbound_control_commands"] == "rejected"
    assert planes["passive_discovery"]["workload_execution_permitted"] is False
    assert planes["volunteer_workload"]["requires_explicit_opt_in"] is True
    assert planes["volunteer_workload"]["shared_credentials_with_passive"] is False
    assert planes["volunteer_workload"]["shared_entrypoint_with_passive"] is False
    collections = CONTRACT["collections"]
    assert set(collections) == {"user_data", "hardware_catalog", "software_catalog"}
    assert collections["hardware_catalog"]["allows_unit_identifiers"] is False
    assert collections["software_catalog"]["allows_unit_identifiers"] is False
    boundary_ids = [b["boundary_id"] for b in CONTRACT["trust_boundaries"]]
    assert boundary_ids == ["tb.collector", "tb.queue_ingest", "tb.resolution", "tb.storage", "tb.serving"]
    domains = {f["domain"] for f in CONTRACT["failure_ownership"]}
    assert domains == {"agent", "service", "catalog"}


def test_threat_model_cases_are_covered() -> None:
    case_ids = {c["case_id"] for c in CONTRACT["threat_model_cases"]}
    assert case_ids == {"TM-OFFLINE-HOST-01", "TM-UNTRUSTED-SOURCE-01", "TM-NO-IMPLICIT-CMD-01"}
    fixture_cases = {
        c["input"].get("case_id")
        for c in FIXTURE["cases"]
        if c["input"].get("operation") == "validate_threat_case"
    }
    assert case_ids <= fixture_cases


def test_passive_plane_rejects_every_compute_directive() -> None:
    directives = (
        "workload_attach", "workload_start", "benchmark_start", "run_benchmarks",
        "shell_command", "set_gpu_mode", "project_attach",
    )
    base = {
        "record_id": "passive-directive-probe",
        "control_plane": "plane.passive_discovery",
        "inbound_control_commands": "rejected",
        "remote_command_channel": "forbidden",
        "workload_execution_permitted": False,
        "write_actions_permitted": False,
    }
    for directive in directives:
        result = validate_plane_rules([{**base, directive: True}])
        assert "implicit_command_channel" in {v.code for v in result}, directive


def test_cross_plane_fk_prohibition_scenarios() -> None:
    passive_ref = validate_cross_plane_foreign_keys([
        {"record_id": "p-1", "control_plane": "plane.passive_discovery",
         "references": [{"from_field": "attach_id", "to_id": "w-1"}]},
        {"record_id": "w-1", "control_plane": "plane.volunteer_workload"},
    ])
    assert {v.code for v in passive_ref} == {"cross_plane_foreign_key"}

    workload_ref = validate_cross_plane_foreign_keys([
        {"record_id": "w-2", "control_plane": "plane.volunteer_workload",
         "references": [{"from_field": "collector_id", "to_id": "p-2"}]},
        {"record_id": "p-2", "control_plane": "plane.passive_discovery"},
    ])
    assert {v.code for v in workload_ref} == {"cross_plane_foreign_key"}

    dangling = validate_cross_plane_foreign_keys([
        {"record_id": "w-3", "control_plane": "plane.volunteer_workload",
         "references": [{"from_field": "consent_id", "to_id": "missing-1"}]},
    ])
    assert {v.code for v in dangling} == {"dangling_plane_reference"}


def test_unknown_operation_refused() -> None:
    result = apply({"operation": "start_compute"})
    assert result["disposition"] == "refused"
    assert "unknown_operation" in result["violations"]
