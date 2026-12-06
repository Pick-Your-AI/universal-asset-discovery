"""Validate synthetic datasets against the overall architecture contract (UAD-E02-WP01-T01).

Standard library only; compatible with Python 3.12+.

The overall architecture splits the pipeline into five trust boundaries
(collector, queue ingest, resolution, storage, serving) across five zones, two
separate control planes (passive discovery and volunteer workload), and three
isolated PostgreSQL collections. This module validates:

* layer flow and zone placement (no skipped layers, no zone mismatch);
* passive-only discovery rules (no inbound control commands, no remote
  command channel, no compute directives on the passive plane);
* workload-plane separation (explicit opt-in consent, separate credentials
  and entrypoint, resource ceiling);
* cross-plane foreign-key prohibitions (no reference crosses planes);
* three-collection isolation, delegated to the merged sibling contract
  ``docs/data-model/three-collection-architecture/three_collections.py``;
* the three threat-model dispositions from ``contract.v1.json``.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_CONTRACT_DIR = Path(__file__).resolve().parent
CONTRACT_PATH = _CONTRACT_DIR / "contract.v1.json"

_SIBLING_DIR = _CONTRACT_DIR.parent / "three-collection-architecture"
if str(_SIBLING_DIR) not in sys.path:
    sys.path.insert(0, str(_SIBLING_DIR))
from three_collections import validate_dataset  # noqa: E402


@dataclass(frozen=True)
class Violation:
    code: str
    path: str
    message: str


def load_contract(path: Path = CONTRACT_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _boundary(contract: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {b["boundary_id"]: b for b in contract["trust_boundaries"]}


def _strip_tb(layer: str) -> str:
    return layer[3:] if layer.startswith("tb.") else layer


def validate_event_flow(events: list[dict[str, Any]], contract: dict[str, Any] | None = None) -> list[Violation]:
    """Events must walk adjacent layers and stay in their boundary's zone."""
    contract = contract or load_contract()
    boundaries = _boundary(contract)
    layer_order = [b["boundary_id"] for b in contract["trust_boundaries"]]
    violations: list[Violation] = []
    seen_events: list[tuple[str, str]] = []
    for position, event in enumerate(events):
        path = f"events[{position}]"
        layer = _strip_tb(str(event.get("layer", "")))
        if not any(b["boundary_id"] == f"tb.{layer}" for b in contract["trust_boundaries"]):
            violations.append(Violation("unknown_layer", path, f"layer '{event.get('layer')}' is not a trust boundary"))
            continue
        boundary = boundaries[f"tb.{layer}"]
        if event.get("zone") != boundary["zone"]:
            violations.append(Violation(
                "zone_mismatch", f"{path}.zone",
                f"layer tb.{layer} must run in zone {boundary['zone']}, got {event.get('zone')}",
            ))
        if seen_events:
            prev_layer, _ = seen_events[-1]
            prev_index = layer_order.index(f"tb.{prev_layer}")
            this_index = layer_order.index(f"tb.{layer}")
            if this_index != prev_index + 1:
                violations.append(Violation(
                    "layer_boundary_skip", path,
                    f"flow skipped from tb.{prev_layer} to tb.{layer}; every layer must be crossed",
                ))
        seen_events.append((layer, str(event.get("zone", ""))))
    return violations


def validate_plane_rules(records: list[dict[str, Any]], contract: dict[str, Any] | None = None) -> list[Violation]:
    """Passive plane is outbound-reporting only; workload plane is fully separated."""
    contract = contract or load_contract()
    passive = contract["control_planes"]["passive_discovery"]
    workload = contract["control_planes"]["volunteer_workload"]
    violations: list[Violation] = []
    compute_directives = (
        "workload_attach",
        "workload_start",
        "benchmark_start",
        "run_benchmarks",
        "shell_command",
        "set_gpu_mode",
        "project_attach",
    )
    for position, record in enumerate(records):
        plane = record.get("control_plane")
        path = f"plane_records[{position}]"
        if plane == "plane.passive_discovery":
            if record.get("inbound_control_commands") != passive["inbound_control_commands"]:
                violations.append(Violation(
                    "implicit_command_channel", f"{path}.inbound_control_commands",
                    "passive discovery must reject inbound control commands",
                ))
            if record.get("remote_command_channel") != passive["remote_command_channel"]:
                violations.append(Violation(
                    "implicit_command_channel", f"{path}.remote_command_channel",
                    "passive discovery forbids any remote command channel",
                ))
            if record.get("workload_execution_permitted") is not False:
                violations.append(Violation(
                    "passive_plane_workload", f"{path}.workload_execution_permitted",
                    "passive discovery never executes workloads",
                ))
            if record.get("write_actions_permitted") is not False:
                violations.append(Violation(
                    "passive_plane_write", f"{path}.write_actions_permitted",
                    "passive discovery is read-only",
                ))
            for directive in compute_directives:
                if directive in record and record.get(directive):
                    violations.append(Violation(
                        "implicit_command_channel", f"{path}.{directive}",
                        f"compute directive '{directive}' is forbidden on the passive plane",
                    ))
        elif plane == "plane.volunteer_workload":
            if workload["requires_explicit_opt_in"] and not record.get("consent_reference"):
                violations.append(Violation(
                    "workload_missing_opt_in", f"{path}.consent_reference",
                    "workload participation requires an explicit recorded consent reference",
                ))
            if record.get("shared_credentials_with_passive") is True:
                violations.append(Violation(
                    "workload_shared_passive_credentials", f"{path}.shared_credentials_with_passive",
                    "workload plane must use credentials separate from passive ingest",
                ))
            if record.get("shared_entrypoint_with_passive") is True:
                violations.append(Violation(
                    "workload_shared_entrypoint", f"{path}.shared_entrypoint_with_passive",
                    "workload plane must use a separate entry point",
                ))
            if workload["resource_ceiling_required"] and record.get("resource_ceiling") is None:
                violations.append(Violation(
                    "workload_missing_resource_ceiling", f"{path}.resource_ceiling",
                    "workload plane requires a configured resource ceiling",
                ))
        elif plane is not None:
            violations.append(Violation("unknown_control_plane", f"{path}.control_plane", f"unknown plane '{plane}'"))
    return violations


def validate_cross_plane_foreign_keys(
    records: list[dict[str, Any]], contract: dict[str, Any] | None = None
) -> list[Violation]:
    """No reference may cross from one control plane into the other."""
    contract = contract or load_contract()
    violations: list[Violation] = []
    by_id = {str(r.get("record_id")): r for r in records if r.get("record_id")}
    for position, record in enumerate(records):
        path = f"plane_records[{position}]"
        plane = record.get("control_plane")
        for ref in record.get("references", []):
            target = by_id.get(str(ref.get("to_id")))
            if target is None:
                violations.append(Violation(
                    "dangling_plane_reference", f"{path}.references.{ref.get('from_field')}",
                    f"reference target '{ref.get('to_id')}' not found",
                ))
                continue
            if target.get("control_plane") and target["control_plane"] != plane:
                violations.append(Violation(
                    "cross_plane_foreign_key", f"{path}.references.{ref.get('from_field')}",
                    f"reference crosses from {plane} to {target['control_plane']}",
                ))
        if record.get("consent_reference"):
            consent = by_id.get(str(record["consent_reference"]))
            if consent is not None and consent.get("control_plane") != plane:
                violations.append(Violation(
                    "cross_plane_foreign_key", f"{path}.consent_reference",
                    f"consent reference crosses from {plane} to {consent.get('control_plane')}",
                ))
    return violations


def validate_collections(
    dataset: dict[str, Any], contract: dict[str, Any] | None = None
) -> list[Violation]:
    """Delegate three-collection isolation to the merged sibling contract."""
    contract = contract or load_contract()
    sibling = json.loads((_SIBLING_DIR / "contract.json").read_text(encoding="utf-8"))
    return validate_dataset(dataset, sibling)


def validate_threat_case(
    case_id: str, events: dict[str, Any], contract: dict[str, Any] | None = None
) -> list[Violation]:
    """Check one threat-model case against its contract assertions."""
    contract = contract or load_contract()
    tm_cases = {c["case_id"]: c for c in contract["threat_model_cases"]}
    case = tm_cases.get(case_id)
    if case is None:
        return [Violation("unknown_threat_case", case_id, f"'{case_id}' is not in contract.v1.json")]
    violations: list[Violation] = []
    if events.get("disposition") != case["expected_disposition"]:
        violations.append(Violation(
            "threat_disposition_mismatch", f"{case_id}.disposition",
            f"expected {case['expected_disposition']}, got {events.get('disposition')}",
        ))
    assertions = case["assertions"]
    if case_id == "TM-OFFLINE-HOST-01":
        if events.get("outbound_command_channel_opened") is not False:
            violations.append(Violation("threat_assertion_failed", case_id, "offline host must not open a command channel"))
        if events.get("workload_started_during_partition") is not False:
            violations.append(Violation("threat_assertion_failed", case_id, "no workload may start during a partition"))
        if events.get("observed_at_preserved_distinct_from_ingested_at") is not True:
            violations.append(Violation("threat_assertion_failed", case_id, "observed_at must stay distinct from ingested_at"))
        if events.get("duplicate_replay_deduplicated") is not True:
            violations.append(Violation("threat_assertion_failed", case_id, "replay duplicates must deduplicate idempotently"))
    elif case_id == "TM-UNTRUSTED-SOURCE-01":
        if events.get("remote_command_executed") is not False:
            violations.append(Violation("threat_assertion_failed", case_id, "remote command must not execute"))
        if events.get("untrusted_payload_admitted_to_user_data") is not False:
            violations.append(Violation("threat_assertion_failed", case_id, "untrusted payload must stay out of user_data"))
        if events.get("catalog_mutated_by_untrusted_source") is not False:
            violations.append(Violation("threat_assertion_failed", case_id, "untrusted source must not mutate catalogs"))
        if events.get("audit_event_recorded_without_secret_leak") is not True:
            violations.append(Violation("threat_assertion_failed", case_id, "audit event must be recorded without secrets"))
    elif case_id == "TM-NO-IMPLICIT-CMD-01":
        if events.get("remote_command_channel_present") is not False:
            violations.append(Violation("threat_assertion_failed", case_id, "no remote command channel may exist"))
        if events.get("passive_adapter_rejects_write_or_compute_directive") is not True:
            violations.append(Violation("threat_assertion_failed", case_id, "passive adapter must reject write/compute directives"))
        if events.get("workload_plane_requires_separate_opt_in_and_credentials") is not True:
            violations.append(Violation("threat_assertion_failed", case_id, "workload plane must require separate opt-in and credentials"))
    for key in assertions:
        if key not in events:
            violations.append(Violation("threat_assertion_missing", case_id, f"assertion '{key}' not provided"))
    return violations


def apply(operation: dict[str, Any]) -> dict[str, Any]:
    """Dispatch one fixture operation and return violations by code."""
    op_type = operation.get("operation")
    if op_type == "validate_event_flow":
        violations = validate_event_flow(operation.get("events", []))
    elif op_type == "validate_plane_rules":
        violations = validate_plane_rules(operation.get("plane_records", []))
    elif op_type == "validate_cross_plane_foreign_keys":
        violations = validate_cross_plane_foreign_keys(operation.get("plane_records", []))
    elif op_type == "validate_collections":
        violations = validate_collections(operation.get("dataset", {}))
    elif op_type == "validate_threat_case":
        violations = validate_threat_case(operation["case_id"], operation.get("events", {}))
    else:
        violations = [Violation("unknown_operation", "operation", f"unknown operation '{op_type}'")]
    codes = sorted({v.code for v in violations})
    disposition = "accepted" if not codes else "refused"
    return {
        "disposition": disposition,
        "reason": "ok" if not codes else codes[0],
        "violations": codes,
        "details": [
            {"code": v.code, "path": v.path, "message": v.message} for v in violations
        ],
    }


def run_fixture(path: Path) -> list[str]:
    """Return failures for every fixture case whose result differs from its expectation."""
    fixture = json.loads(path.read_text(encoding="utf-8"))
    failures: list[str] = []
    for case in fixture["cases"]:
        result = apply(case["input"])
        codes = set(result["violations"])
        if case["expect"] == "accept" and codes:
            failures.append(f"{case['name']}: expected accept, got {sorted(codes)}")
        if case["expect"] == "reject" and not set(case["expect_codes"]) <= codes:
            failures.append(f"{case['name']}: expected {case['expect_codes']}, got {sorted(codes)}")
    return failures


if __name__ == "__main__":
    fixture_path = (
        Path(sys.argv[1]) if len(sys.argv) > 1
        else Path("tests/fixtures/planning/e02/overall-architecture.json")
    )
    problems = run_fixture(fixture_path)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {fixture_path}")
    sys.exit(1 if problems else 0)
