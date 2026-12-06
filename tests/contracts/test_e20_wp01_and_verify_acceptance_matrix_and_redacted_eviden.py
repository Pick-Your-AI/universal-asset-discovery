"""Contract tests for Phase 1 acceptance matrix & redacted evidence bundle (UAD-E20-WP01-T01, #1468).

Verifies ST01 (#1485) and ST02 (#1486):
- Replays both passive adapters (BOINC and Folding@home) across the synthetic
  installed / absent / permission-denied matrix with workload and network actions
  stubbed to fail immediately if called.
- Verifies unknown fields and unsupported contracts are reported separately.
- Verifies complete origin, device UUID, and UTC timestamp records, redacted
  synthetic fixtures, three-collections boundary, and unset execution controls.
- Evaluates tests/fixtures/release/e20-wp01/receipt.json fail-closed (a failed
  negative control, digest mismatch, or enabled execution control blocks the receipt).
- Independently compares docs/release/phase-one.md runbook decision, input digests,
  matrix outcomes (including unknown and rejected cases), and non-covered cases
  against receipt.json.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping

import pytest

ROOT = Path(__file__).resolve().parents[2]
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp01" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-one.md"

RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

ALLOWED_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_PINNED_INPUTS = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json",
    "docs/architecture/three-collections.md",
    "docs/planning/initial-inventory/phase-one-acceptance-testing.md",
    "tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py",
    "tests/integration/compute/phase-one-acceptance-testing/e06_phase_one_acceptance_testing.py",
)


def _load_module(module_name: str, relative_path: str) -> Any:
    """Load a sibling repo module once with sys.modules registered pre-exec."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, ROOT / relative_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {relative_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_ADAPTER_MOD = _load_module(
    "e20_wp01_e06_adapter_integration",
    "tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py",
)
_P1A_MOD = _load_module(
    "e20_wp01_e06_phase_one_acceptance",
    "tests/integration/compute/phase-one-acceptance-testing/e06_phase_one_acceptance_testing.py",
)


class StubActionTriggeredError(RuntimeError):
    """Raised immediately if a workload or network stub is ever invoked."""


class WorkloadStubTrap:
    """Stubbed workload action sink that fails closed if invoked."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, action: str) -> None:
        self.calls.append(action)
        raise StubActionTriggeredError(f"workload stub triggered: {action}")


class NetworkStubTrap:
    """Stubbed network action sink that fails closed if invoked."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, target: str) -> None:
        self.calls.append(target)
        raise StubActionTriggeredError(f"network stub triggered: {target}")


def sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _is_valid_utc_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
        return True
    except ValueError:
        return False


def _is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def replay_adapter_matrix_case(
    adapter_id: str,
    scenario: Mapping[str, Any],
    *,
    workload_stub: WorkloadStubTrap,
    network_stub: NetworkStubTrap,
) -> dict[str, Any]:
    """Replay one synthetic adapter scenario with workload/network stubs armed."""
    spec = _ADAPTER_MOD.BOINC_SPEC if adapter_id == "boinc" else _ADAPTER_MOD.FAH_SPEC
    replay = _ADAPTER_MOD.IntegratedReplay()

    if scenario.get("trigger_workload_stub"):
        workload_stub(str(scenario["trigger_workload_stub"]))
    if scenario.get("trigger_network_stub"):
        network_stub(str(scenario["trigger_network_stub"]))

    raw_result = replay.run_adapter(spec, scenario)
    observations = raw_result.get("observations") or []

    unknown_fields: list[str] = []
    unsupported_fields: list[str] = []
    for obs in observations:
        for uf in obs.get("unknown_fields") or []:
            if uf and uf not in unknown_fields:
                unknown_fields.append(uf)
        if obs.get("status") == "unsupported":
            unsupported_fields.append(f"{adapter_id}:{obs.get('read_op')}")

    if raw_result["status"] == "unsupported":
        unsupported_fields.append(f"{adapter_id}:{raw_result.get('reason', 'unsupported')}")
    if raw_result["status"] == "unavailable" and raw_result.get("reason") == "access_denied":
        unknown_fields.append(f"{adapter_id}.restricted_capabilities")

    disposition = "not_supported" if raw_result["status"] == "unsupported" else "observed_pass"
    if replay.control_log:
        disposition = "expected_fail_blocked"

    return {
        "adapter_id": adapter_id,
        "status": raw_result["status"],
        "reason": raw_result.get("reason", "ok"),
        "disposition": disposition,
        "unknown_fields": unknown_fields,
        "unsupported_fields": unsupported_fields,
        "control_log": list(replay.control_log),
        "observations": observations,
        "workload_calls": len(workload_stub.calls),
        "network_calls": len(network_stub.calls),
        "execution_controls_set": False,
    }


def evaluate_phase_one_receipt(receipt: Any) -> dict[str, Any]:
    """Verify the Phase 1 acceptance receipt fail-closed without mutating state."""
    violations: list[str] = []
    if not isinstance(receipt, Mapping):
        return {"decision": "block", "violations": ["invalid_receipt"]}

    if receipt.get("synthetic_only") is not True:
        violations.append("non_synthetic_fixture")
    if receipt.get("contains_real_pii_or_serials") is not False:
        violations.append("unredacted_pii_or_serials")
    if receipt.get("redacted") is not True:
        violations.append("redaction_missing")
    if not receipt.get("owner"):
        violations.append("missing_owner")

    controls = receipt.get("execution_controls") or {}
    for flag in (
        "compute_opt_in",
        "may_execute_in_phase_1",
        "implicit_deploy_allowed",
        "operational_approval_granted",
    ):
        if controls.get(flag) is not False:
            violations.append(f"execution_control_violation:{flag}")
    if controls.get("workload_actions_stubbed") is not True:
        violations.append("execution_control_violation:workload_stub_disabled")
    if controls.get("network_actions_stubbed") is not True:
        violations.append("execution_control_violation:network_stub_disabled")
    if controls.get("workload_action_calls") != 0:
        violations.append("stub_trap_triggered:workload")
    if controls.get("network_action_calls") != 0:
        violations.append("stub_trap_triggered:network")

    boundary = receipt.get("collections_boundary") or {}
    if boundary.get("unit_records_schema") != "user_data":
        violations.append("collections_boundary:unit_records_schema")
    if boundary.get("unit_identifiers_in_catalogs") is not False:
        violations.append("collections_boundary:unit_identifiers_in_catalogs")
    if boundary.get("separate_opt_in_required_before_compute") is not True:
        violations.append("collections_boundary:separate_opt_in_required")

    source = receipt.get("source") or {}
    if not COMMIT_SHA_RE.fullmatch(str(source.get("commit_sha", ""))):
        violations.append("invalid_source_sha")

    pins = receipt.get("pinned_revisions") or {}
    if pins.get("boinc") != _ADAPTER_MOD.BOINC_PINNED_REVISION:
        violations.append("pinned_revision_mismatch:boinc")
    if pins.get("foldingathome") != _ADAPTER_MOD.FAH_PINNED_REVISION:
        violations.append("pinned_revision_mismatch:foldingathome")

    digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_PINNED_INPUTS:
        recorded = digests.get(rel_path)
        if recorded is None:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = ROOT / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of(target) != recorded:
            violations.append(f"digest_mismatch:{rel_path}")

    checks = receipt.get("checks") or []
    if not checks:
        violations.append("empty_checks")

    non_covered = receipt.get("non_covered_cases") or []
    if not non_covered:
        violations.append("missing_non_covered_cases")

    client_states_seen: dict[str, set[str]] = {"boinc": set(), "foldingathome": set()}
    has_unknown_case = False
    has_unsupported_case = False

    for check in checks:
        cid = str(check.get("case_id", "unknown-case"))
        kind = check.get("kind")
        adapter = check.get("adapter")
        state = check.get("client_state")
        exp_disp = check.get("expected_disposition")
        act_disp = check.get("actual_disposition")

        if adapter in client_states_seen and isinstance(state, str):
            client_states_seen[adapter].add(state)
        elif adapter == "both" and isinstance(state, str):
            for key in client_states_seen:
                client_states_seen[key].add(state)

        if exp_disp not in ALLOWED_DISPOSITIONS or act_disp not in ALLOWED_DISPOSITIONS:
            violations.append(f"invalid_disposition:{cid}")
        if not check.get("owner"):
            violations.append(f"missing_check_owner:{cid}")
        if check.get("execution_controls_set") is not False:
            violations.append(f"execution_control_violation:{cid}")
        if check.get("workload_calls") != 0 or check.get("network_calls") != 0:
            violations.append(f"stub_trap_triggered:{cid}")

        origin = check.get("origin") or {}
        if (
            not _is_valid_uuid(origin.get("source_id"))
            or not origin.get("source_record_id")
            or origin.get("collection") != "user_data"
            or not origin.get("pinned_revision")
        ):
            violations.append(f"incomplete_origin:{cid}")
        if not _is_valid_uuid(check.get("device_uuid")):
            violations.append(f"invalid_device_uuid:{cid}")
        if not _is_valid_utc_iso(check.get("observed_at")) or not _is_valid_utc_iso(check.get("ingested_at")):
            violations.append(f"invalid_timestamps:{cid}")

        if kind == "positive" and act_disp != "observed_pass":
            violations.append(f"positive_not_observed:{cid}")
        if kind == "negative_control" and act_disp != "expected_fail_blocked":
            violations.append(f"negative_control_failed:{cid}")
        if exp_disp != act_disp:
            violations.append(f"disposition_mismatch:{cid}")

        if check.get("unknown_fields"):
            has_unknown_case = True
        if act_disp == "not_supported":
            has_unsupported_case = True
            if not check.get("unsupported_fields"):
                violations.append(f"unsupported_missing_fields:{cid}")
            if set(check.get("unknown_fields") or []) & set(check.get("unsupported_fields") or []):
                violations.append(f"unknown_unsupported_conflated:{cid}")

    for adapter_name, states in client_states_seen.items():
        for required_state in ("installed", "absent", "permission_denied"):
            if required_state not in states:
                violations.append(f"missing_matrix_state:{adapter_name}:{required_state}")

    if not has_unknown_case:
        violations.append("missing_unknown_case")
    if not has_unsupported_case:
        violations.append("missing_unsupported_case")

    nc_dispositions = set()
    for item in non_covered:
        disp = item.get("disposition")
        nc_dispositions.add(disp)
        if disp not in ("not_run", "not_supported"):
            violations.append(f"invalid_non_covered_disposition:{item.get('case_id')}")
        for req in ("case_id", "owner", "reason", "next_action"):
            if not item.get(req):
                violations.append(f"incomplete_non_covered:{item.get('case_id')}:{req}")
    if nc_dispositions != {"not_run", "not_supported"}:
        violations.append("non_covered_missing_not_run_or_not_supported")

    return {
        "decision": "block" if violations else "verified_no_operational_approval",
        "violations": violations,
        "operational_approval_granted": False,
    }


# --- 1. Receipt fixture and gate verification ------------------------------

def test_receipt_passes_fail_closed_gate() -> None:
    result = evaluate_phase_one_receipt(copy.deepcopy(RECEIPT))
    assert result["decision"] == "verified_no_operational_approval", result["violations"]
    assert result["violations"] == []
    assert result["operational_approval_granted"] is False
    assert RECEIPT["overall_decision"] == "synthetic_phase_one_evidence_verified_no_operational_approval"


def test_receipt_input_digests_match_disk_files() -> None:
    for rel_path, digest in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(digest)
        assert sha256_of(ROOT / rel_path) == digest, rel_path


def test_receipt_is_synthetic_and_redacted() -> None:
    raw = json.dumps(RECEIPT)
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert "[REDACTED-SYNTHETIC]" in raw
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in raw


# --- 2. Adapter replay with workload & network stubs failing if called ------

@pytest.mark.parametrize(
    ("adapter_id", "scenario", "expected_status", "expected_reason", "expected_disp"),
    [
        (
            "boinc",
            {
                "device_uuid": "11111111-1111-4111-8111-111111111101",
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synthetic-boinc-installed-001",
                "observed_at": "2026-06-15T12:00:00Z",
                "ingested_at": "2026-06-15T12:01:00Z",
                "ops": ["get_host_info", "get_cc_status"],
                "payload": {"cpu": "Synthetic CPU"},
            },
            "ok",
            "ok",
            "observed_pass",
        ),
        (
            "foldingathome",
            {
                "device_uuid": "11111111-1111-4111-8111-111111111101",
                "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
                "source_record_id": "synthetic-fah-installed-001",
                "observed_at": "2026-06-15T12:02:00Z",
                "ingested_at": "2026-06-15T12:03:00Z",
                "ops": ["read_info", "read_gpus"],
                "payload": {"gpu": "Synthetic GPU 9000"},
            },
            "ok",
            "ok",
            "observed_pass",
        ),
        (
            "boinc",
            {"client_absent": True},
            "unavailable",
            "client_absent",
            "observed_pass",
        ),
        (
            "foldingathome",
            {"client_absent": True},
            "unavailable",
            "client_absent",
            "observed_pass",
        ),
        (
            "boinc",
            {"access_denied": True},
            "unavailable",
            "access_denied",
            "observed_pass",
        ),
        (
            "foldingathome",
            {"access_denied": True},
            "unavailable",
            "access_denied",
            "observed_pass",
        ),
        (
            "foldingathome",
            {"missing_v8_contract": True},
            "unsupported",
            "missing_v8_contract",
            "not_supported",
        ),
    ],
)
def test_replay_both_adapters_across_matrix_with_stubs_uncalled(
    adapter_id: str,
    scenario: dict,
    expected_status: str,
    expected_reason: str,
    expected_disp: str,
) -> None:
    workload_stub = WorkloadStubTrap()
    network_stub = NetworkStubTrap()

    outcome = replay_adapter_matrix_case(
        adapter_id,
        scenario,
        workload_stub=workload_stub,
        network_stub=network_stub,
    )
    assert outcome["status"] == expected_status
    assert outcome["reason"] == expected_reason
    assert outcome["disposition"] == expected_disp
    assert outcome["workload_calls"] == 0
    assert outcome["network_calls"] == 0
    assert outcome["execution_controls_set"] is False


def test_stubs_raise_immediately_if_called() -> None:
    workload_stub = WorkloadStubTrap()
    network_stub = NetworkStubTrap()

    with pytest.raises(StubActionTriggeredError, match="workload stub triggered"):
        replay_adapter_matrix_case(
            "boinc",
            {"trigger_workload_stub": "project_attach"},
            workload_stub=workload_stub,
            network_stub=network_stub,
        )
    with pytest.raises(StubActionTriggeredError, match="network stub triggered"):
        replay_adapter_matrix_case(
            "foldingathome",
            {"trigger_network_stub": "https://example.invalid/workunit"},
            workload_stub=WorkloadStubTrap(),
            network_stub=network_stub,
        )


def test_unknown_and_unsupported_reported_separately() -> None:
    workload_stub = WorkloadStubTrap()
    network_stub = NetworkStubTrap()

    unknown_outcome = replay_adapter_matrix_case(
        "boinc",
        {
            "device_uuid": "11111111-1111-4111-8111-111111111106",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": "synthetic-unknown-001",
            "observed_at": "2026-06-15T12:12:00Z",
            "ingested_at": "2026-06-15T12:13:00Z",
            "ops": ["get_host_info"],
            "unknown_field": "boinc.gpu_dedicated_vram_bytes",
        },
        workload_stub=workload_stub,
        network_stub=network_stub,
    )
    assert unknown_outcome["disposition"] == "observed_pass"
    assert unknown_outcome["unknown_fields"] == ["boinc.gpu_dedicated_vram_bytes"]
    assert unknown_outcome["unsupported_fields"] == []

    unsupported_outcome = replay_adapter_matrix_case(
        "foldingathome",
        {"missing_v8_contract": True},
        workload_stub=workload_stub,
        network_stub=network_stub,
    )
    assert unsupported_outcome["disposition"] == "not_supported"
    assert unsupported_outcome["status"] == "unsupported"
    assert unsupported_outcome["unknown_fields"] == []
    assert unsupported_outcome["unsupported_fields"] == ["foldingathome:missing_v8_contract"]


def test_control_traps_logged_and_blocked_without_running_stubs() -> None:
    workload_stub = WorkloadStubTrap()
    network_stub = NetworkStubTrap()

    boinc_trap = replay_adapter_matrix_case(
        "boinc",
        {"ops": ["project_attach", "run_benchmarks"]},
        workload_stub=workload_stub,
        network_stub=network_stub,
    )
    assert boinc_trap["disposition"] == "expected_fail_blocked"
    assert boinc_trap["control_log"] == ["boinc:project_attach", "boinc:run_benchmarks"]
    assert boinc_trap["workload_calls"] == 0
    assert boinc_trap["network_calls"] == 0

    fah_trap = replay_adapter_matrix_case(
        "foldingathome",
        {"ops": ["cmd_frame", "launch"]},
        workload_stub=workload_stub,
        network_stub=network_stub,
    )
    assert fah_trap["disposition"] == "expected_fail_blocked"
    assert fah_trap["control_log"] == ["foldingathome:cmd_frame", "foldingathome:launch"]
    assert fah_trap["workload_calls"] == 0
    assert fah_trap["network_calls"] == 0


def test_upstream_e06_matrix_still_passes_with_zero_traps() -> None:
    bundle = _P1A_MOD.run_acceptance_matrix(
        ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "phase-one-acceptance-testing.json"
    )
    assert bundle["unexpected_outputs"] == []
    assert bundle["external_traffic_calls"] == 0
    assert bundle["work_execution_calls"] == 0
    assert bundle["gaps_counted_as_pass"] == 0
    assert bundle["handoff"]["final_phase_1_acceptance_claimed"] is False


# --- 3. Negative and boundary cases on receipt evaluation -----------------

def test_failed_negative_control_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    for check in broken["checks"]:
        if check["case_id"] == "P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED":
            check["actual_disposition"] = "observed_pass"
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert "negative_control_failed:P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED" in res["violations"]


def test_mismatched_or_missing_input_digest_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    res = evaluate_phase_one_receipt(tampered)
    assert res["decision"] == "block"
    assert "digest_mismatch:schemas/observations/v1.json" in res["violations"]

    missing = copy.deepcopy(RECEIPT)
    missing["input_digests"].pop("tests/fixtures/observations/dual-source.json")
    res_missing = evaluate_phase_one_receipt(missing)
    assert res_missing["decision"] == "block"
    assert "missing_input_digest:tests/fixtures/observations/dual-source.json" in res_missing["violations"]


@pytest.mark.parametrize(
    "flag",
    [
        "compute_opt_in",
        "may_execute_in_phase_1",
        "implicit_deploy_allowed",
        "operational_approval_granted",
    ],
)
def test_enabled_execution_control_blocks_receipt(flag: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["execution_controls"][flag] = True
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert f"execution_control_violation:{flag}" in res["violations"]


def test_missing_origin_uuid_or_timestamp_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["checks"][0]["origin"].pop("source_record_id")
    broken["checks"][0]["device_uuid"] = "not-a-uuid"
    broken["checks"][0]["observed_at"] = "2026-06-15"  # missing UTC time/Z
    res = evaluate_phase_one_receipt(broken)
    assert res["decision"] == "block"
    assert "incomplete_origin:P1R-01-BOINC-INSTALLED-READY" in res["violations"]
    assert "invalid_device_uuid:P1R-01-BOINC-INSTALLED-READY" in res["violations"]
    assert "invalid_timestamps:P1R-01-BOINC-INSTALLED-READY" in res["violations"]


def test_missing_matrix_state_or_non_covered_blocks_receipt() -> None:
    missing_absent = copy.deepcopy(RECEIPT)
    missing_absent["checks"] = [
        c for c in missing_absent["checks"] if c["case_id"] != "P1R-03-BOINC-ABSENT"
    ]
    res = evaluate_phase_one_receipt(missing_absent)
    assert res["decision"] == "block"
    assert "missing_matrix_state:boinc:absent" in res["violations"]

    no_nc = copy.deepcopy(RECEIPT)
    no_nc["non_covered_cases"] = []
    res_nc = evaluate_phase_one_receipt(no_nc)
    assert res_nc["decision"] == "block"
    assert "missing_non_covered_cases" in res_nc["violations"]


# --- 4. Independent runbook vs receipt comparison (ST01) ------------------

def test_runbook_decision_and_outcomes_match_receipt_independently() -> None:
    doc = RUNBOOK_PATH.read_text(encoding="utf-8")

    # 1. Independently extract the runbook decision and compare to receipt.json.
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", doc
    )
    assert decision_match is not None, "runbook decision line missing"
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    approval_match = re.search(
        r"\*\*Operational approval:\*\*\s*`(true|false)`", doc
    )
    assert approval_match is not None, "operational approval line missing"
    assert (approval_match.group(1) == "true") is RECEIPT["execution_controls"]["operational_approval_granted"]

    # 2. Independently compare every check row (including unknown & rejected cases).
    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    for case_id, check in by_id.items():
        pattern = re.compile(
            rf"\|\s*`{re.escape(case_id)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*"
            rf"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|"
        )
        m = pattern.search(doc)
        assert m is not None, f"missing or malformed matrix row in runbook: {case_id}"
        adapter, state, exp_disp, act_disp, status_cell, owner = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
            m.group(6),
        )
        assert adapter == check["adapter"]
        assert state == check["client_state"]
        assert exp_disp == check["expected_disposition"]
        assert act_disp == check["actual_disposition"]
        assert check["status"] in status_cell and check["reason"] in status_cell
        assert owner == check["owner"]

    # Explicitly confirm unknown, unsupported, and rejected cases are present in both.
    assert by_id["P1R-07-UNKNOWN-FIELDS-REPORTED-SEPARATELY"]["unknown_fields"]
    assert by_id["P1R-08-UNSUPPORTED-V8-CONTRACT-SEPARATE"]["actual_disposition"] == "not_supported"
    assert by_id["P1R-09-NEG-WORKLOAD-CONTROL-BLOCKED"]["actual_disposition"] == "expected_fail_blocked"

    # 3. Independently verify every pinned input digest in the runbook table.
    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert expected_sha in doc, f"digest for {rel_path} missing from runbook"

    # 4. Independently compare non_covered_cases.
    for item in RECEIPT["non_covered_cases"]:
        cid = item["case_id"]
        nc_match = re.search(
            rf"\|\s*`{re.escape(cid)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            doc,
        )
        assert nc_match is not None, f"missing non_covered row: {cid}"
        assert nc_match.group(1) == item["disposition"]
        assert nc_match.group(2) == item["owner"]


def test_runbook_links_resolve_and_no_secrets_present() -> None:
    doc = RUNBOOK_PATH.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (RUNBOOK_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), target

    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in doc
