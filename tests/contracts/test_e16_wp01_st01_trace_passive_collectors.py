"""Offline contract tests for UAD-E16-WP01-T01-ST01 (#1183).

Exercises every passive collector trace walk, separate passive-discovery vs.
consented-workload flow definition, synthetic dual-source reconciliation, and
negative control in ``tests/fixtures/security/threat-model.json`` and
``docs/security/threat-model.md`` against the parent T01 test contract
(``docs/security/test_threat_model.py``) and the BOINC / Folding@home passive
boundary modules.

Python 3.12+ stdlib only (+ pytest); 100% offline; synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "security" / "threat-model.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "threat-model.json"
ARCH_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "architecture.json"
OBSERVATIONS_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

PARENT_T01_TEST_PATH = ROOT / "docs" / "security" / "test_threat_model.py"
BOINC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
FAH_CLIENT_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
FAH_DISCOVERY_GATE_PATH = (
    ROOT / "collectors" / "foldingathome" / "discovery-only-operation" / "discovery_gate.py"
)
FAH_WORKLOAD_CONSENT_PATH = (
    ROOT / "collectors" / "foldingathome" / "explicit-workload-opt-in" / "workload_consent.py"
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


parent_t01 = _load_module("uad_e16_wp01_parent_threat_model_tests", PARENT_T01_TEST_PATH)
boinc_mod = _load_module("uad_e16_wp01_st01_boinc_rpc_client", BOINC_CLIENT_PATH)
fah_client_mod = _load_module("uad_e16_wp01_st01_fah_client", FAH_CLIENT_PATH)
fah_gate_mod = _load_module("uad_e16_wp01_st01_fah_discovery_gate", FAH_DISCOVERY_GATE_PATH)
fah_consent_mod = _load_module("uad_e16_wp01_st01_fah_workload_consent", FAH_WORKLOAD_CONSENT_PATH)

THREAT_MODEL: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ARCH_MODEL: dict[str, Any] = json.loads(ARCH_FIXTURE_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE_OBS: list[dict[str, Any]] = json.loads(OBSERVATIONS_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
THREAT_DOC: str = DOC_PATH.read_text(encoding="utf-8")

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
REQUIRED_STAGES = ("read_only_probe", "normalized_match", "execution_boundary")


class _OfflineBoincTransport:
    """Deterministic in-memory loopback transport for offline BOINC passive probe checks."""

    def __init__(self, reply_xml: str = "") -> None:
        self.connected_to: tuple[str, int] | None = None
        self.sent_frames: list[bytes] = []
        self._reply_xml = reply_xml

    def connect(self, host: str, port: int) -> None:
        self.connected_to = (host, port)

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        return (self._reply_xml + boinc_mod.FRAME_DELIMITER).encode("utf-8")


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()
    assert not (ROOT / "schemas" / "__init__.py").exists()

    assert "UAD-E16-WP01-T01-ST01" in THREAT_MODEL["issue_refs"]
    assert THREAT_MODEL["synthetic_only"] is True
    assert THREAT_MODEL["contains_real_pii_or_serials"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in parent_t01.SECRET_PATTERNS:
        assert not pattern.search(raw), f"fixture leaked {label}"

    # Parent T01 no-raw-copy and six-flow invariants remain satisfied.
    parent_t01.test_six_flows_each_with_boundary_owner_threat_mitigation_decision()
    parent_t01.test_crossings_mark_ids_timestamps_and_source_evidence()
    parent_t01.test_zero_raw_value_copying()
    parent_t01.test_passive_only_boundary_and_fail_closed_execution()
    parent_t01.test_device_ids_match_synthetic_observation_fixture()
    parent_t01.test_scenario_reviews_against_data_flow()
    parent_t01.test_markdown_doc_models_all_six_flows()


def test_threat_model_doc_draws_separate_passive_and_consented_flows() -> None:
    assert "UAD-E16-WP01-T01-ST01" in THREAT_DOC
    for subgraph in (
        "BOINC_FLOW",
        "FAH_FLOW",
        "BOINC_CONSENTED_WORKLOAD",
        "FAH_CONSENTED_WORKLOAD",
    ):
        assert subgraph in THREAT_DOC, f"missing mermaid subgraph {subgraph}"

    for stage in REQUIRED_STAGES:
        assert stage in THREAT_DOC, f"missing stage {stage} in threat-model.md"

    for record in DUAL_SOURCE_OBS:
        assert record["source_record_id"] in THREAT_DOC
        assert record["source_id"] in THREAT_DOC


@pytest.mark.parametrize("source_kind", ["boinc", "foldingathome"])
def test_passive_vs_consented_flows_are_strictly_separated(source_kind: str) -> None:
    flows = THREAT_MODEL["passive_vs_consented_flows"]
    assert set(flows) == {"boinc", "foldingathome"}
    entry = flows[source_kind]
    assert entry["source_kind"] == source_kind

    passive = entry["passive_discovery_flow"]
    consented = entry["consented_workload_flow"]

    assert tuple(passive["stages"]) == REQUIRED_STAGES
    assert passive["workload_started_during_discovery"] is False
    assert passive["target_schema"] == "user_data"
    assert passive["catalog_writes_permitted"] is False
    assert passive["credential_scope"] == "discovery:read_only"

    assert consented["shared_with_discovery_entry_point"] is False
    assert passive["entry_point"] != consented["entry_point"]
    assert consented["separate_opt_in_required"] is True
    assert consented["separate_credential_required"] is True
    assert consented["credential_scope"] == "compute:execute"
    assert consented["credential_scope"] != passive["credential_scope"]
    assert consented["default_consent_state"] == "off"
    assert consented["required_consent_state"] == "active"
    assert consented["discovery_consent_authorizes_compute"] is False
    assert consented["resource_ceiling_required"] is True
    assert consented["pause_and_immediate_revocation_supported"] is True
    assert consented["fail_closed_on_unreadable_policy"] is True

    if source_kind == "boinc":
        assert set(passive["allowed_read_operations"]) == set(boinc_mod.ALLOWED_RPC_OPS)
        assert set(passive["forbidden_write_operations"]) <= set(boinc_mod.MUTATING_RPCS)
    else:
        assert set(passive["allowed_read_operations"]) == set(fah_gate_mod.ALLOWED_READ_OPERATIONS)
        assert set(passive["forbidden_write_operations"]) <= set(fah_gate_mod.FORBIDDEN_OPERATIONS)


def test_two_synthetic_source_records_walk_and_reconcile_every_transition() -> None:
    assert len(DUAL_SOURCE_OBS) == 2
    obs_by_record_id = {rec["source_record_id"]: rec for rec in DUAL_SOURCE_OBS}
    walks_by_record_id = {
        walk["source_record_id"]: walk for walk in THREAT_MODEL["source_transition_walks"]
    }
    reconciled_list = THREAT_MODEL["passive_collector_reconciliation"]
    reconciled_by_record_id = {rec["source_record_id"]: rec for rec in reconciled_list}

    assert set(obs_by_record_id) == {
        "synthetic-boinc-cpu-observation",
        "synthetic-fah-cpu-observation",
    }
    assert set(walks_by_record_id) == set(obs_by_record_id)
    assert set(reconciled_by_record_id) == set(obs_by_record_id)

    for record_id, obs in obs_by_record_id.items():
        # Observation conforms to schemas/observations/v1.json and keeps unverified fields explicit.
        assert set(OBS_SCHEMA["required"]) <= set(obs.keys())
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field]), (record_id, uuid_field)
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"
        assert obs["raw_value"] and obs["normalized_value"]

        walk = walks_by_record_id[record_id]
        rec = reconciled_by_record_id[record_id]

        assert rec["source_kind"] == walk["source_kind"]
        assert rec["device_id"] == obs["device_id"] == walk["device_id"]
        assert rec["source_id"] == obs["source_id"] == walk["source_id"]
        assert rec["observation_id"] == obs["observation_id"]
        assert rec["observed_at"] == obs["observed_at"]
        assert rec["ingested_at"] == obs["ingested_at"]
        assert rec["normalized_kind"] == obs["normalized_value"]["kind"]
        assert rec["workload_started_during_discovery"] is False
        assert walk["workload_started_during_discovery"] is False

        walk_stages = [t["stage"] for t in walk["transitions"]]
        rec_stages = [t["stage"] for t in rec["reconciled_transitions"]]
        assert tuple(walk_stages) == REQUIRED_STAGES
        assert tuple(rec_stages) == REQUIRED_STAGES

        for w_stage, r_stage in zip(walk["transitions"], rec["reconciled_transitions"], strict=True):
            assert w_stage["stage"] == r_stage["stage"]
            assert w_stage["outcome"] == r_stage["outcome"]
            assert r_stage["workload_started"] is False
            assert r_stage["catalog_writes"] == []

            if r_stage["stage"] == "read_only_probe":
                assert r_stage["schema_writes"] == []
                assert r_stage["source_payload_lineage_preserved"] is True
                _exercise_passive_probe(rec["source_kind"], r_stage["operation"], obs)
            elif r_stage["stage"] == "normalized_match":
                assert r_stage["schema_writes"] == ["user_data"]
                assert r_stage["catalog_reads"] == ["hardware_catalog"]
                assert r_stage["source_payload_lineage_preserved"] is True
                assert r_stage["catalog_id"] is None
                assert r_stage["match_confidence"] is None
                assert r_stage["quality_state"] == "partial"
                assert "catalog_id" in r_stage["unverified_fields_explicit"]
                assert "match_confidence" in r_stage["unverified_fields_explicit"]
            else:
                assert r_stage["stage"] == "execution_boundary"
                assert r_stage["schema_writes"] == []
                assert r_stage["opt_in_present"] is False
                assert r_stage["compute_credential_present"] is False
                assert r_stage["outcome"] == "blocked_fail_closed"


def _exercise_passive_probe(source_kind: str, operation: str, obs: dict[str, Any]) -> None:
    """Exercise the actual BOINC or Folding@home passive probe boundary offline."""
    if source_kind == "boinc":
        assert operation in boinc_mod.ALLOWED_RPC_OPS
        label = obs["raw_value"]["label"]
        cpus = obs["raw_value"]["logical_cpus"]
        reply_xml = (
            "<boinc_gui_rpc_reply>"
            "<host_info>"
            f"<p_model>{label}</p_model>"
            f"<p_ncpus>{cpus}</p_ncpus>"
            "</host_info>"
            "</boinc_gui_rpc_reply>"
        )
        transport = _OfflineBoincTransport(reply_xml=reply_xml)
        client = boinc_mod.BoincRpcClient(transport)
        parsed = client.rpc(operation)
        assert parsed.rpc == operation
        assert parsed.fields["p_model"] == label
        assert parsed.fields["p_ncpus"] == str(cpus)
        assert len(transport.sent_frames) == 1
        assert f"<{operation}/>".encode("utf-8") in transport.sent_frames[0]
    else:
        assert source_kind == "foldingathome"
        assert operation in fah_gate_mod.ALLOWED_READ_OPERATIONS
        assert fah_gate_mod.gate_operation(operation) is fah_gate_mod.OperationPolicy.ALLOW_READ
        fah_gate_mod.assert_discovery_only(operation)

        snapshot = {
            "info": {
                "version": "8.5.0",
                "cpu": obs["raw_value"]["label"],
                "cpus": obs["raw_value"]["threads"],
            }
        }
        validated = fah_client_mod.validate_state_snapshot(snapshot)
        assert validated["info"]["cpu"] == obs["raw_value"]["label"]
        decision = fah_client_mod.assess_client(
            {
                "installed": True,
                "running": True,
                "version": "8.5.0",
                "reachable": True,
                "origin_rejected": False,
            }
        )
        assert decision.state is fah_client_mod.DiscoveryState.READY
        assert decision.side_effects == ()


@pytest.mark.parametrize(
    "case",
    THREAT_MODEL["passive_collector_negative_controls"],
    ids=lambda c: c["case_id"],
)
def test_passive_collector_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert case["workload_started"] is False
    assert case["writes_performed"] == 0
    assert case["expected_decision"] in {"blocked_fail_closed", "rejected_fail_closed"}

    case_id = case["case_id"]
    source_kind = case["source_kind"]
    stage = case["stage"]
    op = case["attempted_operation"]

    if stage == "read_only_probe" and source_kind == "boinc":
        transport = _OfflineBoincTransport()
        if "host" in case:
            with pytest.raises(boinc_mod.RpcClientError) as exc_info:
                boinc_mod.BoincRpcClient(transport, host=case["host"])
            assert exc_info.value.disposition == case["expected_reason"]
            assert transport.connected_to is None
            assert transport.sent_frames == []
        else:
            client = boinc_mod.BoincRpcClient(transport)
            with pytest.raises(boinc_mod.RpcClientError) as exc_info:
                client.rpc(op)
            assert exc_info.value.disposition == case["expected_reason"]
            # Pre-wire rejection: zero frames sent and zero connections opened.
            assert transport.connected_to is None
            assert transport.sent_frames == []
        return

    if stage == "read_only_probe" and source_kind == "foldingathome":
        assert fah_gate_mod.gate_operation(op) is fah_gate_mod.OperationPolicy.DENY_WRITE
        with pytest.raises(fah_gate_mod.DiscoveryGateError):
            fah_gate_mod.assert_discovery_only(op)
        if "attempted_frame" in case:
            frame = case["attempted_frame"]
            assert (
                fah_client_mod.classify_cmd(frame["cmd"], frame.get("action"))
                is fah_client_mod.Policy.DENY_BY_DEFAULT
            )
            with pytest.raises(fah_client_mod.BoundaryError):
                fah_client_mod.assert_passive_frame(frame)
        if "legacy_port" in case:
            assert case["legacy_port"] == fah_client_mod.LEGACY_V7_TCP_PORT
            decision = fah_client_mod.assess_client(
                {
                    "installed": True,
                    "running": True,
                    "version": "8.5.0",
                    "reachable": False,
                }
            )
            assert decision.state is fah_client_mod.DiscoveryState.UNAVAILABLE
            assert decision.side_effects == ()
        return

    if stage == "execution_boundary":
        consent = fah_consent_mod.WorkloadConsent()
        workload_id = f"synthetic-{source_kind}-workload"
        owner = "synthetic-owner"
        state = case["consent_state"]
        if state == "off":
            pass
        elif state == "pending":
            consent.request(workload_id, owner)
        elif state == "revoked":
            consent.request(workload_id, owner)
            consent.confirm(workload_id, owner)
            consent.revoke(workload_id, reason="synthetic_revocation")
        elif state == "expired":
            consent.request(workload_id, owner, expires_at="2026-01-01T00:00:00Z")
            consent.confirm(workload_id, owner)
            consent.mark_expired(workload_id)
        elif state == "active":
            consent.request(workload_id, owner)
            consent.confirm(workload_id, owner)
        else:
            raise AssertionError(f"unexpected consent_state in {case_id}: {state}")

        policy_readable = case["policy_readable"]
        compute_allowed = (
            policy_readable
            and consent.compute_authorized(workload_id)
            and case["compute_credential_present"]
        )
        assert compute_allowed is False, case_id
        assert consent.control_plane_calls == 0
        if state != "active":
            assert consent.policy(workload_id) is fah_consent_mod.WorkloadPolicy.DENY_COMPUTE
        return

    if stage == "normalized_match":
        target_schema = case["target_schema"]
        forbidden = set(ARCH_MODEL["schemas"][target_schema]["forbidden_fields"])
        attempted = set(case["attempted_fields"])
        assert attempted & forbidden, case_id
        assert ARCH_MODEL["schemas"][target_schema]["accepts_device_uuid"] is False
        assert ARCH_MODEL["schemas"][target_schema]["accepts_unit_serial"] is False
        return

    raise AssertionError(f"unhandled negative control {case_id}")
