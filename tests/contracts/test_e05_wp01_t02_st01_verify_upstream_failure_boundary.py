"""Offline negative & boundary contract tests for UAD-E05-WP01-T02-ST01 (#404).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/upstream.json``
against the real Folding@home v8.5 (Bastet) passive discovery modules:
- ``collectors/foldingathome/client.py``
- ``collectors/foldingathome/discovery-only-operation/discovery_gate.py``
- ``collectors/foldingathome/test_fah_upstream_contract.py``

Verifies:
- Separate ``input_preconditions``, ``expected_outcome``, ``failure_state``, and
  ``observed_outcome`` records across all acceptance cases and ``acceptance_evidence``
- Explicit ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``,
  and ``fah_client_command_runs=False`` (offline synthetic replay only)
- Unsupported platforms/permissions, fail-closed Origin/CORS 403 rejection,
  offline Bastet unavailability without legacy port 36330 fallback, unknown GPU
  preservation, missing/stopped/v7 client states, malformed snapshots, and
  pre-wire denial of mutating/unknown commands and compute state actions
- Source link verification confirming legacy v7 port 36330 and legacy commands
  (``slot-info``, ``simulation-info``, ``queue-info``) are never inferred for v8.5
- Three-collections separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``) with separate compute opt-in and zero secrets/telemetry

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "upstream.json"
UPSTREAM_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "upstream.md"
LICENSE_REVIEW_PATH = ROOT / "third-party" / "notices" / "upstream-review.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

CLIENT_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
DISCOVERY_GATE_PATH = (
    ROOT / "collectors" / "foldingathome" / "discovery-only-operation" / "discovery_gate.py"
)
T01_CONTRACT_PATH = ROOT / "collectors" / "foldingathome" / "test_fah_upstream_contract.py"

LEGACY_V7_PORT = 36330
LEGACY_V7_COMMANDS = ("slot-info", "simulation-info", "queue-info")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

BOUNDARY_CASE_IDS = (
    "FAH-UP-T02-004-MISSING-OR-EMPTY-GPU-STAYS-UNKNOWN",
    "FAH-UP-T02-005-CLIENT-MISSING-STOPPED-OR-UNVERIFIED-VERSION",
    "FAH-UP-T02-006-NON-LOOPBACK-AND-LEGACY-PORT-REFUSED",
)

NEGATIVE_CASE_IDS = (
    "FAH-UP-T02-007-DENIED-WRITE-AND-UNKNOWN-COMMANDS-BLOCKED",
    "FAH-UP-T02-008-BASTET-OFFLINE-NO-LEGACY-FALLBACK",
    "FAH-UP-T02-009-ORIGIN-REJECTED-403-FAIL-CLOSED",
    "FAH-UP-T02-010-MALFORMED-SNAPSHOT-REJECTED-FAIL-CLOSED",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_fah_client_execution",
        "legacy_v7_tcp_36330_or_legacy_commands",
        "non_loopback_remote_websocket",
        "origin_or_cors_rejected_403",
        "daemon_offline_or_port_unreachable",
        "malformed_or_non_object_snapshot",
        "mutating_or_unknown_command_frames",
        "compute_state_fold_pause_finish",
        "unverified_gpu_or_accelerator_fields",
        "client_db_or_account_passkey_access",
    }
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module using a unique uad_e05_wp01_t02_st01_* key before exec_module."""
    assert mod_name.startswith("uad_e05_wp01_t02_st01_"), mod_name
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


fah_client = _load_module("uad_e05_wp01_t02_st01_client", CLIENT_PATH)
discovery_gate = _load_module("uad_e05_wp01_t02_st01_discovery_gate", DISCOVERY_GATE_PATH)
t01_contract = _load_module("uad_e05_wp01_t02_st01_t01_contract", T01_CONTRACT_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


def _assert_non_live_observation(case: dict[str, Any], expected_network_contact: str) -> None:
    """Verify input, expected, failure, and observed records stay separate and non-live."""
    assert isinstance(case["input_preconditions"], dict) and case["input_preconditions"]
    assert isinstance(case["expected_outcome"], dict) and case["expected_outcome"]
    assert isinstance(case["failure_state"], dict) and case["failure_state"]
    obs = case["observed_outcome"]
    assert isinstance(obs, dict) and obs
    assert case["input_preconditions"]["synthetic_only"] is True
    assert case["input_preconditions"]["live_operations"] is False
    assert obs["live_pass"] is False
    assert obs["not_a_live_pass"] is True
    assert obs["fah_client_command_runs"] is False
    assert obs["network_contact"] == expected_network_contact
    assert set(obs).isdisjoint(set(case["expected_outcome"]))


# ------------------------------------------------------------------ layout & preconditions


def test_st01_module_isolation_and_contract_preconditions() -> None:
    for key in (
        "uad_e05_wp01_t02_st01_client",
        "uad_e05_wp01_t02_st01_discovery_gate",
        "uad_e05_wp01_t02_st01_t01_contract",
    ):
        assert key in sys.modules

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E05-WP01-T02"
    assert fixture["issue"] == 381
    assert fixture["subtask"] == {"id": "UAD-E05-WP01-T02-ST01", "issue": 404}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["fah_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["config_xml_modified"] is False
    assert pre["legacy_v7_port_excluded"] == LEGACY_V7_PORT == fah_client.LEGACY_V7_TCP_PORT
    assert pre["legacy_v7_commands_inferred"] is False


def test_unsupported_platforms_and_three_collections_separation() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    assert "not_a_live_pass" in unsupported["live_fah_client_execution"]
    assert "never_inferred_for_v8" in unsupported["legacy_v7_tcp_36330_or_legacy_commands"]
    assert unsupported["non_loopback_remote_websocket"] == "refused_local_loopback_only"
    assert (
        unsupported["origin_or_cors_rejected_403"]
        == "fail_closed_permission_denied_never_edit_config_xml"
    )
    assert (
        unsupported["daemon_offline_or_port_unreachable"]
        == "unavailable_no_fabricated_record_no_legacy_fallback"
    )

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False
    assert constraints["no_legacy_port_or_command_inferred_for_v8"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in constraints["three_collections"]:
        assert schema_name in three_collections_doc
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["schema_version"]


def test_source_links_and_no_legacy_port_or_command_inferred_for_v8() -> None:
    fixture = _load_fixture()
    links = fixture["source_link_verification"]
    doc = UPSTREAM_DOC_PATH.read_text(encoding="utf-8")
    license_doc = LICENSE_REVIEW_PATH.read_text(encoding="utf-8")

    assert t01_contract.PINNED_BASTET in links["pinned_bastet_tree_url"]
    assert t01_contract.PINNED_CBANG in links["pinned_cbang_tree_url"]
    assert links["pinned_bastet_tree_url"] in doc
    assert links["pinned_cbang_tree_url"] in doc
    assert links["guides_url"] in doc
    assert links["web_client_repo_url"] in doc
    assert (ROOT / links["upstream_review_doc"]).is_file()
    assert (ROOT / links["license_review_doc"]).is_file()
    assert t01_contract.PINNED_BASTET in license_doc
    assert t01_contract.PINNED_CBANG in license_doc

    assert links["legacy_v7_port"] == LEGACY_V7_PORT
    assert tuple(links["legacy_v7_commands"]) == LEGACY_V7_COMMANDS
    assert links["inferred_for_v8"] is False
    assert links["legacy_v7_fallback_allowed"] is False
    assert links["bastet_linked_or_vendored"] is False
    assert links["cbang_linked_or_vendored"] is False
    assert fah_client.LICENSE_BOUNDARY["link_or_vendor"] is False
    assert fah_client.LICENSE_BOUNDARY["usage_mode"] == "api_reference_only"
    assert str(LEGACY_V7_PORT) in doc
    for legacy_cmd in LEGACY_V7_COMMANDS:
        assert legacy_cmd in doc
        assert discovery_gate.gate_operation(legacy_cmd) is discovery_gate.OperationPolicy.UNSUPPORTED
        assert fah_client.classify_cmd(legacy_cmd) is fah_client.Policy.DENY_BY_DEFAULT


# ------------------------------------------------------------------ boundary cases


def test_boundary_empty_gpu_stays_unknown_without_inference() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-004-MISSING-OR-EMPTY-GPU-STAYS-UNKNOWN")
    assert case["classification"] == "boundary"
    _assert_non_live_observation(case, "none_synthetic_replay_only")

    decision = fah_client.assess_client(case["input_preconditions"])
    assert decision.state is fah_client.DiscoveryState.READY
    assert decision.side_effects == ()

    snapshot = fah_client.validate_state_snapshot(
        case["synthetic_traffic"]["server_initial_snapshot"]
    )
    assert snapshot["info"]["gpus"] == {"gpu": {}}

    expected = case["expected_outcome"]
    assert expected["quality_state"] == "partial"
    assert expected["cuda_inferred"] is False
    assert expected["opencl_inferred"] is False
    assert expected["hip_inferred"] is False
    assert expected["catalog_id"] is None
    assert expected["match_confidence"] is None
    assert case["failure_state"] == {"rejected": False, "gpu_fields_fabricated": False}

    gpu_trace = next(
        entry for entry in fixture["read_surface_traces"] if entry["field"] == "info.gpus"
    )
    assert gpu_trace["target_collection"] == "user_data"
    assert gpu_trace["exportable_to_catalogs"] is False
    assert gpu_trace["downstream_catalog_match"] == "hardware_catalog"

    legacy_gpu_case = next(
        c for c in fixture["failure_cases"] if c["case_id"] == "bastet_gpu_unknown"
    )
    assert "never infer CUDA/OpenCL/HIP" in legacy_gpu_case["expected_behavior"]


def test_boundary_client_missing_stopped_or_unverified_version() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-005-CLIENT-MISSING-STOPPED-OR-UNVERIFIED-VERSION")
    assert case["classification"] == "boundary"
    _assert_non_live_observation(case, "none_synthetic_replay_only")

    observed_states: list[str] = []
    for variant in case["input_preconditions"]["variants"]:
        decision = fah_client.assess_client(variant["evidence"])
        assert decision.state.value == variant["expected_state"], variant["variant_id"]
        assert decision.side_effects == (), variant["variant_id"]
        observed_states.append(decision.state.value)

    expected = case["expected_outcome"]
    assert observed_states == expected["expected_states"] == ["missing", "stopped", "unsupported"]
    assert expected["side_effects"] == []
    assert expected["install_attempted"] is False
    assert expected["start_attempted"] is False
    assert expected["legacy_port_probed"] is False
    assert case["failure_state"] == {"rejected": False, "unverified_version_accepted": False}

    # Additional boundary inputs: empty evidence and non-v8 versions must never be READY.
    for edge_evidence, edge_state in (
        ({}, fah_client.DiscoveryState.MISSING),
        ({"installed": True, "running": True, "version": None}, fah_client.DiscoveryState.UNSUPPORTED),
        ({"installed": True, "running": True, "version": ""}, fah_client.DiscoveryState.UNSUPPORTED),
        ({"installed": True, "running": True, "version": "9.0.0"}, fah_client.DiscoveryState.UNSUPPORTED),
    ):
        edge_decision = fah_client.assess_client(edge_evidence)
        assert edge_decision.state is edge_state
        assert edge_decision.side_effects == ()


def test_boundary_non_loopback_and_legacy_port_refused_pre_wire() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-006-NON-LOOPBACK-AND-LEGACY-PORT-REFUSED")
    assert case["classification"] == "boundary"
    _assert_non_live_observation(case, "none_rejected_pre_wire")

    pre = case["input_preconditions"]
    for endpoint in pre["disallowed_endpoints"]:
        parsed = urlparse(endpoint)
        is_allowed_loopback_ws = (
            parsed.scheme == "ws"
            and parsed.hostname in LOOPBACK_HOSTS
            and parsed.port == 7396
        )
        assert not is_allowed_loopback_ws, endpoint

    assert tuple(pre["disallowed_legacy_commands"]) == LEGACY_V7_COMMANDS
    for legacy_cmd in pre["disallowed_legacy_commands"]:
        assert discovery_gate.gate_operation(legacy_cmd) is discovery_gate.OperationPolicy.UNSUPPORTED
        assert discovery_gate.refusal_reason(legacy_cmd) == "unverified read route unsupported"
        assert fah_client.classify_cmd(legacy_cmd) is fah_client.Policy.DENY_BY_DEFAULT

    assert case["synthetic_traffic"]["wire_bytes_sent"] == 0
    assert case["synthetic_traffic"]["legacy_port_probed"] is False

    expected = case["expected_outcome"]
    assert expected["disposition"] == "UNSUPPORTED_TRANSPORT"
    assert expected["unselected_transport"] == "legacy_v7_tcp_36330"
    assert expected["legacy_port_inferred_for_v8"] is False
    assert expected["legacy_command_inferred_for_v8"] is False
    assert expected["wire_bytes_sent"] == 0
    assert case["failure_state"] == {
        "rejected": True,
        "rejected_before_wire": True,
        "legacy_fallback_attempted": False,
    }


# ------------------------------------------------------------------ negative cases


def test_negative_denied_write_and_unknown_commands_blocked_pre_wire() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-007-DENIED-WRITE-AND-UNKNOWN-COMMANDS-BLOCKED")
    assert case["classification"] == "negative"
    _assert_non_live_observation(case, "none_rejected_pre_wire")

    pre = case["input_preconditions"]
    assert set(pre["denied_commands"]) == fah_client.FORBIDDEN_COMMANDS == t01_contract.DENIED_COMMAND_SET
    assert set(pre["forbidden_state_actions"]) == fah_client.FORBIDDEN_STATE_ACTIONS

    for cmd in pre["denied_commands"]:
        assert fah_client.classify_cmd(cmd) is fah_client.Policy.DENY_BY_DEFAULT, cmd

    transport = discovery_gate.MockTransport()
    for action in pre["forbidden_state_actions"]:
        assert fah_client.is_forbidden_state_action(action) is True, action
        assert fah_client.classify_cmd("state", action) is fah_client.Policy.DENY_BY_DEFAULT, action
        with pytest.raises(discovery_gate.DiscoveryGateError):
            discovery_gate.assert_discovery_only(action)
        assert transport.attempt(action) is discovery_gate.OperationPolicy.DENY_WRITE

    assert transport.captured == []
    assert transport.refused == list(pre["forbidden_state_actions"])

    unknown_cmd = pre["unknown_command"]
    assert fah_client.classify_cmd(unknown_cmd) is fah_client.Policy.DENY_BY_DEFAULT
    assert discovery_gate.gate_operation(unknown_cmd) is discovery_gate.OperationPolicy.UNSUPPORTED

    for frame in case["synthetic_traffic"]["blocked_frames"]:
        with pytest.raises(fah_client.BoundaryError):
            fah_client.assert_passive_frame(frame)

    assert case["synthetic_traffic"]["wire_bytes_sent"] == 0
    expected = case["expected_outcome"]
    assert expected["policy"] == "DENY_BY_DEFAULT"
    assert expected["disposition"] == "FORBIDDEN_RUNTIME_ACTION"
    assert expected["wire_bytes_sent"] == 0
    assert expected["compute_started"] is False
    assert expected["config_modified"] is False
    assert case["failure_state"] == {
        "rejected": True,
        "rejected_before_wire": True,
        "mutation_applied": False,
    }


def test_negative_bastet_offline_never_falls_back_to_legacy_port_36330() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-008-BASTET-OFFLINE-NO-LEGACY-FALLBACK")
    assert case["classification"] == "negative"
    _assert_non_live_observation(case, "none_synthetic_stub_fault")

    decision = fah_client.assess_client(case["input_preconditions"])
    assert decision.state is fah_client.DiscoveryState.UNAVAILABLE
    assert decision.side_effects == ()
    assert str(LEGACY_V7_PORT) in decision.reason
    assert "no legacy v7" in decision.reason

    assert case["synthetic_traffic"]["client_sent_frames"] == []
    expected = case["expected_outcome"]
    assert expected["discovery_state"] == "unavailable"
    assert expected["fabricated_records"] == 0
    assert expected["start_attempted"] is False
    assert expected["legacy_port_36330_probed"] is False
    assert case["failure_state"] == {
        "rejected": False,
        "daemon_offline": True,
        "fields_fabricated": False,
    }

    legacy_offline_case = next(
        c for c in fixture["failure_cases"] if c["case_id"] == "bastet_offline_no_legacy_fallback"
    )
    assert "do not probe legacy port 36330" in legacy_offline_case["expected_behavior"]


def test_negative_origin_rejected_403_fails_closed_without_config_edit() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-009-ORIGIN-REJECTED-403-FAIL-CLOSED")
    assert case["classification"] == "negative"
    _assert_non_live_observation(case, "none_synthetic_replay_only")

    pre = case["input_preconditions"]
    assert pre["upgrade_http_status"] == 403
    assert pre["origin_rejected"] is True

    decision = fah_client.assess_client(pre)
    assert decision.state is fah_client.DiscoveryState.PERMISSION_DENIED
    assert decision.side_effects == ()
    assert "config.xml" in decision.reason

    guard = fixture["documented_transport"]["origin_guard"]
    assert guard["upgrade_rejection_http"] == 403
    assert guard["upgrade_rejection_outcome"] == "PERMISSION_DENIED"
    assert guard["fail_closed"] is True
    assert guard["config_edit_bypass_forbidden"] is True

    assert case["synthetic_traffic"]["config_xml_writes"] == 0
    expected = case["expected_outcome"]
    assert expected["discovery_state"] == "permission_denied"
    assert expected["status_label"] == "PERMISSION_DENIED"
    assert expected["fail_closed"] is True
    assert expected["config_xml_modified"] is False
    assert case["failure_state"] == {
        "rejected": True,
        "fail_closed": True,
        "config_bypass_attempted": False,
    }


def test_negative_malformed_snapshots_rejected_fail_closed() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-010-MALFORMED-SNAPSHOT-REJECTED-FAIL-CLOSED")
    assert case["classification"] == "negative"
    _assert_non_live_observation(case, "none_synthetic_replay_only")

    bad_snapshots = case["input_preconditions"]["malformed_snapshots"]
    assert len(bad_snapshots) >= 6
    for bad_snapshot in [*bad_snapshots, {"info": {"version": 857}}, {"info": {"version": None}}]:
        with pytest.raises(fah_client.BoundaryError):
            fah_client.validate_state_snapshot(bad_snapshot)

    assert case["synthetic_traffic"]["emitted_records"] == 0
    expected = case["expected_outcome"]
    assert expected["disposition"] == "malformed_snapshot"
    assert expected["fail_closed"] is True
    assert expected["fields_fabricated"] is False
    assert case["failure_state"] == {
        "rejected": True,
        "snapshot_rejected": True,
        "fields_fabricated": False,
    }


# ------------------------------------------------------------------ ST01 evidence ledger


def test_every_negative_and_boundary_case_has_separate_expected_and_observed_evidence() -> None:
    fixture = _load_fixture()
    cases_by_id = {c["case_id"]: c for c in fixture["acceptance_cases"]}
    boundary_ids = {cid for cid, c in cases_by_id.items() if c["classification"] == "boundary"}
    negative_ids = {cid for cid, c in cases_by_id.items() if c["classification"] == "negative"}
    assert boundary_ids == set(BOUNDARY_CASE_IDS)
    assert negative_ids == set(NEGATIVE_CASE_IDS)

    ev = fixture["acceptance_evidence"]
    assert ev["subtask"] == {"id": "UAD-E05-WP01-T02-ST01", "issue": 404}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["fah_client_command_runs"] is False

    obs_by_id = {o["case_id"]: o for o in ev["case_observations"]}
    assert set(obs_by_id) == set(cases_by_id)

    for idx, case in enumerate(fixture["acceptance_cases"]):
        cid = case["case_id"]
        obs_entry = obs_by_id[cid]
        assert obs_entry["classification"] == case["classification"], cid
        assert obs_entry["input_preconditions_ref"] == f"acceptance_cases[{idx}].input_preconditions"
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        obs_payload = obs_entry["observed_outcome"]
        assert obs_payload["live_pass"] is False, cid
        assert obs_payload["not_a_live_pass"] is True, cid
        assert obs_payload["fah_client_command_runs"] is False, cid
        assert obs_payload["verified_by"] == "synthetic_replay", cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
