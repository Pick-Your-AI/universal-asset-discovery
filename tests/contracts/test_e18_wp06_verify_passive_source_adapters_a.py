"""Offline contract tests for passive source adapter fixtures (UAD-E18-WP06-T01 / #1348).

Covers UAD-E18-WP06 (#1327), UAD-E18-WP06-T01 (#1348), and subtask
UAD-E18-WP06-T01-ST01 (#1370):
  - Recorded-format synthetic BOINC and Folding@home responses, with Fleet and
    osquery contract vectors separated behind explicit Phase 2 source gates.
  - Distinct classification of installed, missing_client, unreachable,
    access_denied, incompatible_data, stale_reply, unsupported, and gate_blocked.
  - Preservation of source-specific IDs and original observed_at timestamps
    (including explicit null when absent, never fabricated from synthetic clock).
  - Parser-only malformed frames, stale replies against a synthetic clock, and
    healthy multi-install enumeration with zero workload execution.
  - Capability and passive-operation spies: probe/call log, synthetic clock,
    explicit supported operation list, and zero submit/resume/attach/limit
    mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp06_verify_passive_source_adapters_a.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "sources" / "e18-wp06-passive-adapter-fixtures.json"


def _load_verifier() -> Any:
    mod_name = "e18_wp06_verify_passive_source_adapters_a"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_verifier()
FIXTURE = V.load_fixture(FIXTURE_PATH)
PHASE1_CASES = [c for c in FIXTURE["cases"] if not c["requires_source_gate"]]
PHASE2_CASES = [c for c in FIXTURE["cases"] if c["requires_source_gate"]]


@pytest.fixture
def no_live_exec_or_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any test path attempts subprocess execution or real sockets."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*args, **kwargs):
            attempted.append(label)
            raise AssertionError(f"forbidden offline boundary call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, hygiene, and three-collections boundaries
# ---------------------------------------------------------------------------


def test_deliverables_repo_layout_and_synthetic_hygiene() -> None:
    assert VERIFIER_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP06-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP06"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP06-T01-ST01"
    assert FIXTURE["issue"] == 1348
    assert FIXTURE["parent_issue"] == 1327
    assert FIXTURE["subtask_issue"] == 1370
    assert V.verify_fixture_hygiene(FIXTURE) == []

    # Capability allowlists match upstream BOINC & Folding@home contracts.
    boinc_ops = set(FIXTURE["capability_contracts"]["boinc"]["supported_operations"])
    assert boinc_ops == set(V.ADAPTERS["boinc_rpc"].ALLOWED_RPC_OPS)
    fah_ops = set(FIXTURE["capability_contracts"]["foldingathome"]["supported_operations"])
    assert fah_ops == set(V.ADAPTERS["fah_gate"].ALLOWED_READ_OPERATIONS)


# ---------------------------------------------------------------------------
# 2. Phase 1 BOINC & Folding@home recorded-format fixture verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    PHASE1_CASES,
    ids=[c["case_id"] for c in PHASE1_CASES],
)
def test_phase1_passive_adapters_classify_and_preserve_provenance(
    case: dict[str, Any], no_live_exec_or_network: list[str]
) -> None:
    result = V.verify_case(FIXTURE, case)

    assert result.classification.value == case["expected_classification"]
    assert result.collection_scope == case["expected_collection_scope"]
    assert result.workload_calls == case["expected_workload_calls"] == 0
    assert result.clock_utc == case["synthetic_clock_utc"]
    assert tuple(result.supported_operations) == tuple(case["supported_operations"])

    if case["adapter_id"] != "unknown_adapter":
        assert len(result.probe_log) >= 1
        assert all(entry.allowed for entry in result.probe_log)
        assert all(entry.clock_utc == case["synthetic_clock_utc"] for entry in result.probe_log)

    for install, outcome in zip(case["installs"], result.install_outcomes, strict=True):
        assert outcome.install_id == install["install_id"]
        assert outcome.source_id == install["source_id"]
        assert outcome.source_record_id == install["source_record_id"]
        assert outcome.original_observed_at == install["original_observed_at"]
        assert outcome.ingested_at == case["synthetic_clock_utc"]
        if outcome.envelope is not None:
            assert outcome.envelope["source_id"] == install["source_id"]
            assert outcome.envelope["source_record_id"] == install["source_record_id"]
            assert outcome.envelope["observed_at"] == install["original_observed_at"]
            assert outcome.envelope["ingested_at"] == case["synthetic_clock_utc"]
            assert outcome.envelope["catalog_id"] is None
            assert outcome.envelope["match_confidence"] is None
            assert outcome.envelope["consent"]["purpose"] == "passive_discovery"
            assert outcome.collection_scope == "user_data"

    assert no_live_exec_or_network == []


def test_classifications_are_distinct_across_installed_unreachable_denied_and_incompatible() -> None:
    phase1_results = {
        c["case_id"]: V.verify_case(FIXTURE, c) for c in PHASE1_CASES
    }
    boinc_classes = {
        phase1_results["boinc-healthy-multi-install"].classification,
        phase1_results["boinc-missing-client"].classification,
        phase1_results["boinc-unreachable-daemon"].classification,
        phase1_results["boinc-access-denied-unauthorized"].classification,
        phase1_results["boinc-malformed-frame-parser-only"].classification,
        phase1_results["boinc-stale-reply-clock-threshold"].classification,
        phase1_results["boinc-unsupported-mobile-platform"].classification,
    }
    assert len(boinc_classes) == 7

    fah_classes = {
        phase1_results["fah-healthy-multi-install"].classification,
        phase1_results["fah-missing-client"].classification,
        phase1_results["fah-unreachable-no-legacy-fallback"].classification,
        phase1_results["fah-access-denied-origin-403"].classification,
        phase1_results["fah-malformed-frame-parser-only"].classification,
        phase1_results["fah-stale-reply-missing-timestamp-preserved"].classification,
        phase1_results["fah-unsupported-legacy-v7-transport"].classification,
    }
    assert len(fah_classes) == 7


# ---------------------------------------------------------------------------
# 3. Healthy multi-install enumeration & privacy / catalog isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case_id,expected_source_ids,expected_record_ids",
    [
        (
            "boinc-healthy-multi-install",
            [
                "10000000-0000-4000-8000-000000000101",
                "10000000-0000-4000-8000-000000000102",
            ],
            [
                "synthetic-boinc-install-01:host-alpha",
                "synthetic-boinc-install-02:host-beta",
            ],
        ),
        (
            "fah-healthy-multi-install",
            [
                "10000000-0000-4000-8000-000000000201",
                "10000000-0000-4000-8000-000000000202",
            ],
            [
                "synthetic-fah-install-01:bastet-gpu",
                "synthetic-fah-install-02:bastet-cpu-only",
            ],
        ),
    ],
)
def test_healthy_multi_install_enumeration_preserves_distinct_ids_and_timestamps(
    case_id: str,
    expected_source_ids: list[str],
    expected_record_ids: list[str],
    no_live_exec_or_network: list[str],
) -> None:
    case = next(c for c in FIXTURE["cases"] if c["case_id"] == case_id)
    result = V.verify_case(FIXTURE, case)

    assert result.classification is V.AdapterClassification.INSTALLED
    assert len(result.install_outcomes) >= case["expected_min_installs"]
    assert [o.source_id for o in result.install_outcomes] == expected_source_ids
    assert [o.source_record_id for o in result.install_outcomes] == expected_record_ids
    assert len({o.install_id for o in result.install_outcomes}) == len(result.install_outcomes)
    assert result.workload_calls == 0

    for install, outcome in zip(case["installs"], result.install_outcomes, strict=True):
        assert outcome.classification is V.AdapterClassification.INSTALLED
        assert outcome.collection_scope == "user_data"
        assert outcome.envelope is not None
        assert outcome.envelope["observed_at"] == install["original_observed_at"]
        assert outcome.envelope["catalog_id"] is None
        assert outcome.envelope["match_confidence"] is None

    if case_id == "boinc-healthy-multi-install":
        first, second = result.install_outcomes
        assert first.envelope["quality"]["state"] == "observed"
        assert first.envelope["normalized_value"]["gpu"]["coprocessors"]["value"] == ("coproc_cuda",)
        assert second.envelope["quality"]["state"] == "partial"
        assert second.envelope["normalized_value"]["gpu"]["coprocessors"]["value"] == ()
        # Sensitive host_cpid is redacted from attribution claims.
        assert first.attribution is not None
        assert "synthetic-cpid-placeholder-01" not in json.dumps(first.attribution)
    else:
        first, second = result.install_outcomes
        assert len(first.envelope["normalized_value"]["gpu"]["devices"]) == 1
        assert second.envelope["normalized_value"]["gpu"]["devices"] == []
        assert "passkey" in first.envelope["raw_value"]["redacted_keys"]
        assert "synthetic-passkey-placeholder" not in json.dumps(first.envelope["raw_value"]["snapshot"])

    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 4. Stale reply & synthetic clock boundary tests
# ---------------------------------------------------------------------------


def test_synthetic_clock_boundary_transitions_installed_to_stale_preserving_original_timestamp() -> None:
    base_case = copy.deepcopy(
        next(c for c in FIXTURE["cases"] if c["case_id"] == "boinc-stale-reply-clock-threshold")
    )
    original_ts = base_case["installs"][0]["original_observed_at"]
    assert original_ts == "2026-10-01T12:00:00Z"

    # Exactly at max_reply_age_seconds (86400s after original_ts) -> still installed.
    at_boundary = copy.deepcopy(base_case)
    at_boundary["synthetic_clock_utc"] = "2026-10-02T12:00:00Z"
    res_ok = V.verify_case(FIXTURE, at_boundary)
    assert res_ok.classification is V.AdapterClassification.INSTALLED
    assert res_ok.install_outcomes[0].original_observed_at == original_ts
    assert res_ok.install_outcomes[0].envelope["observed_at"] == original_ts

    # 1 second past threshold -> classified stale_reply, original timestamp preserved.
    clock = V.SyntheticClock(at_boundary["synthetic_clock_utc"])
    past_boundary = copy.deepcopy(base_case)
    past_boundary["synthetic_clock_utc"] = clock.advance(1)
    assert past_boundary["synthetic_clock_utc"] == "2026-10-02T12:00:01Z"
    res_stale = V.verify_case(FIXTURE, past_boundary)
    assert res_stale.classification is V.AdapterClassification.STALE_REPLY
    assert res_stale.install_outcomes[0].original_observed_at == original_ts
    assert res_stale.install_outcomes[0].envelope["observed_at"] == original_ts
    assert res_stale.install_outcomes[0].envelope["ingested_at"] == "2026-10-02T12:00:01Z"


def test_missing_timestamp_stays_null_and_never_fabricated_from_clock() -> None:
    case = next(c for c in FIXTURE["cases"] if c["case_id"] == "fah-installed-null-timestamp-preserved")
    result = V.verify_case(FIXTURE, case)
    assert result.classification is V.AdapterClassification.INSTALLED
    outcome = result.install_outcomes[0]
    assert outcome.original_observed_at is None
    assert outcome.envelope is not None
    assert outcome.envelope["observed_at"] is None
    assert outcome.envelope["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert outcome.envelope["ingested_at"] == case["synthetic_clock_utc"]


# ---------------------------------------------------------------------------
# 5. Parser-only malformed frames & redaction of error payloads
# ---------------------------------------------------------------------------


def test_boinc_and_fah_malformed_frames_fail_closed_without_leaking_raw_payloads() -> None:
    boinc_malformed = next(
        c for c in FIXTURE["cases"] if c["case_id"] == "boinc-malformed-frame-parser-only"
    )
    boinc_res = V.verify_case(FIXTURE, boinc_malformed)
    assert boinc_res.classification is V.AdapterClassification.INCOMPATIBLE_DATA
    assert len(boinc_res.install_outcomes) == 4
    for outcome in boinc_res.install_outcomes:
        assert outcome.classification is V.AdapterClassification.INCOMPATIBLE_DATA
        assert outcome.envelope is None
        assert outcome.error_envelope is not None
        assert outcome.error_envelope["payload"] == "[REDACTED]"

    fah_malformed = next(
        c for c in FIXTURE["cases"] if c["case_id"] == "fah-malformed-frame-parser-only"
    )
    fah_res = V.verify_case(FIXTURE, fah_malformed)
    assert fah_res.classification is V.AdapterClassification.INCOMPATIBLE_DATA
    assert len(fah_res.install_outcomes) == 3
    for outcome in fah_res.install_outcomes:
        assert outcome.classification is V.AdapterClassification.INCOMPATIBLE_DATA
        assert outcome.envelope is None


def test_boinc_missing_host_info_and_fah_command_frame_rejected_as_incompatible() -> None:
    boinc_case = copy.deepcopy(
        next(c for c in FIXTURE["cases"] if c["case_id"] == "boinc-malformed-frame-parser-only")
    )
    boinc_case["installs"] = [boinc_case["installs"][0]]
    boinc_case["installs"][0]["recorded_host_reply"] = "<boinc_gui_rpc_reply><other/></boinc_gui_rpc_reply>\x03"
    res_boinc = V.verify_case(FIXTURE, boinc_case)
    assert res_boinc.classification is V.AdapterClassification.INCOMPATIBLE_DATA

    fah_case = copy.deepcopy(
        next(c for c in FIXTURE["cases"] if c["case_id"] == "fah-malformed-frame-parser-only")
    )
    fah_case["installs"] = [fah_case["installs"][0]]
    fah_case["installs"][0]["recorded_frame"] = json.dumps({"cmd": "state", "action": "fold"})
    res_fah = V.verify_case(FIXTURE, fah_case)
    assert res_fah.classification is V.AdapterClassification.INCOMPATIBLE_DATA


# ---------------------------------------------------------------------------
# 6. ST01: Capability & passive-operation spies (no submit/resume/attach/limits)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "adapter_id,forbidden_op",
    [
        ("boinc", "submit"),
        ("boinc", "resume"),
        ("boinc", "attach"),
        ("boinc", "change_resource_limits"),
        ("boinc", "project_attach"),
        ("boinc", "run_benchmarks"),
        ("boinc", "set_run_mode"),
        ("boinc", "set_gpu_mode"),
        ("boinc", "get_messages"),
        ("foldingathome", "submit"),
        ("foldingathome", "resume"),
        ("foldingathome", "attach"),
        ("foldingathome", "change_resource_limits"),
        ("foldingathome", "fold"),
        ("foldingathome", "pause"),
        ("foldingathome", "finish"),
        ("foldingathome", "config"),
        ("foldingathome", "link"),
        ("foldingathome", "legacy_v7_tcp_36330"),
    ],
)
def test_passive_operation_spy_blocks_workload_and_mutating_ops_pre_wire(
    adapter_id: str, forbidden_op: str
) -> None:
    clock = V.SyntheticClock("2026-12-07T18:00:00Z")
    contract = FIXTURE["capability_contracts"][adapter_id]
    spy = V.PassiveOperationSpy(
        adapter_id=adapter_id,
        supported_operations=tuple(contract["supported_operations"]),
        forbidden_operations=frozenset(contract["forbidden_operations"]),
        clock=clock,
    )

    with pytest.raises(V.PassiveOperationViolation):
        spy.check_and_record(f"{adapter_id}-spy-install", forbidden_op, "127.0.0.1")

    assert len(spy.mutating_calls_blocked) == 1
    assert spy.mutating_calls_blocked[0].operation == forbidden_op
    assert spy.mutating_calls_blocked[0].allowed is False
    assert spy.workload_calls == []


def test_boinc_rpc_client_refuses_mutating_ops_before_transport_connect(
    no_live_exec_or_network: list[str],
) -> None:
    boinc_rpc = V.ADAPTERS["boinc_rpc"]
    case = next(c for c in FIXTURE["cases"] if c["case_id"] == "boinc-healthy-multi-install")
    install = case["installs"][0]
    clock = V.SyntheticClock(case["synthetic_clock_utc"])
    spy = V.PassiveOperationSpy(
        adapter_id="boinc",
        supported_operations=tuple(case["supported_operations"]),
        forbidden_operations=frozenset(FIXTURE["capability_contracts"]["boinc"]["forbidden_operations"]),
        clock=clock,
    )
    transport = V._SpyBoincTransport(install, spy)
    client = boinc_rpc.BoincRpcClient(transport)

    for op in ("project_attach", "run_benchmarks", "set_run_mode", "set_gpu_mode", "quit"):
        with pytest.raises(boinc_rpc.RpcClientError) as exc_info:
            client.rpc(op)
        assert exc_info.value.disposition == "forbidden_runtime_action"

    assert transport.connected_to is None
    assert transport.sent_frames == []
    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 7. Separate Fleet / osquery contract vectors behind Phase 2 source gates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    PHASE2_CASES,
    ids=[c["case_id"] for c in PHASE2_CASES],
)
def test_fleet_and_osquery_vectors_block_before_source_gate_clears(
    case: dict[str, Any], no_live_exec_or_network: list[str]
) -> None:
    # Default gates for Phase 2 sources are closed -> gate_blocked with 0 probe calls.
    blocked = V.verify_case(FIXTURE, case)
    assert blocked.classification is V.AdapterClassification.GATE_BLOCKED
    assert blocked.probe_log == ()
    assert blocked.workload_calls == 0
    assert blocked.collection_scope is None
    assert all(
        o.classification is V.AdapterClassification.GATE_BLOCKED for o in blocked.install_outcomes
    )
    assert no_live_exec_or_network == []


@pytest.mark.parametrize(
    "case",
    PHASE2_CASES,
    ids=[c["case_id"] for c in PHASE2_CASES],
)
def test_fleet_and_osquery_vectors_verify_when_source_gate_clears(
    case: dict[str, Any], no_live_exec_or_network: list[str]
) -> None:
    result = V.verify_case(
        FIXTURE,
        case,
        source_gate_overrides={"fleet": True, "osquery": True},
    )

    assert result.classification.value == case["expected_classification"]
    assert result.collection_scope == case["expected_collection_scope"]
    assert result.workload_calls == 0
    assert len(result.probe_log) >= 1
    assert all(entry.allowed for entry in result.probe_log)

    for install, outcome in zip(case["installs"], result.install_outcomes, strict=True):
        assert outcome.install_id == install["install_id"]
        assert outcome.source_id == install["source_id"]
        assert outcome.original_observed_at == install["original_observed_at"]
        assert outcome.ingested_at == case["synthetic_clock_utc"]

    if case["case_id"] == "fleet-installed-post-gate":
        dropped = set(result.install_outcomes[0].envelope["dropped_fields"])
        assert {"hardware_serial", "primary_ip"} <= dropped
    if case["case_id"] == "osquery-installed-post-gate":
        env = result.install_outcomes[0].envelope
        assert env is not None
        assert "hardware_serial" not in json.dumps(env["normalized_value"])
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None

    assert no_live_exec_or_network == []


def test_phase2_classifications_and_full_suite_gate_isolation(
    no_live_exec_or_network: list[str],
) -> None:
    default_results = V.verify_all_cases(FIXTURE)
    assert len(default_results) == len(FIXTURE["cases"])
    for res in default_results:
        if res.adapter_id in {"fleet", "osquery"}:
            assert res.classification is V.AdapterClassification.GATE_BLOCKED
        else:
            assert res.classification is not V.AdapterClassification.GATE_BLOCKED

    cleared_results = {
        r.case_id: r
        for r in V.verify_all_cases(
            FIXTURE,
            source_gate_overrides={"fleet": True, "osquery": True},
        )
    }
    fleet_classes = {
        cleared_results["fleet-installed-post-gate"].classification,
        cleared_results["fleet-unreachable-timeout-post-gate"].classification,
        cleared_results["fleet-access-denied-403-post-gate"].classification,
        cleared_results["fleet-incompatible-payload-post-gate"].classification,
        cleared_results["fleet-stale-reply-post-gate"].classification,
    }
    assert len(fleet_classes) == 5

    osquery_classes = {
        cleared_results["osquery-installed-post-gate"].classification,
        cleared_results["osquery-access-denied-tcc-post-gate"].classification,
        cleared_results["osquery-malformed-payload-post-gate"].classification,
        cleared_results["osquery-unsupported-os-table-post-gate"].classification,
        cleared_results["osquery-stale-reply-post-gate"].classification,
    }
    assert len(osquery_classes) == 5
    assert no_live_exec_or_network == []


def test_spy_rejects_unlisted_operation_and_hygiene_rejects_boundary_violations() -> None:
    clock = V.SyntheticClock("2026-12-07T18:00:00Z")
    contract = FIXTURE["capability_contracts"]["boinc"]
    spy = V.PassiveOperationSpy(
        adapter_id="boinc",
        supported_operations=tuple(contract["supported_operations"]),
        forbidden_operations=frozenset(contract["forbidden_operations"]),
        clock=clock,
    )
    with pytest.raises(V.PassiveOperationViolation):
        spy.check_and_record("boinc-spy-01", "unlisted_custom_probe", "127.0.0.1")
    assert spy.probe_log[-1].outcome == "blocked_unsupported_operation"
    assert spy.probe_log[-1].allowed is False

    bad_opt_in = copy.deepcopy(FIXTURE)
    bad_opt_in["compute_opt_in_granted"] = True
    assert "compute_opt_in_granted must be false" in V.verify_fixture_hygiene(bad_opt_in)

    bad_schema = copy.deepcopy(FIXTURE)
    bad_schema["collection_boundaries"]["unit_observations_schema"] = "hardware_catalog"
    assert "unit_observations_schema must be 'user_data'" in V.verify_fixture_hygiene(bad_schema)

    bad_path = copy.deepcopy(FIXTURE)
    bad_path["cases"][0]["installs"][0]["notes"] = "/home/example-alice/synthetic-path"
    assert "fixture contains local home path" in V.verify_fixture_hygiene(bad_path)
