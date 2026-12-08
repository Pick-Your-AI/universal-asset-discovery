"""Offline ST01 contract tests for capability & passive-operation spies (UAD-E18-WP06-T01-ST01, #1370).

Verifies the parent T01 passive source adapter verifier
(`tests/contracts/e18_wp06_verify_passive_source_adapters_a.py`) and fixture
catalog (`tests/fixtures/sources/e18-wp06-passive-adapter-fixtures.json`) against
the ST01 fixture and negative-control suite in
`tests/fixtures/quality/e18-wp06-st01/build_capability_passive_operati.json`:
  - Every fixture carries a deterministic probe/call log, an injected frozen
    UTC clock (`2026-01-15T12:00:00Z`) with logical tick counters, and an
    explicit supported operation allowlist.
  - BOINC and Folding@home never submit, resume, attach, or change resource
    limits (nor execute any mutating/control/legacy transport operation) during
    passive discovery, enforced pre-wire and pre-socket.
  - Fixed-seed PRNG ordering and canonical sorted JSON digests remain strictly
    deterministic across repeated runs with zero `time.sleep()` or wall-clock
    thresholds.
  - Fail-closed negative controls for unlisted operations, non-loopback
    transports, closed Phase 2 source gates, stale replies, and hygiene/three-
    collection boundary violations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from dataclasses import asdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
from typing import Any, Mapping

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp06_verify_passive_source_adapters_a.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "sources" / "e18-wp06-passive-adapter-fixtures.json"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp06-st01" / "build_capability_passive_operati.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP06-T01-ST01.md"


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering sys.modules key before exec_module."""
    mod_name = "e18_wp06_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
PARENT_FIXTURE = V.load_fixture(PARENT_FIXTURE_PATH)
ST01_FIXTURE = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC = ST01_FIXTURE["frozen_clock_utc"]


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Run parent hygiene checks plus ST01 operational-approval boundary."""
    errors = list(V.verify_fixture_hygiene(fixture))
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted must be false")
    return errors


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _probe_log_with_ticks(
    probe_log: tuple[Any, ...],
    *,
    start_tick: int = 0,
    tick_step_seconds: int = 1,
) -> list[dict[str, Any]]:
    """Attach monotonic logical tick counters to recorded spy probe entries."""
    records: list[dict[str, Any]] = []
    for idx, entry in enumerate(probe_log):
        row = asdict(entry)
        row["logical_tick"] = start_tick + idx * tick_step_seconds
        records.append(row)
    return records


@pytest.fixture
def no_live_exec_or_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process spy that fails closed on any live exec or socket call."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*args: Any, **kwargs: Any) -> Any:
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
# 1. Deliverables, metadata hygiene, and fixture contract alignment
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_capability_manifests() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP06-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP06-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP06"
    assert ST01_FIXTURE["issue"] == 1370
    assert ST01_FIXTURE["parent_issue"] == 1348
    assert ST01_FIXTURE["epic_issue"] == 1327
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    manifests = ST01_FIXTURE["adapter_capability_manifests"]
    parent_contracts = PARENT_FIXTURE["capability_contracts"]
    assert set(manifests) == set(parent_contracts)

    for adapter_id, manifest in manifests.items():
        supported = set(manifest["supported_operations"])
        forbidden = set(manifest["forbidden_operations"])
        assert supported == set(parent_contracts[adapter_id]["supported_operations"])
        assert forbidden == set(parent_contracts[adapter_id]["forbidden_operations"])
        assert supported.isdisjoint(forbidden)
        assert {"submit", "resume", "attach", "change_resource_limits"} <= forbidden

    # Every case in the parent fixture has an explicit supported operation list and clock.
    for case in PARENT_FIXTURE["cases"]:
        assert isinstance(case["supported_operations"], list)
        assert isinstance(case["synthetic_clock_utc"], str) and case["synthetic_clock_utc"]


# ---------------------------------------------------------------------------
# 2. Positive controls: probe/call log, frozen clock, logical ticks, sorted JSON
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_record_probe_logs_with_frozen_clock_and_ticks(
    control: Mapping[str, Any],
    no_live_exec_or_network: list[str],
) -> None:
    base_case = copy.deepcopy(
        next(c for c in PARENT_FIXTURE["cases"] if c["case_id"] == control["parent_case_id"])
    )
    # Inject ST01 frozen UTC clock and shift install observed_at relative to frozen clock
    # when non-null so staleness stays deterministic without wall-clock dependence.
    base_case["synthetic_clock_utc"] = control["frozen_clock_utc"]
    for idx, inst in enumerate(base_case["installs"]):
        if inst.get("original_observed_at") is not None:
            inst_clock = V.SyntheticClock(control["frozen_clock_utc"])
            inst_clock.advance(-60 * (idx + 1))
            inst["original_observed_at"] = inst_clock.now_utc

    gate_overrides = {"fleet": True, "osquery": True} if control.get("requires_source_gate") else None
    result = V.verify_case(PARENT_FIXTURE, base_case, source_gate_overrides=gate_overrides)

    assert result.classification.value == control["expected_classification"]
    assert result.collection_scope == control["expected_collection_scope"]
    assert result.workload_calls == control["expected_workload_calls"] == 0
    assert result.clock_utc == FROZEN_CLOCK_UTC
    assert tuple(result.supported_operations) == tuple(control["supported_operations"])
    assert len(result.probe_log) >= control["expected_min_probe_entries"]
    assert all(entry.allowed is True for entry in result.probe_log)
    assert all(entry.clock_utc == FROZEN_CLOCK_UTC for entry in result.probe_log)

    recorded_ops = [entry.operation for entry in result.probe_log]
    for expected_op in control["expected_probe_operations"]:
        assert expected_op in recorded_ops

    ticked_log = _probe_log_with_ticks(
        result.probe_log,
        start_tick=ST01_FIXTURE["logical_tick_start"],
        tick_step_seconds=int(control["tick_step_seconds"]),
    )
    expected_keys = sorted(ST01_FIXTURE["probe_log_schema"])
    assert all(sorted(row.keys()) == expected_keys for row in ticked_log)
    ticks = [row["logical_tick"] for row in ticked_log]
    assert ticks == sorted(ticks) and len(set(ticks)) == len(ticks)

    # Canonical sorted JSON digest is strictly deterministic across repeated runs.
    rerun = V.verify_case(PARENT_FIXTURE, base_case, source_gate_overrides=gate_overrides)
    rerun_log = _probe_log_with_ticks(
        rerun.probe_log,
        start_tick=ST01_FIXTURE["logical_tick_start"],
        tick_step_seconds=int(control["tick_step_seconds"]),
    )
    assert _canonical_json(ticked_log) == _canonical_json(rerun_log)

    for inst, outcome in zip(base_case["installs"], result.install_outcomes, strict=True):
        if inst.get("original_observed_at") is None and outcome.envelope is not None:
            assert outcome.original_observed_at is None
            assert outcome.envelope["observed_at"] is None
            assert outcome.envelope["ingested_at"] == FROZEN_CLOCK_UTC

    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 3. Negative controls: BOINC and Folding@home never submit/resume/attach/limit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_block_forbidden_and_unlisted_operations(
    control: Mapping[str, Any],
    no_live_exec_or_network: list[str],
) -> None:
    adapter_id = control["adapter_id"]
    manifest = ST01_FIXTURE["adapter_capability_manifests"][adapter_id]
    clock = V.SyntheticClock(control["frozen_clock_utc"])
    spy = V.PassiveOperationSpy(
        adapter_id=adapter_id,
        supported_operations=tuple(manifest["supported_operations"]),
        forbidden_operations=frozenset(manifest["forbidden_operations"]),
        clock=clock,
    )

    with pytest.raises(V.PassiveOperationViolation):
        spy.check_and_record(f"{adapter_id}-st01-spy", control["operation"], control["target"])

    assert len(spy.probe_log) == 1
    entry = spy.probe_log[0]
    assert entry.allowed is control["expected_allowed"] is False
    assert entry.outcome == control["expected_outcome"]
    assert entry.clock_utc == FROZEN_CLOCK_UTC
    assert len(spy.workload_calls) == control["expected_workload_calls"] == 0
    if control["expected_outcome"] == "blocked_forbidden_operation":
        assert len(spy.mutating_calls_blocked) == 1
    else:
        assert len(spy.mutating_calls_blocked) == 0

    if adapter_id == "boinc":
        boinc_rpc = V.ADAPTERS["boinc_rpc"]
        sample_install = next(
            c for c in PARENT_FIXTURE["cases"] if c["case_id"] == "boinc-healthy-multi-install"
        )["installs"][0]
        transport = V._SpyBoincTransport(sample_install, spy)
        client = boinc_rpc.BoincRpcClient(transport)
        with pytest.raises(boinc_rpc.RpcClientError) as exc_info:
            client.rpc(control["operation"])
        assert exc_info.value.disposition == control["expected_rpc_disposition"]
        assert transport.connected_to is None
        assert len(transport.sent_frames) == control["expected_transport_writes"] == 0
    else:
        fah_gate = V.ADAPTERS["fah_gate"]
        fah_client = V.ADAPTERS["fah_client"]
        policy = fah_gate.gate_operation(control["operation"])
        assert policy.value == control["expected_gate_policy"]
        if policy is fah_gate.OperationPolicy.DENY_WRITE:
            with pytest.raises(fah_gate.DiscoveryGateError):
                fah_gate.assert_discovery_only(control["operation"])
        with pytest.raises(fah_client.BoundaryError):
            fah_client.assert_passive_frame({"cmd": "state", "action": control["operation"]})

    assert no_live_exec_or_network == []


def test_st01_acceptance_boinc_and_fah_never_submit_resume_attach_or_change_limits_seeded(
    no_live_exec_or_network: list[str],
) -> None:
    """Seeded PRNG sweep verifying all four acceptance-criteria mutations block pre-wire."""
    rng = random.Random(ST01_FIXTURE["prng_seed"])
    acceptance_forbidden = ["submit", "resume", "attach", "change_resource_limits"]
    boinc_rpc = V.ADAPTERS["boinc_rpc"]
    fah_gate = V.ADAPTERS["fah_gate"]
    fah_client = V.ADAPTERS["fah_client"]

    sample_boinc_install = next(
        c for c in PARENT_FIXTURE["cases"] if c["case_id"] == "boinc-healthy-multi-install"
    )["installs"][0]

    digests_by_adapter: dict[str, list[str]] = {}
    for adapter_id in ("boinc", "foldingathome"):
        manifest = ST01_FIXTURE["adapter_capability_manifests"][adapter_id]
        # Deterministic fixed-seed permutation of the four required forbidden ops + all manifest ops.
        ops_to_test = list(acceptance_forbidden) + [
            op for op in manifest["forbidden_operations"] if op not in acceptance_forbidden
        ]
        shuffled = list(ops_to_test)
        rng.shuffle(shuffled)

        clock = V.SyntheticClock(FROZEN_CLOCK_UTC)
        spy = V.PassiveOperationSpy(
            adapter_id=adapter_id,
            supported_operations=tuple(manifest["supported_operations"]),
            forbidden_operations=frozenset(manifest["forbidden_operations"]),
            clock=clock,
        )
        transport = V._SpyBoincTransport(sample_boinc_install, spy)
        boinc_client = boinc_rpc.BoincRpcClient(transport) if adapter_id == "boinc" else None

        for op in shuffled:
            with pytest.raises(V.PassiveOperationViolation):
                spy.check_and_record(f"{adapter_id}-seeded-spy", op, "127.0.0.1")
            if boinc_client is not None:
                with pytest.raises(boinc_rpc.RpcClientError) as exc_info:
                    boinc_client.rpc(op)
                assert exc_info.value.disposition == "forbidden_runtime_action"
            else:
                assert fah_gate.gate_operation(op) is not fah_gate.OperationPolicy.ALLOW_READ
                assert fah_client.classify_cmd(op, op) is fah_client.Policy.DENY_BY_DEFAULT
            clock.advance(1)

        assert transport.connected_to is None
        assert transport.sent_frames == []
        assert len(spy.mutating_calls_blocked) == len(shuffled)
        assert spy.workload_calls == []

        ticked = _probe_log_with_ticks(spy.probe_log, start_tick=0, tick_step_seconds=1)
        canonical = _canonical_json(ticked)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        digests_by_adapter[adapter_id] = [digest, str(len(ticked))]

    # Verify the seeded sweep matches an independent second run with the exact same seed.
    rng2 = random.Random(ST01_FIXTURE["prng_seed"])
    for adapter_id in ("boinc", "foldingathome"):
        manifest = ST01_FIXTURE["adapter_capability_manifests"][adapter_id]
        ops_to_test = list(acceptance_forbidden) + [
            op for op in manifest["forbidden_operations"] if op not in acceptance_forbidden
        ]
        shuffled2 = list(ops_to_test)
        rng2.shuffle(shuffled2)
        clock2 = V.SyntheticClock(FROZEN_CLOCK_UTC)
        spy2 = V.PassiveOperationSpy(
            adapter_id=adapter_id,
            supported_operations=tuple(manifest["supported_operations"]),
            forbidden_operations=frozenset(manifest["forbidden_operations"]),
            clock=clock2,
        )
        for op in shuffled2:
            with pytest.raises(V.PassiveOperationViolation):
                spy2.check_and_record(f"{adapter_id}-seeded-spy", op, "127.0.0.1")
            clock2.advance(1)
        ticked2 = _probe_log_with_ticks(spy2.probe_log, start_tick=0, tick_step_seconds=1)
        digest2 = hashlib.sha256(_canonical_json(ticked2).encode("utf-8")).hexdigest()
        assert [digest2, str(len(ticked2))] == digests_by_adapter[adapter_id]

    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 4. Additional fail-closed controls: clock staleness, non-loopback, gates, hygiene
# ---------------------------------------------------------------------------


def test_st01_frozen_clock_staleness_and_non_loopback_boinc_refusal(
    no_live_exec_or_network: list[str],
) -> None:
    case = copy.deepcopy(
        next(c for c in PARENT_FIXTURE["cases"] if c["case_id"] == "boinc-healthy-multi-install")
    )
    case["installs"] = [case["installs"][0]]
    case["installs"][0]["original_observed_at"] = FROZEN_CLOCK_UTC
    case["max_reply_age_seconds"] = 300

    clock = V.SyntheticClock(FROZEN_CLOCK_UTC)
    clock.advance(300)
    case["synthetic_clock_utc"] = clock.now_utc
    at_limit = V.verify_case(PARENT_FIXTURE, case)
    assert at_limit.classification is V.AdapterClassification.INSTALLED
    assert at_limit.install_outcomes[0].original_observed_at == FROZEN_CLOCK_UTC

    clock.advance(1)
    case["synthetic_clock_utc"] = clock.now_utc
    past_limit = V.verify_case(PARENT_FIXTURE, case)
    assert past_limit.classification is V.AdapterClassification.STALE_REPLY
    assert past_limit.install_outcomes[0].original_observed_at == FROZEN_CLOCK_UTC
    assert past_limit.install_outcomes[0].envelope["ingested_at"] == "2026-01-15T12:05:01Z"

    # Non-loopback BOINC endpoint fails closed pre-connect.
    boinc_rpc = V.ADAPTERS["boinc_rpc"]
    spy = V.PassiveOperationSpy(
        adapter_id="boinc",
        supported_operations=tuple(ST01_FIXTURE["adapter_capability_manifests"]["boinc"]["supported_operations"]),
        forbidden_operations=frozenset(ST01_FIXTURE["adapter_capability_manifests"]["boinc"]["forbidden_operations"]),
        clock=clock,
    )
    transport = V._SpyBoincTransport(case["installs"][0], spy)
    with pytest.raises(boinc_rpc.RpcClientError) as exc_info:
        boinc_rpc.BoincRpcClient(transport, host="192.0.2.10")
    assert exc_info.value.disposition == "unsupported_transport"
    assert transport.connected_to is None
    assert transport.sent_frames == []
    assert no_live_exec_or_network == []


def test_st01_phase2_source_gates_block_with_zero_probe_calls(
    no_live_exec_or_network: list[str],
) -> None:
    for case in PARENT_FIXTURE["cases"]:
        if not case["requires_source_gate"]:
            continue
        gated = copy.deepcopy(case)
        gated["synthetic_clock_utc"] = FROZEN_CLOCK_UTC
        res = V.verify_case(PARENT_FIXTURE, gated)
        assert res.classification is V.AdapterClassification.GATE_BLOCKED
        assert res.probe_log == ()
        assert res.workload_calls == 0
        assert res.collection_scope is None
    assert no_live_exec_or_network == []


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["hygiene_negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["hygiene_negative_controls"]],
)
def test_st01_hygiene_negative_controls_fail_closed(control: Mapping[str, Any]) -> None:
    mutated = copy.deepcopy(PARENT_FIXTURE)
    parts = control["field"].split(".")
    target: Any = mutated
    for part in parts[:-1]:
        target = target[int(part)] if part.isdigit() else target[part]
    last = parts[-1]
    bad_value = (
        "/".join(control["bad_value_parts"])
        if "bad_value_parts" in control
        else control["bad_value"]
    )
    target[int(last) if last.isdigit() else last] = bad_value

    errors = _verify_st01_hygiene(mutated)
    assert any(control["expected_error_substring"] in err for err in errors)
