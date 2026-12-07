"""Offline ST01 contract tests for frozen-clock primitive fixtures
(UAD-E18-WP02-T01-ST01, #1366).

Exercises the parent T01 harness (`tests/contracts/e18_wp02_exercise_inventory_normalization.py`)
and underlying stdlib contracts against the ST01 synthetic fixture at
`tests/fixtures/quality/e18-wp02-st01/add_frozen_clock_primitive_fixtu.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and offset-boundary clocks
    (year rollback/forward, non-leap `+05:45`, leap-day `2024-02-29`, microsecond
    `-12:00`, `+14:00`, and `1970-01-01T00:00:00Z` epoch boundary).
  - Double-run canonical sorted JSON byte & SHA-256 identity in-process and across
    isolated `python -B` subprocess runs (plus mocked `subprocess.run` and
    `socket.socket` / `time.sleep` spies).
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical determinism.
  - Logical tick counter transitions via `FrozenClock.advance()` across effective,
    withdrawal, and expiration offset boundaries without wall-clock thresholds.
  - Fail-closed negative controls: invalid clocks, shifted pre-epoch/post-max bounds,
    passive-only violations, three-collection catalog isolation, numeric zero vs.
    explicit `unknown` coercion guards, and canonical mutation sensitivity.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import random
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

HARNESS_PATH = ROOT / "tests" / "contracts" / "e18_wp02_exercise_inventory_normalization.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "quality" / "e18-wp02-inventory-primitives.json"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp02-st01"
    / "add_frozen_clock_primitive_fixtu.json"
)


def _load_parent_harness() -> Any:
    """Load parent T01 harness via spec_from_file_location, registering sys.modules first."""
    mod_name = "e18_wp02_st01_harness_mod"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load_parent_harness()
ST01_FIXTURE = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
SYNTHETIC_SECRET = ST01_FIXTURE["synthetic_hmac_secret"].encode("utf-8")


@pytest.fixture(autouse=True)
def _forbid_network_and_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee zero live network sockets or wall-clock sleeps during tests."""

    def _blocked_socket(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network socket access is forbidden in offline ST01 unit tests")

    def _blocked_sleep(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("time.sleep is forbidden; use logical tick counters")

    monkeypatch.setattr(socket, "socket", _blocked_socket)
    monkeypatch.setattr(time, "sleep", _blocked_sleep)


# ---------------------------------------------------------------------------
# 1. ST01 deliverables, synthetic metadata, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_synthetic_metadata() -> None:
    assert HARNESS_PATH.is_file(), HARNESS_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP02-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP02-T01"
    assert ST01_FIXTURE["subtask_work_item"] == "UAD-E18-WP02-T01-ST01"
    assert ST01_FIXTURE["issue"] == 1366
    assert ST01_FIXTURE["parent_issue"] == 1344
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert ST01_FIXTURE["default_frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)


# ---------------------------------------------------------------------------
# 2. Frozen-clock double-run canonical byte identity & offset boundaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "seed",
    ST01_FIXTURE["frozen_clocks"],
    ids=[s["seed_id"] for s in ST01_FIXTURE["frozen_clocks"]],
)
def test_st01_frozen_clock_double_run_identical_canonical_bytes(seed: dict[str, Any]) -> None:
    clock = h.FrozenClock(seed["clock_iso"])
    assert clock.iso_utc() == seed["expected_utc_iso"]
    assert clock.offset_seconds() == seed["expected_offset_seconds"]

    run_one = h.run_frozen_clock_suite(ST01_FIXTURE, clock_iso=seed["clock_iso"])
    run_two = h.run_frozen_clock_suite(ST01_FIXTURE, clock_iso=seed["clock_iso"])

    bytes_one = h.canonical_bytes(run_one)
    bytes_two = h.canonical_bytes(run_two)
    assert bytes_one == bytes_two
    assert run_one["canonical_sha256"] == run_two["canonical_sha256"]
    assert run_one["payload"]["injected_clock_utc"] == seed["expected_utc_iso"]
    assert run_one["payload"]["injected_clock_offset_seconds"] == seed["expected_offset_seconds"]


def test_st01_parent_fixture_double_run_at_injected_utc_clock() -> None:
    clock_iso = ST01_FIXTURE["default_frozen_clock_utc"]
    parent_one = h.run_frozen_clock_suite(PARENT_FIXTURE, clock_iso=clock_iso)
    parent_two = h.run_frozen_clock_suite(PARENT_FIXTURE, clock_iso=clock_iso)
    assert h.canonical_bytes(parent_one) == h.canonical_bytes(parent_two)
    assert parent_one["canonical_sha256"] == parent_two["canonical_sha256"]


@pytest.mark.parametrize(
    "group",
    ST01_FIXTURE["offset_equivalence_groups"],
    ids=[g["group_id"] for g in ST01_FIXTURE["offset_equivalence_groups"]],
)
def test_st01_equivalent_offset_clocks_produce_identical_utc_and_consent(
    group: dict[str, Any],
) -> None:
    baseline_consent_bytes: bytes | None = None
    for clock_iso in group["clocks"]:
        clock = h.FrozenClock(clock_iso)
        assert clock.iso_utc() == group["expected_utc_iso"]
        run = h.run_frozen_clock_suite(ST01_FIXTURE, clock_iso=clock_iso)
        assert run["payload"]["injected_clock_utc"] == group["expected_utc_iso"]

        consent_only = {
            "consent_results": run["payload"]["consent_results"],
            "suite_clock_consent": run["payload"]["suite_clock_consent"],
        }
        encoded = h.canonical_bytes(consent_only)
        if baseline_consent_bytes is None:
            baseline_consent_bytes = encoded
        else:
            assert encoded == baseline_consent_bytes


def test_st01_fixed_prng_seed_determinism_and_case_order_invariance() -> None:
    seed = ST01_FIXTURE["prng_seed"]
    clock_iso = ST01_FIXTURE["default_frozen_clock_utc"]

    rng_a = random.Random(seed)
    rng_b = random.Random(seed)

    shuffled_a = copy.deepcopy(ST01_FIXTURE)
    shuffled_b = copy.deepcopy(ST01_FIXTURE)
    for key in (
        "timestamp_cases",
        "conflicting_offset_pairs",
        "normalization_cases",
        "identity_and_uuid_cases",
        "consent_cases",
    ):
        rng_a.shuffle(shuffled_a[key])
        rng_b.shuffle(shuffled_b[key])

    assert h.canonical_bytes(shuffled_a) == h.canonical_bytes(shuffled_b)

    res_orig = h.run_frozen_clock_suite(ST01_FIXTURE, clock_iso=clock_iso)["payload"]
    res_shuffled = h.run_frozen_clock_suite(shuffled_a, clock_iso=clock_iso)["payload"]

    # When sorted by case_id, canonical bytes match the unshuffled baseline.
    for result_key in (
        "timestamp_results",
        "pair_results",
        "normalization_results",
        "identity_results",
        "consent_results",
    ):
        orig_sorted = sorted(res_orig[result_key], key=lambda item: item["case_id"])
        shuf_sorted = sorted(res_shuffled[result_key], key=lambda item: item["case_id"])
        assert h.canonical_bytes(orig_sorted) == h.canonical_bytes(shuf_sorted)

    assert h.canonical_bytes(res_orig["suite_clock_consent"]) == h.canonical_bytes(
        res_shuffled["suite_clock_consent"]
    )


# ---------------------------------------------------------------------------
# 3. Logical tick counters across offset boundaries (no time.sleep)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sequence",
    ST01_FIXTURE["logical_tick_transitions"],
    ids=[s["sequence_id"] for s in ST01_FIXTURE["logical_tick_transitions"]],
)
def test_st01_logical_tick_transitions_across_offset_boundaries(sequence: dict[str, Any]) -> None:
    clock = h.FrozenClock(sequence["initial_clock_iso"])
    observed_trace: list[dict[str, Any]] = []

    for step in sequence["ticks"]:
        if step["advance_seconds"] > 0:
            clock = clock.advance(step["advance_seconds"])
        assert clock.iso_utc() == step["expected_utc_iso"]
        outcome = h.exercise_consent_case(
            {
                "tenant_id": sequence["tenant_id"],
                "device_id": sequence["device_id"],
                "purpose": sequence["purpose"],
                "category": sequence["category"],
                "policy_version": sequence["policy_version"],
                "clock_iso": clock.iso_original(),
            },
            grants=ST01_FIXTURE["consent_grants"],
        )
        assert outcome["decision"] == step["expected_decision"]
        assert outcome["reason"] == step["expected_reason"]
        observed_trace.append(
            {
                "tick": step["tick"],
                "utc": outcome["clock_utc"],
                "decision": outcome["decision"],
                "reason": outcome["reason"],
            }
        )

    # Re-running the identical logical tick sequence yields identical canonical bytes.
    clock_two = h.FrozenClock(sequence["initial_clock_iso"])
    replay_trace: list[dict[str, Any]] = []
    for step in sequence["ticks"]:
        if step["advance_seconds"] > 0:
            clock_two = clock_two.advance(step["advance_seconds"])
        outcome_two = h.exercise_consent_case(
            {
                "tenant_id": sequence["tenant_id"],
                "device_id": sequence["device_id"],
                "purpose": sequence["purpose"],
                "category": sequence["category"],
                "policy_version": sequence["policy_version"],
                "clock_iso": clock_two.iso_original(),
            },
            grants=ST01_FIXTURE["consent_grants"],
        )
        replay_trace.append(
            {
                "tick": step["tick"],
                "utc": outcome_two["clock_utc"],
                "decision": outcome_two["decision"],
                "reason": outcome_two["reason"],
            }
        )
    assert h.canonical_bytes(observed_trace) == h.canonical_bytes(replay_trace)


# ---------------------------------------------------------------------------
# 4. Wall-clock / socket / process spies and isolated subprocess double-run
# ---------------------------------------------------------------------------


def test_st01_wall_clock_and_process_spies_record_zero_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def _spy(name: str):
        def _inner(*args: Any, **kwargs: Any) -> Any:
            calls.append(name)
            raise AssertionError(f"forbidden wall-clock/process call: {name}")

        return _inner

    with monkeypatch.context() as mp:
        mp.setattr(time, "time", _spy("time.time"))
        mp.setattr(time, "monotonic", _spy("time.monotonic"))
        mp.setattr(time, "perf_counter", _spy("time.perf_counter"))
        mp.setattr(subprocess, "run", _spy("subprocess.run"))

        clock = h.FrozenClock(ST01_FIXTURE["default_frozen_clock_utc"])
        advanced = clock.advance(60)
        assert advanced.iso_utc() == "2026-01-15T12:01:00Z"
        run = h.run_frozen_clock_suite(ST01_FIXTURE, clock_iso=clock.iso_original())
        assert run["payload"]["injected_clock_utc"] == "2026-01-15T12:00:00Z"

    assert calls == []


def test_st01_mocked_subprocess_spy_and_real_cli_double_run() -> None:
    # 1) Mocked subprocess.run spy verifying deterministic CLI invocation contract.
    baseline_bytes = h.canonical_bytes(
        h.run_frozen_clock_suite(
            ST01_FIXTURE, clock_iso=ST01_FIXTURE["default_frozen_clock_utc"]
        )
    ) + b"\n"

    recorded_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        recorded_cmds.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout=baseline_bytes, stderr=b"")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(subprocess, "run", _fake_run)
        cli_cmd = [
            sys.executable,
            "-B",
            str(HARNESS_PATH),
            "--fixture",
            str(ST01_FIXTURE_PATH),
            "--clock",
            ST01_FIXTURE["default_frozen_clock_utc"],
        ]
        spy_one = subprocess.run(cli_cmd, capture_output=True, check=True)
        spy_two = subprocess.run(cli_cmd, capture_output=True, check=True)
        assert spy_one.stdout == spy_two.stdout == baseline_bytes
        assert len(recorded_cmds) == 2

    # 2) Real isolated subprocess double-run on offset-boundary clocks.
    for seed in ST01_FIXTURE["frozen_clocks"][:3]:
        cmd = [
            sys.executable,
            "-B",
            str(HARNESS_PATH),
            "--fixture",
            str(ST01_FIXTURE_PATH),
            "--clock",
            seed["clock_iso"],
        ]
        proc_one = subprocess.run(cmd, capture_output=True, check=True)
        proc_two = subprocess.run(cmd, capture_output=True, check=True)
        assert proc_one.stdout == proc_two.stdout
        parsed = json.loads(proc_one.stdout.decode("utf-8"))
        assert parsed["payload"]["injected_clock_utc"] == seed["expected_utc_iso"]


# ---------------------------------------------------------------------------
# 5. Table-driven ST01 primitive checks (timestamps, pairs, norms, IDs, consent)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["timestamp_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["timestamp_cases"]],
)
def test_st01_table_driven_timestamps(case: dict[str, Any]) -> None:
    res = h.parse_utc_offset_timestamp(case["input"])
    assert res["valid"] is case["expected_valid"]
    assert res["utc_iso"] == case["expected_utc"]
    assert res["offset_seconds"] == case["expected_offset_seconds"]
    assert res["error_code"] == case["expected_error_code"]


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["conflicting_offset_pairs"],
    ids=[c["case_id"] for c in ST01_FIXTURE["conflicting_offset_pairs"]],
)
def test_st01_table_driven_conflicting_offset_pairs(case: dict[str, Any]) -> None:
    res = h.check_timestamp_pair(case["observed_at"], case["ingested_at"])
    assert res["valid"] is case["expected_valid"]
    assert res["skew_seconds"] == case["expected_skew_seconds"]
    assert res["error_codes"] == case["expected_error_codes"]


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["normalization_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["normalization_cases"]],
)
def test_st01_table_driven_normalization_cases(case: dict[str, Any]) -> None:
    res = h.exercise_normalization_case(case)
    assert res["ok"] is case["expected_ok"]
    assert res["envelope_valid"] is case["expected_envelope_valid"]
    assert res["envelope_errors"] == case["expected_envelope_errors"]
    assert res["typed_value"] == case["expected_typed_value"]
    assert res["value_type"] == case["expected_value_type"]
    assert res["unit"] == case["expected_unit"]
    assert res["unit_original"] == case["expected_unit_original"]
    assert res["verification_state"] == case["expected_verification_state"]
    assert res["classification"] == case["expected_classification"]
    assert res["catalog_leaks"] == []


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["identity_and_uuid_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["identity_and_uuid_cases"]],
)
def test_st01_table_driven_identity_and_uuid_cases(case: dict[str, Any]) -> None:
    res = h.exercise_identity_and_uuid_case(
        case,
        secret=SYNTHETIC_SECRET,
        tenant_alpha=ST01_FIXTURE["tenants"]["tenant_alpha"],
        tenant_beta=ST01_FIXTURE["tenants"]["tenant_beta"],
        source_id=ST01_FIXTURE["sources"]["boinc"],
    )
    assert res["uuid_valid"] is case["expected_uuid_valid"]
    assert res["canonical_uuid"] == case["expected_canonical_uuid"]
    assert res["opaque_id_valid"] is case["expected_opaque_id_valid"]
    assert res["opaque_id"] == case["expected_opaque_id"]
    if case["expected_opaque_id_valid"]:
        assert res["cross_tenant_tokens_isolated"] is True


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["consent_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["consent_cases"]],
)
def test_st01_table_driven_consent_cases(case: dict[str, Any]) -> None:
    res = h.exercise_consent_case(case, grants=ST01_FIXTURE["consent_grants"])
    assert res["decision"] == case["expected_decision"]
    assert res["reason"] == case["expected_reason"]


# ---------------------------------------------------------------------------
# 6. Fail-closed negative controls & canonical mutation sensitivity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "nc",
    ST01_FIXTURE["negative_controls"]["invalid_frozen_clocks"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]["invalid_frozen_clocks"]],
)
def test_st01_negative_controls_reject_invalid_frozen_clocks(nc: dict[str, Any]) -> None:
    parsed = h.parse_utc_offset_timestamp(nc["clock_input"], field="clock")
    assert parsed["valid"] is False
    assert parsed["error_code"] == nc["expected_error_code"]
    with pytest.raises(ValueError, match="unsupported frozen clock"):
        h.FrozenClock(nc["clock_input"])


@pytest.mark.parametrize(
    "nc",
    ST01_FIXTURE["negative_controls"]["forbidden_passive_envelopes"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]["forbidden_passive_envelopes"]],
)
def test_st01_negative_controls_reject_passive_violations(nc: dict[str, Any]) -> None:
    env = h.build_synthetic_envelope(
        observed_at=ST01_FIXTURE["default_frozen_clock_utc"],
        ingested_at="2026-01-15T12:00:01Z",
        raw_value=nc["raw_value"],
    )
    env["normalized_value"]["passive_only"] = nc["passive_only"]
    res = h.envelope_validator.validate_observation(env, source="boinc")
    assert res["valid"] is False
    assert nc["expected_error_code"] in [e["code"] for e in res["errors"]]


def test_st01_negative_control_catalog_schemas_refuse_consent_records() -> None:
    for forbidden_schema in ST01_FIXTURE["negative_controls"]["forbidden_catalog_schemas"]:
        with pytest.raises(ValueError, match="user_data"):
            h.explicit_consent.consent_record_from_dict(
                {
                    "consent_id": f"consent-st01-forbidden-{forbidden_schema}",
                    "schema_version": "1.0.0",
                    "tenant_id": ST01_FIXTURE["tenants"]["tenant_alpha"],
                    "device_id": ST01_FIXTURE["devices"]["device_alpha"],
                    "actor": "user-example-alpha",
                    "capability": "passive_discovery",
                    "consent_version": 1,
                    "source_families": ["boinc"],
                    "policy_version": "2026.06",
                    "state": "active",
                    "effective_at": ST01_FIXTURE["default_frozen_clock_utc"],
                    "storage_schema": forbidden_schema,
                }
            )


def test_st01_canonical_output_detects_single_second_and_grant_mutations() -> None:
    base_clock = ST01_FIXTURE["default_frozen_clock_utc"]
    base_run = h.run_frozen_clock_suite(ST01_FIXTURE, clock_iso=base_clock)

    shifted_clock = h.FrozenClock(base_clock).advance(1).iso_original()
    shifted_run = h.run_frozen_clock_suite(ST01_FIXTURE, clock_iso=shifted_clock)
    assert h.canonical_bytes(base_run) != h.canonical_bytes(shifted_run)
    assert base_run["canonical_sha256"] != shifted_run["canonical_sha256"]

    mutated_fixture = copy.deepcopy(ST01_FIXTURE)
    mutated_fixture["consent_grants"][0]["withdrawn_at"] = "2026-01-15T12:00:00Z"
    mutated_run = h.run_frozen_clock_suite(mutated_fixture, clock_iso=base_clock)
    assert h.canonical_bytes(base_run) != h.canonical_bytes(mutated_run)
    assert base_run["canonical_sha256"] != mutated_run["canonical_sha256"]
    assert mutated_run["payload"]["suite_clock_consent"]["passive_discovery"]["decision"] == "denied"
    assert (
        mutated_run["payload"]["suite_clock_consent"]["passive_discovery"]["reason"]
        == "withdrawn_consent"
    )
