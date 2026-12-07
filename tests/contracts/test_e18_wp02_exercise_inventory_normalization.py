"""Offline stdlib-only tests for inventory normalization, timestamp parsing, and
consent-decision primitives (UAD-E18-WP02-T01 #1344, ST01 #1366).

Covers every positive, negative, boundary, and table-driven requirement without
database connections, live network sockets, or host probes:
  - UTC offset conversion across day/month/year boundaries and conflicting offsets
  - Distinction between numeric zero (0 / 0.0), empty values, and explicit unknown (None)
  - UUID case handling vs strictly opaque source-owned identifiers (source_record_id / local_id)
  - Fail-closed consent decisions (passive discovery vs explicit compute opt-in,
    offset-boundary effective/withdrawn/expired rules, cross-tenant isolation,
    unsupported inputs recorded explicitly)
  - Injectable FrozenClock double-run canonical byte identity across fixed seeds

Python 3.12+ stdlib + pytest only; synthetic fixtures only.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

HARNESS_PATH = ROOT / "tests" / "contracts" / "e18_wp02_exercise_inventory_normalization.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "quality" / "e18-wp02-inventory-primitives.json"


def _load_harness() -> Any:
    name = "e18_wp02_exercise_inventory_normalization"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load_harness()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SYNTHETIC_SECRET = FIXTURE["synthetic_hmac_secret"].encode("utf-8")


@pytest.fixture(autouse=True)
def _forbid_network_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee zero live network probes during the entire unit suite."""

    def _blocked_socket(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network socket access is forbidden in offline unit tests")

    monkeypatch.setattr(socket, "socket", _blocked_socket)


# ---------------------------------------------------------------------------
# 1. Repo hygiene, synthetic-only guarantees, and three-collection separation
# ---------------------------------------------------------------------------


def test_repo_hygiene_and_synthetic_fixture_metadata() -> None:
    assert HARNESS_PATH.is_file(), HARNESS_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP02-T01"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP02-T01-ST01"
    assert FIXTURE["issue"] == 1344
    assert FIXTURE["subtask_issue"] == 1366
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False


def test_three_collections_separation_user_data_vs_catalogs() -> None:
    envelope = h.build_synthetic_envelope(field_name="gpu_vram_mb", value=0)
    norm = h.canonical_normalizer.normalize_record(envelope)
    assert norm["ok"] is True

    # Unit-specific identity stays inside user_data observation raw_lineage.
    assert norm["observation"]["raw_lineage"]["device_id"] == envelope["device_id"]
    # Catalog projection leaks zero unit/tenant/serial identity.
    assert h.canonical_normalizer.projection_leaks_unit_identity(norm["catalog_projection"]) == []
    dumped_proj = json.dumps(norm["catalog_projection"], sort_keys=True)
    assert envelope["device_id"] not in dumped_proj

    # Consent records belong solely to user_data; hardware_catalog and software_catalog are refused.
    for forbidden_schema in ("hardware_catalog", "software_catalog"):
        with pytest.raises(ValueError, match="user_data"):
            h.explicit_consent.consent_record_from_dict(
                {
                    "consent_id": "consent-synthetic-forbidden-schema",
                    "schema_version": "1.0.0",
                    "tenant_id": FIXTURE["tenants"]["tenant_alpha"],
                    "device_id": FIXTURE["devices"]["device_alpha"],
                    "actor": "user-example-alpha",
                    "capability": "passive_discovery",
                    "consent_version": 1,
                    "source_families": ["boinc"],
                    "policy_version": "2026.06",
                    "state": "active",
                    "effective_at": "2026-06-15T22:00:00Z",
                    "storage_schema": forbidden_schema,
                }
            )


# ---------------------------------------------------------------------------
# 2. Table-driven UTC offset conversion & conflicting offsets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["timestamp_cases"],
    ids=[c["case_id"] for c in FIXTURE["timestamp_cases"]],
)
def test_table_driven_utc_offset_conversion_and_unsupported_timestamps(case: dict[str, Any]) -> None:
    result = h.parse_utc_offset_timestamp(case["input"])
    assert result["valid"] is case["expected_valid"]
    assert result["utc_iso"] == case["expected_utc"]
    assert result["offset_seconds"] == case["expected_offset_seconds"]
    assert result["error_code"] == case["expected_error_code"]


@pytest.mark.parametrize(
    "case",
    FIXTURE["conflicting_offset_pairs"],
    ids=[c["case_id"] for c in FIXTURE["conflicting_offset_pairs"]],
)
def test_table_driven_conflicting_offsets_and_skew(case: dict[str, Any]) -> None:
    result = h.check_timestamp_pair(case["observed_at"], case["ingested_at"])
    assert result["valid"] is case["expected_valid"]
    assert result["skew_seconds"] == case["expected_skew_seconds"]
    assert result["error_codes"] == case["expected_error_codes"]


def test_envelope_validator_requires_utc_normalized_timestamps() -> None:
    # Non-UTC offset string passed directly to v1 envelope validator is rejected
    # rather than silently rewritten, preserving explicit conversion discipline.
    env = h.build_synthetic_envelope(
        observed_at="2026-06-15T10:00:00+02:00",
        ingested_at="2026-06-15T08:00:01Z",
    )
    before = copy.deepcopy(env)
    result = h.envelope_validator.validate_observation(env, source="boinc")
    assert result["valid"] is False
    assert [e["code"] for e in result["errors"]] == ["invalid_timestamp"]
    assert env == before


# ---------------------------------------------------------------------------
# 3. Table-driven numeric zero vs unknown vs empty values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["normalization_cases"],
    ids=[c["case_id"] for c in FIXTURE["normalization_cases"]],
)
def test_table_driven_zero_vs_unknown_and_empty_values(case: dict[str, Any]) -> None:
    result = h.exercise_normalization_case(case)
    assert result["ok"] is case["expected_ok"]
    assert result["envelope_valid"] is case["expected_envelope_valid"]
    assert result["envelope_errors"] == case["expected_envelope_errors"]
    assert result["typed_value"] == case["expected_typed_value"]
    if case["expected_typed_value"] is not None:
        assert type(result["typed_value"]) is type(case["expected_typed_value"])
    assert result["value_type"] == case["expected_value_type"]
    assert result["unit"] == case["expected_unit"]
    assert result["unit_original"] == case["expected_unit_original"]
    assert result["verification_state"] == case["expected_verification_state"]
    assert result["classification"] == case["expected_classification"]
    assert result["catalog_leaks"] == []


def test_hardware_policy_distinguishes_zero_from_empty_and_sentinels() -> None:
    int_spec = h.hw_inventory_policy.HardwareFieldSpec(
        "gpu.memory_bytes", "int", "bytes", True, False
    )
    assert h.hw_inventory_policy.normalize_typed_fact_value(int_spec, 0) == (
        0,
        "unverified",
        "present",
    )
    assert h.hw_inventory_policy.normalize_typed_fact_value(int_spec, "0") == (
        0,
        "unverified",
        "present",
    )
    assert h.hw_inventory_policy.normalize_typed_fact_value(int_spec, None) == (
        None,
        "unknown",
        "null",
    )
    assert h.hw_inventory_policy.normalize_typed_fact_value(int_spec, "") == (
        None,
        "unknown",
        "missing",
    )
    assert h.hw_inventory_policy.normalize_typed_fact_value(int_spec, "unknown") == (
        None,
        "unknown",
        "sentinel",
    )
    assert h.hw_inventory_policy.normalize_typed_fact_value(int_spec, False) == (
        None,
        "unverified",
        "incompatible",
    )


# ---------------------------------------------------------------------------
# 4. Table-driven UUID case handling & opaque source-owned identifiers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["identity_and_uuid_cases"],
    ids=[c["case_id"] for c in FIXTURE["identity_and_uuid_cases"]],
)
def test_table_driven_uuid_case_and_opaque_source_ids(case: dict[str, Any]) -> None:
    result = h.exercise_identity_and_uuid_case(
        case,
        secret=SYNTHETIC_SECRET,
        tenant_alpha=FIXTURE["tenants"]["tenant_alpha"],
        tenant_beta=FIXTURE["tenants"]["tenant_beta"],
        source_id=FIXTURE["sources"]["boinc"],
    )
    assert result["uuid_valid"] is case["expected_uuid_valid"]
    assert result["canonical_uuid"] == case["expected_canonical_uuid"]
    assert result["opaque_id_valid"] is case["expected_opaque_id_valid"]
    assert result["opaque_id"] == case["expected_opaque_id"]
    if case["expected_opaque_id_valid"]:
        assert result["cross_tenant_tokens_isolated"] is True


def test_source_owned_id_remains_opaque_and_length_bounded() -> None:
    max_len_id = "Src-" + ("A" * (h.MAX_OPAQUE_ID_LENGTH - 4))
    too_long_id = max_len_id + "Z"

    valid_env = h.build_synthetic_envelope(
        device_id="15941709-AECA-49BD-BAD5-7BDA6F21A620",
        source_record_id=max_len_id,
    )
    assert h.envelope_validator.validate_observation(valid_env, source="boinc")["valid"] is True
    norm = h.canonical_normalizer.normalize_record(valid_env)
    assert norm["observation"]["raw_lineage"]["source_record_id"] == max_len_id

    invalid_env = h.build_synthetic_envelope(source_record_id=too_long_id)
    res = h.envelope_validator.validate_observation(invalid_env, source="boinc")
    assert res["valid"] is False
    assert [e["code"] for e in res["errors"]] == ["invalid_value"]

    # Case-sensitive opaque local IDs never collide in DeviceRegistry HMAC tokens.
    registry = h.device_identity.DeviceRegistry(SYNTHETIC_SECRET)
    t_alpha = FIXTURE["tenants"]["tenant_alpha"]
    src_boinc = FIXTURE["sources"]["boinc"]
    assert registry.scoped_token(t_alpha, src_boinc, "Node-A") != registry.scoped_token(
        t_alpha, src_boinc, "node-a"
    )
    assert registry.scoped_token(t_alpha, src_boinc, "00042") != registry.scoped_token(
        t_alpha, src_boinc, "42"
    )


# ---------------------------------------------------------------------------
# 5. Table-driven consent decisions & passive vs compute opt-in separation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["consent_cases"],
    ids=[c["case_id"] for c in FIXTURE["consent_cases"]],
)
def test_table_driven_consent_decisions_with_frozen_clock(case: dict[str, Any]) -> None:
    result = h.exercise_consent_case(case, grants=FIXTURE["consent_grants"])
    assert result["decision"] == case["expected_decision"]
    assert result["reason"] == case["expected_reason"]


def test_passive_discovery_never_invokes_execution_and_withdrawal_retains_history() -> None:
    registry = h.consent_management.ConsentRegistry(
        [h.consent_management.grant_from_dict(g) for g in FIXTURE["consent_grants"]]
    )
    # Historical withdrawn grant remains inspectable with original offset timestamp.
    withdrawn = registry.history("grant-synthetic-passive-withdrawn-02")
    assert withdrawn is not None
    assert withdrawn.withdrawn_at == "2026-06-15T18:30:00-04:00"

    # Exercise UserDataConsentStore + ConsentEnforcedCoordinator + FakeExecutionBoundary.
    tenant_id = FIXTURE["tenants"]["tenant_alpha"]
    device_id = FIXTURE["devices"]["device_alpha"]
    passive_record = h.explicit_consent.consent_record_from_dict(
        {
            "consent_id": "consent-synthetic-passive-only",
            "schema_version": "1.0.0",
            "tenant_id": tenant_id,
            "device_id": device_id,
            "actor": "user-example-alpha",
            "capability": "passive_discovery",
            "consent_version": 1,
            "source_families": ["boinc"],
            "policy_version": "2026.06",
            "state": "active",
            "effective_at": "2026-06-16T00:00:00+02:00",
        }
    )
    store = h.explicit_consent.UserDataConsentStore([passive_record])
    boundary = h.explicit_consent.FakeExecutionBoundary()
    coordinator = h.explicit_consent.ConsentEnforcedCoordinator(store, boundary)

    # Passive discovery succeeds and leaves execution_boundary call count at zero.
    passive_eval, obs = coordinator.run_passive_discovery(
        tenant_id=tenant_id,
        device_id=device_id,
        source_family="boinc",
        operation="get_host_info",
        policy_version="2026.06",
        at="2026-06-15T18:15:00-04:00",
    )
    assert passive_eval.decision == "allowed"
    assert obs is not None
    assert obs.catalog_id is None and obs.match_confidence is None
    assert boundary.call_count == 0

    task = h.explicit_consent.WorkloadTask(
        task_id="task-synthetic-01",
        tenant_id=tenant_id,
        device_id=device_id,
        source_family="boinc",
        operation="project_attach",
        policy_version="2026.06",
        requested_resources={
            "cpu_percent": 10,
            "gpu_percent": 5,
            "memory_mb": 512,
            "concurrent_tasks": 1,
            "on_battery": False,
            "duration_seconds": 300,
        },
        queued_at="2026-06-15T22:15:00Z",
    )
    coordinator.enqueue_workload(task)
    decisions = coordinator.dispatch_pending(at="2026-06-15T18:15:00-04:00")
    assert len(decisions) == 1
    assert decisions[0].decision == "denied"
    assert decisions[0].dispatched is False
    assert decisions[0].reason == h.explicit_consent.REASON_NO_INVENTORY_WORK_AUTH
    assert boundary.call_count == 0


# ---------------------------------------------------------------------------
# 6. Frozen-clock double-run canonical byte identity (UAD-E18-WP02-T01-ST01)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "seed",
    FIXTURE["frozen_clocks"],
    ids=[s["seed_id"] for s in FIXTURE["frozen_clocks"]],
)
def test_frozen_clock_double_run_produces_identical_canonical_bytes(seed: dict[str, Any]) -> None:
    clock = h.FrozenClock(seed["clock_iso"])
    assert clock.iso_utc() == seed["expected_utc_iso"]
    assert clock.offset_seconds() == seed["expected_offset_seconds"]

    run_one = h.run_frozen_clock_suite(FIXTURE, clock_iso=seed["clock_iso"])
    run_two = h.run_frozen_clock_suite(FIXTURE, clock_iso=seed["clock_iso"])

    bytes_one = h.canonical_bytes(run_one)
    bytes_two = h.canonical_bytes(run_two)
    assert bytes_one == bytes_two
    assert run_one["canonical_sha256"] == run_two["canonical_sha256"]
    assert run_one["payload"]["injected_clock_utc"] == seed["expected_utc_iso"]


def test_frozen_clock_rejects_naive_or_invalid_inputs_and_advances_across_offset_boundary() -> None:
    for bad_clock in ("", "   ", "2026-06-15T22:00:00", "2026-02-30T00:00:00Z", None, 123):
        with pytest.raises(ValueError, match="unsupported frozen clock"):
            h.FrozenClock(bad_clock)  # type: ignore[arg-type]

    # Step across 2026-06-16T00:00:00+02:00 == 2026-06-15T18:00:00-04:00 == 2026-06-15T22:00:00Z
    before_boundary = h.FrozenClock("2026-06-15T17:59:59-04:00")
    at_boundary = before_boundary.advance(1)
    assert at_boundary.iso_original() == "2026-06-15T18:00:00-04:00"
    assert at_boundary.iso_utc() == "2026-06-15T22:00:00Z"

    before_res = h.exercise_consent_case(
        {
            "tenant_id": FIXTURE["tenants"]["tenant_alpha"],
            "device_id": FIXTURE["devices"]["device_alpha"],
            "purpose": "passive_discovery",
            "category": "hardware",
            "policy_version": "2026.06",
            "clock_iso": before_boundary.iso_original(),
        },
        grants=FIXTURE["consent_grants"],
    )
    at_res = h.exercise_consent_case(
        {
            "tenant_id": FIXTURE["tenants"]["tenant_alpha"],
            "device_id": FIXTURE["devices"]["device_alpha"],
            "purpose": "passive_discovery",
            "category": "hardware",
            "policy_version": "2026.06",
            "clock_iso": at_boundary.iso_original(),
        },
        grants=FIXTURE["consent_grants"],
    )
    assert before_res["decision"] == "denied"
    assert before_res["reason"] == "consent_not_yet_effective"
    assert at_res["decision"] == "allowed"
    assert at_res["reason"] == "consent_active"


def test_isolated_subprocess_double_run_identical_canonical_bytes(tmp_path: Path) -> None:
    # Run the pure frozen-clock CLI harness twice in fresh Python subprocesses
    # with offset-boundary dates and assert byte-for-byte identical stdout.
    for seed in FIXTURE["frozen_clocks"][:2]:
        cmd = [
            sys.executable,
            "-B",
            str(HARNESS_PATH),
            "--fixture",
            str(FIXTURE_PATH),
            "--clock",
            seed["clock_iso"],
        ]
        first = subprocess.run(cmd, capture_output=True, check=True)
        second = subprocess.run(cmd, capture_output=True, check=True)
        assert first.stdout == second.stdout
        parsed = json.loads(first.stdout.decode("utf-8"))
        assert parsed["payload"]["injected_clock_utc"] == seed["expected_utc_iso"]

    # Also run an isolated pytest subprocess twice on a tmp_path wrapper that
    # emits canonical bytes for fixed fixture seeds, comparing both output files.
    if os.environ.get("UAD_E18_WP02_SKIP_PYTEST_SUBPROCESS") == "1":
        return

    out_a = tmp_path / "run_a.json"
    out_b = tmp_path / "run_b.json"
    wrapper = tmp_path / "test_isolated_seed_runner.py"
    wrapper.write_text(
        "\n".join(
            [
                "import importlib.util, json, os, sys",
                "from pathlib import Path",
                f"spec = importlib.util.spec_from_file_location('e18_wp02_iso_mod', {str(HARNESS_PATH)!r})",
                "mod = importlib.util.module_from_spec(spec)",
                "sys.modules[spec.name] = mod",
                "spec.loader.exec_module(mod)",
                f"fixture = json.loads(Path({str(FIXTURE_PATH)!r}).read_text(encoding='utf-8'))",
                "def test_emit_canonical_seed_bytes():",
                "    out_file = Path(os.environ['UAD_E18_WP02_OUT'])",
                "    results = [mod.run_frozen_clock_suite(fixture, clock_iso=s['clock_iso']) for s in fixture['frozen_clocks']]",
                "    out_file.write_bytes(mod.canonical_bytes(results))",
            ]
        ),
        encoding="utf-8",
    )

    for target in (out_a, out_b):
        env = os.environ.copy()
        env["UAD_E18_WP02_OUT"] = str(target)
        env["UAD_E18_WP02_SKIP_PYTEST_SUBPROCESS"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q", str(wrapper)],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        assert "1 passed" in proc.stdout

    assert out_a.read_bytes() == out_b.read_bytes()
