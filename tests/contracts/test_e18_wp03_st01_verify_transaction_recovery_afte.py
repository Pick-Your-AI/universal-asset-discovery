"""Offline ST01 contract tests for transaction recovery after restart (UAD-E18-WP03-T01-ST01, #1367).

Exercises the parent T01 disposable three-schema transaction harness
(``tests/integration/verify-atomic-evidence-catalog-r/e18_wp03_inventory_transaction.py``)
against the synthetic ST01 fixture bundle at
``tests/fixtures/quality/e18-wp03-st01/verify_transaction_recovery_afte.json``:
  - Commit synthetic hardware, software, and unverified/unknown observations into
    the disposable three-schema store (``user_data``, ``hardware_catalog``,
    ``software_catalog``).
  - Restart ONLY the disposable database connection (``reopen()``) while leaving
    adjacent non-DB state untouched.
  - Replay the same idempotency key ``(tenant_id, source_id, source_record_id)``
    deterministically using a frozen UTC clock (``2026-01-15T12:00:00Z``),
    logical tick counter, fixed integer PRNG seed, canonical sorted JSON, and
    mocked socket/process spies.
  - Expect exactly ONE durable observation and ONE raw-evidence pointer after
    replay, with zero orphan records and fail-closed negative controls.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import random
import socket
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
HARNESS_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "verify-atomic-evidence-catalog-r"
    / "e18_wp03_inventory_transaction.py"
)
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp03-st01"
    / "verify_transaction_recovery_afte.json"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
FROZEN_CLOCK_BASE = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


def _load_parent_tx_module():
    name = "e18_wp03_st01_parent_inventory_transaction"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


tx_mod = _load_parent_tx_module()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


@dataclass
class LogicalTickClock:
    """Deterministic frozen UTC clock driven strictly by logical tick increments."""

    base: datetime = FROZEN_CLOCK_BASE
    tick: int = 0

    def at_tick(self, tick: int) -> str:
        assert tick >= self.tick, f"logical tick must be monotonic: {tick} < {self.tick}"
        self.tick = tick
        return (self.base + timedelta(seconds=self.tick)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture()
def offline_spies(monkeypatch: pytest.MonkeyPatch) -> dict[str, list]:
    """Fail closed if any network socket or external subprocess is attempted."""
    calls: dict[str, list] = {"socket": [], "subprocess": []}

    def _forbid_socket(*args, **kwargs):
        calls["socket"].append((args, kwargs))
        raise AssertionError("network socket access forbidden in offline ST01 tests")

    def _forbid_subprocess(*args, **kwargs):
        calls["subprocess"].append((args, kwargs))
        raise AssertionError("external subprocess execution forbidden in offline ST01 tests")

    monkeypatch.setattr(socket, "create_connection", _forbid_socket)
    monkeypatch.setattr(subprocess, "run", _forbid_subprocess)
    return calls


@pytest.fixture()
def seeded_store(tmp_path: Path, offline_spies: dict[str, list]):
    store = tx_mod.DisposableThreeSchemaStore(tmp_path / "disposable-db")
    for tenant in FIXTURE["seeded_tenants"]:
        store.seed_tenant(
            tenant["tenant_id"],
            member_id=tenant.get("member_id"),
            passive_discovery_consent=bool(tenant.get("passive_discovery_consent", True)),
            compute_opt_in=bool(tenant.get("compute_opt_in", False)),
            created_at=tenant.get("created_at", FIXTURE["frozen_clock_utc"]),
        )
    for device in FIXTURE["seeded_devices"]:
        store.seed_device(
            device["device_id"],
            device["tenant_id"],
            created_at=device.get("created_at", FIXTURE["frozen_clock_utc"]),
        )
    for hw in FIXTURE["seeded_hardware_catalog"]:
        store.insert_hardware_product(hw)
    for sw in FIXTURE["seeded_software_catalog"]:
        store.insert_software_release(sw)
    yield store
    assert offline_spies["socket"] == []
    assert offline_spies["subprocess"] == []
    assert store.spy.count == 0
    store.reset()


def _count_idempotency_key_rows(store, tenant_id: str, source_id: str, source_record_id: str) -> dict[str, int]:
    obs_count = int(
        store.conn.execute(
            """
            SELECT count(*) FROM user_data.observations
             WHERE tenant_id = ? AND source_id = ? AND source_record_id = ?
            """,
            (tenant_id, source_id, source_record_id),
        ).fetchone()[0]
    )
    env_count = int(
        store.conn.execute(
            """
            SELECT count(*) FROM user_data.raw_envelopes
             WHERE tenant_id = ? AND source_id = ? AND source_record_id = ?
            """,
            (tenant_id, source_id, source_record_id),
        ).fetchone()[0]
    )
    inst_count = int(
        store.conn.execute(
            """
            SELECT count(*) FROM user_data.software_installations
             WHERE tenant_id = ? AND source_id = ? AND source_record_id = ?
            """,
            (tenant_id, source_id, source_record_id),
        ).fetchone()[0]
    )
    return {
        "observations": obs_count,
        "raw_envelopes": env_count,
        "software_installations": inst_count,
    }


def _mutate_case(neg_case: dict) -> dict:
    base_case = next(
        c for c in FIXTURE["recovery_cases"] if c["case_id"] == neg_case["base_case_id"]
    )
    payload = copy.deepcopy(base_case["payload"])
    payload.update(copy.deepcopy(neg_case["mutation"]))
    return payload


# ---------------------------------------------------------------------------
# 1. Deliverables, synthetic hygiene, frozen clock, and SQL contract integrity
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_sql_contracts() -> None:
    assert HARNESS_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert not (ROOT / "db").exists()

    for rel_dir in (
        "tests/contracts",
        "tests/fixtures",
        "tests/fixtures/quality",
        "tests/fixtures/quality/e18-wp03-st01",
    ):
        assert not (ROOT / rel_dir / "__init__.py").exists(), rel_dir

    assert FIXTURE["work_item"] == "UAD-E18-WP03-T01-ST01"
    assert FIXTURE["issue"] == 1367
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP03-T01"
    assert FIXTURE["parent_issue"] == 1345
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(FIXTURE["prng_seed"], int)

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_obs = set(obs_schema["required"])
    for case in FIXTURE["recovery_cases"]:
        payload = case["payload"]
        assert required_obs <= payload.keys()
        for uid_field in ("tenant_id", "device_id", "envelope_id", "observation_id", "source_id"):
            assert tx_mod.UUID_RE.fullmatch(payload[uid_field]), uid_field
        assert tx_mod.find_forbidden_key(payload, tx_mod.FORBIDDEN_WORKLOAD_KEYS) is None

    assert tx_mod.check_postgres_sql_contracts() == []


# ---------------------------------------------------------------------------
# 2. Primary acceptance criterion: restart disposable DB + replay idempotency
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["recovery_cases"],
    ids=[c["case_id"] for c in FIXTURE["recovery_cases"]],
)
def test_st01_restart_only_disposable_db_and_replay_yields_one_observation_and_one_raw_pointer(
    seeded_store, tmp_path: Path, case: dict
) -> None:
    clock = LogicalTickClock()
    payload = copy.deepcopy(case["payload"])
    commit_ts = clock.at_tick(case["logical_commit_tick"])
    assert payload["ingested_at"] == commit_ts

    # Create an adjacent non-DB file outside pgdata to verify only the disposable DB restarts.
    neighbor_dir = tmp_path / "neighbor-service-state"
    neighbor_dir.mkdir()
    neighbor_file = neighbor_dir / "checkpoint.json"
    neighbor_content = tx_mod.canonical_json({"frozen_clock": FIXTURE["frozen_clock_utc"], "tick": 0})
    neighbor_file.write_text(neighbor_content, encoding="utf-8")

    committed = seeded_store.persist_atomic_observation(payload)
    assert committed["status"] == "committed"
    assert committed["committed"] is True
    assert committed["durable"] is True

    expected_sha256 = tx_mod.compute_payload_sha256(payload["raw_value"])
    assert committed["payload_sha256"] == expected_sha256

    counts_before_restart = seeded_store.table_counts()
    projection_before_restart = tx_mod.canonical_json(
        seeded_store.project_three_schemas(tenant_id=payload["tenant_id"])
    )

    # Restart ONLY the disposable database connection against persisted schema files and replay.
    for idx, replay_tick in enumerate(case["logical_replay_ticks"]):
        _ = clock.at_tick(replay_tick)
        seeded_store.reopen()

        replay_payload = copy.deepcopy(payload)
        if idx % 2 == 1:
            # Even when a retry wrapper assigns fresh transient UUIDs, the same idempotency
            # key must resolve back to the single durable observation & raw-evidence pointer.
            replay_payload["envelope_id"] = case["replay_override_envelope_id"]
            replay_payload["observation_id"] = case["replay_override_observation_id"]

        replay = seeded_store.persist_atomic_observation(replay_payload)
        assert replay["status"] == "idempotent_replay"
        assert replay["committed"] is False
        assert replay["durable"] is True
        assert replay["envelope_id"] == payload["envelope_id"]
        assert replay["observation_id"] == payload["observation_id"]
        assert replay["catalog_id"] == payload["catalog_id"]
        assert replay["payload_sha256"] == expected_sha256

        key_counts = _count_idempotency_key_rows(
            seeded_store,
            payload["tenant_id"],
            payload["source_id"],
            payload["source_record_id"],
        )
        assert key_counts["observations"] == case["expected_observations_after_replay"] == 1
        assert key_counts["raw_envelopes"] == case["expected_raw_envelopes_after_replay"] == 1
        assert (
            key_counts["software_installations"]
            == case["expected_software_installations_after_replay"]
        )

    assert seeded_store.table_counts() == counts_before_restart
    projection_after_restart = tx_mod.canonical_json(
        seeded_store.project_three_schemas(tenant_id=payload["tenant_id"])
    )
    assert projection_after_restart == projection_before_restart
    assert neighbor_file.read_text(encoding="utf-8") == neighbor_content

    rt = seeded_store.round_trip_seeded_uuids(payload["tenant_id"], payload["device_id"])
    assert len(rt["observations"]) == 1
    bound = rt["observations"][0]
    assert bound["observation"]["observation_id"] == payload["observation_id"]
    assert bound["raw_envelope"]["envelope_id"] == payload["envelope_id"]
    assert bound["observation"]["envelope_id"] == bound["raw_envelope"]["envelope_id"]
    assert bound["raw_envelope"]["payload_sha256"] == expected_sha256


# ---------------------------------------------------------------------------
# 3. Deterministic PRNG replay across multiple restarts preserves projections
# ---------------------------------------------------------------------------


def test_st01_deterministic_prng_multi_restart_replay_preserves_canonical_projections(
    seeded_store,
) -> None:
    for case in FIXTURE["recovery_cases"]:
        res = seeded_store.persist_atomic_observation(copy.deepcopy(case["payload"]))
        assert res["status"] == "committed"

    baseline_counts = seeded_store.table_counts()
    assert baseline_counts["user_data.observations"] == 3
    assert baseline_counts["user_data.raw_envelopes"] == 3
    assert baseline_counts["user_data.software_installations"] == 1

    tenant_ids = [t["tenant_id"] for t in FIXTURE["seeded_tenants"]]
    baseline_projections = {
        tid: tx_mod.canonical_json(seeded_store.project_three_schemas(tenant_id=tid))
        for tid in tenant_ids
    }

    rng = random.Random(FIXTURE["prng_seed"])
    clock = LogicalTickClock(tick=10)
    for restart_round in range(3):
        seeded_store.reopen()
        shuffled_cases = list(FIXTURE["recovery_cases"])
        rng.shuffle(shuffled_cases)
        for case in shuffled_cases:
            _ = clock.at_tick(clock.tick + 1)
            payload = case["payload"]
            replay = seeded_store.persist_atomic_observation(copy.deepcopy(payload))
            assert replay["status"] == "idempotent_replay"
            assert replay["committed"] is False
            assert replay["durable"] is True
            assert replay["envelope_id"] == payload["envelope_id"]
            assert replay["observation_id"] == payload["observation_id"]

            key_counts = _count_idempotency_key_rows(
                seeded_store,
                payload["tenant_id"],
                payload["source_id"],
                payload["source_record_id"],
            )
            assert key_counts["observations"] == 1
            assert key_counts["raw_envelopes"] == 1

        assert seeded_store.table_counts() == baseline_counts, f"round {restart_round}"
        for tid in tenant_ids:
            assert (
                tx_mod.canonical_json(seeded_store.project_three_schemas(tenant_id=tid))
                == baseline_projections[tid]
            )

    # Unverified/unknown record must retain explicit nulls after restarts & replays.
    beta_rt = seeded_store.round_trip_seeded_uuids(
        FIXTURE["seeded_tenants"][1]["tenant_id"],
        FIXTURE["seeded_devices"][1]["device_id"],
    )
    assert len(beta_rt["observations"]) == 1
    obs = beta_rt["observations"][0]["observation"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["verification_state"] == "unverified"
    assert obs["normalized_value"]["vram_bytes"] is None
    assert obs["normalized_value"]["compute_eligible"] is None


# ---------------------------------------------------------------------------
# 4. Fail-closed negative controls across disposable database restarts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "neg_case",
    FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed_across_restart(
    seeded_store, neg_case: dict
) -> None:
    for case in FIXTURE["recovery_cases"]:
        seeded_store.persist_atomic_observation(copy.deepcopy(case["payload"]))

    before_counts = seeded_store.table_counts()
    tenant_ids = [t["tenant_id"] for t in FIXTURE["seeded_tenants"]]
    before_proj = {
        tid: tx_mod.canonical_json(seeded_store.project_three_schemas(tenant_id=tid))
        for tid in tenant_ids
    }

    seeded_store.reopen()
    mutated = _mutate_case(neg_case)
    with pytest.raises(tx_mod.TransactionBoundaryError) as exc_info:
        seeded_store.persist_atomic_observation(mutated)

    assert exc_info.value.code == neg_case["expected_error_code"]
    assert seeded_store.table_counts() == before_counts
    for tid in tenant_ids:
        assert (
            tx_mod.canonical_json(seeded_store.project_three_schemas(tenant_id=tid))
            == before_proj[tid]
        )

    base_payload = next(
        c["payload"] for c in FIXTURE["recovery_cases"] if c["case_id"] == neg_case["base_case_id"]
    )
    key_counts = _count_idempotency_key_rows(
        seeded_store,
        base_payload["tenant_id"],
        base_payload["source_id"],
        base_payload["source_record_id"],
    )
    assert key_counts["observations"] == 1
    assert key_counts["raw_envelopes"] == 1

    if neg_case["expected_error_code"] == "unsupported_input":
        assert len(seeded_store.unsupported_ledger) == 1
        assert seeded_store.unsupported_ledger[0]["disposition"] == "unsupported"


def test_st01_rolled_back_tx_leaves_zero_records_across_restart_then_commits_cleanly(
    seeded_store,
) -> None:
    control = FIXTURE["rollback_recovery_control"]
    payload = copy.deepcopy(control["payload"])

    with pytest.raises(tx_mod.InjectedTransactionFailure):
        seeded_store.persist_atomic_observation(
            payload, inject_failure_stage=control["inject_failure_stage"]
        )

    assert _count_idempotency_key_rows(
        seeded_store,
        payload["tenant_id"],
        payload["source_id"],
        payload["source_record_id"],
    ) == {"observations": 0, "raw_envelopes": 0, "software_installations": 0}

    # Restart disposable DB: rolled-back transaction must remain completely absent.
    seeded_store.reopen()
    assert _count_idempotency_key_rows(
        seeded_store,
        payload["tenant_id"],
        payload["source_id"],
        payload["source_record_id"],
    ) == {"observations": 0, "raw_envelopes": 0, "software_installations": 0}

    # Re-sending valid payload commits cleanly, and a subsequent restart + replay is idempotent.
    committed = seeded_store.persist_atomic_observation(payload)
    assert committed["status"] == "committed"
    seeded_store.reopen()
    replayed = seeded_store.persist_atomic_observation(payload)
    assert replayed["status"] == "idempotent_replay"
    assert _count_idempotency_key_rows(
        seeded_store,
        payload["tenant_id"],
        payload["source_id"],
        payload["source_record_id"],
    ) == {"observations": 1, "raw_envelopes": 1, "software_installations": 0}


def test_st01_cross_tenant_same_source_record_id_isolated_after_restart(seeded_store) -> None:
    alpha_payload = copy.deepcopy(FIXTURE["recovery_cases"][0]["payload"])
    seeded_store.persist_atomic_observation(alpha_payload)
    seeded_store.reopen()

    beta_tenant = FIXTURE["seeded_tenants"][1]["tenant_id"]
    beta_device = FIXTURE["seeded_devices"][1]["device_id"]
    beta_payload = copy.deepcopy(alpha_payload)
    beta_payload["tenant_id"] = beta_tenant
    beta_payload["device_id"] = beta_device
    beta_payload["envelope_id"] = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f9801"
    beta_payload["observation_id"] = "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c9801"

    beta_commit = seeded_store.persist_atomic_observation(beta_payload)
    assert beta_commit["status"] == "committed"

    seeded_store.reopen()
    alpha_replay = seeded_store.persist_atomic_observation(alpha_payload)
    beta_replay = seeded_store.persist_atomic_observation(beta_payload)
    assert alpha_replay["status"] == "idempotent_replay"
    assert beta_replay["status"] == "idempotent_replay"
    assert alpha_replay["observation_id"] == alpha_payload["observation_id"]
    assert beta_replay["observation_id"] == beta_payload["observation_id"]

    assert _count_idempotency_key_rows(
        seeded_store,
        alpha_payload["tenant_id"],
        alpha_payload["source_id"],
        alpha_payload["source_record_id"],
    ) == {"observations": 1, "raw_envelopes": 1, "software_installations": 0}
    assert _count_idempotency_key_rows(
        seeded_store,
        beta_payload["tenant_id"],
        beta_payload["source_id"],
        beta_payload["source_record_id"],
    ) == {"observations": 1, "raw_envelopes": 1, "software_installations": 0}


def test_st01_missing_persisted_user_data_file_after_restart_never_fabricates_state(
    seeded_store,
) -> None:
    payload = copy.deepcopy(FIXTURE["recovery_cases"][0]["payload"])
    assert seeded_store.persist_atomic_observation(payload)["status"] == "committed"

    seeded_store.close()
    user_data_file = seeded_store.pgdata_dir / "user_data.sqlite3"
    assert user_data_file.is_file()
    user_data_file.unlink()

    seeded_store.reopen()
    assert seeded_store.table_counts()["user_data.observations"] == 0
    assert seeded_store.table_counts()["user_data.raw_envelopes"] == 0
    with pytest.raises(tx_mod.TenantIsolationError):
        seeded_store.round_trip_seeded_uuids(payload["tenant_id"], payload["device_id"])
