"""Offline contract & integration tests for UAD-E18-WP03-T01 (#1345).

Verifies atomic observation, raw-evidence pointer, and hardware/software
catalog reference persistence across separated ``user_data``,
``hardware_catalog``, and ``software_catalog`` projections using Python 3.12+
standard library + pytest only, 100% offline with synthetic fixtures.

Optional live PostgreSQL 16+ verification runs only when
``UAD_TEST_PG_CONTAINER`` or ``UAD_TEST_PG_DSN`` is explicitly configured;
otherwise it is skipped (never reported as passed).
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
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
    ROOT / "tests" / "fixtures" / "observations" / "e18-wp03-atomic-evidence-catalog-r.json"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_harness():
    name = "e18_wp03_inventory_transaction"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


tx_mod = _load_harness()
FIXTURE = tx_mod.load_fixture(FIXTURE_PATH)


@pytest.fixture()
def sandbox_store(tmp_path: Path):
    store = tx_mod.DisposableThreeSchemaStore(tmp_path / "disposable-db")
    store.seed_from_fixture(FIXTURE)
    yield store
    store.reset()


def _mutated_case(neg_case: dict) -> dict:
    mutation = neg_case["mutation"]
    base = next(
        t for t in FIXTURE["valid_transactions"] if t["case_id"] == mutation["base_case_id"]
    )
    payload = copy.deepcopy(base)
    payload.update(copy.deepcopy(mutation))
    payload.pop("base_case_id", None)
    return payload


# ---------------------------------------------------------------------------
# 1. Deliverables, uniqueness, synthetic hygiene, and SQL contract integrity
# ---------------------------------------------------------------------------


def test_deliverables_repo_layout_and_synthetic_hygiene() -> None:
    assert HARNESS_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert not (ROOT / "db").exists()

    for rel_dir in (
        "tests/contracts",
        "tests/integration",
        "tests/integration/verify-atomic-evidence-catalog-r",
        "tests/fixtures",
        "tests/fixtures/observations",
    ):
        assert not (ROOT / rel_dir / "__init__.py").exists(), rel_dir

    assert FIXTURE["work_item"] == "UAD-E18-WP03-T01"
    assert FIXTURE["issue"] == 1345
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP03"
    assert FIXTURE["parent_issue"] == 1324
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_obs = set(obs_schema["required"])
    for valid_tx in FIXTURE["valid_transactions"]:
        assert required_obs <= valid_tx.keys()
        for uid_field in ("tenant_id", "device_id", "envelope_id", "observation_id", "source_id"):
            assert tx_mod.UUID_RE.fullmatch(valid_tx[uid_field]), uid_field
        assert tx_mod.find_forbidden_key(valid_tx, tx_mod.FORBIDDEN_WORKLOAD_KEYS) is None


def test_postgres_sql_contracts_pass_and_three_schema_files_isolated(sandbox_store) -> None:
    assert tx_mod.check_postgres_sql_contracts() == []
    assert (sandbox_store.pgdata_dir / "user_data.sqlite3").is_file()
    assert (sandbox_store.pgdata_dir / "hardware_catalog.sqlite3").is_file()
    assert (sandbox_store.pgdata_dir / "software_catalog.sqlite3").is_file()


# ---------------------------------------------------------------------------
# 2. Atomic positive commits, round-trip seeded UUIDs, and 3-schema projections
# ---------------------------------------------------------------------------


def test_atomic_commit_round_trips_seeded_uuids_and_all_three_schema_projections(
    sandbox_store,
) -> None:
    results = [
        sandbox_store.persist_atomic_observation(tx) for tx in FIXTURE["valid_transactions"]
    ]
    assert all(r["status"] == "committed" and r["committed"] is True for r in results)
    assert sandbox_store.spy.count == 0

    counts = sandbox_store.table_counts()
    assert counts["user_data.tenants"] == 2
    assert counts["user_data.devices"] == 2
    assert counts["user_data.raw_envelopes"] == 3
    assert counts["user_data.observations"] == 3
    assert counts["user_data.software_installations"] == 1
    assert counts["hardware_catalog.hardware_products"] == 2
    assert counts["software_catalog.software_releases"] == 1

    alpha_tenant = FIXTURE["seeded_tenants"][0]["tenant_id"]
    alpha_device = FIXTURE["seeded_devices"][0]["device_id"]
    beta_tenant = FIXTURE["seeded_tenants"][1]["tenant_id"]
    beta_device = FIXTURE["seeded_devices"][1]["device_id"]

    rt_alpha = sandbox_store.round_trip_seeded_uuids(alpha_tenant, alpha_device)
    assert rt_alpha["tenant_id"] == alpha_tenant
    assert rt_alpha["device_id"] == alpha_device
    assert len(rt_alpha["observations"]) == 2

    hw_bound = next(
        o
        for o in rt_alpha["observations"]
        if o["observation"]["catalog_kind"] == "hardware_catalog"
    )
    assert hw_bound["raw_envelope"]["envelope_id"] == hw_bound["observation"]["envelope_id"]
    assert hw_bound["raw_envelope"]["payload_sha256"] == tx_mod.compute_payload_sha256(
        FIXTURE["valid_transactions"][0]["raw_value"]
    )
    assert hw_bound["raw_envelope"]["raw_value"] == FIXTURE["valid_transactions"][0]["raw_value"]
    assert hw_bound["resolved_catalog_reference"]["product_id"] == hw_bound["observation"]["catalog_id"]
    assert hw_bound["resolved_catalog_reference"]["model_name"] == "Example CPU E18-A"
    assert hw_bound["observation"]["normalized_value"]["physical_cores"] is None
    assert hw_bound["observation"]["normalized_value"]["physical_cores_state"] == "unknown"

    sw_bound = next(
        o
        for o in rt_alpha["observations"]
        if o["observation"]["catalog_kind"] == "software_catalog"
    )
    assert sw_bound["raw_envelope"]["envelope_id"] == sw_bound["observation"]["envelope_id"]
    assert sw_bound["resolved_catalog_reference"]["release_id"] == sw_bound["observation"]["catalog_id"]
    assert (
        sw_bound["resolved_catalog_reference"]["canonical_purl"]
        == "pkg:generic/example-passive-inventory-client@1.4.2"
    )
    installs = rt_alpha["projections"]["user_data"]["software_installations"]
    assert len(installs) == 1
    assert installs[0]["envelope_id"] == sw_bound["raw_envelope"]["envelope_id"]
    assert installs[0]["software_catalog_id"] == sw_bound["resolved_catalog_reference"]["release_id"]

    # Unverified / unknown record keeps null/unknown explicit (never coerced to 0 or False).
    rt_beta = sandbox_store.round_trip_seeded_uuids(beta_tenant, beta_device)
    assert len(rt_beta["observations"]) == 1
    unknown_item = rt_beta["observations"][0]
    assert unknown_item["observation"]["catalog_id"] is None
    assert unknown_item["observation"]["match_confidence"] is None
    assert unknown_item["observation"]["verification_state"] == "unverified"
    assert unknown_item["observation"]["quality"]["state"] == "unknown"
    assert unknown_item["observation"]["normalized_value"]["vram_bytes"] is None
    assert unknown_item["observation"]["normalized_value"]["compute_eligible"] is None
    assert unknown_item["resolved_catalog_reference"] is None

    # Tenant isolation & catalog separation across all three schema projections.
    alpha_proj = sandbox_store.project_three_schemas(tenant_id=alpha_tenant)
    beta_proj = sandbox_store.project_three_schemas(tenant_id=beta_tenant)
    assert len(alpha_proj["user_data"]["observations"]) == 2
    assert len(alpha_proj["user_data"]["raw_envelopes"]) == 2
    assert len(alpha_proj["user_data"]["software_installations"]) == 1
    assert {o["tenant_id"] for o in alpha_proj["user_data"]["observations"]} == {alpha_tenant}

    assert len(beta_proj["user_data"]["observations"]) == 1
    assert len(beta_proj["user_data"]["raw_envelopes"]) == 1
    assert len(beta_proj["user_data"]["software_installations"]) == 0
    assert {o["tenant_id"] for o in beta_proj["user_data"]["observations"]} == {beta_tenant}

    unset_proj = sandbox_store.project_three_schemas(tenant_id=None)
    assert unset_proj["user_data"]["observations"] == []
    assert unset_proj["user_data"]["raw_envelopes"] == []
    assert sandbox_store.project_three_schemas(tenant_id="00000000-0000-4000-8000-000000009999")["user_data"]["observations"] == []
    assert len(unset_proj["hardware_catalog"]["hardware_products"]) == 2
    assert len(unset_proj["software_catalog"]["software_releases"]) == 1
    for schema_key in ("hardware_catalog", "software_catalog"):
        assert (
            tx_mod.find_forbidden_key(
                unset_proj[schema_key],
                tx_mod.FORBIDDEN_CATALOG_KEYS,
                forbid_serial_substring=True,
            )
            is None
        )


# ---------------------------------------------------------------------------
# 3. Negative controls: constraint rejections & failure rollbacks leave 0 orphans
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "neg_case",
    FIXTURE["negative_cases"],
    ids=[c["case_id"] for c in FIXTURE["negative_cases"]],
)
def test_negative_cases_reject_and_leave_zero_orphan_records(
    sandbox_store, neg_case: dict
) -> None:
    # Seed one valid observation first to verify existing rows remain untouched.
    sandbox_store.persist_atomic_observation(FIXTURE["valid_transactions"][0])
    before_counts = sandbox_store.table_counts()

    mutated = _mutated_case(neg_case)
    with pytest.raises(tx_mod.TransactionBoundaryError) as exc_info:
        sandbox_store.persist_atomic_observation(
            mutated,
            inject_failure_stage=neg_case.get("inject_failure_stage"),
        )

    assert exc_info.value.code == neg_case["expected_error_code"]
    assert sandbox_store.table_counts() == before_counts

    orphan_env = sandbox_store.conn.execute(
        "SELECT count(*) FROM user_data.raw_envelopes WHERE envelope_id = ?",
        (mutated["envelope_id"],),
    ).fetchone()[0]
    orphan_obs = sandbox_store.conn.execute(
        "SELECT count(*) FROM user_data.observations WHERE observation_id = ?",
        (mutated["observation_id"],),
    ).fetchone()[0]
    assert orphan_env == 0
    assert orphan_obs == 0

    if neg_case["expected_error_code"] == "unsupported_input":
        assert len(sandbox_store.unsupported_ledger) == 1
        entry = sandbox_store.unsupported_ledger[0]
        assert entry["disposition"] == "unsupported"
        assert entry["reason"]


def test_before_commit_failure_and_software_installations_check_leave_zero_orphans(
    sandbox_store,
) -> None:
    before_counts = sandbox_store.table_counts()

    sw_tx = copy.deepcopy(FIXTURE["valid_transactions"][1])
    with pytest.raises(tx_mod.InjectedTransactionFailure):
        sandbox_store.persist_atomic_observation(sw_tx, inject_failure_stage="before_commit")
    assert sandbox_store.table_counts() == before_counts

    # Induce local CHECK constraint failure on user_data.software_installations
    # (software_catalog_id is NULL while match_confidence is non-NULL) after
    # raw_envelopes and observations inserts inside the same transaction.
    bad_sw_install = copy.deepcopy(FIXTURE["valid_transactions"][1])
    bad_sw_install["envelope_id"] = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f1388"
    bad_sw_install["observation_id"] = "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c1388"
    bad_sw_install["installation_id"] = "3c4d5e6f-0000-4000-8000-000000001388"
    bad_sw_install["source_record_id"] = "synthetic-sw-install-check-fail"
    bad_sw_install["catalog_kind"] = None
    bad_sw_install["catalog_id"] = None
    bad_sw_install["match_confidence"] = 0.77
    with pytest.raises(tx_mod.TransactionBoundaryError) as exc_info:
        sandbox_store.persist_atomic_observation(bad_sw_install)
    assert exc_info.value.code == "constraint_violation"
    assert sandbox_store.table_counts() == before_counts


def test_invalid_payload_sha256_and_unsupported_kind_rejected_and_recorded(sandbox_store) -> None:
    before_counts = sandbox_store.table_counts()

    bad_sha = copy.deepcopy(FIXTURE["valid_transactions"][0])
    bad_sha["envelope_id"] = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f1389"
    bad_sha["observation_id"] = "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c1389"
    bad_sha["source_record_id"] = "synthetic-bad-sha"
    bad_sha["payload_sha256"] = "short-invalid-sha"
    with pytest.raises(tx_mod.TransactionBoundaryError) as exc_info:
        sandbox_store.persist_atomic_observation(bad_sha)
    assert exc_info.value.code == "constraint_violation"
    assert sandbox_store.table_counts() == before_counts

    bad_kind = copy.deepcopy(FIXTURE["valid_transactions"][0])
    bad_kind["kind"] = "active_compute_benchmark"
    bad_kind["case_id"] = "TX-UNSUPPORTED-KIND"
    with pytest.raises(tx_mod.UnsupportedInputError):
        sandbox_store.persist_atomic_observation(bad_kind)
    assert sandbox_store.table_counts() == before_counts
    assert any(
        item["field"] == "kind" and item["disposition"] == "unsupported"
        for item in sandbox_store.unsupported_ledger
    )


# ---------------------------------------------------------------------------
# 4. Catalog boundary, passive-only guard, and idempotency across DB restart
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "probe",
    FIXTURE["forbidden_catalog_contamination_probes"],
    ids=[p["case_id"] for p in FIXTURE["forbidden_catalog_contamination_probes"]],
)
def test_catalog_schemas_reject_unit_and_tenant_keys(sandbox_store, probe: dict) -> None:
    before_counts = sandbox_store.table_counts()
    with pytest.raises(tx_mod.CatalogContaminationError) as exc_info:
        if probe["target_schema"] == "hardware_catalog":
            sandbox_store.insert_hardware_product(probe["payload"])
        else:
            sandbox_store.insert_software_release(probe["payload"])
    assert exc_info.value.details["forbidden_key"] == probe["forbidden_key"]
    assert sandbox_store.table_counts() == before_counts


def test_passive_discovery_rejects_workload_keys_and_unopted_compute(sandbox_store) -> None:
    before_counts = sandbox_store.table_counts()

    for bad_key in ("benchmark", "start_compute", "project_attach", "fold_slot_start"):
        payload = copy.deepcopy(FIXTURE["valid_transactions"][0])
        payload["envelope_id"] = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f1370"
        payload["observation_id"] = "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c1370"
        payload["source_record_id"] = f"synthetic-workload-{bad_key}"
        payload["raw_value"][bad_key] = True
        with pytest.raises(tx_mod.PassiveDiscoveryViolationError):
            sandbox_store.persist_atomic_observation(payload)

    non_passive = copy.deepcopy(FIXTURE["valid_transactions"][0])
    non_passive["envelope_id"] = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f1371"
    non_passive["observation_id"] = "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c1371"
    non_passive["source_record_id"] = "synthetic-non-passive"
    non_passive["passive_only"] = False
    with pytest.raises(tx_mod.PassiveDiscoveryViolationError):
        sandbox_store.persist_atomic_observation(non_passive)

    assert sandbox_store.spy.count == 0
    assert sandbox_store.table_counts() == before_counts

    # Separate compute opt-in tenant allows recording compute_opt_in=True while remaining passive.
    opted_tenant = "0d1a5d43-6c4e-4f41-9a55-1f6f0e5c1345"
    opted_device = "35941709-aeca-49bd-bad5-7bda6f211345"
    sandbox_store.seed_tenant(
        opted_tenant,
        member_id="1d1a5d43-6c4e-4f41-9a55-1f6f0e5c1345",
        passive_discovery_consent=True,
        compute_opt_in=True,
    )
    sandbox_store.seed_device(opted_device, opted_tenant)
    opted_payload = copy.deepcopy(FIXTURE["valid_transactions"][0])
    opted_payload["tenant_id"] = opted_tenant
    opted_payload["device_id"] = opted_device
    opted_payload["envelope_id"] = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f1372"
    opted_payload["observation_id"] = "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c1372"
    opted_payload["source_record_id"] = "synthetic-opted-passive"
    opted_payload["compute_opt_in"] = True
    res = sandbox_store.persist_atomic_observation(opted_payload)
    assert res["status"] == "committed"
    assert sandbox_store.spy.count == 0


def test_postgres_sql_contract_checker_catches_regressions() -> None:
    m0001 = tx_mod.MIGRATION_0001_PATH.read_text(encoding="utf-8")
    assert "cross-schema FK" in " ".join(
        tx_mod.check_postgres_sql_contracts(
            overrides={
                "0001": m0001.replace(
                    "catalog_id uuid NULL,",
                    "catalog_id uuid NULL REFERENCES hardware_catalog.hardware_products (product_id),",
                )
            }
        )
    )
    assert "FORCE ROW LEVEL SECURITY" in " ".join(
        tx_mod.check_postgres_sql_contracts(
            overrides={
                "0001": m0001.replace(
                    "ALTER TABLE user_data.raw_envelopes FORCE ROW LEVEL SECURITY;",
                    "",
                )
            }
        )
    )


def test_restart_disposable_db_and_replay_idempotency_key_and_conflict(sandbox_store) -> None:
    tx = copy.deepcopy(FIXTURE["valid_transactions"][0])
    first = sandbox_store.persist_atomic_observation(tx)
    assert first["status"] == "committed"
    counts_after_commit = sandbox_store.table_counts()

    # Restart only the disposable database connection against persisted files.
    sandbox_store.reopen()
    replay = sandbox_store.persist_atomic_observation(tx)
    assert replay["status"] == "idempotent_replay"
    assert replay["committed"] is False
    assert replay["durable"] is True
    assert replay["envelope_id"] == tx["envelope_id"]
    assert replay["observation_id"] == tx["observation_id"]
    assert sandbox_store.table_counts() == counts_after_commit

    # Conflicting payload for the same idempotency key must fail closed.
    conflicting = copy.deepcopy(tx)
    conflicting["envelope_id"] = "6a0b8f3e-2c1d-4e5f-8a9b-0c1d2e3f1377"
    conflicting["observation_id"] = "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c1377"
    conflicting["raw_value"] = {"label": "Example CPU Mutated", "logical_cpus": 32}
    with pytest.raises(tx_mod.IdempotencyConflictError):
        sandbox_store.persist_atomic_observation(conflicting)
    assert sandbox_store.table_counts() == counts_after_commit


def test_sandbox_reset_leaves_neighbor_directory_untouched(tmp_path: Path) -> None:
    neighbor = tmp_path / "neighbor-state"
    neighbor.mkdir()
    marker = neighbor / "keep.txt"
    marker.write_text("synthetic-neighbor", encoding="utf-8")

    store = tx_mod.DisposableThreeSchemaStore(tmp_path / "target-sandbox")
    store.seed_from_fixture(FIXTURE)
    assert store.sandbox_dir.is_dir()
    store.reset()
    assert not store.sandbox_dir.exists()
    assert marker.is_file()


def test_cli_offline_only_json_and_live_guard(capsys, monkeypatch) -> None:
    assert tx_mod.main(["--offline-only", "--json"]) == 0
    out = capsys.readouterr().out
    assert "SKIP live checks (--offline-only)" in out
    payload = json.loads(out.split("SKIP live checks", 1)[0].strip())
    assert payload["mode"] == "offline-disposable"
    assert payload["sql_contracts_ok"] is True
    assert payload["committed_count"] == len(FIXTURE["valid_transactions"])
    assert payload["rejected_count"] == len(FIXTURE["negative_cases"])
    assert payload["unsupported_count"] == 2
    assert payload["replay_status"] == "idempotent_replay"
    assert payload["workload_spy_count"] == 0

    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    assert tx_mod.main([]) == 2


@pytest.mark.skipif(
    tx_mod.admin_from_env() is None,
    reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN",
)
def test_live_disposable_postgres_atomic_persistence() -> None:
    report = tx_mod.run_live_postgres(tx_mod.admin_from_env(), FIXTURE)
    assert report["orphan_count"] == 0
    assert report["observations"] == 1
    assert report["raw_envelopes"] == 1
