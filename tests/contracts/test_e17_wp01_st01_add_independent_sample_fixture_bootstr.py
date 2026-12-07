"""Offline stdlib-only contract tests for UAD-E17-WP01-T01-ST01 (#1301).

Exercises the deterministic synthetic BOINC and Folding@home source payloads,
non-production sandbox README, and every positive scenario and negative control
in ``dev/boot-a-pinned-disposable-local-stack/fixtures/st01_sample_fixture_bootstrap_cases.json``
against the parent T01 module
(``dev/boot-a-pinned-disposable-local-stack/e17_wp01_boot_a_pinned_disposable_local_stack.py``).
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

STACK_DIR = ROOT / "dev" / "boot-a-pinned-disposable-local-stack"
FIXTURES_DIR = STACK_DIR / "fixtures"
README_PATH = STACK_DIR / "README.md"
MODULE_PATH = STACK_DIR / "e17_wp01_boot_a_pinned_disposable_local_stack.py"
BOINC_FIXTURE_PATH = FIXTURES_DIR / "boinc_synthetic_observations.json"
FAH_FIXTURE_PATH = FIXTURES_DIR / "fah_synthetic_observations.json"
ST01_CASES_PATH = FIXTURES_DIR / "st01_sample_fixture_bootstrap_cases.json"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a Python module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_module("uad_e17_wp01_t01_stack_st01", MODULE_PATH)


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _st01_spec() -> dict[str, Any]:
    return _load_json(ST01_CASES_PATH)


def _negative_controls() -> list[dict[str, Any]]:
    return _st01_spec()["negative_controls"]


def _resolve_error(name: str) -> type[Exception]:
    err_cls = getattr(T01_MOD, name)
    assert isinstance(err_cls, type) and issubclass(err_cls, Exception)
    return err_cls


def _assert_no_secret_patterns(text: str, label: str) -> None:
    for pattern, kind in SECRET_PATTERNS:
        assert pattern.search(text) is None, f"unexpected {kind} pattern in {label}"


def _write_mutated_fixture(
    tmp_path: Path, filename: str, mutator: Any
) -> Path:
    bundle = _load_json(FIXTURES_DIR / filename)
    mutator(bundle)
    out_path = tmp_path / f"mutated_{filename}"
    out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    return out_path


# ---------------------------------------------------------------------------
# README, fixture inventory, and synthetic safety contracts
# ---------------------------------------------------------------------------


def test_readme_marks_sandbox_non_production_and_documents_boundaries() -> None:
    assert README_PATH.is_file(), README_PATH
    readme_text = README_PATH.read_text(encoding="utf-8")
    spec = _st01_spec()

    assert spec["work_item"] == "UAD-E17-WP01-T01-ST01"
    assert spec["issue"] == 1301
    assert spec["non_production"] is True
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False

    for marker in spec["expected_readme_markers"]:
        assert marker in readme_text, f"missing README marker: {marker!r}"


def test_synthetic_source_fixtures_preserve_lineage_and_zero_secrets() -> None:
    spec = _st01_spec()
    for path in (README_PATH, BOINC_FIXTURE_PATH, FAH_FIXTURE_PATH, ST01_CASES_PATH):
        _assert_no_secret_patterns(path.read_text(encoding="utf-8"), str(path))

    for profile in spec["expected_source_profiles"]:
        fixture_path = FIXTURES_DIR / profile["filename"]
        assert fixture_path.is_file(), fixture_path
        bundle = _load_json(fixture_path)
        assert bundle["non_production"] is True
        assert bundle["source"] == profile["source"]
        observations = bundle["observations"]
        assert len(observations) == profile["expected_observation_count"]

        obs = observations[0]
        for key in T01_MOD.REQUIRED_OBSERVATION_KEYS:
            assert key in obs, f"missing {key!r} in {profile['filename']}"
        assert obs["source_record_id"] == profile["source_record_id"]
        assert obs["raw_value"]["synthetic_marker"] == profile["synthetic_marker"]
        assert obs["observed_at"] <= obs["ingested_at"]
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None

        normalized = obs["normalized_value"]
        assert normalized["lineage_group"] == profile["lineage_group"]
        assert normalized["derived_from_record_id"] == obs["source_record_id"]
        assert normalized["unverified"] is True
        assert normalized["passive_only"] is True
        assert normalized["compute_opt_in"] is False
        assert "unverified_source_claim" in obs["quality"]["reasons"]


# ---------------------------------------------------------------------------
# Positive ST01 bootstrap scenarios against parent T01 module
# ---------------------------------------------------------------------------


def test_both_source_fixtures_load_twice_with_identical_ids_digests_and_zero_workloads(
    tmp_path: Path,
) -> None:
    spec = _st01_spec()
    case = next(
        c
        for c in spec["positive_bootstrap_cases"]
        if c["case_id"] == "double_load_identical_ids_and_digests"
    )
    sandbox_name = case["sandbox_name"]
    boot_res = T01_MOD.boot(tmp_path, sandbox_name)
    assert boot_res["non_production"] is True
    assert boot_res["schemas"] == case["expected_schemas"]

    spy = T01_MOD.WorkloadSpy()
    loads = [
        T01_MOD.seed(tmp_path, sandbox_name, workload_spy=spy)
        for _ in range(case["loads"])
    ]

    assert len(loads) == 2
    first, second = loads
    assert first["records_loaded"] == case["expected_records_loaded"]
    assert second["records_loaded"] == case["expected_records_loaded"]
    assert first["source_counts"] == case["expected_source_counts"]
    assert second["source_counts"] == case["expected_source_counts"]
    assert first["logical_ids"] == second["logical_ids"]
    assert first["payload_digests"] == second["payload_digests"]
    assert first["workload_invocations"] == case["expected_workload_invocations"]
    assert second["workload_invocations"] == case["expected_workload_invocations"]
    assert spy.count == 0
    assert spy.invocations == []

    # Verify digests match canonical SHA-256 of each raw fixture payload.
    for fixture_path in (BOINC_FIXTURE_PATH, FAH_FIXTURE_PATH):
        bundle = _load_json(fixture_path)
        for obs in bundle["observations"]:
            expected_digest = T01_MOD.payload_sha256(obs["raw_value"])
            assert first["payload_digests"][obs["source_record_id"]] == expected_digest
            assert second["payload_digests"][obs["source_record_id"]] == expected_digest

    # Verify SQLite user_data state has no duplicates and preserves unverified/passive flags.
    sandbox_dir = Path(boot_res["sandbox_dir"])
    user_db = sandbox_dir / "pgdata" / "user_data.sqlite3"
    with sqlite3.connect(user_db) as conn:
        env_rows = conn.execute(
            "SELECT envelope_id, payload_sha256 FROM raw_envelopes ORDER BY source_record_id"
        ).fetchall()
        obs_rows = conn.execute(
            """
            SELECT source, source_record_id, catalog_id, match_confidence,
                   unverified, passive_only, compute_opt_in
            FROM observations
            ORDER BY source, source_record_id
            """
        ).fetchall()

    assert len(env_rows) == 2
    assert len(obs_rows) == 2
    for source, record_id, catalog_id, match_conf, unverified, passive_only, opt_in in obs_rows:
        assert source in case["expected_source_counts"]
        assert record_id in first["payload_digests"]
        assert catalog_id is None
        assert match_conf is None
        assert unverified == 1
        assert passive_only == 1
        assert opt_in == 0


def test_independent_source_loads_preserve_shared_device_and_distinct_lineage(
    tmp_path: Path,
) -> None:
    spec = _st01_spec()
    case = next(
        c
        for c in spec["positive_bootstrap_cases"]
        if c["case_id"] == "independent_single_source_replay"
    )
    sandbox_name = case["sandbox_name"]
    T01_MOD.boot(tmp_path, sandbox_name)

    spy = T01_MOD.WorkloadSpy()
    boinc_res = T01_MOD.seed(
        tmp_path, sandbox_name, fixture_paths=[BOINC_FIXTURE_PATH], workload_spy=spy
    )
    fah_res = T01_MOD.seed(
        tmp_path, sandbox_name, fixture_paths=[FAH_FIXTURE_PATH], workload_spy=spy
    )
    combined_res = T01_MOD.seed(tmp_path, sandbox_name, workload_spy=spy)

    assert spy.count == case["expected_workload_invocations"]
    assert boinc_res["records_loaded"] == 1
    assert fah_res["records_loaded"] == 1

    boinc_id = boinc_res["logical_ids"][0]
    fah_id = fah_res["logical_ids"][0]
    assert boinc_id["device_id"] == case["expected_shared_device_id"]
    assert fah_id["device_id"] == case["expected_shared_device_id"]
    assert boinc_id["tenant_id"] == case["expected_shared_tenant_id"]
    assert fah_id["tenant_id"] == case["expected_shared_tenant_id"]
    assert boinc_id["source_id"] != fah_id["source_id"]
    assert boinc_id["envelope_id"] != fah_id["envelope_id"]
    assert boinc_id["observation_id"] != fah_id["observation_id"]
    assert boinc_id["source_record_id"] != fah_id["source_record_id"]

    assert combined_res["logical_ids"] == [boinc_id, fah_id]
    merged_digests = {**boinc_res["payload_digests"], **fah_res["payload_digests"]}
    assert combined_res["payload_digests"] == merged_digests


def test_three_collection_isolation_and_seeded_smoke_and_reset(tmp_path: Path) -> None:
    spec = _st01_spec()
    case = next(
        c
        for c in spec["positive_bootstrap_cases"]
        if c["case_id"] == "three_collection_catalog_isolation"
    )
    sandbox_name = case["sandbox_name"]

    neighbor_dir = tmp_path / "neighbor-host-data"
    neighbor_dir.mkdir()
    neighbor_file = neighbor_dir / "keep.json"
    neighbor_file.write_text('{"synthetic": true, "keep": "host"}\n', encoding="utf-8")

    boot_res = T01_MOD.boot(tmp_path, sandbox_name)
    sandbox_dir = Path(boot_res["sandbox_dir"])
    spy = T01_MOD.WorkloadSpy()
    T01_MOD.seed(tmp_path, sandbox_name, workload_spy=spy)

    T01_MOD.insert_catalog_product(sandbox_dir, "hardware_catalog", case["hardware_product"])
    T01_MOD.insert_catalog_product(sandbox_dir, "software_catalog", case["software_release"])

    smoke_res = T01_MOD.smoke(tmp_path, sandbox_name)
    assert smoke_res["response_counts"] == {"api": 1, "dashboard": 1}
    assert smoke_res["workload_invocations"] == 0
    assert spy.count == 0

    api_body = smoke_res["api_response"]["body"]
    assert api_body["non_production"] is True
    assert api_body["passive_only"] is True
    assert api_body["compute_opt_in"] is False
    assert api_body["unit_records_in_catalogs"] == 0
    assert api_body["catalog_counts"] == {"hardware_products": 1, "software_releases": 1}
    assert api_body["sources"] == {"boinc": 1, "foldingathome": 1}
    assert "NON-PRODUCTION SANDBOX" in smoke_res["dashboard_response"]["body"]

    reset_res = T01_MOD.reset(tmp_path, sandbox_name)
    assert reset_res["removed"] is True
    assert not sandbox_dir.exists()
    assert neighbor_file.read_text(encoding="utf-8") == '{"synthetic": true, "keep": "host"}\n'


def test_compute_participation_gate_requires_separate_opt_in() -> None:
    spec = _st01_spec()
    case = next(
        c
        for c in spec["positive_bootstrap_cases"]
        if c["case_id"] == "compute_opt_in_separate_gate"
    )
    spy = T01_MOD.WorkloadSpy()
    with pytest.raises(T01_MOD.PassiveDiscoveryViolationError, match="opt-in"):
        T01_MOD.request_compute_participation(opt_in_granted=False, spy=spy)
    assert spy.count == case["opt_in_denied_expected_spy_count"]

    T01_MOD.request_compute_participation(
        opt_in_granted=True,
        spy=spy,
        action=case["opt_in_granted_action"],
    )
    assert spy.count == case["opt_in_granted_expected_spy_count"]
    assert spy.invocations == [case["opt_in_granted_action"]]


# ---------------------------------------------------------------------------
# Negative controls loaded from ST01 fixture catalog
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    _negative_controls(),
    ids=[item["case_id"] for item in _negative_controls()],
)
def test_st01_negative_controls_fail_closed(
    tmp_path: Path, control: dict[str, Any]
) -> None:
    category = control["category"]
    expected_exc = _resolve_error(control["expected_error"])
    fragment = control["expected_message_fragment"]

    if category in {
        "fixture_bundle",
        "raw_workload_key",
        "normalized_workload_key",
        "normalized_flag",
        "observation_field",
        "missing_observation_field",
    }:
        sandbox_name = f"neg-{control['case_id']}".replace("_", "-")
        T01_MOD.boot(tmp_path, sandbox_name)

        def _mutate(bundle: dict[str, Any]) -> None:
            if category == "fixture_bundle":
                for k, v in control["bundle_override"].items():
                    bundle[k] = copy.deepcopy(v)
            elif category == "raw_workload_key":
                bundle["observations"][0]["raw_value"][control["forbidden_key"]] = True
            elif category == "normalized_workload_key":
                bundle["observations"][0]["normalized_value"]["nested"] = {
                    control["forbidden_key"]: True
                }
            elif category == "normalized_flag":
                for k, v in control["normalized_override"].items():
                    bundle["observations"][0]["normalized_value"][k] = copy.deepcopy(v)
            elif category == "observation_field":
                for k, v in control["observation_override"].items():
                    bundle["observations"][0][k] = copy.deepcopy(v)
            elif category == "missing_observation_field":
                bundle["observations"][0].pop(control["remove_field"], None)

        bad_path = _write_mutated_fixture(tmp_path, control["base_fixture"], _mutate)
        spy = T01_MOD.WorkloadSpy()
        with pytest.raises(expected_exc, match=fragment):
            T01_MOD.seed(tmp_path, sandbox_name, fixture_paths=[bad_path], workload_spy=spy)
        assert spy.count == control["expected_spy_count"]
        return

    if category == "idempotency_conflict":
        sandbox_name = f"neg-{control['case_id']}".replace("_", "-")
        T01_MOD.boot(tmp_path, sandbox_name)
        base_path = FIXTURES_DIR / control["base_fixture"]
        spy = T01_MOD.WorkloadSpy()
        T01_MOD.seed(tmp_path, sandbox_name, fixture_paths=[base_path], workload_spy=spy)

        mutation = control["mutation"]

        def _mutate_conflict(bundle: dict[str, Any]) -> None:
            obs = bundle["observations"][0]
            if "raw_value_field" in mutation:
                obs["raw_value"][mutation["raw_value_field"]] = mutation["value"]
            else:
                obs[mutation["observation_field"]] = mutation["value"]

        conflict_path = _write_mutated_fixture(tmp_path, control["base_fixture"], _mutate_conflict)
        with pytest.raises(expected_exc, match=fragment):
            T01_MOD.seed(tmp_path, sandbox_name, fixture_paths=[conflict_path], workload_spy=spy)
        assert spy.count == control["expected_spy_count"]
        return

    if category == "catalog_separation":
        sandbox_name = f"neg-{control['case_id']}".replace("_", "-")
        boot_res = T01_MOD.boot(tmp_path, sandbox_name)
        sandbox_dir = Path(boot_res["sandbox_dir"])
        bad_record = {
            "product_id": "11111111-1111-4111-8111-111111111111",
            "release_id": "22222222-2222-4222-8222-222222222222",
            "manufacturer": "ExampleMaker",
            "model_name": "ExampleModel",
            "publisher": "ExamplePublisher",
            "product_name": "ExampleSoftware",
            "version": "1.0.0-example",
            "specs": {"leaked": {control["forbidden_key"]: "synthetic-forbidden-example"}},
            "metadata": {"leaked": {control["forbidden_key"]: "synthetic-forbidden-example"}},
        }
        with pytest.raises(expected_exc, match=fragment):
            T01_MOD.insert_catalog_product(sandbox_dir, control["schema_name"], bad_record)
        return

    if category == "catalog_schema_target":
        sandbox_name = f"neg-{control['case_id']}".replace("_", "-")
        boot_res = T01_MOD.boot(tmp_path, sandbox_name)
        with pytest.raises(expected_exc, match=fragment):
            T01_MOD.insert_catalog_product(
                Path(boot_res["sandbox_dir"]),
                control["schema_name"],
                {"product_id": "11111111-1111-4111-8111-111111111111"},
            )
        return

    if category == "loopback_host":
        with pytest.raises(expected_exc, match=fragment):
            T01_MOD.validate_loopback_host(control["host"])
        return

    if category == "loopback_url":
        with pytest.raises(expected_exc, match=fragment):
            T01_MOD.validate_loopback_url(control["url"])
        return

    if category == "sandbox_name":
        with pytest.raises(expected_exc, match=fragment):
            T01_MOD.resolve_sandbox_dir(tmp_path, control["sandbox_name"])
        return

    raise AssertionError(f"Unhandled negative control category: {category!r}")


def test_seed_fails_closed_when_unbooted_or_fixture_list_empty(tmp_path: Path) -> None:
    with pytest.raises(T01_MOD.SandboxError, match="must be booted before seeding"):
        T01_MOD.seed(tmp_path, "unbooted-st01-sandbox")

    T01_MOD.boot(tmp_path, "empty-fixtures-st01-sandbox")
    with pytest.raises(T01_MOD.SandboxError, match="at least one synthetic fixture file"):
        T01_MOD.seed(tmp_path, "empty-fixtures-st01-sandbox", fixture_paths=[])
