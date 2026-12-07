"""Unit tests for dev/boot-a-pinned-disposable-local-stack (UAD-E17-WP01-T01, #1278).

Covers offline three-schema separation, deterministic BOINC/Folding@home
fixture seeding (two loads with identical logical IDs and payload digests),
passive-only workload spy invariants, loopback host/URL validation, sandbox
path containment, and failure modes.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
STACK_DIR = ROOT / "dev" / "boot-a-pinned-disposable-local-stack"
MODULE_PATH = STACK_DIR / "e17_wp01_boot_a_pinned_disposable_local_stack.py"

SPEC = importlib.util.spec_from_file_location(
    "e17_wp01_boot_a_pinned_disposable_local_stack", MODULE_PATH
)
assert SPEC is not None and SPEC.loader is not None
stack = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = stack
SPEC.loader.exec_module(stack)


def _load_fixture(filename: str) -> dict:
    return json.loads((STACK_DIR / "fixtures" / filename).read_text(encoding="utf-8"))


def test_double_seed_produces_identical_logical_ids_digests_and_zero_workloads(
    tmp_path: Path,
) -> None:
    stack.boot(tmp_path, "sandbox-alpha")
    spy = stack.WorkloadSpy()

    first = stack.seed(tmp_path, "sandbox-alpha", workload_spy=spy)
    second = stack.seed(tmp_path, "sandbox-alpha", workload_spy=spy)

    assert first["records_loaded"] == 2
    assert second["records_loaded"] == 2
    assert first["source_counts"] == {"boinc": 1, "foldingathome": 1}
    assert second["source_counts"] == {"boinc": 1, "foldingathome": 1}
    assert first["logical_ids"] == second["logical_ids"]
    assert first["payload_digests"] == second["payload_digests"]
    assert spy.count == 0
    assert first["workload_invocations"] == 0
    assert second["workload_invocations"] == 0

    user_db = tmp_path / "sandboxes" / "sandbox-alpha" / "pgdata" / "user_data.sqlite3"
    with sqlite3.connect(user_db) as conn:
        env_count = conn.execute("SELECT COUNT(*) FROM raw_envelopes").fetchone()[0]
        obs_count = conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        unverified_vals = conn.execute(
            "SELECT unverified, passive_only, compute_opt_in, catalog_id, match_confidence FROM observations"
        ).fetchall()

    assert env_count == 2
    assert obs_count == 2
    for unverified, passive_only, compute_opt_in, catalog_id, match_confidence in unverified_vals:
        assert unverified == 1
        assert passive_only == 1
        assert compute_opt_in == 0
        assert catalog_id is None
        assert match_confidence is None


def test_seed_detects_idempotency_conflict_on_mutated_payload(tmp_path: Path) -> None:
    stack.boot(tmp_path, "sandbox-conflict")
    stack.seed(tmp_path, "sandbox-conflict")

    mutated = _load_fixture("boinc_synthetic_observations.json")
    mutated["observations"][0]["raw_value"]["p_ncpus"] = 16
    mutated_file = tmp_path / "mutated_boinc.json"
    mutated_file.write_text(json.dumps(mutated), encoding="utf-8")

    with pytest.raises(stack.SandboxError, match="idempotency conflict"):
        stack.seed(tmp_path, "sandbox-conflict", fixture_paths=[mutated_file])


def test_three_schema_separation_rejects_unit_data_in_catalogs(tmp_path: Path) -> None:
    boot_info = stack.boot(tmp_path, "sandbox-schemas")
    sandbox_dir = Path(boot_info["sandbox_dir"])

    for schema_name in ("hardware_catalog", "software_catalog"):
        for forbidden_key in ("device_id", "tenant_id", "serial_number", "raw_payload"):
            bad_record = {
                "product_id": "11111111-1111-4111-8111-111111111111",
                "release_id": "22222222-2222-4222-8222-222222222222",
                "manufacturer": "ExampleMaker",
                "model_name": "ExampleModel",
                "publisher": "ExamplePublisher",
                "product_name": "ExampleSoftware",
                "version": "1.0.0",
                "specs": {"nested": {forbidden_key: "synthetic-forbidden"}},
                "metadata": {"nested": {forbidden_key: "synthetic-forbidden"}},
            }
            with pytest.raises(stack.SchemaSeparationError, match=forbidden_key):
                stack.insert_catalog_product(sandbox_dir, schema_name, bad_record)

    stack.insert_catalog_product(
        sandbox_dir,
        "hardware_catalog",
        {
            "product_id": "11111111-1111-4111-8111-111111111111",
            "manufacturer": "ExampleMaker",
            "model_name": "Example CPU A",
            "specs": {"architecture": "x86_64"},
        },
    )
    stack.insert_catalog_product(
        sandbox_dir,
        "software_catalog",
        {
            "release_id": "22222222-2222-4222-8222-222222222222",
            "publisher": "ExamplePublisher",
            "product_name": "Example Client",
            "version": "1.0.0",
            "metadata": {"license": "MIT"},
        },
    )
    summary = stack.build_api_summary(sandbox_dir)
    assert summary["unit_records_in_catalogs"] == 0
    assert summary["catalog_counts"] == {"hardware_products": 1, "software_releases": 1}


@pytest.mark.parametrize(
    "workload_key",
    ["workload_started", "benchmark", "control", "start_compute", "project_attach", "fold_slot_start"],
)
def test_passive_discovery_rejects_workload_keys(tmp_path: Path, workload_key: str) -> None:
    stack.boot(tmp_path, "sandbox-passive")
    bad_fixture = _load_fixture("fah_synthetic_observations.json")
    bad_fixture["observations"][0]["raw_value"][workload_key] = True
    bad_path = tmp_path / f"bad_{workload_key}.json"
    bad_path.write_text(json.dumps(bad_fixture), encoding="utf-8")

    spy = stack.WorkloadSpy()
    with pytest.raises(stack.PassiveDiscoveryViolationError, match=workload_key):
        stack.seed(tmp_path, "sandbox-passive", fixture_paths=[bad_path], workload_spy=spy)
    assert spy.count == 0


def test_compute_participation_requires_explicit_opt_in() -> None:
    spy = stack.WorkloadSpy()
    with pytest.raises(stack.PassiveDiscoveryViolationError, match="opt-in"):
        stack.request_compute_participation(opt_in_granted=False, spy=spy)
    assert spy.count == 0

    stack.request_compute_participation(opt_in_granted=True, spy=spy, action="synthetic_opt_in_run")
    assert spy.count == 1
    assert spy.invocations == ["synthetic_opt_in_run"]


@pytest.mark.parametrize(
    ("field", "value", "exc_type"),
    [
        ("observed_at", "2026-01-02T03:00:10Z", stack.SandboxError),
        ("catalog_id", "33333333-3333-4333-8333-333333333333", stack.SandboxError),
        ("tenant_id", "not-a-uuid", stack.SandboxError),
    ],
)
def test_invalid_observation_boundaries_fail_closed(
    tmp_path: Path, field: str, value: str, exc_type: type[Exception]
) -> None:
    stack.boot(tmp_path, "sandbox-boundary")
    fixture = _load_fixture("boinc_synthetic_observations.json")
    fixture["observations"][0][field] = value
    bad_path = tmp_path / "invalid_obs.json"
    bad_path.write_text(json.dumps(fixture), encoding="utf-8")

    with pytest.raises(exc_type):
        stack.seed(tmp_path, "sandbox-boundary", fixture_paths=[bad_path])


def test_normalized_flags_cannot_disable_passive_or_unverified(tmp_path: Path) -> None:
    stack.boot(tmp_path, "sandbox-flags")
    base = _load_fixture("boinc_synthetic_observations.json")

    for mutator in (
        lambda obs: obs["normalized_value"].__setitem__("passive_only", False),
        lambda obs: obs["normalized_value"].__setitem__("compute_opt_in", True),
        lambda obs: obs["normalized_value"].__setitem__("unverified", False),
    ):
        case = copy.deepcopy(base)
        mutator(case["observations"][0])
        case_path = tmp_path / "bad_flags.json"
        case_path.write_text(json.dumps(case), encoding="utf-8")
        with pytest.raises(stack.SandboxError):
            stack.seed(tmp_path, "sandbox-flags", fixture_paths=[case_path])


@pytest.mark.parametrize("good_host", ["127.0.0.1", "::1", "localhost", "LOCALHOST"])
def test_loopback_host_accepts_loopback(good_host: str) -> None:
    assert stack.validate_loopback_host(good_host) == good_host.lower()


@pytest.mark.parametrize("bad_host", ["0.0.0.0", "192.168.1.10", "10.0.0.1", "example.com", ""])
def test_loopback_host_rejects_non_loopback(bad_host: str) -> None:
    with pytest.raises(stack.LoopbackPolicyError):
        stack.validate_loopback_host(bad_host)


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://127.0.0.1:8080",
        "http://0.0.0.0:8080",
        "http://10.0.0.5:8080",
        "http://example.com:8080",
        "not-a-url",
    ],
)
def test_loopback_url_rejects_non_loopback_or_non_http(bad_url: str) -> None:
    with pytest.raises(stack.LoopbackPolicyError):
        stack.validate_loopback_url(bad_url)


@pytest.mark.parametrize(
    "bad_name",
    ["", "../escape", "nested/path", "has space", "UpperCase", ".hidden"],
)
def test_sandbox_name_rejects_path_traversal_and_invalid_names(
    tmp_path: Path, bad_name: str
) -> None:
    with pytest.raises(stack.SandboxError):
        stack.resolve_sandbox_dir(tmp_path, bad_name)


def test_smoke_fails_closed_when_not_booted_or_unseeded(tmp_path: Path) -> None:
    with pytest.raises(stack.SandboxError, match="not booted"):
        stack.smoke(tmp_path, "unbooted-sandbox")

    stack.boot(tmp_path, "empty-sandbox")
    with pytest.raises(stack.SandboxError, match="seeded"):
        stack.smoke(tmp_path, "empty-sandbox")


def test_reset_on_missing_sandbox_is_safe_and_non_destructive(tmp_path: Path) -> None:
    neighbor = tmp_path / "neighbor-data"
    neighbor.mkdir()
    sentinel = neighbor / "keep.txt"
    sentinel.write_text("keep-me", encoding="utf-8")

    result = stack.reset(tmp_path, "nonexistent-sandbox")
    assert result["removed"] is False
    assert sentinel.read_text(encoding="utf-8") == "keep-me"
