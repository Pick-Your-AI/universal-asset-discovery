"""Contract tests for dev/boot-a-pinned-disposable-local-stack (UAD-E17-WP01-T01, #1278).

Verifies:
- Compose manifest pins images (no :latest), binds strictly to 127.0.0.1,
  uses throwaway credentials only, mounts database/migrations read-only, and
  declares named sandbox volumes.
- README explicitly marks the sandbox as non-production.
- Fresh boot + seed + smoke yields one loopback API response and one loopback
  dashboard response.
- Boot, seed, smoke, and reset execute cleanly TWICE on a clean fixture host,
  while a neighboring data directory and a sibling sandbox survive untouched.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
STACK_DIR = ROOT / "dev" / "boot-a-pinned-disposable-local-stack"
COMPOSE = STACK_DIR / "compose.yaml"
README = STACK_DIR / "README.md"
MODULE_PATH = STACK_DIR / "e17_wp01_boot_a_pinned_disposable_local_stack.py"

SPEC = importlib.util.spec_from_file_location(
    "e17_wp01_boot_a_pinned_disposable_local_stack_contract", MODULE_PATH
)
assert SPEC is not None and SPEC.loader is not None
stack = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = stack
SPEC.loader.exec_module(stack)


def test_compose_and_readme_contract() -> None:
    assert COMPOSE.is_file()
    assert README.is_file()
    readme_text = README.read_text(encoding="utf-8")
    assert "NON-PRODUCTION" in readme_text

    info = stack.validate_compose_manifest(COMPOSE)
    assert info["loopback_only"] is True
    assert info["pinned_images"] == {
        "postgres": "postgres:16.8-alpine",
        "api": "python:3.12.9-alpine",
        "dashboard": "python:3.12.9-alpine",
    }
    assert info["port_bindings"] == [
        "127.0.0.1:54339:5432",
        "127.0.0.1:18080:8080",
        "127.0.0.1:18081:8081",
    ]


@pytest.mark.parametrize(
    ("target", "replacement", "pattern"),
    [
        ("postgres:16.8-alpine", "postgres:latest", "latest"),
        ("127.0.0.1:18080:8080", "0.0.0.0:18080:8080", "0.0.0.0"),
        ("127.0.0.1:18081:8081", "192.168.1.50:18081:8081", "non-loopback"),
        ("uad-dev-throwaway-sandbox", "plain-sandbox-pass", "throwaway"),
        ("uad-dev-throwaway-sandbox", "${SANDBOX_PASS}", "interpolation"),
        ("nonprod-sandbox", "production-sandbox", "production"),
        ("../../database/migrations:/docker-entrypoint-initdb.d:ro", "../../other:/init:ro", "migrations"),
        ("uad_e17_wp01_pgdata:", "other_vol:", "named volume"),
    ],
)
def test_compose_validation_rejects_policy_violations(
    tmp_path: Path, target: str, replacement: str, pattern: str
) -> None:
    tampered = COMPOSE.read_text(encoding="utf-8").replace(target, replacement)
    bad_compose = tmp_path / "compose.yaml"
    bad_compose.write_text(tampered, encoding="utf-8")

    with pytest.raises(stack.ComposeValidationError, match=pattern):
        stack.validate_compose_manifest(bad_compose)


def test_boot_seed_smoke_and_reset_twice_preserves_neighboring_data(
    tmp_path: Path,
) -> None:
    # Create neighboring host data directory and an unrelated sibling sandbox.
    neighbor_dir = tmp_path / "neighboring-data"
    neighbor_dir.mkdir()
    neighbor_file = neighbor_dir / "host-state.json"
    neighbor_payload = '{"keep": "neighboring-host-data", "synthetic": true}\n'
    neighbor_file.write_text(neighbor_payload, encoding="utf-8")

    sibling_boot = stack.boot(tmp_path, "sibling-sandbox")
    sibling_sentinel = Path(sibling_boot["sandbox_dir"]) / "sibling-keep.txt"
    sibling_sentinel.write_text("sibling-survives", encoding="utf-8")

    cycle_digests = []
    cycle_logical_ids = []

    for _ in range(2):
        boot_res = stack.boot(tmp_path, stack.DEFAULT_SANDBOX_NAME)
        sandbox_dir = Path(boot_res["sandbox_dir"])
        assert sandbox_dir.is_dir()

        spy = stack.WorkloadSpy()
        seed_res = stack.seed(tmp_path, stack.DEFAULT_SANDBOX_NAME, workload_spy=spy)
        assert seed_res["records_loaded"] == 2
        assert seed_res["source_counts"] == {"boinc": 1, "foldingathome": 1}
        assert spy.count == 0
        cycle_digests.append(seed_res["payload_digests"])
        cycle_logical_ids.append(seed_res["logical_ids"])

        smoke_res = stack.smoke(tmp_path, stack.DEFAULT_SANDBOX_NAME)
        assert smoke_res["response_counts"] == {"api": 1, "dashboard": 1}
        assert smoke_res["workload_invocations"] == 0

        api_resp = smoke_res["api_response"]
        assert api_resp["status"] == 200
        assert api_resp["body"]["non_production"] is True
        assert api_resp["body"]["passive_only"] is True
        assert api_resp["body"]["compute_opt_in"] is False
        assert api_resp["body"]["schemas"] == [
            "user_data",
            "hardware_catalog",
            "software_catalog",
        ]
        assert api_resp["body"]["sources"] == {"boinc": 1, "foldingathome": 1}
        assert api_resp["body"]["unit_records_in_catalogs"] == 0

        dash_resp = smoke_res["dashboard_response"]
        assert dash_resp["status"] == 200
        assert "NON-PRODUCTION SANDBOX" in dash_resp["body"]
        assert "boinc: 1 passive observation(s)" in dash_resp["body"]
        assert "foldingathome: 1 passive observation(s)" in dash_resp["body"]

        reset_res = stack.reset(tmp_path, stack.DEFAULT_SANDBOX_NAME)
        assert reset_res["removed"] is True
        assert not sandbox_dir.exists()

        # Neighboring data directory and sibling sandbox survived reset.
        assert neighbor_file.read_text(encoding="utf-8") == neighbor_payload
        assert sibling_sentinel.read_text(encoding="utf-8") == "sibling-survives"

    assert cycle_digests[0] == cycle_digests[1]
    assert cycle_logical_ids[0] == cycle_logical_ids[1]


def test_cli_validate_and_run_cycle_end_to_end(tmp_path: Path) -> None:
    neighbor = tmp_path / "neighbor-cli"
    neighbor.mkdir()
    (neighbor / "marker.txt").write_text("intact", encoding="utf-8")

    validate_proc = subprocess.run(
        [sys.executable, "-B", str(MODULE_PATH), "validate-compose"],
        capture_output=True,
        text=True,
    )
    assert validate_proc.returncode == 0, validate_proc.stderr
    validate_json = json.loads(validate_proc.stdout)
    assert validate_json["loopback_only"] is True

    cycle_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MODULE_PATH),
            "run-cycle",
            "--host-root",
            str(tmp_path),
            "--sandbox",
            "cli-sandbox",
        ],
        capture_output=True,
        text=True,
    )
    assert cycle_proc.returncode == 0, cycle_proc.stderr
    report = json.loads(cycle_proc.stdout)
    assert report["smoke"]["response_counts"] == {"api": 1, "dashboard": 1}
    assert report["reset"]["removed"] is True
    assert not (tmp_path / "sandboxes" / "cli-sandbox").exists()
    assert (neighbor / "marker.txt").read_text(encoding="utf-8") == "intact"
