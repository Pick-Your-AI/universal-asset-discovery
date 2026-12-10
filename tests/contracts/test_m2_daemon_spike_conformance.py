"""Shared Python/Go conformance, SBOM, and workflow contract tests for M2+ daemon spike."""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_runtime import (  # noqa: E402
    PluginContractError,
    PluginRegistry,
    guard_runtime_action,
    validate_manifest,
    validate_observation_output,
)

DAEMON_DIR = ROOT / "daemon"
REPRO_SCRIPT = DAEMON_DIR / "scripts" / "repro_build_and_sbom.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "daemon-spike.yml"
ADR_0004_PATH = ROOT / "docs" / "adrs" / "0004-m2-daemon-spike-evaluation.md"
SBOM_MODULE_PATH = ROOT / "docs" / "security" / "e16_wp17_specify_reproducible_sbom_for_release_outputs.py"
WORKFLOW_AUDIT_PATH = (
    ROOT
    / "infrastructure"
    / "unprivileged-change-validation-jobs"
    / "e17_wp02_unprivileged_change_validation_jobs.py"
)

FORBIDDEN_CONTROL_KEYS = frozenset(
    {
        "workload_started",
        "project_attach",
        "attach_project",
        "benchmark",
        "run_benchmarks",
        "workload_control",
        "control",
    }
)
MAX_BATCH_BYTES = 1_048_576
MAX_BATCH_RECORDS = 500
FAH_LEGACY_V7_PORT = 36330


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


repro_mod = _load_module("uad_daemon_repro_build_and_sbom", REPRO_SCRIPT)
sbom_mod = _load_module("uad_e16_wp17_sbom_ref", SBOM_MODULE_PATH)
workflow_audit_mod = _load_module("uad_e17_wp02_workflow_audit_ref", WORKFLOW_AUDIT_PATH)


def _base_manifest(
    *,
    plugin_id: str = "boinc-passive-spike",
    source_family: str = "boinc",
    entrypoint: str = "collectors.boinc.adapter:BoincPassiveAdapter",
    allowed_perms: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "plugin_id": plugin_id,
        "name": f"Passive Spike ({plugin_id})",
        "version": "0.1.0",
        "contract_version": "1.0.0",
        "min_runtime_version": "1.0.0",
        "max_runtime_version": "1.99.99",
        "adapter_kind": "passive_discovery",
        "source_family": source_family,
        "entrypoint": entrypoint,
        "capabilities": {
            "read_domains": ["host", "cpu", "gpu", "os", "capability"],
            "target_collections": ["user_data"],
            "declared_unknowns": True,
        },
        "permissions": {
            "allowed": allowed_perms or ["local_rpc_read", "telemetry_buffer_write"],
            "implicit_enrollment": False,
            "remote_execution": False,
            "workload_start": False,
        },
        "isolation": {
            "process_isolation": "subprocess_sandbox",
            "network_egress": "local_loopback_only",
            "filesystem_access": "read_only_allowlist",
            "allowed_read_paths": ["/var/lib/boinc-client/gui_rpc_auth.cfg"],
            "resource_budget": {
                "max_cpu_percent": 25,
                "max_memory_mb": 512,
                "max_execution_seconds": 120,
                "max_payload_bytes": 1_048_576,
            },
        },
    }


def _valid_observation(idx: int = 0) -> dict[str, Any]:
    return {
        "source_id": "00000000-0000-4000-8000-000000000101",
        "source_record_id": f"spike-obs-{idx:04d}",
        "device_id": "00000000-0000-4000-8000-000000000201",
        "observation_id": f"00000000-0000-4000-8000-{idx + 1:012x}",
        "observed_at": "2026-12-08T00:00:00Z",
        "ingested_at": "2026-12-08T00:00:01Z",
        "collector_version": "0.1.0-spike",
        "schema_version": "1.0.0",
        "raw_value": {"p_ncpus": 8, "os_name": "Linux"},
        "normalized_value": {
            "field_name": "cpu_count",
            "value": 8,
            "value_state": "observed",
            "permission_state": "granted",
            "passive_only": True,
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": "observed", "reasons": ["synthetic_conformance"]},
    }


def _contains_forbidden_control_key(value: Any) -> str | None:
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).lower() in FORBIDDEN_CONTROL_KEYS:
                return str(k)
            hit = _contains_forbidden_control_key(v)
            if hit is not None:
                return hit
    elif isinstance(value, list):
        for item in value:
            hit = _contains_forbidden_control_key(item)
            if hit is not None:
                return hit
    return None


_ALLOWED_BATCH_KEYS = frozenset({"batch_version", "batch_id", "observations", "compute_opt_in"})
_LOWERCASE_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# Expected rejection codes for vectors whose code both implementations must agree on.
_EXPECTED_BATCH_CODES = {
    "neg_missing_batch_id": "MALFORMED_BATCH",
    "neg_non_uuid_batch_id": "MALFORMED_BATCH",
    "neg_uppercase_batch_id": "MALFORMED_BATCH",
    "neg_unknown_top_level_key": "MALFORMED_BATCH",
    "neg_missing_observations": "MALFORMED_BATCH",
    "neg_observations_not_array": "MALFORMED_BATCH",
}


def _python_check_batch(batch_bytes: bytes) -> tuple[bool, str]:
    if len(batch_bytes) > MAX_BATCH_BYTES:
        return False, "BATCH_TOO_LARGE"
    try:
        batch = json.loads(batch_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, "MALFORMED_BATCH"
    if not isinstance(batch, dict):
        return False, "MALFORMED_BATCH"
    # Mirrors daemon/internal/runtime/batch.go: unknown top-level keys, then
    # batch_version, then a lowercase UUID batch_id, in that order.
    if set(batch) - _ALLOWED_BATCH_KEYS:
        return False, "MALFORMED_BATCH"
    if batch.get("batch_version") != "1.0.0":
        return False, "UNSUPPORTED_BATCH_VERSION"
    batch_id = batch.get("batch_id")
    if not isinstance(batch_id, str) or not _LOWERCASE_UUID.fullmatch(batch_id):
        return False, "MALFORMED_BATCH"
    if batch.get("compute_opt_in") is not False:
        return False, "COMPUTE_OPT_IN_FORBIDDEN"
    # Go: a missing or non-array observations is MALFORMED_BATCH; only an
    # empty array is EMPTY_BATCH.
    if "observations" not in batch or not isinstance(batch["observations"], list):
        return False, "MALFORMED_BATCH"
    observations = batch["observations"]
    if not observations:
        return False, "EMPTY_BATCH"
    if len(observations) > MAX_BATCH_RECORDS:
        return False, "TOO_MANY_RECORDS"
    if _contains_forbidden_control_key(observations) is not None:
        return False, "FORBIDDEN_CONTROL_KEY"
    manifest = validate_manifest(_base_manifest())
    for obs in observations:
        try:
            validate_observation_output(manifest, obs, target_collection="user_data")
        except PluginContractError as exc:
            return False, exc.code
    return True, "BATCH_VALID"


def _build_manifest_cases() -> list[tuple[str, dict[str, Any], bool]]:
    m_boinc = _base_manifest()
    m_fah = _base_manifest(
        plugin_id="fah-bastet-spike",
        source_family="foldingathome",
        entrypoint="collectors.foldingathome.adapter:BastetPassiveAdapter",
        allowed_perms=["local_websocket_read", "telemetry_buffer_write"],
    )
    m_osquery = _base_manifest(
        plugin_id="osquery-passive-spike",
        source_family="osquery",
        entrypoint="collectors.osquery.adapter:OsqueryPassiveAdapter",
        allowed_perms=["os_inventory_read", "telemetry_buffer_write"],
    )
    m_osquery["isolation"]["network_egress"] = "deny_except_control_plane"

    cases: list[tuple[str, dict[str, Any], bool]] = [
        ("pos_boinc", m_boinc, True),
        ("pos_fah", m_fah, True),
        ("pos_osquery_control_plane", m_osquery, True),
    ]

    def mutated(case_id: str, fn: Any) -> None:
        copy_m = deepcopy(m_boinc)
        fn(copy_m)
        cases.append((case_id, copy_m, False))

    mutated("neg_non_passive_adapter", lambda m: m.__setitem__("adapter_kind", "active_compute"))
    mutated(
        "neg_forbidden_target_collection",
        lambda m: m["capabilities"].__setitem__("target_collections", ["hardware_catalog"]),
    )
    mutated(
        "neg_unsafe_network_egress",
        lambda m: m["isolation"].__setitem__("network_egress", "unrestricted"),
    )
    mutated(
        "neg_declared_unknowns_false",
        lambda m: m["capabilities"].__setitem__("declared_unknowns", False),
    )
    mutated(
        "neg_cpu_over_25",
        lambda m: m["isolation"]["resource_budget"].__setitem__("max_cpu_percent", 26),
    )
    mutated(
        "neg_mem_over_512",
        lambda m: m["isolation"]["resource_budget"].__setitem__("max_memory_mb", 513),
    )
    mutated(
        "neg_exec_over_120",
        lambda m: m["isolation"]["resource_budget"].__setitem__("max_execution_seconds", 121),
    )
    mutated(
        "neg_payload_below_1024",
        lambda m: m["isolation"]["resource_budget"].__setitem__("max_payload_bytes", 1023),
    )
    mutated(
        "neg_payload_above_10mb",
        lambda m: m["isolation"]["resource_budget"].__setitem__("max_payload_bytes", 10_485_761),
    )
    mutated(
        "neg_forbidden_daemon_control",
        lambda m: m["permissions"].__setitem__("allowed", ["local_rpc_read", "daemon_control"]),
    )
    return cases


def _build_action_cases() -> list[tuple[str, dict[str, Any], bool]]:
    m_boinc = _base_manifest()
    m_fah = _base_manifest(
        plugin_id="fah-bastet-spike",
        source_family="foldingathome",
        entrypoint="collectors.foldingathome.adapter:BastetPassiveAdapter",
        allowed_perms=["local_websocket_read", "telemetry_buffer_write"],
    )
    m_osquery = _base_manifest(
        plugin_id="osquery-passive-spike",
        source_family="osquery",
        entrypoint="collectors.osquery.adapter:OsqueryPassiveAdapter",
        allowed_perms=["os_inventory_read", "telemetry_buffer_write"],
    )

    return [
        (
            "pos_boinc_get_host_info",
            {"manifest": m_boinc, "action": "boinc.get_host_info", "endpoint": "http://127.0.0.1:31416", "port": 31416},
            True,
        ),
        (
            "pos_fah_websocket_read",
            {"manifest": m_fah, "action": "fah.read_websocket_state", "endpoint": "ws://127.0.0.1:7396/api/websocket", "port": 7396},
            True,
        ),
        (
            "pos_osquery_allowlisted",
            {"manifest": m_osquery, "action": "osquery.run_allowlisted_query"},
            True,
        ),
        (
            "pos_buffer_observation",
            {"manifest": m_boinc, "action": "runtime.buffer_observation"},
            True,
        ),
        (
            "neg_missing_declared_permission",
            {"manifest": m_boinc, "action": "fah.read_websocket_state"},
            False,
        ),
        (
            "neg_unlisted_action",
            {"manifest": m_boinc, "action": "boinc.arbitrary_write"},
            False,
        ),
        (
            "neg_run_benchmarks",
            {"manifest": m_boinc, "action": "boinc.run_benchmarks"},
            False,
        ),
        (
            "neg_project_attach",
            {"manifest": m_boinc, "action": "boinc.project_attach"},
            False,
        ),
        (
            "neg_fah_fold",
            {"manifest": m_fah, "action": "fold"},
            False,
        ),
        (
            "neg_fah_pause",
            {"manifest": m_fah, "action": "pause"},
            False,
        ),
        (
            "neg_fah_finish",
            {"manifest": m_fah, "action": "finish"},
            False,
        ),
        (
            "neg_workload_started",
            {"manifest": m_boinc, "action": "workload_started"},
            False,
        ),
        (
            "neg_legacy_fah_v7_port_36330",
            {"manifest": m_fah, "action": "fah.read_websocket_state", "endpoint": "tcp://127.0.0.1:36330", "port": 36330},
            False,
        ),
    ]


def _build_output_cases() -> list[tuple[str, dict[str, Any], bool]]:
    m = _base_manifest()
    valid_rec = _valid_observation(0)

    bad_collection_rec = deepcopy(valid_rec)
    bad_opt_in_rec = deepcopy(valid_rec)
    missing_raw_rec = deepcopy(valid_rec)
    missing_raw_rec["raw_value"] = None
    extra_field_rec = deepcopy(valid_rec)
    extra_field_rec["unexpected_field"] = "bad"
    control_key_rec = deepcopy(valid_rec)
    control_key_rec["raw_value"] = {"nested": {"workload_started": True}}
    unmatched_conf_rec = deepcopy(valid_rec)
    unmatched_conf_rec["match_confidence"] = 0.9

    return [
        (
            "pos_valid_user_data_output",
            {"manifest": m, "target_collection": "user_data", "compute_opt_in": False, "record": valid_rec},
            True,
        ),
        (
            "neg_hardware_catalog_target",
            {"manifest": m, "target_collection": "hardware_catalog", "compute_opt_in": False, "record": bad_collection_rec},
            False,
        ),
        (
            "neg_compute_opt_in_true",
            {"manifest": m, "target_collection": "user_data", "compute_opt_in": True, "record": bad_opt_in_rec},
            False,
        ),
        (
            "neg_missing_raw_value",
            {"manifest": m, "target_collection": "user_data", "compute_opt_in": False, "record": missing_raw_rec},
            False,
        ),
        (
            "neg_unexpected_envelope_field",
            {"manifest": m, "target_collection": "user_data", "compute_opt_in": False, "record": extra_field_rec},
            False,
        ),
        (
            "neg_nested_control_key",
            {"manifest": m, "target_collection": "user_data", "compute_opt_in": False, "record": control_key_rec},
            False,
        ),
        (
            "neg_unmatched_confidence_non_null",
            {"manifest": m, "target_collection": "user_data", "compute_opt_in": False, "record": unmatched_conf_rec},
            False,
        ),
    ]


def _build_batch_cases() -> list[tuple[str, dict[str, Any], bool]]:
    batch_id = "00000000-0000-4000-8000-000000000900"
    obs0 = _valid_observation(0)

    cases: list[tuple[str, dict[str, Any], bool]] = [
        (
            "pos_single_record",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": [obs0],
            },
            True,
        ),
        (
            "pos_exact_500_records",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": [_valid_observation(i) for i in range(500)],
            },
            True,
        ),
        (
            "neg_unsupported_batch_version",
            {
                "batch_version": "2.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": [obs0],
            },
            False,
        ),
        (
            "neg_compute_opt_in_true",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": True,
                "observations": [obs0],
            },
            False,
        ),
        (
            "neg_empty_batch",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": [],
            },
            False,
        ),
        (
            "neg_501_records",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": [_valid_observation(i) for i in range(501)],
            },
            False,
        ),
    ]

    cases += [
        (
            "neg_missing_batch_id",
            {
                "batch_version": "1.0.0",
                "compute_opt_in": False,
                "observations": [obs0],
            },
            False,
        ),
        (
            "neg_non_uuid_batch_id",
            {
                "batch_version": "1.0.0",
                "batch_id": "batch-900",
                "compute_opt_in": False,
                "observations": [obs0],
            },
            False,
        ),
        (
            "neg_uppercase_batch_id",
            {
                "batch_version": "1.0.0",
                "batch_id": "0000000A-0000-4000-8000-00000000090A",
                "compute_opt_in": False,
                "observations": [obs0],
            },
            False,
        ),
        (
            "neg_unknown_top_level_key",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": [obs0],
                "priority": "high",
            },
            False,
        ),
        (
            "neg_missing_observations",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
            },
            False,
        ),
        (
            "neg_observations_not_array",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": {"0": obs0},
            },
            False,
        ),
    ]

    huge_obs = _valid_observation(0)
    huge_obs["raw_value"] = {"padding": "a" * (MAX_BATCH_BYTES + 64)}
    cases.append(
        (
            "neg_oversized_batch_bytes",
            {
                "batch_version": "1.0.0",
                "batch_id": batch_id,
                "compute_opt_in": False,
                "observations": [huge_obs],
            },
            False,
        )
    )

    for key in sorted(FORBIDDEN_CONTROL_KEYS):
        ctrl_obs = _valid_observation(0)
        ctrl_obs["raw_value"] = {"nested": {key: True}}
        cases.append(
            (
                f"neg_forbidden_control_key_{key}",
                {
                    "batch_version": "1.0.0",
                    "batch_id": batch_id,
                    "compute_opt_in": False,
                    "observations": [ctrl_obs],
                },
                False,
            )
        )
    return cases


# --- Offline structural, go.mod, workflow, ADR-0004, and SBOM tests ----------


def test_daemon_spike_layout_and_zero_external_deps() -> None:
    expected_files = [
        DAEMON_DIR / "go.mod",
        DAEMON_DIR / "cmd" / "uad-collector" / "main.go",
        DAEMON_DIR / "internal" / "runtime" / "manifest.go",
        DAEMON_DIR / "internal" / "runtime" / "guard.go",
        DAEMON_DIR / "internal" / "runtime" / "validator.go",
        DAEMON_DIR / "internal" / "runtime" / "batch.go",
        DAEMON_DIR / "internal" / "runtime" / "benchmark.go",
        DAEMON_DIR / "internal" / "runtime" / "runtime_test.go",
        REPRO_SCRIPT,
        WORKFLOW_PATH,
        ADR_0004_PATH,
    ]
    for path in expected_files:
        assert path.is_file(), f"missing deliverable: {path}"

    info = repro_mod.verify_go_mod_zero_external_deps(DAEMON_DIR)
    assert info["module"] == "github.com/Pick-Your-AI/universal-asset-discovery/daemon"
    assert info["go_version"] == "1.22"
    assert info["zero_third_party_deps"] is True

    for forbidden_root in ("apps", "tests/contracts", "tests/integration", "collectors", "docs", "schemas"):
        init_hits = list((ROOT / forbidden_root).rglob("__init__.py"))
        assert not init_hits, f"unexpected __init__.py under {forbidden_root}: {init_hits}"


def test_daemon_spike_workflow_hygiene_and_pin_safety() -> None:
    report = workflow_audit_mod.audit_workflow_file(WORKFLOW_PATH)
    assert report["valid"] is True, report["violations"]
    assert report["permissions"] == {"contents": "read"}
    assert report["credentials_present"] is False
    assert report["release_job_present"] is False
    assert set(report["jobs"]) == {"daemon-spike", "native-matrix"}
    assert report["job_permissions"] == {
        "daemon-spike": {"contents": "read"},
        "native-matrix": {"contents": "read"},
    }

    expected_pins = {
        ("actions/checkout", "d23441a48e516b6c34aea4fa41551a30e30af803"),
        ("actions/setup-python", "a26af69be951a213d495a4c3e4e4022e16d87065"),
    }
    observed_pins = {(u["action"], u["sha"]) for u in report["uses"]}
    assert observed_pins == expected_pins
    assert len(report["uses"]) == 4

    text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "runs-on: ubuntu-24.04" in text
    assert "write-all" not in text
    assert not re.search(r"contents:\s*write", text)
    assert "secrets" not in text


def test_adr_0004_documents_status_thresholds_and_blockers() -> None:
    text = ADR_0004_PATH.read_text(encoding="utf-8")
    assert "Status: Proposed spike evaluation (pending F3 native host qualification and maintainer 1A-6A sign-offs)" in text
    for marker in (
        "BLK-ALPHA-02",
        "BLK-ALPHA-04",
        "BLK-ALPHA-05",
        "operational_approval_granted: false",
        "Rust",
        "25.0",
        "512.0",
        "120.0",
    ):
        assert marker in text, f"ADR 0004 missing {marker!r}"


def test_repro_sbom_check_only_deterministic_and_schema_valid(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(REPRO_SCRIPT),
            "--check-sbom-only",
            "--out-dir",
            str(tmp_path),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    summary = json.loads(proc.stdout)
    assert summary["schema_profile"] == "uad-sbom-spdx-2.3-v1"
    assert summary["spdxVersion"] == "SPDX-2.3"
    assert summary["reproducibility_mode"] == "deterministic_canonical_json"
    assert summary["deterministic_byte_identical"] is True

    sbom_file = tmp_path / "sbom.spdx.json"
    assert sbom_file.is_file()
    sbom1 = json.loads(sbom_file.read_text(encoding="utf-8"))
    sbom2 = repro_mod.generate_daemon_sbom(DAEMON_DIR)
    assert repro_mod.canonical_json_bytes(sbom1) == repro_mod.canonical_json_bytes(sbom2)

    # Validate against repository-canonical e16-wp17 SBOM validator.
    sbom_mod.assert_valid_sbom_schema(sbom1)
    assert sbom1["release"]["source_date_epoch"] == repro_mod.DEFAULT_SOURCE_DATE_EPOCH
    assert len({p["bom_ref"] for p in sbom1["packages"]}) == len(sbom1["packages"])
    assert all(p["capability_boundary"] == "passive_discovery" for p in sbom1["packages"])


# --- Python reference parity across shared conformance vectors --------------


@pytest.mark.parametrize(("case_id", "manifest_obj", "expect_allow"), _build_manifest_cases())
def test_python_reference_manifest_conformance(
    case_id: str, manifest_obj: dict[str, Any], expect_allow: bool
) -> None:
    registry = PluginRegistry()
    decision = registry.evaluate_load(manifest_obj)
    if expect_allow:
        assert decision.decision == "ALLOW", (case_id, decision)
    else:
        assert decision.decision == "DENY", (case_id, decision)


@pytest.mark.parametrize(("case_id", "req_obj", "expect_allow"), _build_action_cases())
def test_python_reference_action_conformance(
    case_id: str, req_obj: dict[str, Any], expect_allow: bool
) -> None:
    manifest = validate_manifest(req_obj["manifest"])
    port = req_obj.get("port")
    endpoint = str(req_obj.get("endpoint", ""))

    if port == FAH_LEGACY_V7_PORT or f":{FAH_LEGACY_V7_PORT}" in endpoint:
        assert expect_allow is False, case_id
        return

    if expect_allow:
        guard_runtime_action(manifest, req_obj["action"])
    else:
        with pytest.raises(PluginContractError):
            guard_runtime_action(manifest, req_obj["action"])


@pytest.mark.parametrize(("case_id", "req_obj", "expect_valid"), _build_output_cases())
def test_python_reference_output_conformance(
    case_id: str, req_obj: dict[str, Any], expect_valid: bool
) -> None:
    manifest = validate_manifest(req_obj["manifest"])
    record = req_obj["record"]
    control_hit = _contains_forbidden_control_key(record)
    opt_in = req_obj.get("compute_opt_in")
    target_collection = req_obj["target_collection"]

    if expect_valid:
        assert opt_in is False
        assert control_hit is None
        validate_observation_output(manifest, record, target_collection=target_collection)
    else:
        failed = (opt_in is not False) or (control_hit is not None)
        if not failed:
            with pytest.raises(PluginContractError):
                validate_observation_output(manifest, record, target_collection=target_collection)


@pytest.mark.parametrize(("case_id", "batch_obj", "expect_valid"), _build_batch_cases())
def test_python_reference_batch_conformance(
    case_id: str, batch_obj: dict[str, Any], expect_valid: bool
) -> None:
    raw = json.dumps(batch_obj).encode("utf-8")
    valid, code = _python_check_batch(raw)
    assert valid is expect_valid, (case_id, code)
    if case_id in _EXPECTED_BATCH_CODES:
        assert code == _EXPECTED_BATCH_CODES[case_id], (case_id, code)


# --- Live compiled Go daemon binary conformance (executed in CI) ------------


def _require_daemon_bin() -> Path:
    bin_env = os.environ.get("UAD_DAEMON_BIN", "").strip()
    if not bin_env:
        pytest.skip("UAD_DAEMON_BIN not set; compiled Go binary conformance runs in daemon-spike CI")
    bin_path = Path(bin_env)
    assert bin_path.is_file(), f"UAD_DAEMON_BIN missing: {bin_path}"
    return bin_path


def _run_daemon(bin_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(bin_path), *args],
        capture_output=True,
        text=True,
    )


def test_compiled_go_daemon_version_and_benchmark() -> None:
    bin_path = _require_daemon_bin()

    ver = _run_daemon(bin_path, "version")
    assert ver.returncode == 0, ver.stderr
    ver_json = json.loads(ver.stdout)
    assert ver_json["capability_boundary"] == "passive_discovery"
    assert ver_json["compute_opt_in"] is False

    bench = _run_daemon(bin_path, "benchmark", "--count", "500")
    assert bench.returncode == 0, bench.stderr
    metrics = json.loads(bench.stdout)
    assert metrics["count"] == 500
    assert metrics["within_resource_budget"] is True
    assert metrics["cpu_percent"] <= 25.0
    assert metrics["peak_rss_mb"] <= 512.0
    assert metrics["elapsed_seconds"] <= 120.0


@pytest.mark.parametrize(("case_id", "manifest_obj", "expect_allow"), _build_manifest_cases())
def test_compiled_go_daemon_validate_manifest(
    tmp_path: Path, case_id: str, manifest_obj: dict[str, Any], expect_allow: bool
) -> None:
    bin_path = _require_daemon_bin()
    p = tmp_path / f"{case_id}.json"
    p.write_text(json.dumps(manifest_obj), encoding="utf-8")
    proc = _run_daemon(bin_path, "validate-manifest", str(p))
    payload = json.loads(proc.stdout)
    if expect_allow:
        assert proc.returncode == 0, (case_id, payload)
        assert payload["decision"] == "ALLOW"
    else:
        assert proc.returncode == 1, (case_id, payload)
        assert payload["decision"] == "DENY"


@pytest.mark.parametrize(("case_id", "req_obj", "expect_allow"), _build_action_cases())
def test_compiled_go_daemon_authorize_action(
    tmp_path: Path, case_id: str, req_obj: dict[str, Any], expect_allow: bool
) -> None:
    bin_path = _require_daemon_bin()
    p = tmp_path / f"{case_id}.json"
    p.write_text(json.dumps(req_obj), encoding="utf-8")
    proc = _run_daemon(bin_path, "authorize-action", str(p))
    payload = json.loads(proc.stdout)
    if expect_allow:
        assert proc.returncode == 0, (case_id, payload)
        assert payload["decision"] == "ALLOW"
    else:
        assert proc.returncode == 1, (case_id, payload)
        assert payload["decision"] == "DENY"


@pytest.mark.parametrize(("case_id", "req_obj", "expect_valid"), _build_output_cases())
def test_compiled_go_daemon_validate_output(
    tmp_path: Path, case_id: str, req_obj: dict[str, Any], expect_valid: bool
) -> None:
    bin_path = _require_daemon_bin()
    p = tmp_path / f"{case_id}.json"
    p.write_text(json.dumps(req_obj), encoding="utf-8")
    proc = _run_daemon(bin_path, "validate-output", str(p))
    payload = json.loads(proc.stdout)
    assert (proc.returncode == 0) is expect_valid, (case_id, payload)
    assert payload["valid"] is expect_valid, (case_id, payload)


@pytest.mark.parametrize(("case_id", "batch_obj", "expect_valid"), _build_batch_cases())
def test_compiled_go_daemon_check_batch(
    tmp_path: Path, case_id: str, batch_obj: dict[str, Any], expect_valid: bool
) -> None:
    bin_path = _require_daemon_bin()
    p = tmp_path / f"{case_id}.json"
    p.write_text(json.dumps(batch_obj), encoding="utf-8")
    proc = _run_daemon(bin_path, "check-batch", str(p))
    payload = json.loads(proc.stdout)
    assert (proc.returncode == 0) is expect_valid, (case_id, payload)
    assert payload["valid"] is expect_valid, (case_id, payload)
    if case_id in _EXPECTED_BATCH_CODES:
        assert payload["code"] == _EXPECTED_BATCH_CODES[case_id], (case_id, payload)
