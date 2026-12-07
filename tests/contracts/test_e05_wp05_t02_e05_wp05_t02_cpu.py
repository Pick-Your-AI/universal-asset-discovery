"""Offline contract tests for UAD-E05-WP05-T02 (#415) and UAD-E05-WP05-T02-ST01 (#450).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e05/cpu.json` against the Folding@home v8.5 CPU
detection contract (`collectors/foldingathome/cpu-detection/cpu_models.py`,
`collectors/foldingathome/cpu-detection/cpu_detector.py`,
`collectors/foldingathome/client.py`, `docs/planning/e05/cpu.md`,
`schemas/observations/v1.json`, and `docs/architecture/three-collections.md`):
- Preserves all T01 `cases` (`normal_intel`, `absent_core_count`,
  `architecture_unknown`, `virtualized_cpu`) and contract metadata
  (`VENDOR_MARKERS`, `CONTRACT_VERSION_STR`, `cpu_fields`, `privacy_gated_fields`)
- Replays all 9 T02/ST01 acceptance cases (`CPU-FAH-001` through `CPU-FAH-009`)
  covering normal Intel CPU, absent core count (`cpus` omitted), unknown
  architecture (`cpu` omitted), virtualized QEMU CPU, all CPU fields absent,
  negative `cpus` + privacy-gated identifier filtering, missing `info.version`
  (`BoundaryError`), missing `info` (`BoundaryError`), and non-object snapshot
  (`BoundaryError`)
- Enforces separated recording of `preconditions`, `input`, `expected_outcome`,
  `failure_state`, and `observed_outcome` with `live_pass=False` and
  `not_a_live_pass=True`
- Enforces passive read-only boundaries (zero workloads, zero native probes,
  command frames rejected), PostgreSQL three-collection separation (`user_data`,
  `hardware_catalog`, `software_catalog`), `schemas/observations/v1.json`
  envelope compliance, and zero credentials, secrets, or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "cpu.json"
FAH_DIR = ROOT / "collectors" / "foldingathome"
CPU_DETECTION_DIR = FAH_DIR / "cpu-detection"
CLIENT_MODULE_PATH = FAH_DIR / "client.py"
CPU_MODELS_PATH = CPU_DETECTION_DIR / "cpu_models.py"
CPU_DETECTOR_PATH = CPU_DETECTION_DIR / "cpu_detector.py"
CPU_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "cpu.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


for _dir in (CPU_DETECTION_DIR, FAH_DIR):
    if str(_dir) not in sys.path:
        sys.path.insert(0, str(_dir))

_CLIENT_MOD = _load_module("client", CLIENT_MODULE_PATH)
_CPU_MODELS_MOD = _load_module("cpu_models", CPU_MODELS_PATH)
_CPU_DETECTOR_MOD = _load_module("cpu_detector", CPU_DETECTOR_PATH)

BoundaryError = _CLIENT_MOD.BoundaryError
assert_passive_frame = _CLIENT_MOD.assert_passive_frame
CONTRACT_VERSION_STR: str = _CPU_MODELS_MOD.CONTRACT_VERSION_STR
VENDOR_MARKERS: dict[str, str] = _CPU_MODELS_MOD.VENDOR_MARKERS
CpuObservation = _CPU_MODELS_MOD.CpuObservation
assert_no_probe_modules_loaded = _CPU_DETECTOR_MOD.assert_no_probe_modules_loaded
derive_vendor = _CPU_DETECTOR_MOD.derive_vendor
detect_cpu = _CPU_DETECTOR_MOD.detect_cpu

PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)

EXPECTED_T01_CASE_IDS = (
    "normal_intel",
    "absent_core_count",
    "architecture_unknown",
    "virtualized_cpu",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "CPU-FAH-001-NORMAL-INTEL-POSITIVE",
    "CPU-FAH-002-ABSENT-CORE-BOUNDARY",
    "CPU-FAH-003-ARCHITECTURE-UNKNOWN-BOUNDARY",
    "CPU-FAH-004-VIRTUALIZED-CPU-BOUNDARY",
    "CPU-FAH-005-ALL-CPU-FIELDS-ABSENT-BOUNDARY",
    "CPU-FAH-006-PRIVACY-GATED-AND-INVALID-CPUS-BOUNDARY",
    "CPU-FAH-007-MISSING-VERSION-NEGATIVE",
    "CPU-FAH-008-MISSING-INFO-NEGATIVE",
    "CPU-FAH-009-NON-DICT-SNAPSHOT-NEGATIVE",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in cases}


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def test_fixture_metadata_preconditions_and_architecture_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["fixture_id"] == "uad.e05.cpu.v1"
    assert fixture["work_item"] == "UAD-E05-WP05-T02"
    assert fixture["issue"] == 415
    assert fixture["parent"] == {"id": "UAD-E05-WP05", "issue": 133, "spec_issue": 414}
    assert fixture["subtask"] == {"id": "UAD-E05-WP05-T02-ST01", "issue": 450}
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["pinned_upstream"] == {
        "fah-client-bastet": "7c4363ae7981ece320047e26200fc244442a91bf",
        "cbang": "8c9468c1ed451bfc6d55499879646ac34090a711",
    }
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    assert fixture["cpu_fields"] == ["cpu", "cpu_brand", "cpus"]
    assert fixture["vendor_markers"] == VENDOR_MARKERS
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_scan_allowed"] is False
    assert pre["loopback_only"] is True
    assert pre["websocket_endpoint"] == "ws://127.0.0.1:7396/api/websocket"
    assert pre["legacy_v7_tcp_port_probed"] is False
    assert pre["zero_workloads_executed"] is True
    assert pre["zero_native_probes_loaded"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["private_lineage_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text

    doc_text = CPU_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/cpu.json" in doc_text
    assert "physical_cores" in doc_text
    assert "workload_executed" in doc_text


def test_t01_cases_preserved_and_pass_contract() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_T01_CASE_IDS

    for case in cases:
        obs = detect_cpu({"info": case["info"]})
        expected = case["expected"]
        assert isinstance(obs, CpuObservation)
        assert obs.architecture == expected["architecture"], case["case_id"]
        assert obs.vendor == expected["vendor"], case["case_id"]
        assert obs.brand == expected["brand"], case["case_id"]
        assert obs.logical_processors == expected["logical_processors"], case["case_id"]
        assert obs.physical_cores is None, case["case_id"]
        assert obs.quality_state.value == expected["quality"], case["case_id"]
        assert obs.workload_executed is False, case["case_id"]


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "missing_info_branch",
        "missing_info_version",
        "non_object_snapshot_payload",
        "absent_core_count_unverified",
        "architecture_unknown_unverified",
        "virtualized_cpu_and_unmatched_vendor",
        "legacy_v7_and_origin_rejected",
        "live_host_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["disposition"], key
        assert entry["reason"], key
        assert entry["not_a_live_pass"] is True, key


def test_acceptance_cases_separate_preconditions_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert section in case, f"{case['case_id']} missing {section}"
        assert case["preconditions"]["synthetic_only"] is True
        assert case["preconditions"]["live_operations"] is False
        assert case["preconditions"]["zero_workloads_executed"] is True
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["preconditions"]["target_collection"] == "user_data"
        assert case["input"]["target_collection"] == "user_data"
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["workload_executed"] is False
        assert case["observed_outcome"]["workload_executed"] is False


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:6])
def test_replay_parseable_acceptance_cases_against_t01_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    obs = detect_cpu(case["input"]["snapshot"])
    assert isinstance(obs, CpuObservation)
    assert expected["parsed"] is True and observed["parsed"] is True
    assert obs.architecture == expected["architecture"] == observed["architecture"]
    assert obs.vendor == expected["vendor"] == observed["vendor"]
    assert obs.brand == expected["brand"] == observed["brand"]
    assert (
        obs.logical_processors
        == expected["logical_processors"]
        == observed["logical_processors"]
    )
    assert obs.physical_cores is None
    assert expected["physical_cores"] is None and observed["physical_cores"] is None
    assert obs.quality_state.value == expected["quality_state"] == observed["quality_state"]
    assert list(obs.unknown_fields) == expected["unknown_fields"] == observed["unknown_fields"]
    assert obs.workload_executed is False

    obs_fields = {f.name for f in fields(obs)}
    assert obs_fields.isdisjoint(PRIVACY_GATED_FIELDS)
    with pytest.raises(FrozenInstanceError):
        setattr(obs, "physical_cores", 4)


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[6:])
def test_replay_negative_acceptance_cases_fail_closed(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(BoundaryError) as exc_info:
        detect_cpu(case["input"]["snapshot"])

    assert expected["error_substring"] in str(exc_info.value)
    assert observed["error_substring"] in str(exc_info.value)
    assert expected["parsed"] is False and observed["parsed"] is False
    assert expected["expected_exception"] == observed["exception_raised"] == "BoundaryError"
    assert case["failure_state"]["error_expected"] is True


def test_passive_boundaries_vendor_derivation_and_zero_probes() -> None:
    fixture = _load_fixture()
    for marker, canonical in fixture["vendor_markers"].items():
        assert derive_vendor(f"Synthetic {marker} CPU") == canonical

    assert derive_vendor("Synthetic Unmatched Brand") is None
    assert derive_vendor(None) is None
    assert_no_probe_modules_loaded()

    with pytest.raises(BoundaryError):
        assert_passive_frame({"cmd": "state", "action": "fold"})


def test_synthetic_observations_conform_to_v1_envelope_and_three_collections() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "CPU-FAH-001-NORMAL-INTEL-POSITIVE",
        "CPU-FAH-002-ABSENT-CORE-BOUNDARY",
        "CPU-FAH-005-ALL-CPU-FIELDS-ABSENT-BOUNDARY",
        "CPU-FAH-007-MISSING-VERSION-NEGATIVE",
    ):
        case = cases_by_id[case_id]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), case_id
        assert set(record.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{case_id}: {uuid_field}"
        assert record["schema_version"] == "1.0.0"
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["raw_value"] is not None
        assert record["quality"]["state"] in allowed_quality_states
        assert record["normalized_value"]["physical_cores"] is None
        assert record["normalized_value"]["workload_executed"] is False


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
