"""Offline contract tests for UAD-E05-WP06-T02 (#417) and UAD-E05-WP06-T02-ST01 (#451).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/gpu.json`` against the Folding@home v8.5 GPU
detection contract (``collectors/foldingathome/gpu-detection/gpu_detector.py``,
``collectors/foldingathome/gpu-detection/gpu_models.py``,
``collectors/foldingathome/client.py``, ``docs/planning/e05/gpu.md``,
``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, 9 ``info_gpus`` entries, 2
  ``configured_pools`` entries, 9 ``forbidden_catalog_keys``, and 5 original
  ``cases`` unchanged so ``test_fah_gpu_detection.py`` passes
- Replays all 10 T02/ST01 acceptance cases (``FAH-GPU-001`` through
  ``FAH-GPU-010``) covering mixed GPU providers, multiple identical devices
  without PCI (ambiguous ordinal aliases, never merged), identical devices with
  distinct PCI (verified), disabled driver listing (partial/unverified),
  missing accelerator metadata (unknown/unmapped), absent/empty ``info.gpus``,
  configured pools separation & source-scoped aliases, dict-keyed & invalid
  ``info.gpus`` fail-closed ``GpuDetectionError``, ``hardware_catalog``
  non-leakage ``GpuCatalogAdmissionError``, and malformed snapshot / forbidden
  command frame ``BoundaryError``
- Verifies separated ``preconditions``, ``input``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``live_pass=False`` and
  ``not_a_live_pass=True``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, zero native probe imports, and zero credentials or real
  device/user telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import asdict
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "gpu.json"
GPU_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "gpu.md"
GPU_DETECTION_DIR = ROOT / "collectors" / "foldingathome" / "gpu-detection"
GPU_MODELS_PATH = GPU_DETECTION_DIR / "gpu_models.py"
GPU_DETECTOR_PATH = GPU_DETECTION_DIR / "gpu_detector.py"
CLIENT_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
PARENT_TEST_PATH = GPU_DETECTION_DIR / "test_fah_gpu_detection.py"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CLIENT_MOD = _load_module("client", CLIENT_PATH)
_GPU_MODELS_MOD = _load_module("gpu_models", GPU_MODELS_PATH)
_GPU_DETECTOR_MOD = _load_module("gpu_detector", GPU_DETECTOR_PATH)

CONTRACT_VERSION_STR: str = _GPU_MODELS_MOD.CONTRACT_VERSION_STR
FORBIDDEN_CATALOG_KEYS: frozenset[str] = _GPU_MODELS_MOD.FORBIDDEN_CATALOG_KEYS
ClaimState = _GPU_MODELS_MOD.ClaimState
GpuCatalogAdmissionError = _GPU_MODELS_MOD.GpuCatalogAdmissionError
GpuDetectionError = _GPU_MODELS_MOD.GpuDetectionError
GpuObservation = _GPU_MODELS_MOD.GpuObservation
MappingState = _GPU_MODELS_MOD.MappingState
QualityState = _GPU_MODELS_MOD.QualityState
assert_catalog_admissible = _GPU_MODELS_MOD.assert_catalog_admissible
to_catalog_claim = _GPU_MODELS_MOD.to_catalog_claim

assert_no_probe_modules_loaded = _GPU_DETECTOR_MOD.assert_no_probe_modules_loaded
parse_gpu_entry = _GPU_DETECTOR_MOD.parse_gpu_entry
read_configured_pools = _GPU_DETECTOR_MOD.read_configured_pools
read_info_gpus = _GPU_DETECTOR_MOD.read_info_gpus

BoundaryError = _CLIENT_MOD.BoundaryError
Policy = _CLIENT_MOD.Policy
assert_passive_frame = _CLIENT_MOD.assert_passive_frame
classify_cmd = _CLIENT_MOD.classify_cmd

EXPECTED_T01_ENTRY_IDS = (
    "mixed_nvidia",
    "mixed_amd",
    "mixed_intel",
    "identical_a_no_pci",
    "identical_b_no_pci",
    "pci_distinct_a",
    "pci_distinct_b",
    "disabled_driver",
    "no_accelerator_metadata",
)

EXPECTED_T01_CASE_IDS = (
    "case_mixed_providers",
    "case_multiple_identical_devices_no_pci",
    "case_identical_devices_distinct_pci",
    "case_disabled_driver_listing",
    "case_missing_accelerator_metadata",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "FAH-GPU-001-MIXED-PROVIDERS",
    "FAH-GPU-002-MULTIPLE-IDENTICAL-NO-PCI",
    "FAH-GPU-003-IDENTICAL-DISTINCT-PCI",
    "FAH-GPU-004-DISABLED-DRIVER-LISTING",
    "FAH-GPU-005-MISSING-ACCELERATOR-METADATA",
    "FAH-GPU-006-ABSENT-OR-EMPTY-INFO-GPUS",
    "FAH-GPU-007-CONFIGURED-POOLS-AND-SOURCE-SCOPED-ALIASES",
    "FAH-GPU-008-DICT-KEYED-AND-INVALID-INFO-GPUS",
    "FAH-GPU-009-FORBIDDEN-CATALOG-KEYS-REJECTED",
    "FAH-GPU-010-MALFORMED-SNAPSHOT-AND-COMMAND-FRAME-REFUSED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})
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


def _index_by_id(items: list[dict[str, Any]], key: str = "case_id") -> dict[str, dict[str, Any]]:
    return {item[key]: item for item in items}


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


def test_deliverable_paths_and_no_package_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        GPU_DOC_PATH,
        GPU_MODELS_PATH,
        GPU_DETECTOR_PATH,
        CLIENT_PATH,
        PARENT_TEST_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing required path: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "collectors" / "foldingathome",
        GPU_DETECTION_DIR,
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"


def test_fixture_metadata_preconditions_and_architecture_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["fixture_id"] == "uad.e05.gpu.v1"
    assert fixture["work_item"] == "UAD-E05-WP06-T02"
    assert fixture["issue"] == 417
    assert fixture["parent"] == {"id": "UAD-E05-WP06", "issue": 134, "spec_issue": 416}
    assert fixture["subtask"] == {"id": "UAD-E05-WP06-T02-ST01", "issue": 451}
    assert fixture["issue_refs"] == [
        "UAD-E05-WP06-T01",
        "UAD-E05-WP06-T02",
        "UAD-E05-WP06-T02-ST01",
    ]
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["read_surface"] == "ws://127.0.0.1:7396/api/websocket"
    assert fixture["read_branch"] == "info.gpus"
    assert fixture["pinned_upstream"] == {
        "fah-client-bastet": "7c4363ae7981ece320047e26200fc244442a91bf",
        "cbang": "8c9468c1ed451bfc6d55499879646ac34090a711",
    }
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["zero_workload_execution"] is True
    assert pre["gpu_probing_allowed"] is False
    assert pre["native_accelerator_imports_allowed"] is False
    assert pre["socket_io_allowed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["legacy_v7_port_36330_allowed"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["forbidden_catalog_keys_excluded"] is True

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text


def test_t01_keys_entries_and_cases_preserved_and_aligned_with_doc() -> None:
    fixture = _load_fixture()
    doc_text = GPU_DOC_PATH.read_text(encoding="utf-8")

    assert tuple(e["entry_id"] for e in fixture["info_gpus"]) == EXPECTED_T01_ENTRY_IDS
    assert len(fixture["configured_pools"]) == 2
    assert set(fixture["forbidden_catalog_keys"]) == FORBIDDEN_CATALOG_KEYS
    assert tuple(c["case_id"] for c in fixture["cases"]) == EXPECTED_T01_CASE_IDS

    for case_id in EXPECTED_T01_CASE_IDS:
        assert case_id in doc_text

    entries_by_id = _index_by_id(fixture["info_gpus"], key="entry_id")
    for case in fixture["cases"]:
        snapshot = {"info": {"version": "8.5.7", "gpus": [entries_by_id[i] for i in case["entry_ids"]]}}
        observations = read_info_gpus(snapshot, source_id="synthetic-source-a")
        expected = case["expected"]
        if case["case_id"] == "case_mixed_providers":
            for eid, obs in zip(case["entry_ids"], observations):
                assert obs.quality_state.value == expected[eid]["quality"]
                assert obs.mapping_state.value == expected[eid]["mapping"]
        else:
            for obs in observations:
                assert obs.quality_state.value == expected["quality"], case["case_id"]
                assert obs.mapping_state.value == expected["mapping"], case["case_id"]


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "disabled_driver_listing",
        "missing_accelerator_metadata",
        "absent_or_empty_info_gpus",
        "configured_pools_as_devices",
        "malformed_snapshot_boundary",
        "invalid_info_gpus_entry_or_type",
        "forbidden_catalog_keys_present",
        "native_probing_or_command_frame",
        "live_host_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert entry["disposition"], key
        assert entry["reason"], key


def test_acceptance_cases_separate_preconditions_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    t01_ids = {c["case_id"] for c in fixture["cases"]}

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
        assert case["preconditions"]["gpu_probing_allowed"] is False
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["workload_executed"] is False
        assert case["observed_outcome"]["workload_executed"] is False
        if case["case_ref"] is not None:
            assert case["case_ref"] in t01_ids


def test_replay_positive_and_boundary_gpu_detection_cases() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    # FAH-GPU-001: Mixed GPU providers
    c1 = cases["FAH-GPU-001-MIXED-PROVIDERS"]
    obs1 = read_info_gpus(
        c1["input"]["snapshot"],
        source_id=c1["input"]["source_id"],
        source_record_id=c1["input"]["source_record_id"],
    )
    assert all(isinstance(o, GpuObservation) for o in obs1)
    assert len(obs1) == c1["expected_outcome"]["observation_count"] == c1["observed_outcome"]["observation_count"]
    assert [o.vendor for o in obs1] == c1["expected_outcome"]["vendors"] == c1["observed_outcome"]["vendors"]
    assert [o.instance_alias for o in obs1] == c1["expected_outcome"]["instance_aliases"]
    assert [o.mapping_state.value for o in obs1] == c1["expected_outcome"]["mapping_states"] == c1["observed_outcome"]["mapping_states"]
    assert [o.quality_state.value for o in obs1] == c1["expected_outcome"]["quality_states"] == c1["observed_outcome"]["quality_states"]
    assert [o.claim_state.value for o in obs1] == c1["expected_outcome"]["claim_states"] == c1["observed_outcome"]["claim_states"]
    assert [list(o.unknown_fields) for o in obs1] == c1["expected_outcome"]["unknown_fields"]
    assert [list(o.unverified_fields) for o in obs1] == c1["expected_outcome"]["unverified_fields"]
    for o in obs1[:2]:
        claim = to_catalog_claim(o)
        assert set(claim.keys()).isdisjoint(FORBIDDEN_CATALOG_KEYS)

    # FAH-GPU-002: Multiple identical devices without PCI
    c2 = cases["FAH-GPU-002-MULTIPLE-IDENTICAL-NO-PCI"]
    obs2 = read_info_gpus(
        c2["input"]["snapshot"],
        source_id=c2["input"]["source_id"],
        source_record_id=c2["input"]["source_record_id"],
    )
    assert len(obs2) == c2["expected_outcome"]["observation_count"]
    assert [o.instance_alias for o in obs2] == c2["expected_outcome"]["instance_aliases"] == c2["observed_outcome"]["instance_aliases"]
    assert [o.ordinal for o in obs2] == c2["expected_outcome"]["ordinals"]
    assert [o.mapping_state.value for o in obs2] == c2["expected_outcome"]["mapping_states"]
    assert [o.quality_state.value for o in obs2] == c2["expected_outcome"]["quality_states"]
    assert [o.claim_state.value for o in obs2] == c2["expected_outcome"]["claim_states"]
    assert [list(o.unknown_fields) for o in obs2] == c2["expected_outcome"]["unknown_fields"]
    assert [list(o.unverified_fields) for o in obs2] == c2["expected_outcome"]["unverified_fields"]
    assert obs2[0] != obs2[1]

    # FAH-GPU-003: Identical devices with distinct PCI
    c3 = cases["FAH-GPU-003-IDENTICAL-DISTINCT-PCI"]
    obs3 = read_info_gpus(
        c3["input"]["snapshot"],
        source_id=c3["input"]["source_id"],
        source_record_id=c3["input"]["source_record_id"],
    )
    assert len(obs3) == c3["expected_outcome"]["observation_count"]
    assert [[o.pci_bus, o.pci_slot] for o in obs3] == c3["expected_outcome"]["pci_pairs"]
    assert [o.mapping_state.value for o in obs3] == c3["expected_outcome"]["mapping_states"]
    assert [o.quality_state.value for o in obs3] == c3["expected_outcome"]["quality_states"]
    assert [o.claim_state.value for o in obs3] == c3["expected_outcome"]["claim_states"]
    assert [list(o.unknown_fields) for o in obs3] == c3["expected_outcome"]["unknown_fields"]
    assert [list(o.unverified_fields) for o in obs3] == c3["expected_outcome"]["unverified_fields"]

    # FAH-GPU-004: Disabled driver listing
    c4 = cases["FAH-GPU-004-DISABLED-DRIVER-LISTING"]
    obs4 = read_info_gpus(
        c4["input"]["snapshot"],
        source_id=c4["input"]["source_id"],
        source_record_id=c4["input"]["source_record_id"],
    )
    assert len(obs4) == 1
    assert obs4[0].driver_state == c4["expected_outcome"]["driver_state"]
    assert obs4[0].mapping_state.value == c4["expected_outcome"]["mapping_states"][0]
    assert obs4[0].quality_state.value == c4["expected_outcome"]["quality_states"][0]
    assert obs4[0].claim_state.value == c4["expected_outcome"]["claim_states"][0]
    assert list(obs4[0].unverified_fields) == c4["expected_outcome"]["unverified_fields"][0]
    assert obs4[0].capability_claims["opencl"] == c4["expected_outcome"]["opencl_claim"]

    # FAH-GPU-005: Missing accelerator metadata
    c5 = cases["FAH-GPU-005-MISSING-ACCELERATOR-METADATA"]
    obs5 = read_info_gpus(
        c5["input"]["snapshot"],
        source_id=c5["input"]["source_id"],
        source_record_id=c5["input"]["source_record_id"],
    )
    assert len(obs5) == 1
    assert obs5[0].mapping_state.value == c5["expected_outcome"]["mapping_states"][0]
    assert obs5[0].quality_state.value == c5["expected_outcome"]["quality_states"][0]
    assert obs5[0].claim_state.value == c5["expected_outcome"]["claim_states"][0]
    assert list(obs5[0].unknown_fields) == c5["expected_outcome"]["unknown_fields"][0]
    assert list(obs5[0].unverified_fields) == c5["expected_outcome"]["unverified_fields"][0]

    # FAH-GPU-006: Absent or empty info.gpus
    c6 = cases["FAH-GPU-006-ABSENT-OR-EMPTY-INFO-GPUS"]
    counts = [
        len(read_info_gpus(snap, source_id=c6["input"]["source_id"]))
        for snap in c6["input"]["snapshots"]
    ]
    assert counts == c6["expected_outcome"]["observation_counts"] == c6["observed_outcome"]["observation_counts"]


def test_replay_configured_pools_and_source_scoped_aliases() -> None:
    fixture = _load_fixture()
    c7 = _index_by_id(fixture["acceptance_cases"])[
        "FAH-GPU-007-CONFIGURED-POOLS-AND-SOURCE-SCOPED-ALIASES"
    ]
    src_a, src_b = c7["input"]["source_ids"]
    snapshot = c7["input"]["snapshot"]

    phys_a = read_info_gpus(snapshot, source_id=src_a)
    phys_b = read_info_gpus(snapshot, source_id=src_b)
    pools_a = read_configured_pools(snapshot, source_id=src_a)

    assert len(phys_a) == c7["expected_outcome"]["physical_count"]
    assert len(pools_a) == c7["expected_outcome"]["pool_count"]
    assert [p.kind for p in pools_a] == c7["expected_outcome"]["pool_kinds"]
    assert [p.mapping_state.value for p in pools_a] == c7["expected_outcome"]["pool_mapping_states"]
    assert [p.instance_alias for p in pools_a] == c7["expected_outcome"]["pool_aliases"]
    assert phys_a[0].instance_alias == c7["expected_outcome"]["source_a_physical_alias"]
    assert phys_b[0].instance_alias == c7["expected_outcome"]["source_b_physical_alias"]
    assert phys_a[0].instance_alias != phys_b[0].instance_alias

    for pool in pools_a:
        try:
            to_catalog_claim(pool)
        except GpuCatalogAdmissionError:
            pass
        else:
            raise AssertionError("configured pool must never produce a catalog claim")


def test_replay_negative_cases_fail_closed() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    # FAH-GPU-008: Dict-keyed info.gpus + invalid info.gpus entries
    c8 = cases["FAH-GPU-008-DICT-KEYED-AND-INVALID-INFO-GPUS"]
    dict_obs = read_info_gpus(c8["input"]["dict_snapshot"], source_id=c8["input"]["source_id"])
    assert len(dict_obs) == c8["expected_outcome"]["dict_observation_count"]
    assert dict_obs[0].mapping_state.value == c8["expected_outcome"]["dict_mapping_state"]

    rejected_invalid = 0
    for bad_snap in c8["input"]["invalid_snapshots"]:
        try:
            read_info_gpus(bad_snap, source_id=c8["input"]["source_id"])
        except GpuDetectionError:
            rejected_invalid += 1
        else:
            raise AssertionError(f"invalid snapshot accepted: {bad_snap!r}")
    assert rejected_invalid == c8["expected_outcome"]["invalid_rejected_count"]

    try:
        parse_gpu_entry({"vendor": "nvidia"}, ordinal=-1, source_id=c8["input"]["source_id"])
    except GpuDetectionError:
        pass
    else:
        raise AssertionError("negative ordinal accepted")

    # FAH-GPU-009: Forbidden catalog keys rejected
    c9 = cases["FAH-GPU-009-FORBIDDEN-CATALOG-KEYS-REJECTED"]
    clean_claim = c9["input"]["base_clean_claim"]
    assert_catalog_admissible(clean_claim)

    sentinel = c9["input"]["synthetic_sentinel_value"]
    rejected_keys = 0
    for forbidden in FORBIDDEN_CATALOG_KEYS:
        try:
            assert_catalog_admissible({**clean_claim, forbidden: sentinel})
        except GpuCatalogAdmissionError:
            rejected_keys += 1
        else:
            raise AssertionError(f"forbidden catalog key admitted: {forbidden!r}")
    assert rejected_keys == c9["expected_outcome"]["forbidden_key_count_rejected"]

    try:
        assert_catalog_admissible(c9["input"]["nested_forbidden_claim"])
    except GpuCatalogAdmissionError:
        pass
    else:
        raise AssertionError("nested forbidden catalog key admitted")

    c1_snap = cases["FAH-GPU-001-MIXED-PROVIDERS"]["input"]["snapshot"]
    obs_nv = read_info_gpus(c1_snap, source_id="synthetic-source-a")[0]
    nv_claim = to_catalog_claim(obs_nv)
    for omitted in c9["expected_outcome"]["omitted_from_catalog_claim"]:
        assert omitted not in nv_claim
    nv_serialized = json.dumps(asdict(obs_nv))
    assert "synthetic-source-a::gpu::0" in nv_serialized

    # FAH-GPU-010: Malformed snapshots and forbidden command frames refused
    c10 = cases["FAH-GPU-010-MALFORMED-SNAPSHOT-AND-COMMAND-FRAME-REFUSED"]
    rejected_malformed = 0
    for malformed in c10["input"]["malformed_snapshots"]:
        try:
            read_info_gpus(malformed, source_id=c10["input"]["source_id"])
        except BoundaryError:
            rejected_malformed += 1
        else:
            raise AssertionError(f"malformed snapshot accepted: {malformed!r}")
    assert rejected_malformed == c10["expected_outcome"]["malformed_rejected_count"]

    rejected_frames = 0
    for frame in c10["input"]["forbidden_command_frames"]:
        assert classify_cmd(frame["cmd"], frame.get("action")) is Policy.DENY_BY_DEFAULT
        try:
            assert_passive_frame(frame)
        except BoundaryError:
            rejected_frames += 1
        else:
            raise AssertionError(f"command frame accepted: {frame!r}")
    assert rejected_frames == c10["expected_outcome"]["forbidden_frames_rejected_count"]

    assert_no_probe_modules_loaded()


def test_synthetic_observations_conform_to_v1_envelope_and_three_collections() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "FAH-GPU-001-MIXED-PROVIDERS",
        "FAH-GPU-004-DISABLED-DRIVER-LISTING",
        "FAH-GPU-010-MALFORMED-SNAPSHOT-AND-COMMAND-FRAME-REFUSED",
    ):
        case = cases_by_id[case_id]
        assert case["input"]["target_collection"] == "user_data"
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
        assert "unverified_fields" in record["normalized_value"]


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
