"""Offline ST01 negative and boundary contract tests for UAD-E05-WP08-T02-ST01 (#453).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/hardware.json``
against the real Folding@home v8.5 hardware metadata and passive client contracts
(``collectors/foldingathome/hardware-metadata/fah_hardware_metadata.py`` and
``collectors/foldingathome/client.py``) and checks:
- Unique ``sys.modules`` keys (``uad_e05_wp08_t02_st01_*``) registered prior to
  ``exec_module`` so ST01 remains isolated from sibling contract suites
- Separate recording and verification of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``, and
  ``workload_executed=False``
- Explicit coverage of unsupported platforms and permissions (live telemetry,
  forbidden control/folding commands, 32-bit/64-bit VRAM overflow, missing or
  whitespace hardware fields, boolean/negative numeric coercion, synthetic serial
  and identity redaction across all 14 ``FORBIDDEN_CATALOG_KEYS``, malformed
  snapshots failing closed with ``BoundaryError``, and invalid ``gpus`` containers
  failing closed with ``HardwareMetadataError``)
- Legacy T01 fixture cases (``full_metadata``, ``overflow_large_vram``,
  ``missing_values``, ``serial_redaction``), ``schemas/observations/v1.json``
  envelope compliance, PostgreSQL three-collection separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``), and causal mutation controls.

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "hardware.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp08_t02_hardware.py"
FAH_DIR = ROOT / "collectors" / "foldingathome"
CLIENT_MODULE_PATH = FAH_DIR / "client.py"
HARDWARE_MODULE_PATH = FAH_DIR / "hardware-metadata" / "fah_hardware_metadata.py"
HARDWARE_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "hardware.md"
WORK_ITEM_SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP08-T02-ST01.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_CLIENT_MOD_KEY = "uad_e05_wp08_t02_st01_client"
ST01_HW_MOD_KEY = "uad_e05_wp08_t02_st01_fah_hardware_metadata"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique sys.modules key registered before exec_module."""
    assert mod_name.startswith("uad_e05_wp08_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CLIENT_MOD = _load_st01_module(ST01_CLIENT_MOD_KEY, CLIENT_MODULE_PATH)
_HW_MOD = _load_st01_module(ST01_HW_MOD_KEY, HARDWARE_MODULE_PATH)

BoundaryError = _CLIENT_MOD.BoundaryError
CLIENT_FORBIDDEN_COMMANDS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_COMMANDS
DiscoveryState = _CLIENT_MOD.DiscoveryState
FORBIDDEN_STATE_ACTIONS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_STATE_ACTIONS
Policy = _CLIENT_MOD.Policy
assess_client = _CLIENT_MOD.assess_client
assert_passive_frame = _CLIENT_MOD.assert_passive_frame
classify_cmd = _CLIENT_MOD.classify_cmd
is_forbidden_state_action = _CLIENT_MOD.is_forbidden_state_action

CONTRACT_VERSION_STR: str = _HW_MOD.CONTRACT_VERSION_STR
FORBIDDEN_CATALOG_KEYS: frozenset[str] = _HW_MOD.FORBIDDEN_CATALOG_KEYS
HardwareClaim = _HW_MOD.HardwareClaim
HardwareMetadata = _HW_MOD.HardwareMetadata
HardwareMetadataError = _HW_MOD.HardwareMetadataError
assert_catalog_admissible = _HW_MOD.assert_catalog_admissible
normalize_hardware = _HW_MOD.normalize_hardware

EXPECTED_T01_CASE_IDS = (
    "full_metadata",
    "overflow_large_vram",
    "missing_values",
    "serial_redaction",
)

POSITIVE_CASE_IDS = (
    "HW-001-POSITIVE-FULL-METADATA",
    "HW-002-POSITIVE-DICT-KEYED-MULTI-GPU",
)

BOUNDARY_CASE_IDS = (
    "HW-003-BOUNDARY-OVERFLOW-LARGE-VRAM",
    "HW-004-BOUNDARY-MISSING-VALUES-UNKNOWN",
    "HW-005-BOUNDARY-INVALID-NUMERIC-COERCED-TO-UNKNOWN",
)

NEGATIVE_CASE_IDS = (
    "HW-006-NEGATIVE-SYNTHETIC-SERIAL-AND-IDENTITY-REDACTED",
    "HW-007-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED",
    "HW-008-NEGATIVE-INVALID-GPUS-CONTAINER-FAILS-CLOSED",
    "HW-009-NEGATIVE-FORBIDDEN-COMMANDS-AND-OPT-IN-REFUSED",
)

ALL_ACCEPTANCE_CASE_IDS = POSITIVE_CASE_IDS + BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS
NEGATIVE_AND_BOUNDARY_CASE_IDS = BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_client_or_device_telemetry",
        "fah_control_or_folding_commands",
        "vram_32bit_overflow_truncation",
        "missing_hardware_fields",
        "unredacted_serial_or_unit_identifiers_in_catalog",
        "malformed_snapshot_missing_info_or_version",
        "invalid_gpus_container_type",
        "negative_or_non_integer_cpu_or_vram_values",
        "unverified_compute_tier_or_opt_in",
    }
)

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
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _normalize_hardware(snapshot: Any) -> HardwareMetadata:
    """Invoke normalize_hardware bound to the isolated ST01 client module."""
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        return normalize_hardware(snapshot)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client


def _facts_by_kind(result: HardwareMetadata, kind: str) -> list[dict[str, Any]]:
    return [fact for fact in result.catalog_facts if fact["kind"] == kind]


def _fact_by_kind(result: HardwareMetadata, kind: str) -> dict[str, Any]:
    matches = _facts_by_kind(result, kind)
    assert matches, f"missing catalog fact of kind {kind}"
    return matches[0]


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


# ------------------------------------------------------------------ isolation & contract metadata


def test_st01_module_isolation_and_repo_layout() -> None:
    for mod_key, mod_obj, expected_path in (
        (ST01_CLIENT_MOD_KEY, _CLIENT_MOD, CLIENT_MODULE_PATH),
        (ST01_HW_MOD_KEY, _HW_MOD, HARDWARE_MODULE_PATH),
    ):
        assert mod_key in sys.modules
        assert sys.modules[mod_key] is mod_obj
        assert Path(mod_obj.__file__).resolve() == expected_path.resolve()

    assert PARENT_TEST_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert HARDWARE_DOC_PATH.is_file()
    assert WORK_ITEM_SPEC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for path in (HARDWARE_MODULE_PATH, CLIENT_MODULE_PATH):
        source = path.read_text(encoding="utf-8")
        for forbidden_import in ("subprocess", "socket", "urllib", "http.client", "ctypes"):
            assert f"import {forbidden_import}" not in source, path.name
            assert f"from {forbidden_import}" not in source, path.name


def test_st01_fixture_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.hardware.v1"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["work_item"] == "UAD-E05-WP08-T02"
    assert fixture["issue"] == 421
    assert fixture["subtask"] == {"id": "UAD-E05-WP08-T02-ST01", "issue": 453}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert set(fixture["forbidden_catalog_keys"]) == FORBIDDEN_CATALOG_KEYS
    assert len(FORBIDDEN_CATALOG_KEYS) == 14

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["active_probing_allowed"] is False
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert set(pre["forbidden_commands"]) == (
        CLIENT_FORBIDDEN_COMMANDS | FORBIDDEN_STATE_ACTIONS
    )

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["hardware_catalog_schema"] == "hardware_catalog"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["forbidden_catalog_keys_excluded"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc


def test_st01_expected_and_observed_outcomes_recorded_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == ALL_ACCEPTANCE_CASE_IDS

    ev = fixture["acceptance_evidence"]
    assert ev["subtask"] == {"id": "UAD-E05-WP08-T02-ST01", "issue": 453}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["covers_overflow_missing_value_and_serial_redaction"] is True

    observations_by_id = _cases_by_id(ev["case_observations"])
    assert tuple(observations_by_id.keys()) == ALL_ACCEPTANCE_CASE_IDS

    for case in cases:
        cid = case["case_id"]
        pre = case["preconditions"]
        inp = case["input"]
        expected = case["expected_outcome"]
        failure = case["failure_state"]
        observed = case["observed_outcome"]
        obs_entry = observations_by_id[cid]

        assert expected is not observed, cid
        assert expected is not failure, cid
        assert inp is not observed, cid
        assert "live_pass" not in expected, cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert pre["live_pass"] is False, cid
        assert pre["active_probe_allowed"] is False, cid
        assert pre["compute_opt_in_granted"] is False, cid
        assert pre["target_collection"] == "user_data", cid

        assert failure["not_a_live_pass"] is True, cid
        assert failure["workload_executed"] is False, cid

        assert observed["live_pass"] is False, cid
        assert observed["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["workload_executed"] is False, cid
        assert expected["workload_executed"] is False, cid

        assert obs_entry["classification"] == case["classification"], cid
        assert obs_entry["observed_outcome"]["live_pass"] is False, cid
        assert obs_entry["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs_entry["observed_outcome"]["workload_executed"] is False, cid


def test_st01_unsupported_platforms_and_permissions_are_not_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert EXPECTED_UNSUPPORTED_KEYS <= set(unsupported.keys())

    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["supported"], bool), key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key

    assert unsupported["missing_hardware_fields"]["supported"] is True
    for non_supported_key in EXPECTED_UNSUPPORTED_KEYS - {"missing_hardware_fields"}:
        assert unsupported[non_supported_key]["supported"] is False, non_supported_key

    # Verify passive client assessment permissions/platform gates have zero side effects.
    assert assess_client({"installed": False, "running": False}).state is DiscoveryState.MISSING
    assert assess_client({"installed": True, "running": False}).state is DiscoveryState.STOPPED
    v7 = assess_client(
        {"installed": True, "running": True, "version": "7.6.21", "reachable": True}
    )
    assert v7.state is DiscoveryState.UNSUPPORTED and v7.side_effects == ()
    unavail = assess_client(
        {"installed": True, "running": True, "version": "8.5.7", "reachable": False}
    )
    assert unavail.state is DiscoveryState.UNAVAILABLE and "36330" in unavail.reason
    denied = assess_client(
        {
            "installed": True,
            "running": True,
            "version": "8.5.7",
            "reachable": True,
            "origin_rejected": True,
        }
    )
    assert denied.state is DiscoveryState.PERMISSION_DENIED and denied.side_effects == ()


# ------------------------------------------------------------------ boundary & negative replay


def test_st01_boundary_overflow_vram_preserved_exactly() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])["HW-003-BOUNDARY-OVERFLOW-LARGE-VRAM"]
    assert case["classification"] == "boundary"
    assert case["failure_state"]["is_failure_or_refusal"] is False
    assert case["failure_state"]["not_a_live_pass"] is True

    snapshot = copy.deepcopy(case["input"]["snapshot"])
    snapshot_before = copy.deepcopy(snapshot)
    result = _normalize_hardware(snapshot)
    assert snapshot == snapshot_before

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    gpu_facts = _facts_by_kind(result, "gpu")
    observed_vram = [g["vram_bytes"] for g in gpu_facts]

    # Assert against expected_outcome separately.
    assert gpu_facts == expected["gpus"]
    assert list(result.unknown_fields) == expected["unknown_fields"]
    assert expected["overflow_truncated"] is False
    assert result.workload_executed is expected["workload_executed"] is False

    # Assert against observed_outcome separately.
    assert observed_vram == observed["vram_bytes_exact"]
    assert list(result.unknown_fields) == observed["unknown_fields"]
    assert observed["overflow_truncated"] is False
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert result.workload_executed is observed["workload_executed"] is False

    assert all(type(v) is int for v in observed_vram)
    assert observed_vram[0] > 2**32 - 1
    assert observed_vram[1] > 2**64 - 1
    assert all(isinstance(cl, HardwareClaim) and cl.unverified is True for cl in result.claims)
    for fact in result.catalog_facts:
        assert_catalog_admissible(fact)

    with pytest.raises(FrozenInstanceError):
        setattr(result.claims[0], "unverified", False)


def test_st01_boundary_missing_and_whitespace_values_stay_unknown() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])["HW-004-BOUNDARY-MISSING-VALUES-UNKNOWN"]
    assert case["classification"] == "boundary"
    assert case["failure_state"]["is_failure_or_refusal"] is False
    assert case["failure_state"]["not_a_live_pass"] is True

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    minimal_res = _normalize_hardware(copy.deepcopy(case["input"]["snapshot"]))
    assert _fact_by_kind(minimal_res, "cpu") == expected["cpu"]
    assert _fact_by_kind(minimal_res, "os") == expected["os"]
    assert _facts_by_kind(minimal_res, "gpu") == expected["gpus"] == []
    assert list(minimal_res.unknown_fields) == expected["unknown_fields"]
    assert list(minimal_res.unknown_fields) == observed["unknown_fields"]
    assert minimal_res.workload_executed is expected["workload_executed"] is False
    assert minimal_res.workload_executed is observed["workload_executed"] is False

    gpu_missing_res = _normalize_hardware(
        copy.deepcopy(case["input"]["gpu_missing_vram_snapshot"])
    )
    assert _fact_by_kind(gpu_missing_res, "gpu")["vram_bytes"] is None
    assert _fact_by_kind(gpu_missing_res, "cpu")["architecture"] is None
    assert _fact_by_kind(gpu_missing_res, "cpu")["brand"] is None
    assert list(gpu_missing_res.unknown_fields) == expected["gpu_missing_vram_unknown_fields"]
    assert list(gpu_missing_res.unknown_fields) == observed["gpu_missing_vram_unknown_fields"]
    assert gpu_missing_res.workload_executed is False
    assert all(cl.unverified is True for cl in gpu_missing_res.claims)


def test_st01_boundary_invalid_negative_and_boolean_numerics_coerced_to_unknown() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "HW-005-BOUNDARY-INVALID-NUMERIC-COERCED-TO-UNKNOWN"
    ]
    assert case["classification"] == "boundary"
    assert case["failure_state"]["is_failure_or_refusal"] is False
    assert case["failure_state"]["not_a_live_pass"] is True

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    for input_key in ("snapshot", "boolean_numeric_snapshot"):
        res = _normalize_hardware(copy.deepcopy(case["input"][input_key]))
        cpu_fact = _fact_by_kind(res, "cpu")
        gpu_fact = _fact_by_kind(res, "gpu")

        assert cpu_fact["logical_processors"] is expected["logical_processors"] is None, input_key
        assert gpu_fact["vram_bytes"] is expected["vram_bytes"] is None, input_key
        assert list(res.unknown_fields) == expected["unknown_fields"], input_key
        assert res.workload_executed is expected["workload_executed"] is False, input_key

        assert cpu_fact["logical_processors"] is observed["logical_processors"] is None, input_key
        assert gpu_fact["vram_bytes"] is observed["vram_bytes"] is None, input_key
        assert list(res.unknown_fields) == observed["unknown_fields"], input_key
        assert res.workload_executed is observed["workload_executed"] is False, input_key
        assert all(cl.unverified is True for cl in res.claims), input_key


def test_st01_negative_synthetic_serial_and_identity_redacted_and_rejected() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "HW-006-NEGATIVE-SYNTHETIC-SERIAL-AND-IDENTITY-REDACTED"
    ]
    assert case["classification"] == "negative"
    assert case["failure_state"]["is_failure_or_refusal"] is True
    assert case["failure_state"]["error_code"] == "FORBIDDEN_CATALOG_KEY_REJECTED"
    assert case["failure_state"]["not_a_live_pass"] is True

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    snapshot = copy.deepcopy(case["input"]["snapshot"])
    result = _normalize_hardware(snapshot)
    assert _facts_by_kind(result, "gpu") == expected["gpus"]
    assert list(result.unknown_fields) == expected["unknown_fields"] == observed["unknown_fields"]
    assert result.workload_executed is expected["workload_executed"] is False
    assert result.workload_executed is observed["workload_executed"] is False

    leaked_keys: list[str] = []
    for fact in result.catalog_facts:
        assert_catalog_admissible(fact)
        fact_keys, fact_strings = _walk_keys_and_strings(fact)
        leaked_keys.extend(sorted(fact_keys & FORBIDDEN_CATALOG_KEYS))
        serialized = json.dumps(fact)
        for forbidden_key in FORBIDDEN_CATALOG_KEYS:
            assert forbidden_key not in serialized
        for sentinel in (
            "synthetic-host-serial-example-006",
            "synthetic-unit-serial-placeholder-006",
            "synthetic-gpu-serial-example-006",
            "example-device-id-006",
            "test-tenant-id-006",
            "test-account-id-006",
            "placeholder-username-006",
            "example-host-006.local",
            "192.0.2.6",
            "02:00:00:00:00:06",
            "example-gpu-uuid-006",
            "example-device-uuid-006",
            "synthetic-raw-value-006",
        ):
            assert sentinel not in fact_strings
    assert leaked_keys == expected["forbidden_keys_in_catalog"] == observed["forbidden_keys_in_catalog"]

    with pytest.raises(HardwareMetadataError) as exc_info:
        assert_catalog_admissible(copy.deepcopy(case["input"]["injected_inadmissible_fact"]))
    assert expected["injected_fact_rejected"] is True
    assert observed["injected_fact_rejected"] is True
    assert type(exc_info.value).__name__ == expected["error_type"] == observed["exception_type"]
    assert expected["error_substring"] in str(exc_info.value)

    for forbidden_key in sorted(FORBIDDEN_CATALOG_KEYS):
        with pytest.raises(HardwareMetadataError):
            assert_catalog_admissible({"kind": "gpu", forbidden_key: "synthetic-redacted-test"})
        with pytest.raises(HardwareMetadataError):
            assert_catalog_admissible({"kind": "gpu", "nested": [{forbidden_key: "synthetic-leak"}]})


def test_st01_negative_malformed_snapshot_fails_closed() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "HW-007-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED"
    ]
    assert case["classification"] == "negative"
    assert case["failure_state"]["is_failure_or_refusal"] is True
    assert case["failure_state"]["error_code"] == "INVALID_STATE_SNAPSHOT"
    assert case["failure_state"]["not_a_live_pass"] is True

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    malformed_keys = (
        "non_object_snapshot",
        "missing_info_snapshot",
        "non_object_info_snapshot",
        "missing_version_snapshot",
        "empty_version_snapshot",
    )

    for key in malformed_keys:
        with pytest.raises(BoundaryError) as exc_info:
            _normalize_hardware(copy.deepcopy(case["input"][key]))
        assert type(exc_info.value).__name__ == expected["error_type"], key
        assert type(exc_info.value).__name__ == observed["exception_type"], key

    assert expected["rejected"] is observed["rejected"] is True
    assert expected["fabricated_claims"] == observed["fabricated_claims"] == 0
    assert expected["workload_executed"] is observed["workload_executed"] is False


def test_st01_negative_invalid_gpus_container_fails_closed() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "HW-008-NEGATIVE-INVALID-GPUS-CONTAINER-FAILS-CLOSED"
    ]
    assert case["classification"] == "negative"
    assert case["failure_state"]["is_failure_or_refusal"] is True
    assert case["failure_state"]["error_code"] == "INVALID_GPUS_CONTAINER"
    assert case["failure_state"]["not_a_live_pass"] is True

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(HardwareMetadataError) as exc_info:
        _normalize_hardware(copy.deepcopy(case["input"]["snapshot"]))
    assert type(exc_info.value).__name__ == expected["error_type"] == observed["exception_type"]
    assert expected["error_substring"] in str(exc_info.value)
    assert expected["rejected"] is observed["rejected"] is True
    assert expected["fabricated_claims"] == observed["fabricated_claims"] == 0
    assert expected["workload_executed"] is observed["workload_executed"] is False

    for bad_gpus in (42, True, "scalar"):
        with pytest.raises(HardwareMetadataError):
            _normalize_hardware({"info": {"version": "8.5.7", "gpus": bad_gpus}})


def test_st01_negative_forbidden_commands_and_opt_in_refused() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "HW-009-NEGATIVE-FORBIDDEN-COMMANDS-AND-OPT-IN-REFUSED"
    ]
    assert case["classification"] == "negative"
    assert case["failure_state"]["is_failure_or_refusal"] is True
    assert case["failure_state"]["error_code"] == "PASSIVE_ONLY_SEPARATE_OPT_IN_REQUIRED"
    assert case["failure_state"]["not_a_live_pass"] is True

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    commands_issued: list[str] = []

    for cmd in case["input"]["forbidden_commands_attempted"]:
        policy = classify_cmd(cmd)
        assert policy.value == expected["policy"] == observed["policy"]
        assert policy is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": cmd})

    for action in case["input"]["forbidden_state_actions_attempted"]:
        assert is_forbidden_state_action(action) is True
        policy = classify_cmd("state", action)
        assert policy.value == expected["policy"] == observed["policy"]
        assert policy is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": "state", "state": action})

    assert commands_issued == expected["commands_issued"] == observed["commands_issued"]
    assert expected["refused"] is observed["refused"] is True
    assert expected["compute_opt_in_granted"] is observed["compute_opt_in_granted"] is False
    assert expected["workload_executed"] is observed["workload_executed"] is False


def test_st01_legacy_t01_boundary_and_negative_cases_replayed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_T01_CASE_IDS

    for case in cases:
        res = _normalize_hardware({"info": copy.deepcopy(case["info"])})
        exp = case["expected"]
        if "cpu" in exp:
            cpu = _fact_by_kind(res, "cpu")
            assert cpu["architecture"] == exp["cpu"]["architecture"], case["case_id"]
            assert cpu["brand"] == exp["cpu"]["brand"], case["case_id"]
            assert cpu["logical_processors"] == exp["cpu"]["logical_processors"], case["case_id"]
        if "os" in exp:
            os_fact = _fact_by_kind(res, "os")
            assert os_fact["name"] == exp["os"]["name"], case["case_id"]
            assert os_fact["version"] == exp["os"]["version"], case["case_id"]
        if "gpus" in exp:
            gpus = _facts_by_kind(res, "gpu")
            assert len(gpus) == len(exp["gpus"]), case["case_id"]
            for fact, exp_gpu in zip(gpus, exp["gpus"]):
                for field_name in ("vendor", "device", "pci_bus", "pci_slot", "vram_bytes"):
                    assert fact[field_name] == exp_gpu[field_name], case["case_id"]
        assert res.unknown_fields == tuple(exp["unknown_fields"]), case["case_id"]
        assert res.workload_executed is exp["workload_executed"] is False, case["case_id"]
        for fact in res.catalog_facts:
            assert_catalog_admissible(fact)


def test_st01_observations_envelope_and_zero_secrets_or_real_telemetry() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _cases_by_id(fixture["acceptance_cases"])
    for cid in (
        "HW-001-POSITIVE-FULL-METADATA",
        "HW-003-BOUNDARY-OVERFLOW-LARGE-VRAM",
        "HW-004-BOUNDARY-MISSING-VALUES-UNKNOWN",
        "HW-006-NEGATIVE-SYNTHETIC-SERIAL-AND-IDENTITY-REDACTED",
        "HW-007-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED",
    ):
        obs = cases_by_id[cid]["input"]["synthetic_observation"]
        assert required_fields <= set(obs.keys()), cid
        assert set(obs.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field]), f"{cid}: {uuid_field}"
        assert obs["schema_version"] == "1.0.0", cid
        assert obs["catalog_id"] is None, cid
        assert obs["match_confidence"] is None, cid
        assert obs["raw_value"] is not None, cid
        assert obs["quality"]["state"] in allowed_quality_states, cid

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    assert all(isinstance(s, str) for s in strings)
    assert [f.name for f in fields(HardwareMetadata)] == [
        "claims",
        "catalog_facts",
        "unknown_fields",
        "workload_executed",
    ]


# ------------------------------------------------------------------ causal mutation controls


def test_st01_causal_mutation_controls_verify_boundary_triggers() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # 1. Supplying valid non-negative integers clears HW-005 unknown_fields.
    hw005 = copy.deepcopy(cases["HW-005-BOUNDARY-INVALID-NUMERIC-COERCED-TO-UNKNOWN"]["input"]["snapshot"])
    hw005["info"]["cpus"] = 16
    hw005["info"]["gpus"][0]["vram_bytes"] = 8589934592
    repaired_hw005 = _normalize_hardware(hw005)
    assert repaired_hw005.unknown_fields == ()
    assert _fact_by_kind(repaired_hw005, "cpu")["logical_processors"] == 16
    assert _fact_by_kind(repaired_hw005, "gpu")["vram_bytes"] == 8589934592

    # 2. Removing the injected forbidden key makes HW-006 fact admissible.
    hw006_fact = copy.deepcopy(
        cases["HW-006-NEGATIVE-SYNTHETIC-SERIAL-AND-IDENTITY-REDACTED"]["input"][
            "injected_inadmissible_fact"
        ]
    )
    hw006_fact.pop("serial_number")
    assert_catalog_admissible(hw006_fact)

    # 3. Supplying info.version converts HW-007 malformed snapshot into an explicit unknown_fields result.
    hw007_missing = copy.deepcopy(
        cases["HW-007-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED"]["input"]["missing_version_snapshot"]
    )
    hw007_missing["info"]["version"] = "8.5.7"
    repaired_hw007 = _normalize_hardware(hw007_missing)
    assert repaired_hw007.unknown_fields == ("cpu", "cpu_brand", "cpus", "os", "os_version")
    assert repaired_hw007.workload_executed is False

    # 4. Replacing scalar info.gpus with an empty list clears HW-008 HardwareMetadataError.
    hw008_snap = copy.deepcopy(
        cases["HW-008-NEGATIVE-INVALID-GPUS-CONTAINER-FAILS-CLOSED"]["input"]["snapshot"]
    )
    hw008_snap["info"]["gpus"] = []
    repaired_hw008 = _normalize_hardware(hw008_snap)
    assert _facts_by_kind(repaired_hw008, "gpu") == []
    assert repaired_hw008.workload_executed is False
