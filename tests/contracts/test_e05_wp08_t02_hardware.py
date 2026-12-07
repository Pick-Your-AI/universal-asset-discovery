"""Offline contract tests for UAD-E05-WP08-T02 (#421) and UAD-E05-WP08-T02-ST01 (#453).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/hardware.json`` against the Folding@home hardware
metadata contract
(``collectors/foldingathome/hardware-metadata/fah_hardware_metadata.py``,
``collectors/foldingathome/client.py``, ``docs/planning/e05/hardware.md``,
``schemas/observations/v1.json``, and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, ``forbidden_catalog_keys``, and 4 original
  ``cases`` unchanged so parent T01 tests continue to pass
- Replays all 9 T02/ST01 acceptance cases (``HW-001`` through ``HW-009``)
  covering full metadata normalization, dict-keyed multi-GPU parsing, 32-bit and
  64-bit VRAM overflow preservation, missing/whitespace value handling,
  negative/boolean numeric coercion, synthetic serial/identity redaction across
  all 14 ``FORBIDDEN_CATALOG_KEYS``, fail-closed malformed snapshot and invalid
  ``gpus`` container errors, and passive command boundaries
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import asdict, fields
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
HARDWARE_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "hardware-metadata"
    / "fah_hardware_metadata.py"
)
CLIENT_MODULE_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
HARDWARE_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "hardware.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CLIENT_MOD = _load_module("client", CLIENT_MODULE_PATH)
_HW_MOD = _load_module("uad_e05_wp08_t01_fah_hardware_metadata", HARDWARE_MODULE_PATH)

CONTRACT_VERSION_STR: str = _HW_MOD.CONTRACT_VERSION_STR
FORBIDDEN_CATALOG_KEYS: frozenset[str] = _HW_MOD.FORBIDDEN_CATALOG_KEYS
HardwareClaim = _HW_MOD.HardwareClaim
HardwareMetadata = _HW_MOD.HardwareMetadata
HardwareMetadataError = _HW_MOD.HardwareMetadataError
assert_catalog_admissible = _HW_MOD.assert_catalog_admissible
normalize_hardware = _HW_MOD.normalize_hardware

BoundaryError = _CLIENT_MOD.BoundaryError
CLIENT_FORBIDDEN_COMMANDS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_COMMANDS
FORBIDDEN_STATE_ACTIONS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_STATE_ACTIONS
Policy = _CLIENT_MOD.Policy
assert_passive_frame = _CLIENT_MOD.assert_passive_frame
classify_cmd = _CLIENT_MOD.classify_cmd
is_forbidden_state_action = _CLIENT_MOD.is_forbidden_state_action

EXPECTED_T01_CASE_IDS = (
    "full_metadata",
    "overflow_large_vram",
    "missing_values",
    "serial_redaction",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "HW-001-POSITIVE-FULL-METADATA",
    "HW-002-POSITIVE-DICT-KEYED-MULTI-GPU",
    "HW-003-BOUNDARY-OVERFLOW-LARGE-VRAM",
    "HW-004-BOUNDARY-MISSING-VALUES-UNKNOWN",
    "HW-005-BOUNDARY-INVALID-NUMERIC-COERCED-TO-UNKNOWN",
    "HW-006-NEGATIVE-SYNTHETIC-SERIAL-AND-IDENTITY-REDACTED",
    "HW-007-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED",
    "HW-008-NEGATIVE-INVALID-GPUS-CONTAINER-FAILS-CLOSED",
    "HW-009-NEGATIVE-FORBIDDEN-COMMANDS-AND-OPT-IN-REFUSED",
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
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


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


def test_t01_keys_and_original_cases_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert set(fixture["forbidden_catalog_keys"]) == FORBIDDEN_CATALOG_KEYS

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        result = normalize_hardware({"info": case["info"]})
        expected = case["expected"]

        if "cpu" in expected:
            cpu = _fact_by_kind(result, "cpu")
            assert cpu["architecture"] == expected["cpu"]["architecture"], case["case_id"]
            assert cpu["brand"] == expected["cpu"]["brand"], case["case_id"]
            assert cpu["logical_processors"] == expected["cpu"]["logical_processors"], case["case_id"]

        if "os" in expected:
            os_fact = _fact_by_kind(result, "os")
            assert os_fact["name"] == expected["os"]["name"], case["case_id"]
            assert os_fact["version"] == expected["os"]["version"], case["case_id"]

        if "gpus" in expected:
            gpu_facts = _facts_by_kind(result, "gpu")
            assert len(gpu_facts) == len(expected["gpus"]), case["case_id"]
            for fact, exp_gpu in zip(gpu_facts, expected["gpus"]):
                assert fact["vendor"] == exp_gpu["vendor"], case["case_id"]
                assert fact["device"] == exp_gpu["device"], case["case_id"]
                assert fact["pci_bus"] == exp_gpu["pci_bus"], case["case_id"]
                assert fact["pci_slot"] == exp_gpu["pci_slot"], case["case_id"]
                assert fact["vram_bytes"] == exp_gpu["vram_bytes"], case["case_id"]

        assert result.unknown_fields == tuple(expected["unknown_fields"]), case["case_id"]
        assert result.workload_executed is expected["workload_executed"], case["case_id"]


def test_t02_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.hardware.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP08-T02"
    assert fixture["issue"] == 421
    assert fixture["parent"] == {"id": "UAD-E05-WP08", "issue": 136, "impl_issue": 420}
    assert fixture["subtask"] == {"id": "UAD-E05-WP08-T02-ST01", "issue": 453}
    assert fixture["issue_refs"] == [
        "UAD-E05-WP08-T01",
        "UAD-E05-WP08-T02",
        "UAD-E05-WP08-T02-ST01",
    ]
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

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
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["forbidden_catalog_keys_excluded"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    doc_text = HARDWARE_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/hardware.json" in doc_text
    assert "FORBIDDEN_CATALOG_KEYS" in doc_text
    assert "normalize_hardware" in doc_text


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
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
    assert required_keys <= set(unsupported.keys())
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_acceptance_evidence_and_separated_case_records() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    cases_by_id = _index_by_id(cases)
    assert tuple(cases_by_id.keys()) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E05-WP08-T02"
    assert ev["issue"] == 421
    assert ev["subtask"] == {"id": "UAD-E05-WP08-T02-ST01", "issue": 453}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["covers_overflow_missing_value_and_serial_redaction"] is True

    observations = ev["case_observations"]
    assert [o["case_id"] for o in observations] == list(EXPECTED_ACCEPTANCE_CASE_IDS)

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict) and case[section], f"{cid}: {section}"

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["live_pass"] is False, cid
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid
        assert case["preconditions"]["target_collection"] == "user_data", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid


def test_positive_full_and_dict_keyed_multi_gpu_metadata() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    # HW-001: full metadata with provenance and unverified=True on every claim
    c1 = cases["HW-001-POSITIVE-FULL-METADATA"]
    r1 = normalize_hardware(c1["input"]["snapshot"])
    assert isinstance(r1, HardwareMetadata)
    assert r1.workload_executed is False
    assert len(r1.claims) == c1["expected_outcome"]["claim_count"] == 10
    assert all(isinstance(cl, HardwareClaim) and cl.unverified is True for cl in r1.claims)
    assert _fact_by_kind(r1, "cpu") == c1["expected_outcome"]["cpu"]
    assert _fact_by_kind(r1, "os") == c1["expected_outcome"]["os"]
    assert _facts_by_kind(r1, "gpu") == c1["expected_outcome"]["gpus"]
    assert r1.unknown_fields == ()
    for fact in r1.catalog_facts:
        assert_catalog_admissible(fact)

    arch_claim = next(c for c in r1.claims if c.kind == "cpu" and c.field == "architecture")
    assert arch_claim.source_field == "cpu"
    assert arch_claim.source_value == "amd64"
    vram_claim = next(c for c in r1.claims if c.kind == "memory" and c.field == "vram_bytes")
    assert vram_claim.unit == "bytes"
    assert vram_claim.value == 10485760000
    assert vram_claim.source_value == "10485760000"

    # HW-002: dict-keyed gpus with string and integer vram_bytes
    c2 = cases["HW-002-POSITIVE-DICT-KEYED-MULTI-GPU"]
    r2 = normalize_hardware(c2["input"]["snapshot"])
    assert len(r2.claims) == c2["expected_outcome"]["claim_count"] == 15
    assert all(cl.unverified is True for cl in r2.claims)
    assert _fact_by_kind(r2, "cpu") == c2["expected_outcome"]["cpu"]
    assert _fact_by_kind(r2, "os") == c2["expected_outcome"]["os"]
    assert _facts_by_kind(r2, "gpu") == c2["expected_outcome"]["gpus"]
    assert r2.unknown_fields == ()
    assert r2.workload_executed is False


def test_overflow_vram_preserved_exactly_beyond_32bit_and_64bit() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["HW-003-BOUNDARY-OVERFLOW-LARGE-VRAM"]
    result = normalize_hardware(case["input"]["snapshot"])

    gpu_facts = _facts_by_kind(result, "gpu")
    assert gpu_facts == case["expected_outcome"]["gpus"]
    vram_values = [g["vram_bytes"] for g in gpu_facts]
    assert vram_values == [1125899906842624, 18446744073709563961]
    assert vram_values[0] > 2**32 - 1
    assert vram_values[1] > 2**64 - 1
    assert all(type(v) is int for v in vram_values)
    assert result.unknown_fields == ()
    assert result.workload_executed is False


def test_missing_values_and_invalid_numerics_stay_unknown_never_fabricated() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    # HW-004: missing and whitespace-only values
    c4 = cases["HW-004-BOUNDARY-MISSING-VALUES-UNKNOWN"]
    r4_minimal = normalize_hardware(c4["input"]["snapshot"])
    assert _fact_by_kind(r4_minimal, "cpu") == c4["expected_outcome"]["cpu"]
    assert _fact_by_kind(r4_minimal, "os") == c4["expected_outcome"]["os"]
    assert _facts_by_kind(r4_minimal, "gpu") == []
    assert r4_minimal.unknown_fields == tuple(c4["expected_outcome"]["unknown_fields"])
    assert r4_minimal.workload_executed is False

    r4_gpu = normalize_hardware(c4["input"]["gpu_missing_vram_snapshot"])
    assert r4_gpu.unknown_fields == tuple(c4["expected_outcome"]["gpu_missing_vram_unknown_fields"])
    assert _fact_by_kind(r4_gpu, "gpu")["vram_bytes"] is None
    assert r4_gpu.workload_executed is False

    # HW-005: negative and boolean numeric fields
    c5 = cases["HW-005-BOUNDARY-INVALID-NUMERIC-COERCED-TO-UNKNOWN"]
    for key in ("snapshot", "boolean_numeric_snapshot"):
        r5 = normalize_hardware(c5["input"][key])
        assert _fact_by_kind(r5, "cpu")["logical_processors"] is None, key
        assert _fact_by_kind(r5, "gpu")["vram_bytes"] is None, key
        assert r5.unknown_fields == tuple(c5["expected_outcome"]["unknown_fields"]), key
        assert r5.workload_executed is False


def test_synthetic_serial_and_identity_redacted_and_rejected_if_injected() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "HW-006-NEGATIVE-SYNTHETIC-SERIAL-AND-IDENTITY-REDACTED"
    ]
    result = normalize_hardware(case["input"]["snapshot"])

    assert _facts_by_kind(result, "gpu") == case["expected_outcome"]["gpus"]
    assert result.unknown_fields == ()
    assert result.workload_executed is False

    # Every emitted catalog fact must pass assert_catalog_admissible and contain zero forbidden keys
    for fact in result.catalog_facts:
        assert_catalog_admissible(fact)
        fact_keys, fact_strings = _walk_keys_and_strings(fact)
        assert fact_keys.isdisjoint(FORBIDDEN_CATALOG_KEYS)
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

    # Direct injection of a forbidden key (top-level or nested) fails closed
    with pytest.raises(HardwareMetadataError) as exc_info:
        assert_catalog_admissible(case["input"]["injected_inadmissible_fact"])
    assert case["expected_outcome"]["error_substring"] in str(exc_info.value)

    for forbidden_key in sorted(FORBIDDEN_CATALOG_KEYS):
        with pytest.raises(HardwareMetadataError):
            assert_catalog_admissible({"kind": "gpu", "nested": [{forbidden_key: "synthetic-leak"}]})


def test_malformed_snapshot_and_invalid_gpus_fail_closed() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    c7 = cases["HW-007-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED"]
    for key in (
        "non_object_snapshot",
        "missing_info_snapshot",
        "non_object_info_snapshot",
        "missing_version_snapshot",
        "empty_version_snapshot",
    ):
        with pytest.raises(BoundaryError):
            normalize_hardware(c7["input"][key])

    c8 = cases["HW-008-NEGATIVE-INVALID-GPUS-CONTAINER-FAILS-CLOSED"]
    with pytest.raises(HardwareMetadataError) as exc_info:
        normalize_hardware(c8["input"]["snapshot"])
    assert c8["expected_outcome"]["error_substring"] in str(exc_info.value)


def test_passive_boundary_forbids_commands_and_network_imports() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "HW-009-NEGATIVE-FORBIDDEN-COMMANDS-AND-OPT-IN-REFUSED"
    ]
    assert set(case["input"]["forbidden_commands_attempted"]) == CLIENT_FORBIDDEN_COMMANDS
    assert set(case["input"]["forbidden_state_actions_attempted"]) == FORBIDDEN_STATE_ACTIONS

    for cmd in case["input"]["forbidden_commands_attempted"]:
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": cmd})

    for action in case["input"]["forbidden_state_actions_attempted"]:
        assert is_forbidden_state_action(action) is True
        assert classify_cmd("state", action) is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": "state", "state": action})

    module_source = HARDWARE_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in ("subprocess", "socket", "urllib", "http.client", "ctypes"):
        assert f"import {forbidden_import}" not in module_source
        assert f"from {forbidden_import}" not in module_source

    assert case["expected_outcome"]["refused"] is True
    assert case["expected_outcome"]["compute_opt_in_granted"] is False
    assert case["expected_outcome"]["workload_executed"] is False


def test_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for cid in (
        "HW-001-POSITIVE-FULL-METADATA",
        "HW-003-BOUNDARY-OVERFLOW-LARGE-VRAM",
        "HW-004-BOUNDARY-MISSING-VALUES-UNKNOWN",
        "HW-006-NEGATIVE-SYNTHETIC-SERIAL-AND-IDENTITY-REDACTED",
        "HW-007-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED",
    ):
        case = cases_by_id[cid]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert record["raw_value"] is not None, cid
        assert record["quality"]["state"] in allowed_quality_states, cid


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
    assert all(f.name != "__init__.py" for f in (ROOT / "tests" / "contracts").iterdir())
    assert [f.name for f in fields(HardwareMetadata)] == [
        "claims",
        "catalog_facts",
        "unknown_fields",
        "workload_executed",
    ]
