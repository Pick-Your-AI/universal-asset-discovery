"""Offline contract tests for UAD-E04-WP12-T02 (#371) and UAD-E04-WP12-T02-ST01 (#399).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/normalize.json`` against the BOINC observation
normalization contract (``collectors/boinc/observation-normalization/boinc_normalize.py``,
``docs/planning/e04/normalize.md``, ``schemas/observations/observation-envelope/observation_envelope.py``,
``schemas/observations/observation-envelope/envelope.schema.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, ``field_map``, ``forbidden_rpcs``, and T01
  ``cases`` (``full_normalization``, ``partial_data``) unchanged and passing
- Replays mixed partial data (missing optional fields, unparseable numeric
  claims, nullable ``observed_at`` with missing clock) through
  ``normalize_observation``, ``ingest_batch``, and ``order_for_history`` without
  inventing identity, timestamp, or precision
- Rejects invalid ``raw_xml`` types, invalid/incomplete ``context``, missing
  ``<host_info>``, malformed XML, clock/time mismatches, and idempotency-key
  reuse conflicts as unsupported, while keeping exact duplicate replay
  idempotent and cross-tenant keys isolated
- Enforces passive boundary (``FORBIDDEN_RPCS`` never issued,
  ``consent.purpose == "passive_discovery"``), PostgreSQL three-collections
  separation (``user_data`` vs ``hardware_catalog`` / ``software_catalog``),
  explicit ``unverified=True``, and ST01 separate input/expected/failure/observed
  evidence with ``live_pass=False`` and ``not_a_live_pass=True``
- Enforces zero credentials, secrets, or real device/user telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "normalize.json"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "normalize.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PARENT_MOD_PATH = (
    ROOT / "collectors" / "boinc" / "observation-normalization" / "boinc_normalize.py"
)
PARENT_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "observation-normalization" / "test_boinc_normalize.py"
)
ENVELOPE_MOD_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
ENVELOPE_SCHEMA_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
)

EXPECTED_CASE_IDS = (
    "NRM-001-FULL-NORMALIZATION",
    "NRM-002-MIXED-PARTIAL-DATA-REPLAY",
    "NRM-003-NULLABLE-OBSERVED-AT-BOUNDARY",
    "NRM-004-IDEMPOTENT-EXACT-DUPLICATE-REPLAY",
    "NRM-005-UNPARSEABLE-NUMERIC-NO-COERCION",
    "NRM-006-REJECT-INVALID-RAW-XML-TYPE",
    "NRM-007-REJECT-INVALID-CONTEXT-OR-MISSING-KEYS",
    "NRM-008-REJECT-MISSING-HOST-INFO-OR-MALFORMED-XML",
    "NRM-009-REJECT-IDEMPOTENCY-KEY-REUSE-CONFLICT",
    "NRM-010-PASSIVE-BOUNDARY-FORBIDDEN-RPCS-AND-THREE-COLLECTIONS",
)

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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
        "hostname",
        "user_email",
        "host_cpid",
        "gui_rpc_auth",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered prior to exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


boinc_normalize = _load_module("uad_e04_wp12_t01_boinc_normalize", PARENT_MOD_PATH)
oe = _load_module("uad_e02_wp10_t01_observation_envelope_for_e04_wp12", ENVELOPE_MOD_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_k, sub_s = _walk_keys_and_strings(value)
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


def _assert_all_claims_unverified(normalized_value: dict[str, Any]) -> None:
    assert normalized_value
    for category, fields in normalized_value.items():
        assert isinstance(fields, dict) and fields, category
        for field_name, claim in fields.items():
            assert claim["unverified"] is True, f"{category}.{field_name} must be unverified=True"
            assert "unit" in claim, f"{category}.{field_name} missing unit"
            assert "source_field" in claim, f"{category}.{field_name} missing source_field"
            assert "source_value" in claim, f"{category}.{field_name} missing source_value"


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert PARENT_MOD_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert ENVELOPE_MOD_PATH.is_file()
    assert ENVELOPE_SCHEMA_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_architectural_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.normalize.v1"
    assert fixture["work_item"] == "UAD-E04-WP12-T02"
    assert fixture["issue"] == 371
    assert fixture["parent"] == {"id": "UAD-E04-WP12", "issue": 124, "spec_issue": 370}
    assert fixture["subtask"] == {"id": "UAD-E04-WP12-T02-ST01", "issue": 399}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["mutating_rpcs_prohibited"] is True

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["envelope_schema_version"] == "2.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["no_identity_timestamp_or_precision_invention"] is True
    assert arch["raw_units_preserved_without_coercion"] is True

    three_col_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_doc


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"
    assert not UNDASHED_HEX_RE.search(raw_text), "Unexpected undashed hex token/serial in fixture"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)


# ------------------------------------------------------------------ T01 parity


def test_t01_contract_and_cases_preserved_unchanged() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == boinc_normalize.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["schema_version"] == boinc_normalize.SCHEMA_VERSION == "2.0.0"
    assert fixture["payload_schema_id"] == boinc_normalize.PAYLOAD_SCHEMA_ID == "uad.payload.boinc.host"
    assert set(fixture["forbidden_rpcs"]) == boinc_normalize.FORBIDDEN_RPCS

    t01_cases = {c["case_id"]: c for c in fixture["cases"]}
    assert {"full_normalization", "partial_data"} <= set(t01_cases)

    full = t01_cases["full_normalization"]
    full_env = boinc_normalize.normalize_observation(full["host_info"], full["context"])
    assert oe.validate(full_env) == []
    assert full_env["schema_version"] == full["expected"]["schema_version"]
    assert full_env["quality"]["state"] == full["expected"]["quality"]
    assert full_env["normalized_value"]["cpu"]["logical_processors"]["value"] == 16
    assert full_env["normalized_value"]["cpu"]["logical_processors"]["unit"] == "count"

    partial = t01_cases["partial_data"]
    partial_env = boinc_normalize.normalize_observation(partial["host_info"], partial["context"])
    assert oe.validate(partial_env) == []
    assert partial_env["schema_version"] == partial["expected"]["schema_version"]
    assert partial_env["quality"]["state"] == partial["expected"]["quality"]
    assert partial_env["normalized_value"]["host"]["os_version"]["value"] is None

    # Verify field_map categories and units match boinc_normalize output and docs.
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for category, fields in fixture["field_map"].items():
        assert category in full_env["normalized_value"]
        assert category in doc_text
        for field_name, unit in fields.items():
            assert field_name in full_env["normalized_value"][category]
            assert full_env["normalized_value"][category][field_name]["unit"] == unit
            assert field_name in doc_text


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "invalid_raw_xml_type",
        "invalid_or_incomplete_context",
        "missing_host_info_or_malformed_xml",
        "idempotency_key_reuse_conflict",
        "missing_time_with_non_missing_clock",
        "forbidden_mutating_rpcs",
        "live_boinc_host_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["disposition"] == "unsupported", key
        assert entry["not_a_live_pass"] is True, key


# ------------------------------------------------------------------ Acceptance case replays


def test_nrm_001_full_normalization_replay() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-001-FULL-NORMALIZATION")
    inp = case["input"]
    expected = case["expected_outcome"]

    envelope = boinc_normalize.normalize_observation(inp["host_info"], inp["context"])
    assert oe.validate(envelope) == expected["validation_errors"] == []
    assert envelope["schema_version"] == expected["schema_version"]
    assert envelope["quality"]["state"] == expected["quality_state"]
    assert envelope["consent"]["purpose"] == expected["consent_purpose"]
    assert envelope["catalog_id"] is None and expected["catalog_id"] is None
    assert envelope["match_confidence"] is None and expected["match_confidence"] is None
    assert envelope["raw_value"] == {"xml": inp["host_info"]}
    _assert_all_claims_unverified(envelope["normalized_value"])

    norm = envelope["normalized_value"]
    assert norm["cpu"]["logical_processors"]["unit"] == expected["units"]["logical_processors"]
    assert norm["benchmarks"]["fpops"]["unit"] == expected["units"]["fpops"]
    assert norm["benchmarks"]["iops"]["unit"] == expected["units"]["iops"]
    assert norm["benchmarks"]["membw"]["unit"] == expected["units"]["membw"]
    assert norm["benchmarks"]["calculated_at"]["unit"] == expected["units"]["calculated_at"]
    assert norm["availability"]["disk_total_bytes"]["unit"] == expected["units"]["disk_total_bytes"]
    assert norm["availability"]["disk_available_bytes"]["unit"] == expected["units"]["disk_available_bytes"]


def test_nrm_002_mixed_partial_data_replay_batch_and_history_ordering() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-002-MIXED-PARTIAL-DATA-REPLAY")
    records = case["input"]["records"]
    expected = case["expected_outcome"]

    envelopes = [
        boinc_normalize.normalize_observation(rec["host_info"], rec["context"])
        for rec in records
    ]
    for env in envelopes:
        assert oe.validate(env) == []
        _assert_all_claims_unverified(env["normalized_value"])

    assert [env["quality"]["state"] for env in envelopes] == expected["quality_states"]
    # Second record has unparseable p_fpops; verify raw source_value preserved without coercion.
    fpops_claim = envelopes[1]["normalized_value"]["benchmarks"]["fpops"]
    assert fpops_claim["value"] is None
    assert fpops_claim["source_value"] == "synthetic-unparseable"
    assert fpops_claim["unit"] == "flops"
    # Third record has observed_at=None and must stay None.
    assert envelopes[2]["observed_at"] is None

    batch_result = oe.ingest_batch(envelopes)
    assert batch_result["accepted"] == expected["accepted_ids"]
    assert batch_result["duplicates"] == expected["duplicates"] == []
    assert batch_result["conflicts"] == expected["conflicts"] == []
    assert batch_result["rejected"] == expected["rejected"] == []

    ordered, unordered = oe.order_for_history(envelopes)
    assert ordered == expected["history_ordered"]
    assert unordered == expected["history_unordered"]


def test_nrm_003_nullable_observed_at_and_mismatched_clock_boundary() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-003-NULLABLE-OBSERVED-AT-BOUNDARY")
    inp = case["input"]
    expected = case["expected_outcome"]

    valid_env = boinc_normalize.normalize_observation(inp["host_info"], inp["valid_context"])
    assert valid_env["observed_at"] is None
    assert oe.validate(valid_env) == expected["valid_envelope_errors"] == []

    bad_clock_env = boinc_normalize.normalize_observation(
        inp["host_info"], inp["mismatched_clock_context"]
    )
    errors = oe.validate(bad_clock_env)
    assert expected["mismatched_clock_error"] in errors

    batch_result = oe.ingest_batch([valid_env, bad_clock_env])
    assert batch_result["accepted"] == [valid_env["observation_id"]]
    assert len(batch_result["rejected"]) == 1
    assert batch_result["rejected"][0][0] == bad_clock_env["observation_id"]


def test_nrm_004_idempotent_exact_duplicate_replay() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-004-IDEMPOTENT-EXACT-DUPLICATE-REPLAY")
    inp = case["input"]
    expected = case["expected_outcome"]

    first_env = boinc_normalize.normalize_observation(inp["host_info"], inp["first_context"])
    replay_context = copy.deepcopy(inp["first_context"])
    replay_context["observation_id"] = inp["replay_observation_id"]
    replay_env = boinc_normalize.normalize_observation(inp["host_info"], replay_context)

    assert first_env["idempotency_key"] == replay_env["idempotency_key"]
    result = oe.ingest_batch([first_env, replay_env])
    assert result["accepted"] == expected["accepted"]
    assert result["duplicates"] == expected["duplicates"]
    assert result["conflicts"] == expected["conflicts"] == []
    assert result["rejected"] == expected["rejected"] == []


def test_nrm_005_unparseable_numeric_fields_no_coercion_or_precision_invention() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-005-UNPARSEABLE-NUMERIC-NO-COERCION")
    inp = case["input"]
    expected = case["expected_outcome"]

    env = boinc_normalize.normalize_observation(inp["host_info"], inp["context"])
    assert oe.validate(env) == []
    assert env["quality"]["state"] == expected["quality_state"] == "partial"

    norm = env["normalized_value"]
    ncpus = norm["cpu"]["logical_processors"]
    assert ncpus["value"] is None and expected["logical_processors_value"] is None
    assert ncpus["source_value"] == expected["logical_processors_source_value"]
    assert ncpus["unit"] == expected["logical_processors_unit"]
    assert ncpus["unverified"] is True

    fpops = norm["benchmarks"]["fpops"]
    assert fpops["value"] is None and expected["fpops_value"] is None
    assert fpops["source_value"] == expected["fpops_source_value"]
    assert fpops["unit"] == expected["fpops_unit"]
    assert fpops["unverified"] is True

    disk_total = norm["availability"]["disk_total_bytes"]
    assert disk_total["value"] is None and expected["disk_total_value"] is None
    assert disk_total["source_value"] == expected["disk_total_source_value"]
    assert disk_total["unit"] == expected["disk_total_unit"]
    assert disk_total["unverified"] is True


def test_nrm_006_reject_invalid_raw_xml_type() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-006-REJECT-INVALID-RAW-XML-TYPE")
    inp = case["input"]
    expected = case["expected_outcome"]

    for invalid_xml in inp["invalid_raw_xml_variants"]:
        with pytest.raises(ValueError) as exc_info:
            boinc_normalize.normalize_observation(invalid_xml, inp["context"])
        assert expected["error_substring"] in str(exc_info.value)


def test_nrm_007_reject_invalid_context_missing_keys_and_future_synchronized_clock() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-007-REJECT-INVALID-CONTEXT-OR-MISSING-KEYS")
    inp = case["input"]
    expected = case["expected_outcome"]

    for variant in inp["invalid_contexts"]:
        with pytest.raises(ValueError) as exc_info:
            boinc_normalize.normalize_observation(inp["host_info"], variant["context"])
        assert variant["expected_error"] in str(exc_info.value), variant["label"]

    future_env = boinc_normalize.normalize_observation(
        inp["host_info"], inp["future_synchronized_context"]
    )
    errors = oe.validate(future_env)
    assert expected["future_synchronized_error"] in errors


def test_nrm_008_reject_missing_host_info_or_malformed_xml() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-008-REJECT-MISSING-HOST-INFO-OR-MALFORMED-XML")
    inp = case["input"]
    expected = case["expected_outcome"]

    with pytest.raises(ValueError) as val_exc:
        boinc_normalize.normalize_observation(inp["missing_host_info_xml"], inp["context"])
    assert expected["missing_host_info_message"] in str(val_exc.value)

    with pytest.raises(ET.ParseError):
        boinc_normalize.normalize_observation(inp["malformed_xml"], inp["context"])


def test_nrm_009_reject_idempotency_key_reuse_conflict_and_isolate_tenants() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-009-REJECT-IDEMPOTENCY-KEY-REUSE-CONFLICT")
    inp = case["input"]
    expected = case["expected_outcome"]

    base_ctx = {
        "device_id": inp["device_id"],
        "source_id": inp["shared_source_id"],
        "source_record_id": inp["shared_source_record_id"],
        "observed_at": inp["observed_at"],
        "ingested_at": inp["ingested_at"],
        "clock": copy.deepcopy(inp["clock"]),
        "collector_version": inp["collector_version"],
        "consent_event_id": inp["consent_event_id"],
    }

    ctx_first = dict(base_ctx, tenant_id=inp["tenant_a"], observation_id=inp["first_observation_id"])
    ctx_reuse = dict(base_ctx, tenant_id=inp["tenant_a"], observation_id=inp["conflict_observation_id"])
    ctx_tenant_b = dict(
        base_ctx, tenant_id=inp["tenant_b"], observation_id=inp["isolated_tenant_observation_id"]
    )

    env_first = boinc_normalize.normalize_observation(inp["first_host_info"], ctx_first)
    env_reuse = boinc_normalize.normalize_observation(inp["reused_different_host_info"], ctx_reuse)
    env_tenant_b = boinc_normalize.normalize_observation(
        inp["reused_different_host_info"], ctx_tenant_b
    )

    # Same tenant + source + source_record_id shares key -> conflict; different tenant -> distinct key.
    assert env_first["idempotency_key"] == env_reuse["idempotency_key"]
    assert env_first["idempotency_key"] != env_tenant_b["idempotency_key"]

    result = oe.ingest_batch([env_first, env_reuse, env_tenant_b])
    assert result["accepted"] == expected["accepted"]
    assert result["conflicts"] == expected["conflicts"]
    assert result["duplicates"] == expected["duplicates"] == []
    assert result["rejected"] == expected["rejected"] == []


def test_nrm_010_passive_boundary_forbidden_rpcs_and_three_collections_separation() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "NRM-010-PASSIVE-BOUNDARY-FORBIDDEN-RPCS-AND-THREE-COLLECTIONS")
    inp = case["input"]
    expected = case["expected_outcome"]

    assert set(inp["forbidden_rpcs"]) == boinc_normalize.FORBIDDEN_RPCS
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for rpc_name in inp["forbidden_rpcs"]:
        assert rpc_name in doc_text, rpc_name

    env = boinc_normalize.normalize_observation(inp["host_info"], inp["context"])
    assert oe.validate(env) == []
    assert env["consent"]["purpose"] == expected["consent_purpose"] == "passive_discovery"
    assert env["catalog_id"] is None and expected["catalog_id"] is None
    assert env["match_confidence"] is None and expected["match_confidence"] is None
    assert case["preconditions"]["target_collection"] == expected["target_collection"] == "user_data"
    assert expected["exported_to_hardware_catalog"] is False
    assert expected["exported_to_software_catalog"] is False


# ------------------------------------------------------------------ ST01 evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == {"positive", "boundary", "negative"}

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E04-WP12-T02"
    assert ev["issue"] == 371
    assert ev["subtask"] == {"id": "UAD-E04-WP12-T02-ST01", "issue": 399}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["boinc_client_command_runs"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = ev["case_observations"]
    assert len(observations) == len(cases)
    cases_by_id = {c["case_id"]: c for c in cases}

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["input_preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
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
            assert isinstance(case[section], dict) and case[section], f"{cid} missing {section}"

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
