"""Offline contract tests for UAD-E04-WP04-T02 (#355) and UAD-E04-WP04-T02-ST01 (#391).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/host.json`` against the BOINC host metadata
normalization contract (``collectors/boinc/host-metadata-collection/normalize.py``,
``docs/planning/e04/host.md``, ``tests/fixtures/planning/e04/upstream.json``,
``schemas/observations/v1.json``, and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys and all 3 baseline T01 ``cases``
  (``host_info_normal``, ``missing_os_version_and_large_bytes``,
  ``redaction_sentinels_and_privacy_gated``)
- Replays all 6 T02/ST01 ``acceptance_cases`` (``HOST-001`` through
  ``HOST-006``) covering positive allowlisted normalization with ETX framing,
  missing ``os_version`` (``null`` without inference), unusually large byte
  values (> 2^32, > 2^53, > 2^64) with exact integer precision, all 5
  redaction sentinels case-insensitively, non-integral/malformed numeric
  fields, missing ``<host_info>`` ``ValueError`` failure, and truncated XML
  ``ET.ParseError`` failure
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome``, with
  ``live_pass=False`` and ``not_a_live_pass=True``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real device/user
  telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "host.json"
UPSTREAM_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"
HOST_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "host.md"
NORMALIZE_PATH = (
    ROOT / "collectors" / "boinc" / "host-metadata-collection" / "normalize.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_NORM_SPEC = importlib.util.spec_from_file_location(
    "uad_e04_wp04_t01_host_normalize", NORMALIZE_PATH
)
assert _NORM_SPEC is not None and _NORM_SPEC.loader is not None
_NORM_MOD = importlib.util.module_from_spec(_NORM_SPEC)
sys.modules[_NORM_SPEC.name] = _NORM_MOD
_NORM_SPEC.loader.exec_module(_NORM_MOD)

CONTRACT_VERSION_STR: str = _NORM_MOD.CONTRACT_VERSION_STR
PRIVACY_GATED_FIELDS: frozenset[str] = _NORM_MOD.PRIVACY_GATED_FIELDS
REDACTION_SENTINELS: frozenset[str] = _NORM_MOD.REDACTION_SENTINELS
HostClaim = _NORM_MOD.HostClaim
HostMetadata = _NORM_MOD.HostMetadata
normalize_host_info = _NORM_MOD.normalize_host_info

EXPECTED_T01_CASE_IDS = (
    "host_info_normal",
    "missing_os_version_and_large_bytes",
    "redaction_sentinels_and_privacy_gated",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "HOST-001-NORMAL-FULL-ALLOWLIST-AND-PRIVACY-EXCLUSION",
    "HOST-002-MISSING-OS-VERSION-AND-LARGE-BYTES",
    "HOST-003-REDACTION-SENTINELS-CASE-INSENSITIVE",
    "HOST-004-NON-INTEGRAL-BYTES-AND-MALFORMED-NUMBERS",
    "HOST-005-MISSING-HOST-INFO-ELEMENT-FAILURE",
    "HOST-006-MALFORMED-XML-TRUNCATED-FAILURE",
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
        "serial_number",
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


def test_fixture_preserves_t01_contract_and_metadata() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS
    assert set(fixture["redaction_sentinels"]) == REDACTION_SENTINELS

    expected_claims = [spec[1] for spec in _NORM_MOD._ALL_SPECS] + ["coprocessors"]
    assert fixture["allowlisted_claims"] == expected_claims

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        metadata = normalize_host_info(case["host_info"])
        expected = case["expected"]
        for field, value in expected["values"].items():
            claim = metadata.claim(field)
            assert claim is not None
            assert claim.value == value
            assert isinstance(claim.value, type(value))
        for field, unit in expected["units"].items():
            claim = metadata.claim(field)
            assert claim is not None and claim.unit == unit
        for field in expected["null_fields"]:
            claim = metadata.claim(field)
            assert claim is not None and claim.value is None
        assert set(metadata.redacted_fields) == set(expected["redacted_fields"])
        assert set(metadata.excluded_fields) == set(expected["excluded_fields"])


def test_fixture_t02_metadata_preconditions_and_architecture_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.host.v1"
    assert fixture["work_item"] == "UAD-E04-WP04-T02"
    assert fixture["issue"] == 355
    assert fixture["parent"] == {"id": "UAD-E04-WP04", "issue": 115, "spec_issue": 354}
    assert fixture["subtask"] == {"id": "UAD-E04-WP04-T02-ST01", "issue": 391}
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["loopback_only"] is True
    assert pre["passive_read_only"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert set(arch["privacy_gated_fields_never_exported_to_catalogs"]) == PRIVACY_GATED_FIELDS

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text


def test_fixture_aligns_with_host_doc_and_upstream_allowlist() -> None:
    fixture = _load_fixture()
    upstream = json.loads(UPSTREAM_FIXTURE_PATH.read_text(encoding="utf-8"))
    doc_text = HOST_DOC_PATH.read_text(encoding="utf-8")

    allowlisted_upstream = {entry["rpc"] for entry in upstream["allowlisted_rpcs"]}
    assert fixture["rpc"] in allowlisted_upstream

    for claim_name in fixture["allowlisted_claims"]:
        assert claim_name in doc_text, claim_name
    for field in fixture["privacy_gated_fields"]:
        assert field in doc_text, field
    for sentinel in fixture["redaction_sentinels"]:
        assert sentinel in doc_text, sentinel


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "missing_host_info_element",
        "malformed_xml_payload",
        "non_integral_byte_value",
        "privacy_gated_identifiers_present",
        "redaction_sentinels_present",
        "unallowlisted_account_or_serial_identifiers",
        "live_host_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["reason"], str) and entry["reason"], key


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
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["preconditions"]["target_collection"] == "user_data"
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["expected_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:4])
def test_replay_positive_and_boundary_cases_against_normalizer(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    xml_payload = case["input"]["xml_payload"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert expected["raises"] is None and observed["raises"] is None
    metadata = normalize_host_info(xml_payload)
    assert isinstance(metadata, HostMetadata)

    # All 15 allowlisted claims are always emitted explicitly.
    assert [c.field for c in metadata.claims] == fixture["allowlisted_claims"]

    for field, value in expected["values"].items():
        claim = metadata.claim(field)
        assert claim is not None, f"{case_id}: missing claim {field}"
        assert isinstance(claim, HostClaim)
        assert claim.value == value == observed["values"][field], f"{case_id}: {field}"
        assert type(claim.value) is type(value), f"{case_id}: {field} exact type mismatch"
        assert claim.source_value is not None, f"{case_id}: {field} missing source_value"

    for field, unit in expected["units"].items():
        claim = metadata.claim(field)
        assert claim is not None and claim.unit == unit, f"{case_id}: {field} unit"

    for field in expected["null_fields"]:
        claim = metadata.claim(field)
        assert claim is not None, f"{case_id}: missing null claim {field}"
        assert claim.value is None, f"{case_id}: {field} must be null"

    for field, src_val in expected.get("source_values_subset", {}).items():
        claim = metadata.claim(field)
        assert claim is not None and claim.source_value == src_val, f"{case_id}: {field}"

    assert list(metadata.redacted_fields) == expected["redacted_fields"] == observed["redacted_fields"]
    assert list(metadata.excluded_fields) == expected["excluded_fields"] == observed["excluded_fields"]

    # Privacy-gated and unallowlisted fields never appear as emitted claims.
    emitted_fields = {c.field for c in metadata.claims}
    emitted_source_fields = {c.source_field for c in metadata.claims}
    assert not (emitted_fields & PRIVACY_GATED_FIELDS)
    assert not (emitted_source_fields & PRIVACY_GATED_FIELDS)
    for dropped in expected.get("unallowlisted_dropped", []):
        assert dropped not in emitted_fields
        assert dropped not in emitted_source_fields

    coprocs = metadata.claim("coprocessors")
    assert coprocs is not None
    if expected["coprocessors"] is None:
        assert coprocs.value is None and observed["coprocessors"] is None
    else:
        expected_coprocs = tuple(expected["coprocessors"])
        assert coprocs.value == expected_coprocs
        assert observed["coprocessors"] == list(expected_coprocs)


def test_large_byte_values_preserve_arbitrary_integer_precision() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "HOST-002-MISSING-OS-VERSION-AND-LARGE-BYTES"
    ]
    metadata = normalize_host_info(case["input"]["xml_payload"])

    os_ver = metadata.claim("os_version")
    assert os_ver is not None and os_ver.value is None and os_ver.source_value is None

    # 2^53 + 1 and 2^64 + 1 would corrupt under float() conversion.
    cache = metadata.claim("cache_bytes")
    disk = metadata.claim("disk_total_bytes")
    assert cache is not None and cache.value == 9007199254740993
    assert disk is not None and disk.value == 18446744073709551617
    assert disk.value != int(float("18446744073709551617"))


@pytest.mark.parametrize(
    "case_id,exc_type",
    (
        ("HOST-005-MISSING-HOST-INFO-ELEMENT-FAILURE", ValueError),
        ("HOST-006-MALFORMED-XML-TRUNCATED-FAILURE", ET.ParseError),
    ),
)
def test_replay_negative_failure_cases_raise_without_fabricating_claims(
    case_id: str, exc_type: type[Exception]
) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert expected["raises"] == exc_type.__name__ == observed["raises"]
    assert expected["claims_emitted"] == 0 == observed["claims_emitted"]
    assert case["failure_state"]["no_fabricated_claims"] is True

    with pytest.raises(exc_type) as exc_info:
        normalize_host_info(case["input"]["xml_payload"])

    if "error_message_contains" in expected:
        assert expected["error_message_contains"] in str(exc_info.value)


def test_negative_controls_for_sentinels_privacy_and_byte_parsing() -> None:
    # Every configured sentinel is treated case-insensitively and never forwarded.
    for sentinel in REDACTION_SENTINELS:
        for variant in (sentinel, sentinel.lower(), f"  {sentinel.lower()}  "):
            escaped = (
                variant.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )
            md = normalize_host_info(f"<host_info><os_name>{escaped}</os_name></host_info>")
            os_claim = md.claim("os_name")
            assert os_claim is not None
            assert os_claim.value is None
            assert os_claim.source_value is None
            assert md.redacted_fields == ("os_name",)

    # Every privacy-gated field is dropped and listed in excluded_fields.
    for pg_field in sorted(PRIVACY_GATED_FIELDS):
        md = normalize_host_info(
            f"<host_info><os_name>Linux</os_name><{pg_field}>synthetic-id</{pg_field}></host_info>"
        )
        assert md.excluded_fields == (pg_field,)
        assert md.claim(pg_field) is None

    # Non-integral byte floats fail closed to null rather than rounding.
    fractional = normalize_host_info("<host_info><m_nbytes>1024.25</m_nbytes></host_info>")
    mem = fractional.claim("memory_bytes")
    assert mem is not None and mem.value is None and mem.source_value == "1024.25"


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
        "HOST-001-NORMAL-FULL-ALLOWLIST-AND-PRIVACY-EXCLUSION",
        "HOST-006-MALFORMED-XML-TRUNCATED-FAILURE",
    ):
        case = cases_by_id[case_id]
        assert case["preconditions"]["target_collection"] == "user_data"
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


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
