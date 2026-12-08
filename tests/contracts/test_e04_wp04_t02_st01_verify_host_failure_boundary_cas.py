"""Offline stdlib-only failure and boundary contract replay tests for UAD-E04-WP04-T02-ST01 (#391).

Replays every negative and boundary case in ``tests/fixtures/planning/e04/host.json``
against the real BOINC host metadata normalization contract
(``collectors/boinc/host-metadata-collection/normalize.py``) and parent T02
contract module (``tests/contracts/test_e04_wp04_t02_host.py``).

Verifies:
- Separate recording and replay parity for fixture ``preconditions`` / ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` blocks.
- Explicit synthetic/offline posture (``synthetic_only=True``, ``live_pass=False``,
  ``live_operations=False``, ``offline_verification=True``, and
  ``not_a_live_pass=True``).
- Missing ``os_version`` (explicit ``null`` without inference) and unusually large
  byte values (> 2^32, > 2^53, > 2^64) preserved with exact integer precision.
- All 5 redaction sentinels (``REDACTED``, ``[REDACTED]``, ``REDACT``,
  ``<REDACTED/>``, ``N/A``) handled case-insensitively without forwarding.
- Non-integral byte values and malformed numeric fields failing closed to
  ``null`` while preserving raw ``source_value`` lineage.
- Missing ``<host_info>`` element raising ``ValueError`` and truncated/malformed
  XML raising ``ET.ParseError`` without fabricating claims.
- Unsupported platforms/permissions audit entries and PostgreSQL
  three-collection isolation (``user_data`` vs. catalogs).

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "host.json"
HOST_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "host.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP04-T02-ST01.md"
NORMALIZE_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "host-metadata-collection" / "normalize.py"
)
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e04_wp04_t02_host.py"

NORM_MOD_KEY = "uad_e04_wp04_t02_st01_host_normalize"
PARENT_CONTRACT_MOD_KEY = "uad_e04_wp04_t02_st01_parent_contract"

BOUNDARY_ACCEPTANCE_CASE_IDS = (
    "HOST-002-MISSING-OS-VERSION-AND-LARGE-BYTES",
    "HOST-003-REDACTION-SENTINELS-CASE-INSENSITIVE",
    "HOST-004-NON-INTEGRAL-BYTES-AND-MALFORMED-NUMBERS",
)

NEGATIVE_ACCEPTANCE_CASE_IDS = (
    "HOST-005-MISSING-HOST-INFO-ELEMENT-FAILURE",
    "HOST-006-MALFORMED-XML-TRUNCATED-FAILURE",
)

NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASE_IDS = (
    BOUNDARY_ACCEPTANCE_CASE_IDS + NEGATIVE_ACCEPTANCE_CASE_IDS
)

T01_BOUNDARY_CASE_IDS = (
    "missing_os_version_and_large_bytes",
    "redaction_sentinels_and_privacy_gated",
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module cleanly via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e04_wp04_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


NORM_MOD = _load_module(NORM_MOD_KEY, NORMALIZE_MODULE_PATH)
PARENT_CONTRACT_MOD = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ACCEPTANCE_CASES: list[dict[str, Any]] = FIXTURE["acceptance_cases"]
ACCEPTANCE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ACCEPTANCE_CASES
}
T01_CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["cases"]
}

BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in ACCEPTANCE_CASES if case["classification"] == "boundary"
]
NEGATIVE_CASES: list[dict[str, Any]] = [
    case for case in ACCEPTANCE_CASES if case["classification"] == "negative"
]
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case
    for case in ACCEPTANCE_CASES
    if case["classification"] in ("negative", "boundary")
]


class _OfflineGuard:
    """Context manager blocking socket connections and subprocess execution."""

    def __enter__(self) -> None:
        self._sock_patch = unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        )
        self._subproc_patch = unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        )
        self._sock_patch.__enter__()
        self._subproc_patch.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_patch.__exit__(exc_type, exc, tb)
        self._sock_patch.__exit__(exc_type, exc, tb)


def _replay_offline(xml_payload: str) -> Any:
    """Replay XML payload through normalize_host_info with network/subprocess blocked."""
    with _OfflineGuard():
        return NORM_MOD.normalize_host_info(xml_payload)


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Modules register under unique uad_e04_wp04_t02_st01_* keys without __init__.py."""
    assert NORM_MOD_KEY.startswith("uad_e04_wp04_t02_st01_")
    assert PARENT_CONTRACT_MOD_KEY.startswith("uad_e04_wp04_t02_st01_")
    assert NORM_MOD_KEY != PARENT_CONTRACT_MOD_KEY
    assert sys.modules[NORM_MOD_KEY] is NORM_MOD
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT_MOD
    assert Path(NORM_MOD.__file__).resolve() == NORMALIZE_MODULE_PATH.resolve()
    assert Path(PARENT_CONTRACT_MOD.__file__).resolve() == PARENT_CONTRACT_PATH.resolve()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for attr in (
        "CONTRACT_VERSION_STR",
        "PRIVACY_GATED_FIELDS",
        "REDACTION_SENTINELS",
        "HostClaim",
        "HostMetadata",
        "normalize_host_info",
    ):
        assert hasattr(NORM_MOD, attr), f"missing normalizer attribute: {attr}"


def test_fixture_synthetic_only_non_live_and_separate_outcome_blocks() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and separate outcome schemas."""
    assert FIXTURE["fixture_id"] == "uad.e04.host.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E04-WP04-T02"
    assert FIXTURE["issue"] == 355
    assert FIXTURE["subtask"] == {"id": "UAD-E04-WP04-T02-ST01", "issue": 391}
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False

    preconditions = FIXTURE["preconditions"]
    assert preconditions["synthetic_only"] is True
    assert preconditions["live_operations_allowed"] is False
    assert preconditions["live_pass"] is False
    assert preconditions["compute_opt_in_granted"] is False

    assert tuple(c["case_id"] for c in BOUNDARY_CASES) == BOUNDARY_ACCEPTANCE_CASE_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_CASES) == NEGATIVE_ACCEPTANCE_CASE_IDS
    assert (
        tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_CASES)
        == NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASE_IDS
    )

    for case in ACCEPTANCE_CASES:
        case_id = case["case_id"]
        case_pre = case["preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert "offline_verification" in observed and "offline_verification" not in expected, case_id
        assert observed["offline_verification"] is True, case_id

        assert case_pre["synthetic_only"] is True, case_id
        assert case_pre["live_operations"] is False, case_id
        assert case_pre["compute_opt_in_granted"] is False, case_id
        assert case_pre["target_collection"] == "user_data", case_id
        assert failure_state["not_a_live_pass"] is True, case_id

        synthetic_only = bool(FIXTURE["synthetic_only"] and case_pre["synthetic_only"])
        live_pass = bool(
            case_pre["live_operations"] is True
            and expected["live_pass"] is True
            and observed["live_pass"] is True
        )
        assert synthetic_only is True, case_id
        assert live_pass is False, case_id
        assert expected["live_pass"] is False, case_id
        assert observed["live_pass"] is False, case_id


@pytest.mark.parametrize(
    "case",
    BOUNDARY_CASES,
    ids=[case["case_id"] for case in BOUNDARY_CASES],
)
def test_replay_boundary_cases_match_expected_and_observed_separately(
    case: dict[str, Any],
) -> None:
    """Every boundary acceptance case replays cleanly and matches expected and observed separately."""
    case_id = case["case_id"]
    xml_payload = case["input"]["xml_payload"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert expected["raises"] is None, case_id
    assert observed["raises"] is None, case_id

    metadata = _replay_offline(xml_payload)
    assert isinstance(metadata, NORM_MOD.HostMetadata), case_id
    assert [c.field for c in metadata.claims] == FIXTURE["allowlisted_claims"], case_id

    # Separate parity check against expected_outcome block.
    for field, value in expected["values"].items():
        claim = metadata.claim(field)
        assert claim is not None, f"{case_id}: missing expected claim {field}"
        assert isinstance(claim, NORM_MOD.HostClaim), case_id
        assert claim.value == value, f"{case_id}: expected {field}={value!r}, got {claim.value!r}"
        assert type(claim.value) is type(value), f"{case_id}: exact type mismatch on {field}"
        assert claim.source_value is not None, f"{case_id}: {field} missing source_value"

    for field, unit in expected["units"].items():
        claim = metadata.claim(field)
        assert claim is not None and claim.unit == unit, f"{case_id}: unit mismatch on {field}"

    for field in expected["null_fields"]:
        claim = metadata.claim(field)
        assert claim is not None, f"{case_id}: missing null claim {field}"
        assert claim.value is None, f"{case_id}: {field} must be None"

    for field, src_val in expected.get("source_values_subset", {}).items():
        claim = metadata.claim(field)
        assert claim is not None and claim.source_value == src_val, (
            f"{case_id}: expected source_value {src_val!r} on {field}, got {claim!r}"
        )

    assert list(metadata.redacted_fields) == expected["redacted_fields"], case_id
    assert list(metadata.excluded_fields) == expected["excluded_fields"], case_id

    # Separate parity check against observed_outcome block.
    for field, value in observed["values"].items():
        claim = metadata.claim(field)
        assert claim is not None, f"{case_id}: missing observed claim {field}"
        assert claim.value == value, f"{case_id}: observed {field}={value!r}, got {claim.value!r}"
        assert type(claim.value) is type(value), f"{case_id}: observed exact type mismatch on {field}"

    if "null_fields" in observed:
        for field in observed["null_fields"]:
            claim = metadata.claim(field)
            assert claim is not None and claim.value is None, (
                f"{case_id}: observed null_field {field} is not None"
            )

    assert list(metadata.redacted_fields) == observed["redacted_fields"], case_id
    assert list(metadata.excluded_fields) == observed["excluded_fields"], case_id

    coprocs = metadata.claim("coprocessors")
    assert coprocs is not None, case_id
    if expected["coprocessors"] is None:
        assert coprocs.value is None, case_id
        assert observed["coprocessors"] is None, case_id
    else:
        assert coprocs.value == tuple(expected["coprocessors"]), case_id
        assert list(coprocs.value) == observed["coprocessors"], case_id

    emitted_fields = {c.field for c in metadata.claims}
    emitted_source_fields = {c.source_field for c in metadata.claims}
    assert not (emitted_fields & NORM_MOD.PRIVACY_GATED_FIELDS), case_id
    assert not (emitted_source_fields & NORM_MOD.PRIVACY_GATED_FIELDS), case_id


@pytest.mark.parametrize(
    "case_id,exc_type",
    (
        ("HOST-005-MISSING-HOST-INFO-ELEMENT-FAILURE", ValueError),
        ("HOST-006-MALFORMED-XML-TRUNCATED-FAILURE", ET.ParseError),
    ),
)
def test_replay_negative_cases_raise_without_fabricating_claims(
    case_id: str,
    exc_type: type[Exception],
) -> None:
    """Negative failure cases fail closed with expected exception and zero fabricated claims."""
    case = ACCEPTANCE_BY_ID[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure_state = case["failure_state"]

    assert case["classification"] == "negative"
    assert failure_state["no_fabricated_claims"] is True
    assert failure_state["not_a_live_pass"] is True

    # Separate checks on expected and observed error metadata.
    assert expected["raises"] == exc_type.__name__
    assert expected["claims_emitted"] == 0
    assert expected["live_pass"] is False

    assert observed["raises"] == exc_type.__name__
    assert observed["claims_emitted"] == 0
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False

    with pytest.raises(exc_type) as exc_info:
        _replay_offline(case["input"]["xml_payload"])

    if "error_message_contains" in expected:
        assert expected["error_message_contains"] in str(exc_info.value)
    if "error_message_contains" in observed:
        assert observed["error_message_contains"] in str(exc_info.value)


@pytest.mark.parametrize("case_id", T01_BOUNDARY_CASE_IDS)
def test_replay_t01_legacy_boundary_cases(case_id: str) -> None:
    """Legacy T01 boundary cases in host.json remain valid and replay consistently."""
    case = T01_CASES_BY_ID[case_id]
    expected = case["expected"]
    metadata = _replay_offline(case["host_info"])

    for field, value in expected["values"].items():
        claim = metadata.claim(field)
        assert claim is not None and claim.value == value
        assert type(claim.value) is type(value)
    for field in expected["null_fields"]:
        claim = metadata.claim(field)
        assert claim is not None and claim.value is None
    assert set(metadata.redacted_fields) == set(expected["redacted_fields"])
    assert set(metadata.excluded_fields) == set(expected["excluded_fields"])


def test_missing_os_version_and_whitespace_never_inferred() -> None:
    """Missing or whitespace-only os_version stays explicit null with None source_value."""
    host002 = ACCEPTANCE_BY_ID["HOST-002-MISSING-OS-VERSION-AND-LARGE-BYTES"]
    md002 = _replay_offline(host002["input"]["xml_payload"])
    os_ver = md002.claim("os_version")
    assert os_ver is not None
    assert os_ver.value is None
    assert os_ver.source_value is None
    assert md002.claim("os_name") is not None and md002.claim("os_name").value == "Linux"

    # Whitespace-only <os_version> must also normalize to null without inference.
    md_ws = _replay_offline("<host_info><os_name>Linux</os_name><os_version>   \n\t </os_version></host_info>")
    os_ver_ws = md_ws.claim("os_version")
    assert os_ver_ws is not None
    assert os_ver_ws.value is None
    assert os_ver_ws.source_value is None


def test_large_bytes_exact_precision_and_non_integral_fail_closed() -> None:
    """Arbitrary-precision byte integers stay exact while non-integral/NaN/inf values become null."""
    host002 = ACCEPTANCE_BY_ID["HOST-002-MISSING-OS-VERSION-AND-LARGE-BYTES"]
    md002 = _replay_offline(host002["input"]["xml_payload"])

    cache = md002.claim("cache_bytes")
    disk = md002.claim("disk_total_bytes")
    mem = md002.claim("memory_bytes")
    swap = md002.claim("swap_bytes")
    assert cache is not None and cache.value == 9007199254740993 and cache.source_value == "9007199254740993"
    assert disk is not None and disk.value == 18446744073709551617 and disk.source_value == "18446744073709551617"
    assert disk.value != int(float("18446744073709551617"))
    assert mem is not None and mem.value == 1099511627776 and type(mem.value) is int
    assert swap is not None and swap.value == 0 and type(swap.value) is int

    # Non-integral floats, NaN, inf, and non-numeric strings fail closed to null while keeping source_value.
    malformed_xml = (
        "<host_info>"
        "<p_ncpus>8.5</p_ncpus>"
        "<p_fpops>not-a-float</p_fpops>"
        "<m_nbytes>1234.5</m_nbytes>"
        "<m_swap>NaN</m_swap>"
        "<m_cache>inf</m_cache>"
        "<d_total>not-a-number</d_total>"
        "<d_free>-inf</d_free>"
        "</host_info>"
    )
    md_bad = _replay_offline(malformed_xml)
    expected_bad = (
        ("logical_processors", "8.5"),
        ("cpu_fpops", "not-a-float"),
        ("memory_bytes", "1234.5"),
        ("swap_bytes", "NaN"),
        ("cache_bytes", "inf"),
        ("disk_total_bytes", "not-a-number"),
        ("disk_free_bytes", "-inf"),
    )
    for field_name, raw_text in expected_bad:
        claim = md_bad.claim(field_name)
        assert claim is not None, field_name
        assert claim.value is None, (field_name, claim.value)
        assert claim.source_value == raw_text, (field_name, claim.source_value)


def test_all_redaction_sentinels_case_insensitive_and_never_forwarded() -> None:
    """All 5 redaction sentinels normalize to null with None source_value across field types."""
    host003 = ACCEPTANCE_BY_ID["HOST-003-REDACTION-SENTINELS-CASE-INSENSITIVE"]
    assert set(host003["failure_state"]["sentinels_exercised"]) == NORM_MOD.REDACTION_SENTINELS
    assert host003["failure_state"]["sentinels_never_forwarded"] is True

    md003 = _replay_offline(host003["input"]["xml_payload"])
    for claim_name in ("os_name", "os_version", "cpu_vendor", "cpu_model", "cpu_features"):
        claim = md003.claim(claim_name)
        assert claim is not None, claim_name
        assert claim.value is None, claim_name
        assert claim.source_value is None, claim_name
    assert list(md003.redacted_fields) == [
        "os_name",
        "os_version",
        "p_vendor",
        "p_model",
        "p_features",
    ]
    assert list(md003.excluded_fields) == ["domain_name", "host_cpid", "ip_addr"]

    # Verify every sentinel works case-insensitively on numeric/byte fields too.
    for sentinel in sorted(NORM_MOD.REDACTION_SENTINELS):
        escaped = sentinel.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        payload = (
            "<host_info>"
            f"<os_name>  {escaped.lower()}  </os_name>"
            f"<p_ncpus>{escaped}</p_ncpus>"
            f"<m_nbytes>{escaped.lower()}</m_nbytes>"
            "</host_info>"
        )
        md = _replay_offline(payload)
        assert md.redacted_fields == ("os_name", "p_ncpus", "m_nbytes")
        for field_name in ("os_name", "logical_processors", "memory_bytes"):
            claim = md.claim(field_name)
            assert claim is not None
            assert claim.value is None
            assert claim.source_value is None


def test_unsupported_platforms_permissions_and_malformed_envelopes() -> None:
    """Unsupported platform/permission entries are documented not_a_live_pass and fail closed."""
    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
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

    # Additional negative envelope boundaries: empty string, empty reply, unauthorized reply.
    for bad_payload in (
        "",
        "   \x03",
        "<boinc_gui_rpc_reply><host_info>",
    ):
        with pytest.raises(ET.ParseError):
            _replay_offline(bad_payload)

    for no_host_payload in (
        "<boinc_gui_rpc_reply></boinc_gui_rpc_reply>\x03",
        "<boinc_gui_rpc_reply><error>unauthorized</error></boinc_gui_rpc_reply>\x03",
    ):
        with pytest.raises(ValueError, match="no <host_info> element"):
            _replay_offline(no_host_payload)

    # Privacy-gated identifiers and unallowlisted account/serial fields never leak into claims.
    host001 = ACCEPTANCE_BY_ID["HOST-001-NORMAL-FULL-ALLOWLIST-AND-PRIVACY-EXCLUSION"]
    md001 = _replay_offline(host001["input"]["xml_payload"])
    emitted_source = {c.source_field for c in md001.claims}
    assert not (emitted_source & NORM_MOD.PRIVACY_GATED_FIELDS)
    for dropped in host001["expected_outcome"]["unallowlisted_dropped"]:
        assert dropped not in emitted_source
        assert md001.claim(dropped) is None
    assert host001["expected_outcome"]["catalog_export_allowed"] is False


def test_three_collections_and_partial_observation_envelope_boundary() -> None:
    """Synthetic boundary/negative observations preserve raw_value and stay in user_data."""
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["compute_opt_in_granted"] is False

    three_col_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_doc

    host006 = ACCEPTANCE_BY_ID["HOST-006-MALFORMED-XML-TRUNCATED-FAILURE"]
    assert host006["preconditions"]["target_collection"] == "user_data"
    obs006 = host006["input"]["synthetic_observation"]
    assert required_fields <= set(obs006.keys())
    assert set(obs006.keys()) <= allowed_fields
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(obs006[uuid_field]), uuid_field
    assert obs006["catalog_id"] is None
    assert obs006["match_confidence"] is None
    assert obs006["raw_value"] == host006["input"]["xml_payload"]
    assert obs006["normalized_value"]["os_version"] is None
    assert obs006["quality"]["state"] == "partial"
    assert obs006["quality"]["state"] in allowed_quality


def test_st01_work_item_doc_alignment_and_zero_secrets_or_home_paths() -> None:
    """ST01 work-item spec, host.md, and fixture remain aligned and free of secrets/paths."""
    st01_text = WORK_ITEM_ST01_PATH.read_text(encoding="utf-8")
    host_doc = HOST_DOC_PATH.read_text(encoding="utf-8")
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")

    for marker in (
        "UAD-E04-WP04-T02-ST01",
        "tests/fixtures/planning/e04/host.json",
        "missing OS version",
        "unusually large byte values",
        "redaction sentinels",
        "unsupported platforms or permissions",
        "not a live pass",
    ):
        assert marker in st01_text, marker

    for doc_marker in (
        "PRIVACY_GATED_FIELDS",
        "REDACTION_SENTINELS",
        "ValueError",
        "os_version",
        "user_data",
    ):
        assert doc_marker in host_doc, doc_marker

    for pattern in PARENT_CONTRACT_MOD.FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), pattern.pattern
    assert not re.search(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw_fixture)
