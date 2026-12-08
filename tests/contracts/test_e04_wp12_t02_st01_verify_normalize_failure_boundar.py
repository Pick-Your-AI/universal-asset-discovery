"""Offline stdlib-only negative and boundary contract replay tests for UAD-E04-WP12-T02-ST01 (#399).

Replays every negative and boundary case (plus positive parity and T01 legacy
boundary parity) in ``tests/fixtures/planning/e04/normalize.json`` against the
real BOINC observation normalization contract
(``collectors/boinc/observation-normalization/boinc_normalize.py``), the E02 v2
observation envelope contract
(``schemas/observations/observation-envelope/observation_envelope.py`` and
``envelope.schema.json``), and the parent T02 contract module
(``tests/contracts/test_e04_wp12_t02_normalize.py``).

Verifies:
- Unique ``sys.modules`` registration (``uad_e04_wp12_t02_st01_*``) before
  ``exec_module`` and zero ``__init__.py`` files in contract/fixture directories.
- Separate recording and replay parity for ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` blocks with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``offline_verification=True``, and ``not_a_live_pass=True``.
- Mixed partial data replay (missing optional fields, unparseable numeric
  claims, untimed ``observed_at=null``) preserving raw ``source_value``,
  ``unverified=True``, and deterministic history ordering without inventing
  identity, timestamp, or precision.
- Boundary handling for nullable ``observed_at`` with missing vs. non-missing
  clock, exact duplicate idempotent replay, and unparseable numeric fields.
- Negative rejection as unsupported for non-string ``raw_xml``, invalid/incomplete
  ``context``, future synchronized clock, missing ``<host_info>``, malformed XML,
  tenant-scoped idempotency-key reuse conflicts, and forbidden mutating RPCs.
- Explicit unsupported platforms/permissions posture and PostgreSQL three-
  collections separation (``user_data`` vs. ``hardware_catalog`` and
  ``software_catalog``).

Python 3.12+ stdlib + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "normalize.json"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "normalize.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP12-T02-ST01.md"
NORMALIZE_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "observation-normalization" / "boinc_normalize.py"
)
ENVELOPE_MODULE_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
ENVELOPE_SCHEMA_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
)
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e04_wp12_t02_normalize.py"

MODULE_KEY_PREFIX = "uad_e04_wp12_t02_st01_"
BOINC_NORMALIZE_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_normalize"
ENVELOPE_MOD_KEY = f"{MODULE_KEY_PREFIX}observation_envelope"
PARENT_CONTRACT_MOD_KEY = f"{MODULE_KEY_PREFIX}parent_t02_normalize"

BOUNDARY_CASE_IDS = (
    "NRM-002-MIXED-PARTIAL-DATA-REPLAY",
    "NRM-003-NULLABLE-OBSERVED-AT-BOUNDARY",
    "NRM-004-IDEMPOTENT-EXACT-DUPLICATE-REPLAY",
    "NRM-005-UNPARSEABLE-NUMERIC-NO-COERCION",
)

NEGATIVE_CASE_IDS = (
    "NRM-006-REJECT-INVALID-RAW-XML-TYPE",
    "NRM-007-REJECT-INVALID-CONTEXT-OR-MISSING-KEYS",
    "NRM-008-REJECT-MISSING-HOST-INFO-OR-MALFORMED-XML",
    "NRM-009-REJECT-IDEMPOTENCY-KEY-REUSE-CONFLICT",
    "NRM-010-PASSIVE-BOUNDARY-FORBIDDEN-RPCS-AND-THREE-COLLECTIONS",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "invalid_raw_xml_type",
        "invalid_or_incomplete_context",
        "missing_host_info_or_malformed_xml",
        "idempotency_key_reuse_conflict",
        "missing_time_with_non_missing_clock",
        "forbidden_mutating_rpcs",
        "live_boinc_host_execution",
    }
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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


BOINC_NORMALIZE = _load_module(BOINC_NORMALIZE_MOD_KEY, NORMALIZE_MODULE_PATH)
ENVELOPE_MOD = _load_module(ENVELOPE_MOD_KEY, ENVELOPE_MODULE_PATH)
PARENT_CONTRACT = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)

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
    if case["classification"] in ("boundary", "negative")
]


class _OfflineGuard:
    """Block network socket connections and subprocess launches during replay."""

    def __enter__(self) -> None:
        self._sock_conn_patch = unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        )
        self._subproc_run_patch = unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess.run forbidden"),
        )
        self._subproc_popen_patch = unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract test: subprocess.Popen forbidden"),
        )
        self._sock_conn_patch.__enter__()
        self._subproc_run_patch.__enter__()
        self._subproc_popen_patch.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_popen_patch.__exit__(exc_type, exc, tb)
        self._subproc_run_patch.__exit__(exc_type, exc, tb)
        self._sock_conn_patch.__exit__(exc_type, exc, tb)


def _normalize_offline(raw_xml: Any, context: Any) -> dict[str, Any]:
    with _OfflineGuard():
        return BOINC_NORMALIZE.normalize_observation(raw_xml, context)


def _validate_offline(envelope: dict[str, Any]) -> list[str]:
    with _OfflineGuard():
        return ENVELOPE_MOD.validate(envelope)


def _ingest_batch_offline(envelopes: list[dict[str, Any]]) -> dict[str, Any]:
    with _OfflineGuard():
        return ENVELOPE_MOD.ingest_batch(envelopes)


def _order_for_history_offline(envelopes: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    with _OfflineGuard():
        return ENVELOPE_MOD.order_for_history(envelopes)


def _assert_all_claims_unverified(normalized_value: dict[str, Any]) -> None:
    assert normalized_value
    for category, fields in normalized_value.items():
        assert isinstance(fields, dict) and fields, category
        for field_name, claim in fields.items():
            assert claim["unverified"] is True, f"{category}.{field_name} must be unverified=True"
            assert "unit" in claim, f"{category}.{field_name} missing unit"
            assert "source_field" in claim, f"{category}.{field_name} missing source_field"
            assert "source_value" in claim, f"{category}.{field_name} missing source_value"


# ------------------------------------------------------------------ module & posture checks


def test_unique_sys_modules_registration_and_layout_guards() -> None:
    """Modules register under unique uad_e04_wp12_t02_st01_* keys without __init__.py."""
    keys = (BOINC_NORMALIZE_MOD_KEY, ENVELOPE_MOD_KEY, PARENT_CONTRACT_MOD_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith(MODULE_KEY_PREFIX)
        assert key in sys.modules

    assert sys.modules[BOINC_NORMALIZE_MOD_KEY] is BOINC_NORMALIZE
    assert sys.modules[ENVELOPE_MOD_KEY] is ENVELOPE_MOD
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT
    assert Path(BOINC_NORMALIZE.__file__).resolve() == NORMALIZE_MODULE_PATH.resolve()
    assert Path(ENVELOPE_MOD.__file__).resolve() == ENVELOPE_MODULE_PATH.resolve()
    assert Path(PARENT_CONTRACT.__file__).resolve() == PARENT_CONTRACT_PATH.resolve()

    for path in (
        FIXTURE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_ST01_PATH,
        NORMALIZE_MODULE_PATH,
        ENVELOPE_MODULE_PATH,
        ENVELOPE_SCHEMA_PATH,
        PARENT_CONTRACT_PATH,
    ):
        assert path.is_file(), f"missing artifact: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "collectors" / "boinc" / "observation-normalization",
        ROOT / "schemas" / "observations" / "observation-envelope",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    norm_source = NORMALIZE_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in ("import socket", "import subprocess", "import urllib", "import http"):
        assert forbidden_import not in norm_source


def test_fixture_synthetic_posture_and_separate_outcome_blocks() -> None:
    """Fixture records synthetic_only=True, live_pass=False, and separate expected vs observed."""
    assert FIXTURE["fixture_id"] == "uad.e04.normalize.v1"
    assert FIXTURE["work_item"] == "UAD-E04-WP12-T02"
    assert FIXTURE["issue"] == 371
    assert FIXTURE["subtask"] == {"id": "UAD-E04-WP12-T02-ST01", "issue": 399}
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False

    pre = FIXTURE["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["mutating_rpcs_prohibited"] is True

    assert tuple(c["case_id"] for c in BOUNDARY_CASES) == BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_CASES) == NEGATIVE_CASE_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_CASES) == NEGATIVE_AND_BOUNDARY_CASE_IDS

    ev = FIXTURE["acceptance_evidence"]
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

    observations_by_id = {obs["case_id"]: obs for obs in ev["case_observations"]}
    assert len(observations_by_id) == len(ACCEPTANCE_CASES)

    for idx, case in enumerate(ACCEPTANCE_CASES):
        case_id = case["case_id"]
        case_pre = case["preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]
        obs_entry = observations_by_id[case_id]

        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert "offline_verification" in observed and "offline_verification" not in expected, case_id
        assert observed["offline_verification"] is True, case_id
        assert observed["live_pass"] is False, case_id
        assert observed["not_a_live_pass"] is True, case_id

        assert case_pre["synthetic_only"] is True, case_id
        assert case_pre["live_operations"] is False, case_id
        assert case_pre["target_collection"] == "user_data", case_id
        assert failure_state["not_a_live_pass"] is True, case_id

        assert obs_entry["classification"] == case["classification"], case_id
        assert obs_entry["input_preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs_entry["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert obs_entry["observed_outcome"] is not observed, case_id
        assert obs_entry["observed_outcome"]["live_pass"] is False, case_id
        assert obs_entry["observed_outcome"]["not_a_live_pass"] is True, case_id
        assert obs_entry["observed_outcome"]["verified_by"] == "synthetic_replay", case_id

        synthetic_only = bool(FIXTURE["synthetic_only"] and case_pre["synthetic_only"])
        live_pass = bool(case_pre["live_operations"] is True and observed["live_pass"] is True)
        assert synthetic_only is True, case_id
        assert live_pass is False, case_id

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"


def test_unsupported_platforms_and_permissions_posture() -> None:
    """Every unsupported platform/permission condition is marked unsupported and not a live pass."""
    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS

    for key, entry in unsupported.items():
        assert entry["disposition"] == "unsupported", key
        assert isinstance(entry["reason"], str) and entry["reason"].strip(), key
        assert entry["not_a_live_pass"] is True, key

    # Each operational unsupported category maps to an explicit negative/boundary case.
    case_links = {
        "invalid_raw_xml_type": "NRM-006-REJECT-INVALID-RAW-XML-TYPE",
        "invalid_or_incomplete_context": "NRM-007-REJECT-INVALID-CONTEXT-OR-MISSING-KEYS",
        "missing_host_info_or_malformed_xml": "NRM-008-REJECT-MISSING-HOST-INFO-OR-MALFORMED-XML",
        "idempotency_key_reuse_conflict": "NRM-009-REJECT-IDEMPOTENCY-KEY-REUSE-CONFLICT",
        "missing_time_with_non_missing_clock": "NRM-003-NULLABLE-OBSERVED-AT-BOUNDARY",
        "forbidden_mutating_rpcs": "NRM-010-PASSIVE-BOUNDARY-FORBIDDEN-RPCS-AND-THREE-COLLECTIONS",
    }
    for unsupported_key, case_id in case_links.items():
        case = ACCEPTANCE_BY_ID[case_id]
        assert (
            case["expected_outcome"].get("disposition") == "unsupported"
            or case["failure_state"].get("disposition") == "unsupported"
        ), unsupported_key

    assert FIXTURE["preconditions"]["live_pass"] is False
    assert FIXTURE["preconditions"]["boinc_client_command_runs"] is False


# ------------------------------------------------------------------ Boundary case replays


def test_nrm_002_replay_mixed_partial_data_without_inventing_fields() -> None:
    """NRM-002: mixed partial stream preserves source_value, null observed_at, and order."""
    case = ACCEPTANCE_BY_ID["NRM-002-MIXED-PARTIAL-DATA-REPLAY"]
    records = case["input"]["records"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"
    assert len(records) == observed["accepted_count"] == 3

    envelopes = [_normalize_offline(rec["host_info"], rec["context"]) for rec in records]
    for env in envelopes:
        assert _validate_offline(env) == []
        _assert_all_claims_unverified(env["normalized_value"])
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["consent"]["purpose"] == "passive_discovery"

    # Separate verification against expected_outcome.
    assert [env["quality"]["state"] for env in envelopes] == expected["quality_states"]
    fpops_claim = envelopes[1]["normalized_value"]["benchmarks"]["fpops"]
    assert fpops_claim["value"] is None
    assert fpops_claim["source_value"] == "synthetic-unparseable"
    assert fpops_claim["unit"] == "flops"
    assert envelopes[2]["observed_at"] is None
    assert expected["timestamps_invented"] is False

    batch = _ingest_batch_offline(envelopes)
    assert batch["accepted"] == expected["accepted_ids"]
    assert batch["duplicates"] == expected["duplicates"] == []
    assert batch["conflicts"] == expected["conflicts"] == []
    assert batch["rejected"] == expected["rejected"] == []

    ordered, unordered = _order_for_history_offline(envelopes)
    assert ordered == expected["history_ordered"]
    assert unordered == expected["history_unordered"]

    # Separate verification against failure_state and observed_outcome.
    assert failure_state["rejected"] is False
    assert failure_state["partial_data_preserved"] is True
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True
    assert len(batch["accepted"]) == observed["accepted_count"]
    assert all(q == "partial" for q in [e["quality"]["state"] for e in envelopes]) is observed["all_quality_partial"]


def test_nrm_003_replay_nullable_observed_at_and_mismatched_clock_boundary() -> None:
    """NRM-003: observed_at=null accepts missing clock and rejects non-missing clock."""
    case = ACCEPTANCE_BY_ID["NRM-003-NULLABLE-OBSERVED-AT-BOUNDARY"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"

    valid_env = _normalize_offline(inp["host_info"], inp["valid_context"])
    assert valid_env["observed_at"] is expected["valid_observed_at"] is None
    assert _validate_offline(valid_env) == expected["valid_envelope_errors"] == []

    bad_clock_env = _normalize_offline(inp["host_info"], inp["mismatched_clock_context"])
    bad_errors = _validate_offline(bad_clock_env)
    assert expected["mismatched_clock_error"] in bad_errors
    assert observed["mismatched_clock_error"] in bad_errors

    batch = _ingest_batch_offline([valid_env, bad_clock_env])
    assert batch["accepted"] == [valid_env["observation_id"]]
    assert len(batch["rejected"]) == 1
    rejected_id, rejected_reasons = batch["rejected"][0]
    assert rejected_id == bad_clock_env["observation_id"]
    assert expected["mismatched_clock_error"] in rejected_reasons

    assert failure_state["mismatched_clock_rejected"] is True
    assert failure_state["disposition"] == "unsupported"
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


def test_nrm_004_replay_idempotent_exact_duplicate_deduplication() -> None:
    """NRM-004: identical payload under same idempotency_key deduplicates without conflict."""
    case = ACCEPTANCE_BY_ID["NRM-004-IDEMPOTENT-EXACT-DUPLICATE-REPLAY"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"

    first_env = _normalize_offline(inp["host_info"], inp["first_context"])
    replay_context = copy.deepcopy(inp["first_context"])
    replay_context["observation_id"] = inp["replay_observation_id"]
    replay_env = _normalize_offline(inp["host_info"], replay_context)

    assert _validate_offline(first_env) == []
    assert _validate_offline(replay_env) == []
    assert first_env["idempotency_key"] == replay_env["idempotency_key"]

    batch = _ingest_batch_offline([first_env, replay_env])
    assert batch["accepted"] == expected["accepted"]
    assert batch["duplicates"] == expected["duplicates"]
    assert batch["conflicts"] == expected["conflicts"] == []
    assert batch["rejected"] == expected["rejected"] == []

    assert failure_state["rejected"] is False
    assert failure_state["conflict_raised"] is False
    assert observed["deduplicated"] is True
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


def test_nrm_005_replay_unparseable_numeric_no_coercion_or_precision_invention() -> None:
    """NRM-005: unparseable numeric fields stay null with verbatim source_value and unverified=True."""
    case = ACCEPTANCE_BY_ID["NRM-005-UNPARSEABLE-NUMERIC-NO-COERCION"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"

    env = _normalize_offline(inp["host_info"], inp["context"])
    assert _validate_offline(env) == []
    _assert_all_claims_unverified(env["normalized_value"])

    assert env["quality"]["state"] == expected["quality_state"] == observed["quality_state"] == "partial"

    norm = env["normalized_value"]
    ncpus = norm["cpu"]["logical_processors"]
    assert ncpus["value"] is expected["logical_processors_value"] is None
    assert ncpus["source_value"] == expected["logical_processors_source_value"]
    assert ncpus["unit"] == expected["logical_processors_unit"]

    fpops = norm["benchmarks"]["fpops"]
    assert fpops["value"] is expected["fpops_value"] is None
    assert fpops["source_value"] == expected["fpops_source_value"]
    assert fpops["unit"] == expected["fpops_unit"]

    iops = norm["benchmarks"]["iops"]
    assert iops["value"] is None
    assert iops["source_value"] is None
    assert iops["unit"] == "iops"

    disk_total = norm["availability"]["disk_total_bytes"]
    assert disk_total["value"] is expected["disk_total_value"] is None
    assert disk_total["source_value"] == expected["disk_total_source_value"]
    assert disk_total["unit"] == expected["disk_total_unit"]

    assert expected["precision_invented"] is False
    assert failure_state["coercion_attempted"] is False
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


# ------------------------------------------------------------------ Negative case replays


def test_nrm_006_reject_invalid_raw_xml_types_as_unsupported() -> None:
    """NRM-006: non-string raw_xml variants fail closed with ValueError and zero envelopes."""
    case = ACCEPTANCE_BY_ID["NRM-006-REJECT-INVALID-RAW-XML-TYPE"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert expected["disposition"] == failure_state["disposition"] == "unsupported"
    assert expected["exception_type"] == "ValueError"
    assert expected["envelope_emitted"] is False
    assert failure_state["rejected"] is True

    rejected_count = 0
    for invalid_xml in inp["invalid_raw_xml_variants"]:
        with pytest.raises(ValueError) as exc_info:
            _normalize_offline(invalid_xml, inp["context"])
        assert expected["error_substring"] in str(exc_info.value)
        rejected_count += 1

    assert rejected_count == observed["rejected_count"] == 4
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


def test_nrm_007_reject_invalid_context_missing_keys_and_future_synchronized_clock() -> None:
    """NRM-007: invalid context variants raise ValueError; future synchronized clock fails validation."""
    case = ACCEPTANCE_BY_ID["NRM-007-REJECT-INVALID-CONTEXT-OR-MISSING-KEYS"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert expected["disposition"] == failure_state["disposition"] == "unsupported"
    assert expected["context_exception_type"] == "ValueError"
    assert expected["identity_or_timestamp_invented"] is False
    assert failure_state["rejected"] is True

    rejected_count = 0
    for variant in inp["invalid_contexts"]:
        with pytest.raises(ValueError) as exc_info:
            _normalize_offline(inp["host_info"], variant["context"])
        assert variant["expected_error"] in str(exc_info.value), variant["label"]
        rejected_count += 1

    assert rejected_count == observed["invalid_context_rejected_count"] == 4

    future_env = _normalize_offline(inp["host_info"], inp["future_synchronized_context"])
    errors = _validate_offline(future_env)
    assert expected["future_synchronized_error"] in errors

    batch = _ingest_batch_offline([future_env])
    assert batch["accepted"] == []
    assert len(batch["rejected"]) == 1
    assert batch["rejected"][0][0] == future_env["observation_id"]
    assert expected["future_synchronized_error"] in batch["rejected"][0][1]

    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


def test_nrm_008_reject_missing_host_info_and_malformed_xml_without_fabrication() -> None:
    """NRM-008: missing <host_info> raises ValueError and malformed XML raises ET.ParseError."""
    case = ACCEPTANCE_BY_ID["NRM-008-REJECT-MISSING-HOST-INFO-OR-MALFORMED-XML"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert expected["disposition"] == failure_state["disposition"] == "unsupported"
    assert expected["claims_fabricated"] is False
    assert failure_state["rejected"] is True

    with pytest.raises(ValueError) as val_exc:
        _normalize_offline(inp["missing_host_info_xml"], inp["context"])
    assert expected["missing_host_info_message"] in str(val_exc.value)
    assert observed["missing_host_info_rejected"] is True

    with pytest.raises(ET.ParseError):
        _normalize_offline(inp["malformed_xml"], inp["context"])
    assert observed["malformed_xml_rejected"] is True

    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


def test_nrm_009_reject_idempotency_key_reuse_conflict_with_tenant_isolation() -> None:
    """NRM-009: same tenant key reuse with different payload is rejected as conflict; tenants stay isolated."""
    case = ACCEPTANCE_BY_ID["NRM-009-REJECT-IDEMPOTENCY-KEY-REUSE-CONFLICT"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert expected["disposition"] == failure_state["disposition"] == "unsupported"
    assert failure_state["reuse_rejected_as_conflict"] is True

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

    env_first = _normalize_offline(inp["first_host_info"], ctx_first)
    env_reuse = _normalize_offline(inp["reused_different_host_info"], ctx_reuse)
    env_tenant_b = _normalize_offline(inp["reused_different_host_info"], ctx_tenant_b)

    assert _validate_offline(env_first) == []
    assert _validate_offline(env_reuse) == []
    assert _validate_offline(env_tenant_b) == []

    assert env_first["idempotency_key"] == env_reuse["idempotency_key"]
    assert env_first["idempotency_key"] != env_tenant_b["idempotency_key"]

    batch = _ingest_batch_offline([env_first, env_reuse, env_tenant_b])
    assert batch["accepted"] == expected["accepted"]
    assert batch["conflicts"] == expected["conflicts"]
    assert batch["duplicates"] == expected["duplicates"] == []
    assert batch["rejected"] == expected["rejected"] == []

    assert len(batch["conflicts"]) == observed["conflict_count"] == 1
    assert expected["first_record_overwritten"] is False
    assert expected["cross_tenant_isolated"] is True
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


def test_nrm_010_passive_boundary_forbidden_rpcs_and_three_collections() -> None:
    """NRM-010: forbidden mutating RPCs remain unsupported/unissued and records stay in user_data."""
    case = ACCEPTANCE_BY_ID["NRM-010-PASSIVE-BOUNDARY-FORBIDDEN-RPCS-AND-THREE-COLLECTIONS"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert expected["disposition"] == "unsupported"
    assert failure_state["mutating_rpcs_prohibited"] is True
    assert failure_state["compute_opt_in_granted"] is False
    assert expected["forbidden_rpcs_issued"] == observed["forbidden_rpcs_issued"] == 0

    assert set(inp["forbidden_rpcs"]) == BOINC_NORMALIZE.FORBIDDEN_RPCS
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for rpc_name in inp["forbidden_rpcs"]:
        assert rpc_name in doc_text, rpc_name

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    env = _normalize_offline(inp["host_info"], inp["context"])
    assert _validate_offline(env) == []
    _assert_all_claims_unverified(env["normalized_value"])
    assert env["consent"]["purpose"] == expected["consent_purpose"] == "passive_discovery"
    assert env["catalog_id"] is expected["catalog_id"] is None
    assert env["match_confidence"] is expected["match_confidence"] is None
    assert expected["target_collection"] == "user_data"
    assert expected["exported_to_hardware_catalog"] is False
    assert expected["exported_to_software_catalog"] is False
    assert observed["live_pass"] is False
    assert observed["offline_verification"] is True


# ------------------------------------------------------------------ Positive & T01 legacy parity


def test_nrm_001_and_t01_legacy_cases_replay_cleanly_offline() -> None:
    """Positive NRM-001 and legacy T01 cases replay cleanly against boinc_normalize and envelope v2."""
    nrm_001 = ACCEPTANCE_BY_ID["NRM-001-FULL-NORMALIZATION"]
    assert nrm_001["classification"] == "positive"
    env_001 = _normalize_offline(nrm_001["input"]["host_info"], nrm_001["input"]["context"])
    assert _validate_offline(env_001) == nrm_001["expected_outcome"]["validation_errors"] == []
    assert env_001["quality"]["state"] == nrm_001["expected_outcome"]["quality_state"]
    assert env_001["quality"]["state"] == nrm_001["observed_outcome"]["quality_state"]
    _assert_all_claims_unverified(env_001["normalized_value"])

    partial = T01_CASES_BY_ID["partial_data"]
    partial_env = _normalize_offline(partial["host_info"], partial["context"])
    assert _validate_offline(partial_env) == []
    assert partial_env["schema_version"] == partial["expected"]["schema_version"]
    assert partial_env["quality"]["state"] == partial["expected"]["quality"] == "partial"
    assert partial_env["normalized_value"]["cpu"]["logical_processors"]["value"] == 8
    assert partial_env["normalized_value"]["host"]["os_version"]["value"] is None
