"""Offline negative & boundary contract replay tests for UAD-E03-WP16-T02-ST01 (#386).

Replays every negative and boundary case (plus positive/provenance parity
checks) in ``tests/fixtures/planning/e03/versions.json`` against the real
collector version management contract module
(``packages/uad_collector_version_management/collector_version_management.py``)
and the parent T02 contract suite
(``tests/contracts/test_e03_wp16_t02_versions.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp16_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions plus
  three-collections architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, raw payload lineage, explicit unverified fields, and
  separate compute opt-in).
- Replays all negative and boundary cases under an offline guard blocking
  network sockets and subprocesses, confirming fail-closed quarantine/error
  boundaries, inclusive semver bounds, multi-collector isolation, and
  provenance preservation without mixing schemas across plugin versions.
- Exercises strict ``Version.parse`` edge cases, off-by-one schema-window
  boundaries, malformed matrix entries, immutability on failure, and negative
  controls verifying weakened invariants fail.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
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
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "versions.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "e03-collector-versions.json"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_collector_version_management" / "collector_version_management.py"
)
PARENT_T01_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_collector_version_management"
    / "tests"
    / "test_collector_version_management.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp16_t02_versions.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "versions.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP16-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp16_t02_st01_"
CVM_MODULE_KEY = f"{MODULE_KEY_PREFIX}collector_version_management"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_versions"

POSITIVE_CASE_IDS = (
    "VER-T02-001-STARTUP-AND-COMPATIBLE-OBSERVATION",
    "VER-T02-002-TWO-PLUGIN-VERSIONS-PRESERVE-PROVENANCE",
    "VER-T02-003-UPGRADE-DERIVATION-PRESERVES-ORIGINAL",
    "VER-T02-004-FALLBACK-READER-VERSION",
)

NEGATIVE_CASE_IDS = (
    "VER-T02-005-UNKNOWN-VERSION-QUARANTINED",
    "VER-T02-006-UNKNOWN-COLLECTOR-AND-UNKNOWN-SCHEMA-QUARANTINED",
    "VER-T02-007-VERSION-OUTSIDE-SCHEMA-WINDOW-QUARANTINED",
    "VER-T02-008-NO-FALLBACK-READER-QUARANTINED",
    "VER-T02-009-MALFORMED-AND-NON-UPGRADABLE-FAIL-CLOSED",
)

BOUNDARY_CASE_IDS = (
    "VER-T02-010-SCHEMA-WINDOW-INCLUSIVE-BOUNDARIES",
    "VER-T02-011-MULTI-COLLECTOR-ISOLATION-AND-MULTI-FALLBACK-SELECTION",
    "VER-T02-012-THREE-COLLECTIONS-AND-UNSUPPORTED-PLATFORM-BOUNDARY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_collector_startup_telemetry",
        "live_device_or_user_telemetry",
        "unprivileged_collector_host",
        "unsupported_host_collector_platform",
        "compute_participation_without_separate_opt_in",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


CVM_MOD = _load_module(CVM_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections and subprocess calls during offline replay."""

    class _Guard:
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

    return _Guard()


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _resolve_matrix(fixture: dict[str, Any], ref: str) -> dict[str, Any]:
    node: Any = fixture
    for part in ref.split("."):
        node = node[part]
    assert isinstance(node, dict), ref
    return copy.deepcopy(node)


def _to_record(entry: dict[str, Any]) -> Any:
    return CVM_MOD.CollectorRecord(**copy.deepcopy(entry))


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert CVM_MODULE_KEY in sys.modules
    assert sys.modules[CVM_MODULE_KEY] is CVM_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.cvm is not CVM_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory

    assert not (ROOT / "db").exists()
    for py_path in (ROOT / "packages").rglob("*.py"):
        rel_parts = py_path.relative_to(ROOT / "packages").parts[:-1]
        assert all("-" not in part for part in rel_parts), py_path


def test_supporting_docs_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP16-T02-ST01" in prompt_text
    assert "Two plugin versions collecting same fixture preserve provenance, not mixed schema." in prompt_text
    assert "tests/fixtures/planning/e03/versions.json" in prompt_text
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for reason in (
        "unknown_collector",
        "unknown_version",
        "unknown_schema",
        "version_outside_schema_window",
        "no_fallback_reader",
        "upgraded:<from>-><to>",
    ):
        assert reason in doc_text, reason

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.versions.v1"
    assert fixture["contract_version"] == CVM_MOD.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP16-T02"
    assert fixture["issue"] == 345
    assert fixture["parent"] == {"id": "UAD-E03-WP16", "issue": 110}
    assert fixture["subtask"] == {"id": "UAD-E03-WP16-T02-ST01", "issue": 386}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["network_access"] == "disabled"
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

    assert fixture["compatibility_matrix"] == CVM_MOD.COMPATIBILITY_MATRIX

    for reg in fixture["startup_registrations"]:
        assert reg["target_collection"] == "user_data"
        assert reg["passive_only"] is True
        assert reg["compute_opt_in_granted"] is False
        assert "synthetic" in reg["build_id"]
        assert CVM_MOD.Version.parse(reg["collector_version"]) is not None
        assert CVM_MOD.Version.parse(reg["source_contract_version"]) is not None

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key in (
        "live_collector_startup_telemetry",
        "live_device_or_user_telemetry",
        "unprivileged_collector_host",
        "unsupported_host_collector_platform",
    ):
        assert isinstance(unsupported[key], str) and "not_a_live_pass" in unsupported[key], key
    assert (
        "requires_separate_opt_in"
        in unsupported["compute_participation_without_separate_opt_in"]
    )

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


# ------------------------------------------------------------------ case inventory


def test_negative_and_boundary_case_inventory_and_separate_records() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 12

    by_id = _cases_by_id(fixture)
    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert len(negative_ids) + len(boundary_ids) == 8

    for case in cases:
        cid = case["case_id"]
        pre = case["input_preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure_state, dict), cid
        assert isinstance(observed, dict), cid
        assert expected is not observed, cid
        assert set(expected) != set(observed), cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert pre["live_pass"] is False, cid
        assert pre["not_a_live_pass"] is True, cid
        assert observed["live_pass"] is False, cid

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["classification"] in {"negative", "boundary"}, cid

    for cid in NEGATIVE_CASE_IDS:
        fail = by_id[cid]["failure_state"]
        assert fail.get("quarantined") is True or fail.get("exception_raised") == "VersionError", cid


# ------------------------------------------------------------------ replay helpers


def _replay_case_to_observed(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Execute one fixture case against CollectorLedger / assess_record under _offline_guard()."""
    cid = case["case_id"]
    pre = copy.deepcopy(case["input_preconditions"])

    if cid == "VER-T02-001-STARTUP-AND-COMPATIBLE-OBSERVATION":
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
        return {
            "verdicts": [a.verdict for a in assessments],
            "quarantine_reasons": [q.reason for q in ledger.quarantine()],
            "bastet_buckets": {k: len(v) for k, v in ledger.buckets("bastet-collector").items()},
            "generic_http_buckets": {
                k: len(v) for k, v in ledger.buckets("generic-http-collector").items()
            },
        }

    if cid == "VER-T02-002-TWO-PLUGIN-VERSIONS-PRESERVE-PROVENANCE":
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
        schema_1_before = ledger.records("bastet-collector", "1.0.0")
        assert len(schema_1_before) == 1
        if pre.get("upgrade_v1_record"):
            CVM_MOD_derived = ledger.upgrade_record(schema_1_before[0])
            assert CVM_MOD_derived.schema_version == "2.0.0"
        buckets = ledger.buckets("bastet-collector")
        mixed = any(
            {rec.schema_version for rec in records} != {schema_key}
            for schema_key, records in buckets.items()
        )
        return {
            "verdicts": [a.verdict for a in assessments],
            "quarantine_reasons": [q.reason for q in ledger.quarantine()],
            "bucket_keys": sorted(buckets.keys()),
            "schema_1_provenance": [list(r.provenance) for r in buckets["1.0.0"]],
            "schema_2_provenance_after_upgrade": [list(r.provenance) for r in buckets["2.0.0"]],
            "mixed_schema_in_any_bucket": mixed,
        }

    if cid == "VER-T02-003-UPGRADE-DERIVATION-PRESERVES-ORIGINAL":
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
        original = ledger.records("bastet-collector", "1.0.0")[0]
        derived = ledger.upgrade_record(original)
        return {
            "verdicts": [a.verdict for a in assessments],
            "quarantine_reasons": [q.reason for q in ledger.quarantine()],
            "derived_schema_version": derived.schema_version,
            "derived_provenance": list(derived.provenance),
            "original_bucket_preserved": ledger.records("bastet-collector", "1.0.0") == (original,),
        }

    if cid == "VER-T02-004-FALLBACK-READER-VERSION":
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
        return {
            "verdicts": [a.verdict for a in assessments],
            "fallback_versions": [a.fallback_version for a in assessments],
            "quarantine_reasons": [q.reason for q in ledger.quarantine()],
            "bucket_keys": list(ledger.buckets("bastet-collector").keys()),
        }

    if cid in {
        "VER-T02-005-UNKNOWN-VERSION-QUARANTINED",
        "VER-T02-006-UNKNOWN-COLLECTOR-AND-UNKNOWN-SCHEMA-QUARANTINED",
        "VER-T02-007-VERSION-OUTSIDE-SCHEMA-WINDOW-QUARANTINED",
        "VER-T02-008-NO-FALLBACK-READER-QUARANTINED",
    }:
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
        collector_names = {entry["collector_name"] for entry in pre["records"]} | set(matrix.keys())
        stored_count = sum(len(ledger.records(name)) for name in collector_names)
        return {
            "verdicts": [a.verdict for a in assessments],
            "quarantine_reasons": [q.reason for q in ledger.quarantine()],
            "stored_record_count": stored_count,
        }

    if cid == "VER-T02-009-MALFORMED-AND-NON-UPGRADABLE-FAIL-CLOSED":
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        exceptions_seen: set[str] = set()
        for bad in pre["malformed_inputs"]:
            with pytest.raises(CVM_MOD.VersionError, match="must be a CollectorRecord") as exc_in:
                ledger.ingest(bad)
            exceptions_seen.add(type(exc_in.value).__name__)
            with pytest.raises(CVM_MOD.VersionError, match="must be a CollectorRecord") as exc_up:
                ledger.upgrade_record(bad)
            exceptions_seen.add(type(exc_up.value).__name__)

        for entry in pre["non_upgradable_records"]:
            rec = _to_record(entry)
            with pytest.raises(CVM_MOD.VersionError, match="not upgradable") as exc_non:
                ledger.upgrade_record(rec)
            exceptions_seen.add(type(exc_non.value).__name__)

        assert ledger.records("bastet-collector") == ()
        assert ledger.quarantine() == ()
        assert exceptions_seen == {"VersionError"}
        return {
            "exception": "VersionError",
            "all_calls_fail_closed": True,
        }

    if cid == "VER-T02-010-SCHEMA-WINDOW-INCLUSIVE-BOUNDARIES":
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
        return {
            "verdicts": [a.verdict for a in assessments],
            "fallback_version_at_3_0_0": assessments[3].fallback_version,
            "quarantine_reasons": [q.reason for q in ledger.quarantine()],
        }

    if cid == "VER-T02-011-MULTI-COLLECTOR-ISOLATION-AND-MULTI-FALLBACK-SELECTION":
        matrix = _resolve_matrix(fixture, pre["matrix_ref"])
        ledger = CVM_MOD.CollectorLedger(matrix=matrix)
        assessments = [ledger.ingest(_to_record(entry)) for entry in pre["records"]]
        assert ledger.buckets("bastet-collector").keys() == {"1.0.0"}
        assert ledger.buckets("generic-http-collector").keys() == {"1.0.0"}

        multi_matrix = _resolve_matrix(fixture, pre["multi_fallback_matrix_ref"])
        multi_rec = _to_record(pre["multi_fallback_record"])
        multi_assessment = CVM_MOD.assess_record(multi_matrix, multi_rec)
        return {
            "verdicts": [a.verdict for a in assessments],
            "bastet_schema_1_count": len(ledger.records("bastet-collector", "1.0.0")),
            "generic_http_schema_1_count": len(ledger.records("generic-http-collector", "1.0.0")),
            "multi_fallback_verdict": multi_assessment.verdict,
            "multi_fallback_selected_reader": multi_assessment.fallback_version,
        }

    if cid == "VER-T02-012-THREE-COLLECTIONS-AND-UNSUPPORTED-PLATFORM-BOUNDARY":
        record = _to_record(pre["record"])
        payload = record.payload
        assert payload["collection"] == pre["allowed_unit_collection"]
        assert payload["collection"] not in pre["forbidden_unit_collections"]
        assert payload["raw_lineage"] == {
            "source_id": payload["source_id"],
            "source_record_id": payload["source_record_id"],
        }
        unsupported = fixture["unsupported_platforms_or_permissions"]
        for key in pre["unsupported_conditions"]:
            assert key in unsupported and unsupported[key], key

        ledger = CVM_MOD.CollectorLedger()
        assessment = ledger.ingest(record)
        assert assessment.verdict == case["observed_outcome"]["verdict"]
        return {
            "unit_collection": payload["collection"],
            "catalog_writes_refused": all(
                col != payload["collection"] for col in pre["forbidden_unit_collections"]
            ),
            "unverified_fields_explicit": (
                payload["catalog_id"] is None
                and payload["match_confidence"] is None
                and payload["verification_status"] == "unverified"
            ),
            "compute_opt_in_granted": payload["compute_opt_in_granted"],
            "live_pass": pre["live_pass"],
        }

    raise AssertionError(f"Unhandled case_id: {cid}")


def _assert_observed_consistency(
    cid: str,
    live_observed: dict[str, Any],
    recorded_observed: dict[str, Any],
) -> None:
    """Verify recorded observed_outcome matches live replay observations."""
    assert recorded_observed["live_pass"] is False, cid

    if "verdicts" in recorded_observed:
        assert live_observed["verdicts"] == recorded_observed["verdicts"], cid
    if "quarantine_count" in recorded_observed:
        assert len(live_observed["quarantine_reasons"]) == recorded_observed["quarantine_count"], cid
    if "stored_record_count" in recorded_observed:
        assert live_observed["stored_record_count"] == recorded_observed["stored_record_count"], cid
    if "fallback_versions" in recorded_observed:
        assert live_observed["fallback_versions"] == recorded_observed["fallback_versions"], cid
    if "multi_fallback_selected_reader" in recorded_observed:
        assert (
            live_observed["multi_fallback_selected_reader"]
            == recorded_observed["multi_fallback_selected_reader"]
        ), cid
    if "unit_collection" in recorded_observed:
        assert live_observed["unit_collection"] == recorded_observed["unit_collection"], cid
    if "catalog_writes_refused" in recorded_observed:
        assert (
            live_observed["catalog_writes_refused"] == recorded_observed["catalog_writes_refused"]
        ), cid


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    recorded_observed = case["observed_outcome"]

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert pre["live_pass"] is False, cid
    assert pre["not_a_live_pass"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    with _offline_guard():
        live_observed = _replay_case_to_observed(FIXTURE, case)

    assert live_observed == expected, cid
    _assert_observed_consistency(cid, live_observed, recorded_observed)


def test_positive_and_two_plugin_provenance_cases_replay_cleanly() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        recorded_observed = case["observed_outcome"]

        assert failure_state["quarantined"] is False, cid
        assert failure_state["reason"] is None, cid
        assert recorded_observed["live_pass"] is False, cid

        with _offline_guard():
            live_observed = _replay_case_to_observed(FIXTURE, case)

        assert live_observed == expected, cid
        _assert_observed_consistency(cid, live_observed, recorded_observed)


# ------------------------------------------------------------------ boundary & negative controls


@pytest.mark.parametrize(
    "bad_version",
    (
        None,
        200,
        ["2", "0", "0"],
        "",
        "   ",
        "unknown",
        " UNKNOWN ",
        "?",
        "None",
        "NULL",
        "v2.0.0",
        "2.0",
        "2.0.0.1",
        "2.0.0-alpha",
        "2.0.a",
        "-1.0.0",
        "1.-2.0",
        "1.0.-3",
    ),
)
def test_version_parse_rejects_malformed_and_non_strict_semver(bad_version: Any) -> None:
    assert CVM_MOD.Version.parse(bad_version) is None


def test_version_parse_accepts_trimmed_non_negative_semver_boundaries() -> None:
    zero = CVM_MOD.Version.parse("0.0.0")
    trimmed = CVM_MOD.Version.parse("  2.10.3  ")
    assert zero == CVM_MOD.Version(0, 0, 0)
    assert str(zero) == "0.0.0"
    assert trimmed == CVM_MOD.Version(2, 10, 3)
    assert zero < trimmed
    assert (zero == "0.0.0") is False


@pytest.mark.parametrize(
    ("collector", "version", "schema"),
    (
        ("bastet-collector", "0.9.9", "1.0.0"),
        ("bastet-collector", "2.0.0", "1.0.0"),
        ("bastet-collector", "1.9.9", "2.0.0"),
        ("bastet-collector", "2.9.9", "3.0.0"),
        ("generic-http-collector", "0.9.9", "1.0.0"),
        ("generic-http-collector", "1.3.0", "1.0.0"),
        ("generic-http-collector", "1.2.9", "1.3.0"),
    ),
)
def test_schema_window_off_by_one_boundaries_quarantine_explicitly(
    collector: str,
    version: str,
    schema: str,
) -> None:
    with _offline_guard():
        res = CVM_MOD.assess(CVM_MOD.COMPATIBILITY_MATRIX, collector, version, schema)
    assert res.verdict == "quarantine"
    assert res.reason == "version_outside_schema_window"
    assert res.fallback_version is None


def test_malformed_matrix_and_fallback_list_boundaries_fail_closed() -> None:
    # Matrix with unparseable current version -> native_schema is None -> unknown_version.
    bad_current = {
        "c1": {
            "current": "unknown",
            "schemas": {"1.0.0": {"since": "1.0.0"}},
        }
    }
    assert CVM_MOD.native_schema(bad_current["c1"]) is None
    res_bad_current = CVM_MOD.assess(bad_current, "c1", "1.0.0", "1.0.0")
    assert res_bad_current == CVM_MOD.Assessment("quarantine", reason="unknown_version")

    # Matrix where current falls outside every schema window -> unknown_version.
    outside_windows = {
        "c2": {
            "current": "9.9.9",
            "schemas": {"1.0.0": {"since": "1.0.0", "until": "1.9.9"}},
        }
    }
    assert CVM_MOD.native_schema(outside_windows["c2"]) is None
    res_outside = CVM_MOD.assess(outside_windows, "c2", "1.0.0", "1.0.0")
    assert res_outside == CVM_MOD.Assessment("quarantine", reason="unknown_version")

    # Schema window missing or invalid 'since' -> unknown_schema.
    bad_since = {
        "c3": {
            "current": "1.0.0",
            "schemas": {"1.0.0": {"since": "not-semver"}},
        }
    }
    assert CVM_MOD.assess(bad_since, "c3", "1.0.0", "1.0.0") == CVM_MOD.Assessment(
        "quarantine", reason="unknown_schema"
    )

    # Fallback versions containing only invalid tokens -> no_fallback_reader.
    invalid_fallbacks = {
        "c4": {
            "current": "1.0.0",
            "schemas": {
                "1.0.0": {"since": "1.0.0", "until": "1.9.9"},
                "2.0.0": {"since": "2.0.0", "fallback_versions": ["unknown", "bad"]},
            },
        }
    }
    assert CVM_MOD.assess(invalid_fallbacks, "c4", "2.0.0", "2.0.0") == CVM_MOD.Assessment(
        "quarantine", reason="no_fallback_reader"
    )

    # Mixed valid and invalid fallback tokens select highest valid semver.
    mixed_fallbacks = {
        "c5": {
            "current": "1.0.0",
            "schemas": {
                "1.0.0": {"since": "1.0.0", "until": "1.9.9"},
                "3.0.0": {"since": "3.0.0", "fallback_versions": ["bad", "2.2.0", "2.9.1"]},
            },
        }
    }
    assert CVM_MOD.assess(mixed_fallbacks, "c5", "3.0.0", "3.0.0") == CVM_MOD.Assessment(
        "fallback", fallback_version="2.9.1"
    )


def test_immutability_of_inputs_and_ledger_on_failures_and_upgrades() -> None:
    by_id = _cases_by_id(FIXTURE)
    case_002 = by_id["VER-T02-002-TWO-PLUGIN-VERSIONS-PRESERVE-PROVENANCE"]
    raw_records = copy.deepcopy(case_002["input_preconditions"]["records"])
    records_snapshot = copy.deepcopy(raw_records)
    matrix = copy.deepcopy(CVM_MOD.COMPATIBILITY_MATRIX)
    matrix_snapshot = copy.deepcopy(matrix)

    ledger = CVM_MOD.CollectorLedger(matrix=matrix)
    v1_rec = _to_record(raw_records[0])
    v2_rec = _to_record(raw_records[1])
    assert ledger.ingest(v1_rec).verdict == "upgrade"
    assert ledger.ingest(v2_rec).verdict == "compatible"
    derived = ledger.upgrade_record(v1_rec)

    assert raw_records == records_snapshot
    assert matrix == matrix_snapshot
    assert ledger.records("bastet-collector", "1.0.0") == (v1_rec,)
    assert ledger.records("bastet-collector", "2.0.0") == (v2_rec, derived)

    # Failed upgrade_record or ingest never mutates existing buckets or quarantine.
    buckets_before = ledger.buckets("bastet-collector")
    quarantine_before = ledger.quarantine()
    with pytest.raises(CVM_MOD.VersionError, match="not upgradable"):
        ledger.upgrade_record(v2_rec)
    with pytest.raises(CVM_MOD.VersionError, match="must be a CollectorRecord"):
        ledger.ingest({"collector_name": "bastet-collector"})  # type: ignore[arg-type]
    assert ledger.buckets("bastet-collector") == buckets_before
    assert ledger.quarantine() == quarantine_before


def test_negative_controls_catch_weakened_invariants() -> None:
    by_id = _cases_by_id(FIXTURE)

    # 1. Guessing version when Version.parse fails breaks VER-T02-005.
    case_005 = by_id["VER-T02-005-UNKNOWN-VERSION-QUARANTINED"]
    orig_parse = CVM_MOD.Version.parse
    CVM_MOD.Version.parse = classmethod(  # type: ignore[method-assign]
        lambda cls, value: orig_parse(value) or cls(2, 0, 0)
    )
    try:
        assert _replay_case_to_observed(FIXTURE, case_005) != case_005["expected_outcome"]
    finally:
        CVM_MOD.Version.parse = orig_parse  # type: ignore[method-assign]

    # 2. Allowing unknown collectors as compatible breaks VER-T02-006.
    case_006 = by_id["VER-T02-006-UNKNOWN-COLLECTOR-AND-UNKNOWN-SCHEMA-QUARANTINED"]
    orig_assess_record = CVM_MOD.assess_record
    CVM_MOD.assess_record = lambda matrix, rec: CVM_MOD.Assessment("compatible")
    try:
        assert _replay_case_to_observed(FIXTURE, case_006) != case_006["expected_outcome"]
    finally:
        CVM_MOD.assess_record = orig_assess_record

    # 3. Picking lowest instead of highest fallback reader breaks VER-T02-011.
    case_011 = by_id["VER-T02-011-MULTI-COLLECTOR-ISOLATION-AND-MULTI-FALLBACK-SELECTION"]
    multi_matrix = _resolve_matrix(FIXTURE, case_011["input_preconditions"]["multi_fallback_matrix_ref"])
    multi_rec = _to_record(case_011["input_preconditions"]["multi_fallback_record"])
    actual_fb = CVM_MOD.assess_record(multi_matrix, multi_rec)
    assert actual_fb.fallback_version == "2.5.0"
    weakened_matrix = copy.deepcopy(multi_matrix)
    weakened_matrix["synthetic-multi-fallback-collector"]["schemas"]["3.0.0"]["fallback_versions"] = [
        "2.1.0"
    ]
    assert (
        CVM_MOD.assess_record(weakened_matrix, multi_rec).fallback_version
        != case_011["expected_outcome"]["multi_fallback_selected_reader"]
    )

    # 4. Writing a unit record into hardware_catalog violates VER-T02-012.
    case_012 = copy.deepcopy(by_id["VER-T02-012-THREE-COLLECTIONS-AND-UNSUPPORTED-PLATFORM-BOUNDARY"])
    case_012["input_preconditions"]["record"]["payload"]["collection"] = "hardware_catalog"
    with pytest.raises(AssertionError):
        _replay_case_to_observed(FIXTURE, case_012)
