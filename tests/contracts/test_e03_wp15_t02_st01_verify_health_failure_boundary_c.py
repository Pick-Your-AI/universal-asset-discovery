"""Offline negative & boundary contract replay tests for UAD-E03-WP15-T02-ST01 (#385).

Replays every negative and boundary case (plus positive redaction and parity checks)
in ``tests/fixtures/planning/e03/health.json`` against the real agent health
reporting module (``packages/uad_agent_health_reporting/agent_health_reporting.py``),
its T01 unit suite
(``packages/uad_agent_health_reporting/tests/test_agent_health_reporting.py``),
and the parent T02 contract suite (``tests/contracts/test_e03_wp15_t02_health.py``):

- Registers unique ``sys.modules`` keys (``uad_e03_wp15_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Asserts separate ``input``, ``expected``, ``failure_state``, and ``observed``
  records with ``synthetic_only=True``, ``live_operations=False``,
  ``live_pass=False``, ``offline_verification=True``, and ``not_a_live_pass=True``.
- Identifies unsupported host platforms (``plan9-unsupported``) and denied
  collector permissions (``no_permission`` with ``asset_count=None``, never ``0``),
  explicitly distinguished from ``no_assets`` (``0``) and ``not_run`` (``None``).
- Verifies seeded sentinel redaction across host, user, serial, documentation IP,
  path, payload, error message, collector id, device ref, and auth placeholder
  (``sentinels_found == []``) and unregistered collector dropping/counting.
- Verifies strict ``>`` threshold boundaries (``stale_after_seconds``,
  ``backlog_high``), ``draining`` running semantics, UTC offset normalization,
  fail-closed validation (``HealthReportError``), export allowlist enforcement,
  and PostgreSQL three-collections / compute opt-in boundaries.
- Exercises negative controls verifying weakened invariants fail the fixture.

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

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "health.json"
T01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-health-reporting.json"
)
PARENT_MODULE_PATH = (
    PACKAGES_DIR / "uad_agent_health_reporting" / "agent_health_reporting.py"
)
PARENT_T01_TEST_PATH = (
    PACKAGES_DIR / "uad_agent_health_reporting" / "tests" / "test_agent_health_reporting.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp15_t02_health.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "health.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP15-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP15-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp15_t02_st01_"
AHR_MODULE_KEY = f"{MODULE_KEY_PREFIX}agent_health_reporting"
PARENT_T01_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t01_tests"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_health"

POSITIVE_CASE_IDS = (
    "HLT-T02-001-HEALTHY-MINIMIZED-EXPORT",
    "HLT-T02-004-SENTINEL-REDACTION-AND-PARSE-ERROR",
)

NEGATIVE_CASE_IDS = (
    "HLT-T02-003-NO-PERMISSION-VS-NO-ASSETS",
    "HLT-T02-005-UNREGISTERED-COLLECTOR-AND-UNCLASSIFIED-ERROR",
    "HLT-T02-007-STALE-BACKLOG-AND-TRANSPORT-OVER-LIMIT",
    "HLT-T02-008-UNAVAILABLE-NOTHING-RUNNING-AND-NOT-RUN",
    "HLT-T02-010-FAIL-CLOSED-INVALID-INPUTS",
    "HLT-T02-011-EXPORT-REFUSES-UNALLOWLISTED-FIELD",
)

BOUNDARY_CASE_IDS = (
    "HLT-T02-002-DRAINING-COLLECTOR-COUNTS-AS-RUNNING",
    "HLT-T02-006-STALE-AND-BACKLOG-EXACT-BOUNDARY",
    "HLT-T02-009-TIMEZONE-NORMALIZED-TO-UTC",
    "HLT-T02-012-UNSUPPORTED-PLATFORM-NOT-LIVE-PASS",
    "HLT-T02-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-GATE",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

ALL_CASE_IDS = (
    "HLT-T02-001-HEALTHY-MINIMIZED-EXPORT",
    "HLT-T02-002-DRAINING-COLLECTOR-COUNTS-AS-RUNNING",
    "HLT-T02-003-NO-PERMISSION-VS-NO-ASSETS",
    "HLT-T02-004-SENTINEL-REDACTION-AND-PARSE-ERROR",
    "HLT-T02-005-UNREGISTERED-COLLECTOR-AND-UNCLASSIFIED-ERROR",
    "HLT-T02-006-STALE-AND-BACKLOG-EXACT-BOUNDARY",
    "HLT-T02-007-STALE-BACKLOG-AND-TRANSPORT-OVER-LIMIT",
    "HLT-T02-008-UNAVAILABLE-NOTHING-RUNNING-AND-NOT-RUN",
    "HLT-T02-009-TIMEZONE-NORMALIZED-TO-UTC",
    "HLT-T02-010-FAIL-CLOSED-INVALID-INPUTS",
    "HLT-T02-011-EXPORT-REFUSES-UNALLOWLISTED-FIELD",
    "HLT-T02-012-UNSUPPORTED-PLATFORM-NOT-LIVE-PASS",
    "HLT-T02-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-GATE",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "unsupported_host_platform",
        "collector_source_permission_denied",
        "live_host_telemetry_or_credentials",
        "compute_participation_without_separate_opt_in",
        "unregistered_collector_export",
    }
)

CANONICAL_ENVELOPE_REQUIRED = frozenset(
    {
        "source_id",
        "source_record_id",
        "device_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "raw_value",
        "normalized_value",
        "catalog_id",
        "match_confidence",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)
UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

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
        "hostname",
    }
)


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


AHR_MOD = _load_module(AHR_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T01_TESTS = _load_module(PARENT_T01_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block network socket connections and subprocess calls during offline replay."""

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


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _assert_raises_health_error(fn: Any, *args: Any, **kwargs: Any) -> None:
    try:
        fn(*args, **kwargs)
    except AHR_MOD.HealthReportError:
        return
    raise AssertionError("expected HealthReportError, no exception raised")


def _replay_case_to_observed(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Deterministically replay one health case against AHR_MOD offline without mutating inputs."""
    inp = case["input"]
    pre = inp["preconditions"]
    supported_platforms = set(fixture["preconditions"]["supported_platforms"])
    config = copy.deepcopy(fixture["preconditions"]["health_config"])
    sentinels = fixture["sentinels"]

    if pre["platform"] not in supported_platforms:
        return {
            "status": "unsupported",
            "failure_state": "unsupported_platform",
            "unsupported_platform": pre["platform"],
            "live_pass": False,
        }

    op = inp["operation"]

    if op == "build_and_export":
        snap_before = copy.deepcopy(inp["raw_snapshot"])
        snap_arg = copy.deepcopy(inp["raw_snapshot"])
        cfg_before = copy.deepcopy(config)
        report = AHR_MOD.build_health_report(snap_arg, config)
        assert snap_arg == snap_before, "build_health_report must not mutate raw_snapshot"
        assert config == cfg_before, "build_health_report must not mutate config"

        exported_text = AHR_MOD.export_status(report)
        assert exported_text == AHR_MOD.export_status(
            AHR_MOD.build_health_report(copy.deepcopy(inp["raw_snapshot"]), copy.deepcopy(config))
        ), "export_status must be deterministic"

        exported = json.loads(exported_text)
        assert set(exported) == set(AHR_MOD.REPORT_FIELDS)
        assert all(set(c) == set(AHR_MOD.COLLECTOR_FIELDS) for c in exported["collectors"])
        leaked = AHR_MOD.sentinels_found(exported_text, sentinels)
        assert not leaked, f"sentinels leaked into export: {leaked}"

        return {
            "contract_version": exported["contract_version"],
            "agent_version": exported["agent_version"],
            "generated_at": exported["generated_at"],
            "mode": exported["mode"],
            "degraded_reasons": exported["degraded_reasons"],
            "unregistered_collectors": exported["unregistered_collectors"],
            "collector_order": [c["collector_id"] for c in exported["collectors"]],
            "collectors": {c["collector_id"]: c for c in exported["collectors"]},
            "no_sentinels": len(leaked) == 0,
            "live_pass": False,
        }

    if op == "reject_invalid_snapshots":
        rejected = 0
        for entry in inp["invalid_snapshots"]:
            bad_snap = copy.deepcopy(entry["snapshot"])
            _assert_raises_health_error(
                AHR_MOD.build_health_report, bad_snap, copy.deepcopy(config)
            )
            assert bad_snap == entry["snapshot"]
            rejected += 1
        return {
            "error": "HealthReportError",
            "rejected_count": rejected,
            "report_produced": False,
            "live_pass": False,
        }

    if op == "export_refuses_extra_fields":
        base_report = AHR_MOD.build_health_report(
            copy.deepcopy(inp["raw_snapshot"]), copy.deepcopy(config)
        )

        bad_collector_report = copy.deepcopy(base_report)
        c_inj = inp["injected_collector_field"]
        bad_collector_report["collectors"][0][c_inj["key"]] = c_inj["value"]
        _assert_raises_health_error(AHR_MOD.export_status, bad_collector_report)

        bad_top_report = copy.deepcopy(base_report)
        r_inj = inp["injected_report_field"]
        bad_top_report[r_inj["key"]] = r_inj["value"]
        _assert_raises_health_error(AHR_MOD.export_status, bad_top_report)

        return {
            "collector_injection_error": "HealthReportError",
            "report_injection_error": "HealthReportError",
            "live_pass": False,
        }

    if op == "check_architectural_boundaries":
        arch = fixture["architectural_constraints"]
        obs = inp["user_data_observation"]
        has_envelope = CANONICAL_ENVELOPE_REQUIRED <= set(obs) and obs["raw_value"] is not None
        unverified_explicit = (
            obs.get("catalog_id") is None
            and obs.get("match_confidence") is None
            and bool(obs.get("unverified_fields"))
        )
        catalog_target = inp["target_collection"] in set(arch["catalog_schemas"])
        has_unit_key = any(
            k in inp["attempted_catalog_payload"] for k in ("device_id", "unit_serial_ref")
        )
        compute_refused = not bool(pre.get("compute_opt_in_granted"))
        return {
            "passive_health_permitted": bool(pre.get("passive_discovery_enabled")),
            "compute_participation_status": "refused" if compute_refused else "permitted",
            "compute_failure_state": "compute_opt_in_required" if compute_refused else None,
            "catalog_unit_write_status": "refused" if (catalog_target and has_unit_key) else "permitted",
            "catalog_failure_state": (
                "unit_identifier_forbidden_in_catalog" if (catalog_target and has_unit_key) else None
            ),
            "user_data_lineage_preserved": has_envelope,
            "unverified_fields_explicit": unverified_explicit,
            "live_pass": False,
        }

    raise AssertionError(f"Unhandled operation in {case['case_id']}: {op}")


def _assert_expected_and_observed_match(
    case: dict[str, Any], actual: dict[str, Any]
) -> None:
    cid = case["case_id"]
    expected = case["expected"]
    observed = case["observed"]

    assert expected is not observed, cid
    assert actual["live_pass"] is False, cid
    assert expected["live_pass"] is False, cid
    assert observed["live_pass"] is False, cid
    assert observed["offline_verification"] is True, cid
    assert observed["status_note"] == "synthetic_offline_replay_only_not_live_pass", cid

    for key, exp_val in expected.items():
        if key == "collectors":
            for col_id, col_fields in exp_val.items():
                for c_key, c_val in col_fields.items():
                    assert actual["collectors"][col_id][c_key] == c_val, f"{cid}.{col_id}.{c_key}"
                    assert observed["collectors"][col_id][c_key] == c_val, f"{cid}.obs.{col_id}.{c_key}"
        else:
            assert actual[key] == exp_val, f"{cid}.expected.{key}"
            if key != "live_pass":
                assert observed[key] == exp_val, f"{cid}.observed.{key}"


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    """Modules register unique sys.modules keys pre-exec with zero stray __init__.py files."""
    assert AHR_MODULE_KEY in sys.modules
    assert sys.modules[AHR_MODULE_KEY] is AHR_MOD
    assert PARENT_T01_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T01_MODULE_KEY] is PARENT_T01_TESTS
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.ahr is not AHR_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_docs_and_parent_contract_align() -> None:
    """Deliverables, planning docs, three-collections doc, and ST01 prompt align."""
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        WORK_ITEM_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP15-T02-ST01" in prompt_text
    assert "tests/fixtures/planning/e03/health.json" in prompt_text
    assert "redaction" in prompt_text
    assert "no permission" in prompt_text
    assert "no assets" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "no_permission",
        "no_assets",
        "not_run",
        "draining",
        "HealthReportError",
        "unregistered_collectors",
        "unclassified",
    ):
        assert token in doc_text, token

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text, schema


def test_fixture_synthetic_metadata_secrets_and_sentinels() -> None:
    """Fixture declares synthetic metadata, seeds all sentinels, and has zero secrets."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.health.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == AHR_MOD.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP15-T02"
    assert fixture["issue"] == 343
    assert fixture["parent"] == {"id": "UAD-E03-WP15", "issue": 109}
    assert fixture["parent_implementation"] == {
        "id": "UAD-E03-WP15-T01",
        "issue": 342,
        "package": "uad_agent_health_reporting",
        "module": "packages/uad_agent_health_reporting/agent_health_reporting.py",
    }
    assert fixture["subtask"] == {"id": "UAD-E03-WP15-T02-ST01", "issue": 385}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["credentials_present"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        lower = text.lower()
        assert "http://" not in lower and "https://" not in lower, text

    sentinels = fixture["sentinels"]
    assert len(sentinels) == 10
    inputs_blob = json.dumps([c["input"] for c in fixture["cases"]])
    missing_sentinels = [s for s in sentinels if s not in inputs_blob]
    assert not missing_sentinels, f"unseeded sentinels: {missing_sentinels}"


def test_unsupported_platforms_permissions_and_architectural_constraints() -> None:
    """Unsupported platforms/permissions and three-collections constraints are explicit."""
    pre = FIXTURE["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["local_health_export_excludes_user_and_source_payloads"] is True

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key in (
        "unsupported_host_platform",
        "collector_source_permission_denied",
        "live_host_telemetry_or_credentials",
    ):
        assert "not_a_live_pass" in unsupported[key], key
    assert "requires_separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]
    assert "never_exported" in unsupported["unregistered_collector_export"]


# ------------------------------------------------------------------ case inventory


def test_case_inventory_and_separate_expected_vs_observed_records() -> None:
    """Every case keeps input, expected, failure_state, and observed distinct and non-live."""
    cases = FIXTURE["cases"]
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)) == 13
    assert tuple(case_ids) == ALL_CASE_IDS

    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert tuple(positive_ids) == POSITIVE_CASE_IDS
    assert tuple(negative_ids) == NEGATIVE_CASE_IDS
    assert tuple(boundary_ids) == BOUNDARY_CASE_IDS
    assert len(negative_ids) + len(boundary_ids) == 11

    for case in cases:
        cid = case["case_id"]
        inp = case["input"]
        expected = case["expected"]
        failure_state = case["failure_state"]
        observed = case["observed"]

        assert isinstance(inp, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure_state, dict), cid
        assert isinstance(observed, dict), cid
        assert expected is not observed, cid
        assert set(expected) != set(observed), cid

        assert inp["preconditions"]["synthetic_only"] is True, cid
        assert inp["preconditions"]["live_operations"] is False, cid
        assert expected["live_pass"] is False, cid
        assert observed["live_pass"] is False, cid
        assert observed["offline_verification"] is True, cid
        assert observed["status_note"] == "synthetic_offline_replay_only_not_live_pass", cid
        assert failure_state["not_a_live_pass"] is True, cid


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    """Replay every negative and boundary case offline and assert expected vs observed."""
    cid = case["case_id"]
    assert cid in NEGATIVE_AND_BOUNDARY_CASE_IDS

    with _offline_guard():
        live_observed = _replay_case_to_observed(FIXTURE, case)

    _assert_expected_and_observed_match(case, live_observed)

    if case["classification"] == "negative":
        assert case["failure_state"]["failed"] is True, cid
    elif cid in (
        "HLT-T02-012-UNSUPPORTED-PLATFORM-NOT-LIVE-PASS",
        "HLT-T02-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-GATE",
    ):
        assert case["failure_state"]["failed"] is True, cid
    else:
        assert case["failure_state"]["failed"] is False, cid


def test_positive_cases_replay_and_redact_sentinels() -> None:
    """Replay positive cases offline and verify sentinel redaction and parse_error counting."""
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        assert case["classification"] == "positive"
        assert case["failure_state"]["failed"] is False
        with _offline_guard():
            live_observed = _replay_case_to_observed(FIXTURE, case)
        _assert_expected_and_observed_match(case, live_observed)
        assert live_observed["no_sentinels"] is True


# ------------------------------------------------------------------ targeted boundaries & parity


def test_no_permission_vs_no_assets_and_not_run_distinction() -> None:
    """permission_denied emits no_permission/None, never 0; not_run takes None; no_assets takes 0."""
    by_id = _cases_by_id(FIXTURE)
    perm_case = by_id["HLT-T02-003-NO-PERMISSION-VS-NO-ASSETS"]
    with _offline_guard():
        res = _replay_case_to_observed(FIXTURE, perm_case)

    gpu = res["collectors"]["gpu"]
    usb = res["collectors"]["usb"]
    assert (gpu["outcome"], gpu["asset_count"]) == ("no_permission", None)
    assert (usb["outcome"], usb["asset_count"]) == ("no_assets", 0)
    assert res["mode"] == "degraded"
    assert res["degraded_reasons"] == ["permission_denied"]

    # Even when last_run_completed_at is None, permission_denied takes precedence over not_run.
    config = copy.deepcopy(FIXTURE["preconditions"]["health_config"])
    snap = {
        "now": "2026-07-10T12:00:00Z",
        "agent_version": "1.4.0",
        "collectors": [
            {
                "collector_id": "gpu",
                "lifecycle_state": "ready",
                "last_success_at": None,
                "last_run_completed_at": None,
                "asset_count": 0,
                "backlog": 0,
                "oldest_backlog_age_seconds": None,
                "errors": [{"code": "permission_denied", "message": "denied"}],
            },
            {
                "collector_id": "usb",
                "lifecycle_state": "ready",
                "last_success_at": None,
                "last_run_completed_at": None,
                "asset_count": None,
                "backlog": 0,
                "oldest_backlog_age_seconds": None,
                "errors": [],
            },
        ],
    }
    with _offline_guard():
        report = AHR_MOD.build_health_report(snap, config)
    cols = {c["collector_id"]: c for c in report["collectors"]}
    assert (cols["gpu"]["outcome"], cols["gpu"]["asset_count"]) == ("no_permission", None)
    assert (cols["usb"]["outcome"], cols["usb"]["asset_count"]) == ("not_run", None)


def test_strict_threshold_boundaries_lifecycle_running_and_reason_order() -> None:
    """Strict > threshold rules, draining running state, and canonical reason ordering hold."""
    config = copy.deepcopy(FIXTURE["preconditions"]["health_config"])
    by_id = _cases_by_id(FIXTURE)

    exact = _replay_case_to_observed(FIXTURE, by_id["HLT-T02-006-STALE-AND-BACKLOG-EXACT-BOUNDARY"])
    assert exact["mode"] == "healthy"
    assert exact["degraded_reasons"] == []

    over = _replay_case_to_observed(
        FIXTURE, by_id["HLT-T02-007-STALE-BACKLOG-AND-TRANSPORT-OVER-LIMIT"]
    )
    assert over["mode"] == "degraded"
    assert over["degraded_reasons"] == ["stale_success", "backlog_high", "transport_failing"]

    draining = _replay_case_to_observed(
        FIXTURE, by_id["HLT-T02-002-DRAINING-COLLECTOR-COUNTS-AS-RUNNING"]
    )
    assert draining["mode"] == "healthy"
    assert draining["collectors"]["cpu"]["running"] is True

    # Non-running lifecycle states report running=False and trigger collector_not_running.
    for non_running in ("new", "starting", "suspended", "stopped", "terminated"):
        snap = {
            "now": "2026-07-10T12:00:00Z",
            "agent_version": "1.4.0",
            "collectors": [
                {
                    "collector_id": "cpu",
                    "lifecycle_state": non_running,
                    "last_success_at": "2026-07-10T11:55:00Z",
                    "last_run_completed_at": "2026-07-10T11:55:00Z",
                    "asset_count": 1,
                    "backlog": 0,
                    "oldest_backlog_age_seconds": None,
                    "errors": [],
                }
            ],
        }
        report = AHR_MOD.build_health_report(snap, config)
        assert report["mode"] == "unavailable", non_running
        assert report["collectors"][0]["running"] is False, non_running
        assert report["collectors"][0]["degraded_reasons"] == ["collector_not_running"], non_running

    # Trigger every DEGRADED_REASONS entry simultaneously and confirm canonical ordering.
    all_reasons_snap = {
        "now": "2026-07-10T12:00:00Z",
        "agent_version": "1.4.0",
        "collectors": [
            {
                "collector_id": "cpu",
                "lifecycle_state": "ready",
                "last_success_at": "2026-07-10T10:00:00Z",
                "last_run_completed_at": "2026-07-10T11:55:00Z",
                "asset_count": 0,
                "backlog": 1001,
                "oldest_backlog_age_seconds": 4000,
                "errors": [
                    {"code": "permission_denied", "message": "denied"},
                    {"code": "transport_failure", "message": "refused"},
                ],
            },
            {
                "collector_id": "gpu",
                "lifecycle_state": "stopped",
                "last_success_at": None,
                "last_run_completed_at": None,
                "asset_count": None,
                "backlog": 0,
                "oldest_backlog_age_seconds": None,
                "errors": [],
            },
            {
                "collector_id": "unregistered-collector",
                "lifecycle_state": "ready",
                "last_success_at": "2026-07-10T11:55:00Z",
                "last_run_completed_at": "2026-07-10T11:55:00Z",
                "asset_count": 1,
                "backlog": 0,
                "oldest_backlog_age_seconds": None,
                "errors": [],
            },
        ],
    }
    full_report = AHR_MOD.build_health_report(all_reasons_snap, config)
    assert full_report["mode"] == "degraded"
    assert tuple(full_report["degraded_reasons"]) == AHR_MOD.DEGRADED_REASONS


def test_fail_closed_invalid_inputs_and_export_allowlist_boundaries() -> None:
    """All invalid snapshot shapes and unallowlisted export fields fail closed with HealthReportError."""
    config = copy.deepcopy(FIXTURE["preconditions"]["health_config"])
    base_collector = {
        "collector_id": "cpu",
        "lifecycle_state": "ready",
        "last_success_at": "2026-07-10T11:55:00Z",
        "last_run_completed_at": "2026-07-10T11:55:00Z",
        "asset_count": 3,
        "backlog": 0,
        "oldest_backlog_age_seconds": None,
        "errors": [],
    }

    extra_invalid_snapshots = [
        {"now": 12345, "agent_version": "1.4.0", "collectors": [copy.deepcopy(base_collector)]},
        {
            "now": "not-an-iso-timestamp",
            "agent_version": "1.4.0",
            "collectors": [copy.deepcopy(base_collector)],
        },
        {
            "now": "2026-07-10T12:00:00Z",
            "agent_version": "1.4",
            "collectors": [copy.deepcopy(base_collector)],
        },
        {
            "now": "2026-07-10T12:00:00Z",
            "agent_version": "1.4.0.1",
            "collectors": [copy.deepcopy(base_collector)],
        },
        {
            "now": "2026-07-10T12:00:00Z",
            "agent_version": "1.4.0",
            "collectors": [{**copy.deepcopy(base_collector), "backlog": True}],
        },
        {
            "now": "2026-07-10T12:00:00Z",
            "agent_version": "1.4.0",
            "collectors": [{**copy.deepcopy(base_collector), "asset_count": -1}],
        },
        {
            "now": "2026-07-10T12:00:00Z",
            "agent_version": "1.4.0",
            "collectors": [{**copy.deepcopy(base_collector), "oldest_backlog_age_seconds": False}],
        },
    ]

    with _offline_guard():
        for bad in extra_invalid_snapshots:
            with pytest.raises(AHR_MOD.HealthReportError):
                AHR_MOD.build_health_report(bad, config)

        # Non-dict collector entries are safely counted as unregistered without crashing.
        non_dict_snap = {
            "now": "2026-07-10T12:00:00Z",
            "agent_version": "1.4.0",
            "collectors": ["not-a-dict", copy.deepcopy(base_collector)],
        }
        report = AHR_MOD.build_health_report(non_dict_snap, config)
        assert report["unregistered_collectors"] == 1
        assert report["mode"] == "degraded"
        assert report["degraded_reasons"] == ["unregistered_collector"]

        # export_status refuses missing allowlisted keys as well as extra keys.
        missing_report_key = copy.deepcopy(report)
        missing_report_key.pop("mode")
        with pytest.raises(AHR_MOD.HealthReportError):
            AHR_MOD.export_status(missing_report_key)

        missing_collector_key = copy.deepcopy(report)
        missing_collector_key["collectors"][0].pop("outcome")
        with pytest.raises(AHR_MOD.HealthReportError):
            AHR_MOD.export_status(missing_collector_key)


def test_parent_t01_fixture_and_t02_contract_parity() -> None:
    """Parent T01 fixture and parent T02 replay function agree with ST01 module replay."""
    t01 = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    cfg = t01["config"]
    t01_sentinels = t01["sentinels"]

    with _offline_guard():
        for case in t01["cases"]:
            if "input" in case:
                report = AHR_MOD.build_health_report(copy.deepcopy(case["input"]), cfg)
                exported = AHR_MOD.export_status(report)
                assert not AHR_MOD.sentinels_found(exported, t01_sentinels), case["case_id"]
                assert report["mode"] == case["expected"]["mode"], case["case_id"]
            else:
                for bad in case["invalid_inputs"]:
                    with pytest.raises(AHR_MOD.HealthReportError):
                        AHR_MOD.build_health_report(copy.deepcopy(bad), cfg)

        for case in FIXTURE["cases"]:
            st01_res = _replay_case_to_observed(FIXTURE, case)
            t02_res = PARENT_T02._replay_case(FIXTURE, case)
            assert st01_res == t02_res, case["case_id"]


# ------------------------------------------------------------------ negative controls


def test_negative_controls_catch_weakened_health_invariants() -> None:
    """Weakening redaction, permission, registry, boundary, lifecycle, or export rules must fail."""
    by_id = _cases_by_id(FIXTURE)
    config = copy.deepcopy(FIXTURE["preconditions"]["health_config"])
    sentinels = FIXTURE["sentinels"]

    # 1. Copying error messages leaks sentinels into export (HLT-T02-004).
    redact_case = by_id["HLT-T02-004-SENTINEL-REDACTION-AND-PARSE-ERROR"]
    orig_collector = AHR_MOD._collector

    def leaky_collector(raw: dict[str, Any], now: Any, cfg: dict[str, Any]) -> dict[str, Any]:
        result = orig_collector(raw, now, cfg)
        result["errors"] = {e.get("message", ""): 1 for e in raw.get("errors", [])} or result["errors"]
        return result

    AHR_MOD._collector = leaky_collector
    try:
        leaked_report = AHR_MOD.build_health_report(
            copy.deepcopy(redact_case["input"]["raw_snapshot"]), copy.deepcopy(config)
        )
        assert AHR_MOD.sentinels_found(AHR_MOD.export_status(leaked_report), sentinels)
    finally:
        AHR_MOD._collector = orig_collector

    # 2. Collapsing permission_denied to asset_count=0 breaks HLT-T02-003.
    perm_case = by_id["HLT-T02-003-NO-PERMISSION-VS-NO-ASSETS"]
    orig_outcome = AHR_MOD._outcome

    def collapse_permission_to_zero(
        raw: dict[str, Any], errors: dict[str, int]
    ) -> tuple[str, int | None]:
        if errors.get("permission_denied"):
            return "no_assets", 0
        return orig_outcome(raw, errors)

    AHR_MOD._outcome = collapse_permission_to_zero
    try:
        bad_perm = _replay_case_to_observed(FIXTURE, perm_case)
        assert bad_perm["collectors"]["gpu"] != perm_case["expected"]["collectors"]["gpu"]
    finally:
        AHR_MOD._outcome = orig_outcome

    # 3. Treating unregistered sentinel collector as registered leaks sentinel (HLT-T02-005).
    unreg_case = by_id["HLT-T02-005-UNREGISTERED-COLLECTOR-AND-UNCLASSIFIED-ERROR"]
    sentinel_collector_id = unreg_case["input"]["raw_snapshot"]["collectors"][0]["collector_id"]
    permissive_cfg = copy.deepcopy(config)
    permissive_cfg["registered_collectors"].append(sentinel_collector_id)
    leaked_unreg = AHR_MOD.build_health_report(
        copy.deepcopy(unreg_case["input"]["raw_snapshot"]), permissive_cfg
    )
    assert AHR_MOD.sentinels_found(AHR_MOD.export_status(leaked_unreg), sentinels)

    # 4. Tightening exact boundary from strict > breaks HLT-T02-006.
    boundary_case = by_id["HLT-T02-006-STALE-AND-BACKLOG-EXACT-BOUNDARY"]
    tight_cfg = copy.deepcopy(config)
    tight_cfg["stale_after_seconds"] = 3599
    tight_cfg["backlog_high"] = 999
    over_tight = AHR_MOD.build_health_report(
        copy.deepcopy(boundary_case["input"]["raw_snapshot"]), tight_cfg
    )
    assert over_tight["mode"] != boundary_case["expected"]["mode"]
    assert over_tight["degraded_reasons"] == ["stale_success", "backlog_high"]

    # 5. Excluding draining from RUNNING_STATES breaks HLT-T02-002.
    draining_case = by_id["HLT-T02-002-DRAINING-COLLECTOR-COUNTS-AS-RUNNING"]
    orig_running_states = AHR_MOD.RUNNING_STATES
    AHR_MOD.RUNNING_STATES = ("ready",)
    try:
        bad_draining = _replay_case_to_observed(FIXTURE, draining_case)
        assert bad_draining["mode"] == "unavailable"
        assert bad_draining["mode"] != draining_case["expected"]["mode"]
    finally:
        AHR_MOD.RUNNING_STATES = orig_running_states

    # 6. Weakening UTC offset enforcement would fail HLT-T02-010 naive timestamp rejection.
    invalid_case = by_id["HLT-T02-010-FAIL-CLOSED-INVALID-INPUTS"]
    orig_utc = AHR_MOD._utc

    def permissive_utc(value: Any, field: str) -> Any:
        if isinstance(value, str) and value == "2026-07-10T11:55:00":
            return orig_utc(value + "Z", field)
        return orig_utc(value, field)

    AHR_MOD._utc = permissive_utc
    try:
        with pytest.raises(AssertionError):
            _replay_case_to_observed(FIXTURE, invalid_case)
    finally:
        AHR_MOD._utc = orig_utc
