"""Offline stdlib-only negative & boundary contract replay for UAD-E01-WP03-T02-ST01 (#208).

Replays every negative and boundary case in
``tests/fixtures/planning/e01/asset-requirements.json`` against the real parent
T01 contract module (``docs/planning/e01/test_e01_asset_requirements.py``), the
parent T01 doc (``docs/planning/e01/asset-requirements.md``), the parent T02
contract suite (``tests/contracts/test_e01_wp03_t02_asset_requirements.py``),
and ``docs/architecture/three-collections.md``.

Verifies:
- Separate recording of fixture ``input``/``preconditions``, ``expected``,
  ``failure_state``, and ``observed`` outcomes.
- Explicit synthetic/offline posture (``synthetic_only=True``,
  ``live_pass=False``, ``live_operations=False``) with unsupported platforms
  and permission denials identified explicitly rather than reported as absent
  or as a live pass.
- Conflicting duplicate observations (same-source, reversed-order, and
  cross-source) resolve to ``present_conflicting`` and never collapse
  accessibility into ``absent``.
- Freshness boundaries (exact limit ``600s`` vs ``601s``) and resolution
  precedence (``unsupported`` > ``inaccessible`` > ``stale`` > ``absent``).
- Unique ``sys.modules`` registration (``uad_e01_wp03_t02_st01_*``) before
  ``exec_module``, zero ``__init__.py`` files, and zero credentials or
  device/user telemetry.

Python 3.12+ stdlib + pytest only; 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "asset-requirements.json"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_asset_requirements.py"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "asset-requirements.md"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp03_t02_asset_requirements.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp03_t02_st01_parent_t01_asset_requirements"
T02_SYS_MODULE_KEY = "uad_e01_wp03_t02_st01_parent_t02_asset_requirements"

OBSERVED_STATUS_NOTE = "synthetic_offline_replay_only_not_live_pass"

PRIMARY_NEGATIVE_CASE_IDS = (
    "ASSET-003-INACCESSIBLE-NOT-ABSENT",
    "ASSET-005-UNSUPPORTED-PLATFORM",
    "ASSET-006-CONFLICTING-DUPLICATES-NEVER-ABSENT",
)

BOUNDARY_AND_NEGATIVE_CASE_IDS = (
    "ASSET-BOUNDARY-001-FRESHNESS-EXACT-LIMIT",
    "ASSET-BOUNDARY-002-FRESHNESS-EXCEEDED-BY-ONE",
    "ASSET-BOUNDARY-003-CONFLICTING-DUPLICATES-REVERSED-ORDER",
    "ASSET-BOUNDARY-004-CONFLICTING-CROSS-SOURCE",
    "ASSET-BOUNDARY-005-UNSUPPORTED-PRECEDES-DENIAL-AND-STALENESS",
    "ASSET-BOUNDARY-006-INACCESSIBLE-PRECEDES-STALENESS",
    "ASSET-BOUNDARY-007-STALE-PRECEDES-AUTHORITATIVE-ABSENT",
    "ASSET-NEGATIVE-008-UNSUPPORTED-DARWIN-PROCFS",
    "ASSET-NEGATIVE-009-UNSUPPORTED-WINDOWS-PACKAGE-MANAGER",
)

REQUIRED_FAILURE_IDS = (
    "permission_denied_refusal",
    "unsupported_platform_refusal",
    "conflicting_duplicate_preservation",
    "stale_evidence_refusal",
    "live_operation_and_telemetry_refused",
)

_FORBIDDEN_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "mac_address",
        "ip_address",
        "user_email",
        "hostname",
        "device_uuid",
    }
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    assert module_key.startswith("uad_e01_wp03_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _primary_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _boundary_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        case["case_id"]: case
        for case in fixture["acceptance_evidence"]["boundary_and_negative_cases"]
    }


def _extract_input(case: dict[str, Any]) -> dict[str, Any]:
    if "input" in case:
        return copy.deepcopy(case["input"])
    if "observations" in case:
        return {"observations": copy.deepcopy(case["observations"])}
    return {"observations": [copy.deepcopy(case["observation"])]}


def _collect_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_k, sub_s = _collect_keys_and_strings(value)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _collect_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _replay_offline(fixture: dict[str, Any], observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Replay observations through PARENT_T01.resolve_state with network and subprocess blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract replay: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract replay: subprocess execution forbidden"),
        ),
    ):
        return PARENT_T01.resolve_state(fixture, copy.deepcopy(observations))


def _build_replay_envelope(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one case and separate input, expected, failure_state, and observed."""
    observations = PARENT_T02._case_observations(case)
    replayed = _replay_offline(fixture, observations)
    preconditions = fixture["preconditions"]
    live_pass = bool(preconditions["live_pass"] or preconditions["live_operations"])
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": live_pass,
        "input": _extract_input(case),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case.get("failure_state")),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed": replayed,
        },
    }


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    """Target modules register under uad_e01_wp03_t02_st01_* keys without __init__.py."""
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp03_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp03_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    assert hasattr(PARENT_T01, "resolve_state")
    assert hasattr(PARENT_T02, "_case_observations")
    assert hasattr(PARENT_T02, "ALLOWED_STATES")

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_synthetic_bounds_and_collection_isolation() -> None:
    """Preconditions enforce synthetic_only=True, live_pass=False, and three-collections isolation."""
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "asset-requirements.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["issue"] == "UAD-E01-WP03-T02"
    assert fixture["subtask"] == "UAD-E01-WP03-T02-ST01"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["offline_replay_only"] is True
    assert pre["live_operations"] is False
    assert pre["live_pass"] is False
    assert pre["passive_read_only_discovery"] is True
    assert pre["credentials_committed"] is False
    assert pre["device_or_user_telemetry"] is False
    assert pre["compute_participation_opt_in_separate"] is True
    assert pre["preserve_source_payload_lineage"] is True
    assert pre["unverified_fields_explicit"] is True
    assert pre["schema_isolation"] == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
    }
    assert set(pre["unsupported_or_blocked_conditions"]) >= {
        "unsupported_platform_source_combination",
        "permission_denied_refusal_never_collapsed_to_absent",
        "stale_observation_beyond_freshness_window",
        "conflicting_duplicate_observations_never_collapsed_to_absent",
        "live_endpoint_or_telemetry_collection",
    }

    keys, strings = _collect_keys_and_strings(fixture)
    assert keys.isdisjoint(_FORBIDDEN_KEYS), keys & _FORBIDDEN_KEYS
    for text in strings:
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), pattern.pattern

    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    asset_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    for state in PARENT_T02.ALLOWED_STATES:
        assert state in asset_doc, state


def test_negative_and_boundary_inventory_separates_input_expected_and_observed() -> None:
    """Every negative and boundary case separates input, expected, and observed outcomes."""
    fixture = _load_fixture()
    primary = _primary_cases_by_id(fixture)
    boundary = _boundary_cases_by_id(fixture)

    primary_neg_ids = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] in {"negative", "boundary"}
    )
    assert primary_neg_ids == PRIMARY_NEGATIVE_CASE_IDS
    assert tuple(boundary) == BOUNDARY_AND_NEGATIVE_CASE_IDS

    all_neg_bnd = [
        *(primary[cid] for cid in PRIMARY_NEGATIVE_CASE_IDS),
        *(boundary[cid] for cid in BOUNDARY_AND_NEGATIVE_CASE_IDS),
    ]
    for case in all_neg_bnd:
        cid = case["case_id"]
        assert case["expected"] is not case["observed"], cid
        assert "status_note" not in case["expected"], cid
        assert case["observed"]["status_note"] == OBSERVED_STATUS_NOTE, cid
        assert case["observed"]["collapsed_to_absent"] is False, cid
        assert PARENT_T02._case_observations(case), cid
        if case["kind"] == "negative":
            assert "failure_state" in case, cid


@pytest.mark.parametrize("case_id", PRIMARY_NEGATIVE_CASE_IDS)
def test_replay_primary_negative_case_against_parent_contract(case_id: str) -> None:
    """Replay each primary negative case offline and verify expected vs observed parity."""
    fixture = _load_fixture()
    case = _primary_cases_by_id(fixture)[case_id]
    envelope = _build_replay_envelope(fixture, case)

    assert envelope["synthetic_only"] is True
    assert envelope["live_pass"] is False
    assert envelope["expected"] is not envelope["observed"]

    expected = envelope["expected"]
    fixture_obs = envelope["observed"]["fixture_observed"]
    replayed = envelope["observed"]["replayed"]

    assert replayed["state"] == expected["state"] == fixture_obs["state"], case_id
    assert replayed["state"] != "absent", case_id
    assert fixture_obs["collapsed_to_absent"] is False, case_id
    assert fixture_obs["status_note"] == OBSERVED_STATUS_NOTE, case_id
    assert envelope["failure_state"] in REQUIRED_FAILURE_IDS, case_id

    probe = copy.deepcopy(envelope["observed"])
    probe["fixture_observed"]["state"] = "absent"
    assert envelope["expected"] == case["expected"]


@pytest.mark.parametrize("case_id", BOUNDARY_AND_NEGATIVE_CASE_IDS)
def test_replay_boundary_and_negative_acceptance_case(case_id: str) -> None:
    """Replay every acceptance_evidence boundary/negative case against PARENT_T01.resolve_state."""
    fixture = _load_fixture()
    case = _boundary_cases_by_id(fixture)[case_id]
    envelope = _build_replay_envelope(fixture, case)

    assert envelope["synthetic_only"] is True
    assert envelope["live_pass"] is False
    assert envelope["input"]["synthetic_asset_ref"].startswith("synthetic-asset-")

    expected = envelope["expected"]
    fixture_obs = envelope["observed"]["fixture_observed"]
    replayed = envelope["observed"]["replayed"]

    assert replayed["state"] == expected["state"] == fixture_obs["state"], case_id
    assert expected["collapsed_to_absent"] is False, case_id
    assert fixture_obs["collapsed_to_absent"] is False, case_id
    assert fixture_obs["status_note"] == OBSERVED_STATUS_NOTE, case_id

    for flag in ("unsupported_platform", "permission_denied", "accessibility_preserved", "lineage_preserved"):
        if flag in expected:
            assert expected[flag] is True, (case_id, flag)
            assert fixture_obs[flag] is True, (case_id, flag)

    if case_id == "ASSET-BOUNDARY-001-FRESHNESS-EXACT-LIMIT":
        assert envelope["failure_state"] is None
    else:
        assert envelope["failure_state"] in REQUIRED_FAILURE_IDS, case_id


def test_conflicting_duplicate_observations_never_collapse_accessibility_to_absent() -> None:
    """Same-source, reversed-order, and cross-source conflicts preserve accessibility as present_conflicting."""
    fixture = _load_fixture()
    primary = _primary_cases_by_id(fixture)
    boundary = _boundary_cases_by_id(fixture)

    conflict_cases = (
        primary["ASSET-006-CONFLICTING-DUPLICATES-NEVER-ABSENT"],
        boundary["ASSET-BOUNDARY-003-CONFLICTING-DUPLICATES-REVERSED-ORDER"],
        boundary["ASSET-BOUNDARY-004-CONFLICTING-CROSS-SOURCE"],
    )
    for case in conflict_cases:
        obs = PARENT_T02._case_observations(case)
        replayed = _replay_offline(fixture, obs)
        assert replayed["state"] == "present_conflicting", case["case_id"]
        assert replayed["state"] != "absent", case["case_id"]
        assert case["observed"]["accessibility_preserved"] is True, case["case_id"]
        assert case["observed"]["collapsed_to_absent"] is False, case["case_id"]

    # Installed claims and observed evidence remain distinct per asset.
    installed_case = primary["ASSET-007-INSTALLED-VS-OBSERVABLE-DISTINCT"]
    installed_replay = _replay_offline(fixture, PARENT_T02._case_observations(installed_case))
    assert installed_replay["types"] == ["installed_declared", "observed"]
    assert installed_case["observed"]["types_kept_distinct"] is True


def test_freshness_boundary_and_resolution_precedence() -> None:
    """Verify exact freshness boundary (600s vs 601s), stale case, and precedence ordering."""
    fixture = _load_fixture()
    primary = _primary_cases_by_id(fixture)
    boundary = _boundary_cases_by_id(fixture)

    checks = (
        (boundary["ASSET-BOUNDARY-001-FRESHNESS-EXACT-LIMIT"], "present"),
        (boundary["ASSET-BOUNDARY-002-FRESHNESS-EXCEEDED-BY-ONE"], "stale"),
        (primary["ASSET-004-STALE"], "stale"),
        (boundary["ASSET-BOUNDARY-005-UNSUPPORTED-PRECEDES-DENIAL-AND-STALENESS"], "unsupported"),
        (boundary["ASSET-BOUNDARY-006-INACCESSIBLE-PRECEDES-STALENESS"], "inaccessible"),
        (boundary["ASSET-BOUNDARY-007-STALE-PRECEDES-AUTHORITATIVE-ABSENT"], "stale"),
    )
    for case, expected_state in checks:
        replayed = _replay_offline(fixture, PARENT_T02._case_observations(case))
        assert replayed["state"] == expected_state, case["case_id"]
        assert replayed["state"] != "absent", case["case_id"]
        assert case["observed"]["collapsed_to_absent"] is False, case["case_id"]


def test_failure_and_refusal_states_and_unsupported_permissions_not_live_pass() -> None:
    """All failure/refusal states match expected vs observed and reject live-pass claims."""
    fixture = _load_fixture()
    failures = {
        entry["failure_id"]: entry
        for entry in fixture["acceptance_evidence"]["failure_and_refusal_states"]
    }
    assert tuple(failures) == REQUIRED_FAILURE_IDS

    all_case_ids = set(_primary_cases_by_id(fixture)) | set(_boundary_cases_by_id(fixture))
    for failure_id, entry in failures.items():
        assert entry["case_ref"] in all_case_ids or entry["case_ref"] == "PRECONDITIONS", failure_id
        assert entry["expected"] is not entry["observed"], failure_id
        assert entry["expected"] == entry["observed"], failure_id

    assert failures["permission_denied_refusal"]["observed"] == {
        "state": "inaccessible",
        "collapsed_to_absent": False,
        "live_retry_attempted": False,
    }
    assert failures["unsupported_platform_refusal"]["observed"] == {
        "state": "unsupported",
        "collapsed_to_absent": False,
        "live_retry_attempted": False,
    }
    assert failures["conflicting_duplicate_preservation"]["observed"] == {
        "state": "present_conflicting",
        "accessibility_preserved": True,
        "collapsed_to_absent": False,
        "raw_lineage_retained": True,
    }
    assert failures["stale_evidence_refusal"]["observed"] == {
        "state": "stale",
        "collapsed_to_absent": False,
        "unverified_freshness_explicit": True,
    }
    assert failures["live_operation_and_telemetry_refused"]["observed"] == {
        "live_operations": False,
        "credentials_committed": False,
        "device_or_user_telemetry": False,
        "compute_opt_in_separate": True,
    }
