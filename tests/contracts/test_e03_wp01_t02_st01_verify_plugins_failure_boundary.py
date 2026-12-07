"""Offline stdlib-only failure and boundary contract replay tests for UAD-E03-WP01-T02-ST01 (#328).

Replays every negative and boundary case in ``tests/fixtures/planning/e03/plugins.json``
against the real passive collector plugin contract (``packages/uad_runtime/``), its
T01 unit suite (``packages/uad_runtime/tests/test_uad_runtime.py``), and the parent
T02 contract suite (``tests/contracts/test_e03_wp01_t02_plugins.py``).

Verifies:
- Separate recording and replay parity for fixture ``preconditions`` / ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with explicit
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``offline_verification=True``, and ``not_a_live_pass=True``.
- Explicit identification of unsupported platforms and denied/forbidden permissions
  (never counted as a live pass).
- Loading valid passive discovery mocks (``boinc-passive-mock``,
  ``fah-bastet-passive-mock``) and rejecting undeclared/forbidden permissions,
  duplicate plugin IDs, and contract/min/max/inverted version mismatches.
- Boundary enforcement for signature requirement, isolation/resource ceilings,
  deny-by-default runtime action guarding, and three-collection isolation
  (``user_data`` only with preserved raw payload lineage and explicit unknowns).

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "plugins.json"
RUNTIME_INIT_PATH = PACKAGES_DIR / "uad_runtime" / "__init__.py"
PARENT_T01_TEST_PATH = PACKAGES_DIR / "uad_runtime" / "tests" / "test_uad_runtime.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp01_t02_plugins.py"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "plugins.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP01-T02-ST01.md"

RUNTIME_SYS_MODULE_KEY = "uad_e03_wp01_t02_st01_uad_runtime"
T01_TEST_SYS_MODULE_KEY = "uad_e03_wp01_t02_st01_parent_t01_tests"
T02_SYS_MODULE_KEY = "uad_e03_wp01_t02_st01_parent_t02_plugins"

VALID_MOCK_IDS = ("boinc-passive-mock", "fah-bastet-passive-mock")

LEGACY_T01_NEGATIVE_CASE_IDS = (
    "reject_undeclared_permission",
    "reject_implicit_enrollment_flag",
    "reject_generic_remote_execution",
    "reject_workload_start",
    "reject_contract_version_mismatch",
    "reject_min_runtime_version_mismatch",
    "reject_direct_catalog_collection_write",
)

NEGATIVE_CASE_IDS = (
    "PLG-002-REJECT-UNDECLARED-PERMISSION",
    "PLG-003-REJECT-DUPLICATE-PLUGIN-ID",
    "PLG-004-REJECT-CONTRACT-VERSION-MISMATCH",
    "PLG-005-REJECT-MIN-RUNTIME-VERSION-MISMATCH",
    "PLG-006-REJECT-MAX-RUNTIME-VERSION-MISMATCH",
    "PLG-008-REJECT-IMPLICIT-ENROLLMENT-REMOTE-EXEC-WORKLOAD-START",
    "PLG-009-REJECT-UNSUPPORTED-PLATFORM-AND-ADAPTER-KIND",
    "PLG-011-RUNTIME-ACTION-GUARD-DECLARED-VS-UNDECLARED",
)

BOUNDARY_CASE_IDS = (
    "PLG-007-BOUNDARY-VERSION-RANGE-INCLUSIVE-VS-INVERTED",
    "PLG-010-BOUNDARY-SIGNATURE-REQUIRED-AND-RESOURCE-CEILING",
    "PLG-012-OUTPUT-THREE-COLLECTIONS-AND-LINEAGE-BOUNDARY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "PLG-002-REJECT-UNDECLARED-PERMISSION",
    "PLG-003-REJECT-DUPLICATE-PLUGIN-ID",
    "PLG-004-REJECT-CONTRACT-VERSION-MISMATCH",
    "PLG-005-REJECT-MIN-RUNTIME-VERSION-MISMATCH",
    "PLG-006-REJECT-MAX-RUNTIME-VERSION-MISMATCH",
    "PLG-007-BOUNDARY-VERSION-RANGE-INCLUSIVE-VS-INVERTED",
    "PLG-008-REJECT-IMPLICIT-ENROLLMENT-REMOTE-EXEC-WORKLOAD-START",
    "PLG-009-REJECT-UNSUPPORTED-PLATFORM-AND-ADAPTER-KIND",
    "PLG-010-BOUNDARY-SIGNATURE-REQUIRED-AND-RESOURCE-CEILING",
    "PLG-011-RUNTIME-ACTION-GUARD-DECLARED-VS-UNDECLARED",
    "PLG-012-OUTPUT-THREE-COLLECTIONS-AND-LINEAGE-BOUNDARY",
)

ALL_ACCEPTANCE_CASE_IDS = ("PLG-001-LOAD-VALID-PASSIVE-MOCKS", *NEGATIVE_AND_BOUNDARY_CASE_IDS)


def _load_module(
    module_key: str,
    file_path: Path,
    *,
    submodule_search_locations: list[str] | None = None,
) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e03_wp01_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(
        module_key,
        file_path,
        submodule_search_locations=submodule_search_locations,
    )
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


UAD_RUNTIME = _load_module(
    RUNTIME_SYS_MODULE_KEY,
    RUNTIME_INIT_PATH,
    submodule_search_locations=[str(PACKAGES_DIR / "uad_runtime")],
)
PARENT_T01_TESTS = _load_module(T01_TEST_SYS_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _offline_guard() -> Any:
    """Context helper blocking network sockets and subprocess execution during replay."""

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


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by(items: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {item[key]: item for item in items}


def _parse_version_tuple(version: str) -> tuple[int, int, int]:
    major, minor, patch = version.split(".")
    return (int(major), int(minor), int(patch))


def _build_manifest(
    valid_by_id: dict[str, dict[str, Any]],
    base_manifest_id: str,
    overrides: dict[str, Any],
) -> dict[str, Any]:
    manifest = deepcopy(valid_by_id[base_manifest_id])
    for key, value in overrides.items():
        manifest[key] = deepcopy(value)
    return manifest


def _replay_case_via_runtime(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one acceptance case against UAD_RUNTIME and return separate input/expected/observed."""
    valid_by_id = _index_by(fixture["valid_manifests"], "plugin_id")
    neg_by_id = _index_by(fixture["negative_cases"], "case_id")

    pre = case["preconditions"]
    runtime_ver = _parse_version_tuple(pre["runtime_version"])
    require_sig = bool(pre.get("require_signature", False))
    registry = UAD_RUNTIME.PluginRegistry(
        runtime_version=runtime_ver,
        require_signature=require_sig,
    )

    op = case["operation"]
    inp = case["input"]

    with _offline_guard():
        if op == "load_manifest":
            if "negative_case_id" in inp:
                raw_manifest = deepcopy(neg_by_id[inp["negative_case_id"]]["manifest"])
            else:
                raw_manifest = _build_manifest(
                    valid_by_id,
                    inp["base_manifest_id"],
                    inp["overrides"],
                )
            decision = registry.evaluate_load(raw_manifest)
            replayed: dict[str, Any] = {
                "decision": decision.decision,
                "code": decision.code,
                "field": decision.field,
                "registered_plugins": list(registry.list_plugins()),
                "offline_verification": True,
                "live_pass": False,
            }
        elif op == "load_sequence":
            if "manifest_refs" in inp:
                manifests = [deepcopy(valid_by_id[ref]) for ref in inp["manifest_refs"]]
            elif "negative_case_ids" in inp:
                manifests = [deepcopy(neg_by_id[cid]["manifest"]) for cid in inp["negative_case_ids"]]
            else:
                manifests = [
                    _build_manifest(valid_by_id, step["base_manifest_id"], step["overrides"])
                    for step in inp["sequence"]
                ]

            decisions: list[str] = []
            codes: list[str] = []
            fields: list[str] = []
            for raw_manifest in manifests:
                dec = registry.evaluate_load(raw_manifest)
                decisions.append(dec.decision)
                codes.append(dec.code)
                if dec.decision == "DENY" and dec.field is not None:
                    fields.append(dec.field)
            replayed = {
                "decisions": decisions,
                "codes": codes,
                "fields": fields,
                "registered_plugins": list(registry.list_plugins()),
                "offline_verification": True,
                "live_pass": False,
            }
        elif op == "authorize_action":
            pre_id = pre["pre_registered_manifest_id"]
            reg_decision = registry.evaluate_load(deepcopy(valid_by_id[pre_id]))
            assert reg_decision.decision == "ALLOW"
            outcomes: list[str] = []
            codes: list[str] = []
            for action in inp["actions"]:
                try:
                    registry.authorize_action(inp["plugin_id"], action)
                except UAD_RUNTIME.PluginContractError as exc:
                    outcomes.append("DENY")
                    codes.append(exc.code)
                else:
                    outcomes.append("ALLOW")
                    codes.append("ALLOWED")
            replayed = {
                "outcomes": outcomes,
                "codes": codes,
                "offline_verification": True,
                "live_pass": False,
            }
        elif op == "validate_emission":
            pre_id = pre["pre_registered_manifest_id"]
            reg_decision = registry.evaluate_load(deepcopy(valid_by_id[pre_id]))
            assert reg_decision.decision == "ALLOW"
            base_record = deepcopy(inp["synthetic_record"])
            outcomes = []
            codes = []
            for attempt in inp["attempts"]:
                rec = deepcopy(base_record)
                mutation = attempt["mutation"]
                if mutation == "null_raw_value":
                    rec["raw_value"] = None
                elif mutation == "non_null_confidence":
                    rec["catalog_id"] = None
                    rec["match_confidence"] = 0.85
                elif mutation is not None:
                    raise AssertionError(f"Unknown mutation {mutation!r}")
                try:
                    registry.validate_emission(
                        inp["plugin_id"],
                        rec,
                        target_collection=attempt["target_collection"],
                    )
                except UAD_RUNTIME.PluginContractError as exc:
                    outcomes.append("DENY")
                    codes.append(exc.code)
                else:
                    outcomes.append("ALLOW")
                    codes.append("VALIDATED")
            replayed = {
                "outcomes": outcomes,
                "codes": codes,
                "offline_verification": True,
                "live_pass": False,
            }
        else:
            raise AssertionError(f"Unsupported operation {op!r}")

    return {
        "case_id": case["case_id"],
        "classification": case["classification"],
        "operation": op,
        "synthetic_only": bool(fixture["synthetic_only"] and pre["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": deepcopy(pre),
            "payload": deepcopy(inp),
        },
        "expected": deepcopy(case["expected_outcome"]),
        "failure_state": deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Real modules register under unique uad_e03_wp01_t02_st01_* keys without __init__.py."""
    keys = (RUNTIME_SYS_MODULE_KEY, T01_TEST_SYS_MODULE_KEY, T02_SYS_MODULE_KEY)
    assert len(set(keys)) == 3
    for key in keys:
        assert key.startswith("uad_e03_wp01_t02_st01_")
        assert key in sys.modules

    assert sys.modules[RUNTIME_SYS_MODULE_KEY] is UAD_RUNTIME
    assert sys.modules[T01_TEST_SYS_MODULE_KEY] is PARENT_T01_TESTS
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02

    assert Path(UAD_RUNTIME.__file__).resolve() == RUNTIME_INIT_PATH.resolve()
    assert Path(PARENT_T01_TESTS.__file__).resolve() == PARENT_T01_TEST_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for attr in (
        "PYTHON_FLOOR",
        "PYTHON_FLOOR_STR",
        "PluginContractError",
        "PluginRegistry",
        "validate_manifest",
        "guard_manifest_permissions",
        "guard_runtime_action",
        "validate_observation_output",
    ):
        assert hasattr(UAD_RUNTIME, attr), f"missing uad_runtime symbol: {attr}"

    for attr in (
        "EXPECTED_T01_VALID_IDS",
        "EXPECTED_T01_NEGATIVE_IDS",
        "EXPECTED_T02_CASE_IDS",
        "_replay_acceptance_case",
    ):
        assert hasattr(PARENT_T02, attr), f"missing parent T02 symbol: {attr}"


def test_fixture_separates_input_expected_failure_state_and_observed_non_live() -> None:
    """Fixture records input, expected, failure_state, and observed separately with live_pass=False."""
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.plugins.v1"
    assert fixture["work_item"] == "UAD-E03-WP01-T02"
    assert fixture["issue"] == 293
    assert fixture["parent"] == {"id": "UAD-E03-WP01", "issue": 95}
    assert fixture["subtask"] == {"id": "UAD-E03-WP01-T02-ST01", "issue": 328}

    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["python_floor"] == UAD_RUNTIME.PYTHON_FLOOR_STR

    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == ALL_ACCEPTANCE_CASE_IDS
    neg_and_boundary_ids = tuple(
        c["case_id"] for c in cases if c["classification"] in {"negative", "boundary"}
    )
    assert neg_and_boundary_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in cases if c["classification"] == "negative") == NEGATIVE_CASE_IDS
    assert tuple(c["case_id"] for c in cases if c["classification"] == "boundary") == BOUNDARY_CASE_IDS

    for case in cases:
        cid = case["case_id"]
        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["expected_outcome"] is not case["observed_outcome"], cid
        assert case["input"] is not case["expected_outcome"], cid
        assert "live_pass" not in case["expected_outcome"], cid
        assert "offline_verification" not in case["expected_outcome"], cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid


def test_unsupported_platforms_and_permissions_explicitly_not_a_live_pass() -> None:
    """Unsupported source families, adapters, permissions, and live endpoints fail closed."""
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_codes = {
        "undeclared_permission": "UNDECLARED_OR_UNKNOWN_PERMISSION",
        "implicit_enrollment": "IMPLICIT_ENROLLMENT_FORBIDDEN",
        "generic_remote_execution": "REMOTE_EXECUTION_FORBIDDEN",
        "workload_start": "WORKLOAD_START_FORBIDDEN",
        "unsupported_source_family": "UNSUPPORTED_SOURCE_FAMILY",
        "unsupported_adapter_kind": "UNSUPPORTED_ADAPTER_KIND",
        "catalog_direct_write": "FORBIDDEN_TARGET_COLLECTION",
    }
    assert set(expected_codes.keys()) | {"live_endpoint_execution"} == set(unsupported.keys())

    for key, code in expected_codes.items():
        assert unsupported[key]["expected_code"] == code
        assert unsupported[key]["not_a_live_pass"] is True

    live_entry = unsupported["live_endpoint_execution"]
    assert live_entry["status"] == "unsupported_offline_synthetic_only_not_a_live_pass"
    assert live_entry["not_a_live_pass"] is True


# ------------------------------------------------------------------ negative & boundary replay


@pytest.mark.parametrize("case_id", LEGACY_T01_NEGATIVE_CASE_IDS)
def test_replay_legacy_t01_negative_case_against_real_runtime(case_id: str) -> None:
    """Every legacy T01 negative case in plugins.json is denied with zero registered plugins."""
    fixture = _load_fixture()
    case = _index_by(fixture["negative_cases"], "case_id")[case_id]
    with _offline_guard():
        registry = UAD_RUNTIME.PluginRegistry()
        decision = registry.evaluate_load(deepcopy(case["manifest"]))

    assert decision.decision == "DENY"
    assert decision.code == case["expected_code"]
    assert registry.list_plugins() == ()


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_matches_expected_and_observed_separately(
    case_id: str,
) -> None:
    """Every T02/ST01 negative and boundary case replays with separate expected vs observed parity."""
    fixture = _load_fixture()
    case = _index_by(fixture["acceptance_cases"], "case_id")[case_id]

    record = _replay_case_via_runtime(fixture, case)
    with _offline_guard():
        parent_actual = PARENT_T02._replay_acceptance_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]
    failure = record["failure_state"]

    assert failure["not_a_live_pass"] is True
    assert fixture_observed["offline_verification"] is True
    assert fixture_observed["live_pass"] is False
    assert replayed["offline_verification"] is True
    assert replayed["live_pass"] is False

    op = record["operation"]
    if op == "load_manifest":
        assert replayed["decision"] == expected["decision"] == fixture_observed["decision"] == parent_actual["decision"]
        assert replayed["code"] == expected["code"] == fixture_observed["code"] == parent_actual["code"]
        assert replayed["field"] == expected["field"] == fixture_observed["field"] == parent_actual["field"]
        assert (
            replayed["registered_plugins"]
            == expected["registered_plugins"]
            == fixture_observed["registered_plugins"]
            == parent_actual["registered_plugins"]
        )
        assert failure["rejected"] is (replayed["decision"] == "DENY")
        assert failure["error_code"] == replayed["code"]
        assert failure["field"] == replayed["field"]
    elif op == "load_sequence":
        assert replayed["decisions"] == expected["decisions"] == fixture_observed["decisions"] == parent_actual["decisions"]
        assert replayed["codes"] == expected["codes"] == fixture_observed["codes"] == parent_actual["codes"]
        assert (
            replayed["registered_plugins"]
            == expected["registered_plugins"]
            == fixture_observed["registered_plugins"]
            == parent_actual["registered_plugins"]
        )
        if "failure_field" in expected:
            assert replayed["fields"] == [expected["failure_field"]]
            assert parent_actual["fields"] == [expected["failure_field"]]
            assert fixture_observed["failure_field"] == expected["failure_field"]
            assert failure["field"] == expected["failure_field"]
        if "failure_fields" in expected:
            assert replayed["fields"] == expected["failure_fields"]
            assert parent_actual["fields"] == expected["failure_fields"]
            assert fixture_observed["failure_fields"] == expected["failure_fields"]
        assert failure["rejected"] is ("DENY" in replayed["decisions"])
    elif op in ("authorize_action", "validate_emission"):
        assert replayed["outcomes"] == expected["outcomes"] == fixture_observed["outcomes"] == parent_actual["outcomes"]
        assert replayed["codes"] == expected["codes"] == fixture_observed["codes"] == parent_actual["codes"]
        assert failure["rejected"] is ("DENY" in replayed["outcomes"])
    else:
        raise AssertionError(f"Unhandled operation {op!r}")

    # Mutating observed copy must never alter recorded expected outcomes.
    mutated_observed = deepcopy(record["observed"])
    mutated_observed["fixture_observed"]["live_pass"] = True
    mutated_observed["replayed"]["mutated"] = True
    assert record["expected"] == case["expected_outcome"]


# ------------------------------------------------------------------ ST01 targeted requirements


def test_load_valid_mocks_and_reject_undeclared_duplicate_and_version_mismatches() -> None:
    """Explicitly satisfies ST01 testing requirement: load valid mocks, reject undeclared perms, duplicate ID, version mismatch."""
    fixture = _load_fixture()
    cases_by_id = _index_by(fixture["acceptance_cases"], "case_id")

    # 1. Load valid mocks cleanly (PLG-001)
    plg001 = _replay_case_via_runtime(fixture, cases_by_id["PLG-001-LOAD-VALID-PASSIVE-MOCKS"])
    assert plg001["observed"]["replayed"]["decisions"] == ["ALLOW", "ALLOW"]
    assert plg001["observed"]["replayed"]["codes"] == ["LOADED", "LOADED"]
    assert plg001["observed"]["replayed"]["registered_plugins"] == list(VALID_MOCK_IDS)
    assert plg001["failure_state"]["rejected"] is False
    assert plg001["live_pass"] is False

    # 2. Reject undeclared permissions (PLG-002 + all forbidden permission aliases)
    plg002 = _replay_case_via_runtime(fixture, cases_by_id["PLG-002-REJECT-UNDECLARED-PERMISSION"])
    assert plg002["observed"]["replayed"]["decision"] == "DENY"
    assert plg002["observed"]["replayed"]["code"] == "UNDECLARED_OR_UNKNOWN_PERMISSION"
    assert plg002["observed"]["replayed"]["field"] == "permissions.allowed"
    assert plg002["observed"]["replayed"]["registered_plugins"] == []

    base_boinc = deepcopy(fixture["valid_manifests"][0])
    for forbidden_perm, (expected_code, _) in UAD_RUNTIME.FORBIDDEN_PERMISSIONS.items():
        probe = deepcopy(base_boinc)
        probe["plugin_id"] = f"probe-{forbidden_perm.replace('_', '-')}"
        probe["permissions"]["allowed"] = ["local_rpc_read", forbidden_perm]
        dec = UAD_RUNTIME.PluginRegistry().evaluate_load(probe)
        assert dec.decision == "DENY", forbidden_perm
        assert dec.code == expected_code, forbidden_perm
        assert dec.field == "permissions.allowed", forbidden_perm

    # 3. Reject duplicate plugin ID (PLG-003) while keeping first valid mock intact
    plg003 = _replay_case_via_runtime(fixture, cases_by_id["PLG-003-REJECT-DUPLICATE-PLUGIN-ID"])
    assert plg003["observed"]["replayed"]["decisions"] == ["ALLOW", "DENY"]
    assert plg003["observed"]["replayed"]["codes"] == ["LOADED", "DUPLICATE_PLUGIN_ID"]
    assert plg003["observed"]["replayed"]["fields"] == ["plugin_id"]
    assert plg003["observed"]["replayed"]["registered_plugins"] == ["boinc-passive-mock"]

    # 4. Reject contract_version, min_runtime_version, max_runtime_version, and inverted range
    plg004 = _replay_case_via_runtime(fixture, cases_by_id["PLG-004-REJECT-CONTRACT-VERSION-MISMATCH"])
    assert plg004["observed"]["replayed"]["code"] == "UNSUPPORTED_CONTRACT_VERSION"
    assert plg004["observed"]["replayed"]["field"] == "contract_version"

    plg005 = _replay_case_via_runtime(fixture, cases_by_id["PLG-005-REJECT-MIN-RUNTIME-VERSION-MISMATCH"])
    assert plg005["observed"]["replayed"]["code"] == "MIN_RUNTIME_VERSION_MISMATCH"
    assert plg005["observed"]["replayed"]["field"] == "min_runtime_version"

    major_mismatch = deepcopy(base_boinc)
    major_mismatch["min_runtime_version"] = "2.0.0"
    dec_major = UAD_RUNTIME.PluginRegistry(runtime_version=(1, 0, 0)).evaluate_load(major_mismatch)
    assert dec_major.decision == "DENY"
    assert dec_major.code == "MIN_RUNTIME_VERSION_MISMATCH"

    plg006 = _replay_case_via_runtime(fixture, cases_by_id["PLG-006-REJECT-MAX-RUNTIME-VERSION-MISMATCH"])
    assert plg006["observed"]["replayed"]["code"] == "MAX_RUNTIME_VERSION_MISMATCH"
    assert plg006["observed"]["replayed"]["field"] == "max_runtime_version"

    plg007 = _replay_case_via_runtime(
        fixture, cases_by_id["PLG-007-BOUNDARY-VERSION-RANGE-INCLUSIVE-VS-INVERTED"]
    )
    assert plg007["observed"]["replayed"]["decisions"] == ["ALLOW", "DENY"]
    assert plg007["observed"]["replayed"]["codes"] == ["LOADED", "INVALID_VERSION_RANGE"]
    assert plg007["observed"]["replayed"]["registered_plugins"] == ["boinc-exact-max-boundary"]


def test_isolation_signature_action_guard_and_three_collection_boundaries() -> None:
    """Verify signature, resource ceilings, action guard, and three-collection output boundaries."""
    fixture = _load_fixture()
    cases_by_id = _index_by(fixture["acceptance_cases"], "case_id")
    base_boinc = deepcopy(fixture["valid_manifests"][0])

    # Signature required + resource budget ceiling (PLG-010)
    plg010 = _replay_case_via_runtime(
        fixture, cases_by_id["PLG-010-BOUNDARY-SIGNATURE-REQUIRED-AND-RESOURCE-CEILING"]
    )
    assert plg010["observed"]["replayed"]["decisions"] == ["ALLOW", "DENY", "DENY"]
    assert plg010["observed"]["replayed"]["codes"] == [
        "LOADED",
        "SIGNATURE_REQUIRED",
        "BUDGET_OUT_OF_BOUNDS",
    ]
    assert plg010["observed"]["replayed"]["registered_plugins"] == ["boinc-ceiling-boundary-mock"]

    # Additional resource ceiling & isolation boundary checks
    for budget_key, over_val in (
        ("max_memory_mb", 513),
        ("max_execution_seconds", 121),
        ("max_payload_bytes", 10 * 1024 * 1024 + 1),
        ("max_payload_bytes", 1023),
    ):
        probe = deepcopy(base_boinc)
        probe["isolation"]["resource_budget"][budget_key] = over_val
        dec = UAD_RUNTIME.PluginRegistry().evaluate_load(probe)
        assert dec.decision == "DENY", (budget_key, over_val)
        assert dec.code == "BUDGET_OUT_OF_BOUNDS", (budget_key, over_val)

    for iso_field, bad_val, expected_code in (
        ("process_isolation", "none", "UNSAFE_PROCESS_ISOLATION"),
        ("network_egress", "unrestricted", "UNSAFE_NETWORK_EGRESS"),
        ("filesystem_access", "read_write", "UNSAFE_FILESYSTEM_ACCESS"),
    ):
        probe = deepcopy(base_boinc)
        probe["isolation"][iso_field] = bad_val
        dec = UAD_RUNTIME.PluginRegistry().evaluate_load(probe)
        assert dec.decision == "DENY"
        assert dec.code == expected_code

    # Action guard (PLG-011)
    plg011 = _replay_case_via_runtime(
        fixture, cases_by_id["PLG-011-RUNTIME-ACTION-GUARD-DECLARED-VS-UNDECLARED"]
    )
    assert plg011["observed"]["replayed"]["outcomes"] == ["ALLOW", "DENY", "DENY", "DENY"]
    assert plg011["observed"]["replayed"]["codes"] == [
        "ALLOWED",
        "MISSING_DECLARED_PERMISSION",
        "FORBIDDEN_RUNTIME_ACTION",
        "UNLISTED_RUNTIME_ACTION",
    ]

    # Output three-collection and raw lineage boundary (PLG-012)
    plg012 = _replay_case_via_runtime(
        fixture, cases_by_id["PLG-012-OUTPUT-THREE-COLLECTIONS-AND-LINEAGE-BOUNDARY"]
    )
    assert plg012["observed"]["replayed"]["outcomes"] == ["ALLOW", "DENY", "DENY", "DENY", "DENY"]
    assert plg012["observed"]["replayed"]["codes"] == [
        "VALIDATED",
        "COLLECTION_BOUNDARY_VIOLATION",
        "COLLECTION_BOUNDARY_VIOLATION",
        "MISSING_RAW_EVIDENCE",
        "UNMATCHED_CONFIDENCE_NON_NULL",
    ]

    # Direct call to validate_observation_output when manifest target_collections is bypassed
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    record = cases_by_id["PLG-012-OUTPUT-THREE-COLLECTIONS-AND-LINEAGE-BOUNDARY"]["input"][
        "synthetic_record"
    ]
    assert set(obs_schema["required"]) <= set(record.keys())
    manifest = UAD_RUNTIME.validate_manifest(base_boinc)
    bypass_manifest = UAD_RUNTIME.PluginManifest(
        **{**manifest.__dict__, "target_collections": ("hardware_catalog",)}
    )
    with pytest.raises(UAD_RUNTIME.OutputValidationError) as exc_info:
        UAD_RUNTIME.validate_observation_output(
            bypass_manifest, deepcopy(record), target_collection="hardware_catalog"
        )
    assert exc_info.value.code == "CATALOG_CONTAMINATION_BLOCKED"


def test_deterministic_replay_fixture_immutability_and_t01_suite_pass() -> None:
    """Replay is deterministic, preserves the fixture untouched, and runs T01 unit tests offline."""
    fixture = _load_fixture()
    snapshot = deepcopy(fixture)

    first = [
        _replay_case_via_runtime(fixture, case)
        for case in fixture["acceptance_cases"]
        if case["classification"] in {"negative", "boundary"}
    ]
    second = [
        _replay_case_via_runtime(fixture, case)
        for case in fixture["acceptance_cases"]
        if case["classification"] in {"negative", "boundary"}
    ]
    assert first == second
    assert fixture == snapshot

    with _offline_guard():
        assert DOC_PATH.is_file()
        assert THREE_COLLECTIONS_PATH.is_file()
        st01_text = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
        for phrase in (
            "negative or boundary case",
            "unsupported platforms or permissions",
            "not a live pass",
            "undeclared permissions",
            "duplicate id",
            "version mismatch",
        ):
            assert phrase in st01_text, phrase

        loader = PARENT_T01_TESTS.unittest.defaultTestLoader
        suite = loader.loadTestsFromTestCase(PARENT_T01_TESTS.CollectorPluginArchitectureTests)
        result = PARENT_T01_TESTS.unittest.TestResult()
        suite.run(result)
        assert result.wasSuccessful(), (result.errors, result.failures)
        assert result.testsRun > 0


def test_no_network_imports_or_local_home_paths_in_this_test_file() -> None:
    """Contract test and fixture remain stdlib-only offline with zero local machine paths."""
    test_text = Path(__file__).read_text(encoding="utf-8")
    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
    home_path_re = re.compile(
        r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
    )
    assert not home_path_re.search(test_text)
    assert not home_path_re.search(fixture_text)
