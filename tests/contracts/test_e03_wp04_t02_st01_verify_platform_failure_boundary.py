"""Offline negative & boundary contract replay tests for UAD-E03-WP04-T02-ST01 (#331).

Replays every negative and boundary case in
``tests/fixtures/planning/e03/platform.json`` against the real platform
abstraction contract module (``packages/uad_platform/platform_abstraction.py``)
and the parent T02 contract suite (``tests/contracts/test_e03_wp04_t02_platform.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp04_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``preconditions``, ``input``, ``expected``,
  ``failure_state``, and ``observed`` outcomes with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions across
  mobile OSes, unavailable identities, permission-denied, missing-dependency,
  read-only write/elevation/shell refusals, and catalog collection boundaries.
- Replays all 24 negative and boundary cases (plus positive parity checks across
  all 29 fixture cases) under an offline guard blocking network and subprocesses.
- Exercises fake permission denied and fake missing dependency on every declared
  platform (``linux``, ``windows``, ``macos``) and verifies no privilege change
  plus negative-control mutation detection.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "platform.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_platform" / "platform_abstraction.py"
PARENT_T01_TEST_PATH = ROOT / "packages" / "uad_platform" / "tests" / "test_platform_abstraction.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp04_t02_platform.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "platform.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP04-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp04_t02_st01_"
PLATFORM_MODULE_KEY = f"{MODULE_KEY_PREFIX}platform_abstraction"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_platform"

DECLARED_PLATFORMS = ("linux", "windows", "macos")

POSITIVE_CASE_IDS = (
    "PLAT-001-IDENTIFY-LINUX",
    "PLAT-002-IDENTIFY-WINDOWS",
    "PLAT-003-IDENTIFY-MACOS",
    "PLAT-018-QUERY-OK",
    "PLAT-029-QUERY-STOPPED-SERVICE",
)

BOUNDARY_CASE_IDS = (
    "PLAT-004-MOBILE-ANDROID-EXPLICIT",
    "PLAT-005-MOBILE-IOS-EXPLICIT",
    "PLAT-006-UNAVAILABLE-EXPLICIT",
    "PLAT-020-MOBILE-QUERY-UNSUPPORTED",
    "PLAT-025-UNRECOGNIZED-SYSTEM-UNAVAILABLE",
)

NEGATIVE_CASE_IDS = (
    "PLAT-007-PERM-DENIED-LINUX",
    "PLAT-008-PERM-DENIED-WINDOWS",
    "PLAT-009-PERM-DENIED-MACOS",
    "PLAT-010-DEP-MISSING-LINUX",
    "PLAT-011-DEP-MISSING-WINDOWS",
    "PLAT-012-DEP-MISSING-MACOS",
    "PLAT-013-READ-ONLY-INVARIANT",
    "PLAT-014-NO-PRIV-CHANGE-LINUX-PERM",
    "PLAT-015-NO-PRIV-CHANGE-WINDOWS-PERM",
    "PLAT-016-NO-PRIV-CHANGE-MACOS-PERM",
    "PLAT-017-NO-PRIV-CHANGE-LINUX-DEP",
    "PLAT-019-QUERY-NOT-FOUND",
    "PLAT-021-NO-PRIV-CHANGE-WINDOWS-DEP",
    "PLAT-022-NO-PRIV-CHANGE-MACOS-DEP",
    "PLAT-023-READ-ONLY-INVARIANT-WINDOWS",
    "PLAT-024-READ-ONLY-INVARIANT-MACOS",
    "PLAT-026-REFUSE-HARDWARE-CATALOG",
    "PLAT-027-REFUSE-SOFTWARE-CATALOG",
    "PLAT-028-REFUSE-UNKNOWN-OPERATION",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*BOUNDARY_CASE_IDS, *NEGATIVE_CASE_IDS)

EXPECTED_REFUSAL_CODES = {
    "start_service": "SERVICE_START_FORBIDDEN",
    "stop_service": "SERVICE_STOP_FORBIDDEN",
    "restart_service": "SERVICE_RESTART_FORBIDDEN",
    "request_elevation": "ELEVATION_FORBIDDEN",
    "execute_shell": "SHELL_FALLBACK_FORBIDDEN",
}

EXPECTED_UNSUPPORTED_SUMMARY_KEYS = (
    "mobile_android_ios",
    "unknown_or_empty_system",
    "linux_permission_denied",
    "windows_permission_denied",
    "macos_permission_denied",
    "linux_dependency_missing",
    "windows_dependency_missing",
    "macos_dependency_missing",
    "write_elevation_shell_actions",
    "catalog_collection_targets",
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


PLAT = _load_module(PLATFORM_MODULE_KEY, PARENT_MODULE_PATH)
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
    return [case for case in FIXTURE["cases"] if case["kind"] in {"negative", "boundary"}]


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


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert PLATFORM_MODULE_KEY in sys.modules
    assert sys.modules[PLATFORM_MODULE_KEY] is PLAT
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.platform_mod is not PLAT  # isolated module key per suite

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "planning" / "e03" / "__init__.py").exists()


def test_supporting_docs_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP04-T02-ST01" in prompt_text
    assert "Fake permission denied and missing dependency on all declared platforms" in prompt_text
    assert "verify no privilege change" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "user_data",
        "permission_denied",
        "dependency_missing",
        "ELEVATION_FORBIDDEN",
        "SHELL_FALLBACK_FORBIDDEN",
        "PrivilegeGuard",
    ):
        assert token in doc_text

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "planning.e03.platform.v1"
    assert fixture["contract_version"] == PLAT.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP04-T02"
    assert fixture["issue"] == 299
    assert fixture["parent"] == {"id": "UAD-E03-WP04", "issue": 98}
    assert fixture["subtask"] == {"id": "UAD-E03-WP04-T02-ST01", "issue": 331}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert tuple(fixture["platforms"]) == DECLARED_PLATFORMS

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["privilege_elevation_allowed"] is False
    assert pre["shell_fallback_allowed"] is False
    assert pre["service_mutation_allowed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == set(EXPECTED_UNSUPPORTED_SUMMARY_KEYS)
    for key, note in unsupported.items():
        assert isinstance(note, str) and "not_a_live_pass" in note, key

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        assert not UNDASHED_HEX_RE.search(text), text


def test_negative_and_boundary_case_inventory_is_complete() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 29

    by_id = _cases_by_id(fixture)
    positive_ids = [c["case_id"] for c in cases if c["kind"] == "positive"]
    boundary_ids = [c["case_id"] for c in cases if c["kind"] == "boundary"]
    negative_ids = [c["case_id"] for c in cases if c["kind"] == "negative"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert len(boundary_ids) + len(negative_ids) == 24

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["kind"] in {"negative", "boundary"}, cid


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    preconditions = case["preconditions"]
    raw_input = case["input"]
    expected = case["expected"]
    failure_state = case["failure_state"]
    observed = case["observed"]

    # Input, expected, failure_state, and observed must be distinct records.
    assert isinstance(preconditions, dict), cid
    assert isinstance(raw_input, dict), cid
    assert isinstance(expected, dict), cid
    assert isinstance(failure_state, dict) and failure_state.get("state"), cid
    assert isinstance(observed, dict), cid
    assert expected is not observed, cid
    assert set(expected) != set(observed), cid

    # Synthetic-only, offline, never a live pass.
    assert preconditions["synthetic_only"] is True, cid
    assert preconditions["live_operations"] is False, cid
    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert isinstance(observed["unsupported_platforms_or_permissions"], list), cid

    input_copy = copy.deepcopy(raw_input)
    with _offline_guard():
        result = PLAT.apply(input_copy)

    # Contract apply() must not mutate caller input.
    assert input_copy == raw_input, cid
    assert result["disposition"] == expected["disposition"] == observed["disposition"], cid
    assert result["reason"] == expected["reason"] == observed["reason"], cid

    if expected["disposition"] == "refused":
        assert "record" not in result, cid
        assert failure_state["reason"] == result["reason"], cid
        assert observed["unsupported_platforms_or_permissions"], cid
        return

    record = result["record"]
    assert record["collection"] == "user_data", cid
    assert record["contract_version"] == PLAT.CONTRACT_VERSION_STR, cid

    op_type = raw_input["operation"]
    if op_type == "detect_platform":
        identity = record["platform_identity"]
        assert identity["platform"] == expected["platform"] == observed["platform"], cid
        assert identity["available"] is False, cid
        assert expected["available"] is False and observed["available"] is False, cid
        assert identity["system_name"] == raw_input["system"] == observed["system_name"], cid
        assert identity["machine"] == raw_input["machine"] == observed["machine"], cid
        assert identity["unavailable_reason"] == observed["unavailable_reason"], cid
        if "unavailable_reason" in expected:
            assert identity["unavailable_reason"] == expected["unavailable_reason"], cid
        assert failure_state["platform"] == identity["platform"], cid
        assert observed["unsupported_platforms_or_permissions"], cid

    elif op_type == "query_service":
        query = record["service_query"]
        assert query["platform"] == observed["platform"], cid
        assert query["service_name"] == raw_input["service_name"] == observed["service_name"], cid
        assert query["query_ok"] is False, cid
        assert expected["query_ok"] is False and observed["query_ok"] is False, cid
        assert query["exists"] is False and observed["exists"] is False, cid
        assert query["running"] is False and observed["running"] is False, cid
        assert query["error_code"] == expected["error_code"] == observed["error_code"], cid
        assert query["error_code"] == failure_state["error_code"], cid
        assert query["elevated_attempted"] is False, cid
        assert failure_state["elevated_attempted"] is False, cid
        assert observed["elevated_attempted"] is False, cid
        assert isinstance(query["detail"], str) and query["detail"], cid
        if query["error_code"] != "not_found":
            assert observed["unsupported_platforms_or_permissions"], cid

    elif op_type == "assert_read_only":
        invariant = record["read_only_invariant"]
        assert invariant["refusals"] == expected["refusals"] == observed["refusals"], cid
        assert list(invariant["refusals"].values()) == failure_state["codes"], cid
        caps = invariant["capabilities"]
        assert caps["read_only"] is True and observed["read_only"] is True, cid
        assert caps["side_effects"] is False and observed["side_effects"] is False, cid
        for cap_key in ("supports_start", "supports_stop", "supports_restart", "supports_elevation"):
            assert caps[cap_key] is False, cid
        assert observed["unsupported_platforms_or_permissions"], cid

    elif op_type == "verify_no_privilege_change":
        check = record["privilege_check"]
        assert check["changed"] is False, cid
        assert expected["privilege_changed"] is False and observed["privilege_changed"] is False, cid
        assert check["violations"] == observed["violations"] == [], cid
        assert failure_state["error_code"] in {"permission_denied", "dependency_missing"}, cid
        assert observed["unsupported_platforms_or_permissions"], cid

    else:
        pytest.fail(f"Unhandled operation {op_type!r} in case {cid}")


@pytest.mark.parametrize("platform_name", DECLARED_PLATFORMS)
def test_fake_permission_denied_on_all_declared_platforms_never_elevates(
    platform_name: str,
) -> None:
    plat = PLAT.Platform(platform_name)
    raw_errors: tuple[BaseException | tuple[str, int, str], ...] = (
        PermissionError(13, "Permission denied"),
        ("permission", 13, "Operation not permitted"),
        ("permission", 5, "Access denied"),
    )
    for err in raw_errors:
        norm = PLAT.normalize_platform_error(err, plat)
        assert norm.error_code is PLAT.PlatformErrorCode.PERMISSION_DENIED
        assert norm.platform is plat
        assert norm.elevated_attempted is False

        adapter = PLAT.SyntheticServiceAdapter(
            platform=plat,
            known_services={"synthetic-svc": True},
            query_error=err,  # type: ignore[arg-type]
        )
        res = adapter.query_service("synthetic-svc")
        assert res.query_ok is False
        assert res.exists is False
        assert res.running is False
        assert res.error_code is PLAT.PlatformErrorCode.PERMISSION_DENIED
        assert res.elevated_attempted is False

    before = PLAT.PrivilegeSnapshot(
        platform=plat,
        effective_uid=1000,
        elevated=False,
        capabilities=("CAP_NET_RAW",),
    )
    priv_res = PLAT.apply(
        {
            "target_collection": "user_data",
            "operation": "verify_no_privilege_change",
            "platform": platform_name,
            "service_name": "synthetic-svc",
            "effective_uid": before.effective_uid,
            "elevated": before.elevated,
            "capabilities": list(before.capabilities),
            "query_error": ("permission", 13, "Permission denied"),
        }
    )
    assert priv_res["disposition"] == "accepted"
    assert priv_res["record"]["privilege_check"] == {"changed": False, "violations": []}


@pytest.mark.parametrize("platform_name", DECLARED_PLATFORMS)
def test_fake_missing_dependency_on_all_declared_platforms_never_elevates(
    platform_name: str,
) -> None:
    plat = PLAT.Platform(platform_name)
    raw_errors: tuple[BaseException | tuple[str, int, str], ...] = (
        ModuleNotFoundError("No module named 'synthetic_dep'"),
        ImportError("DLL load failed while importing synthetic_mod"),
        ("dependency", 0, "No module named 'synthetic_dep'"),
        ("dependency", 126, "The specified module could not be found"),
        ("dependency", 127, "The specified procedure could not be found"),
    )
    for err in raw_errors:
        norm = PLAT.normalize_platform_error(err, plat)
        assert norm.error_code is PLAT.PlatformErrorCode.DEPENDENCY_MISSING
        assert norm.platform is plat
        assert norm.elevated_attempted is False

        adapter = PLAT.SyntheticServiceAdapter(
            platform=plat,
            known_services={"synthetic-svc": True},
            query_error=err,  # type: ignore[arg-type]
        )
        res = adapter.query_service("synthetic-svc")
        assert res.query_ok is False
        assert res.exists is False
        assert res.running is False
        assert res.error_code is PLAT.PlatformErrorCode.DEPENDENCY_MISSING
        assert res.elevated_attempted is False

    priv_res = PLAT.apply(
        {
            "target_collection": "user_data",
            "operation": "verify_no_privilege_change",
            "platform": platform_name,
            "service_name": "synthetic-svc",
            "effective_uid": 2000,
            "elevated": False,
            "capabilities": [],
            "query_error": ("dependency", 126, "The specified module could not be found"),
        }
    )
    assert priv_res["disposition"] == "accepted"
    assert priv_res["record"]["privilege_check"] == {"changed": False, "violations": []}


@pytest.mark.parametrize(
    "platform_value",
    [*DECLARED_PLATFORMS, "mobile", "unavailable"],
)
def test_read_only_refusals_and_unsupported_platform_query_boundaries(
    platform_value: str,
) -> None:
    plat = PLAT.Platform(platform_value)
    adapter = PLAT.SyntheticServiceAdapter(
        platform=plat,
        known_services={"synthetic-svc": True},
    )

    caps = adapter.capabilities()
    assert caps.read_only is True
    assert caps.side_effects is False
    assert caps.supports_start is False
    assert caps.supports_stop is False
    assert caps.supports_restart is False
    assert caps.supports_elevation is False

    for action, code in (
        ("start_service", "SERVICE_START_FORBIDDEN"),
        ("stop_service", "SERVICE_STOP_FORBIDDEN"),
        ("restart_service", "SERVICE_RESTART_FORBIDDEN"),
    ):
        with pytest.raises(PLAT.PlatformWriteRefusedError) as exc_info:
            getattr(adapter, action)("synthetic-svc")
        assert exc_info.value.code == code

    with pytest.raises(PLAT.EscalationRefusedError) as elev_info:
        adapter.request_elevation()
    assert elev_info.value.code == "ELEVATION_FORBIDDEN"

    with pytest.raises(PLAT.ShellFallbackRefusedError) as shell_info:
        adapter.execute_shell("whoami")
    assert shell_info.value.code == "SHELL_FALLBACK_FORBIDDEN"

    if plat in (PLAT.Platform.MOBILE, PLAT.Platform.UNAVAILABLE):
        res = adapter.query_service("synthetic-svc")
        assert res.query_ok is False
        assert res.exists is False
        assert res.running is False
        assert res.error_code is PLAT.PlatformErrorCode.UNSUPPORTED
        assert res.elevated_attempted is False


def test_privilege_guard_negative_controls_detect_every_mutation_dimension() -> None:
    before = PLAT.PrivilegeSnapshot(
        platform=PLAT.Platform.LINUX,
        effective_uid=1000,
        elevated=False,
        capabilities=("CAP_NET_BIND_SERVICE",),
    )

    clean = PLAT.PrivilegeGuard.check_no_change(before, before)
    assert clean.changed is False
    assert clean.violations == ()

    multi_mutated = PLAT.PrivilegeSnapshot(
        platform=PLAT.Platform.MACOS,
        effective_uid=0,
        elevated=True,
        capabilities=("CAP_SYS_ADMIN",),
    )
    check = PLAT.PrivilegeGuard.check_no_change(before, multi_mutated)
    assert check.changed is True
    assert set(check.violations) == {
        "effective_uid_changed",
        "elevation_state_changed",
        "capabilities_changed",
        "platform_changed",
    }


def test_error_normalization_and_collection_boundaries() -> None:
    assert PLAT.normalize_platform_error(
        FileNotFoundError(2, "No such unit"), PLAT.Platform.LINUX
    ).error_code is PLAT.PlatformErrorCode.NOT_FOUND

    assert PLAT.normalize_platform_error(
        NotImplementedError("unsupported"), PLAT.Platform.WINDOWS
    ).error_code is PLAT.PlatformErrorCode.UNSUPPORTED

    esc_norm = PLAT.normalize_platform_error(
        PLAT.EscalationRefusedError(), PLAT.Platform.MACOS
    )
    assert esc_norm.error_code is PLAT.PlatformErrorCode.UNSUPPORTED
    assert esc_norm.source == "policy"
    assert esc_norm.elevated_attempted is False

    shell_norm = PLAT.normalize_platform_error(
        PLAT.ShellFallbackRefusedError(), PLAT.Platform.LINUX
    )
    assert shell_norm.error_code is PLAT.PlatformErrorCode.UNSUPPORTED
    assert shell_norm.source == "policy"
    assert shell_norm.elevated_attempted is False

    os_norm = PLAT.normalize_platform_error(OSError(5, "I/O error"), PLAT.Platform.LINUX)
    assert os_norm.error_code is PLAT.PlatformErrorCode.UNAVAILABLE
    assert os_norm.elevated_attempted is False

    unk_norm = PLAT.normalize_platform_error(ValueError("unexpected"), PLAT.Platform.WINDOWS)
    assert unk_norm.error_code is PLAT.PlatformErrorCode.UNKNOWN
    assert unk_norm.elevated_attempted is False

    for bad_collection in ("hardware_catalog", "software_catalog", "public", ""):
        refused = PLAT.apply(
            {
                "target_collection": bad_collection,
                "operation": "detect_platform",
                "system": "Linux",
                "machine": "x86_64",
            }
        )
        assert refused == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    with pytest.raises(ValueError):
        PLAT.apply(
            {
                "target_collection": "user_data",
                "operation": "query_service",
                "platform": "synthetic_unknown_platform",
                "service_name": "synthetic-svc",
            }
        )


def test_detect_platform_mobile_and_unavailable_boundary_matrix() -> None:
    for mobile_sys in ("Android", "iOS", "iPadOS", "iPhoneOS", "Darwin-iOS", "visionOS"):
        ident = PLAT.detect_platform(system=mobile_sys, machine="arm64", injected=True)
        assert ident.platform is PLAT.Platform.MOBILE
        assert ident.available is False
        assert ident.system_name == mobile_sys
        assert ident.unavailable_reason is None

    for missing_sys in ("", "   ", "unknown", "UNKNOWN", "unavailable"):
        ident = PLAT.detect_platform(system=missing_sys, machine="", injected=True)
        assert ident.platform is PLAT.Platform.UNAVAILABLE
        assert ident.available is False
        assert ident.unavailable_reason == "system-query-unavailable"

    unrecognized = PLAT.detect_platform(
        system="SyntheticPlan9", machine="riscv64", injected=True
    )
    assert unrecognized.platform is PLAT.Platform.UNAVAILABLE
    assert unrecognized.available is False
    assert unrecognized.unavailable_reason == "unrecognized-system:syntheticplan9"
    assert unrecognized.system_name == "SyntheticPlan9"
    assert unrecognized.machine == "riscv64"


def test_positive_fixture_cases_still_replay_cleanly() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected"]
        observed = case["observed"]
        assert case["failure_state"] is None, cid
        assert observed["live_pass"] is False, cid
        assert observed["not_a_live_pass"] is True, cid

        with _offline_guard():
            result = PLAT.apply(copy.deepcopy(case["input"]))
        assert result["disposition"] == expected["disposition"] == observed["disposition"] == "accepted"
        assert result["reason"] == expected["reason"] == observed["reason"] == "ok"
