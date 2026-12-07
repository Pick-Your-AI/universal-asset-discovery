"""Offline contract tests for UAD-E03-WP04-T02 (#299) and UAD-E03-WP04-T02-ST01 (#331).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/platform.json` against the platform abstraction
contract (`packages/uad_platform/platform_abstraction.py` and
`docs/planning/e03/platform.md`):
- Preserves all T01 top-level keys and all 20 T01 baseline cases (`PLAT-001`..`PLAT-020`)
- Verifies separate input/preconditions, expected outcome, failure state, and
  observed outcome blocks (`live_pass=False`, `not_a_live_pass=True`)
- Replays every positive, negative, and boundary case through
  `platform_abstraction.apply()` and confirms parity with expected and observed
- Verifies OS identity normalization across Linux, Windows, and macOS with
  explicit mobile and unavailable reporting (raw system string preserved)
- Verifies fake permission-denied and fake missing-dependency error
  normalization on all declared platforms (`linux`, `windows`, `macos`) with
  `elevated_attempted=False`
- Verifies read-only adapter invariants (`SERVICE_START_FORBIDDEN`,
  `SERVICE_STOP_FORBIDDEN`, `SERVICE_RESTART_FORBIDDEN`, `ELEVATION_FORBIDDEN`,
  `SHELL_FALLBACK_FORBIDDEN`) across all declared platforms
- Verifies no privilege change across permission-denied and missing-dependency
  failures on all declared platforms plus negative-control mutation detection
- Verifies three-collection isolation (`user_data` only; `hardware_catalog` and
  `software_catalog` refused) and synthetic-only / zero-credential hygiene

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "platform.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_platform" / "platform_abstraction.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_platform" / "tests" / "test_platform_abstraction.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "platform.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_BASELINE_CASE_IDS = (
    "PLAT-001-IDENTIFY-LINUX",
    "PLAT-002-IDENTIFY-WINDOWS",
    "PLAT-003-IDENTIFY-MACOS",
    "PLAT-004-MOBILE-ANDROID-EXPLICIT",
    "PLAT-005-MOBILE-IOS-EXPLICIT",
    "PLAT-006-UNAVAILABLE-EXPLICIT",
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
    "PLAT-018-QUERY-OK",
    "PLAT-019-QUERY-NOT-FOUND",
    "PLAT-020-MOBILE-QUERY-UNSUPPORTED",
)

EXPECTED_REFUSAL_CODES = {
    "start_service": "SERVICE_START_FORBIDDEN",
    "stop_service": "SERVICE_STOP_FORBIDDEN",
    "restart_service": "SERVICE_RESTART_FORBIDDEN",
    "request_elevation": "ELEVATION_FORBIDDEN",
    "execute_shell": "SHELL_FALLBACK_FORBIDDEN",
}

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


def _load_parent_module() -> Any:
    """Load the parent T01 platform_abstraction module with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp04_t01_platform_abstraction"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


platform_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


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


def test_supporting_artifacts_exist_and_align() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    planning_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    assert "user_data" in planning_text
    assert "permission_denied" in planning_text
    assert "dependency_missing" in planning_text
    assert "ELEVATION_FORBIDDEN" in planning_text

    three_collections_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections_text


def test_fixture_preserves_t01_header_and_adds_t02_st01_metadata() -> None:
    fixture = _load_fixture()

    # T01 header keys preserved identically
    assert fixture["contract_version"] == platform_mod.CONTRACT_VERSION_STR
    assert fixture["package"] == "uad_platform"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["operations"] == [
        "detect_platform",
        "query_service",
        "assert_read_only",
        "verify_no_privilege_change",
    ]
    assert fixture["platforms"] == ["linux", "windows", "macos"]
    assert set(fixture["error_classes"]) == {
        "permission_denied",
        "dependency_missing",
        "not_found",
        "unsupported",
        "unavailable",
    }

    # T02 + ST01 metadata
    assert fixture["fixture_id"] == "planning.e03.platform.v1"
    assert fixture["work_item"] == "UAD-E03-WP04-T02"
    assert fixture["issue"] == 299
    assert fixture["parent"] == {"id": "UAD-E03-WP04", "issue": 98}
    assert fixture["subtask"] == {"id": "UAD-E03-WP04-T02-ST01", "issue": 331}
    assert fixture["synthetic"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    preconditions = fixture["preconditions"]
    assert preconditions["synthetic_only"] is True
    assert preconditions["live_operations_allowed"] is False
    assert preconditions["live_pass"] is False
    assert preconditions["network_access"] == "disabled"
    assert preconditions["privilege_elevation_allowed"] is False
    assert preconditions["shell_fallback_allowed"] is False
    assert preconditions["service_mutation_allowed"] is False
    assert preconditions["separate_compute_opt_in_required"] is True
    assert preconditions["compute_opt_in_granted"] is False

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["source_payload_lineage_preserved"] is True
    assert constraints["unverified_fields_explicit"] is True
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False


def test_fixture_synthetic_hygiene_no_credentials_or_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")

    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, f"forbidden secret marker found: {pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    forbidden_found = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not forbidden_found, f"forbidden credential/telemetry keys: {sorted(forbidden_found)}"

    for text in strings:
        assert not UNDASHED_HEX_RE.search(text), f"suspicious unredacted hex value: {text}"


def test_fixture_preserves_t01_cases_and_records_separate_sections() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id found"

    for baseline_id in T01_BASELINE_CASE_IDS:
        assert baseline_id in case_ids, f"missing T01 baseline case {baseline_id}"

    kinds = {case["kind"] for case in cases}
    assert kinds == {"positive", "negative", "boundary"}

    for case in cases:
        case_id = case["case_id"]
        assert isinstance(case["description"], str) and case["description"]
        assert isinstance(case["preconditions"], dict), case_id
        assert case["preconditions"].get("synthetic_only") is True, case_id
        assert case["preconditions"].get("live_operations") is False, case_id
        assert isinstance(case["input"], dict), case_id
        assert isinstance(case["expected"], dict), case_id
        assert "failure_state" in case, case_id
        if case["kind"] == "positive":
            assert case["failure_state"] is None, case_id
        else:
            assert isinstance(case["failure_state"], dict), case_id

        observed = case["observed"]
        assert isinstance(observed, dict), case_id
        assert observed["live_pass"] is False, case_id
        assert observed["not_a_live_pass"] is True, case_id
        assert isinstance(observed["unsupported_platforms_or_permissions"], list), case_id


def test_replay_all_fixture_cases_against_contract_and_observed() -> None:
    fixture = _load_fixture()

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        observed = case["observed"]
        result = platform_mod.apply(case["input"])

        assert result["disposition"] == expected["disposition"] == observed["disposition"], case_id
        assert result["reason"] == expected["reason"] == observed["reason"], case_id

        if expected["disposition"] == "refused":
            assert "record" not in result, case_id
            continue

        record = result["record"]
        assert record["collection"] == "user_data", case_id
        assert record["contract_version"] == platform_mod.CONTRACT_VERSION_STR, case_id

        if "platform_identity" in record:
            identity = record["platform_identity"]
            assert identity["platform"] == expected["platform"] == observed["platform"], case_id
            assert identity["available"] is expected["available"] is observed["available"], case_id
            assert identity["system_name"] == observed["system_name"], case_id
            assert identity["machine"] == observed["machine"], case_id
            assert identity["unavailable_reason"] == observed["unavailable_reason"], case_id
            if "unavailable_reason" in expected:
                assert identity["unavailable_reason"] == expected["unavailable_reason"], case_id

        if "service_query" in record:
            query = record["service_query"]
            assert query["platform"] == observed["platform"], case_id
            assert query["service_name"] == observed["service_name"], case_id
            assert query["query_ok"] is expected["query_ok"] is observed["query_ok"], case_id
            assert query["error_code"] == expected["error_code"] == observed["error_code"], case_id
            assert query["elevated_attempted"] is False, case_id
            assert observed["elevated_attempted"] is False, case_id
            assert query["exists"] is observed["exists"], case_id
            assert query["running"] is observed["running"], case_id
            if "exists" in expected:
                assert query["exists"] is expected["exists"], case_id
            if "running" in expected:
                assert query["running"] is expected["running"], case_id

        if "read_only_invariant" in record:
            invariant = record["read_only_invariant"]
            assert invariant["refusals"] == expected["refusals"] == observed["refusals"], case_id
            caps = invariant["capabilities"]
            assert caps["read_only"] is True and observed["read_only"] is True, case_id
            assert caps["side_effects"] is False and observed["side_effects"] is False, case_id
            for cap_key in (
                "supports_start",
                "supports_stop",
                "supports_restart",
                "supports_elevation",
            ):
                assert caps[cap_key] is False, case_id

        if "privilege_check" in record:
            check = record["privilege_check"]
            assert check["changed"] is expected["privilege_changed"] is observed["privilege_changed"], case_id
            assert check["violations"] == observed["violations"] == [], case_id


def test_acceptance_coverage_index_and_declared_platform_matrix() -> None:
    fixture = _load_fixture()
    cases_by_id = {case["case_id"]: case for case in fixture["cases"]}
    declared_platforms = set(fixture["platforms"])
    assert declared_platforms == {"linux", "windows", "macos"}

    coverage = fixture["acceptance_coverage"]
    for group_name, ids in coverage.items():
        assert ids, f"empty acceptance coverage group: {group_name}"
        for cid in ids:
            assert cid in cases_by_id, f"coverage {group_name} references missing case {cid}"

    perm_platforms = {
        cases_by_id[cid]["input"]["platform"]
        for cid in coverage["permission_denied_all_declared_platforms"]
    }
    assert perm_platforms == declared_platforms

    dep_platforms = {
        cases_by_id[cid]["input"]["platform"]
        for cid in coverage["dependency_missing_all_declared_platforms"]
    }
    assert dep_platforms == declared_platforms

    ro_platforms = {
        cases_by_id[cid]["input"]["platform"]
        for cid in coverage["read_only_refusal_invariants_all_declared_platforms"]
    }
    assert ro_platforms == declared_platforms

    no_priv_pairs = {
        (
            cases_by_id[cid]["input"]["platform"],
            cases_by_id[cid]["input"]["query_error"][0],
        )
        for cid in coverage["no_privilege_change_all_declared_platforms_perm_and_dep"]
    }
    expected_pairs = {
        (plat, kind)
        for plat in declared_platforms
        for kind in ("permission", "dependency")
    }
    assert no_priv_pairs == expected_pairs


def test_direct_error_normalization_and_read_only_across_all_declared_platforms() -> None:
    PermissionErrorCls = PermissionError
    ModuleNotFoundErrorCls = ModuleNotFoundError
    Platform = platform_mod.Platform
    PlatformErrorCode = platform_mod.PlatformErrorCode

    for plat in (Platform.LINUX, Platform.WINDOWS, Platform.MACOS):
        # Permission denied variants never elevate
        for err in (
            PermissionErrorCls(13, "Permission denied"),
            ("permission", 5, "Access denied"),
            ("permission", 1, "Operation not permitted"),
        ):
            norm = platform_mod.normalize_platform_error(err, plat)
            assert norm.error_code is PlatformErrorCode.PERMISSION_DENIED
            assert norm.platform is plat
            assert norm.elevated_attempted is False

        # Dependency missing variants never elevate
        for err in (
            ModuleNotFoundErrorCls("No module named 'synthetic_dep'"),
            ImportError("DLL load failed while importing synthetic_mod"),
            ("dependency", 126, "The specified module could not be found"),
            ("dependency", 127, "The specified procedure could not be found"),
        ):
            norm = platform_mod.normalize_platform_error(err, plat)
            assert norm.error_code is PlatformErrorCode.DEPENDENCY_MISSING
            assert norm.platform is plat
            assert norm.elevated_attempted is False

        # Read-only adapter enforces stable refusals on every declared platform
        adapter = platform_mod.SyntheticServiceAdapter(
            platform=plat, known_services={"synthetic-svc": True}
        )
        with pytest.raises(platform_mod.PlatformWriteRefusedError) as start_exc:
            adapter.start_service("synthetic-svc")
        assert start_exc.value.code == EXPECTED_REFUSAL_CODES["start_service"]

        with pytest.raises(platform_mod.PlatformWriteRefusedError) as stop_exc:
            adapter.stop_service("synthetic-svc")
        assert stop_exc.value.code == EXPECTED_REFUSAL_CODES["stop_service"]

        with pytest.raises(platform_mod.PlatformWriteRefusedError) as restart_exc:
            adapter.restart_service("synthetic-svc")
        assert restart_exc.value.code == EXPECTED_REFUSAL_CODES["restart_service"]

        with pytest.raises(platform_mod.EscalationRefusedError) as elev_exc:
            adapter.request_elevation()
        assert elev_exc.value.code == EXPECTED_REFUSAL_CODES["request_elevation"]

        with pytest.raises(platform_mod.ShellFallbackRefusedError) as shell_exc:
            adapter.execute_shell("whoami")
        assert shell_exc.value.code == EXPECTED_REFUSAL_CODES["execute_shell"]


def test_privilege_guard_negative_controls_catch_mutations() -> None:
    Platform = platform_mod.Platform
    PrivilegeSnapshot = platform_mod.PrivilegeSnapshot
    PrivilegeGuard = platform_mod.PrivilegeGuard

    before = PrivilegeSnapshot(
        platform=Platform.LINUX,
        effective_uid=1000,
        elevated=False,
        capabilities=(),
    )
    assert PrivilegeGuard.check_no_change(before, before).changed is False

    uid_changed = PrivilegeGuard.check_no_change(
        before,
        PrivilegeSnapshot(platform=Platform.LINUX, effective_uid=0),
    )
    assert uid_changed.changed is True
    assert "effective_uid_changed" in uid_changed.violations

    elev_changed = PrivilegeGuard.check_no_change(
        before,
        PrivilegeSnapshot(platform=Platform.LINUX, elevated=True),
    )
    assert elev_changed.changed is True
    assert "elevation_state_changed" in elev_changed.violations

    cap_changed = PrivilegeGuard.check_no_change(
        before,
        PrivilegeSnapshot(platform=Platform.LINUX, capabilities=("CAP_SYS_ADMIN",)),
    )
    assert cap_changed.changed is True
    assert "capabilities_changed" in cap_changed.violations

    plat_changed = PrivilegeGuard.check_no_change(
        before,
        PrivilegeSnapshot(platform=Platform.MACOS),
    )
    assert plat_changed.changed is True
    assert "platform_changed" in plat_changed.violations


def test_mobile_and_unavailable_detection_variants() -> None:
    Platform = platform_mod.Platform

    for mobile_sys in ("Android", "iOS", "iPadOS", "visionOS"):
        identity = platform_mod.detect_platform(
            system=mobile_sys, machine="arm64", injected=True
        )
        assert identity.platform is Platform.MOBILE
        assert identity.available is False
        assert identity.system_name == mobile_sys

    for empty_sys in ("", "unknown", "unavailable"):
        identity = platform_mod.detect_platform(
            system=empty_sys, machine="", injected=True
        )
        assert identity.platform is Platform.UNAVAILABLE
        assert identity.available is False
        assert identity.unavailable_reason == "system-query-unavailable"

    unrecognized = platform_mod.detect_platform(
        system="SyntheticPlan9", machine="x86_64", injected=True
    )
    assert unrecognized.platform is Platform.UNAVAILABLE
    assert unrecognized.available is False
    assert unrecognized.unavailable_reason == "unrecognized-system:syntheticplan9"
