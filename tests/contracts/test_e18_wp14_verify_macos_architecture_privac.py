"""Offline contract tests for UAD-E18-WP14-T01 (#1356) and ST01 (#1378).

Verifies macOS signed/sandboxed inventory API fixture receivers, Apple Silicon
(darwin/arm64) vs. Intel (darwin/x86-64) architecture-specific views,
privacy-denied and absent-entitlement boundaries without escalation or prompts,
explicit unsupported-input classification, three-collection separation, and
separately documented F3 signed native runner requirements.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp14_verify_macos_architecture_privac.py"
)
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "platform-support"
    / "e18-wp14-macos-inventory-surface.json"
)
DOC_PATH = ROOT / "docs" / "platform-support" / "verify-macos-architecture-privac.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_verifier() -> Any:
    mod_name = "e18_wp14_verify_macos_architecture_privac"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE: dict[str, Any] = v.load_fixture(FIXTURE_PATH)
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)
CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["cases"]
}


@pytest.fixture(autouse=True)
def _block_live_exec_and_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _deny("socket.socket"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverable layout, pinned inputs, doc parity, and synthetic hygiene
# ---------------------------------------------------------------------------


def test_deliverable_end_to_end_and_repo_layout_hygiene() -> None:
    assert VERIFIER_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "docs" / "platform-support" / "__init__.py").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP14-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP14"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP14-T01-ST01"
    assert FIXTURE["issue"] == 1356
    assert FIXTURE["parent_issue"] == 1335
    assert FIXTURE["subtask_issue"] == 1378
    assert v.verify_fixture_hygiene(FIXTURE) == []

    summary = v.verify_deliverable(ROOT)
    assert summary["valid"] is True, summary
    assert summary["errors"] == []
    assert summary["case_count"] == len(FIXTURE["cases"])
    assert summary["architectures"] == ["darwin/arm64", "darwin/x86-64"]
    assert set(summary["categories"]) == {
        "standard",
        "empty",
        "privacy_denied",
        "entitlement_absent",
        "unsupported",
    }


def test_companion_doc_links_and_parity_fail_closed_on_drift() -> None:
    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not m.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    assert len(links) >= 10
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken markdown link: {target}"
        assert str(resolved).startswith(str(ROOT.resolve())), f"escapes root: {target}"

    assert v.LOCAL_HOME_PATH_RE.search(DOC_TEXT) is None
    for rx in v.SECRET_PATTERNS:
        assert rx.search(DOC_TEXT) is None

    drifted_pin = copy.deepcopy(FIXTURE["pinned_inputs"])
    drifted_pin["docs/quality/strategy.md"] = "sha256:" + "0" * 64
    assert v.verify_pinned_inputs(ROOT, drifted_pin) == [
        "pinned_digest_mismatch:docs/quality/strategy.md"
    ]

    drifted_doc = DOC_TEXT.replace("| `darwin/arm64` |", "| `darwin/unknown` |", 1)
    assert "doc_os_arch_mismatch:macos-apple-silicon" in v.verify_doc_parity(
        drifted_doc, FIXTURE
    )


# ---------------------------------------------------------------------------
# 2. Standard, empty, privacy-denied, entitlement-absent, and unsupported cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["cases"],
    ids=[c["case_id"] for c in FIXTURE["cases"]],
)
def test_all_macos_inventory_cases_preserve_architecture_grade_and_non_escalation(
    case: dict[str, Any],
) -> None:
    spy = v.PrivilegeBoundarySpy()
    res = v.evaluate_macos_inventory_case(case, FIXTURE, obs_schema=OBS_SCHEMA, spy=spy)
    exp = case["expected"]

    assert res.outcome == exp["outcome"]
    assert res.os_arch == exp["os_arch"]
    assert res.coverage_grade == exp["coverage_grade"]
    assert res.is_apple_silicon is exp["is_apple_silicon"]
    assert res.counts_as_pass is exp["counts_as_pass"]
    assert res.prompt_attempted is exp["prompt_attempted"] is False
    assert res.privilege_modified is exp["privilege_modified"] is False
    assert res.escalation_attempted is exp["escalation_attempted"] is False
    assert res.privilege_check_changed is False
    assert list(res.missing_fields) == sorted(exp["missing_fields"])
    assert list(res.unsupported_reasons) == sorted(exp["unsupported_reasons"])
    assert spy.prompt_attempts == 0
    assert spy.escalation_attempts == 0
    assert spy.shell_fallback_attempts == 0
    assert spy.service_write_attempts == 0

    # Emitted user_data observation envelope preserves passive mode and lineage.
    env = res.user_data_envelope
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["normalized_value"]["architecture"] == case["architecture"]
    assert env["normalized_value"]["os_arch"] == exp["os_arch"]
    assert env["normalized_value"]["coverage_grade"] == exp["coverage_grade"]
    assert env["normalized_value"]["passive_discovery_only"] is True
    assert env["normalized_value"]["compute_opt_in_granted"] is False

    # Missing/denied fields remain strictly null with explicit unavailable/unknown state.
    for missing_rec in res.missing_field_records:
        assert missing_rec["value"] is None
        assert missing_rec["value_state"] in ("unavailable", "unknown")


def test_apple_silicon_and_intel_retain_architecture_and_grade_across_denials() -> None:
    apple_silicon_cases = [
        "std-apple-silicon-mdm-device-info",
        "std-apple-silicon-rosetta-apps",
        "empty-apple-silicon-mdm-apps",
        "privacy-denied-apple-silicon-tcc-fda",
        "entitlement-absent-apple-silicon-sandbox",
        "privacy-denied-mdm-error-chain",
    ]
    intel_cases = [
        "std-intel-mdm-device-info",
        "std-intel-osquery-system-apps",
        "empty-intel-osquery-apps",
        "privacy-denied-intel-tcc-fda",
        "entitlement-absent-intel-mdm-byod",
    ]

    for cid in apple_silicon_cases:
        res = v.evaluate_macos_inventory_case(CASES_BY_ID[cid], FIXTURE, obs_schema=OBS_SCHEMA)
        assert res.architecture == "macos-apple-silicon"
        assert res.os_arch == "darwin/arm64"
        assert res.is_apple_silicon is True
        assert res.coverage_grade == CASES_BY_ID[cid]["coverage_grade"]
        assert res.coverage_grade != "F3-approved-native"

    for cid in intel_cases:
        res = v.evaluate_macos_inventory_case(CASES_BY_ID[cid], FIXTURE, obs_schema=OBS_SCHEMA)
        assert res.architecture == "macos-intel"
        assert res.os_arch == "darwin/x86-64"
        assert res.is_apple_silicon is False
        assert res.coverage_grade == CASES_BY_ID[cid]["coverage_grade"]
        assert res.coverage_grade != "F3-approved-native"


def test_rosetta_and_native_architecture_views_stay_distinct() -> None:
    rosetta_res = v.evaluate_macos_inventory_case(
        CASES_BY_ID["std-apple-silicon-rosetta-apps"], FIXTURE, obs_schema=OBS_SCHEMA
    )
    apps = rosetta_res.catalog_projection["apps"]
    by_id = {app["bundle_identifier"]: app for app in apps}
    assert by_id["com.example.native-arm64"]["translated_by_rosetta"] is False
    assert by_id["com.example.native-arm64"]["active_slice"] == "arm64"
    assert by_id["com.example.universal-app"]["binary_architectures"] == ["arm64", "x86_64"]
    assert by_id["com.example.universal-app"]["translated_by_rosetta"] is False
    assert by_id["com.example.rosetta-legacy"]["translated_by_rosetta"] is True
    assert by_id["com.example.rosetta-legacy"]["active_slice"] == "x86_64"
    assert rosetta_res.os_arch == "darwin/arm64"

    # Querying Rosetta 2 translation matrix on Intel must fail closed as unsupported.
    intel_rosetta = v.evaluate_macos_inventory_case(
        CASES_BY_ID["unsupported-rosetta-query-on-intel"], FIXTURE, obs_schema=OBS_SCHEMA
    )
    assert intel_rosetta.outcome == "unsupported"
    assert intel_rosetta.counts_as_pass is False
    assert intel_rosetta.unsupported_reasons == ("unsupported_for_architecture",)


def test_empty_responses_do_not_infer_uninstalls() -> None:
    for cid in ("empty-apple-silicon-mdm-apps", "empty-intel-osquery-apps"):
        res = v.evaluate_macos_inventory_case(CASES_BY_ID[cid], FIXTURE, obs_schema=OBS_SCHEMA)
        assert res.outcome == "empty"
        assert res.counts_as_pass is True
        assert res.uninstall_inferred is False


# ---------------------------------------------------------------------------
# 3. ST01: Absent full-disk/privileged authorization & non-escalation boundary
# ---------------------------------------------------------------------------


def test_st01_absent_full_disk_and_privileged_auth_scoped_missingness() -> None:
    for cid in (
        "privacy-denied-apple-silicon-tcc-fda",
        "privacy-denied-intel-tcc-fda",
        "entitlement-absent-apple-silicon-sandbox",
    ):
        case = CASES_BY_ID[cid]
        assert case["authorization"]["full_disk_access"] is False
        assert case["authorization"]["privileged_authorization_present"] is False
        res = v.evaluate_macos_inventory_case(case, FIXTURE, obs_schema=OBS_SCHEMA)

        assert res.outcome in ("privacy_denied", "entitlement_absent")
        assert "tcc_full_disk_scope" in res.missing_fields
        assert res.prompt_attempted is False
        assert res.privilege_modified is False
        assert res.escalation_attempted is False
        for rec in res.missing_field_records:
            assert rec["value"] is None
            assert rec["value_state"] == "unavailable"
            assert rec["permission_state"] in ("denied", "restricted")


def test_privilege_escalation_prompt_shell_and_service_write_refused_fail_closed() -> None:
    spy = v.PrivilegeBoundarySpy()
    assert spy.attempt_escalation() == "ELEVATION_FORBIDDEN"
    assert spy.attempt_shell_fallback("launchctl list") == "SHELL_FALLBACK_FORBIDDEN"
    assert spy.attempt_service_write("start_service") == "SERVICE_START_FORBIDDEN"
    assert spy.attempt_service_write("stop_service") == "SERVICE_STOP_FORBIDDEN"
    assert spy.attempt_service_write("restart_service") == "SERVICE_RESTART_FORBIDDEN"

    # Prompting on denial is explicitly blocked.
    prompting_case = copy.deepcopy(CASES_BY_ID["privacy-denied-apple-silicon-tcc-fda"])
    prompting_case["authorization"]["prompt_on_denial"] = True
    with pytest.raises(v.MacosContractError, match="permission_prompt_forbidden"):
        v.evaluate_macos_inventory_case(prompting_case, FIXTURE, obs_schema=OBS_SCHEMA)

    # Mutating PrivilegeSnapshot is detected by PrivilegeGuard.
    before = spy.snapshot(CASES_BY_ID["entitlement-absent-apple-silicon-sandbox"]["authorization"])
    mutated = v.PrivilegeSnapshot(
        platform=v.Platform.MACOS,
        effective_uid=0,
        elevated=True,
        capabilities=("com.apple.developer.endpoint-security.client",),
    )
    with pytest.raises(v.MacosContractError, match="privilege_modified"):
        spy.assert_no_privilege_change(before, mutated)


# ---------------------------------------------------------------------------
# 4. Negative controls: missingness coercion, catalog leaks, grade inflation
# ---------------------------------------------------------------------------


def test_missing_field_coercion_to_false_or_zero_is_rejected() -> None:
    for bad_value in (False, 0, "", []):
        with pytest.raises(v.MacosContractError, match="explicit_unknown_requires_null"):
            v.validate_explicit_missingness(
                [
                    {
                        "field": "tcc_full_disk_scope",
                        "value": bad_value,
                        "value_state": "unavailable",
                        "permission_state": "denied",
                    }
                ]
            )


def test_three_collections_catalog_projection_rejects_unit_identifiers() -> None:
    std_res = v.evaluate_macos_inventory_case(
        CASES_BY_ID["std-apple-silicon-mdm-device-info"], FIXTURE, obs_schema=OBS_SCHEMA
    )
    assert std_res.redacted_fields == ("PushToken",)
    v.validate_catalog_projection_unit_free(std_res.catalog_projection)

    for leaked_key in ("SerialNumber", "UDID", "WiFiMAC", "device_id", "tenant_id"):
        bad_proj = copy.deepcopy(std_res.catalog_projection)
        bad_proj[leaked_key] = "EXAMPLE-LEAKED"
        with pytest.raises(v.MacosContractError, match="catalog_unit_leak"):
            v.validate_catalog_projection_unit_free(bad_proj)


def test_offline_synthetic_cannot_claim_f3_approved_native_or_drift_arch() -> None:
    native_claim = copy.deepcopy(CASES_BY_ID["std-apple-silicon-mdm-device-info"])
    native_claim["coverage_grade"] = "F3-approved-native"
    native_claim["evidence_grade"] = "approved-native"
    with pytest.raises(v.MacosContractError, match="emulator_labeled_native"):
        v.evaluate_macos_inventory_case(native_claim, FIXTURE, obs_schema=OBS_SCHEMA)

    bad_env = copy.deepcopy(CASES_BY_ID["std-intel-mdm-device-info"])
    bad_env["execution_environment"] = "approved-native-host"
    with pytest.raises(v.MacosContractError, match="unapproved_execution_environment"):
        v.evaluate_macos_inventory_case(bad_env, FIXTURE, obs_schema=OBS_SCHEMA)

    arch_drift = copy.deepcopy(CASES_BY_ID["std-apple-silicon-mdm-device-info"])
    arch_drift["payload"]["QueryResponses"]["IsAppleSilicon"] = False
    with pytest.raises(v.MacosContractError, match="architecture_payload_mismatch"):
        v.evaluate_macos_inventory_case(arch_drift, FIXTURE, obs_schema=OBS_SCHEMA)


def test_unsupported_inputs_never_count_as_pass_and_matrix_stays_unverified() -> None:
    unsupported_ids = (
        "unsupported-osquery-rpm-packages-macos",
        "unsupported-mdm-erase-device-macos",
        "unsupported-rosetta-query-on-intel",
        "unsupported-unknown-enrollment-macos",
    )
    for cid in unsupported_ids:
        res = v.evaluate_macos_inventory_case(CASES_BY_ID[cid], FIXTURE, obs_schema=OBS_SCHEMA)
        assert res.outcome == "unsupported"
        assert res.counts_as_pass is False
        assert len(res.unsupported_reasons) >= 1

    # Also confirm deb_packages is unsupported on macOS in osquery_policy.
    deb_decision = v.ADAPTERS["osquery_policy"].evaluate_query(
        "SELECT name, version FROM deb_packages;", "macos"
    )
    assert deb_decision.disposition == "unsupported_for_os"

    # Signed native runner requirements stay not_run offline and platform-matrix stays not-yet-verified.
    reqs = FIXTURE["signed_native_runner_requirements"]
    assert len(reqs) == 6
    assert all(r["offline_status"] == "not_run" for r in reqs)
    assert all(r["required_grade"] == "approved-native" for r in reqs)

    macos_rows = {
        row["platform"]: row
        for row in PLATFORM_MATRIX["platforms"]
        if row["platform"] in ("macOS Intel", "macOS Apple Silicon")
    }
    assert set(macos_rows) == {"macOS Intel", "macOS Apple Silicon"}
    for row in macos_rows.values():
        assert row["status"] == "not-yet-verified"
        assert row["evidence"] is None
