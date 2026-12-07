"""Offline contract tests for UAD-E11-WP25-T01 (#848): macOS native inventory.

Exercises the permission-aware macOS native inventory adapter for macOS Apple
Silicon (darwin/arm64) and macOS Intel (darwin/x86-64) covering allowed hardware
and app inventory, code signing and entitlement boundaries, Rosetta 2
architecture interpretation, denied/unavailable provider retention, missing,
conflicting, and unauthorized inputs, three-collection isolation, and
documentation synchronization.

Python 3.12+ standard library + pytest only; 100% offline.
"""

from __future__ import annotations

import ast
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
from types import ModuleType
from typing import Any
import unicodedata
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
MAC_DIR = ROOT / "collectors" / "macos" / "native"
POLICY_PATH = MAC_DIR / "e11_wp25_macos_policy.py"
ADAPTER_PATH = MAC_DIR / "e11_wp25_macos_adapter.py"
FIXTURES_PATH = MAC_DIR / "e11_wp25_macos_fixtures.json"
WP_DOC_PATH = ROOT / "docs" / "work-packages" / "UAD-E11-WP25.md"
SUPPORT_DOC_PATH = ROOT / "docs" / "platform-support" / "deliver-macos-native-inventory.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


POLICY = _load_module("e11_wp25_macos_policy", POLICY_PATH)
ADAPTER = _load_module("e11_wp25_macos_adapter", ADAPTER_PATH)
FIXTURE: dict[str, Any] = ADAPTER.load_fixture(FIXTURES_PATH)
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _case_by_id(case_id: str) -> dict[str, Any]:
    return copy.deepcopy(next(c for c in FIXTURE["cases"] if c["case_id"] == case_id))


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    assert set(schema["required"]) <= set(obs)
    assert set(obs) <= set(schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list) and len(quality["reasons"]) >= 1


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any offline test path attempts network or subprocess I/O."""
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
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Offline hygiene, repo boundaries, and doc synchronization
# ---------------------------------------------------------------------------


def test_repo_layout_and_zero_network_subprocess_imports() -> None:
    assert not (ROOT / "db").exists()
    for leaf in (
        ROOT / "collectors" / "macos",
        MAC_DIR,
        ROOT / "docs" / "work-packages",
        ROOT / "docs" / "platform-support",
        ROOT / "tests" / "contracts",
    ):
        assert not (leaf / "__init__.py").exists(), f"forbidden __init__.py in {leaf}"

    forbidden = {
        "socket",
        "urllib",
        "http",
        "subprocess",
        "ssl",
        "ftplib",
        "poplib",
        "imaplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
    }
    for path in (POLICY_PATH, ADAPTER_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        assert not (imported & forbidden), (path.name, imported & forbidden)


def test_fixture_bundle_is_synthetic_and_secret_clean() -> None:
    assert FIXTURE["work_item"] == "UAD-E11-WP25-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP25"
    assert FIXTURE["issue"] == 848
    assert FIXTURE["parent_issue"] == 828
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False

    raw = FIXTURES_PATH.read_text(encoding="utf-8")
    assert "-----BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
    assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", raw)


def test_docs_tables_pinned_digests_and_platform_matrix_honesty() -> None:
    wp_text = WP_DOC_PATH.read_text(encoding="utf-8")
    support_text = SUPPORT_DOC_PATH.read_text(encoding="utf-8")

    assert "UAD-E11-WP25" in wp_text
    assert "UAD-E11-WP25-T01" in wp_text
    assert "mac-arm64-std-user-positive" in wp_text
    assert "mac-intel-std-user-positive" in wp_text

    assert "UAD-E11-WP25-T01" in support_text
    for key, url in POLICY.PINNED_REFERENCES.items():
        assert key in support_text
        assert url in support_text

    assert _extract_doc_block(support_text, "ARCHITECTURE POLICY TABLE") == (
        POLICY.render_architecture_policy_table()
    )
    assert _extract_doc_block(support_text, "PROVIDER POLICY TABLE") == (
        POLICY.render_provider_policy_table()
    )
    assert _extract_doc_block(support_text, "CASE MATRIX TABLE") == (
        ADAPTER.render_case_matrix_table(FIXTURE)
    )

    digest_matches = re.findall(
        r"\|\s*\[`([^`]+)`\]\([^)]+\)\s*\|[^|]+\|\s*`(sha256:[0-9a-f]{64})`\s*\|",
        support_text,
    )
    assert len(digest_matches) >= 7
    for rel_path, expected_digest in digest_matches:
        actual = "sha256:" + hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == expected_digest, rel_path

    # Neither macOS Intel nor macOS Apple Silicon is promoted in platform-matrix.yaml.
    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    mac_rows = {
        row["platform"]: row
        for row in matrix["platforms"]
        if row["platform"] in ("macOS Intel", "macOS Apple Silicon")
    }
    assert set(mac_rows) == {"macOS Intel", "macOS Apple Silicon"}
    for name, row in mac_rows.items():
        assert row["status"] == "not-yet-verified", name
        assert row["evidence"] is None, name


# ---------------------------------------------------------------------------
# 2. Positive cases defined in docs/work-packages/UAD-E11-WP25.md
# ---------------------------------------------------------------------------


def test_positive_macos_apple_silicon_rosetta_signing_and_denied_fields(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("mac-arm64-std-user-positive")
    res = ADAPTER.correlate_macos_native_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    assert res["errors"] == []

    sys_info = res["correlated_system"]
    assert sys_info["host_profile"] == "macos-apple-silicon"
    assert sys_info["platform_matrix_name"] == "macOS Apple Silicon"
    assert sys_info["os_arch"] == "darwin/arm64"
    assert sys_info["host_architecture"] == "arm64"
    assert sys_info["is_apple_silicon"] is True
    assert sys_info["rosetta2_installed"] is True
    assert sys_info["physical_cores"] == 10
    assert sys_info["logical_processors"] == 10
    assert sys_info["privilege_mode"] == "standard_user"
    assert sys_info["elevated"] is False

    # Collector signing & sandbox posture retained accurately.
    signing = res["signing_posture"]
    assert signing["signed"] is True
    assert signing["signing_type"] == "developer_id_application"
    assert signing["hardened_runtime"] is True
    assert signing["notarized"] is True
    assert signing["sandboxed"] is True
    assert signing["tcc_full_disk_access"] is False
    assert signing["privileged_authorization_present"] is False

    # Observed, denied (entitlement / TCC), and unavailable providers all retained.
    assert "sysctl_mib:hw_machdep" in sys_info["observed_providers"]
    assert "rosetta_runtime:oahd_status" in sys_info["observed_providers"]
    assert sys_info["denied_providers"] == [
        "iokit_registry:AppleSMC_PowerMetrics",
        "tcc_entitlement_probe:FullDiskAccess",
        "app_bundle_plist:~/Applications",
    ]
    assert sys_info["unavailable_providers"] == [
        "launchd_service_query:osqueryd",
        "homebrew_cask:homebrew_local_cellar",
    ]

    unresolved_keys = {(u["provider"], u["target"], u["state"]) for u in res["unresolved_inputs"]}
    assert ("iokit_registry", "AppleSMC_PowerMetrics", "denied") in unresolved_keys
    assert ("tcc_entitlement_probe", "FullDiskAccess", "denied") in unresolved_keys
    assert ("app_bundle_plist", "~/Applications", "denied") in unresolved_keys
    assert ("launchd_service_query", "osqueryd", "unavailable") in unresolved_keys
    assert ("homebrew_cask", "homebrew_local_cellar", "unavailable") in unresolved_keys

    # App correlation & Rosetta 2 architecture interpretation.
    pkgs = res["correlated_packages"]
    assert len(pkgs) == 5
    by_id = {p["bundle_id"]: p for p in pkgs}

    native_app = by_id["com.example.NativeArmApp"]
    assert native_app["canonical_architecture"] == "arm64"
    assert native_app["execution_mode"] == "native_arm64"
    assert native_app["provider_count"] == 3
    assert native_app["signing_status"] == "signed_developer_id"
    assert native_app["notarized"] is True

    univ_native = by_id["com.example.UniversalEditor"]
    assert univ_native["canonical_architecture"] == "universal"
    assert univ_native["execution_mode"] == "native_universal_arm64_slice"
    assert univ_native["rosetta_status"] == "native_slice_selected"

    univ_rosetta = by_id["com.example.UniversalPluginHost"]
    assert univ_rosetta["canonical_architecture"] == "universal"
    assert univ_rosetta["execution_mode"] == "rosetta2_universal_x86_64_forced"
    assert univ_rosetta["rosetta_status"] == "translated_universal_slice"

    x64_rosetta = by_id["com.example.IntelOnlyTool"]
    assert x64_rosetta["canonical_architecture"] == "x86_64"
    assert x64_rosetta["execution_mode"] == "rosetta2_translated_x86_64"
    assert x64_rosetta["rosetta_status"] == "translated"
    assert x64_rosetta["provider_count"] == 2
    assert x64_rosetta["notarized"] is False

    # Unit identifiers are suppressed and absent from normalized_value & catalogs.
    suppressed = res["raw_lineage"]["suppressed_fields"]
    assert any(s.endswith(".kern.hostname") for s in suppressed)
    assert any(s.endswith(".IOPlatformSerialNumber") for s in suppressed)
    assert any(s.endswith(".IOPlatformUUID") for s in suppressed)
    assert any(s.endswith(".serial_number") for s in suppressed)
    assert any(s.endswith(".provisioning_UDID") for s in suppressed)

    serialized_norm = json.dumps(res["observation"]["normalized_value"])
    for redacted_val in (
        "synthetic-mac-arm64-01.local",
        "synthetic-mac-serial-placeholder-001",
        "44444444-0848-4000-8000-000000000001",
        "synthetic-sp-serial-placeholder-001",
        "synthetic-udid-placeholder-001",
    ):
        assert redacted_val not in serialized_norm

    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is True
    assert res["catalog_projection"]["software_catalog"]["admissible"] is True
    assert len(res["catalog_projection"]["software_catalog"]["entries"]) == 5
    assert _block_network_and_subprocesses == []


def test_positive_macos_intel_inventory_and_signing_correlation(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("mac-intel-std-user-positive")
    res = ADAPTER.correlate_macos_native_inventory(case)

    assert res["status"] == "complete"
    assert res["counts_as_pass"] is True
    assert res["observation"]["quality"]["state"] == "observed"
    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)

    sys_info = res["correlated_system"]
    assert sys_info["host_profile"] == "macos-intel"
    assert sys_info["platform_matrix_name"] == "macOS Intel"
    assert sys_info["os_arch"] == "darwin/x86-64"
    assert sys_info["host_architecture"] == "x86_64"
    assert sys_info["is_apple_silicon"] is False
    assert sys_info["rosetta2_installed"] is None

    pkgs = res["correlated_packages"]
    assert len(pkgs) == 3
    by_id = {p["bundle_id"]: p for p in pkgs}
    assert by_id["com.example.IntelWorkstationApp"]["execution_mode"] == "native_x86_64"
    assert by_id["com.example.IntelWorkstationApp"]["provider_count"] == 2
    assert by_id["com.example.UniversalEditor"]["execution_mode"] == "native_universal_x86_64_slice"
    assert by_id["com.example.CliToolkit"]["execution_mode"] == "native_x86_64"
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 3. Parametrized fixture suite across all positive, missing, conflicting, negative
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["cases"],
    ids=[c["case_id"] for c in FIXTURE["cases"]],
)
def test_all_fixture_cases_match_expected_contract(
    case: dict[str, Any],
    _block_network_and_subprocesses: list[str],
) -> None:
    res = ADAPTER.correlate_macos_native_inventory(case)
    exp = case["expected"]

    assert res["status"] == exp["status"]
    assert res["counts_as_pass"] is exp["counts_as_pass"]
    assert len(res["correlated_packages"]) == exp["correlated_package_count"]

    if res["observation"] is not None:
        _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
        assert res["observation"]["quality"]["state"] == exp["quality_state"]
        assert res["correlated_system"]["denied_providers"] == exp["denied_providers"]
        assert res["correlated_system"]["unavailable_providers"] == exp["unavailable_providers"]
    else:
        assert exp["quality_state"] == "rejected"

    assert res["passive_boundary"] == {
        "passive_only": True,
        "compute_opt_in_granted": False,
        "elevated_attempted": False,
        "prompt_attempted": False,
        "privilege_changed": False,
        "zero_device_control_commands": True,
    }
    assert res["evidence_boundary"] == {
        "tier": "F0",
        "evidence_grade": "offline-synthetic",
        "actual_environment": "offline",
        "platform_matrix_status": "not-yet-verified",
        "operational_approval_granted": False,
    }
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 4. Rosetta 2, signing/entitlements, missingness, correlation, & boundary tests
# ---------------------------------------------------------------------------


def test_rosetta_absent_and_rosetta_architecture_interpretation_edges() -> None:
    res = ADAPTER.correlate_macos_native_inventory(
        _case_by_id("mac-arm64-rosetta-absent-x64-app")
    )
    assert res["status"] == "complete"
    pkg = res["correlated_packages"][0]
    assert pkg["execution_mode"] == "unrunnable_rosetta2_absent"
    assert pkg["rosetta_status"] == "rosetta2_not_installed"
    assert pkg["rosetta_conflict"] is False

    # arm64-only binary claiming translated_by_rosetta=True is a conflict.
    arm_conflict = POLICY.interpret_rosetta_architecture(
        "arm64",
        host_profile_id="macos-apple-silicon",
        rosetta2_installed=True,
        translated_by_rosetta=True,
    )
    assert arm_conflict["rosetta_conflict"] is True
    assert arm_conflict["conflict_reason"] == "arm64_binary_cannot_run_under_rosetta"

    # universal binary claiming forced Rosetta when Rosetta 2 is absent conflicts.
    univ_conflict = POLICY.interpret_rosetta_architecture(
        None,
        raw_slices=["arm64", "x86_64"],
        host_profile_id="macos-apple-silicon",
        rosetta2_installed=False,
        translated_by_rosetta=True,
    )
    assert univ_conflict["rosetta_conflict"] is True
    assert univ_conflict["conflict_reason"] == "rosetta_absent_translation_conflict"

    # arm64 binary on Intel macOS is unsupported_for_host_arch.
    arm_on_intel = POLICY.interpret_rosetta_architecture(
        "arm64",
        host_profile_id="macos-intel",
        translated_by_rosetta=False,
    )
    assert arm_on_intel["execution_mode"] == "unsupported_for_host_arch"

    # Legacy 32-bit i386/ppc and empty/opaque tokens.
    assert POLICY.normalize_macos_arch("i386")["canonical_id"] == "unsupported"
    assert POLICY.normalize_macos_arch(None)["canonical_id"] == "unknown"
    assert POLICY.normalize_macos_arch("")["canonical_id"] == "unknown"
    assert POLICY.normalize_macos_arch("custom-macho-xyz")["canonical_id"] == "opaque"


@pytest.mark.parametrize(
    "forbidden_entitlement", sorted(POLICY.FORBIDDEN_COLLECTOR_ENTITLEMENTS)
)
def test_forbidden_collector_entitlements_fail_closed(forbidden_entitlement: str) -> None:
    case = _case_by_id("mac-arm64-std-user-positive")
    case["collector_signing"]["entitlements_granted"].append(forbidden_entitlement)
    res = ADAPTER.correlate_macos_native_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "forbidden_entitlement"


def test_signing_posture_hardened_runtime_notarization_and_signing_conflict() -> None:
    # Developer ID without hardened runtime fails closed.
    no_hardened = _case_by_id("mac-intel-std-user-positive")
    no_hardened["collector_signing"]["hardened_runtime"] = False
    res_nh = ADAPTER.correlate_macos_native_inventory(no_hardened)
    assert res_nh["status"] == "rejected"
    assert res_nh["errors"][0]["code"] == "hardened_runtime_required"

    # Privileged authorization present fails closed as escalation_forbidden.
    priv_case = _case_by_id("mac-intel-std-user-positive")
    priv_case["collector_signing"]["privileged_authorization_present"] = True
    res_priv = ADAPTER.correlate_macos_native_inventory(priv_case)
    assert res_priv["status"] == "rejected"
    assert res_priv["errors"][0]["code"] == "escalation_forbidden"

    # Unnotarized collector downgrades overall status to partial with explicit reason.
    unnotarized = _case_by_id("mac-intel-std-user-positive")
    unnotarized["collector_signing"]["notarized"] = False
    res_un = ADAPTER.correlate_macos_native_inventory(unnotarized)
    assert res_un["status"] == "partial"
    assert res_un["counts_as_pass"] is True
    assert "collector_notarization_unverified" in res_un["observation"]["quality"]["reasons"]

    # Signing status conflict across app_bundle_plist and codesign_inspect fails as conflicting.
    conflict_case = _case_by_id("mac-intel-std-user-positive")
    conflict_case["package_providers"][0]["reply"]["packages"][0]["signing_status"] = "unsigned"
    res_sc = ADAPTER.correlate_macos_native_inventory(conflict_case)
    assert res_sc["status"] == "conflicting"
    assert any(e["code"] == "app_signing_conflict" for e in res_sc["errors"])
    rejected_ids = [
        r["bundle_id"] for r in res_sc["catalog_projection"]["software_catalog"]["rejected_entries"]
    ]
    assert "com.example.IntelWorkstationApp" in rejected_ids


def test_empty_apps_and_partial_fields_never_fabricate_or_coerce() -> None:
    empty_res = ADAPTER.correlate_macos_native_inventory(
        _case_by_id("mac-intel-empty-apps-observed")
    )
    pkg_states = [
        st for st in empty_res["provider_states"] if st["provider_category"] == "package"
    ]
    assert all(st["provider_status"] == "observed_empty" for st in pkg_states)
    assert all(st["capability_state"] == "observed" for st in pkg_states)

    partial_res = ADAPTER.correlate_macos_native_inventory(
        _case_by_id("mac-arm64-partial-missing-fields")
    )
    assert partial_res["status"] == "partial"
    assert partial_res["correlated_system"]["physical_cores"] is None
    assert partial_res["correlated_system"]["os_build"] is None
    assert partial_res["correlated_system"]["logical_processors"] == 10
    assert len(partial_res["unresolved_inputs"]) == 2


def test_all_denied_unavailable_never_escalates_or_prompts_and_blocks_catalog() -> None:
    res = ADAPTER.correlate_macos_native_inventory(
        _case_by_id("mac-arm64-all-providers-denied-unavailable")
    )
    assert res["status"] == "unknown"
    assert res["counts_as_pass"] is False
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False
    for st in res["provider_states"]:
        assert st["elevated_attempted"] is False
        assert st["prompt_attempted"] is False
        assert st["capability_state"] == "unknown"
        assert st["provider_status"] in ("denied", "unavailable")


def test_case_and_unicode_install_paths_never_collapse() -> None:
    case = _case_by_id("mac-arm64-std-user-positive")
    nfc = unicodedata.normalize("NFC", "/Applications/Caf\u00e9/ExampleTool.app")
    nfd = unicodedata.normalize("NFD", "/Applications/Caf\u00e9/ExampleTool.app")
    upper = "/Applications/CAFE/ExampleTool.app"
    lower = "/Applications/cafe/ExampleTool.app"
    case["package_providers"] = [
        {
            "provider": "app_bundle_plist",
            "target": "/Applications",
            "reply": {
                "status": "ok",
                "packages": [
                    {
                        "bundle_id": "com.example.UnicodeTool",
                        "display_name": "Example Unicode Tool",
                        "publisher": "Example Co",
                        "version": "1.0.0",
                        "architecture": "arm64",
                        "install_path": p,
                        "scope": "system",
                    }
                    for p in (nfc, nfd, upper, lower)
                ],
            },
        }
    ]
    res = ADAPTER.correlate_macos_native_inventory(case)
    assert len(res["correlated_packages"]) == 4
    forms = [p["install_path_unicode_form"] for p in res["correlated_packages"]]
    assert "NFC" in forms and "NFD" in forms and "ascii" in forms


def test_cross_architecture_parity_promotion_is_forbidden() -> None:
    with pytest.raises(ADAPTER.MacosNativeContractError) as exc_info:
        ADAPTER.assert_cross_architecture_parity_forbidden(
            "macos-apple-silicon", "macos-intel"
        )
    assert exc_info.value.code == "cross_arch_parity_forbidden"

    with pytest.raises(ADAPTER.MacosNativeContractError):
        ADAPTER.assert_cross_architecture_parity_forbidden(
            "macos-intel", "macos-apple-silicon"
        )

    ADAPTER.assert_cross_architecture_parity_forbidden(
        "macos-apple-silicon", "macos-apple-silicon"
    )


def test_three_collection_catalog_boundary_rejects_unit_and_secret_leaks() -> None:
    case = _case_by_id("mac-arm64-std-user-positive")
    res = ADAPTER.correlate_macos_native_inventory(case)
    sys_info = res["correlated_system"]
    pkgs = res["correlated_packages"]

    for forbidden_key in ("device_id", "tenant_id", "serial_number", "udid", "hostname"):
        with pytest.raises(ADAPTER.MacosCatalogBoundaryError):
            ADAPTER.project_hardware_catalog(
                sys_info,
                admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )

    for forbidden_key in ("device_id", "install_path", "udid", "api_key"):
        with pytest.raises(ADAPTER.MacosCatalogBoundaryError):
            ADAPTER.project_software_catalog(
                pkgs,
                host_admissible=True,
                extra_fields={forbidden_key: "synthetic-placeholder-leak"},
            )


@pytest.mark.parametrize("passive_key", sorted(POLICY.PASSIVE_VIOLATION_KEYS))
def test_every_passive_violation_key_fails_closed(passive_key: str) -> None:
    case = _case_by_id("mac-arm64-std-user-positive")
    case["system_providers"][0]["reply"]["data"][passive_key] = True
    res = ADAPTER.correlate_macos_native_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "passive_discovery_violation"


@pytest.mark.parametrize("forbidden_provider", sorted(POLICY.FORBIDDEN_PROVIDERS))
def test_every_forbidden_provider_refused_as_unsupported(forbidden_provider: str) -> None:
    case = _case_by_id("mac-arm64-std-user-positive")
    case["package_providers"].append(
        {
            "provider": forbidden_provider,
            "target": "forbidden-target",
            "reply": {"status": "ok", "packages": []},
        }
    )
    res = ADAPTER.correlate_macos_native_inventory(case)
    assert res["status"] == "unsupported"
    assert res["counts_as_pass"] is False
    assert f"{forbidden_provider}:forbidden-target" in res["correlated_system"]["unsupported_providers"]


def test_secret_rejection_never_echoes_secret_value() -> None:
    case = _case_by_id("mac-rejected-secret-present")
    sentinel = "synthetic-placeholder-test-api-key-value"
    res = ADAPTER.correlate_macos_native_inventory(case)
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "secret_present"
    assert sentinel not in json.dumps(res)


def test_escalation_invalid_metadata_and_intel_rosetta_probe_boundaries() -> None:
    elevated_case = _case_by_id("mac-intel-std-user-positive")
    elevated_case["elevated"] = True
    assert ADAPTER.correlate_macos_native_inventory(elevated_case)["status"] == "rejected"

    bad_time_case = _case_by_id("mac-intel-std-user-positive")
    bad_time_case["ingested_at"] = "2026-12-07T17:00:00Z"
    assert ADAPTER.correlate_macos_native_inventory(bad_time_case)["status"] == "rejected"

    bad_uuid_case = _case_by_id("mac-intel-std-user-positive")
    bad_uuid_case["device_id"] = "not-a-uuid"
    assert ADAPTER.correlate_macos_native_inventory(bad_uuid_case)["status"] == "rejected"

    assert ADAPTER.correlate_macos_native_inventory(["not-a-dict"])["status"] == "rejected"

    # Querying rosetta_runtime on Intel returns unsupported_for_architecture.
    intel_rosetta_case = _case_by_id("mac-intel-std-user-positive")
    intel_rosetta_case["system_providers"].append(
        {
            "provider": "rosetta_runtime",
            "target": "oahd_status",
            "reply": {"status": "error", "kind": "unsupported_for_architecture"},
        }
    )
    res_ir = ADAPTER.correlate_macos_native_inventory(intel_rosetta_case)
    assert res_ir["status"] == "unsupported"
    assert res_ir["counts_as_pass"] is False
