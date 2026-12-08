"""Offline contract verification suite for UAD-E11-WP11-T01-ST02 (#808).

Verifies the Fire OS collector and Android-compatible passive API qualification
contract (``docs/architecture/contracts/e11-11-fireos-collector.md``) and
parent collector module
(``collectors/fireos/collector/e11_wp11_fireos_collector.py``, #782) against
the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e11/fireos/collector/`` (#807) and the parent fixture
bundle ``tests/fixtures/uad/e11/fireos/collector/cases.json``.

Package-specific invariant:
    Collector degrades without Google services; unsupported Fire models and
    package visibility remain unknown.

Enforces:
    - All ST01 fixture cases, expected outputs, parent record cases, and all
      ST01/parent negative controls against the real collector module.
    - Graceful degradation without Google Mobile Services (GMS) across
      multiple Fire OS API levels (Fire OS 5/API 22, Fire OS 6/API 25,
      Fire OS 7/API 28, Fire OS 8/API 30) without fabrication.
    - Explicit separation of ``unknown`` (unsupported Fire models, unmapped
      Fire OS versions, API-level mismatches, filtered/cross-profile package
      visibility), ``denied`` (revoked consent), ``restricted`` (permission or
      OS-limited identifiers / unmanaged QUERY_ALL_PACKAGES), and
      ``unsupported`` (absent GMS, non-Fire-OS manufacturer, unavailable APIs,
      passive Phase 1 control actions).
    - Strict PostgreSQL three-collection isolation (``user_data``,
      ``hardware_catalog``, ``software_catalog``) and v1 observation envelope
      conformance with SHA-256 lineage verification.
    - Zero device-control commands at runtime and via static AST inspection.
    - Explicit reporting of unexercised live Fire OS hardware and runtime
      capabilities.

Python 3.12+ standard library only (with pytest); 100% offline.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

COLLECTOR_PATH = (
    ROOT / "collectors" / "fireos" / "collector" / "e11_wp11_fireos_collector.py"
)
REGISTRY_PATH = (
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
)
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "fireos" / "collector"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"
PARENT_CASES_PATH = FIXTURE_DIR / "cases.json"

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-11-fireos-collector.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_YAML_PATH = ROOT / "project" / "platform-matrix.yaml"
PLATFORM_MATRIX_MD_PATH = ROOT / "docs" / "quality" / "platform-matrix.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

REGISTRY_MODULE_KEY = "uad_e11_wp11_st02_android_capability_registry"
COLLECTOR_MODULE_KEY = "uad_e11_wp11_st02_fireos_collector"

INVARIANT_STATEMENT = (
    "Collector degrades without Google services; unsupported Fire models and "
    "package visibility remain unknown."
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-fireos-hardware-lab-verification",
        "capability": "Isolated physical Fire OS tablet and Fire TV hardware lab verification (RTE-FIREOS-ARM64-NOTRUN)",
        "reason": (
            "project/platform-matrix.yaml marks Amazon Fire OS as not-yet-verified "
            "(evidence: null) and docs/quality/platform-matrix.md marks RTE-FIREOS-ARM64-NOTRUN "
            "as not_run pending isolated F3 hardware."
        ),
        "contract_reference": "Section 1: Pinned Platform Reference & Matrix Status",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-fireos-package-manager-binder-ipc",
        "capability": "Live Fire OS PackageManager.getInstalledPackages() and <queries> manifest binder IPC",
        "reason": (
            "Offline contract verification supplies synthetic JSON device records; "
            "no physical Fire OS device or emulator is attached."
        ),
        "contract_reference": "Section 4: Package Visibility by Fire OS API Level",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-fireos-build-and-settings-secure",
        "capability": "Live android.os.Build / Build.getSerial() / Settings.Secure.ANDROID_ID framework runtime calls",
        "reason": (
            "Build properties, restricted identifier SecurityException paths, and app-scoped "
            "identifiers are exercised via synthetic fixtures."
        ),
        "contract_reference": "Section 5: Restricted Identifiers, Passive Phase 1, and Three-Collection Isolation",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-fireos-enterprise-dpc-enforcement",
        "capability": "Live Fire OS DevicePolicyManager Device Owner / Profile Owner enrollment and QUERY_ALL_PACKAGES grants",
        "reason": (
            "Enterprise management and QUERY_ALL_PACKAGES exceptions are verified against "
            "synthetic enrollment states rather than live Fire OS MDM/DPC agents."
        ),
        "contract_reference": "Section 4: Package Visibility by Fire OS API Level",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-postgres-three-collections-storage",
        "capability": "Live PostgreSQL user_data, hardware_catalog, and software_catalog schema persistence",
        "reason": (
            "Three-collection boundary isolation is verified via in-memory user_data_record, "
            "catalog_projection(), and validate_catalog_candidate() without database I/O."
        ),
        "contract_reference": "Section 5: PostgreSQL three-collection separation",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
)

ALLOWED_COLLECTOR_STDLIB_IMPORTS = frozenset(
    {
        "__future__",
        "collections",
        "datetime",
        "hashlib",
        "importlib",
        "pathlib",
        "re",
        "sys",
        "typing",
        "uuid",
    }
)

ALLOWED_REGISTRY_STDLIB_IMPORTS = frozenset({"__future__"})

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "aiohttp",
        "ctypes",
        "ftplib",
        "http",
        "httpx",
        "os",
        "pty",
        "requests",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "urllib",
    }
)

FORBIDDEN_RUNTIME_CALLS = frozenset(
    {
        "Popen",
        "call",
        "check_call",
        "check_output",
        "create_connection",
        "eval",
        "exec",
        "popen",
        "run",
        "system",
        "urlopen",
    }
)


def _load_module(module_key: str, path: Path) -> Any:
    """Register a per-WP sys.modules key BEFORE spec.loader.exec_module(mod)."""
    existing = sys.modules.get(module_key)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(module_key, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


android_registry = _load_module(REGISTRY_MODULE_KEY, REGISTRY_PATH)
fireos = _load_module(COLLECTOR_MODULE_KEY, COLLECTOR_PATH)

COLLECTOR_SRC = COLLECTOR_PATH.read_text(encoding="utf-8")
REGISTRY_SRC = REGISTRY_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX_YAML_DOC: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_YAML_PATH.read_text(encoding="utf-8")
)
PLATFORM_MATRIX_MD = PLATFORM_MATRIX_MD_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

FIXTURES_RAW = FIXTURES_PATH.read_text(encoding="utf-8")
EXPECTED_RAW = EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8")
NEGATIVE_RAW = NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
PARENT_CASES_RAW = PARENT_CASES_PATH.read_text(encoding="utf-8")

FIXTURES_DOC: dict[str, Any] = json.loads(FIXTURES_RAW)
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_RAW)
NEGATIVE_DOC: dict[str, Any] = json.loads(NEGATIVE_RAW)
PARENT_CASES_DOC: dict[str, Any] = json.loads(PARENT_CASES_RAW)

IDENTITIES: dict[str, str] = FIXTURES_DOC["identities"]
EXPECTED_BY_ID: dict[str, Any] = EXPECTED_DOC["expected_by_case_id"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


@pytest.fixture(autouse=True)
def _offline_guard() -> Any:
    """Fail closed if any test attempts live network or subprocess execution."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: socket connect forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: urlopen forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess.run forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess.Popen forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "call",
            side_effect=AssertionError("offline contract suite: subprocess.call forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "check_call",
            side_effect=AssertionError("offline contract suite: subprocess.check_call forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "check_output",
            side_effect=AssertionError("offline contract suite: subprocess.check_output forbidden"),
        ),
    ):
        yield


def _assert_valid_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    allowed = set(OBS_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 required keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected v1 keys: {set(envelope) - allowed}"

    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uuid_field], str)
        assert _UUID_RE.fullmatch(envelope[uuid_field]), uuid_field

    assert isinstance(envelope["source_record_id"], str)
    assert 1 <= len(envelope["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(envelope["observed_at"])
    assert _UTC_RE.fullmatch(envelope["ingested_at"])
    assert envelope["observed_at"] <= envelope["ingested_at"]
    assert envelope["schema_version"] == "1.0.0"
    assert envelope["collector_version"] == fireos.COLLECTOR_VERSION
    assert isinstance(envelope["raw_value"], dict)
    assert isinstance(envelope["normalized_value"], dict)
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None

    quality = envelope["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in OBS_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def build_contract_verification_report() -> dict[str, Any]:
    """Return a deterministic verification report for UAD-E11-WP11-T01-ST02 (#808)."""
    return {
        "work_item": "UAD-E11-WP11-T01-ST02",
        "issue": 808,
        "parent_work_item": "UAD-E11-WP11-T01",
        "parent_issue": 782,
        "sibling_fixture_work_item": "UAD-E11-WP11-T01-ST01",
        "sibling_fixture_issue": 807,
        "contract": fireos.CONTRACT_ID,
        "contract_version": fireos.CONTRACT_VERSION,
        "platform_matrix_status": fireos.PINNED_PLATFORM_MATRIX_STATUS,
        "invariant": INVARIANT_STATEMENT,
        "qualified_fireos_versions": sorted(fireos.FIREOS_API_LEVEL_MAP),
        "qualified_fire_models": sorted(fireos.QUALIFIED_FIRE_MODELS),
        "exercised": {
            "st01_cases": len(FIXTURES_DOC["cases"]),
            "parent_record_cases": len(PARENT_CASES_DOC["record_cases"]),
            "st01_collection_refusals": len(NEGATIVE_DOC["collection_refusals"]),
            "st01_passive_phase1_controls": len(NEGATIVE_DOC["passive_phase1_controls"]),
            "st01_unverified_gms_claims": len(NEGATIVE_DOC["unverified_gms_claims"]),
            "st01_invalid_inputs": len(NEGATIVE_DOC["invalid_inputs"]),
            "st01_capability_boundary_controls": len(
                NEGATIVE_DOC["capability_boundary_controls"]
            ),
            "parent_negative_controls": len(PARENT_CASES_DOC["negative_controls"]),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Per-WP module loading, static AST safety, & doc/matrix alignment ----


def test_per_wp_sys_modules_registration_before_exec() -> None:
    assert REGISTRY_MODULE_KEY in sys.modules
    assert COLLECTOR_MODULE_KEY in sys.modules
    assert sys.modules[REGISTRY_MODULE_KEY] is android_registry
    assert sys.modules[COLLECTOR_MODULE_KEY] is fireos
    assert android_registry.__file__ == str(REGISTRY_PATH)
    assert fireos.__file__ == str(COLLECTOR_PATH)
    assert "e11_wp11_dep_android_capability_registry" in sys.modules


def test_collector_and_registry_are_stdlib_only_and_free_of_io_or_control() -> None:
    for label, src, allowed_imports in (
        ("collector", COLLECTOR_SRC, ALLOWED_COLLECTOR_STDLIB_IMPORTS),
        ("registry", REGISTRY_SRC, ALLOWED_REGISTRY_STDLIB_IMPORTS),
    ):
        tree = ast.parse(src)
        imported: set[str] = set()
        called: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called.add(node.func.attr)

        assert imported.isdisjoint(FORBIDDEN_RUNTIME_IMPORTS), (
            label,
            imported & FORBIDDEN_RUNTIME_IMPORTS,
        )
        assert imported <= allowed_imports, (label, imported - allowed_imports)
        assert called.isdisjoint(FORBIDDEN_RUNTIME_CALLS), (
            label,
            called & FORBIDDEN_RUNTIME_CALLS,
        )

    assert "adb " not in COLLECTOR_SRC
    assert "pm uninstall" not in COLLECTOR_SRC


def test_contract_doc_platform_matrix_and_repo_layout_alignment() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for token in (
        "UAD-E11-WP11-T01",
        "UAD-E11-WP11-T01-ST01",
        "UAD-E11-WP11-T01-ST02",
        "#782",
        "#807",
        "#808",
        "collectors/fireos/collector/e11_wp11_fireos_collector.py",
        "collectors/android/platform/capability_registry.py",
        "not-yet-verified",
        "RTE-FIREOS-ARM64-NOTRUN",
        "schemas/observations/v1.json",
        "FireOSCatalogBoundaryError",
    ):
        assert token in CONTRACT_DOC, token

    for url in fireos.REFERENCE_URLS.values():
        assert url in CONTRACT_DOC, url
    for model_code in fireos.QUALIFIED_FIRE_MODELS:
        assert model_code in CONTRACT_DOC, model_code
    for fos_major, profile in fireos.FIREOS_API_LEVEL_MAP.items():
        assert profile["fireos_name"] in CONTRACT_DOC
        assert str(profile["api_level"]) in CONTRACT_DOC
        assert str(fos_major) in CONTRACT_DOC
    for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
        assert gms_cap in CONTRACT_DOC, gms_cap
    for ud_field in fireos.USER_DATA_ONLY_FIELDS:
        if ud_field != "unit_serial":
            assert ud_field in CONTRACT_DOC, ud_field
    assert "unit_serial" in CONTRACT_DOC

    by_platform = {p["platform"]: p for p in PLATFORM_MATRIX_YAML_DOC["platforms"]}
    assert by_platform["Amazon Fire OS"]["status"] == "not-yet-verified"
    assert by_platform["Amazon Fire OS"]["evidence"] is None
    assert "RTE-FIREOS-ARM64-NOTRUN" in PLATFORM_MATRIX_MD
    assert "not_run" in PLATFORM_MATRIX_MD

    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in THREE_COLLECTIONS_DOC


# --- 2. ST01 & parent fixture bundle coverage and synthetic hygiene ---------


def test_st01_and_parent_fixture_bundles_are_synthetic_and_hygienic() -> None:
    for doc in (FIXTURES_DOC, EXPECTED_DOC, NEGATIVE_DOC):
        assert doc["contract"] == fireos.CONTRACT_ID
        assert doc["work_item"] == "UAD-E11-WP11-T01-ST01"
        assert doc["issue"] == 807
        assert doc["parent_work_item"] == "UAD-E11-WP11-T01"
        assert doc["parent_issue"] == 782
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert PARENT_CASES_DOC["contract"] == fireos.CONTRACT_ID
    assert PARENT_CASES_DOC["work_item"] == "UAD-E11-WP11-T01"
    assert PARENT_CASES_DOC["synthetic"] is True

    assert IDENTITIES["collector_host"].endswith(".example.invalid")
    assert IDENTITIES["mdm_host"].endswith(".example.invalid")

    case_ids = [c["id"] for c in FIXTURES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(EXPECTED_BY_ID)

    categories = {c["category"] for c in FIXTURES_DOC["cases"]}
    assert {
        "two_api_levels_no_gms",
        "package_visibility_boundary",
        "enterprise_enrollment",
        "unsupported_fire_model",
    } <= categories

    no_gms_api_levels = {
        c["input"]["api_level"]
        for c in FIXTURES_DOC["cases"]
        if c["category"] == "two_api_levels_no_gms"
    }
    assert no_gms_api_levels == {22, 25, 28, 30}
    for case in FIXTURES_DOC["cases"]:
        assert case["input"]["google_services_present"] is False

    assert "02:00:00:" in FIXTURES_RAW
    assert ".example.invalid" in FIXTURES_RAW
    assert "EXAMPLE-" in FIXTURES_RAW
    assert "SYNTH-" in FIXTURES_RAW

    for label, text in (
        ("fixtures.json", FIXTURES_RAW),
        ("expected_output.json", EXPECTED_RAW),
        ("negative_controls.json", NEGATIVE_RAW),
        ("cases.json", PARENT_CASES_RAW),
        ("self", Path(__file__).read_text(encoding="utf-8")),
    ):
        assert not _LOCAL_HOME_RE.search(text), label
        assert not _PRIVATE_KEY_RE.search(text), label
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), label
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), label


# --- 3. Full ST01 & parent fixture replay against real collector ------------


@pytest.mark.parametrize(
    "case",
    FIXTURES_DOC["cases"],
    ids=[c["id"] for c in FIXTURES_DOC["cases"]],
)
def test_st01_fixture_case_verifies_against_real_collector(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]

    result = fireos.qualify_and_collect_fireos_record(case["input"])
    repeat = fireos.qualify_and_collect_fireos_record(copy.deepcopy(case["input"]))
    assert result == repeat

    assert result["contract"] == fireos.CONTRACT_ID
    assert result["contract_version"] == fireos.CONTRACT_VERSION
    assert result["synthetic"] is True
    assert result["collection_status"] == expected["collection_status"]
    assert result["reason_code"] == expected["reason_code"]
    assert result["google_services_status"] == expected["google_services_status"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["platform_matrix_status"] == "not-yet-verified"

    qual = result["qualification"]
    assert qual["model_qualification_status"] == expected["model_qualification_status"]
    assert qual["hardware_profile_status"] == expected["hardware_profile_status"]
    assert qual["fireos_compatibility_status"] == expected["fireos_compatibility_status"]
    assert qual["inferred"] is False

    pkg_vis = result["package_visibility"]
    for key, exp_val in expected["package_visibility"].items():
        assert pkg_vis[key] == exp_val, (case["id"], key)

    user_rec = result["user_data_record"]
    assert user_rec["collection"] == "user_data"
    assert user_rec["tenant_id"] == case["input"]["tenant_id"]
    assert user_rec["device_id"] == case["input"]["device_id"]
    observed_names = [p["package_name"] for p in user_rec["visible_packages"]]
    assert observed_names == expected["visible_package_names"]
    for excluded_pkg in expected["excluded_undeclared_packages"]:
        assert excluded_pkg not in observed_names

    assert result["redacted_fields"] == expected["redacted_fields"]
    assert user_rec["redacted_fields"] == expected["redacted_fields"]
    assert user_rec["omitted_restricted_fields"] == expected["omitted_restricted_fields"]
    assert sorted(user_rec["identifiers"]) == sorted(expected["user_data_identifier_keys"])
    for redacted_key in expected["redacted_fields"]:
        assert redacted_key not in user_rec["identifiers"]

    for cap_id, exp_status in expected["expected_capability_statuses"].items():
        cap = result["capabilities"][cap_id]
        assert cap["status"] == exp_status, (case["id"], cap_id, cap)
        assert cap["inferred"] is False

    for cap_id, exp_reason in expected["expected_reason_codes"].items():
        assert result["capabilities"][cap_id]["evidence"]["reason_code"] == exp_reason

    for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
        gms_res = result["capabilities"][gms_cap]
        assert gms_res["status"] == "unsupported"
        assert gms_res["degraded"] is True
        assert gms_res["inferred"] is False
        assert gms_res["evidence"]["reason_code"] == "google_services_unavailable"

    env = result["observation_envelope"]
    _assert_valid_v1_envelope(env)
    assert env["quality"]["state"] == expected["quality_state"]
    for reason in expected["required_degraded_reasons"]:
        assert reason in env["quality"]["reasons"]
    for redacted_key in expected["redacted_fields"]:
        assert env["raw_value"]["identifiers"][redacted_key] == "[REDACTED-SYNTHETIC]"

    expected_digest = hashlib.sha256(
        (
            f"{case['input']['tenant_id']}:{case['input']['device_id']}:"
            f"{case['input']['fireos_major']}:{case['input']['api_level']}:"
            f"{case['input']['observed_at']}"
        ).encode("utf-8")
    ).hexdigest()[:16]
    assert env["source_record_id"].endswith(f":{expected_digest}")

    projection = fireos.catalog_projection(result)
    hw_cat = projection["hardware_catalog"]
    sw_cat = projection["software_catalog"]
    assert hw_cat == expected["hardware_catalog_projection"]
    assert sw_cat == expected["software_catalog_projection"]
    assert set(hw_cat).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)
    for sw_entry in sw_cat:
        assert set(sw_entry).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)
        assert isinstance(sw_entry["version_code"], int) and not isinstance(
            sw_entry["version_code"], bool
        )
        assert isinstance(sw_entry["version_name"], str) and sw_entry["version_name"]

    catalog_dump = json.dumps({"hw": hw_cat, "sw": sw_cat}, sort_keys=True)
    for ident_key, ident_val in case["input"].get("identifiers", {}).items():
        assert str(ident_val) not in catalog_dump, ident_key
    assert case["input"]["tenant_id"] not in catalog_dump
    assert case["input"]["device_id"] not in catalog_dump


@pytest.mark.parametrize(
    "case",
    PARENT_CASES_DOC["record_cases"],
    ids=[c["id"] for c in PARENT_CASES_DOC["record_cases"]],
)
def test_parent_record_case_verifies_against_real_collector(case: dict[str, Any]) -> None:
    expected = case["expected"]
    res = fireos.qualify_and_collect_fireos_record(case["input"])

    assert res["synthetic"] is True
    assert res["collection_status"] == expected["collection_status"]
    assert res["google_services_status"] == expected["google_services_status"]
    assert res["passive_discovery_only"] is True
    assert res["compute_opt_in_granted"] is False
    assert res["qualification"]["model_qualification_status"] == expected["model_qualification_status"]
    assert res["qualification"]["inferred"] is False

    pkg_vis = res["package_visibility"]
    assert pkg_vis["status"] == expected["package_visibility_status"]
    assert pkg_vis["visibility_limited"] is expected["visibility_limited"]
    assert pkg_vis["undeclared_packages_visibility"] == expected["undeclared_packages_visibility"]
    assert pkg_vis["cross_profile_visibility"] == expected["cross_profile_visibility"]

    user_rec = res["user_data_record"]
    assert [p["package_name"] for p in user_rec["visible_packages"]] == expected["visible_package_names"]
    assert res["redacted_fields"] == expected["redacted_fields"]
    for cap_id, status in expected["expected_capability_statuses"].items():
        assert res["capabilities"][cap_id]["status"] == status
        assert res["capabilities"][cap_id]["inferred"] is False
    for cap_id, reason in expected.get("expected_reason_codes", {}).items():
        assert res["capabilities"][cap_id]["evidence"]["reason_code"] == reason

    env = res["observation_envelope"]
    _assert_valid_v1_envelope(env)
    assert env["quality"]["state"] == expected["quality_state"]

    proj = fireos.catalog_projection(res)
    assert set(proj["hardware_catalog"]).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)
    for sw_entry in proj["software_catalog"]:
        assert set(sw_entry).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)


# --- 4. Package-specific invariants & API-level matrix ----------------------


def test_collector_degrades_without_gms_and_qualifies_pinned_fire_models() -> None:
    by_id = {c["id"]: c for c in FIXTURES_DOC["cases"]}

    # Multi-API-level no-GMS progression: API 22, 25, 28, 30 all degrade cleanly
    # while continuing to collect AOSP passive fields and app-scoped identities.
    for case_id, expected_api, expected_fos in (
        ("st01-fireos5-api22-no-gms-legacy-tv", 22, 5),
        ("st01-fireos6-api25-no-gms-tablet", 25, 6),
        ("st01-fireos7-api28-no-gms-hd10", 28, 7),
        ("st01-fireos8-api30-no-gms-filtered-visibility", 30, 8),
    ):
        case = by_id[case_id]
        res = fireos.qualify_and_collect_fireos_record(case["input"])
        assert res["collection_status"] == "degraded"
        assert res["google_services_status"] == "unavailable"
        assert res["observation_envelope"]["normalized_value"]["api_level"] == expected_api
        assert res["observation_envelope"]["normalized_value"]["fireos_major"] == expected_fos
        assert "build.MODEL" in res["user_data_record"]["build_fields"]
        assert "enrollment_uuid" in res["user_data_record"]["identifiers"]
        assert "android_id" in res["user_data_record"]["identifiers"]
        for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
            assert res["capabilities"][gms_cap]["status"] == "unsupported"
            assert res["capabilities"][gms_cap]["degraded"] is True
            assert res["capabilities"][gms_cap]["inferred"] is False

    # Every bounded synthetic Fire model qualifies only at its mapped Fire OS major & API level.
    for model_code, profile in fireos.QUALIFIED_FIRE_MODELS.items():
        qual = fireos.qualify_fireos_device(
            manufacturer="Amazon",
            model=model_code,
            fireos_major=profile["fireos_major"],
            api_level=profile["expected_api_level"],
        )
        assert qual["model_qualification_status"] == "qualified_offline_synthetic", model_code
        assert qual["hardware_profile_status"] == "qualified_offline_synthetic", model_code
        assert qual["fireos_compatibility_status"] == "qualified_baseline", model_code
        assert qual["inferred"] is False, model_code


def test_unsupported_fire_models_and_visibility_remain_explicitly_unknown() -> None:
    by_id = {c["id"]: c for c in FIXTURES_DOC["cases"]}

    # Unrecognized model, unmapped Fire OS version, and Fire OS/API mismatch all stay unknown.
    for case_id, expected_reason in (
        ("st01-unsupported-fire-model-unknown", "unsupported_fire_model"),
        ("st01-unsupported-fireos-version-unknown", "unsupported_fireos_version"),
        ("st01-fireos-api-level-mismatch-unknown", "fireos_api_level_mismatch"),
    ):
        res = fireos.qualify_and_collect_fireos_record(by_id[case_id]["input"])
        assert res["collection_status"] == "degraded"
        assert res["reason_code"] == expected_reason
        assert res["qualification"]["model_qualification_status"] == "unknown"
        assert res["qualification"]["hardware_profile_status"] == "unknown"
        assert res["qualification"]["fireos_compatibility_status"] == "unknown"
        assert res["qualification"]["inferred"] is False
        assert res["package_visibility"]["status"] == "unknown"
        assert res["package_visibility"]["visibility_limited"] is True
        assert res["package_visibility"]["undeclared_packages_visibility"] == "unknown"
        assert res["package_visibility"]["cross_profile_visibility"] == "unknown"
        assert res["user_data_record"]["visible_packages"] == []
        assert res["capabilities"]["package_visibility_queries"]["status"] == "unknown"
        assert res["capabilities"]["package_visibility_query_all"]["status"] == "unknown"
        assert res["observation_envelope"]["quality"]["state"] == "unknown"

        proj = fireos.catalog_projection(res)
        assert proj["hardware_catalog"]["model"] == "unknown"
        assert proj["hardware_catalog"]["hardware"] == "unknown"
        assert proj["hardware_catalog"]["model_qualification_status"] == "unknown"
        assert proj["hardware_catalog"]["catalog_id"] is None
        assert proj["software_catalog"] == []

    # Direct qualification mismatch: Fire OS 7 model claiming Fire OS 8 / API 30.
    mismatch = fireos.qualify_fireos_device(
        manufacturer="Amazon",
        model="KFONWI-SYNTH",
        fireos_major=8,
        api_level=30,
    )
    assert mismatch["model_qualification_status"] == "unknown"
    assert mismatch["hardware_profile_status"] == "unknown"
    assert mismatch["reason_code"] == "fireos_model_api_mismatch"
    assert mismatch["inferred"] is False

    # API 30 filtered package visibility: undeclared packages remain unknown, never uninstalled.
    filtered_res = fireos.qualify_and_collect_fireos_record(
        by_id["st01-fireos8-api30-no-gms-filtered-visibility"]["input"]
    )
    pkg_vis = filtered_res["package_visibility"]
    assert pkg_vis["status"] == "unknown"
    assert pkg_vis["visibility_limited"] is True
    assert pkg_vis["undeclared_packages_visibility"] == "unknown"
    assert pkg_vis["cross_profile_visibility"] == "unknown"
    assert pkg_vis["unenumerated_package_count_known"] is False
    assert pkg_vis["filtered_out_in_fixture_count"] == 1
    assert "uninstalled" not in json.dumps(filtered_res).lower()


# --- 5. Explicit unknown / denied / restricted / unsupported separation ------


def test_explicit_unknown_denied_restricted_and_unsupported_separation() -> None:
    by_id = {c["id"]: c for c in FIXTURES_DOC["cases"]}
    refusals = {c["id"]: c for c in NEGATIVE_DOC["collection_refusals"]}

    # 1) Denied: consent revoked fails closed with collection_status="denied" and zero envelopes.
    denied_res = fireos.qualify_and_collect_fireos_record(
        refusals["st01-neg-consent-revoked"]["input"]
    )
    assert denied_res["collection_status"] == "denied"
    assert denied_res["reason_code"] == "consent_revoked"
    assert denied_res["user_data_record"] is None
    assert denied_res["observation_envelope"] is None

    # 2) Unsupported (collection): non-Amazon OEM fails closed with collection_status="unsupported".
    non_fire_res = fireos.qualify_and_collect_fireos_record(
        refusals["st01-neg-non-fireos-manufacturer"]["input"]
    )
    assert non_fire_res["collection_status"] == "unsupported"
    assert non_fire_res["reason_code"] == "non_fireos_manufacturer"
    assert non_fire_res["user_data_record"] is None
    assert non_fire_res["observation_envelope"] is None

    # 3) Unknown (model/visibility): unsupported Fire model stays "unknown" (never "denied").
    unk_res = fireos.qualify_and_collect_fireos_record(
        by_id["st01-unsupported-fire-model-unknown"]["input"]
    )
    assert unk_res["collection_status"] == "degraded"
    assert unk_res["qualification"]["model_qualification_status"] == "unknown"
    assert unk_res["package_visibility"]["status"] == "unknown"
    assert unk_res["capabilities"]["package_visibility_queries"]["status"] == "unknown"

    # 4) Restricted (permission/management): unmanaged QUERY_ALL_PACKAGES on Fire OS
    #    translates Play policy reason to "enterprise_management_required".
    unmanaged_res = fireos.qualify_and_collect_fireos_record(
        by_id["st01-fireos8-api30-no-gms-query-all-unmanaged"]["input"]
    )
    qall_cap = unmanaged_res["capabilities"]["package_visibility_query_all"]
    assert qall_cap["status"] == "restricted"
    assert qall_cap["evidence"]["reason_code"] == "enterprise_management_required"
    assert unmanaged_res["package_visibility"]["status"] == "unknown"

    # 5) Exact API boundaries: SUPPORTED_ABIS (20 vs 21), android_id (2 vs 3),
    #    build_serial target_sdk (25 vs 26), DO/PO serial exception (28 vs 29).
    assert (
        fireos.resolve_fireos_capability(
            "build.SUPPORTED_ABIS", api_level=20, target_sdk=20, fireos_major=5
        )["status"]
        == "unsupported"
    )
    assert (
        fireos.resolve_fireos_capability(
            "build.SUPPORTED_ABIS", api_level=21, target_sdk=21, fireos_major=5
        )["status"]
        == "available"
    )
    assert (
        fireos.resolve_fireos_capability(
            "android_id", api_level=2, target_sdk=2
        )["status"]
        == "unsupported"
    )
    assert (
        fireos.resolve_fireos_capability(
            "android_id", api_level=3, target_sdk=3
        )["status"]
        == "available"
    )
    assert (
        fireos.resolve_fireos_capability(
            "build_serial", api_level=25, target_sdk=25, fireos_major=6
        )["status"]
        == "available"
    )
    assert (
        fireos.resolve_fireos_capability(
            "build_serial", api_level=26, target_sdk=26, fireos_major=6
        )["status"]
        == "restricted"
    )
    assert (
        fireos.resolve_fireos_capability(
            "build_serial",
            api_level=28,
            target_sdk=28,
            fireos_major=7,
            enrollment="profile_owner",
        )["status"]
        == "restricted"
    )
    assert (
        fireos.resolve_fireos_capability(
            "build_serial",
            api_level=29,
            target_sdk=29,
            fireos_major=8,
            enrollment="device_owner",
        )["status"]
        == "available"
    )

    # 6) Out-of-scope capability returns explicit unsupported + unknown_capability.
    out_of_scope = fireos.resolve_fireos_capability(
        "ios_app_attest", api_level=30, target_sdk=30, fireos_major=8
    )
    assert out_of_scope["status"] == "unsupported"
    assert out_of_scope["inferred"] is False
    assert out_of_scope["evidence"]["reason_code"] == "unknown_capability"


# --- 6. ST01 & parent negative controls and zero device-control commands ----


@pytest.mark.parametrize(
    "control",
    NEGATIVE_DOC["collection_refusals"]
    + [c for c in PARENT_CASES_DOC["negative_controls"] if c["kind"] == "collection_refusal"],
    ids=[c["id"] for c in NEGATIVE_DOC["collection_refusals"]]
    + [
        f"parent:{c['id']}"
        for c in PARENT_CASES_DOC["negative_controls"]
        if c["kind"] == "collection_refusal"
    ],
)
def test_negative_controls_collection_refusals(control: dict[str, Any]) -> None:
    result = fireos.qualify_and_collect_fireos_record(control["input"])
    expected = control["expected"]
    assert result["collection_status"] == expected["collection_status"]
    assert result["reason_code"] == expected["reason_code"]
    assert (result["user_data_record"] is None) is expected["user_data_record_is_none"]
    assert (result["observation_envelope"] is None) is expected["observation_envelope_is_none"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False

    projection = fireos.catalog_projection(result)
    assert projection["hardware_catalog"] is None
    assert projection["software_catalog"] == []


def test_negative_controls_zero_device_control_commands_enforced() -> None:
    control = NEGATIVE_DOC["passive_phase1_controls"][0]
    parent_control = next(
        c for c in PARENT_CASES_DOC["negative_controls"] if c["kind"] == "passive_phase1_control"
    )
    assert set(control["actions"]) == fireos.CONTROL_CAPABILITIES
    assert set(parent_control["actions"]) == fireos.CONTROL_CAPABILITIES

    base_input = copy.deepcopy(FIXTURES_DOC["cases"][0]["input"])
    base_input["requested_actions"] = control["actions"]
    result = fireos.qualify_and_collect_fireos_record(base_input)

    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert "passive_phase1_control_refused" in result["degraded_reasons"]

    refusals = result["user_data_record"]["passive_refusals"]
    assert len(refusals) == len(control["actions"])
    for refusal in refusals:
        assert refusal["status"] == "unsupported"
        assert refusal["degraded"] is False
        assert refusal["inferred"] is False
        assert refusal["evidence"]["reason_code"] == "passive_phase1_violation"


@pytest.mark.parametrize(
    "control",
    NEGATIVE_DOC["unverified_gms_claims"]
    + [c for c in PARENT_CASES_DOC["negative_controls"] if c["kind"] == "unverified_gms_claim"],
    ids=[c["id"] for c in NEGATIVE_DOC["unverified_gms_claims"]]
    + [
        f"parent:{c['id']}"
        for c in PARENT_CASES_DOC["negative_controls"]
        if c["kind"] == "unverified_gms_claim"
    ],
)
def test_negative_controls_unverified_gms_claims_never_promoted(
    control: dict[str, Any],
) -> None:
    result = fireos.qualify_and_collect_fireos_record(control["input"])
    expected = control["expected"]
    assert result["collection_status"] == expected["collection_status"]
    assert result["google_services_status"] == expected["google_services_status"]
    assert "fireos_gms_not_supported" in result["degraded_reasons"]

    for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
        res = result["capabilities"][gms_cap]
        assert res["status"] == expected["gms_capability_status"]
        assert res["degraded"] is True
        assert res["inferred"] is False
        assert res["evidence"]["reason_code"] == expected["gms_reason_code"]

    if "visible_package_names" in expected:
        visible_names = [p["package_name"] for p in result["user_data_record"]["visible_packages"]]
        assert visible_names == expected["visible_package_names"]
        for gms_pkg in expected["excluded_gms_packages"]:
            assert gms_pkg not in visible_names


@pytest.mark.parametrize(
    "control",
    NEGATIVE_DOC["invalid_inputs"]
    + [c for c in PARENT_CASES_DOC["negative_controls"] if c["kind"] == "invalid_input"],
    ids=[c["id"] for c in NEGATIVE_DOC["invalid_inputs"]]
    + [
        f"parent:{c['id']}"
        for c in PARENT_CASES_DOC["negative_controls"]
        if c["kind"] == "invalid_input"
    ],
)
def test_negative_controls_invalid_inputs_fail_closed(control: dict[str, Any]) -> None:
    payload = copy.deepcopy(FIXTURES_DOC["cases"][0]["input"])
    payload.update(control["override"])
    with pytest.raises(fireos.FireOSContractError, match=control["expected_error"]):
        fireos.qualify_and_collect_fireos_record(payload)


def test_additional_input_and_type_guards_fail_closed() -> None:
    base = copy.deepcopy(FIXTURES_DOC["cases"][0]["input"])

    with pytest.raises(fireos.FireOSContractError, match="record must be a mapping"):
        fireos.qualify_and_collect_fireos_record(["not-a-mapping"])  # type: ignore[arg-type]

    for bad_override, pattern in (
        ({"observed_at": "2026-12-07 10:00:00"}, "ISO-8601 UTC timestamp"),
        ({"ingested_at": "2026-99-99T10:00:00Z"}, "not a valid UTC timestamp"),
        ({"permissions": "android.permission.QUERY_ALL_PACKAGES"}, "permissions must be"),
        ({"declared_queries": "com.example.pkg"}, "declared_queries must be"),
        ({"build_fields": ["not-a-mapping"]}, "build_fields must be a mapping"),
        ({"identifiers": ["not-a-mapping"]}, "identifiers must be a mapping"),
        ({"requested_actions": "device_control"}, "requested_actions must be"),
        ({"installed_packages": ["not-an-object"]}, "must be an object"),
        (
            {
                "installed_packages": [
                    {"package_name": " ", "version_name": "1.0", "version_code": 1}
                ]
            },
            "package_name must be a non-empty string",
        ),
        (
            {
                "installed_packages": [
                    {"package_name": "com.example.app", "version_name": "", "version_code": 1}
                ]
            },
            "version_name must be a non-empty string",
        ),
        (
            {
                "installed_packages": [
                    {"package_name": "com.example.app", "version_name": "1.0", "version_code": 0}
                ]
            },
            "version_code must be an integer >= 1",
        ),
    ):
        payload = copy.deepcopy(base)
        payload.update(bad_override)
        with pytest.raises(fireos.FireOSContractError, match=pattern):
            fireos.qualify_and_collect_fireos_record(payload)

    with pytest.raises(fireos.FireOSContractError, match="invalid api_level"):
        fireos.qualify_fireos_device(
            manufacturer="Amazon", model="AFTT-SYNTH", fireos_major=5, api_level=0
        )
    with pytest.raises(fireos.FireOSContractError, match="invalid api_level"):
        fireos.resolve_fireos_capability("build.MODEL", api_level=0, target_sdk=22)
    with pytest.raises(fireos.FireOSContractError, match="invalid target_sdk"):
        fireos.resolve_fireos_capability("build.MODEL", api_level=22, target_sdk=True)  # type: ignore[arg-type]
    with pytest.raises(fireos.FireOSContractError, match="unsupported enrollment"):
        fireos.resolve_fireos_capability(
            "build.MODEL", api_level=22, target_sdk=22, enrollment="mdm_apple"
        )


@pytest.mark.parametrize(
    "control",
    NEGATIVE_DOC["capability_boundary_controls"],
    ids=[c["id"] for c in NEGATIVE_DOC["capability_boundary_controls"]],
)
def test_negative_controls_capability_boundaries(control: dict[str, Any]) -> None:
    res = fireos.resolve_fireos_capability(
        control["capability_id"],
        api_level=control["api_level"],
        target_sdk=control["target_sdk"],
        fireos_major=control["fireos_major"],
        model_qualified=control["model_qualified"],
        permissions=control["permissions"],
        enrollment=control["enrollment"],
    )
    assert res["status"] == control["expected_status"]
    assert res["evidence"]["reason_code"] == control["expected_reason_code"]
    assert res["inferred"] is control["expected_inferred"]


def test_negative_controls_three_collection_catalog_boundary() -> None:
    boundary = NEGATIVE_DOC["catalog_boundary_controls"]
    assert boundary["synthetic"] is True
    assert set(boundary["forbidden_user_data_fields"]) == fireos.USER_DATA_ONLY_FIELDS

    for field in boundary["forbidden_user_data_fields"]:
        for target in ("hardware_catalog", "software_catalog"):
            with pytest.raises(fireos.FireOSCatalogBoundaryError):
                fireos.validate_catalog_candidate(
                    {"model": "KFRAWI-SYNTH", field: "synthetic-leak-check"},
                    target_catalog=target,
                )

    for bad_target in boundary["invalid_target_catalogs"]:
        with pytest.raises(fireos.FireOSContractError, match="invalid target_catalog"):
            fireos.validate_catalog_candidate({"model": "KFRAWI-SYNTH"}, target_catalog=bad_target)

    with pytest.raises(fireos.FireOSContractError, match="catalog candidate must be a mapping"):
        fireos.validate_catalog_candidate(["not-a-mapping"], target_catalog="hardware_catalog")  # type: ignore[arg-type]


# --- 7. Explicit unexercised-capability reporting ---------------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP11-T01-ST02"
    assert report["issue"] == 808
    assert report["parent_work_item"] == "UAD-E11-WP11-T01"
    assert report["parent_issue"] == 782
    assert report["sibling_fixture_work_item"] == "UAD-E11-WP11-T01-ST01"
    assert report["sibling_fixture_issue"] == 807
    assert report["contract"] == fireos.CONTRACT_ID
    assert report["platform_matrix_status"] == "not-yet-verified"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["qualified_fireos_versions"] == [5, 6, 7, 8]
    assert report["qualified_fire_models"] == sorted(fireos.QUALIFIED_FIRE_MODELS)
    assert report["offline_only"] is True
    assert report["live_device_used"] is False
    assert report["device_runtime_proven"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True

    assert report["exercised"] == {
        "st01_cases": 10,
        "parent_record_cases": 8,
        "st01_collection_refusals": 2,
        "st01_passive_phase1_controls": 1,
        "st01_unverified_gms_claims": 1,
        "st01_invalid_inputs": 12,
        "st01_capability_boundary_controls": 5,
        "parent_negative_controls": 10,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 5
    ids = [entry["id"] for entry in unexercised]
    assert len(ids) == len(set(ids))
    for entry in unexercised:
        assert entry["id"]
        assert entry["capability"]
        assert entry["reason"]
        assert entry["contract_reference"]
        assert entry["status"] == "unexercised_offline"
        assert entry["device_runtime_proven"] is False
