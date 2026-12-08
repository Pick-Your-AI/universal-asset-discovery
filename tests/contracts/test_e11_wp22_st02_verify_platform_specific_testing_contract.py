"""Offline contract verification suite for UAD-E11-WP22-T01-ST02 (#870).

Verifies the E11-22 Platform-specific testing contract
(``docs/architecture/contracts/e11-22-testing-platform.md``) and the parent T01
collector modules:
  - ``collectors/testing/platform/e11_wp22_platform_contract_policy.py``
  - ``collectors/testing/platform/e11_wp22_platform_contract_harness.py``

against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/testing/platform/`` (#869), as well as the parent
fixture bundle ``collectors/testing/platform/e11_wp22_platform_fixtures.json``
(#845).

Package-specific invariant:
    Device/API fixtures cover managed and unmanaged behavior; device-runtime
    proof is never inferred from mock results.

Enforces:
    - All ST01 target cases, filtered-run scenarios, probe-mismatch scenario,
      expected outputs, JUnit XML outputs, and parent bundle targets against the
      real harness and policy modules.
    - All ST01 negative controls (35 bundle/target rejections, target-filter
      rejection, 7 receipt tamper/forgery controls, 14 catalog-admission
      controls) and parent negative controls fail closed with exact codes and
      never echo secrets.
    - Explicit separation of ``unknown`` (uncertain/unmapped/sandbox-isolated)
      from ``restricted``/denied (``permission_denied`` and policy exclusions),
      ``unavailable``, ``unsupported``, and malformed/rejected contract errors,
      with zero fabrication or inference.
    - Strict PostgreSQL three-collection separation (``user_data``,
      ``hardware_catalog``, ``software_catalog``), canonical
      ``schemas/observations/v1.json`` envelopes, and SHA-256 lineage.
    - Zero device-control commands (ADR 0002 passive-only) at runtime and via
      static AST inspection, plus explicit reporting of unexercised live-device,
      MDM/enterprise-lab, host-OS, and database capabilities.

Python 3.12+ standard library + pytest only; 100% offline, synthetic data only.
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
import urllib.request
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]

COLLECTOR_DIR = ROOT / "collectors" / "testing" / "platform"
POLICY_PATH = COLLECTOR_DIR / "e11_wp22_platform_contract_policy.py"
HARNESS_PATH = COLLECTOR_DIR / "e11_wp22_platform_contract_harness.py"
PARENT_FIXTURES_PATH = COLLECTOR_DIR / "e11_wp22_platform_fixtures.json"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "testing" / "platform"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_EXPECTED_PATH = FIXTURE_DIR / "expected_output.json"
ST01_NEGATIVES_PATH = FIXTURE_DIR / "negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-22-testing-platform.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_SUPPORT_PATH = ROOT / "docs" / "architecture" / "platform-support.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

POLICY_MODULE_KEY = "uad_e11_wp22_st02_platform_contract_policy"
HARNESS_MODULE_KEY = "uad_e11_wp22_st02_platform_contract_harness"

INVARIANT_STATEMENT = (
    "Device/API fixtures cover managed and unmanaged behavior; "
    "device-runtime proof is never inferred from mock results."
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/(?:Users|home)/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")

ALLOWED_SELF_AND_COLLECTOR_IMPORTS = frozenset(
    {
        "__future__",
        "ast",
        "collections",
        "copy",
        "dataclasses",
        "datetime",
        "hashlib",
        "importlib",
        "json",
        "os",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "subprocess",
        "sys",
        "types",
        "typing",
        "urllib",
        "xml",
    }
)
FORBIDDEN_COLLECTOR_MODULES = frozenset(
    {
        "aiohttp",
        "ctypes",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "pty",
        "requests",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "urllib",
    }
)
FORBIDDEN_CONTROL_OR_IO_CALLS = frozenset(
    {
        "Popen",
        "bind",
        "call",
        "check_call",
        "check_output",
        "connect",
        "create_connection",
        "eval",
        "exec",
        "listen",
        "popen",
        "run",
        "socket",
        "system",
        "urlopen",
    }
)
FORBIDDEN_DEVICE_CONTROL_SNIPPETS = (
    "adb ",
    "xcrun ",
    "devicectl ",
    "idevice",
    "osascript ",
    "powershell",
    "systemctl ",
    "dpm ",
    "pm install",
    "pm uninstall",
)

# Disjoint semantic buckets enforcing unknown vs denied/restricted vs unavailable separation.
DENIED_OR_RESTRICTED_REASON_CODES = frozenset(
    {
        "permission_denied",
        "secret_and_privilege_excluded",
        "vendor_policy_restricted",
        "unit_identifier_redacted",
        "randomized_mac_not_unit_id",
        "byod_managed_apps_only",
        "hardware_identifiers_withheld",
    }
)
UNAVAILABLE_REASON_CODES = frozenset(
    {
        "namespace_isolated",
        "app_sandbox_isolation",
        "unmanaged_device",
    }
)
UNKNOWN_REASON_CODES = frozenset(
    {
        "cross_profile_isolation",
        "unmanaged_chromeos",
        "missing_device_tree",
        "driver_store_unprivileged",
        "outside_oid_allowlist",
        "outside_enterprise_report_scope",
        "profile_boundary_isolated",
        "no_bitwise_guessing",
    }
)

# Explicit record of capabilities intentionally unexercised in offline CI verification.
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-device-runtime-execution",
        "capability": (
            "Live device runtime collection across Android, iPhone, iPad, ChromeOS, "
            "and owner-authorized SNMPv3 network appliances"
        ),
        "native_skip_reasons": ["offline_harness_no_device_runtime"],
        "reason": (
            "Offline CI harness replays synthetic JSON fixtures only; zero live "
            "devices, USB/ADB bridges, or SNMP sockets are contacted."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-22-testing-platform.md",
    },
    {
        "id": "isolated-physical-hardware-lab",
        "capability": (
            "Isolated physical hardware lab replay for Amazon Fire OS and "
            "Raspberry Pi board revisions / Device Tree nodes"
        ),
        "native_skip_reasons": ["requires_isolated_hardware_lab"],
        "reason": (
            "Fire OS launcher visibility and Raspberry Pi /proc/device-tree "
            "checks require approved isolated hardware outside CI."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/testing/platform/e11_wp22_platform_contract_policy.py",
    },
    {
        "id": "authorized-mdm-and-enterprise-enrollment-labs",
        "capability": (
            "Live Apple Supervised/BYOD MDM replay and Google Device Owner / "
            "Chrome Enterprise Management API verification"
        ),
        "native_skip_reasons": [
            "requires_authorized_mdm_lab",
            "requires_enterprise_enrollment_lab",
        ],
        "reason": (
            "MDM and enterprise enrollment flows are validated from sanitized "
            "synthetic fixtures without live APNs, MDM tenants, or Google Workspace."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "tests/fixtures/uad/e11/testing/platform/cases.json",
    },
    {
        "id": "cross-os-architecture-and-native-os-permissions",
        "capability": (
            "Host OS/architecture-specific native checks (Windows x86-64/ARM64, "
            "Linux ARM64, macOS Intel/Apple Silicon, osquery daemon, privileged DMI/SMART)"
        ),
        "native_skip_reasons": [
            "host_platform_mismatch",
            "missing_native_tooling",
            "os_permission_unavailable_offline",
        ],
        "reason": (
            "Offline verification enforces honest per-target skipped_native "
            "receipts and JUnit <skipped> nodes without claiming native passes."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/testing/platform/e11_wp22_platform_contract_harness.py",
    },
    {
        "id": "live-postgres-three-collections-and-phase2-compute-opt-in",
        "capability": (
            "Live PostgreSQL user_data/hardware_catalog/software_catalog persistence "
            "and separate Phase 2 compute participation opt-in"
        ),
        "native_skip_reasons": ["offline_harness_no_device_runtime"],
        "reason": (
            "Catalog isolation is verified in-memory via catalog_admission() and "
            "catalog_projection(); passive Phase 1 enforces compute_opt_in_granted=False."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
)


def _load_module(
    module_key: str,
    path: Path,
    *,
    temp_aliases: dict[str, ModuleType] | None = None,
) -> ModuleType:
    """Register per-WP sys.modules key before spec.loader.exec_module(mod)."""
    existing = sys.modules.get(module_key)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(module_key, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod

    sentinel = object()
    saved: dict[str, Any] = {}
    if temp_aliases:
        for alias, target in temp_aliases.items():
            saved[alias] = sys.modules.get(alias, sentinel)
            sys.modules[alias] = target
    try:
        spec.loader.exec_module(mod)
    finally:
        for alias, prev in saved.items():
            if prev is sentinel:
                sys.modules.pop(alias, None)
            else:
                sys.modules[alias] = prev
    return mod


policy = _load_module(POLICY_MODULE_KEY, POLICY_PATH)
harness = _load_module(
    HARNESS_MODULE_KEY,
    HARNESS_PATH,
    temp_aliases={"e11_wp22_platform_contract_policy": policy},
)
PlatformContractError = harness.PlatformContractError

ST01_CASES_RAW: str = ST01_CASES_PATH.read_text(encoding="utf-8")
ST01_EXPECTED_RAW: str = ST01_EXPECTED_PATH.read_text(encoding="utf-8")
ST01_NEGATIVES_RAW: str = ST01_NEGATIVES_PATH.read_text(encoding="utf-8")
PARENT_FIXTURES_RAW: str = PARENT_FIXTURES_PATH.read_text(encoding="utf-8")

ST01_CASES_DOC: dict[str, Any] = harness.load_fixtures(ST01_CASES_PATH)
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_RAW)
ST01_NEGATIVES_DOC: dict[str, Any] = json.loads(ST01_NEGATIVES_RAW)
PARENT_FIXTURES_DOC: dict[str, Any] = harness.load_fixtures(PARENT_FIXTURES_PATH)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))

ST01_TARGET_BY_ID: dict[str, dict[str, Any]] = {
    t["target_id"]: t for t in ST01_CASES_DOC["targets"]
}
ST01_EXPECTED_BY_ID: dict[str, dict[str, Any]] = ST01_EXPECTED_DOC["expected_by_target_id"]
EXECUTED_AT: str = ST01_EXPECTED_DOC["executed_at"]


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any test or collector attempts live network or subprocess calls."""
    attempted: list[str] = []

    def _deny(label: str) -> Any:
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline contract test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "socket", _deny("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    return attempted


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _markdown_block(text: str, marker: str) -> str:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, marker
    return text.split(begin, 1)[1].split(end, 1)[0].strip()


def _assert_v1_observation_envelope(obs: dict[str, Any]) -> None:
    assert set(OBS_SCHEMA["required"]) <= set(obs)
    assert set(obs) <= set(OBS_SCHEMA["properties"])
    for uid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uid_field], str)
        assert _UUID_RE.fullmatch(obs[uid_field]), uid_field
    assert isinstance(obs["source_record_id"], str)
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(obs["observed_at"]), obs["observed_at"]
    assert _UTC_RE.fullmatch(obs["ingested_at"]), obs["ingested_at"]
    assert obs["observed_at"] <= obs["ingested_at"]
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert isinstance(obs["raw_value"], dict)
    assert isinstance(obs["normalized_value"], dict)
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in OBS_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def _apply_receipt_mutation(receipt: dict[str, Any], control: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(receipt)
    kind = control["mutation"]
    value = control["value"]
    if kind == "set_top_overall_status":
        mutated["overall_status"] = value
    elif kind == "set_target0_device_runtime_proven":
        mutated["target_receipts"][0]["device_runtime_proven"] = value
    elif kind == "set_target0_native_outcome":
        mutated["target_receipts"][0]["native_check_outcome"] = value
    elif kind == "set_summary_native_passed_count":
        mutated["summary"]["native_passed_count"] = value
    elif kind == "inject_serial_in_target0_hw_catalog":
        mutated["target_receipts"][0]["catalog_projection"]["hardware_catalog"]["record"][
            "serial_number"
        ] = value
    elif kind == "set_summary_native_skipped_count":
        mutated["summary"]["native_skipped_count"] = value
    else:
        raise ValueError(f"Unsupported receipt mutation: {kind!r}")

    if control.get("resign"):
        tr0_body = {k: v for k, v in mutated["target_receipts"][0].items() if k != "receipt_sha256"}
        mutated["target_receipts"][0]["receipt_sha256"] = _canonical_sha256(tr0_body)
        top_body = {k: v for k, v in mutated.items() if k != "receipt_sha256"}
        mutated["receipt_sha256"] = _canonical_sha256(top_body)
    return mutated


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic offline verification report for UAD-E11-WP22-T01-ST02."""
    st01_receipt = harness.run_platform_contract_harness(
        ST01_CASES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    parent_receipt = harness.run_platform_contract_harness(
        PARENT_FIXTURES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    harness.verify_receipt(st01_receipt)
    harness.verify_receipt(parent_receipt)

    return {
        "work_item": "UAD-E11-WP22-T01-ST02",
        "issue": 870,
        "parent_work_item": "UAD-E11-WP22-T01",
        "parent_issue": 845,
        "sibling_fixture_work_item": "UAD-E11-WP22-T01-ST01",
        "sibling_fixture_issue": 869,
        "contract": policy.CONTRACT_ID,
        "contract_version": policy.CONTRACT_VERSION,
        "schema_version": policy.SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "offline_only": True,
        "live_network_used": False,
        "device_runtime_proven": False,
        "platform_matrix_status": policy.UNVERIFIED_MATRIX_STATUS,
        "platform_matrix_promotion_allowed": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "exercised": {
            "st01_targets": st01_receipt["summary"]["total_targets_evaluated"],
            "st01_managed_targets": st01_receipt["summary"]["managed_targets"],
            "st01_unmanaged_targets": st01_receipt["summary"]["unmanaged_targets"],
            "st01_native_skipped_count": st01_receipt["summary"]["native_skipped_count"],
            "st01_native_passed_count": st01_receipt["summary"]["native_passed_count"],
            "st01_device_runtime_proven_count": st01_receipt["summary"][
                "device_runtime_proven_count"
            ],
            "st01_unknown_coverage_count": st01_receipt["summary"]["unknown_coverage_count"],
            "st01_filtered_scenarios": len(ST01_CASES_DOC["filtered_run_scenarios"]),
            "st01_bundle_and_target_rejections": len(
                ST01_NEGATIVES_DOC["bundle_and_target_rejections"]
            ),
            "st01_target_filter_rejections": len(
                ST01_NEGATIVES_DOC["target_filter_rejections"]
            ),
            "st01_receipt_tamper_controls": len(
                ST01_NEGATIVES_DOC["receipt_tamper_controls"]
            ),
            "st01_catalog_admission_controls": len(
                ST01_NEGATIVES_DOC["catalog_admission_controls"]
            ),
            "parent_targets": parent_receipt["summary"]["total_targets_evaluated"],
            "parent_negative_controls": parent_receipt["summary"]["negative_controls_passed"],
        },
        "st01_receipt_sha256": st01_receipt["receipt_sha256"],
        "parent_receipt_sha256": parent_receipt["receipt_sha256"],
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# ---------------------------------------------------------------------------
# 1. Per-WP sys.modules loading, layout hygiene, AST safety & doc parity
# ---------------------------------------------------------------------------


def test_per_wp_sys_modules_registration_and_policy_binding() -> None:
    assert sys.modules[POLICY_MODULE_KEY] is policy
    assert sys.modules[HARNESS_MODULE_KEY] is harness
    assert policy.__name__ == POLICY_MODULE_KEY
    assert harness.__name__ == HARNESS_MODULE_KEY
    assert policy.__file__ == str(POLICY_PATH)
    assert harness.__file__ == str(HARNESS_PATH)
    assert harness._policy is policy
    assert harness.PlatformContractError is policy.PlatformContractError
    assert harness.EXPECTED_FIXTURE_MATRIX is policy.EXPECTED_FIXTURE_MATRIX


def test_stdlib_only_ast_and_zero_device_control_commands() -> None:
    # This test suite itself imports only stdlib + pytest (zero packages/* imports).
    self_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    for node in ast.walk(self_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                assert top in ALLOWED_SELF_AND_COLLECTOR_IMPORTS, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            assert top in ALLOWED_SELF_AND_COLLECTOR_IMPORTS, node.module

    # Collector policy & harness modules must be stdlib-only with zero I/O or device control.
    for path in (POLICY_PATH, HARNESS_PATH):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top not in FORBIDDEN_COLLECTOR_MODULES, (path.name, alias.name)
                    assert top in ALLOWED_SELF_AND_COLLECTOR_IMPORTS, (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                assert node.module is not None
                top = node.module.split(".", 1)[0]
                assert top not in FORBIDDEN_COLLECTOR_MODULES, (path.name, node.module)
                assert top in ALLOWED_SELF_AND_COLLECTOR_IMPORTS, (path.name, node.module)
            elif isinstance(node, ast.Call):
                func_name = (
                    node.func.id
                    if isinstance(node.func, ast.Name)
                    else node.func.attr
                    if isinstance(node.func, ast.Attribute)
                    else None
                )
                if func_name is not None:
                    assert func_name not in FORBIDDEN_CONTROL_OR_IO_CALLS, (path.name, func_name)

        lowered = source.lower()
        for snippet in FORBIDDEN_DEVICE_CONTROL_SNIPPETS:
            assert snippet not in lowered, (path.name, snippet)


def test_layout_hygiene_synthetic_sanitization_and_doc_parity() -> None:
    for required in (
        POLICY_PATH,
        HARNESS_PATH,
        PARENT_FIXTURES_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PLATFORM_SUPPORT_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert required.is_file(), f"Missing artifact: {required}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        COLLECTOR_DIR,
        COLLECTOR_DIR.parent,
        ROOT / "collectors",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Forbidden __init__.py in {no_init_dir}"
    assert not (ROOT / "db").exists()

    for label, raw in (
        ("st01_cases", ST01_CASES_RAW),
        ("st01_expected", ST01_EXPECTED_RAW),
        ("st01_negatives", ST01_NEGATIVES_RAW),
        ("parent_fixtures", PARENT_FIXTURES_RAW),
        ("self", Path(__file__).read_text(encoding="utf-8")),
    ):
        assert not _LOCAL_HOME_RE.search(raw), label
        assert not _PRIVATE_KEY_RE.search(raw), label
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), label
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), label
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", raw), label
        for mac in _MAC_RE.findall(raw):
            assert mac.lower().startswith("02:00:00:"), (label, mac)

    for doc in (ST01_CASES_DOC, ST01_EXPECTED_DOC, ST01_NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP22-T01-ST01"
        assert doc["issue"] == 869
        assert doc["parent_work_item"] == "UAD-E11-WP22-T01"
        assert doc["parent_issue"] == 845
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    # Contract doc matrix table and pinned references stay aligned with policy.
    matrix_block = _markdown_block(CONTRACT_DOC, "EXPECTED FIXTURE MATRIX")
    rows = [
        line.strip()
        for line in matrix_block.splitlines()
        if line.strip().startswith("|") and not line.strip().startswith("|---")
    ]
    assert len(rows) == 1 + len(policy.EXPECTED_FIXTURE_MATRIX)
    for row, spec in zip(rows[1:], policy.EXPECTED_FIXTURE_MATRIX, strict=True):
        cols = [c.strip().strip("`") for c in row.strip("|").split("|")]
        tid, platform, arch, mgmt, enrollment, skip_reason, unknown_csv = cols
        assert tid == spec.target_id
        assert platform == spec.platform
        assert arch == spec.architecture
        assert mgmt == spec.management_category
        assert enrollment == spec.enrollment_mode
        assert skip_reason == spec.native_skip_reason
        assert [u.strip().strip("`") for u in unknown_csv.split(",")] == list(
            spec.expected_unknown_fields
        )

    for skip_code in policy.NATIVE_SKIP_REASONS:
        assert skip_code in CONTRACT_DOC
    for ref in policy.PINNED_REFERENCES.values():
        assert ref in CONTRACT_DOC
    for coll in policy.COLLECTIONS:
        assert coll in CONTRACT_DOC
        assert coll in THREE_COLLECTIONS_DOC


# ---------------------------------------------------------------------------
# 2. Package-specific invariants: managed/unmanaged + zero runtime inference
# ---------------------------------------------------------------------------


def test_package_invariant_managed_and_unmanaged_coverage_and_non_inference() -> None:
    modes_by_platform: dict[str, set[str]] = {}
    dual_mode_platforms: set[str] = set()
    for spec in policy.EXPECTED_FIXTURE_MATRIX:
        modes_by_platform.setdefault(spec.platform, set()).add(spec.management_category)
        if spec.dual_mode_required:
            dual_mode_platforms.add(spec.platform)

    for platform in sorted(dual_mode_platforms):
        assert modes_by_platform[platform] == {"managed", "unmanaged"}, platform

    st01_modes_by_platform: dict[str, set[str]] = {}
    for target in ST01_CASES_DOC["targets"]:
        st01_modes_by_platform.setdefault(target["platform"], set()).add(
            target["management_category"]
        )
        assert target["platform_matrix_status"] == policy.UNVERIFIED_MATRIX_STATUS
        assert target["native_check"]["device_runtime_proven"] is False
        assert target["native_check"]["status"] == "skipped_native"
    for platform in sorted(dual_mode_platforms):
        assert st01_modes_by_platform[platform] == {"managed", "unmanaged"}, platform

    # project/platform-matrix.yaml remains not-yet-verified with evidence: null.
    pm_by_platform = {row["platform"]: row for row in PLATFORM_MATRIX["platforms"]}
    for spec in policy.EXPECTED_FIXTURE_MATRIX:
        assert pm_by_platform[spec.platform]["status"] == "not-yet-verified"
        assert pm_by_platform[spec.platform]["evidence"] is None


# ---------------------------------------------------------------------------
# 3. ST01 full harness, per-target cases, parent bundle & JUnit XML
# ---------------------------------------------------------------------------


def test_st01_full_harness_and_parent_bundle_receipts_and_junit(
    _offline_guard: list[str],
) -> None:
    receipt = harness.run_platform_contract_harness(
        ST01_CASES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    receipt_repeat = harness.run_platform_contract_harness(
        ST01_CASES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    assert receipt == receipt_repeat

    exp = ST01_EXPECTED_DOC["expected_harness_summary"]
    assert receipt["overall_status"] == exp["overall_status"]
    assert receipt["offline_only"] is exp["offline_only"]
    assert receipt["passive_only"] is exp["passive_only"]
    assert receipt["compute_opt_in_granted"] is exp["compute_opt_in_granted"]
    assert receipt["platform_matrix_promotion_allowed"] is exp["platform_matrix_promotion_allowed"]
    assert receipt["full_matrix_verified"] is exp["full_matrix_verified"]

    summary = receipt["summary"]
    for key in (
        "total_targets_evaluated",
        "expected_matrix_targets",
        "managed_targets",
        "unmanaged_targets",
        "fixture_passed_count",
        "fixture_failed_count",
        "native_skipped_count",
        "native_passed_count",
        "device_runtime_proven_count",
        "unknown_coverage_count",
        "negative_controls_passed",
    ):
        assert summary[key] == exp[key], key

    verified = harness.verify_receipt(receipt)
    assert verified == {
        "verified": True,
        "receipt_sha256": receipt["receipt_sha256"],
        "targets_verified": exp["total_targets_evaluated"],
        "native_skipped_count": exp["native_skipped_count"],
        "device_runtime_proven_count": 0,
    }

    xml_text = harness.render_junit_xml(receipt)
    root = ET.fromstring(xml_text)
    suite = root.find("testsuite")
    assert suite is not None
    assert int(suite.attrib["tests"]) == exp["junit_total_tests"]
    assert int(suite.attrib["failures"]) == exp["junit_failures"]
    assert int(suite.attrib["errors"]) == exp["junit_errors"]
    assert int(suite.attrib["skipped"]) == exp["junit_skipped"]
    skipped_nodes = list(suite.iter("skipped"))
    assert len(skipped_nodes) == exp["junit_skipped"]
    assert all(node.attrib.get("type") == "skipped_native" for node in skipped_nodes)

    # Parent fixture bundle also passes cleanly under the exact same harness.
    parent_receipt = harness.run_platform_contract_harness(
        PARENT_FIXTURES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    assert parent_receipt["overall_status"] == "passed_offline_with_skips"
    assert parent_receipt["summary"]["native_passed_count"] == 0
    assert parent_receipt["summary"]["device_runtime_proven_count"] == 0
    assert parent_receipt["summary"]["negative_controls_passed"] == len(
        PARENT_FIXTURES_DOC["negative_controls"]
    )
    assert harness.verify_receipt(parent_receipt)["verified"] is True
    assert _offline_guard == []


@pytest.mark.parametrize(
    "target_id",
    [spec.target_id for spec in policy.EXPECTED_FIXTURE_MATRIX],
    ids=[spec.target_id for spec in policy.EXPECTED_FIXTURE_MATRIX],
)
def test_st01_each_target_case_matches_expected_and_isolates_collections(
    target_id: str,
    _offline_guard: list[str],
) -> None:
    case = ST01_TARGET_BY_ID[target_id]
    case_snapshot = copy.deepcopy(case)
    exp = ST01_EXPECTED_BY_ID[target_id]

    tr = harness.evaluate_target_case(case, executed_at=EXECUTED_AT)
    assert case == case_snapshot

    for key in (
        "target_id",
        "platform",
        "architecture",
        "os_version",
        "management_category",
        "enrollment_mode",
        "fixture_outcome",
        "native_check_outcome",
        "native_skip_reason",
        "device_runtime_proven",
        "device_runtime_proven_inferred",
        "platform_matrix_status",
        "platform_matrix_promotion_allowed",
        "passive_only",
        "compute_opt_in_granted",
    ):
        assert tr[key] == exp[key], (target_id, key)

    assert tr["coverage"]["unknown_coverage"] == exp["expected_unknown_fields"]
    assert tr["coverage"]["probes"] == exp["expected_probes"]
    assert tr["source_payload_lineage"]["raw_payload_sha256"] == _canonical_sha256(
        case["raw_input"]
    )
    assert tr["source_payload_lineage"]["fixture_sha256"] == _canonical_sha256(case)

    user_rec = tr["user_data"]
    assert user_rec["collection"] == "user_data"
    assert user_rec["passive_only"] is True
    assert user_rec["compute_opt_in_granted"] is False
    assert user_rec["unit_identifiers_present"] == exp["expected_unit_identifiers_present"]

    envelope = user_rec["observation_envelope"]
    _assert_v1_observation_envelope(envelope)
    assert envelope["quality"] == exp["expected_quality"]
    assert envelope["raw_value"]["suppressed_unit_fields"] == exp["expected_suppressed_unit_fields"]

    hw_proj = tr["catalog_projection"]["hardware_catalog"]
    sw_proj = tr["catalog_projection"]["software_catalog"]
    assert hw_proj["admissible"] is True
    assert sw_proj["admissible"] is True
    assert hw_proj["unit_identifiers_excluded"] is True
    assert sw_proj["unit_identifiers_excluded"] is True
    assert hw_proj["record"] == exp["expected_hardware_catalog_record"]
    assert sw_proj["record"] == exp["expected_software_catalog_record"]

    catalog_serialized = json.dumps(
        {"hardware_catalog": hw_proj["record"], "software_catalog": sw_proj["record"]},
        sort_keys=True,
    )
    for token in exp["forbidden_tokens_in_catalogs"]:
        assert token not in catalog_serialized, (target_id, token)

    tr_body = {k: v for k, v in tr.items() if k != "receipt_sha256"}
    assert tr["receipt_sha256"] == _canonical_sha256(tr_body)
    assert _offline_guard == []


@pytest.mark.parametrize(
    "scenario",
    ST01_CASES_DOC["filtered_run_scenarios"],
    ids=[s["id"] for s in ST01_CASES_DOC["filtered_run_scenarios"]],
)
def test_st01_filtered_run_scenarios_preserve_partial_matrix_honesty(
    scenario: dict[str, Any],
    _offline_guard: list[str],
) -> None:
    exp = ST01_EXPECTED_DOC["expected_filtered_scenarios"][scenario["id"]]
    receipt = harness.run_platform_contract_harness(
        ST01_CASES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
        target_filter=scenario["target_filter"],
        verify_negative_controls=False,
    )
    assert receipt["overall_status"] == exp["overall_status"]
    assert receipt["full_matrix_verified"] is exp["full_matrix_verified"]
    assert receipt["summary"]["total_targets_evaluated"] == exp["total_targets_evaluated"]
    assert receipt["summary"]["native_skipped_count"] == exp["native_skipped_count"]
    assert receipt["summary"]["native_passed_count"] == exp["native_passed_count"]
    assert receipt["summary"]["device_runtime_proven_count"] == exp["device_runtime_proven_count"]
    assert receipt["summary"]["unselected_targets_skipped"] == exp["unselected_targets_skipped"]
    assert len(receipt["unselected_targets"]) == exp["unselected_targets_skipped"]
    assert harness.verify_receipt(receipt)["verified"] is True
    assert _offline_guard == []


def test_st01_probe_mismatch_scenario_fails_fixture_and_preserves_skips(
    _offline_guard: list[str],
) -> None:
    pm_cfg = ST01_CASES_DOC["probe_mismatch_scenario"]
    exp = ST01_EXPECTED_DOC["expected_probe_mismatch_outcome"]
    mutated = copy.deepcopy(ST01_CASES_DOC)
    target = next(t for t in mutated["targets"] if t["target_id"] == pm_cfg["target_id"])
    target["capability_probes"][pm_cfg["probe_index"]]["observed_status"] = pm_cfg[
        "mutated_observed_status"
    ]

    receipt = harness.run_platform_contract_harness(
        mutated,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    assert receipt["overall_status"] == exp["overall_status"]
    assert receipt["summary"]["fixture_failed_count"] == exp["fixture_failed_count"]
    assert receipt["summary"]["native_skipped_count"] == exp["native_skipped_count"]
    assert receipt["summary"]["native_passed_count"] == exp["native_passed_count"]
    assert receipt["summary"]["device_runtime_proven_count"] == exp["device_runtime_proven_count"]

    tr0 = next(r for r in receipt["target_receipts"] if r["target_id"] == pm_cfg["target_id"])
    assert tr0["fixture_outcome"] == exp["fixture_outcome"]
    assert tr0["native_check_outcome"] == exp["native_check_outcome"]
    assert tr0["user_data"]["observation_envelope"]["quality"]["state"] == exp["quality_state"]
    assert (
        tr0["catalog_projection"]["hardware_catalog"]["admissible"]
        is exp["hardware_catalog_admissible"]
    )
    assert (
        tr0["catalog_projection"]["software_catalog"]["admissible"]
        is exp["software_catalog_admissible"]
    )

    xml_root = ET.fromstring(harness.render_junit_xml(receipt))
    suite = xml_root.find("testsuite")
    assert suite is not None
    assert int(suite.attrib["failures"]) == exp["junit_failures"]
    assert int(suite.attrib["skipped"]) == exp["junit_skipped"]
    assert _offline_guard == []


# ---------------------------------------------------------------------------
# 4. ST01 negative controls & fail-closed contract boundaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["bundle_and_target_rejections"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["bundle_and_target_rejections"]],
)
def test_st01_negative_controls_bundle_and_target_rejections(
    control: dict[str, Any],
    _offline_guard: list[str],
) -> None:
    with pytest.raises(PlatformContractError) as exc_info:
        if control["kind"] == "bundle":
            harness.validate_fixture_bundle(
                control["payload"],
                require_full_matrix=bool(control.get("check_matrix", False)),
            )
        else:
            harness.evaluate_target_case(control["payload"], executed_at=EXECUTED_AT)
    assert exc_info.value.code == control["expected_error_code"], control["id"]
    sentinel = control.get("must_not_echo_sentinel")
    if sentinel:
        assert sentinel not in str(exc_info.value)
        assert sentinel not in repr(exc_info.value.details)
    assert _offline_guard == []


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["target_filter_rejections"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["target_filter_rejections"]],
)
def test_st01_negative_controls_target_filter_rejections(control: dict[str, Any]) -> None:
    with pytest.raises(PlatformContractError) as exc_info:
        harness.run_platform_contract_harness(
            ST01_CASES_DOC,
            executed_at=EXECUTED_AT,
            target_filter=control["target_filter"],
        )
    assert exc_info.value.code == control["expected_error_code"], control["id"]


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["receipt_tamper_controls"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["receipt_tamper_controls"]],
)
def test_st01_negative_controls_receipt_tampering_and_forgery(
    control: dict[str, Any],
) -> None:
    receipt = harness.run_platform_contract_harness(
        ST01_CASES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    tampered = _apply_receipt_mutation(receipt, control)
    with pytest.raises(PlatformContractError) as exc_info:
        harness.verify_receipt(tampered)
    assert exc_info.value.code == control["expected_error_code"], control["id"]


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["catalog_admission_controls"],
    ids=[
        f"{c['field_path']}:{c['collection']}"
        for c in ST01_NEGATIVES_DOC["catalog_admission_controls"]
    ],
)
def test_st01_negative_controls_catalog_admission(control: dict[str, Any]) -> None:
    actual = policy.catalog_admission(control["field_path"], collection=control["collection"])
    assert actual == control["expected_admission"]


# ---------------------------------------------------------------------------
# 5. Explicit unknown vs denied/restricted vs unavailable separation
# ---------------------------------------------------------------------------


def test_explicit_unknown_denied_and_unavailable_separation() -> None:
    # Reason codes across unknown, restricted/denied, and unavailable must stay disjoint.
    assert DENIED_OR_RESTRICTED_REASON_CODES.isdisjoint(UNKNOWN_REASON_CODES)
    assert DENIED_OR_RESTRICTED_REASON_CODES.isdisjoint(UNAVAILABLE_REASON_CODES)
    assert UNKNOWN_REASON_CODES.isdisjoint(UNAVAILABLE_REASON_CODES)

    seen_restricted_reasons: set[str] = set()
    seen_unavailable_reasons: set[str] = set()
    seen_unknown_reasons: set[str] = set()

    for target in ST01_CASES_DOC["targets"]:
        tr = harness.evaluate_target_case(target, executed_at=EXECUTED_AT)
        for entry in tr["coverage"]["unknown_coverage"]:
            assert entry["inferred"] is False
            assert "value" not in entry  # null value is never populated
            status = entry["status"]
            reason = entry["reason_code"]
            if status == "restricted":
                assert reason in DENIED_OR_RESTRICTED_REASON_CODES, (target["target_id"], entry)
                seen_restricted_reasons.add(reason)
            elif status == "unavailable":
                assert reason in UNAVAILABLE_REASON_CODES, (target["target_id"], entry)
                seen_unavailable_reasons.add(reason)
            elif status == "unknown":
                assert reason in UNKNOWN_REASON_CODES, (target["target_id"], entry)
                seen_unknown_reasons.add(reason)
            else:
                raise AssertionError(f"Unexpected unknown_coverage status: {status!r}")

    assert seen_restricted_reasons == DENIED_OR_RESTRICTED_REASON_CODES
    assert seen_unavailable_reasons == UNAVAILABLE_REASON_CODES
    assert seen_unknown_reasons == UNKNOWN_REASON_CODES
    assert "permission_denied" in seen_restricted_reasons
    assert "permission_denied" not in seen_unknown_reasons

    # Probe dispositions remain distinct across available / restricted / unavailable / unsupported.
    probe_statuses = {
        probe["expected_status"]
        for target in ST01_CASES_DOC["targets"]
        for probe in target["capability_probes"]
    }
    assert probe_statuses == {"available", "restricted", "unavailable", "unsupported"}

    # Coercing an unknown field to "denied" or "available" fails closed (never conflated).
    for disallowed_status in ("denied", "available", "unsupported", False, 0, None):
        bad_case = copy.deepcopy(ST01_CASES_DOC["targets"][0])
        bad_case["unknown_fields"][0]["status"] = disallowed_status
        with pytest.raises(PlatformContractError) as exc_info:
            harness.evaluate_target_case(bad_case, executed_at=EXECUTED_AT)
        assert exc_info.value.code == "invalid_unknown_status"


# ---------------------------------------------------------------------------
# 6. Explicit unexercised-capability reporting
# ---------------------------------------------------------------------------


def test_unexercised_capabilities_report_is_explicit_complete_and_deterministic() -> None:
    report_a = build_contract_verification_report()
    report_b = build_contract_verification_report()
    assert report_a == report_b

    assert report_a["work_item"] == "UAD-E11-WP22-T01-ST02"
    assert report_a["issue"] == 870
    assert report_a["offline_only"] is True
    assert report_a["live_network_used"] is False
    assert report_a["device_runtime_proven"] is False
    assert report_a["platform_matrix_status"] == "not-yet-verified"
    assert report_a["platform_matrix_promotion_allowed"] is False
    assert report_a["zero_device_control_commands"] is True
    assert report_a["unknown_denied_separated"] is True

    unexercised = report_a["unexercised_capabilities"]
    assert len(unexercised) >= 5
    covered_skip_reasons: set[str] = set()
    for item in unexercised:
        assert item["status"] == "unexercised_offline"
        assert item["device_runtime_proven"] is False
        assert isinstance(item["id"], str) and item["id"]
        assert isinstance(item["capability"], str) and item["capability"]
        assert isinstance(item["reason"], str) and item["reason"]
        assert (ROOT / item["evidence_ref"]).is_file(), item["evidence_ref"]
        covered_skip_reasons.update(item["native_skip_reasons"])

    assert covered_skip_reasons == set(policy.NATIVE_SKIP_REASONS)
    serialized = json.dumps(report_a, sort_keys=True)
    assert not _LOCAL_HOME_RE.search(serialized)
