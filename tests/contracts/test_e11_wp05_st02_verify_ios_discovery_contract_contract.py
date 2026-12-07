"""Offline contract verification suite for UAD-E11-WP05-T01-ST02 (#796).

Verifies the Apple iOS capability adapter contract
(``docs/architecture/contracts/e11-05-apple-ios.md``) and parent collector
implementation (``collectors/apple/ios/e11_wp05_ios_capability_policy.py`` and
``collectors/apple/ios/e11_wp05_ios_capability_adapter.py``, #776) against the
sibling ST01 synthetic fixtures under ``tests/fixtures/uad/e11/apple/ios/``
(#795) and parent fixtures ``collectors/apple/ios/e11_wp05_ios_fixtures.json``.

Package-specific invariant:
    Return documented OS/device descriptors and explicitly mark device-wide
    software unavailable to ordinary apps; never infer presence outside scope.

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
IOS_COLLECTOR_DIR = ROOT / "collectors" / "apple" / "ios"
POLICY_PATH = IOS_COLLECTOR_DIR / "e11_wp05_ios_capability_policy.py"
ADAPTER_PATH = IOS_COLLECTOR_DIR / "e11_wp05_ios_capability_adapter.py"
PARENT_FIXTURES_PATH = IOS_COLLECTOR_DIR / "e11_wp05_ios_fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "ios"
ST01_FIXTURES_PATH = ST01_FIXTURE_DIR / "fixtures.json"
ST01_EXPECTED_OUTPUTS_PATH = ST01_FIXTURE_DIR / "expected-outputs.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-05-apple-ios.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

POLICY_MODULE_KEY = "uad_e11_wp05_st02_ios_capability_policy"
ADAPTER_MODULE_KEY = "uad_e11_wp05_st02_ios_capability_adapter"

INVARIANT_STATEMENT = (
    "Return documented OS/device descriptors and explicitly mark device-wide "
    "software unavailable to ordinary apps; never infer presence outside scope."
)

# Explicit record of capabilities intentionally not exercised in this offline
# contract verification suite (aligned with Section 9 of e11-05-apple-ios.md).
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-ios-ipados-uikit-foundation-runtime",
        "capability": "Live iPhone / iPad UIDevice, ProcessInfo, Bundle.main, canOpenURL, and DeviceCheck runtime calls",
        "reason": "Offline verification replays synthetic JSON payloads against the Python policy/adapter; no live iOS or iPadOS device is attached.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-apple-mdm-and-apple-configurator",
        "capability": "Live Apple MDM service, APNs push, DeviceInformation / InstalledApplicationList polling, and Apple Configurator supervision",
        "reason": "All MDM and supervision responses are synthetic fixtures; zero live MDM sessions or device-control commands are executed.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-byod-user-enrollment-provisioning",
        "capability": "Live BYOD User Enrollment identity isolation and ManagedAppsOnly enforcement on Apple hardware",
        "reason": "Enrollment modes are exercised via synthetic scope and fixture payloads without live MDM provisioning.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "platform-matrix-iphone-ipad-qualification",
        "capability": "Hardware qualification upgrade for iPhone and iPad in project/platform-matrix.yaml",
        "reason": "project/platform-matrix.yaml keeps iPhone and iPad at not-yet-verified with evidence: null; offline contract verification does not upgrade live matrix status.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-postgresql-three-collection-persistence",
        "capability": "PostgreSQL user_data, hardware_catalog, and software_catalog SQL persistence",
        "reason": "Adapter emits in-memory IosCapabilityReport records and catalog_projection() dicts without database I/O.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
)

STDLIB_MODULES_ALLOWED = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "hashlib",
        "importlib.util",
        "json",
        "pathlib",
        "re",
        "sys",
        "typing",
        "uuid",
    }
)

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "aiohttp",
        "http",
        "httpx",
        "os",
        "plistlib",
        "psycopg",
        "psycopg2",
        "requests",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "urllib",
    }
)

EXPECTED_ATTRS = {
    "status": lambda rec: rec.status,
    "partial_reasons": lambda rec: list(rec.partial_reasons),
    "device_wide_software_available": lambda rec: rec.device_wide_software[
        "device_wide_software_available"
    ],
    "installed_applications_scope": lambda rec: rec.device_wide_software[
        "installed_applications_scope"
    ],
    "device_descriptors": lambda rec: dict(rec.device_descriptors),
    "self_app_bundle": lambda rec: dict(rec.self_app_bundle),
    "restricted_fields": lambda rec: {
        k: dict(v) for k, v in rec.restricted_fields.items()
    },
    "enrollment_identifiers": lambda rec: dict(rec.enrollment_identifiers),
    "redacted_fields": lambda rec: list(rec.redacted_fields),
    "user_data_fields": lambda rec: list(rec.user_data_fields),
}

_UUID_LOWER_RX = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_UTC_Z_RX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def _load_module(
    name: str,
    path: Path,
    *,
    temp_aliases: dict[str, ModuleType] | None = None,
) -> ModuleType:
    """Load a module using a per-WP sys.modules key before exec_module."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod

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
adapter = _load_module(
    ADAPTER_MODULE_KEY,
    ADAPTER_PATH,
    temp_aliases={"e11_wp05_ios_capability_policy": policy},
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)
ST01_RAW_FIXTURES: dict[str, Any] = json.loads(
    ST01_FIXTURES_PATH.read_text(encoding="utf-8")
)
ST01_FIXTURE_DOC: dict[str, Any] = adapter.load_fixture(ST01_FIXTURES_PATH)
ST01_EXPECTED_OUTPUTS: dict[str, Any] = json.loads(
    ST01_EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8")
)
ST01_NEGATIVE_CONTROLS: dict[str, Any] = json.loads(
    ST01_NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_DOC: dict[str, Any] = adapter.load_fixture(PARENT_FIXTURES_PATH)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee all tests remain 100% offline with zero subprocess or network I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: no socket connect"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no urlopen"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: no subprocess.run"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: no subprocess.Popen"),
        ),
    ):
        yield


def _extract_marked_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_ios_capability":
        mutated["ios_capability"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "set_case_scope":
        mutated["cases"][mutation["index"]]["scope"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [tag for tag in case["tags"] if tag != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


def _assert_ios_report_invariants(
    report: Any, scope: Any, case_id: str
) -> dict[str, Any]:
    dumped = report.to_dict()
    assert dumped["source"] == "apple_ios", case_id
    assert dumped["collection"] == "user_data", case_id
    assert dumped["platform_matrix_status"] == "not-yet-verified", case_id
    assert dumped["passive_discovery_only"] is True, case_id
    assert dumped["zero_device_control_commands"] is True, case_id
    assert dumped["compute_opt_in_granted"] is False, case_id
    assert dumped["status"] in adapter.STATUSES, case_id

    max_len = OBSERVATION_SCHEMA["properties"]["source_record_id"]["maxLength"]
    assert dumped["source_record_id"].startswith(
        f"apple-ios:{scope.channel}:{scope.enrollment_mode}:"
    ), case_id
    assert 1 <= len(dumped["source_record_id"]) <= max_len, case_id
    assert dumped["raw_sha256"].startswith("sha256:"), case_id

    qs = dumped["query_scope"]
    assert qs == scope.to_dict(), case_id
    assert _UUID_LOWER_RX.fullmatch(qs["tenant_id"]), case_id
    assert _UUID_LOWER_RX.fullmatch(qs["device_id"]), case_id
    assert _UUID_LOWER_RX.fullmatch(qs["source_id"]), case_id
    assert _UTC_Z_RX.fullmatch(qs["queried_at"]), case_id
    assert _UTC_Z_RX.fullmatch(qs["ingested_at"]), case_id

    # Explicit non-inference guarantees on device-wide software and capabilities.
    sw = dumped["device_wide_software"]
    assert sw["inferred"] is False, case_id
    assert sw["uninstall_inferred"] is False, case_id
    if scope.channel == policy.CHANNEL_ORDINARY_APP:
        assert sw["device_wide_software_available"] is False, case_id
        assert sw["installed_applications"] is None, case_id
        if dumped["status"] == adapter.STATUS_PARTIAL:
            assert sw["status"] == policy.STATUS_UNAVAILABLE, case_id
        else:
            assert sw["status"] in {
                policy.STATUS_UNAVAILABLE,
                policy.STATUS_UNSUPPORTED,
            }, case_id

    for cap_id, disp in dumped["capability_dispositions"].items():
        assert disp["inferred"] is False, (case_id, cap_id)
        assert disp["status"] in policy.CAPABILITY_DISPOSITIONS, (case_id, cap_id)

    if dumped["status"] == adapter.STATUS_COMPLETE:
        assert dumped["partial_reasons"] == [], case_id
    else:
        assert len(dumped["partial_reasons"]) >= 1, case_id

    if dumped["status"] in {
        adapter.STATUS_DENIED,
        adapter.STATUS_UNSUPPORTED,
        adapter.STATUS_UNAVAILABLE,
        adapter.STATUS_MALFORMED,
    }:
        assert dumped["device_descriptors"] == {}, case_id
        assert dumped["self_app_bundle"] == {}, case_id
        assert sw["device_wide_software_available"] is False, case_id
        assert sw["installed_applications"] is None, case_id

    # Observation envelope conformance against schemas/observations/v1.json.
    env = dumped["observation_envelope"]
    assert set(OBSERVATION_SCHEMA["required"]) <= set(env), case_id
    assert set(env) <= set(OBSERVATION_SCHEMA["properties"]), case_id
    for uuid_key in ("source_id", "device_id", "observation_id"):
        assert _UUID_LOWER_RX.fullmatch(env[uuid_key]), (case_id, uuid_key)
    assert env["schema_version"] == "1.0.0", case_id
    assert env["collector_version"] == adapter.COLLECTOR_VERSION, case_id
    assert env["observed_at"] == scope.queried_at, case_id
    assert env["ingested_at"] == scope.ingested_at, case_id
    assert env["catalog_id"] is None, case_id
    assert env["match_confidence"] is None, case_id
    assert env["quality"]["state"] in {"observed", "partial", "unknown"}, case_id

    # User-data fields always retain scope UUID lineage.
    for required_ud in (
        "query_scope.tenant_id",
        "query_scope.device_id",
        "query_scope.source_id",
    ):
        assert required_ud in dumped["user_data_fields"], (case_id, required_ud)

    return dumped


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E11-WP05-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP05-T01-ST02",
        "issue": 796,
        "parent_issue": 776,
        "sibling_fixture_issue": 795,
        "contract": "uad.e11.apple.ios",
        "schema_version": adapter.SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "channels": list(policy.CHANNELS),
        "enrollment_modes": list(policy.ALL_ENROLLMENT_MODES),
        "capability_count": len(policy.CAPABILITY_IDS),
        "exercised": {
            "st01_cases": len(ST01_FIXTURE_DOC["cases"]),
            "parent_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "expected_catalog_projections": len(
                ST01_EXPECTED_OUTPUTS["expected_catalog_projections_by_case_id"]
            ),
            "policy_matrix_sweeps": len(
                ST01_EXPECTED_OUTPUTS["expected_policy_matrix_sweeps"]
            ),
            "invalid_scopes": len(ST01_NEGATIVE_CONTROLS["invalid_scopes"]),
            "invalid_fixtures": len(ST01_NEGATIVE_CONTROLS["invalid_fixtures"]),
            "refused_actions": len(ST01_NEGATIVE_CONTROLS["refused_actions"]),
            "unknown_capabilities": len(ST01_NEGATIVE_CONTROLS["unknown_capabilities"]),
            "invalid_policy_contexts": len(
                ST01_NEGATIVE_CONTROLS["invalid_policy_contexts"]
            ),
        },
        "offline_only": True,
        "live_network_used": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module loading, offline AST safety, and doc/matrix alignment -------


def test_per_wp_sys_modules_registration_and_policy_binding() -> None:
    assert sys.modules[POLICY_MODULE_KEY] is policy
    assert sys.modules[ADAPTER_MODULE_KEY] is adapter
    assert adapter.policy is policy
    assert policy.__file__ == str(POLICY_PATH)
    assert adapter.__file__ == str(ADAPTER_PATH)


def test_collector_modules_are_stdlib_only_and_free_of_io_or_control_dispatch() -> None:
    for path in (POLICY_PATH, ADAPTER_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".", 1)[0]
                    assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (
                        path.name,
                        alias.name,
                    )
                    assert alias.name in STDLIB_MODULES_ALLOWED, (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                assert node.module is not None
                root_pkg = node.module.split(".", 1)[0]
                assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (
                    path.name,
                    node.module,
                )
                assert node.module in STDLIB_MODULES_ALLOWED, (path.name, node.module)

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_contract_doc_three_collections_and_platform_matrix_alignment() -> None:
    assert "UAD-E11-WP05-T01" in CONTRACT_DOC
    assert "#776" in CONTRACT_DOC
    assert "#795" in CONTRACT_DOC
    assert "#796" in CONTRACT_DOC
    for url in policy.REFERENCE_URLS.values():
        assert url in CONTRACT_DOC, url
    assert "not-yet-verified" in CONTRACT_DOC

    assert _extract_marked_block(CONTRACT_DOC, "CAPABILITY POLICY TABLE") == (
        policy.render_capability_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "FIELD POLICY TABLE") == (
        policy.render_field_policy_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CASE TABLE") == (
        adapter.render_case_table(PARENT_FIXTURE_DOC)
    )

    assert "## 1. User Data Collection" in THREE_COLLECTIONS_DOC
    assert "## 2. Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "## 3. Universal Software Catalog" in THREE_COLLECTIONS_DOC

    by_platform = {entry["platform"]: entry for entry in PLATFORM_MATRIX["platforms"]}
    for name in policy.PROJECT_MATRIX_DEVICES:
        assert by_platform[name]["status"] == "not-yet-verified", name
        assert by_platform[name]["evidence"] is None, name


# --- 2. ST01 & parent fixture bundles and replay contract ------------------


def test_st01_and_parent_fixtures_are_synthetic_pinned_and_valid() -> None:
    for doc in (ST01_FIXTURE_DOC, PARENT_FIXTURE_DOC):
        assert doc["synthetic"] is True
        meta = doc["ios_capability"]
        assert meta["pinned_platform"] == policy.PINNED_PLATFORM
        assert meta["documentation_read_at"] == policy.DOCUMENTATION_READ_AT
        assert set(meta["project_platforms"]) == policy.PROJECT_PLATFORMS
        assert meta["platform_matrix_status"] == "not-yet-verified"
        tags = {tag for case in doc["cases"] for tag in case["tags"]}
        assert adapter.REQUIRED_FIXTURE_TAGS <= tags

    assert ST01_EXPECTED_OUTPUTS["synthetic"] is True
    assert ST01_EXPECTED_OUTPUTS["contains_real_pii_or_serials"] is False
    assert ST01_NEGATIVE_CONTROLS["synthetic"] is True
    assert ST01_NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False
    assert (
        ST01_NEGATIVE_CONTROLS["contract"] == "uad.e11.apple.ios.negative_controls"
    )


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in ST01_FIXTURE_DOC["cases"]],
)
def test_st01_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    scope = adapter.build_scope(ST01_FIXTURE_DOC["base_scope"], case["scope"])
    report = adapter.adapt_ios_device_signals(case["payload"], scope)

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(report) == expected[attr_name], (case["id"], attr_name)

    _assert_ios_report_invariants(report, scope, case["id"])

    # Deterministic IDs and SHA-256 across repeated replays.
    again = adapter.adapt_ios_device_signals(copy.deepcopy(case["payload"]), scope)
    assert report.source_record_id == again.source_record_id
    assert report.raw_sha256 == again.raw_sha256
    assert (
        report.observation_envelope["observation_id"]
        == again.observation_envelope["observation_id"]
    )


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE_DOC["cases"]],
)
def test_parent_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    scope = adapter.build_scope(PARENT_FIXTURE_DOC["base_scope"], case["scope"])
    report = adapter.adapt_ios_device_signals(case["payload"], scope)

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(report) == expected[attr_name], (case["id"], attr_name)

    _assert_ios_report_invariants(report, scope, case["id"])


@pytest.mark.parametrize(
    "case_id,expected_projection",
    sorted(ST01_EXPECTED_OUTPUTS["expected_catalog_projections_by_case_id"].items()),
)
def test_st01_expected_catalog_projections_match(
    case_id: str, expected_projection: dict[str, Any]
) -> None:
    by_id = {c["id"]: c for c in ST01_FIXTURE_DOC["cases"]}
    case = by_id[case_id]
    scope = adapter.build_scope(ST01_FIXTURE_DOC["base_scope"], case["scope"])
    report = adapter.adapt_ios_device_signals(case["payload"], scope)
    assert adapter.catalog_projection(report) == expected_projection


@pytest.mark.parametrize(
    "sweep",
    ST01_EXPECTED_OUTPUTS["expected_policy_matrix_sweeps"],
    ids=[s["id"] for s in ST01_EXPECTED_OUTPUTS["expected_policy_matrix_sweeps"]],
)
def test_st01_policy_matrix_sweeps_and_no_inference(sweep: dict[str, Any]) -> None:
    ctx = sweep["context"]
    resolved = policy.resolve_all(**ctx)
    assert set(resolved) == policy.CAPABILITY_IDS
    for cid, entry in resolved.items():
        assert entry["capability_id"] == cid
        assert entry["status"] in policy.CAPABILITY_DISPOSITIONS
        assert entry["inferred"] is False
        assert entry["evidence"]["os_version"] == ctx["os_version"]
    for cid, expected_status in sweep["expected_statuses"].items():
        assert resolved[cid]["status"] == expected_status, (sweep["id"], cid)


# --- 3. Package-specific invariants & restricted-field boundaries ----------


def test_ordinary_app_sandbox_and_documented_descriptor_invariants() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {c["id"]: c for c in ST01_FIXTURE_DOC["cases"]}

    # Even on a supervised device, the ordinary_app channel cannot read device-wide software.
    for mode in (
        policy.UNMANAGED,
        policy.BYOD_USER_ENROLLMENT,
        policy.SUPERVISED,
    ):
        disp = policy.resolve_capability(
            "device_wide_software_inventory",
            os_version="18.1",
            enrollment_mode=mode,
            channel=policy.CHANNEL_ORDINARY_APP,
        )
        assert disp["status"] == policy.STATUS_UNAVAILABLE, mode
        assert disp["inferred"] is False, mode
        assert disp["evidence"]["reason_code"] == "app_sandbox_isolation", mode

    sup_ord = by_id["managed-supervised-ordinary-app-sandboxed"]
    sup_ord_report = adapter.adapt_ios_device_signals(
        sup_ord["payload"], adapter.build_scope(base, sup_ord["scope"])
    )
    assert sup_ord_report.device_descriptors["os_name"] == "iOS"
    assert sup_ord_report.device_descriptors["device_model"] == "iPhone"
    assert sup_ord_report.device_wide_software["device_wide_software_available"] is False
    assert sup_ord_report.device_wide_software["installed_applications"] is None
    assert (
        sup_ord_report.restricted_fields["device_wide_software_inventory"]["status"]
        == policy.STATUS_UNAVAILABLE
    )

    # URL scheme probes are bounded to 50 and never constitute device-wide inventory.
    url_case = by_id["unmanaged-iphone-url-schemes-exceeds-50"]
    url_report = adapter.adapt_ios_device_signals(
        url_case["payload"], adapter.build_scope(base, url_case["scope"])
    )
    assert url_report.url_scheme_probes is not None
    assert len(url_report.url_scheme_probes["declared_schemes"]) == policy.MAX_URL_QUERY_SCHEMES
    assert url_report.url_scheme_probes["truncated"] is True
    assert url_report.url_scheme_probes["not_device_wide_inventory"] is True
    assert url_report.device_wide_software["device_wide_software_available"] is False
    assert adapter.REASON_URL_SCHEME_LIMIT in url_report.partial_reasons

    # DeviceCheck / AppAttest is an attestation signal, never inventory.
    attest = policy.resolve_capability("device_check_attestation", os_version="18.1")
    assert attest["status"] == policy.STATUS_AVAILABLE
    assert attest["inferred"] is False
    assert attest["evidence"]["reason_code"] == "attestation_is_not_inventory"


def test_restricted_field_redaction_and_user_assigned_device_name_gate() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {c["id"]: c for c in ST01_FIXTURE_DOC["cases"]}

    # iOS 16+ UIDevice.name without entitlement is restricted and redacted if present.
    smuggled_case = by_id["unmanaged-iphone-smuggled-hw-ids-and-secrets"]
    smuggled = adapter.adapt_ios_device_signals(
        smuggled_case["payload"], adapter.build_scope(base, smuggled_case["scope"])
    )
    assert "user_assigned_device_name" not in smuggled.device_descriptors
    assert (
        smuggled.restricted_fields["user_assigned_device_name"]["status"]
        == policy.STATUS_RESTRICTED
    )
    assert (
        smuggled.restricted_fields["user_assigned_device_name"]["reason_code"]
        == "entitlement_required"
    )
    serialized_smuggled = json.dumps(smuggled.to_dict())
    for leaked in (
        "EXAMPLE-REDACTED-DEVICE-NAME",
        "SYNTH-SERIAL-UNMANAGED-0001",
        "EXAMPLE-UDID-UNMANAGED-0001",
        "SYNTH-IMEI-UNMANAGED-0001",
        "02:00:00:00:01:01",
        "02:00:00:00:01:02",
        "EXAMPLE-SHOULD-BE-DROPPED",
        "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED",
        "synth-ios-01.example.invalid",
    ):
        assert leaked not in serialized_smuggled

    # iOS 18.1 with entitlement retains user_assigned_device_name in user_data only.
    entitled_case = by_id["unmanaged-iphone-ios18-entitled-device-name"]
    entitled = adapter.adapt_ios_device_signals(
        entitled_case["payload"], adapter.build_scope(base, entitled_case["scope"])
    )
    assert (
        entitled.device_descriptors["user_assigned_device_name"]
        == "Example Entitled Synthetic iPhone"
    )
    assert "device_descriptors.user_assigned_device_name" in entitled.user_data_fields
    assert "Example Entitled Synthetic iPhone" not in json.dumps(
        adapter.catalog_projection(entitled)
    )

    # BYOD User Enrollment withholds hardware IDs even if wrongly returned by payload.
    byod_leak_case = by_id["managed-byod-ipados-leaked-hw-ids-redacted"]
    byod_leak = adapter.adapt_ios_device_signals(
        byod_leak_case["payload"], adapter.build_scope(base, byod_leak_case["scope"])
    )
    assert adapter.REASON_UNEXPECTED_HARDWARE in byod_leak.partial_reasons
    assert set(policy.MDM_HARDWARE_USER_DATA) <= set(byod_leak.redacted_fields)
    for hw_id in policy.RESTRICTED_HARDWARE_IDS:
        assert byod_leak.restricted_fields[hw_id]["status"] == policy.STATUS_RESTRICTED
    serialized_byod = json.dumps(byod_leak.to_dict())
    for leaked in (
        "SYNTH-SERIAL-BYOD-NEVER-KEEP",
        "EXAMPLE-UDID-BYOD-NEVER-KEEP",
        "SYNTH-IMEI-BYOD-NEVER-KEEP",
        "SYNTH-MEID-BYOD-NEVER-KEEP",
        "02:00:00:00:01:22",
        "02:00:00:00:01:23",
        "02:00:00:00:01:24",
    ):
        assert leaked not in serialized_byod

    # Supervised MDM keeps unit identifiers strictly in user_data and drops secrets.
    sup_case = by_id["managed-supervised-ios-mdm-complete"]
    sup = adapter.adapt_ios_device_signals(
        sup_case["payload"], adapter.build_scope(base, sup_case["scope"])
    )
    assert sup.status == adapter.STATUS_COMPLETE
    assert sup.device_wide_software["device_wide_software_available"] is True
    assert sup.device_wide_software["installed_applications_scope"] == "device_wide_mdm"
    serialized_sup = json.dumps(sup.to_dict())
    for secret in (
        "EXAMPLE-PUSH-TOKEN-SUPERVISED",
        "EXAMPLE-RECOVERY-KEY-NEVER-RETAINED",
        "synth-mdm-relay.example.invalid",
        "/private/var/containers/Bundle/ExampleOne.app",
    ):
        assert secret not in serialized_sup


# --- 4. Explicit unknown / denied / unavailable / malformed separation ------


def test_explicit_unknown_vs_denied_separation_and_no_inference() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {c["id"]: c for c in ST01_FIXTURE_DOC["cases"]}

    # 1. Unknown enrollment mode -> unsupported (never denied, quality state unknown).
    unk_enroll = adapter.adapt_ios_device_signals(
        by_id["negative-unknown-enrollment-unsupported"]["payload"],
        adapter.build_scope(base, by_id["negative-unknown-enrollment-unsupported"]["scope"]),
    )
    assert unk_enroll.status == adapter.STATUS_UNSUPPORTED
    assert unk_enroll.status != adapter.STATUS_DENIED
    assert unk_enroll.partial_reasons == (adapter.REASON_UNSUPPORTED_ENROLLMENT,)
    assert unk_enroll.observation_envelope["quality"]["state"] == "unknown"

    # 2. Unknown capability -> policy returns unsupported/unknown_capability (never restricted/denied).
    for cap_id in ST01_NEGATIVE_CONTROLS["unknown_capabilities"]:
        res = policy.resolve_capability(cap_id, os_version="18.1")
        assert res["status"] == policy.STATUS_UNSUPPORTED
        assert res["status"] != policy.STATUS_RESTRICTED
        assert res["inferred"] is False
        assert res["evidence"]["reason_code"] == "unknown_capability"

    # 3. Denied cases -> explicit denied status (consent missing, compute opt-in, unscoped BYOD apps).
    for denied_id, expected_reason in (
        ("negative-consent-missing-denied", adapter.REASON_CONSENT_MISSING),
        ("negative-compute-opt-in-rejected", adapter.REASON_COMPUTE_OPT_IN_DISALLOWED),
        ("managed-byod-unscoped-apps-denied", adapter.REASON_MANAGED_APPS_ONLY),
    ):
        denied_rec = adapter.adapt_ios_device_signals(
            by_id[denied_id]["payload"],
            adapter.build_scope(base, by_id[denied_id]["scope"]),
        )
        assert denied_rec.status == adapter.STATUS_DENIED, denied_id
        assert denied_rec.status != adapter.STATUS_UNSUPPORTED, denied_id
        assert denied_rec.partial_reasons == (expected_reason,), denied_id
        assert denied_rec.device_descriptors == {}, denied_id
        assert denied_rec.self_app_bundle == {}, denied_id

    # 4. BYOD InstalledApplicationList with managed_apps_only=None is also denied fail-closed.
    byod_null_scope = adapter.build_scope(
        base,
        {
            "enrollment_mode": "byod_user_enrollment",
            "channel": "authorized_mdm",
            "management_route_authorized": True,
            "managed_apps_only": None,
        },
    )
    byod_null_rec = adapter.adapt_ios_device_signals(
        {
            "EnrollmentID": "EXAMPLE-ENROLLMENT-BYOD-NULL",
            "QueryResponses": {"Model": "iPhone", "OSVersion": "18.1"},
            "InstalledApplicationList": [{"Identifier": "invalid.example.app", "Name": "App"}],
        },
        byod_null_scope,
    )
    assert byod_null_rec.status == adapter.STATUS_DENIED
    assert byod_null_rec.partial_reasons == (adapter.REASON_MANAGED_APPS_ONLY,)

    # 5. Disabled management route -> unavailable (distinct from denied/unsupported).
    route_off = adapter.adapt_ios_device_signals(
        by_id["managed-supervised-route-unauthorized"]["payload"],
        adapter.build_scope(base, by_id["managed-supervised-route-unauthorized"]["scope"]),
    )
    assert route_off.status == adapter.STATUS_UNAVAILABLE
    assert route_off.partial_reasons == (adapter.REASON_MDM_ROUTE_DISABLED,)

    # 6. Unmanaged device attempting authorized_mdm -> unsupported (distinct from denied).
    unmanaged_mdm = adapter.adapt_ios_device_signals(
        by_id["negative-unmanaged-mdm-channel-unsupported"]["payload"],
        adapter.build_scope(base, by_id["negative-unmanaged-mdm-channel-unsupported"]["scope"]),
    )
    assert unmanaged_mdm.status == adapter.STATUS_UNSUPPORTED
    assert unmanaged_mdm.partial_reasons == (adapter.REASON_MDM_REQUIRES_ENROLLMENT,)

    # 7. Malformed payloads -> malformed (never denied, never complete).
    for malformed_id in (
        "malformed-supervised-is-supervised-false",
        "malformed-ordinary-app-missing-descriptors",
        "malformed-mdm-invalid-app-item",
    ):
        mal_rec = adapter.adapt_ios_device_signals(
            by_id[malformed_id]["payload"],
            adapter.build_scope(base, by_id[malformed_id]["scope"]),
        )
        assert mal_rec.status == adapter.STATUS_MALFORMED, malformed_id
        assert mal_rec.status != adapter.STATUS_DENIED, malformed_id


# --- 5. Three-collection isolation, negative controls, & boundary checks ----


def test_catalog_projection_and_admission_isolate_user_data() -> None:
    controls = ST01_NEGATIVE_CONTROLS["catalog_admission_controls"]
    forbidden = controls["forbidden_in_catalog_projection"]

    for doc in (ST01_FIXTURE_DOC, PARENT_FIXTURE_DOC):
        for case in doc["cases"]:
            scope = adapter.build_scope(doc["base_scope"], case["scope"])
            report = adapter.adapt_ios_device_signals(case["payload"], scope)
            projection = adapter.catalog_projection(report)
            assert projection["catalog_id"] is None
            assert projection["match_confidence"] is None
            serialized = json.dumps(projection)
            for token in forbidden:
                assert token not in serialized, (case["id"], token)

    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    # Defensive guard: even a manually constructed IosCapabilityReport with unit IDs
    # in device_descriptors never leaks them through catalog_projection.
    scope = adapter.build_scope(ST01_FIXTURE_DOC["base_scope"], {})
    tampered = adapter.IosCapabilityReport(
        scope=scope,
        status=adapter.STATUS_PARTIAL,
        partial_reasons=(adapter.REASON_APP_SANDBOX,),
        device_descriptors={
            "device_model": "iPhone",
            "os_name": "iOS",
            "os_version": "18.1",
            "SerialNumber": "SYNTH-SERIAL-TAMPERED",
            "UDID": "EXAMPLE-UDID-TAMPERED",
            "user_assigned_device_name": "Example Tampered Name",
        },
        self_app_bundle={},
        url_scheme_probes=None,
        device_wide_software={
            "status": policy.STATUS_UNAVAILABLE,
            "reason_code": adapter.REASON_APP_SANDBOX,
            "device_wide_software_available": False,
            "installed_applications_scope": "none",
            "installed_applications": None,
            "inferred": False,
            "uninstall_inferred": False,
        },
        restricted_fields={},
        enrollment_identifiers={"UDID": "EXAMPLE-UDID-TAMPERED"},
        redacted_fields=(),
        user_data_fields=(),
        unverified_fields=(),
        capability_dispositions={},
        observation_envelope={},
        source_record_id="apple-ios:ordinary_app:unmanaged:0000000000000000",
        raw_sha256="sha256:" + ("0" * 64),
    )
    tampered_proj = adapter.catalog_projection(tampered)
    assert tampered_proj["hardware_catalog"] == {"device_model": "iPhone"}
    assert "SYNTH-SERIAL-TAMPERED" not in json.dumps(tampered_proj)
    assert "EXAMPLE-UDID-TAMPERED" not in json.dumps(tampered_proj)
    assert "Example Tampered Name" not in json.dumps(tampered_proj)
    assert adapter._user_data_paths(
        {"hardware_catalog": {"SerialNumber": "SYNTH-SERIAL"}}
    ) == ["hardware_catalog.SerialNumber"]


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    with pytest.raises(adapter.IosContractError) as exc_info:
        adapter.build_scope(ST01_FIXTURE_DOC["base_scope"], case["override"])
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(ST01_RAW_FIXTURES, case["mutation"])
    with pytest.raises(adapter.IosContractError) as exc_info:
        adapter.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


def test_negative_control_refused_actions_cover_full_policy_set() -> None:
    refused = set(ST01_NEGATIVE_CONTROLS["refused_actions"])
    assert refused == policy.CONTROL_OR_WORKLOAD_ACTIONS


@pytest.mark.parametrize("action", ST01_NEGATIVE_CONTROLS["refused_actions"])
def test_negative_control_device_control_or_workload_action_refused(
    action: str,
) -> None:
    assert policy.classify_action(action) == "refused"
    cap_res = policy.resolve_capability(action, os_version="18.1")
    assert cap_res["status"] == policy.STATUS_UNSUPPORTED
    assert cap_res["inferred"] is False
    assert cap_res["evidence"]["reason_code"] == "passive_phase1_violation"

    scope = adapter.build_scope(ST01_FIXTURE_DOC["base_scope"], {"action": action})
    report = adapter.adapt_ios_device_signals(
        {
            "device_descriptors": {
                "os_name": "iOS",
                "os_version": "18.1",
                "device_model": "iPhone",
            }
        },
        scope,
    )
    assert report.status == adapter.STATUS_UNSUPPORTED
    assert report.partial_reasons == (adapter.REASON_PASSIVE_VIOLATION,)
    assert report.device_descriptors == {}
    assert report.self_app_bundle == {}
    assert report.device_wide_software["device_wide_software_available"] is False
    assert report.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_policy_contexts"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_policy_contexts"]],
)
def test_negative_control_invalid_policy_context_fails_closed(
    case: dict[str, Any],
) -> None:
    with pytest.raises(ValueError) as exc_info:
        policy.resolve_capability(**case["kwargs"])
    assert case["expected_error"] in str(exc_info.value)


def test_boundary_errors_and_application_limit_truncation() -> None:
    with pytest.raises(adapter.IosContractError, match="scope must be an IosQueryScope"):
        adapter.adapt_ios_device_signals({}, "not-a-scope")  # type: ignore[arg-type]

    with pytest.raises(
        adapter.IosContractError, match="report must be an IosCapabilityReport"
    ):
        adapter.catalog_projection({})  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="field_path"):
        policy.catalog_admission("")

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_json = Path(tmpdir) / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(adapter.IosContractError, match="invalid JSON"):
            adapter.load_fixture(bad_json)
        with pytest.raises(adapter.IosContractError, match="cannot read fixture"):
            adapter.load_fixture(Path(tmpdir) / "missing.json")

    mdm_scope = adapter.build_scope(
        ST01_FIXTURE_DOC["base_scope"],
        {
            "enrollment_mode": "supervised",
            "channel": "authorized_mdm",
            "management_route_authorized": True,
        },
    )
    many_apps = [
        {"Identifier": f"invalid.example.app.{i}", "Name": f"App {i}", "Version": "1.0"}
        for i in range(policy.MAX_APPLICATIONS + 4)
    ]
    bounded = adapter.adapt_ios_device_signals(
        {
            "UDID": "EXAMPLE-UDID-SUPERVISED-CAP",
            "QueryResponses": {
                "Model": "iPhone",
                "OSVersion": "18.1",
                "IsSupervised": True,
            },
            "InstalledApplicationList": many_apps,
        },
        mdm_scope,
    )
    assert bounded.status == adapter.STATUS_PARTIAL
    assert adapter.REASON_APPLICATION_LIMIT in bounded.partial_reasons
    assert (
        len(bounded.device_wide_software["installed_applications"])
        == policy.MAX_APPLICATIONS
    )


# --- 6. Scoped verification report & explicit unexercised capabilities -----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP05-T01-ST02"
    assert report["issue"] == 796
    assert report["parent_issue"] == 776
    assert report["sibling_fixture_issue"] == 795
    assert report["schema_version"] == adapter.SCHEMA_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True
    assert report["channels"] == ["ordinary_app", "authorized_mdm"]
    assert report["exercised"] == {
        "st01_cases": 21,
        "parent_cases": 17,
        "expected_catalog_projections": 7,
        "policy_matrix_sweeps": 8,
        "invalid_scopes": 17,
        "invalid_fixtures": 14,
        "refused_actions": 23,
        "unknown_capabilities": 3,
        "invalid_policy_contexts": 4,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 5
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["status"] == "unexercised_offline"
        assert item["device_runtime_proven"] is False
    assert any(
        "not-yet-verified" in item["reason"] for item in unexercised
    )
    assert any("live iOS" in item["reason"] for item in unexercised)
    assert any("MDM" in item["capability"] for item in unexercised)
