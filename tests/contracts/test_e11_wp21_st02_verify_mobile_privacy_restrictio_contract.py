"""Offline contract verification suite for UAD-E11-WP21-T01-ST02 (#868).

Verifies the Mobile privacy restrictions contract
(``docs/architecture/contracts/e11-21-privacy-mobile.md``) and parent T01
collector modules (``collectors/privacy/mobile/e11_wp21_mobile_privacy.py`` and
``collectors/privacy/mobile/e11_wp21_mobile_privacy_policy.py``, #844) against
all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/privacy/mobile/`` (#867), as well as the parent
fixture bundle ``collectors/privacy/mobile/e11_wp21_fixtures.json``.

Package-specific invariant:
    Field policy drops restricted identifiers, personal apps and out-of-scope
    profiles; consent scope and erase handoff are explicit.

Enforces:
    - All ST01 positive cases, cached-upload/revocation/expiry/erasure cases,
      parent cases, and every ST01 negative control against the real collector.
    - Pre-upload field minimization (``pre_upload_minimized``,
      ``post_upload_masking_used=False``) and fail-closed upload boundary gate.
    - Explicit separation of ``unknown``/unverified states (``cross_profile_visibility``,
      ``invisible_apps_state``, ``hardware_revision``, ``version_name_state``,
      ``unverified_fields``, ``unknown_capability``) from ``denied``/``restricted``
      dispositions (``consent_*``, ``permission_denied``, ``os_permission_limited``)
      and malformed/rejected contract errors, with zero inference or fabrication.
    - Strict PostgreSQL three-collection separation (``user_data``,
      ``hardware_catalog``, ``software_catalog``), canonical
      ``schemas/observations/v1.json`` envelopes, and SHA-256 lineage.
    - Zero device-control commands (ADR 0002 passive-only) at runtime and via
      static AST inspection, plus explicit reporting of unexercised live-device
      and database capabilities.

Python 3.12+ standard library only (plus pytest); 100% offline, synthetic only.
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
from types import ModuleType
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

PRIVACY_MOBILE_DIR = ROOT / "collectors" / "privacy" / "mobile"
POLICY_PATH = PRIVACY_MOBILE_DIR / "e11_wp21_mobile_privacy_policy.py"
ENGINE_PATH = PRIVACY_MOBILE_DIR / "e11_wp21_mobile_privacy.py"
PARENT_FIXTURE_PATH = PRIVACY_MOBILE_DIR / "e11_wp21_fixtures.json"
CAPABILITY_REGISTRY_PATH = (
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "privacy" / "mobile"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_EXPECTED_PATH = ST01_FIXTURE_DIR / "expected_output.json"
ST01_NEGATIVES_PATH = ST01_FIXTURE_DIR / "negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-21-privacy-mobile.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

POLICY_MODULE_KEY = "uad_e11_wp21_st02_mobile_privacy_policy"
ENGINE_MODULE_KEY = "uad_e11_wp21_st02_mobile_privacy"
REGISTRY_MODULE_KEY = "uad_e11_wp21_st02_capability_registry"

INVARIANT_STATEMENT = (
    "Field policy drops restricted identifiers, personal apps and out-of-scope "
    "profiles; consent scope and erase handoff are explicit."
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
        raise ImportError(f"unable to load module at {path}")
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
capability_registry = _load_module(REGISTRY_MODULE_KEY, CAPABILITY_REGISTRY_PATH)
engine = _load_module(
    ENGINE_MODULE_KEY,
    ENGINE_PATH,
    temp_aliases={
        "e11_wp21_mobile_privacy_policy": policy,
        "e11_wp21_dep_android_capability_registry": capability_registry,
    },
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))

ST01_CASES_DOC: dict[str, Any] = engine.load_fixture(ST01_CASES_PATH)
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_PATH.read_text(encoding="utf-8"))
ST01_NEGATIVES_DOC: dict[str, Any] = json.loads(ST01_NEGATIVES_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DOC: dict[str, Any] = engine.load_fixture(PARENT_FIXTURE_PATH)

ST01_IDENTITIES: dict[str, Any] = ST01_CASES_DOC["identities"]
ST01_CASE_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in ST01_CASES_DOC["cases"]}
PARENT_IDENTITIES: dict[str, Any] = PARENT_FIXTURE_DOC["identities"]
PARENT_CASE_BY_ID: dict[str, dict[str, Any]] = {
    c["id"]: c for c in PARENT_FIXTURE_DOC["cases"]
}

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
UTC_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/(?:Users|home)/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")

ALLOWED_COLLECTOR_IMPORTS = frozenset(
    {
        "__future__",
        "collections.abc",
        "copy",
        "dataclasses",
        "datetime",
        "importlib.util",
        "json",
        "pathlib",
        "re",
        "sys",
        "typing",
        "uad_provenance.source_provenance",
        "uuid",
    }
)
FORBIDDEN_IO_OR_CONTROL_MODULES = frozenset(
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
FORBIDDEN_IO_OR_CONTROL_CALLS = frozenset(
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
FORBIDDEN_SHELL_SNIPPETS = (
    "adb ",
    "xcrun ",
    "devicectl ",
    "idevice",
    "pm uninstall",
    "pm install",
    "dpm ",
    "wipe ",
)

# Disjoint classification buckets verifying unknown vs denied vs malformed separation.
CONSENT_DENIED_REASON_CODES = frozenset(
    {
        "consent_missing",
        "consent_identity_mismatch",
        "consent_revoked",
        "consent_expired",
        "consent_not_yet_effective",
        "consent_scope_missing",
        "consent_profile_out_of_scope",
    }
)
CACHE_BLOCKED_REASON_CODES = frozenset(
    {
        "consent_revoked_ahead_of_upload",
        "consent_expired_ahead_of_upload",
        "partial_consent_block_ahead_of_upload",
    }
)
UNKNOWN_UNVERIFIED_TOKENS = frozenset(
    {
        "unknown",
        "catalog_match",
        "cross_profile_visibility",
        "hardware_revision",
        "personal_apps_inventory",
        "restricted_hardware_identifiers",
        "package_version_name",
        "os_build",
        "unknown_capability",
    }
)

# Explicit record of capabilities intentionally unexercised in offline verification.
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-android-package-manager-and-work-profile-ipc",
        "capability": (
            "Live Android 15 (API 35) PackageManager <queries>, QUERY_ALL_PACKAGES, "
            "DevicePolicyManager, and UserManager cross-profile enforcement"
        ),
        "scope": "android_device_runtime",
        "reason": (
            "Offline contract verification replays synthetic snapshots via "
            "minimize_mobile_payload() and capability_registry.resolve_all() "
            "with zero ADB or Android binder IPC."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/android/platform/capability_registry.py",
    },
    {
        "id": "live-apple-ios-ipados-mdm-and-byod-enrollment",
        "capability": (
            "Live iOS 18.0 / iPadOS 18.0 MDM queries, User Enrollment APFS separation, "
            "and unmanaged app-sandbox container metadata collection"
        ),
        "scope": "apple_mobile_runtime",
        "reason": (
            "Apple mobile payload minimization and BYOD/self_app_only rules are "
            "verified from synthetic JSON fixtures without live APNs or device enrollment."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-21-privacy-mobile.md",
    },
    {
        "id": "live-mobile-hardware-platform-matrix-replay",
        "capability": "Physical Android, iPhone, and iPad hardware verification updating platform-matrix.yaml",
        "scope": "platform_matrix_hardware",
        "reason": (
            "project/platform-matrix.yaml keeps Android, iPhone, and iPad at "
            "status not-yet-verified with evidence: null; synthetic tests never "
            "upgrade platform matrix readiness."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "project/platform-matrix.yaml",
    },
    {
        "id": "live-postgresql-three-collections-and-backend-erase-ack",
        "capability": (
            "Live PostgreSQL user_data, hardware_catalog, and software_catalog "
            "persistence, local encrypted cache storage, and remote backend erase ACK"
        ),
        "scope": "database_and_transport",
        "reason": (
            "MobileCachedUploadStore and catalog_projection() run strictly in "
            "memory; SQL DDL, network upload transport, and backend deletion "
            "APIs are unexercised offline."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "phase2-compute-participation-opt-in-execution",
        "capability": "Separate explicit Phase 2 compute participation opt-in and workload dispatch",
        "scope": "phase2_compute_opt_in",
        "reason": (
            "Passive Phase 1 enforces compute_opt_in_granted=False and refuses "
            "all device-control and compute actions (ADR 0002)."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/privacy/mobile/e11_wp21_mobile_privacy.py",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any test or collector path attempts network or subprocess I/O."""
    attempted: list[str] = []

    def _deny(label: str) -> Any:
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline contract suite attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "socket", _deny("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    return attempted


def _make_consent(
    spec: dict[str, Any],
    *,
    identities: dict[str, Any] = ST01_IDENTITIES,
    **overrides: Any,
) -> Any:
    payload = {
        "consent_id": identities["consent_id"],
        "tenant_id": identities["tenant_id"],
        "device_id": identities["device_id"],
        "enrollment_uuid": identities["enrollment_uuid"],
        **spec,
    }
    payload.update(overrides)
    return engine.consent_from_dict(payload)


def _make_ctx(
    spec: dict[str, Any],
    *,
    identities: dict[str, Any] = ST01_IDENTITIES,
    **overrides: Any,
) -> Any:
    payload = {
        "tenant_id": identities["tenant_id"],
        "device_id": identities["device_id"],
        "enrollment_uuid": identities["enrollment_uuid"],
        "source_id": identities["source_id"],
        "consent_id": identities["consent_id"],
        **spec,
    }
    payload.update(overrides)
    return engine.context_from_dict(payload)


def _extract_marked_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    allowed = set(OBS_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 required keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected v1 keys: {set(envelope) - allowed}"
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uuid_field], str)
        assert UUID_RE.fullmatch(envelope[uuid_field]), uuid_field
    assert isinstance(envelope["source_record_id"], str)
    assert 1 <= len(envelope["source_record_id"]) <= 256
    assert UTC_Z_RE.fullmatch(envelope["observed_at"]), envelope["observed_at"]
    assert UTC_Z_RE.fullmatch(envelope["ingested_at"]), envelope["ingested_at"]
    obs_dt = engine.parse_utc_timestamp(envelope["observed_at"], field_name="observed_at")
    ing_dt = engine.parse_utc_timestamp(envelope["ingested_at"], field_name="ingested_at")
    assert obs_dt <= ing_dt
    assert envelope["schema_version"] == "1.0.0"
    assert isinstance(envelope["collector_version"], str) and envelope["collector_version"]
    assert isinstance(envelope["raw_value"], dict)
    assert isinstance(envelope["normalized_value"], dict)
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None
    quality = envelope["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in {"observed", "partial", "unknown", "conflicting"}
    assert isinstance(quality["reasons"], list)
    assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def _assert_no_forbidden_tokens(node: Any, forbidden_tokens: list[str]) -> None:
    serialized = json.dumps(node, sort_keys=True)
    for token in forbidden_tokens:
        assert token not in serialized, f"forbidden token leaked into output: {token}"


def _apply_fixture_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    else:
        raise ValueError(f"unsupported mutation op: {op!r}")
    return mutated


def build_contract_verification_report() -> dict[str, Any]:
    """Execute deterministic offline verification summary for UAD-E11-WP21-T01-ST02."""
    st01_positive_summaries: list[dict[str, Any]] = []
    for case in ST01_CASES_DOC["cases"]:
        if "raw_snapshot" not in case:
            continue
        res = engine.minimize_mobile_payload(
            case["raw_snapshot"],
            _make_ctx(case["context"]),
            _make_consent(case["consent"]),
        )
        st01_positive_summaries.append(
            {
                "id": case["id"],
                "status": res["status"],
                "reason_code": res["reason_code"],
                "storage_stage": res["storage_stage"],
                "post_upload_masking_used": res["post_upload_masking_used"],
                "dropped_restricted_count": len(
                    res["policy_audit"]["dropped_restricted_identifiers"]
                ),
                "dropped_personal_apps_count": res["policy_audit"]["dropped_personal_apps_count"],
                "dropped_out_of_scope_profiles_count": res["policy_audit"][
                    "dropped_out_of_scope_profiles_count"
                ],
                "retained_packages": [
                    pkg["package_name"] for pkg in res["minimized_payload"]["packages"]
                ],
                "unverified_fields": res["minimized_payload"]["unverified_fields"],
            }
        )

    return {
        "work_item": "UAD-E11-WP21-T01-ST02",
        "issue": 868,
        "parent_work_item": "UAD-E11-WP21-T01",
        "parent_issue": 844,
        "sibling_fixture_work_item": "UAD-E11-WP21-T01-ST01",
        "sibling_fixture_issue": 867,
        "contract": "uad.e11.privacy.mobile",
        "schema_version": policy.SCHEMA_VERSION,
        "collector_version": policy.COLLECTOR_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "pinned_platforms": copy.deepcopy(policy.PINNED_PLATFORMS),
        "platform_matrix_status": policy.PLATFORM_MATRIX_STATUS,
        "exercised": {
            "st01_cases": len(ST01_CASES_DOC["cases"]),
            "st01_expected_cases": len(ST01_EXPECTED_DOC["expected_by_case_id"]),
            "parent_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "synthetic_forbidden_field_probes": len(
                ST01_NEGATIVES_DOC["synthetic_forbidden_field_probes"]
            ),
            "invalid_profile_targets": len(
                ST01_NEGATIVES_DOC["personal_apps_and_out_of_scope_controls"][
                    "invalid_profile_targets"
                ]
            ),
            "upload_payload_personal_and_scope_tampering": len(
                ST01_NEGATIVES_DOC["personal_apps_and_out_of_scope_controls"][
                    "upload_payload_personal_and_scope_tampering"
                ]
            ),
            "masking_placeholders": len(
                ST01_NEGATIVES_DOC["masking_placeholder_controls"]["placeholders"]
            ),
            "invalid_consents": len(
                ST01_NEGATIVES_DOC["consent_scope_and_purpose_controls"]["invalid_consents"]
            ),
            "stage_denials": len(
                ST01_NEGATIVES_DOC["consent_scope_and_purpose_controls"]["stage_denials"]
            ),
            "forbidden_actions": len(
                ST01_NEGATIVES_DOC["passive_phase1_and_control_controls"]["forbidden_actions"]
            ),
            "android_visibility_controls": len(
                ST01_NEGATIVES_DOC["android_visibility_and_permission_denied_controls"]
            ),
            "invalid_contexts": len(ST01_NEGATIVES_DOC["invalid_contexts"]),
            "invalid_fixture_mutations": len(ST01_NEGATIVES_DOC["invalid_fixture_mutations"]),
            "three_collection_leak_probes": len(
                ST01_NEGATIVES_DOC["three_collection_isolation_controls"]["leak_probes"]
            ),
        },
        "st01_positive_summaries": st01_positive_summaries,
        "offline_only": True,
        "live_network_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# ---------------------------------------------------------------------------
# 1. Per-WP sys.modules loading, layout hygiene, AST safety & doc alignment
# ---------------------------------------------------------------------------


def test_per_wp_sys_modules_registration_and_dependencies() -> None:
    assert sys.modules[POLICY_MODULE_KEY] is policy
    assert sys.modules[ENGINE_MODULE_KEY] is engine
    assert sys.modules[REGISTRY_MODULE_KEY] is capability_registry
    assert policy.__name__ == POLICY_MODULE_KEY
    assert engine.__name__ == ENGINE_MODULE_KEY
    assert capability_registry.__name__ == REGISTRY_MODULE_KEY
    assert policy.__file__ == str(POLICY_PATH)
    assert engine.__file__ == str(ENGINE_PATH)
    assert capability_registry.__file__ == str(CAPABILITY_REGISTRY_PATH)
    assert engine.policy is policy
    assert engine.capability_registry is capability_registry


def test_collector_modules_are_stdlib_only_and_zero_device_control_ast() -> None:
    for path in (POLICY_PATH, ENGINE_PATH, CAPABILITY_REGISTRY_PATH):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".", 1)[0]
                    assert root_pkg not in FORBIDDEN_IO_OR_CONTROL_MODULES, (
                        path.name,
                        alias.name,
                    )
                    assert alias.name in ALLOWED_COLLECTOR_IMPORTS, (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                assert node.module is not None
                root_pkg = node.module.split(".", 1)[0]
                assert root_pkg not in FORBIDDEN_IO_OR_CONTROL_MODULES, (
                    path.name,
                    node.module,
                )
                assert node.module in ALLOWED_COLLECTOR_IMPORTS, (path.name, node.module)
            elif isinstance(node, ast.Call):
                func_name = (
                    node.func.id
                    if isinstance(node.func, ast.Name)
                    else node.func.attr
                    if isinstance(node.func, ast.Attribute)
                    else None
                )
                if func_name is not None:
                    assert func_name not in FORBIDDEN_IO_OR_CONTROL_CALLS, (
                        path.name,
                        func_name,
                    )

        lowered = source.lower()
        for snippet in FORBIDDEN_SHELL_SNIPPETS:
            assert snippet not in lowered, (path.name, snippet)


def test_layout_hygiene_doc_parity_and_platform_matrix_alignment() -> None:
    for required in (
        POLICY_PATH,
        ENGINE_PATH,
        PARENT_FIXTURE_PATH,
        CAPABILITY_REGISTRY_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert required.is_file(), f"Missing required artifact: {required}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "privacy" / "__init__.py").exists()
    assert not (PRIVACY_MOBILE_DIR / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for token in (
        "UAD-E11-WP21-T01",
        "#844",
        "Android 15 (API level 35)",
        "iOS 18.0",
        "iPadOS 18.0",
        "not-yet-verified",
        "pre_upload_minimized",
    ):
        assert token in CONTRACT_DOC, token

    for url in policy.REFERENCE_URLS.values():
        assert url in CONTRACT_DOC, f"Missing reference URL in contract doc: {url}"

    assert _extract_marked_block(CONTRACT_DOC, "FIELD POLICY TABLE") == (
        policy.render_field_policy_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CONSENT ERASE TABLE") == (
        policy.render_consent_erase_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CASE TABLE") == (
        engine.render_case_table(PARENT_FIXTURE_DOC)
    )

    for collection_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection_name in THREE_COLLECTIONS_DOC
        assert collection_name in CONTRACT_DOC

    by_platform = {row["platform"]: row for row in PLATFORM_MATRIX["platforms"]}
    for platform_name in ("Android", "iPhone", "iPad"):
        assert by_platform[platform_name]["status"] == "not-yet-verified", platform_name
        assert by_platform[platform_name]["evidence"] is None, platform_name


def test_fixtures_and_suite_are_synthetic_and_free_of_secrets_or_local_paths() -> None:
    for doc in (ST01_CASES_DOC, ST01_EXPECTED_DOC, ST01_NEGATIVES_DOC):
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["work_item"] == "UAD-E11-WP21-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E11-WP21-T01"
        assert doc["issue"] == 867
        assert doc["parent_issue"] == 844

    assert ST01_CASES_DOC["pinned_platforms"] == policy.PINNED_PLATFORMS
    assert ST01_IDENTITIES["synthetic_collector_host"].endswith(".example.invalid")
    assert ST01_IDENTITIES["synthetic_mdm_host"].endswith(".example.invalid")

    for path in (
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_FIXTURE_PATH,
        Path(__file__),
    ):
        raw = path.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(raw), str(path)
        assert not PRIVATE_KEY_RE.search(raw), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), str(path)
        for mac in MAC_RE.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    case_ids = [c["id"] for c in ST01_CASES_DOC["cases"]]
    expected_ids = list(ST01_EXPECTED_DOC["expected_by_case_id"].keys())
    assert len(case_ids) == len(set(case_ids)) == len(expected_ids)
    assert set(case_ids) == set(expected_ids)


# ---------------------------------------------------------------------------
# 2. ST01 positive minimization, lineage, three-collection isolation & parent cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case_id",
    [
        "st01-android-work-profile-visibility-limited",
        "st01-android-device-owner-enterprise-full",
        "st01-ios-byod-user-enrollment-minimized",
        "st01-ipados-self-app-only-minimized",
    ],
)
def test_st01_positive_minimization_cases_against_real_collector(
    case_id: str, _forbid_live_network_and_subprocesses: list[str]
) -> None:
    case = ST01_CASE_BY_ID[case_id]
    expected = ST01_EXPECTED_DOC["expected_by_case_id"][case_id]
    raw_before = copy.deepcopy(case["raw_snapshot"])

    result = engine.minimize_mobile_payload(
        case["raw_snapshot"],
        _make_ctx(case["context"]),
        _make_consent(case["consent"]),
    )
    # Input snapshot is never mutated in place.
    assert case["raw_snapshot"] == raw_before

    for key in (
        "status",
        "reason_code",
        "upload_allowed",
        "collection_performed",
        "storage_stage",
        "post_upload_masking_used",
        "passive_discovery_only",
        "compute_opt_in_granted",
        "zero_device_control_commands",
        "policy_audit",
    ):
        assert result[key] == expected[key], (case_id, key)

    payload = result["minimized_payload"]
    assert set(payload.keys()).issubset(policy.ALLOWED_TOP_LEVEL_UPLOAD_FIELDS)
    assert payload["visibility_summary"] == expected["visibility_summary"]
    assert payload["model_metadata"] == expected["model_metadata"]
    assert payload["packages"] == expected["packages"]
    assert payload["unverified_fields"] == expected["unverified_fields"]

    # Hard upload boundary gate passes on the minimized payload.
    engine.validate_upload_payload_boundary(payload)

    envelope = result["envelope"]
    _assert_v1_envelope(envelope)
    assert envelope["quality"] == expected["quality"]
    assert envelope["raw_value"]["minimized_pre_upload"] is True

    # Source payload SHA-256 lineage is deterministic and excludes raw forbidden fields from raw_value.
    expected_raw_sha = "sha256:" + hashlib.sha256(
        json.dumps(case["raw_snapshot"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    prov = envelope["normalized_value"]["provenance"]
    assert prov["raw_source_sha256"] == expected_raw_sha
    assert prov["minimized_payload_sha256"] == payload["minimized_payload_sha256"]
    assert prov["raw_source_sha256"] != prov["minimized_payload_sha256"]
    assert prov["lineage"] == [prov["raw_source_sha256"], prov["minimized_payload_sha256"]]
    assert prov["origin"]["kind"] == "device_local"

    replay = engine.minimize_mobile_payload(
        copy.deepcopy(case["raw_snapshot"]),
        _make_ctx(case["context"]),
        _make_consent(case["consent"]),
    )
    assert replay["minimized_payload"]["minimized_payload_sha256"] == payload["minimized_payload_sha256"]
    assert replay["envelope"]["observation_id"] == envelope["observation_id"]
    assert replay["envelope"]["source_record_id"] == envelope["source_record_id"]

    # Three-collection separation: user_data vs hardware_catalog & software_catalog.
    user_rec = result["user_data_record"]
    assert user_rec["collection"] == "user_data"
    assert user_rec["storage_stage"] == "pre_upload_minimized"
    assert user_rec["post_upload_masking_used"] is False
    assert user_rec["passive_discovery_only"] is True
    assert user_rec["compute_opt_in_granted"] is False
    assert user_rec["zero_device_control_commands"] is True

    hw_proj = result["hardware_catalog_projection"]
    sw_proj = result["software_catalog_projection"]
    assert hw_proj == expected["hardware_catalog_projection"]
    assert sw_proj == expected["software_catalog_projection"]
    assert hw_proj["hardware_revision"] == "unknown"
    assert hw_proj["hardware_revision_guessed"] is False
    assert (
        engine.catalog_projection_leaks(
            {"hardware_catalog": hw_proj, "software_catalog": sw_proj}
        )
        == []
    )

    for artifact in (
        payload,
        envelope,
        user_rec,
        hw_proj,
        sw_proj,
        result["policy_audit"],
    ):
        _assert_no_forbidden_tokens(artifact, expected["forbidden_leaked_tokens"])

    assert _forbid_live_network_and_subprocesses == []


def test_parent_positive_and_all_restricted_identifiers_dropped_pre_upload() -> None:
    for cid in (
        "android-work-profile-visibility-limited-minimized",
        "android-device-owner-enterprise-full-minimized",
        "apple-byod-managed-apps-minimized",
        "apple-ipados-self-app-only-minimized",
    ):
        case = PARENT_CASE_BY_ID[cid]
        res = engine.minimize_mobile_payload(
            case["raw_snapshot"],
            _make_ctx(case["context"], identities=PARENT_IDENTITIES),
            _make_consent(case["consent"], identities=PARENT_IDENTITIES),
        )
        assert res["status"] == "minimized"
        assert res["upload_allowed"] is True
        assert res["storage_stage"] == "pre_upload_minimized"
        assert res["post_upload_masking_used"] is False
        assert res["zero_device_control_commands"] is True
        _assert_v1_envelope(res["envelope"])

    # Verify every documented restricted identifier name + casing/separator variant is dropped.
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    synthetic_snapshot = copy.deepcopy(base_case["raw_snapshot"])
    synthetic_values: list[str] = []
    for idx, ident_name in enumerate(policy.RESTRICTED_IDENTIFIER_NAMES):
        token = f"SYNTH-RESTRICTED-{idx:02d}-{ident_name}"
        synthetic_snapshot[ident_name] = token
        synthetic_values.append(token)
    synthetic_snapshot["Wifi-Mac"] = "02:00:00:aa:bb:cc"
    synthetic_snapshot["bluetooth.mac"] = "02:00:00:aa:bb:dd"
    synthetic_values.extend(["02:00:00:aa:bb:cc", "02:00:00:aa:bb:dd"])

    res = engine.minimize_mobile_payload(
        synthetic_snapshot,
        _make_ctx(base_case["context"]),
        _make_consent(base_case["consent"]),
    )
    assert res["upload_allowed"] is True
    assert set(policy.RESTRICTED_IDENTIFIER_NAMES).issubset(
        set(res["policy_audit"]["dropped_restricted_identifiers"])
    )
    assert {"Wifi-Mac", "bluetooth.mac"}.issubset(
        set(res["policy_audit"]["dropped_restricted_identifiers"])
    )
    _assert_no_forbidden_tokens(res["minimized_payload"], synthetic_values)
    _assert_no_forbidden_tokens(res["envelope"], synthetic_values)
    _assert_no_forbidden_tokens(res["user_data_record"], synthetic_values)


# ---------------------------------------------------------------------------
# 3. ST01 cached-upload lifecycle, consent revocation/expiry & erase handoff
# ---------------------------------------------------------------------------


def test_st01_cached_upload_happy_path_stage_and_flush() -> None:
    case = ST01_CASE_BY_ID["st01-cached-upload-stage-and-flush-happy-path"]
    base_case = ST01_CASE_BY_ID[case["base_case_id"]]
    expected = ST01_EXPECTED_DOC["expected_by_case_id"][case["id"]]
    ts = case["timestamps"]

    store = engine.MobileCachedUploadStore()
    store.register_consent(
        _make_consent(
            base_case["consent"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        )
    )
    staged = store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(
            base_case["context"],
            observed_at=ts["observed_at"],
            ingested_at=ts["ingested_at"],
        ),
    )
    assert staged["staged"] is expected["staged"]
    assert len(store.cached_uploads(tenant_id=ST01_IDENTITIES["tenant_id"])) == 1

    flushed = store.flush_cached_uploads(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        device_id=ST01_IDENTITIES["device_id"],
        upload_at=ts["upload_at"],
    )
    exp_flush = expected["flush_result"]
    for key in (
        "status",
        "reason_code",
        "upload_allowed",
        "uploaded_count",
        "purged_cached_count",
        "remaining_cached_count",
    ):
        assert flushed[key] == exp_flush[key], key
    assert len(flushed["erase_handoffs"]) == exp_flush["erase_handoffs_count"]
    assert flushed["passive_discovery_only"] is True
    assert flushed["compute_opt_in_granted"] is False
    assert flushed["zero_device_control_commands"] is True
    assert (
        len(store.uploaded_user_data(tenant_id=ST01_IDENTITIES["tenant_id"]))
        == expected["uploaded_user_data_count"]
    )


def test_st01_consent_revoked_ahead_of_cached_upload_deferred_purge() -> None:
    case = ST01_CASE_BY_ID["st01-consent-revoked-ahead-of-cached-upload-deferred-purge"]
    base_case = ST01_CASE_BY_ID[case["base_case_id"]]
    expected = ST01_EXPECTED_DOC["expected_by_case_id"][case["id"]]
    ts = case["timestamps"]

    store = engine.MobileCachedUploadStore()
    store.register_consent(
        _make_consent(
            base_case["consent"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        )
    )
    staged = store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(
            base_case["context"],
            observed_at=ts["staged_observed_at"],
            ingested_at=ts["staged_ingested_at"],
        ),
    )
    assert staged["staged"] is expected["staged"]
    cache_id = staged["cache_entry_id"]

    rev_res = store.revoke_consent(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        device_id=ST01_IDENTITIES["device_id"],
        consent_id=ST01_IDENTITIES["consent_id"],
        revoked_at=ts["revoked_at"],
        reason=case["revocation_reason"],
        purge_cached_immediately=False,
    )
    assert rev_res["status"] == expected["revoke_result"]["status"]
    assert rev_res["purged_cached_count"] == expected["revoke_result"]["purged_cached_count"]
    assert rev_res["erase_handoff"] is None
    assert rev_res["zero_device_control_commands"] is True

    flush_res = store.flush_cached_uploads(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        device_id=ST01_IDENTITIES["device_id"],
        upload_at=ts["flush_at_exact_boundary"],
    )
    exp_flush = expected["flush_result"]
    for key in (
        "status",
        "reason_code",
        "upload_allowed",
        "uploaded_count",
        "purged_cached_count",
        "remaining_cached_count",
    ):
        assert flush_res[key] == exp_flush[key], key
    assert len(flush_res["erase_handoffs"]) == exp_flush["erase_handoffs_count"]
    assert store.uploaded_user_data(tenant_id=ST01_IDENTITIES["tenant_id"]) == []

    handoff = flush_res["erase_handoffs"][0]
    exp_h = expected["handoff_expectations"]
    assert handoff["trigger"] == exp_h["trigger"]
    assert handoff["handoff_state"] == exp_h["initial_handoff_state"]
    assert handoff["local_cache_purged"] is exp_h["local_cache_purged"]
    assert handoff["purged_cached_count"] == exp_h["purged_cached_count"]
    assert handoff["purged_cached_record_ids"] == [cache_id]
    assert handoff["shared_catalog_impact"] == exp_h["shared_catalog_impact"]
    assert handoff["zero_device_control_commands"] is True
    assert (
        handoff["audit_tombstone"]["contains_payload_values"]
        is exp_h["audit_tombstone_contains_payload_values"]
    )
    _assert_no_forbidden_tokens(
        handoff["audit_tombstone"],
        ST01_EXPECTED_DOC["expected_by_case_id"][case["base_case_id"]]["forbidden_leaked_tokens"],
    )

    ack = store.acknowledge_erase_handoff(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        handoff_id=handoff["handoff_id"],
        acknowledged_at=ts["erase_ack_at"],
    )
    assert ack["handoff_state"] == exp_h["acknowledged_handoff_state"]
    assert ack["acknowledged_at"] == ts["erase_ack_at"]

    post_stage = store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(
            base_case["context"],
            observed_at=ts["post_revocation_stage_at"],
            ingested_at=ts["post_revocation_stage_at"],
        ),
    )
    for key, val in expected["post_revocation_stage"].items():
        assert post_stage[key] == val, key


def test_st01_consent_revoked_immediate_purge_and_remote_delete() -> None:
    case = ST01_CASE_BY_ID["st01-consent-revoked-with-immediate-purge-and-remote-delete"]
    base_case = ST01_CASE_BY_ID[case["base_case_id"]]
    expected = ST01_EXPECTED_DOC["expected_by_case_id"][case["id"]]
    ts = case["timestamps"]

    store = engine.MobileCachedUploadStore()
    store.register_consent(
        _make_consent(
            base_case["consent"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        )
    )
    store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(
            base_case["context"],
            observed_at=ts["first_observed_at"],
            ingested_at=ts["first_ingested_at"],
        ),
    )
    first_flush = store.flush_cached_uploads(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        device_id=ST01_IDENTITIES["device_id"],
        upload_at=ts["first_upload_at"],
    )
    assert first_flush["uploaded_count"] == expected["first_flush_uploaded_count"]
    uploaded_obs_id = first_flush["uploaded_records"][0]["observation_id"]

    store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(
            base_case["context"],
            observed_at=ts["second_observed_at"],
            ingested_at=ts["second_ingested_at"],
        ),
    )
    imm_rev = store.revoke_consent(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        device_id=ST01_IDENTITIES["device_id"],
        consent_id=ST01_IDENTITIES["consent_id"],
        revoked_at=ts["revoked_at"],
        reason=case["revocation_reason"],
        purge_cached_immediately=True,
    )
    assert imm_rev["status"] == expected["immediate_revoke"]["status"]
    assert imm_rev["purged_cached_count"] == expected["immediate_revoke"]["purged_cached_count"]
    assert store.cached_uploads(tenant_id=ST01_IDENTITIES["tenant_id"]) == []

    handoff = imm_rev["erase_handoff"]
    exp_h = expected["handoff_expectations"]
    assert handoff["trigger"] == exp_h["trigger"]
    assert handoff["handoff_state"] == exp_h["initial_handoff_state"]
    assert handoff["local_cache_purged"] is exp_h["local_cache_purged"]
    assert handoff["remote_delete_targets"]["collection"] == exp_h["remote_delete_collection"]
    assert handoff["remote_delete_targets"]["observation_ids"] == [uploaded_obs_id]
    assert (
        len(handoff["remote_delete_targets"]["observation_ids"])
        == exp_h["remote_delete_observation_count"]
    )
    assert handoff["shared_catalog_impact"] == exp_h["shared_catalog_impact"]
    assert (
        handoff["audit_tombstone"]["contains_payload_values"]
        is exp_h["audit_tombstone_contains_payload_values"]
    )

    ack = store.acknowledge_erase_handoff(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        handoff_id=handoff["handoff_id"],
        acknowledged_at=ts["erase_ack_at"],
    )
    assert ack["handoff_state"] == exp_h["acknowledged_handoff_state"]
    assert (
        len(store.uploaded_user_data(tenant_id=ST01_IDENTITIES["tenant_id"]))
        == expected["post_ack_uploaded_user_data_count"]
    )


def test_st01_consent_expired_ahead_of_cached_upload() -> None:
    case = ST01_CASE_BY_ID["st01-consent-expired-ahead-of-cached-upload"]
    base_case = ST01_CASE_BY_ID[case["base_case_id"]]
    expected = ST01_EXPECTED_DOC["expected_by_case_id"][case["id"]]
    ts = case["timestamps"]

    store = engine.MobileCachedUploadStore()
    store.register_consent(
        _make_consent(
            base_case["consent"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        )
    )
    staged = store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(
            base_case["context"],
            observed_at=ts["staged_observed_at"],
            ingested_at=ts["staged_ingested_at"],
        ),
    )
    assert staged["staged"] is expected["staged"]

    flush_res = store.flush_cached_uploads(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        device_id=ST01_IDENTITIES["device_id"],
        upload_at=ts["flush_at_exact_expiry"],
    )
    exp_flush = expected["flush_result"]
    for key in (
        "status",
        "reason_code",
        "upload_allowed",
        "uploaded_count",
        "purged_cached_count",
        "remaining_cached_count",
    ):
        assert flush_res[key] == exp_flush[key], key
    assert len(flush_res["erase_handoffs"]) == exp_flush["erase_handoffs_count"]

    handoff = flush_res["erase_handoffs"][0]
    exp_h = expected["handoff_expectations"]
    assert handoff["trigger"] == exp_h["trigger"]
    assert handoff["handoff_state"] == exp_h["initial_handoff_state"]
    assert handoff["local_cache_purged"] is exp_h["local_cache_purged"]
    assert handoff["shared_catalog_impact"] == exp_h["shared_catalog_impact"]
    assert (
        handoff["audit_tombstone"]["contains_payload_values"]
        is exp_h["audit_tombstone_contains_payload_values"]
    )
    ack = store.acknowledge_erase_handoff(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        handoff_id=handoff["handoff_id"],
        acknowledged_at=ts["erase_ack_at"],
    )
    assert ack["handoff_state"] == exp_h["acknowledged_handoff_state"]


def test_st01_explicit_erasure_handoff_cross_device_and_tenant_isolated() -> None:
    case = ST01_CASE_BY_ID["st01-explicit-user-erasure-handoff-cross-device-isolated"]
    base_case = ST01_CASE_BY_ID[case["base_case_id"]]
    expected = ST01_EXPECTED_DOC["expected_by_case_id"][case["id"]]
    ts = case["timestamps"]

    store = engine.MobileCachedUploadStore()
    for consent in (
        _make_consent(
            base_case["consent"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        ),
        _make_consent(
            base_case["consent"],
            device_id=ST01_IDENTITIES["device_other_id"],
            enrollment_uuid=ST01_IDENTITIES["enrollment_other_uuid"],
            consent_id=ST01_IDENTITIES["consent_other_id"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        ),
        _make_consent(
            base_case["consent"],
            tenant_id=ST01_IDENTITIES["tenant_other_id"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        ),
    ):
        store.register_consent(consent)

    ctx_base = {
        **base_case["context"],
        "observed_at": ts["staged_observed_at"],
        "ingested_at": ts["staged_ingested_at"],
    }
    store.stage_for_upload(base_case["raw_snapshot"], _make_ctx(ctx_base))
    store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(
            ctx_base,
            device_id=ST01_IDENTITIES["device_other_id"],
            enrollment_uuid=ST01_IDENTITIES["enrollment_other_uuid"],
            consent_id=ST01_IDENTITIES["consent_other_id"],
        ),
    )
    store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(ctx_base, tenant_id=ST01_IDENTITIES["tenant_other_id"]),
    )

    handoff = store.request_erase_handoff(
        tenant_id=ST01_IDENTITIES["tenant_id"],
        device_id=ST01_IDENTITIES["device_id"],
        enrollment_uuid=ST01_IDENTITIES["enrollment_uuid"],
        consent_id=ST01_IDENTITIES["consent_id"],
        requested_at=ts["erasure_requested_at"],
        trigger="user_erasure_request",
    )
    exp_h = expected["handoff_expectations"]
    assert handoff["trigger"] == exp_h["trigger"]
    assert handoff["handoff_state"] == exp_h["initial_handoff_state"]
    assert handoff["local_cache_purged"] is exp_h["local_cache_purged"]
    assert handoff["purged_cached_count"] == exp_h["purged_cached_count"]
    assert handoff["shared_catalog_impact"] == exp_h["shared_catalog_impact"]
    assert (
        handoff["audit_tombstone"]["contains_payload_values"]
        is exp_h["audit_tombstone_contains_payload_values"]
    )

    iso = expected["isolation_counts"]
    assert (
        len(
            store.cached_uploads(
                tenant_id=ST01_IDENTITIES["tenant_id"],
                device_id=ST01_IDENTITIES["device_id"],
            )
        )
        == iso["device_a_remaining_cache"]
    )
    assert (
        len(
            store.cached_uploads(
                tenant_id=ST01_IDENTITIES["tenant_id"],
                device_id=ST01_IDENTITIES["device_other_id"],
            )
        )
        == iso["device_b_remaining_cache"]
    )
    assert (
        len(store.cached_uploads(tenant_id=ST01_IDENTITIES["tenant_other_id"]))
        == iso["foreign_tenant_remaining_cache"]
    )

    assert (
        store.get_erase_handoff(
            tenant_id=ST01_IDENTITIES["tenant_other_id"],
            handoff_id=handoff["handoff_id"],
        )
        is None
    )
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_info:
        store.acknowledge_erase_handoff(
            tenant_id=ST01_IDENTITIES["tenant_other_id"],
            handoff_id=handoff["handoff_id"],
            acknowledged_at=ts["cross_tenant_ack_at"],
        )
    assert exc_info.value.code == expected["cross_tenant_ack_error_code"]

    # Acknowledging before requested_at fails closed as invalid_timestamp_order.
    with pytest.raises(engine.MobilePrivacyContractError) as exc_order:
        store.acknowledge_erase_handoff(
            tenant_id=ST01_IDENTITIES["tenant_id"],
            handoff_id=handoff["handoff_id"],
            acknowledged_at=ts["staged_observed_at"],
        )
    assert exc_order.value.code == "invalid_timestamp_order"


# ---------------------------------------------------------------------------
# 4. ST01 negative controls: forbidden fields, personal apps, masking, consent, ADR 0002
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "probe",
    ST01_NEGATIVES_DOC["synthetic_forbidden_field_probes"],
    ids=[p["id"] for p in ST01_NEGATIVES_DOC["synthetic_forbidden_field_probes"]],
)
def test_st01_negative_control_forbidden_fields_rejected_at_gate_and_flush(
    probe: dict[str, Any],
) -> None:
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    base_payload = engine.minimize_mobile_payload(
        base_case["raw_snapshot"],
        _make_ctx(base_case["context"]),
        _make_consent(base_case["consent"]),
    )["minimized_payload"]

    tampered = copy.deepcopy(base_payload)
    loc = probe["location"]
    if loc == "top_level":
        tampered[probe["field"]] = probe["value"]
    elif loc == "model_metadata":
        tampered["model_metadata"][probe["field"]] = probe["value"]
    elif loc == "packages_0":
        tampered["packages"][0][probe["field"]] = probe["value"]
    elif loc == "visibility_summary":
        tampered["visibility_summary"][probe["field"]] = probe["value"]
    else:
        raise ValueError(f"unsupported probe location: {loc!r}")

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_gate:
        engine.validate_upload_payload_boundary(tampered)
    assert exc_gate.value.code == probe["expected_code"]

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_cat:
        engine.catalog_projection(tampered)
    assert exc_cat.value.code == probe["expected_code"]

    store = engine.MobileCachedUploadStore()
    store.register_consent(_make_consent(base_case["consent"]))
    store.stage_for_upload(base_case["raw_snapshot"], _make_ctx(base_case["context"]))
    store._cached_uploads[0]["minimized_payload"] = tampered
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_flush:
        store.flush_cached_uploads(
            tenant_id=ST01_IDENTITIES["tenant_id"],
            device_id=ST01_IDENTITIES["device_id"],
            upload_at="2026-12-07T10:02:00Z",
        )
    assert exc_flush.value.code == probe["expected_code"]
    assert store.uploaded_user_data(tenant_id=ST01_IDENTITIES["tenant_id"]) == []


def test_st01_negative_control_personal_apps_and_out_of_scope_profiles() -> None:
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    controls = ST01_NEGATIVES_DOC["personal_apps_and_out_of_scope_controls"]

    for target in controls["invalid_profile_targets"]:
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_t:
            _make_ctx(
                base_case["context"],
                target_profile_scope=target["profile_scope"],
                target_profile_id=target["profile_id"],
            )
        assert exc_t.value.code == target["expected_code"], target["id"]

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_c:
        _make_consent(base_case["consent"], allow_personal_apps=True)
    assert exc_c.value.code == "personal_apps_upload_forbidden"

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_ctx:
        _make_ctx(base_case["context"], allow_personal_apps=True)
    assert exc_ctx.value.code == "personal_apps_upload_forbidden"

    base_payload = engine.minimize_mobile_payload(
        base_case["raw_snapshot"],
        _make_ctx(base_case["context"]),
        _make_consent(base_case["consent"]),
    )["minimized_payload"]

    for item in controls["upload_payload_personal_and_scope_tampering"]:
        tampered = copy.deepcopy(base_payload)
        mode = item["tamper"]
        if mode == "add_personal_apps_collection":
            tampered["personal_apps"] = [{"package_name": "com.example.st01.personal.app"}]
        elif mode == "mark_package_personal_scope":
            tampered["packages"][0]["profile_scope"] = "personal"
        elif mode == "add_package_is_personal_flag":
            tampered["packages"][0]["is_personal"] = True
        elif mode == "add_other_profiles_collection":
            tampered["other_profiles"] = {"personal_0": {"profile_id": 0}}
        elif mode == "foreign_package_profile_id":
            tampered["packages"][0]["profile_id"] = 12
        else:
            raise ValueError(f"unsupported tamper mode: {mode!r}")

        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_p:
            engine.validate_upload_payload_boundary(tampered)
        assert exc_p.value.code == item["expected_code"], item["id"]


def test_st01_negative_control_masking_placeholders_fail_closed_pre_upload() -> None:
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    base_payload = engine.minimize_mobile_payload(
        base_case["raw_snapshot"],
        _make_ctx(base_case["context"]),
        _make_consent(base_case["consent"]),
    )["minimized_payload"]

    controls = ST01_NEGATIVES_DOC["masking_placeholder_controls"]
    for placeholder in controls["placeholders"]:
        masked_model = copy.deepcopy(base_payload)
        masked_model["model_metadata"]["model"] = placeholder
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_m:
            engine.validate_upload_payload_boundary(masked_model)
        assert exc_m.value.code == controls["expected_code"]

        masked_pkg = copy.deepcopy(base_payload)
        masked_pkg["packages"][0]["version_name"] = placeholder
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_p:
            engine.validate_upload_payload_boundary(masked_pkg)
        assert exc_p.value.code == controls["expected_code"]

        # Masking placeholders in raw_snapshot also fail closed before staging.
        raw_masked = copy.deepcopy(base_case["raw_snapshot"])
        raw_masked["model_metadata"]["model"] = placeholder
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_raw:
            engine.minimize_mobile_payload(
                raw_masked,
                _make_ctx(base_case["context"]),
                _make_consent(base_case["consent"]),
            )
        assert exc_raw.value.code == controls["expected_code"]


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["consent_scope_and_purpose_controls"]["invalid_consents"],
    ids=[
        c["id"]
        for c in ST01_NEGATIVES_DOC["consent_scope_and_purpose_controls"]["invalid_consents"]
    ],
)
def test_st01_negative_control_invalid_consent_fails_closed(control: dict[str, Any]) -> None:
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    expected_cls = getattr(engine, control["expected_error_class"])
    with pytest.raises(expected_cls) as exc_info:
        _make_consent(base_case["consent"], **control["override"])
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["consent_scope_and_purpose_controls"]["stage_denials"],
    ids=[
        c["id"]
        for c in ST01_NEGATIVES_DOC["consent_scope_and_purpose_controls"]["stage_denials"]
    ],
)
def test_st01_negative_control_consent_stage_denials(control: dict[str, Any]) -> None:
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    store = engine.MobileCachedUploadStore()
    mode = control["mode"]
    ctx_overrides: dict[str, Any] = {}

    if mode == "missing_consent":
        pass
    elif mode == "narrowed_scope":
        store.register_consent(
            _make_consent(base_case["consent"], allowed_scopes=tuple(control["allowed_scopes"]))
        )
    elif mode == "profile_id_mismatch":
        store.register_consent(
            _make_consent(
                base_case["consent"],
                allowed_profile_ids=tuple(control["allowed_profile_ids"]),
            )
        )
    elif mode == "before_granted_at":
        store.register_consent(_make_consent(base_case["consent"]))
        ctx_overrides["observed_at"] = control["observed_at"]
        ctx_overrides["ingested_at"] = control["ingested_at"]
    else:
        raise ValueError(f"unsupported stage denial mode: {mode!r}")

    res = store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(base_case["context"], **ctx_overrides),
    )
    assert res["status"] == control["expected_status"]
    assert res["reason_code"] == control["expected_reason_code"]
    assert res["staged"] is False
    assert res["upload_allowed"] is False
    assert res["collection_performed"] is False
    assert res["minimized_payload"] is None
    assert res["envelope"] is None
    assert res["user_data_record"] is None
    assert res["hardware_catalog_projection"] is None
    assert res["software_catalog_projection"] is None
    assert res["zero_device_control_commands"] is True
    assert store.cached_uploads(tenant_id=ST01_IDENTITIES["tenant_id"]) == []


def test_st01_negative_control_passive_phase1_and_control_actions() -> None:
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    controls = ST01_NEGATIVES_DOC["passive_phase1_and_control_controls"]

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_ctx:
        _make_ctx(base_case["context"], compute_opt_in_granted=True)
    assert exc_ctx.value.code == controls["expected_code"]

    for action in controls["forbidden_actions"]:
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_act:
            _make_ctx(base_case["context"], requested_actions=(action,))
        assert exc_act.value.code == controls["expected_code"], action


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["android_visibility_and_permission_denied_controls"],
    ids=[
        c["id"]
        for c in ST01_NEGATIVES_DOC["android_visibility_and_permission_denied_controls"]
    ],
)
def test_st01_negative_control_android_visibility_and_permission_denied(
    control: dict[str, Any],
) -> None:
    res = capability_registry.resolve_capability(
        control["capability_id"],
        api_level=control["api_level"],
        target_sdk=control["target_sdk"],
        permissions=control["permissions"],
        enrollment=control["enrollment"],
    )
    assert res["status"] == control["expected_status"]
    assert res["evidence"]["reason_code"] == control["expected_reason_code"]
    assert res["inferred"] is control["expected_inferred"]


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["invalid_contexts"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["invalid_contexts"]],
)
def test_st01_negative_control_invalid_context_fails_closed(control: dict[str, Any]) -> None:
    base_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    expected_cls = getattr(engine, control["expected_error_class"])
    with pytest.raises(expected_cls) as exc_info:
        _make_ctx(base_case["context"], **control["override"])
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["invalid_fixture_mutations"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["invalid_fixture_mutations"]],
)
def test_st01_negative_control_invalid_fixture_mutation_fails_closed(
    control: dict[str, Any], tmp_path: Path
) -> None:
    mutated = _apply_fixture_mutation(ST01_CASES_DOC, control["mutation"])
    mutated_path = tmp_path / f"{control['id']}.json"
    mutated_path.write_text(json.dumps(mutated), encoding="utf-8")
    with pytest.raises(engine.MobilePrivacyContractError) as exc_info:
        engine.load_fixture(mutated_path)
    assert exc_info.value.code == control["expected_code"]


def test_st01_negative_control_three_collection_isolation_blocks_catalog_leaks() -> None:
    iso = ST01_NEGATIVES_DOC["three_collection_isolation_controls"]
    for field in iso["user_data_only_fields"]:
        assert policy.catalog_admission(field) == "user_data_only", field
    for field in iso["catalog_safe_fields"]:
        assert policy.catalog_admission(field) == "catalog_safe", field

    for probe in iso["leak_probes"]:
        projection = {
            "hardware_catalog": {},
            "software_catalog": {},
        }
        projection[probe["collection"]][probe["field"]] = probe["value"]
        assert engine.catalog_projection_leaks(projection) == [probe["expected_path"]]


# ---------------------------------------------------------------------------
# 5. Explicit unknown vs denied separation & unexercised capability report
# ---------------------------------------------------------------------------


def test_explicit_unknown_vs_denied_separation_with_zero_fabrication() -> None:
    assert CONSENT_DENIED_REASON_CODES.isdisjoint(UNKNOWN_UNVERIFIED_TOKENS)
    assert CACHE_BLOCKED_REASON_CODES.isdisjoint(UNKNOWN_UNVERIFIED_TOKENS)

    # 1. Android API 35 work profile keeps unknown visibility/cross-profile states distinct from
    #    permission_denied on QUERY_ALL_PACKAGES.
    work_case = ST01_CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    work_res = engine.minimize_mobile_payload(
        work_case["raw_snapshot"],
        _make_ctx(work_case["context"]),
        _make_consent(work_case["consent"]),
    )
    assert work_res["status"] == "minimized"
    assert work_res["reason_code"] == "permission_denied"
    vis = work_res["minimized_payload"]["visibility_summary"]
    assert vis["cross_profile_visibility"] == "unknown"
    assert vis["invisible_apps_state"] == "unknown"
    assert vis["absent_package_implies_uninstall"] is False
    assert vis["all_app_enumeration_assumed"] is False
    assert vis["personal_apps_visibility"] == "not_collected_out_of_policy"
    assert work_res["hardware_catalog_projection"]["hardware_revision"] == "unknown"
    assert work_res["hardware_catalog_projection"]["hardware_revision_guessed"] is False

    # 2. capability_registry separates restricted/permission_denied from unsupported/unknown_capability.
    denied_cap = capability_registry.resolve_capability(
        "package_visibility_query_all",
        api_level=35,
        target_sdk=35,
        permissions=(),
        enrollment="work_profile",
    )
    unknown_cap = capability_registry.resolve_capability(
        "nonexistent_synthetic_capability",
        api_level=35,
        target_sdk=35,
        permissions=(),
        enrollment="work_profile",
    )
    assert denied_cap["status"] == "restricted"
    assert denied_cap["evidence"]["reason_code"] == "permission_denied"
    assert denied_cap["inferred"] is False
    assert unknown_cap["status"] == "unsupported"
    assert unknown_cap["evidence"]["reason_code"] == "unknown_capability"
    assert unknown_cap["inferred"] is False

    # 3. Consent denial emits status="denied" with empty artifacts (never "unknown" or partial).
    denied_res = engine.minimize_mobile_payload(
        work_case["raw_snapshot"],
        _make_ctx(work_case["context"]),
        None,
    )
    assert denied_res["status"] == "denied"
    assert denied_res["reason_code"] in CONSENT_DENIED_REASON_CODES
    assert denied_res["upload_allowed"] is False
    assert denied_res["collection_performed"] is False
    assert denied_res["minimized_payload"] is None
    assert denied_res["envelope"] is None
    assert denied_res["user_data_record"] is None


def test_unexercised_capabilities_and_verification_report_are_explicit() -> None:
    report = build_contract_verification_report()
    assert report == build_contract_verification_report()
    serialized = json.dumps(report, sort_keys=True)
    assert not LOCAL_HOME_PATH_RE.search(serialized)

    assert report["work_item"] == "UAD-E11-WP21-T01-ST02"
    assert report["issue"] == 868
    assert report["parent_issue"] == 844
    assert report["sibling_fixture_issue"] == 867
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["device_runtime_proven"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True
    assert report["platform_matrix_status"] == "not-yet-verified"

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) >= 5
    seen_ids: set[str] = set()
    for item in unexercised:
        assert item["id"] and item["id"] not in seen_ids
        seen_ids.add(item["id"])
        assert item["status"] == "unexercised_offline"
        assert item["device_runtime_proven"] is False
        assert isinstance(item["capability"], str) and item["capability"]
        assert isinstance(item["reason"], str) and item["reason"]
        assert (ROOT / item["evidence_ref"]).is_file(), item["evidence_ref"]
