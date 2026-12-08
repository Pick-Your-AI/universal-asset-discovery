"""Offline contract verification suite for UAD-E11-WP01-T01-ST02 (#756).

Verifies the Android current-profile collector contract
(``docs/architecture/contracts/e11-01-android-collector.md``) and parent T01
collector module
(``collectors/android/collector/e11_wp01_android_collector.py``, #734) against
the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e11/android/collector/`` (#755).

Package-specific invariant:
    Synthetic local package/build snapshot -> envelope with provenance and
    capability status; invisible apps remain unknown and never imply uninstall.

Enforces:
    - All ST01 fixture cases (positive baselines, ``empty_visible_list``,
      ``denied_query``, ``same_package_other_profile``, ``api_unavailable``)
      and all ST01 negative controls against the real collector module.
    - Explicit separation of ``unknown`` (invisible, absent, cross-profile),
      ``denied`` / ``denied_no_consent`` / ``restricted`` (permission or
      visibility-filtered or consent-blocked), and ``unavailable`` /
      ``unsupported`` (API not available), with zero fabrication.
    - Strict PostgreSQL three-collection isolation (``user_data``,
      ``hardware_catalog``, ``software_catalog``) and SHA-256 provenance lineage.
    - Zero device-control commands at runtime and in static AST inspection.
    - Explicit reporting of unexercised live-device/framework capabilities.

Python 3.12+ standard library only (with pytest); 100% offline.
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
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_provenance.source_provenance import (  # noqa: E402
    LineageMismatch,
    ProvenanceStore,
    canonical,
    check_origin,
    sha256,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "android" / "collector"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"

COLLECTOR_PATH = (
    ROOT / "collectors" / "android" / "collector" / "e11_wp01_android_collector.py"
)
REGISTRY_PATH = (
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-01-android-collector.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

REGISTRY_MODULE_KEY = "uad_e11_wp01_st02_capability_registry"
COLLECTOR_MODULE_KEY = "uad_e11_wp01_st02_android_collector"

INVARIANT_STATEMENT = (
    "Synthetic local package/build snapshot -> envelope with provenance and "
    "capability status; invisible apps remain unknown and never imply uninstall."
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-android-package-manager-ipc",
        "capability": "Live Android 15 (API 35) PackageManager.getInstalledPackages() and <queries> binder IPC",
        "reason": "Offline verification supplies synthetic PackageSnapshot records; no Android device or emulator runtime is attached.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-android-build-system-properties",
        "capability": "Live android.os.Build / Build.VERSION / Build.getSerial() framework runtime properties",
        "reason": "Build surface fields and restricted-identifier SecurityException paths are simulated from synthetic fixtures.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-android-multi-profile-dpc-isolation",
        "capability": "Live UserManager / DevicePolicyManager multi-profile (personal vs work) OS enforcement",
        "reason": "Cross-profile isolation is verified against synthetic profile_id partitions rather than live Android user handles.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-play-policy-query-all-packages-review",
        "capability": "Google Play Console QUERY_ALL_PACKAGES declaration and distribution policy enforcement",
        "reason": "External Play store policy evaluation is outside offline local repository verification.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-postgres-three-collections-storage",
        "capability": "Live PostgreSQL user_data, hardware_catalog, and software_catalog schema persistence",
        "reason": "Collection isolation is verified via collector projections and catalog_projection_leaks() without a live database.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
)


def _load_module(module_key: str, path: Path) -> Any:
    """Register per-WP sys.modules key before spec.loader.exec_module(mod)."""
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


registry = _load_module(REGISTRY_MODULE_KEY, REGISTRY_PATH)
collector = _load_module(COLLECTOR_MODULE_KEY, COLLECTOR_PATH)

COLLECTOR_SRC = COLLECTOR_PATH.read_text(encoding="utf-8")
REGISTRY_SRC = REGISTRY_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

CASES_RAW = CASES_PATH.read_text(encoding="utf-8")
EXPECTED_RAW = EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8")
NEGATIVE_RAW = NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")

CASES_DOC: dict[str, Any] = json.loads(CASES_RAW)
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_RAW)
NEGATIVE_DOC: dict[str, Any] = json.loads(NEGATIVE_RAW)
V1_SCHEMA: dict[str, Any] = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))

IDENTITIES: dict[str, str] = CASES_DOC["identities"]
EXPECTED_BY_ID: dict[str, Any] = EXPECTED_DOC["expected_by_case_id"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/(?:Users|home)/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any test attempts live network or subprocess execution."""

    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline contract test attempted network or subprocess call")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny)


def _assert_valid_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(V1_SCHEMA["required"])
    allowed = set(V1_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 required keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected top-level keys: {set(envelope) - allowed}"

    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uuid_field], str)
        assert _UUID_RE.fullmatch(envelope[uuid_field]), uuid_field

    assert isinstance(envelope["source_record_id"], str)
    assert 1 <= len(envelope["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(envelope["observed_at"])
    assert _UTC_RE.fullmatch(envelope["ingested_at"])
    assert envelope["schema_version"] == "1.0.0"
    assert isinstance(envelope["collector_version"], str) and envelope["collector_version"]
    assert isinstance(envelope["raw_value"], dict)
    assert isinstance(envelope["normalized_value"], dict)
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None

    quality = envelope["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in {"observed", "partial", "unknown", "conflicting"}
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def _build_context(
    ctx_dict: dict[str, Any],
    identity_overrides: dict[str, str] | None = None,
) -> Any:
    ids = dict(IDENTITIES)
    if identity_overrides:
        ids.update(identity_overrides)
    return collector.CollectorContext(
        tenant_id=ids["tenant_id"],
        device_id=ids["device_id"],
        enrollment_uuid=ids["enrollment_uuid"],
        source_id=ids["source_id"],
        profile_id=ctx_dict["profile_id"],
        profile_kind=ctx_dict["profile_kind"],
        enrollment=ctx_dict["enrollment"],
        api_level=ctx_dict["api_level"],
        target_sdk=ctx_dict["target_sdk"],
        observed_at=ctx_dict["observed_at"],
        ingested_at=ctx_dict.get("ingested_at"),
        consent_status=ctx_dict.get("consent_status", "allowed"),
        granted_permissions=tuple(ctx_dict.get("granted_permissions", ())),
        declared_queries_packages=tuple(ctx_dict.get("declared_queries_packages", ())),
        declared_queries_intents=tuple(ctx_dict.get("declared_queries_intents", ())),
        explicit_queries=tuple(ctx_dict.get("explicit_queries", ())),
        package_manager_state=ctx_dict.get("package_manager_state", "available"),
        build_state=ctx_dict.get("build_state", "available"),
        requested_actions=tuple(ctx_dict.get("requested_actions", ())),
        compute_opt_in_granted=bool(ctx_dict.get("compute_opt_in_granted", False)),
    )


def _build_snapshot(case: dict[str, Any]) -> dict[str, Any]:
    build_data = copy.deepcopy(CASES_DOC["base_build"])
    build_data.update(copy.deepcopy(case.get("build_overrides", {})))
    packages = (
        copy.deepcopy(case["packages_override"])
        if "packages_override" in case
        else copy.deepcopy(CASES_DOC["base_packages"])
    )
    return {"build": build_data, "installed_packages": packages}


def build_contract_verification_report() -> dict[str, Any]:
    """Return a deterministic verification report for UAD-E11-WP01-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP01-T01-ST02",
        "issue": 756,
        "parent_work_item": "UAD-E11-WP01-T01",
        "parent_issue": 734,
        "sibling_fixture_work_item": "UAD-E11-WP01-T01-ST01",
        "sibling_fixture_issue": 755,
        "contract": "uad.e11.android.collector",
        "contract_version": CASES_DOC["contract_version"],
        "pinned_platform": dict(collector.PINNED_PLATFORM),
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "fixture_cases": len(CASES_DOC["cases"]),
            "negative_controls": len(NEGATIVE_DOC["controls"]),
            "required_categories": [
                "empty_visible_list",
                "denied_query",
                "same_package_other_profile",
                "api_unavailable",
            ],
            "registered_capabilities": len(registry.CAPABILITY_IDS),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Per-WP module loading, contract docs & fixture hygiene ----------------


def test_modules_loaded_under_per_wp_sys_modules_keys() -> None:
    assert REGISTRY_MODULE_KEY in sys.modules
    assert COLLECTOR_MODULE_KEY in sys.modules
    assert sys.modules[REGISTRY_MODULE_KEY] is registry
    assert sys.modules[COLLECTOR_MODULE_KEY] is collector
    assert registry.__file__ == str(REGISTRY_PATH)
    assert collector.__file__ == str(COLLECTOR_PATH)


def test_contract_doc_three_collections_and_st01_bundle_align() -> None:
    for token in (
        "UAD-E11-WP01-T01",
        "#734",
        "#755",
        "#756",
        "collectors/android/collector/e11_wp01_android_collector.py",
        "collectors/android/platform/capability_registry.py",
        "Android 15 (API level 35)",
        "schemas/observations/v1.json",
        "invisible_apps_state",
        "absent_package_implies_uninstall",
        "PassiveOnlyViolationError",
        "user_data",
        "hardware_catalog_projection",
        "software_catalog_projection",
    ):
        assert token in CONTRACT_DOC, token

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC
    assert "Physical serial numbers" in THREE_COLLECTIONS_DOC

    for doc in (CASES_DOC, EXPECTED_DOC, NEGATIVE_DOC):
        assert doc["work_item"] == "UAD-E11-WP01-T01-ST01"
        assert doc["issue"] == 755
        assert doc["parent_work_item"] == "UAD-E11-WP01-T01"
        assert doc["parent_issue"] == 734
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert CASES_DOC["synthetic_only"] is True
    assert CASES_DOC["pinned_platform"] == collector.PINNED_PLATFORM == registry.PINNED_PLATFORM
    assert IDENTITIES["collector_host"].endswith(".example.invalid")

    case_ids = [c["id"] for c in CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(EXPECTED_BY_ID)
    assert {
        "empty_visible_list",
        "denied_query",
        "same_package_other_profile",
        "api_unavailable",
    } <= {c["category"] for c in CASES_DOC["cases"]}

    assert "02:00:00:" in CASES_RAW
    assert ".example.invalid" in CASES_RAW
    assert "EXAMPLE-" in CASES_RAW or "SYNTH-" in CASES_RAW

    for label, text in (
        ("cases.json", CASES_RAW),
        ("expected_output.json", EXPECTED_RAW),
        ("negative_controls.json", NEGATIVE_RAW),
        ("self", Path(__file__).read_text(encoding="utf-8")),
    ):
        assert not _LOCAL_HOME_RE.search(text), label
        assert not _PRIVATE_KEY_RE.search(text), label
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), label
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), label


# --- 2. ST01 fixture cases against real collector & package invariants --------


@pytest.mark.parametrize(
    "case",
    CASES_DOC["cases"],
    ids=[c["id"] for c in CASES_DOC["cases"]],
)
def test_st01_cases_verify_against_real_collector(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]

    ctx = _build_context(case["context"])
    snapshot = _build_snapshot(case)
    result = collector.collect_current_profile_observation(ctx, snapshot)
    repeat_result = collector.collect_current_profile_observation(ctx, snapshot)
    assert result == repeat_result

    assert result["status"] == expected["status"]
    assert result["collection_performed"] is expected["collection_performed"]

    envelope = result["envelope"]
    _assert_valid_v1_envelope(envelope)
    assert envelope["quality"]["state"] == expected["quality_state"]
    for reason in expected["required_quality_reasons"]:
        assert reason in envelope["quality"]["reasons"]

    # Provenance & SHA-256 lineage
    prov = result["provenance"]
    assert envelope["normalized_value"]["provenance"] == prov
    assert prov["raw_sha256"] == sha256(canonical(envelope["raw_value"]))
    assert prov["lineage"] == [prov["raw_sha256"], prov["normalized_sha256"]]
    check_origin(prov["origin"])
    assert prov["origin"]["kind"] == "device_local"
    assert prov["origin"]["collector"] == collector.COLLECTOR_ID

    # Capability status
    cap_status = result["capability_status"]
    assert envelope["normalized_value"]["capability_status"] == cap_status
    assert cap_status["pinned_platform"] == collector.PINNED_PLATFORM
    for surface_name, expected_surface in (
        ("package_manager", expected["pm_surface"]),
        ("build", expected["build_surface"]),
    ):
        surface = cap_status["surfaces"][surface_name]
        assert surface["status"] == expected_surface["status"]
        assert surface["reason_code"] == expected_surface["reason_code"]
        assert surface["inferred"] is False
    for cap_id, cap_entry in cap_status["capabilities"].items():
        assert cap_entry["inferred"] is False, cap_id
        assert cap_entry["status"] in registry.VALID_STATUSES

    # Package-specific invariant: invisible apps remain unknown & never imply uninstall
    norm = envelope["normalized_value"]
    vis = norm["visibility"]
    for key, val in expected["visibility"].items():
        assert vis[key] == val, key
    assert vis["invisible_apps_state"] == "unknown"
    assert vis["absent_package_implies_uninstall"] is False
    assert vis["all_app_enumeration_assumed"] is False
    assert vis["cross_profile_visibility"] == "unknown"
    assert norm["passive_discovery_only"] is True
    assert norm["compute_opt_in_granted"] is False
    assert norm["zero_device_control_commands"] is True

    # Observed packages & distinct version_code / version_name typing
    observed_pkgs = [
        {
            "package_name": pkg["package_name"],
            "version_code": pkg["version_code"],
            "version_name": pkg["version_name"],
            "version_name_state": pkg["version_name_state"],
        }
        for pkg in norm["visible_packages"]
    ]
    assert observed_pkgs == expected["visible_packages"]
    assert norm["visible_package_count"] == len(observed_pkgs)
    for pkg in norm["visible_packages"]:
        assert isinstance(pkg["version_code"], int) and not isinstance(pkg["version_code"], bool)
        assert pkg["version_code"] >= 1
        assert pkg["version_name"] is None or isinstance(pkg["version_name"], str)
        assert pkg["version_name_state"] == (
            "observed" if pkg["version_name"] is not None else "unknown"
        )

    # Explicit query outcomes
    query_results = norm["explicit_query_results"]
    assert set(query_results) == set(expected["explicit_outcomes"])
    for target, exp_outcome in expected["explicit_outcomes"].items():
        for k, v in exp_outcome.items():
            assert query_results[target][k] == v, f"{target}.{k}"
        assert query_results[target]["inferred_uninstalled"] is False

    # Build surface & restricted fields
    if expected["build_empty"]:
        assert norm["build"] == {}
        assert result["hardware_catalog_projection"]["build"] == {}
    else:
        assert norm["build"]
        assert result["hardware_catalog_projection"]["build"] == norm["build"]

    assert norm["omitted_restricted_fields"] == expected["omitted_restricted_fields"]
    for restricted_field in expected["omitted_restricted_fields"]:
        assert restricted_field not in norm["build"]
        assert restricted_field not in envelope["raw_value"]["build"]
    for redacted_field in expected["redacted_fields"]:
        assert redacted_field in norm["redacted_fields"]

    if "unavailable_build_fields_count" in expected:
        assert len(norm["unavailable_build_fields"]) == expected["unavailable_build_fields_count"]
        assert all(v == "api_not_available" for v in norm["unavailable_build_fields"].values())
    else:
        assert norm["unavailable_build_fields"] == expected["unavailable_build_fields"]

    # Three-collection isolation & cross-profile secret exclusion
    user_rec = result["user_data_record"]
    assert user_rec["collection"] == "user_data"
    assert user_rec["invisible_apps_state"] == "unknown"
    assert user_rec["absent_package_implies_uninstall"] is False
    assert user_rec["cross_profile_visibility"] == "unknown"
    assert sorted(user_rec["user_data_identifiers"]) == sorted(
        expected["user_data_identifier_keys"]
    )
    assert collector.catalog_projection_leaks(result["hardware_catalog_projection"]) == []
    assert collector.catalog_projection_leaks(result["software_catalog_projection"]) == []

    raw_visible_dump = json.dumps(envelope["raw_value"]["visible_packages"])
    hw_dump = json.dumps(result["hardware_catalog_projection"])
    sw_dump = json.dumps(result["software_catalog_projection"])
    for forbidden in expected.get("forbidden_strings_in_raw_and_catalogs", []):
        assert forbidden not in raw_visible_dump
        assert forbidden not in hw_dump
        assert forbidden not in sw_dump
        assert forbidden not in json.dumps(norm["visible_packages"])

    for restricted_key, secret_val in case.get("build_overrides", {}).items():
        if case["context"]["enrollment"] == "none" or restricted_key != "build_serial":
            assert secret_val not in json.dumps(envelope)
        assert secret_val not in hw_dump
        assert secret_val not in sw_dump


def test_provenance_store_lineage_and_tamper_detection() -> None:
    baseline = next(c for c in CASES_DOC["cases"] if c["id"] == "baseline-visible-queries-api35")
    res = collector.collect_current_profile_observation(
        _build_context(baseline["context"]), _build_snapshot(baseline)
    )
    env = res["envelope"]
    prov = res["provenance"]

    store = ProvenanceStore()
    perm = {
        "tenant_id": IDENTITIES["tenant_id"],
        "purpose": "passive_discovery",
        "allowed_roles": ["auditor"],
    }
    raw_ref = store.put_raw(
        tenant_id=IDENTITIES["tenant_id"],
        source_id=env["source_id"],
        source_record_id=env["source_record_id"],
        origin=prov["origin"],
        raw=canonical(env["raw_value"]),
        permission=perm,
        retain=True,
    )
    projection = store.project(
        tenant_id=IDENTITIES["tenant_id"],
        raw_ref=raw_ref,
        parser={"id": collector.COLLECTOR_ID, "version": collector.COLLECTOR_VERSION},
        parser_output={
            "visible_package_count": env["normalized_value"]["visible_package_count"],
            "invisible_apps_state": env["normalized_value"]["visibility"]["invisible_apps_state"],
            "absent_package_implies_uninstall": env["normalized_value"]["visibility"][
                "absent_package_implies_uninstall"
            ],
        },
        redact=[],
        permission=perm,
    )
    claim_id = store.claim(
        IDENTITIES["tenant_id"],
        projection["projection_id"],
        "invisible_apps_state",
    )
    traced = store.trace(IDENTITIES["tenant_id"], claim_id)
    assert traced["value"] == "unknown"
    assert traced["raw_digest"] == prov["raw_sha256"]

    store._projections[projection["projection_id"]]["fields"]["invisible_apps_state"] = "uninstalled"
    with pytest.raises(LineageMismatch):
        store.trace(IDENTITIES["tenant_id"], claim_id)


# --- 3. ST01 negative controls & fail-closed boundaries ---------------------


@pytest.mark.parametrize(
    "control",
    [c for c in NEGATIVE_DOC["controls"] if c["kind"] != "catalog_boundary"],
    ids=[c["id"] for c in NEGATIVE_DOC["controls"] if c["kind"] != "catalog_boundary"],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    baseline = next(c for c in CASES_DOC["cases"] if c["id"] == "baseline-visible-queries-api35")
    ctx_dict = dict(baseline["context"], **control.get("context_overrides", {}))
    snapshot = _build_snapshot(baseline)
    if control["kind"] == "invalid_package":
        snapshot["installed_packages"] = [copy.deepcopy(control["package"])]

    exc_cls = getattr(collector, control["expected_exception"])
    with pytest.raises(exc_cls) as exc_info:
        ctx = _build_context(ctx_dict, identity_overrides=control.get("identity_overrides"))
        collector.collect_current_profile_observation(ctx, snapshot)
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    [c for c in NEGATIVE_DOC["controls"] if c["kind"] == "catalog_boundary"],
    ids=[c["id"] for c in NEGATIVE_DOC["controls"] if c["kind"] == "catalog_boundary"],
)
def test_st01_negative_controls_detect_catalog_boundary_leaks(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    leaks = collector.catalog_projection_leaks(control["projection"])
    assert leaks == control["expected_leaks"]


@pytest.mark.parametrize("consent_status", ["denied", "revoked", "missing"])
def test_non_allowed_consent_always_fails_closed(consent_status: str) -> None:
    baseline = next(c for c in CASES_DOC["cases"] if c["id"] == "baseline-visible-queries-api35")
    ctx = _build_context(dict(baseline["context"], consent_status=consent_status))
    res = collector.collect_current_profile_observation(ctx, _build_snapshot(baseline))

    assert res["collection_performed"] is False
    assert res["status"] == "denied"
    norm = res["envelope"]["normalized_value"]
    assert norm["build"] == {}
    assert norm["visible_packages"] == []
    assert res["envelope"]["quality"]["state"] == "unknown"
    assert f"consent_{consent_status}" in res["envelope"]["quality"]["reasons"]
    assert norm["visibility"]["visibility_mode"] == "consent_blocked"
    assert norm["visibility"]["invisible_apps_state"] == "unknown"
    assert norm["visibility"]["absent_package_implies_uninstall"] is False


# --- 4. Explicit unknown / denied / unavailable separation ------------------


def test_explicit_unknown_denied_and_unavailable_separation() -> None:
    # 1) Baseline API 35 separates allowed, visibility-filtered denied, and cross-profile unknown.
    baseline = next(c for c in CASES_DOC["cases"] if c["id"] == "baseline-visible-queries-api35")
    base_res = collector.collect_current_profile_observation(
        _build_context(baseline["context"]), _build_snapshot(baseline)
    )
    base_queries = base_res["envelope"]["normalized_value"]["explicit_query_results"]
    assert base_queries["com.example.allowed.client"]["outcome"] == "allowed"
    assert base_queries["com.example.undeclared.hidden"]["outcome"] == "denied"
    assert base_queries["com.example.undeclared.hidden"]["reason"] == "package_visibility_filtered"
    assert base_queries["com.example.work.only"]["outcome"] == "unknown"
    assert base_queries["com.example.work.only"]["cross_profile_visibility"] == "unknown"
    assert base_queries["com.example.work.only"]["inferred_uninstalled"] is False

    # 2) Denied PackageManager query produces outcome="denied" and surface status="restricted".
    denied_case = next(c for c in CASES_DOC["cases"] if c["id"] == "denied-query-package-manager")
    denied_res = collector.collect_current_profile_observation(
        _build_context(denied_case["context"]), _build_snapshot(denied_case)
    )
    assert denied_res["capability_status"]["surfaces"]["package_manager"]["status"] == "restricted"
    assert denied_res["envelope"]["normalized_value"]["visibility"]["visibility_mode"] == "denied"
    assert (
        denied_res["envelope"]["normalized_value"]["explicit_query_results"][
            "com.example.allowed.client"
        ]["outcome"]
        == "denied"
    )
    assert denied_res["envelope"]["normalized_value"]["visibility"]["invisible_apps_state"] == "unknown"

    # 3) Empty current-profile snapshot keeps queried package outcome="unknown", not "denied".
    empty_case = next(c for c in CASES_DOC["cases"] if c["id"] == "empty-visible-list-no-packages")
    empty_res = collector.collect_current_profile_observation(
        _build_context(empty_case["context"]), _build_snapshot(empty_case)
    )
    empty_q = empty_res["envelope"]["normalized_value"]["explicit_query_results"][
        "com.example.allowed.client"
    ]
    assert empty_q["outcome"] == "unknown"
    assert empty_q["outcome"] != "denied"
    assert empty_q["inferred_uninstalled"] is False

    # 4) Unavailable PackageManager API separates "unavailable" / "unsupported" from denied & unknown.
    unavail_case = next(c for c in CASES_DOC["cases"] if c["id"] == "api-unavailable-package-manager")
    unavail_res = collector.collect_current_profile_observation(
        _build_context(unavail_case["context"]), _build_snapshot(unavail_case)
    )
    assert unavail_res["capability_status"]["surfaces"]["package_manager"]["status"] == "unsupported"
    assert (
        unavail_res["envelope"]["normalized_value"]["explicit_query_results"][
            "com.example.allowed.client"
        ]["outcome"]
        == "unavailable"
    )

    # 5) Undocumented vendor Build keys stay recorded in unknown_build_fields without fabrication.
    vendor_snap = _build_snapshot(baseline)
    vendor_snap["build"]["build.UNDOCUMENTED_VENDOR_TEST"] = "synthetic-vendor-value"
    vendor_res = collector.collect_current_profile_observation(
        _build_context(baseline["context"]), vendor_snap
    )
    vendor_norm = vendor_res["envelope"]["normalized_value"]
    assert "build.UNDOCUMENTED_VENDOR_TEST" in vendor_norm["unknown_build_fields"]
    assert "build.UNDOCUMENTED_VENDOR_TEST" in vendor_norm["redacted_fields"]
    assert "build.UNDOCUMENTED_VENDOR_TEST" not in vendor_norm["build"]


# --- 5. Zero device-control commands (runtime + static AST) -----------------


def test_zero_device_control_commands_runtime_and_ast() -> None:
    baseline = next(c for c in CASES_DOC["cases"] if c["id"] == "baseline-visible-queries-api35")

    with pytest.raises(collector.PassiveOnlyViolationError) as opt_in_exc:
        _build_context(dict(baseline["context"], compute_opt_in_granted=True))
    assert opt_in_exc.value.code == "passive_phase1_violation"

    for action in sorted(collector.FORBIDDEN_ACTIONS):
        with pytest.raises(collector.PassiveOnlyViolationError) as action_exc:
            _build_context(dict(baseline["context"], requested_actions=[action]))
        assert action_exc.value.code == "passive_phase1_violation", action

    forbidden_modules = {
        "subprocess",
        "os",
        "socket",
        "urllib",
        "http",
        "shutil",
        "pty",
        "ctypes",
    }
    forbidden_calls = {
        "system",
        "popen",
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "eval",
        "exec",
        "create_connection",
    }
    for label, src, allowed_imports in (
        (
            "collector",
            COLLECTOR_SRC,
            {
                "__future__",
                "collections",
                "copy",
                "dataclasses",
                "datetime",
                "hashlib",
                "importlib",
                "json",
                "pathlib",
                "re",
                "sys",
                "typing",
                "uuid",
            },
        ),
        ("registry", REGISTRY_SRC, {"__future__"}),
    ):
        tree = ast.parse(src)
        imported: set[str] = set()
        called: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called.add(node.func.attr)
        assert imported.isdisjoint(forbidden_modules), label
        assert imported <= allowed_imports, f"{label}: unexpected imports {imported - allowed_imports}"
        assert called.isdisjoint(forbidden_calls), label

    assert "pm uninstall" not in COLLECTOR_SRC
    assert "adb " not in COLLECTOR_SRC


# --- 6. Explicit unexercised-capability reporting ---------------------------


def test_unexercised_capabilities_explicitly_reported() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP01-T01-ST02"
    assert report["issue"] == 756
    assert report["parent_work_item"] == "UAD-E11-WP01-T01"
    assert report["parent_issue"] == 734
    assert report["sibling_fixture_work_item"] == "UAD-E11-WP01-T01-ST01"
    assert report["sibling_fixture_issue"] == 755
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_device_used"] is False
    assert report["device_runtime_proven"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True
    assert report["exercised"]["fixture_cases"] == len(CASES_DOC["cases"])
    assert report["exercised"]["negative_controls"] == len(NEGATIVE_DOC["controls"])

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    ids = [entry["id"] for entry in unexercised]
    assert len(ids) == len(set(ids))
    for entry in unexercised:
        assert entry["id"]
        assert entry["capability"]
        assert entry["reason"]
        assert entry["status"] == "unexercised_offline"
        assert entry["device_runtime_proven"] is False
