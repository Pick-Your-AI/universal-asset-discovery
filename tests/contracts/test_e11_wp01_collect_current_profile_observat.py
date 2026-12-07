"""Offline contract tests for UAD-E11-WP01-T01 (#734).

Verifies the permission-aware Android current-profile PackageManager and Build
collector at ``collectors/android/collector/e11_wp01_android_collector.py`` and
contract ``docs/architecture/contracts/e11-01-android-collector.md`` against
synthetic fixtures in ``collectors/android/collector/e11_wp01_synthetic_fixtures.json``.

Covers:
  - Synthetic local package/build snapshot -> schemas/observations/v1.json
    envelope with SHA-256 provenance lineage and capability status
  - Required fixture scenarios: empty visible list, denied query, same package
    in another profile, API unavailable
  - Invariant: invisible apps remain unknown and never imply uninstall
  - Three-collection separation (user_data, hardware_catalog, software_catalog)
  - Passive Phase 1 refusal, consent gating, and strict input/version typing

Python 3.12+ standard library + pytest only; 100% offline.
"""
from __future__ import annotations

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

COLLECTOR_PATH = (
    ROOT / "collectors" / "android" / "collector" / "e11_wp01_android_collector.py"
)
FIXTURE_PATH = (
    ROOT / "collectors" / "android" / "collector" / "e11_wp01_synthetic_fixtures.json"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-01-android-collector.md"
)
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_collector() -> Any:
    name = "uad_e11_wp01_android_collector"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, COLLECTOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


collector = _load_collector()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
V1_SCHEMA: dict[str, Any] = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))
IDENTITIES: dict[str, str] = FIXTURE["identities"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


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


def _build_context(ctx_dict: dict[str, Any]) -> Any:
    return collector.CollectorContext(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        enrollment_uuid=IDENTITIES["enrollment_uuid"],
        source_id=IDENTITIES["source_id"],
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


def _build_snapshot(scenario: dict[str, Any]) -> dict[str, Any]:
    build_data = copy.deepcopy(FIXTURE["base_build"])
    build_data.update(copy.deepcopy(scenario.get("build_overrides", {})))
    packages = (
        copy.deepcopy(scenario["packages_override"])
        if "packages_override" in scenario
        else copy.deepcopy(FIXTURE["base_packages"])
    )
    return {"build": build_data, "installed_packages": packages}


def test_deliverables_metadata_contract_doc_and_hygiene() -> None:
    assert FIXTURE["contract"] == "uad.e11.android.collector"
    assert FIXTURE["work_item"] == "UAD-E11-WP01-T01"
    assert FIXTURE["issue"] == 734
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["pinned_platform"] == collector.PINNED_PLATFORM

    categories = {s["category"] for s in FIXTURE["scenarios"]}
    assert {
        "empty_visible_list",
        "denied_query",
        "same_package_other_profile",
        "api_unavailable",
    } <= categories

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "Android 15 (API level 35)",
        "e11_wp01_android_collector.py",
        "e11_wp01_synthetic_fixtures.json",
        "schemas/observations/v1.json",
        "invisible_apps_state",
        "absent_package_implies_uninstall",
        "PassiveOnlyViolationError",
    ):
        assert token in doc_text, token

    private_key_re = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")
    for path in (COLLECTOR_PATH, FIXTURE_PATH, CONTRACT_DOC_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not private_key_re.search(text), str(path)


@pytest.mark.parametrize(
    "scenario",
    FIXTURE["scenarios"],
    ids=[s["id"] for s in FIXTURE["scenarios"]],
)
def test_fixture_scenarios_satisfy_contract_and_invariants(scenario: dict[str, Any]) -> None:
    ctx = _build_context(scenario["context"])
    snapshot = _build_snapshot(scenario)
    result = collector.collect_current_profile_observation(ctx, snapshot)

    expected = scenario["expected"]
    assert result["status"] == expected["status"]
    assert result["collection_performed"] is expected["collection_performed"]

    envelope = result["envelope"]
    _assert_valid_v1_envelope(envelope)
    assert envelope["quality"]["state"] == expected["quality_state"]

    # Provenance verification matching uad_provenance rules
    prov = result["provenance"]
    assert envelope["normalized_value"]["provenance"] == prov
    assert prov["raw_sha256"] == sha256(canonical(envelope["raw_value"]))
    assert prov["lineage"] == [prov["raw_sha256"], prov["normalized_sha256"]]
    check_origin(prov["origin"])

    # Capability status verification
    cap_status = result["capability_status"]
    assert envelope["normalized_value"]["capability_status"] == cap_status
    assert cap_status["pinned_platform"] == collector.PINNED_PLATFORM
    assert cap_status["surfaces"]["package_manager"]["status"] == expected["pm_surface_status"]
    assert cap_status["surfaces"]["build"]["status"] == expected["build_surface_status"]
    for cap_id, cap_entry in cap_status["capabilities"].items():
        assert cap_entry["inferred"] is False, cap_id
        assert cap_entry["status"] in {"available", "restricted", "unsupported"}

    # Visibility & invisible apps never imply uninstall
    vis = envelope["normalized_value"]["visibility"]
    assert vis["visibility_limited"] is expected["visibility_limited"]
    assert vis["visibility_mode"] == expected["visibility_mode"]
    assert vis["invisible_apps_state"] == expected["invisible_apps_state"] == "unknown"
    assert vis["absent_package_implies_uninstall"] is expected["absent_package_implies_uninstall"] is False
    assert vis["all_app_enumeration_assumed"] is False
    assert vis["cross_profile_visibility"] == "unknown"

    # Observed packages & version typing
    observed_names = [p["package_name"] for p in envelope["normalized_value"]["visible_packages"]]
    assert observed_names == expected["visible_package_names"]
    assert envelope["normalized_value"]["visible_package_count"] == len(observed_names)
    for pkg in envelope["normalized_value"]["visible_packages"]:
        assert isinstance(pkg["version_code"], int) and not isinstance(pkg["version_code"], bool)
        assert pkg["version_code"] >= 1
        assert pkg["version_name"] is None or isinstance(pkg["version_name"], str)
        assert pkg["version_name_state"] == (
            "observed" if pkg["version_name"] is not None else "unknown"
        )

    # Explicit query outcomes
    query_results = envelope["normalized_value"]["explicit_query_results"]
    for target, exp_outcome in expected.get("explicit_outcomes", {}).items():
        assert query_results[target]["visible"] is exp_outcome["visible"]
        assert query_results[target]["outcome"] == exp_outcome["outcome"]
        assert query_results[target]["inferred_uninstalled"] is False

    # Restricted identifier omission & redaction
    for restricted_field in expected.get("omitted_restricted_fields", []):
        assert restricted_field in envelope["normalized_value"]["omitted_restricted_fields"]
        assert restricted_field not in envelope["normalized_value"]["build"]
        assert restricted_field not in envelope["raw_value"]["build"]
    for redacted_field in expected.get("redacted_fields", []):
        assert redacted_field in envelope["normalized_value"]["redacted_fields"]
    for field_name, reason in expected.get("unavailable_build_fields", {}).items():
        assert envelope["normalized_value"]["unavailable_build_fields"][field_name] == reason
        assert field_name not in envelope["normalized_value"]["build"]
    for uid_key in expected.get("user_data_identifier_keys", []):
        assert uid_key in result["user_data_record"]["user_data_identifiers"]

    # Three-collection isolation
    assert result["user_data_record"]["collection"] == "user_data"
    assert result["user_data_record"]["enrollment_uuid"] == IDENTITIES["enrollment_uuid"]
    assert collector.catalog_projection_leaks(result["hardware_catalog_projection"]) == []
    assert collector.catalog_projection_leaks(result["software_catalog_projection"]) == []

    # Restricted build values passed in build_overrides never appear in serialized outputs
    for secret_like_val in scenario.get("build_overrides", {}).values():
        if scenario["context"]["enrollment"] == "none":
            assert secret_like_val not in json.dumps(envelope)
            assert secret_like_val not in json.dumps(result["hardware_catalog_projection"])
            assert secret_like_val not in json.dumps(result["software_catalog_projection"])


def test_empty_visible_list_never_implies_uninstall() -> None:
    empty_scenario = next(
        s for s in FIXTURE["scenarios"] if s["id"] == "empty-visible-list-no-packages"
    )
    res = collector.collect_current_profile_observation(
        _build_context(empty_scenario["context"]), _build_snapshot(empty_scenario)
    )
    norm = res["envelope"]["normalized_value"]
    assert norm["visible_packages"] == []
    assert norm["visible_package_count"] == 0
    assert norm["visibility"]["invisible_apps_state"] == "unknown"
    assert norm["visibility"]["absent_package_implies_uninstall"] is False
    assert "empty_visible_package_list" in res["envelope"]["quality"]["reasons"]
    assert res["software_catalog_projection"]["packages"] == []


def test_same_package_in_another_profile_strictly_isolated_in_raw_and_normalized() -> None:
    scenario = next(
        s
        for s in FIXTURE["scenarios"]
        if s["id"] == "same-package-in-another-profile-personal-to-work"
    )
    res = collector.collect_current_profile_observation(
        _build_context(scenario["context"]), _build_snapshot(scenario)
    )
    # Work-only package must not appear anywhere in raw_value["visible_packages"]
    raw_pkg_names = {p["packageName"] for p in res["envelope"]["raw_value"]["visible_packages"]}
    assert "com.example.shared.suite" not in raw_pkg_names
    assert "com.example.work.only" not in raw_pkg_names
    assert "com.example.work.only" not in json.dumps(res["software_catalog_projection"])
    assert "com.example.shared.suite" not in json.dumps(res["software_catalog_projection"])

    # Explicit query for work-profile package does not disclose existence in other profile
    q = res["envelope"]["normalized_value"]["explicit_query_results"]["com.example.shared.suite"]
    assert q["visible"] is False
    assert q["outcome"] == "unknown"
    assert q["cross_profile_visibility"] == "unknown"
    assert q["inferred_uninstalled"] is False


def test_build_api_unavailable_only_omits_build_and_keeps_packages() -> None:
    base = next(s for s in FIXTURE["scenarios"] if s["id"] == "visible-declared-queries-api35")
    ctx_dict = dict(base["context"], build_state="api_unavailable")
    res = collector.collect_current_profile_observation(
        _build_context(ctx_dict), _build_snapshot(base)
    )
    assert res["status"] == "partial"
    assert res["capability_status"]["surfaces"]["build"]["status"] == "unsupported"
    assert res["capability_status"]["surfaces"]["build"]["reason_code"] == "api_not_available"
    assert res["capability_status"]["surfaces"]["package_manager"]["status"] == "available"
    assert res["envelope"]["normalized_value"]["build"] == {}
    assert res["hardware_catalog_projection"]["build"] == {}
    assert len(res["envelope"]["normalized_value"]["visible_packages"]) == 3
    assert "build_api_unavailable" in res["envelope"]["quality"]["reasons"]


def test_denied_query_with_unmanaged_query_all_permission_reports_play_policy_restriction() -> None:
    base = next(s for s in FIXTURE["scenarios"] if s["id"] == "denied-query-package-manager")
    ctx_dict = dict(
        base["context"],
        granted_permissions=["android.permission.QUERY_ALL_PACKAGES"],
        enrollment="none",
    )
    res = collector.collect_current_profile_observation(
        _build_context(ctx_dict), _build_snapshot(base)
    )
    pm_surface = res["capability_status"]["surfaces"]["package_manager"]
    assert pm_surface["status"] == "restricted"
    assert pm_surface["reason_code"] == "play_policy_requires_management"
    assert res["envelope"]["normalized_value"]["visible_packages"] == []
    assert res["envelope"]["normalized_value"]["visibility"]["absent_package_implies_uninstall"] is False


def test_provenance_store_end_to_end_and_tamper_detection() -> None:
    scenario = next(s for s in FIXTURE["scenarios"] if s["id"] == "visible-declared-queries-api35")
    res = collector.collect_current_profile_observation(
        _build_context(scenario["context"]), _build_snapshot(scenario)
    )
    env = res["envelope"]
    prov = res["provenance"]

    store = ProvenanceStore()
    perm = {"tenant_id": IDENTITIES["tenant_id"], "purpose": "passive_discovery", "allowed_roles": ["auditor"]}
    raw_ref = store.put_raw(
        tenant_id=IDENTITIES["tenant_id"],
        source_id=env["source_id"],
        source_record_id=env["source_record_id"],
        origin=prov["origin"],
        raw=canonical(env["raw_value"]),
        permission=perm,
        retain=True,
    )
    assert raw_ref["raw_digest"] == prov["raw_sha256"]

    projection = store.project(
        tenant_id=IDENTITIES["tenant_id"],
        raw_ref=raw_ref,
        parser={"id": collector.COLLECTOR_ID, "version": collector.COLLECTOR_VERSION},
        parser_output={
            "build": env["normalized_value"]["build"],
            "visible_package_count": env["normalized_value"]["visible_package_count"],
            "visibility": env["normalized_value"]["visibility"],
        },
        redact=[],
        permission=perm,
    )
    claim_id = store.claim(
        IDENTITIES["tenant_id"],
        projection["projection_id"],
        "visibility.absent_package_implies_uninstall",
    )
    traced = store.trace(IDENTITIES["tenant_id"], claim_id)
    assert traced["value"] is False
    assert traced["raw_digest"] == prov["raw_sha256"]

    # Tampering with projected output triggers LineageMismatch on trace()
    store._projections[projection["projection_id"]]["fields"]["visible_package_count"] = 999
    with pytest.raises(LineageMismatch):
        store.trace(IDENTITIES["tenant_id"], claim_id)


def test_unknown_build_fields_are_recorded_not_invented_and_version_name_null_stays_unknown() -> None:
    base = next(s for s in FIXTURE["scenarios"] if s["id"] == "visible-declared-queries-api35")
    snapshot = _build_snapshot(base)
    snapshot["build"]["build.UNDOCUMENTED_VENDOR_PROP"] = "synthetic-vendor-prop"
    res = collector.collect_current_profile_observation(
        _build_context(base["context"]), snapshot
    )
    norm = res["envelope"]["normalized_value"]
    assert "build.UNDOCUMENTED_VENDOR_PROP" in norm["unknown_build_fields"]
    assert "build.UNDOCUMENTED_VENDOR_PROP" in norm["redacted_fields"]
    assert "build.UNDOCUMENTED_VENDOR_PROP" not in norm["build"]

    sys_provider = next(
        p for p in norm["visible_packages"] if p["package_name"] == "com.example.system.provider"
    )
    assert sys_provider["version_name"] is None
    assert sys_provider["version_name_state"] == "unknown"


@pytest.mark.parametrize(
    "control",
    FIXTURE["negative_controls"],
    ids=[c["id"] for c in FIXTURE["negative_controls"]],
)
def test_negative_controls_fail_closed_with_explicit_codes(control: dict[str, Any]) -> None:
    base = next(s for s in FIXTURE["scenarios"] if s["id"] == "visible-declared-queries-api35")
    ctx_dict = dict(base["context"], **control.get("context_overrides", {}))
    snapshot = _build_snapshot(base)
    if control["kind"] == "invalid_package":
        snapshot["installed_packages"] = [copy.deepcopy(control["package"])]

    exc_cls = getattr(collector, control["expected_exception"])
    with pytest.raises(exc_cls) as exc_info:
        ctx = _build_context(ctx_dict)
        collector.collect_current_profile_observation(ctx, snapshot)
    assert exc_info.value.code == control["expected_code"]


def test_additional_boundary_validations() -> None:
    base = next(s for s in FIXTURE["scenarios"] if s["id"] == "visible-declared-queries-api35")
    snapshot = _build_snapshot(base)

    # Boolean api_level or version_code rejected (Python bool is subclass of int)
    with pytest.raises(collector.AndroidCollectorError) as exc_bool_api:
        _build_context(dict(base["context"], api_level=True))
    assert exc_bool_api.value.code == "invalid_platform_input"

    with pytest.raises(collector.AndroidCollectorError) as exc_bool_vc:
        bad_snap = copy.deepcopy(snapshot)
        bad_snap["installed_packages"][0]["version_code"] = True
        collector.collect_current_profile_observation(_build_context(base["context"]), bad_snap)
    assert exc_bool_vc.value.code == "invalid_version_code"

    with pytest.raises(collector.AndroidCollectorError) as exc_zero_vc:
        bad_snap = copy.deepcopy(snapshot)
        bad_snap["installed_packages"][0]["version_code"] = 0
        collector.collect_current_profile_observation(_build_context(base["context"]), bad_snap)
    assert exc_zero_vc.value.code == "invalid_version_code"

    with pytest.raises(collector.AndroidCollectorError) as exc_blank_vn:
        bad_snap = copy.deepcopy(snapshot)
        bad_snap["installed_packages"][0]["version_name"] = "   "
        collector.collect_current_profile_observation(_build_context(base["context"]), bad_snap)
    assert exc_blank_vn.value.code == "invalid_version_name"

    with pytest.raises(collector.AndroidCollectorError) as exc_bad_state:
        _build_context(dict(base["context"], package_manager_state="unknown_state"))
    assert exc_bad_state.value.code == "invalid_surface_state"

    # Default ingested_at preserves observed_at verbatim
    ctx_no_ing = _build_context(
        {k: v for k, v in base["context"].items() if k != "ingested_at"}
    )
    res_no_ing = collector.collect_current_profile_observation(ctx_no_ing, snapshot)
    assert res_no_ing["envelope"]["ingested_at"] == base["context"]["observed_at"]

    # catalog_projection_leaks detects nested user_data fields
    leaks = collector.catalog_projection_leaks(
        {"nested": {"build_serial": "SYNTHETIC-LEAK-TEST", "device_id": IDENTITIES["device_id"]}}
    )
    assert leaks == ["nested.build_serial", "nested.device_id"]
