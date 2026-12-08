"""Offline contract tests for UAD-E11-WP01-T01-ST01 (#755).

Loads the synthetic Android collector fixture bundle at:
  - ``tests/fixtures/uad/e11/android/collector/cases.json``
  - ``tests/fixtures/uad/e11/android/collector/expected_output.json``
  - ``tests/fixtures/uad/e11/android/collector/negative_controls.json``

and verifies every case, expected output, and negative control against
``collectors/android/collector/e11_wp01_android_collector.py`` and
``collectors/android/platform/capability_registry.py``.

Covers:
  - Required scenarios: empty visible list, denied query, same package in
    another profile, and API unavailable
  - Synthetic fixture hygiene (``synthetic: true``, ``contains_real_pii_or_serials: false``,
    ``02:00:00:*`` locally administered MACs, ``.example.invalid`` hostnames,
    ``EXAMPLE-*``/``SYNTH-*`` serial placeholders, zero secrets/home paths)
  - Canonical ``schemas/observations/v1.json`` envelope with SHA-256 provenance
    and explicit ``capability_status``
  - Invariant: invisible/denied/other-profile apps stay ``unknown``/``denied`` and
    never imply uninstall
  - Strict three-collection isolation (``user_data`` vs ``hardware_catalog`` and
    ``software_catalog``)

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
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_module(module_name: str, path: Path) -> Any:
    """Load module with per-WP sys.modules key registered before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


registry = _load_module("uad_e11_wp01_st01_capability_registry", REGISTRY_PATH)
collector = _load_module("uad_e11_wp01_st01_android_collector", COLLECTOR_PATH)

CASES_DOC: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
NEGATIVE_DOC: dict[str, Any] = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
V1_SCHEMA: dict[str, Any] = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))

IDENTITIES: dict[str, str] = CASES_DOC["identities"]
EXPECTED_BY_ID: dict[str, Any] = EXPECTED_DOC["expected_by_case_id"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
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


def test_fixture_bundle_metadata_coverage_and_synthetic_hygiene() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert EXPECTED_OUTPUT_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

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

    # 1-to-1 coverage between cases and expected_by_case_id
    case_ids = [c["id"] for c in CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(EXPECTED_BY_ID)

    # Required ST01 categories
    categories = {c["category"] for c in CASES_DOC["cases"]}
    assert {
        "empty_visible_list",
        "denied_query",
        "same_package_other_profile",
        "api_unavailable",
    } <= categories

    # Synthetic MAC, serial placeholder, and hygiene checks across all fixture files
    cases_text = CASES_PATH.read_text(encoding="utf-8")
    assert "02:00:00:" in cases_text
    assert ".example.invalid" in cases_text
    assert "EXAMPLE-" in cases_text or "SYNTH-" in cases_text

    for path in (CASES_PATH, EXPECTED_OUTPUT_PATH, NEGATIVE_CONTROLS_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)


@pytest.mark.parametrize(
    "case",
    CASES_DOC["cases"],
    ids=[c["id"] for c in CASES_DOC["cases"]],
)
def test_fixture_cases_match_expected_outputs_and_invariants(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]

    ctx = _build_context(case["context"])
    snapshot = _build_snapshot(case)
    result = collector.collect_current_profile_observation(ctx, snapshot)

    assert result["status"] == expected["status"]
    assert result["collection_performed"] is expected["collection_performed"]

    envelope = result["envelope"]
    _assert_valid_v1_envelope(envelope)
    assert envelope["quality"]["state"] == expected["quality_state"]
    for reason in expected["required_quality_reasons"]:
        assert reason in envelope["quality"]["reasons"]

    # Provenance & sha256 lineage
    prov = result["provenance"]
    assert envelope["normalized_value"]["provenance"] == prov
    assert prov["raw_sha256"] == sha256(canonical(envelope["raw_value"]))
    assert prov["lineage"] == [prov["raw_sha256"], prov["normalized_sha256"]]
    check_origin(prov["origin"])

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

    # Visibility invariants: invisible apps remain unknown and never imply uninstall
    vis = envelope["normalized_value"]["visibility"]
    for key, val in expected["visibility"].items():
        assert vis[key] == val, key
    assert vis["invisible_apps_state"] == "unknown"
    assert vis["absent_package_implies_uninstall"] is False
    assert vis["all_app_enumeration_assumed"] is False
    assert vis["cross_profile_visibility"] == "unknown"

    # Observed packages
    observed_pkgs = [
        {
            "package_name": pkg["package_name"],
            "version_code": pkg["version_code"],
            "version_name": pkg["version_name"],
            "version_name_state": pkg["version_name_state"],
        }
        for pkg in envelope["normalized_value"]["visible_packages"]
    ]
    assert observed_pkgs == expected["visible_packages"]
    assert envelope["normalized_value"]["visible_package_count"] == len(observed_pkgs)

    # Explicit query outcomes
    query_results = envelope["normalized_value"]["explicit_query_results"]
    assert set(query_results) == set(expected["explicit_outcomes"])
    for target, exp_outcome in expected["explicit_outcomes"].items():
        for k, v in exp_outcome.items():
            assert query_results[target][k] == v, f"{target}.{k}"
        assert query_results[target]["inferred_uninstalled"] is False

    # Build fields, omitted restricted fields, and redactions
    norm = envelope["normalized_value"]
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

    # Three-collection isolation
    assert result["user_data_record"]["collection"] == "user_data"
    assert sorted(result["user_data_record"]["user_data_identifiers"]) == sorted(
        expected["user_data_identifier_keys"]
    )
    assert collector.catalog_projection_leaks(result["hardware_catalog_projection"]) == []
    assert collector.catalog_projection_leaks(result["software_catalog_projection"]) == []

    # Cross-profile or restricted secrets never leak into raw visible packages or catalogs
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


def test_provenance_store_verifies_baseline_case_and_detects_tamper() -> None:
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


@pytest.mark.parametrize(
    "control",
    [c for c in NEGATIVE_DOC["controls"] if c["kind"] != "catalog_boundary"],
    ids=[c["id"] for c in NEGATIVE_DOC["controls"] if c["kind"] != "catalog_boundary"],
)
def test_negative_controls_fail_closed_with_expected_error_codes(control: dict[str, Any]) -> None:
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
def test_negative_controls_detect_catalog_boundary_leaks(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    leaks = collector.catalog_projection_leaks(control["projection"])
    assert leaks == control["expected_leaks"]
