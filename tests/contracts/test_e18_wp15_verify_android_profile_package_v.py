"""Offline contract tests for UAD-E18-WP15-T01 (#1357) and ST01 (#1379).

Verifies Android profile and package visibility boundaries across synthetic and
isolated two-profile emulator fixtures:
  - Reports only eligible packages and sets ``visibility_limited`` when
    applicable; never assumes all-app enumeration.
  - Strictly isolates profiles: zero inventory from an unrelated profile
    (``cross_profile_visibility == "unknown"``).
  - Exercises isolated emulator fixture with two profiles, one denied query and
    one declared allowed package, and reports emulator evidence separately
    from synthetic and approved-native evidence.
  - ST01 (#1379): switches fixture consent to revoked (asserting zero
    collection after revocation, including exact boundary) and distinguishes
    integer ``versionCode`` from string/null display ``versionName``.
  - Enforces three-collection separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), source payload SHA-256 lineage, passive-only
    boundaries, and explicit recording of unsupported inputs.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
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
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp15_verify_android_profile_package_v.py"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "e18"
    / "android"
    / "e18-wp15-android-profile-package-visibility.json"
)


def _load_verifier() -> Any:
    name = "e18_wp15_verify_android_profile_package_v"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
IDENTITIES: dict[str, str] = FIXTURE["identities"]
EMU_FIXTURE: dict[str, Any] = FIXTURE["isolated_emulator_fixture"]
CONSENT_SPEC: dict[str, str] = FIXTURE["consent_revocation_scenario"]

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network or subprocess execution")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(subprocess, "run", _deny)
    monkeypatch.setattr(subprocess, "Popen", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


def _active_verifier(*, withdrawn_at: str | None = None) -> Any:
    registry = v.consent_management.ConsentRegistry(
        [
            v.consent_management.Grant(
                grant_id=IDENTITIES["grant_id"],
                schema_version="1.0.0",
                tenant_id=IDENTITIES["tenant_id"],
                actor="example-android-owner",
                purpose="passive_discovery",
                category="software",
                policy_version=CONSENT_SPEC["policy_version"],
                effective_at=CONSENT_SPEC["effective_at"],
                device_id=IDENTITIES["device_id"],
                withdrawn_at=withdrawn_at,
            )
        ]
    )
    return v.AndroidProfileVisibilityVerifier(consent_registry=registry)


def _base_context(**overrides: Any) -> Any:
    params: dict[str, Any] = {
        "tenant_id": IDENTITIES["tenant_id"],
        "device_id": IDENTITIES["device_id"],
        "enrollment_uuid": IDENTITIES["enrollment_uuid"],
        "profile_id": 0,
        "profile_kind": "personal",
        "enrollment": "none",
        "api_level": EMU_FIXTURE["api_level"],
        "target_sdk": EMU_FIXTURE["target_sdk"],
        "queried_at": CONSENT_SPEC["active_query_at"],
        "evidence_grade": "emulator",
        "actual_environment": "emulator",
        "policy_version": CONSENT_SPEC["policy_version"],
        "granted_permissions": (),
        "declared_queries_packages": tuple(EMU_FIXTURE["declared_queries_packages"]),
        "declared_queries_intents": tuple(EMU_FIXTURE["declared_queries_intents"]),
        "explicit_queries": tuple(EMU_FIXTURE["explicit_queries"]),
        "requested_actions": (),
        "compute_opt_in_granted": False,
        "build_info": copy.deepcopy(EMU_FIXTURE["build_info"]),
    }
    params.update(overrides)
    return v.AndroidCollectionContext(**params)


# ---------------------------------------------------------------------------
# 1. Fixture hygiene and repository invariants
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repository_invariants() -> None:
    assert FIXTURE["work_item"] == "UAD-E18-WP15-T01"
    assert FIXTURE["issue"] == 1357
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP15"
    assert FIXTURE["parent_issue"] == 1336
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP15-T01-ST01"
    assert FIXTURE["subtask_issue"] == 1379
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["pinned_platform"] == v.capability_registry.PINNED_PLATFORM

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_PATH.parent / "__init__.py").exists()

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    assert not LOCAL_HOME_PATH_RE.search(raw_text)
    assert "BEGIN " not in raw_text
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw_text)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw_text)


# ---------------------------------------------------------------------------
# 2. Isolated two-profile emulator: denied query, allowed package, isolation
# ---------------------------------------------------------------------------


def test_isolated_two_profile_emulator_denied_query_and_allowed_package() -> None:
    assert set(EMU_FIXTURE["profiles"].keys()) == {"0", "10"}
    verifier = _active_verifier()
    ctx = _base_context(
        declared_queries_intents=(),  # focus on explicit declared package vs denied query
    )
    outcome = verifier.collect_profile_inventory(
        ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )

    assert outcome["status"] == "collected"
    assert outcome["collection_performed"] is True
    assert outcome["evidence_grade"] == "emulator"
    assert outcome["actual_environment"] == "emulator"
    assert outcome["tier"] == "F2"
    assert outcome["visibility_limited"] is True
    assert outcome["visibility_mode"] == "visibility-limited"
    assert outcome["all_app_enumeration_assumed"] is False
    assert outcome["absent_package_meaning"] == "unknown_not_uninstalled"
    assert outcome["cross_profile_visibility"] == "unknown"
    assert outcome["unrelated_profiles_excluded_count"] == 2

    eligible_names = [pkg["package_name"] for pkg in outcome["eligible_packages"]]
    assert "com.example.allowed.client" in eligible_names
    assert "com.example.denied.undeclared" not in eligible_names
    assert "com.example.work.managed_suite" not in eligible_names
    assert "com.example.work.secret_notes" not in eligible_names

    queries = outcome["explicit_query_results"]
    assert queries["com.example.allowed.client"]["outcome"] == "allowed"
    assert queries["com.example.allowed.client"]["visible"] is True
    assert queries["com.example.denied.undeclared"] == {
        "outcome": "denied",
        "visible": False,
        "reason": "package_visibility_filtered",
        "inferred_uninstalled": False,
    }
    assert queries["com.example.work.managed_suite"] == {
        "outcome": "denied",
        "visible": False,
        "reason": "cross_profile_isolated",
        "cross_profile_visibility": "unknown",
        "inferred_uninstalled": False,
    }


@pytest.mark.parametrize(
    "scenario",
    FIXTURE["visibility_and_policy_scenarios"],
    ids=[s["id"] for s in FIXTURE["visibility_and_policy_scenarios"]],
)
def test_visibility_and_managed_unmanaged_policy_matrix(scenario: dict[str, Any]) -> None:
    verifier = _active_verifier()
    ctx = _base_context(
        evidence_grade=scenario["evidence_grade"],
        actual_environment=scenario["actual_environment"],
        profile_id=scenario["profile_id"],
        profile_kind=scenario["profile_kind"],
        enrollment=scenario["enrollment"],
        api_level=scenario["api_level"],
        target_sdk=scenario["target_sdk"],
        granted_permissions=tuple(scenario["granted_permissions"]),
        declared_queries_packages=tuple(scenario["declared_queries_packages"]),
        declared_queries_intents=tuple(scenario["declared_queries_intents"]),
        explicit_queries=tuple(scenario["explicit_queries"]),
    )
    outcome = verifier.collect_profile_inventory(
        ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )

    exp = scenario["expected"]
    assert outcome["visibility_limited"] is exp["visibility_limited"]
    assert outcome["visibility_mode"] == exp["visibility_mode"]
    assert outcome["all_app_enumeration_assumed"] is False
    assert outcome["cross_profile_visibility"] == "unknown"
    assert outcome["unrelated_profiles_excluded_count"] == exp["unrelated_profiles_excluded_count"]

    got_names = [pkg["package_name"] for pkg in outcome["eligible_packages"]]
    assert got_names == exp["eligible_package_names"]

    for target in exp["allowed_targets"]:
        assert outcome["explicit_query_results"][target]["outcome"] == "allowed"
        assert outcome["explicit_query_results"][target]["visible"] is True
    for target in exp["denied_targets"]:
        assert outcome["explicit_query_results"][target]["outcome"] == "denied"
        assert outcome["explicit_query_results"][target]["visible"] is False


# ---------------------------------------------------------------------------
# 3. ST01 (#1379): Consent revocation & versionCode vs versionName typing
# ---------------------------------------------------------------------------


def test_st01_consent_revocation_stops_collection_and_preserves_version_types() -> None:
    verifier = _active_verifier()

    # 1. Active consent -> collects eligible packages and preserves both version fields.
    before_ctx = _base_context(queried_at=CONSENT_SPEC["active_query_at"])
    active_outcome = verifier.collect_profile_inventory(
        before_ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )
    assert active_outcome["status"] == "collected"
    assert active_outcome["collection_performed"] is True
    assert active_outcome["packages_collected_count"] == 3

    by_name = {pkg["package_name"]: pkg for pkg in active_outcome["eligible_packages"]}
    allowed = by_name["com.example.allowed.client"]
    assert type(allowed["version_code"]) is int
    assert allowed["version_code"] == 2040100
    assert type(allowed["version_name"]) is str
    assert allowed["version_name"] == "2.4.1-beta"
    assert allowed["version_name_state"] == "observed"

    # Explicit null versionName stays None (never coerced to str(version_code)).
    unknown_ver = by_name["com.example.unknown_display_ver"]
    assert type(unknown_ver["version_code"]) is int
    assert unknown_ver["version_code"] == 42
    assert unknown_ver["version_name"] is None
    assert unknown_ver["version_name_state"] == "unknown"

    user_data_count_before = len(verifier.user_data_records)
    sw_catalog_count_before = len(verifier.software_catalog_records)

    # 2. Switch fixture consent to revoked.
    verifier.consent_registry.withdraw(IDENTITIES["grant_id"], CONSENT_SPEC["revoked_at"])
    retained_grant = verifier.consent_registry.history(IDENTITIES["grant_id"])
    assert retained_grant is not None
    assert retained_grant.withdrawn_at == CONSENT_SPEC["revoked_at"]

    # Exact withdrawal boundary AND post-revocation timestamp both refuse collection.
    for ts in (CONSENT_SPEC["revoked_at"], CONSENT_SPEC["post_revocation_query_at"]):
        revoked_ctx = _base_context(queried_at=ts)
        revoked_outcome = verifier.collect_profile_inventory(
            revoked_ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
        )
        assert revoked_outcome["status"] == "denied"
        assert revoked_outcome["reason"] == v.consent_management.REASON_WITHDRAWN_CONSENT
        assert revoked_outcome["collection_performed"] is False
        assert revoked_outcome["packages_collected_count"] == 0
        assert revoked_outcome["eligible_packages"] == []
        assert revoked_outcome["visibility_limited"] is None
        for q in revoked_outcome["explicit_query_results"].values():
            assert q["visible"] is False
            assert q["outcome"] == "denied_no_consent"

    # Zero new records admitted to user_data or software_catalog after revocation.
    assert len(verifier.user_data_records) == user_data_count_before
    assert len(verifier.software_catalog_records) == sw_catalog_count_before
    assert verifier.audit_log[-1]["event"] == "collection_blocked_by_consent"
    assert verifier.audit_log[-1]["packages_collected"] == 0


def test_consent_missing_cross_tenant_and_revised_policy_fail_closed() -> None:
    verifier = _active_verifier()

    # Different tenant has no consent grant on this registry.
    foreign_ctx = _base_context(tenant_id=IDENTITIES["other_tenant_id"])
    foreign_outcome = verifier.collect_profile_inventory(
        foreign_ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )
    assert foreign_outcome["status"] == "denied"
    assert foreign_outcome["reason"] == v.consent_management.REASON_MISSING_CONSENT
    assert foreign_outcome["collection_performed"] is False
    assert foreign_outcome["eligible_packages"] == []

    # Revised policy notice without re-consent fails closed.
    revised_ctx = _base_context(policy_version="2.0.0")
    revised_outcome = verifier.collect_profile_inventory(
        revised_ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )
    assert revised_outcome["status"] == "denied"
    assert revised_outcome["reason"] == v.consent_management.REASON_REVISED_NOTICE
    assert revised_outcome["collection_performed"] is False


# ---------------------------------------------------------------------------
# 4. Separate emulator reporting & QA policy oracle compliance
# ---------------------------------------------------------------------------


def test_emulator_evidence_is_reported_separately_and_passes_qa_oracle() -> None:
    verifier = _active_verifier()
    emu_ctx = _base_context(evidence_grade="emulator", actual_environment="emulator")
    synth_ctx = _base_context(
        evidence_grade="offline-synthetic",
        actual_environment="offline",
        profile_id=10,
        profile_kind="work",
        enrollment="profile_owner",
        granted_permissions=(v.capability_registry.QUERY_ALL_PACKAGES,),
        declared_queries_packages=("com.example.work.managed_suite",),
        declared_queries_intents=(),
        explicit_queries=("com.example.work.managed_suite",),
    )

    emu_out = verifier.collect_profile_inventory(
        emu_ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )
    synth_out = verifier.collect_profile_inventory(
        synth_ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )

    report = v.build_evidence_report([emu_out, synth_out])
    assert report["oracle_passed"] is True
    assert report["oracle_violations"] == []

    buckets = report["separate_buckets"]
    assert buckets["offline_synthetic"]["tier"] == "F0"
    assert buckets["offline_synthetic"]["run_count"] == 1
    assert buckets["emulator"]["tier"] == "F2"
    assert buckets["emulator"]["run_count"] == 1
    assert buckets["emulator"]["actual_environment"] == "emulator"
    assert buckets["approved_native"]["tier"] == "F3"
    assert buckets["approved_native"]["status"] == "not_run"
    assert buckets["approved_native"]["run_count"] == 0

    # Oracle catches emulator mislabeled as approved-native.
    bad_record = {
        "id": "E18-WP15-MISLABELED",
        "owner": "ANDROID_ENGINEER",
        "tier": "F3",
        "evidence_grade": "approved-native",
        "actual_environment": "emulator",
        "failure_disposition": "quarantine-unverified",
        "evidence_age_days": 0,
        "coverage": "complete",
        "status": "pass",
    }
    assert "emulator_labeled_native" in v.quality_oracle.evaluate_policy_record(bad_record)


# ---------------------------------------------------------------------------
# 5. Three-collection boundaries, lineage, and unsupported input recording
# ---------------------------------------------------------------------------


def test_three_collections_and_source_payload_lineage_preserve_boundaries() -> None:
    verifier = _active_verifier()
    ctx = _base_context()
    outcome = verifier.collect_profile_inventory(
        ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )

    user_rec = outcome["user_data_record"]
    hw_proj = outcome["hardware_catalog_projection"]
    sw_proj = outcome["software_catalog_projection"]

    assert user_rec["collection"] == "user_data"
    assert user_rec["tenant_id"] == IDENTITIES["tenant_id"]
    assert user_rec["device_id"] == IDENTITIES["device_id"]
    assert user_rec["enrollment_uuid"] == IDENTITIES["enrollment_uuid"]
    assert user_rec["profile_id"] == 0
    assert user_rec["cross_profile_visibility"] == "unknown"
    assert user_rec["omitted_restricted_fields"] == ["build_serial", "imei", "mac_address"]

    assert hw_proj["collection"] == "hardware_catalog"
    assert sw_proj["collection"] == "software_catalog"
    assert v.catalog_projection_leaks(hw_proj) == []
    assert v.catalog_projection_leaks(sw_proj) == []

    # Verify source payload SHA-256 lineage matches canonical raw payload.
    pkg_by_name = {
        p["package_name"]: p for p in EMU_FIXTURE["installed_packages"] if p["profile_id"] == 0
    }
    for sw_pkg in sw_proj["packages"]:
        raw_payload = pkg_by_name[sw_pkg["package_name"]]["raw_payload"]
        expected_digest = v.sha256(v.canonical(raw_payload))
        assert sw_pkg["raw_sha256"] == expected_digest
        assert type(sw_pkg["version_code"]) is int

    # Leak detector catches any user_data-only identifier nested inside a catalog projection.
    leaky_proj = {
        "collection": "software_catalog",
        "packages": [{"package_name": "com.example.allowed.client", "device_id": IDENTITIES["device_id"]}],
        "nested": {"profile_id": 0, "build_serial": "synthetic-serial"},
    }
    assert v.catalog_projection_leaks(leaky_proj) == [
        "nested.build_serial",
        "nested.profile_id",
        "packages[0].device_id",
    ]


def test_device_owner_and_empty_visibility_limited_boundaries() -> None:
    verifier = _active_verifier()

    # Device Owner in Profile 0 sees all Profile 0 packages but never Profile 10 packages.
    do_ctx = _base_context(
        enrollment="device_owner",
        granted_permissions=(v.capability_registry.QUERY_ALL_PACKAGES,),
        declared_queries_packages=(),
        declared_queries_intents=(),
    )
    do_out = verifier.collect_profile_inventory(
        do_ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
    )
    assert do_out["visibility_limited"] is False
    assert do_out["visibility_mode"] == "enterprise-full"
    assert do_out["unrelated_profiles_excluded_count"] == 2
    assert do_out["cross_profile_visibility"] == "unknown"
    assert len(do_out["eligible_packages"]) == 4

    # Empty visibility-limited result never infers absence as uninstalled.
    empty_ctx = _base_context(declared_queries_packages=(), declared_queries_intents=())
    empty_out = verifier.collect_profile_inventory(empty_ctx, [])
    assert empty_out["visibility_limited"] is True
    assert empty_out["eligible_packages"] == []
    assert empty_out["all_app_enumeration_assumed"] is False
    assert empty_out["absent_package_meaning"] == "unknown_not_uninstalled"
    assert empty_out["explicit_query_results"]["com.example.allowed.client"]["inferred_uninstalled"] is False


@pytest.mark.parametrize(
    "case",
    FIXTURE["unsupported_input_cases"],
    ids=[c["id"] for c in FIXTURE["unsupported_input_cases"]],
)
def test_unsupported_inputs_fail_closed_and_record_explicitly(case: dict[str, Any]) -> None:
    verifier = _active_verifier()
    ctx = _base_context(**case["context_overrides"])

    with pytest.raises(v.UnsupportedAndroidInputError) as excinfo:
        verifier.collect_profile_inventory(
            ctx, copy.deepcopy(EMU_FIXTURE["installed_packages"])
        )

    assert excinfo.value.code == case["expected_error"]
    assert len(verifier.unsupported_inputs) == 1
    assert verifier.unsupported_inputs[0]["code"] == case["expected_error"]
    assert len(verifier.user_data_records) == 0
    assert len(verifier.software_catalog_records) == 0
    assert len(verifier.hardware_catalog_records) == 0


@pytest.mark.parametrize(
    "case",
    FIXTURE["invalid_version_cases"],
    ids=[c["id"] for c in FIXTURE["invalid_version_cases"]],
)
def test_invalid_version_representations_are_rejected_and_recorded(case: dict[str, Any]) -> None:
    verifier = _active_verifier()
    ctx = _base_context()

    with pytest.raises(v.InvalidVersionRepresentationError) as excinfo:
        verifier.collect_profile_inventory(ctx, [copy.deepcopy(case["package"])])

    assert excinfo.value.code == case["expected_error"]
    assert len(verifier.unsupported_inputs) == 1
    assert verifier.unsupported_inputs[0]["code"] == case["expected_error"]
    assert len(verifier.user_data_records) == 0
    assert len(verifier.software_catalog_records) == 0
