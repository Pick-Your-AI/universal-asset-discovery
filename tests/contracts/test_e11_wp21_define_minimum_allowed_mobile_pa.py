"""Offline contract tests for UAD-E11-WP21-T01 (#844): Minimum allowed mobile payload before upload.

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.

Verifies:
  1. Pre-upload field policy drops restricted identifiers, personal apps, and
     out-of-scope profiles BEFORE staging or upload (never post-upload masking),
     and enforces Android API 30+ package-visibility rules (pinned Android 15 /
     API 35) plus Apple iOS/iPadOS 18.0 boundaries.
  2. Hard upload boundary gate fails closed on any synthetic forbidden field,
     personal app, out-of-scope profile, unallowlisted field, or masking stub.
  3. Explicit consent scope (`purpose`, `allowed_scopes`, profile scope/id,
     `compute_opt_in_granted=False`) and explicit erase handoff
     (`pending_backend_ack` -> `acknowledged`) with payload-free tombstones.
  4. Consent revoked or expired ahead of cached upload blocks upload (zero
     uploaded records), purges the local cache, and emits an explicit erase
     handoff receipt.
  5. PostgreSQL three-collection separation (`user_data` vs `hardware_catalog`
     and `software_catalog`), `schemas/observations/v1.json` envelope validity,
     SHA-256 lineage, explicit `unverified_fields`, ADR 0002 passive-only rules,
     cross-tenant/cross-device isolation, and doc-to-fixture table parity.
"""
from __future__ import annotations

import copy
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
PRIVACY_MOBILE_DIR = ROOT / "collectors" / "privacy" / "mobile"
FIXTURE_PATH = PRIVACY_MOBILE_DIR / "e11_wp21_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-21-privacy-mobile.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_module(name: str, path: Path) -> Any:
    """Load module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "e11_wp21_mobile_privacy_policy",
    PRIVACY_MOBILE_DIR / "e11_wp21_mobile_privacy_policy.py",
)
engine = _load_module(
    "e11_wp21_mobile_privacy",
    PRIVACY_MOBILE_DIR / "e11_wp21_mobile_privacy.py",
)

FIXTURE = engine.load_fixture(FIXTURE_PATH)
IDENTITIES = FIXTURE["identities"]
CASE_BY_ID = {c["id"]: c for c in FIXTURE["cases"]}
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any code attempts live network sockets or subprocesses."""

    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network or subprocess execution")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny)
    monkeypatch.setattr(os, "system", _deny)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _make_consent(spec: dict[str, Any], **overrides: Any) -> Any:
    payload = {
        "consent_id": IDENTITIES["consent_id"],
        "tenant_id": IDENTITIES["tenant_id"],
        "device_id": IDENTITIES["device_id"],
        "enrollment_uuid": IDENTITIES["enrollment_uuid"],
        **spec,
    }
    payload.update(overrides)
    return engine.consent_from_dict(payload)


def _make_ctx(spec: dict[str, Any], **overrides: Any) -> Any:
    payload = {
        "tenant_id": IDENTITIES["tenant_id"],
        "device_id": IDENTITIES["device_id"],
        "enrollment_uuid": IDENTITIES["enrollment_uuid"],
        "source_id": IDENTITIES["source_id"],
        "consent_id": IDENTITIES["consent_id"],
        **spec,
    }
    payload.update(overrides)
    return engine.context_from_dict(payload)


def _assert_v1_envelope(envelope: dict[str, Any]) -> None:
    assert set(OBS_SCHEMA["required"]).issubset(envelope.keys())
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(envelope[uuid_field]), uuid_field
    assert envelope["schema_version"] == "1.0.0"
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None
    obs_dt = engine.parse_utc_timestamp(envelope["observed_at"], field_name="observed_at")
    ing_dt = engine.parse_utc_timestamp(envelope["ingested_at"], field_name="ingested_at")
    assert obs_dt <= ing_dt
    assert envelope["quality"]["state"] in ("observed", "partial", "unknown", "conflicting")


def _assert_no_forbidden_values(node: Any, forbidden_values: list[str]) -> None:
    serialized = json.dumps(node, sort_keys=True)
    for val in forbidden_values:
        assert val not in serialized, f"forbidden value leaked into output: {val}"


# ---------------------------------------------------------------------------
# 1. Hygiene, pinned references, platform matrix, and doc parity
# ---------------------------------------------------------------------------


def test_hygiene_no_init_no_local_paths_and_doc_sync() -> None:
    assert FIXTURE["contract"] == "uad.e11.privacy.mobile"
    assert FIXTURE["work_item"] == "UAD-E11-WP21-T01"
    assert FIXTURE["issue"] == 844
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["pinned_platforms"] == policy.PINNED_PLATFORMS

    assert not (ROOT / "db").exists()
    assert not (PRIVACY_MOBILE_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for path in (
        FIXTURE_PATH,
        CONTRACT_DOC_PATH,
        PRIVACY_MOBILE_DIR / "e11_wp21_mobile_privacy_policy.py",
        PRIVACY_MOBILE_DIR / "e11_wp21_mobile_privacy.py",
    ):
        raw = path.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(raw), f"local path in {path}"
        assert "BEGIN PRIVATE KEY" not in raw

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "Android 15 (API level 35)" in doc_text
    assert "iOS 18.0" in doc_text and "iPadOS 18.0" in doc_text
    for url in policy.REFERENCE_URLS.values():
        assert url in doc_text, f"missing reference URL {url}"

    assert _block(doc_text, "FIELD POLICY TABLE") == policy.render_field_policy_table()
    assert _block(doc_text, "CONSENT ERASE TABLE") == policy.render_consent_erase_table()
    assert _block(doc_text, "CASE TABLE") == engine.render_case_table(FIXTURE)

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    by_name = {row["platform"]: row for row in matrix["platforms"]}
    for platform_name in ("Android", "iPhone", "iPad"):
        assert by_name[platform_name]["status"] == "not-yet-verified"
        assert by_name[platform_name]["evidence"] is None


# ---------------------------------------------------------------------------
# 2. Positive minimization & cached upload tests
# ---------------------------------------------------------------------------


def test_android_work_profile_drops_restricted_ids_personal_apps_and_other_profiles() -> None:
    case = CASE_BY_ID["android-work-profile-visibility-limited-minimized"]
    consent = _make_consent(case["consent"])
    ctx = _make_ctx(case["context"])

    result = engine.minimize_mobile_payload(case["raw_snapshot"], ctx, consent)
    assert result["status"] == "minimized"
    assert result["upload_allowed"] is True
    assert result["storage_stage"] == "pre_upload_minimized"
    assert result["post_upload_masking_used"] is False
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["zero_device_control_commands"] is True

    audit = result["policy_audit"]
    assert set(audit["dropped_restricted_identifiers"]) >= {
        "build_serial",
        "imei",
        "advertising_id",
        "mac_address",
        "android_id",
        "phone_number",
        "user_email",
        "precise_location",
    }
    assert audit["dropped_personal_apps_count"] == 2
    assert audit["dropped_out_of_scope_profiles_count"] == 3
    assert audit["visibility_filtered_count"] == 1
    assert "unexpected_extra_blob" in audit["dropped_unknown_fields"]
    assert "model_metadata.internal_board_revision" in audit["dropped_unknown_fields"]

    payload = result["minimized_payload"]
    assert set(payload.keys()).issubset(policy.ALLOWED_TOP_LEVEL_UPLOAD_FIELDS)
    assert [p["package_name"] for p in payload["packages"]] == [
        "com.example.work.docs",
        "com.example.work.mail",
    ]
    vis = payload["visibility_summary"]
    assert vis["visibility_mode"] == "visibility-limited"
    assert vis["visibility_limited"] is True
    assert vis["cross_profile_visibility"] == "unknown"
    assert vis["invisible_apps_state"] == "unknown"
    assert vis["absent_package_implies_uninstall"] is False
    assert vis["all_app_enumeration_assumed"] is False
    assert vis["personal_apps_visibility"] == "not_collected_out_of_policy"

    # Zero leaked synthetic forbidden values or dropped app names anywhere in output.
    forbidden_values = [
        "SYNTHETIC-BUILD-SERIAL-0001",
        "SYNTHETIC-IMEI-000000000000003",
        "SYNTHETIC-SERIAL-LEAK-IN-BUILD",
        "SYNTHETIC-PKG-IMEI-LEAK",
        "00000000-0000-4000-8000-000000000001",
        "02:00:00:fa:ke:01",
        "synthetic-android-id-0009",
        "+1-555-0100-synthetic",
        "synthetic-user@example.invalid",
        "0.0000,0.0000-synthetic",
        "synthetic-unallowlisted-value",
        "rev-synthetic-drop",
        "com.example.personal.social",
        "com.example.personal.bank",
        "com.example.otherwork.notes",
        "com.example.work.undeclared",
    ]
    for artifact in (
        payload,
        result["envelope"],
        result["user_data_record"],
        result["hardware_catalog_projection"],
        result["software_catalog_projection"],
        audit,
    ):
        _assert_no_forbidden_values(artifact, forbidden_values)

    envelope = result["envelope"]
    _assert_v1_envelope(envelope)
    prov = envelope["normalized_value"]["provenance"]
    assert prov["raw_source_sha256"].startswith("sha256:")
    assert prov["minimized_payload_sha256"].startswith("sha256:")
    assert prov["raw_source_sha256"] != prov["minimized_payload_sha256"]
    assert prov["lineage"] == [prov["raw_source_sha256"], prov["minimized_payload_sha256"]]
    assert envelope["raw_value"]["minimized_pre_upload"] is True

    # Explicit unverified fields & three-collection isolation.
    unverified = set(payload["unverified_fields"])
    assert {
        "catalog_match",
        "cross_profile_visibility",
        "hardware_revision",
        "personal_apps_inventory",
        "restricted_hardware_identifiers",
        "package_version_name",
        "os_build",
    }.issubset(unverified)

    projections = {
        "hardware_catalog": result["hardware_catalog_projection"],
        "software_catalog": result["software_catalog_projection"],
    }
    assert engine.catalog_projection_leaks(projections) == []
    assert projections["hardware_catalog"]["hardware_revision"] == "unknown"
    assert projections["hardware_catalog"]["hardware_revision_guessed"] is False
    assert projections["software_catalog"]["ecosystem"] == "android_apk"


def test_android_device_owner_enterprise_full_and_apple_byod_and_ipados_self_app() -> None:
    do_case = CASE_BY_ID["android-device-owner-enterprise-full-minimized"]
    do_res = engine.minimize_mobile_payload(
        do_case["raw_snapshot"],
        _make_ctx(do_case["context"]),
        _make_consent(do_case["consent"]),
    )
    assert do_res["upload_allowed"] is True
    assert do_res["minimized_payload"]["visibility_summary"]["visibility_mode"] == "enterprise-full"
    assert [p["package_name"] for p in do_res["minimized_payload"]["packages"]] == [
        "com.example.enterprise.agent"
    ]
    assert do_res["policy_audit"]["dropped_personal_apps_count"] == 1
    assert set(do_res["policy_audit"]["dropped_restricted_identifiers"]) == {
        "build_serial",
        "mac_address",
    }

    byod_case = CASE_BY_ID["apple-byod-managed-apps-minimized"]
    byod_res = engine.minimize_mobile_payload(
        byod_case["raw_snapshot"],
        _make_ctx(byod_case["context"]),
        _make_consent(byod_case["consent"]),
    )
    assert byod_res["upload_allowed"] is True
    assert byod_res["minimized_payload"]["visibility_summary"]["visibility_mode"] == "byod-managed-only"
    assert [p["package_name"] for p in byod_res["minimized_payload"]["packages"]] == [
        "com.example.managed.vpn"
    ]
    assert byod_res["policy_audit"]["dropped_personal_apps_count"] == 2
    _assert_no_forbidden_values(
        byod_res["minimized_payload"],
        [
            "SYNTHETIC-APPLE-UDID-0008",
            "SYNTHETIC-APPLE-SERIAL-0008",
            "synthetic-personal@example.invalid",
            "com.example.personal.photos",
            "com.example.unmanaged.chat",
        ],
    )

    ipad_case = CASE_BY_ID["apple-ipados-self-app-only-minimized"]
    ipad_res = engine.minimize_mobile_payload(
        ipad_case["raw_snapshot"],
        _make_ctx(ipad_case["context"]),
        _make_consent(ipad_case["consent"]),
    )
    assert ipad_res["upload_allowed"] is True
    assert [p["package_name"] for p in ipad_res["minimized_payload"]["packages"]] == [
        "com.example.uad.collector"
    ]
    assert ipad_res["policy_audit"]["visibility_filtered_count"] == 1
    assert "identifier_for_vendor" in ipad_res["policy_audit"]["dropped_restricted_identifiers"]


def test_cached_upload_happy_path_stage_and_flush() -> None:
    case = CASE_BY_ID["android-work-profile-visibility-limited-minimized"]
    store = engine.MobileCachedUploadStore()
    store.register_consent(_make_consent(case["consent"]))

    staged = store.stage_for_upload(case["raw_snapshot"], _make_ctx(case["context"]))
    assert staged["staged"] is True
    assert len(store.cached_uploads(tenant_id=IDENTITIES["tenant_id"])) == 1

    flushed = store.flush_cached_uploads(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        upload_at="2026-12-07T10:01:00Z",
    )
    assert flushed["status"] == "uploaded"
    assert flushed["upload_allowed"] is True
    assert flushed["uploaded_count"] == 1
    assert flushed["purged_cached_count"] == 0
    assert flushed["remaining_cached_count"] == 0
    assert len(store.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"])) == 1


# ---------------------------------------------------------------------------
# 3. Negative & boundary tests: forbidden fields, personal apps, out-of-scope
# ---------------------------------------------------------------------------


def test_synthetic_forbidden_fields_rejected_at_upload_gate_and_catalog() -> None:
    pos_case = CASE_BY_ID["android-work-profile-visibility-limited-minimized"]
    base_payload = engine.minimize_mobile_payload(
        pos_case["raw_snapshot"],
        _make_ctx(pos_case["context"]),
        _make_consent(pos_case["consent"]),
    )["minimized_payload"]

    neg_case = CASE_BY_ID["synthetic-forbidden-fields-rejected-at-upload-gate"]
    for probe in neg_case["forbidden_field_probes"]:
        tampered = copy.deepcopy(base_payload)
        tampered[probe["field"]] = probe["value"]
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_info:
            engine.validate_upload_payload_boundary(tampered)
        assert exc_info.value.code == "forbidden_field_in_upload_payload"

        with pytest.raises(engine.MobilePrivacyBoundaryError):
            engine.catalog_projection(tampered)

    # Also verify tampering inside model_metadata and packages fails closed.
    tampered_model = copy.deepcopy(base_payload)
    tampered_model["model_metadata"]["serial_number"] = "SYNTHETIC-LEAK"
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_model:
        engine.validate_upload_payload_boundary(tampered_model)
    assert exc_model.value.code == "forbidden_field_in_upload_payload"

    tampered_pkg = copy.deepcopy(base_payload)
    tampered_pkg["packages"][0]["imei"] = "SYNTHETIC-IMEI-LEAK"
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_pkg:
        engine.validate_upload_payload_boundary(tampered_pkg)
    assert exc_pkg.value.code == "forbidden_field_in_upload_payload"

    # Tampered cached upload entry fails closed ahead of flush with 0 uploads.
    store = engine.MobileCachedUploadStore()
    store.register_consent(_make_consent(pos_case["consent"]))
    store.stage_for_upload(pos_case["raw_snapshot"], _make_ctx(pos_case["context"]))
    store._cached_uploads[0]["minimized_payload"]["imei"] = "SYNTHETIC-CACHED-IMEI"
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_cache:
        store.flush_cached_uploads(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            upload_at="2026-12-07T10:02:00Z",
        )
    assert exc_cache.value.code == "forbidden_field_in_upload_payload"
    assert store.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"]) == []


def test_personal_apps_and_out_of_scope_profiles_fail_closed() -> None:
    pos_case = CASE_BY_ID["android-work-profile-visibility-limited-minimized"]
    neg_case = CASE_BY_ID["personal-apps-and-out-of-scope-profile-rejected"]

    for target in neg_case["invalid_targets"]:
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_info:
            _make_ctx(
                pos_case["context"],
                target_profile_scope=target["profile_scope"],
                target_profile_id=target["profile_id"],
            )
        assert exc_info.value.code == target["expected_code"]

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_consent_personal:
        _make_consent(pos_case["consent"], allow_personal_apps=True)
    assert exc_consent_personal.value.code == "personal_apps_upload_forbidden"

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_ctx_personal:
        _make_ctx(pos_case["context"], allow_personal_apps=True)
    assert exc_ctx_personal.value.code == "personal_apps_upload_forbidden"

    base_payload = engine.minimize_mobile_payload(
        pos_case["raw_snapshot"],
        _make_ctx(pos_case["context"]),
        _make_consent(pos_case["consent"]),
    )["minimized_payload"]

    with_personal_collection = copy.deepcopy(base_payload)
    with_personal_collection["personal_apps"] = [{"package_name": "com.example.personal.app"}]
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_pcol:
        engine.validate_upload_payload_boundary(with_personal_collection)
    assert exc_pcol.value.code == "personal_app_in_upload_payload"

    with_foreign_pkg = copy.deepcopy(base_payload)
    with_foreign_pkg["packages"][0]["profile_id"] = 11
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_fpkg:
        engine.validate_upload_payload_boundary(with_foreign_pkg)
    assert exc_fpkg.value.code == "out_of_scope_profile_in_upload_payload"


# ---------------------------------------------------------------------------
# 4. Consent revoked & expired ahead of cached upload + explicit erase handoff
# ---------------------------------------------------------------------------


def test_consent_revoked_ahead_of_cached_upload_blocks_purges_and_emits_erase_handoff() -> None:
    pos_case = CASE_BY_ID["android-work-profile-visibility-limited-minimized"]
    rev_case = CASE_BY_ID["consent-revoked-ahead-of-cached-upload"]
    ts = rev_case["timestamps"]

    # Flow A: Consent revoked ahead of cached upload flush (deferred purge caught at flush).
    store = engine.MobileCachedUploadStore()
    consent = _make_consent(
        pos_case["consent"],
        granted_at=ts["granted_at"],
        expires_at="2026-12-08T09:00:00Z",
    )
    store.register_consent(consent)

    staged = store.stage_for_upload(
        pos_case["raw_snapshot"],
        _make_ctx(
            pos_case["context"],
            observed_at=ts["staged_observed_at"],
            ingested_at=ts["staged_ingested_at"],
        ),
    )
    assert staged["staged"] is True
    cache_id = staged["cache_entry_id"]

    rev_res = store.revoke_consent(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        consent_id=IDENTITIES["consent_id"],
        revoked_at=ts["revoked_at"],
        reason="user_withdrew_mobile_consent",
        purge_cached_immediately=False,
    )
    assert rev_res["status"] == "revoked"
    assert rev_res["purged_cached_count"] == 0

    # Exact boundary upload_at == revoked_at MUST fail closed and purge cache.
    flush_res = store.flush_cached_uploads(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        upload_at=ts["flush_at_exact_boundary"],
    )
    assert flush_res["status"] == "blocked_consent_revoked"
    assert flush_res["reason_code"] == "consent_revoked_ahead_of_upload"
    assert flush_res["upload_allowed"] is False
    assert flush_res["uploaded_count"] == 0
    assert flush_res["uploaded_records"] == []
    assert flush_res["purged_cached_count"] == 1
    assert flush_res["remaining_cached_count"] == 0
    assert store.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"]) == []

    assert len(flush_res["erase_handoffs"]) == 1
    handoff = flush_res["erase_handoffs"][0]
    assert handoff["trigger"] == "cached_upload_blocked_on_revocation"
    assert handoff["handoff_state"] == "pending_backend_ack"
    assert handoff["local_cache_purged"] is True
    assert handoff["purged_cached_record_ids"] == [cache_id]
    assert handoff["shared_catalog_impact"] == "none_personal_data_excluded"
    assert handoff["audit_tombstone"]["contains_payload_values"] is False

    ack = store.acknowledge_erase_handoff(
        tenant_id=IDENTITIES["tenant_id"],
        handoff_id=handoff["handoff_id"],
        acknowledged_at=ts["erase_ack_at"],
    )
    assert ack["handoff_state"] == "acknowledged"
    assert ack["acknowledged_at"] == ts["erase_ack_at"]

    # Any subsequent stage attempt after revocation fails closed.
    post_stage = store.stage_for_upload(
        pos_case["raw_snapshot"],
        _make_ctx(
            pos_case["context"],
            observed_at=ts["flush_at_after"],
            ingested_at=ts["flush_at_after"],
        ),
    )
    assert post_stage["status"] == "denied"
    assert post_stage["reason_code"] == "consent_revoked"
    assert post_stage["staged"] is False
    assert post_stage["upload_allowed"] is False

    # Flow B: Immediate purge on revoke_consent also deletes uploaded user_data on ack.
    store2 = engine.MobileCachedUploadStore()
    store2.register_consent(consent)
    store2.stage_for_upload(
        pos_case["raw_snapshot"],
        _make_ctx(
            pos_case["context"],
            observed_at="2026-12-07T09:10:00Z",
            ingested_at="2026-12-07T09:10:01Z",
        ),
    )
    first_flush = store2.flush_cached_uploads(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        upload_at="2026-12-07T09:15:00Z",
    )
    assert first_flush["uploaded_count"] == 1
    uploaded_obs_id = first_flush["uploaded_records"][0]["observation_id"]

    # Stage a second cached payload, then revoke with immediate purge.
    store2.stage_for_upload(
        pos_case["raw_snapshot"],
        _make_ctx(
            pos_case["context"],
            observed_at=ts["staged_observed_at"],
            ingested_at=ts["staged_ingested_at"],
        ),
    )
    imm_rev = store2.revoke_consent(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        consent_id=IDENTITIES["consent_id"],
        revoked_at=ts["revoked_at"],
        reason="user_withdrew_mobile_consent",
        purge_cached_immediately=True,
    )
    assert imm_rev["purged_cached_count"] == 1
    assert store2.cached_uploads(tenant_id=IDENTITIES["tenant_id"]) == []
    imm_handoff = imm_rev["erase_handoff"]
    assert imm_handoff["remote_delete_targets"]["observation_ids"] == [uploaded_obs_id]
    assert imm_handoff["handoff_state"] == "pending_backend_ack"

    store2.acknowledge_erase_handoff(
        tenant_id=IDENTITIES["tenant_id"],
        handoff_id=imm_handoff["handoff_id"],
        acknowledged_at=ts["erase_ack_at"],
    )
    assert store2.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"]) == []


def test_consent_expired_and_scope_or_purpose_mismatch_fail_closed() -> None:
    pos_case = CASE_BY_ID["android-work-profile-visibility-limited-minimized"]
    exp_case = CASE_BY_ID["consent-expired-and-scope-mismatch-ahead-of-upload"]
    ts = exp_case["timestamps"]

    store = engine.MobileCachedUploadStore()
    store.register_consent(
        _make_consent(
            pos_case["consent"],
            granted_at=ts["granted_at"],
            expires_at=ts["expires_at"],
        )
    )
    staged = store.stage_for_upload(
        pos_case["raw_snapshot"],
        _make_ctx(
            pos_case["context"],
            observed_at=ts["staged_observed_at"],
            ingested_at=ts["staged_ingested_at"],
        ),
    )
    assert staged["staged"] is True

    # Exact expiry boundary upload_at == expires_at blocks upload and purges cache.
    flush_res = store.flush_cached_uploads(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        upload_at=ts["flush_at_exact_expiry"],
    )
    assert flush_res["status"] == "blocked_consent_expired"
    assert flush_res["reason_code"] == "consent_expired_ahead_of_upload"
    assert flush_res["uploaded_count"] == 0
    assert flush_res["purged_cached_count"] == 1
    assert flush_res["erase_handoffs"][0]["trigger"] == "cached_upload_blocked_on_expiry"

    # Purpose mismatch fails closed.
    with pytest.raises(engine.MobilePrivacyContractError) as exc_purpose:
        _make_consent(pos_case["consent"], purpose="compute_participation")
    assert exc_purpose.value.code == "consent_purpose_mismatch"

    # Narrowed consent scope denies managed_app_inventory staging.
    store_narrow = engine.MobileCachedUploadStore()
    store_narrow.register_consent(
        _make_consent(pos_case["consent"], allowed_scopes=("device_posture",))
    )
    denied = store_narrow.stage_for_upload(pos_case["raw_snapshot"], _make_ctx(pos_case["context"]))
    assert denied["status"] == "denied"
    assert denied["reason_code"] == "consent_scope_missing"
    assert denied["staged"] is False


# ---------------------------------------------------------------------------
# 5. Masking placeholders, passive-only ADR 0002, tenant/device isolation, boundaries
# ---------------------------------------------------------------------------


def test_masking_placeholders_and_passive_phase1_and_isolation_and_boundaries() -> None:
    pos_case = CASE_BY_ID["android-work-profile-visibility-limited-minimized"]
    mask_case = CASE_BY_ID["masking-placeholder-rejected-pre-upload"]
    passive_case = CASE_BY_ID["passive-phase1-control-and-compute-rejected"]

    base_payload = engine.minimize_mobile_payload(
        pos_case["raw_snapshot"],
        _make_ctx(pos_case["context"]),
        _make_consent(pos_case["consent"]),
    )["minimized_payload"]

    for placeholder in mask_case["placeholders"]:
        masked = copy.deepcopy(base_payload)
        masked["model_metadata"]["model"] = placeholder
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_mask:
            engine.validate_upload_payload_boundary(masked)
        assert exc_mask.value.code == "masking_placeholder_in_upload_payload"

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_comp_consent:
        _make_consent(pos_case["consent"], compute_opt_in_granted=True)
    assert exc_comp_consent.value.code == "passive_phase1_violation"

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_comp_ctx:
        _make_ctx(pos_case["context"], compute_opt_in_granted=True)
    assert exc_comp_ctx.value.code == "passive_phase1_violation"

    for action in passive_case["forbidden_actions"]:
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_act:
            _make_ctx(pos_case["context"], requested_actions=(action,))
        assert exc_act.value.code == "passive_phase1_violation"

    # Cross-tenant & cross-device isolation.
    store = engine.MobileCachedUploadStore()
    consent_a = _make_consent(pos_case["consent"])
    consent_b = _make_consent(
        pos_case["consent"],
        device_id=IDENTITIES["device_other_id"],
        enrollment_uuid=IDENTITIES["enrollment_other_uuid"],
        consent_id=IDENTITIES["consent_other_id"],
    )
    consent_t2 = _make_consent(
        pos_case["consent"],
        tenant_id=IDENTITIES["tenant_other_id"],
    )
    for c in (consent_a, consent_b, consent_t2):
        store.register_consent(c)

    store.stage_for_upload(pos_case["raw_snapshot"], _make_ctx(pos_case["context"]))
    store.stage_for_upload(
        pos_case["raw_snapshot"],
        _make_ctx(
            pos_case["context"],
            device_id=IDENTITIES["device_other_id"],
            enrollment_uuid=IDENTITIES["enrollment_other_uuid"],
            consent_id=IDENTITIES["consent_other_id"],
        ),
    )
    store.stage_for_upload(
        pos_case["raw_snapshot"],
        _make_ctx(pos_case["context"], tenant_id=IDENTITIES["tenant_other_id"]),
    )

    rev_a = store.revoke_consent(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        consent_id=IDENTITIES["consent_id"],
        revoked_at="2026-12-07T10:30:00Z",
        reason="device_a_revoked",
        purge_cached_immediately=True,
    )
    assert rev_a["purged_cached_count"] == 1
    assert len(store.cached_uploads(tenant_id=IDENTITIES["tenant_id"])) == 1
    assert (
        store.cached_uploads(tenant_id=IDENTITIES["tenant_id"])[0]["device_id"]
        == IDENTITIES["device_other_id"]
    )
    assert len(store.cached_uploads(tenant_id=IDENTITIES["tenant_other_id"])) == 1

    handoff_id = rev_a["erase_handoff"]["handoff_id"]
    assert (
        store.get_erase_handoff(tenant_id=IDENTITIES["tenant_other_id"], handoff_id=handoff_id)
        is None
    )
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_xtenant:
        store.acknowledge_erase_handoff(
            tenant_id=IDENTITIES["tenant_other_id"],
            handoff_id=handoff_id,
            acknowledged_at="2026-12-07T10:31:00Z",
        )
    assert exc_xtenant.value.code == "erase_handoff_not_found"

    # Timestamp & catalog admission boundary checks.
    with pytest.raises(engine.MobilePrivacyContractError) as exc_order:
        _make_ctx(
            pos_case["context"],
            observed_at="2026-12-07T10:05:00Z",
            ingested_at="2026-12-07T10:00:00Z",
        )
    assert exc_order.value.code == "invalid_timestamp_order"

    assert policy.catalog_admission("unknown_unreviewed_field") == "user_data_only"
    assert policy.catalog_admission("imei") == "user_data_only"
    assert policy.catalog_admission("model_metadata.model") == "catalog_safe"
    assert engine.catalog_projection_leaks({"hardware_catalog": {"device_id": "x"}}) == [
        "hardware_catalog.device_id"
    ]
