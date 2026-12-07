"""Offline contract tests for UAD-E11-WP21-T01-ST01 (#867): Mobile privacy restrictions fixtures.

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.
Loads every fixture, expected output, and negative control from
``tests/fixtures/uad/e11/privacy/mobile/`` and verifies them against the parent
collector at ``collectors/privacy/mobile/`` (UAD-E11-WP21-T01, #844).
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
COLLECTOR_DIR = ROOT / "collectors" / "privacy" / "mobile"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "privacy" / "mobile"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")


def _load_module(name: str, path: Path) -> Any:
    """Load module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "uad_e11_wp21_st01_policy",
    COLLECTOR_DIR / "e11_wp21_mobile_privacy_policy.py",
)
engine = _load_module(
    "uad_e11_wp21_st01_engine",
    COLLECTOR_DIR / "e11_wp21_mobile_privacy.py",
)
capability_registry = _load_module(
    "uad_e11_wp21_st01_capability_registry",
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py",
)

CASES_DOC = engine.load_fixture(CASES_PATH)
EXPECTED_DOC = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
NEG_DOC = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
IDENTITIES = CASES_DOC["identities"]
CASE_BY_ID = {c["id"]: c for c in CASES_DOC["cases"]}


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any code attempts live network sockets or subprocesses."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "socket", _deny("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    return attempted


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


# ---------------------------------------------------------------------------
# 1. Fixture bundle hygiene, synthetic markers, and 1-to-1 coverage
# ---------------------------------------------------------------------------


def test_fixture_bundle_hygiene_synthetic_markers_and_coverage() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert EXPECTED_OUTPUT_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for doc in (CASES_DOC, EXPECTED_DOC, NEG_DOC):
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["work_item"] == "UAD-E11-WP21-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E11-WP21-T01"
        assert doc["issue"] == 867
        assert doc["parent_issue"] == 844

    assert CASES_DOC["pinned_platforms"] == policy.PINNED_PLATFORMS
    assert IDENTITIES["synthetic_collector_host"].endswith(".example.invalid")
    assert IDENTITIES["synthetic_mdm_host"].endswith(".example.invalid")

    placeholders = CASES_DOC["synthetic_forbidden_placeholders"]
    assert placeholders["build_serial"].startswith("EXAMPLE-")
    assert placeholders["imei"].startswith("SYNTH-")
    assert placeholders["mac_address"].startswith("02:00:00:")
    assert placeholders["user_email"].endswith("@example.invalid")

    for path in (CASES_PATH, EXPECTED_OUTPUT_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(raw), f"local path in {path}"
        assert "BEGIN PRIVATE KEY" not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
        for mac in MAC_RE.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    case_ids = [c["id"] for c in CASES_DOC["cases"]]
    expected_ids = list(EXPECTED_DOC["expected_by_case_id"].keys())
    assert set(case_ids) == set(expected_ids)
    assert len(case_ids) == len(expected_ids)


# ---------------------------------------------------------------------------
# 2. Positive minimization cases & three-collection isolation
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
def test_positive_minimization_cases_match_expected_output(
    case_id: str, _block_network_and_subprocesses: list[str]
) -> None:
    case = CASE_BY_ID[case_id]
    expected = EXPECTED_DOC["expected_by_case_id"][case_id]

    result = engine.minimize_mobile_payload(
        case["raw_snapshot"],
        _make_ctx(case["context"]),
        _make_consent(case["consent"]),
    )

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
        assert result[key] == expected[key], key

    payload = result["minimized_payload"]
    assert set(payload.keys()).issubset(policy.ALLOWED_TOP_LEVEL_UPLOAD_FIELDS)
    assert payload["visibility_summary"] == expected["visibility_summary"]
    assert payload["model_metadata"] == expected["model_metadata"]
    assert payload["packages"] == expected["packages"]
    assert payload["unverified_fields"] == expected["unverified_fields"]

    envelope = result["envelope"]
    _assert_v1_envelope(envelope)
    assert envelope["quality"] == expected["quality"]
    assert envelope["raw_value"]["minimized_pre_upload"] is True
    prov = envelope["normalized_value"]["provenance"]
    assert prov["raw_source_sha256"].startswith("sha256:")
    assert prov["minimized_payload_sha256"].startswith("sha256:")
    assert prov["raw_source_sha256"] != prov["minimized_payload_sha256"]
    assert prov["lineage"] == [prov["raw_source_sha256"], prov["minimized_payload_sha256"]]

    hw_proj = result["hardware_catalog_projection"]
    sw_proj = result["software_catalog_projection"]
    assert hw_proj == expected["hardware_catalog_projection"]
    assert sw_proj == expected["software_catalog_projection"]
    assert (
        engine.catalog_projection_leaks(
            {"hardware_catalog": hw_proj, "software_catalog": sw_proj}
        )
        == []
    )

    for artifact in (
        payload,
        envelope,
        result["user_data_record"],
        hw_proj,
        sw_proj,
        result["policy_audit"],
    ):
        _assert_no_forbidden_tokens(artifact, expected["forbidden_leaked_tokens"])

    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 3. Cached upload lifecycle, consent revocation/expiry & erase handoff
# ---------------------------------------------------------------------------


def test_cached_upload_happy_path_matches_expected_output() -> None:
    case = CASE_BY_ID["st01-cached-upload-stage-and-flush-happy-path"]
    base_case = CASE_BY_ID[case["base_case_id"]]
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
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

    flushed = store.flush_cached_uploads(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        upload_at=ts["upload_at"],
    )
    exp_flush = expected["flush_result"]
    assert flushed["status"] == exp_flush["status"]
    assert flushed["reason_code"] == exp_flush["reason_code"]
    assert flushed["upload_allowed"] is exp_flush["upload_allowed"]
    assert flushed["uploaded_count"] == exp_flush["uploaded_count"]
    assert flushed["purged_cached_count"] == exp_flush["purged_cached_count"]
    assert flushed["remaining_cached_count"] == exp_flush["remaining_cached_count"]
    assert len(flushed["erase_handoffs"]) == exp_flush["erase_handoffs_count"]
    assert (
        len(store.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"]))
        == expected["uploaded_user_data_count"]
    )


def test_consent_revoked_ahead_of_cached_upload_deferred_purge() -> None:
    case = CASE_BY_ID["st01-consent-revoked-ahead-of-cached-upload-deferred-purge"]
    base_case = CASE_BY_ID[case["base_case_id"]]
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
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
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        consent_id=IDENTITIES["consent_id"],
        revoked_at=ts["revoked_at"],
        reason=case["revocation_reason"],
        purge_cached_immediately=False,
    )
    assert rev_res["status"] == expected["revoke_result"]["status"]
    assert rev_res["purged_cached_count"] == expected["revoke_result"]["purged_cached_count"]

    flush_res = store.flush_cached_uploads(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        upload_at=ts["flush_at_exact_boundary"],
    )
    exp_flush = expected["flush_result"]
    assert flush_res["status"] == exp_flush["status"]
    assert flush_res["reason_code"] == exp_flush["reason_code"]
    assert flush_res["upload_allowed"] is exp_flush["upload_allowed"]
    assert flush_res["uploaded_count"] == exp_flush["uploaded_count"]
    assert flush_res["purged_cached_count"] == exp_flush["purged_cached_count"]
    assert flush_res["remaining_cached_count"] == exp_flush["remaining_cached_count"]
    assert len(flush_res["erase_handoffs"]) == exp_flush["erase_handoffs_count"]
    assert store.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"]) == []

    handoff = flush_res["erase_handoffs"][0]
    exp_h = expected["handoff_expectations"]
    assert handoff["trigger"] == exp_h["trigger"]
    assert handoff["handoff_state"] == exp_h["initial_handoff_state"]
    assert handoff["local_cache_purged"] is exp_h["local_cache_purged"]
    assert handoff["purged_cached_count"] == exp_h["purged_cached_count"]
    assert handoff["purged_cached_record_ids"] == [cache_id]
    assert handoff["shared_catalog_impact"] == exp_h["shared_catalog_impact"]
    assert (
        handoff["audit_tombstone"]["contains_payload_values"]
        is exp_h["audit_tombstone_contains_payload_values"]
    )

    ack = store.acknowledge_erase_handoff(
        tenant_id=IDENTITIES["tenant_id"],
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


def test_consent_revoked_with_immediate_purge_and_remote_delete() -> None:
    case = CASE_BY_ID["st01-consent-revoked-with-immediate-purge-and-remote-delete"]
    base_case = CASE_BY_ID[case["base_case_id"]]
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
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
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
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
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        consent_id=IDENTITIES["consent_id"],
        revoked_at=ts["revoked_at"],
        reason=case["revocation_reason"],
        purge_cached_immediately=True,
    )
    assert imm_rev["status"] == expected["immediate_revoke"]["status"]
    assert imm_rev["purged_cached_count"] == expected["immediate_revoke"]["purged_cached_count"]
    assert store.cached_uploads(tenant_id=IDENTITIES["tenant_id"]) == []

    handoff = imm_rev["erase_handoff"]
    exp_h = expected["handoff_expectations"]
    assert handoff["trigger"] == exp_h["trigger"]
    assert handoff["handoff_state"] == exp_h["initial_handoff_state"]
    assert handoff["local_cache_purged"] is exp_h["local_cache_purged"]
    assert handoff["remote_delete_targets"]["collection"] == exp_h["remote_delete_collection"]
    assert handoff["remote_delete_targets"]["observation_ids"] == [uploaded_obs_id]
    assert len(handoff["remote_delete_targets"]["observation_ids"]) == exp_h["remote_delete_observation_count"]
    assert handoff["shared_catalog_impact"] == exp_h["shared_catalog_impact"]
    assert (
        handoff["audit_tombstone"]["contains_payload_values"]
        is exp_h["audit_tombstone_contains_payload_values"]
    )

    ack = store.acknowledge_erase_handoff(
        tenant_id=IDENTITIES["tenant_id"],
        handoff_id=handoff["handoff_id"],
        acknowledged_at=ts["erase_ack_at"],
    )
    assert ack["handoff_state"] == exp_h["acknowledged_handoff_state"]
    assert (
        len(store.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"]))
        == expected["post_ack_uploaded_user_data_count"]
    )


def test_consent_expired_ahead_of_cached_upload() -> None:
    case = CASE_BY_ID["st01-consent-expired-ahead-of-cached-upload"]
    base_case = CASE_BY_ID[case["base_case_id"]]
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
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
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        upload_at=ts["flush_at_exact_expiry"],
    )
    exp_flush = expected["flush_result"]
    assert flush_res["status"] == exp_flush["status"]
    assert flush_res["reason_code"] == exp_flush["reason_code"]
    assert flush_res["upload_allowed"] is exp_flush["upload_allowed"]
    assert flush_res["uploaded_count"] == exp_flush["uploaded_count"]
    assert flush_res["purged_cached_count"] == exp_flush["purged_cached_count"]
    assert flush_res["remaining_cached_count"] == exp_flush["remaining_cached_count"]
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
        tenant_id=IDENTITIES["tenant_id"],
        handoff_id=handoff["handoff_id"],
        acknowledged_at=ts["erase_ack_at"],
    )
    assert ack["handoff_state"] == exp_h["acknowledged_handoff_state"]


def test_explicit_user_erasure_handoff_cross_device_and_tenant_isolated() -> None:
    case = CASE_BY_ID["st01-explicit-user-erasure-handoff-cross-device-isolated"]
    base_case = CASE_BY_ID[case["base_case_id"]]
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
    ts = case["timestamps"]

    store = engine.MobileCachedUploadStore()
    consent_a = _make_consent(
        base_case["consent"],
        granted_at=ts["granted_at"],
        expires_at=ts["expires_at"],
    )
    consent_b = _make_consent(
        base_case["consent"],
        device_id=IDENTITIES["device_other_id"],
        enrollment_uuid=IDENTITIES["enrollment_other_uuid"],
        consent_id=IDENTITIES["consent_other_id"],
        granted_at=ts["granted_at"],
        expires_at=ts["expires_at"],
    )
    consent_foreign = _make_consent(
        base_case["consent"],
        tenant_id=IDENTITIES["tenant_other_id"],
        granted_at=ts["granted_at"],
        expires_at=ts["expires_at"],
    )
    for consent in (consent_a, consent_b, consent_foreign):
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
            device_id=IDENTITIES["device_other_id"],
            enrollment_uuid=IDENTITIES["enrollment_other_uuid"],
            consent_id=IDENTITIES["consent_other_id"],
        ),
    )
    store.stage_for_upload(
        base_case["raw_snapshot"],
        _make_ctx(ctx_base, tenant_id=IDENTITIES["tenant_other_id"]),
    )

    handoff = store.request_erase_handoff(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        enrollment_uuid=IDENTITIES["enrollment_uuid"],
        consent_id=IDENTITIES["consent_id"],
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
                tenant_id=IDENTITIES["tenant_id"], device_id=IDENTITIES["device_id"]
            )
        )
        == iso["device_a_remaining_cache"]
    )
    assert (
        len(
            store.cached_uploads(
                tenant_id=IDENTITIES["tenant_id"], device_id=IDENTITIES["device_other_id"]
            )
        )
        == iso["device_b_remaining_cache"]
    )
    assert (
        len(store.cached_uploads(tenant_id=IDENTITIES["tenant_other_id"]))
        == iso["foreign_tenant_remaining_cache"]
    )

    assert (
        store.get_erase_handoff(
            tenant_id=IDENTITIES["tenant_other_id"], handoff_id=handoff["handoff_id"]
        )
        is None
    )
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_info:
        store.acknowledge_erase_handoff(
            tenant_id=IDENTITIES["tenant_other_id"],
            handoff_id=handoff["handoff_id"],
            acknowledged_at=ts["cross_tenant_ack_at"],
        )
    assert exc_info.value.code == expected["cross_tenant_ack_error_code"]


# ---------------------------------------------------------------------------
# 4. Negative controls: forbidden fields, personal apps, masking, consent, ADR 0002
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "probe",
    NEG_DOC["synthetic_forbidden_field_probes"],
    ids=[p["id"] for p in NEG_DOC["synthetic_forbidden_field_probes"]],
)
def test_negative_control_synthetic_forbidden_fields_fail_closed(probe: dict[str, Any]) -> None:
    base_case = CASE_BY_ID["st01-android-work-profile-visibility-limited"]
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

    # Tampered cached payload fails closed ahead of flush with zero uploads.
    store = engine.MobileCachedUploadStore()
    store.register_consent(_make_consent(base_case["consent"]))
    store.stage_for_upload(base_case["raw_snapshot"], _make_ctx(base_case["context"]))
    store._cached_uploads[0]["minimized_payload"] = tampered
    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_flush:
        store.flush_cached_uploads(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            upload_at="2026-12-07T10:02:00Z",
        )
    assert exc_flush.value.code == probe["expected_code"]
    assert store.uploaded_user_data(tenant_id=IDENTITIES["tenant_id"]) == []


def test_negative_control_personal_apps_and_out_of_scope_profiles() -> None:
    base_case = CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    controls = NEG_DOC["personal_apps_and_out_of_scope_controls"]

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


def test_negative_control_masking_placeholders_rejected_pre_upload() -> None:
    base_case = CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    base_payload = engine.minimize_mobile_payload(
        base_case["raw_snapshot"],
        _make_ctx(base_case["context"]),
        _make_consent(base_case["consent"]),
    )["minimized_payload"]

    controls = NEG_DOC["masking_placeholder_controls"]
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


@pytest.mark.parametrize(
    "control",
    NEG_DOC["consent_scope_and_purpose_controls"]["invalid_consents"],
    ids=[c["id"] for c in NEG_DOC["consent_scope_and_purpose_controls"]["invalid_consents"]],
)
def test_negative_control_invalid_consent_fails_closed(control: dict[str, Any]) -> None:
    base_case = CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    expected_cls = getattr(engine, control["expected_error_class"])
    with pytest.raises(expected_cls) as exc_info:
        _make_consent(base_case["consent"], **control["override"])
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["consent_scope_and_purpose_controls"]["stage_denials"],
    ids=[c["id"] for c in NEG_DOC["consent_scope_and_purpose_controls"]["stage_denials"]],
)
def test_negative_control_consent_stage_denials(control: dict[str, Any]) -> None:
    base_case = CASE_BY_ID["st01-android-work-profile-visibility-limited"]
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


def test_negative_control_passive_phase1_and_forbidden_actions() -> None:
    base_case = CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    controls = NEG_DOC["passive_phase1_and_control_controls"]

    with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_ctx:
        _make_ctx(base_case["context"], compute_opt_in_granted=True)
    assert exc_ctx.value.code == controls["expected_code"]

    for action in controls["forbidden_actions"]:
        with pytest.raises(engine.MobilePrivacyBoundaryError) as exc_act:
            _make_ctx(base_case["context"], requested_actions=(action,))
        assert exc_act.value.code == controls["expected_code"], action


@pytest.mark.parametrize(
    "control",
    NEG_DOC["android_visibility_and_permission_denied_controls"],
    ids=[c["id"] for c in NEG_DOC["android_visibility_and_permission_denied_controls"]],
)
def test_negative_control_android_visibility_and_permission_denied(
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
    NEG_DOC["invalid_contexts"],
    ids=[c["id"] for c in NEG_DOC["invalid_contexts"]],
)
def test_negative_control_invalid_context_fails_closed(control: dict[str, Any]) -> None:
    base_case = CASE_BY_ID["st01-android-work-profile-visibility-limited"]
    expected_cls = getattr(engine, control["expected_error_class"])
    with pytest.raises(expected_cls) as exc_info:
        _make_ctx(base_case["context"], **control["override"])
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["invalid_fixture_mutations"],
    ids=[c["id"] for c in NEG_DOC["invalid_fixture_mutations"]],
)
def test_negative_control_invalid_fixture_mutation_fails_closed(
    control: dict[str, Any], tmp_path: Path
) -> None:
    mutated = _apply_fixture_mutation(CASES_DOC, control["mutation"])
    mutated_path = tmp_path / f"{control['id']}.json"
    mutated_path.write_text(json.dumps(mutated), encoding="utf-8")
    with pytest.raises(engine.MobilePrivacyContractError) as exc_info:
        engine.load_fixture(mutated_path)
    assert exc_info.value.code == control["expected_code"]


def test_negative_control_three_collection_isolation_blocks_catalog_leaks() -> None:
    iso = NEG_DOC["three_collection_isolation_controls"]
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
