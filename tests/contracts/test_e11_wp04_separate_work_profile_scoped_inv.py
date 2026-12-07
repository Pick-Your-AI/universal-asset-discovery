"""Offline contract tests for UAD-E11-WP04-T01 (#775).

Verifies separate personal vs managed work-profile inventory observations and
work-scope-only invalidation on profile removal against:
  - ``collectors/android/work-profile/e11_wp04_work_profile_policy.py``
  - ``collectors/android/work-profile/e11_wp04_work_profile.py``
  - ``collectors/android/work-profile/e11_wp04_fixtures.json``
  - ``docs/architecture/contracts/e11-04-android-work-profile.md``

Python 3.12+ standard library + pytest only, 100% offline, synthetic data only.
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
COLLECTOR_DIR = ROOT / "collectors" / "android" / "work-profile"
FIXTURE_PATH = COLLECTOR_DIR / "e11_wp04_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-04-android-work-profile.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_module(name: str, path: Path) -> Any:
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
    "e11_wp04_work_profile_policy",
    COLLECTOR_DIR / "e11_wp04_work_profile_policy.py",
)
wp = _load_module(
    "e11_wp04_work_profile",
    COLLECTOR_DIR / "e11_wp04_work_profile.py",
)

FIXTURE = wp.load_fixture(FIXTURE_PATH)
IDENTITIES = FIXTURE["identities"]
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network or subprocess execution")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(subprocess, "run", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _case(case_id: str) -> dict[str, Any]:
    return next(c for c in FIXTURE["cases"] if c["id"] == case_id)


def _make_ctx(
    spec: Mapping[str, Any] if False else dict[str, Any],
    *,
    tenant_id: str | None = None,
    device_id: str | None = None,
    enrollment_uuid: str | None = None,
    observed_at: str | None = None,
    ingested_at: str | None = None,
    **overrides: Any,
) -> Any:
    scope = overrides.get("profile_scope", spec["profile_scope"])
    default_enroll_uuid = (
        IDENTITIES["personal_enrollment_uuid"]
        if scope == "personal"
        else IDENTITIES["work_enrollment_uuid"]
    )
    payload = {
        "tenant_id": tenant_id or IDENTITIES["tenant_id"],
        "device_id": device_id or IDENTITIES["device_id"],
        "enrollment_uuid": enrollment_uuid or default_enroll_uuid,
        "source_id": IDENTITIES["source_id"],
        "profile_scope": spec["profile_scope"],
        "profile_id": spec["profile_id"],
        "enrollment": spec["enrollment"],
        "api_level": spec["api_level"],
        "target_sdk": spec["target_sdk"],
        "observed_at": observed_at or spec["observed_at"],
        "ingested_at": ingested_at or spec["ingested_at"],
        "granted_permissions": spec.get("granted_permissions", ()),
        "declared_queries_packages": spec.get("declared_queries_packages", ()),
        "build_info": FIXTURE["build_info"],
    }
    payload.update(overrides)
    return wp.context_from_dict(payload)


def test_fixture_and_contract_doc_alignment_and_hygiene() -> None:
    assert FIXTURE["contract"] == "uad.e11.android.work_profile"
    assert FIXTURE["work_item"] == "UAD-E11-WP04-T01"
    assert FIXTURE["issue"] == 775
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["pinned_platform"] == policy.PINNED_PLATFORM

    for path in (FIXTURE_PATH, CONTRACT_DOC_PATH):
        raw = path.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(raw), f"local home path found in {path}"
        assert "BEGIN PRIVATE KEY" not in raw

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "Android 15 (API level 35)" in doc_text
    for url in policy.REFERENCE_URLS.values():
        assert url in doc_text, url
    assert _block(doc_text, "SCOPE POLICY TABLE") == policy.render_scope_policy_table()
    assert _block(doc_text, "CASE TABLE") == wp.render_case_table(FIXTURE)
    assert not (COLLECTOR_DIR / "__init__.py").exists()


def test_same_package_under_personal_and_work_produces_distinct_observations() -> None:
    case = _case("dual-profile-same-package-distinct-observations")
    store = wp.WorkProfileInventoryStore()
    packages = FIXTURE["synthetic_packages"]

    personal_res = store.ingest_profile_inventory(
        _make_ctx(case["personal_context"]), packages
    )
    work_res = store.ingest_profile_inventory(
        _make_ctx(case["work_context"]), packages
    )

    assert personal_res["status"] == "collected"
    assert work_res["status"] == "collected"
    assert personal_res["visibility_limited"] is True
    assert work_res["visibility_limited"] is False
    assert personal_res["cross_profile_visibility"] == "unknown"
    assert work_res["cross_profile_visibility"] == "unknown"
    assert personal_res["cross_profile_excluded_count"] == case["expected"]["personal_cross_profile_excluded_count"]
    assert work_res["cross_profile_excluded_count"] == case["expected"]["work_cross_profile_excluded_count"]

    personal_names = [o["package_name"] for o in personal_res["observations"]]
    work_names = [o["package_name"] for o in work_res["observations"]]
    assert personal_names == case["expected"]["personal_packages"]
    assert work_names == case["expected"]["work_packages"]
    assert "com.example.personal.hidden" not in personal_names
    assert "com.example.personal.hidden" not in work_names

    # Identical package_name across both profiles must produce distinct observations.
    for shared_pkg in ("com.example.collab.suite", "com.example.browser.mobile"):
        p_obs = next(o for o in personal_res["observations"] if o["package_name"] == shared_pkg)
        w_obs = next(o for o in work_res["observations"] if o["package_name"] == shared_pkg)
        assert p_obs["observation_id"] != w_obs["observation_id"]
        assert p_obs["source_record_id"] != w_obs["source_record_id"]
        assert p_obs["scope_key"] != w_obs["scope_key"]
        assert p_obs["profile_scope"] == "personal" and p_obs["profile_id"] == 0
        assert w_obs["profile_scope"] == "work" and w_obs["profile_id"] == 10
        assert p_obs["enrollment_uuid"] != w_obs["enrollment_uuid"]
        assert p_obs["raw_sha256"] != w_obs["raw_sha256"]

    # Duplicate display name (app_label='Synthetic Notes') across distinct packages never merges.
    notes_obs = [
        o
        for o in store.query_observations(tenant_id=IDENTITIES["tenant_id"])
        if o["app_label"] == "Synthetic Notes"
    ]
    assert len(notes_obs) == 3
    assert len({o["observation_id"] for o in notes_obs}) == 3

    # Unverified version_name is explicit and never fabricated.
    vault_obs = next(
        o
        for o in work_res["observations"]
        if o["package_name"] == case["expected"]["unverified_version_name_package"]
    )
    assert vault_obs["version_name"] is None
    assert vault_obs["version_name_state"] == "unknown"
    assert "version_name" in vault_obs["unverified_fields"]
    assert vault_obs["envelope"]["quality"]["state"] == "partial"
    assert "version_name_unknown" in vault_obs["envelope"]["quality"]["reasons"]


def test_work_profile_removal_invalidates_only_work_scope_and_preserves_personal() -> None:
    dual_case = _case("dual-profile-same-package-distinct-observations")
    rev_case = _case("work-profile-removal-invalidates-only-work-scope")
    store = wp.WorkProfileInventoryStore()
    packages = FIXTURE["synthetic_packages"]

    store.ingest_profile_inventory(_make_ctx(dual_case["personal_context"]), packages)
    store.ingest_profile_inventory(_make_ctx(dual_case["work_context"]), packages)

    rev_spec = rev_case["revocation"]
    receipt = store.revoke_work_profile(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_id=rev_spec["profile_id"],
        revoked_at=rev_spec["revoked_at"],
        reason=rev_spec["reason"],
        signal=rev_spec["signal"],
    )

    assert receipt["status"] == "revoked"
    assert receipt["profile_scope"] == "work"
    assert receipt["profile_id"] == 10
    assert receipt["invalidated_count"] == rev_case["expected"]["invalidated_work_count"]
    assert receipt["preserved_personal_count"] == rev_case["expected"]["preserved_personal_count"]
    assert receipt["historical_records_preserved"] is True
    assert receipt["zero_device_control_commands"] is True

    active_work = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_scope="work",
    )
    active_personal = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_scope="personal",
    )
    assert len(active_work) == rev_case["expected"]["active_work_after_removal"]
    assert len(active_personal) == rev_case["expected"]["active_personal_after_removal"]
    assert {o["package_name"] for o in active_personal} == {
        "com.example.collab.suite",
        "com.example.browser.mobile",
    }
    for obs in active_personal:
        assert obs["scope_status"] == "active"
        assert obs["revoked"] is False
        assert obs["valid_to"] is None
        assert obs["revoked_at"] is None

    # Historical work observations remain preserved and explicitly invalidated.
    all_history = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        include_invalidated=True,
    )
    assert len(all_history) == rev_case["expected"]["historical_total_retained"]
    work_history = [o for o in all_history if o["profile_scope"] == "work"]
    assert len(work_history) == 3
    for obs in work_history:
        assert obs["scope_status"] == "invalidated"
        assert obs["revoked"] is True
        assert obs["valid_to"] == rev_spec["revoked_at"]
        assert obs["revoked_at"] == rev_spec["revoked_at"]
        assert obs["revocation_reason"] == rev_spec["reason"]
        assert obs["revocation_signal"] == rev_spec["signal"]

    # Personal scope continues collecting cleanly after work profile removal.
    post_personal = store.ingest_profile_inventory(
        _make_ctx(
            dual_case["personal_context"],
            observed_at=rev_case["post_removal_personal_observed_at"],
            ingested_at=rev_case["post_removal_personal_ingested_at"],
        ),
        packages,
    )
    assert post_personal["status"] == "collected"
    assert post_personal["packages_collected_count"] == 2


def test_post_removal_work_collection_fails_closed_at_and_after_boundary() -> None:
    dual_case = _case("dual-profile-same-package-distinct-observations")
    rev_case = _case("work-profile-removal-invalidates-only-work-scope")
    post_case = _case("post-removal-work-collection-blocked")
    store = wp.WorkProfileInventoryStore()
    packages = FIXTURE["synthetic_packages"]

    store.ingest_profile_inventory(_make_ctx(dual_case["work_context"]), packages)
    rev_spec = rev_case["revocation"]
    store.revoke_work_profile(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_id=rev_spec["profile_id"],
        revoked_at=rev_spec["revoked_at"],
        reason=rev_spec["reason"],
        signal=rev_spec["signal"],
    )

    # Exact boundary: observed_at == revoked_at must fail closed.
    blocked_boundary = store.ingest_profile_inventory(
        _make_ctx(
            dual_case["work_context"],
            observed_at=post_case["attempt_observed_at"],
            ingested_at=post_case["attempt_ingested_at"],
        ),
        packages,
    )
    assert blocked_boundary["status"] == post_case["expected_status"]
    assert blocked_boundary["reason"] == post_case["expected_reason"]
    assert blocked_boundary["collection_performed"] is False
    assert blocked_boundary["packages_collected_count"] == 0
    assert blocked_boundary["observations"] == []

    # Reusing the revoked enrollment_uuid even with a new profile_id also fails closed.
    blocked_enrollment = store.ingest_profile_inventory(
        _make_ctx(
            dual_case["work_context"],
            profile_id=11,
            enrollment_uuid=IDENTITIES["work_enrollment_uuid"],
            observed_at="2026-12-06T12:00:00Z",
            ingested_at="2026-12-06T12:00:05Z",
        ),
        packages,
    )
    assert blocked_enrollment["status"] == "revoked"
    assert blocked_enrollment["packages_collected_count"] == 0


def test_personal_profile_cannot_be_revoked_via_work_removal() -> None:
    dual_case = _case("dual-profile-same-package-distinct-observations")
    neg_case = _case("personal-profile-cannot-be-revoked-as-work")
    store = wp.WorkProfileInventoryStore()
    store.ingest_profile_inventory(
        _make_ctx(dual_case["personal_context"]), FIXTURE["synthetic_packages"]
    )

    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        store.revoke_work_profile(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            profile_id=0,
            revoked_at="2026-12-06T11:00:00Z",
            reason="invalid_personal_removal",
        )
    assert exc_info.value.code == neg_case["expected_error_code"]
    assert len(store.query_observations(tenant_id=IDENTITIES["tenant_id"])) == 2


def test_duplicate_package_within_same_profile_fails_closed() -> None:
    dual_case = _case("dual-profile-same-package-distinct-observations")
    neg_case = _case("duplicate-package-same-profile-rejected")
    store = wp.WorkProfileInventoryStore()

    dup_packages = [
        FIXTURE["synthetic_packages"][0],
        {**FIXTURE["synthetic_packages"][0], "version_code": 40201, "version_name": "4.2.1"},
    ]
    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        store.ingest_profile_inventory(_make_ctx(dual_case["personal_context"]), dup_packages)
    assert exc_info.value.code == neg_case["expected_error_code"]
    assert store.unsupported_inputs[-1]["code"] == neg_case["expected_error_code"]
    assert store.query_observations(tenant_id=IDENTITIES["tenant_id"]) == []


def test_envelope_conforms_to_v1_schema_and_three_collections_isolate_user_data() -> None:
    dual_case = _case("dual-profile-same-package-distinct-observations")
    store = wp.WorkProfileInventoryStore()
    personal_res = store.ingest_profile_inventory(
        _make_ctx(dual_case["personal_context"]), FIXTURE["synthetic_packages"]
    )
    work_res = store.ingest_profile_inventory(
        _make_ctx(dual_case["work_context"]), FIXTURE["synthetic_packages"]
    )

    required_env_keys = set(OBS_SCHEMA["required"])
    for obs in personal_res["observations"]:
        assert set(obs["omitted_restricted_fields"]) == {"build_serial", "imei", "mac_address"}
    for obs in work_res["observations"]:
        env = obs["envelope"]
        assert required_env_keys <= set(env)
        assert set(env) <= set(OBS_SCHEMA["properties"])
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(env[uuid_field]), uuid_field
        assert env["schema_version"] == "1.0.0"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert obs["collection"] == "user_data"
        assert obs["raw_sha256"].startswith("sha256:")
        assert set(obs["omitted_restricted_fields"]) == {"imei", "mac_address"}

    hw = work_res["hardware_catalog_projection"]
    sw = work_res["software_catalog_projection"]
    assert hw["collection"] == "hardware_catalog"
    assert sw["collection"] == "software_catalog"
    assert wp.catalog_projection_leaks(hw) == []
    assert wp.catalog_projection_leaks(sw) == []

    serialized_catalogs = json.dumps({"hw": hw, "sw": sw})
    for forbidden in (
        IDENTITIES["tenant_id"],
        IDENTITIES["device_id"],
        IDENTITIES["work_enrollment_uuid"],
        "profile_id",
        "profile_scope",
        "observation_id",
        "source_record_id",
    ):
        assert forbidden not in serialized_catalogs, forbidden

    # Catalog projection must fail closed if a user_data-only field is injected.
    poisoned_hw = copy.deepcopy(hw)
    poisoned_hw["build"]["build_serial"] = "EXAMPLE-SERIAL-LEAK"
    assert wp.catalog_projection_leaks(poisoned_hw) == ["build.build_serial"]

    poisoned_obs = copy.deepcopy(work_res["observations"])
    poisoned_obs[0]["envelope"]["normalized_value"]["app_label"] = "Synthetic"
    # Verify catalog_projection itself rejects leaked keys if nested inside normalized_value.
    poisoned_obs[0]["envelope"]["normalized_value"]["version_name"] = {
        "profile_id": 10
    }
    with pytest.raises(wp.WorkProfileBoundaryError, match="catalog_boundary_leak"):
        wp.catalog_projection(poisoned_obs, build_info=FIXTURE["build_info"])

    assert policy.catalog_admission("build.MODEL") == "catalog_safe"
    assert policy.catalog_admission("package_name") == "catalog_safe"
    assert policy.catalog_admission("record.profile_id") == "user_data_only"
    assert policy.catalog_admission("record.unrecognized_field") == "user_data_only"


def test_cross_tenant_and_multi_device_isolation() -> None:
    dual_case = _case("dual-profile-same-package-distinct-observations")
    rev_case = _case("work-profile-removal-invalidates-only-work-scope")
    iso_case = _case("cross-tenant-and-other-device-isolation")
    store = wp.WorkProfileInventoryStore()
    packages = FIXTURE["synthetic_packages"]

    store.ingest_profile_inventory(_make_ctx(dual_case["work_context"]), packages)
    store.ingest_profile_inventory(
        _make_ctx(
            dual_case["work_context"],
            device_id=IDENTITIES["other_device_id"],
            enrollment_uuid=IDENTITIES["other_device_work_enrollment_uuid"],
        ),
        packages,
    )

    # Foreign tenant sees zero records.
    foreign = store.query_observations(
        tenant_id=IDENTITIES["other_tenant_id"], include_invalidated=True
    )
    assert len(foreign) == iso_case["expected_foreign_tenant_count"]

    # Revoking device A work profile leaves device B work profile active.
    rev_spec = rev_case["revocation"]
    store.revoke_work_profile(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_id=rev_spec["profile_id"],
        revoked_at=rev_spec["revoked_at"],
        reason=rev_spec["reason"],
    )
    assert (
        store.query_observations(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            profile_scope="work",
        )
        == []
    )
    device_b_work = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["other_device_id"],
        profile_scope="work",
    )
    assert len(device_b_work) == 3
    assert all(o["scope_status"] == "active" for o in device_b_work)


def test_negative_controls_scope_passive_timestamps_and_validation() -> None:
    dual_case = _case("dual-profile-same-package-distinct-observations")
    work_spec = dual_case["work_context"]
    personal_spec = dual_case["personal_context"]

    # Work profile cannot have unmanaged enrollment or profile_id=0.
    with pytest.raises(wp.WorkProfileContractError) as exc_enroll:
        _make_ctx(work_spec, enrollment="none")
    assert exc_enroll.value.code == _case("work-scope-unmanaged-enrollment-rejected")["expected_error_code"]

    with pytest.raises(wp.WorkProfileContractError) as exc_work_id:
        _make_ctx(work_spec, profile_id=0)
    assert exc_work_id.value.code == "invalid_work_profile_id"

    # Personal profile cannot have profile_id != 0.
    with pytest.raises(wp.WorkProfileContractError) as exc_pers_id:
        _make_ctx(personal_spec, profile_id=10)
    assert exc_pers_id.value.code == "invalid_personal_profile_id"

    # Passive Phase 1 violations: compute opt-in or control/wipe actions fail closed.
    with pytest.raises(wp.WorkProfileBoundaryError) as exc_compute:
        _make_ctx(work_spec, compute_opt_in_granted=True)
    assert exc_compute.value.code == "passive_phase1_violation"

    for action in _case("passive-phase1-control-or-compute-rejected")["forbidden_actions"]:
        with pytest.raises(wp.WorkProfileBoundaryError) as exc_act:
            _make_ctx(work_spec, requested_actions=(action,))
        assert exc_act.value.code == "passive_phase1_violation"

    # Timestamp ordering and non-UTC fail closed.
    with pytest.raises(wp.WorkProfileContractError) as exc_order:
        _make_ctx(
            work_spec,
            observed_at="2026-12-06T12:00:00Z",
            ingested_at="2026-12-06T11:59:59Z",
        )
    assert exc_order.value.code == "invalid_timestamp_order"

    with pytest.raises(wp.WorkProfileContractError) as exc_tz:
        _make_ctx(work_spec, observed_at="2026-12-06T12:00:00+02:00")
    assert exc_tz.value.code == "invalid_timestamp"

    # Invalid revocation signal fails closed.
    store = wp.WorkProfileInventoryStore()
    with pytest.raises(wp.WorkProfileContractError) as exc_sig:
        store.revoke_work_profile(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            profile_id=10,
            revoked_at="2026-12-06T11:00:00Z",
            reason="bad_signal",
            signal="WIPE_WORK_PROFILE_NOW",
        )
    assert exc_sig.value.code == "unsupported_revocation_signal"

    # Invalid package record fields fail closed.
    for bad_pkg in (
        {"package_name": "bad", "profile_id": 0, "profile_scope": "personal", "version_code": 1},
        {"package_name": "com.example.ok", "profile_id": 0, "profile_scope": "personal", "version_code": True},
        {"package_name": "com.example.ok", "profile_id": 0, "profile_scope": "personal", "version_code": 1, "version_name": "   "},
        {"package_name": "com.example.ok", "profile_id": 0, "profile_scope": "work", "version_code": 1},
    ):
        with pytest.raises(wp.WorkProfileContractError):
            wp.package_from_dict(bad_pkg)

    # Invalid fixture fails closed.
    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["synthetic"] = False
    with pytest.raises(wp.WorkProfileContractError, match="non_synthetic_fixture"):
        wp.validate_fixture(bad_fixture)

    dup_fixture = copy.deepcopy(FIXTURE)
    dup_fixture["cases"][1]["id"] = dup_fixture["cases"][0]["id"]
    with pytest.raises(wp.WorkProfileContractError, match="duplicate_case_id"):
        wp.validate_fixture(dup_fixture)
