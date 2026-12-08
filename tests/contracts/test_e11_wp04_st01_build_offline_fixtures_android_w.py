"""Offline contract tests for UAD-E11-WP04-T01-ST01 (#793).

Loads the synthetic Android work-profile fixture bundle under
``tests/fixtures/uad/e11/android/work-profile/`` and verifies every positive
scenario, expected output, envelope contract, three-collection isolation
boundary, visibility/permission-denied control, and negative control against
``collectors/android/work-profile/`` (UAD-E11-WP04-T01).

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
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "android" / "work-profile"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_module(name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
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
    "uad_e11_wp04_st01_policy",
    COLLECTOR_DIR / "e11_wp04_work_profile_policy.py",
)
wp = _load_module(
    "uad_e11_wp04_st01_work_profile",
    COLLECTOR_DIR / "e11_wp04_work_profile.py",
)
capability_registry = _load_module(
    "uad_e11_wp04_st01_capability_registry",
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py",
)

CASES_DOC = wp.load_fixture(CASES_PATH)
EXPECTED_DOC = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
NEG_DOC = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
IDENTITIES = CASES_DOC["identities"]


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network or subprocess execution")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(subprocess, "run", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


def _case(case_id: str) -> dict[str, Any]:
    return next(c for c in CASES_DOC["cases"] if c["id"] == case_id)


def _make_ctx(spec: dict[str, Any], **overrides: Any) -> Any:
    scope = overrides.get("profile_scope", spec["profile_scope"])
    profile_id = overrides.get("profile_id", spec["profile_id"])
    if scope == "personal":
        default_enroll_uuid = IDENTITIES["personal_enrollment_uuid"]
    elif profile_id == 12:
        default_enroll_uuid = IDENTITIES["secondary_work_enrollment_uuid"]
    else:
        default_enroll_uuid = IDENTITIES["work_enrollment_uuid"]

    payload = {
        "tenant_id": IDENTITIES["tenant_id"],
        "device_id": IDENTITIES["device_id"],
        "enrollment_uuid": default_enroll_uuid,
        "source_id": IDENTITIES["source_id"],
        "profile_scope": spec["profile_scope"],
        "profile_id": spec["profile_id"],
        "enrollment": spec["enrollment"],
        "api_level": spec["api_level"],
        "target_sdk": spec["target_sdk"],
        "observed_at": spec["observed_at"],
        "ingested_at": spec["ingested_at"],
        "granted_permissions": spec.get("granted_permissions", ()),
        "declared_queries_packages": spec.get("declared_queries_packages", ()),
        "declared_queries_intents": spec.get("declared_queries_intents", ()),
        "build_info": CASES_DOC["build_info"],
    }
    payload.update(overrides)
    return wp.context_from_dict(payload)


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


def test_fixture_bundle_hygiene_synthetic_markers_and_repo_layout() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for doc in (CASES_DOC, EXPECTED_DOC, NEG_DOC):
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["issue"] == 793
        assert doc["work_item"] == "UAD-E11-WP04-T01-ST01"

    assert CASES_DOC["pinned_platform"] == policy.PINNED_PLATFORM
    assert IDENTITIES["synthetic_host"].endswith(".example.invalid")
    assert IDENTITIES["synthetic_mdm_host"].endswith(".example.invalid")
    placeholders = IDENTITIES["synthetic_restricted_placeholders"]
    assert placeholders["build_serial"].startswith("EXAMPLE-")
    assert placeholders["imei"].startswith("SYNTH-")
    assert placeholders["mac_address"].startswith("02:00:00:")

    for path in (CASES_PATH, EXPECTED_OUTPUT_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(raw), f"local home path in {path}"
        assert "BEGIN PRIVATE KEY" not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)


def test_dual_profile_personal_and_work_records_match_expected_output() -> None:
    case = _case("dual-profile-personal-and-work-records")
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
    store = wp.WorkProfileInventoryStore()
    packages = CASES_DOC["synthetic_packages"]

    personal_res = store.ingest_profile_inventory(_make_ctx(case["personal_context"]), packages)
    work_res = store.ingest_profile_inventory(_make_ctx(case["work_context"]), packages)

    for key, exp_val in expected["personal_result"].items():
        if key == "package_names":
            assert [o["package_name"] for o in personal_res["observations"]] == exp_val
        elif key == "excluded_undeclared_packages":
            observed_names = {o["package_name"] for o in personal_res["observations"]}
            for pkg in exp_val:
                assert pkg not in observed_names
        else:
            assert personal_res[key] == exp_val, key

    for key, exp_val in expected["work_result"].items():
        if key == "package_names":
            assert [o["package_name"] for o in work_res["observations"]] == exp_val
        else:
            assert work_res[key] == exp_val, key

    # Same package_name under personal and work produces distinct user_data observations.
    for shared_pkg in expected["shared_packages"]:
        p_obs = next(o for o in personal_res["observations"] if o["package_name"] == shared_pkg)
        w_obs = next(o for o in work_res["observations"] if o["package_name"] == shared_pkg)
        assert p_obs["observation_id"] != w_obs["observation_id"]
        assert p_obs["source_record_id"] != w_obs["source_record_id"]
        assert p_obs["scope_key"] != w_obs["scope_key"]
        assert p_obs["enrollment_uuid"] != w_obs["enrollment_uuid"]
        assert p_obs["raw_sha256"] != w_obs["raw_sha256"]

    # Duplicate display name across distinct packages never merges.
    label = case["expected"]["duplicate_display_name_label"]
    notes_obs = [
        o
        for o in store.query_observations(tenant_id=IDENTITIES["tenant_id"])
        if o["app_label"] == label
    ]
    assert len(notes_obs) == case["expected"]["duplicate_display_name_count"]
    assert len({o["observation_id"] for o in notes_obs}) == case["expected"]["duplicate_display_name_count"]

    # Unverified fields stay explicit and are never fabricated.
    unv_exp = expected["unverified_observation"]
    unv_obs = next(
        o for o in work_res["observations"] if o["package_name"] == unv_exp["package_name"]
    )
    for field in ("profile_scope", "profile_id", "version_name", "version_name_state", "installer_package", "unverified_fields"):
        assert unv_obs[field] == unv_exp[field], field
    assert unv_obs["envelope"]["quality"] == unv_exp["quality"]

    # Every observation envelope conforms to schemas/observations/v1.json.
    required_env_keys = set(OBS_SCHEMA["required"])
    for obs in (*personal_res["observations"], *work_res["observations"]):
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

    assert work_res["hardware_catalog_projection"] == expected["hardware_catalog_projection"]
    sw_proj = work_res["software_catalog_projection"]
    assert sw_proj["collection"] == expected["work_software_catalog_projection"]["collection"]
    assert sw_proj["ecosystem"] == expected["work_software_catalog_projection"]["ecosystem"]
    stripped_pkgs = [
        {k: v for k, v in pkg.items() if k != "raw_sha256"} for pkg in sw_proj["packages"]
    ]
    assert stripped_pkgs == expected["work_software_catalog_projection"]["packages"]


def test_secondary_work_profile_play_policy_visibility_limited() -> None:
    case = _case("work-profile-play-policy-visibility-limited")
    store = wp.WorkProfileInventoryStore()
    res = store.ingest_profile_inventory(
        _make_ctx(case["work_context"]), CASES_DOC["synthetic_packages"]
    )

    exp = case["expected"]
    assert [o["package_name"] for o in res["observations"]] == exp["work_packages"]
    assert res["visibility_limited"] is exp["visibility_limited"]
    assert res["visibility_mode"] == exp["visibility_mode"]
    assert res["visibility_reason"] == exp["visibility_reason"]
    assert res["cross_profile_visibility"] == exp["cross_profile_visibility"]
    assert res["cross_profile_excluded_count"] == exp["cross_profile_excluded_count"]


def test_removed_work_profile_invalidates_only_work_scope_and_isolates_devices() -> None:
    dual_case = _case("dual-profile-personal-and-work-records")
    sec_case = _case("work-profile-play-policy-visibility-limited")
    rev_case = _case("removed-work-profile-invalidates-only-work-scope")
    iso_case = _case("multi-profile-and-multi-device-removal-isolation")
    post_case = _case("post-removal-work-collection-blocked-at-boundary")
    expected_rev = EXPECTED_DOC["expected_by_case_id"][rev_case["id"]]

    store = wp.WorkProfileInventoryStore()
    packages = CASES_DOC["synthetic_packages"]

    store.ingest_profile_inventory(_make_ctx(dual_case["personal_context"]), packages)
    store.ingest_profile_inventory(_make_ctx(dual_case["work_context"]), packages)
    store.ingest_profile_inventory(_make_ctx(sec_case["work_context"]), packages)
    store.ingest_profile_inventory(
        _make_ctx(
            dual_case["work_context"],
            device_id=IDENTITIES["other_device_id"],
            enrollment_uuid=IDENTITIES["other_device_work_enrollment_uuid"],
        ),
        packages,
    )

    rev_spec = rev_case["revocation"]
    receipt = store.revoke_work_profile(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_id=rev_spec["profile_id"],
        revoked_at=rev_spec["revoked_at"],
        reason=rev_spec["reason"],
        signal=rev_spec["signal"],
    )
    for key, exp_val in expected_rev["revocation_receipt"].items():
        assert receipt[key] == exp_val, key

    active_work_10 = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_scope="work",
        profile_id=10,
    )
    active_work_12 = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_scope="work",
        profile_id=12,
    )
    active_personal = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_scope="personal",
    )
    other_device_work = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["other_device_id"],
        profile_scope="work",
    )
    foreign_tenant = store.query_observations(
        tenant_id=IDENTITIES["other_tenant_id"],
        include_invalidated=True,
    )

    assert [o["package_name"] for o in active_work_10] == expected_rev["post_removal_active_work_packages"]
    assert [o["package_name"] for o in active_personal] == expected_rev["post_removal_active_personal_packages"]
    assert len(active_work_10) == iso_case["expected"]["device_a_profile_10_active_after_removal"]
    assert len(active_work_12) == iso_case["expected"]["device_a_profile_12_active_after_removal"]
    assert len(other_device_work) == iso_case["expected"]["device_b_profile_10_active_after_removal"]
    assert len(foreign_tenant) == iso_case["expected"]["foreign_tenant_count"]

    work_10_history = store.query_observations(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_scope="work",
        profile_id=10,
        include_invalidated=True,
    )
    hist_exp = expected_rev["historical_work_state"]
    assert len(work_10_history) == hist_exp["count"]
    for obs in work_10_history:
        assert obs["scope_status"] == hist_exp["scope_status"]
        assert obs["revoked"] is hist_exp["revoked"]
        assert obs["valid_to"] == hist_exp["valid_to"]
        assert obs["revoked_at"] == hist_exp["revoked_at"]
        assert obs["revocation_reason"] == hist_exp["revocation_reason"]
        assert obs["revocation_signal"] == hist_exp["revocation_signal"]

    # Personal collection continues cleanly after work profile removal.
    post_personal = store.ingest_profile_inventory(
        _make_ctx(
            dual_case["personal_context"],
            observed_at=rev_case["post_removal_personal"]["observed_at"],
            ingested_at=rev_case["post_removal_personal"]["ingested_at"],
        ),
        packages,
    )
    for key, exp_val in expected_rev["post_removal_personal_collection"].items():
        assert post_personal[key] == exp_val, key

    # Post-removal work collection fails closed at exact revoked_at boundary and after.
    for obs_at, ing_at, pid in (
        (post_case["attempt_observed_at"], post_case["attempt_ingested_at"], 10),
        (post_case["post_boundary_observed_at"], post_case["post_boundary_ingested_at"], 11),
    ):
        blocked = store.ingest_profile_inventory(
            _make_ctx(
                dual_case["work_context"],
                profile_id=pid,
                enrollment_uuid=IDENTITIES["work_enrollment_uuid"],
                observed_at=obs_at,
                ingested_at=ing_at,
            ),
            packages,
        )
        assert blocked["status"] == post_case["expected_status"]
        assert blocked["reason"] == post_case["expected_reason"]
        assert blocked["collection_performed"] is False
        assert blocked["packages_collected_count"] == 0
        assert blocked["observations"] == []


def test_duplicate_package_within_same_profile_fails_closed() -> None:
    dual_case = _case("dual-profile-personal-and-work-records")
    neg_case = _case("duplicate-package-same-profile-rejected")
    store = wp.WorkProfileInventoryStore()
    dup_packages = [
        CASES_DOC["synthetic_packages"][0],
        {**CASES_DOC["synthetic_packages"][0], "version_code": 50101, "version_name": "5.1.1"},
    ]
    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        store.ingest_profile_inventory(_make_ctx(dual_case["personal_context"]), dup_packages)
    assert exc_info.value.code == neg_case["expected_error_code"]
    assert store.query_observations(tenant_id=IDENTITIES["tenant_id"]) == []


@pytest.mark.parametrize(
    "control",
    NEG_DOC["invalid_contexts"],
    ids=[c["id"] for c in NEG_DOC["invalid_contexts"]],
)
def test_negative_control_invalid_context_fails_closed(control: dict[str, Any]) -> None:
    dual_case = _case("dual-profile-personal-and-work-records")
    base_spec = (
        dual_case["personal_context"]
        if control["base"] == "personal"
        else dual_case["work_context"]
    )
    expected_exc = getattr(wp, control["expected_error_class"])
    with pytest.raises(expected_exc) as exc_info:
        _make_ctx(base_spec, **control["override"])
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["invalid_packages"],
    ids=[c["id"] for c in NEG_DOC["invalid_packages"]],
)
def test_negative_control_invalid_package_fails_closed(control: dict[str, Any]) -> None:
    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        wp.package_from_dict(control["package"])
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["invalid_revocations"],
    ids=[c["id"] for c in NEG_DOC["invalid_revocations"]],
)
def test_negative_control_invalid_revocation_fails_closed(control: dict[str, Any]) -> None:
    store = wp.WorkProfileInventoryStore()
    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        store.revoke_work_profile(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            profile_id=control["profile_id"],
            revoked_at=control["revoked_at"],
            reason=control["reason"],
            signal=control["signal"],
        )
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["invalid_fixtures"],
    ids=[c["id"] for c in NEG_DOC["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(control: dict[str, Any]) -> None:
    mutated = _apply_fixture_mutation(CASES_DOC, control["mutation"])
    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        wp.validate_fixture(mutated)
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["visibility_and_permission_denied_controls"],
    ids=[c["id"] for c in NEG_DOC["visibility_and_permission_denied_controls"]],
)
def test_negative_control_visibility_and_denied_permissions_stay_explicit(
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


def test_negative_control_three_collection_isolation_blocks_unit_and_host_leaks() -> None:
    dual_case = _case("dual-profile-personal-and-work-records")
    iso = NEG_DOC["three_collection_isolation_controls"]
    store = wp.WorkProfileInventoryStore()
    work_res = store.ingest_profile_inventory(
        _make_ctx(
            dual_case["work_context"],
            build_info={**CASES_DOC["build_info"], **iso["poisoned_build_info_fields"]},
        ),
        CASES_DOC["synthetic_packages"],
    )

    catalog_dump = json.dumps(
        {
            "hardware_catalog": work_res["hardware_catalog_projection"],
            "software_catalog": work_res["software_catalog_projection"],
        },
        sort_keys=True,
    )
    for forbidden in iso["forbidden_tokens_in_catalogs"]:
        assert forbidden not in catalog_dump, forbidden

    for field in iso["user_data_only_fields"]:
        assert policy.catalog_admission(field) == "user_data_only", field
    for field in iso["catalog_safe_fields"]:
        assert policy.catalog_admission(field) == "catalog_safe", field

    poisoned_obs = copy.deepcopy(work_res["observations"])
    poisoned_obs[0]["envelope"]["normalized_value"]["version_name"] = {
        "build_serial": IDENTITIES["synthetic_restricted_placeholders"]["build_serial"]
    }
    with pytest.raises(wp.WorkProfileBoundaryError) as exc_info:
        wp.catalog_projection(poisoned_obs, build_info=CASES_DOC["build_info"])
    assert exc_info.value.code == "catalog_boundary_leak"
