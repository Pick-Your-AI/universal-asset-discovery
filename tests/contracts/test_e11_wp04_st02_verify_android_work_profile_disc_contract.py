"""Offline contract verification suite for UAD-E11-WP04-T01-ST02 (#794).

Verifies the Android work-profile discovery and scope-bounded revocation
contract (``docs/architecture/contracts/e11-04-android-work-profile.md``) and
parent collector implementation (``collectors/android/work-profile/``, #775)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e11/android/work-profile/`` (#793) and the parent fixture
bundle ``collectors/android/work-profile/e11_wp04_fixtures.json``.

Package-specific invariant:
    Same package name under personal and managed contexts produces distinct
    observations; profile removal invalidates only work scope.

Enforces:
    - All ST01 positive cases, negative controls, expected outputs, and schema
      envelopes against the real collector module.
    - Explicit separation of ``unknown`` (unverified/unobservable, e.g.
      ``cross_profile_visibility="unknown"``, ``version_name_state="unknown"``,
      ``unknown_capability``) from ``denied``/``restricted`` dispositions
      (``permission_denied``, ``os_permission_limited``,
      ``play_policy_requires_management``) with zero fabrication.
    - Zero device-control commands at runtime and via static AST audit.
    - Explicit reporting of unexercised live-device, IPC, and DB capabilities.

Python 3.12+ standard library only (plus pytest); 100% offline; synthetic only.
"""
from __future__ import annotations

import ast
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
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

COLLECTOR_DIR = ROOT / "collectors" / "android" / "work-profile"
POLICY_PATH = COLLECTOR_DIR / "e11_wp04_work_profile_policy.py"
COLLECTOR_PATH = COLLECTOR_DIR / "e11_wp04_work_profile.py"
PARENT_FIXTURE_PATH = COLLECTOR_DIR / "e11_wp04_fixtures.json"
CAPABILITY_REGISTRY_PATH = (
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "android" / "work-profile"
CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = ST01_FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-04-android-work-profile.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

POLICY_MODULE_KEY = "uad_e11_wp04_st02_work_profile_policy"
COLLECTOR_MODULE_KEY = "uad_e11_wp04_st02_work_profile"
REGISTRY_MODULE_KEY = "uad_e11_wp04_st02_capability_registry"

INVARIANT_STATEMENT = (
    "Same package name under personal and managed contexts produces distinct "
    "observations; profile removal invalidates only work scope."
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

DENIED_REASON_CODES = frozenset(
    {
        "permission_denied",
        "os_permission_limited",
        "play_policy_requires_management",
    }
)

# Explicit record of capabilities intentionally not exercised offline.
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-android-managed-profile-broadcasts",
        "capability": (
            "Live Android 15 (API 35) ACTION_MANAGED_PROFILE_REMOVED and "
            "ACTION_PROFILE_REMOVED system broadcasts"
        ),
        "reason": (
            "Offline verification feeds synthetic revocation signals directly to "
            "WorkProfileInventoryStore.revoke_work_profile(); no Android device or "
            "emulator broadcast receiver is attached."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-android-user-manager-and-cross-profile-ipc",
        "capability": (
            "Live UserManager, UserHandle, DevicePolicyManager, and CrossProfileApps "
            "binder IPC across personal and work profiles"
        ),
        "reason": (
            "Profile scope and cross-profile isolation are verified via synthetic "
            "ProfileScopeContext and InstalledPackageRecord fixtures rather than "
            "live Android framework binder calls."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-package-manager-queries-and-play-policy",
        "capability": (
            "Live PackageManager <queries> manifest filtering and Google Play "
            "QUERY_ALL_PACKAGES policy enforcement"
        ),
        "reason": (
            "Visibility filtering and Play policy dispositions are exercised via "
            "capability_registry and synthetic package lists offline."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-postgres-three-collections-persistence",
        "capability": (
            "Live PostgreSQL user_data, hardware_catalog, and software_catalog "
            "schema writes, retention, and row-level tenant isolation"
        ),
        "reason": (
            "Three-collection isolation and catalog projection guards are verified "
            "using WorkProfileInventoryStore and catalog_projection() in memory "
            "with zero database I/O."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-android-platform-matrix-hardware-replay",
        "capability": "Physical/approved Android 15 hardware replay updating platform-matrix.yaml",
        "reason": (
            "project/platform-matrix.yaml keeps Android as not-yet-verified "
            "(evidence: null) until live hardware evidence is collected."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
)


def _load_module(name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(POLICY_MODULE_KEY, POLICY_PATH)
wp = _load_module(COLLECTOR_MODULE_KEY, COLLECTOR_PATH)
capability_registry = _load_module(REGISTRY_MODULE_KEY, CAPABILITY_REGISTRY_PATH)

POLICY_SRC: str = POLICY_PATH.read_text(encoding="utf-8")
COLLECTOR_SRC: str = COLLECTOR_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)

CASES_RAW: str = CASES_PATH.read_text(encoding="utf-8")
EXPECTED_RAW: str = EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8")
NEG_RAW: str = NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_RAW: str = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")

CASES_DOC: dict[str, Any] = wp.load_fixture(CASES_PATH)
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_RAW)
NEG_DOC: dict[str, Any] = json.loads(NEG_RAW)
PARENT_FIXTURE: dict[str, Any] = wp.load_fixture(PARENT_FIXTURE_PATH)

IDENTITIES: dict[str, Any] = CASES_DOC["identities"]
PARENT_IDENTITIES: dict[str, Any] = PARENT_FIXTURE["identities"]


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee all verification runs offline with zero external commands."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: socket connect forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: urllib urlopen forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess.run forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess.Popen forbidden"),
        ),
        unittest.mock.patch.object(
            os,
            "system",
            side_effect=AssertionError("offline contract suite: os.system forbidden"),
        ),
    ):
        yield


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _st01_case(case_id: str) -> dict[str, Any]:
    return next(c for c in CASES_DOC["cases"] if c["id"] == case_id)


def _parent_case(case_id: str) -> dict[str, Any]:
    return next(c for c in PARENT_FIXTURE["cases"] if c["id"] == case_id)


def _make_ctx(
    spec: dict[str, Any],
    *,
    identities: dict[str, Any] = IDENTITIES,
    build_info: dict[str, Any] | None = None,
    **overrides: Any,
) -> Any:
    scope = overrides.get("profile_scope", spec["profile_scope"])
    profile_id = overrides.get("profile_id", spec["profile_id"])
    if scope == "personal":
        default_enroll_uuid = identities["personal_enrollment_uuid"]
    elif profile_id == 12 and "secondary_work_enrollment_uuid" in identities:
        default_enroll_uuid = identities["secondary_work_enrollment_uuid"]
    else:
        default_enroll_uuid = identities["work_enrollment_uuid"]

    payload = {
        "tenant_id": identities["tenant_id"],
        "device_id": identities["device_id"],
        "enrollment_uuid": default_enroll_uuid,
        "source_id": identities["source_id"],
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
        "build_info": CASES_DOC["build_info"] if build_info is None else build_info,
    }
    payload.update(overrides)
    return wp.context_from_dict(payload)


def _apply_fixture_mutation(
    document: dict[str, Any], mutation: dict[str, Any]
) -> dict[str, Any]:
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


def _assert_v1_envelope(obs: dict[str, Any]) -> None:
    required_env_keys = set(OBS_SCHEMA["required"])
    env = obs["envelope"]
    assert required_env_keys <= set(env)
    assert set(env) <= set(OBS_SCHEMA["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(env[uuid_field]), uuid_field
    assert env["schema_version"] == "1.0.0"
    assert env["observed_at"] <= env["ingested_at"]
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["quality"]["state"] in ("observed", "partial", "unknown", "conflicting")
    assert obs["collection"] == "user_data"
    assert obs["raw_sha256"].startswith("sha256:")


def build_contract_verification_report() -> dict[str, Any]:
    """Return a deterministic offline verification report for UAD-E11-WP04-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP04-T01-ST02",
        "issue": 794,
        "parent_work_item": "UAD-E11-WP04-T01",
        "parent_issue": 775,
        "sibling_fixture_work_item": "UAD-E11-WP04-T01-ST01",
        "sibling_fixture_issue": 793,
        "contract": "uad.e11.android.work_profile",
        "contract_version": CASES_DOC["contract_version"],
        "pinned_platform": dict(policy.PINNED_PLATFORM),
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "st01_cases": len(CASES_DOC["cases"]),
            "st01_expected_case_outputs": len(EXPECTED_DOC["expected_by_case_id"]),
            "st01_invalid_contexts": len(NEG_DOC["invalid_contexts"]),
            "st01_invalid_packages": len(NEG_DOC["invalid_packages"]),
            "st01_invalid_revocations": len(NEG_DOC["invalid_revocations"]),
            "st01_invalid_fixtures": len(NEG_DOC["invalid_fixtures"]),
            "st01_visibility_denied_controls": len(
                NEG_DOC["visibility_and_permission_denied_controls"]
            ),
            "parent_fixture_cases": len(PARENT_FIXTURE["cases"]),
            "revocation_signals": len(policy.ALLOWED_REVOCATION_SIGNALS),
            "forbidden_control_actions": len(policy.FORBIDDEN_CONTROL_ACTIONS),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module registration, doc alignment & repository hygiene ---------------


def test_modules_loaded_under_per_wp_sys_modules_keys() -> None:
    assert POLICY_MODULE_KEY in sys.modules
    assert COLLECTOR_MODULE_KEY in sys.modules
    assert REGISTRY_MODULE_KEY in sys.modules
    assert sys.modules[POLICY_MODULE_KEY] is policy
    assert sys.modules[COLLECTOR_MODULE_KEY] is wp
    assert sys.modules[REGISTRY_MODULE_KEY] is capability_registry
    assert policy.__file__ == str(POLICY_PATH)
    assert wp.__file__ == str(COLLECTOR_PATH)
    assert capability_registry.__file__ == str(CAPABILITY_REGISTRY_PATH)


def test_repo_layout_contract_doc_and_fixture_hygiene() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert "UAD-E11-WP04-T01" in CONTRACT_DOC
    assert "#775" in CONTRACT_DOC
    assert "Android 15 (API level 35)" in CONTRACT_DOC
    assert policy.PINNED_PLATFORM == {"platform_version": "Android 15", "api_level": 35}
    for url in policy.REFERENCE_URLS.values():
        assert url in CONTRACT_DOC, url
    assert _block(CONTRACT_DOC, "SCOPE POLICY TABLE") == policy.render_scope_policy_table()
    assert _block(CONTRACT_DOC, "CASE TABLE") == wp.render_case_table(PARENT_FIXTURE)

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC

    android_entry = next(
        p for p in PLATFORM_MATRIX["platforms"] if p["platform"] == "Android"
    )
    assert android_entry["status"] == "not-yet-verified"
    assert android_entry["evidence"] is None

    for doc in (CASES_DOC, EXPECTED_DOC, NEG_DOC):
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["issue"] == 793
        assert doc["work_item"] == "UAD-E11-WP04-T01-ST01"

    for raw in (CASES_RAW, EXPECTED_RAW, NEG_RAW, PARENT_FIXTURE_RAW, CONTRACT_DOC):
        assert not LOCAL_HOME_PATH_RE.search(raw)
        assert "BEGIN PRIVATE KEY" not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)


# --- 2. Package-specific invariants & ST01 positive fixture verification ------


def test_st01_dual_profile_distinct_observations_and_expected_outputs() -> None:
    case = _st01_case("dual-profile-personal-and-work-records")
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
    store = wp.WorkProfileInventoryStore()
    packages = CASES_DOC["synthetic_packages"]

    personal_res = store.ingest_profile_inventory(
        _make_ctx(case["personal_context"]), packages
    )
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

    # Invariant: identical package_name (even identical version_code/name/label)
    # under personal (0) and work (10) produces two distinct user_data observations.
    for shared_pkg in expected["shared_packages"]:
        p_obs = next(
            o for o in personal_res["observations"] if o["package_name"] == shared_pkg
        )
        w_obs = next(
            o for o in work_res["observations"] if o["package_name"] == shared_pkg
        )
        assert p_obs["observation_id"] != w_obs["observation_id"]
        assert p_obs["source_record_id"] != w_obs["source_record_id"]
        assert p_obs["scope_key"] != w_obs["scope_key"]
        assert p_obs["enrollment_uuid"] != w_obs["enrollment_uuid"]
        assert p_obs["raw_sha256"] != w_obs["raw_sha256"]
        assert p_obs["profile_scope"] == "personal" and p_obs["profile_id"] == 0
        assert w_obs["profile_scope"] == "work" and w_obs["profile_id"] == 10

    # Display-name (app_label) collisions across distinct packages never merge.
    label = case["expected"]["duplicate_display_name_label"]
    notes_obs = [
        o
        for o in store.query_observations(tenant_id=IDENTITIES["tenant_id"])
        if o["app_label"] == label
    ]
    assert len(notes_obs) == case["expected"]["duplicate_display_name_count"]
    assert len({o["observation_id"] for o in notes_obs}) == len(notes_obs)

    for obs in (*personal_res["observations"], *work_res["observations"]):
        _assert_v1_envelope(obs)

    # Three-collection projections match expected catalog-safe outputs.
    assert (
        work_res["hardware_catalog_projection"]
        == expected["hardware_catalog_projection"]
    )
    sw_proj = work_res["software_catalog_projection"]
    assert (
        sw_proj["collection"]
        == expected["work_software_catalog_projection"]["collection"]
    )
    assert (
        sw_proj["ecosystem"]
        == expected["work_software_catalog_projection"]["ecosystem"]
    )
    stripped_pkgs = [
        {k: v for k, v in pkg.items() if k != "raw_sha256"} for pkg in sw_proj["packages"]
    ]
    assert stripped_pkgs == expected["work_software_catalog_projection"]["packages"]


def test_st01_secondary_work_profile_visibility_limited_by_play_policy() -> None:
    case = _st01_case("work-profile-play-policy-visibility-limited")
    store = wp.WorkProfileInventoryStore()
    res = store.ingest_profile_inventory(
        _make_ctx(case["work_context"]), CASES_DOC["synthetic_packages"]
    )

    exp = case["expected"]
    assert [o["package_name"] for o in res["observations"]] == exp["work_packages"]
    assert res["visibility_limited"] is exp["visibility_limited"] is True
    assert res["visibility_mode"] == exp["visibility_mode"] == "visibility-limited"
    assert res["visibility_reason"] == exp["visibility_reason"] == "play_policy_requires_management"
    assert res["cross_profile_visibility"] == exp["cross_profile_visibility"] == "unknown"
    assert res["cross_profile_excluded_count"] == exp["cross_profile_excluded_count"]


def test_st01_work_profile_removal_invalidates_only_work_scope_and_isolates() -> None:
    dual_case = _st01_case("dual-profile-personal-and-work-records")
    sec_case = _st01_case("work-profile-play-policy-visibility-limited")
    rev_case = _st01_case("removed-work-profile-invalidates-only-work-scope")
    iso_case = _st01_case("multi-profile-and-multi-device-removal-isolation")
    post_case = _st01_case("post-removal-work-collection-blocked-at-boundary")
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

    assert [o["package_name"] for o in active_work_10] == expected_rev[
        "post_removal_active_work_packages"
    ]
    assert [o["package_name"] for o in active_personal] == expected_rev[
        "post_removal_active_personal_packages"
    ]
    assert len(active_work_10) == iso_case["expected"]["device_a_profile_10_active_after_removal"]
    assert len(active_work_12) == iso_case["expected"]["device_a_profile_12_active_after_removal"]
    assert len(other_device_work) == iso_case["expected"]["device_b_profile_10_active_after_removal"]
    assert len(foreign_tenant) == iso_case["expected"]["foreign_tenant_count"]

    # Personal observations—including shared package names—stay active and unrevoked.
    for obs in active_personal:
        assert obs["scope_status"] == "active"
        assert obs["revoked"] is False
        assert obs["valid_to"] is None
        assert obs["revoked_at"] is None
        assert obs["revocation_reason"] is None

    # Invalidated work observations remain in historical store with lineage intact.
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
        assert obs["raw_sha256"].startswith("sha256:")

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

    # Collection targeting removed work profile_id or revoked enrollment_uuid fails closed.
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


@pytest.mark.parametrize(
    "signal",
    sorted(policy.ALLOWED_REVOCATION_SIGNALS),
)
def test_all_allowed_revocation_signals_invalidate_only_work_scope(signal: str) -> None:
    dual_case = _st01_case("dual-profile-personal-and-work-records")
    store = wp.WorkProfileInventoryStore()
    packages = CASES_DOC["synthetic_packages"]

    store.ingest_profile_inventory(_make_ctx(dual_case["personal_context"]), packages)
    store.ingest_profile_inventory(_make_ctx(dual_case["work_context"]), packages)

    receipt = store.revoke_work_profile(
        tenant_id=IDENTITIES["tenant_id"],
        device_id=IDENTITIES["device_id"],
        profile_id=10,
        revoked_at="2026-12-07T10:00:00Z",
        reason=f"revoked_via_{signal.lower()}",
        signal=signal,
    )
    assert receipt["status"] == "revoked"
    assert receipt["signal"] == signal
    assert receipt["invalidated_count"] == 3
    assert receipt["preserved_personal_count"] == 3
    assert receipt["zero_device_control_commands"] is True
    assert (
        store.query_observations(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            profile_scope="work",
        )
        == []
    )
    assert (
        len(
            store.query_observations(
                tenant_id=IDENTITIES["tenant_id"],
                device_id=IDENTITIES["device_id"],
                profile_scope="personal",
            )
        )
        == 3
    )


def test_parent_fixture_bundle_replays_cleanly_against_collector() -> None:
    dual = _parent_case("dual-profile-same-package-distinct-observations")
    rev = _parent_case("work-profile-removal-invalidates-only-work-scope")
    store = wp.WorkProfileInventoryStore()
    packages = PARENT_FIXTURE["synthetic_packages"]

    p_res = store.ingest_profile_inventory(
        _make_ctx(
            dual["personal_context"],
            identities=PARENT_IDENTITIES,
            build_info=PARENT_FIXTURE["build_info"],
        ),
        packages,
    )
    w_res = store.ingest_profile_inventory(
        _make_ctx(
            dual["work_context"],
            identities=PARENT_IDENTITIES,
            build_info=PARENT_FIXTURE["build_info"],
        ),
        packages,
    )
    assert [o["package_name"] for o in p_res["observations"]] == dual["expected"]["personal_packages"]
    assert [o["package_name"] for o in w_res["observations"]] == dual["expected"]["work_packages"]

    receipt = store.revoke_work_profile(
        tenant_id=PARENT_IDENTITIES["tenant_id"],
        device_id=PARENT_IDENTITIES["device_id"],
        profile_id=rev["revocation"]["profile_id"],
        revoked_at=rev["revocation"]["revoked_at"],
        reason=rev["revocation"]["reason"],
        signal=rev["revocation"]["signal"],
    )
    assert receipt["invalidated_count"] == rev["expected"]["invalidated_work_count"]
    assert receipt["preserved_personal_count"] == rev["expected"]["preserved_personal_count"]


# --- 3. ST01 negative controls & fail-closed validation ---------------------


def test_st01_duplicate_package_and_personal_revocation_fail_closed() -> None:
    dual_case = _st01_case("dual-profile-personal-and-work-records")
    dup_case = _st01_case("duplicate-package-same-profile-rejected")
    pers_rev_case = _st01_case("personal-profile-cannot-be-revoked-as-work")
    passive_case = _st01_case("passive-phase1-and-scope-violations-rejected")

    store = wp.WorkProfileInventoryStore()
    dup_packages = [
        CASES_DOC["synthetic_packages"][0],
        {**CASES_DOC["synthetic_packages"][0], "version_code": 50101, "version_name": "5.1.1"},
    ]
    with pytest.raises(wp.WorkProfileContractError) as dup_exc:
        store.ingest_profile_inventory(
            _make_ctx(dual_case["personal_context"]), dup_packages
        )
    assert dup_exc.value.code == dup_case["expected_error_code"]
    assert store.query_observations(tenant_id=IDENTITIES["tenant_id"]) == []

    store.ingest_profile_inventory(
        _make_ctx(dual_case["personal_context"]), CASES_DOC["synthetic_packages"]
    )
    with pytest.raises(wp.WorkProfileContractError) as rev_exc:
        store.revoke_work_profile(
            tenant_id=IDENTITIES["tenant_id"],
            device_id=IDENTITIES["device_id"],
            profile_id=0,
            revoked_at="2026-12-07T10:00:00Z",
            reason="attempt_personal_revoke",
        )
    assert rev_exc.value.code == pers_rev_case["expected_error_code"]
    assert len(store.query_observations(tenant_id=IDENTITIES["tenant_id"])) == 3

    codes = passive_case["expected_error_codes"]
    with pytest.raises(wp.WorkProfileBoundaryError) as e_opt:
        _make_ctx(dual_case["work_context"], compute_opt_in_granted=True)
    assert e_opt.value.code == codes["compute_opt_in"]

    with pytest.raises(wp.WorkProfileBoundaryError) as e_act:
        _make_ctx(dual_case["work_context"], requested_actions=("wipe_managed_profile",))
    assert e_act.value.code == codes["forbidden_action"]

    with pytest.raises(wp.WorkProfileContractError) as e_unmanaged:
        _make_ctx(dual_case["work_context"], enrollment="none")
    assert e_unmanaged.value.code == codes["work_unmanaged"]

    with pytest.raises(wp.WorkProfileContractError) as e_w0:
        _make_ctx(dual_case["work_context"], profile_id=0)
    assert e_w0.value.code == codes["work_profile_zero"]

    with pytest.raises(wp.WorkProfileContractError) as e_p10:
        _make_ctx(dual_case["personal_context"], profile_id=10)
    assert e_p10.value.code == codes["personal_nonzero"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["invalid_contexts"],
    ids=[c["id"] for c in NEG_DOC["invalid_contexts"]],
)
def test_st01_negative_controls_invalid_contexts(control: dict[str, Any]) -> None:
    dual_case = _st01_case("dual-profile-personal-and-work-records")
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
def test_st01_negative_controls_invalid_packages(control: dict[str, Any]) -> None:
    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        wp.package_from_dict(control["package"])
    assert exc_info.value.code == control["expected_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["invalid_revocations"],
    ids=[c["id"] for c in NEG_DOC["invalid_revocations"]],
)
def test_st01_negative_controls_invalid_revocations(control: dict[str, Any]) -> None:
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
def test_st01_negative_controls_invalid_fixtures(control: dict[str, Any]) -> None:
    mutated = _apply_fixture_mutation(CASES_DOC, control["mutation"])
    with pytest.raises(wp.WorkProfileContractError) as exc_info:
        wp.validate_fixture(mutated)
    assert exc_info.value.code == control["expected_code"]


def test_st01_three_collection_isolation_blocks_unit_and_host_leaks() -> None:
    dual_case = _st01_case("dual-profile-personal-and-work-records")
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


# --- 4. Explicit unknown vs denied separation -------------------------------


@pytest.mark.parametrize(
    "control",
    NEG_DOC["visibility_and_permission_denied_controls"],
    ids=[c["id"] for c in NEG_DOC["visibility_and_permission_denied_controls"]],
)
def test_st01_visibility_and_permission_denied_controls_stay_explicit(
    control: dict[str, Any],
) -> None:
    res = capability_registry.resolve_capability(
        control["capability_id"],
        api_level=control["api_level"],
        target_sdk=control["target_sdk"],
        permissions=control["permissions"],
        enrollment=control["enrollment"],
    )
    assert res["status"] == control["expected_status"] == "restricted"
    assert res["evidence"]["reason_code"] == control["expected_reason_code"]
    assert res["evidence"]["reason_code"] in DENIED_REASON_CODES
    assert res["evidence"]["reason_code"] != "unknown_capability"
    assert res["inferred"] is control["expected_inferred"] is False


def test_explicit_unknown_versus_denied_separation_in_observations() -> None:
    case = _st01_case("dual-profile-personal-and-work-records")
    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
    store = wp.WorkProfileInventoryStore()

    personal_res = store.ingest_profile_inventory(
        _make_ctx(case["personal_context"]), CASES_DOC["synthetic_packages"]
    )
    work_res = store.ingest_profile_inventory(
        _make_ctx(case["work_context"]), CASES_DOC["synthetic_packages"]
    )

    # Denied/restricted visibility and restricted hardware identifiers stay distinct from unknown.
    assert personal_res["visibility_limited"] is True
    assert personal_res["visibility_reason"] == "permission_denied"
    assert personal_res["omitted_restricted_fields"] == ["build_serial", "imei", "mac_address"]
    assert work_res["omitted_restricted_fields"] == ["imei", "mac_address"]

    # Cross-profile visibility and unverified metadata stay explicitly "unknown" (never inferred).
    assert personal_res["cross_profile_visibility"] == "unknown"
    assert work_res["cross_profile_visibility"] == "unknown"
    assert personal_res["cross_profile_excluded_count"] == 4
    assert work_res["cross_profile_excluded_count"] == 5

    unv_exp = expected["unverified_observation"]
    unv_obs = next(
        o
        for o in work_res["observations"]
        if o["package_name"] == unv_exp["package_name"]
    )
    assert unv_obs["version_name"] is None
    assert unv_obs["version_name_state"] == "unknown"
    assert unv_obs["installer_package"] is None
    assert unv_obs["unverified_fields"] == unv_exp["unverified_fields"]
    assert unv_obs["envelope"]["quality"] == unv_exp["quality"]
    assert unv_obs["cross_profile_visibility"] == "unknown"

    # Unregistered capabilities remain explicit unknown_capability / unsupported.
    unknown_cap = capability_registry.resolve_capability(
        "android_cross_profile_hidden_probe",
        api_level=35,
        target_sdk=35,
        permissions=(),
        enrollment="profile_owner",
    )
    assert unknown_cap["status"] == "unsupported"
    assert unknown_cap["inferred"] is False
    assert unknown_cap["evidence"]["reason_code"] == "unknown_capability"
    assert unknown_cap["evidence"]["reason_code"] not in DENIED_REASON_CODES


# --- 5. Zero device-control commands (runtime + static AST) -----------------


def test_zero_device_control_commands_runtime_and_source_ast() -> None:
    dual_case = _st01_case("dual-profile-personal-and-work-records")
    all_forbidden_actions = sorted(
        policy.FORBIDDEN_CONTROL_ACTIONS | capability_registry.CONTROL_CAPABILITIES
    )
    for action in all_forbidden_actions:
        with pytest.raises(wp.WorkProfileBoundaryError) as exc_info:
            _make_ctx(dual_case["work_context"], requested_actions=(action,))
        assert exc_info.value.code == "passive_phase1_violation", action

    with pytest.raises(wp.WorkProfileBoundaryError) as exc_opt:
        _make_ctx(dual_case["work_context"], compute_opt_in_granted=True)
    assert exc_opt.value.code == "passive_phase1_violation"

    forbidden_modules = {"subprocess", "os", "socket", "urllib", "http", "shutil", "pty"}
    forbidden_calls = {"system", "popen", "run", "Popen", "eval", "exec", "create_connection"}
    for source in (POLICY_SRC, COLLECTOR_SRC):
        tree = ast.parse(source)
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
        assert imported.isdisjoint(forbidden_modules)
        assert called.isdisjoint(forbidden_calls)


# --- 6. Explicit unexercised-capability reporting ---------------------------


def test_unexercised_capabilities_explicitly_reported_without_inference() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP04-T01-ST02"
    assert report["issue"] == 794
    assert report["parent_work_item"] == "UAD-E11-WP04-T01"
    assert report["parent_issue"] == 775
    assert report["sibling_fixture_work_item"] == "UAD-E11-WP04-T01-ST01"
    assert report["sibling_fixture_issue"] == 793
    assert report["contract"] == "uad.e11.android.work_profile"
    assert report["pinned_platform"] == {"platform_version": "Android 15", "api_level": 35}
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_device_used"] is False
    assert report["device_runtime_proven"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True

    exercised = report["exercised"]
    assert exercised["st01_cases"] == 8
    assert exercised["st01_expected_case_outputs"] == 2
    assert exercised["st01_invalid_contexts"] == 14
    assert exercised["st01_invalid_packages"] == 5
    assert exercised["st01_invalid_revocations"] == 4
    assert exercised["st01_invalid_fixtures"] == 4
    assert exercised["st01_visibility_denied_controls"] == 3
    assert exercised["parent_fixture_cases"] == 8

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    ids = [item["id"] for item in unexercised]
    assert len(ids) == len(set(ids))
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["status"] == "unexercised_offline"
        assert item["device_runtime_proven"] is False
