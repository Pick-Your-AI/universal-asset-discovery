"""Offline contract tests for UAD-E15-WP09-T01-ST01 (#1125).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e15/installations/list/`` against the parent T01 modules
(``apps/dashboard/installations/list/e15_wp09_render_device_scoped_observed_installations_and_model.py``
and
``apps/dashboard/installations/list/e15_wp09_render_device_scoped_observed_installations_and_access.py``),
covering:
  - Synthetic package upgrades, reinstall-after-uninstall, and multi-source consistency
  - Limited work profile visibility limits, lower-bound counts, and profile isolation
  - Observation permission loss (prior-observed, zero-sighting, denied profile)
  - Source presence and version conflicts preserved without coercion
  - Strict removal-evidence gates and negative controls (partial visibility, permission
    loss, conflicts, and upgrades never imply removal)
  - Fail-closed access denials with zero stale content and zero private identifiers
  - URL-safe routing/query enforcement, passive-only capabilities, and WCAG 2.2 AA

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_access as access,
    e15_wp09_render_device_scoped_observed_installations_and_model as model,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "installations" / "list"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "installations" / "list" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-09-installations-list.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CASES_BY_ID = {case["id"]: case for case in CASES}
CONTROLS = CONTROLS_DATA["controls"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "InstallationsListSecurityError": access.InstallationsListSecurityError,
    "InstallationsListContractError": access.InstallationsListContractError,
    "InstallationsListModelError": model.InstallationsListModelError,
}


def _collect_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_collect_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _build_case(case: dict[str, Any], *, path: str | None = None) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), case["patch"])
    query = case.get("query", "")
    route_path = path or f"/devices/{CASES_DATA['selection_key']}/installations{query}"
    raw_scopes = case.get("scopes", ("tenant:read",))
    scopes = set(raw_scopes) if raw_scopes is not None else None
    return model.build_installations_list(
        payload,
        path=route_path,
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        scopes=scopes,
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def test_fixture_bundle_metadata_and_contract_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP09-T01-ST01" in readme_text
    assert "#1125" in readme_text
    assert "synthetic" in readme_text.lower()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.installations.list"
        assert payload["issue"] == 1125
        assert payload["work_item"] == "UAD-E15-WP09-T01-ST01"
        assert payload["parent_issue"] == 1094
        assert payload["parent_work_item"] == "UAD-E15-WP09-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert all(case.get("synthetic") is True for case in CASES)
    assert all(control.get("synthetic") is True for control in CONTROLS)
    assert len({control["id"] for control in CONTROLS}) == len(CONTROLS)

    assert {case["category"] for case in CASES} >= {
        "baseline",
        "package_upgrade",
        "limited_work_profile",
        "observation_permission_loss",
        "source_conflict",
        "removal_evidence",
        "partial_visibility",
        "catalog_lineage",
        "boundary_states",
        "access_denial",
        "route_query",
    }
    assert {control["category"] for control in CONTROLS} == {
        "route_security",
        "route_contract",
        "payload_validation",
        "fixture_validation",
        "removal_evidence_negative_control",
        "denial_privacy_invariant",
        "passive_only_invariant",
    }

    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    parent_case_ids = {case["id"] for case in parent_fixture["cases"]}
    st01_case_ids = {case["id"] for case in CASES}
    assert parent_case_ids <= st01_case_ids


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_installations_list_fixture_cases(case: dict[str, Any]) -> None:
    document = _build_case(case)
    expected = case["expected"]

    assert document["route"]["selection_key"] == CASES_DATA["selection_key"]
    assert document["route"]["url_safe"] is True
    assert document["capabilities"] == {"read_only": True, "actions": []}
    assert document["access"]["status"] == expected["access"]
    if "access_code" in expected:
        assert document["access"]["code"] == expected["access_code"]
    assert document["access"]["aria"]["aria_atomic"] is True

    content = document["content"]
    assert content["state"] == expected["content_state"]

    codes = _caveat_codes(document)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    device_1 = CASES_DATA["devices"]["device_1"]
    device_2 = CASES_DATA["devices"]["device_2"]
    serialized = json.dumps(document)
    for private_id in (tenant_a, tenant_b, device_1, device_2):
        assert private_id not in serialized, (case["id"], private_id)
    assert shell_security.find_private_keys(document["route"]) == []
    assert shell_security.find_private_keys(content) == []

    if expected["access"] == "denied":
        assert content["device"] is None
        assert content["visibility"] is None
        assert content["profiles"] == []
        assert content["installations"] == []
        assert content["summary"] is None
        assert document["access"]["aria"]["role"] == "alert"
        assert document["access"]["aria"]["aria_live"] == "assertive"
        assert len(document["headings"]) == 1
        assert document["headings"][0]["level"] == 1
        return

    assert {h["id"] for h in document["headings"]} == {
        "installations-list-heading",
        "visibility-heading",
        "profiles-heading",
        "installations-heading",
        "caveats-heading",
    }
    assert document["wcag"]["list_semantics"] is True
    assert document["wcag"]["status_text_not_color_only"] is True
    assert document["wcag"]["target_size_px"] == 44
    assert content["visibility"]["implied_full_inventory"] is False
    assert content["pagination"]["cursor_in_url"] is False

    if "visibility_status" in expected:
        assert content["visibility"]["status"] == expected["visibility_status"]
    if "partial_visibility" in expected:
        assert content["visibility"]["partial_visibility"] is expected["partial_visibility"]
    if "permission_lost" in expected:
        assert content["visibility"]["permission_lost"] is expected["permission_lost"]
    if "has_conflicts" in expected:
        assert content["visibility"]["has_conflicts"] is expected["has_conflicts"]
    if "aria_busy" in expected:
        assert document["access"]["aria"]["aria_busy"] is expected["aria_busy"]
    if "filtered_out_count" in expected:
        assert content["filtered_out_count"] == expected["filtered_out_count"]
    if "returned_count" in expected:
        assert len(content["installations"]) == expected["returned_count"]
    if "total_matching" in expected:
        assert content["pagination"]["total_matching"] == expected["total_matching"]
    if "cursor_in_url" in expected:
        assert content["pagination"]["cursor_in_url"] is expected["cursor_in_url"]

    summary = content["summary"]
    for metric in ("total", "observed", "removed", "unknown", "upgraded"):
        if metric in expected:
            assert summary is not None
            assert summary[metric] == expected[metric], (case["id"], metric)

    if "first_item" in expected:
        item = content["installations"][0]
        first = expected["first_item"]
        for key in (
            "state",
            "profile_kind",
            "partial_visibility",
            "has_source_conflict",
            "conflict_kind",
        ):
            if key in first:
                assert item[key] == first[key], (case["id"], key)
        if "removal_implied" in first:
            assert item["uncertainty"]["removal_implied"] is first["removal_implied"]
        if "uncertainty_level" in first:
            assert item["uncertainty"]["level"] == first["uncertainty_level"]
        for reason in first.get("uncertainty_reasons", []):
            assert reason in item["uncertainty"]["reasons"]
        if "upgraded" in first:
            assert item["version"]["upgraded"] is first["upgraded"]
        if "current_version" in first:
            assert item["version"]["current"] == first["current_version"]
        if "previous_versions" in first:
            assert item["version"]["previous"] == first["previous_versions"]
        if "version_conflict" in first:
            assert item["version"]["conflict"] is first["version_conflict"]
        if "version_state" in first:
            assert item["version"]["version_state"] == first["version_state"]
        if "first_observed_at" in first:
            assert item["dates"]["first_observed_at"] == first["first_observed_at"]
        if "last_observed_at" in first:
            assert item["dates"]["last_observed_at"] == first["last_observed_at"]
        if "removed_at" in first:
            assert item["dates"]["removed_at"] == first["removed_at"]
        if "catalog_status" in first:
            assert item["software"]["catalog_status"] == first["catalog_status"]
        if "catalog_id" in first:
            assert item["software"]["catalog_id"] == first["catalog_id"]
        if "match_confidence" in first:
            assert item["software"]["match_confidence"] == first["match_confidence"]


@pytest.mark.parametrize("control", CONTROLS, ids=[control["id"] for control in CONTROLS])
def test_installations_list_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_installations_path(control["path"])
        assert exc_info.value.code == control["expected_code"]

    elif category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_installations_path(control["path"])
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, access.InstallationsListSecurityError)

    elif category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        operation = control["operation"]
        if operation == "replace_payload":
            payload = copy.deepcopy(control["payload"])
        elif operation == "patch":
            payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        else:
            raise AssertionError(f"Unsupported payload_validation operation: {operation!r}")

        tenant_id = control.get("current_tenant_id", CASES_DATA["tenants"]["tenant_a"])
        with pytest.raises(expected_exc) as exc_info:
            model.build_installations_list(
                payload,
                path=f"/devices/{CASES_DATA['selection_key']}/installations",
                current_tenant_id=tenant_id,
                now=CASES_DATA["now"],
                stale_after_seconds=CASES_DATA["stale_after_seconds"],
            )
        if "expected_code" in control:
            assert exc_info.value.code == control["expected_code"]

    elif category == "fixture_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with tempfile.TemporaryDirectory() as directory:
            fixture_file = Path(directory) / "fixture.json"
            if "raw_text" in control:
                fixture_file.write_text(control["raw_text"], encoding="utf-8")
            else:
                fixture_file.write_text(
                    json.dumps(control["fixture_payload"]),
                    encoding="utf-8",
                )
            with pytest.raises(expected_exc):
                model.load_fixture(fixture_file)

    elif category == "removal_evidence_negative_control":
        for case_id in control["non_removal_case_ids"]:
            document = _build_case(CASES_BY_ID[case_id])
            content = document["content"]
            assert content["summary"]["removed"] == 0, case_id
            for item in content["installations"]:
                assert item["state"] != "removed", (case_id, item["software"]["name"])
                assert item["uncertainty"]["removal_implied"] is False, case_id
                assert item["dates"]["removed_at"] is None, case_id

    elif category == "denial_privacy_invariant":
        for case_id in control["denied_case_ids"]:
            document = _build_case(CASES_BY_ID[case_id])
            assert document["access"]["status"] == "denied"
            assert document["content"]["state"] == "denied"
            assert document["content"]["device"] is None
            assert document["content"]["visibility"] is None
            assert document["content"]["profiles"] == []
            assert document["content"]["installations"] == []
            assert document["content"]["summary"] is None
            assert document["access"]["aria"]["role"] == "alert"
            assert document["access"]["aria"]["aria_live"] == "assertive"
            serialized = json.dumps(document)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)

    elif category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            document = _build_case(case)
            assert document["capabilities"] == {"read_only": True, "actions": []}
            assert not (_collect_keys(document) & forbidden), case["id"]

    else:
        raise AssertionError(f"Unexpected negative control category: {category!r}")


def test_core_st01_scenarios_deep_invariants() -> None:
    # 1. Synthetic package upgrade preserves history and source lineage.
    upgrade_doc = _build_case(CASES_BY_ID["package-upgrade"])
    u_item = upgrade_doc["content"]["installations"][0]
    assert u_item["version"]["reported"] == [
        {"source": "osquery", "version": "2.1.0", "observed_at": "2026-01-01T00:00:00Z"}
    ]
    assert len(u_item["evidence"]) == 3

    # 2. Limited work profile isolates personal, work, and system profile rows.
    work_doc = _build_case(CASES_BY_ID["limited-work-profile-three-profiles-isolated"])
    profiles = {p["profile_kind"]: p for p in work_doc["content"]["profiles"]}
    assert set(profiles) == {"user", "work", "system"}
    assert profiles["work"]["count_is_lower_bound"] is True
    assert profiles["user"]["count_is_lower_bound"] is False
    assert profiles["system"]["count_is_lower_bound"] is False
    items = {i["profile_kind"]: i for i in work_doc["content"]["installations"]}
    assert items["user"]["state"] == "observed"
    assert items["work"]["state"] == "unknown"
    assert items["system"]["state"] == "observed"
    assert items["user"]["profile_key"] != items["work"]["profile_key"]
    assert items["user"]["installation_key"] != items["work"]["installation_key"]

    # 3. Observation permission loss triggers assertive alert even on partial/zero views.
    for perm_id in (
        "observation-permission-loss",
        "permission-loss-zero-sightings",
        "denied-profile-visibility-not-removed",
        "permission-loss-prior-observed-still-marked-partial",
    ):
        perm_doc = _build_case(CASES_BY_ID[perm_id])
        assert perm_doc["content"]["visibility"]["permission_lost"] is True
        assert perm_doc["content"]["visibility"]["implied_full_inventory"] is False
        assert perm_doc["access"]["aria"]["role"] == "alert"
        assert perm_doc["access"]["aria"]["aria_live"] == "assertive"

    # 4. Source presence and version conflicts keep all attributed claims without coercion.
    presence_item = _build_case(CASES_BY_ID["source-presence-conflict"])["content"]["installations"][0]
    assert {s["source"]: s["present"] for s in presence_item["sources"]} == {
        "osquery": True,
        "fleet": False,
    }
    version_item = _build_case(CASES_BY_ID["source-version-conflict"])["content"]["installations"][0]
    assert {r["source"]: r["version"] for r in version_item["version"]["reported"]} == {
        "osquery": "120.1",
        "fleet": "119.8",
    }


def test_apply_patch_preserves_base_fixture_immutability() -> None:
    snapshot = copy.deepcopy(CASES_DATA["base"])
    for case in CASES:
        _build_case(case)
    assert CASES_DATA["base"] == snapshot
