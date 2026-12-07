"""Offline contract tests for UAD-E15-WP04-T01-ST01 (#1115).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/devices/details/`` against the parent T01 modules
(``apps/dashboard/devices/details/device_details_model.py`` and
``apps/dashboard/devices/details/device_details_access.py``), covering:
  - Missing, unknown, and evidenced hardware revision states
  - Conflicting sources without coercion (all attributed values preserved)
  - Unverified, unsupported, unreported-unknown, and source-null-unknown facts
  - Source freshness boundaries (fresh, stale, unknown) and status caveats
  - Revoked, expired, missing, and mismatched membership/tenant/selection denials
    with zero stale device content and zero tenant/device identifier leakage
  - URL-safe route enforcement, fail-closed payload/fixture validation, and
    passive-only read-only capability boundaries

Python 3.12+ stdlib only, 100% offline, synthetic data only.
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
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402
from apps.dashboard.devices.details import device_details_model as model  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "devices" / "details"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "devices" / "details" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-04-devices-details.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "DeviceDetailsSecurityError": access.DeviceDetailsSecurityError,
    "DeviceDetailsContractError": access.DeviceDetailsContractError,
    "DeviceDetailsModelError": model.DeviceDetailsModelError,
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
    return model.build_device_details(
        payload,
        path=path or f"/devices/{CASES_DATA['selection_key']}",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )


def _fact(document: dict[str, Any], field: str) -> dict[str, Any]:
    return next(
        fact
        for fact in document["content"]["device"]["facts"]
        if fact["field"] == field
    )


def _source(document: dict[str, Any], name: str) -> dict[str, Any]:
    return next(
        source
        for source in document["content"]["device"]["sources"]
        if source["source"] == name
    )


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def test_fixture_bundle_metadata_and_contract_alignment() -> None:
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP04-T01-ST01" in readme_text
    assert "#1115" in readme_text

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.devices.details"
        assert payload["issue"] == 1115
        assert payload["work_item"] == "UAD-E15-WP04-T01-ST01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert {case["category"] for case in CASES} >= {
        "revision",
        "source_provenance",
        "combined",
        "freshness",
        "source_status",
        "access_denial",
    }
    assert {control["category"] for control in CONTROLS} == {
        "route_security",
        "route_contract",
        "payload_validation",
        "fixture_validation",
        "denial_privacy_invariant",
        "passive_only_invariant",
    }

    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    parent_case_ids = {case["id"] for case in parent_fixture["cases"]}
    st01_case_ids = {case["id"] for case in CASES}
    assert parent_case_ids <= st01_case_ids


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_device_details_fixture_cases(case: dict[str, Any]) -> None:
    document = _build_case(case)
    expected = case["expected"]

    assert document["route"] == {
        "path": f"/devices/{CASES_DATA['selection_key']}",
        "selection_key": CASES_DATA["selection_key"],
        "url_safe": True,
    }
    assert document["capabilities"] == {"read_only": True, "actions": []}
    assert document["access"]["status"] == expected["access"]
    if "access_code" in expected:
        assert document["access"]["code"] == expected["access_code"]
    if "access_message" in expected:
        assert document["access"]["message"] == expected["access_message"]
    assert document["access"]["aria"]["aria_atomic"] is True

    assert document["content"]["state"] == expected["state"]
    assert (document["content"].get("device") is not None) is expected["device_rendered"]

    codes = _caveat_codes(document)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)
    if "caveats_exact" in expected:
        assert codes == expected["caveats_exact"]
    for absent in expected.get("absent_caveats", []):
        assert absent not in codes, (case["id"], absent, codes)

    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    serialized = json.dumps(document)
    assert tenant_a not in serialized
    assert tenant_b not in serialized

    if not expected["device_rendered"]:
        assert document["content"]["device"] is None
        assert document["access"]["aria"]["role"] == "alert"
        assert document["access"]["aria"]["aria_live"] == "assertive"
        assert len(document["headings"]) == 1
        assert document["headings"][0]["level"] == 1
        return

    assert document["access"]["aria"]["role"] == "status"
    assert document["access"]["aria"]["aria_live"] == "polite"
    assert {heading["id"] for heading in document["headings"][1:]} == {
        "facts-heading",
        "sources-heading",
        "caveats-heading",
        "revision-heading",
    }

    device = document["content"]["device"]
    assert shell_security.find_private_keys(device) == []
    assert device["summary"]["implied_full_inventory"] is False

    revision = device["revision"]
    if "revision_status" in expected:
        assert revision["status"] == expected["revision_status"]
    if "revision_label" in expected:
        assert revision["label"] == expected["revision_label"]
    if "revision_resolved" in expected:
        assert revision["resolved"] is expected["revision_resolved"]

    if "summary" in expected:
        assert device["summary"] == expected["summary"]

    for field, fact_check in expected.get("facts", {}).items():
        fact = _fact(document, field)
        for key, val in fact_check.items():
            if key == "values":
                assert len(fact["values"]) == val
            elif key == "distinct_values":
                assert {entry["value"] for entry in fact["values"]} == set(val)
            elif key == "caveat_contains":
                assert fact["caveat"] is not None and val in fact["caveat"]
            else:
                assert fact[key] == val

    for source_name, source_check in expected.get("sources", {}).items():
        source = _source(document, source_name)
        for key, val in source_check.items():
            assert source[key] == val


@pytest.mark.parametrize("control", CONTROLS, ids=[control["id"] for control in CONTROLS])
def test_device_details_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_selection_path(control["path"])
        assert exc_info.value.code == control["expected_code"]

    elif category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_selection_path(control["path"])
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, access.DeviceDetailsSecurityError)

    elif category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        operation = control["operation"]
        if operation == "replace_payload":
            payload = copy.deepcopy(control["payload"])
        elif operation == "patch":
            payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        elif operation == "add_many_sources":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["sources"] = {
                f"synthetic_source_{idx}": {
                    "status": "ok",
                    "refreshed_at": "2026-01-01T00:00:00Z",
                    "expected": True,
                }
                for idx in range(control["count"])
            }
        elif operation == "add_many_fact_values":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["facts"][control["field"]] = [
                {
                    "source": "fleet",
                    "value": f"Model-{idx}",
                    "observed_at": "2026-01-01T00:00:00Z",
                    "status": "verified",
                }
                for idx in range(control["count"])
            ]
        else:
            raise AssertionError(f"Unsupported payload_validation operation: {operation!r}")

        tenant_id = control.get("current_tenant_id", CASES_DATA["tenants"]["tenant_a"])
        with pytest.raises(expected_exc):
            model.build_device_details(
                payload,
                path=f"/devices/{CASES_DATA['selection_key']}",
                current_tenant_id=tenant_id,
                now=CASES_DATA["now"],
                stale_after_seconds=CASES_DATA["stale_after_seconds"],
            )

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

    elif category == "denial_privacy_invariant":
        cases_by_id = {case["id"]: case for case in CASES}
        for case_id in control["denied_case_ids"]:
            document = _build_case(cases_by_id[case_id])
            assert document["access"]["status"] == "denied"
            assert document["content"]["state"] == "denied"
            assert document["content"]["device"] is None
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


def test_combined_missing_revision_conflicting_sources_and_revoked_membership() -> None:
    cases_by_id = {case["id"]: case for case in CASES}

    authorized_doc = _build_case(cases_by_id["missing-revision-and-conflicting-sources"])
    revision = authorized_doc["content"]["device"]["revision"]
    assert revision["status"] == "unresolved"
    assert revision["label"] is None
    assert revision["resolved"] is False
    os_version = _fact(authorized_doc, "os_version")
    assert os_version["status"] == "conflicting"
    assert os_version["display_value"] is None
    assert {entry["source"] for entry in os_version["values"]} == {"fleet", "osquery"}
    assert {entry["value"] for entry in os_version["values"]} == {"26.0", "25.4"}
    assert all(entry["observed_at"] for entry in os_version["values"])

    revoked_doc = _build_case(
        cases_by_id["revoked-membership-with-missing-revision-and-conflicting-sources"]
    )
    assert revoked_doc["access"]["status"] == "denied"
    assert revoked_doc["access"]["code"] == "membership_revoked"
    assert revoked_doc["content"] == {
        "state": "denied",
        "device": None,
        "caveats": [
            {
                "code": "membership_revoked",
                "message": "Access to this device was revoked.",
            }
        ],
    }


def test_apply_patch_preserves_base_fixture_immutability() -> None:
    snapshot = copy.deepcopy(CASES_DATA["base"])
    for case in CASES:
        _build_case(case)
    assert CASES_DATA["base"] == snapshot
