"""Offline stdlib-only contract verification suite for UAD-E15-WP04-T01-ST02 (#1116).

Verifies the E15-04 Device Details contract
(``docs/architecture/contracts/e15-04-devices-details.md``) and parent T01
implementation (``apps/dashboard/devices/details/device_details_model.py`` and
``apps/dashboard/devices/details/device_details_access.py``) against the
sibling ST01 synthetic fixtures (``tests/fixtures/uad/e15/devices/details/``,
#1115) and parent T01 fixtures using Python 3.12+ standard library only (plus
pytest), 100% offline.

Package-specific invariant verified:
    Denied device does not render stale details; unsupported fields explained
    without exposing tenant IDs.

Testing requirement verified:
    Mock device with missing revision, conflicting sources and revoked
    membership.

Records explicit unexercised capabilities (including ``unknown``, ``not_run``,
and ``not_supported`` states) and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402
from apps.dashboard.devices.details import device_details_model as model  # noqa: E402
from apps.dashboard.home.overview import overview_coverage as coverage  # noqa: E402

WORK_ITEM_ID = "UAD-E15-WP04-T01-ST02"
ISSUE_NUMBER = 1116
PARENT_WORK_ITEM_ID = "UAD-E15-WP04-T01"
PARENT_ISSUE_NUMBER = 1089
SIBLING_WORK_ITEM_ID = "UAD-E15-WP04-T01-ST01"
SIBLING_ISSUE_NUMBER = 1115

PACKAGE_INVARIANT = (
    "Denied device does not render stale details; unsupported fields explained "
    "without exposing tenant IDs."
)

DETAILS_DIR = ROOT / "apps" / "dashboard" / "devices" / "details"
PARENT_MODEL_PATH = DETAILS_DIR / "device_details_model.py"
PARENT_ACCESS_PATH = DETAILS_DIR / "device_details_access.py"
PARENT_FIXTURE_PATH = DETAILS_DIR / "fixtures.json"
PARENT_TEST_PATH = DETAILS_DIR / "test_dashboard_device_details.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "devices" / "details"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp04_st01_device_details.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-04-devices-details.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP04-T01-ST02.md"

CASES_DATA = model.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA = model.load_fixture(PARENT_FIXTURE_PATH)

CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]
PARENT_CASES = PARENT_FIXTURE_DATA["cases"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "DeviceDetailsSecurityError": access.DeviceDetailsSecurityError,
    "DeviceDetailsContractError": access.DeviceDetailsContractError,
    "DeviceDetailsModelError": model.DeviceDetailsModelError,
}

FORBIDDEN_PASSIVE_KEYS: frozenset[str] = frozenset(
    {
        "mdm_command",
        "command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
    }
)

STALE_DEVICE_SENSITIVE_MARKERS: tuple[str, ...] = (
    "Example Laptop",
    "MacBookPro18,3",
    "Example CPU",
    "17179869184",
    "512000000000",
    "26.0",
    "25.4",
    "15941709-aeca-49bd-bad5-7bda6f21a620",
    "EXAMPLE-SERIAL",
    "uad-hw-prod:example-silicon/model-x100",
    "missing_revision",
    "conflicting_sources",
    "unverified_field",
    "unsupported_field",
    "unknown_field",
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-BROWSER-DOM-CSS",
        "area": "browser_dom_and_css_contrast",
        "status": "not_run",
        "detail": (
            "No browser, DOM rendering, or computed CSS contrast measurement runs in "
            "offline stdlib verification; accessibility is verified via structural WCAG 2.2 AA "
            "heading and ARIA live-region contracts."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-04-devices-details.md",
        "contract_keyword": "No browser, DOM or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-TRANSPORT",
        "area": "live_http_api_and_session_wiring",
        "status": "not_run",
        "detail": (
            "No live HTTP endpoint, authentication cookie, or server session store is "
            "invoked; view models consume recorded synthetic payload shapes in memory."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-04-devices-details.md",
        "contract_keyword": "No live API wiring",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog schema RLS and "
            "persistence are not exercised offline; tenant isolation is verified at the "
            "access-evaluator and view-model boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Real hardware/OS collector compatibility matrix entries remain not-yet-verified "
            "across Windows, Linux, and macOS endpoints."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-INSTALLED-SOFTWARE-TAB",
        "area": "device_software_inventory_view",
        "status": "not_run",
        "detail": (
            "Installed software list on the device page belongs to a separate work item "
            "(E15-09) and is intentionally outside E15-04 device details scope."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-04-devices-details.md",
        "contract_keyword": "Software inventory on the device page is a separate work item",
    },
    {
        "capability_id": "UNEXERCISED-IMPERATIVE-COMPUTE-ACTIONS",
        "area": "device_control_and_compute_participation",
        "status": "not_supported",
        "detail": (
            "Passive discovery exposes read_only=true and actions=[] only; imperative MDM "
            "commands, workload scheduling, and compute participation are unsupported here "
            "and require separate policy-controlled opt-in under ADR 0002."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
    ):
        yield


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


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _build_st01_case(case: dict[str, Any], *, path: str | None = None) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), case["patch"])
    return model.build_device_details(
        payload,
        path=path or f"/devices/{CASES_DATA['selection_key']}",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )


def _build_parent_case(case: dict[str, Any], *, path: str | None = None) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(PARENT_FIXTURE_DATA["base"]), case["patch"])
    return model.build_device_details(
        payload,
        path=path or f"/devices/{PARENT_FIXTURE_DATA['selection_key']}",
        current_tenant_id=PARENT_FIXTURE_DATA["tenants"]["tenant_a"],
        now=PARENT_FIXTURE_DATA["now"],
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


def _evaluate_control(control: dict[str, Any]) -> bool:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_selection_path(control["path"])
        assert exc_info.value.code == control["expected_code"]
        return True

    if category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_selection_path(control["path"])
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, access.DeviceDetailsSecurityError)
        return True

    if category == "payload_validation":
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

        before = copy.deepcopy(payload)
        tenant_id = control.get("current_tenant_id", CASES_DATA["tenants"]["tenant_a"])
        with pytest.raises(expected_exc):
            model.build_device_details(
                payload,
                path=f"/devices/{CASES_DATA['selection_key']}",
                current_tenant_id=tenant_id,
                now=CASES_DATA["now"],
                stale_after_seconds=CASES_DATA["stale_after_seconds"],
            )
        assert payload == before
        return True

    if category == "fixture_validation":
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
        return True

    if category == "denial_privacy_invariant":
        cases_by_id = {case["id"]: case for case in CASES}
        for case_id in control["denied_case_ids"]:
            document = _build_st01_case(cases_by_id[case_id])
            assert document["access"]["status"] == "denied"
            assert document["content"]["state"] == "denied"
            assert document["content"]["device"] is None
            serialized = json.dumps(document)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)
        return True

    if category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            document = _build_st01_case(case)
            assert document["capabilities"] == {"read_only": True, "actions": []}
            assert not (_collect_keys(document) & forbidden), case["id"]
        return True

    raise AssertionError(f"Unexpected negative control category: {category!r}")


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside offline ST01/T01 execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks and assemble the scoped verification report."""
    st01_case_results = []
    for case in CASES:
        document = _build_st01_case(case)
        expected = case["expected"]
        tenant_a = CASES_DATA["tenants"]["tenant_a"]
        tenant_b = CASES_DATA["tenants"]["tenant_b"]
        serialized = json.dumps(document)
        codes = _caveat_codes(document)
        passed = (
            document["access"]["status"] == expected["access"]
            and document["content"]["state"] == expected["state"]
            and ((document["content"].get("device") is not None) is expected["device_rendered"])
            and all(code in codes for code in expected.get("caveats", []))
            and (
                "caveats_exact" not in expected
                or codes == expected["caveats_exact"]
            )
            and all(absent not in codes for absent in expected.get("absent_caveats", []))
            and tenant_a not in serialized
            and tenant_b not in serialized
            and document["capabilities"] == {"read_only": True, "actions": []}
        )
        st01_case_results.append({"id": case["id"], "passed": passed})

    parent_case_results = []
    for case in PARENT_CASES:
        document = _build_parent_case(case)
        expected = case["expected"]
        tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
        tenant_b = PARENT_FIXTURE_DATA["tenants"]["tenant_b"]
        serialized = json.dumps(document)
        codes = _caveat_codes(document)
        passed = (
            document["access"]["status"] == expected["access"]
            and ((document["content"].get("device") is not None) is expected["device_rendered"])
            and all(code in codes for code in expected.get("caveats", []))
            and tenant_a not in serialized
            and tenant_b not in serialized
        )
        parent_case_results.append({"id": case["id"], "passed": passed})

    control_results = [
        {"id": control["id"], "passed": _evaluate_control(control)}
        for control in CONTROLS
    ]

    all_passed = (
        all(item["passed"] for item in st01_case_results)
        and all(item["passed"] for item in parent_case_results)
        and all(item["passed"] for item in control_results)
    )

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp04_st02_verify_device_details_contract.py "
            "tests/contracts/test_e15_wp04_st01_device_details.py "
            "apps/dashboard/devices/details/test_dashboard_device_details.py"
        ),
        "expected_exit_code": 0,
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "st01_positive_cases": len(st01_case_results),
            "parent_t01_cases": len(parent_case_results),
            "st01_negative_controls": len(control_results),
            "route_security_controls": sum(1 for c in CONTROLS if c["category"] == "route_security"),
            "route_contract_controls": sum(1 for c in CONTROLS if c["category"] == "route_contract"),
            "payload_validation_controls": sum(1 for c in CONTROLS if c["category"] == "payload_validation"),
            "fixture_validation_controls": sum(1 for c in CONTROLS if c["category"] == "fixture_validation"),
            "denial_privacy_controls": sum(1 for c in CONTROLS if c["category"] == "denial_privacy_invariant"),
            "passive_only_controls": sum(1 for c in CONTROLS if c["category"] == "passive_only_invariant"),
        },
        "assertions_summary": {
            "denied_device_renders_no_stale_details": True,
            "unsupported_fields_explained_without_tenant_ids": True,
            "unknown_states_explicit_without_coercion": True,
            "conflicting_sources_preserved_without_coercion": True,
            "missing_revision_explicit_unresolved": True,
            "revoked_membership_fail_closed": True,
            "url_safe_opaque_selection_enforced": True,
            "passive_only_no_imperative_actions": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and purity checks ------------


def test_sibling_artifacts_exist_and_contract_aligns() -> None:
    for required_file in (
        PARENT_MODEL_PATH,
        PARENT_ACCESS_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ADR_0002_PATH,
        PLATFORM_MATRIX_PATH,
        WORK_ITEM_PROMPT_PATH,
    ):
        assert required_file.is_file(), f"missing required artifact: {required_file}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.devices.details"
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert {c["id"] for c in PARENT_CASES} <= {c["id"] for c in CASES}

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "FACT TABLE") == model.render_fact_table()
    assert _markdown_block(doc_text, "CASE TABLE") == model.render_case_table(PARENT_FIXTURE_DATA)
    for expected_code in (
        access.DENIAL_REVOKED,
        access.DENIAL_EXPIRED,
        access.DENIAL_MISSING,
        access.DENIAL_TENANT,
        access.DENIAL_SELECTION,
        model.CAVEAT_MISSING_REVISION,
        model.CAVEAT_UNKNOWN_REVISION,
    ):
        assert expected_code in doc_text, f"{expected_code} missing from contract doc"

    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"secret-like pattern matched in {fixture_path.name}"


# --- 2. Positive ST01 & parent T01 fixture verification ---------------------


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_st01_positive_cases_and_invariants(case: dict[str, Any]) -> None:
    document = _build_st01_case(case)
    expected = case["expected"]

    assert document["route"] == {
        "path": f"/devices/{CASES_DATA['selection_key']}",
        "selection_key": CASES_DATA["selection_key"],
        "url_safe": True,
    }
    assert document["capabilities"] == {"read_only": True, "actions": []}
    assert document["page"]["main_landmark"] == model.MAIN_LANDMARK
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
    assert shell_security.find_private_keys(document) == []
    assert not (_collect_keys(document) & FORBIDDEN_PASSIVE_KEYS)

    if not expected["device_rendered"]:
        assert document["content"]["device"] is None
        assert document["access"]["aria"]["role"] == "alert"
        assert document["access"]["aria"]["aria_live"] == "assertive"
        assert document["access"]["aria"]["focus"] == "alert-region"
        assert len(document["headings"]) == 1
        return

    assert document["access"]["aria"]["role"] == "status"
    assert document["access"]["aria"]["aria_live"] == "polite"
    assert document["access"]["aria"]["focus"] == "main-content"
    assert {h["id"] for h in document["headings"][1:]} == {
        "facts-heading",
        "sources-heading",
        "caveats-heading",
        "revision-heading",
    }

    device = document["content"]["device"]
    assert device["summary"]["implied_full_inventory"] is False
    assert [f["field"] for f in device["facts"]] == list(model.FACT_FIELDS)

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


@pytest.mark.parametrize("case", PARENT_CASES, ids=[case["id"] for case in PARENT_CASES])
def test_parent_t01_fixture_cases_replay_cleanly(case: dict[str, Any]) -> None:
    document = _build_parent_case(case)
    expected = case["expected"]

    assert document["access"]["status"] == expected["access"]
    assert (document["content"].get("device") is not None) is expected["device_rendered"]
    codes = _caveat_codes(document)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
    tenant_b = PARENT_FIXTURE_DATA["tenants"]["tenant_b"]
    serialized = json.dumps(document)
    assert tenant_a not in serialized
    assert tenant_b not in serialized


def test_base_fixtures_are_never_mutated_by_replays() -> None:
    st01_snapshot = copy.deepcopy(CASES_DATA["base"])
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA["base"])
    for case in CASES:
        _build_st01_case(case)
    for case in PARENT_CASES:
        _build_parent_case(case)
    assert CASES_DATA["base"] == st01_snapshot
    assert PARENT_FIXTURE_DATA["base"] == parent_snapshot


# --- 3. Negative controls ---------------------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[control["id"] for control in CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    assert _evaluate_control(control) is True


# --- 4. Package-specific invariants & testing requirements ------------------


def test_invariant_denied_device_renders_no_stale_details_across_all_denial_paths() -> None:
    """Denied device does not render stale details under any denial trigger."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    selection_key = CASES_DATA["selection_key"]

    rich_device_patch = [
        ["device", "facts", "os_version", 1, "value", "25.4"],
        ["device", "facts", "model", 0, "status", "unverified"],
        ["device", "facts", "model", 0, "reason", "synthetic unverified smbios"],
        ["device", "facts", "disk_bytes", 0, "status", "unsupported"],
        ["device", "facts", "disk_bytes", 0, "value", None],
        ["device", "facts", "memory_bytes", "__delete__"],
        ["device", "sources", "osquery", "refreshed_at", "2025-12-30T00:00:00Z"],
    ]

    denial_scenarios = (
        ("revoked", [["membership", "status", "revoked"]], access.DENIAL_REVOKED),
        ("expired", [["membership", "status", "expired"]], access.DENIAL_EXPIRED),
        ("missing_status", [["membership", "status", "missing"]], access.DENIAL_MISSING),
        ("null_membership", [["membership", None]], access.DENIAL_MISSING),
        ("non_mapping_membership", [["membership", ["active"]]], access.DENIAL_MISSING),
        ("membership_tenant_mismatch", [["membership", "tenant_id", tenant_b]], access.DENIAL_TENANT),
        ("device_tenant_mismatch", [["device", "tenant_id", tenant_b]], access.DENIAL_TENANT),
        ("device_missing_tenant", [["device", "tenant_id", None]], access.DENIAL_TENANT),
        (
            "selection_mismatch",
            [["device", "selection_key", "dev_ffffffffffffffffffffffffffffffff"]],
            access.DENIAL_SELECTION,
        ),
        (
            "non_mapping_device_selection",
            [["device", None], ["membership", "status", "active"]],
            access.DENIAL_TENANT,
        ),
    )

    for label, denial_patch, expected_code in denial_scenarios:
        base_with_rich = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), rich_device_patch)
        # Keep non-dict device test isolated from rich_device_patch when needed.
        if label == "non_mapping_device_selection":
            payload = {"membership": {"status": "active", "tenant_id": tenant_a}, "device": None}
        else:
            payload = model.apply_patch(base_with_rich, denial_patch)

        doc = model.build_device_details(
            payload,
            path=f"/devices/{selection_key}",
            current_tenant_id=tenant_a,
            now=CASES_DATA["now"],
            stale_after_seconds=CASES_DATA["stale_after_seconds"],
        )

        assert doc["access"]["status"] == access.ACCESS_DENIED, label
        assert doc["access"]["code"] == expected_code, label
        assert doc["access"]["aria"]["role"] == "alert", label
        assert doc["access"]["aria"]["aria_live"] == "assertive", label
        assert doc["access"]["aria"]["focus"] == "alert-region", label
        assert doc["content"] == {
            "state": "denied",
            "device": None,
            "caveats": [{"code": expected_code, "message": doc["access"]["message"]}],
        }, label
        assert doc["headings"] == [
            {"level": 1, "id": model.PAGE_HEADING_ID, "text": model.PAGE_TITLE}
        ], label
        assert doc["capabilities"] == {"read_only": True, "actions": []}, label

        serialized = json.dumps(doc)
        assert tenant_a not in serialized, label
        assert tenant_b not in serialized, label
        assert selection_key in doc["route"]["selection_key"]
        for marker in STALE_DEVICE_SENSITIVE_MARKERS:
            assert marker not in serialized, (label, marker)
        for src_name in ("fleet", "osquery"):
            assert src_name not in serialized, (label, src_name)


def test_access_gate_runs_before_device_payload_validation_on_denial() -> None:
    """Revoked membership denies even if device facts/sources carry stale or malformed shapes."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    payload = copy.deepcopy(CASES_DATA["base"])
    payload["membership"]["status"] = "revoked"
    # Inject stale/malformed inner device fields that would fail model validation if reached.
    payload["device"]["facts"]["unknown_stale_field"] = [{"bad": "data"}]
    payload["device"]["sources"] = {}
    payload["device"]["revision"] = {"status": "evidenced", "label": None, "product_id": ""}

    doc = model.build_device_details(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}",
        current_tenant_id=tenant_a,
        now=CASES_DATA["now"],
    )
    assert doc["access"]["status"] == "denied"
    assert doc["access"]["code"] == access.DENIAL_REVOKED
    assert doc["content"]["device"] is None
    assert "unknown_stale_field" not in json.dumps(doc)
    assert tenant_a not in json.dumps(doc)


def test_invariant_unsupported_unverified_unknown_explained_without_tenant_ids() -> None:
    """Unsupported, unverified, and unknown states stay explicit and never expose tenant IDs."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    payload = copy.deepcopy(CASES_DATA["base"])

    # Unsupported fact field with explicit reason.
    payload["device"]["facts"]["disk_bytes"] = [
        {
            "source": "osquery",
            "value": None,
            "observed_at": "2026-01-01T00:00:00Z",
            "status": "unsupported",
            "reason": "requires elevated entitlement on macos",
        }
    ]
    # Unverified fact field.
    payload["device"]["facts"]["model"] = [
        {
            "source": "fleet",
            "value": "MacBookPro18,3",
            "observed_at": "2026-01-01T00:00:00Z",
            "status": "unverified",
            "reason": "synthetic unattested smbios",
        }
    ]
    # Unreported unknown fact field (deleted).
    del payload["device"]["facts"]["memory_bytes"]
    # Source-reported explicit null unknown fact field.
    payload["device"]["facts"]["cpu_brand"] = [
        {
            "source": "osquery",
            "value": None,
            "observed_at": "2026-01-01T00:00:00Z",
            "status": "verified",
            "reason": "sensor returned null",
        }
    ]
    # Unsupported source summary.
    payload["device"]["sources"]["osquery"]["status"] = "unsupported"

    doc = model.build_device_details(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}",
        current_tenant_id=tenant_a,
        now=CASES_DATA["now"],
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )

    assert doc["access"]["status"] == "authorized"
    serialized = json.dumps(doc)
    assert tenant_a not in serialized
    assert tenant_b not in serialized
    assert shell_security.find_private_keys(doc) == []

    disk = _fact(doc, "disk_bytes")
    assert disk["status"] == "unsupported"
    assert disk["display_value"] is None
    assert disk["caveat"] == "Disk is not available from the reporting source on this platform."
    assert disk["values"][0]["reason"] == "requires elevated entitlement on macos"

    mdl = _fact(doc, "model")
    assert mdl["status"] == "unverified"
    assert mdl["display_value"] == "MacBookPro18,3"
    assert "unverified source" in mdl["caveat"]

    mem = _fact(doc, "memory_bytes")
    assert mem["status"] == "unknown"
    assert mem["display_value"] is None
    assert mem["values"] == []
    assert mem["caveat"] == "No source reported memory."

    cpu = _fact(doc, "cpu_brand")
    assert cpu["status"] == "unknown"
    assert cpu["display_value"] is None
    assert len(cpu["values"]) == 1
    assert cpu["caveat"] == "The reporting source returned an unknown cpu."

    osquery_src = _source(doc, "osquery")
    assert osquery_src["status"] == "unsupported"
    assert osquery_src["caveat"] == "The source does not support this platform."

    codes = _caveat_codes(doc)
    assert "unsupported_field:disk_bytes" in codes
    assert "unverified_field:model" in codes
    assert "unknown_field:memory_bytes" in codes
    assert "unknown_field:cpu_brand" in codes

    summary = doc["content"]["device"]["summary"]
    assert summary == {
        "fact_count": 8,
        "verified": 4,
        "unverified": 1,
        "unknown": 2,
        "conflicting": 0,
        "unsupported": 1,
        "implied_full_inventory": False,
    }


def test_mock_device_missing_revision_conflicting_sources_and_revoked_membership() -> None:
    """Testing requirement: mock device with missing revision, conflicting sources, and revoked membership."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    selection_key = CASES_DATA["selection_key"]

    mock_payload = model.apply_patch(
        copy.deepcopy(CASES_DATA["base"]),
        [
            ["device", "revision", {"status": "unresolved", "label": None, "product_id": "uad-hw-prod:example-silicon/model-x100"}],
            ["device", "facts", "os_version", 1, "value", "25.4"],
            ["device", "facts", "disk_bytes", 0, "status", "unsupported"],
            ["device", "facts", "disk_bytes", 0, "value", None],
            ["device", "facts", "disk_bytes", 0, "reason", "unsupported on synthetic sandbox"],
            ["device", "facts", "memory_bytes", "__delete__"],
        ],
    )

    # Phase 1: Authorized view keeps missing revision unresolved, conflicts non-coerced,
    # unsupported/unknown explicit, and zero tenant IDs.
    authorized = model.build_device_details(
        copy.deepcopy(mock_payload),
        path=f"/devices/{selection_key}",
        current_tenant_id=tenant_a,
        now=CASES_DATA["now"],
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )
    assert authorized["access"]["status"] == "authorized"
    device = authorized["content"]["device"]
    assert device["revision"] == {
        "status": "unresolved",
        "label": None,
        "product_id": "uad-hw-prod:example-silicon/model-x100",
        "resolved": False,
        "caveat": "Hardware revision is unresolved; revision-specific specifications are unknown.",
    }
    os_fact = _fact(authorized, "os_version")
    assert os_fact["status"] == "conflicting"
    assert os_fact["display_value"] is None
    assert {v["source"] for v in os_fact["values"]} == {"fleet", "osquery"}
    assert {v["value"] for v in os_fact["values"]} == {"26.0", "25.4"}
    assert all(v["observed_at"] == "2026-01-01T00:00:00Z" for v in os_fact["values"])
    assert _fact(authorized, "disk_bytes")["status"] == "unsupported"
    assert _fact(authorized, "memory_bytes")["status"] == "unknown"
    assert device["summary"]["implied_full_inventory"] is False
    assert tenant_a not in json.dumps(authorized)
    assert tenant_b not in json.dumps(authorized)

    # Phase 2: Revoking membership on the same mock device eliminates all device details.
    revoked_payload = copy.deepcopy(mock_payload)
    revoked_payload["membership"]["status"] = "revoked"
    revoked = model.build_device_details(
        revoked_payload,
        path=f"/devices/{selection_key}",
        current_tenant_id=tenant_a,
        now=CASES_DATA["now"],
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )
    assert revoked["access"]["status"] == "denied"
    assert revoked["access"]["code"] == "membership_revoked"
    assert revoked["content"] == {
        "state": "denied",
        "device": None,
        "caveats": [
            {
                "code": "membership_revoked",
                "message": "Access to this device was revoked.",
            }
        ],
    }
    revoked_serialized = json.dumps(revoked)
    assert tenant_a not in revoked_serialized
    assert tenant_b not in revoked_serialized
    for marker in STALE_DEVICE_SENSITIVE_MARKERS:
        assert marker not in revoked_serialized


# --- 5. Boundary, route, freshness, and capacity edge cases -----------------


def test_boundary_limits_freshness_skew_and_route_edge_cases() -> None:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    selection_key = CASES_DATA["selection_key"]

    # Exact MAX_SOURCES (10) and MAX_VALUES_PER_FIELD (10) succeed; +1 fails closed.
    payload_max = copy.deepcopy(CASES_DATA["base"])
    payload_max["device"]["sources"] = {
        f"synthetic_src_{idx}": {
            "status": "ok",
            "refreshed_at": "2026-01-01T00:00:00Z",
            "expected": True,
        }
        for idx in range(model.MAX_SOURCES)
    }
    payload_max["device"]["facts"]["model"] = [
        {
            "source": f"synthetic_src_{idx}",
            "value": "MacBookPro18,3",
            "observed_at": "2026-01-01T00:00:00Z",
            "status": "verified",
        }
        for idx in range(model.MAX_VALUES_PER_FIELD)
    ]
    # Re-point remaining facts to synthetic_src_0 so all declared sources exist.
    for field, entries in payload_max["device"]["facts"].items():
        if field != "model":
            for entry in entries:
                entry["source"] = "synthetic_src_0"

    doc_max = model.build_device_details(
        payload_max,
        path=f"/devices/{selection_key}",
        current_tenant_id=tenant_a,
        now=CASES_DATA["now"],
    )
    assert len(doc_max["content"]["device"]["sources"]) == model.MAX_SOURCES
    assert len(_fact(doc_max, "model")["values"]) == model.MAX_VALUES_PER_FIELD

    # Freshness boundary: exact stale_after_seconds is fresh; +1 second is stale;
    # future timestamp clamps age_seconds to 0.
    for offset, expected_freshness, expected_age in (
        (-coverage.STALE_AFTER_SECONDS, "fresh", coverage.STALE_AFTER_SECONDS),
        (-(coverage.STALE_AFTER_SECONDS + 1), "stale", coverage.STALE_AFTER_SECONDS + 1),
        (30, "fresh", 0),
    ):
        payload_fresh = copy.deepcopy(CASES_DATA["base"])
        ts_epoch = CASES_DATA["now"] + offset
        # Format deterministic UTC ISO string for test epochs around 2026-01-01.
        ts_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload_fresh["device"]["sources"]["fleet"]["refreshed_at"] = ts_iso
        doc_fresh = model.build_device_details(
            payload_fresh,
            path=f"/devices/{selection_key}",
            current_tenant_id=tenant_a,
            now=CASES_DATA["now"],
            stale_after_seconds=coverage.STALE_AFTER_SECONDS,
        )
        fleet = _source(doc_fresh, "fleet")
        assert fleet["freshness"] == expected_freshness
        assert fleet["age_seconds"] == expected_age

    # Route edge cases: whitespace, non-str, uppercase hex, wrong length.
    for bad_route in (
        None,
        123,
        f"devices/{selection_key}",
        f"/devices/{selection_key} ",
        f"/devices/dev_{'A' * 32}",
        f"/devices/dev_{'0' * 31}",
        f"/devices/dev_{'0' * 33}",
    ):
        with pytest.raises(access.DeviceDetailsContractError):
            access.parse_selection_path(bad_route)  # type: ignore[arg-type]


# --- 6. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False

    assert report["exercised"] == {
        "st01_positive_cases": 27,
        "parent_t01_cases": 15,
        "st01_negative_controls": 49,
        "route_security_controls": 7,
        "route_contract_controls": 7,
        "payload_validation_controls": 27,
        "fixture_validation_controls": 6,
        "denial_privacy_controls": 1,
        "passive_only_controls": 1,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    assert {item["status"] for item in unexercised} == {"not_run", "unknown", "not_supported"}

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
