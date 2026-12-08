"""Offline stdlib-only contract verification suite for UAD-E15-WP12-T01-ST02 (#1164).

Verifies the E15-12 Dashboard Source Attribution and Evidence Panel contract
(``docs/architecture/contracts/e15-12-evidence-source.md``) and parent T01
implementation
(``apps/dashboard/evidence/source/e15_wp12_show_source_observation_ingest_timestamps_confid_model.py``,
#1145) against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/evidence/source/``, #1163) and parent T01 fixture
(``apps/dashboard/evidence/source/fixtures.json``) using Python 3.12+ standard
library only (plus pytest runner), 100% offline.

Package-specific invariant verified:
    Authorized evidence panel retains uncertainty labels and never returns
    restricted raw payloads.

Testing requirement verified:
    Synthetic hidden raw excerpt, multiple sources and inaccessible retention
    tombstone.

Records explicit unexercised capabilities (including ``unknown``, ``not_run``,
and ``not_supported`` states) and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E15-WP12-T01-ST02"
ISSUE_NUMBER = 1164
PARENT_WORK_ITEM_ID = "UAD-E15-WP12-T01"
PARENT_ISSUE_NUMBER = 1145
SIBLING_WORK_ITEM_ID = "UAD-E15-WP12-T01-ST01"
SIBLING_ISSUE_NUMBER = 1163
WP_ID = "UAD-E15-WP12"
WP_ISSUE_NUMBER = 1129

PACKAGE_INVARIANT = (
    "Authorized evidence panel retains uncertainty labels and never returns "
    "restricted raw payloads."
)

EVIDENCE_DIR = ROOT / "apps" / "dashboard" / "evidence" / "source"
MODEL_MODULE_NAME = "e15_wp12_show_source_observation_ingest_timestamps_confid_model"
MODEL_PATH = EVIDENCE_DIR / f"{MODEL_MODULE_NAME}.py"
PARENT_FIXTURE_PATH = EVIDENCE_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    EVIDENCE_DIR / "test_e15_wp12_show_source_observation_ingest_timestamps_confid.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "evidence" / "source"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp12_st01_source_attribution_display.py"
)

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-12-evidence-source.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP12-T01-ST02.md"


def _load_unique_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_unique_module("uad_e15_wp12_st02_model", MODEL_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402

CASES_DATA: dict[str, Any] = model.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES: list[dict[str, Any]] = CASES_DATA["cases"]
ST01_ROUTES: list[dict[str, Any]] = CASES_DATA["routes"]
ST01_STATES: list[dict[str, Any]] = CASES_DATA["states"]
ST01_CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]
PARENT_ROUTES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["routes"]
PARENT_STATES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["states"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "EvidenceSecurityError": model.EvidenceSecurityError,
    "EvidenceContractError": model.EvidenceContractError,
}

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "pytest",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib.request",
        "urllib3",
    }
)

FORBIDDEN_PASSIVE_KEYS: frozenset[str] = frozenset(
    {
        "mdm_command",
        "command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
        "decrypt",
        "export_raw",
    }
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
            "No headless browser, DOM engine, or CSS contrast measurement executes "
            "in offline Python stdlib verification; structural WCAG 2.2 AA landmarks, "
            "disclosure ARIA controls, and live regions are verified on the model output."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-12-evidence-source.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-TRANSPORT",
        "area": "live_http_api_and_session_wiring",
        "status": "not_run",
        "detail": (
            "No live HTTP endpoint, session store, or asynchronous raw-export "
            "transport executes offline; view models evaluate recorded synthetic payloads."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-12-evidence-source.md",
        "contract_keyword": "No live API calls",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog RLS and "
            "retention persistence are not exercised offline; isolation is verified "
            "at the view-model and access-evaluator boundaries."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "nested_contract_artifact_layout",
        "status": "not_run",
        "detail": (
            "Delivered as a standalone flat file at "
            "tests/contracts/test_e15_wp12_st02_verify_source_attribution_displa.py "
            "without adding __init__.py under tests/contracts/ or nested directories."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-12-evidence-source.md",
        "contract_keyword": "tests/contracts/uad/e15/evidence/source/",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-PROMOTION",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Collector and OS compatibility entries in project/platform-matrix.yaml "
            "remain not-yet-verified outside this offline contract suite."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-IMPERATIVE-COMPUTE-AND-RAW-EXPORT",
        "area": "compute_participation_and_raw_payload_decryption",
        "status": "not_supported",
        "detail": (
            "Panel is strictly passive (read_only: true, passive_only: true, "
            "raw_export_allowed: false, actions: []); compute participation and "
            "raw payload export require separate authorization paths outside this view."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Prove every contract check is 100% offline with zero network or subprocess I/O."""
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
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess access forbidden"),
        ),
    ):
        yield


def _collect_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_collect_keys(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _resolve_path(raw_path: str, selection_key: str) -> str:
    return raw_path.replace("{selection_key}", selection_key)


def _build_panel_for_case(
    fixture_data: dict[str, Any],
    case: dict[str, Any],
    *,
    path: str | None = None,
    on_demand: bool | None = None,
) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(fixture_data["base"]), case["patch"])
    raw_path = path or case.get("path") or "/devices/{selection_key}/evidence/source?panel=open"
    return model.build_source_evidence_panel(
        payload,
        path=_resolve_path(raw_path, fixture_data["selection_key"]),
        current_tenant_id=fixture_data["tenants"]["tenant_a"],
        now=fixture_data["now"],
        on_demand=on_demand,
    )


def _field(document: dict[str, Any], field_name: str) -> dict[str, Any]:
    details = document["content"]["panel"]["details"]
    assert details is not None
    return next(item for item in details["fields"] if item["field"] == field_name)


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def _assert_case_document(
    document: dict[str, Any],
    case: dict[str, Any],
    fixture_data: dict[str, Any],
) -> None:
    expected = case["expected"]
    assert document["plane"] == "private_user_device", case["id"]
    assert document["route"]["url_safe"] is True, case["id"]
    assert document["collection_boundary"] == {
        "unit_records_collection": "user_data",
        "catalog_references_read_only": True,
        "raw_copied_to_catalog": False,
    }, case["id"]
    assert document["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "raw_export_allowed": False,
        "actions": [],
    }, case["id"]
    assert document["access"]["status"] == expected["access"], case["id"]
    assert document["content"]["state"] == expected["state"], case["id"]

    codes = _caveat_codes(document)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    serialized = json.dumps(document)
    assert fixture_data["tenants"]["tenant_a"] not in serialized, case["id"]
    assert fixture_data["tenants"]["tenant_b"] not in serialized, case["id"]
    for forbidden in expected.get("forbidden_substrings", []):
        assert forbidden not in serialized, (case["id"], forbidden)
    assert not (_collect_keys(document) & FORBIDDEN_PASSIVE_KEYS), case["id"]

    if expected["access"] != "authorized":
        assert document["access"]["aria"]["role"] == "alert", case["id"]
        assert document["access"]["aria"]["aria_live"] == "assertive", case["id"]
        assert document["content"]["panel"] is None, case["id"]
        assert document["content"]["fields"] == [], case["id"]
        assert document["content"]["sources"] == [], case["id"]
        assert len(document["headings"]) == 1, case["id"]
        return

    shell_security.assert_no_private_keys(document["content"], case["id"])
    assert document["page"]["landmarks"] == [dict(item) for item in shell_a11y.LANDMARKS]
    assert document["page"]["skip_link"] == dict(shell_a11y.SKIP_LINK)
    assert document["wcag"]["target_size_px"] == 44
    assert document["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert document["wcag"]["disclosure_control"] is True
    assert document["wcag"]["status_text_not_color_only"] is True

    panel = document["content"]["panel"]
    assert panel["expanded"] is expected["expanded"], case["id"]
    assert panel["rendered_on_demand"] is expected["expanded"], case["id"]
    assert panel["trigger"]["aria_expanded"] is expected["expanded"], case["id"]
    assert panel["trigger"]["aria_controls"] == model.PANEL_ID
    assert panel["raw_evidence_policy"] == {
        "raw_payload_returned": False,
        "synchronous_raw_access": False,
        "export_surface": "asynchronous_authorized_export_only",
    }
    assert panel["summary"]["raw_payload_returned"] is False

    if not expected["expanded"]:
        assert panel["details"] is None, case["id"]
        return

    details = panel["details"]
    assert details is not None, case["id"]
    fields = details["fields"]

    if "visible_fields" in expected:
        assert [f["field"] for f in fields] == expected["visible_fields"], case["id"]

    conflicting = [f["field"] for f in fields if f["conflict"]["has_conflict"]]
    assert conflicting == expected["conflicting_fields"], case["id"]

    for field_doc in fields:
        assert field_doc["uncertainty"]["retained_when_authorized"] is True, case["id"]
        assert field_doc["conflict"]["coerced"] is False, case["id"]
        for claim in field_doc["claims"]:
            ev = claim["evidence"]
            assert ev["raw_returned"] is False, case["id"]
            assert ev["raw_excerpt_hidden"] is True, case["id"]

    all_uncertainty = {lbl for f in fields for lbl in f["uncertainty"]["labels"]}
    for lbl in expected.get("uncertainty_labels", []):
        assert lbl in all_uncertainty, (case["id"], lbl, all_uncertainty)

    all_withheld = {w for f in fields for w in f["withheld_fields"]}
    for w in expected.get("withheld_fields", []):
        assert w in all_withheld, (case["id"], w, all_withheld)

    if fields:
        target_field = fields[0]
        if "conflict_status" in expected:
            assert target_field["conflict"]["status"] == expected["conflict_status"]
        if "display_value" in expected:
            assert target_field["display_value"] == expected["display_value"]
        if "policy_tie" in expected:
            assert target_field["policy_decision"]["tie"] is expected["policy_tie"]
        if "preferred_claim_id" in expected:
            assert (
                target_field["policy_decision"]["preferred_claim_id"]
                == expected["preferred_claim_id"]
            )
        if "decided_by" in expected:
            assert target_field["policy_decision"]["decided_by"] == expected["decided_by"]
        if "claim_order" in expected:
            assert [c["claim_id"] for c in target_field["claims"]] == expected["claim_order"]
        if "value_accessible" in expected:
            assert target_field["claims"][0]["value_accessible"] is expected["value_accessible"]


def _evaluate_control(control: dict[str, Any]) -> bool:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_evidence_route(_resolve_path(control["path"], CASES_DATA["selection_key"]))
        assert exc_info.value.code == control["expected_code"]
        return True

    if category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_evidence_route(_resolve_path(control["path"], CASES_DATA["selection_key"]))
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, model.EvidenceSecurityError)
        return True

    if category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        operation = control["operation"]
        if operation == "replace_payload":
            payload: Any = copy.deepcopy(control["payload"])
        elif operation == "patch":
            payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        elif operation == "add_many_sources":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["sources"] = {
                f"synthetic_source_{idx}": {
                    "source_kind": "fleet",
                    "source_type": "agent_inventory",
                    "status": "ok",
                    "refreshed_at": "2026-03-09T23:00:00Z",
                    "expected": True,
                }
                for idx in range(control["count"])
            }
        elif operation == "duplicate_first_claim":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["claims"].append(copy.deepcopy(payload["device"]["claims"][0]))
        else:
            raise AssertionError(f"Unsupported payload_validation operation: {operation!r}")

        before = copy.deepcopy(payload)
        with pytest.raises(expected_exc) as exc_info:
            model.build_source_evidence_panel(
                payload,
                path=_resolve_path(
                    "/devices/{selection_key}/evidence/source?panel=open",
                    CASES_DATA["selection_key"],
                ),
                current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
                now=CASES_DATA["now"],
            )
        assert payload == before
        if "expected_code" in control:
            assert getattr(exc_info.value, "code", None) == control["expected_code"]
        return True

    if category == "fixture_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with tempfile.TemporaryDirectory() as directory:
            fixture_file = Path(directory) / "fixture.json"
            if "raw_text" in control:
                fixture_file.write_text(control["raw_text"], encoding="utf-8")
            else:
                fixture_file.write_text(
                    json.dumps(control["fixture_payload"]), encoding="utf-8"
                )
            with pytest.raises(expected_exc):
                model.load_fixture(fixture_file)
        return True

    if category == "denial_privacy_invariant":
        cases_by_id = {case["id"]: case for case in ST01_CASES}
        for case_id in control["denied_case_ids"]:
            doc = _build_panel_for_case(CASES_DATA, cases_by_id[case_id])
            assert doc["access"]["status"] == "denied"
            assert doc["content"]["state"] == "denied"
            assert doc["content"]["panel"] is None
            assert doc["content"]["fields"] == []
            assert doc["content"]["sources"] == []
            serialized = json.dumps(doc)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)
        return True

    if category == "raw_redaction_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in ST01_CASES:
            if case["expected"]["access"] != "authorized":
                continue
            doc = _build_panel_for_case(CASES_DATA, case)
            panel = doc["content"]["panel"]
            assert panel["raw_evidence_policy"]["raw_payload_returned"] is False
            assert panel["summary"]["raw_payload_returned"] is False
            assert not (_collect_keys(doc["content"]) & forbidden), case["id"]
            if panel["details"] is not None:
                for field_doc in panel["details"]["fields"]:
                    for claim in field_doc["claims"]:
                        ev = claim["evidence"]
                        assert ev["raw_returned"] is False, case["id"]
                        assert ev["raw_excerpt_hidden"] is True, case["id"]
                        if ev["tombstone"]["present"] or ev["expired"]:
                            assert ev["raw_ref_id"] is None, case["id"]
                            assert ev["inaccessible"] is True, case["id"]
        return True

    if category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in ST01_CASES:
            doc = _build_panel_for_case(CASES_DATA, case)
            assert doc["capabilities"] == {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "raw_export_allowed": False,
                "actions": [],
            }
            assert doc["collection_boundary"] == {
                "unit_records_collection": "user_data",
                "catalog_references_read_only": True,
                "raw_copied_to_catalog": False,
            }
            assert not (_collect_keys(doc) & forbidden), case["id"]
        return True

    raise AssertionError(f"Unexpected negative control category: {category!r}")


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside offline ST01/T01 execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks and assemble the scoped verification report."""
    st01_case_results = []
    for case in ST01_CASES:
        doc = _build_panel_for_case(CASES_DATA, case)
        _assert_case_document(doc, case, CASES_DATA)
        st01_case_results.append({"id": case["id"], "passed": True})

    parent_case_results = []
    for case in PARENT_CASES:
        doc = _build_panel_for_case(PARENT_FIXTURE_DATA, case)
        _assert_case_document(doc, case, PARENT_FIXTURE_DATA)
        parent_case_results.append({"id": case["id"], "passed": True})

    control_results = [
        {"id": control["id"], "passed": _evaluate_control(control)}
        for control in ST01_CONTROLS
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
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "e15-12-evidence-source",
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp12_st02_verify_source_attribution_displa.py "
            "tests/contracts/test_e15_wp12_st01_source_attribution_display.py "
            "apps/dashboard/evidence/source/test_e15_wp12_show_source_observation_ingest_timestamps_confid.py"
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
            "st01_route_cases": len(ST01_ROUTES),
            "st01_boundary_states": len(ST01_STATES),
            "st01_negative_controls": len(control_results),
            "parent_t01_cases": len(parent_case_results),
            "parent_t01_routes": len(PARENT_ROUTES),
            "parent_t01_states": len(PARENT_STATES),
            "route_security_controls": sum(
                1 for c in ST01_CONTROLS if c["category"] == "route_security"
            ),
            "route_contract_controls": sum(
                1 for c in ST01_CONTROLS if c["category"] == "route_contract"
            ),
            "payload_validation_controls": sum(
                1 for c in ST01_CONTROLS if c["category"] == "payload_validation"
            ),
            "fixture_validation_controls": sum(
                1 for c in ST01_CONTROLS if c["category"] == "fixture_validation"
            ),
            "denial_privacy_controls": sum(
                1 for c in ST01_CONTROLS if c["category"] == "denial_privacy_invariant"
            ),
            "raw_redaction_controls": sum(
                1 for c in ST01_CONTROLS if c["category"] == "raw_redaction_invariant"
            ),
            "passive_only_controls": sum(
                1 for c in ST01_CONTROLS if c["category"] == "passive_only_invariant"
            ),
        },
        "assertions_summary": {
            "authorized_panel_retains_uncertainty_labels": True,
            "restricted_raw_payloads_never_returned": True,
            "multi_source_conflicts_preserved_without_coercion": True,
            "inaccessible_retention_tombstones_hide_raw_ref": True,
            "projected_history_tombstones_hide_projected_value": True,
            "expired_raw_refs_withheld_with_lineage_preserved": True,
            "unknown_observed_at_never_synthesized_from_ingested_at": True,
            "access_denial_fail_closed_zero_bleed": True,
            "passive_only_user_data_boundary_enforced": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and stdlib purity -------------


def test_sibling_artifacts_layout_and_doc_sync() -> None:
    for required_file in (
        MODEL_PATH,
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
        ST02_PROMPT_PATH,
    ):
        assert required_file.is_file(), f"missing required artifact: {required_file}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        EVIDENCE_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"
    assert not (ROOT / "db").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.evidence.source"
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert {case["id"] for case in PARENT_CASES} <= {case["id"] for case in ST01_CASES}

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for issue_ref in ("#1129", "#1145", "#1163", "#1164", "#975"):
        assert issue_ref in doc_text, issue_ref
    assert _markdown_block(doc_text, "FIELD TABLE") == model.render_field_table()
    assert _markdown_block(doc_text, "UNCERTAINTY TABLE") == model.render_uncertainty_table()
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == model.render_boundary_table()
    assert _markdown_block(doc_text, "CASE TABLE") == model.render_case_table(PARENT_FIXTURE_DATA)

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections

    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"secret-like pattern matched in {fixture_path.name}"


def test_evidence_model_and_dependencies_are_stdlib_only_and_offline() -> None:
    paths_to_check = (
        MODEL_PATH,
        ROOT / "apps" / "dashboard" / "devices" / "details" / "device_details_access.py",
        ROOT / "apps" / "dashboard" / "architecture" / "shell" / "dashboard_security.py",
        ROOT / "apps" / "dashboard" / "architecture" / "shell" / "dashboard_a11y.py",
        PACKAGES_DIR / "uad_confidence" / "confidence_model.py",
        PACKAGES_DIR / "uad_conflict_resolution" / "conflict_resolution.py",
    )
    for path in paths_to_check:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert (
                        alias.name not in FORBIDDEN_RUNTIME_IMPORTS
                        and top not in FORBIDDEN_RUNTIME_IMPORTS
                    ), f"{path.name} imports forbidden module {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert (
                    node.module not in FORBIDDEN_RUNTIME_IMPORTS
                    and top not in FORBIDDEN_RUNTIME_IMPORTS
                ), f"{path.name} imports from forbidden module {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in {"urlopen", "create_connection", "system", "popen"}
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in {"urlopen", "create_connection", "popen"}


# --- 2. Positive ST01 & parent T01 fixture verification ---------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[case["id"] for case in ST01_CASES])
def test_st01_positive_cases_and_invariants(case: dict[str, Any]) -> None:
    doc = _build_panel_for_case(CASES_DATA, case)
    _assert_case_document(doc, case, CASES_DATA)


@pytest.mark.parametrize("case", PARENT_CASES, ids=[case["id"] for case in PARENT_CASES])
def test_parent_t01_fixture_cases_replay_cleanly(case: dict[str, Any]) -> None:
    doc = _build_panel_for_case(PARENT_FIXTURE_DATA, case)
    _assert_case_document(doc, case, PARENT_FIXTURE_DATA)


@pytest.mark.parametrize("entry", ST01_ROUTES, ids=[entry["id"] for entry in ST01_ROUTES])
def test_st01_route_cases(entry: dict[str, Any]) -> None:
    path = _resolve_path(entry["path"], CASES_DATA["selection_key"])
    exp = entry["expected"]
    if exp["valid"]:
        route = model.parse_evidence_route(path)
        assert route.canonical_query() == exp["canonical_query"], entry["id"]
    else:
        expected_exc = (
            model.EvidenceSecurityError
            if exp.get("security_error")
            else model.EvidenceContractError
        )
        with pytest.raises(expected_exc):
            model.parse_evidence_route(path)


@pytest.mark.parametrize("entry", ST01_STATES, ids=[entry["id"] for entry in ST01_STATES])
def test_st01_boundary_state_cases(entry: dict[str, Any]) -> None:
    result = model.classify_boundary_state(**entry["input"])
    exp = entry["expected"]
    assert result["status"] == exp["status"], entry["id"]
    assert result["aria"]["aria_live"] == exp["politeness"], entry["id"]
    assert result["aria_busy"] is exp["aria_busy"], entry["id"]
    assert result["aria"]["aria_atomic"] is True, entry["id"]


def test_parent_t01_routes_states_and_base_immutability() -> None:
    for entry in PARENT_ROUTES:
        path = _resolve_path(entry["path"], PARENT_FIXTURE_DATA["selection_key"])
        exp = entry["expected"]
        if exp["valid"]:
            assert model.parse_evidence_route(path).canonical_query() == exp["canonical_query"]
        else:
            expected_exc = (
                model.EvidenceSecurityError
                if exp.get("security_error")
                else model.EvidenceContractError
            )
            with pytest.raises(expected_exc):
                model.parse_evidence_route(path)

    for entry in PARENT_STATES:
        result = model.classify_boundary_state(**entry["input"])
        exp = entry["expected"]
        assert result["status"] == exp["status"]
        assert result["aria"]["aria_live"] == exp["politeness"]
        assert result["aria_busy"] is exp["aria_busy"]
        assert result["aria"]["aria_atomic"] is True

    st01_snapshot = copy.deepcopy(CASES_DATA["base"])
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA["base"])
    for case in ST01_CASES:
        _build_panel_for_case(CASES_DATA, case)
    for case in PARENT_CASES:
        _build_panel_for_case(PARENT_FIXTURE_DATA, case)
    assert CASES_DATA["base"] == st01_snapshot
    assert PARENT_FIXTURE_DATA["base"] == parent_snapshot


# --- 3. Fail-closed negative controls ---------------------------------------


@pytest.mark.parametrize(
    "control", ST01_CONTROLS, ids=[control["id"] for control in ST01_CONTROLS]
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    assert _evaluate_control(control) is True


# --- 4. Package-specific invariants & testing requirements ------------------


def test_invariant_authorized_panel_retains_all_uncertainty_labels_without_upgrade() -> None:
    """Authorized panel retains every explicit uncertainty label and never upgrades tiers."""
    payload = copy.deepcopy(CASES_DATA["base"])
    payload["device"]["sources"]["degraded_src"] = {
        "source_kind": "mdm",
        "source_type": "management_profile",
        "status": "partial",
        "refreshed_at": "2026-03-01T00:00:00Z",
        "expected": True,
    }
    payload["device"]["claims"] = [
        {
            "claim_id": "c_unc_1",
            "field": "cpu.cores",
            "value": 8,
            "source_id": "fleet",
            "source_record_id": "flt-unc-1",
            "observed_at": None,
            "ingested_at": "2026-03-09T10:00:00Z",
            "confidence_tier": "evidence_backed",
            "precision": "rounded",
            "catalog_match": {
                "status": "unresolved",
                "catalog_id": "uad-hw-prod:example-silicon/model-x100",
                "match_confidence": "evidence_backed",
                "revision_status": "unknown",
                "revision_label": None,
            },
            "retention_tombstone": {
                "tombstone_id": "tomb-synthetic-all-1",
                "record_class": "raw_data",
                "reason": "expired_ttl",
                "effective_at": "2026-03-08T00:00:00Z",
                "accessible": False,
            },
            "evidence": {
                "raw_ref_id": "ref_synthetic_unc_1",
                "expires_at": "2026-03-05T00:00:00Z",
                "collector_version": "fleet-synthetic-1.0.0",
                "schema_version": "1.0.0",
                "payload_sha256": "sha256:synthetic-unc-1",
            },
        },
        {
            "claim_id": "c_unc_2",
            "field": "cpu.cores",
            "value": 16,
            "source_id": "osquery",
            "source_record_id": "osq-unc-2",
            "observed_at": "2026-03-09T10:00:00Z",
            "ingested_at": "2026-03-09T10:00:05Z",
            "confidence_tier": "public_spec",
            "precision": "exact",
            "evidence": {
                "raw_ref_id": "ref_synthetic_unc_2",
                "expires_at": "2026-03-01T00:00:00Z",
                "collector_version": "osquery-synthetic-1.0.0",
                "schema_version": "1.0.0",
                "payload_sha256": "sha256:synthetic-unc-2",
            },
        },
        {
            "claim_id": "c_unc_tie_a",
            "field": "model",
            "value": "Model A",
            "source_id": "fleet",
            "source_record_id": "flt-tie-1",
            "observed_at": "2026-03-09T10:00:00Z",
            "ingested_at": "2026-03-09T10:00:05Z",
            "confidence_tier": "unknown",
            "precision": "unknown",
            "evidence": {
                "raw_ref_id": None,
                "expires_at": None,
                "collector_version": "fleet-synthetic-1.0.0",
                "schema_version": "1.0.0",
            },
        },
        {
            "claim_id": "c_unc_tie_b",
            "field": "model",
            "value": "Model B",
            "source_id": "osquery",
            "source_record_id": "osq-tie-2",
            "observed_at": "2026-03-09T10:00:00Z",
            "ingested_at": "2026-03-09T10:00:05Z",
            "confidence_tier": "unknown",
            "precision": "unknown",
            "evidence": {
                "raw_ref_id": None,
                "expires_at": None,
                "collector_version": "osquery-synthetic-1.0.0",
                "schema_version": "1.0.0",
            },
        },
        {
            "claim_id": "c_unc_unsup",
            "field": "gpu.model",
            "value": None,
            "unsupported": True,
            "source_id": "degraded_src",
            "source_record_id": "mdm-unsup-1",
            "observed_at": "2026-03-09T10:00:00Z",
            "ingested_at": "2026-03-09T10:00:05Z",
            "confidence_tier": "evidence_backed",
            "precision": "unknown",
            "evidence": {
                "raw_ref_id": None,
                "expires_at": None,
                "collector_version": "mdm-synthetic-1.0.0",
                "schema_version": "1.0.0",
            },
        },
    ]

    doc = model.build_source_evidence_panel(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert doc["access"]["status"] == "authorized"
    details = doc["content"]["panel"]["details"]
    assert details is not None

    observed_labels = {
        lbl for f in details["fields"] for lbl in f["uncertainty"]["labels"]
    }
    assert observed_labels == set(model.UNCERTAINTY_MESSAGES)

    # Confirm neither evidence_backed nor public_spec is ever promoted to verified.
    cpu_field = _field(doc, "cpu.cores")
    assert cpu_field["display_value"] is None
    assert cpu_field["conflict"]["status"] == "conflicting"
    assert cpu_field["conflict"]["coerced"] is False
    assert cpu_field["confidence"]["verification_state"] == "conflicting"
    tiers_and_states = {
        c["claim_id"]: (c["confidence"]["tier"], c["confidence"]["verification_state"])
        for c in cpu_field["claims"]
    }
    assert tiers_and_states == {
        "c_unc_1": ("evidence_backed", "unverified"),
        "c_unc_2": ("public_spec", "unverified"),
    }
    # Tombstone takes precedence over expired status when both are present.
    c_unc_1_ev = next(c for c in cpu_field["claims"] if c["claim_id"] == "c_unc_1")["evidence"]
    assert c_unc_1_ev["raw_ref_status"] == "tombstoned"
    assert c_unc_1_ev["raw_ref_id"] is None
    assert c_unc_1_ev["inaccessible"] is True
    assert "ref_synthetic_unc_1" not in json.dumps(doc)
    assert "ref_synthetic_unc_2" not in json.dumps(doc)


def test_invariant_every_forbidden_raw_and_identity_field_is_stripped() -> None:
    """Every FORBIDDEN_CLAIM_AND_RAW_FIELDS key and private-normalized key is withheld."""
    payload = copy.deepcopy(CASES_DATA["base"])
    sentinels: list[str] = []
    for idx, key in enumerate(sorted(model.FORBIDDEN_CLAIM_AND_RAW_FIELDS)):
        if key == "tenant_id":
            # Matching tenant_id on claim must still be stripped from output.
            payload["device"]["claims"][0][key] = CASES_DATA["tenants"]["tenant_a"]
            continue
        sentinel = f"SYNTHETIC-FORBIDDEN-{idx:02d}-{key.upper()}"
        sentinels.append(sentinel)
        payload["device"]["claims"][0][key] = sentinel

    # Also test normalized private key spelling (camelCase / hyphenated in shell_security).
    payload["device"]["claims"][0]["evidence"]["rawPayload"] = "SYNTHETIC-CAMEL-RAW-PAYLOAD"
    payload["device"]["claims"][0]["evidence"]["Hardware-Serial"] = "SYNTHETIC-HYPHEN-SERIAL"
    sentinels.extend(["SYNTHETIC-CAMEL-RAW-PAYLOAD", "SYNTHETIC-HYPHEN-SERIAL"])

    doc = model.build_source_evidence_panel(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    claim = _field(doc, "cpu.cores")["claims"][0]
    assert claim["evidence"]["raw_returned"] is False
    assert claim["evidence"]["raw_excerpt_hidden"] is True
    assert set(model.FORBIDDEN_CLAIM_AND_RAW_FIELDS) <= set(claim["withheld_fields"])
    assert "rawPayload" in claim["withheld_fields"]
    assert "Hardware-Serial" in claim["withheld_fields"]

    serialized = json.dumps(doc)
    for sentinel in sentinels:
        assert sentinel not in serialized
    assert CASES_DATA["tenants"]["tenant_a"] not in serialized
    shell_security.assert_no_private_keys(doc["content"], "all_forbidden_fields")

    # Unknown non-forbidden key spelling must still fail closed.
    unknown_key_payload = copy.deepcopy(CASES_DATA["base"])
    unknown_key_payload["device"]["claims"][0]["evidence"]["rawExcerpt"] = "SYNTHETIC-UNKNOWN"
    with pytest.raises(model.EvidenceContractError):
        model.build_source_evidence_panel(
            unknown_key_payload,
            path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
            current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            now=CASES_DATA["now"],
        )


def test_synthetic_hidden_raw_multiple_sources_and_tombstone_combined() -> None:
    """Testing requirement: hidden raw excerpt + multiple sources + inaccessible retention tombstone."""
    payload = copy.deepcopy(CASES_DATA["base"])
    payload["device"]["sources"]["mdm"] = {
        "source_kind": "mdm",
        "source_type": "management_profile",
        "status": "ok",
        "refreshed_at": "2026-03-09T23:20:00Z",
        "expected": True,
    }
    payload["device"]["claims"] = [
        {
            "claim_id": "c_req_fleet",
            "field": "os_version",
            "value": "26.0.1",
            "source_id": "fleet",
            "source_record_id": "flt-req-1",
            "observed_at": "2026-03-09T08:00:00+02:00",
            "ingested_at": "2026-03-09T09:15:00Z",
            "confidence_tier": "evidence_backed",
            "precision": "exact",
            "raw_payload": "{\"raw\": \"SYNTHETIC-HIDDEN-REQ-FLEET\"}",
            "retention_tombstone": {
                "tombstone_id": "tomb-synthetic-req-1",
                "record_class": "raw_data",
                "reason": "expired_ttl",
                "effective_at": "2026-03-09T12:00:00Z",
                "accessible": False,
            },
            "evidence": {
                "raw_ref_id": "ref_synthetic_req_fleet",
                "expires_at": "2026-06-01T00:00:00Z",
                "collector_version": "fleet-synthetic-1.0.0",
                "schema_version": "1.0.0",
                "payload_sha256": "sha256:synthetic-req-fleet",
                "raw_excerpt": "SYNTHETIC-EXCERPT-REQ-FLEET",
            },
        },
        {
            "claim_id": "c_req_mdm",
            "field": "os_version",
            "value": "26.2.0",
            "source_id": "mdm",
            "source_record_id": "mdm-req-2",
            "observed_at": "2026-03-09T07:00:00Z",
            "ingested_at": "2026-03-09T07:05:00Z",
            "confidence_tier": "evidence_backed",
            "precision": "exact",
            "retention_tombstone": {
                "tombstone_id": "tomb-synthetic-req-2",
                "record_class": "projected_history",
                "reason": "expired_consent",
                "effective_at": "2026-03-09T13:00:00Z",
                "accessible": False,
            },
            "evidence": {
                "raw_ref_id": "ref_synthetic_req_mdm",
                "expires_at": "2026-06-01T00:00:00Z",
                "collector_version": "mdm-synthetic-1.0.0",
                "schema_version": "1.0.0",
                "payload_sha256": "sha256:synthetic-req-mdm",
            },
        },
        {
            "claim_id": "c_req_osquery",
            "field": "os_version",
            "value": "26.1.0",
            "source_id": "osquery",
            "source_record_id": "osq-req-3",
            "observed_at": None,
            "ingested_at": "2026-03-09T10:00:00Z",
            "confidence_tier": "public_spec",
            "precision": "exact",
            "evidence": {
                "raw_ref_id": "ref_synthetic_req_osquery",
                "expires_at": "2026-06-01T00:00:00Z",
                "collector_version": "osquery-synthetic-1.0.0",
                "schema_version": "1.0.0",
                "payload_sha256": "sha256:synthetic-req-osquery",
            },
        },
    ]

    doc = model.build_source_evidence_panel(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    os_field = _field(doc, "os_version")
    assert os_field["source_count"] == 3
    assert os_field["claim_count"] == 3
    assert os_field["display_value"] is None
    assert os_field["conflict"]["has_conflict"] is True
    assert os_field["conflict"]["status"] == "conflicting"
    assert os_field["conflict"]["coerced"] is False
    # Only accessible values participate in distinct_values (projected_history c_req_mdm withheld).
    assert [entry["value"] for entry in os_field["conflict"]["distinct_values"]] == [
        "26.0.1",
        "26.1.0",
    ]
    assert set(os_field["uncertainty"]["labels"]) >= {
        "source_conflict",
        "inaccessible_tombstone",
        "unknown_observed_time",
        "unverified_claim",
    }

    # Deterministic order: observed_at ASC NULLS LAST -> fleet (06:00Z), mdm (07:00Z), osquery (None).
    claims = os_field["claims"]
    assert [c["claim_id"] for c in claims] == [
        "c_req_fleet",
        "c_req_mdm",
        "c_req_osquery",
    ]
    assert claims[0]["timestamps"]["observed_at"] == "2026-03-09T06:00:00Z"
    assert claims[0]["timestamps"]["ingest_lag_seconds"] == 11700
    assert claims[0]["timestamps"]["late_arrival"] is True
    assert claims[0]["evidence"]["raw_ref_id"] is None
    assert claims[0]["evidence"]["lineage_preserved"] is True

    assert claims[1]["value"] is None
    assert claims[1]["value_accessible"] is False
    assert claims[1]["evidence"]["raw_ref_id"] is None
    assert claims[1]["evidence"]["tombstone"]["record_class"] == "projected_history"

    assert claims[2]["timestamps"]["observed_at"] is None
    assert claims[2]["timestamps"]["observed_time_status"] == "unknown"
    assert claims[2]["evidence"]["raw_ref_id"] == "ref_synthetic_req_osquery"

    serialized = json.dumps(doc)
    for secret in (
        "SYNTHETIC-HIDDEN-REQ-FLEET",
        "SYNTHETIC-EXCERPT-REQ-FLEET",
        "ref_synthetic_req_fleet",
        "ref_synthetic_req_mdm",
    ):
        assert secret not in serialized


def test_access_gate_runs_before_payload_validation_on_denial() -> None:
    """Denied membership or tenant mismatch must fail closed before inner claim validation."""
    payload = copy.deepcopy(CASES_DATA["base"])
    payload["membership"]["status"] = "revoked"
    # Inject invalid sources and claims that would raise EvidenceContractError if reached.
    payload["device"]["sources"] = {}
    payload["device"]["claims"] = [
        {
            "bad": "shape",
            "raw_excerpt": "SYNTHETIC-STALE-DENIED-EXCERPT",
        }
    ]

    doc = model.build_source_evidence_panel(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert doc["access"]["status"] == "denied"
    assert doc["access"]["code"] == access.DENIAL_REVOKED
    assert doc["content"] == {
        "state": "denied",
        "panel": None,
        "fields": [],
        "sources": [],
        "caveats": [
            {
                "code": access.DENIAL_REVOKED,
                "message": doc["access"]["message"],
            }
        ],
    }
    serialized = json.dumps(doc)
    assert "SYNTHETIC-STALE-DENIED-EXCERPT" not in serialized
    assert CASES_DATA["tenants"]["tenant_a"] not in serialized


def test_deterministic_ordering_input_shuffling_and_boundary_edges() -> None:
    """Deterministic ordering holds under random shuffling; capacity & time boundaries hold."""
    cases_by_id = {case["id"]: case for case in ST01_CASES}
    multi = cases_by_id["multi-source-three-sources-and-filters"]
    payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), multi["patch"])
    path = _resolve_path(multi["path"], CASES_DATA["selection_key"])

    baseline = model.build_source_evidence_panel(
        payload,
        path=path,
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    shuffled = copy.deepcopy(payload)
    random.Random(1164).shuffle(shuffled["device"]["claims"])
    rebuilt = model.build_source_evidence_panel(
        shuffled,
        path=path,
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert rebuilt == baseline

    # Exact MAX_SOURCES (10) and MAX_CLAIMS (200) succeed; MAX_CLAIMS + 1 fails closed.
    cap_payload = copy.deepcopy(CASES_DATA["base"])
    cap_payload["device"]["sources"] = {
        f"syn_src_{idx:02d}": {
            "source_kind": "fleet",
            "source_type": "agent_inventory",
            "status": "ok",
            "refreshed_at": "2026-03-09T23:00:00Z",
            "expected": True,
        }
        for idx in range(model.MAX_SOURCES)
    }
    cap_payload["device"]["claims"] = [
        {
            "claim_id": f"c_cap_{idx:03d}",
            "field": "cpu.cores",
            "value": 8,
            "source_id": f"syn_src_{idx % model.MAX_SOURCES:02d}",
            "source_record_id": f"rec-{idx:03d}",
            "observed_at": "2026-03-09T10:00:00Z",
            "ingested_at": "2026-03-09T10:00:10Z",
            "confidence_tier": "verified",
            "precision": "exact",
            "evidence": {
                "raw_ref_id": None,
                "expires_at": None,
                "collector_version": "fleet-synthetic-1.0.0",
                "schema_version": "1.0.0",
            },
        }
        for idx in range(model.MAX_CLAIMS)
    ]
    cap_doc = model.build_source_evidence_panel(
        cap_payload,
        path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert len(cap_doc["content"]["sources"]) == model.MAX_SOURCES
    assert cap_doc["content"]["panel"]["summary"]["total_claims"] == model.MAX_CLAIMS

    over_cap = copy.deepcopy(cap_payload)
    over_cap["device"]["claims"].append(
        {
            **cap_payload["device"]["claims"][0],
            "claim_id": "c_cap_overflow",
        }
    )
    with pytest.raises(model.EvidenceContractError):
        model.build_source_evidence_panel(
            over_cap,
            path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
            current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            now=CASES_DATA["now"],
        )

    # Expiry boundary: expires_at == now is expired; expires_at > now is available.
    boundary_payload = copy.deepcopy(CASES_DATA["base"])
    boundary_payload["device"]["claims"][0]["evidence"]["expires_at"] = CASES_DATA["now"]
    expired_at_now = model.build_source_evidence_panel(
        boundary_payload,
        path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    exp_ev = _field(expired_at_now, "cpu.cores")["claims"][0]["evidence"]
    assert exp_ev["expired"] is True
    assert exp_ev["raw_ref_id"] is None

    # Integer epoch `now` and negative threshold / bool rejections.
    now_epoch = int(datetime(2026, 3, 10, 0, 0, tzinfo=timezone.utc).timestamp())
    epoch_doc = model.build_source_evidence_panel(
        copy.deepcopy(CASES_DATA["base"]),
        path=f"/devices/{CASES_DATA['selection_key']}/evidence/source?panel=open",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=now_epoch,
    )
    assert epoch_doc["content"]["state"] == "ready"

    for bad_kwargs in (
        {"stale_after_seconds": -1},
        {"stale_after_seconds": True},
        {"late_threshold_seconds": -1},
        {"late_threshold_seconds": False},
        {"on_demand": "yes"},
    ):
        with pytest.raises(model.EvidenceContractError):
            model.build_source_evidence_panel(
                copy.deepcopy(CASES_DATA["base"]),
                path=f"/devices/{CASES_DATA['selection_key']}/evidence/source",
                current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
                now=CASES_DATA["now"],
                **bad_kwargs,  # type: ignore[arg-type]
            )


# --- 5. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["contract"] == "e15-12-evidence-source"
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False

    assert report["exercised"] == {
        "st01_positive_cases": 24,
        "st01_route_cases": 8,
        "st01_boundary_states": 7,
        "st01_negative_controls": 55,
        "parent_t01_cases": 17,
        "parent_t01_routes": 8,
        "parent_t01_states": 7,
        "route_security_controls": 13,
        "route_contract_controls": 11,
        "payload_validation_controls": 23,
        "fixture_validation_controls": 5,
        "denial_privacy_controls": 1,
        "raw_redaction_controls": 1,
        "passive_only_controls": 1,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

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
