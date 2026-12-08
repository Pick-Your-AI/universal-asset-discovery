"""Offline stdlib-only contract verification suite for UAD-E15-WP16-T01-ST02 (#1172).

Verifies the E15-16 Dashboard Tenant-Scoped Bounded Export contract
(``docs/architecture/contracts/e15-16-export-download.md``) and parent T01
implementation
(``apps/dashboard/export/download/e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py``)
against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/export/download/``, #1171) and parent T01 fixtures
(``apps/dashboard/export/download/fixtures.json``, #1149) using Python 3.12+
standard library only (plus pytest), 100% offline.

Package-specific invariant verified:
    Mask restricted fields, prevent spreadsheet formula evaluation and display
    receipt provenance; no cross-tenant sharing.

Testing requirements verified:
    Synthetic formula-like value, actor scope, revoked export and size cap.

Records explicit unexercised capabilities (including ``unknown``, ``not_run``,
and ``not_supported`` states) and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
import csv
import importlib.util
import io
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
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E15-WP16-T01-ST02"
ISSUE_NUMBER = 1172
PARENT_WORK_ITEM_ID = "UAD-E15-WP16-T01"
PARENT_ISSUE_NUMBER = 1149
SIBLING_WORK_ITEM_ID = "UAD-E15-WP16-T01-ST01"
SIBLING_ISSUE_NUMBER = 1171

PACKAGE_INVARIANT = (
    "Mask restricted fields, prevent spreadsheet formula evaluation and display "
    "receipt provenance; no cross-tenant sharing."
)

EXPORT_MODULE_KEY = "uad_e15_wp16_st02_export_download"
EXPORT_MODULE_PATH = (
    ROOT
    / "apps"
    / "dashboard"
    / "export"
    / "download"
    / "e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py"
)


def _load_module(unique_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


export_mod = _load_module(EXPORT_MODULE_KEY, EXPORT_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

EXPORT_DIR = ROOT / "apps" / "dashboard" / "export" / "download"
PARENT_FIXTURE_PATH = EXPORT_DIR / "fixtures.json"
PARENT_TEST_PATH = EXPORT_DIR / "test_e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "export" / "download"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp16_st01_export.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-16-export-download.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP16-T01-ST02.md"

CASES_DATA = export_mod.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA = export_mod.load_fixture(ST01_CONTROLS_PATH)
PARENT_FIXTURE_DATA = export_mod.load_fixture(PARENT_FIXTURE_PATH)

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "ExportContractError": export_mod.ExportContractError,
    "ExportValidationError": export_mod.ExportValidationError,
    "ExportSecurityError": export_mod.ExportSecurityError,
}

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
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
        "schedule_compute",
        "start_benchmark",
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

EXPECTED_RESTRICTED_FIELDS: frozenset[str] = frozenset(
    {
        "serial_number",
        "unit_serial",
        "device_uuid",
        "udid",
        "enrollment_id",
        "hostname",
        "ip_address",
        "mac_address",
        "local_username",
        "email",
        "account_id",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-BROWSER-DOM-CSS",
        "area": "browser_dom_and_css_contrast",
        "status": "not_run",
        "detail": (
            "No browser, DOM rendering, or computed CSS contrast measurement runs in "
            "offline stdlib verification; WCAG 2.2 AA semantics are verified on the "
            "shell and export view-model contracts."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-16-export-download.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-DOWNLOAD",
        "area": "live_http_api_and_file_download",
        "status": "not_run",
        "detail": (
            "No live HTTP endpoint, session cookie store, or browser file download "
            "stream is invoked; exports run offline on synthetic fixtures in memory."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-16-export-download.md",
        "contract_keyword": "No live API calls or real file downloads",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog RLS and "
            "persistence are not executed offline; unit-specific export confinement "
            "to user_data is verified at the contract and dataset allowlist boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Real hardware and OS collector platform-matrix compatibility entries "
            "remain not-yet-verified across desktop and mobile endpoints."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-PATH",
        "area": "nested_contract_directory_layout",
        "status": "not_run",
        "detail": (
            "Delivered at globally unique basename "
            "tests/contracts/test_e15_wp16_st02_verify_export_contract.py with zero "
            "__init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-16-export-download.md",
        "contract_keyword": "tests/contracts/uad/e15/export/download/",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-OPT-IN-AND-COLLECTOR-EXEC",
        "area": "compute_participation_and_collector_execution",
        "status": "not_supported",
        "detail": (
            "Bounded export is strictly passive (read_only=true, passive_only=true, "
            "synchronous_collector_execution=false, actions=[]); collector execution "
            "and compute participation are unsupported here and require separate opt-in "
            "under ADR 0002."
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


def _actor(data: dict[str, Any], key: str):
    return export_mod.ActorScope.from_mapping(data["actors"][key])


def _parsed_rows(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    if bundle["format"] == "csv":
        return list(csv.DictReader(io.StringIO(bundle["payload_text"])))
    parsed = json.loads(bundle["payload_text"])
    assert list(parsed["fields"]) == list(bundle["selected_fields"])
    return list(parsed["rows"])


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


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


def _assert_no_unneutralized_formulas(rows: list[dict[str, Any]]) -> None:
    for row in rows:
        for val in row.values():
            if isinstance(val, str) and val:
                assert not val.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")), val
                for line in val.splitlines():
                    assert not line.lstrip(" \t").startswith(("=", "+", "-", "@")), val


def _evaluate_st01_export_case(case: dict[str, Any]) -> bool:
    records_key = case.get("records_key", case["dataset"])
    records = CASES_DATA["datasets"][records_key]
    expected = case["expected"]

    kwargs: dict[str, Any] = {
        "actor": _actor(CASES_DATA, case["actor"]),
        "records": records,
        "dataset": case["dataset"],
        "export_format": case["format"],
        "selected_fields": case.get("selected_fields"),
    }
    if "max_rows" in case:
        kwargs["max_rows"] = case["max_rows"]
    if "max_bytes" in case:
        kwargs["max_bytes"] = case["max_bytes"]

    bundle = export_mod.generate_bounded_export(**kwargs)
    assert export_mod.verify_export_receipt(bundle) == [], case["id"]

    receipt = bundle["receipt_provenance"]
    assert receipt["plane"] == "private_user_device"
    assert receipt["collection"] == "user_data"
    assert bundle["raw_returned"] is expected["raw_returned"] is False
    assert receipt["raw_returned"] is False
    assert bundle["truncated"] is expected["truncated"]
    assert receipt["counts"]["truncated"] is expected["truncated"]
    assert len(bundle["rows"]) == expected["row_count"]
    assert bundle["masked_fields"] == expected["masked_fields"]
    assert bundle["withheld_fields"] == expected["withheld_fields"]
    assert receipt["formula_cells_neutralized"] == expected["formula_cells_neutralized"]
    assert bundle["omissions"] == expected["omissions"]

    actual_warning_codes = {w["code"] for w in bundle["warnings"]}
    assert actual_warning_codes == set(expected["warning_codes"]), case["id"]
    for warning in bundle["warnings"]:
        assert warning["non_color_only"] is True
        assert warning["icon"]
        assert warning["label"]

    if "max_rows" in case:
        assert len(bundle["rows"]) <= case["max_rows"]
    if "max_bytes" in case:
        assert bundle["byte_size"] <= case["max_bytes"]

    if "selection_keys" in expected:
        assert [r["selection_key"] for r in bundle["rows"]] == expected["selection_keys"]
    if "observation_ids" in expected:
        assert [r["observation_id"] for r in bundle["rows"]] == expected["observation_ids"]

    payload_text = bundle["payload_text"]
    for forbidden in expected.get("forbidden_output_substrings", ()):
        assert forbidden not in payload_text, f"{case['id']}: leaked {forbidden!r}"

    parsed = _parsed_rows(bundle)
    assert len(parsed) == expected["row_count"]
    for row in parsed:
        for masked_field in expected["masked_fields"]:
            assert row[masked_field] == export_mod.MASK_VALUE
    _assert_no_unneutralized_formulas(parsed)

    by_key = {r["selection_key"]: r for r in parsed}
    for sel_key, expected_cells in expected.get("neutralized_cells", {}).items():
        assert sel_key in by_key
        for col, expected_val in expected_cells.items():
            assert by_key[sel_key][col] == expected_val

    receipts_by_key = {r["selection_key"]: r for r in receipt["source_receipts"]}
    rows_by_key = {r["selection_key"]: r for r in bundle["rows"]}
    for sel_key, ts_exp in expected.get("row_timestamps", {}).items():
        if "observed_at" in ts_exp:
            assert rows_by_key[sel_key]["observed_at"] == ts_exp["observed_at"]
            assert receipts_by_key[sel_key]["observed_at"] == ts_exp["observed_at"]
        if "ingested_at" in ts_exp:
            assert rows_by_key[sel_key]["ingested_at"] == ts_exp["ingested_at"]
            assert receipts_by_key[sel_key]["ingested_at"] == ts_exp["ingested_at"]
        assert receipts_by_key[sel_key]["observed_time_status"] == ts_exp["observed_time_status"]
        assert rows_by_key[sel_key]["verification_state"] == ts_exp["verification_state"]
        assert receipts_by_key[sel_key]["unverified"] is ts_exp["unverified"]

    return True


def _evaluate_st01_lifecycle_case(case: dict[str, Any]) -> bool:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    records_by_tenant = {
        tenant_a: CASES_DATA["datasets"]["devices"],
        tenant_b: CASES_DATA["datasets"]["tenant_b_devices"],
    }
    ctrl = export_mod.ExportDownloadController(
        actor=_actor(CASES_DATA, case["actor"]),
        records_by_tenant=records_by_tenant,
        clock_now=CASES_DATA["now"],
    )
    expected = case["expected"]

    if case["id"] == "controller-complete-and-verify-receipt":
        job = ctrl.request_export(
            export_id=case["export_id"],
            dataset=case["dataset"],
            export_format=case["format"],
        )
        assert job.state == "ready"
        bundle = ctrl.download_export(case["export_id"])
        assert bundle["state"] == expected["final_state"]
        assert len(bundle["rows"]) == expected["row_count"]
        assert bundle["raw_returned"] is expected["raw_returned"]
        assert export_mod.verify_export_receipt(bundle) == []
        for forbidden in expected["forbidden_output_substrings"]:
            assert forbidden not in bundle["payload_text"]
        assert tenant_b not in json.dumps(bundle)
        return True

    if case["id"] == "controller-tenant-swap-epoch-fencing":
        ctrl.set_cursor(case["cursor"])
        assert ctrl.cursor == case["cursor"]
        ctrl.swap_tenant(_actor(CASES_DATA, case["swap_actor"]))
        assert ctrl.tenant_epoch == expected["new_epoch"]
        assert ctrl.cursor is expected["cursor_after_swap"]
        accepted = ctrl.receive_async_export(
            tenant_epoch=case["stale_epoch"],
            request_tenant_id=tenant_a,
            payload={"rows": ["stale-synthetic"]},
        )
        assert accepted is expected["async_accepted"]
        assert ctrl.discarded_stale_responses == expected["discarded_stale_responses"]
        return True

    raise AssertionError(f"Unhandled lifecycle case: {case['id']!r}")


def _evaluate_st01_boundary_case(case: dict[str, Any]) -> bool:
    records = [] if case.get("empty_records") else CASES_DATA["datasets"]["devices"]
    expected = case["expected"]
    view = export_mod.build_export_view(
        actor=_actor(CASES_DATA, case["actor"]),
        records=records,
        export_state=case["export_state"],
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["status"] == expected["access"]
    assert view["boundary"]["status"] == expected["boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == expected["politeness"]
    assert view["boundary"]["aria_busy"] is expected["aria_busy"]
    if "row_count" in expected:
        assert len(view["export"]["rows"]) == expected["row_count"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    assert view["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "raw_export_allowed": False,
        "synchronous_collector_execution": False,
        "actions": [],
    }
    assert not (_collect_keys(view) & FORBIDDEN_PASSIVE_KEYS)
    return True


def _evaluate_revocation_control(ctrl_case: dict[str, Any]) -> bool:
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    tenant_b = CONTROLS_DATA["tenants"]["tenant_b"]
    records_by_tenant = {
        tenant_a: CASES_DATA["datasets"]["devices"],
        tenant_b: [CONTROLS_DATA["cross_tenant_record"]],
    }
    ctrl = export_mod.ExportDownloadController(
        actor=_actor(CONTROLS_DATA, ctrl_case["actor"]),
        records_by_tenant=records_by_tenant,
        clock_now=CONTROLS_DATA["now"],
    )
    op = ctrl_case["operation"]
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]

    if op == "revoke_export":
        ctrl.request_export(export_id=ctrl_case["export_id"], dataset="devices")
        revoked = ctrl.revoke_export(ctrl_case["export_id"], reason="synthetic_admin_revoke")
        assert revoked.state == ctrl_case["expected_job_state"]
        with pytest.raises(exc_type) as exc_info:
            ctrl.download_export(ctrl_case["export_id"])
    elif op == "invalidate_for_record":
        ctrl.request_export(export_id=ctrl_case["export_id"], dataset="devices")
        invalidated = ctrl.invalidate_exports_for_record(ctrl_case["deleted_record_id"])
        assert invalidated == [ctrl_case["export_id"]]
        with pytest.raises(exc_type) as exc_info:
            ctrl.download_export(ctrl_case["export_id"])
    elif op == "expire_export":
        ctrl.request_export(
            export_id=ctrl_case["export_id"],
            dataset="devices",
            expires_at=ctrl_case["expires_at"],
        )
        with pytest.raises(exc_type) as exc_info:
            ctrl.download_export(ctrl_case["export_id"], now=ctrl_case["download_now"])
    elif op in {"revoke_membership_after_request", "downgrade_scope_after_request"}:
        ctrl.request_export(export_id=ctrl_case["export_id"], dataset="devices")
        ctrl.actor = _actor(CONTROLS_DATA, ctrl_case["post_request_actor"])
        with pytest.raises(exc_type) as exc_info:
            ctrl.download_export(ctrl_case["export_id"])
        assert ctrl._jobs[ctrl_case["export_id"]].state == ctrl_case["expected_job_state"]
    elif op == "cross_tenant_lookup":
        ctrl.request_export(export_id=ctrl_case["export_id"], dataset="devices")
        ctrl.swap_tenant(_actor(CONTROLS_DATA, ctrl_case["other_actor"]))
        with pytest.raises(exc_type) as exc_missing:
            ctrl.download_export(ctrl_case["missing_export_id"])
        with pytest.raises(exc_type) as exc_info:
            ctrl.download_export(ctrl_case["export_id"])
        assert exc_info.value.code == exc_missing.value.code
        assert exc_info.value.http_status == exc_missing.value.http_status
    elif op == "cross_tenant_revoke":
        ctrl.request_export(export_id=ctrl_case["export_id"], dataset="devices")
        ctrl.swap_tenant(_actor(CONTROLS_DATA, ctrl_case["other_actor"]))
        with pytest.raises(exc_type) as exc_info:
            ctrl.revoke_export(ctrl_case["export_id"])
    elif op == "cross_tenant_record_injection":
        with pytest.raises(exc_type) as exc_info:
            export_mod.generate_bounded_export(
                actor=_actor(CONTROLS_DATA, ctrl_case["actor"]),
                records=[CONTROLS_DATA["cross_tenant_record"]],
            )
    else:
        raise AssertionError(f"Unhandled revocation/isolation op: {op!r}")

    assert exc_info.value.code == ctrl_case["expected_code"]
    assert exc_info.value.http_status == ctrl_case["expected_http_status"]
    return True


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay all scoped checks and return an auditable offline verification report."""
    export_results = [
        {"id": case["id"], "passed": _evaluate_st01_export_case(case)}
        for case in CASES_DATA["export_cases"]
    ]
    lifecycle_results = [
        {"id": case["id"], "passed": _evaluate_st01_lifecycle_case(case)}
        for case in CASES_DATA["lifecycle_cases"]
    ]
    url_results = []
    for case in CASES_DATA["url_cases"]:
        parsed = export_mod.parse_export_url(case["url"])
        url_results.append(
            {
                "id": case["id"],
                "passed": (
                    parsed.to_url() == case["expected_url"]
                    and export_mod.parse_export_url(parsed.to_url()) == parsed
                ),
            }
        )
    boundary_results = [
        {"id": case["id"], "passed": _evaluate_st01_boundary_case(case)}
        for case in CASES_DATA["boundary_cases"]
    ]

    revocation_results = [
        {"id": ctrl["id"], "passed": _evaluate_revocation_control(ctrl)}
        for ctrl in CONTROLS_DATA["revocation_and_isolation_controls"]
    ]

    total_controls = (
        len(CONTROLS_DATA["actor_denial_controls"])
        + len(CONTROLS_DATA["actor_mapping_controls"])
        + len(CONTROLS_DATA["revocation_and_isolation_controls"])
        + len(CONTROLS_DATA["view_denial_controls"])
        + len(CONTROLS_DATA["field_selection_controls"])
        + len(CONTROLS_DATA["bound_and_timestamp_controls"])
        + len(CONTROLS_DATA["url_controls"])
        + len(CONTROLS_DATA["receipt_tamper_controls"])
        + len(CONTROLS_DATA["fixture_loader_controls"])
    )

    all_passed = (
        all(item["passed"] for item in export_results)
        and all(item["passed"] for item in lifecycle_results)
        and all(item["passed"] for item in url_results)
        and all(item["passed"] for item in boundary_results)
        and all(item["passed"] for item in revocation_results)
    )

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp16_st02_verify_export_contract.py "
            "tests/contracts/test_e15_wp16_st01_export.py "
            "apps/dashboard/export/download/test_e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py"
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
            "st01_export_cases": len(export_results),
            "st01_lifecycle_cases": len(lifecycle_results),
            "st01_url_cases": len(url_results),
            "st01_boundary_cases": len(boundary_results),
            "st01_negative_controls": total_controls,
            "parent_t01_export_cases": len(PARENT_FIXTURE_DATA["export_cases"]),
            "parent_t01_url_cases": len(PARENT_FIXTURE_DATA["url_cases"]),
            "parent_t01_boundary_cases": len(PARENT_FIXTURE_DATA["boundary_cases"]),
        },
        "assertions_summary": {
            "restricted_fields_masked": True,
            "spreadsheet_formulas_neutralized": True,
            "receipt_provenance_verified": True,
            "no_cross_tenant_sharing": True,
            "actor_scope_and_purpose_enforced": True,
            "revoked_invalidated_expired_fail_closed": True,
            "row_and_byte_caps_enforced": True,
            "passive_discovery_only_no_compute": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and purity checks ------------


def test_sibling_artifacts_exist_and_contract_aligns() -> None:
    for required_file in (
        EXPORT_MODULE_PATH,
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
        EXPORT_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    assert EXPORT_MODULE_KEY in sys.modules
    assert "e15_wp16_provide_tenant_scoped_bounded_export_with_warnin" not in sys.modules or (
        sys.modules["e15_wp16_provide_tenant_scoped_bounded_export_with_warnin"] is not export_mod
    )

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "FIELD TABLE") == export_mod.render_field_table()
    assert _markdown_block(doc_text, "WARNING TABLE") == export_mod.render_warning_table()
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == export_mod.render_boundary_table()

    for group in ("export_cases", "url_cases", "boundary_cases"):
        for case in PARENT_FIXTURE_DATA[group]:
            assert case["id"] in doc_text, case["id"]

    readme_text = ST01_README_PATH.read_text(encoding="utf-8").lower()
    for token in ("synthetic", "cases.json", "negative-controls.json"):
        assert token in readme_text

    # AST purity check on the parent export module: no network/DB client imports.
    tree = ast.parse(EXPORT_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)

    # Secret hygiene check across all JSON fixtures.
    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"secret-like pattern matched in {fixture_path.name}"


# --- 2. Positive ST01 & parent T01 fixture replays --------------------------


@pytest.mark.parametrize("case", CASES_DATA["export_cases"], ids=lambda c: c["id"])
def test_st01_export_cases_pass_all_invariants(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_export_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["lifecycle_cases"], ids=lambda c: c["id"])
def test_st01_lifecycle_and_tenant_swap_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_lifecycle_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["url_cases"], ids=lambda c: c["id"])
def test_st01_valid_urls_round_trip(case: dict[str, Any]) -> None:
    parsed = export_mod.parse_export_url(case["url"])
    assert parsed.to_url() == case["expected_url"]
    assert export_mod.parse_export_url(parsed.to_url()) == parsed


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_st01_boundary_states_and_wcag_semantics(case: dict[str, Any]) -> None:
    assert _evaluate_st01_boundary_case(case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["export_cases"], ids=lambda c: c["id"])
def test_parent_t01_export_cases_replay_cleanly(case: dict[str, Any]) -> None:
    bundle = export_mod.generate_bounded_export(
        actor=_actor(PARENT_FIXTURE_DATA, case["actor"]),
        records=PARENT_FIXTURE_DATA["datasets"][case["dataset"]],
        dataset=case["dataset"],
        export_format=case["format"],
        selected_fields=case.get("selected_fields"),
        max_rows=case.get("max_rows"),
        max_bytes=case.get("max_bytes"),
    )
    assert export_mod.verify_export_receipt(bundle) == []
    assert bundle["raw_returned"] is False
    if "expected_row_count" in case:
        assert len(bundle["rows"]) == case["expected_row_count"]
    if "expected_masked_fields" in case:
        assert bundle["masked_fields"] == case["expected_masked_fields"]
    if "expected_withheld_fields" in case:
        assert bundle["withheld_fields"] == case["expected_withheld_fields"]
    if "expected_warning_codes" in case:
        assert {w["code"] for w in bundle["warnings"]} >= set(case["expected_warning_codes"])
    if "expected_truncated" in case:
        assert bundle["truncated"] is case["expected_truncated"]
    if "expected_utc_observed_at" in case:
        by_key = {r["selection_key"]: r for r in bundle["rows"]}
        assert by_key["dev_2123456789abcdef0123456789abcdef"]["observed_at"] == case["expected_utc_observed_at"]
    _assert_no_unneutralized_formulas(_parsed_rows(bundle))


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["url_cases"], ids=lambda c: c["id"])
def test_parent_t01_url_cases_replay_cleanly(case: dict[str, Any]) -> None:
    if "expected_url" in case:
        parsed = export_mod.parse_export_url(case["url"])
        assert parsed.to_url() == case["expected_url"]
        assert export_mod.parse_export_url(parsed.to_url()) == parsed
    else:
        with pytest.raises(export_mod.ExportContractError) as exc_info:
            export_mod.parse_export_url(case["url"])
        assert exc_info.value.code == case["expected_error"]


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_parent_t01_boundary_cases_replay_cleanly(case: dict[str, Any]) -> None:
    records = [] if case.get("empty_records") else PARENT_FIXTURE_DATA["datasets"]["devices"]
    view = export_mod.build_export_view(
        actor=_actor(PARENT_FIXTURE_DATA, case["actor"]),
        records=records,
        export_state=case["export_state"],
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["status"] == case["expected_access"]
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    if case["expected_access"] == "denied":
        assert view["access"]["code"] == case["expected_denial_code"]
        assert view["export"] is None
        assert view["receipt_provenance"] is None
        assert view["warnings"] == []
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()


def test_fixtures_and_receipts_are_never_mutated_by_replays() -> None:
    cases_snapshot = copy.deepcopy(CASES_DATA)
    controls_snapshot = copy.deepcopy(CONTROLS_DATA)
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA)

    for case in CASES_DATA["export_cases"]:
        _evaluate_st01_export_case(case)
    bundle = export_mod.generate_bounded_export(
        actor=_actor(CASES_DATA, "tenant_a_admin"),
        records=CASES_DATA["datasets"]["devices"],
    )
    bundle_snapshot = copy.deepcopy(bundle)
    assert export_mod.verify_export_receipt(bundle) == []
    assert bundle == bundle_snapshot
    assert CASES_DATA == cases_snapshot
    assert CONTROLS_DATA == controls_snapshot
    assert PARENT_FIXTURE_DATA == parent_snapshot


# --- 3. ST01 Negative controls ----------------------------------------------


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["actor_denial_controls"], ids=lambda c: c["id"])
def test_negative_control_actor_denials(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    kwargs: dict[str, Any] = {
        "actor": _actor(CONTROLS_DATA, ctrl_case["actor"]),
        "records": CASES_DATA["datasets"]["devices"],
    }
    if "client_tenant_id" in ctrl_case:
        kwargs["client_tenant_id"] = ctrl_case["client_tenant_id"]

    with pytest.raises(exc_type) as exc_info:
        export_mod.generate_bounded_export(**kwargs)
    assert exc_info.value.code == ctrl_case["expected_code"]
    assert exc_info.value.http_status == ctrl_case["expected_http_status"]


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["actor_mapping_controls"], ids=lambda c: c["id"])
def test_negative_control_actor_mapping_validation(ctrl_case: dict[str, Any]) -> None:
    with pytest.raises(export_mod.ExportSecurityError) as exc_info:
        export_mod.ActorScope.from_mapping(ctrl_case["mapping"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["revocation_and_isolation_controls"], ids=lambda c: c["id"]
)
def test_negative_control_revoked_expired_and_cross_tenant(ctrl_case: dict[str, Any]) -> None:
    assert _evaluate_revocation_control(ctrl_case) is True


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["view_denial_controls"], ids=lambda c: c["id"])
def test_negative_control_denied_views_fail_closed_with_zero_payload(ctrl_case: dict[str, Any]) -> None:
    view = export_mod.build_export_view(
        actor=_actor(CONTROLS_DATA, ctrl_case["actor"]),
        records=CASES_DATA["datasets"]["devices"],
        export_state=ctrl_case["export_state"],
        loading=ctrl_case["loading"],
        elapsed_ms=ctrl_case["elapsed_ms"],
        http_status=ctrl_case["http_status"],
    )
    assert view["access"]["status"] == ctrl_case["expected_access"]
    assert view["access"]["code"] == ctrl_case["expected_denial_code"]
    assert view["boundary"]["status"] == ctrl_case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == ctrl_case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is ctrl_case["expected_aria_busy"]
    assert view["export"] is None
    assert view["receipt_provenance"] is None
    assert view["warnings"] == []
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["field_selection_controls"], ids=lambda c: c["id"])
def test_negative_control_field_selection(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        export_mod.validate_field_selection(ctrl_case["dataset"], ctrl_case["fields"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["bound_and_timestamp_controls"], ids=lambda c: c["id"])
def test_negative_control_bounds_and_timestamps(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    op = ctrl_case["operation"]
    if op == "validate_bounds":
        kwargs: dict[str, Any] = {}
        if "max_rows" in ctrl_case:
            kwargs["max_rows"] = ctrl_case["max_rows"]
        if "max_bytes" in ctrl_case:
            kwargs["max_bytes"] = ctrl_case["max_bytes"]
        with pytest.raises(exc_type) as exc_info:
            export_mod.validate_export_bounds(**kwargs)
    elif op == "header_exceeds_bytes":
        with pytest.raises(exc_type) as exc_info:
            export_mod.generate_bounded_export(
                actor=_actor(CONTROLS_DATA, "tenant_a_admin"),
                records=CASES_DATA["datasets"]["devices"],
                selected_fields=ctrl_case["selected_fields"],
                max_bytes=ctrl_case["max_bytes"],
            )
    elif op == "normalize_timestamp":
        with pytest.raises(exc_type) as exc_info:
            export_mod.normalize_utc_instant(ctrl_case["timestamp"], field_name="observed_at")
    elif op == "expired_generation_window":
        with pytest.raises(exc_type) as exc_info:
            export_mod.generate_bounded_export(
                actor=_actor(CONTROLS_DATA, "tenant_a_admin"),
                records=CASES_DATA["datasets"]["devices"],
                generated_at=ctrl_case["generated_at"],
                expires_at=ctrl_case["expires_at"],
            )
    else:
        pytest.fail(f"Unhandled bound/timestamp op: {op!r}")
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["url_controls"], ids=lambda c: c["id"])
def test_negative_control_urls(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        export_mod.parse_export_url(ctrl_case["url"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["receipt_tamper_controls"], ids=lambda c: c["id"])
def test_negative_control_receipt_tampering(ctrl_case: dict[str, Any]) -> None:
    baseline = export_mod.generate_bounded_export(
        actor=_actor(CASES_DATA, "tenant_a_admin"),
        records=CASES_DATA["datasets"]["devices"],
    )
    assert export_mod.verify_export_receipt(baseline) == []

    tampered = copy.deepcopy(baseline)
    target = ctrl_case["target"]
    if target == "row_display_name":
        tampered["rows"][0]["display_name"] = ctrl_case["value"]
    elif target == "payload_text":
        tampered["payload_text"] = ctrl_case["value"]
    elif target == "requested_by":
        tampered["receipt_provenance"]["requested_by"] = ctrl_case["value"]
    elif target == "raw_returned":
        tampered["receipt_provenance"]["raw_returned"] = ctrl_case["value"]
    elif target == "drop_receipt":
        tampered.pop("receipt_provenance", None)
    else:
        pytest.fail(f"Unhandled tamper target: {target!r}")

    errors = export_mod.verify_export_receipt(tampered)
    assert ctrl_case["expected_error"] in errors


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"])
def test_negative_control_fixture_loader_requires_synthetic_true(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(ctrl_case["payload"], tmp)
        tmp.flush()
        with pytest.raises(exc_type) as exc_info:
            export_mod.load_fixture(Path(tmp.name))
    assert exc_info.value.code == ctrl_case["expected_code"]


# --- 4. Package-specific invariants & deep verification -------------------


def test_invariant_all_restricted_fields_masked_and_never_leaked() -> None:
    """Every restricted field across all classes is masked with [MASKED] in CSV & JSON."""
    assert export_mod.RESTRICTED_FIELD_NAMES == EXPECTED_RESTRICTED_FIELDS
    admin = _actor(CASES_DATA, "tenant_a_admin")
    base_record = copy.deepcopy(CASES_DATA["datasets"]["devices"][0])
    # Inject a formula-like string into a restricted field to ensure masking supersedes formula text.
    base_record["serial_number"] = "=SYNTHETIC_RESTRICTED_FORMULA"
    restricted_sorted = sorted(EXPECTED_RESTRICTED_FIELDS)
    selected = ["selection_key", *restricted_sorted]

    for fmt in ("csv", "json"):
        bundle = export_mod.generate_bounded_export(
            actor=admin,
            records=[base_record],
            dataset="devices",
            export_format=fmt,
            selected_fields=selected,
        )
        assert export_mod.verify_export_receipt(bundle) == []
        assert bundle["masked_fields"] == restricted_sorted
        assert bundle["receipt_provenance"]["masked_fields"] == restricted_sorted
        assert bundle["receipt_provenance"]["formula_cells_neutralized"] == 0
        warning_codes = {w["code"] for w in bundle["warnings"]}
        assert "restricted_fields_masked" in warning_codes
        assert "formula_values_neutralized" not in warning_codes

        rows = _parsed_rows(bundle)
        assert len(rows) == 1
        for field in restricted_sorted:
            assert rows[0][field] == export_mod.MASK_VALUE

        for sentinel in (
            "SYNTHETIC_RESTRICTED_FORMULA",
            "SYNTHETIC-UNIT-SERIAL-0001",
            "11111111-1111-4111-8111-111111111111",
            "SYNTHETIC-EXAMPLE-UDID-0001",
            "enr_synthetic_0001",
            "ws-example-alpha.invalid",
            "198.51.100.10",
            "02:00:00:00:00:01",
            "example-user-1",
            "member-example@example.invalid",
            "acct_member_synthetic_1",
        ):
            assert sentinel not in bundle["payload_text"]
            assert sentinel not in json.dumps(bundle["receipt_provenance"])


def test_invariant_formula_neutralization_exhaustive_triggers_and_benign_values() -> None:
    """Spreadsheet formula triggers are neutralized across CSV/JSON without corrupting benign scalars."""
    admin = _actor(CASES_DATA, "tenant_a_admin")
    triggers = (
        "=1+1",
        "+SUM(A1:A2)",
        "-2+3",
        "@SUM(1,2)",
        "\t=HYPERLINK(\"https://example.invalid\",\"x\")",
        "\r=1+1",
        "\n=1+1",
        "   =1+1",
        "benign-line\n\t+CMD|'/C calc'!A0",
    )
    for raw in triggers:
        assert export_mod.is_formula_like(raw) is True
        safe, changed = export_mod.neutralize_spreadsheet_value(raw)
        assert changed is True
        assert safe.startswith("'")
        for line in safe.splitlines():
            assert not line.lstrip(" \t").startswith(("=", "+", "-", "@"))

    for benign in ("Example Laptop", "6.8.0-example", "v2.1.0", "", 0, 42, True, None):
        assert export_mod.is_formula_like(benign) is False
        safe, changed = export_mod.neutralize_spreadsheet_value(benign)
        assert changed is False
        assert safe == benign

    benign_record = {
        "tenant_id": CASES_DATA["tenants"]["tenant_a"],
        "selection_key": "dev_5123456789abcdef0123456789abcdef",
        "display_name": "Benign Synthetic Unit",
        "platform": "linux",
        "notes": "Normal inventory record 6.8.0-example",
        "source_id": "fleet",
        "source_record_id": "fleet-syn-benign-001",
        "observed_at": "2026-03-09T10:00:00Z",
        "ingested_at": "2026-03-09T10:00:05Z",
        "payload_sha256": "sha256:synthetic-benign-001",
        "confidence_tier": "verified",
    }
    for fmt in ("csv", "json"):
        bundle = export_mod.generate_bounded_export(
            actor=admin,
            records=[benign_record],
            dataset="devices",
            export_format=fmt,
            selected_fields=["selection_key", "display_name", "notes"],
        )
        assert bundle["receipt_provenance"]["formula_cells_neutralized"] == 0
        assert "formula_values_neutralized" not in {w["code"] for w in bundle["warnings"]}
        assert export_mod.verify_export_receipt(bundle) == []


def test_invariant_receipt_provenance_lineage_and_unverified_explicit() -> None:
    """Receipt provenance displays full lineage, preserves unknown/unverified states, and verifies hashes."""
    admin = _actor(CASES_DATA, "tenant_a_admin")
    bundle = export_mod.generate_bounded_export(
        actor=admin,
        records=CASES_DATA["datasets"]["devices"],
        dataset="devices",
        export_format="json",
        requested_at="2026-03-10T02:00:00+02:00",
        generated_at="2026-03-10T02:00:05+02:00",
        expires_at="2026-03-11T02:00:00+02:00",
    )
    assert export_mod.verify_export_receipt(bundle) == []

    receipt = bundle["receipt_provenance"]
    required_receipt_keys = {
        "contract_version",
        "export_id",
        "receipt_id",
        "plane",
        "collection",
        "tenant_id",
        "requested_by",
        "actor_role",
        "purpose",
        "dataset",
        "format",
        "selected_fields",
        "masked_fields",
        "withheld_fields",
        "raw_returned",
        "formula_cells_neutralized",
        "requested_at",
        "generated_at",
        "expires_at",
        "counts",
        "omissions",
        "warnings",
        "source_receipts",
        "audit_correlation_id",
        "body_sha256",
        "payload_sha256",
        "manifest_sha256",
    }
    assert required_receipt_keys <= set(receipt.keys())
    assert receipt["requested_at"] == "2026-03-10T00:00:00Z"
    assert receipt["generated_at"] == "2026-03-10T00:00:05Z"
    assert receipt["expires_at"] == "2026-03-11T00:00:00Z"
    assert receipt["plane"] == "private_user_device"
    assert receipt["collection"] == "user_data"
    assert receipt["raw_returned"] is False

    by_key = {src["selection_key"]: src for src in receipt["source_receipts"]}
    # Missing observed_at stays null with observed_time_status == "unknown" (never synthesized from ingested_at).
    unobserved = by_key["dev_1123456789abcdef0123456789abcdef"]
    assert unobserved["observed_at"] is None
    assert unobserved["observed_time_status"] == "unknown"
    assert unobserved["ingested_at"] == "2026-03-09T18:05:00Z"
    assert unobserved["confidence_tier"] == "evidence_backed"
    assert unobserved["verification_state"] == "unverified"
    assert unobserved["unverified"] is True

    # Unknown / missing confidence tier falls back to explicit unknown (never upgraded to verified).
    unknown_tier_rec = copy.deepcopy(CASES_DATA["datasets"]["devices"][0])
    unknown_tier_rec["selection_key"] = "dev_6123456789abcdef0123456789abcdef"
    unknown_tier_rec["confidence_tier"] = "unexpected_tier"
    unknown_bundle = export_mod.generate_bounded_export(
        actor=admin,
        records=[unknown_tier_rec],
        dataset="devices",
        export_format="json",
    )
    src_unknown = unknown_bundle["receipt_provenance"]["source_receipts"][0]
    assert src_unknown["confidence_tier"] == "unknown"
    assert src_unknown["verification_state"] == "unknown"
    assert src_unknown["unverified"] is True
    assert "unverified_records_included" in {w["code"] for w in unknown_bundle["warnings"]}


def test_invariant_no_cross_tenant_sharing_and_three_collections_separation() -> None:
    """Tenant isolation, swap fencing, 404 indistinguishability, and three-collections boundaries hold."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]

    # Unit-specific exports cannot target hardware_catalog or software_catalog.
    for forbidden_dataset in ("hardware_catalog", "software_catalog", "user_data", ""):
        with pytest.raises(export_mod.ExportValidationError) as exc_ds:
            export_mod.validate_field_selection(forbidden_dataset, ["selection_key"])
        assert exc_ds.value.code == "invalid_dataset"

    # Controller isolates tenant_a and tenant_b payloads, caches, and jobs.
    ctrl = export_mod.ExportDownloadController(
        actor=_actor(CASES_DATA, "tenant_a_admin"),
        records_by_tenant={
            tenant_a: CASES_DATA["datasets"]["devices"],
            tenant_b: CASES_DATA["datasets"]["tenant_b_devices"],
        },
        clock_now=CASES_DATA["now"],
    )
    ctrl.request_export(export_id="exp_a_only", dataset="devices", export_format="json")
    bundle_a = ctrl.download_export("exp_a_only")
    assert tenant_b not in json.dumps(bundle_a)
    assert "Tenant-B-Private-Example-Unit" not in bundle_a["payload_text"]

    ctrl.set_cursor("cursor-tenant-a")
    ctrl.swap_tenant(_actor(CASES_DATA, "tenant_b_admin"))
    assert ctrl.tenant_epoch == 2
    assert ctrl.cursor is None
    assert ctrl._private_cache == {}

    # Cross-tenant async response rejected for stale epoch OR mismatched request_tenant_id.
    assert (
        ctrl.receive_async_export(
            tenant_epoch=1,
            request_tenant_id=tenant_b,
            payload={"rows": ["stale-epoch"]},
        )
        is False
    )
    assert (
        ctrl.receive_async_export(
            tenant_epoch=2,
            request_tenant_id=tenant_a,
            payload={"rows": ["wrong-tenant"]},
        )
        is False
    )
    assert len(ctrl.discarded_stale_responses) == 2

    # Tenant B cannot probe or revoke Tenant A's export ID.
    with pytest.raises(export_mod.ExportSecurityError) as exc_dl:
        ctrl.download_export("exp_a_only")
    with pytest.raises(export_mod.ExportSecurityError) as exc_rv:
        ctrl.revoke_export("exp_a_only")
    assert exc_dl.value.code == exc_rv.value.code == "export_not_found"
    assert exc_dl.value.http_status == exc_rv.value.http_status == 404

    # Tenant B's own export contains only Tenant B records and zero Tenant A records.
    ctrl.request_export(export_id="exp_b_only", dataset="devices", export_format="json")
    bundle_b = ctrl.download_export("exp_b_only")
    assert [r["selection_key"] for r in bundle_b["rows"]] == ["dev_9999999999abcdef0123456789abcdef"]
    assert tenant_a not in json.dumps(bundle_b)
    assert "Example Workstation Alpha" not in bundle_b["payload_text"]


def test_role_purpose_matrix_and_member_isolation_across_datasets() -> None:
    """Every (role, purpose) combination and member per-dataset visibility enforces fail-closed bounds."""
    base_actor = copy.deepcopy(CASES_DATA["actors"]["tenant_a_admin"])
    records = CASES_DATA["datasets"]["devices"]

    for role in export_mod.ACTOR_ROLES:
        for purpose, allowed_roles in export_mod.PURPOSE_ALLOWED_ROLES.items():
            actor_map = {**base_actor, "role": role, "purpose": purpose}
            actor = export_mod.ActorScope.from_mapping(actor_map)
            decision = export_mod.evaluate_actor_access(actor)
            if role in allowed_roles:
                assert decision.allowed is True, (role, purpose)
                assert decision.http_status == 200
            else:
                assert decision.allowed is False, (role, purpose)
                assert decision.code == "purpose_not_allowed_for_role"
                assert decision.http_status == 403
                with pytest.raises(export_mod.ExportSecurityError) as exc_info:
                    export_mod.generate_bounded_export(actor=actor, records=records)
                assert exc_info.value.code == "purpose_not_allowed_for_role"

    # Member with no matching devices gets empty valid export with omission count.
    unassociated_member = export_mod.ActorScope.from_mapping(
        {
            **CASES_DATA["actors"]["tenant_a_member"],
            "account_id": "acct_unassociated_synthetic_9",
        }
    )
    empty_bundle = export_mod.generate_bounded_export(
        actor=unassociated_member,
        records=records,
        dataset="devices",
        export_format="csv",
    )
    assert empty_bundle["rows"] == []
    assert empty_bundle["omissions"]["devices_not_visible_to_requester"] == 3
    assert empty_bundle["omissions"]["retention_tombstoned"] == 1
    assert export_mod.verify_export_receipt(empty_bundle) == []


def test_revoked_export_and_size_cap_boundary_edges() -> None:
    """Exact row/byte cap boundaries, over-cap selection rejection, and revoked view assertions."""
    admin = _actor(CASES_DATA, "tenant_a_admin")
    devices = CASES_DATA["datasets"]["devices"]

    # Exact hard cap boundaries succeed; +1 / -1 fail closed.
    assert export_mod.validate_export_bounds(
        max_rows=1,
        max_bytes=export_mod.MIN_BYTE_CAP,
    ) == (1, export_mod.MIN_BYTE_CAP)
    assert export_mod.validate_export_bounds(
        max_rows=export_mod.HARD_ROW_CAP,
        max_bytes=export_mod.HARD_BYTE_CAP,
    ) == (export_mod.HARD_ROW_CAP, export_mod.HARD_BYTE_CAP)

    # Selecting > MAX_SELECTED_FIELDS (24) fails closed even if all names are valid.
    device_fields = [spec.name for spec in export_mod.FIELD_CATALOG if "devices" in spec.datasets]
    assert len(device_fields) > export_mod.MAX_SELECTED_FIELDS
    exact_max_fields = device_fields[: export_mod.MAX_SELECTED_FIELDS]
    assert len(export_mod.validate_field_selection("devices", exact_max_fields)) == export_mod.MAX_SELECTED_FIELDS
    with pytest.raises(export_mod.ExportValidationError) as exc_fields:
        export_mod.validate_field_selection("devices", device_fields[: export_mod.MAX_SELECTED_FIELDS + 1])
    assert exc_fields.value.code == "too_many_fields"

    # Build a synthetic multi-row batch to exercise large row/byte truncation deterministically.
    synthetic_batch = []
    for idx in range(12):
        rec = copy.deepcopy(devices[0])
        rec["selection_key"] = f"dev_{idx:032x}"
        rec["source_record_id"] = f"fleet-batch-{idx:03d}"
        synthetic_batch.append(rec)

    bounded = export_mod.generate_bounded_export(
        actor=admin,
        records=synthetic_batch,
        dataset="devices",
        export_format="csv",
        selected_fields=["selection_key", "display_name"],
        max_rows=5,
        max_bytes=200,
    )
    assert len(bounded["rows"]) <= 5
    assert bounded["byte_size"] <= 200
    assert bounded["truncated"] is True
    assert bounded["omissions"]["truncated_at_row_cap"] == 7
    assert bounded["omissions"]["truncated_at_byte_cap"] >= 1
    assert export_mod.verify_export_receipt(bounded) == []

    # Revoked, invalidated, and expired controller downloads fail closed with zero rows/bytes.
    ctrl = export_mod.ExportDownloadController(
        actor=admin,
        records_by_tenant={CASES_DATA["tenants"]["tenant_a"]: devices},
        clock_now=CASES_DATA["now"],
    )
    ctrl.request_export(export_id="exp_revoke_edge", dataset="devices")
    ctrl.revoke_export("exp_revoke_edge")
    with pytest.raises(export_mod.ExportSecurityError) as exc_rev:
        ctrl.download_export("exp_revoke_edge")
    assert exc_rev.value.code == "export_revoked"
    assert exc_rev.value.http_status == 403

    # Build view for denied states exposes zero payload and assertive ARIA alert.
    for state, code in (
        ("revoked", "export_revoked"),
        ("invalidated", "export_invalidated"),
        ("expired", "export_expired"),
    ):
        denied_view = export_mod.build_export_view(
            actor=admin,
            records=devices,
            export_state=state,
        )
        assert denied_view["access"]["status"] == "denied"
        assert denied_view["access"]["code"] == code
        assert denied_view["boundary"]["status"] == "denied"
        assert denied_view["boundary"]["announcement"]["aria_live"] == "assertive"
        assert denied_view["export"] is None
        assert denied_view["receipt_provenance"] is None
        assert denied_view["warnings"] == []


# --- 5. Scoped verification report & explicit unexercised capabilities ------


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
        "st01_export_cases": 10,
        "st01_lifecycle_cases": 2,
        "st01_url_cases": 3,
        "st01_boundary_cases": 6,
        "st01_negative_controls": 67,
        "parent_t01_export_cases": 4,
        "parent_t01_url_cases": 7,
        "parent_t01_boundary_cases": 8,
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
