"""Offline contract tests for UAD-E15-WP16-T01-ST01 (#1171).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/export/download/`` against the parent T01 module
(``apps/dashboard/export/download/e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py``),
covering:
  - Synthetic formula-like value neutralization (CWE-1236) across CSV and JSON
  - Actor scope isolation, role/purpose boundaries, masking, and credential/raw stripping
  - Revoked, invalidated, expired, and post-request access-revoked exports
  - Row and byte size cap enforcement, deterministic truncation, and warnings
  - Verifiable receipt provenance, UTC Z normalization, URL-safe routes, and WCAG 2.2 AA
  - Fail-closed negative controls for auth, cross-tenant isolation, fields, bounds, URLs, and tampering

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import csv
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

EXPORT_MODULE_NAME = "e15_wp16_provide_tenant_scoped_bounded_export_with_warnin"
EXPORT_MODULE_PATH = ROOT / "apps" / "dashboard" / "export" / "download" / f"{EXPORT_MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


export_mod = _load_module(EXPORT_MODULE_NAME, EXPORT_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "export" / "download"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "export" / "download" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-16-export-download.md"

CASES_DATA = export_mod.load_fixture(CASES_PATH)
CONTROLS_DATA = export_mod.load_fixture(CONTROLS_PATH)

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "ExportContractError": export_mod.ExportContractError,
    "ExportValidationError": export_mod.ExportValidationError,
    "ExportSecurityError": export_mod.ExportSecurityError,
}


def _actor(data: dict[str, Any], key: str):
    return export_mod.ActorScope.from_mapping(data["actors"][key])


def _parsed_rows(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    if bundle["format"] == "csv":
        return list(csv.DictReader(io.StringIO(bundle["payload_text"])))
    parsed = json.loads(bundle["payload_text"])
    assert list(parsed["fields"]) == list(bundle["selected_fields"])
    return list(parsed["rows"])


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 1171
        assert data["work_item"] == "UAD-E15-WP16-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP16-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    readme_text = README_PATH.read_text(encoding="utf-8").lower()
    assert "synthetic" in readme_text
    assert "negative-controls.json" in readme_text
    assert "cases.json" in readme_text


@pytest.mark.parametrize("case", CASES_DATA["export_cases"], ids=lambda c: c["id"])
def test_export_cases_cover_formulas_scope_masking_and_size_caps(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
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
    assert bundle["raw_returned"] is expected["raw_returned"]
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
        for val in row.values():
            if isinstance(val, str) and val:
                assert not val.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")), val
                for line in val.splitlines():
                    assert not line.lstrip(" \t").startswith(("=", "+", "-", "@")), val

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


@pytest.mark.parametrize("case", CASES_DATA["lifecycle_cases"], ids=lambda c: c["id"])
def test_controller_lifecycle_and_tenant_swap_fencing(case: dict[str, Any]) -> None:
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
    elif case["id"] == "controller-tenant-swap-epoch-fencing":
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
    else:
        pytest.fail(f"Unhandled lifecycle case: {case['id']}")


@pytest.mark.parametrize("case", CASES_DATA["url_cases"], ids=lambda c: c["id"])
def test_valid_export_urls_round_trip(case: dict[str, Any]) -> None:
    parsed = export_mod.parse_export_url(case["url"])
    assert parsed.to_url() == case["expected_url"]
    assert export_mod.parse_export_url(parsed.to_url()) == parsed


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_authorized_boundary_states_and_wcag_semantics(case: dict[str, Any]) -> None:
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
        pytest.fail(f"Unhandled revocation/isolation op: {op}")

    assert exc_info.value.code == ctrl_case["expected_code"]
    assert exc_info.value.http_status == ctrl_case["expected_http_status"]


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
        pytest.fail(f"Unhandled bound/timestamp op: {op}")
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
        pytest.fail(f"Unhandled tamper target: {target}")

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
