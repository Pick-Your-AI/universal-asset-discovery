"""Offline tests for tenant-scoped bounded export with warnings and field selection (E15-16, #1149).

Stdlib-only (Python 3.12+); runs 100% offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- Restricted field masking and stripping of raw payloads and credentials;
- Spreadsheet formula injection neutralization (CWE-1236) across CSV/JSON;
- Verifiable receipt provenance (source lineage, UTC Z timestamps, SHA-256);
- Actor scope isolation, zero cross-tenant sharing, and tenant-epoch fencing;
- Revoked, invalidated, expired, and post-request access-revoked exports;
- Row and byte size cap enforcement and explicit non-color-only warnings;
- Allowlisted field selection, URL-safe state, WCAG 2.2 AA, and doc sync.
"""

from __future__ import annotations

import copy
import csv
import importlib.util
import io
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp16_provide_tenant_scoped_bounded_export_with_warnin"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


export_mod = _load_module(MODULE_NAME, MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-16-export-download.md"


def _fixture() -> dict:
    return export_mod.load_fixture(FIXTURE_PATH)


def _actor(fixture: dict, key: str):
    return export_mod.ActorScope.from_mapping(fixture["actors"][key])


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_export_cases_masking_formulas_scope_caps_and_receipts() -> None:
    fixture = _fixture()
    cases = {c["id"]: c for c in fixture["export_cases"]}

    # 1. Admin export masks restricted fields, strips credentials/raw, neutralizes formulas.
    c1 = cases["admin-masked-restricted-and-formulas-csv"]
    bundle1 = export_mod.generate_bounded_export(
        actor=_actor(fixture, c1["actor"]),
        records=fixture["datasets"][c1["dataset"]],
        dataset=c1["dataset"],
        export_format=c1["format"],
        selected_fields=c1["selected_fields"],
    )
    assert len(bundle1["rows"]) == c1["expected_row_count"]
    assert bundle1["masked_fields"] == c1["expected_masked_fields"]
    assert bundle1["withheld_fields"] == c1["expected_withheld_fields"]
    assert bundle1["raw_returned"] is False
    assert {w["code"] for w in bundle1["warnings"]} >= set(c1["expected_warning_codes"])
    assert export_mod.verify_export_receipt(bundle1) == []

    # Verify restricted values and raw/credential sentinels never leak into CSV output.
    csv_text = bundle1["payload_text"]
    for forbidden in (
        "SYNTHETIC-EXAMPLE-SERIAL-0001",
        "SYNTHETIC-EXAMPLE-SERIAL-0002",
        "SYNTHETIC-EXAMPLE-SERIAL-0003",
        "02:00:00:00:00:01",
        "member-example@example.invalid",
        "SYNTHETIC-EXAMPLE-RAW-EXCERPT-001",
        "placeholder-raw-payload-001",
        "test-placeholder-api-key-0001",
        "synthetic-placeholder-password-0001",
    ):
        assert forbidden not in csv_text

    parsed_rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(parsed_rows) == 3
    for row in parsed_rows:
        assert row["serial_number"] == export_mod.MASK_VALUE
        assert row["mac_address"] == export_mod.MASK_VALUE
        assert row["email"] == export_mod.MASK_VALUE
        for cell_val in row.values():
            if cell_val:
                assert not cell_val.lstrip(" \t\r\n").startswith(("=", "+", "-", "@"))

    # Formula-like row specifically retains neutralized text prefixed with "'".
    formula_row = next(r for r in parsed_rows if "SUM(1,2)" in r["display_name"])
    assert formula_row["display_name"] == "'=SUM(1,2)"
    assert formula_row["vendor"] == "'+cmd|' /C calc'!A0"
    assert formula_row["model"] == "'-2+3"
    assert formula_row["notes"] == "'@SUM(A1:A2)"

    # 2. Member actor scope excludes other principal's devices & records.
    c2 = cases["member-actor-scope-omits-other-principal"]
    bundle2 = export_mod.generate_bounded_export(
        actor=_actor(fixture, c2["actor"]),
        records=fixture["datasets"][c2["dataset"]],
        dataset=c2["dataset"],
        export_format=c2["format"],
        selected_fields=c2["selected_fields"],
    )
    assert len(bundle2["rows"]) == c2["expected_row_count"]
    assert [r["selection_key"] for r in bundle2["rows"]] == c2["expected_selection_keys"]
    for key in c2["expected_omission_keys"]:
        assert bundle2["omissions"][key] >= 1
    assert {w["code"] for w in bundle2["warnings"]} >= set(c2["expected_warning_codes"])
    assert export_mod.verify_export_receipt(bundle2) == []

    # 3. Size cap truncation (both row cap and byte cap).
    c3 = cases["size-cap-row-and-byte-truncation"]
    bundle3 = export_mod.generate_bounded_export(
        actor=_actor(fixture, c3["actor"]),
        records=fixture["datasets"][c3["dataset"]],
        dataset=c3["dataset"],
        export_format=c3["format"],
        max_rows=c3["max_rows"],
        max_bytes=c3["max_bytes"],
    )
    assert bundle3["truncated"] is True
    assert len(bundle3["rows"]) <= c3["max_rows"]
    assert bundle3["byte_size"] <= c3["max_bytes"]
    assert "truncated_at_row_cap" in bundle3["omissions"]
    assert "truncated_at_byte_cap" in bundle3["omissions"]
    assert export_mod.verify_export_receipt(bundle3) == []

    # 4. Explicit offset normalized to UTC Z and null observed_at never synthesized.
    c4 = cases["explicit-offset-and-null-observed-at"]
    bundle4 = export_mod.generate_bounded_export(
        actor=_actor(fixture, c4["actor"]),
        records=fixture["datasets"][c4["dataset"]],
        dataset=c4["dataset"],
        export_format=c4["format"],
        selected_fields=["selection_key", "observed_at", "ingested_at", "confidence_tier", "verification_state"],
    )
    by_key = {r["selection_key"]: r for r in bundle4["rows"]}
    assert by_key["dev_2123456789abcdef0123456789abcdef"]["observed_at"] == c4["expected_utc_observed_at"]
    assert by_key["dev_1123456789abcdef0123456789abcdef"]["observed_at"] is None
    assert by_key["dev_1123456789abcdef0123456789abcdef"]["verification_state"] == "unverified"
    receipts_by_key = {r["selection_key"]: r for r in bundle4["receipt_provenance"]["source_receipts"]}
    assert receipts_by_key["dev_1123456789abcdef0123456789abcdef"]["observed_time_status"] == "unknown"
    assert receipts_by_key["dev_1123456789abcdef0123456789abcdef"]["unverified"] is True


def test_formula_neutralization_edge_cases() -> None:
    for raw in (
        "=1+1",
        "+SUM(A1:A2)",
        "-2+3",
        "@SUM(1,2)",
        "\t=1+1",
        "\r=1+1",
        "\n=1+1",
        "  =1+1",
        "safe\n=CMD|'/C calc'!A0",
    ):
        assert export_mod.is_formula_like(raw) is True
        safe, changed = export_mod.neutralize_spreadsheet_value(raw)
        assert changed is True
        assert safe.startswith("'")
        for line in safe.splitlines():
            assert not line.lstrip(" \t").startswith(("=", "+", "-", "@"))

    for benign in ("Example Laptop", "v1.2.3", "6.8.0-example", "", 42, None):
        assert export_mod.is_formula_like(benign) is False
        safe, changed = export_mod.neutralize_spreadsheet_value(benign)
        assert changed is False
        assert safe == benign


def test_actor_scope_denials_and_observation_visibility() -> None:
    fixture = _fixture()
    devices = fixture["datasets"]["devices"]

    # Collector principal denied fail-closed.
    with pytest.raises(export_mod.ExportSecurityError) as exc_coll:
        export_mod.generate_bounded_export(
            actor=_actor(fixture, "tenant_a_collector"),
            records=devices,
        )
    assert exc_coll.value.code == "collector_principal_forbidden"

    # Missing privacy:export scope denied fail-closed.
    with pytest.raises(export_mod.ExportSecurityError) as exc_scope:
        export_mod.generate_bounded_export(
            actor=_actor(fixture, "tenant_a_no_export_scope"),
            records=devices,
        )
    assert exc_scope.value.code == "missing_scope"

    # Revoked & expired memberships denied fail-closed.
    for key, code in (
        ("tenant_a_revoked_membership", "membership_revoked"),
        ("tenant_a_expired_membership", "membership_expired"),
    ):
        with pytest.raises(export_mod.ExportSecurityError) as exc_mem:
            export_mod.generate_bounded_export(
                actor=_actor(fixture, key),
                records=devices,
            )
        assert exc_mem.value.code == code

    # Member role cannot use asset_audit or troubleshooting purpose.
    member_bad_purpose = export_mod.ActorScope.from_mapping(
        {**fixture["actors"]["tenant_a_member"], "purpose": "asset_audit"}
    )
    with pytest.raises(export_mod.ExportSecurityError) as exc_purpose:
        export_mod.generate_bounded_export(actor=member_bad_purpose, records=devices)
    assert exc_purpose.value.code == "purpose_not_allowed_for_role"

    # Member exporting observations sees only own principal observations, never other principal's.
    obs_bundle = export_mod.generate_bounded_export(
        actor=_actor(fixture, "tenant_a_member"),
        records=fixture["datasets"]["observations"],
        dataset="observations",
        export_format="csv",
    )
    assert [r["observation_id"] for r in obs_bundle["rows"]] == ["obs_synthetic_001"]
    assert obs_bundle["omissions"]["other_principal_records"] == 1
    assert "raw_value" in obs_bundle["withheld_fields"]

    # Installations dataset export neutralizes leading-space formula trigger.
    inst_bundle = export_mod.generate_bounded_export(
        actor=_actor(fixture, "tenant_a_member"),
        records=fixture["datasets"]["installations"],
        dataset="installations",
        export_format="csv",
        selected_fields=["selection_key", "software_name", "notes"],
    )
    assert inst_bundle["rows"][0]["notes"] == "' =1+1"


def test_member_cannot_export_device_with_no_association_or_owner() -> None:
    fixture = _fixture()
    devices = copy.deepcopy(fixture["datasets"]["devices"])
    orphan = copy.deepcopy(devices[0])
    orphan["selection_key"] = "dev_f123456789abcdef0123456789abcdef"
    orphan["associated_account_ids"] = []
    orphan["owner_subject_id"] = None
    orphan["principal_id"] = None
    devices.append(orphan)

    bundle = export_mod.generate_bounded_export(
        actor=_actor(fixture, "tenant_a_member"),
        records=devices,
    )
    keys = [r["selection_key"] for r in bundle["rows"]]
    assert orphan["selection_key"] not in keys
    assert bundle["omissions"]["devices_not_visible_to_requester"] >= 1


def test_revoked_invalidated_expired_and_cross_tenant_exports() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    records_by_tenant = {
        tenant_a: fixture["datasets"]["devices"],
        tenant_b: [fixture["datasets"]["cross_tenant_device"]],
    }

    ctrl = export_mod.ExportDownloadController(
        actor=_actor(fixture, "tenant_a_admin"),
        records_by_tenant=records_by_tenant,
        clock_now=fixture["now"],
    )

    # 1. Explicit export revocation fails closed.
    ctrl.request_export(export_id="exp_revoked_1", dataset="devices")
    ctrl.revoke_export("exp_revoked_1", reason="admin_revoked")
    with pytest.raises(export_mod.ExportSecurityError) as exc_rev:
        ctrl.download_export("exp_revoked_1")
    assert exc_rev.value.code == "export_revoked"

    # 2. Deletion cascade invalidates exports referencing the deleted record.
    ctrl.request_export(export_id="exp_del_1", dataset="devices")
    invalidated = ctrl.invalidate_exports_for_record("dev_0123456789abcdef0123456789abcdef")
    assert invalidated == ["exp_del_1"]
    with pytest.raises(export_mod.ExportSecurityError) as exc_inv:
        ctrl.download_export("exp_del_1")
    assert exc_inv.value.code == "export_invalidated"

    # 3. Expired export fails closed at download time.
    ctrl.request_export(
        export_id="exp_exp_1",
        dataset="devices",
        expires_at="2026-03-10T01:00:00Z",
    )
    with pytest.raises(export_mod.ExportSecurityError) as exc_exp:
        ctrl.download_export("exp_exp_1", now="2026-03-10T01:00:00Z")
    assert exc_exp.value.code == "export_expired"

    # 4. Membership revoked between request and download fails closed.
    ctrl.request_export(export_id="exp_recheck_1", dataset="devices")
    ctrl.actor = _actor(fixture, "tenant_a_revoked_membership")
    with pytest.raises(export_mod.ExportSecurityError) as exc_recheck:
        ctrl.download_export("exp_recheck_1")
    assert exc_recheck.value.code == "export_access_revoked"

    # 5. Cross-tenant lookup returns same 404 export_not_found as missing job; swap_tenant purges cache & fences async.
    ctrl.actor = _actor(fixture, "tenant_a_admin")
    ctrl.request_export(export_id="exp_tenant_a_only", dataset="devices")
    completed = ctrl.download_export("exp_tenant_a_only")
    assert "Tenant-B-Private-Example-Unit" not in completed["payload_text"]
    ctrl.set_cursor("opaque-cursor-a")

    ctrl.swap_tenant(_actor(fixture, "tenant_b_admin"))
    assert ctrl.cursor is None
    assert ctrl.receive_async_export(
        tenant_epoch=1,
        request_tenant_id=tenant_a,
        payload={"rows": ["stale"]},
    ) is False
    assert ctrl.discarded_stale_responses == ["epoch:1"]

    with pytest.raises(export_mod.ExportSecurityError) as exc_cross_job:
        ctrl.download_export("exp_tenant_a_only")
    with pytest.raises(export_mod.ExportSecurityError) as exc_missing_job:
        ctrl.download_export("exp_does_not_exist")
    assert exc_cross_job.value.code == exc_missing_job.value.code == "export_not_found"
    assert exc_cross_job.value.http_status == exc_missing_job.value.http_status == 404

    # 6. Direct cross-tenant record injection and client tenant override fail closed.
    with pytest.raises(export_mod.ExportSecurityError) as exc_inj:
        export_mod.generate_bounded_export(
            actor=_actor(fixture, "tenant_a_admin"),
            records=[fixture["datasets"]["cross_tenant_device"]],
        )
    assert exc_inj.value.code == "cross_tenant_record"

    with pytest.raises(export_mod.ExportSecurityError) as exc_override:
        export_mod.generate_bounded_export(
            actor=_actor(fixture, "tenant_a_admin"),
            records=fixture["datasets"]["devices"],
            client_tenant_id=tenant_b,
        )
    assert exc_override.value.code == "tenant_override_rejected"


def test_field_selection_bounds_timestamps_and_receipt_tampering() -> None:
    fixture = _fixture()
    admin = _actor(fixture, "tenant_a_admin")
    devices = fixture["datasets"]["devices"]

    # Forbidden raw/credential/tenant fields cannot be selected.
    for bad_field in ("raw_payload", "raw_excerpt", "raw_value", "password", "api_key", "token", "tenant_id"):
        with pytest.raises(export_mod.ExportSecurityError) as exc_info:
            export_mod.validate_field_selection("devices", ["selection_key", bad_field])
        assert exc_info.value.code == "forbidden_field_selection"

    # Empty, duplicate, unknown, and wrong-dataset selections fail closed.
    with pytest.raises(export_mod.ExportValidationError) as exc_empty:
        export_mod.validate_field_selection("devices", [])
    assert exc_empty.value.code == "empty_field_selection"

    with pytest.raises(export_mod.ExportValidationError) as exc_dup:
        export_mod.validate_field_selection("devices", ["selection_key", "selection_key"])
    assert exc_dup.value.code == "duplicate_field_selection"

    with pytest.raises(export_mod.ExportValidationError) as exc_unk:
        export_mod.validate_field_selection("devices", ["nonexistent_col"])
    assert exc_unk.value.code == "unknown_field"

    with pytest.raises(export_mod.ExportValidationError) as exc_ds:
        export_mod.validate_field_selection("devices", ["software_name"])
    assert exc_ds.value.code == "field_not_in_dataset"

    # Invalid bounds fail closed.
    for kwargs in (
        {"max_rows": 0},
        {"max_rows": -5},
        {"max_rows": export_mod.HARD_ROW_CAP + 1},
        {"max_rows": True},
        {"max_bytes": 16},
        {"max_bytes": export_mod.HARD_BYTE_CAP + 1},
    ):
        with pytest.raises(export_mod.ExportValidationError) as exc_bound:
            export_mod.validate_export_bounds(**kwargs)
        assert exc_bound.value.code == "export_bound_exceeded"

    # Header exceeding tiny byte cap fails closed.
    with pytest.raises(export_mod.ExportValidationError) as exc_hdr:
        export_mod.generate_bounded_export(
            actor=admin,
            records=devices,
            selected_fields=[
                "selection_key",
                "display_name",
                "payload_sha256",
                "verification_state",
                "collector_version",
                "schema_version",
            ],
            max_bytes=64,
        )
    assert exc_hdr.value.code == "export_bound_exceeded"

    # Naive timestamps fail closed.
    with pytest.raises(export_mod.ExportValidationError) as exc_ts:
        export_mod.normalize_utc_instant("2026-03-10T00:00:00", field_name="observed_at")
    assert exc_ts.value.code == "invalid_timestamp"

    # Receipt tampering fails verify_export_receipt.
    bundle = export_mod.generate_bounded_export(actor=admin, records=devices)
    assert export_mod.verify_export_receipt(bundle) == []
    tampered = copy.deepcopy(bundle)
    tampered["rows"][0]["display_name"] = "Tampered"
    assert "body_sha256_mismatch" in export_mod.verify_export_receipt(tampered)
    tampered_manifest = copy.deepcopy(bundle)
    tampered_manifest["receipt_provenance"]["requested_by"] = "attacker"
    assert "manifest_sha256_mismatch" in export_mod.verify_export_receipt(tampered_manifest)


def test_url_cases_and_boundary_a11y_views() -> None:
    fixture = _fixture()

    for case in fixture["url_cases"]:
        if "expected_url" in case:
            parsed = export_mod.parse_export_url(case["url"])
            assert parsed.to_url() == case["expected_url"], case["id"]
            assert export_mod.parse_export_url(parsed.to_url()) == parsed, case["id"]
        else:
            with pytest.raises(export_mod.ExportContractError) as exc_info:
                export_mod.parse_export_url(case["url"])
            assert exc_info.value.code == case["expected_error"], case["id"]

    for case in fixture["boundary_cases"]:
        records = [] if case.get("empty_records") else fixture["datasets"]["devices"]
        view = export_mod.build_export_view(
            actor=_actor(fixture, case["actor"]),
            records=records,
            export_state=case["export_state"],
            loading=case["loading"],
            elapsed_ms=case["elapsed_ms"],
            http_status=case["http_status"],
            error_code=case.get("error_code"),
        )
        assert view["access"]["status"] == case["expected_access"], case["id"]
        assert view["boundary"]["status"] == case["expected_boundary"], case["id"]
        assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"], case["id"]
        assert view["boundary"]["aria_busy"] is case["expected_aria_busy"], case["id"]
        if case["expected_access"] == "denied":
            assert view["access"]["code"] == case["expected_denial_code"], case["id"]
            assert view["export"] is None
            assert view["receipt_provenance"] is None
            assert view["warnings"] == []
        assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
        assert view["capabilities"] == {
            "read_only": True,
            "passive_only": True,
            "compute_opt_in_required": True,
            "raw_export_allowed": False,
            "synchronous_collector_execution": False,
            "actions": [],
        }


def test_contract_doc_tables_and_cases_in_sync() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "FIELD TABLE") == export_mod.render_field_table()
    assert _block(text, "WARNING TABLE") == export_mod.render_warning_table()
    assert _block(text, "BOUNDARY TABLE") == export_mod.render_boundary_table()

    fixture = _fixture()
    for group in ("export_cases", "url_cases", "boundary_cases"):
        for case in fixture[group]:
            assert case["id"] in text, case["id"]
