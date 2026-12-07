"""Offline contract tests for UAD-E13-WP09-T01-ST01 (#989).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/catalog/hardware/`` against the parent T01 module
(``services/api/catalog/hardware/hardware_catalog_api.py``) and the E02
universal hardware catalog model, covering ambiguous revisions, explicit
unknown specs, and unit-serial schema rejection. Python 3.12+ stdlib only,
100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    pagination,
    request_context,
)
from services.api.catalog.hardware import hardware_catalog_api as api  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "catalog" / "hardware"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-09-catalog-hardware.md"

SECRET = b"synthetic-e13-hardware-catalog-cursor-key-32"
FORBIDDEN_OUTPUT_TOKENS = (
    "serial",
    "tenant_id",
    "user_id",
    "device_id",
    "device_uuid",
    "udid",
    "hostname",
    "mac_address",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "raw_value",
    "raw_payload",
)

CASES_DATA = api.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]
NOW = CASES_DATA["now"]
REQUEST_ID = CASES_DATA["request_id"]


def _store() -> api.HardwareCatalogStore:
    return api.HardwareCatalogStore(CASES_DATA["catalog"])


def _context(spec: dict) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=REQUEST_ID,
        plane=request_context.Plane(spec.get("context_plane", "shared_catalog")),
        tenant_id=spec.get("context_tenant_id"),
    )


def _path(spec: dict) -> str:
    params = spec.get("params")
    if not params:
        return spec["path"]
    return spec["path"].format(
        **{key: quote(value, safe="") for key, value in params.items()}
    )


def _serve(
    spec: dict,
    store: api.HardwareCatalogStore | None = None,
    *,
    now: int | None = None,
) -> api.CatalogResponse:
    return api.serve(
        store or _store(),
        method=spec["method"],
        path=_path(spec),
        context=_context(spec),
        principal_kind=boundaries.PrincipalKind(
            spec.get("principal_kind", "interactive_user")
        ),
        scopes=set(spec.get("scopes", ["catalog:read"])),
        secret=SECRET,
        query=spec.get("query"),
        now=NOW if now is None else now,
        principal_tenant_id=spec.get("principal_tenant_id"),
    )


def _control_by_id(control_id: str) -> dict:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _assert_no_unit_or_tenant_leak(document: dict, label: str) -> None:
    serialized = json.dumps(document).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    api.assert_no_unit_data(document)


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 989
        assert data["work_item"] == "UAD-E13-WP09-T01-ST01"
        assert data["parent_work_item"] == "UAD-E13-WP09-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert "synthetic" in CASES_DATA["description"].lower()
    assert all(case.get("synthetic") is True and case["id"] for case in CASES)
    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_case_categories = {
        "shared_plane_index",
        "product_identity",
        "cursor_pagination",
        "ambiguous_revisions",
        "unknown_specs",
        "identifier_resolution",
    }
    assert required_case_categories <= {case["category"] for case in CASES}
    required_control_categories = {
        "unit_serial_schema_rejection",
        "ambiguous_revisions_and_unknown_specs",
        "tenant_plane_isolation",
        "input_and_cursor_validation",
    }
    assert required_control_categories <= {ctrl["category"] for ctrl in CONTROLS}

    store = _store()
    assert len(store.products()) == 3
    assert len(store.revisions()) == 6
    assert len(store.revisions_for("uad-hw-prod:synthetic-silicon/nova-x100")) == 3


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_hardware_catalog_fixture_cases(case: dict) -> None:
    response = _serve(case)
    expected = case["expected"]
    assert response.headers["X-Request-Id"] == REQUEST_ID
    assert response.http_status == expected["http_status"], case["id"]
    document = response.document

    if response.http_status != 200:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        api_errors.validate_problem_document(document)
        assert document["request_id"] == REQUEST_ID
        assert document["code"] == expected["code"], case["id"]
        assert document["details"] == {}
        return

    assert response.headers["Content-Type"] == "application/json"
    _assert_no_unit_or_tenant_leak(document, case["id"])

    if "service" in expected:
        assert document["service"] == expected["service"]
        assert document["plane"] == expected["plane"]
        assert document["read_only"] is expected["read_only"]
        assert document["unit_data"] == expected["unit_data"]
        assert [r["name"] for r in document["resources"]] == expected["resource_names"]

    if "items" in expected:
        assert set(document) == {"cursor", "next_cursor", "items"}
        assert len(document["items"]) == expected["items"], case["id"]

    if "next_cursor" in expected:
        assert bool(document["next_cursor"]) is expected["next_cursor"], case["id"]

    if "product_ids" in expected:
        assert [item["id"] for item in document["items"]] == expected["product_ids"]

    if "revision_count" in expected:
        ambiguity = document["revision_ambiguity"]
        assert ambiguity["revision_count"] == expected["revision_count"]
        assert ambiguity["unresolved_revision"] is expected["unresolved_revision"]
        assert ambiguity["unit_assignment"] == expected["unit_assignment"]

    if "revision_statuses" in expected:
        actual = {
            rev["id"]: [
                rev["revision_status"],
                rev["revision_label"],
                rev["resolved"],
            ]
            for rev in document["revisions"]
        }
        assert actual == expected["revision_statuses"]
        for rev in document["revisions"]:
            assert rev["evidence"]
            assert all(
                edge["rights"] in {"cleared", "synthetic"}
                for edge in rev["evidence"]
            )

    if "revision_status" in expected:
        rev = document["revision"]
        assert rev["revision_status"] == expected["revision_status"]
        assert rev["revision_label"] == expected["revision_label"]
        assert rev["resolved"] is expected["resolved"]
        assert rev["evidence"]

    specs_source = document.get("specifications")
    if specs_source is None and "revision" in document:
        specs_source = document["revision"]["specifications"]
    if specs_source is not None:
        by_name = {spec["name"]: spec for spec in specs_source}
        for name in expected.get("recorded_unknown_specs", []):
            spec = by_name[name]
            assert spec["present"] is True
            assert spec["value_status"] == "unknown"
            assert spec["value"] is None
            assert spec["id"] is not None
            assert spec["subject_id"] is not None
            assert spec["evidence"]
        for name in expected.get("projected_unknown_specs", []):
            spec = by_name[name]
            assert spec["present"] is False
            assert spec["value_status"] == "unknown"
            assert spec["value"] is None
            assert spec["id"] is None
            assert spec["subject_id"] is None
            assert spec["evidence"] == []
        for name, value in expected.get("published_specs", {}).items():
            spec = by_name[name]
            assert spec["present"] is True
            assert spec["value_status"] == "published"
            assert spec["value"] == value
            assert any(edge["kind"] == "publisher_document" for edge in spec["evidence"])
        for name, value in expected.get("measured_specs", {}).items():
            spec = by_name[name]
            assert spec["present"] is True
            assert spec["value_status"] == "measured"
            assert spec["value"] == value
            assert any(edge["kind"] == "measurement" for edge in spec["evidence"])

    if "subject_type" in expected:
        assert document["subject_type"] == expected["subject_type"]
        assert document["subject"]["id"] == expected["subject_id"]
        edge = document["identifier"]["evidence"][0]
        assert edge["rights"] == expected["evidence_rights"]
        if "evidence_terms" in expected:
            assert edge["terms"] == expected["evidence_terms"]


def test_equal_product_titles_across_distinct_vendors_stay_separate() -> None:
    store = _store()
    resp = _serve(
        {"method": "GET", "path": "/api/v1/hardware/catalog/products"},
        store,
    )
    assert resp.http_status == 200
    nova_items = [item for item in resp.document["items"] if item["title"] == "Nova X100"]
    assert len(nova_items) == 2
    assert {item["vendor_id"] for item in nova_items} == {
        "uad-hw-ven:synthetic-silicon",
        "uad-hw-ven:example-accelerators",
    }
    assert {item["id"] for item in nova_items} == {
        "uad-hw-prod:synthetic-silicon/nova-x100",
        "uad-hw-prod:example-accelerators/nova-x100",
    }


def test_cursor_pagination_roundtrip_and_scope_binding() -> None:
    store = _store()
    page1 = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": "limit=2",
        },
        store,
    )
    assert page1.http_status == 200
    assert [i["id"] for i in page1.document["items"]] == [
        "uad-hw-prod:example-accelerators/nova-x100",
        "uad-hw-prod:sample-io/link-n400",
    ]
    cursor = page1.document["next_cursor"]
    assert cursor

    decoded = pagination.decode_cursor(
        cursor, SECRET, resource="products", tenant_id=None, now=NOW
    )
    assert decoded.last_key == "uad-hw-prod:sample-io/link-n400"
    assert decoded.tenant_id is None

    page2 = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": f"limit=2&cursor={cursor}",
        },
        store,
    )
    assert page2.http_status == 200
    assert page2.document["cursor"] == cursor
    assert page2.document["next_cursor"] is None
    assert [i["id"] for i in page2.document["items"]] == [
        "uad-hw-prod:synthetic-silicon/nova-x100"
    ]

    # Cross-resource cursor replay is rejected
    cross_resource = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/revisions",
            "query": f"cursor={cursor}",
        },
        store,
    )
    assert cross_resource.http_status == 400
    assert cross_resource.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Cross-filter cursor replay is rejected
    cross_filter = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": f"category=cpu&cursor={cursor}",
        },
        store,
    )
    assert cross_filter.http_status == 400
    assert cross_filter.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Expired cursor is rejected
    expired = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": f"limit=2&cursor={cursor}",
        },
        store,
        now=NOW + 301,
    )
    assert expired.http_status == 400
    assert expired.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Tampered cursor is rejected
    tampered_cursor = cursor[:-4] + ("AAAA" if not cursor.endswith("AAAA") else "BBBB")
    tampered = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": f"limit=2&cursor={tampered_cursor}",
        },
        store,
    )
    assert tampered.http_status == 400
    assert tampered.document["code"] == "UAD_REQ_INVALID_CURSOR"


def test_negative_control_unit_serial_schema_rejection() -> None:
    ctrl = _control_by_id("NC-HW-001-UNIT-SERIAL-SCHEMA-REJECTION")
    for entry in ctrl["patches"]:
        patched = api.CATALOG_MODEL.apply_patch(CASES_DATA["catalog"], entry["patch"])
        errors = api.CATALOG_MODEL.validate(patched, api.CONTRACT)
        assert any(
            err.startswith(entry["expected_error"]) for err in errors
        ), (entry["case_id"], errors)
        with pytest.raises(api.CatalogAPIError, match="dataset_invalid"):
            api.HardwareCatalogStore(patched)


def test_negative_control_ambiguous_revision_and_unknown_spec_schema_guards() -> None:
    ctrl = _control_by_id("NC-HW-002-AMBIGUOUS-REVISION-AND-UNKNOWN-SPEC-SCHEMA-GUARDS")
    for entry in ctrl["patches"]:
        patched = api.CATALOG_MODEL.apply_patch(CASES_DATA["catalog"], entry["patch"])
        errors = api.CATALOG_MODEL.validate(patched, api.CONTRACT)
        assert any(
            err.startswith(entry["expected_error"]) for err in errors
        ), (entry["case_id"], errors)
        with pytest.raises(api.CatalogAPIError, match="dataset_invalid"):
            api.HardwareCatalogStore(patched)


@pytest.mark.parametrize(
    "control_id",
    [
        "NC-HW-003-PHYSICAL-UNIT-QUERY-PARAMETERS-DENIED",
        "NC-HW-004-TENANT-CONTEXT-AND-PLANE-ISOLATION",
        "NC-HW-005-QUERY-IDENTIFIER-AND-PATH-VALIDATION",
    ],
)
def test_negative_control_request_denials(control_id: str) -> None:
    ctrl = _control_by_id(control_id)
    store = _store()
    for req in ctrl["requests"]:
        resp = _serve(req, store)
        assert resp.http_status == req["expected_status"], (control_id, req["case_id"])
        assert resp.document["code"] == req["expected_code"], (control_id, req["case_id"])
        assert resp.headers["X-Request-Id"] == REQUEST_ID
        assert resp.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        api_errors.validate_problem_document(resp.document)
        assert resp.document["details"] == {}


def test_negative_control_runtime_leak_and_rights_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctrl = _control_by_id("NC-HW-006-RESPONSE-LEAK-AND-RIGHTS-FAIL-CLOSED")
    expected = ctrl["expected"]

    # 1. Runtime leak guard triggers 500 UAD_INTERNAL with zero leaked tokens
    leaking_store = _store()
    original_product_detail = api._product_detail

    def _leaking_product_detail(
        store: api.HardwareCatalogStore, product_id: str
    ) -> dict:
        doc = original_product_detail(store, product_id)
        doc["unit_serial"] = "EXAMPLE-SYNTHETIC-LEAK-SERIAL"
        return doc

    monkeypatch.setattr(api, "_product_detail", _leaking_product_detail)
    leak_resp = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products/{product_id}",
            "params": {"product_id": "uad-hw-prod:synthetic-silicon/nova-x100"},
        },
        leaking_store,
    )
    monkeypatch.undo()
    assert leak_resp.http_status == expected["http_status"]
    assert leak_resp.document["code"] == expected["code"]
    api_errors.validate_problem_document(leak_resp.document)
    leak_serialized = json.dumps(leak_resp.document).lower()
    for token in expected["forbidden_response_tokens"]:
        assert token not in leak_serialized
    assert "example-synthetic-leak-serial" not in leak_serialized

    # 2. Unpublishable evidence rights trigger 500 UAD_INTERNAL
    rights_store = _store()
    prod = copy.deepcopy(
        rights_store.product("uad-hw-prod:synthetic-silicon/nova-x100")
    )
    prod["evidence"][0]["rights"] = "not_cleared"
    rights_store._products["uad-hw-prod:synthetic-silicon/nova-x100"] = prod
    rights_resp = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products/{product_id}",
            "params": {"product_id": "uad-hw-prod:synthetic-silicon/nova-x100"},
        },
        rights_store,
    )
    assert rights_resp.http_status == expected["http_status"]
    assert rights_resp.document["code"] == expected["code"]
    api_errors.validate_problem_document(rights_resp.document)
    assert "not_cleared" not in json.dumps(rights_resp.document).lower()

    # 3. Direct assert_no_unit_data rejects nested unit/serial/tenant payloads
    for bad_doc in (
        {"unit_serial": "EXAMPLE-NOT-A-SERIAL"},
        {"nested": {"board_serial_number": "EXAMPLE-NOT-A-SERIAL"}},
        {"items": [{"device_id": "15941709-aeca-49bd-bad5-7bda6f21a620"}]},
        {"items": [{"tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-100000000001"}]},
    ):
        with pytest.raises(api.CatalogLeakError):
            api.assert_no_unit_data(bad_doc)

    # 4. Non-synthetic fixture file and invalid context types fail closed
    with tempfile.TemporaryDirectory() as tmpdir:
        bad_fixture = Path(tmpdir) / "non_synthetic.json"
        bad_fixture.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        with pytest.raises(api.CatalogAPIError):
            api.load_fixture(bad_fixture)

    with pytest.raises(api.CatalogAPIError):
        api.serve(
            _store(),
            method="GET",
            path="/api/v1/hardware/catalog",
            context={"plane": "shared_catalog"},  # type: ignore[arg-type]
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            secret=SECRET,
        )
