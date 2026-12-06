"""Tests for the E13-09 hardware catalog API contract.

Stdlib-only; runs under the repository's pytest command. The catalog is
synthetic and no database, network or real device record is used.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import boundaries, request_context  # noqa: E402
from services.api.catalog.hardware import hardware_catalog_api as api  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e13-09-catalog-hardware.md"
SECRET = b"synthetic-hardware-catalog-cursor-key!"
NOW = 1767225600
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
FORBIDDEN_OUTPUT_TOKENS = (
    "serial",
    "tenant_id",
    "device_id",
    "udid",
    "hostname",
    "mac_address",
    "enrollment_id",
    "raw_value",
)


def _fixture() -> dict:
    return api.load_fixture(FIXTURE_PATH)


def _store() -> api.HardwareCatalogStore:
    return api.HardwareCatalogStore(_fixture()["catalog"])


def _context(case: dict) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=REQUEST_ID,
        plane=request_context.Plane(case.get("context_plane", "shared_catalog")),
        tenant_id=case.get("context_tenant_id"),
    )


def _path(case: dict) -> str:
    params = case.get("params")
    if not params:
        return case["path"]
    return case["path"].format(
        **{key: quote(value, safe="") for key, value in params.items()}
    )


def _serve(
    case: dict, store: api.HardwareCatalogStore | None = None
) -> api.CatalogResponse:
    return api.serve(
        store or _store(),
        method=case["method"],
        path=_path(case),
        context=_context(case),
        principal_kind=boundaries.PrincipalKind(
            case.get("principal_kind", "interactive_user")
        ),
        scopes=set(case.get("scopes", ["catalog:read"])),
        secret=SECRET,
        query=case.get("query"),
        now=NOW,
        principal_tenant_id=case.get("principal_tenant_id"),
    )


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_and_dataset_load():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    store = _store()
    assert len(store.products()) == 2
    assert len(store.revisions()) == 4
    assert store.identifier("pci", "fff0:0100") is not None
    assert len(store.revisions_for("uad-hw-prod:example-silicon/model-x100")) == 3


def test_request_cases():
    fixture = _fixture()
    for case in fixture["requests"]:
        with_subtest = case["id"]
        response = _serve(case)
        expected = case["expected"]
        assert response.http_status == expected["http_status"], with_subtest
        if expected.get("code"):
            assert response.document.get("code") == expected["code"], with_subtest
        if "items" in expected:
            assert len(response.document["items"]) == expected["items"], with_subtest
        if "next_cursor" in expected:
            assert bool(response.document["next_cursor"]) is expected["next_cursor"], (
                with_subtest
            )


def test_problem_responses_are_canonical():
    for case in _fixture()["requests"]:
        response = _serve(case)
        if response.http_status == 200:
            continue
        api.api_errors.validate_problem_document(response.document)
        assert response.document["request_id"] == REQUEST_ID
        assert response.headers["Content-Type"] == api.api_errors.PROBLEM_MEDIA_TYPE
        assert "data" not in response.document


def test_index_declares_read_only_shared_surface():
    case = next(case for case in _fixture()["requests"] if case["id"] == "index")
    document = _serve(case).document
    assert document["read_only"] is True
    assert document["plane"] == "shared_catalog"
    assert document["unit_data"] == "denied"
    assert {resource["name"] for resource in document["resources"]} == {
        resource.name for resource in api.CATALOG_RESOURCES
    }


def test_product_detail_serves_ambiguous_revisions_explicitly():
    case = next(
        case for case in _fixture()["requests"] if case["id"] == "product-detail"
    )
    document = _serve(case).document
    revisions = document["revisions"]
    assert len(revisions) == 3
    statuses = {
        (
            revision["id"].rsplit("/", 1)[-1],
            revision["revision_status"],
            revision["revision_label"],
        )
        for revision in revisions
    }
    assert ("a0", "evidenced", "A0") in statuses
    assert ("b1", "evidenced", "B1") in statuses
    assert ("unresolved", "unresolved", None) in statuses
    assert document["revision_ambiguity"]["unresolved_revision"] is True
    for revision in revisions:
        assert revision["resolved"] is (revision["revision_status"] == "evidenced")
        assert revision["evidence"]
        assert all(
            edge["rights"] in {"cleared", "synthetic"} for edge in revision["evidence"]
        )


def test_unknown_specs_are_explicit():
    case = next(
        case for case in _fixture()["requests"] if case["id"] == "product-detail"
    )
    specifications = _serve(case).document["specifications"]
    by_name = {specification["name"]: specification for specification in specifications}
    recorded_unknown = by_name["base_frequency"]
    assert recorded_unknown["present"] is True
    assert recorded_unknown["value_status"] == "unknown"
    assert recorded_unknown["value"] is None
    assert recorded_unknown["evidence"]
    projected = by_name["cache_l3"]
    assert projected["present"] is False
    assert projected["value_status"] == "unknown"
    assert projected["value"] is None
    assert projected["id"] is None
    assert projected["evidence"] == []
    for specification in specifications:
        assert {"name", "unit", "value_status", "value", "evidence", "present"} <= set(
            specification
        )


def test_no_unit_data_is_served():
    for case in _fixture()["requests"]:
        response = _serve(case)
        if response.http_status != 200:
            continue
        serialized = json.dumps(response.document).lower()
        for token in FORBIDDEN_OUTPUT_TOKENS:
            assert token not in serialized, (case["id"], token)
        api.assert_no_unit_data(response.document)


def test_leak_guard_rejects_unit_data():
    for document in (
        {"device_id": "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"},
        {"hardware": {"serial_number": "EXAMPLE-NOT-A-SERIAL"}},
        {"items": [{"tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}]},
    ):
        try:
            api.assert_no_unit_data(document)
        except api.CatalogLeakError:
            pass
        else:
            raise AssertionError(f"expected CatalogLeakError for {document}")


def test_rights_cleared_evidence_only():
    record = {
        "evidence": [
            {
                "kind": "registry",
                "source": "synthetic",
                "rights": "not_cleared",
                "terms": "CC0-1.0",
                "retrieved_at": "2026-01-01T00:00:00Z",
            }
        ]
    }
    try:
        api._evidence(record, api.CONTRACT)
    except api.CatalogRightsError:
        pass
    else:
        raise AssertionError("expected CatalogRightsError for not_cleared evidence")
    try:
        api._evidence({"evidence": []}, api.CONTRACT)
    except api.CatalogRightsError:
        pass
    else:
        raise AssertionError("expected CatalogRightsError for missing evidence")
    cleared_without_terms = {
        "evidence": [
            {
                "kind": "registry",
                "source": "synthetic",
                "rights": "cleared",
                "terms": None,
                "retrieved_at": "2026-01-01T00:00:00Z",
            }
        ]
    }
    try:
        api._evidence(cleared_without_terms, api.CONTRACT)
    except api.CatalogRightsError:
        pass
    else:
        raise AssertionError(
            "expected CatalogRightsError for cleared evidence without terms"
        )


def test_dataset_negative_cases():
    fixture = _fixture()
    for case in fixture["dataset_cases"]:
        patched = api.CATALOG_MODEL.apply_patch(fixture["catalog"], case["patch"])
        errors = api.CATALOG_MODEL.validate(patched, api.CONTRACT)
        assert any(error.startswith(case["expected_error"]) for error in errors), (
            case["id"],
            errors,
        )
        try:
            api.HardwareCatalogStore(patched)
        except api.CatalogAPIError as exc:
            assert "dataset_invalid" in str(exc)
        else:
            raise AssertionError(f"{case['id']}: store accepted an invalid dataset")


def test_cursor_pagination_is_bound_to_resource_and_filters():
    fixture = _fixture()
    store = _store()
    first_case = {
        "method": "GET",
        "path": "/api/v1/hardware/catalog/products",
        "query": "limit=1",
    }
    first = _serve(first_case, store)
    assert first.http_status == 200
    assert len(first.document["items"]) == 1
    cursor = first.document["next_cursor"]
    assert cursor

    second = _serve({**first_case, "query": f"limit=1&cursor={cursor}"}, store)
    assert second.http_status == 200
    assert second.document["items"][0]["id"] != first.document["items"][0]["id"]
    assert second.document["cursor"] == cursor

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

    different_filter = _serve(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": f"category=cpu&cursor={cursor}",
        },
        store,
    )
    assert different_filter.http_status == 400
    assert different_filter.document["code"] == "UAD_REQ_INVALID_CURSOR"


def test_identifier_lookup_returns_traceable_subject():
    case = next(
        case for case in _fixture()["requests"] if case["id"] == "identifier-lookup"
    )
    document = _serve(case).document
    assert document["subject_type"] == "revision"
    assert document["identifier"]["namespace"] == "pci"
    assert document["identifier"]["value"] == "fff0:0100"
    assert document["identifier"]["evidence"][0]["rights"] == "cleared"
    assert document["subject"]["id"] == "uad-hw-rev:example-silicon/model-x100/a0"


def test_load_fixture_rejects_non_synthetic():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            api.load_fixture(path)
        except api.CatalogAPIError:
            pass
        else:
            raise AssertionError("expected CatalogAPIError for a non-synthetic fixture")


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "RESOURCE TABLE") == api.render_resource_table()
    assert _block(text, "REQUEST TABLE") == api.render_request_table(fixture)
