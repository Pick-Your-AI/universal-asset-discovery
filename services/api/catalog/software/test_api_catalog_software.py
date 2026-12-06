"""Tests for the E13-10 software catalog API contract.

Stdlib-only; runs under the repository's pytest command. The catalog is
synthetic and no database, network, installation or real device record is used.
"""

from __future__ import annotations

import copy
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
from services.api.catalog.software import software_catalog_api as api  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e13-10-catalog-software.md"
SECRET = b"synthetic-software-catalog-cursor-key"
NOW = 1767225600
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
FORBIDDEN_OUTPUT_TOKENS = (
    "serial",
    "tenant_id",
    "device_id",
    "installation_id",
    "install_path",
    "udid",
    "hostname",
    "mac_address",
    "enrollment_id",
    "raw_value",
    "user_id",
)


def _fixture() -> dict:
    return api.load_fixture(FIXTURE_PATH)


def _store(fixture: dict | None = None) -> api.SoftwareCatalogStore:
    return api.SoftwareCatalogStore((fixture or _fixture())["catalog"])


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
    case: dict, store: api.SoftwareCatalogStore | None = None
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


def _case(case_id: str) -> dict:
    return next(case for case in _fixture()["requests"] if case["id"] == case_id)


def _release_detail(release_id: str) -> dict:
    response = _serve(
        {
            "method": "GET",
            "path": "/api/v1/software/catalog/releases/{release_id}",
            "params": {"release_id": release_id},
        }
    )
    assert response.http_status == 200
    return response.document


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_and_dataset_load():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    store = _store(fixture)
    assert len(store.products()) == 1
    assert len(store.releases()) == 3
    assert len(store.packages()) == 5
    assert len(store.license_claims()) == 5


def test_request_cases():
    for case in _fixture()["requests"]:
        response = _serve(case)
        expected = case["expected"]
        assert response.http_status == expected["http_status"], case["id"]
        if expected.get("code"):
            assert response.document.get("code") == expected["code"], case["id"]
        if "items" in expected:
            assert len(response.document["items"]) == expected["items"], case["id"]
        if "next_cursor" in expected:
            assert bool(response.document["next_cursor"]) is expected["next_cursor"], (
                case["id"]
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
    document = _serve(_case("index")).document
    assert document["read_only"] is True
    assert document["plane"] == "shared_catalog"
    assert document["collection"] == "software_catalog"
    assert document["unit_data"] == "denied"
    assert document["package_identity"]["canonical"] == "PURL"
    assert {resource["name"] for resource in document["resources"]} == {
        resource.name for resource in api.CATALOG_RESOURCES
    }


def test_differing_package_aliases_are_not_merged():
    document = _release_detail("uad-sw-rel:example-editor-community-2.1.0")
    packages = document["packages"]
    assert len(packages) == 4
    assert len({package["id"] for package in packages}) == 4
    assert {package["purl"]["type"] for package in packages} == {
        "deb",
        "rpm",
        "pypi",
        "generic",
    }
    for package in packages:
        assert package["purl"]["canonical"] == package["id"]
        assert package["purl"]["version"] == "2.1.0"
        assert package["version_raw"] == "2.1.0"
        assert package["release_id"] == "uad-sw-rel:example-editor-community-2.1.0"


def test_version_syntax_is_preserved_per_ecosystem():
    document = _release_detail("uad-sw-rel:example-editor-community-2.1.0")
    release = document["release"]
    assert release["version_raw"] == "2.1.0"
    assert release["version_scheme"] == "semver"
    assert release["version_state"] == "comparable"
    packages = {package["purl"]["type"]: package for package in document["packages"]}
    assert packages["deb"]["ecosystem"] == "deb"
    assert packages["deb"]["version_state_observed"] == "comparable"
    assert packages["deb"]["version_state_conflict"] is False
    assert packages["pypi"]["ecosystem"] == "pep440"
    assert packages["generic"]["ecosystem"] == "opaque"
    assert packages["generic"]["version_state_observed"] == "opaque"
    assert packages["generic"]["version_state_declared"] == "comparable"
    assert packages["generic"]["version_state_conflict"] is True


def test_unknown_release_date_is_explicit():
    document = _release_detail("uad-sw-rel:example-editor-nightly-20260101")
    release = document["release"]
    assert release["effective_from"] is None
    assert release["release_date_status"] == "unknown"
    assert release["version_raw"] == "nightly-20260101"
    assert release["version_scheme"] == "opaque"
    assert release["version_state"] == "opaque"


def test_unknown_and_incompatible_license_flags():
    community = _release_detail("uad-sw-rel:example-editor-community-2.1.0")
    claims = {claim["id"]: claim for claim in community["license_claims"]}
    superseded = claims["uad-sw-lic:community-2.1.0-a"]
    assert superseded["current"] is False
    assert superseded["flags"]["license_unknown"] is True
    assert superseded["flags"]["license_incompatible"] is True
    assert superseded["spdx_expression"] is None
    resolved = claims["uad-sw-lic:community-2.1.0-b"]
    assert resolved["current"] is True
    assert resolved["flags"] == {
        "license_unknown": False,
        "license_incompatible": False,
        "redistribution_blocked": False,
    }
    conflicting = claims["uad-sw-lic:pypi-2.1.0"]
    assert conflicting["status"] == "conflicting"
    assert conflicting["flags"]["license_unknown"] is True
    assert conflicting["flags"]["license_incompatible"] is True
    assert conflicting["spdx_expression"] is None
    assert (
        community["license_summary"]["current_claim_id"]
        == "uad-sw-lic:community-2.1.0-b"
    )
    assert community["license_summary"]["ambiguous"] is False

    enterprise = _release_detail("uad-sw-rel:example-editor-enterprise-2.1.0")
    claim = enterprise["license_claims"][0]
    assert claim["status"] == "noassertion"
    assert claim["spdx_expression"] == "NOASSERTION"
    assert claim["flags"]["license_unknown"] is True
    assert claim["flags"]["license_incompatible"] is True


def test_license_ambiguity_is_explicit_and_matches_the_model():
    store = _store()
    assert store.current_claim("uad-sw-rel:example-editor-community-2.1.0") == (
        "uad-sw-lic:community-2.1.0-b"
    )
    assert store.current_claim("uad-sw-rel:example-editor-enterprise-2.1.0") == (
        "uad-sw-lic:enterprise-2.1.0"
    )
    fixture = _fixture()
    for subject in (
        "uad-sw-rel:example-editor-community-2.1.0",
        "uad-sw-rel:example-editor-enterprise-2.1.0",
    ):
        model_claim = api.CATALOG_MODEL.current_license(fixture["catalog"], subject)
        assert model_claim is not None
        assert model_claim["id"] == store.current_claim(subject)

    dataset = copy.deepcopy(fixture["catalog"])
    dataset["license_claims"].append(
        {
            "id": "uad-sw-lic:community-2.1.0-c",
            "subject_id": "uad-sw-rel:example-editor-community-2.1.0",
            "spdx_expression": "Apache-2.0",
            "status": "resolved",
            "redistribution": "not_evaluated",
            "evidence": [
                {
                    "source": "synthetic-publisher-notes",
                    "retrieved_at": "2026-01-01T00:00:00Z",
                    "locator": "second-license",
                }
            ],
            "effective_from": "2026-03-01T00:00:00Z",
            "supersedes": None,
        }
    )
    ambiguous = api.SoftwareCatalogStore(dataset)
    assert ambiguous.has_ambiguous_license("uad-sw-rel:example-editor-community-2.1.0")
    assert ambiguous.current_claim("uad-sw-rel:example-editor-community-2.1.0") is None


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
        {"packages": [{"install_path": "/opt/example"}]},
        {"items": [{"serial_number": "EXAMPLE-NOT-A-SERIAL"}]},
        {"tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
    ):
        try:
            api.assert_no_unit_data(document)
        except api.CatalogLeakError:
            pass
        else:
            raise AssertionError(f"expected CatalogLeakError for {document}")


def test_dataset_negative_cases():
    fixture = _fixture()
    for case in fixture["dataset_cases"]:
        patched = api.CATALOG_MODEL.apply_patch(fixture["catalog"], case["patch"])
        errors = api.CATALOG_MODEL.validate(patched, api.CONTRACT)
        try:
            api.SoftwareCatalogStore(patched)
        except api.CatalogAPIError as exc:
            errors.append(str(exc))
        assert any(error.startswith(case["expected_error"]) for error in errors), (
            case["id"],
            errors,
        )


def test_cursor_pagination_is_bound_to_resource_and_filters():
    store = _store()
    first = _serve(
        {
            "method": "GET",
            "path": "/api/v1/software/catalog/releases",
            "query": "limit=1",
        },
        store,
    )
    assert first.http_status == 200
    assert len(first.document["items"]) == 1
    cursor = first.document["next_cursor"]
    assert cursor
    second = _serve(
        {
            "method": "GET",
            "path": "/api/v1/software/catalog/releases",
            "query": f"limit=1&cursor={cursor}",
        },
        store,
    )
    assert second.http_status == 200
    assert second.document["items"][0]["id"] != first.document["items"][0]["id"]

    cross_resource = _serve(
        {
            "method": "GET",
            "path": "/api/v1/software/catalog/packages",
            "query": f"cursor={cursor}",
        },
        store,
    )
    assert cross_resource.http_status == 400
    assert cross_resource.document["code"] == "UAD_REQ_INVALID_CURSOR"

    license_cursor = _serve(
        {
            "method": "GET",
            "path": "/api/v1/software/catalog/licenses",
            "query": "limit=1",
        },
        store,
    ).document["next_cursor"]
    cross_filter = _serve(
        {
            "method": "GET",
            "path": "/api/v1/software/catalog/licenses",
            "query": f"license_status=conflicting&cursor={license_cursor}",
        },
        store,
    )
    assert cross_filter.http_status == 400
    assert cross_filter.document["code"] == "UAD_REQ_INVALID_CURSOR"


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
