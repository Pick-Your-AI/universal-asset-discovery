"""Offline contract tests for UAD-E13-WP10-T01-ST01 (#991).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/catalog/software/`` against the parent T01 module
(``services/api/catalog/software/software_catalog_api.py``), covering differing
package aliases, unverified/unknown/conflicting licenses, unverified evidence
rights, and unknown release dates. Python 3.12+ stdlib only, 100% offline,
synthetic data only.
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
    request_context,
)
from services.api.catalog.software import software_catalog_api as api  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "catalog" / "software"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-10-catalog-software.md"
)

SECRET = b"synthetic-e13-software-catalog-test-key"

CASES_DATA = api.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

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


def _store(catalog: dict | None = None) -> api.SoftwareCatalogStore:
    return api.SoftwareCatalogStore(catalog or CASES_DATA["catalog"])


def _context(
    *,
    plane: str = "shared_catalog",
    tenant_id: str | None = None,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=CASES_DATA["request_id"],
        plane=request_context.Plane(plane),
        tenant_id=tenant_id,
    )


def _format_path(template: str, params: dict[str, str] | None = None) -> str:
    if not params:
        return template
    return template.format(
        **{key: quote(value, safe="") for key, value in params.items()}
    )


def _serve(
    store: api.SoftwareCatalogStore,
    *,
    method: str,
    path: str,
    query: str | None = None,
    principal_kind: str = "interactive_user",
    scopes: list[str] | None = None,
    context_plane: str = "shared_catalog",
    context_tenant_id: str | None = None,
    principal_tenant_id: str | None = None,
) -> api.CatalogResponse:
    response = api.serve(
        store,
        method=method,
        path=path,
        context=_context(plane=context_plane, tenant_id=context_tenant_id),
        principal_kind=boundaries.PrincipalKind(principal_kind),
        scopes=set(["catalog:read"] if scopes is None else scopes),
        secret=SECRET,
        query=query,
        now=CASES_DATA["now"],
        principal_tenant_id=principal_tenant_id,
    )
    if response.http_status == 200:
        serialized = json.dumps(response.document).lower()
        for token in FORBIDDEN_OUTPUT_TOKENS:
            assert token not in serialized, f"leaked {token!r} in {method} {path}"
        api.assert_no_unit_data(response.document)
    else:
        api_errors.validate_problem_document(response.document)
        assert response.document["request_id"] == CASES_DATA["request_id"]
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        assert "data" not in response.document
        assert response.document["details"] == {}
    return response


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 991
        assert data["work_item"] == "UAD-E13-WP10-T01-ST01"
        assert data["parent_work_item"] == "UAD-E13-WP10-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert "synthetic" in CASES_DATA["description"].lower()
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_case_categories = {
        "differing_package_aliases",
        "unverified_license",
        "unverified_evidence",
        "unknown_release_date",
    }
    assert required_case_categories <= {case["category"] for case in CASES}
    required_control_categories = {
        "differing_package_aliases",
        "unverified_license",
        "unverified_evidence",
        "unknown_release_date",
        "unit_data_isolation",
    }
    assert required_control_categories <= {ctrl["category"] for ctrl in CONTROLS}

    store = _store()
    assert len(store.products()) == 2
    assert len(store.releases()) == 5
    assert len(store.packages()) == 9
    assert len(store.license_claims()) == 7


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_software_catalog_fixture_cases(case: dict) -> None:
    store = _store()
    expected = case["expected"]

    if case.get("op") == "pagination_walk":
        cursor: str | None = None
        seen_ids: list[str] = []
        page_sizes: list[int] = []
        while True:
            query = f"limit={case['limit']}"
            if cursor is not None:
                query += f"&cursor={cursor}"
            resp = _serve(store, method=case["method"], path=case["path"], query=query)
            assert resp.http_status == expected["http_status"], case["id"]
            items = resp.document["items"]
            page_sizes.append(len(items))
            seen_ids.extend(item["id"] for item in items)
            cursor = resp.document["next_cursor"]
            if cursor is None:
                break
        assert page_sizes == expected["page_sizes"], case["id"]
        assert len(seen_ids) == expected["total_items"], case["id"]
        assert len(set(seen_ids)) == expected["total_items"], case["id"]
        assert seen_ids == [pkg["id"] for pkg in store.packages()], case["id"]
        return

    resp = _serve(
        store,
        method=case["method"],
        path=_format_path(case["path"], case.get("params")),
        query=case.get("query"),
        principal_kind=case.get("principal_kind", "interactive_user"),
    )
    assert resp.http_status == expected["http_status"], case["id"]
    doc = resp.document

    if case["id"] == "SWCAT-001-INDEX-SHARED-PLANE":
        assert doc["service"] == expected["service"]
        assert doc["plane"] == expected["plane"]
        assert doc["collection"] == expected["collection"]
        assert doc["read_only"] is expected["read_only"]
        assert doc["unit_data"] == expected["unit_data"]
        assert doc["package_identity"]["canonical"] == expected["package_canonical"]
        assert {r["name"] for r in doc["resources"]} == {
            r.name for r in api.CATALOG_RESOURCES
        }
        return

    if "items" in expected:
        assert len(doc["items"]) == expected["items"], case["id"]
    if "next_cursor" in expected:
        assert bool(doc["next_cursor"]) is expected["next_cursor"], case["id"]
    if "product_ids" in expected:
        assert [item["id"] for item in doc["items"]] == expected["product_ids"]
        item = doc["items"][0]
        assert item["release_count"] == expected["release_count"]
        assert item["package_count"] == expected["package_count"]
        assert item["license_unknown_count"] == expected["license_unknown_count"]
    if "claim_ids" in expected:
        assert [item["id"] for item in doc["items"]] == expected["claim_ids"]
        if expected.get("all_license_unknown"):
            assert all(item["flags"]["license_unknown"] for item in doc["items"])
    if expected.get("record_kind") == "catalog_product":
        assert doc["record_kind"] == "catalog_product"
        assert len(doc["editions"]) == expected["editions_count"]
        assert len(doc["releases"]) == expected["releases_count"]
        ev = doc["product"]["evidence"][0]
        assert ev["rights"] == expected["evidence_rights"]
        assert ev["rights_verified"] is expected["evidence_rights_verified"]
    if expected.get("record_kind") == "package_identity":
        assert doc["record_kind"] == "package_identity"
        assert doc["id"] == expected["package_id"]
        assert doc["purl"]["canonical"] == expected["package_id"]
        assert doc["purl"]["type"] == expected["purl_type"]
        assert doc["purl"]["name"] == expected["purl_name"]
        assert doc["ecosystem"] == expected["ecosystem"]
        assert doc["version_state_observed"] == expected["version_state_observed"]
        assert doc["version_state_declared"] == expected["version_state_declared"]
        assert doc["version_state_conflict"] is expected["version_state_conflict"]
        if "version_raw" in expected:
            assert doc["version_raw"] == expected["version_raw"]
        if "evidence_rights" in expected:
            ev = doc["evidence"][0]
            assert ev["rights"] == expected["evidence_rights"]
            assert ev["rights_verified"] is expected["evidence_rights_verified"]
    if "version_raw" in expected and "release" in doc:
        rel = doc["release"]
        assert rel["version_raw"] == expected["version_raw"], case["id"]
        assert rel["version_scheme"] == expected["version_scheme"], case["id"]
        assert rel["version_state"] == expected["version_state"], case["id"]
        assert rel["release_date_status"] == expected["release_date_status"], case["id"]
        if "effective_from" in expected:
            assert rel["effective_from"] == expected["effective_from"], case["id"]
        if "package_ids" in expected:
            assert [p["id"] for p in doc["packages"]] == expected["package_ids"]
            by_type = {p["purl"]["type"]: p for p in doc["packages"]}
            assert by_type["generic"]["version_state_observed"] == "opaque"
            assert by_type["generic"]["version_state_declared"] == "comparable"
            assert by_type["generic"]["version_state_conflict"] is True
            assert by_type["deb"]["version_state_conflict"] is False
            assert by_type["rpm"]["version_state_conflict"] is False
            assert by_type["pypi"]["version_state_conflict"] is False
            assert by_type["npm"]["version_state_conflict"] is False
        if "current_claim_id" in expected:
            summary = doc["license_summary"]
            assert summary["current_claim_id"] == expected["current_claim_id"]
            assert summary["ambiguous"] is expected["license_summary_ambiguous"]
            assert summary["unknown"] is expected["license_summary_unknown"]
            assert summary["incompatible"] is expected["license_summary_incompatible"]
            claims = {c["id"]: c for c in doc["license_claims"]}
            assert claims["uad-sw-lic:workbench-community-3.4.0-initial"]["current"] is False
            assert claims["uad-sw-lic:workbench-community-3.4.0-verified"]["current"] is True
            assert claims["uad-sw-lic:workbench-community-pypi-conflict"]["status"] == "conflicting"
        if "package_ecosystem" in expected:
            pkg = doc["packages"][0]
            assert pkg["ecosystem"] == expected["package_ecosystem"]
            assert pkg["version_state_observed"] == expected["package_observed_state"]
        if "license_status" in expected:
            claim = doc["license_claims"][0]
            assert claim["status"] == expected["license_status"]
            if "spdx_expression" in expected:
                assert claim["spdx_expression"] == expected["spdx_expression"]
            if "license_unknown" in expected:
                assert claim["flags"]["license_unknown"] is expected["license_unknown"]
            if "license_incompatible" in expected:
                assert (
                    claim["flags"]["license_incompatible"]
                    is expected["license_incompatible"]
                )
            if "redistribution_blocked" in expected:
                assert (
                    claim["flags"]["redistribution_blocked"]
                    is expected["redistribution_blocked"]
                )
        if "evidence_rights" in expected:
            ev = rel["evidence"][0]
            assert ev["rights"] == expected["evidence_rights"]
            assert ev["rights_verified"] is expected["evidence_rights_verified"]


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_software_catalog_negative_controls(control: dict) -> None:
    op = control["operation"]
    expected = control["expected"]

    if op == "dataset_patch":
        patched = api.CATALOG_MODEL.apply_patch(CASES_DATA["catalog"], control["patch"])
        errors = api.CATALOG_MODEL.validate(patched, api.CONTRACT)
        try:
            api.SoftwareCatalogStore(patched)
        except api.CatalogAPIError as exc:
            errors.append(str(exc))
        assert any(
            err.startswith(expected["error_prefix"]) for err in errors
        ), (control["control_id"], errors)
        return

    if op == "unpublishable_rights":
        patched = api.CATALOG_MODEL.apply_patch(CASES_DATA["catalog"], control["patch"])
        store = _store(patched)
        resp = _serve(store, method=control["method"], path=control["path"])
        assert resp.http_status == expected["http_status"], control["control_id"]
        assert resp.document["code"] == expected["code"], control["control_id"]
        return

    if op == "leak_guard":
        for doc in control["documents"]:
            with pytest.raises(api.CatalogLeakError):
                api.assert_no_unit_data(doc)
        return

    store = _store()

    if op == "request":
        resp = _serve(
            store,
            method=control["method"],
            path=control["path"],
            query=control.get("query"),
            context_plane=control.get("context_plane", "shared_catalog"),
            context_tenant_id=control.get("context_tenant_id"),
            principal_tenant_id=control.get("principal_tenant_id"),
        )
        assert resp.http_status == expected["http_status"], control["control_id"]
        assert resp.document["code"] == expected["code"], control["control_id"]
        return

    if op == "request_matrix":
        for query in control["queries"]:
            resp = _serve(
                store, method=control["method"], path=control["path"], query=query
            )
            assert resp.http_status == expected["http_status"], (
                control["control_id"],
                query,
            )
            assert resp.document["code"] == expected["code"], (
                control["control_id"],
                query,
            )
        return

    if op == "request_matrix_paths":
        for target in control["targets"]:
            resp = _serve(
                store,
                method=control["method"],
                path=target["path"],
                query=target.get("query"),
            )
            assert resp.http_status == expected["http_status"], (
                control["control_id"],
                target,
            )
            assert resp.document["code"] == expected["code"], (
                control["control_id"],
                target,
            )
        return

    if op == "auth_denials":
        for attempt in control["attempts"]:
            resp = _serve(
                store,
                method=attempt["method"],
                path=attempt["path"],
                scopes=attempt["scopes"],
            )
            assert resp.http_status == expected["http_status"], (
                control["control_id"],
                attempt,
            )
            assert resp.document["code"] == expected["code"], (
                control["control_id"],
                attempt,
            )
        return

    if op == "cursor_negative":
        releases_page = _serve(
            store,
            method="GET",
            path="/api/v1/software/catalog/releases",
            query="limit=1",
        )
        cursor = releases_page.document["next_cursor"]
        assert cursor

        cross_resource = _serve(
            store,
            method="GET",
            path="/api/v1/software/catalog/packages",
            query=f"cursor={cursor}",
        )
        assert cross_resource.http_status == expected["http_status"]
        assert cross_resource.document["code"] == expected["code"]

        lic_cursor = _serve(
            store,
            method="GET",
            path="/api/v1/software/catalog/licenses",
            query="limit=1",
        ).document["next_cursor"]
        assert lic_cursor
        cross_filter = _serve(
            store,
            method="GET",
            path="/api/v1/software/catalog/licenses",
            query=f"license_status=noassertion&cursor={lic_cursor}",
        )
        assert cross_filter.http_status == expected["http_status"]
        assert cross_filter.document["code"] == expected["code"]

        for bad_cursor in ("malformed-cursor", cursor[:-2] + "xx"):
            bad_resp = _serve(
                store,
                method="GET",
                path="/api/v1/software/catalog/releases",
                query=f"cursor={bad_cursor}",
            )
            assert bad_resp.http_status == expected["http_status"]
            assert bad_resp.document["code"] == expected["code"]
        return

    if op == "ambiguous_license":
        dataset = copy.deepcopy(CASES_DATA["catalog"])
        dataset["license_claims"].append(control["extra_claim"])
        ambiguous_store = _store(dataset)
        subject_id = control["subject_id"]
        assert ambiguous_store.has_ambiguous_license(subject_id) is expected["ambiguous"]
        assert ambiguous_store.current_claim(subject_id) is expected["current_claim_id"]
        assert api.CATALOG_MODEL.current_license(dataset, subject_id) is None

        detail = _serve(
            ambiguous_store,
            method="GET",
            path=f"/api/v1/software/catalog/releases/{subject_id}",
        )
        assert detail.http_status == 200
        assert detail.document["license_summary"]["ambiguous"] is True
        assert detail.document["license_summary"]["current_claim_id"] is None
        return

    if op == "non_synthetic_fixture":
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "non-synthetic.json"
            bad_path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
            with pytest.raises(api.CatalogAPIError):
                api.load_fixture(bad_path)
        return

    raise AssertionError(f"Unhandled control operation: {op!r}")
