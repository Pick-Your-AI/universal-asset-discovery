"""Offline contract verification suite for UAD-E13-WP10-T01-ST02 (#992).

Verifies the Software Catalog API contract
(``docs/architecture/contracts/e13-10-catalog-software.md``) and parent T01
module (``services/api/catalog/software/software_catalog_api.py``, #969)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/catalog/software/`` (#991) and the parent T01
fixtures under ``services/api/catalog/software/fixtures.json``.

Package-specific invariant:
    Preserve ecosystem-specific version syntax and unknown license; avoid
    conflating inventory row with product.

Python 3.12+ stdlib only (plus pytest), 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any
import unittest.mock
from urllib.parse import quote
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

API_DIR = ROOT / "services" / "api" / "catalog" / "software"
API_MODULE_PATH = API_DIR / "software_catalog_api.py"
PARENT_FIXTURE_PATH = API_DIR / "fixtures.json"
PARENT_TESTS_PATH = API_DIR / "test_api_catalog_software.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-10-catalog-software.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "catalog" / "software"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"

INVARIANT_STATEMENT = (
    "Preserve ecosystem-specific version syntax and unknown license; "
    "avoid conflating inventory row with product."
)

SYNTHETIC_CURSOR_SECRET = b"synthetic-e13-wp10-st02-test-key"
SYNTHETIC_REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-200000000992"
SYNTHETIC_TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-200000000992"
SYNTHETIC_DEVICE_ID = "15941709-aeca-49bd-bad5-7bda6f21a620"

FORBIDDEN_OUTPUT_TOKENS = (
    "serial",
    "tenant_id",
    "device_id",
    "device_uuid",
    "installation_id",
    "install_id",
    "install_path",
    "udid",
    "hostname",
    "mac_address",
    "enrollment_id",
    "observation_id",
    "raw_value",
    "raw_payload",
    "user_id",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "postgresql-runtime-and-live-http-server",
        "capability": "PostgreSQL software_catalog queries and live ASGI/WSGI HTTP server transport",
        "reason": "Deferred in E13-10 Section 13; contract is exercised offline against an in-memory validated SoftwareCatalogStore.",
        "contract_deferred_keyword": "postgresql",
    },
    {
        "id": "openapi-etag-and-rate-limiting",
        "capability": "OpenAPI 3.1 emission, ETag conditional reads, and rate-limiting headers/quotas",
        "reason": "Deferred in E13-10 Section 13 as E13-wide cross-cutting concerns.",
        "contract_deferred_keyword": "openapi",
    },
    {
        "id": "official-spdx-license-list-lookup",
        "capability": "Validation of SPDX license identifiers against the official pinned SPDX license list",
        "reason": "Deferred in E13-10 Section 13; SPDX expressions are syntax-checked only without external list bundles.",
        "contract_deferred_keyword": "spdx",
    },
    {
        "id": "platform-matrix-verification-upgrade",
        "capability": "Upgrading project/platform-matrix.yaml verification state",
        "reason": "Deferred in E13-10 Section 13; platform-matrix.yaml remains not-yet-verified and out of API contract scope.",
        "contract_deferred_keyword": "platform-matrix.yaml",
    },
)


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    request_context,
)

api = _load_module(
    "services.api.catalog.software.software_catalog_api",
    API_MODULE_PATH,
)

CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST01_CASES_DATA = api.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
ST01_CASES = ST01_CASES_DATA["cases"]
ST01_CONTROLS = ST01_CONTROLS_DATA["controls"]
PARENT_FIXTURE = api.load_fixture(PARENT_FIXTURE_PATH)
PARENT_REQUESTS = PARENT_FIXTURE["requests"]
PARENT_DATASET_CASES = PARENT_FIXTURE["dataset_cases"]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite executes 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def _extract_doc_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _format_path(template: str, params: dict[str, str] | None = None) -> str:
    if not params:
        return template
    return template.format(
        **{key: quote(value, safe="") for key, value in params.items()}
    )


def _store(catalog: dict[str, Any] | None = None) -> api.SoftwareCatalogStore:
    return api.SoftwareCatalogStore(catalog or ST01_CASES_DATA["catalog"])


def _context(
    *,
    request_id: str | None = None,
    plane: str = "shared_catalog",
    tenant_id: str | None = None,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=request_id or ST01_CASES_DATA["request_id"],
        plane=request_context.Plane(plane),
        tenant_id=tenant_id,
    )


def _serve_and_check(
    store: api.SoftwareCatalogStore,
    *,
    method: str,
    path: str,
    query: Any = None,
    principal_kind: str = "interactive_user",
    scopes: list[str] | set[str] | frozenset[str] | None = None,
    context_plane: str = "shared_catalog",
    context_tenant_id: str | None = None,
    principal_tenant_id: str | None = None,
    now: int | None = None,
    request_id: str | None = None,
) -> api.CatalogResponse:
    req_id = request_id or ST01_CASES_DATA["request_id"]
    response = api.serve(
        store,
        method=method,
        path=path,
        context=_context(
            request_id=req_id,
            plane=context_plane,
            tenant_id=context_tenant_id,
        ),
        principal_kind=boundaries.PrincipalKind(principal_kind),
        scopes=set(["catalog:read"] if scopes is None else scopes),
        secret=SYNTHETIC_CURSOR_SECRET,
        query=query,
        now=ST01_CASES_DATA["now"] if now is None else now,
        principal_tenant_id=principal_tenant_id,
    )
    assert response.headers["X-Request-Id"] == req_id
    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
        serialized = json.dumps(response.document).lower()
        for token in FORBIDDEN_OUTPUT_TOKENS:
            assert token not in serialized, f"leaked {token!r} in {method} {path}"
        api.assert_no_unit_data(response.document)
    else:
        api_errors.validate_problem_document(response.document)
        assert response.document["request_id"] == req_id
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        assert "data" not in response.document
        assert response.document["details"] == {}
    return response


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP10-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP10-T01-ST02",
        "issue": 992,
        "parent_issue": 969,
        "sibling_fixture_issue": 991,
        "contract": api.CONTRACT["contract"],
        "contract_version": api.API_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "collection": "software_catalog",
        "plane": request_context.Plane.SHARED_CATALOG.value,
        "resource_count": len(api.CATALOG_RESOURCES),
        "exercised": {
            "st01_positive_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_request_cases": len(PARENT_REQUESTS),
            "parent_dataset_cases": len(PARENT_DATASET_CASES),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, layout, three-collections & stdlib purity ----


def test_contract_doc_layout_three_collections_and_stdlib_purity() -> None:
    assert CONTRACT_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert API_MODULE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert PARENT_TESTS_PATH.is_file()
    assert ST01_README_PATH.is_file()
    assert ST01_CASES_PATH.is_file()
    assert ST01_CONTROLS_PATH.is_file()

    # Repo gate: no __init__.py in tests/contracts/ or fixture directory.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    # Contract doc aligns with parent implementation and tables.
    assert "UAD-E13-WP10-T01" in CONTRACT_DOC
    assert "#969" in CONTRACT_DOC
    assert "#991" in CONTRACT_DOC
    assert "#992" in CONTRACT_DOC
    assert _extract_doc_block(CONTRACT_DOC, "RESOURCE TABLE") == api.render_resource_table()
    assert _extract_doc_block(CONTRACT_DOC, "REQUEST TABLE") == api.render_request_table(
        PARENT_FIXTURE
    )

    # Three-collections isolation: software_catalog vs user_data vs hardware_catalog.
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "Individual installations remain in User Data" in THREE_COLLECTIONS_DOC
    assert "`software_catalog`" in CONTRACT_DOC
    assert "shared catalog plane" in CONTRACT_DOC.lower()

    # Synthetic labeling across ST01 and parent T01 fixtures.
    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["issue"] == 991
        assert data["work_item"] == "UAD-E13-WP10-T01-ST01"
        assert data["parent_work_item"] == "UAD-E13-WP10-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
    assert PARENT_FIXTURE["synthetic"] is True

    # Stdlib-only purity check on both API module and this verification suite.
    allowed_non_stdlib = {"services", "pytest"}
    for py_path in (API_MODULE_PATH, Path(__file__)):
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names or top in allowed_non_stdlib, (
                        py_path.name,
                        top,
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names or top in allowed_non_stdlib, (
                    py_path.name,
                    top,
                )


# --- 2. Sibling ST01 positive cases & parent T01 fixtures -------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_positive_cases_against_parent_api(case: dict[str, Any]) -> None:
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
            resp = _serve_and_check(
                store, method=case["method"], path=case["path"], query=query
            )
            assert resp.http_status == expected["http_status"], case["id"]
            assert set(resp.document.keys()) == {"cursor", "next_cursor", "items"}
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

    resp = _serve_and_check(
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
        assert doc["version_semantics"]["raw_always_preserved"] is True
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
        if "current_claim_id" in expected:
            summary = doc["license_summary"]
            assert summary["current_claim_id"] == expected["current_claim_id"]
            assert summary["ambiguous"] is expected["license_summary_ambiguous"]
            assert summary["unknown"] is expected["license_summary_unknown"]
            assert summary["incompatible"] is expected["license_summary_incompatible"]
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


@pytest.mark.parametrize(
    "case", PARENT_REQUESTS, ids=[f"PARENT-{c['id']}" for c in PARENT_REQUESTS]
)
def test_parent_fixture_request_cases(case: dict[str, Any]) -> None:
    store = api.SoftwareCatalogStore(PARENT_FIXTURE["catalog"])
    resp = _serve_and_check(
        store,
        method=case["method"],
        path=_format_path(case["path"], case.get("params")),
        query=case.get("query"),
        principal_kind=case.get("principal_kind", "interactive_user"),
        scopes=case.get("scopes", ["catalog:read"]),
        context_plane=case.get("context_plane", "shared_catalog"),
        context_tenant_id=case.get("context_tenant_id"),
        principal_tenant_id=case.get("principal_tenant_id"),
        now=1767225600,
        request_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    )
    expected = case["expected"]
    assert resp.http_status == expected["http_status"], case["id"]
    if expected.get("code"):
        assert resp.document["code"] == expected["code"], case["id"]
    if "items" in expected:
        assert len(resp.document["items"]) == expected["items"], case["id"]
    if "next_cursor" in expected:
        assert bool(resp.document["next_cursor"]) is expected["next_cursor"], case["id"]


@pytest.mark.parametrize(
    "case", PARENT_DATASET_CASES, ids=[f"PARENT-DS-{c['id']}" for c in PARENT_DATASET_CASES]
)
def test_parent_fixture_dataset_negative_cases(case: dict[str, Any]) -> None:
    patched = api.CATALOG_MODEL.apply_patch(PARENT_FIXTURE["catalog"], case["patch"])
    errors = api.CATALOG_MODEL.validate(patched, api.CONTRACT)
    try:
        api.SoftwareCatalogStore(patched)
    except api.CatalogAPIError as exc:
        errors.append(str(exc))
    assert any(err.startswith(case["expected_error"]) for err in errors), (
        case["id"],
        errors,
    )


# --- 3. Sibling ST01 negative controls --------------------------------------


@pytest.mark.parametrize(
    "control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS]
)
def test_st01_negative_controls_against_parent_api(control: dict[str, Any]) -> None:
    op = control["operation"]
    expected = control["expected"]

    if op == "dataset_patch":
        patched = api.CATALOG_MODEL.apply_patch(ST01_CASES_DATA["catalog"], control["patch"])
        errors = api.CATALOG_MODEL.validate(patched, api.CONTRACT)
        try:
            api.SoftwareCatalogStore(patched)
        except api.CatalogAPIError as exc:
            errors.append(str(exc))
        assert any(err.startswith(expected["error_prefix"]) for err in errors), (
            control["control_id"],
            errors,
        )
        return

    if op == "unpublishable_rights":
        patched = api.CATALOG_MODEL.apply_patch(ST01_CASES_DATA["catalog"], control["patch"])
        store = _store(patched)
        resp = _serve_and_check(store, method=control["method"], path=control["path"])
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
        resp = _serve_and_check(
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
            resp = _serve_and_check(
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
            resp = _serve_and_check(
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
            resp = _serve_and_check(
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
        releases_page = _serve_and_check(
            store,
            method="GET",
            path="/api/v1/software/catalog/releases",
            query="limit=1",
        )
        cursor = releases_page.document["next_cursor"]
        assert cursor

        cross_resource = _serve_and_check(
            store,
            method="GET",
            path="/api/v1/software/catalog/packages",
            query=f"cursor={cursor}",
        )
        assert cross_resource.http_status == expected["http_status"]
        assert cross_resource.document["code"] == expected["code"]

        lic_cursor = _serve_and_check(
            store,
            method="GET",
            path="/api/v1/software/catalog/licenses",
            query="limit=1",
        ).document["next_cursor"]
        assert lic_cursor
        cross_filter = _serve_and_check(
            store,
            method="GET",
            path="/api/v1/software/catalog/licenses",
            query=f"license_status=noassertion&cursor={lic_cursor}",
        )
        assert cross_filter.http_status == expected["http_status"]
        assert cross_filter.document["code"] == expected["code"]

        for bad_cursor in ("malformed-cursor", cursor[:-2] + "xx"):
            bad_resp = _serve_and_check(
                store,
                method="GET",
                path="/api/v1/software/catalog/releases",
                query=f"cursor={bad_cursor}",
            )
            assert bad_resp.http_status == expected["http_status"]
            assert bad_resp.document["code"] == expected["code"]
        return

    if op == "ambiguous_license":
        dataset = copy.deepcopy(ST01_CASES_DATA["catalog"])
        dataset["license_claims"].append(control["extra_claim"])
        ambiguous_store = _store(dataset)
        subject_id = control["subject_id"]
        assert ambiguous_store.has_ambiguous_license(subject_id) is expected["ambiguous"]
        assert ambiguous_store.current_claim(subject_id) is expected["current_claim_id"]
        assert api.CATALOG_MODEL.current_license(dataset, subject_id) is None

        detail = _serve_and_check(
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


# --- 4. Package-specific invariant verification -----------------------------


def test_invariant_ecosystem_version_syntax_preserved_and_unparseable_explicit() -> None:
    """Invariant part 1: Preserve ecosystem-specific version syntax without SemVer coercion."""
    store = _store()

    # Release detail keeps exact raw syntax across deb epoch/tilde, rpm, opaque, semver.
    deb_rel = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases/uad-sw-rel:synthetic-workbench-community-deb-epoch",
    ).document
    assert deb_rel["release"]["version_raw"] == "1:2.0~rc1-1"
    assert deb_rel["release"]["version_scheme"] == "deb"
    assert deb_rel["release"]["version_state"] == "comparable"
    assert deb_rel["release"]["effective_from"] is None
    assert deb_rel["release"]["release_date_status"] == "unknown"
    assert deb_rel["packages"][0]["version_raw"] == "1:2.0~rc1-1"
    assert deb_rel["packages"][0]["ecosystem"] == "deb"
    assert deb_rel["packages"][0]["version_state_observed"] == "comparable"
    assert deb_rel["packages"][0]["version_state_conflict"] is False

    rpm_rel = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases/uad-sw-rel:synthetic-daemon-rpm-1.2.3-4.el9",
    ).document
    assert rpm_rel["release"]["version_raw"] == "1.2.3-4.el9"
    assert rpm_rel["release"]["version_scheme"] == "rpm"
    assert rpm_rel["release"]["effective_from"] == "unknown-release-date"
    assert rpm_rel["release"]["release_date_status"] == "unknown"
    assert rpm_rel["packages"][0]["ecosystem"] == "rpm"
    assert rpm_rel["packages"][0]["version_state_observed"] == "comparable"
    assert rpm_rel["packages"][0]["version_state_conflict"] is False

    nightly_rel = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases/uad-sw-rel:synthetic-daemon-nightly-20260301",
    ).document
    assert nightly_rel["release"]["version_raw"] == "nightly-20260301"
    assert nightly_rel["release"]["version_scheme"] == "opaque"
    assert nightly_rel["release"]["version_state"] == "opaque"
    assert nightly_rel["release"]["edition_id"] is None
    assert nightly_rel["packages"][0]["ecosystem"] == "opaque"
    assert nightly_rel["packages"][0]["version_state_observed"] == "opaque"
    assert nightly_rel["packages"][0]["version_state_conflict"] is False

    # SemVer release with multi-ecosystem packages: generic is honestly flagged as conflict.
    community_rel = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases/uad-sw-rel:synthetic-workbench-community-3.4.0",
    ).document
    by_type = {pkg["purl"]["type"]: pkg for pkg in community_rel["packages"]}
    assert by_type["generic"]["ecosystem"] == "opaque"
    assert by_type["generic"]["version_state_observed"] == "opaque"
    assert by_type["generic"]["version_state_declared"] == "comparable"
    assert by_type["generic"]["version_state_conflict"] is True
    for comparable_type in ("deb", "rpm", "pypi", "npm"):
        assert by_type[comparable_type]["version_state_observed"] == "comparable"
        assert by_type[comparable_type]["version_state_conflict"] is False

    # Synthetic unparseable version string stays explicit (unparseable) without coercion.
    dataset = copy.deepcopy(ST01_CASES_DATA["catalog"])
    dataset["releases"].append(
        {
            "id": "uad-sw-rel:synthetic-daemon-unparseable",
            "product_id": "uad-sw-prod:synthetic-daemon",
            "edition_id": None,
            "version_raw": "not.a.semver",
            "version_scheme": "semver",
            "version_state": "unparseable",
            "effective_from": None,
            "evidence": [
                {
                    "kind": "synthetic_release_notes",
                    "source": "synthetic-vendor-beta-releases",
                    "retrieved_at": "2026-03-03T00:00:00Z",
                    "locator": "releases/unparseable",
                    "rights": "synthetic",
                }
            ],
        }
    )
    dataset["packages"].append(
        {
            "id": "pkg:npm/synthetic-daemon@not.a.semver",
            "release_id": "uad-sw-rel:synthetic-daemon-unparseable",
            "os": "any",
            "arch": "any",
            "evidence": [
                {
                    "kind": "synthetic_npm_metadata",
                    "source": "synthetic-npm-mirror",
                    "retrieved_at": "2026-03-03T00:00:00Z",
                    "locator": "npm/synthetic-daemon/not.a.semver",
                    "rights": "synthetic",
                }
            ],
        }
    )
    unparseable_store = _store(dataset)
    unparseable_detail = _serve_and_check(
        unparseable_store,
        method="GET",
        path="/api/v1/software/catalog/releases/uad-sw-rel:synthetic-daemon-unparseable",
    ).document
    assert unparseable_detail["release"]["version_raw"] == "not.a.semver"
    assert unparseable_detail["release"]["version_state"] == "unparseable"
    assert unparseable_detail["release"]["release_date_status"] == "unknown"
    assert unparseable_detail["packages"][0]["ecosystem"] == "semver"
    assert unparseable_detail["packages"][0]["version_state_observed"] == "unparseable"
    assert unparseable_detail["packages"][0]["version_state_conflict"] is False


def test_invariant_unknown_license_and_unverified_evidence_explicit() -> None:
    """Invariant part 2: Preserve unknown/unresolved/conflicting licenses and unverified rights."""
    store = _store()

    # Superseded unresolved + active resolved + conflicting package-level claim.
    community = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases/uad-sw-rel:synthetic-workbench-community-3.4.0",
    ).document
    claims = {c["id"]: c for c in community["license_claims"]}
    assert claims["uad-sw-lic:workbench-community-3.4.0-initial"]["current"] is False
    assert claims["uad-sw-lic:workbench-community-3.4.0-initial"]["spdx_expression"] is None
    assert claims["uad-sw-lic:workbench-community-3.4.0-initial"]["flags"] == {
        "license_unknown": True,
        "license_incompatible": True,
        "redistribution_blocked": True,
    }
    assert claims["uad-sw-lic:workbench-community-3.4.0-verified"]["current"] is True
    assert (
        claims["uad-sw-lic:workbench-community-3.4.0-verified"]["spdx_expression"]
        == "Apache-2.0"
    )
    assert claims["uad-sw-lic:workbench-community-3.4.0-verified"]["flags"] == {
        "license_unknown": False,
        "license_incompatible": False,
        "redistribution_blocked": False,
    }
    assert claims["uad-sw-lic:workbench-community-pypi-conflict"]["status"] == "conflicting"
    assert (
        claims["uad-sw-lic:workbench-community-pypi-conflict"]["spdx_expression"]
        is None
    )
    assert claims["uad-sw-lic:workbench-community-pypi-conflict"]["flags"] == {
        "license_unknown": True,
        "license_incompatible": True,
        "redistribution_blocked": False,
    }
    assert community["license_summary"] == {
        "current_claim_id": "uad-sw-lic:workbench-community-3.4.0-verified",
        "ambiguous": False,
        "unknown": True,
        "incompatible": True,
    }

    # NOASSERTION preserves string "NOASSERTION" and unknown flag.
    pro = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases/uad-sw-rel:synthetic-workbench-pro-3.4.0",
    ).document
    pro_claim = pro["license_claims"][0]
    assert pro_claim["status"] == "noassertion"
    assert pro_claim["spdx_expression"] == "NOASSERTION"
    assert pro_claim["flags"] == {
        "license_unknown": True,
        "license_incompatible": True,
        "redistribution_blocked": True,
    }

    # subject_id filter on /licenses isolates claims for one package or release.
    subj_filtered = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/licenses",
        query="subject_id=pkg:pypi/synthetic-workbench-cli@3.4.0",
    ).document
    assert [c["id"] for c in subj_filtered["items"]] == [
        "uad-sw-lic:workbench-community-pypi-conflict"
    ]

    # Missing evidence rights remain explicitly unknown (rights_verified=False).
    daemon_product = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/products/uad-sw-prod:synthetic-daemon",
    ).document
    assert daemon_product["product"]["evidence"][0]["rights"] == "unknown"
    assert daemon_product["product"]["evidence"][0]["rights_verified"] is False


def test_invariant_avoid_conflating_inventory_row_with_product() -> None:
    """Invariant part 3: Separate software_catalog identities from inventory/installation rows."""
    store = _store()

    # Package aliases remain distinct package_identity records (never merged or turned into inventory).
    pkgs_resp = _serve_and_check(
        store, method="GET", path="/api/v1/software/catalog/packages"
    ).document
    assert len(pkgs_resp["items"]) == 9
    for pkg in pkgs_resp["items"]:
        assert pkg["record_kind"] == "package_identity"
        assert pkg["id"] == pkg["purl"]["canonical"]
        assert "installation_id" not in pkg
        assert "install_path" not in pkg
        assert "device_id" not in pkg

    # Product records describe publisher/editions/releases, never unit counts or installations.
    prod_resp = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/products/uad-sw-prod:synthetic-workbench",
    ).document
    assert prod_resp["record_kind"] == "catalog_product"
    assert prod_resp["product"]["publisher_name"] == "Synthetic Vendor Alpha"
    assert len(prod_resp["editions"]) == 2
    assert len(prod_resp["releases"]) == 3

    # Every inventory/unit parameter is rejected before dispatch.
    for unit_key in (
        "device_id",
        "device_uuid",
        "udid",
        "hostname",
        "install_id",
        "install_path",
        "install_source",
        "installation_id",
        "serial_number",
        "mac_address",
        "enrollment_id",
        "observation_id",
        "raw_value",
        "raw_payload",
        "user_id",
    ):
        resp = _serve_and_check(
            store,
            method="GET",
            path="/api/v1/software/catalog/products",
            query=f"{unit_key}=synthetic-placeholder",
        )
        assert resp.http_status == 400, unit_key
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT", unit_key

    # Tenant parameters and private_user_device plane are always rejected with 403.
    for tenant_key in ("tenant_id", "tenant", "tenant_uuid"):
        resp = _serve_and_check(
            store,
            method="GET",
            path="/api/v1/software/catalog/products",
            query=f"{tenant_key}={SYNTHETIC_TENANT_ID}",
        )
        assert resp.http_status == 403, tenant_key
        assert resp.document["code"] == "UAD_AUTH_TENANT_MISMATCH", tenant_key

    plane_resp = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/packages",
        context_plane="private_user_device",
        context_tenant_id=SYNTHETIC_TENANT_ID,
        principal_tenant_id=SYNTHETIC_TENANT_ID,
    )
    assert plane_resp.http_status == 403
    assert plane_resp.document["code"] == "UAD_AUTH_TENANT_MISMATCH"


# --- 5. Additional boundary, cursor TTL, filter binding & fail-closed checks -


def test_cursor_ttl_filter_binding_malformed_requests_and_fail_closed_evidence() -> None:
    store = _store()
    now = ST01_CASES_DATA["now"]

    # Cursor TTL boundary: +300s succeeds, +301s fails with UAD_REQ_INVALID_CURSOR.
    first_page = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases",
        query="limit=2",
        now=now,
    )
    cursor = first_page.document["next_cursor"]
    assert cursor
    at_ttl = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases",
        query=f"limit=2&cursor={cursor}",
        now=now + 300,
    )
    assert at_ttl.http_status == 200
    expired = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/releases",
        query=f"limit=2&cursor={cursor}",
        now=now + 301,
    )
    assert expired.http_status == 400
    assert expired.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Publisher filter binding prevents replaying filtered cursor under different publisher_id.
    filtered_lic = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/licenses",
        query="license_status=noassertion&limit=1",
        now=now,
    )
    lic_cursor = filtered_lic.document["next_cursor"]
    assert lic_cursor
    replay_other_filter = _serve_and_check(
        store,
        method="GET",
        path="/api/v1/software/catalog/licenses",
        query=f"license_status=unresolved&cursor={lic_cursor}",
        now=now,
    )
    assert replay_other_filter.http_status == 400
    assert replay_other_filter.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Malformed paths, invalid limits, invalid license_status, and bad publisher_id.
    for bad_path in (
        "/api/v1/software/catalog/../products",
        "/api/v1/software/catalog/products with space",
        "relative/path",
    ):
        resp = _serve_and_check(store, method="GET", path=bad_path)
        assert resp.http_status == 400, bad_path
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT", bad_path

    # Index route disallows query parameters via _ensure_params (raises CatalogAPIError).
    with pytest.raises(api.CatalogAPIError):
        _serve_and_check(
            store, method="GET", path="/api/v1/software/catalog", query="limit=1"
        )

    for bad_path, bad_query in (
        ("/api/v1/software/catalog/products", "publisher_id=not-a-pub-prefix"),
        ("/api/v1/software/catalog/releases", "limit=0"),
        ("/api/v1/software/catalog/releases", "limit=201"),
        ("/api/v1/software/catalog/releases", "limit=abc"),
        ("/api/v1/software/catalog/licenses", "license_status=invented"),
        ("/api/v1/software/catalog/releases", "cursor=" + ("a" * 1025)),
    ):
        resp = _serve_and_check(store, method="GET", path=bad_path, query=bad_query)
        assert resp.http_status == 400, (bad_path, bad_query)
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT", (bad_path, bad_query)

    # PATCH method is denied with 403 UAD_AUTH_FORBIDDEN.
    patch_resp = _serve_and_check(
        store, method="PATCH", path="/api/v1/software/catalog/products"
    )
    assert patch_resp.http_status == 403
    assert patch_resp.document["code"] == "UAD_AUTH_FORBIDDEN"

    # Mutating caller dict after store construction does not alter store state.
    caller_copy = copy.deepcopy(ST01_CASES_DATA["catalog"])
    isolated_store = _store(caller_copy)
    caller_copy["products"][0]["name"] = "MUTATED"
    assert isolated_store.product("uad-sw-prod:synthetic-workbench")["name"] == (
        "Synthetic Workbench"
    )

    # Empty evidence at serve time fails closed with 500 UAD_INTERNAL and empty details.
    isolated_store._products["uad-sw-prod:synthetic-daemon"]["evidence"] = []
    fail_closed = _serve_and_check(
        isolated_store,
        method="GET",
        path="/api/v1/software/catalog/products/uad-sw-prod:synthetic-daemon",
    )
    assert fail_closed.http_status == 500
    assert fail_closed.document["code"] == "UAD_INTERNAL"
    assert fail_closed.document["details"] == {}


# --- 6. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP10-T01-ST02"
    assert report["issue"] == 992
    assert report["parent_issue"] == 969
    assert report["sibling_fixture_issue"] == 991
    assert report["contract"] == "uad.software-catalog-model"
    assert report["contract_version"] == api.API_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["collection"] == "software_catalog"
    assert report["plane"] == "shared_catalog"
    assert report["resource_count"] == len(api.CATALOG_RESOURCES)
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_positive_cases": 12,
        "st01_negative_controls": 25,
        "parent_request_cases": 22,
        "parent_dataset_cases": 10,
    }

    deferred_section = _extract_section(CONTRACT_DOC, "13. Deferred").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 4
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_deferred_keyword"] in deferred_section
