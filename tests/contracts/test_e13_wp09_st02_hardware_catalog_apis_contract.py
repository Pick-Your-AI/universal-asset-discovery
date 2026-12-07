"""Offline stdlib-only contract verification suite for UAD-E13-WP09-T01-ST02 (#990).

Verifies the E13-09 Hardware Catalog API contract
(``docs/architecture/contracts/e13-09-catalog-hardware.md``) and parent T01
implementation (``services/api/catalog/hardware/hardware_catalog_api.py``, #968)
plus the E02 universal hardware catalog model
(``schemas/hardware-catalog/universal-hardware-catalog-model/hardware_catalog.py``)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/catalog/hardware/`` (#989) and parent T01 fixtures
(``services/api/catalog/hardware/fixtures.json``).

Package-specific invariant verified:
    Offer unset or unverified fields explicitly; deny physical unit parameters
    and tenant observations on catalog endpoints.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or database I/O, synthetic data only. Records explicit unexercised
capabilities without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
from typing import Any
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK_ITEM_ID = "UAD-E13-WP09-T01-ST02"
ISSUE_NUMBER = 990
PARENT_WORK_ITEM_ID = "UAD-E13-WP09-T01"
PARENT_ISSUE_NUMBER = 968
SIBLING_WORK_ITEM_ID = "UAD-E13-WP09-T01-ST01"
SIBLING_ISSUE_NUMBER = 989
INVARIANT_STATEMENT = (
    "Offer unset or unverified fields explicitly; deny physical unit parameters "
    "and tenant observations on catalog endpoints."
)

PARENT_DIR = ROOT / "services" / "api" / "catalog" / "hardware"
PARENT_MODULE_PATH = PARENT_DIR / "hardware_catalog_api.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_api_catalog_hardware.py"

E02_DIR = ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model"
E02_MODEL_PATH = E02_DIR / "hardware_catalog.py"
E02_CONTRACT_PATH = E02_DIR / "contract.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "catalog" / "hardware"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp09_st01_hardware_catalog_apis.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-09-catalog-hardware.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP09-T01-ST02.md"

SYNTHETIC_CURSOR_SECRET = b"synthetic-e13-wp09-st02-cursor-secret-32b"
WRONG_CURSOR_SECRET = b"wrong-synthetic-e13-wp09-st02-secret-32b"
SYNTHETIC_TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-100000000990"
SYNTHETIC_DEVICE_ID = "15941709-aeca-49bd-bad5-7bda6f21a990"
SYNTHETIC_REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-100000000990"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)

FORBIDDEN_OUTPUT_TOKENS: tuple[str, ...] = (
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
        "id": "postgresql-hardware-catalog-persistence",
        "capability": "PostgreSQL hardware_catalog schema reads and user_data/software_catalog isolation at DB level",
        "reason": "Deferred in E13-09 Section 11: contract is exercised strictly against in-memory HardwareCatalogStore.",
        "contract_deferred_keyword": "no postgresql",
    },
    {
        "id": "live-http-server-transport",
        "capability": "Live HTTP/ASGI transport, TLS termination, and socket wire framing",
        "reason": "Deferred in E13-09 Section 11: requests execute in-memory via hardware_catalog_api.serve().",
        "contract_deferred_keyword": "live http server",
    },
    {
        "id": "openapi-emission-for-hardware-catalog",
        "capability": "OpenAPI 3.1 schema emission from hardware_catalog_api module alone",
        "reason": "Deferred in E13-09 Section 11: OpenAPI emission is owned separately by E13-18.",
        "contract_deferred_keyword": "openapi emission",
    },
    {
        "id": "rate-limiting-and-caching-headers",
        "capability": "HTTP rate-limiting (429 / Retry-After) and Cache-Control / ETag caching headers",
        "reason": "Deferred in E13-09 Section 11 as E13-wide cross-cutting concerns.",
        "contract_deferred_keyword": "rate limiting and caching headers",
    },
    {
        "id": "upstream-store-503-unavailable",
        "capability": "503 UAD_DEPENDENCY_UNAVAILABLE error emission on upstream catalog store failure",
        "reason": "Listed in E13-09 Section 8 for external callers, but HardwareCatalogStore is in-memory and validated at construction.",
        "contract_deferred_keyword": "in-memory validated store",
    },
    {
        "id": "cursor-signing-key-rotation",
        "capability": "Runtime HMAC cursor key rotation and active cursor revocation lists",
        "reason": "Verification uses static synthetic 32-byte keys; key rotation is not wired in hardware_catalog_api.py.",
        "contract_deferred_keyword": "in-memory validated store",
    },
    {
        "id": "dispatch-ensure-params-problem-conversion",
        "capability": "HTTP 400 problem conversion for per-endpoint _dispatch CatalogAPIError (e.g. limit on /index or missing query on /identifiers)",
        "reason": "hardware_catalog_api.serve() catches CatalogAPIError from _validate_query/_normalize_path but lets _dispatch CatalogAPIError propagate; verified as raised CatalogAPIError without mutating parent T01 code.",
        "contract_deferred_keyword": "in-memory validated store",
    },
    {
        "id": "platform-matrix-readiness-upgrade",
        "capability": "Upgrading project/platform-matrix.yaml beyond not-yet-verified",
        "reason": "Explicitly deferred in E13-09 Section 11 without full stack deployment.",
        "contract_deferred_keyword": "not-yet-verified",
    },
)


def _load_module(module_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


api = _load_module("uad_e13_wp09_st02_hardware_catalog_api", PARENT_MODULE_PATH)
e02_model = _load_module("uad_e13_wp09_st02_e02_hardware_catalog", E02_MODEL_PATH)

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    pagination,
    request_context,
)

ST01_CASES_DATA: dict[str, Any] = api.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = api.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CASES_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in ST01_CASES}
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
ST01_CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in ST01_CONTROLS}
ST01_NOW: int = ST01_CASES_DATA["now"]
ST01_REQUEST_ID: str = ST01_CASES_DATA["request_id"]
T01_NOW: int = 1767225600


def _st01_store() -> Any:
    return api.HardwareCatalogStore(ST01_CASES_DATA["catalog"])


def _t01_store() -> Any:
    return api.HardwareCatalogStore(PARENT_FIXTURE_DATA["catalog"])


def _context(spec: dict[str, Any], request_id: str) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=request_id,
        plane=request_context.Plane(spec.get("context_plane", "shared_catalog")),
        tenant_id=spec.get("context_tenant_id"),
    )


def _format_path(spec: dict[str, Any]) -> str:
    params = spec.get("params")
    if not params:
        return spec["path"]
    return spec["path"].format(
        **{key: quote(value, safe="") for key, value in params.items()}
    )


def _serve_spec(
    spec: dict[str, Any],
    store: Any,
    *,
    request_id: str = ST01_REQUEST_ID,
    now: int = ST01_NOW,
    secret: bytes = SYNTHETIC_CURSOR_SECRET,
) -> Any:
    return api.serve(
        store,
        method=spec["method"],
        path=_format_path(spec),
        context=_context(spec, request_id),
        principal_kind=boundaries.PrincipalKind(
            spec.get("principal_kind", "interactive_user")
        ),
        scopes=set(spec.get("scopes", ["catalog:read"])),
        secret=secret,
        query=spec.get("query"),
        now=now,
        principal_tenant_id=spec.get("principal_tenant_id"),
    )


def _shared_ctx(request_id: str = SYNTHETIC_REQUEST_ID) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=request_id,
        plane=request_context.Plane.SHARED_CATALOG,
        tenant_id=None,
    )


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc_text: str, heading: str) -> str:
    marker = f"## {heading}"
    assert marker in doc_text, f"missing heading {marker!r}"
    tail = doc_text.split(marker, 1)[1]
    next_heading = re.search(r"\n## \d+\.", tail)
    return tail[: next_heading.start()] if next_heading else tail


def _assert_no_unit_or_tenant_leak(document: dict[str, Any], label: str) -> None:
    serialized = json.dumps(document).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: forbidden token {token!r} in response"
    api.assert_no_unit_data(document)


def _assert_canonical_problem(
    response: Any,
    *,
    expected_status: int,
    expected_code: str,
    request_id: str,
    label: str,
) -> None:
    assert response.http_status == expected_status, label
    assert response.headers["X-Request-Id"] == request_id, label
    assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE, label
    doc = response.document
    api_errors.validate_problem_document(doc)
    assert doc["request_id"] == request_id, label
    assert doc["code"] == expected_code, label
    assert doc["status"] == expected_status, label
    assert doc["details"] == {}, label
    assert "data" not in doc, label


def _assert_spec_edge_invariants(spec: dict[str, Any], label: str) -> None:
    required_keys = {"id", "subject_id", "name", "unit", "value_status", "value", "present", "evidence"}
    assert required_keys <= set(spec), (label, spec)
    assert spec["unit"] == api.CONTRACT["spec_units"][spec["name"]], (label, spec["name"])
    status = spec["value_status"]
    assert status in api.CONTRACT["value_statuses"], (label, status)
    if spec["present"] is False:
        assert status == "unknown"
        assert spec["value"] is None
        assert spec["id"] is None
        assert spec["subject_id"] is None
        assert spec["evidence"] == []
        return
    assert spec["present"] is True
    assert spec["id"] is not None
    assert spec["subject_id"] is not None
    assert spec["evidence"], (label, spec["name"])
    for edge in spec["evidence"]:
        assert edge["rights"] in {"cleared", "synthetic"}
        if edge["rights"] == "cleared":
            assert edge["terms"]
    if status == "unknown":
        assert spec["value"] is None
    elif status == "published":
        assert isinstance(spec["value"], (int, float)) and not isinstance(spec["value"], bool)
        assert any(edge["kind"] == "publisher_document" for edge in spec["evidence"])
    elif status == "measured":
        assert isinstance(spec["value"], (int, float)) and not isinstance(spec["value"], bool)
        assert any(edge["kind"] == "measurement" for edge in spec["evidence"])


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic verification summary for UAD-E13-WP09-T01-ST02."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_fixture_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "contract_name": api.CONTRACT["contract"],
        "contract_version": api.CONTRACT["version"],
        "api_version": api.API_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "exercised": {
            "st01_positive_cases": len(ST01_CASES),
            "st01_dataset_patch_controls": sum(
                len(ctrl["patches"])
                for ctrl in ST01_CONTROLS
                if ctrl["operation"] == "dataset_patch_rejection"
            ),
            "st01_request_denial_controls": sum(
                len(ctrl["requests"])
                for ctrl in ST01_CONTROLS
                if ctrl["operation"] == "request_denial"
            ),
            "st01_runtime_fail_closed_controls": sum(
                1 for ctrl in ST01_CONTROLS if ctrl["operation"] == "runtime_fail_closed"
            ),
            "parent_t01_request_cases": len(PARENT_FIXTURE_DATA["requests"]),
            "parent_t01_dataset_cases": len(PARENT_FIXTURE_DATA["dataset_cases"]),
            "api_resources": len(api.CATALOG_RESOURCES),
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


# --- 1. Artifact layout, stdlib/offline self-audit, and doc/schema sync ------


def test_artifact_layout_synthetic_markers_and_no_forbidden_imports() -> None:
    for required_path in (
        PARENT_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        E02_MODEL_PATH,
        E02_CONTRACT_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_PATH,
    ):
        assert required_path.is_file(), f"missing required file {required_path}"

    # Zero __init__.py files in tests/contracts/ or ST01 fixture directory.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()

    # Verify AST imports of parent module, E02 model, and this contract suite are stdlib-only / offline.
    for py_path in (PARENT_MODULE_PATH, E02_MODEL_PATH, Path(__file__)):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])
        bad = imported_roots & FORBIDDEN_RUNTIME_IMPORTS
        assert not bad, f"{py_path} imports forbidden runtime modules: {sorted(bad)}"

    # Verify synthetic flags and absence of credential patterns across fixture files.
    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw = fixture_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(raw), f"{fixture_path} matched secret pattern {pat.pattern}"
        parsed = json.loads(raw)
        assert parsed["synthetic"] is True

    for st01_doc in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert st01_doc["issue"] == SIBLING_ISSUE_NUMBER
        assert st01_doc["work_item"] == SIBLING_WORK_ITEM_ID
        assert st01_doc["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert st01_doc["synthetic_only"] is True
        assert st01_doc["contains_real_pii_or_serials"] is False

    # Verify E13-09 doc tables match code renderers and parent fixture.
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _extract_doc_block(doc_text, "RESOURCE TABLE") == api.render_resource_table()
    assert _extract_doc_block(doc_text, "REQUEST TABLE") == api.render_request_table(
        PARENT_FIXTURE_DATA
    )

    # Verify API module loaded the exact E02 contract JSON.
    assert api.CONTRACT == json.loads(E02_CONTRACT_PATH.read_text(encoding="utf-8"))
    assert e02_model.validate(ST01_CASES_DATA["catalog"], api.CONTRACT) == []
    assert e02_model.validate(PARENT_FIXTURE_DATA["catalog"], api.CONTRACT) == []


# --- 2. Execute all ST01 and parent T01 positive/negative request cases -----


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_fixture_cases_against_parent_api(case: dict[str, Any]) -> None:
    store = _st01_store()
    response = _serve_spec(case, store)
    expected = case["expected"]
    assert response.headers["X-Request-Id"] == ST01_REQUEST_ID
    assert response.http_status == expected["http_status"], case["id"]

    if response.http_status != 200:
        _assert_canonical_problem(
            response,
            expected_status=expected["http_status"],
            expected_code=expected["code"],
            request_id=ST01_REQUEST_ID,
            label=case["id"],
        )
        return

    document = response.document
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
        actual_statuses = {
            rev["id"]: [rev["revision_status"], rev["revision_label"], rev["resolved"]]
            for rev in document["revisions"]
        }
        assert actual_statuses == expected["revision_statuses"]
        for rev in document["revisions"]:
            assert rev["evidence"]
            for spec in rev["specifications"]:
                _assert_spec_edge_invariants(spec, f"{case['id']}:{rev['id']}:{spec['name']}")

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
        assert len(specs_source) == len(api.CONTRACT["spec_units"])
        assert {s["name"] for s in specs_source} == set(api.CONTRACT["spec_units"])
        for spec in specs_source:
            _assert_spec_edge_invariants(spec, f"{case['id']}:{spec['name']}")
        by_name = {spec["name"]: spec for spec in specs_source}
        for name in expected.get("recorded_unknown_specs", []):
            assert by_name[name]["present"] is True
            assert by_name[name]["value_status"] == "unknown"
            assert by_name[name]["value"] is None
        for name in expected.get("projected_unknown_specs", []):
            assert by_name[name]["present"] is False
            assert by_name[name]["value_status"] == "unknown"
            assert by_name[name]["value"] is None
        for name, value in expected.get("published_specs", {}).items():
            assert by_name[name]["value_status"] == "published"
            assert by_name[name]["value"] == value
        for name, value in expected.get("measured_specs", {}).items():
            assert by_name[name]["value_status"] == "measured"
            assert by_name[name]["value"] == value

    if "subject_type" in expected:
        assert document["subject_type"] == expected["subject_type"]
        assert document["subject"]["id"] == expected["subject_id"]
        edge = document["identifier"]["evidence"][0]
        assert edge["rights"] == expected["evidence_rights"]
        if "evidence_terms" in expected:
            assert edge["terms"] == expected["evidence_terms"]


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["requests"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["requests"]],
)
def test_parent_t01_fixture_requests(case: dict[str, Any]) -> None:
    store = _t01_store()
    response = _serve_spec(
        case,
        store,
        request_id=SYNTHETIC_REQUEST_ID,
        now=T01_NOW,
    )
    expected = case["expected"]
    assert response.http_status == expected["http_status"], case["id"]
    if expected["http_status"] != 200:
        _assert_canonical_problem(
            response,
            expected_status=expected["http_status"],
            expected_code=expected["code"],
            request_id=SYNTHETIC_REQUEST_ID,
            label=f"t01:{case['id']}",
        )
        return
    _assert_no_unit_or_tenant_leak(response.document, f"t01:{case['id']}")
    if "items" in expected:
        assert len(response.document["items"]) == expected["items"]
    if "next_cursor" in expected:
        assert bool(response.document["next_cursor"]) is expected["next_cursor"]


# --- 3. Package-specific invariant verification -----------------------------


def test_invariant_unset_and_unverified_fields_are_always_explicit() -> None:
    """Every product and revision projects all catalog spec keys explicitly; unresolved revisions stay explicit."""
    store = _st01_store()
    all_spec_names = set(api.CONTRACT["spec_units"])

    # Every product detail projects the complete spec_units vocabulary and never hides unset/unknown fields.
    for prod in store.products():
        resp = api.serve(
            store,
            method="GET",
            path=f"/api/v1/hardware/catalog/products/{quote(prod['id'], safe='')}",
            context=_shared_ctx(),
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            secret=SYNTHETIC_CURSOR_SECRET,
            now=ST01_NOW,
        )
        assert resp.http_status == 200
        _assert_no_unit_or_tenant_leak(resp.document, prod["id"])
        assert len(resp.document["specifications"]) == len(all_spec_names)
        assert {s["name"] for s in resp.document["specifications"]} == all_spec_names
        for spec in resp.document["specifications"]:
            _assert_spec_edge_invariants(spec, f"{prod['id']}:{spec['name']}")
        assert resp.document["revision_ambiguity"]["unit_assignment"] == "never assigned by this API"
        for rev in resp.document["revisions"]:
            assert len(rev["specifications"]) == len(all_spec_names)
            assert {s["name"] for s in rev["specifications"]} == all_spec_names
            if rev["revision_status"] == "unresolved":
                assert rev["revision_label"] is None
                assert rev["resolved"] is False
            else:
                assert rev["revision_status"] == "evidenced"
                assert isinstance(rev["revision_label"], str) and rev["revision_label"]
                assert rev["resolved"] is True

    # Revision detail for every revision also projects all spec_units explicitly.
    for rev in store.revisions():
        resp = api.serve(
            store,
            method="GET",
            path=f"/api/v1/hardware/catalog/revisions/{quote(rev['id'], safe='')}",
            context=_shared_ctx(),
            principal_kind=boundaries.PrincipalKind.COLLECTOR_SERVICE,
            scopes={"catalog:read"},
            secret=SYNTHETIC_CURSOR_SECRET,
            now=ST01_NOW,
        )
        assert resp.http_status == 200
        _assert_no_unit_or_tenant_leak(resp.document, rev["id"])
        assert len(resp.document["revision"]["specifications"]) == len(all_spec_names)
        assert {s["name"] for s in resp.document["revision"]["specifications"]} == all_spec_names
        for spec in resp.document["revision"]["specifications"]:
            _assert_spec_edge_invariants(spec, f"{rev['id']}:{spec['name']}")

    # Equal product titles across distinct vendors remain separate identities.
    products_resp = api.serve(
        store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        now=ST01_NOW,
    )
    nova_items = [item for item in products_resp.document["items"] if item["title"] == "Nova X100"]
    assert len(nova_items) == 2
    assert {item["vendor_id"] for item in nova_items} == {
        "uad-hw-ven:synthetic-silicon",
        "uad-hw-ven:example-accelerators",
    }


def test_invariant_physical_unit_and_tenant_parameters_denied_across_endpoints() -> None:
    """Deny every unit query token (400) and tenant query/context (403) across all endpoints."""
    store = _st01_store()
    endpoints = (
        "/api/v1/hardware/catalog",
        "/api/v1/hardware/catalog/products",
        f"/api/v1/hardware/catalog/products/{quote('uad-hw-prod:synthetic-silicon/nova-x100', safe='')}",
        "/api/v1/hardware/catalog/revisions",
        f"/api/v1/hardware/catalog/revisions/{quote('uad-hw-rev:synthetic-silicon/nova-x100/a0', safe='')}",
        "/api/v1/hardware/catalog/identifiers",
    )

    for endpoint in endpoints:
        for unit_token in api.UNIT_QUERY_TOKENS:
            for key_variant in (unit_token, unit_token.upper(), f"custom_{unit_token}_tag"):
                resp = api.serve(
                    store,
                    method="GET",
                    path=endpoint,
                    context=_shared_ctx(),
                    principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
                    scopes={"catalog:read"},
                    secret=SYNTHETIC_CURSOR_SECRET,
                    query=f"{key_variant}=synthetic-placeholder-value",
                    now=ST01_NOW,
                )
                _assert_canonical_problem(
                    resp,
                    expected_status=400,
                    expected_code="UAD_REQ_INVALID_FORMAT",
                    request_id=SYNTHETIC_REQUEST_ID,
                    label=f"unit:{endpoint}:{key_variant}",
                )

        for tenant_key in api.TENANT_QUERY_KEYS:
            for key_variant in (tenant_key, tenant_key.upper()):
                resp = api.serve(
                    store,
                    method="GET",
                    path=endpoint,
                    context=_shared_ctx(),
                    principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
                    scopes={"catalog:read"},
                    secret=SYNTHETIC_CURSOR_SECRET,
                    query=f"{key_variant}={SYNTHETIC_TENANT_ID}",
                    now=ST01_NOW,
                )
                _assert_canonical_problem(
                    resp,
                    expected_status=403,
                    expected_code="UAD_AUTH_TENANT_MISMATCH",
                    request_id=SYNTHETIC_REQUEST_ID,
                    label=f"tenant_query:{endpoint}:{key_variant}",
                )

        private_ctx = request_context.RequestContext(
            request_id=SYNTHETIC_REQUEST_ID,
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=SYNTHETIC_TENANT_ID,
        )
        resp_ctx = api.serve(
            store,
            method="GET",
            path=endpoint,
            context=private_ctx,
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            secret=SYNTHETIC_CURSOR_SECRET,
            now=ST01_NOW,
            principal_tenant_id=SYNTHETIC_TENANT_ID,
        )
        _assert_canonical_problem(
            resp_ctx,
            expected_status=403,
            expected_code="UAD_AUTH_TENANT_MISMATCH",
            request_id=SYNTHETIC_REQUEST_ID,
            label=f"private_ctx:{endpoint}",
        )

    # All E02 forbidden fields and substrings are blocked at any depth by assert_no_unit_data.
    for field in api.CONTRACT["forbidden_fields"]:
        for candidate in (
            {field: "synthetic-placeholder"},
            {"nested": [{"deep": {field.upper(): "synthetic-placeholder"}}]},
        ):
            with pytest.raises(api.CatalogLeakError):
                api.assert_no_unit_data(candidate)
    for sub in api.CONTRACT["forbidden_substrings"]:
        with pytest.raises(api.CatalogLeakError):
            api.assert_no_unit_data({"nested": {f"board_{sub}_id": "EXAMPLE-SYNTHETIC"}})


# --- 4. Negative controls: ST01, parent T01, pagination, validation, fail-closed


@pytest.mark.parametrize(
    "control_id",
    [
        "NC-HW-001-UNIT-SERIAL-SCHEMA-REJECTION",
        "NC-HW-002-AMBIGUOUS-REVISION-AND-UNKNOWN-SPEC-SCHEMA-GUARDS",
    ],
)
def test_st01_dataset_patch_negative_controls(control_id: str) -> None:
    ctrl = ST01_CONTROLS_BY_ID[control_id]
    for entry in ctrl["patches"]:
        patched = e02_model.apply_patch(ST01_CASES_DATA["catalog"], entry["patch"])
        errors = e02_model.validate(patched, api.CONTRACT)
        assert any(err.startswith(entry["expected_error"]) for err in errors), (
            control_id,
            entry["case_id"],
            errors,
        )
        with pytest.raises(api.CatalogAPIError, match="dataset_invalid"):
            api.HardwareCatalogStore(patched)


def test_parent_t01_dataset_negative_controls() -> None:
    for case in PARENT_FIXTURE_DATA["dataset_cases"]:
        patched = e02_model.apply_patch(PARENT_FIXTURE_DATA["catalog"], case["patch"])
        errors = e02_model.validate(patched, api.CONTRACT)
        assert any(err.startswith(case["expected_error"]) for err in errors), (
            case["id"],
            errors,
        )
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
def test_st01_request_denial_negative_controls(control_id: str) -> None:
    ctrl = ST01_CONTROLS_BY_ID[control_id]
    store = _st01_store()
    for req in ctrl["requests"]:
        resp = _serve_spec(req, store)
        _assert_canonical_problem(
            resp,
            expected_status=req["expected_status"],
            expected_code=req["expected_code"],
            request_id=ST01_REQUEST_ID,
            label=f"{control_id}:{req['case_id']}",
        )


def test_st01_runtime_leak_and_rights_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-HW-006-RESPONSE-LEAK-AND-RIGHTS-FAIL-CLOSED"]
    expected = ctrl["expected"]
    store = _st01_store()

    # 1. Runtime leak in response fails closed as 500 UAD_INTERNAL with zero leaked tokens.
    original_product_detail = api._product_detail

    def _leaking_product_detail(target_store: Any, product_id: str) -> dict[str, Any]:
        doc = original_product_detail(target_store, product_id)
        doc["unit_serial"] = "EXAMPLE-SYNTHETIC-LEAK-SERIAL"
        return doc

    monkeypatch.setattr(api, "_product_detail", _leaking_product_detail)
    leak_resp = _serve_spec(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products/{product_id}",
            "params": {"product_id": "uad-hw-prod:synthetic-silicon/nova-x100"},
        },
        store,
    )
    monkeypatch.undo()
    _assert_canonical_problem(
        leak_resp,
        expected_status=expected["http_status"],
        expected_code=expected["code"],
        request_id=ST01_REQUEST_ID,
        label="runtime-leak-guard",
    )
    serialized_leak = json.dumps(leak_resp.document).lower()
    for token in expected["forbidden_response_tokens"]:
        assert token not in serialized_leak
    assert "example-synthetic-leak-serial" not in serialized_leak

    # 2. Unpublishable evidence rights or cleared-without-terms at serve time fail closed (500 UAD_INTERNAL).
    for mutation_label, mutator in (
        ("not_cleared", lambda prod: prod["evidence"][0].__setitem__("rights", "not_cleared")),
        ("unknown_rights", lambda prod: prod["evidence"][0].__setitem__("rights", "unknown")),
        ("cleared_no_terms", lambda prod: prod["evidence"][0].update({"rights": "cleared", "terms": None})),
        ("empty_evidence", lambda prod: prod.__setitem__("evidence", [])),
    ):
        rights_store = _st01_store()
        prod = copy.deepcopy(rights_store.product("uad-hw-prod:synthetic-silicon/nova-x100"))
        mutator(prod)
        rights_store._products["uad-hw-prod:synthetic-silicon/nova-x100"] = prod
        resp = _serve_spec(
            {
                "method": "GET",
                "path": "/api/v1/hardware/catalog/products/{product_id}",
                "params": {"product_id": "uad-hw-prod:synthetic-silicon/nova-x100"},
            },
            rights_store,
        )
        _assert_canonical_problem(
            resp,
            expected_status=expected["http_status"],
            expected_code=expected["code"],
            request_id=ST01_REQUEST_ID,
            label=f"rights:{mutation_label}",
        )
        assert "not_cleared" not in json.dumps(resp.document).lower()


def test_cursor_pagination_boundaries_revisions_and_replay_protections() -> None:
    store = _st01_store()

    # Walk all 6 revisions with limit=2 across 3 pages.
    seen_rev_ids: list[str] = []
    cursor: str | None = None
    for page_idx in range(3):
        query = "limit=2" if cursor is None else f"limit=2&cursor={cursor}"
        page = api.serve(
            store,
            method="GET",
            path="/api/v1/hardware/catalog/revisions",
            context=_shared_ctx(),
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            secret=SYNTHETIC_CURSOR_SECRET,
            query=query,
            now=ST01_NOW,
        )
        assert page.http_status == 200
        assert set(page.document) == {"cursor", "next_cursor", "items"}
        assert page.document["cursor"] == cursor
        assert len(page.document["items"]) == 2
        seen_rev_ids.extend(item["id"] for item in page.document["items"])
        cursor = page.document["next_cursor"]
        if page_idx < 2:
            assert cursor
        else:
            assert cursor is None
    assert seen_rev_ids == [r["id"] for r in store.revisions()]

    # Products filtered pagination binds filters canonically into cursor resource.
    p_page = api.serve(
        store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        query="limit=1",
        now=ST01_NOW,
    )
    prod_cursor = p_page.document["next_cursor"]
    assert prod_cursor

    # Exact TTL boundary: +300s allowed, +301s rejected.
    at_ttl = api.serve(
        store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        query=f"limit=1&cursor={prod_cursor}",
        now=ST01_NOW + pagination.DEFAULT_CURSOR_TTL_SECONDS,
    )
    assert at_ttl.http_status == 200

    past_ttl = api.serve(
        store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        query=f"limit=1&cursor={prod_cursor}",
        now=ST01_NOW + pagination.DEFAULT_CURSOR_TTL_SECONDS + 1,
    )
    _assert_canonical_problem(
        past_ttl,
        expected_status=400,
        expected_code="UAD_REQ_INVALID_CURSOR",
        request_id=SYNTHETIC_REQUEST_ID,
        label="cursor-past-ttl",
    )

    # Wrong signing secret, cross-filter replay, and deleted last_key are rejected.
    wrong_secret = api.serve(
        store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=WRONG_CURSOR_SECRET,
        query=f"limit=1&cursor={prod_cursor}",
        now=ST01_NOW,
    )
    _assert_canonical_problem(
        wrong_secret,
        expected_status=400,
        expected_code="UAD_REQ_INVALID_CURSOR",
        request_id=SYNTHETIC_REQUEST_ID,
        label="cursor-wrong-secret",
    )

    cross_filter = api.serve(
        store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        query=f"category=cpu&vendor_id=uad-hw-ven:synthetic-silicon&cursor={prod_cursor}",
        now=ST01_NOW,
    )
    _assert_canonical_problem(
        cross_filter,
        expected_status=400,
        expected_code="UAD_REQ_INVALID_CURSOR",
        request_id=SYNTHETIC_REQUEST_ID,
        label="cursor-cross-filter",
    )

    # Cursor whose last_key is absent from the store fails with UAD_REQ_INVALID_CURSOR.
    t01_store = _t01_store()
    missing_key = api.serve(
        t01_store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        query=f"limit=1&cursor={prod_cursor}",
        now=ST01_NOW,
    )
    _assert_canonical_problem(
        missing_key,
        expected_status=400,
        expected_code="UAD_REQ_INVALID_CURSOR",
        request_id=SYNTHETIC_REQUEST_ID,
        label="cursor-missing-last-key",
    )


def test_additional_input_path_method_and_loader_negative_controls() -> None:
    store = _st01_store()

    # Exact MAX_PAGE_LIMIT=200 succeeds; 0, -1, non-digit, and 201 fail.
    ok_max = api.serve(
        store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        query=f"limit={api.MAX_PAGE_LIMIT}",
        now=ST01_NOW,
    )
    assert ok_max.http_status == 200

    for bad_limit in ("0", "-1", "abc", str(api.MAX_PAGE_LIMIT + 1)):
        resp = api.serve(
            store,
            method="GET",
            path="/api/v1/hardware/catalog/products",
            context=_shared_ctx(),
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            secret=SYNTHETIC_CURSOR_SECRET,
            query=f"limit={bad_limit}",
            now=ST01_NOW,
        )
        _assert_canonical_problem(
            resp,
            expected_status=400,
            expected_code="UAD_REQ_INVALID_FORMAT",
            request_id=SYNTHETIC_REQUEST_ID,
            label=f"bad-limit:{bad_limit}",
        )

    # Disallowed query parameters on endpoints that take none, plus missing params on /identifiers,
    # are rejected by _dispatch via CatalogAPIError (not converted to 400 inside serve()).
    for method, path, query in (
        ("GET", "/api/v1/hardware/catalog", "limit=1"),
        (
            "GET",
            f"/api/v1/hardware/catalog/products/{quote('uad-hw-prod:synthetic-silicon/nova-x100', safe='')}",
            "limit=1",
        ),
        (
            "GET",
            f"/api/v1/hardware/catalog/revisions/{quote('uad-hw-rev:synthetic-silicon/nova-x100/a0', safe='')}",
            "limit=1",
        ),
        ("GET", "/api/v1/hardware/catalog/identifiers", None),
        ("GET", "/api/v1/hardware/catalog/identifiers", "namespace=pci&value=fff0:0100&limit=1"),
    ):
        with pytest.raises(api.CatalogAPIError):
            api.serve(
                store,
                method=method,
                path=path,
                context=_shared_ctx(),
                principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
                scopes={"catalog:read"},
                secret=SYNTHETIC_CURSOR_SECRET,
                query=query,
                now=ST01_NOW,
            )

    # Malformed paths fail closed with 400 UAD_REQ_INVALID_FORMAT.
    for bad_path in (
        "api/v1/hardware/catalog",
        "/api/v1/hardware/catalog#fragment",
        "/api/v1/hardware/catalog/products with space",
        "/api/v1/hardware/catalog/./products",
        "https://example.invalid/api/v1/hardware/catalog",
    ):
        resp = api.serve(
            store,
            method="GET",
            path=bad_path,
            context=_shared_ctx(),
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            secret=SYNTHETIC_CURSOR_SECRET,
            now=ST01_NOW,
        )
        _assert_canonical_problem(
            resp,
            expected_status=400,
            expected_code="UAD_REQ_INVALID_FORMAT",
            request_id=SYNTHETIC_REQUEST_ID,
            label=f"bad-path:{bad_path}",
        )

    # Unsupported HTTP method HEAD is rejected cleanly via boundaries.authorize -> 400 UAD_REQ_INVALID_FORMAT.
    head_resp = api.serve(
        store,
        method="HEAD",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SYNTHETIC_CURSOR_SECRET,
        now=ST01_NOW,
    )
    _assert_canonical_problem(
        head_resp,
        expected_status=400,
        expected_code="UAD_REQ_INVALID_FORMAT",
        request_id=SYNTHETIC_REQUEST_ID,
        label="head-method-rejected",
    )

    # PUT write method is denied with 403 UAD_AUTH_FORBIDDEN.
    put_resp = api.serve(
        store,
        method="PUT",
        path="/api/v1/hardware/catalog/products",
        context=_shared_ctx(),
        principal_kind=boundaries.PrincipalKind.COLLECTOR_SERVICE,
        scopes={"catalog:read", "ingest:write"},
        secret=SYNTHETIC_CURSOR_SECRET,
        now=ST01_NOW,
    )
    _assert_canonical_problem(
        put_resp,
        expected_status=403,
        expected_code="UAD_AUTH_FORBIDDEN",
        request_id=SYNTHETIC_REQUEST_ID,
        label="put-method-rejected",
    )

    # Oversized filter / cursor inputs are rejected with 400 UAD_REQ_INVALID_FORMAT.
    long_vendor = "uad-hw-ven:" + ("a" * api.MAX_FILTER_LENGTH)
    long_cursor = "a" * (api.MAX_CURSOR_LENGTH + 1)
    for bad_query in (f"vendor_id={long_vendor}", f"cursor={long_cursor}", "namespace=unknown_ns&value=0001:0002"):
        resp = api.serve(
            store,
            method="GET",
            path="/api/v1/hardware/catalog/products",
            context=_shared_ctx(),
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            secret=SYNTHETIC_CURSOR_SECRET,
            query=bad_query,
            now=ST01_NOW,
        )
        _assert_canonical_problem(
            resp,
            expected_status=400,
            expected_code="UAD_REQ_INVALID_FORMAT",
            request_id=SYNTHETIC_REQUEST_ID,
            label=f"oversized-or-bad-ns:{bad_query[:24]}",
        )

    # load_fixture fails closed on missing file, malformed JSON, non-dict, and synthetic!=True.
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        with pytest.raises(api.CatalogAPIError):
            api.load_fixture(tmp / "missing.json")
        bad_json = tmp / "bad.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(api.CatalogAPIError):
            api.load_fixture(bad_json)
        list_json = tmp / "list.json"
        list_json.write_text(json.dumps([{"synthetic": True}]), encoding="utf-8")
        with pytest.raises(api.CatalogAPIError):
            api.load_fixture(list_json)
        non_syn = tmp / "non_syn.json"
        non_syn.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        with pytest.raises(api.CatalogAPIError):
            api.load_fixture(non_syn)


# --- 5. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_fixture_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False

    assert report["exercised"] == {
        "st01_positive_cases": 18,
        "st01_dataset_patch_controls": 20,
        "st01_request_denial_controls": 25,
        "st01_runtime_fail_closed_controls": 1,
        "parent_t01_request_cases": 23,
        "parent_t01_dataset_cases": 9,
        "api_resources": 6,
    }

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    deferred_section = _extract_section(doc_text, "11. Deferred").lower()
    api_source = PARENT_MODULE_PATH.read_text(encoding="utf-8")

    # Confirm the unexercised 503 code and HTTP cache/rate-limit headers truly are absent in parent implementation.
    assert "UAD_DEPENDENCY_UNAVAILABLE" not in api_source
    assert "Cache-Control" not in api_source
    assert "Retry-After" not in api_source

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({item["id"] for item in unexercised}) == len(unexercised)
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_deferred_keyword"] in deferred_section
