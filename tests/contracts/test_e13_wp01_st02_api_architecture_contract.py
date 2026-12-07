"""Offline contract verification suite for UAD-E13-WP01-T01-ST02 (#942).

Verifies the REST API baseline architecture contract
(``docs/architecture/contracts/e13-01-architecture-contracts.md``) and parent
T01 executable contract package (``services/api/architecture/contracts/``, #912)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/architecture/contracts/`` (#941) and the parent
T01 fixture file ``services/api/architecture/contracts/fixtures.json``.

Package-specific invariant:
    Specify private user/device plane, shared catalog plane, request IDs and
    strict read/write boundaries.

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
"""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = ROOT / "services" / "api" / "architecture" / "contracts"
PARENT_FIXTURE_PATH = CONTRACTS_DIR / "fixtures.json"
PARENT_TESTS_PATH = CONTRACTS_DIR / "test_contracts.py"
IDENTITY_ERRORS_PATH = ROOT / "services" / "api" / "auth" / "identity" / "errors.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-01-architecture-contracts.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "architecture" / "contracts"
ERROR_FIXTURE_PATH = FIXTURE_DIR / "error-envelopes-and-negative-controls.json"
BOUNDARY_FIXTURE_PATH = FIXTURE_DIR / "planes-context-and-pagination-contracts.json"

INVARIANT_STATEMENT = (
    "Specify private user/device plane, shared catalog plane, request IDs and "
    "strict read/write boundaries."
)

SYNTHETIC_CURSOR_SECRET = b"synthetic-test-cursor-secret-32b"
WRONG_CURSOR_SECRET = b"wrong-synthetic-test-secret-32by"

TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE_A = "15941709-aeca-49bd-bad5-7bda6f21a620"
DEVICE_B = "25941709-aeca-49bd-bad5-7bda6f21a621"
SYNTHETIC_REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

# Explicit record of capabilities intentionally not exercised in this offline
# contract verification suite (aligned with Section 8 of the contract doc).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "openapi-3-1-emission",
        "capability": "OpenAPI 3.1 schema emission for baseline routes and RFC 9457 envelopes",
        "reason": "Deferred in E13-01 Section 8 to dedicated OpenAPI specification work.",
        "contract_deferred_keyword": "openapi 3.1",
    },
    {
        "id": "head-options-and-405-semantics",
        "capability": "HEAD/OPTIONS HTTP method handling and explicit 405 Method Not Allowed behavior",
        "reason": "Deferred in E13-01 Section 8; baseline contract allowlists GET/POST and maps disallowed methods to UAD_AUTH_FORBIDDEN (403).",
        "contract_deferred_keyword": "head",
    },
    {
        "id": "rate-limit-headers-and-budget-policy",
        "capability": "Rate-limit response headers (Retry-After/X-RateLimit-*) and concrete UAD_RATE_LIMITED budget enforcement",
        "reason": "Deferred in E13-01 Section 8 to rate-limiting work; only the canonical UAD_RATE_LIMITED error envelope is verified.",
        "contract_deferred_keyword": "rate-limit",
    },
    {
        "id": "internal-catalog-admission-write-path",
        "capability": "Internal maintenance write path for hardware_catalog and software_catalog admission",
        "reason": "Deferred in E13-01 Section 8; shared catalog REST surface is strictly read-only.",
        "contract_deferred_keyword": "catalog admission",
    },
    {
        "id": "cursor-key-rotation-and-revocation",
        "capability": "Cursor HMAC signing-key rotation and active cursor revocation lists",
        "reason": "Deferred in E13-01 Section 8; verification uses static synthetic 32-byte keys.",
        "contract_deferred_keyword": "rotation",
    },
    {
        "id": "identity-package-import-cutover",
        "capability": "Runtime cutover removing local error subset from services/api/auth/identity/errors.py",
        "reason": "Deferred in E13-01 Section 8; lossless normalization compatibility is verified instead without mutating identity module.",
        "contract_deferred_keyword": "services/api/auth/identity/",
    },
    {
        "id": "live-http-server-and-postgresql-schemas",
        "capability": "Live HTTP ASGI/WSGI transport, TLS termination, and PostgreSQL user_data/hardware_catalog/software_catalog queries",
        "reason": "Contract package is stdlib-only and I/O-free; network and database access are intentionally excluded.",
        "contract_deferred_keyword": "executable",
    },
)


def _load_contracts_package() -> Any:
    module_name = "services.api.architecture.contracts"
    if module_name in sys.modules:
        return sys.modules[module_name]
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location(
        module_name,
        CONTRACTS_DIR / "__init__.py",
        submodule_search_locations=[str(CONTRACTS_DIR)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load contracts package from {CONTRACTS_DIR}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_identity_errors_module() -> Any:
    module_name = "uad_e13_wp01_st02_identity_errors"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, IDENTITY_ERRORS_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load identity errors module from {IDENTITY_ERRORS_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


c = _load_contracts_package()
from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    pagination,
    request_context,
)

id_errors = _load_identity_errors_module()

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ERROR_FIXTURE: dict[str, Any] = json.loads(ERROR_FIXTURE_PATH.read_text(encoding="utf-8"))
BOUNDARY_FIXTURE: dict[str, Any] = json.loads(BOUNDARY_FIXTURE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no network")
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


def _sign_raw_cursor_payload(payload: dict[str, Any], secret: bytes) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    sig = hmac.new(secret, raw, hashlib.sha256).digest()
    encoded_raw = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    encoded_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{encoded_raw}.{encoded_sig}"


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP01-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP01-T01-ST02",
        "issue": 942,
        "parent_issue": 912,
        "sibling_fixture_issue": 941,
        "contract": "uad.e13.architecture.contracts",
        "contract_version": api_errors.SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "planes": [plane.value for plane in c.Plane],
        "route_count": len(c.ROUTE_RULES),
        "error_catalog_count": len(c.ERROR_CATALOG),
        "exercised": {
            "st01_canonical_catalog_cases": len(ERROR_FIXTURE["canonical_catalog_cases"]),
            "st01_legacy_normalization_cases": len(ERROR_FIXTURE["legacy_normalization_cases"]),
            "st01_error_negative_controls": len(ERROR_FIXTURE["negative_controls"]),
            "st01_request_context_cases": len(BOUNDARY_FIXTURE["request_context_cases"]),
            "st01_route_boundary_cases": len(BOUNDARY_FIXTURE["route_boundary_cases"]),
            "st01_pagination_cases": len(BOUNDARY_FIXTURE["pagination_cases"]),
            "st01_page_envelope_cases": len(BOUNDARY_FIXTURE["page_envelope_cases"]),
            "parent_error_envelopes": len(PARENT_FIXTURE["error_envelopes"]),
            "parent_request_contexts": len(PARENT_FIXTURE["request_contexts"]),
            "parent_routes": len(PARENT_FIXTURE["routes"]),
            "parent_pagination": len(PARENT_FIXTURE["pagination"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, three-collections alignment & stdlib purity -


def test_contract_doc_tables_and_three_collections_plane_mapping() -> None:
    assert "UAD-E13-WP01-T01" in CONTRACT_DOC
    assert "#912" in CONTRACT_DOC
    assert "#941" in CONTRACT_DOC and "#942" in CONTRACT_DOC

    assert _extract_doc_block(CONTRACT_DOC, "ERROR CATALOG") == api_errors.render_catalog_table()
    assert _extract_doc_block(CONTRACT_DOC, "ROUTE TABLE") == boundaries.render_route_table()

    # Three-collections constraint: user_data vs hardware_catalog & software_catalog.
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
        assert schema_name in CONTRACT_DOC

    planes_section = _extract_section(CONTRACT_DOC, "2. Planes and tenant context")
    assert "`user_data`" in planes_section
    assert "`hardware_catalog`, `software_catalog`" in planes_section
    assert "private user/device" in planes_section
    assert "shared catalog" in planes_section

    # Parent test file exists and covers all four contract test classes.
    for cls_name in ("TestErrorContract", "TestRequestContext", "TestBoundaries", "TestPagination"):
        assert f"class {cls_name}" in PARENT_TESTS_SRC


def test_contracts_package_is_stdlib_only_and_io_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
    }
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen"}
    runtime_files = (
        "__init__.py",
        "api_errors.py",
        "boundaries.py",
        "pagination.py",
        "request_context.py",
    )
    for filename in runtime_files:
        tree = ast.parse((CONTRACTS_DIR / filename).read_text(encoding="utf-8"), filename=filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden_modules, f"{filename} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in forbidden_modules, f"{filename} imports from {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{filename} calls {node.func.id}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, f"{filename} calls .{node.func.attr}"


# --- 2. Sibling ST01 & Parent T01 fixture verification ---------------------


def test_st01_and_parent_fixtures_are_synthetic_and_complete() -> None:
    discovered = sorted(FIXTURE_DIR.glob("*.json"))
    assert discovered == sorted([BOUNDARY_FIXTURE_PATH, ERROR_FIXTURE_PATH])

    for path in discovered:
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload.get("synthetic") is True
        assert payload.get("contract") == "uad.e13.architecture.contracts"
        assert payload.get("contract_version") == api_errors.SCHEMA_VERSION
        assert payload.get("work_item") == "UAD-E13-WP01-T01-ST01"
        assert payload.get("issue") == 941
        assert payload.get("parent_issue") == 912

    assert PARENT_FIXTURE.get("synthetic") is True

    covered_codes = {case["expected"]["code"] for case in ERROR_FIXTURE["canonical_catalog_cases"]}
    assert covered_codes == set(c.ERROR_CATALOG.keys())

    expected_routes = {(rule.template, method) for rule in c.ROUTE_RULES for method in rule.methods}
    tenant_a = BOUNDARY_FIXTURE["identifiers"]["tenant_a"]
    covered_routes = {
        (case["path"].replace(tenant_a, "{tenant_id}"), case["method"])
        for case in BOUNDARY_FIXTURE["route_boundary_cases"]
        if case["expected"]["allowed"]
    }
    assert covered_routes == expected_routes


@pytest.mark.parametrize(
    "case",
    ERROR_FIXTURE["canonical_catalog_cases"],
    ids=lambda item: item["name"],
)
def test_st01_canonical_error_envelope_cases(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    envelope = copy.deepcopy(case["envelope"])
    expected = case["expected"]

    doc = c.validate_problem_document(envelope)
    normalized = c.validate_error_envelope(envelope)
    rebuilt = c.build_problem_document(
        request_id=envelope["request_id"],
        code=envelope["code"],
        detail=envelope["detail"],
        details=envelope["details"],
        instance=envelope.get("instance"),
    )

    assert doc.code == expected["code"]
    assert doc.status == expected["status"]
    assert doc.category == expected["category"]
    assert doc.retryable is expected["retryable"]
    assert doc.detail == doc.message
    assert normalized == doc.to_dict()
    assert rebuilt == normalized


@pytest.mark.parametrize(
    "case",
    ERROR_FIXTURE["legacy_normalization_cases"],
    ids=lambda item: item["name"],
)
def test_st01_legacy_error_normalization_cases(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    envelope = copy.deepcopy(case["envelope"])
    expected = case["expected_canonical"]

    direct = c.normalize_error_envelope(envelope)
    dispatched = c.validate_error_envelope(envelope)
    validated = c.validate_problem_document(direct)

    assert direct == expected
    assert dispatched == expected
    assert validated.to_dict() == expected


@pytest.mark.parametrize(
    "case",
    ERROR_FIXTURE["negative_controls"],
    ids=lambda item: item["name"],
)
def test_st01_error_negative_controls_rejected(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    expect = case["expect"]
    exc_cls = getattr(c, expect["exception"])
    envelope = copy.deepcopy(case["envelope"])

    with pytest.raises(exc_cls) as exc_info:
        c.validate_error_envelope(envelope)
    assert exc_info.value.code == expect["error_code"]
    assert expect["message_contains"] in exc_info.value.message

    if case["shape"] == "canonical":
        with pytest.raises(exc_cls) as shape_exc:
            c.validate_problem_document(envelope)
    else:
        assert case["shape"] == "legacy"
        with pytest.raises(exc_cls) as shape_exc:
            c.normalize_error_envelope(envelope)
    assert shape_exc.value.code == expect["error_code"]
    assert expect["message_contains"] in shape_exc.value.message


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["request_context_cases"],
    ids=lambda item: item["name"],
)
def test_st01_request_context_cases(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    plane = c.Plane(case["plane"])
    expected = case["expected"]
    if expected["valid"]:
        ctx = c.RequestContext.from_headers(case["headers"], plane=plane, tenant_id=case["tenant_id"])
        assert ctx.plane is plane
        assert ctx.tenant_id == case["tenant_id"]
        assert ctx.response_headers() == expected["response_headers"]
    else:
        with pytest.raises(c.ContractValidationError) as exc_info:
            c.RequestContext.from_headers(case["headers"], plane=plane, tenant_id=case["tenant_id"])
        assert exc_info.value.code == expected["error_code"]


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["route_boundary_cases"],
    ids=lambda item: item["name"],
)
def test_st01_route_boundary_cases(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    expected = case["expected"]
    decision = c.authorize(
        principal_kind=c.PrincipalKind(case["principal_kind"]),
        scopes=frozenset(case["scopes"]),
        method=case["method"],
        path=case["path"],
        principal_tenant_id=case["principal_tenant_id"],
        context_tenant_id=case["context_tenant_id"],
        device_id=case.get("device_id"),
        target_device_id=case.get("target_device_id"),
    )
    assert decision.allowed is expected["allowed"]
    assert decision.code == expected["code"]
    if expected["allowed"]:
        assert c.plane_for(case["path"]) == c.Plane(expected["plane"])
        matched = c.match_route(case["method"], case["path"])
        assert matched is not None and matched.access is not None
        assert matched.access.action == expected["action"]


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["pagination_cases"],
    ids=lambda item: item["name"],
)
def test_st01_pagination_cases(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    action = case["action"]
    decode_args = case["decode"]
    expected = case["expected"]

    if action == "roundtrip":
        pos = c.CursorPosition(**case["position"])
        token = c.encode_cursor(pos, SYNTHETIC_CURSOR_SECRET)
        if expected["valid"]:
            assert c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode_args) == pos
        else:
            with pytest.raises(c.ContractValidationError) as exc_info:
                c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode_args)
            assert exc_info.value.code == expected["error_code"]
    elif action == "wrong-secret":
        pos = c.CursorPosition(**case["position"])
        token = c.encode_cursor(pos, WRONG_CURSOR_SECRET)
        with pytest.raises(c.ContractValidationError) as exc_info:
            c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode_args)
        assert exc_info.value.code == expected["error_code"]
    elif action == "sign-raw":
        token = _sign_raw_cursor_payload(case["raw_payload"], SYNTHETIC_CURSOR_SECRET)
        with pytest.raises(c.ContractValidationError) as exc_info:
            c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode_args)
        assert exc_info.value.code == expected["error_code"]
    elif action == "literal":
        with pytest.raises(c.ContractValidationError) as exc_info:
            c.decode_cursor(case["token"], SYNTHETIC_CURSOR_SECRET, **decode_args)
        assert exc_info.value.code == expected["error_code"]
    else:
        raise AssertionError(f"Unsupported action: {action}")


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["page_envelope_cases"],
    ids=lambda item: item["name"],
)
def test_st01_page_envelope_cases(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    expected = case["expected"]
    if expected["valid"]:
        page = c.Page.from_dict(case["document"])
        assert page.to_dict() == case["document"]
    else:
        with pytest.raises(c.ContractValidationError) as exc_info:
            c.Page.from_dict(case["document"])
        assert exc_info.value.code == expected["error_code"]


def test_parent_t01_fixture_cases_also_pass() -> None:
    for case in PARENT_FIXTURE["error_envelopes"]:
        if case["expected"]["valid"]:
            canonical = c.validate_error_envelope(copy.deepcopy(case["envelope"]))
            assert canonical["code"] == case["expected"]["code"]
            assert canonical["status"] == case["expected"]["status"]
        else:
            with pytest.raises(c.ContractValidationError):
                c.validate_error_envelope(copy.deepcopy(case["envelope"]))

    for case in PARENT_FIXTURE["request_contexts"]:
        plane = c.Plane(case["plane"])
        if case["expected"]["valid"]:
            ctx = c.RequestContext.from_headers(case["headers"], plane=plane, tenant_id=case["tenant_id"])
            assert ctx.tenant_id == case["tenant_id"]
        else:
            with pytest.raises(c.ContractValidationError) as exc_info:
                c.RequestContext.from_headers(case["headers"], plane=plane, tenant_id=case["tenant_id"])
            assert exc_info.value.code == case["expected"]["error_code"]

    for case in PARENT_FIXTURE["routes"]:
        decision = c.authorize(
            principal_kind=c.PrincipalKind(case["principal_kind"]),
            scopes=frozenset(case["scopes"]),
            method=case["method"],
            path=case["path"],
            principal_tenant_id=case["principal_tenant_id"],
            context_tenant_id=case["context_tenant_id"],
            device_id=case.get("device_id"),
            target_device_id=case.get("target_device_id"),
        )
        assert decision.allowed is case["expected"]["allowed"]
        if not case["expected"]["allowed"]:
            assert decision.code == case["expected"]["code"]

    for case in PARENT_FIXTURE["pagination"]:
        action = case["action"]
        decode = case["decode"]
        if action == "roundtrip":
            pos = c.CursorPosition(**case["position"])
            token = c.encode_cursor(pos, SYNTHETIC_CURSOR_SECRET)
            if case["expected"] == "accepted":
                assert c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode) == pos
            else:
                with pytest.raises(c.ContractValidationError):
                    c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode)
        elif action == "tamper-payload":
            pos = c.CursorPosition(**case["position"])
            token = c.encode_cursor(pos, SYNTHETIC_CURSOR_SECRET)
            payload_part, sig_part = token.split(".")
            flipped = ("B" if payload_part[0] != "B" else "C") + payload_part[1:]
            with pytest.raises(c.ContractValidationError):
                c.decode_cursor(f"{flipped}.{sig_part}", SYNTHETIC_CURSOR_SECRET, **decode)
        elif action == "sign-raw":
            token = _sign_raw_cursor_payload(case["raw_payload"], SYNTHETIC_CURSOR_SECRET)
            with pytest.raises(c.ContractValidationError):
                c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode)
        elif action == "literal":
            with pytest.raises(c.ContractValidationError):
                c.decode_cursor(case["token"], SYNTHETIC_CURSOR_SECRET, **decode)
        else:
            raise AssertionError(f"Unsupported parent pagination action: {action}")


# --- 3. Package-specific invariant: Private/shared planes, request IDs & R/W -


def test_invariant_plane_separation_and_route_template_structure() -> None:
    assert {plane.value for plane in c.Plane} == {"private_user_device", "shared_catalog"}

    private_templates: set[str] = set()
    shared_templates: set[str] = set()
    for rule in c.ROUTE_RULES:
        if rule.plane is c.Plane.PRIVATE_USER_DEVICE:
            assert rule.template.startswith("/api/v1/tenants/{tenant_id}/")
            private_templates.add(rule.template)
        else:
            assert rule.plane is c.Plane.SHARED_CATALOG
            assert "{tenant_id}" not in rule.template
            shared_templates.add(rule.template)
            # Shared catalog plane is strictly read-only over REST.
            assert set(rule.methods.keys()) == {"GET"}
            assert rule.methods["GET"].action == "read"

    assert private_templates == {
        "/api/v1/tenants/{tenant_id}/devices",
        "/api/v1/tenants/{tenant_id}/observations",
        "/api/v1/tenants/{tenant_id}/installations",
        "/api/v1/tenants/{tenant_id}/consents",
        "/api/v1/tenants/{tenant_id}/exports",
        "/api/v1/tenants/{tenant_id}/deletions",
    }
    assert shared_templates == {
        "/api/v1/hardware/catalog",
        "/api/v1/software/catalog",
    }


def test_invariant_exhaustive_read_write_principal_scope_tenant_device_matrix() -> None:
    """Verify every (route, method, principal) tuple enforces strict R/W and boundary rules."""
    for rule in c.ROUTE_RULES:
        path = rule.template.replace("{tenant_id}", TENANT_A)
        is_private = rule.plane is c.Plane.PRIVATE_USER_DEVICE
        ctx_tenant = TENANT_A if is_private else None
        assert c.plane_for(path) is rule.plane
        assert c.plane_for(f"{path}/?synthetic=1") is rule.plane

        for method in sorted(boundaries.ALL_METHODS):
            for principal in c.PrincipalKind:
                access = rule.methods.get(method)
                if access is None:
                    # Known route + disallowed method must return 403 UAD_AUTH_FORBIDDEN, never 405.
                    all_scopes = frozenset(
                        {"tenant:read", "tenant:write", "ingest:write", "consent:read", "consent:write", "privacy:export", "privacy:delete", "catalog:read"}
                    )
                    decision = c.authorize(
                        principal_kind=principal,
                        scopes=all_scopes,
                        method=method,
                        path=path,
                        principal_tenant_id=TENANT_A,
                        context_tenant_id=ctx_tenant,
                        device_id=DEVICE_A,
                        target_device_id=DEVICE_A,
                    )
                    assert not decision.allowed
                    assert decision.code == "UAD_AUTH_FORBIDDEN"
                    continue

                allowed_by_rule = principal in access.principals
                decision = c.authorize(
                    principal_kind=principal,
                    scopes=frozenset({access.scope}),
                    method=method,
                    path=path,
                    principal_tenant_id=TENANT_A,
                    context_tenant_id=ctx_tenant,
                    device_id=DEVICE_A if access.device_bound else None,
                    target_device_id=DEVICE_A if access.device_bound else None,
                )
                if allowed_by_rule:
                    assert decision.allowed, f"Expected allow for {principal.value} {method} {path}"
                    assert decision.code is None
                else:
                    assert not decision.allowed
                    assert decision.code == "UAD_AUTH_FORBIDDEN"

                # Missing scope must always deny with UAD_AUTH_FORBIDDEN when principal is valid.
                if allowed_by_rule:
                    no_scope = c.authorize(
                        principal_kind=principal,
                        scopes=frozenset(),
                        method=method,
                        path=path,
                        principal_tenant_id=TENANT_A,
                        context_tenant_id=ctx_tenant,
                        device_id=DEVICE_A if access.device_bound else None,
                        target_device_id=DEVICE_A if access.device_bound else None,
                    )
                    assert not no_scope.allowed
                    assert no_scope.code == "UAD_AUTH_FORBIDDEN"

                    # Tenant boundary violation check for every allowed operation.
                    bad_ctx = TENANT_B if is_private else TENANT_A
                    tenant_denied = c.authorize(
                        principal_kind=principal,
                        scopes=frozenset({access.scope}),
                        method=method,
                        path=path,
                        principal_tenant_id=TENANT_A,
                        context_tenant_id=bad_ctx,
                        device_id=DEVICE_A if access.device_bound else None,
                        target_device_id=DEVICE_A if access.device_bound else None,
                    )
                    assert not tenant_denied.allowed
                    assert tenant_denied.code == "UAD_AUTH_TENANT_MISMATCH"

                    # Device binding enforcement on collector ingestion routes.
                    if access.device_bound:
                        for bad_dev, bad_target in ((DEVICE_A, DEVICE_B), (None, DEVICE_A), (DEVICE_A, None), ("", "")):
                            dev_denied = c.authorize(
                                principal_kind=principal,
                                scopes=frozenset({access.scope}),
                                method=method,
                                path=path,
                                principal_tenant_id=TENANT_A,
                                context_tenant_id=ctx_tenant,
                                device_id=bad_dev,
                                target_device_id=bad_target,
                            )
                            assert not dev_denied.allowed
                            assert dev_denied.code == "UAD_AUTH_FORBIDDEN"


def test_invariant_collector_vs_interactive_separation_and_path_hardening() -> None:
    # Collector cannot touch consent, export, deletion, or device creation, or read observations/installations.
    collector_forbidden = (
        ("POST", f"/api/v1/tenants/{TENANT_A}/devices", "tenant:write"),
        ("GET", f"/api/v1/tenants/{TENANT_A}/observations", "tenant:read"),
        ("GET", f"/api/v1/tenants/{TENANT_A}/installations", "tenant:read"),
        ("GET", f"/api/v1/tenants/{TENANT_A}/consents", "consent:read"),
        ("POST", f"/api/v1/tenants/{TENANT_A}/consents", "consent:write"),
        ("GET", f"/api/v1/tenants/{TENANT_A}/exports", "privacy:export"),
        ("POST", f"/api/v1/tenants/{TENANT_A}/exports", "privacy:export"),
        ("GET", f"/api/v1/tenants/{TENANT_A}/deletions", "privacy:export"),
        ("POST", f"/api/v1/tenants/{TENANT_A}/deletions", "privacy:delete"),
    )
    for method, path, scope in collector_forbidden:
        dec = c.authorize(
            principal_kind=c.PrincipalKind.COLLECTOR_SERVICE,
            scopes=frozenset({scope}),
            method=method,
            path=path,
            principal_tenant_id=TENANT_A,
            context_tenant_id=TENANT_A,
        )
        assert not dec.allowed and dec.code == "UAD_AUTH_FORBIDDEN"

    # Malformed paths, fragments, schemes, spaces, and unsupported methods fail with UAD_REQ_INVALID_FORMAT.
    malformed_paths = (
        "tenants/relative",
        "https://example.invalid/api/v1/hardware/catalog",
        "/api/v1/hardware/catalog#fragment",
        "/api/v1/hardware/catalog with space",
        "/api/v1/tenants/./devices",
        "/api/v1/tenants/../hardware/catalog",
    )
    for bad_path in malformed_paths:
        dec = c.authorize(
            principal_kind=c.PrincipalKind.INTERACTIVE_USER,
            scopes=frozenset({"catalog:read", "tenant:read"}),
            method="GET",
            path=bad_path,
            principal_tenant_id=TENANT_A,
            context_tenant_id=None,
        )
        assert not dec.allowed and dec.code == "UAD_REQ_INVALID_FORMAT"

    bad_method = c.authorize(
        principal_kind=c.PrincipalKind.INTERACTIVE_USER,
        scopes=frozenset({"catalog:read"}),
        method="TRACE",
        path="/api/v1/hardware/catalog",
        principal_tenant_id=None,
        context_tenant_id=None,
    )
    assert not bad_method.allowed and bad_method.code == "UAD_REQ_INVALID_FORMAT"

    with pytest.raises(c.ContractValidationError) as exc_principal:
        c.authorize(
            principal_kind="interactive_user",  # type: ignore[arg-type]
            scopes=frozenset({"catalog:read"}),
            method="GET",
            path="/api/v1/hardware/catalog",
            principal_tenant_id=None,
            context_tenant_id=None,
        )
    assert exc_principal.value.code == "UAD_REQ_INVALID_FORMAT"


def test_invariant_request_id_correlation_traceparent_and_tenant_context_rules() -> None:
    generated = c.new_request_id()
    assert c.validate_request_id(generated) == generated
    assert request_context.UUID_PATTERN.fullmatch(generated)

    # Length boundaries: 8..128 allowed; 7 or 129 rejected.
    assert c.validate_request_id("r" * 8) == "r" * 8
    assert c.validate_request_id("r" * 128) == "r" * 128
    for invalid_id in ("r" * 7, "r" * 129, "bad space id", "bad/slash"):
        with pytest.raises(c.ContractValidationError) as exc_req:
            c.validate_request_id(invalid_id)
        assert exc_req.value.code == "UAD_REQ_INVALID_FORMAT"
        with pytest.raises(c.ContractValidationError) as exc_corr:
            c.validate_correlation_id(invalid_id)
        assert exc_corr.value.code == "UAD_REQ_INVALID_FORMAT"

    for missing_id in (None, ""):
        with pytest.raises(c.ContractValidationError) as exc_missing:
            c.validate_request_id(missing_id)
        assert exc_missing.value.code == "UAD_REQ_REQUEST_ID_REQUIRED"

    # Traceparent validation boundaries (version != ff, non-zero trace/parent IDs, lowercase hex).
    valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    assert c.validate_traceparent(valid_tp) == valid_tp
    for bad_tp in (
        12345,
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-" + ("0" * 32) + "-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-" + ("0" * 16) + "-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-short-00f067aa0ba902b7-01",
    ):
        with pytest.raises(c.ContractValidationError) as exc_tp:
            c.validate_traceparent(bad_tp)  # type: ignore[arg-type]
        assert exc_tp.value.code == "UAD_REQ_INVALID_FORMAT"

    # Response headers echo X-Request-Id and optional X-Correlation-Id, never tenant_id or traceparent.
    ctx = c.RequestContext.from_headers(
        {
            "X-REQUEST-ID": SYNTHETIC_REQUEST_ID,
            "x-correlation-id": "corr-synthetic-test-01",
            "traceparent": valid_tp,
        },
        plane=c.Plane.PRIVATE_USER_DEVICE,
        tenant_id=TENANT_A,
    )
    assert ctx.response_headers() == {
        "X-Request-Id": SYNTHETIC_REQUEST_ID,
        "X-Correlation-Id": "corr-synthetic-test-01",
    }

    # Shared catalog must reject any tenant_id with UAD_AUTH_TENANT_MISMATCH.
    with pytest.raises(c.ContractValidationError) as exc_leak:
        c.RequestContext(
            request_id=SYNTHETIC_REQUEST_ID,
            plane=c.Plane.SHARED_CATALOG,
            tenant_id=TENANT_A,
        )
    assert exc_leak.value.code == "UAD_AUTH_TENANT_MISMATCH"


# --- 4. Unambiguous error catalog, legacy subset & sensitive detail keys ----


def test_error_catalog_uniqueness_identity_parity_and_sensitive_key_blocking() -> None:
    assert c.PROBLEM_MEDIA_TYPE == "application/problem+json"
    assert len(c.ERROR_CATALOG) == 12

    seen_uris: set[str] = set()
    for code, spec in c.ERROR_CATALOG.items():
        assert code == spec.code
        assert spec.http_status in c.CATEGORY_ALLOWED_STATUSES[spec.category]
        assert spec.type_uri == f"urn:uad:problem:{code}"
        assert spec.type_uri not in seen_uris
        seen_uris.add(spec.type_uri)

        built = c.build_problem_document(request_id=SYNTHETIC_REQUEST_ID, code=code)
        validated = c.validate_problem_document(built)
        assert validated.code == code
        assert validated.status == spec.http_status

    # Parity with services/api/auth/identity/errors.py subset (Section 4.1).
    for auth_code, legacy_spec in id_errors.ERROR_CATALOG.items():
        canon_spec = c.ERROR_CATALOG[auth_code]
        assert legacy_spec.http_status == canon_spec.http_status
        assert legacy_spec.category.value == canon_spec.category.value
        assert legacy_spec.retryable is canon_spec.retryable
        assert legacy_spec.default_message == canon_spec.default_message

        legacy_env = id_errors.build_error_envelope(request_id=SYNTHETIC_REQUEST_ID, code=auth_code)
        id_errors.validate_error_envelope(legacy_env)
        canon_doc = c.normalize_error_envelope(legacy_env)
        assert canon_doc["code"] == auth_code
        assert canon_doc["status"] == canon_spec.http_status
        assert canon_doc["request_id"] == SYNTHETIC_REQUEST_ID

    # Every forbidden detail key is rejected at top level and nested depths (case-insensitively).
    for key in sorted(api_errors.FORBIDDEN_ERROR_DETAIL_KEYS):
        for bad_details in (
            {key: "synthetic-placeholder-value"},
            {"outer": [{"Inner": {key.upper(): "synthetic-placeholder-value"}}]},
        ):
            with pytest.raises(c.ContractValidationError) as exc_detail:
                c.build_problem_document(
                    request_id=SYNTHETIC_REQUEST_ID,
                    code="UAD_INTERNAL",
                    details=bad_details,
                )
            assert exc_detail.value.code == "UAD_REQ_INVALID_FORMAT"
            assert "forbidden sensitive keys" in exc_detail.value.message


# --- 5. Opaque cursor pagination TTL, skew, tamper & scope boundaries -------


def test_opaque_cursor_ttl_skew_tamper_and_scope_boundaries() -> None:
    now = 1_767_225_600
    pos = c.CursorPosition(
        resource="devices",
        tenant_id=TENANT_A,
        last_key=f"2026-01-01T00:00:00Z|{DEVICE_A}",
        direction="next",
        issued_at=now,
    )
    token = c.encode_cursor(pos, SYNTHETIC_CURSOR_SECRET)

    # Exact TTL boundary: +300s allowed, +301s rejected.
    assert c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, resource="devices", tenant_id=TENANT_A, now=now + 300) == pos
    with pytest.raises(c.ContractValidationError) as exc_exp:
        c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, resource="devices", tenant_id=TENANT_A, now=now + 301)
    assert exc_exp.value.code == "UAD_REQ_INVALID_CURSOR"

    # Exact clock skew boundary: issued_at = now + 60 allowed, now + 61 rejected.
    skew_pos = c.CursorPosition(
        resource="hardware_catalog",
        tenant_id=None,
        last_key="hw-synthetic-001",
        direction="prev",
        issued_at=now + 60,
    )
    skew_token = c.encode_cursor(skew_pos, SYNTHETIC_CURSOR_SECRET)
    assert c.decode_cursor(skew_token, SYNTHETIC_CURSOR_SECRET, resource="hardware_catalog", tenant_id=None, now=now) == skew_pos
    with pytest.raises(c.ContractValidationError) as exc_skew:
        c.decode_cursor(skew_token, SYNTHETIC_CURSOR_SECRET, resource="hardware_catalog", tenant_id=None, now=now - 1)
    assert exc_skew.value.code == "UAD_REQ_INVALID_CURSOR"

    # Tampered payload or signature, wrong resource, bare integer, boolean-as-int, short secret.
    payload_part, sig_part = token.split(".")
    flipped = ("B" if payload_part[0] != "B" else "C") + payload_part[1:]
    for bad_token in (f"{flipped}.{sig_part}", f"{payload_part}.{sig_part[:-1]}A", "42", "a.b.c", token + "="):
        with pytest.raises(c.ContractValidationError) as exc_bad:
            c.decode_cursor(bad_token, SYNTHETIC_CURSOR_SECRET, resource="devices", tenant_id=TENANT_A, now=now)
        assert exc_bad.value.code == "UAD_REQ_INVALID_CURSOR"

    with pytest.raises(c.ContractValidationError) as exc_res:
        c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, resource="observations", tenant_id=TENANT_A, now=now)
    assert exc_res.value.code == "UAD_REQ_INVALID_CURSOR"

    bool_payload = {
        "version": True,
        "resource": "devices",
        "tenant_id": TENANT_A,
        "last_key": "row-1",
        "direction": "next",
        "issued_at": now,
    }
    with pytest.raises(c.ContractValidationError) as exc_bool:
        c.decode_cursor(
            _sign_raw_cursor_payload(bool_payload, SYNTHETIC_CURSOR_SECRET),
            SYNTHETIC_CURSOR_SECRET,
            resource="devices",
            tenant_id=TENANT_A,
            now=now,
        )
    assert exc_bool.value.code == "UAD_REQ_INVALID_CURSOR"

    with pytest.raises(ValueError):
        c.encode_cursor(pos, b"too-short-synthetic-secret")


# --- 6. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP01-T01-ST02"
    assert report["issue"] == 942
    assert report["parent_issue"] == 912
    assert report["sibling_fixture_issue"] == 941
    assert report["contract_version"] == api_errors.SCHEMA_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["planes"] == ["private_user_device", "shared_catalog"]
    assert report["route_count"] == len(c.ROUTE_RULES)
    assert report["error_catalog_count"] == len(c.ERROR_CATALOG)
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False

    assert report["exercised"] == {
        "st01_canonical_catalog_cases": 12,
        "st01_legacy_normalization_cases": 3,
        "st01_error_negative_controls": 23,
        "st01_request_context_cases": 10,
        "st01_route_boundary_cases": 26,
        "st01_pagination_cases": 10,
        "st01_page_envelope_cases": 5,
        "parent_error_envelopes": 10,
        "parent_request_contexts": 9,
        "parent_routes": 11,
        "parent_pagination": 8,
    }

    deferred_section = _extract_section(CONTRACT_DOC, "8. Deferred and open questions").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 6
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_deferred_keyword"] in deferred_section
