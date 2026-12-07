"""Offline contract tests for UAD-E13-WP01-T01-ST01 (#941).

Loads every synthetic fixture under tests/fixtures/uad/e13/architecture/contracts/
and verifies canonical RFC 9457 error envelopes, legacy auth-identity envelope
normalization, ambiguous error/status/category/type/title/retryable rejections,
sensitive detail key rejections, request context validation, private/shared plane
and read/write boundaries, and opaque cursor pagination against the parent T01
contract package at services/api/architecture/contracts/.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "architecture" / "contracts"
ERROR_FIXTURE_PATH = FIXTURE_DIR / "error-envelopes-and-negative-controls.json"
BOUNDARY_FIXTURE_PATH = FIXTURE_DIR / "planes-context-and-pagination-contracts.json"
CONTRACTS_DIR = ROOT / "services" / "api" / "architecture" / "contracts"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-01-architecture-contracts.md"

SYNTHETIC_CURSOR_SECRET = b"synthetic-test-cursor-secret-32b"
WRONG_CURSOR_SECRET = b"wrong-synthetic-test-secret-32by"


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


c = _load_contracts_package()
from services.api.architecture.contracts import api_errors, boundaries, pagination, request_context  # noqa: E402

ERROR_FIXTURE: dict[str, Any] = json.loads(ERROR_FIXTURE_PATH.read_text(encoding="utf-8"))
BOUNDARY_FIXTURE: dict[str, Any] = json.loads(BOUNDARY_FIXTURE_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")


def _sign_raw_cursor_payload(payload: dict[str, Any], secret: bytes) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    sig = hmac.new(secret, raw, hashlib.sha256).digest()
    encoded_raw = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    encoded_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{encoded_raw}.{encoded_sig}"


def _extract_doc_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# --- 1. Fixture inventory, synthetic labeling, and full coverage ------------


def test_all_fixture_files_and_cases_are_labeled_synthetic() -> None:
    discovered = sorted(FIXTURE_DIR.glob("*.json"))
    assert discovered == sorted([BOUNDARY_FIXTURE_PATH, ERROR_FIXTURE_PATH])

    for path in discovered:
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload.get("synthetic") is True, f"{path.name} must set synthetic=true"
        assert payload.get("contract") == "uad.e13.architecture.contracts"
        assert payload.get("work_item") == "UAD-E13-WP01-T01-ST01"
        assert payload.get("issue") == 941
        assert payload.get("parent_issue") == 912
        assert "synthetic" in str(payload.get("note", "")).lower()

    for section in ("canonical_catalog_cases", "legacy_normalization_cases", "negative_controls"):
        assert ERROR_FIXTURE[section], section
        for case in ERROR_FIXTURE[section]:
            assert case.get("synthetic") is True, case["name"]

    for section in (
        "request_context_cases",
        "route_boundary_cases",
        "pagination_cases",
        "page_envelope_cases",
    ):
        assert BOUNDARY_FIXTURE[section], section
        for case in BOUNDARY_FIXTURE[section]:
            assert case.get("synthetic") is True, case["name"]


def test_fixtures_cover_every_error_code_and_route_rule_and_match_contract_doc() -> None:
    covered_codes = {case["expected"]["code"] for case in ERROR_FIXTURE["canonical_catalog_cases"]}
    assert covered_codes == set(c.ERROR_CATALOG.keys())

    expected_routes = {
        (rule.template, method)
        for rule in c.ROUTE_RULES
        for method in rule.methods
    }
    covered_routes: set[tuple[str, str]] = set()
    tenant_a = BOUNDARY_FIXTURE["identifiers"]["tenant_a"]
    for case in BOUNDARY_FIXTURE["route_boundary_cases"]:
        if case["expected"]["allowed"]:
            template = case["path"].replace(tenant_a, "{tenant_id}")
            covered_routes.add((template, case["method"]))
    assert covered_routes == expected_routes

    assert _extract_doc_block(CONTRACT_DOC, "ERROR CATALOG") == api_errors.render_catalog_table()
    assert _extract_doc_block(CONTRACT_DOC, "ROUTE TABLE") == boundaries.render_route_table()


# --- 2. Canonical RFC 9457 error envelopes & legacy normalization -----------


@pytest.mark.parametrize(
    "case",
    ERROR_FIXTURE["canonical_catalog_cases"],
    ids=lambda item: item["name"],
)
def test_canonical_catalog_error_envelope_case(case: dict[str, Any]) -> None:
    envelope = copy.deepcopy(case["envelope"])
    expected = case["expected"]
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        doc = c.validate_problem_document(envelope)
        normalized = c.validate_error_envelope(envelope)
        built = c.build_problem_document(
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
    assert built == normalized


@pytest.mark.parametrize(
    "case",
    ERROR_FIXTURE["legacy_normalization_cases"],
    ids=lambda item: item["name"],
)
def test_legacy_error_envelope_normalizes_losslessly(case: dict[str, Any]) -> None:
    envelope = copy.deepcopy(case["envelope"])
    expected_canonical = case["expected_canonical"]
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        normalized_via_direct = c.normalize_error_envelope(envelope)
        normalized_via_dispatch = c.validate_error_envelope(envelope)
        validated = c.validate_problem_document(normalized_via_direct)

    assert normalized_via_direct == expected_canonical
    assert normalized_via_dispatch == expected_canonical
    assert validated.to_dict() == expected_canonical


# --- 3. Negative controls: ambiguous error/status mappings & leaks ----------


@pytest.mark.parametrize(
    "case",
    ERROR_FIXTURE["negative_controls"],
    ids=lambda item: item["name"],
)
def test_error_envelope_negative_controls_rejected(case: dict[str, Any]) -> None:
    expect = case["expect"]
    exc_cls = getattr(c, expect["exception"])
    envelope = copy.deepcopy(case["envelope"])

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        with pytest.raises(exc_cls) as exc_info:
            c.validate_error_envelope(envelope)
        assert exc_info.value.code == expect["error_code"]
        assert expect["message_contains"] in exc_info.value.message

        if case["shape"] == "canonical":
            with pytest.raises(exc_cls) as shape_exc:
                c.validate_problem_document(envelope)
        elif case["shape"] == "legacy":
            with pytest.raises(exc_cls) as shape_exc:
                c.normalize_error_envelope(envelope)
        else:
            raise AssertionError(f"Unsupported shape: {case['shape']}")
        assert shape_exc.value.code == expect["error_code"]
        assert expect["message_contains"] in shape_exc.value.message


# --- 4. Request context & plane tenant-isolation rules ----------------------


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["request_context_cases"],
    ids=lambda item: item["name"],
)
def test_request_context_fixture_case(case: dict[str, Any]) -> None:
    plane = c.Plane(case["plane"])
    expected = case["expected"]

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        if expected["valid"]:
            ctx = c.RequestContext.from_headers(
                case["headers"], plane=plane, tenant_id=case["tenant_id"]
            )
            assert ctx.plane is plane
            assert ctx.tenant_id == case["tenant_id"]
            assert ctx.response_headers() == expected["response_headers"]
        else:
            with pytest.raises(c.ContractValidationError) as exc_info:
                c.RequestContext.from_headers(
                    case["headers"], plane=plane, tenant_id=case["tenant_id"]
                )
            assert exc_info.value.code == expected["error_code"]


# --- 5. Plane classification & read/write route boundaries ------------------


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["route_boundary_cases"],
    ids=lambda item: item["name"],
)
def test_route_boundary_fixture_case(case: dict[str, Any]) -> None:
    expected = case["expected"]
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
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
        if expected["allowed"]:
            detected_plane = c.plane_for(case["path"])
            matched = c.match_route(case["method"], case["path"])
            assert detected_plane is not None
            assert detected_plane.value == expected["plane"]
            assert matched is not None and matched.access is not None
            assert matched.access.action == expected["action"]

    assert decision.allowed is expected["allowed"]
    assert decision.code == expected["code"]


# --- 6. Opaque cursor pagination & page envelope negative controls ----------


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["pagination_cases"],
    ids=lambda item: item["name"],
)
def test_pagination_cursor_fixture_case(case: dict[str, Any]) -> None:
    action = case["action"]
    decode_args = case["decode"]
    expected = case["expected"]

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        if action == "roundtrip":
            pos = c.CursorPosition(**case["position"])
            token = c.encode_cursor(pos, SYNTHETIC_CURSOR_SECRET)
            if expected["valid"]:
                decoded = c.decode_cursor(token, SYNTHETIC_CURSOR_SECRET, **decode_args)
                assert decoded == pos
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
            raise AssertionError(f"Unsupported pagination action: {action}")


@pytest.mark.parametrize(
    "case",
    BOUNDARY_FIXTURE["page_envelope_cases"],
    ids=lambda item: item["name"],
)
def test_page_envelope_fixture_case(case: dict[str, Any]) -> None:
    expected = case["expected"]
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        if expected["valid"]:
            page = c.Page.from_dict(case["document"])
            assert page.to_dict() == case["document"]
        else:
            with pytest.raises(c.ContractValidationError) as exc_info:
                c.Page.from_dict(case["document"])
            assert exc_info.value.code == expected["error_code"]
