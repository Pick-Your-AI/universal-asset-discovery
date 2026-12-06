"""Contract tests for E13-01 REST API baseline conventions.

Covers the RFC 9457 error envelope and its legacy identity subset, request
context and tenant rules, plane/read-write boundaries and opaque cursor
pagination. Every fixture is synthetic.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    pagination,
    request_context,
)

FIXTURES_PATH = Path(__file__).resolve().with_name("fixtures.json")
DOC_PATH = ROOT / "docs/architecture/contracts/e13-01-architecture-contracts.md"
SECRET = b"synthetic-cursor-secret-32-bytes!!"


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _fixtures() -> dict:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


def _identity_envelope(code: str, request_id: str) -> dict:
    from services.api.auth.identity.errors import build_error_envelope

    return build_error_envelope(request_id=request_id, code=code)


def _sign_raw(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(SECRET, raw, hashlib.sha256).digest()
    return (
        base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        + "."
        + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    )


class TestErrorContract(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = _fixtures()
        self.request_id = self.fixtures["identifiers"]["request_id"]

    def test_catalog_is_unambiguous(self) -> None:
        self.assertGreaterEqual(len(api_errors.ERROR_CATALOG), 12)
        type_uris = set()
        for code, spec in api_errors.ERROR_CATALOG.items():
            self.assertEqual(code, spec.code)
            self.assertIn(
                spec.http_status, api_errors.CATEGORY_ALLOWED_STATUSES[spec.category]
            )
            self.assertTrue(spec.title.strip())
            self.assertTrue(spec.default_message.strip())
            self.assertEqual(spec.type_uri, f"urn:uad:problem:{code}")
            self.assertNotIn(spec.type_uri, type_uris)
            type_uris.add(spec.type_uri)

    def test_example_envelopes(self) -> None:
        for case in self.fixtures["error_envelopes"]:
            with self.subTest(case=case["id"]):
                expected = case["expected"]
                envelope = case["envelope"]
                if expected["valid"]:
                    canonical = api_errors.validate_error_envelope(envelope)
                    self.assertEqual(canonical["code"], expected["code"])
                    self.assertEqual(canonical["status"], expected["status"])
                    api_errors.validate_problem_document(canonical)
                else:
                    with self.assertRaises(api_errors.ContractValidationError):
                        api_errors.validate_error_envelope(envelope)

    def test_identity_subset_normalizes_losslessly(self) -> None:
        from services.api.auth.identity.errors import (
            validate_error_envelope as identity_validate,
        )

        for code in (
            "UAD_AUTH_UNAUTHENTICATED",
            "UAD_AUTH_FORBIDDEN",
            "UAD_AUTH_TENANT_MISMATCH",
        ):
            with self.subTest(code=code):
                legacy = _identity_envelope(code, self.request_id)
                identity_validate(legacy)
                canonical = api_errors.normalize_error_envelope(legacy)
                spec = api_errors.ERROR_CATALOG[code]
                self.assertEqual(canonical["code"], spec.code)
                self.assertEqual(canonical["status"], spec.http_status)
                self.assertEqual(canonical["category"], spec.category.value)
                self.assertEqual(canonical["retryable"], spec.retryable)
                self.assertEqual(canonical["request_id"], self.request_id)
                self.assertEqual(canonical["message"], canonical["detail"])
                api_errors.validate_problem_document(canonical)

    def test_ambiguous_or_leaking_mappings_are_rejected(self) -> None:
        base = api_errors.build_problem_document(
            request_id=self.request_id, code="UAD_AUTH_UNAUTHENTICATED"
        )
        mutations = (
            lambda doc: doc.__setitem__("status", 403),
            lambda doc: doc.__setitem__("category", "authorization"),
            lambda doc: doc.__setitem__("retryable", True),
            lambda doc: doc.__setitem__("type", "urn:uad:problem:UAD_INTERNAL"),
            lambda doc: doc.__setitem__("message", "different"),
            lambda doc: doc.__setitem__("code", "UAD_UNKNOWN"),
            lambda doc: doc.pop("request_id"),
            lambda doc: doc.__setitem__("instance", "/api/v1/hosts?tenant_id=x"),
            lambda doc: doc["details"].__setitem__("nested", {"private_key": "x"}),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                document = copy.deepcopy(base)
                mutate(document)
                with self.assertRaises(api_errors.ContractValidationError):
                    api_errors.validate_problem_document(document)

        legacy = _identity_envelope("UAD_AUTH_UNAUTHENTICATED", self.request_id)
        legacy["error"]["retryable"] = True
        with self.assertRaises(api_errors.ContractValidationError):
            api_errors.normalize_error_envelope(legacy)

        legacy = _identity_envelope("UAD_AUTH_UNAUTHENTICATED", self.request_id)
        legacy["data"] = {}
        with self.assertRaises(api_errors.ContractValidationError):
            api_errors.normalize_error_envelope(legacy)

    def test_legacy_builder_round_trips(self) -> None:
        envelope = api_errors.build_error_envelope(
            request_id=self.request_id, code="UAD_RATE_LIMITED"
        )
        canonical = api_errors.normalize_error_envelope(envelope)
        self.assertEqual(canonical["status"], 429)
        self.assertTrue(canonical["retryable"])


class TestRequestContext(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = _fixtures()

    def test_example_contexts(self) -> None:
        for case in self.fixtures["request_contexts"]:
            with self.subTest(case=case["id"]):
                expected = case["expected"]
                plane = request_context.Plane(case["plane"])
                if expected["valid"]:
                    context = request_context.RequestContext.from_headers(
                        case["headers"], plane=plane, tenant_id=case["tenant_id"]
                    )
                    self.assertEqual(context.plane, plane)
                    self.assertEqual(context.tenant_id, case["tenant_id"])
                    self.assertEqual(
                        context.response_headers()["X-Request-Id"], context.request_id
                    )
                else:
                    with self.assertRaises(
                        api_errors.ContractValidationError
                    ) as raised:
                        request_context.RequestContext.from_headers(
                            case["headers"], plane=plane, tenant_id=case["tenant_id"]
                        )
                    self.assertEqual(raised.exception.code, expected["error_code"])

    def test_header_lookup_is_case_insensitive(self) -> None:
        context = request_context.RequestContext.from_headers(
            {"x-request-id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd"},
            plane=request_context.Plane.SHARED_CATALOG,
        )
        self.assertEqual(context.request_id, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")

    def test_response_headers_echo_correlation(self) -> None:
        context = request_context.RequestContext(
            request_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            plane=request_context.Plane.SHARED_CATALOG,
            correlation_id="trace-0001",
        )
        self.assertEqual(
            context.response_headers(),
            {
                "X-Request-Id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                "X-Correlation-Id": "trace-0001",
            },
        )


class TestBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = _fixtures()

    def test_example_routes(self) -> None:
        for case in self.fixtures["routes"]:
            with self.subTest(case=case["id"]):
                decision = boundaries.authorize(
                    principal_kind=boundaries.PrincipalKind(case["principal_kind"]),
                    scopes=set(case["scopes"]),
                    method=case["method"],
                    path=case["path"],
                    principal_tenant_id=case["principal_tenant_id"],
                    context_tenant_id=case["context_tenant_id"],
                    device_id=case.get("device_id"),
                    target_device_id=case.get("target_device_id"),
                )
                expected = case["expected"]
                self.assertEqual(decision.allowed, expected["allowed"])
                if expected["allowed"]:
                    self.assertIsNone(decision.code)
                else:
                    self.assertEqual(decision.code, expected["code"])

    def test_route_table_is_consistent(self) -> None:
        templates = set()
        for rule in boundaries.ROUTE_RULES:
            with self.subTest(route=rule.template):
                self.assertNotIn(rule.template, templates)
                templates.add(rule.template)
                self.assertTrue(rule.methods)
                for method, access in rule.methods.items():
                    if method in boundaries.READ_METHODS:
                        self.assertEqual(access.action, "read")
                    else:
                        self.assertIn(method, boundaries.WRITE_METHODS)
                        self.assertEqual(access.action, "write")
                if rule.plane is request_context.Plane.PRIVATE_USER_DEVICE:
                    self.assertIn("{tenant_id}", rule.template)
                else:
                    self.assertNotIn("{tenant_id}", rule.template)

    def test_plane_classification(self) -> None:
        self.assertEqual(
            boundaries.plane_for(
                "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/consents"
            ),
            request_context.Plane.PRIVATE_USER_DEVICE,
        )
        self.assertEqual(
            boundaries.plane_for("/api/v1/software/catalog?page=2"),
            request_context.Plane.SHARED_CATALOG,
        )
        self.assertIsNone(boundaries.plane_for("/api/v1/unknown"))

    def test_malformed_path_is_denied(self) -> None:
        decision = boundaries.authorize(
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"tenant:read"},
            method="GET",
            path="/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/../secrets",
            principal_tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            context_tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "UAD_REQ_INVALID_FORMAT")

    def test_shared_catalog_is_read_only(self) -> None:
        decision = boundaries.authorize(
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            method="DELETE",
            path="/api/v1/hardware/catalog",
            principal_tenant_id=None,
            context_tenant_id=None,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "UAD_AUTH_FORBIDDEN")


class TestPagination(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = _fixtures()

    def test_example_cursor_cases(self) -> None:
        for case in self.fixtures["pagination"]:
            with self.subTest(case=case["id"]):
                action = case["action"]
                decode = case["decode"]
                if action == "roundtrip":
                    position = pagination.CursorPosition(**case["position"])
                    token = pagination.encode_cursor(position, SECRET)
                    if case["expected"] == "accepted":
                        decoded = pagination.decode_cursor(token, SECRET, **decode)
                        self.assertEqual(decoded, position)
                    else:
                        with self.assertRaises(api_errors.ContractValidationError):
                            pagination.decode_cursor(token, SECRET, **decode)
                elif action == "tamper-payload":
                    position = pagination.CursorPosition(**case["position"])
                    token = pagination.encode_cursor(position, SECRET)
                    payload, signature = token.split(".")
                    replacement = "A" if payload[0] != "A" else "B"
                    tampered = replacement + payload[1:] + "." + signature
                    with self.assertRaises(api_errors.ContractValidationError):
                        pagination.decode_cursor(tampered, SECRET, **decode)
                elif action == "sign-raw":
                    token = _sign_raw(case["raw_payload"])
                    with self.assertRaises(api_errors.ContractValidationError):
                        pagination.decode_cursor(token, SECRET, **decode)
                elif action == "literal":
                    with self.assertRaises(api_errors.ContractValidationError):
                        pagination.decode_cursor(case["token"], SECRET, **decode)
                else:
                    self.fail(f"unknown pagination action {action}")

    def test_cursor_is_opaque_and_not_an_offset(self) -> None:
        position = pagination.CursorPosition(
            resource="devices",
            tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            last_key="row-42",
            direction="next",
            issued_at=1767225600,
        )
        token = pagination.encode_cursor(position, SECRET)
        self.assertEqual(token.count("."), 1)
        payload = token.split(".")[0]
        padded = payload + "=" * (-len(payload) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded))
        self.assertNotIn("offset", decoded)
        self.assertNotIn("page", decoded)
        self.assertEqual(set(decoded), pagination.CURSOR_FIELDS)

    def test_wrong_secret_and_short_secret(self) -> None:
        position = pagination.CursorPosition(
            resource="devices",
            tenant_id=None,
            last_key="row-1",
            direction="next",
            issued_at=10,
        )
        token = pagination.encode_cursor(position, SECRET)
        with self.assertRaises(api_errors.ContractValidationError):
            pagination.decode_cursor(
                token,
                b"another-synthetic-secret-32-byte",
                resource="devices",
                tenant_id=None,
                now=10,
            )
        with self.assertRaises(ValueError):
            pagination.encode_cursor(position, b"short")

    def test_page_envelope(self) -> None:
        page = pagination.Page.from_dict(
            {"cursor": None, "next_cursor": "next-token", "items": [{"id": "row-1"}]}
        )
        self.assertEqual(page.to_dict()["items"], [{"id": "row-1"}])
        invalid = (
            {"cursor": None, "items": []},
            {"cursor": None, "next_cursor": None, "items": "not-a-list"},
            {"cursor": "same", "next_cursor": "same", "items": []},
            {"cursor": 5, "next_cursor": None, "items": []},
        )
        for document in invalid:
            with self.assertRaises(api_errors.ContractValidationError):
                pagination.Page.from_dict(document)


class TestDocumentation(unittest.TestCase):
    def test_document_matches_contract(self) -> None:
        text = DOC_PATH.read_text(encoding="utf-8")
        self.assertEqual(
            _block(text, "ERROR CATALOG"), api_errors.render_catalog_table()
        )
        self.assertEqual(_block(text, "ROUTE TABLE"), boundaries.render_route_table())


if __name__ == "__main__":
    unittest.main()
