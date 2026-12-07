"""Offline stdlib-only contract tests for UAD-E19-WP08-T01 (#1417) and ST01 (#1438).

Validates ``docs/api/examples.md`` and its companion synthetic fixture
``tests/fixtures/api/e19-wp08/versioned-request-response-examples.json`` against
the repository's pinned OpenAPI 3.1.0 specification and versioned API/schema
contracts:

  - Every pinned source SHA-256 digest in ``docs/api/examples.md`` and the
    fixture matches the corresponding repository file on disk.
  - Every ``<!-- BEGIN ex-... -->`` JSON block and ``<!-- BEGIN example-matrix -->``
    row in ``docs/api/examples.md`` matches the synthetic fixture identically.
  - OpenAPI-bound examples validate strictly against
    ``services/api/openapi/spec/openapi-v1.json`` (operationId, method, path,
    parameters, X-Request-Id, status code, Page/Document/Problem schemas, and
    error example codes).
  - Positive and redacted error examples replay through an offline ``LocalUADApiStub``
    backed by the repository's real ``ConsentRegistry``, ``ObservationReadService``,
    ``HardwareCatalogStore``, ``boundaries.authorize``, ``api_errors``,
    ``pagination``, and ``envelope_validator`` modules.
  - Distinguishes genuine ``404 UAD_RESOURCE_NOT_FOUND`` from configured
    privacy-preserving cross-tenant denial (``privacy_preserving_not_found`` ->
    identical ``404`` body with distinct internal audit reason ``cross_tenant_object``
    vs ``explicit_forbidden`` -> ``403``), explicit tenant-boundary mismatch
    (``403 UAD_AUTH_TENANT_MISMATCH``), unsupported source (``400``), invalid
    cursor (``400 UAD_REQ_INVALID_CURSOR``), and passive-only violation
    (``422 UAD_PASSIVE_POLICY_VIOLATION``).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import urlencode

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    pagination,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.observations.resources import (  # noqa: E402
    observation_read_service as obs_service,
)


def _load_module(mod_name: str, relative_path: str) -> Any:
    """Load a module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    assert spec is not None and spec.loader is not None, relative_path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


OPENAPI_LINT = _load_module(
    "uad_e19_wp08_openapi_lint",
    "services/api/openapi/spec/openapi_spec_lint.py",
)
HW_API = _load_module(
    "uad_e19_wp08_hw_api",
    "services/api/catalog/hardware/hardware_catalog_api.py",
)
CONSENT_MGMT = _load_module(
    "uad_e19_wp08_consent_mgmt",
    "services/api/user-data/consent-management/consent_management.py",
)
ENVELOPE_VALIDATOR = _load_module(
    "uad_e19_wp08_envelope_validator",
    "services/ingest/validate/envelope/envelope_validator.py",
)
QUERY_PAGINATION = _load_module(
    "uad_e19_wp08_query_pagination",
    "services/api/query/pagination/query_pagination.py",
)

DOC_PATH = ROOT / "docs" / "api" / "examples.md"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "api" / "e19-wp08" / "versioned-request-response-examples.json"
)
OPENAPI_SPEC_PATH = ROOT / "services" / "api" / "openapi" / "spec" / "openapi-v1.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
HW_FIXTURE_PATH = ROOT / "services" / "api" / "catalog" / "hardware" / "fixtures.json"

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
OPENAPI_SPEC = json.loads(OPENAPI_SPEC_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
HW_FIXTURE = HW_API.load_fixture(HW_FIXTURE_PATH)

TEST_CURSOR_SECRET = b"synthetic-test-cursor-secret-32b"
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
PATH_PREFIXES = (
    "../",
    "./",
    "docs/",
    "schemas/",
    "packages/",
    "services/",
    "database/",
    "scripts/",
    "tests/",
    "prompts/",
)


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _extract_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, f"missing or duplicate block {name}"
    return text.split(begin, 1)[1].split(end, 1)[0].strip()


def _extract_json_block(text: str, name: str) -> dict[str, Any]:
    raw = _extract_block(text, name)
    match = re.fullmatch(r"```json\n(.*?)\n```", raw, flags=re.DOTALL)
    assert match is not None, f"block {name} must contain a single ```json fenced block"
    return json.loads(match.group(1))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_principals() -> dict[str, Any]:
    tenant_alpha = FIXTURE["tenants"]["tenant_alpha"]
    return {
        "interactive_user_alpha": InteractiveUserPrincipal(
            principal_id="11111111-1111-4111-8111-111111111111",
            subject_id="synthetic-user-alpha",
            tenant_id=tenant_alpha,
            session_id="synthetic-session-alpha",
            auth_method="oidc",
            scopes=frozenset({"tenant:read", "consent:read", "catalog:read"}),
            issuer="https://auth.synthetic.uad.invalid",
            audience="https://api.synthetic.uad.invalid",
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
        ),
        "collector_alpha": CollectorServicePrincipal(
            principal_id="33333333-3333-4333-8333-333333333333",
            collector_id="synthetic-collector-alpha",
            device_id="15941709-aeca-49bd-bad5-7bda6f21a620",
            tenant_id=tenant_alpha,
            credential_id="synthetic-credential-alpha",
            collector_type="boinc",
            scopes=frozenset({"ingest:write", "catalog:read"}),
            issuer="https://auth.synthetic.uad.invalid",
            audience="https://api.synthetic.uad.invalid",
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
        ),
    }


TOKEN_MAP: dict[str, str] = {
    "Bearer uad-synthetic-test-token-alpha-01": "interactive_user_alpha",
    "Bearer uad-synthetic-test-collector-alpha-01": "collector_alpha",
}


class LocalUADApiStub:
    """Offline in-memory API stub backed by real UAD contract modules."""

    def __init__(
        self,
        fixture: dict[str, Any],
        *,
        denial_policy: str = "privacy_preserving_not_found",
    ) -> None:
        if denial_policy not in {"privacy_preserving_not_found", "explicit_forbidden"}:
            raise ValueError(f"unsupported denial_policy: {denial_policy}")
        self.fixture = fixture
        self.denial_policy = denial_policy
        self.now = int(fixture["now"])
        self.now_iso = fixture["now_iso"]
        self.principals = _build_principals()
        self.consent_registry = CONSENT_MGMT.ConsentRegistry(
            [CONSENT_MGMT.grant_from_dict(g) for g in fixture["grants"]]
        )
        self.obs_store = obs_service.ObservationReadStore(fixture["observations"], [])
        self.hw_store = HW_API.HardwareCatalogStore(HW_FIXTURE["catalog"])
        self.audit_log: list[dict[str, Any]] = []

    def _problem(
        self,
        *,
        request_id: str,
        code: str,
        audit_reason: str,
        detail: str | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        self.audit_log.append(
            {
                "audit_reason": audit_reason,
                "code": code,
                "request_id": request_id,
            }
        )
        spec = api_errors.ERROR_CATALOG[code]
        doc = api_errors.build_problem_document(
            request_id=request_id,
            code=code,
            detail=detail if detail is not None else spec.default_message,
        )
        return (
            spec.http_status,
            {
                "X-Request-Id": request_id,
                "Content-Type": api_errors.PROBLEM_MEDIA_TYPE,
            },
            doc,
        )

    def _ok(
        self, request_id: str, body: dict[str, Any], status: int = 200
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        return (
            status,
            {"X-Request-Id": request_id, "Content-Type": "application/json"},
            body,
        )

    def handle(self, request: dict[str, Any]) -> tuple[int, dict[str, str], dict[str, Any]]:
        headers = request.get("headers") or {}
        request_id = headers.get("X-Request-Id")
        if not request_id or not api_errors.REQUEST_ID_PATTERN.fullmatch(request_id):
            return self._problem(
                request_id="req-missing-fallback",
                code="UAD_REQ_REQUEST_ID_REQUIRED",
                audit_reason="missing_request_id",
            )

        auth_header = headers.get("Authorization")
        actor_key = TOKEN_MAP.get(auth_header or "")
        if actor_key is None:
            return self._problem(
                request_id=request_id,
                code="UAD_AUTH_UNAUTHENTICATED",
                audit_reason="unauthenticated",
            )
        principal = self.principals[actor_key]
        principal_kind = boundaries.PrincipalKind(principal.principal_type.value)

        method = request["method"]
        path = request["path"]
        query = request.get("query") or {}
        body = request.get("body")

        if path.startswith("/api/v1/hardware/catalog"):
            tenant_ctx = query.get("tenant_id")
            if tenant_ctx is not None:
                return self._problem(
                    request_id=request_id,
                    code="UAD_AUTH_TENANT_MISMATCH",
                    audit_reason="tenant_context_on_shared_plane",
                )
            ctx = request_context.RequestContext(
                request_id=request_id,
                plane=request_context.Plane.SHARED_CATALOG,
            )
            resp = HW_API.serve(
                self.hw_store,
                method=method,
                path=path,
                context=ctx,
                principal_kind=principal_kind,
                scopes=principal.scopes,
                secret=TEST_CURSOR_SECRET,
                query=query,
                now=self.now,
            )
            if resp.http_status >= 400:
                audit_reason = {
                    "UAD_REQ_INVALID_CURSOR": "invalid_cursor",
                    "UAD_RESOURCE_NOT_FOUND": "identifier_not_found"
                    if path.endswith("/identifiers")
                    else "object_not_found",
                }.get(resp.document.get("code", ""), "catalog_error")
                self.audit_log.append(
                    {
                        "audit_reason": audit_reason,
                        "code": resp.document.get("code"),
                        "request_id": request_id,
                    }
                )
            return resp.http_status, resp.headers, resp.document

        parts = [seg for seg in path.split("/") if seg]
        if len(parts) < 5 or parts[:3] != ["api", "v1", "tenants"]:
            return self._problem(
                request_id=request_id,
                code="UAD_RESOURCE_NOT_FOUND",
                audit_reason="unknown_route",
            )

        path_tenant = parts[3]
        resource = parts[4]
        rest = parts[5:]

        # E13-08 observation item read (/observations/{observation_id})
        if resource == "observations" and len(rest) == 1 and method == "GET":
            if path_tenant != principal.tenant_id:
                return self._problem(
                    request_id=request_id,
                    code="UAD_AUTH_TENANT_MISMATCH",
                    audit_reason="tenant_mismatch",
                )
            obs_id = rest[0]
            record = self.obs_store.observation(obs_id)
            if record is not None and record.tenant_id != principal.tenant_id:
                if self.denial_policy == "explicit_forbidden":
                    return self._problem(
                        request_id=request_id,
                        code="UAD_AUTH_FORBIDDEN",
                        audit_reason="cross_tenant_object",
                    )
                return self._problem(
                    request_id=request_id,
                    code="UAD_RESOURCE_NOT_FOUND",
                    audit_reason="cross_tenant_object",
                )
            ctx = request_context.RequestContext(
                request_id=request_id,
                plane=request_context.Plane.PRIVATE_USER_DEVICE,
                tenant_id=principal.tenant_id,
            )
            resp = obs_service.serve(
                self.obs_store,
                method=method,
                path=path,
                context=ctx,
                principal=principal,
                scopes=principal.scopes,
                secret=TEST_CURSOR_SECRET,
                query=query,
                now=self.now,
            )
            if resp.http_status == 404:
                self.audit_log.append(
                    {
                        "audit_reason": "object_not_found",
                        "code": "UAD_RESOURCE_NOT_FOUND",
                        "request_id": request_id,
                    }
                )
            return resp.http_status, resp.headers, resp.document

        # Base private route authorization via E13-01 boundaries
        target_device_id = None
        if isinstance(body, dict) and body.get("observations"):
            target_device_id = body["observations"][0].get("device_id")

        decision = boundaries.authorize(
            principal_kind=principal_kind,
            scopes=principal.scopes,
            method=method,
            path=f"/api/v1/tenants/{path_tenant}/{resource}",
            principal_tenant_id=principal.tenant_id,
            context_tenant_id=principal.tenant_id,
            device_id=getattr(principal, "device_id", None),
            target_device_id=target_device_id,
        )
        if not decision.allowed:
            audit = "tenant_mismatch" if decision.code == "UAD_AUTH_TENANT_MISMATCH" else "principal_not_permitted"
            return self._problem(
                request_id=request_id,
                code=decision.code or "UAD_AUTH_FORBIDDEN",
                audit_reason=audit,
            )

        if resource == "observations" and method == "GET":
            ctx = request_context.RequestContext(
                request_id=request_id,
                plane=request_context.Plane.PRIVATE_USER_DEVICE,
                tenant_id=principal.tenant_id,
            )
            resp = obs_service.serve(
                self.obs_store,
                method=method,
                path=path,
                context=ctx,
                principal=principal,
                scopes=principal.scopes,
                secret=TEST_CURSOR_SECRET,
                query=query,
                now=self.now,
            )
            return resp.http_status, resp.headers, resp.document

        if resource == "observations" and method == "POST":
            source_ns = (body or {}).get("source_namespace", "")
            observations = (body or {}).get("observations", [])
            validation_errors: list[dict[str, Any]] = []
            for obs in observations:
                res = ENVELOPE_VALIDATOR.validate_observation(obs, source=source_ns)
                if not res["valid"]:
                    validation_errors.extend(res["errors"])
            error_codes = {err["code"] for err in validation_errors}
            if "passive_phase1_violation" in error_codes:
                return self._problem(
                    request_id=request_id,
                    code="UAD_PASSIVE_POLICY_VIOLATION",
                    audit_reason="passive_phase1_violation",
                )
            if "unsupported_source" in error_codes:
                return self._problem(
                    request_id=request_id,
                    code="UAD_REQ_INVALID_FORMAT",
                    audit_reason="unsupported_source",
                )
            if validation_errors:
                return self._problem(
                    request_id=request_id,
                    code="UAD_REQ_INVALID_FORMAT",
                    audit_reason="invalid_envelope",
                )
            first_obs = observations[0]
            receipt = {
                "record_kind": "ingest_receipt",
                "receipt_id": "f0000000-0000-4000-8000-000000000001",
                "batch_id": body["batch_id"],
                "batch_version": body["batch_version"],
                "device_id": first_obs["device_id"],
                "received_at": first_obs["ingested_at"],
                "counts": {"accepted": len(observations), "duplicate": 0, "conflict": 0, "rejected": 0},
                "mixed_success": False,
                "records": [
                    {
                        "index": idx,
                        "status": "accepted",
                        "observation_id": obs["observation_id"],
                        "collector_observation_id": obs["observation_id"],
                        "errors": [],
                    }
                    for idx, obs in enumerate(observations)
                ],
                "raw_evidence": {
                    "disposition": "redacted",
                    "raw_present": True,
                    "reason": "receipts carry status metadata only; raw payloads are never included",
                },
            }
            return self._ok(request_id, receipt, status=202)

        if resource == "consents" and method == "GET":
            items = []
            for grant_dict in self.fixture["grants"]:
                if grant_dict["tenant_id"] != principal.tenant_id:
                    continue
                eval_res = self.consent_registry.evaluate(
                    CONSENT_MGMT.EvaluationRequest(
                        tenant_id=principal.tenant_id,
                        purpose=grant_dict["purpose"],
                        category=grant_dict["category"],
                        policy_version=grant_dict["policy_version"],
                        at=self.now_iso,
                        device_id=grant_dict["device_id"],
                    )
                )
                items.append(
                    {
                        "grant_id": grant_dict["grant_id"],
                        "schema_version": grant_dict["schema_version"],
                        "device_id": grant_dict["device_id"],
                        "purpose": grant_dict["purpose"],
                        "category": grant_dict["category"],
                        "policy_version": grant_dict["policy_version"],
                        "effective_at": grant_dict["effective_at"],
                        "expires_at": grant_dict["expires_at"],
                        "withdrawn_at": grant_dict["withdrawn_at"],
                        "decision": eval_res.decision,
                        "reason": eval_res.reason,
                        "authorizes_work_execution": CONSENT_MGMT.PURPOSE_RULES[grant_dict["purpose"]][
                            "authorizes_work_execution"
                        ],
                    }
                )
            return self._ok(
                request_id,
                {
                    "schema_version": CONSENT_MGMT.CONTRACT_VERSION,
                    "policy_version": "notice-2026-01",
                    "compute_opt_in_default": "off",
                    "items": items,
                },
            )

        if resource == "devices" and method == "GET":
            items = []
            excluded_reasons: list[str] = []
            for device in self.fixture["devices"]:
                if device["tenant_id"] != principal.tenant_id:
                    continue
                eval_res = self.consent_registry.evaluate(
                    CONSENT_MGMT.EvaluationRequest(
                        tenant_id=principal.tenant_id,
                        purpose="passive_discovery",
                        category="hardware",
                        policy_version="notice-2026-01",
                        at=self.now_iso,
                        device_id=device["device_id"],
                    )
                )
                if eval_res.decision != "allowed":
                    excluded_reasons.append(eval_res.reason)
                    continue
                items.append(
                    {
                        "device_id": device["device_id"],
                        "enrollment_id": device["enrollment_id"],
                        "display_name": device["display_name"],
                        "status": "online" if device["last_observed_at"] else "unobserved",
                        "compute_participation": "off",
                        "consent_decision": eval_res.decision,
                        "consent_reason": eval_res.reason,
                        "last_observed_at": device["last_observed_at"],
                        "last_ingested_at": device["last_ingested_at"],
                    }
                )
            return self._ok(
                request_id,
                {
                    "cursor": None,
                    "next_cursor": None,
                    "consent_filter": {
                        "purpose": "passive_discovery",
                        "category": "hardware",
                        "policy_version": "notice-2026-01",
                        "excluded_count": len(excluded_reasons),
                        "excluded_reasons": excluded_reasons,
                    },
                    "items": items,
                },
            )

        return self._problem(
            request_id=request_id,
            code="UAD_RESOURCE_NOT_FOUND",
            audit_reason="unknown_route",
        )


def _find_openapi_operation(method: str, path: str) -> tuple[str, dict[str, Any], dict[str, str]]:
    for template, path_item in OPENAPI_SPEC["paths"].items():
        regex = "^" + re.sub(r"\{([a-z_]+)\}", r"(?P<\1>[^/]+)", template) + "$"
        match = re.fullmatch(regex, path)
        if match and method.lower() in path_item:
            return template, path_item[method.lower()], match.groupdict()
    raise AssertionError(f"no OpenAPI operation for {method} {path}")


def _validate_against_openapi(example: dict[str, Any]) -> None:
    req = example["request"]
    resp = example["response"]
    template, op, path_params = _find_openapi_operation(req["method"], req["path"])
    assert op["operationId"] == example["openapi_operation"], example["id"]

    # Header X-Request-Id
    req_id = req["headers"]["X-Request-Id"]
    assert api_errors.REQUEST_ID_PATTERN.fullmatch(req_id)
    assert resp["headers"]["X-Request-Id"] == req_id

    # Parameters
    params = [OPENAPI_LINT.resolve(OPENAPI_SPEC, p) for p in op.get("parameters", [])]
    for param in params:
        if param["in"] == "path":
            val = path_params[param["name"]]
            if param["schema"].get("format") == "uuid":
                assert UUID_RE.fullmatch(val), (example["id"], val)

    declared_query = {p["name"]: p for p in params if p["in"] == "query"}
    req_query = req.get("query") or {}
    assert set(req_query) <= set(declared_query), (example["id"], set(req_query) - set(declared_query))
    for qname, qparam in declared_query.items():
        if qparam.get("required"):
            assert qname in req_query, (example["id"], qname)
        if qname in req_query:
            qschema = qparam["schema"]
            if qschema.get("type") == "integer":
                val_int = int(req_query[qname])
                assert qschema["minimum"] <= val_int <= qschema["maximum"], (example["id"], qname, val_int)
            elif qschema.get("type") == "string":
                assert qschema.get("minLength", 0) <= len(req_query[qname]) <= qschema.get("maxLength", 10_000)

    # Response status and schema
    status_str = str(resp["status"])
    declared_status = status_str if status_str in op["responses"] else status_str[0] + "XX"
    assert declared_status in op["responses"], (example["id"], status_str, list(op["responses"]))
    resp_spec = op["responses"][declared_status]

    if resp["status"] >= 400:
        assert resp["content_type"] == api_errors.PROBLEM_MEDIA_TYPE
        doc = api_errors.validate_problem_document(resp["body"]).to_dict()
        assert doc["status"] == resp["status"]
        examples_map = resp_spec["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]
        assert doc["code"] in examples_map, (example["id"], doc["code"], list(examples_map))
    else:
        schema_ref = resp_spec["content"]["application/json"]["schema"].get("$ref")
        if schema_ref == "#/components/schemas/Page":
            page_schema = OPENAPI_SPEC["components"]["schemas"]["Page"]
            assert set(resp["body"]) == set(page_schema["required"]), example["id"]
            assert isinstance(resp["body"]["items"], list)
        else:
            assert isinstance(resp["body"], dict)


# ---------------------------------------------------------------------------
# 1. Hygiene, pinned sources, and markdown-fixture synchronization
# ---------------------------------------------------------------------------

def test_layout_has_no_init_files_and_unique_names():
    for rel in ("docs/api", "tests/fixtures/api", "tests/contracts"):
        assert not list((ROOT / rel).rglob("__init__.py")), rel
    for filename in (
        "versioned-request-response-examples.json",
        "test_e19_wp08_publish_versioned_request_respon.py",
    ):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)


def test_no_local_paths_or_secrets_in_doc_or_fixture():
    for path in (DOC_PATH, FIXTURE_PATH):
        text = path.read_text(encoding="utf-8")
        assert not LOCAL_PATH_RE.search(text), path
        for rx, label in SECRET_PATTERNS:
            assert not rx.search(text), (path, label)


def test_doc_links_and_source_pins_match_disk():
    doc = _doc()
    # Every markdown link must resolve inside repo
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", doc):
        target = match.group(1)
        if target.startswith(("https://", "http://", "#")):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists() and ROOT in resolved.parents, target

    # Backticked repo paths resolve inside repo
    for match in re.finditer(r"`([^`\n]+)`", doc):
        token = match.group(1).strip()
        if any(token.startswith(prefix) for prefix in PATH_PREFIXES):
            resolved = (DOC_PATH.parent / token) if token.startswith((".", "..")) else (ROOT / token)
            assert resolved.resolve().exists(), token

    # Verify SHA-256 pins in fixture and doc table
    pin_table = _extract_block(doc, "pinned-sources")
    doc_pins: dict[str, str] = {}
    for line in pin_table.splitlines():
        if not line.startswith("| `"):
            continue
        cols = [c.strip().strip("`") for c in line.strip("|").split("|")]
        doc_pins[cols[0]] = cols[1]

    fixture_pins = {k: v["sha256"] for k, v in FIXTURE["pinned_sources"].items()}
    assert doc_pins == fixture_pins
    for rel_path, expected_sha in fixture_pins.items():
        assert _sha256(ROOT / rel_path) == expected_sha, rel_path


def test_doc_blocks_and_matrix_match_fixture_exactly():
    doc = _doc()
    matrix = _extract_block(doc, "example-matrix")
    matrix_ids = [
        line.split("|")[1].strip().strip("`")
        for line in matrix.splitlines()
        if line.startswith("| `ex-")
    ]
    fixture_ids = [ex["id"] for ex in FIXTURE["examples"]]
    assert matrix_ids == fixture_ids

    for ex in FIXTURE["examples"]:
        block = _extract_json_block(doc, ex["id"])
        assert block["request"] == ex["request"], ex["id"]
        assert block["response"] == ex["response"], ex["id"]


# ---------------------------------------------------------------------------
# 2. OpenAPI 3.1.0 & versioned schema validation
# ---------------------------------------------------------------------------

def test_pinned_openapi_spec_lints_clean():
    assert OPENAPI_SPEC["openapi"] == "3.1.0"
    assert OPENAPI_SPEC["info"]["version"] == "1.0.0"
    assert OPENAPI_LINT.lint(OPENAPI_SPEC) == []


@pytest.mark.parametrize(
    "example",
    [ex for ex in FIXTURE["examples"] if ex["openapi_operation"] is not None],
    ids=lambda ex: ex["id"],
)
def test_openapi_examples_validate_against_pinned_spec(example):
    _validate_against_openapi(example)


@pytest.mark.parametrize(
    "example",
    [ex for ex in FIXTURE["examples"] if ex["response"]["status"] >= 400],
    ids=lambda ex: ex["id"],
)
def test_error_examples_are_redacted_problem_documents_in_openapi_catalog(example):
    body = example["response"]["body"]
    doc = api_errors.validate_problem_document(body).to_dict()
    assert doc["status"] == example["response"]["status"]
    assert doc["details"] == {}
    assert doc["code"] in OPENAPI_SPEC["components"]["examples"]
    problem_schema = OPENAPI_SPEC["components"]["schemas"]["Problem"]
    assert set(doc) <= set(problem_schema["properties"])
    assert set(problem_schema["required"]) <= set(doc)


def test_observation_records_and_ingest_payload_validate_against_v1_schema():
    required = set(OBS_SCHEMA["required"])
    for record in FIXTURE["observations"]:
        assert required <= set(record), record["observation_id"]
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), (record["observation_id"], uuid_field)
        assert record["schema_version"] == "1.0.0"
        if record["catalog_id"] is None:
            assert record["match_confidence"] is None

    ex04_obs = FIXTURE["examples"][3]["request"]["body"]["observations"][0]
    assert required <= set(ex04_obs)
    validation = ENVELOPE_VALIDATOR.validate_observation(ex04_obs, source="boinc")
    assert validation["valid"] is True, validation


# ---------------------------------------------------------------------------
# 3. Local API stub replay for all 15 positive and redacted error examples
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("example", FIXTURE["examples"], ids=lambda ex: ex["id"])
def test_local_api_stub_replays_example_faithfully(example):
    stub = LocalUADApiStub(FIXTURE)
    status, headers, body = stub.handle(example["request"])
    assert status == example["response"]["status"], example["id"]
    assert headers == example["response"]["headers"], example["id"]
    assert body == example["response"]["body"], example["id"]

    if example["expected_audit_reason"] is not None:
        assert stub.audit_log[-1]["audit_reason"] == example["expected_audit_reason"]


# ---------------------------------------------------------------------------
# 4. Consent filtering, source lineage, pagination, unknown, and denial controls
# ---------------------------------------------------------------------------

def test_consent_filtered_inventory_and_compute_opt_in_boundary():
    stub = LocalUADApiStub(FIXTURE)
    # Active hardware passive_discovery consent on device 1
    eval_active = stub.consent_registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=FIXTURE["tenants"]["tenant_alpha"],
            purpose="passive_discovery",
            category="hardware",
            policy_version="notice-2026-01",
            at=FIXTURE["now_iso"],
            device_id="15941709-aeca-49bd-bad5-7bda6f21a620",
        )
    )
    assert eval_active.decision == "allowed"
    assert eval_active.reason == "consent_active"

    # Passive discovery NEVER authorizes compute participation
    eval_compute = stub.consent_registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=FIXTURE["tenants"]["tenant_alpha"],
            purpose="compute_participation",
            category="compute",
            policy_version="notice-2026-01",
            at=FIXTURE["now_iso"],
            device_id="15941709-aeca-49bd-bad5-7bda6f21a620",
        )
    )
    assert eval_compute.decision == "denied"
    assert eval_compute.reason == CONSENT_MGMT.REASON_NO_INVENTORY_WORK_AUTH

    # Devices endpoint filters out withdrawn & unscoped devices and omits tenant_id
    ex02_body = FIXTURE["examples"][1]["response"]["body"]
    assert len(ex02_body["items"]) == 1
    assert ex02_body["items"][0]["compute_participation"] == "off"
    assert "tenant_id" not in ex02_body["items"][0]
    assert ex02_body["consent_filter"]["excluded_count"] == 2


def test_source_lineage_dual_clocks_and_unknown_match_preservation():
    ex03_items = FIXTURE["examples"][2]["response"]["body"]["items"]
    assert len(ex03_items) == 3

    matched, unknown_obs, conflicting = ex03_items
    assert matched["timestamps"]["observed_at"] == "2026-01-01T00:00:00Z"
    assert matched["timestamps"]["ingested_at"] == "2026-01-01T00:05:00Z"
    assert matched["catalog_match"]["resolved"] is True
    assert matched["raw_evidence"]["disposition"] == "redacted"

    # Unknown match keeps null catalog_id, null match_confidence, and null observed_at
    assert unknown_obs["timestamps"]["observed_at"] is None
    assert unknown_obs["timestamps"]["observed_at_status"] == "unknown"
    assert unknown_obs["catalog_match"] == {
        "catalog_id": None,
        "match_confidence": None,
        "resolved": False,
    }
    assert unknown_obs["quality"]["state"] == "unknown"

    # Conflicting observation never coerces a winning display value
    assert conflicting["quality"]["conflicting"] is True
    assert conflicting["quality"]["coerced"] is False
    assert conflicting["value_display"] is None

    # No tenant_id leaked in any observation item
    for item in ex03_items:
        assert "tenant_id" not in item


def test_cursor_pagination_stability_and_tamper_resistance():
    ex05 = FIXTURE["examples"][4]
    ex06 = FIXTURE["examples"][5]
    cursor = ex05["response"]["body"]["next_cursor"]
    assert cursor == ex06["request"]["query"]["cursor"]
    assert ex06["response"]["body"]["next_cursor"] is None

    pos = pagination.decode_cursor(
        cursor,
        TEST_CURSOR_SECRET,
        resource="products",
        tenant_id=None,
        now=FIXTURE["now"],
    )
    assert pos.last_key == "uad-hw-prod:example-silicon/model-x100"

    # Tampered, expired, wrong-resource, and wrong-tenant cursors fail closed
    tampered = cursor[:-4] + ("AAAA" if cursor[-4:] != "AAAA" else "BBBB")
    for kwargs in (
        {"token": tampered, "resource": "products", "tenant_id": None, "now": FIXTURE["now"]},
        {"token": cursor, "resource": "products", "tenant_id": None, "now": FIXTURE["now"] + 301},
        {"token": cursor, "resource": "revisions", "tenant_id": None, "now": FIXTURE["now"]},
        {
            "token": cursor,
            "resource": "products",
            "tenant_id": FIXTURE["tenants"]["tenant_alpha"],
            "now": FIXTURE["now"],
        },
    ):
        with pytest.raises(api_errors.ContractValidationError) as exc_info:
            pagination.decode_cursor(kwargs["token"], TEST_CURSOR_SECRET, resource=kwargs["resource"], tenant_id=kwargs["tenant_id"], now=kwargs["now"])
        assert exc_info.value.code == "UAD_REQ_INVALID_CURSOR"

    # Keyset stability across tie-break & concurrent append via query_pagination
    rows = [
        {"id": "dev-01", "observed_at": "2026-01-01T00:00:00Z"},
        {"id": "dev-02", "observed_at": "2026-01-01T00:00:00Z"},
        {"id": "dev-03", "observed_at": "2026-01-01T00:01:00Z"},
    ]
    p1 = QUERY_PAGINATION.paginate(
        rows,
        tenant_id=FIXTURE["tenants"]["tenant_alpha"],
        sort_field="observed_at",
        filters={"category": "hardware"},
        limit=2,
        now=FIXTURE["now"],
        secret=TEST_CURSOR_SECRET,
    )
    assert [r["id"] for r in p1["items"]] == ["dev-01", "dev-02"]
    rows.append({"id": "dev-04", "observed_at": "2026-01-01T00:02:00Z"})
    p2 = QUERY_PAGINATION.paginate(
        rows,
        tenant_id=FIXTURE["tenants"]["tenant_alpha"],
        sort_field="observed_at",
        filters={"category": "hardware"},
        cursor=p1["next_cursor"],
        limit=2,
        now=FIXTURE["now"],
        secret=TEST_CURSOR_SECRET,
    )
    assert [r["id"] for r in p2["items"]] == ["dev-03", "dev-04"]
    assert p2["next_cursor"] is None


def test_distinguishes_not_found_from_configured_privacy_preserving_denial_policy():
    missing_ex = next(ex for ex in FIXTURE["examples"] if ex["id"] == "ex-11-not-found-private-observation")
    cross_tenant_ex = next(
        ex for ex in FIXTURE["examples"] if ex["id"] == "ex-12-cross-tenant-privacy-preserving-denial"
    )

    # Under default privacy_preserving_not_found, both return identical external bodies (modulo request_id)
    stub_privacy = LocalUADApiStub(FIXTURE, denial_policy="privacy_preserving_not_found")
    s1, _, b1 = stub_privacy.handle(missing_ex["request"])
    s2, _, b2 = stub_privacy.handle(cross_tenant_ex["request"])
    assert s1 == s2 == 404
    assert {k: v for k, v in b1.items() if k != "request_id"} == {
        k: v for k, v in b2.items() if k != "request_id"
    }
    assert [entry["audit_reason"] for entry in stub_privacy.audit_log] == [
        "object_not_found",
        "cross_tenant_object",
    ]

    # Under explicit_forbidden, cross-tenant lookup returns 403 while missing stays 404
    stub_explicit = LocalUADApiStub(FIXTURE, denial_policy="explicit_forbidden")
    s1_e, _, b1_e = stub_explicit.handle(missing_ex["request"])
    s2_e, _, b2_e = stub_explicit.handle(cross_tenant_ex["request"])
    assert s1_e == 404 and b1_e["code"] == "UAD_RESOURCE_NOT_FOUND"
    assert s2_e == 403 and b2_e["code"] == "UAD_AUTH_FORBIDDEN"


def test_shared_catalog_leak_guard_and_negative_controls():
    stub = LocalUADApiStub(FIXTURE)
    # Catalog responses contain zero unit/tenant/serial keys
    for ex_id in ("ex-05-pagination-page-1", "ex-06-pagination-page-2", "ex-07-hardware-unresolved-revision"):
        ex = next(item for item in FIXTURE["examples"] if item["id"] == ex_id)
        assert list(HW_API.CATALOG_MODEL._leaks(ex["response"]["body"], "response", HW_API.CONTRACT)) == [], ex_id

    # Catalog request carrying tenant_id is denied with 403 UAD_AUTH_TENANT_MISMATCH
    status, _, body = stub.handle(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": {"tenant_id": FIXTURE["tenants"]["tenant_alpha"]},
            "headers": {
                "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
                "X-Request-Id": "req-e19-wp08-neg-tenant",
            },
            "body": None,
        }
    )
    assert status == 403 and body["code"] == "UAD_AUTH_TENANT_MISMATCH" and body["details"] == {}

    # Unauthenticated and missing X-Request-Id fail closed
    s_unauth, _, b_unauth = stub.handle(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": {},
            "headers": {"X-Request-Id": "req-e19-wp08-neg-unauth"},
            "body": None,
        }
    )
    assert s_unauth == 401 and b_unauth["code"] == "UAD_AUTH_UNAUTHENTICATED"

    s_reqid, _, b_reqid = stub.handle(
        {
            "method": "GET",
            "path": "/api/v1/hardware/catalog/products",
            "query": {},
            "headers": {"Authorization": "Bearer uad-synthetic-test-token-alpha-01"},
            "body": None,
        }
    )
    assert s_reqid == 400 and b_reqid["code"] == "UAD_REQ_REQUEST_ID_REQUIRED"

    # include_raw=true is refused with 403 UAD_AUTH_FORBIDDEN
    s_raw, _, b_raw = stub.handle(
        {
            "method": "GET",
            "path": f"/api/v1/tenants/{FIXTURE['tenants']['tenant_alpha']}/observations",
            "query": {"include_raw": "true"},
            "headers": {
                "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
                "X-Request-Id": "req-e19-wp08-neg-raw",
            },
            "body": None,
        }
    )
    assert s_raw == 403 and b_raw["code"] == "UAD_AUTH_FORBIDDEN" and b_raw["details"] == {}

    # URL encoding roundtrip check for catalog query string
    assert urlencode({"namespace": "usb", "value": "ffff:0000"}) == "namespace=usb&value=ffff%3A0000"
    assert copy.deepcopy(FIXTURE["synthetic"]) is True
