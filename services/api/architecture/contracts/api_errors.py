"""Canonical error contract for the UAD REST API (E13-01).

Errors are RFC 9457 problem documents served as ``application/problem+json``.
The canonical document keeps the RFC's core members (``type``, ``title``,
``status``, ``detail``, optional ``instance``) and adds the repository
extension members ``code``, ``message``, ``category``, ``retryable``,
``request_id`` and ``details``. ``detail`` and ``message`` must agree so that
RFC consumers and repository consumers never see two different messages.

The already-merged auth identity package carries an auth-scoped subset with the
legacy shape ``{schema_version, request_id, error: {...}}``. This module accepts
that shape through :func:`normalize_error_envelope` and migrates it to the
canonical document without changing its code, status, category, retryable flag
or request id. Ambiguous mappings - an unknown code, a status or category that
contradicts the catalog, a retryable mismatch, a type that names another code,
disagreeing detail/message - are rejected with :class:`ContractValidationError`.

References: RFC 9457 (https://www.rfc-editor.org/rfc/rfc9457), RFC 9110
(https://www.rfc-editor.org/rfc/rfc9110).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any

SCHEMA_VERSION = "1.0.0"
PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_TYPE_PREFIX = "urn:uad:problem:"

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")

FORBIDDEN_ERROR_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "stack_trace",
        "traceback",
        "secret",
        "token",
        "authorization",
        "password",
        "private_key",
        "serial_number",
        "raw_payload",
        "sql",
    }
)

LEGACY_ENVELOPE_FIELDS = frozenset({"schema_version", "request_id", "error"})
LEGACY_ERROR_FIELDS = frozenset(
    {"code", "category", "http_status", "message", "retryable", "details"}
)
CANONICAL_REQUIRED_FIELDS = frozenset(
    {
        "type",
        "title",
        "status",
        "detail",
        "code",
        "message",
        "category",
        "retryable",
        "request_id",
        "details",
    }
)
CANONICAL_OPTIONAL_FIELDS = frozenset({"instance"})


class ErrorCategory(str, Enum):
    """Canonical error categories for unambiguous status mapping."""

    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    VALIDATION = "validation"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    RATE_LIMIT = "rate_limit"
    DEPENDENCY = "dependency"
    INTERNAL = "internal"


@dataclass(frozen=True)
class ErrorSpec:
    """Immutable 1-to-1 specification for a canonical API error code."""

    code: str
    http_status: int
    category: ErrorCategory
    retryable: bool
    title: str
    default_message: str

    @property
    def type_uri(self) -> str:
        return f"{PROBLEM_TYPE_PREFIX}{self.code}"


#: Canonical catalog. The three UAD_AUTH_* entries are byte-compatible with
#: services/api/auth/identity/errors.py so the identity subset can migrate here.
ERROR_CATALOG: dict[str, ErrorSpec] = {
    spec.code: spec
    for spec in (
        ErrorSpec(
            code="UAD_AUTH_UNAUTHENTICATED",
            http_status=401,
            category=ErrorCategory.AUTHENTICATION,
            retryable=False,
            title="Authentication required",
            default_message="Authentication credentials are missing or invalid.",
        ),
        ErrorSpec(
            code="UAD_AUTH_FORBIDDEN",
            http_status=403,
            category=ErrorCategory.AUTHORIZATION,
            retryable=False,
            title="Permission denied",
            default_message="Principal lacks permission for this operation.",
        ),
        ErrorSpec(
            code="UAD_AUTH_TENANT_MISMATCH",
            http_status=403,
            category=ErrorCategory.AUTHORIZATION,
            retryable=False,
            title="Tenant boundary denied",
            default_message="Access denied for the requested tenant boundary.",
        ),
        ErrorSpec(
            code="UAD_REQ_INVALID_FORMAT",
            http_status=400,
            category=ErrorCategory.VALIDATION,
            retryable=False,
            title="Invalid request",
            default_message="The request is malformed or missing required context.",
        ),
        ErrorSpec(
            code="UAD_REQ_REQUEST_ID_REQUIRED",
            http_status=400,
            category=ErrorCategory.VALIDATION,
            retryable=False,
            title="Request ID required",
            default_message="The X-Request-Id header is required.",
        ),
        ErrorSpec(
            code="UAD_REQ_INVALID_CURSOR",
            http_status=400,
            category=ErrorCategory.VALIDATION,
            retryable=False,
            title="Invalid cursor",
            default_message="The pagination cursor is invalid or expired.",
        ),
        ErrorSpec(
            code="UAD_RESOURCE_NOT_FOUND",
            http_status=404,
            category=ErrorCategory.NOT_FOUND,
            retryable=False,
            title="Resource not found",
            default_message="The requested resource was not found.",
        ),
        ErrorSpec(
            code="UAD_CONFLICT",
            http_status=409,
            category=ErrorCategory.CONFLICT,
            retryable=False,
            title="Conflict",
            default_message="The request conflicts with the current resource state.",
        ),
        ErrorSpec(
            code="UAD_PASSIVE_POLICY_VIOLATION",
            http_status=422,
            category=ErrorCategory.VALIDATION,
            retryable=False,
            title="Passive policy violation",
            default_message="The request violates the passive discovery policy.",
        ),
        ErrorSpec(
            code="UAD_RATE_LIMITED",
            http_status=429,
            category=ErrorCategory.RATE_LIMIT,
            retryable=True,
            title="Rate limited",
            default_message="Too many requests; retry after the indicated delay.",
        ),
        ErrorSpec(
            code="UAD_DEPENDENCY_UNAVAILABLE",
            http_status=503,
            category=ErrorCategory.DEPENDENCY,
            retryable=True,
            title="Dependency unavailable",
            default_message="A required dependency is unavailable; try again later.",
        ),
        ErrorSpec(
            code="UAD_INTERNAL",
            http_status=500,
            category=ErrorCategory.INTERNAL,
            retryable=False,
            title="Internal error",
            default_message="An internal error occurred.",
        ),
    )
}

CATEGORY_ALLOWED_STATUSES: dict[ErrorCategory, frozenset[int]] = {
    ErrorCategory.AUTHENTICATION: frozenset({401}),
    ErrorCategory.AUTHORIZATION: frozenset({403}),
    ErrorCategory.VALIDATION: frozenset({400, 422}),
    ErrorCategory.NOT_FOUND: frozenset({404}),
    ErrorCategory.CONFLICT: frozenset({409}),
    ErrorCategory.RATE_LIMIT: frozenset({429}),
    ErrorCategory.DEPENDENCY: frozenset({503}),
    ErrorCategory.INTERNAL: frozenset({500}),
}


class ContractValidationError(ValueError):
    """Raised when an envelope violates the E13-01 error contract."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def validate_request_id(request_id: Any) -> str:
    """Validate the X-Request-Id value carried by every response and envelope."""
    if not request_id or not isinstance(request_id, str):
        raise ContractValidationError(
            "UAD_REQ_REQUEST_ID_REQUIRED", "Missing request_id."
        )
    if not REQUEST_ID_PATTERN.fullmatch(request_id):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            "request_id contains invalid characters or length.",
        )
    return request_id


def _find_forbidden_keys(payload: Any, forbidden: frozenset[str]) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in forbidden:
                found.append(str(key))
            found.extend(_find_forbidden_keys(value, forbidden))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(_find_forbidden_keys(item, forbidden))
    return found


def _validate_details(details: Any) -> dict[str, Any]:
    if details is None:
        return {}
    if not isinstance(details, dict):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "details must be an object."
        )
    leaked = _find_forbidden_keys(details, FORBIDDEN_ERROR_DETAIL_KEYS)
    if leaked:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"details leak forbidden sensitive keys: {sorted(set(leaked))}",
        )
    return details


def _validate_instance(instance: Any) -> str | None:
    if instance is None:
        return None
    if not isinstance(instance, str) or not instance.startswith("/") or "?" in instance:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            "instance must be an absolute path without a query string.",
        )
    return instance


@dataclass(frozen=True)
class ProblemDocument:
    """Validated RFC 9457 problem document with repository extensions."""

    type: str
    title: str
    status: int
    detail: str
    code: str
    message: str
    category: str
    retryable: bool
    request_id: str
    details: dict[str, Any] = field(default_factory=dict)
    instance: str | None = None

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "type": self.type,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
        }
        if self.instance is not None:
            document["instance"] = self.instance
        document.update(
            {
                "code": self.code,
                "message": self.message,
                "category": self.category,
                "retryable": self.retryable,
                "request_id": self.request_id,
                "details": dict(self.details),
            }
        )
        return document


def validate_problem_document(document: Any) -> ProblemDocument:
    """Validate a canonical problem document and reject ambiguous mappings."""
    if not isinstance(document, dict):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Problem document must be an object."
        )
    missing = CANONICAL_REQUIRED_FIELDS - document.keys()
    if missing:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", f"Missing problem fields: {sorted(missing)}"
        )
    if "data" in document:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Problem document must not contain 'data'."
        )
    code = document["code"]
    if not isinstance(code, str) or code not in ERROR_CATALOG:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", f"Unknown error code {code!r}."
        )
    spec = ERROR_CATALOG[code]
    if document["type"] != spec.type_uri:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Ambiguous type mapping: {code} requires {spec.type_uri}, got {document['type']!r}.",
        )
    if document["status"] != spec.http_status:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Ambiguous status mapping: {code} requires {spec.http_status}, got {document['status']}.",
        )
    if document["category"] != spec.category.value:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Ambiguous category mapping: {code} requires {spec.category.value}, got {document['category']}.",
        )
    if document["retryable"] is not spec.retryable:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Retryable flag mismatch for {code}: expected {spec.retryable}.",
        )
    if document["title"] != spec.title:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Ambiguous title for {code}: expected {spec.title!r}.",
        )
    detail = document["detail"]
    message = document["message"]
    if not isinstance(detail, str) or not detail.strip():
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "detail must be a non-empty string."
        )
    if not isinstance(message, str) or not message.strip():
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "message must be a non-empty string."
        )
    if detail != message:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "detail and message must carry the same text."
        )
    request_id = validate_request_id(document["request_id"])
    instance = _validate_instance(document.get("instance"))
    details = _validate_details(document["details"])
    return ProblemDocument(
        type=spec.type_uri,
        title=spec.title,
        status=spec.http_status,
        detail=detail,
        code=code,
        message=message,
        category=spec.category.value,
        retryable=spec.retryable,
        request_id=request_id,
        details=details,
        instance=instance,
    )


def build_problem_document(
    *,
    request_id: str,
    code: str,
    detail: str | None = None,
    details: dict[str, Any] | None = None,
    instance: str | None = None,
) -> dict[str, Any]:
    """Construct and validate a canonical RFC 9457 problem document."""
    if code not in ERROR_CATALOG:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", f"Unknown error code {code!r}."
        )
    spec = ERROR_CATALOG[code]
    message = detail or spec.default_message
    document = ProblemDocument(
        type=spec.type_uri,
        title=spec.title,
        status=spec.http_status,
        detail=message,
        code=spec.code,
        message=message,
        category=spec.category.value,
        retryable=spec.retryable,
        request_id=validate_request_id(request_id),
        details=_validate_details(details),
        instance=_validate_instance(instance),
    ).to_dict()
    return validate_problem_document(document).to_dict()


def validate_legacy_error_envelope(envelope: Any) -> dict[str, Any]:
    """Validate the auth-identity legacy subset without normalizing it."""
    if not isinstance(envelope, dict):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Envelope must be an object."
        )
    if envelope.get("schema_version") != SCHEMA_VERSION:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Unsupported schema_version {envelope.get('schema_version')!r}.",
        )
    validate_request_id(envelope.get("request_id"))
    if "data" in envelope:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Error envelope must not contain 'data'."
        )
    err = envelope.get("error")
    if not isinstance(err, dict):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Missing 'error' object."
        )
    missing = {"code", "category", "http_status", "message", "retryable"} - err.keys()
    if missing:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", f"Missing error fields: {sorted(missing)}"
        )
    code = err["code"]
    if not isinstance(code, str) or code not in ERROR_CATALOG:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", f"Unknown error code {code!r}."
        )
    spec = ERROR_CATALOG[code]
    if err["http_status"] != spec.http_status:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Ambiguous status mapping: {code} requires {spec.http_status}, got {err['http_status']}.",
        )
    if err["category"] != spec.category.value:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Ambiguous category mapping: {code} requires {spec.category.value}, got {err['category']}.",
        )
    if err["retryable"] is not spec.retryable:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Retryable flag mismatch for {code}: expected {spec.retryable}.",
        )
    if not isinstance(err["message"], str) or not err["message"].strip():
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Error message must be a non-empty string."
        )
    _validate_details(err.get("details", {}))
    return envelope


def normalize_error_envelope(envelope: Any) -> dict[str, Any]:
    """Validate a legacy identity envelope and return the canonical document."""
    validate_legacy_error_envelope(envelope)
    err = envelope["error"]
    document = build_problem_document(
        request_id=envelope["request_id"],
        code=err["code"],
        detail=err["message"],
        details=err.get("details", {}),
    )
    return document


def validate_error_envelope(envelope: Any) -> dict[str, Any]:
    """Validate either error shape and return the canonical problem document."""
    if isinstance(envelope, dict) and "error" in envelope and "type" not in envelope:
        return normalize_error_envelope(envelope)
    return validate_problem_document(envelope).to_dict()


def build_error_envelope(
    *,
    request_id: str,
    code: str,
    message: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct the legacy-compatible identity envelope (migration path only)."""
    if code not in ERROR_CATALOG:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", f"Unknown error code {code!r}."
        )
    spec = ERROR_CATALOG[code]
    envelope = {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id,
        "error": {
            "code": spec.code,
            "category": spec.category.value,
            "http_status": spec.http_status,
            "message": message or spec.default_message,
            "retryable": spec.retryable,
            "details": details or {},
        },
    }
    validate_legacy_error_envelope(envelope)
    return envelope


def render_catalog_table() -> str:
    """Render the canonical error catalog as Markdown."""
    lines = [
        "| code | status | category | retryable |",
        "|---|---|---|---|",
    ]
    for spec in ERROR_CATALOG.values():
        lines.append(
            f"| `{spec.code}` | {spec.http_status} | {spec.category.value} | "
            f"{str(spec.retryable).lower()} |"
        )
    return "\n".join(lines)
