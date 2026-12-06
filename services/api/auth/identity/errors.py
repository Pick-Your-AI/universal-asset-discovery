"""Auth-scoped error envelope contract (E13-02 subset of E13-01).

This module reproduces the error-envelope portion of the E13-01 REST API
contract (`services/api/architecture/contracts`, a separate work item) so
that the identity package stays self-contained: same envelope shape
(`schema_version`, `request_id`, `error.code/category/http_status/message/
retryable/details`), same auth codes, same non-leaking detail rules.

When the E13-01 contracts package lands, the imports in this package should
be switched back to it and this module deleted.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from typing import Any

SCHEMA_VERSION = "1.0.0"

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


class ErrorCategory(str, Enum):
    """Canonical error categories for unambiguous API status mapping."""

    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"


@dataclass(frozen=True)
class ErrorSpec:
    """Immutable 1-to-1 specification for a canonical API error code."""

    code: str
    http_status: int
    category: ErrorCategory
    retryable: bool
    default_message: str


#: Auth codes used by the identity package (subset of the E13-01 catalog).
ERROR_CATALOG: dict[str, ErrorSpec] = {
    spec.code: spec
    for spec in (
        ErrorSpec(
            code="UAD_AUTH_UNAUTHENTICATED",
            http_status=401,
            category=ErrorCategory.AUTHENTICATION,
            retryable=False,
            default_message="Authentication credentials are missing or invalid.",
        ),
        ErrorSpec(
            code="UAD_AUTH_FORBIDDEN",
            http_status=403,
            category=ErrorCategory.AUTHORIZATION,
            retryable=False,
            default_message="Principal lacks permission for this operation.",
        ),
        ErrorSpec(
            code="UAD_AUTH_TENANT_MISMATCH",
            http_status=403,
            category=ErrorCategory.AUTHORIZATION,
            retryable=False,
            default_message="Access denied for the requested tenant boundary.",
        ),
    )
}

CATEGORY_ALLOWED_STATUSES: dict[ErrorCategory, frozenset[int]] = {
    ErrorCategory.AUTHENTICATION: frozenset({401}),
    ErrorCategory.AUTHORIZATION: frozenset({403}),
}


class ContractValidationError(ValueError):
    """Raised when an envelope violates the E13-01 error contract."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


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


def _validate_request_id(request_id: str | None) -> str:
    if not request_id or not isinstance(request_id, str):
        raise ContractValidationError("UAD_REQ_INVALID_FORMAT", "Missing request_id.")
    if not REQUEST_ID_PATTERN.fullmatch(request_id):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            "request_id contains invalid characters or length.",
        )
    return request_id


def validate_error_envelope(envelope: dict[str, Any]) -> None:
    """Validate the canonical error envelope and status mapping."""
    if not isinstance(envelope, dict):
        raise ContractValidationError("UAD_REQ_INVALID_FORMAT", "Envelope must be an object.")
    if envelope.get("schema_version") != SCHEMA_VERSION:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Unsupported schema_version {envelope.get('schema_version')!r}.",
        )
    _validate_request_id(envelope.get("request_id"))
    if "data" in envelope:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Error envelope must not contain 'data'."
        )
    err = envelope.get("error")
    if not isinstance(err, dict):
        raise ContractValidationError("UAD_REQ_INVALID_FORMAT", "Missing 'error' object.")

    required_fields = {"code", "category", "http_status", "message", "retryable"}
    missing = required_fields - err.keys()
    if missing:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", f"Missing error fields: {sorted(missing)}"
        )

    code = err["code"]
    if code not in ERROR_CATALOG:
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
    details = err.get("details", {})
    if not isinstance(details, dict):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "Error details must be an object."
        )
    leaked = _find_forbidden_keys(details, FORBIDDEN_ERROR_DETAIL_KEYS)
    if leaked:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            f"Error details leak forbidden sensitive keys: {sorted(set(leaked))}",
        )


def build_error_envelope(
    *,
    request_id: str,
    code: str,
    message: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct and validate an unambiguous canonical error envelope."""
    if code not in ERROR_CATALOG:
        raise ContractValidationError("UAD_REQ_INVALID_FORMAT", f"Unknown error code {code!r}.")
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
    validate_error_envelope(envelope)
    return envelope
