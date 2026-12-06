"""Request context contract: request IDs, correlation, trace context and tenant scope.

Every REST operation carries an ``X-Request-Id`` (required, echoed in the
response and in every error envelope), an optional ``X-Correlation-Id`` and an
optional W3C ``traceparent``. Tenant context is part of the request context and
follows the plane rule:

- private user/device plane: ``tenant_id`` is required and must be a UUID;
- shared catalog plane: ``tenant_id`` must be ``None`` (anti tenant-leakage).

References: RFC 9110 (https://www.rfc-editor.org/rfc/rfc9110), W3C Trace
Context (https://www.w3.org/TR/trace-context/).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import re
import uuid

from .api_errors import ContractValidationError, REQUEST_ID_PATTERN, validate_request_id

HEADER_REQUEST_ID = "X-Request-Id"
HEADER_CORRELATION_ID = "X-Correlation-Id"
HEADER_TRACEPARENT = "traceparent"

CORRELATION_ID_PATTERN = REQUEST_ID_PATTERN
UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
TRACEPARENT_PATTERN = re.compile(
    r"^(?P<version>[0-9a-f]{2})-(?P<trace_id>[0-9a-f]{32})-(?P<parent_id>[0-9a-f]{16})-(?P<flags>[0-9a-f]{2})$"
)


class Plane(str, Enum):
    """The two independently authorized API planes."""

    PRIVATE_USER_DEVICE = "private_user_device"
    SHARED_CATALOG = "shared_catalog"


def _header(headers: Mapping[str, str], name: str) -> str | None:
    if not isinstance(headers, Mapping):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "headers must be a mapping."
        )
    lowered = name.lower()
    for key, value in headers.items():
        if str(key).lower() == lowered:
            return value
    return None


def validate_correlation_id(value: str) -> str:
    """Validate an optional X-Correlation-Id value."""
    if not isinstance(value, str) or not CORRELATION_ID_PATTERN.fullmatch(value):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT",
            "correlation_id contains invalid characters or length.",
        )
    return value


def validate_traceparent(value: str) -> str:
    """Validate a W3C traceparent header (version, trace id, parent id, flags)."""
    if not isinstance(value, str):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "traceparent must be a string."
        )
    match = TRACEPARENT_PATTERN.fullmatch(value)
    if match is None or match.group("version") == "ff":
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "traceparent is malformed."
        )
    if match.group("trace_id") == "0" * 32 or match.group("parent_id") == "0" * 16:
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "traceparent ids must be non-zero."
        )
    return value


def validate_tenant_id(value: str) -> str:
    """Validate a tenant UUID in canonical lowercase form."""
    if not isinstance(value, str) or not UUID_PATTERN.fullmatch(value):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "tenant_id must be a UUID."
        )
    return value


def new_request_id() -> str:
    """Generate a fresh request id (UUIDv4) for an inbound operation."""
    return str(uuid.uuid4())


@dataclass(frozen=True)
class RequestContext:
    """Validated per-request context shared by every REST operation."""

    request_id: str
    plane: Plane
    tenant_id: str | None = None
    correlation_id: str | None = None
    traceparent: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.plane, Plane):
            raise ContractValidationError(
                "UAD_REQ_INVALID_FORMAT", "plane must be a Plane."
            )
        validate_request_id(self.request_id)
        if self.correlation_id is not None:
            validate_correlation_id(self.correlation_id)
        if self.traceparent is not None:
            validate_traceparent(self.traceparent)
        if self.plane is Plane.PRIVATE_USER_DEVICE:
            if self.tenant_id is None:
                raise ContractValidationError(
                    "UAD_REQ_INVALID_FORMAT",
                    "tenant context is required on the private user/device plane.",
                )
            validate_tenant_id(self.tenant_id)
        elif self.tenant_id is not None:
            raise ContractValidationError(
                "UAD_AUTH_TENANT_MISMATCH",
                "shared catalog plane must not carry tenant context.",
            )

    @classmethod
    def from_headers(
        cls,
        headers: Mapping[str, str],
        *,
        plane: Plane,
        tenant_id: str | None = None,
    ) -> "RequestContext":
        """Build a context from request headers, validating required values."""
        request_id = _header(headers, HEADER_REQUEST_ID)
        if not request_id:
            raise ContractValidationError(
                "UAD_REQ_REQUEST_ID_REQUIRED", "Missing X-Request-Id header."
            )
        correlation_id = _header(headers, HEADER_CORRELATION_ID)
        traceparent = _header(headers, HEADER_TRACEPARENT)
        return cls(
            request_id=request_id,
            plane=plane,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            traceparent=traceparent,
        )

    def response_headers(self) -> dict[str, str]:
        """Headers echoed on the response (and mirrored in error envelopes)."""
        headers = {HEADER_REQUEST_ID: self.request_id}
        if self.correlation_id is not None:
            headers[HEADER_CORRELATION_ID] = self.correlation_id
        return headers
