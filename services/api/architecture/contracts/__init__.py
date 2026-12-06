"""E13-01 REST API baseline contracts.

Shared models and validators for error envelopes, request context, opaque
cursor pagination and the private/shared plane boundaries. The package is
stdlib-only and performs no I/O.
"""

from .api_errors import (
    CATEGORY_ALLOWED_STATUSES,
    ERROR_CATALOG,
    PROBLEM_MEDIA_TYPE,
    ContractValidationError,
    ErrorCategory,
    ErrorSpec,
    ProblemDocument,
    build_error_envelope,
    build_problem_document,
    normalize_error_envelope,
    validate_error_envelope,
    validate_problem_document,
    validate_request_id,
)
from .boundaries import (
    ROUTE_RULES,
    AccessDecision,
    PrincipalKind,
    RouteAccess,
    RouteMatch,
    RouteRule,
    authorize,
    match_route,
    plane_for,
)
from .pagination import (
    DEFAULT_CURSOR_TTL_SECONDS,
    CursorPosition,
    Page,
    decode_cursor,
    encode_cursor,
)
from .request_context import (
    HEADER_CORRELATION_ID,
    HEADER_REQUEST_ID,
    HEADER_TRACEPARENT,
    Plane,
    RequestContext,
    new_request_id,
    validate_correlation_id,
    validate_tenant_id,
    validate_traceparent,
)

__all__ = [
    "CATEGORY_ALLOWED_STATUSES",
    "DEFAULT_CURSOR_TTL_SECONDS",
    "ERROR_CATALOG",
    "HEADER_CORRELATION_ID",
    "HEADER_REQUEST_ID",
    "HEADER_TRACEPARENT",
    "PROBLEM_MEDIA_TYPE",
    "ROUTE_RULES",
    "AccessDecision",
    "ContractValidationError",
    "CursorPosition",
    "ErrorCategory",
    "ErrorSpec",
    "Page",
    "Plane",
    "PrincipalKind",
    "ProblemDocument",
    "RequestContext",
    "RouteAccess",
    "RouteMatch",
    "RouteRule",
    "authorize",
    "build_error_envelope",
    "build_problem_document",
    "decode_cursor",
    "encode_cursor",
    "match_route",
    "new_request_id",
    "normalize_error_envelope",
    "plane_for",
    "validate_correlation_id",
    "validate_error_envelope",
    "validate_problem_document",
    "validate_request_id",
    "validate_tenant_id",
    "validate_traceparent",
]
