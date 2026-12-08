"""Server-rendered Dashboard BFF and accessible UI shell for Universal Asset Discovery."""

from .server import (
    BffResponse,
    BffSessionRecord,
    DashboardBffApp,
    DashboardBffHttpHandler,
    SESSION_COOKIE_NAME,
    serve_bff,
)

__all__ = [
    "BffResponse",
    "BffSessionRecord",
    "DashboardBffApp",
    "DashboardBffHttpHandler",
    "SESSION_COOKIE_NAME",
    "serve_bff",
]
