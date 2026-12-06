"""UAD agent health reporting (E03-WP15, issue #342)."""

from .agent_health_reporting import (
    COLLECTOR_FIELDS,
    CONTRACT_VERSION,
    CONTRACT_VERSION_STR,
    DEGRADED_REASONS,
    ERROR_TAXONOMY,
    MODES,
    OUTCOMES,
    REPORT_FIELDS,
    HealthReportError,
    build_health_report,
    export_status,
    sentinels_found,
)

__all__ = [
    "COLLECTOR_FIELDS",
    "CONTRACT_VERSION",
    "CONTRACT_VERSION_STR",
    "DEGRADED_REASONS",
    "ERROR_TAXONOMY",
    "MODES",
    "OUTCOMES",
    "REPORT_FIELDS",
    "HealthReportError",
    "build_health_report",
    "export_status",
    "sentinels_found",
]
