"""Chrome Management API v1 read-only report policy and catalog boundaries.

Pinned upstream: Google Chrome Management API v1
(https://developers.google.com/chrome/management,
https://developers.google.com/chrome/management/reference/rest/v1/customers.reports),
read 2026-12-07 UTC.

The project platform matrix (``project/platform-matrix.yaml``) marks ChromeOS as
``not-yet-verified`` with ``evidence: null``; this policy encodes upstream API
capabilities only and does not upgrade platform verification status.

Rules:
- only explicitly allowlisted read-only ``customers.reports`` methods are
  accepted; unsupported reports and any device-control or write action fail
  closed as ``unsupported``;
- device, app, and managed browser records are modeled separately;
- unmanaged ChromeOS and missing read-only OAuth scopes report ``unknown`` with
  zero fabricated inventory;
- unit-specific identifiers, PII, credentials, and unretained fields are
  redacted by value (recorded by key name in ``redacted_fields``) or confined
  strictly to ``user_data`` and excluded from ``hardware_catalog`` and
  ``software_catalog``.
"""

from __future__ import annotations

CHROME_MANAGEMENT_DOCS_ROOT = "https://developers.google.com/chrome/management"
CHROME_MANAGEMENT_REPORTS_REF = (
    "https://developers.google.com/chrome/management/reference/rest/v1/customers.reports"
)
API_SERVICE = "chromemanagement.googleapis.com"
API_VERSION = "v1"
DOCUMENTATION_READ_AT = "2026-12-07"

REQUIRED_READONLY_SCOPE = (
    "https://www.googleapis.com/auth/chrome.management.reports.readonly"
)
TELEMETRY_READONLY_SCOPE = (
    "https://www.googleapis.com/auth/chrome.management.telemetry.readonly"
)

PLATFORM_MATRIX_PLATFORM = "ChromeOS"
PLATFORM_MATRIX_STATUS = "not-yet-verified"

MANAGEMENT_MANAGED = "managed"
MANAGEMENT_UNMANAGED = "unmanaged"
MANAGEMENT_UNKNOWN = "unknown"
ENROLLMENT_STATES = (MANAGEMENT_MANAGED, MANAGEMENT_UNMANAGED, MANAGEMENT_UNKNOWN)

# Approved read-only Chrome Management API v1 customers.reports endpoints.
# Each entry pins the REST method, HTTP verb, response container keys, and
# the separate UAD record kind(s) populated.
APPROVED_REPORTS: dict[str, dict[str, object]] = {
    "countChromeHardwareFleetDevices": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:countChromeHardwareFleetDevices",
        "record_kinds": ("device",),
        "paginated": False,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
    "countChromeDevicesThatNeedAttention": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:countChromeDevicesThatNeedAttention",
        "record_kinds": ("device",),
        "paginated": False,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
    "countChromeDevicesReachingAutoExpirationDate": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:countChromeDevicesReachingAutoExpirationDate",
        "record_kinds": ("device",),
        "paginated": False,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
    "countInstalledApps": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:countInstalledApps",
        "record_kinds": ("app",),
        "paginated": True,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
    "findInstalledAppDevices": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:findInstalledAppDevices",
        "record_kinds": ("device", "app", "managed_browser"),
        "paginated": True,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
    "countChromeVersions": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:countChromeVersions",
        "record_kinds": ("managed_browser",),
        "paginated": True,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
    "countChromeProfileVersions": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:countChromeProfileVersions",
        "record_kinds": ("managed_browser",),
        "paginated": True,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
    "countChromeBrowsersNeedingAttention": {
        "http_method": "GET",
        "path": "/v1/{customer=customers/*}/reports:countChromeBrowsersNeedingAttention",
        "record_kinds": ("managed_browser",),
        "paginated": False,
        "required_scope": REQUIRED_READONLY_SCOPE,
    },
}

DEVICE_CONTROL_OR_WRITE_ACTIONS = frozenset(
    {
        "issueCommand",
        "remoteCommand",
        "wipe",
        "wipeDevice",
        "reboot",
        "rebootDevice",
        "lockDevice",
        "deprovisionDevice",
        "setPolicy",
        "updatePolicy",
        "batchChangeChromeOsDeviceStatus",
        "enrollDevice",
        "installApp",
        "startWorkload",
        "changeResourceCeiling",
    }
)

# Explicitly retained fields per parsed report surface.
DEVICE_FLEET_ITEM_RETAINED = frozenset({"count", "report"})
DEVICE_ATTENTION_RETAINED = frozenset(
    {
        "noRecentPolicySyncCount",
        "noRecentUserActivityCount",
        "pendingUpdate",
        "osVersionNotCompliantCount",
        "unsupportedPolicyCount",
    }
)
DEVICE_AUE_ITEM_RETAINED = frozenset({"aueMonth", "aueYear", "count", "model"})
APP_ITEM_RETAINED = frozenset(
    {
        "appId",
        "appName",
        "appType",
        "appInstallType",
        "browserDeviceCount",
        "osUserCount",
        "profileCount",
        "disabled",
        "permissionsCount",
        "riskScore",
    }
)
APP_DEVICE_ITEM_RETAINED = frozenset(
    {
        "deviceId",
        "machine",
        "orgUnitId",
        "osVersion",
        "browserVersion",
        "lastActiveDate",
    }
)
BROWSER_VERSION_ITEM_RETAINED = frozenset({"version", "count", "channel", "system"})
BROWSER_ATTENTION_RETAINED = frozenset(
    {
        "noRecentActivityCount",
        "pendingBrowserUpdateCount",
        "recentlyEnrolledCount",
    }
)
SCOPE_ENVELOPE_RETAINED = frozenset(
    {"tenant_id", "customer_id", "org_unit_id", "device_id"}
)

# Sensitive unit-identifying, PII, and credential keys that must never persist
# in parsed payloads; if seen in an export, their value is discarded and the
# key name is appended to ``redacted_fields``.
ALWAYS_REDACTED_FIELDS = frozenset(
    {
        "serialNumber",
        "macAddress",
        "ethernetMacAddress",
        "wifiMacAddress",
        "meid",
        "imei",
        "annotatedAssetId",
        "annotatedLocation",
        "annotatedUser",
        "userEmail",
        "userId",
        "profileId",
        "directoryApiId",
        "enrollmentToken",
        "telemetryDeviceId",
        "access_token",
        "refresh_token",
        "authorization",
        "api_key",
        "client_secret",
        "service_account_key",
        "private_key",
        "bearer_token",
        "password",
        "cookie",
        "oauth_token",
    }
)

USER_DATA_ONLY_LEAVES = frozenset(
    set(ALWAYS_REDACTED_FIELDS)
    | {
        "tenant_id",
        "customer_id",
        "org_unit_id",
        "device_id",
        "deviceId",
        "machine",
        "orgUnitId",
        "lastActiveDate",
        "installed_on_device_id",
    }
)

HARDWARE_CATALOG_SAFE_LEAVES = frozenset(
    {
        "hardwareCategory",
        "report",
        "model",
        "aueMonth",
        "aueYear",
        "count",
    }
)
SOFTWARE_CATALOG_SAFE_LEAVES = frozenset(
    {
        "osVersion",
        "appId",
        "appName",
        "appType",
        "appInstallType",
        "disabled",
        "permissionsCount",
        "riskScore",
        "browserDeviceCount",
        "osUserCount",
        "profileCount",
        "version",
        "browserVersion",
        "channel",
        "system",
        "profile_scoped",
        "count",
    }
)
CATALOG_SAFE_LEAVES = HARDWARE_CATALOG_SAFE_LEAVES | SOFTWARE_CATALOG_SAFE_LEAVES

RETENTION_POLICY = (
    ("device_fleet_item", DEVICE_FLEET_ITEM_RETAINED, frozenset()),
    ("device_attention", DEVICE_ATTENTION_RETAINED, DEVICE_ATTENTION_RETAINED),
    ("device_aue_item", DEVICE_AUE_ITEM_RETAINED, frozenset()),
    ("app_item", APP_ITEM_RETAINED, frozenset()),
    (
        "app_device_item",
        APP_DEVICE_ITEM_RETAINED,
        frozenset({"deviceId", "machine", "orgUnitId", "lastActiveDate"}),
    ),
    ("browser_version_item", BROWSER_VERSION_ITEM_RETAINED, frozenset()),
    ("browser_attention", BROWSER_ATTENTION_RETAINED, BROWSER_ATTENTION_RETAINED),
    ("scope_envelope", SCOPE_ENVELOPE_RETAINED, SCOPE_ENVELOPE_RETAINED),
)

MAX_ITEMS_PER_PAGE = 1000
MAX_ERROR_DESCRIPTION = 300


def classify_report(report_type: object) -> str:
    """Classify a Chrome Management report or action name.

    Returns ``approved_readonly``, ``refused_control``, or ``unsupported_report``.
    """
    if not isinstance(report_type, str) or not report_type:
        return "unsupported_report"
    if report_type in APPROVED_REPORTS:
        return "approved_readonly"
    if report_type in DEVICE_CONTROL_OR_WRITE_ACTIONS:
        return "refused_control"
    return "unsupported_report"


def catalog_admission(field_path: str) -> str:
    """Classify a field path as ``catalog_safe`` or ``user_data_only``.

    Defaults fail-closed to ``user_data_only`` for any unlisted leaf.
    """
    if not isinstance(field_path, str) or not field_path:
        raise ValueError("field_path must be a non-empty string")
    leaf = field_path.rsplit(".", 1)[-1]
    if leaf in USER_DATA_ONLY_LEAVES:
        return "user_data_only"
    if leaf in CATALOG_SAFE_LEAVES:
        return "catalog_safe"
    return "user_data_only"


def render_field_policy_table() -> str:
    """Render the retained-field policy as Markdown."""
    lines = [
        "| surface | retained fields | user_data-only fields |",
        "|---|---|---|",
    ]
    for surface, retained, user_data in RETENTION_POLICY:
        retained_text = ", ".join(f"`{name}`" for name in sorted(retained)) or "none"
        user_data_text = ", ".join(f"`{name}`" for name in sorted(user_data)) or "none"
        lines.append(f"| {surface} | {retained_text} | {user_data_text} |")
    return "\n".join(lines)
