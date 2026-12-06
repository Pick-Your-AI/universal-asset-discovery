"""Validate the Fleet/osquery architecture assessment and classify API responses.

Stdlib only (Python 3.12). This module performs no network or query I/O:
``observer_request_allowed`` is the local guard a collector must pass before
any Fleet REST request, and ``classify_http_status`` maps a response code to
the fail-closed disposition documented in the assessment.

Input contract (``tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json``)::

    {
      "schema_version": "1.0.0",
      "pins": {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"},
      "capability_rows": [<capability row>, ...],
      "inventory_fields": [<inventory field>, ...],
      "error_dispositions": [
        {"http_status": 401, "disposition": "rejected_auth", "behavior": "..."},
        ...
      ]
    }

A capability row records one surface (a Fleet REST operation or an osquery
table) with its edition, pinned version, operating systems, management
profile, permission, support status, disposition and evidence. An inventory
field records a proposed observation field with its source fields and
permissions, its optional catalog target, and a documented or restricted
status. Unknown keys, duplicate ids, unpinned versions, unsupported vocabulary
values and claims without evidence fail closed with
:class:`AssessmentError`.

Expected output: :func:`summarize` returns JSON-serializable counts and
:func:`render_table` renders the reviewed Markdown table. The assessment
document embeds both outputs, and the test suite asserts they still match
this fixture.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

__all__ = [
    "Assessment",
    "AssessmentError",
    "CapabilityRow",
    "ErrorDisposition",
    "Evidence",
    "InventoryField",
    "InventorySource",
    "ObserverBoundaryError",
    "assert_observer_request",
    "classify_http_status",
    "load_assessment",
    "observer_request_allowed",
    "render_inventory_table",
    "render_table",
    "summarize",
    "validate_document",
]

SCHEMA_VERSION = "1.0.0"
PINS = {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}

FLEET_API_PREFIX = "/api/v1/fleet/"
READ_ONLY_METHOD = "GET"

SOURCES = ("fleet", "osquery")
SURFACES = {"fleet": frozenset({"rest-api"}), "osquery": frozenset({"osquery-table"})}
EDITIONS = frozenset({"free", "premium", "n/a"})
OPERATING_SYSTEMS = frozenset(
    {
        "any",
        "linux",
        "macos",
        "windows",
        "freebsd",
        "ios",
        "ipados",
        "android",
        "fleet-server",
    }
)
MANAGEMENT_PROFILES = frozenset(
    {
        "observer-api-token",
        "fleet-enrolled-agent",
        "osquery-agent",
        "osquery-local-shell",
        "none",
    }
)
OSQUERY_PROFILES = frozenset(
    {"fleet-enrolled-agent", "osquery-agent", "osquery-local-shell"}
)
PERMISSIONS = frozenset({"observer", "unprivileged", "root", "system", "mdm", "none"})
SUPPORT_STATUSES = frozenset(
    {
        "supported",
        "supported-with-gates",
        "not-yet-verified",
        "unknown",
        "unsupported",
        "prohibited",
    }
)
DISPOSITIONS = frozenset(
    {
        "accepted",
        "accepted_empty",
        "accepted_partial",
        "rejected_auth",
        "rejected_permission",
        "rejected_edition_gated",
        "rejected_invalid_request",
        "rejected_unexpected_status",
        "unknown_target",
        "retryable_rate_limited",
        "retryable_upstream_error",
        "unsupported_for_os",
        "os_permission_limited",
        "prohibited_write",
        "not-yet-verified",
    }
)
GATES = frozenset(
    {
        "edition:premium",
        "os:linux",
        "os:macos",
        "os:windows",
        "permission:root",
        "permission:system",
        "permission:mdm",
        "experimental",
        "mdm-required",
    }
)
EVIDENCE_KINDS = frozenset(
    {"upstream-doc", "upstream-source", "project-matrix", "project-doc", "runtime"}
)
UPSTREAM_EVIDENCE = frozenset({"upstream-doc", "upstream-source"})

HTTP_DISPOSITIONS = {
    200: "accepted",
    400: "rejected_invalid_request",
    401: "rejected_auth",
    402: "rejected_edition_gated",
    403: "rejected_permission",
    404: "unknown_target",
    422: "rejected_invalid_request",
    429: "retryable_rate_limited",
}
UNEXPECTED_STATUS_DISPOSITION = "rejected_unexpected_status"
RETRYABLE_UPSTREAM_DISPOSITION = "retryable_upstream_error"

ROW_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "source",
        "surface",
        "operation",
        "edition",
        "pinned_version",
        "os",
        "management_profile",
        "permission",
        "support_status",
        "disposition",
        "evidence",
    }
)
ROW_OPTIONAL_FIELDS = frozenset({"spec_path", "gates", "notes"})
TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "pins",
        "capability_rows",
        "inventory_fields",
        "error_dispositions",
    }
)
ERROR_FIELDS = frozenset({"http_status", "disposition", "behavior"})
CATALOG_TARGETS = frozenset({"hardware_catalog", "software_catalog"})
FIELD_STATUSES = frozenset({"documented", "restricted"})
INVENTORY_REQUIRED_FIELDS = frozenset({"id", "catalog_target", "sources", "status"})
INVENTORY_OPTIONAL_FIELDS = frozenset({"notes"})
FIELD_SOURCE_FIELDS = frozenset({"surface", "field", "permission"})

ID_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
TABLE_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
SPEC_PATH_PATTERN = re.compile(r"^specs/[a-z0-9_/]+\.table$")
REQUEST_PATTERN = re.compile(r"^(?P<method>[A-Z]+) (?P<path>/api/v1/fleet/\S+)$")
TABLE_COLUMNS = (
    "id",
    "surface",
    "operation",
    "edition",
    "pin",
    "OS",
    "management profile",
    "permission",
    "support status",
    "disposition",
    "evidence",
)
INVENTORY_TABLE_COLUMNS = ("field", "sources", "catalog target", "status")


class AssessmentError(ValueError):
    """Raised when the assessment document violates its contract."""


class ObserverBoundaryError(AssessmentError):
    """Raised when a request would leave the Observer read-only boundary."""


@dataclass(frozen=True)
class Evidence:
    kind: str
    ref: str
    url: str | None = None


@dataclass(frozen=True)
class CapabilityRow:
    id: str
    source: str
    surface: str
    operation: str
    edition: tuple[str, ...]
    pinned_version: str
    os: tuple[str, ...]
    management_profile: str
    permission: str
    support_status: str
    disposition: str
    evidence: tuple[Evidence, ...]
    spec_path: str | None = None
    gates: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ErrorDisposition:
    http_status: int
    disposition: str
    behavior: str


@dataclass(frozen=True)
class InventorySource:
    surface: str
    field: str
    permission: str


@dataclass(frozen=True)
class InventoryField:
    id: str
    catalog_target: str | None
    sources: tuple[InventorySource, ...]
    status: str
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Assessment:
    schema_version: str
    pins: dict[str, str]
    rows: tuple[CapabilityRow, ...]
    inventory_fields: tuple[InventoryField, ...]
    error_dispositions: tuple[ErrorDisposition, ...]


def _fail(where: str, message: str) -> None:
    raise AssessmentError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(where, "expected a non-empty string")
    return value


def _choice(value: Any, where: str, allowed: frozenset[str] | tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in allowed:
        _fail(where, f"unsupported value {value!r}; expected one of {sorted(allowed)}")
    return value


def _string_list(value: Any, where: str, allowed: frozenset[str]) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        _fail(where, "expected a non-empty list")
    result = []
    for item in value:
        if not isinstance(item, str) or item not in allowed:
            _fail(
                where, f"unsupported value {item!r}; expected one of {sorted(allowed)}"
            )
        result.append(item)
    if len(set(result)) != len(result):
        _fail(where, "duplicate values")
    return tuple(result)


def classify_http_status(status: int) -> str:
    """Map an HTTP status to its disposition; unknown codes fail closed."""
    if (
        isinstance(status, bool)
        or not isinstance(status, int)
        or not 100 <= status <= 599
    ):
        raise AssessmentError(
            f"http_status must be an integer in 100..599, got {status!r}"
        )
    if 500 <= status <= 599:
        return RETRYABLE_UPSTREAM_DISPOSITION
    return HTTP_DISPOSITIONS.get(status, UNEXPECTED_STATUS_DISPOSITION)


def observer_request_allowed(method: str, path: str) -> bool:
    """Return True only for GET requests inside the Fleet REST API prefix."""
    if not isinstance(method, str) or not isinstance(path, str):
        return False
    if method.upper() != READ_ONLY_METHOD:
        return False
    if not path.startswith(FLEET_API_PREFIX):
        return False
    path_only = path.split("?", 1)[0]
    if "://" in path_only or any(char.isspace() for char in path):
        return False
    for segment in path_only.split("/"):
        if segment in {".", ".."}:
            return False
    return True


def assert_observer_request(method: str, path: str) -> None:
    """Raise :class:`ObserverBoundaryError` unless the request is read-only."""
    if not observer_request_allowed(method, path):
        raise ObserverBoundaryError(
            f"request {method!r} {path!r} is outside the Observer boundary: "
            f"only GET {FLEET_API_PREFIX}* is permitted"
        )


def _validate_evidence(value: Any, where: str) -> tuple[Evidence, ...]:
    if not isinstance(value, list) or not value:
        _fail(where, "expected a non-empty list of evidence entries")
    result = []
    for index, item in enumerate(value):
        entry_where = f"{where}[{index}]"
        entry = _mapping(item, entry_where)
        keys = set(entry)
        missing = {"kind", "ref"} - keys
        if missing:
            _fail(entry_where, f"missing required fields: {sorted(missing)}")
        extra = keys - {"kind", "ref", "url"}
        if extra:
            _fail(entry_where, f"unknown fields: {sorted(extra)}")
        kind = _choice(entry["kind"], f"{entry_where}.kind", EVIDENCE_KINDS)
        ref = _text(entry["ref"], f"{entry_where}.ref")
        if "|" in ref or "\n" in ref:
            _fail(f"{entry_where}.ref", "must not contain '|' or a newline")
        url = entry.get("url")
        if url is not None:
            url = _text(url, f"{entry_where}.url")
            if not url.startswith("https://"):
                _fail(f"{entry_where}.url", "expected an https:// URL")
        result.append(Evidence(kind=kind, ref=ref, url=url))
    return tuple(result)


def _validate_row(index: int, raw: Any) -> CapabilityRow:
    where = f"capability_rows[{index}]"
    row = _mapping(raw, where)
    keys = set(row)
    missing = ROW_REQUIRED_FIELDS - keys
    if missing:
        _fail(where, f"missing required fields: {sorted(missing)}")
    extra = keys - ROW_REQUIRED_FIELDS - ROW_OPTIONAL_FIELDS
    if extra:
        _fail(where, f"unknown fields: {sorted(extra)}")

    row_id = row["id"]
    if not isinstance(row_id, str) or not ID_PATTERN.fullmatch(row_id):
        _fail(f"{where}.id", "expected kebab-case, starting with a letter")
    where = f"{where} ({row_id})"

    source = _choice(row["source"], f"{where}.source", SOURCES)
    surface = _choice(row["surface"], f"{where}.surface", SURFACES[source])

    edition = _string_list(row["edition"], f"{where}.edition", EDITIONS)
    if source == "osquery" and edition != ("n/a",):
        _fail(f"{where}.edition", "osquery rows must use ['n/a']")
    if source == "fleet" and "n/a" in edition and row["support_status"] != "prohibited":
        _fail(f"{where}.edition", "Fleet rows may use ['n/a'] only when prohibited")

    pinned_version = row["pinned_version"]
    if pinned_version != PINS[source]:
        _fail(
            f"{where}.pinned_version",
            f"expected the pinned {source} version {PINS[source]!r}",
        )

    os_list = _string_list(row["os"], f"{where}.os", OPERATING_SYSTEMS)
    if "any" in os_list and len(os_list) != 1:
        _fail(f"{where}.os", "'any' must be the only operating system")
    if source == "osquery" and "any" in os_list:
        _fail(f"{where}.os", "osquery table rows must name concrete operating systems")

    profile = _choice(
        row["management_profile"], f"{where}.management_profile", MANAGEMENT_PROFILES
    )
    permission = _choice(row["permission"], f"{where}.permission", PERMISSIONS)
    support_status = _choice(
        row["support_status"], f"{where}.support_status", SUPPORT_STATUSES
    )
    disposition = _choice(row["disposition"], f"{where}.disposition", DISPOSITIONS)

    operation = _text(row["operation"], f"{where}.operation")
    spec_path = row.get("spec_path")
    if surface == "osquery-table":
        if not TABLE_PATTERN.fullmatch(operation):
            _fail(f"{where}.operation", "expected a table name")
        if not isinstance(spec_path, str) or not SPEC_PATH_PATTERN.fullmatch(spec_path):
            _fail(f"{where}.spec_path", "expected a pinned specs/<path>.table path")
        if profile not in OSQUERY_PROFILES:
            _fail(
                f"{where}.management_profile",
                f"expected one of {sorted(OSQUERY_PROFILES)}",
            )
        if permission not in {"unprivileged", "root", "system"}:
            _fail(
                f"{where}.permission",
                "osquery rows must use unprivileged, root or system",
            )
    else:
        if spec_path is not None:
            _fail(f"{where}.spec_path", "only osquery table rows carry a spec_path")
        match = REQUEST_PATTERN.fullmatch(operation)
        if match is None:
            _fail(f"{where}.operation", "expected '<METHOD> /api/v1/fleet/<path>'")
        method, path = match.group("method"), match.group("path")
        if permission not in {"observer", "none"}:
            _fail(f"{where}.permission", "Fleet REST rows must use observer or none")
        if method == READ_ONLY_METHOD:
            if profile != "observer-api-token":
                _fail(
                    f"{where}.management_profile",
                    "read rows must use observer-api-token",
                )
            if permission == "observer" and not observer_request_allowed(method, path):
                _fail(f"{where}", "observer rows must stay on GET /api/v1/fleet/")
        else:
            if profile != "none":
                _fail(
                    f"{where}.management_profile",
                    "prohibited rows must use the none profile",
                )
            if (support_status, disposition, permission) != (
                "prohibited",
                "prohibited_write",
                "none",
            ):
                _fail(
                    f"{where}",
                    "non-GET Fleet operations must be support_status=prohibited, "
                    "disposition=prohibited_write, permission=none",
                )
        if method == READ_ONLY_METHOD and support_status == "prohibited":
            _fail(
                f"{where}.support_status", "prohibited rows must be non-GET operations"
            )

    if disposition.startswith("accepted") and permission == "none":
        _fail(f"{where}.permission", "accepted rows cannot use permission none")

    evidence = _validate_evidence(row["evidence"], f"{where}.evidence")
    if support_status in {"supported", "supported-with-gates"} and not any(
        entry.kind in UPSTREAM_EVIDENCE or entry.kind == "runtime" for entry in evidence
    ):
        _fail(
            f"{where}.evidence", "supported rows require upstream or runtime evidence"
        )
    if (
        support_status in {"not-yet-verified", "unknown"}
        and disposition != "not-yet-verified"
    ):
        _fail(
            f"{where}.disposition",
            "unverified rows must stay at disposition not-yet-verified",
        )
    if support_status == "prohibited" and disposition != "prohibited_write":
        _fail(f"{where}.disposition", "prohibited rows must use prohibited_write")

    gates_raw = row.get("gates", [])
    if not isinstance(gates_raw, list):
        _fail(f"{where}.gates", "expected a list")
    gates = _string_list(gates_raw, f"{where}.gates", GATES) if gates_raw else ()
    if "edition:premium" in gates and ("premium" not in edition or "free" in edition):
        _fail(f"{where}.gates", "edition:premium requires a Premium-only edition")
    for gate in gates:
        if gate.startswith("os:") and gate[3:] not in os_list and "any" not in os_list:
            _fail(f"{where}.gates", f"{gate} is not listed in os")

    notes_raw = row.get("notes", [])
    notes = _notes(notes_raw, f"{where}.notes")

    return CapabilityRow(
        id=row_id,
        source=source,
        surface=surface,
        operation=operation,
        edition=edition,
        pinned_version=pinned_version,
        os=os_list,
        management_profile=profile,
        permission=permission,
        support_status=support_status,
        disposition=disposition,
        evidence=evidence,
        spec_path=spec_path,
        gates=gates,
        notes=tuple(notes),
    )


def _notes(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(where, "expected a list of strings")
    return tuple(_text(note, where) for note in value)


def _validate_inventory_field(
    index: int, raw: Any, rows: tuple[CapabilityRow, ...]
) -> InventoryField:
    where = f"inventory_fields[{index}]"
    entry = _mapping(raw, where)
    keys = set(entry)
    missing = INVENTORY_REQUIRED_FIELDS - keys
    if missing:
        _fail(where, f"missing required fields: {sorted(missing)}")
    extra = keys - INVENTORY_REQUIRED_FIELDS - INVENTORY_OPTIONAL_FIELDS
    if extra:
        _fail(where, f"unknown fields: {sorted(extra)}")

    field_id = entry["id"]
    if not isinstance(field_id, str) or not ID_PATTERN.fullmatch(field_id):
        _fail(f"{where}.id", "expected kebab-case, starting with a letter")
    where = f"{where} ({field_id})"

    catalog_target = entry["catalog_target"]
    if catalog_target is not None:
        catalog_target = _choice(
            catalog_target, f"{where}.catalog_target", CATALOG_TARGETS
        )
    status = _choice(entry["status"], f"{where}.status", FIELD_STATUSES)
    if status == "restricted" and catalog_target is not None:
        _fail(
            f"{where}.catalog_target", "restricted fields never resolve into a catalog"
        )

    sources_raw = entry["sources"]
    if not isinstance(sources_raw, list) or not sources_raw:
        _fail(f"{where}.sources", "expected a non-empty list")
    seen = set()
    sources = []
    for source_index, item in enumerate(sources_raw):
        source_where = f"{where}.sources[{source_index}]"
        source = _mapping(item, source_where)
        source_keys = set(source)
        missing = FIELD_SOURCE_FIELDS - source_keys
        if missing:
            _fail(source_where, f"missing required fields: {sorted(missing)}")
        extra = source_keys - FIELD_SOURCE_FIELDS
        if extra:
            _fail(source_where, f"unknown fields: {sorted(extra)}")
        surface = _choice(source["surface"], f"{source_where}.surface", SOURCES)
        name = _text(source["field"], f"{source_where}.field")
        if "|" in name or "\n" in name:
            _fail(f"{source_where}.field", "must not contain '|' or a newline")
        permission = _choice(
            source["permission"], f"{source_where}.permission", PERMISSIONS
        )
        if surface == "fleet":
            if permission != "observer":
                _fail(
                    f"{source_where}.permission",
                    "Fleet inventory reads require the observer permission",
                )
        else:
            if permission not in {"unprivileged", "root", "system"}:
                _fail(
                    f"{source_where}.permission",
                    "osquery reads use unprivileged, root or system",
                )
            table = name.split(".", 1)[0]
            if not any(row.operation == table and row.spec_path for row in rows):
                _fail(
                    f"{source_where}.field",
                    f"osquery field {name!r} is not backed by an assessed table row for {table!r}",
                )
        if (surface, name) in seen:
            _fail(source_where, f"duplicate source {surface}:{name}")
        seen.add((surface, name))
        sources.append(
            InventorySource(surface=surface, field=name, permission=permission)
        )

    return InventoryField(
        id=field_id,
        catalog_target=catalog_target,
        sources=tuple(sources),
        status=status,
        notes=_notes(entry.get("notes", []), f"{where}.notes"),
    )


def _validate_error_dispositions(value: Any) -> tuple[ErrorDisposition, ...]:
    if not isinstance(value, list) or not value:
        _fail("error_dispositions", "expected a non-empty list")
    result = []
    seen = set()
    for index, item in enumerate(value):
        where = f"error_dispositions[{index}]"
        entry = _mapping(item, where)
        keys = set(entry)
        missing = ERROR_FIELDS - keys
        if missing:
            _fail(where, f"missing required fields: {sorted(missing)}")
        extra = keys - ERROR_FIELDS
        if extra:
            _fail(where, f"unknown fields: {sorted(extra)}")
        status = entry["http_status"]
        expected = classify_http_status(status)
        if status in seen:
            _fail(where, f"duplicate http_status {status}")
        seen.add(status)
        disposition = entry["disposition"]
        if disposition != expected:
            _fail(
                where,
                f"disposition {disposition!r} does not match classifier {expected!r}",
            )
        behavior = _text(entry["behavior"], f"{where}.behavior")
        result.append(
            ErrorDisposition(
                http_status=status, disposition=disposition, behavior=behavior
            )
        )
    return tuple(sorted(result, key=lambda entry: entry.http_status))


def validate_document(document: Any) -> Assessment:
    """Validate a parsed assessment document and return its typed form."""
    doc = _mapping(document, "document")
    keys = set(doc)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("document", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("document", f"unknown fields: {sorted(extra)}")
    if doc["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")

    pins = _mapping(doc["pins"], "pins")
    if set(pins) != set(PINS):
        _fail("pins", f"expected exactly {sorted(PINS)}")
    for source, pin in PINS.items():
        if pins[source] != pin:
            _fail(f"pins.{source}", f"expected the pinned version {pin!r}")

    rows_raw = doc["capability_rows"]
    if not isinstance(rows_raw, list) or not rows_raw:
        _fail("capability_rows", "expected a non-empty list")
    rows = tuple(_validate_row(index, raw) for index, raw in enumerate(rows_raw))
    ids = [row.id for row in rows]
    if len(set(ids)) != len(ids):
        _fail("capability_rows", "duplicate row ids")

    inventory_raw = doc["inventory_fields"]
    if not isinstance(inventory_raw, list) or not inventory_raw:
        _fail("inventory_fields", "expected a non-empty list")
    inventory_fields = tuple(
        _validate_inventory_field(index, raw, rows)
        for index, raw in enumerate(inventory_raw)
    )
    field_ids = [field.id for field in inventory_fields]
    if len(set(field_ids)) != len(field_ids):
        _fail("inventory_fields", "duplicate field ids")

    return Assessment(
        schema_version=SCHEMA_VERSION,
        pins=dict(pins),
        rows=rows,
        inventory_fields=inventory_fields,
        error_dispositions=_validate_error_dispositions(doc["error_dispositions"]),
    )


def load_assessment(path: str | Path) -> Assessment:
    """Read and validate an assessment fixture from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise AssessmentError(f"{source}: cannot read assessment: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AssessmentError(f"{source}: invalid JSON: {exc}") from exc
    return validate_document(document)


def summarize(assessment: Assessment) -> dict[str, Any]:
    """Return JSON-serializable counts for a validated assessment."""
    sources = Counter(row.source for row in assessment.rows)
    support = Counter(row.support_status for row in assessment.rows)
    dispositions = Counter(row.disposition for row in assessment.rows)
    editions = Counter()
    for row in assessment.rows:
        editions.update(row.edition)
    targets = Counter(
        field.catalog_target or "none" for field in assessment.inventory_fields
    )
    return {
        "rows": len(assessment.rows),
        "pins": dict(assessment.pins),
        "inventory_fields": len(assessment.inventory_fields),
        "by_source": dict(sorted(sources.items())),
        "by_support_status": dict(sorted(support.items())),
        "by_disposition": dict(sorted(dispositions.items())),
        "by_edition": dict(sorted(editions.items())),
        "by_catalog_target": dict(sorted(targets.items())),
    }


def render_table(assessment: Assessment) -> str:
    """Render the capability rows as the reviewed Markdown table."""
    lines = [
        "| " + " | ".join(TABLE_COLUMNS) + " |",
        "|" + "|".join("---" for _ in TABLE_COLUMNS) + "|",
    ]
    for row in assessment.rows:
        evidence = "<br>".join(f"{entry.kind}: {entry.ref}" for entry in row.evidence)
        values = (
            f"`{row.id}`",
            row.surface,
            f"`{row.operation}`",
            " + ".join(row.edition),
            row.pinned_version,
            ", ".join(row.os),
            row.management_profile,
            row.permission,
            row.support_status,
            row.disposition,
            evidence,
        )
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines)


def render_inventory_table(assessment: Assessment) -> str:
    """Render the proposed inventory fields as the reviewed Markdown table."""
    lines = [
        "| " + " | ".join(INVENTORY_TABLE_COLUMNS) + " |",
        "|" + "|".join("---" for _ in INVENTORY_TABLE_COLUMNS) + "|",
    ]
    for field in assessment.inventory_fields:
        sources = "<br>".join(
            f"{source.surface}: {source.field} ({source.permission})"
            for source in field.sources
        )
        values = (
            f"`{field.id}`",
            sources,
            field.catalog_target or "none",
            field.status,
        )
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines)
