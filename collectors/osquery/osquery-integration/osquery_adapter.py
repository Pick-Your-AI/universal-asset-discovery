"""Replay recorded osquery results through the bounded read-only policy.

Stdlib only (Python 3.12+). This adapter never runs osquery, never opens a
socket and never executes SQL: it accepts synthetic or sanitized recorded
results (osqueryd result logs or an ``osqueryi --json`` snapshot taken inside an
isolated sandbox), applies :mod:`osquery_policy`, projects only allowlisted
columns and reports an explicit disposition per case.

Input contract: ``tests/fixtures/uad/fleet-osquery/osquery-integration.json``.
Unknown fields, unpinned versions, duplicate case ids, missing replay
categories and unlicensed claims fail closed with :class:`IntegrationError`.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

import osquery_policy as policy

SCHEMA_VERSION = "1.0.0"

ACCEPTED = policy.ACCEPTED
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_COLLECTED = policy.NOT_COLLECTED
UNSUPPORTED_FOR_OS = policy.UNSUPPORTED_FOR_OS
NOT_YET_VERIFIED = policy.NOT_YET_VERIFIED
REJECTED_QUERY_SHAPE = policy.REJECTED_QUERY_SHAPE
REJECTED_RESTRICTED_COLUMN = policy.REJECTED_RESTRICTED_COLUMN
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
RETRYABLE_RUNTIME_ERROR = "retryable_runtime_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        NOT_COLLECTED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        OS_PERMISSION_LIMITED,
        REJECTED_UNEXPECTED_RESULT,
        RETRYABLE_RUNTIME_ERROR,
    }
)

TAGS = frozenset(
    {
        "allowed",
        "empty",
        "table-absent",
        "permission-denied",
        "disallowed-shape",
        "disallowed-column",
        "privileged",
        "os-gate",
        "malformed",
        "restricted-column-dropped",
    }
)
REQUIRED_TAGS = frozenset(
    {"allowed", "table-absent", "permission-denied", "disallowed-shape"}
)
CASE_KINDS = frozenset({"recorded-log", "sandbox-json"})

TOP_LEVEL_FIELDS = frozenset(
    {"schema_version", "osquery", "license", "capabilities", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "kind", "os", "query", "recorded", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {"disposition", "table", "columns", "dropped_columns", "rows"}
)

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_CASE_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")


class IntegrationError(ValueError):
    """Raised when the adapter fixture or a recorded result violates its contract."""


@dataclass(frozen=True)
class CollectionResult:
    case_id: str
    disposition: str
    table: str | None
    columns: tuple[str, ...]
    rows: tuple[dict[str, Any], ...]
    dropped_columns: tuple[str, ...]
    detail: str | None


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the replay fixture from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise IntegrationError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IntegrationError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 digest of the fixture bytes as recorded in the spec."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _fail(where: str, message: str) -> None:
    raise IntegrationError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _string_list(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(where, "expected a list of strings")
    result = []
    for item in value:
        if not isinstance(item, str) or not item:
            _fail(where, "expected non-empty strings")
        result.append(item)
    if len(set(result)) != len(result):
        _fail(where, "duplicate values")
    return tuple(result)


def _check_capabilities(value: Any) -> None:
    capabilities = _mapping(value, "capabilities")
    expected = policy.capabilities()
    expected_keys = {
        "read_only",
        "statements",
        "max_rows",
        "max_limit",
        "tables",
        "deferred_tables",
    }
    if set(capabilities) != expected_keys:
        _fail("capabilities", f"expected exactly {sorted(expected_keys)}")
    for key in ("read_only", "statements", "max_rows", "max_limit"):
        if capabilities[key] != expected[key]:
            _fail(f"capabilities.{key}", f"expected {expected[key]!r}")
    tables = capabilities["tables"]
    if not isinstance(tables, list):
        _fail("capabilities.tables", "expected a list")
    by_name = {}
    table_keys = {
        "table",
        "spec_path",
        "platforms",
        "permission",
        "columns",
        "restricted",
    }
    for index, entry in enumerate(tables):
        table = _mapping(entry, f"capabilities.tables[{index}]")
        if set(table) != table_keys:
            _fail(
                f"capabilities.tables[{index}]",
                f"expected exactly {sorted(table_keys)}",
            )
        name = table["table"]
        if name in by_name:
            _fail(f"capabilities.tables[{index}]", f"duplicate table {name!r}")
        by_name[name] = table
    if set(by_name) != set(policy.TABLE_POLICIES):
        _fail("capabilities.tables", "must list exactly the allowlisted tables")
    for expected_table in expected["tables"]:
        name = expected_table["table"]
        recorded = by_name[name]
        for key in ("spec_path", "platforms", "permission", "columns", "restricted"):
            if recorded[key] != expected_table[key]:
                _fail(
                    f"capabilities.tables[{name}].{key}",
                    f"expected {expected_table[key]!r}",
                )
    if capabilities["deferred_tables"] != expected["deferred_tables"]:
        _fail("capabilities.deferred_tables", "must match the deferred table policy")


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate a parsed replay fixture and return it unchanged."""
    fixture = _mapping(document, "fixture")
    keys = set(fixture)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")

    osquery = _mapping(fixture["osquery"], "osquery")
    if set(osquery) != {"pin", "schema_url"}:
        _fail("osquery", "expected exactly pin and schema_url")
    if osquery["pin"] != policy.OSQUERY_PIN:
        _fail("osquery.pin", f"expected {policy.OSQUERY_PIN!r}")
    if osquery["schema_url"] != policy.OSQUERY_SCHEMA_URL:
        _fail("osquery.schema_url", f"expected {policy.OSQUERY_SCHEMA_URL!r}")

    license_entry = _mapping(fixture["license"], "license")
    if set(license_entry) != {
        "expression",
        "selected_route",
        "vendored_upstream_source",
    }:
        _fail(
            "license",
            "expected exactly expression, selected_route and vendored_upstream_source",
        )
    if license_entry["expression"] != policy.UPSTREAM_LICENSE_EXPRESSION:
        _fail("license.expression", f"expected {policy.UPSTREAM_LICENSE_EXPRESSION!r}")
    if license_entry["selected_route"] is not None:
        _fail(
            "license.selected_route",
            "no license route is selected while nothing is vendored",
        )
    if license_entry["vendored_upstream_source"] is not False:
        _fail(
            "license.vendored_upstream_source",
            "expected false: no upstream source is vendored",
        )

    _check_capabilities(fixture["capabilities"])

    cases = fixture["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected a non-empty list")
    ids = set()
    tags = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        case = _mapping(raw, where)
        case_keys = set(case)
        missing = CASE_REQUIRED_FIELDS - case_keys
        if missing:
            _fail(where, f"missing required fields: {sorted(missing)}")
        extra = case_keys - CASE_REQUIRED_FIELDS - CASE_OPTIONAL_FIELDS
        if extra:
            _fail(where, f"unknown fields: {sorted(extra)}")
        case_id = case["id"]
        if not isinstance(case_id, str) or not _CASE_ID.fullmatch(case_id):
            _fail(f"{where}.id", "expected kebab-case, starting with a letter")
        if case_id in ids:
            _fail(where, f"duplicate case id {case_id!r}")
        ids.add(case_id)
        if case["kind"] not in CASE_KINDS:
            _fail(f"{where}.kind", f"expected one of {sorted(CASE_KINDS)}")
        if case["os"] is not None and (
            not isinstance(case["os"], str) or not case["os"]
        ):
            _fail(f"{where}.os", "expected null or a non-empty string")
        if not isinstance(case["query"], str) or not case["query"].strip():
            _fail(f"{where}.query", "expected a non-empty string")
        case_tags = _string_list(case["tags"], f"{where}.tags")
        for tag in case_tags:
            if tag not in TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        tags.update(case_tags)
        expected = _mapping(case["expected"], f"{where}.expected")
        if set(expected) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if expected["disposition"] not in DISPOSITIONS:
            _fail(f"{where}.expected.disposition", "unsupported disposition")
        if expected["table"] is not None and not isinstance(expected["table"], str):
            _fail(f"{where}.expected.table", "expected null or a string")
        _string_list(expected["columns"], f"{where}.expected.columns")
        _string_list(expected["dropped_columns"], f"{where}.expected.dropped_columns")
        if not isinstance(expected["rows"], list) or not all(
            isinstance(row, dict) for row in expected["rows"]
        ):
            _fail(f"{where}.expected.rows", "expected a list of objects")
    uncovered = REQUIRED_TAGS - tags
    if uncovered:
        _fail("cases", f"missing required replay categories: {sorted(uncovered)}")
    return fixture


def _sanitize(message: str) -> str:
    return " ".join(str(message).split())[:500]


def classify_osquery_error(message: str) -> str:
    """Map a recorded osquery error message to a fail-closed disposition.

    The exact runtime strings are not verified in this environment; the raw
    message is preserved in the result detail.
    """
    text = message.lower()
    if "no such table" in text:
        return UNSUPPORTED_FOR_OS
    if any(
        marker in text
        for marker in (
            "permission denied",
            "operation not permitted",
            "not authorized",
            "full disk access",
            "tcc",
        )
    ):
        return OS_PERMISSION_LIMITED
    if any(marker in text for marker in ("timeout", "timed out", "deadline exceeded")):
        return RETRYABLE_RUNTIME_ERROR
    return REJECTED_UNEXPECTED_RESULT


def _payload_error(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    status = payload.get("status")
    if isinstance(status, int) and not isinstance(status, bool) and status != 0:
        message = (
            payload.get("message") or payload.get("error") or f"osquery status {status}"
        )
        return str(message)
    if "error" in payload and "rows" not in payload and "columns" not in payload:
        return str(payload["error"])
    return None


def _normalize_payload(payload: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if isinstance(payload, list):
        if all(isinstance(row, dict) for row in payload):
            return payload, None
        return None, "sandbox JSON must be a list of row objects"
    if isinstance(payload, dict):
        rows = payload.get("rows")
        if isinstance(rows, list):
            if all(isinstance(row, dict) for row in rows):
                return rows, None
            return None, "recorded rows must be objects"
        columns = payload.get("columns")
        if isinstance(columns, dict):
            return [columns], None
        snapshot = payload.get("snapshot")
        if isinstance(snapshot, list) and all(
            isinstance(row, dict) for row in snapshot
        ):
            return snapshot, None
    return None, "recorded payload is not a recognized osquery result shape"


def collect(case: Mapping[str, Any]) -> CollectionResult:
    """Replay one fixture case through the policy and projection."""
    case_id = str(case.get("id", ""))
    decision = policy.evaluate_query(case.get("query"), case.get("os"))
    if decision.disposition != ACCEPTED:
        return CollectionResult(
            case_id, decision.disposition, decision.table, (), (), (), decision.detail
        )

    payload = case.get("recorded")
    error = _payload_error(payload)
    if error is not None:
        return CollectionResult(
            case_id,
            classify_osquery_error(error),
            decision.table,
            (),
            (),
            (),
            _sanitize(error),
        )

    rows, malformed = _normalize_payload(payload)
    if rows is None:
        return CollectionResult(
            case_id,
            REJECTED_UNEXPECTED_RESULT,
            decision.table,
            (),
            (),
            (),
            malformed,
        )
    if not rows:
        return CollectionResult(
            case_id,
            ACCEPTED_EMPTY,
            decision.table,
            decision.columns,
            (),
            (),
            "empty result set",
        )

    table_policy = policy.TABLE_POLICIES[decision.table]
    selected = set(decision.columns)
    dropped = set()
    reasons = set()
    projected = []
    for row in rows:
        output = {}
        for column in decision.columns:
            if column in row:
                output[column] = row[column]
            else:
                output[column] = None
                reasons.add(f"missing_column:{column}")
        for column in set(row) - selected:
            if column not in table_policy.columns:
                dropped.add(column)
        projected.append(output)
    if len(projected) > policy.MAX_ROWS:
        projected = projected[: policy.MAX_ROWS]
        reasons.add("row_limit")
    reasons.update(f"dropped_column:{column}" for column in dropped)
    disposition = ACCEPTED_PARTIAL if reasons else ACCEPTED
    return CollectionResult(
        case_id,
        disposition,
        decision.table,
        decision.columns,
        tuple(projected),
        tuple(sorted(dropped)),
        "; ".join(sorted(reasons)) or None,
    )


def replay(fixture: Mapping[str, Any]) -> tuple[CollectionResult, ...]:
    """Replay every case in a validated fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def build_observation(
    result: CollectionResult,
    row_index: int,
    *,
    source_id: str,
    device_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
) -> dict[str, Any]:
    """Wrap one collected row in the repository's observation envelope v1."""
    if result.disposition not in {ACCEPTED, ACCEPTED_PARTIAL}:
        raise IntegrationError(f"case {result.case_id}: no collected rows to observe")
    if not 0 <= row_index < len(result.rows):
        raise IntegrationError(
            f"case {result.case_id}: row index {row_index} is out of range"
        )
    for name, value in (
        ("source_id", source_id),
        ("device_id", device_id),
        ("observation_id", observation_id),
    ):
        if not isinstance(value, str) or not _UUID.fullmatch(value):
            raise IntegrationError(f"{name} must be a lowercase UUID")
    for name, value in (
        ("observed_at", observed_at),
        ("ingested_at", ingested_at),
        ("collector_version", collector_version),
    ):
        if not isinstance(value, str) or not value:
            raise IntegrationError(f"{name} must be a non-empty string")
    row = result.rows[row_index]
    digest = hashlib.sha256(
        json.dumps(row, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    quality_state = "partial" if result.disposition == ACCEPTED_PARTIAL else "observed"
    quality_reasons = (
        [result.detail] if result.detail and quality_state == "partial" else []
    )
    return {
        "source_id": source_id,
        "source_record_id": f"osquery:{result.table}:{digest}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "schema_version": "1.0.0",
        "collector_version": collector_version,
        "raw_value": {"table": result.table, "row": dict(row)},
        "normalized_value": {"table": result.table, "fields": dict(row)},
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": quality_state, "reasons": quality_reasons},
    }


def render_capability_table() -> str:
    """Render the allowlisted table policy as Markdown."""
    lines = [
        "| table | spec path (5.14.1) | platforms | permission | allowed columns | restricted columns |",
        "|---|---|---|---|---|---|",
    ]
    for table_policy in policy.TABLE_POLICIES.values():
        lines.append(
            "| `{table}` | `{spec}` | {platforms} | {permission} | {columns} | {restricted} |".format(
                table=table_policy.table,
                spec=table_policy.spec_path,
                platforms=", ".join(sorted(table_policy.platforms)),
                permission=table_policy.permission,
                columns=", ".join(
                    f"`{column}`" for column in sorted(table_policy.columns)
                ),
                restricted=", ".join(
                    f"`{column}`" for column in sorted(table_policy.restricted)
                )
                or "none",
            )
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay cases as Markdown."""
    lines = [
        "| case | kind | OS | query | expected |",
        "|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        query = str(case["query"]).replace("|", "\\|")
        lines.append(
            f"| `{case['id']}` | {case['kind']} | {case['os'] or 'any'} | `{query}` | "
            f"{case['expected']['disposition']} |"
        )
    return "\n".join(lines)
