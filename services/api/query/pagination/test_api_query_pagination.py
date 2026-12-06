"""Tests for the opaque query pagination contract (#973)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
for directory in (HERE, str(ROOT)):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from services.api.architecture.contracts import api_errors, pagination  # noqa: E402
from query_pagination import paginate  # noqa: E402

FIXTURE_PATH = HERE / "query-pagination-fixtures.json"
SECRET = b"synthetic-query-pagination-cursor-key"
NOW = 1735689600


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _rows(fixture: dict) -> list[dict]:
    return [dict(row) for row in fixture["rows"]]


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["tenant_id"] == "t1"
    assert fixture["sort_field"] == "observed_at"


def test_deterministic_tie_break_on_id() -> None:
    fixture = _load_fixture()
    result = paginate(
        _rows(fixture), tenant_id="t1", sort_field="observed_at",
        filters=fixture["filters"], limit=50, now=NOW, secret=SECRET,
    )
    ids = [row["id"] for row in result["items"]]
    assert ids == ["r1", "r2", "r3", "r4", "r5"]  # r2/r3 tie broken on id


def test_concurrent_append_is_not_skipped_or_duplicated() -> None:
    fixture = _load_fixture()
    rows = _rows(fixture)

    page1 = paginate(rows, tenant_id="t1", sort_field="observed_at",
                     filters=fixture["filters"], limit=2, now=NOW, secret=SECRET)
    assert [r["id"] for r in page1["items"]] == ["r1", "r2"]

    rows.append({"id": "r6", "observed_at": 500})  # appended after page 1

    page2 = paginate(rows, tenant_id="t1", sort_field="observed_at",
                     filters=fixture["filters"], cursor=page1["next_cursor"],
                     limit=2, now=NOW, secret=SECRET)
    assert [r["id"] for r in page2["items"]] == ["r3", "r4"]

    page3 = paginate(rows, tenant_id="t1", sort_field="observed_at",
                     filters=fixture["filters"], cursor=page2["next_cursor"],
                     limit=2, now=NOW, secret=SECRET)
    assert [r["id"] for r in page3["items"]] == ["r5", "r6"]
    assert page3["next_cursor"] is None


def test_invalid_cursor_rejected_without_row_leak() -> None:
    fixture = _load_fixture()
    try:
        paginate(_rows(fixture), tenant_id="t1", sort_field="observed_at",
                 filters=fixture["filters"], cursor="not-a-cursor", now=NOW, secret=SECRET)
    except api_errors.ContractValidationError:
        pass
    else:
        raise AssertionError("invalid cursor must be rejected")


def test_tenant_switch_rejected() -> None:
    fixture = _load_fixture()
    page = paginate(_rows(fixture), tenant_id="t1", sort_field="observed_at",
                    filters=fixture["filters"], limit=2, now=NOW, secret=SECRET)
    try:
        paginate(_rows(fixture), tenant_id="t2", sort_field="observed_at",
                 filters=fixture["filters"], cursor=page["next_cursor"], now=NOW, secret=SECRET)
    except api_errors.ContractValidationError:
        pass
    else:
        raise AssertionError("cross-tenant cursor must be rejected")


def test_tampered_cursor_rejected() -> None:
    fixture = _load_fixture()
    page = paginate(_rows(fixture), tenant_id="t1", sort_field="observed_at",
                    filters=fixture["filters"], limit=2, now=NOW, secret=SECRET)
    token = page["next_cursor"]
    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    try:
        pagination.decode_cursor(tampered, SECRET, resource="query:observed_at:" +
                                 json.dumps(fixture["filters"], sort_keys=True, separators=(",", ":")),
                                 tenant_id="t1", now=NOW)
    except api_errors.ContractValidationError:
        pass
    else:
        raise AssertionError("tampered cursor must be rejected")


def test_stale_cursor_rejected() -> None:
    fixture = _load_fixture()
    page = paginate(_rows(fixture), tenant_id="t1", sort_field="observed_at",
                    filters=fixture["filters"], limit=2, now=NOW, secret=SECRET)
    try:
        paginate(_rows(fixture), tenant_id="t1", sort_field="observed_at",
                 filters=fixture["filters"], cursor=page["next_cursor"],
                 now=NOW + 3600, secret=SECRET)
    except api_errors.ContractValidationError:
        pass
    else:
        raise AssertionError("stale (expired TTL) cursor must be rejected")
