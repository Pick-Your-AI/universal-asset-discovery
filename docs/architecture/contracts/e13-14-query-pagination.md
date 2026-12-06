# API Query Pagination (`UAD-E13-WP14-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/api/query/pagination/`](../../../../services/api/query/pagination/).

## 1. Purpose

Page a query with an opaque, stable cursor bound to the sort field, the
canonical filters and the tenant. Ties break deterministically on ID, and an
invalid, tampered, stale or cross-tenant cursor is rejected without leaking a
row.

## 2. Cursor and keyset position

`paginate(rows, ...)` sorts rows by `(sort_field, id)` and emits a page plus an
opaque `next_cursor`. The cursor is a signed keyset position over
`(sort_field, id)` (the E13 `pagination` contract), so:

- **Tie-break on ID:** rows sharing a sort key are ordered by ID.
- **Concurrent append:** a row appended after the last emitted row appears on
  the next page (keyset, never offset) — no skip, no duplicate.
- **Bound to sort + filters + tenant:** the cursor resource encodes the sort
  field and canonical filters; `decode_cursor` also verifies the tenant.

## 3. Rejection without row leaks

On tamper (bad signature), expiry (TTL), tenant switch, or resource change, the
decode raises `ContractValidationError` and `paginate` returns no items.

## 4. Module loading

`query_pagination.py` is a flat module (no `__init__.py`) loaded via `sys.path`
/ `importlib` (with `sys.modules[spec.name] = module` before `exec_module`), so
a full-repo `pytest -q services/api/` never collides on a bare `pagination`
module name.

## 5. Synthetic verification

The fixture [`services/api/query/pagination/query-pagination-fixtures.json`](../../../../services/api/query/pagination/query-pagination-fixtures.json)
provides the base rows; the tests cover a duplicate sort key, concurrent
append, invalid/tampered/stale cursors, and a tenant switch, verified by
[`test_api_query_pagination.py`](../../../../services/api/query/pagination/test_api_query_pagination.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/query/pagination/ services/api/
```

## 6. Dependencies

No required blocking issue; reuses the E13 `pagination` cursor contract.
