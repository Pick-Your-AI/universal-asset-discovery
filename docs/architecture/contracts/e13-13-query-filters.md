# API Query Filters (`UAD-E13-WP13-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/api/query/filters/`](../../../../services/api/query/filters/).

## 1. Purpose

Define an allowlisted, typed filter grammar by resource so query filters are
validated deterministically and unknown filters fail clearly.

## 2. Grammar

| Filter | Type | Operators |
| --- | --- | --- |
| `observed_at` | `utc` | `after`, `before` |
| `ingested_at` | `utc` | `after`, `before` |
| `category` | `enum` (`hardware`, `software`, `capability`) | `eq` |
| `status` | `enum` (`active`, `stale`, `deleted`) | `eq` |
| `source` | `string` | `eq` |

Query keys use `name_operator` (e.g. `observed_at_after`) or a bare `name`
(default operator `eq`).

## 3. Rejection codes

`parse_filters()` raises `FilterError(code, message)`:

- `unknown_filter` — a filter name outside the grammar.
- `unsupported_operator` — an operator not allowed for that filter.
- `malformed_range` — a non-UTC timestamp or an inverted `after > before` range.
- `invalid_value` — a non-allowlisted enum value or an empty string value.
- `invalid_filter` — an empty/malformed key.

## 4. Composition

Valid filters compose deterministically into a sorted tuple of
`{name, operator, value}` (sorted by name, then operator), so combined UTC
bounds + category + status + source filters apply predictably and reproducibly.

## 5. Module loading

`query_filters.py` is a flat module (no `__init__.py`) loaded via `sys.path` /
`importlib` (with `sys.modules[spec.name] = module` before `exec_module`), so a
full-repo `pytest -q services/api/` never collides on a bare `filters` module
name.

## 6. Synthetic verification

The fixture [`services/api/query/filters/query-filters-fixtures.json`](../../../../services/api/query/filters/query-filters-fixtures.json)
covers combined filters, an unknown filter, an unsupported operator, malformed
ranges, and an invalid enum value, verified by
[`test_api_query_filters.py`](../../../../services/api/query/filters/test_api_query_filters.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/query/filters/ services/api/
```

## 7. Dependencies

No required blocking issue.
