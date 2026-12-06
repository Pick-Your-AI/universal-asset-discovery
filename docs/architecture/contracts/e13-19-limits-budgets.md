# API Limits and Budgets (`UAD-E13-WP19-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/api/limits/budgets/`](../../../../services/api/limits/budgets/).

## 1. Purpose

Enforce bounded request budgets by principal, tenant and operation class, so a
burst is bounded and one tenant's traffic never throttles another.

## 2. Budget model

`BudgetLimiter` keeps a token bucket per `(principal, tenant, operation_class)`:

| Operation class | Rate | Burst |
| --- | --- | --- |
| `catalog_read` | 100/s | 20 |
| `ingestion` | 10/s | 5 |

Catalog and ingestion caps are deliberately distinct.

## 3. Decision and retry guidance

`check(...)` returns `allowed`, `remaining`, `limit`, and — on denial —
`retry_after_seconds` (the time until a token is available).

## 4. Virtual clock, rollover, and untrusted headers

- The clock is injectable, so rollover (token refill) is deterministic.
- Client-supplied rate-limit headers (`x-rate-limit-*`, `x-forwarded-for`) are
  ignored and reported in `ignored_headers` — never trusted.

## 5. Module loading

`limits_budgets.py` is a flat module (no `__init__.py`) loaded via `sys.path` /
`importlib` (with `sys.modules[spec.name] = module` before `exec_module`), so a
full-repo `pytest -q services/api/` never collides on a bare `budgets` module
name.

## 6. Synthetic verification

The fixture [`services/api/limits/budgets/limits-budgets-fixtures.json`](../../../../services/api/limits/budgets/limits-budgets-fixtures.json)
records the limits and untrusted headers, verified by
[`test_api_limits_budgets.py`](../../../../services/api/limits/budgets/test_api_limits_budgets.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/limits/budgets/ services/api/
```

## 7. Dependencies

- **#913 (UAD-E13-WP02-T01)** — supplies the request context/principal model.
