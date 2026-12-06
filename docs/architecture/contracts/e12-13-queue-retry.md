# E12-13: Ingest Queue Retry — Retryable vs Permanent Failure Classification & Bounded Backoff

Contract for `UAD-E12-WP13-T01` ([#905](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/905)). Defines how the ingest queue classifies delivery failures, retries transient errors under a capped exponential backoff with bounded jitter, and dead-letters permanent failures or exhausted budgets with full metadata — with zero silent drops. Implementation: `services/ingest/queue/retry/ingest_retry.py` (Python 3.12+ standard library only). Test suite: `services/ingest/queue/retry/test_ingest_queue_retry.py`.

## 1. Failure classification

| Kind | Examples | Disposition |
| --- | --- | --- |
| **Retryable (transient)** | `temporary_unavailable`, `timeout`, `connection_error`, `lease_lost`, `store_unavailable`, `queue_unavailable`, `too_many_requests`; `TimeoutError` / `ConnectionError` / `OSError` | retry with bounded backoff |
| **Permanent** | validation (`validation_error`, `invalid_envelope`, `missing_provenance`, `unsupported_schema_version`, `unknown_extension`), policy (`passive_phase1_violation`, `permission_denied`, `unsupported_source`, `out_of_allowlist_source`, `secret_present`, `non_read_only_operation`, `policy_violation`), digest/provenance conflicts (`digest_mismatch`, `provenance_conflict`, `delivery_rejected`); any other exception type | dead-letter immediately, no retry |

Unknown failure codes default to **retryable**: a message is never dropped by misclassification — the retry budget still bounds the damage and exhaustion is observable.

## 2. Bounded backoff with jitter

`backoff_seconds(attempt_number, policy)`:

- `raw = min(max_backoff_seconds, base_seconds * 2^(attempt_number - 1))` — capped exponential growth.
- Jitter is uniform in `[raw * (1 - jitter_fraction), raw * (1 + jitter_fraction)]`, clamped to `[0, max_backoff_seconds]` — **jitter is bounded** and the delay is never negative.
- Defaults: `max_attempts = 5`, `base_seconds = 1.0`, `max_backoff_seconds = 60.0`, `jitter_fraction = 0.25`.
- Invalid policy configurations (`max_attempts < 1`, non-positive base, cap below base, jitter outside `[0, 1]`) raise `RetryPolicyError`.
- Every scheduled retry delay is strictly positive — **no busy loop**. `run_delivery` never sleeps (delays are returned to the caller, which owns the timer) and carries a simulated-attempt guard that makes an infinite loop impossible even with a misbehaving delivery function.

## 3. Decision model

`decide(message, failure, *, policy, clock, random_fn)`:

| State | Action |
| --- | --- |
| last attempt succeeded (`failure is None`) | `deliver` |
| permanent failure | `dead_letter` (`permanent_failure`) |
| retryable, `attempts < max_attempts` | `retry` with bounded, jittered delay for attempt `attempts + 1` |
| retryable, `attempts >= max_attempts` | `dead_letter` (`budget_exhausted`) |

The **clock and random function are injectable** — tests are fully deterministic (fake clock, fixed midpoint or boundary jitter).

## 4. Dead letters preserve identity and error metadata

Every `DeadLetter` carries: `message_id`, `tenant_id`, `device_id`, `source_id`, `source_record_id`, `reason` (`permanent_failure` | `budget_exhausted`), `last_error` (code, detail, kind), `attempts_used`, `dead_lettered_at` (from the injected clock). Exhaustion is therefore **observable** with everything needed for remediation.

## 5. Zero silent drops and no extra normalized rows

- Every delivery ends in exactly one of `deliver`, `retry` (bounded delay) or `dead_letter` — there is no discard path; the failure matrix test proves it.
- Retries reuse the **same message identity** (message id, tenant, device, source, record never change across attempts), so the upstream idempotency binding deduplicates them: the contract test drives three attempts (two transients, one success) through a counting sink and asserts exactly **one** normalized row.

## 6. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q services/ingest/queue/retry/
```

Runs the full retry suite offline with a deterministic fake clock: no network, no database, no sleeps.
