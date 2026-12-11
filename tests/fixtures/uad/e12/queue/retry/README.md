# E12-13 Synthetic Ingest Queue Retry Fixtures (`UAD-E12-WP13-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for [UAD-E12-WP13-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP13-T01-ST01.md) (#927), enforcing the contract in `docs/architecture/contracts/e12-13-queue-retry.md` against `services/ingest/queue/retry/ingest_retry.py`.

## Files

- `cases.json`: Canonical synthetic cases covering failure classification (retryable codes, permanent codes, unknown-code fail-safe default, exception mapping), capped exponential backoff with bounded jitter, deterministic fake-clock `decide()` transitions, and end-to-end `run_delivery()` scenarios (immediate delivery, transient recovery with single normalized row, budget exhaustion to dead letter, permanent failure fail-fast, mixed transient-then-permanent, and unknown-code exhaustion).
- `negative-controls.json`: Synthetic negative controls verifying invalid `RetryPolicy` rejection, busy-loop / `max_simulated_attempts` guard enforcement, zero silent drops on permanent or exhausted failures, zero retries on permanent errors, strictly positive delays under positive-floor policies, and message identity immutability across attempts.

All identifiers, timestamps, error details, and payloads are strictly synthetic (`"synthetic": true`).
