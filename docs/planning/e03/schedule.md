# Collector Scheduling (`UAD-E03-WP07-T01`)

- **Issue:** [#304](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/304)
- **Implementation:** `packages/uad_collector_scheduling/`
- **Pointer directory:** `packages/agent-runtime/collector-scheduling/README.md` (zero `.py`, per preflight check 7)
- **Fixture:** `tests/fixtures/planning/e03/collector-scheduling.json` (synthetic only, zero secrets)

## 1. Purpose

Per-source bounded cadence, quiet hours, cancellation, jitter, and no-overlap locks for passive collectors. The scheduler is driven by an injectable fake clock and an injectable UTC-offset function, so DST transitions and time jumps are deterministic. Opt-out precedence is strict; consent is re-checked at run time.

## 2. Configuration

<!-- BEGIN config -->
| Field | Meaning |
| --- | --- |
| source_id | passive source (boinc, foldingathome, ...) |
| cadence_seconds | bounded cadence, clamped to [60, 86400] |
| enabled | collector enabled flag |
| opt_out | user opt-out — beats every other rule |
| consent_state | active / revoked / off |
| quiet_hours | local-time window (e.g. `22:00`–`06:00`) |
| jitter_fraction | bounded jitter fraction of the cadence |
| retry | bounded retry policy (base / max_attempts / cap) |
<!-- END config -->

## 3. Precedence and rules

<!-- BEGIN rules -->
- `opt_out_precedence` > `collector_disabled` > `consent_revoked` > `no_overlap_lock` > `quiet_hours` > `cadence_not_due` > run.
- Quiet hours are evaluated in LOCAL wall time via the injected offset; a DST shift re-evaluates correctly.
- Time jumps: forward jumps may make a run due immediately; backward jumps never produce a negative delay.
- Consent is re-checked inside `run()` — after a revocation, NO job starts even if scheduling already decided to run.
- Retries use bounded exponential backoff; the budget exhausted ends in a skip, never a silent drop.
<!-- END rules -->

## 4. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_collector_scheduling/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
