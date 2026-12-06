# uad_agent_health_reporting

Agent health reporting contract `1.0.0` for [UAD-E03-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/342). Standard library only, Python 3.12+. Collector states come from the lifecycle contract (`uad_lifecycle`, #296).

```python
from uad_agent_health_reporting import build_health_report, export_status, sentinels_found

report = build_health_report(raw_status, config)   # raises HealthReportError on invalid input
text = export_status(report)                        # canonical JSON; refuses non-allowlisted fields
assert sentinels_found(text, seeded_sentinels) == []
```

- `config`: `registered_collectors`, `stale_after_seconds`, `backlog_high` (no built-in thresholds).
- Output: `contract_version`, `agent_version`, `generated_at`, `mode`, `degraded_reasons`, `collectors`, `unregistered_collectors`. Each collector: `collector_id`, `lifecycle_state`, `running`, `last_success_at`, `outcome`, `asset_count`, `backlog`, `oldest_backlog_age_seconds`, `errors` (counts by taxonomy code), `degraded_reasons`.
- Nothing else is copied from the input: no error messages, host, user, device, serial, address, path or source payload fields.

Contract: [`docs/planning/e03/health.md`](../../docs/planning/e03/health.md). Tests:

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_agent_health_reporting/
```
