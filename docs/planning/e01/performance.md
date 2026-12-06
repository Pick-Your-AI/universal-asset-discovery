# Performance Requirements (UAD-E01-WP16-T01, #227)

Resource budgets and a measurement protocol for lightweight passive runs, ingestion and reconciliation. No work scheduling exists. This document is machine-checked by `test_e01_performance.py`.

<!-- performance-manifest
passive-run|collector passive run budget|p50 200ms p95 500ms|500|cpu 5% rss 80MiB io 1MiB|no work scheduling
ingestion|ingest batch budget|p50 150ms p95 400ms|300|cpu 10% rss 120MiB io 5MiB|no work scheduling
reconciliation|reconciliation budget|p50 250ms p95 700ms|200|cpu 15% rss 160MiB io 10MiB|no work scheduling
-->

## Budgets

| Workload | Scope | Timings | Sample size | CPU / RSS / I/O counters | Scheduling constraint |
| --- | --- | --- | --- | --- | --- |
| passive-run | collector passive run budget | p50 200ms p95 500ms | 500 | cpu 5% rss 80MiB io 1MiB | no work scheduling |
| ingestion | ingest batch budget | p50 150ms p95 400ms | 300 | cpu 10% rss 120MiB io 5MiB | no work scheduling |
| reconciliation | reconciliation budget | p50 250ms p95 700ms | 200 | cpu 15% rss 160MiB io 10MiB | no work scheduling |

## Gates

1. Thresholds are agreed before acceptance: every workload carries p50 and p95 timings, a sample size and CPU/RSS/I/O counters.
2. Verification runs only on synthetic batches. Samples from actual user machines are refused (`user_machine_measurement_forbidden`); no user machine is ever measured.
3. A run whose samples do not meet the required sample size refuses (`insufficient_samples`).
4. A delayed collector whose synthetic p95 exceeds the agreed threshold is flagged (`delayed_collector`) and never accepted silently.
5. No work scheduling: schedule, launch and run operations refuse (`unknown_operation`).
