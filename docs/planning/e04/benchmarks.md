# BOINC Benchmark Data Collection (`UAD-E04-WP09-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/benchmark-data-collection/`](../../../collectors/boinc/benchmark-data-collection/).

## 1. Purpose

Read existing benchmark figures from the passive BOINC `<get_host_info>` reply
only when the source exposes them safely, preserving origin, unit, and sample
age without ever launching a run. No benchmark is executed or triggered.

## 2. Benchmark metrics and units

`BENCHMARK_SPECS` maps the reported fields to a metric and unit:

| Source field | Metric | Unit |
| --- | --- | --- |
| `p_fpops` | `fpops` | `flops` |
| `p_iops` | `iops` | `iops` |
| `p_membw` | `membw` | `bytes_per_second` |

`p_calculated` records the sample timestamp (epoch seconds) and is preserved as
`calculated_at` for provenance.

## 3. Provenance and unverified state

Each [`BenchmarkClaim`](../../../collectors/boinc/benchmark-data-collection/boinc_benchmarks.py)
carries `source_field`, `source_value`, and `calculated_at` (origin/lineage).
Every claim is `unverified=True` — reported by BOINC, never re-run by UAD.

## 4. Freshness policy

A claim whose `p_calculated` timestamp is older than `STALE_AFTER_SECONDS`
(90 days) is marked `stale=True`. The freshness window is evaluated against an
injectable `now` reference for deterministic testing.

## 5. Disabled and absent metrics

When no `p_fpops` / `p_iops` / `p_membw` are reported, the collection reports
`disabled=True` with `None` values — never a fabricated score, and never a
benchmark launch.

## 6. Passive and privacy boundaries

- **Zero benchmark execution:** `FORBIDDEN_RPCS` (`run_benchmarks`,
  `set_run_mode`, `set_gpu_mode`, `set_network_mode`, `project_attach`) are
  never triggered; `workload_executed` is always `False`.
- **Zero identifier leakage:** `host_cpid`, serials, tenant/device IDs, and
  UUIDs never enter the benchmark claims.

## 7. Synthetic verification

The fixture [`tests/fixtures/planning/e04/benchmarks.json`](../../../tests/fixtures/planning/e04/benchmarks.json)
covers fresh scores, a stale score, disabled metrics, and absent benchmarks,
verified by
[`collectors/boinc/benchmark-data-collection/test_boinc_benchmarks.py`](../../../collectors/boinc/benchmark-data-collection/test_boinc_benchmarks.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/benchmark-data-collection/
```

## 8. Dependencies

- **#348 (BOINC upstream review)** — supplies the allowlisted `<get_host_info>`
  benchmark fields (`p_fpops`, `p_iops`, `p_membw`, `p_calculated`) and the
  forbidden write RPCs this adapter never invokes.
