# BOINC CPU Capability Collection (`UAD-E04-WP07-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/cpu-capability-collection/`](../../../collectors/boinc/cpu-capability-collection/).

## 1. Purpose

Map only the exposed `p_features` CPU feature flags (with a normalization
table) and read the reported `p_fpops` / `p_iops` benchmark scores with
explicit units and sample context. Unknown is never conflated with
unsupported; no benchmark is ever triggered; and no privacy-gated identifier
leaks into `hardware_catalog`.

## 2. Feature flag normalization table

`FEATURE_NORMALIZATION` maps known flags to normalized semantics:

| Flag | Normalized |
| --- | --- |
| `sse2` | SSE2 |
| `avx` | AVX |
| `avx2` | AVX2 |
| `fma` | FMA3 |
| `avx512f` | AVX-512 Foundation |
| `aes` | AES-NI |
| `asimd` | NEON (Advanced SIMD) |
| … (see [`cpu_capability.py`](../../../collectors/boinc/cpu-capability-collection/cpu_capability.py)) | … |

Flags outside the table are preserved as **unknown** (`known=False`,
`normalized=None`) — never `unsupported`.

## 3. Contradictory and absent flags

- **Contradictory:** a reported flag whose prerequisite is missing (e.g.
  `avx2` without `avx`, or `avx512f` without `avx2`) is flagged
  `contradictory=True` and sets `partial=True`; the flag is never trusted to
  imply a hardware tier.
- **Absent:** no `p_features` yields no feature claims and nothing is invented.

## 4. Benchmark scores (FLOPS/IOPS)

`p_fpops` and `p_iops` become `BenchmarkScore` records with an explicit unit
(`flops` / `iops`) and `calculated_at` (the `p_calculated` sample timestamp).
Scores are `unverified=True` — reported by BOINC, never re-run by UAD, and
never used to infer a hardware tier.

## 5. Passive and privacy boundaries

- **Zero active benchmark execution / workload starts:** `workload_executed` is
  always `False`; the adapter only reads reported values.
- **Zero identifier leakage:** `host_cpid`, serials, tenant/device IDs, and
  UUIDs never enter the capability result.

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e04/cpu-capability.json`](../../../tests/fixtures/planning/e04/cpu-capability.json)
covers known flags + benchmarks, unknown flags, contradictory flags, and absent
flags, verified by
[`collectors/boinc/cpu-capability-collection/test_boinc_cpu_capability.py`](../../../collectors/boinc/cpu-capability-collection/test_boinc_cpu_capability.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/cpu-capability-collection/
```

## 7. Dependencies

- **#356 (BOINC CPU discovery)** — supplies the allowlisted CPU field set
  (including `p_features`, `p_fpops`, `p_iops`, `p_calculated`) this
  capability collection builds on.
