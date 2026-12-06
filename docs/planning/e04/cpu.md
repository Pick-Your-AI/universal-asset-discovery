# BOINC CPU Discovery (`UAD-E04-WP05-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/cpu-discovery/`](../../../collectors/boinc/cpu-discovery/).

## 1. Purpose

Extract the exposed CPU count, vendor, model, and feature flags from the
passive BOINC `<get_host_info>` reply (allowlisted in #348 and normalized in
#354) as **observed claims**. The contract never infers topology or a SKU
solely from a model string, never runs a workload, and never leaks a
privacy-gated identifier into `hardware_catalog`.

## 2. Observed claims

`discover_cpu()` parses the `<host_info>` element and returns a frozen
[`CpuDiscovery`](../../../collectors/boinc/cpu-discovery/cpu.py):

| Claim | Source field | Type | Semantics |
| --- | --- | --- | --- |
| `vendor` | `p_vendor` | string \| null | Normalized vendor spelling (see §3) |
| `vendor_raw` | `p_vendor` | string \| null | Raw lineage preserved for `user_data` (private channel) |
| `model` | `p_model` | string \| null | Observed model string, verbatim |
| `feature_flags` | `p_features` | tuple | Whitespace-split feature flags |
| `logical_processors` | `p_ncpus` | int \| null | Logical units (threads), never cores |
| `physical_cores` | — | null | Never inferred from logical count |
| `sku` | — | null | Never inferred from the model string |
| `cpu_fpops` / `cpu_iops` | `p_fpops` / `p_iops` | float \| null | Reported benchmark values |
| `workload_executed` | — | `False` | Passive discovery never runs benchmarks |

## 3. Vendor normalization with raw lineage

`normalize_vendor()` maps raw BOINC strings to a canonical spelling
(`AuthenticAMD` -> `AMD`, `GenuineIntel` -> `Intel`, `ARM` -> `ARM`,
`QEMU` -> `QEMU`, `KVM` -> `KVM`, …). Unknown vendors pass through unchanged —
nothing is invented. The raw string is preserved in `vendor_raw` and stays in
the private `user_data` channel, while the normalized `vendor` is used for
`hardware_catalog` matching.

## 4. Core vs logical units and topology non-inference

- `p_ncpus` is reported as **logical processors** (threads); `physical_cores`
  is always `None`. A hybrid x86 CPU's P-core/E-core split is never derived.
- `sku` is always `None`; the model string (e.g. `"QEMU Virtual CPU version
  2.5+"`) is recorded verbatim and never mapped to a specific SKU.

## 5. Passive and privacy boundaries

- **Zero workload execution:** `run_benchmarks` and any compute start are
  prohibited (ADR 0002); `workload_executed` is always `False`.
- **Zero identifier leakage:** `host_cpid`, `domain_name`, and `ip_addr`
  (`PRIVACY_GATED_FIELDS`) are never extracted into the CPU result, so no
  serial/account/network identifier reaches `hardware_catalog`.

## 6. Unknown and missing values

Absent or empty fields (`p_model`, `p_features`, `p_fpops`, `p_iops`) yield
`None` or an empty tuple — never a guessed value.

## 7. Synthetic verification

The fixture [`tests/fixtures/planning/e04/cpu.json`](../../../tests/fixtures/planning/e04/cpu.json)
covers ARM, hybrid x86, generic virtual machine, and missing-value cases,
verified by [`collectors/boinc/cpu-discovery/test_cpu_discovery.py`](../../../collectors/boinc/cpu-discovery/test_cpu_discovery.py):

```bash
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/cpu-discovery/
```

## 8. Dependencies

- **#354 (BOINC host metadata normalization)** — supplies the allowlisted
  `<host_info>` field set and privacy-gated identifiers this CPU discovery
  builds on.
