# BOINC Host Metadata Normalization (`UAD-E04-WP04-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/host-metadata-collection/`](../../../collectors/boinc/host-metadata-collection/).

## 1. Purpose

Normalize the passive BOINC `<get_host_info>` reply (allowlisted in
[`docs/planning/e04/upstream.md`](upstream.md), issue #348) into typed,
source-evidenced host claims for `user_data`. The normalizer parses only
allowlisted fields, drops privacy-gated identifiers, and never fabricates a
value for an absent or withheld field.

## 2. Allowlisted fields and normalized claims

`normalize_host_info()` parses the `<host_info>` element and emits one
[`HostClaim`](../../../collectors/boinc/host-metadata-collection/normalize.py)
per field. Each claim carries `field`, `value`, `unit`, `source_field`, and
`source_value` (the raw XML text) so every normalized value is traceable to
source evidence.

| BOINC field | Normalized claim | Type | Unit |
| --- | --- | --- | --- |
| `os_name` | `os_name` | string | — |
| `os_version` | `os_version` | string | — |
| `p_vendor` | `cpu_vendor` | string | — |
| `p_model` | `cpu_model` | string | — |
| `p_features` | `cpu_features` | string | — |
| `p_ncpus` | `logical_processors` | int | `count` |
| `p_fpops` | `cpu_fpops` | float | `flops` |
| `p_iops` | `cpu_iops` | float | `iops` |
| `p_calculated` | `benchmark_calculated` | string | `unix_seconds` |
| `m_nbytes` | `memory_bytes` | int | `bytes` |
| `m_swap` | `swap_bytes` | int | `bytes` |
| `m_cache` | `cache_bytes` | int | `bytes` |
| `d_total` | `disk_total_bytes` | int | `bytes` |
| `d_free` | `disk_free_bytes` | int | `bytes` |
| `<coprocs>` | `coprocessors` | tuple of child tags | — |

## 3. Privacy gating and redaction

- **Excluded identifiers (`PRIVACY_GATED_FIELDS`):** `host_cpid`, `domain_name`,
  and `ip_addr` are never exported to catalogs. Their presence is recorded in
  `HostMetadata.excluded_fields` for audit. Account names, hostnames where
  unnecessary, serial and network identifiers are likewise outside the
  allowlist and are dropped.
- **Redaction sentinels (`REDACTION_SENTINELS`):** `REDACTED`, `[REDACTED]`,
  `REDACT`, `<REDACTED/>`, and `N/A` (case-insensitive) are treated as withheld
  values. The claim becomes `null` and the source field is listed in
  `HostMetadata.redacted_fields` — the sentinel is never forwarded.

## 4. Null and exactness rules

- **Absent / empty fields → `null`.** A missing `os_version` yields an
  `os_version` claim with `value is None`, not an inferred string.
- **Large byte values are preserved exactly.** Byte fields parse integer
  literals with arbitrary precision and integral floats (`34359738368.0`,
  `1099511627776.0`) into exact `int` values without floating-point rounding.

## 5. Input and failure handling

`normalize_host_info()` accepts a bare `<host_info>...</host_info>` fragment or
a full `<boinc_gui_rpc_reply>` envelope, with or without the trailing `ETX`
(`0x03`) frame terminator. A reply without a `<host_info>` element raises
`ValueError` (malformed frame) rather than returning empty claims.

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e04/host.json`](../../../tests/fixtures/planning/e04/host.json)
records the allowlist, privacy-gated fields, redaction sentinels, and three
synthetic cases (normal, missing OS version + large bytes, redaction +
privacy-gated identifiers). They are verified offline by
[`collectors/boinc/host-metadata-collection/test_host_metadata.py`](../../../collectors/boinc/host-metadata-collection/test_host_metadata.py):

```bash
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/host-metadata-collection/
```

## 7. Dependencies

- **#348 (BOINC upstream review)** — defines the pinned `<get_host_info>`
  allowlist and privacy-gated field set that this normalizer enforces.
