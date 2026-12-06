# E05-WP14: Folding@home Observation Normalization

Contract for `UAD-E05-WP14-T01` ([#432](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/432)). Defines how authorized CPU/GPU, hardware, capacity and health claims from the passive Bastet state snapshot are projected into the common E02 typed observation envelope v2 — keyed by client family and version, with raw units preserved, explicit unverified status, a nullable `observed_at`, and zero PII/account/workload mutation. Implementation: `collectors/foldingathome/observation-normalization/fah_normalize.py` (Python 3.12+ stdlib only). Test suite: `collectors/foldingathome/observation-normalization/test_fah_normalize.py`. Fixtures: `tests/fixtures/planning/e05/normalize.json`.

## 1. Input-to-output mapping, keyed by client family and version

| Category | Claims | Source | Unit handling |
| --- | --- | --- | --- |
| `cpu` | `logical_processors` (`info.cpus`), `slot_threads` (per slot from `units[i].description` `cpu:N`) | reported values | `count`/`threads`; raw values never rounded |
| `gpu` | `devices`: per-GPU `vendor`, `description`, `compute_capability`, `vram` | `info.gpus[i]` | vram keeps the reported unit (`memory_unit`, default `MB`) |
| `hardware` | sibling #420 metadata claims (os, cpu brand, memory, …) | `info` | claims carry their own units |
| `capacity` | sibling #422 snapshot: `captured_at`, `expiry`, `source_classification`, `hints`, `controls`, `benchmarks`, `unknown_fields` | `info` + `units` | as per the capacity contract |
| `health` | sibling #424 telemetry record (status, connected, paused, unit counts, lineage digest) — or an explicit refusal when `observed_at` is null | `info` + `units` | n/a |
| `meta` | `client_family` (`bastet-v8.5`), `client_version`, `unsupported` reasons | `info.version` | — |

- **Family and version keying**: the envelope's `payload_schema` is `uad.payload.foldingathome.bastet/1.0.0`; `normalized_value.meta` records the client family and version; a version outside `8.5.*` is still normalized but flagged `client_version_unsupported:<version>` (unknown/support reason explicit, never silent).
- **No cross-family assumptions**: a BOINC-shaped XML string is refused (`cross-family input rejected`); only Folding@home state snapshot objects are accepted.

## 2. Envelope v2 contract

`normalize_observation(snapshot, context)` emits the v2 envelope: tenant/device/observation identity, the tenant-qualified `idempotency_key` (from the #251 envelope contract), nullable `observed_at` (carried verbatim or `null` — never invented), `clock`, `collector_version`, `schema_version: 2.0.0`, passive-discovery `consent`, `payload_schema`, `raw_value`, `normalized_value`, null `catalog_id`/`match_confidence` and a `quality.state` of `observed` or `partial` (any null claim or refused health makes it `partial`).

## 3. Privacy and passive-only guarantees

- **Zero PII/account mutation**: donor, account, passkey, team, CPID, credential, project/unit and network-identity keys are stripped from `raw_value` at any depth (sibling #424 forbidden sets); the removed keys are listed in `raw_value.redacted_keys`. Nothing in the emitted envelope can mutate slots, emit command frames, or start folding.
- **Explicit unverified status**: every projected claim carries `unverified: true` — nothing becomes authoritative by normalization.
- **Missing/permission cases**: absent `cpus`, absent GPUs, unknown memory limits and permission-denied values stay `null` claims with explicit sources; a missing `observed_at` keeps `null` and the health category refuses with `missing_timestamp`.

## 4. Fixture cases (`tests/fixtures/planning/e05/normalize.json`)

| Case | Asserts |
| --- | --- |
| `norm-01-full` | full claims with units, meta family/version, accepted health, `partial` quality (sibling #420 emits explicit-null claims for absent hardware fields), no redactions |
| `norm-02-nullable-observed` | `observed_at: null` never invented; health refused `missing_timestamp`; `partial` |
| `norm-03-missing-cpu` | null logical processors with unit, unverified, `partial` |
| `norm-04-permission-and-missing` | null memory limit, no GPUs, empty slot threads, `partial` |
| `norm-05-pii-redaction` | donor/account/passkey stripped; `redacted_keys` reported; raw contains no PII |
| `norm-06-cross-family-refused` | BOINC XML refused |
| `norm-07-unsupported-version` | version `7.6.21` flagged `client_version_unsupported` |
| `norm-08-equivalent-versions` | `8.5.7` vs `8.5.9` produce identical claims except `meta.client_version` |

## 5. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/foldingathome/observation-normalization/
```

Runs the full table-driven suite offline: synthetic snapshots only, no network, no workload submission.
