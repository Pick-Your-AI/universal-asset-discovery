# E03-WP16: Collector Version Management

Contract for `UAD-E03-WP16-T01` ([#344](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/344)). Records collector semver, immutable build, schema range and source contract version on startup and on every observation; evaluates them against a published compatibility matrix for upgrade and fallback; quarantines unknown versions explicitly; and preserves provenance across plugin versions without mixing schemas.

> **Path note:** the deliverable path `packages/agent-runtime/collector-version-management/` holds a pointer README only — hyphenated directories under `packages/` must not contain Python modules. The real stdlib package is `packages/uad_collector_version_management/` (`collector_version_management.py`, `tests/`, `README.md`).

## 1. Recorded fields

`CollectorRecord{collector_name, collector_version, schema_version, source_contract_version, payload, build_id, provenance}` — every observation carries the collector semver, the immutable build id, the payload schema version, the source contract version and the provenance chain.

## 2. Compatibility matrix (upgrade and fallback)

`COMPATIBILITY_MATRIX` (published, synthetic defaults) maps each collector to its current version and per-schema windows:

| Collector | Current | Schema windows | Fallback readers |
| --- | --- | --- | --- |
| `bastet-collector` | 2.0.0 | 1.0.0 (1.0.0–1.9.9), 2.0.0 (≥2.0.0), 3.0.0 (≥3.0.0) | 3.0.0 → 2.5.0 |
| `generic-http-collector` | 1.3.0 | 1.0.0 (1.0.0–1.2.9), 1.3.0 (≥1.3.0) | none |

`assess(matrix, name, version, schema)` returns `Assessment{verdict, reason, fallback_version}`:

- **compatible** — payload schema equals the current collector's native schema and the collector version is inside the schema window.
- **upgrade** — payload schema is older than the native schema (and the producing collector version is inside the older schema's window): the payload is eligible for upgrade to the current schema.
- **fallback** — payload schema is newer than the native schema: the newest published fallback reader version is named; the record stays in its own schema bucket.
- **quarantine** — always with an explicit reason: `unknown_collector`, `unknown_version`, `unknown_schema`, `version_outside_schema_window`, `no_fallback_reader`. Unknown versions are never guessed.

## 3. Provenance across two plugin versions (no schema mixing)

`CollectorLedger` buckets records by `(collector_name, schema_version)`; records of different schema versions never merge. `upgrade_record` derives a current-schema record carrying the old provenance chain plus an `upgraded:<from>-><to>` marker; the original record and its bucket stay untouched. Two plugin versions collecting the same fixture therefore coexist: the schema-1 bucket keeps the v1.5.0 record with its provenance, and the schema-2 bucket holds both the native v2.0.0 record and the derived upgrade — each with its own, unmixed provenance chain.

## 4. Fixture cases (`tests/fixtures/planning/e03/e03-collector-versions.json`)

| Case | Asserts |
| --- | --- |
| `cv-01-compatible` | current collector + native schema → `compatible`, stored |
| `cv-02-upgrade` | 1.5.0 + schema 1.0.0 → `upgrade`; derivation preserves provenance, original bucket untouched |
| `cv-03-fallback` | 3.1.0 + schema 3.0.0 → `fallback` naming reader 2.5.0, own bucket kept |
| `cv-04-unknown-version` | `unknown` version → `quarantine` `unknown_version`, never stored |
| `cv-05-unknown-schema` | schema 9.9.9 → `quarantine` `unknown_schema` |
| `cv-06-version-schema-mismatch` | 2.0.0 collector claiming schema 1.0.0 → `quarantine` `version_outside_schema_window` |
| `cv-07-two-plugin-versions-preserve-provenance` | v1 and v2 records bucket separately; upgrade derivation carries the v1 provenance chain; no mixed-schema records |

## 5. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_collector_version_management/
```

Runs the full table-driven suite offline on synthetic data only.
