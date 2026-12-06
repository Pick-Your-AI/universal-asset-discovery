# uad_collector_version_management

Collector version management for the UAD agent runtime (E03-WP16, issue #344): records collector semver, immutable build, schema range and source contract version on startup and on every observation; evaluates them against a published compatibility matrix for upgrade and fallback; quarantines unknown versions explicitly; and preserves provenance across plugin versions without mixing schemas.

## Usage

```python
from uad_collector_version_management import CollectorLedger, CollectorRecord, assess, COMPATIBILITY_MATRIX

record = CollectorRecord(
    collector_name="bastet-collector",
    collector_version="1.5.0",
    schema_version="1.0.0",
    source_contract_version="1.0.0",
    payload={"gpu": "synthetic"},
    provenance=("bastet-v1.5.0",),
)
ledger = CollectorLedger()
assert ledger.ingest(record).verdict == "upgrade"
derived = ledger.upgrade_record(record)  # schema 2.0.0, provenance preserved
```

## Contract

- `COMPATIBILITY_MATRIX` — published per-collector matrix: current version, per-schema collector windows, and fallback reader versions for schemas newer than the current collector.
- `assess(matrix, name, version, schema)` → `Assessment` with verdict `compatible` | `upgrade` | `fallback` | `quarantine`; quarantine always carries an explicit reason (`unknown_collector`, `unknown_version`, `unknown_schema`, `version_outside_schema_window`, `no_fallback_reader`).
- `CollectorLedger` buckets records by `(collector_name, schema_version)` — records of different schema versions never merge. `upgrade_record` derives a current-schema record carrying the old provenance chain plus an `upgraded:<from>-><to>` marker; the original record and bucket stay untouched.
- `Version.parse` handles strict `x.y.z` semver; unknown tokens (`unknown`, `?`, empty) yield `None` and are quarantined, never guessed.

Tests: `python3 -m pytest packages/uad_collector_version_management/` (or `PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_collector_version_management/`).
