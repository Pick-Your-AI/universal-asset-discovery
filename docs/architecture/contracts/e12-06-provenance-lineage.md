# E12-06: Ingest Provenance & Lineage

Contract for `UAD-E12-WP06-T01` ([#858](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/858)). Defines the provenance/lineage record that carries the immutable source identifier, raw envelope/blob reference and SHA-256 digest, schema/collector versions, and the distinct `observed_at` vs `ingested_at` timestamps from a validated envelope through to canonical catalog projections — without inventing a missing `observed_at` and without overwriting prior provenance. Implementation: `services/ingest/provenance/lineage/ingest_lineage.py` (Python 3.12+ standard library plus the repo's stdlib-only `uad_provenance` package). Test suite: `services/ingest/provenance/lineage/test_ingest_provenance_lineage.py`.

## 1. Lineage record

```json
{
  "provenance_version": "1.0.0",
  "source_id": "uuid",
  "source_record_id": "string",
  "device_id": "uuid",
  "observed_at": "ISO-8601 UTC",
  "ingested_at": "ISO-8601 UTC",
  "collector_version": "string",
  "schema_version": "1.0.0",
  "raw_reference": "string | null",
  "raw_sha256": "sha256:<hex digest>"
}
```

- `Lineage` is a frozen (immutable) dataclass; `identity_key()` is `(source_id, source_record_id)`.
- `raw_sha256` is recomputed from `raw_value` via the provenance package's canonical serialization; a recorded `payload_sha256` that disagrees raises `DigestMismatch` — the recorded digest is never silently replaced.
- `raw_reference` locates the raw envelope/blob in `user_data` storage; it is carried on the `user_data`-side record only.

## 2. Build rules (`build_lineage`)

- Requires `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`. Missing fields raise `LineageError("missing_field", ...)`; a missing `observed_at` raises `MissingObservedAt` specifically — **it is reported, never invented, never backfilled**.
- Timestamps must be ISO-8601 UTC (`invalid_timestamp`) and `ingested_at` must not precede `observed_at` (`timestamp_skew`); valid values are carried **verbatim and kept in distinct fields** — never conflated, rewritten or rounded.
- No wall-clock data is added: the record is a pure function of the envelope plus the caller-supplied `raw_reference`.

## 3. Merge semantics (never overwrite prior provenance)

`merge_lineage(prior, incoming)` / `merge_into_store(store, lineage)`:

| Prior state | Action | Result |
| --- | --- | --- |
| none, or different identity key | `new` | incoming recorded |
| same identity, identical content | `identical` | the **prior** record is kept (returned unchanged) |
| same identity, differing content | raise `ProvenanceConflict` | prior kept; the exception names the differing fields and carries the prior record |

Competing sources are distinct facts: different `source_id` / `source_record_id` records coexist and never collide; replaying identical records across a round trip is a strict no-op.

## 4. Canonical projection lineage

`projection_lineage()` carries the attributable subset into catalog projections:

```json
{
  "source_id": "uuid",
  "source_record_id": "string",
  "raw_sha256": "sha256:<hex digest>",
  "collector_version": "string",
  "schema_version": "1.0.0",
  "observed_at": "ISO-8601 UTC",
  "ingested_at": "ISO-8601 UTC"
}
```

- **Redacted**: `device_id`, tenant identity and the raw blob `raw_reference` never appear in projections — evidence lacks raw sensitive/unit fields.
- **Attributable**: every normalized value remains resolvable to its source record and digest; confidence/verification state stays attributed to this lineage.
- `attach_to_projection` is idempotent for identical lineage; a different existing lineage raises `ProvenanceConflict` and leaves the projection untouched.

## 5. Error codes

| Code | Trigger |
| --- | --- |
| `missing_observed_at` | `observed_at` absent (never invented) |
| `missing_field` | other required provenance fields absent |
| `invalid_timestamp` | timestamps not ISO-8601 UTC |
| `timestamp_skew` | `ingested_at` < `observed_at` |
| `digest_mismatch` | recorded digest differs from recomputed raw digest |
| `provenance_conflict` | same identity, differing provenance (prior kept) |
| `invalid_type` | non-object input |

## 6. Round-trip replay

The suite round trips two competing sources (BOINC vs Folding@home on the same device with different raw payloads), merges both into a lineage store, replays identical records, and asserts both lineages remain distinct, attributable and byte-stable — with distinct timestamps and digests intact and no overwrite.

## 7. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q services/ingest/provenance/lineage/
```

Runs the full lineage suite offline: no network, no database, no wall-clock dependence.
