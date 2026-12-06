# E12-08: Ingest Semantic Duplicate Flagging

Contract for `UAD-E12-WP08-T01` ([#860](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/860)). Defines how ingest flags semantic duplicates without losing newly observed data: source-linked raw records are always kept, and a duplicate delivery is kept apart from a second legitimate observation. Implementation: `services/ingest/dedup/similarity/dedup_similarity.py` (Python 3.12+ standard library, on top of the E12-07 store in `services/ingest/dedup/idempotency/`, #859). Test suite: `services/ingest/dedup/similarity/test_ingest_dedup_similarity.py`. Fixture: `services/ingest/dedup/similarity/dedup-similarity-fixtures.json`.

## 1. Two layers

1. **Delivery idempotency (E12-07, #859).** Each delivery is bound to (tenant, source, source record) and the canonical payload digest. Same key and digest is a `duplicate_delivery`: nothing new is stored. Same key with a different digest is a `divergent_payload`: #859 keeps every variant.
2. **Semantic flagging (this contract).** Every stored delivery is compared with earlier stored records of the same tenant, device and subject, using the canonical digest of `normalized_value`. Raw formatting differences do not matter; value differences do.

## 2. Classification

| Classification | Condition | Stored | Counts as observation |
| --- | --- | --- | --- |
| `duplicate_delivery` | same source record, same payload (from #859) | no (already stored) | no |
| `new_observation` | nothing earlier for this subject | yes | yes |
| `semantic_duplicate` | same source, same value, same non-null `observed_at`, new record id (a rebroadcast) | yes | no |
| `repeated_observation` | same source, same value, different or unknown `observed_at` (a second snapshot) | yes | yes |
| `corroboration` | another source, same value | yes | yes |
| `conflicting_value` | a different value already exists for the subject | yes | yes (resolved later by conflict resolution, #282) |
| `divergent_payload` | same source record, different payload (from #859) | yes (as a variant) | no, until resolved |

Each result lists the related earlier receipts. A missing `observed_at` never proves a rebroadcast, so such a repeat still counts.

## 3. Raw preservation

Nothing is dropped. Every stored delivery keeps its #859 receipt id, raw payload digest, idempotency key and source link (`source_id`, `source_record_id`). Classification is an annotation only; earlier records are never changed.

## 4. No confidence inflation

Corroboration raises confidence only when the sources are independent. Sources may be placed in an upstream group (for example a manager that relays another agent's data); sources in the same group count once. A correlated corroboration is stored with `confidence_effect: none`; an independent one with `independent_corroboration`. `independent_sources()` counts distinct groups for a value.

## 5. Test evidence

| Requirement | Evidence |
| --- | --- |
| Replay identical deliveries | scenario `replay-identical-deliveries` (one stored record, three deliveries seen, one observation) |
| Repeated timestamped snapshots | scenario `repeated-timestamped-snapshots` (day 1 and day 2 count; the day 2 resend is kept but not counted) |
| Conflicting source values | scenarios `conflicting-source-values`, `divergent-payload-same-record` |
| Preserve source-linked raw records | `test_every_stored_record_links_to_its_receipt_and_raw_digest`, `test_earlier_records_never_change` |
| No confidence inflation | scenario `corroboration-without-confidence-inflation` |

Negative controls: dropping semantic duplicates, counting rebroadcasts as observations, and treating correlated sources as independent each fail their scenario.

## 6. Limits

Synthetic and in memory: no durable store, no database, no queue integration. Upstream groups are configuration supplied to the flagger; where they come from (source registry) is not part of this contract.
