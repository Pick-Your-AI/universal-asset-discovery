# Historical observation model (UAD-E02-WP17-T01, #286)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Builds on the observation envelope (#251) and retry deduplication (#280). Sources: [three collections](../../architecture/three-collections.md), [source provenance](../source-provenance.md).

- [`historical_observation_model.py`](historical_observation_model.py): reference model of the bitemporal history.
- [`test_historical_observation_model.py`](test_historical_observation_model.py): tests, including negative controls.

## Two timelines

| Field | Meaning | Rule |
|---|---|---|
| `observed_at` | valid time: when the source saw the fact | may be `null`; never filled in. Records without it are listed by `untimed()` and never placed in valid time. |
| `ingested_at` | transaction time: when the platform recorded it | appended in non-decreasing order; never edited |

## Record kinds (all append-only)

| Kind | Effect |
|---|---|
| `observation` | a new fact; may arrive late (old `observed_at`, new `ingested_at`) |
| `correction` | `supersedes` one earlier record of the same tenant, device and subject; that record is archived from the correction's `ingested_at` |
| `tombstone` | under privacy policy: `reason` `erasure` or `retention_expiry` plus `policy_ref`; supersedes a record and **purges its value** |

A record can be superseded once; to change it again, supersede the newer record. Duplicate deliveries are removed earlier by retry deduplication (#280).

## As-of queries

`as_of(tenant, device, subject, valid_at, known_at)` answers: what did the platform believe at `known_at` about the state at `valid_at`? It returns the record with the latest `observed_at` <= `valid_at`, among records ingested by `known_at` and not superseded by `known_at`.

- **Late arrival:** a late offline report changes answers only for `known_at` at or after its ingestion. Earlier answers stay the same (what was seen when is preserved).
- **Corrections:** before the correction is known, the old value is returned; after, the corrected value.

## Lineage and authorization

`lineage(tenant, observation, role)` follows the correction chain:
- `member`: only the current record (nothing if the head is a tombstone);
- `auditor`: every record in the chain, archived ones marked `archived`.

Another tenant's record is not found.

## Tombstones under privacy policy

A tombstone purges the target's stored value; this is the only change ever made to a stored record and it is logged in `purges`. Ids and times stay, so lineage stays complete. No query, for any `known_at` and any role, returns a purged value: earlier as-of answers show `purged: true` with no value.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/data-model/historical-observation-model/
python3 -B docs/data-model/historical-observation-model/historical_observation_model.py tests/fixtures/planning/e02/history.json
```

Synthetic and in memory. No database; purging in real storage (including backups) belongs to the retention work.
