# uad_deduplication: retry deduplication (UAD-E02-WP14-T01, #280)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Builds on the observation envelope (#251) and source provenance (#253).

Work-item path `packages/deduplication/deduplication` maps to this package. See [docs/planning/e02/dedup.md](../../docs/planning/e02/dedup.md).

## Identity and digest

- **Scoped identity:** the envelope's tenant-qualified idempotency key, `uad-idem-v1/<tenant>/<sha256(source_id ␟ source_record_id)>`. The ledger recomputes it; a delivery whose key does not match its tenant, source and record is rejected and records nothing.
- **Content digest:** `sha256:<hex>` over the exact raw payload bytes, as in source provenance.

The tests check both formulas against the merged envelope and provenance modules.

## Outcomes

| Delivery | Outcome | Stored |
|---|---|---|
| New key | `accepted` | record with the first digest; payload bytes; event |
| Same key, same bytes as a stored variant | `duplicate` | event only (idempotent) |
| Same key, different bytes | `conflict` | new variant added, first payload kept, key marked `conflicted`; payload bytes; event |
| Key does not match tenant/source/record | rejected (`DeliveryRejected`) | nothing |

- **No merging of independent claims:** a different source or tenant gives a different key, even for identical bytes.
- **Forensic evidence:** every distinct payload is kept by digest and re-checked against it on read; every delivery is an append-only, immutable event with sequence, observation id, delivery time, digest and outcome.
- **Conflict resolution** is a separate, versioned decision (ADR 0001) and is not done here. `conflicts()` lists conflicted keys with all their variants.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_deduplication/
PYTHONPATH=packages python3 -B -c 'from uad_deduplication import run_fixture; print(run_fixture("tests/fixtures/planning/e02/dedup.json") or "OK")'
```

Synthetic and in memory. No database or durable store.
