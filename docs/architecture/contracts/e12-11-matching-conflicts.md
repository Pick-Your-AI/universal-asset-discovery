# Ingest Matching Conflict Resolution (`UAD-E12-WP11-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/ingest/matching/conflicts/`](../../../../services/ingest/matching/conflicts/).

## 1. Purpose

Store conflicting source claims from catalog matching and choose a
deterministic policy outcome per field. Confidence and freshness are ranked
per field; ties remain explicit; decisions are reversible; and the original
evidence is never overwritten.

## 2. Ranking policy

`resolve_matching_conflict(claims, revoked_sources)` reuses the #282
`arbitrate` policy, ranking claims per field by:

1. `confidence_tier` (`verified` > `public_spec` > `evidence_backed` > `unknown`)
2. `source_authority` (`user_correction` > `mdm` > `fleet`/`osquery` > `boinc`/`fah`)
3. `precision` (`exact` > `rounded` > `unknown`)
4. `freshness` (newer `observed_at` wins; a null timestamp is oldest — no time is invented)

If all criteria tie, the smallest `claim_id` wins and the result reports
`tie=True` with `decided_by="tie_break"` — the tie is explicit, never silently
broken.

## 3. Revocation and evidence preservation

- `revoked_sources` excludes a source's claims from the ranking; their
  `claim_id`s are reported in `revoked_claim_ids` but the claims are **never
  deleted** (append-only).
- `MatchResolution.all_claim_ids` lists every original claim, and the input
  list is never mutated.

## 4. Reversible decisions

`MatchingConflictStore` (the #282 `ClaimStore`) supports explicit, reversible
adjudication:

- `adjudicate(...)` chooses one competing claim (or adds a `user_correction`).
- `revert(...)` appends a reversal and returns to the policy choice.

History is append-only; losing claims stay.

## 5. Replay reproducibility

The ranking is deterministic: the same claims and `revoked_sources` always
produce the same `MatchResolution` regardless of arrival order.

## 6. Synthetic verification

The fixture [`services/ingest/matching/conflicts/matching-conflicts-fixtures.json`](../../../../services/ingest/matching/conflicts/matching-conflicts-fixtures.json)
covers source disagreement, a timestamp tie, and a revoked source, verified by
[`test_ingest_matching_conflicts.py`](../../../../services/ingest/matching/conflicts/test_ingest_matching_conflicts.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/ingest/matching/conflicts/
```

## 7. Dependencies

- **#282 (Conflict resolution)** — the `ClaimStore` + `arbitrate` policy this
  contract reuses.
- **#858 (UAD-E12-WP06-T01)** — the upstream matching dependency.
