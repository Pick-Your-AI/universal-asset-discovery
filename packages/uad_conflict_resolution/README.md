# uad_conflict_resolution: conflict resolution (UAD-E02-WP15-T01, #282)

Status: proposed contract, version 1.0.0, policy `uad.conflict-policy@1.0.0`. Standard library only, Python 3.12+. Follows [ADR 0001](../../docs/adrs/0001-separate-collections.md): store every source claim and a separate, versioned resolution. Builds on catalog identity resolution (#278), retry deduplication (#280), the confidence contract (#284, `uad_confidence.TIERS`) and source provenance (#253).

Work-item path `packages/normalization/conflict-resolution` maps to this package. See [docs/planning/e02/conflict.md](../../docs/planning/e02/conflict.md).

## Claims

Append-only, one per source statement: `claim_id`, `tenant_id`, `device_id`, `field`, `value`, `source_kind`, `confidence_tier` (`unknown`, `evidence_backed`, `public_spec`, `verified`), `precision` (`exact`, `rounded`, `unknown`), `observed_at` (may be null) and `raw_digest`. Claims are never changed or deleted.

## Arbitration policy (current preferred view)

Criteria in order; each keeps only the best-ranked claims, and the first step that leaves a single value decides:

1. `confidence_tier` (higher tier wins)
2. `source_authority` (`user_correction` 100, `mdm` 30, `fleet` 20, `osquery` 20, `boinc` 10, `fah` 10)
3. `precision` (`exact` > `rounded` > `unknown`)
4. `freshness` (later `observed_at`; a null time is oldest, never filled in)
5. tie-break: smallest `claim_id`, marked `tie: true`

Freshness is last, so a newer low-confidence claim never beats an older authoritative one. The result does not depend on input order.

## Conflict record

When claims for one tenant, device and field disagree, the view carries `quality.state: conflicting` and a record with: `conflict_id`, `policy_version`, every competing `claim_ids`, `preferred_claim_id`, `status` (`resolved_by_policy` or `adjudicated`), `decided_by`, `tie`, the policy's own choice, the per-criterion `trace` and the adjudication `history`. Agreeing claims are not a conflict (`quality.state: observed`).

## Reversible adjudication

- `adjudicate()` needs actor, reason and evidence. It either picks one of the competing claims or adds a corrected value as a new `user_correction` claim.
- `revert()` appends a reversal of the active adjudication; the policy view returns.
- History is append-only; losing claims and earlier adjudications are never removed.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_conflict_resolution/
PYTHONPATH=packages python3 -B -c 'from uad_conflict_resolution import run_fixture; print(run_fixture("tests/fixtures/planning/e02/conflict.json") or "OK")'
```

Synthetic and in memory. No database. Authority values are a proposal for review.
