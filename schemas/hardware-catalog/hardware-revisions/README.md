# Hardware revisions schema (1.0.0)

Model-level board/stepping/silicon revision identifiers with source scope,
validity dates and uncertain mapping. This schema stores products,
revisions and provenance — **never** individual unit serials, user/device
observations, or tenant keys. Unproven specs and licensing states are
explicit; unapproved source bytes are never published.

## Files

- `hardware_revisions.py` — the versioned contract: `RevisionClaim`, `HardwareRevisionLedger`, `validate_document`, `load_document`, `find_forbidden_keys`.
- `hardware-revisions.schema.json` — the JSON Schema (draft-07) for a catalog entry.
- `test_hardware_revisions.py` — the table-driven suite over `tests/fixtures/uad/hardware-catalog/hardware-revisions.json`.

## Semantics

- **Parallel claims survive.** Claims from different sources are stored side by side; conflicting revisions are both kept. `revisions(model, scope, at)` returns the unique revision values for a scope.
- **No default revision.** `consensus_revision(model, scope, at)` returns a revision only when every in-window claim for that scope agrees and none is `uncertain`; an empty claim list or a conflict yields `None`. The first observed unit never becomes a default.
- **Source corrections.** Re-adding a claim with the same (`source`, `source_claim_id`) replaces that source's claim in place; other parallel claims stay untouched.
- **Validity windows.** `valid_from`/`valid_until` (date strings, compared lexicographically as ISO-8601) bound a claim; `at=None` includes everything.
- **Uncertain mapping.** `uncertain: true` keeps the claim but blocks consensus (e.g. an unknown stepping suffix).
- **Board vs silicon** are different `scope` values (`board`, `stepping`, `silicon`) — each scope has its own independent consensus; they never conflict with one another.

## Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/hardware-revisions/
```
