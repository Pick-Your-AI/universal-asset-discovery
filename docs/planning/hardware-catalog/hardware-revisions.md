# E08-WP07: Hardware Revisions

Contract for `UAD-E08-WP07-T01` ([#532](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/532)). Tracks board/stepping/silicon revision identifiers with source scope, validity dates and uncertain mapping. `hardware_catalog` stores products, revisions and provenance — never individual unit serials or user/device observations. Unproven specs and licensing states stay explicit; unapproved source bytes are never published. Implementation: `schemas/hardware-catalog/hardware-revisions/hardware_revisions.py` (Python 3.12+ stdlib only, sibling-import free). Schema: `schemas/hardware-catalog/hardware-revisions/hardware-revisions.schema.json` (JSON Schema draft-07). Test suite: `schemas/hardware-catalog/hardware-revisions/test_hardware_revisions.py`. Fixtures: `tests/fixtures/uad/hardware-catalog/hardware-revisions.json`.

## 1. Model

- `RevisionClaim{revision, source, source_claim_id, scope, evidence, verification_state, license_state, observed_at, valid_from, valid_until, uncertain}` — every claim carries its source scope (`board`, `stepping`, `silicon`), explicit `unverified` states, an optional validity window and an `uncertain` flag for unresolved mappings.
- `HardwareRevisionLedger` — model-level ledger: `add_claim`, `claims`, `revisions`, `consensus_revision`, `to_document`, `documents`; `load_document`/`validate_document` for the versioned document.

## 2. Acceptance semantics

- **No default revision inferred from the first observed unit.** `consensus_revision(model, scope)` returns a revision only when every in-window claim for that scope agrees and none is `uncertain`; an empty claim list or a conflict yields `None`. Insertion order is irrelevant.
- **Parallel revision claims and conflicting sources survive.** Claims from different sources are stored side by side; both revisions remain in `revisions()` and in the document, and consensus is withheld.
- **Board versus silicon are distinct scopes.** Each scope has independent claims and consensus; a board revision never conflicts with a silicon stepping.
- **Source corrections.** Re-adding the same (`source`, `source_claim_id`) replaces that source's claim in place; other parallel claims survive.
- **Validity dates.** `valid_from`/`valid_until` (ISO date strings) bound a claim; `revisions`/`consensus` accept an `at` reference and exclude out-of-window claims; `at=None` includes everything.
- **Never store unit serials, users or tenants.** `find_forbidden_keys` rejects `serial`/`unit`/`user`/`tenant`/`device`/`owner`/`account`/`hostname`/`mac_address`/`ip_addr`/`email` key substrings on claims and documents (fail closed); the schema's `additionalProperties: false` enforces the same at the shape level.

## 3. Input contract, output shape and evidence

Input: a document `{schema_version: "1.0.0", product_model, revision_claims: [claim, ...]}` where `revision_claims` may be empty (model facts remain available when the revision is unknown). Output: the ledger document with the same shape; `revisions()` yields sorted unique revision strings, `consensus_revision()` yields a string or `None`. Evidence per case: each claim keeps its `evidence` string and `verification_state`; conflicting claims both appear in the document, so disposition is preserved rather than resolved.

## 4. Fixture cases (`tests/fixtures/uad/hardware-catalog/hardware-revisions.json`)

| Case | Asserts |
| --- | --- |
| `hr-01-two-steppings` | B0 + B2 steppings from two sources both survive; consensus `None` |
| `hr-02-unknown-suffix` | `A0-?` with `uncertain: true` survives; consensus `None` |
| `hr-03-board-versus-silicon` | board `1.0` and silicon `C0` each keep their own consensus; no cross-scope conflict |
| `hr-04-source-correction` | same source claim id re-claimed `S → T`; one claim remains, consensus `T` |
| `hr-05-validity-window` | in-window claim included at `2025-06-01`; excluded at `2026-06-01` (consensus `None`) |
| `hr-06-unknown-revision-model-facts` | empty claims: model name kept, no revision, no inferred default |
| `hr-07-forbidden-unit-serial` | `unit_serial` key refused (`forbidden keys`) |

## 5. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/hardware-revisions/
```

Runs the full table-driven suite offline on synthetic data only.
