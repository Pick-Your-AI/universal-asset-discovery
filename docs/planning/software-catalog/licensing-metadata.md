# Licensing Metadata Specification (`UAD-E10-WP13-T01`)

- **Issue**: `#722` (`UAD-E10-WP13-T01`), Parent `#701` (`UAD-E10-WP13`), Subtask `#743` (`UAD-E10-WP13-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Contract Directory**: [`schemas/software-catalog/licensing-metadata/`](../../../schemas/software-catalog/licensing-metadata/README.md) — zero `__init__.py` (flat unique basenames)
- **Synthetic Fixture**: [`tests/fixtures/uad/software-catalog/licensing-metadata.json`](../../../tests/fixtures/uad/software-catalog/licensing-metadata.json)
- **Dependencies**: #668 (software product catalog), #715 (software builds).

## Core Invariants

1. **Declared claims stay separate from conclusions**: a claim records the declared license, origin, attribution, source revision and license-text reference; a review writes `concluded_review` separately and never mutates the declaration.
2. **Public access is not a grant**: `public_access: true` never produces an approved decision. Every record starts `held`; only an explicit reviewed `set_decision` changes it.
3. **Unknown or custom licenses hold decisions**: no auto-approval exists. Source text (`claim_text_ref`) and claim (`source_revision`, attribution) remain traceable.
4. **A marketing label is not a license**: labels record `license_kind: marketing_label_only` and keep the decision held.
5. **Origins stay distinct**: `source` is `submitted`, `observed` or `inferred`; three claims for one product keep separate records.
6. **No device installations in software_catalog**: tenant, device, install, serial and user keys are refused at any depth (`forbidden_keys_found`).

## Input Contract

`LicensingStore.apply(operation)` accepts:

- `submit_claim`: `{license_claim_id, product_id, source, declared_license, public_access, attribution?, source_revision?, claim_text_ref?}`
- `record_review`: `{license_claim_id, reviewer, at, concluded, attribution?}` — one review per claim
- `set_decision`: `{license_claim_id, decision, reason, actor, at}` — requires a prior review
- `view_claim`: `{license_claim_id}` — returns the claim plus `public_access_is_not_a_grant: true`

Refusals: `invalid_shape`, `invalid_source`, `invalid_license_kind`, `invalid_decision`, `duplicate_claim`, `duplicate_review`, `unknown_claim`, `decision_without_review`, `forbidden_keys_found`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", claim: <record>}` (view adds `public_access_is_not_a_grant`).
- **Refused**: `{disposition: "refused", reason: <refusal_code>[, keys: [...]]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `LM-001` | declared MIT | accepted; decision held |
| `LM-002` | public access true | decision held; `public_access_is_not_a_grant` |
| `LM-003` | three origins, one product | three distinct claims |
| `LM-004` | declared MIT, concluded custom | declaration untouched; conclusion separate; held |
| `LM-005` | unknown license | held; text ref and revision traceable |
| `LM-006` | missing license | kind missing; held |
| `LM-007` | marketing label only | kind marketing_label_only; held |
| `LM-008` | review then approved | decision approved |
| `LM-009` | decision without review | `decision_without_review` |
| `LM-010` | `installed_count` key | `forbidden_keys_found` |
| `LM-011` | nested tenant/serial keys | `forbidden_keys_found` |
| `LM-012` | attribution + revision | both traceable in view |
| `LM-013` | guessed source | `invalid_source` |
| `LM-014` | review matches declared | still held (no auto-approval) |
| `LM-015` | explicit denial | decision denied |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Unknown or custom license holds redistribution decisions; source text and claim remain traceable | `LM-004`, `LM-005`, `LM-015`; `test_unknown_license_traceability` | `pytest -q schemas/software-catalog/` |
| Spec names the exact input contract, expected output shape and evidence/disposition per case | Sections above; 15-row evidence table | Reviewer diff against the fixture |
| Implementation passes the named fixture cases | `tests/fixtures/uad/software-catalog/licensing-metadata.json` (15 cases) | `test_fixture_cases_replay` |
| Testing requirement: declared MIT vs source custom, missing license, marketing label; no auto-approval | `LM-004`, `LM-006`, `LM-007`, `LM-014`; dedicated tests `test_declared_mit_vs_source_custom_license`, `test_missing_license_and_marketing_label_hold_decisions` | `pytest -q schemas/software-catalog/` |
