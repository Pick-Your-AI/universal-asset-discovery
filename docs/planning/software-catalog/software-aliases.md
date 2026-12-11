# Software Aliases Specification (`UAD-E10-WP15-T01`)

- **Issue**: `#724` (`UAD-E10-WP15-T01`), Parent `#703` (`UAD-E10-WP15`), Subtask `#745` (`UAD-E10-WP15-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_software_aliases/`](../../../packages/uad_software_aliases/README.md)
- **Pointer Location (work item path)**: [`packages/software-matching/software-aliases/README.md`](../../../packages/software-matching/software-aliases/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/software-catalog/software-aliases.json`](../../../tests/fixtures/uad/software-catalog/software-aliases.json)
- **Dependency**: software product catalog (#668) — alias records reference product ids from that contract.

## Core Invariants

1. **Qualified Alternate Names**: every alias carries an ecosystem, publisher, language and product/release/package scope plus its source, claim origin and recorded time. The raw alias string is preserved exactly.
2. **Whitespace And Case Normalization Only**: matching normalizes case and whitespace (`normalize_display_name`); punctuation, hyphens and separators are never normalized away, and identity is never merged from a normalized name.
3. **Ambiguity Is Preserved, Never Auto-Linked**: the same normalized alias on several products — identical package display names from conflicting publishers, or two forks sharing a package name — returns the candidate products with `conflict: true`. No automatic link is ever created.
4. **Scope And Ecosystem Qualify Matches**: a release-scoped alias never matches a product-scoped query and vice versa; an ecosystem-filtered query sees only that ecosystem's aliases.
5. **Vendor Renames Stay One Product**: old and new vendor spellings of one product resolve to the same single-product match.
6. **Claim Origins Distinct**: aliases carry `submitted` / `observed` / `inferred` origins; anything else is refused.
7. **Software Catalog Never Stores Installations**: installation, device, tenant, user and serial keys are refused at any depth with `forbidden_installation_or_tenant_data`.

## Input Contract

`SoftwareAliasRegistry.apply(operation)` accepts operations with `target_collection: "software_catalog"`:

- `register_alias`: `{product_id, alias, ecosystem?, publisher_id?, language?, scope?, claim_origin, source_id, recorded_at}`
- `match_alias`: `{alias, scope?, ecosystem?}`

Refusals: `invalid_alias_shape`, `invalid_alias_scope`, `invalid_claim_origin`, `duplicate_alias`, `forbidden_target_collection`, `forbidden_installation_or_tenant_data`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: {alias: {...}}}` (register), `{..., match: {outcome: matched|unmatched|candidates, product_id?, candidates, conflict}}` (match).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `SA-001` | qualified alias registered | `accepted` / `ok` | Scope, origin, source, normalized name. |
| `SA-002` | whitespace/case query | `accepted` / `ok` | Matched same product. |
| `SA-003` | vendor rename alias | `accepted` / `ok` | Second spelling recorded. |
| `SA-004` | identical display name, other publisher | `accepted` / `ok` | Both aliases kept. |
| `SA-005` | ambiguous match | `accepted` / `ok` | Candidates with conflict, no link. |
| `SA-006` / `SA-007` | two forks, same package name | `accepted` / `ok` | Both fork aliases kept. |
| `SA-008` | fork match | `accepted` / `ok` | Both fork candidates, conflict true. |
| `SA-009`..`SA-011` | release-scoped alias; product vs release queries | `accepted` / `ok` | Scope qualifies; mismatched scope unmatched. |
| `SA-012` | ecosystem-filtered query | `accepted` / `ok` | Matches only the rpm alias. |
| `SA-013` | unknown alias | `accepted` / `ok` | Unmatched with empty candidates. |
| `SA-014` | claim origin outside vocabulary | `refused` / `invalid_claim_origin` | Closed origin vocabulary. |
| `SA-015` | duplicate alias | `refused` / `duplicate_alias` | One record per product+alias+scope. |
| `SA-016` / `SA-017` | install keys, nested | `refused` / `forbidden_installation_or_tenant_data` | Zero install state, any depth. |
| `SA-018` | user_data target | `refused` / `forbidden_target_collection` | Collection boundary. |
| `SA-019` | scope outside vocabulary | `refused` / `invalid_alias_scope` | Closed scope vocabulary. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Alias-only matches with conflicting publishers return candidates, not an automatic link | `SA-004`/`SA-005`, `SA-006`..`SA-008`; `test_alias_only_matches_with_conflicting_publishers_never_link` | `pytest -q packages/uad_software_aliases/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 19-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/software-catalog/software-aliases.json` (19 cases) | `test_fixture_cases_replay` |
| Testing requirement: whitespace/case normalization, vendor rename, forks and identical package display names | `SA-002`, `SA-003`, `SA-006`..`SA-008`, `SA-004`; `test_normalization_is_whitespace_and_case_only`, `test_ambiguity_is_preserved_not_merged` | `test_fixture_cases_replay` |
