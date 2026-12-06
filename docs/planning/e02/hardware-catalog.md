# E02 planning: universal hardware catalog model (#239, UAD-E02-WP04-T01)

Dependency: [UAD-E02-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/235) (three-collection contract). Deliverable: [`schemas/hardware-catalog/universal-hardware-catalog-model/`](../../../schemas/hardware-catalog/universal-hardware-catalog-model/README.md).

## Scope

Vendor, product and revision, plus specification provenance (published or measured), kept apart from devices; no unit serials. Out of scope: PostgreSQL tables, catalog ingestion and source-to-unit conversion, the manufacturer/family/model catalog work (#527, #528, #529), corrections and merges.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Composite unique keys or governed aliases | README "Entities and composite keys"; cases `duplicate-title-same-vendor`, `identifier-mapped-twice`, `duplicate-revision-label`, `ambiguous-alias-in-vendor` |
| Normalized units | README unit table; `test_every_spec_uses_the_normalized_unit`; case `frequency-not-in-hz` |
| Unknown fields | `test_unknown_values_are_explicit_rows`; cases `null-value-not-marked-unknown`, `unknown-status-with-value`, `required-spec-missing`, `unresolved-revision-with-guessed-label` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/hardware-catalog.json`: valid catalog plus 22 negative cases; `test_catalog_valid_and_every_negative_case_rejected` |
| Testing requirement: equal model titles across vendors and distinct revisions without copying serials | `test_equal_titles_across_vendors_are_distinct_products`, `test_distinct_revisions_of_one_product`, `test_no_serials_anywhere_in_the_catalog`; leak cases |

## Decisions for review

1. Products are unique by vendor and title; identifiers and aliases are governed (one target each).
2. Unknown revisions and specification values are explicit (`unresolved`, `unknown`), never guessed.
3. Evidence must be `cleared` with terms, or `synthetic`. This follows decision 5A as proposed locally; 5A is not accepted on `main` yet.
4. SMBIOS identifiers are limited to product-level manufacturer and product strings.

## Follow-up

- Accept or change decision 5A with the maintainers.
- PostgreSQL tables for `hardware_catalog`.
- Corrections and merges that keep stable IDs and history.
