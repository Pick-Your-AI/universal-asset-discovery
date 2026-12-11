# Software Product Matching Specification (`UAD-E10-WP16-T01`)

- **Issue**: `#725` (`UAD-E10-WP16-T01`), Parent `#704` (`UAD-E10-WP16`), Subtask `#746` (`UAD-E10-WP16-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_software_product_matching/`](../../../packages/uad_software_product_matching/README.md)
- **Pointer Location (work item path)**: [`packages/software-matching/product-matching/README.md`](../../../packages/software-matching/product-matching/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/software-catalog/product-matching.json`](../../../tests/fixtures/uad/software-catalog/product-matching.json)
- **Dependencies**: software product catalog (#668, product/publisher view), software versions (#714, ecosystem vocabulary), package identifiers (#718), software aliases (#724, alias registry reused directly), universal software catalog model (#241, named gate stand-ins).

## Core Invariants

1. **Deterministic Resolution Order**: exact ecosystem identity keys first, verified publisher plus normalized name second, curated cross-ecosystem mappings third, scoped aliases fourth. Every result carries a stable explanation string, alternatives with methods and confidence levels, and the `match_revision`.
2. **Cross-Ecosystem Matches Require Curated Mapping**: an identity key whose ecosystem differs from the installation ecosystem resolves only through an explicit curated mapping (source required); without one the outcome is `cross_ecosystem_unmapped`.
3. **Read-Only Matching**: the matcher reads catalog, publisher and alias registries and never invents or mutates canonical catalog records. An installed package with no catalog product resolves to `unmatched` with `product_id: null`.
4. **Ambiguity Preserved**: exact-key conflicts and alias conflicts return `ambiguous` with all candidates; alias-only ambiguity is inherited from the #724 registry semantics.
5. **Spoofed Names Never Auto-Link**: a publisher claim naming a known publisher that differs from the name-resolved product's publisher reports `spoofed_name_mismatch` with candidates listed and `product_id: null`.
6. **Zero Install State**: installation observations carry only catalog-safe fields (title, ecosystem, publisher claim, identity keys, version); installation, device, tenant, user and serial keys are refused at any depth.

## Input Contract

`SoftwareProductMatcher.apply(operation)` accepts operations with `target_collection: "software_catalog"`:

- `register_product`: `{product: {product_id, publisher_id, title, product_kind?, identity_keys?: [{ecosystem, key}]}}`
- `register_publisher`: `{publisher_id, verified}`
- `register_curated_mapping`: `{from_ecosystem, to_ecosystem, key, product_id, source_id}`
- `register_alias`: forwards to the merged software aliases registry (#724).
- `resolve_installation`: `{installation: {title, ecosystem?, publisher_claim?, identity_keys?: [{ecosystem, key}], version?}}`

Refusals: `invalid_product_shape`, `duplicate_product`, `invalid_publisher_shape`, `invalid_mapping_shape`, `curation_required`, `invalid_installation_shape`, `forbidden_target_collection`, `forbidden_installation_or_tenant_data`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", match: {outcome, product_id, candidates, alternatives: [{product_id, method, confidence}], confidence, match_revision, explanation}}` (resolve) or `{..., product/publisher}` (registrations).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `PM-001` | exact npm identity key | `matched`, `identity_exact`, high |
| `PM-002` | two products share an exact key | `ambiguous` with both candidates |
| `PM-003` | verified publisher + normalized name | `matched`, `publisher_verified_name`, medium |
| `PM-004` | bare common name, unknown publisher claim, alias | `matched`, `alias`, low |
| `PM-005` | scoped npm alias vs deb query | npm `matched`; deb `unmatched` |
| `PM-006` | cross-ecosystem key without mapping | `cross_ecosystem_unmapped`, product_id null |
| `PM-007` | cross-ecosystem with curated mapping | `matched`, `curated_mapping` |
| `PM-008` | multi-platform bundle (npm+deb identity) | `matched`, `identity_exact` |
| `PM-009` | fork and upstream share an alias | `ambiguous` with both candidates |
| `PM-010` | spoofed publisher claim | `spoofed_name_mismatch`, product_id null |
| `PM-011` | installed package with no catalog product | `unmatched`, product_id null, no invention |
| `PM-012` | install/device keys | refused `forbidden_installation_or_tenant_data` |
| `PM-013` | user_data target | refused `forbidden_target_collection` |
| `PM-014` | unknown operation | refused `unknown_operation` |
| `PM-015` | unverified publisher claim | `unmatched` (never trusted) |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Cross-ecosystem matches require curated mapping; exact and ambiguous outcomes have stable explanations | `PM-006`/`PM-007`, `PM-001`/`PM-002`; `test_explanations_are_stable_across_replays` | `pytest -q packages/uad_software_product_matching/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 15-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/software-catalog/product-matching.json` (15 cases) | `test_fixture_cases_replay` |
| Testing requirement: scoped npm, bare common name, ambiguous publisher and installed package with no catalog product | `PM-005`, `PM-004`, `PM-002`/`PM-009`, `PM-011`; plus multi-platform bundle, fork, spoofed name (`PM-008`/`PM-009`/`PM-010`) | `test_fixture_cases_replay` |
