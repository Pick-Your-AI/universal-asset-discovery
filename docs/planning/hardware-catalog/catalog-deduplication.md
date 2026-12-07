# Hardware Catalog Deduplication Specification (`UAD-E08-WP24-T01`)

- **Issue**: `#602` (`UAD-E08-WP24-T01`), Parent `#580` (`UAD-E08-WP24`), Subtask `#624` (`UAD-E08-WP24-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_hardware_catalog_deduplication/`](../../../packages/uad_hardware_catalog_deduplication/README.md) (`e08_wp24_catalog_deduplication.py`)
- **Pointer Location (work item path)**: [`packages/hardware-matching/catalog-deduplication/README.md`](../../../packages/hardware-matching/catalog-deduplication/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/hardware-catalog/catalog-deduplication.json`](../../../tests/fixtures/uad/hardware-catalog/catalog-deduplication.json)
- **Dependencies**: catalog matching (`#600`), hardware aliases (`#597`), hardware revisions (`#532`), product model catalog (`#529`).

## Core Invariants

1. **Reversible Staged Merges With Compatible Identifiers**: merges are staged (`stage_merge`) with source-backed equivalence evidence (`equivalent_identifier`, `manufacturer_errata`, `alias_rebrand`, `duplicate_feed`) and compatible PCI/USB/SMBIOS identifiers, never blindly collapsed by display name.
2. **Ties And Differing Revision Claims Prevent Automatic Merges**: `auto_merge` refuses tied candidates (`tied_candidates`) and differing or unconfirmed revision claims (`differing_revision_claims`); `stage_merge` also refuses conflicting identifiers (`conflicting_identifiers`), contradictory manufacturers without rebrand/errata evidence (`conflicting_manufacturer`), and differing revision claims.
3. **Successor/Alias Redirects And Impacted References Preserved**: accepted merges retain the source product record (`status: "merged"`, `successor_id`), establish successor redirects and alias redirects, and track impacted historical catalog references so observations and references trace to `canonical_id` without losing provenance.
4. **Cycle-Checked Redirects And Audit-Logged Rollback**: direct and transitive redirect loops are refused (`redirect_cycle`). `rollback_merge` removes active redirects and alias redirects, restores the source product (`status: "active"`), preserves all historical references, and records an immutable rollback entry.
5. **Explicit Unproven Specs, Licensing States, And No Source Bytes**: unproven specs keep `verification_state` (`unverified` / `unknown`) explicit; publishing requires `license_state` in `{"cleared", "synthetic"}` (`unapproved_license_state` otherwise); raw/unapproved source byte keys are refused (`unapproved_source_bytes`).
6. **Collection Boundary (`hardware_catalog` only)**: unit serials, device UUIDs/observations, tenant/user keys, and non-PCI `device_id` fields are refused at any depth with `forbidden_unit_or_tenant_identifier`.

## Input Contract

`HardwareCatalogDeduplicator.apply(operation)` accepts operations with `target_collection: "hardware_catalog"`:

- `register_product`: `{product: {product_id, name, manufacturer_id, identifiers?, revision?: {label, status, scope}, specs?: [{name, value, unit?, verification_state, source_id?}], license_state?, published?, provenance?}}`
- `publish_product`: `{product_id, curated_by, curated_at}`
- `register_alias`: `{alias: {alias_id, raw_form, target_id, source_id, recorded_at}}`
- `register_reference`: `{reference: {reference_id, product_id, reference_kind, source_id, recorded_at}}`
- `stage_merge`: `{source_id, target_id, candidate_ids?, evidence: {kind, source_id, recorded_at, license_state?, verification_state?, note?}}`
- `accept_merge`: `{merge_id, approved_by, approved_at}`
- `auto_merge`: `{source_id, target_id?, candidate_ids?, approved_by?, approved_at, evidence}`
- `apply_redirect`: `{source_id, target_id}`
- `rollback_merge`: `{merge_id, rolled_back_by, rolled_back_at, reason}`
- `resolve_reference`: `{reference_id}` | `{alias_id}` | `{product_id}`
- `trace_merge`: `{merge_id}`

Refusals: `invalid_operation_shape`, `invalid_product_shape`, `invalid_license_state`, `unapproved_license_state`, `product_id_conflict`, `invalid_publish_shape`, `unknown_product`, `invalid_alias_shape`, `duplicate_alias_id`, `invalid_reference_shape`, `duplicate_reference_id`, `invalid_merge_shape`, `missing_evidence`, `tied_candidates`, `conflicting_manufacturer`, `conflicting_identifiers`, `differing_revision_claims`, `redirect_cycle`, `invalid_accept_shape`, `unknown_merge`, `invalid_merge_state`, `invalid_redirect_shape`, `invalid_rollback_shape`, `already_rolled_back`, `invalid_lookup_shape`, `unknown_reference`, `unknown_alias`, `forbidden_target_collection`, `unapproved_source_bytes`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok" | "duplicate", ...}` — carrying `product` / `alias` / `reference` (registrations), `merge_id`, `status`, `impacted_references`, `impacted_aliases` (staging), `canonical_id`, `redirect`, `alias_redirects` (acceptance/auto-merge), `rollback_id`, `restored_product_id`, `preserved_references` (rollback), or `redirect_chain`, `trace`, `rollbacks` (resolution/tracing).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [candidates | forbidden_fields | source_revision | target_revision]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `CD-001` | Exact duplicate re-import & mutated conflict | `accepted`/`duplicate`, then `refused`/`product_id_conflict` | Idempotent exact import; no silent overwrite |
| `CD-002` | Equivalent PCI merge staged, accepted, resolved, traced | `staged` -> `accepted`, `canonical_id: prod-synth-tgt-1`, `preserved: true` | Successor/alias redirects and impacted references traced |
| `CD-003` | Unambiguous equivalent USB `auto_merge` | `accepted`/`ok`, `canonical_id: prod-synth-usb-b` | Equivalent duplicate auto-merges cleanly when unambiguous |
| `CD-004` | Conflicting PCI device IDs (`2805` vs `2806`) | `refused`/`conflicting_identifiers` | Conflicting identifiers prevent merge |
| `CD-005` | Differing manufacturer without/with `alias_rebrand` | `refused`/`conflicting_manufacturer`, then `accepted`/`ok` | Source-backed rebrand evidence required |
| `CD-006` | Multiple active products sharing USB VID:PID | `refused`/`tied_candidates` with both candidates | Ties prevent automatic merge |
| `CD-007` | Differing or unconfirmed stepping claims (`B0` vs `B2`, unconfirmed) | `refused`/`differing_revision_claims` | Differing revision claims prevent automatic merge |
| `CD-008` | Direct 2-node redirect loop (`A -> B -> A`) | `refused`/`redirect_cycle` | Cycle detection on direct loops |
| `CD-009` | Transitive 3-node redirect loop (`A -> B -> C -> A`) | `refused`/`redirect_cycle` | Cycle detection on transitive loops |
| `CD-010` | Accepted merge rolled back with historical reference & alias | `rollback_merge` restores `prod-synth-rb-src`; repeat refused `already_rolled_back` | Rollback restores source & keeps historical references valid |
| `CD-011` | Unverified spec & unverified vs cleared license publication | `unapproved_license_state` refused; cleared publishes with `unverified` spec intact | Explicit unproven specs and licensing states |
| `CD-012` | `raw_source_bytes` in payload | `refused`/`unapproved_source_bytes` | Unapproved source bytes never published |
| `CD-013` | `unit_serial`, nested `tenant_id`, non-PCI `device_id` | `refused`/`forbidden_unit_or_tenant_identifier` | Zero unit/tenant telemetry in `hardware_catalog` |
| `CD-014` | `user_data` target, missing evidence, unknown op | `forbidden_target_collection`, `missing_evidence`, `unknown_operation` | Collection & evidence boundaries enforced |
| `CD-015` | SMBIOS placeholder `"To Be Filled By O.E.M."` | `refused`/`invalid_product_shape` | SMBIOS placeholders rejected |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Ties and differing revision claims prevent automatic merges; accepted merge can be traced without losing observations | `CD-002`, `CD-006`, `CD-007`; `test_ties_and_differing_revisions_prevent_auto_merge`, `test_accepted_merge_preserves_source_and_references` | `PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_hardware_catalog_deduplication/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract, output shape, and 15-row fixture table above | Reviewer diff against `catalog-deduplication.json` |
| The implementation passes the named fixture cases | `tests/fixtures/uad/hardware-catalog/catalog-deduplication.json` (15 cases) | `test_fixture_cases_replay` |
| Testing requirements: equivalent duplicates, conflicting IDs, cyclic redirects, rollback with historical references | `CD-001`..`CD-004`, `CD-008`..`CD-010`; dedicated unit tests | `test_e08_wp24_catalog_deduplication.py` |
