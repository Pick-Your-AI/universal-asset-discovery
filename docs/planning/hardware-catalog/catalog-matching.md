# Hardware Catalog Matching Specification (`UAD-E08-WP22-T01`)

- **Issue**: `#600` (`UAD-E08-WP22-T01`), Parent `#578` (`UAD-E08-WP22`), Subtask `#622` (`UAD-E08-WP22-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_hardware_catalog_matching/`](../../../packages/uad_hardware_catalog_matching/README.md)
- **Pointer Location (work item path)**: [`packages/hardware-matching/catalog-matching/README.md`](../../../packages/hardware-matching/catalog-matching/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/hardware-catalog/catalog-matching.json`](../../../tests/fixtures/uad/hardware-catalog/catalog-matching.json)
- **Dependencies**: catalog identity resolution (#278, ranking precedent), hardware aliases (#597, alias registry reused directly), PCI/USB/SMBIOS identifiers (#594/#595/#596), product model catalog (#532).

## Core Invariants

1. **Ordered Evidence-Backed Rules**: exact documented identifiers first (PCI vendor/device with exact subsystem, USB VID:PID, SMBIOS manufacturer+product, compared at full registered specificity), bounded aliases second, name-only equality third (never resolves), no candidate last. Every result carries `algorithm_revision` and a stable `explanation`.
2. **Exact, Ambiguous Or Unmatched, Deterministically**: one identifier subject resolves (`identifier_exact`, confidence 1.0); several models sharing an identifier stay `ambiguous` with method `shared_identifier` — tied candidates are never auto-merged; nothing matches returns `unresolved_unknown` and nothing is invented.
3. **SMBIOS Placeholders Never Match**: `To Be Filled By O.E.M.`, `Not Specified`, `Default string` and empty products resolve to `unmatched_placeholder` with method `smbios_placeholder`.
4. **Bounded Aliases With Collision And Expiry**: alias resolution delegates to the merged hardware aliases registry (#597): one owner resolves (`alias`, confidence 0.5), a collision returns every candidate (`alias_collision`), an expired alias stays recorded but unresolvable.
5. **Unconfirmed Revisions Never Auto-Merge**: a resolved match reports the model's `revision_status`; `unconfirmed` is flagged on the result and never merged.
6. **Read-Only Matching**: the matcher only reads the model catalog and alias registry; it never mutates or invents canonical records.
7. **Zero Unit Telemetry**: serial, unit, tenant and raw payload keys are refused with `forbidden_unit_or_tenant_identifier`; the PCI/USB/SMBIOS identifier vocabulary (vendor/device/product ids, manufacturer/product strings) is structural and exempt.

## Input Contract

`HardwareCatalogMatcher.apply(operation)` accepts operations with `target_collection: "hardware_catalog"`:

- `register_model`: `{model: {model_id, name, revision_status?, identifiers?: [{type: pci|usb|smbios_product, ...}]}}`
- `register_alias`: `{alias: <hardware aliases registry payload>}` — forwarded to the merged registry.
- `resolve_observation`: `{observation: {observation_id, name?, now?, pci?, usb?, smbios?}}`

Refusals: `invalid_model_shape`, `duplicate_model`, `invalid_revision_status`, `invalid_identifier_shape`, `invalid_observation_shape`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", match: {outcome, subject_id, candidates, method, confidence, algorithm_revision, explanation, [revision_status, revision_unconfirmed]}}` (resolve) or `{..., model}` / `{..., alias_id}` (registrations).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `HM-001` | PCI subsystem exact | `resolved`, `identifier_exact`, 1.0 |
| `HM-002` | PCI subsystem mismatch, same name | `needs_review`, `name_only` (never resolved) |
| `HM-003` | shared USB identifier | `ambiguous`, `shared_identifier`, both candidates |
| `HM-004` | SMBIOS placeholder product | `unmatched_placeholder`, `smbios_placeholder` |
| `HM-005` | SMBIOS product exact | `resolved`, `identifier_exact` |
| `HM-006` | single-owner alias | `resolved`, `alias`, 0.5 |
| `HM-007` | alias collision | `ambiguous`, `alias_collision`, both candidates |
| `HM-008` | plain name equality | `needs_review`, `name_only` |
| `HM-009` | unconfirmed revision | `resolved` with `revision_unconfirmed: true`, no merge |
| `HM-010` | tied PCI identifiers | `ambiguous`, no auto-merge |
| `HM-011` | unknown widget | `unresolved_unknown`, `no_candidate` |
| `HM-012` | expired alias | `unresolved_unknown` (unresolvable) |
| `HM-013` | serial/tenant keys | refused `forbidden_unit_or_tenant_identifier` |
| `HM-014` | user_data target | refused `forbidden_target_collection` |
| `HM-015` | unknown operation | refused `unknown_operation` |
| `HM-016` | identical replays | same outcome and explanation (determinism) |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Return exact, ambiguous or unmatched deterministically; unconfirmed revision and tied candidates do not auto-merge | `HM-001`..`HM-012`, `HM-016`; `test_tied_candidates_never_auto_merge`, `test_matching_never_mutates_catalog_records` | `pytest -q packages/uad_hardware_catalog_matching/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 16-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/hardware-catalog/catalog-matching.json` (16 cases) | `test_fixture_cases_replay` |
| Testing requirement: PCI subsystem exact, shared USB identifier, SMBIOS placeholder, and alias collision with reason codes | `HM-001`/`HM-002`, `HM-003`, `HM-004`, `HM-007` | `test_fixture_cases_replay` |
