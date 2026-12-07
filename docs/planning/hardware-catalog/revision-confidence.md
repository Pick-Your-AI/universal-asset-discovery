# Revision Confidence Specification (`UAD-E08-WP23-T01`)

- **Issue**: `#601` (`UAD-E08-WP23-T01`), Parent `#579` (`UAD-E08-WP23`), Subtask `#623` (`UAD-E08-WP23-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_hardware_revision_confidence/`](../../../packages/uad_hardware_revision_confidence/README.md) (`e08_wp23_revision_confidence.py`)
- **Pointer Location (work item path)**: [`packages/hardware-matching/revision-confidence/README.md`](../../../packages/hardware-matching/revision-confidence/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/hardware-catalog/revision-confidence.json`](../../../tests/fixtures/uad/hardware-catalog/revision-confidence.json)
- **Dependencies**: Hardware revisions (`#532`), hardware catalog matching (`#600`), confidence and verification model (`#284`).

## Core Invariants & Thresholds

Revision match confidence is evaluated deterministically per `(model_id, scope)` from **exact identifier granularity**, **independent provenance**, and **contradicting evidence**, with explicit thresholds and rationale:

| Threshold | Value | Rationale |
| --- | --- | --- |
| `verified_min` | `0.90` | Requires exact revision identifier granularity (`0.60`), at least one independent `verified` provenance source (`+0.30`, `+0.10` for second independent verified source), explicit non-`unverified` `license_state`, zero uncertain claims, and zero contradictions. |
| `qualified_min` | `0.70` | Minimum confidence to qualify a revision match (`provisional` / `resolved_unverified` at `0.75` or `0.85` when backed by exact revision identifier plus unverified provenance or unverified license state; always sets `needs_review: true` and `auto_merge_allowed: false`). |
| `unverified_max` | `0.85` | Hard ceiling whenever `verification_state` or `license_state` is `unverified`; unproven specs and unverified licensing never reach `verified`. |
| `contradiction_cap` | `0.00` | Contradicting provenance sources (two tied sources claiming different revisions or disagreeing with the observed revision identifier) withhold consensus (`ambiguous_contradiction`) and never auto-merge. |
| `weak_model_only_cap` | `0.00` | Weak model-only facts (`name_only`, `alias_only`, or unresolved model) never qualify a revision (`disqualified_weak_model`). |
| `unknown_cap` | `0.00` | Missing, placeholder, uncertain, or expired revision evidence leaves revision `unknown_revision` (`0.00`) while `model_match.confidence` may remain `1.0`. |

Additional architectural constraints enforced by the contract:

1. **`hardware_catalog` Boundary & Privacy**: Unit serials, device UUIDs, tenant IDs, user IDs, hostnames, MAC/IP addresses, and raw payloads are refused (`forbidden_unit_or_tenant_identifier`), and non-catalog targets are refused (`forbidden_target_collection`).
2. **Unapproved Source Bytes**: Any input carrying `raw_source_bytes` / `source_bytes` / `unapproved_bytes` / `raw_payload` without `source_bytes_approved: true` is refused (`unapproved_source_bytes`), and raw bytes are never emitted.
3. **Scope Isolation**: `board`, `stepping`, and `silicon` scopes are evaluated independently; conflicts in `stepping` never degrade `board` revision confidence.
4. **Dependent Provenance Guard**: Claims with `derived_from` pointing to an already-counted claim or sharing `source_id` do not receive independent corroboration credit.
5. **Read-Only Evaluation**: `evaluate_revision_confidence` never mutates registered models, revisions, or provenance records.

## Input Contract

`RevisionConfidenceEngine.apply(operation)` accepts operations with `target_collection: "hardware_catalog"`:

- `register_model`: `{model: {model_id, name, identifiers?: [{type: pci|usb|smbios_product, ...}]}}`
- `register_revision`: `{revision: {revision_id, model_id, scope: board|stepping|silicon, revision_label, identifiers?: [{type: smbios_board_revision|pci_revision_id|cpuid_stepping|silicon_stepping, ...}]}}`
- `record_provenance`: `{claim: {model_id, scope, revision_label, source_id, source_claim_id, evidence, verification_state?, license_state?, observed_at?, valid_from?, valid_until?, uncertain?, derived_from?}}`
- `evaluate_revision_confidence`: `{observation: {observation_id, scope, now?, name?, alias?, model_identifiers?: [...], revision_identifier?: {...}, claimed_revision_label?}}`

Refusal reasons: `invalid_operation_shape`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unapproved_source_bytes`, `invalid_model_shape`, `duplicate_model`, `invalid_revision_shape`, `unknown_model`, `duplicate_revision`, `invalid_scope`, `invalid_identifier_shape`, `invalid_claim_shape`, `invalid_verification_state`, `invalid_license_state`, `invalid_observation_shape`, `unknown_operation`.

## Expected Output Shape

- **Accepted registration**: `{disposition: "accepted", reason: "ok", model|revision|claim: {...}}`
- **Accepted evaluation**:
  ```json
  {
    "disposition": "accepted",
    "reason": "ok",
    "model_match": {
      "model_id": "model-synth-board-1",
      "outcome": "resolved",
      "granularity": "exact_model_identifier",
      "confidence": 1.0
    },
    "revision_match": {
      "scope": "board",
      "outcome": "resolved",
      "revision_id": "rev-synth-board-2.1",
      "revision_label": "2.1",
      "confidence": 1.0,
      "confidence_tier": "verified",
      "granularity": "exact_revision_identifier",
      "verification_state": "verified",
      "license_state": "open",
      "qualified": true,
      "needs_review": false,
      "auto_merge_allowed": true,
      "tied_candidates": [],
      "provenance_sources": [],
      "contradicting_evidence": [],
      "thresholds": {},
      "algorithm_revision": "1.0.0",
      "rationale": []
    }
  }
  ```
- **Refused**: `{disposition: "refused", reason: "<refusal_code>", [forbidden_fields]}`

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Outcome & Disposition |
| --- | --- | --- |
| `RC-001-EXACT-BOARD-REVISION-VERIFIED` | Exact SMBIOS product + exact board revision `2.1` + 2 independent verified sources (`open`) | `accepted`: model `1.0`, revision `resolved` (`1.0`, `verified`, `qualified: true`, `auto_merge_allowed: true`) |
| `RC-002-EXACT-BOARD-REVISION-UNVERIFIED-SINGLE` | Exact board revision `1.4` + 1 unverified source (`license_state: unverified`) | `accepted`: model `1.0`, revision `resolved_unverified` (`0.75`, `provisional`, `needs_review: true`, `auto_merge_allowed: false`) |
| `RC-003-TWO-TIED-PROVENANCE-SOURCES` | Two tied provenance sources claiming `B0` vs `B2` in `stepping` scope | `accepted`: model `1.0`, revision `ambiguous_contradiction` (`0.0`, `conflicted`, `tied_candidates: [B0, B2]`, `qualified: false`) |
| `RC-004-UNKNOWN-STEPPING-HIGH-MODEL-CONFIDENCE` | Exact PCI model identifier without stepping identifier | `accepted`: model `resolved` (`1.0`), revision `unknown_revision` (`0.0`, `unknown`, `qualified: false`) |
| `RC-005-UNKNOWN-STEPPING-UNCERTAIN-TOKEN` | Exact PCI model identifier + uncertain stepping `A0-?` | `accepted`: model `resolved` (`1.0`), revision `unknown_revision` (`0.0`, `unknown`, `qualified: false`) |
| `RC-006-WEAK-MODEL-ONLY-NAME-NEVER-QUALIFIES` | Name-only model match even with board revision identifier | `accepted`: model `weak_model_only` (`0.0`), revision `disqualified_weak_model` (`0.0`, `qualified: false`) |
| `RC-007-WEAK-MODEL-ONLY-ALIAS-NEVER-QUALIFIES` | Alias-only model match (`0.5`) with claimed revision label | `accepted`: model `weak_model_only` (`0.5`), revision `disqualified_weak_model` (`0.0`, `qualified: false`) |
| `RC-008-DEPENDENT-PROVENANCE-NO-BOOST` | 1 verified primary source + 1 `derived_from` mirror source | `accepted`: revision `resolved` (`0.90`, `independent_source_count: 1`, no double-count boost) |
| `RC-009-UNVERIFIED-LICENSE-CAPS-BELOW-VERIFIED` | 2 independent sources with `license_state: unverified` | `accepted`: `resolved_unverified` (`0.85 <= unverified_max`, `provisional`, `needs_review: true`) |
| `RC-010-SCOPE-ISOLATION-BOARD-VS-STEPPING` | Conflicted `stepping` (`B0` vs `B2`) alongside verified `board` (`1.0`) | `accepted`: `board` `resolved` (`0.90`), `stepping` `ambiguous_contradiction` (`0.0`) |
| `RC-011-VALIDITY-WINDOW-EXPIRATION` | Provenance valid `2025-01-01`..`2025-12-31` evaluated at `2025-06-01` vs `2026-06-01` | `accepted`: in-window `resolved` (`0.90`); expired `unknown_revision` (`0.0`, `qualified: false`) |
| `RC-012-SOURCE-CORRECTION-RESOLVES-TIE` | `src-two` updates `claim-corr-2` from `B2` to `B0` | `accepted`: initially `ambiguous_contradiction` (`0.0`), after correction `resolved` (`1.0`) |
| `RC-013-UNCERTAIN-PROVENANCE-WITHHOLDS` | Provenance claim with `uncertain: true` | `accepted`: `unknown_revision` (`0.0`, `qualified: false`) |
| `RC-014-UNAPPROVED-SOURCE-BYTES-REFUSED` | Claim containing `raw_source_bytes` without approval | `refused`: `unapproved_source_bytes` |
| `RC-015-FORBIDDEN-UNIT-SERIAL-REFUSED` | Observation containing `unit_serial` and `tenant_id` | `refused`: `forbidden_unit_or_tenant_identifier` |
| `RC-016-WRONG-COLLECTION-REFUSED` | Operation targeting `user_data` | `refused`: `forbidden_target_collection` |
| `RC-017-UNKNOWN-OPERATION-REFUSED` | Unsupported operation `auto_promote_revision` | `refused`: `unknown_operation` |
| `RC-018-DETERMINISTIC-REPLAY` | Two identical `evaluate_revision_confidence` calls | `accepted`: identical `model_match` and `revision_match` payloads |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Weak model-only facts never qualify a revision; revision may remain unknown with high confidence at model level | `RC-004`, `RC-005`, `RC-006`, `RC-007` | `PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_hardware_revision_confidence/` |
| Spec names exact input contract, expected output shape, and evidence/disposition per fixture case | Input contract, output shape, and 18-row table above | Verified against `tests/fixtures/uad/hardware-catalog/revision-confidence.json` |
| Implementation passes named fixture cases and table-drives exact board revision, two tied provenance sources, and unknown stepping | `RC-001`..`RC-018`; `test_e08_wp23_fixture_cases_replay`, `test_e08_wp23_table_driven_core_scenarios` | `PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_hardware_revision_confidence/` |
