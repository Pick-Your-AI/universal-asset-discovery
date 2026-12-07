# uad_hardware_catalog_corrections — Hardware catalog corrections contract

Deterministic, scoped, peer-reviewed hardware catalog corrections contract (`UAD-E08-WP25-T01`, `#603`). Python 3.12+, standard library only.

Key invariants:

- Scoped, peer-reviewed correction events (`propose_correction` -> `review_correction` -> `apply_correction`) supersede erroneous catalog claims as new immutable claim versions without mutating prior lineage records.
- Synthetic authority roles (`catalog_viewer`, `catalog_contributor`, `catalog_reviewer`, `catalog_steward`) enforce least privilege and two-person peer review (`self_review_forbidden`, `peer_review_required`).
- Optimistic version concurrency (`expected_version`) ensures concurrent edits and stale correction versions fail safely (`stale_correction_version`).
- Contradictory revised sources (`contradictory_revised_source`) and source date regressions (`source_date_regression`) are refused without silently overwriting conflicting evidence.
- Steward-authorized `rollback_correction` appends a restorative claim version and immutable rollback audit entry while keeping superseded and reverted versions traceable.
- Unproven specs and licensing states remain explicit; unapproved source bytes (`unapproved_source_bytes`) and unit/device/tenant identifiers (`forbidden_unit_or_tenant_identifier`) are refused at any depth.

The work-item path `packages/hardware-matching/catalog-corrections/` holds a pointer README only; this underscored package is the importable implementation.
