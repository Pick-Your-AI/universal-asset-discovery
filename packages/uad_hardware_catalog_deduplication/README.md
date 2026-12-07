# uad_hardware_catalog_deduplication — Hardware catalog deduplication contract

Deterministic, reversible, source-backed hardware catalog deduplication contract (`UAD-E08-WP24-T01`, #602). Python 3.12+, standard library only.

Key invariants:

- Stages reversible product merge proposals using compatible documented identifiers (PCI, USB, SMBIOS product) and source-backed equivalence (`equivalent_identifier`, `manufacturer_errata`, `alias_rebrand`, `duplicate_feed`).
- Ties (`tied_candidates`) and differing revision claims (`differing_revision_claims`) prevent automatic merges.
- Accepted merges preserve the source product record, successor/alias redirects, and impacted historical references without losing observations or provenance.
- Rollback (`rollback_merge`) reverts redirects and restores the source product while keeping historical references valid and recording an immutable audit entry.
- Unproven specs and licensing states remain explicit; unapproved source bytes (`unapproved_source_bytes`) and unit/device/tenant identifiers (`forbidden_unit_or_tenant_identifier`) are refused at any depth.

The work-item path `packages/hardware-matching/catalog-deduplication/` holds a pointer README only; this underscored package is the importable implementation.
