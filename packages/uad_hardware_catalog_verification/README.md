# uad_hardware_catalog_verification — Hardware catalog verification contract

Deterministic hardware catalog claim verification contract (`UAD-E08-WP26-T01`, `#604`). Python 3.12+, standard library only.

Key invariants:

- Publishes a claim checklist with reviewed sources, exact `Decimal` unit checks, explicit redistribution decisions, product and revision levels, and explicit unresolved fields.
- Every verified field carries exactly one eligible stable `evidence_locator` linked to an available, digest-verified, reviewed, license-cleared/synthetic source.
- Disputed claims, sample source digest changes (`source_digest_changed`), unavailable sources (`source_unavailable`), unapproved licenses (`unapproved_license`), and unsupported revision assertions (`unsupported_revision_assertion`) remain unresolved and block clean publication.
- `hardware_catalog` stores products, revisions, and provenance only — never individual unit serials, user/device observations, or tenant keys (`forbidden_unit_or_tenant_identifier`).
- Unproven specs and licensing states remain explicit; unapproved source bytes are refused (`unapproved_source_bytes`) and `source_bytes_published` is always `false`.

The work-item path `packages/hardware-matching/catalog-verification/` holds a pointer README only; this underscored package is the importable implementation.
