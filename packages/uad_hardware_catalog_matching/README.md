# uad_hardware_catalog_matching — Hardware catalog matching contract

Deterministic, evidence-backed matching of hardware observations to catalog models (UAD-E08-WP22-T01, #600). Python 3.12+, standard library only.

Ranking order:

1. Exact documented identifiers (PCI vendor/device + exact subsystem, USB VID:PID, SMBIOS manufacturer+product) at full specificity — confidence 1.0
2. Bounded hardware aliases via the merged hardware aliases registry — confidence 0.5
3. Name-only equality never resolves (needs_review)
4. No candidate stays unresolved — nothing is invented

Shared identifiers and alias collisions return every candidate; tied candidates are never auto-merged. SMBIOS placeholders never match; unconfirmed revisions are reported, never merged. The matcher only reads the catalog and alias registries.

The work-item path `packages/hardware-matching/catalog-matching/` holds a pointer README only; this underscored package is the importable implementation.
