# uad_software_product_matching — Software product matching contract

Resolves installation observations to optional catalog products (UAD-E10-WP16-T01, #725). Python 3.12+, standard library only.

Resolution order is deterministic:

1. Exact ecosystem identity keys (high confidence)
2. Verified publisher plus normalized name (medium)
3. Curated cross-ecosystem mappings (medium); unmapped cross-ecosystem keys stay unresolved
4. Scoped aliases via the merged software aliases registry (low)
5. Spoofed names report a mismatch, never an automatic link
6. Unmatched installations return product_id null — nothing is invented

The matcher only reads catalog and alias registries; it never mutates canonical catalog records. Installation, device, tenant and user keys are refused at any depth.

The work-item path `packages/software-matching/product-matching/` holds a pointer README only; this underscored package is the importable implementation.
