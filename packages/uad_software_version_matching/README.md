# uad_software_version_matching — Software version matching contract

Matches observed version strings against catalog versions and builds under ecosystem rules (UAD-E10-WP17-T01, #726). Python 3.12+, standard library only.

Rules:

- Exact raw-string equality within one ecosystem matches a version; a matched version never implies an edition, build or architecture — builds stay candidates unless the observation names the build id or carries bundled build metadata.
- Partial strings (truncated display versions, missing Debian epochs) stay `variant_unspecified` without evidence; with the right evidence kind they enrich deterministically. Nothing is invented.
- Opaque ecosystems compare by exact raw equality only; unparseable strings never coerce.
- Comparison semantics come from the merged sibling comparator in package-identifiers.
- Installation, device, tenant and user keys are refused at any depth.

The work-item path `packages/software-matching/version-matching/` holds a pointer README only; this underscored package is the importable implementation.
