# E12-10 Synthetic Software Matching Fixtures (`UAD-E12-WP10-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for
[UAD-E12-WP10-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP10-T01-ST01.md) (#921),
verifying the contract in `docs/architecture/contracts/e12-10-matching-software.md`
against `services/ingest/matching/software/matching_software.py` (#902).

## Files

- `cases.json`: Synthetic catalog setup (`products`, `version_operations`, `alias_operations`)
  and matching scenarios covering:
  - Identical product titles across `flatpak`, Debian (`deb`), and Windows (`msi`) ecosystems
  - Identical product title + identical publisher across distinct ecosystems
  - Identical product title across distinct publishers within the same ecosystem (`deb`)
  - Exact `product_id` resolution, explicit `build_id` vs candidate-build preservation, and bundled build metadata
  - Alias exact matching and alias ambiguity (`conflict: true` without automatic linking)
  - Partial versions (`variant_unspecified` without evidence vs deterministic enrichment with `truncated_display` / `epoch_omission`)
  - Preserved `unconfirmed` license state and tenant-side `unit_identifiers` isolation
- `negative-controls.json`: Synthetic negative controls verifying:
  - `ObservationRefused` on missing required tenant/device/observation envelope fields
  - No automatic merge on shared display names across ecosystems or publishers
  - No silent coercion of `unconfirmed` license state, partial versions without evidence, or implicit build selection
  - No leakage of tenant/device/serial/installation identifiers into catalog queries
  - No cross-scope alias leakage (`release` alias never matches `product` lookup)
  - Catalog boundary refusals (`target_collection != "software_catalog"`, forbidden tenant/installation keys)

All product, publisher, tenant, device, version, build, and unit identifiers are strictly
synthetic placeholders (`"synthetic": true`), with zero live telemetry or credentials.
