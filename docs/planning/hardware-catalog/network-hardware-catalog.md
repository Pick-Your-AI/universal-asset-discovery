# Network Hardware Catalog Specification (`UAD-E08-WP13-T01`)

- **Issue**: `#591` (`UAD-E08-WP13-T01`), Parent `#569` (`UAD-E08-WP13`), Subtask `#613` (`UAD-E08-WP13-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/network-hardware-catalog/schema.v1.json`](../../../schemas/hardware-catalog/network-hardware-catalog/schema.v1.json)
- **Implementation**: [`schemas/hardware-catalog/network-hardware-catalog/e08_wp13_network_hardware_catalog.py`](../../../schemas/hardware-catalog/network-hardware-catalog/e08_wp13_network_hardware_catalog.py)
- **Test Suite**: [`schemas/hardware-catalog/network-hardware-catalog/test_e08_wp13_network_hardware_catalog.py`](../../../schemas/hardware-catalog/network-hardware-catalog/test_e08_wp13_network_hardware_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json)
- **Dependencies**: Hardware taxonomy (`#526`), Product model catalog (`#529`)

## Core Invariants

1. **Controller Chips vs. Adapters vs. Board Products**: Silicon network controllers (`controller_chip`, `hw.class.network.controller_chip`) are distinct catalog entities from physical network adapters (`network_adapter`, `hw.class.network.adapter`) and optional board products (`board_product`, `hw.class.network.board_product`). Multiple adapter or board products can share one `controller_id` while exposing completely different `advertised_ports`, `form_factor`, and `advertised_modes`.
2. **Source-Specific Maximums Preserved**: Every maximum throughput or rate claim in `source_maximums` records `{metric, value, unit, scope, source_id, recorded_at, verification_state}`. Claims from distinct sources survive in parallel without collapsing or overwriting one another, and `controller_silicon` maximums remain separate from `product_advertised` maximums.
3. **Explicit Unproven Specs & Claimed Wi-Fi Bands**: Each entry in `claimed_wifi_bands` (`2.4GHz`, `5GHz`, `6GHz`, `60GHz`) and `spec_claims` carries `verification_state` in `{"verified", "unverified", "unknown"}`. Omitted verification states default to `"unverified"`, and unresolved hardware revisions remain `revision_status: "unresolved"`, `revision_id: null`.
4. **MAC-Like Data Quarantine**: Any MAC-48 or EUI-64 pattern (colon, hyphen, or Cisco dot notation) or MAC/BSSID key (`mac_address`, `mac`, `bssid`, `permanent_mac`, `burned_in_address`, `bia`, `if_phys_address`, `ether_addr`) at any nesting depth is routed to `disposition: "quarantined"` (`reason: "quarantined_mac_like_data"`). The quarantine record stores only redacted field paths (`redacted_placeholder: "[REDACTED_MAC_LIKE]"`, `admitted_to_catalog: false`) and never admits MAC values into `controllers` or `products`.
5. **No SSIDs or Observed Link Speeds as Specs**: Keys or `spec_claims` fields for `ssid`, `essid`, `wifi_ssid`, `network_ssid`, `observed_link_speed`, `observed_speed_mbps`, `current_link_speed`, `negotiated_link_speed`, `observed_rssi`, `rx_bitrate`, `tx_bitrate`, or IP addresses are refused with `forbidden_observation_spec`.
6. **Collection Boundary & Decision 5A Licensing**: Only `target_collection: "hardware_catalog"` is accepted. Unit serials, device UUIDs, tenant IDs, installation keys, and `raw_value`/`raw_payload` are refused at any depth with `forbidden_unit_or_tenant_identifier`. Unapproved license states (`unapproved_proprietary`, `unknown_license`, `restricted_scrape`), `rights_cleared != true`, `raw_source_bytes`, or `publish_source_bytes: true` are refused with `unapproved_source_bytes_or_license`. Published records always retain `source_bytes_published: false`.

## Input Contract

`NetworkHardwareCatalogStore.apply(operation)` requires `target_collection: "hardware_catalog"` (defaults to `"hardware_catalog"` when omitted) and dispatches on `operation`:

- `register_controller_chip`: `{manufacturer_id, controller_slug, effective_name, registered_at, evidence[], licensing, revision_id?, pci_vendor_device?, usb_vendor_product?, supported_standards?, source_maximums?, claimed_wifi_bands?, spec_claims?}`
- `register_network_product`: `{product_kind ("network_adapter" | "board_product"), manufacturer_id, product_slug, effective_name, controller_id, registered_at, advertised_ports[], evidence[], licensing, model_id?, family_id?, form_factor?, revision_id?, advertised_modes?, claimed_wifi_bands?, source_maximums?, spec_claims?}`
- `record_source_maximum`: `{target_kind ("controller_chip" | "network_adapter" | "board_product" | "network_product"), target_id, maximum}`
- `record_wifi_band_claim`: `{target_kind ("controller_chip" | "network_adapter" | "board_product" | "network_product"), target_id, wifi_band}`
- `query_products_by_controller`: `{controller_id}`

Refusal codes: `invalid_operation_shape`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `forbidden_observation_spec`, `unapproved_source_bytes_or_license`, `missing_licensing`, `missing_evidence`, `invalid_evidence_shape`, `invalid_controller_shape`, `duplicate_controller`, `invalid_bus_identifier`, `invalid_product_kind`, `invalid_product_shape`, `unknown_controller`, `duplicate_product`, `missing_advertised_ports`, `invalid_advertised_port`, `invalid_source_maximum`, `invalid_wifi_band_claim`, `invalid_spec_claim`, `unknown_catalog_target`, `unknown_operation`.

Quarantine code: `quarantined_mac_like_data`.

## Expected Output Shape

- **Accepted (register / append)**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", record: <conforms to schema.v1.json>}`
- **Accepted (query)**: `{disposition: "accepted", reason: "ok", collection: "hardware_catalog", controller: <controller_chip_envelope>, products: [<network_product_envelope>, ...]}`
- **Quarantined**: `{disposition: "quarantined", reason: "quarantined_mac_like_data", collection: "hardware_catalog", quarantined_fields: [<field_path>, ...], quarantine_record: <quarantine_envelope with admitted_to_catalog: false>}`
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `NHW-001-REGISTER-WIRED-CONTROLLER-CHIP` | 25GbE controller chip, `revision_id: null`, silicon max 25000 Mbps | `accepted` / `ok` | Controller chip distinct from adapter; unresolved revision and unverified TDP explicit. |
| `NHW-002-REGISTER-ADAPTER-SHARED-CHIPSET-2X-SFP28` | `network_adapter` with 2x `sfp28` fiber ports on `NHW-001` controller | `accepted` / `ok` | Adapter links to `controller_id` with advertised ports/modes and product maximum. |
| `NHW-003-REGISTER-BOARD-PRODUCT-SAME-CHIPSET-4X-RJ45` | `board_product` with 4x `rj45` copper ports on same `NHW-001` controller | `accepted` / `ok` | Shared chipset backs differing product ports and `board_product` kind. |
| `NHW-004-QUERY-SHARED-CHIPSET-DIFFERING-PORTS` | Query linked products for `NHW-001` controller | `accepted` / `ok` | Returns both `network_adapter` and `board_product` with distinct port layouts. |
| `NHW-005-SOURCE-SPECIFIC-MAXIMUMS-PRESERVED` | Add second source max (48000 Mbps) to `NHW-002` adapter | `accepted` / `ok` | Parallel source maximums survive without overwriting earlier claim. |
| `NHW-006-REGISTER-WIFI-CONTROLLER-CHIP` | Wi-Fi 7 controller chip with verified 2.4GHz and 5GHz bands | `accepted` / `ok` | Controller silicon band support recorded with provenance. |
| `NHW-007-REGISTER-WIFI-ADAPTER-CLAIMED-BANDS` | M.2 Wi-Fi adapter with verified 5GHz and unverified 6GHz 320MHz claim | `accepted` / `ok` | Claimed Wi-Fi bands preserve explicit `unverified` state and unresolved revision. |
| `NHW-008-RECORD-ADDITIONAL-UNVERIFIED-WIFI-BAND` | Add 2.4GHz claim omitting `verification_state` | `accepted` / `ok` | Unproven band claim defaults to `unverified`, never auto-verified. |
| `NHW-009-QUARANTINE-MAC-ADDRESS-KEY` | Product submission carrying `mac_address` | `quarantined` / `quarantined_mac_like_data` | MAC key quarantined; `admitted_to_catalog: false`. |
| `NHW-010-QUARANTINE-EMBEDDED-MAC-LIKE-VALUE` | Product submission carrying hyphenated MAC in `spec_claims[0].value` | `quarantined` / `quarantined_mac_like_data` | Embedded MAC-like string quarantined before catalog admission. |
| `NHW-011-REFUSE-SSID-AS-SPEC` | Adapter submission with `spec_claims` field `ssid` | `refused` / `forbidden_observation_spec` | SSIDs refused as catalog specs. |
| `NHW-012-REFUSE-OBSERVED-LINK-SPEED-SPEC` | Adapter submission with `spec_claims` field `observed_link_speed` | `refused` / `forbidden_observation_spec` | Observed link speeds refused as catalog specs. |
| `NHW-013-REFUSE-UNIT-SERIAL-AND-TENANT-IDS` | Controller submission with `serial_number` and nested `tenant_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Unit/tenant identifiers refused at any nesting depth. |
| `NHW-014-REFUSE-UNAPPROVED-SOURCE-BYTES` | Controller submission with `raw_source_bytes` and `unapproved_proprietary` | `refused` / `unapproved_source_bytes_or_license` | Unapproved source bytes and uncleared license states refused. |
| `NHW-015-REFUSE-WRONG-COLLECTION` | Operation targeting `user_data` | `refused` / `forbidden_target_collection` | Strict `hardware_catalog` collection boundary. |
| `NHW-016-REFUSE-UNKNOWN-CONTROLLER` | Adapter referencing unknown `controller_id` | `refused` / `unknown_controller` | Adapters and board products must reference an existing controller chip. |
| `NHW-017-REFUSE-DUPLICATE-PRODUCT` | Duplicate `(manufacturer_id, product_kind, product_slug)` registration | `refused` / `duplicate_product` | Deterministic product identity prevents silent duplicates. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Device products distinguish adapters from controller chips; no MAC addresses, SSIDs or observed link speeds stored as specs | `NHW-001`..`NHW-004`, `NHW-009`..`NHW-012`; `test_shared_chipset_differing_product_ports`, `test_mac_like_quarantine_leaves_catalog_clean`, `test_ssid_and_observed_link_speed_refused` | `PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/network-hardware-catalog/` |
| The spec names the exact input contract, expected output shape and evidence or disposition for `network-hardware-catalog.json` | Input Contract, Expected Output Shape, and 17-row Fixture Case Evidence table above | Spec review against `tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json` |
| The implementation or versioned contract passes the named fixture cases | `tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json` (17 cases), `schema.v1.json`, `e08_wp13_network_hardware_catalog.py` | `test_fixture_cases_replay` |
| Testing requirement: shared chipset, differing product ports, claimed Wi-Fi bands, quarantined MAC-like data | `NHW-001`..`NHW-004`, `NHW-006`..`NHW-010`; dedicated unit & boundary tests | `test_e08_wp13_network_hardware_catalog.py` |
