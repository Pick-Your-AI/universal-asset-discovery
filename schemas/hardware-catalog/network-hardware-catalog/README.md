# Network Hardware Catalog (`UAD-E08-WP13-T01`)

Catalogs network controller chips, physical network adapters, and optional board products with advertised ports/modes, source-specific maximums, claimed Wi-Fi bands, explicit verification/licensing states, and MAC/observation quarantine for `hardware_catalog`.

- **Implementation**: [e08_wp13_network_hardware_catalog.py](e08_wp13_network_hardware_catalog.py)
- **Contract**: [schema.v1.json](schema.v1.json)
- **Tests**: [test_e08_wp13_network_hardware_catalog.py](test_e08_wp13_network_hardware_catalog.py)
- **Fixture**: [tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json](../../../tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json)
- **Planning spec**: [docs/planning/hardware-catalog/network-hardware-catalog.md](../../../docs/planning/hardware-catalog/network-hardware-catalog.md)

Key rules:

- Controller chips (`controller_chip`) are distinct from `network_adapter` and `board_product` records; one controller chip can back multiple products with differing advertised ports.
- Source-specific maximums and claimed Wi-Fi bands keep explicit provenance and verification states (`verified`, `unverified`, `unknown`) without collapsing differing sources or silently verifying claims.
- MAC-like data (MAC-48/EUI-64 patterns or MAC/BSSID keys) is quarantined with redacted placeholders and never admitted to `hardware_catalog`.
- SSIDs, observed link speeds, unit serials, tenant/device identifiers, and unapproved source bytes are refused at any depth.

Verification:

```bash
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/network-hardware-catalog/
```
