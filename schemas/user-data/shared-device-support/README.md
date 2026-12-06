# shared-device-support

Shared device support (UAD-E07-WP08-T01, #513). Standard library only, Python 3.12+.

- **Contract module**: [shared_device_support.py](shared_device_support.py)
- **Tests**: [test_shared_device_support.py](test_shared_device_support.py)
- **Fixture**: [tests/fixtures/uad/tenant-device/shared-device-support.json](../../../tests/fixtures/uad/tenant-device/shared-device-support.json)
- **Planning spec**: [docs/planning/tenant-device/shared-device-support.md](../../../docs/planning/tenant-device/shared-device-support.md)

Rules: asset-level facts are shared under active associations; per-user sightings are isolated and never leak across users or tenants; guest entries fail closed; removing one association leaves others intact; shared catalog references are immutable; authorization delegates to the #512 association ledger.
