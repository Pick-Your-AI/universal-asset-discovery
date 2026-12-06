# E01 Mobile Platform Research

- **Issue:** [#219](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/219) (`UAD-E01-WP12-T01`)
- **Opens:** E01 product definition (parent `UAD-E01-WP12` #69)
- **Contract:** mobile inventory scope comparison, offline-replayable
- **Test suite:** `docs/planning/e01/test_e01_mobile_research.py`
- **Boundary:** synthetic inputs only. No live network, no tokens or secrets. No app visibility or attestation capability is assumed.

## 1. Purpose

Compare Android scoped inventory with iOS sandbox / managed-device scope, and
record the OS version, permissions, managed enrollment and store-policy
requirements for each. Attestation (Apple DeviceCheck and Android attestation)
is **not inventory** and is never assumed.

## 2. Scope comparison

| Platform | Inventory scope | Notes |
| --- | --- | --- |
| Android | scoped package inventory | package visibility is limited; `QUERY_ALL_PACKAGES` is a permission, not a default |
| iOS (unmanaged) | sandbox | application data is privacy-limited to the app's own container |
| iOS (managed) | managed-device scope | managed enrollment is required for cross-app inventory |

## 3. Requirements

Each scoped result records:

- **OS version** — the platform version the scope applies to.
- **Permissions** — Android package-visibility permissions.
- **Managed enrollment** — required for iOS managed-device scope.
- **Store policy** — the applicable app-store / MDM policy.

## 4. Non-assumptions

- **No app visibility assumed** — a denied Android package visibility is a
  distinct `denied_package_visibility` outcome, never conflated with
  `unsupported`.
- **Attestation is not inventory** — DeviceCheck / attestation is a separate
  capability and is reported as `attestation: "not_inventory"`.
- **Unsupported device types** — a device type outside the supported set is
  reported as `unsupported_device_type`.

## 5. Relation to the three collections

Mobile inventory is passive discovery: it emits `user_data` observations and
never writes catalogs. PostgreSQL separation of `user_data`, `hardware_catalog`
and `software_catalog` follows the [three collections](../../architecture/three-collections.md)
contract unchanged.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
