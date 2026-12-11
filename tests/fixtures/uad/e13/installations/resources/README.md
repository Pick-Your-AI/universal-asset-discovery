# E13-11 Synthetic Installation API Fixtures (`UAD-E13-WP11-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP11-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP11-T01-ST01.md) (#993), enforcing the contract in `docs/architecture/contracts/e13-11-installations-resources.md` against `services/api/installations/resources/installation_resource_service.py` and `installation_resource_models.py`.

## Files

- `cases.json`: Canonical synthetic cases (validated by `installation_resource_service.load_fixture`) covering:
  - **Synthetic package upgrade**: multi-hop complete snapshot upgrades (`1.0.0 -> 2.0.0 -> 3.0.0`) and reinstall/upgrade after an earlier uninstall event, verifying `state="observed"`, `upgraded=true`, `previous` version history preservation, and `removed_at=null`.
  - **Missing permission / partial snapshot handling**: partial absent snapshots after an observed sighting and on never-observed records (`reason="permission_denied"`), partial present degraded sightings, and caller authorization failures (`401` unauthenticated, `403` missing `tenant:read` scope, `403` collector credential denial, `403` tenant mismatch).
  - **Profile separation**: distinct user profiles (`501`, `502`) and `system` profile for the same software (`com.example.synthetic-shared`) on the same device (`device_alpha_1`) and across devices (`device_alpha_2`), verifying separate `installation_id`s, states, and filtered projections.
  - **Removal, uncertainty, pagination, and tenant isolation**: complete-snapshot absence removal, explicit uninstall event, stale observation (`> 7d`), conflicting simultaneous snapshots, indistinguishable `404` for cross-tenant vs missing records, opaque bound cursor pagination, and query/method rejections.
- `negative-controls.json`: Synthetic negative controls verifying partial-snapshot non-removal, upgrade non-removal, profile separation isolation, cross-tenant `404` indistinguishability and zero tenant-ID leakage, missing-permission/auth fail-closed denials, cursor/query validation, and `InstallationStore`/`load_fixture` error enforcement.

All tenants, devices, profiles, software packages, UUIDs, timestamps, and placeholder credentials are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
