# Encryption in Transit (`UAD-E16-WP10-T01`)

- **Issue:** [#1212](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1212) (parent [#1196](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1196), subtasks [#1233](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1233) / `ST01`, [#1234](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1234) / `ST02`)
- **Fixture:** `tests/fixtures/security/encryption-transit.json` (synthetic only; zero committed private keys or certificates)
- **Implementation & verifier:** `docs/security/e16_wp10_require_authenticated_encrypted_network_transpor.py` (reusing `packages/uad_transport/transport.py` primitives)
- **Test suite:** `docs/security/test_e16_wp10_require_authenticated_encrypted_network_transpor.py` · ST01 contract suite: `tests/contracts/test_e16_wp10_st01_specify_transport_profiles.py`
- **Aligned with:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Threat model](threat-model.md), [Secure transport contract](../planning/e03/transport.md)

## 1. Purpose and fail-closed baseline

Every network link in the Universal Asset & Computational Discovery Platform—across **collector/API**, **service/database**, and **operational management** boundaries—must use authenticated TLS 1.3 (`verify_peer = true`, `check_hostname = true`).

Core invariants:

1. **Plaintext remote endpoints fail closed.** Remote `http://`, `ws://`, cleartext TCP, and PostgreSQL connections without `sslmode=verify-full` (`disable`, `allow`, `prefer`, `require`, `verify-ca`) are rejected before opening any network socket (`plaintext_endpoint_rejected`).
2. **Untrusted chains, wrong hostnames, expired certificates, and missing peer identities fail closed without unsecured retry or TLS downgrade.** A failure during TLS negotiation or peer authentication never falls back to plaintext, never retries with verification disabled, and never downgrades below `TLSv1.3`.
3. **Three-collection isolation preserved.** Collectors (`role_collector_client`) connect only to the Enrollment Service and authenticated Ingestion API (`interface_ingest_submit`); direct collector-to-database connections to `user_data`, `hardware_catalog`, or `software_catalog` are prohibited (`direct_db_path_forbidden`).
4. **Sanitized failure classification.** All policy and handshake rejections emit deterministic, secret-free failure codes with `retry_unsecured = false` and empty external `details`.

## 2. Transport profiles by connection (`UAD-E16-WP10-T01-ST01`)

Every remote health check, collector submit path, service-to-database link, and operational management link is bound to a declared transport profile defining endpoint identity, trust roots, authentication mode, and certificate renewal ownership.

<!-- BEGIN transport-profiles -->
| Profile ID | Link Class | Protocol & Min TLS | Auth Mode | Allowed Endpoint Identity (SAN) | Trust Roots | Renewal Owner | Renewal Cadence & Overlap | Insecure Fallback Allowed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `profile_collector_ingest_mtls` | `collector_api` | `https` / `TLSv1.3` | `mtls_and_scoped_token` | `ingest.synthetic.uad.invalid` | `uad_collector_ca_bundle` | `collector_identity_and_ingestion_owners` | `90d leaf / 72h dual-CA overlap` | `false` |
| `profile_collector_enroll_tls` | `collector_api` | `https` / `TLSv1.3` | `server_tls_and_bootstrap_cred` | `enroll.synthetic.uad.invalid` | `uad_edge_ca_bundle` | `platform_security_owner` | `90d leaf / 72h dual-CA overlap` | `false` |
| `profile_remote_health_tls` | `collector_api` | `https` / `TLSv1.3` | `server_tls` | `health.synthetic.uad.invalid` | `uad_edge_ca_bundle` | `platform_sre_and_security_owners` | `90d leaf / 72h dual-CA overlap` | `false` |
| `profile_user_api_tls` | `collector_api` | `https` / `TLSv1.3` | `server_tls_and_oidc` | `api.synthetic.uad.invalid` | `uad_edge_ca_bundle` | `api_and_privacy_owners` | `90d leaf / 72h dual-CA overlap` | `false` |
| `profile_service_db_userdata_mtls` | `service_database` | `postgresql+tls` / `TLSv1.3` | `mtls_client_cert` | `pg-userdata.internal.synthetic.uad.invalid` | `uad_internal_db_ca_bundle` | `data_platform_owner` | `30d leaf / 72h dual-CA overlap` | `false` |
| `profile_service_db_catalog_mtls` | `service_database` | `postgresql+tls` / `TLSv1.3` | `mtls_client_cert` | `pg-catalog.internal.synthetic.uad.invalid` | `uad_internal_db_ca_bundle` | `catalog_and_data_platform_owners` | `30d leaf / 72h dual-CA overlap` | `false` |
| `profile_ops_management_mtls` | `operational_management` | `https` / `TLSv1.3` | `mtls_ops_cert` | `ops.internal.synthetic.uad.invalid` | `uad_ops_ca_bundle` | `release_and_infra_security_owners` | `30d leaf / 72h dual-CA overlap` | `false` |
<!-- END transport-profiles -->

### Endpoint matrix and fallback linting

Every declared endpoint in `tests/fixtures/security/encryption-transit.json` (`endpoint_matrix`) maps a caller role, path/target, and link class to one of the declared profiles above:

- **Collector submit path** (`interface_ingest_submit`, `/v1/observations/ingest`) -> `profile_collector_ingest_mtls`
- **Collector enrollment path** (`interface_enroll_device`, `/v1/enroll`) -> `profile_collector_enroll_tls`
- **Remote health & readiness checks** (`interface_api_health`, `/healthz`, `/readyz`) -> `profile_remote_health_tls`
- **User/Tenant lifecycle API** (`interface_user_lifecycle`, `/v1/user-data/devices`) -> `profile_user_api_tls`
- **PostgreSQL `user_data` link** (`interface_user_data_ingest_write`, `role_collector_ingest` / `role_user_api`) -> `profile_service_db_userdata_mtls`
- **PostgreSQL catalog link** (`interface_match_lookup`, `interface_catalog_promote`) -> `profile_service_db_catalog_mtls`
- **Operational management & release gate links** (`interface_release_gate`, `interface_ops_maintenance`) -> `profile_ops_management_mtls`

<!-- BEGIN endpoint-matrix -->
| Endpoint ID | Kind | Caller Role | Interface & Target | Declared Profile / Exception | Insecure Fallback Allowed |
| --- | --- | --- | --- | --- | --- |
| `ep_collector_ingest_submit` | `remote_collector_submit` | `role_collector_client` | `interface_ingest_submit` (`ingest.synthetic.uad.invalid:8443/v1/observations/ingest`) | `profile_collector_ingest_mtls` | `false` |
| `ep_collector_enroll` | `remote_collector_enroll` | `role_collector_client` | `interface_enroll_device` (`enroll.synthetic.uad.invalid:8443/v1/enroll`) | `profile_collector_enroll_tls` | `false` |
| `ep_remote_health_liveness` | `remote_health_check` | `role_collector_client` | `interface_api_health` (`health.synthetic.uad.invalid:8443/healthz`) | `profile_remote_health_tls` | `false` |
| `ep_remote_health_readiness` | `remote_health_check` | `role_release_ops` | `interface_api_health` (`health.synthetic.uad.invalid:8443/readyz`) | `profile_remote_health_tls` | `false` |
| `ep_user_api_devices` | `remote_user_api` | `role_user_api` | `interface_user_lifecycle` (`api.synthetic.uad.invalid:8443/v1/user-data/devices`) | `profile_user_api_tls` | `false` |
| `ep_db_userdata_ingest` | `service_database_link` | `role_collector_ingest` | `interface_user_data_ingest_write` (`pg-userdata.internal.synthetic.uad.invalid:5432/user_data`) | `profile_service_db_userdata_mtls` | `false` |
| `ep_db_catalog_lookup` | `service_database_link` | `role_normalization_matcher` | `interface_match_lookup` (`pg-catalog.internal.synthetic.uad.invalid:5432/hardware_catalog,software_catalog`) | `profile_service_db_catalog_mtls` | `false` |
| `ep_db_catalog_promote` | `service_database_link` | `role_catalog_maintainer` | `interface_catalog_promote` (`pg-catalog.internal.synthetic.uad.invalid:5432/hardware_catalog,software_catalog`) | `profile_service_db_catalog_mtls` | `false` |
| `ep_ops_release_gate` | `operational_management_link` | `role_release_ops` | `interface_release_gate` (`ops.internal.synthetic.uad.invalid:9443/ops/release-gate`) | `profile_ops_management_mtls` | `false` |
| `ep_ops_maintenance_control` | `operational_management_link` | `operator` | `interface_ops_maintenance` (`ops.internal.synthetic.uad.invalid:9443/ops/maintenance`) | `profile_ops_management_mtls` | `false` |
| `ep_local_dev_compose_pg` | `local_exception` | `role_dev_local` | `interface_local_dev_compose` (`127.0.0.1:54329/uad_dev`) | `exception_local_dev_compose_loopback` | `false` |
| `ep_local_boinc_passive_probe` | `local_exception` | `role_collector_client` | `interface_local_passive_probe` (`127.0.0.1:31416/gui_rpc`) | `exception_local_passive_source_ipc` | `false` |
<!-- END endpoint-matrix -->

`lint_endpoint_matrix` validates any generated endpoint matrix and rejects:

- Undeclared or missing `profile_id` on any remote endpoint (including remote health checks and collector submit paths)
- Plaintext URLs/protocols (`http://`, `ws://`, `tcp://`, `postgresql+plaintext`, or PostgreSQL without `sslmode=verify-full`)
- TLS versions below `TLSv1.3`, `verify_peer != true`, `check_hostname != true`, or `allow_insecure_fallback == true`
- Missing `trust_roots` or `renewal_owner`
- Direct collector-to-database routes (`role_collector_client` targeting `service_database`)
- Any local/offline exception attached to a non-loopback host or to a remote health/submit/database/management link

## 3. Narrowly documented offline and local exceptions

Non-TLS transport is strictly prohibited across any remote or routable network interface. The only permitted exceptions are explicitly enumerated, loopback-bound or local-only:

| Exception ID | Scope & Boundary | Allowed Transport | Strict Constraints |
| --- | --- | --- | --- |
| `exception_local_dev_compose_loopback` | Local throwaway development PostgreSQL (`dev/compose.yaml` on `127.0.0.1:54329`) | Loopback TCP (`127.0.0.1` only) | Bound strictly to `127.0.0.1`; throwaway dev fixtures only; prohibited for staging/production or non-loopback hosts |
| `exception_local_passive_source_ipc` | Same-host passive discovery probes (`TB-0 -> TB-1`: local BOINC GUI RPC / Folding@home Bastet API) | Loopback (`127.0.0.1` / `::1`) or local Unix domain socket | Read-only passive probes only; traffic never leaves the endpoint host; outbound upload still requires `profile_collector_ingest_mtls` |
| `exception_offline_collector_buffer` | Disconnected endpoint buffering observations before upload (`TB-1` local store) | Local encrypted-at-rest storage only (zero network sockets) | Network egress remains blocked until authenticated TLS 1.3 + mTLS handshake succeeds against `interface_ingest_submit` |

## 4. Mutual TLS, renewal, and trust-root rotation (`UAD-E16-WP10-T01-ST02`)

1. **Dual identity verification.** For `collector_api` ingestion, `service_database`, and `operational_management` profiles, the client verifies the server's TLS 1.3 certificate chain and SAN hostname, and the server requires and verifies the client's mTLS certificate against the bound role/credential trust root.
2. **Trust-root overlap during CA renewal.** During CA rotation, trust-root bundles include both the retiring (`old`) CA and incoming (`new`) CA within the bounded overlap window (`72h`). Valid certificates chained to either `old` or `new` pass while both are present in the bundle. Once the overlap window ends and `old` is withdrawn, certificates chained only to `old` fail closed (`untrusted_certificate`).
3. **No unsecured retry on rejection.** Wrong hostname (`hostname_mismatch`), untrusted CA (`untrusted_certificate`), expired or not-yet-valid certificates (`expired_certificate`), missing mTLS client identity (`missing_peer_identity`), and untrusted mTLS client identity (`untrusted_peer_identity`) all terminate immediately with `retry_unsecured = false`.

## 5. Sanitized failure codes

| Code | Trigger Condition | Retry Unsecured? |
| --- | --- | --- |
| `plaintext_endpoint_rejected` | Remote `http://`, cleartext TCP, or non-`verify-full` database target | `false` |
| `insecure_configuration` | TLS < 1.3, `verify_peer=false`, `check_hostname=false`, missing trust root/owner | `false` |
| `insecure_fallback_rejected` | Endpoint or matrix entry enables `allow_insecure_fallback` or downgrade | `false` |
| `untrusted_certificate` | Unknown/rogue/retired CA root or failed chain validation | `false` |
| `hostname_mismatch` | Server SAN/CN does not match expected endpoint identity | `false` |
| `expired_certificate` | Peer or client certificate past `notAfter` (or outside validity window) | `false` |
| `missing_peer_identity` | mTLS server required client certificate and client presented none | `false` |
| `untrusted_peer_identity` | mTLS client certificate rejected by server trust root | `false` |
| `remote_exception_forbidden` | Local/offline exception claimed for a remote or disallowed link | `false` |
| `direct_db_path_forbidden` | `role_collector_client` targets `service_database` directly | `false` |
| `undeclared_profile_rejected` | Remote endpoint or health check omits or names an unknown profile | `false` |

## 6. Doc-sync guarantee and verification

The transport profile table in Section 2 is normative; `test_e16_wp10_require_authenticated_encrypted_network_transpor.py` parses the `<!-- BEGIN transport-profiles -->` table and verifies exact parity with `tests/fixtures/security/encryption-transit.json`, and `tests/contracts/test_e16_wp10_st01_specify_transport_profiles.py` verifies both `<!-- BEGIN transport-profiles -->` and `<!-- BEGIN endpoint-matrix -->` parity alongside generated endpoint-matrix linting.

All loopback TLS 1.3 and mTLS tests generate ephemeral synthetic CA, server, wrong-host, expired, not-yet-valid, and renewal certificates inside `pytest`'s `tmp_path` using the `openssl` CLI. Zero `.pem`, `.key`, `.pfx`, or `.p12` files are committed to the repository.

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp10_st01_specify_transport_profiles.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py /Users/adalsteinnhelgason/Projects/uad-pr-wt/b100-1212 1c6eba208ef7a62c03b391759d035cb3876d229a
```
