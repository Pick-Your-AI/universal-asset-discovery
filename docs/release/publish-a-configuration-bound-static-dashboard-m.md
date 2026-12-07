# Configuration-Bound Static Dashboard Rollout Manifest

- **Work item:** `UAD-E17-WP12-T01` ([#1289](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1289)) · parent `UAD-E17-WP12` ([#1268](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1268)) · subtask `UAD-E17-WP12-T01-ST01` ([#1312](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1312))
- **Deliverable:** [`deploy/dashboard/rollout.yaml`](../../deploy/dashboard/rollout.yaml)
- **Verifier & disposable server:** [`deploy/dashboard/e17_wp12_publish_a_configuration_bound_static_dashboard_m.py`](../../deploy/dashboard/e17_wp12_publish_a_configuration_bound_static_dashboard_m.py)
- **Contract tests:** [`tests/contracts/test_e17_wp12_publish_a_configuration_bound_static_dashboard_m.py`](../../tests/contracts/test_e17_wp12_publish_a_configuration_bound_static_dashboard_m.py)

## 1. Configuration Binding and Public-Only Runtime Settings

`deploy/dashboard/rollout.yaml` binds static dashboard releases to public settings projected from `config/overlays/{dev,staging,production}.json`, the pinned dashboard runtime OCI image digest in `deploy/images/image-manifest.json`, and SemVer API compatibility ranges aligned with `services/api/versions/compat/versions_compat.py`:

- **Allowlisted public config keys (`runtime-config.json`):** `schema_version`, `environment`, `release_id`, `candidate_id`, `api_base_url`, `api_compat_range`, `feature_flags`, `passive_discovery_only`, `compute_opt_in_required`, and `collections_mode`.
- **Zero tenant data or secrets:** Database URLs, `secret_refs`, `default_tenant_id`, tenant/device/unit serial identifiers, raw payloads, credentials, and seeded secret markers are rejected fail-closed at manifest validation, bundle verification, and HTTP serving time.
- **Architectural boundaries:** `collections_mode` keeps `user_data`, `hardware_catalog`, and `software_catalog` logically separated, confines unit-specific records to `user_data`, preserves source lineage, keeps unverified fields explicit, and leaves `passive_discovery_only: true` and `compute_opt_in_required: true`.

## 2. Cache Policy and Documented Preview Routing

| Artifact / Route | Cache-Control | Integrity & Routing Rule |
| --- | --- | --- |
| `index.html` and SPA deep links (`/inventory/...`, `/catalog/...`, `/privacy/...`) | `no-cache, no-store, must-revalidate` | Always revalidated; binds `release_id`, `candidate_id`, `api_compat_range`, and `config_sha256` |
| `/runtime-config.json` | `no-store, max-age=0` | Public settings only; hash-verified against `asset-manifest.json` |
| `/asset-manifest.json` | `no-cache, must-revalidate` | Binds content SHA-256 digests and candidate `route_scope` |
| `/assets/<name>.<hash12>.{js,css}` | `public, max-age=31536000, immutable` | SHA-256 content-addressed filename; `X-Content-Type-Options: nosniff` |
| Documented preview route `/preview/{candidate_id}/` | `no-cache, no-store, must-revalidate` | Serves only that candidate's HTML and `/preview/{candidate_id}/assets/...` chunks |

## 3. Fail-Closed Compatibility, Stale Index, and Integrity Handling

- **Stale cached HTML:** `/compat-check` compares the cached HTML's `release_id`, `config_sha256`, `index_sha256`, and `api_compat_range` against the served release and active API version, returning HTTP `409` (`stale_index_mismatch`, `expose_assets: false`, `reload_required: true`) rather than mixing stale assets with a newer release or API.
- **Incompatible API version:** Versions outside `api_compat_range` (or malformed/unknown tokens) return HTTP `426` (`incompatible_api_version`, `action: render_incompatible_fallback`, `expose_assets: false`, `reload_required: true`).
- **Wrong-route assets, missing chunks, and injected markers:** Requesting another candidate's asset returns HTTP `409` (`wrong_route_asset`), missing chunks return HTTP `404` (`missing_chunk`, never falling back to HTML), and tampered content or injected secret markers are rejected before serving (`403` / `500`, `Cache-Control: no-store`).

## 4. Offline Verification Commands

```sh
python3 -B deploy/dashboard/e17_wp12_publish_a_configuration_bound_static_dashboard_m.py validate-rollout --json
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp12_publish_a_configuration_bound_static_dashboard_m.py
```

## 5. ST01 Verification Fixture & Contract Suite

- **Synthetic scenario matrix:** [`tests/fixtures/release/e17-wp12-st01/cache-and-runtime-config-cases.json`](../../tests/fixtures/release/e17-wp12-st01/cache-and-runtime-config-cases.json) covers public-only config projection across `dev`, `staging`, and `production`, content-hash validation, SemVer API compatibility fallback (`426`), wrong-route assets (`409`), seeded/injected secret markers (`403`), missing chunks (`404`), and stale cached index checks (`409`).
- **ST01 contract suite:** [`tests/contracts/test_e17_wp12_st01_cache_and_runtime_config.py`](../../tests/contracts/test_e17_wp12_st01_cache_and_runtime_config.py) exercises every synthetic scenario and negative control against `deploy/dashboard/e17_wp12_publish_a_configuration_bound_static_dashboard_m.py` and `deploy/dashboard/rollout.yaml` 100% offline.

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp12_st01_cache_and_runtime_config.py tests/contracts/test_e17_wp12_publish_a_configuration_bound_static_dashboard_m.py
```
