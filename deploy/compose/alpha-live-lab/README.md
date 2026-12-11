# Alpha Live-Lab Operator Runbook (F2 Local Synthetic Verification)

> [!IMPORTANT]
> **F2 Local Synthetic Boundary:** This Compose stack runs strictly on loopback (`127.0.0.1` only) on an internal Docker bridge (`uad_alpha_lab`) with synthetic-only data (`synthetic_only: true`, `passive_discovery_only: true`, `compute_opt_in: false`, and `operational_approval_granted: false`). It does **not** grant production operational approval, does **not** contact external hosts, and does **not** execute compute workloads.

## 1. Topology and Ports (`127.0.0.1` Only)

| Service | Host Loopback Binding | User / Rootfs | Purpose |
| --- | --- | --- | --- |
| `postgres` | `127.0.0.1:54330:5432` | `postgres:16.8-alpine` | Consolidated PG 16 migrations (`0000..0012`) + `seed_5a_synthetic_catalog` |
| `oidc-stub` | `127.0.0.1:18090:8090` | `65532:65532`, `read_only: true` | Ephemeral `RS256`/`ES256` OIDC + JWKS (`services.runtime.pg_backend serve-oidc`) |
| `ingest-gateway` | `127.0.0.1:18082:8082` | `65532:65532`, `read_only: true` | `ApiRuntimeApp` + `ObservationsEndpoint` + `PgObservationSink` (`serve-ingest-gateway`) |
| `ingest-worker` | internal only | `65532:65532`, `read_only: true` | `IngestWorkerLoop` (`PgDurableQueue.lease_fair` -> `canonical_normalizer` -> `PgProjectionWriter`); hourly `observation_history_monthly` partition rollover |
| `api` | `127.0.0.1:18080:8080` | `65532:65532`, `read_only: true` | `ApiRuntimeApp` + `PgBackedRuntimeBackend` (`/healthz`, `/readyz`, `/api/v1/*`) |
| `dashboard` | `127.0.0.1:18081:8081` | `65532:65532`, `read_only: true` | `DashboardBffApp` (`/healthz`, `/readyz`, SSR UI) |
| `source-emulators` | `127.0.0.1:{31416,7396,8443}` | `65532:65532`, `read_only: true` | BOINC (`31416`), FAH Bastet (`7396`), Fleet TLS 1.3 (`8443`) |
| `collector-agent` | internal only | `65532:65532`, `read_only: true` | Passive loopback probe -> `POST /v1/observations:batch` (`run-collector-agent`) |
| `obs-guard` (`obs` profile) | `127.0.0.1:19090:9090` | `65532:65532`, `read_only: true` | Optional observability guard (`<= 512` series, `trace-policy.yaml`, `log-schema.json`) |

## 2. Launching, Smoke-Testing, and Stopping the Lab

Start and wait for healthy core loopback services (building `Dockerfile.python` with `psycopg[binary]`):

```bash
docker compose -f deploy/compose/alpha-live-lab/compose.yaml up -d --build --wait
```

Run the live stdlib E2E smoke test (`NC-01..NC-08` + live PG 16 projection):

```bash
python3 -B deploy/compose/alpha-live-lab/smoke_live_compose.py
```

Start with optional observability guard profile (`obs`):

```bash
docker compose -f deploy/compose/alpha-live-lab/compose.yaml --profile obs up -d --build --wait
```

Tear down and purge disposable volumes:

```bash
docker compose -f deploy/compose/alpha-live-lab/compose.yaml down -v
```

## 3. Architectural Guardrails

1. **Three-collection isolation:** `user_data` holds tenant/device records and raw lineage (`raw_envelopes`, `raw_receipts`, `observations`); `hardware_catalog` and `software_catalog` strictly reject unit/tenant columns (`serial_number`, `device_id`, `tenant_id`, `raw_payload`, `raw_value`) and quarantine entries lacking `rights_basis in {"cleared", "synthetic"}`.
2. **Zero-cascade OCI digest lock:** [image-digests.lock.json](image-digests.lock.json) pins Compose service image references without modifying `deploy/images/image-manifest.json`.
3. **4A Backup/Restore/Tombstone Drill:** `run_4a_backup_restore_tombstone_drill` refuses any `target_db` not prefixed with `uad_restore_test_`, refuses self-verification (`independent_verifier == operator`), refuses non-empty target DBs, dumps via `uad_backup_reader` (`pg_dump --no-owner`), emits an AAD-bound manifest (`key_ref` URI only, zero raw key bytes), and enforces `user_data.retention_tombstones` + recovery cutoff reconciliation (`deleted_data_reintroduced == False`).
4. **No operational approval:** `operational_approval_granted: false` remains enforced across Compose env, lockfile, and `docs/release/alpha.md`.
