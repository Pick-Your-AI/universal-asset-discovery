# Pinned, Disposable Local Stack (NON-PRODUCTION SANDBOX)

> **NON-PRODUCTION NOTICE**: This directory defines an isolated, throwaway,
> **non-production** local development sandbox for `UAD-E17-WP01-T01` (#1278)
> and `UAD-E17-WP01-T01-ST01` (#1301). Never connect real user devices,
> production credentials, or live external networks to this stack.

## Security & Architectural Boundaries

- **Loopback-only services**: All host port bindings (`127.0.0.1:54339`,
  `127.0.0.1:18080`, `127.0.0.1:18081`) are bound strictly to `127.0.0.1`.
- **Pinned images & throwaway PostgreSQL**: Uses pinned `postgres:16.8-alpine`
  and `python:3.12.9-alpine` images with throwaway sandbox credentials
  (`uad-dev-throwaway-sandbox`) and named volumes (`uad_e17_wp01_pgdata`,
  `uad_e17_wp01_sandbox_state`).
- **Three-collection separation**: Mirrors `database/migrations/0001_three_schemas_and_rls.sql`
  by keeping `user_data`, `hardware_catalog`, and `software_catalog` separate.
  All device/tenant records, raw source envelopes, and observations live
  exclusively inside `user_data`.
- **Lineage & explicit unverified claims**: Raw BOINC and Folding@home payloads
  are preserved with SHA-256 digests and collector provenance; unverified
  fields remain explicitly marked `unverified: true` with `catalog_id: null`.
- **Passive discovery only**: Seeding and smoke checks run strictly in passive
  observation mode (`passive_only: true`, `compute_opt_in: false`) with zero
  compute workload invocation.

## Lifecycle Commands (Offline CLI)

Validate the pinned Compose manifest:

```sh
python3 -B dev/boot-a-pinned-disposable-local-stack/e17_wp01_boot_a_pinned_disposable_local_stack.py validate-compose
```

Boot, seed deterministic synthetic BOINC and Folding@home observations, run the
seeded smoke check (yielding one loopback API response and one loopback
dashboard response), and reset only the named sandbox:

```sh
python3 -B dev/boot-a-pinned-disposable-local-stack/e17_wp01_boot_a_pinned_disposable_local_stack.py run-cycle --host-root /tmp/uad-sandbox-host --sandbox uad-e17-wp01-sandbox
```

Or run each lifecycle step individually:

```sh
python3 -B dev/boot-a-pinned-disposable-local-stack/e17_wp01_boot_a_pinned_disposable_local_stack.py boot --host-root /tmp/uad-sandbox-host --sandbox uad-e17-wp01-sandbox
python3 -B dev/boot-a-pinned-disposable-local-stack/e17_wp01_boot_a_pinned_disposable_local_stack.py seed --host-root /tmp/uad-sandbox-host --sandbox uad-e17-wp01-sandbox
python3 -B dev/boot-a-pinned-disposable-local-stack/e17_wp01_boot_a_pinned_disposable_local_stack.py smoke --host-root /tmp/uad-sandbox-host --sandbox uad-e17-wp01-sandbox
python3 -B dev/boot-a-pinned-disposable-local-stack/e17_wp01_boot_a_pinned_disposable_local_stack.py reset --host-root /tmp/uad-sandbox-host --sandbox uad-e17-wp01-sandbox
```

## Compose Usage (Optional Local Docker Host)

Boot and reset only the named sandbox volumes:

```sh
docker compose -f dev/boot-a-pinned-disposable-local-stack/compose.yaml up -d
docker compose -f dev/boot-a-pinned-disposable-local-stack/compose.yaml down -v
```
