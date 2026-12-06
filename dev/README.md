# Local development stack

Throwaway, loopback-only development stack for universal-asset-discovery
(UAD-E17-WP01-T01, #1278). Three services — PostgreSQL 16, a synthetic API
and a synthetic dashboard — every image pinned by **tag and digest**, every
published port bound to `127.0.0.1` only, every service running as a
non-root user with a read-only root filesystem, `restart: "no"` everywhere,
and zero committed production secrets.

## Services

| Service | Image (tag@digest) | Port (loopback) | Healthcheck |
| --- | --- | --- | --- |
| `postgres` | `postgres:16.8-alpine@sha256:b0193ab1…` | `127.0.0.1:54329` | `pg_isready` |
| `api` | `python:3.12.9-alpine@sha256:f4f1137b…` | `127.0.0.1:18080` | `GET /health` |
| `dashboard` | `python:3.12.9-alpine@sha256:f4f1137b…` | `127.0.0.1:18081` | `GET /` |

Startup is healthcheck-ordered: `postgres` → `api` → `dashboard`.

## Boot and smoke

```sh
docker compose -f dev/compose.yaml up -d
python3 dev/smoke.py smoke   # verifies API + dashboard + seeded observations
```

On first boot of an empty data volume, `dev/init-schemas.sql` creates the
three schemas (`user_data`, `hardware_catalog`, `software_catalog`) and
deterministic synthetic seeds (two synthetic observations, two synthetic
product entries). The repository's real migrations are mounted read-only at
`/docker-entrypoint-initdb.d/00-migrations` for manual apply and are not
executed by the entrypoint.

Connect:

```sh
psql "postgresql://uad_dev:uad-dev-throwaway@127.0.0.1:54329/uad_dev"
```

## Reset

```sh
docker compose -f dev/compose.yaml down -v
```

Removes only the named `uad_dev_pgdata` volume; everything else on the host
is untouched. A neighboring data directory is never touched.

## Security notes

- Images are pinned by tag and digest; no floating tags.
- Published ports are loopback-only (`127.0.0.1`), never reachable from other hosts.
- Services run as non-root users; `api`/`dashboard` run with `read_only: true`
  and a `tmpfs` `/tmp`. No `privileged`, no `cap_add`, no Docker socket mounts.
- The only credential (`POSTGRES_PASSWORD`) is a synthetic throwaway
  environment default (`UAD_DEV_PG_PASSWORD`, defaulting to
  `uad-dev-throwaway`) and is only usable on the loopback socket. Never reuse
  it and never put production configuration in this file.
- Passive-only: `UAD_DISCOVERY_MODE: passive-only`,
  `UAD_ALLOW_WORKLOAD_START: "false"`, and the synthetic seeds never start
  workloads.

## Offline validation

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q dev/
```

Validates pinning, healthchecks, isolation, loopback bindings, non-root
settings and secret hygiene statically; runs `docker compose config -q` only
when the docker CLI is available (skipped cleanly otherwise). No container is
ever started by the test suite.
