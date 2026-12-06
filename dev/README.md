# Local development stack

Throwaway, loopback-only PostgreSQL for universal-asset-discovery. The port is bound
to `127.0.0.1` only, so the database is never reachable from other hosts, and all
credentials in `compose.yaml` are throwaway development values.

## Requirements

Docker with the Compose plugin (`docker compose`).

## Boot

```sh
docker compose -f dev/compose.yaml up -d
```

PostgreSQL 16.8 (alpine, pinned) listens on `127.0.0.1:54329`.

Connect:

```sh
psql "postgresql://uad_dev:uad-dev-throwaway@127.0.0.1:54329/uad_dev"
```

## Migrations

`database/migrations` is mounted read-only into the image's
`/docker-entrypoint-initdb.d`. Files there are applied automatically the first time
an empty data volume boots (or after a reset). An empty or missing directory is
harmless.

## Reset

```sh
docker compose -f dev/compose.yaml down -v
```

Removes only the named `uad_dev_pgdata` volume; everything else on the host is
untouched.

## Notes

- The image is pinned to `postgres:16.8-alpine`; no floating tags.
- Credentials are throwaway and are only usable on the loopback socket. Never reuse
  them, and never put production configuration in this file.
