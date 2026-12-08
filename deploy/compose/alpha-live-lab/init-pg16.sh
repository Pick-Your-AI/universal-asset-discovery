#!/bin/sh
set -eu

for f in /opt/uad-migrations/[0-9][0-9][0-9][0-9]_*.sql; do
  psql -v ON_ERROR_STOP=1 --single-transaction --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f "$f"
done
