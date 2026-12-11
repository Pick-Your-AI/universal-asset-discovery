"""HTTP endpoint for bounded, versioned observation batches (UAD-E12-WP02-T01, #854).

Contract: docs/architecture/contracts/e12-02-http-observations.md.
Standard library only (Python 3.12+). Builds on:
  - #251 observation envelope v2 (schemas/observations/observation-envelope/):
    per-record validation and the tenant-qualified idempotency key
  - #853 six-stage pipeline: this endpoint is the `receive` boundary
  - #913 typed API principals (services/api/auth/identity/): tenant and device
    come from the collector credential, never from the body
  - #856 envelope validation: its passive-only control keys

Order of work for POST /v1/observations:batch, stopping at the first failure:
  1. method and content type
  2. credential -> CollectorServicePrincipal with scope ingest:write
  3. byte bound (Content-Length, then the actual body) before parsing
  4. batch structure and batch_version
  5. record count bound
  6. every record's tenant_id and device_id equal the credential's (else the
     whole batch is refused: no mixed tenants, no foreign devices)
  7. per-record validation (#251), passive-only keys and values the store
     cannot hold (NUL characters, lone surrogates, NaN or Infinity) ->
     per-record status
  8. one durable transaction for all accepted records; the receipt is
     returned only after it commits
Steps 1-6 refuse the whole batch and write nothing.
"""
import importlib.util
import json
import math
from pathlib import Path
import sqlite3
import sys
import uuid

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import (  # noqa: E402
    IdentityResolutionError,
    PrincipalType,
    authorize_principal,
)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


envelope_v2 = _load("observation_envelope_v2", "schemas/observations/observation-envelope/observation_envelope.py")
_envelope_rules = _load("envelope_validator_e12_04", "services/ingest/validate/envelope/envelope_validator.py")
CONTROL_KEYS = _envelope_rules.CONTROL_KEYS

ROUTE = "/v1/observations:batch"
BATCH_VERSIONS = ("1.0.0",)
MAX_BATCH_BYTES = 1_048_576   # provisional, not measured
MAX_RECORDS = 500             # provisional, not measured
REQUIRED_SCOPE = "ingest:write"
OBSERVATION_ID_NAMESPACE = uuid.UUID("0b5e7c2a-8d1f-4e63-9a47-e12020000854")
BATCH_KEYS = {"batch_version", "batch_id", "observations"}


def stable_observation_id(idempotency_key):
    """Server observation ID: the same for every retry of the same tenant source record."""
    return str(uuid.uuid5(OBSERVATION_ID_NAMESPACE, idempotency_key))


class Response:
    def __init__(self, status, body):
        self.status, self.body = status, body

    def json(self):
        return json.dumps(self.body, sort_keys=True)


def _error(status, code, detail):
    return Response(status, {"error": {"code": code, "detail": detail}})


def _has_unstorable_value(value):
    """True if PostgreSQL text or jsonb cannot store the value.

    json.loads accepts NaN, Infinity, "\\u0000" and lone surrogates. PostgreSQL
    refuses all of them, so one such record would fail the whole batch transaction.
    """
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float):
            if not math.isfinite(item):
                return True
        elif isinstance(item, str):
            if "\x00" in item or any("\ud800" <= ch <= "\udfff" for ch in item):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def _keys_at_any_depth(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _keys_at_any_depth(child)
    elif isinstance(value, list):
        for child in value:
            yield from _keys_at_any_depth(child)


class SqliteObservationSink:
    """Reference durable store. Production: the user_data raw envelope table
    plus the durable queue outbox (#904), written in one transaction."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS accepted_observations (
            observation_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            source_namespace TEXT NOT NULL,
            idempotency_key TEXT NOT NULL UNIQUE,
            content_digest TEXT NOT NULL,
            collector_observation_id TEXT NOT NULL,
            batch_id TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            received_at TEXT NOT NULL)""")

    def stored_digests(self, keys):
        if not keys:
            return {}
        marks = ",".join("?" * len(keys))
        rows = self.db.execute(f"SELECT idempotency_key, content_digest FROM accepted_observations "
                               f"WHERE idempotency_key IN ({marks})", list(keys)).fetchall()
        return dict(rows)

    def persist(self, rows):
        """Insert all rows in one transaction, or none."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.executemany("INSERT INTO accepted_observations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def count(self):
        return self.db.execute("SELECT count(*) FROM accepted_observations").fetchone()[0]


class ObservationsEndpoint:
    def __init__(self, resolver, sink, clock, max_batch_bytes=MAX_BATCH_BYTES, max_records=MAX_RECORDS):
        self.resolver, self.sink, self.clock = resolver, sink, clock
        self.max_batch_bytes, self.max_records = max_batch_bytes, max_records

    def handle(self, method, headers, body):
        headers = {k.lower(): v for k, v in headers.items()}
        if method != "POST":
            return _error(405, "method_not_allowed", "use POST")
        if headers.get("content-type", "").split(";")[0].strip() != "application/json":
            return _error(415, "unsupported_media_type", "use application/json")

        # 2. credential-derived context
        auth = headers.get("authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        try:
            principal = self.resolver.resolve(token, now=self.clock())
            authorize_principal(principal, allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
                                required_scopes={REQUIRED_SCOPE})
        except IdentityResolutionError as error:
            return _error(error.http_status, error.error_code, error.safe_message)

        # 3. byte bound before parsing
        declared = headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_batch_bytes):
            return _error(413, "batch_too_large", f"limit is {self.max_batch_bytes} bytes")
        if len(body) > self.max_batch_bytes:
            return _error(413, "batch_too_large", f"limit is {self.max_batch_bytes} bytes")

        # 4. structure and version
        try:
            batch = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _error(400, "malformed_batch", "body is not JSON")
        if not isinstance(batch, dict) or set(batch) != BATCH_KEYS or not isinstance(batch["observations"], list):
            return _error(400, "malformed_batch", f"body must be an object with exactly {sorted(BATCH_KEYS)}")
        if batch["batch_version"] not in BATCH_VERSIONS:
            return _error(400, "unsupported_batch_version", f"supported: {list(BATCH_VERSIONS)}")
        try:
            batch_id = str(uuid.UUID(batch["batch_id"]))
        except (ValueError, AttributeError, TypeError):
            return _error(400, "malformed_batch", "batch_id must be a UUID")

        # 5. record count
        records = batch["observations"]
        if not records:
            return _error(400, "empty_batch", "at least one observation is required")
        if len(records) > self.max_records:
            return _error(413, "too_many_records", f"limit is {self.max_records} records")

        # 6. tenant and device from the credential; any other value refuses the whole batch
        for index, record in enumerate(records):
            if isinstance(record, dict):
                if "tenant_id" in record and record["tenant_id"] != principal.tenant_id:
                    return _error(403, "mixed_tenant", f"record {index} names another tenant")
                if "device_id" in record and record["device_id"] != principal.device_id:
                    return _error(403, "device_mismatch", f"record {index} names another device")

        # 7. per-record status
        statuses, rows, seen = [None] * len(records), [], {}
        candidates = []
        for index, record in enumerate(records):
            if not isinstance(record, dict):
                statuses[index] = self._status(index, "rejected", None, None, ["malformed_envelope"])
                continue
            errors = envelope_v2.validate(record)
            found = CONTROL_KEYS.intersection(_keys_at_any_depth([record.get("raw_value"),
                                                                  record.get("normalized_value")]))
            if found:
                errors = errors + [f"passive_only: workload keys {sorted(found)}"]
            if _has_unstorable_value(record):
                errors = errors + ["unstorable_value"]
            if errors:
                statuses[index] = self._status(index, "rejected", None, record.get("observation_id"), errors)
                continue
            candidates.append((index, record, record["idempotency_key"], envelope_v2._content_digest(record)))
        stored = self.sink.stored_digests({key for _, _, key, _ in candidates})
        received_at = self.clock().isoformat()
        for index, record, key, digest in candidates:
            oid = stable_observation_id(key)
            previous = seen.get(key, stored.get(key))
            if previous is None:
                seen[key] = digest
                rows.append((oid, principal.tenant_id, principal.device_id, principal.collector_type, key, digest,
                             record["observation_id"], batch_id, json.dumps(record, sort_keys=True), received_at))
                statuses[index] = self._status(index, "accepted", oid, record["observation_id"], [])
            elif previous == digest:
                statuses[index] = self._status(index, "duplicate", oid, record["observation_id"], [])
            else:
                statuses[index] = self._status(index, "conflict", oid, record["observation_id"],
                                               ["same source record already received with different content"])

        # 8. one durable transaction, then the receipt
        if rows:
            self.sink.persist(rows)
        counts = {s: sum(1 for x in statuses if x["status"] == s)
                  for s in ("accepted", "duplicate", "conflict", "rejected")}
        return Response(202, {"receipt": {
            "receipt_id": str(uuid.uuid4()), "batch_id": batch_id, "batch_version": batch["batch_version"],
            "tenant_id": principal.tenant_id, "device_id": principal.device_id,
            "received_at": received_at, "counts": counts}, "records": statuses})

    @staticmethod
    def _status(index, status, observation_id, collector_observation_id, errors):
        return {"index": index, "status": status, "observation_id": observation_id,
                "collector_observation_id": collector_observation_id, "errors": errors}


def as_wsgi(endpoint):
    """Minimal WSGI adapter: POST ROUTE only. Reads at most max_batch_bytes + 1 bytes."""
    reasons = {202: "Accepted", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
               405: "Method Not Allowed", 413: "Content Too Large", 415: "Unsupported Media Type"}

    def app(environ, start_response):
        if environ.get("PATH_INFO") != ROUTE:
            response = _error(404, "not_found", f"use {ROUTE}")
        else:
            headers = {k[5:].replace("_", "-"): v for k, v in environ.items() if k.startswith("HTTP_")}
            for key in ("CONTENT_TYPE", "CONTENT_LENGTH"):
                if environ.get(key):
                    headers[key.replace("_", "-")] = environ[key]
            body = environ["wsgi.input"].read(endpoint.max_batch_bytes + 1)
            response = endpoint.handle(environ["REQUEST_METHOD"], headers, body)
        payload = response.json().encode()
        start_response(f"{response.status} {reasons[response.status]}",
                       [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))])
        return [payload]

    return app
