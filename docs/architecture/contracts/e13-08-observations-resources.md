# E13-08 - Observation and Receipt Read Resources Contract

Status: Accepted initial contract for `UAD-E13-WP08-T01` ([#967](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/967))

Parent: `UAD-E13-WP08` ([#951](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/951)) - native children: fixtures #987, contract verification #988. Depends on E12-02 ([#854](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/854)) and E13-03 ([#914](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)).

## 1. Purpose and scope

This contract defines the authorized, read-only API for ingest receipts and normalized observation history. It is separate from raw evidence: this synchronous API serves projected normalized facts and receipt metadata, while raw payloads remain behind the asynchronous authorized export surface.

Implementation: `services/api/observations/resources/observation_read_models.py` and `observation_read_service.py`. Fixture: `services/api/observations/resources/fixtures.json`. Tests: `services/api/observations/resources/test_api_observations_resources.py`.

No collector, MDM query or device command is executed synchronously: the service only reads stored records.

## 2. Tenant and device scope

- Tenant scope comes from the verified principal (`TenantScope.from_principal`, #979). A client-supplied tenant (path or query) is only compared against it and rejected on mismatch (`403 UAD_AUTH_TENANT_MISMATCH`); it is never trusted.
- The path tenant must equal the principal tenant and the request-context tenant.
- Reads are authorized by the E13-03 policy route matrix on `GET /api/v1/tenants/{tenant_id}/observations` (`tenant:read`, interactive principals). Collectors are denied read endpoints (`403`).
- A record from another tenant is treated exactly like a missing record: the same `404 UAD_RESOURCE_NOT_FOUND` document, with no tenant, device or ID detail.
- The optional `device_id` filter narrows a tenant read; it never widens scope.

## 3. Resources

<!-- BEGIN RESOURCE TABLE -->
| resource | path | scope | raw evidence |
|---|---|---|---|
| observations | `GET /api/v1/tenants/{tenant_id}/observations` | tenant, optional device | redacted |
| observation | `GET /api/v1/tenants/{tenant_id}/observations/{observation_id}` | tenant | redacted |
| receipts | `GET /api/v1/tenants/{tenant_id}/observations/receipts` | tenant, optional device | absent |
| receipt | `GET /api/v1/tenants/{tenant_id}/observations/receipts/{receipt_id}` | tenant | absent |
<!-- END RESOURCE TABLE -->

## 4. Normalized observation read model

```json
{
  "record_kind": "normalized_observation",
  "observation_id": "<uuid>",
  "device_id": "<uuid>",
  "source": {"source_id": "<uuid>", "source_record_id": "...", "source_namespace": "...", "collector_version": "...", "schema_version": "1.0.0"},
  "timestamps": {"observed_at": null, "observed_at_status": "unknown", "ingested_at": "...", "ordering": "ingested_at"},
  "normalized_facts": {"...": "..."},
  "value_display": null,
  "quality": {"state": "conflicting", "reasons": ["..."], "verified": false, "unverified": true, "conflicting": true, "coerced": false},
  "catalog_match": {"catalog_id": null, "match_confidence": null, "resolved": false},
  "raw_evidence": {"disposition": "redacted", "raw_present": true, "redacted_field_count": 2, "reason": "..."}
}
```

- `observed_at` is nullable and preserved exactly. It is never copied from `ingested_at`; `observed_at_status` is `known` or `unknown`. Lists order by `ingested_at` (then observation ID).
- Source provenance (source ID, source record ID, source namespace, collector and schema versions) is always present.
- `quality.state` is the recorded schema state; `verified` means `observed`. `conflicting` keeps the recorded facts but sets `value_display` to null - the API never chooses between disagreeing sources.
- `catalog_match` preserves the null `catalog_id`/`match_confidence` pair; a resolved catalog ID carries its confidence.
- No tenant ID is served.

## 5. Raw evidence separation

`raw_evidence.disposition` is always `redacted`: raw payloads are never returned by this API. Only presence and a field count are reported. Raw access is the asynchronous authorized export surface (E14 retention and privacy rules), never a synchronous read. Requests for raw state (`include_raw`, `raw_value`, ...) or collector execution (`execute`, `refresh`, `run`, ...) are refused with `403 UAD_AUTH_FORBIDDEN`.

## 6. Receipts

Receipts are served as metadata:

```json
{"record_kind": "ingest_receipt", "receipt_id": "<uuid>", "batch_id": "<uuid>", "batch_version": "1.0.0",
 "device_id": "<uuid>", "received_at": "...", "counts": {"accepted": 1, "duplicate": 1, "conflict": 0, "rejected": 1},
 "mixed_success": true,
 "records": [{"index": 0, "status": "accepted", "observation_id": "<uuid>", "collector_observation_id": "<uuid>", "errors": []}],
 "raw_evidence": {"disposition": "redacted", "raw_present": true, "reason": "..."},
 "capabilities": {"read_only": true, "synchronous_collector_execution": false, "raw_evidence": "asynchronous_export_only", "actions": []}}
```

`mixed_success` is true when more than one status count is non-zero. Rejected records have a null `observation_id` and error codes only. The counts must equal the record statuses.

## 7. Cursor pagination

Collections return `{cursor, next_cursor, items[]}` using the E13-01 signed keyset cursor, bound to the tenant ID and the canonical filter set. A cursor from another tenant or filter set is `400 UAD_REQ_INVALID_CURSOR`. `limit` defaults to 50 and is bounded at 200. No offset is accepted.

## 8. Error dispositions

| Condition | Code | HTTP |
| --- | --- | --- |
| Unauthenticated | `UAD_AUTH_UNAUTHENTICATED` | 401 |
| Wrong principal kind, missing scope, write method, raw/execution request | `UAD_AUTH_FORBIDDEN` | 403 |
| Tenant override or mismatch | `UAD_AUTH_TENANT_MISMATCH` | 403 |
| Unknown observation/receipt/route or cross-tenant record | `UAD_RESOURCE_NOT_FOUND` | 404 |
| Malformed path or parameter | `UAD_REQ_INVALID_FORMAT` | 400 |
| Invalid, expired or cross-scope cursor | `UAD_REQ_INVALID_CURSOR` | 400 |

Every failure is a canonical E13-01 RFC 9457 problem document with no raw server detail.

## 9. Fixture cases

<!-- BEGIN CASE TABLE -->
| case | expected |
|---|---|
| `observations-list` | 200 items=4 |
| `observations-device-filter` | 200 items=3 |
| `observations-quality-filter` | 200 items=1 |
| `observations-source-filter` | 200 items=3 |
| `observation-detail` | 200 observed_at=2026-01-01T00:00:00Z |
| `observation-unknown-time` | 200 observed_at=None |
| `observation-conflicting` | 200 value_display=None |
| `observation-catalog-match` | 200 |
| `observation-cross-tenant` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `observation-missing` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `receipts-list` | 200 items=1 |
| `receipt-detail-mixed` | 200 mixed_success=True |
| `receipt-cross-tenant` | 404 code=UAD_RESOURCE_NOT_FOUND |
| `context-tenant-mismatch` | 403 code=UAD_AUTH_TENANT_MISMATCH |
| `path-tenant-mismatch` | 403 code=UAD_AUTH_TENANT_MISMATCH |
| `collector-denied` | 403 code=UAD_AUTH_FORBIDDEN |
| `unauthenticated` | 401 code=UAD_AUTH_UNAUTHENTICATED |
| `include-raw-denied` | 403 code=UAD_AUTH_FORBIDDEN |
| `execute-denied` | 403 code=UAD_AUTH_FORBIDDEN |
| `unknown-param` | 400 code=UAD_REQ_INVALID_FORMAT |
| `invalid-cursor` | 400 code=UAD_REQ_INVALID_CURSOR |
| `pagination` | 200 items=1 next_cursor=True |
| `write-method` | 403 code=UAD_AUTH_FORBIDDEN |
| `malformed-observation-id` | 400 code=UAD_REQ_INVALID_FORMAT |
| `unknown-subroute` | 404 code=UAD_RESOURCE_NOT_FOUND |
<!-- END CASE TABLE -->

## 10. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/observations/resources/
```

The suite covers every fixture case, indistinguishable cross-tenant and missing documents, nullable `observed_at` without invention, non-coercion of conflicting values, provenance and catalog matching, raw redaction, tenant-ID absence, metadata-only receipts, tenant- and filter-bound cursors, store validation, fixture validation and document/fixture sync.

## 11. Deferred

- No PostgreSQL or live HTTP server: the contract runs against an in-memory store.
- Raw evidence export is the separate asynchronous privacy surface.
- Rate limiting, audit events and retention are E13/E14 concerns.
- Native children #987/#988 own the planned `tests/fixtures/uad/e13/observations/...` and `tests/contracts/uad/e13/observations/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 12. References

- E12-02 HTTP observation batches: `docs/architecture/contracts/e12-02-http-observations.md`
- E13-01 API conventions: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-02 principals: `docs/architecture/contracts/e13-02-auth-identity.md`
- E13-03 authorization: `docs/architecture/contracts/e13-03-auth-policy.md`
- Tenant isolation: `services/api/isolation/tenant/`, `docs/architecture/contracts/e13-20-isolation-tenant.md`
- Observation envelope: `schemas/observations/v1.json`
- RFC 9457: https://www.rfc-editor.org/rfc/rfc9457
