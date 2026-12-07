# Versioned API Request and Response Examples (`UAD-E19-WP08-T01`)

- **Work items:** [UAD-E19-WP08-T01 (#1417)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1417) · parent [UAD-E19-WP08 (#1395)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1395) · subtask [UAD-E19-WP08-T01-ST01 (#1438)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1438)
- **Authoritative contracts & schemas:** [Three independent collections](../architecture/three-collections.md), [E13-01 REST API baseline](../architecture/contracts/e13-01-architecture-contracts.md), [E13-03 authorization policy](../architecture/contracts/e13-03-auth-policy.md), [E13-08 observation reads](../architecture/contracts/e13-08-observations-resources.md), [E13-09 hardware catalog API](../architecture/contracts/e13-09-catalog-hardware.md), [E13-10 software catalog API](../architecture/contracts/e13-10-catalog-software.md), [E13-18 OpenAPI specification](../architecture/contracts/e13-18-openapi-spec.md), [OpenAPI 3.1.0 baseline](../../services/api/openapi/spec/openapi-v1.json), [Observation envelope v1](../../schemas/observations/v1.json)
- **Source-pinned synthetic fixture:** [`tests/fixtures/api/e19-wp08/versioned-request-response-examples.json`](../../tests/fixtures/api/e19-wp08/versioned-request-response-examples.json)
- **Contract verification suite:** [`tests/contracts/test_e19_wp08_publish_versioned_request_respon.py`](../../tests/contracts/test_e19_wp08_publish_versioned_request_respon.py)

This document publishes versioned (`1.0.0`, OpenAPI `3.1.0`) request and response examples covering consent-filtered inventory, source lineage, opaque cursor pagination, unknown matches, unsupported sources, and redacted error dispositions distinguishing genuine not-found responses from configured privacy-preserving cross-tenant denial. All tenant, device, observation, and catalog identifiers are synthetic fixture IDs.

---

## 1. Architectural Boundaries and Pinned Source Digests

1. **Three-collection isolation:** PostgreSQL separates `user_data` (private plane `/api/v1/tenants/{tenant_id}/...`), `hardware_catalog`, and `software_catalog` (shared catalog plane `/api/v1/{hardware,software}/catalog/...`). Catalog responses never expose `tenant_id`, `device_id`, `installation_id`, `raw_payload`, or physical serial numbers.
2. **Passive discovery vs. compute opt-in:** `passive_discovery` consent (`authorizes_work_execution: false`) enables read-only inventory projection only. `compute_participation` defaults to `off` and requires a separate explicit opt-in grant; workload control keys in observation payloads fail closed with `422 UAD_PASSIVE_POLICY_VIOLATION` (`passive_phase1_violation`).
3. **Source payload lineage and dual clocks:** Normalized observations preserve `source_id`, `source_record_id`, `source_namespace`, `collector_version`, `schema_version`, and both `observed_at` (nullable valid time, never copied from `ingested_at`) and `ingested_at` (non-null transaction time). Raw payloads are redacted synchronously (`raw_evidence.disposition: "redacted"`).
4. **Explicit unknowns:** Unmatched observations keep `catalog_id: null`, `match_confidence: null`, and `quality.state: "unknown"` inside `user_data`. Unverified hardware revisions remain explicit (`revision_status: "unresolved"`, `revision_label: null`).
5. **Not found vs. privacy-preserving denial:** Genuine missing objects (`object_not_found`) and cross-tenant object lookups (`cross_tenant_object`) return the exact same `404 UAD_RESOURCE_NOT_FOUND` RFC 9457 body with `details: {}` under the configured `privacy_preserving_not_found` policy (preventing existence probing), while cross-tenant paths/contexts return `403 UAD_AUTH_TENANT_MISMATCH` and principal/scope/raw-access violations return `403 UAD_AUTH_FORBIDDEN`.

<!-- BEGIN pinned-sources -->
| Contract / Schema File | Pinned SHA-256 Digest |
| --- | --- |
| `services/api/openapi/spec/openapi-v1.json` | `47193462d7898566c74d32666fc01f25d6f72c0fa140aab800c500823de90d8e` |
| `schemas/observations/v1.json` | `c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `services/api/architecture/contracts/api_errors.py` | `af7575ddaa41c518c0146b0d38ba8b9e83fe273443f2a80c6c930d1ad5b11fa1` |
| `services/api/architecture/contracts/pagination.py` | `4665966dba54e0ff216a7759d46cac6bc4e4fdffb7e42a57dc39ea9e574fbf80` |
| `services/api/architecture/contracts/boundaries.py` | `95cc0c0e460275e51b1ce7907fb8568171fa64c23589ee265a610f4590e25c37` |
| `services/api/user-data/consent-management/consent_management.py` | `5c7eccc004e4702c459cfecf4e04ade28725ba0aeea61478988642eab36281e1` |
| `services/api/observations/resources/observation_read_service.py` | `43104ce83c8abc9688a3135abdf7fa3e23eb752f0c99d8ad31b7aa1445fa59e3` |
| `services/api/catalog/hardware/hardware_catalog_api.py` | `17e275f5bb2087cf47cd2794613c305c8a2b64d3c3630c2ecb42c1081be1c0fe` |
| `services/api/catalog/software/software_catalog_api.py` | `11caf86c4de5dcdef272aec542a639eddd3be6bb5eea7ae36267c6d285c4e9f9` |
| `services/ingest/validate/envelope/envelope_validator.py` | `8b04ad094a892d01f2e89ac65454a7a04bf1251d5531105ac61a499102544a1c` |
<!-- END pinned-sources -->

---

## 2. Example Coverage Matrix

Every example below uses synthetic fixture IDs from [`versioned-request-response-examples.json`](../../tests/fixtures/api/e19-wp08/versioned-request-response-examples.json) and is replayed through the offline local API stub.

<!-- BEGIN example-matrix -->
| Example ID | Category | Method & Path | OpenAPI `operationId` | HTTP Status | Error / Policy Code | Collection |
| --- | --- | --- | --- | --- | --- | --- |
| `ex-01-consents-list` | `consent_filtered_inventory` | `GET /api/v1/tenants/{tenant_id}/consents` | `get_tenants_tenant_id_consents` | `200` | — | `user_data` |
| `ex-02-consent-filtered-devices` | `consent_filtered_inventory` | `GET /api/v1/tenants/{tenant_id}/devices` | `get_tenants_tenant_id_devices` | `200` | — | `user_data` |
| `ex-03-source-lineage-observations` | `source_lineage` | `GET /api/v1/tenants/{tenant_id}/observations` | `get_tenants_tenant_id_observations` | `200` | — | `user_data` |
| `ex-04-ingest-batch-accepted` | `source_lineage` | `POST /api/v1/tenants/{tenant_id}/observations` | `post_tenants_tenant_id_observations` | `202` | — | `user_data` |
| `ex-05-pagination-page-1` | `pagination` | `GET /api/v1/hardware/catalog/products?limit=1` | `get_hardware_catalog_products` | `200` | — | `hardware_catalog` |
| `ex-06-pagination-page-2` | `pagination` | `GET /api/v1/hardware/catalog/products?limit=1&cursor=<opaque>` | `get_hardware_catalog_products` | `200` | — | `hardware_catalog` |
| `ex-07-hardware-unresolved-revision` | `unknown_match` | `GET /api/v1/hardware/catalog/revisions/{revision_id}` | `get_hardware_catalog_revisions_revision_id` | `200` | — | `hardware_catalog` |
| `ex-08-pagination-invalid-cursor` | `pagination` | `GET /api/v1/hardware/catalog/products?limit=1&cursor=20` | `get_hardware_catalog_products` | `400` | `UAD_REQ_INVALID_CURSOR` | `hardware_catalog` |
| `ex-09-unsupported-source` | `unsupported_source` | `POST /api/v1/tenants/{tenant_id}/observations` | `post_tenants_tenant_id_observations` | `400` | `UAD_REQ_INVALID_FORMAT` | `user_data` |
| `ex-10-not-found-catalog-identifier` | `not_found` | `GET /api/v1/hardware/catalog/identifiers?namespace=usb&value=ffff:0000` | `get_hardware_catalog_identifiers` | `404` | `UAD_RESOURCE_NOT_FOUND` | `hardware_catalog` |
| `ex-11-not-found-private-observation` | `not_found` | `GET /api/v1/tenants/{tenant_id}/observations/{observation_id}` | `—` (E13-08 item) | `404` | `UAD_RESOURCE_NOT_FOUND` | `user_data` |
| `ex-12-cross-tenant-privacy-preserving-denial` | `cross_tenant_privacy_denial` | `GET /api/v1/tenants/{tenant_id}/observations/{foreign_observation_id}` | `—` (E13-08 item) | `404` | `UAD_RESOURCE_NOT_FOUND` (`privacy_preserving_not_found`) | `user_data` |
| `ex-13-cross-tenant-path-boundary-denial` | `cross_tenant_boundary_denial` | `GET /api/v1/tenants/{foreign_tenant_id}/observations` | `get_tenants_tenant_id_observations` | `403` | `UAD_AUTH_TENANT_MISMATCH` | `user_data` |
| `ex-14-collector-read-forbidden` | `redacted_error_policy` | `GET /api/v1/tenants/{tenant_id}/observations` | `get_tenants_tenant_id_observations` | `403` | `UAD_AUTH_FORBIDDEN` | `user_data` |
| `ex-15-passive-policy-violation` | `redacted_error_policy` | `POST /api/v1/tenants/{tenant_id}/observations` | `—` (E12-04 policy) | `422` | `UAD_PASSIVE_POLICY_VIOLATION` | `user_data` |
<!-- END example-matrix -->

---

## 3. Positive Examples

### 3.1 Consent-Filtered Inventory (`ex-01-consents-list`, `ex-02-consent-filtered-devices`)

`GET /api/v1/tenants/{tenant_id}/consents` exposes tenant-scoped consent grants evaluated via `ConsentRegistry`. Withdrawn grants (`g-synth-alpha-hw-02-withdrawn`) stay retained in history with `decision: "denied"` and `reason: "withdrawn_consent"`, and `compute_opt_in_default` remains `"off"`.

<!-- BEGIN ex-01-consents-list -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/consents",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-01",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 200,
    "content_type": "application/json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-01",
      "Content-Type": "application/json"
    },
    "body": {
      "schema_version": "1.0.0",
      "policy_version": "notice-2026-01",
      "compute_opt_in_default": "off",
      "items": [
        {
          "grant_id": "g-synth-alpha-hw-01",
          "schema_version": "1.0.0",
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "purpose": "passive_discovery",
          "category": "hardware",
          "policy_version": "notice-2026-01",
          "effective_at": "2025-12-01T00:00:00Z",
          "expires_at": "2027-01-01T00:00:00Z",
          "withdrawn_at": null,
          "decision": "allowed",
          "reason": "consent_active",
          "authorizes_work_execution": false
        },
        {
          "grant_id": "g-synth-alpha-hw-02-withdrawn",
          "schema_version": "1.0.0",
          "device_id": "25941709-aeca-49bd-bad5-7bda6f21a621",
          "purpose": "passive_discovery",
          "category": "hardware",
          "policy_version": "notice-2026-01",
          "effective_at": "2025-12-01T00:00:00Z",
          "expires_at": "2027-01-01T00:00:00Z",
          "withdrawn_at": "2025-12-31T00:00:00Z",
          "decision": "denied",
          "reason": "withdrawn_consent",
          "authorizes_work_execution": false
        }
      ]
    }
  }
}
```
<!-- END ex-01-consents-list -->

`GET /api/v1/tenants/{tenant_id}/devices` projects only devices with an active `passive_discovery` grant (`15941709-aeca-49bd-bad5-7bda6f21a620`), excluding devices with `withdrawn_consent` or `scope_mismatch`, and keeps `compute_participation: "off"`.

<!-- BEGIN ex-02-consent-filtered-devices -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/devices",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-02",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 200,
    "content_type": "application/json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-02",
      "Content-Type": "application/json"
    },
    "body": {
      "cursor": null,
      "next_cursor": null,
      "consent_filter": {
        "purpose": "passive_discovery",
        "category": "hardware",
        "policy_version": "notice-2026-01",
        "excluded_count": 2,
        "excluded_reasons": [
          "withdrawn_consent",
          "scope_mismatch"
        ]
      },
      "items": [
        {
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "enrollment_id": "e1000000-0000-4000-8000-000000000001",
          "display_name": "synthetic-workstation-alpha-01",
          "status": "online",
          "compute_participation": "off",
          "consent_decision": "allowed",
          "consent_reason": "consent_active",
          "last_observed_at": "2026-01-01T00:00:00Z",
          "last_ingested_at": "2026-01-01T00:05:00Z"
        }
      ]
    }
  }
}
```
<!-- END ex-02-consent-filtered-devices -->

### 3.2 Source Lineage, Dual Clocks, Unknown Matches, and Ingest Receipt (`ex-03`, `ex-04`)

`GET /api/v1/tenants/{tenant_id}/observations` preserves source lineage (`source_id`, `source_record_id`, `source_namespace`, `collector_version`, `schema_version`), distinct `observed_at` vs. `ingested_at` timestamps, explicit `observed_at: null` (`observed_at_status: "unknown"`), explicit unknown catalog match (`catalog_id: null`, `match_confidence: null`), non-coerced conflicts (`value_display: null`), and redacted raw evidence.

<!-- BEGIN ex-03-source-lineage-observations -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-03",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 200,
    "content_type": "application/json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-03",
      "Content-Type": "application/json"
    },
    "body": {
      "cursor": null,
      "next_cursor": null,
      "items": [
        {
          "record_kind": "normalized_observation",
          "observation_id": "0a000000-0000-4000-8000-000000000001",
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "source": {
            "source_id": "1a000000-0000-4000-8000-000000000001",
            "source_record_id": "synthetic-rec-01",
            "source_namespace": "osquery",
            "collector_version": "osquery-integration-1.0.0",
            "schema_version": "1.0.0"
          },
          "timestamps": {
            "observed_at": "2026-01-01T00:00:00Z",
            "observed_at_status": "known",
            "ingested_at": "2026-01-01T00:05:00Z",
            "ordering": "ingested_at"
          },
          "normalized_facts": {
            "cpu": {
              "brand": "Example CPU X100"
            },
            "memory_bytes": 17179869184
          },
          "value_display": {
            "cpu": {
              "brand": "Example CPU X100"
            },
            "memory_bytes": 17179869184
          },
          "quality": {
            "state": "observed",
            "reasons": [],
            "verified": true,
            "unverified": false,
            "conflicting": false,
            "coerced": false
          },
          "catalog_match": {
            "catalog_id": "e0000000-0000-4000-8000-000000000001",
            "match_confidence": 0.9,
            "resolved": true
          },
          "raw_evidence": {
            "disposition": "redacted",
            "raw_present": true,
            "redacted_field_count": 2,
            "reason": "raw payloads are served only through the asynchronous authorized export surface"
          }
        },
        {
          "record_kind": "normalized_observation",
          "observation_id": "0a000000-0000-4000-8000-000000000002",
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "source": {
            "source_id": "1a000000-0000-4000-8000-000000000002",
            "source_record_id": "synthetic-rec-02",
            "source_namespace": "boinc",
            "collector_version": "boinc-adapter-1.0.0",
            "schema_version": "1.0.0"
          },
          "timestamps": {
            "observed_at": null,
            "observed_at_status": "unknown",
            "ingested_at": "2026-01-01T00:06:00Z",
            "ordering": "ingested_at"
          },
          "normalized_facts": {
            "field_name": "gpu_model",
            "value": null,
            "value_state": "unknown",
            "passive_only": true
          },
          "value_display": {
            "field_name": "gpu_model",
            "value": null,
            "value_state": "unknown",
            "passive_only": true
          },
          "quality": {
            "state": "unknown",
            "reasons": [
              "unmatched_vendor_model_string"
            ],
            "verified": false,
            "unverified": true,
            "conflicting": false,
            "coerced": false
          },
          "catalog_match": {
            "catalog_id": null,
            "match_confidence": null,
            "resolved": false
          },
          "raw_evidence": {
            "disposition": "redacted",
            "raw_present": true,
            "redacted_field_count": 2,
            "reason": "raw payloads are served only through the asynchronous authorized export surface"
          }
        },
        {
          "record_kind": "normalized_observation",
          "observation_id": "0a000000-0000-4000-8000-000000000003",
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "source": {
            "source_id": "1a000000-0000-4000-8000-000000000001",
            "source_record_id": "synthetic-rec-03",
            "source_namespace": "osquery",
            "collector_version": "osquery-integration-1.0.0",
            "schema_version": "1.0.0"
          },
          "timestamps": {
            "observed_at": "2026-01-01T00:01:00Z",
            "observed_at_status": "known",
            "ingested_at": "2026-01-01T00:07:00Z",
            "ordering": "ingested_at"
          },
          "normalized_facts": {
            "memory_bytes": {
              "candidates": [
                17179869184,
                34359738368
              ]
            }
          },
          "value_display": null,
          "quality": {
            "state": "conflicting",
            "reasons": [
              "sources_disagree"
            ],
            "verified": false,
            "unverified": true,
            "conflicting": true,
            "coerced": false
          },
          "catalog_match": {
            "catalog_id": null,
            "match_confidence": null,
            "resolved": false
          },
          "raw_evidence": {
            "disposition": "redacted",
            "raw_present": false,
            "redacted_field_count": 0,
            "reason": "raw payloads are served only through the asynchronous authorized export surface"
          }
        }
      ]
    }
  }
}
```
<!-- END ex-03-source-lineage-observations -->

`POST /api/v1/tenants/{tenant_id}/observations` accepts a device-bound `collector_service` batch validated against `schemas/observations/v1.json` and `envelope_validator.py`, returning a metadata-only `ingest_receipt` (`202 Accepted`).

<!-- BEGIN ex-04-ingest-batch-accepted -->
```json
{
  "request": {
    "method": "POST",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-collector-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-04",
      "Content-Type": "application/json"
    },
    "body": {
      "batch_version": "1.0.0",
      "batch_id": "b0000000-0000-4000-8000-000000000001",
      "source_namespace": "boinc",
      "observations": [
        {
          "source_id": "1a000000-0000-4000-8000-000000000002",
          "source_record_id": "synthetic-boinc-rec-04",
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "observation_id": "0a000000-0000-4000-8000-000000000010",
          "observed_at": "2026-01-01T00:00:00Z",
          "ingested_at": "2026-01-01T00:01:00Z",
          "collector_version": "boinc-adapter-1.0.0",
          "schema_version": "1.0.0",
          "raw_value": {
            "p_ncpus": 8,
            "p_vendor": "ExampleSilicon",
            "p_model": "Model X100"
          },
          "normalized_value": {
            "field_name": "cpu_cores",
            "value": 8,
            "value_state": "observed",
            "specificity": "structured_attribute",
            "permission_state": "granted",
            "lineage_group": "cpu-inventory",
            "derived_from_record_id": "synthetic-boinc-rec-04",
            "passive_only": true
          },
          "catalog_id": null,
          "match_confidence": null,
          "quality": {
            "state": "observed",
            "reasons": []
          }
        }
      ]
    }
  },
  "response": {
    "status": 202,
    "content_type": "application/json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-04",
      "Content-Type": "application/json"
    },
    "body": {
      "record_kind": "ingest_receipt",
      "receipt_id": "f0000000-0000-4000-8000-000000000001",
      "batch_id": "b0000000-0000-4000-8000-000000000001",
      "batch_version": "1.0.0",
      "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
      "received_at": "2026-01-01T00:01:00Z",
      "counts": {
        "accepted": 1,
        "duplicate": 0,
        "conflict": 0,
        "rejected": 0
      },
      "mixed_success": false,
      "records": [
        {
          "index": 0,
          "status": "accepted",
          "observation_id": "0a000000-0000-4000-8000-000000000010",
          "collector_observation_id": "0a000000-0000-4000-8000-000000000010",
          "errors": []
        }
      ],
      "raw_evidence": {
        "disposition": "redacted",
        "raw_present": true,
        "reason": "receipts carry status metadata only; raw payloads are never included"
      }
    }
  }
}
```
<!-- END ex-04-ingest-batch-accepted -->

### 3.3 Stable Opaque Cursor Pagination (`ex-05-pagination-page-1`, `ex-06-pagination-page-2`)

Shared catalog collections implement `components.schemas.Page` (`{cursor, next_cursor, items}`) with HMAC-SHA256 signed keyset cursors bound to `(version, resource, tenant_id=null, last_key, direction, issued_at)`.

<!-- BEGIN ex-05-pagination-page-1 -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/hardware/catalog/products",
    "query": {
      "limit": "1"
    },
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-05",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 200,
    "content_type": "application/json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-05",
      "Content-Type": "application/json"
    },
    "body": {
      "cursor": null,
      "next_cursor": "eyJkaXJlY3Rpb24iOiJuZXh0IiwiaXNzdWVkX2F0IjoxNzY3MjI1NjAwLCJsYXN0X2tleSI6InVhZC1ody1wcm9kOmV4YW1wbGUtc2lsaWNvbi9tb2RlbC14MTAwIiwicmVzb3VyY2UiOiJwcm9kdWN0cyIsInRlbmFudF9pZCI6bnVsbCwidmVyc2lvbiI6MX0.IT60sZXLVS69jRNf1qVvM4sz-WjCLrIqUVHH03G0oJ8",
      "items": [
        {
          "id": "uad-hw-prod:example-silicon/model-x100",
          "vendor_id": "uad-hw-ven:example-silicon",
          "vendor_name": "Example Silicon",
          "category": "cpu",
          "title": "Model X100",
          "revision_count": 3,
          "unresolved_revision": true,
          "identifier_count": 1
        }
      ]
    }
  }
}
```
<!-- END ex-05-pagination-page-1 -->

<!-- BEGIN ex-06-pagination-page-2 -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/hardware/catalog/products",
    "query": {
      "limit": "1",
      "cursor": "eyJkaXJlY3Rpb24iOiJuZXh0IiwiaXNzdWVkX2F0IjoxNzY3MjI1NjAwLCJsYXN0X2tleSI6InVhZC1ody1wcm9kOmV4YW1wbGUtc2lsaWNvbi9tb2RlbC14MTAwIiwicmVzb3VyY2UiOiJwcm9kdWN0cyIsInRlbmFudF9pZCI6bnVsbCwidmVyc2lvbiI6MX0.IT60sZXLVS69jRNf1qVvM4sz-WjCLrIqUVHH03G0oJ8"
    },
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-06",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 200,
    "content_type": "application/json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-06",
      "Content-Type": "application/json"
    },
    "body": {
      "cursor": "eyJkaXJlY3Rpb24iOiJuZXh0IiwiaXNzdWVkX2F0IjoxNzY3MjI1NjAwLCJsYXN0X2tleSI6InVhZC1ody1wcm9kOmV4YW1wbGUtc2lsaWNvbi9tb2RlbC14MTAwIiwicmVzb3VyY2UiOiJwcm9kdWN0cyIsInRlbmFudF9pZCI6bnVsbCwidmVyc2lvbiI6MX0.IT60sZXLVS69jRNf1qVvM4sz-WjCLrIqUVHH03G0oJ8",
      "next_cursor": null,
      "items": [
        {
          "id": "uad-hw-prod:sample-devices/model-y200",
          "vendor_id": "uad-hw-ven:sample-devices",
          "vendor_name": "Sample Devices",
          "category": "gpu",
          "title": "Model Y200",
          "revision_count": 1,
          "unresolved_revision": false,
          "identifier_count": 1
        }
      ]
    }
  }
}
```
<!-- END ex-06-pagination-page-2 -->

### 3.4 Explicit Unresolved Revision in `hardware_catalog` (`ex-07-hardware-unresolved-revision`)

An unverified hardware revision is represented explicitly (`revision_status: "unresolved"`, `revision_label: null`, `resolved: false`, `specifications[].value_status: "unknown"`, `value: null`) rather than guessed.

<!-- BEGIN ex-07-hardware-unresolved-revision -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/hardware/catalog/revisions/uad-hw-rev%3Aexample-silicon%2Fmodel-x100%2Funresolved",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-07",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 200,
    "content_type": "application/json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-07",
      "Content-Type": "application/json"
    },
    "body": {
      "revision": {
        "id": "uad-hw-rev:example-silicon/model-x100/unresolved",
        "product_id": "uad-hw-prod:example-silicon/model-x100",
        "revision_label": null,
        "revision_status": "unresolved",
        "resolved": false,
        "identifiers": [],
        "specifications": [
          {
            "id": null,
            "subject_id": null,
            "name": "base_frequency",
            "unit": "Hz",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "cache_l2",
            "unit": "byte",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "cache_l3",
            "unit": "byte",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "compute_units",
            "unit": "count",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "cores",
            "unit": "count",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "max_frequency",
            "unit": "Hz",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "memory_size",
            "unit": "byte",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "tdp",
            "unit": "W",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          },
          {
            "id": null,
            "subject_id": null,
            "name": "threads",
            "unit": "count",
            "value_status": "unknown",
            "value": null,
            "present": false,
            "evidence": []
          }
        ],
        "evidence": [
          {
            "kind": "publisher_document",
            "source": "synthetic-datasheet",
            "rights": "synthetic",
            "terms": null,
            "retrieved_at": "2026-01-01T00:00:00Z"
          }
        ]
      },
      "product": {
        "id": "uad-hw-prod:example-silicon/model-x100",
        "vendor_id": "uad-hw-ven:example-silicon",
        "category": "cpu",
        "title": "Model X100",
        "vendor_name": "Example Silicon"
      }
    }
  }
}
```
<!-- END ex-07-hardware-unresolved-revision -->

---

## 4. Negative Examples, Redacted Errors, and Privacy-Preserving Denial Policy

### 4.1 Distinguishing Not Found from Configured Privacy-Preserving Denial Policy

| Scenario | Example ID | Configured Policy | External HTTP Response (`application/problem+json`) | Internal Audit Reason |
| --- | --- | --- | --- | --- |
| Unknown catalog identifier | `ex-10-not-found-catalog-identifier` | Standard `404` | `404` `UAD_RESOURCE_NOT_FOUND`, `details: {}` | `identifier_not_found` |
| Missing observation ID in caller's tenant | `ex-11-not-found-private-observation` | Standard `404` | `404` `UAD_RESOURCE_NOT_FOUND`, `details: {}` | `object_not_found` |
| Foreign tenant observation ID requested under caller's path | `ex-12-cross-tenant-privacy-preserving-denial` | `privacy_preserving_not_found` (default) | **Identical** `404` `UAD_RESOURCE_NOT_FOUND`, `details: {}` (no existence oracle) | `cross_tenant_object` |
| Foreign tenant ID in request path or catalog query | `ex-13-cross-tenant-path-boundary-denial` | `explicit_tenant_boundary` | `403` `UAD_AUTH_TENANT_MISMATCH`, `details: {}` | `tenant_mismatch` |
| Disallowed principal (`collector_service` reading observations) | `ex-14-collector-read-forbidden` | `explicit_forbidden` | `403` `UAD_AUTH_FORBIDDEN`, `details: {}` | `principal_not_permitted` |
| Workload control key in passive observation payload | `ex-15-passive-policy-violation` | `passive_only_enforced` | `422` `UAD_PASSIVE_POLICY_VIOLATION`, `details: {}` | `passive_phase1_violation` |

Every error body conforms to RFC 9457 (`components.schemas.Problem`), omits stack traces, SQL, tokens, raw payloads, and tenant/device hints (`details: {}`), and echoes `X-Request-Id`.

### 4.2 Invalid Cursor (`ex-08-pagination-invalid-cursor`)

<!-- BEGIN ex-08-pagination-invalid-cursor -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/hardware/catalog/products",
    "query": {
      "limit": "1",
      "cursor": "20"
    },
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-08",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 400,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-08",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_REQ_INVALID_CURSOR",
      "title": "Invalid cursor",
      "status": 400,
      "detail": "The pagination cursor is invalid or expired.",
      "code": "UAD_REQ_INVALID_CURSOR",
      "message": "The pagination cursor is invalid or expired.",
      "category": "validation",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-08",
      "details": {}
    }
  }
}
```
<!-- END ex-08-pagination-invalid-cursor -->

### 4.3 Unsupported Source (`ex-09-unsupported-source`)

Unregistered source namespaces (`unsupported-custom-agent`) are rejected fail-closed (`envelope_validator.validate_observation` returns `unsupported_source`) and answered with a redacted `400 UAD_REQ_INVALID_FORMAT` problem document.

<!-- BEGIN ex-09-unsupported-source -->
```json
{
  "request": {
    "method": "POST",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-collector-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-09",
      "Content-Type": "application/json"
    },
    "body": {
      "batch_version": "1.0.0",
      "batch_id": "b0000000-0000-4000-8000-000000000002",
      "source_namespace": "unsupported-custom-agent",
      "observations": [
        {
          "source_id": "1a000000-0000-4000-8000-000000000099",
          "source_record_id": "synthetic-unsupported-rec-01",
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "observation_id": "0a000000-0000-4000-8000-000000000099",
          "observed_at": "2026-01-01T00:00:00Z",
          "ingested_at": "2026-01-01T00:01:00Z",
          "collector_version": "unsupported-custom-agent-0.1.0",
          "schema_version": "1.0.0",
          "raw_value": {
            "custom_key": "synthetic-raw-value"
          },
          "normalized_value": {
            "field_name": "cpu_model",
            "value": "Example CPU",
            "value_state": "observed",
            "specificity": "heuristic_label",
            "permission_state": "granted",
            "lineage_group": "cpu-inventory",
            "derived_from_record_id": "synthetic-unsupported-rec-01",
            "passive_only": true
          },
          "catalog_id": null,
          "match_confidence": null
        }
      ]
    }
  },
  "response": {
    "status": 400,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-09",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_REQ_INVALID_FORMAT",
      "title": "Invalid request",
      "status": 400,
      "detail": "The request is malformed or missing required context.",
      "code": "UAD_REQ_INVALID_FORMAT",
      "message": "The request is malformed or missing required context.",
      "category": "validation",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-09",
      "details": {}
    }
  }
}
```
<!-- END ex-09-unsupported-source -->

### 4.4 Genuine Not Found (`ex-10`, `ex-11`) vs. Privacy-Preserving Cross-Tenant Denial (`ex-12`)

<!-- BEGIN ex-10-not-found-catalog-identifier -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/hardware/catalog/identifiers",
    "query": {
      "namespace": "usb",
      "value": "ffff:0000"
    },
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-10",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 404,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-10",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_RESOURCE_NOT_FOUND",
      "title": "Resource not found",
      "status": 404,
      "detail": "The requested resource was not found.",
      "code": "UAD_RESOURCE_NOT_FOUND",
      "message": "The requested resource was not found.",
      "category": "not_found",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-10",
      "details": {}
    }
  }
}
```
<!-- END ex-10-not-found-catalog-identifier -->

<!-- BEGIN ex-11-not-found-private-observation -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations/99999999-9999-4999-8999-999999999999",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-11",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 404,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-11",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_RESOURCE_NOT_FOUND",
      "title": "Resource not found",
      "status": 404,
      "detail": "The requested resource was not found.",
      "code": "UAD_RESOURCE_NOT_FOUND",
      "message": "The requested resource was not found.",
      "category": "not_found",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-11",
      "details": {}
    }
  }
}
```
<!-- END ex-11-not-found-private-observation -->

<!-- BEGIN ex-12-cross-tenant-privacy-preserving-denial -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations/0a000000-0000-4000-8000-000000000004",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-12",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 404,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-12",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_RESOURCE_NOT_FOUND",
      "title": "Resource not found",
      "status": 404,
      "detail": "The requested resource was not found.",
      "code": "UAD_RESOURCE_NOT_FOUND",
      "message": "The requested resource was not found.",
      "category": "not_found",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-12",
      "details": {}
    }
  }
}
```
<!-- END ex-12-cross-tenant-privacy-preserving-denial -->

### 4.5 Explicit Boundary, Principal, and Passive-Policy Denials (`ex-13`, `ex-14`, `ex-15`)

<!-- BEGIN ex-13-cross-tenant-path-boundary-denial -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/tenants/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/observations",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-token-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-13",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 403,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-13",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_AUTH_TENANT_MISMATCH",
      "title": "Tenant boundary denied",
      "status": 403,
      "detail": "Access denied for the requested tenant boundary.",
      "code": "UAD_AUTH_TENANT_MISMATCH",
      "message": "Access denied for the requested tenant boundary.",
      "category": "authorization",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-13",
      "details": {}
    }
  }
}
```
<!-- END ex-13-cross-tenant-path-boundary-denial -->

<!-- BEGIN ex-14-collector-read-forbidden -->
```json
{
  "request": {
    "method": "GET",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-collector-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-14",
      "Accept": "application/json"
    },
    "body": null
  },
  "response": {
    "status": 403,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-14",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_AUTH_FORBIDDEN",
      "title": "Permission denied",
      "status": 403,
      "detail": "Principal lacks permission for this operation.",
      "code": "UAD_AUTH_FORBIDDEN",
      "message": "Principal lacks permission for this operation.",
      "category": "authorization",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-14",
      "details": {}
    }
  }
}
```
<!-- END ex-14-collector-read-forbidden -->

<!-- BEGIN ex-15-passive-policy-violation -->
```json
{
  "request": {
    "method": "POST",
    "path": "/api/v1/tenants/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/observations",
    "query": {},
    "headers": {
      "Authorization": "Bearer uad-synthetic-test-collector-alpha-01",
      "X-Request-Id": "req-e19-wp08-ex-15",
      "Content-Type": "application/json"
    },
    "body": {
      "batch_version": "1.0.0",
      "batch_id": "b0000000-0000-4000-8000-000000000003",
      "source_namespace": "boinc",
      "observations": [
        {
          "source_id": "1a000000-0000-4000-8000-000000000002",
          "source_record_id": "synthetic-boinc-policy-violation-01",
          "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
          "observation_id": "0a000000-0000-4000-8000-000000000098",
          "observed_at": "2026-01-01T00:00:00Z",
          "ingested_at": "2026-01-01T00:01:00Z",
          "collector_version": "boinc-adapter-1.0.0",
          "schema_version": "1.0.0",
          "raw_value": {
            "p_ncpus": 8,
            "workload_control": true
          },
          "normalized_value": {
            "field_name": "cpu_cores",
            "value": 8,
            "value_state": "observed",
            "specificity": "structured_attribute",
            "permission_state": "granted",
            "lineage_group": "cpu-inventory",
            "derived_from_record_id": "synthetic-boinc-policy-violation-01",
            "passive_only": false
          },
          "catalog_id": null,
          "match_confidence": null
        }
      ]
    }
  },
  "response": {
    "status": 422,
    "content_type": "application/problem+json",
    "headers": {
      "X-Request-Id": "req-e19-wp08-ex-15",
      "Content-Type": "application/problem+json"
    },
    "body": {
      "type": "urn:uad:problem:UAD_PASSIVE_POLICY_VIOLATION",
      "title": "Passive policy violation",
      "status": 422,
      "detail": "The request violates the passive discovery policy.",
      "code": "UAD_PASSIVE_POLICY_VIOLATION",
      "message": "The request violates the passive discovery policy.",
      "category": "validation",
      "retryable": false,
      "request_id": "req-e19-wp08-ex-15",
      "details": {}
    }
  }
}
```
<!-- END ex-15-passive-policy-violation -->

---

## 5. Verification Commands

Run offline verification inside `<worktree>`:

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e19_wp08_publish_versioned_request_respon.py
```

Validate the pinned OpenAPI baseline and artifact inventory:

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/openapi/spec/
python3 -B scripts/validation/validate_artifacts.py
```
