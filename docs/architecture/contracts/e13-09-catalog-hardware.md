# E13-09 - Hardware Catalog API Contract

Status: Accepted initial contract for `UAD-E13-WP09-T01` ([#968](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/968))

Parent: `UAD-E13-WP09` ([#952](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/952)) - native children: fixtures #989, contract verification #990.

## 1. Purpose and scope

This contract defines the read-only API that serves `hardware_catalog` product and revision identities with traceable specification edges. It is a shared-catalog-plane surface: tenant-agnostic, `GET`-only, requiring `catalog:read`. It never serves user, device, tenant or serial observations.

Implementation: `services/api/catalog/hardware/hardware_catalog_api.py`. Fixture: `services/api/catalog/hardware/fixtures.json`. Tests: `services/api/catalog/hardware/test_api_catalog_hardware.py`.

The catalog dataset is validated with the E02 universal hardware catalog model (#239), so the API cannot drift from the catalog schema.

## 2. Plane and authorization

- The API is on the **shared catalog plane** (`hardware_catalog`). The base route `/api/v1/hardware/catalog` is the E13-01 route-matrix entry; subpaths are dispatched below it and always authorize against that base route with `catalog:read`.
- Tenant context must be absent. A request context carrying a tenant (for example a private-plane context) is denied with `403 UAD_AUTH_TENANT_MISMATCH`, as is a `tenant_id` query parameter.
- Both interactive users and collector service principals may read the catalog (route matrix); no write method is accepted.
- `X-Request-Id` is required and echoed in the response and in every problem document.
- Physical-unit parameters (`device_id`, `hostname`, `mac_address`, `serial*`, `udid`, `raw_value`, ...) are rejected with `400 UAD_REQ_INVALID_FORMAT`.

## 3. Resources

<!-- BEGIN RESOURCE TABLE -->
| resource | path | description |
|---|---|---|
| `index` | `/api/v1/hardware/catalog` | Service capabilities and resource list |
| `products` | `/api/v1/hardware/catalog/products` | Paginated product identities |
| `product` | `/api/v1/hardware/catalog/products/{product_id}` | Product identity, aliases, revisions and specifications |
| `revisions` | `/api/v1/hardware/catalog/revisions` | Paginated revision identities |
| `revision` | `/api/v1/hardware/catalog/revisions/{revision_id}` | Revision identity and traceable specification edges |
| `identifiers` | `/api/v1/hardware/catalog/identifiers` | Resolve a governed identifier to its subject |
<!-- END RESOURCE TABLE -->

Path parameters are percent-encoded catalog IDs (for example `uad-hw-prod%3Aexample-silicon%2Fmodel-x100`), decoded by the server. Catalog IDs are product-level identifiers, never unit identifiers.

## 4. Identity model

- A product is `(vendor_id, title, category)` with a stable `uad-hw-prod:` ID; equal titles across vendors are different products.
- A revision is `(product_id, revision_label)` for evidenced revisions; an unresolved revision is an explicit row with `revision_status = "unresolved"` and `revision_label = null`. The API serves all revisions of a product and never assigns a physical unit to one (`revision_ambiguity.unit_assignment = "never assigned by this API"`).
- Identifiers are governed `namespace:value` pairs (`pci`, `usb`, `smbios_product`) resolved to exactly one product or revision.
- Aliases stay inside their vendor.

## 5. Specification edges and rights-cleared provenance

Every specification is served with its traceable evidence edge:

```json
{"name": "max_frequency", "unit": "Hz", "value_status": "published", "value": 3000000000, "present": true,
 "evidence": [{"kind": "publisher_document", "source": "synthetic-datasheet", "rights": "synthetic", "terms": null, "retrieved_at": "2026-01-01T00:00:00Z"}]}
```

- Only `cleared` (with `terms`) or `synthetic` evidence is published; any other rights value is refused at serve time and the response fails closed as `500 UAD_INTERNAL` without details.
- A recorded unknown is served explicitly: `value_status: "unknown"`, `value: null`, `present: true`.
- An absent specification is also explicit: `value_status: "unknown"`, `value: null`, `present: false`, `id: null`, `evidence: []`. It is never omitted and never guessed.
- `measured` values keep only `measurement` evidence, `published` values `publisher_document` evidence, per the E02 model.

## 6. No unit or tenant data

The API reuses the E02 leak predicate (`hardware_catalog._leaks`) on every response, so the catalog schema and the serving layer cannot diverge. At any depth the following are refused: `tenant_id`, `user_id`, `device_id`, `device_uuid`, `enrollment_id`, `observation_id`, `installation_id`, `hostname`, `mac_address`, `asset_tag`, `system_uuid`, `smbios_uuid`, `raw_value`, `raw_payload`, and any key containing `serial`. The store also refuses to load a dataset that carries them.

## 7. Cursor pagination

- Collections return exactly `{cursor, next_cursor, items[]}` (E13-01 `Page`).
- The cursor is the E13-01 HMAC-SHA256 signed keyset token: payload `{version, resource, tenant_id, last_key, direction, issued_at}`, `tenant_id` always `null`, secret at least 32 bytes, 300 s default TTL.
- The resource binding includes the canonical filters (`products:category=cpu&vendor_id=...`), so a cursor cannot be replayed against another resource or filter set.
- `last_key` is the last item ID on the page; a cursor whose position no longer exists is rejected. There is no offset or page number.
- `limit` defaults to 50 and is bounded at 200.

## 8. Error dispositions

Problems are E13-01 RFC 9457 documents (`application/problem+json`) with canonical `type`, `title`, `status`, `code`, `message`, `category`, `retryable`, `request_id` and empty `details`.

| Condition | Code | HTTP |
| --- | --- | --- |
| Tenant context on the catalog plane | `UAD_AUTH_TENANT_MISMATCH` | 403 |
| Missing scope, wrong principal, write method | `UAD_AUTH_FORBIDDEN` | 403 |
| Unknown product/revision/identifier or route | `UAD_RESOURCE_NOT_FOUND` | 404 |
| Unit parameter, unknown/invalid query parameter | `UAD_REQ_INVALID_FORMAT` | 400 |
| Invalid, expired or cross-scope cursor | `UAD_REQ_INVALID_CURSOR` | 400 |
| Upstream store unavailable (external callers) | `UAD_DEPENDENCY_UNAVAILABLE` | 503 |
| Unpublishable evidence or leak detected | `UAD_INTERNAL` | 500 |

## 9. Input contract and fixture

`fixtures.json` is labeled synthetic and contains the catalog dataset (`catalog`), request cases (`requests`) and dataset negative controls (`dataset_cases`).

<!-- BEGIN REQUEST TABLE -->
| case | method | path | expected |
|---|---|---|---|
| `index` | GET | `/api/v1/hardware/catalog` | 200 |
| `products` | GET | `/api/v1/hardware/catalog/products` | 200 |
| `products-page` | GET | `/api/v1/hardware/catalog/products` | 200 |
| `products-vendor-filter` | GET | `/api/v1/hardware/catalog/products` | 200 |
| `product-detail` | GET | `/api/v1/hardware/catalog/products/{product_id}` | 200 |
| `product-missing` | GET | `/api/v1/hardware/catalog/products/{product_id}` | 404 UAD_RESOURCE_NOT_FOUND |
| `revision-unresolved` | GET | `/api/v1/hardware/catalog/revisions/{revision_id}` | 200 |
| `revisions` | GET | `/api/v1/hardware/catalog/revisions` | 200 |
| `identifier-lookup` | GET | `/api/v1/hardware/catalog/identifiers` | 200 |
| `identifier-missing` | GET | `/api/v1/hardware/catalog/identifiers` | 404 UAD_RESOURCE_NOT_FOUND |
| `identifier-bad-format` | GET | `/api/v1/hardware/catalog/identifiers` | 400 UAD_REQ_INVALID_FORMAT |
| `tenant-query-denied` | GET | `/api/v1/hardware/catalog/products` | 403 UAD_AUTH_TENANT_MISMATCH |
| `device-query-denied` | GET | `/api/v1/hardware/catalog/products` | 400 UAD_REQ_INVALID_FORMAT |
| `serial-query-denied` | GET | `/api/v1/hardware/catalog/products` | 400 UAD_REQ_INVALID_FORMAT |
| `tenant-context-denied` | GET | `/api/v1/hardware/catalog/products` | 403 UAD_AUTH_TENANT_MISMATCH |
| `missing-scope` | GET | `/api/v1/hardware/catalog/products` | 403 UAD_AUTH_FORBIDDEN |
| `write-method-denied` | POST | `/api/v1/hardware/catalog/products` | 403 UAD_AUTH_FORBIDDEN |
| `invalid-cursor` | GET | `/api/v1/hardware/catalog/products` | 400 UAD_REQ_INVALID_CURSOR |
| `unknown-query-parameter` | GET | `/api/v1/hardware/catalog/products` | 400 UAD_REQ_INVALID_FORMAT |
| `invalid-category` | GET | `/api/v1/hardware/catalog/products` | 400 UAD_REQ_INVALID_FORMAT |
| `duplicate-query-parameter` | GET | `/api/v1/hardware/catalog/products` | 400 UAD_REQ_INVALID_FORMAT |
| `unknown-route` | GET | `/api/v1/hardware/catalog/products/extra/segments` | 404 UAD_RESOURCE_NOT_FOUND |
| `collector-reads-catalog` | GET | `/api/v1/hardware/catalog/products` | 200 |
<!-- END REQUEST TABLE -->

Dataset negative controls patch the catalog and expect the E02 validator's error prefix (`leak:`, `rights not cleared:`, `terms missing:`, `revision:`), and the store must refuse the dataset.

## 10. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/catalog/hardware/
```

The suite covers every request case, canonical problem documents, the shared-plane and read-only index, ambiguous revisions served explicitly, recorded and projected unknown specifications, the leak guard, rights-cleared evidence, dataset negative controls, cursor binding to resource and filters, identifier resolution, non-synthetic fixture rejection and document/fixture sync.

## 11. Deferred

- No PostgreSQL or live HTTP server: the contract is exercised against an in-memory validated store.
- OpenAPI emission for these resources is not included.
- Rate limiting and caching headers are E13-wide concerns.
- Native children #989/#990 own the planned `tests/fixtures/uad/e13/catalog/hardware/` and `tests/contracts/uad/e13/catalog/hardware/` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`; this API does not upgrade it.

## 12. References

- Three collections: `docs/architecture/three-collections.md`
- Separate collections ADR: `docs/adrs/0001-separate-collections.md`
- E13-01 API conventions: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-03 authorization policy: `docs/architecture/contracts/e13-03-auth-policy.md`
- E14-03 hardware catalog tables: `docs/architecture/contracts/e14-03-hardware_catalog-tables.md`
- E02 hardware catalog model: `schemas/hardware-catalog/universal-hardware-catalog-model/`
- Security architecture: `docs/architecture/security.md`
- RFC 9457: https://www.rfc-editor.org/rfc/rfc9457
