# E06-WP11: Initial Inventory Generation

Contract for `UAD-E06-WP11-T01` ([#493](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/493)). Renders the first device, CPU/GPU and compute inventory from reconciled views (the #441 combined-hardware-discovery shape), with source links and times and optional catalog/benchmark facets, exported as synthetic-only reference output. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Implementation: `tests/integration/compute/initial-inventory-generation/e06_initial_inventory_generation.py`. Test suite: `tests/integration/compute/initial-inventory-generation/test_e06_initial_inventory_generation.py`. Fixtures: `tests/fixtures/uad/initial-inventory/initial-inventory-generation.json`.

## 1. Input contract

`InventoryRenderer(authorized_tenants).render(generated_at, views, orphans)` with views shaped as #441 device views (`tenant_id`, `device_uuid`, `generated_at`, `source_links[]`, `fields{name: [{value, source_id, source_record_id, observed_at}]}`, optional `catalog`/`benchmark` dicts) and `orphans` as `{observation_id, tenant_id, device_uuid}` notes. Malformed views/orphans fail closed.

## 2. Output shape

```text
report
  schema_version: "1.0.0"
  generated_at: <report time>
  devices: [row]              # one per authorized device, sorted by (tenant, device_uuid)
  orphans: [note]             # sorted by observation_id
  denied: [note]              # sorted by (tenant, device_uuid)
```

Each `row`: `{tenant_id, device_uuid, generated_at, hostname, facets{cpu,gpu,compute,catalog,benchmark}, unavailable_facets, source_evidence[]}`. `source_evidence` entries carry the original observation time, ingestion time, source record and adapter/schema versions verbatim.

## 3. Hard rules

- **Deterministic.** Rows, evidence, orphans and denials are sorted by stable keys; `export()` is `json.dumps(sort_keys=True)` — identical inputs (including out-of-order replays) yield byte-identical output.
- **One row per authorized device.** Views whose tenant is not authorized are listed under `denied` (`cross_tenant_denied`) and never rendered.
- **Explicit unavailable optional facets.** Absent cpu/gpu/compute facets and missing catalog/benchmark inputs render as `null` and are named in `unavailable_facets`.
- **Orphans are listed, never merged.** An observation without a device view becomes an orphan note; an orphan whose device matches a rendered view is not listed.
- **Passive boundaries.** The fixture explicitly negates workload, credentials, live endpoints and execution claims.

## 4. Fixture cases (`tests/fixtures/uad/initial-inventory/initial-inventory-generation.json`)

| Case | Disposition |
| --- | --- |
| `ig-01-dual-source-host` | boinc+fah view: cpu/gpu/compute facets derived, catalog facet passed through, benchmark `null` + explicit unavailable list, two source-evidence entries |
| `ig-02-single-source-host` | boinc-only view: cpu facet only; gpu/compute/catalog/benchmark explicitly unavailable |
| `ig-03-orphan-observations` | two orphan notes (sorted), the view-bound observation not listed |
| `ig-04-cross-tenant-denial` | tenant-b view denied; only the tenant-a row rendered |
| `ig-05-out-of-order-replays` | the ig-01 view with shuffled links/fields → the identical golden report |

Every case carries an exact `golden` report; the suite asserts rendered == golden.

## 5. Relation to the three collections

Rendered rows are unit-specific user_data records; catalog/benchmark facets are optional links, never catalog definitions. All passive-discovery boundaries follow the [three collections](../../../architecture/three-collections.md) contract unchanged.

## 6. Enforcement

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
```

Runs the full compute-tree suite (this contract plus the combined-discovery, duplicate-detection, conflicting-observation, capability-profile and other suites) offline on synthetic data only.
