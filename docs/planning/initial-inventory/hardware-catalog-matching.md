# E06-WP08: Hardware Catalog Matching

Contract for `UAD-E06-WP08-T01` ([#447](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/447)). Links normalized E06 observations to E08 hardware-catalog identity via the evidence-backed candidate API from `packages/uad_hardware_catalog_matching` (#600). Each link retains the match rule, catalog algorithm revision, contenders and confidence; missing or tied revisions remain unresolved. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Implementation: `tests/integration/compute/hardware-catalog-matching/e06_hardware_catalog_matching.py`. Test suite: `tests/integration/compute/hardware-catalog-matching/test_e06_hardware_catalog_matching.py`. Fixtures: `tests/fixtures/uad/initial-inventory/hardware-catalog-matching.json`.

> **Naming note:** the module/test basenames are prefixed `e06_` (`e06_hardware_catalog_matching.py`, `test_e06_hardware_catalog_matching.py`) so they never collide with the bare `hardware_catalog_matching.py` / `test_hardware_catalog_matching.py` names of the #600 package.

## 1. Input contract

`match(tenant_id, observation)` with `observation = {tenant_id, device_uuid, source_id, source_record_id, observed_at, ingested_at, adapter_version, schema_version, normalized: {pci?, usb?, smbios?, name?}}`. All provenance fields non-empty and `normalized` an object, else the harness fails closed. Only catalog vocabulary (`pci`/`usb`/`smbios`/`name`) is forwarded to the #600 matcher; unit telemetry (device UUID, tenant) never enters the catalog operation — the observation id is the composite `source_id:source_record_id`.

## 2. Output shape

`CatalogMatchResult` carries the full provenance verbatim plus `outcome` (`resolved | ambiguous | needs_review | unresolved_unknown | unmatched_placeholder`), `subject_id`, `candidates`, `method`, `confidence`, `algorithm_revision` and `revision`.

## 3. Hard rules

- **Reproducible links.** The same observation resolves to the identical result on every replay.
- **Revision stays null unless uniquely supported.** `compute_revision` returns a value only when exactly one revision is supported for the resolved model; tied or missing revisions are `null`, never guessed.
- **Source values remain unchanged.** The harness never mutates the observation; tests compare deep copies.
- **Named gate.** The hardware catalog match contract (Dot 2 E08) is called through the pinned #600 API; until the E08 owner and version are pinned elsewhere, the harness pins `algorithm_revision` from the matcher result.

## 4. Fixture cases (`tests/fixtures/uad/initial-inventory/hardware-catalog-matching.json`)

| Case | Disposition |
| --- | --- |
| `hcm-01-exact-pci-tuple` | subsystem-qualified PCI tuple resolves one model; method `identifier_exact`, confidence 1.0, revision `A0`, link reproducible, source unchanged |
| `hcm-02-ambiguous-same-vendor-device` | two models share the base vendor/device tuple → `ambiguous`, `shared_identifier`, both candidates retained, revision null |
| `hcm-03-whitespace-only-alias` | alias differing only in whitespace resolves the model via `alias` (confidence 0.5), revision `A0` |
| `hcm-04-no-match-record` | unknown PCI tuple → `unresolved_unknown`, `no_candidate`, empty candidates, revision null |
| `hcm-05-tied-revision-stays-null` | resolved model with two supported revisions → revision `null` |

## 5. Relation to the three collections

Catalog identity lives in `hardware_catalog`; the provenance-carrying links are unit-specific user_data records. All passive-discovery boundaries follow the [three collections](../../../architecture/three-collections.md) contract unchanged.

## 6. Enforcement

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
```

Runs the full compute-tree suite (this contract plus the normalization, combined-discovery, adapter-integration and source-confidence suites) offline on synthetic data only.
