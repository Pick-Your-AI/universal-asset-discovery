# E01 Hardware Discovery Requirements

- **Issue:** [#182](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/182) (`UAD-E01-WP04-T01`), parent [#60](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/60) (`UAD-E01-WP04`)
- **Role:** Product Manager
- **Product:** Universal Asset & Computational Discovery — `Pick-Your-AI/universal-asset-discovery`
- **Test suite:** `docs/planning/e01/test_e01_hardware_requirements.py` (offline, standard library only)
- **Fixture:** `tests/fixtures/planning/e01/hardware-requirements.json` (synthetic only)
- **Grounding:** [vision and scope](vision.md), [three collections](../../architecture/three-collections.md), [ADR 0001](../../adrs/0001-separate-collections.md), [ADR 0002](../../adrs/0002-passive-source-contract.md)

## 1. Purpose

This document sets the minimum hardware fields that discovery records for a device, and how each is stated: a value with its unit and evidence, or an explicit unknown with a reason. It also sets the boundary between **observed device hardware**, which belongs to one enrolled device and lives in `user_data`, and **public product and revision data**, which describes a product, not a unit, and lives in `hardware_catalog`.

Discovery stays passive (see the [vision](vision.md)). Nothing here starts, benchmarks or probes a workload to fill a field: a field the source does not report is unknown.

## 2. Inputs

The input is an admitted passive observation carrying the [canonical envelope](../../architecture/three-collections.md), from a source in the vision's scope: BOINC, Folding@home, fleet or osquery. The per-source contracts are:
- [BOINC and Folding@home adapter integration](../initial-inventory/boinc-and-folding-home-adapter-integration.md);
- [osquery integration](../fleet-osquery/osquery-integration.md) and [query pack architecture](../fleet-osquery/query-pack-architecture.md);
- [CPU capability normalization](../initial-inventory/cpu-capability-normalization.md) and [GPU capability normalization](../initial-inventory/gpu-capability-normalization.md), which normalize those observations.

Sources differ in what they report; this document does not claim which source reports which field. One example already recorded: BOINC host info states no architecture, sockets or physical cores ([CPU capability normalization](../initial-inventory/cpu-capability-normalization.md)), so those fields are unknown with `source_unsupported` for a BOINC-only device.

Product spec input for `hardware_catalog` is public product data with a source reference per value (section 5).

## 3. Field rules

Every minimum field is one of two shapes:

- **Reported:** `{status: "reported", value, unit, raw, evidence}`.
  - `value` is the field's normalized value and `raw` the source's own value and unit: the per-field counterparts of the envelope's `normalized_value` and `raw_value`.
  - `evidence` points to the source observation the value came from: `source_id`, `source_record_id` and `observed_at`, all required. That observation's [envelope](../../architecture/three-collections.md) carries the remaining lineage (`ingested_at`, `collector_version`, `schema_version` and the rest).
  - A quantity carries its one normalized `unit` and a **positive whole number** in that unit. Zero is never a reported quantity: a missing value is unknown, not 0.
  - `raw` keeps the source's own value and unit (for example `5.4 GHz`, `12288 MiB`); normalization never destroys it.
- **Unknown:** `{status: "unknown", value: null, unknown_reason, evidence}`, where the evidence names the source that was read, and `unknown_reason` is one of:
  - `not_reported`: the source has the field but did not report it for this device;
  - `source_unsupported`: the source never reports this field;
  - `permission_denied`: the collector lacked permission to read it;
  - `contradictory`: sources or values disagree and none is chosen;
  - `not_evidenced`: (catalog revisions) no evidence for a value yet.

A field that is absent is an error, not an unknown: the minimum set must be stated.

**Units.** Each quantity has exactly one normalized unit:
- counts: `count`;
- frequency: `Hz`;
- memory: `B` (bytes; binary and decimal source units are converted exactly and kept in `raw`).

## 4. Minimum fields (observed device hardware, `user_data`)

| Field | Shape | Notes |
|---|---|---|
| `architecture` | reported text or unknown | From an architecture field only, never inferred from a vendor or model name |
| `cpu.vendor`, `cpu.model` | reported text or unknown | Carried verbatim |
| `cpu.sockets`, `cpu.physical_cores`, `cpu.logical_threads` | quantity, `count` | |
| `cpu.core_types` | reported list or unknown | **Hybrid CPUs:** `[{type: performance or efficiency, cores, threads}]`. A reported split must add up to the reported totals (cores and threads); a contradiction is an error, never adjusted. A source that reports only totals leaves the split unknown |
| `cpu.advertised_max_frequency` | quantity, `Hz` | The advertised (rated) maximum. Observed clocks are a separate field, as in [CPU capability normalization](../initial-inventory/cpu-capability-normalization.md), and are outside this minimum set |
| `memory.total` | quantity, `B` | System memory |
| `gpus` | list, one entry per enumerated GPU | Never collapsed by model; an empty list means none enumerated |
| `gpus[].kind` | `integrated` or `discrete`, or unknown | **iGPU + dGPU:** both are kept as separate entries |
| `gpus[].vendor`, `gpus[].model` | reported text or unknown | |
| `gpus[].memory.type` | `dedicated` or `shared`, or unknown | |
| `gpus[].memory.size` | quantity, `B`, or unknown | **Unknown VRAM** stays unknown, never 0 |
| `product_refs` | `[{catalog_id, relation, match_confidence}]` | References into `hardware_catalog` by id only |

**Total VRAM** is derived, never recorded:
- only reported **dedicated** memory counts; **shared memory is never VRAM** (an iGPU on 16 GiB of shared memory adds nothing);
- if any GPU's memory type, or its dedicated size, is unknown, total VRAM is **unknown**, not a partial sum;
- with no dedicated memory at all, it is `none_dedicated`.

## 5. Boundary: observed device hardware and public product data

| | Observed device hardware | Public product and revision data |
|---|---|---|
| Collection | `user_data` | `hardware_catalog` |
| Describes | one enrolled device, as a source observed it | a distinct product or revision, never a physical unit |
| Values come from | device observations, with evidence per field | public sources (datasheets, vendor specifications, identifier registries), with a source reference per value |
| Holds | the fields of section 4, the device UUID, provenance | manufacturer, model, revision, identifiers (PCI, USB, SMBIOS), published specifications, aliases, confidence |
| Never holds | published product specifications | unit data |

Rules:
1. **No serials in shared product specs.** A product spec never carries unit data. These keys are refused anywhere in a `hardware_catalog` record: `serial_number`, `unit_serial`, `device_uuid`, `device_id`, `tenant_id`, `user_id`, `source_record_id`, `observed_at`, `raw_value`, `mac_address`, `hostname`. Physical serials, where lawfully collected and necessary, stay protected in `user_data`.
2. **Catalog values are never copied into an observed field.** If a device's VRAM is unreported, it stays unknown even when the matched product's datasheet publishes a size. A reported observed field whose evidence is a catalog record (`hardware_catalog:` or `software_catalog:` source) is refused. A consumer that wants the published value reads it from the catalog through the product reference, labelled as product data.
3. **Observed records reference products by id only.** A `product_refs` entry carries `catalog_id`, `relation` and `match_confidence`, nothing else; published specs inside it are refused.
4. **Unknown revisions remain unknown until evidenced.** A catalog revision is a reported value with a `source_ref`, or unknown with `not_evidenced`. Every published specification value carries its unit (`count`, `Hz` or `B`) and a source reference.

## 6. Owner gates

| Gate | Owner | Condition |
|---|---|---|
| Observed field accepted | `user_data` ingestion | It meets section 3 (reported with evidence and unit, or unknown with a reason), and its evidence is not a catalog record |
| Product spec accepted | `hardware_catalog` curation | No unit keys; every published value has a unit and a source reference; revision evidenced or unknown |
| Product reference made | catalog matching | Only `catalog_id`, `relation`, `match_confidence` are written to `user_data` |
| A field leaves the minimum set, or a unit or reason is added | this document's owner (Product Manager) | A reviewed change to this document and its test suite |

An unknown field never blocks ingestion: it is recorded as unknown.

## 7. Failure behavior

- **An invalid record is refused whole,** with every error code (for example `unit_missing:memory.total`). Nothing is adjusted: an invalid field is never converted to unknown, a contradictory hybrid split is never rescaled, and a unit is never guessed.
- **Unsupported inputs:** a source unit other than the normalized ones (section 3) is converted into `count`, `Hz` or `B` with `raw` kept; a value that cannot be normalized exactly is refused, not rounded. Field values outside the listed sets (a GPU kind, memory type, core type or status) are refused.
- **A product spec with unit data is refused whole,** not stripped and accepted, so the leak is visible to the catalog curator.

Error codes: `field_missing`, `status_invalid`, `unknown_has_value`, `unknown_reason_missing`, `evidence_missing`, `observed_from_catalog`, `unit_missing`, `unit_invalid`, `quantity_not_positive_integer`, `core_types_invalid`, `core_type_cores_mismatch`, `core_type_threads_mismatch`, `gpu_kind_invalid`, `memory_type_invalid`, `product_data_in_observed`, `unit_key_in_product_spec`, `spec_source_missing`, `revision_unknown_reason_missing`, `revision_source_missing`; each is followed by the field path.

## 8. Traceability

| Requirement | Section | Cases and tests |
|---|---|---|
| Minimum CPU, GPU, architecture and memory fields | 4 | `E01-HW-011-MISSING-MINIMUM-FIELD`; `test_case` over every case |
| Unit, evidence and unknown reason per field | 3 | `E01-HW-008-UNKNOWN-WITHOUT-REASON`, `E01-HW-009-REPORTED-WITHOUT-EVIDENCE`, `E01-HW-010-QUANTITY-WITHOUT-UNIT`; `test_every_unknown_has_a_reason_and_every_reported_value_has_evidence`, `test_quantities_keep_the_source_value_and_unit` |
| No serials in shared product specs | 5 | `E01-HW-016-PRODUCT-SPEC-VALID`, `E01-HW-017-PRODUCT-SPEC-WITH-UNIT-DATA` |
| Boundary between observed hardware and public product data (acceptance criterion) | 5 | `E01-HW-012-OBSERVED-FROM-CATALOG`, `E01-HW-013-PRODUCT-DATA-IN-OBSERVED`, `E01-HW-014-PRODUCT-REF-BY-ID`, `E01-HW-018-PRODUCT-REVISION-WITHOUT-SOURCE`; `test_product_spec_has_no_unit_keys_and_observed_record_has_no_product_data`, `test_doc_documents_the_observed_vs_product_boundary` |
| Hybrid CPU | 4 | `E01-HW-001-HYBRID-CPU-6P8E`, `E01-HW-002-HYBRID-SPLIT-UNKNOWN`, `E01-HW-003-HYBRID-SPLIT-MISMATCH`; `test_hybrid_cpu_split_is_kept_as_reported` |
| iGPU + dGPU | 4 | `E01-HW-004-IGPU-DGPU`, `E01-HW-005-IGPU-ONLY`; `test_igpu_and_dgpu_stay_separate_and_shared_memory_is_never_vram` |
| Unknown VRAM | 4 | `E01-HW-006-UNKNOWN-VRAM`, `E01-HW-007-UNKNOWN-VRAM-AS-ZERO`; `test_unknown_vram_is_never_zero_or_a_partial_sum` |

## 9. Cases

The expected results were written by hand from sections 3 to 7. One was corrected after the first run: `E01-HW-010-QUANTITY-WITHOUT-UNIT` also breaks the whole-number rule, since 5.4 is not a whole number of Hz. Every case passes.

| Case | Kind | Collection | Description | Expected |
|---|---|---|---|---|
| `E01-HW-001-HYBRID-CPU-6P8E` | positive | `user_data` | Hybrid CPU with 6 performance cores (2 threads each) and 8 efficiency cores (1 thread each): core types sum to 14 cores and 20 threads; iGPU and dGPU kept apart. | valid; VRAM known (12 GiB from ['gpu1']) |
| `E01-HW-002-HYBRID-SPLIT-UNKNOWN` | positive | `user_data` | Hybrid CPU whose source reports totals but not the core-type split: core types are unknown with a reason, totals stay reported. | valid; VRAM known (12 GiB from ['gpu1']) |
| `E01-HW-003-HYBRID-SPLIT-MISMATCH` | negative | `user_data` | Core types sum to 12 cores and 18 threads while the totals say 14 and 20: both contradictions are errors; nothing is adjusted. | refused: `core_type_cores_mismatch:cpu.core_types`, `core_type_threads_mismatch:cpu.core_types` |
| `E01-HW-004-IGPU-DGPU` | positive | `user_data` | Integrated GPU on 16 GiB of shared memory plus a discrete GPU with 12 GiB dedicated: two GPUs; only dedicated memory counts as VRAM (12 GiB, not 28). | valid; VRAM known (12 GiB from ['gpu1']) |
| `E01-HW-005-IGPU-ONLY` | positive | `user_data` | An integrated GPU alone: no dedicated VRAM, never its shared memory. | valid; VRAM none_dedicated |
| `E01-HW-006-UNKNOWN-VRAM` | positive | `user_data` | Discrete GPU with no reported memory size: the size is unknown with a reason, and total VRAM is unknown, not a partial sum. | valid; VRAM unknown, unknown for ['gpu1'] |
| `E01-HW-007-UNKNOWN-VRAM-AS-ZERO` | negative | `user_data` | Unreported VRAM written as 0 bytes: a reported quantity must be positive, so this is an error, not 'no VRAM'. | refused: `quantity_not_positive_integer:gpus[1].memory.size` |
| `E01-HW-008-UNKNOWN-WITHOUT-REASON` | negative | `user_data` | An unknown field without a reason, and an unknown field that still carries a value. | refused: `unknown_has_value:architecture`, `unknown_reason_missing:cpu.sockets` |
| `E01-HW-009-REPORTED-WITHOUT-EVIDENCE` | negative | `user_data` | A reported field with no evidence (source, record, observation time). | refused: `evidence_missing:cpu.model` |
| `E01-HW-010-QUANTITY-WITHOUT-UNIT` | negative | `user_data` | Memory reported as 32 with no unit, and frequency as 5.4 in an unsupported unit (GHz is kept in raw; the normalized value is whole Hz). | refused: `quantity_not_positive_integer:cpu.advertised_max_frequency`, `unit_invalid:cpu.advertised_max_frequency`, `unit_missing:memory.total` |
| `E01-HW-011-MISSING-MINIMUM-FIELD` | negative | `user_data` | The minimum field set is absent fields, not just unknown ones: a record without logical threads or a GPU memory type fails. | refused: `field_missing:cpu.logical_threads`, `field_missing:gpus[1].memory.type` |
| `E01-HW-012-OBSERVED-FROM-CATALOG` | negative | `user_data` | Unknown VRAM filled in from the product spec: an observed field whose evidence is a catalog record is an error; the product value belongs in hardware_catalog. | refused: `observed_from_catalog:gpus[1].memory.size` |
| `E01-HW-013-PRODUCT-DATA-IN-OBSERVED` | negative | `user_data` | A product reference that carries published specs: an observed record references catalog entries by id only. | refused: `product_data_in_observed:product_refs[0].specs` |
| `E01-HW-014-PRODUCT-REF-BY-ID` | positive | `user_data` | Unknown observed VRAM with a product reference by id: the observed size stays unknown; the published size lives only in the catalog spec. | valid; VRAM unknown, unknown for ['gpu1'] |
| `E01-HW-015-ARM-UNKNOWN-ARCH-FIELDS` | positive | `user_data` | An ARM SoC whose source does not report architecture or frequency: unknown with reasons; nothing is inferred from the model name. | valid; VRAM none_dedicated |
| `E01-HW-016-PRODUCT-SPEC-VALID` | positive | `hardware_catalog` | A public product spec: manufacturer, model, unknown revision, PCI ids and a published memory size with its source; no unit data. | valid |
| `E01-HW-017-PRODUCT-SPEC-WITH-UNIT-DATA` | negative | `hardware_catalog` | A product spec carrying a serial number and a device UUID, and a published value without its source: all refused. | refused: `spec_source_missing:specs.memory_size`, `unit_key_in_product_spec:device_uuid`, `unit_key_in_product_spec:identifiers.serial_number` |
| `E01-HW-018-PRODUCT-REVISION-WITHOUT-SOURCE` | negative | `hardware_catalog` | A catalog revision stated without a source reference: unknown revisions remain unknown until evidenced, so a revision needs its source. | refused: `revision_source_missing:revision` |

The testing requirement's three cases are each covered:
- **Hybrid CPU:** `E01-HW-001-HYBRID-CPU-6P8E`, `E01-HW-002-HYBRID-SPLIT-UNKNOWN` and `E01-HW-003-HYBRID-SPLIT-MISMATCH`;
- **iGPU + dGPU:** `E01-HW-004-IGPU-DGPU` and `E01-HW-005-IGPU-ONLY`;
- **Unknown VRAM:** `E01-HW-006-UNKNOWN-VRAM`, `E01-HW-007-UNKNOWN-VRAM-AS-ZERO`, `E01-HW-012-OBSERVED-FROM-CATALOG` and `E01-HW-014-PRODUCT-REF-BY-ID`.

## 10. Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e01/
```

## 11. Open items

- **More than two core types.** The core-type list allows any number of entries, but only performance and efficiency types are defined. A third type (such as low-power efficiency cores) needs a decision.
- **Per-GPU identity.** GPU entries are keyed by enumeration slot. A stable identity (such as a bus address) is for the adjacent hardware-normalization work.
- **Unified memory.** Systems whose GPU and CPU share one memory pool by design are recorded as `shared`; whether they need their own memory type is open.
- **Further fields.** Storage, network and power fields are out of this minimum set.
- **GPU memory units versus #443.** [GPU capability normalization](../initial-inventory/gpu-capability-normalization.md) keeps GPU memory in its reported unit. This contract normalizes memory to `B` and keeps the source value and unit in `raw`; the two need reconciling when the normalizers adopt this contract.
