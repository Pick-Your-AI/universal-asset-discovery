# E02 planning: hardware relationships (#247, UAD-E02-WP08-T01)

Dependencies: [#237](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/237) (user data model), [#239](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/239) (hardware catalog model), [#243](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/243) (device identity); all merged on `main`. Uses #278 (catalog identity resolution), also merged. Deliverable: [`docs/data-model/hardware-relationships/`](../../data-model/hardware-relationships/README.md).

## Scope

Component inventory as device-to-catalog links backed by observations, with replace and remove history; shared structural links between catalog products. Out of scope: tables, software relationships, structural link curation workflow.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Partial and unmatched components are source claims, not bogus product records | scenario `partial-and-unmatched-kept-as-claims` (review-pending and unknown components are `unmatched` with their claims; an unresolved revision is `partial`; a missing catalog subject is refused); `test_unmatched_component_keeps_its_claim_and_creates_no_catalog_record` |
| The contract passes the named fixture cases | `docs/data-model/hardware-relationships/hardware-links.json`: 6 scenarios, 5 structural cases; `test_all_scenarios_and_structural_cases` |
| Testing requirement: upgraded GPU and two identical GPUs in one device keep distinct slots | scenarios `gpu-upgrade-keeps-history`, `two-identical-gpus-keep-distinct-slots`; `test_upgraded_gpu_and_two_identical_gpus_keep_distinct_slots` |

## Decisions for review

1. Component links live in `user_data`, keyed by device and slot; structural links live in `hardware_catalog` and carry no unit data.
2. `partial` covers a product-level match and an unresolved revision.
3. Replacements end the old link with `replaced_by`; nothing is deleted.
4. Late snapshots do not change current state.

## Follow-up

- Tables for component links (`user_data`) and structural links (`hardware_catalog`).
- Slot naming per source (PCI address, USB port, DIMM slot) in the collector contracts.
