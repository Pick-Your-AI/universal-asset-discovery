# E02 planning: catalog identity resolution (#278, UAD-E02-WP13-T01)

Dependencies: [#239](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/239) (hardware catalog model), [#241](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/241) (software catalog model), [#253](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/253) (source provenance). All three are merged on `main`.

## Path mapping

| Work-item path | Delivered at | Why |
|---|---|---|
| `packages/hardware-matching/catalog-identity-resolution` | [`packages/uad_catalog_resolution/`](../../../packages/uad_catalog_resolution/README.md) | Python cannot import a folder with a hyphen in its name. The work-item folder keeps only a pointer README, no code. |

## Scope

Resolve candidate product keys through documented identifiers and evidence; defer ambiguous matches to human review. Out of scope: fuzzy or learned matching, persistence of resolutions and review items, reviewer UI, creating new catalog entries.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Normalized candidate set | README "Input" and "Normalized candidate set"; fixture cases with expected `candidates`; case `identifier-not-normalized` |
| Matching rationale | `rationale` in every resolution record (README "Output") |
| Alternatives | `alternatives` field; case `pci-resolves-revision` (`alternatives` lists the other candidates) |
| Manual override provenance | README "Review and manual overrides"; override cases in the fixture; `test_override_history_is_kept` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/catalog-resolution.json`: 9 observations, 7 override cases; `test_all_cases_and_overrides_behave_as_declared` |
| Testing requirement: two same-name items and a new unknown display adapter as separate unresolved cases | cases `same-name-first`, `same-name-second`, `new-unknown-display-adapter`; `test_same_name_items_and_unknown_adapter_are_separate_unresolved_cases` |

## Decisions for review

1. Names never resolve on their own, even when only one product matches.
2. Identifier and name disagreement goes to review instead of trusting the identifier.
3. One review item per observation; never merged by name.
4. An exact identifier match gets confidence 1.0; there is no scored partial matching in this version.

## Follow-up

- Persist resolution records with observations and the review queue in `user_data`.
- Reviewer workflow and authorization.
- Catalog entry requests from `new_entry_requested` decisions.
