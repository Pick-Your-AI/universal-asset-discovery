# E02 planning: historical observation model (#286, UAD-E02-WP17-T01)

Dependencies: [#251](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251) (observation envelope) and [#280](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/280) (deduplication), both merged on `main`. Deliverable: [`docs/data-model/historical-observation-model/`](../../data-model/historical-observation-model/README.md).

## Scope

Append-only observations and correction lineage, with observed and ingested timestamps and bitemporal (as-of) reads. Out of scope: database tables, purging in backups and archives (retention work), reviewer roles in the API.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| As-of queries | README "As-of queries"; scenarios `late-offline-report-keeps-what-saw-when`, `correction-archived-and-traceable-for-auditors` |
| Late arrival | `test_late_offline_report_does_not_rewrite_what_was_known`; scenario `late-offline-report-keeps-what-saw-when` |
| Tombstones under privacy policy | README "Tombstones under privacy policy"; `test_erasure_removes_the_value_from_storage`; scenario `privacy-tombstone-purges-value` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/history.json`, 6 scenarios; `test_every_scenario_behaves_as_declared` |
| Testing requirement: a late offline report does not rewrite what was seen when; an archived correction is still traceable under authorization | `test_late_offline_report_does_not_rewrite_what_was_known`, `test_archived_correction_traceable_only_for_auditors` |

## Decisions for review

1. Valid time is `observed_at`, transaction time is `ingested_at`; a null `observed_at` is never placed in valid time.
2. A correction archives, never deletes; archived links are visible to auditors only.
3. A privacy tombstone purges the value everywhere, including earlier as-of answers; only ids and times remain.

## Follow-up

- Tables for observation history in `user_data`.
- Purging in backups and archives under the retention policy.
- Auditor role in API authorization.
