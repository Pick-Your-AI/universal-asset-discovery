# Planning: historical device records (#524, UAD-E07-WP19-T01)

Dependencies: [#514](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/514) (device observations) and [#522](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/522) (verified deletion), both merged on `main`. Follows #499 (registration) and #512 (association). Deliverable: [`schemas/user-data/historical-device-records/`](../../../schemas/user-data/historical-device-records/README.md).

## Scope

Effective intervals for device registration, association and observations, so as-of states survive late data without reviving revoked associations or deletions. Out of scope: DDL, the API, wiring the #522 service to emit `principal_deleted` events.

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/historical-device-records.json` defines:
- **Input** (`input_contract`): `record` with the event kinds listed there; `as_of` with device, valid and known times; `timeline` with device and known time.
- **Output** (`output_shape`): the as-of state, the masked timeline, or a refusal.
- **Disposition:** each of the 3 cases states `input`, `expected_output` and `disposition`. `probe_times` drives the hidden-principal sweep.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Deterministic timeline recording retirement and reactivation decisions | case `rename-suspend-replace-and-late-observation` (decisions with actor and reason); `test_late_event_leaves_earlier_known_answers_unchanged` |
| Deleted subject stays hidden where policy requires | case `deleted-principal-hidden-in-past-and-present` (a sweep over every probe time finds no trace of the principal) |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: rename, registration revocation, replacement, late observation and tombstone, in past and present views | `test_rename_revocation_replacement_late_observation_and_tombstone`; case `guards-against-revival` |

## Decisions for review

1. Revoked, retired and replaced are terminal in valid time; late events may still fill earlier intervals.
2. A revoked grant id can never be granted again; a new grant needs a new id.
3. Deleted principals are hidden in all views, including views of times before the deletion.
4. Observations outside registration intervals are kept and counted, never shown as device state.

## Follow-up

- Tables for the device timeline in `user_data` (with the PostgreSQL owners).
- Have #522 emit `principal_deleted` events into the timeline.
