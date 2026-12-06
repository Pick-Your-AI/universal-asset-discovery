# Planning: device observations (#514, UAD-E07-WP09-T01)

Dependencies: [#245](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/245) (user-device relationships), [#251](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251) (observation envelope), [#499](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/499) (device registration); all merged on `main`. Uses #286 (historical observation model). Deliverable: [`schemas/user-data/device-observations/`](../../../schemas/user-data/device-observations/README.md).

## Scope

Raw and normalized device observations with UUID, source and source record, times, collector and schema versions, confidence and quality; quarantine of missing identity and badly formed time. Out of scope: DDL (named gate: PostgreSQL migration interfaces), ingest wiring, retention.

## Input contract, output shape and disposition

The fixture `tests/fixtures/uad/tenant-device/device-observations.json` defines:
- **Input** (`input_contract`): `admit` with the observation fields listed there; `as_of` with tenant, device, subject, valid and known times.
- **Output** (`output_shape`): `stored`, `duplicate` or `quarantined` with a reason; the stored record's time fields; as-of answers; lineage.
- **Disposition:** each of the 8 cases states `input`, `expected_output` and `disposition`.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| As-of views deterministic under late ingestion | case `late-ingestion-keeps-as-of-deterministic`; `test_as_of_views_are_deterministic` |
| Event timestamps in UTC with incoming offset and source uncertainty | cases `valid-offset-kept-and-normalized`, `future-skew-kept-as-reported`, `missing-observed-at-stored-untimed` |
| The spec names the input contract, output shape and disposition | section above; `test_each_case_names_input_output_and_disposition` |
| The contract passes the named fixture cases | `test_all_cases_behave_as_declared` |
| Testing requirement: valid offset, future skew, missing UUID, corrected payload without overwriting original lineage | `test_valid_offset_future_skew_missing_uuid_and_correction` |

## Decisions for review

1. Times without an explicit offset are quarantined, never assumed to be UTC.
2. Future skew tolerance is 300 seconds; skewed times are kept and marked, never moved.
3. A null `observed_at` is stored as untimed, following #251.
4. A divergent payload for the same source record is quarantined; corrections must be explicit.

## Follow-up

- Migration for device observations in `user_data` (named gate).
- Wire admission after the ingest idempotency and dedup stages (#859, #860).
