# Benchmark Normalization Specification (`UAD-E06-WP05-T01`)

- **Issue**: `#444` (`UAD-E06-WP05-T01`), Parent `#407` (`UAD-E06-WP05`), Subtask `#467` (`UAD-E06-WP05-T01-ST01`)
- **Role**: `INTEGRATION_TESTER`
- **Contract Directory**: [`tests/integration/compute/benchmark-normalization/`](../../../tests/integration/compute/benchmark-normalization/) — zero `__init__.py` (flat unique e06_ basenames)
- **Synthetic Fixture**: [`tests/fixtures/uad/initial-inventory/benchmark-normalization.json`](../../../tests/fixtures/uad/initial-inventory/benchmark-normalization.json)
- **Dependency**: #440 (BOINC/Folding@home adapter integration).

## Core Invariants

1. **Normalize only already-existing measurements**: the contract is a pure transform; `measure`, `schedule` and `run` operations refuse with `unknown_operation`. No workload, credentials, live endpoints or execution claim exist.
2. **Passive preservation**: every admitted observation preserves original observation time, ingestion time, device UUID, source record and adapter/schema versions byte-for-byte.
3. **Captured context**: metric ID, unit, source name/version, workload, device UUID, conditions and observed time appear on every reading.
4. **FLOP-rate scale factors**: MFLOPS/GFLOPS/TFLOPS/PFLOPS normalize to base FLOPS with an explicit scale factor; comparable readings share metric/workload/unit semantics through `comparable_key`.
5. **FAH credit and BOINC throughput are never interchangeable**: credit normalizes as `credit_preserved`, throughput as `throughput_preserved`, and their comparable keys stay distinct.
6. **Unknown and undated stay distinct with raw evidence**: unrecognized units normalize as `unit_unrecognized`; undated measurements normalize as `undated_preserved` with no fabricated time. Raw value and unit remain as evidence.
7. **Invalid values refuse**: negative, NaN and infinite values refuse with `invalid_measurement_value`.

## Input Contract

`BenchmarkNormalizer.apply(operation)` accepts:

- `normalize`: `{measurement: {metric_id, value, unit, workload, device_uuid, conditions?, observed_at, ingested_at?, source: {name, version}, source_record?, adapter_version?, schema_version?}}`

Refusals: `invalid_shape`, `invalid_measurement_value`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", reading: {..., normalized: {kind, normalized_value, normalized_unit, scale_factor, raw_evidence}, comparable_key}}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `BN-001` | 2.5 GFLOPS | 2.5e9 FLOPS, scale 1e9 |
| `BN-002` | 1.2 TFLOPS | 1.2e12 FLOPS, scale 1e12 |
| `BN-003` | 500 MFLOPS | 5e8 FLOPS, scale 1e6 |
| `BN-004` | two GFLOPS readings + other workload | same comparable key for same semantics; differs for other workload |
| `BN-005` | FAH credit | `credit_preserved`, raw evidence, credit comparable key |
| `BN-006` | FAH credit + BOINC throughput | distinct kinds and comparable keys |
| `BN-007` | widgets unit | `unit_unrecognized`, raw value/unit kept |
| `BN-008` | negative value | `invalid_measurement_value` |
| `BN-009` | NaN value | `invalid_measurement_value` |
| `BN-010` | empty observed time | `undated_preserved`, no fabricated time |
| `BN-011` | full context reading | all passive fields preserved byte-for-byte |
| `BN-012` | measure operation | `unknown_operation` |
| `BN-013` | source version capture | name and version captured |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Comparable readings share metric/workload/unit semantics; unrecognized units and credit remain distinct with raw evidence | `BN-004`..`BN-007`; dedicated tests `test_credit_and_throughput_never_interchangeable` | `pytest -q tests/integration/compute/` |
| Spec names the exact input contract, expected output shape and evidence/disposition per case | Sections above; 13-row evidence table | Reviewer diff against the fixture |
| Implementation passes the named fixture cases | 13 fixture cases replayed | `test_fixture_cases_replay` |
| Testing requirement: FLOP rates with scale factors, negative/NaN, old undated measurements, incomparable credit values | `BN-001`..`BN-003`, `BN-008`..`BN-010`, `BN-005`/`BN-006`; dedicated tests `test_flop_rates_with_scale_factors`, `test_negative_and_nan_refused`, `test_old_undated_measurements_preserved_without_fabrication` | `pytest -q tests/integration/compute/` |
