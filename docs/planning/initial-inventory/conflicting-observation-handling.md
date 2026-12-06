# Conflicting Observation Handling (`UAD-E06-WP07-T01`)

- **Issue:** [#446](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/446)
- **Harness:** `tests/integration/compute/conflicting-observation-handling/` (zero `__init__.py`, unique `e06_*` basenames)
- **Fixture:** `tests/fixtures/uad/initial-inventory/conflicting-observation-handling.json` (synthetic only, zero secrets)
- **Depends on:** [combined hardware discovery](combined-hardware-discovery.md) (#441)

## 1. Purpose

Store parallel facts with provenance and resolve conflicts non-destructively. Only applicable same-field facts are compared; the resolution state names its time and confidence rationale. Equally credible facts stay unresolved and retrievable; late evidence cannot silently erase a newer fact. Passive Phase 1 only: synthetic replay, no workload, credentials, live endpoints, or execution claims.

## 2. Input contract

<!-- BEGIN input -->
| Field | Meaning |
| --- | --- |
| device_uuid / field | comparison key; only facts for the SAME (device, field) are compared |
| value | the observed value; any JSON type |
| confidence | numeric credibility in [0, 1] |
| observed_at | evidence time; decides staleness, not arrival order |
| ingested_at | ingestion time; preserved verbatim |
| source_id / source_record_id | source record lineage; preserved verbatim |
| adapter_version / schema_version | adapter and schema versions; preserved verbatim |
<!-- END input -->

## 3. Resolution rules

<!-- BEGIN rules -->
- Resolution prefers (confidence, observed_at) lexicographically: higher confidence wins first; at equal confidence the newer evidence wins (`newer_evidence`).
- Equal confidence AND equal observed_at -> `unresolved` with `equal_credibility`; both candidate values and all facts remain retrievable.
- A single fact resolves with `single_fact`.
- Arrival order plays no role: reversing the arrival order yields the same resolution.
- Nothing is ever deleted: every admitted fact stays in the store; the resolution only points at the winner.
<!-- END rules -->

## 4. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
