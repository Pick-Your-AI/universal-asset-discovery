# Source Confidence Scoring and Conflict Preservation (Phase 1 Compute Discovery)

This specification defines per-field confidence scoring, independent-corroboration deduplication, conflict preservation, and `unknown` vs. `false` semantics for passive Phase 1 BOINC and Folding@home observations (`UAD-E06-WP10-T01` / `UAD-E06-WP10-T01-ST01`, issues [#492](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/492) and [#535](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/535)).

## 1. Architectural & Passive Phase 1 Constraints

- **Three independent collections**: Admitted observations and versioned conflict resolutions reside strictly in `user_data`. `hardware_catalog` and `software_catalog` receive no raw payloads, unit serials or `device_id` records.
- **Passive Phase 1 only**: Synthetic replay only. No live endpoints, credentials, workload starts, project attaches or benchmark triggers. Any observation or adapter action claiming workload execution is refused (`passive_phase1_violation`); the workload spy stays at zero.
- **Provenance preservation**: Every admitted observation retains `source_id`, `source_record_id`, `device_id`, `observation_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value` and `normalized_value`. Scoring and conflict resolution never overwrite or delete raw observations.

## 2. Confidence Dimensions and Scoring Formula

Per-field confidence is computed deterministically from saved evidence across five dimensions (total capped at `1.00`):

| Dimension | Evidence input | Weight / effect | Rationale code |
| --- | --- | --- | --- |
| **Specificity** | `exact_identifier` / `structured_attribute` / `heuristic_label` | `+0.40` / `+0.30` / `+0.15` | `specificity:<level>` |
| **Permission** | `granted` / `partial` / `denied` or `restricted` | `+0.25` / `+0.10` / `0.00` (forces `unknown`) | `permission_granted` / `permission_partial` / `permission_denied` |
| **Freshness** | `age_hours = reference_time - observed_at` vs `freshness_ttl_hours` | `<= ttl`: `+0.20`; `<= 7*ttl`: `+0.05`; `> 7*ttl`: `0.00` (caps tier at `low`) | `fresh_observation` / `aging_observation` / `stale_observation` |
| **Version** | `schema_version == "1.0.0"` and non-empty `collector_version` | `+0.15` (missing/invalid fails admission) | `version_verified` / `missing_provenance` |
| **Independent corroboration** | `>= 2` distinct `lineage_group` values with no `derived_from_record_id` agreeing on a non-null value | `+0.20` (never granted to correlated/copied duplicates) | `independent_corroboration` / `correlated_duplicate_ignored` |

### Confidence tier mapping

- **`high`**: `score >= 0.85` AND `resolved_state == "observed"` AND fresh AND `permission == "granted"` — requires either a fresh exact identifier or independent corroboration.
- **`medium`**: `0.55 <= score < 0.85` AND `resolved_state == "observed"` AND not stale.
- **`low`**: `0.01 <= score < 0.55`, OR `stale_observation`, OR `resolved_state == "conflicting"`.
- **`none`**: `score == 0.0` (`resolved_state == "unknown"` or `"refused"`).

## 3. Anti-Inflation, Conflict Preservation, and `unknown` Semantics

1. **Correlated / copied sources**: Observations sharing a `lineage_group` or declaring `derived_from_record_id` collapse to a single independent witness. Duplicates stay preserved in `user_data` for auditability, `correlated_duplicates_ignored` is incremented, and confidence MUST NOT rise above the single-source baseline.
2. **Same-age and cross-source conflicts**: When independent sources disagree on a normalized field value — even with identical `observed_at` timestamps — both original observations remain intact. The resolution record sets `resolved_state: "conflicting"`, `resolved_value: null`, `confidence_tier: "low"`, and keeps both competing values in `conflicting_values`.
3. **`unavailable` / `permission_denied` is never `false`**: When a capability cannot be read due to OS/RPC permissions or headless limits, `resolved_state` stays `"unknown"` and `resolved_value` stays `null` — never coerced to `false` or `0` — with `confidence_tier: "none"`.

## 4. Exact Input Contract

Each replay case in `tests/fixtures/uad/initial-inventory/source-confidence.json`:

```json
{
  "case_id": "string",
  "description": "string",
  "reference_time": "ISO-8601 UTC",
  "freshness_ttl_hours": 24,
  "field_name": "string",
  "observations": [
    {
      "source_id": "uuid",
      "source_record_id": "string",
      "device_id": "uuid",
      "observation_id": "uuid",
      "observed_at": "ISO-8601 UTC",
      "ingested_at": "ISO-8601 UTC",
      "schema_version": "1.0.0",
      "collector_version": "string",
      "raw_value": {},
      "normalized_value": {
        "field_name": "string",
        "value": "any | null",
        "value_state": "observed | unknown | unavailable",
        "specificity": "exact_identifier | structured_attribute | heuristic_label",
        "permission_state": "granted | partial | denied | restricted",
        "lineage_group": "string",
        "derived_from_record_id": "string | null",
        "passive_only": true
      },
      "catalog_id": null,
      "match_confidence": null,
      "quality": {"state": "observed | partial | unknown | conflicting", "reasons": []}
    }
  ],
  "expected": {
    "disposition": "admitted | refused",
    "confidence_tier": "high | medium | low | none",
    "resolved_state": "observed | conflicting | unknown | refused",
    "resolved_value": "any | null",
    "independent_source_count": 0,
    "correlated_duplicates_ignored": 0,
    "preserved_observation_count": 0,
    "required_rationale_codes": [],
    "rejection_reason": "string | null"
  }
}
```

## 5. Expected Output Shape

Evaluating a case returns a deterministic `ConfidenceEvaluationResult` dictionary:

```json
{
  "case_id": "string",
  "disposition": "admitted | refused",
  "rejection_reason": "string | null",
  "field_name": "string",
  "device_id": "uuid | null",
  "resolved_state": "observed | conflicting | unknown | refused",
  "resolved_value": "any | null",
  "confidence_tier": "high | medium | low | none",
  "confidence_score": 0.0,
  "independent_source_count": 0,
  "correlated_duplicates_ignored": 0,
  "preserved_observation_count": 0,
  "preserved_observations": [],
  "conflicting_values": [],
  "rationale_codes": [],
  "per_observation_evidence": [],
  "workload_invocations": 0
}
```

## 6. Case Table and Expected Dispositions

| Case ID | Scenario | Disposition | Resolved state | Tier | Required evidence / rationale |
| --- | --- | --- | --- | --- | --- |
| `SC-01-SAME-AGE-CONFLICT` | BOINC and Folding@home report different `gpu_vram_mb` at identical `observed_at` | `admitted` | `conflicting` | `low` | Both observations preserved (`2`); `same_age_conflict`, `preserved_conflicting_evidence` |
| `SC-02-COPIED-SOURCE` | Second record has `derived_from_record_id` and a shared `lineage_group` | `admitted` | `observed` | `medium` | `independent_source_count == 1`, `correlated_duplicates_ignored == 1`, `correlated_duplicate_ignored` |
| `SC-03-INDEPENDENT-CORROBORATION` | Fresh BOINC + Folding@home independent lineages agree on `cpu_logical_processors` | `admitted` | `observed` | `high` | `independent_source_count == 2`, `independent_corroboration` |
| `SC-04-STALE-EXACT-IDENTIFIER` | `exact_identifier` (`pci_device_id`) observed 336 h before `reference_time` (`ttl = 24 h`) | `admitted` | `observed` | `low` | `stale_observation` downgrades the exact identifier to `low` |
| `SC-05-PERMISSION-DENIED` | Collector reports `permission_state: "denied"` for `cuda_capable` | `admitted` | `unknown` | `none` | `resolved_value == null` (not `false`), `permission_denied`, `unavailable_kept_explicit_unknown` |
| `SC-06-UNAVAILABLE-NOT-FALSE` | Headless/restricted environment reports `value_state: "unavailable"` | `admitted` | `unknown` | `none` | `resolved_value == null` (not `false`), `unavailable_kept_explicit_unknown` |
| `SC-07-MISSING-PROVENANCE-REFUSED` | Observation omits `observed_at` / `collector_version` | `refused` | `refused` | `none` | `rejection_reason: "missing_provenance"`, `missing_provenance` |
| `SC-08-WORKLOAD-VIOLATION-REFUSED` | Payload sets `workload_started: true` / `passive_only: false` | `refused` | `refused` | `none` | `rejection_reason: "passive_phase1_violation"`, spy stays `0` |

## 7. Replay Harness and Fixture Digest

`tests/integration/compute/source-confidence/source_confidence.py` (Python 3.12 standard library only) exposes:

- `evaluate_case(case, guard=None)` — deterministic single-case evaluation.
- `run_fixture_replay(fixture_path)` — replays every case and returns `{fixture_path, fixture_sha256, case_count, results}`.
- `compute_fixture_digest(fixture_path)` — SHA-256 hex digest of the fixture bytes, retained for evidence and handoff.

The integration suite `tests/integration/compute/source-confidence/test_source_confidence.py` loads the canonical fixture at `tests/fixtures/uad/initial-inventory/source-confidence.json`, table-drives every case against its `expected` block, and additionally asserts the named acceptance behaviors: same-age conflict preservation, copied-source anti-inflation, stale-exact-identifier downgrade, permission-denied / unavailable kept explicit, missing-provenance refusal and workload-violation refusal without any execution.
