# Ingest Quality Rules (`UAD-E12-WP18-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/ingest/quality/rules/`](../../../../services/ingest/quality/rules/).

## 1. Purpose

Publish completeness, validity and consistency outcomes per source/version.
The report is pure and deterministic: it never mutates, drops, coerces or
invents data.

## 2. Quality dimensions

`publish_report(observations)` groups observations by `source_id/collector_version`
and reports:

| Dimension | Definition |
| --- | --- |
| **Completeness** | `complete` = observations with no missing required fields; `missing_count` = total absent fields |
| **Validity** | `valid` = observations with no malformed fields; `invalid_count` = total malformed fields (e.g. bad `observed_at`) |
| **Consistency** | `consistent` = observations free of unresolved conflicts and unit mismatches; `unit_conflicts` + `unresolved_conflicts` counted separately |

## 3. Unknown, missing, invalid — separate

Three states are never merged:

- `missing` — the field is absent.
- `unknown` — the field is present but explicitly unknown (`value_state: "unknown"`, or a null `observed_at`).
- `invalid` — the field is present but malformed (bad type/format).

A missing `observed_at` is `unknown` (never invented) and counted in
`missing_times`.

## 4. Threshold policy does not drop evidence

A source/version below the completeness/validity/consistency thresholds is
flagged `below_threshold`; `evidence_dropped` is always `0` and every
observation remains counted.

## 5. Golden quality report

The report covers the named signals: missing times, different units (the same
field reported with distinct units), and unresolved conflicts
(`quality.state: "conflicting"`).

## 6. Synthetic verification

The fixture [`services/ingest/quality/rules/quality-rules-fixtures.json`](../../../../services/ingest/quality/rules/quality-rules-fixtures.json)
holds a golden five-observation set, verified by
[`test_ingest_quality_rules.py`](../../../../services/ingest/quality/rules/test_ingest_quality_rules.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/ingest/quality/rules/
```

## 7. Dependencies

- **#857 (Envelope validation)** — supplies the envelope field definitions this
  report assesses.
