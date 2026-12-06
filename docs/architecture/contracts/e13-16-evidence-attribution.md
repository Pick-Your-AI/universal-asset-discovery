# API Evidence Attribution (`UAD-E13-WP16-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/api/evidence/attribution/`](../../../../services/api/evidence/attribution/).

## 1. Purpose

Expose a source and proof summary for individual facts with field-level
lineage, while withholding forbidden raw/identity fields.

## 2. Summary

`build_attribution(field, claims)` produces a sanitized summary:

| Field | Meaning |
| --- | --- |
| `field` / `value` | The fact and its policy-preferred value |
| `confidence` | The preferred claim's evidence tier |
| `timestamps` | `observed_at` / `ingested_at` (preserved, never invented) |
| `policy_decision` | `preferred_claim_id`, `tie`, `decided_by` (the #282 deterministic choice) |
| `sources` | `{source_id, source_type, recorded_at}` per supporting claim |
| `raw_ref_status` | `available` \| `expired` |
| `withheld_fields` | Forbidden fields that were stripped |

## 3. Withheld fields

`FORBIDDEN_FIELDS` (serial, UUID, tenant/device/account/user, network
identity, raw payload) are stripped from the summary and listed in
`withheld_fields`. Product-level facts remain visible (catalog visibility).

## 4. Multi-source disagreement and raw references

- When sources disagree, the summary keeps every source and reports the
  deterministic policy decision (preferred claim + explicit tie).
- An expired `raw_ref` is reported as `raw_ref_status: "expired"` and its
  reference is never leaked.

## 5. Module loading

`evidence_attribution.py` is a flat module (no `__init__.py`) loaded via
`sys.path` / `importlib` (with `sys.modules[spec.name] = module` before
`exec_module`), so a full-repo `pytest -q services/api/` never collides on a
bare `attribution` module name.

## 6. Synthetic verification

The fixture [`services/api/evidence/attribution/evidence-attribution-fixtures.json`](../../../../services/api/evidence/attribution/evidence-attribution-fixtures.json)
covers multi-source disagreement, an expired raw reference, and catalog
visibility, verified by
[`test_api_evidence_attribution.py`](../../../../services/api/evidence/attribution/test_api_evidence_attribution.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/evidence/attribution/ services/api/
```

## 7. Dependencies

- **#914 (Enrollment lifecycle)** — supplies the identity context.
- **#282 (Conflict resolution)** — supplies the deterministic policy choice.
