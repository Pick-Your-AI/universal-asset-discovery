# Hardware Aliases (`UAD-E08-WP19-T01`)

- **Issue:** [#597](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/597)
- **Contract:** `schemas/hardware-catalog/hardware-aliases/`
- **Fixture:** `tests/fixtures/uad/hardware-catalog/hardware-aliases.json` (synthetic only, zero secrets)
- **Depends on:** [product model catalog](product-model-catalog.md) (#529)
- **Grounding:** research brief W19 (`/tmp/uad-research-w19-catalog-matching.md`)

## 1. Purpose

Store synonyms and rebrands for hardware catalog entities (model, family, manufacturer). Each alias records its locale, source evidence, validity window, alias type, and target entity type. Raw and normalized forms are preserved separately: the raw form keeps the source string exactly, the normalized form is used for lookups.

## 2. Alias record

<!-- BEGIN fields -->
| Field | Meaning |
| --- | --- |
| alias_id | stable synthetic id |
| raw_form | source string exactly as recorded |
| normalized_form | NFC-normalized, whitespace-collapsed; case and punctuation preserved |
| locale | BCP-47 (`en-US`, `de`, ...) |
| source | `source_id` + `recorded_at` evidence |
| validity | `effective_from`, optional `effective_until` |
| target | `entity_type` (model / family / manufacturer) + `target_id` |
| alias_type | oem / regional / marketing / historical |
| curation_status | curated / disputed |
| verification_state | verified / unverified / unknown |
<!-- END fields -->

## 3. Normalization rules

<!-- BEGIN normalization -->
- NFC normalization; internal whitespace runs collapse to a single space; leading/trailing whitespace stripped.
- Punctuation is preserved exactly: `GTX-7600` never equals `GTX 7600`.
- Case is preserved: part codes are case-sensitive, `ZX-8000` never equals `zx-8000`.
- The raw form is never rewritten; `raw_form` and `normalized_form` are stored side by side.
<!-- END normalization -->

## 4. Collision and override rules

<!-- BEGIN collisions -->
- A lookup returns every candidate whose normalized form matches: collisions show multiple candidates (`ambiguous`, `multiple_candidates`).
- The same name across OEMs resolves to several targets — never to a silent pick.
- An alias whose normalized form equals a documented identifier is refused (`would_override_documented_identifier`).
- Duplicate `alias_id` values are refused (`duplicate_or_missing_alias_id`).
- Expired aliases (past `effective_until`) stay recorded but are excluded from resolution (`alias_expired`).
<!-- END collisions -->

## 5. Admission guard

Records are refused (`forbidden_unit_keys`) when they carry unit serials, device/user/tenant identifiers, host identifiers, or raw source bytes — `hardware_catalog` stores products, revisions, and provenance, never individual units.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/hardware-aliases/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
