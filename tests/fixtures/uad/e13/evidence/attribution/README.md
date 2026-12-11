# E13-16 Synthetic Source Attribution Fixtures (`UAD-E13-WP16-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP16-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP16-T01-ST01.md) (#1029), verifying the contract in `docs/architecture/contracts/e13-16-evidence-attribution.md` against the parent `UAD-E13-WP16-T01` reference module `services/api/evidence/attribution/evidence_attribution.py`.

## Files

- `cases.json`: Canonical synthetic `build_attribution` cases (`synthetic: true`) covering:
  - **Multi-source disagreement**: deterministic conflict policy resolution (`confidence_tier`, `source_authority`, `precision`, `freshness`, and explicit `tie_break`), preservation of all contributing sources in `sources`, and multi-source value agreement.
  - **Expired raw reference**: `raw_ref.expires_at < now` setting `raw_ref_status: "expired"` (single-source and mixed multi-source) while withholding the raw reference, plus boundary/future `expires_at >= now` returning `raw_ref_status: "available"`.
  - **Catalog visibility**: product-level facts preserved (`value`) while forbidden raw/identity fields (`FORBIDDEN_FIELDS`, matched case-insensitively) are stripped from the summary and listed in `withheld_fields`, plus explicit `observed_at: null` preservation without timestamp synthesis.
- `negative-controls.json`: Synthetic negative controls covering:
  - Complete `FORBIDDEN_FIELDS` exclusion (all 14 declared fields and case-insensitive variants) with zero leakage into `sources` or summary fields.
  - Expired `raw_ref` non-leakage (reference IDs/URIs never exposed).
  - Null `observed_at` non-synthesis invariant.
  - Empty claims list refusal (`ValueError`).
  - Input immutability and input-order permutation invariance.
  - In-memory module-mutation negative controls confirming that removing forbidden-field stripping, expired-raw-ref detection, or conflict arbitration breaks the targeted fixture expectations.

All IDs, source identifiers, timestamps, and values are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
