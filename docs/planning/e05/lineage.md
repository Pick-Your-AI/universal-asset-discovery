# E05-WP15: Folding@home Source Attribution & Lineage

Contract for `UAD-E05-WP15-T01` ([#434](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/434)). Defines how every normalized Folding@home envelope is attributed: source family/version, field-level evidence, observed/ingested times, and a tenant-scoped attribution id bound to an allowed raw digest reference — with a sample audit trail from the normalized GPU claim through the sanitized catalog record to the immutable synthetic input. Implementation: `collectors/foldingathome/source-attribution/fah_attribution.py` (Python 3.12+ stdlib only). Test suite: `collectors/foldingathome/source-attribution/test_fah_attribution.py`. Fixtures: `tests/fixtures/planning/e05/fah-lineage.json`.

## 1. Attribution record

`build_attribution(envelope, raw_bytes)` returns an `AttributionRecord`:

| Field | Meaning |
| --- | --- |
| `attribution_id` | `uad-attr-v1/<tenant_id>/<sha256(source_id ␟ source_record_id)>` — deterministic and tenant-scoped |
| `tenant_id`, `device_id`, `source_id`, `source_record_id` | identity carried verbatim, never invented |
| `source_family`, `source_version` | from `normalized_value.meta` (`bastet-v8.5`, `8.5.x`) |
| `observed_at`, `ingested_at` | carried verbatim; `observed_at` may be null, never invented |
| `raw_digest` | `sha256:<hex>` of the allowed raw reference bytes; a recorded `raw_value.digest` that disagrees fails closed (`digest mismatch`) |
| `candidate_id` | `uad-candidate/<sha256(canonical sanitized record)>` — shared-catalog matching key |
| `field_evidence` | one entry per projected claim (category, field, source field, value, unit, unverified) |
| `sanitized_record` | catalog-safe GPU projection: vendor/description/compute/vram with `verification_state: unverified` — no tenant, device, account, donor, passkey, CPID or network tokens at any depth (presence raises `linkage keys`) |
| `audit_trail` | ordered `normalized` → `sanitized` → `sealed` → `recorded` events |
| `raw_reference` | `{digest, bytes}` — the immutable synthetic input |

## 2. Verification and replay

- `verify_audit(record)` checks the audit sequence, the raw reference digest, the sanitized record's linkage freedom, and tenant scoping of the attribution id.
- `replay(record)` rebuilds the attribution from the stored raw bytes and the sanitized claim projection: identical inputs resolve **identical provenance** (same attribution id, candidate id, digest and sanitized record).
- `match_candidate(first, second)` matches two records solely on the sanitized record: separate source devices — even in different tenants — resolve the same candidate id, and the candidate id never embeds tenant or device identity, so **no cross-tenant linkage** is created.

## 3. Passive-only and privacy boundaries

- The module never mutates slots, emits command frames, or starts folding; it only derives provenance from an already-normalized envelope.
- Zero cross-tenant linkage: `attribution_id` is tenant-scoped; `sanitized_record` and `candidate_id` are tenant-free by construction and verified.
- Zero secrets: no credentials are read, stored or emitted; synthetic inputs only.

## 4. Fixture cases (`tests/fixtures/planning/e05/fah-lineage.json`)

| Case | Asserts |
| --- | --- |
| `lin-01-gpu-claim-audit` | audit steps normalized→sanitized→sealed→recorded, sanitized vendor/vram with units, no tenant/device tokens, `verify_audit` clean, immutable raw bytes |
| `lin-02-replay-identical` | replay resolves identical attribution/candidate/digest/sanitized record |
| `lin-03-cross-tenant-devices-match` | same sanitized GPU claim across two tenants/devices → same candidate id; candidate contains no tenant/device tokens; attribution ids differ |
| `lin-04-digest-mismatch` | recorded digest vs computed digest fails closed |
| `lin-05-pii-refused` | donor key inside the GPU claim refuses sanitization (`linkage keys`) |

## 5. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/foldingathome/source-attribution/
```

Runs the full table-driven suite offline: synthetic envelopes and raw bytes only, no network, no workload submission.
