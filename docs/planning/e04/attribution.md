# BOINC Source Attribution (`UAD-E04-WP13-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/source-attribution/`](../../../collectors/boinc/source-attribution/).

## 1. Purpose

Bind the original BOINC source/version and read method to a minimized raw
digest and a tenant-scoped host match, and attach that provenance to a #370
normalized envelope. Every claim is `unverified`; competing claims are never
overwritten; and sensitive fields (`host_cpid` and other unit/account identity)
never reach the projection or `hardware_catalog`.

## 2. Attribution record

`attribute_boinc(raw_xml, context)` returns a record with:

| Field | Meaning |
| --- | --- |
| `source` / `source_version` | `boinc` + pinned revision |
| `read_method` | e.g. `gui_rpc.get_host_info` |
| `raw_digest` | `sha256:<hex>` of the raw reply |
| `match_id` | tenant-scoped host match (`uad-match-v1/<tenant>/<sha256>`) |
| `projection_digest` | digest of the redacted projection |
| `lineage` | `[raw_digest, projection_digest]` |
| `confidence` | `unverified` |
| `redacted_fields` | sensitive field paths replaced with `{"redacted": true}` |
| `evidence_ref` | `{digest, size_bytes, media_type, location}` |
| `claims` | named claim lineages with per-claim validity |

## 3. Validity windows (different per claim)

- `gpu.coprocessors` — `{"kind": "static"}` (hardware capability, long-lived).
- `benchmarks.fpops` — `{"kind": "stale_after_seconds", "seconds": 7776000}`
  (90 days; benchmark scores go stale).

## 4. Redaction and no-overwrite

- `_redact_sensitive()` replaces any `SENSITIVE_FIELDS` value
  (`host_cpid`, serials, UUIDs, account/user/tenant/network identity) with
  `{"redacted": true}` and records the path.
- `assert_no_sensitive_fields()` fails closed if a sensitive field appears in
  the normalized claims.
- `merge_attribution()` attaches the record under `normalized_value.attribution`
  via `setdefault`, so an existing attribution or claim is never overwritten.

## 5. Lineage trace

A consumer recomputes `raw_digest = sha256(raw)` and
`match_id = match_id(tenant, source, source_record, raw_digest)`, then the
projection digest from the redacted claims — both must equal the recorded
values, so a GPU capability and a benchmark claim trace back to the original
fixture digests.

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e04/attribution.json`](../../../tests/fixtures/planning/e04/attribution.json)
records the pinned revision, read method, validity windows, and a
GPU-capability + benchmark case, verified by
[`collectors/boinc/source-attribution/test_boinc_attribution.py`](../../../collectors/boinc/source-attribution/test_boinc_attribution.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/source-attribution/
```

## 7. Dependencies

- **#370 (BOINC observation normalization)** — the envelope + `extract_claims`
  this contract attributes.
- **#253 (Source provenance)** — `sha256`, `match_id`, and redaction semantics.
