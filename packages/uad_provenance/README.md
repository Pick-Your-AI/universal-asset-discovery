# uad_provenance: source provenance (UAD-E02-WP11-T01, #253)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on the observation envelope (#251): `raw_digest` uses the same `sha256:<hex>` form as `raw_ref.digest`.

Work-item path `packages/provenance/source-provenance` maps to this package (Python cannot import hyphenated folders). See [docs/planning/e02/provenance.md](../../docs/planning/e02/provenance.md).

## Rules

| Topic | Rule |
|---|---|
| Origin | `source_uri` with an allowed scheme (`boinc`, `fah`, `osquery`, `fleet`, `https`), no credentials, query or fragment; or `device_local` with tenant, device, collector and a relative `locator` (no absolute path, home folder or `..`) |
| Raw originals | Kept in a private blob store, apart from projections, with `digest`, `size_bytes`, origin and a permission context (tenant, purpose, consent event, allowed roles). If the source does not allow retention, only the digest is kept. |
| Match ID | `uad-match-v1/<tenant>/<sha256(tenant ␟ source ␟ source record ␟ raw digest)>`. Immutable; re-parsing keeps it. |
| Projection | Parser output after field redaction, bound to match ID, parser id and version, and permission context. `lineage` = [raw digest, projection digest]. Redacted fields become `{"redacted": true}` and are listed in `redacted_fields`. |
| Claim | One projection field bound to the projection digest, match ID, parser version and permission context. A claim on a redacted field is refused. |
| Trace | `trace()` follows claim → projection → raw digest and recomputes the projection digest and, for retained blobs, the raw digest. A difference raises `LineageMismatch`. |
| Private blob access | `get_raw()` releases bytes only to the owning tenant, an allowed role and a retained blob. Another tenant's blob, projection or claim is reported as `EvidenceInaccessible`, exactly like a missing one. |

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_provenance/tests/
PYTHONPATH=packages python3 -B -c 'from uad_provenance import run_fixture; print(run_fixture("tests/fixtures/planning/e02/provenance.json") or "OK")'
```

Synthetic and in memory. The blob store is a dictionary: no object storage, encryption or database.
