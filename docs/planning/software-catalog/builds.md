# Software Builds Catalog (`UAD-E10-WP06-T01`)

Status: Versioned contract `1.0.0` — implementation in [`schemas/software-catalog/builds/`](../../../schemas/software-catalog/builds/).

## 1. Purpose

Capture distribution build/revision records under software versions: artifact
digests when verified, release time, and an optional upstream source commit
relation. Build identity is never inferred from the display version.

## 2. Build record

`SoftwareBuildsStore.register_build()` produces a `software_catalog` build
record:

| Field | Type | Semantics |
| --- | --- | --- |
| `build_id` | UUID | Derived from `version_id + architecture + artifact digests` |
| `version_id` | string | References a #714 software version |
| `architecture` | enum | `amd64`, `arm64`, `x86_64`, `aarch64`, `universal`, `noarch` |
| `release_time` | date-time | Build release time |
| `upstream_source_commit` | 40-hex \| null | Optional upstream source relation |
| `verification_state` | `verified` \| `missing_digest` | Explicit when a digest is absent |
| `artifacts[]` | `{artifact_id, digest, size_bytes, url}` | Immutable artifact references |
| `claims[]` / `evidence[]` | — | Submitted/observed/inferred claims with provenance |

## 3. Multiple builds per version

The same `version_id` may have any number of builds. `build_id` is a UUID over
`version_id + architecture + sorted artifact digests`, so:

- a re-built source release (new digest) is a distinct build;
- the same display version on a different architecture is a distinct build;
- two builds never become equal merely because their display versions match.

Re-registering an identical build is refused (`duplicate_build`).

## 4. Missing and corrupted digests

- A missing artifact digest is stored as `null` and the build reports
  `verification_state: "missing_digest"` — never inferred or fabricated.
- `verify_artifact()` recomputes `sha256` over the supplied content; a mismatch
  is `corrupted`, a build/artifact with no digest is `missing_digest`, and a
  match is `verified`.

## 5. Boundary

`software_catalog` stores builds and licensing claims — never device
installations. Installation, device, tenant, user and serial keys are refused
at any depth (reusing the #714 forbidden-key scan).

## 6. Synthetic verification

The fixture [`tests/fixtures/uad/software-catalog/builds.json`](../../../tests/fixtures/uad/software-catalog/builds.json)
covers a rebuilt source release, same display version/different architecture,
missing digest, and a corrupted synthetic artifact, verified by
[`test_software_builds.py`](../../../schemas/software-catalog/builds/test_software_builds.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/builds/
```

## 7. Dependencies

- **#714 (Software versions)** — supplies `version_id` and the forbidden-key
  scan this contract reuses.
