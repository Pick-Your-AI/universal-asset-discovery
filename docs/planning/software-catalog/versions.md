# Software Versions Catalog Specification (`UAD-E10-WP05-T01`)

- **Issue**: `#714` (`UAD-E10-WP05-T01`), Parent `#693` (`UAD-E10-WP05`), Subtask `#735` (`UAD-E10-WP05-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/software-catalog/versions/software-versions.schema.json`](../../../schemas/software-catalog/versions/software-versions.schema.json)
- **Resolver Implementation**: [`schemas/software-catalog/versions/software_versions.py`](../../../schemas/software-catalog/versions/software_versions.py)
- **Fixture**: [`tests/fixtures/uad/software-catalog/versions.json`](../../../tests/fixtures/uad/software-catalog/versions.json)
- **Dependencies**: software product catalog (#668, product references) and the merged sibling comparator in `schemas/software-catalog/package-identifiers/versions.py` (the single ordering implementation).

## Core Invariants

1. **Raw Version Always Preserved**: the raw release version string is stored byte-exact. Build metadata (`1.2.3+build.5`), Debian epochs (`1:1.2.3`), PEP 440 postreleases (`1.0.post1`) and leading-zero vendor versions (`1.02.3` under MSI) are never rewritten or coerced.
2. **Ecosystem-Aware States, No Global Coercion**: `version_state` is `comparable` (ecosystem has ordering rules), `opaque` (equality-only ecosystems such as brew and macos_bundle) or `unparseable` (invalid for the ecosystem, e.g. a leading-zero SemVer or a calendar-style string under SemVer). There is no global coercion to SemVer.
3. **Single Ordering Source**: comparison and classification delegate to the merged sibling comparator; the versions catalog never develops a second ordering implementation.
4. **Semantically Correct Edges**: SemVer build metadata does not change precedence and prereleases order below releases; the Debian epoch decides before the upstream version; PEP 440 postreleases order above and release candidates below the release; MSI leading zeros compare numerically.
5. **Software Catalog Never Stores Installations**: installation, device, tenant, user and serial keys are refused at any depth with `forbidden_installation_or_tenant_data`.
6. **Claim Origins Stay Distinct**: claims carry `submitted` / `observed` / `inferred` origins with a source and time, and never alter version identity.

## Input Contract

`SoftwareVersionsStore.apply(operation)` accepts operations with `target_collection: "software_catalog"`:

- `register_version`: `{product_id, raw_version, ecosystem, registered_at, release_metadata?, claims?, evidence[]}`
- `compare_versions`: `{ecosystem, version_a, version_b}`
- `classify_version`: `{ecosystem, version}`

Refusals: `invalid_version_shape`, `invalid_ecosystem`, `duplicate_version`, `missing_evidence`, `invalid_evidence_shape`, `invalid_claim_shape`, `invalid_claim_origin`, `forbidden_target_collection`, `forbidden_installation_or_tenant_data`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: <conforms to software-versions.schema.json>}` (register), `{..., comparison: {ecosystem, version_a, version_b, state, result}}` (compare), `{..., classification: {ecosystem, version, version_state}}` (classify).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `SV-001` | SemVer with build metadata | `accepted` / `ok` | Raw preserved; comparable state. |
| `SV-002` | `1.2.3+build.5` vs `1.2.3` | `accepted` / `ok` | Build metadata ignored in precedence (0). |
| `SV-003` | `1.2.3-alpha.1` vs `1.2.3` | `accepted` / `ok` | Prerelease below release (-1). |
| `SV-004` | `alpha.1` vs `beta.1` | `accepted` / `ok` | alpha below beta (-1). |
| `SV-005` | leading-zero SemVer | `accepted` / `ok` | Unparseable, raw preserved, no coercion. |
| `SV-006` | `1:1.2.3` vs `2.0` (deb) | `accepted` / `ok` | Debian epoch decides first (1). |
| `SV-007` | equal epochs, upstream differs | `accepted` / `ok` | Upstream decides next (-1). |
| `SV-008` | `x:1.2.3` (deb) | `accepted` / `ok` | Invalid epoch unparseable. |
| `SV-009` | `1.0.post1` vs `1.0` | `accepted` / `ok` | PEP 440 postrelease above release (1). |
| `SV-010` | `1.0rc1` vs `1.0` | `accepted` / `ok` | Release candidate below release (-1). |
| `SV-011` / `SV-012` | brew opaque different/equal | `accepted` / `ok` | Equality only; no ordering between different strings. |
| `SV-013` | calendar-style string under SemVer | `accepted` / `ok` | Unparseable, raw preserved. |
| `SV-014` | `1.02.3` vs `1.2.3` (msi) | `accepted` / `ok` | Leading-zero vendor version numerically equal (0). |
| `SV-015` | duplicate product+raw | `refused` / `duplicate_version` | One record per raw version. |
| `SV-016` / `SV-017` | install keys, nested | `refused` / `forbidden_installation_or_tenant_data` | Zero install state, any depth. |
| `SV-018` | user_data target | `refused` / `forbidden_target_collection` | Collection boundary. |
| `SV-019` | unknown ecosystem | `refused` / `invalid_ecosystem` | Closed ecosystem vocabulary. |
| `SV-020` | submitted + observed claims | `accepted` / `ok` | Claim origins distinct. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Build metadata, Debian epochs, prerelease and leading-zero vendor versions stay semantically correct | `SV-001`..`SV-014`; `test_raw_version_always_preserved_exactly`, `test_comparison_delegates_to_sibling_single_source` | `pytest -q schemas/software-catalog/versions/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 20-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/software-catalog/versions.json` (20 cases) | `test_fixture_cases_replay` |
| Testing requirement: SemVer prerelease, Debian epoch, PEP 440 postrelease and invalid opaque version cases | `SV-003`/`SV-004`, `SV-006`..`SV-008`, `SV-009`/`SV-010`, `SV-011`..`SV-013` | `test_fixture_cases_replay` |
