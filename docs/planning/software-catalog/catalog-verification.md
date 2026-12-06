# Catalog Verification Specification (`UAD-E10-WP23-T01`)

- **Issue**: [#732](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/732) (`UAD-E10-WP23-T01`); depends on version matching [#726](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/726) (`packages/uad_software_version_matching/`) and catalog ingestion [#731](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/731) (`schemas/software-catalog/catalog-ingestion/`), both merged
- **Implementation**: [`schemas/software-catalog/catalog-verification/`](../../../schemas/software-catalog/catalog-verification/README.md)
- **Fixture**: [`tests/fixtures/uad/software-catalog/catalog-verification.json`](../../../tests/fixtures/uad/software-catalog/catalog-verification.json)

## 1. Purpose

Build review evidence for a selected product/version/license link, record the scope of digests and signatures, keep unsupported claims in their own list, and record a reviewer decision. software_catalog stores catalog and licensing claims, never device installations. The integrated catalog consumes the approved identity and ingest contracts in Phase 3.

## 2. Input contract

`CatalogVerificationStore.apply(operation)`:

| Operation | Fields |
| --- | --- |
| `build_evidence` | `review_id`, `subject {product_id, ecosystem}`, `catalog {versions, builds}` (#726 `register_version` / `register_build` inputs), `claims[]` |
| `decide` | `review_id`, `reviewer`, `decision` (`verified`, `rejected`, `needs_more_evidence`), `decided_at`, `selected_license_claim_id` (needed when licenses compete), `note` |
| `verified_record` | `review_id` |

A claim: `claim_id`, `field` (`version`, `build`, `license`, `digest`, `signature`, or anything else, which is unsupported), `value`, `claim_origin` (`submitted`, `observed`, `inferred`), `source_id`, `recorded_at`, `scope` (digests: `artifact_id`, `covers` = `artifact` \| `source_archive` \| `manifest`; signatures add `signer_key_id`), optional `ingestion_stage_id` (a #731 stage).

## 3. Output shape

`build_evidence` returns and stores a review (`catalog-verification.schema.json`):

| Part | Content |
| --- | --- |
| `version` | `status` (`matched`, `incomplete`, `unmatched`, `competing`, `unknown`), `version_id`, `build_id`, #726 `match_outcome` and `match_method`, `observed_values`, `sources` |
| `digests[]` | per scope: `status` (`match`, `mismatch`, `single_source`, `inferred_only`), `digest` (only when matched), every `(source, value)` pair, `sources` |
| `signatures[]` | `scope {artifact_id, covers, signer_key_id}`, `status: recorded_not_verified`, `sources` |
| `license` | `status` (`consistent`, `competing`, `unknown`), `value`, all `declarations`, `selected_claim_id` |
| `unsupported_claims[]` | claim reference, field, value and `reason` (`unsupported_field`, `invalid_value`, `missing_scope`) |
| `blocking[]` | what prevents `verified` |
| `state`, `decision` | `pending_review` until a decision; then the decision with reviewer, time, note and license selection |

`verified_record` (only for a verified review) returns: `version_id`, `build_id`, `version_sources`, each digest scope with its digest and sources, signatures, the license value with its selected claim, its sources and any competing declarations, the unsupported claims, and the reviewer decision.

## 4. Rules

- **Exact sources:** every field keeps references to its claims (claim id, source id, origin, recorded time, optional ingestion stage).
- **Version and build:** non-inferred version claims must agree; the single value goes to the #726 matcher with the build claim. Only `matched` sets `version_id`/`build_id`; `variant_unspecified` is `incomplete`, other outcomes `unmatched`. Nothing is filled in.
- **Digests and scope:** grouped by `(artifact_id, covers)`. `match` needs two or more distinct non-inferred sources with equal values; differing values are `mismatch`. One scope never confirms another.
- **Signatures:** recorded with scope; no cryptographic verification is performed, so the status is always `recorded_not_verified` and signatures never block or confirm.
- **Licenses:** non-inferred declarations that differ are `competing`; all declarations are kept and none is chosen automatically. The reviewer selects one non-inferred claim.
- **Claim origins:** inferred claims are kept and listed but never count as evidence (version, digest independence, license).
- **Unsupported claims:** listed with a reason, never used in a verified field.
- **Decision:** `verified` is refused (`cannot_verify` with the blocking list) unless the version is matched with a build, every digest scope matches, and the license is consistent or selected. `rejected` and `needs_more_evidence` are always allowed. A review is decided once.
- **Fail closed:** tenant, device, installation, serial and user keys at any depth (#731 rule), another collection, invalid origins, duplicate reviews or claim ids, and malformed input are refused.

## 5. Fixture cases

| Case | Evidence or disposition |
| --- | --- |
| `paired_matching_source_digests` | publisher feed and mirror scan agree on version, build and artifact digest; signature recorded with scope; verified; the record lists every source, `v-2.1.3`, `b-2.1.3-amd64` and the decision |
| `paired_mismatching_source_digests` | artifact digests differ (`mismatch`); the source archive is a separate scope with one source (`single_source`); `verified` refused; `needs_more_evidence` recorded |
| `competing_license_declarations` | MIT (submitted), Apache-2.0 (observed), BSD-3-Clause (inferred) all kept; `verified` refused until a selection; selecting the inferred claim refused; MIT selected; the record keeps all three declarations |
| `incomplete_version_match` | `2.1` gives #726 `variant_unspecified`: version and build stay null and `verified` is refused; an uncatalogued version is `unmatched` and a review without license claims keeps the license `unknown` and null; differing versions are `competing` |
| `unsupported_claims_recorded_independently` | an unsupported field, an md5 digest and a signature without a signer key are listed with reasons; the supported evidence still verifies; the record lists them separately |
| `claim_origins_distinct_and_refusals` | inferred-only digests are `inferred_only`; inferred plus one submitted is `single_source`; installation, tenant and device keys, another collection, invalid origin, duplicate claim id, empty claims, unknown review and invalid decision refused |

## 6. Decisions for review

1. Digest independence counts distinct non-inferred source ids; it does not judge how independent two sources really are.
2. Signatures are recorded, not verified; a verification step would be its own contract.
3. A verified link needs a resolved build as well as a version.

All verification is synthetic. These tests do not show policy or legal compliance.
