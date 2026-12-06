# Promotion Pipeline Dry Run & Release Automation

- **Issue:** [UAD-E20-WP07-T01 (#1474)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1474) · subtasks [#1497](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1497), [#1498](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1498)
- **Parent:** [UAD-E20-WP07 (#1457)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1457)
- **Role:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp07/receipt.json](../../tests/fixtures/release/e20-wp07/receipt.json)
- **Contract tests:** [tests/contracts/test_promotion_pipeline.py](../../tests/contracts/test_promotion_pipeline.py)

## 1. Evidence disposition states

Every check in a promotion receipt uses one of four explicit dispositions — pass is never inferred from silence:

| Disposition | Meaning | Promotion gate effect |
| --- | --- | --- |
| `observed_pass` | executed in an isolated environment against pinned inputs with verified output | required for positive controls |
| `expected_fail_blocked` | negative control executed and confirmed to block publish/promotion | required for negative controls |
| `not_run` | step skipped or deferred in the current phase | blocks production promotion |
| `not_supported` | target environment/capability out of scope for this release | must be documented in `non_covered_cases` |

## 2. Reproducible build-to-staging promotion path (no implicit deploy)

1. **Pin inputs**: exact source commit SHA (40-hex), schema/fixture SHA-256 digests, tool versions.
2. **Build immutable artifact**: emit artifact SHA-256 checksum, SPDX SBOM reference, SLSA-style provenance reference and a narrowly scoped build identity.
3. **Verify negative controls before publish**: `neg-digest-mismatch` (mutated input digest fails verification before publish) and `neg-absent-approval` (missing release-owner or independent `6A` sign-off fails promotion before publish) must both be `expected_fail_blocked`.
4. **Emit staging receipt**: bind artifact digest, SBOM ref, provenance ref, owner and explicit `non_covered_cases` into `receipt.json`. Promotion stops if any positive check is not `observed_pass` or any negative control fails to block.

## 3. Stage gates (dev → alpha → beta → prod)

`evaluate_promotion(receipt, stage, artifact_bytes=None)` returns `{stage, decision: promote|block, violations, publish_step_reached: false}`. The gate is a **dry run**: it never publishes, never mutates live release state, and never grants operational approval (`implicit_deploy_allowed: false` is mandatory).

| Stage | Required |
| --- | --- |
| `dev` | pinned 40-hex source SHA; artifact metadata (id, `sha256:<64 hex>` checksum format, SBOM ref, provenance ref, SLSA provenance ref); every recorded input digest re-verifies against the pinned file |
| `alpha` | everything from `dev`, plus every positive check `observed_pass` and every negative control `expected_fail_blocked` with `publish_step_reached: false` |
| `beta` | everything from `alpha` (staging-only step; no live cloud, no real enrolled devices per `1A`/`2A`) |
| `prod` | everything from `beta`, plus complete `6A` approvals (release owner, independent ops, independent privacy/security/licensing) and a **verified artifact digest**: a placeholder/zero checksum, a missing checksum or a digest that does not match the supplied artifact bytes fails closed |

Fail-closed refusals: missing or mismatched input digest (`digest_mismatch`), unverified or unverifiable artifact (`unverified_artifact`, `artifact_digest_mismatch`), missing approvals (`missing_approval:*`), `not_run` checks, undocumented `not_supported` — each blocks the stage with no mutation of live release state.

## 4. Non-covered cases in this synthetic dry run

- Production cluster deployment (deferred until M6).
- Live device enrollment or BYOD cohorts (deferred per `1A`/`2A`).
- Compiled runtime binary SBOM — the receipt's artifact checksum is a synthetic placeholder (`not_run` pending the ADR 0003 runtime/SDK selection); the gate therefore refuses `prod` promotion until a real, verifiable build exists.
