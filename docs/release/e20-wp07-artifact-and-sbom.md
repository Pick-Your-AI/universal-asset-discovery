# UAD-E20-WP07 synthetic artifact, checksum and SBOM

- **Work package:** [UAD-E20-WP07 (#1457)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1457)
- **Receipt:** [tests/fixtures/release/e20-wp07/receipt.json](../../tests/fixtures/release/e20-wp07/receipt.json) (dry run `e20-wp07-synthetic-dry-run-001`)
- **Runbook:** [automation.md](automation.md)
- **Builder:** [scripts/build-release/e20_wp07_synthetic_bundle.py](../../scripts/build-release/e20_wp07_synthetic_bundle.py)
- **SBOM:** [tests/fixtures/release/e20-wp07/sbom.spdx.json](../../tests/fixtures/release/e20-wp07/sbom.spdx.json) (SPDX 2.3)
- **Tests:** [test_e20_wp07_synthetic_bundle_and_sbom.py](../../tests/contracts/test_e20_wp07_synthetic_bundle_and_sbom.py), [test_promotion_pipeline.py](../../tests/contracts/test_promotion_pipeline.py)

## 1. Why this note exists

The receipt used an all-zero placeholder checksum, and `sbom_ref` pointed to a notices file (`third-party/notices/upstream-review.md`), not an SBOM. This note records what replaced them. It extends [automation.md](automation.md) section 4. Where automation.md calls the receipt checksum a "synthetic placeholder", read this note: the checksum is now the real SHA-256 of the synthetic bundle below. (automation.md is not edited here because nine other files pin its SHA-256, and open draft PR #2489 edits some of them.)

## 2. The artifact

No compiled runtime exists yet (ADR 0003 runtime lock is open), so the artifact `uad-alpha-synthetic-bundle-0.1.0` is a **synthetic bundle**:

- A USTAR tar archive that holds only the two pinned input files of the receipt, in this order: `schemas/observations/v1.json`, `tests/fixtures/observations/dual-source.json`.
- Fixed member metadata: mtime 0, uid/gid 0, mode 0644, empty owner names. Two builds give the same bytes. The same bytes were produced with Python 3.12 and Python 3.13.
- It is not a runtime binary and not a release artifact.

## 3. Checksum

`artifact.checksum` is the SHA-256 of these exact bundle bytes:

```text
sha256:3c68fec779f9e8f7b20231d7cfe7dc85d5b4581a0f48f8882ac86ca6434b3620
```

The receipt keeps a `checksum_note` that says the digest is synthetic. Because of that note, the promotion gate still refuses `prod` (`unverified_artifact`) unless the caller supplies the bundle bytes and they match.

## 4. SBOM

`artifact.sbom_ref` points to `tests/fixtures/release/e20-wp07/sbom.spdx.json`. It is an SPDX 2.3 JSON document that:

- describes one package, the bundle, with the same SHA-256 as the receipt and an SPDX package verification code;
- lists each file in the bundle with SHA-1 and SHA-256 checksums (the SHA-256 values equal the receipt `input_digests`);
- lists no third-party components, because the bundle holds only first-party data files;
- uses `NOASSERTION` for licenses and supplier.

## 5. Gate checks added

The evaluator in `test_promotion_pipeline.py` now refuses at every stage (`dev`, `alpha`, `beta`, `prod`):

| Refusal | Trigger |
| --- | --- |
| `placeholder_checksum` | `artifact.checksum` is `sha256:` followed by 64 zeros |
| `sbom_ref_not_sbom` | `artifact.sbom_ref` does not resolve to a JSON document with `spdxVersion` starting `SPDX-` or with `bomFormat: CycloneDX` (for example a Markdown notices file, another JSON file, or a missing file) |

## 6. Rebuild and check

```text
python3 scripts/build-release/e20_wp07_synthetic_bundle.py --check            # fails if the SBOM is stale; prints the checksum
python3 scripts/build-release/e20_wp07_synthetic_bundle.py --write            # regenerates the SBOM
python3 scripts/build-release/e20_wp07_synthetic_bundle.py --bundle-out PATH  # writes the tar
```

The script uses only the Python standard library, with no network and no subprocess. It runs in CI as part of the normal pytest suite through the contract tests.

## 7. Limits

- [gap] The real release artifact, its checksum and its SBOM cannot be known until ADR 0003 selects the runtime. The compiled runtime binary SBOM stays `not_run`.
- The approvals in the receipt are role labels scoped to the synthetic dry run. They are not human sign-offs and grant no operational approval.
- The receipt `provenance_ref` anchor (`automation.md#e20-wp07-synthetic-dry-run-001`) has no matching heading in automation.md. This was true before this change and is not fixed here.
