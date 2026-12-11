# Software Version Matching Specification (`UAD-E10-WP17-T01`)

- **Issue**: `#726` (`UAD-E10-WP17-T01`), Parent `#705` (`UAD-E10-WP17`), Subtask `#747` (`UAD-E10-WP17-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_software_version_matching/`](../../../packages/uad_software_version_matching/README.md)
- **Pointer Location (work item path)**: [`packages/software-matching/version-matching/README.md`](../../../packages/software-matching/version-matching/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/software-catalog/version-matching.json`](../../../tests/fixtures/uad/software-catalog/version-matching.json)
- **Dependencies**: software product matching (#725), software versions (#714), software builds (#715); comparison semantics come from the merged sibling comparator in `schemas/software-catalog/package-identifiers/versions.py`.

## Core Invariants

1. **Ecosystem Semantics Preserved**: exact raw-string equality within one ecosystem matches a version; opaque ecosystems (brew, macos_bundle) compare by exact raw equality only; unparseable observed strings never coerce and never fabricate a match.
2. **A Matched Version Never Implies A Build Or Edition**: builds stay candidates and only resolve when the observation names the build id or carries bundled build metadata that identifies exactly one build. Two builds at one upstream version leave the build unspecified.
3. **Partial Strings Require Evidence**: truncated display versions and missing Debian epochs stay `variant_unspecified` without evidence; with the right evidence kind (`truncated_display`, `epoch_omission`) they enrich deterministically. Nothing is invented without evidence.
4. **Bundled OEM Build Text**: an observed string of the form `raw + "-" + build_metadata` matches the version and the specific build.
5. **Read-Only Matching**: the matcher never mutates or invents catalog versions or builds; an unmatched observation returns `unmatched` with `version_id: null`.
6. **Zero Install State**: installation, device, tenant, user and serial keys are refused at any depth with `forbidden_installation_or_tenant_data`.

## Input Contract

`SoftwareVersionMatcher.apply(operation)` accepts operations with `target_collection: "software_catalog"`:

- `register_version`: `{version_id, product_id, raw_version, ecosystem}`
- `register_build`: `{build_id, version_id, architecture, build_metadata?}`
- `resolve_version`: `{observation: {observed_version, ecosystem, product_id?, build_id?, evidence?: [{kind, source_id, recorded_at}]}}`

Refusals: `invalid_version_shape`, `duplicate_version`, `invalid_build_shape`, `duplicate_build`, `invalid_observation_shape`, `invalid_evidence_shape`, `forbidden_target_collection`, `forbidden_installation_or_tenant_data`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", match: {outcome, version_id, build_id, candidate_builds, method, match_revision, explanation}}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `VM-001` | exact SemVer match | `matched`, `exact_raw`, no build implied |
| `VM-002` | two builds at one version | `matched`, build_id null, both builds listed |
| `VM-003` | build id named | `matched` with the build id |
| `VM-004` | bundled OEM build text | `matched`, `bundled_build_metadata`, build resolved |
| `VM-005` | truncated display, no evidence | `variant_unspecified` |
| `VM-006` | truncated display, evidence | `matched`, `enriched_truncated_display` |
| `VM-007` | missing epoch, no evidence | `variant_unspecified` |
| `VM-008` | missing epoch, evidence | `matched`, `enriched_epoch_omission` |
| `VM-009` | opaque equal / different | equal `matched`; different `unmatched_opaque` |
| `VM-010` | unparseable observed | `unmatched`, never coerced |
| `VM-011` | unknown version | `unmatched`, version_id null, no invention |
| `VM-012` | install keys | refused `forbidden_installation_or_tenant_data` |
| `VM-013` | user_data target | refused `forbidden_target_collection` |
| `VM-014` | unknown operation | refused `unknown_operation` |
| `VM-015` | identical replays | same outcome and explanation |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| One matched version never implies a particular edition, build or architecture absent evidence | `VM-001`..`VM-004`; `test_matched_version_never_implies_build_or_edition` | `pytest -q packages/uad_software_version_matching/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 15-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/software-catalog/version-matching.json` (15 cases) | `test_fixture_cases_replay` |
| Testing requirement: bundled OEM build text, truncated display version, missing epoch and two builds at one upstream version | `VM-004`, `VM-005`/`VM-006`, `VM-007`/`VM-008`, `VM-002` | `test_fixture_cases_replay` |
