# E02 planning: universal software catalog model (#241, UAD-E02-WP05-T01)

Dependency: [UAD-E02-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/235) (three-collection contract). Deliverable: [`schemas/software-catalog/universal-software-catalog-model/`](../../../schemas/software-catalog/universal-software-catalog-model/README.md).

## Scope

Publisher, product, edition, version (release), platform, package and license claims, each with evidence and effective date; no installation, device or tenant data in the catalog.

Out of scope: PostgreSQL tables, ingestion and promotion of catalog snapshots, ecosystem-specific version ordering, license compatibility decisions, advisories and lifecycle.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Release/package cardinality | README "Entities and cardinality"; `test_same_version_across_os_is_one_release_with_many_packages`; cases `package-without-release`, `duplicate-release-same-edition-version` |
| Unresolved license | README license table; `test_spdx_unknown_values_are_kept_and_blocked`; cases `resolved-with-noassertion`, `unresolved-allows-redistribution`, `unresolved-with-expression` |
| Superseding evidence | `test_superseded_claim_stays_and_newer_claim_is_current`; cases `supersedes-other-subject`, `superseding-claim-earlier` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/software-catalog.json`: valid catalog plus 18 negative cases; `test_catalog_valid_and_every_negative_case_rejected` |
| Testing requirement: version reuse across OS, editions and SPDX-unknown values | `test_same_version_across_os_is_one_release_with_many_packages`, `test_same_version_across_editions_is_two_releases`, `test_spdx_unknown_values_are_kept_and_blocked` |

## Decisions for review

1. A release is product + edition + raw version; the same version on several OSes is one release with several packages.
2. Allowed PURL types are `deb`, `rpm`, `pypi`, `npm`, `nuget`, `generic`. Homebrew and WinGet wait until their PURL types are confirmed.
3. `noassertion`, `unresolved` and `conflicting` claims can never allow redistribution.
4. License compatibility is recorded as status and redistribution disposition, not computed.

## Follow-up

- Confirm PURL types for Homebrew, WinGet and macOS bundles against the pinned PURL spec.
- Validate SPDX identifiers against a pinned SPDX license list.
- Ecosystem-specific version comparison (dpkg, rpmvercmp, PEP 440, SemVer).
- PostgreSQL tables for `software_catalog`.
