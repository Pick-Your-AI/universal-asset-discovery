# Universal software catalog model (UAD-E02-WP05-T01, #241)

Status: proposed, version 1.0.0. Sources: [three collections](../../../docs/architecture/three-collections.md), [software catalog](../../../docs/data-model/software-catalog.md), [ADR 0001](../../../docs/adrs/0001-separate-collections.md). Depends on the three-collection contract (#235).

- [`contract.json`](contract.json): entities, identifiers, references, allowed values and forbidden fields.
- [`software_catalog.py`](software_catalog.py): standard-library validator (Python 3.12+), PURL canonicalization and SPDX expression syntax.
- [`test_software_catalog.py`](test_software_catalog.py): tests, including negative controls.

## Entities and cardinality

```
publisher 1 ── n product 1 ── n edition
product   1 ── n release   (release = product + edition (optional) + raw version; unique together)
release   1 ── n package   (one package per ecosystem/OS/architecture; a package belongs to exactly one release)
release or package 1 ── n license_claim   (claims are kept; at most one is current)
```

- **Version reuse across OS:** one release (`Example Editor Community 2.1.0`) has several packages: `deb`, `rpm`, `pypi` and a `generic` Windows download.
- **Version reuse across editions:** the same raw version in two editions is two releases.
- **Versions:** `version_raw` is kept as published, with `version_scheme` (`semver`, `pep440`, `deb`, `rpm`, `opaque`) and `version_state` (`comparable`, `opaque`, `unparseable`). No coercion to SemVer. An opaque scheme cannot be `comparable`.
- Every record needs non-empty `evidence`; releases and license claims carry `effective_from`.

## Package identifiers

Package IDs are canonical PURLs (`pkg:type/namespace/name@version?qualifiers#subpath`):
- type lowercase; names lowercase for `deb`, `npm`, `pypi` (and `_` → `-` for `pypi`);
- qualifier keys lowercase and sorted, empty qualifiers dropped, components percent-encoded;
- the PURL version must equal the release's `version_raw`;
- allowed types: `deb`, `rpm`, `pypi`, `npm`, `nuget`, `generic`. Homebrew, WinGet and macOS bundle identifiers are not included until their PURL types are confirmed; use `generic` meanwhile.

## License claims and compatibility metadata

| Status | `spdx_expression` | `redistribution` |
|---|---|---|
| `resolved` | valid SPDX expression, no `NOASSERTION`/`NONE` | any |
| `noassertion` | `NOASSERTION` | `blocked_until_reviewed` or `not_evaluated` |
| `unresolved` | `null` | `blocked_until_reviewed` or `not_evaluated` |
| `conflicting` | `null` (sources disagree; each source is its own evidence) | `blocked_until_reviewed` or `not_evaluated` |

- **Superseding evidence:** a newer claim names the claim it replaces (`supersedes`). Both stay in the catalog. The newer claim must be on the same subject, not earlier, and a claim is superseded at most once; no cycles. `current_license()` returns the claim nothing supersedes.
- SPDX expressions are checked for syntax only (ids, `LicenseRef-`, `AND`, `OR`, `WITH`, parentheses), not against the SPDX license list.
- This model records compatibility metadata. It does not decide legal compatibility between licenses.

## No unit data in the catalog

No record may contain `tenant_id`, `user_id`, `device_id`, `device_uuid`, `enrollment_id`, `observation_id`, `installation_id`, `install_id`, `install_path`, `hostname`, `raw_value` or `raw_payload`, or any key containing `serial` or `install`, at any depth. Installations stay in `user_data` (#235).

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/universal-software-catalog-model/
python3 -B schemas/software-catalog/universal-software-catalog-model/software_catalog.py tests/fixtures/planning/e02/software-catalog.json
```

Synthetic only. Not verified: PostgreSQL tables, the official PURL test suite, the SPDX license list, ecosystem-specific version ordering.
