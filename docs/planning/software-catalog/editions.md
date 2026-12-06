# Software Editions (`UAD-E10-WP04-T01`)

Status: Versioned contract `1.0.0` — implementation in [`schemas/software-catalog/editions/`](../../../schemas/software-catalog/editions/README.md).

Issue [#670](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/670). Depends on the software product catalog ([#668](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/668), `schemas/software-catalog/software-product-catalog/`): editions hang off its products, and its forbidden-key rule is used with the extra substrings `tenant` and `device`. The integrated catalog consumes the approved identity and ingest contracts in Phase 3.

## 1. Purpose

Model editions and product tiers by publisher evidence and applicability, and keep three things apart: the UI edition a product presents, the package flavor it ships as, and the contractual license rights it is used under.

## 2. Input contract

`SoftwareEditionsStore.apply(operation)`:

| Operation | Fields |
| --- | --- |
| `register_product`, `add_claim` | passed to #668 unchanged |
| `register_edition` | `product_id`, `edition_slug` (`[a-z0-9-]`, stable), `display_name`, `effective_at`, `license_rights_offered` (`free`, `commercial`, `subscription`, `evaluation`, `academic`), `applicability {versions, platforms}` (`*` allowed), `evidence[]` with at least one `publisher_doc`, `publisher_feed` or `publisher_site` source |
| `rename_edition` | `edition_id`, `new_name`, `effective_at` (after the current name started), publisher `evidence[]` |
| `qualify_release` | `product_id`, `version`, optional `platform`, `claims[] {claim_id, axis (ui_edition, package_flavor, license_rights), value, claim_origin, source_id, recorded_at}` |
| `compare_variants` | `variant_a`, `variant_b` |

Package flavors: `setup_program`, `portable`, `archive`, `app_store`, `package_manager`, `container`.

## 3. Output shape

| Result | Shape |
| --- | --- |
| Edition record | `{contract_version, collection, edition {edition_id, product_id, edition_slug, current_name, names [{name, valid_from, valid_to, evidence}], applicability, license_rights_offered, evidence}}` |
| Release variant | `{variant_id, product_id, version, platform, qualifiers {ui_edition, package_flavor, license_rights}, rights_offered_by_edition}`; each qualifier `{value or "unknown", status, sources}`, and an evidenced `ui_edition` adds `edition_slug`, `current_name`, `matched_names`, `license_rights_offered` |
| Comparison | `{same_variant, same_version, differing_axes, unknown_axes, consolidation ("same_variant" or "not_automatic")}` |
| Refusal | `{disposition: "refused", reason}` |

## 4. Rules

- **Separate qualifiers:** `ui_edition`, `package_flavor` and `license_rights` are resolved independently from their own claims. License rights are never taken from the edition; when both are evidenced, `rights_offered_by_edition` says whether the edition's publisher evidence offers those rights (`null` otherwise).
- **Unknown stays unknown:** a qualifier is `unknown` with the status `no_claim`, `inferred_only` (only inferred claims), `conflicting` (non-inferred claims disagree), `unregistered_name` (no edition has that name) or `not_applicable` (the edition does not apply to that version or platform). No default is filled in.
- **Renamed editions:** the edition id is uuid5 over product id and slug, so renaming keeps it. Each name keeps its validity and evidence; a claim with a former name resolves to the same edition with `matched_names: ["former_name"]`. A name used by another edition of the product, or a rename not later than the current name, is refused.
- **No automatic consolidation:** the variant id is uuid5 over product, version and the three qualifier values, `unknown` included. Same version with a different edition, flavor or rights is a different variant; unknown never equals a known value; comparison reports the differing axes and `not_automatic`.
- **Claim origins:** submitted, observed and inferred claims are kept with their sources; inferred claims never set a value.
- **Fail closed:** tenant, device, installation and serial keys at any depth, another collection, unknown products, editions or variants, invalid origins, axes, flavors, rights, applicability or evidence are refused.

## 5. Fixture cases (`tests/fixtures/uad/software-catalog/editions.json`)

| Case | Evidence or disposition |
| --- | --- |
| `free_and_commercial_same_version` | 5.0.0 Community/free and Professional/commercial → two variants differing in `ui_edition` and `license_rights`; `not_automatic` |
| `portable_package` | Community 5.0.0 setup program versus portable → differ only in `package_flavor`; the same qualifiers from another source (lower-case name) → same variant |
| `renamed_edition` | Professional renamed Studio; claims with either name → same edition id, `former_name` / `current_name`; no license rights filled in; rename to Community, a backdated rename, a duplicate slug and a reused name refused |
| `unknown_edition_remains_unknown` | no claim, unregistered name, inferred only, conflicting, wrong version, wrong platform → `unknown` with each status; unknown versus Community → `not_automatic` |
| `separate_qualifiers` | Community with a commercial rights claim → kept, `rights_offered_by_edition: false`; evaluation on Professional → `true`; conflicting rights → unknown; generic `edition` axis, unknown flavor and unknown rights refused |
| `claim_origins_and_refusals` | third-party-only evidence, no evidence, invalid rights and applicability refused; `installed_on`, `tenant_name`, `device_label`, another collection, an unknown product, an invalid origin and an unknown variant refused |

## 6. Decisions for review

1. Package flavor and license rights use fixed vocabularies; new values need a contract version.
2. Applicability lists exact versions (or `*`); version ranges would use the version-constraints contract (#721) in a later version.
3. Variants are never merged automatically; a reviewed merge would be its own operation.

All verification is synthetic. These tests do not show policy or legal compliance.
