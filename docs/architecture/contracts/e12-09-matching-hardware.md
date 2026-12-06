# E12-09 ingest hardware matching

- Work item: `UAD-E12-WP09-T01` ([#901](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/901)); subtasks ST01 (#919, fixtures) and ST02 (#920, checks)
- Depends on, on `main`:
  - `UAD-E08-WP22-T01` (#600), hardware catalog matching (`packages/uad_hardware_catalog_matching/`);
  - `UAD-E12-WP05-T01` (#857), canonical normalization ([e12-05-normalize-canonical.md](e12-05-normalize-canonical.md)).
- Also uses, unchanged:
  - the #597 hardware aliases, through #600;
  - the #1014 `user_data.observations` columns;
  - the #903 conflict contract ([e12-11-matching-conflicts.md](e12-11-matching-conflicts.md)) for what follows a match.
- Contract version: `1.0.0`
- Implementation: [`services/ingest/matching/hardware/`](../../../services/ingest/matching/hardware/)

## Path mapping

ST01 names `tests/fixtures/uad/e12/matching/hardware/` and ST02 names `tests/contracts/uad/e12/matching/hardware/`; neither exists. As assigned, both live next to the code:

| Work item path | Repository path |
|---|---|
| `tests/fixtures/uad/e12/matching/hardware/` | `services/ingest/matching/hardware/matching-hardware-fixtures.json` |
| `tests/contracts/uad/e12/matching/hardware/` | `services/ingest/matching/hardware/test_ingest_matching_hardware.py` |

There is **no `__init__.py`** in `services/ingest/matching/hardware/`. With one, pytest imports the suite as a top-level package named `hardware`, which collides with `services/api/catalog/hardware/` in a combined run. The module is loaded under a unique name, registered in `sys.modules` before `exec_module`.

## 1. Scope

This stage takes a normalized physical observation and matches it to **product revision candidates only**. It uses the #600 matcher, which ranks exact documented identifiers first, then bounded aliases; a name alone never resolves.

The result fills the tenant-side `user_data.observations` columns of #1014:

| Column | Value |
|---|---|
| `catalog_id` | the matched revision's catalog UUID, or `NULL` |
| `match_confidence` | 1.0 for an exact identifier, 0.5 for an alias; `NULL` when unmatched, as the #1014 check requires |
| `quality_state` | `observed` (matched), `partial` (candidates, none resolved) or `unknown` (no usable candidate) |
| `quality_reasons` | the single unmatched reason |

The match explanation records the method, the separate candidates, their products, #600's explanation and both algorithm revisions.

| File | Purpose |
|---|---|
| `matching_hardware.py` | `HardwareIngestMatcher` (tenant-side split, revision rules, reason mapping), `Revision` |
| `test_ingest_matching_hardware.py` | runs every fixture case against the real #600 matcher, plus the negative controls |
| `matching-hardware-fixtures.json` | the synthetic catalog, aliases, revisions, 24 cases and one refusal |

## 2. Unit identifiers stay tenant-side

- **Allowlisted query.** The catalog query is built from an allowlist of product-class fields only:
  - PCI `vendor_id`, `device_id`, `subsystem_vendor`, `subsystem_device`;
  - USB `vendor_id`, `product_id`;
  - SMBIOS `manufacturer`, `product`;
  - a model `name`.

  The query has an opaque `query-n` ID and no tenant, device or observation ID.
- **Checked before sending, by key and by value.**
  - The query is checked with #600's forbidden-key scan, and #600 also refuses any operation that carries unit keys.
  - Keys are not enough, because a host name or serial can be typed into a product name or SMBIOS string. Every string value of the query is compared, case-insensitively and as a substring, with the observation's own unit identifier values and its tenant, device and observation IDs (values of 4 characters or more).
  - A query carrying one is **never sent**, and the observation is unmatched with `unit_identifier_in_product_field` (`unit-hostname-in-product-name`, `unit-serial-inside-smbios-product`).
- **Kept tenant-side.** Every unit identifier received (serial numbers, board serials, system UUIDs, MAC addresses, host names, asset tags, or any other) stays on the tenant-side record (`unit_identifiers`), unfiltered.
- **Revision evidence stays local.** The board revision is used ingest-side and is not sent.
- **Read-only.** The catalog and the alias registry are only read (tested).
- **Alias time.** Alias validity is evaluated at the observation's own `observed_at` (required), never at a caller-supplied time.

## 3. Revisions stay separate

**A catalog entry is a product revision.** The ingest-side revision table maps each catalog model to its product and board revision.

**Revisions sharing every documented identifier** are separated only by an **exact** board revision from the observation (SMBIOS Type 2 version). The comparison collapses whitespace only: `1.0`, `rev 1.0` and `1.00` are different. The outcomes:

| Situation | Result |
|---|---|
| no board revision | unmatched `ambiguous_revision`; every revision a separate candidate |
| a board revision matching none | `board_revision_not_in_catalog` |
| a board revision matching several | `ambiguous_revision` |
| exactly one match | matched `identifier_exact+board_revision`, confidence 1.0 |

**Never a product.** Revisions are never merged into a product match: `catalog_id` is always a revision or `NULL`, never a product (tested).

**A single resolved revision is still checked:**
- an **unconfirmed** catalog revision gives `revision_unconfirmed`;
- an observed board revision that differs from the catalogued one gives `board_revision_mismatch`;
- an observed board revision for a model with no catalogued revision does not block the match.

## 4. Unmatched reasons

| Reason | Quality | When |
|---|---|---|
| `ambiguous_revision` | partial | revisions of one product not separated by an exact board revision |
| `board_revision_not_in_catalog` | partial | the board revision matches no candidate revision |
| `board_revision_mismatch` | partial | the single candidate's catalogued board revision differs |
| `revision_unconfirmed` | partial | the catalog marks the revision unconfirmed (#600) |
| `shared_identifier_across_products` | partial | an identifier shared by different products |
| `identifiers_disagree` | partial | the observation's identifiers, asked one at a time, point at disjoint models (for example PCI says one product, SMBIOS another) |
| `revision_unknown` | partial | a catalog candidate is not in the ingest revision table |
| `unit_identifier_in_product_field` | unknown | a product field carries one of the observation's unit identifier values; nothing is sent |
| `alias_collision` | partial | an alias naming several models (#600) |
| `name_only_needs_review` | partial | only a name equal to a model name (#600 never resolves on name) |
| `alias_not_specific_to_model` | unknown | an **incomplete vendor alias**: the alias resolves to a manufacturer or family, not a model |
| `alias_expired` | unknown | the only alias has expired |
| `smbios_placeholder` | unknown | an SMBIOS product that is a placeholder, including empty (#600) |
| `no_candidate` | unknown | nothing matches; a truncated model name matches nothing |
| `catalog_refused` | unknown | the #600 matcher refused the query (not expected with the allowlist) |

An observation without a tenant, device or observation ID, or without `observed_at`, is refused before matching.

## 5. Fixture (ST01)

The catalog is synthetic, with PCI vendor `ffff`. The X200 revisions share every documented identifier and differ only by board revision.

| Short name | Catalog ID | Product | Board revision | Catalog revision status |
|---|---|---|---|---|
| X200-r1.0 | `a0000001-0000-4000-8000-000000000201` | Example Board X200 | 1.0 | confirmed |
| X200-r1.1 | `a0000002-0000-4000-8000-000000000202` | Example Board X200 | 1.1 | confirmed |
| X200-r2.0 | `a0000003-0000-4000-8000-000000000203` | Example Board X200 | 2.0 | unconfirmed |
| G7 | `a0000004-0000-4000-8000-000000000707` | Example GPU G7 | — | confirmed |
| Y | `a0000005-0000-4000-8000-000000000301` | Other Board Y | — | confirmed |
| Z | `a0000006-0000-4000-8000-000000000302` | Third Board Z | — | confirmed |
| MYSTERY | `a0000007-0000-4000-8000-000000000900` | Mystery Card (not in the ingest revision table) | — | confirmed |

| Alias | Target type | Target |
|---|---|---|
| `G7 Graphics` | model | G7 |
| `ExampleCorp` | manufacturer | `uad-hw-ven:example` |
| `X200 Series` | family | `uad-hw-fam:x200` |
| `Widget` | model | Y |
| `Widget` | model | Z |
| `Old X200` | model | X200-r1.0 (expires 2026-02-01) |
| `X200 Rev1` | model | X200-r1.0 |

The expected results were written by hand from sections 2 to 4. One contradicted the #600 rule and was corrected to it, as the fixture note records: SMBIOS data with a manufacturer but no product counts as a placeholder (`vendor-only-smbios-is-a-placeholder`).

| Case | Observation (product-class fields; every case also carries unit identifiers) | Expected |
|---|---|---|
| `board-revision-1-0-selects-r1` | PCI ffff:0200; SMBIOS manufacturer='Example Manufacturer', product='X200', board_revision='1.0' | matched X200-r1.0 (identifier_exact+board_revision, confidence 1.0) |
| `board-revision-1-1-selects-r2` | PCI ffff:0200; SMBIOS manufacturer='Example Manufacturer', product='X200', board_revision='1.1' | matched X200-r1.1 (identifier_exact+board_revision, confidence 1.0) |
| `no-board-revision-stays-ambiguous` | PCI ffff:0200; SMBIOS manufacturer='Example Manufacturer', product='X200' | unmatched `ambiguous_revision`, quality `partial`, candidates X200-r1.0, X200-r1.1, X200-r2.0 |
| `pci-only-no-board-revision-stays-ambiguous` | PCI ffff:0200 | unmatched `ambiguous_revision`, quality `partial`, candidates X200-r1.0, X200-r1.1, X200-r2.0 |
| `board-revision-spelled-differently-not-guessed` | PCI ffff:0200; SMBIOS manufacturer='Example Manufacturer', product='X200', board_revision='rev 1.0' | unmatched `board_revision_not_in_catalog`, quality `partial`, candidates X200-r1.0, X200-r1.1, X200-r2.0 |
| `board-revision-1-00-not-guessed` | PCI ffff:0200; SMBIOS manufacturer='Example Manufacturer', product='X200', board_revision='1.00' | unmatched `board_revision_not_in_catalog`, quality `partial`, candidates X200-r1.0, X200-r1.1, X200-r2.0 |
| `board-revision-whitespace-collapsed` | PCI ffff:0200; SMBIOS manufacturer='Example Manufacturer', product='X200', board_revision='  1.1 ' | matched X200-r1.1 (identifier_exact+board_revision, confidence 1.0) |
| `unconfirmed-revision-unmatched` | PCI ffff:0200; SMBIOS manufacturer='Example Manufacturer', product='X200', board_revision='2.0' | unmatched `revision_unconfirmed`, quality `partial`, candidates X200-r2.0 |
| `single-model-by-pci` | PCI ffff:0707 | matched G7 (identifier_exact, confidence 1.0) |
| `single-model-board-revision-not-catalogued` | PCI ffff:0707; SMBIOS board_revision='A' | matched G7 (identifier_exact, confidence 1.0) |
| `model-alias-resolves` | name 'G7 Graphics' | matched G7 (alias, confidence 0.5) |
| `alias-to-one-revision-with-other-board-revision` | SMBIOS board_revision='1.1'; name 'X200 Rev1' | unmatched `board_revision_mismatch`, quality `partial`, candidates X200-r1.0 |
| `alias-to-one-revision-matching-board-revision` | SMBIOS board_revision='1.0'; name 'X200 Rev1' | matched X200-r1.0 (alias, confidence 0.5) |
| `incomplete-vendor-alias` | name 'ExampleCorp' | unmatched `alias_not_specific_to_model`, quality `unknown`, candidates none |
| `family-alias-not-a-model` | name 'X200 Series' | unmatched `alias_not_specific_to_model`, quality `unknown`, candidates none |
| `truncated-model-name` | name 'Example Board' | unmatched `no_candidate`, quality `unknown`, candidates none |
| `vendor-only-smbios-is-a-placeholder` | SMBIOS manufacturer='Example Manufacturer' | unmatched `smbios_placeholder`, quality `unknown`, candidates none |
| `name-only-needs-review` | name 'Example GPU G7' | unmatched `name_only_needs_review`, quality `partial`, candidates G7 |
| `shared-identifier-across-products` | PCI ffff:0300 | unmatched `shared_identifier_across_products`, quality `partial`, candidates Y, Z |
| `alias-collision` | name 'Widget' | unmatched `alias_collision`, quality `partial`, candidates Y, Z |
| `smbios-placeholder` | SMBIOS manufacturer='Example Manufacturer', product='To Be Filled By O.E.M.' | unmatched `smbios_placeholder`, quality `unknown`, candidates none |
| `expired-alias` | name 'Old X200'; observed 2026-03-01 | unmatched `alias_expired`, quality `unknown`, candidates none |
| `alias-before-expiry` | name 'Old X200'; observed 2026-01-20 | matched X200-r1.0 (alias, confidence 0.5) |
| `no-identifiers-at-all` | no product fields | unmatched `no_candidate`, quality `unknown`, candidates none |
| `unit-hostname-in-product-name` | name 'synthetic-host-1' | unmatched `unit_identifier_in_product_field`, quality `unknown`, candidates none |
| `unit-serial-inside-smbios-product` | SMBIOS manufacturer='Example Manufacturer', product='X200 synthetic-sn-0001' | unmatched `unit_identifier_in_product_field`, quality `unknown`, candidates none |
| `identifiers-disagree` | PCI ffff:0707; SMBIOS manufacturer='Example Manufacturer', product='X200' | unmatched `identifiers_disagree`, quality `partial`, candidates X200-r1.0, X200-r1.1, X200-r2.0, G7 |
| `revision-unknown-to-ingest` | PCI ffff:0900 | unmatched `revision_unknown`, quality `partial`, candidates MYSTERY |
| `partially-spelled-manufacturer` | SMBIOS manufacturer='Example Mfg', product='X200' | unmatched `no_candidate`, quality `unknown`, candidates none |

## 6. Negative controls

Each mutation removes one rule from a copy of the module, and the test shows the named case then changes:
- resolving an ambiguous revision without a board revision;
- loosening the board revision comparison;
- the unconfirmed-revision check;
- the board revision mismatch check;
- the incomplete-alias reason;
- the cross-product check;
- the value-level unit identifier check;
- alias time at `observed_at`;
- the identifiers-disagree check;
- the revision-table check;
- the query allowlist (sending the whole SMBIOS block leaks the board revision).

## 7. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Unit identifier stays tenant-side | `unit-hostname-in-product-name`, `unit-serial-inside-smbios-product`; `test_no_unit_identifier_reaches_the_catalog`, `test_the_catalog_is_only_read`; the allowlist and value-check negative controls |
| Ambiguous revisions remain separate and unmatched with reason | `no-board-revision-stays-ambiguous`, `pci-only-no-board-revision-stays-ambiguous`, `board-revision-spelled-differently-not-guessed`, `board-revision-1-00-not-guessed`, `unconfirmed-revision-unmatched`; `test_ambiguous_revisions_are_never_merged_into_a_product`; `test_every_unmatched_record_has_exactly_one_reason` |
| Synthetic models differing only by board revision (testing requirement) | `board-revision-1-0-selects-r1`, `board-revision-1-1-selects-r2`, `board-revision-whitespace-collapsed`, and the ambiguity cases above |
| Incomplete vendor alias (testing requirement) | `incomplete-vendor-alias`, `family-alias-not-a-model`, `truncated-model-name`, `partially-spelled-manufacturer`, `vendor-only-smbios-is-a-placeholder` |
| Expected output and negative controls, labelled synthetic (ST01) | the fixture (`"synthetic": true`), sections 5 and 6 |

## 8. Open items

- **Revision table.** The revision table is supplied by the caller. Its source of truth is the hardware catalog's product/revision model (#1016 tables).
- **Board revision normalization.** Comparison collapses whitespace only. Any wider normalization, for example `rev 1.0` = `1.0`, needs curated evidence.
- **Unresolved records.** These go to review (E08-WP13) and to the #903 conflict store; neither is wired here.
- **Database binding.** The `user_data.observations` write is not bound to the database here.
