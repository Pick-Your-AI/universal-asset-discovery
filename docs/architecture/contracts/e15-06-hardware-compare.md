# E15-06 - Dashboard Hardware Revision Comparison Contract

Status: Accepted initial contract for `UAD-E15-WP06-T01` ([#1091](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1091))

Parent: `UAD-E15-WP06` ([#1075](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1075)) - native children: fixtures #1119, contract verification #1120. Builds on the E15-01 shell, E15-05 hardware browse, and the E13-09 hardware catalog API ([#968](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/968)).

## 1. Purpose and scope

This contract defines the shared-plane hardware revision comparison view: comparing two catalog hardware revisions side by side with revision-scoped evidence, explicit display units and normalized unit equivalence, explicit refusal to infer differences for missing/unknown values, explicit verified/unverified/disputed value preservation, URL-safe routing with opaque handles, no unit or personal device data, and WCAG 2.2 AA semantics.

Implementation: `apps/dashboard/hardware/compare/e15_wp06_compare_two_catalog_hardware_revisions_with_scop_routes.py` and `e15_wp06_compare_two_catalog_hardware_revisions_with_scop_model.py`. Fixture: `apps/dashboard/hardware/compare/fixtures.json`. Tests: `apps/dashboard/hardware/compare/test_e15_wp06_compare_two_catalog_hardware_revisions_with_scop.py`.

The comparison view is read-only and shared-plane: it consumes E13-09 revision documents, sets `capabilities: {"read_only": true, "actions": []}`, and never touches a device or a tenant observation (ADR 0002).

## 2. Shared plane and URL-safe routing

- Every comparison route is on the **shared catalog plane**. Tenant context is rejected with `tenant_context_on_shared_catalog` (E15-01 section 2).
- Revisions are addressed by opaque handles: `rev_` plus 16 hex characters of SHA-256 over the catalog revision ID (matching E15-05). Raw IDs (which contain `:` and `/`) never appear in the URL.
- Query state is limited to `left`, `right`, and optional `view` (`all`, `differences`, `disputed`).
- `left` and `right` must be supplied together and must refer to two distinct `rev_` handles; self-comparison (`left == right`) and product handles (`prd_...`) are rejected as contract errors.
- UUID, MAC, email, serial, tenant, device, and unknown keys or values are rejected (`private_value_in_url` or contract error).

<!-- BEGIN ROUTE TABLE -->
| route | path | plane | tenant context | query state |
|---|---|---|---|---|
| `hardware-compare` | `/catalog/hardware/compare` | shared_catalog | forbidden | `left`, `right`, optional `view` |
<!-- END ROUTE TABLE -->

## 3. Revision scoping and product separation

- Each side (`left`, `right`) keeps its revision identity (`revision_id`, `handle`, `label`, `status`, `resolved`), identifiers, revision-level `evidence` edges, and separate `product` context (`id`, `vendor_id`, `vendor_name`, `category`, `title`).
- Product-level specifications are never copied onto a revision; any specification carrying a non-null `subject_id` other than that revision's own ID is rejected (`outside revision`).
- An unresolved revision keeps `label: null`, `resolved: false`, and an explicit caveat; it is never merged with an evidenced revision.

## 4. Units, missing values, verified and disputed values

Every comparison row pairs `left` and `right` cells for a specification `name` and enforces strict rules:

- **Missing or unknown values (`comparison_status: "unknown"`)**: When either or both sides are absent (`present: false`), null, or `value_status: "unknown"`, `comparable` is `false`, `delta` is `null`, `difference_inferred` is `false`, and `missing_sides` names the missing side(s). No performance or specification difference is ever inferred.
- **Display units and normalization (`Decimal`)**: Every cell retains its original `value`, `unit`, and `display` string. Compatible dimensions (`Hz`/`kHz`/`MHz`/`GHz` -> `Hz`; `mW`/`W`/`kW` -> `W`; `B`/`byte`/`KB`..`TB`/`KiB`..`TiB` -> `byte`; `count` -> `count`) normalize via exact `decimal.Decimal` arithmetic.
  - Equal normalized values yield `comparison_status: "equivalent"`, `equivalent: true`, `delta: 0`, and `unit_converted: true` when display units differ.
  - Unequal normalized values yield `comparison_status: "different"`, `equivalent: false`, and signed `delta = right - left` in the canonical `delta_unit`.
- **Unit mismatch (`comparison_status: "unit_mismatch"`)**: Incompatible dimensions (e.g., `GiB` vs `count`) or unrecognized units (e.g., `bogomips`), or a dimension disagreeing with the catalog specification's canonical unit, refuse numeric comparison (`comparable: false`, `delta: null`, `difference_inferred: false`) while displaying both raw values and units.
- **Verified and unverified values**: `published` and `measured` specifications with publishable evidence (`cleared` with `terms` or `synthetic`) default to `verification_status: "verified"`. Unverified values (`value_status: "unverified"` or `verification_status: "unverified"`) are kept distinct (`has_unverified: true`) with a provisional caveat.
- **Disputed values (`comparison_status: "disputed"`)**: Specifications with conflicting `claims` (or `verification_status: "disputed"` with >= 2 attributed claims) preserve every claim (`value`, `unit`, `display`, `value_status`, `evidence`) without coercing to a first or newest value (`comparable: false`, `delta: null`, `difference_inferred: false`).

## 5. No unit or personal device data

Both input documents and the rendered comparison document are validated with the E13-09 catalog leak predicate (`hardware_catalog._leaks`, rejecting `tenant_id`, `device_id`, `hostname`, `mac_address`, `raw_value`, and any `serial` substring at any depth) and with `dashboard_security` (`find_private_keys` and `private_value_kind`).

## 6. States and boundaries

| State | Meaning | ARIA |
| --- | --- | --- |
| `loading` (< 1500 ms) / `slow` | request in flight | `status`, polite, busy |
| `ready` | comparison rows returned | `status`, polite |
| `empty` | 200 with zero displayed rows | `status`, polite |
| `denied` | 401/402/403 | `alert`, assertive |
| `error` | 404/429/5xx/unknown | `alert`, assertive, `retryable` when canonical |

Messages come from the E13-01 error catalog only; raw server text is never announced.

## 7. WCAG 2.2 AA semantics and keyboard

- Page `h1` "Compare hardware revisions" (`hardware-compare-heading`), `h2` sections, `h3` revision headers.
- Comparison grid uses `role=table` with `caption`, `columnheader` (`scope="col"`), and `rowheader` (`scope="row"`). Evidence and disputed claim lists use `role=list` / `role=listitem`.
- Live regions `status-region` (polite) and `alert-region` (assertive), atomic announcements, skip link `#main-content` first focusable, full keyboard operation (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px targets, 640/1024 px breakpoints, non-color-only status, and deterministic `tab_order` (left revision, right revision, then specification rows).
- Target criteria include 1.3.1, 1.4.3, 2.1.1, 2.1.2, 2.4.1, 2.4.3, 2.4.7, 2.4.11, 2.5.8, 3.3.7, and 4.1.3.

## 8. Input contract and fixture

Base catalog data comes from the E13-09 synthetic fixture `services/api/catalog/hardware/fixtures.json`; `apps/dashboard/hardware/compare/fixtures.json` adds routing, query state, boundary state, and golden comparison cases covering known, missing, unit mismatch, equivalent normalized, unverified, and disputed values.

<!-- BEGIN CASE TABLE -->
| case | group | expected |
|---|---|---|
| `compare-index` | routes | match=True, route=hardware-compare |
| `compare-trailing-slash` | routes | match=True, route=hardware-compare |
| `compare-extra-segment` | routes | error=contract |
| `compare-uuid-in-path` | routes | error=private_value_in_url |
| `compare-traversal` | routes | error=contract |
| `unknown` | routes | match=False |
| `empty` | query_states | valid=True, canonical= |
| `valid-pair` | query_states | valid=True, canonical=left={rev_a0}&right={rev_b1} |
| `valid-pair-with-view` | query_states | valid=True, canonical=left={rev_a0}&right={rev_b1}&view=differences |
| `missing-right` | query_states | error=contract |
| `missing-left` | query_states | error=contract |
| `same-revision` | query_states | error=contract |
| `product-handle-rejected` | query_states | error=contract |
| `raw-id-rejected` | query_states | error=contract |
| `tenant-id` | query_states | error=private_value_in_url |
| `device-id` | query_states | error=private_value_in_url |
| `serial-number` | query_states | error=private_value_in_url |
| `uuid-value` | query_states | error=private_value_in_url |
| `invalid-view` | query_states | error=contract |
| `unknown-key` | query_states | error=contract |
| `duplicate-key` | query_states | error=contract |
| `loading` | states | status=loading, aria_busy=True, politeness=polite |
| `slow` | states | status=slow, aria_busy=True, politeness=polite |
| `ready` | states | status=ready, aria_busy=False |
| `empty` | states | status=empty, aria_busy=False |
| `denied-403` | states | status=denied, code=UAD_AUTH_FORBIDDEN, retryable=False, politeness=assertive |
| `error-404` | states | status=error, code=UAD_RESOURCE_NOT_FOUND, retryable=False |
| `error-503` | states | status=error, code=UAD_DEPENDENCY_UNAVAILABLE, retryable=True, politeness=assertive |
| `unknown-problem` | states | status=error, code=UAD_UNKNOWN, retryable=False |
| `golden-e13-a0-vs-b1` | comparisons | state=ready, same_product=True, has_unresolved_revision=False, total_specs=9, comparable=2, different=2, unknown=7, inferred_differences=0 |
| `e13-a0-vs-unresolved` | comparisons | state=ready, same_product=True, has_unresolved_revision=True, total_specs=9, comparable=0, unknown=9, inferred_differences=0 |
| `cross-product-a0-vs-y200` | comparisons | state=ready, same_product=False, has_unresolved_revision=False, total_specs=9, comparable=0, unknown=9, inferred_differences=0 |
| `golden-mixed-comparison` | comparisons | state=ready, total_specs=9, comparable=4, equivalent=2, different=2, unknown=2, unit_mismatch=2, disputed=1, inferred_differences=0 |
<!-- END CASE TABLE -->

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/hardware/compare/
```

The suite covers API fixture availability, route matching and rejected URL values, query-state validation, opaque handle parity with E15-05, shared-plane tenant refusal, boundary states, golden comparisons (known, missing, unit mismatch, equivalent normalized, unverified, disputed), scoped revision evidence and product separation, fail-closed validation and leak rejection, passive-only capabilities, WCAG 2.2 AA table semantics and tab order, fixture validation, and document/fixture sync.

## 10. Deferred

- No browser, DOM, or CSS rendering; contrast is measured on real components later.
- No live API calls: tests consume recorded E13-09 revision documents and synthetic overlays.
- Native children #1119/#1120 own the planned `tests/fixtures/uad/e15/...` and `tests/contracts/uad/e15/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 11. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-05 hardware browse: `docs/architecture/contracts/e15-05-hardware-browse.md`
- E13-09 hardware catalog API: `docs/architecture/contracts/e13-09-catalog-hardware.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
