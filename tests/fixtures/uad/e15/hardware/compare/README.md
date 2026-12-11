# E15-06 Synthetic Hardware Revision Comparison Fixtures (`UAD-E15-WP06-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP06-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP06-T01-ST01.md) (#1119),
supporting [UAD-E15-WP06-T01](../../../../../../prompts/work-items/UAD-E15-WP06-T01.md) (#1091)
and enforcing `docs/architecture/contracts/e15-06-hardware-compare.md` against:

- `apps/dashboard/hardware/compare/e15_wp06_compare_two_catalog_hardware_revisions_with_scop_model.py`
- `apps/dashboard/hardware/compare/e15_wp06_compare_two_catalog_hardware_revisions_with_scop_routes.py`
- `apps/dashboard/hardware/compare/fixtures.json`
- `services/api/catalog/hardware/fixtures.json`

## Files

- `cases.json`: Synthetic-only golden comparison scenarios, URL-safe route and
  query-state cases, boundary-state cases, and WCAG 2.2 AA / passive capability
  assertions covering:
  - **Known comparison values**: same-unit and cross-unit numeric deltas (both
    positive and negative signed deltas via exact `Decimal` normalization) with
    preserved raw `value`, `unit`, and `display` strings.
  - **Missing and unknown values**: single-side recorded unknowns (`present: true`,
    `value_status: "unknown"`, `value: null`), single-side absent/projected
    missing specs (`present: false`), dual-side missing specs, `evidenced` vs
    `unresolved` revisions (`revision_label: null`), and cross-product comparisons
    where product-level specs never leak onto a revision — all with
    `comparable: false`, `delta: null`, `difference_inferred: false`, and
    `summary.inferred_differences == 0`.
  - **Equivalent normalized values**: exact `Decimal` normalization across
    compatible dimensions (`GHz`/`MHz`/`kHz`/`Hz`, `kW`/`W`/`mW`,
    `GiB`/`MiB`/`KiB`/`GB`/`MB`/`byte`, `count`) yielding
    `comparison_status: "equivalent"`, `equivalent: true`, `delta: 0`, and
    `unit_converted` set accurately (plus SI `GB` vs IEC `GiB` remaining
    distinct).
  - **Unit mismatch**: incompatible known dimensions (e.g., `GiB` vs `count`),
    unrecognized units (e.g., `bogomips` on one or both sides), and dimensions
    disagreeing with `EXPECTED_SPEC_UNITS` (e.g., `tdp` in `Hz`) yielding
    `comparison_status: "unit_mismatch"`, `comparable: false`, `delta: null`,
    `difference_inferred: false`.
  - **Verified, unverified, and disputed values**: `published`/`measured` specs
    with `synthetic` or `cleared`+`terms` evidence, `unverified` specs flagged
    with provisional caveats, agreeing multi-claim specs resolving cleanly, and
    conflicting or explicitly `disputed` multi-claim specs preserving every claim
    and evidence edge without coercion.
  - **View filtering, routes, boundary states, and accessibility**: `all` /
    `differences` / `disputed` view filters, opaque `rev_<16hex>` handles,
    loading/slow/ready/empty/denied/error boundary states, read-only passive
    capabilities, and WCAG 2.2 AA table and tab-order contracts.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior:
  - **Unit, device, tenant, and serial leak rejection**: `CatalogLeakError` on
    top-level and nested private keys, `ShellSecurityError` on private values
    and shared-plane tenant context.
  - **Route and query rejection**: extra path segments, path traversal, UUID in
    path, missing `left` or `right`, self-comparison, product handle (`prd_`),
    raw revision ID, invalid `view`, unknown/duplicate query keys, control
    characters, over-length query values, and private keys/values in URLs.
  - **Revision scoping & validation errors**: foreign `subject_id` (`outside
    revision`), revision self-comparison, unresolved revision with non-null
    label, evidenced revision missing label, `resolved` flag mismatch, duplicate
    spec names, unpublishable or term-less `cleared` evidence, non-null unknown
    spec, negative/boolean/non-finite spec values, empty units, disputed specs
    with `< 2` claims, invalid `view` / `http_status`, and non-synthetic fixtures.
  - **Comparison invariants**: explicit verification that unknown, unresolved,
    unit-mismatch, and disputed rows never infer differences or coerce values.

All vendors, products, revisions, specifications, identifiers, UUIDs, and
timestamps are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
