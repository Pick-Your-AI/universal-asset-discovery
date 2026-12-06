# E15-05 - Dashboard Hardware Catalog Browse Contract

Status: Accepted initial contract for `UAD-E15-WP05-T01` ([#1090](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1090))

Parent: `UAD-E15-WP05` ([#1074](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1074)) - native children: fixtures #1117, contract verification #1118. Depends on the E13-09 hardware catalog API ([#968](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/968)); builds on the E15-01 shell.

## 1. Purpose and scope

This contract defines the shared-plane hardware catalog browser: URL-safe routing with opaque handles, product cards that keep product and revision facts separate, explicit unresolved revisions, evidence and unknown specifications on every card, no unit or personal device data, WCAG 2.2 AA semantics and keyboard order.

Implementation: `apps/dashboard/hardware/browse/hardware_browse_routes.py` and `hardware_browse_model.py`. Fixture: `apps/dashboard/hardware/browse/fixtures.json`. Tests: `apps/dashboard/hardware/browse/test_dashboard_hardware_browse.py`.

The browser is read-only and shared-plane: it consumes E13-09 API documents and never touches a device or a tenant observation (ADR 0002).

## 2. Shared plane and URL-safe routing

- Every browse route is on the **shared catalog plane**. Tenant context is rejected with `tenant_context_on_shared_catalog` (mirroring E15-01 section 2).
- Products and revisions are addressed by opaque handles: `prd_`/`rev_` plus 16 hex characters of SHA-256 over the catalog ID. Raw IDs (which contain `:` and `/`) never appear in the URL.
- A handle that looks like a UUID, MAC or email is rejected as a private URL value; a malformed or multi-segment handle is a contract error.
- Query state is limited to the public taxonomy: `category` (cpu, gpu, memory, storage, motherboard, network, other). Tenant, device, serial, host and unknown keys are rejected. The pagination cursor is kept in shell memory and never serialized into the URL.

<!-- BEGIN ROUTE TABLE -->
| route | path | plane | tenant context | query state |
|---|---|---|---|---|
| `hardware-index` | `/catalog/hardware` | shared_catalog | forbidden | `category` (public taxonomy) |
| `product-detail` | `/catalog/hardware/products/{product_handle}` | shared_catalog | forbidden | none |
| `revision-detail` | `/catalog/hardware/revisions/{revision_handle}` | shared_catalog | forbidden | none |
<!-- END ROUTE TABLE -->

## 3. Product and revision card model

A product card carries:

- `product`: catalog ID, title, vendor, category, aliases, identifiers, product-level specifications, explicit unknown specification names and evidence edges;
- `revisions`: one card per revision with its own handle/path, label, status, resolved flag, identifiers, revision-level specifications, unknown specification names, evidence and caveat;
- `revision_summary`: total, evidenced, unresolved and an `ambiguous` flag;
- `tab_order`: the revision links in document order.

Product-level specifications come only from the product detail's `specifications`; revision specifications come only from each revision. A recorded specification is never copied across subjects. An unresolved revision keeps `label: null`, `resolved: false` and a caveat - it is never merged into an evidenced revision.

A standalone revision card is served from the E13-09 revision document with the same rules.

## 4. Evidence and unknown specifications

Every card shows its evidence edges `{kind, source, rights, terms, retrieved_at}`. For every specification:

- `present: true` requires at least one evidence edge and the recorded value/status;
- `present: false` is the API's explicit projection for a specification the catalog does not record: value `null`, status `unknown`, no evidence, and the name is listed in `unknown_specifications`.

No value is inferred from a table's presence, an alias, or another revision.

## 5. No unit or personal device data

Every card is checked with the E13-09 catalog leak predicate (the E02 hardware contract's forbidden fields and `serial` substring, at any depth) and with the shell's private-key guard. Tenant IDs, device UUIDs, hostnames, MACs, serials and raw payloads are rejected before rendering. Catalog product, vendor and revision IDs are product-level public identifiers, not unit identifiers.

## 6. States and boundaries

| State | Meaning | ARIA |
| --- | --- | --- |
| `loading` (< 1500 ms) / `slow` | request in flight | `status`, polite, busy |
| `ready` | catalog records returned | `status`, polite |
| `empty` | 200 with zero records | `status`, polite |
| `denied` | 401/402/403 | `alert`, assertive |
| `error` | 404/429/5xx/unknown | `alert`, assertive, `retryable` when the catalog says so |

Messages come from the E13-01 error catalog only; raw server text is never announced. Unknown problem codes keep their code for audit but receive a generic safe message.

## 7. WCAG 2.2 AA semantics and keyboard

- Page `h1` "Hardware catalog" (`hardware-browse-heading`), product `h2`, revision `h3`.
- Revision lists use `role=list` / `role=listitem`; sections are labelled regions.
- Live regions: `status-region` (polite) and `alert-region` (assertive), atomic announcements.
- Skip link to `#main-content` is first focusable; landmarks keep DOM order; full keyboard set is Tab/Shift+Tab/Enter/Space/Escape with visible focus.
- Tab order follows revision document order (including the unresolved revision), with 44 px targets, 640/1024 px breakpoints and non-color-only status.
- Target criteria include 1.3.1, 1.4.3, 2.1.1, 2.1.2, 2.4.1, 2.4.3, 2.4.7, 2.4.11, 2.5.8, 3.3.7 and 4.1.3.

## 8. Input contract and fixture

Catalog data comes from the E13-09 synthetic fixture `services/api/catalog/hardware/fixtures.json`; this browse fixture adds routing, query, state and card expectations over the API's product/revision documents.

<!-- BEGIN CASE TABLE -->
| case | group | expected |
|---|---|---|
| `index` | routes | match=True, route=hardware-index, handle=False |
| `product` | routes | match=True, route=product-detail, handle=True |
| `revision` | routes | match=True, route=revision-detail, handle=True |
| `trailing-slash` | routes | match=True, route=hardware-index, handle=False |
| `uuid-in-path` | routes | error=private_value_in_url |
| `serial-in-path` | routes | error=contract |
| `two-handles` | routes | error=contract |
| `traversal` | routes | error=contract |
| `unknown` | routes | match=False |
| `valid-category` | query_states | valid=True, canonical=category=cpu |
| `empty` | query_states | valid=True, canonical= |
| `tenant-id` | query_states | error=private_value_in_url |
| `device-id` | query_states | error=private_value_in_url |
| `serial-number` | query_states | error=private_value_in_url |
| `uuid-value` | query_states | error=private_value_in_url |
| `unknown-key` | query_states | error=contract |
| `invalid-category` | query_states | error=contract |
| `duplicate-key` | query_states | error=contract |
| `loading` | states | status=loading, aria_busy=True, politeness=polite |
| `slow` | states | status=slow, aria_busy=True, politeness=polite |
| `ready` | states | status=ready, aria_busy=False |
| `empty` | states | status=empty, aria_busy=False |
| `denied-403` | states | status=denied, code=UAD_AUTH_FORBIDDEN, retryable=False, politeness=assertive |
| `error-503` | states | status=error, code=UAD_DEPENDENCY_UNAVAILABLE, retryable=True, politeness=assertive |
| `error-404` | states | status=error, code=UAD_RESOURCE_NOT_FOUND, retryable=False |
| `unknown-problem` | states | status=error, code=UAD_UNKNOWN, retryable=False |
| `product-two-revisions` | cards | revisions=3, unresolved=1, product_present_specs=3, product_unknown_specs=6, tab_order_labels=['Revision A0', 'Revision B1', 'Revision unresolved'], unresolved_label=None, personal_device=False, unit_data=excluded |
| `revision-unresolved` | cards | status=unresolved, label=None, resolved=False, present_specs=0, unknown_specs=9 |
| `revision-evidenced` | cards | status=evidenced, label=A0, resolved=True, present_specs=2, unknown_specs=7 |
| `product-list` | cards | cards=2, state=ready |
| `product-list-empty` | cards | cards=0, state=empty |
<!-- END CASE TABLE -->

`load_fixture` requires the synthetic label, the API fixture reference and non-empty uniquely identified case groups.

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/hardware/browse/
```

The suite covers API availability, route matching and rejected URL values, query-state rejection, opaque handle stability, tenant-context refusal on the shared plane, boundary states, card expectations, product/revision fact separation, explicit unresolved revisions, evidence/unknown completeness, unit-data absence, pre-render leak rejection, accessibility and keyboard order, fixture validation and document/fixture sync.

## 10. Deferred

- No browser, DOM or CSS rendering; contrast is measured on real components later.
- No live API calls: the tests consume recorded E13-09 response documents.
- Pagination interaction (following `next_cursor`) is shell state work; the cursor is intentionally not in the URL.
- Native children #1117/#1118 own the planned `tests/fixtures/uad/e15/...` and `tests/contracts/uad/e15/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 11. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E13-09 hardware catalog API: `docs/architecture/contracts/e13-09-catalog-hardware.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
