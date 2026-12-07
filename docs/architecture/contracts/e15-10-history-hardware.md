# E15-10 - Dashboard Hardware Observation History Timeline Contract

Status: Accepted initial contract for `UAD-E15-WP10-T01` ([#1095](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1095))

Parent: `UAD-E15-WP10` ([#1079](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1079)) - native children: fixtures #1127, contract verification #1128. Builds on E15-01 (shell), E15-04 (device details), E13-15 (history as-of), E13-16 (evidence attribution), and E14-08 (observation history records).

## 1. Purpose and scope

This contract defines the tenant-scoped hardware observation history timeline view: hardware facts ordered chronologically by `observed_at` with explicit late-arrival labels, attributed facts and differences across observations, explicit handling of same-time observations, unknown revisions, and expired evidence, and strict separation of unresolved product matches from resolved catalog matches.

Implementation: `apps/dashboard/history/hardware/e15_wp10_present_hardware_fact_timeline_by_observed_time.py`. Fixture: `apps/dashboard/history/hardware/fixtures.json`. Tests: `apps/dashboard/history/hardware/test_e15_wp10_present_hardware_fact_timeline_by_observed_time.py`.

The view is passive and tenant-scoped (`user_data`): it never modifies collectors, runs compute workloads, or merges unit observations into `hardware_catalog` (ADR 0002, three-collections invariant).

## 2. Private plane, tenant access, and URL-safe routing

- The timeline route is `/devices/{selection_key}/history/hardware` on the **private user/device plane** (`private_user_device`), where `selection_key` is an opaque `dev_` + 32 lowercase hex character handle.
- Tenant context comes from the authenticated shell session, never from the URL. Membership status must be `active`, membership and device tenant IDs must match the session tenant, and `device.selection_key` must match the route handle before any timeline data is constructed.
- Denials (`membership_revoked`, `membership_expired`, `membership_missing`, `tenant_mismatch`, `selection_mismatch`) return `content.timeline = null` with an assertive ARIA alert and zero stale identifiers or facts.
- Optional public URL query filters are limited to `attribute` (allowlisted hardware fact attributes) and `late_only` (`true` or `false`). UUIDs, MACs, emails, `tenant_id`, `device_id`, `serial*`, traversal segments, and duplicate or unknown query keys are rejected fail-closed.

## 3. Observed-time ordering and late-arrival labels

Timeline entries follow the E14-08 stable total order:

`observed_at ASC NULLS LAST, ingested_at ASC, source ASC, source_record_id ASC, attribute ASC, revision ASC, history_id ASC`

- All explicit-offset ISO-8601 timestamps (`Z` or `+hh:mm`) are normalized to UTC (`Z`); naive timestamps or zone names are refused.
- Observations with `observed_at: null` keep `observed_time_status: "unknown"`, are placed at the end (`NULLS LAST`), and are never synthesized from `ingested_at`.
- An observation is labeled `Late arrival` (`late_arrival.is_late = true`, non-color-only text label) when any of the following hold:
  - `out_of_order_ingestion`: ingested after another observation on the device whose `observed_at` is strictly later;
  - `delayed_ingestion`: `ingested_at - observed_at > late_threshold_seconds` (default 3600 s);
  - `ingested_after_as_of`: `ingested_at > as_of` when an `as_of` cutoff is supplied.

<!-- BEGIN ATTRIBUTE TABLE -->
| attribute | label | unknown observed_at rule |
|---|---|---|
| `board.model` | Board model | placed last (`NULLS LAST`), never filled from `ingested_at` |
| `board.revision` | Board revision | placed last (`NULLS LAST`), never filled from `ingested_at` |
| `cpu.brand` | CPU brand | placed last (`NULLS LAST`), never filled from `ingested_at` |
| `cpu.cores` | CPU cores | placed last (`NULLS LAST`), never filled from `ingested_at` |
| `disk.bytes` | Disk capacity | placed last (`NULLS LAST`), never filled from `ingested_at` |
| `gpu.model` | GPU model | placed last (`NULLS LAST`), never filled from `ingested_at` |
| `memory.bytes` | Memory capacity | placed last (`NULLS LAST`), never filled from `ingested_at` |
<!-- END ATTRIBUTE TABLE -->

## 4. Same-time observations, attributed facts, and differences

- **Same-time observations:** Records sharing an exact UTC `observed_at` are all preserved in deterministic stable order (`same_time.is_same_time = true`) with `peer_history_ids` and `agreement` (`agreed`, `disagreed`, `superseded_revision`, `multi_attribute`). Active same-instant disagreements on the same attribute are never coerced to a single value; they emit `diff_kind = "same_time_conflict"` and `same_time_conflict:<history_id>` caveats.
- **Attributed facts:** Every entry preserves `source`, `source_record_id`, `revision`, `supersedes_history_id`, `superseded_by`, `is_current_revision`, `observed_at`, `ingested_at`, `status` (`verified`, `unverified`, `unsupported`), and `confidence_tier`. Unverified records remain explicitly `unverified` with caveat `unverified_observation:<history_id>`.
- **Differences:** Consecutive scheduled observations per attribute record `diff` (`initial`, `unchanged`, `changed`, `corrected`, `retracted`, `same_time_conflict`, or `unscheduled_observed_time` when `observed_at` is `null`), preserving superseded revisions alongside their superseding corrections.

## 5. Unresolved product matches, unknown revisions, and expired evidence

- **Unresolved product matches kept distinct:** `product_matches` groups records into separate `resolved`, `unresolved`, `unknown_revisions`, and `unmatched` buckets (`unresolved_kept_distinct: true`). Unresolved product matches keep `merged: false` and all distinct candidate entries (`candidates`), never collapsing into `resolved`.
- **Unknown revisions:** When `product_match.revision_status == "unknown"` (or `"unresolved"`), `revision_id` and `revision_label` must be `null` (never guessed) and emit `unknown_revision:<history_id>`.
- **Expired evidence:** When `evidence.expires_at <= now`, `evidence.raw_ref_status` becomes `"expired"`, `evidence.raw_ref_id` is withheld (`null`, never leaked), `evidence.expired` is `true`, and caveat `expired_evidence:<history_id>` is emitted. Lineage metadata (`collector_version`, `schema_version`, `checksum`) stays preserved.

## 6. States, WCAG 2.2 AA semantics, and passive-only boundary

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, item_count=2 | ready | polite | False |
| `empty` | http_status=200, item_count=0 | empty | polite | False |
| `denied-403` | http_status=403, code=UAD_AUTH_FORBIDDEN | denied | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
| `error-404` | http_status=404, code=UAD_RESOURCE_NOT_FOUND | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- Headings: one `h1` (`Hardware observation history`, id `hardware-history-heading`) and `h2` sections for `Observation timeline`, `Observed differences`, `Product matches`, `Sources`, and `Caveats` (authorized only).
- Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`), live regions (`status-region` polite, `alert-region` assertive), list semantics (`role=list` / `role=listitem`), keyboard set (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px targets, 640/1024 px breakpoints, and non-color-only labels follow E15-01.
- Passive-only boundary: `capabilities` is `{"read_only": true, "passive_only": true, "compute_opt_in_required": true, "actions": []}`.

## 7. Input contract and fixture cases

<!-- BEGIN CASE TABLE -->
| case | access | state | expected highlights |
|---|---|---|---|
| `chronological-attributed-timeline` | authorized | ready | ordered by observed_at with resolved attribution |
| `late-arrival-record` | authorized | ready | late record placed first by observed_at with Late arrival label |
| `same-time-observations-disagree` | authorized | ready | same UTC instant from two sources kept without coercion |
| `same-time-observations-agree` | authorized | ready | same-time agreeing records both retained in deterministic order |
| `unknown-revision` | authorized | ready | unknown revision keeps revision_label null and emits caveat |
| `unresolved-product-match` | authorized | ready | unresolved product candidates kept distinct and never merged |
| `expired-evidence` | authorized | ready | expired raw_ref_status=expired and raw_ref_id withheld |
| `correction-and-difference` | authorized | ready | revision 2 correction preserves revision 1 and emits diff |
| `unverified-source-explicit` | authorized | ready | unverified observation kept explicit with caveat |
| `unknown-observed-time` | authorized | ready | null observed_at placed last and never synthesized from ingested_at |
| `empty-timeline` | authorized | empty | zero records renders empty state with polite announcement |
| `revoked-membership` | denied | denied | revoked membership denies before rendering any timeline data |
| `expired-membership` | denied | denied | expired membership denies before rendering any timeline data |
| `missing-membership` | denied | denied | missing membership denies before rendering any timeline data |
| `tenant-mismatch` | denied | denied | cross-tenant device denied with assertive alert and zero bleed |
| `selection-mismatch` | denied | denied | mismatched selection handle denied |
<!-- END CASE TABLE -->

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/history/hardware/
```

## 9. Deferred

- No browser, DOM, or CSS rendering; contrast is measured on real components later.
- No live API calls: the view consumes recorded synthetic payloads.
- Native children #1127/#1128 own the planned `tests/fixtures/uad/e15/history/hardware/` and `tests/contracts/uad/e15/history/hardware/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-04 device details: `docs/architecture/contracts/e15-04-devices-details.md`
- E13-15 history as-of: `docs/architecture/contracts/e13-15-history-as-of.md`
- E13-16 evidence attribution: `docs/architecture/contracts/e13-16-evidence-attribution.md`
- E14-08 history records: `docs/architecture/contracts/e14-08-history-records.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
