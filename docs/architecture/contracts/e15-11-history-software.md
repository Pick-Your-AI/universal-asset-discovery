# E15-11 - Dashboard Software Install Sighting and Change History Contract

Status: Accepted initial contract for `UAD-E15-WP11-T01` ([#1096](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1096))

Parent: `UAD-E15-WP11` ([#1080](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1080)) - native children: fixtures [#1161](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1161), contract verification [#1162](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1162). Builds on E15-01 (shell), E15-04 (device details), E15-09 (observed installations list), E13-11 (installation sightings API), E13-15 (history as-of), E13-16 (evidence attribution), and E14-08 (observation history records).

## 1. Purpose and scope

This contract defines the tenant-scoped software install sighting and change history view: presenting discrete software installation sightings and observed changes in deterministic chronological order rather than assuming continuous state across observation gaps, and explicitly distinguishing confirmed removals from `coverage_unknown` absences (partial snapshot gaps, limited work profiles, permission loss, unverified removal claims, or same-time presence conflicts).

Implementation: `apps/dashboard/history/software/e15_wp11_present_software_install_sighting_change_history.py`. Fixture: `apps/dashboard/history/software/fixtures.json`. Tests: `apps/dashboard/history/software/test_e15_wp11_present_software_install_sighting_change_history.py`.

The view is passive and tenant-scoped (`user_data`): it never triggers collectors, executes actions, runs compute workloads, or merges unit-level installation sightings into `software_catalog` (ADR 0002, three-collections invariant).

## 2. Three collections, private plane, and URL-safe routing

- Individual installation sightings belong strictly to `user_data`; optional `catalog_match` references link to `software_catalog` (`matched`, `unresolved`, `unverified`, `unmatched`) without copying or mutating shared catalog definitions. Unresolved matches keep `merged: false` and all distinct candidate entries (`unresolved_kept_distinct: true`).
- The route is `/devices/{selection_key}/history/software` on the **private user/device plane** (`private_user_device`), where `selection_key` is an opaque `dev_` + 32 lowercase hex character handle.
- Tenant context comes from the authenticated shell session (`current_tenant_id`), never from the URL. Membership status must be `active`, `membership.tenant_id` and `device.tenant_id` must match `current_tenant_id`, `tenant:read` scope must be present when scopes are supplied, and `device.selection_key` must match the route handle before any sighting history is constructed. Cross-tenant or cross-device records fail closed with `SoftwareHistorySecurityError`.
- Denials (`membership_revoked`, `membership_expired`, `membership_missing`, `tenant_mismatch`, `missing_scope`, `selection_mismatch`) return `content.timeline = null` with an assertive ARIA alert and zero stale identifiers or sightings.
- Optional public URL query filters are limited to `profile_kind` (`user`, `work`, `system`), `removal_status` (`confirmed`, `coverage_unknown`, `not_removed`), and `late_only` (`true` or `false`). UUIDs, MACs, emails, `tenant_id`, `device_id`, `installation_id`, `serial*`, traversal segments, and duplicate or unknown query keys are rejected fail-closed.
- Rendered JSON output replaces raw `installation_id`, `profile_id`, and `snapshot_id` values with opaque `inst_`, `prof_`, and `snap_` SHA-256 handles and omits `tenant_id` and `device_id`.

## 3. Observed-time ordering and late-arrival labels

Timeline entries follow the E14-08 stable total order extended to software profile/package keys:

`observed_at ASC NULLS LAST, ingested_at ASC, source ASC, source_record_id ASC, profile_kind ASC, profile_id ASC, software_key ASC, revision ASC, history_id ASC`

- All explicit-offset ISO-8601 timestamps (`Z` or `+hh:mm`) are normalized to UTC (`Z`); naive timestamps, impossible dates/offsets, or zone names are refused.
- Sightings with `observed_at: null` keep `observed_time_status: "unknown"`, are placed last (`NULLS LAST`), never synthesize `observed_at` from `ingested_at`, and report `removal_status: "coverage_unknown"`.
- A sighting is labeled `Late arrival` (`late_arrival.is_late = true`, non-color-only text label) when any of the following hold:
  - `out_of_order_ingestion`: ingested after another sighting on the device whose `observed_at` is strictly later;
  - `delayed_ingestion`: `ingested_at - observed_at > late_threshold_seconds` (default 3600 s);
  - `ingested_after_as_of`: `ingested_at > as_of` when an `as_of` cutoff is supplied.

## 4. Non-continuous change model, confirmed removals, and coverage unknown

Software presence is modeled as discrete sightings (`continuous_state_assumed: false`), partitioned by `(profile_kind, profile_id, software_key)` so `user`, `work`, and `system` profiles never collapse:

<!-- BEGIN CHANGE TABLE -->
| change_kind | sighting condition | removal_status | state continuity rule |
|---|---|---|---|
| `initial_observed` | First present snapshot (`present=true`) for `(profile, software)` | not_removed (`removal_confirmed=false`) | Starts `install_episode=1`; never assumes prior continuous state before `observed_at` |
| `version_changed` | Present snapshot with a new version without intervening confirmed removal | not_removed (`removal_confirmed=false`) | Preserves `previous_version`; upgrades/downgrades are never treated as removals |
| `removed_confirmed` | Verified `uninstall` event, OR verified `complete` absent snapshot on `complete` profile with `ok`/`granted` source | confirmed (`removal_confirmed=true`) | Requires explicit verified removal evidence; retained permanently in ordered history |
| `partial_snapshot_gap` | Absent snapshot with `partial` coverage, limited profile visibility, lost permission, or unverified claim | coverage_unknown (`removal_confirmed=false`) | Never infers removal from missing data; emits explicit `coverage_unknown` caveat |
| `reinstalled` | Present snapshot observed after a prior `removed_confirmed` event | not_removed (`removal_confirmed=false`) | Increments `install_episode` while preserving the earlier confirmed removal |
| `reobserved_after_gap` | Present snapshot observed after a `partial_snapshot_gap` (no confirmed removal) | not_removed (`removal_confirmed=false`) | Keeps same `install_episode` with `prior_gap_unconfirmed=true` instead of inventing an uninstall |
| `duplicate_source_sighting` | Same `source` submits matching claim at the same `observed_at` | mirrors claim (`removal_confirmed` unchanged) | Preserved in deterministic order with `duplicate_source` caveat; distinct source count stays 1 |
| `same_time_conflict` | Concurrent sightings at the same UTC `observed_at` disagree on `present` or `version` | coverage_unknown on presence conflict (`removal_confirmed=false`) | All attributed claims retained without coercion; emits `same_time_conflict` caveat |
<!-- END CHANGE TABLE -->

Additional invariants:

- **Duplicate source preservation:** Duplicate sightings from the same `source` at the same UTC instant are preserved in deterministic order with `duplicate_source.is_duplicate_source = true` and caveat `duplicate_source:<history_id>`, without coalescing records or inflating `distinct_source_count`.
- **Revision corrections:** Superseding corrections (`revision > 1`, `supersedes_history_id`) preserve superseded revisions (`is_current_revision: false`, `superseded_by`) alongside the correction (`corrected` or `retracted`).
- **Expired evidence:** When `evidence.expires_at <= now`, `evidence.raw_ref_status` becomes `"expired"`, `evidence.raw_ref_id` is withheld (`null`), `evidence.expired` is `true`, and `expired_evidence:<history_id>` is emitted while `collector_version`, `schema_version`, and `checksum` stay preserved.

## 5. States, WCAG 2.2 AA semantics, and passive-only boundary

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

- Headings: one `h1` (`Software observation history`, id `software-history-heading`) and `h2` sections for `Sighting timeline`, `Observed changes`, `Removal and coverage status`, `Catalog matches`, `Sources`, and `Caveats` (authorized only).
- Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`), live regions (`status-region` polite, `alert-region` assertive), list semantics (`role=list` / `role=listitem`), keyboard set (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px targets, 640/1024 px breakpoints, and non-color-only labels follow E15-01.
- Passive-only boundary: `capabilities` is `{"read_only": true, "passive_only": true, "compute_opt_in_required": true, "actions": []}`.

## 6. Input contract and fixture cases

<!-- BEGIN CASE TABLE -->
| case | access | state | expected highlights |
|---|---|---|---|
| `chronological-sightings-and-upgrade` | authorized | ready | ordered sightings with version change and non-continuous state |
| `synthetic-reinstall` | authorized | ready | confirmed removal preserved and subsequent present sighting recorded as episode 2 reinstall |
| `complete-absence-confirmed-removal` | authorized | ready | complete coverage absence on complete profile with ok/granted source confirms removal |
| `partial-snapshot-gap` | authorized | ready | partial snapshot absence exposes coverage_unknown and later present sighting becomes reobserved_after_gap |
| `limited-work-profile-gap` | authorized | ready | complete snapshot absence on a limited work profile stays coverage_unknown |
| `permission-lost-coverage-unknown` | authorized | ready | revoked/denied source permission prevents removal confirmation |
| `duplicate-source` | authorized | ready | duplicate same-source sighting kept in order without inflating distinct source count |
| `same-time-presence-conflict` | authorized | ready | same UTC instant present vs absent conflict kept uncoerced with coverage_unknown |
| `late-arrival-sighting` | authorized | ready | late sighting placed first by observed_at with Late arrival label |
| `revision-correction-preserved` | authorized | ready | revision 2 correction preserves revision 1 and records corrected change |
| `expired-evidence` | authorized | ready | expired raw_ref_status=expired and raw_ref_id withheld while keeping lineage |
| `unverified-removal-claim` | authorized | ready | unverified uninstall claim stays coverage_unknown with explicit unverified caveat |
| `unresolved-catalog-match` | authorized | ready | unresolved catalog candidates kept distinct without merging into matched |
| `unknown-observed-time` | authorized | ready | null observed_at placed last and never synthesized from ingested_at |
| `empty-timeline` | authorized | empty | zero records renders empty state with polite announcement |
| `revoked-membership` | denied | denied | revoked membership denies before rendering any software history |
| `expired-membership` | denied | denied | expired membership denies before rendering any software history |
| `missing-membership` | denied | denied | missing membership denies before rendering any software history |
| `tenant-mismatch` | denied | denied | cross-tenant device denied with assertive alert and zero bleed |
| `selection-mismatch` | denied | denied | mismatched selection handle denied |
<!-- END CASE TABLE -->

## 7. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/history/software/
```

## 8. Deferred

- No browser, DOM, or CSS rendering; contrast is measured on real components later.
- No live API calls: the view consumes recorded synthetic payloads.
- Native children [#1161](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1161) and [#1162](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1162) own the planned `tests/fixtures/uad/e15/history/software/` and `tests/contracts/uad/e15/history/software/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 9. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-04 device details: `docs/architecture/contracts/e15-04-devices-details.md`
- E15-09 installations list: `docs/architecture/contracts/e15-09-installations-list.md`
- E13-11 installation sightings API: `docs/architecture/contracts/e13-11-installations-resources.md`
- E13-15 history as-of: `docs/architecture/contracts/e13-15-history-as-of.md`
- E14-08 history records: `docs/architecture/contracts/e14-08-history-records.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
