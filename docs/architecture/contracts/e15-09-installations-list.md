# E15-09 - Dashboard Device-Scoped Observed Installations List Contract

Status: Accepted initial contract for `UAD-E15-WP09-T01` ([#1094](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1094))

Parent: `UAD-E15-WP09` ([#1078](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1078)) - native children: fixtures [#1125](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1125), contract verification [#1126](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1126). Builds on the E15-01 shell (`docs/architecture/contracts/e15-01-architecture-shell.md`), E15-04 device details (`docs/architecture/contracts/e15-04-devices-details.md`), and the E13-11 installation sightings API (`docs/architecture/contracts/e13-11-installations-resources.md`).

## 1. Purpose and scope

This contract defines the device-scoped observed installations list view: rendering software installations observed per device profile (`user`, `work`, `system`), marking partial visibility (limited work profile, partial snapshot, stale/denied source, observation permission loss) and source conflicts without coercing disagreeing claims, ensuring `removed` state appears only with explicit removal evidence, keeping unit-specific records inside `user_data` with no private identifiers in the URL or rendered view, enforcing passive-only boundaries, and providing WCAG 2.2 AA semantics.

Implementation: `apps/dashboard/installations/list/e15_wp09_render_device_scoped_observed_installations_and_access.py` and `e15_wp09_render_device_scoped_observed_installations_and_model.py`. Fixture: `apps/dashboard/installations/list/fixtures.json`. Tests: `apps/dashboard/installations/list/test_e15_wp09_render_device_scoped_observed_installations_and.py`.

Selection and rendering are passive: the view only consumes recorded sightings and exposes no install, uninstall, execute, lock, or wipe actions (ADR 0002).

## 2. Three collections & tenant-scoped access

- Individual installation sightings belong strictly to `user_data`; optional `catalog_match` references (`catalog_id`, `match_confidence`, `status`) link to `software_catalog` without copying or mutating shared catalog definitions. Unverified or missing catalog matches stay explicit (`unverified` / `unmatched`).
- Access is evaluated **before** any installation, profile, or source detail is rendered:
  - Active tenant comes from the authenticated shell session;
  - Membership status must be `active` (`revoked`, `expired`, and `missing` are denied);
  - `membership.tenant_id` and `device.tenant_id` must both equal `current_tenant_id`;
  - Required scope is `tenant:read` when session scopes are supplied;
  - Route `selection_key` must match `device.selection_key`;
  - Cross-tenant or cross-device installation records inside a payload fail closed with `InstallationsListSecurityError`.
- Denied documents emit an assertive alert (`role=alert`, `aria_live=assertive`, `aria_atomic=true`) and carry `device: null`, `visibility: null`, `profiles: []`, `installations: []`, `summary: null`, and zero tenant/device/installation identifiers.

## 3. URL-safe routing and query state

- Route: `/devices/{selection_key}/installations` where `selection_key` is an opaque server-issued handle (`dev_` + 32 lowercase hex characters). UUIDs, MAC addresses, emails, serials, traversal segments, schemes, fragments, and whitespace are rejected.
- Allowed URL query parameters are strictly non-private view controls: `profile_kind` (`user`, `work`, `system`), `state` (`observed`, `removed`, `unknown`), `sort` (`name`, `state`, `last_observed`), `order` (`asc`, `desc`), `q`, and `page_size` (`1..200`).
- Private query keys (`tenant_id`, `device_id`, `installation_id`, `serial`, `udid`, `hostname`, `token`, `credential`, `email`) and pagination `cursor` are rejected from URL state; `cursor` stays in shell memory (`cursor_in_url: false`).

## 4. Derived installation state, partial visibility, and source conflicts

Installation state is derived from recorded sightings and uninstall events on every render, never trusted from pre-baked status flags:

<!-- BEGIN STATE TABLE -->
| state | evidence condition | removal implied | notes |
|---|---|---|---|
| `observed` | Present snapshot (newest sighting has present=true) | no | Yes; keeps version.previous on upgrades and flags version_conflict if concurrent sources disagree |
| `removed` | Explicit uninstall event >= last observed, OR complete-coverage absent snapshot on complete profile with granted/ok source | yes | Requires explicit removal evidence; never inferred from partial snapshots or permission loss |
| `unknown` | Absent under partial visibility / limited work profile / permission loss, never observed, or source presence conflict | no | Preserves last_observed_at and records uncertainty reasons; removed_at remains null |
<!-- END STATE TABLE -->

Key invariants:

- **Partial visibility is never treated as removal**: Absence in a `partial` snapshot, under a `limited_work_profile`, or after `observation_permission_lost` (`permission_denied` / `revoked`) keeps `state: "unknown"`, `uncertainty.removal_implied: false`, `dates.removed_at: null`, and `partial_visibility: true`. Even a snapshot marked `coverage: "complete", present: false` cannot infer `removed` when the target profile's declared `visibility` is not `complete` or its reporting source is `partial`/`denied`/`revoked`.
- **Source conflicts are preserved without coercion**:
  - *Presence conflict*: when concurrent latest snapshots disagree on `present`, state is `unknown`, `has_source_conflict: true`, `conflict_kind: "presence_conflict"`, `removal_implied: false`, and all per-source claims remain visible in `sources` and `evidence`.
  - *Version conflict*: when concurrent present snapshots disagree on `version`, state is `observed`, `has_source_conflict: true`, `conflict_kind: "version_conflict"`, `version.conflict: true`, `version.current: null`, and `version.reported` lists every source's attributed version.
- **Package upgrades are not removals**: successive present snapshots with newer versions keep `state: "observed"`, `version.current` set to the newest version, `version.previous` preserving earlier distinct versions, `version.upgraded: true`, and `dates.removed_at: null`.
- **Profile separation**: `(profile_kind, profile_id)` partitions installation identities and visibility summaries (`user`, `work`, `system`). Personal and work profile sightings for the same software remain separate rows.
- **Zero sightings under permission loss is not empty**: when `installations` is empty and any expected source has lost permission or failed, `content.state` is `denied` or `partial` (never `empty`) and `visibility.implied_full_inventory` is always `false`.

## 5. Privacy and passive-only boundaries

- Rendered JSON output replaces raw `installation_id` and `profile_id` values with opaque `inst_` / `prof_` SHA-256 handles, omits `tenant_id` and `device_id`, and is checked with `dashboard_security.assert_no_private_keys`.
- `capabilities` is strictly `{"read_only": true, "actions": []}`. Forbidden action keys (`mdm_command`, `command`, `execute`, `install`, `remove`, `lock`, `wipe`) never appear in any rendered document.

## 6. WCAG 2.2 AA semantics

- One `h1` (`Observed installations`, `#installations-list-heading`) inside `main#main-content`, plus `h2` sections for Visibility and sources, Profiles, Installations, and Caveats when authorized.
- Live regions: `status-region` (`role=status`, `aria_live=polite`) for ready/empty/partial/loading/slow states (`aria_busy: true` while loading/slow), and `alert-region` (`role=alert`, `aria_live=assertive`) for access denial, permission loss, and request errors. Announcements are `aria_atomic: true`.
- Status, partial visibility, conflicts, and removal evidence are conveyed in explicit words (`state_label`, `uncertainty.reasons`, `caveats`), never color alone. Keyboard set, 44 px targets, and 640/1024 px breakpoints align with E15-01.

## 7. Input contract and fixture cases

`apps/dashboard/installations/list/fixtures.json` is labeled `synthetic: true` and defines `base` plus patchable cases:

<!-- BEGIN CASE TABLE -->
| case | access | content state | partial visibility | conflicts | caveats |
|---|---|---|---|---|---|
| `authorized-complete` | authorized | ready | no | no | - |
| `package-upgrade` | authorized | ready | no | no | - |
| `limited-work-profile` | authorized | partial | yes | no | limited_work_profile |
| `observation-permission-loss` | authorized | partial | yes | no | permission_lost:osquery |
| `permission-loss-zero-sightings` | authorized | denied | yes | no | permission_lost:fleet, permission_lost:osquery |
| `source-presence-conflict` | authorized | partial | no | yes | source_conflict:presence |
| `source-version-conflict` | authorized | partial | no | yes | source_conflict:version |
| `complete-absence-removed` | authorized | ready | no | no | - |
| `complete-absence-on-partial-profile-not-removed` | authorized | partial | yes | no | limited_work_profile |
| `never-observed-partial` | authorized | partial | yes | no | - |
| `stale-observation` | authorized | partial | yes | no | stale_source:osquery |
| `unverified-catalog-match` | authorized | ready | no | no | unverified_catalog_match |
| `true-empty-device` | authorized | empty | no | no | - |
| `loading-state` | authorized | loading | - | - | - |
| `slow-state` | authorized | slow | - | - | - |
| `error-state` | authorized | error | - | - | UAD_DEPENDENCY_UNAVAILABLE |
| `revoked-membership` | denied | denied | - | - | membership_revoked |
| `expired-membership` | denied | denied | - | - | membership_expired |
| `missing-membership` | denied | denied | - | - | membership_missing |
| `tenant-mismatch` | denied | denied | - | - | tenant_mismatch |
| `selection-mismatch` | denied | denied | - | - | selection_mismatch |
<!-- END CASE TABLE -->

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/installations/list/
```

The suite covers every fixture case, synthetic package upgrades, limited work profile visibility and isolation, observation permission loss (both prior-observed and zero-sighting cases), source presence and version conflicts without coercion, strict removal-evidence gates and negative controls, fail-closed access and zero-leak denials, URL-safe path and query validation, passive-only capabilities, WCAG 2.2 AA semantics, malformed payload rejection, and contract document table sync.

## 9. Deferred

- No browser, DOM, or CSS rendering; visual contrast is measured on real components later.
- No live API calls: the view consumes recorded E13-11-aligned synthetic payloads.
- Native children [#1125](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1125) and [#1126](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1126) own the planned `tests/fixtures/uad/e15/installations/list/` and `tests/contracts/uad/e15/installations/list/` artifacts.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-04 device details: `docs/architecture/contracts/e15-04-devices-details.md`
- E13-11 installation sightings API: `docs/architecture/contracts/e13-11-installations-resources.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
