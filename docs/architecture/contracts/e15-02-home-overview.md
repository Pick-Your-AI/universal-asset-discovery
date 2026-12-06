# E15-02 - Dashboard Home Overview Contract

Status: Accepted initial contract for `UAD-E15-WP02-T01` ([#1087](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1087))

Parent: `UAD-E15-WP02` ([#1071](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1071)) - native children: fixtures #1111, contract verification #1112. Builds on the E15-01 shell contract.

## 1. Purpose and scope

This contract defines the home overview: device, software-install and observation summaries rendered strictly from the active tenant's data, with explicit empty/loading/denied/error states, coverage that never implies full inventory, WCAG 2.2 AA semantics and zero cross-tenant bleed.

Implementation: `apps/dashboard/home/overview/overview_model.py` and `overview_coverage.py`. Fixture: `apps/dashboard/home/overview/fixtures.json`. Tests: `apps/dashboard/home/overview/test_dashboard_overview.py`.

The overview is passive: it reads summaries and never mutates a collector or device (ADR 0002).

## 2. Tenant scope

- The active tenant comes from the authenticated shell session and is carried once as `scope.tenant_id` and once per section as `tenant_scope`.
- The payload tenant must equal the active tenant; a mismatch raises `OverviewSecurityError(tenant_scope_mismatch)` before anything is rendered.
- Every item must carry the active tenant. A missing or foreign tenant marks that section `denied` with reason `cross_tenant_record`: its items are discarded, no foreign identifier or display value is rendered, and the remaining sections still render.
- Item projections keep display fields only. Device IDs, tenant IDs, serials and raw payloads never reach a card or an announcement.

## 3. Sections and rendered fields

<!-- BEGIN SECTION TABLE -->
| section | label | heading | item fields | default source | tenant scope |
|---|---|---|---|---|---|
| `devices` | Devices | h2 `#devices-heading` | `display_name`, `platform`, `last_seen_at` | inventory-api | active tenant only |
| `software_installs` | Software installs | h2 `#software_installs-heading` | `software_name`, `version`, `installed_at` | software-inventory | active tenant only |
| `observations` | Observations | h2 `#observations-heading` | `collector`, `observed_at`, `record_count` | observation-ingest | active tenant only |
<!-- END SECTION TABLE -->

Item projections are allowlists: `devices` -> `display_name`, `platform`, `last_seen_at`; `software_installs` -> `software_name`, `version`, `installed_at`; `observations` -> `collector`, `observed_at`, `record_count`. A null field is an explicit unknown, not an omission.

## 4. Coverage: empty vs unknown vs stale vs partial

| Section status | Meaning | Count semantics |
| --- | --- | --- |
| `empty` | Query succeeded, all expected sources responded, zero records, fresh | true zero, not a lower bound |
| `ready` | Records exist, fresh; coverage complete or partial | lower bound only when sources are missing |
| `partial` | Some sources failed | lower bound |
| `stale` | Data exists but is older than the freshness budget (86400 s) | lower bound |
| `unknown` | Zero records with a missing source, or refresh time unknown | lower bound only when records exist |
| `denied` | Permission lost | no count claim |
| `loading` / `error` | In progress / failed | no count claim |

Every section carries `source`, `refreshed_at`, `refresh_age_seconds`, `coverage`, `freshness` and `count_is_lower_bound`. Messages name the source and the refresh age, and say "At least" whenever the count is a lower bound. A zero with a missing source is never rendered as "No devices": it is "coverage is unknown".

## 5. Loading, denied and error states

Section state comes from the recorded response status (`ok`, `partial`, `denied`, `error`, `loading`) plus coverage classification. The page status is the worst state with precedence denied > error > loading > partial/stale/unknown > empty > ready; mixed states yield `partial`.

Live-region semantics follow the shell: loading and informative states are `role=status` with `aria-live=polite`; denied and error are `role=alert` with `aria-live=assertive`; every region is labelled and `aria-atomic=true`.

## 6. WCAG 2.2 AA semantics

- One `h1` (`Home overview`, id `overview-heading`) and one `h2` per section (`<section>-heading`), inside the shell's `main#main-content` landmark.
- Each section is a `region` labelled by its heading.
- Status text is not color-only: the message states the condition in words, and the shell provides text plus icon.
- Denied and error announcements are assertive; all others polite.
- Keyboard, focus visibility, target size and contrast remain governed by the E15-01 shell contract.

## 7. Input contract

```json
{
  "tenant_id": "<active tenant uuid>",
  "generated_at": "2026-01-01T00:00:00Z",
  "sections": {
    "devices": {"source": "inventory-api", "refreshed_at": "<iso or null>", "status": "ok|partial|denied|error|loading", "count": 2, "sources": {"reported": 2, "expected": 2}, "items": [{"tenant_id": "<uuid>", "display_name": "...", "platform": "...", "last_seen_at": "..."}]},
    "software_installs": {"...": "items use software_name/version/installed_at"},
    "observations": {"...": "items use collector/observed_at/record_count"}
  }
}
```

The fixture holds one `base_payload` and cases that patch it (`[path..., value]`, with `__delete__` removing a key). Unknown sections or fields, bad statuses, bad timestamps, negative counts, `count < len(items)`, `reported > expected`, future refresh times and malformed item fields fail closed with `OverviewContractError`.

## 8. Replay cases

<!-- BEGIN CASE TABLE -->
| case | page | devices | software installs | observations |
|---|---|---|---|---|
| `full-tenant` | ready | ready | ready | ready |
| `true-empty-tenant` | empty | empty | empty | empty |
| `missing-source-not-empty` | partial | unknown | ready | ready |
| `stale-software` | partial | ready | stale | ready |
| `partial-devices` | partial | partial | ready | ready |
| `permission-loss` | partial | ready | ready | denied |
| `cross-tenant-device` | partial | denied | ready | ready |
| `missing-tenant-item` | partial | ready | denied | ready |
| `loading-observations` | partial | ready | ready | loading |
| `error-observations` | partial | ready | ready | error |
| `unknown-refresh-time` | partial | ready | ready | unknown |
| `payload-tenant-mismatch` | security error | - | - | - |
<!-- END CASE TABLE -->

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/home/overview/
```

The suite replays every case and adds direct checks for the coverage classifier, tenant-scope rejection, item projection, lower-bound wording, source/refresh explanation, live-region semantics, safe messages, malformed payloads, patch semantics and document/fixture sync.

## 10. Deferred

- No browser, DOM or CSS rendering; contrast is measured on real components later.
- No live API wiring: the overview consumes a recorded payload shape.
- Component library and responsive layout are separate E15 work.
- Native children #1111/#1112 own the planned `tests/fixtures/uad/e15/...` and `tests/contracts/uad/e15/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 11. References

- E15-01 shell contract: `docs/architecture/contracts/e15-01-architecture-shell.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
