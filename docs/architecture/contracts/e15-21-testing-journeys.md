# E15-21 - Dashboard Reusable Offline Journeys Testing Contract

Status: Accepted initial contract for `UAD-E15-WP21-T01` ([#1154](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1154))

Parent: `UAD-E15-WP21` ([#1138](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1138)) - native children: fixtures [#1181](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1181), contract verification [#1182](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1182). Builds on E15-01 (dashboard shell), E15-03 (device inventory), E15-05 (hardware browse), E15-07 (software browse), E15-10 (hardware history), E15-16 (bounded export), E15-18 (consent interface), and E15-19 (accessibility verification).

## 1. Purpose and scope

This contract defines reusable, 100% offline dashboard journeys driven against a controlled fixture backend (`ControlledFixtureBackend`) and real E15 dashboard view models/controllers across UAD's three independent collections (`user_data`, `hardware_catalog`, `software_catalog`):

- **Six verified domains**: exercises `inventory`, `catalog` (both hardware and software), `history`, `consent`, `access_denial`, and `export` end-to-end with zero live network calls and zero live user/device data.
- **Controlled fixture backend & boundary injection**: deterministically injects `loading` (< 1500 ms), `slow` (>= 1500 ms), `empty`, `denied` (`401`/`402`/`403`), and `error` (`400`/`404`/`422`/`429`/`500`/`503`) responses, while rejecting ambiguous status/code pairs fail closed.
- **Tenant switch isolation & stale async fencing**: `DashboardJourneySession.switch_tenant` purges private caches, clears active views and selections, increments `tenant_epoch` and `request_seq`, preserves the tenant-agnostic shared catalog cache, and discards delayed async responses from earlier epochs or tenants.
- **Masked local fixture snapshots**: `capture_masked_snapshot` and `compare_masked_snapshots` mask restricted unit/PII/cursor identifiers (`[MASKED]` / `[CURSOR_MASKED]`), strip raw payloads and credentials (`raw_returned: false`), fail closed if any unmasked private value remains, and verify deterministic structural diffs against pinned snapshots.
- **Preserved actual browser coverage limits**: `evaluate_browser_coverage` explicitly separates offline-verified structural/state/snapshot checks from unexercised live-browser and assistive-device capabilities, and fails closed (`browser_coverage_limit_misrepresented`) if an offline run claims `live_browser_verified: true`.

Implementation: `apps/dashboard/testing/journeys/e15_wp21_reusable_offline_dashboard_journeys_with_control_model.py`. Fixture: `apps/dashboard/testing/journeys/fixtures.json`. Tests: `apps/dashboard/testing/journeys/test_e15_wp21_reusable_offline_dashboard_journeys_with_control.py`.

All journeys remain strictly passive (`capabilities: {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "raw_export_allowed": false, "live_network_allowed": false, "actions": []}`): navigating inventory, catalogs, history, consent, or export never triggers collector execution or BOINC/Folding@home workload dispatch (`workload_dispatch_count == 0`).

## 2. Verified domains and three-collections boundaries

<!-- BEGIN DOMAIN TABLE -->
| domain | route | plane | collection | required_scope | backing_contract |
|---|---|---|---|---|---|
| `inventory` | `/inventory/devices` | `private_user_device` | `user_data` | `tenant:read` | `E15-03` |
| `catalog` | `/catalog/hardware` | `shared_catalog` | `hardware_catalog+software_catalog` | `catalog:read` | `E15-05+E15-07` |
| `history` | `/devices/{selection_key}/history/hardware` | `private_user_device` | `user_data` | `tenant:read` | `E15-10` |
| `consent` | `/privacy/consents` | `private_user_device` | `user_data` | `consent:read` | `E15-18` |
| `access_denial` | `/inventory/devices` | `private_user_device` | `user_data` | `fail-closed` | `E15-01+E13-03` |
| `export` | `/privacy/exports` | `private_user_device` | `user_data` | `privacy:export` | `E15-16` |
<!-- END DOMAIN TABLE -->

- **Private user/device plane (`user_data`)**: requires session-bound `tenant_id`, `active` membership matching `tenant_id`, and the route's required scope (`tenant:read`, `consent:read`/`consent:write`, `privacy:export`). Revoked/expired/missing memberships or missing scopes deny fail closed with zero leaked rows and an assertive ARIA alert.
- **Shared catalog plane (`hardware_catalog`, `software_catalog`)**: rejects tenant context (`tenant_context_on_shared_catalog`) and unit-specific records (`unit_record_in_shared_catalog`), keeps `unit_data: "excluded"`, and preserves unresolved hardware revisions and `NOASSERTION`/conflicting software licenses explicitly.
- **Passive discovery vs compute participation**: consent journeys keep `passive_discovery` and `compute_participation` strictly separated (`bundled_consent_forbidden`), surface plain-language scope/source/revoke consequences, and emit zero compute workload requests (`workload_dispatch_count == 0`).
- **Source lineage & unverified fields**: inventory, history, consent, and export journeys preserve `source_id`/`source_record_id`, `observed_at`/`ingested_at`, `collector_version`, `schema_version`, and explicit `unverified`/`conflicting`/`unknown`/`expired` states without coercion.

## 3. Pending, slow, error boundaries, and tenant switches

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, item_count>=1 | ready | polite | False |
| `empty` | http_status=200, item_count=0 | empty | polite | False |
| `denied-401` | http_status=401, code=UAD_AUTH_UNAUTHENTICATED | denied | assertive | False |
| `denied-403` | http_status=403, code=UAD_AUTH_FORBIDDEN | denied | assertive | False |
| `error-400` | http_status=400, code=UAD_REQ_INVALID_FORMAT | error | assertive | False |
| `error-404` | http_status=404, code=UAD_RESOURCE_NOT_FOUND | error | assertive | False |
| `error-429` | http_status=429, code=UAD_RATE_LIMITED | error | assertive | False |
| `error-500` | http_status=500, code=UAD_INTERNAL | error | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- `resolve_boundary_state` enforces `SLOW_THRESHOLD_MS = 1500`, sets `aria_busy = True` only for `loading` and `slow`, maps `loading`/`slow`/`ready`/`empty` to polite `status-region` and `denied`/`error` to assertive `alert-region`, and rejects mismatched HTTP status / canonical error code pairs (`ambiguous_error_mapping`).
- `DashboardJourneySession.switch_tenant` purges `_private_cache`, clears `selected_key` and `active_view`, resets the E15-03 inventory cursor, bumps `tenant_epoch` and `request_seq`, preserves `_shared_cache`, and re-authorizes the new tenant fail closed.
- `DashboardJourneySession.deliver_async_response` discards any response whose `response_epoch != tenant_epoch`, `response_seq < request_seq`, or `response_tenant_id != tenant_id`, recording the fenced reply in `discarded_stale_responses`.

## 4. Masked local fixture snapshots

- `mask_snapshot_payload` strips `raw_payload`, `raw_value`, `raw_excerpt`, `raw_blob`, `password`, `secret`, `token`, `api_key`, and credential keys (`raw_returned: false`), masks `serial_number`, `unit_serial`, `device_id`, `device_uuid`, `udid`, `enrollment_id`, `mac_address`, `ip_address`, `hostname`, `local_username`, `email`, `account_id`, `tenant_id`, `raw_ref_id`, and `requested_by` with `[MASKED]`, masks pagination cursors with `[CURSOR_MASKED]`, optionally masks volatile timestamps (`mask_timestamps=True`), and preserves opaque `dev_`/`prd_`/`rev_`/`rel_` handles.
- `assert_snapshot_masked` fails closed (`unmasked_restricted_field`, `unmasked_cursor_field`, `snapshot_private_leak_detected`) if any unmasked restricted key, credential, UUID, email, MAC address, or private `key=value` token remains in a snapshot.
- `compare_masked_snapshots` validates both snapshots and computes deterministic path-sorted structural diffs against `pinned_snapshots` in `fixtures.json`.

## 5. Preserved actual browser coverage limits

<!-- BEGIN COVERAGE TABLE -->
| capability | exercised | layer | preserved_limit |
|---|---|---|---|
| `route_and_plane_classification` | `True` | `offline_journey_harness` | Verified offline |
| `url_safety_and_query_validation` | `True` | `offline_journey_harness` | Verified offline |
| `shell_boundary_state_machine` | `True` | `offline_journey_harness` | Verified offline |
| `aria_landmarks_and_live_regions` | `True` | `offline_journey_harness` | Verified offline |
| `masked_local_fixture_snapshots` | `True` | `offline_journey_harness` | Verified offline |
| `tenant_switch_isolation_and_epoch_fencing` | `True` | `offline_journey_harness` | Verified offline |
| `passive_only_and_zero_compute_dispatch` | `True` | `offline_journey_harness` | Verified offline |
| `live_dom_rendering` | `False` | `live_browser_runtime` | No live browser DOM engine runs in the stdlib-only offline Python harness. |
| `css_computed_layout_and_breakpoints` | `False` | `live_browser_runtime` | CSS layout and 320px/640px/1024px responsive geometry require a browser engine. |
| `visual_pixel_contrast_and_focus_ring` | `False` | `live_browser_runtime` | Rendered pixel contrast and focus-ring visibility cannot be measured offline. |
| `real_pointer_and_focus_events` | `False` | `live_browser_runtime` | Real DOM focus movement and pointer hit-testing require a live browser. |
| `real_screen_reader_audio` | `False` | `assistive_device_runtime` | NVDA/JAWS/VoiceOver/Orca verification requires manual device execution (E15-19). |
| `live_http_network_and_cookies` | `False` | `live_browser_runtime` | Controlled offline fixture backend intercepts all requests with zero sockets or cookies. |
<!-- END COVERAGE TABLE -->

Calling `evaluate_browser_coverage(claim_live_browser=True)` or attempting to mark any unexercised live-browser capability as exercised raises `JourneySecurityError("browser_coverage_limit_misrepresented", ...)`.

## 6. Synthetic fixture cases and negative controls

<!-- BEGIN CASE TABLE -->
| case_id | kind | focus | expected |
|---|---|---|---|
| `full-six-domain-journey` | journey | inventory, catalog (hw+sw), history, consent, export, and browser coverage limits | all 6 domains exercised offline with masked snapshots and zero workload dispatch |
| `pending-slow-empty-error-journey` | journey | loading, slow (>=1500ms), empty, 429/503 retryable errors, 404, and 401 denial | aria_busy, polite vs assertive live-region politeness, and focus targets verified |
| `tenant-switch-and-stale-async-journey` | journey | tenant switch purges private cache & selection, keeps shared catalog, fences stale epoch | zero cross-tenant bleed across A->B->C switch and stale async response discarded |
| `access-denial-journey` | journey | revoked membership and missing scopes deny fail-closed with assertive ARIA alert | zero leaked items on inventory, history, consent, and export denials |
| `shared-catalog-rejects-tenant-context` | negative_control | passing tenant_id to shared catalog fails closed | tenant_context_on_shared_catalog |
| `shared-catalog-rejects-unit-record` | negative_control | unit-specific serial_number in shared catalog fails closed | unit_record_in_shared_catalog |
| `consent-rejects-bundled-compute` | negative_control | bundling passive_discovery and compute_participation fails closed | bundled_consent_forbidden |
| `export-rejects-collector-principal` | negative_control | collector_service requesting interactive export fails closed | collector_principal_forbidden |
| `snapshot-rejects-unmasked-restricted-field` | negative_control | unmasked serial_number in snapshot fails closed | unmasked_restricted_field |
| `snapshot-rejects-raw-payload-leak` | negative_control | raw_payload key in snapshot fails closed | snapshot_private_leak_detected |
| `coverage-rejects-live-browser-claim` | negative_control | claiming live_browser_verified=True in offline harness fails closed | browser_coverage_limit_misrepresented |
| `boundary-rejects-ambiguous-error-code` | negative_control | mismatched HTTP status and canonical error code fails closed | ambiguous_error_mapping |
<!-- END CASE TABLE -->

## 7. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/testing/journeys/
```

## 8. Deferred

- No live browser DOM, CSS pixel geometry, pointer hit-testing, or assistive-device audio executes in this stdlib-only offline Python contract; those limits are explicitly preserved in `BrowserCoverageReport`.
- Native children [#1181](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1181) and [#1182](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1182) own the planned `tests/fixtures/uad/e15/testing/journeys/` and `tests/contracts/uad/e15/testing/journeys/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 9. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-03 device inventory: `docs/architecture/contracts/e15-03-devices-inventory.md`
- E15-05 hardware browse: `docs/architecture/contracts/e15-05-hardware-browse.md`
- E15-07 software browse: `docs/architecture/contracts/e15-07-software-browse.md`
- E15-10 hardware history: `docs/architecture/contracts/e15-10-history-hardware.md`
- E15-16 bounded export: `docs/architecture/contracts/e15-16-export-download.md`
- E15-18 consent interface: `docs/architecture/contracts/e15-18-consent-interface.md`
- E15-19 accessibility verification: `docs/architecture/contracts/e15-19-a11y-verification.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
