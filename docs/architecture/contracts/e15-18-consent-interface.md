# E15-18 - Dashboard Consent Interface Contract

Status: Accepted initial contract for `UAD-E15-WP18-T01` ([#1151](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1151))

Parent: `UAD-E15-WP18` ([#1135](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1135)) - native children: fixtures [#1175](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1175), contract verification [#1176](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1176). Builds on E15-01 (shell), E07 consent management (`services/api/user-data/consent-management/`), E13-01/E13-03 (private plane and deny-by-default authorization), E14-14 (retention policy and legal hold precedence), and ADR 0002 (separate discovery from compute participation).

## 1. Purpose and scope

This contract defines the tenant-scoped consent interface at `/privacy/consents` on the private user/device plane (`user_data`), presenting grant scope, source lineage, and revocation consequences in plain language while strictly separating passive inventory discovery from BOINC / Folding@home compute workload opt-in.

Implementation: `apps/dashboard/consent/interface/e15_wp18_show_grant_scope_source_and_revoke_consequences.py`. Fixture: `apps/dashboard/consent/interface/fixtures.json`. Tests: `apps/dashboard/consent/interface/test_e15_wp18_show_grant_scope_source_and_revoke_consequences.py`.

Core safety invariant: viewing the consent interface, filtering grants, granting passive discovery, refusing/denying either consent purpose, revoking an existing grant, or encountering stale/expired consent **never** emits a BOINC, Folding@home, or compute workload dispatch request (`workload_dispatch.emitted_count == 0`).

## 2. Three collections, private plane, and fail-closed authorization

- **Collection ownership**: Consent records, device scopes, and revocation histories belong strictly in `user_data`. `hardware_catalog` and `software_catalog` never receive user, tenant, device, or consent records (`catalog_writes_allowed: false`).
- **Route and plane**: `/privacy/consents` operates exclusively on `private_user_device` (`user_data`). Tenant context is bound to the authenticated session, never passed in URLs.
- **Scopes**: Viewing requires active tenant membership matching the session tenant and `consent:read`. Recording a grant, refusal, or revocation additionally requires `consent:write`.
- **Fail-closed denials**: `membership_revoked`, `membership_expired`, `membership_missing`, `tenant_mismatch`, and `missing_scope` deny before rendering any grant items, clearing both purpose lanes (`items: []`) and emitting an assertive ARIA alert. Cross-tenant records raise `cross_tenant_record` fail-closed.
- **Tenant switching (`swap_tenant`)**: Purges cached consent records and re-authorizes the new tenant fail-closed.
- **URL-safe query state**: Only non-private view parameters (`purpose`, `status`, `scope_level`, `sort`, `order`) are allowed. Any private key (`tenant_id`, `device_id`, `grant_id`, `serial`, `email`, `token`, `cursor`, etc.), UUID/MAC/opaque handle in query values, path traversal, or fragment is rejected fail-closed.

## 3. Separation of passive discovery and BOINC/Folding workload opt-in

<!-- BEGIN PURPOSE TABLE -->
| purpose | categories | authorizes work | separate workload opt-in | revoke summary |
|---|---|---|---|---|
| `passive_discovery` | `hardware`, `software` | no | yes | Stops new passive inventory collection immediately and starts consent-revocation expiry after tenant grace while keeping audit history. |
| `compute_participation` | `compute` | yes | yes | Ends BOINC and Folding@home compute workload authorization immediately at the revocation instant without altering passive discovery grants. |
<!-- END PURPOSE TABLE -->

- **Separate UI sections**: `passive-discovery-section` (`Passive inventory discovery`) and `compute-workload-section` (`BOINC and Folding@home workload opt-in`) are rendered independently with `opt_in_default_checked: false`.
- **No bundling**: Attempting to grant both `passive_discovery` and `compute_participation` in one bundled request raises `bundled_consent_forbidden`.
- **Explicit compute opt-in**: Granting `compute_participation` requires `explicit_compute_opt_in=True` and `confirmed=True`, and still emits zero workload dispatch requests from the consent UI.
- **Workload dispatch gate (`evaluate_workload_dispatch_gate`)**: A passive discovery grant never authorizes BOINC or Folding@home work (`no_inventory_grant_authorizes_work_execution`). Denied, revoked (`now >= withdrawn_at`), expired (`now >= expires_at`), and stale consents all fail closed.

## 4. Plain-language scope, source lineage, and revoke consequences

- **Grant scope (`scope`)**: States in plain language whether the grant applies organization-wide (`tenant`) or to one opaque device (`device` with `dev_<32hex>` `selection_key` and sanitized `device_label`), which categories in `user_data` are covered, policy notice version, effective/expiry bounds, and what is explicitly excluded.
- **Grant source (`source`)**: Displays sanitized origin channel (`dashboard_ui`, `enrollment_flow`, `policy_migration`, `tenant_admin_console`), actor role/label, `source_id`, `source_record_id`, `collector_version`, `schema_version`, `verification_state`, and `confidence_tier` in a plain-language sentence. Restricted fields (`raw_payload`, `raw_value`, `raw_excerpt`, `serial_number`, `device_id`, `email`, `token`, etc.) are stripped into `withheld_fields` with `raw_returned: false`. Unverified or unknown lineage remains explicitly marked (`unverified_source_lineage`, `unknown_confidence`) and is never upgraded to `verified`.
- **Revoke consequences (`revoke_consequences`)**: Displays concrete plain-language effects before confirmation: immediate cessation of new collection or compute authorization (`effective_immediately: true`), consent-revocation expiry behavior (including tenant `grace_period_hours` and active `legal_hold_active` preservation per E14-14), retention of the historical grant/revocation record (`history_retained: true`), and `triggers_workload_dispatch: false`. Two-step confirmation (`confirmed=True`) is mandatory.

## 5. Lifecycle states and stale consent handling

- **`active`**: Explicitly granted, `recorded_decision == "granted"`, `effective_at <= now`, `withdrawn_at` absent or in the future, `expires_at` absent or in the future, and `policy_version == current_policy_version`.
- **`denied`**: Explicitly refused; inactive and emits zero workload requests.
- **`revoked`**: Withdrawn at `withdrawn_at`; `now >= withdrawn_at` fails closed immediately while retaining the historical record.
- **`expired`**: `now >= expires_at`; fails closed until renewed.
- **`stale`**: Recorded under an older policy notice (`policy_version != current_policy_version`) or not yet effective (`now < effective_at`); surfaces `stale_consent_banner` and fails closed (`reconsent_required: true`) until re-consented.

## 6. Boundary states and WCAG 2.2 AA semantics

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, grant_count=2 | ready | polite | False |
| `empty` | http_status=200, grant_count=0 | empty | polite | False |
| `denied-403` | membership=revoked / missing consent:read | denied | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
| `error-400` | http_status=400, code=UAD_REQ_INVALID_FORMAT | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- Non-color-only badges: every consent status badge includes a distinct text label and ASCII/icon symbol (`[+]`, `[x]`, `[-]`, `[!]`, `[~]`), never color alone.
- Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`), live regions (`status-region` polite, `alert-region` assertive), keyboard controls (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px minimum target size, 640/1024 px breakpoints, and heading hierarchy (`h1` + 5 `h2` sections) follow E15-01.

## 7. Synthetic fixture cases

<!-- BEGIN CASE TABLE -->
| case | kind | expected highlights |
|---|---|---|
| `view-separates-discovery-and-compute` | no-dispatch | separates passive_discovery from compute_participation and emits zero workload requests on view |
| `synthetic-grant-passive-discovery-only` | grant | grants passive_discovery in user_data, never authorizes BOINC/Folding, emits zero workload requests |
| `synthetic-grant-explicit-compute-opt-in` | grant | grants separate compute_participation opt-in with plain-language scope/source and zero auto-dispatch |
| `synthetic-deny-compute-no-dispatch` | deny | records explicit refusal of compute opt-in and emits zero workload dispatch requests |
| `synthetic-revoke-passive-with-consequences` | revoke | shows plain-language revoke consequences, retains historical grant record, emits zero workload requests |
| `synthetic-revoke-compute-immediate-boundary` | revoke | revocation wins at exact withdrawn_at boundary and blocks workload eligibility gate |
| `synthetic-stale-revised-policy-fails-closed` | stale | revised policy notice notice-2025-12 vs notice-2026-01 marks stale and fails closed until re-consent |
| `unverified-source-withholds-raw-fields` | source | strips raw_payload and serial_number, keeps unverified source explicit, surfaces legal hold note |
| `expired-grant-fails-closed` | expired | expired grant renders expired non-color-only badge and fails closed |
<!-- END CASE TABLE -->

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/consent/interface/
```

## 9. Deferred

- No browser, DOM, or CSS rendering; contrast is measured on real components later.
- No live API calls or live BOINC/Folding@home client dispatch: the controller operates on synthetic payloads and an offline `WorkloadDispatchSink`.
- Native children [#1175](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1175) and [#1176](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1176) own the planned `tests/fixtures/uad/e15/consent/interface/` and `tests/contracts/uad/e15/consent/interface/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E07 consent management: `services/api/user-data/consent-management/consent_management.py`
- E13-01 / E13-03 API and auth boundaries: `docs/architecture/contracts/e13-01-architecture-contracts.md`, `docs/architecture/contracts/e13-03-auth-policy.md`
- E14-14 retention policy: `docs/architecture/contracts/e14-14-retention-policy.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
