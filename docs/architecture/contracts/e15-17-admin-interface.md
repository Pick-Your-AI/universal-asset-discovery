# E15-17 - Dashboard Administrative Interface Contract

Status: Accepted initial contract for `UAD-E15-WP17-T01` ([#1150](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1150))

Parent: `UAD-E15-WP17` ([#1134](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1134)) - native children: fixtures [#1173](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1173), contract verification [#1174](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1174). Builds on E15-01 (`e15-01-architecture-shell.md`), E13-02 (`e13-02-auth-identity.md`), E13-03 (`e13-03-auth-policy.md`), E13-05 (`e13-05-organizations-membership.md`), E12-12 (`e12-12-queue-durable.md`), E12-14 (`e12-14-queue-dead-letter.md`), and E12-19 (`e12-19-observability-metrics.md`).

## 1. Purpose and scope

This contract defines the administrative dashboard surface that presents authorized organization management status and read-only, redacted queue diagnostics safely on the private user/device plane (`user_data`).

Implementation: `apps/dashboard/admin/interface/e15_wp17_surface_authorized_management_status_and_read_on_model.py`.
Fixture: `apps/dashboard/admin/interface/fixtures.json`.
Tests: `apps/dashboard/admin/interface/test_e15_wp17_surface_authorized_management_status_and_read_on.py`.

The interface is passive and read-only by default (`capabilities: {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "destructive_operations_allowed": false, "actions": []}`): loading or viewing status or diagnostics never triggers compute workloads, modifies shared catalogs (`hardware_catalog`, `software_catalog`), or executes mutations (ADR 0002, three-collections invariant).

## 2. Routes and plane isolation

<!-- BEGIN ROUTE TABLE -->
| route | plane | collection | required scope | read-only |
|---|---|---|---|---|
| `/admin` | private_user_device | `user_data` | `tenant:admin` | true |
| `/admin/status` | private_user_device | `user_data` | `tenant:admin` | true |
| `/admin/diagnostics` | private_user_device | `user_data` | `tenant:admin` | true |
| `/admin/workflows` | private_user_device | `user_data` | `tenant:admin` | true |
<!-- END ROUTE TABLE -->

- All admin routes live on `private_user_device` and stay strictly inside `user_data`.
- Active tenant context comes exclusively from the verified authenticated session (`current_tenant_id`), never from URL path segments or query parameters.
- URL query state accepts only safe view controls: `section`, `stage`, `source_namespace`, `status`, `sort`, `order`, and `page_size`. Private keys (`tenant_id`, `org_id`, `device_id`, `serial`, `session_id`, `token`, `email`, etc.) and private values (UUIDs, emails, MACs, long hex strings, opaque handles) fail closed (`AdminInterfaceSecurityError`).

## 3. Fail-closed authorization: org, role, and session matrix

Authorization runs fail-closed **before** any management status, diagnostic aggregates, queue items, or workflow metadata are fetched or rendered (`fetch_executed: false` on any denial):

1. **Session freshness**: an unauthenticated, revoked, or expired session (`status != "active"` or `now >= session.expires_at`) denies with `401 UAD_AUTH_UNAUTHENTICATED`.
2. **Principal separation**: `collector_service` principals are never permitted (`403 UAD_AUTH_FORBIDDEN`, `collector_principal_forbidden`).
3. **Tenant and organization binding**: `principal.tenant_id`, `session.tenant_id`, `organization.tenant_id`, and `membership.tenant_id` must all equal `current_tenant_id` (`403 UAD_AUTH_TENANT_MISMATCH`), `organization.status` must be `"active"`, and `membership.organization_id` must equal `organization.organization_id`.
4. **Authoritative org role and scope**: `membership.status` must be `"active"` (and `now < effective_to` if bounded), authoritative `membership.role` must be `owner` or `admin`, and `principal.scopes` must contain `tenant:admin`. Token claims never override demoted or non-admin membership records.

<!-- BEGIN ROLE TABLE -->
| permutation | access | HTTP | behavior |
|---|---|---|---|
| owner (active org, active session, tenant:admin) | authorized | 200 | Read-only management status, redacted diagnostics, reviewed workflows |
| admin (active org, active session, tenant:admin) | authorized | 200 | Read-only management status, redacted diagnostics, reviewed workflows |
| admin without tenant:admin scope | denied | 403 | UAD_AUTH_FORBIDDEN (missing_admin_scope); zero data fetched |
| member / viewer / operator / auditor / billing / guest | denied | 403 | UAD_AUTH_FORBIDDEN (nonadmin_role); zero data fetched |
| collector_service principal | denied | 403 | UAD_AUTH_FORBIDDEN (collector_principal_forbidden); zero data fetched |
| expired or revoked session | denied | 401 | UAD_AUTH_UNAUTHENTICATED (session_expired / session_revoked); zero data fetched |
| revoked / expired / missing membership | denied | 403 | UAD_AUTH_FORBIDDEN; zero data fetched |
| cross-tenant or cross-org request | denied | 403 | UAD_AUTH_TENANT_MISMATCH / organization_mismatch; zero data fetched |
<!-- END ROLE TABLE -->

## 4. Redacted read-only queue diagnostics and management status

- **Management status**: exposes only non-identifying aggregate counts (`active_admin_count`, `active_member_count`, `enrolled_device_count`), `passive_only: true`, `compute_opt_in_required: true`, `compute_dispatched: false`, `collection: "user_data"`, `source`, `refreshed_at` (UTC `Z`), `refresh_age_seconds`, `freshness` (`fresh` | `stale` | `unknown`), `coverage` (`complete` | `partial` | `unknown`), `count_is_lower_bound`, and explicit `unverified_fields`.
- **Redacted queue diagnostics**:
  - Aggregate queue counters (`ready_count`, `leased_count`, `backoff_count`, `dead_letter_count`, `quarantined_non_observation_count`, `oldest_age_seconds`, `max_attempts`, `series_overflow`, `tenant_fairness_active`) never return raw payloads (`raw_payload_returned: false`, `payload_redacted: true`).
  - Individual diagnostic items are checked against `current_tenant_id`; any missing or foreign-tenant item is dropped (`cross_tenant_items_dropped`) and never rendered.
  - Forbidden raw and identifying keys (`raw_payload`, `raw_value`, `raw_excerpt`, `serial_number`, `hardware_serial`, `udid`, `mac_address`, `email`, `ip_address`, `lease_token`, `payload_digest`, `device_id`, `tenant_id`, `source_record_id`, credentials) are stripped into `withheld_fields`.
  - Free-text diagnostic summaries are scrubbed (`scrub_diagnostic_text`) to replace UUIDs, emails, MAC addresses, IPv4/IPv6 addresses, opaque handles, 16+ hex digests, and credential assignments with `[REDACTED_*]` placeholders and bounded to 120 characters.
  - Source lineage (`source_id`, `collector_version`, `schema_version`, `raw_present`, `raw_ref_status`) and explicit uncertainty (`observed_at: null` -> `observed_at_status: "unknown"`, listed in `unverified_fields`) are preserved without fabrication.
  - Any tampered queue row with `queue_kind != "observation"` is flagged `quarantined_non_observation: true` (`non_observation_kind_quarantined`) fail-closed.

## 5. Out-of-scope destructive operations and reviewed workflows

Destructive operations (`delete_tenant`, `purge_user_data`, `wipe_device`, `drop_catalog_table`, `truncate_queue`, `bulk_delete_records`, `force_revoke_all_sessions`, `modify_catalog_directly`, `trigger_compute_workload`, `disable_audit_log`, or any workflow marked `destructive: true`) are unconditionally out of scope (`403 UAD_AUTH_FORBIDDEN`, `destructive_operation_out_of_scope`) even for `owner` or `admin`.

Only explicitly allowlisted, non-destructive, bounded workflows (`reviewed_dead_letter_requeue`, `reviewed_diagnostics_export_request`) with verified approval metadata (`review_status == "approved"`, `reviewer_id`, valid UTC `reviewed_at`, `ticket_ref`), explicit caller confirmation (`confirmation=True`), and an authorized active admin/owner session pass `evaluate_workflow_action`, emitting a redacted `audit_event` with zero private identifiers or raw payloads.

<!-- BEGIN WORKFLOW TABLE -->
| workflow class | allowed | outcome |
|---|---|---|
| destructive operation (e.g. `delete_tenant`, `purge_user_data`, `trigger_compute_workload`) | never | 403 UAD_AUTH_FORBIDDEN (`destructive_operation_out_of_scope`) |
| unreviewed or pending workflow | never | 403 UAD_AUTH_FORBIDDEN (`workflow_not_reviewed`) |
| reviewed non-destructive workflow by non-admin | never | 403 UAD_AUTH_FORBIDDEN (`nonadmin_role`) |
| reviewed workflow without confirmation | never | 400 UAD_REQ_INVALID_FORMAT (`confirmation_required`) |
| `reviewed_dead_letter_requeue` (approved, confirmed, admin/owner) | authorized | 200 (`reviewed_workflow_authorized`, redacted audit) |
| `reviewed_diagnostics_export_request` (approved, confirmed, admin/owner) | authorized | 200 (`reviewed_workflow_authorized`, redacted audit) |
<!-- END WORKFLOW TABLE -->

## 6. Boundary states and WCAG 2.2 AA semantics

<!-- BEGIN BOUNDARY TABLE -->
| state | input | shell_status | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading, elapsed_ms=400 | loading | polite | True |
| `slow` | loading, elapsed_ms=1500 | slow | polite | True |
| `ready` | authorized, ok | ready | polite | False |
| `empty` | authorized, empty | empty | polite | False |
| `partial` | authorized, stale/partial coverage | ready | polite | False |
| `denied-401` | expired/revoked/missing session | denied | assertive | False |
| `denied-403` | non-admin / revoked membership / tenant mismatch | denied | assertive | False |
| `error-503` | error, http_status=503 | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`, first focusable), heading hierarchy (`h1#admin-interface-heading` plus `h2` section headings), live regions (`status-region` polite, `alert-region` assertive), keyboard controls (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44x44 px minimum target size, 640/1024 px breakpoints, and non-color-only status labels follow `e15-01-architecture-shell.md`.

## 7. Synthetic fixture coverage

`apps/dashboard/admin/interface/fixtures.json` (`synthetic: true`) covers:
- `org_role_cases`: `owner-authorized`, `admin-authorized`, `admin-missing-admin-scope-denied`, `demoted-member-stale-admin-scope-denied`, `member-nonadmin-denied`, `viewer-nonadmin-denied`, `operator-nonadmin-denied`, `auditor-nonadmin-denied`, `billing-nonadmin-denied`, `guest-nonadmin-denied`, `collector-service-denied`, `revoked-membership-denied`, `expired-membership-status-denied`, `expired-membership-timestamp-denied`, `missing-membership-denied`, `inactive-org-suspended-denied`, `cross-org-membership-denied`, `cross-tenant-principal-denied`.
- `session_cases`: `expired-session-status-denied`, `expired-session-past-timestamp-denied`, `expired-session-exact-boundary-denied`, `revoked-session-denied`, `unauthenticated-session-denied`.
- `diagnostic_cases`: `redacted-queue-diagnostics-ready`, `quarantined-non-observation-item`, `stale-and-partial-management-status`, `empty-diagnostics`, `loading-boundary`, `slow-boundary`, `error-503-boundary`.
- `workflow_cases`: `destructive-delete-tenant-out-of-scope`, `destructive-trigger-compute-out-of-scope`, `unreviewed-workflow-denied`, `unknown-workflow-denied`, `reviewed-workflow-without-confirmation-denied`, `nonadmin-cannot-run-reviewed-workflow`, `expired-session-cannot-run-reviewed-workflow`, `approved-reviewed-requeue-authorized`, `approved-reviewed-export-authorized`.

## 8. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/admin/interface/
```

## 9. Deferred

- No browser, DOM, or CSS rendering; visual contrast is verified on real UI components later.
- No live HTTP or PostgreSQL execution; the contract runs offline against synthetic fixtures.
- Native children [#1173](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1173) and [#1174](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1174) own the planned `tests/fixtures/uad/e15/admin/interface/` and `tests/contracts/uad/e15/admin/interface/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 10. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E13-02 authentication: `docs/architecture/contracts/e13-02-auth-identity.md`
- E13-03 authorization policy: `docs/architecture/contracts/e13-03-auth-policy.md`
- E13-05 organization membership: `docs/architecture/contracts/e13-05-organizations-membership.md`
- E12-12 durable queue: `docs/architecture/contracts/e12-12-queue-durable.md`
- E12-14 dead-letter queue: `docs/architecture/contracts/e12-14-queue-dead-letter.md`
- E12-19 observability metrics: `docs/architecture/contracts/e12-19-observability-metrics.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
