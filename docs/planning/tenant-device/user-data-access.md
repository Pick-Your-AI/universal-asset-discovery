# User data access contract

Status: versioned contract `1.0.0` for `UAD-E07-WP14-T01` (#519) and its fixture subtask `UAD-E07-WP14-T01-ST01` (#551).

Depends on:
- `UAD-E07-WP02-T01` (#496, [organization and tenant model](organization-and-tenant-model.md)): the tenant is the data boundary;
- `UAD-E07-WP07-T01` (#512, [user-device association](user-device-association.md)): member scoping.

Implementation: `services/api/user-data/user-data-access/user_data_access.py` (stdlib-only Python 3.12, no database binding). Fixture: `tests/fixtures/uad/tenant-device/user-data-access.json` (synthetic).

DDL, row-level security and retention wiring are coordinated with the PostgreSQL/API owners. The fixture tests verify contract mechanics only and claim no policy or legal compliance.

## 1. Rules

All rules fail closed.

1. **Membership is read at every request.**
   - The claim's tenant, role and `membership_version` must equal the account's current, active membership in that tenant.
   - A claim issued before a membership change carries a lower version and is refused as unauthenticated (`stale_claim`): the caller must re-authenticate.
   - A claim naming another role than the membership is refused the same way (`claim_role_mismatch`).
   - A claim is never evaluated with its claimed role.
2. **No active membership.** An account removed from the tenant, or claiming a tenant it does not belong to, gets 403 `UAD_AUTH_FORBIDDEN` (`no_active_membership`). The refusal is the same for list and detail, and for existing and unknown IDs.
3. **One visibility function.** List and detail use the same one, evaluated at the **server's clock**; the caller never supplies a time, so a revoked association cannot be read by asking for an earlier one. Detail returns a record only if the same caller's list, at the same time and purpose, would contain it (tested for every device).
4. **No existence leak.** A record the caller cannot see gives the same 404 `UAD_RESOURCE_NOT_FOUND` envelope, empty `details`, apart from `request_id`, whether it:
   - belongs to another tenant (`cross_tenant_id`);
   - is in the tenant but not associated with a member (`not_associated`, including an association revoked at or before the request time);
   - does not exist (`unknown_id`).

   The reason goes only to the internal audit log.
5. **Least-privilege projection.** The caller sees the intersection of the field classes of their role and of the request's purpose. A purpose the role may not use, or an unknown purpose, is 403 `UAD_AUTH_FORBIDDEN`. `tenant_id` is never projected.
6. **The database view contract** (`view_sql`) is generated from the same tables:
   - one `security_barrier` view per role and purpose, with exactly the projected columns;
   - tenant rows are filtered by the table's forced RLS policy (#496);
   - member views also require an active association.

   App and database **column** projections therefore cannot drift (tested). The member view also needs a session setting `uad.account_id`, which #496 does not define; the PostgreSQL owners must provide it.

### Field classes

| Class | Fields |
|---|---|
| `core` | device_uuid, status, last_seen_at |
| `inventory` | os_name, cpu_model, gpu_model |
| `network` | hostname, ip_address |
| `personal` | local_username |
| `unit_identifier` | serial_number |

### Roles

| Role | Field classes | Devices |
|---|---|---|
| `owner` | core, inventory, network, personal, unit_identifier | all devices of the tenant |
| `admin` | core, inventory, network, unit_identifier | all devices of the tenant |
| `operator` | core, inventory, network | all devices of the tenant |
| `member` | core, inventory, personal | only devices with an active #512 association |

### Purposes

| Purpose | Field classes | Roles allowed |
|---|---|---|
| `inventory_view` | core, inventory | owner, admin, operator, member |
| `troubleshooting` | core, inventory, network | owner, admin, operator |
| `asset_audit` | core, inventory, unit_identifier | owner, admin |
| `account_support` | core, personal | owner, member |

## 2. Input contract

| Input | Shape |
|---|---|
| claim | `account_id`, `tenant_id`, `role`, `membership_version`, as issued at authentication |
| op | `list` or `detail` |
| purpose | one of the purposes above |
| device_uuid | detail only |

The evaluation time is not an input: it is the server's clock (`clock`), and association time bounds (#512) are evaluated at it.

The service also reads:
- the current memberships, `(tenant_id, account_id) -> role, version, active`;
- the device records, each with `tenant_id`;
- the #512 association ledger.

## 3. Output contract

| Result | Shape |
|---|---|
| 200 list | `{contract_version, purpose, fields, count, items}`; every item has exactly `fields` |
| 200 detail | `{contract_version, purpose, fields, item}` |
| refusal | E13-01 envelope `{schema_version, request_id, error: {code, category, http_status, message, retryable, details: {}}}`, codes `UAD_AUTH_UNAUTHENTICATED` (401), `UAD_AUTH_FORBIDDEN` (403), `UAD_RESOURCE_NOT_FOUND` (404) |

The internal audit entry records the operation, the account, the tenant and, for refusals, the code and reason. It never enters the response.

## 4. Cases

Devices: `dA1`, `dA2` and `dA3` in tenant A, `dB1` in tenant B. The member holds an active association on `dA1`, and one on `dA2` revoked at 2026-02-01. The server time is 2026-03-01 unless a case says otherwise. Expected results were written by hand from the role, purpose and field-class rules, independently of the code.

| Case | Op | Claim role | Purpose | Expected |
|---|---|---|---|---|
| `list_owner_inventory_view` | list | owner | inventory_view | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_owner_troubleshooting` | list | owner | troubleshooting | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, hostname, ip_address, last_seen_at, os_name, status |
| `list_owner_asset_audit` | list | owner | asset_audit | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, serial_number, status |
| `list_owner_account_support` | list | owner | account_support | 200; devices dA1, dA2, dA3; fields device_uuid, last_seen_at, local_username, status |
| `detail_owner_inventory_view_dA1` | detail | owner | inventory_view | 200; devices dA1; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_admin_inventory_view` | list | admin | inventory_view | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_admin_troubleshooting` | list | admin | troubleshooting | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, hostname, ip_address, last_seen_at, os_name, status |
| `list_admin_asset_audit` | list | admin | asset_audit | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, serial_number, status |
| `list_admin_account_support` | list | admin | account_support | 403 `UAD_AUTH_FORBIDDEN` (audit `purpose_not_permitted_for_role`) |
| `detail_admin_inventory_view_dA1` | detail | admin | inventory_view | 200; devices dA1; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_operator_inventory_view` | list | operator | inventory_view | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_operator_troubleshooting` | list | operator | troubleshooting | 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, hostname, ip_address, last_seen_at, os_name, status |
| `list_operator_asset_audit` | list | operator | asset_audit | 403 `UAD_AUTH_FORBIDDEN` (audit `purpose_not_permitted_for_role`) |
| `list_operator_account_support` | list | operator | account_support | 403 `UAD_AUTH_FORBIDDEN` (audit `purpose_not_permitted_for_role`) |
| `detail_operator_inventory_view_dA1` | detail | operator | inventory_view | 200; devices dA1; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_member_inventory_view` | list | member | inventory_view | 200; devices dA1; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_member_troubleshooting` | list | member | troubleshooting | 403 `UAD_AUTH_FORBIDDEN` (audit `purpose_not_permitted_for_role`) |
| `list_member_asset_audit` | list | member | asset_audit | 403 `UAD_AUTH_FORBIDDEN` (audit `purpose_not_permitted_for_role`) |
| `list_member_account_support` | list | member | account_support | 200; devices dA1; fields device_uuid, last_seen_at, local_username, status |
| `detail_member_inventory_view_dA1` | detail | member | inventory_view | 200; devices dA1; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `detail_member_troubleshooting_refused` | detail | member | troubleshooting | 403 `UAD_AUTH_FORBIDDEN` (audit `purpose_not_permitted_for_role`) |
| `detail_cross_tenant_id_is_not_found` | detail | owner | inventory_view | 404 `UAD_RESOURCE_NOT_FOUND` (audit `cross_tenant_id`) |
| `detail_unknown_id_is_not_found` | detail | owner | inventory_view | 404 `UAD_RESOURCE_NOT_FOUND` (audit `unknown_id`) |
| `detail_member_unassociated_device_is_not_found` | detail | member | inventory_view | 404 `UAD_RESOURCE_NOT_FOUND` (audit `not_associated`) |
| `detail_member_revoked_association_is_not_found` | detail | member | inventory_view | 404 `UAD_RESOURCE_NOT_FOUND` (audit `not_associated`) |
| `detail_member_at_exact_revocation_is_not_found` | detail | member | inventory_view | server time 2026-02-01T00:00:00Z; 404 `UAD_RESOURCE_NOT_FOUND` (audit `not_associated`) |
| `detail_member_before_revocation_is_visible` | detail | member | inventory_view | server time 2026-01-15T00:00:00Z; 200; devices dA2; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_member_before_revocation` | list | member | inventory_view | server time 2026-01-15T00:00:00Z; 200; devices dA1, dA2; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `list_other_tenant_owner_sees_only_own_tenant` | list | owner | asset_audit | 200; devices dB1; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, serial_number, status |
| `detail_other_tenant_owner_asks_tenant_a_id` | detail | owner | inventory_view | 404 `UAD_RESOURCE_NOT_FOUND` (audit `cross_tenant_id`) |
| `stale_claim_after_downgrade_list` | list | admin | asset_audit | membership changed; 401 `UAD_AUTH_UNAUTHENTICATED` (audit `stale_claim`) |
| `stale_claim_after_downgrade_detail` | detail | admin | inventory_view | membership changed; 401 `UAD_AUTH_UNAUTHENTICATED` (audit `stale_claim`) |
| `fresh_claim_after_downgrade_sees_member_scope` | list | member | inventory_view | membership changed; 200; devices none; fields cpu_model, device_uuid, gpu_model, last_seen_at, os_name, status |
| `fresh_claim_after_downgrade_detail_not_found` | detail | member | inventory_view | membership changed; 404 `UAD_RESOURCE_NOT_FOUND` (audit `not_associated`) |
| `fresh_claim_after_upgrade_sees_operator_scope` | list | operator | troubleshooting | membership changed; 200; devices dA1, dA2, dA3; fields cpu_model, device_uuid, gpu_model, hostname, ip_address, last_seen_at, os_name, status |
| `removed_member_list_forbidden` | list | operator | inventory_view | membership changed; 403 `UAD_AUTH_FORBIDDEN` (audit `no_active_membership`) |
| `removed_member_detail_existing_id_forbidden` | detail | operator | inventory_view | membership changed; 403 `UAD_AUTH_FORBIDDEN` (audit `no_active_membership`) |
| `removed_member_detail_unknown_id_forbidden` | detail | operator | inventory_view | membership changed; 403 `UAD_AUTH_FORBIDDEN` (audit `no_active_membership`) |
| `claim_role_above_membership_refused` | list | owner | account_support | 401 `UAD_AUTH_UNAUTHENTICATED` (audit `claim_role_mismatch`) |
| `claim_for_tenant_without_membership` | list | owner | inventory_view | 403 `UAD_AUTH_FORBIDDEN` (audit `no_active_membership`) |
| `claim_for_tenant_without_membership_detail` | detail | owner | inventory_view | 403 `UAD_AUTH_FORBIDDEN` (audit `no_active_membership`) |
| `unknown_purpose_refused` | list | owner | marketing | 403 `UAD_AUTH_FORBIDDEN` (audit `unknown_purpose`) |

## 5. Negative controls

Each mutation removes one rule from a copy of the module, and the test shows the named cases then fail:
- the tenant filter;
- the stale-claim check;
- the claim-role check;
- the active-membership check;
- member association scoping;
- the purpose side of the projection (seeing every field class of the role). The role side cannot be isolated by a case, because every allowed purpose's classes lie within the role's (`test_least_privilege_tables`);
- the purpose-role check;
- association revocation.

## 6. Verification

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/user-data/user-data-access/
```

## 7. Open items

- **Database binding.** The `user_data.devices` table, the association table and the views are contract text. Their DDL, grants and RLS belong to the PostgreSQL owners.
- **Claims.** Claim issuance and the membership version counter belong to the identity service (#913) and the membership service.
- **Pagination.** List pagination (E13-01 cursors) is not part of this contract.
