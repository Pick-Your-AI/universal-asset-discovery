# Consent management contract

Status: Active architectural baseline (`UAD-E07-WP13-T01` / `#518`, `#550`). Depends on `UAD-E07-WP02-T01` (#496) for the underlying DDL, authorization, and retention boundaries.

## 1. Scope and invariants

This contract defines versioned, purpose-specific consent grants for the platform, implemented as a fail-closed state machine in `services/api/user-data/consent-management/consent_management.py` (stdlib-only Python 3.12, no database binding). Invariants:

1. **Versioned, purpose-specific grants.** Every grant records `schema_version`, `purpose`, an `actor`, `effective_at`/`withdrawn_at` timestamps, and device/tenant/category scope.
2. **Policy authorization is not workload opt-in.** A passive-discovery (inventory) grant authorizes read-only collection only. Work execution requires a separate, explicit `compute_participation` opt-in grant. No inventory grant ever authorizes work execution.
3. **Fail closed.** Missing, expired, or withdrawn consent denies the relevant collection; unknown purposes and undeclared category/purpose combinations are denied; a request at exactly `withdrawn_at` is denied (withdrawal wins the boundary race).
4. **Tenant scoping, no cross-tenant leak.** Evaluation considers only grants whose `tenant_id` equals the request's `tenant_id`. Foreign grants are never candidates and never appear in evidence.
5. **Historical records retained.** Withdrawal records `withdrawn_at` on the retained grant; nothing is deleted, so audit history survives revocation.
6. **Synthetic data only.** Fixtures use synthetic UUIDs. This contract claims no policy or legal compliance; fixture tests verify contract mechanics only.

## 2. Input contract

### Grant record

| Field | Type | Meaning |
| --- | --- | --- |
| `grant_id` | UUID (synthetic) | Stable grant identifier |
| `schema_version` | string | Contract version (`1.0.0`) |
| `tenant_id` | UUID (synthetic) | Owning tenant; hard scoping boundary |
| `actor` | string | Subject or organization reference |
| `purpose` | `passive_discovery` \| `compute_participation` | What the grant authorizes |
| `category` | `hardware` \| `software` \| `compute` | Data/work category |
| `policy_version` | string | Notice version the grant records |
| `effective_at` | ISO 8601 (UTC) | Inclusive start of validity |
| `device_id` | UUID \| null | Device scope; null = tenant-wide |
| `expires_at` | ISO 8601 \| null | Exclusive end of validity |
| `withdrawn_at` | ISO 8601 \| null | Exclusive withdrawal instant; record retained |

### Evaluation request

| Field | Type | Meaning |
| --- | --- | --- |
| `tenant_id` | UUID | Tenant the collection runs under |
| `purpose` | string | Purpose of the requested action |
| `category` | string | Category of the requested action |
| `policy_version` | string | Notice version the request references |
| `at` | ISO 8601 (UTC) | Evaluation instant |
| `device_id` | UUID \| null | Target device |

## 3. Output contract

Every evaluation returns exactly:

```text
decision:  "allowed" | "denied"
reason:    disposition code (Section 5)
evidence:  {
    tenant_id, purpose, category, policy_version,
    matching_grant_ids: [ids consulted for this tenant only],
    history_retained: bool            # grant records are never deleted
}
```

For `history_retention` cases the output is `{case_id, retained, withdrawn_at}`.

## 4. Purpose rules

| Purpose | Categories | Authorizes work execution | Requires explicit opt-in |
| --- | --- | --- | --- |
| `passive_discovery` | `hardware`, `software` | No | No (policy authorization is sufficient) |
| `compute_participation` | `compute` | Yes | Yes |

`passive_discovery` with category `compute` is an undeclared combination and fails closed (`category_not_authorized_for_purpose`).

## 5. Disposition codes

| Code | Meaning |
| --- | --- |
| `consent_active` | Allowed: active, notice-matching, device-scoped passive grant |
| `explicit_opt_in_active` | Allowed: active explicit compute opt-in grant |
| `missing_consent` | Denied: no grant of the requested purpose/category in the tenant |
| `expired_consent` | Denied: only matching grant(s) expired at `at` |
| `withdrawn_consent` | Denied: only matching grant(s) withdrawn at or before `at` |
| `scope_mismatch` | Denied: tenant has grants of the purpose/category but none covers the device |
| `category_not_authorized_for_purpose` | Denied: category not declared for the purpose |
| `no_inventory_grant_authorizes_work_execution` | Denied: compute requested with only inventory grants |
| `revised_notice_requires_reconsent` | Denied: request references a newer notice than the grant records |
| `unknown_purpose` | Denied: purpose is not declared |
| `consent_not_yet_effective` | Denied: grant effective after `at` |

Denial priority when several dispositions apply: revised notice > withdrawn > expired > not yet effective.

## 6. Case evidence (`tests/fixtures/uad/tenant-device/consent-management.json`)

All timestamps UTC; default evaluation instant `2026-02-10T12:00:00Z`.

| Case | Request summary | Expected decision | Disposition |
| --- | --- | --- | --- |
| `case_active_grant_allows_scoped_collection` | tenant A, passive hardware, device D1 | allowed | `consent_active` |
| `case_missing_consent_denied` | tenant D (no grants), passive hardware | denied | `missing_consent` |
| `case_expired_consent_denied` | tenant A, passive hardware, device D3 (grant expired 2026-01-15) | denied | `expired_consent` |
| `case_withdrawn_consent_denied` | tenant A, passive software | denied | `withdrawn_consent` |
| `case_withdrawal_boundary_race_fails_closed` | same, `at` = withdrawal instant `2026-02-01T00:00:00Z` | denied | `withdrawn_consent` |
| `case_device_scope_mismatch_denied` | tenant A, passive hardware, device D5 (no grant) | denied | `scope_mismatch` |
| `case_compute_category_denied_for_passive_purpose` | tenant A, passive purpose, compute category | denied | `category_not_authorized_for_purpose` |
| `case_inventory_grant_does_not_authorize_work_execution` | tenant A, compute, device D2 (inventory grant only) | denied | `no_inventory_grant_authorizes_work_execution` |
| `case_compute_opt_in_allows_work_execution` | tenant A, compute, device D1 (explicit opt-in grant) | allowed | `explicit_opt_in_active` |
| `case_revised_notice_denied_until_reconsent` | tenant A, passive hardware, device D2, notice `2026-01` vs recorded `2025-12` | denied | `revised_notice_requires_reconsent` |
| `case_unknown_purpose_denied` | tenant A, purpose `remote_benchmark` | denied | `unknown_purpose` |
| `case_cross_tenant_scope_never_matches` | tenant A, passive software (tenant B holds an active software grant) | denied | `withdrawn_consent`; evidence must not contain `g-tenant2-software` |
| `case_withdrawal_retains_historical_grant_record` | history lookup of `g-withdrawn-software-t1` | retained | `withdrawn_at = 2026-02-01T00:00:00Z`, record present |

## 7. State machine and fail-closed ordering

`ConsentRegistry.evaluate(request)` applies checks in this order, denying on the first failure:

1. Purpose must be declared (`unknown_purpose`).
2. Category must be declared for the purpose (`category_not_authorized_for_purpose`).
3. Tenant scoping: only grants of the request's tenant are candidates (cross-tenant isolation).
4. Work-execution guard for `compute_participation`: an active, notice-matching compute opt-in grant is required; an active inventory grant covering the device yields `no_inventory_grant_authorizes_work_execution`; otherwise `missing_consent`.
5. Passive discovery: purpose/category candidates required (`missing_consent`), a device-scoped candidate required (`scope_mismatch`), an active notice-matching candidate required (else Section 5 priority).

Temporal validity is half-open: `effective_at <= at < withdrawn_at` and `at < expires_at`. Equality at `effective_at` allows; equality at `withdrawn_at` denies.

## 8. Coordination and boundary ownership

- DDL, authorization, and retention boundaries are owned by the PostgreSQL/API work stream (`UAD-E07-WP02-T01`, #496). This contract is the behavior spec those owners implement; it does not create tables or roles.
- Retention semantics follow `docs/privacy/data-lifecycle.md`: withdrawal evidence is retained, payloads are not duplicated, and restored datasets reconcile deletions before exposure.
- Fixture tests exercise contract mechanics with synthetic data and claim no policy or legal compliance.

## 9. Verification

```text
pytest -q                          # 11 passed (fixture cases + unit checks)
python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
