# Defensive Security Acceptance Tests (`UAD-E16-WP21-T01`)

- **Issue:** [#1223](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1223)
- **Fixture:** `tests/fixtures/security/security-tests.json` (synthetic only)
- **Test suite:** `docs/security/test_security_acceptance.py`
- **Boundary:** deterministic, non-adversarial verification. No exploits, no live probes, no destructive payloads; identities are inert mock principals and every record is fabricated.

## 1. Purpose

This suite verifies, against the merged contracts in the repository, that the required defensive controls hold: fail-closed authorization, tenant isolation, consent (passive vs compute opt-in), deletion/retention, transport security, and secret redaction. Each control has named **positive**, **negative**, and **uncertainty** cases, and every case names the artifact it traces to (`artifacts` in the fixture), satisfying the acceptance criterion "all required controls have named positive, negative and uncertainty cases with traceable artifacts".

## 2. Controls and case inventory

| Control | Positive case | Negative cases | Uncertainty case | Traced artifacts |
| --- | --- | --- | --- | --- |
| `authz_permissions` | member reads own object; admin deletes tenant object; enrolled collector writes own device | member cannot delete; collector cannot cross device; unknown action denied | object store failure fails closed (`UAD_DEPENDENCY_UNAVAILABLE`) | `services/api/auth/policy/policy_engine.py`, `docs/architecture/contracts/e13-03-auth-policy.md` |
| `tenant_isolation` | own-tenant object access allowed | member and admin cross-tenant object → 404 | missing and foreign objects render byte-identical 404 documents (no existence leak) | same as above |
| `consent` | active passive inventory grant allowed; explicit compute opt-in allowed | expired compute grant falls back to `no_inventory_grant_authorizes_work_execution`; withdrawal at the exact boundary denies; foreign-tenant grants never appear in evidence | revised policy notice requires re-consent | `services/api/user-data/consent-management/consent_management.py`, `docs/planning/tenant-device/consent-management.md` |
| `deletion_retention` | withdrawal retains the historical grant with `withdrawn_at` | no hard-delete path exists on the registry | tombstone stays visible after withdrawal | `services/api/user-data/consent-management/consent_management.py` |
| `transport` | TLS 1.3 profile with pin and allowlist validates | TLS 1.2 downgrade, `verify_peer=false`, http scheme, and empty allowlist all rejected as `insecure_configuration` | missing trust anchor rejected (fail closed) | `packages/uad_transport/transport.py`, `docs/planning/e03/transport.md` |
| `secret_redaction` | security/auth fixture trees carry no forbidden key names | error problem documents render with empty `details` (no audit reason leak) | no `.pem`/`.key`/`.gitleaksignore` anywhere in the tree | `tests/fixtures/security/`, `services/api/auth/identity/errors.py` |

## 3. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/security/test_security_acceptance.py
# -> 11 passed
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
# -> Verified 1508 planned issues, 417 work packages and 2 independent synthetic observations
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```

## 4. Scope decisions

- The redaction scan covers the security fixture family (`tests/fixtures/security/**`) and the auth fixture files (`services/api/auth/**/fixtures.json`). The broader `services/api` tree is excluded because the E13-01 contracts fixtures legitimately use opaque-cursor keys such as `token`.
- Controls not yet merged on the branch at delivery (e.g. the E13-20 tenant isolation package) are not imported; tenant isolation is verified through the merged E13-03 policy engine instead, and the fixture's `artifacts` list records exactly what each case traces to.
- Transport verification is profile-validation-only (no sockets, no handshakes): consistent with "do not run exploits or live probes".
