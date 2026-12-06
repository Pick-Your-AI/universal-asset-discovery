# Device enrollment (UAD-E07-WP04-T01, #498)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on the organization and tenant model (#496) and the user identity model (#495: approving actors are tenant principals). Device ids follow canonical device identity (#243). Credential rotation and revocation after enrollment are covered by #1157 (`docs/security/authentication.md`).

- [`device_enrollment.py`](device_enrollment.py): reference model of the enrollment exchange.
- [`test_device_enrollment.py`](test_device_enrollment.py): tests with a fake clock and a fake issuer, including negative controls.

## Exchange

1. **Approval** by a tenant `owner` or `admin`: allowed collector types and versions, the collection categories shown to the device (consent preview), and an expiry 1 to 900 seconds away.
2. **Marker** issued for the approval: returned once; the server stores only `sha256:` of it. No record, log or error contains the marker value.
3. **Redemption** by the device for a claimed tenant, with collector type and version and the categories it accepts. It is denied for:

| Internal reason | Cause |
|---|---|
| `unknown_marker` | marker never issued |
| `wrong_tenant` | marker belongs to another tenant |
| `approval_revoked` | the admin revoked the approval |
| `marker_expired` | now is at or after the expiry |
| `marker_replayed` | marker already used (single use) |
| `collector_not_allowed` | collector type or version not in the approval |
| `consent_preview_mismatch` | accepted categories differ from the preview |

Every denial looks the same from outside: `enrollment_denied`. The reason is written only to the internal audit log.

4. **Enrollment record:** `enrollment_id`, `tenant_id`, new `device_id`, `approval_id`, `actor` (approving principal), `enrolled_at`, `collector`, `collection_categories`, `re_enrollment_of`, `status`, `status_history`.

## Lifecycle and lineage

- `enrolled` ↔ `suspended`; `revoked` is terminal. Each change is appended to `status_history` and the audit log with actor and time.
- Re-enrollment needs a new approval and marker, and the earlier enrollment must be revoked. It gets a new device id and `re_enrollment_of` points to the earlier record, which never changes. `lineage()` walks the chain.
- Another tenant's approval or enrollment is reported as unknown.

## Secrets

No keys, certificates (`.pem`) or `.gitleaksignore` entries are added. Fixture markers are fake values from a fake issuer.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/device-enrollment/
python3 -B schemas/user-data/device-enrollment/device_enrollment.py tests/fixtures/uad/tenant-device/device-enrollment.json
```

Synthetic and in memory. No database, no network transport, no real tokens. These tests do not show policy or legal compliance.
