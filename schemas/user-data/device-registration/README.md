# Device registration (UAD-E07-WP05-T01, #499)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on device enrollment (#498) and device UUID generation (#500). Unlocks the E13 device API work (#965).

- [`device_registration.py`](device_registration.py): registration service (uses the #500 issuer).
- [`test_device_registration.py`](test_device_registration.py): tests, including negative controls and an end-to-end run with the real #498 enrollment service and #500 issuer.

## Binding

A registration in `user_data` binds one redeemed enrollment and one device UUID for one tenant:

- The enrollment step obtains its device UUID from the #500 issuer for request (tenant, `enrollment_id`). Registration **verifies that provenance** and never issues a UUID itself. A UUID the issuer did not issue for this tenant and enrollment is refused (`device_uuid_not_issued_for_enrollment`), so a forged or foreign UUID never binds.
- Only enrollments in state `enrolled` register; the collector type and version must match the enrollment.
- Registering the same enrollment again returns the original registration and UUID (idempotent).
- Collector claims keep only `collector_type`, `collector_version` and `collector_instance_id`. Host names, serials, MACs, owners and other claims are dropped; only their names are listed in `ignored_claims`. Nothing goes to the shared catalogs.

Registration record: `registration_id`, `tenant_id`, `enrollment_id`, `device_uuid`, `collector`, `ignored_claims`, `collection_categories`, `approved_by`, `status`, `created_at`, `replaces_registration`, `re_registration_of`, `history`.

## Re-enrollment versus a new physical device

An enrollment that says it replaces a registration (`replaces_registration`) carries no UUID and stays `pending_decision` (no authentication) until an admin decides with evidence:

| Decision | Result |
|---|---|
| `same_device_reinstall` | registered with a new UUID that `replaces` the old one (#500); `re_registration_of` points to the old registration, which becomes `retired` |
| `new_device` | registered with a new, unrelated UUID; the old registration stays as it was |

A host name never decides this, and a reinstalled collector cannot take over another device's registration.

## Lifecycle and authentication

- `registered` ↔ `suspended`; `revoked` (for example a compromised credential) and `retired` are terminal. Every change is appended to `history`.
- `authenticate(tenant, device_uuid, collector_instance_id)` succeeds only for a `registered` registration matching all three. Revoked, suspended, pending, other-tenant and forged cases all fail closed with the same answer. Denial reasons go to the internal audit log only.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/device-registration/
python3 -B schemas/user-data/device-registration/device_registration.py
```

Synthetic and in memory. No database. These tests do not show policy or legal compliance.
