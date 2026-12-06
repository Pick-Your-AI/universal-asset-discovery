# User identity model (UAD-E07-WP01-T01, #495)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Sources: [three collections](../../../docs/architecture/three-collections.md), [user data](../../../docs/data-model/user-data.md). Related: organization and tenant model (#496), API principals (#913).

- [`user_identity_model.py`](user_identity_model.py): reference model of tenant-scoped principals, provider bindings and profile claims.
- [`test_user_identity_model.py`](test_user_identity_model.py): tests, including negative controls.

## Three separate things

| Concept | Key | Mutable | Used to find a principal |
|---|---|---|---|
| Principal | opaque UUID issued by the platform, scoped to one tenant | never; never reused | — |
| Provider binding | (tenant, `iss`, `sub`) | added by sign-in or explicit admin link | yes, the only lookup |
| Profile claims | versioned per principal (`email`, `display_name`) | yes, append-only versions | never |

- The same subject from two issuers, or the same issuer and subject in two tenants, are independent principals. Nothing links them automatically.
- The same email in two tenants, or twice in one tenant, never joins or finds a principal.
- A sign-in without `iss` or `sub` is refused (`MissingClaims`); no principal is created.
- An administrator may link another provider subject to a principal with actor and evidence; a subject already bound to another principal is refused (`BindingConflict`).

## Kinds and lifecycle

- `human` principals come from provider sign-in. `service` principals are created explicitly and bind only to the `uad-service` issuer. Human and service identities never share a binding.
- `active` ↔ `suspended`; `deactivated` is terminal. Suspended principals resolve with `access: false`. A sign-in for a deactivated principal is refused (`DeactivatedPrincipal`) instead of creating a new principal; its binding stays.

## Catalog boundary

Identity data stays in `user_data`. `catalog_leaks()` reports any `principal_id`, `user_id`, `subject`/`sub`, `issuer`/`iss`, `email` or `display_name` field in catalog records; the fixture runs it over the merged hardware and software catalog fixtures.

## Relation to the API principals (#913)

`services/api/auth/identity/resolver.py` builds `principal_id` as `user:{sub}`, which does not include the issuer or tenant. Under this model the API would map (tenant, `iss`, `sub`) to the opaque principal id. That change is not in this PR; it belongs with the API owners.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/user-identity-model/
python3 -B schemas/user-data/user-identity-model/user_identity_model.py tests/fixtures/uad/tenant-device/user-identity-model.json
```

Synthetic and in memory. No database. These tests do not show policy or legal compliance.
