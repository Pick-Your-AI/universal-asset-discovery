# User accounts (UAD-E07-WP03-T01, #497)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on the user identity model (#495, whose `IdentityDirectory` provides principals) and the organization and tenant model (#496).

- [`user_accounts.py`](user_accounts.py): account service.
- [`test_user_accounts.py`](test_user_accounts.py): tests, including negative controls.

## No credentials

Sign-in is federated. Passwords and tokens are never accepted or stored: any field named `password`, `token`, `access_token`, `refresh_token`, `id_token`, `secret` or `api_key` makes an invitation or activation fail.

## States

`invited` → `active` ↔ `suspended`; `deactivated` is terminal (a revoked invitation also deactivates its account). Every change records actor, reason and time; a change without a reason is refused. Only tenant owners and admins invite, link, suspend or deactivate.

## Invitations and activation

- An invitation keeps only a SHA-256 of the normalized (trimmed, lower-case) address; the address itself is not stored. A second **pending** invitation for the same address in the tenant is refused.
- Activation: the invitee signs in through an identity provider; #495 finds or creates the principal for (tenant, `iss`, `sub`). The provider must assert `email_verified: true` for the invited address. Missing or false verification refuses activation and links nothing.
- An invitation is used once and expires; an identity that already has an account cannot take a second one.

## Federated linkage

- An account lists its federated links: principal, issuer, when and by whom.
- A sign-in through a new issuer is a different principal (#495) and finds no account, even with the same verified email.
- Only an explicit admin link with reason and evidence adds it; an identity linked to another account cannot be linked again.
- Email and display name never find, link or merge accounts.

## Authorization

`authorize(tenant, principal, action)` allows `query` and `enroll` only for an `active` account linked to that principal in that tenant. Suspended, invited, deactivated, unlinked and other-tenant cases are denied.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/user-accounts/
python3 -B schemas/user-data/user-accounts/user_accounts.py
```

Synthetic and in memory. No database. These tests do not show policy or legal compliance.
