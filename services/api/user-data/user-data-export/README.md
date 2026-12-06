# Scoped user_data export (#520 / UAD-E07-WP15-T01)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on scoped user_data access (#519, `services/api/user-data/user-data-access/`), whose membership check, visibility function and field projection decide what may be exported.

- [`user_data_export.py`](user_data_export.py): export service.
- [`test_user_data_export.py`](test_user_data_export.py): tests, including negative controls.

## Flow

1. `request_export(claim, purpose, job_id)`: authorizes through #519 (active membership, current claim version, purpose allowed for the role) and records a pending job.
2. `generate(tenant, job_id)`: **re-checks access at generation time** with the #519 service on the server's clock. A membership revoked or changed since the request fails the job (`failed_access_revoked`) with no data; a device whose association was revoked since the request is left out.
3. A completed job returns the same export on retry.

## What is exported

| Section | Content |
|---|---|
| `devices` | visible devices with exactly the #519 projection for (role, purpose) |
| `observations` | observations of visible devices with `observation_id`, `device_uuid`, `subject`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `raw_sha256`, `normalized_value`; never the raw payload |

Members get device-level observations and their own, never another principal's records on a shared device. Keys that look like credentials (`password`, `secret`, `token`, `api_key`, `credential`, `private_key`) are never exported, at any depth.

## Omissions and warnings

Every left-out item is listed in the manifest with a reason and count: `devices_not_visible_to_requester`, `other_principal_records`, `credential_fields`, `raw_payload_digest_only`, `truncated_at_bound`. More than `max_records` (default 500) records adds an explicit `truncated` warning.

## Manifest

One per export: `contract_version`, `export_id`, `tenant_id`, `requested_by`, `purpose`, `role`, `requested_at`, `generated_at`, `device_fields`, `observation_fields`, `counts`, `omissions`, `warnings`, `audit_correlation_id` (matches the audit event), `body_sha256` (SHA-256 of the canonical body) and `manifest_sha256`. `verify_export` recomputes the hashes and counts.

## Cross-tenant

A claim for a tenant the account is not an active member of is refused by #519; a job in another tenant gives the same `not_found` as a missing one.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/user-data/user-data-export/
python3 -B services/api/user-data/user-data-export/user_data_export.py
```

Synthetic and in memory. No database, no file delivery. Fixture tests verify contract mechanics only and claim no policy or legal compliance.
