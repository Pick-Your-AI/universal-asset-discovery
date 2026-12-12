# E14-12 raw observations contract

- Work item: `UAD-E14-WP12-T01` ([#1025](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1025)), parent `UAD-E14-WP12` ([#1012](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1012)), depends on `UAD-E14-WP02-T01` ([#1015](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1015))
- Contract version: `1.0.0`
- Implementation: [`database/raw_observations/`](../../../database/raw_observations/); deployed form: [`database/migrations/consolidated/0005_expand_raw_and_retention.sql`](../../../database/migrations/consolidated/0005_expand_raw_and_retention.sql)
- Related: [ADR 0001](../../adrs/0001-separate-collections.md), [ADR 0003](../../adrs/0003-open-decisions.md), [source provenance](../../data-model/source-provenance.md), [security](../security.md)

**Path mapping:** the work item names `db/raw/observations/`. This repository keeps all PostgreSQL work under `database/` ([database/README.md](../../../database/README.md)) and has no `db/` tree, so `db/raw/observations/` maps to `database/raw_observations/`. The work item also names `tests/contracts/uad/e14/raw/observations/`. This repository keeps contract suites flat, with unique file names, under `tests/contracts/`, so that path maps to `tests/contracts/test_e14_wp12_st01_raw_observation_storage.py`, `tests/contracts/test_e14_wp12_st02_raw_observation_storage_contract.py` and the tests in `database/raw_observations/test_raw_observations.py`.

## 1. Scope

This contract covers raw observation envelopes in `user_data`. Each envelope is written once, as the exact bytes a collector submitted, with its source binding, a SHA-256 digest and authenticated encryption.

Normalization, catalog matching and the retention schedule are separate issues. This contract exposes the hooks they use (sections 5 and 7).

The catalogs never receive raw payloads (ADR 0001).

## 2. Preserved source binding

Every envelope keeps these fields unchanged after sealing, in `user_data.raw_observations`:

| Field | Rule |
|---|---|
| `tenant_id`, `device_id`, `source_id` | UUIDs; tenant scope for RLS |
| `source_record_id` | 1 to 256 characters; unique per tenant and source |
| `observed_at`, `ingested_at` | timezone-aware, stored separately |
| `collector_version`, `schema_version` | required, non-empty |
| `content_type` | `application/json` |
| `payload_size` | exact plaintext byte count |
| `payload_sha256` | lowercase hex SHA-256 of the exact plaintext bytes |
| `cipher_suite`, `key_id`, `nonce` | what is needed to decrypt |
| `storage_backend`, `ciphertext` or `object_uri` | where the ciphertext is |
| `sealed_at`, `redacted_at`, `redaction_reason` | lifecycle |

A repeated source record is idempotent: the same binding and digest return the existing envelope. Different content for the same `(tenant_id, source_id, source_record_id)` is rejected, not overwritten. Two sources that describe the same fact keep separate envelopes ([source provenance](../../data-model/source-provenance.md)).

## 3. Write order

`RawObservationStore.append(binding, payload)` applies these steps in order. A failure at any step stores nothing.

1. **Size bound.** `len(payload) <= max_payload_bytes`. This is checked before parsing, so an oversized body is never parsed.
2. **Binding validation.** UUID format, length of `source_record_id`, aware timestamps, and versions present.
3. **Intake allowlist.** The source must have an allowlist. The payload must be a JSON object, and all of its top-level keys must be in the allowlist. Keys are rejected, never stripped, so the stored bytes are always what the collector sent.
4. **Digest sealing.** SHA-256 of the exact payload bytes. This happens after the allowlist, so nothing outside the allowlist is ever sealed.
5. **Encryption.** `cipher.seal(key_id, payload, associated_data)`. The associated data binds the envelope ID, the full source binding, the content type, the size and the digest.
6. **Storage.** `blobs.put(envelope_id, ciphertext)` returns a locator, then the metadata is stored.

## 4. Authenticated cipher interface

```text
seal(key_id, plaintext, aad) -> (nonce, ciphertext_with_tag)
open(key_id, nonce, ciphertext_with_tag, aad) -> plaintext   # IntegrityError on a bad tag, KeyRevoked on a revoked key
suite: str                                                   # stored as cipher_suite
```

`InsecureTestCipher` is a test double. It builds encrypt-then-MAC from standard library primitives: a SHA-256 counter keystream and an HMAC-SHA256 tag. It exists only because the Python standard library has no AEAD, and it has had no cryptographic review. **It must not protect real data.**

Production must provide a reviewed AEAD, for example AES-256-GCM, behind the same interface, with keys from a key management service. Choosing that library or service is a dependency of this contract (section 9). The database never sees plaintext or keys.

## 5. Restricted reads

`read(envelope_id, grant)` returns the plaintext only when all of these checks pass:

1. The grant is not revoked.
2. The grant's tenant is the envelope's tenant.
3. The envelope is not redacted.
4. The key is not revoked.
5. The authentication tag verifies over the stored associated data.
6. The decrypted size and SHA-256 match the stored values.

If the digest, size, binding or ciphertext was changed, read raises `IntegrityError`. Each successful read appends `(envelope_id, grant_id, purpose, time)` to a read log, without the payload.

In PostgreSQL:

- `uad_raw_reader` has `SELECT` only.
- Forced RLS limits rows to the session setting `uad.tenant_id`. With no tenant set, no rows are visible.
- Revoking `SELECT` from the role stops reads at once.

## 6. Bounded payload size

`MAX_PAYLOAD_BYTES = 1048576` (1 MiB) is a provisional bound, not a measured one. It is enforced in two places:

- the store, before parsing;
- the CHECK `payload_size BETWEEN 1 AND 1048576`, and a limit of 1048576 + 4096 bytes on `ciphertext` to leave room for the tag.

Change the bound in both places together. The static test asserts that they match.

## 7. Append-only storage, redaction and retention hooks

- **Append-only.** Triggers on `user_data.raw_observations` refuse every DELETE and TRUNCATE, and every UPDATE except redaction. This applies to superusers as well. No role is granted UPDATE or DELETE.
- **Redaction** is the only change after sealing:
  - The SECURITY DEFINER function `user_data.redact_raw_observation(envelope_id, reason)` requires a reason, matches only envelopes of the session tenant, and clears `ciphertext` or `object_uri` while it sets `redacted_at` and `redaction_reason`.
  - The trigger verifies that no other column changes.
  - Metadata and digest stay as lineage. `uad_raw_redactor` may only execute this function.
  - In Python, `RawObservationStore.redact(envelope_id, reason)` does the same, deletes the blob, and calls every function in `redaction_hooks` with the redacted envelope and the reason. Retention and subject-deletion workers use these hooks to cascade to derived copies (normalized projections, search, exports).

## 8. Storage interface and object-store offload

```text
put(envelope_id, ciphertext) -> locator
get(locator) -> ciphertext
delete(locator)
backend: "postgres_inline" | "object_store"
```

`InlineBlobStore` maps to the `ciphertext` column. An object-store backend stores the same ciphertext (already encrypted and authenticated) and records `object_uri`. The CHECK `raw_observations_storage` permits exactly one location, or none after redaction.

ADR 0003 keeps the choice between PostgreSQL and object storage open. This interface lets either be chosen without changing the envelope or the read checks.

## 9. Open items and dependencies

- A production AEAD library and key management service (section 4). Until then, no real payload may be stored.
- Grant issuance and its authorization model; this contract only checks grants.
- The retention schedule (separate issue) consumes the redaction hook.
- Done: the unnumbered SQL in `database/raw_observations/raw_observations.sql` is numbered as consolidated migration `0005_expand_raw_and_retention.sql`. 0005 adds one change: a foreign key from `(device_id, tenant_id)` to `user_data.devices`, so an envelope can only name a device of its own tenant. `test_consolidated_0005_matches_standalone_sql` fails if the two copies drift in any other way. Keep the standalone file and 0005 in step.
- The 1 MiB bound needs measurement against real collector payloads.

## 10. Acceptance traceability

Tests are in `database/raw_observations/test_raw_observations.py`.

| Requirement | Section | Tests |
|---|---|---|
| Preserve original source, time and version in the tenant schema | 2 | `test_source_time_and_version_are_preserved`, `test_repeated_source_record_is_idempotent_and_conflicts_are_rejected`, `test_live_postgres`, `test_live_postgres_consolidated_migrations` (device of another tenant refused, SQLSTATE 23503) |
| Encrypted restricted reads | 4, 5 | `test_byte_roundtrip`, `test_revoked_grant_cannot_read`, `test_revoked_key_cannot_read_or_seal`, `test_grant_of_another_tenant_cannot_read`, `test_live_postgres`, `test_live_postgres_consolidated_migrations` (RLS, REVOKE) |
| Redaction and retention hooks are explicit | 7 | `test_redaction_drops_ciphertext_keeps_lineage_and_calls_hooks`, `test_live_postgres`, `test_live_postgres_consolidated_migrations` (redaction function) |
| Intake allowlist before digest sealing | 3 | `test_intake_allowlist_rejects_unknown_source_and_extra_keys` |
| Byte-roundtrip | 3, 4 | `test_byte_roundtrip`, `test_live_postgres`, `test_live_postgres_consolidated_migrations` (decrypt after a round trip through PostgreSQL) |
| Digest tamper | 5, 7 | `test_digest_tamper_is_detected`, `test_live_postgres`, `test_live_postgres_consolidated_migrations` (append-only trigger; changed ciphertext read back fails the tag) |
| Revoked read | 5 | `test_revoked_grant_cannot_read`, `test_live_postgres`, `test_live_postgres_consolidated_migrations` (SQLSTATE 42501 after REVOKE) |
| Oversized envelope | 6 | `test_oversized_envelope_is_rejected_before_parsing`, `test_live_postgres`, `test_live_postgres_consolidated_migrations` (SQLSTATE 23514) |
| No payload columns, no UPDATE/DELETE grants, matching bound | 6, 7 | `test_sql_static_contract`, `test_consolidated_0005_matches_standalone_sql` |
