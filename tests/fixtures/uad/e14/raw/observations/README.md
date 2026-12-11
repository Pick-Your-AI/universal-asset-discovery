# E14-12 Synthetic Raw Observation Storage Fixtures (`UAD-E14-WP12-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E14-WP12-T01-ST01](../../../../../../prompts/work-items/UAD-E14-WP12-T01-ST01.md) (#1063),
enforcing the contract in `docs/architecture/contracts/e14-12-raw-observations.md`
against `database/raw_observations/raw_observations.py`,
`database/raw_observations/raw_observations.sql`, and
`database/raw_observations/raw_observations_rollback.sql`.

## Files

- `cases.json`: Synthetic positive cases and expected outcomes covering:
  - **Byte-roundtrip (`byte_roundtrip`)**: exact byte preservation across non-canonical
    whitespace, key ordering, non-ASCII UTF-8 characters, canonical dual-source records
    (`boinc` and `fah`), non-UTC timezone preservation in bindings, exact `max_payload_bytes`
    boundary payloads, idempotent repeat submissions, object-store backend adapter
    contract, and redaction lifecycle with lineage retention and hooks.
- `negative-controls.json`: Synthetic negative controls covering:
  - **Digest & AAD tamper (`digest_tamper`)**: mutated `payload_sha256`, ciphertext
    bit-flip, mutated `nonce`, mutated `observed_at` / `collector_version` /
    `source_record_id` in AAD, mutated `payload_size`, and truncated ciphertext
    (`IntegrityError`, empty `read_log`).
  - **Revoked read (`revoked_read`)**: revoked `ReadGrant` (`AccessDenied`), revoked
    cipher `key_id` on read and on seal (`KeyRevoked`), cross-tenant `ReadGrant`
    (`AccessDenied`), and read after redaction (`Redacted`).
  - **Oversized envelope (`oversized_envelope`)**: oversized non-JSON bytes rejected
    before parsing (`PayloadTooLarge`), default `MAX_PAYLOAD_BYTES + 1` rejection
    (`PayloadTooLarge`), and empty 0-byte payload rejection (`IntakeRejected`).
  - **Intake & binding validation (`intake_rejection`)**: unknown source without
    allowlist, disallowed top-level JSON key (never stripped), non-object JSON, wrong
    `content_type`, conflicting content for an existing `(tenant_id, source_id,
    source_record_id)`, naive timestamps, invalid UUID / empty version, and empty
    redaction reason.
  - **SQL DDL & rollback mutations (`ddl_mutation`)**: mutated forward/rollback SQL
    violating RLS, append-only triggers, `MAX_PAYLOAD_BYTES` bound parity, no-plaintext
    column constraint, and role rollback symmetry.

All tenant IDs, device IDs, source IDs, keys, nonces, payloads, and SQL examples are
strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
