# Folding@home Client Telemetry Specification (`UAD-E05-WP10-T01`)

- **Issue**: `#424` (`UAD-E05-WP10-T01`), Parent `#138` (`UAD-E05-WP10`)
- **Role**: `FOLDINGATHOME_COLLECTOR_ENGINEER`
- **Contract Directory**: [`collectors/foldingathome/client-telemetry/`](../../../collectors/foldingathome/client-telemetry/README.md)
- **Parser Module**: [`collectors/foldingathome/client-telemetry/fah_telemetry.py`](../../../collectors/foldingathome/client-telemetry/fah_telemetry.py)
- **Synthetic Fixture**: [`tests/fixtures/planning/e05/telemetry.json`](../../../tests/fixtures/planning/e05/telemetry.json)
- **Dependency**: F@h client discovery contract (#384) — the fail-closed snapshot validator is reused flat from the parent directory.

## Core Invariants

1. **Passive-Only**: the adapter parses an already-received Bastet v8.5 state snapshot and never sends a command frame, never opens a socket and never imports a websocket/HTTP client library. Command frames in the input are refused with `control_plane_frame`; unknown operations fail closed.
2. **Allowlisted Status Metadata From Authorized Endpoints Only**: only minimal safe fields are emitted — status disposition, connection/paused flags, cpu count, allowlisted unit-state counts, `observed_at`, and a minimized lineage digest. Raw work units, projects, cores and assignments never appear.
3. **Explicit Dispositions**: `healthy`, `paused`, `error`, `offline`, `permission_denied` and `unknown` are explicit states derived from the snapshot. A missing `connected` flag stays `unknown`; a disconnected client is `offline`; unit errors yield `error` with a count only, never error text.
4. **Timestamps Required**: every accepted record carries an ISO-8601 UTC `observed_at`; a missing or malformed timestamp refuses with `missing_timestamp`.
5. **Minimized Lineage Hash**: the record carries `lineage_digest = sha256(<canonical minimized record>)`; the raw payload is never retained. `verify_lineage` recomputes the digest and fails tampered records with `lineage_mismatch`.
6. **Zero PII / Passkey / Account Leakage**: donor/account identity, project data, credentials, tokens and network identity are forbidden keys at any depth. `find_forbidden_keys` reports them, the parser never emits their values, and the redaction entry point lists them without emitting anything.
7. **Bounded Aggregation**: unit aggregation caps at `MAX_UNIT_RECORDS` (2048); a larger snapshot refuses with `unbounded_telemetry` instead of silent truncation.

## Input Contract

`apply(operation)` accepts:

- `parse_telemetry`: `{snapshot, observed_at}` — full parse with disposition and redaction report.
- `redact_telemetry`: `{snapshot}` — redaction report only.
- `verify_lineage`: `{record}` — digest recomputation.

Refusals: `control_plane_frame`, `missing_timestamp`, `malformed_snapshot`, `unbounded_telemetry`, `invalid_record_shape`, `missing_lineage_digest`, `lineage_mismatch`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: {contract_version, source, client_family, collection: "user_data", status, connected, paused, cpus, units_total, units_running, units_ready, units_finished, units_error, units_paused, observed_at, lineage_digest}, redacted_keys: [...]}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [detail], [redacted_keys]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `TEL-001` | connected client, one running unit | `healthy`, counts, lineage digest, no redactions |
| `TEL-002` | disconnected client | `offline` with the timestamp kept |
| `TEL-003` | running + error unit | `error` disposition, `units_error: 1`, no error text |
| `TEL-004` | paused client | `paused` |
| `TEL-005` | connected flag absent | `unknown` (never guessed) |
| `TEL-006` | permission-denied state | `permission_denied`, no unit data |
| `TEL-007` | snapshot missing `info.version` | refused `malformed_snapshot` (fail closed) |
| `TEL-008` | command frame | refused `control_plane_frame` |
| `TEL-009` | missing timestamp | refused `missing_timestamp` |
| `TEL-010` | donor user/team/cpid in info | redacted; values never emitted |
| `TEL-011` | unit/project/core on a unit | redacted; safe counts still aggregate |
| `TEL-012` | passkey/token nested in config | redacted at depth |
| `TEL-013` | redact op with hostname/ip | reported, never emitted |
| `TEL-014` | finished unit | lineage digest present and verifiable |
| `TEL-015` | unknown operation | refused `unknown_operation` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Map observable health/status to minimal safe fields; retain minimized synthetic raw lineage hash | `fah_telemetry.py` allowlisted record; `TEL-001`..`TEL-006`, `TEL-014` | `test_fixture_cases_replay`, `test_lineage_digest_is_stable_and_tamper_evident` |
| The implementation passes the named fixture cases | `tests/fixtures/planning/e05/telemetry.json` (15 cases) | `test_fixture_cases_replay` |
| Testing requirement: redaction fixture blocks accidental donor IDs, project names and tokens | `TEL-010`..`TEL-013`; `test_redaction_never_emits_forbidden_values`, `test_forbidden_key_table_blocks_identity_project_and_credentials` | `pytest -q collectors/foldingathome/client-telemetry/` |
