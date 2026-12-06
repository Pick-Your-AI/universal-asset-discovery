# BOINC Error Handling (`UAD-E04-WP15-T01`)

- **Issue:** [#376](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/376)
- **Implementation:** `collectors/boinc/error-handling/boinc_errors.py`
- **Test suite:** `collectors/boinc/error-handling/test_boinc_errors.py`
- **Fixture:** `tests/fixtures/planning/e04/errors.json` (synthetic only, zero credentials)
- **Depends on:** [RPC integration](rpc.md) (#368)
- **Grounding:** [ADR 0002](../../adrs/0002-passive-source-contract.md), research brief W16 (`/tmp/uad-research-w16-boinc-fah-protocols.md`)

## 1. Purpose

Normalize every BOINC adapter failure — absent client, auth rejected, unsupported opcode, parse failure, and transient timeout — into a deterministic taxonomy with fail-closed dispositions. Transient failures retry under a bounded backoff contract; permanent failures never retry. Error envelopes preserve source provenance while redacting raw XML payloads and credentials.

## 2. Error/state matrix

<!-- BEGIN taxonomy -->
| Disposition | Category | Retryable |
| --- | --- | --- |
| daemon_offline | client_absent | yes |
| timeout | transport_timeout | yes |
| permission_denied | auth_rejected | no |
| forbidden_runtime_action | unsupported_opcode | no |
| unsupported_transport | policy_violation | no |
| malformed_frame | parse_failure | no |
| reply_too_large | parse_failure | no |
| unsupported_version | unsupported_version | no |
| (unknown) | unknown | no |
<!-- END taxonomy -->

## 3. Bounded retry contract

<!-- BEGIN retry-policy -->
| Policy | Value |
| --- | --- |
| base delay | `1.0` seconds |
| max attempts | `3` |
| max delay | `30.0` seconds |
| backoff | `min(base * 2^(attempt-1), max_delay)` |
<!-- END retry-policy -->

- Only `client_absent` and `transport_timeout` retry. Every permanent category has `max_attempts = 1`.
- Retries re-issue only the same allowlisted read RPC. A retry plan naming a mutating RPC (`run_benchmarks`, `project_attach`, ...) or an unknown RPC is refused.
- **No action on daemon state:** `launch`, `install`, `configure`, and `quit` never appear in any retry plan or op log.

## 4. Redaction and provenance

- Every error envelope carries `source_id`, `source_record_id`, `collector_version`, `observed_at`, `disposition`, `category`, and `quality_state`.
- The raw payload is replaced with the `[REDACTED]` sentinel; no XML fragment, nonce, password, or hash crosses the telemetry boundary.
- `quality_state` is `partial` for transient (retryable) failures and `error` for permanent ones — unverified fields stay explicit.

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/boinc/error-handling/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
