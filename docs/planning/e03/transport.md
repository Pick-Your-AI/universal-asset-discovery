# Secure transport contract

Status: Active architectural baseline (`UAD-E03-WP11-T01` / `#312`).

## 1. Scope and invariants

This contract defines the only transport path a UAD collector may use to reach ingestion and management endpoints. Implementation: `packages/uad_transport/` (stdlib-only Python 3.12, contract version `1.0.0`); synthetic trust fixtures under `tests/fixtures/security/transport/`.

Invariants:

1. **Trusted TLS only.** TLS 1.3 minimum, peer verification and hostname checking mandatory. There is no verification override and no caller-supplied verification callback in the API surface; the only callback-free trust mechanism is leaf pinning.
2. **Pinning or credential binding.** The client pins the peer leaf certificate (SHA-256 over DER) against a pinned anchor; mTLS additionally binds the collector credential (client certificate) which the server verifies before serving traffic.
3. **Restrictive destinations and scoped APIs.** Requests go only to `(host, port)` pairs in an explicit allowlist; anything else fails closed before a socket is created. The scoped API supports only `GET` and `POST`.
4. **Bounded payloads.** Request and response bodies are capped at `max_payload_bytes` (default 256 KiB); oversized traffic fails closed.
5. **Bounded retry/backoff.** Only transport-level connection failures retry, with exponential backoff capped at `max_backoff_s`; verification failures, downgrades, and policy rejections never retry.
6. **Fail-closed classification.** Every rejection carries a classified error code and never falls back to an insecure transport.

## 2. Supported transport profile

| Field | Supported value | Non-conforming value -> |
| --- | --- | --- |
| `min_tls_version` | `TLSv1.3` only | `insecure_configuration` |
| `verify_peer` | `true` only | `insecure_configuration` |
| `check_hostname` | `true` only | `insecure_configuration` |
| `scheme` | `https` only | `insecure_configuration` |
| `trust_anchor_pem` | path to pinned peer certificate or chain | empty -> `insecure_configuration` |
| `pinned_leaf_sha256` | 64-hex SHA-256 of peer leaf DER (optional, recommended) | malformed -> `insecure_configuration`; digest mismatch -> `untrusted_certificate` |
| `client_cert_pem` / `client_key_pem` | both together (mTLS binding) | one without the other -> `insecure_configuration` |
| `allowed_destinations` | non-empty allowlist of `(host, port)` | empty or invalid port -> `insecure_configuration`; off-list destination -> `destination_not_allowed` |
| `connect_timeout_s` | positive | non-positive -> `insecure_configuration` |
| `max_payload_bytes` | positive (default 262144) | non-positive -> `insecure_configuration`; exceeded -> `payload_too_large` |
| `max_retries` / `base_backoff_s` / `max_backoff_s` | non-negative, bounded | negative -> `insecure_configuration`; exhaustion -> `retry_exhausted` |

## 3. Error classification

| Code | Condition | Retryable |
| --- | --- | --- |
| `insecure_configuration` | Profile violates a mandatory transport invariant | No |
| `destination_not_allowed` | Destination not in the allowlist | No |
| `untrusted_certificate` | Chain not trusted by the anchor, or leaf pin mismatch | No |
| `hostname_mismatch` | Peer cert hostname does not match the connect target | No |
| `expired_certificate` | Peer cert expired | No |
| `payload_too_large` | Request or response exceeds the bound | No |
| `connection_failed` | TCP/TLS transport failure (refused, reset, alert) | Yes |
| `retry_exhausted` | All attempts consumed on retryable failures | No |

Retries use exponential backoff `min(base_backoff_s * 2**attempt, max_backoff_s)` and never downgrade TLS, verification, or hostname checking.

## 4. Trust fixtures (ephemeral)

No certificate or private-key material is committed. `tests/fixtures/security/transport/` holds policy and case metadata only (`fixtures.json`). The tests generate all trust material inside pytest's `tmp_path` (session scope) with the openssl CLI, standard on macOS and Ubuntu runners:

| Generated fixture | Case |
| --- | --- |
| Valid server cert `collector.synthetic.uad.invalid` | Valid trusted test cert passes (`case_valid_trusted_cert_pass`) |
| Server cert `wrong-host.synthetic.uad.invalid` | Wrong hostname fails closed (`case_wrong_hostname_fails_closed`) |
| Server cert issued with past dates | Expired fixture fails closed without downgrade (`case_expired_fixture_fails_closed_no_downgrade`) |
| mTLS client credential | Client credential binding (`case_mtls_client_binding_required`, `test_mtls_client_credential_binding_succeeds`) |

## 5. Case evidence

`packages/uad_transport/test_secure_transport.py` runs 14 checks, including live local TLS handshakes against ephemeral certificates generated in pytest tmp_path (no key material in git):

1. Valid trusted cert passes.
2. Wrong hostname fails closed (`hostname_mismatch`).
3. Expired cert fails closed without downgrade (`expired_certificate`).
4. Leaf pin mismatch rejected (`untrusted_certificate`).
5. Insecure profiles rejected at construction (10 mutations: verify off, hostname check off, TLS 1.2/1.0, http scheme, empty anchor, empty allowlist, bad pin, zero payload bound, zero timeout).
6. Off-allowlist destination rejected before any connection.
7. Oversized request rejected; oversized response bounded mid-read.
8. Retry exhaustion fails closed after `max_retries + 1` attempts with two backoffs.
9. Transient failures retried and recovered without downgrade.
10. mTLS: server requiring a client cert rejects a credential-less client; a bound client succeeds.

## 6. Verification

```text
pytest -q packages/uad_transport/          # 14 passed
python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
