# Folding@home Explicit Workload Opt-In (`UAD-E05-WP12-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/foldingathome/explicit-workload-opt-in/`](../../../collectors/foldingathome/explicit-workload-opt-in/).

## 1. Purpose

Specify the explicit, separately authenticated/consented opt-in boundary
required before any Folding@home compute/fold participation. Workload consent
is **separate** from ordinary passive-discovery consent and defaults to OFF.
This phase models the consent event lifecycle and produces the policy decision
for handoff — it performs **no control-plane call** and no execution.

## 2. Consent states

`WorkloadConsent` tracks one immutable `ConsentEvent` per transition:

| State | Meaning | Compute authorized |
| --- | --- | --- |
| `off` (default) | No opt-in exists | No |
| `pending` | Opt-in requested, awaiting owner confirmation | No |
| `active` | Owner-confirmed, not expired/revoked | Yes |
| `revoked` | Withdrawn | No |
| `expired` | Stale (past expiry) | No |

## 3. Consent event lifecycle

- `request(workload_id, owner, expires_at)` -> `pending` (visible opt-in).
- `confirm(workload_id, owner)` -> `active`; requires a `pending` request from
  the same owner (owner confirmation is explicit).
- `revoke(workload_id)` -> `revoked`; compute authorization stops immediately.
- `mark_expired(workload_id)` -> `expired`; stale consent stops authorization.
- `policy(workload_id)` -> `ALLOW_COMPUTE` only when the latest state is
  `active`, otherwise `DENY_COMPUTE`.

## 4. Separate from discovery consent

Passive discovery consent (reading host/GPU metadata, handled in
[#426](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/426))
never authorizes compute. A workload with no opt-in event stays `off` and
`DENY_COMPUTE` regardless of discovery activity.

## 5. Revocation and audit preservation

`revoke()` transitions to `revoked` while the full event history is preserved
in `audit_trail()` — discovery and consent history is never truncated on
withdrawal, so the discovery audit trail remains intact.

## 6. No control-plane call in this phase

The consent ledger's `control_plane_calls` counter stays `0`: this contract
only produces the policy decision (`ALLOW_COMPUTE` / `DENY_COMPUTE`) for a
future control plane to act on. No enrollment or compute execution occurs here.

## 7. Synthetic verification

The fixture [`tests/fixtures/planning/e05/workload-consent.json`](../../../tests/fixtures/planning/e05/workload-consent.json)
records the states and the five scenarios (missing, pending, active, stale,
withdrawn), verified by
[`collectors/foldingathome/explicit-workload-opt-in/test_fah_workload_opt_in.py`](../../../collectors/foldingathome/explicit-workload-opt-in/test_fah_workload_opt_in.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/explicit-workload-opt-in/
```

## 8. Dependencies

- **#426 (Folding@home discovery-only operation)** — the discovery-only gate
  this consent boundary complements; `fold`/compute is denied in discovery and
  only becomes available through this explicit opt-in path.
