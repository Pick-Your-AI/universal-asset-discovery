# Offline Operation (`UAD-E03-WP10-T01`)

- **Issue:** [#310](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/310)
- **Implementation:** `packages/uad_offline_operation/`
- **Pointer directory:** `packages/agent-runtime/offline-operation/README.md` (zero `.py`, per preflight check 7)
- **Fixture:** `tests/fixtures/planning/e03/offline-operation.json` (synthetic only, zero secrets)
- **Depends on:** [local observation buffering](buffer.md) (#308)

## 1. Purpose

Ordinary passive collection continues while offline; envelopes are buffered locally with their order and dedup identity, and stale metadata is shown explicitly. When connectivity returns, the OLDEST eligible envelopes replay first with per-envelope consent, compatibility, revocation, and dedup checks. Network refusal and interrupted reconnects stop in place — order, dedup, and revocation are preserved.

## 2. Flows

<!-- BEGIN flows -->
| Flow | Behavior |
| --- | --- |
| collect (offline) | buffered locally; latest known metadata attached and marked `stale: true` |
| retry | bounded exponential backoff (base 2 s, max 4 attempts, cap 60 s) |
| stop | explicit stop: no further uploads this session; envelopes keep their order |
| reconnect | `connectivity_changed(true)` then `replay_oldest()` — oldest first (FIFO) |
| consent recheck | per envelope at replay; revoked consent drops the envelope |
| compatibility recheck | per envelope; incompatible collector version stops the replay in place |
| revocation | revoked device envelopes are dropped, never uploaded |
| dedup | server-held keys are skipped; never uploaded twice |
<!-- END flows -->

## 3. Ordering guarantees

<!-- BEGIN order -->
- Replay walks the local queue strictly oldest-first.
- A network refusal or upload rejection stops the replay at that envelope; every later envelope stays queued in its original order.
- Resuming after an interruption continues with the OLDEST remaining envelope; dedup prevents re-uploading anything the server already holds.
<!-- END order -->

## 4. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_offline_operation/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
