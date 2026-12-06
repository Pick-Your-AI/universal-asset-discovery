# Folding@home Client Architecture Assessment (`UAD-E05-WP03-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/foldingathome/client.py`](../../../collectors/foldingathome/client.py).

## 1. Purpose

Design a **read-only discovery state machine** for the Folding@home v8.5
(Bastet) client. The adapter observes only a **pre-existing, authorized**
client, with version/packaging evidence, and reports an explicit `unsupported`
state when passive access cannot be proven. It never installs, starts, or
configures the service and never performs default-account enrollment.

This contract depends on the pinned upstream review in
[`docs/planning/e05/upstream.md`](upstream.md) (issue #380): Bastet
`7c4363ae7981ece320047e26200fc244442a91bf` and CBang
`8c9468c1ed451bfc6d55499879646ac34090a711`.

## 2. Read-only discovery state machine

`assess_client(evidence)` classifies observed evidence into one state. Every
state except `READY` performs **zero client side effects** (the decision's
`side_effects` tuple stays empty):

| State | Trigger | Passive behavior |
| --- | --- | --- |
| `missing` | `fah-client` not installed | Report absent; never install |
| `stopped` | Installed but daemon not running | Report stopped; never start |
| `unsupported` | Version unknown or not verified v8.5 Bastet (e.g. legacy v7) | Report unsupported; never probe unverified transports |
| `unavailable` | `ws://127.0.0.1:7396/api/websocket` unreachable | Report offline; never fall back to legacy TCP `36330` |
| `permission_denied` | WebSocket upgrade rejected by Origin/CORS | Fail closed; never edit `config.xml` |
| `ready` | Verified v8.5, reachable, Origin accepted | Receive initial snapshot, send zero commands, close |

## 3. Passive-only WebSocket boundary

- **Transport:** local WebSocket `ws://127.0.0.1:7396/api/websocket`.
- **State protocol:** the backend pushes a JSON snapshot on connect, then JSON
  path-patch diffs. The passive adapter receives the snapshot and closes; it
  sends **zero** `{"cmd": ...}` frames.
- **Deny-by-default command surface (`FORBIDDEN_COMMANDS`):** `state`, `config`,
  `link`, `dump`, `reset`, `viz`, `log`. The `state` sub-actions `fold`,
  `pause`, and `finish` are explicitly prohibited (compute start/stop).
- **Origin/CORS guard:** Bastet validates the WebSocket `Origin` header against
  `allowed-origin-exprs`. A 403 upgrade fails closed as `permission_denied`;
  the adapter must never modify `config.xml` to bypass the guard.

## 4. License boundary

Per [`docs/planning/e05/license.md`](license.md):

| Component | SPDX | UAD usage |
| --- | --- | --- |
| `fah-client-bastet` | `GPL-3.0-only` | `api_reference_only` — never linked or vendored |
| `cbang` | `LGPL-2.1-only` | `not_linked` — external build dependency of Bastet only |

`LICENSE_BOUNDARY` in `client.py` records `usage_mode: "api_reference_only"`
and `link_or_vendor: false`, so the adapter's original code remains MIT.

## 5. Fail-closed schema checks

`validate_state_snapshot()` rejects malformed snapshots before any field is
emitted: a snapshot must be a JSON object with a non-empty `info.version`
string. Missing/empty GPU or accelerator metadata stays `unknown` and is never
inferred (no fabricated CUDA/OpenCL/HIP support).

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e05/client.json`](../../../tests/fixtures/planning/e05/client.json)
records the boundary constants, license boundary, seven state-machine cases,
and five malformed snapshots. They are verified offline by
[`collectors/foldingathome/test_fah_client_architecture.py`](../../../collectors/foldingathome/test_fah_client_architecture.py):

```bash
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/
```

## 7. Dependencies

- **#380 (Folding@home upstream review)** — supplies the pinned Bastet/CBang
  revisions, the allowlisted read surface, and the denied command list this
  client state machine enforces.
