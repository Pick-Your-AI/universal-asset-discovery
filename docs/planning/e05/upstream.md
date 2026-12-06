# Folding@home Upstream Architecture Review (`UAD-E05-WP01-T01`)

- **Client family / version:** Folding@home v8.5 (`fah-client-bastet`, codenamed Bastet)
- **Pinned Bastet revision:** `7c4363ae7981ece320047e26200fc244442a91bf` ([pinned tree](https://github.com/FoldingAtHome/fah-client-bastet/tree/7c4363ae7981ece320047e26200fc244442a91bf))
- **Pinned CBang dependency:** `8c9468c1ed451bfc6d55499879646ac34090a711` ([pinned tree](https://github.com/CauldronDevelopmentLLC/cbang/tree/8c9468c1ed451bfc6d55499879646ac34090a711))
- **Primary documentation:** [Folding@home Official Guides](https://foldingathome.org/guides/), [`FoldingAtHome/fah-client-bastet`](https://github.com/FoldingAtHome/fah-client-bastet), and [`FoldingAtHome/fah-web-client-bastet`](https://github.com/FoldingAtHome/fah-web-client-bastet)
- **License boundary:** Per [upstream-review.md](../../../third-party/notices/upstream-review.md), `fah-client-bastet` is GNU GPLv3 and `cbang` is LGPLv2.1. UAD's passive adapter interacts solely over the documented local WebSocket boundary and must **not** link CBang or vendor Bastet source files.

## 1. Versioned v8.5 Bastet architecture map and platform support

Folding@home v8 replaced the legacy three-binary v7 suite (`FAHClient` / `FAHControl` / `FAHViewer`) with two decoupled components:

1. **Backend service (`fah-client-bastet`):** Headless background daemon managing hardware detection (CPU, PCI/non-PCI GPUs including CUDA/OpenCL/HIP additions in v8.5), dynamic resource allocation pools (`groups` / `gpus` / `units` instead of v7 static slots), and local HTTP/WebSocket control.
2. **Web Control frontend (`fah-web-client-bastet`):** Browser-based UI (`https://app.foldingathome.org/`) connecting to the local backend daemon.

### Documented platform support (`https://foldingathome.org/guides/`)

| Platform | Minimum OS / Packaging | Service Management |
| --- | --- | --- |
| Windows | Windows 7 or newer (64-bit), `fah-client_[version]_AMD64.exe` | Background service managed automatically by installer |
| macOS | macOS 10.13+ universal (`fah-client_[version]_universal.pkg`), Intel & Apple Silicon | Background service installed via `.pkg` |
| Linux (DEB / RPM) | Debian/Ubuntu `.deb` (`apt install ./fah-client_[version]_amd64.deb`); Fedora/SUSE/RHEL `.rpm` or source build | Native `systemd` unit `fah-client` |

## 2. Documented v8.5 local read surface vs excluded write commands

- **Local transport:** Local HTTP/WebSocket endpoint at `ws://127.0.0.1:7396/api/websocket` (default port `7396`).
- **Origin / CORS guard:** Since v8.3.2 and tightened in v8.5+, Bastet enforces an `Origin` header check on WebSocket handshakes via `allowed-origin-exprs` in `config.xml` (defaulting to `*.foldingathome.org` and loopback `http://((127.0.0.1)|(localhost))(:\\d+)?`). A passive collector must never edit `config.xml` to bypass Origin checks; if the local daemon rejects the client's Origin header, the adapter reports `ORIGIN_REJECTED` / `PERMISSION_DENIED`.
- **State protocol:** Immediately upon WebSocket connection, the backend emits a JSON object containing the client state snapshot, followed by JSON path-patch array diffs (`[path..., value]`).

| v8.5 Bastet Surface | Direction / Role | UAD Policy | Notes |
| --- | --- | --- | --- |
| `GET /api/websocket` (initial JSON snapshot) | Backend -> Client read stream | `ALLOW_PASSIVE_READ` | Disconnect immediately after snapshot if streaming is not needed; zero commands sent |
| `info` (`version`, `os`, `os_version`, `cpu`, `cpu_brand`, `cpus`, `gpus`) | Read-only state branch | `ALLOW_PASSIVE_READ` | Maps to `user_data` v1 observation envelope; unknown GPU/API fields stay `unknown` |
| `gpus` / `groups` / `config` (non-secret read-only keys) | Read-only state branches | `ALLOW_PASSIVE_READ` | Preserve raw JSON fragment; redact account tokens/passkeys if present |
| `units` (active work unit summary) | Read-only state branch | `ALLOW_PASSIVE_READ` (consent-gated) | Only collected when permitted; never exposes private keys |
| `{"cmd": "state", ...}` (`fold` / `pause` / `finish`) | Client -> Backend write | `DENY_BY_DEFAULT` | Starts/stops compute; prohibited by ADR 0002 |
| `{"cmd": "config", ...}` | Client -> Backend write | `DENY_BY_DEFAULT` | Mutates `config.xml` / resource ceilings; prohibited |
| `{"cmd": "link", ...}` | Client -> Backend write | `DENY_BY_DEFAULT` | Links machine to Folding account; implicit enrollment prohibited |
| `{"cmd": "dump"}` / `{"cmd": "reset"}` | Client -> Backend write | `DENY_BY_DEFAULT` | Mutates work units or resets client state |
| `{"cmd": "viz"}` / `{"cmd": "log"}` | Client -> Backend stream control | `DENY_BY_DEFAULT` | Log streaming / visualization mutation unselected in minimal passive read |

## 3. Legacy v7 compatibility boundary (unverified and unselected)

- Legacy Folding@home v7 (`FAHClient` / `FAHControl`) exposed a distinct telnet/text command interface on TCP port `36330` and used static "slots".
- **Contract rule:** Compatibility between legacy v7 and v8.5 Bastet is **unverified**. UAD must **not** infer port `36330` or legacy v7 commands (`slot-info`, `simulation-info`, `queue-info`) for v8.5 Bastet, and must **not** automatically fall back to unselected legacy transports. Any legacy v7 endpoint remains unsupported (`UNSUPPORTED_TRANSPORT`) until a separate version-pinned review is approved.

## 4. Inputs, expected outputs, owner gates, and failure cases

- **Inputs:** Loopback WebSocket URI `ws://127.0.0.1:7396/api/websocket` with an explicitly authorized loopback `Origin` header and read-only snapshot timeout.
- **Expected outputs:** Validated `user_data` [Observation Envelope v1](../../../schemas/observations/v1.json) records preserving raw `info`/`gpus` JSON in `raw_value`, normalized CPU/GPU/OS metadata in `normalized_value`, `catalog_id: null`, `match_confidence: null`, and `quality.state` (`observed`, `partial`, or `unknown`).
- **Owner gates and no-work prerequisites:**
  1. `FOLDING_AT_HOME_ENGINEER` + `SECURITY_ENGINEER` verify passive adapter sends **zero** `{"cmd": ...}` WebSocket frames (read-only snapshot receive + close).
  2. `LICENSE_COMPLIANCE_ENGINEER` verifies zero CBang (LGPL-2.1) or Bastet (GPLv3) code linkage in `collectors/foldingathome/`.
  3. `PRIVACY_ENGINEER` verifies `client.db` / account tokens / passkeys are never read from disk or persisted in raw payloads.
  4. **No-work prerequisite:** Discovery never starts `fah-client`, never issues `cmd: "state"` (`fold`), never modifies `config.xml`, and never fetches work units.
- **Failure cases (verified in synthetic fixture [`tests/fixtures/planning/e05/upstream.json`](../../../tests/fixtures/planning/e05/upstream.json)):**
  - **Service offline (`127.0.0.1:7396` unreachable):** Report source unavailable; do not start `fah-client` daemon and do not probe legacy port `36330`.
  - **Origin/CORS rejection (HTTP 403 on WebSocket upgrade):** Fail closed with `PERMISSION_DENIED`; never edit `config.xml` `<allowed-origin-exprs>`.
  - **Unavailable GPU API / missing accelerator metadata:** Preserve `gpus` field as `unknown` with `quality.state: "partial"` or `"unknown"`; never fabricate CUDA/OpenCL/HIP support.
  - **Write command or legacy port attempted:** Blocked pre-wire by passive guard (`FORBIDDEN_RUNTIME_ACTION` / `UNSELECTED_TRANSPORT`).
