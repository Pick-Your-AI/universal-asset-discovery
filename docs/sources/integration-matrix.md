# Source Adapter Operating Limits & Integration Matrix (`UAD-E19-WP06-T01`)

- **Issue:** [UAD-E19-WP06-T01 (#1415)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1415) · subtask [UAD-E19-WP06-T01-ST01 (#1436)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1436)
- **Parent:** [UAD-E19-WP06 (#1393)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1393)
- **Synthetic capability fixture:** [`tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json`](../../tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json)
- **Executable verifier:** [`tests/contracts/e19_wp06_record_adapters_their_operating.py`](../../tests/contracts/e19_wp06_record_adapters_their_operating.py)
- **Contract tests:** [`tests/contracts/test_e19_wp06_record_adapters_their_operating.py`](../../tests/contracts/test_e19_wp06_record_adapters_their_operating.py)
- **Grounded in:** [Three independent collections](../architecture/three-collections.md), [Discovery trust boundaries](../architecture/discovery.md), [Collector architecture](../architecture/collector-architecture.md), [Platform support policy](../architecture/platform-support.md), [Platform capabilities](../platform-support/capabilities.md), [ADR 0002 — passive source contract](../adrs/0002-passive-source-contract.md), [Collector compatibility](../release/collector-compatibility.md), [BOINC upstream review](../planning/e04/upstream.md), [BOINC discovery](../planning/e04/discovery.md), [Folding@home upstream review](../planning/e05/upstream.md), [Folding@home client](../planning/e05/client.md), [Fleet architecture assessment](../planning/fleet-osquery/fleet-architecture-assessment.md), [Fleet API integration](../planning/fleet-osquery/fleet-api-integration.md), [osquery integration](../planning/fleet-osquery/osquery-integration.md), [Upstream license review](../../third-party/notices/upstream-review.md)

> [!IMPORTANT]
> All capability rows, payloads, and identifiers in this matrix are **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`).
> Nothing in this document grants **production verification** (`production_verified: false`, `operational_approval_granted: false`) or authorizes any **undocumented permission bypass** (`undocumented_bypass_claimed: false`).
> Discovery is strictly **passive and read-only** (`passive_discovery_only: true`); compute participation requires a separate explicit opt-in path (`compute_opt_in_required: true`, [ADR 0002](../adrs/0002-passive-source-contract.md)).

## 1. Architectural Invariants & Outcome Semantics

This integration matrix specifies source versions, read surfaces, per-platform permissions, privacy boundaries, and fallback rules in strict phase order: **BOINC** (`phase_1`), **Folding@home** (`phase_1`), then **Fleet / osquery** (`phase_2`).

1. **PostgreSQL three-collection separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Unit-specific observations (`device_id`, `tenant_id`, `host_cpid`, hardware/board serials, MACs, IPs, raw envelopes, consent grants, installation bindings) stay strictly inside `user_data`.
   - `hardware_catalog` and `software_catalog` describe shared products, revisions, and package metadata only; unit/tenant/account keys are scrubbed or excluded prior to catalog matching.
2. **Source payload lineage & explicit `unknown` outcomes:**
   - Every observation conforms to [`schemas/observations/v1.json`](../../schemas/observations/v1.json), preserving `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, `match_confidence`, and explicit `quality` (`observed`, `partial`, `unknown`, `conflicting`).
   - **Missing evidence means `unknown`:** Any unlisted platform, drifted/unpinned version, missing GPU/API field, missing timestamp, or absent vendor spec row stays explicitly `unknown` (`null` / `not-yet-verified`), never coerced to `supported`, `0`, or `false`.
3. **Three distinct outcomes on every adapter row:**
   - **`supported`**: Pinned source version, allowlisted read-only surface, verified platform compatibility, and granted read-only permission exist (offline synthetic contract only; `production_verified: false`).
   - **`denied`**: Auth/Origin/RBAC/edition/OS-ACL failure, prohibited write/compute verb, non-loopback/insecure transport, or retired legacy surface fails closed with zero mutation or config bypass.
   - **`unknown`**: Absent evidence, unlisted platform, version outside pin, empty/absent hardware capability, or deferred table stays explicitly unverified/unknown.
4. **Zero passive workload execution & zero undocumented bypasses:**
   - Adapters never attach BOINC projects, run benchmarks, alter BOINC/FAH run modes, start/install/configure local daemons, edit `gui_rpc_auth.cfg` or `config.xml`, fall back to legacy FAH v7 port `36330`, run Fleet scripts/live queries/locks, execute live `osqueryd`/`osqueryi` SQL, or bypass macOS TCC / Full Disk Access.

## 2. Source Pins & Vendor Schema Grounding

Ordered **BOINC -> Folding@home -> Fleet -> osquery** and pinned to exact upstream revisions and repository evidence:

<!-- BEGIN source-pins -->
| Adapter (`adapter_id`) | Phase | Pinned Source Version / Commit | Upstream Repository & Vendor Schema | License Boundary | Repository Evidence | Production Verified |
| --- | --- | --- | --- | --- | --- | --- |
| `boinc` | `phase_1` | `2feb97963f86a2e483d399adbf627696b8b05b82` (client `>= 7.0.0`) | [BOINC/boinc](https://github.com/BOINC/boinc) · [GUI RPC docs](https://boinc.berkeley.edu/gui_rpc.php) · `client/gui_rpc_server_ops.cpp` | `GPL-3.0 / LGPL-3.0` (`api_reference_only`, zero vendoring) | [`boinc_rpc_client.py`](../../collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py) · [`e04/upstream.json`](../../tests/fixtures/planning/e04/upstream.json) | `false` |
| `foldingathome` | `phase_1` | `bastet-v8.5` (`7c4363ae7981ece320047e26200fc244442a91bf`; CBang `8c9468c1ed451bfc6d55499879646ac34090a711`) | [FoldingAtHome/fah-client-bastet](https://github.com/FoldingAtHome/fah-client-bastet) · [Official guides](https://foldingathome.org/guides/) | `GPL-3.0-only` (Bastet) + `LGPL-2.1-only` (CBang) (`api_reference_only`, `link_or_vendor=false`) | [`client.py`](../../collectors/foldingathome/client.py) · [`e05/upstream.json`](../../tests/fixtures/planning/e05/upstream.json) | `false` |
| `fleet` | `phase_2` | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [fleetdm/fleet](https://github.com/fleetdm/fleet) · `docs/REST API/rest-api.md` · `server/authz/policy.rego` | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary` (REST GET only) | [`assessment.py`](../../collectors/fleet/assessment.py) · [`fleet-architecture-assessment.json`](../../tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json) | `false` |
| `osquery` | `phase_2` | `5.14.1` | [osquery/osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs) · [osquery schema](https://osquery.io/schema/) | `Apache-2.0 OR GPL-2.0-only` (recorded spec reference; `selected_route=null`) | [`osquery_policy.py`](../../collectors/osquery/osquery-integration/osquery_policy.py) · [`osquery-integration.json`](../../tests/fixtures/uad/fleet-osquery/osquery-integration.json) | `false` |
<!-- END source-pins -->

## 3. Adapter Operating Limits Matrix (BOINC -> Folding@home -> Fleet -> osquery)

Every row below distinguishes **`supported`**, **`denied`**, and **`unknown`** outcomes, keeps examples synthetic and source-pinned, and forbids passive workload execution or undocumented permission bypasses.

<!-- BEGIN adapter-operating-matrix -->
| Row ID | Adapter | Source Version | Read Surface | Per-Platform Permission | Privacy & Collections | Fallback Behavior | `supported` Outcome | `denied` Outcome | `unknown` Outcome | Evidence Binding |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `BOINC-GUI-RPC-READ` | `boinc` | `2feb97963f86a2e483d399adbf627696b8b05b82` | Loopback TCP `127.0.0.1:31416` (`0x03` ETX, max 2 MiB): `get_state`, `get_host_info`, `get_cc_status`, `get_disk_usage` (+ `e04` `get_simple_gui_info`, `get_project_status`, consent-gated `get_results`/`get_file_transfers`); `auth1`/`auth2` handshake; mutating RPCs denied pre-wire | Linux x86-64/ARM64: loopback TCP + optional `boinc`-group read on `/var/lib/boinc-client/gui_rpc_auth.cfg`; macOS Intel/Apple Silicon: loopback TCP + Application Support ACL; Windows x86-64: loopback TCP + service ACL; Windows ARM64/FreeBSD: `unknown`; iOS/iPadOS/Android: `unsupported` | `user_data` only; redact/exclude `host_cpid`, `domain_name`, `ip_addr`, `serial_number`, `unit_serial`, `gpu_uuid`, `account_id`, `username`; auth secret/hash never logged; `get_messages` denied | Connect refused/timeout -> `absent` or `stopped` (`daemon_offline`, bounded backoff max 3); auth error -> fail closed `permission_denied` (no retry, no config edit, no non-loopback); version `< 7.0.0`/missing GPU -> `unknown` | Allowlisted read on loopback `127.0.0.1:31416` with parsed `client_version >= 7.0.0` emits `user_data` v1 envelope (offline replay; `production_verified=false`) | Mutating/log RPC blocked pre-wire (`forbidden_runtime_action`); non-loopback blocked (`unsupported_transport`); `<unauthorized/>` or unreadable auth fails closed (`permission_denied`) | Missing/unparseable `client_version` -> `unsupported_version`; absent GPU/coproc or benchmark -> explicit `unknown`/`null`; unlisted `windows-arm64`/`freebsd` -> `unknown` | [`boinc_rpc_client.py`](../../collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py) · [`e04/upstream.json`](../../tests/fixtures/planning/e04/upstream.json) |
| `BOINC-LOCAL-STATE-PROBE` | `boinc` | `2feb97963f86a2e483d399adbf627696b8b05b82` | Read-only local `client_state.xml` and `gui_rpc_auth.cfg` existence/permission check when RPC listener is offline (zero daemon launch or install) | OS file ACLs on BOINC data directory (Linux `/var/lib/boinc-client/`, macOS Application Support, Windows service data dir); unprivileged user denied when service ACL restricts read | `user_data` only; `gui_rpc_auth.cfg` read via caller-supplied `AuthHashProvider` only; raw XML redacted (`[REDACTED]`) in error envelopes | No RPC + no `client_state.xml` -> `absent`; `client_state.xml` + no RPC -> `stopped` with last-known metadata; unreadable auth -> `permission_denied` (no `chmod` or elevation bypass) | Readable `client_state.xml` with valid `<client_version>` yields `stopped`/`running` metadata with zero daemon side effects | Unreadable `gui_rpc_auth.cfg` or forbidden lifecycle verb (`launch`/`install`/`configure`/`quit`) fails closed (`permission_denied` / `forbidden_runtime_action`) | Truncated/malformed XML or missing `<client_version>` -> `quality.state=partial/unknown` (`version_unknown`); unlisted OS data paths -> `unknown` | [`e04/discovery.md`](../planning/e04/discovery.md) · [`boinc_errors.py`](../../collectors/boinc/error-handling/boinc_errors.py) |
| `FAH-BASTET-WS-READ` | `foldingathome` | `bastet-v8.5 (7c4363ae7981ece320047e26200fc244442a91bf)` | Loopback WebSocket `ws://127.0.0.1:7396/api/websocket` (receive initial JSON snapshot then close): `info`, `gpus`, `groups`, `config` (non-secret keys), `units` (consent-gated); zero `cmd` frames sent | Linux x86-64, macOS Intel/Apple Silicon, Windows x86-64: unprivileged loopback WebSocket subject to Bastet v8.5 `Origin`/CORS `allowed-origin-exprs`; Linux ARM64, Windows ARM64, FreeBSD: `unknown`; iOS/iPadOS/Android: `unsupported` | `user_data` only; `client.db` never read from disk; redact `donor`, `account`, `account_id`, `username`, `passkey`, `token`, `cpid`, `hostname`, `mac_address`, `ip_addr`, `email`, `device_id`, `device_uuid`, `tenant_id` | Missing -> `missing`; stopped -> `stopped`; unreachable -> `unavailable` (never probe port `36330`, never launch `fah-client`); HTTP 403 Origin -> `permission_denied` (never edit `config.xml`); missing GPU API -> `unknown` | Verified `v8.x` Bastet snapshot on loopback WebSocket with accepted `Origin` emits `user_data` v1 envelope with zero command frames (offline replay) | HTTP 403 `Origin`/CORS rejection fails closed (`permission_denied`); any client->backend `cmd` (`state`/`fold`/`pause`/`finish`/`config`/`link`/`dump`/`reset`/`viz`/`log`) rejected (`DENY_BY_DEFAULT`) | Empty `gpus` object or missing CUDA/OpenCL/HIP capability -> `quality.state=partial/unknown` (never inferred); non-v8 or missing `info.version` -> `unsupported`/`unknown`; `linux-arm64`/`windows-arm64`/`freebsd` -> `unknown` | [`client.py`](../../collectors/foldingathome/client.py) · [`e05/upstream.json`](../../tests/fixtures/planning/e05/upstream.json) |
| `FAH-LEGACY-V7-UNSELECTED` | `foldingathome` | `legacy-v7 (unverified; retired 2026-01-01)` | Unselected legacy v7 telnet/TCP port `36330` (`slot-info`, `simulation-info`, `queue-info`) — explicitly excluded and unsupported | All platforms: unselected transport (never probed or inferred from v8.5 Bastet) | Zero payload ingested; legacy transport blocked prior to any socket connection | No fallback to port `36330` when v8.5 Bastet is offline or missing; report `unavailable` or `unsupported` | None (legacy v7 TCP `36330` has zero supported read paths in passive UAD) | Any fallback attempt to `legacy_v7_tcp_36330` fails closed (`refuse_retired` / `unsupported_transport`) | Legacy v7 compatibility and schema parity remain explicitly unverified/`unknown` | [`e05/upstream.md`](../planning/e05/upstream.md) · [`collector-compatibility.md`](../release/collector-compatibility.md) |
| `FLEET-REST-OBSERVER-INVENTORY` | `fleet` | `fleet-v4.62.0 (0105dc68e6d702a911db54f99206d0dfff8f0d3f)` | HTTPS `GET`-only REST API: `/api/v1/fleet/version`, `/me`, `/hosts`, `/hosts/count`, `/hosts/{id}`, `/software/titles` (experimental), `/software/versions`, `/labels`, `/labels/{id}/hosts` (max `per_page=500`, `max_pages=100`, no redirects) | Server-side `api_only=true` Observer/Observer+ Bearer token over HTTPS+TLS verify; enrolled hosts on Linux x86-64/ARM64, Windows x86-64/ARM64, macOS Intel/Apple Silicon; FreeBSD/ChromeOS: `unknown`; iOS/iPadOS/Android: `unsupported` | `user_data` holds tenant-scoped host observations & scoped bindings (`tenant_id`, `fleet_instance_id`, `team_id`, `host_id`, `installation_id`); never match by hostname/serial alone; `software_catalog` gets sanitized titles/versions only; scrub tokens/`node_key`/`enroll_secret`/serials/MACs/IPs | `429` (`retry-after<=300s`)/`5xx`/timeout -> bounded retry (max 3); `401`/`403`/`3xx`/scope mismatch/duplicate cursor/TLS fault -> fail closed zero retry; `404` -> `unknown_target`; `200 []` -> `accepted_empty`; version != `4.62.0` -> `not-yet-verified` | Pinned `fleet-v4.62.0` HTTPS `GET` with verified `api_only` observer token and matching tenant/org/team scope returns `accepted`/`accepted_empty`/`accepted_partial` | Non-`GET` or mutating endpoints (`/scripts/run`, `/queries/*/run`, `/lock`, `/wipe`, `/enroll_secret`) blocked pre-wire (`prohibited_write`); `401`/`403`/`3xx`/scope mismatch/duplicate cursor fail closed | Server version != `4.62.0` -> `not-yet-verified`; `404` host -> `unknown_target`; incompatible optional fields quarantined without coercion; `freebsd`/`chromeos` -> `unknown` | [`assessment.py`](../../collectors/fleet/assessment.py) · [`fleet-architecture-assessment.json`](../../tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json) |
| `FLEET-REST-GATED-SURFACES` | `fleet` | `fleet-v4.62.0 (0105dc68e6d702a911db54f99206d0dfff8f0d3f)` | Edition-gated & MDM-gated `GET` endpoints: `GET /api/v1/fleet/teams` (Premium only), `team_id` filter (Premium only), `GET /api/v1/fleet/hosts/{id}/mdm` (macOS + Windows with enrolled MDM) | Observer token scoped to `allowed_team_ids`; `/teams` requires Fleet Premium (Free returns `402`); `/hosts/{id}/mdm` supported only on macOS (`macadmins` extension in `fleetd`) and Windows when MDM-enrolled | `user_data` only; team scoping prevents cross-tenant leakage; MDM enrollment fields never enter shared catalogs | `402` on Fleet Free `/teams` -> `rejected_edition_gated` (no retry; omit `team_id` on Free); non-enrolled host -> `/mdm` returns `null` (stay `unknown`); Fleet MDM edition gating unassessed -> `unknown` | `/teams` on Fleet Premium with team-scoped observer token; `/hosts/{id}/mdm` on enrolled macOS/Windows hosts | `/teams` on Fleet Free returns `402` (`rejected_edition_gated`); out-of-scope `team_id` fails closed (`rejected_org_scope`); MDM write commands prohibited | Un-enrolled `/hosts/{id}/mdm` returns `null` (no inferred compliance); Fleet MDM edition gating unassessed -> `unknown` | [`fleet-architecture-assessment.json`](../../tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json) · [`fleet-api-integration.md`](../planning/fleet-osquery/fleet-api-integration.md) |
| `OSQUERY-ALLOWLISTED-TABLES` | `osquery` | `5.14.1` | Recorded `osqueryd` result-log (`recorded-log`) or isolated sandbox `osqueryi --json` (`sandbox-json`); single `SELECT` only, bare columns, `LIMIT <= 1000`, `MAX_ROWS=1000` on `system_info`, `cpu_info`, `pci_devices`, `deb_packages`, `rpm_packages`, `apps`, `programs` | Unprivileged replay gated by table OS: `system_info` & `cpu_info` (Linux/macOS/Windows), `pci_devices` (Linux/macOS), `deb_packages` (Linux + `OSQUERY_BUILD_DPKG`), `rpm_packages` (Linux), `apps` (macOS; user-home subject to TCC/FDA), `programs` (Windows); Windows ARM64 & FreeBSD: `unknown`; iOS/iPadOS/Android: `unsupported` | Strict column allowlist; restricted columns dropped pre-emission (`hardware_serial`, `board_serial`, `environment`, `identifying_number`, `uninstall_string`); macOS serial may require `root` (never requested); unit records in `user_data` only | Known unsupported OS for table -> `unsupported_for_os` (never empty list); macOS TCC/FDA denial -> `os_permission_limited` (never empty inventory); unlisted OS (`freebsd`) -> `not-yet-verified`/`unknown`; missing clock -> `observed_at=null`; disallowed SQL fails closed | Allowlisted single `SELECT` with bare non-restricted columns on matching OS emits `accepted`/`accepted_empty`/`accepted_partial` in `user_data` | Arbitrary SQL, `SELECT *`, `JOIN`/subquery/comments, or restricted columns fail closed (`rejected_query_shape` / `rejected_restricted_column`); live `osqueryd` execution prohibited | OS lacking `5.14.1` spec evidence (`freebsd`, `windows-arm64`) -> `not-yet-verified`/`unknown`; macOS TCC/FDA limit -> `os_permission_limited`; deferred privileged tables -> `not_collected`; missing timestamp -> `observed_at=null` | [`osquery_policy.py`](../../collectors/osquery/osquery-integration/osquery_policy.py) · [`osquery-integration.json`](../../tests/fixtures/uad/fleet-osquery/osquery-integration.json) |
<!-- END adapter-operating-matrix -->

## 4. Per-Platform Permission & Unverified-Platform Matrix

Every target platform outside an adapter's verified support list remains explicitly **`unknown`** (`not-yet-verified`), never inferred from x86-64 or sibling OS parity:

<!-- BEGIN platform-permission-matrix -->
| Adapter | Platform | Support State | Permission Boundary | Missing / Denied Outcome |
| --- | --- | --- | --- | --- |
| `boinc` | `linux-x86_64` | `supported` | unprivileged loopback TCP `127.0.0.1:31416`; `boinc`-group read on `/var/lib/boinc-client/gui_rpc_auth.cfg` if auth enabled | `denied` (`permission_denied` on unreadable auth) / `unknown` (missing version) |
| `boinc` | `linux-arm64` | `supported` | unprivileged loopback TCP `127.0.0.1:31416`; `boinc`-group read on `gui_rpc_auth.cfg` if auth enabled | `denied` (`permission_denied`) / `unknown` (missing version) |
| `boinc` | `macos-intel` | `supported` | unprivileged loopback TCP `127.0.0.1:31416`; Application Support ACL read on `gui_rpc_auth.cfg` | `denied` (`permission_denied`) / `unknown` (missing version) |
| `boinc` | `macos-apple-silicon` | `supported` | unprivileged loopback TCP `127.0.0.1:31416`; Application Support ACL read on `gui_rpc_auth.cfg` | `denied` (`permission_denied`) / `unknown` (missing version) |
| `boinc` | `windows-x86_64` | `supported` | unprivileged loopback TCP `127.0.0.1:31416`; Windows service data dir ACL on `gui_rpc_auth.cfg` | `denied` (`permission_denied`) / `unknown` (missing version) |
| `boinc` | `windows-arm64` | `unknown` | not listed in collector compatibility evidence | `unknown` (absent platform evidence) |
| `boinc` | `freebsd` | `unknown` | not listed in collector compatibility evidence | `unknown` (absent platform evidence) |
| `boinc` | `ios` | `unsupported` | none (no BOINC desktop daemon contract) | `denied` / `unsupported` |
| `boinc` | `ipados` | `unsupported` | none (no BOINC desktop daemon contract) | `denied` / `unsupported` |
| `boinc` | `android` | `unsupported` | none (mobile BOINC GUI RPC excluded from desktop adapter) | `denied` / `unsupported` |
| `foldingathome` | `linux-x86_64` | `supported` | unprivileged `ws://127.0.0.1:7396/api/websocket` with Bastet `Origin`/CORS match | `denied` (HTTP 403 `permission_denied`) / `unknown` (empty `gpus`) |
| `foldingathome` | `linux-arm64` | `unknown` | source/packaging parity not verified for Bastet v8.5 | `unknown` (absent platform evidence) |
| `foldingathome` | `macos-intel` | `supported` | unprivileged `ws://127.0.0.1:7396/api/websocket` with Bastet `Origin`/CORS match | `denied` (HTTP 403 `permission_denied`) / `unknown` (empty `gpus`) |
| `foldingathome` | `macos-apple-silicon` | `supported` | unprivileged `ws://127.0.0.1:7396/api/websocket` with Bastet `Origin`/CORS match | `denied` (HTTP 403 `permission_denied`) / `unknown` (empty `gpus`) |
| `foldingathome` | `windows-x86_64` | `supported` | unprivileged `ws://127.0.0.1:7396/api/websocket` with Bastet `Origin`/CORS match | `denied` (HTTP 403 `permission_denied`) / `unknown` (empty `gpus`) |
| `foldingathome` | `windows-arm64` | `unknown` | not listed in collector compatibility evidence | `unknown` (absent platform evidence) |
| `foldingathome` | `freebsd` | `unknown` | not listed in collector compatibility evidence | `unknown` (absent platform evidence) |
| `foldingathome` | `ios` | `unsupported` | none (no Bastet daemon) | `denied` / `unsupported` |
| `foldingathome` | `ipados` | `unsupported` | none (no Bastet daemon) | `denied` / `unsupported` |
| `foldingathome` | `android` | `unsupported` | none (no Bastet daemon) | `denied` / `unsupported` |
| `fleet` | `linux-x86_64` | `supported` | `api_only` Observer Bearer token over HTTPS `GET`; `fleetd` enrolled host | `denied` (`401`/`403`/`402`/`prohibited_write`) / `unknown` (`404 unknown_target`) |
| `fleet` | `linux-arm64` | `supported` | `api_only` Observer Bearer token over HTTPS `GET`; `fleetd` enrolled host | `denied` (`401`/`403`/`402`) / `unknown` (`404 unknown_target`) |
| `fleet` | `macos-intel` | `supported` | `api_only` Observer Bearer token; `/mdm` gated on MDM enrollment + `macadmins` extension | `denied` (`401`/`403`) / `unknown` (`null` `/mdm` when unenrolled) |
| `fleet` | `macos-apple-silicon` | `supported` | `api_only` Observer Bearer token; `/mdm` gated on MDM enrollment + `macadmins` extension | `denied` (`401`/`403`) / `unknown` (`null` `/mdm` when unenrolled) |
| `fleet` | `windows-x86_64` | `supported` | `api_only` Observer Bearer token; `/mdm` gated on MDM enrollment | `denied` (`401`/`403`) / `unknown` (`null` `/mdm` when unenrolled) |
| `fleet` | `windows-arm64` | `supported` | `api_only` Observer Bearer token over HTTPS `GET`; `fleetd` enrolled host | `denied` (`401`/`403`) / `unknown` (`404 unknown_target`) |
| `fleet` | `freebsd` | `unknown` | unassessed Fleet agent parity | `unknown` (absent platform evidence) |
| `fleet` | `ios` | `unsupported` | none (Fleet desktop REST observer host-agent path unsupported) | `denied` / `unsupported` |
| `fleet` | `ipados` | `unsupported` | none (Fleet desktop REST observer host-agent path unsupported) | `denied` / `unsupported` |
| `fleet` | `android` | `unsupported` | none (Fleet desktop REST observer host-agent path unsupported) | `denied` / `unsupported` |
| `osquery` | `linux-x86_64` | `supported` | unprivileged `recorded-log`/`sandbox-json` on `system_info`, `cpu_info`, `pci_devices`, `deb_packages` (`OSQUERY_BUILD_DPKG`), `rpm_packages` | `denied` (`rejected_query_shape` / restricted col) / `unknown` (deferred privileged tables) |
| `osquery` | `linux-arm64` | `supported` | unprivileged `recorded-log`/`sandbox-json` on Linux allowlisted tables | `denied` (`rejected_query_shape`) / `unknown` (missing table) |
| `osquery` | `macos-intel` | `supported` | unprivileged `recorded-log`/`sandbox-json` on `system_info`, `cpu_info`, `pci_devices`, `apps` (TCC/FDA limited) | `denied` (restricted `hardware_serial`/`environment`) / `unknown` (`os_permission_limited`) |
| `osquery` | `macos-apple-silicon` | `supported` | unprivileged `recorded-log`/`sandbox-json` on `system_info`, `cpu_info`, `pci_devices`, `apps` (TCC/FDA limited) | `denied` (restricted `hardware_serial`/`environment`) / `unknown` (`os_permission_limited`) |
| `osquery` | `windows-x86_64` | `supported` | unprivileged `recorded-log`/`sandbox-json` on `system_info`, `cpu_info`, `programs` | `denied` (restricted `identifying_number`/`uninstall_string`) / `unknown` (`unsupported_for_os`) |
| `osquery` | `windows-arm64` | `unknown` | not listed in `5.14.1` collector compatibility evidence | `unknown` (absent platform evidence) |
| `osquery` | `freebsd` | `unknown` | no `freebsd` paths in osquery `5.14.1` specs tree (`not-yet-verified`) | `unknown` (`not-yet-verified`) |
| `osquery` | `ios` | `unsupported` | none (no osquery runtime) | `denied` / `unsupported` |
| `osquery` | `ipados` | `unsupported` | none (no osquery runtime) | `denied` / `unsupported` |
| `osquery` | `android` | `unsupported` | none (no osquery runtime) | `denied` / `unsupported` |
<!-- END platform-permission-matrix -->

## 5. Synthetic Source-Pinned Examples & Evidence Bindings (`ST01`)

All four adapters emit `user_data` envelopes conforming to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) with synthetic UUIDs, preserved `raw_value`, `catalog_id: null`, `match_confidence: null`, and explicit `quality` states (`observed`, `partial`, or `unknown`).

<!-- BEGIN synthetic-evidence-bindings -->
| Adapter | Sample Record ID | Pinned Revision / Version | Target Collection | Quality State | Cited Repo Artifact & Vendor Schema Binding | Undocumented Bypass | Production Verified |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `boinc` | `synthetic-boinc-host-001` | `2feb97963f86a2e483d399adbf627696b8b05b82` | `user_data` | `partial` (`gpu_coprocs_absent_marked_unknown`) | [`e19-wp06-adapter-capability-matrix.json`](../../tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json) · [`boinc_rpc_client.py`](../../collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py) | `false` | `false` |
| `foldingathome` | `synthetic-fah-bastet-001` | `7c4363ae7981ece320047e26200fc244442a91bf` | `user_data` | `partial` (`empty_gpu_branch_marked_unknown`) | [`e19-wp06-adapter-capability-matrix.json`](../../tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json) · [`client.py`](../../collectors/foldingathome/client.py) | `false` | `false` |
| `fleet` | `synthetic-fleet-host-001` | `fleet-v4.62.0` | `user_data` | `observed` (`observer_readonly_host_detail`) | [`e19-wp06-adapter-capability-matrix.json`](../../tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json) · [`assessment.py`](../../collectors/fleet/assessment.py) | `false` | `false` |
| `osquery` | `synthetic-osquery-apps-001` | `5.14.1` | `user_data` | `unknown` (`os_permission_limited_tcc_not_granted`) | [`e19-wp06-adapter-capability-matrix.json`](../../tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json) · [`osquery_policy.py`](../../collectors/osquery/osquery-integration/osquery_policy.py) | `false` | `false` |
<!-- END synthetic-evidence-bindings -->

```json
{
  "source_id": "10000000-0000-4000-8000-000000000001",
  "source_record_id": "synthetic-boinc-host-001",
  "device_id": "20000000-0000-4000-8000-000000000001",
  "observation_id": "30000000-0000-4000-8000-000000000001",
  "observed_at": "2026-12-07T18:00:00Z",
  "ingested_at": "2026-12-07T18:00:05Z",
  "collector_version": "boinc-passive-1.1.0+synthetic",
  "schema_version": "1.0.0",
  "raw_value": {
    "rpc": "get_host_info",
    "pinned_revision": "2feb97963f86a2e483d399adbf627696b8b05b82",
    "os_name": "Linux",
    "p_ncpus": 16,
    "p_vendor": "SyntheticVendor",
    "p_model": "Synthetic CPU Model 0",
    "coprocs": {}
  },
  "normalized_value": {
    "adapter": "boinc",
    "logical_cpus": 16,
    "gpu_acceleration": "unknown",
    "compute_opt_in": "off"
  },
  "catalog_id": null,
  "match_confidence": null,
  "quality": {
    "state": "partial",
    "reasons": ["gpu_coprocs_absent_marked_unknown"]
  }
}
```

## 6. Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp06_record_adapters_their_operating.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
