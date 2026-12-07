# Network configuration discovery

Status: versioned contract for `UAD-E09-WP12-T01` ([#659](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/659)) and fixture subtask `UAD-E09-WP12-T01-ST01` ([#681](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/681)). Parent `UAD-E09-WP12` ([#638](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/638)); depends on `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)) and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

Network configuration discovery is **optional (disabled by default)** and **privacy minimized**: in default mode it reads consented local interface categories (`ethernet`, `wifi`, `vpn_tunnel`, `loopback`, `virtual_bridge`, `cellular`, `unknown`) and coarse connectivity/configuration state (`vpn_active`, `routed`, `link_up`, `link_down`, `loopback_only`, `unknown`) while excluding IP, MAC, SSID, BSSID, gateway, subnet, and neighbor/topology details and performing **zero** host, subnet, or port probing. It runs in **Phase 2**, strictly after the Phase 1 passive inventory gate passes. All verification uses synthetic mock Fleet Observer REST responses and recorded osquery evidence only; no live osquery runtime, host scan, elevated privilege, or production endpoint is used.

Implementation: `collectors/osquery/network-configuration-discovery/e09_wp12_network_configuration_discovery.py`.
License separation notice: `collectors/osquery/network-configuration-discovery/NOTICE.md`.
Fixture: `tests/fixtures/uad/fleet-osquery/network-configuration-discovery.json`.
Tests: `collectors/osquery/network-configuration-discovery/test_e09_wp12_network_configuration_discovery.py`.

## 1. Scope, pins, and license separation

| Item | Pin | Evidence |
| --- | --- | --- |
| osquery | `5.14.1` | `specs/interface_details.table`, `specs/routes.table`, `specs/darwin/wifi_status.table` |
| Fleet | `fleet-v4.62.0` | `docs/REST API/rest-api.md` (`GET /api/v1/fleet/hosts/{id}`), `server/authz/policy.rego` |
| Upstream license expression | `Apache-2.0 OR GPL-2.0-only` | `third-party/notices/upstream-review.md`, `collectors/osquery/network-configuration-discovery/NOTICE.md` |
| Selected license route | `null` | `vendored_upstream_source: false` (no upstream source copied) |

## 2. Consent, phase, probing, and privacy gates

1. **Consent opt-in gate (`opt_in`).** Default is `false`. When `opt_in` is not `true`, `collect` fails closed with `not_collected`, zero counts, `connectivity_state: "unknown"`, and zero identifiers.
2. **Phase 1 gate (`phase1_gate_passed`).** Network configuration discovery is Phase 2; when `phase1_gate_passed` is not `true`, `collect` fails closed with `not_collected`.
3. **Zero probing and zero off-host topology inference.**
   - Active probing request kinds (`host-probe`, `subnet-scan`, `port-scan`, `ping`, `traceroute`, `arp-scan`, `active-scan`), probing parameters (`subnet`, `cidr`, `ports`, `targets`, `probe`), and Fleet live-query/script execution paths (`/queries/run`, `/scripts/run`, `/targets`) fail closed immediately with `prohibited_probing`.
   - Neighbor, socket, survey, and address tables (`interface_addresses`, `arp_cache`, `ndp`, `listening_ports`, `process_open_sockets`, `wifi_survey`, `dns_resolvers`, `etc_hosts`, `curl`) are excluded and return `not_collected`.
   - No external reachability, upstream ASN, LAN topology, or remote peer state is inferred from local routing/interface rows.
4. **Default privacy-minimized mode (`include_network_identifiers: false`).**
   - Requesting IP, MAC, SSID, BSSID, gateway, destination, netmask, or secret columns in SQL returns `rejected_restricted_column`.
   - Recorded payloads (osquery rows or mock Fleet host responses) are scrubbed before emission: any address, SSID, BSSID, gateway, raw interface label, or secret field is removed, its field name is recorded in `redacted_fields`, and embedded IPv4/IPv6/MAC literals inside string values (address-like bait) are detected, excluded from classification, and never emitted.
5. **Separate scoped approval (`include_network_identifiers: true`).**
   - Requires a valid `scoped_approval` object (`approved: true`, `consent_owner` in `{"tenant", "device-owner"}`, non-empty `approval_id`, single-line `purpose` >= 10 chars, and `allowed_fields` subset of `SCOPED_ALLOWED_FIELDS = {"interface"}`).
   - Missing/invalid `scoped_approval` fails closed with `rejected_unapproved_scope`.
   - Network secret fields (`wpa_key`, `psk`, `password`, `enroll_secret`, `token`, `private_key`, etc.) and raw IP/MAC/SSID/gateway fields remain permanently blocked from default emission (`rejected_restricted_column`).

## 3. Capability surface

Capability is version-, edition-, OS-, and permission-specific. Generated from `e09_wp12_network_configuration_discovery.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| source | surface | spec path | platforms | permission | min version | verified at pin | default columns |
|---|---|---|---|---|---|---|---|
| `osquery-table` | `dns_encrypted_posture` | `specs/dns_encrypted_posture.table` | linux, macos, windows | unprivileged | 5.16.0 | no (version-gated) | `doh_enabled`, `dot_enabled` |
| `osquery-table` | `interface_details` | `specs/interface_details.table` | linux, macos, windows | unprivileged | 5.14.1 | yes | `enabled`, `flags`, `interface`, `link_speed`, `mtu`, `physical_adapter`, `type` |
| `osquery-table` | `routes` | `specs/routes.table` | linux, macos, windows | unprivileged | 5.14.1 | yes | `flags`, `interface`, `metric`, `mtu`, `type` |
| `osquery-table` | `wifi_status` | `specs/darwin/wifi_status.table` | macos | location_services_or_tcc | 5.14.1 | yes | `channel`, `interface`, `mode`, `security_type`, `transmit_rate` |
| `fleet-rest` | `GET /api/v1/fleet/hosts/{id}` | `docs/REST API/rest-api.md` | linux, macos, windows | observer | 4.62.0 | yes | `connectivity_state`, `interface_category`, `link_state` |
<!-- END CAPABILITY TABLE -->

- `wifi_status` is macOS-only at `osquery 5.14.1` and fails with `unsupported_for_os` on Linux/Windows.
- `dns_encrypted_posture` (`min_version: 5.16.0`, `verified_at_pin: false`) remains `version_gated` at pin `5.14.1`.
- Mobile platforms (`ios`, `ipados`, `android`) return `unsupported_for_os`; unverified OS platforms (`freebsd`) or missing `os` return `not-yet-verified`.
- Missing permissions (macOS TCC / Location Services denied, per-interface `permission_denied`, or Fleet HTTP `403`) remain explicitly `unknown` and are never coerced to `link_down` or `routed: false`.

## 4. Exact input contract (`network-configuration-discovery.json`)

`validate_fixture` enforces this structure fail-closed (`NetworkDiscoveryError` on unknown fields, wrong pins, non-synthetic fixtures, duplicate case IDs, invalid counts, or missing required replay tags):

| Field | Type | Rule |
| --- | --- | --- |
| `synthetic` | boolean | must be `true` |
| `schema_version` | string | exactly `1.0.0` |
| `pins` | object | exactly `{"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}` |
| `license` | object | `expression: "Apache-2.0 OR GPL-2.0-only"`, `selected_route: null`, `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp12_network_configuration_discovery.capabilities()` |
| `cases` | array | non-empty; unique kebab-case `id`; must cover all `REQUIRED_TAGS` (`routed-vpn`, `link-down`, `denied-interface`, `address-like-bait`, `opt-out`, `phase-gate`, `prohibited-probing`, `permission-denied`, `restricted-column`, `disallowed-shape`, `unsupported-os`, `unverified-os`, `version-gated`, `edition-gated`, `fleet-rest`) |
| `cases[].source` | string | `osquery-table` or `fleet-rest` |
| `cases[].os` | string or null | target OS (`linux`, `macos`, `windows`, `freebsd`, `ios`, etc.) |
| `cases[].opt_in` | boolean | explicit Phase 2 consent opt-in toggle |
| `cases[].phase1_gate_passed` | boolean | whether Phase 1 passive inventory gate passed |
| `cases[].include_network_identifiers` | boolean | `false` for privacy-minimized default |
| `cases[].scoped_approval` | object (optional) | required and validated when `include_network_identifiers: true` |
| `cases[].runtime_versions` | object (optional) | `{"osquery": str\|null, "fleet": str\|null}` |
| `cases[].edition` | string | `free`, `premium`, or `n/a` |
| `cases[].request` | object | `{"kind", "query"}` for osquery or `{"method", "path"}` for Fleet REST |
| `cases[].recorded` | any | recorded synthetic osquery/REST payload; never executed |
| `cases[].expected` | object | exact `disposition`, `connectivity_state`, `routed`, `vpn_active`, `category_counts`, `link_state_counts`, `redacted_fields`, `identifiers_emitted` |

## 5. Expected output shape, `user_data` observation envelope, and catalog blocking

`collect(case)` returns `NetworkDiscoveryResult(case_id, disposition, source, os, surface, connectivity_state, routed, vpn_active, category_counts, link_state_counts, interfaces, redacted_fields, identifiers_emitted, scoped_records, detail)`.

Each projected item in `interfaces` contains only `category`, `link_state`, `admin_enabled`, `mtu`, and `permission_state` (no IP, MAC, SSID, BSSID, gateway, or interface name in default mode).

`build_observation(result, ...)` wraps observable results (`accepted`, `accepted_empty`, `accepted_partial`, `os_permission_limited`, `rejected_permission`, `version_gated`) into `schemas/observations/v1.json`:
- Stored strictly in PostgreSQL `user_data` (`normalized_value.collection == "user_data"`, `record_type == "network_configuration_summary"`).
- `catalog_id` and `match_confidence` are always `null`.
- `ensure_catalog_blocked(target_collection, payload)` rejects any attempt to route raw network fixtures or unit network records to `hardware_catalog` or `software_catalog`.
- `quality.state` is `"observed"` for clean/empty observations, `"partial"` when some interfaces are denied/unknown or truncated, and `"unknown"` on permission denial, version gating, or when all interfaces are `unknown`.

## 6. Failure dispositions

| Disposition | Meaning |
| --- | --- |
| `accepted` | Consented, policy-valid, all rows classified cleanly (`identifiers_emitted: false` in default mode) |
| `accepted_empty` | Consented, valid query/endpoint with zero interface/route rows |
| `accepted_partial` | Mixed rows with one or more denied/`unknown` interfaces or row-limit cap (`MAX_ROWS = 256`) |
| `not_collected` | Opt-in disabled, Phase 1 gate not passed, or deferred/prohibited table (`interface_addresses`, `arp_cache`, `listening_ports`, etc.) |
| `prohibited_probing` | Host, subnet, or port probing attempt or active Fleet query/script endpoint |
| `rejected_unapproved_scope` | `include_network_identifiers: true` without valid separate `scoped_approval` |
| `rejected_restricted_column` | IP/MAC/SSID/gateway/secret column requested in SQL or disallowed scope |
| `rejected_query_shape` | SQL outside allowlist (`*`, comments, DML, `WHERE`, unlisted table, out-of-range `LIMIT`) |
| `os_permission_limited` | OS TCC / Location Services / privilege denial (state remains `unknown`) |
| `unsupported_for_os` | Table/surface unsupported on target OS (`wifi_status` on Linux, or mobile OS) |
| `not-yet-verified` | Unverified OS (`freebsd`) or missing OS |
| `version_gated` | Feature unverified at pin (`5.14.1`) or host runtime below minimum version |
| `rejected_edition_gated` | Fleet Free queried with Premium `team_id` / `/teams` surface (`402`) |
| `prohibited_write` | Fleet REST non-`GET` method or non-`/api/v1/fleet/` path |
| `rejected_auth` / `rejected_permission` / `retryable_runtime_error` / `rejected_unexpected_result` | Mock HTTP `401`, `403`, `429`/`5xx`/timeout, or unexpected payload shape |

## 7. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/network-configuration-discovery.json`:

<!-- BEGIN CASE TABLE -->
| case | source | OS | expected disposition | connectivity state | redacted fields |
|---|---|---|---|---|---|
| `osquery-routed-vpn-routes` | osquery-table | linux | accepted | vpn_active | `destination`, `gateway`, `interface`, `netmask` |
| `osquery-ethernet-routed-linux` | osquery-table | linux | accepted | routed | `destination`, `gateway`, `interface`, `source` |
| `osquery-link-down-windows` | osquery-table | windows | accepted | link_down | `interface`, `mac` |
| `osquery-denied-interface-mixed` | osquery-table | macos | accepted_partial | unknown | `interface` |
| `osquery-address-like-bait-scrubbed` | osquery-table | macos | accepted_partial | link_up | `bssid`, `custom_note`, `interface`, `ip_address`, `ipv6`, `mac`, `ssid`, `type`, `wpa_key` |
| `osquery-permission-denied-wifi-tcc` | osquery-table | macos | os_permission_limited | unknown | none |
| `fleet-rest-routed-vpn-observer` | fleet-rest | linux | accepted | vpn_active | `interface`, `primary_ip`, `primary_mac`, `public_ip` |
| `fleet-rest-edition-gated` | fleet-rest | linux | rejected_edition_gated | unknown | none |
| `fleet-rest-permission-denied-403` | fleet-rest | macos | rejected_permission | unknown | none |
| `fleet-rest-prohibited-write` | fleet-rest | linux | prohibited_write | unknown | none |
| `fleet-rest-retryable-429` | fleet-rest | linux | retryable_runtime_error | unknown | none |
| `default-opt-out-disabled` | osquery-table | linux | not_collected | unknown | none |
| `phase1-gate-not-passed` | osquery-table | linux | not_collected | unknown | none |
| `prohibited-subnet-port-probe` | osquery-table | linux | prohibited_probing | unknown | none |
| `restricted-ip-mac-ssid-column` | osquery-table | macos | rejected_restricted_column | unknown | none |
| `deferred-interface-addresses-table` | osquery-table | linux | not_collected | unknown | none |
| `deferred-topology-arp-cache` | osquery-table | linux | not_collected | unknown | none |
| `disallowed-wildcard-query` | osquery-table | linux | rejected_query_shape | unknown | none |
| `unsupported-wifi-status-linux` | osquery-table | linux | unsupported_for_os | unknown | none |
| `unsupported-mobile-ios` | osquery-table | ios | unsupported_for_os | unknown | none |
| `unverified-freebsd-os` | osquery-table | freebsd | not-yet-verified | unknown | none |
| `version-gated-unverified-table` | osquery-table | linux | version_gated | unknown | none |
| `version-gated-old-osquery-runtime` | osquery-table | linux | version_gated | unknown | none |
| `empty-interface-result` | osquery-table | linux | accepted_empty | unknown | none |
| `malformed-recorded-payload` | osquery-table | linux | rejected_unexpected_result | unknown | none |
| `unapproved-network-identifier-scope` | osquery-table | linux | rejected_unapproved_scope | unknown | none |
| `scoped-approval-interface-only` | osquery-table | linux | accepted | link_up | `ip_address`, `mac` |
<!-- END CASE TABLE -->

## 8. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 64179e52285075ecd410f364034171b0e3315b9d2d1b48a7c46cd184e7b8e365
<!-- END FIXTURE DIGEST -->

Reproduce offline checks with:

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/osquery/network-configuration-discovery/
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py . main
```
