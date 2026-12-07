# E11-14: FreeBSD Authorized Package and Hardware Snapshot Collector Contract

Contract for `UAD-E11-WP14-T01` ([#785](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/785)).
Parent: `UAD-E11-WP14` ([#769](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/769)) · subtasks `UAD-E11-WP14-T01-ST01` ([#813](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/813)), `UAD-E11-WP14-T01-ST02` ([#814](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/814)).

Defines how `collectors/bsd/freebsd/` parses authorized FreeBSD package and hardware snapshots into `user_data` observation envelopes and unit-free `hardware_catalog` / `software_catalog` projections while distinguishing `pkg` product/version/origin from kernel/userland, distinguishing host vs jail execution contexts, preserving unknown revisions and unknown package origins without inference, suppressing unit-identifying secrets/identifiers, and enforcing passive Phase 1 discovery.

- Implementation: `collectors/bsd/freebsd/e11_wp14_freebsd_collector.py` (Python 3.12+ standard library only)
- Synthetic fixtures:
  - `tests/fixtures/uad/e11/bsd/freebsd/cases.json`
  - `tests/fixtures/uad/e11/bsd/freebsd/expected_output.json`
  - `tests/fixtures/uad/e11/bsd/freebsd/negative_controls.json`
- Contract suite: `tests/contracts/test_e11_wp14_parse_authorized_freebsd_package.py`

## 1. Pinned Platform References and Honesty Boundary

| Topic | Pinned reference (checked 2026-12-07 UTC) |
| --- | --- |
| FreeBSD `pkg-query(8)` | https://man.freebsd.org/cgi/man.cgi?query=pkg-query&sektion=8 |
| FreeBSD `freebsd-version(1)` | https://man.freebsd.org/cgi/man.cgi?query=freebsd-version&sektion=1 |
| FreeBSD `uname(1)` | https://man.freebsd.org/cgi/man.cgi?query=uname&sektion=1 |
| FreeBSD `sysctl(8)` | https://man.freebsd.org/cgi/man.cgi?query=sysctl&sektion=8 |
| FreeBSD `jail(8)` | https://man.freebsd.org/cgi/man.cgi?query=jail&sektion=8 |
| FreeBSD Releases | https://www.freebsd.org/releases/ |

`project/platform-matrix.yaml` marks `FreeBSD` as `not-yet-verified` with `evidence: null`. This offline parser contract verifies synthetic authorized snapshot parsing only and never promotes `project/platform-matrix.yaml` without isolated hardware evidence.

## 2. Authorization and Passive Discovery Boundary (ADR 0002)

The collector performs zero network calls, zero subprocess invocations, and zero live host-filesystem reads: it parses recorded JSON/text snapshots in memory only.

- **Explicit authorization required:** Every snapshot must carry `authorized: true` (boolean `True`). `authorized: false` fails closed with `status: "rejected"` (`code: "unauthorized_snapshot"`); missing `authorized` fails closed with `status: "malformed"` (`code: "missing_authorization"`).
- **Passive Phase 1 only:** `passive_only` is always `true` and `compute_opt_in_granted` is always `false`.
- Any compute-participation, package-mutation, jail-control, or active-probe key (`compute_opt_in`, `start_compute`, `attach_project`, `workload`, `benchmark`, `device_control`, `reboot`, `pkg_install`, `pkg_upgrade`, `pkg_delete`, `jail_create`, `jail_exec`, `service_restart`, `kldload`, `sysctl_write`, `scan_network`, `active_probe`) fails closed with `passive_discovery_violation` (`status: "rejected"`).
- Any credential-bearing key (`password`, `passwd`, `secret`, `private_key`, `api_key`, `auth_token`, `credentials`, `passphrase`, `ssh_key`) fails closed with `secret_present` (`status: "rejected"`) and is never echoed or stored.

## 3. Host vs Jail Execution Context

FreeBSD snapshots may originate from a physical/VM host (`security.jail.jailed = 0`) or from inside a jail (`security.jail.jailed = 1`).

| `jailed` signal | `jid` / `jail_name` consistency | `context_type` | Hardware catalog admissibility |
| --- | --- | --- | --- |
| `0` / `false` | `jid` absent or `0`, no `jail_name` | `host` | Admissible only if hardware profile & revision are approved |
| `1` / `true` | `jid > 0` (if present) | `jail` | Always `false` (`jail_context_cannot_claim_host_hardware`) |
| missing (`null` / omitted) | no conflicting jail signal | `unknown` | Always `false` (`unknown_execution_context`) |
| contradictory signals (`jailed` mismatch between `execution_context` and `sysctl`, `jailed: false` with `jid > 0` or `jail_name`, `jailed: true` with `jid == 0`) | any | `conflicting` | Always `false` (`jail_context_conflict`) |

Jails never infer or claim host physical hardware ownership. Jail instance identifiers (`jid`, `jail_name`) remain strictly scoped inside `user_data` (`observation.normalized_value.execution_context`) and never enter `catalog_projection`.

## 4. Kernel and Userland Separation vs `pkg` Inventory

FreeBSD separates base system kernel/userland (`freebsd-version -k`, `freebsd-version -u`, `uname -r`, `uname -m`, `uname -p`, `kern.osrevision`) from third-party `pkg` packages (`pkg query`).

### Base system (`base_system.kernel` and `base_system.userland`)

- `kernel` and `userland` are parsed into distinct sub-objects (`collection_surface: "base_system_kernel"` and `"base_system_userland"`), never merged into `packages`.
- Kernel/userland version strings parse release train (e.g., `14.2-RELEASE`), branch (`RELEASE`, `STABLE`, `CURRENT`, `RC`, `BETA`, `ALPHA`, `PRERELEASE`), and patch level (`-pN` when present, `null` when absent).
- **Approved FreeBSD release trains (`APPROVED_FREEBSD_RELEASES`):**
  - `13.3-RELEASE`
  - `13.4-RELEASE`
  - `14.1-RELEASE`
  - `14.2-RELEASE`
  - `14.3-RELEASE`
  - `15.0-RELEASE`
- Unlisted or pre-release/EOL trains (e.g., `12.4-RELEASE`, `14.2-STABLE`, `15.0-CURRENT`) stay explicit with `release_status: "unapproved"` and `software_catalog.os_admissible: false`.
- **Kernel vs userland skew:** When both kernel and userland releases are present and differ (e.g. post-`freebsd-update` pre-reboot or jail running an older userland on a newer host kernel), `kernel_userland_skew: true` and `quality.reasons` includes `"kernel_userland_version_skew"`. If userland major version exceeds kernel major version, `status` is `"conflicting"` (`"unsupported_userland_newer_than_kernel"`).
- **Unknown revisions preserved:** Base system `revision` (`kern.osrevision` / `osreldate` / `git_revision`) is preserved as `null` with `revision_status: "unknown"` and `inferred: false` whenever absent, empty, or `"unknown"`.

### `pkg` packages (`packages`)

- Accepts structured package objects or `pkg query` lines (`name\tversion\torigin[\tabi]` or `name|version|origin[|abi]`).
- Separates `product` (`name`), `version` (with optional `upstream_version`, `port_revision` from `_N`, `port_epoch` from `,E` — `null` when absent, never invented), and `origin` (`category/port`).
- **Unknown package origin rule:** Missing, empty, or `"unknown"` `origin` sets:
  - `origin: null`, `origin_status: "unknown_origin"`, `inferred: false` (never guessed from `product`/`name`)
  - `catalog_admissible: false`
  - `quality.reasons` includes `"unknown_package_origin"`
  - Package is placed in `catalog_projection.software_catalog.excluded_packages` rather than `admissible_packages`.
- Syntax-invalid origins (not matching `category/port`) set `origin: null`, `origin_status: "malformed_origin"`, `inferred: false`, `catalog_admissible: false`, and reason `"malformed_package_origin"`.

## 5. Hardware Snapshot and Unknown Revision Preservation

Hardware metadata (`maker`/`smbios.system.maker`, `product`/`smbios.system.product`, `revision`/`smbios.system.version`/`board_revision`, `hw.model`, `hw.ncpu`, `hw.physmem`) is evaluated against `APPROVED_HARDWARE_PROFILES` only when `context_type == "host"`.

- Missing or empty revision -> `revision_status: "missing_revision"`, `revision: null`, `inferred: false`.
- OEM placeholder revisions (`"To Be Filled By O.E.M."`, `"Not Specified"`, `"System Version"`, `"Default String"`, `"unknown"`, `"TBD"`, `"N/A"`, `"None"`) or unlisted revisions -> `revision_status: "unknown_revision"`, `revision: null`, `inferred: false` (raw string preserved in `raw_lineage`).
- Revisions are **never** inferred from `hw.model`, CPU string, memory size, or BIOS version.

## 6. Unit Identifier Suppression and Raw Lineage

Unit-identifying keys (`serial`, `serial_number`, `serial-number`, `smbios.system.serial`, `smbios.chassis.serial`, `smbios.planar.serial`, `kern.hostuuid`, `hostuuid`, `kern.hostid`, `hostid`, `machine_id`, `mac`, `mac_address`, `mac_addresses`, `hwaddr`, `ether`, `if_phys_address`, `hostname`, `host_name`, `kern.hostname`, `jail_hostname`, `ip_address`, `ip_addr`, plus `network_interfaces[*].address`) are suppressed across all input surfaces:

- Their values **never** appear in `observation`, `normalized_value`, `raw_lineage`, `catalog_projection`, or `errors`.
- Only their field paths are recorded in `suppressed_fields`.
- Raw payload lineage is preserved via `raw_payload_sha256` (SHA-256 of canonical input before suppression) plus verbatim non-sensitive raw fields in `raw_lineage`.

## 7. Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`)

- **`user_data` (`observation`)**: Conforms to `schemas/observations/v1.json` (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`, validated lowercase UUIDs for `source_id`, `device_id`, `observation_id`, and UTC `observed_at` / `ingested_at` with `ingested_at >= observed_at`).
- **`hardware_catalog` (`catalog_projection.hardware_catalog`)**: Unit-free hardware product metadata (`admissible`, `hardware_scope`, `manufacturer`, `product`, `revision`, `revision_status`, `inferred: false`, `arch`, `cpu_model`, `ncpu`, `physmem_mb`, `blocked_reason`).
- **`software_catalog` (`catalog_projection.software_catalog`)**: Unit-free FreeBSD base OS and `pkg` metadata (`admissible`, `os_admissible`, `packages_all_verified`, `os_family: "freebsd"`, `kernel_release`, `kernel_revision`, `kernel_revision_status`, `userland_release`, `userland_revision`, `userland_revision_status`, `kernel_userland_skew`, `arch`, `abi`, `admissible_packages`, `excluded_packages`).

## 8. Enforcement

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp14_parse_authorized_freebsd_package.py
```
