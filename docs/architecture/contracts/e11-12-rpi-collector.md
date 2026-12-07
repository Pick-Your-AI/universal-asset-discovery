# E11-12: Raspberry Pi Approved OS and Board Metadata Collector Contract

Contract for `UAD-E11-WP12-T01` ([#783](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/783)).
Parent: `UAD-E11-WP12` ([#767](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/767)) · subtasks `UAD-E11-WP12-T01-ST01` ([#809](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/809)), `UAD-E11-WP12-T01-ST02` ([#810](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/810)).

Defines how `collectors/rpi/collector/` parses recorded Raspberry Pi OS and board metadata into `user_data` observation envelopes and unit-free `hardware_catalog` / `software_catalog` projections while normalizing board revisions strictly against an approved revision table, preserving raw lineage, suppressing serial/MAC identifiers, and keeping passive discovery separate from compute participation.

- Implementation: `collectors/rpi/collector/e11_wp12_rpi_collector.py` (Python 3.12+ standard library only)
- Synthetic fixtures: `collectors/rpi/collector/e11_wp12_rpi_fixtures.json`
- Contract suite: `tests/contracts/test_e11_wp12_parse_approved_os_board_metadata.py`

## 1. Pinned Platform References and Honesty Boundary

| Topic | Pinned reference (checked 2026-12-07 UTC) |
| --- | --- |
| Raspberry Pi revision codes | https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#raspberry-pi-revision-codes |
| Raspberry Pi device tree | https://www.raspberrypi.com/documentation/computers/configuration.html#device-trees-overlays-and-parameters |
| Freedesktop `os-release` | https://www.freedesktop.org/software/systemd/man/latest/os-release.html |
| Debian Multiarch (`arm64` / `armhf`) | https://wiki.debian.org/Multiarch/HOWTO |

`project/platform-matrix.yaml` marks `Raspberry Pi` as `not-yet-verified` with `evidence: null`. This offline parser contract verifies synthetic payload parsing only and does not promote `project/platform-matrix.yaml` without isolated hardware evidence.

## 2. Passive Discovery Boundary (ADR 0002)

The collector performs zero network calls, zero subprocess invocations, and zero live host-filesystem reads: it parses recorded JSON/text payloads in memory only.

- `passive_only` is always `true` and `compute_opt_in_granted` is always `false`.
- Any compute-participation, workload-control, firmware-write, or active-scan key (`compute_opt_in`, `start_compute`, `attach_project`, `workload`, `benchmark`, `device_control`, `reboot`, `overclock`, `eeprom_write`, `gpio_write`, `scan_network`, `active_probe`) fails closed with `passive_discovery_violation` (`status: "rejected"`).
- Any credential-bearing key (`password`, `passwd`, `secret`, `private_key`, `api_key`, `auth_token`, `credentials`, `passphrase`) fails closed with `secret_present` (`status: "rejected"`) and is never echoed or stored.

## 3. Approved Board Revision Table Policy

Board revisions are normalized **only** by exact lookup in `APPROVED_REVISION_TABLE` after canonicalizing hex formatting (`normalize_revision_code`: strip whitespace and optional `0x`, lowercase, strip leading zeros for >4-hex representations, 4-char zero-pad for old-style codes).

**Strict non-inference rule:** Unlisted hex revision codes (even when they follow Raspberry Pi's 32-bit bit-field layout) are **never** bitwise-decoded or guessed from `device_tree` or `cpuinfo.Model`. They return `revision_status: "unknown_revision"`, `inferred: false`, and `null` normalized board fields while retaining the raw revision string in `raw_lineage`.

| Revision code | Model | PCB | SoC | Memory (MB) | Manufacturer | Style |
| --- | --- | --- | --- | --- | --- | --- |
| `0010` | Raspberry Pi Model B+ | `1.2` | `BCM2835` | 512 | Sony UK | old |
| `a01041` | Raspberry Pi 2 Model B | `1.1` | `BCM2836` | 1024 | Sony UK | new |
| `a02082` | Raspberry Pi 3 Model B | `1.2` | `BCM2837` | 1024 | Sony UK | new |
| `a22082` | Raspberry Pi 3 Model B | `1.2` | `BCM2837` | 1024 | Embest | new |
| `a020d3` | Raspberry Pi 3 Model B+ | `1.3` | `BCM2837` | 1024 | Sony UK | new |
| `9020e0` | Raspberry Pi 3 Model A+ | `1.0` | `BCM2837` | 512 | Sony UK | new |
| `9000c1` | Raspberry Pi Zero W | `1.1` | `BCM2835` | 512 | Sony UK | new |
| `902120` | Raspberry Pi Zero 2 W | `1.0` | `BCM2837` | 512 | Sony UK | new |
| `b03111` | Raspberry Pi 4 Model B | `1.1` | `BCM2711` | 2048 | Sony UK | new |
| `c03114` | Raspberry Pi 4 Model B | `1.4` | `BCM2711` | 4096 | Sony UK | new |
| `d03114` | Raspberry Pi 4 Model B | `1.4` | `BCM2711` | 8192 | Sony UK | new |
| `d03115` | Raspberry Pi 4 Model B | `1.5` | `BCM2711` | 8192 | Sony UK | new |
| `c03130` | Raspberry Pi 400 | `1.0` | `BCM2711` | 4096 | Sony UK | new |
| `c04170` | Raspberry Pi 5 Model B | `1.0` | `BCM2712` | 4096 | Sony UK | new |
| `d04170` | Raspberry Pi 5 Model B | `1.0` | `BCM2712` | 8192 | Sony UK | new |

## 4. Device Tree Handling and Cross-Check

Only `model` and `compatible` are retained from `device_tree` (stripping trailing `\x00` NUL bytes from devicetree strings); `serial-number` is suppressed.

- **Missing device tree** (`device_tree: null` or `{}`): `device_tree_status` is `"missing"`, `device_tree_model` is `null`, `device_tree_compatible` is `[]`, `device_tree_board_match` is `"unverified"`, and `quality.reasons` records `"missing_device_tree"`. Values are never inferred from `cpuinfo` or OS metadata.
- **Revision vs device tree cross-check:** When both an approved revision and `device_tree.compatible` are present, the primary compatible string must match the board's `dt_compatible_prefixes` (`"matched"`). Contradictions set `device_tree_board_match: "mismatch"`, `quality.state: "conflicting"`, `status: "conflicting"`, and `hardware_catalog.admissible: false`.

## 5. Approved OS Release and Mixed Architecture Classification

### Approved OS release allowlist

Only allowlisted `os-release` keys (`ID`, `NAME`, `VERSION_ID`, `VERSION_CODENAME`, `PRETTY_NAME`, `ID_LIKE`) are retained from either a structured mapping or `/etc/os-release` text; unknown keys are recorded by path in `dropped_fields`.

| `ID` | Family | Approved `VERSION_ID` values |
| --- | --- | --- |
| `raspbian` | `debian` | `11`, `12`, `13` |
| `debian` | `debian` | `11`, `12`, `13` |
| `ubuntu` | `ubuntu` | `22.04`, `24.04` |

Unlisted distributions or versions remain explicit with `os_approval_status: "unapproved"` and `software_catalog.admissible: false` (never coerced to approved). Missing `os_release` sets `os_approval_status: "missing"`.

### Kernel and userspace architecture (mixed-architecture safety)

`kernel_arch` (`uname -m`) and `userspace_arch` (`dpkg --print-architecture` / ELF ABI) are always stored independently:

| `kernel_arch` | `userspace_arch` | `mixed_architecture` | `architecture_status` |
| --- | --- | --- | --- |
| `aarch64` / `arm64` | `arm64` / `aarch64` | `false` | `arm64` |
| `armv7l` / `armv7hl` / `armv6l` | `armhf` / `armv7l` / `armel` / `armv6l` | `false` | `armhf` |
| `aarch64` / `arm64` | `armhf` / `armv7l` / `armel` / `armv6l` | `true` | `mixed_64_kernel_32_userspace` |
| `armv7l` / `armv6l` | `arm64` / `aarch64` | `true` | `unsupported` |
| `x86_64`, `amd64`, `i386`, `riscv64`, etc. | any | `false` | `unsupported` |
| missing either side | any non-unsupported | `false` | `unknown` |

Mixed 64-bit kernel + 32-bit userspace (`mixed_64_kernel_32_userspace`) records `quality.reasons: [..., "mixed_architecture"]` and `status: "partial"` so downstream software inventory never misclassifies 32-bit `armhf` packages as 64-bit `arm64`.

## 6. Serial/MAC Suppression and Raw Lineage Preservation

Unit-identifying keys (`serial`, `serial_number`, `serial-number`, `cpu_serial`, `board_serial`, `mac`, `mac_address`, `mac_addresses`, `eth_mac`, `eth0_mac`, `wlan_mac`, `wlan0_mac`, `hwaddr`, `if_phys_address`, `machine_id`, `hostname`, `host_name`, plus `network_interfaces[*].address`) are suppressed across all input surfaces (structured dicts, raw `/proc/cpuinfo` text, `device_tree`, and `network_interfaces`):

- Their values **never** appear in `observation`, `normalized_value`, `raw_lineage`, `catalog_projection`, or `errors`.
- Only their field paths are recorded in `suppressed_fields`.
- Raw payload lineage is preserved via `raw_payload_sha256` (SHA-256 of canonical input before suppression) plus verbatim non-sensitive raw fields (`board_raw`, `device_tree_raw`, `os_release_raw`, `architecture_raw`, `dropped_fields`).

## 7. Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`)

- **`user_data` (`observation`)**: Conforms to `schemas/observations/v1.json` (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`, validated UUIDs for `source_id`, `device_id`, `observation_id`, and UTC `observed_at` / `ingested_at` with `ingested_at >= observed_at`).
- **`hardware_catalog` (`catalog_projection.hardware_catalog`)**: Unit-free product class metadata (`revision_code`, `revision_status`, `manufacturer`, `model`, `pcb_revision`, `soc`, `memory_mb`, `device_tree_board_match`, `inferred: false`). `admissible` is `true` only when `revision_status == "approved"` and `device_tree_board_match != "mismatch"`.
- **`software_catalog` (`catalog_projection.software_catalog`)**: Unit-free OS and architecture metadata (`os_id`, `name`, `version_id`, `version_codename`, `pretty_name`, `os_approval_status`, `kernel_arch`, `userspace_arch`, `kernel_bits`, `userspace_bits`, `mixed_architecture`, `architecture_status`). `admissible` is `true` only when `os_approval_status == "approved"` and `architecture_status != "unsupported"`.

## 8. Enforcement

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp12_parse_approved_os_board_metadata.py
```
