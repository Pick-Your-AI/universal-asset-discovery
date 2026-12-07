# E11-13: ARM Embedded Adapter Profiles Contract (No Universal Package Probe)

Contract for `UAD-E11-WP13-T01` ([#784](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/784)).
Parent: `UAD-E11-WP13` ([#768](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/768)) · subtasks `UAD-E11-WP13-T01-ST01` ([#811](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/811)), `UAD-E11-WP13-T01-ST02` ([#812](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/812)).

Defines ARM embedded adapter profiles without a universal package probe, keeping **board**, **CPU ABI**, and **firmware/software** channels strictly separate, emitting explicit **capability-only** results for unsupported distributions, handling raw firmware targets without a package manager, and preserving ambiguous board states without speculative guessing.

- Implementation: `collectors/arm/embedded/e11_wp13_arm_embedded.py` (Python 3.12+ standard library only)
- Synthetic fixtures: `collectors/arm/embedded/e11_wp13_arm_embedded_fixtures.json`
- Contract suite: `tests/contracts/test_e11_wp13_define_arm_embedded_adapter_prof.py`

---

## 1. Pinned References and Platform Matrix Boundary

| Topic | Pinned reference (checked 2026-12-07 UTC) |
| --- | --- |
| ARM 64-bit Procedure Call Standard (AAPCS64) | https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst |
| ARM 32-bit Procedure Call Standard (AAPCS32) | https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst |
| Devicetree Specification | https://www.devicetree.org/specifications/ |
| Freedesktop `os-release` | https://www.freedesktop.org/software/systemd/man/latest/os-release.html |
| Debian Multiarch (`arm64` / `armhf`) | https://wiki.debian.org/Multiarch/HOWTO |

`project/platform-matrix.yaml` marks `Embedded devices` as `not-yet-verified` with `evidence: null`. This offline adapter profile contract validates synthetic payloads only and does not promote `project/platform-matrix.yaml` without isolated physical target evidence.

---

## 2. Three-Channel Separation & Non-Inference Invariant

Every observation separates three independent channels under `observation.normalized_value`:

1. **`board` channel**: Resolved strictly from `board.board_id` and `board.device_tree.compatible` against `APPROVED_BOARD_PROFILES` (`beaglebone-black`, `beaglebone-green`, `nxp-imx8mp-evk`, `nxp-imx8mp-var-dart`, `jetson-orin-nano-devkit`, `stm32mp157f-dk2`, `nrf52840-dk`).
   - **Ambiguous board rule:** Generic SoC-only compatibles (`ti,am335x-bone`, `ti,am33xx`, `fsl,imx8mp`) without a disambiguating board-specific compatible or matching `board_id`, multiple matching specific board compatibles, or a `board_id` contradicting `device_tree.compatible` resolve as `board_status: "ambiguous"`, `board_id: null`, `model: null`, `soc: null`, `vendor: null`, `inferred: false`, and populate `candidate_board_ids` (`hardware_catalog.admissible: false`, `status: "conflicting"`).
2. **`cpu_abi` channel (ARM32 vs ARM64)**: Normalized strictly via `APPROVED_CPU_ABIS`.
   - **ARM64 (`arch_family: "arm64"`, 64-bit, `AArch64`)**: `aarch64`, `arm64`, `aarch64-linux-gnu`, `aarch64-linux-musl`, `aarch64-none-elf`, `aarch64_be`.
   - **ARM32 (`arch_family: "arm32"`, 32-bit, `AArch32`)**: `armhf` / `armv7l-eabihf` / `arm-linux-gnueabihf` / `armv7hl`, `armel` / `armv7l-eabi` / `armv7l` / `arm-linux-gnueabi`, `armv6l` / `armv6l-eabihf`, `arm-none-eabi`, `arm-none-eabihf`.
   - **Mixed kernel/userspace ABI**: 64-bit ARM64 kernel + 32-bit ARM32 userspace resolves explicitly as `cpu_abi_status: "mixed_arm64_kernel_arm32_userspace"`, `arch_family: "arm32"`, `bitness: 32`, `mixed_abi: true`, `status: "partial"`. Reverse 32-bit kernel + 64-bit userspace and non-ARM architectures (`x86_64`, `riscv64`, `mips`, etc.) resolve as `cpu_abi_status: "unsupported"`.
   - **No cross-ABI parity & no cross-channel inference**: `cross_abi_parity` and `inferred` are always `false`. Board identity never infers CPU ABI, and CPU ABI never infers board identity or distribution.
   - **Board vs CPU ABI cross-check**: When a resolved board does not support the observed `arch_family` (e.g., ARM32-only `beaglebone-black` paired with `aarch64`), `quality.reasons` records `"board_cpu_abi_mismatch"` and both `hardware_catalog.admissible` and `software_catalog.admissible` are `false`.
3. **`firmware_software` channel**: Separates `firmware` (`firmware_format`, `firmware_version`, `bootloader`, `bootloader_version`, `rtos`, `build_id`, `image_sha256`) from `software` (`distribution`, `version_id`, `package_manager`, `packages`) and selects an explicit adapter profile.

---

## 3. Adapter Profiles Without a Universal Package Probe

No adapter profile probes arbitrary package managers across targets (`universal_package_probe: false`, `package_probe_attempted: false` on every result).

| Adapter Profile ID | Channel Kind | Distributions | Package Manager | Package Inventory |
| --- | --- | --- | --- | --- |
| `arm-linux-dpkg` | `os_package_manager` | `debian`, `ubuntu`, `armbian` | `dpkg` | `observed` (when declared) |
| `arm-linux-opkg` | `os_package_manager` | `openwrt` | `opkg` | `observed` (when declared) |
| `arm-linux-apk` | `os_package_manager` | `alpine` | `apk` | `observed` (when declared) |
| `arm-embedded-yocto-manifest` | `embedded_image_manifest` | `yocto`, `poky` | `none` | `unavailable` |
| `arm-embedded-buildroot-manifest` | `embedded_image_manifest` | `buildroot` | `none` | `unavailable` |
| `arm-raw-firmware-only` | `raw_firmware` | `raw_firmware`, `zephyr`, `freertos`, `bare_metal` | `none` | `unavailable` |
| `arm-embedded-capability-only` | `capability_only` | unsupported / unrecognized / missing | `unsupported` / `none` | `unsupported` / `unavailable` |

### Raw Firmware Without Package Manager

Targets running RTOS or bare-metal firmware (`zephyr`, `freertos`, `raw_firmware`, `bare_metal`) or Yocto/Buildroot image manifests with `package_manager: "none"` set `collection_mode: "firmware_only"`, retain verified `firmware` metadata, set `package_inventory_status: "unavailable"`, emit `packages: []`, and record `quality.reasons: [..., "no_package_manager"]` without running any package probe.

### Unsupported Distributions Emit Capability-Only Result

When `software.distribution` or `os_release.ID` is unrecognized/unsupported (or omitted without raw firmware metadata):

- The adapter emits `status: "capability_only"`, `collection_mode: "capability_only"`, and selects `arm-embedded-capability-only`.
- `capabilities` reports each channel's availability independently (`board_identification`, `cpu_abi_identification`, `firmware_metadata`, `package_inventory: "unsupported"`, `universal_package_probe: false`).
- Any unverified `packages` supplied on an unsupported distribution are dropped from `normalized_value.firmware_software.software.packages` (`[]`) and `software_catalog.admissible` stays `false`, while independent `board` and `cpu_abi` channels remain usable for `hardware_catalog` when valid.

---

## 4. Passive Phase 1 Boundary, Suppression, and Three-Collection Isolation

- **Fail-closed violations (`status: "rejected"`)**:
  - Universal probe requests (`universal_package_probe`, `probe_all_package_managers`, `auto_probe_packages` when not `false`) fail closed with `universal_package_probe_prohibited`.
  - Compute/control/write keys (`compute_opt_in`, `start_compute`, `attach_project`, `workload`, `benchmark`, `device_control`, `reboot`, `flash_firmware`, `firmware_write`, `eeprom_write`, `gpio_write`, `jtag_write`, `swd_write`, `scan_network`, `active_probe`) fail closed with `passive_discovery_violation`.
  - Credential-bearing keys (`password`, `passwd`, `secret`, `private_key`, `api_key`, `auth_token`, `credentials`, `passphrase`, `signing_key`) fail closed with `secret_present` and are never echoed.
- **Unit-identifier suppression**: `serial`, `serial_number`, `serial-number`, `cpu_serial`, `board_serial`, `chip_id`, `die_id`, `unique_id`, `mac`, `mac_address`, `mac_addresses`, `eth_mac`, `eth0_mac`, `wlan_mac`, `wlan0_mac`, `hwaddr`, `if_phys_address`, `machine_id`, `hostname`, `host_name`, and `network_interfaces[*].address` are suppressed across all surfaces; only their paths are listed in `suppressed_fields`, while `raw_payload_sha256` preserves cryptographic lineage.
- **PostgreSQL three-collection separation**:
  - `user_data` (`observation`): conforms to `schemas/observations/v1.json` (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`, validated UUIDs, UTC `ingested_at >= observed_at`).
  - `hardware_catalog` & `software_catalog` (`catalog_projection`): strictly unit-free; guarded by `_assert_no_unit_identifiers`.

---

## 5. Offline Verification

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp13_define_arm_embedded_adapter_prof.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
