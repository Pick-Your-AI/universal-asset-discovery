# E11-16: NetBSD pkgsrc and Kernel Inventory Coverage Study

Contract for `UAD-E11-WP16-T01` ([#787](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/787)).
Parent: `UAD-E11-WP16` ([#771](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/771)) · subtasks `UAD-E11-WP16-T01-ST01` ([#817](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/817)), `UAD-E11-WP16-T01-ST02` ([#818](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/818)).

Determines NetBSD kernel, hardware, base-set, and `pkgsrc` inventory coverage **independently of FreeBSD, OpenBSD, DragonFlyBSD, and Linux**. Charts hardware and `pkgsrc` visibility across tested NetBSD `(osrelease, hw.machine, hw.machine_arch)` targets, enforces explicit `unknown` for any missing or permission-denied source, preserves raw payload lineage, suppresses unit-identifying fields from shared catalogs, and enforces passive Phase 1 discovery.

- Implementation: `collectors/bsd/netbsd-study/e11_wp16_netbsd_study.py` (Python 3.12+ standard library only)
- Synthetic fixtures: `tests/fixtures/uad/e11/bsd/netbsd-study/cases.json`
- Contract suite: `tests/contracts/test_e11_wp16_determine_pkgsrc_kernel_inventor.py`

---

## 1. Pinned Platform References and Honesty Boundary

| Topic | Pinned reference (checked 2026-12-07 UTC) |
| --- | --- |
| NetBSD `uname(1)` | https://man.netbsd.org/uname.1 |
| NetBSD `sysctl(7)` | https://man.netbsd.org/sysctl.7 |
| NetBSD `sysctl(8)` | https://man.netbsd.org/sysctl.8 |
| NetBSD `drvctl(8)` | https://man.netbsd.org/drvctl.8 |
| NetBSD `pcictl(8)` | https://man.netbsd.org/pcictl.8 |
| NetBSD `usbdevs(8)` | https://man.netbsd.org/usbdevs.8 |
| NetBSD `cpuctl(8)` | https://man.netbsd.org/cpuctl.8 |
| NetBSD `pkg_info(1)` | https://man.netbsd.org/pkg_info.1 |
| NetBSD `pkg_admin(1)` | https://man.netbsd.org/pkg_admin.1 |
| pkgsrc Guide | https://www.netbsd.org/docs/pkgsrc/ |
| NetBSD Ports & Architectures | https://www.netbsd.org/ports/ |

`project/platform-matrix.yaml` marks `NetBSD` as `not-yet-verified` with `evidence: null`, and `docs/platforms/support.md` records `CAP-NETBSD-UNVERIFIED` (`native_receipt: missing`). This offline study evaluates synthetic NetBSD fixtures only and **never** promotes `project/platform-matrix.yaml` without isolated F3 NetBSD hardware evidence.

### Independence from Other BSDs and osquery

- **No cross-BSD parity:** FreeBSD (`pkg`, `kenv`, `geom`), OpenBSD (`pkg_info` + `sysctl hw.sensors`), and DragonFlyBSD interfaces do not transfer to NetBSD. Payloads whose `kern.ostype` / `uname.sysname` identifies another BSD fail closed with `cross_bsd_parity_rejected`.
- **No osquery/Fleet parity assumed:** Upstream `osquery` `5.14.1` / `Fleet` `fleet-v4.62.0` provide no verified NetBSD collector parity (`osquery_parity_assumed: false`).

---

## 2. Tested Release and Architecture Coverage Matrix

Hardware and `pkgsrc` visibility is charted per `(osrelease, hw.machine, hw.machine_arch)` tuple. Notably, `hw.machine` (NetBSD port, e.g. `evbarm`) and `hw.machine_arch` (CPU ABI, e.g. `aarch64` vs `earmv7hf`) are tracked separately so 32-bit and 64-bit ARM packages and kernels are never conflated.

| `osrelease` | `hw.machine` (port) | `hw.machine_arch` (ABI) | Default `PKGDBDIR` | `machdep.dmi.*` | `fdt` | Matrix status |
| --- | --- | --- | --- | --- | --- | --- |
| `10.0` | `amd64` | `x86_64` | `/usr/pkg/pkgdb` | `supported` | `unsupported_on_arch` | Synthetic baseline tested (`not-yet-verified` native) |
| `10.1` | `evbarm` | `aarch64` | `/usr/pkg/pkgdb` | `unsupported_on_arch` | `supported` | Synthetic baseline tested (`not-yet-verified` native) |
| `10.0` | `evbarm` | `earmv7hf` | `/usr/pkg/pkgdb` | `unsupported_on_arch` | `supported` | Synthetic baseline tested (`not-yet-verified` native) |
| `9.4` | `amd64` | `x86_64` | `/var/db/pkg` | `supported` | `unsupported_on_arch` | Synthetic baseline tested (`not-yet-verified` native) |
| Any untested release or port (e.g. `sparc64`, `7.0`) | any | any | `unknown` | `unknown` | `unknown` | `unverified_target` (`inferred: false`, catalog `admissible: false`) |

---

## 3. Kernel and Hardware Inventory Capabilities (Pinned Doc / Fixture Pairs)

Every proposed capability below pairs a contract specification anchor with a pinned synthetic fixture case in `tests/fixtures/uad/e11/bsd/netbsd-study/cases.json`.

### Section 3.1: Kernel Identity (`kernel_identity_uname_sysctl`) <a id="section-3-1-kernel-identity"></a>
- **Surfaces:** `uname -s/-r/-m/-p/-v` and `sysctl` (`kern.ostype`, `kern.osrelease`, `kern.version`, `hw.machine`, `hw.machine_arch`).
- **Privileges:** Unprivileged read.
- **Pinned fixture:** `netbsd-10-0-amd64-full-baseline`.
- **Conflict/Missing rule:** Contradictions between `uname` and `sysctl`, or invalid port/arch pairings (such as `amd64` with `aarch64`), set `quality.state: "conflicting"` and `status: "conflicting"`.

### Section 3.2: CPU and Memory Sysctl (`hardware_cpu_memory_sysctl`) <a id="section-3-2-cpu-memory-sysctl"></a>
- **Surfaces:** `hw.model`, `hw.ncpu`, `hw.ncpuonline`, `hw.physmem64`, `hw.usermem64`, `hw.pagesize`.
- **Privileges:** Unprivileged read.
- **Pinned fixture:** `netbsd-10-0-amd64-cpu-memory-sysctl`.
- **Missing rule:** Omitted MIBs remain `null` and keep capability state `partial` or `unknown` without fabrication.

### Section 3.3: DMI / SMBIOS on x86 (`hardware_dmi_smbios_amd64`) <a id="section-3-3-dmi-smbios"></a>
- **Surfaces:** `machdep.dmi.system-vendor`, `system-product`, `system-version`, `board-vendor`, `board-product`, `board-version`, `bios-vendor`, `bios-version`.
- **Suppression:** `machdep.dmi.system-serial`, `system-uuid`, `board-serial`, and `chassis-serial` are unit-identifying and suppressed everywhere (paths recorded in `suppressed_fields`, values never stored or emitted).
- **Architecture boundary:** Marked `unsupported_on_arch` on `evbarm`.
- **Pinned fixture:** `netbsd-10-0-amd64-dmi-and-suppression`.

### Section 3.4: Flattened Device Tree on `evbarm` (`hardware_fdt_evbarm`) <a id="section-3-4-fdt-evbarm"></a>
- **Surfaces:** `fdt` (`model`, `compatible`) or `machdep.fdt.*` on `evbarm` (`aarch64` / `earmv7hf`).
- **Architecture boundary:** Marked `unsupported_on_arch` on `amd64` / `i386`. Missing FDT on `evbarm` resolves `unknown`.
- **Pinned fixture:** `netbsd-10-1-evbarm-aarch64-fdt`.

### Section 3.5: Autoconf Device Tree (`hardware_device_tree_drvctl`) <a id="section-3-5-drvctl-autoconf"></a>
- **Surfaces:** `drvctl -l` kernel autoconf parent/child attachment tree (`mainbus0`, `acpi0`, `pci0`, `nvme0`, etc.).
- **Privileges & refusal:** Requires `/dev/drvctl` read permission (`device_node_read`). `EACCES`/`EPERM` resolves `os_permission_limited` (never `unsupported` and never inferred empty).
- **Pinned fixture:** `netbsd-10-0-amd64-drvctl-permission-denied`.

### Section 3.6: PCI and USB Bus Enumeration (`hardware_pci_usb_bus_enumeration`) <a id="section-3-6-pci-usb-buses"></a>
- **Surfaces:** `pcictl pci0 list` (`/dev/pci*`) and `usbdevs` (`/dev/usb*`).
- **Privileges & refusal:** Permission denial on either device node resolves `os_permission_limited` (`pci_device_count` / `usb_device_count` remain `null`).
- **Pinned fixture:** `netbsd-10-0-amd64-pci-usb-permission-limited`.

---

## 4. pkgsrc and Base-OS Software Inventory Boundary

### Section 4.1: `pkg_info` Package Database (`pkgsrc_installed_pkg_info`) <a id="section-4-1-pkgsrc-pkg-info"></a>
- **Surfaces:** `pkg_info -X` (`pkg_summary(5)` stanzas) or structured `pkgsrc` inventory backed by `PKGDBDIR` (`/usr/pkg/pkgdb` in NetBSD 10.x / modern pkgsrc; `/var/db/pkg` in NetBSD 9.x).
- **Missing-source rule:** Missing `pkg_info` or missing `PKGDBDIR` keeps `pkgsrc_visibility: "unknown"`, `pkgsrc_package_count: null`, and `software_catalog.admissible: false` — **never** `0` installed packages.
- **Pinned fixture:** `netbsd-9-4-amd64-legacy-var-db-pkg`.

### Section 4.2: Optional `pkgin` Binary Package DB (`pkgsrc_binary_db_pkgin`) <a id="section-4-2-pkgin-optional"></a>
- **Surfaces:** `pkgin list` / `/var/db/pkgin/pkgin.db`.
- **Independence rule:** `pkgin` is optional; hosts using `pkg_add` or source `pkgsrc` builds may lack `pkgin`. Missing `pkgin` sets `pkgin_visibility: "unknown"` and **never** hides `pkg_info` packages or infers zero packages.
- **Pinned fixture:** `netbsd-10-0-evbarm-earmv7hf-missing-pkgin`.

### Section 4.3: Base System Sets vs `pkgsrc` (`base_system_sets_boundary`) <a id="section-4-3-base-sets-boundary"></a>
- **Boundary:** NetBSD base OS sets (`base`, `comp`, `etc`, `text`, tracked via `/etc/mtree/set.*`) are distinct from third-party `pkgsrc` packages (`base_vs_pkgsrc_separated: true`). Base binaries do not appear in `pkg_info`, and missing base set manifests keep `base_sets_visibility: "unknown"` while keeping missing `pkgsrc` sources explicitly `"unknown"`.
- **Pinned fixture:** `netbsd-10-0-amd64-missing-pkgdb-unknown`.

---

## 5. Passive Discovery Boundary, Suppression, and Three-Collection Separation

1. **Passive Phase 1 discovery (ADR 0002):**
   - Zero network calls, zero subprocess invocations, zero live host-filesystem reads.
   - Compute/control keys (`compute_opt_in`, `start_compute`, `attach_project`, `workload`, `benchmark`, `device_control`, `reboot`, `pkg_add`, `pkg_delete`, `pkgin_install`, `sysctl_write`, `drvctl_detach`, `active_probe`, `scan_network`) fail closed with `passive_discovery_violation` (`status: "rejected"`).
   - Credential-bearing keys (`password`, `passwd`, `secret`, `private_key`, `api_key`, `auth_token`, `credentials`, `passphrase`) fail closed with `secret_present` (`status: "rejected"`) and are never echoed.
   - Inactive consent (`consent_active: false`) fails closed with `consent_revoked` (`status: "rejected"`).
2. **Suppression & raw lineage:**
   - Unit identifiers (`serial`, `serial_number`, `system-serial`, `system-uuid`, `board-serial`, `chassis-serial`, `mac_address`, `lladdr`, `hwaddr`, `machine_id`, `hostid`, `hostname`, `network_interfaces[*].lladdr`) are suppressed across root fields, `sysctl`, `dmi`, `network_interfaces`, and `dmesg.raw_text`.
   - `raw_payload_sha256` preserves canonical pre-suppression payload lineage alongside `dropped_fields` and `suppressed_fields`.
3. **PostgreSQL three-collection separation:**
   - `user_data` (`observation`): conforms to `schemas/observations/v1.json` (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`, UTC `observed_at <= ingested_at`, explicit `quality`).
   - `hardware_catalog` & `software_catalog` (`catalog_projection`): strictly unit-free product/release/pkgsrc catalog records guarded by `_assert_no_unit_identifiers`.

---

## 6. Offline Verification

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp16_determine_pkgsrc_kernel_inventor.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
