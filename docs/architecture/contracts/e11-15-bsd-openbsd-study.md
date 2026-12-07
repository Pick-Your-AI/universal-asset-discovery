# E11-15: OpenBSD Documented Inventory Interfaces Study & Go/No-Go Contract

Contract for `UAD-E11-WP15-T01` ([#786](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/786)).
Parent: `UAD-E11-WP15` ([#770](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/770)) · planned subtasks `UAD-E11-WP15-T01-ST01` ([#815](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/815)), `UAD-E11-WP15-T01-ST02` ([#816](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/816)).

Compares documented OpenBSD inventory and compute interfaces for an explicit **go/no-go** recommendation, publishes BSD-specific **supported / denied / unknown** fields with per-field **provenance**, verifies documented command and license sources against representative offline text, and enforces **no production registration from research**.

- Study evaluator: `collectors/bsd/openbsd-study/e11_wp15_openbsd_study.py` (Python 3.12+ standard library only, 100% offline)
- Synthetic fixtures: `collectors/bsd/openbsd-study/e11_wp15_openbsd_study_fixtures.json`
- Contract test suite: `tests/contracts/test_e11_wp15_compare_documented_openbsd_inven.py`

---

## 1. Pinned Primary Sources & No-Production-Registration Boundary

`project/platform-matrix.yaml` lists `OpenBSD` as **`not-yet-verified`** (`evidence: null`), and `docs/quality/platform-matrix.md` records `RTE-OPENBSD-NOTRUN` as `not_run`.

**Strict no-production-registration rule:** This research study does **not** promote `OpenBSD` in `project/platform-matrix.yaml`, does **not** set `hardware_catalog.admissible` or `software_catalog.admissible` to `true`, and fails closed (`research_registration_forbidden`) on any payload requesting production registration or matrix promotion (`register_production`, `promote_platform_matrix`, `production_registration`, `enable_production_collector`, or any `platform_matrix_status != "not-yet-verified"`).

| Source Key | Documented Primary Source (checked 2026-12-07 UTC) | License |
| --- | --- | --- |
| `openbsd_uname_1` | https://man.openbsd.org/uname.1 | `BSD-3-Clause` |
| `openbsd_sysctl_8` | https://man.openbsd.org/sysctl.8 | `BSD-3-Clause` |
| `openbsd_sysctl_2` | https://man.openbsd.org/sysctl.2 | `BSD-3-Clause` |
| `openbsd_pkg_info_1` | https://man.openbsd.org/pkg_info.1 | `ISC` |
| `openbsd_syspatch_8` | https://man.openbsd.org/syspatch.8 | `ISC` |
| `openbsd_dmesg_8` | https://man.openbsd.org/dmesg.8 | `BSD-3-Clause` |
| `openbsd_pcidump_8` | https://man.openbsd.org/pcidump.8 | `ISC` |
| `openbsd_usbdevs_8` | https://man.openbsd.org/usbdevs.8 | `BSD-2-Clause` |
| `openbsd_pledge_2` | https://man.openbsd.org/pledge.2 | `ISC` |
| `openbsd_unveil_2` | https://man.openbsd.org/unveil.2 | `ISC` |
| `openbsd_policy_html` | https://www.openbsd.org/policy.html | `ISC` |
| `openbsd_ports_mk_5` | https://man.openbsd.org/bsd.port.mk.5 | `ISC` |
| `osquery_license` | https://github.com/osquery/osquery/blob/master/LICENSE | `Apache-2.0 OR GPL-2.0-only` |
| `osquery_openbsd_issue` | https://github.com/osquery/osquery/issues/4703 | `Apache-2.0 OR GPL-2.0-only` |

---

## 2. Explicit Go/No-Go Comparison of Documented OpenBSD Interfaces

Overall verdict: **`conditional_go_passive_cli_study_only`** (`production_registration_allowed: false`). Only unprivileged read-only OpenBSD base CLI interfaces (`uname(1)`, allowlisted `sysctl(8)`, `pkg_info(1)`, `syspatch -l`) are **GO candidates** for future isolated F2/F3 collector prototyping; `osquery`/`Fleet` and BOINC/Folding@home compute are **NO-GO**.

| Interface ID | Command / API | Privilege | License | Go/No-Go Decision | Rationale |
| --- | --- | --- | --- | --- | --- |
| `openbsd_uname_sysctl_passive` | `uname -s -r -m -p`; `sysctl -n kern.* hw.*` | `unprivileged_user` | `BSD-3-Clause` | `go_candidate_passive_cli_study` | Unprivileged read-only OS release, arch, CPU, memory, and SMBIOS vendor/product; unit serial/UUID MIBs stay in `user_data`. |
| `openbsd_pkg_info_passive` | `pkg_info -q -a`; `pkg_info -I` | `unprivileged_user` | `ISC` | `go_candidate_passive_cli_study` | Reads `/var/db/pkg` without root under `ISC` licensing; emits stems, versions, and flavors cleanly. |
| `openbsd_syspatch_list_passive` | `syspatch -l` | `unprivileged_user` | `ISC` | `go_candidate_passive_cli_study` | Read-only base-system patch listing under `ISC`; mutating `syspatch` without `-l` fails closed. |
| `openbsd_dmesg_boot` | `dmesg`; `/var/run/dmesg.boot` | `unprivileged_or_restricted_0640` | `BSD-3-Clause` | `conditional_go_privileged_or_sanitized` | Exposes CPU/bus attachment text but embeds unit MACs/serials and may be restricted on hardened hosts. |
| `openbsd_pcidump_usbdevs` | `pcidump` (`/dev/pci*`); `usbdevs` (`/dev/usb*`) | `root_doas_or_operator_required` | `ISC` | `conditional_go_privileged_only` | Unprivileged execution fails with `Permission denied` on `/dev/pci*` and `/dev/usb*`; requires explicit privileged profile. |
| `openbsd_osquery_fleet` | `osqueryd` / `osqueryi` / `fleet-osquery` | `not_applicable` | `Apache-2.0 OR GPL-2.0-only` | `no_go_unsupported` | Upstream `osquery` does not support OpenBSD; FreeBSD/Linux parity is never inferred. |
| `openbsd_boinc_fah_compute` | `boinc_client` / `fahclient` | `separate_compute_opt_in_required` | `LGPL-3.0-or-later / Proprietary` | `no_go_write_or_compute_boundary` | ADR 0002 forbids compute execution from passive discovery; native OpenBSD runtimes are unverified. |
| `openbsd_write_and_escalation` | `sysctl key=val`, `pkg_add`, `pkg_delete`, `syspatch`, `fw_update`, `doas` | `root_doas_required` | `ISC` | `no_go_write_or_compute_boundary` | Mutating commands and escalation fail closed; future native implementation should drop privileges via `pledge(2)` and `unveil(2)`. |

---

## 3. BSD-Specific Supported, Denied, and Unknown Fields + Provenance

Every evaluated field is classified explicitly into `supported_fields`, `denied_fields`, or `unknown_fields` and paired with a provenance record (`field`, `classification`, `source_key`, `source_url`, `license_spdx`, `command_or_interface`, `privilege_context`, `observed_at`, `raw_payload_sha256`, `reason`). `denied` and `unknown` are never coerced to `false`, `0`, or `supported`.

- **Supported (unprivileged)**: `uname.sysname`, `uname.release`, `uname.version`, `uname.machine`, `uname.processor`, `sysctl.kern.ostype`, `sysctl.kern.osrelease`, `sysctl.kern.osversion`, `sysctl.kern.version`, `sysctl.hw.machine`, `sysctl.hw.model`, `sysctl.hw.ncpu`, `sysctl.hw.ncpuonline`, `sysctl.hw.physmem`, `sysctl.hw.usermem`, `sysctl.hw.vendor`, `sysctl.hw.product`, `sysctl.hw.version`, `packages.count`, `syspatch.installed_patches`.
- **Denied**: `sysctl.hw.serialno` / `sysctl.hw.uuid` when returning `Operation not permitted` / `Permission denied`, `pcidump_usbdevs` when `/dev/pci*` or `/dev/usb*` returns `Permission denied`, `dmesg.boot` when restricted, `syspatch.list` when requiring root, `osquery.openbsd_agent_execution` / `osquery.freebsd_parity_inference` (`unsupported_on_openbsd`), and all write/compute actions (`passive_discovery_violation`).
- **Unknown**: unlisted `sysctl` MIBs (`unlisted_mib`), missing `pkg_info` source (`missing_pkg_info_source`), missing/empty `dmesg` or `uname`, `NOASSERTION` / `NONE` / unrecognized license notices (`unknown_or_noassertion_license`), hardware PCB revisions, and `native_runtime_verified` (`not_yet_verified_no_isolated_openbsd_host`).

---

## 4. Documented Command & License Source Verification

The offline evaluator (`collectors/bsd/openbsd-study/e11_wp15_openbsd_study.py`) verifies representative offline text across:

- `parse_uname_text`, `parse_sysctl_text`, `parse_pkg_info_text`, `parse_syspatch_text`, `parse_dmesg_text`
- `evaluate_license_source` covering `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `MIT`, `Apache-2.0`, `Apache-2.0 OR GPL-2.0-only`, `GPL-2.0-only`, `GPL-3.0-only`, `LGPL-3.0-or-later`, `Proprietary`, `PERMIT_PACKAGE`, and `NOASSERTION` / `NONE` (`license_status: "unknown"`).

---

## 5. Three-Collection Isolation, Unit Suppression, and Passive Controls

1. **`user_data` (`observation`)**: Conforms to `schemas/observations/v1.json` (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`, validated UUIDs, UTC `observed_at <= ingested_at`, and `raw_payload_sha256`).
2. **Unit-identifier suppression**: `hw.serialno`, `hw.uuid`, `uname.nodename`, `serial_number`, `mac_address`, `lladdr`, `hostname`, `machine_id`, plus `dmesg` MAC/UUID/serial lines are excluded from `hardware_catalog` and `software_catalog`; only their paths are recorded in `suppressed_fields`. `_assert_no_unit_identifiers` raises `OpenBSDStudyError` on any leak.
3. **Fail-closed negative controls**: `SECRET_KEYS` fail closed (`secret_present`, never echoed); `PASSIVE_VIOLATION_KEYS` fail closed (`passive_discovery_violation`); `REGISTRATION_FORBIDDEN_KEYS` fail closed (`research_registration_forbidden`).

---

## 6. Offline Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp15_compare_documented_openbsd_inven.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
