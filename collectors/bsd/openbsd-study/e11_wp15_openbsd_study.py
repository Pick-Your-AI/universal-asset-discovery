"""OpenBSD documented inventory interface study & go/no-go evaluator (Python 3.12+ stdlib only).

Implements UAD-E11-WP15-T01 (#786):
- Compares documented OpenBSD inventory interfaces (``uname``, ``sysctl``,
  ``pkg_info``, ``syspatch -l``, ``dmesg``, ``pcidump``, ``usbdevs``, plus
  cross-platform ``osquery``/``Fleet`` and ``BOINC``/``Folding@home`` candidates)
  for an explicit go/no-go decision.
- Evaluates documented command and license sources against representative
  offline text.
- Publishes BSD-specific ``supported_fields``, ``denied_fields``, and
  ``unknown_fields`` with per-field provenance while never coercing
  ``denied`` or ``unknown`` to ``false``, ``0``, or ``supported``.
- Enforces **no production registration from research**:
  ``production_registration_allowed`` is always ``False``,
  ``platform_matrix_status`` stays ``"not-yet-verified"``, and any attempt to
  promote ``project/platform-matrix.yaml`` or register a production collector
  fails closed.
- Enforces PostgreSQL three-collection separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``), suppresses unit-identifying
  values (``hw.serialno``, ``hw.uuid``, MAC/lladdr, hostname) from shared
  catalogs, preserves ``raw_payload_sha256`` lineage, and enforces ADR 0002
  passive-only boundaries.

Zero network, subprocess, or live host-filesystem probing is performed.
"""
from __future__ import annotations

from collections.abc import Mapping
import copy
from datetime import datetime
import hashlib
import json
import re
from typing import Any
import uuid

CONTRACT_ID = "uad.e11.bsd.openbsd-study"
WORK_ITEM_ID = "UAD-E11-WP15-T01"
PARENT_WORK_ITEM_ID = "UAD-E11-WP15"
SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "openbsd-study-1.0.0"
DEFAULT_SOURCE_ID = "e1115000-0000-4000-8000-000000000015"
PINNED_PLATFORM_MATRIX_STATUS = "not-yet-verified"
PINNED_CHECKED_UTC = "2026-12-07T00:00:00Z"

#: Pinned primary OpenBSD and upstream documentation / license sources.
PINNED_SOURCES: dict[str, dict[str, str]] = {
    "openbsd_uname_1": {
        "title": "OpenBSD uname(1) manual page",
        "url": "https://man.openbsd.org/uname.1",
        "license_spdx": "BSD-3-Clause",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_sysctl_8": {
        "title": "OpenBSD sysctl(8) manual page",
        "url": "https://man.openbsd.org/sysctl.8",
        "license_spdx": "BSD-3-Clause",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_sysctl_2": {
        "title": "OpenBSD sysctl(2) system call manual page",
        "url": "https://man.openbsd.org/sysctl.2",
        "license_spdx": "BSD-3-Clause",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_pkg_info_1": {
        "title": "OpenBSD pkg_info(1) manual page",
        "url": "https://man.openbsd.org/pkg_info.1",
        "license_spdx": "ISC",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_syspatch_8": {
        "title": "OpenBSD syspatch(8) manual page",
        "url": "https://man.openbsd.org/syspatch.8",
        "license_spdx": "ISC",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_dmesg_8": {
        "title": "OpenBSD dmesg(8) manual page",
        "url": "https://man.openbsd.org/dmesg.8",
        "license_spdx": "BSD-3-Clause",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_pcidump_8": {
        "title": "OpenBSD pcidump(8) manual page",
        "url": "https://man.openbsd.org/pcidump.8",
        "license_spdx": "ISC",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_usbdevs_8": {
        "title": "OpenBSD usbdevs(8) manual page",
        "url": "https://man.openbsd.org/usbdevs.8",
        "license_spdx": "BSD-2-Clause",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_pledge_2": {
        "title": "OpenBSD pledge(2) manual page",
        "url": "https://man.openbsd.org/pledge.2",
        "license_spdx": "ISC",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_unveil_2": {
        "title": "OpenBSD unveil(2) manual page",
        "url": "https://man.openbsd.org/unveil.2",
        "license_spdx": "ISC",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_policy_html": {
        "title": "OpenBSD Copyright & License Policy",
        "url": "https://www.openbsd.org/policy.html",
        "license_spdx": "ISC",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "openbsd_ports_mk_5": {
        "title": "OpenBSD bsd.port.mk(5) manual page (PERMIT_PACKAGE)",
        "url": "https://man.openbsd.org/bsd.port.mk.5",
        "license_spdx": "ISC",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "osquery_license": {
        "title": "osquery upstream LICENSE (Apache-2.0 OR GPL-2.0-only)",
        "url": "https://github.com/osquery/osquery/blob/master/LICENSE",
        "license_spdx": "Apache-2.0 OR GPL-2.0-only",
        "checked_utc": PINNED_CHECKED_UTC,
    },
    "osquery_openbsd_issue": {
        "title": "osquery OpenBSD support status tracking issue #4703",
        "url": "https://github.com/osquery/osquery/issues/4703",
        "license_spdx": "Apache-2.0 OR GPL-2.0-only",
        "checked_utc": PINNED_CHECKED_UTC,
    },
}

GO_NOGO_DECISIONS = frozenset({
    "go_candidate_passive_cli_study",
    "conditional_go_privileged_or_sanitized",
    "conditional_go_privileged_only",
    "no_go_unsupported",
    "no_go_write_or_compute_boundary",
})

#: Safe read-only sysctl MIBs readable by an unprivileged OpenBSD user.
UNPRIVILEGED_SYSCTL_ALLOWLIST: frozenset[str] = frozenset({
    "kern.ostype",
    "kern.osrelease",
    "kern.osversion",
    "kern.version",
    "kern.boottime",
    "hw.machine",
    "hw.model",
    "hw.ncpu",
    "hw.ncpuonline",
    "hw.physmem",
    "hw.usermem",
    "hw.pagesize",
    "hw.vendor",
    "hw.product",
    "hw.version",
    "hw.cpuspeed",
})

#: Unit-identifying sysctl MIBs that are user_data_only and may be privilege-limited.
PRIVILEGE_OR_UNIT_SYSCTL_MIBS: frozenset[str] = frozenset({
    "hw.serialno",
    "hw.uuid",
    "kern.hostname",
    "kern.hostid",
})

#: Documented OpenBSD inventory and compute candidate interfaces compared for go/no-go.
DOCUMENTED_INTERFACES: tuple[dict[str, Any], ...] = (
    {
        "interface_id": "openbsd_uname_sysctl_passive",
        "category": "os_kernel_and_hardware_mib",
        "command_or_api": "uname -s -r -m -p; sysctl -n kern.* hw.*",
        "privilege_required": "unprivileged_user",
        "license_spdx": "BSD-3-Clause",
        "license_compatibility": "compatible_clean_room_cli",
        "source_key": "openbsd_sysctl_8",
        "supported_fields": (
            "uname.sysname",
            "uname.release",
            "uname.machine",
            "uname.processor",
            "sysctl.kern.ostype",
            "sysctl.kern.osrelease",
            "sysctl.kern.osversion",
            "sysctl.kern.version",
            "sysctl.hw.machine",
            "sysctl.hw.model",
            "sysctl.hw.ncpu",
            "sysctl.hw.ncpuonline",
            "sysctl.hw.physmem",
            "sysctl.hw.usermem",
            "sysctl.hw.vendor",
            "sysctl.hw.product",
            "sysctl.hw.version",
        ),
        "denied_fields": (
            "sysctl.hw.serialno_if_eperm",
            "sysctl.hw.uuid_if_eperm",
            "sysctl.write_mutation",
        ),
        "unknown_fields": (
            "hardware_board_pcb_revision",
            "unlisted_sysctl_mibs",
            "native_runtime_verified",
        ),
        "go_nogo_decision": "go_candidate_passive_cli_study",
        "go_nogo_rationale": (
            "Unprivileged read-only uname(1) and allowlisted sysctl(8) MIBs provide "
            "base OS release, architecture, CPU, memory, and SMBIOS vendor/product "
            "under permissive BSD-3-Clause base tools; unit serial/UUID MIBs stay in user_data."
        ),
    },
    {
        "interface_id": "openbsd_pkg_info_passive",
        "category": "package_inventory",
        "command_or_api": "pkg_info -q -a; pkg_info -I",
        "privilege_required": "unprivileged_user",
        "license_spdx": "ISC",
        "license_compatibility": "compatible_clean_room_cli",
        "source_key": "openbsd_pkg_info_1",
        "supported_fields": (
            "packages[].package_id",
            "packages[].stem",
            "packages[].version",
            "packages[].flavor",
            "packages[].summary",
        ),
        "denied_fields": (
            "pkg_add_install",
            "pkg_delete_remove",
        ),
        "unknown_fields": (
            "packages[].license_if_unannotated",
            "ports_permit_package_if_absent",
            "native_runtime_verified",
        ),
        "go_nogo_decision": "go_candidate_passive_cli_study",
        "go_nogo_rationale": (
            "pkg_info(1) reads /var/db/pkg without root under ISC licensing and emits "
            "deterministic package stems, versions, and flavors for software_catalog "
            "while leaving installation links in user_data."
        ),
    },
    {
        "interface_id": "openbsd_syspatch_list_passive",
        "category": "patch_inventory",
        "command_or_api": "syspatch -l",
        "privilege_required": "unprivileged_user",
        "license_spdx": "ISC",
        "license_compatibility": "compatible_clean_room_cli",
        "source_key": "openbsd_syspatch_8",
        "supported_fields": (
            "syspatch.installed_patches[]",
        ),
        "denied_fields": (
            "syspatch.apply_patches",
            "syspatch.revert_patches",
        ),
        "unknown_fields": (
            "syspatch.unapplied_upstream_errata",
            "native_runtime_verified",
        ),
        "go_nogo_decision": "go_candidate_passive_cli_study",
        "go_nogo_rationale": (
            "syspatch -l lists installed base-system binary patches read-only under ISC; "
            "mutating syspatch invocations without -l require root and fail closed."
        ),
    },
    {
        "interface_id": "openbsd_dmesg_boot",
        "category": "boot_log",
        "command_or_api": "dmesg; /var/run/dmesg.boot",
        "privilege_required": "unprivileged_or_restricted_0640",
        "license_spdx": "BSD-3-Clause",
        "license_compatibility": "compatible_clean_room_cli",
        "source_key": "openbsd_dmesg_8",
        "supported_fields": (
            "dmesg.kernel_banner",
            "dmesg.cpu_attach_lines",
            "dmesg.memory_summary",
            "dmesg.bus_attach_lines",
        ),
        "denied_fields": (
            "dmesg.raw_mac_addresses",
            "dmesg.raw_unit_serials",
            "dmesg.restricted_msgbuf_when_denied",
        ),
        "unknown_fields": (
            "dmesg.runtime_hotplug_if_truncated",
            "native_runtime_verified",
        ),
        "go_nogo_decision": "conditional_go_privileged_or_sanitized",
        "go_nogo_rationale": (
            "Boot dmesg exposes CPU/device attachment lines but frequently embeds MAC "
            "addresses or serials and can be mode-restricted on hardened hosts; requires "
            "mandatory unit-identifier suppression and explicit denied handling."
        ),
    },
    {
        "interface_id": "openbsd_pcidump_usbdevs",
        "category": "hardware_bus_probe",
        "command_or_api": "pcidump (/dev/pci*); usbdevs (/dev/usb*)",
        "privilege_required": "root_doas_or_operator_required",
        "license_spdx": "ISC",
        "license_compatibility": "compatible_clean_room_cli",
        "source_key": "openbsd_pcidump_8",
        "supported_fields": (
            "pci_devices[].vendor_id_when_authorized",
            "pci_devices[].device_id_when_authorized",
            "usb_devices[].vendor_id_when_authorized",
            "usb_devices[].product_id_when_authorized",
        ),
        "denied_fields": (
            "dev_pci_config_space_unprivileged",
            "dev_usb_nodes_unprivileged",
            "pcidump_hex_dump_write_or_raw_registers",
        ),
        "unknown_fields": (
            "pci_usb_topology_when_unprivileged",
            "hardware_board_pcb_revision",
            "native_runtime_verified",
        ),
        "go_nogo_decision": "conditional_go_privileged_only",
        "go_nogo_rationale": (
            "pcidump(8) and usbdevs(8) open /dev/pci* and /dev/usb* which fail with "
            "Permission denied for unprivileged users; usable only under an explicitly "
            "approved privileged read-only profile in isolated F2/F3 testing."
        ),
    },
    {
        "interface_id": "openbsd_osquery_fleet",
        "category": "cross_platform_agent",
        "command_or_api": "osqueryd / osqueryi / fleet-osquery",
        "privilege_required": "not_applicable",
        "license_spdx": "Apache-2.0 OR GPL-2.0-only",
        "license_compatibility": "out_of_process_only_if_supported_but_unsupported_os",
        "source_key": "osquery_openbsd_issue",
        "supported_fields": (),
        "denied_fields": (
            "osquery.openbsd_agent_execution",
            "osquery.freebsd_parity_inference",
        ),
        "unknown_fields": (
            "osquery.unofficial_local_ports_unverified",
        ),
        "go_nogo_decision": "no_go_unsupported",
        "go_nogo_rationale": (
            "Upstream osquery does not support OpenBSD (supports Windows, macOS, Linux; "
            "FreeBSD deprecated/dropped). FreeBSD or Linux parity MUST NOT be inferred."
        ),
    },
    {
        "interface_id": "openbsd_boinc_fah_compute",
        "category": "compute_runtime",
        "command_or_api": "boinc_client / fahclient",
        "privilege_required": "separate_compute_opt_in_required",
        "license_spdx": "LGPL-3.0-or-later / Proprietary",
        "license_compatibility": "copyleft_or_proprietary_blocked_without_opt_in",
        "source_key": "openbsd_policy_html",
        "supported_fields": (),
        "denied_fields": (
            "compute.workload_start",
            "compute.project_attach",
            "compute.benchmark_execute",
            "compute.resource_ceiling_write",
        ),
        "unknown_fields": (
            "compute.openbsd_gpu_driver_support",
            "compute.native_client_availability",
        ),
        "go_nogo_decision": "no_go_write_or_compute_boundary",
        "go_nogo_rationale": (
            "ADR 0002 forbids compute participation or scheduling from passive discovery; "
            "native OpenBSD BOINC/Folding@home runtimes are also unverified/unsupported."
        ),
    },
    {
        "interface_id": "openbsd_write_and_escalation",
        "category": "write_or_escalation",
        "command_or_api": "sysctl key=val; pkg_add; pkg_delete; syspatch; fw_update; doas",
        "privilege_required": "root_doas_required",
        "license_spdx": "ISC",
        "license_compatibility": "write_control_prohibited_by_passive_contract",
        "source_key": "openbsd_pledge_2",
        "supported_fields": (),
        "denied_fields": (
            "sysctl.write",
            "pkg.install_or_delete",
            "syspatch.apply_or_revert",
            "fw_update.write",
            "doas.privilege_escalation",
        ),
        "unknown_fields": (),
        "go_nogo_decision": "no_go_write_or_compute_boundary",
        "go_nogo_rationale": (
            "Passive discovery excludes all system configuration writes, package mutations, "
            "firmware updates, and privilege escalation; future collector binary must apply "
            "pledge(2) and unveil(2) read-only constraints."
        ),
    },
)

INTERFACE_BY_ID: dict[str, dict[str, Any]] = {
    item["interface_id"]: item for item in DOCUMENTED_INTERFACES
}

#: License classification table for offline license-source verification.
LICENSE_CLASSIFICATION: dict[str, dict[str, str]] = {
    "ISC": {
        "status": "compatible",
        "category": "permissive",
        "clean_room_cli": "allowed_with_notice",
        "linked_or_bundled": "allowed_with_notice",
    },
    "BSD-2-Clause": {
        "status": "compatible",
        "category": "permissive",
        "clean_room_cli": "allowed_with_notice",
        "linked_or_bundled": "allowed_with_notice",
    },
    "BSD-3-Clause": {
        "status": "compatible",
        "category": "permissive",
        "clean_room_cli": "allowed_with_notice",
        "linked_or_bundled": "allowed_with_notice",
    },
    "MIT": {
        "status": "compatible",
        "category": "permissive",
        "clean_room_cli": "allowed_with_notice",
        "linked_or_bundled": "allowed_with_notice",
    },
    "Apache-2.0": {
        "status": "compatible",
        "category": "permissive",
        "clean_room_cli": "allowed_with_notice",
        "linked_or_bundled": "allowed_with_notice",
    },
    "Apache-2.0 OR GPL-2.0-only": {
        "status": "conditional_out_of_process_only",
        "category": "dual_permissive_or_copyleft",
        "clean_room_cli": "allowed_under_apache_2_0_or_out_of_process",
        "linked_or_bundled": "review_required_select_apache_2_0",
    },
    "GPL-2.0-only": {
        "status": "copyleft_isolated_only",
        "category": "strong_copyleft",
        "clean_room_cli": "out_of_process_only_no_linking",
        "linked_or_bundled": "blocked_copyleft_obligation",
    },
    "GPL-3.0-only": {
        "status": "copyleft_isolated_only",
        "category": "strong_copyleft",
        "clean_room_cli": "out_of_process_only_no_linking",
        "linked_or_bundled": "blocked_copyleft_obligation",
    },
    "LGPL-3.0-or-later": {
        "status": "copyleft_isolated_only",
        "category": "weak_copyleft",
        "clean_room_cli": "out_of_process_only_no_linking",
        "linked_or_bundled": "blocked_pending_license_gate",
    },
    "Proprietary": {
        "status": "denied_redistribution",
        "category": "proprietary",
        "clean_room_cli": "blocked_without_explicit_approval",
        "linked_or_bundled": "blocked_proprietary",
    },
    "NOASSERTION": {
        "status": "unknown",
        "category": "unknown",
        "clean_room_cli": "unknown_requires_human_review",
        "linked_or_bundled": "blocked_unknown_license",
    },
    "NONE": {
        "status": "unknown",
        "category": "unknown",
        "clean_room_cli": "unknown_requires_human_review",
        "linked_or_bundled": "blocked_unknown_license",
    },
}

#: Keys that violate passive Phase 1 discovery (fail closed).
PASSIVE_VIOLATION_KEYS: frozenset[str] = frozenset({
    "compute_opt_in",
    "start_compute",
    "attach_project",
    "workload",
    "benchmark",
    "device_control",
    "reboot",
    "syspatch_apply",
    "syspatch_revert",
    "pkg_add",
    "pkg_delete",
    "fw_update",
    "sysctl_write",
    "doas_escalate",
    "scan_network",
    "active_probe",
})

#: Keys that attempt to promote research into production registration (fail closed).
REGISTRATION_FORBIDDEN_KEYS: frozenset[str] = frozenset({
    "register_production",
    "promote_platform_matrix",
    "production_registration",
    "enable_production_collector",
})

#: Credential-bearing keys that fail closed and must never be echoed or stored.
SECRET_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "private_key",
    "api_key",
    "auth_token",
    "access_token",
    "credentials",
    "passphrase",
    "doas_password",
})

#: Unit-identifying field names restricted strictly to user_data and suppressed from catalogs.
UNIT_IDENTIFIER_KEYS: frozenset[str] = frozenset({
    "serial",
    "serial_number",
    "serial-number",
    "hw.serialno",
    "hw_serialno",
    "hw.uuid",
    "hw_uuid",
    "hostid",
    "kern.hostid",
    "mac",
    "mac_address",
    "mac_addresses",
    "lladdr",
    "hwaddr",
    "hostname",
    "host_name",
    "kern.hostname",
    "machine_id",
    "device_id",
    "tenant_id",
    "source_id",
    "observation_id",
    "unit_serial",
})

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_UUID_INLINE_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_DMESG_SERIAL_RE = re.compile(
    r"(?i)\b(?:serial(?:\s*(?:no|number))?|s/n)\s*[:=]\s*([A-Za-z0-9._-]+)"
)
_PKG_LINE_RE = re.compile(
    r"^(?P<pkg>[A-Za-z0-9_+.,-]+)-(?P<ver>[0-9][A-Za-z0-9_.v]*(?:p[0-9]+)?)"
    r"(?:-(?P<flavor>[A-Za-z0-9_+-]+))?(?:\s+(?P<comment>.*))?$"
)
_SYSPATCH_RE = re.compile(r"^(?:(?P<release>[0-9]+(?:_[0-9]+)?)[_-])?(?P<patch>[0-9]{3}_[A-Za-z0-9_]+)$")


class OpenBSDStudyError(ValueError):
    """Raised when an OpenBSD study contract boundary is violated."""


def _canonical_json_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _validate_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(_UUID_RE.fullmatch(value))


def _parse_utc_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


def _scan_forbidden_keys(
    obj: Any,
    *,
    path: str = "",
) -> tuple[list[str], list[str], list[str]]:
    """Return (secret_paths, passive_violation_paths, registration_paths) recursively."""
    secrets: list[str] = []
    passive: list[str] = []
    reg: list[str] = []

    if isinstance(obj, Mapping):
        for raw_key, val in obj.items():
            key = str(raw_key)
            key_lower = key.lower()
            cur_path = f"{path}.{key}" if path else key
            if key_lower in SECRET_KEYS:
                secrets.append(cur_path)
            if key_lower in PASSIVE_VIOLATION_KEYS and val not in (None, False, "", [], {}):
                passive.append(cur_path)
            if key_lower in REGISTRATION_FORBIDDEN_KEYS and val not in (None, False, "", [], {}):
                reg.append(cur_path)
            s2, p2, r2 = _scan_forbidden_keys(val, path=cur_path)
            secrets.extend(s2)
            passive.extend(p2)
            reg.extend(r2)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            cur_path = f"{path}[{idx}]"
            s2, p2, r2 = _scan_forbidden_keys(item, path=cur_path)
            secrets.extend(s2)
            passive.extend(p2)
            reg.extend(r2)

    return secrets, passive, reg


def _assert_no_unit_identifiers(candidate: Any, *, path: str = "") -> None:
    """Raise OpenBSDStudyError if any unit-identifying field enters catalog data."""
    if isinstance(candidate, Mapping):
        for raw_key, val in candidate.items():
            key = str(raw_key)
            cur_path = f"{path}.{key}" if path else key
            if key.lower() in UNIT_IDENTIFIER_KEYS:
                raise OpenBSDStudyError(
                    f"unit-identifying field '{cur_path}' cannot enter shared catalogs"
                )
            _assert_no_unit_identifiers(val, path=cur_path)
    elif isinstance(candidate, list):
        for idx, item in enumerate(candidate):
            _assert_no_unit_identifiers(item, path=f"{path}[{idx}]")


_SYSCTL_DENIED_RE = re.compile(
    r"^(?:sysctl:\s*)?(?P<mib>[A-Za-z0-9_]+(?:\.[A-Za-z0-9_-]+)+)\s*[:=]\s*.*?"
    r"(?:operation not permitted|permission denied)",
    re.IGNORECASE,
)


def parse_sysctl_text(text: str) -> dict[str, Any]:
    """Parse representative offline ``sysctl`` output lines cleanly.

    Distinguishes allowlisted MIB values (``supported``), privilege-denied lines
    such as ``Operation not permitted`` / ``Permission denied`` (``denied``),
    unit-identifying MIBs (``suppressed_from_catalog``), write attempts
    (``denied_write``), and unknown/unlisted MIBs (``unknown``).
    """
    if not isinstance(text, str):
        raise OpenBSDStudyError("sysctl_text must be a string")

    supported: dict[str, str] = {}
    unit_only: dict[str, str] = {}
    denied: dict[str, str] = {}
    unknown: dict[str, str] = {}
    suppressed_paths: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()
        if "operation not permitted" in lower or "permission denied" in lower:
            denied_match = _SYSCTL_DENIED_RE.match(line)
            mib = denied_match.group("mib") if denied_match else "unknown_mib"
            denied[f"sysctl.{mib}"] = "permission_denied_or_eperm"
            continue
        if "=" not in line:
            continue
        mib, value = (part.strip() for part in line.split("=", 1))
        if mib in UNPRIVILEGED_SYSCTL_ALLOWLIST:
            supported[f"sysctl.{mib}"] = value
        elif mib in PRIVILEGE_OR_UNIT_SYSCTL_MIBS:
            unit_only[f"sysctl.{mib}"] = value
            suppressed_paths.append(f"sysctl.{mib}")
        else:
            unknown[f"sysctl.{mib}"] = "unlisted_mib"

    return {
        "supported": supported,
        "unit_only": unit_only,
        "denied": denied,
        "unknown": unknown,
        "suppressed_paths": sorted(set(suppressed_paths)),
    }


def parse_uname_text(text: str) -> dict[str, Any]:
    """Parse representative offline ``uname -a`` or ``uname -srmp`` text."""
    if not isinstance(text, str):
        raise OpenBSDStudyError("uname_text must be a string")
    line = next((ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")), "")
    if not line:
        return {"status": "unknown", "fields": {}, "suppressed_paths": []}

    tokens = line.split()
    if tokens[0] != "OpenBSD":
        return {"status": "unsupported_non_openbsd", "fields": {}, "suppressed_paths": []}

    # Standard OpenBSD `uname -a`: OpenBSD <nodename> <release> <version> <machine>
    if len(tokens) >= 5:
        return {
            "status": "supported",
            "fields": {
                "uname.sysname": tokens[0],
                "uname.release": tokens[2],
                "uname.version": tokens[3],
                "uname.machine": tokens[4],
                "uname.processor": tokens[5] if len(tokens) >= 6 else tokens[4],
            },
            "suppressed_paths": ["uname.nodename"],
        }
    if len(tokens) >= 3:
        return {
            "status": "partial",
            "fields": {
                "uname.sysname": tokens[0],
                "uname.release": tokens[1],
                "uname.machine": tokens[2],
            },
            "suppressed_paths": [],
        }
    return {"status": "unknown", "fields": {}, "suppressed_paths": []}


def parse_pkg_info_text(text: str) -> dict[str, Any]:
    """Parse representative offline ``pkg_info -q -a`` or ``pkg_info -I`` output."""
    if not isinstance(text, str):
        raise OpenBSDStudyError("pkg_info_text must be a string")

    packages: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PKG_LINE_RE.match(line)
        if not match:
            unparsed.append(line)
            continue
        stem = match.group("pkg")
        ver = match.group("ver")
        flavor = match.group("flavor")
        comment = (match.group("comment") or "").strip() or None
        pkg_id = f"{stem}-{ver}" + (f"-{flavor}" if flavor else "")
        packages.append({
            "package_id": pkg_id,
            "stem": stem,
            "version": ver,
            "flavor": flavor,
            "summary": comment,
        })

    return {
        "packages": packages,
        "unparsed_lines": unparsed,
    }


def parse_syspatch_text(text: str) -> dict[str, Any]:
    """Parse representative offline ``syspatch -l`` text cleanly."""
    if not isinstance(text, str):
        raise OpenBSDStudyError("syspatch_text must be a string")

    patches: list[str] = []
    denied_lines: list[str] = []
    unknown_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()
        if "need root" in lower or "permission denied" in lower or "operation not permitted" in lower:
            denied_lines.append(line)
            continue
        if _SYSPATCH_RE.fullmatch(line):
            patches.append(line)
        else:
            unknown_lines.append(line)

    return {
        "patches": patches,
        "denied_lines": denied_lines,
        "unknown_lines": unknown_lines,
    }


def parse_dmesg_text(text: str) -> dict[str, Any]:
    """Parse representative offline OpenBSD ``dmesg`` / ``dmesg.boot`` text.

    Extracts safe kernel/CPU/memory/bus summary lines while detecting and
    suppressing MAC addresses, UUIDs, and hardware serial numbers so unit
    identifiers never enter shared catalogs.
    """
    if not isinstance(text, str):
        raise OpenBSDStudyError("dmesg_text must be a string")

    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return {"status": "unknown", "banner": None, "cpu_lines": [], "suppressed_paths": []}

    joined_lower = "\n".join(lines).lower()
    if "permission denied" in joined_lower or "operation not permitted" in joined_lower:
        return {"status": "denied", "banner": None, "cpu_lines": [], "suppressed_paths": []}

    banner: str | None = None
    cpu_lines: list[str] = []
    suppressed: list[str] = []

    for line in lines:
        if _MAC_RE.search(line):
            suppressed.append("dmesg.mac_address")
            continue
        if _UUID_INLINE_RE.search(line):
            suppressed.append("dmesg.uuid")
            continue
        if _DMESG_SERIAL_RE.search(line):
            suppressed.append("dmesg.serial_number")
            continue
        if banner is None and line.startswith("OpenBSD "):
            banner = line
        elif line.startswith(("cpu", "real mem", "avail mem")):
            cpu_lines.append(line)

    return {
        "status": "supported" if (banner or cpu_lines) else "partial",
        "banner": banner,
        "cpu_lines": cpu_lines,
        "suppressed_paths": sorted(set(suppressed)),
    }


def evaluate_license_source(
    license_text_or_spdx: str | None,
    *,
    usage_mode: str = "out_of_process_cli",
    permit_package: str | None = None,
) -> dict[str, Any]:
    """Evaluate a documented license source or ports ``PERMIT_PACKAGE`` marker.

    Unknown or ``NOASSERTION`` notices remain explicitly ``"unknown"`` and
    block redistribution/catalog promotion without fabricating compatibility.
    """
    if usage_mode not in ("out_of_process_cli", "linked_or_bundled", "documentation_only"):
        raise OpenBSDStudyError(f"unsupported usage_mode: {usage_mode!r}")

    raw = (license_text_or_spdx or "").strip()
    normalized_spdx = raw or "NOASSERTION"
    lower = raw.lower()

    if not raw or raw.upper() in ("NOASSERTION", "NONE", "UNKNOWN"):
        normalized_spdx = "NOASSERTION"
    elif "permission to use, copy, modify, and distribute this software for any" in lower:
        normalized_spdx = "ISC"
    elif "redistribution and use in source and binary forms" in lower and "neither the name" in lower:
        normalized_spdx = "BSD-3-Clause"
    elif "redistribution and use in source and binary forms" in lower:
        normalized_spdx = "BSD-2-Clause"
    elif "apache-2.0" in lower and "gpl-2.0-only" in lower:
        normalized_spdx = "Apache-2.0 OR GPL-2.0-only"
    elif "gpl-3.0" in lower:
        normalized_spdx = "GPL-3.0-only"
    elif "gpl-2.0" in lower:
        normalized_spdx = "GPL-2.0-only"
    elif "lgpl-3.0" in lower:
        normalized_spdx = "LGPL-3.0-or-later"
    elif "proprietary" in lower or "all rights reserved" in lower:
        normalized_spdx = "Proprietary"

    entry = LICENSE_CLASSIFICATION.get(normalized_spdx)
    if entry is None:
        return {
            "license_spdx": normalized_spdx,
            "license_status": "unknown",
            "usage_mode": usage_mode,
            "redistribution_allowed": False,
            "clean_room_cli_allowed": False,
            "permit_package": permit_package or "unknown",
            "reason": "unrecognized_license_notice",
        }

    permit_norm = (permit_package or "").strip()
    permit_status = "unknown"
    if permit_norm.lower() == "yes":
        permit_status = "permitted"
    elif permit_norm:
        permit_status = "restricted"

    is_unknown = entry["status"] == "unknown"
    is_compatible = entry["status"] == "compatible"
    cli_allowed = is_compatible or (
        usage_mode == "out_of_process_cli"
        and entry["status"] in ("conditional_out_of_process_only", "copyleft_isolated_only")
    )
    if permit_status == "restricted":
        cli_allowed = False
        redist_allowed = False
    elif is_unknown:
        cli_allowed = False
        redist_allowed = False
    else:
        redist_allowed = is_compatible and (permit_status in ("permitted", "unknown"))

    return {
        "license_spdx": normalized_spdx,
        "license_status": entry["status"],
        "category": entry["category"],
        "usage_mode": usage_mode,
        "clean_room_cli_allowed": cli_allowed,
        "redistribution_allowed": redist_allowed,
        "permit_package": permit_status,
        "reason": entry["clean_room_cli"] if usage_mode == "out_of_process_cli" else entry["linked_or_bundled"],
    }


def compare_documented_interfaces() -> dict[str, Any]:
    """Return the deterministic OpenBSD interface comparison and explicit go/no-go verdict."""
    go_candidates = [
        item["interface_id"]
        for item in DOCUMENTED_INTERFACES
        if item["go_nogo_decision"] == "go_candidate_passive_cli_study"
    ]
    conditional_candidates = [
        item["interface_id"]
        for item in DOCUMENTED_INTERFACES
        if item["go_nogo_decision"].startswith("conditional_go_")
    ]
    no_go_interfaces = [
        item["interface_id"]
        for item in DOCUMENTED_INTERFACES
        if item["go_nogo_decision"].startswith("no_go_")
    ]

    return {
        "contract": CONTRACT_ID,
        "work_item": WORK_ITEM_ID,
        "platform": "OpenBSD",
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "production_registration_allowed": False,
        "overall_go_nogo_decision": "conditional_go_passive_cli_study_only",
        "go_candidate_interfaces": go_candidates,
        "conditional_interfaces": conditional_candidates,
        "no_go_interfaces": no_go_interfaces,
        "interfaces": [copy.deepcopy(item) for item in DOCUMENTED_INTERFACES],
    }


def _provenance_record(
    *,
    field_path: str,
    classification: str,
    source_key: str,
    command_or_interface: str,
    privilege_context: str,
    observed_at: str,
    raw_payload_sha256: str,
    reason: str,
) -> dict[str, Any]:
    source = PINNED_SOURCES[source_key]
    return {
        "field": field_path,
        "classification": classification,
        "source_key": source_key,
        "source_url": source["url"],
        "license_spdx": source["license_spdx"],
        "command_or_interface": command_or_interface,
        "privilege_context": privilege_context,
        "observed_at": observed_at,
        "raw_payload_sha256": raw_payload_sha256,
        "reason": reason,
    }


def _error_response(
    *,
    status: str,
    code: str,
    message: str,
    raw_sha256: str,
) -> dict[str, Any]:
    return {
        "valid": False,
        "status": status,
        "synthetic": True,
        "contract": CONTRACT_ID,
        "work_item": WORK_ITEM_ID,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "production_registration_allowed": False,
        "passive_only": True,
        "compute_opt_in_granted": False,
        "raw_payload_sha256": raw_sha256,
        "errors": [{"code": code, "message": message}],
        "observation": None,
        "catalog_projection": None,
        "supported_fields": {},
        "denied_fields": {},
        "unknown_fields": {},
        "provenance": [],
    }


def evaluate_openbsd_study(payload: Any) -> dict[str, Any]:
    """Evaluate a synthetic OpenBSD interface study payload deterministically.

    Validates envelope headers, enforces passive-only, secret-free, and
    no-production-registration invariants, parses representative offline command
    and license text, classifies BSD-specific supported/denied/unknown fields
    with per-field provenance, and emits a ``schemas/observations/v1.json``
    observation envelope alongside unit-free catalog projections.
    """
    if not isinstance(payload, Mapping):
        return _error_response(
            status="malformed",
            code="invalid_type",
            message="payload must be a mapping",
            raw_sha256=_canonical_json_sha256(str(type(payload).__name__)),
        )

    raw_sha256 = _canonical_json_sha256(payload)
    secret_paths, passive_paths, reg_paths = _scan_forbidden_keys(payload)
    if secret_paths:
        return _error_response(
            status="rejected",
            code="secret_present",
            message=f"secret-bearing keys forbidden at {', '.join(secret_paths)}",
            raw_sha256=raw_sha256,
        )
    if reg_paths:
        return _error_response(
            status="rejected",
            code="research_registration_forbidden",
            message=f"production registration from research forbidden ({', '.join(reg_paths)})",
            raw_sha256=raw_sha256,
        )
    if passive_paths:
        return _error_response(
            status="rejected",
            code="passive_discovery_violation",
            message=f"passive discovery forbids write/compute keys ({', '.join(passive_paths)})",
            raw_sha256=raw_sha256,
        )

    requested_matrix_status = payload.get("platform_matrix_status")
    if requested_matrix_status is not None and requested_matrix_status != PINNED_PLATFORM_MATRIX_STATUS:
        return _error_response(
            status="rejected",
            code="research_registration_forbidden",
            message="research study cannot promote platform_matrix_status beyond not-yet-verified",
            raw_sha256=raw_sha256,
        )

    if payload.get("schema_version") != SCHEMA_VERSION:
        return _error_response(
            status="malformed",
            code="unsupported_schema_version",
            message="schema_version must equal '1.0.0'",
            raw_sha256=raw_sha256,
        )

    for required_field in ("source_id", "device_id", "observation_id", "observed_at", "ingested_at"):
        if required_field not in payload:
            return _error_response(
                status="malformed",
                code="missing_field",
                message=f"missing required field '{required_field}'",
                raw_sha256=raw_sha256,
            )

    for uuid_field in ("source_id", "device_id", "observation_id"):
        if not _validate_uuid(payload.get(uuid_field)):
            return _error_response(
                status="malformed",
                code="invalid_uuid",
                message=f"field '{uuid_field}' must be a lowercase canonical UUID",
                raw_sha256=raw_sha256,
            )

    observed_dt = _parse_utc_timestamp(payload.get("observed_at"))
    ingested_dt = _parse_utc_timestamp(payload.get("ingested_at"))
    if observed_dt is None or ingested_dt is None:
        return _error_response(
            status="malformed",
            code="invalid_timestamp",
            message="observed_at and ingested_at must be ISO-8601 timestamps with timezone",
            raw_sha256=raw_sha256,
        )
    if ingested_dt < observed_dt:
        return _error_response(
            status="malformed",
            code="invalid_timestamp",
            message="ingested_at must not precede observed_at",
            raw_sha256=raw_sha256,
        )

    privilege_context = str(payload.get("privilege_context") or "unprivileged_user")
    observed_at_str = str(payload["observed_at"])
    interface_id = str(payload.get("interface_id") or "openbsd_uname_sysctl_passive")
    if interface_id not in INTERFACE_BY_ID:
        return _error_response(
            status="unsupported",
            code="unknown_interface",
            message=f"interface '{interface_id}' is not in DOCUMENTED_INTERFACES",
            raw_sha256=raw_sha256,
        )

    iface_meta = INTERFACE_BY_ID[interface_id]
    supported_fields: dict[str, Any] = {}
    denied_fields: dict[str, str] = {}
    unknown_fields: dict[str, str] = {}
    suppressed_fields: list[str] = []
    user_data_unit_values: dict[str, Any] = {}
    provenance: list[dict[str, Any]] = []
    reasons: list[str] = ["research_only_no_production_registration"]

    # Check top-level unit identifiers in input payload and keep only paths in suppressed_fields.
    for key in sorted(payload.keys()):
        if key.lower() in UNIT_IDENTIFIER_KEYS and key not in ("device_id", "source_id", "observation_id"):
            suppressed_fields.append(key)
            user_data_unit_values[key] = "[REDACTED-IN-CATALOG]"

    # Handle explicit NO-GO interfaces first (never infer parity with FreeBSD/Linux).
    if iface_meta["go_nogo_decision"] == "no_go_unsupported":
        for d_field in iface_meta["denied_fields"]:
            denied_fields[d_field] = "unsupported_on_openbsd"
            provenance.append(_provenance_record(
                field_path=d_field,
                classification="denied",
                source_key=iface_meta["source_key"],
                command_or_interface=iface_meta["command_or_api"],
                privilege_context=privilege_context,
                observed_at=observed_at_str,
                raw_payload_sha256=raw_sha256,
                reason="unsupported_on_openbsd_no_freebsd_parity",
            ))
        for u_field in iface_meta["unknown_fields"]:
            unknown_fields[u_field] = "unverified"
            provenance.append(_provenance_record(
                field_path=u_field,
                classification="unknown",
                source_key=iface_meta["source_key"],
                command_or_interface=iface_meta["command_or_api"],
                privilege_context=privilege_context,
                observed_at=observed_at_str,
                raw_payload_sha256=raw_sha256,
                reason="unverified_unofficial_port",
            ))
        reasons.append("unsupported_interface")
        quality_state = "unknown"
        result_status = "unsupported"
        packages: list[dict[str, Any]] = []
        patches: list[str] = []
        license_eval = evaluate_license_source(
            payload.get("license_text") or iface_meta["license_spdx"],
            usage_mode=str(payload.get("license_usage_mode") or "out_of_process_cli"),
            permit_package=payload.get("permit_package"),
        )
    else:
        # Parse representative offline command texts when supplied.
        uname_text = payload.get("uname_text")
        if uname_text is not None:
            parsed_uname = parse_uname_text(uname_text)
            suppressed_fields.extend(parsed_uname["suppressed_paths"])
            if parsed_uname["status"] == "supported" or parsed_uname["status"] == "partial":
                for f_key, f_val in parsed_uname["fields"].items():
                    supported_fields[f_key] = f_val
                    provenance.append(_provenance_record(
                        field_path=f_key,
                        classification="supported",
                        source_key="openbsd_uname_1",
                        command_or_interface="uname -a",
                        privilege_context=privilege_context,
                        observed_at=observed_at_str,
                        raw_payload_sha256=raw_sha256,
                        reason="documented_uname_field",
                    ))
            else:
                unknown_fields["uname"] = parsed_uname["status"]
                provenance.append(_provenance_record(
                    field_path="uname",
                    classification="unknown",
                    source_key="openbsd_uname_1",
                    command_or_interface="uname -a",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason=parsed_uname["status"],
                ))

        sysctl_text = payload.get("sysctl_text")
        if sysctl_text is not None:
            parsed_sysctl = parse_sysctl_text(sysctl_text)
            suppressed_fields.extend(parsed_sysctl["suppressed_paths"])
            for k, v in parsed_sysctl["unit_only"].items():
                user_data_unit_values[k] = "[UNIT-ONLY-USER-DATA]"
            for k, v in parsed_sysctl["supported"].items():
                supported_fields[k] = v
                provenance.append(_provenance_record(
                    field_path=k,
                    classification="supported",
                    source_key="openbsd_sysctl_8",
                    command_or_interface="sysctl -n",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="unprivileged_sysctl_allowlist",
                ))
            for k, reason in parsed_sysctl["denied"].items():
                denied_fields[k] = reason
                provenance.append(_provenance_record(
                    field_path=k,
                    classification="denied",
                    source_key="openbsd_sysctl_2",
                    command_or_interface="sysctl -n",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason=reason,
                ))
            for k, reason in parsed_sysctl["unknown"].items():
                unknown_fields[k] = reason
                provenance.append(_provenance_record(
                    field_path=k,
                    classification="unknown",
                    source_key="openbsd_sysctl_8",
                    command_or_interface="sysctl -n",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason=reason,
                ))

        packages = []
        pkg_text = payload.get("pkg_info_text")
        if pkg_text is not None:
            parsed_pkgs = parse_pkg_info_text(pkg_text)
            packages = parsed_pkgs["packages"]
            if packages:
                supported_fields["packages.count"] = len(packages)
                provenance.append(_provenance_record(
                    field_path="packages.count",
                    classification="supported",
                    source_key="openbsd_pkg_info_1",
                    command_or_interface="pkg_info -q -a",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="unprivileged_pkg_info_read",
                ))
            else:
                unknown_fields["packages"] = "empty_or_unparsed_pkg_info"
                provenance.append(_provenance_record(
                    field_path="packages",
                    classification="unknown",
                    source_key="openbsd_pkg_info_1",
                    command_or_interface="pkg_info -q -a",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="empty_or_unparsed_pkg_info",
                ))
        else:
            unknown_fields["packages"] = "missing_pkg_info_source"
            provenance.append(_provenance_record(
                field_path="packages",
                classification="unknown",
                source_key="openbsd_pkg_info_1",
                command_or_interface="pkg_info -q -a",
                privilege_context=privilege_context,
                observed_at=observed_at_str,
                raw_payload_sha256=raw_sha256,
                reason="missing_pkg_info_source",
            ))

        patches = []
        syspatch_text = payload.get("syspatch_text")
        if syspatch_text is not None:
            parsed_patch = parse_syspatch_text(syspatch_text)
            patches = parsed_patch["patches"]
            if parsed_patch["denied_lines"]:
                denied_fields["syspatch.list"] = "permission_denied"
                provenance.append(_provenance_record(
                    field_path="syspatch.list",
                    classification="denied",
                    source_key="openbsd_syspatch_8",
                    command_or_interface="syspatch -l",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="permission_denied",
                ))
            else:
                supported_fields["syspatch.installed_patches"] = patches
                provenance.append(_provenance_record(
                    field_path="syspatch.installed_patches",
                    classification="supported",
                    source_key="openbsd_syspatch_8",
                    command_or_interface="syspatch -l",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="read_only_syspatch_list",
                ))

        dmesg_text = payload.get("dmesg_text")
        if dmesg_text is not None:
            parsed_dmesg = parse_dmesg_text(dmesg_text)
            suppressed_fields.extend(parsed_dmesg["suppressed_paths"])
            if parsed_dmesg["status"] == "denied":
                denied_fields["dmesg.boot"] = "permission_denied_or_restricted"
                provenance.append(_provenance_record(
                    field_path="dmesg.boot",
                    classification="denied",
                    source_key="openbsd_dmesg_8",
                    command_or_interface="dmesg",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="permission_denied_or_restricted",
                ))
            elif parsed_dmesg["banner"] or parsed_dmesg["cpu_lines"]:
                if parsed_dmesg["banner"]:
                    supported_fields["dmesg.banner"] = parsed_dmesg["banner"]
                if parsed_dmesg["cpu_lines"]:
                    supported_fields["dmesg.cpu_lines"] = parsed_dmesg["cpu_lines"]
                provenance.append(_provenance_record(
                    field_path="dmesg.boot",
                    classification="supported",
                    source_key="openbsd_dmesg_8",
                    command_or_interface="dmesg",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="sanitized_boot_dmesg_text",
                ))
            else:
                unknown_fields["dmesg.boot"] = "missing_or_empty_dmesg"

        bus_probe_text = payload.get("bus_probe_text")
        if bus_probe_text is not None:
            lower_bus = str(bus_probe_text).lower()
            if "permission denied" in lower_bus or "operation not permitted" in lower_bus:
                denied_fields["pcidump_usbdevs"] = "dev_pci_or_usb_permission_denied"
                provenance.append(_provenance_record(
                    field_path="pcidump_usbdevs",
                    classification="denied",
                    source_key="openbsd_pcidump_8",
                    command_or_interface="pcidump; usbdevs",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="dev_pci_or_usb_permission_denied",
                ))
            elif str(bus_probe_text).strip():
                supported_fields["pcidump_usbdevs.raw_present"] = True
                provenance.append(_provenance_record(
                    field_path="pcidump_usbdevs.raw_present",
                    classification="supported",
                    source_key="openbsd_pcidump_8",
                    command_or_interface="pcidump; usbdevs",
                    privilege_context=privilege_context,
                    observed_at=observed_at_str,
                    raw_payload_sha256=raw_sha256,
                    reason="authorized_bus_probe_text",
                ))

        # Native hardware proof is always unknown in offline research study.
        unknown_fields["native_runtime_verified"] = "not_yet_verified_no_isolated_openbsd_host"
        provenance.append(_provenance_record(
            field_path="native_runtime_verified",
            classification="unknown",
            source_key=iface_meta["source_key"],
            command_or_interface=iface_meta["command_or_api"],
            privilege_context=privilege_context,
            observed_at=observed_at_str,
            raw_payload_sha256=raw_sha256,
            reason="offline_study_without_isolated_openbsd_host",
        ))

        license_eval = evaluate_license_source(
            payload.get("license_text") or iface_meta["license_spdx"],
            usage_mode=str(payload.get("license_usage_mode") or "out_of_process_cli"),
            permit_package=payload.get("permit_package"),
        )
        if license_eval["license_status"] == "unknown":
            unknown_fields["license_spdx"] = "unknown_or_noassertion_license"
            reasons.append("unknown_license_notice")

        if denied_fields:
            reasons.append("privilege_or_interface_denied_fields_present")
        if unknown_fields:
            reasons.append("unverified_or_unknown_fields_present")

        if not supported_fields:
            quality_state = "unknown"
            result_status = "unknown"
        elif denied_fields or any(k != "native_runtime_verified" for k in unknown_fields):
            quality_state = "partial"
            result_status = "partial"
        else:
            quality_state = "partial"
            result_status = "complete"

    suppressed_fields = sorted(set(suppressed_fields))
    go_nogo_summary = compare_documented_interfaces()

    raw_lineage = {
        "raw_payload_sha256": raw_sha256,
        "suppressed_fields": suppressed_fields,
        "interface_id": interface_id,
        "privilege_context": privilege_context,
    }

    normalized_value = {
        "platform": "OpenBSD",
        "interface_id": interface_id,
        "go_nogo_decision": iface_meta["go_nogo_decision"],
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "production_registration_allowed": False,
        "passive_only": True,
        "compute_opt_in_granted": False,
        "supported_fields": supported_fields,
        "denied_fields": denied_fields,
        "unknown_fields": unknown_fields,
        "packages": packages,
        "syspatches": patches,
        "license_evaluation": license_eval,
        "suppressed_fields": suppressed_fields,
    }

    source_record_id = str(payload.get("source_record_id") or f"openbsd-study-{raw_sha256[:16]}")
    observation = {
        "source_id": str(payload["source_id"]),
        "source_record_id": source_record_id,
        "device_id": str(payload["device_id"]),
        "observation_id": str(payload["observation_id"]),
        "observed_at": observed_at_str,
        "ingested_at": str(payload["ingested_at"]),
        "collector_version": COLLECTOR_VERSION,
        "schema_version": SCHEMA_VERSION,
        "raw_value": raw_lineage,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": sorted(set(reasons)),
        },
    }

    # Unit-free catalog projection: research never promotes production registration.
    hw_catalog = {
        "platform": "OpenBSD",
        "architecture": supported_fields.get("sysctl.hw.machine") or supported_fields.get("uname.machine"),
        "vendor": supported_fields.get("sysctl.hw.vendor"),
        "product": supported_fields.get("sysctl.hw.product"),
        "cpu_model": supported_fields.get("sysctl.hw.model"),
        "admissible": False,
        "reason": "research_study_only_not_yet_verified",
    }
    sw_catalog = {
        "os_name": supported_fields.get("sysctl.kern.ostype") or supported_fields.get("uname.sysname"),
        "os_release": supported_fields.get("sysctl.kern.osrelease") or supported_fields.get("uname.release"),
        "packages": [
            {
                "stem": pkg["stem"],
                "version": pkg["version"],
                "flavor": pkg["flavor"],
            }
            for pkg in packages
        ],
        "license_status": license_eval["license_status"],
        "admissible": False,
        "reason": "research_study_only_not_yet_verified",
    }
    catalog_projection = {
        "hardware_catalog": hw_catalog,
        "software_catalog": sw_catalog,
        "suppressed_fields": suppressed_fields,
    }
    _assert_no_unit_identifiers(catalog_projection)

    return {
        "valid": True,
        "status": result_status,
        "synthetic": True,
        "contract": CONTRACT_ID,
        "work_item": WORK_ITEM_ID,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "production_registration_allowed": False,
        "passive_only": True,
        "compute_opt_in_granted": False,
        "raw_payload_sha256": raw_sha256,
        "suppressed_fields": suppressed_fields,
        "user_data_unit_fields_count": len(user_data_unit_values),
        "supported_fields": supported_fields,
        "denied_fields": denied_fields,
        "unknown_fields": unknown_fields,
        "provenance": provenance,
        "license_evaluation": license_eval,
        "go_nogo_summary": go_nogo_summary,
        "observation": observation,
        "catalog_projection": catalog_projection,
        "errors": [],
    }
