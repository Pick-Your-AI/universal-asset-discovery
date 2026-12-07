"""Offline contract verification suite for UAD-E11-WP16-T01-ST02 (#818).

Verifies the NetBSD pkgsrc and kernel/hardware inventory coverage study contract
(``docs/architecture/contracts/e11-16-bsd-netbsd-study.md``) and parent T01
research module (``collectors/bsd/netbsd-study/e11_wp16_netbsd_study.py``, #787)
against all sibling ST01 synthetic fixtures, expected outputs, negative
controls, and catalog boundary controls under
``tests/fixtures/uad/e11/bsd/netbsd-study/`` (#817), plus the parent fixture
bundle.

Package-specific invariant:
    Chart hardware and pkgsrc visibility by tested release/architecture and
    keep missing source unknown.

Enforces:
    - All ST01 and parent fixture cases across tested NetBSD
      ``(osrelease, hw.machine, hw.machine_arch)`` tuples (``10.0/amd64/x86_64``,
      ``10.1/evbarm/aarch64``, ``10.0/evbarm/earmv7hf``, ``9.4/amd64/x86_64``),
      untested targets (``macppc/powerpc``, ``sparc64/sparc64``), partial
      CPU/memory sysctl, missing DMI/FDT/pkgsrc/pkgin/base_sets, permission-limited
      ``/dev/drvctl`` and ``/dev/pci*``/``/dev/usb*``, and ``uname``/``sysctl``
      or port/arch conflicts.
    - BSD Research Guard (#816/#818): ``no production registration from research``
      (``project/platform-matrix.yaml`` NetBSD stays ``not-yet-verified`` with
      ``evidence: null``, ``production_registration_allowed: false``) and zero
      cross-BSD parity inference (strictly isolated from OpenBSD and FreeBSD;
      ``osquery_parity_assumed: false``).
    - Explicit separation of ``unknown`` (missing/unavailable source, missing
      ``PKGDBDIR``, optional ``pkgin`` absent, untested target), ``os_permission_limited``
      (``EACCES``/``EPERM`` on device nodes), ``unsupported_on_arch`` (DMI on
      ``evbarm``, FDT on ``amd64``), ``denied``/``rejected`` (cross-BSD parity,
      unsupported OS, passive Phase 1 violation, secret present, consent revoked),
      and ``malformed`` (schema/UUID/timestamp/type/value errors).
    - Strict PostgreSQL three-collection separation (``user_data``,
      ``hardware_catalog``, ``software_catalog``), unit-identifier suppression,
      and SHA-256 raw payload lineage preservation.
    - Zero device-control commands at runtime and via static AST inspection.
    - Explicit reporting of unexercised live-NetBSD/database capabilities.

Python 3.12+ standard library only (plus pytest); 100% offline, synthetic data only.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
STUDY_DIR = ROOT / "collectors" / "bsd" / "netbsd-study"
OPENBSD_STUDY_DIR = ROOT / "collectors" / "bsd" / "openbsd-study"
FREEBSD_DIR = ROOT / "collectors" / "bsd" / "freebsd"
MODULE_PATH = STUDY_DIR / "e11_wp16_netbsd_study.py"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "netbsd-study"

ST01_CASES_PATH = FIXTURES_DIR / "st01_cases.json"
ST01_EXPECTED_PATH = FIXTURES_DIR / "st01_expected_output.json"
ST01_NEGATIVES_PATH = FIXTURES_DIR / "st01_negative_controls.json"
PARENT_CASES_PATH = FIXTURES_DIR / "cases.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-16-bsd-netbsd-study.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

COLLECTOR_MODULE_KEY = "uad_e11_wp16_st02_netbsd_study"

INVARIANT_STATEMENT = (
    "Chart hardware and pkgsrc visibility by tested release/architecture "
    "and keep missing source unknown."
)


def _load_module(module_key: str, path: Path) -> ModuleType:
    """Register per-WP sys.modules key before spec.loader.exec_module(mod)."""
    existing = sys.modules.get(module_key)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(module_key, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


study = _load_module(COLLECTOR_MODULE_KEY, MODULE_PATH)

CAPABILITY_SPECS = study.CAPABILITY_SPECS
DEFAULT_SOURCE_ID = study.DEFAULT_SOURCE_ID
KNOWN_PORT_ARCHES = study.KNOWN_PORT_ARCHES
NetBSDStudyError = study.NetBSDStudyError
OTHER_BSD_OS_NAMES = study.OTHER_BSD_OS_NAMES
PASSIVE_VIOLATION_KEYS = study.PASSIVE_VIOLATION_KEYS
PINNED_PLATFORM_MATRIX_STATUS = study.PINNED_PLATFORM_MATRIX_STATUS
PINNED_REFERENCES = study.PINNED_REFERENCES
SECRET_KEYS = study.SECRET_KEYS
TESTED_RELEASE_ARCH_MATRIX = study.TESTED_RELEASE_ARCH_MATRIX
UNIT_SENSITIVE_KEYS = study.UNIT_SENSITIVE_KEYS
VALID_VISIBILITY_STATES = study.VALID_VISIBILITY_STATES
build_coverage_chart = study.build_coverage_chart
evaluate_netbsd_inventory = study.evaluate_netbsd_inventory
parse_pkg_info_summary = study.parse_pkg_info_summary
parse_sysctl_text = study.parse_sysctl_text

STUDY_SRC = MODULE_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

ST01_CASES_DOC: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_PATH.read_text(encoding="utf-8"))
ST01_NEGATIVES_DOC: dict[str, Any] = json.loads(ST01_NEGATIVES_PATH.read_text(encoding="utf-8"))
PARENT_CASES_DOC: dict[str, Any] = json.loads(PARENT_CASES_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

# Disjoint error-code classification enforcing denied/rejected vs malformed separation.
DENIED_ERROR_CODES = frozenset(
    {
        "passive_discovery_violation",
        "secret_present",
        "consent_revoked",
        "cross_bsd_parity_rejected",
        "unsupported_os",
    }
)
MALFORMED_ERROR_CODES = frozenset(
    {
        "invalid_type",
        "invalid_value",
        "invalid_uuid",
        "invalid_timestamp",
        "invalid_timestamp_order",
        "unsupported_schema_version",
        "missing_field",
    }
)
ALL_EMITTED_ERROR_CODES = DENIED_ERROR_CODES | MALFORMED_ERROR_CODES

# Disjoint visibility/record states separating unknown from permission-limited,
# arch-unsupported, conflicting, and denied/rejected.
UNKNOWN_VISIBILITY_STATES = frozenset({"unknown", "partial"})
PERMISSION_LIMITED_STATES = frozenset({"os_permission_limited"})
ARCH_UNSUPPORTED_STATES = frozenset({"unsupported_on_arch"})
OBSERVED_STATES = frozenset({"observed"})

ALLOWED_COLLECTOR_STDLIB_IMPORTS = frozenset(
    {
        "__future__",
        "collections",
        "copy",
        "datetime",
        "hashlib",
        "json",
        "re",
        "typing",
        "uuid",
    }
)
FORBIDDEN_CONTROL_OR_IO_MODULES = frozenset(
    {
        "aiohttp",
        "ctypes",
        "http",
        "httpx",
        "os",
        "pathlib",
        "psycopg",
        "psycopg2",
        "pty",
        "requests",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "urllib",
    }
)
FORBIDDEN_CONTROL_OR_IO_CALLS = frozenset(
    {
        "Popen",
        "bind",
        "call",
        "check_call",
        "check_output",
        "connect",
        "create_connection",
        "eval",
        "exec",
        "listen",
        "popen",
        "run",
        "socket",
        "system",
        "urlopen",
    }
)
FORBIDDEN_SHELL_COMMAND_SNIPPETS = (
    "pkg_add ",
    "pkg_delete ",
    "pkgin install",
    "pkgin upgrade",
    "pkgin remove",
    "drvctl -d",
    "sysctl -w",
    "shutdown ",
    "ifconfig ",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-netbsd-kernel-and-hardware-commands",
        "capability": "Live NetBSD uname, sysctl, drvctl -l, pcictl, usbdevs, and cpuctl execution",
        "scope": "host_runtime",
        "reason": (
            "Offline verification replays scripted JSON/text payloads in memory; "
            "no live NetBSD kernel or /dev/drvctl, /dev/pci*, /dev/usb* device nodes are attached."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/bsd/netbsd-study/e11_wp16_netbsd_study.py",
    },
    {
        "id": "live-netbsd-pkgsrc-and-base-sets-filesystem",
        "capability": "Live NetBSD pkg_info -X, PKGDBDIR (/usr/pkg/pkgdb vs /var/db/pkg), pkgin, and /etc/mtree/set.* inspection",
        "scope": "software_inventory_runtime",
        "reason": (
            "Offline verification parses synthetic pkg_info -X stanzas and structured fixtures; "
            "no live pkgsrc database or base-set mtree filesystem is read."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "tests/fixtures/uad/e11/bsd/netbsd-study/st01_cases.json",
    },
    {
        "id": "live-netbsd-hardware-matrix-evidence",
        "capability": "Isolated F3 physical NetBSD amd64 and evbarm (aarch64/earmv7hf) hardware evidence",
        "scope": "platform_matrix_hardware",
        "reason": (
            "project/platform-matrix.yaml keeps NetBSD at status not-yet-verified with evidence: null; "
            "no production registration is permitted from offline research fixtures."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "project/platform-matrix.yaml",
    },
    {
        "id": "untested-netbsd-ports-and-legacy-releases",
        "capability": "Live coverage for untested NetBSD ports/releases (e.g. sparc64, macppc, i386, older NetBSD branches)",
        "scope": "release_arch_matrix",
        "reason": (
            "Untested targets remain unverified_target with inferred=False and catalog admissible=False "
            "until separately evidenced."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-16-bsd-netbsd-study.md",
    },
    {
        "id": "live-postgres-three-collections-and-phase2-optin",
        "capability": "Live PostgreSQL user_data/hardware_catalog/software_catalog persistence, catalog matching, and Phase 2 compute opt-in",
        "scope": "database_and_downstream",
        "reason": (
            "Study module returns in-memory observation and catalog_projection dicts with catalog_id=None, "
            "match_confidence=None, passive_only=True, and compute_opt_in_granted=False."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
)

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/(?:Users|home)/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket, HTTP fetch, or subprocess is invoked."""

    def _deny(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny)


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "synthetic": True,
        "schema_version": "1.0.0",
        "source_id": DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111118180",
        "observation_id": "22222222-2222-4222-8222-222222228180",
        "observed_at": "2026-12-07T18:00:00Z",
        "ingested_at": "2026-12-07T18:00:04Z",
        "consent_active": True,
        "uname": {
            "sysname": "NetBSD",
            "release": "10.0",
            "machine": "amd64",
            "processor": "x86_64",
            "version": "NetBSD 10.0 (GENERIC) #0: synthetic",
        },
        "sysctl": {
            "kern.ostype": "NetBSD",
            "kern.osrelease": "10.0",
            "kern.version": "NetBSD 10.0 (GENERIC) #0: synthetic",
            "hw.machine": "amd64",
            "hw.machine_arch": "x86_64",
            "hw.model": "Synthetic NetBSD CPU",
            "hw.ncpu": 4,
            "hw.ncpuonline": 4,
            "hw.physmem64": 8589934592,
            "hw.usermem64": 8300000000,
            "hw.pagesize": 4096,
            "machdep.dmi.system-vendor": "Synthetic Vendor",
            "machdep.dmi.system-product": "SynthNode 100",
        },
        "drvctl": {"status": "observed", "devices": ["mainbus0", "pci0"]},
        "pci": {"status": "observed", "devices": [{"bus": 0, "device": 0, "description": "Synthetic Host"}]},
        "usb": {"status": "observed", "devices": []},
        "pkgsrc": {
            "status": "observed",
            "pkgdb_dir": "/usr/pkg/pkgdb",
            "packages": [{"pkgname": "curl-8.10.1", "pkgpath": "www/curl", "license": "curl"}],
        },
        "pkgin": {"status": "observed", "packages": ["curl-8.10.1"]},
        "base_sets": {"status": "observed", "sets": ["base", "etc"]},
    }
    payload.update(overrides)
    return payload


def _assert_observation_matches_v1_schema(obs: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    allowed = set(OBS_SCHEMA["properties"])
    assert required <= set(obs), f"Missing v1 required keys: {required - set(obs)}"
    assert set(obs) <= allowed, f"Unexpected v1 keys: {set(obs) - allowed}"
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert isinstance(obs["source_record_id"], str)
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(obs["observed_at"]), obs["observed_at"]
    assert _UTC_RE.fullmatch(obs["ingested_at"]), obs["ingested_at"]
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert isinstance(obs["raw_value"], dict)
    assert isinstance(obs["normalized_value"], dict)
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in {"observed", "partial", "unknown", "conflicting"}
    assert isinstance(quality["reasons"], list)
    assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def _assert_subset_matches(expected: Any, actual: Any, path: str = "$") -> None:
    if isinstance(expected, dict):
        assert isinstance(actual, dict), f"{path}: expected dict, got {type(actual).__name__}"
        for key, exp_val in expected.items():
            assert key in actual, f"{path}.{key} missing"
            _assert_subset_matches(exp_val, actual[key], f"{path}.{key}")
    elif isinstance(expected, list):
        assert isinstance(actual, list), f"{path}: expected list, got {type(actual).__name__}"
        assert len(actual) == len(expected), f"{path}: len {len(actual)} != {len(expected)}"
        for idx, (exp_item, act_item) in enumerate(zip(expected, actual)):
            _assert_subset_matches(exp_item, act_item, f"{path}[{idx}]")
    else:
        assert actual == expected, f"{path}: {actual!r} != {expected!r}"


def _extract_error_codes_from_source(source: str) -> set[str]:
    tree = ast.parse(source)
    codes: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key_node, val_node in zip(node.keys, node.values):
                if (
                    isinstance(key_node, ast.Constant)
                    and key_node.value == "code"
                    and isinstance(val_node, ast.Constant)
                    and isinstance(val_node.value, str)
                ):
                    codes.add(val_node.value)
    return codes


def build_contract_verification_report() -> dict[str, Any]:
    """Run all ST01 and parent fixture cases offline and return a deterministic report."""
    st01_case_summaries: list[dict[str, Any]] = []
    st01_evals: list[dict[str, Any]] = []
    for case in ST01_CASES_DOC["cases"]:
        res = evaluate_netbsd_inventory(case["payload"])
        st01_evals.append(res)
        obs = res["observation"]
        proj = res["catalog_projection"]
        cov = res["coverage_row"]
        st01_case_summaries.append(
            {
                "id": case["id"],
                "category": case["category"],
                "valid": res["valid"],
                "status": res["status"],
                "quality_state": obs["quality"]["state"] if obs else None,
                "osrelease": cov["osrelease"] if cov else None,
                "machine_port": cov["machine_port"] if cov else None,
                "machine_arch": cov["machine_arch"] if cov else None,
                "hardware_visibility": cov["hardware_visibility"] if cov else None,
                "pkgsrc_visibility": cov["pkgsrc_visibility"] if cov else None,
                "hardware_admissible": proj["hardware_catalog"]["admissible"] if proj else None,
                "software_admissible": proj["software_catalog"]["admissible"] if proj else None,
            }
        )

    st01_negative_summaries: list[dict[str, Any]] = []
    for neg in ST01_NEGATIVES_DOC["cases"]:
        res = evaluate_netbsd_inventory(neg["payload"])
        codes = [err["code"] for err in res["errors"]]
        classes = [
            "denied"
            if code in DENIED_ERROR_CODES
            else "malformed"
            if code in MALFORMED_ERROR_CODES
            else "unclassified"
            for code in codes
        ]
        st01_negative_summaries.append(
            {
                "id": neg["id"],
                "valid": res["valid"],
                "status": res["status"],
                "error_codes": codes,
                "error_classes": classes,
            }
        )

    chart = build_coverage_chart(st01_evals)

    return {
        "work_item": "UAD-E11-WP16-T01-ST02",
        "issue": 818,
        "parent_work_item": "UAD-E11-WP16-T01",
        "parent_issue": 787,
        "sibling_fixture_work_item": "UAD-E11-WP16-T01-ST01",
        "sibling_fixture_issue": 817,
        "contract": "uad.e11.bsd.netbsd_study",
        "contract_version": ST01_CASES_DOC["contract_version"],
        "invariant": INVARIANT_STATEMENT,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "production_registration_allowed": False,
        "independent_from_other_bsds": True,
        "osquery_parity_assumed": False,
        "exercised": {
            "st01_fixture_cases": len(ST01_CASES_DOC["cases"]),
            "st01_expected_cases": len(ST01_EXPECTED_DOC["expected_by_case_id"]),
            "st01_negative_controls": len(ST01_NEGATIVES_DOC["cases"]),
            "st01_catalog_boundary_controls": len(ST01_NEGATIVES_DOC["catalog_boundary_controls"]),
            "parent_fixture_cases": len(PARENT_CASES_DOC["cases"]),
            "tested_release_arch_targets": len(TESTED_RELEASE_ARCH_MATRIX),
            "coverage_chart_missing_tested_targets": len(chart["missing_tested_targets"]),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "error_class_partition": {
            "denied": sorted(DENIED_ERROR_CODES),
            "malformed": sorted(MALFORMED_ERROR_CODES),
        },
        "st01_case_summaries": st01_case_summaries,
        "st01_negative_summaries": st01_negative_summaries,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Per-WP module loading, layout, and hygiene --------------------------


def test_module_loaded_under_per_wp_sys_modules_key() -> None:
    assert COLLECTOR_MODULE_KEY in sys.modules
    assert sys.modules[COLLECTOR_MODULE_KEY] is study
    assert study.__name__ == COLLECTOR_MODULE_KEY
    assert study.__file__ == str(MODULE_PATH)


def test_layout_no_init_py_no_db_and_doc_alignment() -> None:
    for required in (
        MODULE_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_CASES_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert required.is_file(), f"Missing required path: {required}"

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (STUDY_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for token in (
        "UAD-E11-WP16-T01",
        "#787",
        "#817",
        "#818",
        "collectors/bsd/netbsd-study/e11_wp16_netbsd_study.py",
        "not-yet-verified",
    ):
        assert token in CONTRACT_DOC, token

    for ref_url in PINNED_REFERENCES.values():
        assert ref_url in CONTRACT_DOC, ref_url

    for rel, port, arch in TESTED_RELEASE_ARCH_MATRIX:
        assert f"`{rel}`" in CONTRACT_DOC, rel
        assert f"`{port}`" in CONTRACT_DOC, port
        assert f"`{arch}`" in CONTRACT_DOC, arch

    for collection_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection_name in THREE_COLLECTIONS_DOC
        assert collection_name in CONTRACT_DOC

    # Each proposed capability pairs a pinned doc anchor with a distinct synthetic fixture.
    parent_by_id = {c["id"]: c for c in PARENT_CASES_DOC["cases"]}
    pinned_ids = [spec["pinned_fixture_id"] for spec in CAPABILITY_SPECS.values()]
    assert len(pinned_ids) == len(set(pinned_ids))
    for cap_id, spec in CAPABILITY_SPECS.items():
        assert cap_id in CONTRACT_DOC, cap_id
        assert spec["doc_anchor"] in CONTRACT_DOC, spec["doc_anchor"]
        pinned_id = spec["pinned_fixture_id"]
        assert pinned_id in parent_by_id, f"missing pinned fixture {pinned_id!r} for {cap_id}"
        assert pinned_id in CONTRACT_DOC, pinned_id
        assert parent_by_id[pinned_id]["doc_ref"].endswith(f"#{spec['doc_anchor']}")

    for path in (
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_CASES_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), str(path)


# --- 2. BSD Research Guard (#816/#818) --------------------------------------


def test_bsd_research_guard_no_production_registration_and_zero_cross_bsd_parity() -> None:
    # Strictly research-only: no production registration from research.
    assert PINNED_PLATFORM_MATRIX_STATUS == "not-yet-verified"
    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    netbsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "NetBSD")
    assert netbsd_entry["status"] == "not-yet-verified"
    assert netbsd_entry["evidence"] is None
    assert "not-yet-verified" in CONTRACT_DOC

    for doc in (ST01_CASES_DOC, ST01_EXPECTED_DOC, ST01_NEGATIVES_DOC):
        assert doc["production_registration_allowed"] is False

    # Strict isolation from OpenBSD and FreeBSD collector/study modules.
    assert OPENBSD_STUDY_DIR.is_dir()
    assert FREEBSD_DIR.is_dir()
    assert "openbsd-study" not in STUDY_SRC
    assert "e11_wp15_openbsd_study" not in STUDY_SRC
    assert "e11_wp14_freebsd_collector" not in STUDY_SRC
    assert {"freebsd", "openbsd", "dragonfly", "dragonflybsd", "hardenedbsd", "midnightbsd"} <= OTHER_BSD_OS_NAMES

    # Every other BSD kernel fails closed with cross_bsd_parity_rejected.
    for other_bsd in sorted(OTHER_BSD_OS_NAMES):
        res = evaluate_netbsd_inventory(
            _base_payload(
                uname={"sysname": other_bsd, "release": "1.0", "machine": "amd64", "processor": "amd64"},
                sysctl={"kern.ostype": other_bsd, "kern.osrelease": "1.0", "hw.machine": "amd64", "hw.machine_arch": "amd64"},
            )
        )
        assert res["valid"] is False
        assert res["status"] == "rejected"
        assert res["observation"] is None
        assert res["catalog_projection"] is None
        assert [e["code"] for e in res["errors"]] == ["cross_bsd_parity_rejected"]


# --- 3. ST01 & parent fixture cases and expected outputs --------------------


def _verify_valid_case(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["id"]
    assert case["doc_ref"].startswith("docs/architecture/contracts/e11-16-bsd-netbsd-study.md#")
    before = copy.deepcopy(case["payload"])
    result = evaluate_netbsd_inventory(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"

    expected_sha = hashlib.sha256(
        json.dumps(case["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    obs = result["observation"]
    proj = result["catalog_projection"]
    cov = result["coverage_row"]
    assert obs is not None and proj is not None and cov is not None
    _assert_observation_matches_v1_schema(obs)

    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"], f"{case['id']}: missing reason {reason!r}"

    norm = obs["normalized_value"]
    assert norm["platform"] == "NetBSD"
    assert norm["platform_matrix_status"] == "not-yet-verified"
    assert norm["independent_from_other_bsds"] is True
    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False
    assert norm["osquery_parity_assumed"] is False
    assert norm["release_arch_tested"] is expect["release_arch_tested"]
    assert norm["kernel"]["osrelease"] == expect["osrelease"]
    assert norm["kernel"]["machine_port"] == expect["machine_port"]
    assert norm["kernel"]["machine_arch"] == expect["machine_arch"]
    assert norm["hardware"]["visibility"] == expect["hardware_visibility"]
    assert norm["hardware"]["inferred"] is False
    assert norm["pkgsrc"]["pkgsrc_visibility"] == expect["pkgsrc_visibility"]
    assert norm["pkgsrc"]["pkgin_visibility"] == expect["pkgin_visibility"]
    assert norm["pkgsrc"]["base_sets_visibility"] == expect["base_sets_visibility"]
    assert norm["pkgsrc"]["pkgsrc_package_count"] == expect["pkgsrc_package_count"]
    assert norm["pkgsrc"]["pkgdb_matches_release_default"] == expect["pkgdb_matches_release_default"]
    assert norm["pkgsrc"]["base_vs_pkgsrc_separated"] is True
    assert norm["pkgsrc"]["inferred"] is False

    for cap_id, cap_state in result["capability_visibility"].items():
        assert cap_state in VALID_VISIBILITY_STATES, f"{case['id']}: invalid {cap_id}={cap_state!r}"
    for cap_id, cap_state in expect.get("expected_capabilities", {}).items():
        assert result["capability_visibility"][cap_id] == cap_state, f"{case['id']}: {cap_id}"

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    assert DEFAULT_SOURCE_ID not in proj_dump
    if "tenant_id" in case["payload"]:
        assert case["payload"]["tenant_id"] not in proj_dump


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DOC["cases"],
    ids=[c["id"] for c in ST01_CASES_DOC["cases"]],
)
def test_st01_fixture_cases_verified_against_collector(case: dict[str, Any]) -> None:
    _verify_valid_case(case)


@pytest.mark.parametrize(
    "case_id",
    list(ST01_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_output_matches_collector_output(case_id: str) -> None:
    cases_by_id = {c["id"]: c for c in ST01_CASES_DOC["cases"]}
    res = evaluate_netbsd_inventory(cases_by_id[case_id]["payload"])
    assert res["valid"] is True
    obs = res["observation"]
    proj = res["catalog_projection"]
    actual = {
        "status": res["status"],
        "quality": obs["quality"],
        "kernel": obs["normalized_value"]["kernel"],
        "hardware": obs["normalized_value"]["hardware"],
        "pkgsrc": obs["normalized_value"]["pkgsrc"],
        "capability_visibility": res["capability_visibility"],
        "hardware_catalog": proj["hardware_catalog"],
        "software_catalog": proj["software_catalog"],
    }
    _assert_subset_matches(ST01_EXPECTED_DOC["expected_by_case_id"][case_id], actual, path=case_id)


@pytest.mark.parametrize(
    "case",
    PARENT_CASES_DOC["cases"],
    ids=[c["id"] for c in PARENT_CASES_DOC["cases"]],
)
def test_parent_fixture_cases_verified_against_collector(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["id"]
    if case["expect"]["valid"]:
        _verify_valid_case(case)
        return

    before = copy.deepcopy(case["payload"])
    res = evaluate_netbsd_inventory(case["payload"])
    assert case["payload"] == before
    assert res["valid"] is False
    assert res["status"] == case["expect"]["status"]
    assert res["observation"] is None
    assert res["catalog_projection"] is None
    actual_codes = [e["code"] for e in res["errors"]]
    assert actual_codes == case["expect"]["error_codes"]
    assert set(actual_codes) <= ALL_EMITTED_ERROR_CODES
    dumped = json.dumps(res, sort_keys=True)
    for forbidden_val in case["expect"].get("must_not_contain", []):
        assert forbidden_val not in dumped


# --- 4. ST01 negative controls & catalog boundary controls ------------------


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["id"]
    before = copy.deepcopy(case["payload"])
    res = evaluate_netbsd_inventory(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert res["valid"] is expect["valid"]
    assert res["status"] == expect["status"]
    assert res["observation"] is None
    assert res["catalog_projection"] is None

    actual_codes = [err["code"] for err in res["errors"]]
    for code in expect["error_codes"]:
        assert code in actual_codes, f"{case['id']}: missing {code!r} in {actual_codes}"
    assert set(actual_codes) <= ALL_EMITTED_ERROR_CODES

    dumped = json.dumps(res, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["catalog_boundary_controls"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["catalog_boundary_controls"]],
)
def test_st01_catalog_boundary_controls_reject_unit_leaks(control: dict[str, Any]) -> None:
    assert control.get("synthetic") is True
    with pytest.raises(NetBSDStudyError):
        study._assert_no_unit_identifiers(control["projection"])


# --- 5. Package-specific invariants -----------------------------------------


def test_chart_hardware_and_pkgsrc_visibility_by_release_arch_and_keep_missing_unknown() -> None:
    # 1) Full tested release/arch matrix coverage yields 0 missing_tested_targets.
    baseline_ids = {
        "st01-netbsd-10-0-amd64-complete-sysctl-text",
        "st01-netbsd-10-1-evbarm-aarch64-fdt",
        "st01-netbsd-10-0-evbarm-earmv7hf-missing-pkgin",
        "st01-netbsd-9-4-amd64-legacy-var-db-pkg",
    }
    cases = [c for c in ST01_CASES_DOC["cases"] if c["id"] in baseline_ids]
    evals = [evaluate_netbsd_inventory(c["payload"]) for c in cases]
    chart = build_coverage_chart(evals)

    assert chart["contract"] == "uad.e11.bsd.netbsd_study"
    assert chart["platform"] == "NetBSD"
    assert chart["platform_matrix_status"] == "not-yet-verified"
    assert chart["independent_from_other_bsds"] is True
    assert len(chart["rows"]) == len(TESTED_RELEASE_ARCH_MATRIX) == 4
    assert chart["missing_tested_targets"] == []

    # Separate port (evbarm) vs CPU ABI (aarch64 vs earmv7hf) are preserved distinctly.
    evbarm_rows = [r for r in chart["rows"] if r["machine_port"] == "evbarm"]
    assert {(r["osrelease"], r["machine_arch"]) for r in evbarm_rows} == {
        ("10.1", "aarch64"),
        ("10.0", "earmv7hf"),
    }

    # 2) Omitting tested targets leaves missing_tested_targets explicitly unknown (never inferred).
    partial_chart = build_coverage_chart(evals[:2])
    assert len(partial_chart["missing_tested_targets"]) == 2
    for missing in partial_chart["missing_tested_targets"]:
        assert missing["hardware_visibility"] == "unknown"
        assert missing["pkgsrc_visibility"] == "unknown"
        assert missing["reason"] == "missing_evaluation_source"

    # 3) Rejected/malformed evaluations are never charted into coverage rows.
    rejected_eval = evaluate_netbsd_inventory(_base_payload(consent_active=False))
    assert rejected_eval["valid"] is False
    empty_chart = build_coverage_chart([rejected_eval])
    assert empty_chart["rows"] == []
    assert len(empty_chart["missing_tested_targets"]) == len(TESTED_RELEASE_ARCH_MATRIX)

    # 4) Architecture boundaries: DMI supported on amd64/unsupported on evbarm; FDT inverse.
    amd64_res = evals[0]
    assert amd64_res["capability_visibility"]["hardware_dmi_smbios_amd64"] == "observed"
    assert amd64_res["capability_visibility"]["hardware_fdt_evbarm"] == "unsupported_on_arch"
    evbarm_res = evals[1]
    assert evbarm_res["capability_visibility"]["hardware_dmi_smbios_amd64"] == "unsupported_on_arch"
    assert evbarm_res["capability_visibility"]["hardware_fdt_evbarm"] == "observed"

    # 5) Legacy PKGDBDIR (/var/db/pkg on 9.4 vs /usr/pkg/pkgdb on 10.x) and mismatch detection.
    mismatch_pkgdb = evaluate_netbsd_inventory(
        _base_payload(
            pkgsrc={
                "status": "observed",
                "pkgdb_dir": "/var/db/pkg",
                "packages": [{"pkgname": "curl-8.10.1", "pkgpath": "www/curl"}],
            }
        )
    )
    assert mismatch_pkgdb["valid"] is True
    assert mismatch_pkgdb["observation"]["normalized_value"]["pkgsrc"]["expected_pkgdb_default"] == "/usr/pkg/pkgdb"
    assert mismatch_pkgdb["observation"]["normalized_value"]["pkgsrc"]["pkgdb_matches_release_default"] is False

    # 6) Missing pkgsrc / pkgin / base_sets never fabricate 0 packages or empty sets.
    missing_pkg = evaluate_netbsd_inventory(
        _base_payload(pkgsrc=None, pkgin={"status": "missing"}, base_sets={"status": "not_found"})
    )
    assert missing_pkg["valid"] is True
    pkgsrc_norm = missing_pkg["observation"]["normalized_value"]["pkgsrc"]
    assert pkgsrc_norm["pkgsrc_visibility"] == "unknown"
    assert pkgsrc_norm["pkgsrc_package_count"] is None
    assert pkgsrc_norm["pkgsrc_packages"] is None
    assert pkgsrc_norm["pkgin_visibility"] == "unknown"
    assert pkgsrc_norm["pkgin_package_count"] is None
    assert pkgsrc_norm["base_sets_visibility"] == "unknown"
    assert pkgsrc_norm["base_sets"] is None
    assert pkgsrc_norm["base_vs_pkgsrc_separated"] is True
    assert pkgsrc_norm["inferred"] is False
    assert missing_pkg["catalog_projection"]["software_catalog"]["admissible"] is False

    # 7) Untested release/port stays unverified_target with inferred=False & admissible=False.
    untested = evaluate_netbsd_inventory(
        _base_payload(
            uname={"sysname": "NetBSD", "release": "7.0", "machine": "sparc64", "processor": "sparc64"},
            sysctl={"kern.ostype": "NetBSD", "kern.osrelease": "7.0", "hw.machine": "sparc64", "hw.machine_arch": "sparc64"},
            pkgsrc=None,
            pkgin=None,
            base_sets=None,
            drvctl=None,
            pci=None,
            usb=None,
        )
    )
    assert untested["valid"] is True
    assert untested["status"] == "unverified_target"
    assert untested["observation"]["quality"]["state"] == "unknown"
    assert "untested_release_architecture" in untested["observation"]["quality"]["reasons"]
    assert untested["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert untested["catalog_projection"]["software_catalog"]["admissible"] is False
    assert untested["coverage_row"]["inferred"] is False


def test_parsers_and_port_arch_conflict_rules() -> None:
    raw_summary = (
        "PKGNAME=rsync-3.3.0\n"
        "PKGPATH=net/rsync\n"
        "OPSYS=NetBSD\n"
        "OS_VERSION=10.0\n"
        "MACHINE_ARCH=x86_64\n"
        "LICENSE=gnu-gpl-v3\n\n"
        "PKGNAME=tmux-3.5a\n"
        "PKGPATH=misc/tmux\n"
    )
    parsed_pkgs = parse_pkg_info_summary(raw_summary)
    assert len(parsed_pkgs) == 2
    assert parsed_pkgs[0]["package_name"] == "rsync"
    assert parsed_pkgs[0]["package_version"] == "3.3.0"
    assert parsed_pkgs[1]["origin"] == "pkgsrc"

    parsed_sysctl = parse_sysctl_text("# comment\nkern.ostype = NetBSD\nhw.machine=evbarm\n")
    assert parsed_sysctl == {"kern.ostype": "NetBSD", "hw.machine": "evbarm"}

    assert "aarch64" in KNOWN_PORT_ARCHES["evbarm"]
    assert "earmv7hf" in KNOWN_PORT_ARCHES["evbarm"]
    assert "x86_64" in KNOWN_PORT_ARCHES["amd64"]


# --- 6. Explicit unknown / denied / malformed separation --------------------


def test_explicit_unknown_denied_permission_limited_and_malformed_separation() -> None:
    # Error-code sets emitted by the study module are strictly disjoint and exhaustive.
    assert DENIED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    emitted_in_src = _extract_error_codes_from_source(STUDY_SRC)
    assert emitted_in_src == ALL_EMITTED_ERROR_CODES

    # Visibility state buckets are strictly disjoint and cover VALID_VISIBILITY_STATES.
    assert UNKNOWN_VISIBILITY_STATES.isdisjoint(PERMISSION_LIMITED_STATES)
    assert UNKNOWN_VISIBILITY_STATES.isdisjoint(ARCH_UNSUPPORTED_STATES)
    assert UNKNOWN_VISIBILITY_STATES.isdisjoint(OBSERVED_STATES)
    assert PERMISSION_LIMITED_STATES.isdisjoint(ARCH_UNSUPPORTED_STATES)
    assert (
        UNKNOWN_VISIBILITY_STATES | PERMISSION_LIMITED_STATES | ARCH_UNSUPPORTED_STATES | OBSERVED_STATES
    ) == VALID_VISIBILITY_STATES

    # 1) Denied: consent_active=False -> status="rejected", code="consent_revoked".
    denied_consent = evaluate_netbsd_inventory(_base_payload(consent_active=False))
    assert denied_consent["valid"] is False
    assert denied_consent["status"] == "rejected"
    assert [e["code"] for e in denied_consent["errors"]] == ["consent_revoked"]
    assert set(e["code"] for e in denied_consent["errors"]) <= DENIED_ERROR_CODES

    # 2) Permission-limited hardware -> os_permission_limited (never unknown or 0 devices).
    perm_res = evaluate_netbsd_inventory(
        _base_payload(
            drvctl={"status": "permission_denied", "reason": "dev_drvctl_eperm"},
            pci={"status": "os_permission_limited", "reason": "dev_pci0_eacces"},
            usb={"status": "observed", "devices": []},
        )
    )
    assert perm_res["valid"] is True
    assert perm_res["status"] == "partial"
    assert perm_res["capability_visibility"]["hardware_device_tree_drvctl"] == "os_permission_limited"
    assert perm_res["capability_visibility"]["hardware_pci_usb_bus_enumeration"] == "os_permission_limited"
    assert perm_res["observation"]["normalized_value"]["hardware"]["drvctl_device_count"] is None
    assert perm_res["observation"]["normalized_value"]["hardware"]["pci_device_count"] is None

    # 3) Missing sources -> explicit unknown (never os_permission_limited or 0).
    unk_res = evaluate_netbsd_inventory(
        _base_payload(drvctl=None, pci=None, usb=None, pkgsrc=None, pkgin=None, base_sets=None)
    )
    assert unk_res["valid"] is True
    assert unk_res["capability_visibility"]["hardware_device_tree_drvctl"] == "unknown"
    assert unk_res["capability_visibility"]["hardware_pci_usb_bus_enumeration"] == "unknown"
    assert unk_res["capability_visibility"]["pkgsrc_installed_pkg_info"] == "unknown"

    # 4) Malformed status string -> status="malformed", code="invalid_value".
    bad_status = evaluate_netbsd_inventory(_base_payload(drvctl={"status": "bogus_status"}))
    assert bad_status["valid"] is False
    assert bad_status["status"] == "malformed"
    assert [e["code"] for e in bad_status["errors"]] == ["invalid_value"]
    assert set(e["code"] for e in bad_status["errors"]) <= MALFORMED_ERROR_CODES


# --- 7. Zero device-control commands (runtime + static AST) -----------------


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_zero_device_control_commands_top_level_and_nested_rejected(control_key: str) -> None:
    top_payload = _base_payload()
    top_payload[control_key] = True
    top_res = evaluate_netbsd_inventory(top_payload)
    assert top_res["valid"] is False
    assert top_res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in top_res["errors"])

    nested_payload = _base_payload()
    nested_payload["drvctl"] = {"status": "observed", "devices": [], control_key: "attempt"}
    nested_res = evaluate_netbsd_inventory(nested_payload)
    assert nested_res["valid"] is False
    assert nested_res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in nested_res["errors"])


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_always_rejected_and_never_echoed(secret_key: str) -> None:
    sentinel = f"synthetic-nonprod-{secret_key}-do-not-echo"
    payload = _base_payload()
    payload["sysctl"][secret_key] = sentinel
    res = evaluate_netbsd_inventory(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "secret_present" for e in res["errors"])
    assert sentinel not in json.dumps(res, sort_keys=True)


def test_collector_ast_imports_only_stdlib_and_zero_device_control() -> None:
    tree = ast.parse(STUDY_SRC)
    imported_roots: set[str] = set()
    called_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                called_names.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                called_names.add(node.func.attr)

    assert imported_roots <= ALLOWED_COLLECTOR_STDLIB_IMPORTS, (
        imported_roots - ALLOWED_COLLECTOR_STDLIB_IMPORTS
    )
    assert imported_roots.isdisjoint(FORBIDDEN_CONTROL_OR_IO_MODULES)
    assert called_names.isdisjoint(FORBIDDEN_CONTROL_OR_IO_CALLS)

    lowered = STUDY_SRC.lower()
    for snippet in FORBIDDEN_SHELL_COMMAND_SNIPPETS:
        assert snippet not in lowered, f"Forbidden command snippet {snippet!r} in collector"


# --- 8. Three-collection isolation & unit-identifier suppression ------------


def test_three_collection_unit_suppression_and_raw_lineage() -> None:
    sensitive = [
        "SYNTH-UNIT-SERIAL-818",
        "SYNTH-DMI-SERIAL-818",
        "33333333-3333-4333-8333-333333338180",
        "02:00:00:16:81:80",
        "synth-unit-818.example.invalid",
        "synth-sysctl-818.example.invalid",
        "EXAMPLE-HOSTID-818",
        "SYNTH-DMESG-SERIAL-818",
    ]
    payload = _base_payload(
        serial_number=sensitive[0],
        hostname=sensitive[4],
        extra_unlisted_field="ignored-synthetic-extra",
        network_interfaces=[{"name": "wm0", "lladdr": sensitive[3]}],
        dmi={
            "system-vendor": "Synthetic Vendor",
            "system-product": "SynthNode 100",
            "system-serial": sensitive[1],
            "system-uuid": sensitive[2],
            "unknown-dmi-key": "dropped-synthetic",
        },
        dmesg={
            "status": "observed",
            "raw_text": (
                "NetBSD 10.0 (GENERIC)\n"
                f"machdep.dmi.system-serial: {sensitive[7]}\n"
                "wm0: Synthetic Ethernet"
            ),
        },
    )
    payload["sysctl"]["kern.hostname"] = sensitive[5]
    payload["sysctl"]["kern.hostid"] = sensitive[6]
    payload["sysctl"]["vm.anonmax"] = "80"

    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    res = evaluate_netbsd_inventory(payload)
    assert res["valid"] is True
    assert res["raw_lineage"]["raw_payload_sha256"] == expected_sha
    assert "extra_unlisted_field" in res["raw_lineage"]["dropped_fields"]
    assert "dmi.unknown-dmi-key" in res["raw_lineage"]["dropped_fields"]
    assert "sysctl.vm.anonmax" in res["raw_lineage"]["dropped_fields"]

    dumped = json.dumps(res, sort_keys=True)
    for item in sensitive:
        assert item not in dumped, f"leaked suppressed unit identifier {item!r}"

    for expected_path in (
        "serial_number",
        "hostname",
        "network_interfaces[0].lladdr",
        "dmi.system-serial",
        "dmi.system-uuid",
        "sysctl.kern.hostname",
        "sysctl.kern.hostid",
        "dmesg.raw_text.sensitive_line",
    ):
        assert expected_path in res["suppressed_fields"]
        assert expected_path in res["catalog_projection"]["suppressed_fields"]

    for forbidden_key in sorted(UNIT_SENSITIVE_KEYS | {"device_id", "source_id", "observation_id", "tenant_id"}):
        with pytest.raises(NetBSDStudyError):
            study._assert_no_unit_identifiers({"software_catalog": {forbidden_key: "synthetic"}})


# --- 9. Explicit unexercised-capability reporting ---------------------------


def test_unexercised_capabilities_explicitly_reported_and_deterministic() -> None:
    report_a = build_contract_verification_report()
    report_b = build_contract_verification_report()
    assert report_a == report_b

    assert report_a["work_item"] == "UAD-E11-WP16-T01-ST02"
    assert report_a["issue"] == 818
    assert report_a["parent_work_item"] == "UAD-E11-WP16-T01"
    assert report_a["parent_issue"] == 787
    assert report_a["sibling_fixture_work_item"] == "UAD-E11-WP16-T01-ST01"
    assert report_a["sibling_fixture_issue"] == 817
    assert report_a["contract"] == "uad.e11.bsd.netbsd_study"
    assert report_a["invariant"] == INVARIANT_STATEMENT
    assert report_a["platform_matrix_status"] == "not-yet-verified"
    assert report_a["production_registration_allowed"] is False
    assert report_a["independent_from_other_bsds"] is True
    assert report_a["osquery_parity_assumed"] is False

    assert report_a["offline_only"] is True
    assert report_a["live_device_used"] is False
    assert report_a["device_runtime_proven"] is False
    assert report_a["zero_device_control_commands"] is True
    assert report_a["unknown_denied_separated"] is True

    exercised = report_a["exercised"]
    assert exercised["st01_fixture_cases"] == len(ST01_CASES_DOC["cases"]) == 9
    assert exercised["st01_expected_cases"] == len(ST01_EXPECTED_DOC["expected_by_case_id"]) == 9
    assert exercised["st01_negative_controls"] == len(ST01_NEGATIVES_DOC["cases"]) == 13
    assert exercised["st01_catalog_boundary_controls"] == len(ST01_NEGATIVES_DOC["catalog_boundary_controls"]) == 5
    assert exercised["parent_fixture_cases"] == len(PARENT_CASES_DOC["cases"]) == 16
    assert exercised["tested_release_arch_targets"] == len(TESTED_RELEASE_ARCH_MATRIX) == 4
    assert exercised["coverage_chart_missing_tested_targets"] == 0

    for neg_summary in report_a["st01_negative_summaries"]:
        assert "unclassified" not in neg_summary["error_classes"], neg_summary

    unexercised = report_a["unexercised_capabilities"]
    assert len(unexercised) >= 5
    seen_ids: set[str] = set()
    for entry in unexercised:
        assert set(entry) == {
            "id",
            "capability",
            "scope",
            "reason",
            "status",
            "device_runtime_proven",
            "evidence_ref",
        }
        assert entry["id"] and entry["id"] not in seen_ids
        seen_ids.add(entry["id"])
        assert entry["status"] == "unexercised_offline"
        assert entry["device_runtime_proven"] is False
        assert (ROOT / entry["evidence_ref"]).is_file(), entry["evidence_ref"]
        assert not _LOCAL_HOME_RE.search(entry["reason"]), entry["reason"]
