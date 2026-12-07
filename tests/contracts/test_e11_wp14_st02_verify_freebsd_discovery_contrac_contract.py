"""Offline contract verification suite for UAD-E11-WP14-T01-ST02 (#814).

Verifies the FreeBSD authorized package and hardware snapshot collector
contract (``docs/architecture/contracts/e11-14-bsd-freebsd.md``) and parent T01
collector module (``collectors/bsd/freebsd/e11_wp14_freebsd_collector.py``, #785)
against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/bsd/freebsd/`` (#813), as well as the parent fixture
bundle.

Package-specific invariant:
    Distinguish pkg product/version/origin from kernel/userland and preserve
    unknown revisions.

Enforces:
    - All ST01 and parent fixture cases (host, jail vs host, kernel/userland
      distinction & skew, unknown package origin, malformed package origin,
      unknown hardware/kernel/userland revisions, unknown execution context,
      conflicting jail/host signals, unapproved OS/unsupported arch) and all
      negative controls & catalog boundary controls against the real collector.
    - Explicit separation of ``unknown`` (unknown context, unknown revision,
      unknown package origin, unknown OS release), ``denied`` / ``rejected``
      (unauthorized snapshot, passive Phase 1 violation, secret present, jail
      denied host hardware ownership), and ``malformed`` (missing
      authorization, malformed pkg query/origin/sysctl, timestamp skew, invalid
      envelope, unknown extension), with zero inference.
    - Strict PostgreSQL three-collection isolation (``user_data``,
      ``hardware_catalog``, ``software_catalog``), unit-identifier suppression,
      and SHA-256 raw payload lineage preservation.
    - Zero device-control commands at runtime and via static AST inspection.
    - Explicit reporting of unexercised live-FreeBSD/database capabilities.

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
COLLECTOR_DIR = ROOT / "collectors" / "bsd" / "freebsd"
MODULE_PATH = COLLECTOR_DIR / "e11_wp14_freebsd_collector.py"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "freebsd"

ST01_CASES_PATH = FIXTURES_DIR / "st01_cases.json"
ST01_EXPECTED_PATH = FIXTURES_DIR / "st01_expected_output.json"
ST01_NEGATIVES_PATH = FIXTURES_DIR / "st01_negative_controls.json"

PARENT_CASES_PATH = FIXTURES_DIR / "cases.json"
PARENT_EXPECTED_PATH = FIXTURES_DIR / "expected_output.json"
PARENT_NEGATIVES_PATH = FIXTURES_DIR / "negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-14-bsd-freebsd.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

COLLECTOR_MODULE_KEY = "uad_e11_wp14_st02_freebsd_collector"

INVARIANT_STATEMENT = (
    "Distinguish pkg product/version/origin from kernel/userland and preserve unknown revisions."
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


collector = _load_module(COLLECTOR_MODULE_KEY, MODULE_PATH)

APPROVED_FREEBSD_RELEASES = collector.APPROVED_FREEBSD_RELEASES
APPROVED_HARDWARE_PROFILES = collector.APPROVED_HARDWARE_PROFILES
CATALOG_FORBIDDEN_UNIT_KEYS = collector.CATALOG_FORBIDDEN_UNIT_KEYS
DEFAULT_SOURCE_ID = collector.DEFAULT_SOURCE_ID
FreeBSDContractError = collector.FreeBSDContractError
PASSIVE_VIOLATION_KEYS = collector.PASSIVE_VIOLATION_KEYS
PINNED_REFERENCES = collector.PINNED_REFERENCES
PLACEHOLDER_REVISIONS = collector.PLACEHOLDER_REVISIONS
SECRET_KEYS = collector.SECRET_KEYS
SUPPRESSED_KEY_NAMES = collector.SUPPRESSED_KEY_NAMES
VALID_RECORD_STATUSES = collector.VALID_RECORD_STATUSES
lookup_approved_hardware = collector.lookup_approved_hardware
parse_freebsd_release = collector.parse_freebsd_release
parse_freebsd_snapshot = collector.parse_freebsd_snapshot
parse_pkg_entries = collector.parse_pkg_entries
parse_pkg_origin = collector.parse_pkg_origin
parse_pkg_version = collector.parse_pkg_version
resolve_execution_context = collector.resolve_execution_context

COLLECTOR_SRC = MODULE_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

ST01_CASES_DOC: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_PATH.read_text(encoding="utf-8"))
ST01_NEGATIVES_DOC: dict[str, Any] = json.loads(ST01_NEGATIVES_PATH.read_text(encoding="utf-8"))
PARENT_CASES_DOC: dict[str, Any] = json.loads(PARENT_CASES_PATH.read_text(encoding="utf-8"))
PARENT_EXPECTED_DOC: dict[str, Any] = json.loads(PARENT_EXPECTED_PATH.read_text(encoding="utf-8"))
PARENT_NEGATIVES_DOC: dict[str, Any] = json.loads(PARENT_NEGATIVES_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

# Disjoint error-code classification enforcing denied vs malformed separation.
DENIED_ERROR_CODES = frozenset(
    {
        "unauthorized_snapshot",
        "passive_discovery_violation",
        "secret_present",
    }
)
MALFORMED_ERROR_CODES = frozenset(
    {
        "missing_authorization",
        "unsupported_schema_version",
        "unknown_extension",
        "invalid_type",
        "invalid_value",
        "invalid_uuid",
        "invalid_timestamp",
        "missing_field",
        "timestamp_skew",
        "malformed_sysctl_line",
        "malformed_package_entry",
    }
)
ALL_EMITTED_ERROR_CODES = DENIED_ERROR_CODES | MALFORMED_ERROR_CODES

# Disjoint record/signal status buckets separating unknown from denied/restricted & malformed.
UNKNOWN_SIGNAL_STATUSES = frozenset(
    {
        "unknown",
        "unknown_revision",
        "missing_revision",
        "unknown_origin",
        "missing",
    }
)
DENIED_OR_RESTRICTED_STATUSES = frozenset(
    {
        "rejected",
        "restricted_in_jail",
    }
)
MALFORMED_SIGNAL_STATUSES = frozenset(
    {
        "malformed",
        "malformed_origin",
        "malformed_revision",
    }
)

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
    "pkg install",
    "pkg upgrade",
    "pkg delete",
    "jexec ",
    "jail -c",
    "kldload ",
    "service ",
    "freebsd-update ",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-freebsd-userland-and-kernel-commands",
        "capability": "Live FreeBSD pkg query, freebsd-version -k/-u, uname, sysctl, and jls invocation",
        "scope": "host_and_jail_runtime",
        "reason": (
            "Offline verification replays scripted JSON/text snapshots in memory; "
            "no live FreeBSD kernel, userland, or jail host is attached."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/bsd/freebsd/e11_wp14_freebsd_collector.py",
    },
    {
        "id": "live-freebsd-smbios-hardware-evidence",
        "capability": "Live SMBIOS/DMI board-revision and hardware telemetry verification on physical FreeBSD hosts",
        "scope": "platform_matrix_hardware",
        "reason": (
            "project/platform-matrix.yaml keeps FreeBSD at status not-yet-verified with evidence: null; "
            "synthetic profiles never replace isolated hardware evidence."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "project/platform-matrix.yaml",
    },
    {
        "id": "live-postgres-three-collections-persistence",
        "capability": "Live PostgreSQL persistence and schema isolation across user_data, hardware_catalog, and software_catalog",
        "scope": "database_storage",
        "reason": (
            "Collector returns in-memory observation and catalog_projection dicts; "
            "SQL DDL, row-level access controls, and database writes are not exercised offline."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "downstream-catalog-matching-and-phase2-opt-in",
        "capability": "Catalog matching resolution (catalog_id / match_confidence) and separate Phase 2 compute participation opt-in",
        "scope": "downstream_enrichment",
        "reason": (
            "Passive Phase 1 collector always emits catalog_id=None, match_confidence=None, "
            "passive_only=True, and compute_opt_in_granted=False."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-14-bsd-freebsd.md",
    },
    {
        "id": "live-vnet-hierarchical-jails-and-pkgbase-upgrade",
        "capability": "Live multi-level hierarchical/VNET jails and live freebsd-update/pkgbase upgrade transitions",
        "scope": "runtime_lifecycle",
        "reason": (
            "Jail isolation and pkgbase/kernel/userland skew are verified via synthetic snapshot fixtures "
            "rather than live kernel jail hierarchies or live OS upgrades."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "tests/fixtures/uad/e11/bsd/freebsd/st01_cases.json",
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
        "schema_version": "1.0.0",
        "authorized": True,
        "source_id": DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111118140",
        "observation_id": "22222222-2222-4222-8222-222222228140",
        "observed_at": "2026-12-07T16:00:00Z",
        "ingested_at": "2026-12-07T16:00:04Z",
        "execution_context": {"jailed": False},
        "sysctl": {
            "kern.ostype": "FreeBSD",
            "kern.osrelease": "14.2-RELEASE-p1",
            "kern.osrevision": 199506,
            "hw.machine": "amd64",
            "hw.machine_arch": "amd64",
            "hw.model": "Synthetic EPYC-Example CPU",
            "hw.ncpu": 8,
            "hw.physmem": 17179869184,
            "security.jail.jailed": 0,
            "smbios.system.maker": "FreeBSD-Synth-Vendor",
            "smbios.system.product": "Synth-Rack-Server-G2",
            "smbios.system.version": "rev-2.1",
        },
        "base_system": {
            "kernel": {"version": "14.2-RELEASE-p1", "revision": "199506"},
            "userland": {"version": "14.2-RELEASE-p1", "revision": "1402000"},
            "uname_m": "amd64",
            "uname_p": "amd64",
        },
        "pkg_abi": "FreeBSD:14:amd64",
        "packages": [
            {
                "name": "nginx",
                "version": "1.26.2_1,3",
                "origin": "www/nginx",
                "abi": "FreeBSD:14:amd64",
            }
        ],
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
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_error"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            codes.add(node.args[0].value)
    return codes


def build_contract_verification_report() -> dict[str, Any]:
    """Run all ST01 and parent fixture cases offline and return a deterministic report."""
    st01_case_summaries: list[dict[str, Any]] = []
    for case in ST01_CASES_DOC["cases"]:
        res = parse_freebsd_snapshot(case["payload"])
        obs = res["observation"]
        proj = res["catalog_projection"]
        st01_case_summaries.append(
            {
                "id": case["id"],
                "category": case["category"],
                "valid": res["valid"],
                "status": res["status"],
                "quality_state": obs["quality"]["state"] if obs else None,
                "context_type": obs["normalized_value"]["execution_context"]["context_type"] if obs else None,
                "hardware_admissible": proj["hardware_catalog"]["admissible"] if proj else None,
                "software_admissible": proj["software_catalog"]["admissible"] if proj else None,
            }
        )

    st01_negative_summaries: list[dict[str, Any]] = []
    for neg in ST01_NEGATIVES_DOC["cases"]:
        res = parse_freebsd_snapshot(neg["payload"])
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

    return {
        "work_item": "UAD-E11-WP14-T01-ST02",
        "issue": 814,
        "parent_work_item": "UAD-E11-WP14-T01",
        "parent_issue": 785,
        "sibling_fixture_work_item": "UAD-E11-WP14-T01-ST01",
        "sibling_fixture_issue": 813,
        "contract": "uad.e11.bsd.freebsd",
        "contract_version": ST01_CASES_DOC["contract_version"],
        "invariant": INVARIANT_STATEMENT,
        "platform_matrix_status": collector.PINNED_PLATFORM_MATRIX_STATUS,
        "exercised": {
            "st01_fixture_cases": len(ST01_CASES_DOC["cases"]),
            "st01_expected_cases": len(ST01_EXPECTED_DOC["expected_by_case_id"]),
            "st01_negative_controls": len(ST01_NEGATIVES_DOC["cases"]),
            "st01_catalog_boundary_controls": len(ST01_NEGATIVES_DOC["catalog_boundary_controls"]),
            "parent_fixture_cases": len(PARENT_CASES_DOC["cases"]),
            "parent_expected_cases": len(PARENT_EXPECTED_DOC["expected_by_case_id"]),
            "parent_negative_controls": len(PARENT_NEGATIVES_DOC["cases"]),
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
    assert sys.modules[COLLECTOR_MODULE_KEY] is collector
    assert collector.__name__ == COLLECTOR_MODULE_KEY
    assert collector.__file__ == str(MODULE_PATH)


def test_layout_no_init_py_no_db_and_doc_alignment() -> None:
    for required in (
        MODULE_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_CASES_PATH,
        PARENT_EXPECTED_PATH,
        PARENT_NEGATIVES_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert required.is_file(), f"Missing required path: {required}"

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for token in (
        "UAD-E11-WP14-T01",
        "#785",
        "#813",
        "#814",
        "collectors/bsd/freebsd/e11_wp14_freebsd_collector.py",
        "not-yet-verified",
    ):
        assert token in CONTRACT_DOC, token

    for ref_url in PINNED_REFERENCES.values():
        assert ref_url in CONTRACT_DOC, ref_url
    for release in APPROVED_FREEBSD_RELEASES:
        assert f"`{release}`" in CONTRACT_DOC, release

    for collection_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection_name in THREE_COLLECTIONS_DOC
        assert collection_name in CONTRACT_DOC

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    freebsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "FreeBSD")
    assert freebsd_entry["status"] == "not-yet-verified"
    assert freebsd_entry["evidence"] is None

    for path in (
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_CASES_PATH,
        PARENT_EXPECTED_PATH,
        PARENT_NEGATIVES_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)


# --- 2. ST01 and parent fixture cases & expected outputs --------------------


def _verify_authorized_case(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["id"]
    before = copy.deepcopy(case["payload"])
    result = parse_freebsd_snapshot(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"
    assert result["status"] in VALID_RECORD_STATUSES

    expected_sha = hashlib.sha256(
        json.dumps(case["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs)

    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"], f"{case['id']}: missing reason {reason!r}"

    norm = obs["normalized_value"]
    assert norm["execution_context"]["context_type"] == expect["context_type"]
    assert norm["execution_context"]["inferred"] is False
    assert norm["hardware"]["revision_status"] == expect["hardware_revision_status"]
    assert norm["hardware"]["inferred"] is False
    assert norm["base_system"]["kernel"]["collection_surface"] == "base_system_kernel"
    assert norm["base_system"]["userland"]["collection_surface"] == "base_system_userland"
    assert norm["base_system"]["kernel"]["release"] == expect["kernel_release"]
    assert norm["base_system"]["userland"]["release"] == expect["userland_release"]
    assert norm["base_system"]["kernel_userland_skew"] is expect["kernel_userland_skew"]

    assert norm["package_summary"]["total_count"] == expect["package_count"]
    assert norm["package_summary"]["unknown_origin_count"] == expect["unknown_origin_count"]
    if "malformed_origin_count" in expect:
        assert norm["package_summary"]["malformed_origin_count"] == expect["malformed_origin_count"]
    for pkg in norm["packages"]:
        assert pkg["collection_surface"] == "pkg"
        assert pkg["inferred"] is False

    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False
    assert norm["platform_matrix_status"] == "not-yet-verified"

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]
    assert proj["software_catalog"]["os_admissible"] is expect["os_admissible"]
    assert proj["software_catalog"]["packages_all_verified"] is expect["packages_all_verified"]

    if expect["context_type"] == "jail":
        assert proj["hardware_catalog"]["admissible"] is False
        assert proj["hardware_catalog"]["blocked_reason"] == "jail_context_cannot_claim_host_hardware"

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    assert DEFAULT_SOURCE_ID not in proj_dump
    jail_name = norm["execution_context"]["jail_name"]
    if jail_name:
        assert jail_name not in proj_dump


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DOC["cases"],
    ids=[c["id"] for c in ST01_CASES_DOC["cases"]],
)
def test_st01_fixture_cases_verified_against_collector(case: dict[str, Any]) -> None:
    _verify_authorized_case(case)


@pytest.mark.parametrize(
    "case_id",
    list(ST01_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_output_matches_collector_output(case_id: str) -> None:
    cases_by_id = {c["id"]: c for c in ST01_CASES_DOC["cases"]}
    res = parse_freebsd_snapshot(cases_by_id[case_id]["payload"])
    assert res["valid"] is True
    obs = res["observation"]
    proj = res["catalog_projection"]
    actual = {
        "status": res["status"],
        "quality": obs["quality"],
        "execution_context": obs["normalized_value"]["execution_context"],
        "base_system": obs["normalized_value"]["base_system"],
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
    _verify_authorized_case(case)


@pytest.mark.parametrize(
    "case_id",
    list(PARENT_EXPECTED_DOC["expected_by_case_id"]),
)
def test_parent_expected_output_matches_collector_output(case_id: str) -> None:
    cases_by_id = {c["id"]: c for c in PARENT_CASES_DOC["cases"]}
    res = parse_freebsd_snapshot(cases_by_id[case_id]["payload"])
    assert res["valid"] is True
    obs = res["observation"]
    proj = res["catalog_projection"]
    actual = {
        "status": res["status"],
        "quality": obs["quality"],
        "execution_context": obs["normalized_value"]["execution_context"],
        "base_system": obs["normalized_value"]["base_system"],
        "hardware_catalog": proj["hardware_catalog"],
        "software_catalog": proj["software_catalog"],
    }
    _assert_subset_matches(PARENT_EXPECTED_DOC["expected_by_case_id"][case_id], actual, path=case_id)


# --- 3. ST01 and parent negative controls & catalog boundaries --------------


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVES_DOC["cases"] + PARENT_NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["cases"] + PARENT_NEGATIVES_DOC["cases"]],
)
def test_all_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["id"]
    before = copy.deepcopy(case["payload"])
    res = parse_freebsd_snapshot(case["payload"])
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
    with pytest.raises(FreeBSDContractError):
        collector._assert_no_unit_identifiers(control["projection"])


# --- 4. Package-specific invariants -----------------------------------------


def test_distinguish_pkg_product_version_origin_from_kernel_and_userland() -> None:
    # Include a pkgbase package alongside normal ports packages and differing kernel/userland.
    payload = _base_payload(
        base_system={
            "kernel": {"version": "14.2-RELEASE-p1", "revision": "199506"},
            "userland": {"version": "14.2-RELEASE-p2", "revision": "1402000"},
            "uname_m": "amd64",
            "uname_p": "amd64",
        },
        packages=[
            {
                "name": "FreeBSD-kernel-generic",
                "version": "14.2p1",
                "origin": "base/FreeBSD-kernel-generic",
                "abi": "FreeBSD:14:amd64",
            },
            {
                "name": "nginx",
                "version": "1.26.2_1,3",
                "origin": "www/nginx",
                "abi": "FreeBSD:14:amd64",
            },
        ],
    )
    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is True
    assert res["status"] == "partial"

    norm = res["observation"]["normalized_value"]
    kernel = norm["base_system"]["kernel"]
    userland = norm["base_system"]["userland"]
    assert kernel["collection_surface"] == "base_system_kernel"
    assert userland["collection_surface"] == "base_system_userland"
    assert kernel["release"] == "14.2-RELEASE-p1"
    assert userland["release"] == "14.2-RELEASE-p2"
    assert norm["base_system"]["kernel_userland_skew"] is True
    assert "kernel_userland_version_skew" in res["observation"]["quality"]["reasons"]

    # Base-system components must never appear inside pkg entries, and pkgbase stays on surface="pkg".
    pkg_surfaces = {p["collection_surface"] for p in norm["packages"]}
    assert pkg_surfaces == {"pkg"}
    assert [p["product"] for p in norm["packages"]] == ["FreeBSD-kernel-generic", "nginx"]
    assert norm["packages"][1]["upstream_version"] == "1.26.2"
    assert norm["packages"][1]["port_revision"] == 1
    assert norm["packages"][1]["port_epoch"] == 3
    assert norm["packages"][1]["origin"] == "www/nginx"
    assert norm["packages"][1]["origin_category"] == "www"
    assert norm["packages"][1]["origin_port"] == "nginx"

    # Forward major skew (userland major > kernel major) must be conflicting.
    forward_skew = parse_freebsd_snapshot(
        _base_payload(
            base_system={
                "kernel": {"version": "13.4-RELEASE", "revision": "199506"},
                "userland": {"version": "14.2-RELEASE", "revision": "1402000"},
                "uname_m": "amd64",
                "uname_p": "amd64",
            }
        )
    )
    assert forward_skew["valid"] is True
    assert forward_skew["status"] == "conflicting"
    assert forward_skew["observation"]["normalized_value"]["base_system"]["userland_newer_than_kernel"] is True
    assert "unsupported_userland_newer_than_kernel" in forward_skew["observation"]["quality"]["reasons"]
    assert forward_skew["catalog_projection"]["software_catalog"]["os_admissible"] is False


def test_preserve_unknown_revisions_and_unknown_origins_without_inference() -> None:
    # 1) Every OEM placeholder revision stays unknown_revision with revision=None, inferred=False.
    for placeholder in sorted(PLACEHOLDER_REVISIONS):
        hw = lookup_approved_hardware("FreeBSD-Synth-Vendor", "Synth-Rack-Server-G2", placeholder, "host")
        assert hw["approved"] is False
        assert hw["revision"] is None
        assert hw["revision_status"] == "unknown_revision"
        assert hw["inferred"] is False

    # 2) Unlisted non-placeholder revision stays unknown_revision (not promoted or inferred).
    unlisted_hw = lookup_approved_hardware("FreeBSD-Synth-Vendor", "Synth-Rack-Server-G2", "rev-99.9", "host")
    assert unlisted_hw["approved"] is False
    assert unlisted_hw["revision"] is None
    assert unlisted_hw["revision_status"] == "unknown_revision"
    assert unlisted_hw["inferred"] is False

    # 3) Snapshot with missing/unknown kernel, userland, and hardware revisions preserves raw_lineage
    #    while keeping normalized revisions null and inferred=False.
    payload = _base_payload()
    payload["sysctl"]["smbios.system.version"] = "To Be Filled By O.E.M."
    del payload["sysctl"]["kern.osrevision"]
    payload["base_system"] = {
        "kernel": {"version": "14.2-RELEASE", "revision": "unknown"},
        "userland": {"version": "14.2-RELEASE", "revision": None},
        "uname_m": "amd64",
        "uname_p": "amd64",
    }
    payload["packages"] = [
        {"name": "nginx", "version": "1.26.2", "origin": "www/nginx", "abi": "FreeBSD:14:amd64"},
        {"name": "synth-no-origin", "version": "1.0.0", "origin": None, "abi": "FreeBSD:14:amd64"},
        {"name": "synth-unknown-origin", "version": "2.0.0", "origin": "unknown", "abi": "FreeBSD:14:amd64"},
    ]
    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is True
    assert res["status"] == "partial"

    norm = res["observation"]["normalized_value"]
    assert norm["base_system"]["kernel"]["revision"] is None
    assert norm["base_system"]["kernel"]["revision_status"] == "unknown"
    assert norm["base_system"]["kernel"]["inferred"] is False
    assert norm["base_system"]["userland"]["revision"] is None
    assert norm["base_system"]["userland"]["revision_status"] == "unknown"
    assert norm["base_system"]["userland"]["inferred"] is False
    assert norm["hardware"]["revision"] is None
    assert norm["hardware"]["revision_status"] == "unknown_revision"
    assert norm["hardware"]["inferred"] is False

    # Raw lineage keeps original raw tokens verbatim without inference.
    assert res["raw_lineage"]["hardware_raw"]["revision"] == "To Be Filled By O.E.M."
    assert res["raw_lineage"]["base_system_raw"]["kernel_revision"] == "unknown"

    sw_cat = res["catalog_projection"]["software_catalog"]
    assert sw_cat["os_admissible"] is True
    assert sw_cat["packages_all_verified"] is False
    assert sw_cat["admissible"] is False
    assert len(sw_cat["admissible_packages"]) == 1
    assert len(sw_cat["excluded_packages"]) == 2
    assert all(p["origin"] is None and p["origin_status"] == "unknown_origin" and p["inferred"] is False for p in sw_cat["excluded_packages"])


# --- 5. Explicit unknown / denied / malformed separation --------------------


def test_explicit_unknown_denied_and_malformed_separation() -> None:
    # Error-code sets emitted by collector are strictly disjoint and exhaustive.
    assert DENIED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    emitted_in_src = _extract_error_codes_from_source(COLLECTOR_SRC)
    assert emitted_in_src == ALL_EMITTED_ERROR_CODES

    # Status buckets across unknown, denied/restricted, and malformed are strictly disjoint.
    assert UNKNOWN_SIGNAL_STATUSES.isdisjoint(DENIED_OR_RESTRICTED_STATUSES)
    assert UNKNOWN_SIGNAL_STATUSES.isdisjoint(MALFORMED_SIGNAL_STATUSES)
    assert DENIED_OR_RESTRICTED_STATUSES.isdisjoint(MALFORMED_SIGNAL_STATUSES)

    # 1) Denied authorization (authorized=False) -> status="rejected", code="unauthorized_snapshot".
    denied_auth = parse_freebsd_snapshot(_base_payload(authorized=False))
    assert denied_auth["valid"] is False
    assert denied_auth["status"] == "rejected"
    assert [e["code"] for e in denied_auth["errors"]] == ["unauthorized_snapshot"]
    assert set(e["code"] for e in denied_auth["errors"]) <= DENIED_ERROR_CODES

    # 2) Missing authorization (authorized omitted) -> status="malformed", code="missing_authorization".
    missing_auth_payload = _base_payload()
    del missing_auth_payload["authorized"]
    missing_auth = parse_freebsd_snapshot(missing_auth_payload)
    assert missing_auth["valid"] is False
    assert missing_auth["status"] == "malformed"
    assert [e["code"] for e in missing_auth["errors"]] == ["missing_authorization"]
    assert set(e["code"] for e in missing_auth["errors"]) <= MALFORMED_ERROR_CODES

    # 3) Unknown execution context vs jail denied host hardware vs conflicting context.
    unk_ctx_payload = _base_payload()
    del unk_ctx_payload["execution_context"]
    del unk_ctx_payload["sysctl"]["security.jail.jailed"]
    unk_res = parse_freebsd_snapshot(unk_ctx_payload)
    assert unk_res["valid"] is True
    assert unk_res["observation"]["normalized_value"]["execution_context"]["context_type"] == "unknown"
    assert unk_res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert unk_res["catalog_projection"]["hardware_catalog"]["blocked_reason"] == "unknown_execution_context"

    jail_res = parse_freebsd_snapshot(
        _base_payload(
            execution_context={"jailed": True, "jid": 42, "jail_name": "synth_isolated_jail"},
            sysctl={
                **_base_payload()["sysctl"],
                "security.jail.jailed": 1,
                "security.jail.jid": 42,
                "security.jail.name": "synth_isolated_jail",
            },
        )
    )
    assert jail_res["valid"] is True
    assert jail_res["catalog_projection"]["hardware_catalog"]["revision_status"] == "restricted_in_jail"
    assert jail_res["catalog_projection"]["hardware_catalog"]["blocked_reason"] == "jail_context_cannot_claim_host_hardware"

    # 4) Snapshot with empty base_system/packages and missing revision yields record status="unknown".
    bare_unknown = parse_freebsd_snapshot(
        {
            "schema_version": "1.0.0",
            "authorized": True,
            "source_id": DEFAULT_SOURCE_ID,
            "device_id": "11111111-1111-4111-8111-111111118141",
            "observation_id": "22222222-2222-4222-8222-222222228141",
            "observed_at": "2026-12-07T16:10:00Z",
            "ingested_at": "2026-12-07T16:10:01Z",
        }
    )
    assert bare_unknown["valid"] is True
    assert bare_unknown["status"] == "unknown"
    assert bare_unknown["observation"]["quality"]["state"] == "unknown"

    # 5) Unknown package origin vs malformed package origin stay distinct.
    unk_origin = parse_pkg_origin("unknown")
    bad_origin = parse_pkg_origin("NoSlashUpper")
    assert unk_origin["origin_status"] == "unknown_origin"
    assert bad_origin["origin_status"] == "malformed_origin"
    assert unk_origin["origin_status"] in UNKNOWN_SIGNAL_STATUSES
    assert bad_origin["origin_status"] in MALFORMED_SIGNAL_STATUSES

    # 6) Unknown OS release vs malformed OS release stay distinct.
    assert parse_freebsd_release("unknown")["release_status"] == "unknown"
    assert parse_freebsd_release(12345)["release_status"] == "malformed"
    assert parse_freebsd_release(None)["release_status"] == "missing"

    # 7) Unknown pkg version vs missing pkg version stay distinct.
    assert parse_pkg_version("unknown")["version_status"] == "unknown"
    assert parse_pkg_version(None)["version_status"] == "missing"


# --- 6. Zero device-control commands (runtime + static AST) -----------------


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_zero_device_control_commands_top_level_and_nested_rejected(control_key: str) -> None:
    top_payload = _base_payload()
    top_payload[control_key] = True
    top_res = parse_freebsd_snapshot(top_payload)
    assert top_res["valid"] is False
    assert top_res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in top_res["errors"])

    nested_payload = _base_payload()
    nested_payload["hardware"] = {control_key: "attempt"}
    nested_res = parse_freebsd_snapshot(nested_payload)
    assert nested_res["valid"] is False
    assert nested_res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in nested_res["errors"])


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_always_rejected_and_never_echoed(secret_key: str) -> None:
    sentinel = f"synthetic-nonprod-{secret_key}-do-not-echo"
    payload = _base_payload()
    payload["hardware"] = {secret_key: sentinel}
    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "secret_present" for e in res["errors"])
    assert sentinel not in json.dumps(res, sort_keys=True)


def test_collector_ast_imports_only_stdlib_and_zero_device_control() -> None:
    tree = ast.parse(COLLECTOR_SRC)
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

    lowered = COLLECTOR_SRC.lower()
    for snippet in FORBIDDEN_SHELL_COMMAND_SNIPPETS:
        assert snippet not in lowered, f"Forbidden command snippet {snippet!r} in collector"


# --- 7. Three-collection isolation & unit-identifier suppression ------------


def test_three_collection_unit_suppression_and_catalog_guard() -> None:
    sensitive = [
        "SYNTH-UNIT-SERIAL-814",
        "SYNTH-UNIT-HOSTUUID-814",
        "SYNTH-SMBIOS-SERIAL-814",
        "02:00:00:14:81:40",
        "192.0.2.14",
        "synth-unit-814.example.invalid",
    ]
    payload = _base_payload(
        serial_number=sensitive[0],
        network_interfaces=[{"name": "em0", "mac_address": sensitive[3], "address": sensitive[4]}],
    )
    payload["sysctl"]["kern.hostuuid"] = sensitive[1]
    payload["sysctl"]["smbios.system.serial"] = sensitive[2]
    payload["sysctl"]["kern.hostname"] = sensitive[5]

    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is True
    dumped = json.dumps(res, sort_keys=True)
    for item in sensitive:
        assert item not in dumped, f"leaked suppressed unit identifier {item!r}"

    for expected_path in (
        "serial_number",
        "network_interfaces[0].mac_address",
        "network_interfaces[0].address",
        "sysctl.kern.hostuuid",
        "sysctl.smbios.system.serial",
        "sysctl.kern.hostname",
    ):
        assert expected_path in res["suppressed_fields"]
        assert expected_path in res["catalog_projection"]["suppressed_fields"]

    for forbidden_key in sorted(CATALOG_FORBIDDEN_UNIT_KEYS):
        with pytest.raises(FreeBSDContractError):
            collector._assert_no_unit_identifiers({"software_catalog": {forbidden_key: "synthetic"}})


# --- 8. Explicit unexercised-capability reporting ---------------------------


def test_unexercised_capabilities_explicitly_reported_and_deterministic() -> None:
    report_a = build_contract_verification_report()
    report_b = build_contract_verification_report()
    assert report_a == report_b

    assert report_a["work_item"] == "UAD-E11-WP14-T01-ST02"
    assert report_a["issue"] == 814
    assert report_a["parent_work_item"] == "UAD-E11-WP14-T01"
    assert report_a["parent_issue"] == 785
    assert report_a["sibling_fixture_work_item"] == "UAD-E11-WP14-T01-ST01"
    assert report_a["sibling_fixture_issue"] == 813
    assert report_a["contract"] == "uad.e11.bsd.freebsd"
    assert report_a["invariant"] == INVARIANT_STATEMENT
    assert report_a["platform_matrix_status"] == "not-yet-verified"

    assert report_a["offline_only"] is True
    assert report_a["live_device_used"] is False
    assert report_a["device_runtime_proven"] is False
    assert report_a["zero_device_control_commands"] is True
    assert report_a["unknown_denied_separated"] is True

    exercised = report_a["exercised"]
    assert exercised["st01_fixture_cases"] == len(ST01_CASES_DOC["cases"]) == 9
    assert exercised["st01_expected_cases"] == len(ST01_EXPECTED_DOC["expected_by_case_id"]) == 9
    assert exercised["st01_negative_controls"] == len(ST01_NEGATIVES_DOC["cases"]) == 10
    assert exercised["st01_catalog_boundary_controls"] == len(ST01_NEGATIVES_DOC["catalog_boundary_controls"]) == 5
    assert exercised["parent_fixture_cases"] == len(PARENT_CASES_DOC["cases"]) == 7
    assert exercised["parent_expected_cases"] == len(PARENT_EXPECTED_DOC["expected_by_case_id"]) == 3
    assert exercised["parent_negative_controls"] == len(PARENT_NEGATIVES_DOC["cases"]) == 6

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
