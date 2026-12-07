"""Offline contract verification suite for UAD-E11-WP15-T01-ST02 (#816).

Verifies the OpenBSD documented inventory interfaces study & go/no-go contract
(``docs/architecture/contracts/e11-15-bsd-openbsd-study.md``) and parent T01
evaluator module (``collectors/bsd/openbsd-study/e11_wp15_openbsd_study.py``, #786)
against all sibling ST01 synthetic fixtures, license source checks, and negative
controls under ``tests/fixtures/uad/e11/bsd/openbsd-study/`` (#815), as well as
the parent fixture bundle.

Package-specific invariant:
    Publish BSD-specific supported/denied/unknown fields and provenance; no
    production registration from research.

BSD research guard (#816/#818):
    - Enforces strict ``no production registration from research``:
      ``production_registration_allowed`` is always ``False``,
      ``platform_matrix_status`` stays ``"not-yet-verified"``,
      ``hardware_catalog.admissible`` and ``software_catalog.admissible`` stay
      ``False``, and any registration/promotion attempt fails closed with
      ``research_registration_forbidden``.
    - Enforces zero cross-BSD parity inference: FreeBSD or NetBSD signals are
      never coerced into OpenBSD support, and ``osquery``/``Fleet`` explicitly
      denies ``osquery.freebsd_parity_inference`` as ``unsupported_on_openbsd``.

Enforces:
    - All ST01 and parent fixture cases, license source verification checks,
      negative controls, and catalog boundary controls against the real module.
    - Explicit separation of ``supported_fields``, ``denied_fields``, and
      ``unknown_fields`` with pinned per-field provenance (never coercing
      ``denied`` or ``unknown`` to ``false``, ``0``, or ``supported``), and
      disjoint ``rejected`` / ``unsupported`` / ``malformed`` error buckets.
    - Strict PostgreSQL three-collection isolation (``user_data``,
      ``hardware_catalog``, ``software_catalog``), unit-identifier suppression,
      and SHA-256 raw payload lineage preservation.
    - Zero device-control commands at runtime and via static AST inspection.
    - Explicit reporting of unexercised live-OpenBSD/database capabilities.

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
STUDY_DIR = ROOT / "collectors" / "bsd" / "openbsd-study"
MODULE_PATH = STUDY_DIR / "e11_wp15_openbsd_study.py"
PARENT_FIXTURES_PATH = STUDY_DIR / "e11_wp15_openbsd_study_fixtures.json"

FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "openbsd-study"
ST01_CASES_PATH = FIXTURES_DIR / "cases.json"
ST01_EXPECTED_PATH = FIXTURES_DIR / "expected_output.json"
ST01_NEGATIVES_PATH = FIXTURES_DIR / "negative_controls.json"

FREEBSD_COLLECTOR_PATH = ROOT / "collectors" / "bsd" / "freebsd" / "e11_wp14_freebsd_collector.py"
FREEBSD_FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "freebsd"
FREEBSD_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-14-bsd-freebsd.md"

NETBSD_STUDY_PATH = ROOT / "collectors" / "bsd" / "netbsd-study" / "e11_wp16_netbsd_study.py"
NETBSD_FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "netbsd-study"
NETBSD_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-16-bsd-netbsd-study.md"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-15-bsd-openbsd-study.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

COLLECTOR_MODULE_KEY = "uad_e11_wp15_st02_openbsd_study"

INVARIANT_STATEMENT = (
    "Publish BSD-specific supported/denied/unknown fields and provenance; "
    "no production registration from research."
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

CONTRACT_ID = study.CONTRACT_ID
DOCUMENTED_INTERFACES = study.DOCUMENTED_INTERFACES
GO_NOGO_DECISIONS = study.GO_NOGO_DECISIONS
LICENSE_CLASSIFICATION = study.LICENSE_CLASSIFICATION
OpenBSDStudyError = study.OpenBSDStudyError
PASSIVE_VIOLATION_KEYS = study.PASSIVE_VIOLATION_KEYS
PINNED_PLATFORM_MATRIX_STATUS = study.PINNED_PLATFORM_MATRIX_STATUS
PINNED_SOURCES = study.PINNED_SOURCES
REGISTRATION_FORBIDDEN_KEYS = study.REGISTRATION_FORBIDDEN_KEYS
SECRET_KEYS = study.SECRET_KEYS
UNIT_IDENTIFIER_KEYS = study.UNIT_IDENTIFIER_KEYS
compare_documented_interfaces = study.compare_documented_interfaces
evaluate_license_source = study.evaluate_license_source
evaluate_openbsd_study = study.evaluate_openbsd_study
parse_dmesg_text = study.parse_dmesg_text
parse_pkg_info_text = study.parse_pkg_info_text
parse_sysctl_text = study.parse_sysctl_text
parse_syspatch_text = study.parse_syspatch_text
parse_uname_text = study.parse_uname_text

STUDY_SRC = MODULE_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

ST01_CASES_DOC: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_PATH.read_text(encoding="utf-8"))
ST01_NEGATIVES_DOC: dict[str, Any] = json.loads(ST01_NEGATIVES_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURES_DOC: dict[str, Any] = json.loads(PARENT_FIXTURES_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))

# Disjoint error-code classification enforcing rejected vs unsupported vs malformed separation.
REJECTED_ERROR_CODES = frozenset(
    {
        "research_registration_forbidden",
        "passive_discovery_violation",
        "secret_present",
    }
)
UNSUPPORTED_ERROR_CODES = frozenset(
    {
        "unknown_interface",
    }
)
MALFORMED_ERROR_CODES = frozenset(
    {
        "invalid_type",
        "unsupported_schema_version",
        "missing_field",
        "invalid_uuid",
        "invalid_timestamp",
    }
)
ALL_EMITTED_ERROR_CODES = REJECTED_ERROR_CODES | UNSUPPORTED_ERROR_CODES | MALFORMED_ERROR_CODES

PROVENANCE_KEYS = frozenset(
    {
        "field",
        "classification",
        "source_key",
        "source_url",
        "license_spdx",
        "command_or_interface",
        "privilege_context",
        "observed_at",
        "raw_payload_sha256",
        "reason",
    }
)
VALID_PROVENANCE_CLASSIFICATIONS = frozenset({"supported", "denied", "unknown"})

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

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-openbsd-base-cli-and-device-nodes",
        "capability": "Live OpenBSD uname(1), sysctl(8), pkg_info(1), syspatch(8), dmesg(8), pcidump(8), and usbdevs(8) execution",
        "scope": "host_runtime",
        "reason": (
            "Offline verification replays documented offline text fixtures in memory; "
            "no isolated OpenBSD F2/F3 host is attached."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/bsd/openbsd-study/e11_wp15_openbsd_study.py",
    },
    {
        "id": "live-openbsd-smbios-hardware-and-platform-matrix-proof",
        "capability": "Live OpenBSD SMBIOS/hardware telemetry and isolated F3 platform-matrix verification",
        "scope": "platform_matrix_hardware",
        "reason": (
            "project/platform-matrix.yaml retains OpenBSD at status not-yet-verified with evidence: null; "
            "research fixtures never promote production registration."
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
            "Evaluator returns in-memory observation and catalog_projection dicts; "
            "PostgreSQL DDL, access controls, and database writes are not exercised offline."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "downstream-catalog-matching-and-phase2-compute-opt-in",
        "capability": "Catalog matching (catalog_id/match_confidence) and separate Phase 2 BOINC/Folding@home compute opt-in",
        "scope": "downstream_enrichment",
        "reason": (
            "Passive research study always emits catalog_id=None, match_confidence=None, "
            "passive_only=True, compute_opt_in_granted=False, and production_registration_allowed=False."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-15-bsd-openbsd-study.md",
    },
    {
        "id": "native-pledge-unveil-sandboxing-and-unofficial-osquery-ports",
        "capability": "Native OpenBSD pledge(2)/unveil(2) syscall privilege drop and unofficial local osquery port evaluation",
        "scope": "security_sandboxing",
        "reason": (
            "Syscall sandboxing and unsupported third-party OpenBSD ports require an isolated OpenBSD kernel; "
            "FreeBSD/Linux osquery parity is never inferred."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "tests/fixtures/uad/e11/bsd/openbsd-study/cases.json",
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
        "source_id": "e1115000-0000-4000-8000-000000000816",
        "device_id": "11111111-1111-4111-8111-111111118160",
        "observation_id": "22222222-2222-4222-8222-222222228160",
        "observed_at": "2026-12-07T18:00:00Z",
        "ingested_at": "2026-12-07T18:00:04Z",
        "interface_id": "openbsd_uname_sysctl_passive",
        "privilege_context": "unprivileged_user",
        "uname_text": "OpenBSD synth-obsd-st02.example.invalid 7.6 GENERIC.MP#338 amd64",
        "sysctl_text": (
            "kern.ostype=OpenBSD\n"
            "kern.osrelease=7.6\n"
            "hw.machine=amd64\n"
            "hw.vendor=ExampleHardwareCo\n"
            "hw.product=SynthStation-OBSD-ST02\n"
        ),
        "pkg_info_text": "python-3.12.7p0     interpreted object-oriented programming language\n",
        "syspatch_text": "76_001_xserver\n",
        "license_text": "ISC",
        "permit_package": "Yes",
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
            and node.func.id == "_error_response"
        ):
            for kw in node.keywords:
                if (
                    kw.arg == "code"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                ):
                    codes.add(kw.value.value)
    return codes


def build_contract_verification_report() -> dict[str, Any]:
    """Run all ST01 and parent fixture cases offline and return a deterministic report."""
    st01_case_summaries: list[dict[str, Any]] = []
    for case in ST01_CASES_DOC["cases"]:
        res = evaluate_openbsd_study(case["payload"])
        obs = res["observation"]
        proj = res["catalog_projection"]
        st01_case_summaries.append(
            {
                "id": case["id"],
                "category": case["category"],
                "valid": res["valid"],
                "status": res["status"],
                "quality_state": obs["quality"]["state"] if obs else None,
                "go_nogo_decision": obs["normalized_value"]["go_nogo_decision"] if obs else None,
                "production_registration_allowed": res["production_registration_allowed"],
                "platform_matrix_status": res["platform_matrix_status"],
                "supported_count": len(res["supported_fields"]),
                "denied_count": len(res["denied_fields"]),
                "unknown_count": len(res["unknown_fields"]),
                "provenance_count": len(res["provenance"]),
                "hardware_admissible": proj["hardware_catalog"]["admissible"] if proj else None,
                "software_admissible": proj["software_catalog"]["admissible"] if proj else None,
            }
        )

    st01_negative_summaries: list[dict[str, Any]] = []
    for neg in ST01_NEGATIVES_DOC["cases"]:
        res = evaluate_openbsd_study(neg["payload"])
        codes = [err["code"] for err in res["errors"]]
        classes = [
            "rejected"
            if code in REJECTED_ERROR_CODES
            else "unsupported"
            if code in UNSUPPORTED_ERROR_CODES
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
                "production_registration_allowed": res["production_registration_allowed"],
                "error_codes": codes,
                "error_classes": classes,
            }
        )

    return {
        "work_item": "UAD-E11-WP15-T01-ST02",
        "issue": 816,
        "parent_work_item": "UAD-E11-WP15-T01",
        "parent_issue": 786,
        "sibling_fixture_work_item": "UAD-E11-WP15-T01-ST01",
        "sibling_fixture_issue": 815,
        "contract": CONTRACT_ID,
        "contract_version": ST01_CASES_DOC["contract_version"],
        "invariant": INVARIANT_STATEMENT,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "production_registration_allowed": False,
        "cross_bsd_parity_inferred": False,
        "exercised": {
            "st01_fixture_cases": len(ST01_CASES_DOC["cases"]),
            "st01_expected_cases": len(ST01_EXPECTED_DOC["expected_by_case_id"]),
            "st01_license_source_checks": len(ST01_CASES_DOC["license_source_checks"]),
            "st01_negative_controls": len(ST01_NEGATIVES_DOC["cases"]),
            "st01_catalog_boundary_controls": len(ST01_NEGATIVES_DOC["catalog_boundary_controls"]),
            "parent_fixture_cases": len(PARENT_FIXTURES_DOC["cases"]),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "error_class_partition": {
            "rejected": sorted(REJECTED_ERROR_CODES),
            "unsupported": sorted(UNSUPPORTED_ERROR_CODES),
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
        PARENT_FIXTURES_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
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
        "UAD-E11-WP15-T01",
        "#786",
        "#815",
        "#816",
        "collectors/bsd/openbsd-study/e11_wp15_openbsd_study.py",
        "not-yet-verified",
        "conditional_go_passive_cli_study_only",
        "no production registration from research",
    ):
        assert token.lower() in CONTRACT_DOC.lower(), token

    for src in PINNED_SOURCES.values():
        assert src["url"] in CONTRACT_DOC, src["url"]

    for iface in DOCUMENTED_INTERFACES:
        assert iface["interface_id"] in CONTRACT_DOC, iface["interface_id"]
        assert iface["go_nogo_decision"] in GO_NOGO_DECISIONS
        assert iface["go_nogo_decision"] in CONTRACT_DOC, iface["go_nogo_decision"]

    for collection_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection_name in THREE_COLLECTIONS_DOC
        assert collection_name in CONTRACT_DOC

    openbsd_entry = next(p for p in PLATFORM_MATRIX["platforms"] if p["platform"] == "OpenBSD")
    assert openbsd_entry["status"] == "not-yet-verified"
    assert openbsd_entry["evidence"] is None

    for path in (
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_FIXTURES_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), str(path)


# --- 2. ST01 and parent fixture cases, license checks, and expected outputs -


def test_go_nogo_matrix_matches_st01_expected_output() -> None:
    summary = compare_documented_interfaces()
    _assert_subset_matches(
        ST01_EXPECTED_DOC["expected_go_nogo_summary"],
        summary,
        path="expected_go_nogo_summary",
    )
    assert summary["contract"] == CONTRACT_ID
    assert summary["work_item"] == "UAD-E11-WP15-T01"
    assert summary["platform"] == "OpenBSD"
    assert summary["platform_matrix_status"] == "not-yet-verified"
    assert summary["production_registration_allowed"] is False


def _verify_study_case(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["id"]
    before = copy.deepcopy(case["payload"])
    result = evaluate_openbsd_study(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"
    assert result["synthetic"] is True
    assert result["contract"] == CONTRACT_ID
    assert result["production_registration_allowed"] is False
    assert result["platform_matrix_status"] == "not-yet-verified"
    assert result["passive_only"] is True
    assert result["compute_opt_in_granted"] is False

    expected_sha = hashlib.sha256(
        json.dumps(case["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    assert result["raw_payload_sha256"] == expected_sha

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    if not expect["valid"]:
        assert result["observation"] is None
        assert result["catalog_projection"] is None
        assert result["supported_fields"] == {}
        assert result["denied_fields"] == {}
        assert result["unknown_fields"] == {}
        assert result["provenance"] == []
        actual_codes = [err["code"] for err in result["errors"]]
        assert actual_codes == expect["error_codes"]
        assert set(actual_codes) <= ALL_EMITTED_ERROR_CODES
        return

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs)

    assert obs["raw_value"]["raw_payload_sha256"] == expected_sha
    assert obs["quality"]["state"] == expect["quality_state"]

    norm = obs["normalized_value"]
    assert norm["platform"] == "OpenBSD"
    assert norm["go_nogo_decision"] == expect["go_nogo_decision"]
    assert norm["platform_matrix_status"] == "not-yet-verified"
    assert norm["production_registration_allowed"] is False
    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False

    hw_cat = proj["hardware_catalog"]
    sw_cat = proj["software_catalog"]
    assert hw_cat["admissible"] is expect["hardware_admissible"] is False
    assert sw_cat["admissible"] is expect["software_admissible"] is False
    assert hw_cat["reason"] == "research_study_only_not_yet_verified"
    assert sw_cat["reason"] == "research_study_only_not_yet_verified"

    lic = result["license_evaluation"]
    assert lic["license_spdx"] == expect["license_spdx"]
    assert lic["license_status"] == expect["license_status"]
    if "permit_package" in expect:
        assert lic["permit_package"] == expect["permit_package"]
    if "clean_room_cli_allowed" in expect:
        assert lic["clean_room_cli_allowed"] is expect["clean_room_cli_allowed"]
    if "redistribution_allowed" in expect:
        assert lic["redistribution_allowed"] is expect["redistribution_allowed"]

    # Supported, denied, and unknown field sets stay mutually disjoint.
    sup_keys = set(result["supported_fields"])
    den_keys = set(result["denied_fields"])
    unk_keys = set(result["unknown_fields"])
    assert sup_keys.isdisjoint(den_keys)
    assert sup_keys.isdisjoint(unk_keys)
    assert den_keys.isdisjoint(unk_keys)

    for field in expect["supported_must_include"]:
        assert field in result["supported_fields"], f"{case['id']}: missing supported {field}"
    for field in expect["denied_must_include"]:
        assert field in result["denied_fields"], f"{case['id']}: missing denied {field}"
    for field in expect["unknown_must_include"]:
        assert field in result["unknown_fields"], f"{case['id']}: missing unknown {field}"
    for path in expect["suppressed_must_include"]:
        assert path in result["suppressed_fields"], f"{case['id']}: missing suppressed {path}"
        assert path in proj["suppressed_fields"]

    # Every provenance record must have complete metadata and link to a pinned HTTPS source.
    prov_by_field: dict[str, list[dict[str, Any]]] = {}
    for entry in result["provenance"]:
        assert set(entry) == PROVENANCE_KEYS
        assert entry["classification"] in VALID_PROVENANCE_CLASSIFICATIONS
        assert entry["source_key"] in PINNED_SOURCES
        assert entry["source_url"] == PINNED_SOURCES[entry["source_key"]]["url"]
        assert entry["source_url"].startswith("https://")
        assert entry["raw_payload_sha256"] == expected_sha
        assert entry["observed_at"] == case["payload"]["observed_at"]
        assert isinstance(entry["reason"], str) and entry["reason"]
        prov_by_field.setdefault(entry["field"], []).append(entry)

    for s_field in sup_keys:
        if s_field in ("dmesg.banner", "dmesg.cpu_lines"):
            assert any(e["classification"] == "supported" for e in prov_by_field.get("dmesg.boot", []))
        else:
            assert any(e["classification"] == "supported" for e in prov_by_field.get(s_field, []))
    for d_field in den_keys:
        assert any(e["classification"] == "denied" for e in prov_by_field.get(d_field, []))

    # Strict user_data vs hardware_catalog / software_catalog isolation.
    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    assert case["payload"]["observation_id"] not in proj_dump


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DOC["cases"],
    ids=[c["id"] for c in ST01_CASES_DOC["cases"]],
)
def test_st01_fixture_cases_verified_against_collector(case: dict[str, Any]) -> None:
    _verify_study_case(case)


@pytest.mark.parametrize(
    "case_id",
    list(ST01_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_output_matches_collector_output(case_id: str) -> None:
    cases_by_id = {c["id"]: c for c in ST01_CASES_DOC["cases"]}
    res = evaluate_openbsd_study(cases_by_id[case_id]["payload"])
    assert res["valid"] is True
    _assert_subset_matches(ST01_EXPECTED_DOC["expected_by_case_id"][case_id], res, path=case_id)


@pytest.mark.parametrize(
    "check",
    ST01_CASES_DOC["license_source_checks"],
    ids=[c["id"] for c in ST01_CASES_DOC["license_source_checks"]],
)
def test_st01_documented_license_source_checks(check: dict[str, Any]) -> None:
    assert check.get("synthetic") is True
    actual = evaluate_license_source(
        check["license_text_or_spdx"],
        usage_mode=check["usage_mode"],
        permit_package=check["permit_package"],
    )
    _assert_subset_matches(check["expect"], actual, path=check["id"])


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURES_DOC["cases"],
    ids=[c["id"] for c in PARENT_FIXTURES_DOC["cases"]],
)
def test_parent_fixture_cases_verified_against_collector(case: dict[str, Any]) -> None:
    _verify_study_case(case)


# --- 3. ST01 negative controls & catalog boundaries -------------------------


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["id"]
    before = copy.deepcopy(case["payload"])
    res = evaluate_openbsd_study(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert res["valid"] is expect["valid"] is False
    assert res["status"] == expect["status"]
    assert res["production_registration_allowed"] is False
    assert res["platform_matrix_status"] == "not-yet-verified"
    assert res["passive_only"] is True
    assert res["compute_opt_in_granted"] is False
    assert res["observation"] is None
    assert res["catalog_projection"] is None
    assert res["supported_fields"] == {}
    assert res["denied_fields"] == {}
    assert res["unknown_fields"] == {}
    assert res["provenance"] == []

    actual_codes = [err["code"] for err in res["errors"]]
    assert actual_codes == expect["error_codes"]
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
    with pytest.raises(OpenBSDStudyError):
        study._assert_no_unit_identifiers(control["projection"])


# --- 4. Package-specific invariants & unknown/denied separation -------------


def test_package_invariant_supported_denied_unknown_and_provenance() -> None:
    # 1) Disjoint & exhaustive error-code partition extracted directly from source.
    assert REJECTED_ERROR_CODES.isdisjoint(UNSUPPORTED_ERROR_CODES)
    assert REJECTED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    assert UNSUPPORTED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    emitted_in_src = _extract_error_codes_from_source(STUDY_SRC)
    assert emitted_in_src == ALL_EMITTED_ERROR_CODES

    # 2) Every documented interface defines non-overlapping supported/denied/unknown sets
    #    and references a pinned primary source.
    for iface in DOCUMENTED_INTERFACES:
        sup = set(iface["supported_fields"])
        den = set(iface["denied_fields"])
        unk = set(iface["unknown_fields"])
        assert sup.isdisjoint(den), iface["interface_id"]
        assert sup.isdisjoint(unk), iface["interface_id"]
        assert den.isdisjoint(unk), iface["interface_id"]
        assert iface["source_key"] in PINNED_SOURCES, iface["interface_id"]
        assert iface["go_nogo_decision"] in GO_NOGO_DECISIONS, iface["interface_id"]

    # 3) Parsers never coerce denied or unknown values to false, 0, or supported.
    sysctl_parsed = parse_sysctl_text(
        "kern.ostype=OpenBSD\n"
        "sysctl: hw.serialno: Operation not permitted\n"
        "sysctl: hw.uuid: Permission denied\n"
        "machdep.unverified_probe=custom\n"
    )
    assert sysctl_parsed["supported"] == {"sysctl.kern.ostype": "OpenBSD"}
    assert sysctl_parsed["denied"] == {
        "sysctl.hw.serialno": "permission_denied_or_eperm",
        "sysctl.hw.uuid": "permission_denied_or_eperm",
    }
    assert sysctl_parsed["unknown"] == {"sysctl.machdep.unverified_probe": "unlisted_mib"}
    for val in sysctl_parsed["denied"].values():
        assert val not in (False, 0, "supported")
    for val in sysctl_parsed["unknown"].values():
        assert val not in (False, 0, "supported")

    # 4) Explicit separation between denied vs unknown dmesg, syspatch, license, and missing sources.
    denied_dmesg = evaluate_openbsd_study(
        _base_payload(
            interface_id="openbsd_dmesg_boot",
            dmesg_text="dmesg: sysctl: Operation not permitted\n",
            syspatch_text="syspatch: need root privileges\n",
            bus_probe_text="pcidump: /dev/pci0: Permission denied\n",
        )
    )
    assert denied_dmesg["valid"] is True
    assert denied_dmesg["status"] == "partial"
    assert denied_dmesg["denied_fields"]["dmesg.boot"] == "permission_denied_or_restricted"
    assert denied_dmesg["denied_fields"]["syspatch.list"] == "permission_denied"
    assert denied_dmesg["denied_fields"]["pcidump_usbdevs"] == "dev_pci_or_usb_permission_denied"
    assert "dmesg.boot" not in denied_dmesg["supported_fields"]
    assert "dmesg.boot" not in denied_dmesg["unknown_fields"]

    empty_dmesg_unknown_lic = evaluate_openbsd_study(
        _base_payload(
            interface_id="openbsd_dmesg_boot",
            dmesg_text="# comment only\n",
            pkg_info_text="",
            license_text="NONE",
        )
    )
    assert empty_dmesg_unknown_lic["valid"] is True
    assert empty_dmesg_unknown_lic["status"] == "partial"
    assert empty_dmesg_unknown_lic["unknown_fields"]["dmesg.boot"] == "missing_or_empty_dmesg"
    assert empty_dmesg_unknown_lic["unknown_fields"]["packages"] == "empty_or_unparsed_pkg_info"
    assert empty_dmesg_unknown_lic["unknown_fields"]["license_spdx"] == "unknown_or_noassertion_license"
    assert empty_dmesg_unknown_lic["unknown_fields"]["native_runtime_verified"] == (
        "not_yet_verified_no_isolated_openbsd_host"
    )
    assert empty_dmesg_unknown_lic["denied_fields"] == {}
    assert empty_dmesg_unknown_lic["license_evaluation"]["license_status"] == "unknown"
    assert empty_dmesg_unknown_lic["license_evaluation"]["clean_room_cli_allowed"] is False
    assert empty_dmesg_unknown_lic["license_evaluation"]["redistribution_allowed"] is False

    # 5) Check license classification entries against evaluate_license_source behavior.
    for spdx, meta in LICENSE_CLASSIFICATION.items():
        lic_res = evaluate_license_source(spdx, usage_mode="out_of_process_cli")
        assert lic_res["license_status"] == meta["status"]
        if spdx == "NONE":
            assert lic_res["license_spdx"] == "NOASSERTION"
        elif spdx != "LGPL-3.0-or-later":
            assert lic_res["license_spdx"] == spdx
        if meta["status"] == "unknown":
            assert lic_res["clean_room_cli_allowed"] is False
            assert lic_res["redistribution_allowed"] is False


# --- 5. BSD Research Guard (#816/#818) --------------------------------------


def test_bsd_research_guard_no_production_registration_from_research() -> None:
    # 1) platform-matrix.yaml keeps OpenBSD unverified with zero production evidence.
    openbsd_entry = next(p for p in PLATFORM_MATRIX["platforms"] if p["platform"] == "OpenBSD")
    assert openbsd_entry["status"] == "not-yet-verified"
    assert openbsd_entry["evidence"] is None

    # 2) Every REGISTRATION_FORBIDDEN_KEY fails closed both top-level and nested.
    for reg_key in sorted(REGISTRATION_FORBIDDEN_KEYS):
        top_res = evaluate_openbsd_study(_base_payload(**{reg_key: True}))
        assert top_res["valid"] is False
        assert top_res["status"] == "rejected"
        assert top_res["production_registration_allowed"] is False
        assert top_res["platform_matrix_status"] == "not-yet-verified"
        assert [e["code"] for e in top_res["errors"]] == ["research_registration_forbidden"]

        nested_res = evaluate_openbsd_study(_base_payload(metadata={reg_key: "enable"}))
        assert nested_res["valid"] is False
        assert nested_res["status"] == "rejected"
        assert nested_res["production_registration_allowed"] is False
        assert [e["code"] for e in nested_res["errors"]] == ["research_registration_forbidden"]

    # 3) Any platform_matrix_status != "not-yet-verified" is rejected fail-closed.
    for status_candidate in PLATFORM_MATRIX["statuses"]:
        if status_candidate == "not-yet-verified":
            continue
        res = evaluate_openbsd_study(_base_payload(platform_matrix_status=status_candidate))
        assert res["valid"] is False, status_candidate
        assert res["status"] == "rejected", status_candidate
        assert res["production_registration_allowed"] is False
        assert [e["code"] for e in res["errors"]] == ["research_registration_forbidden"]

    # 4) Even complete authorized study outputs never mark catalogs admissible or register production.
    ok_res = evaluate_openbsd_study(_base_payload())
    assert ok_res["valid"] is True
    assert ok_res["production_registration_allowed"] is False
    assert ok_res["platform_matrix_status"] == "not-yet-verified"
    assert ok_res["observation"]["catalog_id"] is None
    assert ok_res["observation"]["match_confidence"] is None
    assert ok_res["observation"]["normalized_value"]["production_registration_allowed"] is False
    assert ok_res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert ok_res["catalog_projection"]["software_catalog"]["admissible"] is False


def test_bsd_research_guard_zero_cross_bsd_parity_inference() -> None:
    # 1) osquery/Fleet on OpenBSD explicitly denies FreeBSD parity inference.
    osquery_res = evaluate_openbsd_study(
        _base_payload(
            interface_id="openbsd_osquery_fleet",
            license_text="Apache-2.0 OR GPL-2.0-only",
        )
    )
    assert osquery_res["valid"] is True
    assert osquery_res["status"] == "unsupported"
    assert osquery_res["observation"]["quality"]["state"] == "unknown"
    assert osquery_res["supported_fields"] == {}
    assert osquery_res["denied_fields"] == {
        "osquery.openbsd_agent_execution": "unsupported_on_openbsd",
        "osquery.freebsd_parity_inference": "unsupported_on_openbsd",
    }
    parity_prov = [
        p for p in osquery_res["provenance"] if p["field"] == "osquery.freebsd_parity_inference"
    ]
    assert len(parity_prov) == 1
    assert parity_prov[0]["classification"] == "denied"
    assert parity_prov[0]["reason"] == "unsupported_on_openbsd_no_freebsd_parity"

    # 2) FreeBSD and NetBSD uname outputs never infer OpenBSD support.
    for other_bsd_uname in (
        "FreeBSD synth-fbsd.example.invalid 14.2-RELEASE-p1 FreeBSD 14.2-RELEASE-p1 amd64",
        "NetBSD synth-nbsd.example.invalid 10.0 NetBSD 10.0 amd64",
    ):
        parsed = parse_uname_text(other_bsd_uname)
        assert parsed["status"] == "unsupported_non_openbsd"
        assert parsed["fields"] == {}

        res = evaluate_openbsd_study(
            {
                "schema_version": "1.0.0",
                "source_id": "e1115000-0000-4000-8000-000000000816",
                "device_id": "11111111-1111-4111-8111-11111111816e",
                "observation_id": "22222222-2222-4222-8222-22222222816e",
                "observed_at": "2026-12-07T18:10:00Z",
                "ingested_at": "2026-12-07T18:10:01Z",
                "interface_id": "openbsd_uname_sysctl_passive",
                "uname_text": other_bsd_uname,
            }
        )
        assert res["valid"] is True
        assert res["status"] == "unknown"
        assert res["supported_fields"] == {}
        assert res["unknown_fields"]["uname"] == "unsupported_non_openbsd"
        assert res["catalog_projection"]["software_catalog"]["os_name"] is None
        assert res["catalog_projection"]["software_catalog"]["os_release"] is None

    # 3) OpenBSD study artifacts remain strictly separated from FreeBSD and NetBSD modules/fixtures.
    assert STUDY_DIR != FREEBSD_COLLECTOR_PATH.parent
    assert STUDY_DIR != NETBSD_STUDY_PATH.parent
    assert FIXTURES_DIR != FREEBSD_FIXTURES_DIR
    assert FIXTURES_DIR != NETBSD_FIXTURES_DIR
    assert FREEBSD_DOC_PATH.is_file()
    assert NETBSD_DOC_PATH.is_file()
    assert "e11_wp14_freebsd_collector" not in STUDY_SRC
    assert "e11_wp16_netbsd_study" not in STUDY_SRC


# --- 6. Zero device-control commands (runtime + static AST) & suppression ---


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_zero_device_control_commands_top_level_and_nested_rejected(control_key: str) -> None:
    top_res = evaluate_openbsd_study(_base_payload(**{control_key: True}))
    assert top_res["valid"] is False
    assert top_res["status"] == "rejected"
    assert top_res["production_registration_allowed"] is False
    assert [e["code"] for e in top_res["errors"]] == ["passive_discovery_violation"]

    nested_res = evaluate_openbsd_study(_base_payload(controls={control_key: "attempt"}))
    assert nested_res["valid"] is False
    assert nested_res["status"] == "rejected"
    assert [e["code"] for e in nested_res["errors"]] == ["passive_discovery_violation"]


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_always_rejected_and_never_echoed(secret_key: str) -> None:
    sentinel = f"synthetic-nonprod-openbsd-{secret_key}-do-not-echo"
    res = evaluate_openbsd_study(_base_payload(auth={secret_key: sentinel}))
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert [e["code"] for e in res["errors"]] == ["secret_present"]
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


def test_three_collection_unit_suppression_and_catalog_guard() -> None:
    sensitive = [
        "SYNTH-ST02-TOP-SERIAL",
        "SYNTH-ST02-SYSCTL-SERIAL",
        "33333333-3333-4333-8333-333333338160",
        "02:00:00:15:81:60",
        "SYNTH-ST02-DMESG-SN",
        "synth-unit-st02.example.invalid",
    ]
    payload = _base_payload(
        interface_id="openbsd_dmesg_boot",
        serial_number=sensitive[0],
        mac_address=sensitive[3],
        hostname=sensitive[5],
        uname_text=f"OpenBSD {sensitive[5]} 7.6 GENERIC.MP#338 amd64",
        sysctl_text=(
            "kern.ostype=OpenBSD\n"
            "kern.osrelease=7.6\n"
            "hw.machine=amd64\n"
            f"hw.serialno={sensitive[1]}\n"
            f"hw.uuid={sensitive[2]}\n"
            f"kern.hostname={sensitive[5]}\n"
        ),
        dmesg_text=(
            "OpenBSD 7.6 (GENERIC.MP) #338\n"
            "cpu0: Example Synthetic CPU\n"
            f"em0 at pci0: address {sensitive[3]}\n"
            f"smbios0: serial number: {sensitive[4]}\n"
            f"uuid {sensitive[2]}\n"
        ),
    )
    res = evaluate_openbsd_study(payload)
    assert res["valid"] is True
    assert res["user_data_unit_fields_count"] >= 5
    dumped = json.dumps(res, sort_keys=True)
    for item in sensitive:
        assert item not in dumped, f"leaked suppressed unit identifier {item!r}"

    for expected_path in (
        "serial_number",
        "mac_address",
        "hostname",
        "uname.nodename",
        "sysctl.hw.serialno",
        "sysctl.hw.uuid",
        "sysctl.kern.hostname",
        "dmesg.mac_address",
        "dmesg.serial_number",
        "dmesg.uuid",
    ):
        assert expected_path in res["suppressed_fields"]
        assert expected_path in res["catalog_projection"]["suppressed_fields"]

    for forbidden_key in sorted(UNIT_IDENTIFIER_KEYS):
        with pytest.raises(OpenBSDStudyError):
            study._assert_no_unit_identifiers({"hardware_catalog": {forbidden_key: "synthetic"}})
        with pytest.raises(OpenBSDStudyError):
            study._assert_no_unit_identifiers({"software_catalog": {forbidden_key: "synthetic"}})


# --- 7. Explicit unexercised-capability reporting ---------------------------


def test_unexercised_capabilities_explicitly_reported_and_deterministic() -> None:
    report_a = build_contract_verification_report()
    report_b = build_contract_verification_report()
    assert report_a == report_b

    assert report_a["work_item"] == "UAD-E11-WP15-T01-ST02"
    assert report_a["issue"] == 816
    assert report_a["parent_work_item"] == "UAD-E11-WP15-T01"
    assert report_a["parent_issue"] == 786
    assert report_a["sibling_fixture_work_item"] == "UAD-E11-WP15-T01-ST01"
    assert report_a["sibling_fixture_issue"] == 815
    assert report_a["contract"] == CONTRACT_ID
    assert report_a["invariant"] == INVARIANT_STATEMENT
    assert report_a["platform_matrix_status"] == "not-yet-verified"
    assert report_a["production_registration_allowed"] is False
    assert report_a["cross_bsd_parity_inferred"] is False

    assert report_a["offline_only"] is True
    assert report_a["live_device_used"] is False
    assert report_a["device_runtime_proven"] is False
    assert report_a["zero_device_control_commands"] is True
    assert report_a["unknown_denied_separated"] is True

    exercised = report_a["exercised"]
    assert exercised["st01_fixture_cases"] == len(ST01_CASES_DOC["cases"]) == 10
    assert exercised["st01_expected_cases"] == len(ST01_EXPECTED_DOC["expected_by_case_id"]) == 10
    assert exercised["st01_license_source_checks"] == len(ST01_CASES_DOC["license_source_checks"]) == 8
    assert exercised["st01_negative_controls"] == len(ST01_NEGATIVES_DOC["cases"]) == 13
    assert (
        exercised["st01_catalog_boundary_controls"]
        == len(ST01_NEGATIVES_DOC["catalog_boundary_controls"])
        == 3
    )
    assert exercised["parent_fixture_cases"] == len(PARENT_FIXTURES_DOC["cases"]) == 8

    for neg_summary in report_a["st01_negative_summaries"]:
        assert "unclassified" not in neg_summary["error_classes"], neg_summary
        assert neg_summary["production_registration_allowed"] is False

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
