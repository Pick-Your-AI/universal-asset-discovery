"""Offline contract verification suite for UAD-E11-WP12-T01-ST02 (#810).

Verifies the E11-12 Raspberry Pi approved OS and board metadata collector
contract (``docs/architecture/contracts/e11-12-rpi-collector.md``) and parent
T01 collector module (``collectors/rpi/collector/e11_wp12_rpi_collector.py``,
#783) against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/rpi/collector/`` (#809) as well as the parent
fixtures at ``collectors/rpi/collector/e11_wp12_rpi_fixtures.json``.

Package-specific invariant:
    Normalize board revision only against an approved revision table; preserve
    raw lineage and suppress serial/MAC.

Enforces:
    - All ST01 fixture cases (known revisions, unlisted/unknown revisions,
      missing/empty device tree, mixed 64-bit kernel / 32-bit userspace
      architecture, device-tree/architecture conflicts, unapproved OS, and
      unsupported architectures) and all ST01 negative controls against the
      real collector module.
    - Explicit separation of ``unknown`` (unlisted revision, unverified device
      tree, unknown architecture, unknown extension), ``denied`` / ``rejected``
      (passive discovery violations and secret/credential rejection),
      ``malformed``, ``conflicting``, and ``unsupported`` states with zero
      speculative bitwise decoding or inference.
    - Strict PostgreSQL three-collection separation (``user_data``,
      ``hardware_catalog``, ``software_catalog``) and SHA-256 raw lineage.
    - Zero device-control commands, zero network I/O, and zero live host
      probing at runtime and in static AST inspection.
    - Explicit reporting of unexercised live-hardware and DB capabilities.

Python 3.12+ standard library + pytest only; 100% offline.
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
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_DIR = ROOT / "collectors" / "rpi" / "collector"
COLLECTOR_PATH = COLLECTOR_DIR / "e11_wp12_rpi_collector.py"
PARENT_FIXTURES_PATH = COLLECTOR_DIR / "e11_wp12_rpi_fixtures.json"
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp12_parse_approved_os_board_metadata.py"
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "rpi" / "collector"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp12_st01_build_offline_fixtures_raspberry.py"
)

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-12-rpi-collector.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_MODULE_NAME = "uad_e11_wp12_st02_rpi_collector"


def _load_collector_module() -> Any:
    """Load parent collector under a per-WP sys.modules key before exec_module."""
    existing = sys.modules.get(_MODULE_NAME)
    if existing is not None and getattr(existing, "__file__", None) == str(COLLECTOR_PATH):
        return existing
    spec = importlib.util.spec_from_file_location(name=_MODULE_NAME, location=COLLECTOR_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load collector module from {COLLECTOR_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


collector = _load_collector_module()

CASES_DOC: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
NEGATIVE_DOC: dict[str, Any] = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURES_DOC: dict[str, Any] = json.loads(
    PARENT_FIXTURES_PATH.read_text(encoding="utf-8")
)
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
V1_SCHEMA: dict[str, Any] = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))

EXPECTED_BY_ID: dict[str, Any] = EXPECTED_DOC["expected_by_case_id"]
PAYLOAD_NEG_CONTROLS = [c for c in NEGATIVE_DOC["cases"] if c["kind"] == "payload_rejection"]
CATALOG_NEG_CONTROLS = [c for c in NEGATIVE_DOC["cases"] if c["kind"] == "catalog_boundary"]

INVARIANT_STATEMENT = (
    "Normalize board revision only against an approved revision table; "
    "preserve raw lineage and suppress serial/MAC."
)

# Disjoint error-code classification enforcing explicit unknown vs denied separation.
DENIED_ERROR_CODES = frozenset(
    {
        "passive_discovery_violation",
        "secret_present",
    }
)
UNKNOWN_ERROR_CODES = frozenset(
    {
        "unknown_extension",
    }
)
MALFORMED_ERROR_CODES = frozenset(
    {
        "unsupported_schema_version",
        "invalid_type",
        "invalid_uuid",
        "missing_field",
        "invalid_timestamp",
        "timestamp_skew",
    }
)
ALL_CONTRACT_ERROR_CODES = DENIED_ERROR_CODES | UNKNOWN_ERROR_CODES | MALFORMED_ERROR_CODES

ALLOWED_STDLIB_IMPORTS = frozenset(
    {
        "__future__",
        "collections.abc",
        "copy",
        "datetime",
        "hashlib",
        "json",
        "re",
        "typing",
        "uuid",
    }
)
FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "aiohttp",
        "ctypes",
        "http",
        "httpx",
        "os",
        "pathlib",
        "requests",
        "shutil",
        "socket",
        "subprocess",
        "urllib",
    }
)
FORBIDDEN_AST_CALLS = frozenset(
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
        "ioctl",
        "listen",
        "open",
        "reboot",
        "run",
        "socket",
        "system",
        "urlopen",
    }
)

# Explicit record of capabilities intentionally not exercised by this offline suite.
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-rpi-proc-and-devicetree-filesystem-read",
        "capability": "Live Raspberry Pi /proc/cpuinfo, /proc/device-tree, /etc/os-release, uname -m, and dpkg --print-architecture reads",
        "scope": "host_runtime_probing",
        "reason": (
            "Collector parses recorded JSON/text payloads in memory with zero "
            "live filesystem reads, subprocesses, or network calls."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/rpi/collector/e11_wp12_rpi_collector.py",
    },
    {
        "id": "live-rpi-hardware-platform-matrix-promotion",
        "capability": "Isolated physical Raspberry Pi board verification across Pi 1B+/2B/3B/3B+/Zero/4B/400/5 hardware",
        "scope": "hardware_verification",
        "reason": (
            "project/platform-matrix.yaml marks Raspberry Pi as not-yet-verified "
            "with evidence: null; synthetic payloads cannot promote platform status."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "project/platform-matrix.yaml",
    },
    {
        "id": "live-postgres-three-collection-persistence",
        "capability": "Live PostgreSQL persistence and schema isolation across user_data, hardware_catalog, and software_catalog",
        "scope": "database_storage",
        "reason": (
            "Collector emits in-memory observation and catalog_projection dicts; "
            "SQL DDL, row-level isolation, and live DB writes are outside this suite."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "downstream-catalog-matching-and-compute-opt-in",
        "capability": "Downstream hardware/software catalog resolution and separate compute-participation opt-in gating",
        "scope": "downstream_enrichment",
        "reason": (
            "Passive collector emits catalog_id=None, match_confidence=None, "
            "passive_only=True, and compute_opt_in_granted=False; compute opt-in "
            "and catalog matching occur in later pipeline stages."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-12-rpi-collector.md",
    },
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


@pytest.fixture(autouse=True)
def _forbid_network_and_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any test attempts live network or subprocess execution."""

    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline contract suite attempted network or subprocess call")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny)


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


def _assert_valid_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(V1_SCHEMA["required"])
    allowed = set(V1_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 required keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected top-level keys: {set(envelope) - allowed}"

    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uuid_field], str)
        assert _UUID_RE.fullmatch(envelope[uuid_field]), uuid_field

    assert isinstance(envelope["source_record_id"], str)
    assert 1 <= len(envelope["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(envelope["observed_at"])
    assert _UTC_RE.fullmatch(envelope["ingested_at"])
    assert envelope["schema_version"] == "1.0.0"
    assert isinstance(envelope["collector_version"], str) and envelope["collector_version"]
    assert isinstance(envelope["raw_value"], dict)
    assert isinstance(envelope["normalized_value"], dict)
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None

    quality = envelope["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in {"observed", "partial", "unknown", "conflicting"}
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "source_id": collector.DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111118101",
        "observation_id": "22222222-2222-4222-8222-222222228101",
        "observed_at": "2026-12-07T19:00:00Z",
        "ingested_at": "2026-12-07T19:00:03Z",
        "cpuinfo": {
            "Hardware": "BCM2711",
            "Revision": "c03114",
            "Model": "Raspberry Pi 4 Model B Rev 1.4",
        },
        "device_tree": {
            "model": "Raspberry Pi 4 Model B Rev 1.4\x00",
            "compatible": ["raspberrypi,4-model-b", "brcm,bcm2711"],
        },
        "os_release": {
            "ID": "debian",
            "NAME": "Debian GNU/Linux",
            "VERSION_ID": "12",
            "VERSION_CODENAME": "bookworm",
            "PRETTY_NAME": "Debian GNU/Linux 12 (bookworm)",
        },
        "architecture": {
            "kernel_arch": "aarch64",
            "userspace_arch": "arm64",
        },
    }
    payload.update(overrides)
    return payload


def build_contract_verification_report() -> dict[str, Any]:
    """Execute all ST01 fixture cases and negative controls offline."""
    case_summaries: list[dict[str, Any]] = []
    for case in CASES_DOC["cases"]:
        result = collector.parse_rpi_metadata(case["payload"])
        obs = result["observation"]
        proj = result["catalog_projection"]
        case_summaries.append(
            {
                "id": case["id"],
                "category": case["category"],
                "valid": result["valid"],
                "status": result["status"],
                "quality_state": obs["quality"]["state"] if obs else None,
                "revision_status": obs["normalized_value"]["board"]["revision_status"] if obs else None,
                "hardware_admissible": proj["hardware_catalog"]["admissible"] if proj else None,
                "software_admissible": proj["software_catalog"]["admissible"] if proj else None,
                "suppressed_count": len(result["suppressed_fields"]),
            }
        )

    negative_summaries: list[dict[str, Any]] = []
    for control in NEGATIVE_DOC["cases"]:
        if control["kind"] == "payload_rejection":
            res = collector.parse_rpi_metadata(control["payload"])
            codes = [err["code"] for err in res["errors"]]
            classes = [
                "denied"
                if code in DENIED_ERROR_CODES
                else "unknown"
                if code in UNKNOWN_ERROR_CODES
                else "malformed"
                if code in MALFORMED_ERROR_CODES
                else "unclassified"
                for code in codes
            ]
            negative_summaries.append(
                {
                    "id": control["id"],
                    "kind": control["kind"],
                    "valid": res["valid"],
                    "status": res["status"],
                    "error_codes": codes,
                    "error_classes": classes,
                }
            )
        else:
            raised = False
            try:
                collector._assert_no_unit_identifiers(control["projection"])
            except collector.RpiContractError:
                raised = True
            negative_summaries.append(
                {
                    "id": control["id"],
                    "kind": control["kind"],
                    "raised_contract_error": raised,
                }
            )

    return {
        "issue": "UAD-E11-WP12-T01-ST02",
        "github_issue": 810,
        "contract": "uad.e11.rpi.collector",
        "invariant": INVARIANT_STATEMENT,
        "cases_verified": len(case_summaries),
        "negative_controls_verified": len(negative_summaries),
        "zero_network_io": True,
        "zero_device_control_commands": True,
        "error_class_partition": {
            "denied": sorted(DENIED_ERROR_CODES),
            "unknown": sorted(UNKNOWN_ERROR_CODES),
            "malformed": sorted(MALFORMED_ERROR_CODES),
        },
        "case_summaries": case_summaries,
        "negative_summaries": negative_summaries,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_layout_deliverables_hygiene_and_sys_modules_registration() -> None:
    for required in (
        COLLECTOR_PATH,
        PARENT_FIXTURES_PATH,
        PARENT_TEST_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        EXPECTED_OUTPUT_PATH,
        NEGATIVE_CONTROLS_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        V1_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert required.exists(), f"Missing required path: {required}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "rpi" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert _MODULE_NAME in sys.modules
    assert sys.modules[_MODULE_NAME] is collector
    assert collector.__name__ == _MODULE_NAME

    for doc in (CASES_DOC, EXPECTED_DOC, NEGATIVE_DOC):
        assert doc["work_item"] == "UAD-E11-WP12-T01-ST01"
        assert doc["issue"] == 809
        assert doc["parent_work_item"] == "UAD-E11-WP12-T01"
        assert doc["parent_issue"] == 783
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["platform_matrix_status"] == "not-yet-verified"

    assert CASES_DOC["pinned_references"] == collector.PINNED_REFERENCES
    assert len(CASES_DOC["cases"]) == len(EXPECTED_BY_ID)
    assert set(c["id"] for c in CASES_DOC["cases"]) == set(EXPECTED_BY_ID)

    cases_text = CASES_PATH.read_text(encoding="utf-8")
    macs = _MAC_RE.findall(cases_text)
    assert macs
    assert all(mac.lower().startswith("02:00:00:") for mac in macs), macs
    assert ".example.invalid" in cases_text
    assert "EXAMPLE-" in cases_text and "SYNTH-" in cases_text

    for path in (CASES_PATH, EXPECTED_OUTPUT_PATH, NEGATIVE_CONTROLS_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)


def test_collector_ast_pure_stdlib_zero_network_and_zero_device_control() -> None:
    source = COLLECTOR_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)

    imported_modules: set[str] = set()
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name)
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)
            imported_roots.add(node.module.split(".")[0])

    assert imported_modules <= ALLOWED_STDLIB_IMPORTS, imported_modules - ALLOWED_STDLIB_IMPORTS
    assert imported_roots.isdisjoint(FORBIDDEN_RUNTIME_IMPORTS), (
        imported_roots & FORBIDDEN_RUNTIME_IMPORTS
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_AST_CALLS, node.func.id
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_AST_CALLS, node.func.attr

    emitted_codes = _extract_error_codes_from_source(source)
    assert emitted_codes == ALL_CONTRACT_ERROR_CODES


def test_contract_doc_three_collections_and_platform_matrix_align() -> None:
    for url in collector.PINNED_REFERENCES.values():
        assert url in CONTRACT_DOC, url
    for rev_code in collector.APPROVED_REVISION_TABLE:
        assert f"`{rev_code}`" in CONTRACT_DOC, rev_code
    for os_id in collector.APPROVED_OS_ALLOWLIST:
        assert f"`{os_id}`" in CONTRACT_DOC, os_id
    for token in (
        "passive_discovery_violation",
        "secret_present",
        "unknown_revision",
        "missing_device_tree",
        "mixed_64_kernel_32_userspace",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "not-yet-verified",
    ):
        assert token in CONTRACT_DOC, token

    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in THREE_COLLECTIONS_DOC

    rpi_entry = next(
        p for p in PLATFORM_MATRIX["platforms"] if p["platform"] == "Raspberry Pi"
    )
    assert rpi_entry["status"] == "not-yet-verified"
    assert rpi_entry["evidence"] is None


@pytest.mark.parametrize(
    "case",
    CASES_DOC["cases"],
    ids=[case["id"] for case in CASES_DOC["cases"]],
)
def test_st01_fixture_case_verified_against_collector(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]
    payload = case["payload"]
    before = copy.deepcopy(payload)

    result = collector.parse_rpi_metadata(payload)
    assert payload == before, "collector must never mutate input payload"

    assert result["valid"] is expected["valid"] is True
    assert result["status"] == expected["status"]
    assert result["errors"] == []

    obs = result["observation"]
    proj = result["catalog_projection"]
    lineage = result["raw_lineage"]
    assert obs is not None and proj is not None and lineage is not None
    _assert_valid_v1_envelope(obs)

    assert obs["quality"] == expected["quality"]

    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert lineage["raw_payload_sha256"] == expected_sha
    assert obs["source_record_id"] == f"rpi-collector:{expected_sha[:16]}"
    assert obs["raw_value"] == lineage

    norm = obs["normalized_value"]
    assert norm["board"] == expected["board"]
    assert norm["board"]["inferred"] is False
    assert norm["os"] == expected["os"]
    assert norm["architecture"] == expected["architecture"]
    assert norm["passive_only"] is expected["passive_only"] is True
    assert norm["compute_opt_in_granted"] is expected["compute_opt_in_granted"] is False
    assert norm["suppressed_fields"] == expected["suppressed_fields"]
    assert result["suppressed_fields"] == expected["suppressed_fields"]
    assert lineage["dropped_fields"] == expected["dropped_fields"]

    assert proj["hardware_catalog"] == expected["hardware_catalog"]
    assert proj["software_catalog"] == expected["software_catalog"]
    assert proj["suppressed_fields"] == expected["suppressed_fields"]
    collector._assert_no_unit_identifiers(proj)

    proj_dump = json.dumps(proj, sort_keys=True)
    assert payload["device_id"] not in proj_dump
    assert payload["source_id"] not in proj_dump

    result_dump = json.dumps(result, sort_keys=True)
    for forbidden in expected["must_not_contain"]:
        assert forbidden not in result_dump, f"{case['id']}: leaked {forbidden!r}"


@pytest.mark.parametrize(
    "control",
    PAYLOAD_NEG_CONTROLS,
    ids=[control["id"] for control in PAYLOAD_NEG_CONTROLS],
)
def test_st01_payload_negative_control_verified(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    payload = control["payload"]
    before = copy.deepcopy(payload)
    result = collector.parse_rpi_metadata(payload)
    assert payload == before

    expect = control["expect"]
    assert result["valid"] is expect["valid"] is False
    assert result["status"] == expect["status"]
    assert result["observation"] is None
    assert result["catalog_projection"] is None
    assert [err["code"] for err in result["errors"]] == expect["error_codes"]

    dumped = json.dumps(result, sort_keys=True)
    for secret_val in expect.get("must_not_contain", []):
        assert secret_val not in dumped, f"{control['id']}: leaked {secret_val!r}"


@pytest.mark.parametrize(
    "control",
    CATALOG_NEG_CONTROLS,
    ids=[control["id"] for control in CATALOG_NEG_CONTROLS],
)
def test_st01_catalog_negative_control_verified(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    expect = control["expect"]
    assert expect["raises"] == "RpiContractError"
    with pytest.raises(collector.RpiContractError) as exc_info:
        collector._assert_no_unit_identifiers(control["projection"])
    assert expect["message_contains"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURES_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURES_DOC["cases"]],
)
def test_parent_fixture_bundle_cases_verified(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    before = copy.deepcopy(case["payload"])
    result = collector.parse_rpi_metadata(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"]
    assert result["status"] == expect["status"]

    dumped = json.dumps(result, sort_keys=True)
    for forbidden in expect.get("must_not_contain", []):
        assert forbidden not in dumped, f"{case['id']}: leaked {forbidden!r}"

    if not expect["valid"]:
        assert [e["code"] for e in result["errors"]] == expect["error_codes"]
        assert result["observation"] is None
        assert result["catalog_projection"] is None
        return

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_valid_v1_envelope(obs)
    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"]
    assert obs["normalized_value"]["board"]["revision_status"] == expect["revision_status"]
    assert obs["normalized_value"]["board"]["revision_code"] == expect["normalized_code"]
    assert obs["normalized_value"]["board"]["model"] == expect["model"]
    assert obs["normalized_value"]["board"]["inferred"] is False
    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]


def test_invariant_approved_revision_table_only_no_bitwise_inference() -> None:
    assert len(collector.APPROVED_REVISION_TABLE) == 15
    for code, entry in collector.APPROVED_REVISION_TABLE.items():
        resolved = collector.lookup_approved_revision(code)
        assert resolved["approved"] is True
        assert resolved["revision_status"] == "approved"
        assert resolved["inferred"] is False
        assert resolved["normalized_code"] == code
        assert resolved["board"]["model"] == entry["model"]
        assert resolved["board"]["soc"] == entry["soc"]
        assert resolved["board"]["memory_mb"] == entry["memory_mb"]

    # Hex formatting variants normalize while preserving raw_revision verbatim.
    for raw_variant in ("0xC03114", " 00c03114 ", "C03114"):
        res = collector.parse_rpi_metadata(
            _base_payload(
                cpuinfo={
                    "Hardware": "BCM2711",
                    "Revision": raw_variant,
                    "Model": "Raspberry Pi 4 Model B Rev 1.4",
                }
            )
        )
        assert res["valid"] is True
        assert res["observation"]["normalized_value"]["board"]["revision_code"] == "c03114"
        assert res["raw_lineage"]["board_raw"]["revision_raw"] == raw_variant

    # Unlisted 32-bit RPi-shaped codes MUST NOT be bit-decoded or inferred from DT/Model.
    for unlisted in ("e04170", "e04179", "c03119", "f03114", "deadbeef", "0099"):
        res = collector.parse_rpi_metadata(
            _base_payload(
                cpuinfo={
                    "Hardware": "BCM2712",
                    "Revision": unlisted,
                    "Model": "Raspberry Pi 5 Model B Rev 1.0",
                },
                device_tree={
                    "model": "Raspberry Pi 5 Model B Rev 1.0\x00",
                    "compatible": ["raspberrypi,5-model-b", "brcm,bcm2712"],
                },
            )
        )
        assert res["valid"] is True
        assert res["status"] == "unknown"
        assert res["observation"]["quality"]["state"] == "unknown"
        assert "unknown_board_revision" in res["observation"]["quality"]["reasons"]
        board = res["observation"]["normalized_value"]["board"]
        assert board["revision_code"] == unlisted
        assert board["revision_status"] == "unknown_revision"
        assert board["inferred"] is False
        assert board["model"] is None
        assert board["soc"] is None
        assert board["memory_mb"] is None
        assert board["manufacturer"] is None
        assert board["device_tree_board_match"] == "unverified"
        assert res["raw_lineage"]["board_raw"]["revision_raw"] == unlisted
        assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
        assert res["catalog_projection"]["hardware_catalog"]["model"] is None


def test_invariant_raw_lineage_preserved_and_serial_mac_suppressed_all_surfaces() -> None:
    sentinels = {
        "top_serial": "SYNTH-TOP-SERIAL-8100",
        "cpu_serial": "SYNTH-CPU-SERIAL-8101",
        "dt_serial": "EXAMPLE-DT-SERIAL-8102",
        "top_mac": "02:00:00:81:00:01",
        "list_mac": "02:00:00:81:00:02",
        "eth_mac": "02:00:00:81:00:03",
        "wlan_hwaddr": "02:00:00:81:00:04",
        "machine_id": "SYNTH-MACHINE-ID-8103",
        "hostname": "synth-rpi-st02.example.invalid",
    }
    payload = _base_payload(
        serial_number=sentinels["top_serial"],
        mac_address=sentinels["top_mac"],
        mac_addresses=[sentinels["list_mac"]],
        machine_id=sentinels["machine_id"],
        hostname=sentinels["hostname"],
        cpuinfo=(
            "Hardware\t: BCM2711\n"
            "Revision\t: 0x00c03114\n"
            f"Serial\t\t: {sentinels['cpu_serial']}\n"
            "Model\t\t: Raspberry Pi 4 Model B Rev 1.4\n"
            "BogoMIPS\t: 108.00\n"
        ),
        device_tree={
            "model": "Raspberry Pi 4 Model B Rev 1.4\x00",
            "compatible": "raspberrypi,4-model-b\x00brcm,bcm2711\x00",
            "serial-number": f"{sentinels['dt_serial']}\x00",
            "custom_prop": "synthetic-ignored-dt-prop",
        },
        network_interfaces=[
            {"name": "eth0", "address": sentinels["eth_mac"]},
            {"name": "wlan0", "hwaddr": sentinels["wlan_hwaddr"]},
        ],
    )
    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    result = collector.parse_rpi_metadata(payload)
    assert result["valid"] is True
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha
    assert result["raw_lineage"]["board_raw"]["revision_raw"] == "0x00c03114"
    assert "cpuinfo.BogoMIPS" in result["raw_lineage"]["dropped_fields"]
    assert "device_tree.custom_prop" in result["raw_lineage"]["dropped_fields"]

    expected_paths = {
        "cpuinfo.Serial",
        "device_tree.serial-number",
        "hostname",
        "mac_address",
        "mac_addresses",
        "machine_id",
        "network_interfaces[0].address",
        "network_interfaces[1].hwaddr",
        "serial_number",
    }
    assert expected_paths <= set(result["suppressed_fields"])
    assert result["raw_lineage"]["suppressed_fields"] == result["suppressed_fields"]
    assert result["catalog_projection"]["suppressed_fields"] == result["suppressed_fields"]

    dumped = json.dumps(result, sort_keys=True)
    for label, sentinel in sentinels.items():
        assert sentinel not in dumped, f"Leaked {label}: {sentinel!r}"


def test_explicit_unknown_denied_malformed_and_mixed_arch_separation() -> None:
    assert DENIED_ERROR_CODES.isdisjoint(UNKNOWN_ERROR_CODES)
    assert DENIED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    assert UNKNOWN_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)

    # Unknown revision stays "unknown" (never "rejected"/denied and never inferred).
    unknown_res = collector.parse_rpi_metadata(
        _base_payload(cpuinfo={"Hardware": "BCM2711", "Revision": "f03119"})
    )
    assert unknown_res["valid"] is True
    assert unknown_res["status"] == "unknown"
    assert unknown_res["observation"] is not None
    assert unknown_res["observation"]["quality"]["state"] == "unknown"
    assert unknown_res["catalog_projection"]["hardware_catalog"]["admissible"] is False

    # Missing device tree stays "partial" + "unverified" (never fabricated or denied).
    missing_dt = collector.parse_rpi_metadata(_base_payload(device_tree=None))
    assert missing_dt["valid"] is True
    assert missing_dt["status"] == "partial"
    assert missing_dt["observation"]["normalized_value"]["board"]["device_tree_status"] == "missing"
    assert missing_dt["observation"]["normalized_value"]["board"]["device_tree_board_match"] == "unverified"

    # Mixed 64-bit kernel + 32-bit userspace remains "partial" + explicit status.
    mixed_res = collector.parse_rpi_metadata(
        _base_payload(architecture={"kernel_arch": "aarch64", "userspace_arch": "armhf"})
    )
    assert mixed_res["valid"] is True
    assert mixed_res["status"] == "partial"
    assert mixed_res["observation"]["normalized_value"]["architecture"]["mixed_architecture"] is True
    assert (
        mixed_res["observation"]["normalized_value"]["architecture"]["architecture_status"]
        == "mixed_64_kernel_32_userspace"
    )
    assert "mixed_architecture" in mixed_res["observation"]["quality"]["reasons"]

    # Reverse 32-bit kernel + 64-bit userspace and non-ARM arches are "unsupported".
    for k_arch, u_arch in (("armv7l", "arm64"), ("x86_64", "amd64"), ("riscv64", "riscv64")):
        unsup = collector.parse_rpi_metadata(
            _base_payload(architecture={"kernel_arch": k_arch, "userspace_arch": u_arch})
        )
        assert unsup["valid"] is True
        assert unsup["status"] == "unsupported"
        assert unsup["catalog_projection"]["software_catalog"]["admissible"] is False

    # Denied/rejected fails closed with observation=None and catalog_projection=None.
    denied_res = collector.parse_rpi_metadata(_base_payload(compute_opt_in=True))
    assert denied_res["valid"] is False
    assert denied_res["status"] == "rejected"
    assert denied_res["observation"] is None
    assert denied_res["catalog_projection"] is None
    assert [e["code"] for e in denied_res["errors"]] == ["passive_discovery_violation"]

    # Unknown top-level extension is surfaced explicitly as unknown_extension, never dropped.
    ext_res = collector.parse_rpi_metadata(_base_payload(unregistered_extension={"foo": "bar"}))
    assert ext_res["valid"] is False
    assert ext_res["status"] == "malformed"
    assert [e["code"] for e in ext_res["errors"]] == ["unknown_extension"]


@pytest.mark.parametrize("control_key", sorted(collector.PASSIVE_VIOLATION_KEYS))
def test_zero_device_control_commands_fail_closed(control_key: str) -> None:
    top_res = collector.parse_rpi_metadata(_base_payload(**{control_key: True}))
    assert top_res["valid"] is False
    assert top_res["status"] == "rejected"
    assert top_res["observation"] is None
    assert top_res["catalog_projection"] is None
    assert [e["code"] for e in top_res["errors"]] == ["passive_discovery_violation"]

    nested_payload = _base_payload()
    nested_payload["device_tree"][control_key] = "blocked"
    nested_res = collector.parse_rpi_metadata(nested_payload)
    assert nested_res["valid"] is False
    assert nested_res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in nested_res["errors"])


@pytest.mark.parametrize("secret_key", sorted(collector.SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed(secret_key: str) -> None:
    sentinel = f"synthetic-nonprod-{secret_key}-do-not-echo"
    payload = _base_payload()
    payload["os_release"][secret_key] = sentinel
    res = collector.parse_rpi_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["observation"] is None
    assert res["catalog_projection"] is None
    assert [e["code"] for e in res["errors"]] == ["secret_present"]
    assert sentinel not in json.dumps(res, sort_keys=True)


def test_explicit_unexercised_capabilities_and_verification_report() -> None:
    report = build_contract_verification_report()

    assert report["issue"] == "UAD-E11-WP12-T01-ST02"
    assert report["github_issue"] == 810
    assert report["contract"] == "uad.e11.rpi.collector"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["cases_verified"] == len(CASES_DOC["cases"]) == 14
    assert report["negative_controls_verified"] == len(NEGATIVE_DOC["cases"]) == 12
    assert report["zero_network_io"] is True
    assert report["zero_device_control_commands"] is True

    for neg in report["negative_summaries"]:
        if neg["kind"] == "payload_rejection":
            assert neg["valid"] is False
            assert "unclassified" not in neg["error_classes"], neg
        else:
            assert neg["raised_contract_error"] is True

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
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
        assert entry["status"] == "unexercised_offline"
        assert entry["device_runtime_proven"] is False
        assert entry["id"] not in seen_ids
        seen_ids.add(entry["id"])
        assert (ROOT / entry["evidence_ref"]).exists(), entry["evidence_ref"]
        assert not _LOCAL_HOME_RE.search(entry["reason"])
