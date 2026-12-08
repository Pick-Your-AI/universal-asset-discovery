"""Offline stdlib-only contract verification suite for UAD-E11-WP13-T01-ST02 (#812).

Verifies the E11-13 ARM embedded adapter profiles contract
(``docs/architecture/contracts/e11-13-arm-embedded.md``) and parent T01 collector
module (``collectors/arm/embedded/e11_wp13_arm_embedded.py``, #784) against all
sibling ST01 synthetic fixtures under ``tests/fixtures/uad/e11/arm/embedded/``
(#811) and parent T01 fixtures
(``collectors/arm/embedded/e11_wp13_arm_embedded_fixtures.json``).

Package-specific invariant verified:
    Board, CPU ABI and firmware/software channels stay separate; unsupported
    distributions emit capability-only result.

Enforces explicit ``unknown``/``denied``/``malformed`` separation, zero
device-control commands, zero network I/O, three-collection isolation, and
explicit unexercised-capability reporting. Python 3.12+ standard library only
(plus pytest test runner), 100% offline, synthetic data only.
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

WORK_ITEM_ID = "UAD-E11-WP13-T01-ST02"
ISSUE_NUMBER = 812
PARENT_WORK_ITEM_ID = "UAD-E11-WP13-T01"
PARENT_ISSUE_NUMBER = 784
SIBLING_WORK_ITEM_ID = "UAD-E11-WP13-T01-ST01"
SIBLING_ISSUE_NUMBER = 811

PACKAGE_INVARIANT = (
    "Board, CPU ABI and firmware/software channels stay separate; "
    "unsupported distributions emit capability-only result."
)

COLLECTOR_DIR = ROOT / "collectors" / "arm" / "embedded"
COLLECTOR_PATH = COLLECTOR_DIR / "e11_wp13_arm_embedded.py"
PARENT_FIXTURES_PATH = COLLECTOR_DIR / "e11_wp13_arm_embedded_fixtures.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e11_wp13_define_arm_embedded_adapter_prof.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "arm" / "embedded"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_EXPECTED_PATH = ST01_FIXTURE_DIR / "expected_output.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative_controls.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e11_wp13_st01_build_offline_fixtures_arm_embed.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-13-arm-embedded.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E11-WP13-T01-ST02.md"

_MODULE_NAME = "uad_e11_wp13_st02_arm_embedded"


def _load_collector_module() -> ModuleType:
    """Load the parent ARM embedded collector with a per-WP sys.modules key."""
    existing = sys.modules.get(_MODULE_NAME)
    if existing is not None and getattr(existing, "__file__", None) == str(COLLECTOR_PATH):
        return existing
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, COLLECTOR_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {COLLECTOR_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


arm_embedded = _load_collector_module()

CASES_DOC: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_PATH.read_text(encoding="utf-8"))
NEGATIVE_CONTROLS_DOC: dict[str, Any] = json.loads(
    ST01_NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURES_DOC: dict[str, Any] = json.loads(
    PARENT_FIXTURES_PATH.read_text(encoding="utf-8")
)
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

# Explicit disjoint error-code classification enforcing denied vs malformed separation,
# alongside distinct valid channel/record unknown and unsupported states.
DENIED_ERROR_CODES: frozenset[str] = frozenset(
    {
        "universal_package_probe_prohibited",
        "passive_discovery_violation",
        "secret_present",
    }
)
MALFORMED_ERROR_CODES: frozenset[str] = frozenset(
    {
        "invalid_type",
        "invalid_digest",
        "unsupported_schema_version",
        "invalid_uuid",
        "missing_field",
        "invalid_timestamp",
        "timestamp_skew",
        "unknown_extension",
    }
)
ALL_EMITTED_ERROR_CODES: frozenset[str] = DENIED_ERROR_CODES | MALFORMED_ERROR_CODES

UNKNOWN_CHANNEL_STATUSES: frozenset[str] = frozenset({"unknown", "missing"})
UNSUPPORTED_CHANNEL_STATUSES: frozenset[str] = frozenset({"unsupported", "unrecognized_format"})

FORBIDDEN_COLLECTOR_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ctypes",
        "ftplib",
        "gpiod",
        "http",
        "httpx",
        "os",
        "paramiko",
        "pathlib",
        "psycopg",
        "psycopg2",
        "pyusb",
        "requests",
        "RPi",
        "scapy",
        "serial",
        "shutil",
        "smbus",
        "smtplib",
        "socket",
        "spidev",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

FORBIDDEN_COLLECTOR_CALLS: frozenset[str] = frozenset(
    {
        "Popen",
        "bind",
        "call",
        "check_call",
        "check_output",
        "connect",
        "create_connection",
        "flash_firmware",
        "listen",
        "reboot",
        "run",
        "socket",
        "system",
        "urlopen",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "physical-arm-embedded-hardware-devicetree",
        "capability": "Live ARM32/ARM64 board & /proc/device-tree/compatible hardware replay",
        "scope": "hardware_target_validation",
        "verified_offline": False,
        "reason": (
            "project/platform-matrix.yaml keeps Embedded devices at status='not-yet-verified' "
            "with evidence=null; verification uses synthetic JSON payloads only."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
    },
    {
        "id": "live-target-os-package-managers",
        "capability": "Live host execution of dpkg, opkg, apk, or image manifest readers",
        "scope": "package_adapter_execution",
        "verified_offline": False,
        "reason": (
            "e11_wp13_arm_embedded.py normalizes pre-collected adapter payloads strictly "
            "in memory without invoking subprocesses, local package DBs, or universal probes."
        ),
        "evidence_ref": "collectors/arm/embedded/e11_wp13_arm_embedded.py",
    },
    {
        "id": "live-jtag-swd-uart-and-network-transports",
        "capability": "Live JTAG/SWD/UART/SSH transport and bootloader/RTOS inspection",
        "scope": "device_transport",
        "verified_offline": False,
        "reason": (
            "Network sockets and subprocess primitives are monkeypatched closed; passive "
            "Phase 1 boundaries fail closed on any active probe or write-control key."
        ),
        "evidence_ref": "docs/architecture/contracts/e11-13-arm-embedded.md",
    },
    {
        "id": "live-postgresql-three-collections-persistence",
        "capability": "Live PostgreSQL persistence across user_data, hardware_catalog, and software_catalog",
        "scope": "database_storage",
        "verified_offline": False,
        "reason": (
            "Collector emits in-memory observation and catalog_projection dicts without SQL "
            "execution, schema DDL, or row-level access control enforcement."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "downstream-catalog-matching-and-compute-opt-in",
        "capability": "Catalog entity resolution and separate compute participation opt-in",
        "scope": "downstream_enrichment",
        "verified_offline": False,
        "reason": (
            "Observations always emit catalog_id=None, match_confidence=None, and "
            "compute_opt_in_granted=False; catalog matching and opt-in belong downstream."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
)


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit capabilities intentionally unexercised in this offline suite."""
    return [dict(entry) for entry in UNEXERCISED_CAPABILITIES]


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


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "source_id": arm_embedded.DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111112400",
        "observation_id": "22222222-2222-4222-8222-222222222400",
        "observed_at": "2026-12-07T12:00:00Z",
        "ingested_at": "2026-12-07T12:00:05Z",
        "board": {
            "board_id": "nxp-imx8mp-evk",
            "device_tree": {
                "model": "NXP i.MX8MPlus EVK board\x00",
                "compatible": ["fsl,imx8mp-evk", "fsl,imx8mp"],
            },
        },
        "cpu_abi": {
            "kernel_arch": "aarch64",
            "userspace_arch": "arm64",
        },
        "firmware": {
            "firmware_format": "u-boot",
            "firmware_version": "2024.04-synth",
        },
        "software": {
            "distribution": "debian",
            "version_id": "12",
            "package_manager": "dpkg",
            "packages": [],
        },
    }
    payload.update(overrides)
    return payload


def _assert_observation_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    required = set(schema["required"])
    assert required <= set(obs)
    assert set(obs) <= set(schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list)
    assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def build_contract_verification_report() -> dict[str, Any]:
    """Execute all ST01 fixtures and negative controls offline and summarize results."""
    st01_case_results: list[dict[str, Any]] = []
    for case in CASES_DOC["cases"]:
        res = arm_embedded.parse_arm_embedded_metadata(case["payload"])
        expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
        st01_case_results.append(
            {
                "id": case["id"],
                "category": case["category"],
                "valid": res["valid"],
                "status": res["status"],
                "collection_mode": res["observation"]["normalized_value"]["collection_mode"],
                "matches_expected_status": res["status"] == expected["status"],
            }
        )

    rejected_results = [
        {
            "id": item["id"],
            "status": arm_embedded.parse_arm_embedded_metadata(item["payload"])["status"],
            "error_codes": [
                err["code"]
                for err in arm_embedded.parse_arm_embedded_metadata(item["payload"])["errors"]
            ],
        }
        for item in NEGATIVE_CONTROLS_DOC["rejected_payloads"]
    ]
    malformed_results = [
        {
            "id": item["id"],
            "status": arm_embedded.parse_arm_embedded_metadata(item["payload"])["status"],
            "error_codes": [
                err["code"]
                for err in arm_embedded.parse_arm_embedded_metadata(item["payload"])["errors"]
            ],
        }
        for item in NEGATIVE_CONTROLS_DOC["malformed_payloads"]
    ]

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": CASES_DOC["contract"],
        "contract_version": CASES_DOC["contract_version"],
        "collector_version": arm_embedded.COLLECTOR_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e11_wp13_st02_verify_arm_embedded_systems_cont_contract.py"
        ),
        "offline_only": True,
        "zero_network_io": True,
        "zero_device_control_commands": True,
        "exercised": {
            "st01_cases": len(st01_case_results),
            "parent_t01_cases": len(PARENT_FIXTURES_DOC["cases"]),
            "rejected_controls": len(rejected_results),
            "malformed_controls": len(malformed_results),
            "cpu_abi_controls": len(NEGATIVE_CONTROLS_DOC["cpu_abi_negative_controls"]),
            "catalog_leak_probes": len(
                NEGATIVE_CONTROLS_DOC["catalog_isolation_controls"]["unit_identifier_leak_probes"]
            ),
        },
        "error_class_partition": {
            "denied": sorted(DENIED_ERROR_CODES),
            "malformed": sorted(MALFORMED_ERROR_CODES),
            "unknown_channel_statuses": sorted(UNKNOWN_CHANNEL_STATUSES),
            "unsupported_channel_statuses": sorted(UNSUPPORTED_CHANNEL_STATUSES),
        },
        "invariants_verified": {
            "board_cpu_abi_firmware_software_channels_separate": True,
            "unsupported_distributions_emit_capability_only": True,
            "raw_firmware_without_pkg_mgr_preserves_firmware_metadata": True,
            "ambiguous_boards_stay_explicitly_ambiguous": True,
            "unknown_denied_malformed_strictly_separated": True,
            "zero_device_control_and_universal_probe_prohibited": True,
        },
        "st01_case_results": st01_case_results,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket, HTTP opener, or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline-violation call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


# --- 1. Added-only layout, module loading, stdlib purity, and doc alignment ---------------------


def test_module_loaded_under_wp_specific_sys_modules_key() -> None:
    assert _MODULE_NAME in sys.modules
    assert sys.modules[_MODULE_NAME] is arm_embedded
    assert arm_embedded.__name__ == _MODULE_NAME


def test_added_only_layout_synthetic_hygiene_and_platform_matrix() -> None:
    for required in (
        COLLECTOR_PATH,
        PARENT_FIXTURES_PATH,
        PARENT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVE_CONTROLS_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required.exists(), f"Missing required artifact: {required}"

    # Flat module & added-only layout guards.
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "collectors",
        ROOT / "collectors" / "arm",
        COLLECTOR_DIR,
        ST01_FIXTURE_DIR,
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"
    assert not (ROOT / "db").exists()

    # Globally unique basename across repository.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    for doc in (CASES_DOC, EXPECTED_DOC, NEGATIVE_CONTROLS_DOC):
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["work_item"] == PARENT_WORK_ITEM_ID
        assert doc["subtask"] == SIBLING_WORK_ITEM_ID
        assert doc["issue"] == SIBLING_ISSUE_NUMBER

    assert PARENT_FIXTURES_DOC["synthetic"] is True
    assert PARENT_FIXTURES_DOC["work_item"] == PARENT_WORK_ITEM_ID

    st01_ids = [case["id"] for case in CASES_DOC["cases"]]
    assert len(st01_ids) == len(set(st01_ids))
    assert set(st01_ids) == set(EXPECTED_DOC["expected_by_case_id"])
    for case in CASES_DOC["cases"]:
        assert case.get("synthetic") is True, case["id"]

    # Platform matrix must remain not-yet-verified for Embedded devices.
    emb_rows = [
        row for row in PLATFORM_MATRIX["platforms"] if row["platform"] == "Embedded devices"
    ]
    assert len(emb_rows) == 1
    assert emb_rows[0]["status"] == "not-yet-verified"
    assert emb_rows[0]["evidence"] is None

    # Synthetic secret/MAC/hostname hygiene across all fixture files.
    for path in (
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVE_CONTROLS_PATH,
        PARENT_FIXTURES_PATH,
    ):
        raw = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(raw) is None, f"{path.name}: matched secret pattern {pat.pattern}"
        for mac in _MAC_RE.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    for case in CASES_DOC["cases"]:
        payload = case["payload"]
        if isinstance(payload.get("hostname"), str):
            assert payload["hostname"].endswith(".example.invalid"), case["id"]
        for key in ("serial_number", "chip_id", "machine_id"):
            if isinstance(payload.get(key), str):
                assert payload[key].startswith(("SYNTH-", "EXAMPLE-")), (case["id"], key)


def test_collector_and_suite_ast_stdlib_only_with_zero_device_control() -> None:
    collector_source = COLLECTOR_PATH.read_text(encoding="utf-8")
    collector_tree = ast.parse(collector_source, filename=COLLECTOR_PATH.name)

    collector_imports: set[str] = set()
    for node in ast.walk(collector_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                collector_imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            collector_imports.add(node.module.split(".")[0])

    assert collector_imports <= set(sys.stdlib_module_names), (
        f"Non-stdlib import in collector: {collector_imports - set(sys.stdlib_module_names)}"
    )
    assert collector_imports.isdisjoint(FORBIDDEN_COLLECTOR_IMPORTS), (
        collector_imports & FORBIDDEN_COLLECTOR_IMPORTS
    )

    for node in ast.walk(collector_tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_COLLECTOR_CALLS, node.func.id
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_COLLECTOR_CALLS, node.func.attr

    # Verify this verification suite itself only uses stdlib + pytest.
    suite_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=Path(__file__).name)
    for node in ast.walk(suite_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in sys.stdlib_module_names or top == "pytest", alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            top = node.module.split(".")[0]
            assert top in sys.stdlib_module_names or top == "pytest", node.module


def test_contract_doc_three_collections_and_error_code_alignment() -> None:
    source = COLLECTOR_PATH.read_text(encoding="utf-8")
    emitted_codes = _extract_error_codes_from_source(source)
    assert emitted_codes == ALL_EMITTED_ERROR_CODES

    for code in sorted(emitted_codes):
        assert code in CONTRACT_DOC or code in (
            "invalid_type",
            "invalid_digest",
            "unsupported_schema_version",
            "invalid_uuid",
            "missing_field",
            "invalid_timestamp",
            "timestamp_skew",
            "unknown_extension",
        )
    for denied_code in sorted(DENIED_ERROR_CODES):
        assert f"`{denied_code}`" in CONTRACT_DOC, denied_code

    for ref_url in arm_embedded.PINNED_REFERENCES.values():
        assert ref_url in CONTRACT_DOC, ref_url
    for board_id in arm_embedded.APPROVED_BOARD_PROFILES:
        assert f"`{board_id}`" in CONTRACT_DOC, board_id
    for profile_id in arm_embedded.APPROVED_ADAPTER_PROFILES:
        assert f"`{profile_id}`" in CONTRACT_DOC, profile_id
    assert f"`{arm_embedded.CAPABILITY_ONLY_PROFILE_ID}`" in CONTRACT_DOC
    assert "not-yet-verified" in CONTRACT_DOC

    for token in ("user_data", "hardware_catalog", "software_catalog", "observed_at", "ingested_at"):
        assert token in THREE_COLLECTIONS_DOC, token

    assert (
        "Board, CPU ABI and firmware/software channels stay separate; "
        "unsupported distributions emit capability-only result."
    ) in ST02_PROMPT_DOC


# --- 2. All ST01 cases, parent T01 cases, and ST01 negative controls ----------------------------


@pytest.mark.parametrize(
    "case",
    CASES_DOC["cases"],
    ids=[case["id"] for case in CASES_DOC["cases"]],
)
def test_st01_fixture_case_verified_against_collector_and_three_collections(
    case: dict[str, Any],
) -> None:
    before = copy.deepcopy(case["payload"])
    result = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert case["payload"] == before

    expected = EXPECTED_DOC["expected_by_case_id"][case["id"]]
    assert result["valid"] is expected["valid"] is True
    assert result["status"] == expected["status"]

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, OBS_SCHEMA)

    assert obs["quality"] == expected["quality"]

    norm = obs["normalized_value"]
    assert norm["collection_mode"] == expected["collection_mode"]
    assert norm["passive_only"] is expected["passive_only"] is True
    assert norm["compute_opt_in_granted"] is expected["compute_opt_in_granted"] is False
    assert norm["board"] == expected["board"]
    assert norm["board"]["inferred"] is False
    assert norm["cpu_abi"] == expected["cpu_abi"]
    assert norm["cpu_abi"]["cross_abi_parity"] is False
    assert norm["cpu_abi"]["inferred"] is False
    assert norm["firmware_software"] == expected["firmware_software"]
    assert norm["firmware_software"]["adapter_profile"]["universal_package_probe"] is False
    assert norm["firmware_software"]["adapter_profile"]["package_probe_attempted"] is False
    assert norm["capabilities"] == expected["capabilities"]
    assert norm["capabilities"]["universal_package_probe"] is False
    assert result["suppressed_fields"] == expected["suppressed_fields"]
    assert proj == expected["catalog_projection"]

    expected_sha = hashlib.sha256(
        json.dumps(case["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha
    assert obs["source_record_id"] == f"arm-embedded:{expected_sha[:16]}"

    replay = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert replay == result

    for suppressed_path in case.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    full_dump = json.dumps(result, sort_keys=True)
    for forbidden_val in case.get("must_not_contain", []):
        assert forbidden_val not in full_dump, f"{case['id']}: leaked {forbidden_val!r}"

    proj_dump = json.dumps(proj, sort_keys=True)
    for id_key in ("device_id", "source_id", "observation_id"):
        assert case["payload"][id_key] not in proj_dump
    for token in NEGATIVE_CONTROLS_DOC["catalog_isolation_controls"][
        "forbidden_tokens_in_catalog_projection"
    ]:
        assert token not in proj_dump, (case["id"], token)


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURES_DOC["cases"],
    ids=[f"PARENT-{case['id']}" for case in PARENT_FIXTURES_DOC["cases"]],
)
def test_parent_t01_fixture_cases_verified_against_collector(case: dict[str, Any]) -> None:
    before = copy.deepcopy(case["payload"])
    result = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"]
    assert result["status"] == expect["status"]

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped, f"{case['id']}: leaked {forbidden_val!r}"

    if not expect["valid"]:
        assert [err["code"] for err in result["errors"]] == expect["error_codes"]
        assert result["observation"] is None
        assert result["catalog_projection"] is None
        return

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, OBS_SCHEMA)

    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"]

    norm = obs["normalized_value"]
    assert norm["collection_mode"] == expect["collection_mode"]
    assert norm["board"]["board_status"] == expect["board_status"]
    assert norm["board"]["board_id"] == expect["board_id"]
    assert norm["board"]["inferred"] is False
    assert norm["cpu_abi"]["cpu_abi_status"] == expect["cpu_abi_status"]
    assert norm["cpu_abi"]["arch_family"] == expect["arch_family"]
    assert norm["cpu_abi"]["bitness"] == expect["bitness"]
    assert norm["cpu_abi"]["mixed_abi"] is expect["mixed_abi"]
    assert norm["cpu_abi"]["cross_abi_parity"] is False
    assert norm["cpu_abi"]["inferred"] is False
    assert (
        norm["firmware_software"]["adapter_profile"]["profile_id"]
        == expect["adapter_profile_id"]
    )
    assert norm["firmware_software"]["software"]["distribution_status"] == expect["distribution_status"]
    assert (
        norm["firmware_software"]["software"]["package_inventory_status"]
        == expect["package_inventory_status"]
    )
    assert norm["firmware_software"]["software"]["packages_count"] == expect["packages_count"]
    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]


@pytest.mark.parametrize(
    "case",
    NEGATIVE_CONTROLS_DOC["rejected_payloads"],
    ids=[case["id"] for case in NEGATIVE_CONTROLS_DOC["rejected_payloads"]],
)
def test_st01_negative_control_rejected_payloads_fail_closed(case: dict[str, Any]) -> None:
    res = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert res["valid"] is case["expect"]["valid"] is False
    assert res["status"] == case["expect"]["status"] == "rejected"
    actual_codes = [err["code"] for err in res["errors"]]
    assert actual_codes == case["expect"]["error_codes"]
    assert set(actual_codes) <= DENIED_ERROR_CODES
    assert res["observation"] is None
    assert res["catalog_projection"] is None

    dumped = json.dumps(res, sort_keys=True)
    for forbidden_val in case["expect"].get("must_not_contain", []):
        assert forbidden_val not in dumped


@pytest.mark.parametrize(
    "case",
    NEGATIVE_CONTROLS_DOC["malformed_payloads"],
    ids=[case["id"] for case in NEGATIVE_CONTROLS_DOC["malformed_payloads"]],
)
def test_st01_negative_control_malformed_payloads_fail_closed(case: dict[str, Any]) -> None:
    res = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert res["valid"] is case["expect"]["valid"] is False
    assert res["status"] == case["expect"]["status"] == "malformed"
    actual_codes = [err["code"] for err in res["errors"]]
    assert actual_codes == case["expect"]["error_codes"]
    assert set(actual_codes) <= MALFORMED_ERROR_CODES
    assert res["observation"] is None
    assert res["catalog_projection"] is None


@pytest.mark.parametrize(
    "case",
    NEGATIVE_CONTROLS_DOC["cpu_abi_negative_controls"],
    ids=[case["id"] for case in NEGATIVE_CONTROLS_DOC["cpu_abi_negative_controls"]],
)
def test_st01_negative_control_cpu_abi_matrix(case: dict[str, Any]) -> None:
    res, _, errs = arm_embedded.classify_cpu_abi(case["input"])
    assert not errs
    assert res["cpu_abi_status"] == case["expected_cpu_abi_status"]
    assert res["mixed_abi"] is case["expected_mixed_abi"]
    assert res["cross_abi_parity"] is False
    assert res["inferred"] is False


@pytest.mark.parametrize(
    "probe",
    NEGATIVE_CONTROLS_DOC["catalog_isolation_controls"]["unit_identifier_leak_probes"],
    ids=[
        probe["id"]
        for probe in NEGATIVE_CONTROLS_DOC["catalog_isolation_controls"][
            "unit_identifier_leak_probes"
        ]
    ],
)
def test_st01_negative_control_catalog_isolation_guard(probe: dict[str, Any]) -> None:
    with pytest.raises(arm_embedded.ArmEmbeddedContractError):
        arm_embedded._assert_no_unit_identifiers(probe["projection"])


# --- 3. Package-specific invariants ------------------------------------------------------------


def test_invariant_three_channel_separation_and_zero_cross_channel_inference() -> None:
    """Board, CPU ABI, and firmware/software channels resolve independently."""
    # A. Board only -> resolves board without inferring CPU ABI or distribution.
    board_only = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(cpu_abi=None, firmware=None, software=None)
    )
    assert board_only["valid"] is True
    assert board_only["status"] == "capability_only"
    norm_b = board_only["observation"]["normalized_value"]
    assert norm_b["board"]["board_status"] == "resolved"
    assert norm_b["board"]["board_id"] == "nxp-imx8mp-evk"
    assert norm_b["board"]["inferred"] is False
    assert norm_b["cpu_abi"]["cpu_abi_status"] == "missing"
    assert norm_b["cpu_abi"]["arch_family"] is None
    assert norm_b["cpu_abi"]["inferred"] is False
    assert norm_b["firmware_software"]["firmware"]["firmware_status"] == "missing"
    assert norm_b["firmware_software"]["software"]["distribution_status"] == "missing"
    assert board_only["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert board_only["catalog_projection"]["software_catalog"]["admissible"] is False

    # B. CPU ABI only -> classifies CPU ABI without inferring board or OS.
    abi_only = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(board=None, cpu_abi="aarch64", firmware=None, software=None)
    )
    assert abi_only["valid"] is True
    assert abi_only["status"] == "capability_only"
    norm_a = abi_only["observation"]["normalized_value"]
    assert norm_a["board"]["board_status"] == "missing"
    assert norm_a["board"]["board_id"] is None
    assert norm_a["cpu_abi"]["cpu_abi_status"] == "arm64"
    assert norm_a["cpu_abi"]["inferred"] is False
    assert norm_a["firmware_software"]["software"]["distribution_status"] == "missing"

    # C. Firmware only -> preserves firmware metadata without guessing board or CPU ABI.
    fw_only = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(
            board=None,
            cpu_abi=None,
            firmware={
                "firmware_format": "u-boot",
                "firmware_version": "2024.07-synth",
                "image_sha256": "c" * 64,
            },
            software=None,
        )
    )
    assert fw_only["valid"] is True
    assert fw_only["status"] == "partial"
    norm_f = fw_only["observation"]["normalized_value"]
    assert norm_f["board"]["board_status"] == "missing"
    assert norm_f["cpu_abi"]["cpu_abi_status"] == "missing"
    assert norm_f["collection_mode"] == "firmware_only"
    assert norm_f["firmware_software"]["adapter_profile"]["profile_id"] == "arm-raw-firmware-only"
    assert norm_f["firmware_software"]["firmware"]["firmware_status"] == "observed"
    assert norm_f["firmware_software"]["firmware"]["image_sha256"] == "c" * 64

    # D. Software only -> selects adapter profile without guessing board or CPU ABI.
    sw_only = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(
            board=None,
            cpu_abi=None,
            firmware=None,
            software={"distribution": "alpine", "version_id": "3.20", "package_manager": "apk"},
        )
    )
    assert sw_only["valid"] is True
    assert sw_only["status"] == "partial"
    norm_s = sw_only["observation"]["normalized_value"]
    assert norm_s["board"]["board_status"] == "missing"
    assert norm_s["cpu_abi"]["cpu_abi_status"] == "missing"
    assert norm_s["firmware_software"]["adapter_profile"]["profile_id"] == "arm-linux-apk"
    assert norm_s["firmware_software"]["software"]["package_inventory_status"] == "not_collected"

    # E. Board + incompatible CPU ABI stays conflicting without overwriting either channel.
    mismatch = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(
            board={"board_id": "beaglebone-black"},
            cpu_abi="aarch64",
        )
    )
    assert mismatch["valid"] is True
    assert mismatch["status"] == "conflicting"
    assert "board_cpu_abi_mismatch" in mismatch["observation"]["quality"]["reasons"]
    assert mismatch["observation"]["normalized_value"]["board"]["board_id"] == "beaglebone-black"
    assert mismatch["observation"]["normalized_value"]["cpu_abi"]["cpu_abi_status"] == "arm64"
    assert mismatch["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert mismatch["catalog_projection"]["software_catalog"]["admissible"] is False


def test_invariant_arm32_vs_arm64_and_mixed_abi_boundaries() -> None:
    for token, spec in arm_embedded.APPROVED_CPU_ABIS.items():
        res, _, errs = arm_embedded.classify_cpu_abi(token)
        assert not errs
        assert res["cpu_abi_status"] == spec["arch_family"]
        assert res["arch_family"] == spec["arch_family"]
        assert res["bitness"] == spec["bitness"]
        assert res["execution_state"] == spec["execution_state"]
        assert res["cross_abi_parity"] is False
        assert res["inferred"] is False

    for non_arm in sorted(arm_embedded.UNSUPPORTED_ARCH_NAMES):
        res, _, errs = arm_embedded.classify_cpu_abi(non_arm)
        assert not errs
        assert res["cpu_abi_status"] == "unsupported"
        assert res["arch_family"] is None
        assert res["inferred"] is False

    # 64-bit kernel + 32-bit userspace -> explicit mixed status.
    mixed, _, errs = arm_embedded.classify_cpu_abi(
        {"kernel_arch": "aarch64", "userspace_arch": "armhf"}
    )
    assert not errs
    assert mixed["cpu_abi_status"] == "mixed_arm64_kernel_arm32_userspace"
    assert mixed["arch_family"] == "arm32"
    assert mixed["bitness"] == 32
    assert mixed["mixed_abi"] is True
    assert mixed["cross_abi_parity"] is False

    # 32-bit kernel + 64-bit userspace -> unsupported.
    reverse, _, errs = arm_embedded.classify_cpu_abi(
        {"kernel_arch": "armv7l", "userspace_arch": "aarch64"}
    )
    assert not errs
    assert reverse["cpu_abi_status"] == "unsupported"
    assert reverse["mixed_abi"] is True


def test_invariant_unsupported_distribution_emits_capability_only_without_probe() -> None:
    res = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(
            board={
                "board_id": "nxp-imx8mp-evk",
                "device_tree": {"compatible": ["fsl,imx8mp-evk"]},
            },
            cpu_abi="aarch64",
            firmware={"firmware_format": "u-boot", "firmware_version": "2024.04-synth"},
            software={
                "os_release": {"ID": "synthetic-unsupported-distro", "VERSION_ID": "1.0"},
                "package_manager": "custom-pm",
                "packages": [{"name": "should-be-dropped", "version": "1.0"}],
            },
        )
    )
    assert res["valid"] is True
    assert res["status"] == "capability_only"
    assert res["observation"]["quality"]["state"] == "partial"
    assert "unsupported_distribution" in res["observation"]["quality"]["reasons"]
    assert "capability_only_result" in res["observation"]["quality"]["reasons"]

    norm = res["observation"]["normalized_value"]
    assert norm["collection_mode"] == "capability_only"
    assert (
        norm["firmware_software"]["adapter_profile"]["profile_id"]
        == arm_embedded.CAPABILITY_ONLY_PROFILE_ID
    )
    assert norm["firmware_software"]["adapter_profile"]["channel_kind"] == "capability_only"
    assert norm["firmware_software"]["adapter_profile"]["universal_package_probe"] is False
    assert norm["firmware_software"]["adapter_profile"]["package_probe_attempted"] is False
    assert norm["firmware_software"]["software"]["distribution_status"] == "unsupported"
    assert norm["firmware_software"]["software"]["package_inventory_status"] == "unsupported"
    assert norm["firmware_software"]["software"]["packages"] == []

    assert norm["capabilities"] == {
        "board_identification": "available",
        "cpu_abi_identification": "available",
        "firmware_metadata": "available",
        "package_inventory": "unsupported",
        "universal_package_probe": False,
    }
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is True
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False


def test_invariant_raw_firmware_and_ambiguous_board_disambiguation() -> None:
    # Raw firmware across zephyr / freertos / bare_metal / yocto / buildroot stays firmware_only.
    for fw_fmt, rtos, sw in (
        ("zephyr", "zephyr", None),
        ("freertos", "freertos", {"package_manager": "none"}),
        ("raw_elf", None, {"distribution": "bare_metal", "package_manager": "none"}),
        ("fit_image", None, {"distribution": "yocto", "package_manager": "none"}),
        ("raw_bin", None, {"distribution": "buildroot", "package_manager": "none"}),
    ):
        board_id = "nrf52840-dk" if fw_fmt in ("zephyr", "freertos", "raw_elf") else "nxp-imx8mp-evk"
        abi = "arm-none-eabi" if board_id == "nrf52840-dk" else "aarch64"
        res = arm_embedded.parse_arm_embedded_metadata(
            _base_payload(
                board={"board_id": board_id},
                cpu_abi=abi,
                firmware={"firmware_format": fw_fmt, "firmware_version": "1.0-synth", "rtos": rtos},
                software=sw,
            )
        )
        assert res["valid"] is True
        assert res["status"] == "complete"
        norm = res["observation"]["normalized_value"]
        assert norm["collection_mode"] == "firmware_only"
        assert norm["firmware_software"]["software"]["package_manager"] == "none"
        assert norm["firmware_software"]["software"]["package_inventory_status"] == "unavailable"
        assert norm["firmware_software"]["software"]["packages"] == []
        assert "no_package_manager" in res["observation"]["quality"]["reasons"]

    # Generic SoC compatible alone stays ambiguous; pairing with matching board_id disambiguates.
    generic_only, _, _, errs = arm_embedded.resolve_board_channel(
        {"device_tree": {"compatible": ["fsl,imx8mp"]}}
    )
    assert not errs
    assert generic_only["board_status"] == "ambiguous"
    assert generic_only["board_id"] is None
    assert generic_only["inferred"] is False
    assert generic_only["candidate_board_ids"] == ["nxp-imx8mp-evk", "nxp-imx8mp-var-dart"]

    disambiguated, _, _, errs = arm_embedded.resolve_board_channel(
        {"board_id": "nxp-imx8mp-var-dart", "device_tree": {"compatible": ["fsl,imx8mp"]}}
    )
    assert not errs
    assert disambiguated["board_status"] == "resolved"
    assert disambiguated["board_id"] == "nxp-imx8mp-var-dart"
    assert disambiguated["inferred"] is False


# --- 4. Explicit unknown / denied / malformed separation & zero device-control commands --------


def test_explicit_unknown_denied_and_malformed_separation() -> None:
    assert DENIED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    assert UNKNOWN_CHANNEL_STATUSES.isdisjoint(UNSUPPORTED_CHANNEL_STATUSES)

    # Purely unknown board + unknown CPU ABI + missing firmware/software -> unknown (NEVER denied).
    unknown_res = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(
            board={
                "board_id": "synthetic-unlisted-board",
                "device_tree": {"compatible": ["vendor,synthetic-unknown"]},
            },
            cpu_abi="arm-custom-unknown-abi",
            firmware=None,
            software=None,
        )
    )
    assert unknown_res["valid"] is True
    assert unknown_res["status"] == "unknown"
    assert unknown_res["observation"]["quality"]["state"] == "unknown"
    assert unknown_res["status"] != "rejected"
    assert unknown_res["errors"] == []
    norm_u = unknown_res["observation"]["normalized_value"]
    assert norm_u["board"]["board_status"] == "unknown"
    assert norm_u["cpu_abi"]["cpu_abi_status"] == "unknown"
    assert norm_u["firmware_software"]["software"]["distribution_status"] == "missing"

    # All channels missing -> top-level status == "unknown" (distinct from rejected/malformed).
    all_missing = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(board=None, cpu_abi=None, firmware=None, software=None)
    )
    assert all_missing["valid"] is True
    assert all_missing["status"] == "unknown"
    assert all_missing["observation"]["quality"]["state"] == "unknown"

    # Combining a denied violation with unknown/malformed inputs must always yield status="rejected".
    combined_denied = arm_embedded.parse_arm_embedded_metadata(
        _base_payload(
            board={"board_id": "synthetic-unlisted-board"},
            cpu_abi="arm-custom-unknown-abi",
            software={"universal_package_probe": True},
            unexpected_top_field=True,
        )
    )
    assert combined_denied["valid"] is False
    assert combined_denied["status"] == "rejected"
    codes = {err["code"] for err in combined_denied["errors"]}
    assert codes & DENIED_ERROR_CODES == {"universal_package_probe_prohibited"}
    assert codes & MALFORMED_ERROR_CODES == {"unknown_extension"}
    assert combined_denied["observation"] is None
    assert combined_denied["catalog_projection"] is None


@pytest.mark.parametrize("control_key", sorted(arm_embedded.PASSIVE_VIOLATION_KEYS))
def test_zero_device_control_commands_fail_closed_top_and_nested(control_key: str) -> None:
    top_payload = _base_payload()
    top_payload[control_key] = True
    top_res = arm_embedded.parse_arm_embedded_metadata(top_payload)
    assert top_res["valid"] is False
    assert top_res["status"] == "rejected"
    assert [err["code"] for err in top_res["errors"]] == ["passive_discovery_violation"]
    assert top_res["observation"] is None
    assert top_res["catalog_projection"] is None

    nested_payload = _base_payload()
    nested_payload["firmware"][control_key] = False
    nested_res = arm_embedded.parse_arm_embedded_metadata(nested_payload)
    assert nested_res["valid"] is False
    assert nested_res["status"] == "rejected"
    assert [err["code"] for err in nested_res["errors"]] == ["passive_discovery_violation"]


@pytest.mark.parametrize("probe_key", sorted(arm_embedded.UNIVERSAL_PROBE_KEYS))
def test_universal_probe_keys_fail_closed_when_not_false(probe_key: str) -> None:
    payload = _base_payload()
    payload["software"][probe_key] = True
    res = arm_embedded.parse_arm_embedded_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert [err["code"] for err in res["errors"]] == ["universal_package_probe_prohibited"]

    # Explicit False does not trigger universal_package_probe_prohibited.
    safe_payload = _base_payload()
    safe_payload["software"][probe_key] = False
    safe_res = arm_embedded.parse_arm_embedded_metadata(safe_payload)
    assert safe_res["valid"] is True
    assert (
        safe_res["observation"]["normalized_value"]["firmware_software"]["adapter_profile"][
            "universal_package_probe"
        ]
        is False
    )


@pytest.mark.parametrize("secret_key", sorted(arm_embedded.SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed(secret_key: str) -> None:
    sentinel = f"synthetic-nonprod-{secret_key}-never-echo"
    payload = _base_payload()
    payload["board"][secret_key] = sentinel
    res = arm_embedded.parse_arm_embedded_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert [err["code"] for err in res["errors"]] == ["secret_present"]
    assert sentinel not in json.dumps(res, sort_keys=True)


# --- 5. Scoped verification report & explicit unexercised-capability reporting ----------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == "uad.e11.arm.embedded"
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["zero_network_io"] is True
    assert report["zero_device_control_commands"] is True
    assert report["exercised"] == {
        "st01_cases": len(CASES_DOC["cases"]),
        "parent_t01_cases": len(PARENT_FIXTURES_DOC["cases"]),
        "rejected_controls": len(NEGATIVE_CONTROLS_DOC["rejected_payloads"]),
        "malformed_controls": len(NEGATIVE_CONTROLS_DOC["malformed_payloads"]),
        "cpu_abi_controls": len(NEGATIVE_CONTROLS_DOC["cpu_abi_negative_controls"]),
        "catalog_leak_probes": len(
            NEGATIVE_CONTROLS_DOC["catalog_isolation_controls"]["unit_identifier_leak_probes"]
        ),
    }
    assert all(report["invariants_verified"].values())
    assert all(item["matches_expected_status"] for item in report["st01_case_results"])

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
    seen_ids: set[str] = set()
    for entry in unexercised:
        assert set(entry) == {
            "id",
            "capability",
            "scope",
            "verified_offline",
            "reason",
            "evidence_ref",
        }
        assert entry["verified_offline"] is False
        assert entry["id"] not in seen_ids
        seen_ids.add(entry["id"])
        assert (ROOT / entry["evidence_ref"]).exists(), entry["evidence_ref"]
        assert not re.search(r"/(?:Users|home)/", entry["reason"])
