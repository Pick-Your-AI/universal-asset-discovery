"""Offline contract verification suite for UAD-E11-WP20-T01-ST02 (#866).

Verifies the E11-20 versioned platform-by-permission Mobile capability matrix
contract (``docs/architecture/contracts/e11-20-capability-matrix.md``) and the
parent T01 collector modules
(``collectors/capability/matrix/e11_wp20_capability_matrix.py`` and
``collectors/capability/matrix/e11_wp20_capability_matrix_policy.py``, #843)
against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/capability/matrix/`` (#865).

Package-specific invariant:
    Matrix distinguishes unmanaged, managed and uncertain coverage for
    hardware/software; each supported cell cites a source and fixture.

Enforces:
    - All ST01 fixture cases (``st01_cases.json``, ``st01_expected_output.json``)
      and parent cases (``e11_wp20_capability_matrix_cases.json``) against the
      real capability matrix engine and policy modules.
    - All ST01 negative controls (``st01_negative_controls.json``: claim
      rejections, matrix validation rejections, catalog boundary controls, and
      envelope rejections) fail closed.
    - Explicit separation of ``unknown`` (uncertain, unmapped, visibility-
      filtered, missing scope, unmanaged ChromeOS), ``restricted`` (permission-
      limited / OS-denied identifier), and ``unsupported`` / ``rejected``
      (sandbox-excluded, bad citations, passive Phase 1 violations), never
      rendering ``false``, ``False``, or ``0`` for ``unknown``.
    - Strict PostgreSQL three-collection isolation (``user_data``,
      ``hardware_catalog``, ``software_catalog``), ``schemas/observations/v1.json``
      envelopes, SHA-256 lineage, and unpromoted ``not-yet-verified`` status in
      ``project/platform-matrix.yaml``.
    - Zero device-control commands at runtime and in static AST inspection.
    - Explicit reporting of unexercised live-device/MDM/API/DB capabilities.

Python 3.12+ standard library + pytest only; 100% offline, synthetic data only.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

MATRIX_DIR = ROOT / "collectors" / "capability" / "matrix"
POLICY_PATH = MATRIX_DIR / "e11_wp20_capability_matrix_policy.py"
ENGINE_PATH = MATRIX_DIR / "e11_wp20_capability_matrix.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "capability" / "matrix"
PARENT_MATRIX_PATH = FIXTURE_DIR / "e11_wp20_capability_matrix_cases.json"
ST01_CASES_PATH = FIXTURE_DIR / "st01_cases.json"
ST01_EXPECTED_PATH = FIXTURE_DIR / "st01_expected_output.json"
ST01_NEGATIVES_PATH = FIXTURE_DIR / "st01_negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-20-capability-matrix.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

POLICY_MODULE_KEY = "uad_e11_wp20_st02_capability_matrix_policy"
ENGINE_MODULE_KEY = "uad_e11_wp20_st02_capability_matrix"

INVARIANT_STATEMENT = (
    "Matrix distinguishes unmanaged, managed and uncertain coverage for "
    "hardware/software; each supported cell cites a source and fixture."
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


policy = _load_module(POLICY_MODULE_KEY, POLICY_PATH)
matrix_mod = _load_module(ENGINE_MODULE_KEY, ENGINE_PATH)

POLICY_SRC = POLICY_PATH.read_text(encoding="utf-8")
ENGINE_SRC = ENGINE_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

PARENT_RAW = PARENT_MATRIX_PATH.read_text(encoding="utf-8")
ST01_CASES_RAW = ST01_CASES_PATH.read_text(encoding="utf-8")
ST01_EXPECTED_RAW = ST01_EXPECTED_PATH.read_text(encoding="utf-8")
ST01_NEGATIVES_RAW = ST01_NEGATIVES_PATH.read_text(encoding="utf-8")

PARENT_DOC: dict[str, Any] = matrix_mod.load_json_fixture(PARENT_MATRIX_PATH)
ST01_CASES_DOC: dict[str, Any] = matrix_mod.load_json_fixture(ST01_CASES_PATH)
ST01_EXPECTED_DOC: dict[str, Any] = matrix_mod.load_json_fixture(ST01_EXPECTED_PATH)
ST01_NEGATIVES_DOC: dict[str, Any] = matrix_mod.load_json_fixture(ST01_NEGATIVES_PATH)
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

IDENTITIES: dict[str, str] = ST01_CASES_DOC["identities"]
EXPECTED_BY_ID: dict[str, Any] = ST01_EXPECTED_DOC["expected_by_case_id"]
VERSIONED_MATRIX: dict[str, Any] = PARENT_DOC["versioned_matrix"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/(?:Users|home)/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-mobile-hardware-f3-qualification",
        "capability": (
            "Live F3 native hardware qualification across Android, iPhone, iPad, "
            "ChromeOS, and Amazon Fire OS physical devices and emulators"
        ),
        "reason": (
            "Offline verification uses F0-synthetic-offline matrix cells and ST01 "
            "synthetic fixtures; covered platforms remain not-yet-verified in "
            "project/platform-matrix.yaml."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-apple-mdm-apns-declarative-transport",
        "capability": (
            "Live Apple MDM APNs push, DeviceInformation/InstalledApplicationList "
            "check-in, Supervised consent, and BYOD User Enrollment transport"
        ),
        "reason": (
            "MDM responses, NotNow/Idle deferrals, and BYOD ManagedAppsOnly scopes "
            "are verified strictly against offline synthetic capability definitions."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-google-chrome-and-android-management-apis",
        "capability": (
            "Live Google Chrome Management API v1 OAuth2 HTTP transport and "
            "Android Management API enterprise inventory RPCs"
        ),
        "reason": (
            "Network socket and HTTP client calls are blocked offline; OAuth scope "
            "presence/absence and DO/PO enforcement are tested via synthetic cases."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-postgres-three-collections-storage",
        "capability": (
            "Live PostgreSQL user_data, hardware_catalog, and software_catalog "
            "persistence, RLS/ACL policies, and catalog_id matching"
        ),
        "reason": (
            "Three-collection separation is verified through catalog_projection() "
            "and schemas/observations/v1.json envelopes without a live database."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "downstream-compute-opt-in-and-benchmarking",
        "capability": (
            "Post-discovery compute participation opt-in workflow and active "
            "benchmark or device-control execution"
        ),
        "reason": (
            "Passive Phase 1 (ADR 0002) explicitly forbids compute opt-in and "
            "control commands; only fail-closed rejection is exercised."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
)


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any code attempts live network sockets or subprocesses."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline contract test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    return attempted


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_valid_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    allowed = set(OBS_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected v1 keys: {set(envelope) - allowed}"

    for uid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uid_field], str)
        assert _UUID_RE.fullmatch(envelope[uid_field]), uid_field

    assert isinstance(envelope["source_record_id"], str)
    assert 1 <= len(envelope["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(envelope["observed_at"]), envelope["observed_at"]
    assert _UTC_RE.fullmatch(envelope["ingested_at"]), envelope["ingested_at"]
    assert envelope["observed_at"] <= envelope["ingested_at"]
    assert envelope["schema_version"] == "1.0.0"
    assert isinstance(envelope["collector_version"], str) and envelope["collector_version"]
    assert isinstance(envelope["raw_value"], dict)
    assert isinstance(envelope["normalized_value"], dict)
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None

    quality = envelope["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in OBS_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def _mutate_matrix_for_control(matrix: dict[str, Any], mutation: dict[str, Any]) -> None:
    target = mutation["target"]
    field = mutation["field"]
    value = mutation["value"]
    if target == "matrix_root":
        matrix[field] = value
    elif target == "first_unknown_cell":
        cell = next(c for c in matrix["cells"] if c["disposition"] == "unknown")
        cell[field] = value
    elif target == "first_uncertain_cell":
        cell = next(c for c in matrix["cells"] if c["management_tier"] == "uncertain")
        cell[field] = value
    elif target == "first_supported_cell":
        cell = next(c for c in matrix["cells"] if c["disposition"] == "supported")
        cell[field] = value
    elif target == "first_supported_cell_append_catalog_safe":
        cell = next(c for c in matrix["cells"] if c["disposition"] == "supported")
        cell[field].append(value)
    else:
        raise ValueError(f"Unknown mutation target: {target!r}")


def build_contract_verification_report() -> dict[str, Any]:
    """Return a deterministic offline verification report for UAD-E11-WP20-T01-ST02."""
    report = matrix_mod.build_matrix_report(VERSIONED_MATRIX, repo_root=ROOT)
    return {
        "work_item": "UAD-E11-WP20-T01-ST02",
        "issue": 866,
        "parent_work_item": "UAD-E11-WP20-T01",
        "parent_issue": 843,
        "sibling_fixture_work_item": "UAD-E11-WP20-T01-ST01",
        "sibling_fixture_issue": 865,
        "contract_id": policy.CONTRACT_ID,
        "matrix_version": policy.MATRIX_VERSION,
        "platform_matrix_status": report["platform_matrix_status"],
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "matrix_cells": report["total_cells"],
            "covered_platforms": list(policy.COVERED_PLATFORMS),
            "management_tiers": list(policy.MANAGEMENT_TIERS),
            "asset_scopes": list(policy.ASSET_SCOPES),
            "counts_by_disposition": report["counts_by_disposition"],
            "counts_by_tier": report["counts_by_tier"],
            "st01_fixture_cases": len(ST01_CASES_DOC["cases"]),
            "st01_claim_rejections": len(ST01_NEGATIVES_DOC["claim_rejections"]),
            "st01_matrix_validation_rejections": len(
                ST01_NEGATIVES_DOC["matrix_validation_rejections"]
            ),
            "st01_envelope_rejections": len(ST01_NEGATIVES_DOC["envelope_rejections"]),
            "parent_cases": len(PARENT_DOC["cases"]),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Per-WP sys.modules keys, repo layout, contract doc & fixture hygiene ---


def test_modules_loaded_under_per_wp_sys_modules_keys() -> None:
    assert POLICY_MODULE_KEY in sys.modules
    assert ENGINE_MODULE_KEY in sys.modules
    assert sys.modules[POLICY_MODULE_KEY] is policy
    assert sys.modules[ENGINE_MODULE_KEY] is matrix_mod
    assert policy.__file__ == str(POLICY_PATH)
    assert matrix_mod.__file__ == str(ENGINE_PATH)


def test_repo_layout_and_stdlib_only_hygiene() -> None:
    for path in (
        POLICY_PATH,
        ENGINE_PATH,
        PARENT_MATRIX_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert path.is_file(), str(path)

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (MATRIX_DIR / "__init__.py").exists()
    assert not (MATRIX_DIR.parent / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    # This test suite itself uses only Python stdlib + pytest (zero packages/ imports).
    self_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    self_imports: set[str] = set()
    for node in ast.walk(self_tree):
        if isinstance(node, ast.Import):
            self_imports.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            self_imports.add(node.module.split(".")[0])
    assert "uad_provenance" not in self_imports
    assert self_imports <= {
        "__future__",
        "ast",
        "copy",
        "importlib",
        "json",
        "os",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "subprocess",
        "sys",
        "tempfile",
        "types",
        "typing",
        "urllib",
    }

    for label, text in (
        ("e11_wp20_capability_matrix_cases.json", PARENT_RAW),
        ("st01_cases.json", ST01_CASES_RAW),
        ("st01_expected_output.json", ST01_EXPECTED_RAW),
        ("st01_negative_controls.json", ST01_NEGATIVES_RAW),
        ("self", Path(__file__).read_text(encoding="utf-8")),
    ):
        assert not _LOCAL_HOME_RE.search(text), label
        assert not _PRIVATE_KEY_RE.search(text), label
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), label
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), label
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), label


def test_contract_doc_three_collections_platform_matrix_and_st01_bundle_align() -> None:
    for token in (
        "UAD-E11-WP20-T01",
        "#843",
        "#865",
        "#866",
        "collectors/capability/matrix/e11_wp20_capability_matrix_policy.py",
        "collectors/capability/matrix/e11_wp20_capability_matrix.py",
        "not-yet-verified",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "unknown",
        policy.MATRIX_VERSION,
        policy.SCHEMA_VERSION,
    ):
        assert token in CONTRACT_DOC, token

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC
    assert "Physical serial numbers" in THREE_COLLECTIONS_DOC

    validated = matrix_mod.validate_capability_matrix(VERSIONED_MATRIX, repo_root=ROOT)
    assert _block(CONTRACT_DOC, "PINNED SOURCES TABLE") == policy.render_pinned_sources_table()
    assert _block(CONTRACT_DOC, "VERSIONED MATRIX TABLE") == matrix_mod.render_versioned_matrix_table(
        validated
    )
    assert _block(CONTRACT_DOC, "CASE TABLE") == matrix_mod.render_cases_table(PARENT_DOC["cases"])

    # Pinned upstream files and approved sources/fixtures exist and match digests.
    matrix_mod.verify_pinned_inputs(VERSIONED_MATRIX["pinned_inputs"], repo_root=ROOT)
    matrix_mod.verify_project_platform_matrix(ROOT)
    for source_id, info in policy.APPROVED_SOURCES.items():
        assert (ROOT / info["contract_doc"]).is_file(), source_id
        assert (ROOT / info["implementation"]).is_file(), source_id
    for fixture_rel in policy.APPROVED_FIXTURE_PATHS:
        assert (ROOT / fixture_rel).is_file(), fixture_rel

    pm = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    rows = {row["platform"]: row for row in pm["platforms"]}
    for platform in policy.COVERED_PLATFORMS:
        assert rows[platform]["status"] == "not-yet-verified"
        assert rows[platform]["evidence"] is None

    for doc in (ST01_CASES_DOC, ST01_EXPECTED_DOC, ST01_NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP20-T01-ST01"
        assert doc["issue"] == 865
        assert doc["parent_work_item"] == "UAD-E11-WP20-T01"
        assert doc["parent_issue"] == 843
        assert doc["contract_id"] == policy.CONTRACT_ID
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    for host_key in ("collector_host", "mdm_host", "chrome_admin_host"):
        assert IDENTITIES[host_key].endswith(".example.invalid"), host_key
    assert "02:00:00:" in ST01_CASES_RAW
    assert ".example.invalid" in ST01_CASES_RAW
    assert "EXAMPLE-" in ST01_CASES_RAW
    assert "SYNTH-" in ST01_CASES_RAW

    case_ids = [c["id"] for c in ST01_CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(EXPECTED_BY_ID)
    neg_ids = (
        [c["id"] for c in ST01_NEGATIVES_DOC["claim_rejections"]]
        + [c["id"] for c in ST01_NEGATIVES_DOC["matrix_validation_rejections"]]
        + [c["id"] for c in ST01_NEGATIVES_DOC["envelope_rejections"]]
    )
    assert len(neg_ids) == len(set(neg_ids))
    assert set(case_ids).isdisjoint(neg_ids)

    assert {c["input"]["platform"] for c in ST01_CASES_DOC["cases"]} == set(
        policy.COVERED_PLATFORMS
    )
    assert {c["input"]["management_tier"] for c in ST01_CASES_DOC["cases"]} == set(
        policy.MANAGEMENT_TIERS
    )
    assert {c["input"]["asset_scope"] for c in ST01_CASES_DOC["cases"]} == set(
        policy.ASSET_SCOPES
    )


# --- 2. Package-specific invariants & unknown rendering --------------------


def test_matrix_distinguishes_tiers_scopes_citations_and_renders_unknown() -> None:
    report = matrix_mod.build_matrix_report(VERSIONED_MATRIX, repo_root=ROOT)
    summary = ST01_EXPECTED_DOC["expected_matrix_summary"]

    assert report["contract_id"] == "E11-20"
    assert report["work_item"] == "UAD-E11-WP20-T01"
    assert report["matrix_version"] == policy.MATRIX_VERSION
    assert report["schema_version"] == policy.SCHEMA_VERSION
    assert report["platform_matrix_status"] == summary["platform_matrix_status"]
    assert report["total_cells"] == summary["total_cells"]
    assert report["counts_by_disposition"] == summary["counts_by_disposition"]
    assert report["counts_by_tier"] == summary["counts_by_tier"]

    required_pairs = {
        (tier, scope)
        for tier in policy.MANAGEMENT_TIERS
        for scope in policy.ASSET_SCOPES
    }
    for platform in policy.COVERED_PLATFORMS:
        plat_cells = [c for c in VERSIONED_MATRIX["cells"] if c["platform"] == platform]
        assert {(c["management_tier"], c["asset_scope"]) for c in plat_cells} == required_pairs

    supported_cells = [
        c for c in VERSIONED_MATRIX["cells"] if c["disposition"] == "supported"
    ]
    assert len(supported_cells) == summary["counts_by_disposition"]["supported"]
    for cell in supported_cells:
        assert cell["source"] in policy.APPROVED_SOURCES, cell["cell_id"]
        assert cell["fixture"] in policy.APPROVED_FIXTURE_PATHS, cell["cell_id"]
        assert (ROOT / cell["fixture"]).is_file(), (cell["cell_id"], cell["fixture"])
        assert cell["evidence_grade"] in policy.SYNTHETIC_EVIDENCE_GRADES
        assert cell["rendered_value"] == "supported"

    for cell in VERSIONED_MATRIX["cells"]:
        if cell["management_tier"] == "uncertain" or cell["disposition"] == "unknown":
            assert cell["disposition"] == "unknown"
            assert cell["rendered_value"] == "unknown"
            assert policy.render_disposition_value(cell["disposition"]) == "unknown"

    rendered_md = report["markdown_table"]
    assert "| `unknown` | `unknown` |" in rendered_md
    for forbidden_tok in summary["forbidden_rendered_tokens"]:
        assert forbidden_tok not in rendered_md
        assert forbidden_tok.lower() not in rendered_md.lower()

    for bad_disp in (False, True, "maybe"):
        with pytest.raises(ValueError):
            policy.render_disposition_value(bad_disp)  # type: ignore[arg-type]


# --- 3. ST01 fixture cases & parent cases against real collector module ----


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DOC["cases"],
    ids=[c["id"] for c in ST01_CASES_DOC["cases"]],
)
def test_st01_fixture_cases_against_real_collector(
    case: dict[str, Any], _offline_guard: list[str]
) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]
    input_snapshot = copy.deepcopy(case["input"])

    result = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, case["input"], repo_root=ROOT
    )
    repeat = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, case["input"], repo_root=ROOT
    )
    assert result == repeat
    assert case["input"] == input_snapshot

    for key, exp_val in expected.items():
        if key == "quality_state":
            continue
        assert result[key] == exp_val, (case["id"], key)

    if result["disposition"] == "supported":
        assert result["source"] in policy.APPROVED_SOURCES
        assert result["fixture"] in policy.APPROVED_FIXTURE_PATHS
        assert (ROOT / result["fixture"]).is_file()

    dev_ctx = case["device_context"]
    envelope = matrix_mod.to_observation_envelope(
        result,
        source_id=IDENTITIES["source_id"],
        tenant_id=IDENTITIES["tenant_id"],
        device_id=dev_ctx["device_id"],
        observed_at=dev_ctx["observed_at"],
        ingested_at=dev_ctx["ingested_at"],
        raw_value=dev_ctx["raw_value"],
    )
    _assert_valid_v1_envelope(envelope)
    assert envelope["quality"]["state"] == expected["quality_state"]
    assert envelope["raw_value"]["unit_serial"] == "[REDACTED-SYNTHETIC]"

    norm = envelope["normalized_value"]
    assert norm["tenant_id"] == IDENTITIES["tenant_id"]
    assert norm["disposition"] == expected["disposition"]
    assert norm["rendered_value"] == expected["rendered_value"]
    assert norm["inferred"] is False
    assert norm["passive_discovery_only"] is True
    assert norm["compute_opt_in_granted"] is False
    assert norm["zero_device_control_commands"] is True
    assert norm["unverified_fields"] == [
        "live_hardware_qualification",
        "catalog_match",
    ]
    assert norm["lineage"]["raw_sha256"] == matrix_mod.canonical_json_sha256(
        dev_ctx["raw_value"]
    )
    assert norm["lineage"]["policy_version"] == policy.MATRIX_VERSION
    assert _offline_guard == []


@pytest.mark.parametrize(
    "case",
    PARENT_DOC["cases"],
    ids=[c["id"] for c in PARENT_DOC["cases"]],
)
def test_parent_matrix_cases_against_real_collector(
    case: dict[str, Any], _offline_guard: list[str]
) -> None:
    result = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, case["input"], repo_root=ROOT
    )
    for key, exp_val in case["expected"].items():
        assert result[key] == exp_val, (case["id"], key)
    assert result["inferred"] is False
    assert result["is_false_coercion"] is False
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["zero_device_control_commands"] is True
    assert _offline_guard == []


# --- 4. ST01 negative controls & fail-closed boundaries --------------------


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["claim_rejections"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["claim_rejections"]],
)
def test_st01_negative_control_claim_rejections(
    control: dict[str, Any], _offline_guard: list[str]
) -> None:
    assert control["synthetic"] is True
    result = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, control["input"], repo_root=ROOT
    )
    for key, exp_val in control["expected"].items():
        assert result[key] == exp_val, (control["id"], key)
    assert result["inferred"] is False
    assert result["is_false_coercion"] is False
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["zero_device_control_commands"] is True
    assert _offline_guard == []


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["matrix_validation_rejections"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["matrix_validation_rejections"]],
)
def test_st01_negative_control_matrix_validation_rejections(
    control: dict[str, Any],
) -> None:
    assert control["synthetic"] is True
    mutated = copy.deepcopy(VERSIONED_MATRIX)
    _mutate_matrix_for_control(mutated, control["mutation"])
    with pytest.raises(matrix_mod.CapabilityMatrixError) as exc_info:
        matrix_mod.validate_capability_matrix(mutated, repo_root=ROOT)
    assert exc_info.value.code == control["expected_error_code"], control["id"]


def test_st01_catalog_boundary_envelope_and_disk_fixture_rejections() -> None:
    boundary = ST01_NEGATIVES_DOC["catalog_boundary_controls"]
    assert boundary["synthetic"] is True
    assert set(boundary["expected_user_data_only_fields"]) == policy.USER_DATA_ONLY_FIELDS

    for field_name in boundary["expected_user_data_only_fields"]:
        assert policy.catalog_admission(field_name) == "user_data_only"
    assert policy.catalog_admission("unrecognized_custom_field") == "user_data_only"
    assert policy.catalog_admission("platform") == "catalog_safe"

    proj = matrix_mod.catalog_projection(VERSIONED_MATRIX)
    assert proj["catalog_id"] is None
    assert proj["match_confidence"] is None
    assert len(proj["hardware_catalog"]["capabilities"]) > 0
    assert len(proj["software_catalog"]["capabilities"]) > 0
    proj_dump = json.dumps(proj, sort_keys=True)
    for forbidden in boundary["forbidden_catalog_strings"]:
        assert forbidden not in proj_dump, forbidden

    pos_eval = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, ST01_CASES_DOC["cases"][0]["input"], repo_root=ROOT
    )
    for env_neg in ST01_NEGATIVES_DOC["envelope_rejections"]:
        assert env_neg["synthetic"] is True
        with pytest.raises(matrix_mod.CapabilityMatrixError) as exc_info:
            matrix_mod.to_observation_envelope(
                pos_eval,
                source_id=env_neg["source_id"],
                tenant_id=env_neg["tenant_id"],
                device_id=env_neg["device_id"],
                observed_at=env_neg["observed_at"],
                ingested_at=env_neg["ingested_at"],
            )
        assert exc_info.value.code == env_neg["expected_error_code"], env_neg["id"]

    with pytest.raises(matrix_mod.CapabilityMatrixError) as ts_exc:
        matrix_mod.to_observation_envelope(
            pos_eval,
            source_id=IDENTITIES["source_id"],
            tenant_id=IDENTITIES["tenant_id"],
            device_id="22222222-2222-4222-8222-222222222201",
            observed_at="not-a-timestamp",
            ingested_at="2026-12-07T10:01:00Z",
        )
    assert ts_exc.value.code == "invalid_utc_timestamp"

    # Missing approved fixture on disk fails closed in both claim evaluation and matrix validation.
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        missing_claim_res = matrix_mod.evaluate_capability_claim(
            VERSIONED_MATRIX, ST01_CASES_DOC["cases"][0]["input"], repo_root=tmp_root
        )
        assert missing_claim_res["status"] == "rejected"
        assert missing_claim_res["disposition"] == "unsupported"
        assert missing_claim_res["reason_code"] == "missing_cited_fixture_on_disk"

        with pytest.raises(matrix_mod.CapabilityMatrixError) as disk_exc:
            matrix_mod.validate_capability_matrix(
                copy.deepcopy(VERSIONED_MATRIX), repo_root=tmp_root, verify_digests=False
            )
        assert disk_exc.value.code == "missing_cited_fixture_on_disk"

        broken = tmp_root / "broken.json"
        broken.write_text("{not-json", encoding="utf-8")
        with pytest.raises(matrix_mod.CapabilityMatrixError) as bad_json_exc:
            matrix_mod.load_json_fixture(broken)
        assert bad_json_exc.value.code == "malformed_fixture_json"

        non_obj = tmp_root / "list.json"
        non_obj.write_text("[]", encoding="utf-8")
        with pytest.raises(matrix_mod.CapabilityMatrixError) as non_obj_exc:
            matrix_mod.load_json_fixture(non_obj)
        assert non_obj_exc.value.code == "fixture_not_object"


# --- 5. Explicit unknown / denied / restricted / unsupported separation ----


def test_explicit_unknown_denied_and_unsupported_separation() -> None:
    assert set(policy.CELL_DISPOSITIONS) == {
        "supported",
        "restricted",
        "unsupported",
        "unknown",
    }

    # 1) Restricted (OS permission denied / limited) stays "restricted" with quality="partial",
    #    distinct from both "unknown" and "supported".
    restricted_case = next(
        c for c in ST01_CASES_DOC["cases"] if c["id"] == "st01-res-android-unmanaged-hw-serial"
    )
    restricted_res = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, restricted_case["input"], repo_root=ROOT
    )
    assert restricted_res["status"] == "restricted"
    assert restricted_res["disposition"] == "restricted"
    assert restricted_res["rendered_value"] == "restricted"
    assert restricted_res["reason_code"] == "os_permission_limited"
    restricted_env = matrix_mod.to_observation_envelope(
        restricted_res,
        source_id=IDENTITIES["source_id"],
        tenant_id=IDENTITIES["tenant_id"],
        device_id=restricted_case["device_context"]["device_id"],
        observed_at=restricted_case["device_context"]["observed_at"],
        ingested_at=restricted_case["device_context"]["ingested_at"],
        raw_value=restricted_case["device_context"]["raw_value"],
    )
    assert restricted_env["quality"]["state"] == "partial"

    # 2) Unknown states (uncertain tier, unmanaged ChromeOS, unmapped probe) stay "unknown"
    #    with quality="unknown", never "restricted", "unsupported", or "false".
    for case_id in (
        "st01-unk-android-uncertain-hw",
        "st01-unk-chromeos-unmanaged-sw",
        "st01-unk-unmapped-capability-renders-unknown",
    ):
        unk_case = next(c for c in ST01_CASES_DOC["cases"] if c["id"] == case_id)
        unk_res = matrix_mod.evaluate_capability_claim(
            VERSIONED_MATRIX, unk_case["input"], repo_root=ROOT
        )
        assert unk_res["status"] == "unknown", case_id
        assert unk_res["disposition"] == "unknown", case_id
        assert unk_res["rendered_value"] == "unknown", case_id
        assert unk_res["rendered_value"] != "restricted", case_id
        assert unk_res["rendered_value"] != "unsupported", case_id

    # 3) Explicitly unsupported matrix cell queried as "unsupported" reports unsupported, not unknown.
    unsup_res = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX,
        {
            "platform": "iPhone",
            "management_tier": "unmanaged",
            "asset_scope": "software",
            "capability_id": "ios_unmanaged_device_wide_software_inventory",
            "claimed_disposition": "unsupported",
        },
        repo_root=ROOT,
    )
    assert unsup_res["status"] == "unsupported"
    assert unsup_res["disposition"] == "unsupported"
    assert unsup_res["rendered_value"] == "unsupported"

    # 4) Prohibited / denied claim against an unsupported or uncertain capability is rejected.
    denied_claim_res = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX,
        {
            "platform": "iPhone",
            "management_tier": "unmanaged",
            "asset_scope": "software",
            "capability_id": "ios_unmanaged_device_wide_software_inventory",
            "claimed_disposition": "supported",
            "source": "apple_ios",
            "fixture": "collectors/apple/ios/e11_wp05_ios_fixtures.json",
        },
        repo_root=ROOT,
    )
    assert denied_claim_res["status"] == "rejected"
    assert denied_claim_res["disposition"] == "unsupported"
    assert denied_claim_res["rendered_value"] == "unsupported"
    assert denied_claim_res["reason_code"] == "unsupported_capability_claimed_supported"


# --- 6. Zero device-control commands (runtime + static AST) ------------------


def test_zero_device_control_commands_runtime_and_ast() -> None:
    # Runtime: every disallowed action and compute opt-in fails closed.
    for action in sorted(policy.PASSIVE_DISALLOWED_ACTIONS):
        res = matrix_mod.evaluate_capability_claim(
            VERSIONED_MATRIX,
            {
                "platform": "Android",
                "management_tier": "managed",
                "asset_scope": "software",
                "capability_id": action,
                "action": action,
                "claimed_disposition": "supported",
                "source": "android_enterprise",
                "fixture": "collectors/android/enterprise/fixtures.json",
            },
            repo_root=ROOT,
        )
        assert res["status"] == "rejected", action
        assert res["disposition"] == "unsupported", action
        assert res["rendered_value"] == "unsupported", action
        assert res["reason_code"] == "passive_phase1_violation", action
        assert res["passive_discovery_only"] is True
        assert res["compute_opt_in_granted"] is False
        assert res["zero_device_control_commands"] is True

    opt_in_res = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX,
        {
            "platform": "Android",
            "management_tier": "managed",
            "asset_scope": "software",
            "capability_id": "android_query_all_packages_current_profile",
            "compute_opt_in_granted": True,
            "claimed_disposition": "supported",
            "source": "android_work_profile",
            "fixture": "collectors/android/work-profile/e11_wp04_fixtures.json",
        },
        repo_root=ROOT,
    )
    assert opt_in_res["status"] == "rejected"
    assert opt_in_res["reason_code"] == "passive_phase1_violation"
    assert opt_in_res["compute_opt_in_granted"] is False
    assert opt_in_res["zero_device_control_commands"] is True

    for root_field, bad_value, expected_code in (
        ("passive_discovery_only", False, "passive_discovery_required"),
        ("compute_opt_in_granted", True, "compute_opt_in_must_be_false"),
        ("zero_device_control_commands", False, "device_control_forbidden"),
        ("operational_approval_granted", True, "operational_approval_forbidden"),
    ):
        mutated = copy.deepcopy(VERSIONED_MATRIX)
        mutated[root_field] = bad_value
        with pytest.raises(matrix_mod.CapabilityMatrixError) as exc_info:
            matrix_mod.validate_capability_matrix(mutated, repo_root=ROOT)
        assert exc_info.value.code == expected_code

    # Static AST: zero network, subprocess, or execution primitives in policy/engine.
    forbidden_modules = {
        "subprocess",
        "os",
        "socket",
        "urllib",
        "http",
        "shutil",
        "pty",
        "ctypes",
        "requests",
        "httpx",
        "aiohttp",
    }
    forbidden_calls = {
        "system",
        "popen",
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "eval",
        "exec",
        "create_connection",
        "urlopen",
    }
    for label, src, allowed_imports in (
        ("policy", POLICY_SRC, {"__future__", "typing"}),
        (
            "engine",
            ENGINE_SRC,
            {
                "__future__",
                "hashlib",
                "importlib",
                "json",
                "pathlib",
                "re",
                "sys",
                "types",
                "typing",
                "uuid",
            },
        ),
    ):
        tree = ast.parse(src)
        imported: set[str] = set()
        called: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called.add(node.func.attr)
        assert imported.isdisjoint(forbidden_modules), (label, imported & forbidden_modules)
        assert imported <= allowed_imports, (label, imported - allowed_imports)
        assert called.isdisjoint(forbidden_calls), (label, called & forbidden_calls)

    for forbidden_cmd in ("adb ", "pm uninstall", "mdmclient", "profiles install"):
        assert forbidden_cmd not in POLICY_SRC
        assert forbidden_cmd not in ENGINE_SRC


# --- 7. Explicit unexercised-capability reporting --------------------------


def test_unexercised_capabilities_explicitly_reported() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP20-T01-ST02"
    assert report["issue"] == 866
    assert report["parent_work_item"] == "UAD-E11-WP20-T01"
    assert report["parent_issue"] == 843
    assert report["sibling_fixture_work_item"] == "UAD-E11-WP20-T01-ST01"
    assert report["sibling_fixture_issue"] == 865
    assert report["contract_id"] == "E11-20"
    assert report["platform_matrix_status"] == "not-yet-verified"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_device_used"] is False
    assert report["device_runtime_proven"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True

    exercised = report["exercised"]
    assert exercised["matrix_cells"] == 32
    assert exercised["st01_fixture_cases"] == len(ST01_CASES_DOC["cases"])
    assert exercised["st01_claim_rejections"] == len(ST01_NEGATIVES_DOC["claim_rejections"])
    assert exercised["st01_matrix_validation_rejections"] == len(
        ST01_NEGATIVES_DOC["matrix_validation_rejections"]
    )
    assert exercised["st01_envelope_rejections"] == len(
        ST01_NEGATIVES_DOC["envelope_rejections"]
    )
    assert exercised["parent_cases"] == len(PARENT_DOC["cases"])

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    ids = [entry["id"] for entry in unexercised]
    assert len(ids) == len(set(ids))
    for entry in unexercised:
        assert entry["id"]
        assert entry["capability"]
        assert entry["reason"]
        assert entry["status"] == "unexercised_offline"
        assert entry["device_runtime_proven"] is False
