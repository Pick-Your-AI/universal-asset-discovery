"""Offline contract tests for UAD-E11-WP20-T01-ST01 (#865).

Loads the synthetic Mobile capability matrix fixture bundle at:
  - ``tests/fixtures/uad/e11/capability/matrix/st01_cases.json``
  - ``tests/fixtures/uad/e11/capability/matrix/st01_expected_output.json``
  - ``tests/fixtures/uad/e11/capability/matrix/st01_negative_controls.json``
  - ``tests/fixtures/uad/e11/capability/matrix/e11_wp20_capability_matrix_cases.json``

and verifies every fixture case, expected output, matrix unknown-rendering rule,
unsupported-claim rejection, three-collection isolation boundary, and
``schemas/observations/v1.json`` envelope against
``collectors/capability/matrix/e11_wp20_capability_matrix.py`` and
``collectors/capability/matrix/e11_wp20_capability_matrix_policy.py``.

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
from types import ModuleType
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_provenance.source_provenance import (  # noqa: E402
    LineageMismatch,
    ProvenanceStore,
    canonical,
    check_origin,
    sha256,
)

MATRIX_DIR = ROOT / "collectors" / "capability" / "matrix"
POLICY_PATH = MATRIX_DIR / "e11_wp20_capability_matrix_policy.py"
ENGINE_PATH = MATRIX_DIR / "e11_wp20_capability_matrix.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "capability" / "matrix"
PARENT_MATRIX_PATH = FIXTURE_DIR / "e11_wp20_capability_matrix_cases.json"
ST01_CASES_PATH = FIXTURE_DIR / "st01_cases.json"
ST01_EXPECTED_PATH = FIXTURE_DIR / "st01_expected_output.json"
ST01_NEGATIVES_PATH = FIXTURE_DIR / "st01_negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-20-capability-matrix.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_module(module_name: str, path: Path) -> ModuleType:
    """Load module with per-WP sys.modules key registered before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("uad_e11_wp20_st01_capability_matrix_policy", POLICY_PATH)
matrix_mod = _load_module("uad_e11_wp20_st01_capability_matrix", ENGINE_PATH)

PARENT_DOC: dict[str, Any] = matrix_mod.load_json_fixture(PARENT_MATRIX_PATH)
ST01_CASES_DOC: dict[str, Any] = matrix_mod.load_json_fixture(ST01_CASES_PATH)
ST01_EXPECTED_DOC: dict[str, Any] = matrix_mod.load_json_fixture(ST01_EXPECTED_PATH)
ST01_NEGATIVES_DOC: dict[str, Any] = matrix_mod.load_json_fixture(ST01_NEGATIVES_PATH)
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

IDENTITIES: dict[str, str] = ST01_CASES_DOC["identities"]
EXPECTED_BY_ID: dict[str, Any] = ST01_EXPECTED_DOC["expected_by_case_id"]
VERSIONED_MATRIX: dict[str, Any] = PARENT_DOC["versioned_matrix"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any test attempts live network sockets or subprocesses."""

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError(f"Offline contract test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))


def _assert_valid_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    allowed = set(OBS_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 required keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected v1 keys: {set(envelope) - allowed}"

    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uuid_field], str)
        assert _UUID_RE.fullmatch(envelope[uuid_field]), uuid_field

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


def test_layout_no_init_py_and_no_network_imports() -> None:
    assert POLICY_PATH.is_file()
    assert ENGINE_PATH.is_file()
    assert PARENT_MATRIX_PATH.is_file()
    assert ST01_CASES_PATH.is_file()
    assert ST01_EXPECTED_PATH.is_file()
    assert ST01_NEGATIVES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (MATRIX_DIR / "__init__.py").exists()
    assert not (MATRIX_DIR.parent / "__init__.py").exists()

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx"}
    for path in (POLICY_PATH, ENGINE_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert imported.isdisjoint(forbidden), (path.name, imported & forbidden)


def test_st01_bundle_metadata_synthetic_hygiene_and_coverage() -> None:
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

    case_ids = [c["id"] for c in ST01_CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(EXPECTED_BY_ID)

    neg_claim_ids = [c["id"] for c in ST01_NEGATIVES_DOC["claim_rejections"]]
    neg_matrix_ids = [c["id"] for c in ST01_NEGATIVES_DOC["matrix_validation_rejections"]]
    neg_env_ids = [c["id"] for c in ST01_NEGATIVES_DOC["envelope_rejections"]]
    all_ids = case_ids + neg_claim_ids + neg_matrix_ids + neg_env_ids
    assert len(all_ids) == len(set(all_ids))

    # Covered platforms in project/platform-matrix.yaml remain unpromoted.
    pm = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    rows = {row["platform"]: row for row in pm["platforms"]}
    for platform in policy.COVERED_PLATFORMS:
        assert rows[platform]["status"] == "not-yet-verified"
        assert rows[platform]["evidence"] is None

    # Synthetic MACs, .example.invalid hostnames, and EXAMPLE-*/SYNTH-* serial placeholders.
    cases_text = ST01_CASES_PATH.read_text(encoding="utf-8")
    assert "02:00:00:" in cases_text
    assert ".example.invalid" in cases_text
    assert "EXAMPLE-" in cases_text
    assert "SYNTH-" in cases_text

    # Zero local home paths or secrets in any bundle file or this test file.
    for path in (ST01_CASES_PATH, ST01_EXPECTED_PATH, ST01_NEGATIVES_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), str(path)

    # All 5 platforms and all 3 tiers represented across ST01 cases.
    platforms_seen = {c["input"]["platform"] for c in ST01_CASES_DOC["cases"]}
    tiers_seen = {c["input"]["management_tier"] for c in ST01_CASES_DOC["cases"]}
    scopes_seen = {c["input"]["asset_scope"] for c in ST01_CASES_DOC["cases"]}
    assert platforms_seen == set(policy.COVERED_PLATFORMS)
    assert tiers_seen == set(policy.MANAGEMENT_TIERS)
    assert scopes_seen == set(policy.ASSET_SCOPES)


def test_matrix_validation_and_unknown_rendering_never_substitutes_false() -> None:
    report = matrix_mod.build_matrix_report(VERSIONED_MATRIX, repo_root=ROOT)
    summary = ST01_EXPECTED_DOC["expected_matrix_summary"]

    assert report["platform_matrix_status"] == summary["platform_matrix_status"]
    assert report["total_cells"] == summary["total_cells"]
    assert report["counts_by_disposition"] == summary["counts_by_disposition"]
    assert report["counts_by_tier"] == summary["counts_by_tier"]

    rendered_md = report["markdown_table"]
    assert "| `unknown` | `unknown` |" in rendered_md
    for forbidden_tok in summary["forbidden_rendered_tokens"]:
        assert forbidden_tok not in rendered_md
        assert forbidden_tok.lower() not in rendered_md.lower()

    for cell in VERSIONED_MATRIX["cells"]:
        if cell["disposition"] == "unknown" or cell["management_tier"] == "uncertain":
            assert cell["disposition"] == "unknown"
            assert cell["rendered_value"] == "unknown"
            assert policy.render_disposition_value(cell["disposition"]) == "unknown"
        elif cell["disposition"] == "supported":
            assert cell["source"] in policy.APPROVED_SOURCES
            assert cell["fixture"] in policy.APPROVED_FIXTURE_PATHS
            assert (ROOT / cell["fixture"]).is_file(), cell["fixture"]


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DOC["cases"],
    ids=[c["id"] for c in ST01_CASES_DOC["cases"]],
)
def test_st01_fixture_case_matches_expected_output_and_envelope(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]
    before_input = copy.deepcopy(case["input"])

    result = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, case["input"], repo_root=ROOT
    )
    assert case["input"] == before_input

    for key, exp_val in expected.items():
        if key == "quality_state":
            continue
        assert result[key] == exp_val, (case["id"], key)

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
    assert envelope["normalized_value"]["rendered_value"] == expected["rendered_value"]
    assert envelope["normalized_value"]["inferred"] is False
    assert envelope["normalized_value"]["passive_discovery_only"] is True
    assert envelope["normalized_value"]["compute_opt_in_granted"] is False
    assert envelope["normalized_value"]["zero_device_control_commands"] is True
    assert envelope["normalized_value"]["unverified_fields"] == [
        "live_hardware_qualification",
        "catalog_match",
    ]
    expected_raw_sha = matrix_mod.canonical_json_sha256(dev_ctx["raw_value"])
    assert envelope["normalized_value"]["lineage"]["raw_sha256"] == expected_raw_sha


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["claim_rejections"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["claim_rejections"]],
)
def test_st01_negative_control_claim_rejections(control: dict[str, Any]) -> None:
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


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["matrix_validation_rejections"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["matrix_validation_rejections"]],
)
def test_st01_negative_control_matrix_validation_rejections(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    mutated = copy.deepcopy(VERSIONED_MATRIX)
    _mutate_matrix_for_control(mutated, control["mutation"])
    with pytest.raises(matrix_mod.CapabilityMatrixError) as exc_info:
        matrix_mod.validate_capability_matrix(mutated, repo_root=ROOT)
    assert exc_info.value.code == control["expected_error_code"], control["id"]


def test_st01_three_collection_isolation_and_envelope_rejections() -> None:
    boundary = ST01_NEGATIVES_DOC["catalog_boundary_controls"]
    assert boundary["synthetic"] is True
    assert set(boundary["expected_user_data_only_fields"]) == policy.USER_DATA_ONLY_FIELDS

    for field_name in boundary["expected_user_data_only_fields"]:
        assert policy.catalog_admission(field_name) == "user_data_only"
    assert policy.catalog_admission("unrecognized_custom_field") == "user_data_only"

    proj = matrix_mod.catalog_projection(VERSIONED_MATRIX)
    assert proj["catalog_id"] is None
    assert proj["match_confidence"] is None
    proj_dump = json.dumps(proj, sort_keys=True)
    for forbidden in boundary["forbidden_catalog_strings"]:
        assert forbidden not in proj_dump, forbidden

    pos_case = ST01_CASES_DOC["cases"][0]
    pos_eval = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, pos_case["input"], repo_root=ROOT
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


def test_st01_provenance_store_lineage_and_tamper_detection() -> None:
    unk_case = next(
        c for c in ST01_CASES_DOC["cases"] if c["id"] == "st01-unk-chromeos-unmanaged-sw"
    )
    eval_res = matrix_mod.evaluate_capability_claim(
        VERSIONED_MATRIX, unk_case["input"], repo_root=ROOT
    )
    dev_ctx = unk_case["device_context"]
    env = matrix_mod.to_observation_envelope(
        eval_res,
        source_id=IDENTITIES["source_id"],
        tenant_id=IDENTITIES["tenant_id"],
        device_id=dev_ctx["device_id"],
        observed_at=dev_ctx["observed_at"],
        ingested_at=dev_ctx["ingested_at"],
        raw_value=dev_ctx["raw_value"],
    )

    origin = {
        "kind": "device_local",
        "tenant_id": IDENTITIES["tenant_id"],
        "device_id": env["device_id"],
        "collector": "e11-wp20-capability-matrix",
        "locator": "capability-matrix-synthetic/st01-chromeos-unmanaged-sw",
    }
    check_origin(origin)

    store = ProvenanceStore()
    perm = {
        "tenant_id": IDENTITIES["tenant_id"],
        "purpose": "passive_discovery",
        "allowed_roles": ["auditor"],
    }
    raw_bytes = canonical(env["raw_value"])
    raw_ref = store.put_raw(
        tenant_id=IDENTITIES["tenant_id"],
        source_id=env["source_id"],
        source_record_id=env["source_record_id"],
        origin=origin,
        raw=raw_bytes,
        permission=perm,
        retain=True,
    )
    projection = store.project(
        tenant_id=IDENTITIES["tenant_id"],
        raw_ref=raw_ref,
        parser={"id": "e11-wp20-capability-matrix", "version": policy.COLLECTOR_VERSION},
        parser_output={
            "disposition": env["normalized_value"]["disposition"],
            "rendered_value": env["normalized_value"]["rendered_value"],
        },
        redact=[],
        permission=perm,
    )
    claim_id = store.claim(
        IDENTITIES["tenant_id"],
        projection["projection_id"],
        "rendered_value",
    )
    traced = store.trace(IDENTITIES["tenant_id"], claim_id)
    assert traced["value"] == "unknown"
    assert traced["raw_digest"] == sha256(raw_bytes)

    store._projections[projection["projection_id"]]["fields"]["rendered_value"] = "false"
    with pytest.raises(LineageMismatch):
        store.trace(IDENTITIES["tenant_id"], claim_id)


def test_parent_capability_matrix_fixture_bundle_passes() -> None:
    validated = matrix_mod.validate_capability_matrix(VERSIONED_MATRIX, repo_root=ROOT)
    assert validated["matrix_version"] == policy.MATRIX_VERSION
    for case in PARENT_DOC["cases"]:
        res = matrix_mod.evaluate_capability_claim(
            validated, case["input"], repo_root=ROOT
        )
        for key, exp_val in case["expected"].items():
            assert res[key] == exp_val, (case["id"], key)
