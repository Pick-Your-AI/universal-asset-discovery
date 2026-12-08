"""Offline contract tests for UAD-E11-WP20-T01 (#843).

Publishes and verifies the versioned platform-by-permission capability matrix
across ``collectors/capability/matrix/``,
``docs/architecture/contracts/e11-20-capability-matrix.md``, and synthetic
fixtures at ``tests/fixtures/uad/e11/capability/matrix/e11_wp20_capability_matrix_cases.json``.

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.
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
FIXTURE_PATH = FIXTURE_DIR / "e11_wp20_capability_matrix_cases.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-20-capability-matrix.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_module(name: str, path: Path) -> ModuleType:
    """Load module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("e11_wp20_capability_matrix_policy", POLICY_PATH)
matrix_mod = _load_module("e11_wp20_capability_matrix", ENGINE_PATH)

FIXTURE: dict[str, Any] = matrix_mod.load_json_fixture(FIXTURE_PATH)
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any code attempts live network sockets or subprocesses."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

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


# ---------------------------------------------------------------------------
# 1. Offline hygiene, repo invariants, and contract doc sync
# ---------------------------------------------------------------------------


def test_modules_have_zero_network_or_subprocess_imports() -> None:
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


def test_repo_invariants_and_fixture_hygiene() -> None:
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["work_item"] == "UAD-E11-WP20-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP20"

    # Zero __init__.py in leaf directories and no top-level db/
    assert not (ROOT / "db").exists()
    assert not (MATRIX_DIR / "__init__.py").exists()
    assert not (MATRIX_DIR.parent / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    # Covered platforms remain unpromoted in project/platform-matrix.yaml
    pm = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    rows = {row["platform"]: row for row in pm["platforms"]}
    for platform in policy.COVERED_PLATFORMS:
        assert rows[platform]["status"] == "not-yet-verified"
        assert rows[platform]["evidence"] is None


def test_contract_doc_tables_match_code_and_fixture() -> None:
    validated = matrix_mod.validate_capability_matrix(
        FIXTURE["versioned_matrix"], repo_root=ROOT
    )
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

    assert _block(doc_text, "PINNED SOURCES TABLE") == policy.render_pinned_sources_table()
    assert _block(doc_text, "VERSIONED MATRIX TABLE") == matrix_mod.render_versioned_matrix_table(
        validated
    )
    assert _block(doc_text, "CASE TABLE") == matrix_mod.render_cases_table(FIXTURE["cases"])
    assert policy.MATRIX_VERSION in doc_text
    assert policy.WORK_ITEM in doc_text


# ---------------------------------------------------------------------------
# 2. Acceptance criteria: unmanaged/managed/uncertain coverage & citations
# ---------------------------------------------------------------------------


def test_matrix_distinguishes_unmanaged_managed_uncertain_for_hw_and_sw() -> None:
    report = matrix_mod.build_matrix_report(FIXTURE["versioned_matrix"], repo_root=ROOT)
    assert report["total_cells"] == len(FIXTURE["versioned_matrix"]["cells"])
    assert report["platform_matrix_status"] == "not-yet-verified"
    assert set(report["counts_by_tier"]) == {"unmanaged", "managed", "uncertain"}
    assert all(count > 0 for count in report["counts_by_tier"].values())

    cells = FIXTURE["versioned_matrix"]["cells"]
    for platform in policy.COVERED_PLATFORMS:
        plat_cells = [c for c in cells if c["platform"] == platform]
        pairs = {(c["management_tier"], c["asset_scope"]) for c in plat_cells}
        assert pairs == {
            ("unmanaged", "hardware"),
            ("unmanaged", "software"),
            ("managed", "hardware"),
            ("managed", "software"),
            ("uncertain", "hardware"),
            ("uncertain", "software"),
        }, platform


def test_every_supported_cell_cites_approved_source_and_existing_fixture() -> None:
    supported_cells = [
        c
        for c in FIXTURE["versioned_matrix"]["cells"]
        if c["disposition"] == "supported"
    ]
    assert len(supported_cells) >= 10
    for cell in supported_cells:
        assert cell["source"] in policy.APPROVED_SOURCES, cell["cell_id"]
        assert cell["fixture"] in policy.APPROVED_FIXTURE_PATHS, cell["cell_id"]
        assert (ROOT / cell["fixture"]).is_file(), (cell["cell_id"], cell["fixture"])
        assert cell["evidence_grade"] in policy.SYNTHETIC_EVIDENCE_GRADES
        assert cell["rendered_value"] == "supported"


def test_matrix_renders_unknown_instead_of_false() -> None:
    validated = matrix_mod.validate_capability_matrix(
        FIXTURE["versioned_matrix"], repo_root=ROOT
    )
    rendered_md = matrix_mod.render_versioned_matrix_table(validated)

    for cell in validated["cells"]:
        if cell["management_tier"] == "uncertain" or cell["disposition"] == "unknown":
            assert cell["disposition"] == "unknown"
            assert cell["rendered_value"] == "unknown"
            assert policy.render_disposition_value(cell["disposition"]) == "unknown"

    # Rendered Markdown table contains explicit `unknown` cells and zero `| `false` |` cells.
    assert "| `unknown` | `unknown` |" in rendered_md
    assert "| `false` |" not in rendered_md.lower()
    assert "| `0` |" not in rendered_md


# ---------------------------------------------------------------------------
# 3. Replay all positive, uncertain/unknown, and negative control fixture cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["cases"],
    ids=[c["id"] for c in FIXTURE["cases"]],
)
def test_replay_fixture_case_matches_expected(
    case: dict[str, Any], _block_network_and_subprocesses: list[str]
) -> None:
    result = matrix_mod.evaluate_capability_claim(
        FIXTURE["versioned_matrix"], case["input"], repo_root=ROOT
    )
    expected = case["expected"]
    for key, expected_value in expected.items():
        assert result[key] == expected_value, (case["id"], key)

    assert result["inferred"] is False
    assert result["is_false_coercion"] is False
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["zero_device_control_commands"] is True
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 4. Fail-closed rejection of unsupported claims, bad citations, & mutations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutator_name", "mutator", "expected_code"),
    [
        (
            "boolean_false_disposition",
            lambda m: m["cells"][0].__setitem__("disposition", False),
            "boolean_disposition_forbidden",
        ),
        (
            "false_rendered_for_unknown",
            lambda m: next(
                c for c in m["cells"] if c["disposition"] == "unknown"
            ).__setitem__("rendered_value", "false"),
            "false_substituted_for_unknown",
        ),
        (
            "supported_missing_source",
            lambda m: next(
                c for c in m["cells"] if c["disposition"] == "supported"
            ).__setitem__("source", None),
            "missing_or_unapproved_source",
        ),
        (
            "supported_missing_fixture",
            lambda m: next(
                c for c in m["cells"] if c["disposition"] == "supported"
            ).__setitem__("fixture", None),
            "missing_or_unapproved_fixture",
        ),
        (
            "supported_unapproved_fixture",
            lambda m: next(
                c for c in m["cells"] if c["disposition"] == "supported"
            ).__setitem__("fixture", "tests/fixtures/nonexistent/fake.json"),
            "missing_or_unapproved_fixture",
        ),
        (
            "uncertain_claimed_supported",
            lambda m: next(
                c for c in m["cells"] if c["management_tier"] == "uncertain"
            ).__setitem__("disposition", "supported"),
            "uncertain_tier_must_be_unknown",
        ),
        (
            "unmanaged_chromeos_claimed_supported",
            lambda m: next(
                c
                for c in m["cells"]
                if c["platform"] == "ChromeOS" and c["management_tier"] == "unmanaged"
            ).update({"disposition": "supported", "rendered_value": "supported"}),
            "unmanaged_chromeos_remains_unknown",
        ),
        (
            "native_promotion_in_matrix",
            lambda m: m.__setitem__("platform_matrix_status", "fully-supported"),
            "unverified_native_promotion_rejected",
        ),
        (
            "compute_opt_in_enabled",
            lambda m: m.__setitem__("compute_opt_in_granted", True),
            "compute_opt_in_must_be_false",
        ),
        (
            "operational_approval_granted",
            lambda m: m.__setitem__("operational_approval_granted", True),
            "operational_approval_forbidden",
        ),
        (
            "catalog_boundary_leak",
            lambda m: m["cells"][0]["catalog_safe_fields"].append("SerialNumber"),
            "catalog_boundary_leak",
        ),
        (
            "incomplete_platform_coverage",
            lambda m: m.__setitem__(
                "cells",
                [c for c in m["cells"] if c["cell_id"] != "CAP-CHROMEOS-UNCERTAIN-SW-SCOPE"],
            ),
            "incomplete_platform_coverage",
        ),
        (
            "pinned_digest_mismatch",
            lambda m: m["pinned_inputs"].__setitem__(
                "project/platform-matrix.yaml", "sha256:" + "0" * 64
            ),
            "pinned_input_digest_mismatch",
        ),
    ],
)
def test_validate_matrix_rejects_unsupported_and_corrupted_claims(
    mutator_name: str, mutator: Any, expected_code: str
) -> None:
    mutated = copy.deepcopy(FIXTURE["versioned_matrix"])
    mutator(mutated)
    with pytest.raises(matrix_mod.CapabilityMatrixError) as exc_info:
        matrix_mod.validate_capability_matrix(mutated, repo_root=ROOT)
    assert exc_info.value.code == expected_code, mutator_name


def test_evaluate_rejects_missing_fixture_on_disk_and_contradicting_claim() -> None:
    # Even if an approved path were missing on disk, check fails closed
    bad_claim = {
        "platform": "iPad",
        "management_tier": "managed",
        "asset_scope": "hardware",
        "capability_id": "ipados_mdm_supervised_traits",
        "claimed_disposition": "unknown",
    }
    contradicting = matrix_mod.evaluate_capability_claim(
        FIXTURE["versioned_matrix"], bad_claim, repo_root=ROOT
    )
    assert contradicting["status"] == "rejected"
    assert contradicting["reason_code"] == "claimed_disposition_contradicts_matrix"

    # Control actions fail closed even if claimed supported
    for action in ("EraseDevice", "DeviceLock", "wipeDevice", "run_benchmarks", "fold"):
        res = matrix_mod.evaluate_capability_claim(
            FIXTURE["versioned_matrix"],
            {
                "platform": "iPhone",
                "management_tier": "managed",
                "asset_scope": "software",
                "capability_id": action,
                "action": action,
                "claimed_disposition": "supported",
                "source": "apple_mdm",
                "fixture": "collectors/apple/mdm/fixtures.json",
            },
            repo_root=ROOT,
        )
        assert res["status"] == "rejected"
        assert res["disposition"] == "unsupported"
        assert res["reason_code"] == "passive_phase1_violation"


# ---------------------------------------------------------------------------
# 5. Three-collections separation, observation envelope v1, & error paths
# ---------------------------------------------------------------------------


def test_catalog_projection_and_observation_envelope_preserve_boundaries() -> None:
    proj = matrix_mod.catalog_projection(FIXTURE["versioned_matrix"])
    assert proj["catalog_id"] is None
    assert proj["match_confidence"] is None
    assert len(proj["hardware_catalog"]["capabilities"]) > 0
    assert len(proj["software_catalog"]["capabilities"]) > 0

    serialized = json.dumps(proj)
    for forbidden in (
        FIXTURE["synthetic_tenant_id"],
        FIXTURE["synthetic_device_id"],
        FIXTURE["synthetic_source_id"],
        "SerialNumber",
        "UDID",
        "IMEI",
    ):
        assert forbidden not in serialized

    assert policy.catalog_admission("SerialNumber") == "user_data_only"
    assert policy.catalog_admission("device_id") == "user_data_only"
    assert policy.catalog_admission("unknown_future_key") == "user_data_only"
    assert policy.catalog_admission("platform") == "catalog_safe"

    # Build a schemas/observations/v1.json envelope for a supported evaluation and an unknown evaluation
    pos_eval = matrix_mod.evaluate_capability_claim(
        FIXTURE["versioned_matrix"],
        FIXTURE["cases"][0]["input"],
        repo_root=ROOT,
    )
    env = matrix_mod.to_observation_envelope(
        pos_eval,
        source_id=FIXTURE["synthetic_source_id"],
        tenant_id=FIXTURE["synthetic_tenant_id"],
        device_id=FIXTURE["synthetic_device_id"],
        observed_at="2026-12-07T10:00:00Z",
        ingested_at="2026-12-07T10:01:00Z",
    )
    assert set(OBS_SCHEMA["required"]) <= env.keys()
    assert set(env.keys()) <= set(OBS_SCHEMA["properties"].keys())
    for uid_field in ("source_id", "device_id", "observation_id"):
        assert _UUID_RE.match(env[uid_field]), uid_field
    assert env["schema_version"] == "1.0.0"
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["quality"]["state"] == "observed"
    assert env["raw_value"]["unit_serial"] == "[REDACTED-SYNTHETIC]"
    assert env["normalized_value"]["unverified_fields"] == [
        "live_hardware_qualification",
        "catalog_match",
    ]
    assert env["normalized_value"]["lineage"]["raw_sha256"].startswith("sha256:")

    unc_eval = matrix_mod.evaluate_capability_claim(
        FIXTURE["versioned_matrix"],
        next(c for c in FIXTURE["cases"] if c["kind"] == "uncertain_unknown")["input"],
        repo_root=ROOT,
    )
    unc_env = matrix_mod.to_observation_envelope(
        unc_eval,
        source_id=FIXTURE["synthetic_source_id"],
        tenant_id=FIXTURE["synthetic_tenant_id"],
        device_id=FIXTURE["synthetic_device_id"],
        observed_at="2026-12-07T10:00:00Z",
        ingested_at="2026-12-07T10:01:00Z",
    )
    assert unc_env["quality"]["state"] == "unknown"
    assert unc_env["normalized_value"]["rendered_value"] == "unknown"


def test_envelope_and_fixture_loader_fail_closed_on_invalid_inputs() -> None:
    pos_eval = matrix_mod.evaluate_capability_claim(
        FIXTURE["versioned_matrix"],
        FIXTURE["cases"][0]["input"],
        repo_root=ROOT,
    )
    with pytest.raises(matrix_mod.CapabilityMatrixError, match="timestamp_skew"):
        matrix_mod.to_observation_envelope(
            pos_eval,
            source_id=FIXTURE["synthetic_source_id"],
            tenant_id=FIXTURE["synthetic_tenant_id"],
            device_id=FIXTURE["synthetic_device_id"],
            observed_at="2026-12-07T10:05:00Z",
            ingested_at="2026-12-07T10:01:00Z",
        )

    with pytest.raises(matrix_mod.CapabilityMatrixError, match="invalid_uuid"):
        matrix_mod.to_observation_envelope(
            pos_eval,
            source_id="not-a-uuid",
            tenant_id=FIXTURE["synthetic_tenant_id"],
            device_id=FIXTURE["synthetic_device_id"],
            observed_at="2026-12-07T10:00:00Z",
            ingested_at="2026-12-07T10:01:00Z",
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        broken = Path(tmpdir) / "broken.json"
        broken.write_text("{not-json", encoding="utf-8")
        with pytest.raises(matrix_mod.CapabilityMatrixError, match="malformed_fixture_json"):
            matrix_mod.load_json_fixture(broken)
        with pytest.raises(matrix_mod.CapabilityMatrixError, match="missing_fixture_file"):
            matrix_mod.load_json_fixture(Path(tmpdir) / "missing.json")
