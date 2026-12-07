"""Offline stdlib-only contract tests for UAD-E18-WP01-T01 (#1343).

Exercises the executable verifier
`tests/contracts/e18_wp01_define_fixture_grades_verify_acc.py` against:
  - `docs/quality/strategy.md` (pinned unmodified baseline matrix)
  - `docs/quality/define-fixture-grades-verify-acc.md` (T01 companion spec)
  - `tests/fixtures/quality/e18-wp01-fixture-grades-gate-matrix.json`
  - `project/source-matrix.yaml` and `project/platform-matrix.yaml`
  - `schemas/observations/v1.json` and `tests/fixtures/observations/dual-source.json`

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

STRATEGY_DOC_PATH = ROOT / "docs" / "quality" / "strategy.md"
COMPANION_DOC_PATH = ROOT / "docs" / "quality" / "define-fixture-grades-verify-acc.md"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp01_define_fixture_grades_verify_acc.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp01-fixture-grades-gate-matrix.json"
)
SOURCE_MATRIX_PATH = ROOT / "project" / "source-matrix.yaml"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

PINNED_STRATEGY_SHA256 = (
    "sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6"
)

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a repo module cleanly, registering sys.modules before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_module("e18_wp01_define_fixture_grades_verify_acc", VERIFIER_PATH)
STRATEGY_TEXT = STRATEGY_DOC_PATH.read_text(encoding="utf-8")
COMPANION_TEXT = COMPANION_DOC_PATH.read_text(encoding="utf-8")
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_TEXT)
SOURCE_MATRIX = json.loads(SOURCE_MATRIX_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. Deliverable parity, pinned digests, links, and repo hygiene
# ---------------------------------------------------------------------------


def test_deliverable_verifies_cleanly_end_to_end() -> None:
    assert "sha256:" + hashlib.sha256(STRATEGY_DOC_PATH.read_bytes()).hexdigest() == PINNED_STRATEGY_SHA256
    assert FIXTURE["work_item"] == "UAD-E18-WP01-T01"
    assert FIXTURE["issue"] == 1343
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False

    result = v.verify_deliverable(ROOT)
    assert result["valid"] is True, result
    assert result["errors"] == []
    assert result["gate_count"] == 22
    assert result["source_count"] == 8
    assert result["platform_count"] == 22


def test_companion_doc_links_resolve_and_hygiene_holds() -> None:
    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", COMPANION_TEXT)
        if not m.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    assert len(links) >= 6
    for target in links:
        resolved = (COMPANION_DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken markdown link: {target}"
        assert str(resolved).startswith(str(ROOT.resolve())), f"escapes root: {target}"

    for text in (COMPANION_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None

    assert not (ROOT / "db").exists()


def test_doc_parity_and_pinned_digest_mutations_fail_closed() -> None:
    drifted_pin = copy.deepcopy(FIXTURE["pinned_inputs"])
    drifted_pin["docs/quality/strategy.md"] = "sha256:" + "0" * 64
    pin_errs = v.verify_pinned_inputs(ROOT, drifted_pin)
    assert pin_errs == ["pinned_digest_mismatch:docs/quality/strategy.md"]

    missing_pin = copy.deepcopy(FIXTURE["pinned_inputs"])
    missing_pin["docs/quality/missing-synthetic.md"] = "sha256:" + "0" * 64
    assert "missing_pinned_file:docs/quality/missing-synthetic.md" in v.verify_pinned_inputs(
        ROOT, missing_pin
    )

    drifted_doc = COMPANION_TEXT.replace("`SRC-BOINC`", "`SRC-DRIFTED`")
    assert "gate_matrix_doc_strategy_mismatch" in v.verify_doc_parity(
        drifted_doc, STRATEGY_TEXT, FIXTURE
    )


# ---------------------------------------------------------------------------
# 2. Source, platform, safety invariant, and 6A gate matrix completeness
# ---------------------------------------------------------------------------


def test_matrix_maps_every_source_platform_invariant_and_6a_gate() -> None:
    strategy_matrix = v.extract_strategy_policy_matrix(STRATEGY_TEXT)
    gates = strategy_matrix["gates"]
    assert v.verify_matrix_completeness(gates, SOURCE_MATRIX, PLATFORM_MATRIX) == []

    # Removing one source or one platform must fail completeness closed.
    without_boinc = [g for g in gates if g["id"] != "SRC-BOINC"]
    assert "unmapped_source:boinc" in v.verify_matrix_completeness(
        without_boinc, SOURCE_MATRIX, PLATFORM_MATRIX
    )

    without_windows = [g for g in gates if g["id"] != "PLAT-WINDOWS"]
    errs = v.verify_matrix_completeness(without_windows, SOURCE_MATRIX, PLATFORM_MATRIX)
    assert "unmapped_platform:Windows x86-64" in errs
    assert "unmapped_platform:Windows ARM64" in errs

    with_phantom_platform = copy.deepcopy(gates)
    with_phantom_platform[8]["platforms"].append("Synthetic-Phantom-OS")
    assert "phantom_platform:Synthetic-Phantom-OS" in v.verify_matrix_completeness(
        with_phantom_platform, SOURCE_MATRIX, PLATFORM_MATRIX
    )

    without_6a = [g for g in gates if g["id"] != "6A-QA"]
    assert "missing_6a_gate:6A-QA" in v.verify_matrix_completeness(
        without_6a, SOURCE_MATRIX, PLATFORM_MATRIX
    )

    without_inv = [g for g in gates if g["id"] != "INV-PASSIVE-DISCOVERY"]
    assert "missing_invariant:INV-PASSIVE-DISCOVERY" in v.verify_matrix_completeness(
        without_inv, SOURCE_MATRIX, PLATFORM_MATRIX
    )


def test_positive_suite_passes_all_gates_with_complete_partial_and_not_run() -> None:
    result = v.evaluate_acceptance_gate_suite(
        FIXTURE["positive_gate_records"],
        ROOT,
        max_age_days=FIXTURE["max_evidence_age_days"],
        source_matrix=SOURCE_MATRIX,
        platform_matrix=PLATFORM_MATRIX,
    )
    assert result["passed"] is True
    assert result["violations"] == []
    assert result["completeness_errors"] == []


# ---------------------------------------------------------------------------
# 3. Boundary pass cases and hand-curated negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["boundary_pass_cases"],
    ids=[c["id"] for c in FIXTURE["boundary_pass_cases"]],
)
def test_boundary_pass_cases_succeed(case: dict[str, Any]) -> None:
    errors = v.evaluate_gate_record(
        case,
        ROOT,
        max_age_days=FIXTURE["max_evidence_age_days"],
    )
    assert errors == []


@pytest.mark.parametrize(
    "neg",
    FIXTURE["negative_cases"],
    ids=[n["id"] for n in FIXTURE["negative_cases"]],
)
def test_hand_curated_negative_and_boundary_failures(neg: dict[str, Any]) -> None:
    errors = v.evaluate_gate_record(
        neg["record"],
        ROOT,
        max_age_days=FIXTURE["max_evidence_age_days"],
    )
    assert errors == neg["expected_errors"]


def test_suite_fails_closed_when_single_record_violates_policy() -> None:
    suite = copy.deepcopy(FIXTURE["positive_gate_records"])
    suite[2]["evidence_grade"] = "approved-native"
    suite[2]["actual_environment"] = "emulator"
    result = v.evaluate_acceptance_gate_suite(
        suite,
        ROOT,
        max_age_days=FIXTURE["max_evidence_age_days"],
        source_matrix=SOURCE_MATRIX,
        platform_matrix=PLATFORM_MATRIX,
    )
    assert result["passed"] is False
    assert len(result["violations"]) == 1
    assert result["violations"][0]["id"] == "SRC-FLEET"
    assert "emulator_labeled_native" in result["violations"][0]["errors"]


# ---------------------------------------------------------------------------
# 4. PostgreSQL three-collection separation, provenance, and passive discovery
# ---------------------------------------------------------------------------


def test_three_collections_boundary_and_dual_source_lineage() -> None:
    bundle = FIXTURE["three_collections_boundary"]
    assert bundle["user_data_observations"] == DUAL_SOURCE
    assert v.verify_three_collections_boundary(bundle, OBS_SCHEMA) == []

    # Leaking a device_id or serial_number into hardware/software catalogs fails closed.
    leaked_hw = copy.deepcopy(bundle)
    leaked_hw["hardware_catalog_records"][0]["device_id"] = DUAL_SOURCE[0]["device_id"]
    assert "catalog_unit_leak:hardware_catalog_records[0].device_id" in (
        v.verify_three_collections_boundary(leaked_hw, OBS_SCHEMA)
    )

    leaked_sw = copy.deepcopy(bundle)
    leaked_sw["software_catalog_records"][0]["serial_number"] = "SYNTHETIC-UNIT-001"
    assert "catalog_unit_leak:software_catalog_records[0].serial_number" in (
        v.verify_three_collections_boundary(leaked_sw, OBS_SCHEMA)
    )

    # Enabling compute opt-in or operational approval on passive fixture fails closed.
    active_compute = copy.deepcopy(bundle)
    active_compute["compute_opt_in_granted"] = True
    assert "compute_opt_in_must_be_false" in v.verify_three_collections_boundary(
        active_compute, OBS_SCHEMA
    )
