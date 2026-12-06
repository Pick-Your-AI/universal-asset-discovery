"""Offline tests for the hardware capability detection contract (#300).

Drives the typed adapter pipeline with the synthetic fixture: baseline
mock device with unknown driver fields, unknown VRAM never treated as
zero, multi-adapter merges, restricted-permission fail-soft behavior, and
the no-active-benchmarks probe-module guard. Standard library only
(Python 3.12+); zero secrets. Run with PYTHONPATH=packages.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # packages/uad_hardware_capability_detection/tests -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

from uad_hardware_capability_detection import (  # noqa: E402
    PROBE_MODULES,
    CapabilityReport,
    MockCpuAdapter,
    MockGpuAdapter,
    MockMemoryAdapter,
    assert_no_probe_modules,
    collect_capabilities,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "hardware-detection.json"
DETECTION_DOC = ROOT / "docs" / "planning" / "e03" / "hardware-detection.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _adapters(fixture: dict, names: list[str]):
    baseline = fixture["baseline_device"]
    builders = {
        "mock-cpu": lambda: MockCpuAdapter(baseline["cpu"]),
        "mock-gpu": lambda: MockGpuAdapter(baseline["gpu"]),
        "mock-memory": lambda: MockMemoryAdapter(baseline["memory"]),
    }
    return [builders[name]() for name in names]


def _run_case(fixture: dict, case: dict) -> CapabilityReport:
    adapters = _adapters(fixture, case["adapters"])
    return collect_capabilities(
        report_id=case["case_id"],
        device_uuid=fixture["baseline_device"]["device_uuid"],
        adapters=adapters,
        permissions=frozenset(case["permissions"]),
    )


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_baseline() -> None:
    fixture = _fixture()
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    baseline = fixture["baseline_device"]
    assert baseline["gpu"]["gpu.vram_bytes"] is None
    assert baseline["gpu"]["gpu.driver_version"] is None


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        report = _run_case(fixture, case)
        if "claim_count" in expected:
            assert len(report.claims) == expected["claim_count"], case["case_id"]
        if "adapters_seen" in expected:
            assert {claim.adapter for claim in report.claims} == set(expected["adapters_seen"]), case["case_id"]
        if expected.get("every_claim_has_evidence"):
            for claim in report.claims:
                assert claim.adapter and claim.read_surface, case["case_id"]
        for field, want in expected.items():
            if field in ("claim_count", "adapters_seen", "every_claim_has_evidence", "probe_modules_absent"):
                continue
            claim = report.claim_for(field)
            assert claim is not None, (case["case_id"], field)
            if "support" in want:
                assert claim.support == want["support"], (case["case_id"], field)
            if "value" in want:
                assert claim.value == want["value"], (case["case_id"], field)
            if "verification_state" in want:
                assert claim.verification_state == want["verification_state"], (case["case_id"], field)
            if want.get("never_zero"):
                assert claim.value != 0, (case["case_id"], field)
        if expected.get("probe_modules_absent"):
            assert_no_probe_modules(frozenset(sys.modules))


def test_unknown_vram_is_never_zero() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "HCD-003-UNKNOWN-VRAM-NEVER-ZERO")
    report = _run_case(fixture, case)
    vram = report.claim_for("gpu.vram_bytes")
    assert vram is not None
    assert vram.value is None
    assert vram.support == "unknown"
    rendered = json.dumps(report.to_dict())
    assert '"field": "gpu.vram_bytes"' in rendered
    assert '"value": null' in rendered


def test_restricted_permissions_fail_soft_with_unknowns() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "HCD-005-RESTRICTED-PERMISSION-FAILS-SOFT")
    report = _run_case(fixture, case)
    # cpu.read granted -> cpu claims supported; gpu/memory restricted -> unknown.
    cpu = report.claim_for("cpu.logical_processors")
    assert cpu is not None and cpu.support == "supported" and cpu.value == 8
    for field in ("gpu.model", "gpu.vram_bytes", "memory.total_bytes"):
        claim = report.claim_for(field)
        assert claim is not None and claim.support == "unknown", field
        assert claim.value is None, field


def test_probe_modules_never_imported() -> None:
    import uad_hardware_capability_detection.hardware_capability_detection as module

    for name in PROBE_MODULES:
        assert name not in vars(module), name
    assert_no_probe_modules(frozenset(sys.modules))


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return DETECTION_DOC.read_text(encoding="utf-8")


def test_doc_output_table_covers_typed_shape() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN output -->", 1)[1].split("<!-- END output -->", 1)[0]
    for phrase in ("claim.field", "claim.value", "claim.support", "claim.verification_state",
                   "claim.evidence.adapter", "claim.evidence.read_surface"):
        assert phrase in block, phrase


def test_doc_records_rules() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    for phrase in ("NEVER treated as zero", "gpu.driver_version", "fail soft", "Multi-adapter", "PROBE_MODULES"):
        assert phrase in block, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DETECTION_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
