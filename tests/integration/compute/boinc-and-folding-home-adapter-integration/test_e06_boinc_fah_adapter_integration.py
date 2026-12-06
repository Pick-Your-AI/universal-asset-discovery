"""Offline tests for the BOINC + Folding@home adapter integration (#440).

Drives the integrated offline replay with the synthetic fixture:
approved BOINC host info, FAH status, client absent, access denied,
missing v8 contract, unknown fields, and outbound/control traps staying
empty. Standard library only (Python 3.12+); zero secrets; no
__init__.py in this directory (flat import).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from e06_boinc_fah_adapter_integration import (  # noqa: E402
    BOINC_SPEC,
    FAH_SPEC,
    IntegratedReplay,
    check_fixture_metadata,
    preserve_provenance,
)

ROOT = MODULE_DIR.parents[3]  # tests/integration/compute/boinc-and-folding-home-adapter-integration -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "boinc-and-folding-home-adapter-integration.json"
INTEGRATION_DOC = ROOT / "docs" / "planning" / "initial-inventory" / "boinc-and-folding-home-adapter-integration.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _replay(fixture: dict, case: dict) -> dict:
    harness = IntegratedReplay()
    return harness.replay(case["scenario"])


def _by_adapter(result: dict, adapter_id: str) -> dict:
    return next(a for a in result["adapter_results"] if a["adapter_id"] == adapter_id)


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_pins() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    specs = fixture["adapter_specs"]
    assert specs["boinc"]["adapter_version"] == "1.0.0"
    assert specs["foldingathome"]["adapter_version"] == "1.0.0"
    assert specs["boinc"]["endpoint"] != specs["foldingathome"]["endpoint"]  # separate surfaces


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "passkey", "gui_rpc_auth"):
        assert marker not in rendered, marker


def test_allowlists_are_separate_and_trap_sets_disjoint_from_reads() -> None:
    fixture = _fixture()
    boinc = fixture["adapter_specs"]["boinc"]
    fah = fixture["adapter_specs"]["foldingathome"]
    assert set(boinc["allowed_read_ops"]) != set(fah["allowed_read_ops"])
    assert not (set(boinc["allowed_read_ops"]) & set(boinc["control_traps"]))
    assert not (set(fah["allowed_read_ops"]) & set(fah["control_traps"]))
    assert set(BOINC_SPEC.allowed_read_ops) == set(boinc["allowed_read_ops"])
    assert set(FAH_SPEC.allowed_read_ops) == set(fah["allowed_read_ops"])


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        result = _replay(fixture, case)
        boinc = _by_adapter(result, "boinc")
        fah = _by_adapter(result, "foldingathome")
        if "boinc_status" in expected:
            assert boinc["status"] == expected["boinc_status"], case["case_id"]
        if "fah_status" in expected:
            assert fah["status"] == expected["fah_status"], case["case_id"]
        if "reason" in expected:
            assert boinc["reason"] == expected["reason"], case["case_id"]
            assert fah["reason"] == expected["reason"], case["case_id"]
        if "boinc_observations" in expected:
            assert len(boinc["observations"]) == expected["boinc_observations"], case["case_id"]
        if "fah_observations" in expected:
            assert len(fah["observations"]) == expected["fah_observations"], case["case_id"]
        if expected.get("provenance_preserved"):
            for adapter in (boinc, fah):
                for observation in adapter.get("observations", []):
                    assert preserve_provenance(observation), case["case_id"]
        if expected.get("control_log_empty"):
            assert result["control_log"] == [], case["case_id"]
        if expected.get("unknown_fields_recorded"):
            for adapter in (boinc, fah):
                for observation in adapter.get("observations", []):
                    if observation.get("unknown_fields"):
                        assert observation["unknown_fields"] == expected["unknown_fields_recorded"], case["case_id"]
        if "control_log_length" in expected:
            assert len(result["control_log"]) == expected["control_log_length"], case["case_id"]
            assert result["control_log"] == expected["traps_match"], case["case_id"]
            assert not any("allowlisted_read" in entry for entry in result["outbound_log"]), case["case_id"]


def test_two_versioned_adapter_envelopes_per_replay() -> None:
    fixture = _fixture()
    case = fixture["cases"][0]
    result = _replay(fixture, case)
    assert len(result["adapter_results"]) == 2
    for adapter in result["adapter_results"]:
        assert adapter["adapter_id"] in ("boinc", "foldingathome")
        assert adapter["adapter_version"] == "1.0.0"
        assert adapter["schema_version"] == "1.0.0"
        assert adapter["pinned_revision"]


def test_unavailable_results_are_explicit_and_never_fabricated() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        if not case["scenario"].get("client_absent") and not case["scenario"].get("access_denied"):
            continue
        result = _replay(fixture, case)
        for adapter in result["adapter_results"]:
            assert adapter["status"] == "unavailable"
            assert adapter["reason"] in ("client_absent", "access_denied")
            assert "observations" not in adapter  # nothing fabricated
    missing = next(c for c in fixture["cases"] if c["scenario"].get("missing_v8_contract"))
    result = _replay(fixture, missing)
    for adapter in result["adapter_results"]:
        assert adapter["status"] == "unsupported"
        assert "observations" not in adapter


def test_provenance_fields_verbatim() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "E06-001-APPROVED-BOINC-HOST-INFO-REPLAYED")
    result = _replay(fixture, case)
    observation = _by_adapter(result, "boinc")["observations"][0]
    scenario = case["scenario"]
    assert observation["device_uuid"] == scenario["device_uuid"]
    assert observation["source_record_id"] == scenario["source_record_id"]
    assert observation["observed_at"] == scenario["observed_at"]
    assert observation["ingested_at"] == scenario["ingested_at"]


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return INTEGRATION_DOC.read_text(encoding="utf-8")


def test_doc_specs_table_covers_both_adapters() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN specs -->", 1)[1].split("<!-- END specs -->", 1)[0]
    assert "boinc" in block and "foldingathome" in block
    assert "31416" in block and "7396" in block
    assert "2feb97963f86a2e483d399adbf627696b8b05b82" in block
    assert "7c4363ae7981ece320047e26200fc244442a91bf" in block


def test_doc_records_provenance_and_traps() -> None:
    doc = _doc()
    provenance = doc.split("<!-- BEGIN provenance -->", 1)[1].split("<!-- END provenance -->", 1)[0]
    for field in ("device_uuid", "source_id", "source_record_id", "observed_at",
                  "ingested_at", "adapter_version", "schema_version"):
        assert field in provenance, field
    traps = doc.split("<!-- BEGIN traps -->", 1)[1].split("<!-- END traps -->", 1)[0]
    for phrase in ("client_absent", "access_denied", "missing v8", "never executed"):
        assert phrase in traps, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (INTEGRATION_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
