"""Verification tests for the Folding@home license and dependency audit (#382)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from fah_license_audit import evaluate_fah_audit  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-license-audit.json"

PINNED_BASTET = "7c4363ae7981ece320047e26200fc244442a91bf"
PINNED_CBANG = "8c9468c1ed451bfc6d55499879646ac34090a711"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["audit_target"] == "foldingathome"
    assert fixture["issue_ref"] == "UAD-E05-WP02-T01"
    assert fixture["pinned_revisions"]["bastet"] == PINNED_BASTET
    assert fixture["pinned_revisions"]["cbang"] == PINNED_CBANG


def test_pinned_manifest_separates_api_reference_from_redistribution() -> None:
    fixture = _load_fixture()
    manifest = fixture["manifest"]

    component_ids = {c["component_id"] for c in manifest["components"]}
    assert {
        "uad-fah-passive-adapter",
        "fah-client-bastet",
        "fah-web-client",
        "cbang",
        "cbang-transitive-packages",
    } <= component_ids

    for comp in manifest["components"]:
        assert comp["spdx_expression"], comp["component_id"]
        assert comp["notice_obligations"], comp["component_id"]
        assert comp["owner"], comp["component_id"]
        assert comp["owner_gate_status"] in {"approved", "unresolved"}, comp["component_id"]

    result = evaluate_fah_audit(manifest)
    assert result.status == "allowed"
    assert result.decision == "allow_api_reference_only"
    assert result.blocking_reasons == ()


def test_archive_header_and_file_level_mismatch_blocks_reuse() -> None:
    case = _negative_case("archive_header_file_mismatch")
    result = evaluate_fah_audit(case["manifest"])
    assert result.status == "blocked"
    assert result.decision == "block_reuse_until_reviewed"
    assert any("archive_header_file_mismatch_blocks_reuse" in r for r in result.blocking_reasons)


def test_unresolved_owner_gate_blocks_binary_or_code_reuse() -> None:
    case = _negative_case("unresolved_owner_gate_binary")
    result = evaluate_fah_audit(case["manifest"])
    assert result.status == "blocked"
    assert result.decision == "block_reuse_until_reviewed"
    assert any("unresolved_owner_gate" in r for r in result.blocking_reasons)


def test_bastet_gplv3_and_gpl2_only_cannot_be_combined() -> None:
    case = _negative_case("gplv3_gpl2only_conflict")
    result = evaluate_fah_audit(case["manifest"])
    assert result.status == "blocked"
    assert result.decision == "block_reuse_until_reviewed"
    assert any("incompatible_license_combination:GPLv3_family_with_GPL-2.0-only" in r for r in result.blocking_reasons)


def test_empty_component_inventory_blocks() -> None:
    result = evaluate_fah_audit({"delivery_mode": "reuse", "components": []})
    assert result.status == "blocked"
    assert any("empty_component_inventory" in r for r in result.blocking_reasons)


def _negative_case(case_id: str) -> dict:
    fixture = _load_fixture()
    return next(case for case in fixture["negative_cases"] if case["case_id"] == case_id)
