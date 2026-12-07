"""Contract tests for versioning and compatibility decision (UAD-E20-WP08-T01, #1475).

Covers UAD-E20-WP08-T01, ST01 (#1499), and ST02 (#1500):
- Independent release, API, collector, fixture, and schema tracks with
  supported versions, public contract changes, retirement windows, and upgrade order.
- Independent comparison of docs/release/versioning.md with
  tests/fixtures/release/e20-wp08/receipt.json, including unknown/rejected cases.
- Feeding additive, breaking, unknown, retired, and unsupported pairings to the
  compatibility matrix and verifying fail-closed refusal without operational approval.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "versioning.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp08" / "receipt.json"
MODULE_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp08_and_verify_versioning_and_compatibility_decision.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp08_and_verify_versioning_and_compatibility_decision",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_evaluator()
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK = DOC_PATH.read_text(encoding="utf-8")


# --- receipt & runbook alignment (ST01 / ST02) ------------------------------


def test_receipt_verifies_cleanly_against_repo_inputs() -> None:
    result = ev.verify_release_receipt(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["valid"] is True, result["violations"]
    assert result["operational_approval_granted"] is False
    assert RECEIPT["overall_decision"] == "synthetic_compatibility_verified_no_operational_approval"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True


def test_runbook_and_receipt_agree_on_decision_digests_tracks_and_controls() -> None:
    assert RECEIPT["decision_id"] in RUNBOOK
    assert RECEIPT["owner"] in RUNBOOK
    assert RECEIPT["overall_decision"] in RUNBOOK

    # All four disposition states are explicitly distinguished in the runbook.
    for disposition in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert disposition in RUNBOOK

    # Every pinned input digest in receipt.json matches the runbook table.
    for rel_path, digest in RECEIPT["input_digests"].items():
        assert rel_path in RUNBOOK
        assert digest in RUNBOOK

    # Every independent track and its current version appear in the runbook.
    for track in ev.TRACKS:
        spec = RECEIPT["version_tracks"][track]
        assert f"`{track}`" in RUNBOOK
        assert spec["current_version"] in RUNBOOK

    # Every control (positive, negative/unknown/rejected, not_supported, not_run)
    # in receipt.json matches the runbook's recorded outcomes.
    for ctrl in RECEIPT["controls"]:
        assert ctrl["id"] in RUNBOOK
        assert ctrl["actual_disposition"] in RUNBOOK


def test_operational_approval_never_granted_from_synthetic_receipt() -> None:
    result = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["approved"] is False
    assert "synthetic_evidence_only" in result["reasons"]
    assert "non_covered_cases_present" in result["reasons"]
    assert any(r.startswith("incomplete_for_ops:") for r in result["reasons"])


# --- positive & additive matrix cases --------------------------------------


def test_matrix_accepts_exact_baseline_and_additive_evolutions() -> None:
    batch = [
        {
            "release": "0.1.0-alpha.0+synthetic",
            "api": "1.1.0",
            "collector": "1.3.0",
            "fixture": "1.0.0",
            "schema": "1.2.0",
            "collections": ["user_data", "hardware_catalog", "software_catalog"],
        },
        {
            "release": "0.1.0-alpha.0+synthetic",
            "api": "1.0.0",
            "api_target": "1.1.0",
            "api_change": "additive_field",
            "collector": "1.3.0",
            "fixture": "1.1.0",
            "schema": "1.1.0",
            "schema_target": "1.2.0",
            "collections": ["user_data"],
        },
        {
            "api": "1.0.0",
            "collector": "1.5.0",
            "fixture": "1.0.0",
            "fixture_target": "1.1.0",
            "schema": "1.0.0",
        },
    ]
    outcomes = ev.evaluate_matrix_batch(RECEIPT, batch)
    assert outcomes[0]["compatible"] is True
    assert outcomes[0]["classification"] == "exact_match"
    assert outcomes[0]["disposition"] == "observed_pass"

    assert outcomes[1]["compatible"] is True
    assert outcomes[1]["classification"] == "compatible_additive"
    assert outcomes[1]["disposition"] == "observed_pass"

    assert outcomes[2]["compatible"] is True
    assert outcomes[2]["classification"] == "compatible_additive"
    assert outcomes[2]["disposition"] == "observed_pass"


def test_tracks_are_evaluated_independently() -> None:
    # Collector 1.5.0 works with schema 1.0.0 and 1.1.0 without requiring
    # collector to match schema's exact minor version.
    res = ev.evaluate_compatibility(
        RECEIPT,
        {"collector": "1.5.0", "schema": "1.1.0"},
    )
    assert res["compatible"] is True
    assert res["classification"] == "exact_match"
    assert res["operational_approval_granted"] is False


# --- negative & refusal cases (breaking, unknown, retired, unsupported) ----


@pytest.mark.parametrize(
    ("record", "expected_classification", "expected_reason"),
    [
        (
            {
                "release": "0.1.0-alpha.0+synthetic",
                "api": "1.0.0",
                "api_target": "1.1.0",
                "api_change": "enum_extension",
                "api_enum_field": "status",
                "api_enum_value": "deleted",
                "collector": "1.3.0",
                "fixture": "1.0.0",
                "schema": "1.2.0",
            },
            "refuse_breaking",
            "breaking_enum_extension",
        ),
        (
            {
                "release": "0.1.0-alpha.0+synthetic",
                "api": "1.1.0",
                "collector": "1.3.0",
                "fixture": "1.1.0",
                "schema": "1.0.0",
                "schema_target": "2.0.0",
            },
            "refuse_breaking",
            "incompatible_major_version",
        ),
        (
            {"api": "0.9.0", "schema": "1.0.0"},
            "refuse_retired",
            "retired_version:api@0.9.0",
        ),
        (
            {"release": "0.0.9-alpha.0+synthetic", "api": "1.0.0"},
            "refuse_retired",
            "retired_version:release@0.0.9-alpha.0+synthetic",
        ),
        (
            {"fixture": "0.9.0", "schema": "1.0.0"},
            "refuse_retired",
            "retired_version:fixture@0.9.0",
        ),
        (
            {"collector": "1.5.0", "schema": "2.0.0"},
            "refuse_unsupported_pairing",
            "unsupported_pairing:collector_to_schema",
        ),
        (
            {"api": "1.0.0", "schema": "2.0.0"},
            "refuse_unsupported_pairing",
            "unsupported_pairing:api_to_schema",
        ),
        (
            {"fixture": "1.0.0", "schema": "2.0.0"},
            "refuse_unsupported_pairing",
            "unsupported_pairing:fixture_to_schema",
        ),
    ],
)
def test_matrix_refuses_breaking_retired_and_unsupported_pairings(
    record: dict, expected_classification: str, expected_reason: str
) -> None:
    res = ev.evaluate_compatibility(RECEIPT, record)
    assert res["compatible"] is False
    assert res["disposition"] == "expected_fail_blocked"
    assert res["classification"] == expected_classification
    assert expected_reason in res["reasons"]
    assert res["operational_approval_granted"] is False


@pytest.mark.parametrize("track", ev.TRACKS)
@pytest.mark.parametrize("bad_version", ["unknown", "?", "", "9.9.9", "1.2", "01.0.0", "v1.0.0", None])
def test_matrix_refuses_unknown_and_malformed_versions_across_every_track(
    track: str, bad_version: object
) -> None:
    res = ev.evaluate_compatibility(RECEIPT, {track: bad_version})
    assert res["compatible"] is False
    assert res["classification"] == "refuse_unknown"
    assert res["disposition"] == "expected_fail_blocked"
    assert res["track_outcomes"][track] == "refuse_unknown"


def test_architectural_collection_separation_enforced() -> None:
    bad_collection = ev.evaluate_compatibility(
        RECEIPT,
        {"schema": "1.2.0", "collections": ["mixed_global"]},
    )
    assert bad_collection["compatible"] is False
    assert "invalid_collection_scope" in bad_collection["reasons"]

    bad_unit_target = ev.evaluate_compatibility(
        RECEIPT,
        {
            "schema": "1.2.0",
            "collections": ["user_data", "hardware_catalog"],
            "unit_record_target": "hardware_catalog",
        },
    )
    assert bad_unit_target["compatible"] is False
    assert "unit_records_must_remain_in_user_data" in bad_unit_target["reasons"]


# --- retirement window boundary checks --------------------------------------


def test_retirement_window_half_open_boundaries() -> None:
    # api@1.0.0 has introduced_at=2026-01-01T00:00:00+00:00, retired_at=2027-01-01T00:00:00+00:00
    before = ev.evaluate_compatibility(RECEIPT, {"api": "1.0.0"}, at="2025-12-31T23:59:59+00:00")
    assert before["compatible"] is False
    assert "before_introduced_window:api@1.0.0" in before["reasons"]

    at_start = ev.evaluate_compatibility(RECEIPT, {"api": "1.0.0"}, at="2026-01-01T00:00:00+00:00")
    assert at_start["compatible"] is True

    before_end = ev.evaluate_compatibility(RECEIPT, {"api": "1.0.0"}, at="2026-12-31T23:59:59+00:00")
    assert before_end["compatible"] is True

    at_end = ev.evaluate_compatibility(RECEIPT, {"api": "1.0.0"}, at="2027-01-01T00:00:00+00:00")
    assert at_end["compatible"] is False
    assert at_end["classification"] == "refuse_retired"
    assert "retired_version:api@1.0.0" in at_end["reasons"]


# --- receipt fail-closed tamper/negative-control checks --------------------


def test_failed_negative_control_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    for ctrl in broken["controls"]:
        if ctrl["id"] == "neg-unknown-version-token":
            ctrl["actual_disposition"] = "observed_pass"
    res = ev.verify_release_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert "disposition_mismatch:neg-unknown-version-token" in res["violations"]
    assert "negative_control_not_blocked:neg-unknown-version-token" in res["violations"]


def test_tampered_input_digest_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    res = ev.verify_release_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert "digest_mismatch:schemas/observations/v1.json" in res["violations"]


def test_missing_track_upgrade_order_or_undocumented_not_supported_blocks_receipt() -> None:
    missing_track = copy.deepcopy(RECEIPT)
    missing_track["version_tracks"].pop("fixture")
    assert "missing_track:fixture" in ev.verify_release_receipt(missing_track, root=ROOT)["violations"]

    bad_order = copy.deepcopy(RECEIPT)
    bad_order["upgrade_order"] = list(reversed(bad_order["upgrade_order"]))
    assert "invalid_upgrade_order" in ev.verify_release_receipt(bad_order, root=ROOT)["violations"]

    undocumented = copy.deepcopy(RECEIPT)
    undocumented["controls"].append(
        {
            "id": "undocumented-extra-check",
            "kind": "out_of_scope",
            "expected_disposition": "not_supported",
            "actual_disposition": "not_supported",
        }
    )
    assert (
        "undocumented_non_covered_control:undocumented-extra-check"
        in ev.verify_release_receipt(undocumented, root=ROOT)["violations"]
    )

    ops_flag = copy.deepcopy(RECEIPT)
    ops_flag["operational_approval_granted"] = True
    assert (
        "operational_approval_must_be_false"
        in ev.verify_release_receipt(ops_flag, root=ROOT)["violations"]
    )
