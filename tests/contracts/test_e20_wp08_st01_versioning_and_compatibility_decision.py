"""Offline stdlib-only ST01 contract tests for versioning & compatibility decision (UAD-E20-WP08-T01-ST01, #1499).

Independently compares the runbook decision and evidence format at
``docs/release/versioning.md`` against ``tests/fixtures/release/e20-wp08/receipt.json``
and exercises every synthetic control, disposition boundary (``observed_pass`` vs
``expected_fail_blocked`` vs ``not_run`` vs ``not_supported``), retirement window,
upgrade sequence, and fail-closed negative control against the parent T01 module:
  ``tests/contracts/e20_wp08_and_verify_versioning_and_compatibility_decision.py``

Python 3.12+ stdlib + pytest only. 100% offline, synthetic evidence only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "versioning.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp08" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp08_and_verify_versioning_and_compatibility_decision.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp08_and_verify_versioning_and_compatibility_decision.py"
)

DISPOSITION_STATES = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)


def _load_parent_module() -> Any:
    """Load the parent T01 module, registering sys.modules before exec_module."""
    module_name = "e20_wp08_and_verify_versioning_and_compatibility_decision"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 evaluator from {EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _eval_offline(
    receipt_or_matrix: dict[str, Any],
    record: dict[str, Any],
    *,
    at: str | None = None,
) -> dict[str, Any]:
    """Run ev.evaluate_compatibility with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.evaluate_compatibility(receipt_or_matrix, record, at=at)


def _verify_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    """Run ev.verify_release_receipt with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.verify_release_receipt(receipt, root=root)


def _parse_markdown_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing markdown section: {heading}"
    return match.group(1)


def _parse_markdown_table(section_text: str, header_prefix: str) -> list[list[str]]:
    lines = section_text.splitlines()
    start_idx: int | None = None
    for idx, raw_line in enumerate(lines):
        if raw_line.strip().startswith(header_prefix):
            start_idx = idx
            break
    assert start_idx is not None, f"Missing table starting with {header_prefix!r}"

    rows: list[list[str]] = []
    for raw_line in lines[start_idx + 1 :]:
        stripped = raw_line.strip()
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert rows, f"Table starting with {header_prefix!r} has no data rows"
    return rows


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`")


def compare_runbook_with_receipt(
    runbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independently compare docs/release/versioning.md against receipt.json."""
    mismatches: list[str] = []

    decision_id_match = re.search(
        r"\*\*Decision ID:\*\*\s*`([^`]+)`",
        runbook_text,
    )
    if decision_id_match is None or decision_id_match.group(1) != receipt.get("decision_id"):
        mismatches.append("decision_id_mismatch")

    owner_match = re.search(
        r"\*\*Owner:\*\*\s*`([^`]+)`",
        runbook_text,
    )
    if owner_match is None or owner_match.group(1) != receipt.get("owner"):
        mismatches.append("owner_mismatch")

    overall_match = re.search(
        r"\*\*Overall decision:\*\*\s*`([^`]+)`\s*\(`operational_approval_granted:\s*(true|false)`"
        r",\s*`implicit_deploy_allowed:\s*(true|false)`\)",
        runbook_text,
    )
    if overall_match is None:
        mismatches.append("overall_decision_header_missing")
    else:
        if overall_match.group(1) != receipt.get("overall_decision"):
            mismatches.append("overall_decision_mismatch")
        if (overall_match.group(2) == "true") is not receipt.get("operational_approval_granted"):
            mismatches.append("operational_approval_flag_mismatch")
        if (overall_match.group(3) == "true") is not receipt.get("implicit_deploy_allowed"):
            mismatches.append("implicit_deploy_flag_mismatch")

    # Section 2: independent version tracks, supported versions, retirement windows, changes.
    sec2 = _parse_markdown_section(runbook_text, "## 2. Independent version tracks")
    track_rows = _parse_markdown_table(
        sec2,
        "| Track | Current version | Version scheme | Supported versions & retirement windows",
    )
    doc_tracks = {_strip_ticks(r[0]): r for r in track_rows}
    receipt_tracks = receipt.get("version_tracks") or {}
    if set(doc_tracks) != set(receipt_tracks):
        mismatches.append("tracks_set_mismatch")
    else:
        for track_name, spec in receipt_tracks.items():
            row = doc_tracks[track_name]
            if _strip_ticks(row[1]) != spec.get("current_version"):
                mismatches.append(f"track_current_version_mismatch:{track_name}")
            versions_cell = row[3]
            changes_cell = row[4]
            for entry in spec.get("supported_versions") or []:
                ver = str(entry.get("version", ""))
                status = str(entry.get("status", ""))
                intro = str(entry.get("introduced_at", ""))
                retired = entry.get("retired_at")
                retired_str = str(retired) if retired is not None else "null"
                if ver not in versions_cell or status not in versions_cell:
                    mismatches.append(f"track_supported_version_missing:{track_name}@{ver}")
                if intro not in versions_cell or retired_str not in versions_cell:
                    mismatches.append(f"track_retirement_window_missing:{track_name}@{ver}")
                if ver not in changes_cell:
                    mismatches.append(f"track_contract_change_missing:{track_name}@{ver}")

    # Section 4: upgrade order sequence.
    sec4 = _parse_markdown_section(runbook_text, "## 4. Upgrade order and rollback policy")
    doc_upgrade_steps: list[tuple[int, str, str]] = []
    for match in re.finditer(
        r"^(\d+)\.\s+`([^`]+)`\s+\(`([^`]+)`\):",
        sec4,
        re.MULTILINE,
    ):
        doc_upgrade_steps.append((int(match.group(1)), match.group(2), match.group(3)))
    receipt_upgrade_steps = [
        (int(item["step"]), str(item["track"]), str(item["phase"]))
        for item in (receipt.get("upgrade_order") or [])
    ]
    if doc_upgrade_steps != receipt_upgrade_steps:
        mismatches.append("upgrade_order_mismatch")

    # Section 5: pinned input digests table vs receipt.input_digests and actual files.
    sec5 = _parse_markdown_section(runbook_text, "## 5. Evidence format and disposition states")
    digest_rows = _parse_markdown_table(sec5, "| Input artifact | SHA-256 digest |")
    doc_digests = {_strip_ticks(p): _strip_ticks(d) for p, d in digest_rows}
    if doc_digests != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_mismatch")
    for rel_path, expected_sha in doc_digests.items():
        target = root / rel_path
        if not target.is_file() or ev.sha256_of(target) != expected_sha:
            mismatches.append(f"input_digest_file_mismatch:{rel_path}")

    # Section 5: recorded synthetic control outcomes table vs receipt.controls.
    ctrl_rows = _parse_markdown_table(
        sec5,
        "| Control ID | Kind | Expected disposition | Observed disposition | Classification / Reason |",
    )
    doc_controls = {
        _strip_ticks(cid): (_strip_ticks(kind), _strip_ticks(exp), _strip_ticks(obs), reason)
        for cid, kind, exp, obs, reason in ctrl_rows
    }
    receipt_controls = {str(c["id"]): c for c in (receipt.get("controls") or [])}
    if set(doc_controls) != set(receipt_controls):
        mismatches.append("controls_id_set_mismatch")
    else:
        for cid, ctrl in receipt_controls.items():
            d_kind, d_exp, d_obs, d_reason = doc_controls[cid]
            if (
                d_kind != ctrl.get("kind")
                or d_exp != ctrl.get("expected_disposition")
                or d_obs != ctrl.get("actual_disposition")
            ):
                mismatches.append(f"control_disposition_mismatch:{cid}")
            if "actual_classification" in ctrl and ctrl["actual_classification"] not in d_reason:
                mismatches.append(f"control_classification_missing:{cid}")
            if "failure_reason" in ctrl and ctrl["failure_reason"] not in d_reason:
                mismatches.append(f"control_failure_reason_missing:{cid}")

    # Section 6: non-covered cases list covers every not_run / not_supported control.
    sec6 = _parse_markdown_section(runbook_text, "## 6. Non-covered cases")
    for ctrl in receipt.get("controls") or []:
        if ctrl.get("actual_disposition") in ("not_run", "not_supported"):
            cid = str(ctrl["id"])
            if cid not in sec6:
                mismatches.append(f"non_covered_section_missing:{cid}")

    # All relative markdown links in the runbook must resolve inside root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root.resolve())):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# ---------------------------------------------------------------------------
# 1. Deliverables, ST01 metadata, and disposition format distinction
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_disposition_rules() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP08-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP08"
    assert "UAD-E20-WP08-T01-ST01" in RECEIPT["subtasks"]
    assert "#1499" in RUNBOOK
    assert "`ST01`" in RUNBOOK
    assert "tests/fixtures/release/e20-wp08/receipt.json" in RUNBOOK

    assert RECEIPT["environment"] == "local-lab-synthetic (1A)"
    assert RECEIPT["evidence_kind"] == "synthetic_disposable_only"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True

    # Section 5 must explicitly distinguish all 4 disposition states and forbid
    # inferring observed_pass from not_run or not_supported.
    sec5 = _parse_markdown_section(RUNBOOK, "## 5. Evidence format and disposition states")
    disp_rows = _parse_markdown_table(sec5, "| Disposition | Meaning | Gate effect |")
    documented_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    assert documented_dispositions == set(DISPOSITION_STATES)
    assert "`observed_pass` is never inferred from `not_run` or `not_supported`" in sec5
    for row in disp_rows:
        disp = _strip_ticks(row[0])
        if disp in ("not_run", "not_supported"):
            assert "non_covered_cases" in row[2]
            assert "blocks operational approval" in row[2]


# ---------------------------------------------------------------------------
# 2. Independent runbook vs receipt comparison (including drift detection)
# ---------------------------------------------------------------------------


def test_runbook_and_receipt_independently_match_without_drift() -> None:
    assert compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT) == []


def test_independent_comparator_detects_runbook_receipt_drift() -> None:
    bad_decision = copy.deepcopy(RECEIPT)
    bad_decision["overall_decision"] = "operational_approval_granted"
    assert "overall_decision_mismatch" in compare_runbook_with_receipt(
        RUNBOOK, bad_decision, root=ROOT
    )

    bad_digest = copy.deepcopy(RECEIPT)
    bad_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "01" * 32
    assert "input_digests_mismatch" in compare_runbook_with_receipt(
        RUNBOOK, bad_digest, root=ROOT
    )

    bad_control = copy.deepcopy(RECEIPT)
    bad_control["controls"][4]["actual_disposition"] = "observed_pass"
    assert (
        "control_disposition_mismatch:neg-unknown-version-token"
        in compare_runbook_with_receipt(RUNBOOK, bad_control, root=ROOT)
    )

    bad_track = copy.deepcopy(RECEIPT)
    bad_track["version_tracks"]["api"]["current_version"] = "9.9.9"
    assert "track_current_version_mismatch:api" in compare_runbook_with_receipt(
        RUNBOOK, bad_track, root=ROOT
    )

    bad_order = copy.deepcopy(RECEIPT)
    bad_order["upgrade_order"] = list(reversed(bad_order["upgrade_order"]))
    assert "upgrade_order_mismatch" in compare_runbook_with_receipt(
        RUNBOOK, bad_order, root=ROOT
    )


# ---------------------------------------------------------------------------
# 3. Every fixture control and non-covered case exercised via T01 evaluator
# ---------------------------------------------------------------------------


def test_parent_verify_release_receipt_and_operational_approval_gate() -> None:
    verified = _verify_offline(copy.deepcopy(RECEIPT), root=ROOT)
    assert verified["valid"] is True, verified["violations"]
    assert verified["violations"] == []
    assert verified["operational_approval_granted"] is False

    ops = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)
    assert ops["approved"] is False
    assert "synthetic_evidence_only" in ops["reasons"]
    assert "non_covered_cases_present" in ops["reasons"]
    assert "incomplete_for_ops:live-fleet-collector-rollout" in ops["reasons"]
    assert "incomplete_for_ops:live-pg-migration-dry-run" in ops["reasons"]


@pytest.mark.parametrize(
    "control",
    RECEIPT["controls"],
    ids=[ctrl["id"] for ctrl in RECEIPT["controls"]],
)
def test_every_receipt_control_re_executes_with_expected_disposition(
    control: dict[str, Any],
) -> None:
    cid = control["id"]
    kind = control["kind"]
    expected_disp = control["expected_disposition"]
    actual_disp = control["actual_disposition"]
    assert expected_disp in DISPOSITION_STATES
    assert actual_disp == expected_disp

    if "input" in control:
        result = _eval_offline(RECEIPT, control["input"])
        assert result["disposition"] == actual_disp, cid
        assert result["classification"] == control["expected_classification"], cid
        assert result["operational_approval_granted"] is False
        if kind == "positive":
            assert result["compatible"] is True
            assert actual_disp == "observed_pass"
        else:
            assert kind == "negative_control"
            assert result["compatible"] is False
            assert actual_disp == "expected_fail_blocked"
            expected_reason = control["failure_reason"]
            assert any(
                r == expected_reason or r.startswith(f"{expected_reason}:")
                for r in result["reasons"]
            ), (cid, result["reasons"])
    else:
        assert kind in ("out_of_scope", "deferred"), cid
        assert actual_disp in ("not_supported", "not_run"), cid
        assert any(cid in entry for entry in RECEIPT["non_covered_cases"]), cid
        assert cid in RUNBOOK, cid


def test_not_run_and_not_supported_never_coerce_to_observed_pass() -> None:
    for non_pass_disp in ("not_run", "not_supported"):
        mutated = copy.deepcopy(RECEIPT)
        mutated["controls"][0]["actual_disposition"] = non_pass_disp
        res = _verify_offline(mutated, root=ROOT)
        assert res["valid"] is False
        assert "disposition_mismatch:pos-exact-baseline-match" in res["violations"]
        assert "positive_control_not_passed:pos-exact-baseline-match" in res["violations"]

        undoc = copy.deepcopy(RECEIPT)
        undoc["controls"].append(
            {
                "id": f"undocumented-{non_pass_disp}-case",
                "kind": "deferred" if non_pass_disp == "not_run" else "out_of_scope",
                "expected_disposition": non_pass_disp,
                "actual_disposition": non_pass_disp,
            }
        )
        undoc_res = _verify_offline(undoc, root=ROOT)
        assert undoc_res["valid"] is False
        assert f"undocumented_non_covered_control:undocumented-{non_pass_disp}-case" in (
            undoc_res["violations"]
        )


# ---------------------------------------------------------------------------
# 4. Compatibility matrix coverage: positive, additive, breaking, unknown,
#    retired, unsupported pairings, converters, and collection separation
# ---------------------------------------------------------------------------


def test_independent_track_pairings_and_major_converter_behavior() -> None:
    # Supported cross-track combinations succeed independently.
    batch = [
        {"collector": "1.3.0", "schema": "1.0.0"},
        {"collector": "1.3.0", "schema": "1.1.0"},
        {"collector": "1.3.0", "schema": "1.2.0"},
        {"collector": "2.0.0", "schema": "2.0.0"},
        {"api": "1.1.0", "schema": "2.0.0"},
        {"fixture": "1.1.0", "schema": "2.0.0"},
        {"schema": "1.0.0", "schema_target": "1.2.0"},
    ]
    results = ev.evaluate_matrix_batch(RECEIPT, batch)
    assert [r["compatible"] for r in results] == [True] * len(batch)
    assert results[-1]["classification"] == "compatible_additive"
    assert all(r["operational_approval_granted"] is False for r in results)

    # Without a declared converter, schema 1.0.0 -> 2.0.0 refuses fail-closed.
    without_conv = _eval_offline(RECEIPT, {"schema": "1.0.0", "schema_target": "2.0.0"})
    assert without_conv["compatible"] is False
    assert without_conv["classification"] == "refuse_breaking"
    assert "incompatible_major_version" in without_conv["reasons"]

    # When an explicit major converter is declared in a synthetic matrix copy,
    # the major transition is allowed as compatible_additive without ops approval.
    with_conv = copy.deepcopy(RECEIPT)
    with_conv["compatibility_matrix"]["major_converters"]["schema"] = [
        {"from_major": 1, "to_major": 2}
    ]
    converted = _eval_offline(with_conv, {"schema": "1.0.0", "schema_target": "2.0.0"})
    assert converted["compatible"] is True
    assert converted["classification"] == "compatible_additive"
    assert converted["operational_approval_granted"] is False


@pytest.mark.parametrize(
    ("record", "expected_cls", "expected_reason"),
    [
        (
            {"collector": "2.0.0", "schema": "1.2.0"},
            "refuse_unsupported_pairing",
            "unsupported_pairing:collector_to_schema",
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
        (
            {
                "api": "1.0.0",
                "api_target": "1.1.0",
                "api_change": "enum_extension",
                "api_enum_field": "status",
                "api_enum_value": "deleted",
            },
            "refuse_breaking",
            "breaking_enum_extension",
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
    ],
)
def test_fail_closed_refusal_cases(
    record: dict[str, Any], expected_cls: str, expected_reason: str
) -> None:
    res = _eval_offline(RECEIPT, record)
    assert res["compatible"] is False
    assert res["disposition"] == "expected_fail_blocked"
    assert res["classification"] == expected_cls
    assert expected_reason in res["reasons"]
    assert res["operational_approval_granted"] is False


@pytest.mark.parametrize("track", ev.TRACKS)
@pytest.mark.parametrize(
    "bad_token",
    ["unknown", "UNKNOWN", "?", "", "none", "null", "9.9.9", "1.2", "01.0.0", "v1.0.0", 123, None],
)
def test_unknown_and_malformed_tokens_refused_without_guessing(
    track: str, bad_token: Any
) -> None:
    res = _eval_offline(RECEIPT, {track: bad_token})
    assert res["compatible"] is False
    assert res["classification"] == "refuse_unknown"
    assert res["disposition"] == "expected_fail_blocked"
    assert res["track_outcomes"][track] == "refuse_unknown"
    assert res["operational_approval_granted"] is False


def test_retirement_window_boundaries_for_schema_and_collector() -> None:
    # schema@1.0.0 retired_at = 2026-09-01T00:00:00+00:00
    still_valid = _eval_offline(RECEIPT, {"schema": "1.0.0"}, at="2026-08-31T23:59:59+00:00")
    assert still_valid["compatible"] is True

    expired = _eval_offline(RECEIPT, {"schema": "1.0.0"}, at="2026-09-01T00:00:00+00:00")
    assert expired["compatible"] is False
    assert expired["classification"] == "refuse_retired"
    assert "retired_version:schema@1.0.0" in expired["reasons"]

    # collector@1.5.0 retired_at = 2026-10-01T00:00:00+00:00
    coll_expired = _eval_offline(
        RECEIPT, {"collector": "1.5.0"}, at="2026-10-01T00:00:00+00:00"
    )
    assert coll_expired["compatible"] is False
    assert coll_expired["classification"] == "refuse_retired"
    assert "retired_version:collector@1.5.0" in coll_expired["reasons"]


def test_three_collections_separation_and_passive_discovery_guards() -> None:
    valid = _eval_offline(
        RECEIPT,
        {
            "schema": "1.2.0",
            "collections": ["user_data", "hardware_catalog", "software_catalog"],
            "unit_record_target": "user_data",
        },
    )
    assert valid["compatible"] is True

    empty_cols = _eval_offline(RECEIPT, {"schema": "1.2.0", "collections": []})
    assert empty_cols["compatible"] is False
    assert "invalid_collection_scope" in empty_cols["reasons"]

    bad_unit = _eval_offline(
        RECEIPT,
        {
            "schema": "1.2.0",
            "collections": ["user_data", "software_catalog"],
            "unit_record_target": "software_catalog",
        },
    )
    assert bad_unit["compatible"] is False
    assert "unit_records_must_remain_in_user_data" in bad_unit["reasons"]


# ---------------------------------------------------------------------------
# 5. Receipt fail-closed validation negative controls
# ---------------------------------------------------------------------------


def test_verify_release_receipt_rejects_boundary_and_structural_violations() -> None:
    assert _verify_offline("not-a-dict", root=ROOT) == {
        "valid": False,
        "violations": ["invalid_receipt"],
    }

    checks: list[tuple[str, Any]] = [
        ("operational_approval_must_be_false", lambda r: r.__setitem__("operational_approval_granted", True)),
        ("implicit_deploy_must_be_false", lambda r: r.__setitem__("implicit_deploy_allowed", True)),
        ("passive_discovery_only_required", lambda r: r.__setitem__("passive_discovery_only", False)),
        ("compute_opt_in_required", lambda r: r.__setitem__("compute_opt_in_required", False)),
        ("missing_owner", lambda r: r.__setitem__("owner", "")),
        ("invalid_source_commit_sha", lambda r: r["source"].__setitem__("commit_sha", "not-a-sha")),
        ("missing_input_digests", lambda r: r.__setitem__("input_digests", {})),
        (
            "invalid_digest_format:schemas/observations/v1.json",
            lambda r: r["input_digests"].__setitem__("schemas/observations/v1.json", "md5:1234"),
        ),
        (
            "missing_input_file:docs/release/does-not-exist.md",
            lambda r: r["input_digests"].__setitem__(
                "docs/release/does-not-exist.md", "sha256:" + "ab" * 32
            ),
        ),
        (
            "invalid_collections_boundary",
            lambda r: r["collections_boundary"].__setitem__("separated_schemas", ["user_data"]),
        ),
        (
            "unit_records_not_confined_to_user_data",
            lambda r: r["collections_boundary"].__setitem__(
                "unit_records_confined_to", "hardware_catalog"
            ),
        ),
        ("missing_non_covered_cases", lambda r: r.__setitem__("non_covered_cases", [])),
        ("missing_controls", lambda r: r.__setitem__("controls", [])),
    ]
    for expected_violation, mutator in checks:
        mutated = copy.deepcopy(RECEIPT)
        mutator(mutated)
        res = _verify_offline(mutated, root=ROOT)
        assert res["valid"] is False, expected_violation
        assert expected_violation in res["violations"], (expected_violation, res["violations"])


def test_verify_release_receipt_rejects_control_classification_or_reason_drift() -> None:
    bad_cls = copy.deepcopy(RECEIPT)
    bad_cls["controls"][0]["expected_classification"] = "compatible_additive"
    res_cls = _verify_offline(bad_cls, root=ROOT)
    assert res_cls["valid"] is False
    assert "matrix_classification_mismatch:pos-exact-baseline-match" in res_cls["violations"]

    bad_reason = copy.deepcopy(RECEIPT)
    bad_reason["controls"][2]["failure_reason"] = "wrong_reason_token"
    res_reason = _verify_offline(bad_reason, root=ROOT)
    assert res_reason["valid"] is False
    assert "matrix_reason_mismatch:neg-breaking-api-enum-extension" in res_reason["violations"]


def test_receipt_and_runbook_are_synthetic_only_without_credentials() -> None:
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert RECEIPT["artifact_digests"]["checksum"] == "sha256:" + "0" * 64
    assert "synthetic placeholder" in RECEIPT["artifact_digests"]["checksum_note"]
    assert "synthetic" in RECEIPT["decision_id"]
    assert "synthetic" in RECEIPT["version_tracks"]["release"]["current_version"]
