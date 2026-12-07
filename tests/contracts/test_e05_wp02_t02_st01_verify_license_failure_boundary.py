"""Offline ST01 negative & boundary contract tests for UAD-E05-WP02-T02-ST01 (#405).

Replays every negative and boundary case in the parent T02 fixture
(``tests/fixtures/planning/e05/license.json``) against the Folding@home
(Bastet & CBang) license and dependency audit module
(``collectors/foldingathome/license-and-dependency-audit/fah_license_audit.py``)
and verifies consistency with the parent T02 contract test
(``tests/contracts/test_e05_wp02_t02_e05_wp02_t02_license.py``):

- Records ``input_preconditions``, ``expected_outcome``, ``failure_state``,
  and ``observed_outcome`` separately for every negative/boundary case.
- Verifies ``synthetic_only=True``, ``live_pass=False``, ``not_a_live_pass=True``,
  ``live_operations=False``, and ``compute_opt_in_granted=False``.
- Verifies ``unsupported_platforms_or_permissions`` and three-collections
  architectural constraints (``user_data``, ``hardware_catalog``, ``software_catalog``).
- Enforces archive header vs. file-level mismatch blocking even in
  ``api_reference_only`` mode and even when owner gates are approved.
- Enforces unresolved/missing owner gates, unknown SPDX/archive markers,
  missing notice obligations, empty component inventory fail-closed behavior,
  GPLv3-family vs. ``GPL-2.0-only`` incompatibility, out-of-process boundary
  isolation, and non-short-circuiting compound violations.

Standard library only (Python >= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "license.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-license-audit.json"
PARENT_MODULE_PATH = (
    ROOT / "collectors" / "foldingathome" / "license-and-dependency-audit" / "fah_license_audit.py"
)
PARENT_T02_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e05_wp02_t02_e05_wp02_t02_license.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "license.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

MODULE_KEY_AUDIT = "uad_e05_wp02_t02_st01_fah_license_audit"
MODULE_KEY_PARENT_T02 = "uad_e05_wp02_t02_st01_parent_t02_contract"

PINNED_BASTET = "7c4363ae7981ece320047e26200fc244442a91bf"
PINNED_CBANG = "8c9468c1ed451bfc6d55499879646ac34090a711"

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE",
    "FAH-LIC-T02-004-MISMATCH-UNDER-API-REFERENCE-STILL-BLOCKS",
    "FAH-LIC-T02-005-UNRESOLVED-AND-MISSING-OWNER-GATE-BLOCKS",
    "FAH-LIC-T02-006-UNKNOWN-SPDX-MARKERS-BLOCK-COMPONENT-REUSE",
    "FAH-LIC-T02-007-MISSING-NOTICE-OBLIGATIONS-BLOCKS-REUSE",
    "FAH-LIC-T02-008-GPLV3-AND-GPL2-ONLY-INCOMPATIBLE-BLOCKS-REUSE",
    "FAH-LIC-T02-009-API-REF-GPL3-AND-REUSED-GPL2-ISOLATED-ALLOWED",
    "FAH-LIC-T02-010-EMPTY-COMPONENT-INVENTORY-BLOCKS",
    "FAH-LIC-T02-011-COMBINED-MISMATCH-GATE-AND-MIX-BLOCKS",
)

EXPECTED_BLOCKED_CASE_IDS = (
    "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE",
    "FAH-LIC-T02-004-MISMATCH-UNDER-API-REFERENCE-STILL-BLOCKS",
    "FAH-LIC-T02-005-UNRESOLVED-AND-MISSING-OWNER-GATE-BLOCKS",
    "FAH-LIC-T02-006-UNKNOWN-SPDX-MARKERS-BLOCK-COMPONENT-REUSE",
    "FAH-LIC-T02-007-MISSING-NOTICE-OBLIGATIONS-BLOCKS-REUSE",
    "FAH-LIC-T02-008-GPLV3-AND-GPL2-ONLY-INCOMPATIBLE-BLOCKS-REUSE",
    "FAH-LIC-T02-010-EMPTY-COMPONENT-INVENTORY-BLOCKS",
    "FAH-LIC-T02-011-COMBINED-MISMATCH-GATE-AND-MIX-BLOCKS",
)

EXPECTED_BOUNDARY_ALLOWED_CASE_IDS = (
    "FAH-LIC-T02-009-API-REF-GPL3-AND-REUSED-GPL2-ISOLATED-ALLOWED",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)


def _load_module_unique(mod_name: str, path: Path) -> Any:
    """Load a Python module with a unique sys.modules key registered before exec_module."""
    assert mod_name.startswith("uad_e05_wp02_t02_st01_"), mod_name
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


audit_mod = _load_module_unique(MODULE_KEY_AUDIT, PARENT_MODULE_PATH)
parent_t02_mod = _load_module_unique(MODULE_KEY_PARENT_T02, PARENT_T02_TEST_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _assert_expected_and_observed_separate(case: dict[str, Any], result: Any) -> None:
    """Assert expected_outcome and observed_outcome are distinct and match live replay."""
    cid = case["case_id"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure_state = case["failure_state"]

    assert expected is not observed, cid
    assert set(expected.keys()) == {"status", "decision", "blocking_reasons", "component_count"}, cid
    assert set(observed.keys()) == {
        "offline_verification",
        "live_pass",
        "status",
        "decision",
        "blocking_reasons",
        "component_count",
    }, cid

    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid

    assert result.status == expected["status"] == observed["status"], cid
    assert result.decision == expected["decision"] == observed["decision"], cid
    assert list(result.blocking_reasons) == expected["blocking_reasons"] == observed["blocking_reasons"], cid
    assert result.component_count == expected["component_count"] == observed["component_count"], cid


# ------------------------------------------------------------------ module loading & hygiene


def test_unique_sys_modules_registration_and_parent_alignment() -> None:
    assert MODULE_KEY_AUDIT in sys.modules
    assert MODULE_KEY_PARENT_T02 in sys.modules
    assert sys.modules[MODULE_KEY_AUDIT] is audit_mod
    assert sys.modules[MODULE_KEY_PARENT_T02] is parent_t02_mod

    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_T02_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    fixture = _load_fixture()
    fixture_neg_bound_ids = tuple(
        c["case_id"] for c in fixture["cases"] if c["classification"] in {"negative", "boundary"}
    )
    assert fixture_neg_bound_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS
    assert set(NEGATIVE_AND_BOUNDARY_CASE_IDS) <= set(parent_t02_mod.EXPECTED_CASE_IDS)


def test_synthetic_only_not_a_live_pass_and_unsupported_boundaries() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E05-WP02-T02"
    assert fixture["issue"] == 383
    assert fixture["subtask"] == {"id": "UAD-E05-WP02-T02-ST01", "issue": 405}
    assert fixture["pinned_revisions"]["bastet"] == PINNED_BASTET
    assert fixture["pinned_revisions"]["cbang"] == PINNED_CBANG
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["license_evidence_schema"] == "software_catalog"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_boundary_tokens = {
        "live_fah_client_or_network_fetch": "not_a_live_pass",
        "live_device_or_user_telemetry": "not_a_live_pass",
        "archive_header_and_file_level_mismatch": "block_reuse_until_reviewed",
        "binary_or_code_reuse_without_owner_gate_approval": "block_reuse_until_reviewed",
        "unknown_spdx_or_archive_license_on_reuse": "block_reuse_until_reviewed",
        "missing_notice_obligations_on_reuse": "block_reuse_until_reviewed",
        "gplv3_family_and_gpl2_only_reuse_mix": "block_reuse_until_reviewed",
        "unprivileged_host_file_permissions": "not_a_live_pass",
        "compute_participation_without_separate_opt_in": "requires_separate_opt_in",
    }
    assert set(expected_boundary_tokens) <= set(unsupported)
    for key, token in expected_boundary_tokens.items():
        assert token in unsupported[key], (key, unsupported[key])


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_cases_expected_vs_observed(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)

    assert case["classification"] in {"negative", "boundary"}, case_id
    pre = case["input_preconditions"]
    assert pre["synthetic_only"] is True, case_id
    assert pre["live_operations"] is False, case_id
    assert pre["compute_opt_in_granted"] is False, case_id

    manifest = copy.deepcopy(pre["manifest"])
    first = audit_mod.evaluate_fah_audit(manifest)
    second = audit_mod.evaluate_fah_audit(manifest)
    assert first == second, f"non-deterministic replay for {case_id}"

    _assert_expected_and_observed_separate(case, first)


@pytest.mark.parametrize("case_id", EXPECTED_BLOCKED_CASE_IDS)
def test_blocked_cases_record_blocked_failure_state(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    failure_state = case["failure_state"]

    assert failure_state["blocked"] is True, case_id
    assert failure_state["reuse_blocked"] is True, case_id
    assert failure_state["not_a_live_pass"] is True, case_id

    result = audit_mod.evaluate_fah_audit(copy.deepcopy(case["input_preconditions"]["manifest"]))
    assert result.status == "blocked", case_id
    assert result.decision == "block_reuse_until_reviewed", case_id
    assert len(result.blocking_reasons) >= 1, case_id


@pytest.mark.parametrize("case_id", EXPECTED_BOUNDARY_ALLOWED_CASE_IDS)
def test_allowed_boundary_case_stays_not_a_live_pass(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    failure_state = case["failure_state"]

    assert case["classification"] == "boundary", case_id
    assert failure_state["blocked"] is False, case_id
    assert failure_state["reuse_blocked"] is False, case_id
    assert failure_state["not_a_live_pass"] is True, case_id

    result = audit_mod.evaluate_fah_audit(copy.deepcopy(case["input_preconditions"]["manifest"]))
    assert result.status == "allowed", case_id
    assert result.decision == "allow_api_reference_only", case_id
    assert result.blocking_reasons == (), case_id


# ------------------------------------------------------------------ targeted boundary & failure invariants


def test_archive_header_file_mismatch_blocks_even_under_api_reference_and_approved_gate() -> None:
    fixture = _load_fixture()
    for cid in (
        "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE",
        "FAH-LIC-T02-004-MISMATCH-UNDER-API-REFERENCE-STILL-BLOCKS",
    ):
        case = _case_by_id(fixture, cid)
        assert case["failure_state"]["archive_header_file_mismatch"] is True
        manifest = copy.deepcopy(case["input_preconditions"]["manifest"])
        for comp in manifest["components"]:
            assert comp["owner_gate_status"] == "approved"
        result = audit_mod.evaluate_fah_audit(manifest)
        assert result.status == "blocked"
        assert result.decision == "block_reuse_until_reviewed"
        assert any("archive_header_file_mismatch_blocks_reuse" in r for r in result.blocking_reasons)

    # Order-insensitivity and deduplication of file_level_licenses list
    reordered = copy.deepcopy(
        _case_by_id(fixture, "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE")[
            "input_preconditions"
        ]["manifest"]
    )
    reordered["components"][0]["file_level_licenses"] = ["GPL-3.0-only", "LGPL-2.1-only", "GPL-3.0-only"]
    reordered_result = audit_mod.evaluate_fah_audit(reordered)
    assert reordered_result.blocking_reasons == (
        "synthetic-cbang-archive-subset:archive_header_file_mismatch_blocks_reuse:LGPL-2.1-only!=['GPL-3.0-only', 'LGPL-2.1-only']",
    )


def test_empty_inventory_fails_closed_under_both_reuse_and_api_reference_modes() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-LIC-T02-010-EMPTY-COMPONENT-INVENTORY-BLOCKS")
    reuse_result = audit_mod.evaluate_fah_audit(copy.deepcopy(case["input_preconditions"]["manifest"]))
    _assert_expected_and_observed_separate(case, reuse_result)

    api_ref_empty = audit_mod.evaluate_fah_audit({"delivery_mode": "api_reference_only", "components": []})
    assert api_ref_empty.status == "blocked"
    assert api_ref_empty.decision == "block_reuse_until_reviewed"
    assert api_ref_empty.blocking_reasons == ("empty_component_inventory",)
    assert api_ref_empty.component_count == 0


@pytest.mark.parametrize(
    "marker",
    ["", "UNKNOWN", "NOASSERTION", "NONE", "UNSPECIFIED", "noassertion", "unknown"],
)
def test_unknown_spdx_or_archive_markers_block_reuse_boundaries(marker: str) -> None:
    manifest = {
        "delivery_mode": "api_reference_only",
        "components": [
            {
                "component_id": f"synthetic-boundary-{marker or 'empty'}",
                "pinned_ref": "example-pin-v1",
                "archive_header_license": marker,
                "file_level_licenses": [],
                "spdx_expression": marker,
                "usage_mode": "api_reference_only",
                "binary_or_code_reuse": True,
                "notice_obligations": ["Retain synthetic notice"],
                "owner": "license_compliance_owner",
                "owner_gate_status": "approved",
            }
        ],
    }
    result = audit_mod.evaluate_fah_audit(manifest)
    assert result.status == "blocked"
    assert result.decision == "block_reuse_until_reviewed"
    assert result.blocking_reasons == (
        f"synthetic-boundary-{marker or 'empty'}:unknown_license_blocks_reuse",
    )

    # Flipping binary_or_code_reuse back to False under api_reference_only isolates the unbundled boundary.
    manifest["components"][0]["binary_or_code_reuse"] = False
    isolated = audit_mod.evaluate_fah_audit(manifest)
    assert isolated.status == "allowed"
    assert isolated.decision == "allow_api_reference_only"
    assert isolated.blocking_reasons == ()


@pytest.mark.parametrize("bad_gate", ["unresolved", "", "rejected", "pending_review"])
def test_non_approved_owner_gates_block_reuse(bad_gate: str) -> None:
    manifest = {
        "delivery_mode": "reuse",
        "components": [
            {
                "component_id": "synthetic-gate-boundary",
                "pinned_ref": PINNED_CBANG,
                "archive_header_license": "LGPL-2.1-only",
                "file_level_licenses": ["LGPL-2.1-only"],
                "spdx_expression": "LGPL-2.1-only",
                "usage_mode": "redistribution",
                "binary_or_code_reuse": True,
                "notice_obligations": ["Retain LGPL-2.1 notice"],
                "owner": "license_compliance_owner",
                "owner_gate_status": bad_gate,
            }
        ],
    }
    result = audit_mod.evaluate_fah_audit(manifest)
    assert result.status == "blocked"
    assert result.decision == "block_reuse_until_reviewed"
    expected_label = bad_gate or "missing"
    assert result.blocking_reasons == (
        f"synthetic-gate-boundary:unresolved_owner_gate:{expected_label}",
    )


def test_compound_case_reports_all_four_blocking_reasons_without_short_circuiting() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-LIC-T02-011-COMBINED-MISMATCH-GATE-AND-MIX-BLOCKS")
    result = audit_mod.evaluate_fah_audit(copy.deepcopy(case["input_preconditions"]["manifest"]))
    _assert_expected_and_observed_separate(case, result)
    assert len(result.blocking_reasons) == 4
    assert any("archive_header_file_mismatch_blocks_reuse" in r for r in result.blocking_reasons)
    assert any("unresolved_owner_gate:unresolved" in r for r in result.blocking_reasons)
    assert any("missing_notice_obligations" in r for r in result.blocking_reasons)
    assert "incompatible_license_combination:GPLv3_family_with_GPL-2.0-only" in result.blocking_reasons


def test_gplv3_api_reference_isolation_vs_reuse_conflict() -> None:
    fixture = _load_fixture()
    conflict_case = _case_by_id(fixture, "FAH-LIC-T02-008-GPLV3-AND-GPL2-ONLY-INCOMPATIBLE-BLOCKS-REUSE")
    isolated_case = _case_by_id(fixture, "FAH-LIC-T02-009-API-REF-GPL3-AND-REUSED-GPL2-ISOLATED-ALLOWED")

    conflict_res = audit_mod.evaluate_fah_audit(copy.deepcopy(conflict_case["input_preconditions"]["manifest"]))
    isolated_res = audit_mod.evaluate_fah_audit(copy.deepcopy(isolated_case["input_preconditions"]["manifest"]))

    _assert_expected_and_observed_separate(conflict_case, conflict_res)
    _assert_expected_and_observed_separate(isolated_case, isolated_res)
    assert conflict_res.status == "blocked"
    assert isolated_res.status == "allowed"
    assert isolated_res.decision == "allow_api_reference_only"


def test_t01_legacy_negative_cases_replay_blocked() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert len(t01_fixture["negative_cases"]) >= 3
    for neg in t01_fixture["negative_cases"]:
        res = audit_mod.evaluate_fah_audit(copy.deepcopy(neg["manifest"]))
        assert res.status == "blocked", neg["case_id"]
        assert res.decision == "block_reuse_until_reviewed", neg["case_id"]
        assert any(neg["expected_reason"] in r for r in res.blocking_reasons), neg["case_id"]


def test_mutation_controls_resolve_mismatch_and_missing_notices() -> None:
    fixture = _load_fixture()
    mismatch_case = _case_by_id(fixture, "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE")
    fixed_mismatch = copy.deepcopy(mismatch_case["input_preconditions"]["manifest"])
    fixed_mismatch["components"][0]["file_level_licenses"] = ["LGPL-2.1-only"]
    res_mismatch = audit_mod.evaluate_fah_audit(fixed_mismatch)
    assert res_mismatch.status == "allowed"
    assert res_mismatch.decision == "allow_reuse"
    assert res_mismatch.blocking_reasons == ()

    notice_case = _case_by_id(fixture, "FAH-LIC-T02-007-MISSING-NOTICE-OBLIGATIONS-BLOCKS-REUSE")
    fixed_notice = copy.deepcopy(notice_case["input_preconditions"]["manifest"])
    fixed_notice["components"][0]["notice_obligations"] = ["Retain LGPL-2.1 notice"]
    res_notice = audit_mod.evaluate_fah_audit(fixed_notice)
    assert res_notice.status == "allowed"
    assert res_notice.decision == "allow_reuse"
    assert res_notice.blocking_reasons == ()
