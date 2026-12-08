"""Offline stdlib-only failure and boundary contract replay tests for UAD-E04-WP02-T02-ST01 (#389).

Replays every negative and boundary case in ``tests/fixtures/planning/e04/license.json``
against the real BOINC license and dependency audit contract
(``collectors/boinc/license-and-dependency-audit/boinc_license_audit.py``) and
cross-checks against the parent T02 suite
(``tests/contracts/test_e04_wp02_t02_license.py``), legacy T01 fixture
(``tests/fixtures/planning/e04/boinc-license-audit.json``), and planning/work-item docs.

Verifies:
- Separate recording and replay parity for fixture ``input_preconditions``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with explicit
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``offline_verification=True``, and ``not_a_live_pass=True``.
- Explicit identification of unsupported platforms and permissions (never
  counted as a live pass).
- Unknown notices (``NOASSERTION``, ``NONE``, ``""``, ``None``) hard-block
  redistribution while still emitting full per-component evidence assessment rows.
- Contradictory shipped notices (``GPL-2.0-only`` paired with ``GPL-3.0-*`` or
  ``LGPL-3.0-*``) hard-block redistribution even when all owner gates are
  approved, while still emitting evidence assessment rows.
- Clean-room ``api_access`` boundary, pending owner gates, excluded components,
  unclassified licenses, and unrecognized usage classes fail closed or isolate
  deterministically without suppressing evidence rows.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

from copy import deepcopy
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "license.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-license-audit.json"
AUDIT_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "license-and-dependency-audit" / "boinc_license_audit.py"
)
T01_TEST_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "license-and-dependency-audit" / "test_boinc_license_audit.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e04_wp02_t02_license.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "license.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP02-T02-ST01.md"

AUDIT_SYS_MODULE_KEY = "uad_e04_wp02_t02_st01_boinc_license_audit"
PARENT_T02_SYS_MODULE_KEY = "uad_e04_wp02_t02_st01_parent_t02_license"

POSITIVE_CASE_IDS = (
    "LIC-T02-001-CLEAN-ROOM-API-AND-DOCS-ALLOWED",
    "LIC-T02-002-PERMISSIVE-SHIPPED-AND-APPROVED-GATES-ALLOWED",
)

NEGATIVE_CASE_IDS = (
    "LIC-T02-003-UNKNOWN-NOASSERTION-BLOCKS-REDISTRIBUTION-NOT-EVIDENCE",
    "LIC-T02-004-UNKNOWN-NONE-EMPTY-AND-NULL-NOTICES-BLOCK",
    "LIC-T02-005-CONTRADICTORY-GPL2-GPL3-BLOCKS-REDISTRIBUTION",
    "LIC-T02-006-CONTRADICTORY-GPL2-LGPL3-BLOCKS-REDISTRIBUTION",
    "LIC-T02-007-COPYLEFT-SHIPPED-PENDING-GATES-BLOCKED",
    "LIC-T02-008-NON-CLEAN-ROOM-BOUNDARY-BLOCKED",
)

BOUNDARY_CASE_IDS = (
    "LIC-T02-009-EXCLUDED-COMPONENTS-SKIPPED-BY-MIXING-AND-VERDICT",
    "LIC-T02-010-API-ACCESS-GPL2-AND-SHIPPED-GPL3-NOT-CONTRADICTORY",
    "LIC-T02-011-UNCLASSIFIED-LICENSE-AND-UNKNOWN-USAGE-BLOCKED",
    "LIC-T02-012-COMBINED-UNKNOWN-AND-CONTRADICTORY-BLOCKS-WITH-EVIDENCE",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)
ALL_CASE_IDS = (*POSITIVE_CASE_IDS, *NEGATIVE_AND_BOUNDARY_CASE_IDS)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e04_wp02_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


AUDIT_MOD = _load_module(AUDIT_SYS_MODULE_KEY, AUDIT_MODULE_PATH)
PARENT_T02_MOD = _load_module(PARENT_T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _offline_guard() -> Any:
    """Context helper blocking network sockets and subprocess execution during replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _verdict_to_dict(verdict: Any) -> dict[str, Any]:
    rows: dict[str, dict[str, Any]] = {}
    for row in verdict.rows:
        rows[row.component_id] = {
            "license_spdx": row.license_spdx,
            "usage_class": row.usage_class,
            "rights": row.rights,
            "obligation": row.obligation,
            "component_verdict": row.component_verdict,
            "reason": row.reason,
            "evidence": dict(row.evidence),
        }
    return {
        "redistribution": verdict.redistribution,
        "reasons": list(verdict.reasons),
        "evidence_only_assessment_produced": len(verdict.rows) > 0,
        "row_count": len(verdict.rows),
        "rows": rows,
        "offline_verification": True,
        "live_pass": False,
    }


def _replay_case_via_audit(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one fixture case against AUDIT_MOD and return separate input/expected/observed."""
    pre = case["input_preconditions"]
    audit_input = deepcopy(pre["audit_input"])
    with _offline_guard():
        AUDIT_MOD.check_fixture_metadata(audit_input)
        verdict = AUDIT_MOD.audit(audit_input)

    replayed = _verdict_to_dict(verdict)
    return {
        "case_id": case["case_id"],
        "classification": case["classification"],
        "synthetic_only": bool(pre["synthetic_only"] and audit_input["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": deepcopy(pre),
        "expected": deepcopy(case["expected_outcome"]),
        "failure_state": deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
        "verdict": verdict,
    }


def _build_synthetic_audit_input(
    *,
    components: list[dict[str, Any]],
    gates: list[dict[str, str]] | None = None,
    uad_boundary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "contract_version": "1.0.0",
        "source": "boinc",
        "repository": AUDIT_MOD.BOINC_REPOSITORY,
        "pinned_revision": AUDIT_MOD.PINNED_REVISION,
        "checked_date": "2026-12-06",
        "synthetic_only": True,
        "contains_real_pii_or_serials": False,
        "uad_boundary": uad_boundary
        if uad_boundary is not None
        else {
            "adapter_license": "MIT",
            "integration_mode": "out-of-process read-only GUI RPC over loopback",
            "copied_source": False,
            "linked_libraries": [],
            "bundled_binaries": [],
        },
        "gates": gates
        if gates is not None
        else [
            {"gate_id": gate_id, "status": "approved"}
            for gate_id in AUDIT_MOD.REDISTRIBUTION_GATES
        ],
        "components": components,
    }


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Modules register under unique uad_e04_wp02_t02_st01_* keys with zero __init__.py."""
    keys = (AUDIT_SYS_MODULE_KEY, PARENT_T02_SYS_MODULE_KEY)
    assert len(set(keys)) == 2
    for key in keys:
        assert key.startswith("uad_e04_wp02_t02_st01_")
        assert key in sys.modules

    assert sys.modules[AUDIT_SYS_MODULE_KEY] is AUDIT_MOD
    assert sys.modules[PARENT_T02_SYS_MODULE_KEY] is PARENT_T02_MOD

    assert Path(AUDIT_MOD.__file__).resolve() == AUDIT_MODULE_PATH.resolve()
    assert Path(PARENT_T02_MOD.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "collectors" / "boinc" / "license-and-dependency-audit",
    ):
        assert not (directory / "__init__.py").exists(), directory

    for attr in (
        "PINNED_REVISION",
        "BOINC_REPOSITORY",
        "UNKNOWN_NOTICES",
        "COPYLEFT_LICENSES",
        "PERMISSIVE_LICENSES",
        "SHIPPED_USAGES",
        "CONTRADICTORY_PAIRS",
        "REDISTRIBUTION_GATES",
        "AssessmentRow",
        "AuditVerdict",
        "audit",
        "check_fixture_metadata",
    ):
        assert hasattr(AUDIT_MOD, attr), f"missing boinc_license_audit symbol: {attr}"

    for attr in ("_load_fixture", "_case_by_id", "_assert_case_matches_audit"):
        assert hasattr(PARENT_T02_MOD, attr), f"missing parent T02 symbol: {attr}"


def test_fixture_separates_input_expected_failure_state_and_observed_non_live() -> None:
    """Fixture keeps input, expected, failure_state, and observed separate with live_pass=False."""
    fixture = _load_fixture()
    AUDIT_MOD.check_fixture_metadata(fixture)

    assert fixture["fixture_id"] == "uad.e04.wp02.license.v1"
    assert fixture["work_item"] == "UAD-E04-WP02-T02"
    assert fixture["issue"] == 351
    assert fixture["parent"] == {"id": "UAD-E04-WP02", "issue": 113}
    assert fixture["subtask"] == {"id": "UAD-E04-WP02-T02-ST01", "issue": 389}
    assert fixture["collection"] == "software_catalog"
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
    assert tuple(pre["required_owner_gates"]) == AUDIT_MOD.REDISTRIBUTION_GATES
    assert set(pre["unknown_notice_values"]) == AUDIT_MOD.UNKNOWN_NOTICES
    assert {tuple(pair) for pair in pre["contradictory_license_pairs"]} == AUDIT_MOD.CONTRADICTORY_PAIRS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["license_evidence_schema"] == "software_catalog"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == ALL_CASE_IDS
    assert tuple(c["case_id"] for c in cases if c["classification"] == "negative") == NEGATIVE_CASE_IDS
    assert tuple(c["case_id"] for c in cases if c["classification"] == "boundary") == BOUNDARY_CASE_IDS
    assert (
        tuple(c["case_id"] for c in cases if c["classification"] in {"negative", "boundary"})
        == NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    for case in cases:
        cid = case["case_id"]
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["expected_outcome"] is not case["observed_outcome"], cid
        assert case["input_preconditions"] is not case["expected_outcome"], cid
        assert "live_pass" not in case["expected_outcome"], cid
        assert "offline_verification" not in case["expected_outcome"], cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["evidence_assessment_blocked"] is False, cid


def test_unsupported_platforms_and_permissions_explicitly_not_a_live_pass() -> None:
    """Unsupported live platforms, telemetry, and unprivileged host reads fail closed and are not live passes."""
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_statuses = {
        "live_boinc_daemon_or_network_fetch": "unsupported_offline_synthetic_only_not_a_live_pass",
        "live_device_or_user_telemetry": "unsupported_offline_synthetic_only_not_a_live_pass",
        "redistributing_copyleft_without_owner_gates": "blocked_pending_owner_gate_approval",
        "unknown_or_contradictory_spdx_notices": "redistribution_blocked_evidence_assessment_preserved",
        "unprivileged_host_file_permissions": "fail_closed_no_license_fabrication_not_a_live_pass",
        "compute_participation_without_separate_opt_in": "refused_requires_separate_opt_in",
    }
    assert set(expected_statuses.keys()) == set(unsupported.keys())
    for key, status in expected_statuses.items():
        assert unsupported[key] == status, key
        assert "allowed" not in unsupported[key], key

    for non_live_key in (
        "live_boinc_daemon_or_network_fetch",
        "live_device_or_user_telemetry",
        "unprivileged_host_file_permissions",
    ):
        assert "not_a_live_pass" in unsupported[non_live_key], non_live_key


# ------------------------------------------------------------------ negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_matches_expected_and_observed_separately(
    case_id: str,
) -> None:
    """Every T02/ST01 negative and boundary case replays with separate expected vs observed parity."""
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]

    record = _replay_case_via_audit(case)
    with _offline_guard():
        parent_verdict = PARENT_T02_MOD._assert_case_matches_audit(case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]
    parent_replayed = _verdict_to_dict(parent_verdict)
    assert replayed == parent_replayed
    failure = record["failure_state"]

    assert failure["not_a_live_pass"] is True
    assert failure["evidence_assessment_blocked"] is False
    assert fixture_observed["offline_verification"] is True
    assert fixture_observed["live_pass"] is False
    assert replayed["offline_verification"] is True
    assert replayed["live_pass"] is False

    # Separate parity against expected_outcome.
    assert replayed["redistribution"] == expected["redistribution"]
    assert replayed["reasons"] == expected["reasons"]
    assert replayed["evidence_only_assessment_produced"] is expected["evidence_only_assessment_produced"] is True
    assert replayed["row_count"] == expected["row_count"]
    assert set(replayed["rows"].keys()) == set(expected["rows"].keys())

    for comp_id, exp_row in expected["rows"].items():
        actual_row = replayed["rows"][comp_id]
        for field in (
            "license_spdx",
            "usage_class",
            "rights",
            "obligation",
            "component_verdict",
            "reason",
        ):
            assert actual_row[field] == exp_row[field], (case_id, comp_id, field)
        assert actual_row["evidence"] and "checked_date" in actual_row["evidence"], (case_id, comp_id)

    # Separate parity against recorded observed_outcome.
    assert replayed["redistribution"] == fixture_observed["redistribution"]
    assert replayed["reasons"] == fixture_observed["reasons"]
    assert (
        replayed["evidence_only_assessment_produced"]
        is fixture_observed["evidence_only_assessment_produced"]
        is True
    )
    assert replayed["row_count"] == fixture_observed["row_count"]

    # Failure state consistency.
    is_blocked = replayed["redistribution"] == "blocked"
    assert failure["blocked"] is is_blocked
    assert failure["redistribution_blocked"] is is_blocked

    # Mutating observed copy must never alter recorded expected outcomes.
    mutated_observed = deepcopy(record["observed"])
    mutated_observed["fixture_observed"]["live_pass"] = True
    mutated_observed["replayed"]["redistribution"] = "mutated"
    assert record["expected"] == case["expected_outcome"]


# ------------------------------------------------------------------ ST01 targeted requirements


def test_unknown_notices_block_redistribution_not_evidence_only_assessment() -> None:
    """Unknown notices (NOASSERTION, NONE, '', None) block redistribution while keeping evidence rows."""
    fixture = _load_fixture()
    cases_by_id = _cases_by_id(fixture)

    for cid in (
        "LIC-T02-003-UNKNOWN-NOASSERTION-BLOCKS-REDISTRIBUTION-NOT-EVIDENCE",
        "LIC-T02-004-UNKNOWN-NONE-EMPTY-AND-NULL-NOTICES-BLOCK",
    ):
        rec = _replay_case_via_audit(cases_by_id[cid])
        verdict = rec["verdict"]
        assert verdict.redistribution == "blocked", cid
        assert "unknown_notice_blocks_redistribution" in verdict.reasons, cid
        assert "component_blocked" in verdict.reasons, cid
        assert rec["failure_state"]["redistribution_blocked"] is True, cid
        assert rec["failure_state"]["evidence_assessment_blocked"] is False, cid
        assert len(verdict.rows) == len(rec["input"]["audit_input"]["components"]), cid

    # Exhaustive check across every unknown notice value and shipped/api usage class.
    for notice in sorted(AUDIT_MOD.UNKNOWN_NOTICES, key=lambda v: (v is None, str(v))):
        for usage_class in ("redistribution", "bundled_binary", "linked", "api_access"):
            synth = _build_synthetic_audit_input(
                components=[
                    {
                        "component_id": f"probe-unknown-{usage_class}",
                        "license_spdx": notice,
                        "usage_class": usage_class,
                        "excluded": False,
                        "evidence": {
                            "source_url": "https://example.invalid/unknown-probe",
                            "checked_date": "2026-12-06",
                        },
                    }
                ]
            )
            with _offline_guard():
                verdict = AUDIT_MOD.audit(synth)
            assert verdict.redistribution == "blocked", (notice, usage_class)
            assert verdict.reasons == ("component_blocked", "unknown_notice_blocks_redistribution")
            assert len(verdict.rows) == 1
            row = verdict.rows[0]
            assert row.rights == "unknown"
            assert row.obligation == "block_redistribution"
            assert row.component_verdict == "blocked"
            assert row.reason == "unknown_notice"
            assert row.evidence["checked_date"] == "2026-12-06"


def test_contradictory_notices_block_redistribution_not_evidence_only_assessment() -> None:
    """Contradictory shipped notices block redistribution even with approved gates, preserving evidence."""
    fixture = _load_fixture()
    cases_by_id = _cases_by_id(fixture)

    for cid in (
        "LIC-T02-005-CONTRADICTORY-GPL2-GPL3-BLOCKS-REDISTRIBUTION",
        "LIC-T02-006-CONTRADICTORY-GPL2-LGPL3-BLOCKS-REDISTRIBUTION",
        "LIC-T02-012-COMBINED-UNKNOWN-AND-CONTRADICTORY-BLOCKS-WITH-EVIDENCE",
    ):
        rec = _replay_case_via_audit(cases_by_id[cid])
        verdict = rec["verdict"]
        assert verdict.redistribution == "blocked", cid
        assert "contradictory_notices_block_redistribution" in verdict.reasons, cid
        assert rec["failure_state"]["redistribution_blocked"] is True, cid
        assert rec["failure_state"]["evidence_assessment_blocked"] is False, cid
        assert len(verdict.rows) == len(rec["input"]["audit_input"]["components"]), cid

    # Exhaustive check of all CONTRADICTORY_PAIRS in both component orders across shipped usages.
    for left, right in sorted(AUDIT_MOD.CONTRADICTORY_PAIRS):
        for ordered_pair in ((left, right), (right, left)):
            for usage_a, usage_b in (
                ("bundled_binary", "bundled_binary"),
                ("linked", "redistribution"),
            ):
                synth = _build_synthetic_audit_input(
                    components=[
                        {
                            "component_id": f"synth-a-{ordered_pair[0]}",
                            "license_spdx": ordered_pair[0],
                            "usage_class": usage_a,
                            "excluded": False,
                            "evidence": {
                                "source_url": "https://example.invalid/a",
                                "checked_date": "2026-12-06",
                            },
                        },
                        {
                            "component_id": f"synth-b-{ordered_pair[1]}",
                            "license_spdx": ordered_pair[1],
                            "usage_class": usage_b,
                            "excluded": False,
                            "evidence": {
                                "source_url": "https://example.invalid/b",
                                "checked_date": "2026-12-06",
                            },
                        },
                    ]
                )
                with _offline_guard():
                    verdict = AUDIT_MOD.audit(synth)
                assert verdict.redistribution == "blocked", (ordered_pair, usage_a, usage_b)
                assert verdict.reasons == ("contradictory_notices_block_redistribution",)
                # Per-component evidence rows remain fully emitted even when set-level mix blocks.
                assert len(verdict.rows) == 2
                assert all(row.component_verdict == "allowed" for row in verdict.rows)

    # Boundary: out-of-process api_access GPL-2.0-only + shipped GPL-3.0-only is NOT contradictory.
    rec_010 = _replay_case_via_audit(
        cases_by_id["LIC-T02-010-API-ACCESS-GPL2-AND-SHIPPED-GPL3-NOT-CONTRADICTORY"]
    )
    assert rec_010["verdict"].redistribution == "allowed"
    assert rec_010["verdict"].reasons == ()

    # Boundary: excluded components never poison shipped-set contradiction or unknown checks.
    rec_009 = _replay_case_via_audit(
        cases_by_id["LIC-T02-009-EXCLUDED-COMPONENTS-SKIPPED-BY-MIXING-AND-VERDICT"]
    )
    assert rec_009["verdict"].redistribution == "allowed"
    assert rec_009["verdict"].reasons == ()
    emitted_ids = {row.component_id for row in rec_009["verdict"].rows}
    for excluded_id in rec_009["expected"]["excluded_component_ids"]:
        assert excluded_id not in emitted_ids


def test_pending_gates_clean_room_and_unclassified_boundaries_fail_closed() -> None:
    """Pending owner gates, non-clean-room boundary, unclassified SPDX, and unknown usage fail closed."""
    fixture = _load_fixture()
    cases_by_id = _cases_by_id(fixture)

    # 1. Pending owner gates block redistribution without suppressing evidence rows (LIC-T02-007).
    rec_007 = _replay_case_via_audit(
        cases_by_id["LIC-T02-007-COPYLEFT-SHIPPED-PENDING-GATES-BLOCKED"]
    )
    assert rec_007["verdict"].redistribution == "blocked"
    assert rec_007["verdict"].reasons == ("component_blocked",)
    assert rec_007["verdict"].rows[0].reason == "redistribution_pending_gates"

    # Each individual owner gate being non-approved must block copyleft redistribution.
    for missing_gate in AUDIT_MOD.REDISTRIBUTION_GATES:
        gates = [
            {
                "gate_id": gate_id,
                "status": "pending" if gate_id == missing_gate else "approved",
            }
            for gate_id in AUDIT_MOD.REDISTRIBUTION_GATES
        ]
        synth = _build_synthetic_audit_input(
            gates=gates,
            components=[
                {
                    "component_id": "synth-copyleft-shipped",
                    "license_spdx": "GPL-3.0-only",
                    "usage_class": "bundled_binary",
                    "excluded": False,
                    "evidence": {
                        "source_url": "https://example.invalid/copyleft",
                        "checked_date": "2026-12-06",
                    },
                }
            ],
        )
        with _offline_guard():
            verdict = AUDIT_MOD.audit(synth)
        assert verdict.redistribution == "blocked", missing_gate
        assert verdict.reasons == ("component_blocked",), missing_gate
        assert verdict.rows[0].reason == "redistribution_pending_gates", missing_gate

    # 2. Clean-room boundary violations block redistribution even with API-only usage (LIC-T02-008).
    rec_008 = _replay_case_via_audit(
        cases_by_id["LIC-T02-008-NON-CLEAN-ROOM-BOUNDARY-BLOCKED"]
    )
    assert rec_008["verdict"].redistribution == "blocked"
    assert rec_008["verdict"].reasons == ("clean_room_boundary_not_declared",)
    assert len(rec_008["verdict"].rows) == 1

    base_api_component = [
        {
            "component_id": "boinc-client-core",
            "license_spdx": "GPL-3.0-only",
            "usage_class": "api_access",
            "excluded": False,
            "evidence": {
                "source_url": "https://example.invalid/boinc",
                "checked_date": "2026-12-06",
            },
        }
    ]
    for bad_boundary in (
        {
            "adapter_license": "GPL-3.0-only",
            "copied_source": False,
            "linked_libraries": [],
            "bundled_binaries": [],
        },
        {
            "adapter_license": "MIT",
            "copied_source": True,
            "linked_libraries": [],
            "bundled_binaries": [],
        },
        {
            "adapter_license": "MIT",
            "copied_source": False,
            "linked_libraries": ["libboinc"],
            "bundled_binaries": [],
        },
        {
            "adapter_license": "MIT",
            "copied_source": False,
            "linked_libraries": [],
            "bundled_binaries": ["boinccmd"],
        },
    ):
        synth = _build_synthetic_audit_input(
            components=base_api_component,
            uad_boundary=bad_boundary,
        )
        with _offline_guard():
            verdict = AUDIT_MOD.audit(synth)
        assert verdict.redistribution == "blocked", bad_boundary
        assert verdict.reasons == ("clean_room_boundary_not_declared",), bad_boundary
        assert len(verdict.rows) == 1

    # 3. Unclassified license and unrecognized usage class fail closed (LIC-T02-011).
    rec_011 = _replay_case_via_audit(
        cases_by_id["LIC-T02-011-UNCLASSIFIED-LICENSE-AND-UNKNOWN-USAGE-BLOCKED"]
    )
    assert rec_011["verdict"].redistribution == "blocked"
    assert rec_011["verdict"].reasons == ("component_blocked",)
    reasons_by_id = {row.component_id: row.reason for row in rec_011["verdict"].rows}
    assert reasons_by_id == {
        "synthetic-unclassified-spdx": "unclassified_license",
        "synthetic-unknown-usage": "unknown_usage_class",
    }


def test_legacy_t01_fixture_and_docs_match_st01_requirements() -> None:
    """Legacy T01 fixture failure cases and ST01/planning docs align with real audit contract."""
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    with _offline_guard():
        AUDIT_MOD.check_fixture_metadata(t01_fixture)
        t01_verdict = AUDIT_MOD.audit(t01_fixture)

    assert t01_verdict.redistribution == "blocked"
    assert t01_verdict.reasons == (
        "component_blocked",
        "contradictory_notices_block_redistribution",
        "unknown_notice_blocks_redistribution",
    )
    assert len(t01_verdict.rows) == 6
    assert "boinc-mysql-server" not in {row.component_id for row in t01_verdict.rows}

    failure_cases = {item["case_id"]: item for item in t01_fixture["failure_cases"]}
    assert set(failure_cases.keys()) == {
        "license_unknown_notice_blocks_redistribution",
        "license_contradictory_notices_block_redistribution",
        "license_clean_room_api_access_allowed",
        "license_redistribution_pending_gates_blocked",
    }
    assert failure_cases["license_unknown_notice_blocks_redistribution"]["expected_reason"] in t01_verdict.reasons
    assert failure_cases["license_contradictory_notices_block_redistribution"]["expected_reason"] in t01_verdict.reasons
    assert failure_cases["license_redistribution_pending_gates_blocked"]["expected_reason"] in t01_verdict.reasons

    assert T01_TEST_MODULE_PATH.is_file()
    planning_doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for phrase in ("NOASSERTION", "hard-block redistribution", "GPL-2.0-only", "Excluded components"):
        assert phrase in planning_doc, phrase

    st01_doc = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
    for phrase in (
        "negative or boundary case",
        "unsupported platforms or permissions",
        "not a live pass",
        "unknown or contradictory notices blocks redistribution",
        "not evidence-only assessment",
    ):
        assert phrase in st01_doc, phrase


def test_deterministic_replay_fixture_immutability_and_no_network_or_local_paths() -> None:
    """Replay is deterministic, preserves the fixture untouched, and has zero network imports or local paths."""
    fixture = _load_fixture()
    snapshot = deepcopy(fixture)
    cases_by_id = _cases_by_id(fixture)

    first = [
        _verdict_to_dict(_replay_case_via_audit(cases_by_id[cid])["verdict"])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        _verdict_to_dict(_replay_case_via_audit(cases_by_id[cid])["verdict"])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert fixture == snapshot

    test_text = Path(__file__).read_text(encoding="utf-8")
    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped

    home_path_re = re.compile(
        r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
    )
    assert not home_path_re.search(test_text)
    assert not home_path_re.search(fixture_text)
