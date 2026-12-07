"""Offline ST01 contract tests for recording the unified read-model acceptance receipt (UAD-E20-WP03-T01-ST01, #1489).

Exercises the parent T01 module
(`tests/contracts/test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py`)
against `docs/release/phase-three.md` and `tests/fixtures/release/e20-wp03/receipt.json`:
  - Verifies deliverables, architectural constraints, redaction, synthetic-only markers,
    and zero live network/subprocess activity.
  - Independently compares `docs/release/phase-three.md` against `receipt.json`:
    evidence format, `overall_decision`, operational approval (`false`), pinned SHA-256
    input digests, all 11 acceptance matrix rows (`P3U-01`..`P3U-11`), all 6
    `non_covered_cases` (`NCC-P3-01`..`NCC-P3-06`), and explicit separation of
    `observed_pass`, `expected_fail_blocked`, `not_run`, and `not_supported`
    (never conflating `unknown_fields` with `unsupported_fields`).
  - Exercises every positive, unknown/ambiguous, divergent-claim, history/partition,
    dependency-gate, unsupported, deferred, and negative-control scenario against the
    parent T01 module and its underlying identity, matching, conflict, attribution,
    history, partition, consistency, metrics, and Phase 2 gate modules.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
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
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py"
)
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp03" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-three.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP03-T01-ST01.md"

TENANT_A = "a1111111-1111-4111-8111-111111111111"
TENANT_B = "b2222222-2222-4222-8222-222222222222"
SRC_BOINC = "b418a908-a91a-4e19-aea9-6313375a8a53"
SRC_FAH = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"
SRC_FLEET = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


def _load_parent_t01_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    module_name = "e20_wp03_parent_t01_contract"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_T01_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 module at {PARENT_T01_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_PARENT = _load_parent_t01_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK_DOC: str = RUNBOOK_PATH.read_text(encoding="utf-8")


def _forbid_network_or_subprocess(*args: Any, **kwargs: Any) -> None:
    raise AssertionError(f"forbidden offline boundary call: {args!r} {kwargs!r}")


def _offline_guard():
    return unittest.mock.patch.multiple(
        socket,
        socket=_forbid_network_or_subprocess,
        create_connection=_forbid_network_or_subprocess,
    ), unittest.mock.patch.multiple(
        subprocess,
        Popen=_forbid_network_or_subprocess,
        run=_forbid_network_or_subprocess,
    )


# ---------------------------------------------------------------------------
# 1. Deliverables, ST01 metadata, synthetic-only & redaction guarantees
# ---------------------------------------------------------------------------


def test_st01_deliverables_and_work_item_alignment() -> None:
    assert PARENT_T01_PATH.is_file(), PARENT_T01_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert RUNBOOK_PATH.is_file(), RUNBOOK_PATH
    assert WORK_ITEM_PATH.is_file(), WORK_ITEM_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP03-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP03"
    assert "UAD-E20-WP03-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["dependencies"] == [
        "UAD-E20-WP02-T01",
        "UAD-E14-WP18-T01",
        "UAD-E12-WP19-T01",
    ]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["artifact"]["spec_ref"] == "docs/release/phase-three.md"

    assert "#1489" in RUNBOOK_DOC
    assert "`ST01`" in RUNBOOK_DOC
    assert "#1470" in RUNBOOK_DOC
    assert "#1453" in RUNBOOK_DOC

    # Synthetic-only, zero operational approval, redacted fields only.
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["redaction_policy"]["replacement_marker"] == "[REDACTED-SYNTHETIC]"
    assert RECEIPT["execution_controls"]["operational_approval_granted"] is False
    assert RECEIPT["execution_controls"]["implicit_deploy_allowed"] is False
    assert RECEIPT["execution_controls"]["compute_opt_in"] is False
    assert RECEIPT["execution_controls"]["may_execute_compute"] is False

    raw_bundle = json.dumps(RECEIPT) + "\n" + RUNBOOK_DOC
    for forbidden_marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert forbidden_marker not in raw_bundle


# ---------------------------------------------------------------------------
# 2. Evidence format & runbook vs receipt independent comparison
# ---------------------------------------------------------------------------


def test_runbook_distinguishes_all_four_dispositions_and_unknown_vs_unsupported() -> None:
    for disposition in _PARENT.ALLOWED_DISPOSITIONS:
        assert f"`{disposition}`" in RUNBOOK_DOC

    assert "unknown_fields" in RUNBOOK_DOC
    assert "unsupported_fields" in RUNBOOK_DOC
    assert "observed_pass` is never inferred from `not_run` or `not_supported`" in RUNBOOK_DOC

    actual_dispositions = {c["actual_disposition"] for c in RECEIPT["checks"]}
    assert actual_dispositions == set(_PARENT.ALLOWED_DISPOSITIONS)

    # Confirm explicit separation between unknown (in-scope unverified) and unsupported.
    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    unknown_case = by_id["P3U-03-AMBIGUOUS-UNRESOLVED-MATCHES-VISIBLE"]
    assert unknown_case["actual_disposition"] == "observed_pass"
    assert unknown_case["status"] == "partial"
    assert unknown_case["unknown_fields"] == [
        "hardware.board_revision",
        "software.ecosystem_disambiguation",
    ]
    assert unknown_case["unsupported_fields"] == []

    deferred_case = by_id["P3U-11-LIVE-POSTGRES-PARTITION-AND-API-DEFERRED"]
    assert deferred_case["actual_disposition"] == "not_run"
    assert deferred_case["status"] == "not_run"
    assert deferred_case["unknown_fields"] == [
        "runtime.live_postgres_partition_rls",
        "runtime.live_api_http_deployment",
    ]
    assert deferred_case["unsupported_fields"] == []

    unsupported_case = by_id["P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"]
    assert unsupported_case["actual_disposition"] == "not_supported"
    assert unsupported_case["status"] == "unsupported"
    assert unsupported_case["unknown_fields"] == []
    assert unsupported_case["unsupported_fields"] == [
        "collector.fourth_source_mdm_android",
        "identity.hardware_fingerprint_auto_link",
    ]


def test_runbook_digests_matrix_and_non_covered_match_receipt_and_disk() -> None:
    # 1) Decision & approval header
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", RUNBOOK_DOC
    )
    assert decision_match is not None
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    approval_match = re.search(r"\*\*Operational approval:\*\*\s*`(true|false)`", RUNBOOK_DOC)
    assert approval_match is not None
    assert (approval_match.group(1) == "true") is RECEIPT["execution_controls"][
        "operational_approval_granted"
    ]

    # 2) Every pinned input path in Section 3 matches receipt.json and actual SHA-256 on disk
    digest_rows = re.findall(
        r"^\|\s*\[([^\]]+)\]\([^)]+\)\s*\|\s*`(sha256:[0-9a-f]{64})`\s*\|$",
        RUNBOOK_DOC,
        flags=re.MULTILINE,
    )
    doc_digests = dict(digest_rows)
    assert set(doc_digests) == set(RECEIPT["input_digests"])
    assert set(_PARENT.REQUIRED_PINNED_INPUTS) <= set(doc_digests)
    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert doc_digests[rel_path] == expected_sha, rel_path
        assert _PARENT.sha256_of(ROOT / rel_path) == expected_sha, rel_path

    # 3) Every matrix row in Section 4 matches receipt.json checks 1:1
    matrix_rows = re.findall(
        r"^\|\s*`(P3U-[^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|$",
        RUNBOOK_DOC,
        flags=re.MULTILINE,
    )
    assert [row[0] for row in matrix_rows] == [c["case_id"] for c in RECEIPT["checks"]]
    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    for case_id, surface, exp_disp, act_disp, status_cell, owner in matrix_rows:
        check = by_id[case_id]
        assert surface == check["surface"]
        assert exp_disp == check["expected_disposition"]
        assert act_disp == check["actual_disposition"]
        assert check["status"] in status_cell
        assert check["reason"] in status_cell
        assert owner == check["owner"]
        for unk in check["unknown_fields"]:
            assert unk in RUNBOOK_DOC
            if check["actual_disposition"] == "observed_pass":
                assert unk in status_cell
        for unsup in check["unsupported_fields"]:
            assert unsup in RUNBOOK_DOC
            assert unsup in status_cell

    # 4) Every non_covered_cases row in Section 6 matches receipt.json 1:1
    ncc_rows = re.findall(
        r"^\|\s*`(NCC-P3-[^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([^|]+)\|$",
        RUNBOOK_DOC,
        flags=re.MULTILINE,
    )
    assert [row[0] for row in ncc_rows] == [
        item["case_id"] for item in RECEIPT["non_covered_cases"]
    ]
    ncc_by_id = {item["case_id"]: item for item in RECEIPT["non_covered_cases"]}
    for case_id, disp, owner, _note in ncc_rows:
        item = ncc_by_id[case_id]
        assert disp == item["disposition"]
        assert owner == item["owner"]


# ---------------------------------------------------------------------------
# 3. Fixture-driven execution of all 11 receipt cases against parent T01
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case_id", _PARENT.REQUIRED_CASE_IDS)
def test_receipt_check_row_invariants_and_partition_alignment(case_id: str) -> None:
    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    check = by_id[case_id]

    assert check["expected_disposition"] == check["actual_disposition"]
    assert check["raw_lineage"]["collection"] == "user_data"
    assert check["raw_lineage"]["source_evidence_preserved"] is True
    assert check["execution_controls_set"] is False
    assert check["mutating_endpoints_touched"] == 0
    assert check["cross_tenant_writes"] == 0
    assert check["egress_attempts"] == 0
    assert check["device_actions"] == 0

    partition_name, is_late = _PARENT._compute_partition_and_late(
        check["observed_at"], check["ingested_at"]
    )
    year_month = check["partition"].replace("-", "_")
    assert partition_name == f"observation_history_m{year_month}"
    if check["observed_at"] is None:
        assert is_late is True
        assert "observation.observed_at" in check["unknown_fields"] or check["actual_disposition"] == "not_run"


def test_p3u01_and_p3u08_overlapping_linking_and_insufficient_evidence_refusal() -> None:
    net_guard, proc_guard = _offline_guard()
    with net_guard, proc_guard:
        registry = _PARENT._IDENTITY_MOD.DeviceRegistry(
            b"synthetic-test-hmac-key-for-e20-wp03-st01"
        )
        dev_a = registry.enroll(TENANT_A, "enroll-st01-a", "2026-03-01T10:00:00Z")
        for src, local_id, ts in (
            (SRC_BOINC, "boinc-st01-example-01", "2026-03-01T10:00:01Z"),
            (SRC_FAH, "fah-st01-example-01", "2026-03-01T10:00:02Z"),
            (SRC_FLEET, "fleet-st01-example-01", "2026-03-01T10:00:03Z"),
        ):
            registry.bind_source(TENANT_A, dev_a, src, local_id, ts)
            assert registry.resolve(TENANT_A, src, local_id) == dev_a

        # Negative control P3U-08: insufficient evidence or cross-tenant never links.
        assert registry.resolve(TENANT_A, SRC_FLEET, "unlinked-synthetic-host") is None
        assert registry.resolve(TENANT_B, SRC_BOINC, "boinc-st01-example-01") is None

        dev_b = registry.enroll(TENANT_B, "enroll-st01-b", "2026-03-01T10:00:04Z")
        registry.bind_source(
            TENANT_B, dev_b, SRC_BOINC, "boinc-st01-example-01", "2026-03-01T10:00:05Z"
        )
        assert dev_b != dev_a
        assert registry.resolve(TENANT_B, SRC_BOINC, "boinc-st01-example-01") == dev_b

        with pytest.raises(_PARENT._IDENTITY_MOD.UnknownDevice):
            registry.lookup(TENANT_B, dev_a)

        # Reinstall produces a distinct device UUID with merge_candidate only (no auto-merge).
        reinstall_uuid, candidate = registry.reinstall(
            TENANT_A,
            "enroll-st01-reinstall",
            "2026-03-01T11:00:00Z",
            SRC_FLEET,
            "fleet-st01-example-01",
        )
        assert reinstall_uuid != dev_a
        assert candidate == dev_a

        # P3U-07 unsupported capability check: DeviceRegistry exposes no hardware-fingerprint auto-link API.
        assert not hasattr(registry, "link_by_hardware_fingerprint")
        assert not hasattr(registry, "auto_merge")


def test_p3u02_p3u03_and_p3u09_hardware_software_matching_unknowns_and_boundary() -> None:
    net_guard, proc_guard = _offline_guard()
    with net_guard, proc_guard:
        hw_fixture = _PARENT._HW_MATCH_MOD.load_fixture(
            ROOT / "services/ingest/matching/hardware/matching-hardware-fixtures.json"
        )
        hw_cases = {c["name"]: c for c in hw_fixture["cases"]}
        hw_matcher = _PARENT._HW_MATCH_MOD.build_from_fixture(hw_fixture)

        sw_fixture = _PARENT._SW_MATCH_MOD.load_fixture(
            ROOT / "services/ingest/matching/software/matching-software-fixtures.json"
        )
        sw_cases = {c["case_id"]: c for c in sw_fixture["cases"]}
        sw_matcher = _PARENT._SW_MATCH_MOD.build_from_fixture(sw_fixture)

        # P3U-02: known hardware & software matches stay tenant-scoped and clean.
        hw_obs = copy.deepcopy(hw_cases["board-revision-1-0-selects-r1"]["observation"])
        hw_obs["tenant_id"] = TENANT_A
        hw_res = hw_matcher.match(hw_obs)
        assert hw_res["catalog_id"] == "a0000001-0000-4000-8000-000000000201"
        assert hw_res["match_confidence"] == 1.0
        assert hw_res["quality_state"] == "observed"

        sw_obs = copy.deepcopy(sw_cases["flatpak_record"]["observation"])
        sw_obs["tenant_id"] = TENANT_B
        sw_res = sw_matcher.match(sw_obs)
        assert sw_res["product_id"] == "p-flatpak"
        assert sw_res["conflict"] is False
        assert sw_res["tenant_id"] == TENANT_B

        # P3U-03: ambiguous/unconfirmed matches remain explicitly visible with null catalog/confidence.
        amb_hw = copy.deepcopy(hw_cases["no-board-revision-stays-ambiguous"]["observation"])
        amb_hw["tenant_id"] = TENANT_B
        amb_hw_res = hw_matcher.match(amb_hw)
        assert amb_hw_res["catalog_id"] is None
        assert amb_hw_res["match_confidence"] is None
        assert amb_hw_res["quality_state"] == "partial"
        assert amb_hw_res["quality_reasons"] == ["ambiguous_revision"]
        assert amb_hw_res["match"]["candidates"]

        amb_sw = copy.deepcopy(sw_cases["same_display_name_alias_conflict"]["observation"])
        amb_sw["tenant_id"] = TENANT_A
        amb_sw_res = sw_matcher.match(amb_sw)
        assert amb_sw_res["product_id"] is None
        assert amb_sw_res["conflict"] is True
        assert amb_sw_res["candidate_products"] == ["p-deb", "p-flatpak", "p-msi"]

        # P3U-09 negative control: unit identifier in product field is blocked pre-catalog.
        leak_hw = copy.deepcopy(hw_cases["unit-hostname-in-product-name"]["observation"])
        leak_hw["tenant_id"] = TENANT_A
        before_hw_queries = len(hw_matcher.queries)
        leak_hw_res = hw_matcher.match(leak_hw)
        assert len(hw_matcher.queries) == before_hw_queries
        assert leak_hw_res["catalog_id"] is None
        assert leak_hw_res["quality_reasons"] == ["unit_identifier_in_product_field"]

        # P3U-09 software boundary: missing tenant/device/observed_at raises ObservationRefused,
        # and extra unit keys never leak into SoftwareIngestMatcher.queries.
        bad_sw = copy.deepcopy(sw_cases["flatpak_record"]["observation"])
        bad_sw["tenant_id"] = ""
        with pytest.raises(_PARENT._SW_MATCH_MOD.ObservationRefused):
            sw_matcher.match(bad_sw)

        guarded_sw = copy.deepcopy(sw_cases["debian_record"]["observation"])
        guarded_sw["tenant_id"] = TENANT_A
        guarded_sw["product"]["serial_number"] = "SYNTHETIC-UNIT-SERIAL-NEVER-SENT"
        guarded_sw["product"]["hostname"] = "synthetic-host-never-sent"
        sw_matcher.match(guarded_sw)

        all_catalog_queries = json.dumps(hw_matcher.queries + sw_matcher.queries).casefold()
        assert TENANT_A not in all_catalog_queries
        assert TENANT_B not in all_catalog_queries
        assert "synthetic-unit-serial-never-sent" not in all_catalog_queries
        assert "synthetic-host-never-sent" not in all_catalog_queries


def test_p3u04_p3u05_and_p3u06_conflicts_histories_partitions_and_dependencies() -> None:
    net_guard, proc_guard = _offline_guard()
    with net_guard, proc_guard:
        # P3U-04: divergent claims across 3 sources stay attributable and reversible.
        claims = [
            {
                "claim_id": "c-st01-boinc",
                "value": "Example GPU G7",
                "source_id": SRC_BOINC,
                "source_kind": "boinc",
                "source_type": "boinc",
                "confidence_tier": "evidence_backed",
                "precision": "exact",
                "observed_at": "2026-03-01T12:00:00+00:00",
                "ingested_at": "2026-03-01T12:00:05+00:00",
                "recorded_at": "2026-03-01T12:00:05Z",
                "serial_number": "SYNTHETIC-SERIAL-ST01",
                "tenant_id": TENANT_B,
            },
            {
                "claim_id": "c-st01-fah",
                "value": "Example GPU G7-RevB",
                "source_id": SRC_FAH,
                "source_kind": "fah",
                "source_type": "foldingathome",
                "confidence_tier": "evidence_backed",
                "precision": "exact",
                "observed_at": "2026-03-01T12:00:00+00:00",
                "ingested_at": "2026-03-01T12:00:06+00:00",
                "recorded_at": "2026-03-01T12:00:06Z",
            },
            {
                "claim_id": "c-st01-fleet",
                "value": "Example GPU G7-Alt",
                "source_id": SRC_FLEET,
                "source_kind": "fleet",
                "source_type": "fleet_osquery",
                "confidence_tier": "public_spec",
                "precision": "exact",
                "observed_at": "2026-03-01T12:00:00+00:00",
                "ingested_at": "2026-03-01T12:00:07+00:00",
                "recorded_at": "2026-03-01T12:00:07Z",
            },
        ]
        resolved = _PARENT._CONFLICT_MOD.resolve_matching_conflict(claims)
        assert resolved.preferred_claim_id == "c-st01-fleet"
        assert resolved.tie is False
        assert resolved.all_claim_ids == ("c-st01-boinc", "c-st01-fah", "c-st01-fleet")

        revoked = _PARENT._CONFLICT_MOD.resolve_matching_conflict(
            claims, revoked_sources=frozenset({"fleet"})
        )
        assert revoked.tie is True
        assert revoked.decided_by == "tie_break"
        assert revoked.revoked_claim_ids == ("c-st01-fleet",)
        assert revoked.all_claim_ids == ("c-st01-boinc", "c-st01-fah", "c-st01-fleet")

        attribution = _PARENT._ATTRIBUTION_MOD.build_attribution("gpu.model", claims, now=1000)
        assert len(attribution["sources"]) == 3
        assert "SYNTHETIC-SERIAL-ST01" not in json.dumps(attribution)
        assert set(attribution["withheld_fields"]) == {"serial_number", "tenant_id"}

        # P3U-05: two-tenant histories with unknown observed_at and monthly partitions.
        dev_a = "d1a00001-1111-4111-8111-111111111111"
        dev_b = "d2b00001-2222-4222-8222-222222222222"
        rows = [
            {
                "tenant_id": TENANT_A,
                "history_id": "st01-ha-1",
                "device_id": dev_a,
                "attribute": "hw.board_model",
                "source_id": SRC_FLEET,
                "source_record_id": "rec-st01-a-1",
                "revision": 1,
                "observed_at": "2026-02-28T23:30:00Z",
                "ingested_at": "2026-02-28T23:30:01Z",
                "value": "Example Board X200 rev 1.0",
            },
            {
                "tenant_id": TENANT_A,
                "history_id": "st01-ha-null",
                "device_id": dev_a,
                "attribute": "gpu.vram_bytes",
                "source_id": SRC_BOINC,
                "source_record_id": "rec-st01-a-null",
                "revision": 1,
                "observed_at": None,
                "ingested_at": "2026-03-01T11:00:00Z",
                "value": None,
            },
            {
                "tenant_id": TENANT_B,
                "history_id": "st01-hb-1",
                "device_id": dev_b,
                "attribute": "gpu.model",
                "source_id": SRC_BOINC,
                "source_record_id": "rec-st01-b-1",
                "revision": 1,
                "observed_at": "2026-03-01T12:00:00Z",
                "ingested_at": "2026-03-01T12:00:02Z",
                "value": "Example GPU G7",
            },
        ]
        reader = _PARENT._HISTORY_MOD.HistoryReader(
            rows,
            {dev_a: TENANT_A, dev_b: TENANT_B},
            lambda: datetime(2026, 3, 20, 0, 0, 0, tzinfo=timezone.utc),
        )
        ctx_a = _PARENT._API_CTX_MOD.RequestContext(
            request_id="req-st01-a",
            plane=_PARENT._API_CTX_MOD.Plane.PRIVATE_USER_DEVICE,
            tenant_id=TENANT_A,
        )
        res_a = reader.as_of(
            context=ctx_a,
            principal_kind=_PARENT._HISTORY_MOD.boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"tenant:read"},
            principal_tenant_id=TENANT_A,
            device_id=dev_a,
            valid_at="2026-03-01T12:00:00Z",
        )
        assert res_a.http_status == 200
        assert res_a.document["unknown_observed_time"] == 1
        assert _PARENT._compute_partition_and_late(None, "2026-03-01T11:00:00Z") == (
            "observation_history_m2026_03",
            True,
        )

        # P3U-06: upstream gates run cleanly offline via parent T01 test function.
        _PARENT.test_upstream_dependency_gates_pass_offline()


# ---------------------------------------------------------------------------
# 4. Negative controls on parent T01 fail-closed receipt evaluator (P3U-10 & ST01)
# ---------------------------------------------------------------------------


def test_negative_controls_fail_closed_for_disposition_conflation_and_tampering() -> None:
    # 1) Valid baseline passes with operational_approval_granted=False
    baseline = _PARENT.evaluate_phase_three_receipt(copy.deepcopy(RECEIPT))
    assert baseline["decision"] == "verified_no_operational_approval"
    assert baseline["violations"] == []
    assert baseline["operational_approval_granted"] is False

    # 2) Non-mapping receipt fails closed
    assert _PARENT.evaluate_phase_three_receipt(["not", "a", "mapping"])["decision"] == "block"

    # 3) Promoting not_run or not_supported to observed_pass fails closed
    for cid in (
        "P3U-11-LIVE-POSTGRES-PARTITION-AND-API-DEFERRED",
        "P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE",
    ):
        promoted = copy.deepcopy(RECEIPT)
        for check in promoted["checks"]:
            if check["case_id"] == cid:
                check["actual_disposition"] = "observed_pass"
        res = _PARENT.evaluate_phase_three_receipt(promoted)
        assert res["decision"] == "block"
        assert f"disposition_mismatch:{cid}" in res["violations"]

    # 4) Missing unsupported_fields on not_supported check fails closed
    missing_unsup = copy.deepcopy(RECEIPT)
    missing_unsup["checks"][6]["unsupported_fields"] = []
    res_unsup = _PARENT.evaluate_phase_three_receipt(missing_unsup)
    assert res_unsup["decision"] == "block"
    assert (
        "unsupported_missing_fields:P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"
        in res_unsup["violations"]
    )

    # 5) Removing not_supported from non_covered_cases fails closed
    no_not_supported_nc = copy.deepcopy(RECEIPT)
    no_not_supported_nc["non_covered_cases"] = [
        item
        for item in no_not_supported_nc["non_covered_cases"]
        if item["disposition"] != "not_supported"
    ]
    res_nc = _PARENT.evaluate_phase_three_receipt(no_not_supported_nc)
    assert res_nc["decision"] == "block"
    assert "non_covered_missing_not_run_or_not_supported" in res_nc["violations"]

    # 6) Conflating unknown and unsupported or dropping all unknown cases fails closed
    no_unknown = copy.deepcopy(RECEIPT)
    for check in no_unknown["checks"]:
        check["unknown_fields"] = []
    res_no_unk = _PARENT.evaluate_phase_three_receipt(no_unknown)
    assert res_no_unk["decision"] == "block"
    assert "missing_unknown_case" in res_no_unk["violations"]

    # 7) Non-synthetic, unredacted, invalid owner, invalid evidence_age_days, or stub call > 0
    tampered = copy.deepcopy(RECEIPT)
    tampered["synthetic_only"] = False
    tampered["contains_real_pii_or_serials"] = True
    tampered["redacted"] = False
    tampered["owner"] = "UNKNOWN_NONEXISTENT_ROLE"
    tampered["evidence_age_days"] = True
    tampered["execution_controls"]["workload_action_calls"] = 1
    tampered["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    res_tampered = _PARENT.evaluate_phase_three_receipt(tampered)
    assert res_tampered["decision"] == "block"
    for expected_violation in (
        "non_synthetic_fixture",
        "unredacted_pii_or_serials",
        "redaction_missing",
        "invalid_or_missing_owner",
        "stale_or_invalid_evidence",
        "stub_or_mutating_counter_nonzero:workload_action_calls",
        "collections_boundary:unit_identifiers_in_catalogs",
    ):
        assert expected_violation in res_tampered["violations"]

    # 8) Missing input digest blocks receipt
    missing_digest = copy.deepcopy(RECEIPT)
    missing_digest["input_digests"].pop("docs/architecture/three-collections.md")
    res_missing = _PARENT.evaluate_phase_three_receipt(missing_digest)
    assert res_missing["decision"] == "block"
    assert (
        "missing_input_digest:docs/architecture/three-collections.md"
        in res_missing["violations"]
    )
