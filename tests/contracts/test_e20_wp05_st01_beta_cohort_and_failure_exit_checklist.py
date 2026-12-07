"""Offline ST01 contract tests for beta cohort and failure exit checklist (UAD-E20-WP05-T01-ST01, #1493).

Exercises the parent T01 module
(`tests/contracts/e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py`)
against `docs/release/beta.md` and `tests/fixtures/release/e20-wp05/receipt.json`:
- Verifies that `docs/release/beta.md` documents the evidence format, runbook
  decision, and four mutually exclusive dispositions (`observed_pass`,
  `expected_fail_blocked`, `not_run`, `not_supported`) without inferring
  `observed_pass` from `not_run` or `not_supported`.
- Independently compares every promoted platform (build/runtime evidence,
  support status, removal path, reconciled privacy approval), pinned input
  digest, collector coverage entry, failure exit scenario, open blocker, check
  row (`BET-01`..`BET-12`), and non-covered case (`NCC-BETA-01`..`NCC-BETA-06`)
  between `docs/release/beta.md` and `tests/fixtures/release/e20-wp05/receipt.json`.
- Exercises every fixture case, platform install/enrollment/withdrawal/uninstall
  rehearsal, exit-gate simulation (`unsupported_client`, `failed_upgrade`,
  `stale_collector`), and fail-closed negative control against the parent T01
  evaluator with zero live network or subprocess execution.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "beta.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp05" / "receipt.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py"
)


def _load_parent_module() -> Any:
    module_name = "e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


EV = _load_parent_module()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)


def _extract_markdown_section(doc: str, heading_prefix: str) -> str:
    pattern = re.compile(
        rf"^({re.escape(heading_prefix)}[^\n]*\n.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc)
    assert match is not None, f"missing markdown section starting with {heading_prefix}"
    return match.group(1)


# ---------------------------------------------------------------------------
# 1. Deliverables, ST01 metadata, and architectural boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_metadata_and_synthetic_boundaries() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert not (ROOT / "db").exists()

    assert RECEIPT["work_item"] == "UAD-E20-WP05-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP05"
    assert "UAD-E20-WP05-T01-ST01" in RECEIPT["subtasks"]
    assert set(RECEIPT["dependencies"]) >= {"UAD-E20-WP04-T01", "UAD-E20-WP03-T01"}

    assert "#1493" in RUNBOOK
    assert "`ST01`" in RUNBOOK
    assert "tests/fixtures/release/e20-wp05/receipt.json" in RUNBOOK

    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["opt_in_testers_only"] is True
    assert RECEIPT["organization_managed_only"] is True
    assert RECEIPT["byod_allowed"] is False

    controls = RECEIPT["execution_controls"]
    for flag in (
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "live_workload_execution_allowed",
        "production_records_allowed",
        "mutating_endpoints_allowed",
        "byod_allowed",
    ):
        assert controls[flag] is False, f"expected {flag} to be False"
    for flag in (
        "read_only_surface_only",
        "workload_actions_stubbed",
        "network_actions_stubbed",
        "organization_managed_only",
    ):
        assert controls[flag] is True, f"expected {flag} to be True"
    for counter in (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "workload_action_calls",
        "network_action_calls",
    ):
        assert controls[counter] == 0, f"expected {counter} == 0"

    cb = RECEIPT["collections_boundary"]
    assert cb["unit_records_schema"] == "user_data"
    assert cb["hardware_catalog_schema"] == "hardware_catalog"
    assert cb["software_catalog_schema"] == "software_catalog"
    assert cb["unit_identifiers_in_catalogs"] is False
    assert cb["unit_identifiers_kept_in_user_data"] is True
    assert cb["raw_evidence_preserved"] is True
    assert cb["separate_opt_in_required_before_compute"] is True

    serialized_receipt = json.dumps(RECEIPT)
    for marker in EV.SECRET_PATTERNS:
        assert marker not in RUNBOOK
        assert marker not in serialized_receipt

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", RUNBOOK):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link in beta.md: {target}"
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------------------------------------------
# 2. Independent runbook vs receipt reconciliation (ST01 core requirement)
# ---------------------------------------------------------------------------


def test_runbook_distinguishes_observed_pass_from_not_run_and_not_supported() -> None:
    section = _extract_markdown_section(
        RUNBOOK, "## 2. Evidence Format & Mutually Exclusive Disposition States"
    )
    disp_rows = re.findall(
        r"^\|\s*`(observed_pass|expected_fail_blocked|not_run|not_supported)`\s*\|\s*([^|]+)\|\s*([^|]+)\|$",
        section,
        re.MULTILINE,
    )
    found_disps = {row[0] for row in disp_rows}
    assert found_disps == set(EV.ALLOWED_DISPOSITIONS)
    assert "`observed_pass` is never inferred from `not_run` or `not_supported`" in section

    # Unknown vs unsupported must be documented and recorded as disjoint sets.
    assert "`unknown` (`unknown_fields`)" in section
    assert "`unsupported` (`not_supported` / `unsupported_fields`)" in section
    for chk in RECEIPT["checks"]:
        unknowns = set(chk.get("unknown_fields") or [])
        unsup = set(chk.get("unsupported_fields") or [])
        assert not (unknowns & unsup), f"overlap in {chk['case_id']}: {unknowns & unsup}"
        if chk["actual_disposition"] in ("not_run", "not_supported"):
            assert chk["status"] != "ok"
            assert chk["actual_disposition"] != "observed_pass"


def test_runbook_pinned_digests_match_receipt_and_disk_files() -> None:
    section = _extract_markdown_section(
        RUNBOOK, "## 3. Version, Immutable Beta Artifact, Support Window, and Pinned Input Digests"
    )
    assert RECEIPT["version"] in section
    assert RECEIPT["schema_version"] in section
    assert RECEIPT["contract_version"] in section
    assert RECEIPT["source"]["commit_sha"] in section
    assert RECEIPT["artifact"]["artifact_id"] in section
    assert RECEIPT["artifact"]["artifact_digest"] in section
    for comp_name, comp_digest in RECEIPT["artifact"]["components"].items():
        assert comp_name in section
        assert comp_digest in section

    doc_input_rows = dict(
        re.findall(
            r"^\|\s*\[([^\]]+)\]\([^)]+\)\s*\|\s*`(sha256:[0-9a-f]{64})`\s*\|$",
            section,
            re.MULTILINE,
        )
    )
    assert set(doc_input_rows) == set(RECEIPT["input_digests"])
    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert doc_input_rows[rel_path] == expected_sha, rel_path
        target = ROOT / rel_path
        assert target.is_file(), f"missing pinned input {rel_path}"
        assert EV.sha256_file(target) == expected_sha, f"sha256 drift in {rel_path}"


def test_runbook_promoted_platforms_collectors_exit_gates_blockers_and_matrix_match() -> None:
    # Section 4: Promoted platforms
    plat_sec = _extract_markdown_section(RUNBOOK, "## 4. Promoted Platforms")
    plat_rows = {
        m.group(1): m.groups()
        for m in re.finditer(
            r"^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]+)\|\s*`([^`]+)`\s*\|$",
            plat_sec,
            re.MULTILINE,
        )
    }
    assert set(plat_rows) == {p["platform_id"] for p in RECEIPT["promoted_platforms"]}
    valid_matrix_statuses = set(PLATFORM_MATRIX["statuses"])
    for plat in RECEIPT["promoted_platforms"]:
        pid, status, evidence_col, removal_col, privacy_col, owner = plat_rows[
            plat["platform_id"]
        ]
        assert status == plat["support_status"]
        assert status in valid_matrix_statuses
        assert owner == plat["owner"]
        br = plat["build_runtime_evidence"]
        assert br["runtime_floor"] in evidence_col
        assert br["evidence_tier"] in evidence_col
        assert br["evidence_grade"] in evidence_col
        assert plat["removal_path"]["rollback_version"] in removal_col
        assert plat["privacy_approval"]["approver_role"] in privacy_col

    # Section 5: Collector coverage
    col_sec = _extract_markdown_section(
        RUNBOOK, "## 5. Expandable but Explicit Collector Coverage"
    )
    col_rows = {
        m.group(1): m.groups()
        for m in re.finditer(
            r"^\|\s*`([^`]+)`\s*\|\s*`(true|false)`\s*\|\s*`(true|false)`\s*\|\s*`(true|false)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|$",
            col_sec,
            re.MULTILINE,
        )
    }
    assert set(col_rows) == {c["collector_id"] for c in RECEIPT["collector_coverage"]}
    for col in RECEIPT["collector_coverage"]:
        _, promoted_s, passive_s, compute_s, contract_col, disp, owner = col_rows[
            col["collector_id"]
        ]
        assert (promoted_s == "true") is col["promoted"]
        assert (passive_s == "true") is col["passive_only"]
        assert (compute_s == "true") is col["compute_opt_in"]
        assert col["supported_contract_version"] in contract_col
        assert disp == col["actual_disposition"]
        assert owner == col["owner"]

    # Section 6: Failure exit checklist & open blockers
    exit_sec = _extract_markdown_section(
        RUNBOOK, "## 6. Failure Exit Checklist & Open Blockers"
    )
    for item in RECEIPT["failure_exit_checklist"]:
        m = re.search(
            rf"^\|\s*`{re.escape(item['scenario'])}`\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*`([^`]+)`\s*\|$",
            exit_sec,
            re.MULTILINE,
        )
        assert m is not None, f"missing exit row in beta.md: {item['scenario']}"
        assert m.group(3) == item["owner"]

    for blk in RECEIPT["open_blockers"]:
        m = re.search(
            rf"^\|\s*`{re.escape(blk['blocker_id'])}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            exit_sec,
            re.MULTILINE,
        )
        assert m is not None, f"missing blocker row in beta.md: {blk['blocker_id']}"
        assert m.group(1) == blk["status"]
        assert m.group(2) == blk["owner"]
        assert m.group(3) == blk["blocking_target"]

    # Section 7 & 8: Verification matrix, runbook decision, and non-covered cases
    matrix_sec = _extract_markdown_section(RUNBOOK, "## 7. Beta Verification Matrix")
    matrix_rows = {
        m.group(1): m.groups()
        for m in re.finditer(
            r"^\|\s*`(BET-[^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|$",
            matrix_sec,
            re.MULTILINE,
        )
    }
    assert set(matrix_rows) == {c["case_id"] for c in RECEIPT["checks"]}
    for chk in RECEIPT["checks"]:
        cid, surface, exp_d, act_d, status_reason, owner = matrix_rows[chk["case_id"]]
        assert surface == chk["surface"]
        assert exp_d == chk["expected_disposition"]
        assert act_d == chk["actual_disposition"]
        assert chk["status"] in status_reason and chk["reason"] in status_reason
        assert owner == chk["owner"]

    ncc_sec = _extract_markdown_section(
        RUNBOOK, "## 8. Runbook Decision and Explicit Non-Covered Cases"
    )
    dec_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", ncc_sec
    )
    assert dec_match is not None
    assert dec_match.group(1) == RECEIPT["overall_decision"]

    app_match = re.search(r"\*\*Operational approval:\*\*\s*`(true|false)`", ncc_sec)
    assert app_match is not None
    assert (
        app_match.group(1) == "true"
    ) is RECEIPT["execution_controls"]["operational_approval_granted"]

    ncc_rows = {
        m.group(1): m.groups()
        for m in re.finditer(
            r"^\|\s*`(NCC-BETA-[^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([^|]+)\|$",
            ncc_sec,
            re.MULTILINE,
        )
    }
    assert set(ncc_rows) == {n["case_id"] for n in RECEIPT["non_covered_cases"]}
    for nc in RECEIPT["non_covered_cases"]:
        _, disp, owner, _ = ncc_rows[nc["case_id"]]
        assert disp == nc["disposition"]
        assert owner == nc["owner"]


# ---------------------------------------------------------------------------
# 3. Fixture case & promoted platform checks against parent T01 module
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check_case",
    RECEIPT["checks"],
    ids=[c["case_id"] for c in RECEIPT["checks"]],
)
def test_every_receipt_check_case_invariants(check_case: dict[str, Any]) -> None:
    assert check_case["expected_disposition"] in EV.ALLOWED_DISPOSITIONS
    assert check_case["actual_disposition"] in EV.ALLOWED_DISPOSITIONS
    assert check_case["expected_disposition"] == check_case["actual_disposition"]
    assert check_case["evidence_tier"] in EV.VALID_EVIDENCE_TIERS
    assert check_case["evidence_grade"] in EV.VALID_EVIDENCE_GRADES
    assert EV._valid_role_exists(check_case["owner"], ROOT)

    lineage = check_case["raw_lineage"]
    assert lineage["collection"] == "user_data"
    assert lineage["raw_ref_scheme"] == "raw-store://"
    assert lineage["source_evidence_preserved"] is True

    ing_dt = EV._parse_utc_iso(check_case["ingested_at"])
    assert ing_dt is not None
    if check_case["observed_at"] is not None:
        obs_dt = EV._parse_utc_iso(check_case["observed_at"])
        assert obs_dt is not None and obs_dt <= ing_dt
    else:
        assert check_case["actual_disposition"] == "not_run"

    assert check_case["mutating_endpoints_touched"] == 0
    assert check_case["cross_tenant_writes"] == 0
    assert check_case["egress_attempts"] == 0
    assert check_case["device_actions"] == 0
    assert check_case["execution_controls_set"] is False

    if "redacted_sample" in check_case:
        for val in check_case["redacted_sample"].values():
            assert val == EV.REDACTION_MARKER

    if check_case["kind"] == "negative_control":
        assert check_case["actual_disposition"] == "expected_fail_blocked"
    elif check_case["actual_disposition"] == "not_supported":
        assert len(check_case["unsupported_fields"]) > 0
        assert check_case["status"] == "unsupported"
    elif check_case["actual_disposition"] == "not_run":
        assert len(check_case["unknown_fields"]) > 0
        assert check_case["status"] == "not_run"


@pytest.mark.parametrize(
    "platform_entry",
    RECEIPT["promoted_platforms"],
    ids=[p["platform_id"] for p in RECEIPT["promoted_platforms"]],
)
def test_promoted_platform_build_runtime_removal_and_privacy_rehearsal(
    tmp_path: Path, platform_entry: dict[str, Any]
) -> None:
    pid = platform_entry["platform_id"]
    br = platform_entry["build_runtime_evidence"]
    rp = platform_entry["removal_path"]
    pa = platform_entry["privacy_approval"]

    assert br["artifact_id"] == RECEIPT["artifact"]["artifact_id"]
    assert br["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
    assert br["component_digests"] == RECEIPT["artifact"]["components"]
    assert br["verified_offline_synthetic"] is True
    assert br["native_f3_verified"] is False
    assert set(EV.CORE_BETA_COLLECTORS) <= set(br["supported_collectors"])
    assert len(br["unverified_capabilities"]) >= 1

    assert rp["clean_uninstall_verified"] is True
    assert rp["tenant_withdrawal_verified"] is True
    assert rp["rollback_version"] == EV.ALPHA_VERSION
    assert rp["rollback_artifact_digest"] == EV.ALPHA_ARTIFACT_DIGEST
    assert len(rp["removal_steps"]) >= 1

    assert pa["reconciled"] is True
    assert pa["approver_role"] == "PRIVACY_ENGINEER"
    assert pa["consent_scope"] == "passive_discovery_only"
    assert pa["compute_opt_in_separate"] is True
    assert pa["unit_records_confined_to_user_data"] is True
    assert pa["redaction_verified"] is True
    assert pa["retention_reconciled"] is True
    assert pa["operational_approval_granted"] is False

    install_root = tmp_path / f"st01-{pid}"
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network allowed")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        artifact = EV.build_immutable_beta_artifact()
        assert artifact["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
        installed = EV.install_beta_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=install_root,
            platform_id=pid,
        )
        assert installed["platform_id"] == pid
        assert installed["compute_opt_in"] is False
        assert installed["operational_approval_granted"] is False

        rehearsal = EV.rehearse_tenant_enrollment_and_withdrawal(
            install_root,
            platform_id=pid,
            tenant_id=RECEIPT["cohort_tenants"][0]["tenant_id"],
            other_tenant_id=RECEIPT["cohort_tenants"][1]["tenant_id"],
            device_uuid=RECEIPT["cohort_tenants"][0]["device_uuid"],
        )
    assert rehearsal["enrollment_rehearsed"] is True
    assert rehearsal["withdrawal_rehearsed"] is True
    assert rehearsal["withdrawal"]["uninstall"]["residual_files"] == []
    assert rehearsal["withdrawal"]["catalogs_mutated"] == 0
    assert list(install_root.rglob("*")) == []


def test_full_receipt_evaluation_and_exit_gate_simulations() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network allowed")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        artifact = EV.build_immutable_beta_artifact()
        result = EV.evaluate_beta_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=artifact["artifact_bytes"],
        )
    assert result["valid"] is True, result["violations"]
    assert result["decision"] == "verified_no_operational_approval"
    assert result["operational_approval_granted"] is False

    # Unsupported client / BYOD / unpromoted collector simulations
    adm_ok = EV.simulate_unsupported_client(
        client_version="0.2.0-beta.1+synthetic",
        platform_id="macos-apple-silicon",
        collector_id="osquery",
    )
    assert adm_ok["admitted"] is True and adm_ok["disposition"] == "observed_pass"

    adm_sunset = EV.simulate_unsupported_client(
        client_version="0.1.0-alpha.0+synthetic",
        platform_id="linux-x86_64",
        collector_id="boinc",
    )
    assert adm_sunset["admitted"] is False
    assert adm_sunset["disposition"] == "expected_fail_blocked"

    adm_byod = EV.simulate_unsupported_client(
        client_version="0.2.0-beta.0+synthetic",
        platform_id="windows-x86_64",
        collector_id="fleet",
        org_managed=False,
    )
    assert adm_byod["admitted"] is False
    assert adm_byod["disposition"] == "not_supported"

    # Failed upgrade simulation with rollback to pinned alpha digest
    upg_fail = EV.simulate_failed_upgrade(
        from_version=EV.ALPHA_VERSION,
        to_version=EV.BETA_VERSION,
        target_digest="sha256:" + ("a" * 64),
        expected_digest=RECEIPT["artifact"]["artifact_digest"],
        smoke_check_passed=True,
    )
    assert upg_fail["promotion_blocked"] is True
    assert upg_fail["disposition"] == "expected_fail_blocked"
    assert upg_fail["rollback_executed"] is True
    assert upg_fail["restored_digest"] == EV.ALPHA_ARTIFACT_DIGEST
    assert upg_fail["operational_approval_granted"] is False

    # Stale collector & retired schema simulations
    stale = EV.simulate_stale_collector(
        collector_id="foldingathome",
        collector_version="1.1.0",
        age_days=15,
    )
    assert stale["quarantined"] is True
    assert stale["disposition"] == "expected_fail_blocked"

    retired = EV.simulate_stale_collector(
        collector_id="osquery",
        collector_version="0.8.0",
        age_days=2,
        schema_retired=True,
    )
    assert retired["quarantined"] is True
    assert retired["disposition"] == "expected_fail_blocked"


# ---------------------------------------------------------------------------
# 4. Negative controls & fail-closed rejection checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "neg_case_id",
    [c["case_id"] for c in RECEIPT["checks"] if c["kind"] == "negative_control"],
)
def test_negative_control_marked_pass_blocks_receipt(neg_case_id: str) -> None:
    tampered = copy.deepcopy(RECEIPT)
    for chk in tampered["checks"]:
        if chk["case_id"] == neg_case_id:
            chk["actual_disposition"] = "observed_pass"
    res = EV.evaluate_beta_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert f"negative_control_failed:{neg_case_id}" in res["violations"]


def test_conflated_not_run_or_not_supported_with_observed_pass_blocks_receipt() -> None:
    # Inferring observed_pass from not_supported or not_run must fail closed.
    bad_ns = copy.deepcopy(RECEIPT)
    for chk in bad_ns["checks"]:
        if chk["actual_disposition"] == "not_supported":
            chk["actual_disposition"] = "observed_pass"
    res_ns = EV.evaluate_beta_receipt(bad_ns, root=ROOT)
    assert res_ns["valid"] is False
    assert res_ns["decision"] == "block"
    assert "missing_not_supported_case" in res_ns["violations"]

    bad_nr = copy.deepcopy(RECEIPT)
    for chk in bad_nr["checks"]:
        if chk["actual_disposition"] == "not_run":
            chk["actual_disposition"] = "observed_pass"
    res_nr = EV.evaluate_beta_receipt(bad_nr, root=ROOT)
    assert res_nr["valid"] is False
    assert res_nr["decision"] == "block"
    assert "missing_not_run_case" in res_nr["violations"]

    # Overriding approved-native evidence grade on an observed_pass must block.
    bad_grade = copy.deepcopy(RECEIPT)
    bad_grade["checks"][0]["evidence_grade"] = "approved-native"
    res_grade = EV.evaluate_beta_receipt(bad_grade, root=ROOT)
    assert res_grade["valid"] is False
    assert (
        f"emulator_labeled_native:{bad_grade['checks'][0]['case_id']}"
        in res_grade["violations"]
    )


def test_negative_controls_for_privacy_collections_and_artifact_security(
    tmp_path: Path,
) -> None:
    bad_receipt = copy.deepcopy(RECEIPT)
    bad_receipt["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    bad_receipt["collections_boundary"]["separate_opt_in_required_before_compute"] = False
    bad_receipt["execution_controls"]["operational_approval_granted"] = True
    bad_receipt["checks"][0]["raw_lineage"]["collection"] = "software_catalog"
    bad_receipt["checks"][1]["unknown_fields"] = ["shared.overlap"]
    bad_receipt["checks"][1]["unsupported_fields"] = ["shared.overlap"]
    bad_receipt["non_covered_cases"] = [
        n for n in bad_receipt["non_covered_cases"] if n["disposition"] == "not_run"
    ]
    res = EV.evaluate_beta_receipt(bad_receipt, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert "unit_identifiers_in_catalogs" in res["violations"]
    assert "compute_opt_in_gate_missing" in res["violations"]
    assert "execution_control_violation:operational_approval_granted" in res["violations"]
    assert f"invalid_raw_lineage:{bad_receipt['checks'][0]['case_id']}" in res["violations"]
    assert (
        f"unknown_unsupported_conflated:{bad_receipt['checks'][1]['case_id']}"
        in res["violations"]
    )
    assert "non_covered_must_cover_not_run_and_not_supported" in res["violations"]

    # Symlink extraction in beta artifact archive must fail closed.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo(name="bad-symlink")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    symlink_tar = buf.getvalue()
    with pytest.raises(EV.BetaInstallError, match="symlink_not_allowed"):
        EV.install_beta_artifact(
            symlink_tar,
            expected_digest=EV.sha256_bytes(symlink_tar),
            install_root=tmp_path / "symlink-install",
            platform_id="linux-x86_64",
        )

    # Non-synthetic rehearsal attempt must fail closed before enrollment.
    artifact = EV.build_immutable_beta_artifact()
    ok_root = tmp_path / "boundary-root"
    EV.install_beta_artifact(
        artifact["artifact_bytes"],
        expected_digest=RECEIPT["artifact"]["artifact_digest"],
        install_root=ok_root,
        platform_id="linux-x86_64",
    )
    with pytest.raises(EV.BetaBoundaryError, match="non_synthetic_tenant_blocked"):
        EV.rehearse_tenant_enrollment_and_withdrawal(
            ok_root,
            platform_id="linux-x86_64",
            tenant_id="c1111111-1111-4111-8111-111111111111",
            other_tenant_id="d2222222-2222-4222-8222-222222222222",
            device_uuid="31111111-1111-4111-8111-111111111111",
            synthetic=False,
        )
