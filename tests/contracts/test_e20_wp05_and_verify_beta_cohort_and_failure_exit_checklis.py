"""Contract tests for beta cohort and failure exit checklist (UAD-E20-WP05-T01, #1472).

Covers UAD-E20-WP05 (#1455), UAD-E20-WP05-T01 (#1472), ST01 (#1493), and ST02 (#1494):
- Builds the deterministic, reviewed, immutable synthetic beta artifact and
  verifies exact SHA-256 digests against tests/fixtures/release/e20-wp05/receipt.json.
- Verifies upstream Phase 3 (UAD-E20-WP03-T01) and Restricted Alpha (UAD-E20-WP04-T01)
  dependency gates offline.
- Rehearses fixture-tenant enrollment and withdrawal across every promoted platform,
  verifying build/runtime evidence, support status, removal path, reconciled privacy
  approval, redaction, and clean uninstall with zero live network or subprocesses.
- Simulates unsupported clients, failed upgrades with rollback, and stale collectors.
- Evaluates fail-closed negative and boundary controls (failed negative controls,
  BYOD/unqualified collector promotion, privacy/catalog leak, digest tamper, stale
  evidence, enabled execution controls).
- Independently compares docs/release/beta.md against receipt.json, including
  unknown, unsupported, rejected, and deferred cases.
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
PHASE_THREE_RECEIPT_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e20-wp03" / "receipt.json"
)
ALPHA_RECEIPT_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e20-wp04" / "receipt.json"
)
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis.py"
)


def _load_module(module_name: str, path: Path) -> Any:
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_module(
    "e20_wp05_and_verify_beta_cohort_and_failure_exit_checklis",
    EVAL_PATH,
)
_P3_TEST_MOD = _load_module(
    "e20_wp05_dep_phase_three",
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py",
)
_ALPHA_EVAL_MOD = _load_module(
    "e20_wp05_dep_alpha",
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp04_and_verify_restricted_alpha_release_checklist.py",
)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Immutable artifact reproducibility & full receipt verification ------


def test_immutable_beta_artifact_is_reproducible_and_receipt_verifies() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network allowed")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        build_a = ev.build_immutable_beta_artifact()
        build_b = ev.build_immutable_beta_artifact()
        assert build_a["artifact_bytes"] == build_b["artifact_bytes"]
        assert build_a["artifact_digest"] == build_b["artifact_digest"]
        assert build_a["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
        assert build_a["component_digests"] == RECEIPT["artifact"]["components"]

        result = ev.evaluate_beta_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=build_a["artifact_bytes"],
        )
    assert result["valid"] is True, result["violations"]
    assert result["decision"] == "verified_no_operational_approval"
    assert result["operational_approval_granted"] is False
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_beta_cohort_and_exit_verified_no_operational_approval"
    )


def test_upstream_phase_three_and_alpha_dependency_gates_pass_offline() -> None:
    p3_receipt = json.loads(PHASE_THREE_RECEIPT_PATH.read_text(encoding="utf-8"))
    p3_gate = _P3_TEST_MOD.evaluate_phase_three_receipt(copy.deepcopy(p3_receipt))
    assert p3_gate["decision"] == "verified_no_operational_approval", p3_gate["violations"]

    alpha_receipt = json.loads(ALPHA_RECEIPT_PATH.read_text(encoding="utf-8"))
    alpha_gate = _ALPHA_EVAL_MOD.evaluate_alpha_receipt(
        copy.deepcopy(alpha_receipt), root=ROOT
    )
    assert alpha_gate["valid"] is True, alpha_gate["violations"]
    assert alpha_gate["decision"] == "verified_no_operational_approval"
    assert alpha_gate["operational_approval_granted"] is False


# --- 2. Promoted platforms: install, tenant enrollment/withdrawal, removal --


@pytest.mark.parametrize(
    "platform_entry",
    RECEIPT["promoted_platforms"],
    ids=[p["platform_id"] for p in RECEIPT["promoted_platforms"]],
)
def test_promoted_platform_rehearsal_privacy_and_removal_path(
    tmp_path: Path, platform_entry: dict[str, Any]
) -> None:
    pid = platform_entry["platform_id"]
    br = platform_entry["build_runtime_evidence"]
    rp = platform_entry["removal_path"]
    pa = platform_entry["privacy_approval"]

    assert br["verified_offline_synthetic"] is True
    assert br["native_f3_verified"] is False
    assert br["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
    assert rp["clean_uninstall_verified"] is True
    assert rp["tenant_withdrawal_verified"] is True
    assert rp["rollback_artifact_digest"] == ev.ALPHA_ARTIFACT_DIGEST
    assert pa["reconciled"] is True
    assert pa["approver_role"] == "PRIVACY_ENGINEER"
    assert pa["operational_approval_granted"] is False

    artifact = ev.build_immutable_beta_artifact()
    supported_ids = [p["platform_id"] for p in RECEIPT["promoted_platforms"]]
    install_root = tmp_path / f"beta-{pid}"

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no network allowed")
    ):
        installed = ev.install_beta_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=install_root,
            platform_id=pid,
            supported_platforms=supported_ids,
        )
        assert installed["platform_id"] == pid
        assert installed["organization_managed_only"] is True
        assert installed["passive_discovery_only"] is True
        assert installed["compute_opt_in"] is False
        assert installed["operational_approval_granted"] is False
        assert "beta-release-manifest.json" in installed["installed_files"]

        # Boundary checks must fail closed while installed.
        with pytest.raises(ev.BetaBoundaryError, match="byod_device_excluded_per_2a"):
            ev.rehearse_tenant_enrollment_and_withdrawal(
                install_root,
                platform_id=pid,
                tenant_id="c1111111-1111-4111-8111-111111111111",
                other_tenant_id="d2222222-2222-4222-8222-222222222222",
                device_uuid="31111111-1111-4111-8111-111111111111",
                org_managed=False,
            )
        with pytest.raises(ev.BetaBoundaryError, match="explicit_opt_in_required"):
            ev.rehearse_tenant_enrollment_and_withdrawal(
                install_root,
                platform_id=pid,
                tenant_id="c1111111-1111-4111-8111-111111111111",
                other_tenant_id="d2222222-2222-4222-8222-222222222222",
                device_uuid="31111111-1111-4111-8111-111111111111",
                consent_opt_in=False,
            )
        with pytest.raises(ev.BetaBoundaryError, match="compute_opt_in_requires_separate_grant"):
            ev.rehearse_tenant_enrollment_and_withdrawal(
                install_root,
                platform_id=pid,
                tenant_id="c1111111-1111-4111-8111-111111111111",
                other_tenant_id="d2222222-2222-4222-8222-222222222222",
                device_uuid="31111111-1111-4111-8111-111111111111",
                compute_opt_in=True,
            )
        with pytest.raises(ev.BetaBoundaryError, match="cross_tenant_enrollment_access_blocked"):
            ev.rehearse_tenant_enrollment_and_withdrawal(
                install_root,
                platform_id=pid,
                tenant_id="c1111111-1111-4111-8111-111111111111",
                other_tenant_id="d2222222-2222-4222-8222-222222222222",
                device_uuid="31111111-1111-4111-8111-111111111111",
                attempt_cross_tenant=True,
            )
        with pytest.raises(ev.BetaBoundaryError, match="unit_identifier_rejected_from_catalog"):
            ev.rehearse_tenant_enrollment_and_withdrawal(
                install_root,
                platform_id=pid,
                tenant_id="c1111111-1111-4111-8111-111111111111",
                other_tenant_id="d2222222-2222-4222-8222-222222222222",
                device_uuid="31111111-1111-4111-8111-111111111111",
                attempt_catalog_unit_leak=True,
            )

        rehearsal = ev.rehearse_tenant_enrollment_and_withdrawal(
            install_root,
            platform_id=pid,
            tenant_id="c1111111-1111-4111-8111-111111111111",
            other_tenant_id="d2222222-2222-4222-8222-222222222222",
            device_uuid="31111111-1111-4111-8111-111111111111",
        )

    assert rehearsal["enrollment_rehearsed"] is True
    assert rehearsal["withdrawal_rehearsed"] is True
    redacted = rehearsal["redacted_enrollment"]
    assert redacted["collection"] == "user_data"
    assert redacted["organization_managed"] is True
    assert redacted["compute_opt_in"] is False
    assert redacted["unknown_fields"] == [f"{pid}.native_f3_hardware_attestation"]
    for field in (
        "hardware_serial",
        "board_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
        "user_email",
        "authorization_header",
        "device_local_secret",
        "raw_payload",
    ):
        assert redacted[field] == ev.REDACTION_MARKER

    withdrawal = rehearsal["withdrawal"]
    assert withdrawal["consent_state_after_withdrawal"] == "revoked"
    assert withdrawal["deletion_tombstone_recorded"] is True
    assert withdrawal["catalogs_mutated"] == 0
    assert withdrawal["cross_tenant_writes"] == 0
    assert withdrawal["uninstall"]["uninstalled"] is True
    assert withdrawal["uninstall"]["residual_files"] == []
    assert list(install_root.rglob("*")) == []


# --- 3. Simulations: unsupported clients, failed upgrade, stale collectors --


def test_simulate_unsupported_client_scenarios() -> None:
    ok = ev.simulate_unsupported_client(
        client_version="0.2.0-beta.0+synthetic",
        platform_id="linux-x86_64",
        collector_id="boinc",
        org_managed=True,
    )
    assert ok["admitted"] is True
    assert ok["disposition"] == "observed_pass"
    assert ok["exit_triggered"] is False

    byod = ev.simulate_unsupported_client(
        client_version="0.2.0-beta.0+synthetic",
        platform_id="linux-x86_64",
        collector_id="boinc",
        org_managed=False,
    )
    assert byod["admitted"] is False
    assert byod["disposition"] == "not_supported"
    assert byod["exit_triggered"] is True
    assert "enrollment.byod_unmanaged_device" in byod["unsupported_fields"]

    unsup_platform = ev.simulate_unsupported_client(
        client_version="0.2.0-beta.0+synthetic",
        platform_id="android",
        collector_id="boinc",
    )
    assert unsup_platform["admitted"] is False
    assert unsup_platform["disposition"] == "not_supported"
    assert unsup_platform["exit_triggered"] is True

    unsup_collector = ev.simulate_unsupported_client(
        client_version="0.2.0-beta.0+synthetic",
        platform_id="macos-apple-silicon",
        collector_id="apple-mdm",
    )
    assert unsup_collector["admitted"] is False
    assert unsup_collector["disposition"] == "not_supported"
    assert unsup_collector["exit_triggered"] is True

    unsup_version = ev.simulate_unsupported_client(
        client_version="0.0.9-unsupported",
        platform_id="windows-x86_64",
        collector_id="osquery",
    )
    assert unsup_version["admitted"] is False
    assert unsup_version["disposition"] == "expected_fail_blocked"
    assert unsup_version["exit_triggered"] is True
    assert "client_version.0.0.9-unsupported" in unsup_version["unknown_fields"]


def test_simulate_failed_upgrade_and_rollback_scenarios() -> None:
    expected_digest = RECEIPT["artifact"]["artifact_digest"]
    ok = ev.simulate_failed_upgrade(
        from_version=ev.ALPHA_VERSION,
        to_version=ev.BETA_VERSION,
        target_digest=expected_digest,
        expected_digest=expected_digest,
        smoke_check_passed=True,
    )
    assert ok["promotion_blocked"] is False
    assert ok["disposition"] == "observed_pass"
    assert ok["rollback_executed"] is False

    bad_digest = ev.simulate_failed_upgrade(
        from_version=ev.ALPHA_VERSION,
        to_version=ev.BETA_VERSION,
        target_digest="sha256:" + ("f" * 64),
        expected_digest=expected_digest,
        smoke_check_passed=True,
        rollback_digest=ev.ALPHA_ARTIFACT_DIGEST,
        schema_compatible=True,
    )
    assert bad_digest["promotion_blocked"] is True
    assert bad_digest["exit_triggered"] is True
    assert bad_digest["disposition"] == "expected_fail_blocked"
    assert bad_digest["reason"] == "upgrade_digest_mismatch"
    assert bad_digest["rollback_executed"] is True
    assert bad_digest["rollback_action"] == "app_rollback_to_pinned_compatible_digest"
    assert bad_digest["restored_digest"] == ev.ALPHA_ARTIFACT_DIGEST
    assert bad_digest["operational_approval_granted"] is False

    smoke_fail = ev.simulate_failed_upgrade(
        from_version=ev.ALPHA_VERSION,
        to_version=ev.BETA_VERSION,
        target_digest=expected_digest,
        expected_digest=expected_digest,
        smoke_check_passed=False,
        rollback_digest=ev.ALPHA_ARTIFACT_DIGEST,
        schema_compatible=False,
    )
    assert smoke_fail["promotion_blocked"] is True
    assert smoke_fail["disposition"] == "expected_fail_blocked"
    assert smoke_fail["reason"] == "upgrade_smoke_check_failed"
    assert smoke_fail["rollback_action"] == "app_rollback_and_verified_backup_restore"
    assert smoke_fail["reconciled_counts"] == {
        "user_data": 12,
        "hardware_catalog": 5,
        "software_catalog": 8,
    }


def test_simulate_stale_collector_boundary_and_quarantine() -> None:
    boundary_ok = ev.simulate_stale_collector(
        collector_id="fleet",
        collector_version="1.1.0",
        age_days=14,
    )
    assert boundary_ok["quarantined"] is False
    assert boundary_ok["exit_triggered"] is False
    assert boundary_ok["disposition"] == "observed_pass"

    stale = ev.simulate_stale_collector(
        collector_id="fleet",
        collector_version="1.1.0",
        age_days=15,
    )
    assert stale["quarantined"] is True
    assert stale["exit_triggered"] is True
    assert stale["promotion_blocked"] is True
    assert stale["disposition"] == "expected_fail_blocked"
    assert stale["reason"] == "stale_collector_window_exceeded"

    retired = ev.simulate_stale_collector(
        collector_id="boinc",
        collector_version="0.9.0",
        age_days=1,
        schema_retired=True,
    )
    assert retired["quarantined"] is True
    assert retired["disposition"] == "expected_fail_blocked"
    assert retired["reason"] == "retired_collector_schema_blocked"

    ext = ev.simulate_stale_collector(
        collector_id="android",
        collector_version="1.1.0",
        age_days=0,
    )
    assert ext["quarantined"] is True
    assert ext["disposition"] == "not_supported"


# --- 4. Install/uninstall negative & archive security cases -----------------


def test_install_rejects_tamper_unsupported_dirty_root_and_traversal(
    tmp_path: Path,
) -> None:
    artifact = ev.build_immutable_beta_artifact()
    with pytest.raises(ev.BetaInstallError, match="artifact_digest_mismatch"):
        ev.install_beta_artifact(
            artifact["artifact_bytes"] + b"tamper",
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=tmp_path / "tampered",
            platform_id="linux-x86_64",
        )

    with pytest.raises(ev.BetaInstallError, match="unsupported_platform"):
        ev.install_beta_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=tmp_path / "android",
            platform_id="android",
        )

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "leftover.txt").write_text("residual", encoding="utf-8")
    with pytest.raises(ev.BetaInstallError, match="install_root_not_fresh"):
        ev.install_beta_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=dirty,
            platform_id="linux-x86_64",
        )

    with pytest.raises(ev.BetaInstallError, match="not_installed"):
        ev.uninstall_beta_artifact(tmp_path / "missing")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        payload = b"evil-traversal-test"
        info = tarfile.TarInfo(name="../escape.txt")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    evil_bytes = buf.getvalue()
    with pytest.raises(ev.BetaInstallError, match="path_traversal_blocked"):
        ev.install_beta_artifact(
            evil_bytes,
            expected_digest=ev.sha256_bytes(evil_bytes),
            install_root=tmp_path / "traversal",
            platform_id="linux-x86_64",
        )


# --- 5. Fail-closed receipt negative & boundary cases -----------------------


@pytest.mark.parametrize(
    "neg_id",
    [
        "BET-08-NEG-UNSUPPORTED-CLIENT-BLOCKED",
        "BET-09-NEG-FAILED-UPGRADE-ROLLBACK-TRIGGERED",
        "BET-10-NEG-STALE-COLLECTOR-EXIT-TRIGGERED",
        "BET-11-NEG-CATALOG-LEAK-CROSS-TENANT-AND-COMPUTE-BLOCKED",
    ],
)
def test_failed_negative_control_blocks_receipt(neg_id: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    for chk in broken["checks"]:
        if chk["case_id"] == neg_id:
            chk["actual_disposition"] = "observed_pass"
    res = ev.evaluate_beta_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert f"negative_control_failed:{neg_id}" in res["violations"]


def test_promoted_platform_missing_evidence_removal_or_privacy_blocks() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["promoted_platforms"][0]["build_runtime_evidence"]["native_f3_verified"] = True
    broken["promoted_platforms"][1]["removal_path"]["tenant_withdrawal_verified"] = False
    broken["promoted_platforms"][2]["privacy_approval"]["reconciled"] = False
    broken["promoted_platforms"][2]["privacy_approval"]["operational_approval_granted"] = True
    res = ev.evaluate_beta_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert "provisional_native_claimed_verified:linux-x86_64" in res["violations"]
    assert "removal_withdrawal_not_verified:macos-apple-silicon" in res["violations"]
    assert "privacy_approval_not_reconciled:windows-x86_64" in res["violations"]
    assert "privacy_granted_operational_approval:windows-x86_64" in res["violations"]


def test_unqualified_collector_byod_tenant_and_missing_exit_gate_block() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["collector_coverage"][4]["promoted"] = True  # apple-mdm
    broken["cohort_tenants"][0]["organization_managed"] = False
    broken["cohort_tenants"][0]["withdrawal_rehearsed"] = False
    broken["failure_exit_checklist"] = [
        item
        for item in broken["failure_exit_checklist"]
        if item["scenario"] != "stale_collector"
    ]
    res = ev.evaluate_beta_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert "unqualified_expandable_collector_promoted:apple-mdm" in res["violations"]
    assert "byod_or_unmanaged_cohort_tenant:tenant-beta-synthetic-01" in res["violations"]
    assert "cohort_tenant_withdrawal_not_rehearsed:tenant-beta-synthetic-01" in res["violations"]
    assert "missing_exit_scenario:stale_collector" in res["violations"]


def test_digest_tamper_and_stale_evidence_block_receipt() -> None:
    artifact = ev.build_immutable_beta_artifact()
    res_art = ev.evaluate_beta_receipt(
        copy.deepcopy(RECEIPT),
        root=ROOT,
        artifact_bytes=artifact["artifact_bytes"] + b"x",
    )
    assert res_art["valid"] is False
    assert "artifact_digest_mismatch" in res_art["violations"]

    stale = copy.deepcopy(RECEIPT)
    stale["evidence_age_days"] = 31
    res_stale = ev.evaluate_beta_receipt(stale, root=ROOT)
    assert res_stale["valid"] is False
    assert "stale_or_invalid_evidence" in res_stale["violations"]

    tampered_input = copy.deepcopy(RECEIPT)
    tampered_input["input_digests"]["docs/release/alpha.md"] = "sha256:" + ("ab" * 32)
    res_input = ev.evaluate_beta_receipt(tampered_input, root=ROOT)
    assert res_input["valid"] is False
    assert "digest_mismatch:docs/release/alpha.md" in res_input["violations"]


@pytest.mark.parametrize(
    "flag",
    [
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "live_workload_execution_allowed",
        "production_records_allowed",
        "mutating_endpoints_allowed",
        "byod_allowed",
    ],
)
def test_enabled_execution_control_blocks_receipt(flag: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["execution_controls"][flag] = True
    res = ev.evaluate_beta_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert f"execution_control_violation:{flag}" in res["violations"]


def test_boundary_violations_block_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    broken["checks"][0]["cross_tenant_writes"] = 1
    broken["checks"][0]["raw_lineage"]["collection"] = "hardware_catalog"
    broken["checks"][6]["unknown_fields"] = ["collector.apple-mdm"]
    broken["open_blockers"] = []
    broken["non_covered_cases"] = []
    res = ev.evaluate_beta_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert "unit_identifiers_in_catalogs" in res["violations"]
    assert "cross_tenant_write_nonzero:BET-01-LINUX-X86_64-PROMOTED-LIFECYCLE" in res["violations"]
    assert "invalid_raw_lineage:BET-01-LINUX-X86_64-PROMOTED-LIFECYCLE" in res["violations"]
    assert (
        "unknown_unsupported_conflated:BET-07-UNSUPPORTED-EXPANDABLE-COLLECTORS-AND-BYOD-SEPARATE"
        in res["violations"]
    )
    assert "missing_open_blockers" in res["violations"]
    assert "missing_non_covered_cases" in res["violations"]


# --- 6. Independent runbook vs receipt comparison (ST01) ------------------


def test_runbook_decision_digests_platforms_collectors_and_outcomes_match_receipt() -> None:
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", RUNBOOK
    )
    assert decision_match is not None
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    approval_match = re.search(
        r"\*\*Operational approval:\*\*\s*`(true|false)`", RUNBOOK
    )
    assert approval_match is not None
    assert (
        approval_match.group(1) == "true"
    ) is RECEIPT["execution_controls"]["operational_approval_granted"]

    for disp in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"`{disp}`" in RUNBOOK

    assert RECEIPT["version"] in RUNBOOK
    assert RECEIPT["artifact"]["artifact_id"] in RUNBOOK
    assert RECEIPT["artifact"]["artifact_digest"] in RUNBOOK
    for comp_digest in RECEIPT["artifact"]["components"].values():
        assert comp_digest in RUNBOOK

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert expected_sha in RUNBOOK, f"digest missing in runbook for {rel_path}"

    for plat in RECEIPT["promoted_platforms"]:
        assert f"`{plat['platform_id']}`" in RUNBOOK
        assert plat["support_status"] in RUNBOOK
        assert plat["owner"] in RUNBOOK
        assert plat["privacy_approval"]["approver_role"] in RUNBOOK

    for col in RECEIPT["collector_coverage"]:
        assert f"`{col['collector_id']}`" in RUNBOOK
        assert col["owner"] in RUNBOOK

    for exit_item in RECEIPT["failure_exit_checklist"]:
        assert f"`{exit_item['scenario']}`" in RUNBOOK
        assert exit_item["owner"] in RUNBOOK

    for blk in RECEIPT["open_blockers"]:
        assert f"`{blk['blocker_id']}`" in RUNBOOK
        assert blk["owner"] in RUNBOOK

    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    for case_id, check in by_id.items():
        pattern = re.compile(
            rf"\|\s*`{re.escape(case_id)}`\s*\|\s*`([^`]+)`\s*\|\s*"
            rf"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|"
        )
        m = pattern.search(RUNBOOK)
        assert m is not None, f"missing or malformed matrix row in runbook: {case_id}"
        assert m.group(1) == check["surface"]
        assert m.group(2) == check["expected_disposition"]
        assert m.group(3) == check["actual_disposition"]
        assert check["status"] in m.group(4) and check["reason"] in m.group(4)
        assert m.group(5) == check["owner"]

    # Confirm unknown, unsupported, rejected, and deferred cases exist in both.
    assert by_id["BET-05-EXPLICIT-UNKNOWNS-AND-REDACTION-PRESERVED"]["unknown_fields"]
    assert (
        by_id["BET-07-UNSUPPORTED-EXPANDABLE-COLLECTORS-AND-BYOD-SEPARATE"][
            "actual_disposition"
        ]
        == "not_supported"
    )
    assert (
        by_id["BET-08-NEG-UNSUPPORTED-CLIENT-BLOCKED"]["actual_disposition"]
        == "expected_fail_blocked"
    )
    assert (
        by_id["BET-12-NATIVE-F3-HOST-LAB-AND-LIVE-POSTGRES-DEFERRED"][
            "actual_disposition"
        ]
        == "not_run"
    )

    for item in RECEIPT["non_covered_cases"]:
        cid = item["case_id"]
        nc_match = re.search(
            rf"\|\s*`{re.escape(cid)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            RUNBOOK,
        )
        assert nc_match is not None, f"missing non_covered row: {cid}"
        assert nc_match.group(1) == item["disposition"]
        assert nc_match.group(2) == item["owner"]


def test_runbook_links_resolve_and_no_secrets_present() -> None:
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", RUNBOOK):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), target

    for marker in ev.SECRET_PATTERNS:
        assert marker not in RUNBOOK
