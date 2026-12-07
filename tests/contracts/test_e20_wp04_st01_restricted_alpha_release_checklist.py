"""Contract tests for UAD-E20-WP04-T01-ST01: restricted alpha release checklist (#1491).

Independently compares docs/release/alpha.md against tests/fixtures/release/e20-wp04/receipt.json
and exercises every positive, unknown, unsupported, deferred, and negative-control scenario
against the parent UAD-E20-WP04-T01 (#1471) evaluator and artifact harness.

Python 3.12+ standard library + pytest only. 100% offline, synthetic data only.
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
DOC_PATH = ROOT / "docs" / "release" / "alpha.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp04" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp04_and_verify_restricted_alpha_release_checklist.py"
)


def _load_parent_module(module_name: str, path: Path) -> Any:
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_module(
    "e20_wp04_and_verify_restricted_alpha_release_checklist",
    EVAL_PATH,
)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def compare_runbook_with_receipt(
    runbook_text: str, receipt: dict[str, Any]
) -> list[str]:
    """Independently compare docs/release/alpha.md claims against receipt.json."""
    mismatches: list[str] = []

    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`",
        runbook_text,
    )
    if decision_match is None:
        mismatches.append("missing_runbook_decision")
    elif decision_match.group(1) != receipt.get("overall_decision"):
        mismatches.append(
            f"overall_decision_mismatch:{decision_match.group(1)}!={receipt.get('overall_decision')}"
        )

    approval_match = re.search(
        r"\*\*Operational approval:\*\*\s*`(true|false)`", runbook_text
    )
    expected_approval = bool(
        receipt.get("execution_controls", {}).get("operational_approval_granted")
    )
    if approval_match is None:
        mismatches.append("missing_operational_approval_flag")
    elif (approval_match.group(1) == "true") is not expected_approval:
        mismatches.append("operational_approval_mismatch")
    elif expected_approval:
        mismatches.append("operational_approval_must_be_false")

    for disp in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        if f"`{disp}`" not in runbook_text:
            mismatches.append(f"missing_disposition_doc:{disp}")

    artifact = receipt.get("artifact", {})
    for token_name, token_val in (
        ("version", receipt.get("version", "")),
        ("artifact_id", artifact.get("artifact_id", "")),
        ("artifact_digest", artifact.get("artifact_digest", "")),
    ):
        if not token_val or token_val not in runbook_text:
            mismatches.append(f"missing_artifact_token:{token_name}")

    for comp, comp_sha in artifact.get("components", {}).items():
        if comp_sha not in runbook_text:
            mismatches.append(f"missing_component_digest:{comp}")

    for rel_path, sha_val in receipt.get("input_digests", {}).items():
        if rel_path not in runbook_text or sha_val not in runbook_text:
            mismatches.append(f"missing_pinned_input:{rel_path}")

    for plat in receipt.get("supported_platforms", []):
        pid = plat["platform_id"]
        plat_row = re.search(
            rf"\|\s*`{re.escape(pid)}`\s*\|\s*[^|]+\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*[^|]+\|\s*`([^`]+)`\s*\|",
            runbook_text,
        )
        if plat_row is None:
            mismatches.append(f"missing_platform_row:{pid}")
            continue
        if plat_row.group(1) != plat["support_status"]:
            mismatches.append(f"platform_status_mismatch:{pid}")
        if (plat_row.group(2) == "true") is not bool(plat["install_uninstall_verified"]):
            mismatches.append(f"platform_install_mismatch:{pid}")
        if (plat_row.group(3) == "true") is not bool(plat["native_f3_verified"]):
            mismatches.append(f"platform_f3_mismatch:{pid}")
        if plat_row.group(4) != plat["owner"]:
            mismatches.append(f"platform_owner_mismatch:{pid}")

    for cap in receipt.get("provisional_capabilities", []):
        cid = cap["capability_id"]
        cap_row = re.search(
            rf"\|\s*`{re.escape(cid)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            runbook_text,
        )
        if cap_row is None:
            mismatches.append(f"missing_provisional_row:{cid}")
            continue
        if cap_row.group(2) != "false" or cap.get("verified") is not False:
            mismatches.append(f"provisional_verified_claimed:{cid}")
        if cap_row.group(3) != cap["actual_disposition"]:
            mismatches.append(f"provisional_disposition_mismatch:{cid}")
        if cap_row.group(4) != cap["owner"]:
            mismatches.append(f"provisional_owner_mismatch:{cid}")
        if cap_row.group(5) != cap["blocker_ref"]:
            mismatches.append(f"provisional_blocker_mismatch:{cid}")

    for blk in receipt.get("open_blockers", []):
        bid = blk["blocker_id"]
        blk_row = re.search(
            rf"\|\s*`{re.escape(bid)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            runbook_text,
        )
        if blk_row is None:
            mismatches.append(f"missing_blocker_row:{bid}")
            continue
        if blk_row.group(1) != blk["status"]:
            mismatches.append(f"blocker_status_mismatch:{bid}")
        if blk_row.group(2) != blk["owner"]:
            mismatches.append(f"blocker_owner_mismatch:{bid}")
        if blk_row.group(3) != blk["blocking_target"]:
            mismatches.append(f"blocker_target_mismatch:{bid}")

    for chk in receipt.get("checks", []):
        cid = chk["case_id"]
        row_match = re.search(
            rf"\|\s*`{re.escape(cid)}`\s*\|\s*`([^`]+)`\s*\|\s*"
            rf"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|",
            runbook_text,
        )
        if row_match is None:
            mismatches.append(f"missing_check_row:{cid}")
            continue
        if row_match.group(1) != chk["surface"]:
            mismatches.append(f"check_surface_mismatch:{cid}")
        if row_match.group(2) != chk["expected_disposition"]:
            mismatches.append(f"check_expected_mismatch:{cid}")
        if row_match.group(3) != chk["actual_disposition"]:
            mismatches.append(f"check_actual_mismatch:{cid}")
        if chk["status"] not in row_match.group(4) or chk["reason"] not in row_match.group(4):
            mismatches.append(f"check_status_or_reason_mismatch:{cid}")
        if row_match.group(5) != chk["owner"]:
            mismatches.append(f"check_owner_mismatch:{cid}")

    for item in receipt.get("non_covered_cases", []):
        nc_id = item["case_id"]
        nc_match = re.search(
            rf"\|\s*`{re.escape(nc_id)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            runbook_text,
        )
        if nc_match is None:
            mismatches.append(f"missing_non_covered_row:{nc_id}")
            continue
        if nc_match.group(1) != item["disposition"]:
            mismatches.append(f"non_covered_disposition_mismatch:{nc_id}")
        if nc_match.group(2) != item["owner"]:
            mismatches.append(f"non_covered_owner_mismatch:{nc_id}")

    return mismatches


# --- 1. ST01 runbook vs receipt independent comparison ----------------------


def test_st01_runbook_matches_receipt_with_zero_mismatches() -> None:
    mismatches = compare_runbook_with_receipt(RUNBOOK, RECEIPT)
    assert mismatches == []
    assert "UAD-E20-WP04-T01-ST01" in RECEIPT["subtasks"]
    assert "#1491" in RUNBOOK
    assert "ST01" in RUNBOOK
    assert "observed_pass` is never inferred from `not_run` or `not_supported`" in RUNBOOK


def test_st01_runbook_distinguishes_observed_pass_not_run_not_supported_and_unknown() -> None:
    checks_by_id = {chk["case_id"]: chk for chk in RECEIPT["checks"]}

    # Unknown fields on in-scope platforms remain explicit (ALP-04).
    unknown_case = checks_by_id["ALP-04-OFFLINE-DENIED-PATHS-AND-REDACTION"]
    assert unknown_case["status"] == "partial"
    assert unknown_case["unknown_fields"] == [
        "linux-x86_64.privileged_sensor_probe",
        "macos-apple-silicon.tcc_full_disk_scope",
        "windows-x86_64.wmi_restricted_namespace",
    ]
    assert unknown_case["unsupported_fields"] == []
    for unknown_field in unknown_case["unknown_fields"]:
        assert unknown_field in RUNBOOK

    # Unsupported platforms/actions stay not_supported and separate from unknown (ALP-06).
    unsupported_case = checks_by_id["ALP-06-UNSUPPORTED-MOBILE-AND-COMPUTE-SEPARATE"]
    assert unsupported_case["expected_disposition"] == "not_supported"
    assert unsupported_case["actual_disposition"] == "not_supported"
    assert unsupported_case["status"] == "unsupported"
    assert unsupported_case["unknown_fields"] == []
    assert unsupported_case["unsupported_fields"] == [
        "platform.android_enterprise",
        "platform.ios_mdm",
        "compute.workload_execution",
    ]
    for unsup_field in unsupported_case["unsupported_fields"]:
        assert unsup_field in RUNBOOK

    # Deferred cases stay not_run and are never coerced to observed_pass (ALP-10).
    deferred_case = checks_by_id["ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED"]
    assert deferred_case["expected_disposition"] == "not_run"
    assert deferred_case["actual_disposition"] == "not_run"
    assert deferred_case["status"] == "not_run"
    assert deferred_case["observed_at"] is None
    assert deferred_case["unknown_fields"] == [
        "runtime.native_f3_lab_hosts",
        "runtime.live_postgres_partition_rls",
    ]


@pytest.mark.parametrize(
    "check",
    RECEIPT["checks"],
    ids=[chk["case_id"] for chk in RECEIPT["checks"]],
)
def test_every_receipt_check_row_is_valid_and_reflected_in_runbook(
    check: dict[str, Any],
) -> None:
    assert check["raw_lineage"]["collection"] == "user_data"
    assert check["raw_lineage"]["source_evidence_preserved"] is True
    assert check["mutating_endpoints_touched"] == 0
    assert check["cross_tenant_writes"] == 0
    assert check["egress_attempts"] == 0
    assert check["device_actions"] == 0
    assert check["execution_controls_set"] is False
    assert (ROOT / "prompts" / "roles" / f"{check['owner']}.md").is_file()
    assert not (set(check["unknown_fields"]) & set(check["unsupported_fields"]))

    if check["kind"] == "positive":
        assert check["expected_disposition"] == "observed_pass"
        assert check["actual_disposition"] == "observed_pass"
    elif check["kind"] == "negative_control":
        assert check["expected_disposition"] == "expected_fail_blocked"
        assert check["actual_disposition"] == "expected_fail_blocked"
        assert check["status"] == "refused"
    elif check["kind"] == "out_of_scope":
        assert check["actual_disposition"] == "not_supported"
        assert check["unsupported_fields"]
    elif check["kind"] == "deferred":
        assert check["actual_disposition"] == "not_run"

    assert f"`{check['case_id']}`" in RUNBOOK


def test_runbook_relative_links_and_redaction_hygiene() -> None:
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", RUNBOOK):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken runbook link: {target}"
        assert str(resolved).startswith(str(ROOT)), target

    serialized_receipt = json.dumps(RECEIPT)
    for marker in ev.SECRET_PATTERNS:
        assert marker not in RUNBOOK
        assert marker not in serialized_receipt

    for field in ev.REDACTED_FIELD_NAMES:
        assert field in RUNBOOK
        assert field in RECEIPT["redaction_policy"]["redacted_fields"]

    for tester in RECEIPT["opt_in_testers"]:
        assert tester["synthetic"] is True
        assert tester["consent_opt_in"] is True
        assert tester["compute_opt_in"] is False
        assert tester["user_email"] == ev.REDACTION_MARKER
        assert tester["enroll_secret"] == ev.REDACTION_MARKER


# --- 2. Offline parent T01 harness & artifact evaluation --------------------


def test_parent_evaluator_accepts_receipt_with_reproducible_artifact_offline() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        artifact = ev.build_immutable_alpha_artifact()
        assert artifact["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
        assert artifact["component_digests"] == RECEIPT["artifact"]["components"]

        result = ev.evaluate_alpha_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=artifact["artifact_bytes"],
        )

    assert result["valid"] is True, result["violations"]
    assert result["decision"] == "verified_no_operational_approval"
    assert result["operational_approval_granted"] is False
    assert result["violations"] == []


@pytest.mark.parametrize(
    "platform_entry",
    RECEIPT["supported_platforms"],
    ids=[plat["platform_id"] for plat in RECEIPT["supported_platforms"]],
)
def test_parent_install_exercise_redaction_and_uninstall_per_platform(
    tmp_path: Path, platform_entry: dict[str, Any]
) -> None:
    platform_id = platform_entry["platform_id"]
    artifact = ev.build_immutable_alpha_artifact()
    install_root = tmp_path / f"st01-{platform_id}"

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("offline only")
    ):
        installed = ev.install_alpha_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=install_root,
            platform_id=platform_id,
        )
        assert installed["passive_discovery_only"] is True
        assert installed["compute_opt_in"] is False
        assert installed["operational_approval_granted"] is False

        outcome = ev.exercise_offline_and_denied_paths(
            install_root,
            platform_id=platform_id,
            tenant_id="a1111111-1111-4111-8111-111111111111",
            other_tenant_id="b2222222-2222-4222-8222-222222222222",
            device_uuid="11111111-1111-4111-8111-111111111111",
        )
        assert outcome["offline_only"] is True
        assert outcome["egress_attempts"] == 0
        assert outcome["workload_action_calls"] == 0
        assert outcome["cross_tenant_writes"] == 0
        assert outcome["redacted_evidence"]["unknown_fields"] == [
            f"{platform_id}.privileged_sensor_probe"
        ]

        uninstalled = ev.uninstall_alpha_artifact(install_root)
    assert uninstalled["uninstalled"] is True
    assert uninstalled["residual_files"] == []


# --- 3. Negative controls & fail-closed divergence checks -------------------


@pytest.mark.parametrize(
    "neg_case_id",
    [
        "ALP-07-NEG-ARTIFACT-DIGEST-TAMPER-BLOCKED",
        "ALP-08-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED",
        "ALP-09-NEG-PROVISIONAL-VERIFIED-OR-COMPUTE-OPT-IN-BLOCKED",
    ],
)
@pytest.mark.parametrize("bad_disposition", ["observed_pass", "not_run"])
def test_negative_control_must_fail_closed(
    neg_case_id: str, bad_disposition: str
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    for chk in tampered["checks"]:
        if chk["case_id"] == neg_case_id:
            chk["actual_disposition"] = bad_disposition

    res = ev.evaluate_alpha_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert f"negative_control_failed:{neg_case_id}" in res["violations"]


def test_runbook_comparison_catches_decision_approval_and_disposition_drift() -> None:
    bad_decision_doc = RUNBOOK.replace(
        "synthetic_restricted_alpha_checklist_verified_no_operational_approval",
        "operational_approval_granted",
    )
    assert "overall_decision_mismatch:operational_approval_granted!=synthetic_restricted_alpha_checklist_verified_no_operational_approval" in compare_runbook_with_receipt(
        bad_decision_doc, RECEIPT
    )

    bad_approval_doc = RUNBOOK.replace(
        "**Operational approval:** `false`", "**Operational approval:** `true`"
    )
    assert "operational_approval_mismatch" in compare_runbook_with_receipt(
        bad_approval_doc, RECEIPT
    )

    bad_not_run_doc = RUNBOOK.replace(
        "`ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED` | `native_f3_and_live_postgres` | `not_run` -> `not_run`",
        "`ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED` | `native_f3_and_live_postgres` | `not_run` -> `observed_pass`",
    )
    assert (
        "check_actual_mismatch:ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED"
        in compare_runbook_with_receipt(bad_not_run_doc, RECEIPT)
    )

    bad_provisional_doc = RUNBOOK.replace(
        "| `linux_systemd_live_service` | `linux-x86_64` | `false` | `not_run` |",
        "| `linux_systemd_live_service` | `linux-x86_64` | `true` | `observed_pass` |",
    )
    provisional_mismatches = compare_runbook_with_receipt(bad_provisional_doc, RECEIPT)
    assert "provisional_verified_claimed:linux_systemd_live_service" in provisional_mismatches
    assert "provisional_disposition_mismatch:linux_systemd_live_service" in provisional_mismatches


def test_rejected_receipt_when_not_run_or_not_supported_coerced_to_observed_pass() -> None:
    coerced = copy.deepcopy(RECEIPT)
    for chk in coerced["checks"]:
        if chk["case_id"] in (
            "ALP-06-UNSUPPORTED-MOBILE-AND-COMPUTE-SEPARATE",
            "ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED",
        ):
            chk["actual_disposition"] = "observed_pass"
        chk["unknown_fields"] = []

    res = ev.evaluate_alpha_receipt(coerced, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert (
        "emulator_labeled_native:ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED"
        in res["violations"]
    )
    assert "missing_not_supported_case" in res["violations"]
    assert "missing_not_run_case" in res["violations"]
    assert "missing_explicit_unknown_case" in res["violations"]


def test_rejected_receipt_on_provisional_verified_missing_blocker_or_approval() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["provisional_capabilities"][0]["verified"] = True
    broken["provisional_capabilities"][0]["actual_disposition"] = "observed_pass"
    broken["supported_platforms"][1]["native_f3_verified"] = True
    broken["open_blockers"][0]["status"] = "closed"
    broken["execution_controls"]["operational_approval_granted"] = True
    broken["execution_controls"]["compute_opt_in"] = True
    broken["synthetic_only"] = False
    broken["redacted"] = False

    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert (
        "provisional_capability_presented_as_verified:linux_systemd_live_service"
        in res["violations"]
    )
    assert (
        "provisional_native_claimed_verified:macos-apple-silicon" in res["violations"]
    )
    assert "blocker_not_open:BLK-ALPHA-01" in res["violations"]
    assert "execution_control_violation:operational_approval_granted" in res["violations"]
    assert "execution_control_violation:compute_opt_in" in res["violations"]
    assert "non_synthetic_fixture" in res["violations"]
    assert "redaction_missing" in res["violations"]


def test_rejected_receipt_on_unknown_fixture_id_and_digest_tamper() -> None:
    unknown_case_receipt = copy.deepcopy(RECEIPT)
    unknown_case_receipt["work_item"] = "UAD-UNKNOWN-SYNTHETIC"
    unknown_case_receipt["artifact"]["artifact_digest"] = "sha256:" + ("0" * 64)
    unknown_case_receipt["input_digests"]["docs/release/phase-three.md"] = (
        "sha256:" + ("ef" * 32)
    )
    res = ev.evaluate_alpha_receipt(unknown_case_receipt, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert "unexpected_work_item" in res["violations"]
    assert "placeholder_artifact_digest" in res["violations"]
    assert "digest_mismatch:docs/release/phase-three.md" in res["violations"]
