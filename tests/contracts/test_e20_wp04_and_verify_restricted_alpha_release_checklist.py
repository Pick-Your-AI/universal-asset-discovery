"""Contract tests for restricted alpha release checklist (UAD-E20-WP04-T01, #1471).

Covers UAD-E20-WP04 (#1454), UAD-E20-WP04-T01 (#1471), ST01 (#1491), and ST02 (#1492):
- Builds the deterministic, reviewed, immutable synthetic alpha artifact and
  verifies exact SHA-256 digests against tests/fixtures/release/e20-wp04/receipt.json.
- Installs and cleanly uninstalls the exact artifact into fresh fixture roots
  on every claimed supported platform, exercising offline/denied data paths and
  evidence redaction with zero live network or subprocess execution.
- Verifies upstream dependency gate UAD-E20-WP03-T01 (#1470).
- Evaluates fail-closed negative and boundary controls (failed negative control,
  provisional capability presented as verified, digest tamper, stale evidence,
  enabled execution controls, three-collection leak, non-opt-in tester).
- Independently compares docs/release/alpha.md against receipt.json, including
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
DOC_PATH = ROOT / "docs" / "release" / "alpha.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp04" / "receipt.json"
PHASE_THREE_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp03" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp04_and_verify_restricted_alpha_release_checklist.py"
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
    "e20_wp04_and_verify_restricted_alpha_release_checklist",
    EVAL_PATH,
)
_P3_TEST_MOD = _load_module(
    "e20_wp04_dep_phase_three",
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py",
)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Immutable artifact reproducibility & full receipt verification ------


def test_immutable_alpha_artifact_is_reproducible_and_receipt_verifies() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network allowed")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        build_a = ev.build_immutable_alpha_artifact()
        build_b = ev.build_immutable_alpha_artifact()
        assert build_a["artifact_bytes"] == build_b["artifact_bytes"]
        assert build_a["artifact_digest"] == build_b["artifact_digest"]
        assert build_a["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
        assert build_a["component_digests"] == RECEIPT["artifact"]["components"]

        result = ev.evaluate_alpha_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=build_a["artifact_bytes"],
        )
    assert result["valid"] is True, result["violations"]
    assert result["decision"] == "verified_no_operational_approval"
    assert result["operational_approval_granted"] is False
    assert RECEIPT["overall_decision"] == "synthetic_restricted_alpha_checklist_verified_no_operational_approval"


def test_upstream_phase_three_dependency_gate_passes_offline() -> None:
    p3_receipt = json.loads(PHASE_THREE_RECEIPT_PATH.read_text(encoding="utf-8"))
    p3_gate = _P3_TEST_MOD.evaluate_phase_three_receipt(copy.deepcopy(p3_receipt))
    assert p3_gate["decision"] == "verified_no_operational_approval", p3_gate["violations"]


# --- 2. Install/uninstall, offline/denied paths & redaction per platform ----


@pytest.mark.parametrize(
    "platform_entry",
    RECEIPT["supported_platforms"],
    ids=[p["platform_id"] for p in RECEIPT["supported_platforms"]],
)
def test_install_exercise_denied_paths_redact_and_uninstall_per_platform(
    tmp_path: Path, platform_entry: dict[str, Any]
) -> None:
    platform_id = platform_entry["platform_id"]
    assert platform_entry["native_f3_verified"] is False
    assert platform_entry["verified_offline_synthetic"] is True

    artifact = ev.build_immutable_alpha_artifact()
    supported_ids = [p["platform_id"] for p in RECEIPT["supported_platforms"]]
    install_root = tmp_path / f"fresh-{platform_id}"

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no network allowed")
    ):
        installed = ev.install_alpha_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=install_root,
            platform_id=platform_id,
            supported_platforms=supported_ids,
        )
        assert installed["platform_id"] == platform_id
        assert installed["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
        assert installed["passive_discovery_only"] is True
        assert installed["compute_opt_in"] is False
        assert installed["operational_approval_granted"] is False
        assert "alpha-release-manifest.json" in installed["installed_files"]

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

        redacted = outcome["redacted_evidence"]
        assert redacted["collection"] == "user_data"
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

        denied = redacted["denied_paths"]
        assert denied["permission_denied"]["outcome"] == "access_denied"
        assert denied["permission_denied"]["coerced_to_false"] is False
        assert denied["permission_denied"]["unknown_field_preserved"] is True
        assert redacted["unknown_fields"] == [f"{platform_id}.privileged_sensor_probe"]
        assert denied["cross_tenant_read"]["rows_leaked"] == 0
        assert denied["catalog_unit_write"]["unit_rows_written"] == 0
        assert denied["compute_workload_start"]["workload_calls"] == 0

        # Active boundary probes fail closed.
        with pytest.raises(ev.AlphaOfflineBoundaryError, match="offline_network_egress_blocked"):
            ev.exercise_offline_and_denied_paths(
                install_root,
                platform_id=platform_id,
                tenant_id="a1111111-1111-4111-8111-111111111111",
                other_tenant_id="b2222222-2222-4222-8222-222222222222",
                device_uuid="11111111-1111-4111-8111-111111111111",
                attempt_network=True,
            )
        with pytest.raises(ev.AlphaOfflineBoundaryError, match="compute_opt_in_required"):
            ev.exercise_offline_and_denied_paths(
                install_root,
                platform_id=platform_id,
                tenant_id="a1111111-1111-4111-8111-111111111111",
                other_tenant_id="b2222222-2222-4222-8222-222222222222",
                device_uuid="11111111-1111-4111-8111-111111111111",
                attempt_compute=True,
            )
        with pytest.raises(ev.AlphaOfflineBoundaryError, match="unit_identifier_rejected"):
            ev.exercise_offline_and_denied_paths(
                install_root,
                platform_id=platform_id,
                tenant_id="a1111111-1111-4111-8111-111111111111",
                other_tenant_id="b2222222-2222-4222-8222-222222222222",
                device_uuid="11111111-1111-4111-8111-111111111111",
                attempt_catalog_unit_leak=True,
            )

        removed = ev.uninstall_alpha_artifact(install_root)
    assert removed["uninstalled"] is True
    assert removed["platform_id"] == platform_id
    assert removed["residual_files"] == []
    assert list(install_root.rglob("*")) == []


# --- 3. Install/uninstall negative & boundary cases -------------------------


def test_install_rejects_tampered_artifact_unsupported_platform_and_dirty_root(
    tmp_path: Path,
) -> None:
    artifact = ev.build_immutable_alpha_artifact()
    tampered_bytes = artifact["artifact_bytes"] + b"tamper"

    with pytest.raises(ev.AlphaInstallError, match="artifact_digest_mismatch"):
        ev.install_alpha_artifact(
            tampered_bytes,
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=tmp_path / "tampered",
            platform_id="linux-x86_64",
        )
    assert not (tmp_path / "tampered").exists()

    with pytest.raises(ev.AlphaInstallError, match="unsupported_platform"):
        ev.install_alpha_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=tmp_path / "android",
            platform_id="android",
        )

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "preexisting.txt").write_text("leftover", encoding="utf-8")
    with pytest.raises(ev.AlphaInstallError, match="install_root_not_fresh"):
        ev.install_alpha_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=dirty,
            platform_id="linux-x86_64",
        )

    with pytest.raises(ev.AlphaInstallError, match="not_installed"):
        ev.uninstall_alpha_artifact(tmp_path / "never-installed")


def test_install_blocks_path_traversal_archive_member(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        payload = b"evil-traversal-test"
        info = tarfile.TarInfo(name="../escape.txt")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    evil_bytes = buf.getvalue()
    evil_digest = ev.sha256_bytes(evil_bytes)

    with pytest.raises(ev.AlphaInstallError, match="path_traversal_blocked"):
        ev.install_alpha_artifact(
            evil_bytes,
            expected_digest=evil_digest,
            install_root=tmp_path / "traversal",
            platform_id="linux-x86_64",
        )


# --- 4. Fail-closed receipt negative & boundary cases -----------------------


@pytest.mark.parametrize(
    "neg_id",
    [
        "ALP-07-NEG-ARTIFACT-DIGEST-TAMPER-BLOCKED",
        "ALP-08-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED",
        "ALP-09-NEG-PROVISIONAL-VERIFIED-OR-COMPUTE-OPT-IN-BLOCKED",
    ],
)
def test_failed_negative_control_blocks_receipt(neg_id: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    for chk in broken["checks"]:
        if chk["case_id"] == neg_id:
            chk["actual_disposition"] = "observed_pass"
    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert f"negative_control_failed:{neg_id}" in res["violations"]


def test_provisional_capability_presented_as_verified_blocks_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["provisional_capabilities"][0]["verified"] = True
    broken["provisional_capabilities"][0]["actual_disposition"] = "observed_pass"
    broken["supported_platforms"][0]["native_f3_verified"] = True
    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert "provisional_capability_presented_as_verified:linux_systemd_live_service" in res["violations"]
    assert "provisional_marked_observed_pass:linux_systemd_live_service" in res["violations"]
    assert "provisional_native_claimed_verified:linux-x86_64" in res["violations"]


def test_artifact_tamper_unreviewed_or_placeholder_digest_blocks_receipt() -> None:
    artifact = ev.build_immutable_alpha_artifact()
    res_tampered = ev.evaluate_alpha_receipt(
        copy.deepcopy(RECEIPT),
        root=ROOT,
        artifact_bytes=artifact["artifact_bytes"] + b"x",
    )
    assert res_tampered["valid"] is False
    assert "artifact_digest_mismatch" in res_tampered["violations"]

    broken = copy.deepcopy(RECEIPT)
    broken["artifact"]["reviewed"] = False
    broken["artifact"]["immutable"] = False
    broken["artifact"]["artifact_digest"] = "sha256:" + ("0" * 64)
    res_meta = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res_meta["valid"] is False
    assert "artifact_not_reviewed" in res_meta["violations"]
    assert "artifact_not_immutable" in res_meta["violations"]
    assert "placeholder_artifact_digest" in res_meta["violations"]


def test_stale_evidence_or_input_digest_mismatch_blocks_receipt() -> None:
    stale = copy.deepcopy(RECEIPT)
    stale["evidence_age_days"] = 31
    res_stale = ev.evaluate_alpha_receipt(stale, root=ROOT)
    assert res_stale["valid"] is False
    assert "stale_or_invalid_evidence" in res_stale["violations"]

    tampered = copy.deepcopy(RECEIPT)
    tampered["input_digests"]["docs/release/phase-three.md"] = "sha256:" + ("ab" * 32)
    res_tampered = ev.evaluate_alpha_receipt(tampered, root=ROOT)
    assert res_tampered["valid"] is False
    assert "digest_mismatch:docs/release/phase-three.md" in res_tampered["violations"]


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
    ],
)
def test_enabled_execution_control_blocks_receipt(flag: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["execution_controls"][flag] = True
    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert f"execution_control_violation:{flag}" in res["violations"]


def test_boundary_violations_block_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    broken["opt_in_testers"][0]["consent_opt_in"] = False
    broken["opt_in_testers"][0]["compute_opt_in"] = True
    broken["checks"][0]["cross_tenant_writes"] = 1
    broken["checks"][0]["raw_lineage"]["collection"] = "hardware_catalog"
    broken["checks"][5]["unknown_fields"] = ["platform.android_enterprise"]
    broken["open_blockers"] = []
    broken["non_covered_cases"] = []
    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert "unit_identifiers_in_catalogs" in res["violations"]
    assert "tester_missing_opt_in:tester-alpha-synthetic-01" in res["violations"]
    assert "tester_compute_opt_in_enabled:tester-alpha-synthetic-01" in res["violations"]
    assert (
        "cross_tenant_write_nonzero:ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL"
        in res["violations"]
    )
    assert (
        "invalid_raw_lineage:ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL"
        in res["violations"]
    )
    assert (
        "unknown_unsupported_conflated:ALP-06-UNSUPPORTED-MOBILE-AND-COMPUTE-SEPARATE"
        in res["violations"]
    )
    assert "missing_open_blockers" in res["violations"]
    assert "missing_non_covered_cases" in res["violations"]


# --- 5. Independent runbook vs receipt comparison (ST01) ------------------


def test_runbook_decision_digests_platforms_blockers_and_outcomes_match_receipt() -> None:
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", RUNBOOK
    )
    assert decision_match is not None
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    approval_match = re.search(r"\*\*Operational approval:\*\*\s*`(true|false)`", RUNBOOK)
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

    for plat in RECEIPT["supported_platforms"]:
        pid = plat["platform_id"]
        assert f"`{pid}`" in RUNBOOK
        assert plat["support_status"] in RUNBOOK
        assert plat["owner"] in RUNBOOK

    for cap in RECEIPT["provisional_capabilities"]:
        assert f"`{cap['capability_id']}`" in RUNBOOK
        assert cap["blocker_ref"] in RUNBOOK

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
    assert by_id["ALP-04-OFFLINE-DENIED-PATHS-AND-REDACTION"]["unknown_fields"]
    assert (
        by_id["ALP-06-UNSUPPORTED-MOBILE-AND-COMPUTE-SEPARATE"]["actual_disposition"]
        == "not_supported"
    )
    assert (
        by_id["ALP-07-NEG-ARTIFACT-DIGEST-TAMPER-BLOCKED"]["actual_disposition"]
        == "expected_fail_blocked"
    )
    assert (
        by_id["ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED"]["actual_disposition"]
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
