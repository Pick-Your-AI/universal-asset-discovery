"""Standalone offline contract tests for UAD-E20-WP04-T01-ST02 (#1492).

Verifies the restricted alpha release fixture check without mutating any
tracked receipts, runbooks, or pinned files:
- Loads the parent UAD-E20-WP04-T01 (#1471) evaluator and build_release
  packaging module via unique sys.modules keys (uad_e20_wp04_st02_*).
- Validates tests/fixtures/release/e20-wp04/receipt.json structure, pinned
  input SHA-256 digests, upstream phase-three gate, deterministic immutable
  artifact digests, and docs/release/alpha.md alignment.
- Exercises offline install/uninstall, denied data paths, three-collection
  isolation, separate compute opt-in, and evidence redaction across every
  claimed alpha platform with zero network or subprocess execution.
- Verifies positive cases, negative controls, package-specific invariants,
  explicit unknown/not_run/not_supported dispositions,
  operational_approval_granted=False, passive_discovery_only=True, and
  explicit unexercised/provisional capability reporting.

Python 3.12+ standard library + pytest only. 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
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
BUILD_RELEASE_PATH = ROOT / "scripts" / "build-release" / "build_release.py"


def _load_unique_module(module_name: str, path: Path) -> Any:
    """Load module under a unique sys.modules key before executing it."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_unique_module(
    "uad_e20_wp04_st02_alpha_eval",
    EVAL_PATH,
)
build_release = _load_unique_module(
    "uad_e20_wp04_st02_build_release",
    BUILD_RELEASE_PATH,
)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")

EXPECTED_CHECK_IDS = (
    "ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL",
    "ALP-02-MACOS-ARM64-ARTIFACT-INSTALL-UNINSTALL",
    "ALP-03-WINDOWS-X86_64-ARTIFACT-INSTALL-UNINSTALL",
    "ALP-04-OFFLINE-DENIED-PATHS-AND-REDACTION",
    "ALP-05-PHASE-THREE-DEPENDENCY-AND-OPT-IN-TESTERS",
    "ALP-06-UNSUPPORTED-MOBILE-AND-COMPUTE-SEPARATE",
    "ALP-07-NEG-ARTIFACT-DIGEST-TAMPER-BLOCKED",
    "ALP-08-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED",
    "ALP-09-NEG-PROVISIONAL-VERIFIED-OR-COMPUTE-OPT-IN-BLOCKED",
    "ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED",
)

NEGATIVE_CONTROL_IDS = (
    "ALP-07-NEG-ARTIFACT-DIGEST-TAMPER-BLOCKED",
    "ALP-08-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED",
    "ALP-09-NEG-PROVISIONAL-VERIFIED-OR-COMPUTE-OPT-IN-BLOCKED",
)

EXPECTED_PROVISIONAL_IDS = (
    "linux_systemd_live_service",
    "macos_tcc_entitlement_probe",
    "windows_wmi_live_inventory",
    "live_postgres_partition_rls",
    "compiled_runtime_binary_sbom",
)

EXPECTED_BLOCKER_IDS = (
    "BLK-ALPHA-01",
    "BLK-ALPHA-02",
    "BLK-ALPHA-03",
    "BLK-ALPHA-04",
    "BLK-ALPHA-05",
)

EXPECTED_NON_COVERED_IDS = (
    "NCC-ALPHA-01-NATIVE-F3-HOST-LAB",
    "NCC-ALPHA-02-LIVE-POSTGRES-RLS-AND-RESTORE",
    "NCC-ALPHA-03-COMPILED-RUNTIME-BINARY-SBOM",
    "NCC-ALPHA-04-MOBILE-AND-NETWORK-PLATFORMS",
    "NCC-ALPHA-05-LIVE-COMPUTE-AND-PRODUCTION-RECORDS",
    "NCC-ALPHA-06-HUMAN-6A-OPERATIONAL-APPROVAL",
)


def _sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# --- 1. ST02 fixture metadata, digests, and execution-control invariants ----


def test_st02_receipt_metadata_and_passive_non_approval_invariants() -> None:
    assert RECEIPT["work_item"] == "UAD-E20-WP04-T01"
    assert RECEIPT["parent"] == "UAD-E20-WP04"
    assert RECEIPT["subtasks"] == [
        "UAD-E20-WP04-T01-ST01",
        "UAD-E20-WP04-T01-ST02",
    ]
    assert RECEIPT["dependencies"] == ["UAD-E20-WP03-T01"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert (ROOT / "prompts" / "roles" / f"{RECEIPT['owner']}.md").is_file()
    assert RECEIPT["environment"] == "offline-synthetic-alpha (1A local lab, F0/F1)"
    assert RECEIPT["evidence_age_days"] == 0
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["opt_in_testers_only"] is True
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_restricted_alpha_checklist_verified_no_operational_approval"
    )

    controls = RECEIPT["execution_controls"]
    assert controls["operational_approval_granted"] is False
    assert controls["compute_opt_in"] is False
    assert controls["may_execute_compute"] is False
    assert controls["implicit_deploy_allowed"] is False
    assert controls["live_workload_execution_allowed"] is False
    assert controls["production_records_allowed"] is False
    assert controls["read_only_surface_only"] is True
    assert controls["mutating_endpoints_allowed"] is False
    assert controls["workload_actions_stubbed"] is True
    assert controls["network_actions_stubbed"] is True
    assert controls["mutating_endpoints_touched"] == 0
    assert controls["egress_attempts"] == 0
    assert controls["device_actions"] == 0
    assert controls["workload_action_calls"] == 0
    assert controls["network_action_calls"] == 0


def test_st02_pinned_input_digests_and_phase_three_gate_match_disk() -> None:
    input_digests = RECEIPT["input_digests"]
    assert set(ev.REQUIRED_PINNED_INPUTS) <= set(input_digests.keys())

    for rel_path, expected_digest in input_digests.items():
        target = ROOT / rel_path
        assert target.is_file(), f"missing pinned input: {rel_path}"
        actual_digest = _sha256_prefixed(target.read_bytes())
        assert actual_digest == expected_digest, f"digest mismatch for {rel_path}"

    deps = RECEIPT["dependency_gates"]
    assert deps["phase_three_gate_ref"] == "tests/fixtures/release/e20-wp03/receipt.json"
    assert deps["phase_three_gate_passed"] is True
    p3_receipt = json.loads(PHASE_THREE_RECEIPT_PATH.read_text(encoding="utf-8"))
    assert p3_receipt["work_item"] == "UAD-E20-WP03-T01"
    assert p3_receipt["execution_controls"]["operational_approval_granted"] is False
    assert p3_receipt["synthetic_only"] is True


def test_st02_artifact_build_reproducibility_and_receipt_evaluation_offline() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        build_1 = ev.build_immutable_alpha_artifact()
        build_2 = ev.build_immutable_alpha_artifact()

        assert build_1["artifact_bytes"] == build_2["artifact_bytes"]
        assert build_1["artifact_digest"] == build_2["artifact_digest"]
        assert _sha256_prefixed(build_1["artifact_bytes"]) == build_1["artifact_digest"]

        artifact_meta = RECEIPT["artifact"]
        assert artifact_meta["artifact_id"] == "uad-restricted-alpha-synthetic-0.1.0"
        assert artifact_meta["version"] == RECEIPT["version"]
        assert artifact_meta["immutable"] is True
        assert artifact_meta["reviewed"] is True
        assert artifact_meta["reviewed_by"] == "TECHNICAL_REVIEWER"
        assert (ROOT / "prompts" / "roles" / "TECHNICAL_REVIEWER.md").is_file()
        assert artifact_meta["artifact_digest"] == build_1["artifact_digest"]
        assert artifact_meta["components"] == build_1["component_digests"]
        assert set(artifact_meta["components"].keys()) == set(build_release.COMPONENTS)
        assert len(build_1["artifact_bytes"]) == artifact_meta["size_bytes"]

        evaluation = ev.evaluate_alpha_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=build_1["artifact_bytes"],
        )

    assert evaluation == {
        "decision": "verified_no_operational_approval",
        "valid": True,
        "operational_approval_granted": False,
        "violations": [],
    }


# --- 2. Positive controls & per-platform install/exercise/redact/uninstall ---


def test_st02_named_synthetic_controls_catalog_and_redaction_hygiene() -> None:
    checks = RECEIPT["checks"]
    assert tuple(chk["case_id"] for chk in checks) == EXPECTED_CHECK_IDS

    cb = RECEIPT["collections_boundary"]
    assert cb["unit_records_schema"] == "user_data"
    assert cb["hardware_catalog_schema"] == "hardware_catalog"
    assert cb["software_catalog_schema"] == "software_catalog"
    assert cb["unit_identifiers_in_catalogs"] is False
    assert cb["unit_identifiers_kept_in_user_data"] is True
    assert cb["raw_evidence_preserved"] is True
    assert cb["separate_opt_in_required_before_compute"] is True

    testers = RECEIPT["opt_in_testers"]
    assert len(testers) == 2
    for tester in testers:
        assert tester["synthetic"] is True
        assert tester["consent_opt_in"] is True
        assert tester["compute_opt_in"] is False
        assert tester["user_email"] == ev.REDACTION_MARKER
        assert tester["enroll_secret"] == ev.REDACTION_MARKER
        assert ev.UUID_RE.fullmatch(tester["tenant_id"])

    assert tuple(RECEIPT["redaction_policy"]["redacted_fields"]) == ev.REDACTED_FIELD_NAMES
    assert RECEIPT["redaction_policy"]["replacement_marker"] == ev.REDACTION_MARKER

    serialized = json.dumps(RECEIPT)
    for marker in ev.SECRET_PATTERNS:
        assert marker not in serialized
        assert marker not in RUNBOOK


@pytest.mark.parametrize(
    "platform_entry",
    RECEIPT["supported_platforms"],
    ids=[plat["platform_id"] for plat in RECEIPT["supported_platforms"]],
)
def test_st02_platform_install_denied_paths_redaction_and_uninstall(
    tmp_path: Path, platform_entry: dict[str, Any]
) -> None:
    platform_id = platform_entry["platform_id"]
    assert platform_entry["support_status"] == "partially-supported"
    assert platform_entry["verified_offline_synthetic"] is True
    assert platform_entry["install_uninstall_verified"] is True
    assert platform_entry["native_f3_verified"] is False
    assert len(platform_entry["provisional_capabilities"]) >= 2

    artifact = ev.build_immutable_alpha_artifact()
    install_root = tmp_path / f"st02-{platform_id}"

    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        installed = ev.install_alpha_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=install_root,
            platform_id=platform_id,
        )
        assert installed["platform_id"] == platform_id
        assert installed["artifact_digest"] == RECEIPT["artifact"]["artifact_digest"]
        assert installed["synthetic_only"] is True
        assert installed["passive_discovery_only"] is True
        assert installed["compute_opt_in"] is False
        assert installed["operational_approval_granted"] is False
        assert "alpha-release-manifest.json" in installed["installed_files"]

        manifest_on_disk = json.loads(
            (install_root / "bundle" / "alpha-release-manifest.json").read_text(
                encoding="utf-8"
            )
        )
        assert manifest_on_disk["passive_discovery_only"] is True
        assert manifest_on_disk["compute_opt_in"] is False
        assert manifest_on_disk["operational_approval_granted"] is False
        assert manifest_on_disk["synthetic_only"] is True

        outcome = ev.exercise_offline_and_denied_paths(
            install_root,
            platform_id=platform_id,
            tenant_id="a1111111-1111-4111-8111-111111111111",
            other_tenant_id="b2222222-2222-4222-8222-222222222222",
            device_uuid="11111111-1111-4111-8111-111111111111",
        )
        assert outcome["platform_id"] == platform_id
        assert outcome["offline_only"] is True
        assert outcome["egress_attempts"] == 0
        assert outcome["workload_action_calls"] == 0
        assert outcome["cross_tenant_writes"] == 0

        redacted = outcome["redacted_evidence"]
        assert redacted["collection"] == "user_data"
        assert redacted["unknown_fields"] == [f"{platform_id}.privileged_sensor_probe"]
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
        assert denied["cross_tenant_read"]["outcome"] == "rejected_tenant_mismatch"
        assert denied["cross_tenant_read"]["rows_leaked"] == 0
        assert denied["catalog_unit_write"]["target_schema"] == "hardware_catalog"
        assert denied["catalog_unit_write"]["unit_rows_written"] == 0
        assert denied["compute_workload_start"]["compute_opt_in"] is False
        assert denied["compute_workload_start"]["workload_calls"] == 0

        with pytest.raises(
            ev.AlphaOfflineBoundaryError, match="offline_network_egress_blocked"
        ):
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

    assert removed == {
        "uninstalled": True,
        "platform_id": platform_id,
        "artifact_digest": RECEIPT["artifact"]["artifact_digest"],
        "residual_files": [],
    }
    assert list(install_root.rglob("*")) == []


def test_st02_redact_evidence_handles_all_policy_fields_and_nested_records() -> None:
    sample = {field: f"synthetic-{field}-value" for field in ev.REDACTED_FIELD_NAMES}
    sample["nested"] = [
        {"enroll_secret": "synthetic-nested-secret", "keep": "visible"},
        {"raw_payload": None, "status": "ok"},
    ]
    sample["unknown_fields"] = ["linux-x86_64.privileged_sensor_probe"]

    scrubbed = ev.redact_evidence(sample)
    for field in ev.REDACTED_FIELD_NAMES:
        assert scrubbed[field] == ev.REDACTION_MARKER
        assert sample[field] == f"synthetic-{field}-value"

    assert scrubbed["nested"][0]["enroll_secret"] == ev.REDACTION_MARKER
    assert scrubbed["nested"][0]["keep"] == "visible"
    assert scrubbed["nested"][1]["raw_payload"] is None
    assert scrubbed["unknown_fields"] == ["linux-x86_64.privileged_sensor_probe"]


# --- 3. Explicit unknown, not_run, not_supported & provisional reporting ----


def test_st02_explicit_unknown_not_run_not_supported_and_unexercised_capabilities() -> None:
    by_id = {chk["case_id"]: chk for chk in RECEIPT["checks"]}

    alp04 = by_id["ALP-04-OFFLINE-DENIED-PATHS-AND-REDACTION"]
    assert alp04["status"] == "partial"
    assert alp04["expected_disposition"] == "observed_pass"
    assert alp04["actual_disposition"] == "observed_pass"
    assert alp04["unknown_fields"] == [
        "linux-x86_64.privileged_sensor_probe",
        "macos-apple-silicon.tcc_full_disk_scope",
        "windows-x86_64.wmi_restricted_namespace",
    ]
    assert alp04["unsupported_fields"] == []
    assert set(alp04["redacted_sample"].values()) == {ev.REDACTION_MARKER}

    alp06 = by_id["ALP-06-UNSUPPORTED-MOBILE-AND-COMPUTE-SEPARATE"]
    assert alp06["kind"] == "out_of_scope"
    assert alp06["expected_disposition"] == "not_supported"
    assert alp06["actual_disposition"] == "not_supported"
    assert alp06["status"] == "unsupported"
    assert alp06["unknown_fields"] == []
    assert alp06["unsupported_fields"] == [
        "platform.android_enterprise",
        "platform.ios_mdm",
        "compute.workload_execution",
    ]

    alp10 = by_id["ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED"]
    assert alp10["kind"] == "deferred"
    assert alp10["expected_disposition"] == "not_run"
    assert alp10["actual_disposition"] == "not_run"
    assert alp10["status"] == "not_run"
    assert alp10["observed_at"] is None
    assert alp10["evidence_tier"] == "F3"
    assert alp10["evidence_grade"] == "approved-native"
    assert alp10["unknown_fields"] == [
        "runtime.native_f3_lab_hosts",
        "runtime.live_postgres_partition_rls",
    ]
    assert alp10["unsupported_fields"] == []

    provisional = RECEIPT["provisional_capabilities"]
    assert tuple(item["capability_id"] for item in provisional) == EXPECTED_PROVISIONAL_IDS
    blockers = {blk["blocker_id"]: blk for blk in RECEIPT["open_blockers"]}
    assert tuple(blockers.keys()) == EXPECTED_BLOCKER_IDS

    for cap in provisional:
        assert cap["verified"] is False
        assert cap["actual_disposition"] == "not_run"
        assert cap["blocker_ref"] in blockers
        assert blockers[cap["blocker_ref"]]["status"] == "open"
        assert (ROOT / "prompts" / "roles" / f"{cap['owner']}.md").is_file()

    non_covered = RECEIPT["non_covered_cases"]
    assert tuple(item["case_id"] for item in non_covered) == EXPECTED_NON_COVERED_IDS
    assert {item["disposition"] for item in non_covered} == {
        "not_run",
        "not_supported",
    }
    for item in non_covered:
        assert (ROOT / "prompts" / "roles" / f"{item['owner']}.md").is_file()
        assert item["reason"] and item["next_action"]


# --- 4. Negative controls & fail-closed rejection checks --------------------


@pytest.mark.parametrize("neg_id", NEGATIVE_CONTROL_IDS)
@pytest.mark.parametrize(
    "bad_disposition", ["observed_pass", "not_run", "not_supported"]
)
def test_st02_failed_negative_control_blocks_receipt(
    neg_id: str, bad_disposition: str
) -> None:
    broken = copy.deepcopy(RECEIPT)
    for chk in broken["checks"]:
        if chk["case_id"] == neg_id:
            chk["actual_disposition"] = bad_disposition
            if bad_disposition == "not_supported":
                chk["unsupported_fields"] = ["synthetic.fake"]

    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    assert f"negative_control_failed:{neg_id}" in res["violations"]


def test_st02_install_and_uninstall_negative_controls_fail_closed(
    tmp_path: Path,
) -> None:
    artifact = ev.build_immutable_alpha_artifact()

    with pytest.raises(ev.AlphaInstallError, match="artifact_digest_mismatch"):
        ev.install_alpha_artifact(
            artifact["artifact_bytes"] + b"tampered",
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=tmp_path / "tamper",
            platform_id="linux-x86_64",
        )

    with pytest.raises(ev.AlphaInstallError, match="invalid_expected_digest"):
        ev.install_alpha_artifact(
            artifact["artifact_bytes"],
            expected_digest="md5:not-allowed",
            install_root=tmp_path / "bad-digest-fmt",
            platform_id="linux-x86_64",
        )

    for bad_platform in ("android", "ios", "freebsd"):
        with pytest.raises(ev.AlphaInstallError, match="unsupported_platform"):
            ev.install_alpha_artifact(
                artifact["artifact_bytes"],
                expected_digest=RECEIPT["artifact"]["artifact_digest"],
                install_root=tmp_path / f"bad-{bad_platform}",
                platform_id=bad_platform,
            )

    dirty_root = tmp_path / "dirty"
    dirty_root.mkdir()
    (dirty_root / "stale.txt").write_text("stale", encoding="utf-8")
    with pytest.raises(ev.AlphaInstallError, match="install_root_not_fresh"):
        ev.install_alpha_artifact(
            artifact["artifact_bytes"],
            expected_digest=RECEIPT["artifact"]["artifact_digest"],
            install_root=dirty_root,
            platform_id="macos-apple-silicon",
        )

    # Path-traversal and symlink tar archives must be rejected.
    traversal_buf = io.BytesIO()
    with tarfile.open(fileobj=traversal_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        payload = b"escape"
        info = tarfile.TarInfo(name="../escape.txt")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    evil_bytes = traversal_buf.getvalue()
    with pytest.raises(ev.AlphaInstallError, match="path_traversal_blocked"):
        ev.install_alpha_artifact(
            evil_bytes,
            expected_digest=_sha256_prefixed(evil_bytes),
            install_root=tmp_path / "traversal",
            platform_id="windows-x86_64",
        )

    symlink_buf = io.BytesIO()
    with tarfile.open(fileobj=symlink_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        sym = tarfile.TarInfo(name="link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    sym_bytes = symlink_buf.getvalue()
    with pytest.raises(ev.AlphaInstallError, match="symlink_not_allowed"):
        ev.install_alpha_artifact(
            sym_bytes,
            expected_digest=_sha256_prefixed(sym_bytes),
            install_root=tmp_path / "symlink",
            platform_id="linux-x86_64",
        )

    # Uninstall on missing root and residual file detection both fail closed.
    with pytest.raises(ev.AlphaInstallError, match="not_installed"):
        ev.uninstall_alpha_artifact(tmp_path / "missing")

    residual_root = tmp_path / "residual"
    ev.install_alpha_artifact(
        artifact["artifact_bytes"],
        expected_digest=RECEIPT["artifact"]["artifact_digest"],
        install_root=residual_root,
        platform_id="linux-x86_64",
    )
    (residual_root / "extra-leftover.txt").write_text("residual", encoding="utf-8")
    with pytest.raises(ev.AlphaInstallError, match="uninstall_residual_files"):
        ev.uninstall_alpha_artifact(residual_root)

    with pytest.raises(ev.AlphaInstallError, match="artifact_not_installed"):
        ev.exercise_offline_and_denied_paths(
            tmp_path / "uninstalled",
            platform_id="linux-x86_64",
            tenant_id="a1111111-1111-4111-8111-111111111111",
            other_tenant_id="b2222222-2222-4222-8222-222222222222",
            device_uuid="11111111-1111-4111-8111-111111111111",
        )


def test_st02_rejects_provisional_promotion_coercion_and_control_violations() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["provisional_capabilities"][1]["verified"] = True
    broken["provisional_capabilities"][1]["actual_disposition"] = "observed_pass"
    broken["supported_platforms"][1]["native_f3_verified"] = True
    broken["open_blockers"][1]["status"] = "resolved"
    broken["checks"][9]["actual_disposition"] = "observed_pass"
    broken["checks"][5]["actual_disposition"] = "observed_pass"
    for chk in broken["checks"]:
        chk["unknown_fields"] = []
    broken["execution_controls"]["operational_approval_granted"] = True
    broken["execution_controls"]["compute_opt_in"] = True
    broken["execution_controls"]["egress_attempts"] = 1
    broken["dependency_gates"]["phase_three_gate_passed"] = False

    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    for expected_violation in (
        "provisional_capability_presented_as_verified:macos_tcc_entitlement_probe",
        "provisional_marked_observed_pass:macos_tcc_entitlement_probe",
        "provisional_native_claimed_verified:macos-apple-silicon",
        "blocker_not_open:BLK-ALPHA-02",
        "emulator_labeled_native:ALP-10-NATIVE-F3-LAB-AND-LIVE-POSTGRES-DEFERRED",
        "missing_not_run_case",
        "missing_not_supported_case",
        "missing_explicit_unknown_case",
        "execution_control_violation:operational_approval_granted",
        "execution_control_violation:compute_opt_in",
        "nonzero_control_counter:egress_attempts",
        "dependency_gate_failed:phase_three",
    ):
        assert expected_violation in res["violations"]


def test_st02_rejects_catalog_leak_secret_marker_and_non_synthetic_inputs() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["synthetic_only"] = False
    broken["contains_real_pii_or_serials"] = True
    broken["redacted"] = False
    broken["opt_in_testers_only"] = False
    broken["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    broken["collections_boundary"]["separate_opt_in_required_before_compute"] = False
    broken["opt_in_testers"][1]["consent_opt_in"] = False
    broken["opt_in_testers"][1]["compute_opt_in"] = True
    broken["checks"][0]["cross_tenant_writes"] = 1
    broken["checks"][0]["mutating_endpoints_touched"] = 1
    broken["checks"][0]["execution_controls_set"] = True
    broken["checks"][0]["raw_lineage"]["source_evidence_preserved"] = False
    broken["checks"][0]["reason"] = "ghp_synthetic_secret_marker_test"

    res = ev.evaluate_alpha_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert res["operational_approval_granted"] is False
    for expected_violation in (
        "non_synthetic_fixture",
        "unredacted_pii_or_serials",
        "redaction_missing",
        "opt_in_testers_only_required",
        "secret_marker_detected:ghp_",
        "unit_identifiers_in_catalogs",
        "compute_opt_in_gate_missing",
        "tester_missing_opt_in:tester-alpha-synthetic-02",
        "tester_compute_opt_in_enabled:tester-alpha-synthetic-02",
        "cross_tenant_write_nonzero:ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL",
        "mutating_endpoint_touched:ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL",
        "execution_controls_set:ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL",
        "invalid_raw_lineage:ALP-01-LINUX-X86_64-ARTIFACT-INSTALL-UNINSTALL",
    ):
        assert expected_violation in res["violations"]


# --- 5. Read-only runbook vs receipt cross-check for ST02 -----------------


def test_st02_runbook_references_st02_and_matches_receipt_outcomes() -> None:
    assert "#1492" in RUNBOOK
    assert "ST02" in RUNBOOK
    assert RECEIPT["overall_decision"] in RUNBOOK
    assert RECEIPT["artifact"]["artifact_digest"] in RUNBOOK
    assert "**Operational approval:** `false`" in RUNBOOK

    for cid in EXPECTED_CHECK_IDS:
        assert f"`{cid}`" in RUNBOOK
    for cap_id in EXPECTED_PROVISIONAL_IDS:
        assert f"`{cap_id}`" in RUNBOOK
    for blk_id in EXPECTED_BLOCKER_IDS:
        assert f"`{blk_id}`" in RUNBOOK
    for nc_id in EXPECTED_NON_COVERED_IDS:
        assert f"`{nc_id}`" in RUNBOOK
    for rel_path, digest in RECEIPT["input_digests"].items():
        assert digest in RUNBOOK, f"missing digest in runbook for {rel_path}"
