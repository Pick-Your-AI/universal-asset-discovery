"""Offline stdlib-only contract verification suite for UAD-E20-WP06-T01-ST02 (#1496).

Executes and independently verifies the named synthetic production-readiness
controls and captured outputs in ``tests/fixtures/release/e20-wp06/receipt.json``
against ``docs/release/production-readiness.md``, ``docs/release/*.md``, and
the parent T01 evaluator and contract suites without mutating any pinned file:
  - ``tests/fixtures/release/e20-wp06/receipt.json``
  - ``docs/release/production-readiness.md``
  - ``tests/contracts/e20_wp06_and_verify_release_decision_and_approval_matrix.py``
  - ``tests/contracts/test_e20_wp06_and_verify_release_decision_and_approval_matrix.py``
  - ``tests/contracts/test_e20_wp06_st01_release_decision_and_approval_matrix.py``

Package-specific invariants verified:
  - Only the 12 named synthetic controls (``PRD-01`` through ``PRD-12``) are
    executed offline (``socket.create_connection`` and ``subprocess.run``
    blocked), recording exact ``expected_disposition`` vs ``actual_disposition``
    across ``observed_pass``, ``expected_fail_blocked``, ``not_supported``, and
    ``not_run``.
  - Reproducible synthetic production-candidate bundle and OCI-style image
    manifests match ``receipt["decision_record"]`` and ``approval_matrix``
    bindings byte-for-byte, with ``passive_discovery_only: true``,
    ``compute_opt_in: false``, and ``operational_approval_granted: false``.
  - Upstream dependencies (``UAD-E20-WP05-T01`` beta receipt & rollback target
    digest, ``UAD-E14-WP16-T01`` disposable restore drill & negative controls,
    and ``UAD-E16-WP21-T01`` defensive security controls) and all 21 pinned
    ``input_digests`` verify deterministically on disk.
  - PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), preserved ``raw-store://`` source lineage,
    ``[REDACTED-SYNTHETIC]`` scrubbing, and explicit ``unknown_fields`` vs
    ``unsupported_fields`` reporting remain fail-closed.
  - Missing-evidence controls, self-approval, advisory-AI-only sign-off,
    digest/schema mismatches, and any failed negative control block both the
    receipt and production promotion.
  - Rollback and multi-role incident ownership rehearse cleanly in disposable
    environments against ``0.2.0-beta.0+synthetic`` while rejecting live
    production targets, self-approval, invalid owners, and unredacted comms.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
"""
from __future__ import annotations

import ast
import copy
from datetime import datetime
import hashlib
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP06-T01-ST02"
ISSUE_NUMBER = 1496
PARENT_WORK_ITEM_ID = "UAD-E20-WP06-T01"
PARENT_ISSUE_NUMBER = 1473
SIBLING_ST01_ID = "UAD-E20-WP06-T01-ST01"
SIBLING_ST01_ISSUE = 1495
WP_ID = "UAD-E20-WP06"
WP_ISSUE_NUMBER = 1456

THIS_TEST_PATH = Path(__file__).resolve()
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp06" / "receipt.json"
BETA_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp05" / "receipt.json"
IMAGE_MANIFEST_PATH = ROOT / "deploy" / "images" / "image-manifest.json"
DOC_PATH = ROOT / "docs" / "release" / "production-readiness.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP06-T01-ST02.md"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp06_and_verify_release_decision_and_approval_matrix.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp06_and_verify_release_decision_and_approval_matrix.py"
)
ST01_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp06_st01_release_decision_and_approval_matrix.py"
)

EVAL_MODULE_KEY = "uad_e20_wp06_st02_evaluator"
PARENT_TESTS_KEY = "uad_e20_wp06_st02_parent_tests"
ST01_TESTS_KEY = "uad_e20_wp06_st02_st01_tests"

NAMED_SYNTHETIC_CASE_IDS = (
    "PRD-01-CANDIDATE-ARTIFACT-AND-IMAGE-DIGESTS",
    "PRD-02-UPSTREAM-BETA-AND-SECURITY-GATES",
    "PRD-03-DISPOSABLE-BACKUP-RESTORE-RECONCILIATION",
    "PRD-04-THREE-COLLECTIONS-AND-EXPLICIT-UNKNOWNS",
    "PRD-05-SYNTHETIC-APPROVAL-MATRIX-REHEARSAL",
    "PRD-06-NEG-MISSING-EVIDENCE-BLOCKS-PROMOTION",
    "PRD-07-NEG-MISSING-SIGNOFF-OR-SELF-APPROVAL-BLOCKED",
    "PRD-08-NEG-ROLLBACK-AND-INCIDENT-OWNERSHIP-REHEARSAL",
    "PRD-09-NEG-CORRUPT-RESTORE-AND-MISSING-MIGRATION-BLOCKED",
    "PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED",
    "PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE",
    "PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED",
)

EXPECTED_NEGATIVE_CONTROL_IDS = (
    "PRD-06-NEG-MISSING-EVIDENCE-BLOCKS-PROMOTION",
    "PRD-07-NEG-MISSING-SIGNOFF-OR-SELF-APPROVAL-BLOCKED",
    "PRD-08-NEG-ROLLBACK-AND-INCIDENT-OWNERSHIP-REHEARSAL",
    "PRD-09-NEG-CORRUPT-RESTORE-AND-MISSING-MIGRATION-BLOCKED",
    "PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED",
)

EXPECTED_KNOWN_LIMITATION_DISPOSITIONS = {
    "LIM-PROD-01-OFFLINE-SYNTHETIC-ONLY": "not_run",
    "LIM-PROD-02-LIVE-POSTGRES-CLUSTER-RESTORE": "not_run",
    "LIM-PROD-03-NATIVE-F3-AND-BINARY-SBOM": "not_run",
    "LIM-PROD-04-BYOD-AND-EXPANDABLE-COLLECTORS": "not_supported",
}

EXPECTED_NON_COVERED_DISPOSITIONS = {
    "NCC-PROD-01-HUMAN-6A-OPERATIONAL-APPROVAL": "not_run",
    "NCC-PROD-02-LIVE-POSTGRES-16-CLUSTER-RESTORE": "not_run",
    "NCC-PROD-03-NATIVE-F3-HOSTS-AND-BINARY-SBOM": "not_run",
    "NCC-PROD-04-LIVE-PRODUCTION-RECORDS-AND-BYOD": "not_supported",
    "NCC-PROD-05-UNCONSENTED-COMPUTE-EXECUTION": "not_supported",
}

PINNED_SHA256_SNAPSHOT: dict[Path, str] = {
    RECEIPT_PATH: hashlib.sha256(RECEIPT_PATH.read_bytes()).hexdigest(),
    DOC_PATH: hashlib.sha256(DOC_PATH.read_bytes()).hexdigest(),
    EVAL_PATH: hashlib.sha256(EVAL_PATH.read_bytes()).hexdigest(),
}


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with unique sys.modules key."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_unique_module(EVAL_MODULE_KEY, EVAL_PATH)
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
BETA_RECEIPT: dict[str, Any] = json.loads(BETA_RECEIPT_PATH.read_text(encoding="utf-8"))
IMAGE_MANIFEST: dict[str, Any] = json.loads(IMAGE_MANIFEST_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_utc_iso(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    assert dt.tzinfo is not None, f"Timestamp lacks timezone: {value}"
    return dt


def _synthetic_distinct_approvals() -> dict[str, dict[str, Any]]:
    """Build synthetic in-memory 6A approvals bound to exact candidate digests."""
    dr = RECEIPT["decision_record"]
    role_map = {
        "operational": ("SRE_ENGINEER", "synthetic-approver-sre-st02"),
        "privacy": ("PRIVACY_ENGINEER", "synthetic-approver-privacy-st02"),
        "provenance": ("SECURITY_ENGINEER", "synthetic-approver-sec-st02"),
        "review": ("TECHNICAL_REVIEWER", "synthetic-approver-arch-st02"),
        "release_owner": ("RELEASE_MANAGER", "synthetic-approver-rm-st02"),
    }
    return {
        pillar: {
            "approved": True,
            "advisory_ai_only": False,
            "author_id": "synthetic-author-st02",
            "approver_id": approver_id,
            "owner_role": role,
            "artifact_digest": dr["artifact_digest"],
            "image_digests": copy.deepcopy(dr["image_digests"]),
            "schema_version": dr["schema_version"],
        }
        for pillar, (role, approver_id) in role_map.items()
    }


def _extract_candidate_tar_members(artifact_bytes: bytes) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(artifact_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            if member.isfile():
                extracted = tf.extractfile(member)
                assert extracted is not None
                members[member.name] = extracted.read()
    return members


@pytest.fixture(autouse=True, scope="module")
def _assert_zero_pinned_file_mutations() -> Any:
    """Verify ST02 tests never mutate pinned receipts, docs, or evaluator."""
    yield
    for path, before_hex in PINNED_SHA256_SNAPSHOT.items():
        after_hex = hashlib.sha256(path.read_bytes()).hexdigest()
        assert after_hex == before_hex, f"Pinned file mutated during test run: {path}"


# ---------------------------------------------------------------------------
# 1. ST02 suite hygiene, stdlib-only isolation, and contract metadata
# ---------------------------------------------------------------------------


def test_st02_repo_hygiene_unique_modules_and_stdlib_only() -> None:
    for required_path in (
        RECEIPT_PATH,
        BETA_RECEIPT_PATH,
        IMAGE_MANIFEST_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST02_PROMPT_PATH,
        EVAL_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        THIS_TEST_PATH,
    ):
        assert required_path.is_file(), f"Missing expected artifact: {required_path}"

    assert not (ROOT / "db").exists(), "Top-level db/ directory is forbidden"
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    # Confirm stdlib + pytest imports only via AST inspection.
    tree = ast.parse(THIS_TEST_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])
    allowed = set(sys.stdlib_module_names) | {"pytest", "__future__"}
    assert imported_roots <= allowed, f"Non-stdlib imports: {imported_roots - allowed}"

    # Verify unique sys.modules registration for ST02-loaded sibling modules.
    assert EVAL_MODULE_KEY in sys.modules
    assert sys.modules[EVAL_MODULE_KEY] is ev
    parent_tests_mod = _load_unique_module(PARENT_TESTS_KEY, PARENT_TEST_PATH)
    st01_tests_mod = _load_unique_module(ST01_TESTS_KEY, ST01_TEST_PATH)
    assert sys.modules[PARENT_TESTS_KEY] is parent_tests_mod
    assert sys.modules[ST01_TESTS_KEY] is st01_tests_mod


def test_st02_receipt_top_level_identity_and_prompt_contract() -> None:
    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E20-WP06-T01-ST02" in prompt_text
    assert "tests/fixtures/release/e20-wp06/receipt.json" in prompt_text
    assert "#1496" in RUNBOOK

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == WP_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_ST01_ID in RECEIPT["subtasks"]
    assert set(RECEIPT["dependencies"]) == {
        "UAD-E20-WP05-T01",
        "UAD-E14-WP16-T01",
        "UAD-E16-WP21-T01",
    }
    assert RECEIPT["receipt_id"] == "e20-wp06-production-readiness-001"
    assert RECEIPT["version"] == "1.0.0-rc.0+synthetic"
    assert RECEIPT["schema_version"] == "2.0.0"
    assert RECEIPT["contract_version"] == "1.0.0"
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["evidence_age_days"] == 0
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert RECEIPT["redaction_policy"]["replacement_marker"] == "[REDACTED-SYNTHETIC]"
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_production_readiness_verified_no_operational_approval"
    )


# ---------------------------------------------------------------------------
# 2. Execution of named synthetic controls & exact captured receipt outputs
# ---------------------------------------------------------------------------


def test_named_synthetic_controls_execute_offline_and_match_receipt_exact() -> None:
    # Ensure only the 12 named synthetic controls are captured in order.
    actual_case_ids = tuple(chk["case_id"] for chk in RECEIPT["checks"])
    assert actual_case_ids == NAMED_SYNTHETIC_CASE_IDS

    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        build_1 = ev.build_production_candidate_artifact()
        build_2 = ev.build_production_candidate_artifact()
        deps = ev.verify_upstream_dependencies(root=ROOT)
        restore = ev.rehearse_disposable_restore(root=ROOT)
        readiness = ev.evaluate_production_readiness_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=build_1["artifact_bytes"],
        )
        gate_default = ev.evaluate_production_promotion_gate(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=build_1["artifact_bytes"],
        )

    # PRD-01: Deterministic artifact, image, and component digests + manifest flags.
    assert build_1["artifact_bytes"] == build_2["artifact_bytes"]
    dr = RECEIPT["decision_record"]
    assert build_1["artifact_digest"] == dr["artifact_digest"]
    assert build_1["image_digests"] == dr["image_digests"]
    assert build_1["component_digests"] == dr["component_digests"]

    tar_members = _extract_candidate_tar_members(build_1["artifact_bytes"])
    assert "production-candidate-manifest.json" in tar_members
    candidate_manifest = json.loads(
        tar_members["production-candidate-manifest.json"].decode("utf-8")
    )
    assert candidate_manifest["artifact_id"] == dr["artifact_id"]
    assert candidate_manifest["version"] == dr["version"]
    assert candidate_manifest["schema_version"] == dr["schema_version"]
    assert candidate_manifest["three_schema_versions"] == dr["three_schema_versions"]
    assert candidate_manifest["immutable"] is True
    assert candidate_manifest["synthetic_only"] is True
    assert candidate_manifest["passive_discovery_only"] is True
    assert candidate_manifest["compute_opt_in"] is False
    assert candidate_manifest["operational_approval_granted"] is False

    # Image descriptors match deploy/images/image-manifest.json hardening flags.
    for comp, img_name in (("api", "uad-api"), ("dashboard", "uad-dashboard")):
        img_member = f"{img_name}-image-digest.json"
        assert img_member in tar_members
        img_json = json.loads(tar_members[img_member].decode("utf-8"))
        assert img_json["read_only_root_filesystem"] is True
        assert IMAGE_MANIFEST["images"][comp]["read_only_root_filesystem"] is True
        assert img_json["non_root_uid_gid"] == "65532:65532"
        assert IMAGE_MANIFEST["images"][comp]["user"]["uid"] == 65532
        assert IMAGE_MANIFEST["images"][comp]["user"]["gid"] == 65532
        assert img_json["synthetic_only"] is True

    # PRD-02 & PRD-03: Upstream gates, restore drill, and cross-receipt rollback target.
    assert deps["e20_wp05_passed"] is True
    assert deps["e14_wp16_passed"] is True
    assert deps["e16_wp21_passed"] is True
    assert restore["all_controls_passed"] is True
    assert restore["backup_digest"] == dr["validated_restoration"]["backup_digest"]
    assert restore["recovery_point_id"] == dr["validated_restoration"]["recovery_point_id"]
    assert restore["lsn"] == dr["validated_restoration"]["lsn"]
    assert restore["rto_seconds"] <= restore["rto_target_seconds"]
    assert restore["rpo_seconds"] <= restore["rpo_target_seconds"]
    assert dr["validated_restoration"]["live_prod_restore_verified"] is False
    assert dr["documented_stop"]["rollback_target_version"] == BETA_RECEIPT["version"]
    assert (
        dr["documented_stop"]["rollback_target_digest"]
        == BETA_RECEIPT["artifact"]["artifact_digest"]
    )

    # Evaluator confirms synthetic readiness without granting operational approval.
    assert readiness["valid"] is True, readiness["violations"]
    assert readiness["decision"] == "verified_no_operational_approval"
    assert readiness["operational_approval_granted"] is False
    assert gate_default["promotion_allowed"] is False
    assert gate_default["decision"] == "block"
    assert gate_default["operational_approval_granted"] is False


def test_all_pinned_input_digests_and_release_docs_verify_on_disk() -> None:
    input_digests = RECEIPT["input_digests"]
    assert set(ev.REQUIRED_PINNED_INPUTS) <= set(input_digests)
    for rel_path, recorded_digest in input_digests.items():
        target = ROOT / rel_path
        assert target.is_file(), f"Missing pinned input file: {rel_path}"
        assert _sha256_prefixed(target) == recorded_digest, f"Digest mismatch: {rel_path}"

    # Verify dependency_gates refs match pinned input_digests and pass flags.
    dep_gates = RECEIPT["dependency_gates"]
    for ref_key, pass_key in (
        ("e20_wp05_beta_gate_ref", "e20_wp05_beta_gate_passed"),
        ("e14_wp16_restore_drill_ref", "e14_wp16_restore_drill_passed"),
        ("e16_wp21_security_tests_ref", "e16_wp21_security_tests_passed"),
    ):
        ref_path = dep_gates[ref_key]
        assert ref_path in input_digests
        assert (ROOT / ref_path).is_file()
        assert dep_gates[pass_key] is True


# ---------------------------------------------------------------------------
# 3. Package invariants: three-collections, passive opt-in, no-approval gate
# ---------------------------------------------------------------------------


def test_execution_controls_passive_separation_and_three_collections_invariants() -> None:
    ec = RECEIPT["execution_controls"]
    expected_false = (
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "live_workload_execution_allowed",
        "production_records_allowed",
        "mutating_endpoints_allowed",
        "byod_allowed",
    )
    for key in expected_false:
        assert ec[key] is False, f"{key} must remain False"

    expected_true = (
        "read_only_surface_only",
        "organization_managed_only",
        "workload_actions_stubbed",
        "network_actions_stubbed",
    )
    for key in expected_true:
        assert ec[key] is True, f"{key} must remain True"

    for counter in (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "workload_action_calls",
        "network_action_calls",
    ):
        assert ec[counter] == 0, f"{counter} must be 0"

    cb = RECEIPT["collections_boundary"]
    assert cb == {
        "unit_records_schema": "user_data",
        "hardware_catalog_schema": "hardware_catalog",
        "software_catalog_schema": "software_catalog",
        "unit_identifiers_in_catalogs": False,
        "unit_identifiers_kept_in_user_data": True,
        "raw_evidence_preserved": True,
        "separate_opt_in_required_before_compute": True,
    }


def test_approval_matrix_bindings_and_human_signoff_deferred() -> None:
    dr = RECEIPT["decision_record"]
    matrix = RECEIPT["approval_matrix"]
    assert [entry["pillar"] for entry in matrix] == list(ev.REQUIRED_SIGNOFF_PILLARS)

    for entry in matrix:
        assert entry["separate_approver_required"] is True
        assert entry["advisory_ai_sufficient"] is False
        assert entry["bound_artifact_digest"] == dr["artifact_digest"]
        assert entry["bound_image_digests"] == dr["image_digests"]
        assert entry["bound_schema_version"] == dr["schema_version"]
        assert entry["offline_synthetic_rehearsal"] == "observed_pass"
        assert entry["human_operational_signoff"] == "not_run"
        assert (ROOT / "prompts" / "roles" / f"{entry['owner']}.md").is_file()


# ---------------------------------------------------------------------------
# 4. Positive, negative, not_supported, not_run, and explicit unknown checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", RECEIPT["checks"], ids=lambda c: c["case_id"])
def test_each_named_check_preserves_lineage_temporal_order_and_dispositions(
    case: dict[str, Any],
) -> None:
    assert case["expected_disposition"] in ev.ALLOWED_DISPOSITIONS
    assert case["actual_disposition"] in ev.ALLOWED_DISPOSITIONS
    assert case["expected_disposition"] == case["actual_disposition"]
    assert case["evidence_tier"] in ev.VALID_EVIDENCE_TIERS
    assert case["evidence_grade"] in ev.VALID_EVIDENCE_GRADES
    assert (ROOT / "prompts" / "roles" / f"{case['owner']}.md").is_file()

    # Three-collection lineage & passive zero-action counters.
    assert case["raw_lineage"] == {
        "collection": "user_data",
        "raw_ref_scheme": "raw-store://",
        "source_evidence_preserved": True,
    }
    assert case["cross_tenant_writes"] == 0
    assert case["mutating_endpoints_touched"] == 0
    assert case["egress_attempts"] == 0
    assert case["device_actions"] == 0
    assert case["execution_controls_set"] is False

    # Causal UTC timestamp invariant: observed_at <= ingested_at.
    ing_dt = _parse_utc_iso(case["ingested_at"])
    if case["observed_at"] is not None:
        obs_dt = _parse_utc_iso(case["observed_at"])
        assert obs_dt <= ing_dt

    unknowns = set(case.get("unknown_fields") or [])
    unsupported = set(case.get("unsupported_fields") or [])
    assert not (unknowns & unsupported), case["case_id"]

    kind = case["kind"]
    if kind == "positive":
        assert case["actual_disposition"] == "observed_pass"
        assert case["status"] in {"ok", "partial"}
        assert case["observed_at"] is not None
        assert case["evidence_grade"] != "approved-native"
    elif kind == "negative_control":
        assert case["actual_disposition"] == "expected_fail_blocked"
        assert case["status"] == "refused"
    elif kind == "out_of_scope":
        assert case["actual_disposition"] == "not_supported"
        assert case["status"] == "unsupported"
        assert unsupported
    elif kind == "deferred":
        assert case["actual_disposition"] == "not_run"
        assert case["status"] == "not_run"
        assert case["observed_at"] is None
        assert unknowns
    else:
        pytest.fail(f"Unexpected check kind {kind!r} in {case['case_id']}")


def test_explicit_unknown_not_run_not_supported_and_redaction_reporting() -> None:
    by_id = {chk["case_id"]: chk for chk in RECEIPT["checks"]}

    prd04 = by_id["PRD-04-THREE-COLLECTIONS-AND-EXPLICIT-UNKNOWNS"]
    assert prd04["status"] == "partial"
    assert prd04["unknown_fields"] == [
        "runtime.native_f3_org_managed_hosts",
        "runtime.compiled_binary_sbom_pending_runtime_lock",
        "runtime.live_postgres_ha_cluster_restore",
    ]
    assert prd04["unsupported_fields"] == []
    assert prd04["redacted_sample"] == {
        "hardware_serial": "[REDACTED-SYNTHETIC]",
        "user_email": "[REDACTED-SYNTHETIC]",
        "authorization_header": "[REDACTED-SYNTHETIC]",
    }

    prd11 = by_id["PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE"]
    assert prd11["actual_disposition"] == "not_supported"
    assert prd11["unsupported_fields"] == [
        "environment.live_production_cluster",
        "enrollment.byod_unmanaged_device",
        "compute.unconsented_workload_execution",
    ]
    assert prd11["unknown_fields"] == []

    prd12 = by_id["PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED"]
    assert prd12["actual_disposition"] == "not_run"
    assert prd12["observed_at"] is None
    assert prd12["unknown_fields"] == [
        "approval.human_6a_signoff_bundle",
        "runtime.live_postgres_16_restore_drill",
    ]
    assert prd12["unsupported_fields"] == []

    lim_disps = {
        item["limitation_id"]: item["disposition"]
        for item in RECEIPT["decision_record"]["known_limitations"]
    }
    assert lim_disps == EXPECTED_KNOWN_LIMITATION_DISPOSITIONS

    ncc_disps = {
        item["case_id"]: item["disposition"]
        for item in RECEIPT["non_covered_cases"]
    }
    assert ncc_disps == EXPECTED_NON_COVERED_DISPOSITIONS
    for item in RECEIPT["non_covered_cases"]:
        assert item["reason"] and item["next_action"]
        assert (ROOT / "prompts" / "roles" / f"{item['owner']}.md").is_file()


# ---------------------------------------------------------------------------
# 5. Negative controls: failed negative control & missing evidence block all
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("neg_id", EXPECTED_NEGATIVE_CONTROL_IDS)
@pytest.mark.parametrize("bad_disp", ("observed_pass", "not_run", "not_supported"))
def test_failed_negative_control_blocks_receipt_and_promotion(
    neg_id: str, bad_disp: str
) -> None:
    broken = copy.deepcopy(RECEIPT)
    for chk in broken["checks"]:
        if chk["case_id"] == neg_id:
            chk["actual_disposition"] = bad_disp

    readiness = ev.evaluate_production_readiness_receipt(broken, root=ROOT)
    assert readiness["valid"] is False
    assert readiness["decision"] == "block"
    assert readiness["operational_approval_granted"] is False
    assert f"negative_control_failed:{neg_id}" in readiness["violations"]

    gate = ev.evaluate_production_promotion_gate(
        broken, approvals=_synthetic_distinct_approvals(), root=ROOT
    )
    assert gate["promotion_allowed"] is False
    assert gate["decision"] == "block"
    assert gate["operational_approval_granted"] is False
    assert f"negative_control_failed:{neg_id}" in gate["violations"]


@pytest.mark.parametrize(
    ("label", "mutator", "expected_violation"),
    [
        (
            "missing_restore_drill_id",
            lambda r: r["decision_record"]["validated_restoration"].__setitem__(
                "restore_drill_id", ""
            ),
            "missing_restore_drill_id",
        ),
        (
            "invalid_backup_digest",
            lambda r: r["decision_record"]["validated_restoration"].__setitem__(
                "backup_digest", "not-sha256"
            ),
            "invalid_restoration_backup_digest",
        ),
        (
            "missing_sbom_ref",
            lambda r: r["decision_record"].__setitem__("sbom_ref", ""),
            "missing_sbom_ref",
        ),
        (
            "missing_provenance_ref",
            lambda r: r["decision_record"].__setitem__("provenance_ref", ""),
            "missing_provenance_ref",
        ),
        (
            "not_immutable",
            lambda r: r["decision_record"].__setitem__("immutable", False),
            "decision_artifact_not_immutable",
        ),
        (
            "not_reviewed",
            lambda r: r["decision_record"].__setitem__("reviewed", False),
            "decision_artifact_not_reviewed",
        ),
        (
            "missing_pinned_input",
            lambda r: r["input_digests"].pop("docs/release/rollback.md"),
            "missing_input_digest:docs/release/rollback.md",
        ),
        (
            "mismatched_pinned_input",
            lambda r: r["input_digests"].__setitem__(
                "docs/release/rollback.md", "sha256:" + ("f" * 64)
            ),
            "digest_mismatch:docs/release/rollback.md",
        ),
        (
            "upstream_wp05_failed",
            lambda r: r["dependency_gates"].__setitem__(
                "e20_wp05_beta_gate_passed", False
            ),
            "dependency_gate_not_passed:e20_wp05_beta_gate_passed",
        ),
        (
            "upstream_e16_failed",
            lambda r: r["dependency_gates"].__setitem__(
                "e16_wp21_security_tests_passed", False
            ),
            "dependency_gate_not_passed:e16_wp21_security_tests_passed",
        ),
        (
            "observed_after_ingested",
            lambda r: r["checks"][0].__setitem__("observed_at", "2026-12-06T12:00:06Z"),
            "invalid_observed_at:PRD-01-CANDIDATE-ARTIFACT-AND-IMAGE-DIGESTS",
        ),
        (
            "naive_ingested_timestamp",
            lambda r: r["checks"][0].__setitem__("ingested_at", "2026-12-06T12:00:05"),
            "invalid_ingested_at:PRD-01-CANDIDATE-ARTIFACT-AND-IMAGE-DIGESTS",
        ),
        (
            "nonzero_egress_counter",
            lambda r: r["checks"][0].__setitem__("egress_attempts", 1),
            "nonzero_check_counter:egress_attempts:PRD-01-CANDIDATE-ARTIFACT-AND-IMAGE-DIGESTS",
        ),
        (
            "raw_evidence_not_preserved",
            lambda r: r["collections_boundary"].__setitem__(
                "raw_evidence_preserved", False
            ),
            "raw_evidence_not_preserved",
        ),
        (
            "wrong_catalog_schema",
            lambda r: r["collections_boundary"].__setitem__(
                "hardware_catalog_schema", "user_data"
            ),
            "invalid_hardware_catalog_schema",
        ),
        (
            "negative_evidence_age",
            lambda r: r.__setitem__("evidence_age_days", -1),
            "stale_or_invalid_evidence",
        ),
        (
            "non_synthetic_flag",
            lambda r: r.__setitem__("synthetic_only", False),
            "non_synthetic_fixture",
        ),
        (
            "real_pii_flag",
            lambda r: r.__setitem__("contains_real_pii_or_serials", True),
            "real_pii_or_serials_disallowed",
        ),
        (
            "redaction_false",
            lambda r: r.__setitem__("redacted", False),
            "redaction_missing",
        ),
    ],
)
def test_missing_evidence_and_boundary_violations_block_promotion(
    label: str, mutator: Any, expected_violation: str
) -> None:
    broken = copy.deepcopy(RECEIPT)
    mutator(broken)
    gate = ev.evaluate_production_promotion_gate(
        broken, approvals=_synthetic_distinct_approvals(), root=ROOT
    )
    assert gate["promotion_allowed"] is False, label
    assert gate["decision"] == "block", label
    assert gate["operational_approval_granted"] is False, label
    assert expected_violation in gate["violations"], label


def test_execution_control_flip_counters_and_approval_tampering_fail_closed() -> None:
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
        broken = copy.deepcopy(RECEIPT)
        broken["execution_controls"][flag] = True
        res = ev.evaluate_production_readiness_receipt(broken, root=ROOT)
        assert res["valid"] is False
        assert f"execution_control_violation:{flag}" in res["violations"]

    for flag in (
        "read_only_surface_only",
        "workload_actions_stubbed",
        "network_actions_stubbed",
        "organization_managed_only",
    ):
        broken = copy.deepcopy(RECEIPT)
        broken["execution_controls"][flag] = False
        res = ev.evaluate_production_readiness_receipt(broken, root=ROOT)
        assert res["valid"] is False
        assert f"execution_control_violation:{flag}" in res["violations"]

    for counter in (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "workload_action_calls",
        "network_action_calls",
    ):
        broken = copy.deepcopy(RECEIPT)
        broken["execution_controls"][counter] = 1
        res = ev.evaluate_production_readiness_receipt(broken, root=ROOT)
        assert res["valid"] is False
        assert f"nonzero_control_counter:{counter}" in res["violations"]

    # Anonymous approver & invalid role must block promotion.
    approvals = _synthetic_distinct_approvals()
    approvals["operational"]["approver_id"] = ""
    approvals["privacy"]["owner_role"] = "NONEXISTENT_ROLE"
    gate = ev.evaluate_production_promotion_gate(
        copy.deepcopy(RECEIPT), approvals=approvals, root=ROOT
    )
    assert gate["promotion_allowed"] is False
    assert "self_or_anonymous_approval_rejected:operational" in gate["violations"]
    assert "invalid_signoff_role:privacy" in gate["violations"]


# ---------------------------------------------------------------------------
# 6. Disposable rollback & incident ownership rehearsal + secret hygiene
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("environment", ("local_lab_synthetic", "staging_disposable"))
@pytest.mark.parametrize("incident_class", ev.REQUIRED_INCIDENT_CLASSES)
def test_disposable_rollback_and_incident_ownership_rehearsal_across_envs(
    environment: str, incident_class: str
) -> None:
    cand_digest = RECEIPT["decision_record"]["artifact_digest"]

    smoke_fail = ev.rehearse_rollback_and_incident_ownership(
        incident_class=incident_class,
        environment=environment,
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        smoke_check_passed=False,
        root=ROOT,
    )
    assert smoke_fail["rehearsal_passed"] is True
    assert smoke_fail["promotion_blocked"] is True
    assert smoke_fail["rollback_executed"] is True
    assert smoke_fail["restored_version"] == BETA_RECEIPT["version"]
    assert smoke_fail["restored_digest"] == BETA_RECEIPT["artifact"]["artifact_digest"]
    assert smoke_fail["collection_boundary"] == "user_data"
    assert smoke_fail["reconciled_counts"] == {
        "user_data": 5,
        "hardware_catalog": 5,
        "software_catalog": 5,
    }
    assert smoke_fail["compute_opt_in"] is False
    assert smoke_fail["operational_approval_granted"] is False
    assert smoke_fail["comms_marker"] == "[REDACTED-SYNTHETIC]"
    assert smoke_fail["disposition"] == "expected_fail_blocked"

    healthy = ev.rehearse_rollback_and_incident_ownership(
        incident_class=incident_class,
        environment=environment,
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        smoke_check_passed=True,
        root=ROOT,
    )
    assert healthy["rehearsal_passed"] is True
    assert healthy["promotion_blocked"] is False
    assert healthy["rollback_executed"] is False
    assert healthy["disposition"] == "observed_pass"
    assert healthy["operational_approval_granted"] is False


def test_documented_stop_and_secret_hygiene_controls() -> None:
    stop = RECEIPT["decision_record"]["documented_stop"]
    assert stop["stop_id"] == "stop-e20-wp06-prod-readiness-001"
    assert len(stop["trigger_conditions"]) == 5
    assert len(stop["immediate_actions"]) == 4
    assert stop["rehearsed_offline"] is True
    assert (ROOT / "prompts" / "roles" / f"{stop['incident_commander_role']}.md").is_file()
    assert (ROOT / "prompts" / "roles" / f"{stop['escalation_owner_role']}.md").is_file()

    # Invalid rollback digest fails closed in rehearsal.
    cand_digest = RECEIPT["decision_record"]["artifact_digest"]
    bad_rb = ev.rehearse_rollback_and_incident_ownership(
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        rollback_digest="invalid",
        smoke_check_passed=False,
        root=ROOT,
    )
    assert bad_rb["rehearsal_passed"] is False
    assert bad_rb["promotion_blocked"] is True
    assert bad_rb["reason"] == "invalid_rollback_target_digest"

    # Receipt, runbook, and this test file must contain zero secret markers or home paths.
    serialized = json.dumps(RECEIPT)
    this_text = THIS_TEST_PATH.read_text(encoding="utf-8")
    synthetic_secret_tokens = (
        "BEGIN " + "PRIVATE KEY",
        "ghp" + "_exampletokenvalue0000",
        "AKIA" + "IOSFODNN7EXAMPLE",
        "xoxb" + "-example-slack-token",
    )
    for token in synthetic_secret_tokens:
        assert token not in serialized
        assert token not in RUNBOOK
        assert token not in this_text

    home_prefixes = ("/" + "Users/", "/" + "home/", "C:\\" + "Users\\")
    for prefix in home_prefixes:
        assert prefix not in serialized
        assert prefix not in RUNBOOK
        assert prefix not in this_text

    # Injecting any secret pattern fails closed in evaluator.
    for pat in ev.SECRET_PATTERNS:
        tampered = copy.deepcopy(RECEIPT)
        tampered["checks"][0]["reason"] = f"synthetic-{pat}-marker"
        res = ev.evaluate_production_readiness_receipt(tampered, root=ROOT)
        assert res["valid"] is False
        assert f"secret_pattern_detected:{pat}" in res["violations"]
