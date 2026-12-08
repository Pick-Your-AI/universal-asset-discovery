"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP16-T01-ST02 (#1526).

Executes the named synthetic collector compatibility maintenance controls and
verifies exact expected vs. actual dispositions, pinned input digests, artifact
hashes, prior (1.0.0) vs. current (1.1.0) matrix replay behavior (additive field,
missing field, absent=unknown, retired API, unsupported platform), package-specific
invariants across onboarded collector modules, three-collection isolation, and
explicit unexercised-capability disclosures without mutating receipts or docs:

  - ``tests/fixtures/release/e20-wp16/receipt.json`` (pinned WP16 receipt)
  - ``docs/release/collector-compatibility.md`` (pinned WP16 runbook)
  - ``tests/contracts/e20_wp16_and_verify_collector_maintenance_and_retirement.py``
  - ``packages/uad_collector_version_management/collector_version_management.py``
  - ``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``
  - ``collectors/foldingathome/client.py``
  - ``collectors/fleet/assessment.py``
  - ``collectors/android/platform/capability_registry.py``
  - ``collectors/network/import/inventory_import.py``
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only;
``operational_approval_granted`` stays False and ``passive_discovery_only`` stays True.
"""

from __future__ import annotations

import ast
import copy
import hashlib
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP16-T01-ST02"
ISSUE_NUMBER = 1526
PARENT_WORK_ITEM_ID = "UAD-E20-WP16-T01"
PARENT_ISSUE_NUMBER = 1519
SIBLING_WORK_ITEM_ID = "UAD-E20-WP16-T01-ST01"
SIBLING_ISSUE_NUMBER = 1525

EVAL_MODULE_KEY = "uad_e20_wp16_st02_evaluator"
COLLECTOR_VER_MODULE_KEY = "uad_e20_wp16_st02_collector_version_management"
BOINC_MODULE_KEY = "uad_e20_wp16_st02_boinc_rpc_client"
FAH_MODULE_KEY = "uad_e20_wp16_st02_fah_client"
FLEET_MODULE_KEY = "uad_e20_wp16_st02_fleet_assessment"
ANDROID_MODULE_KEY = "uad_e20_wp16_st02_android_capability_registry"
NETWORK_MODULE_KEY = "uad_e20_wp16_st02_network_inventory_import"

ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP16-T01-ST02.md"
DOC_PATH = ROOT / "docs" / "release" / "collector-compatibility.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp16" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp16_and_verify_collector_maintenance_and_retirement.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp16_and_verify_collector_maintenance_and_retirement.py"
)
ST01_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp16_st01_collector_maintenance_and_retirement_c.py"
)
SCHEMA_V1_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
CAPABILITIES_DOC_PATH = ROOT / "docs" / "platform-support" / "capabilities.md"
SOURCE_MATRIX_PATH = ROOT / "project" / "source-matrix.yaml"
COLLECTOR_VER_PATH = (
    ROOT / "packages" / "uad_collector_version_management" / "collector_version_management.py"
)
BOINC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
FAH_CLIENT_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
FLEET_ASSESSMENT_PATH = ROOT / "collectors" / "fleet" / "assessment.py"
OSQUERY_ADAPTER_PATH = (
    ROOT / "collectors" / "osquery" / "osquery-integration" / "osquery_adapter.py"
)
APPLE_MDM_PATH = ROOT / "collectors" / "apple" / "mdm" / "apple_mdm.py"
ANDROID_CAP_PATH = ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
NETWORK_IMPORT_PATH = ROOT / "collectors" / "network" / "import" / "inventory_import.py"
FLEET_ASSESSMENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-architecture-assessment.json"
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "subprocess",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "urllib3",
    }
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt_token"),
)

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-DAEMON-AND-MDM-RUN",
        "area": "live_collector_daemons_and_enrolled_devices",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Live BOINC/Folding@home daemons, live Fleet v4.62.0 server, live "
            "osqueryd agents, enrolled Android/Apple MDM hardware, and live SNMPv3 "
            "switch polling are deferred out of the offline synthetic suite."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp16/receipt.json",
        "non_covered_key": "live-daemon-and-mdm-hardware-run",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-USER-BYOD-TELEMETRY",
        "area": "live_user_or_byod_device_telemetry_and_compute",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Production user devices, unredacted device serials/IMEIs, and compute "
            "workload execution (fold, run_benchmarks, device_control) remain "
            "unsupported under passive_discovery_only."
        ),
        "evidence_ref": "docs/release/collector-compatibility.md",
        "non_covered_key": "live-user-byod-telemetry-out-of-scope",
    },
    {
        "capability_id": "UNEXERCISED-BINARY-MAINTENANCE-BUNDLE-DIGEST",
        "area": "collector_binary_bundle_packaging",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "synthetic_maintenance_bundle_digest uses the zero placeholder "
            "sha256:0000...; binary collector packaging is not executed here."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp16/receipt.json",
        "non_covered_key": "synthetic-maintenance-bundle-digest",
    },
    {
        "capability_id": "UNEXERCISED-UNLISTED-PLATFORM-COMPATIBILITY",
        "area": "unlisted_os_platform_support_such_as_freebsd",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Platforms absent from compatibility matrices (for example freebsd-14) "
            "resolve explicitly to unknown and fail closed without guessing."
        ),
        "evidence_ref": "docs/release/collector-compatibility.md",
        "non_covered_key": "RPL-ABSENT-PLATFORM-UNKNOWN",
    },
)


def _load_unique_module(module_key: str, module_path: Path) -> Any:
    """Load a module under a unique sys.modules key before exec_module."""
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_key} from {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_unique_module(EVAL_MODULE_KEY, EVAL_PATH)
collector_ver_mod = _load_unique_module(COLLECTOR_VER_MODULE_KEY, COLLECTOR_VER_PATH)
boinc_mod = _load_unique_module(BOINC_MODULE_KEY, BOINC_CLIENT_PATH)
fah_mod = _load_unique_module(FAH_MODULE_KEY, FAH_CLIENT_PATH)
fleet_mod = _load_unique_module(FLEET_MODULE_KEY, FLEET_ASSESSMENT_PATH)
android_mod = _load_unique_module(ANDROID_MODULE_KEY, ANDROID_CAP_PATH)
network_mod = _load_unique_module(NETWORK_MODULE_KEY, NETWORK_IMPORT_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")
PRIOR_MATRIX: dict[str, Any] = RECEIPT["compatibility_matrices"]["prior"]
CURRENT_MATRIX: dict[str, Any] = RECEIPT["compatibility_matrices"]["current"]


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _eval_offline(
    matrix: dict[str, Any],
    fixture: dict[str, Any],
    *,
    at: str | None = None,
) -> dict[str, Any]:
    """Run ev.evaluate_fixture_against_matrix with network and subprocess blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.evaluate_fixture_against_matrix(matrix, fixture, at=at)


def _replay_offline(
    prior_matrix: dict[str, Any],
    current_matrix: dict[str, Any],
    fixture: dict[str, Any],
) -> dict[str, Any]:
    """Run ev.replay_prior_and_current with network and subprocess blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.replay_prior_and_current(prior_matrix, current_matrix, fixture)


def _verify_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    """Run ev.validate_maintenance_receipt with network and subprocess blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.validate_maintenance_receipt(receipt, root=root)


# ---------------------------------------------------------------------------
# 1. Offline stdlib isolation, pinned artifact hashes, and governance guards
# ---------------------------------------------------------------------------


def test_st02_suite_is_stdlib_only_offline_and_free_of_local_paths_or_secrets() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])

    assert imported_roots <= ALLOWED_TEST_IMPORTS, imported_roots - ALLOWED_TEST_IMPORTS
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)

    for key in (
        EVAL_MODULE_KEY,
        COLLECTOR_VER_MODULE_KEY,
        BOINC_MODULE_KEY,
        FAH_MODULE_KEY,
        FLEET_MODULE_KEY,
        ANDROID_MODULE_KEY,
        NETWORK_MODULE_KEY,
    ):
        assert key in sys.modules

    assert not LOCAL_HOME_PATH_RE.search(source)
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(source), label

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_st02_prompt_pinned_digests_artifact_hashes_and_governance_flags() -> None:
    required_paths = (
        ST02_PROMPT_PATH,
        DOC_PATH,
        RECEIPT_PATH,
        EVAL_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        SCHEMA_V1_PATH,
        DUAL_SOURCE_PATH,
        THREE_COLLECTIONS_PATH,
        CAPABILITIES_DOC_PATH,
        SOURCE_MATRIX_PATH,
        COLLECTOR_VER_PATH,
        BOINC_CLIENT_PATH,
        FAH_CLIENT_PATH,
        FLEET_ASSESSMENT_PATH,
        OSQUERY_ADAPTER_PATH,
        APPLE_MDM_PATH,
        ANDROID_CAP_PATH,
        NETWORK_IMPORT_PATH,
        FLEET_ASSESSMENT_FIXTURE_PATH,
    )
    for path in required_paths:
        assert path.is_file(), f"Missing expected artifact: {path}"

    assert WORK_ITEM_ID in ST02_PROMPT_DOC
    assert "tests/fixtures/release/e20-wp16/receipt.json" in ST02_PROMPT_DOC
    assert f"#{ISSUE_NUMBER}" in RUNBOOK
    assert "ST02" in RUNBOOK

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == "UAD-E20-WP16"
    assert RECEIPT["subtasks"] == [SIBLING_WORK_ITEM_ID, WORK_ITEM_ID]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "local_lab_synthetic"
    assert RECEIPT["evidence_kind"] == "synthetic_disposable_only"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_collector_compatibility_verified_no_operational_approval"
    )

    input_digests = RECEIPT["input_digests"]
    assert len(input_digests) == 17
    for rel_path, expected_sha in input_digests.items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_file(target) == expected_sha, rel_path
        assert rel_path in RUNBOOK
        assert expected_sha in RUNBOOK

    artifact_hashes = RECEIPT["artifact_hashes"]
    for rel_path in (ev.DOC_REL_PATH, ev.EVALUATOR_REL_PATH):
        assert _sha256_file(ROOT / rel_path) == artifact_hashes[rel_path], rel_path
    assert ev.EVALUATOR_REL_PATH in RUNBOOK
    assert artifact_hashes[ev.EVALUATOR_REL_PATH] in RUNBOOK

    assert artifact_hashes["synthetic_maintenance_bundle_digest"] == "sha256:" + ("0" * 64)
    assert "never grants operational approval" in artifact_hashes["synthetic_maintenance_bundle_note"]


# ---------------------------------------------------------------------------
# 2. Named synthetic control execution & failed negative control blocking
# ---------------------------------------------------------------------------


def test_execute_named_synthetic_controls_captures_exact_dispositions() -> None:
    controls = RECEIPT["controls"]
    by_kind: dict[str, list[str]] = {
        "positive": [],
        "negative_control": [],
        "deferred": [],
        "out_of_scope": [],
    }
    for ctrl in controls:
        cid = ctrl["id"]
        kind = ctrl["kind"]
        assert kind in by_kind, cid
        by_kind[kind].append(cid)
        exp = ctrl["expected_disposition"]
        act = ctrl["actual_disposition"]
        assert exp in VALID_DISPOSITIONS, cid
        assert act in VALID_DISPOSITIONS, cid
        assert act == exp, cid
        assert ctrl["operational_approval_granted"] is False, cid

        if "fixture" in ctrl:
            matrix_ref = PRIOR_MATRIX if ctrl.get("matrix_target") == "prior" else CURRENT_MATRIX
            outcome = _eval_offline(matrix_ref, ctrl["fixture"])
            assert outcome["disposition"] == act, cid
            assert outcome["classification"] == ctrl["expected_classification"], cid
            assert outcome["operational_approval_granted"] is False, cid
            assert outcome["passive_discovery_only"] is True, cid
            assert outcome["compute_opt_in"] is False, cid
            if kind == "positive":
                assert outcome["compatible"] is True, cid
                assert act == "observed_pass", cid
            else:
                assert outcome["compatible"] is False, cid
                assert act == "expected_fail_blocked", cid
        else:
            if kind == "deferred":
                assert act == "not_run", cid
            else:
                assert kind == "out_of_scope"
                assert act == "not_supported", cid
            assert cid in RECEIPT["non_covered_cases"], cid
            assert RECEIPT["non_covered_cases"][cid]["disposition"] == act, cid
            assert RECEIPT["non_covered_cases"][cid]["owner"] == ctrl["owner"], cid

    assert len(by_kind["positive"]) == 3
    assert len(by_kind["negative_control"]) == 5
    assert len(by_kind["deferred"]) == 1
    assert len(by_kind["out_of_scope"]) == 1


@pytest.mark.parametrize(
    "neg_id",
    [ctrl["id"] for ctrl in RECEIPT["controls"] if ctrl["kind"] == "negative_control"],
)
def test_any_failed_negative_control_blocks_receipt(neg_id: str) -> None:
    # Case A: actual_disposition coerced to observed_pass.
    flipped_actual = copy.deepcopy(RECEIPT)
    for ctrl in flipped_actual["controls"]:
        if ctrl["id"] == neg_id:
            ctrl["actual_disposition"] = "observed_pass"
    res_actual = _verify_offline(flipped_actual, root=ROOT)
    assert res_actual["valid"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res_actual["violations"]
    assert f"control_matrix_disposition_mismatch:{neg_id}" in res_actual["violations"]
    assert any(v.startswith(f"disposition_mismatch:{neg_id}:") for v in res_actual["violations"])

    # Case B: both expected and actual coerced to observed_pass.
    flipped_both = copy.deepcopy(RECEIPT)
    for ctrl in flipped_both["controls"]:
        if ctrl["id"] == neg_id:
            ctrl["expected_disposition"] = "observed_pass"
            ctrl["actual_disposition"] = "observed_pass"
    res_both = _verify_offline(flipped_both, root=ROOT)
    assert res_both["valid"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res_both["violations"]
    assert f"control_matrix_disposition_mismatch:{neg_id}" in res_both["violations"]

    # Case C: expected_classification drifted from evaluator output.
    drifted_cls = copy.deepcopy(RECEIPT)
    for ctrl in drifted_cls["controls"]:
        if ctrl["id"] == neg_id:
            ctrl["expected_classification"] = "exact_match"
    res_cls = _verify_offline(drifted_cls, root=ROOT)
    assert res_cls["valid"] is False
    assert f"control_matrix_classification_mismatch:{neg_id}" in res_cls["violations"]


@pytest.mark.parametrize(
    "non_cov_id",
    [
        ctrl["id"]
        for ctrl in RECEIPT["controls"]
        if ctrl["actual_disposition"] in ("not_run", "not_supported")
    ],
)
def test_non_covered_dispositions_never_coerce_to_pass_and_block_ops(non_cov_id: str) -> None:
    promoted_actual = copy.deepcopy(RECEIPT)
    for ctrl in promoted_actual["controls"]:
        if ctrl["id"] == non_cov_id:
            ctrl["actual_disposition"] = "observed_pass"
    res_promoted = _verify_offline(promoted_actual, root=ROOT)
    assert res_promoted["valid"] is False
    assert any(v.startswith(f"disposition_mismatch:{non_cov_id}:") for v in res_promoted["violations"])
    assert res_promoted["operational_approval_granted"] is False

    promoted_both = copy.deepcopy(RECEIPT)
    for ctrl in promoted_both["controls"]:
        if ctrl["id"] == non_cov_id:
            ctrl["expected_disposition"] = "observed_pass"
            ctrl["actual_disposition"] = "observed_pass"
    ops_both = ev.evaluate_operational_approval(promoted_both, root=ROOT)
    assert ops_both["approved"] is False
    assert "synthetic_evidence_only" in ops_both["reasons"]
    assert "non_covered_cases_present" in ops_both["reasons"]

    omitted_ncc = copy.deepcopy(RECEIPT)
    omitted_ncc["non_covered_cases"].pop(non_cov_id)
    res_omitted = _verify_offline(omitted_ncc, root=ROOT)
    assert res_omitted["valid"] is False
    assert f"undocumented_non_covered_control:{non_cov_id}" in res_omitted["violations"]


@pytest.mark.parametrize("bad_disposition", ["unknown", "pass", "skipped", "assumed_pass", ""])
def test_unknown_or_invalid_dispositions_rejected_fail_closed(bad_disposition: str) -> None:
    bad_ctrl = copy.deepcopy(RECEIPT)
    bad_ctrl["controls"][0]["actual_disposition"] = bad_disposition
    res_ctrl = _verify_offline(bad_ctrl, root=ROOT)
    assert res_ctrl["valid"] is False
    assert f"UNKNOWN_DISPOSITION_REJECTED:{bad_ctrl['controls'][0]['id']}" in res_ctrl["violations"]

    bad_chk = copy.deepcopy(RECEIPT)
    bad_chk["checklist"][0]["actual_disposition"] = bad_disposition
    res_chk = _verify_offline(bad_chk, root=ROOT)
    assert res_chk["valid"] is False
    assert (
        f"UNKNOWN_DISPOSITION_REJECTED:checklist:{bad_chk['checklist'][0]['id']}"
        in res_chk["violations"]
    )


# ---------------------------------------------------------------------------
# 3. Prior (1.0.0) vs Current (1.1.0) matrix replay & absence=unknown
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "replay_fx",
    RECEIPT["replay_fixtures"],
    ids=lambda fx: fx["id"],
)
def test_replay_all_receipt_fixtures_against_prior_and_current_matrices(
    replay_fx: dict[str, Any],
) -> None:
    replayed = _replay_offline(PRIOR_MATRIX, CURRENT_MATRIX, replay_fx)
    assert replayed["operational_approval_granted"] is False

    for phase, outcome_key in (("prior", "prior_outcome"), ("current", "current_outcome")):
        observed = replayed[phase]
        recorded = replay_fx[outcome_key]
        assert observed["disposition"] == recorded["disposition"]
        assert observed["classification"] == recorded["classification"]
        assert observed["state"] == recorded["state"]
        assert observed["unknown_fields"] == recorded["unknown_fields"]
        assert observed["operational_approval_granted"] is False
        assert observed["passive_discovery_only"] is True
        assert observed["compute_opt_in"] is False
        assert observed["absent_means_unknown"] is True


@pytest.mark.parametrize("adapter_id", ev.ONBOARDED_ADAPTERS)
def test_all_seven_adapters_additive_retired_unknown_and_unsupported_replay(
    adapter_id: str,
) -> None:
    prior_spec = PRIOR_MATRIX["adapters"][adapter_id]
    current_spec = CURRENT_MATRIX["adapters"][adapter_id]

    active_versions = [
        ver
        for ver, meta in current_spec["supported_collector_versions"].items()
        if meta.get("status") == "active"
    ]
    assert active_versions, adapter_id
    active_ver = active_versions[-1]
    platform = current_spec["supported_platforms"][0]
    active_api = current_spec["active_apis"][0]
    required_fields = list(current_spec["required_fields"])
    additive_field = current_spec["additive_fields"][0]

    # 1. Exact baseline match on current matrix.
    base_fixture = {
        "adapter_id": adapter_id,
        "collector_version": active_ver,
        "platform": platform,
        "api_surface": active_api,
        "environment": "local_lab_synthetic",
        "target_collection": "user_data",
        "permission_granted": True,
        "payload_fields": list(required_fields),
    }
    res_base = _eval_offline(CURRENT_MATRIX, base_fixture)
    assert res_base["compatible"] is True
    assert res_base["classification"] == "exact_match"
    assert res_base["disposition"] == "observed_pass"
    assert res_base["quality_state"] == "observed"
    assert res_base["unknown_fields"] == []

    # 2. Additive field: preserved in unknown_fields on prior, recognized on current.
    additive_fixture = {**base_fixture, "payload_fields": [*required_fields, additive_field]}
    replayed_add = _replay_offline(PRIOR_MATRIX, CURRENT_MATRIX, additive_fixture)
    assert replayed_add["prior"]["compatible"] is True
    assert replayed_add["prior"]["classification"] == "compatible_additive_unknown_preserved"
    assert replayed_add["prior"]["unknown_fields"] == [additive_field]
    assert replayed_add["prior"]["quality_state"] == "unknown"
    assert replayed_add["current"]["compatible"] is True
    assert replayed_add["current"]["classification"] == "compatible_additive_recognized"
    assert replayed_add["current"]["unknown_fields"] == []
    assert replayed_add["current"]["quality_state"] == "observed"

    # 3. Missing required field fails closed with state=unknown.
    missing_req_fixture = {**base_fixture, "payload_fields": required_fields[1:]}
    res_req = _eval_offline(CURRENT_MATRIX, missing_req_fixture)
    assert res_req["compatible"] is False
    assert res_req["classification"] == "refuse_missing_required_field"
    assert res_req["disposition"] == "expected_fail_blocked"
    assert res_req["state"] == "unknown"
    assert res_req["missing_fields"] == [required_fields[0]]

    # 4. Missing optional capability field remains explicitly unknown.
    optional_field = current_spec["optional_fields"][0]
    missing_cap_fixture = {**base_fixture, "absent_capability_fields": [optional_field]}
    res_cap = _eval_offline(CURRENT_MATRIX, missing_cap_fixture)
    assert res_cap["compatible"] is True
    assert res_cap["classification"] == "partial_unknown_fields"
    assert res_cap["unknown_fields"] == [optional_field]
    assert res_cap["quality_state"] == "unknown"

    # 5. Retired collector version and retired API fail closed with migration target.
    retired_ver = next(iter(current_spec["retired_collector_versions"]))
    res_ret_ver = _eval_offline(CURRENT_MATRIX, {**base_fixture, "collector_version": retired_ver})
    assert res_ret_ver["compatible"] is False
    assert res_ret_ver["classification"] == "refuse_retired"
    assert res_ret_ver["state"] == "retired"
    assert res_ret_ver["migration_target"] in current_spec["supported_collector_versions"]

    retired_api = next(iter(current_spec["retired_apis"]))
    res_ret_api = _eval_offline(CURRENT_MATRIX, {**base_fixture, "api_surface": retired_api})
    assert res_ret_api["compatible"] is False
    assert res_ret_api["classification"] == "refuse_retired"
    assert res_ret_api["state"] == "retired"
    assert res_ret_api["migration_target"] in current_spec["active_apis"]

    # 6. Explicit unsupported platform -> not_supported; unlisted platform -> unknown.
    unsupported_plat = current_spec["unsupported_platforms"][0]
    res_unsup = _eval_offline(CURRENT_MATRIX, {**base_fixture, "platform": unsupported_plat})
    assert res_unsup["compatible"] is False
    assert res_unsup["state"] == "not_supported"
    assert res_unsup["disposition"] == "not_supported"
    assert res_unsup["classification"] == "refuse_not_supported"

    res_unlisted = _eval_offline(CURRENT_MATRIX, {**base_fixture, "platform": "plan9-unlisted"})
    assert res_unlisted["compatible"] is False
    assert res_unlisted["state"] == "unknown"
    assert res_unlisted["quality_state"] == "unknown"
    assert res_unlisted["absent_means_unknown"] is True
    assert res_unlisted["disposition"] == "expected_fail_blocked"
    assert res_unlisted["classification"] == "refuse_unknown"
    assert prior_spec["additive_fields"] == []


# ---------------------------------------------------------------------------
# 4. Package-specific invariants across collector modules & 3 collections
# ---------------------------------------------------------------------------


def test_collector_version_management_package_invariants() -> None:
    matrix = collector_ver_mod.COMPATIBILITY_MATRIX
    assert matrix["bastet-collector"]["current"] == "2.0.0"
    assert matrix["generic-http-collector"]["current"] == "1.3.0"
    assert collector_ver_mod.native_schema(matrix["bastet-collector"]) == "2.0.0"
    assert collector_ver_mod.native_schema(matrix["generic-http-collector"]) == "1.3.0"

    for token in ("", "unknown", "?", "none", "-1.0.0"):
        assert collector_ver_mod.Version.parse(token) is None

    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "2.0.0", "2.0.0").verdict
        == "compatible"
    )
    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "1.5.0", "1.0.0").verdict == "upgrade"
    )
    fb = collector_ver_mod.assess(matrix, "bastet-collector", "3.0.0", "3.0.0")
    assert fb.verdict == "fallback" and fb.fallback_version == "2.5.0"

    assert (
        collector_ver_mod.assess(matrix, "unknown-collector", "1.0.0", "1.0.0").reason
        == "unknown_collector"
    )
    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "unknown", "1.0.0").reason
        == "unknown_version"
    )
    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "1.5.0", "2.0.0").reason
        == "version_outside_schema_window"
    )

    ledger = collector_ver_mod.CollectorLedger(matrix)
    rec_v1 = collector_ver_mod.CollectorRecord(
        collector_name="bastet-collector",
        collector_version="1.5.0",
        schema_version="1.0.0",
        source_contract_version="1.0.0",
        payload={"device_id": "synth-device-001"},
        build_id="synth-build-001",
        provenance=("ingested:raw-v1",),
    )
    rec_quarantine = collector_ver_mod.CollectorRecord(
        collector_name="bastet-collector",
        collector_version="unknown",
        schema_version="1.0.0",
        source_contract_version="1.0.0",
        payload={"device_id": "synth-device-002"},
    )
    assert ledger.ingest(rec_v1).verdict == "upgrade"
    assert ledger.ingest(rec_quarantine).verdict == "quarantine"
    derived = ledger.upgrade_record(rec_v1)
    assert derived.schema_version == "2.0.0"
    assert derived.provenance == ("ingested:raw-v1", "upgraded:1.0.0->2.0.0")
    assert ledger.records("bastet-collector", "1.0.0") == (rec_v1,)
    assert ledger.records("bastet-collector", "2.0.0") == (derived,)
    assert len(ledger.quarantine()) == 1
    assert ledger.quarantine()[0].reason == "unknown_version"


def test_boinc_and_foldingathome_passive_collector_invariants() -> None:
    class _FakeBoincTransport:
        def __init__(self, reply_xml: str) -> None:
            self.sent: list[bytes] = []
            self.connected: tuple[str, int] | None = None
            self._reply = reply_xml.encode("utf-8")

        def connect(self, host: str, port: int) -> None:
            self.connected = (host, port)

        def send(self, frame: bytes) -> None:
            self.sent.append(frame)

        def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
            return self._reply

    # Non-loopback host is rejected before any connection.
    with pytest.raises(boinc_mod.RpcClientError) as exc_host:
        boinc_mod.BoincRpcClient(_FakeBoincTransport(""), host="192.0.2.10")
    assert exc_host.value.disposition == "unsupported_transport"

    # Mutating RPCs are rejected pre-wire (zero bytes sent).
    transport_mut = _FakeBoincTransport("")
    client_mut = boinc_mod.BoincRpcClient(transport_mut)
    for mut_rpc in ("run_benchmarks", "project_attach", "set_run_mode", "set_gpu_mode"):
        with pytest.raises(boinc_mod.RpcClientError) as exc_mut:
            client_mut.rpc(mut_rpc)
        assert exc_mut.value.disposition == "forbidden_runtime_action"
    assert transport_mut.sent == []

    # Allowlisted passive read parses bounded reply cleanly.
    reply_xml = (
        "<boinc_gui_rpc_reply><host_info><p_model>Synthetic CPU</p_model>"
        "<client_version>8.0.2</client_version></host_info></boinc_gui_rpc_reply>\x03"
    )
    transport_ok = _FakeBoincTransport(reply_xml)
    client_ok = boinc_mod.BoincRpcClient(transport_ok)
    parsed = client_ok.rpc("get_host_info")
    assert parsed.fields["p_model"] == "Synthetic CPU"
    assert client_ok.extract_client_version(parsed) == "8.0.2"

    # Folding@home license boundary & passive discovery state machine.
    assert fah_mod.LICENSE_BOUNDARY == {
        "bastet": "GPL-3.0-only",
        "cbang": "LGPL-2.1-only",
        "usage_mode": "api_reference_only",
        "link_or_vendor": False,
    }
    assert fah_mod.LEGACY_V7_TCP_PORT == 36330
    assert fah_mod.is_forbidden_state_action("fold") is True
    assert fah_mod.classify_cmd("state", "fold") == fah_mod.Policy.DENY_BY_DEFAULT
    with pytest.raises(fah_mod.BoundaryError):
        fah_mod.assert_passive_frame({"cmd": "state", "action": "fold"})
    with pytest.raises(fah_mod.BoundaryError):
        fah_mod.validate_state_snapshot({"info": {}})

    assert (
        fah_mod.assess_client({"installed": False}).state == fah_mod.DiscoveryState.MISSING
    )
    assert (
        fah_mod.assess_client({"installed": True, "running": False}).state
        == fah_mod.DiscoveryState.STOPPED
    )
    assert (
        fah_mod.assess_client({"installed": True, "running": True, "version": "7.6.21"}).state
        == fah_mod.DiscoveryState.UNSUPPORTED
    )
    assert (
        fah_mod.assess_client(
            {"installed": True, "running": True, "version": "8.5.0", "reachable": False}
        ).state
        == fah_mod.DiscoveryState.UNAVAILABLE
    )
    assert (
        fah_mod.assess_client(
            {
                "installed": True,
                "running": True,
                "version": "8.5.0",
                "reachable": True,
                "origin_rejected": True,
            }
        ).state
        == fah_mod.DiscoveryState.PERMISSION_DENIED
    )
    assert (
        fah_mod.assess_client(
            {"installed": True, "running": True, "version": "8.5.0", "reachable": True}
        ).state
        == fah_mod.DiscoveryState.READY
    )


def test_fleet_android_and_network_collector_invariants() -> None:
    # Fleet observer boundary & pinned assessment validation.
    assert fleet_mod.PINS == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert fleet_mod.observer_request_allowed("GET", "/api/v1/fleet/hosts") is True
    assert fleet_mod.observer_request_allowed("POST", "/api/v1/fleet/scripts/run") is False
    with pytest.raises(fleet_mod.ObserverBoundaryError):
        fleet_mod.assert_observer_request("DELETE", "/api/v1/fleet/hosts/1")
    assert fleet_mod.classify_http_status(200) == "accepted"
    assert fleet_mod.classify_http_status(401) == "rejected_auth"
    assert fleet_mod.classify_http_status(403) == "rejected_permission"
    assert fleet_mod.classify_http_status(404) == "unknown_target"
    assert fleet_mod.classify_http_status(429) == "retryable_rate_limited"
    assert fleet_mod.classify_http_status(418) == "rejected_unexpected_status"
    assessment = fleet_mod.load_assessment(FLEET_ASSESSMENT_FIXTURE_PATH)
    assert assessment.pins == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}

    # Android capability registry: API 35, inferred=False, user_data isolation.
    assert android_mod.PINNED_PLATFORM == {"platform_version": "Android 15", "api_level": 35}
    serial_res = android_mod.resolve_capability("build_serial", api_level=35, target_sdk=35)
    assert serial_res["status"] == "restricted"
    assert serial_res["inferred"] is False
    assert android_mod.catalog_admission("build_serial") == "user_data_only"
    assert android_mod.catalog_admission("build.MODEL") == "catalog_safe"
    ctrl_res = android_mod.resolve_capability("device_control", api_level=35, target_sdk=35)
    assert ctrl_res["status"] == "unsupported"
    assert ctrl_res["inferred"] is False
    assert android_mod.is_passive_control("device_control") is True

    # Network owner export: HMAC-SHA256 verification, SNMPv3 authPriv only, catalog redaction.
    signing_key = b"test-synthetic-hmac-key"
    valid_export = {
        "schema_version": "1.0.0",
        "source_id": "network-owner-export",
        "exported_at": "2026-12-06T00:00:00Z",
        "protocol": {
            "name": "snmp",
            "version": 3,
            "security_level": "authPriv",
            "operation": "walk",
        },
        "devices": [
            {
                "device_id": "11111111-1111-4111-8111-111111111111",
                "oid_values": [
                    {"oid": "1.3.6.1.2.1.1.1.0", "value": "Synthetic Switch OS"},
                    {"oid": "1.3.6.1.2.1.47.31.1.1.1.11", "value": "SYNTH-SERIAL-REDACTED"},
                ],
            }
        ],
    }
    valid_export["signature"] = network_mod.sign_export(valid_export, signing_key)
    res_ok = network_mod.import_inventory(valid_export, signature_key=signing_key)
    assert res_ok["valid"] is True, res_ok["errors"]
    assert len(res_ok["catalog_records"]) == 1
    assert res_ok["catalog_records"][0]["fields"][0]["name"] == "sysDescr"
    assert res_ok["catalog_records"][0]["redacted"][0]["name"] == "entPhysicalSerialNum"

    # Rejects SNMPv2c / SET / bad signature / active scan keys fail-closed.
    bad_v2c = copy.deepcopy(valid_export)
    bad_v2c["protocol"] = {
        "name": "snmp",
        "version": 2,
        "security_level": "noAuthNoPriv",
        "operation": "set",
    }
    bad_v2c["scan_ranges"] = ["10.0.0.0/24"]
    bad_v2c["signature"] = network_mod.sign_export(bad_v2c, signing_key)
    res_bad = network_mod.import_inventory(bad_v2c, signature_key=signing_key)
    assert res_bad["valid"] is False
    error_codes = {err["code"] for err in res_bad["errors"]}
    assert {
        "insecure_transport",
        "insecure_security_level",
        "non_read_only_operation",
        "active_probe_disallowed",
    } <= error_codes


def test_three_collections_boundary_and_observation_envelope_invariants() -> None:
    schema_v1 = json.loads(SCHEMA_V1_PATH.read_text(encoding="utf-8"))
    observations = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))

    assert len(observations) == 2
    assert len({obs["device_id"] for obs in observations}) == 1
    assert len({obs["source_id"] for obs in observations}) == 2
    for obs in observations:
        assert set(schema_v1["required"]) <= set(obs.keys())
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None and obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"

    cb = RECEIPT["collections_boundary"]
    assert tuple(cb["separated_schemas"]) == ev.THREE_SCHEMAS
    assert cb["unit_records_confined_to"] == "user_data"
    assert cb["preserve_source_payload_lineage"] is True
    assert cb["explicit_unverified_fields"] is True

    base_boinc = {
        "adapter_id": "boinc",
        "collector_version": "1.1.0",
        "platform": "linux-x86_64",
        "api_surface": "gui_rpc_v8_readonly",
        "environment": "local_lab_synthetic",
        "target_collection": "user_data",
        "permission_granted": True,
        "payload_fields": list(CURRENT_MATRIX["adapters"]["boinc"]["required_fields"]),
    }

    for bad_target in ("hardware_catalog", "software_catalog"):
        res_col = _eval_offline(CURRENT_MATRIX, {**base_boinc, "target_collection": bad_target})
        assert res_col["compatible"] is False
        assert res_col["classification"] == "refuse_boundary_violation"
        assert res_col["disposition"] == "expected_fail_blocked"
        assert res_col["operational_approval_granted"] is False

    res_opt = _eval_offline(CURRENT_MATRIX, {**base_boinc, "compute_opt_in": True})
    assert res_opt["compatible"] is False
    assert res_opt["classification"] == "refuse_boundary_violation"
    assert res_opt["operational_approval_granted"] is False

    for action in sorted(ev.FORBIDDEN_WORKLOAD_OR_WRITE_ACTIONS):
        res_act = _eval_offline(CURRENT_MATRIX, {**base_boinc, "action": action})
        assert res_act["compatible"] is False
        assert res_act["classification"] == "refuse_boundary_violation"
        assert f"forbidden_workload_or_write_action:{action}" in res_act["reasons"]
        assert res_act["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 5. Unexercised capabilities disclosure & non-mutating ST02 execution report
# ---------------------------------------------------------------------------


def build_st02_verification_report() -> dict[str, Any]:
    """Replay ST02 controls and matrix checks in-memory; assert zero file mutations."""
    pinned_paths: dict[str, Path] = {
        "receipt": RECEIPT_PATH,
        "runbook": DOC_PATH,
        "evaluator": EVAL_PATH,
        "parent_test": PARENT_TEST_PATH,
        "st01_test": ST01_TEST_PATH,
        "schema_v1": SCHEMA_V1_PATH,
        "dual_source": DUAL_SOURCE_PATH,
        "collector_version_management": COLLECTOR_VER_PATH,
        "boinc_client": BOINC_CLIENT_PATH,
        "fah_client": FAH_CLIENT_PATH,
        "fleet_assessment": FLEET_ASSESSMENT_PATH,
        "osquery_adapter": OSQUERY_ADAPTER_PATH,
        "apple_mdm": APPLE_MDM_PATH,
        "android_capability_registry": ANDROID_CAP_PATH,
        "network_inventory_import": NETWORK_IMPORT_PATH,
    }
    pre_hashes = {name: _sha256_file(path) for name, path in pinned_paths.items()}

    receipt_check = _verify_offline(copy.deepcopy(RECEIPT), root=ROOT)
    ops_gate = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)

    control_results: list[dict[str, Any]] = []
    for ctrl in RECEIPT["controls"]:
        cid = ctrl["id"]
        if "fixture" in ctrl:
            matrix_ref = PRIOR_MATRIX if ctrl.get("matrix_target") == "prior" else CURRENT_MATRIX
            outcome = _eval_offline(matrix_ref, ctrl["fixture"])
            matched = (
                outcome["disposition"] == ctrl["actual_disposition"]
                and outcome["classification"] == ctrl["expected_classification"]
            )
            control_results.append(
                {
                    "id": cid,
                    "kind": ctrl["kind"],
                    "expected_disposition": ctrl["expected_disposition"],
                    "actual_disposition": outcome["disposition"],
                    "matched": matched,
                }
            )
        else:
            control_results.append(
                {
                    "id": cid,
                    "kind": ctrl["kind"],
                    "expected_disposition": ctrl["expected_disposition"],
                    "actual_disposition": ctrl["actual_disposition"],
                    "matched": ctrl["actual_disposition"] in ("not_run", "not_supported"),
                }
            )

    replay_results: list[dict[str, Any]] = []
    for fx in RECEIPT["replay_fixtures"]:
        replayed = _replay_offline(PRIOR_MATRIX, CURRENT_MATRIX, fx)
        prior_ok = (
            replayed["prior"]["disposition"] == fx["prior_outcome"]["disposition"]
            and replayed["prior"]["classification"] == fx["prior_outcome"]["classification"]
            and replayed["prior"]["unknown_fields"] == fx["prior_outcome"]["unknown_fields"]
        )
        curr_ok = (
            replayed["current"]["disposition"] == fx["current_outcome"]["disposition"]
            and replayed["current"]["classification"] == fx["current_outcome"]["classification"]
            and replayed["current"]["unknown_fields"] == fx["current_outcome"]["unknown_fields"]
        )
        replay_results.append(
            {
                "id": fx["id"],
                "kind": fx["kind"],
                "prior_matched": prior_ok,
                "current_matched": curr_ok,
            }
        )

    post_hashes = {name: _sha256_file(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "operational_approval_granted": False,
        "implicit_approval_allowed": False,
        "passive_discovery_only": True,
        "compute_opt_in_required": True,
        "receipt_valid": receipt_check["valid"],
        "operational_approval_gate_approved": ops_gate["approved"],
        "pinned_files_unmutated": pre_hashes == post_hashes,
        "all_named_controls_matched": all(c["matched"] for c in control_results),
        "all_replays_matched": all(
            r["prior_matched"] and r["current_matched"] for r in replay_results
        ),
        "control_results": control_results,
        "replay_results": replay_results,
        "unexercised_capabilities": [dict(entry) for entry in UNEXERCISED_CAPABILITIES],
    }


def test_st02_execution_report_is_deterministic_non_mutating_and_blocks_ops_approval() -> None:
    report_a = build_st02_verification_report()
    report_b = build_st02_verification_report()
    assert report_a == report_b

    assert report_a["work_item"] == WORK_ITEM_ID
    assert report_a["issue"] == ISSUE_NUMBER
    assert report_a["offline_only"] is True
    assert report_a["live_network_used"] is False
    assert report_a["live_database_used"] is False
    assert report_a["operational_approval_granted"] is False
    assert report_a["implicit_approval_allowed"] is False
    assert report_a["passive_discovery_only"] is True
    assert report_a["compute_opt_in_required"] is True
    assert report_a["receipt_valid"] is True
    assert report_a["operational_approval_gate_approved"] is False
    assert report_a["pinned_files_unmutated"] is True
    assert report_a["all_named_controls_matched"] is True
    assert report_a["all_replays_matched"] is True

    ops = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)
    assert ops["approved"] is False
    assert "synthetic_evidence_only" in ops["reasons"]
    assert "non_covered_cases_present" in ops["reasons"]
    assert "incomplete_for_ops:live-daemon-and-mdm-hardware-run" in ops["reasons"]
    assert "incomplete_for_ops:live-user-byod-telemetry-out-of-scope" in ops["reasons"]

    unexercised = report_a["unexercised_capabilities"]
    assert {item["status"] for item in unexercised} == {"not_run", "not_supported", "unknown"}
    assert all(item["operational_approval_granted"] is False for item in unexercised)
    for ncc_id in RECEIPT["non_covered_cases"]:
        assert ncc_id in RUNBOOK
        assert any(item["non_covered_key"] == ncc_id for item in unexercised)
