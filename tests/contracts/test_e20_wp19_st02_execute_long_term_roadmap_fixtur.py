"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP19-T01-ST02 (#1532).

Executes the named synthetic long-term roadmap controls and verifies expected
versus actual dispositions, pinned input/artifact SHA-256 digests, M0..M6
milestone sequencing and dependency edges, evidence-driven review cadence,
stalled-platform non-serialization of independent research tracks, and
three-collection isolation across:
  - ``tests/fixtures/release/e20-wp19/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/roadmap.md`` (delivery roadmap & governance runbook)
  - ``tests/contracts/e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py`` (evaluator)
  - ``tests/contracts/test_e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py`` (parent T01)
  - ``tests/contracts/test_e20_wp19_st01_roadmap_dependency_map_and_review_cade.py`` (sibling ST01)
  - ``docs/architecture/three-collections.md``
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``
  - ``project/platform-matrix.yaml``
  - ``tests/fixtures/release/e20-wp01/receipt.json`` & ``tests/fixtures/release/e20-wp02/receipt.json``
  - ``packages/uad_lifecycle/lifecycle.py``

Acceptance criteria & invariants verified:
  - Expected vs actual disposition and artifact hashes are verified for every
    recorded control; a failed negative control, unknown disposition, digest
    mismatch, or non-false operational approval blocks the receipt.
  - Each milestone M0..M6 is reviewed against release acceptance and a stalled
    platform (``track-fictional-stalled-platform``) does not artificially
    serialize independent research tracks while real prerequisite edges fail closed.
  - PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), explicit unverified fields, and passive-first discovery
    (``passive_discovery_only: true``, ``compute_opt_in_required: true``,
    ``operational_approval_granted: false``, ``speculative_dates_announced: false``,
    ``workload_execution_promised: false``) remain intact.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only. Reports explicit unexercised
capabilities (``not_run``, ``unknown``, ``not_supported``) without mutating
receipts, fixtures, or docs.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP19-T01-ST02"
ISSUE_NUMBER = 1532
PARENT_WORK_ITEM_ID = "UAD-E20-WP19-T01"
PARENT_ISSUE_NUMBER = 1522
SIBLING_WORK_ITEM_ID = "UAD-E20-WP19-T01-ST01"
SIBLING_ISSUE_NUMBER = 1531
WP_ID = "UAD-E20-WP19"
WP_ISSUE_NUMBER = 1517

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp19" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "roadmap.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP19-T01-ST02.md"
EVALUATOR_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py"
)
PARENT_T01_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp19_st01_roadmap_dependency_map_and_review_cade.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WP01_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp01" / "receipt.json"
WP02_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp02" / "receipt.json"
LIFECYCLE_PATH = ROOT / "packages" / "uad_lifecycle" / "lifecycle.py"

MOD_KEY_EVAL = "uad_e20_wp19_st02_evaluator"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp19_st02_sibling_st01"
MOD_KEY_LIFECYCLE = "uad_e20_wp19_st02_lifecycle"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-roadmap-dependency-sequence-and-cadence",
)
REQUIRED_NON_SERIALIZATION_IDS: tuple[str, ...] = (
    "pos-stalled-platform-does-not-serialize-research",
)
REQUIRED_NEGATIVE_CONTROLS: tuple[str, ...] = (
    "neg-speculative-date-or-workload-promise-blocked",
    "neg-artificial-serialization-by-stalled-platform-blocked",
    "neg-skipped-prerequisite-dependency-blocked",
    "neg-collection-boundary-or-opt-in-violation-blocked",
    "neg-unknown-milestone-or-disposition-rejected",
    "neg-operational-approval-or-live-target-blocked",
)
REQUIRED_DEFERRED_IDS: tuple[str, ...] = (
    "noncov-live-m4-mdm-hardware-lab",
    "noncov-live-m6-backup-restore-and-6a-signoff",
)
REQUIRED_OUT_OF_SCOPE_IDS: tuple[str, ...] = (
    "noncov-speculative-dates-and-workload-promises",
)

EXPECTED_INDEPENDENT_TRACKS: frozenset[str] = frozenset(
    {
        "track-android-research",
        "track-snmp-network-research",
        "track-dashboard-mock-contract",
    }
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
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-M4-PHYSICAL-MDM-HARDWARE-LAB",
        "area": "physical_apple_mdm_and_android_enterprise_lab_qualification",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Physical Apple MDM and Android Enterprise hardware lab qualification "
            "under M4 remains deferred (not_run) without serializing independent "
            "platform and protocol research tracks."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp19/receipt.json",
        "contract_keyword": "noncov-live-m4-mdm-hardware-lab",
    },
    {
        "capability_id": "UNEXERCISED-M6-BACKUP-RESTORE-AND-6A-SIGNOFF",
        "area": "production_backup_restore_drill_and_human_6a_operational_signoff",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Production backup/restore drills and independent human 6A operational "
            "sign-offs under M6 remain unexecuted in offline synthetic verification."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp19/receipt.json",
        "contract_keyword": "noncov-live-m6-backup-restore-and-6a-signoff",
    },
    {
        "capability_id": "UNEXERCISED-SPECULATIVE-DATES-AND-WORKLOAD-PROMISES",
        "area": "speculative_calendar_dates_live_telemetry_and_workload_execution",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Speculative calendar ship dates, live user/device telemetry, and "
            "automatic compute workload execution promises are explicitly out of "
            "scope and fail closed if proposed."
        ),
        "evidence_ref": "docs/release/roadmap.md",
        "contract_keyword": "noncov-speculative-dates-and-workload-promises",
    },
    {
        "capability_id": "UNEXERCISED-UNKNOWN-LIVE-VENDOR-SCHEDULE-RISK",
        "area": "live_vendor_mdm_entitlement_and_fleet_rollout_cadence_metrics",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Real-world vendor MDM approval latency, production fleet enrollment "
            "churn, and live hardware/software catalog match rates remain explicitly "
            "unknown in disposable offline synthetic roadmap checks."
        ),
        "evidence_ref": "docs/release/roadmap.md",
        "contract_keyword": "local_lab_synthetic",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module using a unique sys.modules key registered before exec_module."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


EV = _load_unique_module(MOD_KEY_EVAL, EVALUATOR_PATH)
SIBLING_ST01 = _load_unique_module(MOD_KEY_SIBLING_ST01, SIBLING_ST01_PATH)
LIFECYCLE = _load_unique_module(MOD_KEY_LIFECYCLE, LIFECYCLE_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = RUNBOOK_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE: list[dict[str, Any]] = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
WP01_RECEIPT: dict[str, Any] = json.loads(WP01_RECEIPT_PATH.read_text(encoding="utf-8"))
WP02_RECEIPT: dict[str, Any] = json.loads(WP02_RECEIPT_PATH.read_text(encoding="utf-8"))


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _offline_guard():
    return (
        unittest.mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("offline contract test: no network"),
        ),
        unittest.mock.patch(
            "subprocess.run",
            side_effect=AssertionError("offline contract test: no subprocess"),
        ),
    )


def _evaluate_gate_offline(scenario: Any) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return EV.evaluate_roadmap_gate(scenario)


def _evaluate_non_serialization_offline(
    tracks: Any, *, stalled_track_id: str | None = None
) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return EV.evaluate_parallel_research_non_serialization(
            tracks, stalled_track_id=stalled_track_id
        )


def _validate_milestones_offline(milestones: Any, dependency_map: Any) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return EV.validate_milestone_sequence_and_dependencies(milestones, dependency_map)


def _validate_cadence_offline(cadence_entries: Any) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return EV.validate_review_cadence(cadence_entries)


def _validate_receipt_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    sock_patch, subproc_patch = _offline_guard()
    with sock_patch, subproc_patch:
        return EV.validate_roadmap_receipt(receipt, root=root)


def _execute_named_control(recorded: dict[str, Any]) -> dict[str, Any]:
    """Independently execute one named synthetic roadmap control offline."""
    cid = recorded["id"]
    kind = recorded["kind"]

    if kind in ("positive", "negative_control"):
        scenario = copy.deepcopy(recorded["input_scenario"])
        outcome = _evaluate_gate_offline(scenario)
        return {
            "disposition_class": outcome["disposition_class"],
            "observed_decision": outcome["decision"],
            "operational_approval_granted": outcome["operational_approval_granted"],
            "violations": outcome["violations"],
        }

    if kind == "non_serialization":
        tracks = copy.deepcopy(RECEIPT["parallel_research_tracks"])
        ns_outcome = _evaluate_non_serialization_offline(
            tracks, stalled_track_id=recorded["stalled_track_id"]
        )
        return {
            "disposition_class": ns_outcome["disposition_class"],
            "observed_decision": ns_outcome["decision"],
            "operational_approval_granted": ns_outcome["operational_approval_granted"],
            "artificially_serialized": ns_outcome["artificially_serialized"],
            "stalled_tracks": ns_outcome["stalled_tracks"],
            "independent_tracks_unblocked": ns_outcome["independent_tracks_unblocked"],
            "violations": ns_outcome["violations"],
        }

    if kind in ("deferred", "out_of_scope"):
        expected_disp = "not_run" if kind == "deferred" else "not_supported"
        nc_entry = RECEIPT["non_covered_cases"].get(cid)
        assert isinstance(nc_entry, dict), f"Missing non_covered_cases entry for {cid}"
        assert nc_entry.get("disposition") == expected_disp
        assert nc_entry.get("owner") in EV.ALLOWED_OWNERS
        assert str(nc_entry.get("reason", "")).strip()
        return {
            "disposition_class": expected_disp,
            "observed_decision": f"explicit_{expected_disp}_non_covered",
            "operational_approval_granted": False,
            "non_covered_entry": nc_entry,
        }

    raise AssertionError(f"Unhandled check kind {kind!r} for {cid}")


# --- 1. Suite isolation, stdlib-only hygiene & pinned artifacts ----------------


def test_suite_is_stdlib_only_offline_and_free_of_secrets_or_local_paths() -> None:
    self_path = Path(__file__).resolve()
    imports = _top_level_imports(self_path)
    assert imports <= ALLOWED_TEST_IMPORTS, sorted(imports - ALLOWED_TEST_IMPORTS)
    assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(imports & FORBIDDEN_RUNTIME_IMPORTS)

    for unique_key in (MOD_KEY_EVAL, MOD_KEY_SIBLING_ST01, MOD_KEY_LIFECYCLE):
        assert unique_key in sys.modules

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    self_text = self_path.read_text(encoding="utf-8")
    combined = "\n".join(
        [
            self_text,
            RECEIPT_PATH.read_text(encoding="utf-8"),
            RUNBOOK,
            ST02_PROMPT_PATH.read_text(encoding="utf-8"),
        ]
    )
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(combined), pattern.pattern
    assert not re.search(r"/(?:Users|home)/[A-Za-z0-9._-]+/", self_text)
    assert not re.search(r"C:\\\\?Users\\\\?[A-Za-z0-9._-]+", self_text)


def test_st02_deliverable_metadata_and_pinned_hashes_match_repo() -> None:
    for path in (
        RECEIPT_PATH,
        RUNBOOK_PATH,
        ST02_PROMPT_PATH,
        EVALUATOR_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        DUAL_SOURCE_PATH,
        PLATFORM_MATRIX_PATH,
        WP01_RECEIPT_PATH,
        WP02_RECEIPT_PATH,
        LIFECYCLE_PATH,
    ):
        assert path.is_file(), path

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "#1532" in prompt_text or "issues/1532" in prompt_text
    assert "tests/fixtures/release/e20-wp19/receipt.json" in prompt_text
    assert "RELEASE_MANAGER" in prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == WP_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "local_lab_synthetic"
    assert RECEIPT["runbook_ref"] == "docs/release/roadmap.md"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["speculative_dates_announced"] is False
    assert RECEIPT["workload_execution_promised"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert RECEIPT["overall_decision"] == "synthetic_roadmap_verified_no_operational_approval"

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == expected_sha, rel_path

    for rel_path in EV.REQUIRED_ARTIFACT_PATHS:
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == RECEIPT["artifact_hashes"][rel_path], rel_path

    assert RECEIPT["artifact_hashes"]["synthetic_roadmap_bundle_digest"] == "sha256:" + ("0" * 64)
    assert "never grants operational approval" in RECEIPT["artifact_hashes"]["synthetic_roadmap_bundle_note"]

    assert SIBLING_ST01.compare_roadmap_with_receipt(RUNBOOK, RECEIPT, root=ROOT) == []
    validated = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    assert validated["valid"] is True, validated["violations"]
    assert validated["operational_approval_granted"] is False


# --- 2. Execute every named synthetic control offline ------------------------


@pytest.mark.parametrize(
    "recorded",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_named_synthetic_control_execution_matches_receipt(recorded: dict[str, Any]) -> None:
    cid = recorded["id"]
    assert recorded["expected_disposition"] in VALID_DISPOSITIONS
    assert recorded["actual_disposition"] in VALID_DISPOSITIONS
    assert recorded["expected_disposition"] == recorded["actual_disposition"]
    assert recorded["operational_approval_granted"] is False

    observed = _execute_named_control(recorded)
    assert observed["disposition_class"] == recorded["expected_disposition"], cid
    assert observed["disposition_class"] == recorded["actual_disposition"], cid
    assert observed["operational_approval_granted"] is False, cid

    kind = recorded["kind"]
    if kind in ("positive", "negative_control"):
        assert observed["observed_decision"] == recorded["observed_decision"], cid
        assert observed["observed_decision"] == recorded["expected_decision"], cid
        if kind == "positive":
            assert observed["disposition_class"] == "observed_pass"
            assert observed["violations"] == []
        else:
            assert observed["disposition_class"] == "expected_fail_blocked"
            assert observed["violations"], f"Negative control {cid} must report blocking violation"
    elif kind == "non_serialization":
        assert observed["observed_decision"] == recorded["observed_decision"], cid
        assert observed["observed_decision"] == recorded["expected_decision"], cid
        assert observed["artificially_serialized"] is False
        assert recorded["stalled_track_id"] in observed["stalled_tracks"]
        assert set(observed["independent_tracks_unblocked"]) == EXPECTED_INDEPENDENT_TRACKS
        assert observed["violations"] == []


def test_all_required_positive_non_serialization_negative_deferred_and_oos_controls_present() -> None:
    check_ids = {c["id"] for c in RECEIPT["checks"]}
    assert set(REQUIRED_POSITIVE_IDS) <= check_ids
    assert set(REQUIRED_NON_SERIALIZATION_IDS) <= check_ids
    assert set(REQUIRED_NEGATIVE_CONTROLS) <= check_ids
    assert set(REQUIRED_DEFERRED_IDS) <= check_ids
    assert set(REQUIRED_OUT_OF_SCOPE_IDS) <= check_ids
    assert len(RECEIPT["checks"]) == 11


# --- 3. Acceptance criterion: failed negative control blocks receipt ---------


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_CONTROLS)
def test_every_failed_or_mutated_negative_control_blocks_receipt(neg_id: str) -> None:
    idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == neg_id)

    # 1) Negative control unexpectedly passing with actual_disposition=observed_pass blocks receipt.
    passed_actual = copy.deepcopy(RECEIPT)
    passed_actual["checks"][idx]["actual_disposition"] = "observed_pass"
    res_actual = _validate_receipt_offline(passed_actual, root=ROOT)
    assert res_actual["valid"] is False
    assert res_actual["operational_approval_granted"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res_actual["violations"]

    # 2) Both expected and actual coerced to observed_pass still blocks receipt.
    passed_both = copy.deepcopy(RECEIPT)
    passed_both["checks"][idx]["expected_disposition"] = "observed_pass"
    passed_both["checks"][idx]["actual_disposition"] = "observed_pass"
    res_both = _validate_receipt_offline(passed_both, root=ROOT)
    assert res_both["valid"] is False
    assert res_both["operational_approval_granted"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res_both["violations"]
    assert f"evaluated_disposition_mismatch:{neg_id}" in res_both["violations"]

    # 3) Unknown disposition token on negative control is rejected fail-closed.
    unknown_disp = copy.deepcopy(RECEIPT)
    unknown_disp["checks"][idx]["actual_disposition"] = "assumed_ok"
    res_disp = _validate_receipt_offline(unknown_disp, root=ROOT)
    assert res_disp["valid"] is False
    assert f"UNKNOWN_DISPOSITION_REJECTED:{neg_id}" in res_disp["violations"]

    # 4) Tampered observed_decision blocks receipt.
    bad_decision = copy.deepcopy(RECEIPT)
    bad_decision["checks"][idx]["observed_decision"] = "unexpected_pass"
    res_dec = _validate_receipt_offline(bad_decision, root=ROOT)
    assert res_dec["valid"] is False
    assert f"observed_decision_mismatch:{neg_id}" in res_dec["violations"]

    # 5) Granting operational approval inside a negative control blocks receipt.
    bad_approval = copy.deepcopy(RECEIPT)
    bad_approval["checks"][idx]["operational_approval_granted"] = True
    res_app = _validate_receipt_offline(bad_approval, root=ROOT)
    assert res_app["valid"] is False
    assert f"check_grants_operational_approval:{neg_id}" in res_app["violations"]


def test_receipt_blocks_missing_negative_control_approval_flags_and_digest_drift() -> None:
    no_neg = copy.deepcopy(RECEIPT)
    no_neg["checks"] = [c for c in no_neg["checks"] if c["kind"] != "negative_control"]
    res_no_neg = _validate_receipt_offline(no_neg, root=ROOT)
    assert res_no_neg["valid"] is False
    assert "missing_negative_control" in res_no_neg["violations"]

    for flag_name, bad_val, expected_violation in (
        ("operational_approval_granted", True, "operational_approval_must_be_false"),
        ("implicit_approval_allowed", True, "implicit_approval_must_be_false"),
        ("speculative_dates_announced", True, "speculative_dates_announced_must_be_false"),
        ("workload_execution_promised", True, "workload_execution_promised_must_be_false"),
        ("passive_discovery_only", False, "passive_discovery_only_must_be_true"),
        ("compute_opt_in_required", False, "compute_opt_in_required_must_be_true"),
        ("environment", "production_live", "non_disposable_environment"),
    ):
        mutated = copy.deepcopy(RECEIPT)
        mutated[flag_name] = bad_val
        res = _validate_receipt_offline(mutated, root=ROOT)
        assert res["valid"] is False
        assert res["operational_approval_granted"] is False
        assert expected_violation in res["violations"], res["violations"]

    # Coercing any not_run / not_supported check to observed_pass fails validation.
    for cid in (*REQUIRED_DEFERRED_IDS, *REQUIRED_OUT_OF_SCOPE_IDS):
        idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == cid)
        coerced = copy.deepcopy(RECEIPT)
        coerced["checks"][idx]["expected_disposition"] = "observed_pass"
        coerced["checks"][idx]["actual_disposition"] = "observed_pass"
        res = _validate_receipt_offline(coerced, root=ROOT)
        assert res["valid"] is False
        assert f"invalid_non_covered_disposition:{cid}" in res["violations"]

    # Every pinned input digest and artifact hash is checked against disk.
    for rel_path in RECEIPT["input_digests"]:
        bad_input = copy.deepcopy(RECEIPT)
        bad_input["input_digests"][rel_path] = "sha256:" + ("0" * 64)
        res_in = _validate_receipt_offline(bad_input, root=ROOT)
        assert res_in["valid"] is False
        assert f"input_digest_mismatch:{rel_path}" in res_in["violations"]

    for rel_path in EV.REQUIRED_ARTIFACT_PATHS:
        bad_art = copy.deepcopy(RECEIPT)
        bad_art["artifact_hashes"][rel_path] = "sha256:" + ("f" * 64)
        res_art = _validate_receipt_offline(bad_art, root=ROOT)
        assert res_art["valid"] is False
        assert f"artifact_hash_mismatch:{rel_path}" in res_art["violations"]


# --- 4. Milestones M0..M6, non-serialization, and architectural invariants ---


def test_every_milestone_reviewed_against_release_acceptance_and_evidence_exists() -> None:
    ms_res = _validate_milestones_offline(
        copy.deepcopy(RECEIPT["milestones"]),
        copy.deepcopy(RECEIPT["dependency_map"]),
    )
    assert ms_res["valid"] is True, ms_res["violations"]

    by_id = {m["milestone_id"]: m for m in RECEIPT["milestones"]}
    assert tuple(by_id) == ("M0", "M1", "M2", "M3", "M4", "M5", "M6")

    # Sequence: passive first (M1) -> Fleet/osquery (M2) -> unification (M3) -> M4/M5/M6.
    assert by_id["M1"]["depends_on"] == ["M0"]
    assert by_id["M2"]["depends_on"] == ["M0", "M1"]
    assert by_id["M3"]["depends_on"] == ["M1", "M2"]
    assert by_id["M4"]["depends_on"] == ["M3"]
    assert by_id["M5"]["depends_on"] == ["M3"]
    assert by_id["M6"]["depends_on"] == ["M3", "M4", "M5"]

    for mid, ms in by_id.items():
        assert ms["speculative_dates_announced"] is False, mid
        assert ms["promised_calendar_date"] is None, mid
        assert ms["workload_execution_promised"] is False, mid
        assert ms["operational_approval_granted"] is False, mid
        for ev_rel in ms["expected_evidence"]:
            assert (ROOT / ev_rel).is_file(), f"Missing expected evidence {ev_rel} for {mid}"

    # Verify M1 and M2 referenced receipts preserve passive-first & no-approval invariants.
    assert WP01_RECEIPT["execution_controls"]["compute_opt_in"] is False
    assert WP01_RECEIPT["execution_controls"]["operational_approval_granted"] is False
    assert WP02_RECEIPT["execution_controls"]["compute_opt_in"] is False
    assert WP02_RECEIPT["execution_controls"]["operational_approval_granted"] is False

    cad_res = _validate_cadence_offline(copy.deepcopy(RECEIPT["review_cadence"]))
    assert cad_res["valid"] is True, cad_res["violations"]
    for cad in RECEIPT["review_cadence"]:
        assert cad["speculative_dates_announced"] is False
        assert cad["workload_execution_promised"] is False
        assert cad["grants_operational_approval"] is False


def test_stalled_platform_non_serialization_and_fail_closed_mutations() -> None:
    tracks = copy.deepcopy(RECEIPT["parallel_research_tracks"])
    res = _evaluate_non_serialization_offline(
        tracks,
        stalled_track_id="track-fictional-stalled-platform",
    )
    assert res["valid"] is True, res["violations"]
    assert res["decision"] == "parallel_research_unblocked_despite_stalled_platform"
    assert res["disposition_class"] == "observed_pass"
    assert res["artificially_serialized"] is False
    assert res["operational_approval_granted"] is False
    assert res["stalled_tracks"] == ["track-fictional-stalled-platform"]
    assert set(res["independent_tracks_unblocked"]) == EXPECTED_INDEPENDENT_TRACKS

    # If all tracks are stalled, zero independent tracks remain unblocked -> fail closed.
    all_stalled = copy.deepcopy(tracks)
    for t in all_stalled:
        t["status"] = "stalled"
    res_all = _evaluate_non_serialization_offline(all_stalled)
    assert res_all["valid"] is False
    assert res_all["artificially_serialized"] is True
    assert res_all["disposition_class"] == "expected_fail_blocked"
    assert "no_independent_research_track_unblocked" in res_all["violations"]

    # If a stalled track claims blocks_unrelated_tracks=True -> fail closed.
    blocking_stalled = copy.deepcopy(tracks)
    blocking_stalled[0]["blocks_unrelated_tracks"] = True
    res_block = _evaluate_non_serialization_offline(blocking_stalled)
    assert res_block["valid"] is False
    assert res_block["artificially_serialized"] is True
    assert (
        "stalled_track_artificially_blocks_peers:track-fictional-stalled-platform"
        in res_block["violations"]
    )


def test_three_collections_lineage_observation_envelope_and_lifecycle_invariants() -> None:
    boundary = RECEIPT["collections_boundary"]
    assert tuple(boundary["separated_schemas"]) == (
        "user_data",
        "hardware_catalog",
        "software_catalog",
    )
    assert boundary["unit_records_confined_to"] == "user_data"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["explicit_unverified_fields"] is True
    assert boundary["passive_discovery_only"] is True
    assert boundary["compute_opt_in_default"] is False

    lineage = RECEIPT["lineage"]
    assert lineage["raw_value"]["device_serial"] == "[REDACTED-SYNTHETIC]"
    assert lineage["normalized_value"]["passive_discovery_only"] is True
    assert lineage["catalog_id"] is None
    assert lineage["match_confidence"] is None
    assert len(lineage["unverified_fields"]) >= 2

    # Observation schema & dual-source fixture preserve unverified fields and null match_confidence.
    assert "user_data" in OBS_SCHEMA["description"]
    assert "catalog_id" in OBS_SCHEMA["required"]
    assert "match_confidence" in OBS_SCHEMA["required"]
    assert len(DUAL_SOURCE) == 2
    for obs in DUAL_SOURCE:
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"
        assert "physical_core_count_unknown" in obs["quality"]["reasons"]

    # Platform matrix explicitly keeps capabilities unverified without fabricated parity.
    assert "not-yet-verified" in PLATFORM_MATRIX["statuses"]
    assert all(p["status"] == "not-yet-verified" for p in PLATFORM_MATRIX["platforms"])

    # Passive-first lifecycle discards disallowed compute records on opt-out while keeping allowed.
    lc = LIFECYCLE.AgentLifecycle()
    lc.start()
    lc.ready()
    lc.ingest({"kind": "passive_roadmap_telemetry"}, allowed=True)
    lc.ingest({"kind": "disallowed_compute_start"}, allowed=False)
    stopped = lc.stop(opt_out=True)
    assert stopped.state == LIFECYCLE.LifecycleState.STOPPED
    assert stopped.preserved == ({"kind": "passive_roadmap_telemetry"},)
    assert stopped.discarded == ({"kind": "disallowed_compute_start"},)


# --- 5. Scoped verification report & unexercised-capability reporting --------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Execute all named ST02 controls offline without mutating any pinned files."""
    pinned_paths = {
        "receipt": RECEIPT_PATH,
        "runbook": RUNBOOK_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
        "evaluator": EVALUATOR_PATH,
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "three_collections": THREE_COLLECTIONS_PATH,
        "obs_schema": OBS_SCHEMA_PATH,
        "dual_source": DUAL_SOURCE_PATH,
        "platform_matrix": PLATFORM_MATRIX_PATH,
        "wp01_receipt": WP01_RECEIPT_PATH,
        "wp02_receipt": WP02_RECEIPT_PATH,
        "lifecycle": LIFECYCLE_PATH,
    }
    pre_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    receipt_res = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    control_results: list[dict[str, Any]] = []
    for recorded in RECEIPT["checks"]:
        observed = _execute_named_control(recorded)
        matched = (
            observed["disposition_class"] == recorded["expected_disposition"]
            and observed["disposition_class"] == recorded["actual_disposition"]
            and observed["operational_approval_granted"] is False
        )
        if recorded["kind"] in ("positive", "negative_control", "non_serialization"):
            matched = matched and (observed["observed_decision"] == recorded["observed_decision"])
        control_results.append(
            {
                "id": recorded["id"],
                "kind": recorded["kind"],
                "disposition": observed["disposition_class"],
                "matched": matched,
            }
        )

    post_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": RECEIPT["passive_discovery_only"],
        "compute_opt_in_required": RECEIPT["compute_opt_in_required"],
        "operational_approval_granted": receipt_res["operational_approval_granted"],
        "implicit_approval_allowed": RECEIPT["implicit_approval_allowed"],
        "speculative_dates_announced": RECEIPT["speculative_dates_announced"],
        "workload_execution_promised": RECEIPT["workload_execution_promised"],
        "overall_decision": RECEIPT["overall_decision"],
        "receipt_valid": receipt_res["valid"],
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_controls_matched": (
            receipt_res["violations"] == []
            and all(item["matched"] for item in control_results)
        ),
        "exercised": {
            "total_checks": len(control_results),
            "positive_checks": sum(1 for c in control_results if c["kind"] == "positive"),
            "non_serialization_checks": sum(
                1 for c in control_results if c["kind"] == "non_serialization"
            ),
            "negative_controls": sum(
                1 for c in control_results if c["kind"] == "negative_control"
            ),
            "deferred_checks": sum(1 for c in control_results if c["kind"] == "deferred"),
            "out_of_scope_checks": sum(
                1 for c in control_results if c["kind"] == "out_of_scope"
            ),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_st02_verification_report_and_unexercised_capabilities() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["compute_opt_in_required"] is True
    assert report["operational_approval_granted"] is False
    assert report["implicit_approval_allowed"] is False
    assert report["speculative_dates_announced"] is False
    assert report["workload_execution_promised"] is False
    assert report["overall_decision"] == "synthetic_roadmap_verified_no_operational_approval"
    assert report["receipt_valid"] is True
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_controls_matched"] is True
    assert report["exercised"] == {
        "total_checks": 11,
        "positive_checks": 1,
        "non_serialization_checks": 1,
        "negative_controls": 6,
        "deferred_checks": 2,
        "out_of_scope_checks": 1,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 4
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["operational_approval_granted"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
