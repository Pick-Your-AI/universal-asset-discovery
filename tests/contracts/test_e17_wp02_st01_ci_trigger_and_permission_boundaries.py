"""Offline stdlib-only contract tests for UAD-E17-WP02-T01-ST01 (#1302).

Verifies CI trigger, build-matrix routing, and permission boundaries against
the parent T01 evaluator module
(``infrastructure/unprivileged-change-validation-jobs/e17_wp02_unprivileged_change_validation_jobs.py``)
and synthetic snapshot fixtures
(``infrastructure/unprivileged-change-validation-jobs/event-snapshots.json``)
without executing hosted GitHub Actions jobs or touching live networks.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

ISSUE_DIR = ROOT / "infrastructure" / "unprivileged-change-validation-jobs"
PARENT_MODULE_PATH = ISSUE_DIR / "e17_wp02_unprivileged_change_validation_jobs.py"
SNAPSHOTS_PATH = ISSUE_DIR / "event-snapshots.json"
ROUTING_WORKFLOW_PATH = ISSUE_DIR / "validate-routing.yaml"
LIVE_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "validate.yml"
DOC_PATH = ROOT / "docs" / "release" / "unprivileged-change-validation-jobs.md"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_parent_module() -> Any:
    """Load parent T01 module via spec_from_file_location, registering sys.modules first."""
    mod_name = "uad_e17_wp02_t01_unprivileged_change_validation_jobs_st01"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()


def _load_snapshots() -> dict[str, Any]:
    return json.loads(SNAPSHOTS_PATH.read_text(encoding="utf-8"))


SNAPSHOT_DATA = _load_snapshots()
ST01_BLOCK = SNAPSHOT_DATA["st01_trigger_and_permission_boundaries"]


# --- fixture & documentation integrity ---------------------------------------


def test_st01_fixture_and_release_doc_metadata_and_hygiene() -> None:
    assert SNAPSHOT_DATA["issue"] == 1279
    assert SNAPSHOT_DATA["subtask_issue"] == 1302
    assert ST01_BLOCK["issue"] == 1302
    assert ST01_BLOCK["parent_issue"] == 1279
    assert ST01_BLOCK["work_item_id"] == "UAD-E17-WP02-T01-ST01"
    assert ST01_BLOCK["synthetic_only"] is True

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E17-WP02-T01-ST01" in doc_text
    assert "#1302" in doc_text
    assert "#1279" in doc_text
    assert "contents: read" in doc_text
    assert "test_e17_wp02_st01_ci_trigger_and_permission_boundaries.py" in doc_text
    assert "event-snapshots.json" in doc_text

    raw_snapshot_text = SNAPSHOTS_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_snapshot_text), f"unexpected {label} in {SNAPSHOTS_PATH.name}"
        assert not pattern.search(doc_text), f"unexpected {label} in {DOC_PATH.name}"


# --- three primary synthetic event snapshots (pr, trusted_tag, docs_only) ----


@pytest.mark.parametrize(
    ("snapshot_key", "event_name", "changed_paths", "ref", "is_fork", "expected_trusted", "expected_handoff"),
    [
        (
            "pr",
            "pull_request",
            ["collectors/osquery/adapter.py"],
            "refs/pull/1279/merge",
            True,
            False,
            "blocked_untrusted_event",
        ),
        (
            "trusted_tag",
            "trusted_tag",
            ["schemas/observations/v1.json"],
            "refs/tags/v0.1.0-synthetic",
            False,
            True,
            "eligible_for_separate_approved_workflow",
        ),
        (
            "docs_only",
            "docs_only",
            ["docs/release/unprivileged-change-validation-jobs.md"],
            "refs/pull/1280/merge",
            False,
            False,
            "blocked_untrusted_event",
        ),
    ],
)
def test_primary_synthetic_event_snapshots_and_job_permissions(
    snapshot_key: str,
    event_name: str,
    changed_paths: list[str],
    ref: str,
    is_fork: bool,
    expected_trusted: bool,
    expected_handoff: str,
) -> None:
    saved_entry = SNAPSHOT_DATA["events"][snapshot_key]
    with unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("offline only")):
        decision = T01.render_event_decision(event_name, changed_paths, ref=ref, is_fork=is_fork)
        summary = T01.simulate_validation_run(decision)

    assert decision == saved_entry["decision"]
    assert summary == saved_entry["summary"]
    assert decision["trusted_event"] is expected_trusted
    assert decision["trusted_publication_handoff"] == expected_handoff
    assert decision["top_level_permissions"] == {"contents": "read"}
    assert decision["write_permissions_present"] is False
    assert decision["credentials_allowed"] is False
    assert decision["credentials_present"] is False
    assert decision["release_job_present"] is False
    assert decision["trusted_publication_reserved"] is True
    assert T01.validate_architecture_invariants(decision)["valid"] is True

    for job in decision["jobs"]:
        assert job["permissions"] == {"contents": "read"}, job["job_id"]
        assert job["credentials_allowed"] is False, job["job_id"]
        assert job["job_id"] not in T01.FORBIDDEN_JOB_NAMES

    release_jobs = [j for j in decision["jobs"] if j["job_id"] == "release-publish"]
    assert len(release_jobs) == 1
    assert release_jobs[0]["action"] == "skip"
    assert release_jobs[0]["skip_reason"] == "trusted_publication_reserved_for_separate_approved_workflow"


# --- ST01 build matrix & trigger/permission boundary scenarios ---------------


@pytest.mark.parametrize(
    "case",
    ST01_BLOCK["matrix_cases"],
    ids=lambda c: c["case_id"],
)
def test_st01_matrix_and_trigger_boundary_cases(case: dict[str, Any]) -> None:
    expected = case["expected"]
    with unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("offline only")):
        decision = T01.render_event_decision(
            case["event"],
            case["changed_paths"],
            ref=case["ref"],
            is_fork=case["is_fork"],
        )
        summary = T01.simulate_validation_run(decision)

    assert decision["top_level_permissions"] == expected["top_level_permissions"]
    assert decision["write_permissions_present"] is expected["write_permissions_present"]
    assert decision["credentials_allowed"] is expected["credentials_allowed"]
    assert decision["credentials_present"] is False
    assert decision["release_job_present"] is expected["release_job_present"]
    assert decision["trusted_event"] is expected["trusted_event"]
    assert decision["trusted_publication_handoff"] == expected["trusted_publication_handoff"]
    assert decision["trusted_publication_reserved"] is True
    assert decision["approval_required_for_publication"] is True

    cls = decision["classification"]
    assert cls["docs_only"] is expected["docs_only"]
    assert cls["shared_schema"] is expected["shared_schema"]
    assert cls["all_consumers_triggered"] is expected["all_consumers_triggered"]
    assert cls["compute_opt_in_check_required"] is expected["compute_opt_in_check_required"]
    assert cls["schema_collections_touched"] == expected["schema_collections_touched"]
    if expected["all_consumers_triggered"]:
        assert set(cls["affected_consumers"]) == set(T01.CONSUMER_SUITES)

    by_id = {j["job_id"]: j for j in decision["jobs"]}
    for lane in expected["expected_run_lanes"]:
        assert by_id[lane]["action"] == "run", (case["case_id"], lane)
    if "build" in expected["expected_run_lanes"]:
        assert by_id["build"]["targets"] == expected["expected_build_targets"]

    for skip_id in expected["expected_skip_jobs"]:
        assert by_id[skip_id]["action"] == "skip", (case["case_id"], skip_id)
        assert by_id[skip_id]["skip_reason"], (case["case_id"], skip_id)

    for job in decision["jobs"]:
        assert job["permissions"] == {"contents": "read"}
        assert job["credentials_allowed"] is False

    assert summary["overall_status"] == "passed"
    assert summary["exit_code"] == 0
    assert summary["permissions"] == {"contents": "read"}
    assert summary["credentials_allowed"] is False
    assert summary["release_job_present"] is False
    assert "#### Run" in summary["summary_markdown"]
    assert "#### Skip" in summary["summary_markdown"]
    assert "#### Failure" in summary["summary_markdown"]
    assert T01.validate_architecture_invariants(decision)["valid"] is True


# --- live & reference workflow audits ----------------------------------------


@pytest.mark.parametrize(
    ("workflow_path", "expected_jobs"),
    [
        (LIVE_WORKFLOW_PATH, {"postgres-verify", "validate"}),
        (ROUTING_WORKFLOW_PATH, {"build", "contracts", "integration", "lint", "unit"}),
    ],
)
def test_workflows_enforce_readonly_zero_credentials_and_no_release_jobs(
    workflow_path: Path, expected_jobs: set[str]
) -> None:
    report = T01.audit_workflow_file(workflow_path)
    assert report["valid"] is True, report["violations"]
    assert report["permissions"] == {"contents": "read"}
    assert report["credentials_present"] is False
    assert report["release_job_present"] is False
    assert set(report["jobs"]) == expected_jobs
    assert "pull_request_target" not in report["triggers"]
    assert "release" not in report["triggers"]
    for job_id, perms in report["job_permissions"].items():
        assert perms == {"contents": "read"}, (job_id, perms)
    for item in report["uses"]:
        assert item["action"] in T01.ALLOWED_ACTIONS
        assert re.fullmatch(r"[0-9a-f]{40}", item["sha"])


# --- summary simulation & failure reporting ----------------------------------


def test_summary_simulation_reports_run_skip_and_failure_and_rejects_invalid_overrides() -> None:
    decision = T01.render_event_decision(
        "pull_request",
        ["collectors/osquery/adapter.py"],
        ref="refs/pull/1302/merge",
        is_fork=True,
    )
    failed = T01.simulate_validation_run(decision, outcomes={"contracts": "failed"})
    assert failed["overall_status"] == "failed"
    assert failed["exit_code"] == 1
    assert [j["job_id"] for j in failed["failure"]] == ["contracts"]
    assert failed["failure"][0]["reason"] == "validation_failed:contracts"
    assert "build-api" in {j["job_id"] for j in failed["skip"]}
    assert "release-publish" in {j["job_id"] for j in failed["skip"]}
    assert "lint" in {j["job_id"] for j in failed["run"]}
    assert "validation_failed:contracts" in failed["summary_markdown"]

    docs_decision = T01.render_event_decision(
        "docs_only",
        ["docs/release/unprivileged-change-validation-jobs.md"],
        ref="refs/pull/1302/merge",
        is_fork=False,
    )
    with pytest.raises(ValueError, match="skipped job"):
        T01.simulate_validation_run(docs_decision, outcomes={"contracts": "passed"})
    with pytest.raises(ValueError, match="unsupported outcome"):
        T01.simulate_validation_run(docs_decision, outcomes={"lint": "cancelled"})


# --- negative controls: workflow YAML, invalid paths, architectural invariants


@pytest.mark.parametrize(
    "case",
    ST01_BLOCK["workflow_negative_controls"],
    ids=lambda c: c["case_id"],
)
def test_workflow_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    report = T01.audit_workflow_text(case["yaml_text"], source_name=f"{case['case_id']}.yml")
    assert report["valid"] is False
    assert any(case["expected_violation"] in v for v in report["violations"]), report["violations"]


@pytest.mark.parametrize(
    "case",
    ST01_BLOCK["invalid_path_negative_controls"],
    ids=lambda c: c["case_id"],
)
def test_invalid_changed_paths_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=case["error_fragment"]):
        T01.route_validation_jobs(case["changed_paths"])


@pytest.mark.parametrize(
    ("check_name", "mutator"),
    [
        (
            "unprivileged_contents_read_only",
            lambda d: d.__setitem__("top_level_permissions", {"contents": "write"}),
        ),
        (
            "no_credentials_on_pr",
            lambda d: d.__setitem__("credentials_allowed", True),
        ),
        (
            "trusted_publication_reserved",
            lambda d: d.__setitem__("release_job_present", True),
        ),
        (
            "shared_schema_triggers_all_consumers",
            lambda d: d["classification"].__setitem__("all_consumers_triggered", False),
        ),
        (
            "passive_discovery_compute_opt_in_enforced",
            lambda d: d["classification"].__setitem__("compute_opt_in_check_required", False),
        ),
    ],
)
def test_architectural_invariant_negative_controls_fail_closed(
    check_name: str, mutator: Any
) -> None:
    base_paths = (
        ["collectors/boinc/passive_discovery.py"]
        if check_name == "passive_discovery_compute_opt_in_enforced"
        else ["schemas/observations/v1.json"]
    )
    decision = copy.deepcopy(
        T01.render_event_decision("pull_request", base_paths, ref="refs/pull/1302/merge", is_fork=True)
    )
    mutator(decision)
    result = T01.validate_architecture_invariants(decision)
    assert result["valid"] is False
    assert result["checks"][check_name] is False
