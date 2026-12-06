"""Contract tests for unprivileged change validation jobs (UAD-E17-WP02-T01, #1279; ST01, #1302).

Covers:
- Auditing live .github/workflows/validate.yml and reference validate-routing.yaml
  for read-only permissions, zero credentials, SHA-pinned actions/* allowlist,
  and absence of release/publish jobs.
- Offline path routing for docs-only, shared-schema, collector, mixed, and
  unclassified change sets.
- Snapshotting three synthetic event decisions (pr, trusted_tag, docs_only) and
  asserting job permission & release boundaries.
- Emitting summaries explicitly naming run, skip, and failure results.
- Fail-closed negative controls for privilege escalation, secrets, unpinned
  or third-party actions, path traversal, and invalid outcome overrides.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
ISSUE_DIR = ROOT / "infrastructure" / "unprivileged-change-validation-jobs"
MODULE_PATH = ISSUE_DIR / "e17_wp02_unprivileged_change_validation_jobs.py"
ROUTING_WORKFLOW_PATH = ISSUE_DIR / "validate-routing.yaml"
SNAPSHOTS_PATH = ISSUE_DIR / "event-snapshots.json"
LIVE_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "validate.yml"
DOC_PATH = ROOT / "docs" / "release" / "unprivileged-change-validation-jobs.md"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "e17_wp02_unprivileged_change_validation_jobs",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_module()


# --- live & reference workflow audits ----------------------------------------


def test_live_validate_workflow_satisfies_unprivileged_boundaries() -> None:
    report = ev.audit_workflow_file(LIVE_WORKFLOW_PATH)
    assert report["valid"] is True, report["violations"]
    assert report["permissions"] == {"contents": "read"}
    assert report["release_job_present"] is False
    assert report["credentials_present"] is False
    assert set(report["jobs"]) == {"postgres-verify", "validate"}
    for job_id, perms in report["job_permissions"].items():
        assert perms == {"contents": "read"}, (job_id, perms)
    for item in report["uses"]:
        assert item["action"] in ev.ALLOWED_ACTIONS


def test_reference_routing_workflow_satisfies_unprivileged_boundaries() -> None:
    report = ev.audit_workflow_file(ROUTING_WORKFLOW_PATH)
    assert report["valid"] is True, report["violations"]
    assert report["permissions"] == {"contents": "read"}
    assert report["release_job_present"] is False
    assert report["credentials_present"] is False
    assert set(report["jobs"]) == {"build", "contracts", "integration", "lint", "unit"}
    for job_id, perms in report["job_permissions"].items():
        assert perms == {"contents": "read"}, (job_id, perms)


def test_release_doc_links_to_issue_deliverables() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E17-WP02-T01" in text
    assert "#1279" in text
    assert "#1302" in text
    assert "contents: read" in text
    for lane in ev.VALIDATION_LANES:
        assert lane in text


# --- path-based change routing (docs-only, shared-schema, collector) ---------


def test_docs_only_change_runs_lint_and_names_all_skipped_lanes() -> None:
    routing = ev.route_validation_jobs(
        ["docs/release/unprivileged-change-validation-jobs.md", "README.md", "collectors/README.md"]
    )
    cls = routing["classification"]
    assert cls["docs_only"] is True
    assert cls["shared_schema"] is False
    assert cls["all_consumers_triggered"] is False

    by_id = {j["job_id"]: j for j in routing["jobs"]}
    assert by_id["lint"]["action"] == "run"
    for lane in ("build", "unit", "contracts", "integration"):
        assert by_id[lane]["action"] == "skip"
        assert by_id[lane]["skip_reason"] == "docs_only_no_code_or_schema_change"
    assert by_id["release-publish"]["action"] == "skip"
    assert by_id["release-publish"]["skip_reason"] == "trusted_publication_reserved_for_separate_approved_workflow"


def test_python_test_under_docs_is_not_misclassified_as_docs_only() -> None:
    routing = ev.route_validation_jobs(["docs/security/test_security_acceptance.py"])
    cls = routing["classification"]
    assert cls["docs_only"] is False
    by_id = {j["job_id"]: j for j in routing["jobs"]}
    assert by_id["lint"]["action"] == "run"
    assert by_id["contracts"]["action"] == "run"
    assert by_id["build"]["action"] == "skip"


@pytest.mark.parametrize(
    ("schema_path", "expected_collection"),
    [
        ("schemas/observations/v1.json", "user_data"),
        ("schemas/user-data/device.json", "user_data"),
        ("schemas/hardware-catalog/gpu.json", "hardware_catalog"),
        ("schemas/software-catalog/package.json", "software_catalog"),
        ("packages/common-contracts/envelope.py", "user_data"),
    ],
)
def test_shared_schema_change_triggers_all_consumer_tests(
    schema_path: str, expected_collection: str
) -> None:
    decision = ev.render_event_decision("pull_request", [schema_path])
    cls = decision["classification"]
    assert cls["shared_schema"] is True
    assert cls["all_consumers_triggered"] is True
    assert set(cls["affected_consumers"]) == set(ev.CONSUMER_SUITES)
    assert expected_collection in cls["schema_collections_touched"]

    by_id = {j["job_id"]: j for j in decision["jobs"]}
    for lane in ev.VALIDATION_LANES:
        assert by_id[lane]["action"] == "run", lane
        assert by_id[lane]["permissions"] == {"contents": "read"}
        assert by_id[lane]["credentials_allowed"] is False
    assert by_id["release-publish"]["action"] == "skip"
    assert decision["release_job_present"] is False
    assert ev.validate_architecture_invariants(decision)["valid"] is True


def test_collector_change_scopes_build_and_skips_unrelated_components() -> None:
    decision = ev.render_event_decision(
        "pull_request",
        ["collectors/boinc/passive_discovery.py"],
        ref="refs/pull/1279/merge",
        is_fork=True,
    )
    cls = decision["classification"]
    assert cls["docs_only"] is False
    assert cls["affected_collectors"] == ["boinc"]
    assert cls["affected_build_components"] == ["collector"]
    assert cls["compute_opt_in_check_required"] is True

    by_id = {j["job_id"]: j for j in decision["jobs"]}
    assert by_id["lint"]["action"] == "run"
    assert by_id["build"]["action"] == "run"
    assert by_id["build"]["targets"] == ["collector"]
    assert by_id["unit"]["action"] == "run"
    assert by_id["contracts"]["action"] == "run"
    assert by_id["integration"]["action"] == "run"

    for unrelated in ("api", "dashboard", "ingest"):
        skip_job = by_id[f"build-{unrelated}"]
        assert skip_job["action"] == "skip"
        assert skip_job["skip_reason"] == f"component_not_affected:{unrelated}"
    assert by_id["release-publish"]["action"] == "skip"
    assert ev.validate_architecture_invariants(decision)["valid"] is True


def test_mixed_docs_and_collector_change_does_not_skip_code_validation() -> None:
    routing = ev.route_validation_jobs(
        ["docs/release/unprivileged-change-validation-jobs.md", "collectors/network/probe.py"]
    )
    cls = routing["classification"]
    assert cls["docs_only"] is False
    assert cls["affected_collectors"] == ["network"]
    assert cls["compute_opt_in_check_required"] is False
    by_id = {j["job_id"]: j for j in routing["jobs"]}
    assert by_id["unit"]["action"] == "run"
    assert by_id["contracts"]["action"] == "run"


def test_unclassified_path_fails_safe_to_full_validation_lanes() -> None:
    routing = ev.route_validation_jobs(["experimental/new_subsystem.py"])
    cls = routing["classification"]
    assert cls["unclassified_paths"] == ["experimental/new_subsystem.py"]
    assert cls["all_consumers_triggered"] is True
    by_id = {j["job_id"]: j for j in routing["jobs"]}
    for lane in ev.VALIDATION_LANES:
        assert by_id[lane]["action"] == "run"


# --- three synthetic event snapshots & permission boundaries (ST01) ----------


def test_three_synthetic_event_snapshots_match_and_enforce_boundaries() -> None:
    saved = json.loads(SNAPSHOTS_PATH.read_text(encoding="utf-8"))
    assert set(saved["events"]) == {"pr", "trusted_tag", "docs_only"}

    rendered = {
        "pr": ev.render_event_decision(
            "pull_request",
            ["collectors/osquery/adapter.py"],
            ref="refs/pull/1279/merge",
            is_fork=True,
        ),
        "trusted_tag": ev.render_event_decision(
            "trusted_tag",
            ["schemas/observations/v1.json"],
            ref="refs/tags/v0.1.0-synthetic",
            is_fork=False,
        ),
        "docs_only": ev.render_event_decision(
            "docs_only",
            ["docs/release/unprivileged-change-validation-jobs.md"],
            ref="refs/pull/1280/merge",
            is_fork=False,
        ),
    }

    for key, decision in rendered.items():
        assert decision == saved["events"][key]["decision"], key
        assert ev.simulate_validation_run(decision) == saved["events"][key]["summary"], key
        assert decision["top_level_permissions"] == {"contents": "read"}
        assert decision["write_permissions_present"] is False
        assert decision["credentials_allowed"] is False
        assert decision["credentials_present"] is False
        assert decision["release_job_present"] is False
        assert decision["trusted_publication_reserved"] is True
        for job in decision["jobs"]:
            assert job["permissions"] == {"contents": "read"}
            assert job["credentials_allowed"] is False

    # Untrusted events never permit trusted publication handoff.
    for untrusted_key in ("pr", "docs_only"):
        assert rendered[untrusted_key]["trusted_event"] is False
        assert rendered[untrusted_key]["trusted_publication_handoff"] == "blocked_untrusted_event"

    # Trusted tag is eligible only for the separately approved release workflow.
    assert rendered["trusted_tag"]["trusted_event"] is True
    assert (
        rendered["trusted_tag"]["trusted_publication_handoff"]
        == "eligible_for_separate_approved_workflow"
    )
    assert rendered["trusted_tag"]["classification"]["all_consumers_triggered"] is True


@pytest.mark.parametrize(
    ("event_name", "ref", "is_fork"),
    [
        ("pull_request_target", "refs/pull/99/merge", True),
        ("fork_pr", "refs/pull/100/merge", True),
        ("untrusted_tag", "refs/tags/v0.0.1-untrusted", False),
        ("trusted_tag", "refs/tags/v0.1.0-fork", True),
        ("trusted_tag", "refs/heads/main", False),
        ("unknown_custom_event", "refs/heads/topic", False),
    ],
)
def test_untrusted_or_ambiguous_events_block_release_and_write_permissions(
    event_name: str, ref: str, is_fork: bool
) -> None:
    decision = ev.render_event_decision(
        event_name,
        ["services/api/app.py"],
        ref=ref,
        is_fork=is_fork,
    )
    assert decision["trusted_event"] is False
    assert decision["write_permissions_present"] is False
    assert decision["release_job_present"] is False
    assert decision["credentials_allowed"] is False
    assert decision["trusted_publication_handoff"] == "blocked_untrusted_event"


# --- summary emission (run, skip, failure) -----------------------------------


def test_summary_explicitly_names_run_skip_and_failure_results() -> None:
    decision = ev.render_event_decision("pull_request", ["collectors/osquery/adapter.py"])

    passing = ev.simulate_validation_run(decision)
    assert passing["overall_status"] == "passed"
    assert passing["exit_code"] == 0
    assert [j["job_id"] for j in passing["run"]] == [
        "lint",
        "build",
        "unit",
        "contracts",
        "integration",
    ]
    assert [j["job_id"] for j in passing["skip"]] == [
        "build-api",
        "build-dashboard",
        "build-ingest",
        "release-publish",
    ]
    assert passing["failure"] == []
    assert "#### Run" in passing["summary_markdown"]
    assert "#### Skip" in passing["summary_markdown"]
    assert "#### Failure" in passing["summary_markdown"]
    assert "contents: read" in passing["summary_markdown"]

    failing = ev.simulate_validation_run(decision, outcomes={"unit": "failed"})
    assert failing["overall_status"] == "failed"
    assert failing["exit_code"] == 1
    assert [j["job_id"] for j in failing["failure"]] == ["unit"]
    assert failing["failure"][0]["reason"] == "validation_failed:unit"
    assert "build-api" in {j["job_id"] for j in failing["skip"]}
    assert "lint" in {j["job_id"] for j in failing["run"]}
    assert "validation_failed:unit" in failing["summary_markdown"]


# --- negative & boundary controls --------------------------------------------


@pytest.mark.parametrize(
    "bad_paths",
    [
        [],
        ["../etc/passwd"],
        ["/etc/passwd"],
        ["collectors\\osquery\\adapter.py"],
        [""],
    ],
)
def test_invalid_changed_paths_fail_closed(bad_paths: list[str]) -> None:
    with pytest.raises(ValueError):
        ev.route_validation_jobs(bad_paths)


def test_cannot_override_skipped_job_to_passed_or_unknown_outcome() -> None:
    decision = ev.render_event_decision("docs_only", ["docs/release/roadmap.md"])
    with pytest.raises(ValueError, match="skipped job"):
        ev.simulate_validation_run(decision, outcomes={"unit": "passed"})
    with pytest.raises(ValueError, match="unsupported outcome"):
        ev.simulate_validation_run(decision, outcomes={"lint": "unknown"})


@pytest.mark.parametrize(
    ("label", "yaml_text", "expected_fragment"),
    [
        ("empty", "", "empty_workflow"),
        (
            "write_top_perm",
            """
on:
  pull_request:
permissions:
  contents: write
jobs:
  validate:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
""",
            "non_readonly_top_permission",
        ),
        (
            "write_all",
            """
on:
  pull_request:
permissions: write-all
jobs:
  validate:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
""",
            "broad_permission_token",
        ),
        (
            "secrets_ref",
            """
on:
  pull_request:
permissions:
  contents: read
jobs:
  validate:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          token: ${{ secrets.EXAMPLE_PLACEHOLDER_TOKEN }}
""",
            "credentials_or_secrets_reference",
        ),
        (
            "third_party_action",
            """
on:
  pull_request:
permissions:
  contents: read
jobs:
  validate:
    permissions:
      contents: read
    steps:
      - uses: thirdparty/custom-action@d23441a48e516b6c34aea4fa41551a30e30af803
""",
            "unpinned_or_non_actions_uses",
        ),
        (
            "unpinned_tag",
            """
on:
  pull_request:
permissions:
  contents: read
jobs:
  validate:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v6
""",
            "unpinned_or_non_actions_uses",
        ),
        (
            "release_job_on_pr",
            """
on:
  pull_request:
permissions:
  contents: read
jobs:
  release:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
""",
            "forbidden_release_job",
        ),
        (
            "pull_request_target",
            """
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  validate:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
""",
            "forbidden_trigger:pull_request_target",
        ),
        (
            "job_missing_permissions",
            """
on:
  pull_request:
permissions:
  contents: read
jobs:
  validate:
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
""",
            "job_missing_readonly_permissions:validate",
        ),
    ],
)
def test_audit_workflow_text_fails_closed_on_security_violations(
    label: str, yaml_text: str, expected_fragment: str
) -> None:
    report = ev.audit_workflow_text(yaml_text, source_name=f"{label}.yml")
    assert report["valid"] is False
    assert any(expected_fragment in v for v in report["violations"]), report["violations"]
