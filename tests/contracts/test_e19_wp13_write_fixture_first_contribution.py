"""Offline stdlib-only contract tests for UAD-E19-WP13-T01 (#1422) and ST01 (#1443).

Verifies CONTRIBUTING.md against
tests/fixtures/docs/e19-wp13-t01/contribution-workflow.json and the executable
verifier tests/contracts/e19_wp13_write_fixture_first_contribution.py:

  - Doc-to-fixture parity across scoped-branch-rules, local-checks-matrix,
    review-and-protection-boundaries, change-checklist-fields,
    checklist-rejection-rules, and synthetic-checklist-example.
  - Markdown link and repo-relative path linting (positive + broken-link /
    repo-escape / local-home-path negative mutations).
  - Pinned SHA-256 input verification against schemas, fixtures, and policies.
  - ST01 change checklist validation: source_provenance, optional_native_checks,
    hosted_ci_status, independent_review_status, and publication_permission
    remain separate fields and fail closed on implied approval, implied native
    acceptance, implied hosted CI pass, unrecorded/promoted skips, mutable pins,
    publication bypass, sensitive leaks, and architecture boundary violations.
  - T01 testing requirement: executes the first-contribution walkthrough inside
    a disposable checkout (tmp_path) and compares expected outputs from
    validate_artifacts.py, git diff --check, and scripts/test-all.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "CONTRIBUTING.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "docs" / "e19-wp13-t01" / "contribution-workflow.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp13_write_fixture_first_contribution.py"


def _load_verifier() -> Any:
    spec = importlib.util.spec_from_file_location(
        "e19_wp13_write_fixture_first_contribution",
        VERIFIER_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Doc parity, markdown link lint, and pinned digests ------------------


def test_contributing_doc_matches_fixture_and_pinned_inputs() -> None:
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []


def test_all_markdown_links_in_contributing_resolve_inside_repo() -> None:
    assert v.verify_markdown_links(DOC_TEXT, DOC_PATH, ROOT) == []


def test_markdown_link_lint_rejects_broken_escape_and_local_path() -> None:
    broken = DOC_TEXT + "\nSee [missing](docs/does-not-exist.md).\n"
    assert "broken_relative_link:docs/does-not-exist.md" in v.verify_markdown_links(
        broken, DOC_PATH, ROOT
    )

    escaped = DOC_TEXT + "\nSee [escape](../../outside-repo.md).\n"
    violations = v.verify_markdown_links(escaped, DOC_PATH, ROOT)
    assert any(
        item.startswith(("broken_relative_link:", "link_escapes_repo_root:"))
        for item in violations
    )

    leaked = DOC_TEXT + "\nRun in /" + "Users/realperson/worktree\n"
    assert any(
        item.startswith("local_home_path_exposed:")
        for item in v.verify_markdown_links(leaked, DOC_PATH, ROOT)
    )


def test_pinned_input_digest_mismatch_fails_closed() -> None:
    bad = copy.deepcopy(FIXTURE)
    bad["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    violations = v.verify_pinned_inputs(ROOT, bad)
    assert any(
        item.startswith("pinned_digest_mismatch:schemas/observations/v1.json:")
        for item in violations
    )


def test_doc_parity_mutation_detects_missing_or_drifted_table() -> None:
    drifted = DOC_TEXT.replace("CHK-ARTIFACTS", "CHK-DRIFTED")
    violations = v.verify_doc_parity(drifted, FIXTURE)
    assert any(item.startswith("table_parity_mismatch:local-checks-matrix:") for item in violations)


# --- 2. ST01 separate checklist fields & positive replay --------------------


def test_synthetic_checklist_example_passes_and_keeps_fields_separate() -> None:
    sample = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    for field in ("source_provenance", "optional_native_checks", "publication_permission"):
        assert isinstance(sample[field], dict) and sample[field]
    assert v.validate_change_checklist(sample, actual_head_sha=sample["tested_commit_sha"]) == []


def test_independent_human_approval_passes_only_with_distinct_reviewer() -> None:
    sample = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    sample["independent_review_status"] = {
        "author_id": "example-contributor-01",
        "reviewer_id": "example-maintainer-02",
        "review_state": "approved",
        "advisory_checks_only": False,
        "approval_implied": False,
        "ai_attribution_trailers_present": False,
    }
    assert v.validate_change_checklist(sample) == []


# --- 3. ST01 & T01 negative controls (fail-closed) --------------------------


@pytest.mark.parametrize(
    "missing_field",
    [
        "source_provenance",
        "optional_native_checks",
        "publication_permission",
        "hosted_ci_status",
        "independent_review_status",
    ],
)
def test_missing_separate_checklist_field_fails_closed(missing_field: str) -> None:
    bad = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    del bad[missing_field]
    violations = v.validate_change_checklist(bad)
    assert f"missing_separate_checklist_field:{missing_field}" in violations


def test_implied_approval_self_approval_and_ai_only_approval_fail_closed() -> None:
    implied = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    implied["independent_review_status"]["approval_implied"] = True
    assert "implied_approval_rejected:approval_implied" in v.validate_change_checklist(implied)

    self_approved = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    self_approved["independent_review_status"].update(
        {
            "author_id": "example-contributor-01",
            "reviewer_id": "example-contributor-01",
            "review_state": "approved",
            "advisory_checks_only": False,
        }
    )
    assert "implied_approval_rejected:self_approval" in v.validate_change_checklist(self_approved)

    ai_only = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    ai_only["independent_review_status"].update(
        {
            "reviewer_id": "example-reviewer-02",
            "review_state": "approved",
            "advisory_checks_only": True,
        }
    )
    assert "implied_approval_rejected:advisory_or_missing_human_reviewer" in v.validate_change_checklist(
        ai_only
    )


def test_implied_native_acceptance_and_emulator_labeled_native_fail_closed() -> None:
    implied_flag = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    implied_flag["optional_native_checks"]["native_acceptance_implied"] = True
    assert "implied_native_acceptance_rejected:native_acceptance_implied" in v.validate_change_checklist(
        implied_flag
    )

    emulator_claimed_native = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    emulator_claimed_native["optional_native_checks"].update(
        {
            "status": "observed_pass_f3",
            "environment": "emulator",
            "native_acceptance_implied": False,
        }
    )
    assert "implied_native_acceptance_rejected:non_native_environment" in v.validate_change_checklist(
        emulator_claimed_native
    )


def test_implied_hosted_pass_without_exact_run_evidence_fails_closed() -> None:
    implied_flag = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    implied_flag["hosted_ci_status"]["hosted_pass_implied"] = True
    assert "implied_hosted_pass_rejected:hosted_pass_implied" in v.validate_change_checklist(
        implied_flag
    )

    missing_run_ref = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    missing_run_ref["hosted_ci_status"].update(
        {
            "status": "observed_pass_hosted",
            "hosted_pass_implied": False,
            "run_ref": None,
        }
    )
    assert "implied_hosted_pass_rejected:missing_run_ref_or_sha" in v.validate_change_checklist(
        missing_run_ref
    )


def test_unrecorded_or_promoted_skip_fails_closed() -> None:
    no_reason = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    no_reason["local_checks_runs_vs_skips"]["skipped"][0]["reason"] = ""
    assert (
        "unrecorded_or_promoted_skip:missing_reason_or_next_action:CHK-OPTIONAL-POSTGRES"
        in v.validate_change_checklist(no_reason)
    )

    promoted_skip = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    promoted_skip["local_checks_runs_vs_skips"]["passed_count"] = 5
    assert "unrecorded_or_promoted_skip:passed_count_mismatch" in v.validate_change_checklist(
        promoted_skip
    )


def test_mutable_source_pin_and_commit_mismatch_fail_closed() -> None:
    mutable_branch = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    mutable_branch["tested_commit_sha"] = "main"
    assert "mutable_source_provenance_pin:tested_commit_sha:main" in v.validate_change_checklist(
        mutable_branch
    )

    mutable_prov = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    mutable_prov["source_provenance"]["source_commit_sha"] = "v1.2.3-floating"
    assert (
        "mutable_source_provenance_pin:source_commit_sha:v1.2.3-floating"
        in v.validate_change_checklist(mutable_prov)
    )

    wrong_head = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    violations = v.validate_change_checklist(wrong_head, actual_head_sha="a" * 40)
    assert any(item.startswith("tested_commit_sha_mismatch:") for item in violations)


def test_publication_permission_bypass_and_protected_path_edits_fail_closed() -> None:
    pub_bypass = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    pub_bypass["publication_permission"]["publish_allowed"] = True
    assert any(
        item.startswith("publication_permission_bypass:")
        for item in v.validate_change_checklist(pub_bypass)
    )

    workflow_edit = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    workflow_edit["issue_and_scope"]["changed_paths"].append(".github/workflows/validate.yml")
    assert "protected_path_modified:.github/workflows/validate.yml" in v.validate_change_checklist(
        workflow_edit
    )

    db_dir_edit = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    db_dir_edit["issue_and_scope"]["changed_paths"].append("db/illegal.sql")
    assert "protected_path_modified:db/illegal.sql" in v.validate_change_checklist(db_dir_edit)


def test_sensitive_leaks_ai_trailers_and_architecture_violations_fail_closed() -> None:
    secret_leak = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    secret_leak["notes"] = "AKIA" + "0123456789ABCDEF"
    assert "sensitive_or_local_path_leak:secret_pattern" in v.validate_change_checklist(secret_leak)

    path_leak = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    path_leak["notes"] = "/" + "Users/localdevname/checkout"
    assert any(
        item.startswith("sensitive_or_local_path_leak:local_home_path:")
        for item in v.validate_change_checklist(path_leak)
    )

    ai_trailer = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    ai_trailer["independent_review_status"]["ai_attribution_trailers_present"] = True
    assert "sensitive_or_local_path_leak:ai_attribution_trailer_flagged" in v.validate_change_checklist(
        ai_trailer
    )

    compute_implied = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    compute_implied["synthetic_data_and_privacy_attestation"]["compute_opt_in"] = True
    assert "architecture_boundary_violation:compute_opt_in_must_be_false" in v.validate_change_checklist(
        compute_implied
    )

    catalog_leak = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    catalog_leak["catalog_payload_sample"] = {"hardware_catalog": {"serial_number": "SYNTH-001"}}
    assert (
        "architecture_boundary_violation:forbidden_catalog_key:hardware_catalog.serial_number"
        in v.validate_change_checklist(catalog_leak)
    )


def test_empty_checklist_fails_closed() -> None:
    assert v.validate_change_checklist({}) == ["missing_separate_checklist_field:empty_checklist"]


# --- 4. T01 disposable checkout first-contribution walkthrough --------------


def test_disposable_checkout_walkthrough_compares_expected_outputs(tmp_path: Path) -> None:
    walkthrough = v.run_disposable_checkout_walkthrough(ROOT, tmp_path)
    expected = FIXTURE["walkthrough_sample"]

    assert walkthrough["diff_check_exit"] == expected["expected_diff_check_exit"]
    assert walkthrough["validate_artifacts_exit"] == expected["expected_validate_artifacts_exit"]
    assert "independent synthetic observations" in walkthrough["validate_artifacts_stdout"]
    assert walkthrough["test_all_exit"] == expected["expected_test_all_exit"]

    result = walkthrough["test_all_result"]
    assert result["exit_code"] == expected["expected_test_all_exit"]
    assert result["platform"] == expected["platform"]
    assert result["test_revision"] == walkthrough["head_sha"]
    assert result["suites"]["unit"]["status"] == expected["expected_unit_status"]
    assert result["suites"]["postgres"]["status"] == expected["expected_postgres_status"]

    # Replay the checklist against the exact disposable checkout HEAD SHA
    replay = copy.deepcopy(FIXTURE["synthetic_checklist_example"])
    replay["tested_commit_sha"] = walkthrough["head_sha"]
    replay["source_provenance"]["source_commit_sha"] = walkthrough["head_sha"]
    assert v.validate_change_checklist(replay, actual_head_sha=walkthrough["head_sha"]) == []
