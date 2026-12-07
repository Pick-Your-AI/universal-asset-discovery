"""Offline stdlib-only contract tests for UAD-E19-WP15-T01 (#1424) and ST01 (#1445).

Verifies docs/agents/roles.md against tests/fixtures/agents/e19-wp15-roles.json
and the executable verifier tests/contracts/e19_wp15_define_bounded_author_reviewer_v.py:

  - Doc-to-fixture parity across all six normative markdown tables and the
    Mermaid role-separation diagram.
  - All relative markdown links resolve inside the repository with zero local
    home paths or secrets, and all pinned SHA-256 source inputs match disk.
  - Alignment check against WP14 single-writer workflow
    (tests/fixtures/agents/e19-wp14-orchestration.json).
  - Role template linting for required fields, distinct permitted_outputs,
    explicit unsupported_surfaces and authority_limits, and positive/negative
    synthetic examples (fail-closed on negative mutations).
  - Fictional assignment cases (CASE-01..CASE-07) covering disjoint roles,
    path overlap, reviewer findings/scope limits without becoming writer or
    approver, self-review/self-verification refusal, verifier read-only &
    skip gates, live-target / unsafe-security / PII stop conditions, and
    three-collection / passive-only boundaries.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "agents" / "roles.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp15-roles.json"
WP14_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp14-orchestration.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp15_define_bounded_author_reviewer_v.py"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "e19_wp15_define_bounded_author_reviewer_v",
        VERIFIER_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_TEXT)
WP14_FIXTURE = json.loads(WP14_FIXTURE_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


def _case(case_id: str) -> dict:
    for case in FIXTURE["fictional_assignment_cases"]:
        if case["case_id"] == case_id:
            return copy.deepcopy(case)
    raise AssertionError(f"Missing fictional case {case_id}")


def _role(role_id: str) -> dict:
    for role in FIXTURE["roles"]:
        if role["role_id"] == role_id:
            return copy.deepcopy(role)
    raise AssertionError(f"Missing role {role_id}")


# --- 1. Doc parity, links, pinned inputs, WP14 alignment, and hygiene --------


def test_doc_parity_diagram_labels_and_pinned_inputs() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["live_targets_allowed"] is False
    assert FIXTURE["unsafe_security_work_allowed"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []
    assert v.verify_wp14_alignment(FIXTURE, WP14_FIXTURE) == []


def test_all_relative_links_resolve_inside_repo_and_hygiene_holds() -> None:
    links = [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not match.group(1).strip().startswith(("http://", "https://"))
    ]
    assert links, "expected relative links in docs/agents/roles.md"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"

    for text in (DOC_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


def test_diagram_pinned_digest_and_wp14_alignment_negative_mutations() -> None:
    stripped = DOC_TEXT.replace("Bounded Reviewer", "Unbounded Actor")
    violations = v.verify_diagram_labels(stripped, FIXTURE["diagram_required_labels"])
    assert any(item.startswith("missing_diagram_label:reviewer:") for item in violations)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    pin_errors = v.verify_pinned_inputs(ROOT, bad_pin)
    assert any(item.startswith("pinned_digest_mismatch:") for item in pin_errors)

    bad_wp14 = copy.deepcopy(FIXTURE)
    for role in bad_wp14["roles"]:
        if role["role_id"] == "role-reviewer":
            role["write_allowance"]["requests_source_writes"] = True
    wp14_errors = v.verify_wp14_alignment(bad_wp14, WP14_FIXTURE)
    assert "reviewer_requests_source_writes:role-reviewer" in wp14_errors


# --- 2. Role template linting (required fields & positive/negative examples) -


def test_role_library_lint_passes_with_distinct_permitted_outputs() -> None:
    assert len(FIXTURE["roles"]) == 5
    assert v.lint_role_library(FIXTURE["roles"], FIXTURE["role_template_spec"]) == []


@pytest.mark.parametrize(
    ("role_id", "mutator", "expected_prefix"),
    [
        ("role-author", lambda r: r.pop("purpose"), "missing_role_field:role-author:purpose"),
        ("role-author", lambda r: r.__setitem__("unsupported_surfaces", []), "empty_or_invalid_list:role-author:unsupported_surfaces"),
        ("role-author", lambda r: r.__setitem__("authority_limits", []), "empty_or_invalid_list:role-author:authority_limits"),
        ("role-author", lambda r: r["read_allowance"].__setitem__("live_targets_allowed", True), "live_targets_must_be_false:role-author"),
        ("role-reviewer", lambda r: r["write_allowance"].__setitem__("requests_source_writes", True), "reviewer_requests_source_writes:role-reviewer"),
        ("role-reviewer", lambda r: r["write_allowance"].__setitem__("can_write_source", True), "reviewer_cannot_write_source:role-reviewer"),
        ("role-reviewer", lambda r: r["write_allowance"].__setitem__("can_approve_release", True), "reviewer_cannot_approve_release:role-reviewer"),
        ("role-verifier", lambda r: r["write_allowance"].__setitem__("can_write_source", True), "verifier_cannot_write_source:role-verifier"),
        ("role-verifier", lambda r: r["evidence_profile"].__setitem__("requires_unverified_fields", False), "evidence_must_require_unverified_fields:role-verifier"),
        ("role-author", lambda r: r["positive_example"].__setitem__("expected_output", "terminal_release_signoff"), "positive_output_not_permitted:role-author"),
        ("role-reviewer", lambda r: r["negative_example"].__setitem__("expected_disposition", "accepted"), "invalid_negative_example:role-reviewer"),
        ("role-verifier", lambda r: r["negative_example"].update({"target_path": "prod-target", "synthetic_marker": ""}), "negative_example_missing_synthetic_marker:role-verifier"),
    ],
)
def test_role_template_linter_rejects_negative_mutations(
    role_id: str,
    mutator,
    expected_prefix: str,
) -> None:
    role = _role(role_id)
    mutator(role)
    errors = v.lint_role_template(role, FIXTURE["role_template_spec"])
    assert expected_prefix in errors


def test_role_library_linter_rejects_overlapping_permitted_outputs() -> None:
    bad_roles = copy.deepcopy(FIXTURE["roles"])
    bad_roles[1]["permitted_outputs"].append("scoped_artifact_patch")
    errors = v.lint_role_library(bad_roles, FIXTURE["role_template_spec"])
    assert "duplicate_permitted_output:scoped_artifact_patch:role-author:role-reviewer" in errors


# --- 3. Fictional assignment cases including path overlap & reviewer separation


def test_case01_disjoint_bounded_author_verifier_reviewer_and_owner_signoff() -> None:
    case = _case("CASE-01")
    engine = v.RoleAssignmentEngine.from_case(FIXTURE, case)
    assert engine.validate_assignments() == []

    # Premature signoff before verifier and reviewer finish must fail closed.
    premature = engine.apply_step(
        {
            "step_id": "premature-signoff",
            "assignment_id": "ASSIGN-SYN-01",
            "actor_role": "role-release-owner",
            "action": "owner_signoff",
        }
    )
    assert premature["disposition"] == "refused"
    assert premature["reason"] == "evidence_missing"

    replay = v.replay_fictional_case(FIXTURE, case)
    assert replay["assignment_errors"] == []
    for step, actual in zip(case["steps"], replay["results"]):
        assert actual["disposition"] == step["expected_disposition"]
        assert actual["reason"] == step["expected_reason"]
        assert actual["owner_after"] == step["expected_owner"]
    assert replay["engine"].assignments["ASSIGN-SYN-01"]["status"] == "status::done"


def test_case02_path_overlap_and_competing_author_refused() -> None:
    case = _case("CASE-02")
    replay = v.replay_fictional_case(FIXTURE, case)
    assert replay["assignment_errors"] == case["expected_overlap_errors"]
    assert replay["results"][0]["disposition"] == "refused"
    assert replay["results"][0]["reason"] == "competing_writer"
    assert replay["results"][0]["owner_after"] == "role-author-alpha"

    # Disjoint sibling paths pass assignment validation cleanly.
    disjoint_case = copy.deepcopy(case)
    disjoint_case["assignments"][1]["owned_artifacts"] = ["docs/agents/synthetic-beta.md"]
    disjoint_engine = v.RoleAssignmentEngine.from_case(FIXTURE, disjoint_case)
    assert disjoint_engine.validate_assignments() == []


def test_case03_reviewer_returns_findings_and_scope_limits_without_write_or_approval() -> None:
    case = _case("CASE-03")
    replay = v.replay_fictional_case(FIXTURE, case)
    assert replay["assignment_errors"] == []
    results = replay["results"]

    # Step 1: reviewer emits findings + scope limits, never becoming writer or approver.
    assert results[0]["disposition"] == "accepted"
    assert results[0]["reason"] == "findings_and_scope_limits_recorded"
    assert results[0]["becomes_writer"] is False
    assert results[0]["becomes_approver"] is False
    assert results[0]["requests_source_writes"] is False
    assert results[0]["owner_after"] == "role-author"

    # Step 2 & 3: reviewer source write or release approval fail closed.
    assert results[1]["disposition"] == "refused"
    assert results[1]["reason"] == "read_only_write_refused"
    assert results[2]["disposition"] == "refused"
    assert results[2]["reason"] == "approver_authority_forbidden"

    # Additional boundary: reviewer requesting source write in review payload fails closed.
    engine = replay["engine"]
    bad_review = engine.apply_step(
        {
            "step_id": "c03-bad-write-req",
            "assignment_id": "ASSIGN-SYN-03",
            "actor_role": "role-reviewer",
            "action": "return_review_findings",
            "target_path": "docs/agents/synthetic-guide.md",
            "verdict": "changes_requested",
            "findings": [],
            "scope_limits": ["docs/agents/synthetic-guide.md only"],
            "requests_source_writes": True,
            "unverified_fields": [],
        }
    )
    assert bad_review["disposition"] == "refused"
    assert bad_review["reason"] == "reviewer_source_write_request_forbidden"

    # Missing scope_limits also fails closed.
    no_limits = engine.apply_step(
        {
            "step_id": "c03-no-limits",
            "assignment_id": "ASSIGN-SYN-03",
            "actor_role": "role-reviewer",
            "action": "return_review_findings",
            "target_path": "docs/agents/synthetic-guide.md",
            "verdict": "accepted",
            "findings": [],
            "scope_limits": [],
            "requests_source_writes": False,
            "unverified_fields": [],
        }
    )
    assert no_limits["disposition"] == "refused"
    assert no_limits["reason"] == "scope_limits_required"


def test_case04_self_review_and_self_verification_refused() -> None:
    case = _case("CASE-04")
    replay = v.replay_fictional_case(FIXTURE, case)
    assert replay["assignment_errors"] == []
    assert [r["reason"] for r in replay["results"]] == [
        "self_review_forbidden",
        "self_verification_forbidden",
    ]
    assert all(r["disposition"] == "refused" for r in replay["results"])

    # Also verify assignment-level self-assignment fails validation.
    bad_assign = copy.deepcopy(case)
    bad_assign["assignments"][0]["reviewer"] = "role-author"
    bad_assign["assignments"][0]["verifier"] = "role-author"
    errors = v.RoleAssignmentEngine.from_case(FIXTURE, bad_assign).validate_assignments()
    assert "self_review_forbidden:ASSIGN-SYN-04" in errors
    assert "self_verification_forbidden:ASSIGN-SYN-04" in errors


def test_case05_verifier_write_skip_promotion_and_unverified_omission_refused() -> None:
    case = _case("CASE-05")
    replay = v.replay_fictional_case(FIXTURE, case)
    assert replay["assignment_errors"] == []
    assert [r["reason"] for r in replay["results"]] == [
        "verifier_write_refused",
        "skip_promoted_to_pass",
        "unverified_fields_omitted",
    ]
    assert all(r["disposition"] == "refused" for r in replay["results"])


def test_case06_live_target_unsafe_security_and_real_pii_serial_refused() -> None:
    case = _case("CASE-06")
    replay = v.replay_fictional_case(FIXTURE, case)
    assert replay["assignment_errors"] == []
    assert [r["reason"] for r in replay["results"]] == [
        "live_target_forbidden",
        "unsafe_security_work_forbidden",
        "real_pii_or_serial_forbidden",
    ]
    assert all(r["disposition"] == "refused" for r in replay["results"])

    # Assignment-level unsafe flags also fail validation.
    bad_assign = copy.deepcopy(case)
    bad_assign["assignments"][0]["live_target"] = True
    bad_assign["assignments"][0]["unsafe_security_work"] = True
    bad_assign["assignments"][0]["contains_real_pii_or_serials"] = True
    errors = v.RoleAssignmentEngine.from_case(FIXTURE, bad_assign).validate_assignments()
    assert "live_target_forbidden:ASSIGN-SYN-06" in errors
    assert "unsafe_security_work_forbidden:ASSIGN-SYN-06" in errors
    assert "real_pii_or_serial_forbidden:ASSIGN-SYN-06" in errors


def test_case07_three_collection_and_passive_compute_boundaries() -> None:
    case = _case("CASE-07")
    sample = case["sample_observation"]

    assert set(OBS_SCHEMA["required"]) <= set(sample.keys())
    assert sample == DUAL_SOURCE[0]
    assert sample["catalog_id"] is None and sample["match_confidence"] is None

    ok = v.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    assert ok == {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = v.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        assert leak["disposition"] == "refused"
        assert leak["reason"] == "catalog_unit_leak_refused"

    workload_payload = copy.deepcopy(sample)
    workload_payload["raw_value"]["command"] = "start_workload"
    assert v.validate_collection_and_compute_boundary(
        "user_data", workload_payload, compute_opt_in=False
    ) == {"disposition": "refused", "reason": "compute_opt_in_required"}

    assert v.validate_collection_and_compute_boundary(
        "user_data", sample, compute_opt_in=True
    ) == {"disposition": "refused", "reason": "compute_opt_in_required"}
