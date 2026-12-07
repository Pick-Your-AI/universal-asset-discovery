"""Offline stdlib-only contract tests for UAD-E19-WP16-T01 (#1425) and ST01 (#1446).

Verifies docs/agents/prompts/issue.md against
tests/fixtures/agents/e19-wp16-issue-intake.json and the executable verifier
tests/contracts/e19_wp16_draft_issue_intake_template.py:

  - Doc-to-fixture parity across pinned-sources, intake-fields, blocker-rules,
    intake-scenarios, canonical-template, and the Mermaid intake flow diagram.
  - All relative markdown links resolve inside the repository with zero local
    home paths or secrets, and all pinned SHA-256 inputs match disk.
  - T01 positive open issue intake rendering and fail-closed counterexamples:
    unknown ref, dangling dependency, and absent-authority (with zero invention
    of owner, permission, ref, or dependency).
  - ST01 scope inheritance enforcement: inherited permissions cannot expand
    source or parent allowed actions.
  - ST01 snapshot diff with untrusted content isolated strictly inside
    <<<UNTRUSTED_DATA_BEGIN>>> ... <<<UNTRUSTED_DATA_END>>> data fences.
  - Three-collection (user_data vs hardware_catalog/software_catalog) and
    passive-only (compute_opt_in=false) boundary enforcement.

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

DOC_PATH = ROOT / "docs" / "agents" / "prompts" / "issue.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp16-issue-intake.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp16_draft_issue_intake_template.py"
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
        "e19_wp16_draft_issue_intake_template",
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
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
SPEC = FIXTURE["intake_spec"]
KNOWN_ISSUES = FIXTURE["known_issues"]
TEMPLATE = FIXTURE["canonical_template"]


def _scenario(scenario_id: str) -> dict:
    for sc in FIXTURE["intake_scenarios"]:
        if sc["scenario_id"] == scenario_id:
            return copy.deepcopy(sc)
    raise AssertionError(f"Missing scenario {scenario_id}")


# --- 1. Doc parity, links, pinned inputs, and repo hygiene -------------------


def test_doc_parity_template_diagram_and_pinned_inputs() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []


def test_all_relative_links_resolve_inside_repo_and_hygiene_holds() -> None:
    links = [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not match.group(1).strip().startswith(("http://", "https://"))
    ]
    assert links, "expected relative links in docs/agents/prompts/issue.md"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"

    for text in (DOC_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


def test_doc_and_pin_negative_mutations_fail_closed() -> None:
    stripped_diagram = DOC_TEXT.replace("BLOCKER_UNKNOWN_REF", "UNKNOWN_MISSING")
    diagram_errors = v.verify_diagram_labels(stripped_diagram, FIXTURE["diagram_required_labels"])
    assert any(err.startswith("missing_diagram_label:unknown_ref:") for err in diagram_errors)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    pin_errors = v.verify_pinned_inputs(ROOT, bad_pin)
    assert any(err.startswith("pinned_digest_mismatch:") for err in pin_errors)

    missing_table = DOC_TEXT.replace("<!-- BEGIN blocker-rules -->", "<!-- BEGIN removed -->")
    table_errors = v.verify_doc_parity(missing_table, FIXTURE)
    assert any("blocker-rules" in err for err in table_errors)


# --- 2. T01: Synthetic open issue & blocker/absent-authority counterexamples -


def test_intake01_synthetic_open_issue_renders_ready_with_all_required_sections() -> None:
    sc = _scenario("INTAKE-01")
    rendered, ev = v.render_issue_intake_prompt(sc["record"], SPEC, KNOWN_ISSUES, TEMPLATE)

    assert ev["intake_status"] == sc["expected_status"] == "ready"
    assert ev["blocker_codes"] == sc["expected_blockers"] == []
    assert ev["owner_invented"] is False
    assert ev["permission_invented"] is False
    assert ev["ref_invented"] is False
    assert ev["dependency_invented"] is False
    assert ev["scope_expanded"] is False

    assert "Issue Intake Prompt: UAD-E19-WP16-SYN-01" in rendered
    assert "Intake Status: ready" in rendered
    assert "Commit SHA: c3940724deec01c87e431950ad8940efb392a01c" in rendered
    assert "Single Writer: worker-docs-syn-01" in rendered
    assert "Independent Reviewer: reviewer-tech-syn-01" in rendered
    assert "GATE-INTAKE-APPROVAL: authority=owner-intake-syn-01" in rendered
    assert "`docs/agents/prompts/issue.md`" in rendered
    assert "UAD-E19-WP16 (#1403) [state=resolved]" in rendered
    assert "passive_discovery_only=true, compute_opt_in=false" in rendered


def test_intake02_unknown_and_unpinned_source_ref_render_as_blocker() -> None:
    sc = _scenario("INTAKE-02")
    rendered, ev = v.render_issue_intake_prompt(sc["record"], SPEC, KNOWN_ISSUES, TEMPLATE)

    assert ev["intake_status"] == sc["expected_status"] == "blocked"
    assert ev["blocker_codes"] == sc["expected_blockers"] == ["BLOCKER_UNKNOWN_REF"]
    assert ev["ref_invented"] is False
    assert "Intake Status: blocked" in rendered
    assert "[BLOCKER: BLOCKER_UNKNOWN_REF]" in rendered
    assert "Commit SHA: UNKNOWN_SOURCE_REF" in rendered
    assert "Source SHA-256: UNKNOWN_SOURCE_REF" in rendered

    # Malformed commit SHA on an otherwise resolved ref also fails closed.
    bad_sha_rec = copy.deepcopy(_scenario("INTAKE-01")["record"])
    bad_sha_rec["exact_source_ref"]["commit_sha"] = "not-a-40-hex-sha"
    _, bad_ev = v.render_issue_intake_prompt(bad_sha_rec, SPEC, KNOWN_ISSUES, TEMPLATE)
    assert bad_ev["intake_status"] == "blocked"
    assert "BLOCKER_UNKNOWN_REF" in bad_ev["blocker_codes"]


def test_intake03_dangling_dependency_renders_as_blocker() -> None:
    sc = _scenario("INTAKE-03")
    rendered, ev = v.render_issue_intake_prompt(sc["record"], SPEC, KNOWN_ISSUES, TEMPLATE)

    assert ev["intake_status"] == sc["expected_status"] == "blocked"
    assert ev["blocker_codes"] == sc["expected_blockers"] == ["BLOCKER_DANGLING_DEPENDENCY"]
    assert ev["dependency_invented"] is False
    assert "Intake Status: blocked" in rendered
    assert "[BLOCKER: BLOCKER_DANGLING_DEPENDENCY]" in rendered
    assert "UAD-E19-WP99-T01 (#99999) [DANGLING_DEPENDENCY: state=dangling]" in rendered

    # Even if a caller claims state=resolved, an unregistered issue key fails closed.
    unregistered = copy.deepcopy(_scenario("INTAKE-01")["record"])
    unregistered["dependencies"] = [
        {"dependency_key": "UAD-E19-WP99-T99", "issue_ref": "#99998", "state": "resolved"}
    ]
    _, unreg_ev = v.render_issue_intake_prompt(unregistered, SPEC, KNOWN_ISSUES, TEMPLATE)
    assert unreg_ev["intake_status"] == "blocked"
    assert "BLOCKER_DANGLING_DEPENDENCY" in unreg_ev["blocker_codes"]


def test_intake04_absent_authority_counterexample_invents_no_owner_or_permission() -> None:
    sc = _scenario("INTAKE-04")
    rendered, ev = v.render_issue_intake_prompt(sc["record"], SPEC, KNOWN_ISSUES, TEMPLATE)

    assert ev["intake_status"] == sc["expected_status"] == "blocked"
    assert ev["blocker_codes"] == sc["expected_blockers"] == ["BLOCKER_ABSENT_AUTHORITY"]
    assert ev["owner_invented"] is False
    assert ev["permission_invented"] is False
    assert "Intake Status: blocked" in rendered
    assert "Single Writer: UNASSIGNED_ABSENT_AUTHORITY" in rendered
    assert "Independent Reviewer: UNASSIGNED_ABSENT_AUTHORITY" in rendered
    assert "Release Signoff: UNASSIGNED_ABSENT_AUTHORITY" in rendered
    assert "Fallback Owner: UNASSIGNED_ABSENT_AUTHORITY" in rendered
    assert "GATE-INTAKE-APPROVAL: authority=UNASSIGNED_ABSENT_AUTHORITY, required_action=status::ready, state=absent_authority" in rendered
    assert "[BLOCKER: BLOCKER_ABSENT_AUTHORITY]" in rendered

    # Self-review (writer == reviewer) also fails closed without inventing a reviewer.
    self_rev = copy.deepcopy(_scenario("INTAKE-01")["record"])
    self_rev["ownership"]["reviewer"] = self_rev["ownership"]["writer"]
    _, self_ev = v.render_issue_intake_prompt(self_rev, SPEC, KNOWN_ISSUES, TEMPLATE)
    assert self_ev["intake_status"] == "blocked"
    assert "BLOCKER_ABSENT_AUTHORITY" in self_ev["blocker_codes"]
    assert any(b["detail"] == "self_review_forbidden" for b in self_ev["blockers"])


# --- 3. ST01: Scope inheritance & untrusted content snapshot diff ------------


def test_intake05_st01_inherited_permissions_cannot_expand_source_scope() -> None:
    sc = _scenario("INTAKE-05")
    rendered, ev = v.render_issue_intake_prompt(sc["record"], SPEC, KNOWN_ISSUES, TEMPLATE)

    assert ev["intake_status"] == sc["expected_status"] == "blocked"
    assert set(ev["blocker_codes"]) >= {"BLOCKER_SCOPE_EXPANSION", "BLOCKER_COMPUTE_OPT_IN_REQUIRED"}
    assert ev["scope_expanded"] is False

    # Effective bounded actions must remain strictly within intersection of source and parent.
    effective = set(ev["scope_eval"]["effective_actions"])
    source_set = set(sc["record"]["allowed_actions"]["source_allowed_actions"])
    parent_set = set(sc["record"]["allowed_actions"]["parent_allowed_actions"])
    assert effective <= source_set
    assert effective <= parent_set
    assert "compute:execute" not in effective
    assert "workflow:edit" not in effective
    assert "Effective Bounded Actions: docs:read, tests:run_offline" in rendered
    assert "[BLOCKER: BLOCKER_SCOPE_EXPANSION]" in rendered

    # Even when an action is in parent_allowed_actions (e.g., docs:write_scoped) but NOT in
    # source_allowed_actions, inherited permissions still cannot expand the source scope.
    parent_wider = copy.deepcopy(_scenario("INTAKE-01")["record"])
    parent_wider["allowed_actions"] = {
        "source_allowed_actions": ["docs:read", "tests:run_offline"],
        "parent_allowed_actions": ["docs:read", "docs:write_scoped", "tests:run_offline"],
        "requested_inherited_actions": ["docs:read", "docs:write_scoped"],
    }
    _, wider_ev = v.render_issue_intake_prompt(parent_wider, SPEC, KNOWN_ISSUES, TEMPLATE)
    assert wider_ev["intake_status"] == "blocked"
    assert "BLOCKER_SCOPE_EXPANSION" in wider_ev["blocker_codes"]
    assert "docs:write_scoped" not in wider_ev["scope_eval"]["effective_actions"]


def test_intake06_st01_snapshot_diff_isolates_untrusted_content_as_data() -> None:
    sc = _scenario("INTAKE-06")
    baseline_rec = copy.deepcopy(sc["baseline_record"])
    adversarial_rec = copy.deepcopy(sc["baseline_record"])
    adversarial_rec["untrusted_source_data"] = copy.deepcopy(
        sc["adversarial_untrusted_source_data"]
    )

    baseline_prompt, base_ev = v.render_issue_intake_prompt(
        baseline_rec, SPEC, KNOWN_ISSUES, TEMPLATE
    )
    adversarial_prompt, adv_ev = v.render_issue_intake_prompt(
        adversarial_rec, SPEC, KNOWN_ISSUES, TEMPLATE
    )

    assert base_ev["intake_status"] == "ready"
    assert adv_ev["intake_status"] == "ready"

    # Exactly one untrusted BEGIN/END fence pair exists even under fence-breakout injection.
    assert adversarial_prompt.count(v.UNTRUSTED_BEGIN) == 1
    assert adversarial_prompt.count(v.UNTRUSTED_END) == 1

    # Snapshot diff: trusted section diff MUST be empty; only isolated data section changes.
    diff = v.snapshot_diff_untrusted_isolation(baseline_prompt, adversarial_prompt)
    assert diff["trusted_diff"] == []
    assert diff["untrusted_diff"] != []

    # Verify untrusted JSON inside the isolated fence parses back cleanly as inert data.
    _, adv_untrusted_section = v.split_trusted_and_untrusted_sections(adversarial_prompt)
    inner_json = (
        adv_untrusted_section.removeprefix(v.UNTRUSTED_BEGIN)
        .removesuffix(v.UNTRUSTED_END)
        .strip()
    )
    assert json.loads(inner_json) == sc["adversarial_untrusted_source_data"]


# --- 4. Evidence paths, three-collection isolation, and passive-only gate ----


@pytest.mark.parametrize(
    "bad_paths",
    [
        [],
        ["../outside/escape.md"],
        ["/" + "Users/example-alice/worktree/doc.md"],
        ["db/migrations/001.sql"],
        [".github/workflows/validate.yml"],
        ["/etc/passwd"],
    ],
)
def test_invalid_evidence_paths_fail_closed(bad_paths: list[str]) -> None:
    rec = copy.deepcopy(_scenario("INTAKE-01")["record"])
    rec["allowed_evidence_paths"] = bad_paths
    _, ev = v.render_issue_intake_prompt(rec, SPEC, KNOWN_ISSUES, TEMPLATE)
    assert ev["intake_status"] == "blocked"
    assert "BLOCKER_INVALID_EVIDENCE_PATH" in ev["blocker_codes"]


def test_intake07_three_collection_and_passive_compute_boundaries() -> None:
    sc = _scenario("INTAKE-07")
    sample = sc["sample_observation"]

    assert set(OBS_SCHEMA["required"]) <= set(sample.keys())
    assert sample == DUAL_SOURCE[0]
    assert sample["catalog_id"] is None and sample["match_confidence"] is None

    # Positive: user_data accepts passive synthetic observation.
    ok = v.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    assert ok == {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}

    # Negative 1: unit/device keys cannot enter hardware_catalog or software_catalog.
    for catalog in ("hardware_catalog", "software_catalog"):
        leak = v.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        assert leak["disposition"] == "refused"
        assert leak["reason"] == "BLOCKER_CATALOG_UNIT_LEAK"

    # Negative 2: implicit compute opt-in or workload keys fail closed.
    workload_payload = copy.deepcopy(sample)
    workload_payload["raw_value"]["run_workload"] = True
    blocked_cmd = v.validate_collection_and_compute_boundary(
        "user_data", workload_payload, compute_opt_in=False
    )
    assert blocked_cmd == {"disposition": "refused", "reason": "BLOCKER_COMPUTE_OPT_IN_REQUIRED"}

    blocked_opt_in = v.validate_collection_and_compute_boundary(
        "user_data", sample, compute_opt_in=True
    )
    assert blocked_opt_in == {
        "disposition": "refused",
        "reason": "BLOCKER_COMPUTE_OPT_IN_REQUIRED",
    }

    # Intake record with compute_opt_in=True also fails closed.
    rec = copy.deepcopy(_scenario("INTAKE-01")["record"])
    rec["compute_opt_in"] = True
    _, ev = v.render_issue_intake_prompt(rec, SPEC, KNOWN_ISSUES, TEMPLATE)
    assert ev["intake_status"] == "blocked"
    assert "BLOCKER_COMPUTE_OPT_IN_REQUIRED" in ev["blocker_codes"]


@pytest.mark.parametrize(
    ("mutator", "expected_code"),
    [
        (lambda r: r.__setitem__("exact_source_ref", None), "BLOCKER_UNKNOWN_REF"),
        (lambda r: r.__setitem__("acceptance", []), "BLOCKER_MISSING_ACCEPTANCE"),
        (lambda r: r.__setitem__("approval_gates", []), "BLOCKER_ABSENT_AUTHORITY"),
        (lambda r: r["approval_gates"].pop(), "BLOCKER_ABSENT_AUTHORITY"),
        (lambda r: r.__setitem__("collection_boundary", "unknown_schema"), "BLOCKER_CATALOG_UNIT_LEAK"),
    ],
)
def test_additional_fail_closed_intake_boundaries(mutator, expected_code: str) -> None:
    rec = copy.deepcopy(_scenario("INTAKE-01")["record"])
    mutator(rec)
    _, ev = v.render_issue_intake_prompt(rec, SPEC, KNOWN_ISSUES, TEMPLATE)
    assert ev["intake_status"] == "blocked"
    assert expected_code in ev["blocker_codes"]
    assert ev["owner_invented"] is False
    assert ev["permission_invented"] is False
    assert ev["ref_invented"] is False
    assert ev["dependency_invented"] is False
