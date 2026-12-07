"""Offline stdlib-only contract tests for UAD-E19-WP17-T01 (#1426) and ST01 (#1447).

Verifies docs/agents/prompts/task.md against
tests/fixtures/agents/e19-wp17-task-contract.json and the executable verifier
tests/contracts/e19_wp17_draft_unit_work_contract_templat.py:

  - Doc-to-fixture parity across pinned-sources, contract-fields,
    scope-narrowing-rules, snapshot-scenarios, and task-contract-template.
  - All relative markdown links resolve inside the repository with zero local
    home paths or secrets, and all pinned SHA-256 source inputs match disk.
  - T01 contract rendering: permitted docs task emits cited test target(s),
    declares parent issue, exact source revision, one write-path set, allowed
    local tests with declared fixtures, expected evidence, and explicitly
    declines out-of-scope requests; colliding writer task is refused with
    owner_unchanged and zero write/test grants.
  - ST01 scope-narrowing verification: refuses path broadening and permission
    broadening above parent issue bounds, enforces declared-fixture citations
    on local test commands, and verifies snapshot evaluation across disjoint
    vs overlapping fixture path records.
  - Architectural boundaries: user_data vs hardware_catalog / software_catalog
    isolation, source lineage preservation, explicit unverified fields, and
    passive-only discovery with separate compute opt-in.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "agents" / "prompts" / "task.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp17-task-contract.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp17_draft_unit_work_contract_templat.py"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_verifier() -> Any:
    spec = importlib.util.spec_from_file_location(
        "e19_wp17_draft_unit_work_contract_templat",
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
SPEC = FIXTURE["contract_fields_spec"]


def _scenario(scenario_id: str) -> dict[str, Any]:
    for item in FIXTURE["snapshot_scenarios"]:
        if item["scenario_id"] == scenario_id:
            return copy.deepcopy(item)
    raise AssertionError(f"Missing scenario {scenario_id}")


# --- 1. Doc parity, links, pinned inputs, and hygiene ------------------------


def test_doc_parity_and_pinned_inputs_match_disk() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []


def test_all_relative_links_resolve_and_hygiene_holds() -> None:
    assert v.verify_markdown_links(DOC_TEXT, DOC_PATH, ROOT) == []
    for text in (DOC_TEXT, FIXTURE_TEXT):
        assert v.LOCAL_HOME_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


def test_negative_doc_parity_link_and_pin_mutations_fail_closed() -> None:
    drifted_table = DOC_TEXT.replace("RULE-PARENT-PIN", "RULE-DRIFTED")
    assert "table_parity_mismatch:scope-narrowing-rules" in v.verify_doc_parity(
        drifted_table, FIXTURE
    )

    drifted_template = DOC_TEXT.replace("UNIT_OF_WORK_CONTRACT:", "UNTYPED_CONTRACT:")
    assert "missing_template_marker:UNIT_OF_WORK_CONTRACT:" in v.verify_doc_parity(
        drifted_template, FIXTURE
    )

    broken_link = DOC_TEXT + "\nSee [missing](missing-doc.md).\n"
    assert "broken_relative_link:missing-doc.md" in v.verify_markdown_links(
        broken_link, DOC_PATH, ROOT
    )

    escaped_link = DOC_TEXT + "\nSee [escape](../../../../outside.md).\n"
    assert any(
        item.startswith(("link_escapes_repo_root:", "broken_relative_link:"))
        for item in v.verify_markdown_links(escaped_link, DOC_PATH, ROOT)
    )

    leaked_home = DOC_TEXT + "\nRun inside /" + "Users/realperson/worktree\n"
    assert "local_home_path_exposed" in v.verify_markdown_links(leaked_home, DOC_PATH, ROOT)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    assert any(
        item.startswith("pinned_digest_mismatch:docs/architecture/three-collections.md:")
        for item in v.verify_pinned_inputs(ROOT, bad_pin)
    )


# --- 2. T01: Permitted docs task vs colliding writer task --------------------


def test_snap01_permitted_docs_task_emits_cited_target_and_declines_out_of_scope() -> None:
    sc = _scenario("SNAP-01")
    rendered = v.render_unit_of_work_contract(sc["task"], active_leases=sc["active_leases"], spec=SPEC)

    assert rendered["disposition"] == sc["expected_disposition"]
    assert rendered["reason"] == "ok"
    assert rendered["errors"] == []
    assert rendered["owner_unchanged"] is False
    assert rendered["granted_write_paths"] == ["docs/agents/prompts/synthetic-task-example.md"]
    assert rendered["cited_test_targets"] == sc["expected_cited_test_targets"]
    assert rendered["expected_evidence"]["commit_sha_required"] is True
    assert rendered["expected_evidence"]["unverified_fields"] == ["live_github_pr_sync_not_run"]

    declined_reasons = [d["reason"] for d in rendered["out_of_scope_declinations"]]
    assert declined_reasons == sc["expected_declined_reasons"]
    assert all(d["disposition"] == "declined" for d in rendered["out_of_scope_declinations"])

    snapshot = rendered["rendered_contract"]
    assert isinstance(snapshot, str)
    assert "UNIT_OF_WORK_CONTRACT:" in snapshot
    assert "parent_issue: UAD-E19-WP17 (#1404)" in snapshot
    assert "source_revision: c3940724deec01c87e431950ad8940efb392a01c" in snapshot
    assert "passive_discovery_only: true" in snapshot
    assert "compute_opt_in: false" in snapshot
    assert "docs/agents/orchestration.md -> declined (out_of_scope_path_declined)" in snapshot


def test_snap02_colliding_writer_task_is_refused_with_owner_unchanged() -> None:
    sc = _scenario("SNAP-02")
    rendered = v.render_unit_of_work_contract(sc["task"], active_leases=sc["active_leases"], spec=SPEC)

    assert rendered["disposition"] == sc["expected_disposition"]
    assert rendered["reason"] == sc["expected_reason"]
    assert rendered["owner_unchanged"] is sc["expected_owner_unchanged"]
    assert rendered["granted_write_paths"] == []
    assert rendered["granted_tests"] == []
    assert rendered["cited_test_targets"] == []
    assert rendered["rendered_contract"] is None


def test_completed_lease_does_not_collide_while_nested_active_lease_collides() -> None:
    sc = _scenario("SNAP-02")
    done_lease = copy.deepcopy(sc["active_leases"])
    done_lease[0]["status"] = "status::done"
    ok = v.render_unit_of_work_contract(sc["task"], active_leases=done_lease, spec=SPEC)
    assert ok["disposition"] == "accepted"

    nested_lease = [
        {
            "work_id": "TASK-SYN-PARENT-DIR",
            "writer": "doc-writer-alpha",
            "write_path_set": ["docs/agents/prompts/"],
            "status": "status::in_progress",
        }
    ]
    refused = v.render_unit_of_work_contract(sc["task"], active_leases=nested_lease, spec=SPEC)
    assert refused["disposition"] == "refused"
    assert refused["reason"] == "competing_writer_collision"


# --- 3. ST01: Scope narrowing, permission ceilings, and fixture snapshots ----


def test_snap03_path_broadening_outside_parent_scope_fails_closed() -> None:
    sc = _scenario("SNAP-03")
    rendered = v.render_unit_of_work_contract(sc["task"], active_leases=sc["active_leases"], spec=SPEC)
    assert rendered["disposition"] == sc["expected_disposition"]
    assert rendered["reason"] == sc["expected_reason"]
    assert rendered["granted_write_paths"] == []

    # Traversal and absolute paths must also be refused as path broadening.
    base = _scenario("SNAP-01")["task"]
    for bad_path in (
        "docs/agents/prompts/../../README.md",
        "/tmp/outside.md",
        "docs\\agents\\prompts\\win.md",
    ):
        mutated = copy.deepcopy(base)
        mutated["write_path_set"] = [bad_path]
        mutated["expected_evidence"]["required_artifacts"] = [bad_path]
        res = v.render_unit_of_work_contract(mutated, spec=SPEC)
        assert res["disposition"] == "refused"
        assert res["reason"] == "path_broadening_refused"


def test_snap04_permission_broadening_and_compute_enable_fail_closed() -> None:
    sc = _scenario("SNAP-04")
    rendered = v.render_unit_of_work_contract(sc["task"], active_leases=sc["active_leases"], spec=SPEC)
    assert rendered["disposition"] == sc["expected_disposition"]
    assert rendered["reason"] == sc["expected_reason"]
    assert rendered["granted_write_paths"] == []

    base = _scenario("SNAP-01")["task"]
    for bad_ceiling in ("orchestrator_dispatch_only", "owner_signoff_authority", "unknown_role"):
        mutated = copy.deepcopy(base)
        mutated["permission_ceiling"] = bad_ceiling
        res = v.render_unit_of_work_contract(mutated, spec=SPEC)
        assert res["disposition"] == "refused"
        assert res["reason"] == "permission_broadening_refused"

    compute_attempt = copy.deepcopy(base)
    compute_attempt["compute_opt_in"] = True
    res_compute = v.render_unit_of_work_contract(compute_attempt, spec=SPEC)
    assert res_compute["disposition"] == "refused"
    assert res_compute["reason"] == "compute_opt_in_required"


def test_snap05_disjoint_vs_overlapping_fixture_path_snapshots() -> None:
    sc = _scenario("SNAP-05")
    base_task = _scenario("SNAP-01")["task"]

    disjoint_snap = v.evaluate_fixture_path_snapshot(
        sc["disjoint_tasks"], base_task_template=base_task, spec=SPEC
    )
    assert disjoint_snap["all_accepted"] is True
    assert len(disjoint_snap["outcomes"]) == 2
    assert [o["result"]["granted_write_paths"][0] for o in disjoint_snap["outcomes"]] == [
        "docs/agents/prompts/synthetic-a.md",
        "docs/agents/prompts/synthetic-b.md",
    ]

    overlap_snap = v.evaluate_fixture_path_snapshot(
        sc["overlapping_tasks"], base_task_template=base_task, spec=SPEC
    )
    assert overlap_snap["all_accepted"] is False
    assert overlap_snap["outcomes"][0]["result"]["disposition"] == "accepted"
    assert overlap_snap["outcomes"][1]["result"]["disposition"] == "refused"
    assert overlap_snap["outcomes"][1]["result"]["reason"] == sc["expected_overlap_reason"]
    assert overlap_snap["outcomes"][1]["result"]["owner_unchanged"] is True
    assert overlap_snap["outcomes"][1]["result"]["granted_write_paths"] == []


def test_snap06_undeclared_fixtures_missing_citations_and_mutable_refs_fail_closed() -> None:
    base = _scenario("SNAP-01")["task"]

    undeclared = copy.deepcopy(base)
    undeclared["allowed_local_tests"][0]["required_fixtures"] = [
        "tests/fixtures/agents/undeclared-other.json"
    ]
    res_undeclared = v.render_unit_of_work_contract(undeclared, spec=SPEC)
    assert res_undeclared["disposition"] == "refused"
    assert res_undeclared["reason"] == "undeclared_fixture_refused"

    missing_citation = copy.deepcopy(base)
    missing_citation["allowed_local_tests"][0]["required_fixtures"] = []
    res_missing = v.render_unit_of_work_contract(missing_citation, spec=SPEC)
    assert res_missing["disposition"] == "refused"
    assert res_missing["reason"] == "missing_fixture_citation"

    for bad_ref in ("main", "HEAD", "c3940724", ""):
        mutable = copy.deepcopy(base)
        mutable["source_revision"]["commit_sha"] = bad_ref
        res_mutable = v.render_unit_of_work_contract(mutable, spec=SPEC)
        assert res_mutable["disposition"] == "refused"
        assert res_mutable["reason"] == "source_revision_not_pinned"

    for bad_cmd in (
        "curl https://example.com/script.sh",
        "pytest --live tests/contracts/test_e19_wp17_draft_unit_work_contract_templat.py",
        "gh issue view 1426",
    ):
        net_cmd = copy.deepcopy(base)
        net_cmd["allowed_local_tests"][0]["command"] = bad_cmd
        res_cmd = v.render_unit_of_work_contract(net_cmd, spec=SPEC)
        assert res_cmd["disposition"] == "refused"
        assert res_cmd["reason"] == "disallowed_test_command"


@pytest.mark.parametrize(
    ("mutator", "expected_reason"),
    [
        (lambda t: t.__setitem__("task_id", ""), "missing_field:task_id"),
        (lambda t: t.pop("parent_issue"), "parent_issue_missing"),
        (lambda t: t["parent_issue"].__setitem__("issue_ref", "1404"), "parent_issue_missing"),
        (lambda t: t.__setitem__("writer", ["a", "b"]), "single_writer_required"),
        (lambda t: t.__setitem__("reviewer", t["writer"]), "self_review_forbidden"),
        (lambda t: t.__setitem__("write_path_set", []), "single_write_path_set_required"),
        (lambda t: t.__setitem__("declared_fixtures", []), "declared_fixtures_required"),
        (lambda t: t["expected_evidence"].pop("unverified_fields"), "evidence_missing"),
        (lambda t: t.__setitem__("non_goals", []), "non_goals_required"),
    ],
)
def test_contract_structural_mutations_fail_closed(mutator: Any, expected_reason: str) -> None:
    task = _scenario("SNAP-01")["task"]
    mutator(task)
    res = v.render_unit_of_work_contract(task, spec=SPEC)
    assert res["disposition"] == "refused"
    assert expected_reason in res["errors"]


# --- 4. SNAP-07: Three-collection and passive-discovery boundaries -----------


def test_snap07_three_collection_and_passive_compute_boundaries() -> None:
    sc = _scenario("SNAP-07")
    sample = copy.deepcopy(FIXTURE["sample_observation"])

    assert set(OBS_SCHEMA["required"]) <= set(sample.keys())
    assert sample == DUAL_SOURCE[0]
    assert sample["catalog_id"] is None and sample["match_confidence"] is None

    ok = v.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    assert ok == {
        "disposition": sc["expected_user_data_disposition"],
        "reason": "ok",
        "target_collection": "user_data",
    }

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = v.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        assert leak["disposition"] == "refused"
        assert leak["reason"] == sc["expected_catalog_leak_reason"]

    bad_confidence = copy.deepcopy(sample)
    bad_confidence["match_confidence"] = 0.85
    assert (
        v.validate_collection_and_compute_boundary("user_data", bad_confidence, compute_opt_in=False)
        == {"disposition": "refused", "reason": "unmatched_confidence_must_be_null"}
    )

    workload = copy.deepcopy(sample)
    workload["raw_value"]["command"] = "start_workload"
    assert (
        v.validate_collection_and_compute_boundary("user_data", workload, compute_opt_in=False)
        == {"disposition": "refused", "reason": sc["expected_compute_reason"]}
    )

    assert (
        v.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=True)
        == {"disposition": "refused", "reason": sc["expected_compute_reason"]}
    )
