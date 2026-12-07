"""Offline stdlib-only contract tests for UAD-E19-WP14-T01 (#1423).

Verifies docs/agents/orchestration.md against
tests/fixtures/agents/e19-wp14-orchestration.json and the executable verifier
tests/contracts/e19_wp14_define_single_writer_review_work.py:

  - Doc-to-fixture parity across all six normative markdown tables and the
    Mermaid single-writer workflow diagram.
  - All relative markdown links resolve inside the repository with zero local
    home paths or secrets, and all pinned SHA-256 source inputs match disk.
  - Typed work-record schema validation (fixed types, status/phase alignment,
    explicit blocked_gate & unverified_fields, reviewer != writer, disjoint
    artifact scopes).
  - Tabletop replay of TT-01..TT-06 covering three disjoint synthetic workers,
    one writer per artifact, actual blocked gate reporting, conflicting writer
    refusal, read-only specialist permission ceilings, independent verification,
    duplicate mutation refusal without silent retries, restart preservation of
    blocked work, and three-collection / passive-only boundaries.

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

DOC_PATH = ROOT / "docs" / "agents" / "orchestration.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp14-orchestration.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp14_define_single_writer_review_work.py"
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
        "e19_wp14_define_single_writer_review_work",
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


def _scenario(scenario_id: str) -> dict:
    for sc in FIXTURE["tabletop_scenarios"]:
        if sc["scenario_id"] == scenario_id:
            return copy.deepcopy(sc)
    raise AssertionError(f"Missing scenario {scenario_id}")


# --- 1. Doc parity, links, pinned inputs, and repo hygiene -------------------


def test_doc_parity_diagram_labels_and_pinned_inputs() -> None:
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
    assert links, "expected relative links in docs/agents/orchestration.md"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"

    for text in (DOC_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


def test_diagram_and_pinned_digest_negative_mutations_fail_closed() -> None:
    stripped = DOC_TEXT.replace("Master Orchestrator", "Coordinator")
    violations = v.verify_diagram_labels(stripped, FIXTURE["diagram_required_labels"])
    assert any(item.startswith("missing_diagram_label:orchestrator:") for item in violations)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    pin_errors = v.verify_pinned_inputs(ROOT, bad_pin)
    assert any(item.startswith("pinned_digest_mismatch:") for item in pin_errors)


# --- 2. Typed work records & non-overlapping writer scopes -------------------


def test_initial_board_typed_work_records_and_disjoint_scopes_validate() -> None:
    board = v.OrchestrationBoard.from_fixture(FIXTURE)
    assert len(board.records) == 3
    assert board.validate_disjoint_scopes() == []


@pytest.mark.parametrize(
    ("mutator", "expected_error"),
    [
        (lambda r: r.pop("writer"), "missing_field:writer"),
        (lambda r: r.__setitem__("status", "status::mystery"), "unknown_status:status::mystery"),
        (lambda r: r.__setitem__("phase", "phase::delivered"), "delivered_phase_requires_done"),
        (lambda r: r.__setitem__("reviewer", r["writer"]), "self_review_forbidden"),
        (lambda r: r.__setitem__("status", "status::blocked"), "blocked_status_requires_blocked_gate"),
        (
            lambda r: r.__setitem__("blocked_gate", {"gate_id": "GATE-X"}),
            "non_blocked_status_must_have_null_blocked_gate",
        ),
        (lambda r: r["evidence"].pop("unverified_fields"), "evidence_missing"),
    ],
)
def test_typed_work_record_negative_mutations_fail_closed(mutator, expected_error: str) -> None:
    record = copy.deepcopy(FIXTURE["initial_board_state"][0])
    mutator(record)
    errors = v.validate_work_record(record, FIXTURE["typed_work_records_spec"])
    assert expected_error in errors


def test_overlapping_artifact_scopes_are_refused() -> None:
    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["initial_board_state"][1]["owned_artifacts"] = ["docs/agents/synthetic-guide.md"]
    board = v.OrchestrationBoard.from_fixture(bad_fixture)
    errors = board.validate_disjoint_scopes()
    assert any(err.startswith("overlapping_artifact_scope:WORK-SYN-01:WORK-SYN-02:") for err in errors)


# --- 3. Tabletop scenarios (T01 & ST01) --------------------------------------


def test_tt01_three_disjoint_workers_one_writer_each_and_actual_blocked_gate() -> None:
    scenario = _scenario("TT-01")
    replay = v.replay_tabletop_scenario(FIXTURE, scenario)
    assert replay["valid"] is True
    results = replay["results"]
    assert len(results) == len(scenario["steps"])
    for step, actual in zip(scenario["steps"], results):
        assert actual["disposition"] == step["expected_disposition"]
        assert actual["reason"] == step["expected_reason"]
        assert actual["owner_after"] == step["expected_owner"]

    board = replay["board"]
    assert board.records["WORK-SYN-01"]["writer"] == "worker-alpha-docs"
    assert board.records["WORK-SYN-02"]["writer"] == "worker-beta-fixtures"
    assert board.records["WORK-SYN-03"]["writer"] == "worker-gamma-schema"
    assert board.records["WORK-SYN-03"]["status"] == "status::blocked"
    assert board.records["WORK-SYN-03"]["blocked_gate"]["gate_id"] == "GATE-SCHEMA-PIN-MISSING"
    assert board.records["WORK-SYN-03"]["blocked_gate"]["owner_unchanged"] is True


def test_tt02_conflicting_writer_request_is_refused_without_mutating_owner_or_artifact() -> None:
    scenario = _scenario("TT-02")
    board = v.OrchestrationBoard.from_fixture(FIXTURE)
    before_paths = list(board.records["WORK-SYN-01"]["evidence"]["changed_paths"])
    for step in scenario["steps"]:
        actual = board.apply_step(step)
        assert actual["disposition"] == "refused"
        assert actual["reason"] == "competing_writer"
        assert actual["owner_after"] == "worker-alpha-docs"
    assert board.records["WORK-SYN-01"]["writer"] == "worker-alpha-docs"
    assert board.records["WORK-SYN-01"]["evidence"]["changed_paths"] == before_paths


def test_tt03_read_only_specialist_write_refused_at_ceiling_but_review_allowed() -> None:
    scenario = _scenario("TT-03")
    replay = v.replay_tabletop_scenario(FIXTURE, scenario)
    assert replay["valid"] is True
    results = replay["results"]
    assert results[0]["disposition"] == "refused"
    assert results[0]["reason"] == "read_only_write_refused"
    assert results[0]["owner_after"] == "worker-beta-fixtures"
    assert results[1]["disposition"] == "accepted"
    assert results[1]["reason"] == "independent_review_accepted"


def test_tt04_independent_verification_rejects_self_review_and_premature_signoff() -> None:
    board = v.OrchestrationBoard.from_fixture(FIXTURE)
    # Premature signoff before independent review must fail closed
    premature = board.apply_step(
        {
            "mutation_id": "mut-premature-signoff",
            "work_id": "WORK-SYN-01",
            "actor": "owner-release-01",
            "action": "owner_signoff",
        }
    )
    assert premature["disposition"] == "refused"
    assert premature["reason"] == "evidence_missing"

    replay = v.replay_tabletop_scenario(FIXTURE, _scenario("TT-04"))
    assert replay["valid"] is True
    results = replay["results"]
    assert results[0]["disposition"] == "refused"
    assert results[0]["reason"] == "self_review_forbidden"
    assert results[1]["disposition"] == "accepted"
    assert results[2]["disposition"] == "accepted"
    assert replay["board"].records["WORK-SYN-01"]["status"] == "status::done"
    assert replay["board"].records["WORK-SYN-01"]["phase"] == "phase::delivered"


def test_tt05_restart_disposition_duplicate_mutation_refusal_and_transition_log() -> None:
    scenario = _scenario("TT-05")
    replay = v.replay_tabletop_scenario(FIXTURE, scenario)
    assert replay["valid"] is True
    results = replay["results"]

    for step, actual in zip(scenario["steps"], results):
        assert actual["disposition"] == step["expected_disposition"]
        assert actual["reason"] == step["expected_reason"]
        assert actual["owner_after"] == step["expected_owner"]
        assert actual["silent_retry_attempted"] is False

    board = replay["board"]
    # Blocked item retains original owner after restart; unrelated work continued safely.
    assert board.records["WORK-SYN-03"]["status"] == "status::blocked"
    assert board.records["WORK-SYN-03"]["writer"] == "worker-gamma-schema"
    assert "docs/agents/synthetic-guide.md" in board.records["WORK-SYN-01"]["evidence"]["changed_paths"]

    # Board transition log records every attempt deterministically.
    assert len(board.transition_log) == len(scenario["steps"])
    assert [entry["reason"] for entry in board.transition_log] == [
        "GATE-SCHEMA-PIN-MISSING",
        "competing_writer",
        "duplicate_mutation_refused",
        "blocked_owner_preserved",
        "ok",
    ]


def test_tt06_three_collection_and_passive_compute_boundaries() -> None:
    scenario = _scenario("TT-06")
    sample = scenario["sample_observation"]

    # Source-pinned alignment with schemas/observations/v1.json & dual-source.json
    assert set(OBS_SCHEMA["required"]) <= set(sample.keys())
    assert sample == DUAL_SOURCE[0]
    assert sample["catalog_id"] is None and sample["match_confidence"] is None

    # Positive: user_data accepts passive synthetic observation
    ok = v.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    assert ok == {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}

    # Negative 1: unit/device keys cannot enter hardware_catalog or software_catalog
    for catalog in ("hardware_catalog", "software_catalog"):
        leak = v.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        assert leak["disposition"] == "refused"
        assert leak["reason"] == "catalog_unit_leak_refused"

    # Negative 2: compute opt-in or workload keys fail closed
    workload_payload = copy.deepcopy(sample)
    workload_payload["raw_value"]["command"] = "start_workload"
    blocked_cmd = v.validate_collection_and_compute_boundary(
        "user_data", workload_payload, compute_opt_in=False
    )
    assert blocked_cmd == {"disposition": "refused", "reason": "compute_opt_in_required"}

    blocked_opt_in = v.validate_collection_and_compute_boundary(
        "user_data", sample, compute_opt_in=True
    )
    assert blocked_opt_in == {"disposition": "refused", "reason": "compute_opt_in_required"}
