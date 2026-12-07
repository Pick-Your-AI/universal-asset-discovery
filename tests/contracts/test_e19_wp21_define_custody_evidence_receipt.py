"""Offline stdlib-only contract tests for UAD-E19-WP21-T01 (#1467).

Verifies docs/agents/handoff.md against
tests/fixtures/agents/e19-wp21-handoff.json and the executable verifier
tests/contracts/e19_wp21_define_custody_evidence_receipt.py:

  - Doc-to-fixture parity across all five normative markdown tables and the
    Mermaid custody receipt lifecycle diagram.
  - All relative markdown links resolve inside the repository with zero local
    home paths or secrets, and all pinned SHA-256 source inputs match disk.
  - Positive and negative receipt manifest parser/validator cases covering
    item, writer, branch/ref/tree_sha/commit_sha, paths, artifact_digests,
    exact_tests (native vs synthetic result_origin), skips, unresolved_gates,
    unverified_fields, and next_owner_acknowledgment.
  - Tabletop replay of TT-01..TT-06 covering completed, blocked, and mismatched
    digest handoffs, double-writer refusal, unsupported status promotion refusal,
    and three-collection / passive-only boundaries.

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

DOC_PATH = ROOT / "docs" / "agents" / "handoff.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp21-handoff.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp21_define_custody_evidence_receipt.py"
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


def _load_verifier() -> Any:
    spec = importlib.util.spec_from_file_location(
        "e19_wp21_define_custody_evidence_receipt",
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


def _scenario(scenario_id: str) -> dict[str, Any]:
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
    assert links, "expected relative links in docs/agents/handoff.md"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT.resolve())), f"link escapes repo root: {target}"

    for text in (DOC_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


def test_diagram_table_and_pinned_digest_mutations_fail_closed() -> None:
    stripped = DOC_TEXT.replace("Synthetic Sender", "Unknown Actor")
    violations = v.verify_diagram_labels(stripped, FIXTURE["diagram_required_labels"])
    assert any(item.startswith("missing_diagram_label:sender:") for item in violations)

    drifted_table = DOC_TEXT.replace("GATE-DIGEST-MISMATCH", "GATE-DRIFTED")
    assert "handoff_gates_table_mismatch" in v.verify_doc_parity(drifted_table, FIXTURE)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    pin_errors = v.verify_pinned_inputs(ROOT, bad_pin)
    assert any(item.startswith("pinned_digest_mismatch:") for item in pin_errors)


# --- 2. Receipt manifest parser & validator (positive + negative) ------------


def test_canonical_receipt_manifest_validates_and_matches_sealed_sha256() -> None:
    receipt = copy.deepcopy(_scenario("TT-01")["sender_receipt"])
    assert v.validate_receipt_manifest(receipt, FIXTURE["receipt_spec"]) == []
    assert v.canonical_manifest_sha256(receipt) == receipt["manifest_sha256"]


@pytest.mark.parametrize(
    ("mutator", "expected_error"),
    [
        (lambda r: r.pop("writer"), "missing_field:writer"),
        (lambda r: r.pop("next_owner_acknowledgment"), "missing_field:next_owner_acknowledgment"),
        (lambda r: r.__setitem__("issue_ref", "1467"), "invalid_field_type:issue_ref"),
        (lambda r: r.__setitem__("ref", "refs/heads/wrong-branch"), "branch_ref_mismatch"),
        (lambda r: r.__setitem__("commit_sha", "not-a-sha"), "invalid_revision_sha:commit_sha"),
        (lambda r: r.__setitem__("tree_sha", "1234"), "invalid_revision_sha:tree_sha"),
        (lambda r: r.__setitem__("writer", ["writer-a", "writer-b"]), "double_writer_refused"),
        (lambda r: r.__setitem__("writer", "writer-a, writer-b"), "double_writer_refused"),
        (lambda r: r["paths"].__setitem__(0, "../escape.md"), "unsafe_artifact_path:../escape.md"),
        (lambda r: r["artifact_digests"].clear(), "artifact_digests_paths_mismatch"),
        (
            lambda r: r["exact_tests"][0].pop("result_origin"),
            "missing_or_unknown_result_origin:0",
        ),
        (lambda r: r["skips"].clear(), "unsupported_status_promotion:unrecorded_skips"),
        (
            lambda r: r["skips"][0].__setitem__("promoted_as_pass", True),
            "unsupported_status_promotion:skipped_check_promoted",
        ),
        (
            lambda r: r["exact_tests"][0].__setitem__("result_origin", "native"),
            "unsupported_status_promotion:synthetic_labeled_as_native",
        ),
        (lambda r: r.pop("unverified_fields"), "missing_field:unverified_fields"),
        (
            lambda r: r["paths"].append("/" + "Users/example-alice/worktree/leak.md"),
            "local_home_path_exposed",
        ),
        (
            lambda r: r["unverified_fields"].append("AKIAEXAMPLE000000001"),
            "secret_material_exposed",
        ),
    ],
)
def test_receipt_manifest_negative_mutations_fail_closed(mutator, expected_error: str) -> None:
    receipt = copy.deepcopy(_scenario("TT-01")["sender_receipt"])
    mutator(receipt)
    errors = v.validate_receipt_manifest(receipt, FIXTURE["receipt_spec"])
    assert expected_error in errors


# --- 3. Tabletop handoff reconciliation scenarios (TT-01 .. TT-06) -----------


def test_tt01_completed_handoff_reconciles_exact_revision_and_hash() -> None:
    scenario = _scenario("TT-01")
    result = v.replay_tabletop_scenario(FIXTURE, scenario)
    expected = scenario["expected_outcome"]

    assert result["manifest_validated_before_transfer"] is True
    assert result["disposition"] == expected["disposition"]
    assert result["reason"] == expected["reason"]
    assert result["writer_before"] == expected["writer_before"]
    assert result["writer_after"] == expected["writer_after"]
    assert result["writer_changed"] is True
    assert result["handoff_state"] == "completed"
    assert result["errors"] == []


def test_tt02_blocked_handoff_preserves_writer_and_blocks_promotion() -> None:
    scenario = _scenario("TT-02")
    result = v.replay_tabletop_scenario(FIXTURE, scenario)
    expected = scenario["expected_outcome"]

    assert result["manifest_validated_before_transfer"] is True
    assert result["disposition"] == expected["disposition"]
    assert result["reason"] == expected["reason"]
    assert result["writer_after"] == "writer-alpha-docs"
    assert result["writer_changed"] is False
    assert result["handoff_state"] == "blocked"
    assert result["status_after"] == "status::blocked"


@pytest.mark.parametrize(
    "ack_mutation",
    [
        lambda a: a.__setitem__("acknowledged", False),
        lambda a: a.__setitem__("acknowledged_by", "wrong-owner"),
        lambda a: a.__setitem__("acknowledged_revision", "0" * 40),
        lambda a: a.__setitem__("acknowledged_manifest_sha256", "sha256:" + "0" * 64),
    ],
)
def test_missing_or_stale_next_owner_acknowledgment_preserves_writer(ack_mutation) -> None:
    scenario = _scenario("TT-01")
    receipt = scenario["sender_receipt"]
    receipt["status"] = "status::in_progress"
    receipt["handoff_disposition"] = "blocked"
    receipt["manifest_sha256"] = v.canonical_manifest_sha256(receipt)
    receipt["next_owner_acknowledgment"]["acknowledged_manifest_sha256"] = receipt["manifest_sha256"]
    scenario["receiver_expectation"]["expected_manifest_sha256"] = receipt["manifest_sha256"]

    ack_mutation(receipt["next_owner_acknowledgment"])
    result = v.reconcile_handoff(
        receipt,
        scenario["receiver_expectation"],
        active_leases=scenario["active_leases"],
        spec=FIXTURE["receipt_spec"],
    )
    assert result["disposition"] == "blocked"
    assert result["reason"] == "acknowledgment_missing_or_mismatch"
    assert result["writer_after"] == "writer-alpha-docs"
    assert result["writer_changed"] is False


def test_tt03_mismatched_digest_and_revision_preserve_writer_and_mark_unresolved() -> None:
    scenario = _scenario("TT-03")
    result = v.replay_tabletop_scenario(FIXTURE, scenario)
    expected = scenario["expected_outcome"]

    assert result["manifest_validated_before_transfer"] is True
    assert result["disposition"] == expected["disposition"]
    assert result["reason"] == expected["reason"]
    assert result["writer_after"] == "writer-alpha-docs"
    assert result["writer_changed"] is False
    assert result["handoff_state"] == "unresolved"
    assert result["status_after"] == "status::blocked"

    # Also test manifest_sha256 tamper & commit/tree/branch revision mismatch
    completed_sc = _scenario("TT-01")
    tampered_manifest = copy.deepcopy(completed_sc["sender_receipt"])
    tampered_manifest["manifest_sha256"] = "sha256:" + "f" * 64
    res_manifest = v.reconcile_handoff(
        tampered_manifest,
        completed_sc["receiver_expectation"],
        spec=FIXTURE["receipt_spec"],
    )
    assert res_manifest["disposition"] == "unresolved"
    assert res_manifest["reason"] == "digest_mismatch"
    assert res_manifest["writer_after"] == "writer-alpha-docs"
    assert res_manifest["writer_changed"] is False

    for rev_field, bad_val in (
        ("commit_sha", "c" * 40),
        ("tree_sha", "d" * 40),
        ("branch", "synthetic/wrong-branch"),
    ):
        rev_sc = _scenario("TT-01")
        rev_sc["sender_receipt"][rev_field] = bad_val
        if rev_field == "branch":
            rev_sc["sender_receipt"]["ref"] = f"refs/heads/{bad_val}"
        rev_sc["sender_receipt"]["manifest_sha256"] = v.canonical_manifest_sha256(
            rev_sc["sender_receipt"]
        )
        rev_sc["sender_receipt"]["next_owner_acknowledgment"]["acknowledged_manifest_sha256"] = (
            rev_sc["sender_receipt"]["manifest_sha256"]
        )
        rev_sc["receiver_expectation"]["expected_manifest_sha256"] = rev_sc["sender_receipt"][
            "manifest_sha256"
        ]
        res_rev = v.reconcile_handoff(
            rev_sc["sender_receipt"],
            rev_sc["receiver_expectation"],
            spec=FIXTURE["receipt_spec"],
        )
        assert res_rev["disposition"] == "unresolved"
        assert res_rev["reason"] == "revision_mismatch"
        assert res_rev["writer_after"] == "writer-alpha-docs"
        assert res_rev["writer_changed"] is False


def test_tt04_double_writer_and_competing_path_lease_are_refused() -> None:
    scenario = _scenario("TT-04")
    result = v.replay_tabletop_scenario(FIXTURE, scenario)
    expected = scenario["expected_outcome"]

    assert result["disposition"] == expected["disposition"]
    assert result["reason"] == expected["reason"]
    assert result["writer_after"] == "writer-alpha-docs"
    assert result["writer_changed"] is False
    assert result["handoff_state"] == "refused"

    # Competing path lease with a different item ID must also be refused
    path_conflict_sc = _scenario("TT-01")
    path_conflict_sc["sender_receipt"]["writer"] = "writer-competing-beta"
    path_conflict_sc["sender_receipt"]["manifest_sha256"] = v.canonical_manifest_sha256(
        path_conflict_sc["sender_receipt"]
    )
    path_conflict_sc["receiver_expectation"]["expected_manifest_sha256"] = path_conflict_sc[
        "sender_receipt"
    ]["manifest_sha256"]
    res_path = v.reconcile_handoff(
        path_conflict_sc["sender_receipt"],
        path_conflict_sc["receiver_expectation"],
        active_leases={
            "items": {},
            "paths": {"docs/agents/synthetic-handoff-sample.md": "writer-alpha-docs"},
        },
        spec=FIXTURE["receipt_spec"],
    )
    assert res_path["disposition"] == "refused"
    assert res_path["reason"] == "double_writer_refused"
    assert res_path["writer_after"] == "writer-alpha-docs"
    assert res_path["writer_changed"] is False


def test_tt05_unsupported_status_promotion_is_refused_without_changing_writer() -> None:
    scenario = _scenario("TT-05")
    result = v.replay_tabletop_scenario(FIXTURE, scenario)
    expected = scenario["expected_outcome"]

    assert result["disposition"] == expected["disposition"]
    assert result["reason"] == expected["reason"]
    assert result["writer_after"] == "writer-alpha-docs"
    assert result["writer_changed"] is False
    assert result["handoff_state"] == "refused"
    assert result["status_after"] == "status::blocked"

    # Also verify failing tests cannot promote to status::done
    fail_sc = _scenario("TT-01")
    fail_sc["sender_receipt"]["exact_tests"][0]["failed"] = 1
    fail_sc["sender_receipt"]["manifest_sha256"] = v.canonical_manifest_sha256(
        fail_sc["sender_receipt"]
    )
    fail_sc["sender_receipt"]["next_owner_acknowledgment"]["acknowledged_manifest_sha256"] = (
        fail_sc["sender_receipt"]["manifest_sha256"]
    )
    fail_sc["receiver_expectation"]["expected_manifest_sha256"] = fail_sc["sender_receipt"][
        "manifest_sha256"
    ]
    res_fail = v.reconcile_handoff(
        fail_sc["sender_receipt"],
        fail_sc["receiver_expectation"],
        spec=FIXTURE["receipt_spec"],
    )
    assert res_fail["disposition"] == "refused"
    assert res_fail["reason"] == "unsupported_status_promotion"
    assert res_fail["writer_after"] == "writer-alpha-docs"
    assert res_fail["writer_changed"] is False


def test_tt06_three_collection_and_passive_only_boundaries() -> None:
    scenario = _scenario("TT-06")
    sample = scenario["sample_observation"]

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
    blocked_cmd = v.validate_collection_and_compute_boundary(
        "user_data", workload_payload, compute_opt_in=False
    )
    assert blocked_cmd == {"disposition": "refused", "reason": "compute_opt_in_required"}

    blocked_opt_in = v.validate_collection_and_compute_boundary(
        "user_data", sample, compute_opt_in=True
    )
    assert blocked_opt_in == {"disposition": "refused", "reason": "compute_opt_in_required"}

    # Receipt-level architectural boundary enforcement
    bad_receipt = copy.deepcopy(_scenario("TT-01")["sender_receipt"])
    bad_receipt["architecture_boundary"]["target_collection"] = "hardware_catalog"
    res_cat = v.reconcile_handoff(
        bad_receipt,
        _scenario("TT-01")["receiver_expectation"],
        spec=FIXTURE["receipt_spec"],
    )
    assert res_cat["disposition"] == "refused"
    assert res_cat["reason"] == "catalog_unit_leak_refused"
    assert res_cat["writer_changed"] is False

    bad_compute = copy.deepcopy(_scenario("TT-01")["sender_receipt"])
    bad_compute["architecture_boundary"]["compute_opt_in"] = True
    res_compute = v.reconcile_handoff(
        bad_compute,
        _scenario("TT-01")["receiver_expectation"],
        spec=FIXTURE["receipt_spec"],
    )
    assert res_compute["disposition"] == "refused"
    assert res_compute["reason"] == "compute_opt_in_required"
    assert res_compute["writer_changed"] is False
