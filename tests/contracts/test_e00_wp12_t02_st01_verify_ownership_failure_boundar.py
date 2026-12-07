"""Failure and boundary contract replay tests for UAD-E00-WP12-T02-ST01 (#204).

Replays every negative and boundary ownership case in
`tests/fixtures/planning/e00/ownership.json` against the real parent T01
contract module (`docs/planning/e00/test_e00_ownership.py`), parent contract doc
(`docs/planning/e00/ownership.md`), and parent T02 contract suite
(`tests/contracts/test_e00_wp12_t02_ownership.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes.
- Explicit offline/synthetic posture (`synthetic_only=True`, `live_pass=False`,
  `live_pass_claimed=False`) with unsupported platforms and missing permissions
  identified explicitly rather than misrepresented as a live pass.
- Tabletop competing-writer refusals (`competing_writer`) across scopes and
  unmapped contributors without silent ownership takeover.
- Tabletop failed-review and unauthorized-reviewer refusals (`failed_review`,
  `unauthorized_reviewer`, `unauthorized_signoff`) without silent ownership
  clearing or release signoff.
- Scratch-only path boundaries (`scratch_only_violation`), incomplete/post-
  handoff boundaries (`handoff_incomplete`, post-handoff `competing_writer`),
  fallback authority resolution, and fail-closed `unknown_scope` refusals.

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "ownership.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "ownership.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_ownership.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e00_wp12_t02_ownership.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e00_wp12_t02_st01_parent_t01_ownership"
T02_SYS_MODULE_KEY = "uad_e00_wp12_t02_st01_parent_t02_ownership"

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "OWN-02-NEG-COMPETING-WRITER-REFUSED-SILENT-TAKEOVER-BLOCKED",
    "OWN-03-NEG-CONTRIBUTOR-COMPETING-WRITER-REFUSED",
    "OWN-04-NEG-FAILED-REVIEW-REJECTED-NEVER-CLEARS-OWNERSHIP",
    "OWN-05-BND-NON-ACCEPTED-REVIEW-VERDICT-REFUSED",
    "OWN-06-NEG-UNAUTHORIZED-REVIEWER-REFUSED",
    "OWN-07-NEG-FAILED-REVIEW-BLOCKS-RELEASE-SIGNOFF",
    "OWN-08-NEG-UNAUTHORIZED-SIGNOFF-AFTER-ACCEPTED-REVIEW-REFUSED",
    "OWN-11-NEG-DIRECT-WRITE-TO-OWNED-PATH-REFUSED",
    "OWN-12-BND-NON-ROOT-SCRATCH-PATH-REFUSED",
    "OWN-13-NEG-HANDOFF-MISSING-INCOMING-SIGNATURE-REFUSED",
    "OWN-14-NEG-HANDOFF-MISSING-OUTGOING-SIGNATURE-OR-INCOMING-REFUSED",
    "OWN-16-BND-POST-HANDOFF-FORMER-WRITER-REFUSED-AS-COMPETING",
    "OWN-17-BND-FALLBACK-WHEN-OWNER-UNAVAILABLE",
    "OWN-18-NEG-UNKNOWN-SCOPE-REFUSED-ACROSS-OPERATIONS",
    "OWN-19-BND-UNSUPPORTED-PLATFORMS-AND-PERMISSIONS-NOT-LIVE-PASS",
)

POSITIVE_CASE_IDS = (
    "OWN-01-POS-AUTHORIZED-WRITER-ACCEPTED",
    "OWN-09-POS-ACCEPTED-REVIEW-AND-RELEASE-SIGNOFF-CLEARS-OWNERSHIP",
    "OWN-10-POS-SCRATCH-ONLY-WORKFLOW-ACCEPTED",
    "OWN-15-POS-CROSS-EPIC-HANDOFF-BOTH-SIDES-ACCEPTED",
)

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
        "device_id",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e00_wp12_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _build_replay_record(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one case and separate input, expected, failure_state, and observed."""
    case_copy = copy.deepcopy(case)
    registry, step_results = PARENT_T02._replay_case(fixture, case_copy)
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed"]["live_pass"]),
        "input": copy.deepcopy(case["input"]),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case.get("failure_state")),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed_step_results": step_results,
            "replayed_writers_by_scope": {
                row.scope: row.writer for row in registry.rows
            },
            "replayed_cleared_scopes": sorted(registry.cleared),
            "replayed_signoffs": sorted(registry.signoffs),
            "replayed_accepted_reviews": sorted(registry.accepted_reviews),
            "replayed_scratch_writes": list(registry.scratch_writes),
        },
        "registry": registry,
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e00_wp12_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e00_wp12_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("OwnershipRow", "OwnershipRegistry", "parse_manifest", "load_registry"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("_build_registry", "_execute_step", "_replay_case"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs" / "planning" / "e00",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_unsupported_boundaries_and_collection_isolation() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "ownership.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E00-WP12-T02"
    assert fixture["issue"] == 173
    assert fixture["subtask"] == {"id": "UAD-E00-WP12-T02-ST01", "issue": 204}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["passive_discovery_only"] is True
    assert fixture["compute_opt_in_default"] is False
    assert fixture["collection_isolation"] == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
    }

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["validator_mode"] == "tabletop_synthetic_only"
    assert pre["unsupported_platforms_or_permissions"] == {
        "live_github_branch_protection": "unsupported_offline_only",
        "live_postgres_role_grant": "unsupported_offline_only",
        "admin_org_bypass": "refused_missing_permission",
        "unprivileged_ci_runner": "blocked_without_owner_signoff",
    }

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), found_keys & _FORBIDDEN_TELEMETRY_KEYS

    doc_registry = PARENT_T01.load_registry()
    assert [r["scope"] for r in fixture["responsibility_map"]] == [r.scope for r in doc_registry.rows]
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    own_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
        assert schema_name in own_doc


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(NEGATIVE_AND_BOUNDARY_CASE_IDS) | set(POSITIVE_CASE_IDS) == set(cases)

    neg_or_boundary_ids = tuple(
        case["case_id"]
        for case in fixture["cases"]
        if case["kind"] in {"negative", "boundary"}
    )
    assert neg_or_boundary_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["input"]["live_operations"] is False, case_id
        assert case["input"]["preconditions"]["network_access"] == "disabled", case_id
        assert isinstance(case["input"]["steps"], list) and case["input"]["steps"], case_id
        assert isinstance(case["expected"], dict) and case["expected"], case_id
        assert isinstance(case["observed"], dict) and case["observed"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert case["observed"]["telemetry_present"] is False, case_id
        assert case["observed"]["credentials_present"] is False, case_id
        if case["kind"] == "negative":
            assert case["observed"]["status"] == "expected_fail_refused", case_id
            assert case["failure_state"]["refused"] is True, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _build_replay_record(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    fixture_observed = observed["fixture_observed"]
    registry = record["registry"]

    assert observed["replayed_step_results"] == expected["step_results"] == fixture_observed["step_results"]

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(observed)
    observed_probe["fixture_observed"]["live_pass"] = True
    assert record["expected"] == case["expected"]

    first_scope = record["input"]["steps"][0]["payload"].get("scope")
    if "final_writer" in expected:
        assert observed["replayed_writers_by_scope"][first_scope] == expected["final_writer"] == fixture_observed["final_writer"]

    for key, obs_key in (
        ("cleared_scopes", "replayed_cleared_scopes"),
        ("signoffs", "replayed_signoffs"),
        ("accepted_reviews", "replayed_accepted_reviews"),
        ("scratch_writes", "replayed_scratch_writes"),
    ):
        if key in expected:
            assert observed[obs_key] == sorted(expected[key]) == sorted(fixture_observed[key])

    failure_state = record["failure_state"]
    if failure_state is not None:
        if "ownership_changed" in failure_state and not failure_state["ownership_changed"]:
            baseline = {r["scope"]: r["writer"] for r in fixture["responsibility_map"]}
            assert observed["replayed_writers_by_scope"] == baseline
        if failure_state.get("ownership_cleared") is False:
            assert registry.cleared == set()
        if failure_state.get("signoff_recorded") is False:
            assert registry.signoffs == set()
        if failure_state.get("accepted_review_recorded") is False:
            assert registry.accepted_reviews == set()
        if failure_state.get("scratch_write_recorded") is False:
            assert registry.scratch_writes == []
        if "owner_unchanged" in failure_state and first_scope in observed["replayed_writers_by_scope"]:
            assert registry.by_scope(first_scope).writer == failure_state["owner_unchanged"]


# ------------------------------------------------------------------ targeted boundary assertions


def test_competing_writer_tabletop_matrix_never_takes_or_alters_ownership() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    for case_id in (
        "OWN-02-NEG-COMPETING-WRITER-REFUSED-SILENT-TAKEOVER-BLOCKED",
        "OWN-03-NEG-CONTRIBUTOR-COMPETING-WRITER-REFUSED",
    ):
        record = _build_replay_record(fixture, by_id[case_id])
        step_out = record["observed"]["replayed_step_results"][0]
        assert step_out["disposition"] == "refused"
        assert step_out["reason"] == "competing_writer"
        assert step_out["owner_unchanged"] == record["failure_state"]["owner_unchanged"]
        assert record["live_pass"] is False

    # Tabletop every non-writer role (other writers, reviewers, signoffs, fallbacks,
    # contributors, empty actor) against every declared scope in docs/planning/e00/ownership.md.
    registry = PARENT_T01.load_registry()
    baseline = {row.scope: row.writer for row in registry.rows}
    all_actors = {
        *(r.writer for r in registry.rows),
        *(r.reviewer_team for r in registry.rows),
        *(r.signoff for r in registry.rows),
        *(r.fallback for r in registry.rows),
        "contributor-synthetic-example",
        "",
    }
    for row in registry.rows:
        for actor in sorted(all_actors):
            if actor == row.writer:
                continue
            res = registry.tabletop_write({"scope": row.scope, "actor": actor})
            assert res == {
                "disposition": "refused",
                "reason": "competing_writer",
                "owner_unchanged": row.writer,
            }
            assert registry.by_scope(row.scope).writer == baseline[row.scope]

    assert registry.cleared == set()
    assert registry.signoffs == set()
    assert registry.accepted_reviews == set()


def test_failed_review_and_unauthorized_signoff_never_clear_ownership() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    for case_id, expected_reason in (
        ("OWN-04-NEG-FAILED-REVIEW-REJECTED-NEVER-CLEARS-OWNERSHIP", "failed_review"),
        ("OWN-05-BND-NON-ACCEPTED-REVIEW-VERDICT-REFUSED", "failed_review"),
        ("OWN-06-NEG-UNAUTHORIZED-REVIEWER-REFUSED", "unauthorized_reviewer"),
        ("OWN-07-NEG-FAILED-REVIEW-BLOCKS-RELEASE-SIGNOFF", "failed_review"),
    ):
        record = _build_replay_record(fixture, by_id[case_id])
        results = record["observed"]["replayed_step_results"]
        assert all(r["disposition"] == "refused" for r in results), case_id
        assert all(r["reason"] == expected_reason for r in results), case_id
        assert record["observed"]["replayed_cleared_scopes"] == []
        assert record["observed"]["replayed_signoffs"] == []
        assert record["observed"]["replayed_accepted_reviews"] == []

    # Non-accepted verdict boundaries must never record accepted review or clear ownership.
    probe = PARENT_T01.load_registry()
    for row in probe.rows:
        for bad_verdict in ("rejected", "changes_requested", "pending", "", None):
            rev = probe.review(
                {"scope": row.scope, "actor": row.reviewer_team, "verdict": bad_verdict}
            )
            assert rev == {
                "disposition": "refused",
                "reason": "failed_review",
                "owner_unchanged": row.writer,
            }
            signoff = probe.release_signoff({"scope": row.scope, "actor": row.signoff})
            assert signoff == {"disposition": "refused", "reason": "failed_review"}
    assert probe.cleared == set()
    assert probe.signoffs == set()
    assert probe.accepted_reviews == set()

    # OWN-08: Even after an accepted review, non-signoff actors cannot sign off.
    rec_08 = _build_replay_record(
        fixture, by_id["OWN-08-NEG-UNAUTHORIZED-SIGNOFF-AFTER-ACCEPTED-REVIEW-REFUSED"]
    )
    assert rec_08["observed"]["replayed_step_results"][0]["disposition"] == "accepted"
    assert rec_08["observed"]["replayed_step_results"][1] == {
        "disposition": "refused",
        "reason": "unauthorized_signoff",
    }
    assert rec_08["observed"]["replayed_cleared_scopes"] == []
    assert rec_08["observed"]["replayed_signoffs"] == []


def test_scratch_handoff_fallback_and_unknown_scope_boundaries() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    # Scratch-only violations (direct owned path + non-root / bare scratch paths)
    for case_id in (
        "OWN-11-NEG-DIRECT-WRITE-TO-OWNED-PATH-REFUSED",
        "OWN-12-BND-NON-ROOT-SCRATCH-PATH-REFUSED",
    ):
        record = _build_replay_record(fixture, by_id[case_id])
        assert all(
            r == {"disposition": "refused", "reason": "scratch_only_violation"}
            for r in record["observed"]["replayed_step_results"]
        )
        assert record["observed"]["replayed_scratch_writes"] == []

    probe_scratch = PARENT_T01.load_registry()
    for bad_path in ("", "scratch", "docs/scratch/a.md", "../scratch/a.md", "/scratch/a.md"):
        assert probe_scratch.scratch_write(
            {"actor": "contributor-synthetic-example", "path": bad_path}
        ) == {"disposition": "refused", "reason": "scratch_only_violation"}
    assert probe_scratch.scratch_writes == []

    # Cross-epic handoff incomplete vs post-handoff former-writer refusal
    for case_id in (
        "OWN-13-NEG-HANDOFF-MISSING-INCOMING-SIGNATURE-REFUSED",
        "OWN-14-NEG-HANDOFF-MISSING-OUTGOING-SIGNATURE-OR-INCOMING-REFUSED",
    ):
        record = _build_replay_record(fixture, by_id[case_id])
        assert all(
            r["disposition"] == "refused" and r["reason"] == "handoff_incomplete"
            for r in record["observed"]["replayed_step_results"]
        )

    rec_post = _build_replay_record(
        fixture, by_id["OWN-16-BND-POST-HANDOFF-FORMER-WRITER-REFUSED-AS-COMPETING"]
    )
    assert rec_post["observed"]["replayed_step_results"] == [
        {"disposition": "accepted", "reason": "ok", "owner": "writer-synthetic-incoming"},
        {
            "disposition": "refused",
            "reason": "competing_writer",
            "owner_unchanged": "writer-synthetic-incoming",
        },
        {"disposition": "accepted", "reason": "ok", "owner": "writer-synthetic-incoming"},
    ]
    assert rec_post["observed"]["replayed_writers_by_scope"]["software_catalog"] == "writer-synthetic-incoming"

    # Fallback boundary: does not overwrite row.writer
    rec_fb = _build_replay_record(fixture, by_id["OWN-17-BND-FALLBACK-WHEN-OWNER-UNAVAILABLE"])
    assert rec_fb["observed"]["replayed_step_results"] == [
        {"disposition": "accepted", "reason": "ok", "actor": "writer-user-data"},
        {"disposition": "accepted", "reason": "ok", "actor": "fallback-user-data"},
    ]
    assert rec_fb["observed"]["replayed_writers_by_scope"]["user_data"] == "writer-user-data"

    # Unknown scope refuses fail-closed across every registry operation
    rec_unk = _build_replay_record(
        fixture, by_id["OWN-18-NEG-UNKNOWN-SCOPE-REFUSED-ACROSS-OPERATIONS"]
    )
    assert rec_unk["observed"]["replayed_step_results"] == [
        {"disposition": "refused", "reason": "unknown_scope"}
    ] * 5


def test_unsupported_platforms_and_permissions_not_live_pass_and_determinism() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    by_id = _cases_by_id(fixture)
    boundary = by_id["OWN-19-BND-UNSUPPORTED-PLATFORMS-AND-PERMISSIONS-NOT-LIVE-PASS"]

    record = _build_replay_record(fixture, boundary)
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"]["unsupported_platforms"] == [
        "live_github_branch_protection",
        "live_postgres_role_grant",
    ]
    assert record["input"]["missing_permissions"] == ["admin:org", "repo_admin_bypass"]
    assert record["input"]["passive_discovery_only"] is True
    assert record["input"]["compute_opt_in"] is False
    assert record["input"]["three_collections_isolated"] is True

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    assert expected["live_pass_claimed"] is False
    assert expected["unsupported_platforms_status"] == "not_run"
    assert expected["missing_permissions_status"] == "blocked_without_owner_signoff"
    assert expected["live_operations_executed"] == 0
    assert fixture_observed["status"] == "not_run_unsupported_boundary"
    assert fixture_observed["live_pass"] is False
    assert fixture_observed["live_pass_claimed"] is False
    assert fixture_observed["unsupported_platforms_status"] == "not_run"
    assert fixture_observed["missing_permissions_status"] == "blocked_without_owner_signoff"
    assert fixture_observed["live_operations_executed"] == 0

    # Deterministic replay across all negative and boundary cases; source fixture untouched.
    first = [
        {k: v for k, v in _build_replay_record(fixture, by_id[cid]).items() if k != "registry"}
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        {k: v for k, v in _build_replay_record(fixture, by_id[cid]).items() if k != "registry"}
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert fixture == snapshot
