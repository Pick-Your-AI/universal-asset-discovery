"""Offline contract tests for UAD-E00-WP12-T02 (#173) and ST01 (#204).

Validates synthetic acceptance evidence in
`tests/fixtures/planning/e00/ownership.json` against the parent T01 ownership
contract (`docs/planning/e00/test_e00_ownership.py` and
`docs/planning/e00/ownership.md`):
- Responsibility map integrity (one writer per scope, reviewer team, release
  signoff, and distinct fallback across user_data, hardware_catalog,
  software_catalog, and planning-e00).
- Tabletop competing writer refusal (`competing_writer`) without silent
  ownership takeover.
- Tabletop failed review refusal (`failed_review`, `unauthorized_reviewer`)
  without silent ownership clearing or release signoff.
- Explicit release signoff after accepted review only (`unauthorized_signoff`
  and unreviewed signoff refused).
- Scratch-only contributor workflow (`scratch_only_violation` on owned/non-root
  paths).
- Cross-epic two-sided handoff (`handoff_incomplete` on missing signature or
  incoming writer; post-handoff refusal of former writer as `competing_writer`).
- Fallback authority resolution when required owner is unavailable.
- Separate recording of inputs/preconditions, expected outcomes, failure states,
  and observed outcomes with explicit non-live unsupported platform/permission
  boundaries and zero credentials or device/user telemetry.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "ownership.json"
PARENT_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "ownership.md"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_ownership.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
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


def _load_parent_module() -> Any:
    """Load parent T01 ownership contract module with sys.modules registered pre-exec."""
    mod_name = "e00_wp12_t01_ownership_contract"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _build_registry(fixture: dict[str, Any]) -> Any:
    rows = [
        PARENT.OwnershipRow(
            scope=row["scope"],
            writer=row["writer"],
            reviewer_team=row["reviewer_team"],
            signoff=row["signoff"],
            fallback=row["fallback"],
        )
        for row in fixture["responsibility_map"]
    ]
    return PARENT.OwnershipRegistry(rows=rows)


def _execute_step(registry: Any, step: dict[str, Any]) -> dict[str, Any]:
    op = step["operation"]
    payload = step["payload"]
    dispatch = {
        "tabletop_write": registry.tabletop_write,
        "review": registry.review,
        "release_signoff": registry.release_signoff,
        "scratch_write": registry.scratch_write,
        "handoff": registry.handoff,
        "fallback": registry.fallback,
    }
    assert op in dispatch, f"unknown operation {op!r}"
    return dispatch[op](dict(payload))


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    registry = _build_registry(fixture)
    results = [_execute_step(registry, step) for step in case["input"]["steps"]]
    return registry, results


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_collect_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


# ------------------------------------------------------------------ structural & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert THREE_COLLECTIONS_DOC_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs" / "planning" / "e00",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_and_synthetic_safety_invariants() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "ownership.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E00-WP12-T02"
    assert fixture["issue"] == 173
    assert fixture["subtask"] == {"id": "UAD-E00-WP12-T02-ST01", "issue": 204}
    assert fixture["parent_issue"] == 55
    assert fixture["parent_contract"] == "docs/planning/e00/ownership.md"
    assert fixture["parent_validator"] == "docs/planning/e00/test_e00_ownership.py"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["live_operations"] is False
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
    assert pre["unsupported_platforms_or_permissions"]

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


def test_responsibility_map_matches_parent_manifest_and_three_collections() -> None:
    fixture = _load_fixture()
    doc_registry = PARENT.load_registry()
    fixture_rows = fixture["responsibility_map"]

    assert [r["scope"] for r in fixture_rows] == [r.scope for r in doc_registry.rows]
    assert len({r["scope"] for r in fixture_rows}) == len(fixture_rows)
    assert {"user_data", "hardware_catalog", "software_catalog", "planning-e00"} <= {
        r["scope"] for r in fixture_rows
    }

    for f_row, d_row in zip(fixture_rows, doc_registry.rows, strict=True):
        assert f_row["scope"] == d_row.scope
        assert f_row["writer"] == d_row.writer
        assert f_row["reviewer_team"] == d_row.reviewer_team
        assert f_row["signoff"] == d_row.signoff
        assert f_row["fallback"] == d_row.fallback
        assert f_row["fallback"] != f_row["writer"]


def test_case_structure_records_input_expected_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids))
    assert {c["kind"] for c in cases} == {"positive", "negative", "boundary"}

    for case in cases:
        assert {"case_id", "kind", "description", "input", "expected", "observed"} <= case.keys()
        assert case["input"]["live_operations"] is False
        assert case["input"]["preconditions"]["network_access"] == "disabled"
        assert case["observed"]["live_pass"] is False
        assert case["observed"]["telemetry_present"] is False
        assert case["observed"]["credentials_present"] is False
        if case["kind"] == "negative":
            assert "failure_state" in case and case["failure_state"]["refused"] is True


# ------------------------------------------------------------------ full replay


def test_every_fixture_case_replays_cleanly_against_parent_contract() -> None:
    fixture = _load_fixture()

    for case in fixture["cases"]:
        case_id = case["case_id"]
        registry, actual_steps = _replay_case(fixture, case)
        expected = case["expected"]
        observed = case["observed"]

        assert actual_steps == expected["step_results"], case_id
        assert observed["step_results"] == expected["step_results"], case_id

        steps = case["input"]["steps"]
        first_scope = steps[0]["payload"].get("scope")

        if "final_writer" in expected:
            row = registry.by_scope(first_scope)
            assert row is not None, case_id
            assert row.writer == expected["final_writer"] == observed["final_writer"], case_id

        if "cleared_scopes" in expected:
            assert sorted(registry.cleared) == sorted(expected["cleared_scopes"]), case_id
            assert observed["cleared_scopes"] == expected["cleared_scopes"], case_id

        if "signoffs" in expected:
            assert sorted(registry.signoffs) == sorted(expected["signoffs"]), case_id
            assert observed["signoffs"] == expected["signoffs"], case_id

        if "accepted_reviews" in expected:
            assert sorted(registry.accepted_reviews) == sorted(expected["accepted_reviews"]), case_id
            assert observed["accepted_reviews"] == expected["accepted_reviews"], case_id

        if "scratch_writes" in expected:
            assert registry.scratch_writes == expected["scratch_writes"], case_id
            assert observed["scratch_writes"] == expected["scratch_writes"], case_id


# ------------------------------------------------------------------ targeted invariants


def test_competing_writer_never_takes_ownership_silently() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    for cid in (
        "OWN-02-NEG-COMPETING-WRITER-REFUSED-SILENT-TAKEOVER-BLOCKED",
        "OWN-03-NEG-CONTRIBUTOR-COMPETING-WRITER-REFUSED",
    ):
        case = by_id[cid]
        registry, results = _replay_case(fixture, case)
        assert results[0]["disposition"] == "refused"
        assert results[0]["reason"] == "competing_writer"
        assert results[0]["owner_unchanged"] == case["failure_state"]["owner_unchanged"]
        scope = case["input"]["steps"][0]["payload"]["scope"]
        assert registry.by_scope(scope).writer == case["failure_state"]["owner_unchanged"]
        assert not registry.cleared
        assert not registry.signoffs

    # Cross-scope competing writer matrix across every declared scope.
    base = _build_registry(fixture)
    writers = [row.writer for row in base.rows]
    for idx, row in enumerate(base.rows):
        competing_actor = writers[(idx + 1) % len(writers)]
        res = base.tabletop_write({"scope": row.scope, "actor": competing_actor})
        assert res == {
            "disposition": "refused",
            "reason": "competing_writer",
            "owner_unchanged": row.writer,
        }
        assert base.by_scope(row.scope).writer == row.writer


def test_failed_review_never_clears_ownership_or_allows_signoff() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    for cid in (
        "OWN-04-NEG-FAILED-REVIEW-REJECTED-NEVER-CLEARS-OWNERSHIP",
        "OWN-05-BND-NON-ACCEPTED-REVIEW-VERDICT-REFUSED",
        "OWN-06-NEG-UNAUTHORIZED-REVIEWER-REFUSED",
        "OWN-07-NEG-FAILED-REVIEW-BLOCKS-RELEASE-SIGNOFF",
    ):
        case = by_id[cid]
        registry, results = _replay_case(fixture, case)
        assert all(r["disposition"] == "refused" for r in results), cid
        assert not registry.accepted_reviews, cid
        assert not registry.cleared, cid
        assert not registry.signoffs, cid
        scope = case["input"]["steps"][0]["payload"]["scope"]
        assert registry.by_scope(scope).writer == case["expected"]["final_writer"]


def test_release_signoff_requires_accepted_review_and_signoff_actor() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    unauthorized = by_id["OWN-08-NEG-UNAUTHORIZED-SIGNOFF-AFTER-ACCEPTED-REVIEW-REFUSED"]
    reg_unauth, res_unauth = _replay_case(fixture, unauthorized)
    assert res_unauth[0]["disposition"] == "accepted"
    assert res_unauth[1] == {"disposition": "refused", "reason": "unauthorized_signoff"}
    assert not reg_unauth.cleared
    assert not reg_unauth.signoffs

    accepted = by_id["OWN-09-POS-ACCEPTED-REVIEW-AND-RELEASE-SIGNOFF-CLEARS-OWNERSHIP"]
    reg_ok, res_ok = _replay_case(fixture, accepted)
    assert res_ok == [
        {"disposition": "accepted", "reason": "ok", "scope": "software_catalog"},
        {"disposition": "accepted", "reason": "ok", "cleared": "software_catalog"},
    ]
    assert reg_ok.cleared == {"software_catalog"}
    assert reg_ok.signoffs == {"software_catalog"}


def test_scratch_workflow_and_cross_epic_handoff_and_fallback() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    # Scratch-only workflow
    reg_ok, res_ok = _replay_case(fixture, by_id["OWN-10-POS-SCRATCH-ONLY-WORKFLOW-ACCEPTED"])
    assert res_ok == [{"disposition": "accepted", "reason": "ok"}]
    assert len(reg_ok.scratch_writes) == 1

    for bad_id in (
        "OWN-11-NEG-DIRECT-WRITE-TO-OWNED-PATH-REFUSED",
        "OWN-12-BND-NON-ROOT-SCRATCH-PATH-REFUSED",
    ):
        reg_bad, res_bad = _replay_case(fixture, by_id[bad_id])
        assert all(r == {"disposition": "refused", "reason": "scratch_only_violation"} for r in res_bad)
        assert reg_bad.scratch_writes == []

    # Cross-epic handoff incomplete vs complete + post-handoff competing writer
    for inc_id in (
        "OWN-13-NEG-HANDOFF-MISSING-INCOMING-SIGNATURE-REFUSED",
        "OWN-14-NEG-HANDOFF-MISSING-OUTGOING-SIGNATURE-OR-INCOMING-REFUSED",
    ):
        reg_inc, res_inc = _replay_case(fixture, by_id[inc_id])
        assert all(r["reason"] == "handoff_incomplete" for r in res_inc)
        scope = by_id[inc_id]["input"]["steps"][0]["payload"]["scope"]
        assert reg_inc.by_scope(scope).writer == by_id[inc_id]["expected"]["final_writer"]

    reg_post, res_post = _replay_case(
        fixture, by_id["OWN-16-BND-POST-HANDOFF-FORMER-WRITER-REFUSED-AS-COMPETING"]
    )
    assert res_post[0]["owner"] == "writer-synthetic-incoming"
    assert res_post[1]["reason"] == "competing_writer"
    assert res_post[2]["disposition"] == "accepted"
    assert reg_post.by_scope("software_catalog").writer == "writer-synthetic-incoming"

    # Fallback across all scopes
    reg_fb = _build_registry(fixture)
    for row in reg_fb.rows:
        avail = reg_fb.fallback({"scope": row.scope, "owner_available": True})
        unavail = reg_fb.fallback({"scope": row.scope, "owner_available": False})
        assert avail == {"disposition": "accepted", "reason": "ok", "actor": row.writer}
        assert unavail == {"disposition": "accepted", "reason": "ok", "actor": row.fallback}


def test_boundary_unsupported_platforms_and_isolation_preserved() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    by_id = _cases_by_id(fixture)
    boundary = by_id["OWN-19-BND-UNSUPPORTED-PLATFORMS-AND-PERMISSIONS-NOT-LIVE-PASS"]

    assert boundary["input"]["unsupported_platforms"]
    assert boundary["input"]["missing_permissions"]
    assert boundary["input"]["passive_discovery_only"] is True
    assert boundary["input"]["compute_opt_in"] is False
    assert boundary["expected"]["live_pass_claimed"] is False
    assert boundary["expected"]["unsupported_platforms_status"] == "not_run"
    assert boundary["expected"]["missing_permissions_status"] == "blocked_without_owner_signoff"
    assert boundary["observed"]["live_pass"] is False
    assert boundary["observed"]["live_pass_claimed"] is False
    assert boundary["observed"]["status"] == "not_run_unsupported_boundary"

    reg, results = _replay_case(fixture, boundary)
    assert results == [{"disposition": "accepted", "reason": "ok", "owner": "writer-e00"}]
    reg.rows.pop()
    assert len(fixture["responsibility_map"]) == len(snapshot["responsibility_map"]) == 4

    doc_text = PARENT_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "competing_writer",
        "failed_review",
        "scratch_only_violation",
        "handoff_incomplete",
        "fallback",
    ):
        assert phrase in doc_text
