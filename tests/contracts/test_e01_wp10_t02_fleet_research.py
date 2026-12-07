"""Offline contract tests for UAD-E01-WP10-T02 (#216) and UAD-E01-WP10-T02-ST01 (#258).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/fleet-research.json` against the Fleet REST
inventory read contract (`docs/planning/e01/fleet-research.md` and parent
module `docs/planning/e01/test_e01_fleet_research.py`):
- Preserved T01 metadata, pins, policy, sentinels, and all 11 scenarios
- Omitted, empty, and null host field projection with sentinel exclusion
- Restricted team scope (`outside_token_scope`, never reported as zero hosts)
  and strict read-only token role enforcement (`observer` / `observer_plus`)
- Rate-limit 429 handling (within cap, exact 300s cap, over cap, invalid
  header, retry exhaustion) and 5xx / unexpected status fail-closed behavior
- Cursor termination (`short_page`, `empty_page`, `meta.has_next_results`,
  `max_pages` runaway guard, and `accepted_empty`)
- Unsupported platforms/permissions cataloged explicitly, `live_pass=False`
- PostgreSQL three-collections boundary (`user_data` vs catalogs) and separate
  compute opt-in gate
- Separate recording of input preconditions, expected outcomes, failure states,
  and observed outcomes with zero credentials and zero real telemetry

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "fleet-research.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "fleet-research.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_fleet_research.py"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "mac_address",
        "ip_address",
        "user_email",
        "device_uuid",
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp10_t01_fleet_research"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k))
            keys.update(_collect_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access is forbidden in offline contract tests")

    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "fleet-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["issue"] == "UAD-E01-WP10-T01"
    assert fixture["work_item"] == "UAD-E01-WP10-T02"
    assert fixture["parent"] == {"id": "UAD-E01-WP10", "issue": 67}
    assert fixture["t02_issue"] == 216
    assert fixture["subtask"] == {"id": "UAD-E01-WP10-T02-ST01", "issue": 258}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["read_only_mode"] is True
    assert pre["enrollment_allowed"] is False
    assert set(pre["required_coverage_areas"]) == {
        "omitted_fields",
        "restricted_teams",
        "rate_limit_429",
        "cursor_termination",
    }

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_writes_allowed"] is False
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_endpoint_probe"] == "unsupported_offline_only"
    assert "402" in unsupported["fleet_free_teams_endpoint"]
    assert "outside_token_scope" in unsupported["restricted_team_id_query"]
    assert "token_role_not_read_only" in unsupported["non_read_only_token_roles"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", raw_text, re.IGNORECASE
    )

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), keys & _FORBIDDEN_TELEMETRY_KEYS


# ------------------------------------------------------------------ T01 preservation


def test_t01_scenarios_preserved_and_pass_contract_replay() -> None:
    fixture = _load_fixture()
    assert len(fixture["scenarios"]) == 11
    for scenario in fixture["scenarios"]:
        assert t01.mismatches(scenario) == [], scenario["name"]


# ------------------------------------------------------------------ T02 boundary & negative cases


def test_boundary_case_omitted_empty_null_and_sentinel_exclusion() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "FLT-BC-001-OMITTED-EMPTY-NULL-AND-SENTINEL-PROJECTION")
    out, _ = t01.run_scenario(case["input"])

    assert out["preflight"] == case["expected"]["preflight"] == "approved"
    assert out["token_roles"] == case["expected"]["token_roles"] == ["global:observer_plus"]
    assert out["token_scope"] == case["expected"]["token_scope"]
    assert len(out["results"]) == 1

    res = out["results"][0]
    exp_res = case["expected"]["results"][0]
    assert res["outcome"] == exp_res["outcome"] == "accepted"
    assert res["pages"] == exp_res["pages"] == 1
    assert [i["source_record_id"] for i in res["items"]] == exp_res["item_ids"]

    item = res["items"][0]
    for field, status in exp_res["field_status"].items():
        assert item["field_status"][field] == status
    assert item["os_version"] == ""
    assert item["code_name"] is None
    assert item["build"] is None
    assert item["team_id"] is None

    serialized = json.dumps(out)
    for sentinel in fixture["sentinels"]:
        assert sentinel not in serialized, sentinel
    assert case["failure_state"]["rejected"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_restricted_team_and_mixed_role_scope() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "FLT-BC-002-RESTRICTED-TEAM-AND-MIXED-ROLE-SCOPE")
    out, transport = t01.run_scenario(case["input"])

    assert out["preflight"] == case["expected"]["preflight"] == "approved"
    assert out["token_roles"] == case["expected"]["token_roles"] == ["team:2:observer_plus"]
    assert out["token_scope"] == case["expected"]["token_scope"] == {"global": False, "team_ids": [2]}

    r_restricted, r_allowed = out["results"]
    assert r_restricted["team_id"] == 3
    assert r_restricted["outcome"] == "outside_token_scope"
    assert r_restricted["pages"] == 0
    assert r_restricted["items"] == []
    assert r_allowed["team_id"] == 2
    assert r_allowed["outcome"] == "accepted"
    assert [i["source_record_id"] for i in r_allowed["items"]] == ["102"]

    for forbidden_req in case["expected"]["unrequested"]:
        assert forbidden_req not in transport.requests

    mixed_out, mixed_transport = t01.run_scenario(case["input"]["mixed_role_probe"])
    assert mixed_out["preflight"] == case["expected"]["mixed_role_preflight"] == "token_role_not_read_only"
    assert mixed_out["results"] == []
    assert mixed_transport.requests == ["GET /api/v1/fleet/me"]

    no_role_out, no_role_transport = t01.run_scenario(case["input"]["no_role_probe"])
    assert no_role_out["preflight"] == case["expected"]["no_role_preflight"] == "token_role_not_read_only"
    assert no_role_out["results"] == []
    assert no_role_transport.requests == ["GET /api/v1/fleet/me"]

    assert case["failure_state"]["not_zero_hosts"] is True
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_429_cap_boundary_and_invalid_retry_after() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "FLT-BC-003-RATE-LIMIT-429-CAP-AND-INVALID-HEADER")
    out, _ = t01.run_scenario(case["input"])

    assert len(out["results"]) == 3
    hosts_res, sw_res, teams_res = out["results"]

    # Exact 300s cap retries once and completes.
    assert hosts_res["outcome"] == "accepted"
    assert hosts_res["waits"] == [300]
    assert [i["source_record_id"] for i in hosts_res["items"]] == ["103"]

    # 301s exceeds cap and aborts immediately without waiting.
    assert sw_res["outcome"] == "accepted_partial"
    assert sw_res["reason"] == "retry_after_over_cap"
    assert sw_res["waits"] == []
    assert sw_res["pages"] == 0

    # Non-numeric retry-after aborts cleanly without waiting.
    assert teams_res["outcome"] == "accepted_partial"
    assert teams_res["reason"] == "retry_after_invalid"
    assert teams_res["waits"] == []
    assert teams_res["pages"] == 0

    assert case["failure_state"]["complete_inventory_claimed"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_cursor_termination_empty_and_teams_meta() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "FLT-BC-004-CURSOR-TERMINATION-EMPTY-AND-TEAMS-META")
    out, transport = t01.run_scenario(case["input"])

    hosts_res, teams_res = out["results"]
    assert hosts_res["outcome"] == "accepted_empty"
    assert hosts_res["pages"] == 1
    assert hosts_res["items"] == []

    assert teams_res["outcome"] == "accepted"
    assert teams_res["pages"] == 1
    assert [i["source_record_id"] for i in teams_res["items"]] == ["1", "2"]

    for unrequested in case["expected"]["unrequested"]:
        assert unrequested not in transport.requests
    assert case["observed_outcome"]["teams_page_1_requested"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_upstream_5xx_backoff_and_unexpected_status() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "FLT-BC-005-UPSTREAM-5XX-BACKOFF-AND-UNEXPECTED-STATUS")
    out, _ = t01.run_scenario(case["input"])

    hosts_res, sw_res = out["results"]
    assert hosts_res["outcome"] == "accepted_partial"
    assert hosts_res["reason"] == "upstream_error"
    assert hosts_res["waits"] == [1, 2, 4]
    assert hosts_res["pages"] == 0

    assert sw_res["outcome"] == "rejected_unexpected_status"
    assert sw_res["reason"] == "http_418"
    assert sw_res["waits"] == []
    assert sw_res["pages"] == 0
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_unsupported_permissions_and_no_live_pass() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "FLT-BC-006-UNSUPPORTED-PLATFORMS-PERMISSIONS-AND-NO-LIVE-PASS")

    assert case["preconditions"]["offline_only"] is True
    assert case["preconditions"]["live_operations_allowed"] is False
    assert case["input"]["unsupported_surfaces"] == fixture["preconditions"]["unsupported_platforms_or_permissions"]

    # Every prohibited operation is refused by t01.read without making any transport request.
    transport = t01.FakeTransport({})
    scope = {"global": True, "team_ids": []}
    for op in case["input"]["prohibited_operations"]:
        res = t01.read(transport, {"op": op, "per_page": 2}, scope)
        assert res["outcome"] == "rejected_not_approved", op
    assert transport.requests == []

    # Every non-read-only role is refused at preflight without making inventory requests.
    for role in case["input"]["refused_roles"]:
        me_payload = {
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "user": {
                            "id": 99,
                            "name": "synthetic-role-check",
                            "global_role": role or None,
                            "api_only": True,
                            "teams": [],
                        }
                    },
                }
            ]
        }
        out, role_transport = t01.run_scenario(
            {"responses": me_payload, "reads": [{"op": "GET /api/v1/fleet/hosts", "per_page": 2}]}
        )
        assert out["preflight"] == "token_role_not_read_only", role
        assert out["results"] == []
        assert role_transport.requests == ["GET /api/v1/fleet/me"]

    assert case["expected"]["live_pass"] is False
    assert case["failure_state"]["not_a_live_pass"] is True
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_three_collections_and_compute_opt_in() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "FLT-BC-007-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY")

    assert case["preconditions"]["separate_compute_opt_in_required"] is True
    assert case["preconditions"]["compute_opt_in_granted"] is False
    assert case["input"]["target_observation_schema"] == "user_data"
    assert case["input"]["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert case["input"]["unit_keys_in_catalog"] == []
    assert case["input"]["raw_payload_lineage_preserved"] is True
    assert case["input"]["unverified_fields_explicit"] is True
    assert case["input"]["compute_opt_in"] is False

    assert case["expected"]["unit_records_written_to_catalog"] == 0
    assert case["expected"]["compute_workload_starts"] == 0
    assert case["observed_outcome"]["user_data_only_for_unit_records"] is True
    assert case["observed_outcome"]["live_pass"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E01-WP10-T02"
    assert ev["issue"] == 216
    assert ev["subtask"] == {"id": "UAD-E01-WP10-T02-ST01", "issue": 258}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    scenario_ids = [s["name"] for s in fixture["scenarios"]]
    boundary_ids = [b["case_id"] for b in fixture["boundary_cases"]]
    all_ids = scenario_ids + boundary_ids
    assert len(all_ids) == len(set(all_ids)), "duplicate case_id across fixture"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(all_ids)

    coverage_areas = {o["coverage_area"] for o in observations}
    assert {
        "omitted_fields",
        "restricted_teams",
        "rate_limit_429",
        "cursor_termination",
    } <= coverage_areas

    scenario_by_id = {s["name"]: s for s in fixture["scenarios"]}
    boundary_by_id = {b["case_id"]: b for b in fixture["boundary_cases"]}
    for obs in observations:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["case_id"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["case_id"], section)
        assert obs["observed_outcome"].get("live_pass") is False, obs["case_id"]
        if obs["case_id"] in scenario_by_id:
            assert obs["expected_outcome"] == scenario_by_id[obs["case_id"]]["expected"], obs["case_id"]
        elif obs["case_id"] in boundary_by_id:
            assert obs["expected_outcome"] == boundary_by_id[obs["case_id"]]["expected"], obs["case_id"]
