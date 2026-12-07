"""Failure and boundary contract replay tests for UAD-E01-WP10-T02-ST01 (#258).

Replays every negative and boundary fleet-research case in
``tests/fixtures/planning/e01/fleet-research.json`` against the real T01 read
contract module (``docs/planning/e01/test_e01_fleet_research.py``), contract doc
(``docs/planning/e01/fleet-research.md``), and parent T02 contract module
(``tests/contracts/test_e01_wp10_t02_fleet_research.py``).

Verifies:
- Separate recording and replay of fixture ``input``/``preconditions``,
  ``expected``, ``failure_state``, and ``observed`` outcomes
  (``live_pass=False``, ``synthetic_only=True``).
- Omitted, empty, null, and present host projection fields with strict sentinel
  exclusion (``hostname``, ``hardware_serial``, ``primary_ip``, ``primary_mac``).
- Restricted team scoping (``outside_token_scope``, never reported as zero hosts)
  and strict read-only role preflight (``observer`` / ``observer_plus`` only).
- Rate-limit 429 boundaries (exact 300s cap, 301s over-cap abort, non-numeric
  header abort, and 3-retry exhaustion) plus 5xx backoff and fail-closed status.
- Cursor termination (``accepted_empty``, short page, exact multiple empty
  terminator, ``meta.has_next_results=False``, ``max_pages`` runaway guard, and
  cross-page duplicate suppression).
- Explicit cataloging of unsupported platforms and permissions with no live pass,
  PostgreSQL three-collections isolation (``user_data`` vs catalogs), and
  separate compute opt-in gate.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "fleet-research.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "fleet-research.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_fleet_research.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp10_t02_fleet_research.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp10_t02_st01_parent_t01_fleet_research"
T02_SYS_MODULE_KEY = "uad_e01_wp10_t02_st01_parent_t02_fleet_research"

SCENARIO_IDS = (
    "global_observer_pages_and_omitted_fields",
    "exact_multiple_ends_on_empty_page",
    "software_versions_meta_cursor",
    "restricted_team_token",
    "rate_limited_then_ok",
    "rate_limited_exhausted_and_over_cap",
    "edition_gated_and_forbidden",
    "auth_failed",
    "write_token_refused",
    "not_approved_operations_refused",
    "page_drift_and_runaway",
)

BOUNDARY_CASE_IDS = (
    "FLT-BC-001-OMITTED-EMPTY-NULL-AND-SENTINEL-PROJECTION",
    "FLT-BC-002-RESTRICTED-TEAM-AND-MIXED-ROLE-SCOPE",
    "FLT-BC-003-RATE-LIMIT-429-CAP-AND-INVALID-HEADER",
    "FLT-BC-004-CURSOR-TERMINATION-EMPTY-AND-TEAMS-META",
    "FLT-BC-005-UPSTREAM-5XX-BACKOFF-AND-UNEXPECTED-STATUS",
    "FLT-BC-006-UNSUPPORTED-PLATFORMS-PERMISSIONS-AND-NO-LIVE-PASS",
    "FLT-BC-007-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY",
)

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
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp10_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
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


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["case_id"]: obs for obs in fixture["acceptance_evidence"]["case_observations"]
    }


def _scenarios_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {scenario["name"]: scenario for scenario in fixture["scenarios"]}


def _boundaries_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["boundary_cases"]}


def _replay_scenario_record(
    fixture: dict[str, Any], scenario: dict[str, Any]
) -> dict[str, Any]:
    """Replay a fixture scenario through T01 and record input/expected/observed separately."""
    obs_entry = _observations_by_id(fixture)[scenario["name"]]
    scenario_copy = copy.deepcopy(scenario)
    out, transport = PARENT_T01.run_scenario(scenario_copy)
    mismatch_list = PARENT_T01.mismatches(scenario_copy)
    return {
        "case_id": scenario["name"],
        "source_section": "scenarios",
        "classification": obs_entry["classification"],
        "coverage_area": obs_entry["coverage_area"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(obs_entry["input_preconditions"]),
            "responses": copy.deepcopy(scenario["responses"]),
            "reads": copy.deepcopy(scenario["reads"]),
        },
        "expected": copy.deepcopy(scenario["expected"]),
        "failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed_output": out,
            "requests_made": list(transport.requests),
            "mismatches": mismatch_list,
        },
    }


def _replay_boundary_record(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay a T02 boundary/negative case against T01/T02 and separate observed vs expected."""
    case_id = case["case_id"]
    obs_entry = _observations_by_id(fixture)[case_id]
    case_input = copy.deepcopy(case["input"])
    replayed: dict[str, Any]

    if "responses" in case_input and "reads" in case_input:
        out, transport = PARENT_T01.run_scenario(case_input)
        replayed = {
            "mode": "scenario_replay",
            "output": out,
            "requests_made": list(transport.requests),
        }
        if "mixed_role_probe" in case_input:
            mixed_out, mixed_transport = PARENT_T01.run_scenario(
                case_input["mixed_role_probe"]
            )
            replayed["mixed_role_probe"] = {
                "output": mixed_out,
                "requests_made": list(mixed_transport.requests),
            }
        if "no_role_probe" in case_input:
            no_role_out, no_role_transport = PARENT_T01.run_scenario(
                case_input["no_role_probe"]
            )
            replayed["no_role_probe"] = {
                "output": no_role_out,
                "requests_made": list(no_role_transport.requests),
            }
    elif case_id == "FLT-BC-006-UNSUPPORTED-PLATFORMS-PERMISSIONS-AND-NO-LIVE-PASS":
        probe_transport = PARENT_T01.FakeTransport({})
        scope = {"global": True, "team_ids": []}
        prohibited_outcomes = {
            op: PARENT_T01.read(probe_transport, {"op": op, "per_page": 2}, scope)
            for op in case_input["prohibited_operations"]
        }
        role_probes: dict[str, dict[str, Any]] = {}
        for role in case_input["refused_roles"]:
            role_out, role_transport = PARENT_T01.run_scenario(
                {
                    "responses": {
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
                    },
                    "reads": [{"op": "GET /api/v1/fleet/hosts", "per_page": 2}],
                }
            )
            role_probes[role] = {
                "output": role_out,
                "requests_made": list(role_transport.requests),
            }
        replayed = {
            "mode": "unsupported_and_refused_surfaces",
            "unsupported_surfaces": copy.deepcopy(case_input["unsupported_surfaces"]),
            "prohibited_outcomes": prohibited_outcomes,
            "prohibited_requests_made": list(probe_transport.requests),
            "role_probes": role_probes,
        }
    else:
        assert case_id == "FLT-BC-007-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY"
        tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
        replayed = {
            "mode": "three_collections_and_opt_in",
            "target_observation_schema": case_input["target_observation_schema"],
            "catalog_schemas": list(case_input["catalog_schemas"]),
            "unit_keys_in_catalog": list(case_input["unit_keys_in_catalog"]),
            "unit_records_written_to_catalog": len(case_input["unit_keys_in_catalog"]),
            "compute_workload_starts": 1 if case_input["compute_opt_in"] else 0,
            "user_data_only_for_unit_records": (
                case_input["target_observation_schema"] == "user_data"
                and len(case_input["unit_keys_in_catalog"]) == 0
            ),
            "schemas_documented": all(
                schema in tc_doc
                for schema in (
                    case_input["target_observation_schema"],
                    *case_input["catalog_schemas"],
                )
            ),
            "live_pass": False,
        }

    return {
        "case_id": case_id,
        "source_section": "boundary_cases",
        "classification": obs_entry["classification"],
        "coverage_area": obs_entry["coverage_area"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "payload": copy.deepcopy(case["input"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "observation_record": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed": replayed,
        },
    }


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access is forbidden in offline contract tests")

    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)


# ------------------------------------------------------------------ module & safety gates


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp10_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp10_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "APPROVED_READS",
        "PREFLIGHT_READS",
        "HOST_PROJECTION",
        "POLICY",
        "ASSESSMENT",
        "FakeTransport",
        "call",
        "project_host",
        "page_finished",
        "read",
        "run_scenario",
        "mismatches",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("_boundary_case", "_load_fixture", "t01"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_safety_and_parent_alignment() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "fleet-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP10-T02"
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

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    keys = _collect_keys(fixture)
    assert keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), keys & _FORBIDDEN_TELEMETRY_KEYS

    assert PARENT_T01.ASSESSMENT["pins"]["fleet"] == fixture["pins"]["fleet_tag"]
    doc_text = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "outside_token_scope",
        "token_role_not_read_only",
        "retry_after_over_cap",
        "has_next_results",
        "user_data",
    ):
        assert phrase in doc_text, phrase

    tc_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_text, schema_name


# ------------------------------------------------------------------ full scenario & boundary replay


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_replay_fixture_scenario_records_separate_expected_and_observed(
    scenario_id: str,
) -> None:
    fixture = _load_fixture()
    scenarios = _scenarios_by_id(fixture)
    assert tuple(scenarios) == SCENARIO_IDS

    record = _replay_scenario_record(fixture, scenarios[scenario_id])
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}
    assert record["expected"] is not record["observed"]
    assert record["observed"]["mismatches"] == []
    assert record["observed"]["fixture_observed"]["live_pass"] is False
    assert record["observed"]["fixture_observed"]["telemetry_present"] is False
    assert record["observed"]["fixture_observed"]["credentials_present"] is False
    assert record["observed"]["fixture_observed"]["contract_replay_matched"] is True

    serialized = json.dumps(record["observed"]["replayed_output"])
    for sentinel in fixture["sentinels"]:
        assert sentinel not in serialized, sentinel

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed_output"]["preflight"] = "mutated"
    assert record["expected"] == scenarios[scenario_id]["expected"]


@pytest.mark.parametrize("case_id", BOUNDARY_CASE_IDS)
def test_replay_boundary_case_records_separate_expected_and_observed(
    case_id: str,
) -> None:
    fixture = _load_fixture()
    boundaries = _boundaries_by_id(fixture)
    assert tuple(boundaries) == BOUNDARY_CASE_IDS

    case = boundaries[case_id]
    assert case["preconditions"]["network_access"] == "disabled"
    assert case["preconditions"]["live_operations_allowed"] is False

    # Verify T02 fixture lookup helper locates the identical case.
    assert PARENT_T02._boundary_case(fixture, case_id) == case

    record = _replay_boundary_record(fixture, case)
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}
    assert record["expected"] is not record["observed"]
    assert record["observed"]["fixture_observed"] == record["observed"]["observation_record"]
    assert record["observed"]["fixture_observed"]["live_pass"] is False
    assert record["observed"]["fixture_observed"]["telemetry_present"] is False
    assert record["observed"]["fixture_observed"]["credentials_present"] is False

    serialized = json.dumps(record["observed"]["replayed"])
    for sentinel in fixture["sentinels"]:
        assert sentinel not in serialized, sentinel


# ------------------------------------------------------------------ targeted contract checks


def test_boundary_omitted_empty_null_and_sentinel_projection() -> None:
    fixture = _load_fixture()
    case = _boundaries_by_id(fixture)["FLT-BC-001-OMITTED-EMPTY-NULL-AND-SENTINEL-PROJECTION"]
    record = _replay_boundary_record(fixture, case)

    expected = record["expected"]
    out = record["observed"]["replayed"]["output"]
    assert out["preflight"] == expected["preflight"] == "approved"
    assert out["token_roles"] == expected["token_roles"] == ["global:observer_plus"]
    assert out["token_scope"] == expected["token_scope"]

    res = out["results"][0]
    exp_res = expected["results"][0]
    assert res["outcome"] == exp_res["outcome"] == "accepted"
    assert res["pages"] == exp_res["pages"] == 1
    assert [item["source_record_id"] for item in res["items"]] == exp_res["item_ids"]
    item = res["items"][0]
    for field, status in exp_res["field_status"].items():
        assert item["field_status"][field] == status

    # Direct check on project_host preserving omitted vs null vs empty vs present.
    projected = PARENT_T01.project_host(
        {
            "id": 900,
            "uuid": "00000000-0000-4000-8000-000000000900",
            "hostname": "sentinel-hostname-b29f",
            "hardware_serial": "SENTINEL-SERIAL-7c41e0",
            "primary_ip": "192.0.2.44",
            "primary_mac": "00:00:5e:00:53:44",
            "os_version": "",
            "team_id": None,
        }
    )
    assert projected["field_status"]["host_uuid"] == "present"
    assert projected["field_status"]["os_version"] == "empty"
    assert projected["field_status"]["team_id"] == "null"
    assert projected["field_status"]["code_name"] == "omitted"
    for sentinel in fixture["sentinels"]:
        assert sentinel not in json.dumps(projected)


def test_boundary_restricted_team_and_mixed_role_scope() -> None:
    fixture = _load_fixture()
    case = _boundaries_by_id(fixture)["FLT-BC-002-RESTRICTED-TEAM-AND-MIXED-ROLE-SCOPE"]
    record = _replay_boundary_record(fixture, case)

    expected = record["expected"]
    replayed = record["observed"]["replayed"]
    out = replayed["output"]
    assert out["preflight"] == expected["preflight"] == "approved"
    assert out["token_roles"] == expected["token_roles"] == ["team:2:observer_plus"]
    assert out["token_scope"] == expected["token_scope"] == {"global": False, "team_ids": [2]}

    r_restricted, r_allowed = out["results"]
    assert r_restricted["team_id"] == 3
    assert r_restricted["outcome"] == "outside_token_scope"
    assert r_restricted["outcome"] != "accepted_empty"
    assert r_restricted["pages"] == 0
    assert r_restricted["items"] == []
    assert r_allowed["team_id"] == 2
    assert r_allowed["outcome"] == "accepted"
    assert [item["source_record_id"] for item in r_allowed["items"]] == ["102"]

    for forbidden_req in expected["unrequested"]:
        assert forbidden_req not in replayed["requests_made"]

    mixed = replayed["mixed_role_probe"]
    assert mixed["output"]["preflight"] == expected["mixed_role_preflight"] == "token_role_not_read_only"
    assert mixed["output"]["results"] == []
    assert mixed["requests_made"] == ["GET /api/v1/fleet/me"]

    no_role = replayed["no_role_probe"]
    assert no_role["output"]["preflight"] == expected["no_role_preflight"] == "token_role_not_read_only"
    assert no_role["output"]["results"] == []
    assert no_role["requests_made"] == ["GET /api/v1/fleet/me"]


def test_boundary_429_cap_header_and_exhaustion_edges() -> None:
    fixture = _load_fixture()
    case = _boundaries_by_id(fixture)["FLT-BC-003-RATE-LIMIT-429-CAP-AND-INVALID-HEADER"]
    record = _replay_boundary_record(fixture, case)

    expected_results = record["expected"]["results"]
    actual_results = record["observed"]["replayed"]["output"]["results"]
    assert len(actual_results) == len(expected_results) == 3

    for got, want in zip(actual_results, expected_results):
        assert got["outcome"] == want["outcome"]
        assert got["reason"] == want.get("reason")
        assert got["pages"] == want["pages"]
        assert got["waits"] == want["waits"]
        assert [item["source_record_id"] for item in got["items"]] == want["item_ids"]

    # Direct boundary check on call() for missing retry-after header and retry exhaustion.
    missing_header_transport = PARENT_T01.FakeTransport(
        {"GET /api/v1/fleet/teams": [{"status": 429, "body": {}}]}
    )
    assert PARENT_T01.call(missing_header_transport, "GET /api/v1/fleet/teams") == (
        "accepted_partial",
        None,
        "retry_after_invalid",
        [],
    )

    exhausted_transport = PARENT_T01.FakeTransport(
        {
            "GET /api/v1/fleet/teams": [
                {"status": 429, "headers": {"retry-after": "5"}, "body": {}},
                {"status": 429, "headers": {"retry-after": "5"}, "body": {}},
                {"status": 429, "headers": {"retry-after": "5"}, "body": {}},
                {"status": 429, "headers": {"retry-after": "5"}, "body": {}},
            ]
        }
    )
    assert PARENT_T01.call(exhausted_transport, "GET /api/v1/fleet/teams") == (
        "accepted_partial",
        None,
        "rate_limited",
        [5, 5, 5],
    )


def test_boundary_cursor_termination_and_runaway_guards() -> None:
    fixture = _load_fixture()
    case = _boundaries_by_id(fixture)["FLT-BC-004-CURSOR-TERMINATION-EMPTY-AND-TEAMS-META"]
    record = _replay_boundary_record(fixture, case)

    replayed = record["observed"]["replayed"]
    hosts_res, teams_res = replayed["output"]["results"]
    assert hosts_res["outcome"] == "accepted_empty"
    assert hosts_res["pages"] == 1
    assert hosts_res["items"] == []

    assert teams_res["outcome"] == "accepted"
    assert teams_res["pages"] == 1
    assert [item["source_record_id"] for item in teams_res["items"]] == ["1", "2"]

    for unrequested in record["expected"]["unrequested"]:
        assert unrequested not in replayed["requests_made"]

    # Direct page_finished boundary verification: meta takes precedence over full page length.
    assert PARENT_T01.page_finished({"meta": {"has_next_results": False}}, [{"id": 1}, {"id": 2}], 2) is True
    assert PARENT_T01.page_finished({"meta": {"has_next_results": True}}, [{"id": 1}], 2) is False
    assert PARENT_T01.page_finished({}, [{"id": 1}, {"id": 2}], 2) is False
    assert PARENT_T01.page_finished({}, [{"id": 1}], 2) is True
    assert PARENT_T01.page_finished({}, [], 2) is True


def test_boundary_upstream_5xx_and_unsupported_permissions_no_live_pass() -> None:
    fixture = _load_fixture()
    bc5 = _boundaries_by_id(fixture)["FLT-BC-005-UPSTREAM-5XX-BACKOFF-AND-UNEXPECTED-STATUS"]
    rec5 = _replay_boundary_record(fixture, bc5)
    hosts_res, sw_res = rec5["observed"]["replayed"]["output"]["results"]
    assert hosts_res["outcome"] == "accepted_partial"
    assert hosts_res["reason"] == "upstream_error"
    assert hosts_res["waits"] == [1, 2, 4]
    assert hosts_res["pages"] == 0
    assert sw_res["outcome"] == "rejected_unexpected_status"
    assert sw_res["reason"] == "http_418"
    assert sw_res["waits"] == []
    assert sw_res["pages"] == 0

    bc6 = _boundaries_by_id(fixture)["FLT-BC-006-UNSUPPORTED-PLATFORMS-PERMISSIONS-AND-NO-LIVE-PASS"]
    rec6 = _replay_boundary_record(fixture, bc6)
    rep6 = rec6["observed"]["replayed"]
    assert rep6["unsupported_surfaces"] == fixture["preconditions"]["unsupported_platforms_or_permissions"]
    assert rep6["prohibited_requests_made"] == []
    for op, result in rep6["prohibited_outcomes"].items():
        assert result["outcome"] == "rejected_not_approved", op
    for role, probe in rep6["role_probes"].items():
        assert probe["output"]["preflight"] == "token_role_not_read_only", role
        assert probe["output"]["results"] == [], role
        assert probe["requests_made"] == ["GET /api/v1/fleet/me"], role
    assert rec6["expected"]["live_pass"] is False
    assert rec6["failure_state"]["not_a_live_pass"] is True
    assert rec6["live_pass"] is False


def test_boundary_three_collections_and_compute_opt_in_gate() -> None:
    fixture = _load_fixture()
    bc7 = _boundaries_by_id(fixture)["FLT-BC-007-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY"]
    rec7 = _replay_boundary_record(fixture, bc7)
    rep7 = rec7["observed"]["replayed"]

    assert rep7["target_observation_schema"] == "user_data"
    assert rep7["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert rep7["unit_records_written_to_catalog"] == 0
    assert rep7["compute_workload_starts"] == 0
    assert rep7["user_data_only_for_unit_records"] is True
    assert rep7["schemas_documented"] is True
    assert rep7["live_pass"] is False
    assert rec7["expected"]["unit_records_written_to_catalog"] == 0
    assert rec7["expected"]["compute_workload_starts"] == 0
    assert rec7["failure_state"]["compute_participation_blocked_without_opt_in"] is True


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    scenarios = _scenarios_by_id(fixture)
    boundaries = _boundaries_by_id(fixture)

    first_scenarios = [_replay_scenario_record(fixture, scenarios[sid]) for sid in SCENARIO_IDS]
    second_scenarios = [_replay_scenario_record(fixture, scenarios[sid]) for sid in SCENARIO_IDS]
    assert first_scenarios == second_scenarios

    first_boundaries = [_replay_boundary_record(fixture, boundaries[cid]) for cid in BOUNDARY_CASE_IDS]
    second_boundaries = [_replay_boundary_record(fixture, boundaries[cid]) for cid in BOUNDARY_CASE_IDS]
    assert first_boundaries == second_boundaries

    assert fixture == snapshot
