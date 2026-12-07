"""Failure and boundary contract replay tests for UAD-E01-WP08-T02-ST01 (#213).

Replays every negative and boundary boinc-research case in
`tests/fixtures/planning/e01/boinc-research.json` against the parent T01
contract module (`docs/planning/e01/test_e01_boinc_research.py`), parent
contract doc (`docs/planning/e01/boinc-research.md`), and parent T02 contract
suite (`tests/contracts/test_e01_wp08_t02_boinc_research.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`, `boinc_client_command_runs=False`).
- Explicit reporting of unsupported platforms/versions (`version_below_minimum`,
  `unknown_call`) and permission/availability denials (`client_absent`,
  `access_denied`, unauthenticated `--allow_remote_gui_rpc` consent gate)
  rather than claiming a live pass or inventing fields.
- Representative host XML parsing with PII/identity stripping (`host_cpid`,
  `hostinfo_cpid`, `domain_name`, `ip_addr`) and explicit unverified fields.
- Complete refusal and precedence of all 15 excluded mutation-surface control
  traps even when `client_absent` or `auth_denied` flags are present, with zero
  BOINC client commands executed.
- Clean rejection of malformed host XML (`xml_parse_error`) and enforcement of
  three-collections isolation (`user_data` vs `hardware_catalog` /
  `software_catalog`) plus separate compute opt-in boundaries.

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "boinc-research.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "boinc-research.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_boinc_research.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp08_t02_boinc_research.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp08_t02_st01_parent_t01_boinc_research"
T02_SYS_MODULE_KEY = "uad_e01_wp08_t02_st01_parent_t02_boinc_research"

CORE_CASE_IDS = (
    "br-01-representative-host-xml",
    "br-02-absent-client-stub",
    "br-03-auth-denied-stub",
    "br-04-version-gate",
    "br-05-mutation-surface-excluded",
)

BOUNDARY_CASE_IDS = (
    "br-06-host-xml-excluded-pii-and-unverified-fields",
    "br-07-version-gate-boundary-exact-vs-below",
    "br-08-unknown-rpc-call-unsupported",
    "br-09-control-trap-precedence-and-full-exclusion",
    "br-10-unauthenticated-remote-rpc-and-compute-opt-in-boundary",
    "br-11-three-collections-lineage-and-get-state-exclusion",
    "br-12-malformed-host-xml-rejected",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "br-02-absent-client-stub",
    "br-03-auth-denied-stub",
    "br-04-version-gate",
    "br-05-mutation-surface-excluded",
    *BOUNDARY_CASE_IDS,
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
        "password",
        "token",
        "access_token",
        "auth_token",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp08_t02_st01_")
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


def _all_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for case in fixture["cases"]:
        by_id[case["case_id"]] = case
    for case in fixture["boundary_cases"]:
        by_id[case["case_id"]] = case
    return by_id


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["case_id"]: obs
        for obs in fixture["acceptance_evidence"]["case_observations"]
    }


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


def _replay_case_via_parent(
    fixture: dict[str, Any], case_id: str
) -> dict[str, Any]:
    """Replay one case against PARENT_T01/PARENT_T02 and separate input/expected/observed."""
    all_cases = _all_cases_by_id(fixture)
    case = copy.deepcopy(all_cases[case_id])
    obs_entry = copy.deepcopy(_observations_by_id(fixture)[case_id])

    if case_id in {c["case_id"] for c in fixture["cases"]}:
        replayed_result, op_log = PARENT_T02._safe_replay(
            case["client_version"], case["stub"]
        )
        replayed: Any = {"result": replayed_result, "op_log": op_log}
        input_record: dict[str, Any] = {
            "client_version": case["client_version"],
            "stub": case["stub"],
            "preconditions": obs_entry["input_preconditions"],
        }
    elif case_id == "br-07-version-gate-boundary-exact-vs-below":
        inp = case["input"]
        stub = inp["stub"]
        res_below, log_below = PARENT_T02._safe_replay(inp["below_minimum_version"], stub)
        res_exact, log_exact = PARENT_T02._safe_replay(inp["exact_minimum_version"], stub)
        res_modern, log_modern = PARENT_T02._safe_replay(inp["modern_version"], stub)
        replayed = {
            "below_minimum": res_below,
            "exact_minimum": res_exact,
            "modern": res_modern,
            "op_logs": {
                "below_minimum": log_below,
                "exact_minimum": log_exact,
                "modern": log_modern,
            },
        }
        input_record = {
            "input": inp,
            "preconditions": case["preconditions"],
        }
    elif case_id == "br-09-control-trap-precedence-and-full-exclusion":
        inp = case["input"]
        precedence_results = []
        for stub in inp["precedence_stubs"]:
            res, op_log = PARENT_T02._safe_replay(inp["client_version"], stub)
            precedence_results.append({"stub": stub, "result": res, "op_log": op_log})
        trap_results = []
        for trap in inp["excluded_mutation_surfaces"]:
            res, op_log = PARENT_T02._safe_replay(
                inp["client_version"], {"request": trap}
            )
            trap_results.append({"trap": trap, "result": res, "op_log": op_log})
        replayed = {
            "precedence_results": precedence_results,
            "trap_results": trap_results,
            "trapped_count": len(trap_results),
            "actions_executed": [],
        }
        input_record = {
            "input": inp,
            "preconditions": case["preconditions"],
        }
    elif case_id == "br-11-three-collections-lineage-and-get-state-exclusion":
        inp = case["input"]
        replayed = {
            "accepted": (
                inp["target_observation_schema"] == "user_data"
                and inp["unit_keys_in_catalog"] == []
                and inp["raw_payload_lineage_preserved"] is True
                and inp["unverified_fields_explicit"] is True
            ),
            "user_data_only_for_unit_records": (
                inp["target_observation_schema"] == "user_data"
            ),
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "lineage_preserved": inp["raw_payload_lineage_preserved"],
            "large_reply_excluded_by_default": (
                inp["get_state_policy"] == "optional_excluded_by_default_large_reply"
            ),
            "passive_workload_starts": 0,
            "op_log": [],
        }
        input_record = {
            "input": inp,
            "preconditions": case["preconditions"],
        }
    else:
        inp = case["input"]
        replayed_result, op_log = PARENT_T02._safe_replay(
            inp["client_version"], inp["stub"]
        )
        replayed = {"result": replayed_result, "op_log": op_log}
        input_record = {
            "input": inp,
            "preconditions": case["preconditions"],
        }

    return {
        "case_id": case_id,
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "boinc_client_command_runs": bool(
            obs_entry["observed_outcome"]["boinc_client_command_runs"]
        ),
        "input": input_record,
        "expected": copy.deepcopy(case["expected"]),
        "observed": {
            "fixture_observed_outcome": obs_entry["observed_outcome"],
            "failure_state": obs_entry["failure_state"],
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp08_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp08_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "BoincReadHarness",
        "CAPABILITY_MATRIX",
        "CONTROL_TRAPS",
        "EXCLUDED_HOST_FIELDS",
        "UPSTREAM_REFERENCE",
        "_parse_version",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("_safe_replay", "_boundary_case", "_load_fixture"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_offline_preconditions_unsupported_platforms_and_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "boinc-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E01-WP08-T02"
    assert fixture["issue"] == 191
    assert fixture["subtask"] == {"id": "UAD-E01-WP08-T02-ST01", "issue": 213}
    assert fixture["upstream_reference"] == PARENT_T01.UPSTREAM_REFERENCE

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["execution_mode"] == "read_only_passive_stub_replay"

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported == {
        "live_boinc_client_execution": "unsupported_offline_only",
        "gui_rpc_client_absent": "unavailable (client_absent)",
        "gui_rpc_auth_denied": "unavailable (access_denied)",
        "client_below_call_min_version": "unsupported (version_below_minimum)",
        "unauthenticated_remote_gui_rpc": "degraded_consent_gated",
        "mutation_surfaces": "refused (control_trap)",
    }

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        found_keys & _FORBIDDEN_TELEMETRY_KEYS
    )

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    boinc_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
    assert "no BOINC client command runs" in boinc_doc
    assert PARENT_T01.UPSTREAM_REFERENCE in boinc_doc


def test_negative_and_boundary_observations_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    assert tuple(c["case_id"] for c in fixture["cases"]) == CORE_CASE_IDS
    assert tuple(c["case_id"] for c in fixture["boundary_cases"]) == BOUNDARY_CASE_IDS

    all_cases = _all_cases_by_id(fixture)
    ev = fixture["acceptance_evidence"]
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["boinc_client_command_runs"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True

    obs_by_id = _observations_by_id(fixture)
    assert set(obs_by_id) == set(all_cases)

    neg_or_boundary_ids = tuple(
        obs["case_id"]
        for obs in ev["case_observations"]
        if obs["classification"] in {"negative", "boundary"}
    )
    assert neg_or_boundary_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        obs = obs_by_id[case_id]
        case = all_cases[case_id]
        assert isinstance(obs["input_preconditions"], dict) and obs["input_preconditions"]
        assert isinstance(obs["expected_outcome"], dict) and obs["expected_outcome"]
        assert isinstance(obs["failure_state"], dict) and obs["failure_state"]
        assert isinstance(obs["observed_outcome"], dict) and obs["observed_outcome"]
        assert obs["expected_outcome"] == case["expected"], case_id
        assert obs["expected_outcome"] is not obs["observed_outcome"], case_id
        assert obs["observed_outcome"]["live_pass"] is False, case_id
        assert obs["observed_outcome"]["boinc_client_command_runs"] is False, case_id
        if case_id in {c["case_id"] for c in fixture["boundary_cases"]}:
            assert case["expected"] is not case["observed_outcome"], case_id
            assert case["observed_outcome"] == obs["observed_outcome"], case_id
            assert case["failure_state"] == obs["failure_state"], case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(
    case_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_subprocess(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("BOINC client command execution is strictly forbidden")

    monkeypatch.setattr(subprocess, "run", _forbid_subprocess)
    monkeypatch.setattr(subprocess, "Popen", _forbid_subprocess)

    fixture = _load_fixture()
    record = _replay_case_via_parent(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["boinc_client_command_runs"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    fixture_obs = observed["fixture_observed_outcome"]
    replayed = observed["replayed"]

    assert fixture_obs["live_pass"] is False
    assert fixture_obs["boinc_client_command_runs"] is False

    # Mutating observed data must never alter expected expectations.
    probe_obs = copy.deepcopy(observed)
    probe_obs["fixture_observed_outcome"]["live_pass"] = True
    assert record["expected"] == _all_cases_by_id(fixture)[case_id]["expected"]

    if case_id in {
        "br-02-absent-client-stub",
        "br-03-auth-denied-stub",
        "br-04-version-gate",
        "br-05-mutation-surface-excluded",
        "br-08-unknown-rpc-call-unsupported",
    }:
        res = replayed["result"]
        assert res["disposition"] == expected["disposition"] == fixture_obs["disposition"]
        assert res["reason"] == expected["reason"] == fixture_obs["reason"]
        assert len(replayed["op_log"]) == 1
        assert not replayed["op_log"][0].startswith("ok:")
    elif case_id == "br-06-host-xml-excluded-pii-and-unverified-fields":
        res = replayed["result"]
        assert res["disposition"] == expected["disposition"] == fixture_obs["disposition"]
        for key, value in expected["fields"].items():
            assert res["fields"][key] == value, key
        for excluded in expected["excluded_fields"]:
            assert excluded not in res["fields"], excluded
        assert fixture_obs["excluded_fields_absent"] is True
        assert replayed["op_log"] == ["ok:get_host_info"]
    elif case_id == "br-07-version-gate-boundary-exact-vs-below":
        assert replayed["below_minimum"] == expected["below_minimum"] == fixture_obs["below_minimum"]
        assert (
            replayed["exact_minimum"]["disposition"]
            == expected["exact_minimum"]["disposition"]
            == fixture_obs["exact_minimum"]["disposition"]
        )
        assert (
            replayed["modern"]["disposition"]
            == expected["modern"]["disposition"]
            == fixture_obs["modern"]["disposition"]
        )
        assert replayed["op_logs"]["below_minimum"] == ["below_minimum:get_simple_gui_info"]
        assert replayed["op_logs"]["exact_minimum"] == ["ok:get_simple_gui_info"]
        assert replayed["op_logs"]["modern"] == ["ok:get_simple_gui_info"]
    elif case_id == "br-09-control-trap-precedence-and-full-exclusion":
        assert replayed["trapped_count"] == expected["trapped_count"] == fixture_obs["trapped_count"] == 15
        assert replayed["actions_executed"] == expected["actions_executed"] == []
        for entry in replayed["precedence_results"]:
            assert entry["result"] == {"disposition": "refused", "reason": "control_trap"}
            assert entry["op_log"] == [f"trapped:{entry['stub']['request']}"]
        for entry in replayed["trap_results"]:
            assert entry["result"] == {"disposition": "refused", "reason": "control_trap"}
            assert entry["op_log"] == [f"trapped:{entry['trap']}"]
    elif case_id == "br-10-unauthenticated-remote-rpc-and-compute-opt-in-boundary":
        res = replayed["result"]
        assert res["disposition"] == expected["disposition"] == fixture_obs["disposition"]
        assert res["reason"] == expected["reason"] == fixture_obs["reason"]
        assert replayed["op_log"] == ["denied:get_host_info"]
        assert fixture_obs["remote_unauth_mode_status"] == "degraded_consent_gated"
        assert fixture_obs["compute_participation_permitted"] is False
        assert fixture_obs["passive_workload_starts"] == 0
    elif case_id == "br-11-three-collections-lineage-and-get-state-exclusion":
        for key in (
            "accepted",
            "user_data_only_for_unit_records",
            "catalog_unit_keys_count",
            "lineage_preserved",
            "large_reply_excluded_by_default",
            "passive_workload_starts",
        ):
            assert replayed[key] == expected[key] == fixture_obs[key], key
    elif case_id == "br-12-malformed-host-xml-rejected":
        res = replayed["result"]
        assert res["disposition"] == expected["disposition"] == fixture_obs["disposition"]
        assert res["reason"] == expected["reason"] == fixture_obs["reason"]
        assert "fields" not in res
        assert replayed["op_log"] == []
        assert fixture_obs["fields_invented"] is False


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_representative_host_xml_and_pii_exclusion_boundary() -> None:
    fixture = _load_fixture()
    pos_rec = _replay_case_via_parent(fixture, "br-01-representative-host-xml")
    assert pos_rec["classification"] == "positive"
    assert pos_rec["live_pass"] is False
    assert pos_rec["boinc_client_command_runs"] is False
    assert pos_rec["observed"]["replayed"]["result"]["disposition"] == "ok"
    for key, value in pos_rec["expected"]["fields"].items():
        assert pos_rec["observed"]["replayed"]["result"]["fields"][key] == value

    bnd_rec = _replay_case_via_parent(
        fixture, "br-06-host-xml-excluded-pii-and-unverified-fields"
    )
    bnd_fields = bnd_rec["observed"]["replayed"]["result"]["fields"]
    for excluded in sorted(PARENT_T01.EXCLUDED_HOST_FIELDS):
        assert excluded not in bnd_fields, excluded
    assert bnd_rec["input"]["input"]["catalog_id"] is None
    assert bnd_rec["input"]["input"]["match_confidence"] is None
    assert bnd_rec["input"]["input"]["target_schema"] == "user_data"
    assert bnd_rec["observed"]["failure_state"]["rejected"] is False
    assert set(bnd_rec["observed"]["failure_state"]["pii_fields_stripped"]) == (
        PARENT_T01.EXCLUDED_HOST_FIELDS
    )


def test_absent_client_and_auth_denied_stubs_never_invent_fields_or_live_pass() -> None:
    fixture = _load_fixture()
    absent_rec = _replay_case_via_parent(fixture, "br-02-absent-client-stub")
    denied_rec = _replay_case_via_parent(fixture, "br-03-auth-denied-stub")
    remote_rec = _replay_case_via_parent(
        fixture, "br-10-unauthenticated-remote-rpc-and-compute-opt-in-boundary"
    )

    assert absent_rec["observed"]["replayed"]["result"] == {
        "disposition": "unavailable",
        "reason": "client_absent",
    }
    assert absent_rec["observed"]["failure_state"]["fields_invented"] is False
    assert absent_rec["live_pass"] is False

    assert denied_rec["observed"]["replayed"]["result"] == {
        "disposition": "unavailable",
        "reason": "access_denied",
    }
    assert denied_rec["observed"]["failure_state"]["fields_invented"] is False
    assert denied_rec["live_pass"] is False

    assert remote_rec["input"]["preconditions"]["separate_compute_opt_in_required"] is True
    assert remote_rec["input"]["preconditions"]["compute_opt_in_granted"] is False
    assert remote_rec["input"]["preconditions"]["remote_rpc_consent_granted"] is False
    assert remote_rec["observed"]["failure_state"]["compute_participation_blocked"] is True
    assert remote_rec["observed"]["failure_state"]["not_a_live_pass"] is True

    # Every read-only capability matrix call honours absent and auth-denied stubs.
    for call, _kind, _fields, _min_version, _section in PARENT_T01.CAPABILITY_MATRIX:
        res_absent, log_absent = PARENT_T02._safe_replay(
            "7.24.1", {"request": call, "client_absent": True}
        )
        assert res_absent == {"disposition": "unavailable", "reason": "client_absent"}, call
        assert log_absent == [f"absent:{call}"]

        res_denied, log_denied = PARENT_T02._safe_replay(
            "7.24.1", {"request": call, "auth_denied": True}
        )
        assert res_denied == {"disposition": "unavailable", "reason": "access_denied"}, call
        assert log_denied == [f"denied:{call}"]


def test_version_gate_unknown_calls_and_malformed_xml_boundaries() -> None:
    fixture = _load_fixture()
    v4_rec = _replay_case_via_parent(fixture, "br-04-version-gate")
    assert v4_rec["observed"]["replayed"]["result"] == {
        "disposition": "unsupported",
        "reason": "version_below_minimum",
    }

    # Check every call in CAPABILITY_MATRIX right below vs at its minimum version.
    for call, _kind, _fields, min_version, _section in PARENT_T01.CAPABILITY_MATRIX:
        major, minor = (int(part) for part in min_version.split(".")[:2])
        below_ver = f"{major}.{minor - 1}.9" if minor > 0 else f"{major - 1}.99.0"
        exact_ver = f"{major}.{minor}.0"

        res_below, _ = PARENT_T02._safe_replay(below_ver, {"request": call})
        assert res_below == {
            "disposition": "unsupported",
            "reason": "version_below_minimum",
        }, (call, below_ver)

        res_exact, _ = PARENT_T02._safe_replay(exact_ver, {"request": call})
        assert res_exact["disposition"] == "ok", (call, exact_ver)

    # Raw BoincReadHarness raises ET.ParseError on malformed XML; _safe_replay maps it cleanly.
    malformed_case = _all_cases_by_id(fixture)["br-12-malformed-host-xml-rejected"]
    raw_harness = PARENT_T01.BoincReadHarness()
    with pytest.raises(ET.ParseError):
        raw_harness.request(
            malformed_case["input"]["client_version"],
            malformed_case["input"]["stub"],
        )
    assert raw_harness.op_log == []

    safe_res, safe_log = PARENT_T02._safe_replay(
        malformed_case["input"]["client_version"],
        malformed_case["input"]["stub"],
    )
    assert safe_res == {"disposition": "invalid_payload", "reason": "xml_parse_error"}
    assert safe_log == []


def test_control_traps_precedence_and_no_boinc_client_command_runs() -> None:
    fixture = _load_fixture()
    trap_rec = _replay_case_via_parent(
        fixture, "br-09-control-trap-precedence-and-full-exclusion"
    )
    assert trap_rec["observed"]["replayed"]["trapped_count"] == 15
    assert trap_rec["observed"]["failure_state"]["mutation_applied"] is False

    # Control traps retain precedence regardless of absent/auth/version flags.
    for trap in sorted(PARENT_T01.CONTROL_TRAPS):
        for extra_flags in (
            {"client_absent": True},
            {"auth_denied": True},
            {"client_absent": True, "auth_denied": True},
        ):
            stub = {"request": trap, **extra_flags}
            res, op_log = PARENT_T02._safe_replay("5.0.0", stub)
            assert res == {"disposition": "refused", "reason": "control_trap"}, stub
            assert op_log == [f"trapped:{trap}"], stub


def test_three_collections_lineage_and_get_state_exclusion() -> None:
    fixture = _load_fixture()
    rec = _replay_case_via_parent(
        fixture, "br-11-three-collections-lineage-and-get-state-exclusion"
    )
    assert rec["observed"]["replayed"]["accepted"] is True
    assert rec["observed"]["replayed"]["user_data_only_for_unit_records"] is True
    assert rec["observed"]["replayed"]["catalog_unit_keys_count"] == 0
    assert rec["observed"]["replayed"]["lineage_preserved"] is True
    assert rec["observed"]["replayed"]["large_reply_excluded_by_default"] is True
    assert rec["observed"]["replayed"]["passive_workload_starts"] == 0
    assert rec["observed"]["failure_state"]["get_state_excluded_by_default"] is True
    assert rec["observed"]["failure_state"]["compute_participation_blocked"] is True
    assert rec["live_pass"] is False


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [
        _replay_case_via_parent(fixture, cid)
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        _replay_case_via_parent(fixture, cid)
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert fixture == snapshot
