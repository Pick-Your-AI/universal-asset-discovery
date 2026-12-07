"""Failure and boundary contract replay tests for UAD-E01-WP11-T02-ST01 (#259).

Replays every negative and boundary osquery-research case in
`tests/fixtures/planning/e01/osquery-research.json` against the parent T01
contract module (`docs/planning/e01/test_e01_osquery_research.py`), parent
contract doc (`docs/planning/e01/osquery-research.md`), and parent T02
contract suite (`tests/contracts/test_e01_wp11_t02_osquery_research.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`).
- Explicit dispositions for tables unavailable per OS (`unavailable_per_os`),
  unavailable per privilege (`unavailable_per_privilege`), or unapproved
  (`unsupported`), proving unsupported is never an empty inventory entry.
- Privilege monotonicity (`user < admin < root`) across `scheduled_tasks`,
  `process_memory_map`, and the full 12-table approved map.
- Static allowlist enforcement (whitespace-normalized verbatim match allowed;
  unapproved columns and script/shell/command/exec statements refused).
- Three-collections architectural isolation (`user_data` vs
  `hardware_catalog` / `software_catalog`), preserved raw payload lineage,
  explicit unverified fields, and separate compute opt-in gating.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "osquery-research.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "osquery-research.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_osquery_research.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp11_t02_osquery_research.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp11_t02_st01_parent_t01_osquery_research"
T02_SYS_MODULE_KEY = "uad_e01_wp11_t02_st01_parent_t02_osquery_research"

CORE_NEGATIVE_CASE_IDS = (
    "OSQ-002-TABLE-UNAVAILABLE-PER-OS",
    "OSQ-003-PRIVILEGE-GATE",
    "OSQ-005-UNSUPPORTED-IS-NOT-EMPTY-INVENTORY",
    "OSQ-007-NON-ALLOWLISTED-QUERY-REFUSED",
    "OSQ-008-NO-SCRIPTS-OR-SHELL",
)

BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "OSQ-009-SCHEDULED-TASKS-PRIVILEGE-GATE-REFUSED",
    "OSQ-011-CROSS-OS-UNAVAILABLE-MATRIX-EXPLICIT",
    "OSQ-012-PRIVILEGE-MONOTONICITY-BOUNDARY",
    "OSQ-013-UNAPPROVED-COLUMN-AND-SHELL-QUERY-REFUSED",
    "OSQ-014-ALLOWLISTED-WHITESPACE-NORMALIZATION-BOUNDARY",
    "OSQ-015-UNSUPPORTED-NEVER-EMPTY-INVENTORY-BATCH",
    "OSQ-016-THREE-COLLECTIONS-AND-PASSIVE-OPT-IN-BOUNDARY",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *CORE_NEGATIVE_CASE_IDS,
    *BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS,
)

ALL_BOUNDARY_CASE_IDS = (
    "OSQ-009-SCHEDULED-TASKS-PRIVILEGE-GATE-REFUSED",
    "OSQ-010-SCHEDULED-TASKS-ADMIN-AND-ROOT-PASS",
    "OSQ-011-CROSS-OS-UNAVAILABLE-MATRIX-EXPLICIT",
    "OSQ-012-PRIVILEGE-MONOTONICITY-BOUNDARY",
    "OSQ-013-UNAPPROVED-COLUMN-AND-SHELL-QUERY-REFUSED",
    "OSQ-014-ALLOWLISTED-WHITESPACE-NORMALIZATION-BOUNDARY",
    "OSQ-015-UNSUPPORTED-NEVER-EMPTY-INVENTORY-BATCH",
    "OSQ-016-THREE-COLLECTIONS-AND-PASSIVE-OPT-IN-BOUNDARY",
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
        "token",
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
    assert module_key.startswith("uad_e01_wp11_t02_st01_")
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
    combined: dict[str, dict[str, Any]] = {}
    for case in fixture["cases"]:
        combined[case["case_id"]] = case
    for case in fixture["boundary_cases"]:
        combined[case["case_id"]] = case
    return combined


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


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one osquery-research case against PARENT_T01 and return separate input/expected/observed."""
    case = _cases_by_id(fixture)[case_id]
    obs_entry = _observations_by_id(fixture)[case_id]
    replayed: dict[str, Any] = {}

    if case_id in {
        "OSQ-002-TABLE-UNAVAILABLE-PER-OS",
        "OSQ-003-PRIVILEGE-GATE",
        "OSQ-005-UNSUPPORTED-IS-NOT-EMPTY-INVENTORY",
    }:
        q = case["query"]
        res = PARENT_T01.resolve_table(fixture, q["table"], q["platform"], q["privilege"])
        replayed = {
            "disposition": res["disposition"],
            "record": copy.deepcopy(res["record"]),
            "record_present": res["record"] is not None,
            "record_non_empty": isinstance(res["record"], dict) and len(res["record"]) > 0,
        }
    elif case_id == "OSQ-007-NON-ALLOWLISTED-QUERY-REFUSED":
        res = PARENT_T01.check_query(fixture, case["query_sql"])
        replayed = {
            "disposition": res["disposition"],
            "query_id": res["query_id"],
        }
    elif case_id == "OSQ-008-NO-SCRIPTS-OR-SHELL":
        forbidden_hits: list[tuple[str, str]] = []
        for table, entry in fixture["tables"].items():
            for col in entry["columns"]:
                lowered = col.lower()
                if any(tok in lowered for tok in PARENT_T01.FORBIDDEN_COLUMN_TOKENS):
                    forbidden_hits.append((table, col))
        sql_hits: list[str] = []
        for allow_entry in fixture["allowlisted_queries"]:
            lowered_sql = allow_entry["sql"].lower()
            if any(tok in lowered_sql for tok in PARENT_T01.FORBIDDEN_COLUMN_TOKENS):
                sql_hits.append(allow_entry["query_id"])
        replayed = {
            "forbidden_columns_absent": list(PARENT_T01.FORBIDDEN_COLUMN_TOKENS),
            "forbidden_column_hits": forbidden_hits,
            "no_script_statements": len(forbidden_hits) == 0 and len(sql_hits) == 0,
            "script_sql_hits": sql_hits,
        }
    elif case_id == "OSQ-009-SCHEDULED-TASKS-PRIVILEGE-GATE-REFUSED":
        inp = case["input"]
        res = PARENT_T01.resolve_table(fixture, inp["table"], inp["platform"], inp["privilege"])
        replayed = {
            "disposition": res["disposition"],
            "required_privilege": res["record"].get("required_privilege"),
            "record_present": res["record"] is not None,
            "record_non_empty": isinstance(res["record"], dict) and len(res["record"]) > 0,
            "record": copy.deepcopy(res["record"]),
        }
    elif case_id == "OSQ-010-SCHEDULED-TASKS-ADMIN-AND-ROOT-PASS":
        probe_results = [
            PARENT_T01.resolve_table(fixture, p["table"], p["platform"], p["privilege"])
            for p in case["input"]["probes"]
        ]
        replayed = {
            "dispositions": [r["disposition"] for r in probe_results],
            "columns": copy.deepcopy(probe_results[0]["record"]["columns"]),
            "all_columns_equal": all(
                r["record"]["columns"] == probe_results[0]["record"]["columns"]
                for r in probe_results
            ),
        }
    elif case_id == "OSQ-011-CROSS-OS-UNAVAILABLE-MATRIX-EXPLICIT":
        probes = case["input"]["probes"]
        probe_results = [
            PARENT_T01.resolve_table(fixture, p["table"], p["platform"], p["privilege"])
            for p in probes
        ]
        dispositions = {r["disposition"] for r in probe_results}
        replayed = {
            "all_disposition": next(iter(dispositions)) if len(dispositions) == 1 else "mixed",
            "probe_count": len(probe_results),
            "all_records_non_empty": all(
                isinstance(r["record"], dict) and len(r["record"]) > 0 for r in probe_results
            ),
            "empty_inventory_collapsed": any(
                not isinstance(r["record"], dict) or not r["record"] for r in probe_results
            ),
            "records": [copy.deepcopy(r["record"]) for r in probe_results],
        }
    elif case_id == "OSQ-012-PRIVILEGE-MONOTONICITY-BOUNDARY":
        admin_p = case["input"]["admin_probe"]
        root_p = case["input"]["root_probe"]
        admin_res = PARENT_T01.resolve_table(
            fixture, admin_p["table"], admin_p["platform"], admin_p["privilege"]
        )
        root_res = PARENT_T01.resolve_table(
            fixture, root_p["table"], root_p["platform"], root_p["privilege"]
        )
        replayed = {
            "admin_disposition": admin_res["disposition"],
            "admin_required_privilege": admin_res["record"].get("required_privilege"),
            "root_disposition": root_res["disposition"],
            "root_columns": copy.deepcopy(root_res["record"].get("columns")),
        }
    elif case_id == "OSQ-013-UNAPPROVED-COLUMN-AND-SHELL-QUERY-REFUSED":
        query_results = [PARENT_T01.check_query(fixture, sql) for sql in case["input"]["queries"]]
        dispositions = {r["disposition"] for r in query_results}
        replayed = {
            "all_disposition": next(iter(dispositions)) if len(dispositions) == 1 else "mixed",
            "query_ids": [r["query_id"] for r in query_results],
            "executed": any(r["disposition"] == "allowed" for r in query_results),
        }
    elif case_id == "OSQ-014-ALLOWLISTED-WHITESPACE-NORMALIZATION-BOUNDARY":
        norm_res = PARENT_T01.check_query(fixture, case["input"]["normalized_match_sql"])
        extra_res = PARENT_T01.check_query(fixture, case["input"]["extra_column_sql"])
        replayed = {
            "normalized_disposition": norm_res["disposition"],
            "normalized_query_id": norm_res["query_id"],
            "extra_column_disposition": extra_res["disposition"],
            "extra_column_query_id": extra_res["query_id"],
        }
    elif case_id == "OSQ-015-UNSUPPORTED-NEVER-EMPTY-INVENTORY-BATCH":
        batch_results = [
            PARENT_T01.resolve_table(fixture, item["table"], item["platform"], item["privilege"])
            for item in case["input"]["batch"]
        ]
        empty_count = sum(
            1 for r in batch_results if not isinstance(r["record"], dict) or not r["record"]
        )
        replayed = {
            "dispositions": [r["disposition"] for r in batch_results],
            "inventory_records_count": len(batch_results),
            "unsupported_or_unavailable_count": sum(
                1 for r in batch_results if r["disposition"] != "available"
            ),
            "empty_records_count": empty_count,
            "empty_inventory_collapsed": empty_count > 0,
        }
    elif case_id == "OSQ-016-THREE-COLLECTIONS-AND-PASSIVE-OPT-IN-BOUNDARY":
        inp = case["input"]
        obs = inp["synthetic_observation"]
        table_res = PARENT_T01.resolve_table(
            fixture, obs["table"], obs["platform"], obs["privilege"]
        )
        replayed = {
            "accepted": table_res["disposition"] == "available",
            "user_data_only_for_unit_records": (
                inp["target_observation_schema"] == "user_data"
                and set(inp["catalog_schemas"]) == {"hardware_catalog", "software_catalog"}
                and len(inp["unit_keys_in_catalog"]) == 0
            ),
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "lineage_preserved": obs["raw_payload_lineage_preserved"] is True,
            "unverified_fields_explicit": (
                obs["catalog_id"] is None
                and obs["match_confidence"] is None
                and obs["verification_status"] == "unverified"
            ),
            "passive_workload_starts": 0 if not inp["compute_opt_in"] else 1,
        }
    else:
        raise AssertionError(f"Unhandled case_id: {case_id}")

    return {
        "case_id": case_id,
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": copy.deepcopy(case.get("input") or case.get("query") or obs_entry["input_preconditions"]),
        "expected": copy.deepcopy(obs_entry["expected_outcome"]),
        "failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp11_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp11_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("PRIVILEGE_ORDER", "FORBIDDEN_COLUMN_TOKENS", "resolve_table", "check_query"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in (
        "test_fixture_metadata_preconditions_and_synthetic_safety",
        "test_exhaustive_table_platform_privilege_matrix_never_empty",
        "test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_collection_isolation() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "osquery-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["pinned_schema_revision"] == "5.18.1"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E01-WP11-T02"
    assert fixture["issue"] == 218
    assert fixture["subtask"] == {"id": "UAD-E01-WP11-T02-ST01", "issue": 259}

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["execution_mode"] == "static_allowlist_only"
    assert pre["privilege_order"] == PARENT_T01.PRIVILEGE_ORDER
    assert tuple(pre["forbidden_column_tokens"]) == PARENT_T01.FORBIDDEN_COLUMN_TOKENS

    ev = fixture["acceptance_evidence"]
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True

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
    osq_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
    for rule_token in (
        "unavailable_per_os",
        "unavailable_per_privilege",
        "unsupported",
        "query_not_allowlisted",
        "5.18.1",
    ):
        assert rule_token in osq_doc, rule_token


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    observations = _observations_by_id(fixture)

    assert tuple(c["case_id"] for c in fixture["boundary_cases"]) == ALL_BOUNDARY_CASE_IDS
    assert set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS) <= set(cases)
    assert set(cases) == set(observations)

    discovered_neg_or_boundary = tuple(
        c["case_id"]
        for c in (*fixture["cases"], *fixture["boundary_cases"])
        if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_neg_or_boundary == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        obs = observations[case_id]
        assert obs["classification"] == case["kind"], case_id
        assert isinstance(obs["input_preconditions"], dict) and obs["input_preconditions"], case_id
        assert isinstance(obs["expected_outcome"], dict) and obs["expected_outcome"], case_id
        assert isinstance(obs["failure_state"], dict) and obs["failure_state"], case_id
        assert isinstance(obs["observed_outcome"], dict) and obs["observed_outcome"], case_id
        assert obs["expected_outcome"] is not obs["observed_outcome"], case_id
        assert obs["observed_outcome"]["live_pass"] is False, case_id
        if "expected" in case:
            assert obs["expected_outcome"] == case["expected"], case_id
        if "observed_outcome" in case:
            assert obs["observed_outcome"] == case["observed_outcome"], case_id
            assert case["expected"] is not case["observed_outcome"], case_id
            assert case["observed_outcome"]["live_pass"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    for key, expected_val in expected.items():
        assert replayed[key] == expected_val, (case_id, key)
        assert fixture_observed[key] == expected_val, (case_id, key)

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["mutated"] = True
    assert record["expected"] == _observations_by_id(fixture)[case_id]["expected_outcome"]


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_unavailable_per_os_and_unsupported_never_empty_inventory() -> None:
    fixture = _load_fixture()

    # Core T01 negative cases: OSQ-002 (unavailable_per_os) and OSQ-005 (unsupported).
    os_rec = _replay_case(fixture, "OSQ-002-TABLE-UNAVAILABLE-PER-OS")
    assert os_rec["observed"]["replayed"]["disposition"] == "unavailable_per_os"
    assert os_rec["observed"]["replayed"]["record"] == {
        "table": "filevault_status",
        "platforms": ["darwin"],
    }
    assert os_rec["failure_state"]["empty_inventory_returned"] is False

    unsup_rec = _replay_case(fixture, "OSQ-005-UNSUPPORTED-IS-NOT-EMPTY-INVENTORY")
    assert unsup_rec["observed"]["replayed"]["disposition"] == "unsupported"
    assert unsup_rec["observed"]["replayed"]["record"] == {
        "table": "user_events",
        "reason": "not_in_approved_map",
    }
    assert unsup_rec["failure_state"]["empty_inventory_returned"] is False

    # T02 cross-OS unavailable matrix (OSQ-011) and mixed batch (OSQ-015).
    matrix_rec = _replay_case(fixture, "OSQ-011-CROSS-OS-UNAVAILABLE-MATRIX-EXPLICIT")
    assert matrix_rec["observed"]["replayed"]["all_disposition"] == "unavailable_per_os"
    assert matrix_rec["observed"]["replayed"]["probe_count"] == 6
    assert matrix_rec["observed"]["replayed"]["all_records_non_empty"] is True
    assert matrix_rec["observed"]["replayed"]["empty_inventory_collapsed"] is False

    batch_rec = _replay_case(fixture, "OSQ-015-UNSUPPORTED-NEVER-EMPTY-INVENTORY-BATCH")
    assert batch_rec["observed"]["replayed"]["empty_records_count"] == 0
    assert batch_rec["observed"]["replayed"]["empty_inventory_collapsed"] is False

    # Additional synthetic unsupported platforms and unapproved tables never return empty records.
    for platform in ("freebsd", "android", "ios", "solaris"):
        for table in fixture["tables"]:
            res = PARENT_T01.resolve_table(fixture, table, platform, "root")
            assert res["disposition"] == "unavailable_per_os"
            assert isinstance(res["record"], dict) and res["record"]
    for bad_table in ("user_events", "shell_history", "synthetic_unapproved_table"):
        for platform in ("darwin", "linux", "windows", "freebsd"):
            res = PARENT_T01.resolve_table(fixture, bad_table, platform, "root")
            assert res["disposition"] == "unsupported"
            assert res["record"] == {"table": bad_table, "reason": "not_in_approved_map"}


def test_privilege_gates_and_monotonicity_across_os_and_tables() -> None:
    fixture = _load_fixture()

    # Core T01 OSQ-003 (process_memory_map under user) vs T02 OSQ-009 / OSQ-010 / OSQ-012.
    core_priv = _replay_case(fixture, "OSQ-003-PRIVILEGE-GATE")
    assert core_priv["observed"]["replayed"]["disposition"] == "unavailable_per_privilege"
    assert core_priv["observed"]["replayed"]["record"]["required_privilege"] == "root"

    sched_refused = _replay_case(fixture, "OSQ-009-SCHEDULED-TASKS-PRIVILEGE-GATE-REFUSED")
    assert sched_refused["observed"]["replayed"]["disposition"] == "unavailable_per_privilege"
    assert sched_refused["observed"]["replayed"]["required_privilege"] == "admin"
    assert sched_refused["live_pass"] is False

    sched_pass = _replay_case(fixture, "OSQ-010-SCHEDULED-TASKS-ADMIN-AND-ROOT-PASS")
    assert sched_pass["observed"]["replayed"]["dispositions"] == ["available", "available"]
    assert sched_pass["observed"]["replayed"]["columns"] == ["name", "action"]
    assert sched_pass["live_pass"] is False

    mono_rec = _replay_case(fixture, "OSQ-012-PRIVILEGE-MONOTONICITY-BOUNDARY")
    assert mono_rec["observed"]["replayed"]["admin_disposition"] == "unavailable_per_privilege"
    assert mono_rec["observed"]["replayed"]["admin_required_privilege"] == "root"
    assert mono_rec["observed"]["replayed"]["root_disposition"] == "available"
    assert mono_rec["observed"]["replayed"]["root_columns"] == ["pid", "path"]

    # Monotonicity across every table in the approved map: once available at privilege p,
    # any higher privilege p' >= p on a supported OS stays available.
    privs = ("user", "admin", "root")
    for table, entry in fixture["tables"].items():
        for platform in entry["platforms"]:
            seen_available = False
            for priv in privs:
                res = PARENT_T01.resolve_table(fixture, table, platform, priv)
                if seen_available:
                    assert res["disposition"] == "available", (table, platform, priv)
                if res["disposition"] == "available":
                    seen_available = True
            assert seen_available, (table, platform)


def test_allowlist_whitespace_boundary_and_shell_or_unapproved_refusals() -> None:
    fixture = _load_fixture()

    core_refused = _replay_case(fixture, "OSQ-007-NON-ALLOWLISTED-QUERY-REFUSED")
    assert core_refused["observed"]["replayed"]["disposition"] == "query_not_allowlisted"
    assert core_refused["observed"]["replayed"]["query_id"] is None

    no_shell = _replay_case(fixture, "OSQ-008-NO-SCRIPTS-OR-SHELL")
    assert no_shell["observed"]["replayed"]["forbidden_column_hits"] == []
    assert no_shell["observed"]["replayed"]["script_sql_hits"] == []
    assert no_shell["observed"]["replayed"]["no_script_statements"] is True

    shell_refused = _replay_case(fixture, "OSQ-013-UNAPPROVED-COLUMN-AND-SHELL-QUERY-REFUSED")
    assert shell_refused["observed"]["replayed"]["all_disposition"] == "query_not_allowlisted"
    assert shell_refused["observed"]["replayed"]["query_ids"] == [None, None, None, None]
    assert shell_refused["observed"]["replayed"]["executed"] is False

    ws_boundary = _replay_case(fixture, "OSQ-014-ALLOWLISTED-WHITESPACE-NORMALIZATION-BOUNDARY")
    assert ws_boundary["observed"]["replayed"]["normalized_disposition"] == "allowed"
    assert ws_boundary["observed"]["replayed"]["normalized_query_id"] == "OSQ-OSVERSION"
    assert ws_boundary["observed"]["replayed"]["extra_column_disposition"] == "query_not_allowlisted"
    assert ws_boundary["observed"]["replayed"]["extra_column_query_id"] is None

    # Trailing semicolon omission or extra whitespace/tokens outside normalization is refused.
    assert PARENT_T01.check_query(fixture, "SELECT name, version FROM os_version")["disposition"] == (
        "query_not_allowlisted"
    )
    assert PARENT_T01.check_query(fixture, "SELECT * FROM os_version;")["disposition"] == (
        "query_not_allowlisted"
    )


def test_three_collections_lineage_unverified_fields_and_passive_opt_in() -> None:
    fixture = _load_fixture()
    rec = _replay_case(fixture, "OSQ-016-THREE-COLLECTIONS-AND-PASSIVE-OPT-IN-BOUNDARY")

    assert rec["observed"]["replayed"]["accepted"] is True
    assert rec["observed"]["replayed"]["user_data_only_for_unit_records"] is True
    assert rec["observed"]["replayed"]["catalog_unit_keys_count"] == 0
    assert rec["observed"]["replayed"]["lineage_preserved"] is True
    assert rec["observed"]["replayed"]["unverified_fields_explicit"] is True
    assert rec["observed"]["replayed"]["passive_workload_starts"] == 0
    assert rec["failure_state"]["compute_participation_blocked"] is True
    assert rec["failure_state"]["reason"] == "separate_compute_opt_in_required"
    assert rec["live_pass"] is False


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot
