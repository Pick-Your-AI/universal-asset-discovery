"""Offline contract tests for UAD-E01-WP11-T02 (#218) and UAD-E01-WP11-T02-ST01 (#259).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/osquery-research.json` against the osquery
research contract (`docs/planning/e01/osquery-research.md` and parent module
`docs/planning/e01/test_e01_osquery_research.py`):
- Preserved T01 versioned table/column map (pinned schema revision 5.18.1),
  3 allowlisted static queries, and 8 core cases
- Explicit dispositions for tables unavailable per OS (`unavailable_per_os`),
  unavailable per privilege (`unavailable_per_privilege`), or unapproved
  (`unsupported`), proving unsupported is never an empty inventory entry
- Privilege monotonicity (`user < admin < root`) across `scheduled_tasks` and
  `process_memory_map`
- Static allowlist enforcement (whitespace-normalized verbatim match allowed;
  unapproved columns and script/shell/command/exec statements refused)
- Architectural boundaries (PostgreSQL three collections: user_data,
  hardware_catalog, software_catalog; preserved raw payload lineage; explicit
  unverified fields; separate compute opt-in)
- Separate recording of input preconditions, expected outcomes, failure states,
  and observed outcomes with `live_pass=False` and zero telemetry/credentials

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "osquery-research.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "osquery-research.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_osquery_research.py"

_FORBIDDEN_SECRET_PATTERNS = (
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
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp11_t01_osquery_research"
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
    assert fixture["fixture_id"] == "osquery-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["pinned_schema_revision"] == "5.18.1"
    assert fixture["schema_url"] == "https://osquery.io/schema/"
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
    assert pre["supported_platforms"] == ["darwin", "linux", "windows"]
    assert pre["privilege_order"] == t01.PRIVILEGE_ORDER
    assert tuple(pre["forbidden_column_tokens"]) == t01.FORBIDDEN_COLUMN_TOKENS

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

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_endpoint_osqueryd_probe"] == "unsupported_offline_only"
    assert "unavailable_per_os" in unsupported["filevault_status_on_linux"]
    assert "unavailable_per_os" in unsupported["scheduled_tasks_on_darwin"]
    assert "unavailable_per_os" in unsupported["freebsd_platform"]
    assert "unavailable_per_privilege" in unsupported["scheduled_tasks_under_user_privilege"]
    assert "unavailable_per_privilege" in unsupported["process_memory_map_under_user_privilege"]
    assert "unsupported" in unsupported["user_events_unapproved_table"]
    assert "query_not_allowlisted" in unsupported["arbitrary_or_shell_queries"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", raw_text, re.IGNORECASE
    )

    dict_keys = _collect_keys(fixture)
    assert dict_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        dict_keys & _FORBIDDEN_TELEMETRY_KEYS
    )


# ------------------------------------------------------------------ T01 preservation & doc sync


def test_t01_tables_queries_and_core_cases_preserved_and_doc_synced() -> None:
    fixture = _load_fixture()
    assert len(fixture["tables"]) == 12
    assert len(fixture["allowlisted_queries"]) == 3
    assert len(fixture["cases"]) == 8

    doc = DOC_PATH.read_text(encoding="utf-8")
    assert fixture["pinned_schema_revision"] in doc
    tables_block = doc.split("<!-- BEGIN tables -->", 1)[1].split("<!-- END tables -->", 1)[0]
    for table, entry in fixture["tables"].items():
        assert table in tables_block, table
        assert entry["platforms"], table
        assert entry["columns"], table
        assert entry["privilege"] in t01.PRIVILEGE_ORDER, table
        for col in entry["columns"]:
            assert col in tables_block, (table, col)
            lowered = col.lower()
            assert not any(tok in lowered for tok in t01.FORBIDDEN_COLUMN_TOKENS), (table, col)

    # Re-verify every T01 core case via parent helpers.
    for case in fixture["cases"]:
        cid = case["case_id"]
        if cid == "OSQ-001-VERSIONED-MAP-PRESENT":
            assert fixture["pinned_schema_revision"] == case["expected"]["pinned_schema_revision"]
            assert len(fixture["tables"]) == case["expected"]["table_count"]
        elif cid in {
            "OSQ-002-TABLE-UNAVAILABLE-PER-OS",
            "OSQ-003-PRIVILEGE-GATE",
            "OSQ-004-PRIVILEGE-GATE-PASSES",
            "OSQ-005-UNSUPPORTED-IS-NOT-EMPTY-INVENTORY",
        }:
            q = case["query"]
            res = t01.resolve_table(fixture, q["table"], q["platform"], q["privilege"])
            assert res["disposition"] == case["expected"]["disposition"]
            assert isinstance(res["record"], dict) and res["record"], cid
        elif cid in {
            "OSQ-006-ALLOWLISTED-QUERY-RUNS",
            "OSQ-007-NON-ALLOWLISTED-QUERY-REFUSED",
        }:
            res = t01.check_query(fixture, case["query_sql"])
            assert res["disposition"] == case["expected"]["disposition"]
            if "query_id" in case["expected"]:
                assert res["query_id"] == case["expected"]["query_id"]


def test_exhaustive_table_platform_privilege_matrix_never_empty() -> None:
    fixture = _load_fixture()
    platforms = ("darwin", "linux", "windows", "freebsd")
    privileges = ("user", "admin", "root")

    for table, entry in fixture["tables"].items():
        for platform in platforms:
            for privilege in privileges:
                res = t01.resolve_table(fixture, table, platform, privilege)
                assert res is not None
                assert isinstance(res["record"], dict) and res["record"], (table, platform, privilege)
                if platform not in entry["platforms"]:
                    assert res["disposition"] == "unavailable_per_os"
                elif t01.PRIVILEGE_ORDER[privilege] < t01.PRIVILEGE_ORDER[entry["privilege"]]:
                    assert res["disposition"] == "unavailable_per_privilege"
                else:
                    assert res["disposition"] == "available"
                    assert res["record"]["columns"] == entry["columns"]


# ------------------------------------------------------------------ T02 negative & boundary cases


def test_boundary_case_scheduled_tasks_admin_privilege_gate_and_pass() -> None:
    fixture = _load_fixture()

    refused_case = _boundary_case(fixture, "OSQ-009-SCHEDULED-TASKS-PRIVILEGE-GATE-REFUSED")
    refused = t01.resolve_table(
        fixture,
        refused_case["input"]["table"],
        refused_case["input"]["platform"],
        refused_case["input"]["privilege"],
    )
    assert refused["disposition"] == refused_case["expected"]["disposition"] == "unavailable_per_privilege"
    assert refused["record"]["required_privilege"] == refused_case["expected"]["required_privilege"] == "admin"
    assert bool(refused["record"]) is refused_case["expected"]["record_non_empty"] is True
    assert refused_case["failure_state"]["empty_inventory_returned"] is False
    assert refused_case["observed_outcome"]["live_pass"] is False

    passed_case = _boundary_case(fixture, "OSQ-010-SCHEDULED-TASKS-ADMIN-AND-ROOT-PASS")
    dispositions = []
    for probe in passed_case["input"]["probes"]:
        res = t01.resolve_table(fixture, probe["table"], probe["platform"], probe["privilege"])
        dispositions.append(res["disposition"])
        assert res["record"]["columns"] == passed_case["expected"]["columns"]
    assert dispositions == passed_case["expected"]["dispositions"] == ["available", "available"]
    assert passed_case["observed_outcome"]["dispositions"] == dispositions
    assert passed_case["observed_outcome"]["live_pass"] is False


def test_boundary_case_cross_os_unavailable_matrix_is_explicit() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "OSQ-011-CROSS-OS-UNAVAILABLE-MATRIX-EXPLICIT")

    probes = case["input"]["probes"]
    assert len(probes) == case["expected"]["probe_count"] == 6

    records = []
    for probe in probes:
        res = t01.resolve_table(fixture, probe["table"], probe["platform"], probe["privilege"])
        assert res["disposition"] == case["expected"]["all_disposition"] == "unavailable_per_os"
        assert isinstance(res["record"], dict) and res["record"]
        assert res["record"]["table"] == probe["table"]
        assert res["record"]["platforms"] == fixture["tables"][probe["table"]]["platforms"]
        records.append(res["record"])

    assert len(records) == 6
    assert case["expected"]["empty_inventory_collapsed"] is False
    assert case["failure_state"]["empty_records"] == 0
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_privilege_monotonicity_admin_vs_root() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "OSQ-012-PRIVILEGE-MONOTONICITY-BOUNDARY")

    admin_res = t01.resolve_table(
        fixture,
        case["input"]["admin_probe"]["table"],
        case["input"]["admin_probe"]["platform"],
        case["input"]["admin_probe"]["privilege"],
    )
    root_res = t01.resolve_table(
        fixture,
        case["input"]["root_probe"]["table"],
        case["input"]["root_probe"]["platform"],
        case["input"]["root_probe"]["privilege"],
    )

    assert admin_res["disposition"] == case["expected"]["admin_disposition"] == "unavailable_per_privilege"
    assert admin_res["record"]["required_privilege"] == case["expected"]["admin_required_privilege"] == "root"
    assert root_res["disposition"] == case["expected"]["root_disposition"] == "available"
    assert root_res["record"]["columns"] == case["expected"]["root_columns"]
    assert case["failure_state"]["admin_rejected"] is True
    assert case["failure_state"]["root_rejected"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_unapproved_columns_and_shell_queries_refused() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "OSQ-013-UNAPPROVED-COLUMN-AND-SHELL-QUERY-REFUSED")

    results = [t01.check_query(fixture, sql) for sql in case["input"]["queries"]]
    assert all(r["disposition"] == case["expected"]["all_disposition"] == "query_not_allowlisted" for r in results)
    assert [r["query_id"] for r in results] == case["expected"]["query_ids"] == [None, None, None, None]
    assert case["expected"]["executed"] is False
    assert case["failure_state"]["rejected"] is True
    assert case["failure_state"]["script_or_shell_executed"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_allowlisted_whitespace_normalization() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "OSQ-014-ALLOWLISTED-WHITESPACE-NORMALIZATION-BOUNDARY")

    allowed = t01.check_query(fixture, case["input"]["normalized_match_sql"])
    refused = t01.check_query(fixture, case["input"]["extra_column_sql"])

    assert allowed["disposition"] == case["expected"]["normalized_disposition"] == "allowed"
    assert allowed["query_id"] == case["expected"]["normalized_query_id"] == "OSQ-OSVERSION"
    assert refused["disposition"] == case["expected"]["extra_column_disposition"] == "query_not_allowlisted"
    assert refused["query_id"] is case["expected"]["extra_column_query_id"] is None
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_unsupported_is_never_empty_inventory_in_batch() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "OSQ-015-UNSUPPORTED-NEVER-EMPTY-INVENTORY-BATCH")

    results = [
        t01.resolve_table(fixture, item["table"], item["platform"], item["privilege"])
        for item in case["input"]["batch"]
    ]
    dispositions = [r["disposition"] for r in results]
    assert dispositions == case["expected"]["dispositions"]
    assert len(results) == case["expected"]["inventory_records_count"] == 5

    non_available = [r for r in results if r["disposition"] != "available"]
    assert len(non_available) == case["expected"]["unsupported_or_unavailable_count"] == 4
    empty_records = [r for r in results if not isinstance(r["record"], dict) or not r["record"]]
    assert len(empty_records) == case["expected"]["empty_records_count"] == 0
    assert case["expected"]["empty_inventory_collapsed"] is False
    assert case["failure_state"]["silent_drops"] == 0
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_three_collections_and_passive_opt_in() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "OSQ-016-THREE-COLLECTIONS-AND-PASSIVE-OPT-IN-BOUNDARY")

    assert case["preconditions"]["separate_compute_opt_in_required"] is True
    assert case["preconditions"]["compute_opt_in_granted"] is False

    obs = case["input"]["synthetic_observation"]
    assert obs["source_id"] == "osquery"
    assert "synthetic" in obs["source_record_id"]
    assert "synthetic" in obs["device_id"]
    assert obs["raw_payload_lineage_preserved"] is True
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["verification_status"] == "unverified"

    assert case["input"]["target_observation_schema"] == "user_data"
    assert case["input"]["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert case["input"]["unit_keys_in_catalog"] == []
    assert case["input"]["compute_opt_in"] is False

    assert case["expected"]["passive_workload_starts"] == 0
    assert case["observed_outcome"]["user_data_only_for_unit_records"] is True
    assert case["observed_outcome"]["catalog_unit_keys_count"] == 0
    assert case["observed_outcome"]["live_pass"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E01-WP11-T02"
    assert ev["issue"] == 218
    assert ev["subtask"] == {"id": "UAD-E01-WP11-T02-ST01", "issue": 259}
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

    core_ids = [c["case_id"] for c in fixture["cases"]]
    boundary_ids = [c["case_id"] for c in fixture["boundary_cases"]]
    all_ids = core_ids + boundary_ids
    assert len(all_ids) == len(set(all_ids)), "duplicate case_id across fixture"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(all_ids)

    boundary_by_id = {c["case_id"]: c for c in fixture["boundary_cases"]}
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
        if obs["case_id"] in boundary_by_id:
            bc = boundary_by_id[obs["case_id"]]
            assert obs["expected_outcome"] == bc["expected"], obs["case_id"]
