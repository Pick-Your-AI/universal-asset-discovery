"""Failure and boundary contract replay tests for UAD-E02-WP03-T02-ST01 (#269).

Replays every negative and boundary case in
`tests/fixtures/planning/e02/user-data.json` against the real `user_data`
collection model (`schemas/user-data/user-data-collection-model/user_data_model.py`,
`model.json`, and `user_data.sql`), the parent T01 test suite
(`schemas/user-data/user-data-collection-model/test_user_data_model.py`), and
the parent T02 contract suite (`tests/contracts/test_e02_wp03_t02_user_data.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`, never a live pass).
- Rejection of cross-tenant device/member associations and cross-tenant consent
  supersedes via composite `(tenant_id, ...)` foreign keys, plus global
  `device_id` uniqueness across tenants.
- Rejection of destructive `consent_event` `UPDATE`/`DELETE` via append-only
  triggers (and static verification of PostgreSQL `BEFORE UPDATE OR DELETE` and
  `BEFORE TRUNCATE` triggers).
- Boundary enforcement for separate `compute_participation` opt-in (never
  implied by `passive_discovery`), consent purpose/decision allowlists,
  explicit unverified catalog fields (`software_catalog_id` vs
  `match_confidence` in `[0.0, 1.0]`), preserved `raw_value` source lineage,
  valid `[effective_from, effective_to)` windows, and strict isolation from
  `hardware_catalog` and `software_catalog` (no cross-schema foreign keys).
- Explicit identification of unsupported live PostgreSQL 16 execution, roles,
  grants, RLS, and live device/user telemetry (`refused=True`,
  `live_pass=False`).

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "user-data.json"
MODEL_DIR = ROOT / "schemas" / "user-data" / "user-data-collection-model"
MODEL_MODULE_PATH = MODEL_DIR / "user_data_model.py"
PARENT_T01_TEST_PATH = MODEL_DIR / "test_user_data_model.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp03_t02_user_data.py"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "user-data.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP03-T02-ST01.md"

MODEL_SYS_MODULE_KEY = "uad_e02_wp03_t02_st01_user_data_model"
T01_TEST_SYS_MODULE_KEY = "uad_e02_wp03_t02_st01_parent_t01_test_user_data"
T02_SYS_MODULE_KEY = "uad_e02_wp03_t02_st01_parent_t02_user_data"

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
MEMBER_A = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
MEMBER_B = "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453"
DEVICE_A = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
DEVICE_B = "9b07e4d6-2a81-4f35-86c0-e3d1f5a2c978"
SOURCE_ID = "4b2e9d07-81c3-4a6f-b5e8-0c7d3f19a246"
CATALOG_ID = "0d6a2f84-b937-4e15-8c40-a7f3e21b9c65"

CORE_NEGATIVE_AND_BOUNDARY_IDS = (
    "unmatched-installation-kept-explicit",
    "negative-cross-tenant-association-device",
    "negative-cross-tenant-association-member",
    "negative-destructive-consent-update",
    "negative-destructive-consent-delete",
    "negative-cross-tenant-consent-supersede",
    "negative-device-in-two-tenants",
    "negative-catalog-match-without-confidence",
)

BOUNDARY_NEGATIVE_AND_BOUNDARY_IDS = (
    "UD-013-UNAPPROVED-CONSENT-PURPOSE-REJECTED",
    "UD-014-CATALOG-CONFIDENCE-WITHOUT-ID-REJECTED",
    "UD-015-CONFIDENCE-OUT-OF-BOUNDS-REJECTED",
    "UD-016-MISSING-RAW-LINEAGE-REJECTED",
    "UD-017-INVERTED-EFFECTIVE-WINDOW-REJECTED",
    "UD-018-CROSS-SCHEMA-CATALOG-FK-REJECTED",
    "UD-019-POSTGRESQL-LIVE-DDL-AND-RLS-UNSUPPORTED",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *CORE_NEGATIVE_AND_BOUNDARY_IDS,
    *BOUNDARY_NEGATIVE_AND_BOUNDARY_IDS,
)

ALL_BOUNDARY_SECTION_IDS = (
    "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN",
    *BOUNDARY_NEGATIVE_AND_BOUNDARY_IDS,
)

ALL_POSITIVE_CASE_IDS = (
    "same-tenant-association",
    "consent-revocation-appended",
    "two-tenants-one-catalog-release",
    "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN",
)

_CORE_SQL_CASE_IDS = frozenset({
    "same-tenant-association",
    "consent-revocation-appended",
    "two-tenants-one-catalog-release",
    "unmatched-installation-kept-explicit",
    "negative-cross-tenant-association-device",
    "negative-cross-tenant-association-member",
    "negative-destructive-consent-update",
    "negative-destructive-consent-delete",
    "negative-cross-tenant-consent-supersede",
    "negative-device-in-two-tenants",
    "negative-catalog-match-without-confidence",
})

_BOUNDARY_SQL_REJECT_IDS = frozenset({
    "UD-013-UNAPPROVED-CONSENT-PURPOSE-REJECTED",
    "UD-014-CATALOG-CONFIDENCE-WITHOUT-ID-REJECTED",
    "UD-015-CONFIDENCE-OUT-OF-BOUNDS-REJECTED",
    "UD-016-MISSING-RAW-LINEAGE-REJECTED",
    "UD-017-INVERTED-EFFECTIVE-WINDOW-REJECTED",
})

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)
_BANNED_NETWORK_MODULES = ("socket", "urllib", "requests", "httpx", "http.client", "aiohttp")
_UUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e02_wp03_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


UDM = _load_module(MODEL_SYS_MODULE_KEY, MODEL_MODULE_PATH)
PARENT_T01_TESTS = _load_module(T01_TEST_SYS_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)

MODEL = UDM.load_model()
SQL = UDM.SQL_PATH.read_text(encoding="utf-8")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    combined: dict[str, dict[str, Any]] = {}
    for case in fixture["cases"]:
        combined[case["name"]] = case
    for case in fixture["boundary_cases"]:
        combined[case["case_id"]] = case
    return combined


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["case_id"]: obs
        for obs in fixture["acceptance_evidence"]["case_observations"]
    }


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for val in node.values():
            strings.extend(_walk_strings(val))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


def _table_row_counts(db: sqlite3.Connection) -> dict[str, int]:
    return {
        name: db.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
        for name in MODEL["relations"]
    }


def _replay_sql_statements(
    seed: list[str], statements: list[str]
) -> tuple[bool, str | None, bool, sqlite3.Connection]:
    """Execute seed then statements in a fresh SQLite DB; return (accepted, error, mutated, db)."""
    db = UDM.connect(MODEL, SQL)
    for stmt in seed:
        db.execute(stmt)
    before_counts = _table_row_counts(db)
    before_consent = db.execute(
        "SELECT consent_event_id, purpose, decision, supersedes_event_id "
        "FROM consent_event ORDER BY recorded_at, consent_event_id"
    ).fetchall()

    error: str | None = None
    try:
        for stmt in statements:
            db.execute(stmt)
    except sqlite3.DatabaseError as exc:
        error = str(exc)

    after_counts = _table_row_counts(db)
    after_consent = db.execute(
        "SELECT consent_event_id, purpose, decision, supersedes_event_id "
        "FROM consent_event ORDER BY recorded_at, consent_event_id"
    ).fetchall()
    mutated = (after_counts != before_counts) or (after_consent != before_consent)
    return (error is None), error, mutated, db


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one user-data case against UDM/SQL and return separate input/expected/observed."""
    case = _cases_by_id(fixture)[case_id]
    obs_entry = _observations_by_id(fixture)[case_id]
    seed = list(fixture["seed"])

    if case_id in _CORE_SQL_CASE_IDS:
        accepted, error, mutated, _ = _replay_sql_statements(seed, list(case["sql"]))
        module_error = UDM.run_case(MODEL, SQL, seed, list(case["sql"]))
        assert (module_error is None) == accepted
        assert module_error == error
        replayed: dict[str, Any] = {
            "expect": "accept" if accepted else "reject",
            "accepted": accepted,
            "error": error,
            "mutation_applied": mutated,
            "live_pass": False,
        }
        if error is not None:
            replayed["error_contains"] = case["error_contains"]
            assert case["error_contains"] in error
        raw_input: Any = {"seed_count": len(seed), "sql": list(case["sql"])}

    elif case_id == "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN":
        db = UDM.connect(MODEL, SQL)
        for stmt in seed:
            db.execute(stmt)
        passive_before = db.execute(
            "SELECT COUNT(*) FROM consent_event "
            "WHERE purpose = 'passive_discovery' AND decision = 'granted'"
        ).fetchone()[0]
        compute_before = db.execute(
            "SELECT COUNT(*) FROM consent_event "
            "WHERE purpose = 'compute_participation' AND decision = 'granted'"
        ).fetchone()[0]
        for stmt in case["input"]["sql"]:
            db.execute(stmt)
        row = db.execute(
            "SELECT purpose, decision FROM consent_event "
            "WHERE purpose = 'compute_participation'"
        ).fetchone()
        compute_after = db.execute(
            "SELECT COUNT(*) FROM consent_event "
            "WHERE purpose = 'compute_participation' AND decision = 'granted'"
        ).fetchone()[0]
        replayed = {
            "expect": "accept",
            "accepted": True,
            "error": None,
            "passive_discovery_grants_compute": compute_before > 0,
            "seeded_passive_rows": passive_before,
            "separate_opt_in_recorded": row is not None,
            "purpose": row[0] if row else None,
            "decision": row[1] if row else None,
            "compute_opt_in_rows": compute_after,
            "live_pass": False,
        }
        raw_input = case["input"]

    elif case_id in _BOUNDARY_SQL_REJECT_IDS:
        statements = list(case["input"]["sql"])
        accepted, error, mutated, _ = _replay_sql_statements(seed, statements)
        module_error = UDM.run_case(MODEL, SQL, seed, statements)
        assert (module_error is None) == accepted
        assert module_error == error
        assert error is not None
        expected_substr = case["expected"]["error_contains"]
        assert expected_substr in error
        replayed = {
            "expect": "reject",
            "accepted": accepted,
            "error": error,
            "error_contains": expected_substr,
            "mutation_applied": mutated,
            "live_pass": False,
        }
        raw_input = case["input"]

    elif case_id == "UD-018-CROSS-SCHEMA-CATALOG-FK-REJECTED":
        target = case["input"]["ddl_target"]
        replacement = case["input"]["ddl_replacement"]
        assert target in SQL
        mutated_sql = SQL.replace(target, replacement)
        assert mutated_sql != SQL
        baseline_problems = UDM.check_model(MODEL, SQL)
        problems = UDM.check_model(MODEL, mutated_sql)
        expected_substr = case["expected"]["checker_problem_contains"]
        assert baseline_problems == []
        assert any(expected_substr in problem for problem in problems)
        replayed = {
            "expect": "reject",
            "accepted": False,
            "checker_problems": problems,
            "checker_problem_contains": expected_substr,
            "mutation_applied": False,
            "live_pass": False,
        }
        raw_input = case["input"]

    elif case_id == "UD-019-POSTGRESQL-LIVE-DDL-AND-RLS-UNSUPPORTED":
        pre = case["preconditions"]
        inp = case["input"]
        offline_only = bool(pre["offline_replay_only"]) and not bool(pre["live_operations_allowed"])
        pg_available = bool(inp["live_postgresql_available"])
        refused = offline_only or not pg_available
        portable_sql, pg_only = UDM.split_sql(SQL)
        sqlite_problems = UDM.check_model(MODEL, SQL)
        pg_truncate_present = (
            "BEFORE UPDATE OR DELETE ON consent_event" in pg_only
            and "BEFORE TRUNCATE ON consent_event" in pg_only
            and "RAISE EXCEPTION 'consent_event is append-only (%)'" in pg_only
        )
        replayed = {
            "expect": "unsupported",
            "refused": refused,
            "not_a_live_pass": True,
            "offline_sqlite_ddl_parity": sqlite_problems == [],
            "pg_truncate_trigger_present": pg_truncate_present,
            "portable_ddl_nonempty": bool(portable_sql.strip()),
            "unsupported_platform_or_permission": "live_postgresql_server_execution",
            "mutation_applied": False,
            "live_pass": False,
        }
        raw_input = inp

    else:
        raise AssertionError(f"Unhandled case_id: {case_id}")

    return {
        "case_id": case_id,
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "offline_replay_only": bool(fixture["preconditions"]["offline_replay_only"]),
        "live_operations": bool(fixture["live_operations"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(
                case.get("preconditions", obs_entry["input_preconditions"])
            ),
            "payload": copy.deepcopy(raw_input),
        },
        "expected": copy.deepcopy(obs_entry["expected_outcome"]),
        "failure_state": copy.deepcopy(case.get("failure_state", obs_entry["failure_state"])),
        "observation_failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "case_observed": copy.deepcopy(
                case.get("observed_outcome", obs_entry["observed_outcome"])
            ),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    keys = (MODEL_SYS_MODULE_KEY, T01_TEST_SYS_MODULE_KEY, T02_SYS_MODULE_KEY)
    assert len(set(keys)) == 3
    for key in keys:
        assert key.startswith("uad_e02_wp03_t02_st01_"), key
        assert key in sys.modules, key

    assert sys.modules[MODEL_SYS_MODULE_KEY] is UDM
    assert sys.modules[T01_TEST_SYS_MODULE_KEY] is PARENT_T01_TESTS
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02

    assert Path(UDM.__file__).resolve() == MODEL_MODULE_PATH.resolve()
    assert Path(PARENT_T01_TESTS.__file__).resolve() == PARENT_T01_TEST_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("load_model", "split_sql", "connect", "check_model", "run_case", "run_fixture"):
        assert hasattr(UDM, attr), f"missing UDM attribute {attr}"
    for attr in ("ModelMatchesSql", "RequiredCases", "CheckerCatchesDrift"):
        assert hasattr(PARENT_T01_TESTS, attr), f"missing T01 test class {attr}"
    for attr in (
        "test_boundary_case_compute_participation_requires_separate_opt_in",
        "test_boundary_sql_rejections_enforced_in_sqlite",
        "test_boundary_case_cross_schema_catalog_fk_rejected",
        "test_boundary_case_postgresql_live_ddl_and_rls_unsupported_not_live_pass",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        MODEL_DIR,
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_three_collections_boundaries() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    fixture = json.loads(raw_text)

    assert fixture["contract"] == "uad.user-data-collection-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "user-data.v1"
    assert fixture["work_item"] == "UAD-E02-WP03-T02"
    assert fixture["issue"] == 238
    assert fixture["parent"] == {"id": "UAD-E02-WP03", "issue": 78}
    assert fixture["subtask"] == {"id": "UAD-E02-WP03-T02-ST01", "issue": 269}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["sqlite_ddl_parity_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False

    cb = pre["collection_boundaries"]
    assert cb["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert cb["unit_specific_schema"] == "user_data"
    assert cb["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert cb["cross_schema_foreign_keys_allowed"] is False
    assert cb["preserve_source_payload_lineage"] is True
    assert cb["unverified_fields_explicit"] is True
    assert cb["separate_compute_opt_in_required"] is True
    assert cb["passive_discovery_implies_compute_opt_in"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported == {
        "live_postgresql_server_execution": "unsupported_offline_sqlite_parity_only",
        "postgresql_roles_grants_and_rls": "unsupported_out_of_scope_not_live_tested",
        "live_device_or_user_telemetry": "unsupported_offline_synthetic_only",
        "cross_tenant_device_or_member_association": "rejected_composite_tenant_fk",
        "destructive_consent_rewrite_or_delete": "rejected_append_only_trigger",
        "cross_schema_catalog_foreign_key": "rejected_independent_collections",
        "compute_participation_on_passive_discovery_only": "rejected_requires_separate_compute_opt_in",
    }

    ev = fixture["acceptance_evidence"]
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["three_collections_separation"] == ["user_data", "hardware_catalog", "software_catalog"]

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    t01_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in st01_prompt, schema_name
    assert "user_data" in t01_doc
    assert "passive discovery" in st01_prompt
    assert "opt-in" in st01_prompt

    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|passwd|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    for literal in re.findall(r"'([0-9a-f-]{36})'", raw_text):
        assert _UUID_RE.match(literal), literal
    for val in _walk_strings(fixture):
        assert "http://" not in val.lower(), val
        assert "https://" not in val.lower(), val


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    observations = _observations_by_id(fixture)

    assert tuple(c["case_id"] for c in fixture["boundary_cases"]) == ALL_BOUNDARY_SECTION_IDS
    assert set(ALL_POSITIVE_CASE_IDS) | set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)
    assert set(ALL_POSITIVE_CASE_IDS).isdisjoint(set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS))
    assert set(cases) == set(observations)

    discovered_neg_or_boundary = tuple(
        obs["case_id"]
        for obs in fixture["acceptance_evidence"]["case_observations"]
        if obs["classification"] in {"negative", "boundary"}
    )
    assert discovered_neg_or_boundary == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS
    assert len(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS) == 15

    for case_id in (*ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS, "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN"):
        case = cases[case_id]
        obs = observations[case_id]
        assert isinstance(obs["input_preconditions"], dict) and obs["input_preconditions"], case_id
        assert isinstance(obs["expected_outcome"], dict) and obs["expected_outcome"], case_id
        assert isinstance(obs["failure_state"], dict) and obs["failure_state"], case_id
        assert isinstance(obs["observed_outcome"], dict) and obs["observed_outcome"], case_id
        assert obs["expected_outcome"] is not obs["observed_outcome"], case_id
        assert obs["observed_outcome"]["live_pass"] is False, case_id

        if case_id in {c["case_id"] for c in fixture["boundary_cases"]}:
            assert obs["classification"] == case["kind"], case_id
            assert obs["expected_outcome"] == case["expected"], case_id
            assert obs["failure_state"] == case["failure_state"], case_id
            assert obs["observed_outcome"] == case["observed_outcome"], case_id
            assert case["observed_outcome"]["telemetry_present"] is False, case_id
            assert case["observed_outcome"]["credentials_present"] is False, case_id
            assert case["observed_outcome"]["live_pass"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_model(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["offline_replay_only"] is True
    assert record["live_operations"] is False
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}
    assert record["expected"] is not record["observed"]
    assert record["input"] is not record["expected"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert replayed["live_pass"] is False

    for key, expected_val in expected.items():
        assert replayed[key] == expected_val, (case_id, key)
        if key in fixture_observed:
            assert fixture_observed[key] == expected_val, (case_id, key)

    if expected["expect"] in {"reject", "unsupported"}:
        assert replayed["mutation_applied"] is False, case_id
        assert record["failure_state"]["rejected"] is True, case_id
        assert record["failure_state"]["mutation_applied"] is False, case_id
    else:
        assert replayed["accepted"] is True, case_id
        assert record["failure_state"]["rejected"] is False, case_id

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["mutated"] = True
    assert record["expected"] == _observations_by_id(fixture)[case_id]["expected_outcome"]


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_cross_tenant_isolation_and_global_device_uniqueness_enforced() -> None:
    fixture = _load_fixture()

    for case_id, reason in (
        ("negative-cross-tenant-association-device", "cross_tenant_device_foreign_key_rejected"),
        ("negative-cross-tenant-association-member", "cross_tenant_member_foreign_key_rejected"),
        ("negative-cross-tenant-consent-supersede", "cross_tenant_consent_supersede_rejected"),
    ):
        rec = _replay_case(fixture, case_id)
        replayed = rec["observed"]["replayed"]
        assert replayed["accepted"] is False
        assert "FOREIGN KEY constraint failed" in replayed["error"]
        assert replayed["mutation_applied"] is False
        assert rec["failure_state"]["reason"] == reason
        assert rec["live_pass"] is False

    dup_dev = _replay_case(fixture, "negative-device-in-two-tenants")
    assert dup_dev["observed"]["replayed"]["accepted"] is False
    assert "UNIQUE constraint failed" in dup_dev["observed"]["replayed"]["error"]
    assert dup_dev["observed"]["replayed"]["mutation_applied"] is False
    assert dup_dev["failure_state"]["reason"] == "duplicate_device_across_tenants_rejected"

    # Cross-tenant observation referencing Tenant B's device under Tenant A must also fail.
    cross_obs_sql = [
        "INSERT INTO software_installation_observation VALUES ("
        f"'{TENANT_A}', '71a9d4c0-5e82-4b31-9c67-0f3e8d2a1b45', '{DEVICE_B}', "
        f"'{SOURCE_ID}', 'synthetic-cross-tenant-obs', '2026-01-01T00:00:00Z', "
        "'2026-01-01T00:00:01Z', 'fixture-1', '1.0.0', "
        "'{\"name\": \"Example Client\"}', NULL, NULL, NULL)"
    ]
    accepted, err, mutated, _ = _replay_sql_statements(fixture["seed"], cross_obs_sql)
    assert accepted is False
    assert err is not None and "FOREIGN KEY constraint failed" in err
    assert mutated is False


def test_consent_append_only_triggers_purpose_allowlist_and_separate_compute_opt_in() -> None:
    fixture = _load_fixture()

    upd = _replay_case(fixture, "negative-destructive-consent-update")
    assert upd["observed"]["replayed"]["accepted"] is False
    assert "consent_event is append-only" in upd["observed"]["replayed"]["error"]
    assert upd["observed"]["replayed"]["mutation_applied"] is False
    assert upd["failure_state"]["reason"] == "destructive_consent_update_blocked_by_trigger"

    dele = _replay_case(fixture, "negative-destructive-consent-delete")
    assert dele["observed"]["replayed"]["accepted"] is False
    assert "consent_event is append-only" in dele["observed"]["replayed"]["error"]
    assert dele["observed"]["replayed"]["mutation_applied"] is False
    assert dele["failure_state"]["reason"] == "destructive_consent_delete_blocked_by_trigger"

    bad_purpose = _replay_case(fixture, "UD-013-UNAPPROVED-CONSENT-PURPOSE-REJECTED")
    assert bad_purpose["observed"]["replayed"]["accepted"] is False
    assert "CHECK constraint failed" in bad_purpose["observed"]["replayed"]["error"]
    assert bad_purpose["observed"]["replayed"]["mutation_applied"] is False
    assert bad_purpose["failure_state"]["reason"] == "invalid_consent_purpose_check_constraint"

    # Invalid consent decision also fails CHECK constraint without mutating consent_event.
    bad_decision_sql = [
        "INSERT INTO consent_event VALUES ("
        f"'{TENANT_A}', '2f8c9a10-4d3b-4e62-8a75-1c0e9b3d4f62', '{MEMBER_A}', "
        "'passive_discovery', 'assumed', '2026-01-02T00:00:00Z', NULL)"
    ]
    accepted, err, mutated, _ = _replay_sql_statements(fixture["seed"], bad_decision_sql)
    assert accepted is False
    assert err is not None and "CHECK constraint failed" in err
    assert mutated is False

    # Passive discovery alone yields zero compute_participation rows; separate opt-in is required.
    opt_in = _replay_case(fixture, "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN")
    assert opt_in["expected"] == _observations_by_id(fixture)[
        "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN"
    ]["expected_outcome"]
    assert opt_in["observed"]["replayed"]["passive_discovery_grants_compute"] is False
    assert opt_in["observed"]["replayed"]["seeded_passive_rows"] == 1
    assert opt_in["observed"]["replayed"]["separate_opt_in_recorded"] is True
    assert opt_in["observed"]["replayed"]["compute_opt_in_rows"] == 1
    assert opt_in["live_pass"] is False

    # Negative control: weakening append_only in model causes destructive consent replay to fail.
    weak_model = copy.deepcopy(MODEL)
    weak_model["relations"]["consent_event"]["append_only"] = False
    failures = UDM.run_fixture(FIXTURE_PATH, weak_model, SQL)
    assert any("negative-destructive-consent-update" in f for f in failures)
    assert any("negative-destructive-consent-delete" in f for f in failures)


def test_catalog_confidence_raw_lineage_and_effective_window_boundaries() -> None:
    fixture = _load_fixture()

    unmatched = _replay_case(fixture, "unmatched-installation-kept-explicit")
    assert unmatched["classification"] == "boundary"
    assert unmatched["observed"]["replayed"]["accepted"] is True
    assert unmatched["observed"]["replayed"]["error"] is None
    assert unmatched["failure_state"]["rejected"] is False
    assert unmatched["live_pass"] is False

    for case_id, expected_err, reason in (
        (
            "negative-catalog-match-without-confidence",
            "CHECK constraint failed",
            "catalog_match_without_confidence_rejected",
        ),
        (
            "UD-014-CATALOG-CONFIDENCE-WITHOUT-ID-REJECTED",
            "CHECK constraint failed",
            "unverified_match_confidence_without_catalog_id",
        ),
        (
            "UD-015-CONFIDENCE-OUT-OF-BOUNDS-REJECTED",
            "CHECK constraint failed",
            "match_confidence_out_of_range",
        ),
        (
            "UD-016-MISSING-RAW-LINEAGE-REJECTED",
            "NOT NULL constraint failed",
            "source_payload_lineage_required",
        ),
        (
            "UD-017-INVERTED-EFFECTIVE-WINDOW-REJECTED",
            "CHECK constraint failed",
            "invalid_effective_date_range",
        ),
    ):
        rec = _replay_case(fixture, case_id)
        replayed = rec["observed"]["replayed"]
        assert replayed["accepted"] is False, case_id
        assert expected_err in replayed["error"], (case_id, replayed["error"])
        assert replayed["mutation_applied"] is False, case_id
        assert rec["failure_state"]["reason"] == reason, case_id

    # Exact confidence bounds [0.0, 1.0] succeed; -0.01 and 1.01 reject.
    for valid_conf, obs_uuid in ((0.0, "10a00000-0000-4000-8000-000000000001"), (1.0, "10a00000-0000-4000-8000-000000000002")):
        sql_ok = [
            "INSERT INTO software_installation_observation VALUES ("
            f"'{TENANT_A}', '{obs_uuid}', '{DEVICE_A}', '{SOURCE_ID}', "
            f"'synthetic-conf-{valid_conf}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', "
            f"'fixture-1', '1.0.0', '{{\"name\": \"Example\"}}', NULL, '{CATALOG_ID}', {valid_conf})"
        ]
        accepted, err, mutated, _ = _replay_sql_statements(fixture["seed"], sql_ok)
        assert accepted is True and err is None and mutated is True, valid_conf

    for bad_conf, obs_uuid in ((-0.01, "10a00000-0000-4000-8000-000000000003"), (1.01, "10a00000-0000-4000-8000-000000000004")):
        sql_bad = [
            "INSERT INTO software_installation_observation VALUES ("
            f"'{TENANT_A}', '{obs_uuid}', '{DEVICE_A}', '{SOURCE_ID}', "
            f"'synthetic-conf-{bad_conf}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', "
            f"'fixture-1', '1.0.0', '{{\"name\": \"Example\"}}', NULL, '{CATALOG_ID}', {bad_conf})"
        ]
        accepted, err, mutated, _ = _replay_sql_statements(fixture["seed"], sql_bad)
        assert accepted is False and err is not None and "CHECK constraint failed" in err and mutated is False

    # Equal effective_from == effective_to rejects on both device_association and tenant_member.
    equal_assoc = [
        "INSERT INTO device_association VALUES ("
        f"'{TENANT_A}', '20a00000-0000-4000-8000-000000000001', '{MEMBER_A}', '{DEVICE_A}', "
        "'shared_user', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    ]
    accepted, err, mutated, _ = _replay_sql_statements(fixture["seed"], equal_assoc)
    assert accepted is False and err is not None and "CHECK constraint failed" in err and mutated is False

    equal_member = [
        "INSERT INTO tenant_member VALUES ("
        f"'{TENANT_A}', '20a00000-0000-4000-8000-000000000002', 'member', "
        "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    ]
    accepted, err, mutated, _ = _replay_sql_statements(fixture["seed"], equal_member)
    assert accepted is False and err is not None and "CHECK constraint failed" in err and mutated is False


def test_cross_schema_catalog_isolation_and_postgresql_unsupported_not_live_pass() -> None:
    fixture = _load_fixture()

    cross_schema = _replay_case(fixture, "UD-018-CROSS-SCHEMA-CATALOG-FK-REJECTED")
    assert cross_schema["observed"]["replayed"]["accepted"] is False
    assert cross_schema["observed"]["replayed"]["mutation_applied"] is False
    assert cross_schema["failure_state"]["reason"] == "cross_schema_foreign_key_forbidden"
    assert any(
        "catalog schema" in p for p in cross_schema["observed"]["replayed"]["checker_problems"]
    )

    # Also verify hardware_catalog schema references are rejected by check_model.
    hw_mutated = SQL.replace(
        "PRIMARY KEY (tenant_id, device_id),",
        "hardware_catalog_id uuid REFERENCES hardware_catalog.product (id),\n    PRIMARY KEY (tenant_id, device_id),",
    )
    assert hw_mutated != SQL
    assert any("catalog schema" in p for p in UDM.check_model(MODEL, hw_mutated))

    # Verify PostgreSQL 16 live DDL/RLS/roles are explicitly unsupported offline (never a live pass).
    pg_case = _replay_case(fixture, "UD-019-POSTGRESQL-LIVE-DDL-AND-RLS-UNSUPPORTED")
    pg_replayed = pg_case["observed"]["replayed"]
    assert pg_replayed["expect"] == "unsupported"
    assert pg_replayed["refused"] is True
    assert pg_replayed["not_a_live_pass"] is True
    assert pg_replayed["offline_sqlite_ddl_parity"] is True
    assert pg_replayed["pg_truncate_trigger_present"] is True
    assert pg_replayed["unsupported_platform_or_permission"] == "live_postgresql_server_execution"
    assert pg_replayed["mutation_applied"] is False
    assert pg_replayed["live_pass"] is False

    _, pg_only = UDM.split_sql(SQL)
    for required_pg in (
        "CREATE SCHEMA IF NOT EXISTS user_data;",
        "SET search_path TO user_data;",
        "BEFORE UPDATE OR DELETE ON consent_event",
        "BEFORE TRUNCATE ON consent_event",
    ):
        assert required_pg in pg_only, required_pg


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    target_ids = (*ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS, "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN")
    first = [_replay_case(fixture, cid) for cid in target_ids]
    second = [_replay_case(fixture, cid) for cid in target_ids]
    assert first == second
    assert fixture == snapshot


def test_no_banned_network_imports_or_local_paths_in_this_file() -> None:
    text = Path(__file__).read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in _BANNED_NETWORK_MODULES:
                assert banned not in stripped, stripped
    forbidden_prefixes = ("/" + "Users/", "/" + "home/", "C:" + "\\Users\\")
    for prefix in forbidden_prefixes:
        assert prefix.lower() not in text.lower(), prefix
