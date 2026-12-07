"""Offline contract tests for UAD-E02-WP03-T02 (#238) and UAD-E02-WP03-T02-ST01 (#269).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/user-data.json` against the user_data collection
model (`schemas/user-data/user-data-collection-model/user_data_model.py`,
`model.json`, and `user_data.sql`):
- Preserved T01 seed and 11 core SQL cases (4 accept, 7 reject)
- Cross-tenant device/member association and cross-tenant consent supersede
  rejected by composite `(tenant_id, ...)` foreign keys
- Destructive consent UPDATE and DELETE rejected by append-only triggers
  (with PostgreSQL BEFORE UPDATE OR DELETE and BEFORE TRUNCATE triggers verified
  statically)
- Architectural boundaries: three independent PostgreSQL schemas
  (`user_data`, `hardware_catalog`, `software_catalog`), unit-specific records
  isolated in `user_data`, no cross-schema foreign keys, preserved raw payload
  lineage, explicit unverified catalog fields, and separate opt-in for
  `compute_participation` beyond `passive_discovery`
- Explicit recording of input preconditions, expected outcomes, failure states,
  and observed outcomes with `live_pass=False`, unsupported live PostgreSQL/RLS
  identified, and zero real device/user telemetry or credentials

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "user-data.json"
MODEL_DIR = ROOT / "schemas" / "user-data" / "user-data-collection-model"
MODEL_MODULE_PATH = MODEL_DIR / "user_data_model.py"
PARENT_TEST_PATH = MODEL_DIR / "test_user_data_model.py"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "user-data.md"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


def _load_model_module() -> Any:
    """Load user_data_model with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp03_t01_user_data_model"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, MODEL_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


udm = _load_model_module()
MODEL = udm.load_model()
SQL = udm.SQL_PATH.read_text(encoding="utf-8")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _core_case(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(c for c in fixture["cases"] if c["name"] == name)


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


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


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert MODEL_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert DOC_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        MODEL_DIR,
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.user-data-collection-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["fixture_id"] == "user-data.v1"
    assert fixture["work_item"] == "UAD-E02-WP03-T02"
    assert fixture["issue"] == 238
    assert fixture["parent"] == {"id": "UAD-E02-WP03", "issue": 78}
    assert fixture["subtask"] == {"id": "UAD-E02-WP03-T02-ST01", "issue": 269}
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

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["cross_schema_foreign_keys_allowed"] is False
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["passive_discovery_implies_compute_opt_in"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert "unsupported" in unsupported["live_postgresql_server_execution"]
    assert "unsupported" in unsupported["postgresql_roles_grants_and_rls"]
    assert "unsupported" in unsupported["live_device_or_user_telemetry"]
    assert "rejected" in unsupported["cross_tenant_device_or_member_association"]
    assert "rejected" in unsupported["destructive_consent_rewrite_or_delete"]
    assert "rejected" in unsupported["cross_schema_catalog_foreign_key"]
    assert "rejected" in unsupported["compute_participation_on_passive_discovery_only"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    for literal in re.findall(r"'([0-9a-f-]{36})'", raw_text):
        assert _UUID_RE.match(literal), literal
    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val


# ------------------------------------------------------------------ T01 model & core SQL replay


def test_model_sql_parity_and_tenant_scoping() -> None:
    assert udm.check_model(MODEL, SQL) == []
    assert MODEL["schema"] == "user_data"
    for name, rel in MODEL["relations"].items():
        assert rel["purpose"], name
        assert rel["visibility"], name
        assert rel["primary_key"][0] == "tenant_id", name
        for fk in rel["foreign_keys"]:
            assert fk["columns"][0] == "tenant_id", (name, fk)
            assert fk["ref_columns"][0] == "tenant_id", (name, fk)
    assert MODEL["relations"]["device"]["unique"] == [["device_id"]]
    assert MODEL["relations"]["consent_event"]["append_only"] is True


def test_replay_t01_cases_and_core_rejections() -> None:
    fixture = _load_fixture()
    assert len(fixture["cases"]) == 11
    assert udm.run_fixture(FIXTURE_PATH, MODEL, SQL) == []

    accepted = [c["name"] for c in fixture["cases"] if c["expect"] == "accept"]
    rejected = [c["name"] for c in fixture["cases"] if c["expect"] == "reject"]
    assert len(accepted) == 4
    assert len(rejected) == 7

    for case_name in (
        "negative-cross-tenant-association-device",
        "negative-cross-tenant-association-member",
        "negative-cross-tenant-consent-supersede",
        "negative-destructive-consent-update",
        "negative-destructive-consent-delete",
    ):
        case = _core_case(fixture, case_name)
        err = udm.run_case(MODEL, SQL, fixture["seed"], case["sql"])
        assert err is not None, case_name
        assert case["error_contains"] in err, (case_name, err)


# ------------------------------------------------------------------ T02 boundary & negative SQL cases


def test_boundary_case_compute_participation_requires_separate_opt_in() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "UD-012-COMPUTE-PARTICIPATION-SEPARATE-OPT-IN")

    db = udm.connect(MODEL, SQL)
    for stmt in fixture["seed"]:
        db.execute(stmt)

    passive_count = db.execute(
        "SELECT COUNT(*) FROM consent_event WHERE purpose = 'passive_discovery' AND decision = 'granted'"
    ).fetchone()[0]
    compute_before = db.execute(
        "SELECT COUNT(*) FROM consent_event WHERE purpose = 'compute_participation' AND decision = 'granted'"
    ).fetchone()[0]
    assert passive_count == 1
    assert compute_before == 0
    assert case["expected"]["passive_discovery_grants_compute"] is False

    for stmt in case["input"]["sql"]:
        db.execute(stmt)
    compute_after = db.execute(
        "SELECT COUNT(*) FROM consent_event WHERE purpose = 'compute_participation' AND decision = 'granted'"
    ).fetchone()[0]
    assert compute_after == case["observed_outcome"]["compute_opt_in_rows"] == 1
    assert case["failure_state"]["rejected"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_sql_rejections_enforced_in_sqlite() -> None:
    fixture = _load_fixture()
    sql_reject_ids = (
        "UD-013-UNAPPROVED-CONSENT-PURPOSE-REJECTED",
        "UD-014-CATALOG-CONFIDENCE-WITHOUT-ID-REJECTED",
        "UD-015-CONFIDENCE-OUT-OF-BOUNDS-REJECTED",
        "UD-016-MISSING-RAW-LINEAGE-REJECTED",
        "UD-017-INVERTED-EFFECTIVE-WINDOW-REJECTED",
    )
    for case_id in sql_reject_ids:
        case = _boundary_case(fixture, case_id)
        err = udm.run_case(MODEL, SQL, fixture["seed"], case["input"]["sql"])
        assert err is not None, case_id
        assert case["expected"]["error_contains"] in err, (case_id, err)
        assert case["expected"]["accepted"] is False
        assert case["failure_state"]["rejected"] is True
        assert case["failure_state"]["mutation_applied"] is False
        assert case["observed_outcome"]["accepted"] is False
        assert case["observed_outcome"]["error_contains"] == case["expected"]["error_contains"]
        assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_cross_schema_catalog_fk_rejected() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "UD-018-CROSS-SCHEMA-CATALOG-FK-REJECTED")

    target = case["input"]["ddl_target"]
    replacement = case["input"]["ddl_replacement"]
    assert target in SQL
    mutated_sql = SQL.replace(target, replacement)
    assert mutated_sql != SQL

    problems = udm.check_model(MODEL, mutated_sql)
    expected_substr = case["expected"]["checker_problem_contains"]
    assert any(expected_substr in p for p in problems), problems
    assert case["failure_state"]["rejected"] is True
    assert case["failure_state"]["mutation_applied"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_postgresql_live_ddl_and_rls_unsupported_not_live_pass() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "UD-019-POSTGRESQL-LIVE-DDL-AND-RLS-UNSUPPORTED")

    assert case["preconditions"]["offline_replay_only"] is True
    assert case["preconditions"]["live_operations_allowed"] is False
    assert case["input"]["live_postgresql_available"] is False
    assert case["expected"]["expect"] == "unsupported"
    assert case["expected"]["refused"] is True
    assert case["expected"]["not_a_live_pass"] is True
    assert case["failure_state"]["not_a_live_pass"] is True
    assert case["failure_state"]["mutation_applied"] is False
    assert case["observed_outcome"]["refused"] is True
    assert case["observed_outcome"]["live_pass"] is False

    # Verify offline SQLite parity and static presence of PostgreSQL TRUNCATE trigger.
    assert udm.check_model(MODEL, SQL) == []
    _, pg_only = udm.split_sql(SQL)
    assert "BEFORE UPDATE OR DELETE ON consent_event" in pg_only
    assert "BEFORE TRUNCATE ON consent_event" in pg_only


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E02-WP03-T02"
    assert ev["issue"] == 238
    assert ev["parent"] == {"id": "UAD-E02-WP03", "issue": 78}
    assert ev["subtask"] == {"id": "UAD-E02-WP03-T02-ST01", "issue": 269}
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

    core_ids = [c["name"] for c in fixture["cases"]]
    boundary_ids = [c["case_id"] for c in fixture["boundary_cases"]]
    all_ids = core_ids + boundary_ids
    assert len(all_ids) == len(set(all_ids)), "duplicate case identifier across fixture"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(all_ids)

    expected_by_id: dict[str, dict[str, Any]] = {}
    for c in fixture["cases"]:
        exp: dict[str, Any] = {"expect": c["expect"]}
        if "error_contains" in c:
            exp["error_contains"] = c["error_contains"]
        expected_by_id[c["name"]] = exp
    for c in fixture["boundary_cases"]:
        expected_by_id[c["case_id"]] = c["expected"]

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
        assert obs["expected_outcome"] == expected_by_id[obs["case_id"]], obs["case_id"]


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
