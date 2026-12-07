"""Offline contract tests for UAD-E02-WP17-T02 (#287) and UAD-E02-WP17-T02-ST01 (#325).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/history.json` against the historical observation
model contract (`docs/data-model/historical-observation-model/historical_observation_model.py`
and `docs/planning/e02/history.md`):
- Preserved T01 contract metadata and all 6 core scenarios
- Late offline reports do not rewrite what was known when (`as_of(valid_at, known_at)`)
  and never mutate earlier stored records
- Corrections archive superseded records without deletion; archived links are
  traceable under `auditor` authorization and hidden from `member` reads
- Multi-hop correction chains and inclusive `observed_at == valid_at` /
  `ingested_at == known_at` boundaries resolve deterministically
- Privacy tombstones (`erasure` and `retention_expiry`) purge stored values
  across all `known_at` times and all roles while preserving IDs, timestamps,
  lineage links, and `purges` audit entries
- Null `observed_at` records remain untimed (`untimed()`) and are never placed in
  valid time (`as_of`)
- Cross-tenant reads/writes, unknown roles, and all append-only/policy guards
  raise `HistoryError` without mutating history
- Separate recording of preconditions, input, expected output, failure state,
  and observed outcomes (`live_pass=False`), plus three-collections separation,
  source payload lineage, explicit unverified fields, and separate compute opt-in

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "history.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "history.md"
PARENT_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "historical-observation-model" / "historical_observation_model.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "data-model" / "historical-observation-model" / "test_historical_observation_model.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

_FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
    }
)

_UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the parent T01 historical_observation_model module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp17_t01_historical_observation_model"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


hom = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenario(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in fixture["scenarios"] if s["name"] == name)


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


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


def _run_single_scenario(scenario: dict[str, Any]) -> list[str]:
    """Replay one scenario using ObservationHistory in memory."""
    history = hom.ObservationHistory()
    snapshots: dict[str, Any] = {}
    failures: list[str] = []
    name = scenario["name"]
    for index, step in enumerate(scenario["steps"]):
        where = f"{name} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "append":
                history.append(step["record"])
                result = None
            elif op == "as_of":
                result = history.as_of(
                    step["tenant"],
                    step["device"],
                    step["subject"],
                    step["valid_at"],
                    step["known_at"],
                )
                if result is not None and isinstance(step.get("expect"), dict):
                    result = {key: result.get(key) for key in step["expect"]}
            elif op == "untimed":
                result = history.untimed(
                    step["tenant"],
                    step["device"],
                    step["subject"],
                    step["known_at"],
                )
            elif op == "lineage":
                result = [
                    [rec["observation_id"], rec.get("value"), rec.get("archived", False)]
                    for rec in history.lineage(step["tenant"], step["observation"], step["role"])
                ]
            elif op == "snapshot":
                snapshots[step["as"]] = history.as_of(
                    step["tenant"],
                    step["device"],
                    step["subject"],
                    step["valid_at"],
                    step["known_at"],
                )
                continue
            elif op == "same_as_snapshot":
                again = history.as_of(
                    step["tenant"],
                    step["device"],
                    step["subject"],
                    step["valid_at"],
                    step["known_at"],
                )
                if again != snapshots[step["snapshot"]]:
                    failures.append(f"{where}: {again} != earlier {snapshots[step['snapshot']]}")
                continue
            else:
                failures.append(f"{where}: unknown op")
                continue
        except hom.HistoryError as error:
            if not step.get("expect_error"):
                failures.append(f"{where}: unexpected error: {error}")
            continue
        if step.get("expect_error"):
            failures.append(f"{where}: expected an error, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    return failures


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "historical-observation-model",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern
    assert not _UNDASHED_HEX_RE.search(raw)

    fixture = json.loads(raw)
    assert fixture["contract"] == "uad.historical-observation-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["fixture_id"] == "history.v1"
    assert fixture["work_item"] == "UAD-E02-WP17-T02"
    assert fixture["issue"] == 287
    assert fixture["parent"] == {"id": "UAD-E02-WP17", "issue": 92}
    assert fixture["subtask"] == {"id": "UAD-E02-WP17-T02-ST01", "issue": 325}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["live_operations"] is False
    assert not (_collect_keys(fixture) & _FORBIDDEN_CREDENTIAL_KEYS)

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["authorization_roles"] == list(hom.ROLES)
    assert pre["privacy_reasons"] == list(hom.PRIVACY_REASONS)


# ------------------------------------------------------------------ parent T01 parity


def test_full_fixture_passes_parent_runner_and_preserves_t01_scenarios() -> None:
    fixture = _load_fixture()
    expected_t01_names = [
        "late-offline-report-keeps-what-saw-when",
        "correction-archived-and-traceable-for-auditors",
        "privacy-tombstone-purges-value",
        "missing-observed-at-is-never-placed-in-time",
        "cross-tenant-reads-see-nothing",
        "append-only-guards",
    ]
    assert [s["name"] for s in fixture["scenarios"]] == expected_t01_names
    assert hom.run_fixture(FIXTURE_PATH) == []


@pytest.mark.parametrize(
    "scenario_name",
    [
        "late-offline-report-keeps-what-saw-when",
        "correction-archived-and-traceable-for-auditors",
        "privacy-tombstone-purges-value",
        "missing-observed-at-is-never-placed-in-time",
        "cross-tenant-reads-see-nothing",
        "append-only-guards",
    ],
)
def test_each_named_scenario_passes_individually(scenario_name: str) -> None:
    fixture = _load_fixture()
    scenario = _scenario(fixture, scenario_name)
    assert _run_single_scenario(scenario) == []


# ------------------------------------------------------------------ boundary & acceptance cases


def test_boundary_cases_record_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["boundary_cases"]
    assert len(cases) == 8

    required_keys = {
        "case_id",
        "kind",
        "preconditions",
        "input",
        "expected",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        assert required_keys <= set(case.keys()), case.get("case_id")
        assert case["kind"] in {"positive", "negative", "boundary"}
        assert case["preconditions"]["live_operations_allowed"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["actions_executed"] == []


def test_hist01_late_offline_report_preserves_what_saw_when() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "hist-01-late-offline-report-keeps-what-saw-when")
    scenario = _scenario(fixture, case["scenario_ref"])
    assert _run_single_scenario(scenario) == []

    inp = case["input"]
    exp = case["expected"]
    history = hom.ObservationHistory()
    history.append(scenario["steps"][0]["record"])
    history.append(scenario["steps"][1]["record"])
    before_records = copy.deepcopy(history.records)

    day6_snapshot = history.as_of(
        inp["tenant_id"],
        inp["device_id"],
        inp["subject"],
        inp["query_valid_at"],
        inp["snapshot_known_at"],
    )
    assert day6_snapshot["observation_id"] == exp["known_at_day6_observation_id"]
    assert day6_snapshot["value"] == exp["known_at_day6_value"]

    # Append late offline report (observed day 3, ingested day 10)
    history.append(scenario["steps"][4]["record"])
    assert history.records[:2] == before_records

    day6_after_late = history.as_of(
        inp["tenant_id"],
        inp["device_id"],
        inp["subject"],
        inp["query_valid_at"],
        inp["snapshot_known_at"],
    )
    assert day6_after_late == day6_snapshot

    day11_day3 = history.as_of(
        inp["tenant_id"],
        inp["device_id"],
        inp["subject"],
        inp["query_valid_at"],
        inp["post_ingest_known_at"],
    )
    assert day11_day3["observation_id"] == exp["known_at_day11_observation_id"]
    assert day11_day3["value"] == exp["known_at_day11_value"]

    day11_day6 = history.as_of(
        inp["tenant_id"],
        inp["device_id"],
        inp["subject"],
        "2026-01-06T00:00:00+00:00",
        inp["post_ingest_known_at"],
    )
    assert day11_day6["observation_id"] == exp["day6_valid_known_at_day11_observation_id"]
    assert day11_day6["value"] == exp["day6_valid_known_at_day11_value"]


def test_hist02_archived_correction_traceable_under_authorization() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "hist-02-archived-correction-traceable-under-authorization")
    scenario = _scenario(fixture, case["scenario_ref"])
    assert _run_single_scenario(scenario) == []

    inp = case["input"]
    exp = case["expected"]
    history = hom.ObservationHistory()
    history.append(scenario["steps"][0]["record"])
    history.append(scenario["steps"][1]["record"])

    pre_corr = history.as_of(
        inp["tenant_id"],
        inp["device_id"],
        inp["subject"],
        "2026-01-02T00:00:00+00:00",
        inp["pre_correction_known_at"],
    )
    post_corr = history.as_of(
        inp["tenant_id"],
        inp["device_id"],
        inp["subject"],
        "2026-01-02T00:00:00+00:00",
        inp["post_correction_known_at"],
    )
    assert pre_corr["value"] == exp["pre_correction_value"]
    assert post_corr["value"] == exp["post_correction_value"]

    member_lineage = [
        [rec["observation_id"], rec["value"], rec.get("archived", False)]
        for rec in history.lineage(inp["tenant_id"], inp["original_observation_id"], "member")
    ]
    auditor_lineage = [
        [rec["observation_id"], rec["value"], rec.get("archived", False)]
        for rec in history.lineage(inp["tenant_id"], inp["original_observation_id"], "auditor")
    ]
    assert member_lineage == exp["member_lineage"]
    assert auditor_lineage == exp["auditor_lineage"]


def test_hist03_chained_corrections_and_inclusive_bitemporal_boundaries() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "hist-03-chained-corrections-and-bitemporal-boundaries")
    records = case["input"]["records"]
    queries = case["input"]["queries"]
    exp = case["expected"]

    history = hom.ObservationHistory()
    for record in records:
        history.append(record)

    tenant_id = records[0]["tenant_id"]
    device_id = records[0]["device_id"]
    subject = records[0]["subject"]

    for query in queries:
        got = history.as_of(tenant_id, device_id, subject, query["valid_at"], query["known_at"])
        if query.get("expect") is None and "expect_observation_id" not in query:
            assert got is None
        else:
            assert got is not None
            assert got["observation_id"] == query["expect_observation_id"]
            assert got["value"] == query["expect_value"]

    member_ids = [r["observation_id"] for r in history.lineage(tenant_id, records[0]["observation_id"], "member")]
    assert member_ids == exp["member_lineage_ids"]

    # Querying lineage from any link in the chain yields the same full auditor chain
    for link in records:
        auditor = [
            [r["observation_id"], r["value"], r["archived"]]
            for r in history.lineage(tenant_id, link["observation_id"], "auditor")
        ]
        assert auditor == exp["auditor_lineage"]

    # Superseding an already-superseded non-head record must fail
    with pytest.raises(hom.HistoryError, match="already superseded"):
        history.append(
            {
                "tenant_id": tenant_id,
                "device_id": device_id,
                "subject": subject,
                "observation_id": "11111111-1111-4111-8111-111111111104",
                "observed_at": "2026-01-02T00:00:00+00:00",
                "ingested_at": "2026-01-07T00:00:00+00:00",
                "kind": "correction",
                "value": 32,
                "supersedes": records[0]["observation_id"],
            }
        )


def test_hist04_privacy_tombstones_erasure_and_retention_expiry_purge_values() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "hist-04-privacy-tombstone-erasure-and-retention-expiry")
    assert _run_single_scenario(_scenario(fixture, case["scenario_ref"])) == []

    records = case["input"]["records"]
    exp = case["expected"]
    history = hom.ObservationHistory()
    for record in records:
        history.append(record)

    assert "synthetic-host-retention-test" not in json.dumps(history.records)
    assert history.purges == [exp["purge_log"]]

    tenant_id = records[0]["tenant_id"]
    device_id = records[0]["device_id"]
    subject = records[0]["subject"]
    obs_id = records[0]["observation_id"]

    pre = history.as_of(tenant_id, device_id, subject, "2026-01-02T00:00:00+00:00", "2026-01-03T00:00:00+00:00")
    assert pre is not None
    assert {k: pre[k] for k in exp["pre_tombstone_as_of"]} == exp["pre_tombstone_as_of"]

    post = history.as_of(tenant_id, device_id, subject, "2026-01-02T00:00:00+00:00", "2026-01-05T00:00:00+00:00")
    assert post is exp["post_tombstone_as_of"]

    assert history.lineage(tenant_id, obs_id, "member") == exp["member_lineage"]
    auditor = [[r["observation_id"], r["value"], r["archived"]] for r in history.lineage(tenant_id, obs_id, "auditor")]
    assert auditor == exp["auditor_lineage"]


def test_hist05_missing_observed_at_stays_untimed_and_never_placed_in_valid_time() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "hist-05-missing-observed-at-untimed-never-in-valid-time")
    scenario = _scenario(fixture, case["scenario_ref"])
    assert _run_single_scenario(scenario) == []

    inp = case["input"]
    exp = case["expected"]
    history = hom.ObservationHistory()
    history.append(scenario["steps"][0]["record"])

    assert (
        history.as_of(
            inp["tenant_id"],
            inp["device_id"],
            inp["subject"],
            "2026-01-30T00:00:00+00:00",
            "2026-01-30T00:00:00+00:00",
        )
        is exp["as_of_result"]
    )
    assert (
        history.untimed(inp["tenant_id"], inp["device_id"], inp["subject"], "2026-01-01T00:00:00+00:00")
        == exp["untimed_before_ingest"]
    )
    assert (
        history.untimed(inp["tenant_id"], inp["device_id"], inp["subject"], "2026-01-03T00:00:00+00:00")
        == exp["untimed_after_ingest"]
    )
    assert history.records[0]["observed_at"] is None


def test_hist06_cross_tenant_and_unauthorized_role_refused() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "hist-06-unauthorized-role-and-cross-tenant-refused")
    scenario = _scenario(fixture, case["scenario_ref"])
    assert _run_single_scenario(scenario) == []

    inp = case["input"]
    exp = case["expected"]
    history = hom.ObservationHistory()
    history.append(scenario["steps"][0]["record"])

    assert (
        history.as_of(
            inp["other_tenant_id"],
            inp["device_id"],
            inp["subject"],
            "2026-01-02T00:00:00+00:00",
            "2026-01-02T00:00:00+00:00",
        )
        is exp["cross_tenant_as_of"]
    )

    with pytest.raises(hom.HistoryError, match=exp["cross_tenant_lineage_error_contains"]):
        history.lineage(inp["other_tenant_id"], inp["observation_id"], "auditor")

    with pytest.raises(hom.HistoryError, match=exp["unknown_observation_error_contains"]):
        history.lineage(inp["owner_tenant_id"], inp["unknown_observation_id"], "auditor")

    for bad_role in inp["unauthorized_roles"]:
        with pytest.raises(hom.HistoryError, match=exp["unknown_role_error_contains"]):
            history.lineage(inp["owner_tenant_id"], inp["observation_id"], bad_role)


def test_hist07_append_only_and_tombstone_guards_refuse_without_mutating_history() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "hist-07-append-only-and-tombstone-guards-rejected")
    assert _run_single_scenario(_scenario(fixture, case["scenario_ref"])) == []

    history = hom.ObservationHistory()
    history.append(case["input"]["base_record"])
    baseline = copy.deepcopy(history.records)

    rejected = case["input"]["rejected_records"]
    assert len(rejected) == case["expected"]["rejected_count"] == 12

    for entry in rejected:
        with pytest.raises(hom.HistoryError) as exc_info:
            history.append(entry["record"])
        assert entry["error_contains"] in str(exc_info.value), entry["label"]
        assert history.records == baseline, entry["label"]
        assert history.purges == [], entry["label"]


def test_hist08_unsupported_platforms_and_architectural_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    bounds = pre["collection_boundaries"]
    assert bounds["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert bounds["unit_specific_schema"] == "user_data"
    assert bounds["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert bounds["preserve_source_payload_lineage"] is True
    assert bounds["unverified_fields_explicit"] is True
    assert bounds["separate_compute_opt_in_required"] is True
    assert bounds["compute_opt_in_granted"] is False

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections

    unsupported = pre["unsupported_platforms_or_permissions"]
    case = _boundary_case(fixture, "hist-08-unsupported-live-db-and-compute-opt-in-gate")
    assert unsupported["live_postgresql_history_storage"] == case["expected"]["live_db_disposition"]
    assert unsupported["backup_and_archive_retention_purge"] == case["expected"]["backup_purge_disposition"]
    assert case["preconditions"]["passive_discovery_granted"] is True
    assert case["preconditions"]["separate_compute_opt_in_required"] is True
    assert case["preconditions"]["compute_opt_in_granted"] is False
    assert case["expected"]["compute_participation_allowed"] is False
    assert case["expected"]["auditor_lineage_allowed_for_member"] is False
    assert case["observed_outcome"]["live_db_executed"] is False
    assert case["observed_outcome"]["compute_participation_allowed"] is False


# ------------------------------------------------------------------ negative controls


def test_negative_controls_catch_weakened_history_implementations() -> None:
    # 1. Ignoring known_at must fail late-offline-report-keeps-what-saw-when
    original_as_of = hom.ObservationHistory.as_of
    hom.ObservationHistory.as_of = lambda self, t, d, s, valid, known: original_as_of(
        self, t, d, s, valid, "2099-01-01T00:00:00+00:00"
    )
    try:
        failures = hom.run_fixture(FIXTURE_PATH)
    finally:
        hom.ObservationHistory.as_of = original_as_of
    assert any("late-offline-report" in item for item in failures)

    # 2. Exposing archived records to member role must fail correction-archived-and-traceable-for-auditors
    original_lineage = hom.ObservationHistory.lineage
    hom.ObservationHistory.lineage = lambda self, t, oid, role: original_lineage(self, t, oid, "auditor")
    try:
        failures = hom.run_fixture(FIXTURE_PATH)
    finally:
        hom.ObservationHistory.lineage = original_lineage
    assert any("correction-archived" in item for item in failures)

    # 3. Skipping value purge on tombstone must fail privacy-tombstone-purges-value
    original_append = hom.ObservationHistory.append

    def keep_value(self: Any, record: dict[str, Any]) -> None:
        target = self._find(record.get("supersedes")) if record.get("kind") == "tombstone" else None
        saved = copy.deepcopy(target)
        original_append(self, record)
        if saved is not None and target is not None:
            target.clear()
            target.update(saved)

    hom.ObservationHistory.append = keep_value
    try:
        failures = hom.run_fixture(FIXTURE_PATH)
    finally:
        hom.ObservationHistory.append = original_append
    assert any("privacy-tombstone" in item for item in failures)
