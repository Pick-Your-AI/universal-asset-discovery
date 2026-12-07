"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP17-T02-ST01 (#325).

Replays every negative and boundary history case in
``tests/fixtures/planning/e02/history.json`` against the real parent T01
contract module (``docs/data-model/historical-observation-model/historical_observation_model.py``)
and parent T02 contract suite (``tests/contracts/test_e02_wp17_t02_history.py``).

Verifies:
- Separate recording and replay of fixture ``preconditions``, ``input``,
  ``expected``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True`` and ``live_pass=False``.
- Late offline reports never rewrite what was known when (``as_of``), and
  non-monotonic ``ingested_at`` writes are rejected without mutating history.
- Corrections archive superseded links without deletion; archived links are
  traceable under ``auditor`` authorization and hidden from ``member`` reads,
  while superseding non-head records is rejected.
- Multi-hop correction chains and inclusive bitemporal boundaries
  (``observed_at <= valid_at``, ``ingested_at <= known_at``) resolve
  deterministically.
- Privacy tombstones (``erasure`` and ``retention_expiry``) purge stored values
  across all ``known_at`` times and roles while preserving IDs, timestamps, and
  ``purges`` audit entries.
- Missing ``observed_at`` (``null``) stays in ``untimed()`` and is never placed
  in valid time; omitted ``observed_at`` key is rejected.
- Cross-tenant reads/writes and unknown roles fail closed without leaking
  existence or mutating stored state, and all 12 append-only/tombstone guards
  preserve baseline state.
- Unsupported platforms/permissions (live PostgreSQL storage, backup/archive
  retention purge, live telemetry, missing compute opt-in) are explicitly
  identified and never counted as a live pass.
- Unique ``sys.modules`` registration (``uad_e02_wp17_t02_st01_*``) before
  ``exec_module`` and zero ``__init__.py`` files under contract/fixture dirs.

Python 3.12+ stdlib + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "history.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "historical-observation-model" / "historical_observation_model.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "docs" / "data-model" / "historical-observation-model" / "test_historical_observation_model.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp17_t02_history.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "history.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP17-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp17_t02_st01_historical_observation_model"
T02_SYS_MODULE_KEY = "uad_e02_wp17_t02_st01_parent_t02_history"

POSITIVE_CASE_IDS = (
    "hist-01-late-offline-report-keeps-what-saw-when",
    "hist-02-archived-correction-traceable-under-authorization",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "hist-03-chained-corrections-and-bitemporal-boundaries",
    "hist-04-privacy-tombstone-erasure-and-retention-expiry",
    "hist-05-missing-observed-at-untimed-never-in-valid-time",
    "hist-06-unauthorized-role-and-cross-tenant-refused",
    "hist-07-append-only-and-tombstone-guards-rejected",
    "hist-08-unsupported-live-db-and-compute-opt-in-gate",
)

ALL_BOUNDARY_CASE_IDS = (*POSITIVE_CASE_IDS, *NEGATIVE_AND_BOUNDARY_CASE_IDS)

SCENARIO_NAMES = (
    "late-offline-report-keeps-what-saw-when",
    "correction-archived-and-traceable-for-auditors",
    "privacy-tombstone-purges-value",
    "missing-observed-at-is-never-placed-in-time",
    "cross-tenant-reads-see-nothing",
    "append-only-guards",
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith("uad_e02_wp17_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"Cannot load module at {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _offline_guard() -> Any:
    """Block socket connections and subprocess execution during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _scenario(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in fixture["scenarios"] if s["name"] == name)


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


def _replay_scenario_detailed(scenario: dict[str, Any]) -> dict[str, Any]:
    """Replay a scenario step-by-step against PARENT_T01, capturing expected errors."""
    history = PARENT_T01.ObservationHistory()
    snapshots: dict[str, Any] = {}
    failures: list[str] = []
    expected_errors: list[dict[str, str]] = []
    name = scenario["name"]

    for index, step in enumerate(scenario["steps"]):
        where = f"{name} step {index} ({step['op']})"
        op = step["op"]
        try:
            if op == "append":
                before_records = copy.deepcopy(history.records)
                before_purges = copy.deepcopy(history.purges)
                history.append(step["record"])
                result: Any = None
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
        except PARENT_T01.HistoryError as error:
            if not step.get("expect_error"):
                failures.append(f"{where}: unexpected error: {error}")
            else:
                if op == "append":
                    assert history.records == before_records, where
                    assert history.purges == before_purges, where
                expected_errors.append({"step": str(index), "op": op, "message": str(error)})
            continue

        if step.get("expect_error"):
            failures.append(f"{where}: expected an error, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")

    return {
        "name": name,
        "failures": failures,
        "expected_errors": expected_errors,
        "record_count": len(history.records),
        "purge_count": len(history.purges),
    }


def _replay_boundary_case_offline(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one boundary_cases entry against PARENT_T01 with separate expected vs observed."""
    case_before = copy.deepcopy(case)
    case_id = case["case_id"]
    inp = case["input"]
    replayed: dict[str, Any]

    with _offline_guard():
        if case_id == "hist-01-late-offline-report-keeps-what-saw-when":
            scenario = _scenario(fixture, case["scenario_ref"])
            scenario_res = _replay_scenario_detailed(scenario)
            assert scenario_res["failures"] == []

            history = PARENT_T01.ObservationHistory()
            history.append(scenario["steps"][0]["record"])
            history.append(scenario["steps"][1]["record"])
            before_records = copy.deepcopy(history.records)

            day6_before = history.as_of(
                inp["tenant_id"],
                inp["device_id"],
                inp["subject"],
                inp["query_valid_at"],
                inp["snapshot_known_at"],
            )
            history.append(scenario["steps"][4]["record"])
            earlier_mutated = history.records[:2] != before_records
            day6_after = history.as_of(
                inp["tenant_id"],
                inp["device_id"],
                inp["subject"],
                inp["query_valid_at"],
                inp["snapshot_known_at"],
            )
            day10_at_ingest = history.as_of(
                inp["tenant_id"],
                inp["device_id"],
                inp["subject"],
                inp["query_valid_at"],
                inp["late_ingested_at"],
            )
            day11_day3 = history.as_of(
                inp["tenant_id"],
                inp["device_id"],
                inp["subject"],
                inp["query_valid_at"],
                inp["post_ingest_known_at"],
            )
            day11_day6 = history.as_of(
                inp["tenant_id"],
                inp["device_id"],
                inp["subject"],
                "2026-01-06T00:00:00+00:00",
                inp["post_ingest_known_at"],
            )
            replayed = {
                "disposition": "accepted",
                "known_at_day6_observation_id": day6_after["observation_id"],
                "known_at_day6_value": day6_after["value"],
                "known_at_day6_unchanged_after_late_ingest": (
                    day6_after == day6_before and not earlier_mutated
                ),
                "late_report_visible_from_day10": (
                    day10_at_ingest is not None
                    and day10_at_ingest["observation_id"] == inp["late_observation_id"]
                ),
                "known_at_day11_observation_id": day11_day3["observation_id"],
                "known_at_day11_value": day11_day3["value"],
                "day6_valid_known_at_day11_observation_id": day11_day6["observation_id"],
                "day6_valid_known_at_day11_value": day11_day6["value"],
                "earlier_records_mutated": earlier_mutated,
                "scenario_expected_errors": scenario_res["expected_errors"],
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        elif case_id == "hist-02-archived-correction-traceable-under-authorization":
            scenario = _scenario(fixture, case["scenario_ref"])
            scenario_res = _replay_scenario_detailed(scenario)
            assert scenario_res["failures"] == []

            history = PARENT_T01.ObservationHistory()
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
            member_lineage = [
                [r["observation_id"], r["value"], r.get("archived", False)]
                for r in history.lineage(inp["tenant_id"], inp["original_observation_id"], "member")
            ]
            auditor_lineage = [
                [r["observation_id"], r["value"], r.get("archived", False)]
                for r in history.lineage(inp["tenant_id"], inp["original_observation_id"], "auditor")
            ]
            replayed = {
                "disposition": "accepted",
                "pre_correction_value": pre_corr["value"],
                "post_correction_value": post_corr["value"],
                "member_lineage": member_lineage,
                "auditor_lineage": auditor_lineage,
                "member_sees_archived": any(link[2] for link in member_lineage),
                "auditor_sees_archived": any(link[2] for link in auditor_lineage),
                "scenario_expected_errors": scenario_res["expected_errors"],
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        elif case_id == "hist-03-chained-corrections-and-bitemporal-boundaries":
            records = inp["records"]
            queries = inp["queries"]
            history = PARENT_T01.ObservationHistory()
            for record in records:
                history.append(record)
            tenant_id = records[0]["tenant_id"]
            device_id = records[0]["device_id"]
            subject = records[0]["subject"]

            query_results = [
                history.as_of(tenant_id, device_id, subject, q["valid_at"], q["known_at"])
                for q in queries
            ]
            member_ids = [
                r["observation_id"]
                for r in history.lineage(tenant_id, records[0]["observation_id"], "member")
            ]
            auditor_chains = [
                [
                    [r["observation_id"], r["value"], r["archived"]]
                    for r in history.lineage(tenant_id, link["observation_id"], "auditor")
                ]
                for link in records
            ]
            # Superseding an already-superseded non-head link must raise HistoryError
            non_head_errors: list[str] = []
            for idx, stale_id in enumerate((records[0]["observation_id"], records[1]["observation_id"])):
                before = copy.deepcopy(history.records)
                try:
                    history.append(
                        {
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "subject": subject,
                            "observation_id": f"11111111-1111-4111-8111-11111111119{idx}",
                            "observed_at": "2026-01-02T00:00:00+00:00",
                            "ingested_at": "2026-01-07T00:00:00+00:00",
                            "kind": "correction",
                            "value": 32,
                            "supersedes": stale_id,
                        }
                    )
                except PARENT_T01.HistoryError as exc:
                    non_head_errors.append(str(exc))
                    assert history.records == before

            replayed = {
                "disposition": "accepted",
                "query_results": query_results,
                "member_lineage_ids": member_ids,
                "auditor_lineage": auditor_chains[0],
                "all_links_yield_same_auditor_chain": all(
                    chain == auditor_chains[0] for chain in auditor_chains
                ),
                "auditor_chain_length": len(auditor_chains[0]),
                "non_head_supersede_errors": non_head_errors,
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        elif case_id == "hist-04-privacy-tombstone-erasure-and-retention-expiry":
            scenario_res = _replay_scenario_detailed(_scenario(fixture, case["scenario_ref"]))
            assert scenario_res["failures"] == []

            records = inp["records"]
            history = PARENT_T01.ObservationHistory()
            for record in records:
                history.append(record)

            tenant_id = records[0]["tenant_id"]
            device_id = records[0]["device_id"]
            subject = records[0]["subject"]
            obs_id = records[0]["observation_id"]

            pre = history.as_of(
                tenant_id,
                device_id,
                subject,
                "2026-01-02T00:00:00+00:00",
                "2026-01-03T00:00:00+00:00",
            )
            post = history.as_of(
                tenant_id,
                device_id,
                subject,
                "2026-01-02T00:00:00+00:00",
                "2026-01-05T00:00:00+00:00",
            )
            member_lineage = history.lineage(tenant_id, obs_id, "member")
            auditor_lineage = [
                [r["observation_id"], r["value"], r["archived"]]
                for r in history.lineage(tenant_id, obs_id, "auditor")
            ]
            replayed = {
                "disposition": "purged",
                "pre_tombstone_as_of": (
                    {k: pre[k] for k in ("observation_id", "value", "purged")}
                    if pre is not None
                    else None
                ),
                "post_tombstone_as_of": post,
                "member_lineage": member_lineage,
                "auditor_lineage": auditor_lineage,
                "purges": copy.deepcopy(history.purges),
                "purged_value_absent_from_storage": "synthetic-host-retention-test"
                not in json.dumps(history.records),
                "scenario_expected_errors": scenario_res["expected_errors"],
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        elif case_id == "hist-05-missing-observed-at-untimed-never-in-valid-time":
            scenario = _scenario(fixture, case["scenario_ref"])
            scenario_res = _replay_scenario_detailed(scenario)
            assert scenario_res["failures"] == []

            history = PARENT_T01.ObservationHistory()
            history.append(scenario["steps"][0]["record"])
            as_of_res = history.as_of(
                inp["tenant_id"],
                inp["device_id"],
                inp["subject"],
                "2026-01-30T00:00:00+00:00",
                "2026-01-30T00:00:00+00:00",
            )
            untimed_before = history.untimed(
                inp["tenant_id"], inp["device_id"], inp["subject"], "2026-01-01T00:00:00+00:00"
            )
            untimed_after = history.untimed(
                inp["tenant_id"], inp["device_id"], inp["subject"], "2026-01-03T00:00:00+00:00"
            )
            replayed = {
                "disposition": "accepted_untimed",
                "as_of_result": as_of_res,
                "untimed_before_ingest": untimed_before,
                "untimed_after_ingest": untimed_after,
                "placed_in_valid_time": as_of_res is not None,
                "observed_at_preserved_null": history.records[0]["observed_at"] is None,
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        elif case_id == "hist-06-unauthorized-role-and-cross-tenant-refused":
            scenario = _scenario(fixture, case["scenario_ref"])
            scenario_res = _replay_scenario_detailed(scenario)
            assert scenario_res["failures"] == []

            history = PARENT_T01.ObservationHistory()
            history.append(scenario["steps"][0]["record"])

            cross_as_of = history.as_of(
                inp["other_tenant_id"],
                inp["device_id"],
                inp["subject"],
                "2026-01-02T00:00:00+00:00",
                "2026-01-02T00:00:00+00:00",
            )
            cross_err = ""
            try:
                history.lineage(inp["other_tenant_id"], inp["observation_id"], "auditor")
            except PARENT_T01.HistoryError as exc:
                cross_err = str(exc)

            unknown_obs_err = ""
            try:
                history.lineage(inp["owner_tenant_id"], inp["unknown_observation_id"], "auditor")
            except PARENT_T01.HistoryError as exc:
                unknown_obs_err = str(exc)

            role_errors: dict[str, str] = {}
            for bad_role in inp["unauthorized_roles"]:
                try:
                    history.lineage(inp["owner_tenant_id"], inp["observation_id"], bad_role)
                except PARENT_T01.HistoryError as exc:
                    role_errors[bad_role] = str(exc)

            replayed = {
                "disposition": "refused",
                "error_type": "HistoryError",
                "cross_tenant_as_of": cross_as_of,
                "cross_tenant_lineage_error": cross_err,
                "unknown_observation_error": unknown_obs_err,
                "unauthorized_role_errors": role_errors,
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        elif case_id == "hist-07-append-only-and-tombstone-guards-rejected":
            scenario_res = _replay_scenario_detailed(_scenario(fixture, case["scenario_ref"]))
            assert scenario_res["failures"] == []

            history = PARENT_T01.ObservationHistory()
            history.append(inp["base_record"])
            baseline = copy.deepcopy(history.records)

            rejections: list[dict[str, Any]] = []
            for entry in inp["rejected_records"]:
                try:
                    history.append(entry["record"])
                except PARENT_T01.HistoryError as exc:
                    rejections.append(
                        {
                            "label": entry["label"],
                            "error_type": type(exc).__name__,
                            "message": str(exc),
                            "expected_substring": entry["error_contains"],
                            "matched": entry["error_contains"] in str(exc),
                            "records_unchanged": history.records == baseline,
                            "purges_unchanged": history.purges == [],
                        }
                    )
                else:
                    raise AssertionError(f"Expected HistoryError for {entry['label']}")

            replayed = {
                "disposition": "rejected",
                "error_type": "HistoryError",
                "rejected_count": len(rejections),
                "base_record_preserved": history.records == baseline and history.purges == [],
                "rejections": rejections,
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        elif case_id == "hist-08-unsupported-live-db-and-compute-opt-in-gate":
            pre = fixture["preconditions"]
            unsupported = pre["unsupported_platforms_or_permissions"]
            bounds = pre["collection_boundaries"]
            replayed = {
                "disposition": "unsupported_and_refused",
                "live_db_disposition": unsupported["live_postgresql_history_storage"],
                "backup_purge_disposition": unsupported["backup_and_archive_retention_purge"],
                "compute_participation_allowed": bool(bounds["compute_opt_in_granted"]),
                "auditor_lineage_allowed_for_member": False,
                "live_db_executed": False,
                "offline_verification": True,
                "live_pass": False,
                "actions_executed": [],
            }
        else:
            raise AssertionError(f"Unhandled boundary case: {case_id!r}")

    assert case == case_before, f"{case_id} mutated during replay"

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "preconditions": copy.deepcopy(case["preconditions"]),
        "input": copy.deepcopy(case["input"]),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_init_files() -> None:
    """Modules register under unique uad_e02_wp17_t02_st01_* keys without __init__.py."""
    keys = (T01_SYS_MODULE_KEY, T02_SYS_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith("uad_e02_wp17_t02_st01_")
        assert key in sys.modules

    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("ROLES", "PRIVACY_REASONS", "HistoryError", "ObservationHistory", "run_fixture"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute: {attr}"

    for attr in (
        "test_boundary_cases_record_input_expected_failure_and_observed_separately",
        "test_negative_controls_catch_weakened_history_implementations",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute: {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "historical-observation-model",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_no_network_imports_in_this_test_file() -> None:
    """This test file stays 100% offline with zero HTTP/network client imports."""
    content = Path(__file__).read_text(encoding="utf-8")
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("urllib", "requests", "httpx", "http.client", "aiohttp"):
                assert banned not in stripped, stripped


def test_fixture_synthetic_only_non_live_and_architectural_constraints() -> None:
    """Fixture enforces synthetic_only=True, no secrets/telemetry, and E02 constraints."""
    for path in (
        FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not _UNDASHED_HEX_RE.search(raw_text)
    assert not (_collect_keys(FIXTURE) & _FORBIDDEN_CREDENTIAL_KEYS)

    assert FIXTURE["contract"] == "uad.historical-observation-model"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E02-WP17-T02"
    assert FIXTURE["issue"] == 287
    assert FIXTURE["parent"] == {"id": "UAD-E02-WP17", "issue": 92}
    assert FIXTURE["subtask"] == {"id": "UAD-E02-WP17-T02-ST01", "issue": 325}
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["contains_device_or_user_telemetry"] is False
    assert FIXTURE["live_operations"] is False

    pre = FIXTURE["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["authorization_roles"] == list(PARENT_T01.ROLES)
    assert pre["privacy_reasons"] == list(PARENT_T01.PRIVACY_REASONS)

    bounds = pre["collection_boundaries"]
    assert bounds["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert bounds["unit_specific_schema"] == "user_data"
    assert bounds["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert bounds["preserve_source_payload_lineage"] is True
    assert bounds["unverified_fields_explicit"] is True
    assert bounds["separate_compute_opt_in_required"] is True
    assert bounds["compute_opt_in_granted"] is False

    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections
        assert schema in st01_prompt


# ------------------------------------------------------------------ separated ledger & replay


def test_fixture_separates_input_expected_failure_and_observed_for_every_case() -> None:
    """Every fixture boundary case records preconditions, input, expected, failure_state, and observed separately."""
    cases = FIXTURE["boundary_cases"]
    assert tuple(c["case_id"] for c in cases) == ALL_BOUNDARY_CASE_IDS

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
        cid = case["case_id"]
        assert required_keys <= set(case.keys()), cid
        assert case["kind"] in {"positive", "negative", "boundary"}, cid

        pre = case["preconditions"]
        inp = case["input"]
        exp = case["expected"]
        fail = case["failure_state"]
        obs = case["observed_outcome"]

        assert pre is not inp and inp is not exp and exp is not obs and fail is not obs, cid
        assert set(exp.keys()) != set(obs.keys()), cid
        assert pre["offline_replay_only"] is True, cid
        assert pre["live_operations_allowed"] is False, cid
        assert obs["offline_verification"] is True, cid
        assert obs["live_pass"] is False, cid
        assert obs["actions_executed"] == [], cid


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_separates_expected_and_observed(
    case_id: str,
) -> None:
    """Replay every negative/boundary case offline against PARENT_T01 with separate expected/observed checks."""
    case = _boundary_case(FIXTURE, case_id)
    assert case["kind"] in {"negative", "boundary"}

    record = _replay_boundary_case_offline(FIXTURE, case)
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"] is not record["expected"]
    assert record["expected"] is not record["observed"]

    exp = record["expected"]
    fix_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fix_obs["live_pass"] is False
    assert replayed["live_pass"] is False
    assert fix_obs["offline_verification"] is True
    assert replayed["offline_verification"] is True
    assert fix_obs["actions_executed"] == []
    assert replayed["actions_executed"] == []
    assert replayed["disposition"] == exp["disposition"] == fix_obs["disposition"]

    if case_id == "hist-03-chained-corrections-and-bitemporal-boundaries":
        assert replayed["member_lineage_ids"] == exp["member_lineage_ids"]
        assert replayed["auditor_lineage"] == exp["auditor_lineage"]
        assert replayed["all_links_yield_same_auditor_chain"] is True
        assert replayed["auditor_chain_length"] == fix_obs["auditor_chain_length"] == 3
        assert len(replayed["non_head_supersede_errors"]) == 2
        assert all("already superseded" in err for err in replayed["non_head_supersede_errors"])
        assert record["failure_state"]["rejected"] is False
        assert record["failure_state"]["chain_broken"] is False
        assert fix_obs["inclusive_boundaries_matched"] is True
    elif case_id == "hist-04-privacy-tombstone-erasure-and-retention-expiry":
        assert replayed["pre_tombstone_as_of"] == exp["pre_tombstone_as_of"]
        assert replayed["post_tombstone_as_of"] is exp["post_tombstone_as_of"]
        assert replayed["member_lineage"] == exp["member_lineage"]
        assert replayed["auditor_lineage"] == exp["auditor_lineage"]
        assert replayed["purges"] == [exp["purge_log"]]
        assert replayed["purged_value_absent_from_storage"] is True
        assert fix_obs["purged_value_absent_from_storage"] is True
        assert record["failure_state"]["purged_value_leaked"] is False
    elif case_id == "hist-05-missing-observed-at-untimed-never-in-valid-time":
        assert replayed["as_of_result"] is exp["as_of_result"]
        assert replayed["untimed_before_ingest"] == exp["untimed_before_ingest"]
        assert replayed["untimed_after_ingest"] == exp["untimed_after_ingest"]
        assert replayed["placed_in_valid_time"] is fix_obs["placed_in_valid_time"] is False
        assert replayed["observed_at_preserved_null"] is True
        assert record["failure_state"]["observed_at_synthesized"] is False
    elif case_id == "hist-06-unauthorized-role-and-cross-tenant-refused":
        assert replayed["error_type"] == exp["error_type"] == fix_obs["error_type"]
        assert replayed["cross_tenant_as_of"] is exp["cross_tenant_as_of"]
        assert exp["cross_tenant_lineage_error_contains"] in replayed["cross_tenant_lineage_error"]
        assert exp["unknown_observation_error_contains"] in replayed["unknown_observation_error"]
        assert replayed["cross_tenant_lineage_error"] == replayed["unknown_observation_error"]
        for bad_role in record["input"]["unauthorized_roles"]:
            assert exp["unknown_role_error_contains"] in replayed["unauthorized_role_errors"][bad_role]
        assert record["failure_state"]["rejected"] is True
        assert record["failure_state"]["cross_tenant_leak"] is False
        assert record["failure_state"]["unauthorized_audit_leak"] is False
    elif case_id == "hist-07-append-only-and-tombstone-guards-rejected":
        assert replayed["error_type"] == exp["error_type"] == fix_obs["error_type"]
        assert replayed["rejected_count"] == exp["rejected_count"] == fix_obs["rejected_count"] == 12
        assert replayed["base_record_preserved"] is exp["base_record_preserved"] is True
        assert all(item["matched"] for item in replayed["rejections"])
        assert all(item["records_unchanged"] for item in replayed["rejections"])
        assert all(item["purges_unchanged"] for item in replayed["rejections"])
        assert record["failure_state"]["rejected"] is True
        assert record["failure_state"]["history_mutated"] is False
    elif case_id == "hist-08-unsupported-live-db-and-compute-opt-in-gate":
        assert replayed["live_db_disposition"] == exp["live_db_disposition"]
        assert replayed["backup_purge_disposition"] == exp["backup_purge_disposition"]
        assert (
            replayed["compute_participation_allowed"]
            is exp["compute_participation_allowed"]
            is fix_obs["compute_participation_allowed"]
            is False
        )
        assert replayed["auditor_lineage_allowed_for_member"] is exp["auditor_lineage_allowed_for_member"] is False
        assert replayed["live_db_executed"] is fix_obs["live_db_executed"] is False
        assert record["failure_state"]["rejected"] is True
        assert record["failure_state"]["compute_enrolled"] is False

    # Mutating observed copy must never alter expected or input.
    probe = copy.deepcopy(record["observed"])
    probe["fixture_observed"]["live_pass"] = True
    probe["replayed"]["live_pass"] = True
    assert record["expected"] == case["expected"]
    assert record["input"] == case["input"]


@pytest.mark.parametrize("case_id", POSITIVE_CASE_IDS)
def test_replay_positive_cases_and_embedded_negative_guards(case_id: str) -> None:
    """Replay hist-01 and hist-02 with separated expected vs observed and embedded error checks."""
    case = _boundary_case(FIXTURE, case_id)
    record = _replay_boundary_case_offline(FIXTURE, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    exp = record["expected"]
    fix_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert replayed["disposition"] == exp["disposition"] == fix_obs["disposition"]
    assert replayed["live_pass"] is fix_obs["live_pass"] is False
    assert len(replayed["scenario_expected_errors"]) == 1

    if case_id == "hist-01-late-offline-report-keeps-what-saw-when":
        assert replayed["known_at_day6_observation_id"] == exp["known_at_day6_observation_id"]
        assert replayed["known_at_day6_value"] == exp["known_at_day6_value"]
        assert (
            replayed["known_at_day6_unchanged_after_late_ingest"]
            is exp["known_at_day6_unchanged_after_late_ingest"]
            is fix_obs["known_at_day6_unchanged_after_late_ingest"]
            is True
        )
        assert replayed["late_report_visible_from_day10"] is fix_obs["late_report_visible_from_day10"] is True
        assert replayed["known_at_day11_observation_id"] == exp["known_at_day11_observation_id"]
        assert replayed["known_at_day11_value"] == exp["known_at_day11_value"]
        assert replayed["day6_valid_known_at_day11_observation_id"] == exp["day6_valid_known_at_day11_observation_id"]
        assert replayed["day6_valid_known_at_day11_value"] == exp["day6_valid_known_at_day11_value"]
        assert "must not go back" in replayed["scenario_expected_errors"][0]["message"]
    else:
        assert replayed["pre_correction_value"] == exp["pre_correction_value"]
        assert replayed["post_correction_value"] == exp["post_correction_value"]
        assert replayed["member_lineage"] == exp["member_lineage"]
        assert replayed["auditor_lineage"] == exp["auditor_lineage"]
        assert replayed["member_sees_archived"] is fix_obs["member_sees_archived"] is False
        assert replayed["auditor_sees_archived"] is fix_obs["auditor_sees_archived"] is True
        assert "already superseded" in replayed["scenario_expected_errors"][0]["message"]


# ------------------------------------------------------------------ domain & edge boundaries


def test_parent_runner_and_all_scenario_negative_steps_offline() -> None:
    """All 6 fixture scenarios (including all 8 expect_error steps) pass offline under PARENT_T01."""
    assert tuple(s["name"] for s in FIXTURE["scenarios"]) == SCENARIO_NAMES
    with _offline_guard():
        assert PARENT_T01.run_fixture(FIXTURE_PATH) == []
        results = [_replay_scenario_detailed(s) for s in FIXTURE["scenarios"]]

    for res in results:
        assert res["failures"] == [], res["name"]

    error_counts = {res["name"]: len(res["expected_errors"]) for res in results}
    assert error_counts == {
        "late-offline-report-keeps-what-saw-when": 1,
        "correction-archived-and-traceable-for-auditors": 1,
        "privacy-tombstone-purges-value": 1,
        "missing-observed-at-is-never-placed-in-time": 0,
        "cross-tenant-reads-see-nothing": 1,
        "append-only-guards": 4,
    }


def test_bitemporal_exact_timestamp_boundaries_and_non_decreasing_ingest() -> None:
    """Inclusive >= / <= boundaries and equal-ingested_at writes behave deterministically."""
    case = _boundary_case(FIXTURE, "hist-03-chained-corrections-and-bitemporal-boundaries")
    records = case["input"]["records"]
    tenant_id = records[0]["tenant_id"]
    device_id = records[0]["device_id"]
    subject = records[0]["subject"]

    history = PARENT_T01.ObservationHistory()
    for rec in records:
        history.append(rec)

    # Just before observed_at / ingested_at boundaries vs exact inclusive timestamp
    assert (
        history.as_of(
            tenant_id, device_id, subject, "2026-01-01T23:59:59+00:00", "2026-01-06T00:00:00+00:00"
        )
        is None
    )
    assert (
        history.as_of(
            tenant_id, device_id, subject, "2026-01-02T00:00:00+00:00", "2026-01-01T23:59:59+00:00"
        )
        is None
    )
    # 1 second before correction-1 (day 4) still sees original (value 4)
    before_c1 = history.as_of(
        tenant_id, device_id, subject, "2026-01-02T00:00:00+00:00", "2026-01-03T23:59:59+00:00"
    )
    assert before_c1 is not None and before_c1["value"] == 4
    # Exact day 4 sees correction-1 (value 8)
    at_c1 = history.as_of(
        tenant_id, device_id, subject, "2026-01-02T00:00:00+00:00", "2026-01-04T00:00:00+00:00"
    )
    assert at_c1 is not None and at_c1["value"] == 8
    # 1 second before correction-2 (day 6) still sees correction-1 (value 8)
    before_c2 = history.as_of(
        tenant_id, device_id, subject, "2026-01-02T00:00:00+00:00", "2026-01-05T23:59:59+00:00"
    )
    assert before_c2 is not None and before_c2["value"] == 8

    # Equal ingested_at (non-decreasing) is accepted; 1 second earlier is rejected
    history.append(
        {
            "tenant_id": tenant_id,
            "device_id": device_id,
            "subject": subject,
            "observation_id": "11111111-1111-4111-8111-111111111104",
            "observed_at": "2026-01-03T00:00:00+00:00",
            "ingested_at": "2026-01-06T00:00:00+00:00",
            "kind": "observation",
            "value": 24,
        }
    )
    baseline = copy.deepcopy(history.records)
    with pytest.raises(PARENT_T01.HistoryError, match="must not go back"):
        history.append(
            {
                "tenant_id": tenant_id,
                "device_id": device_id,
                "subject": subject,
                "observation_id": "11111111-1111-4111-8111-111111111105",
                "observed_at": "2026-01-03T00:00:00+00:00",
                "ingested_at": "2026-01-05T23:59:59+00:00",
                "kind": "observation",
                "value": 32,
            }
        )
    assert history.records == baseline


def test_tombstone_blocks_subsequent_correction_or_double_tombstone() -> None:
    """Once a record is tombstoned, superseding either target or tombstone behaves safely."""
    case = _boundary_case(FIXTURE, "hist-04-privacy-tombstone-erasure-and-retention-expiry")
    records = case["input"]["records"]
    history = PARENT_T01.ObservationHistory()
    for rec in records:
        history.append(rec)

    tenant_id = records[0]["tenant_id"]
    device_id = records[0]["device_id"]
    subject = records[0]["subject"]
    baseline_records = copy.deepcopy(history.records)
    baseline_purges = copy.deepcopy(history.purges)

    # Attempting to supersede the already-tombstoned original record is rejected
    with pytest.raises(PARENT_T01.HistoryError, match="already superseded"):
        history.append(
            {
                "tenant_id": tenant_id,
                "device_id": device_id,
                "subject": subject,
                "observation_id": "22222222-2222-4222-8222-222222222203",
                "observed_at": "2026-01-01T00:00:00+00:00",
                "ingested_at": "2026-01-06T00:00:00+00:00",
                "kind": "correction",
                "value": "late-restore-attempt",
                "supersedes": records[0]["observation_id"],
            }
        )
    assert history.records == baseline_records
    assert history.purges == baseline_purges

    # Even if queried from tombstone ID by auditor, original value remains purged
    auditor_from_tombstone = history.lineage(tenant_id, records[1]["observation_id"], "auditor")
    assert [r["value"] for r in auditor_from_tombstone] == [None, None]
    assert history.lineage(tenant_id, records[1]["observation_id"], "member") == []


def test_negative_controls_and_deterministic_replay() -> None:
    """Weakened implementations fail PARENT_T01.run_fixture; repeated replay is deterministic."""
    # 1. Weakened as_of ignoring known_at fails late-offline-report
    orig_as_of = PARENT_T01.ObservationHistory.as_of
    PARENT_T01.ObservationHistory.as_of = lambda self, t, d, s, valid, known: orig_as_of(
        self, t, d, s, valid, "2099-01-01T00:00:00+00:00"
    )
    try:
        assert any("late-offline-report" in f for f in PARENT_T01.run_fixture(FIXTURE_PATH))
    finally:
        PARENT_T01.ObservationHistory.as_of = orig_as_of

    # 2. Weakened lineage exposing archived records to member fails correction-archived
    orig_lineage = PARENT_T01.ObservationHistory.lineage
    PARENT_T01.ObservationHistory.lineage = lambda self, t, oid, role: orig_lineage(
        self, t, oid, "auditor"
    )
    try:
        assert any("correction-archived" in f for f in PARENT_T01.run_fixture(FIXTURE_PATH))
    finally:
        PARENT_T01.ObservationHistory.lineage = orig_lineage

    # 3. Weakened append skipping tombstone purge fails privacy-tombstone
    orig_append = PARENT_T01.ObservationHistory.append

    def _keep_value(self: Any, rec: dict[str, Any]) -> None:
        target = self._find(rec.get("supersedes")) if rec.get("kind") == "tombstone" else None
        saved = copy.deepcopy(target)
        orig_append(self, rec)
        if saved is not None and target is not None:
            target.clear()
            target.update(saved)

    PARENT_T01.ObservationHistory.append = _keep_value
    try:
        assert any("privacy-tombstone" in f for f in PARENT_T01.run_fixture(FIXTURE_PATH))
    finally:
        PARENT_T01.ObservationHistory.append = orig_append

    # Deterministic repeated replay & fixture immutability
    snapshot = copy.deepcopy(FIXTURE)
    first = [
        _replay_boundary_case_offline(FIXTURE, _boundary_case(FIXTURE, cid))
        for cid in ALL_BOUNDARY_CASE_IDS
    ]
    second = [
        _replay_boundary_case_offline(FIXTURE, _boundary_case(FIXTURE, cid))
        for cid in ALL_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert FIXTURE == snapshot
