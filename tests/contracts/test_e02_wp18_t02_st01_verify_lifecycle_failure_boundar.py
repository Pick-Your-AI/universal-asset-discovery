"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP18-T02-ST01 (#326).

Replays every negative and boundary lifecycle case in
``tests/fixtures/planning/e02/lifecycle.json`` against the real parent T01
contract module (``docs/data-model/data-lifecycle-architecture/data_lifecycle.py``)
and parent T02 contract suite (``tests/contracts/test_e02_wp18_t02_lifecycle.py``).

Verifies:
- Separate recording and replay of fixture ``preconditions``, ``input``,
  ``expected``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True`` and ``live_pass=False``.
- Every negative and boundary replay case in ``cases`` (``LC-002``, ``LC-004``,
  ``LC-007``, ``LC-010``..``LC-014``, ``LC-016``..``LC-026``) and every
  ``acceptance_cases`` entry (``E02-WP18-LC-001``..``E02-WP18-LC-008``)
  replays deterministically offline against ``DataLifecycleStore``.
- Sealed ingest, unsealed activation refusal (``unsealed_record``), linear
  state transitions, terminal ``reconciled`` state, legal hold overlay
  precedence, release-hold boundary, deletion tombstones/receipts, and
  restore-time reconciliation gate ``gate_m6_restore_deletion_drill``.
- Tenant-scoped deletion removes one tenant's non-held traces, preserves
  held records and unrelated tenants, keeps ``hardware_catalog`` and
  ``software_catalog`` product records untouched, and exports a scoped receipt.
- Unsupported platforms (``plan9``), live DB/backup operations, and missing
  separate compute opt-in are explicitly identified and never counted as a
  live pass.
- Unique ``sys.modules`` registration (``uad_e02_wp18_t02_st01_*``) before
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "lifecycle.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "data-lifecycle-architecture" / "data_lifecycle.py"
)
PARENT_T01_TEST_PATH = (
    ROOT
    / "docs"
    / "data-model"
    / "data-lifecycle-architecture"
    / "test_data_lifecycle_architecture.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp18_t02_lifecycle.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "lifecycle.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP18-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp18_t02_st01_data_lifecycle"
T02_SYS_MODULE_KEY = "uad_e02_wp18_t02_st01_parent_t02_lifecycle"

POSITIVE_REPLAY_CASES = (
    "LC-001-SEALED-INGEST-THEN-ACTIVE",
    "LC-003-ACTIVE-ARCHIVED-RESTORE",
    "LC-005-ACTIVE-TOMBSTONE-CONSENT-ERASURE",
    "LC-006-ARCHIVED-TOMBSTONE-RETENTION-EXPIRY",
    "LC-008-RELEASE-HOLD-THEN-DELETE",
    "LC-009-TOMBSTONE-RECONCILED",
    "LC-015-RESTORE-DRILL-PASS",
)

NEGATIVE_AND_BOUNDARY_REPLAY_CASES = (
    "LC-002-UNSEALED-CANNOT-ACTIVATE",
    "LC-004-INGEST-CANNOT-SKIP-TO-ARCHIVE",
    "LC-007-HELD-SUPPRESSES-DELETION",
    "LC-010-RECONCILE-WITH-RECORD-STILL-PRESENT",
    "LC-011-RECONCILE-WITHOUT-RECEIPT",
    "LC-012-HOLD-AFTER-TOMBSTONE-REFUSED",
    "LC-013-RECONCILED-IS-TERMINAL",
    "LC-014-DELETE-ONE-TENANT-TRACES-KEEP-CATALOGS",
    "LC-016-RESTORE-DRILL-HELD-RECORD-MISSING",
    "LC-017-RESTORE-DRILL-TOMBSTONE-PRESENT",
    "LC-018-DUPLICATE-RECORD-ID-REFUSED",
    "LC-019-UNKNOWN-COLLECTION-REFUSED",
    "LC-020-USERDATA-WITHOUT-TENANT-REFUSED",
    "LC-021-INVALID-DELETION-REASON",
    "LC-022-DELETE-TENANT-TRACES-PRESERVES-HELD-AND-EXPORTS-SCOPED-RECEIPT",
    "LC-023-RELEASE-HOLD-WITHOUT-HOLD-REFUSED",
    "LC-024-INVALID-RECORD-SHAPE-AND-MISSING-ID-REFUSED",
    "LC-025-DELETE-TENANT-TRACES-MISSING-TENANT-REFUSED",
    "LC-026-UNKNOWN-OPERATION-REFUSED",
)

ALL_REPLAY_CASES = (
    "LC-001-SEALED-INGEST-THEN-ACTIVE",
    "LC-002-UNSEALED-CANNOT-ACTIVATE",
    "LC-003-ACTIVE-ARCHIVED-RESTORE",
    "LC-004-INGEST-CANNOT-SKIP-TO-ARCHIVE",
    "LC-005-ACTIVE-TOMBSTONE-CONSENT-ERASURE",
    "LC-006-ARCHIVED-TOMBSTONE-RETENTION-EXPIRY",
    "LC-007-HELD-SUPPRESSES-DELETION",
    "LC-008-RELEASE-HOLD-THEN-DELETE",
    "LC-009-TOMBSTONE-RECONCILED",
    "LC-010-RECONCILE-WITH-RECORD-STILL-PRESENT",
    "LC-011-RECONCILE-WITHOUT-RECEIPT",
    "LC-012-HOLD-AFTER-TOMBSTONE-REFUSED",
    "LC-013-RECONCILED-IS-TERMINAL",
    "LC-014-DELETE-ONE-TENANT-TRACES-KEEP-CATALOGS",
    "LC-015-RESTORE-DRILL-PASS",
    "LC-016-RESTORE-DRILL-HELD-RECORD-MISSING",
    "LC-017-RESTORE-DRILL-TOMBSTONE-PRESENT",
    "LC-018-DUPLICATE-RECORD-ID-REFUSED",
    "LC-019-UNKNOWN-COLLECTION-REFUSED",
    "LC-020-USERDATA-WITHOUT-TENANT-REFUSED",
    "LC-021-INVALID-DELETION-REASON",
    "LC-022-DELETE-TENANT-TRACES-PRESERVES-HELD-AND-EXPORTS-SCOPED-RECEIPT",
    "LC-023-RELEASE-HOLD-WITHOUT-HOLD-REFUSED",
    "LC-024-INVALID-RECORD-SHAPE-AND-MISSING-ID-REFUSED",
    "LC-025-DELETE-TENANT-TRACES-MISSING-TENANT-REFUSED",
    "LC-026-UNKNOWN-OPERATION-REFUSED",
)

POSITIVE_ACCEPTANCE_CASE_IDS = (
    "E02-WP18-LC-001-SEALED-INGEST-TO-ACTIVE",
    "E02-WP18-LC-003-ARCHIVE-AND-RESTORE-ROUNDTRIP",
    "E02-WP18-LC-005-TENANT-DELETION-KEEPS-UNRELATED-AND-EXPORTS-RECEIPT",
)

NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASE_IDS = (
    "E02-WP18-LC-002-UNSEALED-ACTIVATION-REFUSED",
    "E02-WP18-LC-004-HOLD-PRECEDENCE-AND-RELEASE-BOUNDARY",
    "E02-WP18-LC-006-TENANT-DELETION-WITH-HELD-RECORD",
    "E02-WP18-LC-007-RECONCILIATION-AND-RESTORE-DRILL-GATE",
    "E02-WP18-LC-008-NEGATIVE-GUARDS-AND-UNSUPPORTED-BOUNDARY",
)

ALL_ACCEPTANCE_CASE_IDS = (
    "E02-WP18-LC-001-SEALED-INGEST-TO-ACTIVE",
    "E02-WP18-LC-002-UNSEALED-ACTIVATION-REFUSED",
    "E02-WP18-LC-003-ARCHIVE-AND-RESTORE-ROUNDTRIP",
    "E02-WP18-LC-004-HOLD-PRECEDENCE-AND-RELEASE-BOUNDARY",
    "E02-WP18-LC-005-TENANT-DELETION-KEEPS-UNRELATED-AND-EXPORTS-RECEIPT",
    "E02-WP18-LC-006-TENANT-DELETION-WITH-HELD-RECORD",
    "E02-WP18-LC-007-RECONCILIATION-AND-RESTORE-DRILL-GATE",
    "E02-WP18-LC-008-NEGATIVE-GUARDS-AND-UNSUPPORTED-BOUNDARY",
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

_FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)

_UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith("uad_e02_wp18_t02_st01_"), module_key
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


def _cases_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["cases"]}


def _acceptance_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _replay_ops_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one fixture case against a fresh DataLifecycleStore offline."""
    case_before = copy.deepcopy(case)
    store = PARENT_T01.DataLifecycleStore()
    observed_steps: list[dict[str, Any]] = []

    with _offline_guard():
        for op in case["ops"]:
            res = store.apply(op)
            step_obs: dict[str, Any] = {"disposition": res["disposition"]}
            if res["disposition"] == "refused":
                step_obs["reason"] = res["reason"]
                if "violations" in res:
                    step_obs["violations"] = copy.deepcopy(res["violations"])
            else:
                if isinstance(res.get("record"), dict):
                    step_obs["state"] = res["record"]["state"]
                if isinstance(res.get("receipt"), dict):
                    step_obs["receipt"] = {
                        "scope": res["receipt"].get("scope"),
                        "tenant_id": res["receipt"].get("tenant_id"),
                        "record_ids": list(res["receipt"].get("record_ids", [])),
                        "status": res["receipt"].get("status"),
                    }
                if "gate" in res:
                    step_obs["gate"] = res["gate"]
                    step_obs["status"] = res["status"]
            observed_steps.append(step_obs)

    final_states = {rid: rec["state"] for rid, rec in store.records.items()}
    catalog_states = {
        rid: rec["state"]
        for rid, rec in store.records.items()
        if rec.get("collection") in ("hardware_catalog", "software_catalog")
    }
    assert case == case_before, f"{case['name']} mutated during replay"

    return {
        "name": case["name"],
        "synthetic_only": True,
        "live_pass": False,
        "input": copy.deepcopy(case["ops"]),
        "expected": copy.deepcopy(case["expects"]),
        "observed": {
            "live_pass": False,
            "observed_via": "offline_contract_replay",
            "steps": observed_steps,
            "final_states": final_states,
            "catalog_states": catalog_states,
            "receipts": copy.deepcopy(store.receipts),
            "tombstones": copy.deepcopy(store.tombstones),
        },
    }


def _replay_acceptance_case(
    fixture: dict[str, Any], acc_case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one acceptance_cases entry offline with separate expected and observed."""
    acc_before = copy.deepcopy(acc_case)
    cases = _cases_by_name(fixture)
    case_id = acc_case["case_id"]
    inp = acc_case["input"]
    replayed: dict[str, Any]

    with _offline_guard():
        if case_id == "E02-WP18-LC-001-SEALED-INGEST-TO-ACTIVE":
            store = PARENT_T01.DataLifecycleStore()
            base_case = cases[acc_case["case_ref"]]
            results = [store.apply(op) for op in base_case["ops"]]
            rec = results[-1]["record"]
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "final_state": rec["state"],
                "seal_verified": rec["seal_verified"],
                "digest_prefix": rec["payload_digest"][:7],
                "auth_tag_length": len(rec["auth_tag"]),
            }
        elif case_id == "E02-WP18-LC-002-UNSEALED-ACTIVATION-REFUSED":
            # 1. Missing record replay from LC-002
            missing_replay = _replay_ops_case(cases["LC-002-UNSEALED-CANNOT-ACTIVATE"])
            missing_step = missing_replay["observed"]["steps"][0]

            # 2. Unsealed ingest record (seal_verified=False) cannot activate
            store = PARENT_T01.DataLifecycleStore()
            ingest_res = store.ingest_record(
                {
                    "record": {
                        "record_id": inp["unsealed_record_id"],
                        "collection": "user_data",
                        "tenant_id": "tenant-syn-1",
                        "payload": "synthetic unsealed payload",
                    }
                }
            )
            assert ingest_res["disposition"] == "accepted"
            store.records[inp["unsealed_record_id"]]["seal_verified"] = False
            unsealed_res = store.activate({"record_id": inp["unsealed_record_id"]})
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "missing_disposition": missing_step["disposition"],
                "missing_reason": missing_step["reason"],
                "unsealed_disposition": unsealed_res["disposition"],
                "unsealed_reason": unsealed_res["reason"],
                "unsealed_state_unchanged": store.records[inp["unsealed_record_id"]]["state"],
            }
        elif case_id == "E02-WP18-LC-003-ARCHIVE-AND-RESTORE-ROUNDTRIP":
            rt_replay = _replay_ops_case(cases[acc_case["case_ref"]])
            skip_replay = _replay_ops_case(cases["LC-004-INGEST-CANNOT-SKIP-TO-ARCHIVE"])
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "roundtrip_states": [s["state"] for s in rt_replay["observed"]["steps"]],
                "skip_refused_reason": skip_replay["observed"]["steps"][1]["reason"],
            }
        elif case_id == "E02-WP18-LC-004-HOLD-PRECEDENCE-AND-RELEASE-BOUNDARY":
            held_replay = _replay_ops_case(cases["LC-007-HELD-SUPPRESSES-DELETION"])
            rel_replay = _replay_ops_case(cases["LC-008-RELEASE-HOLD-THEN-DELETE"])
            post_tomb_replay = _replay_ops_case(cases["LC-012-HOLD-AFTER-TOMBSTONE-REFUSED"])
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "held_delete_reason": held_replay["observed"]["steps"][3]["reason"],
                "held_final_state": held_replay["observed"]["final_states"][
                    inp["held_record_id"]
                ],
                "released_final_state": rel_replay["observed"]["final_states"][
                    inp["released_record_id"]
                ],
                "post_tombstone_hold_reason": post_tomb_replay["observed"]["steps"][3]["reason"],
            }
        elif case_id == "E02-WP18-LC-005-TENANT-DELETION-KEEPS-UNRELATED-AND-EXPORTS-RECEIPT":
            del_replay = _replay_ops_case(cases[acc_case["case_ref"]])
            receipt = del_replay["observed"]["steps"][-1]["receipt"]
            catalogs = [
                rid
                for rid, state in del_replay["observed"]["catalog_states"].items()
                if state == "active"
            ]
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "receipt_scope": receipt["scope"],
                "receipt_tenant_id": receipt["tenant_id"],
                "receipt_record_ids": receipt["record_ids"],
                "final_states": del_replay["observed"]["final_states"],
                "catalogs_untouched": catalogs,
            }
        elif case_id == "E02-WP18-LC-006-TENANT-DELETION-WITH-HELD-RECORD":
            held_del_replay = _replay_ops_case(cases[acc_case["case_ref"]])
            receipt = held_del_replay["observed"]["steps"][-1]["receipt"]
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "receipt_scope": receipt["scope"],
                "receipt_tenant_id": receipt["tenant_id"],
                "receipt_record_ids": receipt["record_ids"],
                "final_states": held_del_replay["observed"]["final_states"],
            }
        elif case_id == "E02-WP18-LC-007-RECONCILIATION-AND-RESTORE-DRILL-GATE":
            pass_replay = _replay_ops_case(cases[inp["pass_case"]])
            missing_held_replay = _replay_ops_case(cases[inp["missing_held_case"]])
            present_tomb_replay = _replay_ops_case(cases[inp["present_tombstone_case"]])
            terminal_replay = _replay_ops_case(cases[inp["terminal_case"]])
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "drill_pass_status": pass_replay["observed"]["steps"][-1]["status"],
                "missing_held_reason": missing_held_replay["observed"]["steps"][-1]["reason"],
                "present_tombstone_reason": present_tomb_replay["observed"]["steps"][-1]["reason"],
                "reconciled_terminal_reason": terminal_replay["observed"]["steps"][-1]["reason"],
            }
        elif case_id == "E02-WP18-LC-008-NEGATIVE-GUARDS-AND-UNSUPPORTED-BOUNDARY":
            unk_col = _replay_ops_case(cases["LC-019-UNKNOWN-COLLECTION-REFUSED"])
            miss_ten = _replay_ops_case(cases["LC-020-USERDATA-WITHOUT-TENANT-REFUSED"])
            bad_reason = _replay_ops_case(cases["LC-021-INVALID-DELETION-REASON"])
            unk_op = _replay_ops_case(cases["LC-026-UNKNOWN-OPERATION-REFUSED"])
            pre = fixture["preconditions"]
            bounds = pre["collection_boundaries"]
            unsupported = pre["unsupported_platforms_or_permissions"]
            platform_supported = (
                pre["unsupported_platforms_or_permissions"]["unsupported_platform_example"]
                in pre["supported_platforms"]
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "unknown_collection_reason": unk_col["observed"]["steps"][0]["reason"],
                "missing_tenant_reason": miss_ten["observed"]["steps"][0]["reason"],
                "invalid_deletion_reason": bad_reason["observed"]["steps"][2]["reason"],
                "unknown_operation_reason": unk_op["observed"]["steps"][0]["reason"],
                "unsupported_platform_live_pass": platform_supported,
                "live_db_disposition": unsupported["live_database_or_backup_operations"],
                "compute_opt_in_permission": unsupported[
                    "compute_participation_without_separate_opt_in"
                ],
                "compute_participation_allowed": bool(bounds["compute_opt_in_granted"]),
            }
        else:
            raise AssertionError(f"Unhandled acceptance case: {case_id!r}")

    assert acc_case == acc_before, f"{case_id} mutated during replay"

    return {
        "case_id": case_id,
        "kind": acc_case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(acc_case["observed_outcome"]["live_pass"]),
        "preconditions": copy.deepcopy(acc_case["preconditions"]),
        "input": copy.deepcopy(acc_case["input"]),
        "expected": copy.deepcopy(acc_case["expected"]),
        "failure_state": copy.deepcopy(acc_case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(acc_case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_init_files() -> None:
    """Modules register under unique uad_e02_wp18_t02_st01_* keys without __init__.py."""
    keys = (T01_SYS_MODULE_KEY, T02_SYS_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith("uad_e02_wp18_t02_st01_")
        assert key in sys.modules

    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "COLLECTIONS",
        "COLLECTION_OWNERS",
        "CLASS_OWNERS",
        "STATES",
        "TRANSITIONS",
        "HOLDABLE_STATES",
        "DELETION_REASONS",
        "RESTORE_DRILL_GATE",
        "RECONCILED_DELETED",
        "DataLifecycleStore",
        "run_fixture",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute: {attr}"

    for attr in (
        "test_t01_cases_preserved_and_full_fixture_replays_cleanly",
        "test_st01_acceptance_cases_record_separated_evidence_and_match_replay",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute: {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "data-lifecycle-architecture",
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
    assert not (_collect_keys(FIXTURE) & _FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)

    assert FIXTURE["fixture_id"] == "uad.data-lifecycle-architecture.v1"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E02-WP18-T02"
    assert FIXTURE["issue"] == 289
    assert FIXTURE["parent"] == {"id": "UAD-E02-WP18", "issue": 93}
    assert FIXTURE["subtask"] == {"id": "UAD-E02-WP18-T02-ST01", "issue": 326}
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["live_operations"] is False

    pre = FIXTURE["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]

    bounds = pre["collection_boundaries"]
    assert bounds["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert bounds["unit_specific_schema"] == "user_data"
    assert bounds["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert bounds["collection_owners"] == PARENT_T01.COLLECTION_OWNERS
    assert bounds["user_data_class_owners"] == PARENT_T01.CLASS_OWNERS
    assert bounds["preserve_source_payload_lineage"] is True
    assert bounds["unverified_fields_explicit"] is True
    assert bounds["passive_discovery_separate_compute_opt_in_required"] is True
    assert bounds["compute_opt_in_granted"] is False
    assert bounds["numeric_ttl_targets_set"] is False

    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections
        assert schema in st01_prompt


# ------------------------------------------------------------------ separated ledger & replay


def test_acceptance_cases_separate_input_expected_failure_and_observed() -> None:
    """Every acceptance_cases entry records separated preconditions, input, expected, failure_state, and observed."""
    acc_cases = FIXTURE["acceptance_cases"]
    assert tuple(c["case_id"] for c in acc_cases) == ALL_ACCEPTANCE_CASE_IDS

    required_keys = {
        "case_id",
        "kind",
        "case_ref",
        "description",
        "preconditions",
        "input",
        "expected",
        "failure_state",
        "observed_outcome",
    }
    for case in acc_cases:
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
        assert obs["live_pass"] is False, cid
        assert obs["observed_via"] == "offline_contract_replay", cid


@pytest.mark.parametrize("case_name", NEGATIVE_AND_BOUNDARY_REPLAY_CASES)
def test_replay_negative_and_boundary_lifecycle_case(case_name: str) -> None:
    """Replay every negative/boundary case in lifecycle.json against DataLifecycleStore offline."""
    case = _cases_by_name(FIXTURE)[case_name]
    record = _replay_ops_case(case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"] is not record["expected"]
    assert record["expected"] is not record["observed"]
    assert record["observed"]["live_pass"] is False
    assert record["observed"]["observed_via"] == "offline_contract_replay"

    steps = record["observed"]["steps"]
    expects = record["expected"]
    assert len(steps) == len(expects), case_name

    for idx, (observed_step, expected_step) in enumerate(zip(steps, expects, strict=True)):
        assert observed_step["disposition"] == expected_step["disposition"], (case_name, idx)
        if expected_step["disposition"] == "refused":
            assert observed_step["reason"] == expected_step["reason"], (case_name, idx)
        if "state" in expected_step:
            assert observed_step["state"] == expected_step["state"], (case_name, idx)
        if "receipt" in expected_step:
            obs_receipt = observed_step["receipt"]
            exp_receipt = expected_step["receipt"]
            assert obs_receipt["scope"] == "tenant"
            assert obs_receipt["status"] == "DELETED"
            assert obs_receipt["tenant_id"] == exp_receipt["tenant_id"]
            assert obs_receipt["record_ids"] == exp_receipt["record_ids"]

    if "final_states" in case:
        assert record["observed"]["final_states"] == case["final_states"]
    if "final_catalogs_untouched" in case:
        for cid in case["final_catalogs_untouched"]:
            assert record["observed"]["catalog_states"][cid] == "active"

    # Mutating observed copy must never alter expected or input.
    probe = copy.deepcopy(record["observed"])
    probe["live_pass"] = True
    probe["steps"].clear()
    assert record["expected"] == case["expects"]
    assert record["input"] == case["ops"]


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASE_IDS)
def test_replay_negative_and_boundary_acceptance_case_separates_expected_and_observed(
    case_id: str,
) -> None:
    """Replay every negative/boundary acceptance case with separate expected/observed assertions."""
    acc_case = _acceptance_by_id(FIXTURE)[case_id]
    assert acc_case["kind"] in {"negative", "boundary"}

    record = _replay_acceptance_case(FIXTURE, acc_case)
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"] is not record["expected"]
    assert record["expected"] is not record["observed"]

    exp = record["expected"]
    fix_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fix_obs["live_pass"] is False
    assert replayed["live_pass"] is False
    assert fix_obs["observed_via"] == "offline_contract_replay"
    assert replayed["observed_via"] == "offline_contract_replay"

    if case_id == "E02-WP18-LC-002-UNSEALED-ACTIVATION-REFUSED":
        assert replayed["missing_disposition"] == exp["missing_disposition"] == "refused"
        assert replayed["missing_reason"] == exp["missing_reason"] == fix_obs["missing_reason"]
        assert replayed["unsealed_disposition"] == exp["unsealed_disposition"] == "refused"
        assert replayed["unsealed_reason"] == exp["unsealed_reason"] == fix_obs["unsealed_reason"]
        assert (
            replayed["unsealed_state_unchanged"]
            == exp["unsealed_state_unchanged"]
            == fix_obs["unsealed_state_unchanged"]
            == "ingest"
        )
        assert record["failure_state"] == {"rejected": True, "reason": "unsealed_record"}
    elif case_id == "E02-WP18-LC-004-HOLD-PRECEDENCE-AND-RELEASE-BOUNDARY":
        assert (
            replayed["held_delete_reason"]
            == exp["held_delete_reason"]
            == fix_obs["held_delete_reason"]
            == "legal_hold_precedence"
        )
        assert replayed["held_final_state"] == "active"
        assert (
            replayed["released_final_state"]
            == exp["released_final_state"]
            == fix_obs["released_final_state"]
            == "tombstoned"
        )
        assert (
            replayed["post_tombstone_hold_reason"]
            == exp["post_tombstone_hold_reason"]
            == fix_obs["post_tombstone_hold_reason"]
            == "hold_after_deletion_refused"
        )
        assert record["failure_state"] == {"rejected": True, "reason": "legal_hold_precedence"}
    elif case_id == "E02-WP18-LC-006-TENANT-DELETION-WITH-HELD-RECORD":
        assert replayed["receipt_scope"] == "tenant"
        assert (
            replayed["receipt_tenant_id"]
            == exp["receipt_tenant_id"]
            == fix_obs["receipt_tenant_id"]
        )
        assert (
            replayed["receipt_record_ids"]
            == exp["receipt_record_ids"]
            == fix_obs["receipt_record_ids"]
        )
        assert replayed["final_states"] == exp["final_states"]
        assert record["failure_state"] == {"rejected": False, "reason": None}
    elif case_id == "E02-WP18-LC-007-RECONCILIATION-AND-RESTORE-DRILL-GATE":
        assert (
            replayed["drill_pass_status"]
            == exp["drill_pass_status"]
            == fix_obs["drill_pass_status"]
            == "PASS"
        )
        assert (
            replayed["missing_held_reason"]
            == exp["missing_held_reason"]
            == fix_obs["missing_held_reason"]
            == "legal_hold_violation"
        )
        assert (
            replayed["present_tombstone_reason"]
            == exp["present_tombstone_reason"]
            == fix_obs["present_tombstone_reason"]
            == "deletion_drill_violation"
        )
        assert (
            replayed["reconciled_terminal_reason"]
            == exp["reconciled_terminal_reason"]
            == fix_obs["reconciled_terminal_reason"]
            == "invalid_state_transition"
        )
        assert record["failure_state"] == {"rejected": False, "reason": None}
    elif case_id == "E02-WP18-LC-008-NEGATIVE-GUARDS-AND-UNSUPPORTED-BOUNDARY":
        assert (
            replayed["unknown_collection_reason"]
            == exp["unknown_collection_reason"]
            == fix_obs["unknown_collection_reason"]
            == "unknown_collection"
        )
        assert (
            replayed["missing_tenant_reason"]
            == exp["missing_tenant_reason"]
            == fix_obs["missing_tenant_reason"]
            == "missing_tenant"
        )
        assert (
            replayed["invalid_deletion_reason"]
            == exp["invalid_deletion_reason"]
            == fix_obs["invalid_deletion_reason"]
            == "invalid_deletion_reason"
        )
        assert (
            replayed["unknown_operation_reason"]
            == exp["unknown_operation_reason"]
            == fix_obs["unknown_operation_reason"]
            == "unknown_operation"
        )
        assert replayed["unsupported_platform_live_pass"] is exp["unsupported_platform_live_pass"] is False
        assert replayed["live_db_disposition"] == "unsupported_offline_only"
        assert replayed["compute_opt_in_permission"] == "refused_requires_separate_opt_in"
        assert (
            replayed["compute_participation_allowed"]
            is exp["compute_participation_allowed"]
            is fix_obs["compute_participation_allowed"]
            is False
        )
        assert record["failure_state"] == {"rejected": True, "reason": "unknown_collection"}

    # Mutating observed copy must never alter expected or input.
    probe = copy.deepcopy(record["observed"])
    probe["fixture_observed"]["live_pass"] = True
    probe["replayed"]["live_pass"] = True
    assert record["expected"] == acc_case["expected"]
    assert record["input"] == acc_case["input"]


@pytest.mark.parametrize("case_id", POSITIVE_ACCEPTANCE_CASE_IDS)
def test_replay_positive_acceptance_cases_record_offline_non_live_evidence(
    case_id: str,
) -> None:
    """Replay positive acceptance cases with live_pass=False and separated expected/observed."""
    acc_case = _acceptance_by_id(FIXTURE)[case_id]
    assert acc_case["kind"] == "positive"

    record = _replay_acceptance_case(FIXTURE, acc_case)
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    exp = record["expected"]
    fix_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fix_obs["live_pass"] is False
    assert replayed["live_pass"] is False
    assert record["failure_state"] == {"rejected": False, "reason": None}

    if case_id == "E02-WP18-LC-001-SEALED-INGEST-TO-ACTIVE":
        assert replayed["final_state"] == exp["final_state"] == fix_obs["final_state"] == "active"
        assert replayed["seal_verified"] is exp["seal_verified"] is fix_obs["seal_verified"] is True
        assert replayed["digest_prefix"] == exp["digest_prefix"] == "sha256:"
        assert replayed["auth_tag_length"] == 64
    elif case_id == "E02-WP18-LC-003-ARCHIVE-AND-RESTORE-ROUNDTRIP":
        assert replayed["roundtrip_states"] == exp["roundtrip_states"] == fix_obs["roundtrip_states"]
        assert (
            replayed["skip_refused_reason"]
            == exp["skip_refused_reason"]
            == fix_obs["skip_refused_reason"]
            == "invalid_state_transition"
        )
    else:
        assert replayed["receipt_scope"] == exp["receipt_scope"] == fix_obs["receipt_scope"] == "tenant"
        assert replayed["receipt_tenant_id"] == exp["receipt_tenant_id"] == fix_obs["receipt_tenant_id"]
        assert replayed["receipt_record_ids"] == exp["receipt_record_ids"] == fix_obs["receipt_record_ids"]
        assert replayed["final_states"] == exp["final_states"]
        assert replayed["catalogs_untouched"] == exp["catalogs_untouched"] == fix_obs["catalogs_untouched"]


# ------------------------------------------------------------------ domain & edge boundaries


def test_parent_runner_replays_all_26_cases_offline() -> None:
    """All 26 fixture cases (21 T01 + 5 T02) replay cleanly offline via PARENT_T01.run_fixture."""
    assert tuple(c["name"] for c in FIXTURE["cases"]) == ALL_REPLAY_CASES
    with _offline_guard():
        assert PARENT_T01.run_fixture(FIXTURE_PATH) == []


def test_legal_hold_boundary_across_all_states_and_unknown_records() -> None:
    """Legal hold succeeds only on ingest/active/archived and refuses tombstoned/reconciled/unknown."""
    with _offline_guard():
        store = PARENT_T01.DataLifecycleStore()

        # Unknown record refusals across lifecycle operations
        for op in (
            {"operation": "activate", "record_id": "ud-missing-syn-1"},
            {"operation": "archive", "record_id": "ud-missing-syn-1"},
            {"operation": "restore", "record_id": "ud-missing-syn-1"},
            {"operation": "place_hold", "record_id": "ud-missing-syn-1"},
            {"operation": "release_hold", "record_id": "ud-missing-syn-1"},
            {"operation": "delete_record", "record_id": "ud-missing-syn-1", "reason": "erasure"},
            {"operation": "reconcile_deletion", "record_id": "ud-missing-syn-1", "restored_dataset_ids": []},
        ):
            assert store.apply(op) == {"disposition": "refused", "reason": "unknown_record"}, op

        # Hold on ingest and archived blocks deletion until released
        for rid, target_state in (("ud-hold-ingest-1", "ingest"), ("ud-hold-arch-1", "archived")):
            assert store.ingest_record(
                {"record": {"record_id": rid, "collection": "user_data", "tenant_id": "tenant-syn-h", "payload": rid}}
            )["disposition"] == "accepted"
            if target_state == "archived":
                assert store.activate({"record_id": rid})["disposition"] == "accepted"
                assert store.archive({"record_id": rid})["disposition"] == "accepted"
            assert store.place_hold({"record_id": rid, "hold_id": f"hold-{rid}"})["disposition"] == "accepted"
            assert store.delete_record({"record_id": rid, "reason": "erasure"}) == {
                "disposition": "refused",
                "reason": "legal_hold_precedence",
            }
            assert store.records[rid]["state"] == target_state

        # Hold on reconciled record is refused
        store.ingest_record(
            {"record": {"record_id": "ud-rec-hold-1", "collection": "user_data", "tenant_id": "tenant-syn-h", "payload": "x"}}
        )
        store.activate({"record_id": "ud-rec-hold-1"})
        store.delete_record({"record_id": "ud-rec-hold-1", "reason": "erasure"})
        store.reconcile_deletion({"record_id": "ud-rec-hold-1", "restored_dataset_ids": []})
        assert store.place_hold({"record_id": "ud-rec-hold-1"}) == {
            "disposition": "refused",
            "reason": "hold_after_deletion_refused",
        }


def test_tenant_deletion_boundary_preserves_reconciled_held_other_tenants_and_catalogs() -> None:
    """Tenant deletion exports deterministic sorted receipt, ignores reconciled/held/other tenants/catalogs."""
    with _offline_guard():
        store = PARENT_T01.DataLifecycleStore()
        records = (
            {"record_id": "ud-a-rec", "collection": "user_data", "tenant_id": "tenant-syn-alpha", "payload": "1"},
            {"record_id": "ud-a-held", "collection": "user_data", "tenant_id": "tenant-syn-alpha", "payload": "2"},
            {"record_id": "ud-a-z", "collection": "user_data", "tenant_id": "tenant-syn-alpha", "payload": "3"},
            {"record_id": "ud-a-a", "collection": "user_data", "tenant_id": "tenant-syn-alpha", "payload": "4"},
            {"record_id": "ud-b-1", "collection": "user_data", "tenant_id": "tenant-syn-beta", "payload": "5"},
            {"record_id": "hw-cat-1", "collection": "hardware_catalog", "payload": "hw"},
            {"record_id": "sw-cat-1", "collection": "software_catalog", "payload": "sw"},
        )
        for rec in records:
            assert store.ingest_record({"record": rec})["disposition"] == "accepted"
            assert store.activate({"record_id": rec["record_id"]})["disposition"] == "accepted"

        store.place_hold({"record_id": "ud-a-held", "hold_id": "hold-alpha-1"})
        store.delete_record({"record_id": "ud-a-rec", "reason": "erasure", "deleted_at": "2026-02-01T00:00:00Z"})
        store.reconcile_deletion({"record_id": "ud-a-rec", "restored_dataset_ids": []})

        res = store.delete_tenant_traces(
            {"tenant_id": "tenant-syn-alpha", "deleted_at": "2026-02-05T00:00:00Z"}
        )
        assert res["disposition"] == "accepted"
        receipt = res["receipt"]
        assert receipt["scope"] == "tenant"
        assert receipt["tenant_id"] == "tenant-syn-alpha"
        assert receipt["record_ids"] == ["ud-a-a", "ud-a-z"]
        assert receipt["status"] == "DELETED"

        assert store.records["ud-a-rec"]["state"] == "reconciled"
        assert store.records["ud-a-held"]["state"] == "active"
        assert store.records["ud-a-a"]["state"] == "tombstoned"
        assert store.records["ud-a-z"]["state"] == "tombstoned"
        assert store.records["ud-b-1"]["state"] == "active"
        assert store.records["hw-cat-1"]["state"] == "active"
        assert store.records["sw-cat-1"]["state"] == "active"

        # Whitespace tenant_id is rejected on both ingest and tenant deletion
        assert store.ingest_record(
            {"record": {"record_id": "ud-blank-t", "collection": "user_data", "tenant_id": "   ", "payload": "x"}}
        ) == {"disposition": "refused", "reason": "missing_tenant"}
        assert store.delete_tenant_traces({"tenant_id": "   "}) == {
            "disposition": "refused",
            "reason": "missing_tenant",
        }


def test_negative_controls_and_deterministic_replay() -> None:
    """Weakened lifecycle guards fail fixture replay; repeated replay is deterministic."""
    # 1. Weakened _transition ignoring seal_verified allows unsealed activation
    orig_transition = PARENT_T01.DataLifecycleStore._transition
    store = PARENT_T01.DataLifecycleStore()
    store.ingest_record(
        {"record": {"record_id": "ud-ctrl-1", "collection": "user_data", "tenant_id": "tenant-syn-1", "payload": "x"}}
    )
    store.records["ud-ctrl-1"]["seal_verified"] = False
    assert store.activate({"record_id": "ud-ctrl-1"}) == {
        "disposition": "refused",
        "reason": "unsealed_record",
    }

    def _transition_ignoring_seal(self: Any, record_id: str, target: str) -> dict[str, Any]:
        record = self._get(record_id)
        if record is not None and target in PARENT_T01.TRANSITIONS[record["state"]]:
            record["state"] = target
            return {"disposition": "accepted", "reason": "ok", "record": dict(record)}
        return orig_transition(self, record_id, target)

    PARENT_T01.DataLifecycleStore._transition = _transition_ignoring_seal
    try:
        weak_store = PARENT_T01.DataLifecycleStore()
        weak_store.ingest_record(
            {"record": {"record_id": "ud-ctrl-2", "collection": "user_data", "tenant_id": "tenant-syn-1", "payload": "x"}}
        )
        weak_store.records["ud-ctrl-2"]["seal_verified"] = False
        assert weak_store.activate({"record_id": "ud-ctrl-2"})["disposition"] == "accepted"
    finally:
        PARENT_T01.DataLifecycleStore._transition = orig_transition

    # 2. Weakened delete_record ignoring legal hold fails LC-007
    orig_delete = PARENT_T01.DataLifecycleStore.delete_record

    def _delete_ignoring_hold(self: Any, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["record_id"])
        if record is not None:
            saved_held = record.pop("held", None)
            try:
                return orig_delete(self, operation)
            finally:
                if saved_held is not None:
                    record["held"] = saved_held
        return orig_delete(self, operation)

    PARENT_T01.DataLifecycleStore.delete_record = _delete_ignoring_hold
    try:
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
        assert any("LC-007-HELD-SUPPRESSES-DELETION" in f for f in failures)
    finally:
        PARENT_T01.DataLifecycleStore.delete_record = orig_delete

    # 3. Weakened validate_restore_drill skipping violation checks fails LC-016 and LC-017
    orig_drill = PARENT_T01.DataLifecycleStore.validate_restore_drill
    PARENT_T01.DataLifecycleStore.validate_restore_drill = lambda self, op: {
        "disposition": "accepted",
        "reason": "ok",
        "gate": PARENT_T01.RESTORE_DRILL_GATE,
        "status": "PASS",
    }
    try:
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
        assert any("LC-016-RESTORE-DRILL-HELD-RECORD-MISSING" in f for f in failures)
        assert any("LC-017-RESTORE-DRILL-TOMBSTONE-PRESENT" in f for f in failures)
    finally:
        PARENT_T01.DataLifecycleStore.validate_restore_drill = orig_drill
        assert PARENT_T01.DataLifecycleStore._transition is orig_transition

    # Deterministic repeated replay & fixture immutability
    snapshot = copy.deepcopy(FIXTURE)
    first_ops = [_replay_ops_case(_cases_by_name(FIXTURE)[name]) for name in ALL_REPLAY_CASES]
    second_ops = [_replay_ops_case(_cases_by_name(FIXTURE)[name]) for name in ALL_REPLAY_CASES]
    assert first_ops == second_ops

    first_acc = [
        _replay_acceptance_case(FIXTURE, _acceptance_by_id(FIXTURE)[cid])
        for cid in ALL_ACCEPTANCE_CASE_IDS
    ]
    second_acc = [
        _replay_acceptance_case(FIXTURE, _acceptance_by_id(FIXTURE)[cid])
        for cid in ALL_ACCEPTANCE_CASE_IDS
    ]
    assert first_acc == second_acc
    assert FIXTURE == snapshot
