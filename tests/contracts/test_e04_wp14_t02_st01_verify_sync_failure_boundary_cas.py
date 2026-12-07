"""Offline stdlib-only negative and boundary contract replay tests for UAD-E04-WP14-T02-ST01 (#401).

Replays every negative and boundary case (plus ST01-mandated duplicated reply
and late offline data controls and legacy T01 parity) in
``tests/fixtures/planning/e04/sync.json`` and
``tests/fixtures/planning/e04/boinc-sync.json`` against the real passive
BOINC UAD-store synchronization contract
(``collectors/boinc/synchronization/boinc_sync.py``) and parent T02 contract
module (``tests/contracts/test_e04_wp14_t02_sync.py``).

Verifies:
- Unique ``sys.modules`` registration (``uad_e04_wp14_t02_st01_*``) before
  ``exec_module`` and zero ``__init__.py`` files in contract/fixture
  directories.
- Separate recording and replay parity for ``input_preconditions``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` blocks with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``, and
  ``not_a_live_pass=True``.
- Negative and boundary replay under an offline guard blocking sockets and
  subprocesses:
  * Opt-out (``consent=false``) and missing consent entries refused/skipped
    before upload and never added to the explicit ACK checkpoint.
  * Bounded batch ceiling (exact fit ``bounded=False``, overflow truncation
    ``bounded=True``, deferred drain pass, and ``max_batch=0`` zero ceiling).
  * Source namespace isolation across independent ``SyncCheckpoint``
    instances and ``snapshot()`` / ``restore()`` boundaries.
  * Passive boundary enforcement: ``FORBIDDEN_OPERATIONS`` absent and never
    invoked, ``contacted_projects == ()``, ``user_data`` target isolation
    without catalog exports, and separate compute opt-in remaining ``False``.
  * Fail-closed rejection on malformed observations missing ``observation_id``
    (``KeyError``) or non-mapping entries (``TypeError``) without mutating
    checkpoint ACKs.
- Duplicated reply idempotency and late offline data replay over restored
  checkpoints, plus legacy T01 ``boinc-sync.json`` case parity.
- Explicit ``unsupported_platforms_or_permissions`` posture, PostgreSQL
  three-collections separation (``user_data`` vs. ``hardware_catalog`` /
  ``software_catalog``), and zero secrets or real device telemetry.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "sync.json"
LEGACY_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-sync.json"
SYNC_MODULE_PATH = ROOT / "collectors" / "boinc" / "synchronization" / "boinc_sync.py"
SYNC_UNIT_TEST_PATH = ROOT / "collectors" / "boinc" / "synchronization" / "test_boinc_sync.py"
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e04_wp14_t02_sync.py"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "sync.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP14-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp14_t02_st01_"
BOINC_SYNC_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_sync"
PARENT_CONTRACT_MOD_KEY = f"{MODULE_KEY_PREFIX}parent_t02_sync"

POSITIVE_CASE_IDS = (
    "SYNC-T02-001-DUPLICATED-REPLY-IDEMPOTENT",
    "SYNC-T02-002-LATE-OFFLINE-DATA-CHECKPOINT-REPLAY",
)

BOUNDARY_CASE_IDS = (
    "SYNC-T02-004-BOUNDED-BATCH-CEILING-AND-EXACT-BOUNDARY",
    "SYNC-T02-005-NAMESPACE-ISOLATION-AND-SNAPSHOT-RESTORE",
)

NEGATIVE_CASE_IDS = (
    "SYNC-T02-003-OPT-OUT-BEFORE-UPLOAD-REFUSED",
    "SYNC-T02-006-FORBIDDEN-BOINC-OPERATIONS-AND-COMPUTE-OPT-IN-GATE",
    "SYNC-T02-007-MALFORMED-OBSERVATION-MISSING-ID-REJECTED",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "SYNC-T02-003-OPT-OUT-BEFORE-UPLOAD-REFUSED",
    "SYNC-T02-004-BOUNDED-BATCH-CEILING-AND-EXACT-BOUNDARY",
    "SYNC-T02-005-NAMESPACE-ISOLATION-AND-SNAPSHOT-RESTORE",
    "SYNC-T02-006-FORBIDDEN-BOINC-OPERATIONS-AND-COMPUTE-OPT-IN-GATE",
    "SYNC-T02-007-MALFORMED-OBSERVATION-MISSING-ID-REJECTED",
)

LEGACY_T01_CASE_IDS = (
    "duplicated_reply",
    "late_offline_data",
    "opt_out_before_upload",
    "bounded_batch",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_boinc_project_contact",
        "live_boinc_client_state_sync",
        "live_device_or_user_telemetry",
        "opt_out_or_missing_consent_upload",
        "forbidden_boinc_operation",
        "batch_ceiling_exceeded",
        "cross_namespace_checkpoint_bleed",
        "malformed_observation_missing_id",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "user_email",
        "mac_address",
        "hardware_serial",
        "serial_number",
        "host_cpid",
        "gui_rpc_auth",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


BOINC_SYNC = _load_module(BOINC_SYNC_MOD_KEY, SYNC_MODULE_PATH)
PARENT_CONTRACT = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
LEGACY_FIXTURE: dict[str, Any] = json.loads(LEGACY_FIXTURE_PATH.read_text(encoding="utf-8"))
ACCEPTANCE_CASES: list[dict[str, Any]] = FIXTURE["acceptance_cases"]
ACCEPTANCE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ACCEPTANCE_CASES
}
BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in ACCEPTANCE_CASES if case["classification"] == "boundary"
]
NEGATIVE_CASES: list[dict[str, Any]] = [
    case for case in ACCEPTANCE_CASES if case["classification"] == "negative"
]
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case
    for case in ACCEPTANCE_CASES
    if case["classification"] in ("negative", "boundary")
]
LEGACY_CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in LEGACY_FIXTURE["cases"]
}


class _OfflineGuard:
    """Block network socket connections and subprocess launches during replay."""

    def __enter__(self) -> None:
        self._sock_conn_patch = unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        )
        self._subproc_run_patch = unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess.run forbidden"),
        )
        self._subproc_popen_patch = unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract test: subprocess.Popen forbidden"),
        )
        self._sock_conn_patch.__enter__()
        self._subproc_run_patch.__enter__()
        self._subproc_popen_patch.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_popen_patch.__exit__(exc_type, exc, tb)
        self._subproc_run_patch.__exit__(exc_type, exc, tb)
        self._sock_conn_patch.__exit__(exc_type, exc, tb)


def _sync_offline(
    observations: list[Any],
    *,
    checkpoint: Any,
    consent: dict[str, bool],
    max_batch: int | None = None,
) -> Any:
    """Invoke boinc_sync.sync_observations inside an offline guard."""
    kwargs: dict[str, Any] = {
        "checkpoint": checkpoint,
        "consent": consent,
    }
    if max_batch is not None:
        kwargs["max_batch"] = max_batch
    with _OfflineGuard():
        return BOINC_SYNC.sync_observations(copy.deepcopy(observations), **kwargs)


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


def _resolve_ref(fixture: dict[str, Any], ref: str) -> Any:
    """Resolve a dotted/indexed ref such as 'acceptance_cases[0].input_preconditions'."""
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


def _assert_non_live_synthetic_case_posture(case: dict[str, Any]) -> None:
    """Assert separate input_preconditions, expected_outcome, failure_state, observed_outcome."""
    case_id = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert expected is not observed, case_id
    assert set(expected.keys()) != set(observed.keys()), case_id
    assert pre["synthetic_only"] is True, case_id
    assert pre["live_operations"] is False, case_id
    assert pre["compute_opt_in_granted"] is False, case_id

    assert observed["live_pass"] is False, case_id
    assert observed["not_a_live_pass"] is True, case_id
    assert observed["boinc_client_command_runs"] is False, case_id
    assert observed["verified_by"] == "synthetic_replay", case_id

    synthetic_only = bool(FIXTURE["synthetic_only"] and pre["synthetic_only"])
    live_pass = bool(pre["live_operations"] is True and observed["live_pass"] is True)
    assert synthetic_only is True, case_id
    assert live_pass is False, case_id
    assert isinstance(failure_state["disposition"], str) and failure_state["disposition"], case_id


# ------------------------------------------------------------------ module & posture checks


def test_unique_sys_modules_registration_and_layout_guards() -> None:
    """Modules register under unique uad_e04_wp14_t02_st01_* keys without __init__.py."""
    keys = (BOINC_SYNC_MOD_KEY, PARENT_CONTRACT_MOD_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith(MODULE_KEY_PREFIX)
        assert key in sys.modules

    assert sys.modules[BOINC_SYNC_MOD_KEY] is BOINC_SYNC
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT
    assert Path(BOINC_SYNC.__file__).resolve() == SYNC_MODULE_PATH.resolve()
    assert Path(PARENT_CONTRACT.__file__).resolve() == PARENT_CONTRACT_PATH.resolve()

    for path in (
        FIXTURE_PATH,
        LEGACY_FIXTURE_PATH,
        SYNC_MODULE_PATH,
        SYNC_UNIT_TEST_PATH,
        PARENT_CONTRACT_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_ST01_PATH,
    ):
        assert path.is_file(), f"missing artifact: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "collectors" / "boinc" / "synchronization",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "apps",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    sync_source = SYNC_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in ("import socket", "import subprocess", "import urllib", "import http"):
        assert forbidden_import not in sync_source


def test_fixture_synthetic_posture_and_separate_outcome_blocks() -> None:
    """Fixture records synthetic_only=True, live_pass=False, and separate expected vs observed."""
    assert FIXTURE["fixture_id"] == "uad.e04.sync.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["contract_version"] == BOINC_SYNC.CONTRACT_VERSION_STR == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E04-WP14-T02"
    assert FIXTURE["issue"] == 375
    assert FIXTURE["subtask"] == {"id": "UAD-E04-WP14-T02-ST01", "issue": 401}
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False

    pre = FIXTURE["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["uad_store_only"] is True
    assert pre["explicit_ack_required"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["unverified_fields_explicit"] is True

    assert tuple(c["case_id"] for c in BOUNDARY_CASES) == BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_CASES) == NEGATIVE_CASE_IDS
    assert (
        tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_CASES)
        == NEGATIVE_AND_BOUNDARY_CASE_IDS
    )
    assert tuple(LEGACY_CASES_BY_ID.keys()) == LEGACY_T01_CASE_IDS

    ev = FIXTURE["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E04-WP14-T02"
    assert ev["issue"] == 375
    assert ev["subtask"] == {"id": "UAD-E04-WP14-T02-ST01", "issue": 401}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["boinc_client_command_runs"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations_by_id = {obs["case_id"]: obs for obs in ev["case_observations"]}
    assert len(observations_by_id) == len(ACCEPTANCE_CASES)

    for idx, case in enumerate(ACCEPTANCE_CASES):
        _assert_non_live_synthetic_case_posture(case)
        case_id = case["case_id"]
        obs_entry = observations_by_id[case_id]
        assert obs_entry["classification"] == case["classification"], case_id
        assert obs_entry["input_preconditions_ref"] == f"acceptance_cases[{idx}].input_preconditions"
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert _resolve_ref(FIXTURE, obs_entry["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(FIXTURE, obs_entry["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(FIXTURE, obs_entry["failure_state_ref"]) == case["failure_state"]
        assert obs_entry["observed_outcome"] is not case["observed_outcome"], case_id
        assert obs_entry["observed_outcome"] == case["observed_outcome"], case_id

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"

    keys = _collect_keys(FIXTURE)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    )


def test_unsupported_platforms_and_permissions_posture() -> None:
    """Every unsupported platform/permission condition is explicit and maps to a replay or guard."""
    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS

    for key, disposition in unsupported.items():
        assert isinstance(disposition, str) and disposition.strip(), key

    for live_key in (
        "live_boinc_project_contact",
        "live_boinc_client_state_sync",
        "live_device_or_user_telemetry",
    ):
        assert unsupported[live_key] == "unsupported_offline_synthetic_only_not_a_live_pass", live_key

    case_links = {
        "batch_ceiling_exceeded": "SYNC-T02-004-BOUNDED-BATCH-CEILING-AND-EXACT-BOUNDARY",
        "malformed_observation_missing_id": "SYNC-T02-007-MALFORMED-OBSERVATION-MISSING-ID-REJECTED",
    }
    for unsupported_key, case_id in case_links.items():
        case = ACCEPTANCE_BY_ID[case_id]
        assert case["failure_state"]["disposition"] == unsupported[unsupported_key], unsupported_key

    opt_out_case = ACCEPTANCE_BY_ID["SYNC-T02-003-OPT-OUT-BEFORE-UPLOAD-REFUSED"]
    assert unsupported["opt_out_or_missing_consent_upload"] == "refused_skipped_before_upload"
    assert opt_out_case["failure_state"]["disposition"] == "opt_out_before_upload_skipped"
    assert opt_out_case["failure_state"]["upload_refused"] is True

    forbidden_case = ACCEPTANCE_BY_ID["SYNC-T02-006-FORBIDDEN-BOINC-OPERATIONS-AND-COMPUTE-OPT-IN-GATE"]
    assert unsupported["forbidden_boinc_operation"] == "refused_never_invoked_passive_boundary"
    assert forbidden_case["failure_state"]["expected_error"] == "unsupported_permission_or_forbidden_operation"
    assert unsupported["cross_namespace_checkpoint_bleed"] == "isolated_by_source_namespace"
    assert (
        ACCEPTANCE_BY_ID["SYNC-T02-005-NAMESPACE-ISOLATION-AND-SNAPSHOT-RESTORE"][
            "observed_outcome"
        ]["namespace_isolation_enforced"]
        is True
    )


# ------------------------------------------------------------------ Negative case replays


def test_sync_t02_003_negative_opt_out_before_upload_skipped_never_acked() -> None:
    """SYNC-T02-003: opt-out and absent consent skip upload and never mutate ACK checkpoint."""
    case = ACCEPTANCE_BY_ID["SYNC-T02-003-OPT-OUT-BEFORE-UPLOAD-REFUSED"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    _assert_non_live_synthetic_case_posture(case)

    checkpoint = BOINC_SYNC.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    result = _sync_offline(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )

    # Expected outcome parity.
    assert result.synced == tuple(expected["synced"])
    assert result.skipped == tuple(expected["skipped"])
    assert result.duplicates == tuple(expected["duplicates"])
    assert result.bounded is expected["bounded"]
    assert result.contacted_projects == tuple(expected["contacted_projects"]) == ()
    assert sorted(checkpoint.acked) == expected["checkpoint_acked_after"]

    # Failure state parity.
    assert failure_state["expected_error"] is None
    assert failure_state["disposition"] == "opt_out_before_upload_skipped"
    assert failure_state["upload_refused"] is True
    for refused_id in failure_state["acked_must_not_contain"]:
        assert not checkpoint.contains(refused_id)

    # Observed outcome parity (separate from expected_outcome).
    assert len(result.skipped) == observed["skipped_count"] == 2
    assert any(checkpoint.contains(rid) for rid in failure_state["acked_must_not_contain"]) is observed[
        "opted_out_acked"
    ]
    assert observed["opted_out_acked"] is False


def test_sync_t02_006_negative_forbidden_boinc_operations_and_compute_opt_in_gate() -> None:
    """SYNC-T02-006: passive boundary blocks all forbidden BOINC ops and isolates user_data."""
    case = ACCEPTANCE_BY_ID["SYNC-T02-006-FORBIDDEN-BOINC-OPERATIONS-AND-COMPUTE-OPT-IN-GATE"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    _assert_non_live_synthetic_case_posture(case)

    assert set(pre["requested_forbidden_operations"]) == BOINC_SYNC.FORBIDDEN_OPERATIONS
    assert pre["target_schema"] == expected["target_schema"] == "user_data"
    assert pre["forbidden_catalog_targets"] == ["hardware_catalog", "software_catalog"]

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for forbidden_op in pre["requested_forbidden_operations"]:
        assert forbidden_op in doc_text
        assert not hasattr(BOINC_SYNC, forbidden_op)

    checkpoint = BOINC_SYNC.SyncCheckpoint(namespace=BOINC_SYNC.DEFAULT_NAMESPACE)
    result = _sync_offline(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
    )

    # Expected outcome parity.
    assert result.synced == tuple(expected["synced"])
    assert result.contacted_projects == tuple(expected["contacted_projects"]) == ()
    assert expected["forbidden_operations_invoked"] == []
    assert expected["compute_participation_allowed"] is False
    assert expected["catalog_exports_emitted"] == 0

    # Failure state parity.
    assert failure_state["expected_error"] == "unsupported_permission_or_forbidden_operation"
    assert failure_state["disposition"] == "refused_requires_separate_opt_in_and_passive_boundary"
    assert failure_state["not_a_live_pass"] is True

    # Observed outcome parity (separate from expected_outcome).
    assert list(result.contacted_projects) == observed["contacted_projects"] == []
    blocked_count = sum(
        1 for op in pre["requested_forbidden_operations"] if not hasattr(BOINC_SYNC, op)
    )
    assert blocked_count == observed["forbidden_operations_blocked"] == 5


def test_sync_t02_007_negative_malformed_observation_missing_id_fails_closed() -> None:
    """SYNC-T02-007: missing observation_id and non-dict entries fail closed without mutating ACKs."""
    case = ACCEPTANCE_BY_ID["SYNC-T02-007-MALFORMED-OBSERVATION-MISSING-ID-REJECTED"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    _assert_non_live_synthetic_case_posture(case)
    assert expected["fabricated_ids_allowed"] is False

    checkpoint_missing = BOINC_SYNC.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    with pytest.raises(KeyError, match="observation_id") as missing_exc:
        _sync_offline(
            pre["missing_id_observations"],
            checkpoint=checkpoint_missing,
            consent=pre["consent"],
        )
    assert type(missing_exc.value).__name__ == expected["missing_id_exception"] == failure_state["expected_error"]
    assert sorted(checkpoint_missing.acked) == expected["checkpoint_acked_after"]

    checkpoint_non_dict = BOINC_SYNC.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    with pytest.raises(TypeError) as type_exc:
        _sync_offline(
            pre["non_dict_observations"],
            checkpoint=checkpoint_non_dict,
            consent=pre["consent"],
        )
    assert type(type_exc.value).__name__ == expected["non_dict_exception"]
    assert sorted(checkpoint_non_dict.acked) == expected["checkpoint_acked_after"]

    # Failure state & observed outcome parity.
    assert failure_state["disposition"] == observed["disposition"] == "rejected_missing_observation_id"
    assert failure_state["not_a_live_pass"] is True
    checkpoint_mutated = (
        sorted(checkpoint_missing.acked) != sorted(pre["checkpoint_acked"])
        or sorted(checkpoint_non_dict.acked) != sorted(pre["checkpoint_acked"])
    )
    assert checkpoint_mutated is observed["checkpoint_mutated"] is False


# ------------------------------------------------------------------ Boundary case replays


def test_sync_t02_004_boundary_bounded_batch_ceiling_exact_overflow_drain_and_zero() -> None:
    """SYNC-T02-004: exact batch fit, overflow truncation, drain pass, and max_batch=0 ceiling."""
    case = ACCEPTANCE_BY_ID["SYNC-T02-004-BOUNDED-BATCH-CEILING-AND-EXACT-BOUNDARY"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"
    _assert_non_live_synthetic_case_posture(case)
    assert failure_state["expected_error"] is None
    assert failure_state["disposition"] == "bounded_deferred_to_next_pass"

    # 1. Exact fit: len == max_batch -> bounded=False.
    exact_cp = BOINC_SYNC.SyncCheckpoint(namespace=pre["namespace"])
    exact_res = _sync_offline(
        pre["exact_observations"],
        checkpoint=exact_cp,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    exact_exp = expected["exact_fit"]
    assert exact_res.synced == tuple(exact_exp["synced"])
    assert exact_res.skipped == tuple(exact_exp["skipped"])
    assert exact_res.duplicates == tuple(exact_exp["duplicates"])
    assert exact_res.bounded is exact_exp["bounded"] is observed["exact_fit_bounded"] is False
    assert exact_res.contacted_projects == tuple(exact_exp["contacted_projects"]) == ()

    # 2. Overflow: len > max_batch -> bounded=True and remainder deferred.
    overflow_cp = BOINC_SYNC.SyncCheckpoint(namespace=pre["namespace"])
    overflow_res = _sync_offline(
        pre["observations"],
        checkpoint=overflow_cp,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    overflow_exp = expected["overflow_pass"]
    assert overflow_res.synced == tuple(overflow_exp["synced"])
    assert overflow_res.skipped == tuple(overflow_exp["skipped"])
    assert overflow_res.duplicates == tuple(overflow_exp["duplicates"])
    assert overflow_res.bounded is overflow_exp["bounded"] is observed["overflow_bounded"] is True
    assert overflow_res.contacted_projects == tuple(overflow_exp["contacted_projects"]) == ()
    assert sorted(overflow_cp.acked) == overflow_exp["checkpoint_acked_after"]

    # 3. Drain deferred observations on next pass.
    deferred_obs = [
        obs
        for obs in pre["observations"]
        if obs["observation_id"] in failure_state["deferred_observations"]
    ]
    drain_res = _sync_offline(
        deferred_obs,
        checkpoint=overflow_cp,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    drain_exp = expected["deferred_drain_pass"]
    assert drain_res.synced == tuple(drain_exp["synced"])
    assert drain_res.skipped == tuple(drain_exp["skipped"])
    assert drain_res.duplicates == tuple(drain_exp["duplicates"])
    assert drain_res.bounded is drain_exp["bounded"] is False
    assert sorted(overflow_cp.acked) == drain_exp["checkpoint_acked_after"]

    # 4. Zero ceiling: truncates immediately with zero ACKs.
    zero_cp = BOINC_SYNC.SyncCheckpoint(namespace=pre["namespace"])
    zero_res = _sync_offline(
        pre["observations"],
        checkpoint=zero_cp,
        consent=pre["consent"],
        max_batch=pre["zero_max_batch"],
    )
    zero_exp = expected["zero_ceiling_pass"]
    assert zero_res.synced == tuple(zero_exp["synced"]) == ()
    assert zero_res.skipped == tuple(zero_exp["skipped"]) == ()
    assert zero_res.duplicates == tuple(zero_exp["duplicates"]) == ()
    assert zero_res.bounded is zero_exp["bounded"] is observed["zero_ceiling_bounded"] is True
    assert sorted(zero_cp.acked) == zero_exp["checkpoint_acked_after"] == []


def test_sync_t02_005_boundary_namespace_isolation_and_snapshot_restore() -> None:
    """SYNC-T02-005: checkpoints remain isolated by source namespace across snapshot/restore."""
    case = ACCEPTANCE_BY_ID["SYNC-T02-005-NAMESPACE-ISOLATION-AND-SNAPSHOT-RESTORE"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"
    _assert_non_live_synthetic_case_posture(case)
    assert failure_state["expected_error"] is None
    assert failure_state["disposition"] == "namespace_checkpoint_isolated"
    assert failure_state["cross_namespace_bleed"] is False

    primary_cp = BOINC_SYNC.SyncCheckpoint(namespace=pre["primary_namespace"])
    secondary_cp = BOINC_SYNC.SyncCheckpoint(namespace=pre["secondary_namespace"])

    primary_first = _sync_offline(
        pre["observations"],
        checkpoint=primary_cp,
        consent=pre["consent"],
    )
    assert primary_first.synced == tuple(expected["primary_first_pass"]["synced"])
    assert primary_first.duplicates == tuple(expected["primary_first_pass"]["duplicates"])
    assert primary_first.bounded is expected["primary_first_pass"]["bounded"]

    shared_obs_id = pre["observations"][0]["observation_id"]
    assert not secondary_cp.contains(shared_obs_id)

    secondary_first = _sync_offline(
        pre["observations"],
        checkpoint=secondary_cp,
        consent=pre["consent"],
    )
    assert secondary_first.synced == tuple(expected["secondary_first_pass"]["synced"])
    assert secondary_first.duplicates == tuple(expected["secondary_first_pass"]["duplicates"])
    assert secondary_first.bounded is expected["secondary_first_pass"]["bounded"]

    restored_primary = BOINC_SYNC.SyncCheckpoint.restore(primary_cp.snapshot())
    assert restored_primary.namespace == expected["primary_restored_replay"]["namespace"]
    assert sorted(restored_primary.acked) == expected["primary_restored_replay"]["acked"]

    replay_primary = _sync_offline(
        pre["observations"],
        checkpoint=restored_primary,
        consent=pre["consent"],
    )
    assert replay_primary.synced == tuple(expected["primary_restored_replay"]["synced"])
    assert replay_primary.duplicates == tuple(expected["primary_restored_replay"]["duplicates"])
    assert secondary_cp.snapshot() == expected["secondary_snapshot"]

    isolation_enforced = (
        primary_cp.namespace != secondary_cp.namespace
        and primary_cp.snapshot() != secondary_cp.snapshot()
        and secondary_first.synced == (shared_obs_id,)
    )
    assert isolation_enforced is observed["namespace_isolation_enforced"] is True


# ------------------------------------------------------------------ ST01-mandated positive & legacy parity


def test_sync_t02_001_duplicated_reply_idempotent_and_replay_parity() -> None:
    """SYNC-T02-001: duplicated reply in same batch and replay is idempotent with separate outcomes."""
    case = ACCEPTANCE_BY_ID["SYNC-T02-001-DUPLICATED-REPLY-IDEMPOTENT"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "positive"
    _assert_non_live_synthetic_case_posture(case)
    assert pre["target_schema"] == expected["target_schema"] == "user_data"
    assert all(obs["unverified"] is True for obs in pre["observations"])
    assert expected["source_payload_lineage_preserved"] is True
    assert expected["unverified_fields_explicit"] is True
    assert failure_state["expected_error"] is None
    assert failure_state["disposition"] == "idempotent_duplicate_suppressed"
    assert failure_state["re_upload_allowed"] is False

    checkpoint = BOINC_SYNC.SyncCheckpoint(
        namespace=pre["namespace"],
        acked=set(pre["checkpoint_acked"]),
    )
    first = _sync_offline(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert first.synced == tuple(expected["synced"])
    assert first.skipped == tuple(expected["skipped"])
    assert first.duplicates == tuple(expected["duplicates"])
    assert first.bounded is expected["bounded"]
    assert first.contacted_projects == tuple(expected["contacted_projects"]) == ()
    assert sorted(checkpoint.acked) == expected["checkpoint_acked_after"]

    replay = _sync_offline(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert replay.synced == tuple(expected["replay_synced"]) == ()
    assert replay.duplicates == tuple(expected["replay_duplicates"])
    assert replay.contacted_projects == ()

    # Observed outcome parity (separate from expected_outcome).
    assert len(first.synced) == observed["synced_count"] == 1
    assert len(first.duplicates) == observed["duplicate_count"] == 1
    assert list(first.contacted_projects) == observed["contacted_projects"] == []


def test_sync_t02_002_late_offline_data_checkpoint_replay_parity() -> None:
    """SYNC-T02-002: late un-ACKed offline data syncs across checkpoint snapshot/restore."""
    case = ACCEPTANCE_BY_ID["SYNC-T02-002-LATE-OFFLINE-DATA-CHECKPOINT-REPLAY"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "positive"
    _assert_non_live_synthetic_case_posture(case)
    assert failure_state["expected_error"] is None
    assert failure_state["disposition"] == "late_unacked_observation_synced"
    assert failure_state["prior_acked_reupload"] is False

    checkpoint = BOINC_SYNC.SyncCheckpoint.restore(pre["checkpoint_snapshot"])
    assert checkpoint.namespace == pre["namespace"]
    assert sorted(checkpoint.acked) == pre["checkpoint_acked"]

    result = _sync_offline(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert result.synced == tuple(expected["synced"])
    assert result.skipped == tuple(expected["skipped"])
    assert result.duplicates == tuple(expected["duplicates"])
    assert result.bounded is expected["bounded"]
    assert result.contacted_projects == tuple(expected["contacted_projects"]) == ()
    assert sorted(checkpoint.acked) == expected["checkpoint_acked_after"]

    snapshot = checkpoint.snapshot()
    assert snapshot == expected["restored_snapshot"]
    rehydrated = BOINC_SYNC.SyncCheckpoint.restore(snapshot)
    snapshot_roundtrip_ok = rehydrated.snapshot() == snapshot

    # Observed outcome parity (separate from expected_outcome).
    assert list(result.synced) == observed["late_synced"]
    assert list(result.duplicates) == observed["duplicates"]
    assert snapshot_roundtrip_ok is observed["snapshot_roundtrip_ok"] is True


@pytest.mark.parametrize(
    "legacy_case",
    LEGACY_FIXTURE["cases"],
    ids=[case["case_id"] for case in LEGACY_FIXTURE["cases"]],
)
def test_legacy_t01_boinc_sync_cases_replay_offline(legacy_case: dict[str, Any]) -> None:
    """Legacy T01 boinc-sync.json cases (duplicated reply, late offline data, opt-out, bounded) replay cleanly."""
    checkpoint = BOINC_SYNC.SyncCheckpoint(
        namespace=LEGACY_FIXTURE["namespace"],
        acked=set(legacy_case["checkpoint_acked"]),
    )
    result = _sync_offline(
        legacy_case["observations"],
        checkpoint=checkpoint,
        consent=legacy_case["consent"],
        max_batch=legacy_case.get("max_batch", BOINC_SYNC.DEFAULT_MAX_BATCH),
    )
    expected = legacy_case["expected"]
    assert result.synced == tuple(expected["synced"]), legacy_case["case_id"]
    assert result.skipped == tuple(expected["skipped"]), legacy_case["case_id"]
    assert result.duplicates == tuple(expected["duplicates"]), legacy_case["case_id"]
    assert result.bounded is expected["bounded"], legacy_case["case_id"]
    assert result.contacted_projects == (), legacy_case["case_id"]
