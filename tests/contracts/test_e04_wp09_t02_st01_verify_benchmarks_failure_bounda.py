"""Offline negative & boundary contract replay tests for UAD-E04-WP09-T02-ST01 (#396).

Replays every negative and boundary case in
``tests/fixtures/planning/e04/benchmarks.json`` against the real passive BOINC
benchmark data collection module
(``collectors/boinc/benchmark-data-collection/boinc_benchmarks.py``), the
read-only BOINC GUI RPC client contract
(``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``), and the
parent T02 contract suite (``tests/contracts/test_e04_wp09_t02_benchmarks.py``):
- Registers unique ``sys.modules`` keys (``uad_e04_wp09_t02_st01_*``) before
  ``exec_module`` and verifies no ``__init__.py`` exists in contract/fixture
  directories.
- Enforces separate recording and assertion of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``not_a_live_pass=True``, and ``offline_verification=True``.
- Replays every negative and boundary case in both ``cases``
  (``stale_score``, ``disabled_metrics``, ``absent_benchmarks_no_execution``)
  and ``acceptance_cases`` (``BMK-002`` through ``BMK-013``), plus positive
  baseline parity (``fresh_scores``, ``BMK-001-FRESH-ALL-METRICS``) under an
  offline guard blocking sockets and subprocesses.
- Verifies stale-score 90-day boundary (``7776000``s fresh vs ``7776001``s
  stale), disabled/absent metrics reporting ``disabled=True`` and ``null``
  values with zero execution, partial metrics, explicit unknown age when
  ``p_calculated`` is absent, non-numeric/whitespace handling without score
  fabrication, ETX framing with privacy-gated fields isolated, missing
  ``<host_info>`` ``ValueError``, malformed XML ``ParseError``, pre-wire
  rejection of all ``FORBIDDEN_RPCS``, and permission-denied / offline-daemon
  dispositions in ``BoincRpcClient``.

Python 3.12+ stdlib + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError, asdict, fields
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "benchmarks.json"
BENCHMARKS_MOD_PATH = (
    ROOT / "collectors" / "boinc" / "benchmark-data-collection" / "boinc_benchmarks.py"
)
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "benchmark-data-collection" / "test_boinc_benchmarks.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp09_t02_benchmarks.py"
BENCHMARKS_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "benchmarks.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP09-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp09_t02_st01_"
BENCHMARKS_MODULE_KEY = f"{MODULE_KEY_PREFIX}boinc_benchmarks"
RPC_CLIENT_MODULE_KEY = f"{MODULE_KEY_PREFIX}boinc_rpc_client"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_benchmarks"

METRICS = ("fpops", "iops", "membw")

LEGACY_POSITIVE_CASE_IDS = ("fresh_scores",)
LEGACY_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "stale_score",
    "disabled_metrics",
    "absent_benchmarks_no_execution",
)

ACCEPTANCE_POSITIVE_CASE_IDS = ("BMK-001-FRESH-ALL-METRICS",)
ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "BMK-002-STALE-SCORE-EXPIRED",
    "BMK-003-BOUNDARY-EXACT-FRESHNESS-WINDOW",
    "BMK-004-BOUNDARY-ONE-SECOND-PAST-FRESHNESS-WINDOW",
    "BMK-005-DISABLED-METRICS-REPORTED-AS-NULL",
    "BMK-006-ABSENT-BENCHMARKS-NO-EXECUTION",
    "BMK-007-PARTIAL-METRICS-MIXED-PRESENT-AND-ABSENT",
    "BMK-008-MISSING-CALCULATED-TIMESTAMP-EXPLICIT-UNKNOWN-AGE",
    "BMK-009-NON-NUMERIC-OR-EMPTY-VALUES-NO-FABRICATION",
    "BMK-010-ENVELOPE-ETX-AND-PRIVACY-GATED-FIELDS-ISOLATED",
    "BMK-011-MISSING-HOST-INFO-FAILS-EXPLICITLY",
    "BMK-012-MALFORMED-XML-REJECTED-NO-EXECUTION",
    "BMK-013-FORBIDDEN-BENCHMARK-AND-MUTATING-RPCS-NEVER-INVOKED",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_boinc_daemon_execution",
        "active_benchmark_trigger_run_benchmarks",
        "gui_rpc_permission_denied",
        "daemon_offline_or_unreachable",
        "missing_host_info_element",
        "malformed_xml_reply",
        "disabled_or_absent_benchmarks",
        "non_numeric_benchmark_values",
        "missing_calculated_timestamp",
        "privacy_gated_fields_in_catalog",
    }
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
ISO_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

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
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "gui_rpc_auth",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


BENCHMARKS_MOD = _load_module(BENCHMARKS_MODULE_KEY, BENCHMARKS_MOD_PATH)
RPC_CLIENT_MOD = _load_module(RPC_CLIENT_MODULE_KEY, RPC_CLIENT_PATH)
PARENT_T02_MOD = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


class _OfflineGuard:
    """Block socket connections and subprocess calls during offline replay."""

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


class _RecordingStubTransport:
    """Offline loopback stub transport that records wire attempts and yields canned replies."""

    def __init__(
        self,
        *,
        replies: list[bytes] | None = None,
        connect_error: Exception | None = None,
    ) -> None:
        self.replies = list(replies or [])
        self.connect_error = connect_error
        self.connect_calls: list[tuple[str, int]] = []
        self.sent_frames: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))
        if self.connect_error is not None:
            raise self.connect_error

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        if not self.replies:
            raise AssertionError("recv_frame must never be reached without a canned reply")
        return self.replies.pop(0)


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _claim_by_metric(collection: Any, metric: str) -> Any:
    for claim in collection.claims:
        if claim.metric == metric:
            return claim
    raise AssertionError(f"missing claim for metric {metric}")


def _legacy_negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["case_id"] in LEGACY_NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]


def _acceptance_negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["acceptance_cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _acceptance_collection_negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in _acceptance_negative_and_boundary_cases()
        if case["case_id"]
        not in {
            "BMK-011-MISSING-HOST-INFO-FAILS-EXPLICITLY",
            "BMK-012-MALFORMED-XML-REJECTED-NO-EXECUTION",
            "BMK-013-FORBIDDEN-BENCHMARK-AND-MUTATING-RPCS-NEVER-INVOKED",
        }
    ]


# ------------------------------------------------------------------ isolation & alignment


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    """Unique sys.modules keys registered pre-exec and no __init__.py in contract/fixture dirs."""
    for key, mod, path in (
        (BENCHMARKS_MODULE_KEY, BENCHMARKS_MOD, BENCHMARKS_MOD_PATH),
        (RPC_CLIENT_MODULE_KEY, RPC_CLIENT_MOD, RPC_CLIENT_PATH),
        (PARENT_T02_MODULE_KEY, PARENT_T02_MOD, PARENT_T02_PATH),
    ):
        assert key.startswith(MODULE_KEY_PREFIX), key
        assert key in sys.modules, key
        assert sys.modules[key] is mod, key
        assert Path(mod.__file__).resolve() == path.resolve(), key

    assert PARENT_T02_MOD._BENCHMARKS_MOD is not BENCHMARKS_MOD
    assert PARENT_T02_MOD._RPC_CLIENT_MOD is not RPC_CLIENT_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_artifacts_and_st01_prompt_align() -> None:
    """Work-item prompt, docs, schemas, and collector modules align without drift."""
    for path in (
        FIXTURE_PATH,
        BENCHMARKS_MOD_PATH,
        RPC_CLIENT_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_PATH,
        BENCHMARKS_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for marker in (
        "UAD-E04-WP09-T02-ST01",
        "tests/fixtures/planning/e04/benchmarks.json",
        "stale score",
        "disabled metrics",
        "no benchmark execution even when absent",
        "not a live pass",
        "user_data",
    ):
        assert marker in prompt_text, marker

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    doc_text = BENCHMARKS_DOC_PATH.read_text(encoding="utf-8")
    for source_field, metric, unit in BENCHMARKS_MOD.BENCHMARK_SPECS:
        assert source_field in doc_text
        assert metric in doc_text
        assert unit in doc_text
    assert "STALE_AFTER_SECONDS" in doc_text
    assert "FORBIDDEN_RPCS" in doc_text


# ------------------------------------------------------------------ metadata, hygiene & inventory


def test_fixture_metadata_preconditions_and_zero_secrets_or_home_paths() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and zero secrets or home paths."""
    fixture = _load_fixture()
    RPC_CLIENT_MOD.check_fixture_metadata(fixture)

    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == BENCHMARKS_MOD.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.benchmarks.v1"
    assert fixture["work_item"] == "UAD-E04-WP09-T02"
    assert fixture["issue"] == 365
    assert fixture["parent"] == {"id": "UAD-E04-WP09", "issue": 121, "spec_issue": 364}
    assert fixture["subtask"] == {"id": "UAD-E04-WP09-T02-ST01", "issue": 396}
    assert fixture["issue_refs"] == [
        "UAD-E04-WP09-T01",
        "UAD-E04-WP09-T02",
        "UAD-E04-WP09-T02-ST01",
    ]
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["stale_after_seconds"] == BENCHMARKS_MOD.STALE_AFTER_SECONDS == 7776000
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["network_scan_allowed"] is False
    assert pre["zero_benchmark_executions"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["reference_now_epoch"] == fixture["now"]
    assert pre["stale_after_seconds"] == BENCHMARKS_MOD.STALE_AFTER_SECONDS

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not re.search(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw_text)

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text


def test_negative_and_boundary_case_inventory_and_unsupported_matrix() -> None:
    """All legacy and acceptance negative/boundary cases and unsupported entries are accounted for."""
    fixture = _load_fixture()

    legacy_ids = [case["case_id"] for case in fixture["cases"]]
    assert len(legacy_ids) == len(set(legacy_ids)) == 4
    assert tuple(legacy_ids) == LEGACY_POSITIVE_CASE_IDS + LEGACY_NEGATIVE_AND_BOUNDARY_CASE_IDS

    acc_cases = fixture["acceptance_cases"]
    acc_ids = [case["case_id"] for case in acc_cases]
    assert len(acc_ids) == len(set(acc_ids)) == 13
    assert (
        tuple(case["case_id"] for case in acc_cases if case["classification"] == "positive")
        == ACCEPTANCE_POSITIVE_CASE_IDS
    )
    assert (
        tuple(
            case["case_id"]
            for case in acc_cases
            if case["classification"] in {"negative", "boundary"}
        )
        == ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["state"], str) and entry["state"], key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


# ------------------------------------------------------------------ replay legacy T01 negative & boundary cases


@pytest.mark.parametrize(
    "case",
    _legacy_negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _legacy_negative_and_boundary_cases()],
)
def test_replay_legacy_t01_negative_and_boundary_cases(case: dict[str, Any]) -> None:
    """Legacy T01 stale, disabled, and absent-benchmark cases replay offline with zero execution."""
    cid = case["case_id"]
    case_copy = copy.deepcopy(case)
    expected = case["expected"]

    with _OfflineGuard():
        result = BENCHMARKS_MOD.collect_benchmarks(case_copy["host_info"], now=FIXTURE["now"])

    assert case_copy == case, cid
    assert isinstance(result, BENCHMARKS_MOD.BenchmarkCollection), cid
    assert result.disabled is expected["disabled"], cid
    assert result.workload_executed is expected["workload_executed"] is False, cid

    for metric in METRICS:
        claim = _claim_by_metric(result, metric)
        assert isinstance(claim, BENCHMARKS_MOD.BenchmarkClaim), cid
        assert claim.value == expected["values"][metric], cid
        assert claim.unit == expected["units"][metric], cid
        assert claim.stale is expected["stale"][metric], cid
        assert claim.unverified is expected["unverified"] is True, cid


# ------------------------------------------------------------------ replay acceptance negative & boundary cases


@pytest.mark.parametrize(
    "case",
    _acceptance_negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _acceptance_negative_and_boundary_cases()],
)
def test_acceptance_negative_and_boundary_separate_expected_observed_and_non_live(
    case: dict[str, Any],
) -> None:
    """Every negative/boundary case records preconditions, input, expected, failure_state, and observed separately."""
    cid = case["case_id"]
    pre = case["preconditions"]
    raw_input = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    for section in (pre, raw_input, expected, failure_state, observed):
        assert isinstance(section, dict), cid

    assert expected is not observed, cid
    assert set(expected.keys()) != set(observed.keys()), cid
    assert "offline_verification" in observed and "offline_verification" not in expected, cid
    assert "live_pass" in observed and "live_pass" not in expected, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert pre["compute_opt_in_granted"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert expected["workload_executed"] is False, cid
    assert observed["workload_executed"] is False, cid

    synthetic_only = bool(FIXTURE["synthetic_only"] and pre["synthetic_only"])
    live_pass = bool(pre["live_operations"] is True and observed["live_pass"] is True)
    assert synthetic_only is True, cid
    assert live_pass is False, cid


@pytest.mark.parametrize(
    "case",
    _acceptance_collection_negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _acceptance_collection_negative_and_boundary_cases()],
)
def test_replay_acceptance_collection_negative_and_boundary_cases(
    case: dict[str, Any],
) -> None:
    """Replay BMK-002..BMK-010 against collect_benchmarks and check expected vs observed separately."""
    cid = case["case_id"]
    pre = case["preconditions"]
    raw_input = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]
    input_copy = copy.deepcopy(raw_input)

    with _OfflineGuard():
        result = BENCHMARKS_MOD.collect_benchmarks(input_copy["host_info"], now=pre["now"])

    assert input_copy == raw_input, cid
    assert isinstance(result, BENCHMARKS_MOD.BenchmarkCollection), cid

    # Check expected_outcome separately.
    assert result.disabled is expected["disabled"], cid
    assert result.workload_executed is expected["workload_executed"] is False, cid
    for metric in METRICS:
        claim = _claim_by_metric(result, metric)
        assert isinstance(claim, BENCHMARKS_MOD.BenchmarkClaim), cid
        assert claim.value == expected["values"][metric], cid
        assert claim.unit == expected["units"][metric], cid
        assert claim.stale is expected["stale"][metric], cid
        assert claim.unverified is expected["unverified"] is True, cid
        assert claim.calculated_at == expected["calculated_at"], cid
        if "source_fields" in expected:
            assert claim.source_field == expected["source_fields"][metric], cid
        if "source_values" in expected:
            assert claim.source_value == expected["source_values"][metric], cid

    # Check observed_outcome separately.
    assert result.disabled is observed["disabled"], cid
    assert result.workload_executed is observed["workload_executed"] is False, cid
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    for metric in METRICS:
        claim = _claim_by_metric(result, metric)
        assert claim.stale is observed["stale"][metric], cid
        assert claim.unverified is observed["unverified"] is True, cid

    assert failure_state["error"] is None, cid
    assert failure_state["not_a_live_pass"] is True, cid


@pytest.mark.parametrize(
    ("case_id", "exc_type"),
    (
        ("BMK-011-MISSING-HOST-INFO-FAILS-EXPLICITLY", ValueError),
        ("BMK-012-MALFORMED-XML-REJECTED-NO-EXECUTION", ET.ParseError),
    ),
)
def test_replay_acceptance_error_cases_fail_closed_with_zero_execution(
    case_id: str,
    exc_type: type[Exception],
) -> None:
    """BMK-011 and BMK-012 fail explicitly without fabricating scores or triggering benchmarks."""
    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    case = cases_by_id[case_id]
    pre = case["preconditions"]
    raw_input = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]
    input_copy = copy.deepcopy(raw_input)

    with _OfflineGuard():
        with pytest.raises(exc_type) as exc_info:
            BENCHMARKS_MOD.collect_benchmarks(input_copy["host_info"], now=pre["now"])

    assert input_copy == raw_input, case_id

    # Check expected_outcome separately.
    assert expected["raises"] == exc_type.__name__, case_id
    if "message_substring" in expected:
        assert expected["message_substring"] in str(exc_info.value), case_id
    assert expected["scores_fabricated"] is False, case_id
    assert expected["workload_executed"] is False, case_id

    # Check failure_state and observed_outcome separately.
    assert failure_state["error"] == exc_type.__name__, case_id
    assert failure_state["rejected"] is True, case_id
    assert failure_state["not_a_live_pass"] is True, case_id
    assert observed["raises"] == exc_type.__name__, case_id
    assert observed["offline_verification"] is True, case_id
    assert observed["live_pass"] is False, case_id
    assert observed["not_a_live_pass"] is True, case_id
    assert observed["workload_executed"] is False, case_id


def test_replay_forbidden_rpcs_rejected_pre_wire_even_when_benchmarks_absent_or_stale() -> None:
    """BMK-013 denies all 5 FORBIDDEN_RPCS pre-wire with zero connect calls or sent bytes."""
    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    case = cases_by_id["BMK-013-FORBIDDEN-BENCHMARK-AND-MUTATING-RPCS-NEVER-INVOKED"]
    pre = case["preconditions"]
    raw_input = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert set(raw_input["forbidden_rpcs"]) == BENCHMARKS_MOD.FORBIDDEN_RPCS
    assert BENCHMARKS_MOD.FORBIDDEN_RPCS <= RPC_CLIENT_MOD.MUTATING_RPCS
    assert "get_host_info" in RPC_CLIENT_MOD.ALLOWED_RPC_OPS
    assert BENCHMARKS_MOD.FORBIDDEN_RPCS.isdisjoint(RPC_CLIENT_MOD.ALLOWED_RPC_OPS)

    transport = _RecordingStubTransport()
    client = RPC_CLIENT_MOD.BoincRpcClient(
        transport,
        host=pre["host"],
        port=pre["port"],
    )

    with _OfflineGuard():
        for rpc_name in [*raw_input["forbidden_rpcs"], "unlisted_benchmark_trigger"]:
            with pytest.raises(RPC_CLIENT_MOD.RpcClientError) as exc_info:
                client.rpc(rpc_name)
            assert exc_info.value.disposition == expected["disposition"]
            assert exc_info.value.http_status == 403

    assert transport.connect_calls == []
    assert transport.sent_frames == []
    assert raw_input["wire_bytes_sent"] == 0
    assert expected["rejected_before_wire"] is True
    assert expected["wire_bytes_sent"] == 0
    assert expected["workload_executed"] is False
    assert failure_state["rejected"] is True
    assert failure_state["rejected_before_wire"] is True
    assert failure_state["compute_started"] is False
    assert failure_state["not_a_live_pass"] is True
    assert observed["rejected_before_wire"] is True
    assert observed["wire_bytes_sent"] == 0
    assert observed["workload_executed"] is False
    assert observed["live_pass"] is False


# ------------------------------------------------------------------ targeted negative & boundary edges


def test_freshness_window_exact_boundary_and_missing_or_unparseable_timestamp() -> None:
    """Exact 90-day boundary (7776000s vs 7776001s), missing p_calculated, and non-numeric timestamp."""
    now = FIXTURE["now"]
    stale_window = BENCHMARKS_MOD.STALE_AFTER_SECONDS
    assert stale_window == 7776000

    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}

    exact_case = cases_by_id["BMK-003-BOUNDARY-EXACT-FRESHNESS-WINDOW"]
    past_case = cases_by_id["BMK-004-BOUNDARY-ONE-SECOND-PAST-FRESHNESS-WINDOW"]
    missing_ts_case = cases_by_id["BMK-008-MISSING-CALCULATED-TIMESTAMP-EXPLICIT-UNKNOWN-AGE"]
    non_numeric_case = cases_by_id["BMK-009-NON-NUMERIC-OR-EMPTY-VALUES-NO-FABRICATION"]

    with _OfflineGuard():
        exact_res = BENCHMARKS_MOD.collect_benchmarks(exact_case["input"]["host_info"], now=now)
        past_res = BENCHMARKS_MOD.collect_benchmarks(past_case["input"]["host_info"], now=now)
        missing_ts_res = BENCHMARKS_MOD.collect_benchmarks(
            missing_ts_case["input"]["host_info"], now=now
        )
        non_numeric_res = BENCHMARKS_MOD.collect_benchmarks(
            non_numeric_case["input"]["host_info"], now=now
        )
        whitespace_ts_res = BENCHMARKS_MOD.collect_benchmarks(
            "<host_info><p_fpops>5200000000.0</p_fpops><p_calculated>   </p_calculated></host_info>",
            now=now,
        )

    assert all(not claim.stale for claim in exact_res.claims)
    assert now - float(_claim_by_metric(exact_res, "fpops").calculated_at) == stale_window

    assert all(claim.stale for claim in past_res.claims)
    assert now - float(_claim_by_metric(past_res, "fpops").calculated_at) == stale_window + 1

    # Missing or whitespace-only p_calculated keeps calculated_at=None and stale=False.
    for res in (missing_ts_res, whitespace_ts_res):
        assert res.disabled is False
        assert res.workload_executed is False
        fpops = _claim_by_metric(res, "fpops")
        assert fpops.value == 5200000000.0
        assert fpops.calculated_at is None
        assert fpops.stale is False

    # Non-numeric p_calculated preserves raw string provenance without fabricating age/staleness.
    assert non_numeric_res.disabled is True
    assert non_numeric_res.workload_executed is False
    for claim in non_numeric_res.claims:
        assert claim.value is None
        assert claim.calculated_at == "not-an-epoch"
        assert claim.stale is False
    assert _claim_by_metric(non_numeric_res, "fpops").source_value == "invalid-non-numeric"
    assert _claim_by_metric(non_numeric_res, "iops").source_value is None
    assert _claim_by_metric(non_numeric_res, "membw").source_value is None


def test_unsupported_rpc_permission_denied_offline_daemon_and_malformed_xml() -> None:
    """Unsupported permission_denied, daemon_offline, malformed_frame, and XML errors fail closed."""
    # 1. permission_denied on <unauthorized/> GUI RPC reply.
    unauth_transport = _RecordingStubTransport(
        replies=[b"<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03"]
    )
    unauth_client = RPC_CLIENT_MOD.BoincRpcClient(unauth_transport)
    with _OfflineGuard():
        with pytest.raises(RPC_CLIENT_MOD.RpcClientError) as unauth_err:
            unauth_client.rpc("get_host_info")
    assert unauth_err.value.disposition == "permission_denied"
    assert unauth_err.value.http_status == 403

    # 2. daemon_offline on ConnectionRefusedError.
    offline_transport = _RecordingStubTransport(connect_error=ConnectionRefusedError("refused"))
    offline_client = RPC_CLIENT_MOD.BoincRpcClient(offline_transport)
    with _OfflineGuard():
        with pytest.raises(RPC_CLIENT_MOD.RpcClientError) as offline_err:
            offline_client.rpc("get_host_info")
    assert offline_err.value.disposition == "daemon_offline"
    assert offline_err.value.http_status == 503
    assert offline_transport.sent_frames == []

    # 3. malformed_frame on DOCTYPE / multiple ETX / truncated XML in RPC client.
    for bad_reply in (
        b"<boinc_gui_rpc_reply><!DOCTYPE foo><host_info/></boinc_gui_rpc_reply>\x03",
        b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply>\x03\x03",
        b"<boinc_gui_rpc_reply><host_info></boinc_gui_rpc_reply>\x03",
    ):
        bad_transport = _RecordingStubTransport(replies=[bad_reply])
        bad_client = RPC_CLIENT_MOD.BoincRpcClient(bad_transport)
        with _OfflineGuard():
            with pytest.raises(RPC_CLIENT_MOD.RpcClientError) as frame_err:
                bad_client.rpc("get_host_info")
        assert frame_err.value.disposition == "malformed_frame"

    # 4. collect_benchmarks fails closed on empty/malformed XML and missing <host_info>.
    with _OfflineGuard():
        for bad_xml in ("", "   \x03", "<boinc_gui_rpc_reply><host_info></boinc_gui_rpc_reply>"):
            with pytest.raises(ET.ParseError):
                BENCHMARKS_MOD.collect_benchmarks(bad_xml, now=FIXTURE["now"])
        for missing_host_xml in (
            "<boinc_gui_rpc_reply></boinc_gui_rpc_reply>\x03",
            "<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03",
            "<other_root><p_fpops>5200000000.0</p_fpops></other_root>",
        ):
            with pytest.raises(ValueError, match="no <host_info> element"):
                BENCHMARKS_MOD.collect_benchmarks(missing_host_xml, now=FIXTURE["now"])


def test_privacy_gated_fields_never_leak_and_models_are_immutable() -> None:
    """Privacy-gated identifiers stay isolated from BenchmarkClaim/BenchmarkCollection and catalogs."""
    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    bmk010 = cases_by_id["BMK-010-ENVELOPE-ETX-AND-PRIVACY-GATED-FIELDS-ISOLATED"]

    with _OfflineGuard():
        res010 = BENCHMARKS_MOD.collect_benchmarks(
            bmk010["input"]["host_info"], now=bmk010["preconditions"]["now"]
        )

    for model in (BENCHMARKS_MOD.BenchmarkClaim, BENCHMARKS_MOD.BenchmarkCollection):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(BENCHMARKS_MOD.PRIVACY_GATED_FIELDS)

    serialized = json.dumps(asdict(res010))
    for gated_key in BENCHMARKS_MOD.PRIVACY_GATED_FIELDS:
        assert gated_key not in serialized
    for sentinel in ("synthetic-cpid-placeholder", "synthetic-host.example.invalid", "192.0.2.10"):
        assert sentinel not in serialized

    assert bmk010["expected_outcome"]["exported_to_hardware_catalog"] == []
    assert bmk010["expected_outcome"]["exported_to_software_catalog"] == []
    assert bmk010["failure_state"]["privacy_leak_blocked"] is True

    with pytest.raises(FrozenInstanceError):
        res010.workload_executed = True  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        res010.claims[0].stale = True  # type: ignore[misc]


# ------------------------------------------------------------------ positive parity, evidence & v1 envelope


def test_acceptance_positive_baseline_and_case_observations_evidence_parity() -> None:
    """Positive baseline BMK-001 and acceptance_evidence.case_observations record expected vs observed."""
    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    bmk001 = cases_by_id["BMK-001-FRESH-ALL-METRICS"]

    with _OfflineGuard():
        res001 = BENCHMARKS_MOD.collect_benchmarks(
            bmk001["input"]["host_info"], now=bmk001["preconditions"]["now"]
        )

    assert res001.disabled is bmk001["expected_outcome"]["disabled"] is bmk001["observed_outcome"]["disabled"] is False
    assert (
        res001.workload_executed
        is bmk001["expected_outcome"]["workload_executed"]
        is bmk001["observed_outcome"]["workload_executed"]
        is False
    )
    for metric in METRICS:
        claim = _claim_by_metric(res001, metric)
        assert claim.value == bmk001["expected_outcome"]["values"][metric]
        assert claim.stale is bmk001["expected_outcome"]["stale"][metric] is bmk001["observed_outcome"]["stale"][metric] is False
        assert claim.unverified is True

    evidence = FIXTURE["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E04-WP09-T02"
    assert evidence["issue"] == 365
    assert evidence["subtask"] == {"id": "UAD-E04-WP09-T02-ST01", "issue": 396}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["workload_executed"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = evidence["case_observations"]
    assert tuple(o["case_id"] for o in observations) == (
        ACCEPTANCE_POSITIVE_CASE_IDS + ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS
    )
    for idx, obs in enumerate(observations):
        case = FIXTURE["acceptance_cases"][idx]
        assert obs["case_id"] == case["case_id"]
        assert obs["classification"] == case["classification"]
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert obs["observed_outcome"]["offline_verification"] is True
        assert obs["observed_outcome"]["live_pass"] is False
        assert obs["observed_outcome"]["not_a_live_pass"] is True
        assert obs["observed_outcome"]["workload_executed"] is False


def test_synthetic_observations_satisfy_v1_schema_and_three_collections() -> None:
    """Synthetic v1_observation records satisfy schemas/observations/v1.json and stay in user_data."""
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    quality_schema = obs_schema["properties"]["quality"]
    allowed_quality_keys = set(quality_schema["properties"].keys())
    allowed_quality_states = set(quality_schema["properties"]["state"]["enum"])

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert set(arch["privacy_gated_fields_excluded_from_catalogs"]) == BENCHMARKS_MOD.PRIVACY_GATED_FIELDS

    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    for case_id in (
        "BMK-001-FRESH-ALL-METRICS",
        "BMK-010-ENVELOPE-ETX-AND-PRIVACY-GATED-FIELDS-ISOLATED",
    ):
        case = cases_by_id[case_id]
        assert case["preconditions"]["target_collection"] == "user_data"
        obs = case["input"]["v1_observation"]
        assert required_fields <= set(obs.keys()), case_id
        assert set(obs.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field]), (case_id, uuid_field)
        for ts_field in ("observed_at", "ingested_at"):
            assert ISO_DATETIME_RE.fullmatch(obs[ts_field]), (case_id, ts_field)
        assert obs["schema_version"] == "1.0.0"
        assert isinstance(obs["source_record_id"], str) and 1 <= len(obs["source_record_id"]) <= 256
        assert isinstance(obs["collector_version"], str) and len(obs["collector_version"]) >= 1
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["raw_value"] is not None
        assert set(obs["quality"].keys()) <= allowed_quality_keys
        assert obs["quality"]["state"] in allowed_quality_states
        assert all(isinstance(reason, str) and len(reason) >= 1 for reason in obs["quality"]["reasons"])
