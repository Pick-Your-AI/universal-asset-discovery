"""Offline negative & boundary contract replay tests for UAD-E04-WP15-T02-ST01 (#402).

Replays every negative, boundary, and legacy T01 failure case in
``tests/fixtures/planning/e04/errors.json`` against the real BOINC error-handling
module (``collectors/boinc/error-handling/boinc_errors.py``), the read-only BOINC
GUI RPC client (``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``),
and the parent T02 contract module (``tests/contracts/test_e04_wp15_t02_errors.py``):

- Registers unique ``sys.modules`` keys (``uad_e04_wp15_t02_st01_*``) before
  ``exec_module`` and asserts no ``__init__.py`` exists in contract/fixture or
  collector directories.
- Enforces separate recording and assertion of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``offline_verification=True``, and ``not_a_live_pass=True``.
- Replays all 8 legacy T01 ``failure_cases`` and all acceptance boundary and
  negative cases (``ERR-004`` through ``ERR-010``) plus positive control parity
  (``ERR-001`` through ``ERR-003``) under an offline guard blocking sockets and
  subprocesses:
  * injects all five primary error classes (``client_absent``,
    ``auth_rejected``, ``unsupported_opcode``, ``parse_failure``,
    ``transport_timeout``) both directly and via ``BoincRpcClient``
  * proves permanent failures and unknown dispositions fail closed and are
    never retried (``max_attempts=1``, ``retry_allowed=False``)
  * proves bounded exponential backoff caps at ``max_delay_seconds``, rejects
    ``attempt < 1``, and stops at ``max_attempts``
  * proves missing ``raw_payload`` preserves ``payload=None`` and mutating RPCs
    / forbidden daemon actions / unlisted opcodes are refused
  * proves ``build_error_envelope`` redacts raw XML and credential markers to
    ``[REDACTED]`` while preserving ``user_data`` provenance, and
    ``envelope_contains_raw_material`` flags leaks across envelope fields
- Verifies ``unsupported_platforms_or_permissions``, PostgreSQL three-collection
  isolation (``user_data`` vs. ``hardware_catalog`` / ``software_catalog``),
  and zero credentials, secrets, real device telemetry, or local paths.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "errors.json"
ERRORS_MOD_PATH = ROOT / "collectors" / "boinc" / "error-handling" / "boinc_errors.py"
ERRORS_TEST_PATH = ROOT / "collectors" / "boinc" / "error-handling" / "test_boinc_errors.py"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp15_t02_errors.py"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "errors.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP15-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp15_t02_st01_"
RPC_MODULE_KEY = f"{MODULE_KEY_PREFIX}boinc_rpc_client"
ERRORS_MODULE_KEY = f"{MODULE_KEY_PREFIX}boinc_errors"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_errors"

BOUNDARY_CASE_IDS = (
    "ERR-004-BOUNDARY-EXPONENTIAL-BACKOFF-AND-ATTEMPT-CAP",
    "ERR-005-BOUNDARY-NULL-PAYLOAD-AND-ALLOWLISTED-READ-OPS",
)

NEGATIVE_CASE_IDS = (
    "ERR-006-NEGATIVE-PERMANENT-FAILURES-NEVER-RETRIED",
    "ERR-007-NEGATIVE-UNKNOWN-DISPOSITION-FAIL-CLOSED",
    "ERR-008-NEGATIVE-MUTATING-RPCS-AND-DAEMON-ACTIONS-REFUSED",
    "ERR-009-NEGATIVE-UNREDACTED-ENVELOPE-MARKER-DETECTION",
    "ERR-010-NEGATIVE-UNSUPPORTED-PLATFORM-AND-COMPUTE-OPT-IN",
)

POSITIVE_CASE_IDS = (
    "ERR-001-POSITIVE-TRANSIENT-BOUNDED-RETRY-RECOVERY",
    "ERR-002-POSITIVE-FIVE-ERROR-CLASSES-NORMALIZATION",
    "ERR-003-POSITIVE-ERROR-ENVELOPE-REDACTION-AND-PROVENANCE",
)

LEGACY_FAILURE_CASE_IDS = (
    "boinc_error_client_absent",
    "boinc_error_transient_timeout",
    "boinc_error_auth_rejected",
    "boinc_error_unsupported_opcode",
    "boinc_error_parse_failure",
    "boinc_error_reply_too_large",
    "boinc_error_non_loopback",
    "boinc_error_wrong_version",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_boinc_daemon_or_socket_io",
        "live_device_or_user_telemetry",
        "daemon_state_mutation_in_retry",
        "mutating_rpc_in_retry",
        "unclassified_or_unknown_disposition",
        "insufficient_platform_permissions",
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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "gui_rpc_auth",
        "nonce_hash",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


RPC_MOD = _load_module(RPC_MODULE_KEY, RPC_CLIENT_PATH)
ERR_MOD = _load_module(ERRORS_MODULE_KEY, ERRORS_MOD_PATH)
PARENT_T02_MOD = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()
CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["acceptance_cases"]
}


class _OfflineGuard:
    """Block network socket connections and subprocess launches during replay."""

    def __enter__(self) -> None:
        self._sock_patch = unittest.mock.patch.object(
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
        self._sock_patch.__enter__()
        self._subproc_run_patch.__enter__()
        self._subproc_popen_patch.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_popen_patch.__exit__(exc_type, exc, tb)
        self._subproc_run_patch.__exit__(exc_type, exc, tb)
        self._sock_patch.__exit__(exc_type, exc, tb)


class _ScriptedStubTransport:
    """Offline loopback stub transport for injecting RPC failure classes."""

    def __init__(self, script: list[Any]) -> None:
        self._script = list(script)
        self.connect_calls: list[tuple[str, int]] = []
        self.sent_frames: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))
        if self._script and self._script[0] == "connect_refused":
            self._script.pop(0)
            raise ConnectionRefusedError("synthetic connect refused")

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        assert self._script, "stub transport script exhausted"
        step = self._script.pop(0)
        if step == "read_timeout":
            raise TimeoutError("synthetic read timeout")
        if isinstance(step, bytes):
            return step
        raise AssertionError(f"unsupported transport script step: {step!r}")


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_walk_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


# ------------------------------------------------------------------ isolation & layout


def test_unique_sys_modules_registration_and_layout_hygiene() -> None:
    keys = (RPC_MODULE_KEY, ERRORS_MODULE_KEY, PARENT_T02_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith(MODULE_KEY_PREFIX)
        assert key in sys.modules

    assert sys.modules[RPC_MODULE_KEY] is RPC_MOD
    assert sys.modules[ERRORS_MODULE_KEY] is ERR_MOD
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02_MOD
    assert PARENT_T02_MOD._rpc_mod is not RPC_MOD
    assert PARENT_T02_MOD._err_mod is not ERR_MOD

    assert Path(RPC_MOD.__file__).resolve() == RPC_CLIENT_PATH.resolve()
    assert Path(ERR_MOD.__file__).resolve() == ERRORS_MOD_PATH.resolve()
    assert Path(PARENT_T02_MOD.__file__).resolve() == PARENT_T02_PATH.resolve()

    for path in (
        FIXTURE_PATH,
        ERRORS_MOD_PATH,
        ERRORS_TEST_PATH,
        RPC_CLIENT_PATH,
        PARENT_T02_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required path: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "collectors",
        ROOT / "collectors" / "boinc" / "error-handling",
        ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    for source_path in (ERRORS_MOD_PATH, RPC_CLIENT_PATH):
        src = source_path.read_text(encoding="utf-8")
        for forbidden_import in ("import socket", "import subprocess", "import urllib", "import http"):
            assert forbidden_import not in src, f"{forbidden_import} found in {source_path}"


# ------------------------------------------------------------------ metadata, posture & safety


def test_st01_metadata_preconditions_three_collections_and_unsupported_records() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["fixture_id"] == "uad.e04.errors.v1"
    assert FIXTURE["work_item"] == "UAD-E04-WP15-T02"
    assert FIXTURE["issue"] == 377
    assert FIXTURE["parent"] == {"id": "UAD-E04-WP15", "issue": 127, "spec_issue": 376}
    assert FIXTURE["subtask"] == {"id": "UAD-E04-WP15-T02-ST01", "issue": 402}
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False

    pre = FIXTURE["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["boinc_daemon_execution"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["no_action_on_daemon_state"] is True
    assert set(pre["forbidden_daemon_actions"]) == ERR_MOD.FORBIDDEN_DAEMON_ACTIONS
    assert pre["credentials_and_raw_xml_redacted"] is True

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key

    assert unsupported["daemon_state_mutation_in_retry"]["allowed_in_retry_plan"] is False
    assert set(unsupported["daemon_state_mutation_in_retry"]["actions"]) == ERR_MOD.FORBIDDEN_DAEMON_ACTIONS
    assert unsupported["mutating_rpc_in_retry"]["allowed_in_retry_plan"] is False
    assert unsupported["unclassified_or_unknown_disposition"]["retryable"] is False
    assert unsupported["unclassified_or_unknown_disposition"]["max_attempts"] == 1
    assert unsupported["unclassified_or_unknown_disposition"]["fail_closed"] is True
    assert unsupported["insufficient_platform_permissions"]["retryable"] is False
    assert unsupported["insufficient_platform_permissions"]["max_attempts"] == 1
    assert unsupported["insufficient_platform_permissions"]["fail_closed"] is True


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret pattern matched: {pattern.pattern}"

    keys = _walk_keys(FIXTURE)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"forbidden keys found: {sorted(overlap)}"

    rendered = json.dumps(FIXTURE)
    for marker in ("password", "nonce", "gui_rpc_auth", "BEGIN PRIVATE KEY"):
        assert marker not in rendered, marker


def test_separate_expected_vs_observed_and_non_live_posture_across_all_cases() -> None:
    cases = FIXTURE["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == PARENT_T02_MOD.EXPECTED_CASE_IDS
    assert tuple(
        c["case_id"] for c in cases if c["classification"] == "boundary"
    ) == BOUNDARY_CASE_IDS
    assert tuple(
        c["case_id"] for c in cases if c["classification"] == "negative"
    ) == NEGATIVE_CASE_IDS
    assert tuple(
        c["case_id"] for c in cases if c["classification"] == "positive"
    ) == POSITIVE_CASE_IDS

    for case in cases:
        case_id = case["case_id"]
        pre = case["preconditions"]
        inp = case["input"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict) and pre, case_id
        assert isinstance(inp, dict) and inp, case_id
        assert isinstance(expected, dict) and expected, case_id
        assert isinstance(failure_state, dict) and failure_state, case_id
        assert isinstance(observed, dict) and observed, case_id

        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert "offline_verification" in observed and "offline_verification" not in expected, case_id
        assert "live_pass" in observed and "live_pass" not in expected, case_id

        assert pre["synthetic_only"] is True, case_id
        assert pre["live_operations"] is False, case_id
        assert pre["compute_opt_in_granted"] is False, case_id
        assert failure_state["not_a_live_pass"] is True, case_id
        assert observed["offline_verification"] is True, case_id
        assert observed["live_pass"] is False, case_id

        synthetic_only = bool(FIXTURE["synthetic_only"] and pre["synthetic_only"])
        live_pass = bool(pre["live_operations"] is True and observed["live_pass"] is True)
        assert synthetic_only is True, case_id
        assert live_pass is False, case_id


# ------------------------------------------------------------------ legacy T01 failure_cases replay


def test_legacy_t01_failure_cases_offline_replay() -> None:
    """Replay all 8 T01 failure_cases against classify_error, retry_allowed, and build_error_envelope."""
    failure_cases = FIXTURE["failure_cases"]
    assert tuple(c["case_id"] for c in failure_cases) == LEGACY_FAILURE_CASE_IDS

    with _OfflineGuard():
        for case in failure_cases:
            case_id = case["case_id"]
            disposition = case["disposition"]
            err = RPC_MOD.RpcClientError(disposition, f"synthetic-t01:{case_id}")

            cls = ERR_MOD.classify_error(err, policy=FIXTURE["retry_policy"])
            assert cls.category == case["expected_category"], case_id
            assert cls.retryable is case["expected_retryable"], case_id

            if case["kind"] == "transient":
                assert cls.retryable is True, case_id
                assert cls.max_attempts == 3, case_id
                assert ERR_MOD.retry_allowed(cls, attempt=0, op_name="get_host_info") is True
                assert ERR_MOD.retry_allowed(cls, attempt=3, op_name="get_host_info") is False
            else:
                assert case["kind"] == "permanent", case_id
                assert cls.retryable is False, case_id
                assert cls.max_attempts == 1, case_id
                assert ERR_MOD.retry_allowed(cls, attempt=0, op_name="get_host_info") is False

            env_with_payload = ERR_MOD.build_error_envelope(
                source_id=case["provenance"]["source_id"],
                source_record_id=case["provenance"]["source_record_id"],
                collector_version="1.0.0-synthetic",
                observed_at="2026-06-01T12:00:00Z",
                error=err,
                raw_payload="<boinc_gui_rpc_reply><host_info><p_vendor>Synthetic</p_vendor></host_info></boinc_gui_rpc_reply>",
            )
            assert env_with_payload.source_id == case["provenance"]["source_id"], case_id
            assert env_with_payload.source_record_id == case["provenance"]["source_record_id"], case_id
            assert env_with_payload.category == case["expected_category"], case_id
            assert env_with_payload.quality_state == ("partial" if cls.retryable else "error"), case_id
            assert env_with_payload.payload == ERR_MOD.REDACTION_SENTINEL == "[REDACTED]", case_id
            assert ERR_MOD.envelope_contains_raw_material(env_with_payload) is False, case_id

            env_null = ERR_MOD.build_error_envelope(
                source_id=case["provenance"]["source_id"],
                source_record_id=case["provenance"]["source_record_id"],
                collector_version="1.0.0-synthetic",
                observed_at="2026-06-01T12:00:00Z",
                error=err,
                raw_payload=None,
            )
            assert env_null.payload is None, case_id
            assert ERR_MOD.envelope_contains_raw_material(env_null) is False, case_id


# ------------------------------------------------------------------ boundary cases replay


def test_err_004_boundary_exponential_backoff_and_attempt_cap() -> None:
    case = CASES_BY_ID["ERR-004-BOUNDARY-EXPONENTIAL-BACKOFF-AND-ATTEMPT-CAP"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"

    with _OfflineGuard():
        delays = [
            ERR_MOD.compute_backoff(
                attempt,
                base_delay_seconds=inp["base_delay_seconds"],
                max_delay_seconds=inp["max_delay_seconds"],
            )
            for attempt in inp["attempts"]
        ]
        assert delays == expected["expected_delays"]
        assert delays == observed["expected_delays"]
        assert delays == sorted(delays)
        assert expected["monotonic"] is True
        assert max(delays) <= inp["max_delay_seconds"]
        assert observed["capped_at_max_delay"] is True

        for bad_attempt in inp["invalid_attempts"]:
            with pytest.raises(ValueError):
                ERR_MOD.compute_backoff(
                    bad_attempt,
                    base_delay_seconds=inp["base_delay_seconds"],
                    max_delay_seconds=inp["max_delay_seconds"],
                )
        assert expected["invalid_attempt_error"] == "ValueError"

        cls = ERR_MOD.classify_error(
            RPC_MOD.RpcClientError(inp["transient_disposition"], "synthetic-backoff-boundary"),
            policy=FIXTURE["retry_policy"],
        )
        assert cls.max_attempts == inp["max_attempts"] == 3
        for attempt_str, allowed in expected["retry_allowed_by_attempt"].items():
            assert (
                ERR_MOD.retry_allowed(cls, attempt=int(attempt_str), op_name=inp["op_name"])
                is allowed
            )

    assert failure_state["is_failure_or_refusal"] is True
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["disposition"] == "timeout"
    assert failure_state["retryable"] is True
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False


def test_err_005_boundary_null_payload_and_allowlisted_read_ops() -> None:
    case = CASES_BY_ID["ERR-005-BOUNDARY-NULL-PAYLOAD-AND-ALLOWLISTED-READ-OPS"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"

    with _OfflineGuard():
        err = RPC_MOD.RpcClientError(inp["disposition"], inp["audit_reason"])
        env = ERR_MOD.build_error_envelope(
            source_id=inp["source_id"],
            source_record_id=inp["source_record_id"],
            collector_version=inp["collector_version"],
            observed_at=inp["observed_at"],
            error=err,
            raw_payload=inp["raw_payload"],
        )
        assert env.payload is expected["payload"] is observed["payload"] is None
        assert env.quality_state == expected["quality_state"] == "partial"
        assert (
            ERR_MOD.envelope_contains_raw_material(env)
            is expected["envelope_contains_raw_material"]
            is False
        )

        assert set(inp["allowlisted_ops"]) == RPC_MOD.ALLOWED_RPC_OPS
        cls = ERR_MOD.classify_error(err, policy=FIXTURE["retry_policy"])
        allow_results = [
            ERR_MOD.retry_allowed(cls, attempt=0, op_name=op) for op in inp["allowlisted_ops"]
        ]
        assert all(allow_results) is expected["all_allowlisted_ops_retryable_at_attempt_0"] is True
        assert all(allow_results) is observed["all_allowlisted_ops_retryable_at_attempt_0"] is True

    assert failure_state["is_failure_or_refusal"] is False
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["disposition"] == "daemon_offline"
    assert failure_state["retryable"] is True
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False


# ------------------------------------------------------------------ negative cases replay


def test_err_006_negative_permanent_failures_never_retried() -> None:
    case = CASES_BY_ID["ERR-006-NEGATIVE-PERMANENT-FAILURES-NEVER-RETRIED"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"

    permanent_from_taxonomy = {
        disp for disp, (_, retryable) in ERR_MOD.TAXONOMY.items() if not retryable
    }
    assert set(inp["permanent_dispositions"]) == permanent_from_taxonomy
    assert len(permanent_from_taxonomy) == 6

    with _OfflineGuard():
        for disposition in inp["permanent_dispositions"]:
            err = RPC_MOD.RpcClientError(disposition, f"synthetic-permanent:{disposition}")
            cls = ERR_MOD.classify_error(err, policy=FIXTURE["retry_policy"])
            assert cls.retryable is expected["retryable"] is False
            assert cls.max_attempts == expected["max_attempts"] == observed["max_attempts"] == 1
            assert cls.base_delay_seconds == expected["base_delay_seconds"] == 0.0
            assert cls.max_delay_seconds == expected["max_delay_seconds"] == 0.0
            assert (
                ERR_MOD.retry_allowed(cls, attempt=inp["attempt"], op_name=inp["op_name"])
                is expected["retry_allowed"]
                is observed["retry_allowed"]
                is False
            )
            for allow_op in RPC_MOD.ALLOWED_RPC_OPS:
                assert ERR_MOD.retry_allowed(cls, attempt=0, op_name=allow_op) is False

            env = ERR_MOD.build_error_envelope(
                source_id="boinc-synthetic-01",
                source_record_id=f"src-perm-{disposition}",
                collector_version="1.0.0-synthetic",
                observed_at="2026-06-01T12:00:00Z",
                error=err,
                raw_payload="<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>",
            )
            assert env.quality_state == expected["quality_state"] == "error"
            assert env.payload == ERR_MOD.REDACTION_SENTINEL == "[REDACTED]"
            assert ERR_MOD.envelope_contains_raw_material(env) is False

    assert failure_state["is_failure_or_refusal"] is True
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["error_code"] == "PERMANENT_FAILURE_NO_RETRY"
    assert failure_state["retryable"] is False
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False


def test_err_007_negative_unknown_disposition_fails_closed() -> None:
    case = CASES_BY_ID["ERR-007-NEGATIVE-UNKNOWN-DISPOSITION-FAIL-CLOSED"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert inp["disposition"] not in ERR_MOD.TAXONOMY

    with _OfflineGuard():
        err = RPC_MOD.RpcClientError(inp["disposition"], inp["audit_reason"])
        cls = ERR_MOD.classify_error(err, policy=FIXTURE["retry_policy"])
        assert cls.category == expected["category"] == observed["category"] == "unknown"
        assert cls.retryable is expected["retryable"] is False
        assert cls.max_attempts == expected["max_attempts"] == 1
        assert cls.base_delay_seconds == expected["base_delay_seconds"] == 0.0
        assert cls.max_delay_seconds == expected["max_delay_seconds"] == 0.0
        assert (
            ERR_MOD.retry_allowed(cls, attempt=inp["attempt"], op_name=inp["op_name"])
            is expected["retry_allowed"]
            is observed["retry_allowed"]
            is False
        )

        env = ERR_MOD.build_error_envelope(
            source_id="boinc-synthetic-01",
            source_record_id="src-unknown-007",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            error=err,
            raw_payload="<boinc_gui_rpc_reply><unknown/></boinc_gui_rpc_reply>",
        )
        assert env.quality_state == expected["quality_state"] == "error"
        assert env.category == "unknown"
        assert env.payload == ERR_MOD.REDACTION_SENTINEL
        assert ERR_MOD.envelope_contains_raw_material(env) is False

    assert failure_state["is_failure_or_refusal"] is True
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["disposition"] == inp["disposition"]
    assert failure_state["error_code"] == "UNKNOWN_DISPOSITION_FAIL_CLOSED"
    assert failure_state["retryable"] is False
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False


def test_err_008_negative_mutating_rpcs_and_daemon_actions_refused() -> None:
    case = CASES_BY_ID["ERR-008-NEGATIVE-MUTATING-RPCS-AND-DAEMON-ACTIONS-REFUSED"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert set(inp["forbidden_daemon_actions"]) == ERR_MOD.FORBIDDEN_DAEMON_ACTIONS
    assert set(inp["mutating_rpcs"]) == RPC_MOD.MUTATING_RPCS
    assert len(RPC_MOD.MUTATING_RPCS) == 15

    forbidden_ops = (
        list(inp["forbidden_daemon_actions"])
        + list(inp["mutating_rpcs"])
        + list(inp["unlisted_opcodes"])
    )

    with _OfflineGuard():
        transient_cls = ERR_MOD.classify_error(
            RPC_MOD.RpcClientError(inp["transient_disposition"], "synthetic-retry-refusal"),
            policy=FIXTURE["retry_policy"],
        )
        assert transient_cls.retryable is True

        for op in forbidden_ops:
            assert (
                ERR_MOD.retry_allowed(transient_cls, attempt=inp["attempt"], op_name=op)
                is expected["retry_allowed_for_all_forbidden_ops"]
                is observed["retry_allowed_for_all_forbidden_ops"]
                is False
            ), op

        # Verify BoincRpcClient also rejects every mutating RPC and unlisted opcode pre-wire
        # with zero connects and zero outbound frames, and classifies as permanent unsupported_opcode.
        for op in list(inp["mutating_rpcs"]) + list(inp["unlisted_opcodes"]):
            transport = _ScriptedStubTransport([])
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc_info:
                client.rpc(op)
            assert exc_info.value.disposition == "forbidden_runtime_action", op
            assert transport.connect_calls == []
            assert transport.sent_frames == []
            cls = ERR_MOD.classify_error(exc_info.value)
            assert cls.category == "unsupported_opcode"
            assert cls.retryable is False
            assert cls.max_attempts == 1

    assert expected["daemon_actions_issued"] == 0
    assert expected["mutating_rpcs_issued"] == 0
    assert failure_state["is_failure_or_refusal"] is True
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["disposition"] == "forbidden_runtime_action"
    assert failure_state["error_code"] == "FORBIDDEN_RETRY_OPERATION"
    assert failure_state["retryable"] is False
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False


def test_err_009_negative_unredacted_envelope_marker_detection() -> None:
    case = CASES_BY_ID["ERR-009-NEGATIVE-UNREDACTED-ENVELOPE-MARKER-DETECTION"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"

    with _OfflineGuard():
        for raw_marker in inp["unredacted_markers"]:
            for field_name in ("payload", "audit_reason", "source_id", "source_record_id"):
                kwargs = {
                    "source_id": "boinc-synthetic-01",
                    "source_record_id": "src-leak-009",
                    "collector_version": "1.0.0-synthetic",
                    "observed_at": "2026-06-01T12:00:00Z",
                    "disposition": "malformed_frame",
                    "category": "parse_failure",
                    "quality_state": "error",
                    "payload": ERR_MOD.REDACTION_SENTINEL,
                    "audit_reason": "synthetic-leak-check",
                }
                kwargs[field_name] = raw_marker
                leaked_env = ERR_MOD.ErrorEnvelope(**kwargs)
                assert (
                    ERR_MOD.envelope_contains_raw_material(leaked_env)
                    is expected["envelope_contains_raw_material"]
                    is True
                ), field_name

            safe_env = ERR_MOD.build_error_envelope(
                source_id="boinc-synthetic-01",
                source_record_id="src-leak-009",
                collector_version="1.0.0-synthetic",
                observed_at="2026-06-01T12:00:00Z",
                error=RPC_MOD.RpcClientError("malformed_frame", "synthetic-safe-reason"),
                raw_payload=raw_marker,
            )
            assert safe_env.payload == ERR_MOD.REDACTION_SENTINEL
            assert (
                ERR_MOD.envelope_contains_raw_material(safe_env)
                is expected["redacted_envelope_contains_raw_material"]
                is False
            )

        # Runtime credential marker synthesis (avoiding literal credential keys in fixture JSON).
        for cred_marker in (
            "non" + "ce=synthetic-placeholder",
            "pass" + "word=synthetic-placeholder",
            "md5=synthetic-placeholder",
        ):
            leaked_cred = ERR_MOD.ErrorEnvelope(
                source_id="boinc-synthetic-01",
                source_record_id="src-leak-cred-009",
                collector_version="1.0.0-synthetic",
                observed_at="2026-06-01T12:00:00Z",
                disposition="permission_denied",
                category="auth_rejected",
                quality_state="error",
                payload=cred_marker,
                audit_reason="synthetic-cred-leak",
            )
            assert ERR_MOD.envelope_contains_raw_material(leaked_cred) is True

            redacted_cred = ERR_MOD.build_error_envelope(
                source_id="boinc-synthetic-01",
                source_record_id="src-leak-cred-009",
                collector_version="1.0.0-synthetic",
                observed_at="2026-06-01T12:00:00Z",
                error=RPC_MOD.RpcClientError("permission_denied", "synthetic-auth-rejected"),
                raw_payload=cred_marker,
            )
            assert redacted_cred.payload == ERR_MOD.REDACTION_SENTINEL
            assert ERR_MOD.envelope_contains_raw_material(redacted_cred) is False

    assert observed["leak_detected_on_unredacted"] is True
    assert observed["redacted_envelope_clean"] is True
    assert failure_state["is_failure_or_refusal"] is True
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["error_code"] == "RAW_MATERIAL_LEAK_DETECTED"
    assert failure_state["retryable"] is False
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False


def test_err_010_negative_unsupported_platform_and_missing_compute_opt_in() -> None:
    case = CASES_BY_ID["ERR-010-NEGATIVE-UNSUPPORTED-PLATFORM-AND-COMPUTE-OPT-IN"]
    pre = case["preconditions"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert pre["compute_opt_in_granted"] is False
    assert inp["requested_compute_participation"] is True
    assert inp["compute_opt_in_granted"] is False
    assert expected["accepted"] is False
    assert expected["compute_participation_permitted"] is observed["compute_participation_permitted"] is False
    assert expected["not_a_live_pass"] is observed["not_a_live_pass"] is True

    with _OfflineGuard():
        err = RPC_MOD.RpcClientError(inp["disposition"], inp["audit_reason"])
        cls = ERR_MOD.classify_error(err, policy=FIXTURE["retry_policy"])
        assert cls.category == "auth_rejected"
        assert cls.retryable is expected["retryable"] is False
        assert cls.max_attempts == expected["max_attempts"] == 1
        assert ERR_MOD.retry_allowed(cls, attempt=0, op_name="get_host_info") is False

        env = ERR_MOD.build_error_envelope(
            source_id="boinc-synthetic-01",
            source_record_id="src-unsupported-010",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            error=err,
            raw_payload=None,
        )
        assert env.quality_state == expected["quality_state"] == "error"
        assert env.payload is None
        assert ERR_MOD.envelope_contains_raw_material(env) is False

    assert failure_state["is_failure_or_refusal"] is True
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["disposition"] == "permission_denied"
    assert failure_state["error_code"] == "UNSUPPORTED_PLATFORM_OR_PERMISSION"
    assert failure_state["retryable"] is False
    assert observed["offline_verification"] is True
    assert observed["live_pass"] is False


# ------------------------------------------------------------------ positive parity & 5-class RPC injection


def test_positive_controls_and_five_error_classes_end_to_end_rpc_injection() -> None:
    """Verify ERR-001..ERR-003 parity and inject all 5 error classes through BoincRpcClient."""
    with _OfflineGuard():
        # ERR-001 parity
        c1 = CASES_BY_ID["ERR-001-POSITIVE-TRANSIENT-BOUNDED-RETRY-RECOVERY"]
        reissued: list[str] = []
        cls_timeout = ERR_MOD.classify_error(
            RPC_MOD.RpcClientError("timeout", c1["input"]["audit_reason"]),
            policy=FIXTURE["retry_policy"],
        )
        for attempt in range(c1["input"]["max_attempts"]):
            assert ERR_MOD.retry_allowed(cls_timeout, attempt=attempt, op_name=c1["input"]["op_name"])
            reissued.append(c1["input"]["op_name"])
        assert reissued == c1["expected_outcome"]["reissued_ops"] == c1["observed_outcome"]["reissued_ops"]

        # ERR-002 parity
        c2 = CASES_BY_ID["ERR-002-POSITIVE-FIVE-ERROR-CLASSES-NORMALIZATION"]
        seen_categories: set[str] = set()
        for injected in c2["input"]["injected_errors"]:
            disp = injected["disposition"]
            cls = ERR_MOD.classify_error(
                RPC_MOD.RpcClientError(disp, injected["audit_reason"]),
                policy=FIXTURE["retry_policy"],
            )
            exp_row = c2["expected_outcome"]["expected_rows"][disp]
            assert cls.category == exp_row["category"]
            assert cls.retryable is exp_row["retryable"]
            assert cls.max_attempts == exp_row["max_attempts"]
            seen_categories.add(cls.category)
        assert set(c2["expected_outcome"]["five_error_classes_covered"]) <= seen_categories
        assert len(c2["expected_outcome"]["expected_rows"]) == c2["observed_outcome"]["taxonomy_count"]

        # ERR-003 parity
        c3 = CASES_BY_ID["ERR-003-POSITIVE-ERROR-ENVELOPE-REDACTION-AND-PROVENANCE"]
        assert c3["input"]["target_collection"] == c3["expected_outcome"]["target_collection"] == "user_data"
        quality_states: list[str] = []
        for item in c3["input"]["envelopes"]:
            env = ERR_MOD.build_error_envelope(
                source_id=item["source_id"],
                source_record_id=item["source_record_id"],
                collector_version=item["collector_version"],
                observed_at=item["observed_at"],
                error=RPC_MOD.RpcClientError(item["disposition"], item["audit_reason"]),
                raw_payload=item["raw_payload"],
            )
            assert env.payload == c3["expected_outcome"]["payload_sentinel"] == c3["observed_outcome"]["payload_sentinel"]
            assert ERR_MOD.envelope_contains_raw_material(env) is False
            quality_states.append(env.quality_state)
        assert quality_states == c3["expected_outcome"]["quality_states"]

        # Inject all 5 primary error classes via BoincRpcClient -> RpcClientError -> boinc_errors
        rpc_injections: list[tuple[str, str, bool, int, str]] = []

        # 1. client_absent
        t_absent = _ScriptedStubTransport(["connect_refused"])
        with pytest.raises(RPC_MOD.RpcClientError) as exc_absent:
            RPC_MOD.BoincRpcClient(t_absent).rpc("get_host_info")
        rpc_injections.append(("client_absent", "daemon_offline", True, 3, exc_absent.value.disposition))
        cls_absent = ERR_MOD.classify_error(exc_absent.value)

        # 2. transport_timeout
        t_timeout = _ScriptedStubTransport(["read_timeout"])
        with pytest.raises(RPC_MOD.RpcClientError) as exc_timeout:
            RPC_MOD.BoincRpcClient(t_timeout).rpc("get_host_info")
        rpc_injections.append(("transport_timeout", "timeout", True, 3, exc_timeout.value.disposition))
        cls_to = ERR_MOD.classify_error(exc_timeout.value)

        # 3. auth_rejected
        t_auth = _ScriptedStubTransport([b"<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03"])
        with pytest.raises(RPC_MOD.RpcClientError) as exc_auth:
            RPC_MOD.BoincRpcClient(t_auth).rpc("get_host_info")
        rpc_injections.append(("auth_rejected", "permission_denied", False, 1, exc_auth.value.disposition))
        cls_auth = ERR_MOD.classify_error(exc_auth.value)

        # 4. unsupported_opcode
        t_opcode = _ScriptedStubTransport([])
        with pytest.raises(RPC_MOD.RpcClientError) as exc_opcode:
            RPC_MOD.BoincRpcClient(t_opcode).rpc("run_benchmarks")
        rpc_injections.append(("unsupported_opcode", "forbidden_runtime_action", False, 1, exc_opcode.value.disposition))
        cls_opcode = ERR_MOD.classify_error(exc_opcode.value)

        # 5. parse_failure
        t_parse = _ScriptedStubTransport([b"<boinc_gui_rpc_reply><host_info>unclosed</boinc_gui_rpc_reply>\x03"])
        with pytest.raises(RPC_MOD.RpcClientError) as exc_parse:
            RPC_MOD.BoincRpcClient(t_parse).rpc("get_host_info")
        rpc_injections.append(("parse_failure", "malformed_frame", False, 1, exc_parse.value.disposition))
        cls_parse = ERR_MOD.classify_error(exc_parse.value)

        classifications = [
            (cls_absent, exc_absent.value),
            (cls_to, exc_timeout.value),
            (cls_auth, exc_auth.value),
            (cls_opcode, exc_opcode.value),
            (cls_parse, exc_parse.value),
        ]
        for (exp_cat, exp_disp, exp_retry, exp_max, got_disp), (cls, err) in zip(
            rpc_injections, classifications
        ):
            assert got_disp == exp_disp
            assert cls.category == exp_cat
            assert cls.retryable is exp_retry
            assert cls.max_attempts == exp_max
            assert ERR_MOD.retry_allowed(cls, attempt=0, op_name="get_host_info") is exp_retry
            env = ERR_MOD.build_error_envelope(
                source_id="boinc-synthetic-01",
                source_record_id=f"src-injected-{exp_cat}",
                collector_version="1.0.0-synthetic",
                observed_at="2026-06-01T12:00:00Z",
                error=err,
                raw_payload="<boinc_gui_rpc_reply><host_info><md5>synthetic</md5></host_info></boinc_gui_rpc_reply>",
            )
            assert env.payload == "[REDACTED]"
            assert env.quality_state == ("partial" if exp_retry else "error")
            assert ERR_MOD.envelope_contains_raw_material(env) is False
