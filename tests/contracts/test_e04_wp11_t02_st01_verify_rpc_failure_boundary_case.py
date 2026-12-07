"""Offline negative & boundary contract replay tests for UAD-E04-WP11-T02-ST01 (#398).

Replays every negative and boundary case in
``tests/fixtures/planning/e04/rpc.json`` against the real BOINC GUI RPC client
contract (``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``)
and the parent T02 contract suite
(``tests/contracts/test_e04_wp11_t02_rpc.py``):

- Registers unique ``sys.modules`` keys (``uad_e04_wp11_t02_st01_*``) before
  ``exec_module`` and verifies no ``__init__.py`` exists in contract/fixture
  directories.
- Enforces separate recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``, and
  ``not_a_live_pass=True``.
- Replays all 9 legacy T01 ``failure_cases`` and all 10 acceptance negative and
  boundary cases (``RPC-005`` through ``RPC-014``) plus positive control
  parity (``RPC-001`` through ``RPC-004``) under an offline guard blocking
  sockets and subprocesses:
  * wrong/unparseable and boundary client versions (``unsupported_version``)
  * truncated replies without closing wrapper or ``0x03`` ETX, unclosed XML,
    ``DOCTYPE``/``ENTITY``, and multi-ETX frames (``malformed_frame``)
  * unexpected opcodes and all 15 mutating work-management RPCs rejected
    pre-wire with zero connect attempts, zero outbound frames, and zero
    outbound work-management messages (``forbidden_runtime_action``)
  * non-loopback endpoint refusal pre-socket (``unsupported_transport``), exact
    and +1 reply/request size bounds (``reply_too_large`` /
    ``forbidden_runtime_action``), ``<unauthorized/>`` and missing auth nonce
    (``permission_denied``), read timeout (``timeout``), and connect refusal
    (``daemon_offline``)
- Verifies unsupported platform/permission records, PostgreSQL three-collection
  isolation (``user_data`` vs. ``hardware_catalog`` / ``software_catalog``),
  ``schemas/observations/v1.json`` compliance, and zero credentials or real
  telemetry.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "rpc.json"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "test_boinc_rpc.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp11_t02_rpc.py"
RPC_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "rpc.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP11-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp11_t02_st01_"
RPC_MODULE_KEY = f"{MODULE_KEY_PREFIX}boinc_rpc_client"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_rpc"

LEGACY_FAILURE_CASE_IDS = (
    "boinc_daemon_offline",
    "boinc_truncated_reply",
    "boinc_reply_too_large",
    "boinc_reply_timeout",
    "boinc_auth_denied",
    "boinc_forbidden_rpc",
    "boinc_unsupported_transport",
    "boinc_wrong_version",
    "boinc_malformed_xml",
)

ACCEPTANCE_POSITIVE_CASE_IDS = (
    "RPC-001-POSITIVE-ALLOWLISTED-HOST-INFO",
    "RPC-002-POSITIVE-ALLOWLISTED-STATE-VERSION",
    "RPC-003-POSITIVE-CC-STATUS-AND-DISK-USAGE",
    "RPC-004-POSITIVE-AUTH-HANDSHAKE-INJECTED-PROVIDER",
)

ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "RPC-005-NEGATIVE-WRONG-VERSION-UNPARSEABLE",
    "RPC-006-BOUNDARY-VERSION-FORMAT-LIMITS",
    "RPC-007-NEGATIVE-TRUNCATED-REPLY-NO-ETX",
    "RPC-008-NEGATIVE-MALFORMED-XML-DTD-AND-MULTI-ETX",
    "RPC-009-NEGATIVE-UNEXPECTED-OPCODE-UNKNOWN",
    "RPC-010-NEGATIVE-MUTATING-WORK-MANAGEMENT-ZERO-OUTBOUND",
    "RPC-011-NEGATIVE-NON-LOOPBACK-ENDPOINT-REFUSED",
    "RPC-012-BOUNDARY-SIZE-LIMITS-REPLY-AND-REQUEST",
    "RPC-013-NEGATIVE-AUTH-DENIED-AND-MISSING-NONCE",
    "RPC-014-NEGATIVE-TIMEOUT-AND-DAEMON-OFFLINE",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_boinc_daemon_execution",
        "non_loopback_remote_endpoint",
        "unauthorized_or_missing_auth_nonce",
        "wrong_or_unparseable_client_version",
        "truncated_or_malformed_frame",
        "unexpected_or_mutating_opcode",
        "oversized_reply_or_request",
        "timeout_or_offline_daemon",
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
PARENT_T02_MOD = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _frame(xml: str) -> bytes:
    if xml.endswith(RPC_MOD.FRAME_DELIMITER):
        return xml.encode("utf-8")
    return (xml + RPC_MOD.FRAME_DELIMITER).encode("utf-8")


class _ScriptedLoopbackTransport:
    """Offline stub loopback transport recording connects and outbound frames."""

    def __init__(self, script: list[Any]) -> None:
        self._script = list(script)
        self.connect_calls: list[tuple[str, int]] = []
        self.op_log: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))
        if self._script and self._script[0] == "connect_refused":
            self._script.pop(0)
            raise ConnectionRefusedError("synthetic connect refused")

    def send(self, frame: bytes) -> None:
        self.op_log.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        assert self._script, "stub transport script exhausted"
        step = self._script.pop(0)
        if isinstance(step, bytes):
            return step
        if step == "read_timeout":
            raise TimeoutError("synthetic read timeout")
        raise AssertionError(f"unsupported transport script step: {step!r}")


def _assert_zero_work_management(op_log: list[bytes]) -> None:
    """Ensure zero mutating/work-management opcodes or auth secrets leave the client."""
    for frame in op_log:
        decoded = frame.decode("utf-8", errors="replace")
        for forbidden in RPC_MOD.MUTATING_RPCS:
            assert f"<{forbidden}" not in decoded, (
                f"outbound work-management opcode {forbidden!r} emitted"
            )
        assert "gui_rpc_auth" not in decoded


def _offline_guard() -> Any:
    """Block network connections and subprocess calls during offline replay."""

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


def _acceptance_negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        c
        for c in FIXTURE["acceptance_cases"]
        if c["classification"] in {"negative", "boundary"}
    ]


def _acceptance_positive_cases() -> list[dict[str, Any]]:
    return [c for c in FIXTURE["acceptance_cases"] if c["classification"] == "positive"]


# ------------------------------------------------------------------ isolation & alignment


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert RPC_MODULE_KEY in sys.modules
    assert sys.modules[RPC_MODULE_KEY] is RPC_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02_MOD
    assert PARENT_T02_MOD._CLIENT_MOD is not RPC_MOD
    assert "socket" not in vars(RPC_MOD)
    assert "urllib" not in vars(RPC_MOD)

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_artifacts_and_prompt_requirements_align() -> None:
    for path in (
        FIXTURE_PATH,
        RPC_CLIENT_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_PATH,
        RPC_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E04-WP11-T02-ST01" in prompt_text
    assert "not a live pass" in prompt_text
    assert "wrong version" in prompt_text
    assert "truncated reply" in prompt_text
    assert "unexpected opcode" in prompt_text
    assert "zero outbound work-management messages" in prompt_text

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    doc_text = RPC_DOC_PATH.read_text(encoding="utf-8")
    for disposition in RPC_MOD.DISPOSITION_STATUS:
        assert disposition in doc_text, disposition
    for mutating in RPC_MOD.MUTATING_RPCS:
        assert mutating in doc_text, mutating


# ------------------------------------------------------------------ metadata, hygiene & inventory


def test_fixture_metadata_preconditions_and_zero_secrets() -> None:
    fixture = _load_fixture()
    RPC_MOD.check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.rpc.v1"
    assert fixture["work_item"] == "UAD-E04-WP11-T02"
    assert fixture["issue"] == 369
    assert fixture["parent"] == {"id": "UAD-E04-WP11", "issue": 123, "spec_issue": 368}
    assert fixture["subtask"] == {"id": "UAD-E04-WP11-T02-ST01", "issue": 398}
    assert fixture["issue_refs"] == ["UAD-E04-WP11-T01"]
    assert fixture["source"] == "boinc"
    assert fixture["client_family"] == "boinc-gui-rpc"
    assert fixture["pinned_revision"] == RPC_MOD.PINNED_REVISION
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["loopback_only"] is True
    assert set(pre["allowed_loopback_hosts"]) == RPC_MOD.LOOPBACK_HOSTS
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["zero_outbound_work_management"] is True
    assert pre["auth_secrets_excluded"] is True

    arch = fixture["architectural_constraints"]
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

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text


def test_negative_and_boundary_case_inventory_and_unsupported_matrix() -> None:
    fixture = _load_fixture()

    failure_ids = [c["case_id"] for c in fixture["failure_cases"]]
    assert len(failure_ids) == len(set(failure_ids)) == 9
    assert tuple(failure_ids) == LEGACY_FAILURE_CASE_IDS

    acc_cases = fixture["acceptance_cases"]
    acc_ids = [c["case_id"] for c in acc_cases]
    assert len(acc_ids) == len(set(acc_ids)) == 14
    assert (
        tuple(c["case_id"] for c in acc_cases if c["classification"] == "positive")
        == ACCEPTANCE_POSITIVE_CASE_IDS
    )
    assert (
        tuple(
            c["case_id"]
            for c in acc_cases
            if c["classification"] in {"negative", "boundary"}
        )
        == ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key


# ------------------------------------------------------------------ replay legacy T01 failure cases


@pytest.mark.parametrize(
    "case",
    FIXTURE["failure_cases"],
    ids=[case["case_id"] for case in FIXTURE["failure_cases"]],
)
def test_replay_legacy_t01_failure_cases(case: dict[str, Any]) -> None:
    cid = case["case_id"]
    expected_disposition = case["expected_disposition"]
    assert expected_disposition in RPC_MOD.DISPOSITION_STATUS, cid
    replies = FIXTURE["fake_replies"]

    with _offline_guard():
        if cid == "boinc_daemon_offline":
            transport = _ScriptedLoopbackTransport(["connect_refused"])
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.rpc("get_host_info")
            assert exc.value.disposition == expected_disposition
            assert transport.op_log == []
            return

        if cid == "boinc_truncated_reply":
            transport = _ScriptedLoopbackTransport(
                [b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply"]
            )
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.rpc("get_host_info")
            assert exc.value.disposition == expected_disposition
            _assert_zero_work_management(transport.op_log)
            return

        if cid == "boinc_reply_too_large":
            over_bytes = FIXTURE["bounds"]["max_reply_bytes"] + 1
            transport = _ScriptedLoopbackTransport([b"x" * over_bytes])
            client = RPC_MOD.BoincRpcClient(
                transport, max_reply_bytes=FIXTURE["bounds"]["max_reply_bytes"]
            )
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.rpc("get_host_info")
            assert exc.value.disposition == expected_disposition
            _assert_zero_work_management(transport.op_log)
            return

        if cid == "boinc_reply_timeout":
            transport = _ScriptedLoopbackTransport(["read_timeout"])
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.rpc("get_cc_status")
            assert exc.value.disposition == expected_disposition
            _assert_zero_work_management(transport.op_log)
            return

        if cid == "boinc_auth_denied":
            transport = _ScriptedLoopbackTransport([_frame(replies["unauthorized"])])
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.rpc("get_host_info")
            assert exc.value.disposition == expected_disposition
            _assert_zero_work_management(transport.op_log)
            return

        if cid == "boinc_forbidden_rpc":
            transport = _ScriptedLoopbackTransport([_frame(replies["get_host_info"])])
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.rpc("run_benchmarks")
            assert exc.value.disposition == expected_disposition
            assert transport.connect_calls == []
            assert transport.op_log == []
            return

        if cid == "boinc_unsupported_transport":
            transport = _ScriptedLoopbackTransport([])
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                RPC_MOD.BoincRpcClient(transport, host="192.0.2.10")
            assert exc.value.disposition == expected_disposition
            assert transport.connect_calls == []
            assert transport.op_log == []
            return

        if cid == "boinc_wrong_version":
            transport = _ScriptedLoopbackTransport(
                [_frame(replies["get_state_wrong_version"])]
            )
            client = RPC_MOD.BoincRpcClient(transport)
            reply = client.rpc("get_state")
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.extract_client_version(reply)
            assert exc.value.disposition == expected_disposition
            _assert_zero_work_management(transport.op_log)
            return

        if cid == "boinc_malformed_xml":
            transport = _ScriptedLoopbackTransport(
                [_frame("<boinc_gui_rpc_reply><host_info></boinc_gui_rpc_reply>")]
            )
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.rpc("get_host_info")
            assert exc.value.disposition == expected_disposition
            _assert_zero_work_management(transport.op_log)
            return

    raise AssertionError(f"unhandled legacy failure_case: {cid}")


# ------------------------------------------------------------------ replay acceptance negative & boundary cases


@pytest.mark.parametrize(
    "case",
    _acceptance_negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _acceptance_negative_and_boundary_cases()],
)
def test_replay_acceptance_negative_and_boundary_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    preconditions = case["preconditions"]
    raw_input = case["input"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    # Separate input, expected_outcome, failure_state, and observed_outcome records.
    for section in (preconditions, raw_input, expected, failure_state, observed):
        assert isinstance(section, dict), cid
    assert expected is not observed, cid
    assert set(expected) != set(observed), cid

    # Synthetic-only, offline verification, never a live pass.
    assert preconditions["synthetic_only"] is True, cid
    assert preconditions["live_operations"] is False, cid
    assert preconditions["loopback_only"] is True, cid
    assert preconditions["compute_opt_in_granted"] is False, cid
    assert preconditions["zero_outbound_work_management"] is True, cid
    assert failure_state["is_failure_or_refusal"] is True, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert expected["outbound_work_management_messages"] == 0, cid
    assert observed["outbound_work_management_messages"] == 0, cid

    input_copy = copy.deepcopy(raw_input)
    replies = FIXTURE["fake_replies"]

    with _offline_guard():
        if cid == "RPC-005-NEGATIVE-WRONG-VERSION-UNPARSEABLE":
            assert input_copy["target_collection"] == "user_data"
            transport = _ScriptedLoopbackTransport(
                [_frame(replies[input_copy["reply_key"]])]
            )
            client = RPC_MOD.BoincRpcClient(
                transport, host=input_copy["host"], port=input_copy["port"]
            )
            state_reply = client.rpc(input_copy["rpc"])
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.extract_client_version(state_reply)
            assert exc.value.disposition == expected["disposition"] == observed["disposition"]
            assert exc.value.http_status == expected["http_status"] == observed["http_status"]
            assert exc.value.audit_reason == expected["audit_reason"]
            assert expected["accepted"] is False and observed["accepted"] is False
            assert expected["version_inferred"] is False and observed["version_inferred"] is False
            assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 1
            _assert_zero_work_management(transport.op_log)

        elif cid == "RPC-006-BOUNDARY-VERSION-FORMAT-LIMITS":
            accepted_labels: list[str] = []
            rejected_labels: list[str] = []
            for probe in input_copy["probes"]:
                transport = _ScriptedLoopbackTransport([_frame(probe["reply_frame"])])
                client = RPC_MOD.BoincRpcClient(
                    transport, host=input_copy["host"], port=input_copy["port"]
                )
                reply = client.rpc(input_copy["rpc"])
                if probe["expected_accepted"]:
                    version = client.extract_client_version(reply)
                    assert version == probe["expected_version"]
                    accepted_labels.append(probe["label"])
                else:
                    with pytest.raises(RPC_MOD.RpcClientError) as exc:
                        client.extract_client_version(reply)
                    assert exc.value.disposition == probe["expected_disposition"]
                    assert exc.value.disposition == expected["rejected_disposition"] == observed["rejected_disposition"]
                    rejected_labels.append(probe["label"])
                _assert_zero_work_management(transport.op_log)
            assert accepted_labels == expected["accepted_labels"] == observed["accepted_labels"]
            assert rejected_labels == expected["rejected_labels"] == observed["rejected_labels"]

        elif cid == "RPC-007-NEGATIVE-TRUNCATED-REPLY-NO-ETX":
            for raw_truncated in input_copy["truncated_frames"]:
                transport = _ScriptedLoopbackTransport([raw_truncated.encode("utf-8")])
                client = RPC_MOD.BoincRpcClient(
                    transport, host=input_copy["host"], port=input_copy["port"]
                )
                with pytest.raises(RPC_MOD.RpcClientError) as exc:
                    client.rpc(input_copy["rpc"])
                assert exc.value.disposition == expected["disposition"] == observed["disposition"]
                assert exc.value.http_status == expected["http_status"] == observed["http_status"]
                assert exc.value.audit_reason == expected["audit_reason"]
                assert expected["accepted"] is False and observed["accepted"] is False
                _assert_zero_work_management(transport.op_log)

        elif cid == "RPC-008-NEGATIVE-MALFORMED-XML-DTD-AND-MULTI-ETX":
            for item in input_copy["malformed_frames"]:
                transport = _ScriptedLoopbackTransport([item["raw"].encode("utf-8")])
                client = RPC_MOD.BoincRpcClient(
                    transport, host=input_copy["host"], port=input_copy["port"]
                )
                with pytest.raises(RPC_MOD.RpcClientError) as exc:
                    client.rpc(input_copy["rpc"])
                assert exc.value.disposition == expected["disposition"] == observed["disposition"]
                assert exc.value.http_status == expected["http_status"] == observed["http_status"]
                assert exc.value.audit_reason == item["expected_audit_reason"], item["label"]
                assert expected["accepted"] is False and observed["accepted"] is False
                _assert_zero_work_management(transport.op_log)

        elif cid == "RPC-009-NEGATIVE-UNEXPECTED-OPCODE-UNKNOWN":
            valid_reply = _frame(replies["get_host_info"])
            for opcode in input_copy["unexpected_opcodes"]:
                transport = _ScriptedLoopbackTransport([valid_reply])
                client = RPC_MOD.BoincRpcClient(
                    transport, host=input_copy["host"], port=input_copy["port"]
                )
                with pytest.raises(RPC_MOD.RpcClientError) as exc:
                    client.rpc(opcode)
                assert exc.value.disposition == expected["disposition"] == observed["disposition"]
                assert exc.value.http_status == expected["http_status"] == observed["http_status"]
                assert expected["rejected_pre_wire"] is True and observed["rejected_pre_wire"] is True
                assert transport.connect_calls == []
                assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 0

        elif cid == "RPC-010-NEGATIVE-MUTATING-WORK-MANAGEMENT-ZERO-OUTBOUND":
            mutating_tested = input_copy["mutating_rpcs_tested"]
            assert set(mutating_tested) == RPC_MOD.MUTATING_RPCS
            valid_reply = _frame(replies["get_host_info"])
            for rpc_name in mutating_tested:
                transport = _ScriptedLoopbackTransport([valid_reply])
                client = RPC_MOD.BoincRpcClient(
                    transport, host=input_copy["host"], port=input_copy["port"]
                )
                with pytest.raises(RPC_MOD.RpcClientError) as exc:
                    client.rpc(rpc_name)
                assert exc.value.disposition == expected["disposition"] == observed["disposition"]
                assert exc.value.http_status == expected["http_status"] == observed["http_status"]
                assert exc.value.audit_reason == f"mutating_rpc:{rpc_name}"
                assert expected["rejected_pre_wire"] is True and observed["rejected_pre_wire"] is True
                assert transport.connect_calls == []
                assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 0

        elif cid == "RPC-011-NEGATIVE-NON-LOOPBACK-ENDPOINT-REFUSED":
            for bad_host in input_copy["rejected_hosts"]:
                transport = _ScriptedLoopbackTransport([])
                with pytest.raises(RPC_MOD.RpcClientError) as exc:
                    RPC_MOD.BoincRpcClient(
                        transport, host=bad_host, port=input_copy["port"]
                    )
                assert exc.value.disposition == expected["disposition"] == observed["disposition"]
                assert exc.value.http_status == expected["http_status"] == observed["http_status"]
                assert exc.value.audit_reason == "non_loopback_host"
                assert len(transport.connect_calls) == expected["connect_attempts"] == observed["connect_attempts"] == 0
                assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 0

            for good_host in input_copy["allowed_loopback_hosts"]:
                transport = _ScriptedLoopbackTransport([_frame(replies["get_host_info"])])
                client = RPC_MOD.BoincRpcClient(
                    transport, host=good_host, port=input_copy["port"]
                )
                reply = client.rpc("get_host_info")
                assert reply.root_tag == RPC_MOD.REPLY_WRAPPER
                assert transport.connect_calls == [(good_host, input_copy["port"])]
                _assert_zero_work_management(transport.op_log)

        elif cid == "RPC-012-BOUNDARY-SIZE-LIMITS-REPLY-AND-REQUEST":
            max_reply = input_copy["max_reply_bytes"]
            max_req = input_copy["max_request_bytes"]

            prefix = "<boinc_gui_rpc_reply><host_info><os_name>"
            suffix = "</os_name></host_info></boinc_gui_rpc_reply>" + RPC_MOD.FRAME_DELIMITER
            pad_len = max_reply - len(prefix.encode("utf-8")) - len(suffix.encode("utf-8"))
            exact_reply = (prefix + ("a" * pad_len) + suffix).encode("utf-8")
            assert len(exact_reply) == max_reply
            t_exact = _ScriptedLoopbackTransport([exact_reply])
            c_exact = RPC_MOD.BoincRpcClient(
                t_exact,
                host=input_copy["host"],
                port=input_copy["port"],
                max_reply_bytes=max_reply,
                max_request_bytes=max_req,
            )
            exact_parsed = c_exact.rpc("get_host_info")
            assert exact_parsed.fields["os_name"] == "a" * pad_len
            assert expected["exact_reply_boundary_accepted"] is True
            assert observed["exact_reply_boundary_accepted"] is True
            _assert_zero_work_management(t_exact.op_log)

            t_over = _ScriptedLoopbackTransport(
                [b"x" * input_copy["reply_boundary_exceeded_bytes"]]
            )
            c_over = RPC_MOD.BoincRpcClient(
                t_over,
                host=input_copy["host"],
                port=input_copy["port"],
                max_reply_bytes=max_reply,
                max_request_bytes=max_req,
            )
            with pytest.raises(RPC_MOD.RpcClientError) as exc_over:
                c_over.rpc("get_host_info")
            assert (
                exc_over.value.disposition
                == expected["oversized_reply_disposition"]
                == observed["oversized_reply_disposition"]
            )
            assert exc_over.value.http_status == expected["oversized_reply_http_status"]
            _assert_zero_work_management(t_over.op_log)

            t_req = _ScriptedLoopbackTransport([_frame(replies["get_host_info"])])
            c_req = RPC_MOD.BoincRpcClient(
                t_req,
                host=input_copy["host"],
                port=input_copy["port"],
                max_reply_bytes=max_reply,
                max_request_bytes=max_req,
            )
            over_payload = (
                "<note>" + ("b" * input_copy["request_boundary_exceeded_bytes"]) + "</note>"
            )
            with pytest.raises(RPC_MOD.RpcClientError) as exc_req:
                c_req.rpc("get_host_info", payload=over_payload)
            assert (
                exc_req.value.disposition
                == expected["oversized_request_disposition"]
                == observed["oversized_request_disposition"]
            )
            assert exc_req.value.audit_reason == "request_over_bound"
            assert t_req.connect_calls == []
            assert len(t_req.op_log) == expected["oversized_request_outbound_frames"] == observed["oversized_request_outbound_frames"] == 0

        elif cid == "RPC-013-NEGATIVE-AUTH-DENIED-AND-MISSING-NONCE":
            scenarios = input_copy["scenarios"]
            unauth_spec = scenarios[0]
            assert unauth_spec["kind"] == "unauthorized_reply"
            t_unauth = _ScriptedLoopbackTransport(
                [_frame(replies[unauth_spec["reply_key"]])]
            )
            c_unauth = RPC_MOD.BoincRpcClient(
                t_unauth, host=input_copy["host"], port=input_copy["port"]
            )
            with pytest.raises(RPC_MOD.RpcClientError) as exc_unauth:
                c_unauth.rpc("get_host_info")
            assert exc_unauth.value.disposition == expected["disposition"] == observed["disposition"]
            assert exc_unauth.value.http_status == expected["http_status"] == observed["http_status"]
            _assert_zero_work_management(t_unauth.op_log)

            missing_spec = scenarios[1]
            assert missing_spec["kind"] == "missing_auth_nonce"
            t_nonce = _ScriptedLoopbackTransport([missing_spec["reply_frame"].encode("utf-8")])
            c_nonce = RPC_MOD.BoincRpcClient(
                t_nonce, host=input_copy["host"], port=input_copy["port"]
            )
            with pytest.raises(RPC_MOD.RpcClientError) as exc_nonce:
                c_nonce.authorize(lambda nonce: f"synthetic-{nonce}")
            assert exc_nonce.value.disposition == expected["disposition"] == observed["disposition"]
            assert exc_nonce.value.http_status == expected["http_status"] == observed["http_status"]
            assert exc_nonce.value.audit_reason == "missing_auth_nonce"
            assert len(t_nonce.op_log) == 1
            _assert_zero_work_management(t_nonce.op_log)

        elif cid == "RPC-014-NEGATIVE-TIMEOUT-AND-DAEMON-OFFLINE":
            dispositions: list[str] = []
            for event_spec in input_copy["events"]:
                t_ev = _ScriptedLoopbackTransport([event_spec["event"]])
                c_ev = RPC_MOD.BoincRpcClient(
                    t_ev, host=input_copy["host"], port=input_copy["port"]
                )
                with pytest.raises(RPC_MOD.RpcClientError) as exc_ev:
                    c_ev.rpc(input_copy["rpc"])
                assert exc_ev.value.disposition == event_spec["expected_disposition"]
                assert exc_ev.value.http_status == event_spec["expected_http_status"]
                dispositions.append(exc_ev.value.disposition)
                _assert_zero_work_management(t_ev.op_log)
            assert dispositions == expected["dispositions"] == observed["dispositions"]
            assert expected["accepted"] is False and observed["accepted"] is False
            assert expected["fabricated_record"] is False and observed["fabricated_record"] is False

        else:
            raise AssertionError(f"unhandled negative/boundary case: {cid}")

    assert input_copy == raw_input, cid


# ------------------------------------------------------------------ positive control parity


@pytest.mark.parametrize(
    "case",
    _acceptance_positive_cases(),
    ids=[case["case_id"] for case in _acceptance_positive_cases()],
)
def test_replay_acceptance_positive_cases_preserve_offline_isolation(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert case["failure_state"]["is_failure_or_refusal"] is False, cid
    assert case["failure_state"]["not_a_live_pass"] is True, cid
    assert expected["outbound_work_management_messages"] == 0, cid
    assert observed["outbound_work_management_messages"] == 0, cid

    replies = FIXTURE["fake_replies"]
    raw_input = case["input"]

    with _offline_guard():
        if cid == "RPC-001-POSITIVE-ALLOWLISTED-HOST-INFO":
            transport = _ScriptedLoopbackTransport([_frame(replies[raw_input["reply_key"]])])
            client = RPC_MOD.BoincRpcClient(transport)
            reply = client.rpc(raw_input["rpc"], raw_input["payload"])
            assert reply.root_tag == expected["root_tag"]
            assert dict(reply.fields) == expected["parsed_fields"] == observed["parsed_fields"]
            assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 1
            _assert_zero_work_management(transport.op_log)

        elif cid == "RPC-002-POSITIVE-ALLOWLISTED-STATE-VERSION":
            transport = _ScriptedLoopbackTransport([_frame(replies[raw_input["reply_key"]])])
            client = RPC_MOD.BoincRpcClient(transport)
            reply = client.rpc(raw_input["rpc"])
            version = client.extract_client_version(reply)
            assert version == expected["client_version"] == observed["client_version"]
            assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 1
            _assert_zero_work_management(transport.op_log)

        elif cid == "RPC-003-POSITIVE-CC-STATUS-AND-DISK-USAGE":
            seq = raw_input["sequence"]
            transport = _ScriptedLoopbackTransport(
                [_frame(replies[step["reply_key"]]) for step in seq]
            )
            client = RPC_MOD.BoincRpcClient(transport)
            cc = client.rpc("get_cc_status")
            disk = client.rpc("get_disk_usage")
            assert dict(cc.fields) == expected["cc_status_fields"]
            assert dict(disk.fields) == expected["disk_usage_fields"]
            assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 2
            _assert_zero_work_management(transport.op_log)

        elif cid == "RPC-004-POSITIVE-AUTH-HANDSHAKE-INJECTED-PROVIDER":
            transport = _ScriptedLoopbackTransport(
                [_frame(replies[k]) for k in raw_input["auth_sequence"]]
            )
            client = RPC_MOD.BoincRpcClient(transport)
            seen_nonces: list[str] = []

            def hash_provider(nonce: str) -> str:
                seen_nonces.append(nonce)
                return raw_input["synthetic_digest_token"]

            assert client.authorize(hash_provider) is True
            assert seen_nonces == [expected["observed_nonce"]] == [observed["observed_nonce"]]
            assert len(transport.op_log) == expected["outbound_frames_count"] == observed["outbound_frames_count"] == 2
            _assert_zero_work_management(transport.op_log)


# ------------------------------------------------------------------ targeted edge & boundary matrix


@pytest.mark.parametrize(
    ("version_text", "expected_ok"),
    [
        ("8.2", True),
        ("8.2.1", True),
        ("  8.2.1  ", True),
        ("", False),
        ("   ", False),
        ("8", False),
        ("8.2.1.4", False),
        ("8.2.1-dev", False),
        ("v8.2.1", False),
        ("unknown-build", False),
    ],
)
def test_boundary_client_version_validation_never_infers(
    version_text: str,
    expected_ok: bool,
) -> None:
    xml_reply = (
        "<boinc_gui_rpc_reply><client_state>"
        f"<client_version>{version_text}</client_version>"
        "</client_state></boinc_gui_rpc_reply>"
    )
    with _offline_guard():
        transport = _ScriptedLoopbackTransport([_frame(xml_reply)])
        client = RPC_MOD.BoincRpcClient(transport)
        reply = client.rpc("get_state")
        if expected_ok:
            assert client.extract_client_version(reply) == version_text.strip()
        else:
            with pytest.raises(RPC_MOD.RpcClientError) as exc:
                client.extract_client_version(reply)
            assert exc.value.disposition == "unsupported_version"
            assert exc.value.http_status == 422
            assert exc.value.audit_reason == "unparseable_client_version"
        _assert_zero_work_management(transport.op_log)


def test_boundary_exact_request_bytes_accepted_and_plus_one_rejected_pre_wire() -> None:
    max_req = 128
    base_req = f"<{RPC_MOD.REQUEST_WRAPPER}><get_host_info/></{RPC_MOD.REQUEST_WRAPPER}>{RPC_MOD.FRAME_DELIMITER}"
    pad_len = max_req - len(base_req.encode("utf-8"))
    assert pad_len > 0
    exact_payload = "a" * pad_len

    with _offline_guard():
        t_exact = _ScriptedLoopbackTransport(
            [_frame(FIXTURE["fake_replies"]["get_host_info"])]
        )
        c_exact = RPC_MOD.BoincRpcClient(t_exact, max_request_bytes=max_req)
        reply = c_exact.rpc("get_host_info", payload=exact_payload)
        assert reply.root_tag == RPC_MOD.REPLY_WRAPPER
        assert len(t_exact.op_log) == 1
        assert len(t_exact.op_log[0]) == max_req
        _assert_zero_work_management(t_exact.op_log)

        t_over = _ScriptedLoopbackTransport(
            [_frame(FIXTURE["fake_replies"]["get_host_info"])]
        )
        c_over = RPC_MOD.BoincRpcClient(t_over, max_request_bytes=max_req)
        with pytest.raises(RPC_MOD.RpcClientError) as exc:
            c_over.rpc("get_host_info", payload="a" * (pad_len + 1))
        assert exc.value.disposition == "forbidden_runtime_action"
        assert exc.value.http_status == 403
        assert exc.value.audit_reason == "request_over_bound"
        assert t_over.connect_calls == []
        assert t_over.op_log == []


@pytest.mark.parametrize(
    ("raw_bytes", "expected_reason"),
    [
        (b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply", "missing_reply_wrapper"),
        (b"<other_wrapper><host_info/></other_wrapper>\x03", "missing_reply_wrapper"),
        (b"<boinc_gui_rpc_reply><host_info></boinc_gui_rpc_reply>\x03", "xml_parse_error:ParseError"),
        (b"<!DOCTYPE x><boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply>\x03", "dtd_or_entity_rejected"),
        (b"<!ENTITY x 'y'><boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply>\x03", "dtd_or_entity_rejected"),
        (b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply>\x03\x03", "multiple_frame_delimiters"),
    ],
)
def test_negative_malformed_and_truncated_frames_fail_closed(
    raw_bytes: bytes,
    expected_reason: str,
) -> None:
    with _offline_guard():
        transport = _ScriptedLoopbackTransport([raw_bytes])
        client = RPC_MOD.BoincRpcClient(transport)
        with pytest.raises(RPC_MOD.RpcClientError) as exc:
            client.rpc("get_host_info")
        assert exc.value.disposition == "malformed_frame"
        assert exc.value.http_status == 422
        assert exc.value.audit_reason == expected_reason
        _assert_zero_work_management(transport.op_log)


def test_negative_auth_step_failures_fail_closed() -> None:
    replies = FIXTURE["fake_replies"]
    with _offline_guard():
        # auth2 returning <unauthorized/> fails closed with permission_denied.
        t_denied = _ScriptedLoopbackTransport(
            [_frame(replies["nonce"]), _frame(replies["unauthorized"])]
        )
        c_denied = RPC_MOD.BoincRpcClient(t_denied)
        with pytest.raises(RPC_MOD.RpcClientError) as exc_denied:
            c_denied.authorize(lambda nonce: f"synthetic-{nonce}")
        assert exc_denied.value.disposition == "permission_denied"
        assert exc_denied.value.http_status == 403
        assert exc_denied.value.audit_reason == "unauthorized_reply"
        _assert_zero_work_management(t_denied.op_log)

        # auth1 timeout fails closed with timeout.
        t_timeout = _ScriptedLoopbackTransport(["read_timeout"])
        c_timeout = RPC_MOD.BoincRpcClient(t_timeout)
        with pytest.raises(RPC_MOD.RpcClientError) as exc_timeout:
            c_timeout.authorize(lambda nonce: f"synthetic-{nonce}")
        assert exc_timeout.value.disposition == "timeout"
        assert exc_timeout.value.http_status == 504
        assert exc_timeout.value.audit_reason == "auth_timeout"
        _assert_zero_work_management(t_timeout.op_log)


def test_synthetic_observations_strictly_satisfy_v1_schema_and_three_collections() -> None:
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    quality_schema = obs_schema["properties"]["quality"]
    allowed_quality_keys = set(quality_schema["properties"].keys())
    allowed_quality_states = set(quality_schema["properties"]["state"]["enum"])

    cases_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    for case_id in (
        "RPC-001-POSITIVE-ALLOWLISTED-HOST-INFO",
        "RPC-005-NEGATIVE-WRONG-VERSION-UNPARSEABLE",
    ):
        case = cases_by_id[case_id]
        assert case["input"]["target_collection"] == "user_data"
        obs = case["input"]["synthetic_observation"]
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
        assert set(obs["quality"].keys()) <= allowed_quality_keys
        assert obs["quality"]["state"] in allowed_quality_states
        assert all(isinstance(r, str) and len(r) >= 1 for r in obs["quality"]["reasons"])

    wrong_ver_obs = cases_by_id["RPC-005-NEGATIVE-WRONG-VERSION-UNPARSEABLE"]["input"]["synthetic_observation"]
    assert wrong_ver_obs["normalized_value"]["client_version"] is None
    assert wrong_ver_obs["normalized_value"]["unverified_fields"] == ["client_version"]
    assert wrong_ver_obs["quality"]["state"] == "partial"
