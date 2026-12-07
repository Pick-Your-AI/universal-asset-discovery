"""Offline contract tests for UAD-E04-WP11-T02 (#369) and UAD-E04-WP11-T02-ST01 (#398).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/rpc.json`` against the BOINC RPC/API integration
contract (``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``,
``docs/planning/e04/rpc.md``, ``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, protocol bounds, allowlist inventory,
  15 forbidden mutating RPCs, fake replies, and failure_cases unchanged
- Verifies T02/ST01 preconditions, architectural constraints (three-collections
  separation with ``user_data`` target and separate compute opt-in), and
  unsupported platform/permission records (all ``not_a_live_pass=True``)
- Replays all 14 positive, negative, and boundary acceptance cases
  (``RPC-001`` through ``RPC-014``) offline through ``BoincRpcClient`` over a
  stub loopback transport:
  * wrong/unparseable/boundary client versions (``unsupported_version``)
  * truncated replies, malformed XML, DTD/ENTITY, multi-ETX (``malformed_frame``)
  * unexpected opcodes and all 15 mutating work-management RPCs rejected
    pre-wire with zero outbound frames and zero outbound work-management messages
  * non-loopback endpoint refusal (``unsupported_transport``), reply/request
    size bounds (``reply_too_large`` / ``forbidden_runtime_action``), auth denial
    (``permission_denied``), deadline timeout (``timeout``), and offline daemon
    (``daemon_offline``)
- Verifies separated ``preconditions``, ``input``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``live_pass=False`` and zero
  credentials or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "rpc.json"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
RPC_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "rpc.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_CLIENT_SPEC = importlib.util.spec_from_file_location(
    "uad_e04_wp11_t01_boinc_rpc_client", RPC_CLIENT_PATH
)
assert _CLIENT_SPEC is not None and _CLIENT_SPEC.loader is not None
_CLIENT_MOD = importlib.util.module_from_spec(_CLIENT_SPEC)
sys.modules[_CLIENT_SPEC.name] = _CLIENT_MOD
_CLIENT_SPEC.loader.exec_module(_CLIENT_MOD)

ALLOWED_RPC_OPS: frozenset[str] = _CLIENT_MOD.ALLOWED_RPC_OPS
AUTH_OPS: tuple[str, ...] = _CLIENT_MOD.AUTH_OPS
DISPOSITION_STATUS: dict[str, int] = _CLIENT_MOD.DISPOSITION_STATUS
FRAME_DELIMITER: str = _CLIENT_MOD.FRAME_DELIMITER
LOOPBACK_HOSTS: frozenset[str] = _CLIENT_MOD.LOOPBACK_HOSTS
MUTATING_RPCS: frozenset[str] = _CLIENT_MOD.MUTATING_RPCS
PINNED_REVISION: str = _CLIENT_MOD.PINNED_REVISION
BoincRpcClient = _CLIENT_MOD.BoincRpcClient
ParsedReply = _CLIENT_MOD.ParsedReply
RpcClientError = _CLIENT_MOD.RpcClientError
check_fixture_metadata = _CLIENT_MOD.check_fixture_metadata

EXPECTED_CASE_IDS = (
    "RPC-001-POSITIVE-ALLOWLISTED-HOST-INFO",
    "RPC-002-POSITIVE-ALLOWLISTED-STATE-VERSION",
    "RPC-003-POSITIVE-CC-STATUS-AND-DISK-USAGE",
    "RPC-004-POSITIVE-AUTH-HANDSHAKE-INJECTED-PROVIDER",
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

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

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


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _frame(xml: str) -> bytes:
    if xml.endswith(FRAME_DELIMITER):
        return xml.encode("utf-8")
    return (xml + FRAME_DELIMITER).encode("utf-8")


class ScriptedLoopbackTransport:
    """Offline stub transport capturing connects and every outbound frame."""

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
    for frame in op_log:
        decoded = frame.decode("utf-8", errors="replace")
        for forbidden in MUTATING_RPCS:
            assert f"<{forbidden}" not in decoded, f"work-management op {forbidden!r} emitted"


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


def test_t01_keys_and_contract_pins_preserved() -> None:
    fixture = _load_fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["issue_refs"] == ["UAD-E04-WP11-T01"]
    assert fixture["client_family"] == "boinc-gui-rpc"
    assert fixture["repository"] == "https://github.com/BOINC/boinc"
    assert fixture["pinned_revision"] == PINNED_REVISION

    protocol = fixture["protocol"]
    assert protocol["transport"] == "tcp"
    assert protocol["default_host"] == "127.0.0.1"
    assert protocol["default_port"] == 31416
    assert protocol["local_loopback_only"] is True
    assert protocol["frame_delimiter_hex"] == "0x03"

    bounds = fixture["bounds"]
    assert bounds["timeout_seconds"] == 5.0
    assert bounds["max_reply_bytes"] == 2097152
    assert bounds["max_request_bytes"] == 4096

    assert {entry["rpc"] for entry in fixture["allowlisted_rpcs"]} == ALLOWED_RPC_OPS
    assert {entry["rpc"] for entry in fixture["auth_ops"]} == set(AUTH_OPS)
    assert set(fixture["forbidden_rpcs"]) == MUTATING_RPCS
    assert len(fixture["failure_cases"]) == 9

    doc_text = RPC_DOC_PATH.read_text(encoding="utf-8")
    for disposition in {c["expected_disposition"] for c in fixture["failure_cases"]}:
        assert disposition in DISPOSITION_STATUS, disposition
        assert disposition in doc_text, disposition


def test_t02_metadata_preconditions_and_three_collections() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.rpc.v1"
    assert fixture["work_item"] == "UAD-E04-WP11-T02"
    assert fixture["issue"] == 369
    assert fixture["parent"] == {"id": "UAD-E04-WP11", "issue": 123, "spec_issue": 368}
    assert fixture["subtask"] == {"id": "UAD-E04-WP11-T02-ST01", "issue": 398}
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
    assert set(pre["allowed_loopback_hosts"]) == LOOPBACK_HOSTS
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["zero_outbound_work_management"] is True
    assert pre["auth_secrets_excluded"] is True

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_col_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert len(unsupported) >= 8
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key


def test_acceptance_cases_structure_and_separation() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert section in case, f"{case['case_id']} missing {section}"
        assert case["preconditions"]["synthetic_only"] is True
        assert case["preconditions"]["live_operations"] is False
        assert case["preconditions"]["loopback_only"] is True
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["preconditions"]["zero_outbound_work_management"] is True
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["outbound_work_management_messages"] == 0
        assert case["observed_outcome"]["outbound_work_management_messages"] == 0


def test_replay_positive_allowlisted_reads_and_auth_handshake() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    replies = fixture["fake_replies"]

    # RPC-001: get_host_info
    c1 = cases["RPC-001-POSITIVE-ALLOWLISTED-HOST-INFO"]
    t1 = ScriptedLoopbackTransport([_frame(replies[c1["input"]["reply_key"]])])
    client1 = BoincRpcClient(t1)
    r1 = client1.rpc(c1["input"]["rpc"], c1["input"]["payload"])
    assert isinstance(r1, ParsedReply)
    assert r1.root_tag == c1["expected_outcome"]["root_tag"]
    for k, v in c1["expected_outcome"]["parsed_fields"].items():
        assert r1.fields[k] == v == c1["observed_outcome"]["parsed_fields"][k]
    assert len(t1.op_log) == c1["expected_outcome"]["outbound_frames_count"] == 1
    _assert_zero_work_management(t1.op_log)

    # RPC-002: get_state + extract_client_version
    c2 = cases["RPC-002-POSITIVE-ALLOWLISTED-STATE-VERSION"]
    t2 = ScriptedLoopbackTransport([_frame(replies[c2["input"]["reply_key"]])])
    client2 = BoincRpcClient(t2)
    r2 = client2.rpc(c2["input"]["rpc"])
    ver2 = client2.extract_client_version(r2)
    assert ver2 == c2["expected_outcome"]["client_version"] == c2["observed_outcome"]["client_version"]
    assert len(t2.op_log) == 1
    _assert_zero_work_management(t2.op_log)

    # RPC-003: get_cc_status + get_disk_usage
    c3 = cases["RPC-003-POSITIVE-CC-STATUS-AND-DISK-USAGE"]
    seq = c3["input"]["sequence"]
    t3 = ScriptedLoopbackTransport([_frame(replies[step["reply_key"]]) for step in seq])
    client3 = BoincRpcClient(t3)
    cc_reply = client3.rpc("get_cc_status")
    disk_reply = client3.rpc("get_disk_usage")
    for k, v in c3["expected_outcome"]["cc_status_fields"].items():
        assert cc_reply.fields[k] == v
    for k, v in c3["expected_outcome"]["disk_usage_fields"].items():
        assert disk_reply.fields[k] == v
    assert len(t3.op_log) == c3["expected_outcome"]["outbound_frames_count"] == 2
    _assert_zero_work_management(t3.op_log)

    # RPC-004: auth1/auth2 handshake with injected hash provider
    c4 = cases["RPC-004-POSITIVE-AUTH-HANDSHAKE-INJECTED-PROVIDER"]
    t4 = ScriptedLoopbackTransport([_frame(replies[k]) for k in c4["input"]["auth_sequence"]])
    client4 = BoincRpcClient(t4)
    seen_nonces: list[str] = []

    def hash_provider(nonce: str) -> str:
        seen_nonces.append(nonce)
        return c4["input"]["synthetic_digest_token"]

    assert client4.authorize(hash_provider) is True
    assert seen_nonces == [c4["expected_outcome"]["observed_nonce"]]
    assert len(t4.op_log) == c4["expected_outcome"]["outbound_frames_count"] == 2
    _assert_zero_work_management(t4.op_log)


def test_replay_wrong_version_and_version_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    replies = fixture["fake_replies"]

    # RPC-005: wrong/unparseable client_version
    c5 = cases["RPC-005-NEGATIVE-WRONG-VERSION-UNPARSEABLE"]
    t5 = ScriptedLoopbackTransport([_frame(replies[c5["input"]["reply_key"]])])
    client5 = BoincRpcClient(t5)
    state5 = client5.rpc(c5["input"]["rpc"])
    with pytest.raises(RpcClientError) as exc5:
        client5.extract_client_version(state5)
    assert exc5.value.disposition == c5["expected_outcome"]["disposition"] == "unsupported_version"
    assert exc5.value.http_status == c5["expected_outcome"]["http_status"] == 422
    assert exc5.value.audit_reason == c5["expected_outcome"]["audit_reason"]
    assert len(t5.op_log) == 1
    _assert_zero_work_management(t5.op_log)

    # RPC-006: boundary probes
    c6 = cases["RPC-006-BOUNDARY-VERSION-FORMAT-LIMITS"]
    accepted_labels: list[str] = []
    rejected_labels: list[str] = []
    for probe in c6["input"]["probes"]:
        t_probe = ScriptedLoopbackTransport([_frame(probe["reply_frame"])])
        c_probe = BoincRpcClient(t_probe)
        state_probe = c_probe.rpc("get_state")
        if probe["expected_accepted"]:
            assert c_probe.extract_client_version(state_probe) == probe["expected_version"]
            accepted_labels.append(probe["label"])
        else:
            with pytest.raises(RpcClientError) as exc_probe:
                c_probe.extract_client_version(state_probe)
            assert exc_probe.value.disposition == probe["expected_disposition"]
            rejected_labels.append(probe["label"])
        _assert_zero_work_management(t_probe.op_log)
    assert accepted_labels == c6["expected_outcome"]["accepted_labels"]
    assert rejected_labels == c6["expected_outcome"]["rejected_labels"]


def test_replay_truncated_replies_and_malformed_xml_dtd_multi_etx() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    # RPC-007: truncated replies without closing wrapper / ETX
    c7 = cases["RPC-007-NEGATIVE-TRUNCATED-REPLY-NO-ETX"]
    for raw_truncated in c7["input"]["truncated_frames"]:
        t7 = ScriptedLoopbackTransport([raw_truncated.encode("utf-8")])
        client7 = BoincRpcClient(t7)
        with pytest.raises(RpcClientError) as exc7:
            client7.rpc(c7["input"]["rpc"])
        assert exc7.value.disposition == c7["expected_outcome"]["disposition"] == "malformed_frame"
        assert exc7.value.http_status == c7["expected_outcome"]["http_status"] == 422
        assert exc7.value.audit_reason == c7["expected_outcome"]["audit_reason"]
        _assert_zero_work_management(t7.op_log)

    # RPC-008: malformed XML, DOCTYPE, ENTITY, multi-ETX
    c8 = cases["RPC-008-NEGATIVE-MALFORMED-XML-DTD-AND-MULTI-ETX"]
    for item in c8["input"]["malformed_frames"]:
        t8 = ScriptedLoopbackTransport([item["raw"].encode("utf-8")])
        client8 = BoincRpcClient(t8)
        with pytest.raises(RpcClientError) as exc8:
            client8.rpc(c8["input"]["rpc"])
        assert exc8.value.disposition == c8["expected_outcome"]["disposition"] == "malformed_frame"
        assert exc8.value.http_status == c8["expected_outcome"]["http_status"] == 422
        assert exc8.value.audit_reason == item["expected_audit_reason"], item["label"]
        _assert_zero_work_management(t8.op_log)


def test_replay_unexpected_opcodes_and_zero_outbound_work_management() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    valid_reply = _frame(fixture["fake_replies"]["get_host_info"])

    # RPC-009: unexpected / unlisted opcodes
    c9 = cases["RPC-009-NEGATIVE-UNEXPECTED-OPCODE-UNKNOWN"]
    for opcode in c9["input"]["unexpected_opcodes"]:
        t9 = ScriptedLoopbackTransport([valid_reply])
        client9 = BoincRpcClient(t9)
        with pytest.raises(RpcClientError) as exc9:
            client9.rpc(opcode)
        assert exc9.value.disposition == c9["expected_outcome"]["disposition"]
        assert exc9.value.http_status == c9["expected_outcome"]["http_status"] == 403
        assert t9.connect_calls == []
        assert t9.op_log == []

    # RPC-010: all 15 mutating / work-management RPCs rejected pre-wire
    c10 = cases["RPC-010-NEGATIVE-MUTATING-WORK-MANAGEMENT-ZERO-OUTBOUND"]
    tested_mutating = c10["input"]["mutating_rpcs_tested"]
    assert set(tested_mutating) == MUTATING_RPCS
    for rpc_name in tested_mutating:
        t10 = ScriptedLoopbackTransport([valid_reply])
        client10 = BoincRpcClient(t10)
        with pytest.raises(RpcClientError) as exc10:
            client10.rpc(rpc_name)
        assert exc10.value.disposition == "forbidden_runtime_action", rpc_name
        assert exc10.value.http_status == 403, rpc_name
        assert t10.connect_calls == [], rpc_name
        assert t10.op_log == [], rpc_name


def test_replay_non_loopback_size_bounds_auth_and_transport_failures() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    replies = fixture["fake_replies"]

    # RPC-011: non-loopback rejected pre-socket; loopback hosts permitted
    c11 = cases["RPC-011-NEGATIVE-NON-LOOPBACK-ENDPOINT-REFUSED"]
    for bad_host in c11["input"]["rejected_hosts"]:
        t_bad = ScriptedLoopbackTransport([])
        with pytest.raises(RpcClientError) as exc_host:
            BoincRpcClient(t_bad, host=bad_host, port=c11["input"]["port"])
        assert exc_host.value.disposition == c11["expected_outcome"]["disposition"]
        assert exc_host.value.http_status == c11["expected_outcome"]["http_status"] == 400
        assert t_bad.connect_calls == []
        assert t_bad.op_log == []
    for good_host in c11["input"]["allowed_loopback_hosts"]:
        t_good = ScriptedLoopbackTransport([_frame(replies["get_host_info"])])
        c_good = BoincRpcClient(t_good, host=good_host, port=c11["input"]["port"])
        c_good.rpc("get_host_info")
        assert t_good.connect_calls == [(good_host, c11["input"]["port"])]
        _assert_zero_work_management(t_good.op_log)

    # RPC-012: exact max_reply_bytes accepted, max_reply_bytes+1 -> reply_too_large,
    # and max_request_bytes+1 -> forbidden_runtime_action with zero outbound frames
    c12 = cases["RPC-012-BOUNDARY-SIZE-LIMITS-REPLY-AND-REQUEST"]
    max_reply = c12["input"]["max_reply_bytes"]
    max_req = c12["input"]["max_request_bytes"]

    prefix = "<boinc_gui_rpc_reply><host_info><os_name>"
    suffix = "</os_name></host_info></boinc_gui_rpc_reply>" + FRAME_DELIMITER
    pad_len = max_reply - len(prefix.encode("utf-8")) - len(suffix.encode("utf-8"))
    exact_reply = (prefix + ("a" * pad_len) + suffix).encode("utf-8")
    assert len(exact_reply) == max_reply
    t_exact = ScriptedLoopbackTransport([exact_reply])
    c_exact = BoincRpcClient(t_exact, max_reply_bytes=max_reply, max_request_bytes=max_req)
    assert c_exact.rpc("get_host_info").fields["os_name"] == "a" * pad_len
    _assert_zero_work_management(t_exact.op_log)

    t_over = ScriptedLoopbackTransport([b"x" * c12["input"]["reply_boundary_exceeded_bytes"]])
    c_over = BoincRpcClient(t_over, max_reply_bytes=max_reply, max_request_bytes=max_req)
    with pytest.raises(RpcClientError) as exc_over:
        c_over.rpc("get_host_info")
    assert exc_over.value.disposition == c12["expected_outcome"]["oversized_reply_disposition"]
    assert exc_over.value.http_status == c12["expected_outcome"]["oversized_reply_http_status"] == 413
    _assert_zero_work_management(t_over.op_log)

    t_req = ScriptedLoopbackTransport([_frame(replies["get_host_info"])])
    c_req = BoincRpcClient(t_req, max_reply_bytes=max_reply, max_request_bytes=max_req)
    over_payload = "<note>" + ("b" * c12["input"]["request_boundary_exceeded_bytes"]) + "</note>"
    with pytest.raises(RpcClientError) as exc_req:
        c_req.rpc("get_host_info", payload=over_payload)
    assert exc_req.value.disposition == c12["expected_outcome"]["oversized_request_disposition"]
    assert t_req.op_log == []

    # RPC-013: <unauthorized/> and missing auth nonce
    c13 = cases["RPC-013-NEGATIVE-AUTH-DENIED-AND-MISSING-NONCE"]
    t_unauth = ScriptedLoopbackTransport([_frame(replies["unauthorized"])])
    c_unauth = BoincRpcClient(t_unauth)
    with pytest.raises(RpcClientError) as exc_unauth:
        c_unauth.rpc("get_host_info")
    assert exc_unauth.value.disposition == "permission_denied"
    assert exc_unauth.value.http_status == 403

    t_missing_nonce = ScriptedLoopbackTransport([c13["input"]["scenarios"][1]["reply_frame"].encode("utf-8")])
    c_missing_nonce = BoincRpcClient(t_missing_nonce)
    with pytest.raises(RpcClientError) as exc_nonce:
        c_missing_nonce.authorize(lambda nonce: f"synthetic-{nonce}")
    assert exc_nonce.value.disposition == "permission_denied"
    assert exc_nonce.value.audit_reason == "missing_auth_nonce"

    # RPC-014: timeout and daemon_offline
    c14 = cases["RPC-014-NEGATIVE-TIMEOUT-AND-DAEMON-OFFLINE"]
    for event_spec in c14["input"]["events"]:
        t_ev = ScriptedLoopbackTransport([event_spec["event"]])
        c_ev = BoincRpcClient(t_ev)
        with pytest.raises(RpcClientError) as exc_ev:
            c_ev.rpc(c14["input"]["rpc"])
        assert exc_ev.value.disposition == event_spec["expected_disposition"]
        assert exc_ev.value.http_status == event_spec["expected_http_status"]
        _assert_zero_work_management(t_ev.op_log)


def test_synthetic_observations_conform_to_v1_schema_and_user_data() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases = _cases_by_id(fixture)
    for case_id in (
        "RPC-001-POSITIVE-ALLOWLISTED-HOST-INFO",
        "RPC-005-NEGATIVE-WRONG-VERSION-UNPARSEABLE",
    ):
        case = cases[case_id]
        assert case["input"]["target_collection"] == "user_data"
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), case_id
        assert set(record.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{case_id}: {uuid_field}"
        assert record["schema_version"] == "1.0.0"
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["raw_value"] is not None
        assert "unverified_fields" in record["normalized_value"]
        assert record["quality"]["state"] in allowed_quality_states

    wrong_ver_obs = cases["RPC-005-NEGATIVE-WRONG-VERSION-UNPARSEABLE"]["input"]["synthetic_observation"]
    assert wrong_ver_obs["normalized_value"]["client_version"] is None
    assert wrong_ver_obs["normalized_value"]["unverified_fields"] == ["client_version"]
    assert wrong_ver_obs["quality"]["state"] == "partial"


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"

    keys = _walk_keys(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"

    rendered = json.dumps(fixture)
    for marker in ("password", "gui_rpc_auth", "nonce_hash", "BEGIN PRIVATE KEY"):
        assert marker not in rendered, marker
