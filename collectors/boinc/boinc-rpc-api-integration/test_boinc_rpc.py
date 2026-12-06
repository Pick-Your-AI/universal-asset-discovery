"""Offline tests for the read-only BOINC GUI RPC client (#368).

Drives boinc_rpc_client over a stub loopback transport with fake framed
replies from tests/fixtures/planning/e04/rpc.json: allowlist inventory,
version validation, truncated/oversized/timed-out replies, unexpected
opcodes, non-loopback refusal, and zero outbound work-management messages.
No sockets, no network, no credentials. Standard library only (3.12+).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from boinc_rpc_client import (  # noqa: E402
    ALLOWED_RPC_OPS,
    AUTH_OPS,
    FRAME_DELIMITER,
    MUTATING_RPCS,
    PINNED_REVISION,
    REPLY_WRAPPER,
    BoincRpcClient,
    ParsedReply,
    RpcClientError,
)

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "rpc.json"
RPC_DOC = REPO_ROOT / "docs" / "planning" / "e04" / "rpc.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _frame(xml: str) -> bytes:
    return (xml + FRAME_DELIMITER).encode("utf-8")


# -------------------------------------------------------------- stub transport

class StubTransport:
    """Scripted loopback transport; records every outbound frame."""

    def __init__(self, script: list) -> None:
        self._script = list(script)
        self.op_log: list[bytes] = []
        self.connected: tuple[str, int] | None = None

    def connect(self, host: str, port: int) -> None:
        self.connected = (host, port)
        if self._script and self._script[0] == "connect_refused":
            self._script.pop(0)
            raise ConnectionRefusedError("synthetic connect refused")

    def send(self, frame: bytes) -> None:
        self.op_log.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        step = self._script.pop(0)
        if isinstance(step, bytes):
            return step
        if step == "read_timeout":
            raise TimeoutError("synthetic read timeout")
        if step == "reply_without_etx":
            return b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply"
        if step == "reply_over_max_bytes":
            return b"x" * (2 * 1024 * 1024 + 1)
        if step == "invalid_xml":
            return _frame("<boinc_gui_rpc_reply><host_info>")
        if step == "unauthorized_reply":
            return _frame("<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>")
        raise AssertionError(f"unscripted step: {step!r}")


def _client(fixture: dict, script: list) -> tuple[BoincRpcClient, StubTransport]:
    transport = StubTransport(script)
    client = BoincRpcClient(
        transport,
        timeout=fixture["bounds"]["timeout_seconds"],
        max_reply_bytes=fixture["bounds"]["max_reply_bytes"],
    )
    return client, transport


def _scripted_reply(fixture: dict, key: str) -> list:
    return [_frame(fixture["fake_replies"][key])]


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_pins() -> None:
    fixture = _fixture()
    assert fixture["source"] == "boinc"
    assert fixture["repository"] == "https://github.com/BOINC/boinc"
    assert fixture["pinned_revision"] == PINNED_REVISION
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    protocol = fixture["protocol"]
    assert protocol["transport"] == "tcp"
    assert protocol["default_host"] == "127.0.0.1"
    assert protocol["default_port"] == 31416
    assert protocol["local_loopback_only"] is True
    assert protocol["frame_delimiter_hex"] == "0x03"


def test_fixture_commits_no_credentials() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("password", "gui_rpc_auth", "nonce_hash", "BEGIN PRIVATE KEY"):
        assert marker not in rendered, marker


def test_allowlist_matches_fixture_inventory() -> None:
    fixture = _fixture()
    allowed = {entry["rpc"] for entry in fixture["allowlisted_rpcs"]}
    assert allowed == ALLOWED_RPC_OPS
    for entry in fixture["allowlisted_rpcs"]:
        assert entry["policy"] == "ALLOW_PASSIVE_READ", entry
    auth = {entry["rpc"] for entry in fixture["auth_ops"]}
    assert auth == set(AUTH_OPS)
    assert not (ALLOWED_RPC_OPS & MUTATING_RPCS)
    assert set(fixture["forbidden_rpcs"]) == MUTATING_RPCS


def test_module_import_pulls_in_no_network_stack() -> None:
    import boinc_rpc_client as module

    assert "socket" not in vars(module)
    assert "urllib" not in vars(module)


# ------------------------------------------------------------- happy paths

def test_fake_framed_replies_parse() -> None:
    fixture = _fixture()
    client, transport = _client(fixture, _scripted_reply(fixture, "get_host_info"))
    reply = client.rpc("get_host_info")
    assert isinstance(reply, ParsedReply)
    assert reply.root_tag == REPLY_WRAPPER
    assert reply.fields["os_name"] == "synthetic-os"
    assert reply.fields["p_ncpus"] == "8"
    assert transport.connected == ("127.0.0.1", 31416)
    assert transport.op_log, "no frame recorded"


def test_version_extraction_from_get_state() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, _scripted_reply(fixture, "get_state"))
    state = client.rpc("get_state")
    assert client.extract_client_version(state) == "8.2.1"


def test_auth_handshake_with_injected_hash_provider() -> None:
    fixture = _fixture()
    script = [
        _frame(fixture["fake_replies"]["nonce"]),
        _frame(fixture["fake_replies"]["authorized"]),
    ]
    client, transport = _client(fixture, script)
    provided: list[str] = []

    def provider(nonce: str) -> str:
        provided.append(nonce)
        return "synthetic-md5-hex"

    assert client.authorize(provider) is True
    assert provided == ["0123456789abcdef"]
    outbound = b"".join(transport.op_log).decode("utf-8")
    assert "auth1" in outbound and "auth2" in outbound
    assert "synthetic-md5-hex" in outbound  # hash only, never a secret


# --------------------------------------------------------- policy refusals

def test_mutating_rpcs_rejected_pre_wire_with_zero_outbound() -> None:
    fixture = _fixture()
    for rpc in sorted(MUTATING_RPCS):
        client, transport = _client(fixture, _scripted_reply(fixture, "get_host_info"))
        try:
            client.rpc(rpc)
        except RpcClientError as error:
            assert error.disposition == "forbidden_runtime_action", rpc
        else:
            raise AssertionError(f"{rpc} must be rejected")
        assert transport.op_log == [], rpc  # zero outbound work-management messages


def test_unlisted_rpc_rejected() -> None:
    fixture = _fixture()
    client, transport = _client(fixture, _scripted_reply(fixture, "get_host_info"))
    try:
        client.rpc("get_messages")
    except RpcClientError as error:
        assert error.disposition == "forbidden_runtime_action"
    assert transport.op_log == []


def test_non_loopback_host_rejected_before_socket() -> None:
    fixture = _fixture()
    transport = StubTransport([])
    try:
        BoincRpcClient(transport, host="192.168.1.10")
    except RpcClientError as error:
        assert error.disposition == "unsupported_transport"
    else:
        raise AssertionError("non-loopback host must be rejected")
    assert transport.connected is None
    assert transport.op_log == []


# ----------------------------------------------------------- failure cases

def test_daemon_offline_disposition() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, ["connect_refused"])
    try:
        client.rpc("get_host_info")
    except RpcClientError as error:
        assert error.disposition == "daemon_offline"


def test_truncated_reply_disposition() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, ["reply_without_etx"])
    try:
        client.rpc("get_host_info")
    except RpcClientError as error:
        assert error.disposition == "malformed_frame"


def test_oversized_reply_disposition() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, ["reply_over_max_bytes"])
    try:
        client.rpc("get_host_info")
    except RpcClientError as error:
        assert error.disposition == "reply_too_large"


def test_timeout_disposition() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, ["read_timeout"])
    try:
        client.rpc("get_cc_status")
    except RpcClientError as error:
        assert error.disposition == "timeout"


def test_unauthorized_reply_disposition() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, ["unauthorized_reply"])
    try:
        client.rpc("get_host_info")
    except RpcClientError as error:
        assert error.disposition == "permission_denied"


def test_malformed_xml_disposition() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, ["invalid_xml"])
    try:
        client.rpc("get_host_info")
    except RpcClientError as error:
        assert error.disposition == "malformed_frame"


def test_wrong_version_disposition() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, _scripted_reply(fixture, "get_state_wrong_version"))
    state = client.rpc("get_state")
    try:
        client.extract_client_version(state)
    except RpcClientError as error:
        assert error.disposition == "unsupported_version"


def test_doctype_reply_rejected() -> None:
    fixture = _fixture()
    client, _ = _client(fixture, [_frame("<!DOCTYPE x><boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply>")])
    try:
        client.rpc("get_host_info")
    except RpcClientError as error:
        assert error.disposition == "malformed_frame"


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return RPC_DOC.read_text(encoding="utf-8")


def test_doc_allowlist_table_matches_module() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN allowlist -->", 1)[1].split("<!-- END allowlist -->", 1)[0]
    rows: dict[str, str] = {}
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 2 or cells[0] == "RPC" or cells[0].startswith("-") or not cells[0]:
            continue
        for rpc in [item.strip() for item in cells[0].split(",")]:
            rows[rpc] = cells[1]
    for rpc in ALLOWED_RPC_OPS:
        assert rows.get(rpc, "").startswith("ALLOW_PASSIVE_READ"), rpc
    for rpc in AUTH_OPS:
        assert rows.get(rpc, "").startswith("ALLOW_AUTH_HANDSHAKE"), rpc


def test_doc_bounds_table_matches_fixture() -> None:
    fixture = _fixture()
    doc = _doc()
    block = doc.split("<!-- BEGIN bounds -->", 1)[1].split("<!-- END bounds -->", 1)[0]
    recorded: dict[str, str] = {}
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) >= 2 and cells[0] and not cells[0].startswith("-") and cells[0] != "Bound":
            recorded[cells[0]] = cells[1]
    assert recorded["default host"] == "`127.0.0.1` (loopback only)"
    assert recorded["default port"] == "`31416`"
    assert recorded["timeout"] == f"`{fixture['bounds']['timeout_seconds']}` seconds"
    assert recorded["max reply bytes"] == f"`{fixture['bounds']['max_reply_bytes']}`"


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (RPC_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(REPO_ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
