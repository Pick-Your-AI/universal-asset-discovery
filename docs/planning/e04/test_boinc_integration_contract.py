"""E04 BOINC integration contract tests (#378).

Qualifies the passive BOINC adapter end to end, fully offline, by
composing the merged contracts: #368 RPC client (synthetic framed
replies), #370 normalization (partial host fields), #372 attribution
(stable digests), #374 synchronization (isolated, idempotent queue
replay), and #376 error handling (denial + bounded retry). Includes the
no-work negative assertion: the op log contains exactly the allowlisted
operations and nothing else. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e04 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

RPC_DIR = ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration"
ERRORS_DIR = ROOT / "collectors" / "boinc" / "error-handling"
NORMALIZE_DIR = ROOT / "collectors" / "boinc" / "host-metadata-collection"
ATTRIBUTION_DIR = ROOT / "collectors" / "boinc" / "source-attribution"
SYNC_DIR = ROOT / "collectors" / "boinc" / "synchronization"
OBS_NORM_DIR = ROOT / "collectors" / "boinc" / "observation-normalization"

for directory in (RPC_DIR, ERRORS_DIR, NORMALIZE_DIR, ATTRIBUTION_DIR, SYNC_DIR, OBS_NORM_DIR):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from boinc_rpc_client import (  # noqa: E402
    ALLOWED_RPC_OPS,
    FRAME_DELIMITER,
    MUTATING_RPCS,
    BoincRpcClient,
    RpcClientError,
)
from boinc_errors import classify_error, retry_allowed  # noqa: E402
from normalize import normalize_host_info  # noqa: E402
from boinc_attribution import attribute_boinc  # noqa: E402
from boinc_sync import SyncCheckpoint, sync_observations  # noqa: E402

INTEGRATION_FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-integration.json"
RPC_FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e04" / "rpc.json"
TESTS_DOC = ROOT / "docs" / "planning" / "e04" / "tests.md"

TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SOURCE_ID = "synthetic-boinc-01"


def _fixture() -> dict:
    return json.loads(INTEGRATION_FIXTURE.read_text(encoding="utf-8"))


def _rpc_fixture() -> dict:
    return json.loads(RPC_FIXTURE.read_text(encoding="utf-8"))


def _frame(xml: str) -> bytes:
    return (xml + FRAME_DELIMITER).encode("utf-8")


class ScriptedTransport:
    """Loopback transport replaying fixture frames; logs every outbound op."""

    def __init__(self, script: list) -> None:
        self._script = list(script)
        self.op_log: list[str] = []

    def connect(self, host: str, port: int) -> None:
        assert host == "127.0.0.1" and port == 31416
        if self._script and self._script[0] == "connect_refused":
            self._script.pop(0)
            raise ConnectionRefusedError("synthetic")

    def send(self, frame: bytes) -> None:
        text = frame.decode("utf-8")
        for op in sorted(ALLOWED_RPC_OPS | {"auth1", "auth2"}):
            if f"<{op}" in text:
                self.op_log.append(op)
                break

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        step = self._script.pop(0)
        if isinstance(step, bytes):
            return step
        replies = _rpc_fixture()["fake_replies"]
        if step == "read_timeout":
            raise TimeoutError("synthetic timeout")
        if step == "unauthorized_reply":
            return _frame(replies["unauthorized"])
        if step == "get_host_info":
            return _frame(_fixture()["fake_replies"]["host_info_partial"])
        if step in replies:
            return _frame(replies[step])
        raise AssertionError(f"unscripted step {step!r}")


def _client(script: list) -> tuple[BoincRpcClient, ScriptedTransport]:
    transport = ScriptedTransport(script)
    return BoincRpcClient(transport), transport


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_platform_limits() -> None:
    fixture = _fixture()
    assert fixture["source"] == "boinc"
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["platforms"] == ["linux", "macos"]
    assert fixture["no_work_assertion"]["exactly_logged"] is True


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "gui_rpc_auth"):
        assert marker not in rendered, marker


def test_allowed_ops_fixture_matches_client_allowlist() -> None:
    fixture_ops = set(_fixture()["allowed_ops"])
    assert fixture_ops == (ALLOWED_RPC_OPS | {"auth1", "auth2"})
    assert not (ALLOWED_RPC_OPS & MUTATING_RPCS)


# --------------------------------------------------------- happy scenario

def test_happy_inventory_with_partial_host_fields() -> None:
    fixture = _fixture()
    scenario = next(s for s in fixture["scenarios"] if s["case_id"] == "integration_happy_inventory_partial_host")
    client, transport = _client(scenario["script"])
    reply = client.rpc("get_host_info")

    # #370 normalization: partial host fields stay explicit, nothing fabricated.
    metadata = normalize_host_info(reply.raw)
    claims = {claim.field: claim.value for claim in metadata.claims}
    assert claims["cpu_vendor"] == "GenuineIntel"  # preserved verbatim from source
    assert claims["os_version"] is None  # absent field -> explicit unknown, never fabricated

    # #372 attribution: stable digests and match id.
    attribution = attribute_boinc(
        reply.raw,
        tenant_id=TENANT_ID,
        source_id=SOURCE_ID,
        source_record_id="src-0001",
        read_method="get_host_info",
    )
    assert attribution["raw_digest"] and attribution["match_id"]
    assert attribution["read_method"] == "get_host_info"

    # No-work negative: exactly the allowlisted ops, nothing else.
    assert transport.op_log == ["get_host_info"]
    _assert_no_work(transport.op_log)


def _assert_no_work(op_log: list[str]) -> None:
    forbidden = _fixture()["no_work_assertion"]["forbidden_anywhere"]
    allowed = set(_fixture()["allowed_ops"])
    for op in op_log:
        assert op in allowed, op
        assert not any(word in op for word in forbidden), op


# ------------------------------------------------------- denial scenario

def test_auth_denial_is_permanent_and_not_retried() -> None:
    fixture = _fixture()
    scenario = next(s for s in fixture["scenarios"] if s["case_id"] == "integration_auth_denial_permanent")
    client, transport = _client(scenario["script"])
    try:
        client.rpc("get_host_info")
    except RpcClientError as error:
        classification = classify_error(error)
        assert classification.disposition == "permission_denied"
        assert classification.category == "auth_rejected"
        assert classification.retryable is False
        assert not retry_allowed(classification, attempt=0, op_name="get_host_info")
    else:
        raise AssertionError("denial scenario must fail")
    _assert_no_work(transport.op_log)


# ------------------------------------------------------- retry scenario

def test_transient_timeout_bounded_retry_then_success() -> None:
    fixture = _fixture()
    scenario = next(
        s for s in fixture["scenarios"] if s["case_id"] == "integration_transient_timeout_bounded_retry"
    )
    client, transport = _client(scenario["script"])
    retries = 0
    reply = None
    for attempt in range(3):
        try:
            reply = client.rpc("get_host_info")
            break
        except RpcClientError as error:
            classification = classify_error(error)
            assert classification.retryable is True
            assert retry_allowed(classification, attempt=attempt, op_name="get_host_info")
            retries += 1
    assert reply is not None
    assert retries == 2
    assert transport.op_log == ["get_host_info", "get_host_info", "get_host_info"]
    _assert_no_work(transport.op_log)


# ------------------------------------------------- queue replay scenario

def test_isolated_queue_replay_is_idempotent_and_consent_scoped() -> None:
    fixture = _fixture()
    client, _ = _client(["get_host_info"])
    reply = client.rpc("get_host_info")
    attribution = attribute_boinc(
        reply.raw,
        tenant_id=TENANT_ID,
        source_id=SOURCE_ID,
        source_record_id="src-0001",
        read_method="get_host_info",
    )
    observation = {
        "observation_id": "obs-001",
        "payload_digest": attribution["raw_digest"],
    }
    checkpoint = SyncCheckpoint()
    consent = fixture["consent"]

    first = sync_observations([observation], checkpoint=checkpoint, consent=consent)
    assert first.synced == ("obs-001",)
    assert first.skipped == ()
    checkpoint.acked.update(first.synced)

    replay = sync_observations([observation], checkpoint=checkpoint, consent=consent)
    assert replay.synced == ()  # no new rows
    assert replay.duplicates == ("obs-001",)  # duplicate detected

    opt_out_obs = {"observation_id": "obs-002", "payload_digest": "synthetic-other-digest"}
    opt_out = sync_observations([opt_out_obs], checkpoint=SyncCheckpoint(), consent=consent)
    assert opt_out.skipped == ("obs-002",)  # opt-out rows never upload


# -------------------------------------------------- stable replay scenario

def test_stable_replay_digests_are_deterministic() -> None:
    digests = []
    for _ in range(2):
        client, _ = _client(["get_host_info"])
        reply = client.rpc("get_host_info")
        attribution = attribute_boinc(
            reply.raw,
            tenant_id=TENANT_ID,
            source_id=SOURCE_ID,
            source_record_id="src-0001",
            read_method="get_host_info",
        )
        digests.append(attribution["raw_digest"])
    assert digests[0] == digests[1]


# -------------------------------------------------------- passive boundary

def test_client_module_pulls_in_no_network_stack() -> None:
    import boinc_rpc_client as module

    assert "socket" not in vars(module)
    assert "urllib" not in vars(module)


def test_mutating_rpcs_never_reach_the_integration_transport() -> None:
    transport = ScriptedTransport([_frame(_rpc_fixture()["fake_replies"]["get_host_info"])])
    client = BoincRpcClient(transport)
    for rpc in sorted(MUTATING_RPCS):
        try:
            client.rpc(rpc)
        except RpcClientError as error:
            assert error.disposition == "forbidden_runtime_action", rpc
        else:
            raise AssertionError(rpc)
    assert transport.op_log == []


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return TESTS_DOC.read_text(encoding="utf-8")


def test_doc_allowed_ops_table_matches_fixture() -> None:
    fixture_ops = set(_fixture()["allowed_ops"])
    doc = _doc()
    block = doc.split("<!-- BEGIN allowed-ops -->", 1)[1].split("<!-- END allowed-ops -->", 1)[0]
    ops: set[str] = set()
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 2 or cells[0].startswith("-") or cells[0] == "Operation" or not cells[0]:
            continue
        ops.update(item.strip() for item in cells[0].split(","))
    assert ops == fixture_ops, (ops, fixture_ops)


def test_doc_records_no_work_assertion() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN no-work -->", 1)[1].split("<!-- END no-work -->", 1)[0]
    for word in _fixture()["no_work_assertion"]["forbidden_anywhere"]:
        assert word in block, word
    assert "exactly" in block


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (TESTS_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
