"""BOINC client discovery assessment tests (#352).

Replays the probe-state contract from docs/planning/e04/discovery.md against
a synthetic local environment: missing service (absent), installed-but-not-
running (stopped), unknown binary version (unsupported), local permission
denial (denied), and a running client (running), all with zero launches and
zero non-loopback contact. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e04 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

DISCOVERY_DOC = ROOT / "docs" / "planning" / "e04" / "discovery.md"
UPSTREAM_FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"

# Allowlist pinned by the #348 upstream review (fixture is the source of truth).
ALLOWED_RPC_NAMES = {
    "get_host_info",
    "get_cc_status",
    "get_simple_gui_info",
    "get_project_status",
    "get_disk_usage",
    "get_state",
    "get_results",
    "get_file_transfers",
}
READ_ONLY_OPS = {"connect_loopback", "read_file", "auth_handshake", "rpc_allowlisted_read", "version_parse"}
FORBIDDEN_OPS = {"launch", "install", "configure", "remote_connect", "run_benchmarks", "quit"}

VERSION_RE = re.compile(r"^\d+\.\d+(\.\d+)?$")
SUPPORTED_FLOOR = (7, 0, 0)


# ------------------------------------------------------- synthetic environment

@dataclass
class SyntheticLocalEnv:
    """Authorized local signals for one synthetic host."""

    listener: bool = False          # GUI RPC listener accepting on loopback
    state_file: bool = False        # client_state.xml present and readable
    auth_readable: bool = True      # gui_rpc_auth.cfg readable
    rpc_authorized: bool = True     # reply to auth handshake
    client_version: str | None = None  # <client_version> in client_state.xml
    non_loopback_configured: bool = False

    def read_client_version(self) -> str | None:
        if not self.state_file or not self.auth_readable:
            raise PermissionError("permission denied")
        return self.client_version


# ---------------------------------------------------------------- assessor

@dataclass
class AssessmentResult:
    state: str
    disposition: str
    version: str | None = None
    op_log: list[str] = field(default_factory=list)


def assess(env: SyntheticLocalEnv, requested_ops: list[str] | None = None) -> AssessmentResult:
    """Run the discovery assessment. Zero launches, zero remote contact."""
    ops = list(requested_ops or ["connect_loopback", "read_file", "version_parse"])
    forbidden = [op for op in ops if op in FORBIDDEN_OPS]
    if forbidden:
        raise AssertionError(f"forbidden operation on passive path: {forbidden[0]}")
    if env.non_loopback_configured:
        raise AssertionError("non-loopback target rejected before any socket")

    log: list[str] = []
    if not env.listener and not env.state_file:
        log.append("connect_loopback")
        return AssessmentResult(state="absent", disposition="report absent", op_log=log)

    try:
        version = env.read_client_version()
    except PermissionError:
        log.append("read_file")
        return AssessmentResult(state="denied", disposition="PERMISSION_DENIED", op_log=log)

    if env.listener and not env.rpc_authorized:
        log.append("auth_handshake")
        return AssessmentResult(state="denied", disposition="PERMISSION_DENIED", op_log=log)

    if env.listener:
        log.append("connect_loopback")
        if version is not None and VERSION_RE.fullmatch(version):
            log.append("version_parse")
            if _version_tuple(version) < SUPPORTED_FLOOR:
                return AssessmentResult(
                    state="unsupported", disposition="unsupported", version=version, op_log=log
                )
            return AssessmentResult(state="running", disposition="record version", version=version, op_log=log)
        return AssessmentResult(state="unsupported", disposition="unsupported", version=None, op_log=log)

    # State file present but no listener.
    log.append("read_file")
    return AssessmentResult(state="stopped", disposition="report stopped", version=None, op_log=log)


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


# ------------------------------------------------------------ probe states

def test_missing_service_is_absent_with_zero_launches() -> None:
    env = SyntheticLocalEnv(listener=False, state_file=False)
    result = assess(env)
    assert result.state == "absent"
    assert result.disposition == "report absent"
    assert all(op in READ_ONLY_OPS for op in result.op_log)


def test_installed_but_not_running_is_stopped() -> None:
    env = SyntheticLocalEnv(listener=False, state_file=True, client_version="8.2.1")
    result = assess(env)
    assert result.state == "stopped"
    assert result.disposition == "report stopped"
    assert all(op in READ_ONLY_OPS for op in result.op_log)


def test_unknown_binary_version_is_unsupported() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, client_version="unknown-build")
    result = assess(env)
    assert result.state == "unsupported"
    assert result.version is None
    assert result.disposition == "unsupported"


def test_malformed_version_is_unsupported_without_inference() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, client_version="8.x")
    result = assess(env)
    assert result.state == "unsupported"
    assert result.version is None


def test_below_floor_version_is_unsupported_with_version_preserved() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, client_version="6.12.45")
    result = assess(env)
    assert result.state == "unsupported"
    assert result.version == "6.12.45"


def test_local_permission_denial_fails_closed() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, auth_readable=False, client_version="8.2.1")
    result = assess(env)
    assert result.state == "denied"
    assert result.disposition == "PERMISSION_DENIED"
    assert result.version is None  # nothing fabricated from denied signals


def test_unauthorized_rpc_reply_fails_closed() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, rpc_authorized=False, client_version="8.2.1")
    result = assess(env)
    assert result.state == "denied"
    assert result.disposition == "PERMISSION_DENIED"


def test_running_client_records_version() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, client_version="8.2.1")
    result = assess(env)
    assert result.state == "running"
    assert result.version == "8.2.1"
    assert result.disposition == "record version"


def test_non_loopback_target_is_rejected_before_any_socket() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, client_version="8.2.1", non_loopback_configured=True)
    try:
        assess(env)
    except AssertionError as error:
        assert "non-loopback" in str(error)
    else:
        raise AssertionError("non-loopback target must be rejected")


def test_forbidden_operations_never_reach_the_probe() -> None:
    env = SyntheticLocalEnv(listener=True, state_file=True, client_version="8.2.1")
    for op in ("launch", "install", "configure", "remote_connect", "run_benchmarks", "quit"):
        try:
            assess(env, requested_ops=["connect_loopback", op])
        except AssertionError as error:
            assert op in str(error), op
        else:
            raise AssertionError(f"{op} must be rejected pre-wire")


# ----------------------------------------------------------- allowlist sync

def test_allowlist_matches_merged_upstream_fixture() -> None:
    fixture = json.loads(UPSTREAM_FIXTURE.read_text(encoding="utf-8"))
    fixture_allowed = {entry["rpc"] for entry in fixture["allowlisted_rpcs"]}
    assert fixture_allowed == ALLOWED_RPC_NAMES
    for entry in fixture["allowlisted_rpcs"]:
        assert entry["policy"] == "ALLOW_PASSIVE_READ", entry


def test_denied_by_default_rpcs_stay_denied() -> None:
    fixture = json.loads(UPSTREAM_FIXTURE.read_text(encoding="utf-8"))
    denied = {entry["rpc"] for entry in fixture["denied_by_default_rpcs"]}
    for rpc in ("project_attach", "run_benchmarks", "set_run_mode", "set_gpu_mode", "quit"):
        assert rpc in denied, rpc
        assert rpc not in ALLOWED_RPC_NAMES, rpc


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return DISCOVERY_DOC.read_text(encoding="utf-8")


def test_doc_probe_states_match_assessment_states() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN probe-states -->", 1)[1].split("<!-- END probe-states -->", 1)[0]
    states: list[str] = []
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 3 or cells[0].startswith("-") or cells[0] == "State" or not cells[0]:
            continue
        states.append(cells[0])
    assert states == ["absent", "stopped", "running", "unsupported", "denied"], states


def test_doc_records_zero_launch_and_local_only_invariants() -> None:
    doc = _doc()
    assert "never starts, installs, configures, or contacts another host" in doc
    assert "local_loopback_only" in doc
    assert "No active network scan" in doc
    assert "FORBIDDEN_RUNTIME_ACTION" in doc
    assert "PERMISSION_DENIED" in doc
    assert "never brute-force" in doc
    assert "never infers a version" in doc


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DISCOVERY_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "nonce_hash"):
        assert marker not in doc, marker
