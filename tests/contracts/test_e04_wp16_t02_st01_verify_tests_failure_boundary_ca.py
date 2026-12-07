"""Offline stdlib-only negative and boundary contract replay tests for UAD-E04-WP16-T02-ST01 (#403).

Replays every negative and boundary case (plus positive parity and T01 legacy
integration replay) in ``tests/fixtures/planning/e04/tests.json`` and
``tests/fixtures/planning/e04/boinc-integration.json`` against the real composed
BOINC adapter contracts and parent T02 contract module:
- ``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``
- ``collectors/boinc/error-handling/boinc_errors.py``
- ``collectors/boinc/host-metadata-collection/normalize.py``
- ``collectors/boinc/observation-normalization/boinc_normalize.py``
- ``collectors/boinc/source-attribution/boinc_attribution.py``
- ``collectors/boinc/synchronization/boinc_sync.py``
- ``schemas/observations/observation-envelope/observation_envelope.py``
- ``packages/uad_provenance/source_provenance.py``
- ``tests/contracts/test_e04_wp16_t02_tests.py``

Verifies:
- Unique ``sys.modules`` registration (``uad_e04_wp16_t02_st01_*``) before
  ``exec_module`` and zero ``__init__.py`` files in contract/fixture directories.
- Separate recording and parity of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, ``not_a_live_pass=True``, and
  ``boinc_client_command_runs=False``.
- Boundary replay: partial host fields with explicit ``None`` unknowns,
  redacted sentinels, privacy-gated field exclusion, nullable ``observed_at``,
  platform limits (``linux``, ``macos`` vs unsupported ``windows``/mobile), and
  bounded transient timeout retries with redacted error envelopes.
- Negative replay: permanent auth denial (HTTP 403, never retried), no-work
  pre-wire refusal of all 15 mutating RPCs / forbidden daemon actions /
  forbidden sync ops, non-loopback endpoint refusal, wrong client version,
  malformed/DTD/truncated/oversized frames, conflicting idempotency reuse, and
  cross-tenant / unauthorized raw evidence access fail-closed.
- Stable deterministic replay in offline CI under socket and subprocess guards,
  plus PostgreSQL three-collections separation (``user_data`` vs.
  ``hardware_catalog`` / ``software_catalog``) with separate compute opt-in.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "tests.json"
LEGACY_T01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-integration.json"
)
TESTS_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "tests.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP16-T02-ST01.md"
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp16_t02_tests.py"

RPC_MOD_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
ERRORS_MOD_PATH = ROOT / "collectors" / "boinc" / "error-handling" / "boinc_errors.py"
HOST_NORM_MOD_PATH = (
    ROOT / "collectors" / "boinc" / "host-metadata-collection" / "normalize.py"
)
OBS_NORM_MOD_PATH = (
    ROOT / "collectors" / "boinc" / "observation-normalization" / "boinc_normalize.py"
)
ATTR_MOD_PATH = ROOT / "collectors" / "boinc" / "source-attribution" / "boinc_attribution.py"
SYNC_MOD_PATH = ROOT / "collectors" / "boinc" / "synchronization" / "boinc_sync.py"
ENVELOPE_MOD_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
PROV_MOD_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"

MODULE_KEY_PREFIX = "uad_e04_wp16_t02_st01_"
RPC_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_rpc_client"
ERRORS_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_errors"
HOST_NORM_MOD_KEY = f"{MODULE_KEY_PREFIX}host_normalize"
OBS_NORM_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_normalize"
ATTR_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_attribution"
SYNC_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_sync"
ENVELOPE_MOD_KEY = f"{MODULE_KEY_PREFIX}observation_envelope"
PROV_MOD_KEY = f"{MODULE_KEY_PREFIX}source_provenance"
PARENT_T02_MOD_KEY = f"{MODULE_KEY_PREFIX}parent_t02_tests"


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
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


RPC_MOD = _load_module(RPC_MOD_KEY, RPC_MOD_PATH)
ERRORS_MOD = _load_module(ERRORS_MOD_KEY, ERRORS_MOD_PATH)
HOST_NORM_MOD = _load_module(HOST_NORM_MOD_KEY, HOST_NORM_MOD_PATH)
OBS_NORM_MOD = _load_module(OBS_NORM_MOD_KEY, OBS_NORM_MOD_PATH)
ATTR_MOD = _load_module(ATTR_MOD_KEY, ATTR_MOD_PATH)
SYNC_MOD = _load_module(SYNC_MOD_KEY, SYNC_MOD_PATH)
ENVELOPE_MOD = _load_module(ENVELOPE_MOD_KEY, ENVELOPE_MOD_PATH)
PROV_MOD = _load_module(PROV_MOD_KEY, PROV_MOD_PATH)
PARENT_T02_MOD = _load_module(PARENT_T02_MOD_KEY, PARENT_T02_PATH)

POSITIVE_CASE_IDS = (
    "TESTS-T02-001-HAPPY-INVENTORY-NORMALIZED-AND-DIGESTS",
    "TESTS-T02-002-ISOLATED-QUEUE-REPLAY-IDEMPOTENT-AND-CONSENT",
    "TESTS-T02-003-STABLE-REPLAY-DETERMINISTIC-OFFLINE-CI",
)
BOUNDARY_CASE_IDS = (
    "TESTS-T02-004-PARTIAL-HOST-FIELDS-EXPLICIT-UNKNOWN",
    "TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-BOUNDED-RETRIES",
)
NEGATIVE_CASE_IDS = (
    "TESTS-T02-006-AUTH-DENIAL-PERMANENT-NEVER-RETRIED",
    "TESTS-T02-007-NO-WORK-MUTATING-AND-FORBIDDEN-DAEMON-ACTIONS-REFUSED",
    "TESTS-T02-008-NON-LOOPBACK-MALFORMED-AND-CONFLICT-REPLAY-REJECTED",
)
NEGATIVE_AND_BOUNDARY_CASE_IDS = BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_boinc_daemon_or_network_fetch",
        "unsupported_platform_windows_mobile",
        "permission_denied_unauthorized_reply",
        "non_loopback_remote_endpoint",
        "compute_or_mutating_rpc_without_opt_in",
        "cross_tenant_or_unauthorized_role_raw_read",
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
        "ip_address",
        "hostname",
        "user_email",
        "host_cpid",
        "gui_rpc_auth",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_legacy_t01_fixture() -> dict[str, Any]:
    return json.loads(LEGACY_T01_FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()
LEGACY_T01_FIXTURE: dict[str, Any] = _load_legacy_t01_fixture()
ACCEPTANCE_CASES: list[dict[str, Any]] = FIXTURE["acceptance_cases"]
ACCEPTANCE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ACCEPTANCE_CASES
}


class _OfflineGuard:
    """Block network socket connections and subprocess launches during replay."""

    def __enter__(self) -> None:
        self._sock_conn = unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        )
        self._subproc_run = unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess.run forbidden"),
        )
        self._subproc_popen = unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract test: subprocess.Popen forbidden"),
        )
        self._sock_conn.__enter__()
        self._subproc_run.__enter__()
        self._subproc_popen.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_popen.__exit__(exc_type, exc, tb)
        self._subproc_run.__exit__(exc_type, exc, tb)
        self._sock_conn.__exit__(exc_type, exc, tb)


def _frame(xml: str) -> bytes:
    if xml.endswith(RPC_MOD.FRAME_DELIMITER):
        return xml.encode("utf-8")
    return (xml + RPC_MOD.FRAME_DELIMITER).encode("utf-8")


class _ScriptedLoopbackTransport:
    """Offline loopback transport recording connect attempts and outbound ops."""

    def __init__(self, script: list[Any], fake_replies: dict[str, str]) -> None:
        self._script = list(script)
        self._fake_replies = fake_replies
        self.op_log: list[str] = []
        self.raw_frames_sent: list[bytes] = []
        self.connected_endpoints: list[tuple[str, int]] = []

    def connect(self, host: str, port: int) -> None:
        assert host in RPC_MOD.LOOPBACK_HOSTS, f"non-loopback connect attempted: {host!r}"
        self.connected_endpoints.append((host, port))
        if self._script and self._script[0] == "connect_refused":
            self._script.pop(0)
            raise ConnectionRefusedError("synthetic connect refused")

    def send(self, frame: bytes) -> None:
        self.raw_frames_sent.append(frame)
        text = frame.decode("utf-8")
        for op in sorted(RPC_MOD.ALLOWED_RPC_OPS | set(RPC_MOD.AUTH_OPS)):
            if f"<{op}" in text:
                self.op_log.append(op)
                return
        raise AssertionError(f"unexpected outbound frame: {text!r}")

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        assert self._script, "scripted transport exhausted"
        step = self._script.pop(0)
        if isinstance(step, bytes):
            return step
        if step == "read_timeout":
            raise TimeoutError("synthetic timeout")
        if step == "reply_without_etx":
            return b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply"
        if step == "reply_over_max_bytes":
            return _frame(
                "<boinc_gui_rpc_reply><host_info>"
                + ("x" * 256)
                + "</host_info></boinc_gui_rpc_reply>"
            )
        if step in self._fake_replies:
            return _frame(self._fake_replies[step])
        raise AssertionError(f"unscripted step {step!r}")


def _assert_no_work(fixture: dict[str, Any], op_log: list[str]) -> None:
    allowed = set(fixture["allowed_ops"])
    forbidden = fixture["no_work_assertion"]["forbidden_anywhere"]
    for op in op_log:
        assert op in allowed, f"non-allowlisted op logged: {op}"
        assert not any(word in op for word in forbidden), f"forbidden word in op: {op}"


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
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


def _assert_separate_case_outcomes(case: dict[str, Any]) -> None:
    case_id = case["case_id"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert exp is not obs, case_id
    assert set(exp.keys()) != set(obs.keys()), case_id
    assert pre["synthetic_only"] is True, case_id
    assert pre["live_operations"] is False, case_id
    assert obs["live_pass"] is False, case_id
    assert obs["not_a_live_pass"] is True, case_id
    assert obs["boinc_client_command_runs"] is False, case_id
    assert obs["verified_by"] == "synthetic_offline_replay", case_id
    assert bool(pre["live_operations"] is True and obs["live_pass"] is True) is False, case_id
    assert isinstance(failure, dict) and failure, case_id


# ------------------------------------------------------------------ module & posture checks


def test_unique_sys_modules_registration_and_layout_guards() -> None:
    """All modules register under unique uad_e04_wp16_t02_st01_* keys without __init__.py."""
    expected_modules = (
        (RPC_MOD_KEY, RPC_MOD, RPC_MOD_PATH),
        (ERRORS_MOD_KEY, ERRORS_MOD, ERRORS_MOD_PATH),
        (HOST_NORM_MOD_KEY, HOST_NORM_MOD, HOST_NORM_MOD_PATH),
        (OBS_NORM_MOD_KEY, OBS_NORM_MOD, OBS_NORM_MOD_PATH),
        (ATTR_MOD_KEY, ATTR_MOD, ATTR_MOD_PATH),
        (SYNC_MOD_KEY, SYNC_MOD, SYNC_MOD_PATH),
        (ENVELOPE_MOD_KEY, ENVELOPE_MOD, ENVELOPE_MOD_PATH),
        (PROV_MOD_KEY, PROV_MOD, PROV_MOD_PATH),
        (PARENT_T02_MOD_KEY, PARENT_T02_MOD, PARENT_T02_PATH),
    )
    keys = [key for key, _, _ in expected_modules]
    assert len(set(keys)) == len(keys)
    for key, mod, path in expected_modules:
        assert key.startswith(MODULE_KEY_PREFIX), key
        assert sys.modules[key] is mod, key
        assert Path(mod.__file__).resolve() == path.resolve(), key
        assert path.is_file(), f"missing module: {path}"

    for path in (
        FIXTURE_PATH,
        LEGACY_T01_FIXTURE_PATH,
        TESTS_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_ST01_PATH,
    ):
        assert path.is_file(), f"missing supporting artifact: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    assert "socket" not in vars(RPC_MOD)
    assert "urllib" not in vars(RPC_MOD)


def test_fixture_synthetic_posture_separate_outcomes_and_unsupported_matrix() -> None:
    """Fixture keeps expected vs observed separate, live_pass=False, and zero secrets."""
    RPC_MOD.check_fixture_metadata(FIXTURE)
    assert FIXTURE["fixture_id"] == "uad.e04.tests.v1"
    assert FIXTURE["work_item"] == "UAD-E04-WP16-T02"
    assert FIXTURE["issue"] == 379
    assert FIXTURE["subtask"] == {"id": "UAD-E04-WP16-T02-ST01", "issue": 403}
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
    assert pre["loopback_only"] is True
    assert pre["supported_platforms"] == ["linux", "macos"]
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["zero_outbound_work_management"] is True
    assert pre["credentials_and_telemetry_excluded"] is True

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections_text

    prompt_text = WORK_ITEM_ST01_PATH.read_text(encoding="utf-8")
    assert "UAD-E04-WP16-T02-ST01" in prompt_text
    assert "not a live pass" in prompt_text

    assert tuple(
        c["case_id"] for c in ACCEPTANCE_CASES if c["classification"] == "positive"
    ) == POSITIVE_CASE_IDS
    assert tuple(
        c["case_id"] for c in ACCEPTANCE_CASES if c["classification"] == "boundary"
    ) == BOUNDARY_CASE_IDS
    assert tuple(
        c["case_id"] for c in ACCEPTANCE_CASES if c["classification"] == "negative"
    ) == NEGATIVE_CASE_IDS

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key

    evidence = FIXTURE["acceptance_evidence"]
    assert evidence["subtask"] == {"id": "UAD-E04-WP16-T02-ST01", "issue": 403}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["boinc_client_command_runs"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True

    for case, obs_entry in zip(ACCEPTANCE_CASES, evidence["case_observations"], strict=True):
        _assert_separate_case_outcomes(case)
        assert obs_entry["case_id"] == case["case_id"]
        assert obs_entry["classification"] == case["classification"]
        assert _resolve_ref(FIXTURE, obs_entry["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(FIXTURE, obs_entry["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(FIXTURE, obs_entry["failure_state_ref"]) == case["failure_state"]
        assert obs_entry["observed_outcome"] == case["observed_outcome"]
        assert obs_entry["observed_outcome"] is not case["expected_outcome"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    keys = _collect_keys(FIXTURE)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    )


# ------------------------------------------------------------------ boundary replays


def test_t02_004_replay_partial_host_fields_explicit_unknown_and_privacy_excluded() -> None:
    """TESTS-T02-004: partial host fields keep explicit None, exclude PII/IP/CPID, and validate."""
    case = ACCEPTANCE_BY_ID["TESTS-T02-004-PARTIAL-HOST-FIELDS-EXPLICIT-UNKNOWN"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]
    ctx = pre["context"]

    assert case["classification"] == "boundary"
    assert pre["platform"] in FIXTURE["platforms"]
    _assert_separate_case_outcomes(case)

    with _OfflineGuard():
        transport = _ScriptedLoopbackTransport([pre["reply_key"]], FIXTURE["fake_replies"])
        client = RPC_MOD.BoincRpcClient(transport)
        reply = client.rpc("get_host_info")

        host_meta = HOST_NORM_MOD.normalize_host_info(reply.raw)
        assert list(host_meta.excluded_fields) == exp["excluded_privacy_fields"]
        assert list(host_meta.redacted_fields) == exp["redacted_fields"]

        for field_name, value in exp["present_claims"].items():
            claim = host_meta.claim(field_name)
            assert claim is not None and claim.value == value

        for field_name in exp["null_claims"]:
            claim = host_meta.claim(field_name)
            assert claim is not None and claim.value is None

        envelope = OBS_NORM_MOD.normalize_observation(reply.raw, ctx)
        assert ENVELOPE_MOD.validate(envelope) == []
        for category, fields in envelope["normalized_value"].items():
            for claim_key, claim_dict in fields.items():
                assert claim_dict["unverified"] is True, f"{category}.{claim_key}"
        assert envelope["quality"]["state"] == exp["envelope_quality_state"] == "partial"
        assert (envelope["observed_at"] is None) is exp["observed_at_null"] is True
        assert envelope["clock"]["quality"] == "missing"
        assert envelope["idempotency_key"] == exp["expected_idempotency_key"]
        assert envelope["catalog_id"] is None
        assert envelope["match_confidence"] is None
        assert envelope["consent"]["purpose"] == "passive_discovery"

        attribution = ATTR_MOD.attribute_boinc(
            reply.raw,
            tenant_id=ctx["tenant_id"],
            source_id=ctx["source_id"],
            source_record_id=ctx["source_record_id"],
            read_method="get_host_info",
        )
        assert attribution["raw_digest"] == exp["expected_raw_digest"]
        assert attribution["projection_digest"] == exp["expected_projection_digest"]
        assert attribution["match_id"] == exp["expected_match_id"]
        assert attribution["confidence"] == "unverified"

        # Replaying the partial reply produces identical digests and claims.
        envelope_repeat = OBS_NORM_MOD.normalize_observation(reply.raw, ctx)
        assert envelope_repeat == envelope

    rendered = json.dumps(
        {
            "claims": [c.__dict__ for c in host_meta.claims],
            "normalized": envelope["normalized_value"],
            "attribution": attribution,
        }
    )
    for token in exp["excluded_tokens"]:
        assert token not in rendered, token

    assert transport.op_log == ["get_host_info"]
    _assert_no_work(FIXTURE, transport.op_log)
    assert failure["rejected"] is False
    assert failure["fabricated_unknowns"] is False
    assert failure["privacy_field_leaked"] is False
    assert obs["partial_fields_explicit_null"] is True
    assert obs["live_pass"] is False


def test_t02_005_replay_platform_limits_and_transient_bounded_retries() -> None:
    """TESTS-T02-005: unsupported platforms marked not_a_live_pass; transient timeouts bounded."""
    case = ACCEPTANCE_BY_ID["TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-BOUNDED-RETRIES"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert case["classification"] == "boundary"
    _assert_separate_case_outcomes(case)

    supported = set(pre["supported_platforms"])
    assert supported == set(FIXTURE["platforms"]) == {"linux", "macos"}
    unsupported_entry = FIXTURE["unsupported_platforms_or_permissions"][
        "unsupported_platform_windows_mobile"
    ]
    assert set(pre["unsupported_platforms"]) == set(unsupported_entry["unsupported_platforms"])
    for platform in pre["unsupported_platforms"]:
        assert platform not in supported
    assert unsupported_entry["disposition"] == exp["unsupported_platform_disposition"]
    assert unsupported_entry["not_a_live_pass"] is True

    policy = pre["retry_policy"]
    with _OfflineGuard():
        transport = _ScriptedLoopbackTransport(pre["scripted_steps"], FIXTURE["fake_replies"])
        client = RPC_MOD.BoincRpcClient(transport)

        retries = 0
        reply = None
        last_classification = None
        last_error = None
        for attempt in range(policy["max_attempts"]):
            try:
                reply = client.rpc("get_host_info")
                break
            except RPC_MOD.RpcClientError as err:
                last_error = err
                last_classification = ERRORS_MOD.classify_error(err, policy=policy)
                assert last_classification.category == exp["classification_category"]
                assert last_classification.retryable is exp["retryable"]
                assert (
                    ERRORS_MOD.retry_allowed(
                        last_classification, attempt=attempt, op_name="get_host_info"
                    )
                    is exp["retry_allowed_at_attempt_0_to_2"]
                )
                retries += 1

        assert reply is not None
        assert retries == exp["retries_used"] == 2
        assert transport.op_log == exp["expected_op_log"]
        _assert_no_work(FIXTURE, transport.op_log)

        assert last_classification is not None and last_error is not None
        assert (
            ERRORS_MOD.retry_allowed(
                last_classification, attempt=policy["max_attempts"], op_name="get_host_info"
            )
            is exp["retry_allowed_at_attempt_3"]
            is False
        )

        # Exhausted retry boundary: 3 consecutive timeouts yield no reply and refuse attempt 3.
        exhausted_transport = _ScriptedLoopbackTransport(
            ["read_timeout", "read_timeout", "read_timeout"], FIXTURE["fake_replies"]
        )
        exhausted_client = RPC_MOD.BoincRpcClient(exhausted_transport)
        exhausted_attempts = 0
        for attempt in range(policy["max_attempts"]):
            with pytest.raises(RPC_MOD.RpcClientError) as exc_info:
                exhausted_client.rpc("get_host_info")
            exhausted_class = ERRORS_MOD.classify_error(exc_info.value, policy=policy)
            assert ERRORS_MOD.retry_allowed(exhausted_class, attempt=attempt, op_name="get_host_info")
            exhausted_attempts += 1
        assert exhausted_attempts == policy["max_attempts"]
        assert not ERRORS_MOD.retry_allowed(
            exhausted_class, attempt=policy["max_attempts"], op_name="get_host_info"
        )
        _assert_no_work(FIXTURE, exhausted_transport.op_log)

        backoffs = [
            ERRORS_MOD.compute_backoff(
                attempt,
                base_delay_seconds=policy["base_delay_seconds"],
                max_delay_seconds=policy["max_delay_seconds"],
            )
            for attempt in pre["backoff_attempts"]
        ]
        assert backoffs == exp["expected_backoff_seconds"]

        env = ERRORS_MOD.build_error_envelope(
            source_id="synthetic-boinc-01",
            source_record_id="src-retry-001",
            collector_version="0.1.0-synthetic",
            observed_at="2026-01-15T12:00:00+00:00",
            error=last_error,
            raw_payload=FIXTURE["fake_replies"]["get_host_info_full"],
        )
        assert env.quality_state == exp["error_envelope_quality_state"] == "partial"
        assert env.payload == exp["error_envelope_payload"] == "[REDACTED]"
        assert ERRORS_MOD.envelope_contains_raw_material(env) is exp["error_envelope_leaks_raw"]

    assert failure["transient_failures_observed"] == 2
    assert failure["bounded_retry_exhausted_refused"] is True
    assert failure["unsupported_platform_refused"] is True
    assert obs["bounded_retries_verified"] is True
    assert obs["live_pass"] is False


# ------------------------------------------------------------------ negative replays


def test_t02_006_replay_auth_denial_permanent_never_retried() -> None:
    """TESTS-T02-006: unauthorized reply and missing nonce fail closed (403) with zero retries."""
    case = ACCEPTANCE_BY_ID["TESTS-T02-006-AUTH-DENIAL-PERMANENT-NEVER-RETRIED"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert case["classification"] == "negative"
    _assert_separate_case_outcomes(case)

    denial_entry = FIXTURE["unsupported_platforms_or_permissions"][
        "permission_denied_unauthorized_reply"
    ]
    assert denial_entry["disposition"] == exp["disposition"] == "permission_denied"
    assert denial_entry["retryable"] is exp["retryable"] is False
    assert denial_entry["fail_closed"] is True
    assert denial_entry["not_a_live_pass"] is True

    with _OfflineGuard():
        for item in pre["denial_scenarios"]:
            transport = _ScriptedLoopbackTransport([item["reply_key"]], FIXTURE["fake_replies"])
            client = RPC_MOD.BoincRpcClient(transport)
            with pytest.raises(RPC_MOD.RpcClientError) as exc_info:
                if item["op"] == "auth1":
                    client.authorize(lambda nonce: f"test-placeholder:{nonce}")
                else:
                    client.rpc(item["op"])

            err = exc_info.value
            assert err.disposition == exp["disposition"]
            assert err.http_status == exp["http_status"] == 403
            assert err.audit_reason == item["expected_audit_reason"]

            classification = ERRORS_MOD.classify_error(err)
            assert classification.category == exp["category"] == "auth_rejected"
            assert classification.retryable is exp["retryable"] is False
            assert classification.max_attempts == exp["max_attempts"] == 1
            assert (
                ERRORS_MOD.retry_allowed(classification, attempt=0, op_name="get_host_info")
                is exp["retry_allowed_attempt_0"]
                is False
            )

            env = ERRORS_MOD.build_error_envelope(
                source_id="synthetic-boinc-01",
                source_record_id=f"src-{item['scenario']}",
                collector_version="0.1.0-synthetic",
                observed_at="2026-01-15T12:00:00+00:00",
                error=err,
                raw_payload=FIXTURE["fake_replies"][item["reply_key"]],
            )
            assert env.quality_state == exp["error_envelope_quality_state"] == "error"
            assert env.payload == exp["error_envelope_payload"] == "[REDACTED]"
            assert "<boinc_gui_rpc_reply" not in (env.payload or "")
            if item["scenario"] == "unauthorized_reply":
                assert ERRORS_MOD.envelope_contains_raw_material(env) is exp["error_envelope_leaks_raw"]
            assert transport.op_log == [item["op"]]
            _assert_no_work(FIXTURE, transport.op_log)

    assert failure["rejected"] is True
    assert failure["permanent"] is True
    assert failure["retried"] is False
    assert obs["denial_permanent_not_retried"] is True
    assert obs["live_pass"] is False


def test_t02_007_replay_no_work_mutating_and_forbidden_daemon_actions_refused() -> None:
    """TESTS-T02-007: all 15 mutating RPCs, no-work words, daemon actions, and sync ops refuse pre-wire."""
    case = ACCEPTANCE_BY_ID["TESTS-T02-007-NO-WORK-MUTATING-AND-FORBIDDEN-DAEMON-ACTIONS-REFUSED"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert case["classification"] == "negative"
    _assert_separate_case_outcomes(case)

    assert pre["compute_opt_in_granted"] is False
    assert exp["compute_participation_permitted"] is False
    assert set(pre["forbidden_rpcs_tested"]) == RPC_MOD.MUTATING_RPCS
    assert len(pre["forbidden_rpcs_tested"]) == 15

    with _OfflineGuard():
        transport = _ScriptedLoopbackTransport([], FIXTURE["fake_replies"])
        client = RPC_MOD.BoincRpcClient(transport)
        transient_class = ERRORS_MOD.classify_error(
            RPC_MOD.RpcClientError("timeout", "read_timeout")
        )

        for forbidden_op in sorted(set(pre["forbidden_rpcs_tested"]) | set(pre["no_work_words"])):
            with pytest.raises(RPC_MOD.RpcClientError) as exc_info:
                client.rpc(forbidden_op)
            err = exc_info.value
            assert err.disposition == exp["disposition"] == "forbidden_runtime_action"
            assert err.http_status == exp["http_status"] == 403
            classification = ERRORS_MOD.classify_error(err)
            assert classification.category == exp["category"] == "unsupported_opcode"
            assert classification.retryable is exp["retryable"] is False
            assert (
                ERRORS_MOD.retry_allowed(transient_class, attempt=0, op_name=forbidden_op)
                is exp["retry_allowed_for_all_forbidden"]
                is False
            )

        for action in pre["forbidden_daemon_actions"]:
            assert action in ERRORS_MOD.FORBIDDEN_DAEMON_ACTIONS
            assert (
                ERRORS_MOD.retry_allowed(transient_class, attempt=0, op_name=action)
                is exp["retry_allowed_for_all_forbidden"]
                is False
            )

        for sync_op in pre["forbidden_sync_operations"]:
            assert sync_op in SYNC_MOD.FORBIDDEN_OPERATIONS
            assert (
                ERRORS_MOD.retry_allowed(transient_class, attempt=0, op_name=sync_op)
                is exp["retry_allowed_for_all_forbidden"]
                is False
            )

        assert transport.op_log == exp["outbound_op_log"] == []
        assert transport.raw_frames_sent == []
        assert transport.connected_endpoints == []

    assert failure["rejected"] is True
    assert failure["rejected_pre_wire"] is True
    assert failure["outbound_frames"] == 0
    assert obs["zero_work_enforced"] is True
    assert obs["live_pass"] is False


def test_t02_008_replay_non_loopback_malformed_and_conflict_replay_rejected() -> None:
    """TESTS-T02-008: non-loopback, wrong version, malformed/DTD/truncated/oversized, conflict, cross-tenant."""
    case = ACCEPTANCE_BY_ID["TESTS-T02-008-NON-LOOPBACK-MALFORMED-AND-CONFLICT-REPLAY-REJECTED"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert case["classification"] == "negative"
    _assert_separate_case_outcomes(case)

    with _OfflineGuard():
        # 1. Non-loopback endpoint fails closed pre-wire; allowed loopback hosts succeed.
        transport = _ScriptedLoopbackTransport([], FIXTURE["fake_replies"])
        with pytest.raises(RPC_MOD.RpcClientError) as host_exc:
            RPC_MOD.BoincRpcClient(transport, host=pre["non_loopback_host"])
        assert host_exc.value.disposition == exp["non_loopback_disposition"] == "unsupported_transport"
        assert not ERRORS_MOD.classify_error(host_exc.value).retryable
        assert transport.connected_endpoints == []
        assert transport.raw_frames_sent == []

        for loopback_host in FIXTURE["preconditions"]["allowed_loopback_hosts"]:
            loop_transport = _ScriptedLoopbackTransport(
                ["get_host_info_full"], FIXTURE["fake_replies"]
            )
            loop_client = RPC_MOD.BoincRpcClient(loop_transport, host=loopback_host)
            loop_reply = loop_client.rpc("get_host_info")
            assert loop_reply.root_tag == RPC_MOD.REPLY_WRAPPER
            assert loop_reply.fields["os_name"] == "Linux"
            assert loop_transport.connected_endpoints == [(loopback_host, RPC_MOD.DEFAULT_PORT)]

        # 2. Wrong client version fails closed.
        client_ver = RPC_MOD.BoincRpcClient(
            _ScriptedLoopbackTransport([pre["wrong_version_reply_key"]], FIXTURE["fake_replies"])
        )
        state_reply = client_ver.rpc("get_state")
        with pytest.raises(RPC_MOD.RpcClientError) as ver_exc:
            client_ver.extract_client_version(state_reply)
        assert ver_exc.value.disposition == exp["wrong_version_disposition"] == "unsupported_version"
        assert not ERRORS_MOD.classify_error(ver_exc.value).retryable

        # 3. Malformed XML, DTD injection, truncated frame (no ETX), and oversized reply fail closed.
        frame_variants = (
            (pre["malformed_reply_key"], exp["malformed_xml_disposition"]),
            (pre["dtd_reply_key"], exp["dtd_disposition"]),
            ("reply_without_etx", exp["truncated_frame_disposition"]),
            ("reply_over_max_bytes", exp["oversized_reply_disposition"]),
        )
        for step, expected_disp in frame_variants:
            client = RPC_MOD.BoincRpcClient(
                _ScriptedLoopbackTransport([step], FIXTURE["fake_replies"]),
                max_reply_bytes=pre["max_reply_bytes"],
            )
            with pytest.raises(RPC_MOD.RpcClientError) as frame_exc:
                client.rpc("get_host_info")
            assert frame_exc.value.disposition == expected_disp
            assert not ERRORS_MOD.classify_error(frame_exc.value).retryable

        # 4. Conflicting idempotency-key reuse lands in conflicts bucket without overwriting.
        case1 = ACCEPTANCE_BY_ID["TESTS-T02-001-HAPPY-INVENTORY-NORMALIZED-AND-DIGESTS"]
        ctx1 = case1["input_preconditions"]["context"]
        env1 = OBS_NORM_MOD.normalize_observation(
            FIXTURE["fake_replies"]["get_host_info_full"], ctx1
        )
        env_conflict = OBS_NORM_MOD.normalize_observation(
            FIXTURE["fake_replies"]["get_host_info_partial"],
            {**ctx1, "observation_id": "33333333-3333-4333-8333-333333333399"},
        )
        assert env1["idempotency_key"] == env_conflict["idempotency_key"]
        batch = ENVELOPE_MOD.ingest_batch([env1, copy.deepcopy(env1), env_conflict])
        assert batch["accepted"] == [env1["observation_id"]]
        assert batch["duplicates"] == [env1["observation_id"]]
        assert batch[exp["conflicting_idempotency_bucket"]] == [env_conflict["observation_id"]]

        # 5. Cross-tenant or unauthorized-role raw evidence read fails closed.
        store = PROV_MOD.ProvenanceStore()
        tenant_id = ctx1["tenant_id"]
        perm = {
            "tenant_id": tenant_id,
            "purpose": "passive_discovery",
            "allowed_roles": ["auditor"],
        }
        raw_ref = store.put_raw(
            tenant_id,
            ctx1["source_id"],
            ctx1["source_record_id"],
            {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
            FIXTURE["fake_replies"]["get_host_info_full"].encode("utf-8"),
            perm,
            True,
        )
        with pytest.raises(PROV_MOD.EvidenceInaccessible) as cross_exc:
            store.get_raw(pre["cross_tenant_id"], "auditor", raw_ref["blob_id"])
        assert type(cross_exc.value).__name__ == exp["cross_tenant_raw_access_error"]

        with pytest.raises(PROV_MOD.EvidenceInaccessible) as role_exc:
            store.get_raw(tenant_id, pre["unauthorized_role"], raw_ref["blob_id"])
        assert type(role_exc.value).__name__ == exp["cross_tenant_raw_access_error"]

    assert exp["all_permanent_non_retryable"] is True
    assert failure["rejected"] is True
    assert failure["permanent"] is True
    assert failure["fail_closed"] is True
    assert obs["fail_closed_boundaries_verified"] is True
    assert obs["live_pass"] is False


# ------------------------------------------------------------------ positive parity & T01 legacy replay


def test_positive_control_cases_and_stable_replay_parity() -> None:
    """TESTS-T02-001..003 replay cleanly under OfflineGuard with live_pass=False."""
    with _OfflineGuard():
        # TESTS-T02-001: happy inventory + digests + non-overwriting attribution.
        c1 = ACCEPTANCE_BY_ID["TESTS-T02-001-HAPPY-INVENTORY-NORMALIZED-AND-DIGESTS"]
        pre1 = c1["input_preconditions"]
        exp1 = c1["expected_outcome"]
        ctx1 = pre1["context"]
        t1 = _ScriptedLoopbackTransport(
            [
                "auth1_nonce",
                "auth2_authorized",
                "get_state",
                "get_host_info_full",
                "get_cc_status",
                "get_disk_usage",
            ],
            FIXTURE["fake_replies"],
        )
        client1 = RPC_MOD.BoincRpcClient(t1, host=pre1["host"], port=pre1["port"])
        assert client1.authorize(lambda nonce: f"{pre1['auth_hash_placeholder']}:{nonce}") is exp1["authorized"]
        assert client1.extract_client_version(client1.rpc("get_state")) == exp1["client_version"]
        host_reply = client1.rpc("get_host_info")
        _ = client1.rpc("get_cc_status")
        _ = client1.rpc("get_disk_usage")

        env1 = OBS_NORM_MOD.normalize_observation(host_reply.raw, ctx1)
        assert ENVELOPE_MOD.schema_errors(env1) == exp1["schema_errors"]
        assert ENVELOPE_MOD.semantic_errors(env1) == exp1["semantic_errors"]
        assert env1["quality"]["state"] == exp1["quality_state"]
        assert env1["idempotency_key"] == exp1["expected_idempotency_key"]

        attr1 = ATTR_MOD.attribute_boinc(
            host_reply.raw,
            tenant_id=ctx1["tenant_id"],
            source_id=ctx1["source_id"],
            source_record_id=ctx1["source_record_id"],
            read_method="get_host_info",
        )
        assert attr1["raw_digest"] == exp1["expected_raw_digest"]
        assert attr1["projection_digest"] == exp1["expected_projection_digest"]
        assert attr1["match_id"] == exp1["expected_match_id"]
        assert t1.op_log == exp1["expected_op_log"]
        _assert_no_work(FIXTURE, t1.op_log)

        # TESTS-T02-002: isolated queue replay, consent skip, batch bound, checkpoint restore.
        c2 = ACCEPTANCE_BY_ID["TESTS-T02-002-ISOLATED-QUEUE-REPLAY-IDEMPOTENT-AND-CONSENT"]
        pre2 = c2["input_preconditions"]
        exp2 = c2["expected_outcome"]
        cp = SYNC_MOD.SyncCheckpoint(namespace=pre2["namespace"])
        p1 = SYNC_MOD.sync_observations(
            pre2["observations"], checkpoint=cp, consent=pre2["consent"], max_batch=pre2["max_batch"]
        )
        assert list(p1.synced) == exp2["first_pass"]["synced"]
        assert list(p1.skipped) == exp2["first_pass"]["skipped"]
        assert list(p1.duplicates) == exp2["first_pass"]["duplicates"]
        assert p1.bounded is exp2["first_pass"]["bounded"]
        assert list(p1.contacted_projects) == []

        restored = SYNC_MOD.SyncCheckpoint.restore(cp.snapshot())
        p2 = SYNC_MOD.sync_observations(pre2["observations"], checkpoint=restored, consent=pre2["consent"])
        assert list(p2.synced) == exp2["replay_pass_unbounded"]["synced"]
        assert list(p2.duplicates) == exp2["replay_pass_unbounded"]["duplicates"]
        p3 = SYNC_MOD.sync_observations(pre2["observations"], checkpoint=restored, consent=pre2["consent"])
        assert list(p3.synced) == exp2["third_pass_idempotent"]["synced"]
        assert list(p3.duplicates) == exp2["third_pass_idempotent"]["duplicates"]

        # TESTS-T02-003: stable deterministic replay across independent runs.
        c3 = ACCEPTANCE_BY_ID["TESTS-T02-003-STABLE-REPLAY-DETERMINISTIC-OFFLINE-CI"]
        pre3 = c3["input_preconditions"]
        exp3 = c3["expected_outcome"]
        ctx3 = pre3["context"]
        replays = []
        for _ in range(pre3["replay_runs"]):
            tr = _ScriptedLoopbackTransport([pre3["reply_key"]], FIXTURE["fake_replies"])
            cl = RPC_MOD.BoincRpcClient(tr)
            rp = cl.rpc("get_host_info")
            ev = OBS_NORM_MOD.normalize_observation(rp.raw, ctx3)
            at = ATTR_MOD.attribute_boinc(
                rp.raw,
                tenant_id=ctx3["tenant_id"],
                source_id=ctx3["source_id"],
                source_record_id=ctx3["source_record_id"],
                read_method="get_host_info",
            )
            replays.append((ev, at))
            _assert_no_work(FIXTURE, tr.op_log)

        for ev, at in replays:
            assert ev == replays[0][0]
            assert at == replays[0][1]
        assert replays[0][1]["raw_digest"] == exp3["raw_digest"]
        assert replays[0][1]["projection_digest"] == exp3["projection_digest"]
        assert replays[0][0]["idempotency_key"] == exp3["idempotency_key"]


def test_legacy_t01_integration_fixture_negative_and_boundary_replay() -> None:
    """Replay legacy T01 scenarios in boinc-integration.json against real BOINC modules."""
    scenarios = {s["case_id"]: s for s in LEGACY_T01_FIXTURE["scenarios"]}
    t01_replies = {
        "get_host_info": LEGACY_T01_FIXTURE["fake_replies"]["host_info_partial"],
        "unauthorized_reply": FIXTURE["fake_replies"]["unauthorized"],
    }

    with _OfflineGuard():
        # T01 auth denial negative scenario.
        denial = scenarios["integration_auth_denial_permanent"]
        tr_deny = _ScriptedLoopbackTransport(denial["script"], t01_replies)
        cl_deny = RPC_MOD.BoincRpcClient(tr_deny)
        with pytest.raises(RPC_MOD.RpcClientError) as deny_exc:
            cl_deny.rpc("get_host_info")
        cls_deny = ERRORS_MOD.classify_error(deny_exc.value)
        assert cls_deny.disposition == denial["expected"]["disposition"]
        assert cls_deny.retryable is denial["expected"]["retryable"] is False
        assert not ERRORS_MOD.retry_allowed(cls_deny, attempt=0, op_name="get_host_info")

        # T01 transient timeout bounded retry scenario.
        retry_case = scenarios["integration_transient_timeout_bounded_retry"]
        tr_retry = _ScriptedLoopbackTransport(retry_case["script"], t01_replies)
        cl_retry = RPC_MOD.BoincRpcClient(tr_retry)
        retries = 0
        reply = None
        for attempt in range(3):
            try:
                reply = cl_retry.rpc("get_host_info")
                break
            except RPC_MOD.RpcClientError as err:
                cls_retry = ERRORS_MOD.classify_error(err)
                assert cls_retry.retryable is True
                assert ERRORS_MOD.retry_allowed(cls_retry, attempt=attempt, op_name="get_host_info")
                retries += 1
        assert reply is not None
        assert retries == retry_case["expected"]["retries_used"] == 2
        _assert_no_work(LEGACY_T01_FIXTURE, tr_retry.op_log)
        host_meta = HOST_NORM_MOD.normalize_host_info(reply.raw)
        assert host_meta.claim("os_version").value is None
        assert host_meta.claim("cpu_vendor").value == "GenuineIntel"
