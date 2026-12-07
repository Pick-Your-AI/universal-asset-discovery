"""Offline contract tests for UAD-E04-WP16-T02 (#379) and UAD-E04-WP16-T02-ST01 (#403).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/tests.json`` against the BOINC integration testing
contract (``docs/planning/e04/tests.md``, ``docs/planning/e04/test_boinc_integration_contract.py``,
``docs/architecture/three-collections.md``, and the composed BOINC adapter modules):
- ``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``
- ``collectors/boinc/error-handling/boinc_errors.py``
- ``collectors/boinc/host-metadata-collection/normalize.py``
- ``collectors/boinc/observation-normalization/boinc_normalize.py``
- ``collectors/boinc/source-attribution/boinc_attribution.py``
- ``collectors/boinc/synchronization/boinc_sync.py``
- ``schemas/observations/observation-envelope/observation_envelope.py``
- ``packages/uad_provenance/source_provenance.py``

Verifies:
- Synthetic-only preconditions, platform limits (``linux``, ``macos``), zero
  credentials or real device/user telemetry, explicit ``live_pass=False`` /
  ``not_a_live_pass=True``, and PostgreSQL three-collections separation
  (``user_data``, ``hardware_catalog``, ``software_catalog``) with separate
  compute opt-in
- ST01 separated ``input_preconditions``, ``expected_outcome``, ``failure_state``,
  and ``observed_outcome`` across all 8 positive, boundary, and negative cases
  (``TESTS-T02-001`` through ``TESTS-T02-008``):
  * Happy inventory with auth1/auth2 + allowlisted reads, v2 observation
    normalization, deterministic digests, attribution merge, and no-work log
  * Isolated queue replay: idempotency, opt-out skip before upload, batch bounds
  * Stable deterministic replay across offline CI runs
  * Partial host fields with explicit ``None``, redacted sentinels, privacy-gated
    field exclusion, and nullable ``observed_at`` clock
  * Platform limits and bounded transient timeout retries with redacted errors
  * Permanent auth denial (never retried)
  * No-work negative assertion: all 15 mutating RPCs, forbidden daemon actions,
    and forbidden sync ops refused pre-wire with zero outbound frames
  * Fail-closed non-loopback host, malformed/DTD/truncated/oversized frames,
    wrong version, conflicting idempotency reuse, and cross-tenant raw access

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "tests.json"
INTEGRATION_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-integration.json"
)
TESTS_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "tests.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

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


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# Register canonical flat names expected by internal sibling imports before loading.
rpc_mod = _load_module("boinc_rpc_client", RPC_MOD_PATH)
errors_mod = _load_module("boinc_errors", ERRORS_MOD_PATH)
host_norm_mod = _load_module("normalize", HOST_NORM_MOD_PATH)
obs_norm_mod = _load_module("boinc_normalize", OBS_NORM_MOD_PATH)
attr_mod = _load_module("boinc_attribution", ATTR_MOD_PATH)
sync_mod = _load_module("boinc_sync", SYNC_MOD_PATH)
envelope_mod = _load_module("observation_envelope", ENVELOPE_MOD_PATH)
prov_mod = _load_module("uad_e04_wp16_source_provenance", PROV_MOD_PATH)

EXPECTED_CASE_IDS = (
    "TESTS-T02-001-HAPPY-INVENTORY-NORMALIZED-AND-DIGESTS",
    "TESTS-T02-002-ISOLATED-QUEUE-REPLAY-IDEMPOTENT-AND-CONSENT",
    "TESTS-T02-003-STABLE-REPLAY-DETERMINISTIC-OFFLINE-CI",
    "TESTS-T02-004-PARTIAL-HOST-FIELDS-EXPLICIT-UNKNOWN",
    "TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-BOUNDED-RETRIES",
    "TESTS-T02-006-AUTH-DENIAL-PERMANENT-NEVER-RETRIED",
    "TESTS-T02-007-NO-WORK-MUTATING-AND-FORBIDDEN-DAEMON-ACTIONS-REFUSED",
    "TESTS-T02-008-NON-LOOPBACK-MALFORMED-AND-CONFLICT-REPLAY-REJECTED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})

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


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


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


def _frame(xml: str) -> bytes:
    return (xml + rpc_mod.FRAME_DELIMITER).encode("utf-8")


class ScriptedLoopbackTransport:
    """Offline loopback transport replaying synthetic fixture frames and logging ops."""

    def __init__(self, script: list[Any], fake_replies: dict[str, str]) -> None:
        self._script = list(script)
        self._fake_replies = fake_replies
        self.op_log: list[str] = []
        self.connected_endpoints: list[tuple[str, int]] = []

    def connect(self, host: str, port: int) -> None:
        assert host in rpc_mod.LOOPBACK_HOSTS
        self.connected_endpoints.append((host, port))
        if self._script and self._script[0] == "connect_refused":
            self._script.pop(0)
            raise ConnectionRefusedError("synthetic connect refused")

    def send(self, frame: bytes) -> None:
        text = frame.decode("utf-8")
        for op in sorted(rpc_mod.ALLOWED_RPC_OPS | set(rpc_mod.AUTH_OPS)):
            if f"<{op}" in text:
                self.op_log.append(op)
                return
        raise AssertionError(f"unexpected outbound frame: {text!r}")

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        step = self._script.pop(0)
        if isinstance(step, bytes):
            return step
        if step == "read_timeout":
            raise TimeoutError("synthetic timeout")
        if step == "reply_without_etx":
            return b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply"
        if step == "reply_over_max_bytes":
            return _frame("<boinc_gui_rpc_reply><host_info>" + ("x" * 256) + "</host_info></boinc_gui_rpc_reply>")
        if step in self._fake_replies:
            return _frame(self._fake_replies[step])
        raise AssertionError(f"unscripted step {step!r}")


def _assert_no_work(fixture: dict[str, Any], op_log: list[str]) -> None:
    allowed = set(fixture["allowed_ops"])
    forbidden = fixture["no_work_assertion"]["forbidden_anywhere"]
    for op in op_log:
        assert op in allowed, f"non-allowlisted op logged: {op}"
        assert not any(word in op for word in forbidden), f"forbidden word in op: {op}"


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        INTEGRATION_FIXTURE_PATH,
        TESTS_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        RPC_MOD_PATH,
        ERRORS_MOD_PATH,
        HOST_NORM_MOD_PATH,
        OBS_NORM_MOD_PATH,
        ATTR_MOD_PATH,
        SYNC_MOD_PATH,
        ENVELOPE_MOD_PATH,
        PROV_MOD_PATH,
    ):
        assert path.is_file(), f"missing required file: {path}"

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
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    rpc_mod.check_fixture_metadata(fixture)
    assert fixture["fixture_id"] == "uad.e04.tests.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP16-T02"
    assert fixture["issue"] == 379
    assert fixture["parent"] == {"id": "UAD-E04-WP16", "issue": 128, "spec_issue": 378}
    assert fixture["subtask"] == {"id": "UAD-E04-WP16-T02-ST01", "issue": 403}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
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

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["source_payload_lineage_preserved"] is True
    assert constraints["unverified_fields_explicit"] is True
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    )


def test_parity_with_tests_doc_t01_fixture_and_three_collections() -> None:
    fixture = _load_fixture()
    t01_fixture = json.loads(INTEGRATION_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["platforms"] == t01_fixture["platforms"] == ["linux", "macos"]
    assert fixture["allowed_ops"] == t01_fixture["allowed_ops"]
    assert set(fixture["allowed_ops"]) == (rpc_mod.ALLOWED_RPC_OPS | set(rpc_mod.AUTH_OPS))
    assert (
        fixture["no_work_assertion"]["forbidden_anywhere"]
        == t01_fixture["no_work_assertion"]["forbidden_anywhere"]
    )
    assert (
        set(fixture["no_work_assertion"]["forbidden_daemon_actions"])
        == errors_mod.FORBIDDEN_DAEMON_ACTIONS
    )
    assert (
        set(fixture["no_work_assertion"]["forbidden_sync_operations"])
        == sync_mod.FORBIDDEN_OPERATIONS
    )

    doc = TESTS_DOC_PATH.read_text(encoding="utf-8")
    for op in fixture["allowed_ops"]:
        assert op in doc
    for word in fixture["no_work_assertion"]["forbidden_anywhere"]:
        assert word in doc

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections


def test_client_module_imports_no_network_stack() -> None:
    assert "socket" not in vars(rpc_mod)
    assert "urllib" not in vars(rpc_mod)


# ------------------------------------------------------------------ ST01 acceptance structure


def test_acceptance_cases_and_evidence_record_outcomes_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(case["case_id"] for case in cases) == EXPECTED_CASE_IDS
    assert {case["classification"] for case in cases} == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict), f"{case['case_id']} missing {section}"
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["input_preconditions"]["live_operations"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["boinc_client_command_runs"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E04-WP16-T02"
    assert evidence["issue"] == 379
    assert evidence["subtask"] == {"id": "UAD-E04-WP16-T02-ST01", "issue": 403}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["boinc_client_command_runs"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = evidence["case_observations"]
    assert len(observations) == len(cases)
    for case, obs in zip(cases, observations, strict=True):
        assert obs["case_id"] == case["case_id"]
        assert obs["classification"] == case["classification"]
        assert _resolve_ref(fixture, obs["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"]
        assert obs["observed_outcome"] == case["observed_outcome"]


# ------------------------------------------------------------------ positive cases


def test_tests_t02_001_happy_inventory_normalized_and_digests() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TESTS-T02-001-HAPPY-INVENTORY-NORMALIZED-AND-DIGESTS")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ctx = pre["context"]

    assert pre["platform"] in fixture["platforms"]
    script = [
        "auth1_nonce",
        "auth2_authorized",
        "get_state",
        "get_host_info_full",
        "get_cc_status",
        "get_disk_usage",
    ]
    transport = ScriptedLoopbackTransport(script, fixture["fake_replies"])
    client = rpc_mod.BoincRpcClient(transport, host=pre["host"], port=pre["port"])

    authorized = client.authorize(lambda nonce: f"{pre['auth_hash_placeholder']}:{nonce}")
    assert authorized is exp["authorized"]

    state_reply = client.rpc("get_state")
    assert client.extract_client_version(state_reply) == exp["client_version"]

    host_reply = client.rpc("get_host_info")
    cc_reply = client.rpc("get_cc_status")
    disk_reply = client.rpc("get_disk_usage")
    assert cc_reply.fields["task_mode"] == "2"
    assert disk_reply.fields["d_total"] == "1099511627776"

    envelope = obs_norm_mod.normalize_observation(host_reply.raw, ctx)
    assert envelope_mod.schema_errors(envelope) == exp["schema_errors"]
    assert envelope_mod.semantic_errors(envelope) == exp["semantic_errors"]
    assert envelope["quality"]["state"] == exp["quality_state"]
    assert envelope["idempotency_key"] == exp["expected_idempotency_key"]
    assert envelope["consent"]["purpose"] == "passive_discovery"

    attribution = attr_mod.attribute_boinc(
        host_reply.raw,
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method="get_host_info",
    )
    assert attribution["raw_digest"] == exp["expected_raw_digest"]
    assert attribution["projection_digest"] == exp["expected_projection_digest"]
    assert attribution["match_id"] == exp["expected_match_id"]
    assert attribution["confidence"] == exp["confidence"]

    merged = attr_mod.merge_attribution(envelope, attribution)
    assert merged["normalized_value"]["attribution"] == attribution
    # Non-overwriting merge_attribution preserves the first attribution.
    merged_twice = attr_mod.merge_attribution(merged, {"raw_digest": "sha256:" + ("0" * 64)})
    assert merged_twice["normalized_value"]["attribution"] == attribution

    assert transport.op_log == exp["expected_op_log"]
    _assert_no_work(fixture, transport.op_log)


def test_tests_t02_002_isolated_queue_replay_idempotent_and_consent() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TESTS-T02-002-ISOLATED-QUEUE-REPLAY-IDEMPOTENT-AND-CONSENT")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    checkpoint = sync_mod.SyncCheckpoint(namespace=pre["namespace"])
    first = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=checkpoint,
        consent=pre["consent"],
        max_batch=pre["max_batch"],
    )
    assert list(first.synced) == exp["first_pass"]["synced"]
    assert list(first.skipped) == exp["first_pass"]["skipped"]
    assert list(first.duplicates) == exp["first_pass"]["duplicates"]
    assert first.bounded is exp["first_pass"]["bounded"]
    assert list(first.contacted_projects) == exp["first_pass"]["contacted_projects"]

    # Restore from snapshot to prove isolated checkpoint replay persistence.
    restored = sync_mod.SyncCheckpoint.restore(checkpoint.snapshot())
    second = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=restored,
        consent=pre["consent"],
    )
    assert list(second.synced) == exp["replay_pass_unbounded"]["synced"]
    assert list(second.skipped) == exp["replay_pass_unbounded"]["skipped"]
    assert list(second.duplicates) == exp["replay_pass_unbounded"]["duplicates"]
    assert second.bounded is exp["replay_pass_unbounded"]["bounded"]
    assert list(second.contacted_projects) == exp["replay_pass_unbounded"]["contacted_projects"]

    third = sync_mod.sync_observations(
        pre["observations"],
        checkpoint=restored,
        consent=pre["consent"],
    )
    assert list(third.synced) == exp["third_pass_idempotent"]["synced"]
    assert list(third.skipped) == exp["third_pass_idempotent"]["skipped"]
    assert list(third.duplicates) == exp["third_pass_idempotent"]["duplicates"]
    assert third.bounded is exp["third_pass_idempotent"]["bounded"]
    assert list(third.contacted_projects) == exp["third_pass_idempotent"]["contacted_projects"]


def test_tests_t02_003_stable_replay_deterministic_offline_ci() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TESTS-T02-003-STABLE-REPLAY-DETERMINISTIC-OFFLINE-CI")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ctx = pre["context"]

    assert pre["platform"] in fixture["platforms"]
    runs = []
    for _ in range(pre["replay_runs"]):
        transport = ScriptedLoopbackTransport([pre["reply_key"]], fixture["fake_replies"])
        client = rpc_mod.BoincRpcClient(transport)
        reply = client.rpc("get_host_info")
        envelope = obs_norm_mod.normalize_observation(reply.raw, ctx)
        attribution = attr_mod.attribute_boinc(
            reply.raw,
            tenant_id=ctx["tenant_id"],
            source_id=ctx["source_id"],
            source_record_id=ctx["source_record_id"],
            read_method="get_host_info",
        )
        runs.append((envelope, attribution))
        _assert_no_work(fixture, transport.op_log)

    first_env, first_attr = runs[0]
    assert first_attr["raw_digest"] == exp["raw_digest"]
    assert first_attr["projection_digest"] == exp["projection_digest"]
    assert first_attr["match_id"] == exp["match_id"]
    assert first_env["idempotency_key"] == exp["idempotency_key"]

    for env, attr in runs[1:]:
        assert (env == first_env) is exp["envelopes_equal_across_runs"]
        assert (attr == first_attr) is exp["digests_equal_across_runs"]


# ------------------------------------------------------------------ boundary cases


def test_tests_t02_004_partial_host_fields_explicit_unknown() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TESTS-T02-004-PARTIAL-HOST-FIELDS-EXPLICIT-UNKNOWN")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ctx = pre["context"]

    assert pre["platform"] in fixture["platforms"]
    transport = ScriptedLoopbackTransport([pre["reply_key"]], fixture["fake_replies"])
    client = rpc_mod.BoincRpcClient(transport)
    reply = client.rpc("get_host_info")

    host_meta = host_norm_mod.normalize_host_info(reply.raw)
    assert list(host_meta.excluded_fields) == exp["excluded_privacy_fields"]
    assert list(host_meta.redacted_fields) == exp["redacted_fields"]

    for field, value in exp["present_claims"].items():
        claim = host_meta.claim(field)
        assert claim is not None and claim.value == value

    for field in exp["null_claims"]:
        claim = host_meta.claim(field)
        assert claim is not None and claim.value is None

    envelope = obs_norm_mod.normalize_observation(reply.raw, ctx)
    assert envelope_mod.validate(envelope) == []
    assert envelope["quality"]["state"] == exp["envelope_quality_state"]
    assert (envelope["observed_at"] is None) is exp["observed_at_null"]
    assert envelope["idempotency_key"] == exp["expected_idempotency_key"]

    attribution = attr_mod.attribute_boinc(
        reply.raw,
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method="get_host_info",
    )
    assert attribution["raw_digest"] == exp["expected_raw_digest"]
    assert attribution["projection_digest"] == exp["expected_projection_digest"]
    assert attribution["match_id"] == exp["expected_match_id"]

    rendered = json.dumps(
        {
            "claims": [c.__dict__ for c in host_meta.claims],
            "normalized": envelope["normalized_value"],
            "attribution": attribution,
        }
    )
    for token in exp["excluded_tokens"]:
        assert token not in rendered, token


def test_tests_t02_005_platform_limits_and_transient_bounded_retries() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-BOUNDED-RETRIES")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    supported = set(pre["supported_platforms"])
    assert supported == set(fixture["platforms"])
    for platform in pre["unsupported_platforms"]:
        assert platform not in supported
    assert (
        fixture["unsupported_platforms_or_permissions"]["unsupported_platform_windows_mobile"][
            "disposition"
        ]
        == exp["unsupported_platform_disposition"]
    )

    transport = ScriptedLoopbackTransport(pre["scripted_steps"], fixture["fake_replies"])
    client = rpc_mod.BoincRpcClient(transport)
    policy = pre["retry_policy"]

    retries = 0
    reply = None
    last_classification = None
    last_error = None
    for attempt in range(policy["max_attempts"]):
        try:
            reply = client.rpc("get_host_info")
            break
        except rpc_mod.RpcClientError as err:
            last_error = err
            last_classification = errors_mod.classify_error(err, policy=policy)
            assert last_classification.category == exp["classification_category"]
            assert last_classification.retryable is exp["retryable"]
            assert (
                errors_mod.retry_allowed(last_classification, attempt=attempt, op_name="get_host_info")
                is exp["retry_allowed_at_attempt_0_to_2"]
            )
            retries += 1

    assert reply is not None
    assert retries == exp["retries_used"]
    assert transport.op_log == exp["expected_op_log"]
    _assert_no_work(fixture, transport.op_log)

    assert last_classification is not None and last_error is not None
    assert (
        errors_mod.retry_allowed(
            last_classification, attempt=policy["max_attempts"], op_name="get_host_info"
        )
        is exp["retry_allowed_at_attempt_3"]
    )

    backoffs = [
        errors_mod.compute_backoff(
            attempt,
            base_delay_seconds=policy["base_delay_seconds"],
            max_delay_seconds=policy["max_delay_seconds"],
        )
        for attempt in pre["backoff_attempts"]
    ]
    assert backoffs == exp["expected_backoff_seconds"]

    env = errors_mod.build_error_envelope(
        source_id="synthetic-boinc-01",
        source_record_id="src-retry-001",
        collector_version="0.1.0-synthetic",
        observed_at="2026-01-15T12:00:00+00:00",
        error=last_error,
        raw_payload=fixture["fake_replies"]["get_host_info_full"],
    )
    assert env.quality_state == exp["error_envelope_quality_state"]
    assert env.payload == exp["error_envelope_payload"]
    assert errors_mod.envelope_contains_raw_material(env) is exp["error_envelope_leaks_raw"]


# ------------------------------------------------------------------ negative cases


def test_tests_t02_006_auth_denial_permanent_never_retried() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "TESTS-T02-006-AUTH-DENIAL-PERMANENT-NEVER-RETRIED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    for item in pre["denial_scenarios"]:
        transport = ScriptedLoopbackTransport([item["reply_key"]], fixture["fake_replies"])
        client = rpc_mod.BoincRpcClient(transport)
        with pytest.raises(rpc_mod.RpcClientError) as exc_info:
            if item["op"] == "auth1":
                client.authorize(lambda nonce: f"test-placeholder:{nonce}")
            else:
                client.rpc(item["op"])
        err = exc_info.value
        assert err.disposition == exp["disposition"]
        assert err.http_status == exp["http_status"]
        assert err.audit_reason == item["expected_audit_reason"]

        classification = errors_mod.classify_error(err)
        assert classification.category == exp["category"]
        assert classification.retryable is exp["retryable"]
        assert classification.max_attempts == exp["max_attempts"]
        assert (
            errors_mod.retry_allowed(classification, attempt=0, op_name="get_host_info")
            is exp["retry_allowed_attempt_0"]
        )

        env = errors_mod.build_error_envelope(
            source_id="synthetic-boinc-01",
            source_record_id="src-auth-denial",
            collector_version="0.1.0-synthetic",
            observed_at="2026-01-15T12:00:00+00:00",
            error=err,
            raw_payload=fixture["fake_replies"][item["reply_key"]],
        )
        assert env.quality_state == exp["error_envelope_quality_state"]
        assert env.payload == exp["error_envelope_payload"]
        assert "<boinc_gui_rpc_reply" not in (env.payload or "")
        if item["scenario"] == "unauthorized_reply":
            assert errors_mod.envelope_contains_raw_material(env) is exp["error_envelope_leaks_raw"]
        _assert_no_work(fixture, transport.op_log)


def test_tests_t02_007_no_work_mutating_and_forbidden_daemon_actions_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "TESTS-T02-007-NO-WORK-MUTATING-AND-FORBIDDEN-DAEMON-ACTIONS-REFUSED"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    assert pre["compute_opt_in_granted"] is False
    assert exp["compute_participation_permitted"] is False
    assert set(pre["forbidden_rpcs_tested"]) == rpc_mod.MUTATING_RPCS

    transport = ScriptedLoopbackTransport([], fixture["fake_replies"])
    client = rpc_mod.BoincRpcClient(transport)

    transient_class = errors_mod.classify_error(
        rpc_mod.RpcClientError("timeout", "read_timeout")
    )
    for forbidden_op in sorted(set(pre["forbidden_rpcs_tested"]) | set(pre["no_work_words"])):
        with pytest.raises(rpc_mod.RpcClientError) as exc_info:
            client.rpc(forbidden_op)
        err = exc_info.value
        assert err.disposition == exp["disposition"]
        assert err.http_status == exp["http_status"]
        classification = errors_mod.classify_error(err)
        assert classification.category == exp["category"]
        assert classification.retryable is exp["retryable"]
        assert (
            errors_mod.retry_allowed(transient_class, attempt=0, op_name=forbidden_op)
            is exp["retry_allowed_for_all_forbidden"]
        )

    for action in pre["forbidden_daemon_actions"]:
        assert action in errors_mod.FORBIDDEN_DAEMON_ACTIONS
        assert (
            errors_mod.retry_allowed(transient_class, attempt=0, op_name=action)
            is exp["retry_allowed_for_all_forbidden"]
        )

    for sync_op in pre["forbidden_sync_operations"]:
        assert sync_op in sync_mod.FORBIDDEN_OPERATIONS

    assert transport.op_log == exp["outbound_op_log"]


def test_tests_t02_008_non_loopback_malformed_and_conflict_replay_rejected() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "TESTS-T02-008-NON-LOOPBACK-MALFORMED-AND-CONFLICT-REPLAY-REJECTED"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    # Non-loopback endpoint rejected before any transport call.
    transport = ScriptedLoopbackTransport([], fixture["fake_replies"])
    with pytest.raises(rpc_mod.RpcClientError) as exc_info:
        rpc_mod.BoincRpcClient(transport, host=pre["non_loopback_host"])
    assert exc_info.value.disposition == exp["non_loopback_disposition"]
    assert not errors_mod.classify_error(exc_info.value).retryable

    # Wrong client version rejected.
    client_ver = rpc_mod.BoincRpcClient(
        ScriptedLoopbackTransport([pre["wrong_version_reply_key"]], fixture["fake_replies"])
    )
    state_reply = client_ver.rpc("get_state")
    with pytest.raises(rpc_mod.RpcClientError) as ver_exc:
        client_ver.extract_client_version(state_reply)
    assert ver_exc.value.disposition == exp["wrong_version_disposition"]
    assert not errors_mod.classify_error(ver_exc.value).retryable

    # Malformed XML, DTD injection, truncated frame, and oversized reply rejected.
    for step, expected_disp in (
        (pre["malformed_reply_key"], exp["malformed_xml_disposition"]),
        (pre["dtd_reply_key"], exp["dtd_disposition"]),
        ("reply_without_etx", exp["truncated_frame_disposition"]),
        ("reply_over_max_bytes", exp["oversized_reply_disposition"]),
    ):
        client = rpc_mod.BoincRpcClient(
            ScriptedLoopbackTransport([step], fixture["fake_replies"]),
            max_reply_bytes=pre["max_reply_bytes"],
        )
        with pytest.raises(rpc_mod.RpcClientError) as frame_exc:
            client.rpc("get_host_info")
        assert frame_exc.value.disposition == expected_disp
        assert not errors_mod.classify_error(frame_exc.value).retryable

    # Idempotency-key reuse with conflicting payload lands in conflicts bucket.
    case1 = _case_by_id(fixture, "TESTS-T02-001-HAPPY-INVENTORY-NORMALIZED-AND-DIGESTS")
    ctx1 = case1["input_preconditions"]["context"]
    env1 = obs_norm_mod.normalize_observation(
        fixture["fake_replies"]["get_host_info_full"], ctx1
    )
    env_conflict = obs_norm_mod.normalize_observation(
        fixture["fake_replies"]["get_host_info_partial"],
        {**ctx1, "observation_id": "33333333-3333-4333-8333-333333333399"},
    )
    batch = envelope_mod.ingest_batch([env1, copy.deepcopy(env1), env_conflict])
    assert batch["accepted"] == [env1["observation_id"]]
    assert batch["duplicates"] == [env1["observation_id"]]
    assert batch[exp["conflicting_idempotency_bucket"]] == [env_conflict["observation_id"]]

    # Cross-tenant or unauthorized role raw evidence read fails closed.
    store = prov_mod.ProvenanceStore()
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
        fixture["fake_replies"]["get_host_info_full"].encode("utf-8"),
        perm,
        True,
    )
    with pytest.raises(prov_mod.EvidenceInaccessible):
        store.get_raw(pre["cross_tenant_id"], "auditor", raw_ref["blob_id"])
    with pytest.raises(prov_mod.EvidenceInaccessible):
        store.get_raw(tenant_id, pre["unauthorized_role"], raw_ref["blob_id"])
