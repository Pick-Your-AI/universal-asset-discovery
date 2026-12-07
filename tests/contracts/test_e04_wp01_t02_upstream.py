"""Offline contract tests for UAD-E04-WP01-T02 (#349) and UAD-E04-WP01-T02-ST01 (#388).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/upstream.json`` against the BOINC upstream
architecture review (``docs/planning/e04/upstream.md``, parent contract
``collectors/boinc/test_boinc_upstream_contract.py``, and read-only client
``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``):
- Preserves all T01 top-level keys, pinned revision, protocol, 8 allowlisted
  passive read RPCs, 15 denied-by-default RPCs, and 3 failure cases
- Verifies synthetic-only metadata, zero credentials/device telemetry, explicit
  ``live_pass=False``, and three-collections separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``) with separate compute opt-in
- Traces every candidate field in ``docs/planning/e04/upstream.md`` §4 with
  target collection, downstream catalog match, unknown handling, and
  privacy-gated field non-exportability
- Replays all positive, boundary, and negative synthetic traffic acceptance
  cases through an offline loopback stub transport and ``BoincRpcClient``:
  pre-wire rejection of all 15 denied-by-default RPCs + unknown RPCs,
  non-loopback refusal, daemon offline without record fabrication,
  ``<unauthorized/>`` fail-closed ``PERMISSION_DENIED``, and malformed/truncated
  XML rejection
- Validates ST01 ``acceptance_evidence`` records separate input preconditions,
  expected outcome, failure state, and observed outcome (``live_pass=False``)

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "upstream.md"
PARENT_TEST_PATH = ROOT / "collectors" / "boinc" / "test_boinc_upstream_contract.py"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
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
        "device_uuid",
    }
)

PRIVACY_GATED_FIELDS = frozenset({"host_cpid", "domain_name", "ip_addr"})
EXPECTED_TRACED_FIELDS = frozenset(
    {
        "os_name",
        "os_version",
        "p_vendor",
        "p_model",
        "p_features",
        "p_ncpus",
        "p_fpops",
        "p_iops",
        "p_calculated",
        "m_nbytes",
        "m_swap",
        "m_cache",
        "d_total",
        "d_free",
        "coprocs",
        "task_mode",
        "gpu_mode",
        "network_mode",
        "task_suspend_reason",
        "host_cpid",
        "domain_name",
        "ip_addr",
    }
)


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


parent_t01 = _load_module("uad_e04_wp01_t01_upstream_contract", PARENT_TEST_PATH)
rpc_client_mod = _load_module("uad_e04_boinc_rpc_client", RPC_CLIENT_PATH)


class _StubLoopbackTransport:
    """In-memory loopback transport recording every wire byte without sockets."""

    def __init__(self, script: list[bytes | Exception]) -> None:
        self._script = list(script)
        self.connect_calls: list[tuple[str, int]] = []
        self.sent_frames: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))
        if self._script and isinstance(self._script[0], Exception):
            exc = self._script.pop(0)
            raise exc

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        assert self._script, "stub transport script exhausted"
        step = self._script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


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
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_collect_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert RPC_CLIENT_PATH.is_file()
    assert OBSERVATION_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    rpc_client_mod.check_fixture_metadata(fixture)

    assert fixture["fixture_id"] == "uad.e04.upstream.v1"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP01-T02"
    assert fixture["issue"] == 349
    assert fixture["parent"] == {"id": "UAD-E04-WP01", "issue": 112}
    assert fixture["subtask"] == {"id": "UAD-E04-WP01-T02-ST01", "issue": 388}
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
    assert pre["local_loopback_only"] is True
    assert set(pre["allowed_loopback_hosts"]) == rpc_client_mod.LOOPBACK_HOSTS
    assert pre["frame_delimiter_hex"] == "0x03"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["auth_secret_redacted"] is True

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["observation_envelope_schema_version"] == "1.0.0"
    assert constraints["source_payload_lineage_preserved"] is True
    assert constraints["unverified_fields_explicit"] is True
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert unsupported["live_boinc_client_execution"].startswith("unsupported")
    assert unsupported["non_loopback_remote_rpc"] == "refused_local_loopback_only"
    assert unsupported["gui_rpc_auth_denied_or_unreadable"] == "fail_closed_permission_denied"
    assert unsupported["daemon_offline_or_port_unreachable"] == "unavailable_no_fabricated_record"
    assert unsupported["missing_etx_or_malformed_xml"] == "rejected_malformed_frame"
    assert unsupported["mutating_or_unknown_rpc"] == "refused_pre_wire_deny_by_default"
    assert (
        unsupported["compute_participation_or_benchmark_execution"]
        == "refused_requires_separate_opt_in"
    )
    assert unsupported["unverified_os_or_gpu_fields"] == "explicit_unknown_never_inferred"

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|passwd|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    )


# ------------------------------------------------------------------ T01 parity & doc sync


def test_t01_contract_preserved_and_matches_upstream_doc() -> None:
    fixture = _load_fixture()
    assert fixture["source"] == "boinc"
    assert fixture["repository"] == "https://github.com/BOINC/boinc"
    assert fixture["pinned_revision"] == parent_t01.PINNED_REVISION == rpc_client_mod.PINNED_REVISION

    allowed = {entry["rpc"] for entry in fixture["allowlisted_rpcs"]}
    denied = {entry["rpc"] for entry in fixture["denied_by_default_rpcs"]}
    assert allowed == parent_t01.ALLOWED_PASSIVE_READ_RPCS
    assert denied == parent_t01.DENIED_BY_DEFAULT_RPCS
    assert allowed.isdisjoint(denied)
    assert rpc_client_mod.ALLOWED_RPC_OPS <= allowed
    assert rpc_client_mod.MUTATING_RPCS == denied

    doc = DOC_PATH.read_text(encoding="utf-8")
    assert parent_t01.PINNED_REVISION in doc
    for rpc in sorted(allowed | denied):
        assert rpc in doc, rpc
    for case_id in parent_t01.FAILURE_CASE_IDS:
        assert case_id in {c["case_id"] for c in fixture["failure_cases"]}


# ------------------------------------------------------------------ candidate field trace


def test_candidate_field_traces_cover_all_doc_fields_and_collections() -> None:
    fixture = _load_fixture()
    traces = fixture["candidate_field_traces"]
    by_field = {entry["field"]: entry for entry in traces}
    assert len(by_field) == len(traces), "duplicate field in candidate_field_traces"
    assert set(by_field) == EXPECTED_TRACED_FIELDS

    doc = DOC_PATH.read_text(encoding="utf-8")
    for field_name, trace in by_field.items():
        assert field_name in doc, field_name
        assert trace["target_collection"] == "user_data", field_name
        assert trace["exportable_to_catalogs"] is False, field_name
        assert trace["unknown_handling"], field_name
        assert trace["sample_synthetic_raw_value"], field_name

        if field_name in PRIVACY_GATED_FIELDS:
            assert trace["privacy_gated"] is True, field_name
            assert trace["downstream_catalog_match"] is None, field_name
            assert trace["sample_normalized_value"]["excluded_from_catalogs"] is True
            assert trace["sample_normalized_value"]["redacted"] is True
        else:
            assert trace["privacy_gated"] is False, field_name
            assert trace["downstream_catalog_match"] in {
                None,
                "hardware_catalog",
                "software_catalog",
            }, field_name

    # Confirm all traced fields on get_host_info and get_cc_status are covered.
    host_entry = next(e for e in fixture["allowlisted_rpcs"] if e["rpc"] == "get_host_info")
    cc_entry = next(e for e in fixture["allowlisted_rpcs"] if e["rpc"] == "get_cc_status")
    assert set(host_entry["traced_fields"]) <= set(by_field)
    assert set(cc_entry["traced_fields"]) <= set(by_field)


# ------------------------------------------------------------------ acceptance cases replay


def test_positive_host_info_trace_replays_into_v1_user_data_envelope() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "UP-T02-001-ALLOWLIST-HOST-INFO-TRACE")
    traffic = case["synthetic_traffic"]
    reply_bytes = traffic["reply_frame"].encode("utf-8")

    transport = _StubLoopbackTransport([reply_bytes])
    client = rpc_client_mod.BoincRpcClient(transport)
    reply = client.rpc("get_host_info")

    assert len(transport.sent_frames) == 1
    assert transport.sent_frames[0].endswith(b"\x03")
    assert reply.rpc == "get_host_info"

    expected = case["expected_outcome"]
    for field, val in expected["extracted_fields"].items():
        assert reply.fields[field] == val, field

    # Build a v1 observation envelope and validate against schemas/observations/v1.json.
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    ids = case["input_preconditions"]["synthetic_envelope_ids"]
    envelope = {
        "source_id": ids["source_id"],
        "source_record_id": ids["source_record_id"],
        "device_id": ids["device_id"],
        "observation_id": ids["observation_id"],
        "observed_at": "2026-12-07T00:00:00Z",
        "ingested_at": "2026-12-07T00:00:01Z",
        "collector_version": "0.1.0-synthetic",
        "schema_version": "1.0.0",
        "raw_value": reply.raw,
        "normalized_value": dict(expected["extracted_fields"]),
        "catalog_id": expected["catalog_id"],
        "match_confidence": expected["match_confidence"],
        "quality": {"state": expected["quality_state"], "reasons": []},
    }
    assert set(schema["required"]) <= envelope.keys()
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None
    assert case["observed_outcome"]["live_pass"] is False


def test_positive_cc_status_and_full_allowlist_mapping() -> None:
    fixture = _load_fixture()
    cc_case = _case_by_id(fixture, "UP-T02-002-ALLOWLIST-CC-STATUS-PASSIVE-READ")
    transport = _StubLoopbackTransport([cc_case["synthetic_traffic"]["reply_frame"].encode("utf-8")])
    client = rpc_client_mod.BoincRpcClient(transport)
    reply = client.rpc("get_cc_status")

    for field, val in cc_case["expected_outcome"]["extracted_fields"].items():
        assert reply.fields[field] == val, field
    assert cc_case["expected_outcome"]["mode_mutation_count"] == 0

    all_case = _case_by_id(fixture, "UP-T02-003-ALL-ALLOWLISTED-PASSIVE-READS")
    rpcs = all_case["input_preconditions"]["allowlisted_rpcs"]
    assert set(rpcs) == parent_t01.ALLOWED_PASSIVE_READ_RPCS
    assert len(rpcs) == all_case["expected_outcome"]["allowed_count"] == 8
    for frame in all_case["synthetic_traffic"]["request_frames"]:
        assert frame.endswith("\x03")


def test_boundary_missing_optional_fields_and_privacy_gated_exclusion() -> None:
    fixture = _load_fixture()

    missing_case = _case_by_id(fixture, "UP-T02-004-MISSING-OPTIONAL-AND-UNVERIFIED-COPROCS")
    transport = _StubLoopbackTransport(
        [missing_case["synthetic_traffic"]["reply_frame"].encode("utf-8")]
    )
    client = rpc_client_mod.BoincRpcClient(transport)
    reply = client.rpc("get_host_info")
    assert reply.fields.get("os_version", "") == ""
    assert reply.fields.get("coprocs", "") == ""
    assert missing_case["expected_outcome"]["physical_cores_inferred"] is False
    assert missing_case["expected_outcome"]["gpu_fields_fabricated"] is False
    assert missing_case["expected_outcome"]["catalog_id"] is None

    privacy_case = _case_by_id(fixture, "UP-T02-005-PRIVACY-GATED-FIELDS-AND-THREE-COLLECTIONS")
    p_transport = _StubLoopbackTransport(
        [privacy_case["synthetic_traffic"]["reply_frame"].encode("utf-8")]
    )
    p_client = rpc_client_mod.BoincRpcClient(p_transport)
    p_reply = p_client.rpc("get_host_info")
    for gated in privacy_case["expected_outcome"]["privacy_gated_fields"]:
        assert gated in p_reply.fields
    assert privacy_case["expected_outcome"]["exported_to_hardware_catalog"] == []
    assert privacy_case["expected_outcome"]["exported_to_software_catalog"] == []
    assert privacy_case["expected_outcome"]["target_collection"] == "user_data"


def test_boundary_non_loopback_endpoint_refused_pre_wire() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "UP-T02-006-LOOPBACK-ONLY-NON-LOOPBACK-REFUSED")
    transport = _StubLoopbackTransport([])

    try:
        rpc_client_mod.BoincRpcClient(
            transport,
            host=case["input_preconditions"]["host"],
            port=case["input_preconditions"]["port"],
        )
    except rpc_client_mod.RpcClientError as err:
        assert err.disposition == case["expected_outcome"]["disposition"]
        assert err.audit_reason == case["expected_outcome"]["audit_reason"]
    else:
        raise AssertionError("non-loopback host must be refused")

    assert transport.connect_calls == []
    assert transport.sent_frames == []


def test_negative_deny_by_default_and_unknown_rpcs_rejected_pre_wire() -> None:
    fixture = _load_fixture()
    denied_case = _case_by_id(fixture, "UP-T02-007-DENY-BY-DEFAULT-WRITES-REJECTED-PRE-WIRE")
    denied_rpcs = denied_case["input_preconditions"]["denied_rpcs"]
    assert set(denied_rpcs) == parent_t01.DENIED_BY_DEFAULT_RPCS
    assert len(denied_rpcs) == denied_case["synthetic_traffic"]["blocked_request_count"] == 15

    transport = _StubLoopbackTransport([])
    client = rpc_client_mod.BoincRpcClient(transport)
    for rpc in denied_rpcs:
        try:
            client.rpc(rpc)
        except rpc_client_mod.RpcClientError as err:
            assert err.disposition == denied_case["expected_outcome"]["disposition"], rpc
        else:
            raise AssertionError(f"{rpc} must be rejected before wire")

    unknown_case = _case_by_id(fixture, "UP-T02-008-UNKNOWN-RPC-DENIED-BY-DEFAULT")
    unknown_rpc = unknown_case["input_preconditions"]["rpc"]
    try:
        client.rpc(unknown_rpc)
    except rpc_client_mod.RpcClientError as err:
        assert err.disposition == unknown_case["expected_outcome"]["disposition"]
    else:
        raise AssertionError("unknown RPC must be rejected before wire")

    assert transport.connect_calls == []
    assert transport.sent_frames == []


def test_negative_daemon_offline_auth_denied_and_malformed_frames() -> None:
    fixture = _load_fixture()

    offline_case = _case_by_id(fixture, "UP-T02-009-DAEMON-OFFLINE-NO-FABRICATION")
    offline_transport = _StubLoopbackTransport([ConnectionRefusedError("synthetic refused")])
    offline_client = rpc_client_mod.BoincRpcClient(offline_transport)
    try:
        offline_client.rpc("get_host_info")
    except rpc_client_mod.RpcClientError as err:
        assert err.disposition == offline_case["expected_outcome"]["disposition"]
    else:
        raise AssertionError("connect refused must raise daemon_offline")
    assert offline_transport.sent_frames == []

    auth_case = _case_by_id(fixture, "UP-T02-010-AUTH-DENIED-FAIL-CLOSED")
    auth_transport = _StubLoopbackTransport(
        [auth_case["synthetic_traffic"]["reply_frame"].encode("utf-8")]
    )
    auth_client = rpc_client_mod.BoincRpcClient(auth_transport)
    try:
        auth_client.rpc("get_host_info")
    except rpc_client_mod.RpcClientError as err:
        assert err.disposition == auth_case["expected_outcome"]["disposition"]
    else:
        raise AssertionError("<unauthorized/> must raise permission_denied")

    malformed_case = _case_by_id(fixture, "UP-T02-011-TRUNCATED-OR-MALFORMED-XML-FRAME")
    for raw_variant in malformed_case["synthetic_traffic"]["malformed_reply_variants"]:
        m_transport = _StubLoopbackTransport([raw_variant.encode("utf-8")])
        m_client = rpc_client_mod.BoincRpcClient(m_transport)
        try:
            m_client.rpc("get_host_info")
        except rpc_client_mod.RpcClientError as err:
            assert err.disposition == malformed_case["expected_outcome"]["disposition"], raw_variant
        else:
            raise AssertionError(f"malformed frame must be rejected: {raw_variant!r}")


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E04-WP01-T02"
    assert ev["issue"] == 349
    assert ev["subtask"] == {"id": "UAD-E04-WP01-T02-ST01", "issue": 388}
    assert ev["live_pass"] is False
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

    cases_by_id = {c["case_id"]: c for c in fixture["acceptance_cases"]}
    assert len(cases_by_id) == len(fixture["acceptance_cases"]), "duplicate acceptance case_id"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(cases_by_id)

    classifications = {cases_by_id[cid]["classification"] for cid in cases_by_id}
    assert classifications == {"positive", "negative", "boundary"}

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["input_preconditions_ref"] == f"acceptance_cases[{idx}].input_preconditions"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert isinstance(case["input_preconditions"], dict) and case["input_preconditions"], cid
        assert isinstance(case["expected_outcome"], dict) and case["expected_outcome"], cid
        assert isinstance(case["failure_state"], dict) and case["failure_state"], cid
        assert isinstance(case["observed_outcome"], dict) and case["observed_outcome"], cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["boinc_client_command_runs"] is False, cid
        # Confirm XML reply excerpts parse cleanly when present on positive/boundary cases.
        reply_frame = case["synthetic_traffic"].get("reply_frame")
        if reply_frame is not None and cid != "UP-T02-010-AUTH-DENIED-FAIL-CLOSED":
            assert reply_frame.endswith("\x03"), cid
            ET.fromstring(reply_frame.rstrip("\x03"))
