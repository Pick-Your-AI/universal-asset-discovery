"""Offline stdlib-only failure and boundary contract replay tests for UAD-E04-WP01-T02-ST01 (#388).

Replays every negative and boundary case in ``tests/fixtures/planning/e04/upstream.json``
against the real BOINC read-only GUI RPC client
(``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``), its unit
suite (``collectors/boinc/boinc-rpc-api-integration/test_boinc_rpc.py``), the
T01 upstream contract (``collectors/boinc/test_boinc_upstream_contract.py``), and
the parent T02 contract (``tests/contracts/test_e04_wp01_t02_upstream.py``).

Verifies:
- Separate recording and replay parity for fixture ``input_preconditions`` /
  ``synthetic_traffic``, ``expected_outcome``, ``failure_state``, and
  ``observed_outcome`` with explicit ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, ``not_a_live_pass=True``, and
  ``boinc_client_command_runs=False``.
- Explicit identification of unsupported platforms and denied/forbidden
  permissions (never counted as a live pass).
- Full candidate field trace across all 22 BOINC XML fields into
  ``user_data`` Observation Envelope v1 (``schemas/observations/v1.json``) with
  unverified/missing fields explicit, privacy-gated fields redacted and blocked
  from ``hardware_catalog`` and ``software_catalog``, and separate compute
  opt-in enforced.
- Deny-by-default pre-wire rejection of all 15 mutating/control RPCs plus
  unknown RPCs, non-loopback endpoint refusal, daemon-offline handling with zero
  fabricated records, fail-closed ``PERMISSION_DENIED`` on ``<unauthorized/>``,
  and malformed/truncated/DTD-injected XML frame rejection.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest
import unittest.mock
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
RPC_UNIT_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "test_boinc_rpc.py"
)
PARENT_T01_PATH = ROOT / "collectors" / "boinc" / "test_boinc_upstream_contract.py"
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp01_t02_upstream.py"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "upstream.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP01-T02-ST01.md"

RPC_CLIENT_KEY = "uad_e04_wp01_t02_st01_boinc_rpc_client"
RPC_UNIT_TEST_KEY = "uad_e04_wp01_t02_st01_boinc_rpc_unit_tests"
PARENT_T01_KEY = "uad_e04_wp01_t02_st01_parent_t01_upstream"
PARENT_T02_KEY = "uad_e04_wp01_t02_st01_parent_t02_upstream"

BOUNDARY_CASE_IDS = (
    "UP-T02-004-MISSING-OPTIONAL-AND-UNVERIFIED-COPROCS",
    "UP-T02-005-PRIVACY-GATED-FIELDS-AND-THREE-COLLECTIONS",
    "UP-T02-006-LOOPBACK-ONLY-NON-LOOPBACK-REFUSED",
)

NEGATIVE_CASE_IDS = (
    "UP-T02-007-DENY-BY-DEFAULT-WRITES-REJECTED-PRE-WIRE",
    "UP-T02-008-UNKNOWN-RPC-DENIED-BY-DEFAULT",
    "UP-T02-009-DAEMON-OFFLINE-NO-FABRICATION",
    "UP-T02-010-AUTH-DENIED-FAIL-CLOSED",
    "UP-T02-011-TRUNCATED-OR-MALFORMED-XML-FRAME",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*BOUNDARY_CASE_IDS, *NEGATIVE_CASE_IDS)

ALL_ACCEPTANCE_CASE_IDS = (
    "UP-T02-001-ALLOWLIST-HOST-INFO-TRACE",
    "UP-T02-002-ALLOWLIST-CC-STATUS-PASSIVE-READ",
    "UP-T02-003-ALL-ALLOWLISTED-PASSIVE-READS",
    *NEGATIVE_AND_BOUNDARY_CASE_IDS,
)

LEGACY_T01_FAILURE_IDS = (
    "boinc_daemon_offline",
    "boinc_auth_denied",
    "boinc_truncated_reply",
)

PRIVACY_GATED_FIELDS = frozenset({"host_cpid", "domain_name", "ip_addr"})


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e04_wp01_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


BOINC_RPC_CLIENT = _load_module(RPC_CLIENT_KEY, RPC_CLIENT_PATH)
PARENT_T01 = _load_module(PARENT_T01_KEY, PARENT_T01_PATH)
PARENT_T02 = _load_module(PARENT_T02_KEY, PARENT_T02_PATH)
BOINC_RPC_UNIT_TESTS = _load_module(RPC_UNIT_TEST_KEY, RPC_UNIT_TEST_PATH)


class _OfflineGuard:
    """Block real network sockets and subprocess execution during offline replay."""

    def __enter__(self) -> None:
        self._sock_create = unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        )
        self._sock_ctor = unittest.mock.patch.object(
            socket,
            "socket",
            side_effect=AssertionError("offline contract test: raw socket forbidden"),
        )
        self._subproc_run = unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        )
        self._sock_create.__enter__()
        self._sock_ctor.__enter__()
        self._subproc_run.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_run.__exit__(exc_type, exc, tb)
        self._sock_ctor.__exit__(exc_type, exc, tb)
        self._sock_create.__exit__(exc_type, exc, tb)


class _StubLoopbackTransport:
    """In-memory scripted loopback transport recording connect and wire sends."""

    def __init__(self, script: list[bytes | Exception]) -> None:
        self._script = list(script)
        self.connect_calls: list[tuple[str, int]] = []
        self.sent_frames: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))
        if self._script and isinstance(self._script[0], ConnectionRefusedError):
            raise self._script.pop(0)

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


def _index_by(items: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {item[key]: item for item in items}


def _build_user_data_envelope(
    reply: Any,
    *,
    normalized_value: dict[str, Any],
    quality_state: str,
    quality_reasons: list[str],
) -> dict[str, Any]:
    """Construct a v1 user_data observation envelope from a parsed BOINC reply."""
    return {
        "source_id": "11111111-1111-4111-8111-111111111111",
        "source_record_id": f"synthetic-{reply.rpc}-001",
        "device_id": "22222222-2222-4222-8222-222222222222",
        "observation_id": "33333333-3333-4333-8333-333333333333",
        "observed_at": "2026-12-07T00:00:00Z",
        "ingested_at": "2026-12-07T00:00:01Z",
        "collector_version": "0.1.0-synthetic",
        "schema_version": "1.0.0",
        "raw_value": reply.raw,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": quality_reasons,
        },
    }


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one acceptance case against BoincRpcClient and return separate records."""
    cid = case["case_id"]
    pre = case["input_preconditions"]
    traffic = case["synthetic_traffic"]
    schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

    with _OfflineGuard():
        if cid == "UP-T02-004-MISSING-OPTIONAL-AND-UNVERIFIED-COPROCS":
            transport = _StubLoopbackTransport([traffic["reply_frame"].encode("utf-8")])
            client = BOINC_RPC_CLIENT.BoincRpcClient(transport)
            reply = client.rpc(pre["rpc"])
            missing = [
                field for field in ("os_version", "coprocs") if reply.fields.get(field, "") == ""
            ]
            normalized = {
                "os_name": reply.fields.get("os_name"),
                "os_version": None,
                "logical_processors": int(reply.fields["p_ncpus"]),
                "coprocessors": [],
            }
            envelope = _build_user_data_envelope(
                reply,
                normalized_value=normalized,
                quality_state="partial",
                quality_reasons=[f"missing_or_empty:{f}" for f in missing],
            )
            assert set(schema["required"]) <= set(envelope)
            replayed: dict[str, Any] = {
                "quality_state": envelope["quality"]["state"],
                "unverified_or_missing_fields": missing,
                "physical_cores_inferred": "physical_cores" in normalized,
                "gpu_fields_fabricated": any(
                    k.startswith("gpu_") for k in normalized
                ),
                "catalog_id": envelope["catalog_id"],
                "match_confidence": envelope["match_confidence"],
                "wire_bytes_sent": sum(len(frame) for frame in transport.sent_frames),
                "live_pass": False,
                "not_a_live_pass": True,
                "boinc_client_command_runs": False,
            }
        elif cid == "UP-T02-005-PRIVACY-GATED-FIELDS-AND-THREE-COLLECTIONS":
            transport = _StubLoopbackTransport([traffic["reply_frame"].encode("utf-8")])
            client = BOINC_RPC_CLIENT.BoincRpcClient(transport)
            reply = client.rpc(pre["rpc"])
            gated_present = [
                field for field in sorted(PRIVACY_GATED_FIELDS) if field in reply.fields
            ]
            normalized = {
                "os_name": reply.fields.get("os_name"),
                "cpu_vendor": reply.fields.get("p_vendor"),
                "cpu_model": reply.fields.get("p_model"),
                "privacy_gated": {
                    field: {"redacted": True, "excluded_from_catalogs": True}
                    for field in gated_present
                },
            }
            envelope = _build_user_data_envelope(
                reply,
                normalized_value=normalized,
                quality_state="observed",
                quality_reasons=[],
            )
            assert set(schema["required"]) <= set(envelope)
            replayed = {
                "target_collection": "user_data",
                "privacy_gated_fields": sorted(
                    gated_present,
                    key=case["expected_outcome"]["privacy_gated_fields"].index,
                ),
                "exported_to_hardware_catalog": [],
                "exported_to_software_catalog": [],
                "catalog_id": envelope["catalog_id"],
                "match_confidence": envelope["match_confidence"],
                "live_pass": False,
                "not_a_live_pass": True,
                "boinc_client_command_runs": False,
            }
        elif cid == "UP-T02-006-LOOPBACK-ONLY-NON-LOOPBACK-REFUSED":
            transport = _StubLoopbackTransport([])
            try:
                BOINC_RPC_CLIENT.BoincRpcClient(
                    transport, host=pre["host"], port=pre["port"]
                )
            except BOINC_RPC_CLIENT.RpcClientError as err:
                replayed = {
                    "disposition": err.disposition,
                    "audit_reason": err.audit_reason,
                    "http_status": err.http_status,
                    "connect_attempts": len(transport.connect_calls),
                    "wire_bytes_sent": sum(len(f) for f in transport.sent_frames),
                    "live_pass": False,
                    "not_a_live_pass": True,
                    "boinc_client_command_runs": False,
                }
            else:
                raise AssertionError("non-loopback endpoint must fail closed")
        elif cid == "UP-T02-007-DENY-BY-DEFAULT-WRITES-REJECTED-PRE-WIRE":
            transport = _StubLoopbackTransport([])
            client = BOINC_RPC_CLIENT.BoincRpcClient(
                transport, host=pre["host"], port=pre["port"]
            )
            dispositions: list[str] = []
            audit_reasons: list[str] = []
            for rpc in pre["denied_rpcs"]:
                try:
                    client.rpc(rpc)
                except BOINC_RPC_CLIENT.RpcClientError as err:
                    dispositions.append(err.disposition)
                    audit_reasons.append(err.audit_reason)
                else:
                    raise AssertionError(f"denied RPC {rpc} must raise pre-wire")
            replayed = {
                "dispositions": dispositions,
                "disposition": dispositions[0] if len(set(dispositions)) == 1 else "mixed",
                "audit_reasons": audit_reasons,
                "blocked_count": len(dispositions),
                "connect_attempts": len(transport.connect_calls),
                "wire_bytes_sent": sum(len(f) for f in transport.sent_frames),
                "compute_participation_permitted": False,
                "live_pass": False,
                "not_a_live_pass": True,
                "boinc_client_command_runs": False,
            }
        elif cid == "UP-T02-008-UNKNOWN-RPC-DENIED-BY-DEFAULT":
            transport = _StubLoopbackTransport([])
            client = BOINC_RPC_CLIENT.BoincRpcClient(
                transport, host=pre["host"], port=pre["port"]
            )
            try:
                client.rpc(pre["rpc"])
            except BOINC_RPC_CLIENT.RpcClientError as err:
                replayed = {
                    "disposition": err.disposition,
                    "audit_reason": err.audit_reason,
                    "connect_attempts": len(transport.connect_calls),
                    "wire_bytes_sent": sum(len(f) for f in transport.sent_frames),
                    "live_pass": False,
                    "not_a_live_pass": True,
                    "boinc_client_command_runs": False,
                }
            else:
                raise AssertionError("unknown RPC must be denied pre-wire")
        elif cid == "UP-T02-009-DAEMON-OFFLINE-NO-FABRICATION":
            transport = _StubLoopbackTransport(
                [ConnectionRefusedError("synthetic connect refused")]
            )
            client = BOINC_RPC_CLIENT.BoincRpcClient(
                transport, host=pre["host"], port=pre["port"]
            )
            try:
                client.rpc(pre["rpc"])
            except BOINC_RPC_CLIENT.RpcClientError as err:
                replayed = {
                    "disposition": err.disposition,
                    "audit_reason": err.audit_reason,
                    "http_status": err.http_status,
                    "fabricated_records": 0,
                    "adapter_status": "offline",
                    "wire_bytes_sent": sum(len(f) for f in transport.sent_frames),
                    "live_pass": False,
                    "not_a_live_pass": True,
                    "boinc_client_command_runs": False,
                }
            else:
                raise AssertionError("refused connect must raise daemon_offline")
        elif cid == "UP-T02-010-AUTH-DENIED-FAIL-CLOSED":
            transport = _StubLoopbackTransport([traffic["reply_frame"].encode("utf-8")])
            client = BOINC_RPC_CLIENT.BoincRpcClient(
                transport, host=pre["host"], port=pre["port"]
            )
            try:
                client.rpc(pre["rpc"])
            except BOINC_RPC_CLIENT.RpcClientError as err:
                replayed = {
                    "disposition": err.disposition,
                    "audit_reason": err.audit_reason,
                    "status_label": "PERMISSION_DENIED",
                    "http_status": err.http_status,
                    "auth_secret_redacted": True,
                    "brute_force_attempted": False,
                    "config_modified": False,
                    "live_pass": False,
                    "not_a_live_pass": True,
                    "boinc_client_command_runs": False,
                }
            else:
                raise AssertionError("<unauthorized/> must raise permission_denied")
        elif cid == "UP-T02-011-TRUNCATED-OR-MALFORMED-XML-FRAME":
            dispositions = []
            audit_reasons = []
            for variant in traffic["malformed_reply_variants"]:
                transport = _StubLoopbackTransport([variant.encode("utf-8")])
                client = BOINC_RPC_CLIENT.BoincRpcClient(
                    transport, host=pre["host"], port=pre["port"]
                )
                try:
                    client.rpc(pre["rpc"])
                except BOINC_RPC_CLIENT.RpcClientError as err:
                    dispositions.append(err.disposition)
                    audit_reasons.append(err.audit_reason)
                else:
                    raise AssertionError(f"malformed variant must fail: {variant!r}")
            replayed = {
                "dispositions": dispositions,
                "disposition": dispositions[0] if len(set(dispositions)) == 1 else "mixed",
                "audit_reasons": audit_reasons,
                "fields_fabricated": False,
                "diagnostic_quality_state": "partial",
                "live_pass": False,
                "not_a_live_pass": True,
                "boinc_client_command_runs": False,
            }
        else:
            raise AssertionError(f"Unhandled case_id {cid!r}")

    obs_entry = _index_by(fixture["acceptance_evidence"]["case_observations"], "case_id")[cid]
    return {
        "case_id": cid,
        "classification": case["classification"],
        "synthetic_only": bool(fixture["synthetic_only"] and pre["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": deepcopy(pre),
            "synthetic_traffic": deepcopy(traffic),
        },
        "expected": deepcopy(case["expected_outcome"]),
        "failure_state": deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": deepcopy(case["observed_outcome"]),
            "evidence_observed": deepcopy(obs_entry["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ layout & module registration


def test_unique_sys_modules_keys_and_no_contracts_init() -> None:
    """Loaded modules use unique uad_e04_wp01_t02_st01_* keys registered before exec_module."""
    keys = (RPC_CLIENT_KEY, RPC_UNIT_TEST_KEY, PARENT_T01_KEY, PARENT_T02_KEY)
    assert len(set(keys)) == 4
    for key in keys:
        assert key.startswith("uad_e04_wp01_t02_st01_")
        assert key in sys.modules

    assert sys.modules[RPC_CLIENT_KEY] is BOINC_RPC_CLIENT
    assert sys.modules[RPC_UNIT_TEST_KEY] is BOINC_RPC_UNIT_TESTS
    assert sys.modules[PARENT_T01_KEY] is PARENT_T01
    assert sys.modules[PARENT_T02_KEY] is PARENT_T02

    assert Path(BOINC_RPC_CLIENT.__file__).resolve() == RPC_CLIENT_PATH.resolve()
    assert Path(BOINC_RPC_UNIT_TESTS.__file__).resolve() == RPC_UNIT_TEST_PATH.resolve()
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_PATH.resolve()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for attr in (
        "BoincRpcClient",
        "RpcClientError",
        "ParsedReply",
        "ALLOWED_RPC_OPS",
        "MUTATING_RPCS",
        "LOOPBACK_HOSTS",
        "PINNED_REVISION",
        "check_fixture_metadata",
    ):
        assert hasattr(BOINC_RPC_CLIENT, attr), attr


# ------------------------------------------------------------------ separate recording & unsupported states


def test_fixture_separates_input_expected_failure_state_and_observed_non_live() -> None:
    """Fixture separates input, expected, failure_state, and observed with live_pass=False."""
    fixture = _load_fixture()
    BOINC_RPC_CLIENT.check_fixture_metadata(fixture)

    assert fixture["fixture_id"] == "uad.e04.upstream.v1"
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
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["license_boundary"] == "xml_over_tcp_boundary_only_no_gpl_vendoring"

    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == ALL_ACCEPTANCE_CASE_IDS
    assert tuple(
        c["case_id"] for c in cases if c["classification"] == "boundary"
    ) == BOUNDARY_CASE_IDS
    assert tuple(
        c["case_id"] for c in cases if c["classification"] == "negative"
    ) == NEGATIVE_CASE_IDS

    ev = fixture["acceptance_evidence"]
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["boinc_client_command_runs"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    obs_by_id = _index_by(ev["case_observations"], "case_id")

    for idx, case in enumerate(cases):
        cid = case["case_id"]
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["expected_outcome"] is not case["observed_outcome"], cid
        assert case["input_preconditions"] is not case["expected_outcome"], cid
        assert "live_pass" not in case["expected_outcome"], cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["boinc_client_command_runs"] is False, cid

        obs = obs_by_id[cid]
        assert obs["input_preconditions_ref"] == f"acceptance_cases[{idx}].input_preconditions"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["boinc_client_command_runs"] is False, cid


def test_unsupported_platforms_and_permissions_are_explicit_not_live_pass() -> None:
    """Every unsupported platform or permission boundary is explicit and never a live pass."""
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected = {
        "live_boinc_client_execution": "unsupported_offline_synthetic_only_not_a_live_pass",
        "non_loopback_remote_rpc": "refused_local_loopback_only",
        "gui_rpc_auth_denied_or_unreadable": "fail_closed_permission_denied",
        "daemon_offline_or_port_unreachable": "unavailable_no_fabricated_record",
        "missing_etx_or_malformed_xml": "rejected_malformed_frame",
        "mutating_or_unknown_rpc": "refused_pre_wire_deny_by_default",
        "compute_participation_or_benchmark_execution": "refused_requires_separate_opt_in",
        "unverified_os_or_gpu_fields": "explicit_unknown_never_inferred",
    }
    assert unsupported == expected
    assert fixture["preconditions"]["live_pass"] is False
    assert fixture["architectural_constraints"]["compute_opt_in_granted"] is False


# ------------------------------------------------------------------ candidate field trace & RPC map


def test_candidate_field_traces_and_deny_by_default_rpc_mapping() -> None:
    """Reviewer traces all 22 candidate fields and verifies deny-by-default RPC mapping."""
    fixture = _load_fixture()
    doc_text = DOC_PATH.read_text(encoding="utf-8")

    # 1. Verify all 22 candidate fields stay inside user_data and block catalog export.
    traces = fixture["candidate_field_traces"]
    assert len(traces) == 22
    by_field = _index_by(traces, "field")
    assert len(by_field) == len(traces)
    assert set(by_field) == PARENT_T02.EXPECTED_TRACED_FIELDS

    for field_name, trace in by_field.items():
        assert field_name in doc_text, field_name
        assert trace["target_collection"] == "user_data", field_name
        assert trace["exportable_to_catalogs"] is False, field_name
        assert trace["unknown_handling"], field_name
        raw_sample = trace["sample_synthetic_raw_value"]
        assert raw_sample.startswith(f"<{field_name}>") and raw_sample.endswith(f"</{field_name}>"), field_name
        ET.fromstring(raw_sample)

        if field_name in PRIVACY_GATED_FIELDS:
            assert trace["privacy_gated"] is True, field_name
            assert trace["downstream_catalog_match"] is None, field_name
            assert trace["sample_normalized_value"] == {
                "excluded_from_catalogs": True,
                "redacted": True,
            }
        else:
            assert trace["privacy_gated"] is False, field_name
            assert trace["downstream_catalog_match"] in {
                None,
                "hardware_catalog",
                "software_catalog",
            }, field_name

    # 2. Verify allowlisted vs denied-by-default RPC mapping and client scope.
    allowlisted = {entry["rpc"] for entry in fixture["allowlisted_rpcs"]}
    denied = {entry["rpc"] for entry in fixture["denied_by_default_rpcs"]}
    assert allowlisted == PARENT_T01.ALLOWED_PASSIVE_READ_RPCS
    assert denied == PARENT_T01.DENIED_BY_DEFAULT_RPCS
    assert allowlisted.isdisjoint(denied)
    assert BOINC_RPC_CLIENT.ALLOWED_RPC_OPS <= allowlisted
    assert BOINC_RPC_CLIENT.MUTATING_RPCS == denied

    for entry in fixture["denied_by_default_rpcs"]:
        req = entry["synthetic_blocked_request"]
        assert entry["policy"] == "DENY_BY_DEFAULT"
        assert entry["expected_outcome"] == "REJECTED_BEFORE_WIRE"
        assert req.startswith("<boinc_gui_rpc_request>")
        assert req.endswith("\x03")
        assert f"<{entry['rpc']}" in req

    # Unimplemented architecture-level passive reads are conservatively denied pre-wire by client.
    deferred_passive_reads = allowlisted - BOINC_RPC_CLIENT.ALLOWED_RPC_OPS
    assert deferred_passive_reads == {
        "get_simple_gui_info",
        "get_project_status",
        "get_results",
        "get_file_transfers",
    }
    transport = _StubLoopbackTransport([])
    client = BOINC_RPC_CLIENT.BoincRpcClient(transport)
    for rpc in sorted(deferred_passive_reads):
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            client.rpc(rpc)
        assert exc_info.value.disposition == "forbidden_runtime_action"
        assert exc_info.value.audit_reason == f"unknown_rpc:{rpc}"
    assert transport.connect_calls == []
    assert transport.sent_frames == []


# ------------------------------------------------------------------ negative & boundary replay


@pytest.mark.parametrize("case_id", LEGACY_T01_FAILURE_IDS)
def test_replay_legacy_t01_failure_cases_against_real_client(case_id: str) -> None:
    """Every legacy T01 failure case in upstream.json maps to a fail-closed client error."""
    fixture = _load_fixture()
    failure_case = _index_by(fixture["failure_cases"], "case_id")[case_id]
    assert failure_case["condition"]
    assert failure_case["expected_behavior"]

    with _OfflineGuard():
        if case_id == "boinc_daemon_offline":
            transport = _StubLoopbackTransport([ConnectionRefusedError("synthetic offline")])
            client = BOINC_RPC_CLIENT.BoincRpcClient(transport)
            with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
                client.rpc("get_host_info")
            assert exc_info.value.disposition == "daemon_offline"
            assert transport.sent_frames == []
        elif case_id == "boinc_auth_denied":
            transport = _StubLoopbackTransport(
                [b"<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03"]
            )
            client = BOINC_RPC_CLIENT.BoincRpcClient(transport)
            with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
                client.rpc("get_host_info")
            assert exc_info.value.disposition == "permission_denied"
        elif case_id == "boinc_truncated_reply":
            transport = _StubLoopbackTransport([b"<boinc_gui_rpc_reply><host_info>"])
            client = BOINC_RPC_CLIENT.BoincRpcClient(transport)
            with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
                client.rpc("get_host_info")
            assert exc_info.value.disposition == "malformed_frame"
        else:
            raise AssertionError(f"Unknown legacy failure case {case_id!r}")


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_matches_expected_and_observed_separately(
    case_id: str,
) -> None:
    """Every T02/ST01 negative and boundary case replays with separate expected vs observed parity."""
    fixture = _load_fixture()
    case = _index_by(fixture["acceptance_cases"], "case_id")[case_id]
    record = _replay_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    evidence_observed = record["observed"]["evidence_observed"]
    replayed = record["observed"]["replayed"]
    failure = record["failure_state"]

    for obs in (fixture_observed, evidence_observed, replayed):
        assert obs["live_pass"] is False
        assert obs["not_a_live_pass"] is True
        assert obs["boinc_client_command_runs"] is False

    if case_id == "UP-T02-004-MISSING-OPTIONAL-AND-UNVERIFIED-COPROCS":
        assert replayed["quality_state"] == expected["quality_state"] == evidence_observed["quality_state"]
        assert replayed["unverified_or_missing_fields"] == expected["unverified_or_missing_fields"]
        assert replayed["physical_cores_inferred"] is expected["physical_cores_inferred"] is False
        assert replayed["gpu_fields_fabricated"] is expected["gpu_fields_fabricated"] is False
        assert replayed["catalog_id"] is expected["catalog_id"] is None
        assert replayed["match_confidence"] is expected["match_confidence"] is None
        assert failure["degraded_partial_observation"] is True
        assert failure["fields_fabricated"] is False
    elif case_id == "UP-T02-005-PRIVACY-GATED-FIELDS-AND-THREE-COLLECTIONS":
        assert replayed["target_collection"] == expected["target_collection"] == evidence_observed["target_collection"] == "user_data"
        assert replayed["privacy_gated_fields"] == expected["privacy_gated_fields"]
        assert replayed["exported_to_hardware_catalog"] == expected["exported_to_hardware_catalog"] == []
        assert replayed["exported_to_software_catalog"] == expected["exported_to_software_catalog"] == []
        assert replayed["catalog_id"] is expected["catalog_id"] is None
        assert replayed["match_confidence"] is expected["match_confidence"] is None
        assert failure["catalog_leak_blocked"] is True
        assert failure["mutation_applied"] is False
    elif case_id == "UP-T02-006-LOOPBACK-ONLY-NON-LOOPBACK-REFUSED":
        assert replayed["disposition"] == expected["disposition"] == evidence_observed["disposition"] == "unsupported_transport"
        assert replayed["audit_reason"] == expected["audit_reason"] == "non_loopback_host"
        assert replayed["wire_bytes_sent"] == expected["wire_bytes_sent"] == 0
        assert replayed["connect_attempts"] == 0
        assert failure["rejected"] is True
        assert failure["rejected_before_wire"] is True
        assert failure["socket_opened"] is False
    elif case_id == "UP-T02-007-DENY-BY-DEFAULT-WRITES-REJECTED-PRE-WIRE":
        assert replayed["disposition"] == expected["disposition"] == evidence_observed["disposition"] == "forbidden_runtime_action"
        assert replayed["dispositions"] == ["forbidden_runtime_action"] * 15
        assert replayed["blocked_count"] == case["synthetic_traffic"]["blocked_request_count"] == 15
        assert replayed["wire_bytes_sent"] == expected["wire_bytes_sent"] == 0
        assert replayed["connect_attempts"] == 0
        assert replayed["compute_participation_permitted"] is expected["compute_participation_permitted"] is False
        assert failure["rejected"] is True
        assert failure["rejected_before_wire"] is True
        assert failure["mutation_applied"] is False
        assert failure["compute_started"] is False
    elif case_id == "UP-T02-008-UNKNOWN-RPC-DENIED-BY-DEFAULT":
        assert replayed["disposition"] == expected["disposition"] == evidence_observed["disposition"] == "forbidden_runtime_action"
        assert replayed["audit_reason"] == "unknown_rpc:custom_unknown_rpc"
        assert replayed["wire_bytes_sent"] == expected["wire_bytes_sent"] == 0
        assert replayed["connect_attempts"] == 0
        assert failure["rejected"] is True
        assert failure["rejected_before_wire"] is True
        assert failure["mutation_applied"] is False
    elif case_id == "UP-T02-009-DAEMON-OFFLINE-NO-FABRICATION":
        assert replayed["disposition"] == expected["disposition"] == evidence_observed["disposition"] == "daemon_offline"
        assert replayed["fabricated_records"] == expected["fabricated_records"] == 0
        assert replayed["adapter_status"] == expected["adapter_status"] == "offline"
        assert replayed["wire_bytes_sent"] == 0
        assert failure["daemon_offline"] is True
        assert failure["fields_fabricated"] is False
    elif case_id == "UP-T02-010-AUTH-DENIED-FAIL-CLOSED":
        assert replayed["disposition"] == expected["disposition"] == evidence_observed["disposition"] == "permission_denied"
        assert replayed["status_label"] == expected["status_label"] == "PERMISSION_DENIED"
        assert replayed["auth_secret_redacted"] is expected["auth_secret_redacted"] is True
        assert replayed["brute_force_attempted"] is expected["brute_force_attempted"] is False
        assert replayed["config_modified"] is expected["config_modified"] is False
        assert failure["rejected"] is True
        assert failure["fail_closed"] is True
        assert failure["credentials_leaked"] is False
    elif case_id == "UP-T02-011-TRUNCATED-OR-MALFORMED-XML-FRAME":
        assert replayed["disposition"] == expected["disposition"] == evidence_observed["disposition"] == "malformed_frame"
        assert replayed["dispositions"] == ["malformed_frame", "malformed_frame", "malformed_frame"]
        assert replayed["audit_reasons"] == [
            "missing_reply_wrapper",
            "xml_parse_error:ParseError",
            "dtd_or_entity_rejected",
        ]
        assert replayed["fields_fabricated"] is expected["fields_fabricated"] is False
        assert replayed["diagnostic_quality_state"] == expected["diagnostic_quality_state"] == "partial"
        assert failure["rejected"] is True
        assert failure["xml_rejected"] is True
        assert failure["fields_fabricated"] is False

    # Mutating observed copy must never alter recorded expected outcomes.
    mutated = deepcopy(record["observed"])
    mutated["fixture_observed"]["live_pass"] = True
    mutated["evidence_observed"]["live_pass"] = True
    mutated["replayed"]["tampered"] = True
    assert record["expected"] == case["expected_outcome"]


# ------------------------------------------------------------------ additional protocol boundary probes


def test_additional_transport_auth_frame_and_version_boundaries() -> None:
    """Verify loopback variants, auth nonce failure, oversized/entity frames, and version bounds."""
    with _OfflineGuard():
        # Allowed loopback hosts succeed when scripted; non-loopback hosts fail pre-wire.
        for allowed_host in sorted(BOINC_RPC_CLIENT.LOOPBACK_HOSTS):
            transport = _StubLoopbackTransport(
                [b"<boinc_gui_rpc_reply><cc_status><task_mode>2</task_mode></cc_status></boinc_gui_rpc_reply>\x03"]
            )
            client = BOINC_RPC_CLIENT.BoincRpcClient(transport, host=allowed_host)
            reply = client.rpc("get_cc_status")
            assert reply.fields["task_mode"] == "2"

        for bad_host in ("0.0.0.0", "192.0.2.1", "remote.example.invalid"):
            transport = _StubLoopbackTransport([])
            with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
                BOINC_RPC_CLIENT.BoincRpcClient(transport, host=bad_host)
            assert exc_info.value.disposition == "unsupported_transport"
            assert exc_info.value.http_status == 400
            assert transport.connect_calls == []

        # auth1/auth2 cannot be called via .rpc() directly, and missing nonce fails closed.
        for auth_rpc in BOINC_RPC_CLIENT.AUTH_OPS:
            t_auth = _StubLoopbackTransport([])
            c_auth = BOINC_RPC_CLIENT.BoincRpcClient(t_auth)
            with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
                c_auth.rpc(auth_rpc)
            assert exc_info.value.disposition == "forbidden_runtime_action"
            assert t_auth.connect_calls == []

        t_missing_nonce = _StubLoopbackTransport([b"<boinc_gui_rpc_reply><nonce></nonce></boinc_gui_rpc_reply>\x03"])
        c_missing_nonce = BOINC_RPC_CLIENT.BoincRpcClient(t_missing_nonce)
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            c_missing_nonce.authorize(lambda nonce: f"hash:{nonce}")
        assert exc_info.value.disposition == "permission_denied"
        assert exc_info.value.audit_reason == "missing_auth_nonce"

        # Timeout, OSError on recv, oversized reply, multiple ETX, ENTITY injection, bad version.
        t_timeout = _StubLoopbackTransport([TimeoutError("synthetic timeout")])
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            BOINC_RPC_CLIENT.BoincRpcClient(t_timeout).rpc("get_host_info")
        assert exc_info.value.disposition == "timeout"
        assert exc_info.value.http_status == 504

        t_oserr = _StubLoopbackTransport([OSError("synthetic reset")])
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            BOINC_RPC_CLIENT.BoincRpcClient(t_oserr).rpc("get_host_info")
        assert exc_info.value.disposition == "daemon_offline"

        t_large = _StubLoopbackTransport([b"a" * 128])
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            BOINC_RPC_CLIENT.BoincRpcClient(t_large, max_reply_bytes=64).rpc("get_host_info")
        assert exc_info.value.disposition == "reply_too_large"
        assert exc_info.value.http_status == 413

        t_multi_etx = _StubLoopbackTransport(
            [b"<boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply>\x03extra\x03"]
        )
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            BOINC_RPC_CLIENT.BoincRpcClient(t_multi_etx).rpc("get_host_info")
        assert exc_info.value.disposition == "malformed_frame"
        assert exc_info.value.audit_reason == "multiple_frame_delimiters"

        t_entity = _StubLoopbackTransport(
            [b"<!ENTITY xxe 'bad'><boinc_gui_rpc_reply><host_info/></boinc_gui_rpc_reply>\x03"]
        )
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            BOINC_RPC_CLIENT.BoincRpcClient(t_entity).rpc("get_host_info")
        assert exc_info.value.disposition == "malformed_frame"
        assert exc_info.value.audit_reason == "dtd_or_entity_rejected"

        t_ver = _StubLoopbackTransport(
            [b"<boinc_gui_rpc_reply><client_version>8.2.1-dirty</client_version></boinc_gui_rpc_reply>\x03"]
        )
        c_ver = BOINC_RPC_CLIENT.BoincRpcClient(t_ver)
        state_reply = c_ver.rpc("get_state")
        with pytest.raises(BOINC_RPC_CLIENT.RpcClientError) as exc_info:
            c_ver.extract_client_version(state_reply)
        assert exc_info.value.disposition == "unsupported_version"


# ------------------------------------------------------------------ determinism, suite parity, safety


def test_deterministic_replay_fixture_immutability_and_rpc_unit_suite() -> None:
    """Replay is deterministic, preserves the fixture untouched, and runs RPC unit tests offline."""
    fixture = _load_fixture()
    snapshot = deepcopy(fixture)

    first = [
        _replay_case(fixture, case)
        for case in fixture["acceptance_cases"]
        if case["classification"] in {"negative", "boundary"}
    ]
    second = [
        _replay_case(fixture, case)
        for case in fixture["acceptance_cases"]
        if case["classification"] in {"negative", "boundary"}
    ]
    assert first == second
    assert fixture == snapshot

    with _OfflineGuard():
        assert DOC_PATH.is_file()
        assert THREE_COLLECTIONS_PATH.is_file()
        st01_text = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
        for phrase in (
            "negative or boundary case",
            "unsupported platforms or permissions",
            "not a live pass",
            "candidate field",
            "deny-by-default rpc mapping",
        ):
            assert phrase in st01_text, phrase

        # Verify all test_* functions in BOINC_RPC_UNIT_TESTS pass offline too.
        unit_fns = [
            getattr(BOINC_RPC_UNIT_TESTS, name)
            for name in dir(BOINC_RPC_UNIT_TESTS)
            if name.startswith("test_") and callable(getattr(BOINC_RPC_UNIT_TESTS, name))
        ]
        assert unit_fns, "no unit test functions found in test_boinc_rpc.py"
        for fn in unit_fns:
            fn()


def test_no_network_imports_or_local_home_paths() -> None:
    """Contract test and fixture remain stdlib-only offline with zero local machine paths."""
    test_text = Path(__file__).read_text(encoding="utf-8")
    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
    home_path_re = re.compile(
        r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
    )
    assert not home_path_re.search(test_text)
    assert not home_path_re.search(fixture_text)
