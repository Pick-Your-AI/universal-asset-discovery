"""Offline contract tests for UAD-E04-WP09-T02 (#365) and UAD-E04-WP09-T02-ST01 (#396).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/benchmarks.json`` against the passive BOINC
benchmark data collection contract
(``collectors/boinc/benchmark-data-collection/boinc_benchmarks.py``,
``docs/planning/e04/benchmarks.md``,
``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``,
``schemas/observations/v1.json``, and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys and all 4 legacy ``cases`` entries unchanged
- Replays all 13 T02/ST01 acceptance cases (``BMK-001`` through ``BMK-013``):
  fresh scores, stale scores, exact 90-day freshness window boundary
  (``7776000``s fresh vs ``7776001``s stale), disabled metrics, absent
  benchmarks with zero execution, partial metrics, missing ``p_calculated``
  (unknown age explicit), non-numeric/whitespace values without score
  fabrication, ETX-delimited replies with privacy-gated fields isolated,
  missing ``<host_info>`` ``ValueError``, malformed XML ``ParseError``, and
  pre-wire rejection of all 5 ``FORBIDDEN_RPCS``
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False`` and ``not_a_live_pass=True``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real device/user
  telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from dataclasses import fields
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "benchmarks.json"
BENCHMARKS_MOD_PATH = (
    ROOT / "collectors" / "boinc" / "benchmark-data-collection" / "boinc_benchmarks.py"
)
BENCHMARKS_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "benchmarks.md"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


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


_BENCHMARKS_MOD = _load_module("uad_e04_wp09_t01_boinc_benchmarks", BENCHMARKS_MOD_PATH)
_RPC_CLIENT_MOD = _load_module("uad_e04_wp09_t02_boinc_rpc_client", RPC_CLIENT_PATH)

BENCHMARK_SPECS = _BENCHMARKS_MOD.BENCHMARK_SPECS
FORBIDDEN_RPCS: frozenset[str] = _BENCHMARKS_MOD.FORBIDDEN_RPCS
PRIVACY_GATED_FIELDS: frozenset[str] = _BENCHMARKS_MOD.PRIVACY_GATED_FIELDS
STALE_AFTER_SECONDS: int = _BENCHMARKS_MOD.STALE_AFTER_SECONDS
BenchmarkClaim = _BENCHMARKS_MOD.BenchmarkClaim
BenchmarkCollection = _BENCHMARKS_MOD.BenchmarkCollection
collect_benchmarks = _BENCHMARKS_MOD.collect_benchmarks

ALLOWED_RPC_OPS: frozenset[str] = _RPC_CLIENT_MOD.ALLOWED_RPC_OPS
MUTATING_RPCS: frozenset[str] = _RPC_CLIENT_MOD.MUTATING_RPCS
BoincRpcClient = _RPC_CLIENT_MOD.BoincRpcClient
RpcClientError = _RPC_CLIENT_MOD.RpcClientError

METRICS = ("fpops", "iops", "membw")

EXPECTED_LEGACY_CASE_IDS = (
    "fresh_scores",
    "stale_score",
    "disabled_metrics",
    "absent_benchmarks_no_execution",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "BMK-001-FRESH-ALL-METRICS",
    "BMK-002-STALE-SCORE-EXPIRED",
    "BMK-003-BOUNDARY-EXACT-FRESHNESS-WINDOW",
    "BMK-004-BOUNDARY-ONE-SECOND-PAST-FRESHNESS-WINDOW",
    "BMK-005-DISABLED-METRICS-REPORTED-AS-NULL",
    "BMK-006-ABSENT-BENCHMARKS-NO-EXECUTION",
    "BMK-007-PARTIAL-METRICS-MIXED-PRESENT-AND-ABSENT",
    "BMK-008-MISSING-CALCULATED-TIMESTAMP-EXPLICIT-UNKNOWN-AGE",
    "BMK-009-NON-NUMERIC-OR-EMPTY-VALUES-NO-FABRICATION",
    "BMK-010-ENVELOPE-ETX-AND-PRIVACY-GATED-FIELDS-ISOLATED",
    "BMK-011-MISSING-HOST-INFO-FAILS-EXPLICITLY",
    "BMK-012-MALFORMED-XML-REJECTED-NO-EXECUTION",
    "BMK-013-FORBIDDEN-BENCHMARK-AND-MUTATING-RPCS-NEVER-INVOKED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
PIN_CONTEXT_KEYS = ("pinned_revision", "ref")
UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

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
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "gui_rpc_auth",
    }
)


class _RecordingStubTransport:
    """Offline loopback stub transport that records any wire call."""

    def __init__(self) -> None:
        self.connect_calls: list[tuple[str, int]] = []
        self.sent_frames: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        raise AssertionError("recv_frame must never be reached for forbidden RPCs")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in cases}


def _claim_by_metric(collection: Any, metric: str) -> Any:
    for claim in collection.claims:
        if claim.metric == metric:
            return claim
    raise AssertionError(f"missing claim for metric {metric}")


def _walk_keys_and_strings(
    node: Any,
    *,
    current_key: str = "",
) -> tuple[set[str], list[tuple[str, str]]]:
    keys: set[str] = set()
    strings: list[tuple[str, str]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            keys.add(key_str.lower())
            sub_k, sub_s = _walk_keys_and_strings(v, current_key=key_str)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item, current_key=current_key)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append((current_key, node))
    return keys, strings


def test_t01_metadata_and_legacy_cases_preserved_intact() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["stale_after_seconds"] == STALE_AFTER_SECONDS == 7776000
    assert fixture["now"] == 1735689600.0
    code_specs = {source_field: [metric, unit] for source_field, metric, unit in BENCHMARK_SPECS}
    assert fixture["benchmark_specs"] == code_specs
    assert set(fixture["forbidden_rpcs"]) == FORBIDDEN_RPCS
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS

    legacy_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in legacy_cases) == EXPECTED_LEGACY_CASE_IDS

    now = fixture["now"]
    for case in legacy_cases:
        result = collect_benchmarks(case["host_info"], now=now)
        expected = case["expected"]
        assert result.disabled is expected["disabled"], case["case_id"]
        assert result.workload_executed is expected["workload_executed"], case["case_id"]
        for metric in METRICS:
            claim = _claim_by_metric(result, metric)
            assert claim.value == expected["values"][metric], case["case_id"]
            assert claim.unit == expected["units"][metric], case["case_id"]
            assert claim.stale is expected["stale"][metric], case["case_id"]
            assert claim.unverified is expected["unverified"], case["case_id"]


def test_t02_metadata_preconditions_and_three_collections_constraints() -> None:
    fixture = _load_fixture()
    _RPC_CLIENT_MOD.check_fixture_metadata(fixture)

    assert fixture["schema_version"] == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.benchmarks.v1"
    assert fixture["work_item"] == "UAD-E04-WP09-T02"
    assert fixture["issue"] == 365
    assert fixture["parent"] == {"id": "UAD-E04-WP09", "issue": 121, "spec_issue": 364}
    assert fixture["subtask"] == {"id": "UAD-E04-WP09-T02-ST01", "issue": 396}
    assert fixture["issue_refs"] == [
        "UAD-E04-WP09-T01",
        "UAD-E04-WP09-T02",
        "UAD-E04-WP09-T02-ST01",
    ]
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["network_scan_allowed"] is False
    assert pre["zero_benchmark_executions"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["reference_now_epoch"] == fixture["now"]
    assert pre["stale_after_seconds"] == STALE_AFTER_SECONDS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert set(arch["privacy_gated_fields_excluded_from_catalogs"]) == PRIVACY_GATED_FIELDS

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text

    doc_text = BENCHMARKS_DOC_PATH.read_text(encoding="utf-8")
    for source_field, metric, unit in BENCHMARK_SPECS:
        assert source_field in doc_text
        assert metric in doc_text
        assert unit in doc_text


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_boinc_daemon_execution",
        "active_benchmark_trigger_run_benchmarks",
        "gui_rpc_permission_denied",
        "daemon_offline_or_unreachable",
        "missing_host_info_element",
        "malformed_xml_reply",
        "disabled_or_absent_benchmarks",
        "non_numeric_benchmark_values",
        "missing_calculated_timestamp",
        "privacy_gated_fields_in_catalog",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert entry["state"], key
        assert entry["disposition"], key
        assert entry["reason"], key


def test_acceptance_cases_separate_preconditions_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_ACCEPTANCE_CASE_IDS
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
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["not_a_live_pass"] is True
        assert case["expected_outcome"]["workload_executed"] is False
        assert case["observed_outcome"]["workload_executed"] is False


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:10])
def test_replay_collection_cases_against_t01_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    pre = case["preconditions"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    result = collect_benchmarks(case["input"]["host_info"], now=pre["now"])

    assert result.disabled is expected["disabled"] is observed["disabled"]
    assert result.workload_executed is expected["workload_executed"] is observed["workload_executed"] is False

    for metric in METRICS:
        claim = _claim_by_metric(result, metric)
        assert claim.value == expected["values"][metric]
        assert claim.unit == expected["units"][metric]
        assert claim.stale is expected["stale"][metric] is observed["stale"][metric]
        assert claim.unverified is expected["unverified"] is observed["unverified"] is True
        if "source_fields" in expected:
            assert claim.source_field == expected["source_fields"][metric]
        if "source_values" in expected:
            assert claim.source_value == expected["source_values"][metric]
        if "calculated_at" in expected:
            assert claim.calculated_at == expected["calculated_at"]


def test_freshness_window_boundary_is_strictly_greater_than_90_days() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])
    now = fixture["now"]

    exact = cases["BMK-003-BOUNDARY-EXACT-FRESHNESS-WINDOW"]
    exact_res = collect_benchmarks(exact["input"]["host_info"], now=now)
    assert all(not c.stale for c in exact_res.claims)
    assert now - float(_claim_by_metric(exact_res, "fpops").calculated_at) == STALE_AFTER_SECONDS

    past = cases["BMK-004-BOUNDARY-ONE-SECOND-PAST-FRESHNESS-WINDOW"]
    past_res = collect_benchmarks(past["input"]["host_info"], now=now)
    assert all(c.stale for c in past_res.claims)
    assert now - float(_claim_by_metric(past_res, "fpops").calculated_at) == STALE_AFTER_SECONDS + 1


@pytest.mark.parametrize(
    ("case_id", "exc_type"),
    (
        ("BMK-011-MISSING-HOST-INFO-FAILS-EXPLICITLY", ValueError),
        ("BMK-012-MALFORMED-XML-REJECTED-NO-EXECUTION", ET.ParseError),
    ),
)
def test_replay_error_cases_fail_explicitly_with_zero_execution(
    case_id: str, exc_type: type[Exception]
) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(exc_type) as exc_info:
        collect_benchmarks(case["input"]["host_info"], now=case["preconditions"]["now"])

    if "message_substring" in expected:
        assert expected["message_substring"] in str(exc_info.value)
    assert expected["scores_fabricated"] is False
    assert expected["workload_executed"] is False
    assert observed["raises"] == exc_type.__name__
    assert observed["workload_executed"] is False


def test_replay_forbidden_rpcs_rejected_pre_wire_with_zero_wire_bytes() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "BMK-013-FORBIDDEN-BENCHMARK-AND-MUTATING-RPCS-NEVER-INVOKED"
    ]
    forbidden = case["input"]["forbidden_rpcs"]

    assert set(forbidden) == FORBIDDEN_RPCS
    assert FORBIDDEN_RPCS <= MUTATING_RPCS
    assert "get_host_info" in ALLOWED_RPC_OPS
    assert FORBIDDEN_RPCS.isdisjoint(ALLOWED_RPC_OPS)

    transport = _RecordingStubTransport()
    client = BoincRpcClient(transport, host="127.0.0.1", port=31416)

    for rpc_name in [*forbidden, "unlisted_benchmark_trigger"]:
        with pytest.raises(RpcClientError) as exc_info:
            client.rpc(rpc_name)
        assert exc_info.value.disposition == case["expected_outcome"]["disposition"]

    assert transport.connect_calls == []
    assert transport.sent_frames == []


def test_acceptance_evidence_records_every_case_with_refs_and_non_live_markers() -> None:
    fixture = _load_fixture()
    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E04-WP09-T02"
    assert evidence["issue"] == 365
    assert evidence["subtask"] == {"id": "UAD-E04-WP09-T02-ST01", "issue": 396}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["workload_executed"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = evidence["case_observations"]
    assert tuple(o["case_id"] for o in observations) == EXPECTED_ACCEPTANCE_CASE_IDS

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for idx, obs in enumerate(observations):
        case = cases_by_id[obs["case_id"]]
        assert obs["classification"] == case["classification"]
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert obs["observed_outcome"]["offline_verification"] is True
        assert obs["observed_outcome"]["live_pass"] is False
        assert obs["observed_outcome"]["not_a_live_pass"] is True
        assert obs["observed_outcome"]["workload_executed"] is False


def test_synthetic_observations_conform_to_v1_envelope_and_privacy_boundaries() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    for model in (BenchmarkClaim, BenchmarkCollection):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "BMK-001-FRESH-ALL-METRICS",
        "BMK-010-ENVELOPE-ETX-AND-PRIVACY-GATED-FIELDS-ISOLATED",
    ):
        case = cases_by_id[case_id]
        assert case["preconditions"]["target_collection"] == "user_data"
        record = case["input"]["v1_observation"]
        assert required_fields <= set(record.keys()), case_id
        assert set(record.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{case_id}: {uuid_field}"
        assert record["schema_version"] == "1.0.0"
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["raw_value"] is not None
        assert record["quality"]["state"] in allowed_quality_states


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"

    for key, text in strings:
        if UNDASHED_HEX_RE.search(text):
            assert key in PIN_CONTEXT_KEYS, f"Unexpected undashed hex in key {key!r}"
