"""Offline contract tests for UAD-E05-WP10-T02 (#425) and UAD-E05-WP10-T02-ST01 (#455).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/telemetry.json`` against the Folding@home client
telemetry contract (``collectors/foldingathome/client-telemetry/fah_telemetry.py``,
``docs/planning/e05/telemetry.md``, ``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, ``privacy_gated_fields``,
  ``forbidden_commands``, and all 15 original ``cases`` (``TEL-001``..``TEL-015``)
  unchanged so parent T01 tests continue to pass
- Replays all 11 T02/ST01 acceptance cases (``TEL-ACC-001``..``TEL-ACC-011``)
  verifying allowlisted status metadata, explicit dispositions
  (``healthy``, ``offline``, ``paused``, ``error``, ``permission_denied``,
  ``unknown``), fail-closed snapshot/timestamp/command/bounds checks, lineage
  digest verification/tamper detection, and recursive redaction of donor IDs,
  project/workunit fields, credentials/tokens, and network identity
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero real credentials, PII, or live telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "telemetry.json"
TELEMETRY_MODULE_PATH = (
    ROOT / "collectors" / "foldingathome" / "client-telemetry" / "fah_telemetry.py"
)
TELEMETRY_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "telemetry.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e05_wp10_t01_fah_telemetry", TELEMETRY_MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_TEL_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _TEL_MOD
_MOD_SPEC.loader.exec_module(_TEL_MOD)

CLIENT_FAMILY: str = _TEL_MOD.CLIENT_FAMILY
CONTRACT_VERSION_STR: str = _TEL_MOD.CONTRACT_VERSION_STR
CONTROL_PLANE_MODULES: frozenset[str] = _TEL_MOD.CONTROL_PLANE_MODULES
DISPOSITIONS: tuple[str, ...] = _TEL_MOD.DISPOSITIONS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _TEL_MOD.FORBIDDEN_KEY_SUBSTRINGS
FORBIDDEN_TELEMETRY_KEYS: frozenset[str] = _TEL_MOD.FORBIDDEN_TELEMETRY_KEYS
MAX_UNIT_RECORDS: int = _TEL_MOD.MAX_UNIT_RECORDS
SOURCE: str = _TEL_MOD.SOURCE
UNIT_STATES: tuple[str, ...] = _TEL_MOD.UNIT_STATES
apply = _TEL_MOD.apply
assert_no_control_plane_imports = _TEL_MOD.assert_no_control_plane_imports
find_forbidden_keys = _TEL_MOD.find_forbidden_keys
parse_telemetry = _TEL_MOD.parse_telemetry
redact_telemetry = _TEL_MOD.redact_telemetry
verify_lineage = _TEL_MOD.verify_lineage

EXPECTED_T01_CASE_IDS = (
    "TEL-001-HEALTHY-RUNNING",
    "TEL-002-OFFLINE-EXPLICIT",
    "TEL-003-ERROR-EXPLICIT",
    "TEL-004-PAUSED-EXPLICIT",
    "TEL-005-UNKNOWN-WHEN-CONNECTION-UNREPORTED",
    "TEL-006-PERMISSION-DENIED-EXPLICIT",
    "TEL-007-MALFORMED-SNAPSHOT-FAIL-CLOSED",
    "TEL-008-COMMAND-FRAME-REFUSED",
    "TEL-009-MISSING-TIMESTAMP-REFUSED",
    "TEL-010-REDACTION-BLOCKS-DONOR-IDS",
    "TEL-011-REDACTION-BLOCKS-PROJECT-NAMES",
    "TEL-012-REDACTION-BLOCKS-TOKENS-NESTED",
    "TEL-013-REDACT-OP-REPORTS-WITHOUT-EMITTING",
    "TEL-014-LINEAGE-VERIFIES",
    "TEL-015-UNKNOWN-OPERATION-REFUSED",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "TEL-ACC-001-POSITIVE-HEALTHY-ALLOWLISTED-STATUS",
    "TEL-ACC-002-NEGATIVE-REDACTION-BLOCKS-DONOR-IDS",
    "TEL-ACC-003-NEGATIVE-REDACTION-BLOCKS-PROJECT-AND-WORKUNIT-DATA",
    "TEL-ACC-004-NEGATIVE-REDACTION-BLOCKS-NESTED-TOKENS-AND-NETWORK-IDS",
    "TEL-ACC-005-BOUNDARY-REDACT-OP-NEVER-EMITS-RECORD",
    "TEL-ACC-006-BOUNDARY-EXPLICIT-DISPOSITIONS-OFFLINE-PAUSED-ERROR-UNKNOWN",
    "TEL-ACC-007-NEGATIVE-PERMISSION-DENIED-AND-UNSUPPORTED-NON-LIVE",
    "TEL-ACC-008-NEGATIVE-MALFORMED-SNAPSHOT-AND-MISSING-TIMESTAMP",
    "TEL-ACC-009-NEGATIVE-CONTROL-PLANE-FRAME-AND-UNKNOWN-OP",
    "TEL-ACC-010-BOUNDARY-BOUNDED-AGGREGATION-MAX-2048",
    "TEL-ACC-011-LINEAGE-VERIFICATION-AND-TAMPER-DETECTION",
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

SYNTHETIC_PLACEHOLDER_MARKERS = (
    "synthetic",
    "example",
    "placeholder",
    "test",
    "fake",
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_no_forbidden_keys_in_record(record: dict[str, Any], label: str) -> None:
    keys, _ = _walk_keys_and_strings(record)
    assert keys.isdisjoint(FORBIDDEN_TELEMETRY_KEYS), f"{label}: forbidden keys {keys & FORBIDDEN_TELEMETRY_KEYS}"
    for key in keys:
        assert not any(sub in key for sub in FORBIDDEN_KEY_SUBSTRINGS), f"{label}: forbidden substring in {key}"


def test_t01_keys_and_original_cases_preserved_and_replay() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == SOURCE == "foldingathome"
    assert fixture["client_family"] == CLIENT_FAMILY == "bastet-v8.5"
    assert fixture["endpoint"] == "ws://127.0.0.1:7396/api/websocket"
    assert set(fixture["privacy_gated_fields"]) <= FORBIDDEN_TELEMETRY_KEYS
    assert fixture["forbidden_commands"] == [
        "state", "config", "link", "dump", "reset", "viz", "log", "fold", "pause", "finish"
    ]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        result = apply(case["input"])
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case["case_id"]
        if expected["disposition"] == "refused":
            assert result["reason"] == expected["reason"], case["case_id"]
            continue
        assert result["reason"] == "ok", case["case_id"]
        record = result.get("record")
        if "record_status" in expected or any(
            key in expected
            for key in (
                "units_total", "units_running", "units_ready", "units_finished",
                "units_error", "units_paused", "connected", "observed_at", "lineage_present",
            )
        ):
            assert isinstance(record, dict), case["case_id"]
            assert record["collection"] == "user_data", case["case_id"]
            _assert_no_forbidden_keys_in_record(record, case["case_id"])
        if "record_status" in expected:
            assert record["status"] == expected["record_status"], case["case_id"]
        for key in (
            "units_total", "units_running", "units_ready",
            "units_finished", "units_error", "units_paused",
        ):
            if key in expected:
                assert record[key] == expected[key], f"{case['case_id']}: {key}"
        if "connected" in expected:
            assert record["connected"] == expected["connected"], case["case_id"]
        if "observed_at" in expected:
            assert record["observed_at"] == expected["observed_at"], case["case_id"]
        if expected.get("lineage_present"):
            assert record["lineage_digest"].startswith("sha256:"), case["case_id"]
            assert verify_lineage(record)["disposition"] == "accepted", case["case_id"]
        if "redacted_keys" in expected or "redacted_keys" in result:
            assert result.get("redacted_keys") == expected.get("redacted_keys", []), case["case_id"]


def test_t02_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.telemetry.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP10-T02"
    assert fixture["issue"] == 425
    assert fixture["parent"] == {"id": "UAD-E05-WP10", "issue": 138, "impl_issue": 424}
    assert fixture["subtask"] == {"id": "UAD-E05-WP10-T02-ST01", "issue": 455}
    assert fixture["issue_refs"] == [
        "UAD-E05-WP10-T01",
        "UAD-E05-WP10-T02",
        "UAD-E05-WP10-T02-ST01",
    ]
    assert fixture["upstream_references"] == [
        "https://github.com/FoldingAtHome/fah-client-bastet",
        "https://github.com/CauldronDevelopmentLLC/cbang",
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
    assert pre["passive_receive_only"] is True
    assert pre["control_plane_commands_allowed"] is False
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert set(pre["forbidden_control_plane_modules"]) == CONTROL_PLANE_MODULES

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["raw_payload_retained"] is False
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["privacy_gated_fields_excluded_from_catalogs"] is True
    assert arch["privacy_gated_fields_excluded_from_emitted_records"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    doc_text = TELEMETRY_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/telemetry.json" in doc_text
    assert "MAX_UNIT_RECORDS" in doc_text
    assert "find_forbidden_keys" in doc_text
    assert "verify_lineage" in doc_text


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
        "live_client_websocket_or_http_telemetry",
        "fah_control_or_folding_commands",
        "legacy_v7_tcp_port_36330",
        "permission_denied_or_cors_rejected",
        "connection_state_unreported",
        "disconnected_client_state",
        "missing_or_non_utc_observed_at",
        "malformed_or_non_object_snapshot",
        "unbounded_unit_records_above_2048",
        "tampered_or_missing_lineage_digest",
        "privacy_gated_donor_project_token_fields",
        "unverified_compute_tier_or_opt_in",
    }
    assert required_keys <= set(unsupported.keys())
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_acceptance_evidence_and_separated_case_records() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    cases_by_id = _index_by_id(cases)
    assert tuple(cases_by_id.keys()) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E05-WP10-T02"
    assert ev["issue"] == 425
    assert ev["subtask"] == {"id": "UAD-E05-WP10-T02-ST01", "issue": 455}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["redaction_blocks_donor_project_and_tokens"] is True

    observations = ev["case_observations"]
    assert [o["case_id"] for o in observations] == list(EXPECTED_ACCEPTANCE_CASE_IDS)

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict) and case[section], f"{cid}: {section}"

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["live_pass"] is False, cid
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid
        assert case["preconditions"]["target_collection"] == "user_data", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid


def test_acc001_healthy_allowlisted_status_and_lineage() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "TEL-ACC-001-POSITIVE-HEALTHY-ALLOWLISTED-STATUS"
    ]
    res = apply(case["input"])
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    assert res["disposition"] == exp["disposition"] == obs["disposition"] == "accepted"
    assert res["reason"] == exp["reason"] == obs["reason"] == "ok"
    assert res["redacted_keys"] == exp["redacted_keys"] == obs["redacted_keys"] == []

    record = res["record"]
    assert record["contract_version"] == CONTRACT_VERSION_STR
    assert record["source"] == SOURCE
    assert record["client_family"] == CLIENT_FAMILY
    assert record["collection"] == exp["collection"] == obs["collection"] == "user_data"
    assert record["status"] == exp["record_status"] == obs["record_status"] == "healthy"
    assert record["connected"] is exp["connected"] is True
    assert record["paused"] is exp["paused"] is False
    assert record["cpus"] == exp["cpus"] == 8
    assert record["units_total"] == exp["units_total"] == obs["units_total"] == 2
    assert record["units_running"] == exp["units_running"] == obs["units_running"] == 1
    assert record["units_ready"] == exp["units_ready"] == obs["units_ready"] == 1
    assert record["units_finished"] == exp["units_finished"] == 0
    assert record["units_error"] == exp["units_error"] == 0
    assert record["units_paused"] == exp["units_paused"] == 0
    assert record["lineage_digest"].startswith(exp["lineage_digest_prefix"])
    assert "raw_value" not in record and "snapshot" not in record
    assert verify_lineage(record)["disposition"] == "accepted"
    _assert_no_forbidden_keys_in_record(record, case["case_id"])


@pytest.mark.parametrize(
    "case_id",
    (
        "TEL-ACC-002-NEGATIVE-REDACTION-BLOCKS-DONOR-IDS",
        "TEL-ACC-003-NEGATIVE-REDACTION-BLOCKS-PROJECT-AND-WORKUNIT-DATA",
        "TEL-ACC-004-NEGATIVE-REDACTION-BLOCKS-NESTED-TOKENS-AND-NETWORK-IDS",
    ),
)
def test_acc002_to_004_redaction_blocks_donor_project_tokens_and_network_ids(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    res = apply(case["input"])
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    assert res["disposition"] == exp["disposition"] == obs["disposition"] == "accepted"
    assert res["reason"] == exp["reason"] == obs["reason"] == "ok"
    assert res["redacted_keys"] == exp["redacted_keys"] == obs["redacted_keys"]
    assert res["redacted_keys"] == find_forbidden_keys(case["input"]["snapshot"])

    record = res["record"]
    assert record["collection"] == exp["collection"] == "user_data"
    assert record["status"] == exp["record_status"] == obs["record_status"] == "healthy"
    for count_key in ("units_total", "units_running", "units_ready", "units_finished"):
        if count_key in exp:
            assert record[count_key] == exp[count_key], f"{case_id}: {count_key}"

    _assert_no_forbidden_keys_in_record(record, case_id)
    serialized = json.dumps(record, sort_keys=True)
    for sentinel in case["input"]["forbidden_sentinels"]:
        assert sentinel not in serialized, f"{case_id}: sentinel leaked: {sentinel}"
    assert exp["leaked_sentinels"] == obs["leaked_sentinels"] == []
    assert exp["exported_to_hardware_catalog"] == []
    assert exp["exported_to_software_catalog"] == []


def test_acc005_redact_telemetry_reports_without_emitting_record() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "TEL-ACC-005-BOUNDARY-REDACT-OP-NEVER-EMITS-RECORD"
    ]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    valid_res = apply({"operation": "redact_telemetry", "snapshot": case["input"]["snapshot"]})
    assert valid_res["disposition"] == exp["valid_disposition"] == obs["valid_disposition"] == "accepted"
    assert valid_res["redacted_keys"] == exp["valid_redacted_keys"] == obs["valid_redacted_keys"]
    assert ("record" in valid_res) is exp["valid_record_emitted"] is False

    malformed_res = redact_telemetry(case["input"]["malformed_snapshot"])
    assert malformed_res["disposition"] == exp["malformed_disposition"] == obs["malformed_disposition"] == "refused"
    assert malformed_res["reason"] == exp["malformed_reason"] == obs["malformed_reason"] == "malformed_snapshot"
    assert malformed_res["redacted_keys"] == exp["malformed_redacted_keys"] == obs["malformed_redacted_keys"]
    assert ("record" in malformed_res) is exp["malformed_record_emitted"] is False


def test_acc006_and_007_explicit_dispositions_and_permission_denied() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    c6 = cases["TEL-ACC-006-BOUNDARY-EXPLICIT-DISPOSITIONS-OFFLINE-PAUSED-ERROR-UNKNOWN"]
    ts = c6["input"]["observed_at"]
    offline_res = parse_telemetry(c6["input"]["snapshot"], ts)
    paused_res = parse_telemetry(c6["input"]["paused_snapshot"], ts)
    error_res = parse_telemetry(c6["input"]["error_snapshot"], ts)
    unknown_res = parse_telemetry(c6["input"]["unknown_snapshot"], ts)

    assert offline_res["record"]["status"] == c6["expected_outcome"]["offline_status"] == "offline"
    assert offline_res["record"]["connected"] is c6["expected_outcome"]["offline_connected"] is False
    assert offline_res["record"]["observed_at"] == ts

    assert paused_res["record"]["status"] == c6["expected_outcome"]["paused_status"] == "paused"
    assert paused_res["record"]["units_paused"] == c6["expected_outcome"]["paused_units"] == 1

    assert error_res["record"]["status"] == c6["expected_outcome"]["error_status"] == "error"
    assert error_res["record"]["units_error"] == c6["expected_outcome"]["error_units"] == 1
    assert "synthetic-example-error-text-never-emitted" not in json.dumps(error_res["record"])

    assert unknown_res["record"]["status"] == c6["expected_outcome"]["unknown_status"] == "unknown"
    assert unknown_res["record"]["units_total"] == c6["expected_outcome"]["unknown_units_total"] == 0

    c7 = cases["TEL-ACC-007-NEGATIVE-PERMISSION-DENIED-AND-UNSUPPORTED-NON-LIVE"]
    perm_res = apply(c7["input"])
    assert perm_res["disposition"] == c7["expected_outcome"]["disposition"] == "accepted"
    assert perm_res["record"]["status"] == c7["expected_outcome"]["record_status"] == "permission_denied"
    assert perm_res["record"]["units_total"] == c7["expected_outcome"]["units_total"] == 0
    assert perm_res["redacted_keys"] == []
    assert set(DISPOSITIONS) == {"healthy", "paused", "error", "offline", "permission_denied", "unknown"}
    assert set(UNIT_STATES) == {"running", "ready", "finished", "error", "paused"}


def test_acc008_and_009_fail_closed_validation_and_control_plane_boundary() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    c8 = cases["TEL-ACC-008-NEGATIVE-MALFORMED-SNAPSHOT-AND-MISSING-TIMESTAMP"]
    exp8 = c8["expected_outcome"]
    missing_ver = apply(c8["input"])
    assert missing_ver["disposition"] == exp8["missing_version_disposition"] == "refused"
    assert missing_ver["reason"] == exp8["missing_version_reason"] == "malformed_snapshot"

    non_obj = parse_telemetry(c8["input"]["non_object_snapshot"], c8["input"]["observed_at"])
    assert non_obj["disposition"] == exp8["non_object_disposition"] == "refused"
    assert non_obj["reason"] == exp8["non_object_reason"] == "malformed_snapshot"

    missing_ts = parse_telemetry(c8["input"]["valid_snapshot"], c8["input"]["missing_timestamp_observed_at"])
    assert missing_ts["disposition"] == exp8["missing_ts_disposition"] == "refused"
    assert missing_ts["reason"] == exp8["missing_ts_reason"] == "missing_timestamp"

    non_utc_ts = parse_telemetry(c8["input"]["valid_snapshot"], c8["input"]["non_utc_observed_at"])
    assert non_utc_ts["disposition"] == exp8["non_utc_ts_disposition"] == "refused"
    assert non_utc_ts["reason"] == exp8["non_utc_ts_reason"] == "missing_timestamp"

    c9 = cases["TEL-ACC-009-NEGATIVE-CONTROL-PLANE-FRAME-AND-UNKNOWN-OP"]
    exp9 = c9["expected_outcome"]
    parse_cmd = apply(c9["input"]["parse_command_frame"])
    redact_cmd = apply(c9["input"]["redact_command_frame"])
    unknown_op = apply(c9["input"]["unknown_operation"])
    assert parse_cmd["disposition"] == exp9["parse_cmd_disposition"] == "refused"
    assert parse_cmd["reason"] == exp9["parse_cmd_reason"] == "control_plane_frame"
    assert redact_cmd["disposition"] == exp9["redact_cmd_disposition"] == "refused"
    assert redact_cmd["reason"] == exp9["redact_cmd_reason"] == "control_plane_frame"
    assert unknown_op["disposition"] == exp9["unknown_op_disposition"] == "refused"
    assert unknown_op["reason"] == exp9["unknown_op_reason"] == "unknown_operation"

    assert set(c9["input"]["forbidden_control_plane_modules"]) == CONTROL_PLANE_MODULES
    assert_no_control_plane_imports()
    module_source = TELEMETRY_MODULE_PATH.read_text(encoding="utf-8")
    for mod_name in sorted(CONTROL_PLANE_MODULES | {"socket", "subprocess"}):
        assert f"import {mod_name}" not in module_source
        assert f"from {mod_name}" not in module_source


def test_acc010_and_011_bounded_aggregation_and_lineage_tamper_detection() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    c10 = cases["TEL-ACC-010-BOUNDARY-BOUNDED-AGGREGATION-MAX-2048"]
    exp10 = c10["expected_outcome"]
    assert MAX_UNIT_RECORDS == c10["input"]["max_unit_records"] == 2048
    at_limit_snap = {
        "info": c10["input"]["info"],
        "units": [dict(c10["input"]["unit_template"]) for _ in range(c10["input"]["max_unit_records"])],
    }
    over_limit_snap = {
        "info": c10["input"]["info"],
        "units": [dict(c10["input"]["unit_template"]) for _ in range(c10["input"]["over_limit_unit_records"])],
    }
    at_limit = parse_telemetry(at_limit_snap, c10["input"]["observed_at"])
    over_limit = parse_telemetry(over_limit_snap, c10["input"]["observed_at"])
    assert at_limit["disposition"] == exp10["at_limit_disposition"] == "accepted"
    assert at_limit["record"]["units_running"] == exp10["at_limit_units_running"] == 2048
    assert over_limit["disposition"] == exp10["over_limit_disposition"] == "refused"
    assert over_limit["reason"] == exp10["over_limit_reason"] == "unbounded_telemetry"

    c11 = cases["TEL-ACC-011-LINEAGE-VERIFICATION-AND-TAMPER-DETECTION"]
    exp11 = c11["expected_outcome"]
    parsed = apply(c11["input"])
    assert parsed["disposition"] == exp11["parse_disposition"] == "accepted"
    record = parsed["record"]
    verified = apply({"operation": "verify_lineage", "record": record})
    assert verified["disposition"] == exp11["verify_valid_disposition"] == "accepted"
    assert verified["reason"] == exp11["verify_valid_reason"] == "ok"

    tampered = dict(record)
    tampered[c11["input"]["tamper_field"]] = c11["input"]["tamper_value"]
    tamper_res = verify_lineage(tampered)
    assert tamper_res["disposition"] == exp11["verify_tampered_disposition"] == "refused"
    assert tamper_res["reason"] == exp11["verify_tampered_reason"] == "lineage_mismatch"

    no_digest = {k: v for k, v in record.items() if k != "lineage_digest"}
    missing_res = verify_lineage(no_digest)
    assert missing_res["disposition"] == exp11["verify_missing_digest_disposition"] == "refused"
    assert missing_res["reason"] == exp11["verify_missing_digest_reason"] == "missing_lineage_digest"

    bad_shape = verify_lineage(["not-a-dict"])  # type: ignore[arg-type]
    assert bad_shape["disposition"] == exp11["verify_invalid_shape_disposition"] == "refused"
    assert bad_shape["reason"] == exp11["verify_invalid_shape_reason"] == "invalid_record_shape"


def test_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for cid in (
        "TEL-ACC-001-POSITIVE-HEALTHY-ALLOWLISTED-STATUS",
        "TEL-ACC-006-BOUNDARY-EXPLICIT-DISPOSITIONS-OFFLINE-PAUSED-ERROR-UNKNOWN",
        "TEL-ACC-007-NEGATIVE-PERMISSION-DENIED-AND-UNSUPPORTED-NON-LIVE",
        "TEL-ACC-008-NEGATIVE-MALFORMED-SNAPSHOT-AND-MISSING-TIMESTAMP",
    ):
        case = cases_by_id[cid]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert record["raw_value"] is not None, cid
        assert record["quality"]["state"] in allowed_quality_states, cid
        _assert_no_forbidden_keys_in_record(record, f"{cid}:synthetic_observation")


def _walk_kv_pairs(node: Any) -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            pairs.append((str(k).lower(), v))
            pairs.extend(_walk_kv_pairs(v))
    elif isinstance(node, list):
        for item in node:
            pairs.extend(_walk_kv_pairs(item))
    return pairs


def test_fixture_contains_zero_secrets_real_credentials_or_live_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    cred_key_tokens = ("token", "passkey", "secret", "password", "api_key", "certificate")
    for section_name in ("cases", "acceptance_cases"):
        for case in fixture[section_name]:
            snapshot = case.get("input", {}).get("snapshot")
            for k, v in _walk_kv_pairs(snapshot):
                if isinstance(v, str) and any(tok in k for tok in cred_key_tokens):
                    lowered = v.lower()
                    assert any(m in lowered for m in SYNTHETIC_PLACEHOLDER_MARKERS), (
                        f"{case['case_id']}: credential-like value for {k!r} missing synthetic marker: {v}"
                    )
