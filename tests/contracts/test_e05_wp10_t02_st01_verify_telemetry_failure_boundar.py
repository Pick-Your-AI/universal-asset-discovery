"""Offline ST01 negative and boundary contract replay tests for UAD-E05-WP10-T02-ST01 (#455).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/telemetry.json``
against the real Folding@home v8.5 passive client telemetry contract
(``collectors/foldingathome/client-telemetry/fah_telemetry.py`` and
``collectors/foldingathome/client.py``) and checks:
- Separate recording and verification of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``, and
  ``workload_executed=False``
- Unsupported platforms, transports, and permission denials (live WebSocket/HTTP
  prohibition, control-plane command frames, legacy v7 TCP port 36330,
  permission_denied / CORS rejection without config.xml edits, unreported
  connection flag -> ``unknown``, disconnected -> ``offline``, malformed
  snapshots, missing/non-UTC ``observed_at``, unbounded units > 2048, tampered
  or missing lineage digest, and unverified compute opt-in)
- Redaction fixture enforcement blocking accidental donor IDs, project/workunit
  fields, nested tokens/passkeys/secrets, and network identifiers at any depth
- PostgreSQL three-collection separation (``user_data`` vs ``hardware_catalog`` /
  ``software_catalog``), ``schemas/observations/v1.json`` envelope compliance,
  and unique ``sys.modules`` registration (``uad_e05_wp10_t02_st01_*``) before
  ``exec_module``.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "telemetry.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp10_t02_telemetry.py"
FAH_DIR = ROOT / "collectors" / "foldingathome"
TELEMETRY_MODULE_PATH = FAH_DIR / "client-telemetry" / "fah_telemetry.py"
CLIENT_MODULE_PATH = FAH_DIR / "client.py"
WORK_ITEM_SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP10-T02-ST01.md"
TELEMETRY_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "telemetry.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_CLIENT_MOD_KEY = "uad_e05_wp10_t02_st01_client"
ST01_TELEMETRY_MOD_KEY = "uad_e05_wp10_t02_st01_fah_telemetry"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique ST01 sys.modules key registered before exec_module."""
    assert mod_name.startswith("uad_e05_wp10_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CLIENT_MOD = _load_st01_module(ST01_CLIENT_MOD_KEY, CLIENT_MODULE_PATH)
_TEL_MOD = _load_st01_module(ST01_TELEMETRY_MOD_KEY, TELEMETRY_MODULE_PATH)

DiscoveryState = _CLIENT_MOD.DiscoveryState
FORBIDDEN_CLIENT_COMMANDS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_COMMANDS
FORBIDDEN_STATE_ACTIONS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_STATE_ACTIONS
Policy = _CLIENT_MOD.Policy
assess_client = _CLIENT_MOD.assess_client
classify_cmd = _CLIENT_MOD.classify_cmd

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

NEGATIVE_ACCEPTANCE_CASE_IDS = (
    "TEL-ACC-002-NEGATIVE-REDACTION-BLOCKS-DONOR-IDS",
    "TEL-ACC-003-NEGATIVE-REDACTION-BLOCKS-PROJECT-AND-WORKUNIT-DATA",
    "TEL-ACC-004-NEGATIVE-REDACTION-BLOCKS-NESTED-TOKENS-AND-NETWORK-IDS",
    "TEL-ACC-007-NEGATIVE-PERMISSION-DENIED-AND-UNSUPPORTED-NON-LIVE",
    "TEL-ACC-008-NEGATIVE-MALFORMED-SNAPSHOT-AND-MISSING-TIMESTAMP",
    "TEL-ACC-009-NEGATIVE-CONTROL-PLANE-FRAME-AND-UNKNOWN-OP",
)

BOUNDARY_ACCEPTANCE_CASE_IDS = (
    "TEL-ACC-005-BOUNDARY-REDACT-OP-NEVER-EMITS-RECORD",
    "TEL-ACC-006-BOUNDARY-EXPLICIT-DISPOSITIONS-OFFLINE-PAUSED-ERROR-UNKNOWN",
    "TEL-ACC-010-BOUNDARY-BOUNDED-AGGREGATION-MAX-2048",
)

NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASE_IDS = (
    NEGATIVE_ACCEPTANCE_CASE_IDS + BOUNDARY_ACCEPTANCE_CASE_IDS
)

ALL_ACCEPTANCE_CASE_IDS = (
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

T01_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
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
    "TEL-015-UNKNOWN-OPERATION-REFUSED",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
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
)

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
    assert keys.isdisjoint(FORBIDDEN_TELEMETRY_KEYS), (
        f"{label}: forbidden keys {keys & FORBIDDEN_TELEMETRY_KEYS}"
    )
    for key in keys:
        assert not any(sub in key for sub in FORBIDDEN_KEY_SUBSTRINGS), (
            f"{label}: forbidden substring in {key}"
        )


def _apply_isolated(operation: dict[str, Any]) -> dict[str, Any]:
    """Run apply() with input immutability check and ST01 client module bound."""
    payload = copy.deepcopy(operation)
    snapshot_before = copy.deepcopy(payload)
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        result = apply(payload)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client
    assert payload == snapshot_before, "apply() mutated input operation"
    return result


def _parse_isolated(snapshot: Any, observed_at: Any) -> dict[str, Any]:
    snap_copy = copy.deepcopy(snapshot)
    snap_before = copy.deepcopy(snap_copy)
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        result = parse_telemetry(snap_copy, observed_at)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client
    assert snap_copy == snap_before, "parse_telemetry() mutated snapshot"
    return result


def _redact_isolated(snapshot: Any) -> dict[str, Any]:
    snap_copy = copy.deepcopy(snapshot)
    snap_before = copy.deepcopy(snap_copy)
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        result = redact_telemetry(snap_copy)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client
    assert snap_copy == snap_before, "redact_telemetry() mutated snapshot"
    return result


# ------------------------------------------------------------------ isolation & hygiene


def test_st01_module_isolation_and_repo_layout() -> None:
    assert ST01_CLIENT_MOD_KEY.startswith("uad_e05_wp10_t02_st01_")
    assert ST01_TELEMETRY_MOD_KEY.startswith("uad_e05_wp10_t02_st01_")
    assert sys.modules[ST01_CLIENT_MOD_KEY] is _CLIENT_MOD
    assert sys.modules[ST01_TELEMETRY_MOD_KEY] is _TEL_MOD
    assert Path(_CLIENT_MOD.__file__).resolve() == CLIENT_MODULE_PATH.resolve()
    assert Path(_TEL_MOD.__file__).resolve() == TELEMETRY_MODULE_PATH.resolve()

    for path in (
        FIXTURE_PATH,
        PARENT_TEST_PATH,
        TELEMETRY_MODULE_PATH,
        CLIENT_MODULE_PATH,
        WORK_ITEM_SPEC_PATH,
        TELEMETRY_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert_no_control_plane_imports()
    module_source = TELEMETRY_MODULE_PATH.read_text(encoding="utf-8")
    for mod_name in sorted(CONTROL_PLANE_MODULES | {"socket", "subprocess"}):
        assert f"import {mod_name}" not in module_source
        assert f"from {mod_name}" not in module_source


def test_st01_fixture_metadata_preconditions_and_separate_outcomes() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.telemetry.v1"
    assert fixture["work_item"] == "UAD-E05-WP10-T02"
    assert fixture["issue"] == 425
    assert fixture["subtask"] == {"id": "UAD-E05-WP10-T02-ST01", "issue": 455}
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

    cases = fixture["acceptance_cases"]
    cases_by_id = _index_by_id(cases)
    assert tuple(cases_by_id.keys()) == ALL_ACCEPTANCE_CASE_IDS

    neg_ids = tuple(c["case_id"] for c in cases if c["classification"] == "negative")
    bnd_ids = tuple(c["case_id"] for c in cases if c["classification"] == "boundary")
    assert neg_ids == NEGATIVE_ACCEPTANCE_CASE_IDS
    assert bnd_ids == BOUNDARY_ACCEPTANCE_CASE_IDS

    ev = fixture["acceptance_evidence"]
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
    assert [o["case_id"] for o in observations] == list(ALL_ACCEPTANCE_CASE_IDS)

    for idx, obs_entry in enumerate(observations):
        cid = obs_entry["case_id"]
        case = cases_by_id[cid]
        c_pre = case["preconditions"]
        c_inp = case["input"]
        c_exp = case["expected_outcome"]
        c_fail = case["failure_state"]
        c_obs = case["observed_outcome"]

        assert c_pre is not c_exp
        assert c_exp is not c_obs
        assert c_fail is not c_obs
        assert c_inp is not c_obs
        assert obs_entry["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs_entry["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        assert c_pre["synthetic_only"] is True, cid
        assert c_pre["live_operations"] is False, cid
        assert c_pre["live_pass"] is False, cid
        assert c_pre["compute_opt_in_granted"] is False, cid
        assert c_pre["target_collection"] == "user_data", cid
        assert c_fail["not_a_live_pass"] is True, cid
        assert c_fail["workload_executed"] is False, cid
        assert "live_pass" not in c_exp, cid
        assert c_obs["live_pass"] is False, cid
        assert c_obs["not_a_live_pass"] is True, cid
        assert c_obs["offline_verification"] is True, cid
        assert c_obs["workload_executed"] is False, cid
        assert obs_entry["observed_outcome"]["live_pass"] is False, cid
        assert obs_entry["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs_entry["observed_outcome"]["workload_executed"] is False, cid


def test_st01_unsupported_platforms_permissions_and_client_boundary() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert EXPECTED_UNSUPPORTED_KEYS <= set(unsupported.keys())

    supported_false_keys = {
        "live_client_websocket_or_http_telemetry",
        "fah_control_or_folding_commands",
        "legacy_v7_tcp_port_36330",
        "missing_or_non_utc_observed_at",
        "malformed_or_non_object_snapshot",
        "unbounded_unit_records_above_2048",
        "tampered_or_missing_lineage_digest",
        "privacy_gated_donor_project_token_fields",
        "unverified_compute_tier_or_opt_in",
    }
    supported_true_keys = {
        "permission_denied_or_cors_rejected",
        "connection_state_unreported",
        "disconnected_client_state",
    }

    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key
        if key in supported_false_keys:
            assert entry["supported"] is False, key
        if key in supported_true_keys:
            assert entry["supported"] is True, key

    # Verify sibling client discovery boundary decisions without side effects.
    assert assess_client({"installed": False, "running": False}).state is DiscoveryState.MISSING
    assert assess_client({"installed": True, "running": False}).state is DiscoveryState.STOPPED

    v7_dec = assess_client({"installed": True, "running": True, "version": "7.6.21", "reachable": True})
    assert v7_dec.state is DiscoveryState.UNSUPPORTED
    assert v7_dec.side_effects == ()

    unreach_dec = assess_client({"installed": True, "running": True, "version": "8.5.7", "reachable": False})
    assert unreach_dec.state is DiscoveryState.UNAVAILABLE
    assert "36330" in unreach_dec.reason
    assert unreach_dec.side_effects == ()

    cors_dec = assess_client(
        {"installed": True, "running": True, "version": "8.5.7", "reachable": True, "origin_rejected": True}
    )
    assert cors_dec.state is DiscoveryState.PERMISSION_DENIED
    assert "config.xml" in cors_dec.reason
    assert cors_dec.side_effects == ()


# ------------------------------------------------------------------ negative & boundary replay


@pytest.mark.parametrize(
    "case_id",
    (
        "TEL-ACC-002-NEGATIVE-REDACTION-BLOCKS-DONOR-IDS",
        "TEL-ACC-003-NEGATIVE-REDACTION-BLOCKS-PROJECT-AND-WORKUNIT-DATA",
        "TEL-ACC-004-NEGATIVE-REDACTION-BLOCKS-NESTED-TOKENS-AND-NETWORK-IDS",
    ),
)
def test_st01_negative_redaction_cases_block_sentinels_and_match_expected_and_observed(
    case_id: str,
) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] == "negative"

    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    assert fail["redaction_enforced"] is True
    assert fail["not_a_live_pass"] is True
    assert obs["live_pass"] is False

    res = _apply_isolated(case["input"])
    res_repeat = _apply_isolated(case["input"])
    assert res == res_repeat

    # Separate verification against expected_outcome.
    assert res["disposition"] == exp["disposition"] == "accepted"
    assert res["reason"] == exp["reason"] == "ok"
    assert res["redacted_keys"] == exp["redacted_keys"]
    assert res["redacted_keys"] == find_forbidden_keys(case["input"]["snapshot"])
    record = res["record"]
    assert record["collection"] == exp["collection"] == "user_data"
    assert record["status"] == exp["record_status"] == "healthy"
    for count_key in ("units_total", "units_running", "units_ready", "units_finished"):
        if count_key in exp:
            assert record[count_key] == exp[count_key], f"{case_id}: {count_key}"

    # Independent verification against observed_outcome.
    assert res["disposition"] == obs["disposition"]
    assert res["reason"] == obs["reason"]
    assert record["status"] == obs["record_status"]
    assert res["redacted_keys"] == obs["redacted_keys"]
    for count_key in ("units_total", "units_running", "units_ready", "units_finished"):
        if count_key in obs:
            assert record[count_key] == obs[count_key], f"{case_id}: {count_key}"

    # Verify zero leakage of sentinels or forbidden keys, and no catalog export.
    _assert_no_forbidden_keys_in_record(record, case_id)
    serialized = json.dumps(record, sort_keys=True)
    for sentinel in case["input"]["forbidden_sentinels"]:
        assert sentinel not in serialized, f"{case_id}: sentinel leaked: {sentinel}"
    assert exp["leaked_sentinels"] == []
    assert obs["leaked_sentinels"] == []
    assert exp["exported_to_hardware_catalog"] == []
    assert exp["exported_to_software_catalog"] == []
    assert verify_lineage(record)["disposition"] == "accepted"


def test_st01_boundary_redact_op_never_emits_record_on_valid_or_malformed() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "TEL-ACC-005-BOUNDARY-REDACT-OP-NEVER-EMITS-RECORD"
    ]
    assert case["classification"] == "boundary"
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    valid_res = _apply_isolated({"operation": "redact_telemetry", "snapshot": case["input"]["snapshot"]})
    assert valid_res["disposition"] == exp["valid_disposition"] == "accepted"
    assert valid_res["disposition"] == obs["valid_disposition"]
    assert valid_res["redacted_keys"] == exp["valid_redacted_keys"]
    assert valid_res["redacted_keys"] == obs["valid_redacted_keys"]
    assert ("record" in valid_res) is exp["valid_record_emitted"] is False

    malformed_res = _redact_isolated(case["input"]["malformed_snapshot"])
    assert malformed_res["disposition"] == exp["malformed_disposition"] == "refused"
    assert malformed_res["disposition"] == obs["malformed_disposition"]
    assert malformed_res["reason"] == exp["malformed_reason"] == fail["malformed_refusal_reason"]
    assert malformed_res["reason"] == obs["malformed_reason"] == "malformed_snapshot"
    assert malformed_res["redacted_keys"] == exp["malformed_redacted_keys"]
    assert malformed_res["redacted_keys"] == obs["malformed_redacted_keys"]
    assert ("record" in malformed_res) is exp["malformed_record_emitted"] is False


def test_st01_boundary_explicit_dispositions_and_negative_permission_denied() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    c6 = cases["TEL-ACC-006-BOUNDARY-EXPLICIT-DISPOSITIONS-OFFLINE-PAUSED-ERROR-UNKNOWN"]
    assert c6["classification"] == "boundary"
    exp6 = c6["expected_outcome"]
    obs6 = c6["observed_outcome"]
    fail6 = c6["failure_state"]
    ts = c6["input"]["observed_at"]

    offline_res = _parse_isolated(c6["input"]["snapshot"], ts)
    paused_res = _parse_isolated(c6["input"]["paused_snapshot"], ts)
    error_res = _parse_isolated(c6["input"]["error_snapshot"], ts)
    unknown_res = _parse_isolated(c6["input"]["unknown_snapshot"], ts)

    assert offline_res["record"]["status"] == exp6["offline_status"] == obs6["offline_status"] == "offline"
    assert offline_res["record"]["connected"] is exp6["offline_connected"] is False
    assert offline_res["record"]["observed_at"] == ts

    assert paused_res["record"]["status"] == exp6["paused_status"] == obs6["paused_status"] == "paused"
    assert paused_res["record"]["units_paused"] == exp6["paused_units"] == 1

    assert error_res["record"]["status"] == exp6["error_status"] == obs6["error_status"] == "error"
    assert error_res["record"]["units_error"] == exp6["error_units"] == 1
    assert fail6["error_text_suppressed"] is True
    assert exp6["error_description_emitted"] is False
    assert "synthetic-example-error-text-never-emitted" not in json.dumps(error_res["record"])

    assert unknown_res["record"]["status"] == exp6["unknown_status"] == obs6["unknown_status"] == "unknown"
    assert unknown_res["record"]["units_total"] == exp6["unknown_units_total"] == 0
    assert fail6["unreported_connection_not_guessed"] is True

    c7 = cases["TEL-ACC-007-NEGATIVE-PERMISSION-DENIED-AND-UNSUPPORTED-NON-LIVE"]
    assert c7["classification"] == "negative"
    exp7 = c7["expected_outcome"]
    obs7 = c7["observed_outcome"]
    fail7 = c7["failure_state"]

    perm_res = _apply_isolated(c7["input"])
    assert perm_res["disposition"] == exp7["disposition"] == obs7["disposition"] == "accepted"
    assert perm_res["reason"] == exp7["reason"] == "ok"
    assert perm_res["record"]["status"] == exp7["record_status"] == obs7["record_status"] == "permission_denied"
    assert perm_res["record"]["units_total"] == exp7["units_total"] == obs7["units_total"] == 0
    assert perm_res["redacted_keys"] == exp7["redacted_keys"] == []
    assert fail7["permission_state"] == "permission_denied"
    assert exp7["config_xml_modified"] is False
    assert exp7["legacy_v7_fallback_attempted"] is False
    assert set(DISPOSITIONS) == {"healthy", "paused", "error", "offline", "permission_denied", "unknown"}
    assert set(UNIT_STATES) == {"running", "ready", "finished", "error", "paused"}


def test_st01_negative_malformed_timestamp_and_control_plane_boundaries() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    c8 = cases["TEL-ACC-008-NEGATIVE-MALFORMED-SNAPSHOT-AND-MISSING-TIMESTAMP"]
    assert c8["classification"] == "negative"
    exp8 = c8["expected_outcome"]
    obs8 = c8["observed_outcome"]
    fail8 = c8["failure_state"]

    missing_ver = _apply_isolated(c8["input"])
    assert missing_ver["disposition"] == exp8["missing_version_disposition"] == "refused"
    assert missing_ver["reason"] == exp8["missing_version_reason"] == obs8["missing_version_reason"] == "malformed_snapshot"
    assert "record" not in missing_ver

    non_obj = _parse_isolated(c8["input"]["non_object_snapshot"], c8["input"]["observed_at"])
    assert non_obj["disposition"] == exp8["non_object_disposition"] == "refused"
    assert non_obj["reason"] == exp8["non_object_reason"] == obs8["non_object_reason"] == "malformed_snapshot"
    assert "record" not in non_obj

    missing_ts = _parse_isolated(c8["input"]["valid_snapshot"], c8["input"]["missing_timestamp_observed_at"])
    assert missing_ts["disposition"] == exp8["missing_ts_disposition"] == "refused"
    assert missing_ts["reason"] == exp8["missing_ts_reason"] == obs8["missing_ts_reason"] == "missing_timestamp"
    assert "record" not in missing_ts

    non_utc_ts = _parse_isolated(c8["input"]["valid_snapshot"], c8["input"]["non_utc_observed_at"])
    assert non_utc_ts["disposition"] == exp8["non_utc_ts_disposition"] == "refused"
    assert non_utc_ts["reason"] == exp8["non_utc_ts_reason"] == obs8["non_utc_ts_reason"] == "missing_timestamp"
    assert "record" not in non_utc_ts
    assert exp8["fabricated_records"] == obs8["fabricated_records"] == 0
    assert fail8["refused"] is True
    assert fail8["reasons"] == ["malformed_snapshot", "missing_timestamp"]

    c9 = cases["TEL-ACC-009-NEGATIVE-CONTROL-PLANE-FRAME-AND-UNKNOWN-OP"]
    assert c9["classification"] == "negative"
    exp9 = c9["expected_outcome"]
    obs9 = c9["observed_outcome"]
    fail9 = c9["failure_state"]

    parse_cmd = _apply_isolated(c9["input"]["parse_command_frame"])
    redact_cmd = _apply_isolated(c9["input"]["redact_command_frame"])
    unknown_op = _apply_isolated(c9["input"]["unknown_operation"])

    assert parse_cmd["disposition"] == exp9["parse_cmd_disposition"] == "refused"
    assert parse_cmd["reason"] == exp9["parse_cmd_reason"] == obs9["parse_cmd_reason"] == "control_plane_frame"
    assert redact_cmd["disposition"] == exp9["redact_cmd_disposition"] == "refused"
    assert redact_cmd["reason"] == exp9["redact_cmd_reason"] == obs9["redact_cmd_reason"] == "control_plane_frame"
    assert unknown_op["disposition"] == exp9["unknown_op_disposition"] == "refused"
    assert unknown_op["reason"] == exp9["unknown_op_reason"] == obs9["unknown_op_reason"] == "unknown_operation"
    assert exp9["control_plane_modules_loaded"] == obs9["control_plane_modules_loaded"] == []
    assert fail9["refused"] is True
    assert fail9["reasons"] == ["control_plane_frame", "unknown_operation"]
    assert set(c9["input"]["forbidden_control_plane_modules"]) == CONTROL_PLANE_MODULES
    assert_no_control_plane_imports()


def test_st01_boundary_bounded_aggregation_and_lineage_tamper_detection() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    c10 = cases["TEL-ACC-010-BOUNDARY-BOUNDED-AGGREGATION-MAX-2048"]
    assert c10["classification"] == "boundary"
    exp10 = c10["expected_outcome"]
    obs10 = c10["observed_outcome"]
    fail10 = c10["failure_state"]

    assert MAX_UNIT_RECORDS == c10["input"]["max_unit_records"] == 2048
    at_limit_snap = {
        "info": c10["input"]["info"],
        "units": [dict(c10["input"]["unit_template"]) for _ in range(c10["input"]["max_unit_records"])],
    }
    over_limit_snap = {
        "info": c10["input"]["info"],
        "units": [dict(c10["input"]["unit_template"]) for _ in range(c10["input"]["over_limit_unit_records"])],
    }
    at_limit = _parse_isolated(at_limit_snap, c10["input"]["observed_at"])
    over_limit = _parse_isolated(over_limit_snap, c10["input"]["observed_at"])

    assert at_limit["disposition"] == exp10["at_limit_disposition"] == obs10["at_limit_disposition"] == "accepted"
    assert at_limit["record"]["units_running"] == exp10["at_limit_units_running"] == obs10["at_limit_units_running"] == 2048
    assert over_limit["disposition"] == exp10["over_limit_disposition"] == obs10["over_limit_disposition"] == "refused"
    assert over_limit["reason"] == exp10["over_limit_reason"] == obs10["over_limit_reason"] == "unbounded_telemetry"
    assert "record" not in over_limit
    assert exp10["silent_truncation"] is False
    assert fail10["over_limit_refused"] is True
    assert fail10["over_limit_reason"] == "unbounded_telemetry"

    # Also verify negative tamper / missing-digest / invalid-shape paths from TEL-ACC-011.
    c11 = cases["TEL-ACC-011-LINEAGE-VERIFICATION-AND-TAMPER-DETECTION"]
    exp11 = c11["expected_outcome"]
    obs11 = c11["observed_outcome"]
    fail11 = c11["failure_state"]

    parsed = _apply_isolated(c11["input"])
    assert parsed["disposition"] == exp11["parse_disposition"] == "accepted"
    record = parsed["record"]
    verified = _apply_isolated({"operation": "verify_lineage", "record": record})
    assert verified["disposition"] == exp11["verify_valid_disposition"] == obs11["verify_valid_disposition"] == "accepted"
    assert verified["reason"] == exp11["verify_valid_reason"] == "ok"

    tampered = dict(record)
    tampered[c11["input"]["tamper_field"]] = c11["input"]["tamper_value"]
    tamper_res = verify_lineage(tampered)
    assert tamper_res["disposition"] == exp11["verify_tampered_disposition"] == "refused"
    assert tamper_res["reason"] == exp11["verify_tampered_reason"] == obs11["verify_tampered_reason"] == "lineage_mismatch"

    no_digest = {k: v for k, v in record.items() if k != "lineage_digest"}
    missing_res = verify_lineage(no_digest)
    assert missing_res["disposition"] == exp11["verify_missing_digest_disposition"] == "refused"
    assert missing_res["reason"] == exp11["verify_missing_digest_reason"] == obs11["verify_missing_digest_reason"] == "missing_lineage_digest"

    bad_shape = verify_lineage(["not-a-dict"])  # type: ignore[arg-type]
    assert bad_shape["disposition"] == exp11["verify_invalid_shape_disposition"] == "refused"
    assert bad_shape["reason"] == exp11["verify_invalid_shape_reason"] == obs11["verify_invalid_shape_reason"] == "invalid_record_shape"
    assert fail11["tamper_refused"] is True
    assert fail11["reasons"] == ["lineage_mismatch", "missing_lineage_digest", "invalid_record_shape"]


@pytest.mark.parametrize("case_id", T01_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_st01_replay_t01_negative_and_boundary_cases(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["cases"])[case_id]
    result = _apply_isolated(case["input"])
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], case_id
    if expected["disposition"] == "refused":
        assert result["reason"] == expected["reason"], case_id
        assert "record" not in result, case_id
        return

    assert result["reason"] == "ok", case_id
    if "redacted_keys" in expected:
        assert result.get("redacted_keys") == expected["redacted_keys"], case_id
    record = result.get("record")
    if "record_status" in expected:
        assert isinstance(record, dict), case_id
        assert record["collection"] == "user_data", case_id
        assert record["status"] == expected["record_status"], case_id
        _assert_no_forbidden_keys_in_record(record, case_id)
    for key in ("units_total", "units_running", "units_ready", "units_finished", "units_error", "units_paused"):
        if key in expected:
            assert record[key] == expected[key], f"{case_id}: {key}"
    if "connected" in expected:
        assert record["connected"] == expected["connected"], case_id
    if "observed_at" in expected:
        assert record["observed_at"] == expected["observed_at"], case_id


def test_st01_mocked_receiver_and_additional_boundary_edge_cases() -> None:
    mock_receiver = Mock()
    mock_receiver.side_effect = [
        {"info": {"version": "8.5.7", "connected": False, "paused": False}, "units": [{"state": "running"}]},
        {"info": {"version": "8.5.7", "state": "permission_denied"}, "units": []},
        {"info": {"version": "8.5.7", "connected": True, "cpus": "not-an-int"}, "units": "not-a-list"},
        {"info": {"version": "8.5.7", "connected": True, "user": None, "custom_passkey_tag": "synthetic-secret"}, "units": [{"state": " RUNNING "}, {"state": "unknown-state"}, "not-a-dict"]},
    ]

    offline = _parse_isolated(mock_receiver(), "2026-02-01T12:00:00Z")
    assert offline["disposition"] == "accepted"
    assert offline["record"]["status"] == "offline"

    perm = _parse_isolated(mock_receiver(), "2026-02-01T12:00:00Z")
    assert perm["disposition"] == "accepted"
    assert perm["record"]["status"] == "permission_denied"

    bad_units = _parse_isolated(mock_receiver(), "2026-02-01T12:00:00Z")
    assert bad_units["disposition"] == "refused"
    assert bad_units["reason"] == "unbounded_telemetry"

    edge = _parse_isolated(mock_receiver(), "2026-02-01T12:00:00.123Z")
    assert edge["disposition"] == "accepted"
    assert edge["record"]["cpus"] is None
    assert edge["record"]["units_running"] == 1
    assert edge["record"]["units_total"] == 1
    # Null forbidden field is not reported; substring-matched key is redacted.
    assert edge["redacted_keys"] == ["custom_passkey_tag"]
    assert "synthetic-secret" not in json.dumps(edge["record"])

    assert mock_receiver.call_count == 4

    # Every forbidden command frame is rejected by both client policy and telemetry parser.
    for cmd in sorted(FORBIDDEN_CLIENT_COMMANDS | FORBIDDEN_STATE_ACTIONS):
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT
        cmd_res = _parse_isolated({"cmd": cmd}, "2026-02-01T12:00:00Z")
        assert cmd_res == {"disposition": "refused", "reason": "control_plane_frame"}
        red_res = _redact_isolated({"cmd": cmd})
        assert red_res == {"disposition": "refused", "reason": "control_plane_frame"}

    assert_no_control_plane_imports()


def test_st01_synthetic_observations_and_zero_secrets_hygiene() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases_with_envelopes = [
        case for case in fixture["acceptance_cases"] if "synthetic_observation" in case["input"]
    ]
    assert len(cases_with_envelopes) == 4
    for case in cases_with_envelopes:
        cid = case["case_id"]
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

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    cred_key_tokens = ("token", "passkey", "secret", "password", "api_key", "certificate")
    for section_name in ("cases", "acceptance_cases"):
        for case in fixture[section_name]:
            snapshot = case.get("input", {}).get("snapshot")
            _, strings = _walk_keys_and_strings(snapshot)
            assert isinstance(strings, list)
            stack: list[Any] = [snapshot]
            while stack:
                node = stack.pop()
                if isinstance(node, dict):
                    for k, v in node.items():
                        if isinstance(v, str) and any(tok in str(k).lower() for tok in cred_key_tokens):
                            assert any(m in v.lower() for m in SYNTHETIC_PLACEHOLDER_MARKERS), (
                                f"{case['case_id']}: credential-like value for {k!r} missing synthetic marker"
                            )
                        elif isinstance(v, (dict, list)):
                            stack.append(v)
                elif isinstance(node, list):
                    stack.extend(node)
