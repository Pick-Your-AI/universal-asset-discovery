"""Offline ST01 negative and boundary contract replay tests for UAD-E05-WP14-T02-ST01 (#459).

Replays every negative and boundary case (plus two-version equivalence) in
``tests/fixtures/planning/e05/normalize.json`` against the real Folding@home
observation normalization contract:
- ``collectors/foldingathome/observation-normalization/fah_normalize.py``
- ``collectors/foldingathome/client.py``
- ``collectors/foldingathome/hardware-metadata/fah_hardware_metadata.py``
- ``collectors/foldingathome/computational-resource-information/fah_capacity.py``
- ``collectors/foldingathome/client-telemetry/fah_telemetry.py``
- ``schemas/observations/observation-envelope/observation_envelope.py``

Verifies:
- Unique ``sys.modules`` keys (``uad_e05_wp14_t02_st01_*``) registered before
  ``exec_module`` so module state remains isolated across contract test suites
- Separate recording and verification of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``, and
  ``workload_executed=False``
- Unsupported client versions (``7.6.21``), distinct missing-field vs
  ``permission_denied`` telemetry states, nullable ``observed_at`` & clock
  coherence, PII/credential/network-identity redaction, cross-family BOINC XML
  refusal, malformed snapshot & control-plane command frame refusal, invalid
  context & idempotency conflict isolation, and equivalent two-version
  synthetic payloads (``8.5.7`` vs ``8.5.9``)
- PostgreSQL three-collection separation (``user_data`` vs ``hardware_catalog`` /
  ``software_catalog``), passive-only consent & separate compute opt-in, and
  zero real credentials, secrets, or telemetry.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "normalize.json"
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e05_wp14_t02_e05_wp14_t02_normalize.py"
)
WORK_ITEM_SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP14-T02-ST01.md"
NORMALIZE_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "normalize.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FAH_DIR = ROOT / "collectors" / "foldingathome"
CLIENT_PATH = FAH_DIR / "client.py"
NORMALIZE_MOD_PATH = FAH_DIR / "observation-normalization" / "fah_normalize.py"
PARENT_T01_TEST_PATH = FAH_DIR / "observation-normalization" / "test_fah_normalize.py"
HARDWARE_MOD_PATH = FAH_DIR / "hardware-metadata" / "fah_hardware_metadata.py"
CAPACITY_MOD_PATH = (
    FAH_DIR / "computational-resource-information" / "fah_capacity.py"
)
TELEMETRY_MOD_PATH = FAH_DIR / "client-telemetry" / "fah_telemetry.py"
ENVELOPE_MOD_PATH = (
    ROOT
    / "schemas"
    / "observations"
    / "observation-envelope"
    / "observation_envelope.py"
)
ENVELOPE_SCHEMA_PATH = (
    ROOT
    / "schemas"
    / "observations"
    / "observation-envelope"
    / "envelope.schema.json"
)

ST01_CLIENT_MOD_KEY = "uad_e05_wp14_t02_st01_client"
ST01_NORMALIZE_MOD_KEY = "uad_e05_wp14_t02_st01_fah_normalize"
ST01_HARDWARE_MOD_KEY = "uad_e05_wp14_t02_st01_fah_hardware_metadata"
ST01_CAPACITY_MOD_KEY = "uad_e05_wp14_t02_st01_fah_capacity"
ST01_TELEMETRY_MOD_KEY = "uad_e05_wp14_t02_st01_fah_telemetry"
ST01_ENVELOPE_MOD_KEY = "uad_e05_wp14_t02_st01_observation_envelope"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique uad_e05_wp14_t02_st01_* sys.modules key pre-exec."""
    assert mod_name.startswith("uad_e05_wp14_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CLIENT_MOD = _load_st01_module(ST01_CLIENT_MOD_KEY, CLIENT_PATH)
_NORMALIZE_MOD = _load_st01_module(ST01_NORMALIZE_MOD_KEY, NORMALIZE_MOD_PATH)
_HARDWARE_MOD = _load_st01_module(ST01_HARDWARE_MOD_KEY, HARDWARE_MOD_PATH)
_CAPACITY_MOD = _load_st01_module(ST01_CAPACITY_MOD_KEY, CAPACITY_MOD_PATH)
_TELEMETRY_MOD = _load_st01_module(ST01_TELEMETRY_MOD_KEY, TELEMETRY_MOD_PATH)
_ENVELOPE_MOD = _load_st01_module(ST01_ENVELOPE_MOD_KEY, ENVELOPE_MOD_PATH)

BoundaryError = _CLIENT_MOD.BoundaryError
DiscoveryState = _CLIENT_MOD.DiscoveryState
FORBIDDEN_CLIENT_COMMANDS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_COMMANDS
FORBIDDEN_STATE_ACTIONS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_STATE_ACTIONS
Policy = _CLIENT_MOD.Policy
assess_client = _CLIENT_MOD.assess_client
classify_cmd = _CLIENT_MOD.classify_cmd

assert issubclass(_CAPACITY_MOD.CapacityError, ValueError)
CONTROL_PLANE_MODULES: frozenset[str] = _TELEMETRY_MOD.CONTROL_PLANE_MODULES
assert_no_control_plane_imports = _TELEMETRY_MOD.assert_no_control_plane_imports
verify_lineage = _TELEMETRY_MOD.verify_lineage

ALL_ACCEPTANCE_CASE_IDS = (
    "FAH-NRM-001-POSITIVE-FULL-OBSERVED-ENVELOPE-V2",
    "FAH-NRM-002-POSITIVE-EQUIVALENT-TWO-VERSION-PAYLOADS",
    "FAH-NRM-003-BOUNDARY-UNSUPPORTED-CLIENT-VERSION-FLAGGED",
    "FAH-NRM-004-BOUNDARY-MISSING-CPU-MEMORY-GPU-UNVERIFIED",
    "FAH-NRM-005-NEGATIVE-PERMISSION-DENIED-TELEMETRY-STATE",
    "FAH-NRM-006-BOUNDARY-NULLABLE-OBSERVED-AT-AND-CLOCK-COHERENCE",
    "FAH-NRM-007-NEGATIVE-PII-CREDENTIAL-AND-NETWORK-REDACTION",
    "FAH-NRM-008-NEGATIVE-CROSS-FAMILY-BOINC-XML-REFUSED",
    "FAH-NRM-009-NEGATIVE-MALFORMED-AND-CONTROL-FRAME-REFUSED",
    "FAH-NRM-010-NEGATIVE-INVALID-CONTEXT-AND-IDEMPOTENCY-CONFLICT",
    "FAH-NRM-011-BOUNDARY-PASSIVE-ONLY-AND-THREE-COLLECTIONS",
)

NEGATIVE_ACCEPTANCE_CASE_IDS = (
    "FAH-NRM-005-NEGATIVE-PERMISSION-DENIED-TELEMETRY-STATE",
    "FAH-NRM-007-NEGATIVE-PII-CREDENTIAL-AND-NETWORK-REDACTION",
    "FAH-NRM-008-NEGATIVE-CROSS-FAMILY-BOINC-XML-REFUSED",
    "FAH-NRM-009-NEGATIVE-MALFORMED-AND-CONTROL-FRAME-REFUSED",
    "FAH-NRM-010-NEGATIVE-INVALID-CONTEXT-AND-IDEMPOTENCY-CONFLICT",
)

BOUNDARY_ACCEPTANCE_CASE_IDS = (
    "FAH-NRM-003-BOUNDARY-UNSUPPORTED-CLIENT-VERSION-FLAGGED",
    "FAH-NRM-004-BOUNDARY-MISSING-CPU-MEMORY-GPU-UNVERIFIED",
    "FAH-NRM-006-BOUNDARY-NULLABLE-OBSERVED-AT-AND-CLOCK-COHERENCE",
    "FAH-NRM-011-BOUNDARY-PASSIVE-ONLY-AND-THREE-COLLECTIONS",
)

T01_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "norm-02-nullable-observed",
    "norm-03-missing-cpu",
    "norm-04-permission-and-missing",
    "norm-05-pii-redaction",
    "norm-06-cross-family-refused",
    "norm-07-unsupported-version",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "cross_family_boinc_xml_input",
        "unsupported_client_version_legacy_v7",
        "nullable_observed_at_missing_timestamp",
        "missing_cpu_memory_gpu_permissions",
        "telemetry_permission_denied_state",
        "malformed_snapshot_or_missing_info",
        "control_plane_command_frame",
        "incomplete_or_invalid_context",
        "live_fah_bastet_client_execution",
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

UNDASHED_HEX_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b"
)
SYNTHETIC_PLACEHOLDER_MARKERS = (
    "synthetic",
    "example",
    "placeholder",
    "fake",
    "test",
    "synth",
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


def _normalize_isolated(snapshot: Any, context: Any) -> dict[str, Any]:
    """Run normalize_observation with immutability assertions and ST01 client bound."""
    snap_copy = copy.deepcopy(snapshot)
    ctx_copy = copy.deepcopy(context)
    snap_before = copy.deepcopy(snap_copy)
    ctx_before = copy.deepcopy(ctx_copy)

    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        envelope = _NORMALIZE_MOD.normalize_observation(snap_copy, ctx_copy)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client

    assert snap_copy == snap_before, "normalize_observation() mutated snapshot"
    assert ctx_copy == ctx_before, "normalize_observation() mutated context"
    return envelope


def _assert_all_claims_unverified(normalized_value: dict[str, Any]) -> None:
    assert normalized_value["cpu"]["logical_processors"]["unverified"] is True
    for slot in normalized_value["cpu"]["slot_threads"]:
        assert slot["unverified"] is True
    for device in normalized_value["gpu"]["devices"]:
        for key in ("vendor", "description", "compute_capability", "vram"):
            assert device[key]["unverified"] is True
    for item in normalized_value["hardware"]:
        assert item["unverified"] is True
    for section in ("hints", "controls", "benchmarks"):
        for item in normalized_value["capacity"][section]:
            assert item["unverified"] is True


def _assert_separate_non_live_records(case: dict[str, Any]) -> None:
    """Assert preconditions, input, expected, failure_state, and observed are distinct and non-live."""
    cid = case["case_id"]
    pre = case["preconditions"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    assert pre is not inp, cid
    assert inp is not expected, cid
    assert expected is not observed, cid
    assert failure is not observed, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert pre["live_pass"] is False, cid
    assert pre["compute_opt_in_granted"] is False, cid
    assert pre["target_collection"] == "user_data", cid

    assert failure["not_a_live_pass"] is True, cid
    assert "live_pass" not in expected, cid
    assert "not_a_live_pass" not in expected, cid

    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["workload_executed"] is False, cid


# ------------------------------------------------------------------ isolation & hygiene


def test_st01_module_isolation_and_repo_hygiene() -> None:
    for mod_key, mod_obj, expected_path in (
        (ST01_CLIENT_MOD_KEY, _CLIENT_MOD, CLIENT_PATH),
        (ST01_NORMALIZE_MOD_KEY, _NORMALIZE_MOD, NORMALIZE_MOD_PATH),
        (ST01_HARDWARE_MOD_KEY, _HARDWARE_MOD, HARDWARE_MOD_PATH),
        (ST01_CAPACITY_MOD_KEY, _CAPACITY_MOD, CAPACITY_MOD_PATH),
        (ST01_TELEMETRY_MOD_KEY, _TELEMETRY_MOD, TELEMETRY_MOD_PATH),
        (ST01_ENVELOPE_MOD_KEY, _ENVELOPE_MOD, ENVELOPE_MOD_PATH),
    ):
        assert mod_key.startswith("uad_e05_wp14_t02_st01_"), mod_key
        assert sys.modules.get(mod_key) is mod_obj
        assert Path(mod_obj.__file__).resolve() == expected_path.resolve()

    for path in (
        FIXTURE_PATH,
        PARENT_TEST_PATH,
        WORK_ITEM_SPEC_PATH,
        NORMALIZE_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        CLIENT_PATH,
        NORMALIZE_MOD_PATH,
        PARENT_T01_TEST_PATH,
        HARDWARE_MOD_PATH,
        CAPACITY_MOD_PATH,
        TELEMETRY_MOD_PATH,
        ENVELOPE_MOD_PATH,
        ENVELOPE_SCHEMA_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert_no_control_plane_imports()
    for path in (NORMALIZE_MOD_PATH, TELEMETRY_MOD_PATH):
        src = path.read_text(encoding="utf-8")
        for mod_name in sorted(CONTROL_PLANE_MODULES | {"socket", "subprocess"}):
            assert f"import {mod_name}" not in src
            assert f"from {mod_name}" not in src


def test_st01_fixture_metadata_preconditions_and_separate_outcomes() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.normalize.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP14-T02"
    assert fixture["issue"] == 433
    assert fixture["parent"] == {"id": "UAD-E05-WP14", "issue": 142, "impl_issue": 432}
    assert fixture["subtask"] == {"id": "UAD-E05-WP14-T02-ST01", "issue": 459}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["client_family"] == _NORMALIZE_MOD.CLIENT_FAMILY == "bastet-v8.5"
    assert (
        fixture["supported_version_prefix"]
        == _NORMALIZE_MOD.SUPPORTED_VERSION_PREFIX
        == "8.5."
    )
    assert fixture["envelope_schema_version"] == _NORMALIZE_MOD.SCHEMA_VERSION == "2.0.0"
    assert fixture["payload_schema"] == {
        "id": _NORMALIZE_MOD.PAYLOAD_SCHEMA_ID,
        "version": _NORMALIZE_MOD.PAYLOAD_SCHEMA_VERSION,
    }
    assert set(fixture["forbidden_commands"]) == (
        FORBIDDEN_CLIENT_COMMANDS | FORBIDDEN_STATE_ACTIONS
    )

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["fah_client_websocket_connected"] is False
    assert pre["network_access"] == "disabled"
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["envelope_schema_version"] == "2.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["no_cross_family_assumptions"] is True
    assert arch["raw_units_preserved_without_rounding"] is True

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
    assert ev["work_item"] == "UAD-E05-WP14-T02"
    assert ev["issue"] == 433
    assert ev["subtask"] == {"id": "UAD-E05-WP14-T02-ST01", "issue": 459}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = ev["case_observations"]
    assert [o["case_id"] for o in observations] == list(ALL_ACCEPTANCE_CASE_IDS)
    for idx, obs_entry in enumerate(observations):
        cid = obs_entry["case_id"]
        case = cases_by_id[cid]
        _assert_separate_non_live_records(case)
        assert obs_entry["classification"] == case["classification"], cid
        assert (
            obs_entry["input_preconditions_ref"]
            == f"acceptance_cases[{idx}].preconditions"
        )
        assert obs_entry["input_ref"] == f"acceptance_cases[{idx}].input"
        assert (
            obs_entry["expected_outcome_ref"]
            == f"acceptance_cases[{idx}].expected_outcome"
        )
        assert (
            obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        )
        assert obs_entry["observed_outcome"]["live_pass"] is False, cid
        assert obs_entry["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs_entry["observed_outcome"]["workload_executed"] is False, cid


def test_st01_unsupported_platforms_permissions_and_client_boundary() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS

    supported_false_keys = {
        "cross_family_boinc_xml_input",
        "unsupported_client_version_legacy_v7",
        "telemetry_permission_denied_state",
        "malformed_snapshot_or_missing_info",
        "control_plane_command_frame",
        "incomplete_or_invalid_context",
        "live_fah_bastet_client_execution",
    }
    supported_true_keys = {
        "nullable_observed_at_missing_timestamp",
        "missing_cpu_memory_gpu_permissions",
    }

    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key
        if key in supported_false_keys:
            assert entry["supported"] is False, key
        if key in supported_true_keys:
            assert entry["supported"] is True, key

    # Sibling client discovery boundary decisions never trigger side effects.
    assert assess_client({"installed": False, "running": False}).state is DiscoveryState.MISSING
    assert assess_client({"installed": True, "running": False}).state is DiscoveryState.STOPPED

    v7_dec = assess_client(
        {"installed": True, "running": True, "version": "7.6.21", "reachable": True}
    )
    assert v7_dec.state is DiscoveryState.UNSUPPORTED
    assert v7_dec.side_effects == ()

    unreach_dec = assess_client(
        {"installed": True, "running": True, "version": "8.5.7", "reachable": False}
    )
    assert unreach_dec.state is DiscoveryState.UNAVAILABLE
    assert "36330" in unreach_dec.reason
    assert unreach_dec.side_effects == ()

    cors_dec = assess_client(
        {
            "installed": True,
            "running": True,
            "version": "8.5.7",
            "reachable": True,
            "origin_rejected": True,
        }
    )
    assert cors_dec.state is DiscoveryState.PERMISSION_DENIED
    assert "config.xml" in cors_dec.reason
    assert cors_dec.side_effects == ()

    for cmd in sorted(FORBIDDEN_CLIENT_COMMANDS | FORBIDDEN_STATE_ACTIONS):
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT


# ------------------------------------------------------------------ negative & boundary replay


def test_st01_equivalent_two_version_synthetic_payloads() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-002-POSITIVE-EQUIVALENT-TWO-VERSION-PAYLOADS"
    ]
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    env_v1 = _normalize_isolated(inp["snapshot_v1"], inp["context_v1"])
    env_v2 = _normalize_isolated(inp["snapshot_v2"], inp["context_v2"])

    assert _ENVELOPE_MOD.validate(env_v1) == exp["validation_errors"] == []
    assert _ENVELOPE_MOD.validate(env_v2) == exp["validation_errors"] == []
    assert env_v1["quality"]["state"] == exp["quality_state"] == "observed"
    assert env_v2["quality"]["state"] == exp["quality_state"] == "observed"

    meta_v1 = env_v1["normalized_value"]["meta"]
    meta_v2 = env_v2["normalized_value"]["meta"]
    assert meta_v1["client_family"] == exp["client_family"]
    assert meta_v2["client_family"] == exp["client_family"]
    assert meta_v1["client_version"] == exp["v1_version"] == "8.5.7"
    assert meta_v2["client_version"] == exp["v2_version"] == "8.5.9"
    assert meta_v1["unsupported"] == exp["unsupported"] == []
    assert meta_v2["unsupported"] == exp["unsupported"] == []

    claims_v1 = {k: v for k, v in env_v1["normalized_value"].items() if k != "meta"}
    claims_v2 = {k: v for k, v in env_v2["normalized_value"].items() if k != "meta"}
    assert (claims_v1 == claims_v2) is exp["equivalent_claims"] is obs["equivalent_claims"] is True
    assert (meta_v1["client_version"] != meta_v2["client_version"]) is exp["versions_differ"] is obs["versions_differ"] is True
    assert fail["error"] is None


def test_st01_boundary_unsupported_client_version_flagged() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-003-BOUNDARY-UNSUPPORTED-CLIENT-VERSION-FLAGGED"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    env = _normalize_isolated(inp["snapshot"], inp["context"])
    assert _ENVELOPE_MOD.validate(env) == exp["validation_errors"] == []
    assert env["quality"]["state"] == exp["quality_state"] == "partial"

    meta = env["normalized_value"]["meta"]
    assert meta["client_family"] == exp["client_family"]
    assert meta["client_version"] == exp["client_version"] == "7.6.21"
    assert meta["unsupported"] == exp["unsupported"] == obs["unsupported"]
    assert fail["disposition"] == "flagged_unsupported_version"
    assert fail["reason"] in meta["unsupported"]


def test_st01_distinct_missing_vs_permission_denied_cases() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    missing_case = cases["FAH-NRM-004-BOUNDARY-MISSING-CPU-MEMORY-GPU-UNVERIFIED"]
    assert missing_case["classification"] == "boundary"
    _assert_separate_non_live_records(missing_case)
    m_inp = missing_case["input"]
    m_exp = missing_case["expected_outcome"]
    m_obs = missing_case["observed_outcome"]
    m_fail = missing_case["failure_state"]

    m_env = _normalize_isolated(m_inp["snapshot"], m_inp["context"])
    assert _ENVELOPE_MOD.validate(m_env) == m_exp["validation_errors"] == []
    assert m_env["quality"]["state"] == m_exp["quality_state"] == m_obs["quality_state"] == "partial"

    m_norm = m_env["normalized_value"]
    _assert_all_claims_unverified(m_norm)
    assert m_norm["cpu"]["logical_processors"]["value"] is m_exp["logical_processors_value"] is m_obs["logical_processors_value"]
    assert m_norm["cpu"]["logical_processors"]["unit"] == m_exp["logical_processors_unit"]
    assert len(m_norm["cpu"]["slot_threads"]) == m_exp["slot_threads_count"] == 0
    assert len(m_norm["gpu"]["devices"]) == m_exp["gpu_devices_count"] == 0
    mem_hint = next(h for h in m_norm["capacity"]["hints"] if h["kind"] == "memory_limit")
    assert mem_hint["value"] is m_exp["memory_limit_value"]
    assert mem_hint["unit"] == m_exp["memory_limit_unit"]
    assert m_norm["health"]["record"]["status"] == m_exp["health_status"] == "healthy"
    assert m_fail["disposition"] == "partial_unverified_null_claims"

    perm_case = cases["FAH-NRM-005-NEGATIVE-PERMISSION-DENIED-TELEMETRY-STATE"]
    assert perm_case["classification"] == "negative"
    _assert_separate_non_live_records(perm_case)
    p_inp = perm_case["input"]
    p_exp = perm_case["expected_outcome"]
    p_obs = perm_case["observed_outcome"]
    p_fail = perm_case["failure_state"]

    p_env = _normalize_isolated(p_inp["snapshot"], p_inp["context"])
    assert _ENVELOPE_MOD.validate(p_env) == p_exp["validation_errors"] == []
    assert p_env["quality"]["state"] == p_exp["quality_state"] == p_obs["quality_state"] == "partial"

    p_norm = p_env["normalized_value"]
    assert p_norm["health"]["disposition"] == p_exp["health_disposition"] == "accepted"
    assert p_norm["health"]["record"]["status"] == p_exp["health_status"] == p_obs["health_status"] == "permission_denied"
    assert p_norm["cpu"]["logical_processors"]["value"] is p_exp["logical_processors_value"]
    assert len(p_norm["gpu"]["devices"]) == p_exp["gpu_devices_count"] == 0
    assert p_norm["capacity"]["unknown_fields"] == p_exp["unknown_capacity_fields"]
    assert p_fail["disposition"] == "permission_denied"

    # Explicit distinction between simple missing fields and permission_denied:
    assert m_norm["health"]["record"]["status"] != p_norm["health"]["record"]["status"]


def test_st01_boundary_nullable_observed_at_and_clock_coherence() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-006-BOUNDARY-NULLABLE-OBSERVED-AT-AND-CLOCK-COHERENCE"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    valid_env = _normalize_isolated(inp["snapshot"], inp["valid_missing_clock_context"])
    assert valid_env["observed_at"] is exp["observed_at"] is obs["observed_at"] is None
    assert valid_env["normalized_value"]["health"]["disposition"] == exp["health_disposition"] == "refused"
    assert valid_env["normalized_value"]["health"]["reason"] == exp["health_reason"] == obs["health_reason"] == "missing_timestamp"
    assert valid_env["quality"]["state"] == exp["quality_state"] == "partial"
    assert _ENVELOPE_MOD.validate(valid_env) == exp["valid_clock_envelope_errors"] == []

    bad_clock_env = _normalize_isolated(inp["snapshot"], inp["mismatched_clock_context"])
    assert bad_clock_env["observed_at"] is None
    assert exp["mismatched_clock_error"] in _ENVELOPE_MOD.validate(bad_clock_env)
    assert fail["reason"] == "missing_timestamp"


def test_st01_negative_pii_credential_and_network_redaction() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-007-NEGATIVE-PII-CREDENTIAL-AND-NETWORK-REDACTION"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    env = _normalize_isolated(inp["snapshot"], inp["context"])
    assert _ENVELOPE_MOD.validate(env) == []
    assert env["raw_value"]["redacted_keys"] == exp["redacted_keys"]

    serialized_raw = json.dumps(env["raw_value"]["snapshot"], sort_keys=True)
    serialized_norm = json.dumps(env["normalized_value"], sort_keys=True)
    leaked = [
        s
        for s in inp["sentinel_values"]
        if s in serialized_raw or s in serialized_norm
    ]
    assert leaked == []
    assert obs["pii_leaked_count"] == 0
    assert exp["pii_absent_from_raw_and_normalized"] is True
    assert verify_lineage(env["normalized_value"]["health"]["record"])["disposition"] == "accepted"
    assert exp["lineage_verified"] is True
    assert fail["disposition"] == "redacted_forbidden_pii"


def test_st01_negative_cross_family_boinc_xml_refused() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-008-NEGATIVE-CROSS-FAMILY-BOINC-XML-REFUSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    emitted: list[dict[str, Any]] = []
    with pytest.raises(ValueError) as exc_info:
        emitted.append(_normalize_isolated(inp["cross_family_payload"], inp["context"]))

    assert type(exc_info.value).__name__ == exp["exception_type"]
    assert exp["error_substring"] in str(exc_info.value)
    assert len(emitted) == exp["emitted_envelopes"] == obs["emitted_envelopes"] == 0
    assert exp["rejected"] is obs["rejected"] is True
    assert fail["disposition"] == "refused_cross_family"


def test_st01_negative_malformed_snapshot_and_control_frame_refused() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-009-NEGATIVE-MALFORMED-AND-CONTROL-FRAME-REFUSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    rejected = 0
    for bad in inp["malformed_snapshots"]:
        with pytest.raises((ValueError, BoundaryError)):
            _normalize_isolated(bad, inp["context"])
        rejected += 1
    assert rejected == exp["malformed_rejected_count"] == obs["malformed_rejected_count"]

    with pytest.raises(ValueError) as exc_info:
        _normalize_isolated(inp["control_plane_frame"], inp["context"])
    assert type(exc_info.value).__name__ == "CapacityError"
    assert exp["control_frame_error_substring"] in str(exc_info.value)
    assert exp["control_frame_rejected"] is obs["control_frame_rejected"] is True
    assert exp["slots_mutated"] is False
    assert fail["disposition"] == "rejected_malformed_or_control_frame"


def test_st01_negative_invalid_context_and_idempotency_conflict_isolation() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-010-NEGATIVE-INVALID-CONTEXT-AND-IDEMPOTENCY-CONFLICT"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    rejected_ctx = 0
    for variant in inp["invalid_contexts"]:
        ctx = copy.deepcopy(inp["base_context"])
        for key in variant.get("remove_keys", []):
            ctx.pop(key, None)
        ctx.update(variant.get("override", {}))
        with pytest.raises(ValueError) as exc_info:
            _normalize_isolated(inp["snapshot_a"], ctx)
        assert variant["expected_error"] in str(exc_info.value), variant["label"]
        rejected_ctx += 1
    assert rejected_ctx == exp["invalid_contexts_rejected_count"] == obs["invalid_contexts_rejected_count"]

    env_first = _normalize_isolated(inp["snapshot_a"], inp["base_context"])
    dup_ctx = copy.deepcopy(inp["base_context"])
    dup_ctx["observation_id"] = inp["duplicate_observation_id"]
    env_dup = _normalize_isolated(inp["snapshot_a"], dup_ctx)

    conflict_ctx = copy.deepcopy(inp["base_context"])
    conflict_ctx["observation_id"] = inp["conflict_observation_id"]
    env_conflict = _normalize_isolated(inp["snapshot_b"], conflict_ctx)

    tenant_b_ctx = copy.deepcopy(inp["base_context"])
    tenant_b_ctx["tenant_id"] = inp["tenant_b_id"]
    tenant_b_ctx["observation_id"] = inp["tenant_b_observation_id"]
    env_tenant_b = _normalize_isolated(inp["snapshot_b"], tenant_b_ctx)

    assert env_first["idempotency_key"] == env_dup["idempotency_key"] == env_conflict["idempotency_key"]
    assert env_first["idempotency_key"] != env_tenant_b["idempotency_key"]

    batch = _ENVELOPE_MOD.ingest_batch([env_first, env_dup, env_conflict, env_tenant_b])
    assert batch["accepted"] == exp["accepted"]
    assert batch["duplicates"] == exp["duplicates"]
    assert batch["conflicts"] == exp["conflicts"]
    assert len(batch["conflicts"]) == obs["conflicts_detected"] == 1
    assert batch["rejected"] == exp["rejected"] == []
    assert fail["disposition"] == "rejected_invalid_context_and_conflict"


def test_st01_boundary_passive_only_and_three_collections_separation() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-011-BOUNDARY-PASSIVE-ONLY-AND-THREE-COLLECTIONS"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)
    inp = case["input"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]
    fail = case["failure_state"]

    env = _normalize_isolated(inp["snapshot"], inp["context"])
    assert _ENVELOPE_MOD.validate(env) == []
    assert env["consent"]["purpose"] == exp["consent_purpose"] == "passive_discovery"
    assert env["catalog_id"] is exp["catalog_id"] is None
    assert env["match_confidence"] is exp["match_confidence"] is None
    assert env["normalized_value"]["health"]["record"]["collection"] == exp["target_collection"] == obs["target_collection"] == "user_data"
    assert exp["exported_to_hardware_catalog"] is False
    assert exp["exported_to_software_catalog"] is False
    assert exp["separate_compute_opt_in_required"] is True
    assert exp["compute_opt_in_granted"] is obs["compute_opt_in_granted"] is False
    assert exp["workload_executed"] is obs["workload_executed"] is False
    _assert_all_claims_unverified(env["normalized_value"])
    assert fail["disposition"] == "passive_only_no_compute_opt_in"
    assert_no_control_plane_imports()


@pytest.mark.parametrize("case_id", T01_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_st01_replay_t01_negative_and_boundary_cases(case_id: str) -> None:
    fixture = _load_fixture()
    base_ctx = fixture["context"]
    case = _index_by_id(fixture["cases"])[case_id]
    expected = case["expected"]

    if case_id == "norm-06-cross-family-refused":
        with pytest.raises(ValueError, match=expected["error"]):
            _normalize_isolated(case["input"], base_ctx)
        return

    ctx = copy.deepcopy(base_ctx)
    ctx.update(case.get("context_overrides", {}))
    env = _normalize_isolated(case["snapshot"], ctx)
    norm = env["normalized_value"]

    assert env["schema_version"] == "2.0.0"
    assert env["quality"]["state"] == expected.get("quality", env["quality"]["state"])

    if expected.get("observed_at_null"):
        assert env["observed_at"] is None
    if "health_disposition" in expected:
        assert norm["health"]["disposition"] == expected["health_disposition"]
    if "health_reason" in expected:
        assert norm["health"]["reason"] == expected["health_reason"]
    if expected.get("logical_processors_null"):
        assert norm["cpu"]["logical_processors"]["value"] is None
        assert norm["cpu"]["logical_processors"]["unit"] == expected["logical_processors_unit"]
        assert norm["cpu"]["logical_processors"]["unverified"] is True
    if expected.get("memory_limit_null"):
        mem = next(h for h in norm["capacity"]["hints"] if h["kind"] == "memory_limit")
        assert mem["value"] is None and mem["unverified"] is True
    if expected.get("vram_absent"):
        assert norm["gpu"]["devices"] == []
    if expected.get("slot_threads_empty"):
        assert norm["cpu"]["slot_threads"] == []
    if "redacted_keys" in expected:
        assert sorted(env["raw_value"]["redacted_keys"]) == sorted(expected["redacted_keys"])
    if expected.get("pii_absent_from_raw"):
        raw_dump = json.dumps(env["raw_value"], sort_keys=True)
        for token in ("SYNTH-DONOR", "SYNTH-ACCOUNT", "SYNTH-PASSKEY"):
            assert token not in raw_dump
    if "unsupported" in expected:
        assert norm["meta"]["unsupported"] == expected["unsupported"]
        assert norm["meta"]["client_version"] == expected["client_version"]


def test_st01_mocked_boundary_edge_cases_and_zero_secrets_hygiene() -> None:
    fixture = _load_fixture()
    base_ctx = fixture["context"]

    # Non-dict context fails closed
    with pytest.raises(ValueError, match="context must be a JSON object"):
        _normalize_isolated({"info": {"version": "8.5.7", "captured_at": "2026-02-01T10:00:00Z"}}, ["bad-ctx"])

    # Mocked transport feed for additional boundary conditions (no real network)
    mock_feed = Mock()
    mock_feed.side_effect = [
        {
            "info": {
                "version": "8.5.7",
                "cpus": True,
                "power": {"state": "battery"},
                "idle": {"state": "sleeping"},
                "gpus": [{"id": "gpu:01", "vendor": "amd", "description": "Synthetic GPU", "compute": "bad", "memory": 4096, "vram_bytes": 4294967296}],
                "connected": True,
                "paused": False,
                "captured_at": "2026-02-01T10:00:00Z",
                "expiry": "2026-02-01T10:05:00Z",
                "source": "bastet-websocket-state-v8",
            },
            "units": [{"id": "01", "state": "PAUSED", "description": "cpu:4"}],
        },
        {
            "info": {
                "version": "8.5.8",
                "cpus": 8,
                "nested_secret_holder": {"custom_token_value": "synthetic-placeholder-token"},
                "connected": False,
                "paused": False,
                "captured_at": "2026-02-01T10:00:00Z",
                "expiry": "2026-02-01T10:05:00Z",
                "source": "bastet-websocket-state-v8",
            },
            "units": [],
        },
    ]

    # Note: isinstance(True, int) in Python; cpus=True becomes 1 in fah_normalize, compute="bad" -> None -> partial
    env1 = _normalize_isolated(mock_feed(), base_ctx)
    assert env1["quality"]["state"] == "partial"
    assert env1["normalized_value"]["gpu"]["devices"][0]["compute_capability"]["value"] is None
    assert env1["normalized_value"]["gpu"]["devices"][0]["vram"]["value"] == 4096
    vram_bytes = next(h for h in env1["normalized_value"]["hardware"] if h["field"] == "vram_bytes")
    assert vram_bytes["value"] == 4294967296

    env2 = _normalize_isolated(mock_feed(), base_ctx)
    assert env2["raw_value"]["redacted_keys"] == ["custom_token_value"]
    assert "synthetic-placeholder-token" not in json.dumps(env2["raw_value"]["snapshot"])
    assert env2["normalized_value"]["health"]["record"]["status"] == "offline"
    assert mock_feed.call_count == 2

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"
    assert not UNDASHED_HEX_RE.search(raw_text), "Unexpected undashed hex token/serial in fixture"

    pii_case = _index_by_id(fixture["acceptance_cases"])[
        "FAH-NRM-007-NEGATIVE-PII-CREDENTIAL-AND-NETWORK-REDACTION"
    ]
    for sentinel in pii_case["input"]["sentinel_values"]:
        lowered = sentinel.lower()
        assert (
            any(marker in lowered for marker in SYNTHETIC_PLACEHOLDER_MARKERS)
            or sentinel == "192.0.2.77"
            or sentinel == "02:00:00:00:00:07"
        ), f"Sentinel {sentinel!r} must be synthetic or documentation-reserved"
