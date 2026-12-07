"""Offline contract tests for UAD-E01-WP08-T02 (#191) and UAD-E01-WP08-T02-ST01 (#213).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/boinc-research.json` against the BOINC GUI RPC
read-only research contract (`docs/planning/e01/boinc-research.md` and parent
module `docs/planning/e01/test_e01_boinc_research.py`):
- Preserved T01 core cases (`br-01`..`br-05`) and doc capability matrix sync
- Representative host XML parsing with PII/identity exclusion (`host_cpid`,
  `hostinfo_cpid`, `domain_name`, `ip_addr`) and explicit unverified fields
- Absent-client and auth-denied stubs returning explicit `unavailable`
  dispositions without inventing fields
- Version gate boundary (`6.9.9` unsupported vs `6.10.0` exact minimum ok) and
  unknown RPC call rejection
- Complete exclusion of all 15 mutation-surface control traps (even when
  `client_absent` or `auth_denied` flags are set); zero BOINC commands executed
- Malformed host XML rejected cleanly with `xml_parse_error`
- Three-collections schema separation (`user_data` vs `hardware_catalog` and
  `software_catalog`) and separate compute opt-in requirement
- Separate recording of input preconditions, expected outcomes, failure states,
  and observed outcomes with `live_pass=False` and zero telemetry/credentials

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "boinc-research.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "boinc-research.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_boinc_research.py"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
        "password",
        "token",
        "access_token",
        "auth_token",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 BOINC research module with sys.modules registered pre-exec."""
    mod_name = "e01_wp08_t01_boinc_research"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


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


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _safe_replay(client_version: str, stub: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Replay one stub via T01 BoincReadHarness while catching malformed XML cleanly."""
    harness = t01.BoincReadHarness()
    try:
        result = harness.request(client_version, stub)
    except ET.ParseError:
        return {"disposition": "invalid_payload", "reason": "xml_parse_error"}, list(harness.op_log)
    return result, list(harness.op_log)


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "boinc-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E01-WP08-T02"
    assert fixture["issue"] == 191
    assert fixture["subtask"] == {"id": "UAD-E01-WP08-T02-ST01", "issue": 213}
    assert fixture["upstream_reference"] == t01.UPSTREAM_REFERENCE

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["execution_mode"] == "read_only_passive_stub_replay"

    transport = pre["transport_contract"]
    assert transport["frame_encoding"] == "4_byte_length_prefixed_xml"
    assert transport["default_auth_mode"] == "gui_rpc_auth_required"
    assert "--allow_remote_gui_rpc" in transport["unauthenticated_remote_rpc_flag"]

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_boinc_client_execution"] == "unsupported_offline_only"
    assert unsupported["gui_rpc_client_absent"] == "unavailable (client_absent)"
    assert unsupported["gui_rpc_auth_denied"] == "unavailable (access_denied)"
    assert unsupported["client_below_call_min_version"] == "unsupported (version_below_minimum)"
    assert unsupported["unauthenticated_remote_gui_rpc"] == "degraded_consent_gated"
    assert unsupported["mutation_surfaces"] == "refused (control_trap)"

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", raw_text, re.IGNORECASE
    )

    dict_keys = _collect_keys(fixture)
    assert dict_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        dict_keys & _FORBIDDEN_TELEMETRY_KEYS
    )


# ------------------------------------------------------------------ T01 preservation & doc sync


def test_t01_core_cases_preserved_and_replayed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert [c["case_id"] for c in cases] == [
        "br-01-representative-host-xml",
        "br-02-absent-client-stub",
        "br-03-auth-denied-stub",
        "br-04-version-gate",
        "br-05-mutation-surface-excluded",
    ]

    for case in cases:
        result, op_log = _safe_replay(case["client_version"], case["stub"])
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case["case_id"]
        if "reason" in expected:
            assert result["reason"] == expected["reason"], case["case_id"]
        if "fields" in expected:
            for key, value in expected["fields"].items():
                assert result["fields"][key] == value, (case["case_id"], key)
        for excluded in expected.get("excluded_fields", []):
            assert excluded not in result.get("fields", {}), (case["case_id"], excluded)
        assert len(op_log) == 1
        assert op_log[0].startswith(
            ("trapped:", "absent:", "denied:", "ok:", "below_minimum:", "unknown:")
        )


def test_capability_matrix_and_control_traps_match_doc() -> None:
    doc = DOC_PATH.read_text(encoding="utf-8")
    assert t01.UPSTREAM_REFERENCE in doc
    for call, _kind, fields, _min_version, section in t01.CAPABILITY_MATRIX:
        assert f"`{call}`" in doc, call
        assert f"GuiRpcProtocol §{section}" in doc, call
        if call == "get_host_info":
            for fld in fields:
                assert f"`{fld}`" in doc, fld
    for trap in sorted(t01.CONTROL_TRAPS):
        assert f"`{trap}`" in doc, trap
    for excluded in sorted(t01.EXCLUDED_HOST_FIELDS):
        assert f"`{excluded}`" in doc, excluded


# ------------------------------------------------------------------ T02 negative & boundary cases


def test_boundary_host_xml_strips_excluded_pii_and_keeps_unverified_explicit() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "br-06-host-xml-excluded-pii-and-unverified-fields")
    inp = case["input"]
    result, op_log = _safe_replay(inp["client_version"], inp["stub"])

    expected = case["expected"]
    assert result["disposition"] == expected["disposition"]
    for key, value in expected["fields"].items():
        assert result["fields"][key] == value, key
    for excluded in expected["excluded_fields"]:
        assert excluded not in result["fields"], excluded
    assert set(expected["excluded_fields"]) == t01.EXCLUDED_HOST_FIELDS
    assert inp["catalog_id"] is None
    assert inp["match_confidence"] is None
    assert inp["target_schema"] == "user_data"
    assert op_log == ["ok:get_host_info"]
    assert case["observed_outcome"]["live_pass"] is False
    assert case["observed_outcome"]["boinc_client_command_runs"] is False


def test_boundary_version_gate_exact_minimum_vs_below_minimum() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "br-07-version-gate-boundary-exact-vs-below")
    inp = case["input"]
    stub = inp["stub"]

    res_below, _ = _safe_replay(inp["below_minimum_version"], stub)
    res_exact, _ = _safe_replay(inp["exact_minimum_version"], stub)
    res_modern, _ = _safe_replay(inp["modern_version"], stub)

    assert res_below == case["expected"]["below_minimum"]
    assert res_exact["disposition"] == case["expected"]["exact_minimum"]["disposition"]
    assert res_modern["disposition"] == case["expected"]["modern"]["disposition"]
    assert case["failure_state"]["below_minimum_rejected"] is True
    assert case["observed_outcome"]["live_pass"] is False


def test_negative_unknown_rpc_call_is_unsupported() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "br-08-unknown-rpc-call-unsupported")
    result, op_log = _safe_replay(
        case["input"]["client_version"], case["input"]["stub"]
    )
    assert result == case["expected"]
    assert op_log == [f"unknown:{case['input']['stub']['request']}"]
    assert case["failure_state"]["rejected"] is True
    assert case["failure_state"]["mutation_applied"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_negative_control_traps_precedence_and_full_exclusion() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "br-09-control-trap-precedence-and-full-exclusion")
    inp = case["input"]
    traps = inp["excluded_mutation_surfaces"]
    assert set(traps) == t01.CONTROL_TRAPS
    assert len(traps) == case["expected"]["trapped_count"] == 15

    # Control traps win over client_absent and auth_denied flags.
    for stub in inp["precedence_stubs"]:
        result, op_log = _safe_replay(inp["client_version"], stub)
        assert result == {"disposition": "refused", "reason": "control_trap"}
        assert op_log == [f"trapped:{stub['request']}"]

    # Every mutation surface in the excluded set is refused and never executed.
    for trap in traps:
        result, op_log = _safe_replay(inp["client_version"], {"request": trap})
        assert result == {"disposition": "refused", "reason": "control_trap"}, trap
        assert op_log == [f"trapped:{trap}"], trap

    assert case["expected"]["actions_executed"] == []
    assert case["failure_state"]["mutation_applied"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_unauthenticated_remote_rpc_and_compute_opt_in() -> None:
    fixture = _load_fixture()
    case = _boundary_case(
        fixture, "br-10-unauthenticated-remote-rpc-and-compute-opt-in-boundary"
    )
    pre = case["preconditions"]
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["remote_rpc_consent_granted"] is False

    result, op_log = _safe_replay(case["input"]["client_version"], case["input"]["stub"])
    assert result["disposition"] == case["expected"]["disposition"] == "unavailable"
    assert result["reason"] == case["expected"]["reason"] == "access_denied"
    assert op_log == ["denied:get_host_info"]
    assert case["expected"]["compute_participation_permitted"] is False
    assert case["expected"]["passive_workload_starts"] == 0
    assert case["failure_state"]["compute_participation_blocked"] is True
    assert case["failure_state"]["not_a_live_pass"] is True
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_three_collections_and_get_state_exclusion() -> None:
    fixture = _load_fixture()
    case = _boundary_case(
        fixture, "br-11-three-collections-lineage-and-get-state-exclusion"
    )
    inp = case["input"]
    assert inp["target_observation_schema"] == "user_data"
    assert inp["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert inp["raw_payload_lineage_preserved"] is True
    assert inp["unverified_fields_explicit"] is True
    assert inp["unit_keys_in_catalog"] == []
    assert case["expected"]["large_reply_excluded_by_default"] is True
    assert case["expected"]["passive_workload_starts"] == 0
    assert case["observed_outcome"]["boinc_client_command_runs"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_negative_malformed_host_xml_rejected_without_inventing_fields() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "br-12-malformed-host-xml-rejected")
    result, op_log = _safe_replay(
        case["input"]["client_version"], case["input"]["stub"]
    )
    assert result["disposition"] == case["expected"]["disposition"] == "invalid_payload"
    assert result["reason"] == case["expected"]["reason"] == "xml_parse_error"
    assert op_log == []
    assert case["expected"]["fields_invented"] is False
    assert case["failure_state"]["rejected"] is True
    assert case["failure_state"]["mutation_applied"] is False
    assert case["observed_outcome"]["live_pass"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E01-WP08-T02"
    assert ev["issue"] == 191
    assert ev["subtask"] == {"id": "UAD-E01-WP08-T02-ST01", "issue": 213}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["boinc_client_command_runs"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    core_by_id = {c["case_id"]: c for c in fixture["cases"]}
    boundary_by_id = {c["case_id"]: c for c in fixture["boundary_cases"]}
    all_ids = list(core_by_id) + list(boundary_by_id)
    assert len(all_ids) == len(set(all_ids)), "duplicate case_id across fixture"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(all_ids)

    for obs in observations:
        cid = obs["case_id"]
        assert obs["classification"] in {"positive", "negative", "boundary"}, cid
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (cid, section)
        assert obs["observed_outcome"].get("live_pass") is False, cid
        assert obs["observed_outcome"].get("boinc_client_command_runs") is False, cid
        if cid in core_by_id:
            assert obs["expected_outcome"] == core_by_id[cid]["expected"], cid
        elif cid in boundary_by_id:
            assert obs["expected_outcome"] == boundary_by_id[cid]["expected"], cid
