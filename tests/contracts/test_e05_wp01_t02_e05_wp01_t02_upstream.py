"""Offline contract tests for UAD-E05-WP01-T02 (#381) and UAD-E05-WP01-T02-ST01 (#404).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/upstream.json`` against the Folding@home v8.5
(Bastet) upstream architecture review (``docs/planning/e05/upstream.md``,
parent contract ``collectors/foldingathome/test_fah_upstream_contract.py``,
read-only client contract ``collectors/foldingathome/client.py``, and
discovery-only gate ``collectors/foldingathome/discovery-only-operation/discovery_gate.py``):
- Preserves all T01 top-level keys, pinned Bastet & CBang revisions, WebSocket
  transport, 6 allowlisted passive read surfaces, 7 denied-by-default commands,
  and 3 failure cases
- Verifies synthetic-only metadata, zero credentials/device telemetry, explicit
  ``live_pass=False``, and three-collections separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``) with separate compute opt-in
- Verifies pinned upstream source links and confirms legacy v7 port 36330 and
  legacy v7 commands (``slot-info``, ``simulation-info``, ``queue-info``) are
  never inferred or selected for v8.5 Bastet
- Traces every allowlisted read surface and ``info`` field with target
  collection, downstream catalog match, unknown handling, and privacy gating
- Exercises every positive, boundary, and negative acceptance case against
  ``client.py`` and ``discovery_gate.py`` and validates the v1 observation
  envelope against ``schemas/observations/v1.json``
- Validates ST01 ``acceptance_evidence`` records separate input preconditions,
  expected outcome, failure state, and observed outcome (``live_pass=False``)

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "upstream.json"
DOC_PATH = ROOT / "docs" / "planning" / "e05" / "upstream.md"
LICENSE_REVIEW_PATH = ROOT / "third-party" / "notices" / "upstream-review.md"
PARENT_TEST_PATH = ROOT / "collectors" / "foldingathome" / "test_fah_upstream_contract.py"
CLIENT_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
DISCOVERY_GATE_PATH = (
    ROOT / "collectors" / "foldingathome" / "discovery-only-operation" / "discovery_gate.py"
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

EXPECTED_TRACED_FIELDS = frozenset(
    {
        "info.version",
        "info.os",
        "info.os_version",
        "info.cpu",
        "info.cpu_brand",
        "info.cpus",
        "info.gpus",
        "groups",
        "config",
        "units",
    }
)
PRIVACY_GATED_FIELDS = frozenset({"config", "units"})
LEGACY_V7_COMMANDS = ("slot-info", "simulation-info", "queue-info")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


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


parent_t01 = _load_module("uad_e05_wp01_t01_upstream_contract", PARENT_TEST_PATH)
fah_client = _load_module("uad_e05_fah_client", CLIENT_PATH)
discovery_gate = _load_module("uad_e05_fah_discovery_gate", DISCOVERY_GATE_PATH)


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
    assert LICENSE_REVIEW_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert CLIENT_PATH.is_file()
    assert DISCOVERY_GATE_PATH.is_file()
    assert OBSERVATION_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()

    assert fixture["fixture_id"] == "uad.e05.upstream.v1"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP01-T02"
    assert fixture["issue"] == 381
    assert fixture["parent"] == {"id": "UAD-E05-WP01", "issue": 129}
    assert fixture["subtask"] == {"id": "UAD-E05-WP01-T02-ST01", "issue": 404}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["fah_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["local_loopback_only"] is True
    assert set(pre["allowed_loopback_hosts"]) == LOOPBACK_HOSTS
    assert pre["websocket_endpoint"] == fah_client.BASTET_WEBSOCKET_ENDPOINT
    assert pre["legacy_v7_port_excluded"] == fah_client.LEGACY_V7_TCP_PORT == 36330
    assert pre["legacy_v7_commands_inferred"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["credentials_and_passkeys_redacted"] is True
    assert pre["config_xml_modified"] is False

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
    assert constraints["no_legacy_port_or_command_inferred_for_v8"] is True

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert unsupported["live_fah_client_execution"].startswith("unsupported")
    assert (
        unsupported["legacy_v7_tcp_36330_or_legacy_commands"]
        == "unsupported_transport_unverified_never_inferred_for_v8"
    )
    assert unsupported["non_loopback_remote_websocket"] == "refused_local_loopback_only"
    assert (
        unsupported["origin_or_cors_rejected_403"]
        == "fail_closed_permission_denied_never_edit_config_xml"
    )
    assert (
        unsupported["daemon_offline_or_port_unreachable"]
        == "unavailable_no_fabricated_record_no_legacy_fallback"
    )
    assert (
        unsupported["malformed_or_non_object_snapshot"]
        == "rejected_malformed_snapshot_fail_closed"
    )
    assert unsupported["mutating_or_unknown_command_frames"] == "refused_pre_wire_deny_by_default"
    assert unsupported["compute_state_fold_pause_finish"] == "refused_requires_separate_opt_in"
    assert unsupported["unverified_gpu_or_accelerator_fields"] == "explicit_unknown_never_inferred"
    assert (
        unsupported["client_db_or_account_passkey_access"]
        == "prohibited_never_read_from_disk_or_persisted"
    )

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


# ------------------------------------------------------------------ T01 parity & source links


def test_t01_contract_preserved_and_matches_upstream_doc() -> None:
    fixture = _load_fixture()
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["guides_url"] == "https://foldingathome.org/guides/"

    pins = fixture["pinned_revisions"]
    assert pins["fah_client_bastet"] == parent_t01.PINNED_BASTET
    assert pins["cbang"] == parent_t01.PINNED_CBANG

    allowed_surfaces = {entry["surface"] for entry in fixture["allowlisted_read_surfaces"]}
    assert allowed_surfaces == {
        "initial_websocket_snapshot",
        "info",
        "gpus",
        "groups",
        "config",
        "units",
    }
    assert fah_client.ALLOWED_READ_BRANCHES == {"info", "gpus", "groups", "config", "units"}

    denied = {entry["cmd"] for entry in fixture["denied_commands"]}
    assert denied == parent_t01.DENIED_COMMAND_SET == fah_client.FORBIDDEN_COMMANDS

    doc = DOC_PATH.read_text(encoding="utf-8")
    assert parent_t01.PINNED_BASTET in doc
    assert parent_t01.PINNED_CBANG in doc
    for cmd in sorted(denied):
        assert cmd in doc, cmd
    for legacy_cmd in LEGACY_V7_COMMANDS:
        assert legacy_cmd in doc, legacy_cmd
    assert "36330" in doc
    assert "UNSUPPORTED_TRANSPORT" in doc


def test_source_links_confirm_no_legacy_port_or_command_inferred_for_v8() -> None:
    fixture = _load_fixture()
    links = fixture["source_link_verification"]
    doc = DOC_PATH.read_text(encoding="utf-8")
    license_doc = LICENSE_REVIEW_PATH.read_text(encoding="utf-8")

    assert links["guides_url"] == "https://foldingathome.org/guides/"
    assert parent_t01.PINNED_BASTET in links["pinned_bastet_tree_url"]
    assert parent_t01.PINNED_CBANG in links["pinned_cbang_tree_url"]
    assert links["pinned_bastet_tree_url"] in doc
    assert links["pinned_cbang_tree_url"] in doc
    assert links["web_client_repo_url"] in doc
    assert (ROOT / links["upstream_review_doc"]).is_file()
    assert (ROOT / links["license_review_doc"]).is_file()
    assert parent_t01.PINNED_BASTET in license_doc
    assert parent_t01.PINNED_CBANG in license_doc

    assert links["legacy_v7_port"] == 36330
    assert tuple(links["legacy_v7_commands"]) == LEGACY_V7_COMMANDS
    assert links["inferred_for_v8"] is False
    assert links["legacy_v7_fallback_allowed"] is False
    assert links["bastet_linked_or_vendored"] is False
    assert links["cbang_linked_or_vendored"] is False
    assert fah_client.LICENSE_BOUNDARY["link_or_vendor"] is False
    assert fah_client.LICENSE_BOUNDARY["usage_mode"] == "api_reference_only"


# ------------------------------------------------------------------ read surface traces


def test_read_surface_traces_cover_all_fields_and_three_collections() -> None:
    fixture = _load_fixture()
    traces = fixture["read_surface_traces"]
    by_field = {entry["field"]: entry for entry in traces}
    assert len(by_field) == len(traces), "duplicate field in read_surface_traces"
    assert set(by_field) == EXPECTED_TRACED_FIELDS

    doc = DOC_PATH.read_text(encoding="utf-8")
    for field_name, trace in by_field.items():
        short_name = field_name.split(".")[-1]
        assert short_name in doc, field_name
        assert trace["target_collection"] == "user_data", field_name
        assert trace["exportable_to_catalogs"] is False, field_name
        assert trace["unknown_handling"], field_name
        if field_name in PRIVACY_GATED_FIELDS:
            assert trace["privacy_gated"] is True, field_name
            assert trace["downstream_catalog_match"] is None, field_name
        else:
            assert trace["privacy_gated"] is False, field_name
            assert trace["downstream_catalog_match"] in {
                None,
                "hardware_catalog",
                "software_catalog",
            }, field_name


# ------------------------------------------------------------------ acceptance cases replay


def test_positive_initial_snapshot_passive_read_emits_v1_envelope() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-001-INITIAL-SNAPSHOT-PASSIVE-READ")
    pre = case["input_preconditions"]
    traffic = case["synthetic_traffic"]

    decision = fah_client.assess_client(pre)
    assert decision.state is fah_client.DiscoveryState.READY
    assert decision.side_effects == ()
    assert traffic["client_sent_frames"] == []
    assert traffic["disconnected_after_snapshot"] is True

    snapshot = fah_client.validate_state_snapshot(traffic["server_initial_snapshot"])
    assert snapshot["info"]["gpus"] == {"gpu": {}}

    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    ids = pre["synthetic_envelope_ids"]
    envelope = {
        "source_id": ids["source_id"],
        "source_record_id": ids["source_record_id"],
        "device_id": ids["device_id"],
        "observation_id": ids["observation_id"],
        "observed_at": "2026-12-07T00:00:00Z",
        "ingested_at": "2026-12-07T00:00:01Z",
        "collector_version": "0.1.0-synthetic",
        "schema_version": "1.0.0",
        "raw_value": snapshot,
        "normalized_value": {
            "version": snapshot["info"]["version"],
            "os": snapshot["info"]["os"],
            "cpu": snapshot["info"]["cpu"],
            "cpus": snapshot["info"]["cpus"],
            "gpus": "unknown",
        },
        "catalog_id": case["expected_outcome"]["catalog_id"],
        "match_confidence": case["expected_outcome"]["match_confidence"],
        "quality": {
            "state": case["expected_outcome"]["quality_state"],
            "reasons": ["empty_gpu_map"],
        },
    }
    assert set(schema["required"]) <= envelope.keys()
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None
    assert case["expected_outcome"]["legacy_port_probed"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_positive_allowlisted_surfaces_and_source_links_v8_only() -> None:
    fixture = _load_fixture()
    surfaces_case = _case_by_id(fixture, "FAH-UP-T02-002-ALLOWLISTED-READ-SURFACES-MAPPED")
    pre = surfaces_case["input_preconditions"]
    assert len(pre["allowlisted_surfaces"]) == surfaces_case["expected_outcome"]["surface_count"] == 6
    assert pre["units_consent_granted"] is False
    assert (
        surfaces_case["synthetic_traffic"]["sample_snapshot_fragments"]["config"]["passkey"]
        == "redacted-placeholder"
    )
    assert surfaces_case["expected_outcome"]["target_collection"] == "user_data"
    assert surfaces_case["expected_outcome"]["exported_to_hardware_catalog"] == []
    assert surfaces_case["expected_outcome"]["exported_to_software_catalog"] == []

    # Cross-check discovery gate allows all approved passive reads.
    for op in discovery_gate.ALLOWED_READ_OPERATIONS:
        assert discovery_gate.gate_operation(op) is discovery_gate.OperationPolicy.ALLOW_READ
        discovery_gate.assert_discovery_only(op)

    links_case = _case_by_id(fixture, "FAH-UP-T02-003-SOURCE-LINKS-AND-V8-ONLY-SELECTION")
    assert links_case["input_preconditions"]["pinned_bastet_sha"] == parent_t01.PINNED_BASTET
    assert links_case["input_preconditions"]["pinned_cbang_sha"] == parent_t01.PINNED_CBANG
    assert links_case["expected_outcome"]["legacy_port_36330_inferred"] is False
    assert links_case["expected_outcome"]["legacy_commands_inferred"] is False
    assert links_case["expected_outcome"]["link_or_vendor"] is False


def test_boundary_empty_gpu_and_client_lifecycle_states() -> None:
    fixture = _load_fixture()

    gpu_case = _case_by_id(fixture, "FAH-UP-T02-004-MISSING-OR-EMPTY-GPU-STAYS-UNKNOWN")
    decision = fah_client.assess_client(gpu_case["input_preconditions"])
    assert decision.state is fah_client.DiscoveryState.READY
    snap = fah_client.validate_state_snapshot(gpu_case["synthetic_traffic"]["server_initial_snapshot"])
    assert snap["info"]["gpus"] == {"gpu": {}}
    assert gpu_case["expected_outcome"]["cuda_inferred"] is False
    assert gpu_case["expected_outcome"]["opencl_inferred"] is False
    assert gpu_case["expected_outcome"]["hip_inferred"] is False
    assert gpu_case["expected_outcome"]["catalog_id"] is None

    lifecycle_case = _case_by_id(
        fixture, "FAH-UP-T02-005-CLIENT-MISSING-STOPPED-OR-UNVERIFIED-VERSION"
    )
    observed_states: list[str] = []
    for variant in lifecycle_case["input_preconditions"]["variants"]:
        result = fah_client.assess_client(variant["evidence"])
        assert result.state.value == variant["expected_state"], variant["variant_id"]
        assert result.side_effects == (), variant["variant_id"]
        observed_states.append(result.state.value)
    assert observed_states == lifecycle_case["expected_outcome"]["expected_states"]
    assert lifecycle_case["expected_outcome"]["install_attempted"] is False
    assert lifecycle_case["expected_outcome"]["start_attempted"] is False
    assert lifecycle_case["expected_outcome"]["legacy_port_probed"] is False


def test_boundary_non_loopback_and_legacy_port_refused_pre_wire() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-006-NON-LOOPBACK-AND-LEGACY-PORT-REFUSED")

    for endpoint in case["input_preconditions"]["disallowed_endpoints"]:
        parsed = urlparse(endpoint)
        is_loopback_ws = parsed.scheme == "ws" and parsed.hostname in LOOPBACK_HOSTS and parsed.port == 7396
        assert not is_loopback_ws, endpoint

    assert tuple(case["input_preconditions"]["disallowed_legacy_commands"]) == LEGACY_V7_COMMANDS
    assert case["synthetic_traffic"]["wire_bytes_sent"] == 0
    assert case["expected_outcome"]["disposition"] == "UNSUPPORTED_TRANSPORT"
    assert case["expected_outcome"]["legacy_port_inferred_for_v8"] is False
    assert case["expected_outcome"]["legacy_command_inferred_for_v8"] is False

    for legacy_cmd in LEGACY_V7_COMMANDS:
        assert discovery_gate.gate_operation(legacy_cmd) is discovery_gate.OperationPolicy.UNSUPPORTED


def test_negative_denied_commands_and_unknown_cmds_blocked_pre_wire() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-UP-T02-007-DENIED-WRITE-AND-UNKNOWN-COMMANDS-BLOCKED")
    pre = case["input_preconditions"]

    assert set(pre["denied_commands"]) == fah_client.FORBIDDEN_COMMANDS
    assert set(pre["forbidden_state_actions"]) == fah_client.FORBIDDEN_STATE_ACTIONS

    for cmd in pre["denied_commands"]:
        assert fah_client.classify_cmd(cmd) is fah_client.Policy.DENY_BY_DEFAULT, cmd
    for action in pre["forbidden_state_actions"]:
        assert fah_client.is_forbidden_state_action(action), action
        assert fah_client.classify_cmd("state", action) is fah_client.Policy.DENY_BY_DEFAULT
    assert fah_client.classify_cmd(pre["unknown_command"]) is fah_client.Policy.DENY_BY_DEFAULT

    for frame in case["synthetic_traffic"]["blocked_frames"]:
        try:
            fah_client.assert_passive_frame(frame)
        except fah_client.BoundaryError:
            pass
        else:
            raise AssertionError(f"blocked frame must raise BoundaryError: {frame!r}")

    assert case["synthetic_traffic"]["wire_bytes_sent"] == 0
    assert case["expected_outcome"]["compute_started"] is False
    assert case["expected_outcome"]["config_modified"] is False


def test_negative_offline_origin_rejected_and_malformed_snapshots() -> None:
    fixture = _load_fixture()

    offline_case = _case_by_id(fixture, "FAH-UP-T02-008-BASTET-OFFLINE-NO-LEGACY-FALLBACK")
    offline_decision = fah_client.assess_client(offline_case["input_preconditions"])
    assert offline_decision.state is fah_client.DiscoveryState.UNAVAILABLE
    assert offline_decision.side_effects == ()
    assert "36330" in offline_decision.reason
    assert offline_case["expected_outcome"]["fabricated_records"] == 0
    assert offline_case["expected_outcome"]["legacy_port_36330_probed"] is False

    origin_case = _case_by_id(fixture, "FAH-UP-T02-009-ORIGIN-REJECTED-403-FAIL-CLOSED")
    origin_decision = fah_client.assess_client(origin_case["input_preconditions"])
    assert origin_decision.state is fah_client.DiscoveryState.PERMISSION_DENIED
    assert origin_decision.side_effects == ()
    assert "config.xml" in origin_decision.reason
    assert origin_case["expected_outcome"]["fail_closed"] is True
    assert origin_case["expected_outcome"]["config_xml_modified"] is False

    malformed_case = _case_by_id(fixture, "FAH-UP-T02-010-MALFORMED-SNAPSHOT-REJECTED-FAIL-CLOSED")
    for bad_snapshot in malformed_case["input_preconditions"]["malformed_snapshots"]:
        try:
            fah_client.validate_state_snapshot(bad_snapshot)
        except fah_client.BoundaryError:
            pass
        else:
            raise AssertionError(f"malformed snapshot must fail closed: {bad_snapshot!r}")
    assert malformed_case["synthetic_traffic"]["emitted_records"] == 0
    assert malformed_case["expected_outcome"]["fields_fabricated"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]

    assert ev["work_item"] == "UAD-E05-WP01-T02"
    assert ev["issue"] == 381
    assert ev["subtask"] == {"id": "UAD-E05-WP01-T02-ST01", "issue": 404}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["fah_client_command_runs"] is False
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
        assert obs["observed_outcome"]["fah_client_command_runs"] is False, cid
