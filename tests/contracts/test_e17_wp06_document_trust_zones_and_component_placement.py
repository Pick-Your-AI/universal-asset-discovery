"""Offline contract tests for UAD-E17-WP06-T01 (#1283) and ST01 (#1306).

Covers:
  - Normative doc-sync parity between docs/architecture/deployment-topology.md and
    tests/fixtures/architecture/e17-wp06-deployment-topology.json.
  - Connection metadata completeness (direction, owner, service_identity,
    allowed_destination, data_classification) and absence of BOINC/Folding@home
    execution controls.
  - Synthetic passive observation flow end-to-end across trust zones without
    touching hardware_catalog or software_catalog writes or compute execution.
  - Denied reverse-connection scenario (TZ-2/TZ-7 -> TZ-1) fail-closed with 0 retries.
  - Staging isolation (local_test, staging, production) and cross-environment denial.
  - ST01 failure & isolation tabletop: backpressure (429), PostgreSQL outage (503),
    IdP outage (503/401 vs enrolled mTLS ingest), disconnected collector (bounded local
    buffer + stale_or_offline), and denied cross-zone requests (403, 0 retries).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "architecture" / "deployment-topology.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "architecture" / "e17-wp06-deployment-topology.json"
MODULE_PATH = ROOT / "tests" / "contracts" / "e17_wp06_document_trust_zones_and_component_placement.py"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "e17_wp06_document_trust_zones_and_component_placement",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
TOPOLOGY = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Doc parity & fixture structural invariants -------------------------


def test_topology_validates_cleanly_and_matches_markdown_doc() -> None:
    assert v.validate_topology(copy.deepcopy(TOPOLOGY)) == []
    assert v.verify_doc_parity(DOC_TEXT, TOPOLOGY) == []


def test_every_connection_has_required_metadata_and_no_execution_controls() -> None:
    for conn in TOPOLOGY["connections"]:
        for field in v.REQUIRED_CONNECTION_FIELDS:
            assert conn.get(field), f"{conn['connection_id']} missing {field}"
        assert conn["direction"] in v.ALLOWED_DIRECTIONS
        assert conn["boinc_fah_execution_controls"] == "absent"
    assert TOPOLOGY["passive_discovery_only"] is True
    assert TOPOLOGY["compute_execution_controls_present"] is False
    assert TOPOLOGY["operational_approval_granted"] is False


def test_fixture_is_synthetic_and_contains_zero_secrets_or_pii() -> None:
    assert TOPOLOGY["synthetic_only"] is True
    assert TOPOLOGY["contains_real_pii_or_serials"] is False
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)


# --- 2. T01 Testing Requirements: Passive Flow & Denied Reverse Connection ---


def test_synthetic_passive_observation_flow_succeeds_without_catalog_writes() -> None:
    flow = TOPOLOGY["synthetic_scenarios"]["passive_observation_flow"]
    result = v.verify_passive_observation_flow(TOPOLOGY, flow)
    assert result["valid"] is True, result
    assert result["persisted_schemas"] == ["user_data"]
    assert "conn_collector_ingest_submit" in result["visited_connections"]
    assert "conn_matcher_read_catalogs" in result["visited_connections"]
    assert result["unknown_fields_explicit"] == ["cpu.physical_core_count", "catalog_id"]


def test_passive_flow_rejects_workload_action_or_catalog_write() -> None:
    bad_action = copy.deepcopy(TOPOLOGY["synthetic_scenarios"]["passive_observation_flow"])
    bad_action["hops"][0]["action"] = "attach_project"
    res_action = v.verify_passive_observation_flow(TOPOLOGY, bad_action)
    assert res_action["valid"] is False
    assert res_action["reason"].startswith("forbidden_execution_action:")

    bad_schema = copy.deepcopy(TOPOLOGY["synthetic_scenarios"]["passive_observation_flow"])
    bad_schema["hops"][5]["persisted_schema"] = "hardware_catalog"
    res_schema = v.verify_passive_observation_flow(TOPOLOGY, bad_schema)
    assert res_schema["valid"] is False
    assert res_schema["reason"].startswith("unexpected_persisted_schemas:")


@pytest.mark.parametrize(
    "scenario",
    TOPOLOGY["synthetic_scenarios"]["denied_reverse_connections"],
    ids=lambda s: s["scenario_id"],
)
def test_denied_reverse_connection_scenarios_fail_closed(scenario: dict) -> None:
    decision = v.evaluate_connection_request(
        TOPOLOGY,
        source_zone=scenario["source_zone"],
        destination_zone=scenario["destination_zone"],
        service_identity=scenario["service_identity"],
        environment=scenario["environment"],
        target_environment=scenario["environment"],
        requested_action=scenario["requested_action"],
    )
    assert decision["allowed"] is scenario["expected_allowed"]
    assert decision["http_status"] == scenario["expected_http_status"]
    assert decision["reason_code"] == scenario["expected_reason"]
    assert decision["max_attempts"] == 0
    assert decision["boinc_fah_execution_controls"] == "absent"


# --- 3. One-Way Trust Boundaries & Staging Isolation -----------------------


def test_allowed_paths_and_default_deny_for_undeclared_paths() -> None:
    ok_ingest = v.evaluate_connection_request(
        TOPOLOGY,
        source_zone="TZ-1",
        destination_zone="TZ-2",
        service_identity="role_collector_client",
        allowed_destination="ingest.synthetic.uad.invalid/v1/observations",
        environment="staging",
        target_environment="staging",
    )
    assert ok_ingest["allowed"] is True
    assert ok_ingest["connection_id"] == "conn_collector_ingest_submit"
    assert ok_ingest["data_classification"] == "tenant_restricted"

    ok_enroll = v.evaluate_connection_request(
        TOPOLOGY,
        source_zone="TZ-1",
        destination_zone="TZ-2",
        service_identity="role_collector_client",
        allowed_destination="enroll.synthetic.uad.invalid/v1/enroll",
        environment="staging",
        target_environment="staging",
    )
    assert ok_enroll["allowed"] is True
    assert ok_enroll["connection_id"] == "conn_collector_enroll"
    assert ok_enroll["data_classification"] == "tenant_confidential"

    unknown_path = v.evaluate_connection_request(
        TOPOLOGY,
        source_zone="TZ-7",
        destination_zone="TZ-6",
        service_identity="role_dashboard_bff",
        environment="staging",
        target_environment="staging",
    )
    assert unknown_path["allowed"] is False
    assert unknown_path["http_status"] == 403
    assert unknown_path["reason_code"] == "unclassified_interface_rejected"


@pytest.mark.parametrize(
    ("src_env", "dst_env", "expected_reason"),
    [
        ("local_test", "staging", "cross_environment_bridge_denied"),
        ("staging", "production", "cross_environment_bridge_denied"),
        ("production", "staging", "cross_environment_bridge_denied"),
        ("unknown_env", "staging", "unknown_environment_rejected"),
    ],
)
def test_staging_isolation_blocks_cross_environment_and_unknown_envs(
    src_env: str, dst_env: str, expected_reason: str
) -> None:
    decision = v.evaluate_connection_request(
        TOPOLOGY,
        source_zone="TZ-1",
        destination_zone="TZ-2",
        service_identity="role_collector_client",
        environment=src_env,
        target_environment=dst_env,
    )
    assert decision["allowed"] is False
    assert decision["http_status"] == 403
    assert decision["reason_code"] == expected_reason


# --- 4. ST01 Failure & Isolation Tabletop ----------------------------------


def test_st01_tabletop_disconnected_collector_and_bounded_buffer() -> None:
    case_retry = TOPOLOGY["synthetic_scenarios"]["tabletop_st01"][0]
    res_retry = v.simulate_failure_handling(
        TOPOLOGY,
        failure_id=case_retry["failure_id"],
        attempts=case_retry["attempts"],
        buffered_records=case_retry["buffered_records"],
        buffer_capacity_records=case_retry["buffer_capacity_records"],
    )
    assert res_retry["stopped"] is False
    assert res_retry["next_backoff_seconds"] == 120
    assert res_retry["user_visible_state"] == "stale_or_offline"
    assert res_retry["plaintext_fallback"] is False
    assert "TZ-5" in res_retry["unaffected_or_isolated_zones"]

    case_full = TOPOLOGY["synthetic_scenarios"]["tabletop_st01"][1]
    res_full = v.simulate_failure_handling(
        TOPOLOGY,
        failure_id=case_full["failure_id"],
        attempts=case_full["attempts"],
        buffered_records=case_full["buffered_records"],
        buffer_capacity_records=case_full["buffer_capacity_records"],
    )
    assert res_full["stopped"] is True
    assert res_full["stop_reason"] == case_full["expected_stop_reason"]
    assert res_full["plaintext_fallback"] is False


def test_st01_tabletop_backpressure_and_postgresql_outage() -> None:
    bp_mid = v.simulate_failure_handling(
        TOPOLOGY,
        failure_id="fail_ingestion_backpressure",
        attempts=4,
    )
    assert bp_mid["http_status"] == 429
    assert bp_mid["user_visible_code"] == "UAD_RATE_LIMITED"
    assert bp_mid["retryable"] is True
    assert bp_mid["stopped"] is False
    assert bp_mid["next_backoff_seconds"] == 40

    bp_cap = v.simulate_failure_handling(
        TOPOLOGY,
        failure_id="fail_ingestion_backpressure",
        attempts=10,
    )
    assert bp_cap["stopped"] is True
    assert bp_cap["stop_reason"] == "buffer_capacity_exhausted"

    pg_ttl = v.simulate_failure_handling(
        TOPOLOGY,
        failure_id="fail_postgresql_outage",
        attempts=2,
        buffer_age_hours=72,
    )
    assert pg_ttl["http_status"] == 503
    assert pg_ttl["user_visible_code"] == "UAD_DEPENDENCY_UNAVAILABLE"
    assert pg_ttl["stopped"] is True
    assert pg_ttl["stop_reason"] == "buffer_ttl_or_capacity_exhausted"
    assert "TZ-1" in pg_ttl["unaffected_or_isolated_zones"]


def test_st01_tabletop_idp_outage_isolates_enrolled_collector_from_interactive_login() -> None:
    idp_case = TOPOLOGY["synthetic_scenarios"]["tabletop_st01"][3]
    res = v.simulate_failure_handling(
        TOPOLOGY,
        failure_id=idp_case["failure_id"],
        attempts=idp_case["attempts"],
        enrolled_collector_mtls_valid=idp_case["enrolled_collector_mtls_valid"],
    )
    assert res["http_status"] == 503
    assert res["user_visible_code"] == "UAD_DEPENDENCY_UNAVAILABLE"
    assert res["enrolled_ingest_allowed"] is True
    assert res["interactive_login_allowed"] is False
    assert res["stopped"] is True
    assert res["stop_reason"] == idp_case["expected_stop_reason"]


def test_st01_tabletop_denied_cross_zone_requests_stop_immediately() -> None:
    cross_zone_cases = TOPOLOGY["synthetic_scenarios"]["tabletop_st01"][4:]
    assert len(cross_zone_cases) == 3
    for case in cross_zone_cases:
        decision = v.evaluate_connection_request(
            TOPOLOGY,
            source_zone=case["source_zone"],
            destination_zone=case["destination_zone"],
            service_identity=case["service_identity"],
            environment=case["environment"],
            target_environment=case["target_environment"],
            target_schema=case.get("target_schema"),
        )
        assert decision["allowed"] is False, case["case_id"]
        assert decision["http_status"] == case["expected_http_status"], case["case_id"]
        assert decision["reason_code"] == case["expected_reason"], case["case_id"]
        assert decision["max_attempts"] == case["expected_max_attempts"], case["case_id"]

    sim = v.simulate_failure_handling(
        TOPOLOGY,
        failure_id="fail_denied_cross_zone_request",
        attempts=1,
    )
    assert sim["stopped"] is True
    assert sim["http_status"] == 403
    assert sim["retryable"] is False


# --- 5. Negative Mutation Controls on Topology Validation ------------------


def test_negative_mutations_fail_validation_closed() -> None:
    missing_owner = copy.deepcopy(TOPOLOGY)
    missing_owner["connections"][0]["owner"] = ""
    assert any("missing_connection_field" in item for item in v.validate_topology(missing_owner))

    exec_enabled = copy.deepcopy(TOPOLOGY)
    exec_enabled["connections"][1]["boinc_fah_execution_controls"] = "enabled"
    assert any("execution_controls_not_absent" in item for item in v.validate_topology(exec_enabled))

    reverse_allowed = copy.deepcopy(TOPOLOGY)
    reverse_allowed["connections"].append(
        {
            "connection_id": "conn_illegal_reverse",
            "source_zone": "TZ-2",
            "destination_zone": "TZ-1",
            "direction": "one_way_egress",
            "owner": "Ingestion Service Owner",
            "service_identity": "role_collector_ingest",
            "allowed_destination": "tz1_listener",
            "data_classification": "tenant_restricted",
            "transport_profile": "profile_collector_ingest_mtls",
            "allowed": True,
            "boinc_fah_execution_controls": "absent",
        }
    )
    assert "reverse_connection_to_tz1_forbidden:conn_illegal_reverse" in v.validate_topology(
        reverse_allowed
    )

    shared_ca = copy.deepcopy(TOPOLOGY)
    shared_ca["environments"][1]["ca_bundle"] = shared_ca["environments"][2]["ca_bundle"]
    assert "environment_isolation_collision:ca_bundle" in v.validate_topology(shared_ca)

    unbounded_retry = copy.deepcopy(TOPOLOGY)
    unbounded_retry["failures"][0]["retry_policy"]["max_attempts"] = -1
    assert "unbounded_max_attempts:fail_ingestion_backpressure" in v.validate_topology(
        unbounded_retry
    )
