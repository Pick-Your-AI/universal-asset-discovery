"""Offline stdlib-only contract tests for UAD-E17-WP06-T01-ST01 (#1306).

Exercises failure-surfacing, zone-isolation, bounded-retry/stop-condition,
and tabletop scenarios in ``tests/fixtures/architecture/e17-wp06-deployment-topology.json``
and ``docs/architecture/deployment-topology.md`` against the parent T01 verifier
``tests/contracts/e17_wp06_document_trust_zones_and_component_placement.py``.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "architecture" / "deployment-topology.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "architecture" / "e17-wp06-deployment-topology.json"
MODULE_PATH = ROOT / "tests" / "contracts" / "e17_wp06_document_trust_zones_and_component_placement.py"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_verifier() -> Any:
    """Load the parent T01 verifier, registering sys.modules before exec_module."""
    module_name = "uad_e17_wp06_t01_verifier_st01"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_verifier()
TOPOLOGY: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")
ST01_CASES: dict[str, Any] = TOPOLOGY["synthetic_scenarios"]["st01_failure_and_isolation_cases"]


def _assert_no_secret_patterns(text: str, label: str) -> None:
    for pattern, kind in SECRET_PATTERNS:
        assert pattern.search(text) is None, f"unexpected {kind} pattern in {label}"


def _apply_negative_mutation(topology: dict[str, Any], control: dict[str, Any]) -> None:
    kind = control["mutation_kind"]
    if kind == "drop_failure_by_id":
        target = control["target_failure_id"]
        topology["failures"] = [
            f for f in topology["failures"] if f.get("failure_id") != target
        ]
    elif kind == "clear_failure_field":
        target = control["target_failure_id"]
        field = control["field"]
        for failure in topology["failures"]:
            if failure.get("failure_id") == target:
                failure[field] = [] if isinstance(failure.get(field), list) else ""
    elif kind == "set_retry_policy_field":
        target = control["target_failure_id"]
        field = control["field"]
        for failure in topology["failures"]:
            if failure.get("failure_id") == target:
                failure["retry_policy"][field] = control["value"]
    elif kind == "append_allowed_connection":
        topology["connections"].append(copy.deepcopy(control["connection"]))
    elif kind == "enable_cross_env_bridge":
        target_env = control["environment"]
        for env in topology["environments"]:
            if env.get("environment") == target_env:
                env["cross_environment_bridge_allowed"] = True
    else:
        raise AssertionError(f"unsupported mutation_kind: {kind}")


# ---------------------------------------------------------------------------
# 1. Synthetic safety, reachability assumptions, and doc-sync parity
# ---------------------------------------------------------------------------


def test_st01_fixture_is_synthetic_and_validates_with_parent_t01() -> None:
    assert TOPOLOGY["subtask_issue"] == 1306
    assert TOPOLOGY["synthetic_only"] is True
    assert TOPOLOGY["contains_real_pii_or_serials"] is False
    assert TOPOLOGY["operational_approval_granted"] is False
    assert TOPOLOGY["passive_discovery_only"] is True
    assert TOPOLOGY["compute_execution_controls_present"] is False

    assert ST01_CASES["work_item"] == "UAD-E17-WP06-T01-ST01"
    assert ST01_CASES["issue"] == 1306
    assert ST01_CASES["synthetic_only"] is True
    assert ST01_CASES["contains_real_pii_or_serials"] is False

    _assert_no_secret_patterns(FIXTURE_PATH.read_text(encoding="utf-8"), str(FIXTURE_PATH))
    _assert_no_secret_patterns(DOC_TEXT, str(DOC_PATH))

    assert T01.validate_topology(copy.deepcopy(TOPOLOGY)) == []
    assert T01.verify_doc_parity(DOC_TEXT, TOPOLOGY) == []


def test_collector_reachability_is_strictly_bounded_to_tz2_only() -> None:
    zones = {z["zone_id"]: z for z in TOPOLOGY["trust_zones"]}
    tz1 = zones["TZ-1"]
    assert tz1["inbound_exposure"] == "none"
    assert tz1["reachable_downstream_zones"] == ["TZ-2"]

    allowed_from_tz1 = [
        c for c in TOPOLOGY["connections"] if c["source_zone"] == "TZ-1" and c["allowed"] is True
    ]
    assert allowed_from_tz1, "TZ-1 must have declared outbound connections to TZ-2"
    assert {c["destination_zone"] for c in allowed_from_tz1} == {"TZ-2"}

    for zone_id in ("TZ-3", "TZ-4", "TZ-5", "TZ-6", "TZ-7", "TZ-EXEC"):
        decision = T01.evaluate_connection_request(
            TOPOLOGY,
            source_zone="TZ-1",
            destination_zone=zone_id,
            service_identity="role_collector_client",
            environment="staging",
            target_environment="staging",
        )
        assert decision["allowed"] is False, f"TZ-1 must not reach {zone_id}"
        assert decision["http_status"] == 403
        assert decision["max_attempts"] == 0
        assert decision["boinc_fah_execution_controls"] == "absent"


def test_deployment_topology_doc_documents_every_failure_and_tabletop() -> None:
    fail_rows = T01.parse_markdown_table(DOC_TEXT, "failure-isolation-matrix")
    doc_by_id = {row["Failure ID"]: row for row in fail_rows}
    assert T01.REQUIRED_FAILURE_IDS.issubset(doc_by_id.keys())

    for failure in TOPOLOGY["failures"]:
        fid = failure["failure_id"]
        assert fid in doc_by_id, f"{fid} missing from doc failure-isolation-matrix"
        row = doc_by_id[fid]
        for col in (
            "Fault & Surfaced Zone",
            "Reachability Assumption",
            "User-Visible Behavior (API / Dashboard)",
            "Collector / Service Behavior",
            "Bounded Retry or Stop Condition",
            "Isolation Invariant",
        ):
            assert row[col].strip(), f"{fid} has empty doc column {col!r}"
        assert failure["surfaced_at_zone"] in row["Fault & Surfaced Zone"]
        user_behavior = row["User-Visible Behavior (API / Dashboard)"]
        if fid == "fail_disconnected_collector":
            assert "stale_or_offline" in user_behavior
        else:
            assert str(failure["http_status"]) in user_behavior
        bounded_col = row["Bounded Retry or Stop Condition"]
        assert str(failure["retry_policy"]["max_attempts"]) in bounded_col
        assert "stop" in bounded_col.lower()

    assert "tabletop_st01_failures_and_isolation" in DOC_TEXT
    for marker in (
        "fail_disconnected_collector",
        "fail_postgresql_outage",
        "fail_idp_outage",
        "fail_denied_cross_zone_request",
    ):
        assert marker in DOC_TEXT


# ---------------------------------------------------------------------------
# 2. Backpressure, PostgreSQL outage, IdP outage, and Disconnected Collector
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ST01_CASES["backpressure_cases"],
    ids=lambda c: c["case_id"],
)
def test_st01_backpressure_cases_have_bounded_retry_and_isolation(case: dict[str, Any]) -> None:
    res = T01.simulate_failure_handling(
        TOPOLOGY,
        failure_id=case["failure_id"],
        attempts=case["attempts"],
        buffered_records=case["buffered_records"],
        buffer_capacity_records=case["buffer_capacity_records"],
    )
    assert res["known_failure"] is True
    assert res["surfaced_at_zone"] == "TZ-2"
    assert res["http_status"] == case["expected_http_status"]
    assert res["user_visible_code"] == case["expected_user_visible_code"]
    assert res["retryable"] is case["expected_retryable"]
    assert res["stopped"] is case["expected_stopped"]
    assert res["next_backoff_seconds"] == case["expected_next_backoff_seconds"]
    assert res["stop_reason"] == case["expected_stop_reason"]
    assert res["unaffected_or_isolated_zones"] == case["expected_isolated_zones"]
    assert res["plaintext_fallback"] is case["expected_plaintext_fallback"]


@pytest.mark.parametrize(
    "case",
    ST01_CASES["postgresql_outage_cases"],
    ids=lambda c: c["case_id"],
)
def test_st01_postgresql_outage_cases_fail_closed_with_bounded_buffer(case: dict[str, Any]) -> None:
    res = T01.simulate_failure_handling(
        TOPOLOGY,
        failure_id=case["failure_id"],
        attempts=case["attempts"],
        buffered_records=case["buffered_records"],
        buffer_capacity_records=case["buffer_capacity_records"],
        buffer_age_hours=case["buffer_age_hours"],
    )
    assert res["known_failure"] is True
    assert res["surfaced_at_zone"] == "TZ-5"
    assert res["http_status"] == case["expected_http_status"]
    assert res["user_visible_code"] == case["expected_user_visible_code"]
    assert res["retryable"] is case["expected_retryable"]
    assert res["stopped"] is case["expected_stopped"]
    assert res["next_backoff_seconds"] == case["expected_next_backoff_seconds"]
    assert res["stop_reason"] == case["expected_stop_reason"]
    assert res["unaffected_or_isolated_zones"] == case["expected_isolated_zones"]
    assert res["plaintext_fallback"] is case["expected_plaintext_fallback"]


@pytest.mark.parametrize(
    "case",
    ST01_CASES["idp_outage_cases"],
    ids=lambda c: c["case_id"],
)
def test_st01_idp_outage_cases_isolate_enrolled_mtls_and_block_interactive_auth(
    case: dict[str, Any],
) -> None:
    res = T01.simulate_failure_handling(
        TOPOLOGY,
        failure_id=case["failure_id"],
        attempts=case["attempts"],
        enrolled_collector_mtls_valid=case["enrolled_collector_mtls_valid"],
    )
    assert res["known_failure"] is True
    assert res["surfaced_at_zone"] == "TZ-4"
    assert res["http_status"] == case["expected_http_status"]
    assert res["user_visible_code"] == case["expected_user_visible_code"]
    assert res["retryable"] is case["expected_retryable"]
    assert res["stopped"] is case["expected_stopped"]
    assert res["next_backoff_seconds"] == case["expected_next_backoff_seconds"]
    assert res["stop_reason"] == case["expected_stop_reason"]
    assert res["enrolled_ingest_allowed"] is case["expected_enrolled_ingest_allowed"]
    assert res["interactive_login_allowed"] is case["expected_interactive_login_allowed"]
    assert res["unaffected_or_isolated_zones"] == case["expected_isolated_zones"]
    assert res["plaintext_fallback"] is False


@pytest.mark.parametrize(
    "case",
    ST01_CASES["disconnected_collector_cases"],
    ids=lambda c: c["case_id"],
)
def test_st01_disconnected_collector_cases_bound_spool_and_report_stale(
    case: dict[str, Any],
) -> None:
    res = T01.simulate_failure_handling(
        TOPOLOGY,
        failure_id=case["failure_id"],
        attempts=case["attempts"],
        buffered_records=case["buffered_records"],
        buffer_capacity_records=case["buffer_capacity_records"],
        buffer_age_hours=case["buffer_age_hours"],
    )
    assert res["known_failure"] is True
    assert res["surfaced_at_zone"] == "TZ-1"
    assert res["http_status"] == case["expected_http_status"]
    assert res["user_visible_code"] == case["expected_user_visible_code"]
    assert res["user_visible_state"] == case["expected_user_visible_state"]
    assert res["stopped"] is case["expected_stopped"]
    assert res["next_backoff_seconds"] == case["expected_next_backoff_seconds"]
    assert res["stop_reason"] == case["expected_stop_reason"]
    assert res["unaffected_or_isolated_zones"] == case["expected_isolated_zones"]
    assert res["plaintext_fallback"] is case["expected_plaintext_fallback"]


# ---------------------------------------------------------------------------
# 3. Parent tabletop_st01 scenarios and cross-zone / cross-env denials
# ---------------------------------------------------------------------------


def test_parent_tabletop_st01_cases_all_hold() -> None:
    tabletop = TOPOLOGY["synthetic_scenarios"]["tabletop_st01"]
    assert len(tabletop) == 7
    for case in tabletop:
        if "failure_id" in case and "attempts" in case:
            res = T01.simulate_failure_handling(
                TOPOLOGY,
                failure_id=case["failure_id"],
                attempts=case["attempts"],
                buffered_records=case.get("buffered_records", 0),
                buffer_capacity_records=case.get("buffer_capacity_records", 1000),
                enrolled_collector_mtls_valid=case.get("enrolled_collector_mtls_valid", True),
            )
            assert res["stopped"] is case["expected_stopped"], case["case_id"]
            if "expected_stop_reason" in case:
                assert res["stop_reason"] == case["expected_stop_reason"], case["case_id"]
            if "expected_http_status" in case:
                assert res["http_status"] == case["expected_http_status"], case["case_id"]
            if "expected_user_visible_code" in case:
                assert res["user_visible_code"] == case["expected_user_visible_code"], case["case_id"]
            if "expected_user_visible_state" in case:
                assert res["user_visible_state"] == case["expected_user_visible_state"], case["case_id"]
            if "expected_plaintext_fallback" in case:
                assert res["plaintext_fallback"] is case["expected_plaintext_fallback"], case["case_id"]
            if "expected_enrolled_ingest_allowed" in case:
                assert (
                    res["enrolled_ingest_allowed"] is case["expected_enrolled_ingest_allowed"]
                ), case["case_id"]
            if "expected_interactive_login_allowed" in case:
                assert (
                    res["interactive_login_allowed"] is case["expected_interactive_login_allowed"]
                ), case["case_id"]
        else:
            decision = T01.evaluate_connection_request(
                TOPOLOGY,
                source_zone=case["source_zone"],
                destination_zone=case["destination_zone"],
                service_identity=case["service_identity"],
                environment=case["environment"],
                target_environment=case["target_environment"],
                target_schema=case.get("target_schema"),
            )
            assert decision["allowed"] is case["expected_allowed"], case["case_id"]
            assert decision["http_status"] == case["expected_http_status"], case["case_id"]
            assert decision["reason_code"] == case["expected_reason"], case["case_id"]
            assert decision["max_attempts"] == case["expected_max_attempts"], case["case_id"]


@pytest.mark.parametrize(
    "case",
    ST01_CASES["cross_zone_and_isolation_denials"],
    ids=lambda c: c["case_id"],
)
def test_st01_cross_zone_reverse_and_env_denials_stop_immediately(case: dict[str, Any]) -> None:
    decision = T01.evaluate_connection_request(
        TOPOLOGY,
        source_zone=case["source_zone"],
        destination_zone=case["destination_zone"],
        service_identity=case["service_identity"],
        environment=case["environment"],
        target_environment=case["target_environment"],
        target_schema=case.get("target_schema"),
        requested_action=case.get("requested_action"),
    )
    assert decision["allowed"] is case["expected_allowed"]
    assert decision["http_status"] == case["expected_http_status"]
    assert decision["reason_code"] == case["expected_reason"]
    assert decision["max_attempts"] == case["expected_max_attempts"]
    assert decision["boinc_fah_execution_controls"] == "absent"


# ---------------------------------------------------------------------------
# 4. Negative controls (unknown failure, topology mutations, doc drift)
# ---------------------------------------------------------------------------


def test_unknown_failure_id_fails_closed() -> None:
    res = T01.simulate_failure_handling(
        TOPOLOGY,
        failure_id="fail_synthetic_unknown_fault",
        attempts=1,
    )
    assert res["known_failure"] is False
    assert res["stopped"] is True
    assert res["stop_reason"] == "unknown_failure_fail_closed"
    assert res["http_status"] == 503
    assert res["user_visible_code"] == "UAD_DEPENDENCY_UNAVAILABLE"
    assert res["plaintext_fallback"] is False


@pytest.mark.parametrize(
    "control",
    ST01_CASES["negative_controls"],
    ids=lambda c: c["control_id"],
)
def test_st01_negative_controls_fail_topology_validation(control: dict[str, Any]) -> None:
    mutated = copy.deepcopy(TOPOLOGY)
    _apply_negative_mutation(mutated, control)
    violations = T01.validate_topology(mutated)
    prefix = control["expected_violation_prefix"]
    assert any(v.startswith(prefix) for v in violations), (
        f"expected violation starting with {prefix!r}, got {violations!r}"
    )


def test_doc_parity_detects_missing_failure_row_or_markers() -> None:
    mutated_topology = copy.deepcopy(TOPOLOGY)
    mutated_topology["failures"] = mutated_topology["failures"][:-1]
    assert "failure_isolation_doc_table_mismatch" in T01.verify_doc_parity(DOC_TEXT, mutated_topology)

    stripped_doc = DOC_TEXT.replace(
        "<!-- BEGIN failure-isolation-matrix -->",
        "<!-- BEGIN missing-failure-matrix -->",
    )
    with pytest.raises(ValueError, match="failure-isolation-matrix"):
        T01.verify_doc_parity(stripped_doc, TOPOLOGY)
