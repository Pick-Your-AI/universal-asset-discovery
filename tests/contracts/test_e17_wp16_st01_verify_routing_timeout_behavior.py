"""Offline stdlib-only ST01 contract tests for UAD-E17-WP16-T01-ST01 (#1316).

Verifies routing, synthetic health gate deadlines, disabled/warming/dependency-degraded
responses, held fake database sockets, and fail-closed negative controls against
the parent T01 contract and evaluator:
- ops/health/probe-contract.md
- ops/health/e17_wp16_define_independent_startup_liven.py
- ops/health/e17-wp16-probe-contract-fixtures.json
- tests/fixtures/ops/e17-wp16-st01/verify_routing_timeout_behavior.json
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
import time
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "ops" / "health" / "probe-contract.md"
MODULE_PATH = ROOT / "ops" / "health" / "e17_wp16_define_independent_startup_liven.py"
PARENT_FIXTURE_PATH = ROOT / "ops" / "health" / "e17-wp16-probe-contract-fixtures.json"
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "ops" / "e17-wp16-st01" / "verify_routing_timeout_behavior.json"
)


def _load_parent_module() -> Any:
    mod_name = "e17_wp16_define_independent_startup_liven_st01_mod"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


m = _load_parent_module()
PARENT_FIXTURES: dict[str, Any] = m.load_fixtures(PARENT_FIXTURE_PATH)
ST01_FIXTURES: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FORBIDDEN_SUBSTRINGS: tuple[str, ...] = tuple(
    ST01_FIXTURES["negative_controls"]["forbidden_response_substrings"]
)


def _assert_no_leaked_internals(body: dict[str, Any]) -> None:
    serialized = json.dumps(body, sort_keys=True)
    lowered = serialized.lower()
    for token in FORBIDDEN_SUBSTRINGS:
        assert token.lower() not in lowered, f"probe response leaked forbidden token {token!r}: {serialized}"


def _set_nested_value(mapping: dict[str, Any], dotted_path: str, value: Any) -> None:
    parts = dotted_path.split(".")
    cursor: dict[str, Any] = mapping
    for part in parts[:-1]:
        cursor = cursor[part]
    cursor[parts[-1]] = value


# ---------------------------------------------------------------------------
# 1. Deliverables, fixture hygiene, and health gate deadline alignment
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_deadline_configuration() -> None:
    assert DOC_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "ops" / "health" / "__init__.py").exists()

    assert ST01_FIXTURES["work_item"] == "UAD-E17-WP16-T01-ST01"
    assert ST01_FIXTURES["parent_work_item"] == "UAD-E17-WP16-T01"
    assert ST01_FIXTURES["issue_ref"] == 1316
    assert ST01_FIXTURES["parent_issue_ref"] == 1293
    assert ST01_FIXTURES["synthetic_only"] is True
    assert ST01_FIXTURES["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURES["operational_approval_granted"] is False

    arch = ST01_FIXTURES["architectural_invariants"]
    assert arch["three_collections"] == list(m.THREE_COLLECTIONS)
    assert arch["unit_records_confined_to"] == "user_data"
    assert arch["preserve_source_payload_lineage"] is True
    assert arch["keep_unverified_fields_explicit"] is True
    assert arch["passive_discovery_only"] is True
    assert arch["compute_opt_in_required"] is True
    assert arch["compute_execution_enabled"] is False

    assert m.validate_probe_contract(PARENT_FIXTURES["contract"]) == []

    deadlines = ST01_FIXTURES["health_gate_deadlines"]
    for probe_name, default_cfg in m.PROBE_DEFAULT_TIMINGS.items():
        gate_cfg = deadlines[probe_name]
        assert gate_cfg["documented_timeout_ms"] == default_cfg["timeout_ms"]
        assert gate_cfg["documented_check_deadline_ms"] == default_cfg["check_deadline_ms"]
        assert 0 < gate_cfg["synthetic_gate_deadline_ms"] <= gate_cfg["documented_check_deadline_ms"]
        assert gate_cfg["synthetic_gate_deadline_ms"] < gate_cfg["max_observed_ms"]
        assert gate_cfg["max_observed_ms"] <= gate_cfg["documented_timeout_ms"]

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "/startupz",
        "/healthz",
        "/readyz",
        "/health/optional-sources",
        "probe_disabled",
        "startup_in_progress",
        "database_timeout",
        "database_unavailable",
        "degraded_missing_adapter",
        "degraded_unavailable",
    ):
        assert token in doc_text, token


# ---------------------------------------------------------------------------
# 2. HTTP routing, query scrubbing, method enforcement, and response headers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "route_case",
    ST01_FIXTURES["routing_matrix"],
    ids=[c["case_id"] for c in ST01_FIXTURES["routing_matrix"]],
)
def test_probe_routing_matrix_enforces_closed_set_and_deadlines(
    route_case: dict[str, Any],
) -> None:
    endpoint = m.start_local_probe_server(m.ServiceProbeState())
    try:
        t0 = time.monotonic()
        status, headers, body = endpoint.request(
            route_case["method"],
            route_case["path"],
            body=b"{}" if route_case["method"] == "POST" else b"",
            timeout_s=2.0,
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0

        assert status == route_case["expected_http_status"], route_case["case_id"]
        assert body["probe"] == route_case["probe_name"]
        assert body["status"] == route_case["expected_status"]
        assert body["error_category"] == route_case["expected_error_category"]
        if "expected_optional_sources" in route_case:
            assert body["optional_sources"] == route_case["expected_optional_sources"]

        assert headers.get("server") == "uad-probe"
        assert headers.get("cache-control") == "no-store"
        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("content-type") == "application/json; charset=utf-8"

        assert m.validate_probe_response(route_case["probe_name"], status, body) == []
        _assert_no_leaked_internals(body)
        assert "verbose" not in json.dumps(body)
        assert "debug" not in json.dumps(body)

        probe_key = route_case["probe_name"]
        ceiling_ms = (
            ST01_FIXTURES["health_gate_deadlines"][probe_key]["max_observed_ms"]
            if probe_key in ST01_FIXTURES["health_gate_deadlines"]
            else 250
        )
        assert elapsed_ms < ceiling_ms, f"{route_case['case_id']} took {elapsed_ms:.1f}ms"
    finally:
        endpoint.close()


# ---------------------------------------------------------------------------
# 3. Disabled, warming, boundary, and dependency-degraded probe responses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario",
    ST01_FIXTURES["probe_state_scenarios"],
    ids=[c["case_id"] for c in ST01_FIXTURES["probe_state_scenarios"]],
)
def test_disabled_warming_and_dependency_degraded_scenarios_via_evaluator_and_http(
    scenario: dict[str, Any],
) -> None:
    state = m.state_from_fixture_dict(scenario["input"])
    decisions = m.evaluate_all_probes(state)
    expected = scenario["expected"]

    for probe_name in ("startup", "liveness", "readiness", "optional_sources"):
        dec = decisions[probe_name]
        exp = expected[probe_name]
        assert dec.http_status == exp["http_status"], (scenario["case_id"], probe_name)
        assert dec.body["status"] == exp["status"], (scenario["case_id"], probe_name)
        assert dec.body["error_category"] == exp["error_category"], (scenario["case_id"], probe_name)
        if probe_name == "readiness":
            assert dec.body["optional_sources"] == exp["optional_sources"], scenario["case_id"]
        assert m.validate_probe_response(probe_name, dec.http_status, dec.body) == []
        _assert_no_leaked_internals(dec.body)

    # Exercise the same state through the local HTTP server to verify routing & headers.
    gate_deadlines = ST01_FIXTURES["health_gate_deadlines"]
    endpoint = m.start_local_probe_server(
        state,
        db_deadline_ms=gate_deadlines["readiness"]["synthetic_gate_deadline_ms"],
    )
    try:
        for probe_name in ("startup", "liveness", "readiness", "optional_sources"):
            cfg = gate_deadlines[probe_name]
            t0 = time.monotonic()
            http_status, headers, body = m.http_get_probe(endpoint, cfg["path"], timeout_s=2.0)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            exp = expected[probe_name]

            assert http_status == exp["http_status"], (scenario["case_id"], probe_name)
            assert body["probe"] == probe_name
            assert body["status"] == exp["status"]
            assert body["error_category"] == exp["error_category"]
            if probe_name == "readiness":
                assert body["optional_sources"] == exp["optional_sources"]
            assert headers.get("cache-control") == "no-store"
            assert headers.get("x-content-type-options") == "nosniff"
            assert m.validate_probe_response(probe_name, http_status, body) == []
            _assert_no_leaked_internals(body)
            assert elapsed_ms < cfg["max_observed_ms"], (
                f"{scenario['case_id']} {probe_name} took {elapsed_ms:.1f}ms"
            )
    finally:
        endpoint.close()


def test_live_http_transition_sequence_warming_disabled_degraded_and_recovery() -> None:
    by_id = {c["case_id"]: c for c in ST01_FIXTURES["probe_state_scenarios"]}
    sequence = (
        "warming_startup_in_progress",
        "positive_healthy_all_probes",
        "disabled_readiness_gate_only",
        "dependency_degraded_database_unavailable",
        "dependency_degraded_optional_adapter_missing",
        "positive_healthy_all_probes",
    )
    endpoint = m.start_local_probe_server(
        m.state_from_fixture_dict(by_id[sequence[0]]["input"]),
        db_deadline_ms=ST01_FIXTURES["health_gate_deadlines"]["readiness"]["synthetic_gate_deadline_ms"],
    )
    try:
        for case_id in sequence:
            scenario = by_id[case_id]
            endpoint.set_state(m.state_from_fixture_dict(scenario["input"]))
            for probe_name, cfg in ST01_FIXTURES["health_gate_deadlines"].items():
                status, _, body = m.http_get_probe(endpoint, cfg["path"], timeout_s=2.0)
                exp = scenario["expected"][probe_name]
                assert status == exp["http_status"], (case_id, probe_name)
                assert body["status"] == exp["status"], (case_id, probe_name)
                assert body["error_category"] == exp["error_category"], (case_id, probe_name)
                assert m.validate_probe_response(probe_name, status, body) == []
                _assert_no_leaked_internals(body)
    finally:
        endpoint.close()


# ---------------------------------------------------------------------------
# 4. Held fake database socket & deadline completion measurement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "socket_case",
    ST01_FIXTURES["socket_timeout_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURES["socket_timeout_cases"]],
)
def test_fake_database_socket_and_gate_deadlines(socket_case: dict[str, Any]) -> None:
    held_peers: list[socket.socket] = []
    mode = socket_case["mode"]

    def _build_db_checker():
        if mode == "hold_open_no_banner":
            def _stalled_sock() -> socket.socket:
                srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                held_peers.append(srv_sock)
                return cli_sock

            return lambda: m.probe_socket_database_endpoint(
                _stalled_sock,
                timeout_ms=socket_case["socket_timeout_ms"],
                expect_banner=True,
            )

        if mode == "slow_checker_sleep":
            sleep_s = socket_case["checker_sleep_ms"] / 1000.0

            def _slow_checker() -> m.DatabaseProbeSnapshot:
                time.sleep(sleep_s)
                return m.DatabaseProbeSnapshot(reachable=True)

            return _slow_checker

        if mode == "immediate_eof":
            def _eof_sock() -> socket.socket:
                srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                srv_sock.close()
                return cli_sock

            return lambda: m.probe_socket_database_endpoint(
                _eof_sock,
                timeout_ms=socket_case["socket_timeout_ms"],
                expect_banner=True,
            )

        if mode == "send_banner":
            banner_bytes = socket_case["banner_text"].encode("utf-8")

            def _banner_sock() -> socket.socket:
                srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                srv_sock.sendall(banner_bytes)
                held_peers.append(srv_sock)
                return cli_sock

            return lambda: m.probe_socket_database_endpoint(
                _banner_sock,
                timeout_ms=socket_case["socket_timeout_ms"],
                expect_banner=True,
            )

        if mode == "closed_tcp_port":
            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            closed_host, closed_port = probe_sock.getsockname()
            probe_sock.close()

            return lambda: m.probe_tcp_database_endpoint(
                closed_host,
                closed_port,
                timeout_ms=socket_case["socket_timeout_ms"],
            )

        raise AssertionError(f"Unsupported socket_timeout_case mode: {mode}")

    state = m.ServiceProbeState(
        startup_completed=True,
        db_checker=_build_db_checker(),
    )
    endpoint = m.start_local_probe_server(state, db_deadline_ms=socket_case["db_deadline_ms"])
    try:
        t0 = time.monotonic()
        st_r, _, body_r = m.http_get_probe(endpoint, "/readyz", timeout_s=2.0)
        readiness_ms = (time.monotonic() - t0) * 1000.0

        exp_r = socket_case["expected_readiness"]
        assert st_r == exp_r["http_status"], socket_case["case_id"]
        assert body_r["probe"] == "readiness"
        assert body_r["status"] == exp_r["status"]
        assert body_r["error_category"] == exp_r["error_category"]
        assert body_r["optional_sources"] == exp_r["optional_sources"]
        assert m.validate_probe_response("readiness", st_r, body_r) == []
        _assert_no_leaked_internals(body_r)
        assert readiness_ms <= socket_case["max_completion_ms"], (
            f"{socket_case['case_id']} exceeded deadline budget: {readiness_ms:.1f}ms"
        )

        # Liveness and startup remain fast and 200 regardless of DB socket stall/EOF.
        t1 = time.monotonic()
        st_l, _, body_l = m.http_get_probe(endpoint, "/healthz", timeout_s=1.0)
        liveness_ms = (time.monotonic() - t1) * 1000.0
        assert st_l == socket_case["expected_liveness_http_status"]
        assert body_l == {"probe": "liveness", "status": "ok", "error_category": "none"}
        assert liveness_ms < ST01_FIXTURES["health_gate_deadlines"]["liveness"]["max_observed_ms"]

        t2 = time.monotonic()
        st_s, _, body_s = m.http_get_probe(endpoint, "/startupz", timeout_s=1.0)
        startup_ms = (time.monotonic() - t2) * 1000.0
        assert st_s == socket_case["expected_startup_http_status"]
        assert body_s == {"probe": "startup", "status": "started", "error_category": "none"}
        assert startup_ms < ST01_FIXTURES["health_gate_deadlines"]["startup"]["max_observed_ms"]
    finally:
        endpoint.close()
        for peer in held_peers:
            peer.close()


# ---------------------------------------------------------------------------
# 5. Fail-closed negative controls (contract, response leaks, passive mode)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mutation",
    ST01_FIXTURES["negative_controls"]["contract_mutations"],
    ids=[c["control_id"] for c in ST01_FIXTURES["negative_controls"]["contract_mutations"]],
)
def test_negative_control_contract_mutations_fail_closed(mutation: dict[str, Any]) -> None:
    bad_contract = copy.deepcopy(PARENT_FIXTURES["contract"])
    _set_nested_value(bad_contract, mutation["target"], mutation["bad_value"])
    issues = m.validate_probe_contract(bad_contract)
    assert issues, f"expected contract validation failure for {mutation['control_id']}"


@pytest.mark.parametrize(
    "bad_response",
    ST01_FIXTURES["negative_controls"]["invalid_responses"],
    ids=[c["control_id"] for c in ST01_FIXTURES["negative_controls"]["invalid_responses"]],
)
def test_negative_control_invalid_or_leaked_responses_fail_closed(
    bad_response: dict[str, Any],
) -> None:
    issues = m.validate_probe_response(
        bad_response["probe_name"],
        bad_response["http_status"],
        bad_response["body"],
    )
    assert issues, f"expected response validation failure for {bad_response['control_id']}"


def test_negative_control_non_passive_mode_and_unverified_schema_fail_closed() -> None:
    non_passive = m.ServiceProbeState(
        startup_completed=True,
        passive_discovery_only=False,
    )
    startup_dec = m.evaluate_startup_probe(non_passive)
    readiness_dec = m.evaluate_readiness_probe(non_passive)
    liveness_dec = m.evaluate_liveness_probe(non_passive)

    assert startup_dec.http_status == 503
    assert startup_dec.body["error_category"] == "startup_config_invalid"
    assert readiness_dec.http_status == 503
    assert readiness_dec.body["error_category"] == "startup_config_invalid"
    assert liveness_dec.http_status == 200

    unverified_schema = m.ServiceProbeState(
        startup_completed=True,
        db_state=m.DatabaseProbeSnapshot(
            reachable=True,
            schema_revision=None,
        ),
    )
    unverified_dec = m.evaluate_readiness_probe(unverified_schema)
    assert unverified_dec.http_status == 503
    assert unverified_dec.body["error_category"] == "schema_incompatible"
    _assert_no_leaked_internals(unverified_dec.body)
