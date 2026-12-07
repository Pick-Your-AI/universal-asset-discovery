"""Offline stdlib-only contract tests for UAD-E17-WP16-T01 (#1293).

Exercises ops/health/probe-contract.md,
ops/health/e17_wp16_define_independent_startup_liven.py, and
ops/health/e17-wp16-probe-contract-fixtures.json:
- Contract validation and doc-matrix synchronization.
- Independent /startupz, /healthz (process-only), /readyz (DB + 3 schemas), and
  non-gating /health/optional-sources across healthy, warming, bad schema,
  database down/timeout, draining, missing/unavailable/disabled optional adapter,
  and unresponsive process paths.
- Real loopback HTTP probe server and stalled fake DB TCP socket deadline tests.
- Multi-replica DB outage simulation proving 0 mass restarts.
- Fail-closed negative controls ensuring responses expose only status/error
  categories and never leak internals.
"""
from __future__ import annotations

import copy
import http.client
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "ops" / "health" / "probe-contract.md"
MODULE_PATH = ROOT / "ops" / "health" / "e17_wp16_define_independent_startup_liven.py"
FIXTURE_PATH = ROOT / "ops" / "health" / "e17-wp16-probe-contract-fixtures.json"


def _load_module() -> Any:
    mod_name = "e17_wp16_define_independent_startup_liven"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


m = _load_module()
FIXTURES: dict[str, Any] = m.load_fixtures(FIXTURE_PATH)
SCENARIOS: list[dict[str, Any]] = FIXTURES["scenarios"]


def _extract_doc_matrix_case_ids(doc_text: str) -> list[str]:
    start_marker = "<!-- BEGIN e17-wp16-probe-matrix -->"
    end_marker = "<!-- END e17-wp16-probe-matrix -->"
    assert start_marker in doc_text and end_marker in doc_text
    section = doc_text.split(start_marker, 1)[1].split(end_marker, 1)[0]
    found: list[str] = []
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("| `"):
            continue
        found.append(stripped.split("|")[1].strip().strip("`"))
    return found


# ---------------------------------------------------------------------------
# 1. Deliverables, repo boundaries, fixture hygiene, and doc synchronization
# ---------------------------------------------------------------------------


def test_deliverables_repo_layout_and_doc_sync() -> None:
    assert DOC_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "ops" / "health" / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert FIXTURES["work_item"] == "UAD-E17-WP16-T01"
    assert FIXTURES["issue_ref"] == 1293
    assert FIXTURES["parent_ref"] == 1272
    assert FIXTURES["synthetic_only"] is True
    assert FIXTURES["contains_real_pii_or_serials"] is False
    assert FIXTURES["operational_approval_granted"] is False

    assert m.validate_probe_contract(FIXTURES["contract"]) == []

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E17-WP16-T01",
        "#1293",
        "/startupz",
        "/healthz",
        "/readyz",
        "/health/optional-sources",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "database_unavailable",
        "database_timeout",
        "missing_required_schema",
    ):
        assert token in doc_text, token

    doc_case_ids = _extract_doc_matrix_case_ids(doc_text)
    fixture_case_ids = [case["case_id"] for case in SCENARIOS]
    assert doc_case_ids == fixture_case_ids


# ---------------------------------------------------------------------------
# 2. Contract invariant negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutator_name", "mutate"),
    [
        ("liveness_checks_database", lambda c: c["probes"]["liveness"].__setitem__("checks_database", True)),
        ("liveness_checks_schema", lambda c: c["probes"]["liveness"].__setitem__("checks_schema", True)),
        ("liveness_checks_optional", lambda c: c["probes"]["liveness"].__setitem__("checks_optional_sources", True)),
        ("readiness_gates_optional", lambda c: c["probes"]["readiness"].__setitem__("gates_on_optional_sources", True)),
        (
            "missing_software_catalog_from_three_collections",
            lambda c: c["architectural_invariants"].__setitem__(
                "three_collections", ["user_data", "hardware_catalog"]
            ),
        ),
        (
            "unit_records_outside_user_data",
            lambda c: c["architectural_invariants"].__setitem__(
                "unit_records_confined_to", "hardware_catalog"
            ),
        ),
        (
            "compute_execution_enabled_without_opt_in",
            lambda c: c["architectural_invariants"].__setitem__("compute_execution_enabled", True),
        ),
        (
            "passive_discovery_disabled",
            lambda c: c["architectural_invariants"].__setitem__("passive_discovery_only", False),
        ),
        (
            "deadline_exceeds_timeout",
            lambda c: c["probes"]["readiness"].__setitem__("check_deadline_ms", 5000),
        ),
    ],
)
def test_contract_validation_rejects_coupling_and_invariant_violations(
    mutator_name: str,
    mutate: Any,
) -> None:
    bad_contract = copy.deepcopy(FIXTURES["contract"])
    mutate(bad_contract)
    issues = m.validate_probe_contract(bad_contract)
    assert issues, f"expected contract violation for {mutator_name}"


# ---------------------------------------------------------------------------
# 3. Parametrized scenario matrix (healthy, bad schema, DB down, optional)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", SCENARIOS, ids=[c["case_id"] for c in SCENARIOS])
def test_scenario_matrix_evaluates_independently_and_passes_response_validation(
    case: dict[str, Any],
) -> None:
    state = m.state_from_fixture_dict(case["input"])
    decisions = m.evaluate_all_probes(state)
    expected = case["expected"]

    for probe_name in ("startup", "liveness", "readiness", "optional_sources"):
        dec = decisions[probe_name]
        exp = expected[probe_name]
        assert dec.http_status == exp["http_status"], (case["case_id"], probe_name)
        assert dec.body["probe"] == probe_name
        assert dec.body["status"] == exp["status"], (case["case_id"], probe_name)
        assert dec.body["error_category"] == exp["error_category"], (case["case_id"], probe_name)
        if probe_name == "readiness":
            assert dec.body["optional_sources"] == exp["optional_sources"], case["case_id"]
        assert m.validate_probe_response(probe_name, dec.http_status, dec.body) == []


def test_liveness_ignores_database_schema_and_optional_adapter_failures() -> None:
    # Even with DB down, schemas missing, draining active, and optional adapters missing,
    # /healthz remains 200 ok because it evaluates process health only.
    state = m.ServiceProbeState(
        startup_completed=False,
        startup_failed=True,
        process_alive=True,
        event_loop_responsive=True,
        draining=True,
        db_state=m.DatabaseProbeSnapshot(
            reachable=False,
            timed_out=True,
            present_schemas=(),
            schema_revision=None,
            pending_migrations=("0003_example",),
            ledger_checksum_valid=False,
            unit_records_isolated_to_user_data=False,
        ),
        optional_adapters=(
            m.OptionalAdapterState(adapter_name="boinc_passive", installed=False, reachable=False),
        ),
    )
    liveness = m.evaluate_liveness_probe(state)
    assert liveness.http_status == 200
    assert liveness.body == {"probe": "liveness", "status": "ok", "error_category": "none"}


def test_passive_discovery_mode_enforced_fail_closed() -> None:
    non_passive = m.ServiceProbeState(passive_discovery_only=False)
    startup_dec = m.evaluate_startup_probe(non_passive)
    readiness_dec = m.evaluate_readiness_probe(non_passive)
    assert startup_dec.http_status == 503
    assert startup_dec.body["error_category"] == "startup_config_invalid"
    assert readiness_dec.http_status == 503
    assert readiness_dec.body["error_category"] == "startup_config_invalid"

    compute_adapter_attempt = m.ServiceProbeState(
        optional_adapters=(
            m.OptionalAdapterState(
                adapter_name="boinc_passive",
                enabled=True,
                installed=True,
                reachable=True,
                passive_only=True,
                compute_execution_requested=True,
            ),
        )
    )
    readiness_ok = m.evaluate_readiness_probe(compute_adapter_attempt)
    assert readiness_ok.http_status == 200
    assert readiness_ok.body["optional_sources"] == "degraded_unavailable"


# ---------------------------------------------------------------------------
# 4. Response category & internal-leak negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_case",
    FIXTURES["negative_controls"]["invalid_response_payloads"],
    ids=[c["case_id"] for c in FIXTURES["negative_controls"]["invalid_response_payloads"]],
)
def test_negative_control_response_leaks_are_rejected(bad_case: dict[str, Any]) -> None:
    issues = m.validate_probe_response(
        bad_case["probe_name"],
        bad_case["http_status"],
        bad_case["body"],
    )
    assert issues, f"expected rejection for {bad_case['case_id']}"


def test_response_validator_rejects_uuid_ipv4_and_status_mismatches() -> None:
    assert m.validate_probe_response(
        "readiness",
        503,
        {
            "probe": "readiness",
            "status": "not_ready",
            "error_category": "11111111-2222-3333-4444-555555555555",
            "optional_sources": "not_evaluated",
        },
    )
    assert m.validate_probe_response(
        "liveness",
        503,
        {"probe": "liveness", "status": "unhealthy", "error_category": "192.0.2.10"},
    )
    assert m.validate_probe_response(
        "readiness",
        200,
        {
            "probe": "readiness",
            "status": "not_ready",
            "error_category": "database_unavailable",
            "optional_sources": "not_evaluated",
        },
    )


# ---------------------------------------------------------------------------
# 5. Real loopback HTTP probe server & live state transitions
# ---------------------------------------------------------------------------


def test_loopback_http_server_independent_probes_and_headers() -> None:
    initial = m.ServiceProbeState(
        startup_completed=False,
        db_state=m.DatabaseProbeSnapshot(reachable=True),
    )
    endpoint = m.start_local_probe_server(initial)
    try:
        # Warming phase: /startupz 503, /healthz 200, /readyz 503
        st_s, hdr_s, body_s = m.http_get_probe(endpoint, "/startupz")
        st_l, hdr_l, body_l = m.http_get_probe(endpoint, "/healthz")
        st_r, hdr_r, body_r = m.http_get_probe(endpoint, "/readyz")
        assert st_s == 503 and body_s["status"] == "starting"
        assert st_l == 200 and body_l["status"] == "ok"
        assert st_r == 503 and body_r["error_category"] == "startup_in_progress"
        assert hdr_l.get("server") == "uad-probe"
        assert hdr_l.get("cache-control") == "no-store"
        assert hdr_l.get("x-content-type-options") == "nosniff"
        assert hdr_s.get("server") == "uad-probe"
        assert hdr_r.get("server") == "uad-probe"

        # Healthy started state
        endpoint.set_state(m.ServiceProbeState(startup_completed=True))
        assert m.http_get_probe(endpoint, "/startupz")[0] == 200
        assert m.http_get_probe(endpoint, "/healthz")[0] == 200
        st_r, _, body_r = m.http_get_probe(endpoint, "/readyz")
        assert st_r == 200 and body_r["optional_sources"] == "healthy"

        # Database outage: /readyz drops to 503, /startupz & /healthz remain 200
        endpoint.set_state(
            m.ServiceProbeState(
                startup_completed=True,
                db_state=m.DatabaseProbeSnapshot(reachable=False),
            )
        )
        assert m.http_get_probe(endpoint, "/startupz")[0] == 200
        assert m.http_get_probe(endpoint, "/healthz")[0] == 200
        st_r, _, body_r = m.http_get_probe(endpoint, "/readyz")
        assert st_r == 503 and body_r["error_category"] == "database_unavailable"

        # Missing optional adapter with healthy DB: /readyz stays 200, /health/optional-sources 200 degraded
        endpoint.set_state(
            m.ServiceProbeState(
                startup_completed=True,
                optional_adapters=(
                    m.OptionalAdapterState(adapter_name="boinc_passive", installed=False, reachable=False),
                ),
            )
        )
        st_r, _, body_r = m.http_get_probe(endpoint, "/readyz")
        assert st_r == 200
        assert body_r["error_category"] == "none"
        assert body_r["optional_sources"] == "degraded_missing_adapter"
        st_o, _, body_o = m.http_get_probe(endpoint, "/health/optional-sources")
        assert st_o == 200
        assert body_o == {
            "probe": "optional_sources",
            "status": "degraded",
            "error_category": "optional_adapter_missing",
        }

        # Bad schema (missing hardware_catalog)
        endpoint.set_state(
            m.ServiceProbeState(
                startup_completed=True,
                db_state=m.DatabaseProbeSnapshot(
                    reachable=True,
                    present_schemas=("user_data", "software_catalog"),
                ),
            )
        )
        assert m.http_get_probe(endpoint, "/healthz")[0] == 200
        st_r, _, body_r = m.http_get_probe(endpoint, "/readyz")
        assert st_r == 503 and body_r["error_category"] == "missing_required_schema"

        # Unsupported route and method never leak internals
        st_404, _, body_404 = m.http_get_probe(endpoint, "/internal/secrets")
        assert st_404 == 404
        assert m.validate_probe_response("unknown", st_404, body_404) == []

        st_405, _, body_405 = endpoint.request("POST", "/readyz", body=b"{}")
        assert st_405 == 405
        assert m.validate_probe_response("unknown", st_405, body_405) == []
    finally:
        endpoint.close()


# ---------------------------------------------------------------------------
# 6. Fake stalled DB socket deadline test & multi-replica outage check
# ---------------------------------------------------------------------------


def test_stalled_fake_db_socket_hits_deadline_without_blocking_liveness() -> None:
    held_peers: list[socket.socket] = []

    def _stalled_db_client_sock() -> socket.socket:
        # Hold peer open without sending a banner so recv() blocks until timeout_ms.
        srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        held_peers.append(srv_sock)
        return cli_sock

    state = m.ServiceProbeState(
        startup_completed=True,
        db_checker=lambda: m.probe_socket_database_endpoint(
            _stalled_db_client_sock,
            timeout_ms=100,
            expect_banner=True,
        ),
    )
    endpoint = m.start_local_probe_server(state, db_deadline_ms=120)
    try:
        t0 = time.monotonic()
        st_r, _, body_r = m.http_get_probe(endpoint, "/readyz", timeout_s=2.0)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert st_r == 503
        assert body_r["error_category"] == "database_timeout"
        assert elapsed_ms < 500.0, f"readiness exceeded bounded deadline: {elapsed_ms:.1f}ms"
        assert m.validate_probe_response("readiness", st_r, body_r) == []

        # Liveness remains immediate and 200 ok while DB socket is stalled
        t1 = time.monotonic()
        st_l, _, body_l = m.http_get_probe(endpoint, "/healthz", timeout_s=1.0)
        liveness_ms = (time.monotonic() - t1) * 1000.0
        assert st_l == 200
        assert body_l == {"probe": "liveness", "status": "ok", "error_category": "none"}
        assert liveness_ms < 200.0
    finally:
        endpoint.close()
        for peer in held_peers:
            peer.close()


def test_unreachable_tcp_db_port_returns_database_unavailable() -> None:
    probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_sock.bind(("127.0.0.1", 0))
    closed_host, closed_port = probe_sock.getsockname()
    probe_sock.close()

    snap = m.probe_tcp_database_endpoint(closed_host, closed_port, timeout_ms=150)
    assert snap.reachable is False
    assert snap.timed_out is False

    dec = m.evaluate_readiness_probe(m.ServiceProbeState(db_state=snap))
    assert dec.http_status == 503
    assert dec.body["error_category"] == "database_unavailable"


def test_multi_replica_database_outage_causes_zero_restarts() -> None:
    replicas = [m.ServiceProbeState() for _ in range(5)]
    summary = m.simulate_database_outage_cluster(replicas)
    assert summary["replica_count"] == 5
    assert summary["outage_ready_count"] == 0
    assert summary["outage_unready_count"] == 5
    assert summary["outage_liveness_ok_count"] == 5
    assert summary["restarts_triggered"] == 0
    assert summary["recovered_ready_count"] == 5


def test_module_cli_self_check_passes() -> None:
    proc = subprocess.run(
        [sys.executable, "-B", str(MODULE_PATH)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout.strip())
    assert payload["ok"] is True
    assert payload["issue_ref"] == 1293
    assert payload["scenarios_verified"] == len(SCENARIOS)
    assert payload["outage_restarts_triggered"] == 0
