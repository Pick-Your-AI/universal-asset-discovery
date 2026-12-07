"""Offline contract tests for UAD-E18-WP17-T01 (#1359) and ST01 (#1381).

Verifies authorized managed-device adapter behavior against both an in-memory
authorized fixture endpoint and a real loopback (127.0.0.1) HTTP fixture server:
  - Allowlisted managed device IDs and supported read-only protocols
    (managed-rest-v1, snmpv3-authpriv-snapshot, apple-mdm-inventory) map cleanly
    into validated v2 user_data envelopes with unit serials/MACs redacted from
    shared catalog projections.
  - Unsupported, unallowlisted, secret-bearing, or denied replies fail closed
    and stop immediately without fallback enumeration; unsupported inputs are
    recorded explicitly.
  - Injected RequestRecorder verifies zero requests are ever dispatched outside
    the allowlist.
  - ST01 (#1381): the same mock endpoint without credentials serves healthy,
    stale, and unavailable responses with distinct outcomes, retained origin,
    verbatim observed_at (or null when unavailable), and ingested_at timestamps.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

from dataclasses import asdict
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp17_verify_authorized_managed_device.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "sources" / "e18-wp17-managed-device-fixtures.json"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_KEY_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_verifier() -> Any:
    mod_name = "e18_wp17_verify_authorized_managed_device"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_verifier()
FIXTURE = V.load_fixture(FIXTURE_PATH)
FIXTURE_CASES: list[dict[str, Any]] = FIXTURE["cases"]


@pytest.fixture
def no_live_exec_or_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any in-memory test attempts live sockets or subprocesses."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"forbidden offline boundary call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    return attempted


@pytest.fixture
def loopback_only_network_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Permit 127.0.0.1 loopback sockets only; fail closed on any external connect."""
    orig_create_connection = socket.create_connection
    orig_socket_connect = socket.socket.connect

    def _guarded_create_connection(address: tuple[str, int], *args: Any, **kwargs: Any) -> Any:
        host = address[0]
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"forbidden non-loopback connection to {address!r}")
        return orig_create_connection(address, *args, **kwargs)

    def _guarded_connect(self: socket.socket, address: Any) -> Any:
        if isinstance(address, tuple) and address and address[0] not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"forbidden non-loopback socket.connect to {address!r}")
        return orig_socket_connect(self, address)

    def _blocked_subprocess(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden subprocess call in loopback test: {args!r}")

    monkeypatch.setattr(socket, "create_connection", _guarded_create_connection)
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked_subprocess)


# ---------------------------------------------------------------------------
# 1. Deliverables, repo layout, and synthetic hygiene
# ---------------------------------------------------------------------------


def test_e18_wp17_deliverables_layout_and_synthetic_hygiene() -> None:
    assert VERIFIER_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "sources" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP17-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP17"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP17-T01-ST01"
    assert FIXTURE["issue"] == 1359
    assert FIXTURE["parent_issue"] == 1338
    assert FIXTURE["subtask_issue"] == 1381
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["execution_grade"] in V.ALLOWED_EXECUTION_GRADES
    assert FIXTURE["allowlist"]["credentials_required"] is False

    for path in (FIXTURE_PATH, VERIFIER_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert LOCAL_HOME_PATH_RE.search(text) is None, f"local home path in {path.name}"
        for rx in SECRET_KEY_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern in {path.name}"

    case_ids = [c["case_id"] for c in FIXTURE_CASES]
    assert len(case_ids) == len(set(case_ids)), "case_id values must be unique"
    categories = {c["category"] for c in FIXTURE_CASES}
    assert {"positive", "denied", "unsupported", "allowlist_boundary", "incompatible", "security"} <= categories


# ---------------------------------------------------------------------------
# 2. Allowlisted devices, protocols, boundaries, and no-fallback invariants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE_CASES,
    ids=[c["case_id"] for c in FIXTURE_CASES],
)
def test_e18_wp17_fixture_cases_in_memory_with_recorder(
    case: dict[str, Any], no_live_exec_or_network: list[str]
) -> None:
    result = V.verify_fixture_case(FIXTURE, case)
    expect = case["expect"]

    assert result.outcome.value == expect["outcome"]
    assert result.requests_made == expect["requests_made"]
    assert result.fallback_attempted is expect["fallback_attempted"]
    assert result.passive_discovery_only is True
    assert result.compute_opt_in_granted is False
    assert result.operational_approval_granted is False
    assert result.ingested_at == FIXTURE["synthetic_clock"]["now"]
    assert result.origin.startswith(f"{case['request']['scheme']}://{case['request']['host']}:")

    if "reason_code" in expect:
        assert result.reason_code == expect["reason_code"]

    if "observed_at" in expect:
        assert result.observed_at == expect["observed_at"]

    if expect.get("unsupported_input_recorded"):
        assert len(result.unsupported_inputs) >= 1

    if expect.get("envelope_valid"):
        assert result.user_data_envelope is not None
        assert result.catalog_projection is not None
        assert V.observation_envelope.validate(result.user_data_envelope) == []
        assert result.user_data_envelope["catalog_id"] is None
        assert result.user_data_envelope["match_confidence"] is None
        assert result.user_data_envelope["quality"]["state"] == expect["quality_state"]
        assert result.catalog_projection["hardware_catalog"]["catalog_id"] is None
        assert result.catalog_projection["hardware_catalog"]["match_confidence"] is None
        assert result.catalog_projection["software_catalog"]["catalog_id"] is None
        assert result.catalog_projection["software_catalog"]["match_confidence"] is None

    if "redacted_fields" in expect:
        assert list(result.redacted_fields) == expect["redacted_fields"]

    if "unknown_fields" in expect:
        assert list(result.unknown_fields) == expect["unknown_fields"]
        assert result.user_data_envelope is not None
        assert result.user_data_envelope["normalized_value"]["unknown_fields"] == expect["unknown_fields"]

    user_dump = json.dumps(result.user_data_envelope, sort_keys=True)
    for expected_val in expect.get("user_data_must_contain", []):
        assert expected_val in user_dump

    catalog_dump = json.dumps(result.catalog_projection, sort_keys=True)
    for sensitive_val in expect.get("catalog_must_not_contain", []):
        assert sensitive_val not in catalog_dump

    result_dump = json.dumps(asdict(result), sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in result_dump

    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 3. ST01 (#1381): Same mock endpoint without credentials (healthy/stale/unavailable)
# ---------------------------------------------------------------------------


def _run_st01_sequence(
    *,
    transport: Any,
    scheme: str,
    host: str,
    port: int,
    on_before_step: Any,
) -> tuple[list[Any], V.RequestRecorder]:
    seq = FIXTURE["st01_same_endpoint_sequence"]
    ident = FIXTURE["identities"]
    clock = V.SyntheticClock(
        now=FIXTURE["synthetic_clock"]["now"],
        staleness_threshold_seconds=FIXTURE["synthetic_clock"]["staleness_threshold_seconds"],
    )
    policy = V.AllowlistPolicy.from_fixture(
        FIXTURE["allowlist"], allowed_ports=frozenset({port})
    )
    recorder = V.RequestRecorder()
    adapter = V.ManagedInventoryAdapter(
        policy=policy,
        transport=transport,
        recorder=recorder,
        tenant_id=ident["tenant_id"],
        source_id=ident["source_id"],
        consent_event_id=ident["consent_event_id"],
    )
    req = V.RequestSpec(
        endpoint_id=seq["endpoint_id"],
        scheme=scheme,
        host=host,
        port=port,
        path=f"/v1/managed-devices/{seq['device_id']}/inventory",
        method="GET",
        device_id=seq["device_id"],
        protocol=seq["protocol"],
        operation=seq["operation"],
    )

    outcomes: list[Any] = []
    for step in seq["steps"]:
        on_before_step(step)
        outcomes.append(adapter.fetch_device_inventory(req, clock=clock))
    recorder.assert_no_requests_outside_allowlist()
    return outcomes, recorder


def test_st01_same_in_memory_endpoint_healthy_stale_unavailable_without_credentials(
    no_live_exec_or_network: list[str],
) -> None:
    seq = FIXTURE["st01_same_endpoint_sequence"]
    endpoint = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)

    outcomes, recorder = _run_st01_sequence(
        transport=endpoint,
        scheme="in-memory",
        host="127.0.0.1",
        port=8443,
        on_before_step=lambda step: endpoint.set_next_response(
            http_status=step["http_status"],
            body=step["response_body"],
        ),
    )

    assert len(outcomes) == 3
    assert [o.outcome.value for o in outcomes] == [
        step["expected_outcome"] for step in seq["steps"]
    ]
    assert len({o.outcome for o in outcomes}) == 3
    assert all(o.origin == outcomes[0].origin for o in outcomes)
    assert all(o.requests_made == 1 for o in outcomes)
    assert all(o.fallback_attempted is False for o in outcomes)

    for outcome, step in zip(outcomes, seq["steps"], strict=True):
        assert outcome.observed_at == step["expected_observed_at"]
        assert outcome.ingested_at == step["expected_ingested_at"]
        if outcome.user_data_envelope is not None:
            assert V.observation_envelope.validate(outcome.user_data_envelope) == []
            assert outcome.user_data_envelope["quality"]["state"] == step["expected_quality_state"]

    # Unavailable response retains null observed_at (never fabricated) and zero envelopes.
    assert outcomes[2].outcome == V.OutcomeState.UNAVAILABLE
    assert outcomes[2].observed_at is None
    assert outcomes[2].user_data_envelope is None
    assert outcomes[2].catalog_projection is None

    # Request recorder saw exact 3 allowlisted dispatches against the single endpoint.
    assert len(recorder.dispatched_requests) == 3
    assert {r.origin for r in recorder.dispatched_requests} == {outcomes[0].origin}
    assert all(r.allowlisted for r in recorder.records)
    assert no_live_exec_or_network == []


def test_st01_loopback_http_wire_endpoint_healthy_stale_unavailable_without_credentials(
    loopback_only_network_guard: None,
) -> None:
    seq = FIXTURE["st01_same_endpoint_sequence"]
    endpoint = V.LoopbackHttpFixtureEndpoint()
    for step in seq["steps"]:
        endpoint.configure_mode(
            step["mode"],
            http_status=step["http_status"],
            body=step["response_body"],
        )

    port = 8443
    transport = V.LoopbackWireTransport(endpoint)
    outcomes, recorder = _run_st01_sequence(
        transport=transport,
        scheme="http",
        host="127.0.0.1",
        port=port,
        on_before_step=lambda step: endpoint.set_mode(step["mode"]),
    )

    assert [o.outcome.value for o in outcomes] == ["healthy", "stale", "unavailable"]
    assert [o.observed_at for o in outcomes] == [
        "2026-12-07T18:00:00Z",
        "2026-12-07T16:30:00Z",
        None,
    ]
    assert all(o.ingested_at == "2026-12-07T18:05:00Z" for o in outcomes)
    assert all(
        o.origin == f"http://127.0.0.1:{port}/v1/managed-devices/{seq['device_id']}/inventory"
        for o in outcomes
    )

    # Verify wire endpoint saw 3 GETs to the exact same path with zero Authorization credentials.
    assert len(endpoint.access_log) == 3
    assert all(entry["method"] == "GET" for entry in endpoint.access_log)
    assert all(entry["has_auth_header"] is False for entry in endpoint.access_log)
    assert [entry["mode"] for entry in endpoint.access_log] == ["healthy", "stale", "unavailable"]

    # Verify stale observation kept original observed_at distinct from ingested_at.
    stale_env = outcomes[1].user_data_envelope
    assert stale_env is not None
    assert stale_env["observed_at"] == "2026-12-07T16:30:00Z"
    assert stale_env["ingested_at"] == "2026-12-07T18:05:00Z"
    assert stale_env["quality"] == {"state": "partial", "reasons": ["stale_endpoint_reply"]}

    # Verify RequestRecorder logged only allowlisted loopback dispatches.
    assert len(recorder.dispatched_requests) == 3
    recorder.assert_no_requests_outside_allowlist()


# ---------------------------------------------------------------------------
# 4. Loopback negative / boundary verification & RequestRecorder enforcement
# ---------------------------------------------------------------------------


def test_loopback_wire_denied_and_unsupported_stop_without_fallback(
    loopback_only_network_guard: None,
) -> None:
    ident = FIXTURE["identities"]
    device_id = FIXTURE["allowlist"]["allowed_device_ids"][0]
    clock = V.SyntheticClock(now=FIXTURE["synthetic_clock"]["now"])
    port = 8443

    endpoint = V.LoopbackHttpFixtureEndpoint()
    endpoint.configure_mode(
        "denied_403",
        http_status=403,
        body={"error": "access_denied"},
    )
    endpoint.configure_mode(
        "unsupported_501",
        http_status=501,
        body={"error": "unsupported_protocol"},
    )
    endpoint.configure_mode(
        "redirect_outside",
        http_status=302,
        headers={"Location": "https://untrusted.example.invalid/v1/enumerate"},
        body={},
    )

    policy = V.AllowlistPolicy.from_fixture(
        FIXTURE["allowlist"], allowed_ports=frozenset({port})
    )
    recorder = V.RequestRecorder()
    adapter = V.ManagedInventoryAdapter(
        policy=policy,
        transport=V.LoopbackWireTransport(endpoint),
        recorder=recorder,
        tenant_id=ident["tenant_id"],
        source_id=ident["source_id"],
        consent_event_id=ident["consent_event_id"],
    )
    req = V.RequestSpec(
        endpoint_id="loopback-mock-mgmt-endpoint-01",
        scheme="http",
        host="127.0.0.1",
        port=port,
        path=f"/v1/managed-devices/{device_id}/inventory",
        method="GET",
        device_id=device_id,
        protocol="managed-rest-v1",
        operation="GET",
    )

    endpoint.set_mode("denied_403")
    denied = adapter.fetch_device_inventory(req, clock=clock)
    assert denied.outcome == V.OutcomeState.DENIED
    assert denied.reason_code == "access_denied"
    assert denied.requests_made == 1
    assert denied.fallback_attempted is False

    endpoint.set_mode("unsupported_501")
    unsupported = adapter.fetch_device_inventory(req, clock=clock)
    assert unsupported.outcome == V.OutcomeState.UNSUPPORTED
    assert unsupported.reason_code == "endpoint_unsupported_reply"
    assert unsupported.requests_made == 1
    assert unsupported.fallback_attempted is False
    assert len(unsupported.unsupported_inputs) == 1

    endpoint.set_mode("redirect_outside")
    redirect_res = adapter.fetch_device_inventory(req, clock=clock)
    assert redirect_res.outcome == V.OutcomeState.DENIED
    assert redirect_res.reason_code == "redirect_outside_allowlist"
    assert redirect_res.requests_made == 1
    assert redirect_res.fallback_attempted is False

    # Exactly 3 requests hit the wire endpoint: zero fallback enumeration or redirect follows.
    assert len(endpoint.access_log) == 3
    recorder.assert_no_requests_outside_allowlist()


def test_prewire_blocks_port_query_credentials_consent_and_compute_opt_in(
    no_live_exec_or_network: list[str],
) -> None:
    ident = FIXTURE["identities"]
    device_id = FIXTURE["allowlist"]["allowed_device_ids"][0]
    clock = V.SyntheticClock(now=FIXTURE["synthetic_clock"]["now"])
    policy = V.AllowlistPolicy.from_fixture(
        FIXTURE["allowlist"], allowed_ports=frozenset({8443})
    )
    endpoint = V.InMemoryAuthorizedEndpoint()
    recorder = V.RequestRecorder()
    adapter = V.ManagedInventoryAdapter(
        policy=policy,
        transport=endpoint,
        recorder=recorder,
        tenant_id=ident["tenant_id"],
        source_id=ident["source_id"],
        consent_event_id=ident["consent_event_id"],
    )

    base_req = V.RequestSpec(
        endpoint_id="loopback-mock-mgmt-endpoint-01",
        scheme="in-memory",
        host="127.0.0.1",
        port=8443,
        path=f"/v1/managed-devices/{device_id}/inventory",
        method="GET",
        device_id=device_id,
        protocol="managed-rest-v1",
        operation="GET",
    )

    # Wrong port blocked pre-wire.
    wrong_port = V.RequestSpec(**{**asdict(base_req), "port": 9999})
    res_port = adapter.fetch_device_inventory(wrong_port, clock=clock)
    assert res_port.outcome == V.OutcomeState.DENIED
    assert res_port.reason_code == "port_not_allowlisted"
    assert res_port.requests_made == 0

    # Query/fragment in path blocked pre-wire.
    with_query = V.RequestSpec(**{**asdict(base_req), "path": f"{base_req.path}?scan=all"})
    res_query = adapter.fetch_device_inventory(with_query, clock=clock)
    assert res_query.outcome == V.OutcomeState.DENIED
    assert res_query.reason_code == "origin_credentials_or_query_disallowed"
    assert res_query.requests_made == 0

    # Authorization header blocked pre-wire and never echoed into recorder.
    with_auth = V.RequestSpec(
        **{**asdict(base_req), "headers": {"Authorization": "Bearer placeholder-fake-token"}}
    )
    res_auth = adapter.fetch_device_inventory(with_auth, clock=clock)
    assert res_auth.outcome == V.OutcomeState.DENIED
    assert res_auth.reason_code == "secret_present"
    assert res_auth.requests_made == 0
    assert "placeholder-fake-token" not in json.dumps([asdict(r) for r in recorder.records])

    # Missing consent blocked pre-wire.
    res_consent = adapter.fetch_device_inventory(base_req, clock=clock, consent_granted=False)
    assert res_consent.outcome == V.OutcomeState.DENIED
    assert res_consent.reason_code == "consent_missing"
    assert res_consent.requests_made == 0

    # Compute opt-in blocked during passive discovery.
    res_compute = adapter.fetch_device_inventory(
        base_req, clock=clock, compute_opt_in_granted=True
    )
    assert res_compute.outcome == V.OutcomeState.DENIED
    assert res_compute.reason_code == "compute_opt_in_disallowed_for_passive_discovery"
    assert res_compute.requests_made == 0

    # Zero requests ever reached the endpoint!
    assert endpoint.received_paths == []
    assert len(recorder.dispatched_requests) == 0
    recorder.assert_no_requests_outside_allowlist()
    assert no_live_exec_or_network == []


def test_request_recorder_flags_hypothetical_unallowlisted_dispatch() -> None:
    recorder = V.RequestRecorder()
    recorder.record(
        V.RecordedRequest(
            endpoint_id="rogue",
            origin="https://192.0.2.99:443/v1/sweep",
            method="GET",
            device_id="ffffffff-ffff-4fff-8fff-ffffffffffff",
            protocol="managed-rest-v1",
            operation="GET",
            allowlisted=False,
            dispatched=True,
            disposition="dispatched",
            reason_code=None,
            recorded_at="2026-12-07T18:05:00Z",
        )
    )
    with pytest.raises(AssertionError, match="outside allowlist"):
        recorder.assert_no_requests_outside_allowlist()


def test_malformed_json_and_envelope_idempotency_integration(
    no_live_exec_or_network: list[str],
) -> None:
    ident = FIXTURE["identities"]
    device_id = FIXTURE["allowlist"]["allowed_device_ids"][0]
    clock = V.SyntheticClock(now=FIXTURE["synthetic_clock"]["now"])
    policy = V.AllowlistPolicy.from_fixture(FIXTURE["allowlist"])
    endpoint = V.InMemoryAuthorizedEndpoint()
    recorder = V.RequestRecorder()
    adapter = V.ManagedInventoryAdapter(
        policy=policy,
        transport=endpoint,
        recorder=recorder,
        tenant_id=ident["tenant_id"],
        source_id=ident["source_id"],
        consent_event_id=ident["consent_event_id"],
    )
    req = V.RequestSpec(
        endpoint_id="loopback-mock-mgmt-endpoint-01",
        scheme="in-memory",
        host="127.0.0.1",
        port=8443,
        path=f"/v1/managed-devices/{device_id}/inventory",
        method="GET",
        device_id=device_id,
        protocol="managed-rest-v1",
        operation="GET",
    )

    # Corrupt JSON reply -> incompatible_data with null observed_at.
    endpoint.set_next_response(http_status=200, raw_bytes=b"{not-valid-json")
    corrupt = adapter.fetch_device_inventory(req, clock=clock)
    assert corrupt.outcome == V.OutcomeState.INCOMPATIBLE_DATA
    assert corrupt.reason_code == "malformed_json"
    assert corrupt.observed_at is None

    # Two positive cases replay cleanly through observation_envelope.ingest_batch.
    positive_envelopes = [
        V.verify_fixture_case(FIXTURE, c).user_data_envelope
        for c in FIXTURE_CASES
        if c["category"] == "positive"
    ]
    assert all(env is not None for env in positive_envelopes)
    batch_res = V.observation_envelope.ingest_batch(positive_envelopes + [positive_envelopes[0]])
    assert len(batch_res["accepted"]) == len(positive_envelopes)
    assert len(batch_res["duplicates"]) == 1
    assert batch_res["conflicts"] == []
    assert batch_res["rejected"] == []
    assert no_live_exec_or_network == []
