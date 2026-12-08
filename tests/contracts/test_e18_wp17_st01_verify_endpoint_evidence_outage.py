"""Offline ST01 contract tests for endpoint evidence & outage classification (UAD-E18-WP17-T01-ST01, #1381).

Exercises the parent T01 authorized managed-device adapter & verifier
(`tests/contracts/e18_wp17_verify_authorized_managed_device.py`) and parent fixture
(`tests/fixtures/sources/e18-wp17-managed-device-fixtures.json`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp17-st01/verify_endpoint_evidence_outage.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Same mock endpoint (both in-memory and loopback HTTP/1.1 wire transport)
    without credentials serves healthy, stale, and unavailable responses with
    distinct outcomes, retained observation origin, verbatim `observed_at` (or
    `null` when unavailable), and frozen `ingested_at` timestamps.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live network, exec, or sleep call.
  - Fail-closed negative controls: credential headers/bodies, origin userinfo or
    query enumeration, unallowlisted host/port/device/protocol/write-op, HTTP
    401 & unfollowed 302 redirects, corrupt/non-UTC/mismatched evidence,
    consent/compute-opt-in boundaries, three-collection catalog isolation, and
    ST01 hygiene mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from dataclasses import asdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp17_verify_authorized_managed_device.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "sources" / "e18-wp17-managed-device-fixtures.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp17-st01"
    / "verify_endpoint_evidence_outage.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP17-T01-ST01.md"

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


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp17_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
PARENT_FIXTURE: dict[str, Any] = V.load_fixture(PARENT_FIXTURE_PATH)
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
STALENESS_THRESHOLD_SECONDS: int = int(ST01_FIXTURE["staleness_threshold_seconds"])


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate ST01 synthetic, credential-free, passive-discovery, and clock invariants."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    allowlist = fixture.get("allowlist", {})
    if not isinstance(allowlist, Mapping) or allowlist.get("credentials_required") is not False:
        errors.append("credentials_required_must_be_false")
    if V.parse_utc_iso(fixture.get("frozen_clock_utc")) is None:
        errors.append("frozen_clock_utc_must_be_utc")
    return errors


def _make_adapter(
    *,
    transport: Any,
    port: int = 8443,
) -> tuple[Any, Any]:
    """Construct a ManagedInventoryAdapter with ST01 allowlist and RequestRecorder."""
    ident = ST01_FIXTURE["identities"]
    policy = V.AllowlistPolicy.from_fixture(
        ST01_FIXTURE["allowlist"], allowed_ports=frozenset({port})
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
    return adapter, recorder


def _run_sequence_with_ticks(
    seq: Mapping[str, Any],
    *,
    transport: Any,
    scheme: str,
    host: str,
    port: int,
    on_before_step: Any,
) -> tuple[list[dict[str, Any]], list[Any], Any]:
    """Execute a multi-step outage sequence with frozen clock and monotonic ticks."""
    clock = V.SyntheticClock(
        now=FROZEN_CLOCK_UTC,
        staleness_threshold_seconds=STALENESS_THRESHOLD_SECONDS,
    )
    adapter, recorder = _make_adapter(transport=transport, port=port)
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

    start_tick = int(ST01_FIXTURE["logical_tick_start"])
    tick_step = int(ST01_FIXTURE["tick_step"])
    ticked_records: list[dict[str, Any]] = []
    results: list[Any] = []

    for idx, step in enumerate(seq["steps"]):
        on_before_step(step)
        res = adapter.fetch_device_inventory(req, clock=clock)
        results.append(res)
        ticked_records.append(
            {
                "logical_tick": start_tick + idx * tick_step,
                "step_id": step["step_id"],
                "outcome": res.outcome.value,
                "reason_code": res.reason_code,
                "origin": res.origin,
                "observed_at": res.observed_at,
                "ingested_at": res.ingested_at,
                "requests_made": res.requests_made,
                "fallback_attempted": res.fallback_attempted,
                "raw_digest": res.raw_digest,
            }
        )

    recorder.assert_no_requests_outside_allowlist()
    return ticked_records, results, recorder


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    orig_socket_cls = socket.socket

    def _guarded_socket(*args: Any, **kwargs: Any) -> Any:
        # Only permit AF_UNIX 4-arg fd wrapping performed internally by socket.socketpair().
        if (
            len(args) == 4
            and not kwargs
            and args[0] == socket.AF_UNIX
            and isinstance(args[3], int)
        ):
            return orig_socket_cls(*args)
        attempted.append("socket.socket")
        raise AssertionError(f"Offline ST01 test attempted forbidden socket.socket call: {args!r}")

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(orig_socket_cls, "connect", _trap("socket.socket.connect"))
    monkeypatch.setattr(orig_socket_cls, "connect_ex", _trap("socket.socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _trap("socket.getaddrinfo"))
    monkeypatch.setattr(socket, "socket", _guarded_socket)
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata hygiene, and repo boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_repo_invariants() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP17-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP17-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP17"
    assert ST01_FIXTURE["issue"] == 1381
    assert ST01_FIXTURE["parent_issue"] == 1359
    assert ST01_FIXTURE["epic_issue"] == 1338
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert ST01_FIXTURE["staleness_threshold_seconds"] == 900
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert ST01_FIXTURE["execution_grade"] in V.ALLOWED_EXECUTION_GRADES
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    for path in (ST01_FIXTURE_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert LOCAL_HOME_PATH_RE.search(text) is None, f"local home path in {path.name}"
        for rx in SECRET_KEY_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern in {path.name}"


# ---------------------------------------------------------------------------
# 2. Positive controls: same endpoint healthy / stale / unavailable without creds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sequence",
    ST01_FIXTURE["positive_controls"]["same_endpoint_outage_sequences"],
    ids=[
        s["sequence_id"]
        for s in ST01_FIXTURE["positive_controls"]["same_endpoint_outage_sequences"]
    ],
)
def test_st01_same_in_memory_endpoint_distinct_outcomes_origin_and_timestamps(
    sequence: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    assert sequence["credentials_supplied"] is False
    endpoint = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)

    ticked_records, results, recorder = _run_sequence_with_ticks(
        sequence,
        transport=endpoint,
        scheme="in-memory",
        host="127.0.0.1",
        port=8443,
        on_before_step=lambda step: endpoint.set_next_response(
            http_status=step["http_status"],
            body=step["response_body"],
        ),
    )

    steps = sequence["steps"]
    assert len(results) == len(steps)
    assert [r.outcome.value for r in results] == [s["expected_outcome"] for s in steps]
    assert {r.outcome.value for r in results} == {"healthy", "stale", "unavailable"}

    expected_origin = f"in-memory://127.0.0.1:8443/v1/managed-devices/{sequence['device_id']}/inventory"
    assert all(r.origin == expected_origin for r in results)
    assert all(r.ingested_at == FROZEN_CLOCK_UTC for r in results)
    assert all(r.requests_made == 1 for r in results)
    assert all(r.fallback_attempted is False for r in results)
    assert [row["logical_tick"] for row in ticked_records] == list(range(len(steps)))

    for res, step in zip(results, steps, strict=True):
        assert res.reason_code == step["expected_reason_code"]
        assert res.observed_at == step["expected_observed_at"]
        assert res.ingested_at == step["expected_ingested_at"]
        assert list(res.redacted_fields) == step["expected_redacted_fields"]

        if step["expected_outcome"] == "unavailable":
            assert res.observed_at is None
            assert res.user_data_envelope is None
            assert res.catalog_projection is None
        else:
            assert res.user_data_envelope is not None
            assert res.catalog_projection is not None
            assert V.observation_envelope.validate(res.user_data_envelope) == []
            assert res.user_data_envelope["observed_at"] == step["expected_observed_at"]
            assert res.user_data_envelope["ingested_at"] == step["expected_ingested_at"]
            assert res.user_data_envelope["normalized_value"]["origin"] == expected_origin
            assert res.user_data_envelope["quality"]["state"] == step["expected_quality_state"]
            assert res.user_data_envelope["quality"]["reasons"] == step["expected_quality_reasons"]
            assert res.user_data_envelope["catalog_id"] is None
            assert res.user_data_envelope["match_confidence"] is None

            user_dump = _canonical_json(res.user_data_envelope)
            catalog_dump = _canonical_json(res.catalog_projection)
            for sensitive in step["sensitive_values"]:
                assert sensitive in user_dump
                assert sensitive not in catalog_dump

    assert len(recorder.dispatched_requests) == len(steps)
    assert {r.origin for r in recorder.dispatched_requests} == {expected_origin}
    assert all(r.allowlisted for r in recorder.records)

    # Double-run canonical sorted JSON + SHA-256 identity.
    endpoint_rerun = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)
    ticked_rerun, _, _ = _run_sequence_with_ticks(
        sequence,
        transport=endpoint_rerun,
        scheme="in-memory",
        host="127.0.0.1",
        port=8443,
        on_before_step=lambda step: endpoint_rerun.set_next_response(
            http_status=step["http_status"],
            body=step["response_body"],
        ),
    )
    assert _canonical_json(ticked_records) == _canonical_json(ticked_rerun)
    assert _sha256_digest(ticked_records) == _sha256_digest(ticked_rerun)
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "sequence",
    ST01_FIXTURE["positive_controls"]["same_endpoint_outage_sequences"],
    ids=[
        s["sequence_id"]
        for s in ST01_FIXTURE["positive_controls"]["same_endpoint_outage_sequences"]
    ],
)
def test_st01_loopback_http_wire_endpoint_serves_healthy_stale_unavailable_without_credentials(
    sequence: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    endpoint = V.LoopbackHttpFixtureEndpoint()
    for step in sequence["steps"]:
        endpoint.configure_mode(
            step["mode"],
            http_status=step["http_status"],
            body=step["response_body"],
        )

    port = 8443
    transport = V.LoopbackWireTransport(endpoint)
    ticked_records, results, recorder = _run_sequence_with_ticks(
        sequence,
        transport=transport,
        scheme="http",
        host="127.0.0.1",
        port=port,
        on_before_step=lambda step: endpoint.set_mode(step["mode"]),
    )

    steps = sequence["steps"]
    expected_origin = f"http://127.0.0.1:{port}/v1/managed-devices/{sequence['device_id']}/inventory"
    expected_path = f"/v1/managed-devices/{sequence['device_id']}/inventory"

    assert [r.outcome.value for r in results] == [s["expected_outcome"] for s in steps]
    assert [r.observed_at for r in results] == [s["expected_observed_at"] for s in steps]
    assert all(r.ingested_at == FROZEN_CLOCK_UTC for r in results)
    assert all(r.origin == expected_origin for r in results)

    assert len(endpoint.access_log) == len(steps)
    assert all(entry["method"] == "GET" for entry in endpoint.access_log)
    assert all(entry["path"] == expected_path for entry in endpoint.access_log)
    assert all(entry["has_auth_header"] is False for entry in endpoint.access_log)
    assert [entry["mode"] for entry in endpoint.access_log] == [s["mode"] for s in steps]

    assert len(recorder.dispatched_requests) == len(steps)
    assert [row["logical_tick"] for row in ticked_records] == list(range(len(steps)))
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_staleness_boundary_and_outage_status_variants(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    device_id = ST01_FIXTURE["allowlist"]["allowed_device_ids"][0]
    clock = V.SyntheticClock(
        now=FROZEN_CLOCK_UTC,
        staleness_threshold_seconds=STALENESS_THRESHOLD_SECONDS,
    )
    endpoint = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)
    adapter, recorder = _make_adapter(transport=endpoint, port=8443)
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

    for case in ST01_FIXTURE["positive_controls"]["staleness_boundary_cases"]:
        body = {
            "schema_version": "1.0.0",
            "device_id": device_id,
            "source_record_id": case["source_record_id"],
            "protocol": "managed-rest-v1",
            "observed_at": case["observed_at"],
            "management_state": "managed",
            "hardware": case.get(
                "hardware_override",
                {
                    "manufacturer": "SyntheticNet Corp",
                    "model": "EX-48P-SYNTH",
                    "serial_number": "SYNTH-EX-SERIAL-1381",
                },
            ),
            "software": case.get(
                "software_override",
                {"os_name": "SynthNOS", "os_version": "12.5.0"},
            ),
        }
        endpoint.set_next_response(http_status=200, body=body)
        res = adapter.fetch_device_inventory(req, clock=clock)
        assert res.outcome.value == case["expected_outcome"]
        assert res.reason_code == case["expected_reason_code"]
        assert res.observed_at == case["observed_at"]
        assert res.ingested_at == FROZEN_CLOCK_UTC
        assert res.user_data_envelope is not None
        assert res.user_data_envelope["quality"]["state"] == case["expected_quality_state"]
        assert res.user_data_envelope["quality"]["reasons"] == case["expected_quality_reasons"]
        if "expected_unknown_fields" in case:
            assert list(res.unknown_fields) == case["expected_unknown_fields"]
            assert res.user_data_envelope["normalized_value"]["unknown_fields"] == case[
                "expected_unknown_fields"
            ]

    for variant in ST01_FIXTURE["positive_controls"]["outage_classification_variants"]:
        endpoint.set_next_response(
            http_status=variant["http_status"],
            body=variant["body"],
            connection_error=variant["connection_error"],
        )
        res = adapter.fetch_device_inventory(req, clock=clock)
        assert res.outcome.value == variant["expected_outcome"]
        assert res.reason_code == variant["expected_reason_code"]
        assert res.observed_at is None
        assert res.ingested_at == FROZEN_CLOCK_UTC
        assert res.origin == f"in-memory://127.0.0.1:8443/v1/managed-devices/{device_id}/inventory"
        assert res.requests_made == 1
        assert res.fallback_attempted is False
        assert res.user_data_envelope is None
        assert res.catalog_projection is None

    recorder.assert_no_requests_outside_allowlist()
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_fixed_seed_prng_order_independence_and_canonical_determinism(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    seed = int(ST01_FIXTURE["prng_seed"])
    seq = copy.deepcopy(ST01_FIXTURE["positive_controls"]["same_endpoint_outage_sequences"][0])

    def _run_step_order(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        sub_seq = {**seq, "steps": steps}
        ep = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)
        _, results, _ = _run_sequence_with_ticks(
            sub_seq,
            transport=ep,
            scheme="in-memory",
            host="127.0.0.1",
            port=8443,
            on_before_step=lambda step: ep.set_next_response(
                http_status=step["http_status"],
                body=step["response_body"],
            ),
        )
        return [
            {
                "outcome": r.outcome.value,
                "reason_code": r.reason_code,
                "origin": r.origin,
                "observed_at": r.observed_at,
                "ingested_at": r.ingested_at,
                "raw_digest": r.raw_digest,
            }
            for r in results
        ]

    baseline_rows = sorted(_run_step_order(list(seq["steps"])), key=lambda r: (r["outcome"], str(r["observed_at"])))
    shuffled_steps = copy.deepcopy(list(seq["steps"]))
    random.Random(seed).shuffle(shuffled_steps)
    shuffled_rows = sorted(_run_step_order(shuffled_steps), key=lambda r: (r["outcome"], str(r["observed_at"])))

    assert _canonical_json(baseline_rows) == _canonical_json(shuffled_rows)
    assert _sha256_digest(baseline_rows) == _sha256_digest(shuffled_rows)

    # Parent fixture verification order-independence under fixed PRNG seed.
    parent_cases = copy.deepcopy(PARENT_FIXTURE["cases"])
    orig_parent_digests = sorted(
        _sha256_digest(asdict(V.verify_fixture_case(PARENT_FIXTURE, c)))
        for c in parent_cases
    )
    random.Random(seed).shuffle(parent_cases)
    shuf_parent_digests = sorted(
        _sha256_digest(asdict(V.verify_fixture_case(PARENT_FIXTURE, c)))
        for c in parent_cases
    )
    assert orig_parent_digests == shuf_parent_digests
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Negative controls: fail-closed credentials, allowlist, corrupt data, hygiene
# ---------------------------------------------------------------------------


def test_st01_negative_credential_and_origin_violations_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    clock = V.SyntheticClock(
        now=FROZEN_CLOCK_UTC,
        staleness_threshold_seconds=STALENESS_THRESHOLD_SECONDS,
    )
    for ctrl in ST01_FIXTURE["negative_controls"]["credential_and_origin_violations"]:
        endpoint = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)
        reply = ctrl.get("endpoint_reply")
        if reply is not None:
            endpoint.set_next_response(
                http_status=reply["http_status"],
                body=reply.get("body"),
                headers=reply.get("headers"),
            )
        adapter, recorder = _make_adapter(transport=endpoint, port=8443)
        req = V.build_request_spec(ctrl["request"])
        res = adapter.fetch_device_inventory(req, clock=clock)

        assert res.outcome.value == ctrl["expected_outcome"]
        assert res.reason_code == ctrl["expected_reason_code"]
        assert res.requests_made == ctrl["expected_requests_made"]
        assert res.fallback_attempted is False
        assert res.observed_at is None
        assert res.user_data_envelope is None
        assert res.catalog_projection is None
        assert len(endpoint.received_paths) == ctrl["expected_requests_made"]
        recorder.assert_no_requests_outside_allowlist()

        combined_dump = _canonical_json(
            {"result": asdict(res), "recorder": [asdict(r) for r in recorder.records]}
        )
        for forbidden in ctrl["must_not_contain"]:
            assert forbidden not in combined_dump

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_allowlist_and_protocol_boundaries_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    clock = V.SyntheticClock(
        now=FROZEN_CLOCK_UTC,
        staleness_threshold_seconds=STALENESS_THRESHOLD_SECONDS,
    )
    for ctrl in ST01_FIXTURE["negative_controls"]["allowlist_and_protocol_boundaries"]:
        endpoint = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)
        reply = ctrl.get("endpoint_reply")
        if reply is not None:
            endpoint.set_next_response(
                http_status=reply["http_status"],
                body=reply.get("body"),
                headers=reply.get("headers"),
            )
        adapter, recorder = _make_adapter(transport=endpoint, port=8443)
        req = V.build_request_spec(ctrl["request"])
        res = adapter.fetch_device_inventory(req, clock=clock)

        assert res.outcome.value == ctrl["expected_outcome"]
        assert res.reason_code == ctrl["expected_reason_code"]
        assert res.requests_made == ctrl["expected_requests_made"]
        assert res.fallback_attempted is False
        assert res.observed_at is None
        assert res.user_data_envelope is None
        assert res.catalog_projection is None
        if ctrl["expected_unsupported_recorded"]:
            assert len(res.unsupported_inputs) >= 1
        assert len(endpoint.received_paths) == ctrl["expected_requests_made"]
        recorder.assert_no_requests_outside_allowlist()

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_corrupt_incompatible_consent_and_hygiene_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    device_id = ST01_FIXTURE["allowlist"]["allowed_device_ids"][0]
    clock = V.SyntheticClock(
        now=FROZEN_CLOCK_UTC,
        staleness_threshold_seconds=STALENESS_THRESHOLD_SECONDS,
    )
    endpoint = V.InMemoryAuthorizedEndpoint(allow_unauthenticated=True)
    adapter, recorder = _make_adapter(transport=endpoint, port=8443)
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

    # Corrupt / non-UTC / mismatched replies classify as incompatible_data with null observed_at.
    for ctrl in ST01_FIXTURE["negative_controls"]["incompatible_evidence_cases"]:
        raw_bytes = (
            ctrl["raw_text"].encode("utf-8")
            if "raw_text" in ctrl
            else None
        )
        endpoint.set_next_response(
            http_status=ctrl["http_status"],
            body=ctrl.get("body"),
            raw_bytes=raw_bytes,
        )
        res = adapter.fetch_device_inventory(req, clock=clock)
        assert res.outcome.value == ctrl["expected_outcome"]
        assert res.reason_code == ctrl["expected_reason_code"]
        assert res.observed_at is None
        assert res.ingested_at == FROZEN_CLOCK_UTC
        assert res.requests_made == 1
        assert res.fallback_attempted is False
        assert res.user_data_envelope is None
        assert res.catalog_projection is None

    # Consent missing & compute opt-in blocked pre-wire with zero endpoint hits.
    pre_hits = len(endpoint.received_paths)
    no_consent = adapter.fetch_device_inventory(req, clock=clock, consent_granted=False)
    assert no_consent.outcome == V.OutcomeState.DENIED
    assert no_consent.reason_code == "consent_missing"
    assert no_consent.requests_made == 0

    compute_opt = adapter.fetch_device_inventory(req, clock=clock, compute_opt_in_granted=True)
    assert compute_opt.outcome == V.OutcomeState.DENIED
    assert compute_opt.reason_code == "compute_opt_in_disallowed_for_passive_discovery"
    assert compute_opt.requests_made == 0
    assert len(endpoint.received_paths) == pre_hits
    recorder.assert_no_requests_outside_allowlist()

    # Hypothetical unallowlisted dispatch trips RequestRecorder assertion.
    rogue_recorder = V.RequestRecorder()
    rogue_recorder.record(
        V.RecordedRequest(
            endpoint_id="rogue",
            origin="https://192.0.2.99:443/v1/enumerate",
            method="GET",
            device_id=device_id,
            protocol="managed-rest-v1",
            operation="GET",
            allowlisted=False,
            dispatched=True,
            disposition="dispatched",
            reason_code=None,
            recorded_at=FROZEN_CLOCK_UTC,
        )
    )
    with pytest.raises(AssertionError, match="outside allowlist"):
        rogue_recorder.assert_no_requests_outside_allowlist()

    # Hygiene boundary mutations fail closed.
    for mutation in ST01_FIXTURE["negative_controls"]["hygiene_boundary_mutations"]:
        mutated = copy.deepcopy(ST01_FIXTURE)
        target: dict[str, Any] = mutated
        for key in mutation["path"][:-1]:
            target = target[key]
        target[mutation["path"][-1]] = mutation["value"]
        errors = _verify_st01_hygiene(mutated)
        assert mutation["expected_error"] in errors

    assert _spy_forbid_network_exec_and_sleep == []
