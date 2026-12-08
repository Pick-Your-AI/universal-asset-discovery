"""Phase B PR 4 integration tests for loopback collector transports & F2 emulators.

Includes:
- 100% offline protocol verification (using ``socket.socketpair()`` and
  in-memory invokers; requires zero live ``127.0.0.1`` bind/connect).
- Live ``127.0.0.1:0`` loopback round-trip tests against ``BoincLoopbackEmulator``,
  ``FahBastetLoopbackEmulator``, and ``FleetLoopbackEmulator`` (cleanly skipped
  if the execution environment returns ``PermissionError(EPERM)`` on bind/connect).
- ``PluginRegistry.authorize_action`` and ``validate_observation_output`` checks
  into ``user_data``, plus import hygiene assertions.
"""

from __future__ import annotations

import copy
import dataclasses
import errno
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import socket
import ssl
import sys
import threading

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = REPO_ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_runtime import (  # noqa: E402
    OutputValidationError,
    PermissionViolationError,
    PluginRegistry,
    validate_observation_output,
)
from uad_transport import TransportError, TransportErrorCode  # noqa: E402
from uad_transport.f2_emulators import (  # noqa: E402
    BoincLoopbackEmulator,
    FahBastetLoopbackEmulator,
    FleetLoopbackEmulator,
)
from uad_transport.loopback import (  # noqa: E402
    LoopbackBoincTransport,
    LoopbackFahBastetClient,
    LoopbackFleetRestTransport,
)


def _load_collector(module_name: str, rel_path: str):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    target = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(module_name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


boinc_rpc_client = _load_collector(
    "boinc_rpc_client",
    "collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py",
)
fah_client = _load_collector(
    "fah_client_contract",
    "collectors/foldingathome/client.py",
)
fah_telemetry = _load_collector(
    "fah_telemetry",
    "collectors/foldingathome/client-telemetry/fah_telemetry.py",
)
fleet_api_policy = _load_collector(
    "e09_wp03_fleet_api_integration_policy",
    "collectors/fleet/fleet-api-integration/e09_wp03_fleet_api_integration_policy.py",
)
fleet_api = _load_collector(
    "e09_wp03_fleet_api_integration",
    "collectors/fleet/fleet-api-integration/e09_wp03_fleet_api_integration.py",
)
fleet_server_policy = _load_collector(
    "e09_wp02_fleet_server_policy",
    "collectors/fleet/fleet-server-integration/e09_wp02_fleet_server_policy.py",
)
fleet_server = _load_collector(
    "e09_wp02_fleet_server_integration",
    "collectors/fleet/fleet-server-integration/e09_wp02_fleet_server_integration.py",
)


def _skip_if_loopback_blocked(exc: BaseException) -> None:
    if isinstance(exc, PermissionError) and exc.errno == errno.EPERM:
        pytest.skip("sandbox blocks loopback sockets")


def _load_plugin_manifests() -> list[dict]:
    plugins_path = REPO_ROOT / "tests/fixtures/planning/e03/plugins.json"
    bundle = json.loads(plugins_path.read_text(encoding="utf-8"))
    return bundle["valid_manifests"]


# ------------------------------------------------------------------ Import hygiene


def test_import_hygiene_no_socket_in_boinc_or_control_plane_in_sys() -> None:
    assert "socket" not in vars(boinc_rpc_client)
    assert "urllib" not in vars(boinc_rpc_client)
    fah_telemetry.assert_no_control_plane_imports()


# --------------------------------------------------------- Offline BOINC protocol


def test_boinc_offline_socketpair_auth_and_allowlisted_rpcs() -> None:
    password = "synthetic-password-placeholder"
    emu = BoincLoopbackEmulator(password=password, client_version="8.2.1")
    client_sock, server_sock = socket.socketpair()
    server_thread = threading.Thread(
        target=emu.handle_connection,
        args=(server_sock,),
        daemon=True,
    )
    server_thread.start()

    transport = LoopbackBoincTransport(sock=client_sock)
    try:
        client = boinc_rpc_client.BoincRpcClient(transport, host="127.0.0.1", port=31416)
        authorized = client.authorize(
            lambda nonce: hashlib.md5((nonce + password).encode("utf-8")).hexdigest()
        )
        assert authorized is True

        state = client.rpc("get_state")
        assert client.extract_client_version(state) == "8.2.1"

        host_info = client.rpc("get_host_info")
        assert host_info.fields["os_name"] == "synthetic-os"
        assert host_info.fields["p_ncpus"] == "8"

        cc_status = client.rpc("get_cc_status")
        assert cc_status.fields["task_mode"] == "2"

        disk_usage = client.rpc("get_disk_usage")
        assert disk_usage.fields["d_total"] == "1099511627776"

        for forbidden in ("run_benchmarks", "project_attach", "quit"):
            with pytest.raises(boinc_rpc_client.RpcClientError) as exc_info:
                client.rpc(forbidden)
            assert exc_info.value.disposition == "forbidden_runtime_action"

        assert emu.mutating_rpc_count == 0
    finally:
        transport.close()
        server_thread.join(timeout=3.0)


def test_boinc_offline_chunked_recv_and_bounds() -> None:
    client_sock, server_sock = socket.socketpair()

    def _chunked_sender() -> None:
        try:
            _ = server_sock.recv(4096)
            parts = [
                b"<boinc_gui_rpc_reply>",
                b"<host_info><os_name>chunked-os</os_name>",
                b"<p_ncpus>4</p_ncpus></host_info>",
                b"</boinc_gui_rpc_reply>\x03",
            ]
            for part in parts:
                server_sock.sendall(part)
        finally:
            server_sock.close()

    t = threading.Thread(target=_chunked_sender, daemon=True)
    t.start()
    transport = LoopbackBoincTransport(sock=client_sock)
    try:
        client = boinc_rpc_client.BoincRpcClient(transport)
        reply = client.rpc("get_host_info")
        assert reply.fields["os_name"] == "chunked-os"
        assert reply.fields["p_ncpus"] == "4"
    finally:
        transport.close()
        t.join(timeout=3.0)


def test_boinc_transport_pre_socket_non_loopback_and_size_bounds() -> None:
    transport = LoopbackBoincTransport()
    with pytest.raises(TransportError) as exc_info:
        transport.connect("192.0.2.10", 31416)
    assert exc_info.value.code == TransportErrorCode.DESTINATION_NOT_ALLOWED

    client_sock, server_sock = socket.socketpair()
    bounded = LoopbackBoincTransport(sock=client_sock, max_request_bytes=4096)
    try:
        bounded.connect("127.0.0.1", 31416)
        with pytest.raises(TransportError) as send_err:
            bounded.send(b"x" * 4097)
        assert send_err.value.code == TransportErrorCode.PAYLOAD_TOO_LARGE

        server_sock.sendall(b"<boinc_gui_rpc_reply>" + b"a" * 128 + b"</boinc_gui_rpc_reply>\x03")
        with pytest.raises(TransportError) as recv_err:
            bounded.recv_frame(b"\x03", max_bytes=64, timeout=2.0)
        assert recv_err.value.code == TransportErrorCode.PAYLOAD_TOO_LARGE
    finally:
        bounded.close()
        server_sock.close()


# ------------------------------------------------------- Offline FAH Bastet WS


def test_fah_offline_socketpair_rfc6455_ping_pong_and_telemetry() -> None:
    emu = FahBastetLoopbackEmulator(send_ping=True)
    client_sock, server_sock = socket.socketpair()
    t = threading.Thread(target=emu.handle_connection, args=(server_sock,), daemon=True)
    t.start()

    client = LoopbackFahBastetClient(
        "ws://127.0.0.1:7396/api/websocket",
        sock=client_sock,
    )
    result = client.observe(observed_at="2026-02-01T00:00:00Z")
    t.join(timeout=3.0)

    assert result.discovery_state == fah_client.DiscoveryState.READY
    assert result.pings_answered == 1
    assert result.closed_cleanly is True
    assert emu.pongs_received == 1
    assert emu.client_command_frame_count == 0
    assert result.telemetry is not None
    assert result.telemetry["disposition"] == "accepted"
    assert result.telemetry["record"]["status"] == "healthy"
    assert result.telemetry["record"]["collection"] == "user_data"


def test_fah_offline_origin_403_maps_to_permission_denied() -> None:
    emu = FahBastetLoopbackEmulator(reject_origin=True)
    client_sock, server_sock = socket.socketpair()
    t = threading.Thread(target=emu.handle_connection, args=(server_sock,), daemon=True)
    t.start()

    client = LoopbackFahBastetClient(
        "ws://127.0.0.1:7396/api/websocket",
        sock=client_sock,
    )
    result = client.observe(observed_at="2026-02-01T00:00:00Z")
    t.join(timeout=3.0)

    assert result.discovery_state == fah_client.DiscoveryState.PERMISSION_DENIED
    assert result.snapshot is None


def test_fah_offline_pre_socket_refusals_and_passive_command_block() -> None:
    with pytest.raises(TransportError) as v7_err:
        LoopbackFahBastetClient("ws://127.0.0.1:36330/api/websocket")
    assert v7_err.value.code == TransportErrorCode.DESTINATION_NOT_ALLOWED

    with pytest.raises(TransportError) as host_err:
        LoopbackFahBastetClient("ws://192.0.2.5:7396/api/websocket")
    assert host_err.value.code == TransportErrorCode.DESTINATION_NOT_ALLOWED

    client = LoopbackFahBastetClient("ws://127.0.0.1:7396/api/websocket")
    with pytest.raises(fah_client.BoundaryError):
        client.send_command({"cmd": "state", "action": "fold"})
    with pytest.raises(fah_client.BoundaryError):
        client.send_text('{"cmd":"config"}')


def test_fah_offline_connection_refused_maps_to_unavailable(monkeypatch) -> None:
    def _refuse(*args, **kwargs):
        raise ConnectionRefusedError("synthetic refused")

    monkeypatch.setattr(socket, "create_connection", _refuse)
    client = LoopbackFahBastetClient("ws://127.0.0.1:7396/api/websocket")
    result = client.observe(observed_at="2026-02-01T00:00:00Z")
    assert result.discovery_state == fah_client.DiscoveryState.UNAVAILABLE


# ------------------------------------------------------- Offline Fleet REST


def test_fleet_offline_invoker_pagination_and_redaction() -> None:
    emu = FleetLoopbackEmulator(
        expected_token="synthetic-test-bearer-token-placeholder",
        rate_limit_once_paths={"/api/v1/fleet/software/titles"},
    )
    transport = LoopbackFleetRestTransport(
        allowed_url_hosts=("fleet.synthetic.uad.invalid",),
        http_invoker=emu.as_http_invoker(),
    )
    cfg = fleet_api_policy.OperatorConfig(
        tenant_id=emu.tenant_id,
        org_id=emu.org_id,
        base_url="https://fleet.synthetic.uad.invalid",
        expected_edition="free",
        per_page=2,
        max_pages=5,
        max_retries=2,
    )
    client = fleet_api.FleetApiClient(
        cfg,
        lambda: "synthetic-test-bearer-token-placeholder",
        transport,
    )
    res = client.execute(
        "offline-fleet-loopback",
        [
            {
                "method": "GET",
                "path": "/api/v1/fleet/hosts",
                "query": {"page": 0, "per_page": 2},
                "paginate": True,
            },
            {
                "method": "GET",
                "path": "/api/v1/fleet/software/titles",
                "query": {"page": 0, "per_page": 50},
                "paginate": True,
            },
        ],
    )
    assert res.disposition == fleet_api_policy.ACCEPTED_PARTIAL
    assert len(res.records) == 5
    assert "hardware_serial" in res.dropped_fields
    assert res.attempts == 6  # version + me + 2 host pages + (429 + 200) software titles
    for seen in transport.seen_headers:
        assert seen.get("Authorization") == "[REDACTED]"


def test_fleet_offline_server_connector_via_loopback_transport() -> None:
    emu = FleetLoopbackEmulator(expected_token="synthetic-test-bearer-token-placeholder")
    transport = LoopbackFleetRestTransport(
        allowed_url_hosts=("fleet.synthetic.uad.invalid",),
        http_invoker=emu.as_http_invoker(),
    )
    cfg = fleet_server_policy.OperatorConfig(
        tenant_id=emu.tenant_id,
        org_id=emu.org_id,
        base_url="https://fleet.synthetic.uad.invalid",
        expected_edition="free",
        per_page=2,
        max_pages=5,
    )
    connector = fleet_server.FleetServerConnector(
        cfg,
        lambda: "synthetic-test-bearer-token-placeholder",
        transport,
    )
    res = connector.execute(
        "offline-server-connector",
        [{"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"page": 0, "per_page": 2}}],
    )
    assert res.disposition == fleet_server_policy.ACCEPTED_PARTIAL
    assert len(res.records) == 2


def test_fleet_offline_fault_translations_and_scrubbing() -> None:
    secret_token = "synthetic-secret-token-value-for-scrub"

    def _tls_fail(*args, **kwargs):
        raise ssl.SSLCertVerificationError(f"cert error with Bearer {secret_token}")

    def _timeout_fail(*args, **kwargs):
        raise TimeoutError(f"timed out with {secret_token}")

    def _conn_fail(*args, **kwargs):
        raise ConnectionRefusedError(f"refused with {secret_token}")

    def _redirect_resp(*args, **kwargs):
        return {"status": 302, "headers": {"location": "https://other.invalid/"}, "body": {}}

    headers = {"Authorization": f"Bearer {secret_token}"}

    t_tls = LoopbackFleetRestTransport(
        allowed_url_hosts=("fleet.synthetic.uad.invalid",),
        http_invoker=_tls_fail,
    )
    r_tls = t_tls.request("GET", "https://fleet.synthetic.uad.invalid/api/v1/fleet/version", headers, 1.0)
    assert r_tls["fault"] == "tls_error"
    assert secret_token not in r_tls["detail"]
    assert t_tls.seen_headers[0]["Authorization"] == "[REDACTED]"

    t_to = LoopbackFleetRestTransport(
        allowed_url_hosts=("fleet.synthetic.uad.invalid",),
        http_invoker=_timeout_fail,
    )
    r_to = t_to.request("GET", "https://fleet.synthetic.uad.invalid/api/v1/fleet/version", headers, 1.0)
    assert r_to["fault"] == "timeout"
    assert secret_token not in r_to["detail"]

    t_conn = LoopbackFleetRestTransport(
        allowed_url_hosts=("fleet.synthetic.uad.invalid",),
        http_invoker=_conn_fail,
    )
    r_conn = t_conn.request("GET", "https://fleet.synthetic.uad.invalid/api/v1/fleet/version", headers, 1.0)
    assert r_conn["fault"] == "connection_error"
    assert secret_token not in r_conn["detail"]

    t_redir = LoopbackFleetRestTransport(
        allowed_url_hosts=("fleet.synthetic.uad.invalid",),
        http_invoker=_redirect_resp,
    )
    r_redir = t_redir.request("GET", "https://fleet.synthetic.uad.invalid/api/v1/fleet/version", headers, 1.0)
    assert r_redir["fault"] == "redirect"

    with pytest.raises(TransportError) as post_err:
        t_redir.request("POST", "https://fleet.synthetic.uad.invalid/api/v1/fleet/hosts", headers, 1.0)
    assert post_err.value.code == TransportErrorCode.INSECURE_CONFIGURATION

    with pytest.raises(TransportError) as host_err:
        t_redir.request("GET", "https://evil.example.invalid/api/v1/fleet/version", headers, 1.0)
    assert host_err.value.code == TransportErrorCode.DESTINATION_NOT_ALLOWED


# -------------------------------------- Runtime registry & observation output


def test_plugin_registry_authorize_action_and_validate_observation_output() -> None:
    registry = PluginRegistry()
    boinc_manifest, fah_manifest = _load_plugin_manifests()

    fleet_manifest = copy.deepcopy(boinc_manifest)
    fleet_manifest["plugin_id"] = "fleet-passive-mock"
    fleet_manifest["name"] = "Fleet Passive Discovery Mock"
    fleet_manifest["source_family"] = "fleet"
    fleet_manifest["entrypoint"] = "collectors.fleet.adapter:FleetPassiveAdapter"
    fleet_manifest["capabilities"]["read_domains"] = ["host", "os", "software", "resource_metadata"]
    fleet_manifest["permissions"]["allowed"] = ["network_api_read", "telemetry_buffer_write"]
    fleet_manifest["isolation"]["network_egress"] = "deny_except_control_plane"
    fleet_manifest["isolation"]["filesystem_access"] = "none"
    fleet_manifest["isolation"]["allowed_read_paths"] = []

    b_m = registry.register(boinc_manifest)
    f_m = registry.register(fah_manifest)
    fl_m = registry.register(fleet_manifest)

    registry.authorize_action(b_m.plugin_id, "boinc.get_host_info")
    registry.authorize_action(f_m.plugin_id, "fah.read_websocket_state")
    registry.authorize_action(fl_m.plugin_id, "fleet.read_enrolled_host")

    with pytest.raises(PermissionViolationError):
        registry.authorize_action(b_m.plugin_id, "boinc.run_benchmarks")
    with pytest.raises(PermissionViolationError):
        registry.authorize_action(f_m.plugin_id, "fah.cmd_state")

    emu = FleetLoopbackEmulator()
    transport = LoopbackFleetRestTransport(
        allowed_url_hosts=("fleet.synthetic.uad.invalid",),
        http_invoker=emu.as_http_invoker(),
    )
    cfg = fleet_api_policy.OperatorConfig(
        tenant_id=emu.tenant_id,
        org_id=emu.org_id,
        base_url="https://fleet.synthetic.uad.invalid",
        expected_edition="free",
    )
    res = fleet_api.FleetApiClient(
        cfg,
        lambda: "synthetic-test-bearer-token-placeholder",
        transport,
    ).execute(
        "obs-envelope-check",
        [{"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"page": 0, "per_page": 2}}],
    )
    envelopes = fleet_api.build_observations(
        res,
        source_id="11111111-1111-4111-8111-111111111101",
        device_id="22222222-2222-4222-8222-222222222201",
        observed_at="2026-02-01T00:00:00Z",
        ingested_at="2026-02-01T00:00:01Z",
    )
    assert len(envelopes) == 3
    for env in envelopes:
        registry.validate_emission(fl_m.plugin_id, env, target_collection="user_data")
        with pytest.raises(OutputValidationError):
            validate_observation_output(fl_m, env, target_collection="hardware_catalog")


# ------------------------------------------------ Live 127.0.0.1:0 round-trips


def test_live_loopback_boinc_round_trip() -> None:
    emu = BoincLoopbackEmulator(password="synthetic-pass", client_version="8.2.1")
    try:
        port = emu.start()
    except OSError as exc:
        _skip_if_loopback_blocked(exc)
        raise

    try:
        with LoopbackBoincTransport() as transport:
            client = boinc_rpc_client.BoincRpcClient(transport, host="127.0.0.1", port=port)
            try:
                assert client.authorize(
                    lambda nonce: hashlib.md5((nonce + "synthetic-pass").encode("utf-8")).hexdigest()
                )
            except boinc_rpc_client.RpcClientError as exc:
                if exc.__cause__ is not None:
                    _skip_if_loopback_blocked(exc.__cause__)
                raise

            state = client.rpc("get_state")
            assert client.extract_client_version(state) == "8.2.1"
            assert client.rpc("get_host_info").fields["os_name"] == "synthetic-os"
            assert client.rpc("get_cc_status").fields["gpu_mode"] == "2"
            assert client.rpc("get_disk_usage").fields["d_free"] == "549755813888"

            with pytest.raises(boinc_rpc_client.RpcClientError) as mut_err:
                client.rpc("set_run_mode")
            assert mut_err.value.disposition == "forbidden_runtime_action"
            assert emu.mutating_rpc_count == 0
    finally:
        emu.stop()


def test_live_loopback_fah_bastet_round_trip() -> None:
    emu = FahBastetLoopbackEmulator(send_ping=True)
    try:
        port = emu.start()
    except OSError as exc:
        _skip_if_loopback_blocked(exc)
        raise

    try:
        client = LoopbackFahBastetClient(f"ws://127.0.0.1:{port}/api/websocket")
        res = client.observe(observed_at="2026-02-01T00:00:00Z")
        if res.os_errno == errno.EPERM or (
            res.discovery_state == fah_client.DiscoveryState.UNAVAILABLE
            and ("EPERM" in res.reason or "Operation not permitted" in res.reason)
        ):
            pytest.skip("sandbox blocks loopback sockets")
        assert res.discovery_state == fah_client.DiscoveryState.READY
        assert res.pings_answered == 1
        assert emu.pongs_received == 1
        assert emu.client_command_frame_count == 0
        assert res.telemetry is not None
        assert res.telemetry["disposition"] == "accepted"
    finally:
        emu.stop()

    emu_denied = FahBastetLoopbackEmulator(reject_origin=True)
    try:
        denied_port = emu_denied.start()
    except OSError as exc:
        _skip_if_loopback_blocked(exc)
        raise
    try:
        denied_client = LoopbackFahBastetClient(f"ws://127.0.0.1:{denied_port}/api/websocket")
        denied_res = denied_client.observe(observed_at="2026-02-01T00:00:00Z")
        assert denied_res.discovery_state == fah_client.DiscoveryState.PERMISSION_DENIED
    finally:
        emu_denied.stop()


def test_live_loopback_fleet_tls13_round_trip() -> None:
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")

    emu = FleetLoopbackEmulator(
        expected_token="synthetic-test-bearer-token-placeholder",
        rate_limit_once_paths={"/api/v1/fleet/hosts"},
    )
    try:
        port = emu.start()
    except OSError as exc:
        _skip_if_loopback_blocked(exc)
        raise

    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        try:
            probe.connect(("127.0.0.1", port))
        except OSError as exc:
            _skip_if_loopback_blocked(exc)
            raise
        finally:
            probe.close()

        transport = LoopbackFleetRestTransport(
            trust_anchor_pem=emu.cert_pem_path,
            connect_host="127.0.0.1",
            connect_port=port,
            server_hostname=emu.server_hostname,
            allowed_url_hosts=(emu.server_hostname,),
            pinned_leaf_sha256=emu.leaf_sha256,
        )
        cfg = fleet_api_policy.OperatorConfig(
            tenant_id=emu.tenant_id,
            org_id=emu.org_id,
            base_url=f"https://{emu.server_hostname}:{port}",
            expected_edition="free",
            per_page=2,
            max_pages=5,
            max_retries=2,
        )
        client = fleet_api.FleetApiClient(
            cfg,
            lambda: "synthetic-test-bearer-token-placeholder",
            transport,
        )
        res = client.execute(
            "live-tls-fleet-roundtrip",
            [
                {
                    "method": "GET",
                    "path": "/api/v1/fleet/hosts",
                    "query": {"page": 0, "per_page": 2},
                    "paginate": True,
                },
                {
                    "method": "GET",
                    "path": "/api/v1/fleet/software/titles",
                    "query": {"page": 0, "per_page": 50},
                    "paginate": True,
                },
            ],
        )
        assert res.disposition == fleet_api_policy.ACCEPTED_PARTIAL
        assert len(res.records) == 5
        assert "hardware_serial" in res.dropped_fields

        # Wrong leaf pin fails closed with rejected_tls_error
        bad_pin_transport = LoopbackFleetRestTransport(
            trust_anchor_pem=emu.cert_pem_path,
            connect_host="127.0.0.1",
            connect_port=port,
            server_hostname=emu.server_hostname,
            allowed_url_hosts=(emu.server_hostname,),
            pinned_leaf_sha256="0" * 64,
        )
        bad_res = fleet_api.FleetApiClient(
            cfg,
            lambda: "synthetic-test-bearer-token-placeholder",
            bad_pin_transport,
        ).execute(
            "live-tls-bad-pin",
            [{"method": "GET", "path": "/api/v1/fleet/hosts"}],
        )
        assert bad_res.disposition == fleet_api_policy.REJECTED_TLS_ERROR
    finally:
        emu.stop()

    # Redirect fault over live TLS
    emu_redir = FleetLoopbackEmulator(
        expected_token="synthetic-test-bearer-token-placeholder",
        redirect_paths={"/api/v1/fleet/hosts"},
    )
    try:
        r_port = emu_redir.start()
    except OSError as exc:
        _skip_if_loopback_blocked(exc)
        raise
    try:
        r_transport = LoopbackFleetRestTransport(
            trust_anchor_pem=emu_redir.cert_pem_path,
            connect_host="127.0.0.1",
            connect_port=r_port,
            server_hostname=emu_redir.server_hostname,
            allowed_url_hosts=(emu_redir.server_hostname,),
            pinned_leaf_sha256=emu_redir.leaf_sha256,
        )
        r_cfg = fleet_api_policy.OperatorConfig(
            tenant_id=emu_redir.tenant_id,
            org_id=emu_redir.org_id,
            base_url=f"https://{emu_redir.server_hostname}:{r_port}",
            expected_edition="free",
        )
        r_res = fleet_api.FleetApiClient(
            r_cfg,
            lambda: "synthetic-test-bearer-token-placeholder",
            r_transport,
        ).execute(
            "live-tls-redirect-rejected",
            [{"method": "GET", "path": "/api/v1/fleet/hosts"}],
        )
        assert r_res.disposition == fleet_api_policy.REJECTED_REDIRECT
    finally:
        emu_redir.stop()


def test_fleet_offline_socketpair_real_tls13_and_leaf_pin() -> None:
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")

    emu = FleetLoopbackEmulator(
        expected_token="synthetic-test-bearer-token-placeholder",
    )
    emu._generate_ephemeral_cert()
    try:
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        server_ctx.load_cert_chain(certfile=emu.cert_pem_path, keyfile=emu.key_pem_path)

        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        client_ctx.verify_mode = ssl.CERT_REQUIRED
        client_ctx.check_hostname = True
        client_ctx.load_verify_locations(cafile=emu.cert_pem_path)

        client_sock, server_sock = socket.socketpair()
        server_exc: list[BaseException] = []

        def _serve_one() -> None:
            try:
                with server_ctx.wrap_socket(server_sock, server_side=True) as tls_srv:
                    req_raw = tls_srv.recv(4096).decode("latin-1")
                    req_line = req_raw.split("\r\n", 1)[0].split(" ")
                    method, path = req_line[0], req_line[1]
                    status, resp_headers, body = emu.handle_request(
                        method,
                        path,
                        {"Authorization": f"Bearer {emu.expected_token}"},
                    )
                    payload = json.dumps(body).encode("utf-8")
                    head = (
                        f"HTTP/1.1 {status} OK\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(payload)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    tls_srv.sendall(head + payload)
                    try:
                        tls_srv.unwrap()
                    except (ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, OSError):
                        pass
            except BaseException as exc:  # noqa: BLE001
                server_exc.append(exc)
            finally:
                try:
                    server_sock.close()
                except OSError:
                    pass

        t = threading.Thread(target=_serve_one, daemon=True)
        t.start()
        with client_ctx.wrap_socket(
            client_sock, server_hostname=emu.server_hostname
        ) as tls_cli:
            assert tls_cli.version() == "TLSv1.3"
            der = tls_cli.getpeercert(binary_form=True)
            assert der is not None
            assert hashlib.sha256(der).hexdigest() == emu.leaf_sha256
            tls_cli.sendall(
                f"GET /api/v1/fleet/version HTTP/1.1\r\nHost: {emu.server_hostname}\r\n\r\n".encode("ascii")
            )
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = tls_cli.recv(4096)
                if not chunk:
                    break
                raw += chunk
            head_part, _, body_part = raw.partition(b"\r\n\r\n")
            content_len = 0
            for line in head_part.decode("latin-1").split("\r\n"):
                if line.lower().startswith("content-length:"):
                    content_len = int(line.split(":", 1)[1].strip())
            while len(body_part) < content_len:
                chunk = tls_cli.recv(4096)
                if not chunk:
                    break
                body_part += chunk
        t.join(timeout=3.0)
        assert not server_exc
        parsed = json.loads(body_part[:content_len].decode("utf-8"))
        assert parsed["version"] == "4.62.0"
    finally:
        if emu._tmpdir is not None:
            emu._tmpdir.cleanup()
