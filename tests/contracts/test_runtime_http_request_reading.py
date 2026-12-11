"""Request reading in the runtime API: bad Content-Length, stalled bodies, deep JSON."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import socket
import threading
import time
import uuid

import pytest

_BFF_TESTS = Path(__file__).resolve().parent / "test_runtime_http_oidc_dashboard_bff.py"
_spec = importlib.util.spec_from_file_location("_runtime_http_fixture", _BFF_TESTS)
fx_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fx_mod)

from services.ingest.http.observations import observations_endpoint as obs_http  # noqa: E402
from services.runtime import http_server  # noqa: E402
from services.runtime.http_server import ApiHttpHandler, ApiRuntimeApp, serve_api  # noqa: E402
from services.runtime.oidc_jwks import sign_jwt  # noqa: E402

NOW = fx_mod.NOW
TENANT_A = fx_mod.TENANT_A
DEVICE_A = fx_mod.DEVICE_A
REQ_ID = fx_mod.REQ_ID
CONSENTS = f"/api/v1/tenants/{TENANT_A}/consents"
DEPTH_BOUND = 64


@pytest.fixture(scope="module")
def runtime():
    fx = fx_mod._make_runtime_fixture()
    app = ApiRuntimeApp(verifier=fx["verifier"], policy_engine=fx["policy_engine"], clock=lambda: NOW)
    user = sign_jwt(fx_mod._user_claims(TENANT_A), private_key=fx["es_priv"], kid="kid-es-active")
    collector = sign_jwt(fx_mod._collector_claims(TENANT_A), private_key=fx["rs_priv"], kid="kid-rs-active")
    return {"fx": fx, "app": app, "user": user, "collector": collector}


def _fresh_app(runtime) -> ApiRuntimeApp:
    fx = runtime["fx"]
    return ApiRuntimeApp(verifier=fx["verifier"], policy_engine=fx["policy_engine"], clock=lambda: NOW)


def _headers(token: str) -> dict[str, str]:
    return {"X-Request-Id": REQ_ID, "Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _nested(depth: int) -> str:
    return "[" * depth + "]" * depth


def _observation(**changes):
    v2 = json.loads((fx_mod.ROOT / "tests/fixtures/planning/e02/envelope.json").read_text())
    obs = dict(v2["cases"][0]["envelope"])
    obs.update(tenant_id=TENANT_A, device_id=DEVICE_A, source_record_id=f"src-{uuid.uuid4()}",
               observation_id=str(uuid.uuid4()))
    obs["idempotency_key"] = obs_http.envelope_v2.idempotency_key(TENANT_A, obs["source_id"], obs["source_record_id"])
    obs.update(changes)
    return obs


class _Server:
    def __init__(self, app: ApiRuntimeApp, **kwargs) -> None:
        self.httpd = serve_api(app, **kwargs)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def raw(self, request: bytes, *, wait: float = 10.0) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=wait) as sock:
            sock.sendall(request)
            chunks = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    return b"".join(chunks)
                chunks.append(chunk)

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _status_and_body(reply: bytes) -> tuple[int, bytes]:
    head, _, body = reply.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), body


# 1. Content-Length that is not a number

@pytest.mark.parametrize("value", [b"abc", b"-5", b"1e3", b"0x10"])
def test_bad_content_length_answers_400_problem(runtime, value: bytes) -> None:
    server = _Server(runtime["app"])
    try:
        reply = server.raw(
            b"POST " + CONSENTS.encode() + b" HTTP/1.1\r\nHost: x\r\nX-Request-Id: " + REQ_ID.encode()
            + b"\r\nContent-Length: " + value + b"\r\n\r\n"
        )
    finally:
        server.close()
    status, body = _status_and_body(reply)
    assert status == 400
    doc = json.loads(body)
    assert doc["code"] == "UAD_REQ_INVALID_FORMAT"
    assert doc["request_id"] == REQ_ID


# 2. A body shorter than Content-Length must not hold a thread forever

def test_handler_has_a_finite_default_timeout() -> None:
    assert ApiHttpHandler.timeout == http_server.DEFAULT_REQUEST_TIMEOUT_SECONDS
    assert 0 < ApiHttpHandler.timeout <= 120


def test_short_body_is_disconnected_after_the_request_timeout(runtime) -> None:
    server = _Server(runtime["app"], request_timeout=0.5)
    try:
        started = time.monotonic()
        reply = server.raw(
            b"POST " + CONSENTS.encode() + b" HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\nab", wait=10.0
        )
        elapsed = time.monotonic() - started
        assert reply == b""
        assert elapsed < 5.0
        ok = server.raw(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        assert _status_and_body(ok)[0] == 200
    finally:
        server.close()


def test_request_timeout_comes_from_the_environment(runtime, monkeypatch) -> None:
    monkeypatch.setenv("UAD_API_REQUEST_TIMEOUT_SECONDS", "7.5")
    httpd = serve_api(runtime["app"])
    try:
        assert httpd.RequestHandlerClass.timeout == 7.5
    finally:
        httpd.server_close()
    for bad in ("0", "-1", "nan", "inf", "soon"):
        monkeypatch.setenv("UAD_API_REQUEST_TIMEOUT_SECONDS", bad)
        with pytest.raises(ValueError):
            serve_api(runtime["app"])
    with pytest.raises(ValueError):
        serve_api(runtime["app"], request_timeout=0)


# 3. Deeply nested JSON

def test_private_route_too_deep_for_the_parser_answers_400(runtime) -> None:
    body = ('{"purpose":' + _nested(100_000) + "}").encode()
    res = runtime["app"].dispatch("POST", CONSENTS, headers=_headers(runtime["user"]), body=body)
    assert res.status == 400
    assert res.json()["code"] == "UAD_REQ_INVALID_FORMAT"


def test_private_route_deeper_than_the_bound_answers_400(runtime) -> None:
    app = _fresh_app(runtime)
    deep = ('{"purpose":"passive_discovery","note":' + _nested(DEPTH_BOUND) + "}").encode()
    res = app.dispatch("POST", CONSENTS, headers=_headers(runtime["user"]), body=deep)
    assert res.status == 400
    assert res.json()["code"] == "UAD_REQ_INVALID_FORMAT"
    shallow = ('{"purpose":"passive_discovery","note":' + _nested(DEPTH_BOUND - 1) + "}").encode()
    res_ok = app.dispatch("POST", CONSENTS, headers=_headers(runtime["user"]), body=shallow)
    assert res_ok.status == 201, res_ok.body


def test_observation_batch_too_deep_for_the_parser_answers_400(runtime) -> None:
    body = (
        '{"batch_version":"1.0.0","batch_id":"' + str(uuid.uuid4()) + '","observations":['
        + _nested(100_000) + "]}"
    ).encode()
    res = _fresh_app(runtime).dispatch(
        "POST", obs_http.ROUTE, headers=_headers(runtime["collector"]), body=body
    )
    assert res.status == 400
    assert res.json()["code"] == "UAD_REQ_INVALID_FORMAT"


@pytest.mark.parametrize("depth", [DEPTH_BOUND, 2_000])
def test_deep_raw_value_is_rejected_per_record(runtime, depth: int) -> None:
    app = _fresh_app(runtime)
    sink = http_server.InMemoryObservationSink()
    app.observations_endpoint.sink = sink
    good = _observation()
    text = json.dumps({"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()),
                       "observations": [good, _observation(raw_value="__DEEP__")]})
    body = text.replace('"__DEEP__"', _nested(depth)).encode()
    res = app.dispatch("POST", obs_http.ROUTE, headers=_headers(runtime["collector"]), body=body)
    assert res.status == 202, res.body
    doc = res.json()
    assert doc["receipt"]["counts"] == {"accepted": 1, "conflict": 0, "duplicate": 0, "rejected": 1}
    assert doc["records"][1]["status"] == "rejected"
    assert doc["records"][1]["errors"] == ["nesting_too_deep"]
    assert sink.count() == 1


def test_endpoint_refuses_unparsable_depth_as_malformed_batch(runtime) -> None:
    endpoint = _fresh_app(runtime).observations_endpoint
    body = (
        '{"batch_version":"1.0.0","batch_id":"' + str(uuid.uuid4()) + '","observations":['
        + _nested(100_000) + "]}"
    ).encode()
    res = endpoint.handle(
        "POST",
        {"Content-Type": "application/json", "Authorization": f"Bearer {runtime['collector']}"},
        body,
    )
    assert res.status == 400
    assert res.body["error"]["code"] == "malformed_batch"


def test_exceeds_json_depth_counts_lists_and_objects() -> None:
    assert not obs_http.exceeds_json_depth({"a": [1, {"b": []}]}, limit=4)
    assert obs_http.exceeds_json_depth({"a": [1, {"b": [[]]}]}, limit=4)
    assert not obs_http.exceeds_json_depth("text", limit=0)
    assert obs_http.exceeds_json_depth(json.loads(_nested(5_000)))
