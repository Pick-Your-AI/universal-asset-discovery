"""Contract fixture tests for UAD-E12-WP02-T01-ST01 (#873).

Exercises every synthetic fixture case and negative control in
``tests/fixtures/uad/e12/http/observations/`` against the parent T01 module
``services/ingest/http/observations/observations_endpoint.py`` (#854).

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only;
signing keys are generated at runtime via ``secrets.token_bytes``.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta
import importlib.util
import io
import json
from pathlib import Path
import secrets
import sys
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENDPOINT_PATH = ROOT / "services/ingest/http/observations/observations_endpoint.py"
FIXTURE_DIR = ROOT / "tests/fixtures/uad/e12/http/observations"
FIXTURE_PATH = FIXTURE_DIR / "observation-api-cases.json"


def _load_endpoint_module():
    spec = importlib.util.spec_from_file_location("e12_wp02_t01_observations_endpoint", ENDPOINT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ep = _load_endpoint_module()

from services.api.auth.identity import (  # noqa: E402  (ROOT added to sys.path by ep)
    IdentityRecord,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    sign_identity_token,
)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
BASE_TIME = datetime.fromisoformat(FIXTURE["base_time"])
RUNTIME_KEYS = {"kid-active": secrets.token_bytes(32)}


def _build_store() -> StubIdentityStore:
    records: dict[str, IdentityRecord] = {}
    for profile in FIXTURE["identities"].values():
        rec = profile.get("record")
        if not rec:
            continue
        records[rec["credential_id"]] = IdentityRecord(
            credential_id=rec["credential_id"],
            principal_type=PrincipalType(rec["principal_type"]),
            tenant_id=rec["tenant_id"],
            revoked=bool(rec.get("revoked", False)),
            subject_id=rec.get("subject_id"),
            device_id=rec.get("device_id"),
        )
    return StubIdentityStore(records)


def _build_endpoint(tmp_path: Path, limits: dict | None = None):
    store = _build_store()
    keyring = {
        kid: SigningKeyRecord(kid, secret, BASE_TIME - timedelta(hours=1), BASE_TIME + timedelta(hours=24))
        for kid, secret in RUNTIME_KEYS.items()
    }
    resolver = PrincipalResolver(
        expected_issuer=FIXTURE["issuer"],
        expected_audience=FIXTURE["audience"],
        keyring=keyring,
        identity_store=store,
    )
    sink = ep.SqliteObservationSink(str(tmp_path / "observations.sqlite"))
    kwargs = dict(limits or {})
    endpoint = ep.ObservationsEndpoint(resolver, sink, lambda: BASE_TIME, **kwargs)
    return endpoint, store


def _token_for(profile_name: str) -> str | None:
    if profile_name == "none":
        return None
    if profile_name == "literal_invalid":
        return "synthetic-malformed-bearer-token"
    profile = FIXTURE["identities"][profile_name]
    claims = dict(profile["claims"])
    iat_offset = claims.pop("iat_offset")
    exp_offset = claims.pop("exp_offset")
    claims["iss"] = FIXTURE["issuer"]
    claims["aud"] = FIXTURE["audience"]
    claims["iat"] = int((BASE_TIME + timedelta(seconds=iat_offset)).timestamp())
    claims["exp"] = int((BASE_TIME + timedelta(seconds=exp_offset)).timestamp())
    kid = profile["kid"]
    return sign_identity_token(claims, kid=kid, secret=RUNTIME_KEYS[kid])


def _resolve_envelope(item):
    if not isinstance(item, dict) or "$ref_envelope" not in item:
        return copy.deepcopy(item)
    env = copy.deepcopy(FIXTURE["envelopes"][item["$ref_envelope"]])
    for key in item.get("remove", []):
        env.pop(key, None)
    for key, value in item.get("overrides", {}).items():
        env[key] = copy.deepcopy(value)
    if "raw_value_padding_bytes" in item:
        env["raw_value"] = {
            "label": "Example Synthetic Oversized CPU",
            "padding": "x" * item["raw_value_padding_bytes"],
        }
    return env


def _resolve_batch(batch_spec: dict) -> bytes:
    resolved = dict(batch_spec)
    resolved["observations"] = [_resolve_envelope(item) for item in batch_spec["observations"]]
    return json.dumps(resolved).encode("utf-8")


def _resolve_body(request: dict) -> bytes:
    if "raw_body_spec" in request:
        spec = request["raw_body_spec"]
        kind = spec["kind"]
        if kind == "repeat_byte":
            return bytes.fromhex(spec["byte_hex"]) * spec["count"]
        if kind == "padded_braces":
            return b"{" + b" " * spec["spaces"] + b"}"
        if kind == "utf8":
            return spec["text"].encode("utf-8")
        if kind == "json":
            return json.dumps(spec["value"]).encode("utf-8")
        raise AssertionError(f"Unknown raw_body_spec kind: {kind}")
    return _resolve_batch(request["batch"])


def _apply_setup(endpoint, store: StubIdentityStore, setup_steps: list[dict]) -> None:
    active_token = _token_for("collector_active")
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {active_token}"}
    for step in setup_steps:
        op = step["op"]
        if op == "post_batch":
            resp = endpoint.handle("POST", headers, _resolve_batch(step["batch"]))
            assert resp.status == 202, f"setup post_batch failed: {resp.body}"
        elif op == "revoke_credential":
            store.revoke(step["credential_id"])
        elif op == "failed_batch_trigger":
            pattern = step["trigger_match_collector_id"]
            endpoint.sink.db.execute(
                "CREATE TRIGGER synthetic_abort_insert BEFORE INSERT ON accepted_observations "
                f"WHEN NEW.collector_observation_id LIKE '{pattern}' "
                "BEGIN SELECT RAISE(ABORT, 'synthetic-abort'); END"
            )
            with pytest.raises(Exception, match="synthetic-abort"):
                endpoint.handle("POST", headers, _resolve_batch(step["batch"]))
            assert endpoint.sink.count() == step["expect_sink_count_after_failure"]
            endpoint.sink.db.execute("DROP TRIGGER synthetic_abort_insert")
        else:
            raise AssertionError(f"Unknown setup op: {op}")


def _dispatch_request(endpoint, request: dict, *, use_wsgi: bool):
    headers = {"Content-Type": request["content_type"]}
    token = _token_for(request["auth_profile"])
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(request.get("extra_headers", {}))
    payload = _resolve_body(request)

    if not use_wsgi:
        return endpoint.handle(request["method"], headers, payload)

    app = ep.as_wsgi(endpoint)
    environ = {
        "REQUEST_METHOD": request["method"],
        "PATH_INFO": request["path"],
        "CONTENT_TYPE": request["content_type"],
        "CONTENT_LENGTH": headers.get("Content-Length", str(len(payload))),
        "wsgi.input": io.BytesIO(payload),
    }
    if "Authorization" in headers:
        environ["HTTP_AUTHORIZATION"] = headers["Authorization"]
    captured: dict[str, str] = {}
    chunks = app(environ, lambda status, _hdrs: captured.update(status=status))
    status_code = int(captured["status"].split(" ", 1)[0])
    body = json.loads(b"".join(chunks).decode("utf-8"))
    return ep.Response(status_code, body)


def test_fixture_directory_and_coverage_metadata() -> None:
    json_files = sorted(FIXTURE_DIR.glob("*.json"))
    assert json_files == [FIXTURE_PATH]
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["contract"] == "uad.e12.http.observations"
    assert FIXTURE["route"] == ep.ROUTE
    assert not (ROOT / "tests/contracts/__init__.py").exists()

    cases = FIXTURE["cases"]
    assert len(cases) == len({c["name"] for c in cases})
    categories = {c["category"] for c in cases}
    assert {"batch_limits", "duplicate_retry", "malformed_envelope", "tenant_derived_context"} <= categories
    for required_cat in ("batch_limits", "duplicate_retry", "malformed_envelope", "tenant_derived_context"):
        assert any(c["category"] == required_cat and c["negative_control"] for c in cases), required_cat

    for env in FIXTURE["envelopes"].values():
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["name"] for c in FIXTURE["cases"]])
def test_observation_api_fixture_case(tmp_path: Path, case: dict) -> None:
    assert case["synthetic"] is True
    endpoint, store = _build_endpoint(tmp_path, case.get("endpoint_limits"))
    if "setup" in case:
        _apply_setup(endpoint, store, case["setup"])

    response = _dispatch_request(endpoint, case["request"], use_wsgi=bool(case.get("wsgi", False)))
    expect = case["expect"]
    assert response.status == expect["http_status"]

    if expect["http_status"] != 202:
        assert response.body["error"]["code"] == expect["error_code"]
        serialized = response.json()
        for forbidden in expect.get("forbid_substrings", []):
            assert forbidden not in serialized
    else:
        receipt = response.body["receipt"]
        uuid.UUID(receipt["receipt_id"])
        for key, expected_val in expect.get("receipt", {}).items():
            assert receipt[key] == expected_val

        actual_records = response.body["records"]
        assert len(actual_records) == len(expect["records"])
        for expected_rec in expect["records"]:
            actual = actual_records[expected_rec["index"]]
            assert actual["status"] == expected_rec["status"]
            if "observation_id" in expected_rec:
                assert actual["observation_id"] == expected_rec["observation_id"]
            if "collector_observation_id" in expected_rec:
                assert actual["collector_observation_id"] == expected_rec["collector_observation_id"]
            if "errors" in expected_rec:
                assert actual["errors"] == expected_rec["errors"]
            for substr in expected_rec.get("errors_contain", []):
                assert any(substr in err for err in actual["errors"]), (substr, actual["errors"])

    assert endpoint.sink.count() == expect["sink_count"]

    if "stored_source_namespace" in expect:
        rows = endpoint.sink.db.execute(
            "SELECT tenant_id, device_id, source_namespace FROM accepted_observations"
        ).fetchall()
        assert rows
        for tenant_id, device_id, source_ns in rows:
            assert tenant_id == expect["stored_tenant_id"]
            assert device_id == expect["stored_device_id"]
            assert source_ns == expect["stored_source_namespace"]

    if "stored_logical_processors" in expect:
        row = endpoint.sink.db.execute("SELECT envelope_json FROM accepted_observations LIMIT 1").fetchone()
        assert row is not None
        stored_env = json.loads(row[0])
        assert stored_env["normalized_value"]["logical_processors"] == expect["stored_logical_processors"]


def test_wsgi_adapter_accepts_fixture_batch(tmp_path: Path) -> None:
    endpoint, _ = _build_endpoint(tmp_path)
    accepted_case = copy.deepcopy(FIXTURE["cases"][0])
    response = _dispatch_request(endpoint, accepted_case["request"], use_wsgi=True)
    assert response.status == 202
    assert response.body["receipt"]["counts"] == accepted_case["expect"]["receipt"]["counts"]
    assert endpoint.sink.count() == accepted_case["expect"]["sink_count"]
