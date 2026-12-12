"""Contract verification suite for UAD-E12-WP02-T01-ST02 (#874).

Verifies the Observation API contract (``docs/architecture/contracts/e12-02-http-observations.md``)
and parent T01 implementation (``services/ingest/http/observations/observations_endpoint.py``, #854)
against the sibling ST01 synthetic fixture corpus (``tests/fixtures/uad/e12/http/observations/``, #873).

Package-specific invariant enforced:
  Return receipt and per-record status with stable observation IDs;
  reject oversize/mixed tenant input before durable side effects.

100% offline, Python 3.12+ standard library only (with pytest as runner),
synthetic data only, and explicit unexercised-capability reporting.
"""
from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta
import importlib.util
import io
import json
from pathlib import Path
import re
import secrets
import sqlite3
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENDPOINT_PATH = ROOT / "services/ingest/http/observations/observations_endpoint.py"
T01_TEST_PATH = ROOT / "services/ingest/http/observations/test_observations_endpoint.py"
ENVELOPE_V2_PATH = ROOT / "schemas/observations/observation-envelope/observation_envelope.py"
CONTRACT_DOC_PATH = ROOT / "docs/architecture/contracts/e12-02-http-observations.md"
FIXTURE_DIR = ROOT / "tests/fixtures/uad/e12/http/observations"
FIXTURE_PATH = FIXTURE_DIR / "observation-api-cases.json"


def _load_module(name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load spec for {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ep = _load_module("e12_wp02_st02_observations_endpoint", ENDPOINT_PATH)
envelope_v2 = _load_module("e12_wp02_st02_observation_envelope_v2", ENVELOPE_V2_PATH)

from services.api.auth.identity import (  # noqa: E402  (ROOT added to sys.path by ep)
    IdentityRecord,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    sign_identity_token,
)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
T01_TEST_SOURCE: str = T01_TEST_PATH.read_text(encoding="utf-8")
BASE_TIME: datetime = datetime.fromisoformat(FIXTURE["base_time"])
RUNTIME_SIGNING_KEYS: dict[str, bytes] = {"kid-active": secrets.token_bytes(32)}

# Explicit ledger of capabilities named in docs/architecture/contracts/e12-02-http-observations.md
# that are intentionally unexercised in this offline SQLite/WSGI contract verification suite.
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability": "postgresql_user_data_and_durable_outbox_sink",
        "contract_section": "6, 9",
        "reason": "Offline verification targets SqliteObservationSink; live PostgreSQL user_data raw envelope + #904 outbox transaction wiring is deferred open item #1.",
    },
    {
        "capability": "measured_production_batch_and_record_limits",
        "contract_section": "2, 9",
        "reason": "MAX_BATCH_BYTES (1048576) and MAX_RECORDS (500) are provisional constants; production load measurement is deferred open item #2.",
    },
    {
        "capability": "per_credential_and_per_tenant_rate_limiting",
        "contract_section": "9",
        "reason": "Rate limiting belongs to API gateway / runtime layer and is deferred open item #3.",
    },
    {
        "capability": "live_api_gateway_tls_and_request_id_hosting",
        "contract_section": "9",
        "reason": "No live network or TLS termination runs offline; as_wsgi is exercised in-memory only (deferred open item #4).",
    },
)


class SpyingSink:
    """Wraps SqliteObservationSink to prove Steps 1-6 reject without DB lookups or writes."""

    def __init__(self, inner: ep.SqliteObservationSink) -> None:
        self._inner = inner
        self.stored_digests_calls: list[set[str]] = []
        self.persist_calls: list[list[tuple[Any, ...]]] = []

    @property
    def db(self) -> sqlite3.Connection:
        return self._inner.db

    def stored_digests(self, keys: set[str]) -> dict[str, str]:
        self.stored_digests_calls.append(set(keys))
        return self._inner.stored_digests(keys)

    def persist(self, rows: list[tuple[Any, ...]]) -> None:
        self.persist_calls.append(list(rows))
        self._inner.persist(rows)

    def count(self) -> int:
        return self._inner.count()


class TrackingInput:
    """Byte stream wrapper that records read(size) arguments and unread tail."""

    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)
        self.read_sizes: list[int | None] = []
        self.total_bytes = len(data)

    def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        return self._buf.read(size)

    def remaining_bytes(self) -> int:
        return self.total_bytes - self._buf.tell()


def _build_store(*, include_tenant_b_collector: bool = False) -> StubIdentityStore:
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
    if include_tenant_b_collector:
        records["cred-synthetic-tenant-b-01"] = IdentityRecord(
            credential_id="cred-synthetic-tenant-b-01",
            principal_type=PrincipalType.COLLECTOR_SERVICE,
            tenant_id=FIXTURE["names"]["tenant_b"],
            device_id=FIXTURE["names"]["device_b"],
            revoked=False,
        )
    return StubIdentityStore(records)


def _build_endpoint(
    tmp_path: Path,
    limits: dict[str, Any] | None = None,
    *,
    include_tenant_b_collector: bool = False,
    db_name: str = "observations.sqlite",
) -> tuple[ep.ObservationsEndpoint, SpyingSink, StubIdentityStore]:
    store = _build_store(include_tenant_b_collector=include_tenant_b_collector)
    keyring = {
        kid: SigningKeyRecord(
            kid,
            secret,
            BASE_TIME - timedelta(hours=1),
            BASE_TIME + timedelta(hours=24),
        )
        for kid, secret in RUNTIME_SIGNING_KEYS.items()
    }
    resolver = PrincipalResolver(
        expected_issuer=FIXTURE["issuer"],
        expected_audience=FIXTURE["audience"],
        keyring=keyring,
        identity_store=store,
    )
    raw_sink = ep.SqliteObservationSink(str(tmp_path / db_name))
    sink = SpyingSink(raw_sink)
    endpoint = ep.ObservationsEndpoint(resolver, sink, lambda: BASE_TIME, **dict(limits or {}))
    return endpoint, sink, store


def _token_for(profile_name: str) -> str | None:
    if profile_name == "none":
        return None
    if profile_name == "literal_invalid":
        return "synthetic-malformed-bearer-token"
    if profile_name == "collector_tenant_b":
        claims = {
            "principal_type": "collector_service",
            "collector_id": "synthetic-boinc-collector-tenant-b",
            "device_id": FIXTURE["names"]["device_b"],
            "credential_id": "cred-synthetic-tenant-b-01",
            "collector_type": "boinc",
            "tenant_id": FIXTURE["names"]["tenant_b"],
            "scopes": ["ingest:write"],
            "iat": int((BASE_TIME - timedelta(seconds=60)).timestamp()),
            "exp": int((BASE_TIME + timedelta(seconds=600)).timestamp()),
            "iss": FIXTURE["issuer"],
            "aud": FIXTURE["audience"],
        }
        return sign_identity_token(claims, kid="kid-active", secret=RUNTIME_SIGNING_KEYS["kid-active"])

    profile = FIXTURE["identities"][profile_name]
    claims = dict(profile["claims"])
    iat_offset = claims.pop("iat_offset")
    exp_offset = claims.pop("exp_offset")
    claims["iss"] = FIXTURE["issuer"]
    claims["aud"] = FIXTURE["audience"]
    claims["iat"] = int((BASE_TIME + timedelta(seconds=iat_offset)).timestamp())
    claims["exp"] = int((BASE_TIME + timedelta(seconds=exp_offset)).timestamp())
    kid = profile["kid"]
    return sign_identity_token(claims, kid=kid, secret=RUNTIME_SIGNING_KEYS[kid])


def _resolve_envelope(item: Any) -> Any:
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


def _resolve_batch(batch_spec: dict[str, Any]) -> bytes:
    resolved = dict(batch_spec)
    resolved["observations"] = [_resolve_envelope(item) for item in batch_spec["observations"]]
    return json.dumps(resolved).encode("utf-8")


def _resolve_body(request: dict[str, Any]) -> bytes:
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


def _apply_setup(endpoint: ep.ObservationsEndpoint, sink: SpyingSink, store: StubIdentityStore, setup_steps: list[dict[str, Any]]) -> None:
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
            sink.db.execute(
                "CREATE TRIGGER synthetic_abort_insert BEFORE INSERT ON accepted_observations "
                f"WHEN NEW.collector_observation_id LIKE '{pattern}' "
                "BEGIN SELECT RAISE(ABORT, 'synthetic-abort'); END"
            )
            with pytest.raises(Exception, match="synthetic-abort"):
                endpoint.handle("POST", headers, _resolve_batch(step["batch"]))
            assert sink.count() == step["expect_sink_count_after_failure"]
            sink.db.execute("DROP TRIGGER synthetic_abort_insert")
        else:
            raise AssertionError(f"Unknown setup op: {op}")


def _dispatch_request(endpoint: ep.ObservationsEndpoint, request: dict[str, Any], *, use_wsgi: bool) -> ep.Response:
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
    captured: dict[str, Any] = {}
    chunks = app(environ, lambda status, resp_hdrs: captured.update(status=status, headers=dict(resp_hdrs)))
    assert captured["headers"]["Content-Type"] == "application/json"
    raw_resp = b"".join(chunks)
    assert int(captured["headers"]["Content-Length"]) == len(raw_resp)
    status_code = int(captured["status"].split(" ", 1)[0])
    return ep.Response(status_code, json.loads(raw_resp.decode("utf-8")))


def _make_envelope(
    *,
    base_key: str = "rec_01_inline_cpu",
    tenant_id: str | None = None,
    device_id: str | None = None,
    source_record_id: str | None = None,
    observation_id: str | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    env = copy.deepcopy(FIXTURE["envelopes"][base_key])
    if tenant_id is not None:
        env["tenant_id"] = tenant_id
    if device_id is not None:
        env["device_id"] = device_id
    if source_record_id is not None:
        env["source_record_id"] = source_record_id
    if observation_id is not None:
        env["observation_id"] = observation_id
    env["idempotency_key"] = envelope_v2.idempotency_key(
        env["tenant_id"],
        env["source_id"],
        env["source_record_id"],
    )
    env.update(overrides)
    return env


def _post_json(
    endpoint: ep.ObservationsEndpoint,
    observations: list[Any],
    *,
    auth_profile: str = "collector_active",
    batch_id: str | None = None,
    batch_version: str = "1.0.0",
) -> ep.Response:
    token = _token_for(auth_profile)
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    payload = json.dumps(
        {
            "batch_version": batch_version,
            "batch_id": batch_id or FIXTURE["names"]["batch_id_01"],
            "observations": observations,
        }
    ).encode("utf-8")
    return endpoint.handle("POST", headers, payload)


def _assert_case_outcome(endpoint: ep.ObservationsEndpoint, sink: SpyingSink, case: dict[str, Any], response: ep.Response) -> None:
    expect = case["expect"]
    assert response.status == expect["http_status"], f"{case['name']}: {response.body}"

    if expect["http_status"] != 202:
        assert response.body["error"]["code"] == expect["error_code"]
        serialized = response.json()
        for forbidden in expect.get("forbid_substrings", []):
            assert forbidden not in serialized
        if case.get("negative_control") and "setup" not in case:
            assert sink.persist_calls == [], f"{case['name']} must not persist"
            assert sink.stored_digests_calls == [], f"{case['name']} must not query sink before rejection"
    else:
        receipt = response.body["receipt"]
        uuid.UUID(receipt["receipt_id"])
        parsed_received = datetime.fromisoformat(receipt["received_at"])
        assert parsed_received.tzinfo is not None

        for key, expected_val in expect.get("receipt", {}).items():
            assert receipt[key] == expected_val

        actual_records = response.body["records"]
        assert len(actual_records) == len(expect["records"])
        computed_counts = {
            s: sum(1 for rec in actual_records if rec["status"] == s)
            for s in ("accepted", "duplicate", "conflict", "rejected")
        }
        assert receipt["counts"] == computed_counts

        resolved_envs = [
            _resolve_envelope(item) for item in case["request"]["batch"]["observations"]
        ]
        for expected_rec in expect["records"]:
            idx = expected_rec["index"]
            actual = actual_records[idx]
            assert actual["index"] == idx
            assert actual["status"] == expected_rec["status"]
            if actual["status"] == "rejected":
                assert actual["observation_id"] is None
            else:
                expected_oid = str(
                    uuid.uuid5(
                        ep.OBSERVATION_ID_NAMESPACE,
                        resolved_envs[idx]["idempotency_key"],
                    )
                )
                assert actual["observation_id"] == expected_oid
            if "observation_id" in expected_rec:
                assert actual["observation_id"] == expected_rec["observation_id"]
            if "collector_observation_id" in expected_rec:
                assert actual["collector_observation_id"] == expected_rec["collector_observation_id"]
            if "errors" in expected_rec:
                assert actual["errors"] == expected_rec["errors"]
            for substr in expected_rec.get("errors_contain", []):
                assert any(substr in err for err in actual["errors"]), (substr, actual["errors"])

    assert sink.count() == expect["sink_count"]

    if "stored_source_namespace" in expect:
        rows = sink.db.execute(
            "SELECT tenant_id, device_id, source_namespace FROM accepted_observations"
        ).fetchall()
        assert rows
        for tenant_id, device_id, source_ns in rows:
            assert tenant_id == expect["stored_tenant_id"]
            assert device_id == expect["stored_device_id"]
            assert source_ns == expect["stored_source_namespace"]

    if "stored_logical_processors" in expect:
        row = sink.db.execute("SELECT envelope_json FROM accepted_observations LIMIT 1").fetchone()
        assert row is not None
        assert json.loads(row[0])["normalized_value"]["logical_processors"] == expect["stored_logical_processors"]


def verify_observation_api_contract(work_dir: Path) -> dict[str, Any]:
    """Run the ST01 fixture corpus and return a structured verification report."""
    positive_cases = 0
    negative_controls = 0
    executed_names: list[str] = []

    for idx, case in enumerate(FIXTURE["cases"]):
        case_dir = work_dir / f"case_{idx:02d}"
        case_dir.mkdir(parents=True, exist_ok=True)
        endpoint, sink, store = _build_endpoint(case_dir, case.get("endpoint_limits"))
        if "setup" in case:
            _apply_setup(endpoint, sink, store, case["setup"])
        response = _dispatch_request(endpoint, case["request"], use_wsgi=bool(case.get("wsgi", False)))
        _assert_case_outcome(endpoint, sink, case, response)
        executed_names.append(case["name"])
        if case["negative_control"]:
            negative_controls += 1
        else:
            positive_cases += 1

    return {
        "contract": FIXTURE["contract"],
        "contract_version": FIXTURE["contract_version"],
        "route": ep.ROUTE,
        "st01_cases_executed": len(executed_names),
        "positive_cases": positive_cases,
        "negative_controls": negative_controls,
        "invariants_verified": [
            "receipt_and_per_record_status_with_stable_uuidv5_observation_ids",
            "steps_1_to_6_reject_before_any_durable_side_effect_or_sink_read",
            "oversize_bytes_and_record_count_rejected_before_persistence",
            "mixed_tenant_and_device_mismatch_rejected_whole_before_persistence",
            "tenant_device_and_source_namespace_derived_from_credential",
            "passive_only_control_keys_rejected_per_record",
            "single_transaction_sqlite_wal_full_sync_rollback_atomicity",
        ],
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


# --- 1. Contract alignment, traceability & stdlib-only checks ----------------


def test_contract_doc_limits_route_and_traceability_match_t01() -> None:
    assert f"Contract version: `{FIXTURE['contract_version']}`" in CONTRACT_DOC
    assert f"`POST {ep.ROUTE}`" in CONTRACT_DOC
    assert f"`{ep.MAX_BATCH_BYTES}`" in CONTRACT_DOC
    assert f"`{ep.MAX_RECORDS}`" in CONTRACT_DOC
    assert "64 KiB" in CONTRACT_DOC
    assert "16 MiB" in CONTRACT_DOC
    assert "UUIDv5" in CONTRACT_DOC
    assert "WAL" in CONTRACT_DOC and "synchronous = FULL" in CONTRACT_DOC
    for ref in ("#251", "#853", "#854", "#856", "#904", "#913"):
        assert ref in CONTRACT_DOC

    # Every test named in Section 8 Acceptance traceability must exist in T01 tests.
    tree = ast.parse(T01_TEST_SOURCE)
    t01_test_funcs = {
        node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    }
    referenced = set(re.findall(r"`(test_[a-z0-9_]+)`", CONTRACT_DOC))
    assert referenced, "Expected Section 8 traceability test names in contract doc"
    missing = referenced - t01_test_funcs
    assert not missing, f"Contract doc references missing T01 tests: {sorted(missing)}"

    # Every passive-only control key from #856 must be documented and enforced.
    for key in sorted(ep.CONTROL_KEYS):
        assert f"`{key}`" in CONTRACT_DOC


def test_parent_t01_module_is_stdlib_only_and_no_contracts_init() -> None:
    assert not (ROOT / "tests/contracts/__init__.py").exists()

    tree = ast.parse(ENDPOINT_PATH.read_text(encoding="utf-8"))
    allowed_internal = {"services.api.auth.identity"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)

    for mod_name in imported:
        top = mod_name.split(".")[0]
        assert top in sys.stdlib_module_names or mod_name in allowed_internal, f"Non-stdlib import: {mod_name}"


# --- 2. ST01 fixture corpus completeness & architectural constraints ---------


def test_st01_fixture_corpus_and_architectural_constraints() -> None:
    json_files = sorted(FIXTURE_DIR.glob("*.json"))
    assert json_files == [FIXTURE_PATH]
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["contract"] == "uad.e12.http.observations"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E12-WP02-T01-ST01"
    assert FIXTURE["issue"] == 873
    assert FIXTURE["parent_issue"] == 854
    assert FIXTURE["route"] == ep.ROUTE
    assert "synthetic" in FIXTURE["note"].lower()

    cases = FIXTURE["cases"]
    assert len(cases) == len({c["name"] for c in cases})
    categories = {c["category"] for c in cases}
    required_categories = ("batch_limits", "duplicate_retry", "malformed_envelope", "tenant_derived_context")
    assert set(required_categories) | {"receipt_and_status", "http_protocol"} <= categories
    for cat in required_categories:
        assert any(c["category"] == cat and c["negative_control"] for c in cases), cat
    assert any(not c["negative_control"] for c in cases)

    # Architectural constraints: passive discovery opt-in separation, explicit unverified catalog fields,
    # and source payload lineage preserved.
    for name, env in FIXTURE["envelopes"].items():
        assert env["consent"]["purpose"] == "passive_discovery", name
        assert env["catalog_id"] is None, name
        assert env["match_confidence"] is None, name
        assert env["source_id"] and env["source_record_id"], name
        assert ("raw_value" in env) ^ ("raw_ref" in env), name
        assert envelope_v2.validate(env) == [], name


# --- 3. Full execution of ST01 fixture cases against T01 endpoint ------------


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["name"] for c in FIXTURE["cases"]])
def test_st01_fixture_case_against_t01_endpoint(tmp_path: Path, case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    endpoint, sink, store = _build_endpoint(tmp_path, case.get("endpoint_limits"))
    if "setup" in case:
        _apply_setup(endpoint, sink, store, case["setup"])

    response = _dispatch_request(endpoint, case["request"], use_wsgi=bool(case.get("wsgi", False)))
    _assert_case_outcome(endpoint, sink, case, response)


@pytest.mark.parametrize(
    "case_name",
    [
        "accepted-mixed-valid-and-rejected-record",
        "reject-oversized-non-json-body-before-parse",
        "reject-mixed-tenant-batch-writes-nothing",
        "reject-wsgi-unknown-route",
    ],
)
def test_st01_fixture_cases_via_wsgi_adapter(tmp_path: Path, case_name: str) -> None:
    case = copy.deepcopy(next(c for c in FIXTURE["cases"] if c["name"] == case_name))
    endpoint, sink, _ = _build_endpoint(tmp_path, case.get("endpoint_limits"))
    response = _dispatch_request(endpoint, case["request"], use_wsgi=True)
    _assert_case_outcome(endpoint, sink, case, response)


# --- 4. Package-specific invariant deep verification -------------------------


def test_invariant_steps_1_to_6_precedence_and_zero_side_effects(tmp_path: Path) -> None:
    endpoint, sink, _ = _build_endpoint(tmp_path, {"max_batch_bytes": 4096, "max_records": 2})

    # Step 2 precedes Step 3: unauthenticated + oversized non-JSON fails at Step 2 (401).
    r_unauth = endpoint.handle("POST", {"Content-Type": "application/json"}, b"\xff" * 5000)
    assert (r_unauth.status, r_unauth.body["error"]["code"]) == (401, "UAD_AUTH_UNAUTHENTICATED")

    # Step 3 precedes Step 4: authenticated + oversized malformed JSON fails at Step 3 (413).
    auth_headers = {"Content-Type": "application/json", "Authorization": f"Bearer {_token_for('collector_active')}"}
    r_bytes = endpoint.handle("POST", auth_headers, b"{not-json" + b" " * 5000)
    assert (r_bytes.status, r_bytes.body["error"]["code"]) == (413, "batch_too_large")

    # Step 5 precedes Step 6: 3 records (> max_records=2) where record 2 is foreign tenant fails at Step 5 (413).
    foreign = _make_envelope(
        tenant_id=FIXTURE["names"]["tenant_b"],
        source_record_id="synthetic-precedence-foreign",
        observation_id="00000000-0000-4000-9000-000000000501",
    )
    r_count = _post_json(
        endpoint,
        [_make_envelope(source_record_id="synthetic-p-1"), _make_envelope(source_record_id="synthetic-p-2"), foreign],
    )
    assert (r_count.status, r_count.body["error"]["code"]) == (413, "too_many_records")

    # Step 6 precedes Step 7 & Step 8: valid prefix + malformed record + trailing foreign tenant refuses WHOLE batch.
    malformed = _make_envelope(source_record_id="synthetic-p-bad")
    del malformed["clock"]
    endpoint2, sink2, _ = _build_endpoint(tmp_path, db_name="step6.sqlite")
    r_mixed = _post_json(
        endpoint2,
        [_make_envelope(source_record_id="synthetic-p-ok"), malformed, foreign],
    )
    assert (r_mixed.status, r_mixed.body["error"]["code"]) == (403, "mixed_tenant")
    assert sink2.stored_digests_calls == []
    assert sink2.persist_calls == []
    assert sink2.count() == 0

    # Trailing foreign device after valid record also refuses the whole batch before any DB read/write.
    foreign_dev = _make_envelope(
        device_id=FIXTURE["names"]["device_b"],
        source_record_id="synthetic-p-foreign-dev",
    )
    r_dev = _post_json(endpoint2, [_make_envelope(source_record_id="synthetic-p-ok-2"), foreign_dev])
    assert (r_dev.status, r_dev.body["error"]["code"]) == (403, "device_mismatch")
    assert sink2.stored_digests_calls == []
    assert sink2.persist_calls == []
    assert sink2.count() == 0
    assert sink.stored_digests_calls == []
    assert sink.persist_calls == []
    assert sink.count() == 0


def test_invariant_boundary_limits_exact_thresholds_and_wsgi_read_cap(tmp_path: Path) -> None:
    # Exact max_batch_bytes passes; max_batch_bytes + 1 fails before JSON parsing.
    valid_payload = _resolve_batch(
        {
            "batch_version": "1.0.0",
            "batch_id": FIXTURE["names"]["batch_id_01"],
            "observations": [{"$ref_envelope": "rec_01_inline_cpu"}],
        }
    )
    exact_limit = len(valid_payload)
    endpoint, sink, _ = _build_endpoint(tmp_path, {"max_batch_bytes": exact_limit}, db_name="exact_bytes.sqlite")
    auth_headers = {"Content-Type": "application/json", "Authorization": f"Bearer {_token_for('collector_active')}"}

    ok_resp = endpoint.handle("POST", auth_headers, valid_payload)
    assert ok_resp.status == 202 and sink.count() == 1

    over_resp = endpoint.handle("POST", auth_headers, valid_payload + b" ")
    assert (over_resp.status, over_resp.body["error"]["code"]) == (413, "batch_too_large")

    # Invalid / negative Content-Length rejected at Step 3 before reading/parsing body.
    for bad_cl in ("not-a-number", "-1"):
        cl_resp = endpoint.handle("POST", {**auth_headers, "Content-Length": bad_cl}, valid_payload)
        assert (cl_resp.status, cl_resp.body["error"]["code"]) == (413, "batch_too_large")
    assert sink.count() == 1

    # WSGI adapter reads at most max_batch_bytes + 1 bytes from socket stream.
    endpoint_wsgi, sink_wsgi, _ = _build_endpoint(tmp_path, {"max_batch_bytes": 512}, db_name="wsgi_cap.sqlite")
    app = ep.as_wsgi(endpoint_wsgi)
    stream = TrackingInput(b"{" + b"x" * 5000 + b"}")
    captured: dict[str, str] = {}
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": ep.ROUTE,
        "CONTENT_TYPE": "application/json",
        "HTTP_AUTHORIZATION": f"Bearer {_token_for('collector_active')}",
        "wsgi.input": stream,
    }
    raw = b"".join(app(environ, lambda status, _hdrs: captured.update(status=status)))
    assert captured["status"].startswith("413 ")
    assert json.loads(raw.decode("utf-8"))["error"]["code"] == "batch_too_large"
    assert stream.read_sizes == [513]
    assert stream.remaining_bytes() == stream.total_bytes - 513
    assert sink_wsgi.count() == 0

    # Exact 64 KiB inline raw_value vs 65537 bytes, and exact 16 MiB raw_ref vs 16777217 bytes.
    endpoint_rec, sink_rec, _ = _build_endpoint(tmp_path, db_name="rec_limits.sqlite")
    base_raw = '{"label":"Example Synthetic CPU","pad":""}'
    pad_exact = envelope_v2.MAX_INLINE_RAW_BYTES - len(base_raw.encode("utf-8"))
    raw_ok = _make_envelope(
        source_record_id="synthetic-raw-64k-ok",
        observation_id="00000000-0000-4000-9000-000000000601",
        raw_value={"label": "Example Synthetic CPU", "pad": "x" * pad_exact},
    )
    raw_over = _make_envelope(
        source_record_id="synthetic-raw-64k-over",
        observation_id="00000000-0000-4000-9000-000000000602",
        raw_value={"label": "Example Synthetic CPU", "pad": "x" * (pad_exact + 1)},
    )
    ref_ok = _make_envelope(
        base_key="rec_02_raw_ref_untimed",
        source_record_id="synthetic-ref-16m-ok",
        observation_id="00000000-0000-4000-9000-000000000603",
        raw_ref={
            "digest": "sha256:" + "a" * 64,
            "size_bytes": envelope_v2.MAX_RAW_REF_BYTES,
            "media_type": "application/json",
            "location": "raw-store://synthetic/alpha/obs-16m-ok",
        },
    )
    ref_over = _make_envelope(
        base_key="rec_02_raw_ref_untimed",
        source_record_id="synthetic-ref-16m-over",
        observation_id="00000000-0000-4000-9000-000000000604",
        raw_ref={
            "digest": "sha256:" + "b" * 64,
            "size_bytes": envelope_v2.MAX_RAW_REF_BYTES + 1,
            "media_type": "application/json",
            "location": "raw-store://synthetic/alpha/obs-16m-over",
        },
    )
    resp = _post_json(endpoint_rec, [raw_ok, raw_over, ref_ok, ref_over])
    assert resp.status == 202
    assert [r["status"] for r in resp.body["records"]] == ["accepted", "rejected", "accepted", "rejected"]
    assert resp.body["records"][1]["errors"] == ["raw_inline_too_large"]
    assert any("raw_ref.size_bytes: above" in err for err in resp.body["records"][3]["errors"])
    assert sink_rec.count() == 2


def test_invariant_stable_observation_ids_and_cross_tenant_isolation(tmp_path: Path) -> None:
    endpoint, sink, _ = _build_endpoint(tmp_path, include_tenant_b_collector=True)

    env_a = _make_envelope(
        tenant_id=FIXTURE["names"]["tenant_a"],
        device_id=FIXTURE["names"]["device_a"],
        source_record_id="synthetic-shared-source-record-01",
        observation_id="00000000-0000-4000-9000-000000000701",
    )
    env_b = _make_envelope(
        tenant_id=FIXTURE["names"]["tenant_b"],
        device_id=FIXTURE["names"]["device_b"],
        source_record_id="synthetic-shared-source-record-01",
        observation_id="00000000-0000-4000-9000-000000000701",
    )
    assert env_a["idempotency_key"] != env_b["idempotency_key"]

    resp_a = _post_json(endpoint, [env_a], auth_profile="collector_active")
    resp_b = _post_json(endpoint, [env_b], auth_profile="collector_tenant_b")
    assert resp_a.status == 202 and resp_b.status == 202
    assert resp_a.body["records"][0]["status"] == "accepted"
    assert resp_b.body["records"][0]["status"] == "accepted"

    oid_a = resp_a.body["records"][0]["observation_id"]
    oid_b = resp_b.body["records"][0]["observation_id"]
    assert oid_a != oid_b
    assert oid_a == ep.stable_observation_id(env_a["idempotency_key"])
    assert oid_b == ep.stable_observation_id(env_b["idempotency_key"])
    assert sink.count() == 2

    # Retry with new non-content metadata (collector observation_id, ingested_at, collector_version, quality)
    # remains duplicate with identical observation_id.
    retry_a = copy.deepcopy(env_a)
    retry_a["observation_id"] = "00000000-0000-4000-9000-000000000799"
    retry_a["ingested_at"] = "2026-06-01T12:04:00Z"  # later ingest, inside the store bound (now + 5 min)
    retry_a["collector_version"] = "fixture-2.0"
    retry_a["quality"] = {"state": "observed", "reasons": []}
    resp_retry = _post_json(endpoint, [retry_a], auth_profile="collector_active")
    assert resp_retry.body["records"][0]["status"] == "duplicate"
    assert resp_retry.body["records"][0]["observation_id"] == oid_a
    assert resp_retry.body["records"][0]["collector_observation_id"] == retry_a["observation_id"]
    assert sink.count() == 2

    # Changing observed_at for the same source record yields conflict and preserves original stored record.
    conflict_a = copy.deepcopy(env_a)
    conflict_a["observation_id"] = "00000000-0000-4000-9000-000000000798"
    conflict_a["observed_at"] = "2026-06-01T11:58:05Z"
    resp_conflict = _post_json(endpoint, [conflict_a], auth_profile="collector_active")
    assert resp_conflict.body["records"][0]["status"] == "conflict"
    assert resp_conflict.body["records"][0]["observation_id"] == oid_a
    assert sink.count() == 2


def test_invariant_sqlite_wal_full_sync_and_atomic_batch_rollback(tmp_path: Path) -> None:
    endpoint, sink, _ = _build_endpoint(tmp_path)

    journal_mode = sink.db.execute("PRAGMA journal_mode").fetchone()[0]
    synchronous = sink.db.execute("PRAGMA synchronous").fetchone()[0]
    assert str(journal_mode).lower() == "wal"
    assert int(synchronous) == 2  # FULL

    rec1 = _make_envelope(source_record_id="synthetic-atomic-1", observation_id="00000000-0000-4000-9000-000000000801")
    first = _post_json(endpoint, [rec1])
    assert first.status == 202 and sink.count() == 1

    # Duplicate idempotency_key insert at SQLite level must fail with IntegrityError (UNIQUE constraint).
    existing_row = sink.db.execute("SELECT * FROM accepted_observations LIMIT 1").fetchone()
    assert existing_row is not None
    with pytest.raises(sqlite3.IntegrityError):
        sink.persist([("00000000-0000-4000-8000-999999999999", *existing_row[1:])])
    assert sink.count() == 1

    # Mixed outcome batch [new, duplicate, conflict, rejected]: persist receives only the 1 new row.
    sink.persist_calls.clear()
    rec2 = _make_envelope(source_record_id="synthetic-atomic-2", observation_id="00000000-0000-4000-9000-000000000802")
    conflict_rec1 = copy.deepcopy(rec1)
    conflict_rec1["observation_id"] = "00000000-0000-4000-9000-000000000803"
    conflict_rec1["raw_value"] = {"label": "Example Synthetic CPU A Modified", "logical_cpus": 12}
    rejected_rec = _make_envelope(source_record_id="synthetic-atomic-bad", observed_at=None)
    mixed = _post_json(endpoint, [rec2, rec1, conflict_rec1, rejected_rec])
    assert mixed.status == 202
    assert mixed.body["receipt"]["counts"] == {"accepted": 1, "duplicate": 1, "conflict": 1, "rejected": 1}
    assert [r["status"] for r in mixed.body["records"]] == ["accepted", "duplicate", "conflict", "rejected"]
    assert len(sink.persist_calls) == 1 and len(sink.persist_calls[0]) == 1
    assert sink.count() == 2


@pytest.mark.parametrize("control_key", sorted(ep.CONTROL_KEYS))
def test_invariant_passive_only_blocks_all_control_keys_at_any_depth(tmp_path: Path, control_key: str) -> None:
    endpoint, sink, _ = _build_endpoint(tmp_path)
    raw_nested = _make_envelope(
        source_record_id=f"synthetic-ctrl-raw-{control_key}",
        observation_id="00000000-0000-4000-9000-000000000901",
        raw_value={"label": "Example Synthetic CPU", "items": [{control_key: "synthetic"}]},
    )
    norm_nested = _make_envelope(
        source_record_id=f"synthetic-ctrl-norm-{control_key}",
        observation_id="00000000-0000-4000-9000-000000000902",
        normalized_value={"kind": "cpu", "meta": {control_key: True}},
    )
    resp = _post_json(endpoint, [raw_nested, norm_nested])
    assert resp.status == 202
    assert resp.body["receipt"]["counts"] == {"accepted": 0, "duplicate": 0, "conflict": 0, "rejected": 2}
    for rec in resp.body["records"]:
        assert rec["status"] == "rejected"
        assert rec["observation_id"] is None
        assert any(control_key in err and err.startswith("passive_only:") for err in rec["errors"])
    assert sink.count() == 0


def test_invariant_negative_control_mutation_detects_regressions(tmp_path: Path) -> None:
    """Confirm _assert_case_outcome fails if a broken endpoint violates the contract invariant."""
    case = copy.deepcopy(next(c for c in FIXTURE["cases"] if c["name"] == "reject-mixed-tenant-batch-writes-nothing"))
    endpoint, sink, _ = _build_endpoint(tmp_path)

    # Simulate a broken endpoint that mistakenly returned 202 instead of 403 mixed_tenant.
    broken_resp = ep.Response(
        202,
        {
            "receipt": {
                "receipt_id": str(uuid.uuid4()),
                "batch_id": FIXTURE["names"]["batch_id_01"],
                "batch_version": "1.0.0",
                "tenant_id": FIXTURE["names"]["tenant_a"],
                "device_id": FIXTURE["names"]["device_a"],
                "received_at": BASE_TIME.isoformat(),
                "counts": {"accepted": 1, "duplicate": 0, "conflict": 0, "rejected": 0},
            },
            "records": [],
        },
    )
    with pytest.raises(AssertionError):
        _assert_case_outcome(endpoint, sink, case, broken_resp)


# --- 5. Explicit check output & unexercised capability reporting -------------


def test_verification_report_and_unexercised_capabilities(tmp_path: Path) -> None:
    report = verify_observation_api_contract(tmp_path)

    assert report["contract"] == "uad.e12.http.observations"
    assert report["contract_version"] == "1.0.0"
    assert report["route"] == "/v1/observations:batch"
    assert report["st01_cases_executed"] == len(FIXTURE["cases"])
    assert report["positive_cases"] >= 2
    assert report["negative_controls"] >= 20
    assert report["positive_cases"] + report["negative_controls"] == len(FIXTURE["cases"])
    assert len(report["invariants_verified"]) == 7

    # All Section 9 open items in docs/architecture/contracts/e12-02-http-observations.md
    # must be explicitly represented in unexercised_capabilities.
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    summary_text = " ".join(entry["reason"].lower() + " " + entry["capability"].lower() for entry in unexercised)
    for required_topic in ("postgresql", "outbox", "1048576", "rate", "tls"):
        assert required_topic in summary_text, required_topic
