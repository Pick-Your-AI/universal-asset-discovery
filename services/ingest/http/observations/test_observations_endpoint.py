"""Tests for the observation batch endpoint. Synthetic data only.

Required by #854: batch limits, duplicate retry, malformed envelope and
tenant-derived context. Credentials are real signed tokens from the #913
resolver; envelopes come from the #251 fixture, re-keyed to the credential's
tenant and device.
"""
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "observations_endpoint.py"
_spec = importlib.util.spec_from_file_location("observations_endpoint", MODULE)
ep = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ep)

from services.api.auth.identity import (  # noqa: E402  (ROOT is on sys.path via the module)
    IdentityRecord, PrincipalResolver, PrincipalType, SigningKeyRecord, StubIdentityStore, sign_identity_token)

ROOT = ep.ROOT
AUTH = json.loads((ROOT / "services/api/auth/identity/fixtures.json").read_text())
V2 = json.loads((ROOT / "tests/fixtures/planning/e02/envelope.json").read_text())
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
SECRET = b"synthetic-active-signing-key-32b"
TENANT = AUTH["tenants"]["tenant_a"]
OTHER_TENANT = AUTH["tenants"]["tenant_b"]
DEVICE = AUTH["devices"]["device_a"]
OTHER_DEVICE = AUTH["devices"]["device_b"]
BATCH_ID = "00000000-0000-4000-8000-0000000b0001"


def resolver():
    keyring = {"kid-active": SigningKeyRecord("kid-active", SECRET, NOW - timedelta(hours=1), NOW + timedelta(hours=24))}
    store = StubIdentityStore({
        "cred-synthetic-01": IdentityRecord("cred-synthetic-01", PrincipalType.COLLECTOR_SERVICE, TENANT, device_id=DEVICE),
        "sess-synthetic-01": IdentityRecord("sess-synthetic-01", PrincipalType.INTERACTIVE_USER, TENANT,
                                            subject_id="synthetic-user-01"),
    })
    return PrincipalResolver(expected_issuer=AUTH["issuer"], expected_audience=AUTH["audience"],
                             keyring=keyring, identity_store=store)


def token(base, **changes):
    claims = {**base, "iss": AUTH["issuer"], "aud": AUTH["audience"],
              "iat": int(NOW.timestamp()) - 60, "exp": int(NOW.timestamp()) + 600, **changes}
    return sign_identity_token(claims, kid="kid-active", secret=SECRET)


COLLECTOR = token(AUTH["collector_credential"])


def record(n, **changes):
    env = copy.deepcopy(V2["cases"][0]["envelope"])
    env.update(tenant_id=TENANT, device_id=DEVICE, source_record_id=f"synthetic-record-{n}",
               observation_id=f"00000000-0000-4000-9000-{n:012d}")
    env["idempotency_key"] = ep.envelope_v2.idempotency_key(TENANT, env["source_id"], env["source_record_id"])
    env.update(changes)
    return env


def body(records, **changes):
    return json.dumps({"batch_version": "1.0.0", "batch_id": BATCH_ID, "observations": records, **changes}).encode()


def endpoint(tmp_path, **kwargs):
    return ep.ObservationsEndpoint(resolver(), ep.SqliteObservationSink(str(tmp_path / "obs.sqlite")),
                                   lambda: NOW, **kwargs)


def post(e, payload, auth=COLLECTOR, **headers):
    h = {"Content-Type": "application/json", "Authorization": f"Bearer {auth}", **headers}
    return e.handle("POST", h, payload)


# --- receipt, per-record status, stable observation IDs ---------------------------
def test_receipt_and_per_record_status_with_stable_ids(tmp_path):
    e = endpoint(tmp_path)
    bad = record(3, observed_at=None)  # clock says synchronized: #251 rule missing_time_needs_clock_missing
    r = post(e, body([record(1), record(2), bad]))
    assert r.status == 202
    receipt, records = r.body["receipt"], r.body["records"]
    assert receipt["counts"] == {"accepted": 2, "duplicate": 0, "conflict": 0, "rejected": 1}
    assert (receipt["tenant_id"], receipt["device_id"], receipt["batch_id"]) == (TENANT, DEVICE, BATCH_ID)
    assert [x["status"] for x in records] == ["accepted", "accepted", "rejected"]
    assert records[0]["observation_id"] == ep.stable_observation_id(record(1)["idempotency_key"])
    assert records[2]["observation_id"] is None and records[2]["errors"] == ["missing_time_needs_clock_missing"]
    stored = e.sink.db.execute("SELECT observation_id, tenant_id, device_id, source_namespace, "
                               "collector_observation_id FROM accepted_observations ORDER BY 5").fetchall()
    assert stored == [(records[0]["observation_id"], TENANT, DEVICE, "boinc", record(1)["observation_id"]),
                      (records[1]["observation_id"], TENANT, DEVICE, "boinc", record(2)["observation_id"])]


def test_ingested_at_outside_store_bounds_is_rejected_per_record(tmp_path):
    e = endpoint(tmp_path)
    # Stand-in for the user_data trigger uad_inv_check_ingested_at (migration 0012):
    # one row outside the bounds would abort the whole batch transaction.
    e.sink.db.execute("CREATE TRIGGER ingested_at_bounds BEFORE INSERT ON accepted_observations "
                      "WHEN json_extract(NEW.envelope_json, '$.ingested_at') > '2026-06-01T12:05:00Z' "
                      "OR json_extract(NEW.envelope_json, '$.ingested_at') < '2020-01-01T00:00:00Z' "
                      "BEGIN SELECT RAISE(ABORT, 'ingested_at out of bounds'); END")
    at_limit = record(2, ingested_at="2026-06-01T12:05:00Z")             # NOW + 5 minutes: allowed
    ahead = record(3, ingested_at="2026-06-01T12:10:00Z")                # collector clock 10 minutes fast
    too_old = record(4, observed_at="2019-12-31T23:00:00Z", ingested_at="2019-12-31T23:59:59Z")
    for attempt in range(2):                                            # the retry gets the same answer
        r = post(e, body([record(1), at_limit, ahead, too_old]))
        assert r.status == 202
        statuses = r.body["records"]
        assert [x["status"] for x in statuses] == (
            ["accepted", "accepted", "rejected", "rejected"] if attempt == 0
            else ["duplicate", "duplicate", "rejected", "rejected"])
        assert statuses[2]["errors"] == statuses[3]["errors"] == ["ingested_at_out_of_bounds"]
        assert statuses[2]["observation_id"] is None
        assert e.sink.count() == 2


# --- duplicate retry -----------------------------------------------------------------
def test_duplicate_retry_returns_the_same_observation_ids_and_writes_nothing(tmp_path):
    e = endpoint(tmp_path)
    first = post(e, body([record(1), record(2)]))
    retry_record = record(1, observation_id="00000000-0000-4000-9000-0000000000ff",  # new collector id
                          ingested_at="2026-01-01T00:05:00Z")                      # new ingest time
    retry = post(e, body([retry_record, record(2)]))
    assert [x["status"] for x in retry.body["records"]] == ["duplicate", "duplicate"]
    assert [x["observation_id"] for x in retry.body["records"]] == [x["observation_id"] for x in first.body["records"]]
    assert e.sink.count() == 2


def test_duplicate_inside_one_batch_and_conflicting_content(tmp_path):
    e = endpoint(tmp_path)
    changed = record(1, normalized_value={"kind": "cpu", "product_display": "Example CPU A", "logical_processors": 16})
    r = post(e, body([record(1), record(1), changed]))
    assert [x["status"] for x in r.body["records"]] == ["accepted", "duplicate", "conflict"]
    assert len({x["observation_id"] for x in r.body["records"]}) == 1
    later = post(e, body([changed]))
    assert later.body["records"][0]["status"] == "conflict" and e.sink.count() == 1  # never overwritten


def test_crash_during_the_batch_transaction_then_retry(tmp_path):
    script = textwrap.dedent(f"""
        import importlib.util, os
        spec = importlib.util.spec_from_file_location("e", {str(MODULE)!r})
        e = importlib.util.module_from_spec(spec); spec.loader.exec_module(e)
        sink = e.SqliteObservationSink({str(tmp_path / "obs.sqlite")!r})
        sink.db.execute("BEGIN IMMEDIATE")
        sink.db.execute("INSERT INTO accepted_observations VALUES ('x', 't', 'd', 'n', 'k', 'c', 'o', 'b', '{{}}', 'r')")
        os._exit(9)  # dies inside the transaction, before COMMIT
    """)
    assert subprocess.run([sys.executable, "-B", "-c", script], timeout=60).returncode == 9
    e = endpoint(tmp_path)
    assert e.sink.count() == 0
    r = post(e, body([record(1)]))
    assert r.body["records"][0]["status"] == "accepted" and e.sink.count() == 1


def test_failed_write_returns_no_receipt_and_keeps_nothing(tmp_path):
    e = endpoint(tmp_path)
    e.sink.db.execute("CREATE TRIGGER fail_second BEFORE INSERT ON accepted_observations "
                      "WHEN NEW.collector_observation_id LIKE '%000000000002' BEGIN SELECT RAISE(ABORT, 'synthetic'); END")
    with pytest.raises(Exception, match="synthetic"):
        post(e, body([record(1), record(2)]))
    assert e.sink.count() == 0  # the first row was rolled back with the second


# --- batch limits: refused before any durable side effect -------------------------------
def test_oversized_batch_is_refused_before_parsing_and_writes_nothing(tmp_path):
    e = endpoint(tmp_path, max_batch_bytes=2048)
    r = post(e, b"{" + b" " * 3000 + b"}")
    assert r.status == 413 and r.body["error"]["code"] == "batch_too_large"
    r = post(e, body([record(1)]), **{"Content-Length": "999999"})
    assert r.status == 413
    r = post(e, b"\xff" * 2049)  # not even JSON: the size check runs first
    assert r.status == 413
    assert e.sink.count() == 0


def test_too_many_records_and_empty_batch(tmp_path):
    e = endpoint(tmp_path, max_records=3)
    r = post(e, body([record(n) for n in range(4)]))
    assert (r.status, r.body["error"]["code"]) == (413, "too_many_records")
    r = post(e, body([]))
    assert (r.status, r.body["error"]["code"]) == (400, "empty_batch")
    assert post(e, body([record(n) for n in range(3)])).status == 202
    assert e.sink.count() == 3


# --- tenant-derived context -------------------------------------------------------------
def test_mixed_tenant_batch_is_refused_whole_and_writes_nothing(tmp_path):
    e = endpoint(tmp_path)
    foreign = record(9, tenant_id=OTHER_TENANT)
    foreign["idempotency_key"] = ep.envelope_v2.idempotency_key(OTHER_TENANT, foreign["source_id"],
                                                                foreign["source_record_id"])
    r = post(e, body([record(1), record(2), foreign]))
    assert (r.status, r.body["error"]["code"]) == (403, "mixed_tenant")
    assert e.sink.count() == 0


def test_foreign_device_is_refused_whole(tmp_path):
    e = endpoint(tmp_path)
    r = post(e, body([record(1), record(2, device_id=OTHER_DEVICE)]))
    assert (r.status, r.body["error"]["code"]) == (403, "device_mismatch") and e.sink.count() == 0


def test_tenant_comes_from_the_credential_not_the_body(tmp_path):
    e = endpoint(tmp_path)
    other_cred = token(AUTH["collector_credential"], tenant_id=OTHER_TENANT)  # store says tenant A
    r = post(e, body([record(1)]), auth=other_cred)
    assert r.status == 401 and e.sink.count() == 0
    r = post(e, body([record(1)]))
    assert r.body["receipt"]["tenant_id"] == TENANT


@pytest.mark.parametrize("auth, status", [
    (None, 401),
    ("not-a-token", 401),
    (token(AUTH["collector_credential"], scopes=["devices:write"]), 403),  # missing ingest:write
    (token(AUTH["interactive_session"]), 403),                            # a user session, not a collector
    (token(AUTH["collector_credential"], iat=int(NOW.timestamp()) - 7200, exp=int(NOW.timestamp()) - 3600), 401),
])
def test_credential_refusals_write_nothing(tmp_path, auth, status):
    e = endpoint(tmp_path)
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {auth}"
    r = e.handle("POST", headers, body([record(1)]))
    assert r.status == status and e.sink.count() == 0
    assert "audit" not in r.json() and "cred-synthetic" not in r.json()  # no internal detail leaks


# --- malformed envelope and malformed batch ------------------------------------------------
@pytest.mark.parametrize("payload, code", [
    (b"not json", "malformed_batch"),
    (b"[]", "malformed_batch"),
    (json.dumps({"observations": []}).encode(), "malformed_batch"),
    (body([], extra=1), "malformed_batch"),
    (body([{}], batch_id="nope"), "malformed_batch"),
    (body([{}], batch_version="2.0.0"), "unsupported_batch_version"),
])
def test_malformed_batch_is_refused_whole(tmp_path, payload, code):
    e = endpoint(tmp_path)
    r = post(e, payload)
    assert r.status == 400 and r.body["error"]["code"] == code and e.sink.count() == 0


def test_malformed_envelopes_are_rejected_per_record(tmp_path):
    e = endpoint(tmp_path)
    missing = record(2)
    del missing["clock"]
    wrong_key = record(3, idempotency_key=record(4)["idempotency_key"])
    workload = record(5, raw_value={"label": "Example CPU A", "attach_project": "synthetic"})
    r = post(e, body([record(1), "not an object", missing, wrong_key, workload]))
    statuses = r.body["records"]
    assert [x["status"] for x in statuses] == ["accepted", "rejected", "rejected", "rejected", "rejected"]
    assert statuses[1]["errors"] == ["malformed_envelope"]
    assert any("clock" in err for err in statuses[2]["errors"])
    assert statuses[3]["errors"] == ["idempotency_key_mismatch"]
    assert any(err.startswith("passive_only") for err in statuses[4]["errors"])
    assert e.sink.count() == 1


@pytest.mark.parametrize("method, content_type, status", [("GET", "application/json", 405), ("POST", "text/plain", 415)])
def test_method_and_media_type(tmp_path, method, content_type, status):
    e = endpoint(tmp_path)
    r = e.handle(method, {"Content-Type": content_type, "Authorization": f"Bearer {COLLECTOR}"}, body([record(1)]))
    assert r.status == status and e.sink.count() == 0


# --- WSGI adapter ---------------------------------------------------------------------------
def test_wsgi_adapter(tmp_path):
    e = endpoint(tmp_path)
    app = ep.as_wsgi(e)
    payload = body([record(1)])
    seen = {}
    environ = {"REQUEST_METHOD": "POST", "PATH_INFO": ep.ROUTE, "CONTENT_TYPE": "application/json",
               "CONTENT_LENGTH": str(len(payload)), "HTTP_AUTHORIZATION": f"Bearer {COLLECTOR}",
               "wsgi.input": io.BytesIO(payload)}
    out = json.loads(b"".join(app(environ, lambda status, headers: seen.update(status=status))))
    assert seen["status"] == "202 Accepted" and out["records"][0]["status"] == "accepted"
    environ["PATH_INFO"] = "/elsewhere"
    app(environ, lambda status, headers: seen.update(status=status))
    assert seen["status"] == "404 Not Found"


def test_contract_states_limits_and_dependencies():
    contract = (ROOT / "docs/architecture/contracts/e12-02-http-observations.md").read_text()
    assert f"`{ep.MAX_BATCH_BYTES}`" in contract and f"`{ep.MAX_RECORDS}`" in contract
    assert ep.ROUTE in contract
    for issue in ("#251", "#853", "#913"):
        assert issue in contract
