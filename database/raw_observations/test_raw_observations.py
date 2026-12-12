"""Tests for raw observation envelopes. Synthetic data only.

Required by #1025: byte-roundtrip, digest tamper, revoked read, oversized
envelope. The live PostgreSQL test runs only when UAD_TEST_PG_CONTAINER (docker
exec psql) or UAD_TEST_PG_DSN (host psql, superuser) is set; otherwise it is
skipped, never reported as passed.
"""
from dataclasses import replace
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
from urllib.parse import urlsplit, urlunsplit

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_spec = importlib.util.spec_from_file_location("raw_observations", HERE / "raw_observations.py")
ro = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ro)

FIXTURE = json.loads((ROOT / "tests/fixtures/observations/dual-source.json").read_text())
BOINC = next(r for r in FIXTURE if r["source_record_id"] == "synthetic-boinc-cpu-observation")
TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
KEY = bytes(range(32))  # synthetic test key


def ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def binding(record=BOINC, tenant=TENANT_A, **changes):
    b = ro.SourceBinding(tenant, record["device_id"], record["source_id"], record["source_record_id"],
                         ts(record["observed_at"]), ts(record["ingested_at"]),
                         record["collector_version"], record["schema_version"])
    return replace(b, **changes)


def store(**kwargs):
    cipher = ro.InsecureTestCipher({"k1": KEY})
    allow = {r["source_id"]: frozenset(r["raw_value"]) for r in FIXTURE}
    return ro.RawObservationStore(cipher, "k1", ro.InlineBlobStore(), allow, **kwargs)


GRANT_A = ro.ReadGrant("grant-a", TENANT_A, "replay")
# Exact bytes with unusual spacing, key order and a non-ASCII character.
PAYLOAD = b'{ "logical_cpus":8,\n  "label" : "Example CPU A \xe2\x80\x93 synthetic" }'


# --- required: byte-roundtrip ---------------------------------------------
@pytest.mark.parametrize("payload", [
    PAYLOAD,
    json.dumps(BOINC["raw_value"]).encode(),
    b'{"label":"' + b"x" * 4000 + b'"}',
])
def test_byte_roundtrip(payload):
    s = store()
    env = s.append(binding(), payload)
    assert s.read(env.envelope_id, GRANT_A) == payload
    assert s.blobs.get(env.locator) != payload  # stored form is ciphertext
    assert env.payload_size == len(payload)


def test_source_time_and_version_are_preserved():
    s = store()
    env = s.append(binding(), PAYLOAD)
    b = env.binding
    assert (b.source_id, b.source_record_id, b.device_id, b.collector_version, b.schema_version) == \
           (BOINC["source_id"], BOINC["source_record_id"], BOINC["device_id"],
            BOINC["collector_version"], BOINC["schema_version"])
    assert b.observed_at == ts(BOINC["observed_at"]) and b.ingested_at == ts(BOINC["ingested_at"])


# --- required: digest tamper ----------------------------------------------
@pytest.mark.parametrize("tamper", ["digest", "ciphertext", "observed_at", "size"])
def test_digest_tamper_is_detected(tamper):
    s = store()
    env = s.append(binding(), PAYLOAD)
    if tamper == "digest":
        s.envelopes[env.envelope_id] = replace(env, payload_sha256="0" * 64)
    elif tamper == "ciphertext":
        blob = bytearray(s.blobs.get(env.locator))
        blob[0] ^= 1
        s.blobs.blobs[env.locator] = bytes(blob)
    elif tamper == "observed_at":
        s.envelopes[env.envelope_id] = replace(env, binding=replace(env.binding, observed_at=ts("2025-01-01T00:00:00Z")))
    else:
        s.envelopes[env.envelope_id] = replace(env, payload_size=env.payload_size + 1)
    with pytest.raises(ro.IntegrityError):
        s.read(env.envelope_id, GRANT_A)
    assert s.read_log == []


# --- required: revoked read -----------------------------------------------
def test_revoked_grant_cannot_read():
    s = store()
    env = s.append(binding(), PAYLOAD)
    assert s.read(env.envelope_id, GRANT_A) == PAYLOAD
    s.revoke_grant(GRANT_A.grant_id)
    with pytest.raises(ro.AccessDenied):
        s.read(env.envelope_id, GRANT_A)
    assert len(s.read_log) == 1


def test_revoked_key_cannot_read_or_seal():
    s = store()
    env = s.append(binding(), PAYLOAD)
    s.cipher.revoke("k1")
    with pytest.raises(ro.KeyRevoked):
        s.read(env.envelope_id, GRANT_A)
    with pytest.raises(ro.KeyRevoked):
        s.append(binding(source_record_id="synthetic-2"), PAYLOAD)


def test_grant_of_another_tenant_cannot_read():
    s = store()
    env = s.append(binding(), PAYLOAD)
    with pytest.raises(ro.AccessDenied):
        s.read(env.envelope_id, ro.ReadGrant("grant-b", TENANT_B, "replay"))


# --- required: oversized envelope -----------------------------------------
def test_oversized_envelope_is_rejected_before_parsing():
    s = store(max_payload_bytes=64)
    with pytest.raises(ro.PayloadTooLarge):
        s.append(binding(), b"\xff" * 65)  # not JSON: the size check must run first
    exact = b'{"label":"' + b"x" * (64 - 12) + b'"}'
    assert len(exact) == 64
    assert s.read(s.append(binding(), exact).envelope_id, GRANT_A) == exact
    assert ro.MAX_PAYLOAD_BYTES == 1_048_576
    with pytest.raises(ro.PayloadTooLarge):
        store().append(binding(), b" " * (ro.MAX_PAYLOAD_BYTES + 1))


# --- intake allowlist, idempotency, redaction -----------------------------
def test_intake_allowlist_rejects_unknown_source_and_extra_keys():
    s = store()
    with pytest.raises(ro.IntakeRejected, match="no intake allowlist"):
        s.append(binding(source_id="00000000-0000-4000-8000-0000000000ff"), PAYLOAD)
    with pytest.raises(ro.IntakeRejected, match="serial_number"):
        s.append(binding(), b'{"label":"Example CPU A","serial_number":"SYNTHETIC-0001"}')
    with pytest.raises(ro.IntakeRejected):
        s.append(binding(), b'["not","an","object"]')
    with pytest.raises(ro.IntakeRejected):
        s.append(binding(), PAYLOAD, content_type="text/plain")
    assert s.envelopes == {}


def test_repeated_source_record_is_idempotent_and_conflicts_are_rejected():
    s = store()
    first = s.append(binding(), PAYLOAD)
    assert s.append(binding(), PAYLOAD) is first
    with pytest.raises(ro.IntakeRejected, match="different content"):
        s.append(binding(), b'{"label":"Example CPU B"}')
    assert len(s.envelopes) == 1


def test_redaction_drops_ciphertext_keeps_lineage_and_calls_hooks():
    s = store()
    calls = []
    s.redaction_hooks.append(lambda env, reason: calls.append((env.envelope_id, reason)))
    env = s.append(binding(), PAYLOAD)
    red = s.redact(env.envelope_id, "retention:raw_data ttl")
    assert calls == [(env.envelope_id, "retention:raw_data ttl")]
    assert s.blobs.blobs == {} and red.locator is None
    assert (red.payload_sha256, red.binding) == (env.payload_sha256, env.binding)
    with pytest.raises(ro.Redacted):
        s.read(env.envelope_id, GRANT_A)
    assert s.redact(env.envelope_id, "again") is red and len(calls) == 1


def test_read_log_holds_no_payload():
    s = store()
    env = s.append(binding(), PAYLOAD)
    s.read(env.envelope_id, GRANT_A)
    assert all(PAYLOAD not in repr(entry).encode() for entry in s.read_log)
    assert s.read_log[0][:3] == (env.envelope_id, "grant-a", "replay")


# --- SQL static checks ----------------------------------------------------
SQL = (HERE / "raw_observations.sql").read_text()
ROLLBACK = (HERE / "raw_observations_rollback.sql").read_text()


def test_sql_static_contract():
    assert "ALTER TABLE user_data.raw_observations FORCE ROW LEVEL SECURITY;" in SQL
    assert "BEFORE UPDATE OR DELETE ON user_data.raw_observations" in SQL
    assert "BEFORE TRUNCATE ON user_data.raw_observations" in SQL
    assert f"payload_size integer NOT NULL CHECK (payload_size BETWEEN 1 AND {ro.MAX_PAYLOAD_BYTES})" in SQL
    assert "payload_sha256 char(64)" in SQL and "SECURITY DEFINER" in SQL
    assert not re.search(r"GRANT\s+[^;]*\b(UPDATE|DELETE|ALL)\b", SQL)
    assert not re.search(r"\b(raw_value|plaintext|payload)\s+(jsonb|text|bytea)", SQL)
    assert re.findall(r"CREATE SCHEMA[^;]*;", SQL) == ["CREATE SCHEMA IF NOT EXISTS user_data;"]
    for name in ("uad_raw_writer", "uad_raw_reader", "uad_raw_redactor"):
        assert f"'{name}'" in SQL and f"'{name}'" in ROLLBACK
    assert "DROP TABLE IF EXISTS user_data.raw_observations;" in ROLLBACK
    assert not (ROOT / "db").exists()


# --- live PostgreSQL --------------------------------------------------------
LIVE = os.environ.get("UAD_TEST_PG_CONTAINER") or os.environ.get("UAD_TEST_PG_DSN")


class Psql:
    def __init__(self, database=None, transaction=True):
        self.database, self.transaction = database, transaction

    def __call__(self, sql, ok=True, **variables):
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        if self.transaction:
            flags.append("--single-transaction")
        for name, value in variables.items():
            flags += ["-v", f"{name}={value}"]
        container = os.environ.get("UAD_TEST_PG_CONTAINER")
        if container:
            cmd = ["docker", "exec", "-i", container, "psql",
                   "-U", os.environ.get("UAD_TEST_PG_USER", "postgres"), "-d", self.database or "postgres"]
        else:
            dsn = os.environ["UAD_TEST_PG_DSN"]
            if self.database and dsn.startswith(("postgres://", "postgresql://")):
                p = urlsplit(dsn)
                dsn = urlunsplit((p.scheme, p.netloc, "/" + self.database, p.query, p.fragment))
            elif self.database:
                dsn = f"{dsn} dbname={self.database}"
            cmd = ["psql", "-d", dsn]
        result = subprocess.run(cmd + flags, input=sql, capture_output=True, text=True, timeout=120)
        assert (result.returncode == 0) == ok, result.stderr or result.stdout
        return result.stdout.strip() if ok else result.stderr


INSERT = """SET LOCAL ROLE uad_raw_writer;
SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null
INSERT INTO user_data.raw_observations (envelope_id, tenant_id, device_id, source_id, source_record_id,
    observed_at, ingested_at, collector_version, schema_version, content_type, payload_size,
    payload_sha256, cipher_suite, key_id, nonce, storage_backend, ciphertext)
VALUES (:'envelope_id', :'tenant', :'device_id', :'source_id', :'source_record_id', :'observed_at',
    :'ingested_at', :'collector_version', :'schema_version', 'application/json', :size, :'sha',
    :'suite', :'key_id', decode(:'nonce', 'hex'), 'postgres_inline', decode(:'ct', 'hex'));"""

READ = """SET LOCAL ROLE uad_raw_reader;
SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null
SELECT encode(nonce, 'hex') || ' ' || coalesce(encode(ciphertext, 'hex'), '-') || ' ' || payload_sha256
  FROM user_data.raw_observations;"""


@pytest.mark.skipif(not LIVE, reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_postgres():
    admin = Psql(transaction=False)  # CREATE/DROP DATABASE cannot run in a transaction
    assert int(admin("SHOW server_version_num;")) >= 160000
    scratch = "uad_raw_" + secrets.token_hex(4)
    admin(f'CREATE DATABASE "{scratch}";')
    db = Psql(scratch)
    try:
        objects = ("SELECT (SELECT count(*) FROM pg_tables WHERE schemaname = 'user_data' "
                   "AND tablename = 'raw_observations') + (SELECT count(*) FROM pg_roles "
                   "WHERE rolname IN ('uad_raw_writer', 'uad_raw_reader', 'uad_raw_redactor'));")
        db(SQL)
        assert db(objects) == "4"
        db(ROLLBACK)
        assert db(objects) == "0"
        db(SQL)
        assert db(objects) == "4"

        s = store()
        env = s.append(binding(), PAYLOAD)
        b = env.binding
        db(INSERT, tenant=TENANT_A, envelope_id=env.envelope_id, device_id=b.device_id,
           source_id=b.source_id, source_record_id=b.source_record_id, observed_at=b.observed_at.isoformat(),
           ingested_at=b.ingested_at.isoformat(), collector_version=b.collector_version,
           schema_version=b.schema_version, size=env.payload_size, sha=env.payload_sha256,
           suite=env.cipher_suite, key_id=env.key_id, nonce=env.nonce.hex(), ct=s.blobs.get(env.locator).hex())

        # Byte-roundtrip through PostgreSQL: decrypt what the reader role gets back.
        nonce_hex, ct_hex, sha = db(READ, tenant=TENANT_A).split()
        back = ro.InlineBlobStore()
        s2 = ro.RawObservationStore(s.cipher, "k1", back, s.allowlists)
        back.put(env.envelope_id, bytes.fromhex(ct_hex))
        s2.envelopes[env.envelope_id] = replace(env, nonce=bytes.fromhex(nonce_hex), payload_sha256=sha)
        assert s2.read(env.envelope_id, GRANT_A) == PAYLOAD
        assert db(READ, tenant=TENANT_B) == ""  # RLS: tenant B sees nothing
        assert db(READ, tenant="") == ""       # no tenant set: nothing

        # Digest tamper: append-only trigger refuses changes, even for a superuser.
        for statement in ("UPDATE user_data.raw_observations SET payload_sha256 = repeat('0', 64);",
                          "DELETE FROM user_data.raw_observations;",
                          "TRUNCATE user_data.raw_observations;"):
            assert "append-only" in db(statement, ok=False)
        assert "append-only" in db("SELECT set_config('uad.raw_redaction', 'allow', true) \\g /dev/null\n"
                                   "UPDATE user_data.raw_observations SET payload_sha256 = repeat('0', 64), "
                                   "ciphertext = NULL, redacted_at = now(), redaction_reason = 'x';", ok=False)

        # Oversized envelope: payload_size above the bound violates the CHECK.
        err = db(INSERT, ok=False, tenant=TENANT_A, envelope_id="00000000-0000-4000-8000-0000000000e1",
                 device_id=b.device_id, source_id=b.source_id, source_record_id="synthetic-oversized",
                 observed_at=b.observed_at.isoformat(), ingested_at=b.ingested_at.isoformat(),
                 collector_version="fixture-1", schema_version="1.0.0", size=ro.MAX_PAYLOAD_BYTES + 1,
                 sha=env.payload_sha256, suite=env.cipher_suite, key_id="k1", nonce="00", ct="00")
        assert "23514" in err

        # Redaction hook: tenant-scoped, keeps digest and metadata.
        redact = ("SET LOCAL ROLE uad_raw_redactor;\n"
                  "SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null\n"
                  "SELECT user_data.redact_raw_observation(:'id', 'synthetic retention test') \\g /dev/null")
        assert "P0002" in db(redact, ok=False, tenant=TENANT_B, id=env.envelope_id)
        db(redact, tenant=TENANT_A, id=env.envelope_id)
        assert db(READ, tenant=TENANT_A) == f"{env.nonce.hex()} - {env.payload_sha256}"

        # Revoked read: once SELECT is revoked, the reader role is refused.
        db("REVOKE SELECT ON user_data.raw_observations FROM uad_raw_reader;")
        assert "42501" in db(READ, ok=False, tenant=TENANT_A)
    finally:
        try:
            db(ROLLBACK)
        finally:
            admin(f'DROP DATABASE IF EXISTS "{scratch}";')


# --- consolidated migration 0005 (the numbered, deployed form) -------------
CONSOLIDATED = ROOT / "database" / "migrations" / "consolidated"
SQL_0005 = (CONSOLIDATED / "0005_expand_raw_and_retention.sql").read_text()
DEVICE_FK = "FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id),"
RAW_STATEMENTS = (
    r"CREATE TABLE user_data\.raw_observations \(.*?\) \);",
    r"CREATE FUNCTION user_data\.raw_observations_append_only\(\).*?END \$\$;",
    r"CREATE TRIGGER raw_observations_append_only.*?;",
    r"CREATE TRIGGER raw_observations_no_truncate.*?;",
    r"CREATE FUNCTION user_data\.redact_raw_observation\(.*?END \$\$;",
    r"REVOKE ALL ON FUNCTION user_data\.redact_raw_observation\(uuid, text\) FROM PUBLIC;",
    r"ALTER TABLE user_data\.raw_observations ENABLE ROW LEVEL SECURITY;",
    r"ALTER TABLE user_data\.raw_observations FORCE ROW LEVEL SECURITY;",
    r"CREATE POLICY tenant_isolation ON user_data\.raw_observations.*?;",
    r"GRANT INSERT ON user_data\.raw_observations TO uad_raw_writer;",
    r"GRANT SELECT ON user_data\.raw_observations TO uad_raw_reader;",
    r"GRANT EXECUTE ON FUNCTION user_data\.redact_raw_observation\(uuid, text\) TO uad_raw_redactor;",
)


def _normalized(sql):
    return " ".join(re.sub(r"--[^\n]*", "", sql).split())


def test_consolidated_0005_matches_standalone_sql():
    """The deployed 0005 raw_observations DDL is the reviewed standalone DDL plus the device FK."""
    standalone, consolidated = _normalized(SQL), _normalized(SQL_0005)
    assert _normalized(DEVICE_FK) in consolidated
    consolidated = consolidated.replace(_normalized(DEVICE_FK) + " ", "")
    for pattern in RAW_STATEMENTS:
        want = re.findall(pattern, standalone, re.S)
        got = re.findall(pattern, consolidated, re.S)
        assert len(want) == 1 and got == want, pattern
    raw_grants = re.findall(r"GRANT\s+[^;]*\braw_observations?\b[^;]*;", consolidated)
    assert raw_grants and not [g for g in raw_grants if re.search(r"\b(UPDATE|DELETE|ALL|TRUNCATE)\b", g)]


def _migration_files():
    files = sorted(p.name for p in CONSOLIDATED.glob("[0-9][0-9][0-9][0-9]_*.sql"))
    assert files[0] == "0000_bootstrap.sql" and "0005_expand_raw_and_retention.sql" in files
    return files


@pytest.mark.skipif(not LIVE, reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_postgres_consolidated_migrations():
    """Required checks against the numbered migration chain, not the standalone SQL."""
    admin = Psql(transaction=False)
    assert int(admin("SHOW server_version_num;")) >= 160000
    scratch = "uad_raw_c_" + secrets.token_hex(4)
    admin(f'CREATE DATABASE "{scratch}";')
    db = Psql(scratch)
    try:
        for name in _migration_files():
            db((CONSOLIDATED / name).read_text())
        s = store()
        env = s.append(binding(), PAYLOAD)
        b = env.binding
        db(f"INSERT INTO user_data.tenants (tenant_id) VALUES ('{TENANT_A}'), ('{TENANT_B}');\n"
           f"INSERT INTO user_data.devices (device_id, tenant_id) VALUES ('{b.device_id}', '{TENANT_A}');")
        row = dict(envelope_id=env.envelope_id, device_id=b.device_id, source_id=b.source_id,
                   source_record_id=b.source_record_id, observed_at=b.observed_at.isoformat(),
                   ingested_at=b.ingested_at.isoformat(), collector_version=b.collector_version,
                   schema_version=b.schema_version, size=env.payload_size, sha=env.payload_sha256,
                   suite=env.cipher_suite, key_id=env.key_id, nonce=env.nonce.hex(),
                   ct=s.blobs.get(env.locator).hex())

        # Tenant lineage: a device of tenant A cannot carry an envelope of tenant B.
        assert "23503" in db(INSERT, ok=False, tenant=TENANT_B, **row)
        db(INSERT, tenant=TENANT_A, **row)

        # Byte-roundtrip through PostgreSQL; RLS hides the row from other sessions.
        nonce_hex, ct_hex, sha = db(READ, tenant=TENANT_A).split()
        assert (nonce_hex, sha) == (env.nonce.hex(), env.payload_sha256)
        back = ro.InlineBlobStore()
        s2 = ro.RawObservationStore(s.cipher, "k1", back, s.allowlists)
        back.put(env.envelope_id, bytes.fromhex(ct_hex))
        s2.envelopes[env.envelope_id] = env
        assert s2.read(env.envelope_id, GRANT_A) == PAYLOAD
        assert db(READ, tenant=TENANT_B) == ""
        assert db(READ, tenant="") == ""

        # Digest tamper: changed ciphertext from the database fails the tag check,
        # and the append-only trigger refuses changes, also for a superuser.
        tampered = bytearray.fromhex(ct_hex)
        tampered[0] ^= 1
        back.put(env.envelope_id, bytes(tampered))
        with pytest.raises(ro.IntegrityError):
            s2.read(env.envelope_id, GRANT_A)
        for statement in ("UPDATE user_data.raw_observations SET payload_sha256 = repeat('0', 64);",
                          "DELETE FROM user_data.raw_observations;",
                          "TRUNCATE user_data.raw_observations;"):
            assert "append-only" in db(statement, ok=False)
        writer_update = ("SET LOCAL ROLE uad_raw_writer;\n"
                         "UPDATE user_data.raw_observations SET payload_sha256 = repeat('0', 64);")
        assert "42501" in db(writer_update, ok=False)

        # Oversized envelope: payload_size above the bound violates the CHECK.
        oversized = dict(row, envelope_id="00000000-0000-4000-8000-0000000000e1",
                         source_record_id="synthetic-oversized", size=ro.MAX_PAYLOAD_BYTES + 1)
        assert "23514" in db(INSERT, ok=False, tenant=TENANT_A, **oversized)

        # Redaction hook: tenant-scoped; ciphertext goes, digest and binding stay.
        redact = ("SET LOCAL ROLE uad_raw_redactor;\n"
                  "SELECT set_config('uad.tenant_id', :'tenant', true) \\g /dev/null\n"
                  "SELECT user_data.redact_raw_observation(:'id', 'synthetic retention test') \\g /dev/null")
        assert "P0002" in db(redact, ok=False, tenant=TENANT_B, id=env.envelope_id)
        db(redact, tenant=TENANT_A, id=env.envelope_id)
        assert db(READ, tenant=TENANT_A) == f"{env.nonce.hex()} - {env.payload_sha256}"
        lineage = db("SELECT source_record_id || ' ' || collector_version || ' ' || schema_version "
                     "|| ' ' || payload_size FROM user_data.raw_observations;")
        assert lineage == f"{b.source_record_id} {b.collector_version} {b.schema_version} {env.payload_size}"

        # Revoked read: once SELECT is revoked, the reader role is refused.
        db("REVOKE SELECT ON user_data.raw_observations FROM uad_raw_reader;")
        assert "42501" in db(READ, ok=False, tenant=TENANT_A)
    finally:
        admin(f'DROP DATABASE IF EXISTS "{scratch}";')
