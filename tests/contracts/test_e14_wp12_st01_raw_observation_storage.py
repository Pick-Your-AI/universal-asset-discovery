"""Offline contract tests for UAD-E14-WP12-T01-ST01 (#1063).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e14/raw/observations/`` against the parent T01 module
(``database/raw_observations/raw_observations.py``) and DDL
(``raw_observations.sql`` / ``raw_observations_rollback.sql``), covering
byte-roundtrip, digest/AAD tamper detection, revoked grant/key/cross-tenant
reads, oversized envelope rejection, intake allowlist validation, and redaction
lifecycle hooks.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "raw_observations"
MODULE_PATH = T01_DIR / "raw_observations.py"
SQL_PATH = T01_DIR / "raw_observations.sql"
ROLLBACK_PATH = T01_DIR / "raw_observations_rollback.sql"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-12-raw-observations.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "raw" / "observations"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_t01_module(name: str = "raw_observations_st01_1063"):
    """Load parent T01 module with sys.modules registered before exec_module."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ro = _load_t01_module()
FORWARD_SQL = SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

KEY_CFG = CASES_DATA["synthetic_key_material"]
SYNTHETIC_KEY_ID: str = KEY_CFG["key_id"]
SYNTHETIC_KEY_BYTES = bytes(range(KEY_CFG["byte_range_len"]))


class SyntheticObjectBlobStore:
    """In-memory object_store BlobStore double per contract section 8."""

    backend = "object_store"

    def __init__(self, prefix: str = "object://synthetic-raw-observations/") -> None:
        self.prefix = prefix
        self.objects: dict[str, bytes] = {}

    def put(self, envelope_id: str, data: bytes) -> str:
        uri = f"{self.prefix}{envelope_id}.enc"
        self.objects[uri] = bytes(data)
        return uri

    def get(self, locator: str) -> bytes:
        return self.objects[locator]

    def delete(self, locator: str) -> None:
        self.objects.pop(locator, None)


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _binding(raw: dict[str, Any]):
    return ro.SourceBinding(
        tenant_id=raw["tenant_id"],
        device_id=raw["device_id"],
        source_id=raw["source_id"],
        source_record_id=raw["source_record_id"],
        observed_at=_ts(raw["observed_at"]),
        ingested_at=_ts(raw["ingested_at"]),
        collector_version=raw["collector_version"],
        schema_version=raw["schema_version"],
    )


def _grant(name: str):
    g = CASES_DATA["grants"][name]
    return ro.ReadGrant(g["grant_id"], g["tenant_id"], g["purpose"])


def _payload_bytes(spec: dict[str, Any], b64_key: str = "payload_base64", text_key: str = "payload_text") -> bytes:
    if b64_key in spec:
        return base64.b64decode(spec[b64_key])
    if "repeat_byte_hex" in spec:
        return bytes.fromhex(spec["repeat_byte_hex"]) * spec["payload_size"]
    return spec[text_key].encode("utf-8")


def _new_store(backend: str = "postgres_inline", max_payload_bytes: int | None = None):
    cipher = ro.InsecureTestCipher({SYNTHETIC_KEY_ID: SYNTHETIC_KEY_BYTES})
    blobs = ro.InlineBlobStore() if backend == "postgres_inline" else SyntheticObjectBlobStore()
    allowlists = {sid: frozenset(keys) for sid, keys in CASES_DATA["allowlists"].items()}
    kwargs: dict[str, Any] = {}
    if max_payload_bytes is not None:
        kwargs["max_payload_bytes"] = max_payload_bytes
    return ro.RawObservationStore(cipher, SYNTHETIC_KEY_ID, blobs, allowlists, **kwargs)


def _error_class(name: str) -> type[BaseException]:
    mapping: dict[str, type[BaseException]] = {
        "IntegrityError": ro.IntegrityError,
        "AccessDenied": ro.AccessDenied,
        "KeyRevoked": ro.KeyRevoked,
        "Redacted": ro.Redacted,
        "PayloadTooLarge": ro.PayloadTooLarge,
        "IntakeRejected": ro.IntakeRejected,
        "ValueError": ValueError,
    }
    assert name in mapping, f"Unknown expected error class {name!r}"
    return mapping[name]


def _sql_invariants(forward_sql: str, rollback_sql: str) -> list[str]:
    """Check static SQL/rollback contract rules from e14-12-raw-observations.md."""
    failures: list[str] = []
    if "ALTER TABLE user_data.raw_observations FORCE ROW LEVEL SECURITY;" not in forward_sql:
        failures.append("force_rls: missing FORCE ROW LEVEL SECURITY on user_data.raw_observations")
    if "BEFORE UPDATE OR DELETE ON user_data.raw_observations" not in forward_sql:
        failures.append("append_only_trigger: missing BEFORE UPDATE OR DELETE trigger")
    if "BEFORE TRUNCATE ON user_data.raw_observations" not in forward_sql:
        failures.append("truncate_trigger: missing BEFORE TRUNCATE trigger")
    expected_bound = f"payload_size integer NOT NULL CHECK (payload_size BETWEEN 1 AND {ro.MAX_PAYLOAD_BYTES})"
    if expected_bound not in forward_sql:
        failures.append("payload_bound_parity: SQL payload_size CHECK diverges from MAX_PAYLOAD_BYTES")
    if "SECURITY DEFINER" not in forward_sql or "payload_sha256 char(64)" not in forward_sql:
        failures.append("redaction_and_digest: missing SECURITY DEFINER or payload_sha256 char(64)")
    if re.search(r"GRANT\s+[^;]*\b(UPDATE|DELETE|ALL)\b", forward_sql):
        failures.append("no_mutation_grants: unexpected UPDATE/DELETE/ALL grant")
    if re.search(r"\b(raw_value|plaintext|payload)\s+(jsonb|text|bytea)", forward_sql):
        failures.append("no_plaintext_columns: plaintext payload column found in DDL")
    if re.findall(r"CREATE SCHEMA[^;]*;", forward_sql) != ["CREATE SCHEMA IF NOT EXISTS user_data;"]:
        failures.append("schema_scope: DDL must create only user_data schema")
    for role in ("uad_raw_writer", "uad_raw_reader", "uad_raw_redactor"):
        if f"'{role}'" not in forward_sql:
            failures.append(f"forward_roles: missing role {role}")
        if f"'{role}'" not in rollback_sql:
            failures.append(f"rollback_roles: missing role {role} in rollback")
    if "DROP TABLE IF EXISTS user_data.raw_observations;" not in rollback_sql:
        failures.append("rollback_table: missing DROP TABLE user_data.raw_observations")
    return failures


def test_fixture_metadata_and_required_coverage() -> None:
    assert README_PATH.is_file()
    readme = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E14-WP12-T01-ST01" in readme
    assert "synthetic" in readme.lower()

    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["issue"] == 1063
        assert doc["work_item"] == "UAD-E14-WP12-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E14-WP12-T01"
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    case_categories = {c["category"] for c in CASES}
    control_categories = {c["category"] for c in CONTROLS}
    assert "byte_roundtrip" in case_categories
    assert {"digest_tamper", "revoked_read", "oversized_envelope"} <= control_categories
    assert "1.0.0" in CONTRACT_DOC
    assert not (ROOT / "db").exists()
    assert _sql_invariants(FORWARD_SQL, ROLLBACK_SQL) == []


def test_fixtures_preserve_expected_sizes_and_digests() -> None:
    for case in CASES:
        records = case.get("records") or [case]
        for rec in records:
            payload = _payload_bytes(rec)
            assert len(payload) == rec["payload_size"], case["name"]
            assert hashlib.sha256(payload).hexdigest() == rec["payload_sha256"], case["name"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_raw_observation_fixture_cases(case: dict[str, Any]) -> None:
    expect = case["expect"]
    assert expect["ok"] is True

    store = _new_store(
        backend=case["storage_backend"],
        max_payload_bytes=case["max_payload_bytes"],
    )
    grant = _grant(case["grant"])

    if case["name"] == "byte-roundtrip-dual-source-separate-envelopes":
        envs = []
        payloads = []
        for rec in case["records"]:
            payload = _payload_bytes(rec)
            env = store.append(_binding(rec["binding"]), payload)
            envs.append(env)
            payloads.append(payload)
        assert len(store.envelopes) == expect["envelope_count"]
        assert (len({e.envelope_id for e in envs}) == len(envs)) is expect["distinct_envelope_ids"]
        for env, payload in zip(envs, payloads):
            assert store.read(env.envelope_id, grant) == payload
        assert len(store.read_log) == expect["read_log_count"]
        return

    binding = _binding(case["binding"])
    payload = _payload_bytes(case)
    env = store.append(binding, payload)

    if case["category"] == "redaction_lifecycle":
        hook_calls: list[tuple[str, str]] = []
        store.redaction_hooks.append(lambda e, reason: hook_calls.append((e.envelope_id, reason)))
        assert (store.read(env.envelope_id, grant) == payload) is expect["pre_redact_byte_identical"]

        redacted = store.redact(env.envelope_id, case["redaction_reason"])
        assert (store.blobs.blobs == {}) is expect["blob_deleted"]
        assert redacted.locator is expect["locator_after_redact"]
        assert redacted.redacted_at is not None
        assert redacted.redaction_reason == case["redaction_reason"]
        assert ((redacted.payload_sha256, redacted.binding) == (env.payload_sha256, env.binding)) is expect[
            "lineage_preserved"
        ]
        assert hook_calls == [(env.envelope_id, case["redaction_reason"])]
        assert len(hook_calls) == expect["hook_call_count"]

        second = store.redact(env.envelope_id, "synthetic second call")
        assert (second is redacted and len(hook_calls) == 1) is expect["idempotent_second_redact"]
        with pytest.raises(_error_class(expect["post_redact_read_error"])):
            store.read(env.envelope_id, grant)
        return

    if case.get("repeat_append"):
        replay = store.append(binding, payload)
        assert (replay is env) is expect["same_envelope_instance"]
        assert len(store.envelopes) == expect["envelope_count"]

    decrypted = store.read(env.envelope_id, grant)
    assert (decrypted == payload) is expect["byte_identical"]

    stored_blob = store.blobs.get(env.locator)
    if "ciphertext_differs_from_plaintext" in expect:
        assert (stored_blob != payload) is expect["ciphertext_differs_from_plaintext"]
    if "payload_size" in expect:
        assert env.payload_size == expect["payload_size"]
    if "payload_sha256" in expect:
        assert env.payload_sha256 == expect["payload_sha256"]
    if "content_type" in expect:
        assert env.content_type == expect["content_type"]
    if "storage_backend" in expect:
        assert env.storage_backend == expect["storage_backend"]
    if "locator_prefix" in expect:
        assert env.locator is not None and env.locator.startswith(expect["locator_prefix"])
    if "read_log_count" in expect:
        assert len(store.read_log) == expect["read_log_count"]
    if expect.get("read_log_excludes_payload"):
        assert all(payload not in repr(entry).encode("utf-8") for entry in store.read_log)


def _apply_tamper(store, env, mutation: dict[str, Any]) -> None:
    target = mutation["target"]
    if target == "envelope":
        field = mutation["field"]
        if field == "payload_sha256":
            store.envelopes[env.envelope_id] = replace(env, payload_sha256=mutation["tampered_sha256"])
        elif field == "nonce":
            mutated = bytearray(env.nonce)
            mutated[0] ^= 1
            store.envelopes[env.envelope_id] = replace(env, nonce=bytes(mutated))
        elif field == "payload_size":
            store.envelopes[env.envelope_id] = replace(env, payload_size=env.payload_size + mutation["delta"])
        else:
            pytest.fail(f"Unsupported envelope tamper field: {field!r}")
    elif target == "binding":
        field = mutation["field"]
        val = _ts(mutation["value"]) if field in ("observed_at", "ingested_at") else mutation["value"]
        store.envelopes[env.envelope_id] = replace(env, binding=replace(env.binding, **{field: val}))
    elif target == "ciphertext":
        blob = bytearray(store.blobs.get(env.locator))
        if mutation["op"] == "xor_byte":
            blob[mutation["index"]] ^= mutation["mask"]
        elif mutation["op"] == "truncate":
            blob = blob[: mutation["length"]]
        else:
            pytest.fail(f"Unsupported ciphertext tamper op: {mutation['op']!r}")
        store.blobs.blobs[env.locator] = bytes(blob)
    else:
        pytest.fail(f"Unsupported tamper target: {target!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_raw_observation_negative_controls(control: dict[str, Any]) -> None:
    expect = control["expect"]
    assert expect["ok"] is False

    base_case = CASES[0]
    base_binding = _binding(base_case["binding"])
    base_payload = _payload_bytes(base_case)
    grant_a = _grant("grant_a")
    kind = control["kind"]

    if kind == "tamper_read":
        store = _new_store()
        env = store.append(base_binding, base_payload)
        _apply_tamper(store, env, control["mutation"])
        with pytest.raises(_error_class(expect["error"])):
            store.read(env.envelope_id, grant_a)
        assert len(store.read_log) == expect["read_log_count"]

    elif kind == "access_control":
        store = _new_store()
        action = control["action"]
        if action == "revoke_key_seal":
            store.cipher.revoke(control["key_id"])
            with pytest.raises(_error_class(expect["error"])):
                store.append(base_binding, base_payload)
            assert len(store.envelopes) == expect["envelope_count"]
            return

        env = store.append(base_binding, base_payload)
        target_grant = _grant(control["grant"])
        if control.get("read_before_revoke"):
            assert store.read(env.envelope_id, target_grant) == base_payload
        if action == "revoke_grant":
            store.revoke_grant(target_grant.grant_id)
        elif action == "revoke_key_read":
            store.cipher.revoke(control["key_id"])
        elif action == "cross_tenant_read":
            pass
        elif action == "read_after_redact":
            store.redact(env.envelope_id, control["redaction_reason"])
        else:
            pytest.fail(f"Unsupported access_control action: {action!r}")

        err_cls = _error_class(expect["error"])
        if expect.get("is_access_denied_subclass"):
            assert issubclass(err_cls, ro.AccessDenied)
        with pytest.raises(err_cls):
            store.read(env.envelope_id, target_grant)
        assert len(store.read_log) == expect["read_log_count"]

    elif kind == "append_rejection":
        store = _new_store(max_payload_bytes=control.get("max_payload_bytes"))
        raw_binding = dict(base_case["binding"])
        raw_binding.update(control.get("binding_override", {}))
        payload = _payload_bytes(control)
        assert len(payload) == control.get("payload_size", len(payload))

        with pytest.raises(_error_class(expect["error"])) as exc_info:
            store.append(_binding(raw_binding), payload, content_type=control["content_type"])
        if "message_contains" in expect:
            assert expect["message_contains"] in str(exc_info.value)
        assert len(store.envelopes) == expect["envelope_count"]

    elif kind == "conflict_append":
        store = _new_store()
        store.append(base_binding, base_payload)
        conflict_payload = base64.b64decode(control["conflict_payload_base64"])
        with pytest.raises(_error_class(expect["error"])) as exc_info:
            store.append(base_binding, conflict_payload)
        assert expect["message_contains"] in str(exc_info.value)
        assert len(store.envelopes) == expect["envelope_count"]

    elif kind == "redact_rejection":
        store = _new_store()
        env = store.append(base_binding, base_payload)
        with pytest.raises(_error_class(expect["error"])) as exc_info:
            store.redact(env.envelope_id, control["redaction_reason"])
        assert expect["message_contains"] in str(exc_info.value)
        assert store.read(env.envelope_id, grant_a) == base_payload

    elif kind == "ddl_mutation":
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        if control["target"] == "forward":
            assert fwd.count(old_snippet) == 1, control["control_id"]
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, control["control_id"]
            rb = rb.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported ddl_mutation target: {control['target']!r}")

        problems = _sql_invariants(fwd, rb)
        assert problems, control["control_id"]
        assert any(p.startswith(expect["invariant"] + ":") for p in problems), (control["control_id"], problems)

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
