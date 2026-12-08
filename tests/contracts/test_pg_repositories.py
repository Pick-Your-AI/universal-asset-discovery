"""Offline contract tests for PostgreSQL (psycopg v3) repositories in services/pg/.

Uses a stateful mock psycopg v3 connection double that records transaction
boundaries, SET LOCAL ROLE, transaction-local uad.tenant_id, parameterized SQL,
and transactional rollback, without requiring a live PostgreSQL server or the
psycopg package to be installed.
"""
from __future__ import annotations

import copy
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterator
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from services.api.auth.identity import (  # noqa: E402
    IdentityLookupError,
    IdentityRecord,
    IdentityResolutionError,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    sign_identity_token,
)
from services.api.isolation.tenant import (  # noqa: E402
    ScopeError,
    TenantBoundQuery,
    TenantScope,
)
from services.ingest.queue.durable.durable_queue import LeaseLost, Rejected  # noqa: E402
from services.pg import (  # noqa: E402
    PgCatalogReadRepo,
    PgCollectorCredentialStore,
    PgConfigError,
    PgDurableQueue,
    PgObservationSink,
    PgProjectionWriter,
    PgRetentionRepo,
    PgRole,
    PgTenantReadRepo,
    PgTxManager,
    PsycopgTenantExecutor,
    stable_observation_id,
)


def _load_endpoint() -> Any:
    name = "observations_endpoint_pg_contract"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name,
        ROOT / "services/ingest/http/observations/observations_endpoint.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ep = _load_endpoint()

TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE_A = "11111111-1111-4111-8111-111111111111"
DEVICE_B = "22222222-2222-4222-8222-222222222222"
SOURCE_ID = "33333333-3333-4333-8333-333333333333"
ENROLLMENT_A = "44444444-4444-4444-8444-444444444444"
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
SECRET = b"synthetic-pg-contract-signing-key-32b"


class FakeSqlFailure(RuntimeError):
    """Injected database failure for rollback / fail-closed tests."""


class StatefulMockCursor:
    def __init__(self, conn: StatefulMockPgConnection) -> None:
        self.conn = conn
        self.description: list[tuple[str]] | None = None
        self._rows: list[tuple[Any, ...]] = []
        self.rowcount: int = 0

    def __enter__(self) -> StatefulMockCursor:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    def execute(self, sql: str, params: Any = None) -> None:
        if not self.conn.in_tx:
            raise AssertionError("SQL executed outside conn.transaction()")
        norm_sql = " ".join(sql.split())
        self.conn.executed.append((norm_sql, params, self.conn.tx_seq))
        self.description = None
        self._rows = []
        self.rowcount = 0

        if self.conn.fail_on_substring and self.conn.fail_on_substring in norm_sql:
            if self.conn.fail_after_count <= 0:
                raise FakeSqlFailure(f"injected failure on: {norm_sql[:60]}")
            self.conn.fail_after_count -= 1

        if norm_sql.startswith("SET LOCAL ROLE "):
            self.conn.local_role = norm_sql.removeprefix("SET LOCAL ROLE ").strip()
            return

        if norm_sql.startswith("SELECT set_config('uad.tenant_id',"):
            self.conn.local_tenant = params[0]
            self.description = [("set_config",)]
            self._rows = [(params[0],)]
            self.rowcount = 1
            return

        if self.conn.local_role is None or self.conn.local_tenant is None:
            raise AssertionError("Statement executed before SET LOCAL ROLE and set_config")

        if self.conn.custom_handler is not None:
            handled = self.conn.custom_handler(self, norm_sql, params)
            if handled:
                return

        self.conn.dispatch(self, norm_sql, params)

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None


class StatefulMockPgConnection:
    """Stateful mock psycopg v3 Connection double with RLS and outbox simulation."""

    def __init__(self) -> None:
        self.in_tx = False
        self.tx_seq = 0
        self.local_role: str | None = None
        self.local_tenant: str | None = None
        self.executed: list[tuple[str, Any, int]] = []
        self.tx_history: list[tuple[int, str | None, str | None, bool]] = []
        self.fail_on_substring: str | None = None
        self.fail_after_count: int = 0
        self.custom_handler: Any = None
        self.closed = False

        self._next_message_id = 1
        self.state: dict[str, Any] = {
            "devices": {},
            "raw_envelopes": {},
            "raw_receipts": {},
            "outbox": {},
            "dead_letters": {},
            "tenant_service": {},
            "processed": set(),
            "observations": {},
            "observation_history": [],
            "observation_history_monthly": [],
            "device_identifiers": {},
            "device_variables": {},
            "software_installations": {},
            "projection_rows": {},
            "replay_checkpoints": {},
            "enrollments": {},
            "collector_credentials": {},
            "user_profiles": {},
            "tenant_members": {},
            "consent_events": {},
            "hardware_products": [],
            "hardware_revisions": [],
            "software_products": [],
            "software_releases": [],
            "retention_policies": [],
            "consents": [],
            "legal_holds": [],
            "retention_tombstones": [],
            "retention_audit_counts": [],
            "redacted_envelopes": [],
        }

    def close(self) -> None:
        self.closed = True

    def cursor(self) -> StatefulMockCursor:
        return StatefulMockCursor(self)

    @contextmanager
    def transaction(self) -> Iterator[StatefulMockPgConnection]:
        if self.in_tx:
            raise AssertionError("nested transaction not expected")
        self.tx_seq += 1
        self.in_tx = True
        self.local_role = None
        self.local_tenant = None
        snapshot = copy.deepcopy(self.state)
        snapshot_msg_id = self._next_message_id
        committed = False
        try:
            yield self
            committed = True
        except BaseException:
            self.state = snapshot
            self._next_message_id = snapshot_msg_id
            raise
        finally:
            self.tx_history.append((self.tx_seq, self.local_role, self.local_tenant, committed))
            self.in_tx = False
            self.local_role = None
            self.local_tenant = None

    def _require_tenant(self) -> str:
        if not self.local_tenant:
            raise FakeSqlFailure("RLS blocked: uad.tenant_id is empty")
        return self.local_tenant

    def dispatch(self, cur: StatefulMockCursor, sql: str, params: Any) -> None:
        if sql.startswith("INSERT INTO user_data.devices"):
            tid = self._require_tenant()
            device_id, row_tid = params
            assert row_tid == tid
            if device_id not in self.state["devices"]:
                self.state["devices"][device_id] = {"device_id": device_id, "tenant_id": row_tid, "created_at": NOW}
                cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.raw_envelopes"):
            tid = self._require_tenant()
            eid, row_tid, device_id, source_id, source_record_id, observed_at, ingested_at, cv, sv, raw_json, sha = params
            assert row_tid == tid
            if device_id not in self.state["devices"] or self.state["devices"][device_id]["tenant_id"] != tid:
                raise FakeSqlFailure("FK violation on user_data.devices")
            if eid not in self.state["raw_envelopes"]:
                self.state["raw_envelopes"][eid] = {
                    "envelope_id": eid,
                    "tenant_id": tid,
                    "device_id": device_id,
                    "source_id": source_id,
                    "source_record_id": source_record_id,
                    "observed_at": observed_at,
                    "ingested_at": ingested_at,
                    "collector_version": cv,
                    "schema_version": sv,
                    "raw_value": json.loads(raw_json),
                    "payload_sha256": sha,
                }
                cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.raw_receipts"):
            tid = self._require_tenant()
            row_tid, eid, device_id, ns, sha, received_at = params
            assert row_tid == tid
            if device_id not in self.state["devices"] or self.state["devices"][device_id]["tenant_id"] != tid:
                raise FakeSqlFailure("FK violation on user_data.devices")
            key = (tid, eid)
            if key in self.state["raw_receipts"]:
                raise FakeSqlFailure("duplicate raw_receipt")
            self.state["raw_receipts"][key] = {
                "tenant_id": tid,
                "envelope_id": eid,
                "device_id": device_id,
                "source_namespace": ns,
                "raw_sha256": sha,
                "received_at": received_at,
            }
            cur.rowcount = 1
            return

        if sql.startswith("SELECT envelope_id::text, raw_sha256 FROM user_data.raw_receipts"):
            tid = self._require_tenant()
            req_tid, eids = params
            assert req_tid == tid
            cur.description = [("envelope_id",), ("raw_sha256",)]
            cur._rows = [
                (r["envelope_id"], r["raw_sha256"])
                for (rtid, eid), r in self.state["raw_receipts"].items()
                if rtid == tid and eid in eids
            ]
            return

        if sql.startswith("SELECT count(*) FROM user_data.raw_receipts"):
            tid = self._require_tenant()
            cur.description = [("count",)]
            cnt = sum(1 for (rtid, _) in self.state["raw_receipts"] if rtid == tid)
            cur._rows = [(cnt,)]
            return

        if sql.startswith("SELECT device_id::text, source_namespace, raw_sha256 FROM user_data.raw_receipts"):
            tid = self._require_tenant()
            req_tid, eid = params
            assert req_tid == tid
            rec = self.state["raw_receipts"].get((tid, eid))
            cur.description = [("device_id",), ("source_namespace",), ("raw_sha256",)]
            cur._rows = [(rec["device_id"], rec["source_namespace"], rec["raw_sha256"])] if rec else []
            return

        if sql.startswith("INSERT INTO user_data.outbox"):
            tid = self._require_tenant()
            if len(params) == 8:
                msg_id, row_tid, eid, kind, device_id, ns, vis, enq = params
                assert row_tid == tid
            elif len(params) == 7:
                row_tid, eid, kind, device_id, ns, vis, enq = params
                assert row_tid == tid
                msg_id = self._next_message_id
                self._next_message_id += 1
            else:
                row_tid, eid, device_id, ns, vis, enq = params
                assert row_tid == tid
                kind = "observation"
                msg_id = self._next_message_id
                self._next_message_id += 1
            if (tid, eid) not in self.state["raw_receipts"]:
                raise FakeSqlFailure("FK violation on user_data.raw_receipts")
            self.state["outbox"][(tid, msg_id)] = {
                "message_id": msg_id,
                "tenant_id": tid,
                "envelope_id": eid,
                "kind": kind,
                "device_id": device_id,
                "source_namespace": ns,
                "state": "ready",
                "attempts": 0,
                "visible_at": vis,
                "lease_owner": None,
                "lease_token": None,
                "lease_expires_at": None,
                "last_error": None,
                "enqueued_at": enq,
            }
            cur.description = [("message_id",)]
            cur._rows = [(msg_id,)]
            cur.rowcount = 1
            return

        if sql.startswith("SELECT message_id FROM user_data.outbox"):
            tid = self._require_tenant()
            req_tid, eid = params
            assert req_tid == tid
            cur.description = [("message_id",)]
            for (rtid, msg_id), row in self.state["outbox"].items():
                if rtid == tid and row["envelope_id"] == eid:
                    cur._rows = [(msg_id,)]
                    return
            return

        if sql.startswith("SELECT o.message_id, o.kind, o.attempts FROM user_data.outbox"):
            tid = self._require_tenant()
            req_tid, now1, now2, now3, cap = params
            assert req_tid == tid
            inflight = sum(
                1
                for (rtid, _), r in self.state["outbox"].items()
                if rtid == tid and r["state"] == "leased" and r["lease_expires_at"] > now3
            )
            cur.description = [("message_id",), ("kind",), ("attempts",)]
            if inflight >= cap:
                return
            candidates = [
                r
                for (rtid, _), r in sorted(self.state["outbox"].items(), key=lambda kv: kv[0][1])
                if rtid == tid
                and (
                    (r["state"] == "ready" and r["visible_at"] <= now1)
                    or (r["state"] == "leased" and r["lease_expires_at"] <= now2)
                )
            ]
            if candidates:
                c = candidates[0]
                cur._rows = [(c["message_id"], c["kind"], c["attempts"])]
            return

        if sql.startswith("UPDATE user_data.outbox SET state = 'leased'"):
            tid = self._require_tenant()
            owner, token, expires, req_tid, msg_id = params
            assert req_tid == tid
            row = self.state["outbox"][(tid, msg_id)]
            row["state"] = "leased"
            row["attempts"] += 1
            row["lease_owner"] = owner
            row["lease_token"] = token
            row["lease_expires_at"] = expires
            cur.description = [("envelope_id",), ("tenant_id",), ("device_id",), ("source_namespace",), ("attempts",)]
            cur._rows = [(row["envelope_id"], row["tenant_id"], row["device_id"], row["source_namespace"], row["attempts"])]
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.tenant_service"):
            tid = self._require_tenant()
            req_tid, seq = params
            assert req_tid == tid
            prev = self.state["tenant_service"].get(tid, 0)
            self.state["tenant_service"][tid] = max(prev + 1, seq) if tid in self.state["tenant_service"] else seq
            cur.rowcount = 1
            return

        if sql.startswith("UPDATE user_data.outbox SET lease_expires_at = %s"):
            tid = self._require_tenant()
            new_exp, req_tid, msg_id, token, now = params
            assert req_tid == tid
            row = self.state["outbox"].get((tid, msg_id))
            cur.description = [("lease_expires_at",)]
            if row and row["state"] == "leased" and row["lease_token"] == token and row["lease_expires_at"] > now:
                row["lease_expires_at"] = new_exp
                cur._rows = [(new_exp,)]
                cur.rowcount = 1
            return

        if sql.startswith("UPDATE user_data.outbox SET state = 'done'"):
            tid = self._require_tenant()
            req_tid, msg_id, token, now = params
            assert req_tid == tid
            row = self.state["outbox"].get((tid, msg_id))
            if row and row["state"] == "leased" and row["lease_token"] == token and row["lease_expires_at"] > now:
                row["state"] = "done"
                row["lease_token"] = None
                row["lease_owner"] = None
                row["lease_expires_at"] = None
                cur.rowcount = 1
            return

        if sql.startswith("SELECT attempts FROM user_data.outbox"):
            tid = self._require_tenant()
            req_tid, msg_id, token, now = params
            assert req_tid == tid
            row = self.state["outbox"].get((tid, msg_id))
            cur.description = [("attempts",)]
            if row and row["state"] == "leased" and row["lease_token"] == token and row["lease_expires_at"] > now:
                cur._rows = [(row["attempts"],)]
            return

        if sql.startswith("UPDATE user_data.outbox SET last_error = %s"):
            tid = self._require_tenant()
            err_text, req_tid, msg_id = params
            assert req_tid == tid
            self.state["outbox"][(tid, msg_id)]["last_error"] = err_text
            cur.rowcount = 1
            return

        if sql.startswith("UPDATE user_data.outbox SET state = 'ready'"):
            tid = self._require_tenant()
            vis, req_tid, msg_id = params
            assert req_tid == tid
            row = self.state["outbox"][(tid, msg_id)]
            row["state"] = "ready"
            row["visible_at"] = vis
            row["lease_token"] = None
            row["lease_owner"] = None
            row["lease_expires_at"] = None
            cur.rowcount = 1
            return

        if sql.startswith("SELECT last_error FROM user_data.outbox"):
            tid = self._require_tenant()
            req_tid, msg_id = params
            assert req_tid == tid
            row = self.state["outbox"].get((tid, msg_id))
            cur.description = [("last_error",)]
            if row:
                cur._rows = [(row["last_error"],)]
            return

        if sql.startswith("INSERT INTO user_data.dead_letters"):
            tid = self._require_tenant()
            err_text, dead_at, req_tid, msg_id = params
            assert req_tid == tid
            row = self.state["outbox"][(tid, msg_id)]
            self.state["dead_letters"][(tid, msg_id)] = {
                **row,
                "last_error": err_text,
                "dead_at": dead_at,
            }
            cur.rowcount = 1
            return

        if sql.startswith("DELETE FROM user_data.outbox"):
            tid = self._require_tenant()
            req_tid, msg_id = params
            assert req_tid == tid
            self.state["outbox"].pop((tid, msg_id), None)
            cur.rowcount = 1
            return

        if sql.startswith("SELECT envelope_id::text, kind, device_id::text, source_namespace FROM user_data.dead_letters"):
            tid = self._require_tenant()
            req_tid, msg_id = params
            assert req_tid == tid
            row = self.state["dead_letters"].get((tid, msg_id))
            cur.description = [("envelope_id",), ("kind",), ("device_id",), ("source_namespace",)]
            if row:
                cur._rows = [(row["envelope_id"], row["kind"], row["device_id"], row["source_namespace"])]
            return

        if sql.startswith("DELETE FROM user_data.dead_letters"):
            tid = self._require_tenant()
            req_tid, msg_id = params
            assert req_tid == tid
            self.state["dead_letters"].pop((tid, msg_id), None)
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.processed"):
            tid = self._require_tenant()
            req_tid, consumer, eid, _at = params
            assert req_tid == tid
            key = (tid, consumer, eid)
            if key not in self.state["processed"]:
                self.state["processed"].add(key)
                cur.rowcount = 1
            return

        if sql.startswith("SELECT state, count(*) FROM user_data.outbox"):
            tid = self._require_tenant()
            counts: dict[str, int] = {}
            for (rtid, _), r in self.state["outbox"].items():
                if rtid == tid:
                    counts[r["state"]] = counts.get(r["state"], 0) + 1
            cur.description = [("state",), ("count",)]
            cur._rows = list(counts.items())
            return

        if sql.startswith("SELECT count(*) FROM user_data.dead_letters"):
            tid = self._require_tenant()
            cur.description = [("count",)]
            cur._rows = [(sum(1 for (rtid, _) in self.state["dead_letters"] if rtid == tid),)]
            return

        if sql.startswith("INSERT INTO user_data.observations"):
            tid = self._require_tenant()
            oid, row_tid = params[0], params[1]
            assert row_tid == tid
            self.state["observations"].setdefault(
                oid,
                {
                    "observation_id": oid,
                    "tenant_id": row_tid,
                    "device_id": params[2],
                    "envelope_id": params[3],
                    "source_id": params[4],
                    "source_record_id": params[5],
                    "observed_at": params[6],
                    "ingested_at": params[7],
                    "collector_version": params[8],
                    "schema_version": params[9],
                    "normalized_value": json.loads(params[10]),
                    "catalog_id": params[11],
                    "match_confidence": params[12],
                    "quality_state": params[13],
                    "quality_reasons": params[14],
                    "catalog_subject_id": params[15],
                    "catalog_kind": params[16],
                },
            )
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.observation_history_monthly"):
            tid = self._require_tenant()
            assert params[0] == tid
            self.state["observation_history_monthly"].append({"tenant_id": tid, "history_id": params[1], "device_id": params[2]})
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.observation_history"):
            tid = self._require_tenant()
            assert params[0] == tid
            self.state["observation_history"].append({"tenant_id": tid, "history_id": params[1], "device_id": params[2]})
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.device_identifiers"):
            tid = self._require_tenant()
            assert params[0] == tid
            self.state["device_identifiers"][(tid, params[2], params[3])] = {
                "tenant_id": tid,
                "device_id": params[1],
                "namespace": params[2],
                "identifier": params[3],
            }
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.device_variables"):
            tid = self._require_tenant()
            assert params[0] == tid
            self.state["device_variables"][(tid, params[1])] = {"tenant_id": tid, "variable_event_id": params[1]}
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.software_installations"):
            tid = self._require_tenant()
            assert params[0] == tid
            self.state["software_installations"][(tid, params[1])] = {
                "tenant_id": tid,
                "installation_id": params[1],
                "device_id": params[2],
                "normalized_value": json.loads(params[10]),
            }
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.projection_rows"):
            tid = self._require_tenant()
            assert params[0] == tid
            self.state["projection_rows"][(tid, params[1], params[2])] = json.loads(params[3])
            cur.rowcount = 1
            return

        if sql.startswith("INSERT INTO user_data.replay_checkpoints"):
            tid = self._require_tenant()
            assert params[0] == tid
            self.state["replay_checkpoints"][(tid, params[1])] = {
                "tenant_id": tid,
                "projection_version": params[1],
                "spec_json": json.loads(params[2]),
                "input_fingerprint": params[3],
                "next_row": params[4],
                "status": params[5],
                "updated_at": NOW,
            }
            cur.rowcount = 1
            return

        if "FROM user_data.replay_checkpoints" in sql:
            tid = self._require_tenant()
            row = self.state["replay_checkpoints"].get((tid, params[1]))
            if row:
                cur.description = [(k,) for k in row]
                cur._rows = [tuple(row.values())]
            else:
                cur.description = [("tenant_id",)]
            return

        if "FROM user_data.collector_credentials" in sql:
            tid = self._require_tenant()
            req_tid, cred_id = params
            assert req_tid == tid
            cred = self.state["collector_credentials"].get((tid, cred_id))
            cur.description = [
                ("credential_id",), ("tenant_id",), ("device_id",), ("scopes",),
                ("not_before",), ("expires_at",), ("retire_at",), ("revoked_at",),
                ("enrollment_status",), ("collector_type",),
            ]
            if cred is None:
                return
            enr = self.state["enrollments"][(tid, cred["enrollment_id"])]
            cur._rows = [(
                cred["credential_id"], tid, enr["device_id"], cred["scopes"],
                cred["not_before"], cred["expires_at"], cred["retire_at"], cred["revoked_at"],
                enr["status"], enr["collector_type"],
            )]
            return

        if "FROM user_data.devices" in sql:
            tid = self._require_tenant()
            cur.description = [("device_id",), ("tenant_id",), ("created_at",)]
            rows = [d for d in self.state["devices"].values() if d["tenant_id"] == tid]
            if "AND device_id = %s::uuid" in sql:
                rows = [d for d in rows if d["device_id"] == params[1]]
            cur._rows = [(d["device_id"], d["tenant_id"], d["created_at"]) for d in rows]
            return

        if "FROM user_data.observations" in sql:
            tid = self._require_tenant()
            rows = [o for o in self.state["observations"].values() if o["tenant_id"] == tid]
            if "AND observation_id = %s::uuid" in sql:
                rows = [o for o in rows if o["observation_id"] == params[1]]
            elif "AND device_id = %s::uuid" in sql:
                rows = [o for o in rows if o["device_id"] == params[1]]
            cols = [
                "observation_id", "tenant_id", "device_id", "envelope_id", "source_id",
                "source_record_id", "observed_at", "ingested_at", "collector_version",
                "schema_version", "normalized_value", "catalog_id", "match_confidence",
                "quality_state", "quality_reasons", "catalog_subject_id", "catalog_kind",
            ]
            cur.description = [(c,) for c in cols]
            cur._rows = [tuple(o[c] for c in cols) for o in rows]
            return

        if "FROM user_data.software_installations" in sql and "UNION ALL" not in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("installation_id",), ("device_id",)]
            rows = [r for (rtid, _), r in self.state["software_installations"].items() if rtid == tid]
            cur._rows = [(r["tenant_id"], r["installation_id"], r["device_id"]) for r in rows]
            return

        if "user_data.observation_history_as_of" in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("history_id",), ("device_id",)]
            rows = [r for r in self.state["observation_history"] if r["tenant_id"] == tid and r["device_id"] == params[1]]
            cur._rows = [(r["tenant_id"], r["history_id"], r["device_id"]) for r in rows]
            return

        if "user_data.observation_history_observed_between" in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("history_id",), ("device_id",)]
            rows = [r for r in self.state["observation_history_monthly"] if r["tenant_id"] == tid and r["device_id"] == params[1]]
            cur._rows = [(r["tenant_id"], r["history_id"], r["device_id"]) for r in rows]
            return

        if "user_data.normalize_search_text" in sql:
            tid = self._require_tenant()
            cur.description = [("result_type",), ("subject_id",), ("namespace",), ("label",)]
            q = params[1].lower()
            rows = []
            for (rtid, _, _), ident in self.state["device_identifiers"].items():
                if rtid == tid and q in ident["identifier"].lower():
                    rows.append(("device_identifier", ident["device_id"], ident["namespace"], ident["identifier"]))
            cur._rows = rows
            return

        if "FROM user_data.enrollments" in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("enrollment_id",), ("device_id",), ("status",)]
            rows = [e for (rtid, _), e in self.state["enrollments"].items() if rtid == tid]
            cur._rows = [(e["tenant_id"], e["enrollment_id"], e["device_id"], e["status"]) for e in rows]
            return

        if "FROM user_data.user_profiles" in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("principal_id",), ("display_name",)]
            p = self.state["user_profiles"].get((tid, params[1]))
            cur._rows = [(p["tenant_id"], p["principal_id"], p["display_name"])] if p else []
            return

        if "FROM user_data.tenant_members" in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("member_id",), ("role",)]
            rows = [m for (rtid, _), m in self.state["tenant_members"].items() if rtid == tid]
            cur._rows = [(m["tenant_id"], m["member_id"], m["role"]) for m in rows]
            return

        if "FROM user_data.consent_events" in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("consent_event_id",), ("purpose",), ("decision",)]
            rows = [c for (rtid, _), c in self.state["consent_events"].items() if rtid == tid]
            cur._rows = [(c["tenant_id"], c["consent_event_id"], c["purpose"], c["decision"]) for c in rows]
            return

        if "FROM hardware_catalog.products" in sql and "UNION ALL" not in sql:
            assert self.local_role == "uad_catalog_reader" and self.local_tenant == ""
            cur.description = [("product_id",), ("vendor_id",), ("vendor_name",), ("category",), ("title",)]
            rows = list(self.state["hardware_products"])
            if "WHERE p.product_id = %s" in sql:
                rows = [r for r in rows if r["product_id"] == params[0]]
            cur._rows = [(r["product_id"], r["vendor_id"], r["vendor_name"], r["category"], r["title"]) for r in rows]
            return

        if "FROM hardware_catalog.revisions" in sql:
            assert self.local_role == "uad_catalog_reader" and self.local_tenant == ""
            cur.description = [("revision_id",), ("product_id",), ("revision_label",)]
            rows = [r for r in self.state["hardware_revisions"] if r["product_id"] == params[0]]
            cur._rows = [(r["revision_id"], r["product_id"], r["revision_label"]) for r in rows]
            return

        if "FROM software_catalog.software_products" in sql and "UNION ALL" not in sql:
            assert self.local_role == "uad_catalog_reader" and self.local_tenant == ""
            cur.description = [("product_id",), ("publisher",), ("product_name",)]
            rows = list(self.state["software_products"])
            if "WHERE product_id = %s::uuid" in sql:
                rows = [r for r in rows if r["product_id"] == params[0]]
            cur._rows = [(r["product_id"], r["publisher"], r["product_name"]) for r in rows]
            return

        if "FROM software_catalog.software_release_versions" in sql:
            assert self.local_role == "uad_catalog_reader" and self.local_tenant == ""
            cur.description = [("release_id",), ("product_id",), ("version",)]
            rows = [r for r in self.state["software_releases"] if r["product_id"] == params[0]]
            cur._rows = [(r["release_id"], r["product_id"], r["version"]) for r in rows]
            return

        if "hardware_catalog.normalize_search_text" in sql:
            assert self.local_role == "uad_catalog_reader" and self.local_tenant == ""
            cur.description = [("result_type",), ("subject_id",), ("display_name",)]
            q = params[0].lower()
            rows = [
                ("hardware_product", r["product_id"], f"{r['vendor_name']} {r['title']}")
                for r in self.state["hardware_products"]
                if q in r["title"].lower() or q in r["vendor_name"].lower()
            ] + [
                ("software_product", r["product_id"], f"{r['publisher']} {r['product_name']}")
                for r in self.state["software_products"]
                if q in r["product_name"].lower() or q in r["publisher"].lower()
            ]
            cur._rows = rows
            return

        if "FROM user_data.retention_policies" in sql:
            tid = self._require_tenant()
            cur.description = [("tenant_id",), ("record_class",), ("ttl",)]
            cur._rows = [(p["tenant_id"], p["record_class"], p["ttl"]) for p in self.state["retention_policies"] if p["tenant_id"] == tid]
            return

        if "FROM user_data.consents" in sql:
            tid = self._require_tenant()
            cur.description = [("consent_id",), ("tenant_id",), ("purpose",)]
            cur._rows = [(c["consent_id"], c["tenant_id"], c["purpose"]) for c in self.state["consents"] if c["tenant_id"] == tid]
            return

        if "FROM user_data.legal_holds" in sql:
            tid = self._require_tenant()
            cur.description = [("hold_id",), ("tenant_id",), ("scope",), ("reason",)]
            cur._rows = [(h["hold_id"], h["tenant_id"], h["scope"], h["reason"]) for h in self.state["legal_holds"] if h["tenant_id"] == tid]
            return

        if sql.startswith("INSERT INTO user_data.retention_tombstones"):
            tid = self._require_tenant()
            assert params[1] == tid
            self.state["retention_tombstones"].append({"tombstone_id": params[0], "tenant_id": tid, "record_id": params[3], "reason": params[8]})
            cur.rowcount = 1
            return

        if "FROM user_data.retention_tombstones" in sql:
            tid = self._require_tenant()
            cur.description = [("tombstone_id",), ("tenant_id",), ("record_id",), ("reason",)]
            cur._rows = [(t["tombstone_id"], t["tenant_id"], t["record_id"], t["reason"]) for t in self.state["retention_tombstones"] if t["tenant_id"] == tid]
            return

        if sql.startswith("INSERT INTO user_data.retention_audit_counts"):
            tid = self._require_tenant()
            assert params[2] == tid
            self.state["retention_audit_counts"].append({"run_id": params[0], "tenant_id": tid, "record_class": params[3], "action": params[4], "record_count": params[5]})
            cur.rowcount = 1
            return

        if "FROM user_data.retention_audit_counts" in sql:
            tid = self._require_tenant()
            cur.description = [("run_id",), ("tenant_id",), ("record_class",), ("action",), ("record_count",)]
            cur._rows = [(a["run_id"], a["tenant_id"], a["record_class"], a["action"], a["record_count"]) for a in self.state["retention_audit_counts"] if a["tenant_id"] == tid]
            return

        if sql.startswith("SELECT user_data.redact_raw_observation"):
            tid = self._require_tenant()
            assert self.local_role == "uad_raw_redactor"
            self.state["redacted_envelopes"].append((tid, params[0], params[1]))
            cur.description = [("redact_raw_observation",)]
            cur._rows = [(None,)]
            return

        raise AssertionError(f"Unhandled SQL in StatefulMockPgConnection: {sql}")


def _sample_envelope(n: int = 1, tenant_id: str = TENANT_A, device_id: str = DEVICE_A) -> dict[str, Any]:
    v2 = json.loads((ROOT / "tests/fixtures/planning/e02/envelope.json").read_text(encoding="utf-8"))
    env = copy.deepcopy(v2["cases"][0]["envelope"])
    env.update(
        tenant_id=tenant_id,
        device_id=device_id,
        source_record_id=f"synthetic-pg-rec-{n}",
        observation_id=f"00000000-0000-4000-9000-{n:012d}",
    )
    env["idempotency_key"] = ep.envelope_v2.idempotency_key(tenant_id, env["source_id"], env["source_record_id"])
    return env


# ---------------------------------------------------------------------------
# 1. TxManager, SET LOCAL ROLE, set_config ordering, and fail-closed isolation
# ---------------------------------------------------------------------------

def test_tx_manager_sets_role_and_tenant_in_order_and_uses_parameterized_sql() -> None:
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn_factory=lambda: conn)

    with tx.transaction(PgRole.UAD_TENANT_READER, tenant_id=TENANT_A) as active:
        with active.cursor() as cur:
            cur.execute("SELECT device_id::text, tenant_id::text, created_at FROM user_data.devices WHERE tenant_id = %s::uuid", (TENANT_A,))
            cur.fetchall()

    tx1_cmds = [(sql, params) for sql, params, seq in conn.executed if seq == 1]
    assert tx1_cmds[0] == ("SET LOCAL ROLE uad_tenant_reader", None)
    assert tx1_cmds[1] == ("SELECT set_config('uad.tenant_id', %s, true)", (TENANT_A,))
    assert TENANT_A not in tx1_cmds[1][0]
    assert conn.tx_history == [(1, "uad_tenant_reader", TENANT_A, True)]


def test_tx_manager_catalog_role_clears_tenant_and_refuses_tenant_id() -> None:
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn=conn)

    with tx.transaction(PgRole.UAD_CATALOG_READER):
        pass

    assert conn.tx_history[-1] == (1, "uad_catalog_reader", "", True)

    with pytest.raises(ScopeError) as exc:
        with tx.transaction(PgRole.UAD_CATALOG_READER, tenant_id=TENANT_A):
            pass
    assert exc.value.reason == "tenant_override_rejected"

    with pytest.raises(ScopeError) as exc2:
        with tx.transaction(PgRole.UAD_CATALOG_READER, tenant_id=""):
            pass
    assert exc2.value.reason == "tenant_override_rejected"


def test_tx_manager_tenant_roles_fail_closed_on_missing_or_invalid_tenant_and_role() -> None:
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn=conn)

    for role in (
        PgRole.UAD_INGEST_WRITER,
        PgRole.UAD_TENANT_READER,
        PgRole.UAD_RAW_WRITER,
        PgRole.UAD_RAW_READER,
        PgRole.UAD_RAW_REDACTOR,
        PgRole.UAD_RETENTION_WORKER,
    ):
        for missing in (None, ""):
            with pytest.raises(ScopeError) as exc:
                with tx.transaction(role, tenant_id=missing):
                    pass
            assert exc.value.reason == "tenant_scope_missing"

        for invalid in ("not-a-uuid", TENANT_A.upper(), "zzzzzzzz-zzzz-4zzz-8zzz-zzzzzzzzzzzz"):
            with pytest.raises(ScopeError) as exc2:
                with tx.transaction(role, tenant_id=invalid):
                    pass
            assert exc2.value.reason == "invalid_tenant_scope"

    with pytest.raises(ValueError, match="Unsupported PostgreSQL runtime role"):
        with tx.transaction("uad_migrator", tenant_id=TENANT_A):
            pass

    with pytest.raises(PgConfigError):
        with PgTxManager().transaction(PgRole.UAD_CATALOG_READER):
            pass


def test_psycopg_tenant_executor_integrates_with_tenant_bound_query() -> None:
    conn = StatefulMockPgConnection()
    conn.state["devices"][DEVICE_A] = {"device_id": DEVICE_A, "tenant_id": TENANT_A, "created_at": NOW}
    conn.state["devices"][DEVICE_B] = {"device_id": DEVICE_B, "tenant_id": TENANT_B, "created_at": NOW}
    tx = PgTxManager(conn=conn)

    scope_a = TenantScope(tenant_id=TENANT_A)
    executor = PsycopgTenantExecutor(tx, role=PgRole.UAD_TENANT_READER)
    bound = TenantBoundQuery(executor=executor, scope=scope_a)

    rows = bound.execute(
        {
            "sql": "SELECT device_id::text, tenant_id::text, created_at FROM user_data.devices WHERE tenant_id = %s::uuid",
            "params": (TENANT_A,),
        }
    )
    assert len(rows) == 1
    assert rows[0]["device_id"] == DEVICE_A

    with pytest.raises(ScopeError) as mismatch:
        bound.execute({"tenant_id": TENANT_B, "sql": "SELECT 1"})
    assert mismatch.value.reason == "tenant_override_rejected"

    with pytest.raises(ScopeError):
        PsycopgTenantExecutor(tx, role=PgRole.UAD_CATALOG_READER, scope=scope_a)


# ---------------------------------------------------------------------------
# 2. PgObservationSink atomic FK order, rollback, and ObservationsEndpoint
# ---------------------------------------------------------------------------

def test_observation_sink_atomic_fk_order_and_endpoint_duck_typing() -> None:
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn=conn)
    sink = PgObservationSink(tx, tenant_id=TENANT_A)

    conn.state["enrollments"][(TENANT_A, ENROLLMENT_A)] = {
        "tenant_id": TENANT_A,
        "enrollment_id": ENROLLMENT_A,
        "device_id": DEVICE_A,
        "collector_type": "boinc",
        "status": "redeemed",
    }
    conn.state["collector_credentials"][(TENANT_A, "cred-pg-01")] = {
        "credential_id": "cred-pg-01",
        "enrollment_id": ENROLLMENT_A,
        "scopes": ["ingest:write"],
        "not_before": NOW - timedelta(hours=1),
        "expires_at": NOW + timedelta(hours=24),
        "retire_at": None,
        "revoked_at": None,
    }

    cred_store = PgCollectorCredentialStore(tx, tenant_id=TENANT_A, clock=lambda: NOW)
    keyring = {"kid-active": SigningKeyRecord("kid-active", SECRET, NOW - timedelta(hours=1), NOW + timedelta(hours=24))}
    resolver = PrincipalResolver(
        expected_issuer="https://auth.uad.invalid",
        expected_audience="uad-ingest",
        keyring=keyring,
        identity_store=cred_store,
    )
    endpoint = ep.ObservationsEndpoint(resolver, sink, lambda: NOW)

    token = sign_identity_token(
        {
            "iss": "https://auth.uad.invalid",
            "aud": "uad-ingest",
            "iat": int(NOW.timestamp()) - 30,
            "exp": int(NOW.timestamp()) + 300,
            "principal_type": "collector_service",
            "tenant_id": TENANT_A,
            "collector_id": "col-pg-01",
            "device_id": DEVICE_A,
            "credential_id": "cred-pg-01",
            "collector_type": "boinc",
            "scopes": ["ingest:write"],
        },
        kid="kid-active",
        secret=SECRET,
    )
    batch = json.dumps(
        {
            "batch_version": "1.0.0",
            "batch_id": "00000000-0000-4000-8000-000000000001",
            "observations": [_sample_envelope(1), _sample_envelope(2)],
        }
    ).encode("utf-8")

    resp = endpoint.handle("POST", {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}, batch)
    assert resp.status == 202
    assert resp.body["receipt"]["counts"] == {"accepted": 2, "duplicate": 0, "conflict": 0, "rejected": 0}
    assert sink.count() == 2

    # Verify exact FK insertion order within one uad_ingest_writer transaction.
    persist_tx_seq = max(seq for sql, _, seq in conn.executed if "INSERT INTO user_data.outbox" in sql)
    persist_ops = [sql.split("(")[0].strip() for sql, _, seq in conn.executed if seq == persist_tx_seq]
    assert persist_ops[0] == "SET LOCAL ROLE uad_ingest_writer"
    assert persist_ops[1].startswith("SELECT set_config")
    expected_item_order = [
        "INSERT INTO user_data.devices",
        "INSERT INTO user_data.raw_envelopes",
        "INSERT INTO user_data.raw_receipts",
        "INSERT INTO user_data.outbox",
    ]
    assert persist_ops[2:] == expected_item_order * 2

    # Retry identical batch -> duplicate, 0 new writes.
    retry = endpoint.handle("POST", {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}, batch)
    assert retry.body["receipt"]["counts"] == {"accepted": 0, "duplicate": 2, "conflict": 0, "rejected": 0}
    assert sink.count() == 2


def test_observation_sink_rolls_back_all_tables_on_mid_batch_error() -> None:
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn=conn)
    sink = PgObservationSink(tx, tenant_id=TENANT_A)

    env1 = _sample_envelope(10)
    env2 = _sample_envelope(11)
    rows = []
    for env in (env1, env2):
        eid = stable_observation_id(env["idempotency_key"])
        digest = ep.envelope_v2._content_digest(env)
        rows.append((eid, TENANT_A, DEVICE_A, "boinc", env["idempotency_key"], digest, env["observation_id"], "00000000-0000-4000-8000-000000000002", json.dumps(env), NOW.isoformat()))

    conn.fail_on_substring = "INSERT INTO user_data.outbox"
    conn.fail_after_count = 1  # allow first row, fail on second row outbox insert
    with pytest.raises(FakeSqlFailure):
        sink.persist(rows)

    assert conn.state["devices"] == {}
    assert conn.state["raw_envelopes"] == {}
    assert conn.state["raw_receipts"] == {}
    assert conn.state["outbox"] == {}


# ---------------------------------------------------------------------------
# 3. PgDurableQueue state machine, fairness, and apply_once
# ---------------------------------------------------------------------------

def test_durable_queue_lifecycle_fairness_and_dead_letter_requeue() -> None:
    now_box = [NOW]
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn=conn)
    queue = PgDurableQueue(tx, clock=lambda: now_box[0], lease_seconds=30.0, max_attempts=2, max_inflight_per_tenant=1)

    e1 = "10000000-0000-4000-8000-000000000001"
    e2 = "10000000-0000-4000-8000-000000000002"
    e3 = "20000000-0000-4000-8000-000000000001"
    sha = "a" * 64

    with pytest.raises(Rejected):
        queue.enqueue(e1, TENANT_A, DEVICE_A, "boinc", sha, kind="control")

    m1 = queue.enqueue(e1, TENANT_A, DEVICE_A, "boinc", sha)
    assert queue.enqueue(e1, TENANT_A, DEVICE_A, "boinc", sha) == m1  # idempotent
    with pytest.raises(Rejected):
        queue.enqueue(e1, TENANT_A, DEVICE_A, "boinc", "b" * 64)  # conflict
    m2 = queue.enqueue(e2, TENANT_A, DEVICE_A, "boinc", sha)
    m3 = queue.enqueue(e3, TENANT_B, DEVICE_B, "boinc", sha)
    assert (m1, m2, m3) == (1, 2, 3)

    # Fairness across tenants + max_inflight_per_tenant=1
    l_a = queue.lease_fair("w1", [TENANT_A, TENANT_B])
    assert l_a is not None and l_a.tenant_id == TENANT_A and l_a.message_id == m1
    l_b = queue.lease_fair("w1", [TENANT_A, TENANT_B])
    assert l_b is not None and l_b.tenant_id == TENANT_B and l_b.message_id == m3
    # Both tenants at max_inflight=1 -> None
    assert queue.lease_fair("w1", [TENANT_A, TENANT_B]) is None

    # Renew + apply_once + ack on Tenant B
    l_b = queue.renew(l_b)
    applied = []
    assert queue.apply_once("proj-v1", l_b, lambda c: applied.append(c.local_tenant)) is True
    assert queue.apply_once("proj-v1", l_b, lambda c: applied.append("duplicate")) is False
    assert applied == [TENANT_B]
    assert queue.ack(l_b) is True
    assert queue.ack(l_b) is False

    # Nack twice on Tenant A -> backoff then dead_letters
    assert queue.nack(l_a, "transient") is True
    now_box[0] += timedelta(seconds=5)
    l_a2 = queue.lease("w1", tenant_id=TENANT_A)
    assert l_a2 is not None and l_a2.attempts == 2
    assert queue.nack(l_a2, "fatal") is True
    assert queue.counts(tenant_id=TENANT_A) == {"ready": 1, "leased": 0, "done": 0, "dead": 1, "receipts": 2}

    # Expired lease raises LeaseLost on renew
    l_a3 = queue.lease("w2", tenant_id=TENANT_A)
    assert l_a3 is not None and l_a3.message_id == m2
    now_box[0] += timedelta(seconds=31)
    with pytest.raises(LeaseLost):
        queue.renew(l_a3)

    # Requeue dead letter
    queue.requeue_dead(m1, tenant_id=TENANT_A)
    assert queue.counts(tenant_id=TENANT_A)["dead"] == 0
    assert queue.counts(tenant_id=TENANT_A)["ready"] == 1


# ---------------------------------------------------------------------------
# 4. PgCollectorCredentialStore 'redeemed' mapping and fail-closed
# ---------------------------------------------------------------------------

def test_collector_credential_store_maps_redeemed_and_fails_closed() -> None:
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn=conn)
    store = PgCollectorCredentialStore(tx, tenant_id=TENANT_A, clock=lambda: NOW)

    conn.state["enrollments"][(TENANT_A, ENROLLMENT_A)] = {
        "tenant_id": TENANT_A,
        "enrollment_id": ENROLLMENT_A,
        "device_id": DEVICE_A,
        "collector_type": "osquery",
        "status": "redeemed",
    }
    conn.state["collector_credentials"][(TENANT_A, "cred-active")] = {
        "credential_id": "cred-active",
        "enrollment_id": ENROLLMENT_A,
        "scopes": ["ingest:write"],
        "not_before": NOW - timedelta(hours=1),
        "expires_at": NOW + timedelta(hours=1),
        "retire_at": None,
        "revoked_at": None,
    }
    rec = store.lookup("cred-active")
    assert rec == IdentityRecord(
        credential_id="cred-active",
        principal_type=PrincipalType.COLLECTOR_SERVICE,
        tenant_id=TENANT_A,
        revoked=False,
        device_id=DEVICE_A,
    )
    assert store.lookup("missing") is None

    # Non-redeemed enrollment status or revoked_at -> revoked=True
    conn.state["enrollments"][(TENANT_A, ENROLLMENT_A)]["status"] = "revoked"
    revoked_rec = store.lookup("cred-active")
    assert revoked_rec is not None and revoked_rec.revoked is True

    # DB failure -> IdentityLookupError (never leaks or passes silently)
    conn.fail_on_substring = "FROM user_data.collector_credentials"
    with pytest.raises(IdentityLookupError):
        store.lookup("cred-active")

    # Missing tenant_id -> IdentityLookupError (fail closed)
    unscoped_store = PgCollectorCredentialStore(tx)
    with pytest.raises(IdentityLookupError):
        unscoped_store.lookup("cred-active")


# ---------------------------------------------------------------------------
# 5. PgProjectionWriter, PgTenantReadRepo, PgCatalogReadRepo, PgRetentionRepo
# ---------------------------------------------------------------------------

def test_projection_writer_and_tenant_catalog_retention_repos() -> None:
    conn = StatefulMockPgConnection()
    tx = PgTxManager(conn=conn)
    writer = PgProjectionWriter(tx)
    tenant_repo = PgTenantReadRepo(tx)
    catalog_repo = PgCatalogReadRepo(tx)
    retention_repo = PgRetentionRepo(tx)

    obs_id = "55555555-5555-4555-8555-555555555555"
    env_id = "66666666-6666-4666-8666-666666666666"
    hist_id = "77777777-7777-4777-8777-777777777777"
    inst_id = "88888888-8888-4888-8888-888888888888"
    var_id = "99999999-9999-4999-8999-999999999999"
    member_id = "abababab-abab-4bab-8bab-abababababab"
    consent_evt_id = "cdcdcdcd-cdcd-4cdc-8cdc-cdcdcdcdcdcd"

    conn.state["devices"][DEVICE_A] = {"device_id": DEVICE_A, "tenant_id": TENANT_A, "created_at": NOW}
    conn.state["enrollments"][(TENANT_A, ENROLLMENT_A)] = {
        "tenant_id": TENANT_A,
        "enrollment_id": ENROLLMENT_A,
        "device_id": DEVICE_A,
        "status": "redeemed",
        "collector_type": "boinc",
    }
    conn.state["user_profiles"][(TENANT_A, member_id)] = {
        "tenant_id": TENANT_A,
        "principal_id": member_id,
        "display_name": "Synthetic Member",
    }
    conn.state["tenant_members"][(TENANT_A, member_id)] = {
        "tenant_id": TENANT_A,
        "member_id": member_id,
        "role": "owner",
    }
    conn.state["consent_events"][(TENANT_A, consent_evt_id)] = {
        "tenant_id": TENANT_A,
        "consent_event_id": consent_evt_id,
        "purpose": "passive_discovery",
        "decision": "granted",
    }

    writer.write_observation(
        TENANT_A,
        {
            "observation_id": obs_id,
            "device_id": DEVICE_A,
            "envelope_id": env_id,
            "source_id": SOURCE_ID,
            "source_record_id": "rec-1",
            "observed_at": NOW,
            "ingested_at": NOW,
            "collector_version": "1.0.0",
            "normalized_value": {"field_name": "cpu_model", "value": "Example CPU A"},
            "quality_state": "observed",
            "catalog_subject_id": "uad-hw-prod:cpu-a",
            "catalog_kind": "hardware_catalog",
        },
    )
    writer.write_observation_history(
        TENANT_A,
        {
            "history_id": hist_id,
            "device_id": DEVICE_A,
            "attribute": "cpu_model",
            "source_id": SOURCE_ID,
            "source_record_id": "rec-1",
            "revision": 1,
            "envelope_id": env_id,
            "observed_at": NOW,
            "ingested_at": NOW,
            "value": {"value": "Example CPU A"},
            "collector_version": "1.0.0",
        },
    )
    writer.write_observation_history_monthly(
        TENANT_A,
        {
            "history_id": hist_id,
            "device_id": DEVICE_A,
            "attribute": "cpu_model",
            "source_id": SOURCE_ID,
            "source_record_id": "rec-1",
            "revision": 1,
            "envelope_id": env_id,
            "observed_at": NOW,
            "ingested_at": NOW,
            "value": {"value": "Example CPU A"},
            "collector_version": "1.0.0",
        },
    )
    writer.write_device_identifier(
        TENANT_A,
        {
            "device_id": DEVICE_A,
            "namespace": "hostname",
            "identifier": "synthetic-host-01",
            "source_id": SOURCE_ID,
            "first_seen_at": NOW,
        },
    )
    writer.write_device_variable(
        TENANT_A,
        {
            "variable_event_id": var_id,
            "device_id": DEVICE_A,
            "name": "cpu_count",
            "value": 8,
            "envelope_id": env_id,
            "observed_at": NOW,
            "ingested_at": NOW,
        },
    )
    writer.write_software_installation(
        TENANT_A,
        {
            "installation_id": inst_id,
            "device_id": DEVICE_A,
            "envelope_id": env_id,
            "source_id": SOURCE_ID,
            "source_record_id": "sw-1",
            "observed_at": NOW,
            "ingested_at": NOW,
            "collector_version": "1.0.0",
            "normalized_value": {"name": "Example Runtime"},
        },
    )
    assert writer.write_projection_rows(TENANT_A, "replay-v1", [{"key": "k1", "value": 1}]) == 1
    writer.upsert_replay_checkpoint(
        TENANT_A,
        projection_version="replay-v1",
        spec_json={"projection_version": "replay-v1"},
        input_fingerprint="f" * 64,
        next_row=1,
        status="complete",
    )
    assert writer.get_replay_checkpoint(TENANT_A, "replay-v1")["status"] == "complete"

    # Tenant A read repo sees Tenant A rows; Tenant B sees 0 rows.
    assert len(tenant_repo.list_devices(TENANT_A)) == 1
    assert tenant_repo.get_device(TENANT_A, DEVICE_A)["device_id"] == DEVICE_A
    assert tenant_repo.get_device(TENANT_B, DEVICE_A) is None
    assert len(tenant_repo.list_observations(TENANT_A, device_id=DEVICE_A)) == 1
    assert tenant_repo.get_observation(TENANT_A, obs_id)["observation_id"] == obs_id
    assert len(tenant_repo.list_installations(TENANT_A)) == 1
    assert len(tenant_repo.history_as_of(TENANT_A, DEVICE_A, NOW, NOW)) == 1
    assert len(tenant_repo.history_between(TENANT_A, DEVICE_A, NOW, NOW)) == 1
    assert len(tenant_repo.search_private(TENANT_A, "synthetic-host")) == 1
    assert tenant_repo.search_private(TENANT_B, "synthetic-host") == []
    assert len(tenant_repo.list_enrollments(TENANT_A)) == 1
    assert tenant_repo.get_user_profile(TENANT_A, member_id)["display_name"] == "Synthetic Member"
    assert len(tenant_repo.list_memberships(TENANT_A)) == 1
    assert len(tenant_repo.list_consent_events(TENANT_A)) == 1

    # Catalog read repo runs with uad_catalog_reader and uad.tenant_id = ''
    sw_prod_id = "12121212-1212-4121-8121-121212121212"
    conn.state["hardware_products"].append(
        {"product_id": "uad-hw-prod:cpu-a", "vendor_id": "uad-hw-ven:example", "vendor_name": "ExampleVendor", "category": "cpu", "title": "Example CPU A"}
    )
    conn.state["hardware_revisions"].append(
        {"revision_id": "uad-hw-rev:cpu-a-r1", "product_id": "uad-hw-prod:cpu-a", "revision_label": "R1"}
    )
    conn.state["software_products"].append(
        {"product_id": sw_prod_id, "publisher": "ExamplePub", "product_name": "ExampleRuntime"}
    )
    conn.state["software_releases"].append(
        {"release_id": "34343434-3434-4343-8343-343434343434", "product_id": sw_prod_id, "version": "1.2.3"}
    )
    assert len(catalog_repo.list_hardware_products()) == 1
    assert catalog_repo.get_hardware_product("uad-hw-prod:cpu-a")["title"] == "Example CPU A"
    assert len(catalog_repo.list_hardware_revisions("uad-hw-prod:cpu-a")) == 1
    assert len(catalog_repo.list_software_products()) == 1
    assert catalog_repo.get_software_product(sw_prod_id)["product_name"] == "ExampleRuntime"
    assert len(catalog_repo.list_software_releases(sw_prod_id)) == 1
    assert len(catalog_repo.search_catalog("Example")) == 2
    with pytest.raises(ScopeError) as cat_err:
        catalog_repo.search_catalog("Example", tenant_id=TENANT_A)
    assert cat_err.value.reason == "tenant_override_rejected"

    # Retention repo + raw redaction
    conn.state["retention_policies"].append({"tenant_id": TENANT_A, "record_class": "raw_data", "ttl": "30 days"})
    conn.state["consents"].append({"consent_id": consent_evt_id, "tenant_id": TENANT_A, "purpose": "passive_discovery"})
    conn.state["legal_holds"].append({"hold_id": var_id, "tenant_id": TENANT_A, "scope": "tenant", "reason": "audit"})
    assert len(retention_repo.list_policies(TENANT_A)) == 1
    assert len(retention_repo.list_consents(TENANT_A)) == 1
    assert len(retention_repo.list_active_legal_holds(TENANT_A)) == 1
    retention_repo.record_tombstone(
        TENANT_A,
        tombstone_id=hist_id,
        record_class="raw_data",
        record_id=env_id,
        payload_sha256="c" * 64,
        reason="expired_ttl",
        effective_at=NOW,
    )
    assert len(retention_repo.list_tombstones(TENANT_A)) == 1
    retention_repo.record_audit_count(
        TENANT_A,
        run_id=obs_id,
        run_at=NOW,
        record_class="raw_data",
        action="expired_ttl",
        record_count=1,
    )
    assert len(retention_repo.list_audit_counts(TENANT_A)) == 1
    retention_repo.redact_raw_observation(TENANT_A, env_id, "synthetic_retention_test")
    assert conn.state["redacted_envelopes"] == [(TENANT_A, env_id, "synthetic_retention_test")]

    # Confirm no raw UUIDs were ever interpolated directly into SQL strings.
    for sql, params, _ in conn.executed:
        assert TENANT_A not in sql and TENANT_B not in sql


def test_tx_manager_lazy_psycopg_connect_and_autoclose(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = StatefulMockPgConnection()
    seen_dsn: list[str] = []

    class FakePsycopgModule:
        @staticmethod
        def connect(dsn: str) -> StatefulMockPgConnection:
            seen_dsn.append(dsn)
            return conn

    monkeypatch.setitem(sys.modules, "psycopg", FakePsycopgModule)
    tx = PgTxManager("postgresql://postgres:throwaway@127.0.0.1:5432/postgres")
    with tx.transaction(PgRole.UAD_CATALOG_READER):
        pass

    assert seen_dsn == ["postgresql://postgres:throwaway@127.0.0.1:5432/postgres"]
    assert conn.closed is True
    assert conn.tx_history == [(1, "uad_catalog_reader", "", True)]
