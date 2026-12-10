"""Verified user_data deletion (#522 / UAD-E07-WP17-T01). Standard library only, Python 3.12+.

Stdlib versioned contract, not a database binding; DDL, authorization and retention wiring
belong to the PostgreSQL/API owners. Builds on, without changing them:
  - the retention engine (database/retention/retention_policy.py, #1081): legal holds, the
    payload-free tombstone format with UUIDv5 ids, and restore reconciliation;
  - scoped user_data access (#519) and user-device association (#512): a shared device keeps
    other principals' records.

Rules (all fail closed):
  1. A request names a scope (``principal``, ``device`` or ``tenant``) and a target in the
     caller's tenant. A target in another tenant, or a missing one, gives the same
     ``not_found`` refusal. A principal may request its own deletion; anything else needs a
     tenant admin.
  2. Nothing runs until the request is verified: by a different tenant admin, or for a
     principal's own request by that principal with re-authentication evidence.
  3. Execution removes in-scope user_data records from active views, writes a tombstone per
     record, removes derived views (projections, search entries) and invalidates exports that
     contain them. It never removes: records under an active legal hold (reported with the
     hold id), ``audit_logs`` records (immutable; reported), other principals' records on a
     shared device (reported), or any catalog entity (catalogs are only referenced by id).
  4. Execution is idempotent: a retry gives the same report and writes no second tombstone.
  5. Replay safety: a late delivery of a tombstoned record (same record id, or same source
     record) is refused; a backup restore drops tombstoned records through the retention
     engine's ``reconcile_restore``. Backups still holding deleted data are reported with their
     expiry, never claimed as already cleared.

Fixture tests verify contract mechanics only; they claim no policy or legal compliance.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]  # services/api/user-data/user-data-deletion -> repo root
SCOPES = ("principal", "device", "tenant")
REASON = "deleted_on_request"


def _load_retention():
    name = "uad_retention_policy_for_deletion"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "database/retention/retention_policy.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec so dataclasses resolve their module
        spec.loader.exec_module(module)
    return sys.modules[name]


def _t(value):
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class DeletionRefused(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(code)
        self.code, self.reason = code, reason


class DeletionService:
    def __init__(self, fixture: dict, catalogs: dict | None = None):
        self.rp = _load_retention()
        data = copy.deepcopy(fixture)
        self.roles = {(m["tenant_id"], m["principal_id"]): m["role"] for m in data["members"]}
        self.records = {r["record_id"]: r for r in data["records"]}
        self.derived = {d["derived_id"]: d for d in data["derived_views"]}
        self.exports = {e["export_id"]: dict(e, state="valid") for e in data["exports"]}
        self.backups = data["backups"]
        self.holds = {h["hold_id"]: self.rp.LegalHold(h["hold_id"], h["tenant_id"], h["scope"], h["target_id"],
                                                     _t(h["placed_at"]), _t(h["released_at"]) if h["released_at"] else None)
                      for h in data["holds"]}
        self.policies = data["retention_days"]
        self.catalogs = catalogs if catalogs is not None else {}
        self.requests: dict[str, dict] = {}
        self.tombstones: dict[str, object] = {}
        self.audit: list[dict] = []

    # -- helpers -------------------------------------------------------------------------
    def _refuse(self, code, reason, **detail):
        self.audit.append({"event": "refused", "code": code, "reason": reason, **detail})
        raise DeletionRefused(code, reason)

    def _rp_record(self, r):
        return self.rp.Record(r["record_id"], r["tenant_id"], self.rp.RetentionClass(r["record_class"]), _t(r["created_at"]),
                              r["payload_sha256"], r.get("device_id"), r.get("source_id"), r.get("source_record_id"))

    def _target_exists(self, tenant_id, scope, target):
        if scope == "tenant":
            return target == tenant_id
        key = "principal_id" if scope == "principal" else "device_id"
        return any(r["tenant_id"] == tenant_id and r.get(key) == target for r in self.records.values()) or \
            (scope == "principal" and (tenant_id, target) in self.roles)

    def _in_scope(self, request, record):
        if record["tenant_id"] != request["tenant_id"]:
            return False
        if request["scope"] == "tenant":
            return True
        key = "principal_id" if request["scope"] == "principal" else "device_id"
        return record.get(key) == request["target"]

    # -- API -----------------------------------------------------------------------------
    def request(self, tenant_id, request_id, scope, target, requester, at) -> dict:
        if scope not in SCOPES:
            self._refuse("invalid_request", f"unknown scope {scope}")
        if not self._target_exists(tenant_id, scope, target):
            self._refuse("not_found", "target missing or in another tenant", tenant_id=tenant_id)
        is_admin = self.roles.get((tenant_id, requester)) in ("owner", "admin")
        if not is_admin and not (scope == "principal" and target == requester and (tenant_id, requester) in self.roles):
            self._refuse("forbidden", "only a tenant admin, or a principal for itself, may request deletion")
        if request_id in self.requests:
            existing = self.requests[request_id]
            if existing["tenant_id"] != tenant_id:
                # Same refusal as a foreign target: never reveal another tenant's request.
                self._refuse("not_found", "request missing or in another tenant", tenant_id=tenant_id)
            return dict(existing)
        self.requests[request_id] = {"request_id": request_id, "tenant_id": tenant_id, "scope": scope, "target": target,
                                     "requested_by": requester, "requested_at": at, "state": "requested", "report": None}
        self.audit.append({"event": "requested", "request_id": request_id, "tenant_id": tenant_id, "at": at})
        return dict(self.requests[request_id])

    def _request(self, tenant_id, request_id):
        request = self.requests.get(request_id)
        if request is None or request["tenant_id"] != tenant_id:
            self._refuse("not_found", "request missing or in another tenant")
        return request

    def verify(self, tenant_id, request_id, verifier, evidence, at) -> dict:
        request = self._request(tenant_id, request_id)
        if request["state"] != "requested":
            return dict(request)
        self_service = (request["scope"] == "principal" and verifier == request["target"] == request["requested_by"]
                        and (evidence or {}).get("kind") == "reauthentication")
        second_admin = self.roles.get((tenant_id, verifier)) in ("owner", "admin") and verifier != request["requested_by"]
        if not (self_service or second_admin):
            self._refuse("forbidden", "verification needs a different tenant admin or the principal's re-authentication")
        request.update(state="verified", verified_by=verifier, verified_at=at)
        self.audit.append({"event": "verified", "request_id": request_id, "at": at})
        return dict(request)

    def execute(self, tenant_id, request_id, at) -> dict:
        request = self._request(tenant_id, request_id)
        if request["state"] in ("completed", "completed_with_holds"):
            return copy.deepcopy(request["report"])  # retry: same report, nothing new
        if request["state"] != "verified":
            self._refuse("not_verified", "a request runs only after verification")
        now = _t(at)
        deleted, held, audit_kept, shared_kept = [], [], [], []
        devices_of_target = {r.get("device_id") for r in self.records.values()
                             if request["scope"] == "principal" and r["tenant_id"] == tenant_id and r.get("principal_id") == request["target"]}
        for record_id in sorted(self.records):
            record = self.records[record_id]
            if not self._in_scope(request, record):
                if request["scope"] == "principal" and record["tenant_id"] == tenant_id and record.get("device_id") in devices_of_target - {None}:
                    shared_kept.append(record_id)
                continue
            if record["record_class"] == "audit_logs":
                audit_kept.append(record_id)
                continue
            rp_record = self._rp_record(record)
            hold = next((h for h in self.holds.values() if h.covers(rp_record, now)), None)
            if hold is not None:
                held.append({"record_id": record_id, "hold_id": hold.hold_id})
                continue
            deleted.append(record_id)
        derived_removed, exports_invalidated = [], []
        for record_id in deleted:
            record = self.records.pop(record_id)
            tombstone_id = str(uuid.uuid5(self.rp.TOMBSTONE_NAMESPACE, f"{record['tenant_id']}:{record_id}"))
            self.tombstones.setdefault(tombstone_id, self.rp.Tombstone(
                tombstone_id, record["tenant_id"], self.rp.RetentionClass(record["record_class"]), record_id,
                record.get("device_id"), record.get("source_id"), record.get("source_record_id"),
                record["payload_sha256"], REASON, now))
            for derived_id in [d for d, v in self.derived.items() if v["from_record_id"] == record_id]:
                self.derived.pop(derived_id)
                derived_removed.append(derived_id)
            for export in self.exports.values():
                if record_id in export["record_ids"] and export["state"] == "valid":
                    export["state"] = "invalidated"
                    exports_invalidated.append(export["export_id"])
        backups_pending = sorted(({"backup_id": b["backup_id"], "expires_at": b["expires_at"]}
                                  for b in self.backups if b["tenant_id"] == tenant_id and {r["record_id"] for r in b["records"]} & set(deleted)),
                                 key=lambda b: b["backup_id"])
        state = "completed_with_holds" if held else "completed"
        report = {"request_id": request_id, "state": state, "deleted": deleted, "tombstones": len(deleted), "held": held,
                  "audit_retained": audit_kept, "shared_device_retained": shared_kept,
                  "derived_removed": sorted(derived_removed), "exports_invalidated": sorted(set(exports_invalidated)),
                  "backups_pending": backups_pending}
        request.update(state=state, report=report, executed_at=at)
        self.audit.append({"event": state, "request_id": request_id, "at": at, "deleted": len(deleted), "held": len(held)})
        return copy.deepcopy(report)

    def ingest(self, record: dict) -> str:
        """A late delivery is refused if its record, or its source record, was deleted."""
        for t in self.tombstones.values():
            if t.tenant_id == record["tenant_id"] and (t.record_id == record["record_id"] or (
                    record.get("source_record_id") and (t.source_id, t.source_record_id) == (record.get("source_id"), record["source_record_id"]))):
                self.audit.append({"event": "replay_refused", "record_id": record["record_id"]})
                return "refused_tombstoned"
        self.records[record["record_id"]] = dict(record)
        return "stored"

    def reconcile_restore(self, backup_id, at) -> dict:
        backup = next(b for b in self.backups if b["backup_id"] == backup_id)
        engine = self.rp.RetentionEngine(self.rp.VirtualClock(_t(at)))
        engine.policies = {t: self.rp.TenantPolicy(t, {self.rp.RetentionClass(c): timedelta(days=d) for c, d in days.items()})
                           for t, days in self.policies.items()}
        engine.holds = dict(self.holds)
        engine.tombstones = list(self.tombstones.values())
        snapshot = [self._rp_record(r) for r in backup["records"]]
        report = engine.reconcile_restore(backup_id, snapshot)
        return {"kept": list(report.kept), "removed": list(report.removed), "held": list(report.held)}

    def active_record_ids(self, tenant_id):
        return sorted(r for r, v in self.records.items() if v["tenant_id"] == tenant_id)


def run_case(case: dict, fixture: dict) -> list[str]:
    catalogs = copy.deepcopy(fixture["catalog_sample"])
    before_catalogs = json.dumps(catalogs, sort_keys=True)
    service = DeletionService(fixture, catalogs)
    failures = []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "request":
                result = service.request(step["tenant"], step["request_id"], step["scope"], step["target"], step["requester"], step["at"])["state"]
            elif op == "verify":
                result = service.verify(step["tenant"], step["request_id"], step["verifier"], step.get("evidence"), step["at"])["state"]
            elif op == "execute":
                report = service.execute(step["tenant"], step["request_id"], step["at"])
                result = {k: report[k] for k in step.get("expect", report)}
            elif op == "ingest":
                result = service.ingest(step["record"])
            elif op == "restore":
                result = service.reconcile_restore(step["backup_id"], step["at"])
            elif op == "active":
                result = service.active_record_ids(step["tenant"])
            elif op == "tombstone_count":
                result = len(service.tombstones)
            elif op == "export_states":
                result = {k: v["state"] for k, v in sorted(service.exports.items())}
            else:
                failures.append(f"{where}: unknown op")
                continue
        except DeletionRefused as error:
            if step.get("expect_error") != error.code:
                failures.append(f"{where}: unexpected refusal {error.code} ({error.reason})")
            continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    if json.dumps(catalogs, sort_keys=True) != before_catalogs:
        failures.append(f"{case['name']}: a catalog was modified")
    for tombstone in service.tombstones.values():
        if any(key in vars(tombstone) for key in ("raw_value", "normalized_value", "payload")):
            failures.append(f"{case['name']}: a tombstone carries payload")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture)]


if __name__ == "__main__":
    default = ROOT / "tests/fixtures/uad/tenant-device/user-data-deletion.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
