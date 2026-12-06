"""Retention management (#523 / UAD-E07-WP18-T01). Standard library only, Python 3.12+.

Stdlib versioned contract, not a database binding; DDL, authorization and retention wiring
belong to the PostgreSQL/API owners. A management layer over the retention engine
(database/retention/retention_policy.py, #1081), whose precedence it keeps: active legal hold,
then consent revocation, then ``created_at + TTL <= now``.

Rules (all fail closed):
  1. Policies are versioned per tenant with ``effective_from``. A dry run at time t uses the
     version in force at t. A tenant without a policy in force cannot be planned.
  2. A policy version must set a TTL for every retention class, each inside the configured
     platform bounds for that class; anything else (unknown class, missing class, negative or
     out-of-bounds days) is refused. No numbers are built in: bounds are configuration.
  3. ``dry_run`` sees only the caller's tenant, runs on a copy (nothing changes), and lists for
     each scoped record its action, its exact UTC expiry instant and its hold, plus the
     tombstones a run would write. Backup retention is reported separately, from the backup
     catalog, with each backup's own expiry.
  4. ``execute`` is a separate, authorized step: it needs a dry-run plan id, an approving owner
     who is not the planner, and the same policy version and record digest as when planned.
     It runs the engine for that tenant only and emits the plan's tombstones. Repeating it emits
     nothing new.
  5. Another tenant's plan or records give the same ``not_found`` as missing ones.

Fixture tests verify contract mechanics only; they claim no policy or legal compliance.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]  # services/api/user-data/retention-management -> repo root
PLANNER_ROLES = ("owner", "admin")
APPROVER_ROLES = ("owner",)


def _load_retention():
    name = "uad_retention_policy_for_management"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "database/retention/retention_policy.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec so dataclasses resolve their module
        spec.loader.exec_module(module)
    return sys.modules[name]


def _t(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp without offset: {value}")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RetentionRefused(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(code)
        self.code, self.reason = code, reason


class RetentionManagement:
    def __init__(self, fixture: dict):
        self.rp = _load_retention()
        data = copy.deepcopy(fixture)
        self.bounds = data["platform_bounds"]
        self.roles = {(m["tenant_id"], m["account_id"]): m["role"] for m in data["members"]}
        self.records = {r["record_id"]: r for r in data["records"]}
        self.holds = data["holds"]
        self.consents = data.get("consents", [])
        self.backups = data["backups"]
        self.policies: dict[str, list[dict]] = {}
        self.plans: dict[str, dict] = {}
        self.emitted: dict[str, object] = {}
        self.audit: list[dict] = []
        for version in data["policy_versions"]:
            self.add_policy_version(version)

    # -- policies ------------------------------------------------------------------------
    def add_policy_version(self, version: dict) -> None:
        classes = {c.value for c in self.rp.RetentionClass}
        ttl = version.get("ttl_days", {})
        unknown, missing = set(ttl) - classes, classes - set(ttl)
        if unknown or missing:
            raise RetentionRefused("invalid_policy", f"unknown {sorted(unknown)}, missing {sorted(missing)}")
        for cls, days in ttl.items():
            low, high = self.bounds[cls]
            if not isinstance(days, int) or isinstance(days, bool) or not low <= days <= high:
                raise RetentionRefused("invalid_policy", f"{cls} must be {low}..{high} days, got {days!r}")
        versions = self.policies.setdefault(version["tenant_id"], [])
        if any(v["version"] == version["version"] for v in versions):
            raise RetentionRefused("invalid_policy", "policy version already exists")
        _t(version["effective_from"])
        versions.append(dict(version))
        versions.sort(key=lambda v: _t(v["effective_from"]))

    def policy_at(self, tenant_id, at):
        in_force = [v for v in self.policies.get(tenant_id, []) if _t(v["effective_from"]) <= _t(at)]
        if not in_force:
            raise RetentionRefused("no_policy", "no retention policy in force for the tenant")
        return in_force[-1]

    # -- engine --------------------------------------------------------------------------
    def _engine(self, tenant_id, policy, at):
        rp = self.rp
        engine = rp.RetentionEngine(rp.VirtualClock(_t(at)))
        engine.set_policy(rp.TenantPolicy(tenant_id, {rp.RetentionClass(c): timedelta(days=d) for c, d in policy["ttl_days"].items()}))
        for r in self.records.values():
            if r["tenant_id"] == tenant_id:
                engine.records[r["record_id"]] = self._record(r)
        for h in self.holds:
            if h["tenant_id"] == tenant_id:
                engine.holds[h["hold_id"]] = rp.LegalHold(h["hold_id"], h["tenant_id"], h["scope"], h["target_id"],
                                                         _t(h["placed_at"]), _t(h["released_at"]) if h["released_at"] else None)
        for c in self.consents:
            if c["tenant_id"] == tenant_id:
                engine.consents[(tenant_id, c["device_id"])] = rp.Consent(tenant_id, c["device_id"], _t(c["revoked_at"]) if c["revoked_at"] else None)
        return engine

    def _record(self, r):
        rp = self.rp
        return rp.Record(r["record_id"], r["tenant_id"], rp.RetentionClass(r["record_class"]), _t(r["created_at"]),
                         r["payload_sha256"], r.get("device_id"), r.get("source_id"), r.get("source_record_id"))

    def _digest(self, tenant_id):
        rows = sorted((r["record_id"], r["payload_sha256"]) for r in self.records.values() if r["tenant_id"] == tenant_id)
        return "sha256:" + hashlib.sha256(json.dumps(rows).encode()).hexdigest()

    def _member(self, tenant_id, account_id, allowed):
        if self.roles.get((tenant_id, account_id)) not in allowed:
            raise RetentionRefused("forbidden", "role not allowed for this retention step")

    # -- API -----------------------------------------------------------------------------
    def dry_run(self, tenant_id, planner, plan_id, at) -> dict:
        self._member(tenant_id, planner, PLANNER_ROLES)
        policy = self.policy_at(tenant_id, at)
        engine = self._engine(tenant_id, policy, at)
        before = copy.deepcopy(self.records)
        report = engine.sweep(dry_run=True)
        if self.records != before:  # a dry run never changes the store (explicit check, not an assert)
            raise RuntimeError("dry run changed the record store")
        rows = []
        for decision in report.decisions:
            record = self.records[decision.record_id]
            expires = _t(record["created_at"]) + timedelta(days=policy["ttl_days"][record["record_class"]])
            rows.append({"record_id": decision.record_id, "record_class": record["record_class"],
                         "action": decision.action.value, "expires_at": _iso(expires),
                         "hold_id": decision.detail if decision.action.value == "held" else None})
        backups = []
        for b in sorted((b for b in self.backups if b["tenant_id"] == tenant_id), key=lambda b: b["backup_id"]):
            expires = _t(b["created_at"]) + timedelta(days=policy["ttl_days"]["platform_backups"])
            backups.append({"backup_id": b["backup_id"], "expires_at": _iso(expires),
                            "state": "expired" if _t(at) >= expires else "retained", "records": len(b["record_ids"])})
        plan = {"plan_id": plan_id, "tenant_id": tenant_id, "planned_by": planner, "planned_at": at,
                "policy_version": policy["version"], "record_digest": self._digest(tenant_id), "records": rows,
                "would_tombstone": sorted(t.record_id for t in report.tombstones),
                "counts": {f"{c}:{a}": n for (_, c, a), n in sorted(report.counts.items())},
                "backups": backups, "state": "planned"}
        self.plans[plan_id] = plan
        self.audit.append({"event": "dry_run", "plan_id": plan_id, "tenant_id": tenant_id, "at": at})
        return copy.deepcopy(plan)

    def execute(self, tenant_id, plan_id, approver, at) -> dict:
        plan = self.plans.get(plan_id)
        if plan is None or plan["tenant_id"] != tenant_id:
            raise RetentionRefused("not_found", "plan missing or in another tenant")
        if plan["state"] == "executed":
            return {"plan_id": plan_id, "state": "executed", "tombstones_emitted": []}
        self._member(tenant_id, approver, APPROVER_ROLES)
        if approver == plan["planned_by"]:
            raise RetentionRefused("forbidden", "the approver must not be the planner")
        if self.policy_at(tenant_id, plan["planned_at"])["version"] != plan["policy_version"] or self._digest(tenant_id) != plan["record_digest"]:
            raise RetentionRefused("stale_plan", "policy or records changed since the dry run; plan again")
        engine = self._engine(tenant_id, self.policy_at(tenant_id, plan["planned_at"]), plan["planned_at"])
        report = engine.sweep(dry_run=False)
        emitted = []
        for tombstone in report.tombstones:
            if tombstone.tombstone_id not in self.emitted:
                self.emitted[tombstone.tombstone_id] = tombstone
                emitted.append(tombstone.record_id)
        for decision in report.decisions:
            if decision.action.value in ("expired_ttl", "expired_consent"):
                self.records.pop(decision.record_id, None)
        plan.update(state="executed", approved_by=approver, executed_at=at)
        self.audit.append({"event": "executed", "plan_id": plan_id, "tenant_id": tenant_id, "at": at, "tombstones": len(emitted)})
        return {"plan_id": plan_id, "state": "executed", "tombstones_emitted": sorted(emitted)}

    def scheduled(self, at) -> list[str]:
        """Scheduler: dry-run plans for every tenant with a policy in force. It never executes."""
        plans = []
        for tenant_id in sorted(self.policies):
            planner = next((a for (t, a), r in sorted(self.roles.items()) if t == tenant_id and r in PLANNER_ROLES), None)
            try:
                plan_id = f"scheduled/{tenant_id}/{at}"
                self.dry_run(tenant_id, planner, plan_id, at)
                plans.append(plan_id)
            except RetentionRefused:
                continue
        return plans


def run_case(case: dict, fixture: dict) -> list[str]:
    service = RetentionManagement(fixture)
    failures = []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "dry_run":
                plan = service.dry_run(step["tenant"], step["planner"], step["plan_id"], step["at"])
                view = {"actions": {r["record_id"]: r["action"] for r in plan["records"]},
                        "expires_at": {r["record_id"]: r["expires_at"] for r in plan["records"]},
                        "holds": {r["record_id"]: r["hold_id"] for r in plan["records"] if r["hold_id"]},
                        "would_tombstone": plan["would_tombstone"], "backups": plan["backups"],
                        "policy_version": plan["policy_version"], "record_ids": [r["record_id"] for r in plan["records"]]}
                result = {k: view[k] for k in step.get("expect", view)}
            elif op == "execute":
                result = service.execute(step["tenant"], step["plan_id"], step["approver"], step["at"])
            elif op == "add_policy":
                result = service.add_policy_version(step["version"])
            elif op == "scheduled":
                result = service.scheduled(step["at"])
            elif op == "record_ids":
                result = sorted(service.records)
            else:
                failures.append(f"{where}: unknown op")
                continue
        except RetentionRefused as error:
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
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture)]


if __name__ == "__main__":
    default = ROOT / "tests/fixtures/uad/tenant-device/retention-management.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
