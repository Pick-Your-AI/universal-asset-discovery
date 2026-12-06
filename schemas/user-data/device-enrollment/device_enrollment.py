"""Device enrollment exchange (UAD-E07-WP04-T01, #498). Standard library only, Python 3.12+.

1. A tenant admin creates an approval: allowed collector types and versions, the collection
   categories the device will be asked to accept (consent preview), and an expiry no longer
   than ``MAX_MARKER_TTL_SECONDS`` away.
2. The issuer turns the approval into a single-use marker. The marker value is returned
   once; the server keeps only its SHA-256 hash. No log, record or error holds the value.
3. The device redeems the marker for a claimed tenant, presenting its collector type and
   version and the categories it accepts. Redemption fails for an unknown, expired, replayed,
   wrong-tenant or revoked marker, a collector or version not allowed, or categories that do
   not exactly match the preview. Every failure looks the same from outside
   (``enrollment_denied``); the reason is kept only in the internal audit log.
4. Success creates an enrollment record: new device UUID, approving actor, time, collector
   and accepted categories.

Lifecycle: ``enrolled`` <-> ``suspended``; ``revoked`` is terminal. Re-enrolling uses a new
approval and marker, gets a new device UUID (as in #243) and points to the earlier record
with ``re_enrollment_of``; earlier records are never changed. Everything is tenant-scoped:
another tenant's approval or enrollment is reported as unknown. Time comes from a clock the
caller passes in, so tests use a fake clock.

Credential rotation and revocation after enrollment are covered by #1157.
"""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

MAX_MARKER_TTL_SECONDS = 900
ADMIN_ROLES = ("owner", "admin")


class EnrollmentError(Exception):
    pass


class EnrollmentDenied(EnrollmentError):
    """Generic external refusal. ``reason`` is internal only."""

    def __init__(self, reason: str):
        super().__init__("enrollment_denied")
        self.reason = reason


class UnknownRecord(EnrollmentError):
    pass


def _t(value: str) -> datetime:
    return datetime.fromisoformat(value)


def marker_hash(marker: str) -> str:
    return "sha256:" + hashlib.sha256(marker.encode("utf-8")).hexdigest()


class EnrollmentService:
    def __init__(self, roles: dict, marker_factory: Callable[[], str], device_id_factory: Callable[[], str] | None = None):
        self.roles = roles                         # (tenant_id, principal_id) -> role
        self._new_marker = marker_factory          # fake issuer in tests
        self._new_device_id = device_id_factory or (lambda: str(uuid.uuid4()))
        self.approvals: dict[str, dict] = {}
        self.markers: dict[str, dict] = {}         # marker hash -> {approval_id, used_at}
        self.enrollments: dict[str, dict] = {}
        self.audit: list[dict] = []

    def _log(self, event, **detail):
        self.audit.append({"event": event, **detail})

    def create_approval(self, tenant_id, approval_id, actor, collectors, categories, expires_at, now) -> str:
        if self.roles.get((tenant_id, actor)) not in ADMIN_ROLES:
            raise EnrollmentError("only a tenant owner or admin may approve enrollment")
        if not collectors or not categories:
            raise EnrollmentError("an approval needs allowed collectors and collection categories")
        ttl = (_t(expires_at) - _t(now)).total_seconds()
        if not 0 < ttl <= MAX_MARKER_TTL_SECONDS:
            raise EnrollmentError(f"marker lifetime must be 1 to {MAX_MARKER_TTL_SECONDS} seconds")
        self.approvals[approval_id] = {"tenant_id": tenant_id, "actor": actor, "collectors": copy.deepcopy(collectors),
                                       "categories": sorted(categories), "expires_at": expires_at,
                                       "created_at": now, "revoked_at": None, "re_enrollment_of": None}
        self._log("approval_created", tenant_id=tenant_id, approval_id=approval_id, actor=actor, at=now)
        return approval_id

    def set_re_enrollment(self, tenant_id, approval_id, previous_enrollment_id) -> None:
        approval = self._approval(tenant_id, approval_id)
        previous = self._enrollment(tenant_id, previous_enrollment_id)
        if previous["status"] != "revoked":
            raise EnrollmentError("re-enrollment needs the earlier enrollment to be revoked first")
        approval["re_enrollment_of"] = previous_enrollment_id

    def issue_marker(self, tenant_id, approval_id) -> str:
        self._approval(tenant_id, approval_id)
        marker = self._new_marker()
        self.markers[marker_hash(marker)] = {"approval_id": approval_id, "used_at": None}
        self._log("marker_issued", tenant_id=tenant_id, approval_id=approval_id)
        return marker

    def revoke_approval(self, tenant_id, approval_id, actor, now) -> None:
        self._approval(tenant_id, approval_id)["revoked_at"] = now
        self._log("approval_revoked", tenant_id=tenant_id, approval_id=approval_id, actor=actor, at=now)

    def _approval(self, tenant_id, approval_id):
        approval = self.approvals.get(approval_id)
        if approval is None or approval["tenant_id"] != tenant_id:
            raise UnknownRecord(approval_id)
        return approval

    def _enrollment(self, tenant_id, enrollment_id):
        record = self.enrollments.get(enrollment_id)
        if record is None or record["tenant_id"] != tenant_id:
            raise UnknownRecord(enrollment_id)
        return record

    def _deny(self, reason, claimed_tenant, now):
        self._log("enrollment_denied", reason=reason, claimed_tenant=claimed_tenant, at=now)
        raise EnrollmentDenied(reason)

    def redeem(self, claimed_tenant, marker, collector, accepted_categories, enrollment_id, now) -> dict:
        entry = self.markers.get(marker_hash(marker))
        if entry is None:
            self._deny("unknown_marker", claimed_tenant, now)
        approval = self.approvals[entry["approval_id"]]
        if approval["tenant_id"] != claimed_tenant:
            self._deny("wrong_tenant", claimed_tenant, now)
        if approval["revoked_at"] is not None and _t(approval["revoked_at"]) <= _t(now):
            self._deny("approval_revoked", claimed_tenant, now)
        if _t(now) >= _t(approval["expires_at"]):
            self._deny("marker_expired", claimed_tenant, now)
        if entry["used_at"] is not None:
            self._deny("marker_replayed", claimed_tenant, now)
        allowed = {c["type"]: set(c["versions"]) for c in approval["collectors"]}
        if collector.get("version") not in allowed.get(collector.get("type"), set()):
            self._deny("collector_not_allowed", claimed_tenant, now)
        if sorted(accepted_categories) != approval["categories"]:
            self._deny("consent_preview_mismatch", claimed_tenant, now)
        entry["used_at"] = now
        record = {"enrollment_id": enrollment_id, "tenant_id": claimed_tenant, "device_id": str(uuid.UUID(self._new_device_id())),
                  "approval_id": entry["approval_id"], "actor": approval["actor"], "enrolled_at": now,
                  "collector": dict(collector), "collection_categories": list(approval["categories"]),
                  "re_enrollment_of": approval["re_enrollment_of"], "status": "enrolled", "status_history": []}
        self.enrollments[enrollment_id] = record
        self._log("enrolled", tenant_id=claimed_tenant, enrollment_id=enrollment_id, actor=approval["actor"], at=now)
        return copy.deepcopy(record)

    def set_status(self, tenant_id, enrollment_id, status, actor, now) -> None:
        record = self._enrollment(tenant_id, enrollment_id)
        allowed = {"enrolled": {"suspended", "revoked"}, "suspended": {"enrolled", "revoked"}, "revoked": set()}
        if status not in allowed[record["status"]]:
            raise EnrollmentError(f"cannot move from {record['status']} to {status}")
        record["status_history"].append({"from": record["status"], "to": status, "actor": actor, "at": now})
        record["status"] = status
        self._log(f"enrollment_{status}", tenant_id=tenant_id, enrollment_id=enrollment_id, actor=actor, at=now)

    def lineage(self, tenant_id, enrollment_id) -> list[str]:
        chain, current = [], self._enrollment(tenant_id, enrollment_id)
        while current is not None:
            chain.append(current["enrollment_id"])
            previous = current["re_enrollment_of"]
            current = self._enrollment(tenant_id, previous) if previous else None
        return chain


def run_case(case: dict, roles: list) -> list[str]:
    markers = iter(case.get("issuer_markers", []))
    devices = iter(case.get("device_ids", []))
    service = EnrollmentService({(r["tenant_id"], r["principal_id"]): r["role"] for r in roles},
                                lambda: next(markers), (lambda: next(devices)) if "device_ids" in case else None)
    issued, snapshots, failures = {}, {}, []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "approve":
                result = service.create_approval(step["tenant"], step["approval"], step["actor"], step["collectors"],
                                                 step["categories"], step["expires_at"], step["now"])
            elif op == "re_enrollment":
                result = service.set_re_enrollment(step["tenant"], step["approval"], step["previous"])
            elif op == "issue":
                issued[step["as"]] = service.issue_marker(step["tenant"], step["approval"])
                result = None
            elif op == "revoke_approval":
                result = service.revoke_approval(step["tenant"], step["approval"], step["actor"], step["now"])
            elif op == "redeem":
                record = service.redeem(step["tenant"], issued.get(step["marker"], step["marker"]), step["collector"],
                                        step["categories"], step["enrollment"], step["now"])
                result = {k: record[k] for k in step.get("expect", {})}
            elif op == "status":
                result = service.set_status(step["tenant"], step["enrollment"], step["status"], step["actor"], step["now"])
            elif op == "snapshot":
                snapshots[step["as"]] = copy.deepcopy(service._enrollment(step["tenant"], step["enrollment"]))
                continue
            elif op == "unchanged_since":
                current = service._enrollment(step["tenant"], step["enrollment"])
                if current != snapshots[step["snapshot"]]:
                    failures.append(f"{where}: earlier enrollment record changed")
                continue
            elif op == "lineage":
                result = service.lineage(step["tenant"], step["enrollment"])
            elif op == "count":
                result = len(service.enrollments)
            elif op == "last_denial":
                denials = [e for e in service.audit if e["event"] == "enrollment_denied"]
                result = denials[-1]["reason"] if denials else None
            else:
                failures.append(f"{where}: unknown op")
                continue
        except EnrollmentDenied as error:
            if step.get("expect_error") != "EnrollmentDenied" or str(error) != "enrollment_denied":
                failures.append(f"{where}: unexpected denial ({error.reason})")
            elif step.get("expect_reason") and error.reason != step["expect_reason"]:
                failures.append(f"{where}: internal reason {error.reason} != {step['expect_reason']}")
            continue
        except EnrollmentError as error:
            if step.get("expect_error") != type(error).__name__:
                failures.append(f"{where}: unexpected {type(error).__name__}: {error}")
            continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    state = json.dumps([service.approvals, service.markers, service.enrollments, service.audit], default=str)
    for marker in issued.values():
        if marker in state:
            failures.append(f"{case['name']}: a marker value is stored or logged")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture["roles"])]


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/uad/tenant-device/device-enrollment.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
