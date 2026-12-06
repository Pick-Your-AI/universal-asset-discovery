"""Device registration (UAD-E07-WP05-T01, #499). Standard library only, Python 3.12+.

Binds a redeemed enrollment (#498) and a device UUID from the UUID issuer (#500) into one
tenant-scoped registration in ``user_data``.

* Binding: the enrollment step obtains its device UUID from the issuer for request
  (tenant, ``enrollment_id``). Registration checks that provenance and never issues a UUID
  itself; a UUID the issuer did not issue for this tenant and enrollment is refused (a forged
  or foreign UUID never binds). New UUIDs are issued only when a replacement is decided.
* Idempotent: registering the same enrollment again returns the original registration and UUID.
* Only enrollments in state ``enrolled`` register. Collector claims keep ``collector_type``,
  ``collector_version`` and ``collector_instance_id`` only; every other claim (host name, serial,
  MAC, owner) is dropped and only its name is recorded, so a host name can never bind a device.
* A replacement enrollment (``replaces_registration``) stays ``pending_decision`` until an admin
  decides, with evidence:
    - ``same_device_reinstall``: new registration with ``re_registration_of`` and a new UUID that
      ``replaces`` the old one (#500); the old registration becomes ``retired`` (not edited
      otherwise);
    - ``new_device``: new registration and UUID, the old registration untouched.
* Lifecycle: ``registered`` <-> ``suspended``; ``revoked`` and ``retired`` are terminal. Every
  change is appended to the registration's history.
* ``authenticate`` lets a collector in only for a ``registered`` registration of the same tenant,
  device UUID and collector instance. Every other case fails closed with the same answer.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEPT_CLAIMS = ("collector_type", "collector_version", "collector_instance_id")


def _load_uuid_issuer():
    name = "uad_device_uuid_generation_for_registration"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HERE.parent / "device-uuid-generation" / "device_uuid_generation.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class RegistrationError(Exception):
    pass


class RegistrationDenied(RegistrationError):
    """Generic refusal; the reason is kept in the audit log only."""

    def __init__(self, reason):
        super().__init__("registration_denied")
        self.reason = reason


class RegistrationService:
    def __init__(self, issuer=None):
        self.issuer = issuer or _load_uuid_issuer().DeviceUuidIssuer()
        self.registrations: dict[str, dict] = {}
        self.audit: list[dict] = []
        self._n = 0

    def _deny(self, reason, **detail):
        self.audit.append({"event": "denied", "reason": reason, **detail})
        raise RegistrationDenied(reason)

    def _by_enrollment(self, tenant_id, enrollment_id):
        return next((r for r in self.registrations.values()
                     if r["tenant_id"] == tenant_id and r["enrollment_id"] == enrollment_id), None)

    def _get(self, tenant_id, registration_id):
        record = self.registrations.get(registration_id)
        if record is None or record["tenant_id"] != tenant_id:
            raise RegistrationError("registration not found in tenant")
        return record

    def register(self, enrollment: dict, claims: dict, at: str, replaces_registration: str | None = None) -> dict:
        tenant_id, enrollment_id = enrollment.get("tenant_id"), enrollment.get("enrollment_id")
        if not tenant_id or not enrollment_id:
            self._deny("enrollment_incomplete")
        existing = self._by_enrollment(tenant_id, enrollment_id)
        if existing is not None:
            return copy.deepcopy(existing)
        if enrollment.get("status") != "enrolled":
            self._deny("enrollment_not_active", enrollment_id=enrollment_id)
        missing = [k for k in KEPT_CLAIMS if not claims.get(k)]
        if missing:
            self._deny("collector_claims_missing", missing=missing)
        if claims["collector_type"] != enrollment.get("collector", {}).get("type") or \
                claims["collector_version"] != enrollment.get("collector", {}).get("version"):
            self._deny("collector_not_enrolled", enrollment_id=enrollment_id)
        if replaces_registration is not None:
            self._get(tenant_id, replaces_registration)
            if enrollment.get("device_id") is not None:
                self._deny("replacement_enrollment_has_uuid", enrollment_id=enrollment_id)
            status, device_uuid = "pending_decision", None
        else:
            # The enrollment step obtained its UUID from the issuer for (tenant, enrollment_id).
            # Registration only verifies that provenance; it never issues here.
            provenance = self.issuer.records.get(enrollment.get("device_id"))
            if provenance is None or provenance["tenant_id"] != tenant_id or provenance["request_id"] != enrollment_id:
                self._deny("device_uuid_not_issued_for_enrollment", enrollment_id=enrollment_id)
            status, device_uuid = "registered", provenance["device_uuid"]
        self._n += 1
        record = {"registration_id": f"reg-{self._n}", "tenant_id": tenant_id, "enrollment_id": enrollment_id,
                  "device_uuid": device_uuid, "collector": {k: claims[k] for k in KEPT_CLAIMS},
                  "ignored_claims": sorted(k for k in claims if k not in KEPT_CLAIMS),
                  "collection_categories": list(enrollment.get("collection_categories", [])),
                  "approved_by": enrollment.get("actor"), "status": status, "created_at": at,
                  "replaces_registration": replaces_registration, "re_registration_of": None, "history": []}
        self.registrations[record["registration_id"]] = record
        self.audit.append({"event": status, "registration_id": record["registration_id"], "at": at})
        return copy.deepcopy(record)

    def decide(self, tenant_id, registration_id, decision, actor, evidence, at) -> dict:
        record = self._get(tenant_id, registration_id)
        if record["status"] != "pending_decision":
            raise RegistrationError("registration is not waiting for a decision")
        if not actor or not evidence:
            raise RegistrationError("a decision needs actor and evidence")
        old = self._get(tenant_id, record["replaces_registration"])
        if decision == "same_device_reinstall":
            issued = self.issuer.issue({"tenant_id": tenant_id, "request_id": record["enrollment_id"],
                                        "replaces": old["device_uuid"]}, at)
            record["re_registration_of"] = old["registration_id"]
            if old["status"] not in ("revoked", "retired"):
                self._transition(old, "retired", actor, at, f"replaced by {record['registration_id']}")
        elif decision == "new_device":
            issued = self.issuer.issue({"tenant_id": tenant_id, "request_id": record["enrollment_id"]}, at)
            record["replaces_registration"] = None
        else:
            raise RegistrationError(f"unknown decision {decision}")
        record["device_uuid"] = issued["device_uuid"]
        record["decision"] = {"decision": decision, "actor": actor, "evidence": evidence, "at": at}
        self._transition(record, "registered", actor, at, decision)
        return copy.deepcopy(record)

    def _transition(self, record, status, actor, at, reason):
        record["history"].append({"from": record["status"], "to": status, "actor": actor, "at": at, "reason": reason})
        record["status"] = status
        self.audit.append({"event": status, "registration_id": record["registration_id"], "at": at})

    def set_status(self, tenant_id, registration_id, status, actor, at, reason) -> None:
        record = self._get(tenant_id, registration_id)
        allowed = {"registered": {"suspended", "revoked", "retired"}, "suspended": {"registered", "revoked", "retired"},
                   "pending_decision": {"revoked"}, "revoked": set(), "retired": set()}
        if status not in allowed[record["status"]]:
            raise RegistrationError(f"cannot move from {record['status']} to {status}")
        self._transition(record, status, actor, at, reason)

    def authenticate(self, tenant_id, device_uuid, collector_instance_id) -> bool:
        for record in self.registrations.values():
            if (record["tenant_id"], record["device_uuid"], record["collector"]["collector_instance_id"]) == \
                    (tenant_id, device_uuid, collector_instance_id) and record["status"] == "registered":
                return True
        self.audit.append({"event": "authentication_denied", "tenant_id": tenant_id})
        return False

    def lineage(self, tenant_id, registration_id) -> list[str]:
        chain, current = [], self._get(tenant_id, registration_id)
        while current is not None:
            chain.append(current["registration_id"])
            current = self._get(tenant_id, current["re_registration_of"]) if current["re_registration_of"] else None
        return chain


def run_case(case: dict, enrollments: dict) -> list[str]:
    module = _load_uuid_issuer()
    stream = iter(bytes.fromhex(h) for h in case.get("injected_random_uuid_bytes", []))
    service = RegistrationService(module.DeviceUuidIssuer(random_source=lambda n: next(stream)))
    refs, failures = {}, []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "issue":  # stands for the enrollment step (#498) obtaining its UUID from the issuer (#500)
                refs[step["as"]] = service.issuer.issue({"tenant_id": step["tenant"], "request_id": step["request_id"]}, step["at"])["device_uuid"]
                continue
            if op == "register":
                record = service.register(enrollments[step["enrollment"]], step["claims"], step["at"],
                                          refs.get(step.get("replaces")) if step.get("replaces") else None)
                refs[step["as"]] = record["registration_id"]
                result = {k: record[k] for k in step.get("expect", {})}
            elif op == "decide":
                record = service.decide(step["tenant"], refs[step["registration"]], step["decision"], step["actor"],
                                        step["evidence"], step["at"])
                result = {k: record[k] for k in step.get("expect", {})}
                if "re_registration_of" in result and result["re_registration_of"]:
                    result["re_registration_of"] = next(k for k, v in refs.items() if v == result["re_registration_of"])
            elif op == "status":
                result = service.set_status(step["tenant"], refs[step["registration"]], step["status"], step["actor"],
                                            step["at"], step["reason"])
            elif op == "authenticate":
                result = service.authenticate(step["tenant"], step["device_uuid"], step["collector_instance_id"])
            elif op == "state":
                record = service._get(step["tenant"], refs[step["registration"]])
                result = {k: record[k] for k in step["expect"]}
            elif op == "same":
                result = refs[step["refs"][0]] == refs[step["refs"][1]]
            elif op == "lineage":
                chain = service.lineage(step["tenant"], refs[step["registration"]])
                result = [next(k for k, v in refs.items() if v == r) for r in chain]
            elif op == "count":
                result = len(service.registrations)
            elif op == "last_denial":
                denials = [e for e in service.audit if e["event"] == "denied"]
                result = denials[-1]["reason"] if denials else None
            else:
                failures.append(f"{where}: unknown op")
                continue
        except RegistrationDenied as error:
            if step.get("expect_error") != "RegistrationDenied" or str(error) != "registration_denied":
                failures.append(f"{where}: unexpected denial ({error.reason})")
            elif step.get("expect_reason") and error.reason != step["expect_reason"]:
                failures.append(f"{where}: reason {error.reason} != {step['expect_reason']}")
            continue
        except RegistrationError as error:
            if step.get("expect_error") != "RegistrationError":
                failures.append(f"{where}: unexpected {type(error).__name__}: {error}")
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
    return [f for case in fixture["cases"] for f in run_case(case, fixture["enrollments"])]


if __name__ == "__main__":
    default = HERE.parents[2] / "tests/fixtures/uad/tenant-device/device-registration.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
