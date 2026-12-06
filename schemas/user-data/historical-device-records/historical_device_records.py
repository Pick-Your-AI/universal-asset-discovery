"""Historical device records (UAD-E07-WP19-T01, #524). Standard library only, Python 3.12+.

A bitemporal timeline per device: every event has a valid time (``effective_at``) and a
transaction time (``recorded_at``). Builds on device observations (#514, whose store also
provides late-ingestion-safe observation as-of reads), device registration (#499),
user-device association (#512) and verified deletion (#522).

Events (append-only, ``recorded_at`` never goes backwards):

* registration: ``registered``, ``suspended``, ``reactivated``, ``revoked``, ``retired``,
  ``replaced`` (the device is retired and ``new_device`` registered with ``replaces``);
  each carries actor and reason, so every retirement or reactivation decision is on record.
  ``revoked`` and ``retired`` are terminal: an event effective after them is refused, even if
  it arrives late.
* ``renamed``: tenant-local label.
* ``association_granted`` / ``association_revoked`` by ``grant_id``. A revoked grant is never
  revived: a late duplicate grant for the same ``grant_id`` is refused.
* ``observation``: passed to the #514 store (admission, UTC times, corrections).
* ``principal_deleted``: the #522 tombstone of a deleted principal.

``as_of(device, valid_at, known_at)`` uses only events recorded by ``known_at`` and replays them
in valid-time order, so a late event changes answers only from its ``recorded_at`` on.
Observations count only while the device was registered; others are kept and counted as
``outside_registration``. A deleted principal is hidden in every view, past and present: the
association appears as ``<deleted principal>`` and the principal's observations are left out.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REGISTRATION_KINDS = ("registered", "suspended", "reactivated", "revoked", "retired", "replaced")
TERMINAL = ("revoked", "retired", "replaced")
ACTIVE_FOR_OBSERVATIONS = ("registered",)
DELETED_LABEL = "<deleted principal>"


def _load_observations():
    name = "uad_device_observations_for_history"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "schemas/user-data/device-observations/device_observations.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec so dataclasses resolve their module
        spec.loader.exec_module(module)
    return sys.modules[name]


def _t(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class TimelineError(Exception):
    pass


class DeviceHistory:
    def __init__(self, tenant_id: str, devices: list[str]):
        self.tenant_id = tenant_id
        self.events: list[dict] = []
        self.observations = _load_observations().DeviceObservationStore({d: tenant_id for d in devices})
        self.observation_meta: dict[str, dict] = {}

    def _known(self, known_at, device=None, kinds=None):
        found = [e for e in self.events if _t(e["recorded_at"]) <= _t(known_at)
                 and (device is None or e.get("device_uuid") == device or e.get("new_device") == device)
                 and (kinds is None or e["kind"] in kinds)]
        return sorted(found, key=lambda e: (_t(e["effective_at"]), _t(e["recorded_at"]), e["event_id"]))

    def record(self, event: dict) -> str:
        if self.events and _t(event["recorded_at"]) < _t(self.events[-1]["recorded_at"]):
            raise TimelineError("recorded_at must not go backwards")
        if any(e["event_id"] == event["event_id"] for e in self.events):
            raise TimelineError("event_id already recorded")
        kind = event["kind"]
        if kind in REGISTRATION_KINDS:
            if not event.get("actor") or not event.get("reason"):
                raise TimelineError("registration decisions need actor and reason")
            terminal = [e for e in self._known(event["recorded_at"], event["device_uuid"], REGISTRATION_KINDS)
                        if e["kind"] in TERMINAL and e["device_uuid"] == event["device_uuid"]]
            if any(_t(event["effective_at"]) > _t(e["effective_at"]) for e in terminal):
                raise TimelineError("the device is revoked, retired or replaced; it cannot change afterwards")
        elif kind == "association_granted":
            if any(e["kind"] in ("association_granted", "association_revoked") and e["grant_id"] == event["grant_id"] for e in self.events):
                raise TimelineError("grant already recorded; a revoked grant is never revived")
        elif kind == "association_revoked":
            if not any(e["kind"] == "association_granted" and e["grant_id"] == event["grant_id"] for e in self.events):
                raise TimelineError("unknown grant")
        elif kind == "observation":
            result = self.observations.admit(dict(event["observation"], ingested_at=event["recorded_at"]))
            if result["status"] == "quarantined":
                raise TimelineError(f"observation quarantined: {result['reason']}")
            self.observation_meta[event["observation"]["observation_id"]] = {
                "device_uuid": event["device_uuid"], "principal_id": event.get("principal_id"), "effective_at": event["effective_at"]}
        elif kind not in ("renamed", "principal_deleted"):
            raise TimelineError(f"unknown event kind {kind}")
        self.events.append(dict(event))
        return "recorded"

    def _deleted(self):
        return {e["principal_id"] for e in self.events if e["kind"] == "principal_deleted"}

    def _status_at(self, device, valid_at, known_at):
        status, replaced_by, replaces, decisions = "unregistered", None, None, []
        for e in self._known(known_at, device, REGISTRATION_KINDS):
            if _t(e["effective_at"]) > _t(valid_at):
                break
            if e["kind"] == "replaced" and e.get("new_device") == device and e["device_uuid"] != device:
                status, replaces = "registered", e["device_uuid"]
            elif e["device_uuid"] == device:
                status = {"registered": "registered", "reactivated": "registered", "suspended": "suspended",
                          "revoked": "revoked", "retired": "retired", "replaced": "retired"}[e["kind"]]
                replaced_by = e.get("new_device") if e["kind"] == "replaced" else replaced_by
            decisions.append({"event": e["event_id"], "kind": e["kind"], "actor": e["actor"], "reason": e["reason"]})
        return status, replaced_by, replaces, decisions

    def _registered_intervals(self, device, known_at):
        intervals, start = [], None
        for e in self._known(known_at, device, REGISTRATION_KINDS):
            active = (e["kind"] in ("registered", "reactivated") and e["device_uuid"] == device) or \
                     (e["kind"] == "replaced" and e.get("new_device") == device and e["device_uuid"] != device)
            if active and start is None:
                start = e["effective_at"]
            elif not active and start is not None and e["device_uuid"] == device:
                intervals.append((start, e["effective_at"]))
                start = None
        if start is not None:
            intervals.append((start, None))
        return intervals

    def as_of(self, device, valid_at, known_at) -> dict:
        deleted = self._deleted()
        status, replaced_by, replaces, decisions = self._status_at(device, valid_at, known_at)
        label = None
        for e in self._known(known_at, device, ("renamed",)):
            if _t(e["effective_at"]) <= _t(valid_at):
                label = e["label"]
        grants = {}
        for e in self._known(known_at, device, ("association_granted", "association_revoked")):
            if _t(e["effective_at"]) > _t(valid_at):
                continue
            if e["kind"] == "association_granted":
                grants[e["grant_id"]] = (e["account_id"], e["role"])
            else:
                grants.pop(e["grant_id"], None)
        associations = sorted([DELETED_LABEL if account in deleted else account, role] for account, role in grants.values())
        intervals = self._registered_intervals(device, known_at)
        inside = lambda at: any(_t(s) <= _t(at) and (end is None or _t(at) < _t(end)) for s, end in intervals)
        records = self.observations.records
        known = {oid: records[oid] for oid, meta in self.observation_meta.items()
                 if meta["device_uuid"] == device and meta["principal_id"] not in deleted
                 and _t(records[oid]["ingested_at"]) <= _t(known_at)}
        superseded = {r["supersedes"] for r in known.values() if r["kind"] == "correction" and r["supersedes"]}
        values, outside, best = {}, 0, {}
        for oid, record in sorted(known.items()):
            observed = record["observed_at_utc"]
            if oid in superseded or observed is None:
                continue
            if not inside(observed):
                outside += 1
                continue
            if _t(observed) > _t(valid_at):
                continue
            rank = (_t(observed), _t(record["ingested_at"]), oid)
            if record["subject"] not in best or rank > best[record["subject"]][0]:
                best[record["subject"]] = (rank, record["normalized_value"])
        values = {subject: value for subject, (_, value) in sorted(best.items())}
        return {"device_uuid": device, "status": status, "label": label, "associations": associations,
                "replaced_by": replaced_by, "replaces": replaces, "observations": values,
                "outside_registration": outside, "decisions": decisions}

    def timeline(self, device, known_at) -> list[dict]:
        deleted = self._deleted()
        out = []
        for e in self._known(known_at, device):
            entry = {"event_id": e["event_id"], "kind": e["kind"], "effective_at": e["effective_at"]}
            if e.get("account_id"):
                entry["account_id"] = DELETED_LABEL if e["account_id"] in deleted else e["account_id"]
            out.append(entry)
        return out


def run_case(case: dict, fixture: dict) -> list[str]:
    history = DeviceHistory(fixture["tenant_id"], fixture["devices"])
    failures = []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            if step["op"] == "record":
                result = history.record(step["event"])
            elif step["op"] == "as_of":
                state = history.as_of(step["device"], step["valid_at"], step["known_at"])
                if "decision_kinds" in step.get("expect", {}):
                    state["decision_kinds"] = [d["kind"] for d in state["decisions"]]
                result = {k: state[k] for k in step.get("expect", state)}
            elif step["op"] == "timeline":
                result = history.timeline(step["device"], step["known_at"])
                result = [[e["kind"], e.get("account_id")] for e in result] if step.get("compact") else result
            else:
                failures.append(f"{where}: unknown op")
                continue
        except TimelineError as error:
            if not step.get("expect_error"):
                failures.append(f"{where}: unexpected error: {error}")
            continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if step.get("expect_error"):
            failures.append(f"{where}: expected an error, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    for forbidden in case.get("never_shown", []):
        for device in fixture["devices"]:
            text = json.dumps([history.as_of(device, q, "2099-01-01T00:00:00Z") for q in fixture["probe_times"]]
                              + [history.timeline(device, "2099-01-01T00:00:00Z")])
            if forbidden in text:
                failures.append(f"{case['name']}: {forbidden!r} still shown for {device}")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture)]


if __name__ == "__main__":
    default = ROOT / "tests/fixtures/uad/tenant-device/historical-device-records.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
