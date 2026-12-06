"""Historical observation model (UAD-E02-WP17-T01, #286). Standard library only, Python 3.12+.

Bitemporal, append-only history of observed facts:

* Valid time = ``observed_at`` (when the source saw it; may be null, per the envelope #251).
  Transaction time = ``ingested_at`` (when the platform recorded it). The two are separate.
* Records are appended in transaction-time order and never edited. A late offline report
  (old ``observed_at``, new ``ingested_at``) is simply appended.
* A ``correction`` supersedes an earlier record of the same tenant, device and subject. The
  earlier record is archived from the correction's ``ingested_at``: current reads skip it,
  authorized auditors can still trace it.
* A ``tombstone`` under privacy policy (``erasure`` or ``retention_expiry``) supersedes a
  record and purges its value. Purging is the only change ever made to a stored record; it
  is recorded, and the record's ids and times stay so lineage remains complete. No query,
  for any known-at time and any role, returns a purged value.
* ``as_of(valid_at, known_at)`` answers "what did we believe at ``known_at`` about the state
  at ``valid_at``": the latest record by ``observed_at`` <= ``valid_at`` among records with
  ``ingested_at`` <= ``known_at`` that were not yet superseded at ``known_at``. Records
  without ``observed_at`` are never placed in valid time.

Duplicate deliveries are removed before this model by retry deduplication (#280).
"""
from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path

ROLES = ("member", "auditor")
PRIVACY_REASONS = ("erasure", "retention_expiry")


class HistoryError(Exception):
    pass


def _t(value):
    return datetime.fromisoformat(value) if value is not None else None


class ObservationHistory:
    def __init__(self):
        self.records: list[dict] = []
        self.purges: list[dict] = []

    # -- writes -----------------------------------------------------------------------------
    def append(self, record: dict) -> None:
        for field in ("tenant_id", "device_id", "subject", "observation_id", "ingested_at", "kind"):
            if not record.get(field):
                raise HistoryError(f"missing {field}")
        if "observed_at" not in record:
            raise HistoryError("observed_at must be present (null when unknown)")
        if any(r["observation_id"] == record["observation_id"] for r in self.records):
            raise HistoryError("observation_id already recorded; history is append-only")
        if self.records and _t(record["ingested_at"]) < _t(self.records[-1]["ingested_at"]):
            raise HistoryError("ingested_at must not go back in transaction time")
        kind = record["kind"]
        if kind not in ("observation", "correction", "tombstone"):
            raise HistoryError(f"unknown kind {kind}")
        if kind in ("correction", "tombstone"):
            target = self._find(record.get("supersedes"))
            if target is None or any(target[k] != record[k] for k in ("tenant_id", "device_id", "subject")):
                raise HistoryError("supersedes must name an earlier record of the same tenant, device and subject")
            if self._superseded_by(target["observation_id"]) is not None:
                raise HistoryError("record is already superseded; supersede the newer record instead")
        if kind == "tombstone":
            if record.get("reason") not in PRIVACY_REASONS or not record.get("policy_ref"):
                raise HistoryError("tombstone needs a privacy reason and a policy reference")
        elif kind == "observation" and record.get("supersedes"):
            raise HistoryError("an observation cannot supersede; use a correction")
        self.records.append(copy.deepcopy(record))
        if kind == "tombstone":
            target = self._find(record["supersedes"])
            target["value"] = None
            target["purged_by"] = record["observation_id"]
            self.purges.append({"target": target["observation_id"], "tombstone": record["observation_id"],
                                "reason": record["reason"], "at": record["ingested_at"]})

    # -- reads ------------------------------------------------------------------------------
    def _find(self, observation_id):
        return next((r for r in self.records if r["observation_id"] == observation_id), None)

    def _superseded_by(self, observation_id, known_at=None):
        for r in self.records:
            if r.get("supersedes") == observation_id and (known_at is None or _t(r["ingested_at"]) <= _t(known_at)):
                return r
        return None

    def _view(self, record):
        view = {k: record.get(k) for k in ("observation_id", "kind", "observed_at", "ingested_at", "value")}
        if record.get("purged_by"):
            view.update(value=None, purged=True)
        return view

    def as_of(self, tenant_id, device_id, subject, valid_at, known_at):
        known = [r for r in self.records
                 if r["tenant_id"] == tenant_id and r["device_id"] == device_id and r["subject"] == subject
                 and r["kind"] != "tombstone" and _t(r["ingested_at"]) <= _t(known_at)]
        live = [r for r in known if self._superseded_by(r["observation_id"], known_at) is None]
        live = [r for r in live if r["observed_at"] is not None and _t(r["observed_at"]) <= _t(valid_at)]
        if not live:
            return None
        best = max(live, key=lambda r: (_t(r["observed_at"]), _t(r["ingested_at"])))
        return self._view(best)

    def untimed(self, tenant_id, device_id, subject, known_at):
        return [r["observation_id"] for r in self.records
                if r["tenant_id"] == tenant_id and r["device_id"] == device_id and r["subject"] == subject
                and r["kind"] != "tombstone" and r["observed_at"] is None and _t(r["ingested_at"]) <= _t(known_at)]

    def lineage(self, tenant_id, observation_id, role):
        """Correction chain through this record. Members see only the current link; auditors see
        archived links too. Purged values are never shown, to anyone."""
        if role not in ROLES:
            raise HistoryError(f"unknown role {role}")
        record = self._find(observation_id)
        if record is None or record["tenant_id"] != tenant_id:
            raise HistoryError("not found")
        first = record
        while first.get("supersedes"):
            first = self._find(first["supersedes"])
        chain, current = [], first
        while current is not None:
            chain.append(current)
            current = self._superseded_by(current["observation_id"])
        head = chain[-1]
        if role == "member":
            return [self._view(head)] if head["kind"] != "tombstone" else []
        return [dict(self._view(r), archived=(r is not head)) for r in chain]


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    for scenario in fixture["scenarios"]:
        history, name, snapshots = ObservationHistory(), scenario["name"], {}
        for index, step in enumerate(scenario["steps"]):
            where = f"{name} step {index} ({step['op']})"
            try:
                op = step["op"]
                if op == "append":
                    history.append(step["record"])
                    result = None
                elif op == "as_of":
                    result = history.as_of(step["tenant"], step["device"], step["subject"], step["valid_at"], step["known_at"])
                    if result is not None and isinstance(step.get("expect"), dict):
                        result = {key: result.get(key) for key in step["expect"]}  # compare only the listed fields
                elif op == "untimed":
                    result = history.untimed(step["tenant"], step["device"], step["subject"], step["known_at"])
                elif op == "lineage":
                    result = [[r["observation_id"], r.get("value"), r.get("archived", False)]
                              for r in history.lineage(step["tenant"], step["observation"], step["role"])]
                elif op == "snapshot":
                    snapshots[step["as"]] = history.as_of(step["tenant"], step["device"], step["subject"],
                                                          step["valid_at"], step["known_at"])
                    continue
                elif op == "same_as_snapshot":
                    again = history.as_of(step["tenant"], step["device"], step["subject"], step["valid_at"], step["known_at"])
                    if again != snapshots[step["snapshot"]]:
                        failures.append(f"{where}: {again} != earlier {snapshots[step['snapshot']]}")
                    continue
                else:
                    failures.append(f"{where}: unknown op")
                    continue
            except HistoryError as error:
                if not step.get("expect_error"):
                    failures.append(f"{where}: unexpected error: {error}")
                continue
            if step.get("expect_error"):
                failures.append(f"{where}: expected an error, got success")
            elif "expect" in step and result != step["expect"]:
                failures.append(f"{where}: {result} != {step['expect']}")
    return failures


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/history.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
