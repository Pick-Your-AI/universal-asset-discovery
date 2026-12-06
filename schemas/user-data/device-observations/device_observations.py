"""Device observations (UAD-E07-WP09-T01, #514). Standard library only, Python 3.12+.

Stores raw and normalized observations of registered devices (#499) in ``user_data``, with
envelope fields from #251 and bitemporal history from the historical observation model (#286).

Admission (anything refused goes to quarantine unchanged, with a reason, and never into history):

* ``missing_identity``: no ``device_uuid`` or not a UUID.
* ``unknown_device``: the UUID is not a registered device of this tenant.
* ``time_without_offset``: ``observed_at`` has no explicit UTC offset.
* ``malformed_time``: ``observed_at`` cannot be parsed.
* ``divergent_record``: the same source record arrives with a different payload (send a
  correction instead). An identical repeat is a duplicate and changes nothing.

Times:

* ``observed_at`` is stored in UTC (``observed_at_utc``) with the string as sent and its
  ``incoming_offset``. A null ``observed_at`` is allowed (clock missing) and never filled in.
* ``time_source`` and the source's own ``uncertainty_seconds`` are kept. A time more than
  ``FUTURE_SKEW_TOLERANCE_SECONDS`` after ingestion is kept as reported and marked
  ``future_skew`` with the skew in seconds; it is never moved.

Corrections and as-of views go through the #286 history: a correction supersedes the earlier
record, which stays in the lineage; ``as_of(valid_at, known_at)`` is deterministic and a late
arrival never changes an earlier ``known_at`` answer.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FUTURE_SKEW_TOLERANCE_SECONDS = 300
TIME_SOURCES = ("device", "collector", "source_record", "none")


def _load_history_model():
    name = "uad_historical_observation_model_for_device_observations"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            name, ROOT / "docs/data-model/historical-observation-model/historical_observation_model.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec so dataclasses resolve their module
        spec.loader.exec_module(module)
    return sys.modules[name]


def _utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z"


class DeviceObservationStore:
    def __init__(self, registered_devices: dict):
        self.devices = registered_devices          # device_uuid -> tenant_id (registered devices only, #499)
        self.history = _load_history_model().ObservationHistory()
        self.records: dict[str, dict] = {}
        self.quarantine: list[dict] = []
        self._by_source_record: dict[tuple, str] = {}

    def _quarantine(self, incoming, reason):
        self.quarantine.append({"reason": reason, "incoming": copy.deepcopy(incoming)})
        return {"status": "quarantined", "reason": reason}

    def admit(self, incoming: dict) -> dict:
        tenant_id, device_uuid = incoming.get("tenant_id"), incoming.get("device_uuid")
        try:
            uuid.UUID(str(device_uuid))
        except ValueError:  # also covers a missing or empty value
            return self._quarantine(incoming, "missing_identity")
        if self.devices.get(device_uuid) != tenant_id:
            return self._quarantine(incoming, "unknown_device")
        raw_time = incoming.get("observed_at")
        observed_utc = offset = None
        uncertainty = {"kind": "missing" if raw_time is None else "reported",
                       "seconds": incoming.get("uncertainty_seconds")}
        ingested = datetime.fromisoformat(incoming["ingested_at"])
        if raw_time is not None:
            try:
                parsed = datetime.fromisoformat(raw_time)
            except (TypeError, ValueError):
                return self._quarantine(incoming, "malformed_time")
            if parsed.tzinfo is None:
                return self._quarantine(incoming, "time_without_offset")
            observed_utc = _utc(parsed)
            offset = parsed.strftime("%z")
            offset = "Z" if offset == "+0000" and raw_time.endswith("Z") else f"{offset[:3]}:{offset[3:]}"
            skew = (parsed - ingested).total_seconds()
            if skew > FUTURE_SKEW_TOLERANCE_SECONDS:
                uncertainty = {"kind": "future_skew", "seconds": int(skew)}
        source_key = (tenant_id, incoming["source_id"], incoming["source_record_id"])
        content = {k: incoming.get(k) for k in ("observed_at", "raw_value", "normalized_value", "kind", "supersedes")}
        if source_key in self._by_source_record:
            existing = self.records[self._by_source_record[source_key]]
            if existing["content"] == content:
                return {"status": "duplicate", "observation_id": existing["observation_id"]}
            return self._quarantine(incoming, "divergent_record")
        record = {"observation_id": incoming["observation_id"], "tenant_id": tenant_id, "device_uuid": device_uuid,
                  "subject": incoming["subject"], "source_id": incoming["source_id"],
                  "source_record_id": incoming["source_record_id"], "observed_at_as_sent": raw_time,
                  "observed_at_utc": observed_utc, "incoming_offset": offset,
                  "time_source": incoming.get("time_source", "none") if raw_time is not None else "none",
                  "time_uncertainty": uncertainty, "ingested_at": _utc(ingested),
                  "collector_version": incoming["collector_version"], "schema_version": incoming["schema_version"],
                  "raw_value": copy.deepcopy(incoming["raw_value"]), "normalized_value": copy.deepcopy(incoming["normalized_value"]),
                  "confidence_tier": incoming.get("confidence_tier", "unknown"), "quality": incoming.get("quality", {"state": "unknown"}),
                  "kind": incoming.get("kind", "observation"), "supersedes": incoming.get("supersedes"), "content": content}
        if record["time_source"] not in TIME_SOURCES:
            return self._quarantine(incoming, "malformed_time")
        history_record = {"tenant_id": tenant_id, "device_id": device_uuid, "subject": record["subject"],
                          "observation_id": record["observation_id"],
                          "observed_at": observed_utc.replace("Z", "+00:00") if observed_utc else None,
                          "ingested_at": ingested.astimezone(timezone.utc).isoformat(), "kind": record["kind"],
                          "value": record["normalized_value"], "supersedes": record["supersedes"]}
        try:
            self.history.append(history_record)
        except _load_history_model().HistoryError as error:
            return self._quarantine(incoming, f"history_rejected: {error}")
        self.records[record["observation_id"]] = record
        self._by_source_record[source_key] = record["observation_id"]
        return {"status": "stored", "observation_id": record["observation_id"]}

    def as_of(self, tenant_id, device_uuid, subject, valid_at, known_at):
        found = self.history.as_of(tenant_id, device_uuid, subject, valid_at, known_at)
        return None if found is None else {"observation_id": found["observation_id"], "value": found["value"]}

    def lineage(self, tenant_id, observation_id, role):
        return [r["observation_id"] for r in self.history.lineage(tenant_id, observation_id, role)]


def run_case(case: dict, devices: dict) -> list[str]:
    store, failures, snapshots = DeviceObservationStore(devices), [], {}
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "admit":
                result = store.admit(step["observation"])
            elif op == "record":
                record = store.records[step["observation_id"]]
                result = {k: record[k] for k in step["expect"]}
            elif op == "as_of":
                result = store.as_of(step["tenant"], step["device"], step["subject"], step["valid_at"], step["known_at"])
            elif op == "snapshot":
                snapshots[step["as"]] = store.as_of(step["tenant"], step["device"], step["subject"], step["valid_at"], step["known_at"])
                continue
            elif op == "same_as_snapshot":
                result = store.as_of(step["tenant"], step["device"], step["subject"], step["valid_at"], step["known_at"]) == snapshots[step["snapshot"]]
            elif op == "lineage":
                result = store.lineage(step["tenant"], step["observation_id"], step["role"])
            elif op == "quarantine_reasons":
                result = [q["reason"] for q in store.quarantine]
            elif op == "count":
                result = len(store.records)
            else:
                failures.append(f"{where}: unknown op")
                continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    for item in store.quarantine:
        if not any(item["incoming"] == s.get("observation") for s in case["steps"]):
            failures.append(f"{case['name']}: a quarantined input was changed")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture["registered_devices"])]


if __name__ == "__main__":
    default = ROOT / "tests/fixtures/uad/tenant-device/device-observations.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
