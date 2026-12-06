"""Schema versioning (UAD-E02-WP12-T01, #255). Standard library only, Python 3.12+.

* Schema identifier: ``<family>@<major>.<minor>.<patch>`` (SemVer 2.0.0 core, no pre-release).
* Each registered version declares its fields (type and required or optional), the defaults
  for optional fields it added, and writer and reader windows (dates when writers may emit it
  and readers accept it).
* Reading a record of version V with a reader of version R in the same family:
    - same major, V older: optional fields added since V get their *declared* defaults;
    - same major, V newer: fields the reader does not know are preserved untouched in
      ``unknown_fields`` (never dropped) so the record can be written back unchanged;
    - different major: only through a declared converter made of ``rename`` and ``default``
      steps; without one the record is rejected as ``incompatible_version``.
  A field whose type does not match is rejected (``type_mismatch``); nothing is coerced.
* Every default, rename and preserved field is a conversion-log entry. The log is bounded by
  ``MAX_LOG_ENTRIES``; a conversion that would need more is rejected, never truncated.
* ``process_queue`` never loses an envelope: rejected envelopes are parked unchanged with
  their reason and can be replayed after the registry learns their version.
"""
from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from pathlib import Path

SCHEMA_ID = re.compile(r"^(?P<family>[a-z][a-z0-9.-]*)@(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)$")
MAX_LOG_ENTRIES = 16
TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "object": dict, "array": list}


class VersionRejected(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def parse_schema_id(schema_id: str) -> tuple[str, tuple[int, int, int]]:
    match = SCHEMA_ID.match(schema_id or "")
    if not match:
        raise VersionRejected("malformed_schema_id", str(schema_id))
    return match["family"], (int(match["major"]), int(match["minor"]), int(match["patch"]))


def _t(value):
    return datetime.fromisoformat(value)


def _in_window(window, at):
    start, end = window
    return _t(start) <= _t(at) and (end is None or _t(at) < _t(end))


def _type_ok(value, name):
    if value is None:
        return False
    if name in ("integer", "number") and isinstance(value, bool):
        return False
    return isinstance(value, TYPES[name])


class Registry:
    def __init__(self, definition: dict):
        self.versions: dict[str, dict] = {}
        for entry in definition["versions"]:
            parse_schema_id(entry["id"])
            self.versions[entry["id"]] = entry
        self.converters = {(c["from_major"], c["to_major"], c["family"]): c for c in definition.get("converters", [])}

    def check_write(self, schema_id: str, at: str) -> None:
        entry = self.versions.get(schema_id)
        if entry is None:
            raise VersionRejected("unknown_version", schema_id)
        if not _in_window(entry["writer_window"], at):
            raise VersionRejected("outside_writer_window", schema_id)

    def read(self, record: dict, reader_id: str, at: str) -> tuple[dict, list]:
        """Return (record as the reader version sees it, conversion log)."""
        writer_id = record.get("schema_version")
        family, version = parse_schema_id(writer_id)
        reader_family, reader_version = parse_schema_id(reader_id)
        reader = self.versions[reader_id]
        if family != reader_family:
            raise VersionRejected("wrong_family", f"{family} vs {reader_family}")
        writer = self.versions.get(writer_id)
        if writer is not None and not _in_window(writer["reader_window"], at):
            raise VersionRejected("outside_reader_window", writer_id)
        data, log = copy.deepcopy(record), []

        def note(entry):
            log.append(entry)
            if len(log) > MAX_LOG_ENTRIES:
                raise VersionRejected("conversion_log_limit", f"more than {MAX_LOG_ENTRIES} steps")

        if version[0] != reader_version[0]:
            converter = self.converters.get((version[0], reader_version[0], family))
            if converter is None or writer is None:
                raise VersionRejected("incompatible_version", f"no declared converter {writer_id} -> {reader_id}")
            self._validate(data, writer, writer_id)
            for step in converter["steps"]:
                if step["op"] == "rename" and step["from"] in data:
                    data[step["to"]] = data.pop(step["from"])
                    note({"op": "rename", "from": step["from"], "to": step["to"]})
                elif step["op"] == "default" and step["field"] not in data:
                    data[step["field"]] = copy.deepcopy(step["value"])
                    note({"op": "default", "field": step["field"], "value": step["value"]})
        elif writer is None and version <= reader_version:
            raise VersionRejected("unknown_version", writer_id)
        elif writer is not None:
            self._validate(data, writer, writer_id)

        data["schema_version"] = reader_id
        fields = reader["fields"]
        unknown = {k: data.pop(k) for k in list(data) if k != "schema_version" and k not in fields}
        if unknown:
            if version[0] == reader_version[0] and version > reader_version:
                data["unknown_fields"] = unknown
                for key in sorted(unknown):
                    note({"op": "preserved_unknown_field", "field": key, "from": writer_id})
            else:
                raise VersionRejected("unexpected_fields", ", ".join(sorted(unknown)))
        for name, spec in fields.items():
            if name not in data:
                if name in reader.get("defaults", {}):
                    data[name] = copy.deepcopy(reader["defaults"][name])
                    note({"op": "default", "field": name, "value": reader["defaults"][name], "from": writer_id})
                elif spec["required"]:
                    raise VersionRejected("missing_required_field", name)
            elif not _type_ok(data[name], spec["type"]):
                raise VersionRejected("type_mismatch", f"{name} must be {spec['type']}")
        if version != reader_version:
            data["converted_from"] = writer_id
        return data, log

    def _validate(self, data, entry, schema_id):
        for name, spec in entry["fields"].items():
            if name in data and not _type_ok(data[name], spec["type"]):
                raise VersionRejected("type_mismatch", f"{name} must be {spec['type']} in {schema_id}")
            if spec["required"] and name not in data:
                raise VersionRejected("missing_required_field", f"{name} in {schema_id}")


def process_queue(queue: list[dict], registry: Registry, reader_id: str, at: str) -> dict:
    """Read every queued envelope's payload. Nothing is dropped: rejected envelopes are parked unchanged."""
    accepted, parked = [], []
    for envelope in queue:  # {"envelope_id": ..., "payload": {...}}; only the payload is versioned
        original = copy.deepcopy(envelope)
        try:
            record, log = registry.read(envelope["payload"], reader_id, at)
            accepted.append({"envelope_id": envelope.get("envelope_id"), "record": record, "log": log})
        except VersionRejected as error:
            parked.append({"envelope_id": envelope.get("envelope_id"), "reason": error.reason, "envelope": original})
    return {"accepted": accepted, "parked": parked}


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    for case in fixture["cases"]:
        registry = Registry(fixture["registries"][case["registry"]])
        name = case["name"]
        if case["op"] == "write":
            try:
                registry.check_write(case["schema_id"], case["at"])
                outcome = "allowed"
            except VersionRejected as error:
                outcome = error.reason
            if outcome != case["expect"]:
                failures.append(f"{name}: {outcome} != {case['expect']}")
            continue
        queue = [fixture["envelopes"][e] for e in case["queue"]]
        result = process_queue(queue, registry, case["reader"], case["at"])
        got = {"accepted": [a["envelope_id"] for a in result["accepted"]],
               "parked": [[p["envelope_id"], p["reason"]] for p in result["parked"]]}
        for key in ("accepted", "parked"):
            if got[key] != case["expect"][key]:
                failures.append(f"{name}: {key} {got[key]} != {case['expect'][key]}")
        if len(result["accepted"]) + len(result["parked"]) != len(queue):
            failures.append(f"{name}: envelopes lost")
        for parked in result["parked"]:
            if parked["envelope"] != fixture["envelopes"][parked["envelope_id"]]:
                failures.append(f"{name}: parked envelope {parked['envelope_id']} was changed")
        for envelope_id, expected in case.get("expect_records", {}).items():
            record = next((a for a in result["accepted"] if a["envelope_id"] == envelope_id), None)
            if record is None:
                failures.append(f"{name}: {envelope_id} was not accepted")
                continue
            for key, value in expected.items():
                actual = [entry["op"] for entry in record["log"]] if key == "log_ops" else record["record"].get(key)
                if actual != value:
                    failures.append(f"{name}: {envelope_id}.{key} {actual!r} != {value!r}")
    return failures


if __name__ == "__main__":
    import sys
    default = Path(__file__).resolve().parents[2] / "tests/fixtures/planning/e02/schema-versions.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
