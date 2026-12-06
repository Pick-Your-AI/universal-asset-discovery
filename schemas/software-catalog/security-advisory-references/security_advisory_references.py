"""Security advisory references contract (UAD-E10-WP21-T01, #730).

Link official advisory IDs and aliases to exact ecosystem package version
ranges with match status and evidence timestamp; no live probing or
vulnerability reproduction. Standard library only; Python 3.12+.

Rules:

* Advisory records follow a pinned OSV schema revision; records carrying
  any other revision are refused (``unsupported_osv_schema``). Fixtures are
  synthetic OSV-style records.
* Version range evaluation reuses the merged version-constraint comparator
  (#721) loaded via importlib with ``sys.modules[spec.name] = module`` set
  before ``exec_module``. Range types other than SEMVER/ECOSYSTEM refuse
  (``unsupported_range_type``) — an unsupported comparator is never guessed.
* Withdrawn or updated references preserve their historic record: the
  original record stays in ``history`` and the status changes explicitly.
* An unknown advisory refuses (``unknown_advisory``) and an inapplicable
  package returns ``inapplicable`` — neither ever becomes affected or safe
  by inference.
* Submitted, observed and inferred claims stay distinct.
* No live probing or vulnerability reproduction exists: only ingest,
  withdraw, update and match operations are accepted.
* software_catalog stores product/release/package references only; tenant,
  device, installation, serial and user keys are refused at any depth.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

OSV_SCHEMA_REVISION = "1.6.2"

VALID_SOURCES = ("submitted", "observed", "inferred")
VALID_RANGE_TYPES = ("SEMVER", "ECOSYSTEM")

FORBIDDEN_KEY_SUBSTRINGS = ("tenant", "device", "install", "serial", "user")

_HERE = Path(__file__).resolve().parent
_VCS_PATH = _HERE.parent / "version-constraints" / "version_constraints.py"

_spec = importlib.util.spec_from_file_location("uad_sar_version_constraints", _VCS_PATH)
assert _spec is not None and _spec.loader is not None
_module = importlib.util.module_from_spec(_spec)
# Rule from the task: register the module before exec_module.
sys.modules[_spec.name] = _module
_spec.loader.exec_module(_module)
VersionConstraintStore = _module.VersionConstraintStore


def find_forbidden_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(key, str):
                lowered = key.lower().replace("-", "_")
                if any(sub in lowered for sub in FORBIDDEN_KEY_SUBSTRINGS):
                    found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _range_constraint(events: dict[str, Any]) -> tuple[str | None, str]:
    """Translate OSV range events into a #721 constraint string."""
    terms: list[str] = []
    introduced = events.get("introduced")
    if introduced:
        terms.append(f">={introduced}")
    else:
        terms.append(">=0")
    fixed = events.get("fixed")
    if fixed:
        terms.append(f"<{fixed}")
    last_affected = events.get("last_affected")
    if last_affected:
        terms.append(f"<={last_affected}")
    if not terms:
        return None, ""
    return ",".join(terms), ",".join(terms)


@dataclass
class AdvisoryReferenceStore:
    """In-memory store for security advisory references."""

    advisories: dict[str, dict[str, Any]] = field(default_factory=dict)
    _constraints: VersionConstraintStore = field(default_factory=VersionConstraintStore)

    # ---------------------------------------------------------------- ingestion

    def ingest(self, operation: dict[str, Any]) -> dict[str, Any]:
        advisory_id = str(operation.get("advisory_id") or "")
        source = operation.get("source")
        ecosystem = operation.get("ecosystem")
        package_name = operation.get("package_name")
        ranges = operation.get("ranges")
        schema_version = operation.get("schema_version")
        if not advisory_id or not isinstance(package_name, str) or not package_name:
            return {"disposition": "refused", "reason": "invalid_shape"}
        if source not in VALID_SOURCES:
            return {"disposition": "refused", "reason": "invalid_source"}
        if schema_version != OSV_SCHEMA_REVISION:
            return {"disposition": "refused", "reason": "unsupported_osv_schema"}
        if not isinstance(ranges, list) or not ranges:
            return {"disposition": "refused", "reason": "invalid_shape"}
        for range_entry in ranges:
            if not isinstance(range_entry, dict):
                return {"disposition": "refused", "reason": "invalid_shape"}
            if range_entry.get("type") not in VALID_RANGE_TYPES:
                return {"disposition": "refused", "reason": "unsupported_range_type"}
            if not isinstance(range_entry.get("events"), dict):
                return {"disposition": "refused", "reason": "invalid_shape"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_keys_found", "keys": forbidden}
        if advisory_id in self.advisories:
            return {"disposition": "refused", "reason": "duplicate_advisory"}
        record = {
            "advisory_id": advisory_id,
            "aliases": list(operation.get("aliases") or []),
            "source": source,
            "ecosystem": ecosystem,
            "package_name": package_name,
            "schema_version": schema_version,
            "evidence_timestamp": operation.get("evidence_timestamp"),
            "ranges": [
                {"type": entry.get("type"), "events": dict(entry.get("events", {}))}
                for entry in ranges
            ],
            "status": "active",
            "history": [],
        }
        record["history"].append(self._history_snapshot(record))
        self.advisories[advisory_id] = record
        return {"disposition": "accepted", "reason": "ok", "advisory": dict(record)}

    @staticmethod
    def _history_snapshot(record: dict[str, Any]) -> dict[str, Any]:
        return {
            "ranges": [dict(entry) for entry in record["ranges"]],
            "status": record["status"],
            "evidence_timestamp": record["evidence_timestamp"],
            "aliases": list(record["aliases"]),
        }

    # ---------------------------------------------------------------- lifecycle

    def withdraw(self, operation: dict[str, Any]) -> dict[str, Any]:
        advisory_id = str(operation.get("advisory_id") or "")
        record = self.advisories.get(advisory_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_advisory"}
        record["status"] = "withdrawn"
        record["history"].append(self._history_snapshot(record))
        return {"disposition": "accepted", "reason": "ok", "advisory": dict(record)}

    def update(self, operation: dict[str, Any]) -> dict[str, Any]:
        advisory_id = str(operation.get("advisory_id") or "")
        record = self.advisories.get(advisory_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_advisory"}
        replacement = operation.get("replacement")
        if not isinstance(replacement, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        new_ranges = replacement.get("ranges")
        if not isinstance(new_ranges, list) or not new_ranges:
            return {"disposition": "refused", "reason": "invalid_shape"}
        for range_entry in new_ranges:
            if not isinstance(range_entry, dict) or range_entry.get("type") not in VALID_RANGE_TYPES:
                return {"disposition": "refused", "reason": "unsupported_range_type"}
        record["ranges"] = [dict(entry) for entry in new_ranges]
        if replacement.get("evidence_timestamp") is not None:
            record["evidence_timestamp"] = replacement["evidence_timestamp"]
        if isinstance(replacement.get("aliases"), list):
            record["aliases"] = list(replacement["aliases"])
        record["status"] = "updated"
        record["history"].append(self._history_snapshot(record))
        return {"disposition": "accepted", "reason": "ok", "advisory": dict(record)}

    # ---------------------------------------------------------------- matching

    def match(self, operation: dict[str, Any]) -> dict[str, Any]:
        advisory_id = str(operation.get("advisory_id") or "")
        candidate = operation.get("candidate")
        if not isinstance(candidate, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        record = self.advisories.get(advisory_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_advisory"}
        if candidate.get("ecosystem") != record["ecosystem"] or candidate.get("package_name") != record["package_name"]:
            # Inapplicable is neither affected nor safe; no inference.
            return {
                "disposition": "accepted",
                "reason": "ok",
                "status": "inapplicable",
                "advisory_id": advisory_id,
                "evidence_timestamp": record["evidence_timestamp"],
            }
        if record["status"] == "withdrawn":
            return {
                "disposition": "accepted",
                "reason": "ok",
                "status": "withdrawn",
                "advisory_id": advisory_id,
                "evidence_timestamp": record["evidence_timestamp"],
            }
        version = candidate.get("version")
        if not isinstance(version, str) or not version:
            return {"disposition": "refused", "reason": "invalid_shape"}
        for index, range_entry in enumerate(record["ranges"]):
            constraint, _ = _range_constraint(range_entry["events"])
            if constraint is None:
                continue
            evaluation = self._constraints.evaluate({
                "ecosystem": record["ecosystem"],
                "constraint": constraint,
                "candidate_version": version,
            })
            if evaluation.get("unknown_operators"):
                return {
                    "disposition": "accepted",
                    "reason": "ok",
                    "status": "range_comparator_unsupported",
                    "advisory_id": advisory_id,
                }
            if evaluation.get("satisfies"):
                return {
                    "disposition": "accepted",
                    "reason": "ok",
                    "status": "affected",
                    "advisory_id": advisory_id,
                    "aliases": list(record["aliases"]),
                    "evidence_timestamp": record["evidence_timestamp"],
                    "matched_range": index,
                }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "status": "outside_recorded_ranges",
            "advisory_id": advisory_id,
            "aliases": list(record["aliases"]),
            "evidence_timestamp": record["evidence_timestamp"],
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "ingest":
            return self.ingest(operation)
        if op_type == "withdraw":
            return self.withdraw(operation)
        if op_type == "update":
            return self.update(operation)
        if op_type == "match":
            return self.match(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
