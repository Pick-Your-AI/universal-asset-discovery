"""Catalog history contract (UAD-E10-WP24-T01, #733).

Record append-only edition/version/build lifecycle transitions, corrections,
supersession and source release in a versioned catalog history. Standard
library only; Python 3.12+.

Rules:

* The ledger is append-only: every ingest, transition, correction,
  supersession, source release, redirect and dedup operation appends an
  event; earlier events never mutate.
* Historical and current views fold events up to the requested as-of
  timestamp; redirects resolve only at or after the as-of date they were
  recorded. Prior license and advisory assertions remain reachable in
  history and are never lost on later updates.
* Submitted, observed and inferred claims stay distinct per event.
* software_catalog stores product/release/package history only; tenant,
  device, installation, serial and user keys are refused at any depth.
* Fixture tests verify contract mechanics only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

VALID_SOURCES = ("submitted", "observed", "inferred")
VALID_KINDS = ("edition", "version", "build")

FORBIDDEN_KEY_SUBSTRINGS = ("tenant", "device", "install", "serial", "user")

_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_AS_OF_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$")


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


def _checked_at(at: Any) -> str | None:
    return at if isinstance(at, str) and _AS_OF_RE.fullmatch(at) else None


@dataclass
class CatalogHistoryStore:
    """Append-only, as-of foldable catalog history."""

    events: list[dict[str, Any]] = field(default_factory=list)
    entries: dict[str, dict[str, Any]] = field(default_factory=dict)
    _seq: int = 0

    def _append(self, event_type: str, entry_id: str, at: str, data: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        event = {"seq": self._seq, "at": at, "type": event_type, "entry_id": entry_id, "data": dict(data)}
        self.events.append(event)
        return event

    # ---------------------------------------------------------------- operations

    def ingest(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry = operation.get("entry")
        at = operation.get("at")
        source = operation.get("source")
        if not isinstance(entry, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        at = _checked_at(operation.get("at"))
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        if source not in VALID_SOURCES:
            return {"disposition": "refused", "reason": "invalid_source"}
        entry_id = str(entry.get("entry_id") or "")
        if not entry_id or not _ID_RE.fullmatch(entry_id):
            return {"disposition": "refused", "reason": "invalid_shape"}
        if entry.get("kind") not in VALID_KINDS:
            return {"disposition": "refused", "reason": "invalid_shape"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_keys_found", "keys": forbidden}
        if entry_id in self.entries:
            return {"disposition": "refused", "reason": "duplicate_entry"}
        record = {
            "entry_id": entry_id,
            "kind": entry.get("kind"),
            "product_id": entry.get("product_id"),
            "state": entry.get("state", "released"),
            "license": entry.get("license"),
            "advisories": list(entry.get("advisories") or []),
            "redirect_to": None,
            "superseded_by": None,
            "source_release": None,
            "merged_into": None,
            "source": source,
        }
        self.entries[entry_id] = record
        event = self._append("ingest", entry_id, at, {"record": dict(record)})
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    def transition(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        at = operation.get("at")
        record = self.entries.get(entry_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        at = _checked_at(at)
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        from_state = operation.get("from_state")
        if from_state is not None and record["state"] != from_state:
            return {"disposition": "refused", "reason": "invalid_transition"}
        record["state"] = operation.get("to_state")
        event = self._append("transition", entry_id, at, {
            "from_state": from_state, "to_state": record["state"],
        })
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    def correct(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        at = operation.get("at")
        record = self.entries.get(entry_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        at = _checked_at(at)
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        field = operation.get("field")
        if field not in ("license", "product_id", "state"):
            return {"disposition": "refused", "reason": "invalid_shape"}
        previous = record[field]
        record[field] = operation.get("new_value")
        event = self._append("correction", entry_id, at, {
            "field": field, "previous": previous, "new_value": record[field],
        })
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    def supersede(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        at = operation.get("at")
        record = self.entries.get(entry_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        at = _checked_at(at)
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        replaced_by = str(operation.get("replaced_by") or "")
        if not replaced_by:
            return {"disposition": "refused", "reason": "invalid_shape"}
        record["superseded_by"] = replaced_by
        event = self._append("supersession", entry_id, at, {"replaced_by": replaced_by})
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    def release_source(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        at = operation.get("at")
        record = self.entries.get(entry_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        at = _checked_at(at)
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        source_release = operation.get("source_release")
        if not isinstance(source_release, dict):
            return {"disposition": "refused", "reason": "invalid_shape"}
        record["source_release"] = dict(source_release)
        event = self._append("source_release", entry_id, at, {"source_release": dict(source_release)})
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    def redirect(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        at = operation.get("at")
        record = self.entries.get(entry_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        at = _checked_at(at)
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        redirect_to = str(operation.get("redirect_to") or "")
        if not redirect_to:
            return {"disposition": "refused", "reason": "invalid_shape"}
        record["redirect_to"] = redirect_to
        event = self._append("redirect", entry_id, at, {"redirect_to": redirect_to})
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    def dedup_merge(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        at = operation.get("at")
        record = self.entries.get(entry_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        at = _checked_at(at)
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        merge_into = str(operation.get("merge_into") or "")
        if merge_into not in self.entries or merge_into == entry_id:
            return {"disposition": "refused", "reason": "invalid_shape"}
        record["merged_into"] = merge_into
        event = self._append("dedup_merge", entry_id, at, {"merge_into": merge_into})
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    def rollback_dedup(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        at = operation.get("at")
        record = self.entries.get(entry_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        at = _checked_at(at)
        if at is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        merged_into = record["merged_into"]
        record["merged_into"] = None
        event = self._append("dedup_rollback", entry_id, at, {"restored_from": merged_into})
        return {"disposition": "accepted", "reason": "ok", "event": dict(event)}

    # ---------------------------------------------------------------- views

    def _fold(self, entry_id: str, as_of: str | None) -> dict[str, Any] | None:
        if entry_id not in self.entries:
            return None
        folded: dict[str, Any] | None = None
        applied: list[dict[str, Any]] = []
        for event in self.events:
            if event["entry_id"] != entry_id:
                continue
            if as_of is not None and event["at"] > as_of:
                continue
            if event["type"] == "ingest":
                # Fold from the ingest snapshot, never from live state.
                folded = dict(event["data"]["record"])
                applied.append(dict(event))
                continue
            if folded is None:
                continue
            event_type = event["type"]
            data = event["data"]
            if event_type == "transition":
                folded["state"] = data["to_state"]
            elif event_type == "correction":
                folded[data["field"]] = data["new_value"]
            elif event_type == "supersession":
                folded["superseded_by"] = data["replaced_by"]
            elif event_type == "source_release":
                folded["source_release"] = dict(data["source_release"])
            elif event_type == "redirect":
                folded["redirect_to"] = data["redirect_to"]
            elif event_type == "dedup_merge":
                folded["merged_into"] = data["merge_into"]
            elif event_type == "dedup_rollback":
                folded["merged_into"] = None
            applied.append(dict(event))
        return {"folded": folded, "applied_events": applied}

    def current_view(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        folded = self._fold(entry_id, None)
        if folded is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        entry_history = [event for event in self.events if event["entry_id"] == entry_id]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "entry_id": entry_id,
            "current": dict(folded["folded"]),
            "history_event_count": len(entry_history),
        }

    def historical_view(self, operation: dict[str, Any]) -> dict[str, Any]:
        entry_id = str(operation.get("entry_id") or "")
        as_of = operation.get("as_of")
        as_of = _checked_at(operation.get("as_of"))
        if as_of is None:
            return {"disposition": "refused", "reason": "invalid_shape"}
        folded = self._fold(entry_id, as_of)
        if folded is None:
            return {"disposition": "refused", "reason": "unknown_entry"}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "entry_id": entry_id,
            "as_of": as_of,
            "view": dict(folded["folded"]),
            "history_event_count": len(folded["applied_events"]),
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "ingest":
            return self.ingest(operation)
        if op_type == "transition":
            return self.transition(operation)
        if op_type == "correct":
            return self.correct(operation)
        if op_type == "supersede":
            return self.supersede(operation)
        if op_type == "release_source":
            return self.release_source(operation)
        if op_type == "redirect":
            return self.redirect(operation)
        if op_type == "dedup_merge":
            return self.dedup_merge(operation)
        if op_type == "rollback_dedup":
            return self.rollback_dedup(operation)
        if op_type == "current_view":
            return self.current_view(operation)
        if op_type == "historical_view":
            return self.historical_view(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
