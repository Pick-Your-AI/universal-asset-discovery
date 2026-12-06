"""Conflicting observation handling harness (UAD-E06-WP07-T01, #446).

Stores parallel facts with full provenance and resolves conflicts
non-destructively: only applicable same-field facts are compared, and the
resolution state names its time and confidence rationale. Equally
credible facts stay unresolved and retrievable; arrival order never
decides — a late-arriving stale fact cannot silently erase a newer fact.
Passive Phase 1 only: synthetic replay, no workload, credentials, live
endpoints, or execution claims; every admitted observation preserves its
provenance.

Python 3.12+ standard library only. This directory has NO `__init__.py`
(the integration-test collision rule); the test file imports this module
flat after inserting this directory into sys.path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

SCHEMA_VERSION = "1.0.0"

REQUIRED_PROVENANCE_FIELDS = (
    "device_uuid",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "adapter_version",
    "schema_version",
)

RESOLUTION_REASONS = ("newer_evidence", "higher_confidence", "equal_credibility")


@dataclass
class FactStore:
    """Parallel facts per (device, field) key; non-destructive resolution."""

    facts: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)
    control_log: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ store

    def admit(self, observation: Mapping[str, Any]) -> str:
        """Admit one observation fact with provenance; nothing is deleted."""
        for key in ("device_uuid", "field", "value", "confidence", "observed_at"):
            if observation.get(key) in (None, ""):
                raise ValueError(f"missing:{key}")
        field_key = (str(observation["device_uuid"]), str(observation["field"]))
        fact = {
            "device_uuid": str(observation["device_uuid"]),
            "field": str(observation["field"]),
            "value": observation["value"],
            "confidence": float(observation["confidence"]),
            "observed_at": str(observation["observed_at"]),
            "ingested_at": str(observation.get("ingested_at", "")),
            "source_id": str(observation.get("source_id", "unknown-source")),
            "source_record_id": str(observation.get("source_record_id", "unknown-record")),
            "adapter_version": str(observation.get("adapter_version", "unknown")),
            "schema_version": str(observation.get("schema_version", SCHEMA_VERSION)),
        }
        self.facts.setdefault(field_key, []).append(fact)
        return field_key[1]

    # -------------------------------------------------------------- resolve

    def resolve(self, device_uuid: str, field: str) -> dict[str, Any]:
        """Resolve one field non-destructively with a deterministic rationale.

        Only facts for the SAME (device, field) key are compared. The
        resolution prefers (confidence, observed_at) lexicographically;
        exact ties stay unresolved. Arrival order plays no role.
        """
        key = (device_uuid, field)
        facts = self.facts.get(key, [])
        if not facts:
            return {
                "device_uuid": device_uuid,
                "field": field,
                "resolution": "no_facts",
                "reason": "no_facts",
                "value": None,
                "facts": [],
            }
        best = max(
            facts,
            key=lambda fact: (fact["confidence"], fact["observed_at"]),
        )
        ties = [
            fact
            for fact in facts
            if (fact["confidence"], fact["observed_at"])
            == (best["confidence"], best["observed_at"])
        ]
        if len(facts) == 1:
            return {
                "device_uuid": device_uuid,
                "field": field,
                "resolution": "resolved",
                "reason": "single_fact",
                "value": best["value"],
                "resolved_fact": best,
                "facts": facts,
            }
        if len(ties) > 1:
            return {
                "device_uuid": device_uuid,
                "field": field,
                "resolution": "unresolved",
                "reason": "equal_credibility",
                "value": None,
                "candidate_values": [fact["value"] for fact in ties],
                "facts": facts,
            }
        runner_up_reason = (
            "newer_evidence"
            if best["observed_at"] > min(fact["observed_at"] for fact in facts)
            else "higher_confidence"
        )
        if any(fact["confidence"] != best["confidence"] for fact in facts):
            runner_up_reason = "higher_confidence"
        return {
            "device_uuid": device_uuid,
            "field": field,
            "resolution": "resolved",
            "reason": runner_up_reason,
            "value": best["value"],
            "resolved_fact": best,
            "facts": facts,  # all parallel facts remain retrievable
        }

    def retrievable(self, device_uuid: str, field: str) -> list[dict[str, Any]]:
        return list(self.facts.get((device_uuid, field), []))


def preserve_provenance(fact: Mapping[str, Any]) -> bool:
    """All required provenance fields present and non-empty."""
    return all(fact.get(name) not in (None, "") for name in REQUIRED_PROVENANCE_FIELDS)


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
    assert fixture.get("passive_phase") == "1-only"
