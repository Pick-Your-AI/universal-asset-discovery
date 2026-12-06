"""Versioned consent-management contract for UAD (#518 / UAD-E07-WP13-T01).

Stdlib-only Python 3.12 implementation of the fail-closed consent state
machine. This module is the versioned contract deliverable, not a database
binding: DDL, authorization, and retention wiring is coordinated with the
PostgreSQL/API owners (dependency #496) and is out of scope here.

Semantics (all fail closed):
  - Grants are versioned, purpose-specific, tenant-scoped records with an
    actor, effective/withdrawal timestamps, and device/category scope.
  - Passive discovery (inventory) is separate from workload execution: an
    inventory grant never authorizes work execution. Compute participation
    requires an explicit compute_participation opt-in grant.
  - Evaluation is strictly tenant-scoped: grants of other tenants are never
    candidates and never appear in evidence (no cross-tenant leak).
  - Withdrawal wins at the boundary: a request at exactly ``withdrawn_at`` is
    denied. Withdrawal retains the historical grant record.
  - A request referencing a newer policy notice than the recorded grant is
    denied until re-consent (revised notice fails closed).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"

#: Purposes the contract declares. ``passive_discovery`` authorizes
#: read-only inventory collection only; ``compute_participation`` is the
#: explicit workload opt-in.
PURPOSE_RULES: dict[str, dict[str, Any]] = {
    "passive_discovery": {
        "categories": ["hardware", "software"],
        "authorizes_work_execution": False,
        "requires_explicit_opt_in": False,
    },
    "compute_participation": {
        "categories": ["compute"],
        "authorizes_work_execution": True,
        "requires_explicit_opt_in": True,
    },
}

#: Disposition codes (the only strings ``evaluate`` may return).
REASON_CONSENT_ACTIVE = "consent_active"
REASON_EXPLICIT_OPT_IN_ACTIVE = "explicit_opt_in_active"
REASON_MISSING_CONSENT = "missing_consent"
REASON_EXPIRED_CONSENT = "expired_consent"
REASON_WITHDRAWN_CONSENT = "withdrawn_consent"
REASON_SCOPE_MISMATCH = "scope_mismatch"
REASON_CATEGORY_NOT_AUTHORIZED = "category_not_authorized_for_purpose"
REASON_NO_INVENTORY_WORK_AUTH = "no_inventory_grant_authorizes_work_execution"
REASON_REVISED_NOTICE = "revised_notice_requires_reconsent"
REASON_UNKNOWN_PURPOSE = "unknown_purpose"
REASON_NOT_YET_EFFECTIVE = "consent_not_yet_effective"


def _parse_timestamp(value: str) -> datetime:
    """Parse an ISO 8601 timestamp and normalize to aware UTC."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class Grant:
    """A versioned, purpose-specific consent grant."""

    grant_id: str
    schema_version: str
    tenant_id: str
    actor: str
    purpose: str
    category: str
    policy_version: str
    effective_at: str
    device_id: str | None = None
    expires_at: str | None = None
    withdrawn_at: str | None = None

    def temporally_valid_at(self, at: datetime) -> bool:
        effective = _parse_timestamp(self.effective_at)
        if at < effective:
            return False
        if self.withdrawn_at is not None and at >= _parse_timestamp(self.withdrawn_at):
            return False
        if self.expires_at is not None and at >= _parse_timestamp(self.expires_at):
            return False
        return True


@dataclass(frozen=True)
class EvaluationRequest:
    """Input contract for a consent evaluation."""

    tenant_id: str
    purpose: str
    category: str
    policy_version: str
    at: str
    device_id: str | None = None


@dataclass(frozen=True)
class Evaluation:
    """Output contract: decision + disposition code + evidence."""

    decision: str  # "allowed" | "denied"
    reason: str
    evidence: dict


class ConsentRegistry:
    """In-memory tenant-scoped consent registry (versioned contract v1.0.0).

    Grants are immutable once added except for withdrawal, which records
    ``withdrawn_at`` and retains the historical record. No deletion path
    exists.
    """

    def __init__(self, grants: list[Grant] | None = None) -> None:
        self._grants: dict[str, Grant] = {
            grant.grant_id: grant for grant in (grants or [])
        }

    def add_grant(self, grant: Grant) -> None:
        if grant.grant_id in self._grants:
            raise ValueError(f"duplicate grant_id: {grant.grant_id}")
        self._grants[grant.grant_id] = grant

    def withdraw(self, grant_id: str, at: str) -> None:
        """Record withdrawal at ``at``. The grant record is retained."""
        grant = self._grants.get(grant_id)
        if grant is None:
            raise KeyError(grant_id)
        self._grants[grant_id] = Grant(
            grant_id=grant.grant_id,
            schema_version=grant.schema_version,
            tenant_id=grant.tenant_id,
            actor=grant.actor,
            purpose=grant.purpose,
            category=grant.category,
            policy_version=grant.policy_version,
            effective_at=grant.effective_at,
            device_id=grant.device_id,
            expires_at=grant.expires_at,
            withdrawn_at=at,
        )

    def history(self, grant_id: str) -> Grant | None:
        """Return the retained grant record, including withdrawn grants."""
        return self._grants.get(grant_id)

    def evaluate(self, request: EvaluationRequest) -> Evaluation:
        """Evaluate a request against the registry (fail closed)."""
        at = _parse_timestamp(request.at)

        # 1. Purpose must be declared.
        rules = PURPOSE_RULES.get(request.purpose)
        if rules is None:
            return self._denied(request, REASON_UNKNOWN_PURPOSE, [])
        # 2. Category must be authorized for the purpose (passive never
        #    covers compute).
        if request.category not in rules["categories"]:
            return self._denied(request, REASON_CATEGORY_NOT_AUTHORIZED, [])

        # 3. Tenant scoping: foreign grants are never candidates.
        tenant_grants = [
            g for g in self._grants.values() if g.tenant_id == request.tenant_id
        ]
        purpose_grants = [
            g for g in tenant_grants
            if g.purpose == request.purpose and g.category == request.category
        ]
        device_grants = [
            g for g in purpose_grants
            if g.device_id is None or g.device_id == request.device_id
        ]

        # 4. Work-execution guard: only an explicit compute opt-in grant may
        #    authorize work. Inventory grants never do.
        if request.purpose == "compute_participation":
            active = [g for g in device_grants
                      if g.policy_version == request.policy_version
                      and g.temporally_valid_at(at)]
            if active:
                return self._allowed(request, REASON_EXPLICIT_OPT_IN_ACTIVE, active)
            inventory_covering = [
                g for g in tenant_grants
                if g.purpose == "passive_discovery"
                and (g.device_id is None or g.device_id == request.device_id)
                and g.temporally_valid_at(at)
            ]
            if inventory_covering:
                return self._denied(request, REASON_NO_INVENTORY_WORK_AUTH,
                                    inventory_covering)
            return self._denied(request, REASON_MISSING_CONSENT, [])

        # 5. Passive discovery: an active, notice-matching, device-scoped
        #    grant is required.
        if not purpose_grants:
            return self._denied(request, REASON_MISSING_CONSENT, [])
        if not device_grants:
            return self._denied(request, REASON_SCOPE_MISMATCH, purpose_grants)
        active = [g for g in device_grants
                  if g.policy_version == request.policy_version
                  and g.temporally_valid_at(at)]
        if active:
            return self._allowed(request, REASON_CONSENT_ACTIVE, active)

        # 6. Denial disposition priority (documented in the spec):
        #    revised notice > withdrawn > expired > not yet effective.
        if any(g.policy_version != request.policy_version for g in device_grants):
            return self._denied(request, REASON_REVISED_NOTICE, device_grants)
        if any(g.withdrawn_at is not None
               and at >= _parse_timestamp(g.withdrawn_at) for g in device_grants):
            return self._denied(request, REASON_WITHDRAWN_CONSENT, device_grants)
        if any(g.expires_at is not None
               and at >= _parse_timestamp(g.expires_at) for g in device_grants):
            return self._denied(request, REASON_EXPIRED_CONSENT, device_grants)
        return self._denied(request, REASON_NOT_YET_EFFECTIVE, device_grants)

    def _allowed(self, request: EvaluationRequest, reason: str,
                 matching: list[Grant]) -> Evaluation:
        return Evaluation("allowed", reason, self._evidence(request, matching))

    def _denied(self, request: EvaluationRequest, reason: str,
                matching: list[Grant]) -> Evaluation:
        return Evaluation("denied", reason, self._evidence(request, matching))

    @staticmethod
    def _evidence(request: EvaluationRequest, matching: list[Grant]) -> dict:
        return {
            "tenant_id": request.tenant_id,
            "purpose": request.purpose,
            "category": request.category,
            "policy_version": request.policy_version,
            "matching_grant_ids": [g.grant_id for g in matching],
            "history_retained": bool(matching),
        }


def grant_from_dict(data: dict[str, Any]) -> Grant:
    required = ("grant_id", "schema_version", "tenant_id", "actor", "purpose",
                "category", "policy_version", "effective_at")
    missing = [key for key in required if not data.get(key)]
    if missing:
        raise ValueError(f"grant missing required fields: {missing}")
    return Grant(
        grant_id=data["grant_id"],
        schema_version=data["schema_version"],
        tenant_id=data["tenant_id"],
        actor=data["actor"],
        purpose=data["purpose"],
        category=data["category"],
        policy_version=data["policy_version"],
        effective_at=data["effective_at"],
        device_id=data.get("device_id"),
        expires_at=data.get("expires_at"),
        withdrawn_at=data.get("withdrawn_at"),
    )


def load_fixture(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def run_fixture_cases(path: str | Path) -> list[dict[str, Any]]:
    """Run every named case in the consent-management fixture.

    Returns one result dict per case: case_id, decision/reason/disposition
    (or retention status), expected values, and pass (bool).
    """
    fixture = load_fixture(path)
    registry = ConsentRegistry(
        [grant_from_dict(g) for g in fixture["grants"]]
    )
    results: list[dict[str, Any]] = []
    for case in fixture["cases"]:
        if case.get("kind") == "history_retention":
            grant = registry.history(case["grant_id"])
            retained = grant is not None and grant.withdrawn_at == case["expected"]["withdrawn_at"]
            results.append({
                "case_id": case["case_id"],
                "retained": bool(retained),
                "withdrawn_at": grant.withdrawn_at if grant else None,
                "expected": case["expected"],
                "pass": retained,
            })
            continue
        request = EvaluationRequest(**case["request"])
        evaluation = registry.evaluate(request)
        expected = case["expected"]
        passed = (evaluation.decision == expected["decision"]
                  and evaluation.reason == expected["reason"])
        constraint = case.get("evidence_constraint", {})
        for forbidden in constraint.get("forbidden_grant_ids", []):
            if forbidden in evaluation.evidence["matching_grant_ids"]:
                passed = False
        results.append({
            "case_id": case["case_id"],
            "decision": evaluation.decision,
            "reason": evaluation.reason,
            "evidence": evaluation.evidence,
            "expected": expected,
            "pass": passed,
        })
    return results
