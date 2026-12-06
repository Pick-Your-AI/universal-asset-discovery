"""Conflict resolution (UAD-E02-WP15-T01, #282). Standard library only, Python 3.12+.

Follows ADR 0001: when sources disagree, store every source claim and keep a separate,
versioned resolution. Nothing is overwritten.

* Claims are append-only. Each carries tenant, device, field, value, source kind, confidence
  tier (``uad_confidence.TIERS``, #284), precision, ``observed_at`` (may be null) and the raw
  digest that links it to source provenance (#253). Duplicate deliveries are removed earlier by
  retry deduplication (#280); catalog matching (#278) happens before values reach this model.
* The current preferred view is computed by ``POLICY``: an ordered list of criteria. Each step
  keeps only the claims that rank best on that criterion; the first step that leaves one value
  decides. Freshness comes after authority, so a newer low-confidence claim does not beat an
  older authoritative one. A full tie is broken by the smallest claim id, marked ``tie``.
* A conflict record lists every competing claim, the preferred claim, the deciding criterion and
  the policy version. ``quality.state`` is ``conflicting`` while claims disagree.
* Adjudication is explicit and reversible: an actor with a reason and evidence may choose one of
  the competing claims, or add a corrected value as a ``user_correction`` claim. A revert
  appends a reversal and the policy view returns. History is append-only; losing claims stay.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

from uad_confidence.confidence_model import TIERS

POLICY = {
    "id": "uad.conflict-policy@1.0.0",
    "criteria": ["confidence_tier", "source_authority", "precision", "freshness"],
    "source_authority": {"user_correction": 100, "mdm": 30, "fleet": 20, "osquery": 20, "boinc": 10, "fah": 10},
    "precision": {"exact": 2, "rounded": 1, "unknown": 0},
    "tie_break": "smallest claim_id",
}


class AdjudicationRefused(Exception):
    pass


def _rank(claim, criterion):
    if criterion == "confidence_tier":
        return TIERS.index(claim["confidence_tier"])
    if criterion == "source_authority":
        return POLICY["source_authority"].get(claim["source_kind"], 0)
    if criterion == "precision":
        return POLICY["precision"].get(claim["precision"], 0)
    if criterion == "freshness":  # a null observed_at is oldest; no time is invented
        return datetime.fromisoformat(claim["observed_at"]).timestamp() if claim["observed_at"] else float("-inf")
    raise ValueError(criterion)


def arbitrate(claims: list[dict]) -> dict:
    """Deterministic choice among claims, whatever their order. Returns claim id, deciding step and trace."""
    pool, trace = sorted(claims, key=lambda c: c["claim_id"]), []
    for criterion in POLICY["criteria"]:
        best = max(_rank(c, criterion) for c in pool)
        kept = [c for c in pool if _rank(c, criterion) == best]
        trace.append({"criterion": criterion, "kept": [c["claim_id"] for c in kept]})
        pool = kept
        if len({json.dumps(c["value"], sort_keys=True) for c in pool}) == 1:
            return {"claim_id": pool[0]["claim_id"], "decided_by": criterion, "tie": False, "trace": trace}
    return {"claim_id": pool[0]["claim_id"], "decided_by": "tie_break", "tie": True, "trace": trace}


class ClaimStore:
    def __init__(self):
        self.claims: list[dict] = []
        self.adjudications: list[dict] = []   # append-only: decisions and reversals

    def add_claim(self, claim: dict) -> None:
        for key in ("claim_id", "tenant_id", "device_id", "field", "source_kind", "confidence_tier", "precision", "raw_digest"):
            if not claim.get(key):
                raise ValueError(f"claim needs {key}")
        if "observed_at" not in claim or "value" not in claim:
            raise ValueError("claim needs observed_at (null when unknown) and value")
        if claim["confidence_tier"] not in TIERS:
            raise ValueError(f"unknown confidence tier {claim['confidence_tier']}")
        if any(c["claim_id"] == claim["claim_id"] for c in self.claims):
            raise ValueError("claim ids are unique; claims are append-only")
        self.claims.append(dict(claim))

    def _subject_claims(self, tenant_id, device_id, field):
        return [c for c in self.claims if (c["tenant_id"], c["device_id"], c["field"]) == (tenant_id, device_id, field)]

    def conflict_id(self, tenant_id, device_id, field):
        return "conflict/" + hashlib.sha256(f"{tenant_id}\x1f{device_id}\x1f{field}".encode()).hexdigest()[:16]

    def _active_adjudication(self, conflict_id):
        active = None
        for entry in self.adjudications:
            if entry["conflict_id"] != conflict_id:
                continue
            if entry["action"] == "adjudicate":
                active = entry
            elif entry["action"] == "revert" and active and entry["reverts"] == active["adjudication_id"]:
                active = None
        return active

    def view(self, tenant_id, device_id, field) -> dict | None:
        claims = self._subject_claims(tenant_id, device_id, field)
        if not claims:
            return None
        values = {json.dumps(c["value"], sort_keys=True) for c in claims}
        conflict_id = self.conflict_id(tenant_id, device_id, field)
        if len(values) == 1:
            return {"value": claims[0]["value"], "quality": {"state": "observed"}, "conflict": None,
                    "supporting_claims": sorted(c["claim_id"] for c in claims)}
        policy_choice = arbitrate(claims)
        active = self._active_adjudication(conflict_id)
        chosen = active["chosen_claim_id"] if active else policy_choice["claim_id"]
        preferred = next(c for c in claims if c["claim_id"] == chosen)
        record = {"conflict_id": conflict_id, "policy_version": POLICY["id"],
                  "claim_ids": sorted(c["claim_id"] for c in claims),
                  "preferred_claim_id": chosen,
                  "status": "adjudicated" if active else "resolved_by_policy",
                  "decided_by": "adjudication" if active else policy_choice["decided_by"],
                  "tie": False if active else policy_choice["tie"],
                  "policy_choice": policy_choice["claim_id"], "trace": policy_choice["trace"],
                  "history": [e for e in self.adjudications if e["conflict_id"] == conflict_id]}
        return {"value": preferred["value"], "quality": {"state": "conflicting"}, "conflict": record,
                "supporting_claims": sorted(c["claim_id"] for c in claims if c["value"] == preferred["value"])}

    def adjudicate(self, tenant_id, device_id, field, adjudication_id, actor, reason, evidence, at,
                   chosen_claim_id=None, corrected_value=None, correction_claim_id=None) -> None:
        if not actor or not reason or not evidence:
            raise AdjudicationRefused("adjudication needs actor, reason and evidence")
        claims = self._subject_claims(tenant_id, device_id, field)
        if len({json.dumps(c["value"], sort_keys=True) for c in claims}) < 2 and corrected_value is None:
            raise AdjudicationRefused("there is no conflict to adjudicate")
        if corrected_value is not None:
            if not correction_claim_id:
                raise AdjudicationRefused("a correction needs its own claim id")
            self.add_claim({"claim_id": correction_claim_id, "tenant_id": tenant_id, "device_id": device_id, "field": field,
                            "value": corrected_value, "source_kind": "user_correction", "confidence_tier": "evidence_backed",
                            "precision": "exact", "observed_at": at, "raw_digest": f"user-correction:{adjudication_id}",
                            "asserted_by": actor})
            chosen_claim_id = correction_claim_id
        if chosen_claim_id not in {c["claim_id"] for c in self._subject_claims(tenant_id, device_id, field)}:
            raise AdjudicationRefused("chosen claim is not one of the competing claims")
        self.adjudications.append({"adjudication_id": adjudication_id, "conflict_id": self.conflict_id(tenant_id, device_id, field),
                                   "action": "adjudicate", "chosen_claim_id": chosen_claim_id, "actor": actor,
                                   "reason": reason, "evidence": evidence, "at": at})

    def revert(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at) -> None:
        conflict_id = self.conflict_id(tenant_id, device_id, field)
        active = self._active_adjudication(conflict_id)
        if not actor or not reason:
            raise AdjudicationRefused("a revert needs actor and reason")
        if active is None or active["adjudication_id"] != adjudication_id:
            raise AdjudicationRefused("only the active adjudication can be reverted")
        self.adjudications.append({"adjudication_id": revert_id, "conflict_id": conflict_id, "action": "revert",
                                   "reverts": adjudication_id, "actor": actor, "reason": reason, "at": at})


def run_scenario(scenario: dict) -> list[str]:
    store, failures, name = ClaimStore(), [], scenario["name"]
    for index, step in enumerate(scenario["steps"]):
        where = f"{name} step {index} ({step['op']})"
        try:
            op = step["op"]
            if op == "claim":
                store.add_claim(step["claim"])
                continue
            if op == "adjudicate":
                store.adjudicate(step["tenant"], step["device"], step["field"], step["adjudication_id"], step["actor"],
                                 step["reason"], step["evidence"], step["at"], step.get("chosen_claim_id"),
                                 step.get("corrected_value"), step.get("correction_claim_id"))
                result = None
            elif op == "revert":
                store.revert(step["tenant"], step["device"], step["field"], step["adjudication_id"], step["revert_id"],
                             step["actor"], step["reason"], step["at"])
                result = None
            elif op == "view":
                view = store.view(step["tenant"], step["device"], step["field"])
                result = None if view is None else {
                    "value": view["value"], "quality": view["quality"]["state"],
                    "preferred": view["conflict"]["preferred_claim_id"] if view["conflict"] else None,
                    "status": view["conflict"]["status"] if view["conflict"] else None,
                    "decided_by": view["conflict"]["decided_by"] if view["conflict"] else None,
                    "tie": view["conflict"]["tie"] if view["conflict"] else False,
                    "claims": view["conflict"]["claim_ids"] if view["conflict"] else view["supporting_claims"],
                    "history": [e["action"] for e in view["conflict"]["history"]] if view["conflict"] else []}
                if isinstance(step.get("expect"), dict):
                    result = {k: result[k] for k in step["expect"]} if result else result
            elif op == "claim_count":
                result = len(store.claims)
            else:
                failures.append(f"{where}: unknown op")
                continue
        except (AdjudicationRefused, ValueError) as error:
            if not step.get("expect_error"):
                failures.append(f"{where}: unexpected {type(error).__name__}: {error}")
            continue
        if step.get("expect_error"):
            failures.append(f"{where}: expected an error, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    if fixture.get("policy_version") != POLICY["id"]:
        return [f"fixture policy {fixture.get('policy_version')} != {POLICY['id']}"]
    return [f for scenario in fixture["scenarios"] for f in run_scenario(scenario)]


if __name__ == "__main__":
    import sys
    default = Path(__file__).resolve().parents[2] / "tests/fixtures/planning/e02/conflict.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
