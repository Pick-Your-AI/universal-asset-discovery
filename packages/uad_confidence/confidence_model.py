"""Confidence and verification model (UAD-E02-WP16-T01, #284).

Standard library only; Python 3.12+.

Confidence is represented with evidence tiers and verification state, never an
invented probability. Derivation is explicit and deterministic at source and
field granularity:

* ``unknown`` — no evidence at all. Never derived upward.
* ``evidence_backed`` — one or more observations, no public specification.
  Independent observations without a specification do NOT count as verified.
* ``public_spec`` — a public specification or documentation citation exists
  but no independent confirmation yet.
* ``verified`` — a public specification AND at least one independent
  confirmation from a distinct source that is not derived from the spec.

Two dependent reports never count as independent: a confirmation from the
same source as the specification, or one that lists the specification entry
as its ``derived_from`` basis, is dependent and cannot promote a field to
``verified``.

Unverified claims stay separate from verified facts: claims carry a
``claim_origin`` and are reported as unverified claims; they never influence
the tier. Calibration ownership is tier-based: the collecting agent owns
``unknown`` and ``evidence_backed``; the catalog data architect owns
``public_spec`` and ``verified``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TIERS = ("unknown", "evidence_backed", "public_spec", "verified")

VERIFICATION_STATE_BY_TIER = {
    "unknown": "unknown",
    "evidence_backed": "unverified",
    "public_spec": "unverified",
    "verified": "verified",
}

CALIBRATION_OWNER_BY_TIER = {
    "unknown": "agent",
    "evidence_backed": "agent",
    "public_spec": "data_architect",
    "verified": "data_architect",
}

EVIDENCE_KINDS = ("observation", "public_spec", "independent_confirmation")

REFUSALS = (
    "missing_field_id",
    "invalid_evidence_shape",
    "invalid_evidence_kind",
    "invalid_claim_shape",
    "unknown_operation",
)


@dataclass(frozen=True)
class Assessment:
    field_id: str
    tier: str
    verification_state: str
    calibration_owner: str
    derived_rule: str
    evidence_count: int
    independent_sources: list[str]
    verified_fields: list[str]
    unverified_claims: list[dict[str, Any]]

    def as_dict(self) -> dict[str, Any]:
        return {
            "field_id": self.field_id,
            "tier": self.tier,
            "verification_state": self.verification_state,
            "calibration_owner": self.calibration_owner,
            "derived_rule": self.derived_rule,
            "evidence_count": self.evidence_count,
            "independent_sources": self.independent_sources,
            "verified_fields": self.verified_fields,
            "unverified_claims": self.unverified_claims,
        }


def _validated_evidence(
    evidence: Any, field_id: str
) -> list[dict[str, Any]] | str:
    """Return normalized unique evidence entries, or a refusal code."""
    if not isinstance(evidence, list):
        return "invalid_evidence_shape"
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for position, entry in enumerate(evidence):
        if not isinstance(entry, dict):
            return "invalid_evidence_shape"
        source_id = entry.get("source_id")
        kind = entry.get("kind")
        if not isinstance(source_id, str) or not source_id.strip():
            return "invalid_evidence_shape"
        if kind not in EVIDENCE_KINDS:
            return "invalid_evidence_kind"
        if "field" in entry and entry.get("field") != field_id:
            return "invalid_evidence_shape"
        if kind == "independent_confirmation":
            derived = entry.get("derived_from", [])
            if not isinstance(derived, list) or not all(
                isinstance(item, str) for item in derived
            ):
                return "invalid_evidence_shape"
        unique.setdefault((source_id, kind), entry)
    return list(unique.values())


def _validated_claims(claims: Any, field_id: str) -> list[dict[str, Any]] | str:
    if not isinstance(claims, list):
        return "invalid_claim_shape"
    out: list[dict[str, Any]] = []
    for entry in claims:
        if not isinstance(entry, dict):
            return "invalid_claim_shape"
        if not str(entry.get("claim_id", "")).strip():
            return "invalid_claim_shape"
        if "field" in entry and entry.get("field") != field_id:
            return "invalid_claim_shape"
        if entry.get("claim_origin") not in ("submitted", "observed", "inferred"):
            return "invalid_claim_shape"
        if not str(entry.get("source_id", "")).strip():
            return "invalid_claim_shape"
        out.append(dict(entry))
    return out


def _independent_confirmations(
    spec_entries: list[dict[str, Any]],
    confirmations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    independent: list[dict[str, Any]] = []
    for confirmation in confirmations:
        dependent = False
        for spec in spec_entries:
            if confirmation.get("source_id") == spec.get("source_id"):
                dependent = True
            derived = confirmation.get("derived_from", [])
            if spec.get("evidence_id") in derived:
                dependent = True
        if not dependent:
            independent.append(confirmation)
    return independent


def assess_field(
    field_id: str, evidence: Any, claims: Any
) -> dict[str, Any]:
    """Derive the tier and verification state for one field deterministically."""
    validated = _validated_evidence(evidence, field_id)
    if isinstance(validated, str):
        return {"disposition": "refused", "reason": validated, "field_id": field_id}

    claim_list = _validated_claims(claims, field_id)
    if isinstance(claim_list, str):
        return {"disposition": "refused", "reason": claim_list, "field_id": field_id}

    entries = sorted(
        validated,
        key=lambda item: (item.get("evidence_id", ""), item["source_id"], item["kind"]),
    )
    spec_entries = [e for e in entries if e["kind"] == "public_spec"]
    confirmations = [e for e in entries if e["kind"] == "independent_confirmation"]

    independent = _independent_confirmations(spec_entries, confirmations)
    independent.sort(key=lambda item: (item.get("evidence_id", ""), item["source_id"]))

    if not entries:
        tier = "unknown"
        rule = "no_evidence"
    elif spec_entries and independent:
        tier = "verified"
        rule = "public_spec_with_independent_confirmation"
    elif spec_entries:
        tier = "public_spec"
        rule = "public_spec_without_independent_confirmation"
    else:
        tier = "evidence_backed"
        rule = "observations_without_public_spec"

    sources = sorted({e["source_id"] for e in entries})
    assessment = Assessment(
        field_id=field_id,
        tier=tier,
        verification_state=VERIFICATION_STATE_BY_TIER[tier],
        calibration_owner=CALIBRATION_OWNER_BY_TIER[tier],
        derived_rule=rule,
        evidence_count=len(entries),
        independent_sources=sources,
        verified_fields=[field_id] if tier == "verified" else [],
        unverified_claims=claim_list,
    )
    return {"disposition": "accepted", "reason": "ok", "assessment": assessment.as_dict()}


def assess_record(fields: Any) -> dict[str, Any]:
    """Assess every field independently; no cross-field influence."""
    if not isinstance(fields, list):
        return {"disposition": "refused", "reason": "invalid_evidence_shape"}
    assessments: list[dict[str, Any]] = []
    for field in fields:
        if not isinstance(field, dict) or not str(field.get("field_id", "")).strip():
            return {"disposition": "refused", "reason": "missing_field_id"}
        result = assess_field(
            str(field["field_id"]), field.get("evidence", []), field.get("claims", [])
        )
        if result["disposition"] == "refused":
            return result
        assessments.append(result["assessment"])
    return {"disposition": "accepted", "reason": "ok", "assessments": assessments}


def apply(operation: dict[str, Any]) -> dict[str, Any]:
    """Dispatch one confidence fixture operation."""
    op_type = operation.get("operation")
    if op_type == "assess_field":
        field_id = operation.get("field_id")
        if not str(field_id or "").strip():
            return {"disposition": "refused", "reason": "missing_field_id"}
        return assess_field(
            str(field_id), operation.get("evidence"), operation.get("claims")
        )
    if op_type == "assess_record":
        return assess_record(operation.get("fields"))
    if op_type == "calibration_owners":
        return {
            "disposition": "accepted",
            "reason": "ok",
            "calibration_owners": dict(CALIBRATION_OWNER_BY_TIER),
        }
    return {"disposition": "refused", "reason": "unknown_operation"}


def run_fixture(path: Path) -> list[str]:
    """Return failures for every fixture case whose result differs from its expectation."""
    fixture = json.loads(path.read_text(encoding="utf-8"))
    failures: list[str] = []
    for case in fixture["cases"]:
        result = apply(case["input"])
        if case["expect"] == "accept":
            if result["disposition"] != "accepted":
                failures.append(f"{case['name']}: expected accept, got {result.get('reason')}")
                continue
            assessment = result.get("assessment")
            if assessment and "expected_tier" in case:
                if assessment["tier"] != case["expected_tier"]:
                    failures.append(
                        f"{case['name']}: expected tier {case['expected_tier']}, got {assessment['tier']}"
                    )
                if "expected_state" in case and assessment["verification_state"] != case["expected_state"]:
                    failures.append(
                        f"{case['name']}: expected state {case['expected_state']}, got {assessment['verification_state']}"
                    )
                if "expected_owner" in case and assessment["calibration_owner"] != case["expected_owner"]:
                    failures.append(
                        f"{case['name']}: expected owner {case['expected_owner']}, got {assessment['calibration_owner']}"
                    )
                if "expected_rule" in case and assessment["derived_rule"] != case["expected_rule"]:
                    failures.append(
                        f"{case['name']}: expected rule {case['expected_rule']}, got {assessment['derived_rule']}"
                    )
                if "expected_evidence_count" in case and assessment["evidence_count"] != case["expected_evidence_count"]:
                    failures.append(
                        f"{case['name']}: expected evidence_count {case['expected_evidence_count']}, got {assessment['evidence_count']}"
                    )
                if "expected_verified_fields" in case and assessment["verified_fields"] != case["expected_verified_fields"]:
                    failures.append(
                        f"{case['name']}: expected verified_fields {case['expected_verified_fields']}, got {assessment['verified_fields']}"
                    )
            if "assessments" in result and "expected_tiers" in case:
                tiers = [item["tier"] for item in result["assessments"]]
                if tiers != case["expected_tiers"]:
                    failures.append(
                        f"{case['name']}: expected tiers {case['expected_tiers']}, got {tiers}"
                    )
            if "calibration_owners" in result and "expected_calibration_owners" in case:
                if result["calibration_owners"] != case["expected_calibration_owners"]:
                    failures.append(
                        f"{case['name']}: expected calibration owners {case['expected_calibration_owners']}, got {result['calibration_owners']}"
                    )
        else:
            codes = {str(result["reason"])} if result["disposition"] == "refused" else set()
            if not set(case["expect_codes"]) <= codes:
                failures.append(
                    f"{case['name']}: expected {case['expect_codes']}, got {sorted(codes)}"
                )
    return failures


if __name__ == "__main__":
    import sys

    fixture_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        "tests/fixtures/planning/e02/confidence.json"
    )
    problems = run_fixture(fixture_path)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {fixture_path}")
    sys.exit(1 if problems else 0)
