"""Catalog verification contract (UAD-E10-WP23-T01, #732). Standard library only; Python 3.12+.

Builds review evidence for a selected product/version/license link, records the scope of
digests and signatures, keeps unsupported claims in their own list, and records a reviewer
decision. Rules:

* Evidence comes from claims, each with a field, a value, a claim origin (submitted, observed,
  inferred) and a source. Claims are kept as given; origins are never merged or upgraded.
* Version and build resolve only through the version matcher (#726). An incomplete match
  (``variant_unspecified``) or no match leaves ``version_id`` and ``build_id`` null: unknown
  values are never filled in.
* Digests are grouped by scope (artifact id and what it covers). A scope matches only when two
  or more distinct non-inferred sources agree; differing values are a mismatch. A digest for one
  scope never confirms another.
* Signatures are recorded with their scope (artifact, coverage, signer key id) and the status
  ``recorded_not_verified``: this contract performs no cryptographic verification.
* License declarations are ``consistent``, ``competing`` or ``unknown``. Competing declarations
  are all kept; none is chosen automatically. A reviewer must select one claim.
* Claims for unsupported fields or with invalid values are listed in ``unsupported_claims``
  with a reason and never feed a verified field.
* A ``verified`` decision is refused while any blocking reason remains. The verified record
  lists the exact sources of each field, the version and build, and the reviewer decision.
* software_catalog stores catalog and licensing claims, never device installations: tenant,
  device, installation, serial and user keys are refused at any depth (#731 rule).
"""

from __future__ import annotations

import copy
import importlib.util
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
CLAIM_ORIGINS = ("submitted", "observed", "inferred")
EVIDENCE_ORIGINS = ("submitted", "observed")  # inferred claims are kept but never count as evidence
SUPPORTED_FIELDS = ("version", "build", "license", "digest", "signature")
DIGEST_COVERAGE = ("artifact", "source_archive", "manifest")
DECISIONS = ("verified", "rejected", "needs_more_evidence")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
ID_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_PACKAGES = str(ROOT / "packages")
if _PACKAGES not in sys.path:
    sys.path.insert(0, _PACKAGES)
from uad_software_version_matching.software_version_matching import SoftwareVersionMatcher  # noqa: E402


def _load_forbidden_keys():
    name = "uad_catalog_ingestion_for_verification"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, HERE.parent / "catalog-ingestion" / "catalog_ingestion.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec
        spec.loader.exec_module(module)
    return sys.modules[name].find_forbidden_keys


find_forbidden_keys = _load_forbidden_keys()


class Refused(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _claim(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise Refused("invalid_claim_shape")
    claim_id, source_id = str(raw.get("claim_id") or ""), str(raw.get("source_id") or "")
    if not ID_RE.fullmatch(claim_id) or not source_id.strip():
        raise Refused("invalid_claim_shape")
    if raw.get("claim_origin") not in CLAIM_ORIGINS:
        raise Refused("invalid_claim_origin")
    if not ISO_DT_RE.fullmatch(str(raw.get("recorded_at", ""))):
        raise Refused("invalid_claim_shape")
    return {"claim_id": claim_id, "field": raw.get("field"), "value": raw.get("value"), "scope": raw.get("scope"),
            "claim_origin": raw["claim_origin"], "source_id": source_id, "recorded_at": raw["recorded_at"],
            "ingestion_stage_id": raw.get("ingestion_stage_id")}


def _ref(claim: dict) -> dict:
    return {k: claim[k] for k in ("claim_id", "source_id", "claim_origin", "recorded_at", "ingestion_stage_id")}


def _unsupported_reason(claim: dict) -> str | None:
    if claim["field"] not in SUPPORTED_FIELDS:
        return "unsupported_field"
    value, scope = claim["value"], claim["scope"]
    if claim["field"] in ("version", "build", "license") and (not isinstance(value, str) or not value.strip()):
        return "invalid_value"
    if claim["field"] == "digest":
        if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
            return "invalid_value"
        if not isinstance(scope, dict) or not scope.get("artifact_id") or scope.get("covers") not in DIGEST_COVERAGE:
            return "missing_scope"
    if claim["field"] == "signature":
        if not isinstance(scope, dict) or not scope.get("artifact_id") or scope.get("covers") not in DIGEST_COVERAGE \
                or not scope.get("signer_key_id"):
            return "missing_scope"
    return None


def _evidence_sources(claims: list[dict]) -> set[str]:
    return {c["source_id"] for c in claims if c["claim_origin"] in EVIDENCE_ORIGINS}


@dataclass
class CatalogVerificationStore:
    """In-memory store of review bundles and reviewer decisions."""

    reviews: dict[str, dict[str, Any]] = field(default_factory=dict)

    # -- evidence ------------------------------------------------------------------------------
    def build_evidence(self, operation: dict) -> dict:
        review_id = str(operation.get("review_id") or "")
        subject = operation.get("subject") or {}
        if not ID_RE.fullmatch(review_id) or not str(subject.get("product_id") or "") or not subject.get("ecosystem"):
            return {"disposition": "refused", "reason": "invalid_review_shape"}
        if review_id in self.reviews:
            return {"disposition": "refused", "reason": "duplicate_review"}
        raw_claims = operation.get("claims")
        if not isinstance(raw_claims, list) or not raw_claims:
            return {"disposition": "refused", "reason": "missing_claims"}
        try:
            claims = [_claim(c) for c in raw_claims]
        except Refused as error:
            return {"disposition": "refused", "reason": error.reason}
        if len({c["claim_id"] for c in claims}) != len(claims):
            return {"disposition": "refused", "reason": "duplicate_claim_id"}

        matcher = SoftwareVersionMatcher()
        catalog = operation.get("catalog") or {}
        for kind, entries in (("register_version", catalog.get("versions", [])), ("register_build", catalog.get("builds", []))):
            for entry in entries:
                result = matcher.apply(dict(entry, operation=kind))
                if result["disposition"] != "accepted":
                    return {"disposition": "refused", "reason": f"invalid_catalog:{result['reason']}"}

        unsupported, usable = [], []
        for claim in claims:
            reason = _unsupported_reason(claim)
            if reason:
                unsupported.append(dict(_ref(claim), field=claim["field"], value=claim["value"], reason=reason))
            else:
                usable.append(claim)
        by_field = {f: [c for c in usable if c["field"] == f] for f in SUPPORTED_FIELDS}

        version = self._version(matcher, subject, by_field["version"], by_field["build"])
        digests = self._digests(by_field["digest"])
        signatures = [{"scope": {k: c["scope"][k] for k in ("artifact_id", "covers", "signer_key_id")},
                       "status": "recorded_not_verified", "sources": [_ref(c)]}
                      for c in sorted(by_field["signature"], key=lambda c: c["claim_id"])]
        license_ = self._license(by_field["license"])
        bundle = {"review_id": review_id, "subject": {"product_id": subject["product_id"], "ecosystem": subject["ecosystem"]},
                  "state": "pending_review", "version": version, "digests": digests, "signatures": signatures,
                  "license": license_, "unsupported_claims": sorted(unsupported, key=lambda u: u["claim_id"]),
                  "claims": [dict(_ref(c), field=c["field"], value=c["value"], scope=c["scope"]) for c in claims],
                  "decision": None}
        bundle["blocking"] = self._blocking(bundle, selected=None)
        self.reviews[review_id] = {"contract_version": CONTRACT_VERSION, "collection": COLLECTION, "review": bundle}
        return {"disposition": "accepted", "reason": "ok", "review": copy.deepcopy(bundle)}

    @staticmethod
    def _version(matcher, subject, version_claims, build_claims) -> dict:
        evidence = [c for c in version_claims if c["claim_origin"] in EVIDENCE_ORIGINS]
        values = sorted({c["value"] for c in evidence})
        builds = sorted({c["value"] for c in build_claims if c["claim_origin"] in EVIDENCE_ORIGINS})
        result = {"status": "unknown", "version_id": None, "build_id": None, "match_outcome": None, "match_method": None,
                  "observed_values": values, "sources": [_ref(c) for c in sorted(version_claims + build_claims, key=lambda c: c["claim_id"])]}
        if not values:
            return result
        if len(values) > 1 or len(builds) > 1:
            return dict(result, status="competing")
        observation = {"observed_version": values[0], "ecosystem": subject["ecosystem"], "product_id": subject["product_id"],
                       "build_id": builds[0] if builds else None}
        match = matcher.apply({"operation": "resolve_version", "observation": observation})
        if match["disposition"] != "accepted":
            return dict(result, status="unmatched", match_outcome=match["reason"])
        m = match["match"]
        status = {"matched": "matched", "variant_unspecified": "incomplete"}.get(m["outcome"], "unmatched")
        return dict(result, status=status, version_id=m["version_id"] if status == "matched" else None,
                    build_id=m["build_id"] if status == "matched" else None, match_outcome=m["outcome"], match_method=m["method"])

    @staticmethod
    def _digests(claims) -> list[dict]:
        scopes: dict[tuple, list[dict]] = {}
        for claim in claims:
            scopes.setdefault((claim["scope"]["artifact_id"], claim["scope"]["covers"]), []).append(claim)
        out = []
        for (artifact_id, covers), group in sorted(scopes.items()):
            evidence = [c for c in group if c["claim_origin"] in EVIDENCE_ORIGINS]
            values = {c["value"] for c in evidence}
            if not evidence:
                status = "inferred_only"
            elif len(values) > 1:
                status = "mismatch"
            elif len(_evidence_sources(evidence)) >= 2:
                status = "match"
            else:
                status = "single_source"
            out.append({"scope": {"artifact_id": artifact_id, "covers": covers}, "status": status,
                        "digest": next(iter(values)) if status == "match" else None,
                        "values": sorted({(c["source_id"], c["value"]) for c in group}),
                        "sources": [_ref(c) for c in sorted(group, key=lambda c: c["claim_id"])]})
        return out

    @staticmethod
    def _license(claims) -> dict:
        declarations = [dict(_ref(c), value=c["value"]) for c in sorted(claims, key=lambda c: c["claim_id"])]
        evidence_values = sorted({c["value"] for c in claims if c["claim_origin"] in EVIDENCE_ORIGINS})
        status = "unknown" if not evidence_values else ("consistent" if len(evidence_values) == 1 else "competing")
        return {"status": status, "value": evidence_values[0] if status == "consistent" else None,
                "declarations": declarations, "selected_claim_id": None}

    @staticmethod
    def _blocking(bundle, selected) -> list[str]:
        reasons = []
        version = bundle["version"]
        if version["status"] != "matched":
            reasons.append(f"version_{version['status']}")
        elif version["build_id"] is None:
            reasons.append("build_not_resolved")
        if not bundle["digests"]:
            reasons.append("digest_missing")
        for digest in bundle["digests"]:
            if digest["status"] != "match":
                reasons.append(f"digest_{digest['status']}:{digest['scope']['artifact_id']}/{digest['scope']['covers']}")
        status = bundle["license"]["status"]
        if status == "unknown":
            reasons.append("license_unknown")
        elif status == "competing" and selected is None:
            reasons.append("license_competing_unselected")
        return reasons

    # -- decision ------------------------------------------------------------------------------
    def decide(self, operation: dict) -> dict:
        record = self.reviews.get(str(operation.get("review_id") or ""))
        if record is None:
            return {"disposition": "refused", "reason": "unknown_review"}
        bundle = record["review"]
        if bundle["decision"] is not None:
            return {"disposition": "refused", "reason": "already_decided"}
        reviewer, decision, at = str(operation.get("reviewer") or ""), operation.get("decision"), operation.get("decided_at")
        if not ID_RE.fullmatch(reviewer) or decision not in DECISIONS or not ISO_DT_RE.fullmatch(str(at or "")):
            return {"disposition": "refused", "reason": "invalid_decision_shape"}
        selected = operation.get("selected_license_claim_id")
        evidence_ids = {d["claim_id"] for d in bundle["license"]["declarations"] if d["claim_origin"] in EVIDENCE_ORIGINS}
        if selected is not None and selected not in evidence_ids:
            return {"disposition": "refused", "reason": "invalid_license_selection"}
        blocking = self._blocking(bundle, selected)
        if decision == "verified" and blocking:
            return {"disposition": "refused", "reason": "cannot_verify", "blocking": blocking}
        if selected is not None:
            chosen = next(d for d in bundle["license"]["declarations"] if d["claim_id"] == selected)
            bundle["license"].update(selected_claim_id=selected, value=chosen["value"])
        bundle["blocking"] = blocking
        bundle["decision"] = {"reviewer": reviewer, "decision": decision, "decided_at": at, "note": operation.get("note"),
                              "selected_license_claim_id": selected}
        bundle["state"] = decision
        return {"disposition": "accepted", "reason": "ok", "review": copy.deepcopy(bundle)}

    def verified_record(self, operation: dict) -> dict:
        """The verified record: exact sources per field, version/build and the reviewer decision."""
        record = self.reviews.get(str(operation.get("review_id") or ""))
        if record is None:
            return {"disposition": "refused", "reason": "unknown_review"}
        bundle = record["review"]
        if bundle["state"] != "verified":
            return {"disposition": "refused", "reason": "not_verified", "state": bundle["state"]}
        license_ = bundle["license"]
        license_sources = [d for d in license_["declarations"]
                           if d["claim_origin"] in EVIDENCE_ORIGINS and d["value"] == license_["value"]]
        return {"disposition": "accepted", "reason": "ok", "verified": {
            "review_id": bundle["review_id"], "subject": bundle["subject"],
            "version_id": bundle["version"]["version_id"], "build_id": bundle["version"]["build_id"],
            "version_sources": bundle["version"]["sources"],
            "digests": [{"scope": d["scope"], "digest": d["digest"], "sources": d["sources"]} for d in bundle["digests"]],
            "signatures": bundle["signatures"],
            "license": {"value": license_["value"], "selected_claim_id": license_["selected_claim_id"], "sources": license_sources,
                        "competing_declarations": license_["declarations"] if license_["status"] == "competing" else []},
            "unsupported_claims": bundle["unsupported_claims"], "decision": bundle["decision"]}}

    def apply(self, operation: dict) -> dict:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}
        handlers = {"build_evidence": self.build_evidence, "decide": self.decide, "verified_record": self.verified_record}
        handler = handlers.get(operation.get("operation"))
        return handler(operation) if handler else {"disposition": "refused", "reason": "unknown_operation"}
