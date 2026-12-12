"""Reference store and resolver for UAD software End-of-Life Information v1 (#728).

Records published end-of-support and end-of-life dates for a product release, by
product, version, edition, platform and support contract, with the date's type,
granularity and time zone, its source, and its correction history. Rules:

* An unavailable date is ``unknown``: a claim may say so explicitly
  (``availability: "unknown"``), and a query with no claim resolves to
  ``unknown``. Nothing is defaulted, padded or inferred.
* A date keeps the granularity it was published with: a year-only date stays a
  year (the interval of that whole year), never the first or last day of it. A
  date-only value keeps the source's stated time zone or ``null`` (unstated),
  never an assumed UTC; an instant must carry its offset.
* Every claim belongs to one support contract. Extended support is its own
  contract (``kind: "extended"``, naming its offering) with its own date type;
  it never answers a question about standard support.
* The same release may carry several contracts (standard, extended, a long-term
  channel), each resolved on its own.
* Submitted, observed and inferred claims stay distinct. Published claims
  (submitted or observed) decide; inferred claims are reported beside them and
  decide only when nothing was published (``inferred_only``).
* Published claims whose date intervals do not overlap are a disagreement
  (``disputed``), with every claim shown; overlapping intervals agree and the
  narrowest is reported. An instant is compared with a date-only value at its
  own wall-clock time ("23:59 on 30 April, Pacific" agrees with "30 April").
* A correction is a new claim that names the claim it corrects for the same
  key, from the same source and with the same origin; the corrected claim stays
  in the history. A correction may arrive after the date itself (late
  correction). Another source's date is its own claim, never a correction.
* A claim for every edition or platform (``"*"``) answers a specific question,
  but the most specific published claims decide for it (stating the edition or
  platform rather than "*"); the general claims are still listed.
* software_catalog stores product and release claims, never device
  installations: installation, device, tenant, user and serial keys are refused
  at any depth (the #714 forbidden-key scan).

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import re
import sys
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

DATE_TYPES = ("end_of_active_support", "end_of_security_support", "end_of_extended_support", "end_of_life")
CONTRACT_KINDS = ("standard", "extended", "long_term")
#: Date types each contract kind may carry: extended support has its own date type.
DATE_TYPES_BY_KIND = {
    "standard": {"end_of_active_support", "end_of_security_support", "end_of_life"},
    "long_term": {"end_of_active_support", "end_of_security_support", "end_of_life"},
    "extended": {"end_of_extended_support"},
}
GRANULARITIES = ("year", "month", "day", "instant")
VALID_CLAIM_ORIGINS = ("submitted", "observed", "inferred")
PUBLISHED_ORIGINS = ("submitted", "observed")
ALL = "*"                      # the source states the claim for every edition or platform

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
VALUE_RE = {
    "year": re.compile(r"^\d{4}$"),
    "month": re.compile(r"^\d{4}-(0[1-9]|1[0-2])$"),
    "day": re.compile(r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$"),
    "instant": re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$"),
}
TIMEZONE_RE = re.compile(r"^(UTC|[A-Za-z]+(?:/[A-Za-z0-9_+-]+)+)$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_VERSIONS_DIR = str(Path(__file__).resolve().parents[1] / "versions")
if _VERSIONS_DIR not in sys.path:
    sys.path.insert(0, _VERSIONS_DIR)
from software_versions import find_forbidden_keys  # noqa: E402


def _parse_iso_utc(value: Any) -> datetime | None:
    """Parse a ``YYYY-MM-DDTHH:MM:SS[.fff]Z`` timestamp to an aware UTC datetime.

    Returns ``None`` when the value does not match the form or names an
    impossible date or time (``2026-02-30``, ``25:00``). Timestamps are compared
    as datetimes, never as strings, so mixed fractional precision orders
    correctly.
    """
    if not isinstance(value, str) or not ISO_DT_RE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _is_iso_utc(value: Any) -> bool:
    return _parse_iso_utc(value) is not None


def date_interval(value: str, granularity: str, *, local: bool = False) -> tuple[datetime, datetime]:
    """The half-open interval a published date covers, as naive calendar bounds.

    A year covers the whole year, a month the whole month, a day the whole day; an
    instant is a single point, in UTC, or with ``local`` at its own wall-clock time
    (used when it is compared with a date-only value, which states no instant).
    Date-only values are calendar intervals; their time zone is reported, never used
    to shift them.
    """
    if granularity == "instant":
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        moment = moment.replace(tzinfo=None) if local else moment.astimezone(timezone.utc).replace(tzinfo=None)
        return moment, moment + timedelta(microseconds=1)
    if granularity == "year":
        start = datetime(int(value), 1, 1)
        return start, datetime(int(value) + 1, 1, 1)
    if granularity == "month":
        year, month = (int(p) for p in value.split("-"))
        start = datetime(year, month, 1)
        return start, datetime(year + (month == 12), month % 12 + 1, 1)
    day = date.fromisoformat(value)
    start = datetime(day.year, day.month, day.day)
    return start, start + timedelta(days=1)


def dates_agree(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Two published dates agree when their intervals overlap. Two instants compare in
    UTC; an instant and a date-only value compare at the instant's own wall clock."""
    mixed = (a["granularity"] == "instant") != (b["granularity"] == "instant")
    ia = date_interval(a["value"], a["granularity"], local=mixed)
    ib = date_interval(b["value"], b["granularity"], local=mixed)
    return ia[0] < ib[1] and ib[0] < ia[1]


def _record(**body):
    """Every accepted output: the contract version, the collection and one body."""
    return {"contract_version": CONTRACT_VERSION, "collection": COLLECTION, **body}


@dataclass
class EndOfLifeStore:
    """In-memory reference store of end-of-life claims (append-only)."""

    contracts: dict[str, dict[str, Any]] = field(default_factory=dict)
    claims: dict[str, dict[str, Any]] = field(default_factory=dict)

    # -------------------------------------------------------------- contracts
    def register_contract(self, operation: dict[str, Any]) -> dict[str, Any]:
        contract = operation.get("contract")
        if not isinstance(contract, dict):
            return {"disposition": "refused", "reason": "invalid_contract_shape"}
        contract_id = str(contract.get("contract_id") or "")
        kind = contract.get("kind")
        if not contract_id or kind not in CONTRACT_KINDS or not str(contract.get("name") or "").strip():
            return {"disposition": "refused", "reason": "invalid_contract_shape"}
        if contract_id in self.contracts:
            return {"disposition": "refused", "reason": "duplicate_contract"}
        offering = contract.get("offering")
        if kind == "extended" and not str(offering or "").strip():
            return {"disposition": "refused", "reason": "extended_support_needs_offering"}
        record = {"contract_id": contract_id, "kind": kind, "name": str(contract["name"]),
                  "offering": str(offering) if offering else None}
        self.contracts[contract_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": _record(contract=dict(record))}

    # ------------------------------------------------------------------ claims
    def _validate_claim(self, claim: Any) -> tuple[dict[str, Any] | None, str]:
        if not isinstance(claim, dict):
            return None, "invalid_claim_shape"
        product_id, version_id = claim.get("product_id"), claim.get("version_id")
        if not all(isinstance(v, str) and UUID_RE.fullmatch(v) for v in (product_id, version_id)):
            return None, "invalid_release_reference"
        edition, platform = claim.get("edition"), claim.get("platform")
        for value in (edition, platform):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                return None, "invalid_scope"
        contract = self.contracts.get(str(claim.get("contract_id") or ""))
        if contract is None:
            return None, "unknown_contract"
        date_type = claim.get("date_type")
        if date_type not in DATE_TYPES:
            return None, "invalid_date_type"
        if date_type not in DATE_TYPES_BY_KIND[contract["kind"]]:
            return None, "date_type_not_for_contract"
        availability = claim.get("availability", "published")
        if availability not in ("published", "unknown"):
            return None, "invalid_availability"
        stated = claim.get("date")
        if availability == "unknown":
            if stated is not None:
                return None, "unknown_date_has_value"
            normalized_date = None
        else:
            if not isinstance(stated, dict):
                return None, "missing_date"
            granularity, value, tz = stated.get("granularity"), stated.get("value"), stated.get("timezone")
            if granularity not in GRANULARITIES or not isinstance(value, str):
                return None, "invalid_date"
            if not VALUE_RE[granularity].fullmatch(value):
                return None, "granularity_mismatch"
            try:
                date_interval(value, granularity)
            except ValueError:
                return None, "invalid_date"
            if granularity == "instant":
                if tz is not None:
                    return None, "instant_carries_its_offset"
            elif tz is not None and (not isinstance(tz, str) or not TIMEZONE_RE.fullmatch(tz)):
                return None, "invalid_timezone"
            normalized_date = {"value": value, "granularity": granularity, "timezone": tz}
        if claim.get("claim_origin") not in VALID_CLAIM_ORIGINS:
            return None, "invalid_claim_origin"
        source = claim.get("source")
        if not isinstance(source, dict) or not str(source.get("source_id") or "").strip():
            return None, "missing_source"
        if not _is_iso_utc(claim.get("recorded_at")):
            return None, "invalid_recorded_at"
        if claim["claim_origin"] == "inferred" and not str(claim.get("inference_basis") or "").strip():
            return None, "inferred_claim_needs_basis"
        claim_id = str(claim.get("claim_id") or "")
        if not claim_id:
            return None, "invalid_claim_shape"
        return {
            "claim_id": claim_id,
            "product_id": product_id, "version_id": version_id, "edition": edition, "platform": platform,
            "contract_id": contract["contract_id"], "date_type": date_type,
            "availability": availability, "date": normalized_date,
            "claim_origin": claim["claim_origin"],
            "inference_basis": claim.get("inference_basis"),
            "source": {"source_id": str(source["source_id"]), "url": source.get("url"),
                       "published_at": source.get("published_at")},
            "recorded_at": claim["recorded_at"],
            "corrects": None, "superseded_by": None,
        }, "ok"

    @staticmethod
    def key(claim: dict[str, Any]) -> tuple:
        return (claim["product_id"], claim["version_id"], claim["edition"], claim["platform"],
                claim["contract_id"], claim["date_type"])

    def register_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        record, reason = self._validate_claim(operation.get("claim"))
        if record is None:
            return {"disposition": "refused", "reason": reason}
        if record["claim_id"] in self.claims:
            return {"disposition": "refused", "reason": "duplicate_claim"}
        self.claims[record["claim_id"]] = record
        return {"disposition": "accepted", "reason": "ok", "record": _record(claim=dict(record))}

    def correct_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Append a correction; the corrected claim is kept and marked superseded."""
        target = self.claims.get(str(operation.get("corrects") or ""))
        if target is None:
            return {"disposition": "refused", "reason": "corrected_claim_not_found"}
        if target["superseded_by"] is not None:
            return {"disposition": "refused", "reason": "claim_already_corrected"}
        record, reason = self._validate_claim(operation.get("claim"))
        if record is None:
            return {"disposition": "refused", "reason": reason}
        if self.key(record) != self.key(target):
            return {"disposition": "refused", "reason": "correction_changes_key"}
        # A correction comes from the same source with the same origin; another source's
        # date is its own claim, so a disagreement surfaces instead of being superseded.
        if record["source"]["source_id"] != target["source"]["source_id"]:
            return {"disposition": "refused", "reason": "correction_from_other_source"}
        if record["claim_origin"] != target["claim_origin"]:
            return {"disposition": "refused", "reason": "correction_changes_origin"}
        if record["claim_id"] in self.claims:
            return {"disposition": "refused", "reason": "duplicate_claim"}
        if _parse_iso_utc(record["recorded_at"]) < _parse_iso_utc(target["recorded_at"]):
            return {"disposition": "refused", "reason": "correction_predates_claim"}
        record["corrects"] = target["claim_id"]
        target["superseded_by"] = record["claim_id"]
        self.claims[record["claim_id"]] = record
        return {"disposition": "accepted", "reason": "ok", "record": _record(claim=dict(record))}

    # ----------------------------------------------------------------- resolve
    def history(self, claim_id: str) -> list[str]:
        """The correction chain ending at ``claim_id``, oldest first."""
        chain, current = [], self.claims.get(claim_id)
        while current is not None:
            chain.append(current["claim_id"])
            current = self.claims.get(current["corrects"]) if current["corrects"] else None
        return list(reversed(chain))

    def resolve(self, query: dict[str, Any]) -> dict[str, Any]:
        """Answer one (release, edition, platform, contract, date type) question.

        A claim stated for every edition or platform (``"*"``) answers a question
        about a specific one; a claim for a specific edition never answers another.
        The most specific published claims decide (a claim is more specific for each
        of edition and platform it states rather than "*"); less specific claims are
        listed in ``general_claims``.
        """
        wanted = (query.get("product_id"), query.get("version_id"), query.get("edition"), query.get("platform"),
                  query.get("contract_id"), query.get("date_type"))

        def matches(claim):
            k = self.key(claim)
            return (k[0], k[1], k[4], k[5]) == (wanted[0], wanted[1], wanted[4], wanted[5]) and \
                k[2] in (wanted[2], ALL) and k[3] in (wanted[3], ALL)

        current = [c for c in self.claims.values() if matches(c) and c["superseded_by"] is None]
        def specificity(claim):          # scope fields stated for this edition/platform, not "*"
            return (claim["edition"] != ALL) + (claim["platform"] != ALL)

        general_claims = []
        published_levels = [specificity(c) for c in current if c["claim_origin"] in PUBLISHED_ORIGINS]
        if published_levels and any(specificity(c) < max(published_levels) for c in current):
            top = max(published_levels)
            general_claims = sorted((c for c in current if specificity(c) < top), key=lambda c: c["claim_id"])
            current = [c for c in current if specificity(c) == top]
        published = sorted((c for c in current if c["claim_origin"] in PUBLISHED_ORIGINS), key=lambda c: c["claim_id"])
        inferred = sorted((c for c in current if c["claim_origin"] == "inferred"), key=lambda c: c["claim_id"])
        contract = self.contracts.get(str(query.get("contract_id") or ""))
        base = {"query": {k: query.get(k) for k in ("product_id", "version_id", "edition", "platform", "contract_id", "date_type")},
                "contract": dict(contract) if contract else None,
                "inferred": [self._view(c) for c in inferred],
                "general_claims": [self._view(c) for c in general_claims]}
        deciding = published or inferred
        if not deciding:
            return {**base, "status": "unknown", "date": None, "claims": [], "disagreements": []}
        dated = [c for c in deciding if c["availability"] == "published"]
        if not dated:
            return {**base, "status": "unknown", "date": None, "claims": [self._view(c) for c in deciding], "disagreements": []}
        disagreements = []
        for i, a in enumerate(dated):
            for b in dated[i + 1:]:
                if not dates_agree(a["date"], b["date"]):
                    disagreements.append([a["claim_id"], b["claim_id"]])
        if disagreements:
            return {**base, "status": "disputed", "date": None, "claims": [self._view(c) for c in deciding],
                    "disagreements": disagreements}
        narrowest = min(dated, key=lambda c: (lambda iv: iv[1] - iv[0])(date_interval(c["date"]["value"], c["date"]["granularity"])))
        return {**base, "status": "known" if published else "inferred_only", "date": dict(narrowest["date"]),
                "decided_by": narrowest["claim_id"], "claims": [self._view(c) for c in deciding], "disagreements": []}

    def _view(self, claim):
        return {"claim_id": claim["claim_id"], "claim_origin": claim["claim_origin"], "availability": claim["availability"],
                "date": dict(claim["date"]) if claim["date"] else None, "source_id": claim["source"]["source_id"],
                "recorded_at": claim["recorded_at"], "history": self.history(claim["claim_id"])}

    # ------------------------------------------------------------------- apply
    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}
        op_type = operation.get("operation")
        if op_type == "register_contract":
            return self.register_contract(operation)
        if op_type == "register_claim":
            return self.register_claim(operation)
        if op_type == "correct_claim":
            return self.correct_claim(operation)
        if op_type == "resolve":
            return {"disposition": "accepted", "reason": "ok", "record": _record(resolution=self.resolve(operation.get("query") or {}))}
        return {"disposition": "refused", "reason": "unknown_operation"}
