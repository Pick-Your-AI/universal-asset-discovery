"""Hardware alias contract (UAD-E08-WP19-T01, #597).

Stores locale, source, validity, alias type, and target entity type for
synonyms and rebrands, preserving raw and normalized forms separately.
Lookups return every candidate: alias collisions show multiple candidates
and an alias can never silently override a documented identifier. Expired
aliases stay recorded but are excluded from resolution. Unit serials,
tenant keys, and raw source bytes are rejected at admission.

Standard library only (Python 3.12+). Flat imports: this directory is
hyphenated and is imported flat by its test file.
"""

from __future__ import annotations

import sys
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

_SIBLING_DIR = Path(__file__).resolve().parents[1] / "product-model-catalog"
if str(_SIBLING_DIR) not in sys.path:
    sys.path.insert(0, str(_SIBLING_DIR))

from product_model_catalog import VALID_ALIAS_TYPES, find_forbidden_keys  # noqa: E402

VALID_TARGET_ENTITY_TYPES = frozenset({"model", "family", "manufacturer"})
VALID_CURATION_STATUSES = frozenset({"curated", "disputed"})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_LOCALE_RE = r"^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$"

REQUIRED_KEYS = (
    "alias_id",
    "raw_form",
    "normalized_form",
    "locale",
    "source",
    "validity",
    "target",
    "alias_type",
    "curation_status",
    "verification_state",
)


def normalize_form(raw: str) -> str:
    """Normalize a raw alias form WITHOUT changing case.

    NFC-normalize, collapse internal whitespace runs to single spaces, and
    strip leading/trailing whitespace. Punctuation is preserved exactly —
    `GTX-7600` and `GTX 7600` stay distinct — and part codes keep their
    case (`ZX-8000` != `zx-8000`).
    """
    normalized = unicodedata.normalize("NFC", raw)
    normalized = " ".join(normalized.split())
    return normalized


@dataclass(frozen=True)
class AliasRecord:
    alias_id: str
    raw_form: str
    normalized_form: str
    locale: str
    source_id: str
    source_recorded_at: str
    effective_from: str
    effective_until: str | None
    target_entity_type: str
    target_id: str
    alias_type: str
    curation_status: str
    verification_state: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "alias_id": self.alias_id,
            "raw_form": self.raw_form,
            "normalized_form": self.normalized_form,
            "locale": self.locale,
            "source": {"source_id": self.source_id, "recorded_at": self.source_recorded_at},
            "validity": {
                "effective_from": self.effective_from,
                "effective_until": self.effective_until,
            },
            "target": {
                "entity_type": self.target_entity_type,
                "target_id": self.target_id,
            },
            "alias_type": self.alias_type,
            "curation_status": self.curation_status,
            "verification_state": self.verification_state,
        }


@dataclass(frozen=True)
class RegisterResult:
    disposition: str  # accepted | refused
    reason: str
    alias_id: str | None = None


@dataclass(frozen=True)
class LookupResult:
    candidates: tuple[AliasRecord, ...]
    expired: tuple[AliasRecord, ...]
    ambiguous: bool
    disposition: str  # resolved | ambiguous | expired | empty
    reason: str


class AliasStore:
    """Alias registry with collision-safe, expiry-aware resolution."""

    def __init__(self, documented_identifiers: Mapping[str, str] | None = None) -> None:
        self._records: dict[str, AliasRecord] = {}
        self._by_form: dict[str, list[str]] = {}
        #: normalized documented identifier -> owner description; aliases can
        #: never override these.
        self._documented: dict[str, str] = dict(documented_identifiers or {})

    def register_documented_identifier(self, identifier: str, owner: str) -> None:
        self._documented[normalize_form(identifier)] = owner

    def register(self, payload: Mapping[str, Any]) -> RegisterResult:
        """Register one alias; fails closed on forbidden keys and overrides."""
        forbidden = find_forbidden_keys(payload)
        if forbidden:
            return RegisterResult("refused", "forbidden_unit_keys", None)
        for key in REQUIRED_KEYS:
            if key not in payload or payload[key] in (None, ""):
                return RegisterResult("refused", "missing_required_field", None)
        if payload["alias_type"] not in VALID_ALIAS_TYPES:
            return RegisterResult("refused", "invalid_alias_type", None)
        if payload["curation_status"] not in VALID_CURATION_STATUSES:
            return RegisterResult("refused", "invalid_curation_status", None)
        if payload["verification_state"] not in VALID_VERIFICATION_STATES:
            return RegisterResult("refused", "invalid_verification_state", None)
        target = payload["target"]
        if target.get("entity_type") not in VALID_TARGET_ENTITY_TYPES:
            return RegisterResult("refused", "invalid_target_entity_type", None)
        if not target.get("target_id"):
            return RegisterResult("refused", "missing_target_id", None)
        validity = payload["validity"]
        if not validity.get("effective_from"):
            return RegisterResult("refused", "missing_effective_from", None)

        raw_form = str(payload["raw_form"])
        normalized = normalize_form(raw_form)
        if normalized in self._documented:
            return RegisterResult(
                "refused",
                "would_override_documented_identifier",
                None,
            )

        alias_id = payload.get("alias_id")
        if not alias_id or alias_id in self._records:
            return RegisterResult("refused", "duplicate_or_missing_alias_id", None)

        record = AliasRecord(
            alias_id=str(alias_id),
            raw_form=raw_form,
            normalized_form=normalized,
            locale=str(payload["locale"]),
            source_id=str((payload.get("source") or {}).get("source_id", "")),
            source_recorded_at=str((payload.get("source") or {}).get("recorded_at", "")),
            effective_from=str(validity["effective_from"]),
            effective_until=validity.get("effective_until"),
            target_entity_type=str(target["entity_type"]),
            target_id=str(target["target_id"]),
            alias_type=str(payload["alias_type"]),
            curation_status=str(payload["curation_status"]),
            verification_state=str(payload["verification_state"]),
        )
        self._records[alias_id] = record
        self._by_form.setdefault(normalized, []).append(alias_id)
        return RegisterResult("accepted", "ok", alias_id)

    def lookup(self, form: str, *, now: str = "") -> LookupResult:
        """Resolve an alias form; every matching candidate is returned."""
        normalized = normalize_form(form)
        ids = self._by_form.get(normalized, [])
        now_dt = _parse(now) if now else None
        candidates: list[AliasRecord] = []
        expired: list[AliasRecord] = []
        for alias_id in ids:
            record = self._records[alias_id]
            if _expired_at(record, now_dt):
                expired.append(record)
            else:
                candidates.append(record)
        if candidates:
            if len(candidates) > 1:
                return LookupResult(
                    tuple(candidates), tuple(expired), True, "ambiguous",
                    "multiple_candidates",
                )
            return LookupResult(
                tuple(candidates), tuple(expired), False, "resolved", "ok"
            )
        if expired:
            return LookupResult(
                (), tuple(expired), False, "expired", "alias_expired"
            )
        return LookupResult((), (), False, "empty", "no_candidates")

    def records(self) -> list[AliasRecord]:
        return list(self._records.values())


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _expired_at(record: AliasRecord, now_dt: datetime | None) -> bool:
    if record.effective_until is None or now_dt is None:
        return False
    return now_dt >= _parse(record.effective_until)


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("collection") == "hardware_catalog", "collection must be hardware_catalog"
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
