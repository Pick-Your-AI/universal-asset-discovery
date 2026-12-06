"""Qualified software alias registry (UAD-E10-WP15-T01, #724).

Records qualified alternate names for software products with ecosystem,
publisher, language, product/release/package scope and source, and preserves
ambiguity. Standard library only; Python 3.12+.

Rules:

* Matching normalizes whitespace and case only (``normalize_display_name``);
  the raw alias string is always preserved. Identity is never merged from a
  normalized display name.
* An alias-only match that resolves to exactly one product is a match.
  The same normalized alias on several products — e.g. two forks with
  identical package display names, or two publishers using the same title —
  returns the candidate products with ``conflict: true``. No automatic link
  is created, ever.
* Scope and ecosystem qualify matches: a release-scoped alias never matches a
  product-scoped query and vice versa.
* Every alias carries a claim origin (``submitted`` / ``observed`` /
  ``inferred``), a source and a recorded time.
* software_catalog never stores device installations: installation, device,
  tenant and user keys are refused at any depth.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
ALIAS_NAMESPACE = uuid.UUID("6f8d3b1c-4e5a-4b7c-9d2e-0a4f6b8c1e75")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_SCOPES = {"product", "release", "package"}
VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}

FORBIDDEN_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "installed_at",
    "installed_on",
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
}

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect device installation, unit serial, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in FORBIDDEN_KEYS or any(
                token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
            )) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def normalize_display_name(name: str) -> str:
    """Casefold and collapse whitespace for matching; never for identity."""
    return re.sub(r"\s+", " ", name.strip().lower())


def _alias_id(product_id: str, alias: str, scope: str) -> str:
    return str(uuid.uuid5(ALIAS_NAMESPACE, f"{product_id}\x1f{alias}\x1f{scope}"))


@dataclass
class SoftwareAliasRegistry:
    """In-memory registry of qualified software aliases."""

    aliases: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_alias(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = str(operation.get("product_id") or "")
        alias = operation.get("alias")
        if not product_id or not isinstance(alias, str) or not alias.strip():
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        scope = operation.get("scope", "product")
        if scope not in VALID_SCOPES:
            return {"disposition": "refused", "reason": "invalid_alias_scope"}
        origin = operation.get("claim_origin")
        if origin not in VALID_CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}
        source_id = str(operation.get("source_id") or "").strip()
        recorded_at = operation.get("recorded_at")
        if not source_id or not _is_iso_utc(recorded_at):
            return {"disposition": "refused", "reason": "invalid_alias_shape"}

        alias_id = _alias_id(product_id, alias, scope)
        if alias_id in self.aliases:
            return {"disposition": "refused", "reason": "duplicate_alias"}

        ecosystem = operation.get("ecosystem")
        if ecosystem is not None and (not isinstance(ecosystem, str) or not ecosystem.strip()):
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        language = operation.get("language")
        if language is not None and (not isinstance(language, str) or not language.strip()):
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        publisher_id = operation.get("publisher_id")
        if publisher_id is not None and (not isinstance(publisher_id, str) or not publisher_id.strip()):
            return {"disposition": "refused", "reason": "invalid_alias_shape"}

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "alias": {
                "alias_id": alias_id,
                "product_id": product_id,
                "alias": alias,
                "normalized_name": normalize_display_name(alias),
                "ecosystem": ecosystem,
                "publisher_id": publisher_id,
                "language": language,
                "scope": scope,
                "claim_origin": origin,
                "source_id": source_id,
                "recorded_at": recorded_at,
            },
        }
        self.aliases[alias_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def match_alias(self, operation: dict[str, Any]) -> dict[str, Any]:
        alias = operation.get("alias")
        if not isinstance(alias, str) or not alias.strip():
            return {"disposition": "refused", "reason": "invalid_alias_shape"}
        scope = operation.get("scope", "product")
        if scope not in VALID_SCOPES:
            return {"disposition": "refused", "reason": "invalid_alias_scope"}
        ecosystem = operation.get("ecosystem")
        normalized = normalize_display_name(alias)

        matches = [
            entry
            for entry in self.aliases.values()
            if entry["alias"]["normalized_name"] == normalized
            and entry["alias"]["scope"] == scope
            and (ecosystem is None or entry["alias"]["ecosystem"] == ecosystem)
        ]
        product_ids = list(dict.fromkeys(
            entry["alias"]["product_id"] for entry in matches
        ))
        if not product_ids:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "match": {"outcome": "unmatched", "candidates": []},
            }
        if len(product_ids) == 1:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "match": {
                    "outcome": "matched",
                    "product_id": product_ids[0],
                    "candidates": product_ids,
                    "conflict": False,
                },
            }
        # Alias-only matches with conflicting publishers return candidates,
        # not an automatic link.
        return {
            "disposition": "accepted",
            "reason": "ok",
            "match": {
                "outcome": "candidates",
                "candidates": product_ids,
                "conflict": True,
            },
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_installation_or_tenant_data",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "register_alias")
        if op_type == "register_alias":
            return self.register_alias(operation)
        if op_type == "match_alias":
            return self.match_alias(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
