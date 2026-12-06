"""Software product matching contract (UAD-E10-WP16-T01, #725).

Resolves installation observations to optional catalog products without ever
inventing or mutating canonical catalog records. Standard library only;
Python 3.12+.

Resolution order is deterministic and every outcome carries a stable
explanation, alternatives, confidence and match revision:

1. **Exact ecosystem identity**: identity keys (ecosystem-qualified package
   identifiers) registered on catalog products match exactly. One product
   resolves (``identity_exact``, high confidence); several products with the
   same key stay ambiguous.
2. **Verified publisher plus normalized name**: a publisher claim that is a
   verified catalog publisher plus a normalized-title equality resolves
   (``publisher_verified_name``, medium confidence).
3. **Curated cross-ecosystem mapping**: an identity key whose ecosystem
   differs from the installation ecosystem resolves only through an explicit
   curated mapping (``curated_mapping``); without one the result is
   ``cross_ecosystem_unmapped``.
4. **Scoped aliases**: the merged software aliases registry resolves
   whitespace/case-normalized, scope- and ecosystem-qualified aliases
   (``alias``, low confidence). Alias-only ambiguity returns candidates.
5. **Spoofed names**: a publisher claim that matches no verified publisher
   while the name resolves to products of other publishers reports
   ``spoofed_name_mismatch`` — candidates are listed, nothing auto-links.
6. **Unmatched**: an installed package with no catalog product resolves to
   ``unmatched`` with ``product_id: null`` — nothing is invented.

The matcher only reads catalog and alias registries; it never writes them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from uad_software_aliases.software_aliases import (
    SoftwareAliasRegistry,
    normalize_display_name,
)

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
MATCH_REVISION = "1.0.0"

VALID_ECOSYSTEMS = {
    "npm", "deb", "rpm", "pep440", "semver", "msi", "brew", "macos_bundle",
}

CONFIDENCE_BY_METHOD = {
    "identity_exact": "high",
    "publisher_verified_name": "medium",
    "curated_mapping": "medium",
    "alias": "low",
}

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

# The operation container key "installation" is structural (it holds the
# installation observation), not install state; substrings still catch
# everything inside it.
STRUCTURAL_KEY_EXEMPTIONS = frozenset({"installation"})


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect device installation, unit serial, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in FORBIDDEN_KEYS or (
                key not in STRUCTURAL_KEY_EXEMPTIONS and any(
                    token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
                )
            )) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass
class SoftwareProductMatcher:
    """Read-only resolver over a synthetic catalog, publishers and aliases."""

    products: dict[str, dict[str, Any]] = field(default_factory=dict)
    publishers: dict[str, dict[str, Any]] = field(default_factory=dict)
    curated_mappings: dict[tuple[str, str, str], str] = field(default_factory=dict)
    alias_registry: SoftwareAliasRegistry = field(default_factory=SoftwareAliasRegistry)

    # -- catalog view registration --------------------------------------------

    def register_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        product = operation.get("product")
        if not isinstance(product, dict):
            return {"disposition": "refused", "reason": "invalid_product_shape"}
        product_id = str(product.get("product_id") or "")
        title = str(product.get("title") or "").strip()
        publisher_id = str(product.get("publisher_id") or "")
        if not product_id or not title or not publisher_id:
            return {"disposition": "refused", "reason": "invalid_product_shape"}
        identity_keys = product.get("identity_keys", [])
        if not isinstance(identity_keys, list):
            return {"disposition": "refused", "reason": "invalid_product_shape"}
        validated_keys: list[dict[str, str]] = []
        for entry in identity_keys:
            ecosystem = entry.get("ecosystem")
            key = entry.get("key")
            if ecosystem not in VALID_ECOSYSTEMS or not isinstance(key, str) or not key.strip():
                return {"disposition": "refused", "reason": "invalid_product_shape"}
            validated_keys.append({"ecosystem": ecosystem, "key": key})
        if product_id in self.products:
            return {"disposition": "refused", "reason": "duplicate_product"}
        self.products[product_id] = {
            "product_id": product_id,
            "title": title,
            "normalized_title": normalize_display_name(title),
            "publisher_id": publisher_id,
            "product_kind": str(product.get("product_kind", "upstream_project")),
            "identity_keys": validated_keys,
        }
        return {"disposition": "accepted", "reason": "ok", "product": dict(self.products[product_id])}

    def register_publisher(self, operation: dict[str, Any]) -> dict[str, Any]:
        publisher_id = str(operation.get("publisher_id") or "")
        if not publisher_id:
            return {"disposition": "refused", "reason": "invalid_publisher_shape"}
        self.publishers[publisher_id] = {
            "publisher_id": publisher_id,
            "verified": operation.get("verified") is True,
        }
        return {"disposition": "accepted", "reason": "ok", "publisher": dict(self.publishers[publisher_id])}

    def register_curated_mapping(self, operation: dict[str, Any]) -> dict[str, Any]:
        from_ecosystem = operation.get("from_ecosystem")
        to_ecosystem = operation.get("to_ecosystem")
        key = str(operation.get("key") or "")
        product_id = str(operation.get("product_id") or "")
        if from_ecosystem not in VALID_ECOSYSTEMS or to_ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "invalid_mapping_shape"}
        if not key or product_id not in self.products:
            return {"disposition": "refused", "reason": "invalid_mapping_shape"}
        if not str(operation.get("source_id") or "").strip():
            return {"disposition": "refused", "reason": "curation_required"}
        self.curated_mappings[(from_ecosystem, to_ecosystem, key)] = product_id
        return {"disposition": "accepted", "reason": "ok"}

    # -- resolution -------------------------------------------------------------

    def resolve_installation(self, operation: dict[str, Any]) -> dict[str, Any]:
        installation = operation.get("installation")
        if not isinstance(installation, dict):
            return {"disposition": "refused", "reason": "invalid_installation_shape"}
        title = installation.get("title")
        if not isinstance(title, str) or not title.strip():
            return {"disposition": "refused", "reason": "invalid_installation_shape"}
        ecosystem = installation.get("ecosystem")
        if ecosystem is not None and ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "invalid_installation_shape"}
        publisher_claim = installation.get("publisher_claim")
        identity_keys = installation.get("identity_keys", [])
        if not isinstance(identity_keys, list):
            return {"disposition": "refused", "reason": "invalid_installation_shape"}

        normalized_title = normalize_display_name(title)

        def alternatives_for(candidates: list[str], method: str) -> list[dict[str, Any]]:
            return [
                {"product_id": pid, "method": method, "confidence": CONFIDENCE_BY_METHOD[method]}
                for pid in candidates
            ]

        # 1. Exact ecosystem identity.
        if identity_keys:
            matched_ids: list[str] = []
            for entry in identity_keys:
                key_ecosystem = entry.get("ecosystem", ecosystem)
                key = entry.get("key")
                if not isinstance(key, str):
                    continue
                if ecosystem is not None and key_ecosystem != ecosystem:
                    mapped = self.curated_mappings.get((key_ecosystem, ecosystem, key))
                    if mapped is None:
                        return self._result(
                            "cross_ecosystem_unmapped",
                            None,
                            [],
                            [],
                            f"cross_ecosystem_unmapped:{key_ecosystem}->{ecosystem}:{key}",
                        )
                    return self._result(
                        "matched", mapped, [mapped],
                        alternatives_for([mapped], "curated_mapping"),
                        f"curated_mapping:{key_ecosystem}->{ecosystem}:{key}",
                    )
                matched_ids.extend(
                    pid for pid, product in self.products.items()
                    if any(ik["ecosystem"] == key_ecosystem and ik["key"] == key for ik in product["identity_keys"])
                )
            distinct = list(dict.fromkeys(matched_ids))
            if len(distinct) == 1:
                return self._result(
                    "matched", distinct[0], distinct,
                    alternatives_for(distinct, "identity_exact"),
                    f"identity_exact:{identity_keys}",
                )
            if len(distinct) > 1:
                return self._result(
                    "ambiguous", None, distinct,
                    alternatives_for(distinct, "identity_exact"),
                    f"identity_ambiguous:{identity_keys}",
                )

        # 2. Verified publisher plus normalized name.
        if publisher_claim:
            publisher = self.publishers.get(publisher_claim)
            if publisher is not None and publisher.get("verified"):
                name_matches = [
                    pid for pid, product in self.products.items()
                    if product["normalized_title"] == normalized_title
                ]
                if len(name_matches) == 1:
                    return self._result(
                        "matched", name_matches[0], name_matches,
                        alternatives_for(name_matches, "publisher_verified_name"),
                        f"publisher_verified_name:{publisher_claim}",
                    )
                if len(name_matches) > 1:
                    return self._result(
                        "ambiguous", None, name_matches,
                        alternatives_for(name_matches, "publisher_verified_name"),
                        f"publisher_verified_name_ambiguous:{publisher_claim}",
                    )

        # 3. Scoped aliases (delegated to the merged sibling registry).
        alias_match = self.alias_registry.apply({
            "target_collection": COLLECTION,
            "operation": "match_alias",
            "alias": title,
            "scope": "product",
            "ecosystem": ecosystem,
        })
        if alias_match["disposition"] == "accepted":
            match = alias_match["match"]
            candidates = match["candidates"]
            if match["outcome"] == "matched" and not match.get("conflict"):
                product = self.products.get(match["product_id"])
                if (publisher_claim and publisher_claim in self.publishers
                        and product and product["publisher_id"] != publisher_claim):
                    return self._result(
                        "spoofed_name_mismatch", None, [match["product_id"]],
                        alternatives_for([match["product_id"]], "alias"),
                        f"spoofed_name_mismatch:claimed={publisher_claim},actual={product['publisher_id']}",
                    )
                return self._result(
                    "matched", match["product_id"], [match["product_id"]],
                    alternatives_for([match["product_id"]], "alias"),
                    f"alias:{normalized_title}",
                )
            if match["outcome"] == "candidates":
                if publisher_claim and publisher_claim in self.publishers:
                    candidate_publishers = {
                        self.products[pid]["publisher_id"] for pid in candidates if pid in self.products
                    }
                    if candidate_publishers and publisher_claim not in candidate_publishers:
                        return self._result(
                            "spoofed_name_mismatch", None, candidates,
                            alternatives_for(candidates, "alias"),
                            f"spoofed_name_mismatch:claimed={publisher_claim}",
                        )
                return self._result(
                    "ambiguous", None, candidates,
                    alternatives_for(candidates, "alias"),
                    f"alias_ambiguous:{normalized_title}",
                )

        # 4. No catalog product: nothing is invented.
        return self._result(
            "unmatched", None, [], [],
            f"unmatched:{normalized_title}",
        )

    def _result(
        self,
        outcome: str,
        product_id: str | None,
        candidates: list[str],
        alternatives: list[dict[str, Any]],
        explanation: str,
    ) -> dict[str, Any]:
        confidence = alternatives[0]["confidence"] if alternatives else "none"
        return {
            "disposition": "accepted",
            "reason": "ok",
            "match": {
                "outcome": outcome,
                "product_id": product_id,
                "candidates": candidates,
                "alternatives": alternatives,
                "confidence": confidence,
                "match_revision": MATCH_REVISION,
                "explanation": explanation,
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

        op_type = operation.get("operation", "resolve_installation")
        if op_type == "register_product":
            return self.register_product(operation)
        if op_type == "register_publisher":
            return self.register_publisher(operation)
        if op_type == "register_curated_mapping":
            return self.register_curated_mapping(operation)
        if op_type == "register_alias":
            return self.alias_registry.apply(operation)
        if op_type == "resolve_installation":
            return self.resolve_installation(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
