"""Hardware catalog matching contract (UAD-E08-WP22-T01, #600).

Deterministic, evidence-backed matching of hardware observations to catalog
models. Standard library only; Python 3.12+.

Ranking order (highest first):

1. **Exact documented identifiers**: PCI vendor/device with optional exact
   subsystem, USB VID:PID, and SMBIOS manufacturer+product strings, compared
   at full registered specificity. One model resolves (``identifier_exact``,
   confidence 1.0); several models sharing an identifier stay ambiguous
   (``shared_identifier``) — tied candidates are never auto-merged.
2. **Bounded hardware aliases**: the merged hardware aliases registry
   resolves a name to one model (``alias``, confidence 0.5). A collision
   returns every candidate (``alias_collision``); an expired alias stays
   recorded but unresolvable (``alias_expired``).
3. **Name only**: a plain name equality never resolves; it returns
   ``needs_review`` with the candidates.
4. **No candidate**: ``unresolved_unknown`` — nothing is invented.

SMBIOS placeholder strings are never matched (``smbios_placeholder``). An
unconfirmed revision is reported on the result and never auto-merged. The
matcher only reads the catalog and alias registries; it never mutates them.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ALIAS_DIR = str(
    Path(__file__).resolve().parents[2]
    / "schemas" / "hardware-catalog" / "hardware-aliases"
)
if _ALIAS_DIR not in sys.path:
    sys.path.insert(0, _ALIAS_DIR)
from hardware_aliases import AliasStore, normalize_form  # noqa: E402

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
ALGORITHM_REVISION = "1.0.0"

IDENTIFIER_CONFIDENCE = 1.0
ALIAS_CONFIDENCE = 0.5

VALID_IDENTIFIER_TYPES = {"pci", "usb", "smbios_product"}

SMBIOS_PLACEHOLDERS = frozenset({
    "to be filled by o.e.m.",
    "not specified",
    "default string",
    "",
})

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
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
}

FORBIDDEN_KEY_SUBSTRINGS = ("serial",)

# Structural catalog identifier fields: PCI/USB/SMBIOS identity vocabulary is
# not unit telemetry. The forbidden scan still catches serials, tenant ids and
# device UUIDs everywhere else.
STRUCTURAL_KEY_EXEMPTIONS = frozenset({
    "vendor_id",
    "device_id",
    "product_id",
    "subsystem_vendor",
    "subsystem_device",
    "manufacturer",
    "product",
    "type",
    "observation_id",
    "observation",
})


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, device, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key not in STRUCTURAL_KEY_EXEMPTIONS and (
                key in FORBIDDEN_KEYS or any(
                    token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
                )
            )) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _pci_key(identifier: dict[str, Any]) -> str | None:
    vendor = identifier.get("vendor_id")
    device = identifier.get("device_id")
    if not isinstance(vendor, str) or not isinstance(device, str):
        return None
    base = f"{vendor.lower()}:{device.lower()}"
    subsystem_vendor = identifier.get("subsystem_vendor")
    subsystem_device = identifier.get("subsystem_device")
    if subsystem_vendor is None and subsystem_device is None:
        return base
    if isinstance(subsystem_vendor, str) and isinstance(subsystem_device, str):
        return f"{base}:{subsystem_vendor.lower()}:{subsystem_device.lower()}"
    return None


def _usb_key(identifier: dict[str, Any]) -> str | None:
    vendor = identifier.get("vendor_id")
    product = identifier.get("product_id")
    if isinstance(vendor, str) and isinstance(product, str):
        return f"{vendor.lower()}:{product.lower()}"
    return None


def _smbios_key(identifier: dict[str, Any]) -> str | None:
    manufacturer = identifier.get("manufacturer")
    product = identifier.get("product")
    if isinstance(manufacturer, str) and isinstance(product, str):
        return f"{manufacturer}|{product}"
    return None


_IDENTIFIER_KEYS = {
    "pci": _pci_key,
    "usb": _usb_key,
    "smbios_product": _smbios_key,
}


@dataclass
class HardwareCatalogMatcher:
    """Read-only matcher over a synthetic model catalog and alias registry."""

    models: dict[str, dict[str, Any]] = field(default_factory=dict)
    alias_store: AliasStore = field(default_factory=AliasStore)

    def register_model(self, operation: dict[str, Any]) -> dict[str, Any]:
        model = operation.get("model")
        if not isinstance(model, dict):
            return {"disposition": "refused", "reason": "invalid_model_shape"}
        model_id = str(model.get("model_id") or "")
        name = str(model.get("name") or "").strip()
        if not model_id or not name:
            return {"disposition": "refused", "reason": "invalid_model_shape"}
        if model_id in self.models:
            return {"disposition": "refused", "reason": "duplicate_model"}
        revision_status = model.get("revision_status", "confirmed")
        if revision_status not in ("confirmed", "unconfirmed"):
            return {"disposition": "refused", "reason": "invalid_revision_status"}
        identifiers = model.get("identifiers", [])
        if not isinstance(identifiers, list):
            return {"disposition": "refused", "reason": "invalid_model_shape"}
        validated: list[dict[str, Any]] = []
        for identifier in identifiers:
            kind = identifier.get("type")
            if kind not in VALID_IDENTIFIER_TYPES or _IDENTIFIER_KEYS[kind](identifier) is None:
                return {"disposition": "refused", "reason": "invalid_identifier_shape"}
            validated.append(dict(identifier))
        self.models[model_id] = {
            "model_id": model_id,
            "name": name,
            "normalized_name": normalize_form(name),
            "revision_status": revision_status,
            "identifiers": validated,
        }
        return {"disposition": "accepted", "reason": "ok", "model": dict(self.models[model_id])}

    def resolve_observation(self, operation: dict[str, Any]) -> dict[str, Any]:
        observation = operation.get("observation")
        if not isinstance(observation, dict):
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        observation_id = str(observation.get("observation_id") or "")
        if not observation_id:
            return {"disposition": "refused", "reason": "invalid_observation_shape"}

        # SMBIOS placeholder never matches.
        smbios = observation.get("smbios")
        if isinstance(smbios, dict):
            product = str(smbios.get("product", "") or "")
            if product.strip().lower() in SMBIOS_PLACEHOLDERS:
                return self._result(
                    "unmatched_placeholder", None, [], "smbios_placeholder",
                    f"smbios_placeholder:{observation_id}", None,
                )

        # 1. Exact documented identifiers at full specificity.
        obs_field_by_kind = {"pci": "pci", "usb": "usb", "smbios_product": "smbios"}
        obs_identifiers: list[tuple[str, str]] = []
        for kind, extractor in _IDENTIFIER_KEYS.items():
            raw = observation.get(obs_field_by_kind[kind])
            if isinstance(raw, dict):
                key = extractor(raw)
                if key is not None:
                    obs_identifiers.append((kind, key))
        if obs_identifiers:
            matches: dict[str, list[str]] = {}
            for kind, key in obs_identifiers:
                matches[key] = [
                    model_id for model_id, model in self.models.items()
                    if any(
                        identifier.get("type") == kind
                        and _IDENTIFIER_KEYS[kind](identifier) == key
                        for identifier in model["identifiers"]
                    )
                ]
            candidates = sorted({mid for ids in matches.values() for mid in ids})
            if len(candidates) == 1:
                model = self.models[candidates[0]]
                result = self._result(
                    "resolved", candidates[0], candidates, "identifier_exact",
                    f"identifier_exact:{sorted(matches)[0]}", IDENTIFIER_CONFIDENCE,
                )
                result["match"]["revision_status"] = model["revision_status"]
                result["match"]["revision_unconfirmed"] = model["revision_status"] == "unconfirmed"
                return result
            if len(candidates) > 1:
                return self._result(
                    "ambiguous", None, candidates, "shared_identifier",
                    f"shared_identifier:{sorted(candidates)}", None,
                )

        # 2. Bounded aliases.
        name = observation.get("name")
        if isinstance(name, str) and name.strip():
            lookup = self.alias_store.lookup(name, now=str(observation.get("now") or ""))
            if lookup.disposition == "resolved":
                target_id = lookup.candidates[0].target_id
                if target_id in self.models:
                    return self._result(
                        "resolved", target_id, [target_id], "alias",
                        f"alias:{lookup.candidates[0].alias_id}", ALIAS_CONFIDENCE,
                    )
            if lookup.disposition == "ambiguous":
                candidates = sorted({candidate.target_id for candidate in lookup.candidates})
                return self._result(
                    "ambiguous", None, candidates, "alias_collision",
                    f"alias_collision:{candidates}", None,
                )
            if lookup.disposition == "expired":
                # Expired aliases stay recorded but unresolvable; fall through.
                pass

        # 3. Name only never resolves.
        if isinstance(name, str) and name.strip():
            normalized = normalize_form(name)
            name_matches = sorted(
                model_id for model_id, model in self.models.items()
                if model["normalized_name"] == normalized
            )
            if name_matches:
                return self._result(
                    "needs_review", None, name_matches, "name_only",
                    f"name_only:{name_matches}", None,
                )

        # 4. No candidate: nothing is invented.
        return self._result(
            "unresolved_unknown", None, [], "no_candidate",
            f"no_candidate:{observation_id}", None,
        )

    def _result(
        self,
        outcome: str,
        subject_id: str | None,
        candidates: list[str],
        method: str,
        explanation: str,
        confidence: float | None,
    ) -> dict[str, Any]:
        return {
            "disposition": "accepted",
            "reason": "ok",
            "match": {
                "outcome": outcome,
                "subject_id": subject_id,
                "candidates": candidates,
                "method": method,
                "confidence": confidence,
                "algorithm_revision": ALGORITHM_REVISION,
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
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "resolve_observation")
        if op_type == "register_model":
            return self.register_model(operation)
        if op_type == "register_alias":
            register = self.alias_store.register(operation.get("alias", {}))
            return {
                "disposition": register.disposition,
                "reason": register.reason,
                "alias_id": register.alias_id,
            }
        if op_type == "resolve_observation":
            return self.resolve_observation(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
