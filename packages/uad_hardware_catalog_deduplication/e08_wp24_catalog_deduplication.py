"""Hardware catalog deduplication contract (UAD-E08-WP24-T01, #602).

Stages reversible product merge proposals using compatible documented
identifiers and source-backed equivalence, while keeping successor/alias
redirects and impacted historical references traceable. Standard library only;
Python 3.12+.

Core invariants:

1. ``hardware_catalog`` stores products, revisions, aliases, and provenance —
   never individual unit serials, user/device observations, or tenant keys.
2. Unproven specs and licensing states remain explicit; unapproved source bytes
   are never published and are refused on ingestion or publication.
3. Ties and differing revision claims prevent automatic merges.
4. Conflicting documented identifiers or contradictory manufacturers (without
   ``manufacturer_errata`` / ``alias_rebrand`` evidence) are refused.
5. Successor and alias redirects are cycle-checked; accepted merges preserve
   the source record, provenance, and impacted historical references.
6. Rollback reverts redirects and restores the source product while preserving
   all historical references and an immutable rollback audit log.
"""

from __future__ import annotations

import copy
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
ALGORITHM_REVISION = "1.0.0"

HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_IDENTIFIER_TYPES = frozenset({"pci", "usb", "smbios_product"})
VALID_REVISION_STATUSES = frozenset({"confirmed", "unconfirmed", "unresolved"})
VALID_REVISION_SCOPES = frozenset({"board", "stepping", "silicon", "product"})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_LICENSE_STATES = frozenset({"cleared", "synthetic", "unverified", "unknown", "restricted"})
PUBLISHABLE_LICENSE_STATES = frozenset({"cleared", "synthetic"})
VALID_EVIDENCE_KINDS = frozenset({
    "equivalent_identifier",
    "manufacturer_errata",
    "alias_rebrand",
    "duplicate_feed",
})
CROSS_MANUFACTURER_EVIDENCE_KINDS = frozenset({"manufacturer_errata", "alias_rebrand"})

SMBIOS_PLACEHOLDERS = frozenset({
    "to be filled by o.e.m.",
    "not specified",
    "default string",
    "",
})

SOURCE_BYTE_KEYS = frozenset({
    "raw_source_bytes",
    "source_bytes",
    "unapproved_source_bytes",
    "publish_source_bytes",
})

FORBIDDEN_KEYS = frozenset({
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
    "user_observation",
    "device_observation",
    "installation_id",
    "installed_at",
    "installed_on",
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
})

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def normalize_form(raw: str) -> str:
    """Normalize text with NFC and whitespace collapse while keeping case and punctuation."""
    normalized = unicodedata.normalize("NFC", raw)
    return " ".join(normalized.split())


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _is_pci_identifier_dict(payload: dict[str, Any], parent_key: str | None) -> bool:
    return payload.get("type") == "pci" or parent_key == "pci"


def find_source_byte_keys(payload: Any) -> list[str]:
    """Recursively detect unapproved raw source byte fields."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key.lower() in SOURCE_BYTE_KEYS and value is not None:
                found.append(key)
            found.extend(find_source_byte_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_source_byte_keys(item))
    return sorted(set(found))


def find_forbidden_keys(payload: Any, *, _parent_key: str | None = None) -> list[str]:
    """Recursively detect unit serial, device observation, or tenant keys.

    ``device_id`` is permitted strictly as a 4-hex structural PCI field inside a
    PCI identifier mapping; everywhere else it is rejected.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        is_pci = _is_pci_identifier_dict(payload, _parent_key)
        for key, value in payload.items():
            lowered = key.lower()
            exempt_pci_device = (
                is_pci
                and lowered == "device_id"
                and isinstance(value, str)
                and bool(HEX4_RE.fullmatch(value))
            )
            if not exempt_pci_device and value is not None:
                if lowered in FORBIDDEN_KEYS or any(
                    tok in lowered for tok in FORBIDDEN_KEY_SUBSTRINGS
                ):
                    found.append(key)
            found.extend(find_forbidden_keys(value, _parent_key=lowered))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item, _parent_key=_parent_key))
    return sorted(set(found))


def _pci_key(identifier: dict[str, Any]) -> str | None:
    vendor = identifier.get("vendor_id")
    device = identifier.get("device_id")
    if not isinstance(vendor, str) or not isinstance(device, str):
        return None
    if not HEX4_RE.fullmatch(vendor) or not HEX4_RE.fullmatch(device):
        return None
    base = f"{vendor.lower()}:{device.lower()}"
    sub_v = identifier.get("subsystem_vendor")
    sub_d = identifier.get("subsystem_device")
    if sub_v is None and sub_d is None:
        return base
    if (
        isinstance(sub_v, str)
        and isinstance(sub_d, str)
        and HEX4_RE.fullmatch(sub_v)
        and HEX4_RE.fullmatch(sub_d)
    ):
        return f"{base}:{sub_v.lower()}:{sub_d.lower()}"
    return None


def _usb_key(identifier: dict[str, Any]) -> str | None:
    vendor = identifier.get("vendor_id")
    product = identifier.get("product_id")
    if (
        isinstance(vendor, str)
        and isinstance(product, str)
        and HEX4_RE.fullmatch(vendor)
        and HEX4_RE.fullmatch(product)
    ):
        return f"{vendor.lower()}:{product.lower()}"
    return None


def _smbios_key(identifier: dict[str, Any]) -> str | None:
    manufacturer = identifier.get("manufacturer")
    product = identifier.get("product")
    if not isinstance(manufacturer, str) or not isinstance(product, str):
        return None
    norm_mfg = normalize_form(manufacturer)
    norm_prod = normalize_form(product)
    if not norm_mfg or norm_prod.lower() in SMBIOS_PLACEHOLDERS:
        return None
    return f"{norm_mfg}|{norm_prod}"


_IDENTIFIER_KEY_EXTRACTORS = {
    "pci": _pci_key,
    "usb": _usb_key,
    "smbios_product": _smbios_key,
}


def _extract_identifier_keys(identifiers: list[dict[str, Any]]) -> dict[str, set[str]]:
    by_kind: dict[str, set[str]] = {}
    for ident in identifiers:
        kind = ident.get("type")
        extractor = _IDENTIFIER_KEY_EXTRACTORS.get(kind)
        if extractor is None:
            continue
        key = extractor(ident)
        if key is not None:
            by_kind.setdefault(kind, set()).add(key)
    return by_kind


def _validate_identifiers(raw_identifiers: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw_identifiers, list):
        return None
    validated: list[dict[str, Any]] = []
    for ident in raw_identifiers:
        if not isinstance(ident, dict):
            return None
        kind = ident.get("type")
        extractor = _IDENTIFIER_KEY_EXTRACTORS.get(kind)
        if extractor is None or extractor(ident) is None:
            return None
        validated.append(copy.deepcopy(ident))
    return validated


def _validate_revision(raw_revision: Any) -> dict[str, Any] | None:
    if raw_revision is None:
        return {"label": None, "status": "unresolved", "scope": "product"}
    if not isinstance(raw_revision, dict):
        return None
    status = raw_revision.get("status", "unresolved")
    if status not in VALID_REVISION_STATUSES:
        return None
    scope = raw_revision.get("scope", "product")
    if scope not in VALID_REVISION_SCOPES:
        return None
    label = raw_revision.get("label")
    if label is not None and (not isinstance(label, str) or not label.strip()):
        return None
    if status == "unresolved" and label is not None:
        return None
    if status in ("confirmed", "unconfirmed") and label is None:
        return None
    return {
        "label": label.strip() if isinstance(label, str) else None,
        "status": status,
        "scope": scope,
    }


def _validate_specs(raw_specs: Any) -> list[dict[str, Any]] | None:
    if raw_specs is None:
        return []
    if not isinstance(raw_specs, list):
        return None
    validated: list[dict[str, Any]] = []
    for spec in raw_specs:
        if not isinstance(spec, dict):
            return None
        name = spec.get("name")
        if not isinstance(name, str) or not name.strip() or "value" not in spec:
            return None
        verification = spec.get("verification_state", "unverified")
        if verification not in VALID_VERIFICATION_STATES:
            return None
        entry = {
            "name": name.strip(),
            "value": copy.deepcopy(spec["value"]),
            "verification_state": verification,
        }
        if "unit" in spec and spec["unit"] is not None:
            entry["unit"] = str(spec["unit"])
        if "source_id" in spec and spec["source_id"] is not None:
            entry["source_id"] = str(spec["source_id"])
        validated.append(entry)
    return validated


def _validate_evidence(evidence: Any) -> dict[str, Any] | None:
    if not isinstance(evidence, dict):
        return None
    kind = evidence.get("kind")
    source_id = evidence.get("source_id")
    recorded_at = evidence.get("recorded_at")
    if (
        kind not in VALID_EVIDENCE_KINDS
        or not isinstance(source_id, str)
        or not source_id.strip()
        or not _is_iso_utc(recorded_at)
    ):
        return None
    license_state = evidence.get("license_state", "unverified")
    if license_state not in VALID_LICENSE_STATES:
        return None
    verification_state = evidence.get("verification_state", "unverified")
    if verification_state not in VALID_VERIFICATION_STATES:
        return None
    normalized = {
        "kind": kind,
        "source_id": source_id.strip(),
        "recorded_at": recorded_at,
        "license_state": license_state,
        "verification_state": verification_state,
    }
    if evidence.get("note") is not None:
        normalized["note"] = str(evidence["note"])
    return normalized


def _has_revision_conflict(
    source_rev: dict[str, Any],
    target_rev: dict[str, Any],
    *,
    strict_unconfirmed: bool,
) -> bool:
    """Determine whether two revision claims conflict or block automatic merging."""
    if source_rev["scope"] != target_rev["scope"]:
        return True
    if source_rev["label"] != target_rev["label"]:
        return True
    if source_rev["status"] != target_rev["status"]:
        return True
    if strict_unconfirmed and source_rev["status"] == "unconfirmed":
        return True
    return False


@dataclass
class HardwareCatalogDeduplicator:
    """Reversible hardware catalog deduplication store with redirect & reference lineage."""

    products: dict[str, dict[str, Any]] = field(default_factory=dict)
    aliases: dict[str, dict[str, Any]] = field(default_factory=dict)
    references: dict[str, dict[str, Any]] = field(default_factory=dict)
    merges: list[dict[str, Any]] = field(default_factory=list)
    redirects: dict[str, str] = field(default_factory=dict)
    alias_redirects: dict[str, dict[str, Any]] = field(default_factory=dict)
    rollback_history: list[dict[str, Any]] = field(default_factory=list)
    _merge_counter: int = 0
    _rollback_counter: int = 0

    def _refuse(self, reason: str, **extra: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {"disposition": "refused", "reason": reason}
        payload.update(extra)
        return payload

    def _redirect_chain(self, product_id: str) -> list[str]:
        chain = [product_id]
        seen = {product_id}
        current = product_id
        while current in self.redirects:
            nxt = self.redirects[current]
            if nxt in seen:
                break
            seen.add(nxt)
            chain.append(nxt)
            current = nxt
        return chain

    def canonical(self, product_id: str) -> str:
        """Return the canonical active product ID following successor redirects."""
        return self._redirect_chain(product_id)[-1]

    def _would_create_cycle(self, source_id: str, target_id: str) -> bool:
        if source_id == target_id:
            return True
        current = target_id
        visited: set[str] = set()
        while current in self.redirects:
            if current == source_id or current in visited:
                return True
            visited.add(current)
            current = self.redirects[current]
        return current == source_id

    def _impacted_references_for(self, product_id: str) -> list[str]:
        return sorted(
            ref_id
            for ref_id, ref in self.references.items()
            if ref["product_id"] == product_id
        )

    def _aliases_for(self, product_id: str) -> list[str]:
        return sorted(
            alias_id
            for alias_id, alias in self.aliases.items()
            if alias["target_id"] == product_id
        )

    def _matching_identifier_candidates(
        self,
        source_id: str,
        source_keys: dict[str, set[str]],
    ) -> list[str]:
        """Find other active products sharing at least one compatible identifier."""
        candidates: list[str] = []
        for pid, product in self.products.items():
            if pid == source_id or product["status"] != "active":
                continue
            other_keys = _extract_identifier_keys(product["identifiers"])
            if any(
                source_keys.get(kind, set()) & other_keys.get(kind, set())
                for kind in source_keys
            ):
                candidates.append(pid)
        return sorted(candidates)

    def _check_equivalence(
        self,
        source: dict[str, Any],
        target: dict[str, Any],
        evidence: dict[str, Any],
    ) -> str | None:
        """Return a refusal reason if identifiers or manufacturer contradict equivalence."""
        if (
            source["manufacturer_id"] != target["manufacturer_id"]
            and evidence["kind"] not in CROSS_MANUFACTURER_EVIDENCE_KINDS
        ):
            return "conflicting_manufacturer"

        src_keys = _extract_identifier_keys(source["identifiers"])
        tgt_keys = _extract_identifier_keys(target["identifiers"])
        shared_kinds = set(src_keys) & set(tgt_keys)
        for kind in shared_kinds:
            if not (src_keys[kind] & tgt_keys[kind]):
                return "conflicting_identifiers"

        has_overlap = any(src_keys[kind] & tgt_keys[kind] for kind in shared_kinds)
        if evidence["kind"] == "equivalent_identifier" and not has_overlap:
            return "conflicting_identifiers"
        return None

    def register_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        product = operation.get("product")
        if not isinstance(product, dict):
            return self._refuse("invalid_product_shape")

        product_id = product.get("product_id")
        name = product.get("name")
        manufacturer_id = product.get("manufacturer_id")
        if (
            not isinstance(product_id, str)
            or not product_id.strip()
            or not isinstance(name, str)
            or not name.strip()
            or not isinstance(manufacturer_id, str)
            or not manufacturer_id.strip()
        ):
            return self._refuse("invalid_product_shape")

        identifiers = _validate_identifiers(product.get("identifiers", []))
        revision = _validate_revision(product.get("revision"))
        specs = _validate_specs(product.get("specs"))
        if identifiers is None or revision is None or specs is None:
            return self._refuse("invalid_product_shape")

        license_state = product.get("license_state", "unverified")
        if license_state not in VALID_LICENSE_STATES:
            return self._refuse("invalid_license_state")

        published = bool(product.get("published", False))
        if published and license_state not in PUBLISHABLE_LICENSE_STATES:
            return self._refuse("unapproved_license_state")

        provenance = product.get("provenance")
        if provenance is not None:
            if not isinstance(provenance, dict):
                return self._refuse("invalid_product_shape")
            src_id = provenance.get("source_id")
            rec_at = provenance.get("recorded_at")
            if not isinstance(src_id, str) or not src_id.strip() or not _is_iso_utc(rec_at):
                return self._refuse("invalid_product_shape")

        record = {
            "product_id": product_id.strip(),
            "name": name.strip(),
            "normalized_name": normalize_form(name),
            "manufacturer_id": manufacturer_id.strip(),
            "identifiers": identifiers,
            "revision": revision,
            "specs": specs,
            "license_state": license_state,
            "published": published,
            "provenance": copy.deepcopy(provenance) if provenance else None,
            "status": "active",
            "successor_id": None,
            "merged_by_merge_id": None,
        }

        existing = self.products.get(record["product_id"])
        if existing is not None:
            comparable_keys = (
                "product_id",
                "name",
                "normalized_name",
                "manufacturer_id",
                "identifiers",
                "revision",
                "specs",
                "license_state",
                "published",
                "provenance",
            )
            if all(existing[k] == record[k] for k in comparable_keys):
                return {
                    "disposition": "accepted",
                    "reason": "duplicate",
                    "product": copy.deepcopy(existing),
                }
            return self._refuse("product_id_conflict")

        self.products[record["product_id"]] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "product": copy.deepcopy(record),
        }

    def publish_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = operation.get("product_id")
        curated_by = operation.get("curated_by")
        curated_at = operation.get("curated_at")
        if (
            not isinstance(product_id, str)
            or not isinstance(curated_by, str)
            or not curated_by.strip()
            or not _is_iso_utc(curated_at)
        ):
            return self._refuse("invalid_publish_shape")
        product = self.products.get(product_id)
        if product is None:
            return self._refuse("unknown_product")
        if product["license_state"] not in PUBLISHABLE_LICENSE_STATES:
            return self._refuse("unapproved_license_state")

        product["published"] = True
        product["curated_by"] = curated_by.strip()
        product["curated_at"] = curated_at
        return {
            "disposition": "accepted",
            "reason": "ok",
            "product": copy.deepcopy(product),
        }

    def register_alias(self, operation: dict[str, Any]) -> dict[str, Any]:
        alias = operation.get("alias")
        if not isinstance(alias, dict):
            return self._refuse("invalid_alias_shape")
        alias_id = alias.get("alias_id")
        raw_form = alias.get("raw_form")
        target_id = alias.get("target_id")
        source_id = alias.get("source_id")
        recorded_at = alias.get("recorded_at")
        if (
            not isinstance(alias_id, str)
            or not alias_id.strip()
            or not isinstance(raw_form, str)
            or not raw_form.strip()
            or not isinstance(target_id, str)
            or not isinstance(source_id, str)
            or not source_id.strip()
            or not _is_iso_utc(recorded_at)
        ):
            return self._refuse("invalid_alias_shape")
        if target_id not in self.products:
            return self._refuse("unknown_product")

        record = {
            "alias_id": alias_id.strip(),
            "raw_form": raw_form,
            "normalized_form": normalize_form(raw_form),
            "target_id": target_id,
            "source_id": source_id.strip(),
            "recorded_at": recorded_at,
        }
        existing = self.aliases.get(record["alias_id"])
        if existing is not None:
            if existing == record:
                return {"disposition": "accepted", "reason": "duplicate", "alias": copy.deepcopy(existing)}
            return self._refuse("duplicate_alias_id")
        self.aliases[record["alias_id"]] = record
        return {"disposition": "accepted", "reason": "ok", "alias": copy.deepcopy(record)}

    def register_reference(self, operation: dict[str, Any]) -> dict[str, Any]:
        ref = operation.get("reference")
        if not isinstance(ref, dict):
            return self._refuse("invalid_reference_shape")
        ref_id = ref.get("reference_id")
        product_id = ref.get("product_id")
        ref_kind = ref.get("reference_kind")
        source_id = ref.get("source_id")
        recorded_at = ref.get("recorded_at")
        if (
            not isinstance(ref_id, str)
            or not ref_id.strip()
            or not isinstance(product_id, str)
            or not isinstance(ref_kind, str)
            or not ref_kind.strip()
            or not isinstance(source_id, str)
            or not source_id.strip()
            or not _is_iso_utc(recorded_at)
        ):
            return self._refuse("invalid_reference_shape")
        if product_id not in self.products:
            return self._refuse("unknown_product")

        record = {
            "reference_id": ref_id.strip(),
            "product_id": product_id,
            "reference_kind": ref_kind.strip(),
            "source_id": source_id.strip(),
            "recorded_at": recorded_at,
        }
        existing = self.references.get(record["reference_id"])
        if existing is not None:
            if existing == record:
                return {"disposition": "accepted", "reason": "duplicate", "reference": copy.deepcopy(existing)}
            return self._refuse("duplicate_reference_id")
        self.references[record["reference_id"]] = record
        return {"disposition": "accepted", "reason": "ok", "reference": copy.deepcopy(record)}

    def _validate_merge_request(
        self,
        operation: dict[str, Any],
        *,
        automatic: bool,
    ) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
        source_id = operation.get("source_id")
        target_id = operation.get("target_id")
        candidate_ids = operation.get("candidate_ids")

        if isinstance(candidate_ids, list):
            unique_candidates = sorted({str(cid) for cid in candidate_ids if str(cid) != source_id})
            if len(unique_candidates) > 1:
                return None, "tied_candidates", {"candidates": unique_candidates}
            if len(unique_candidates) == 1 and not target_id:
                target_id = unique_candidates[0]

        if (
            not isinstance(source_id, str)
            or not source_id
            or not isinstance(target_id, str)
            or not target_id
            or source_id == target_id
        ):
            return None, "invalid_merge_shape", {}

        if source_id not in self.products or target_id not in self.products:
            return None, "unknown_product", {}

        evidence = _validate_evidence(operation.get("evidence"))
        if evidence is None:
            return None, "missing_evidence", {}

        source = self.products[source_id]
        target = self.products[target_id]

        if self._would_create_cycle(source_id, target_id):
            return None, "redirect_cycle", {}

        equiv_error = self._check_equivalence(source, target, evidence)
        if equiv_error is not None:
            return None, equiv_error, {}

        if _has_revision_conflict(source["revision"], target["revision"], strict_unconfirmed=automatic):
            return None, "differing_revision_claims", {
                "source_revision": copy.deepcopy(source["revision"]),
                "target_revision": copy.deepcopy(target["revision"]),
            }

        if automatic:
            src_keys = _extract_identifier_keys(source["identifiers"])
            catalog_candidates = self._matching_identifier_candidates(source_id, src_keys)
            if len(catalog_candidates) > 1:
                return None, "tied_candidates", {"candidates": catalog_candidates}

        return {
            "source_id": source_id,
            "target_id": target_id,
            "source": source,
            "target": target,
            "evidence": evidence,
        }, None, {}

    def stage_merge(self, operation: dict[str, Any]) -> dict[str, Any]:
        validated, err, extra = self._validate_merge_request(operation, automatic=False)
        if err is not None or validated is None:
            return self._refuse(err or "invalid_merge_shape", **extra)

        source_id = validated["source_id"]
        target_id = validated["target_id"]
        source = validated["source"]

        self._merge_counter += 1
        merge_id = f"merge-{self._merge_counter}"
        impacted_refs = self._impacted_references_for(source_id)
        impacted_aliases = self._aliases_for(source_id)

        merge_record = {
            "merge_id": merge_id,
            "source_id": source_id,
            "target_id": target_id,
            "status": "staged",
            "automatic": False,
            "evidence": validated["evidence"],
            "algorithm_revision": ALGORITHM_REVISION,
            "impacted_references": impacted_refs,
            "impacted_aliases": impacted_aliases,
            "retained_source": copy.deepcopy(source),
            "approved_by": None,
            "approved_at": None,
            "rolled_back_by": None,
            "rolled_back_at": None,
            "rollback_reason": None,
        }
        self.merges.append(merge_record)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "merge_id": merge_id,
            "status": "staged",
            "impacted_references": list(impacted_refs),
            "impacted_aliases": list(impacted_aliases),
        }

    def _activate_merge(
        self,
        merge: dict[str, Any],
        approved_by: str,
        approved_at: str,
    ) -> dict[str, Any]:
        source_id = merge["source_id"]
        target_id = merge["target_id"]
        if self._would_create_cycle(source_id, target_id):
            return self._refuse("redirect_cycle")

        canonical_target = self.canonical(target_id)
        self.redirects[source_id] = target_id
        self.products[source_id]["status"] = "merged"
        self.products[source_id]["successor_id"] = target_id
        self.products[source_id]["merged_by_merge_id"] = merge["merge_id"]

        created_alias_redirects: dict[str, dict[str, Any]] = {}
        for alias_id in self._aliases_for(source_id):
            entry = {
                "alias_id": alias_id,
                "original_target_id": source_id,
                "canonical_target_id": canonical_target,
                "merge_id": merge["merge_id"],
            }
            self.alias_redirects[alias_id] = entry
            created_alias_redirects[alias_id] = copy.deepcopy(entry)

        impacted_refs = self._impacted_references_for(source_id)
        merge["status"] = "accepted"
        merge["approved_by"] = approved_by
        merge["approved_at"] = approved_at
        merge["impacted_references"] = impacted_refs
        merge["alias_redirects"] = created_alias_redirects

        return {
            "disposition": "accepted",
            "reason": "ok",
            "merge_id": merge["merge_id"],
            "status": "accepted",
            "canonical_id": canonical_target,
            "redirect": {"source_id": source_id, "target_id": target_id},
            "alias_redirects": created_alias_redirects,
            "impacted_references": list(impacted_refs),
        }

    def accept_merge(self, operation: dict[str, Any]) -> dict[str, Any]:
        merge_id = operation.get("merge_id")
        approved_by = operation.get("approved_by")
        approved_at = operation.get("approved_at")
        if (
            not isinstance(merge_id, str)
            or not isinstance(approved_by, str)
            or not approved_by.strip()
            or not _is_iso_utc(approved_at)
        ):
            return self._refuse("invalid_accept_shape")

        merge = next((m for m in self.merges if m["merge_id"] == merge_id), None)
        if merge is None:
            return self._refuse("unknown_merge")
        if merge["status"] != "staged":
            return self._refuse("invalid_merge_state")

        return self._activate_merge(merge, approved_by.strip(), approved_at)

    def auto_merge(self, operation: dict[str, Any]) -> dict[str, Any]:
        approved_at = operation.get("approved_at")
        approved_by = operation.get("approved_by", "auto-dedup")
        if not isinstance(approved_by, str) or not approved_by.strip() or not _is_iso_utc(approved_at):
            return self._refuse("invalid_merge_shape")

        validated, err, extra = self._validate_merge_request(operation, automatic=True)
        if err is not None or validated is None:
            return self._refuse(err or "invalid_merge_shape", **extra)

        source_id = validated["source_id"]
        target_id = validated["target_id"]
        source = validated["source"]

        self._merge_counter += 1
        merge_id = f"merge-{self._merge_counter}"
        merge_record = {
            "merge_id": merge_id,
            "source_id": source_id,
            "target_id": target_id,
            "status": "staged",
            "automatic": True,
            "evidence": validated["evidence"],
            "algorithm_revision": ALGORITHM_REVISION,
            "impacted_references": self._impacted_references_for(source_id),
            "impacted_aliases": self._aliases_for(source_id),
            "retained_source": copy.deepcopy(source),
            "approved_by": None,
            "approved_at": None,
            "rolled_back_by": None,
            "rolled_back_at": None,
            "rollback_reason": None,
        }
        self.merges.append(merge_record)
        return self._activate_merge(merge_record, approved_by.strip(), approved_at)

    def apply_redirect(self, operation: dict[str, Any]) -> dict[str, Any]:
        source_id = operation.get("source_id")
        target_id = operation.get("target_id")
        if (
            not isinstance(source_id, str)
            or not source_id
            or not isinstance(target_id, str)
            or not target_id
            or source_id == target_id
        ):
            return self._refuse("invalid_redirect_shape")
        if source_id not in self.products or target_id not in self.products:
            return self._refuse("unknown_product")
        if self._would_create_cycle(source_id, target_id):
            return self._refuse("redirect_cycle")

        self.redirects[source_id] = target_id
        self.products[source_id]["successor_id"] = target_id
        return {
            "disposition": "accepted",
            "reason": "ok",
            "redirect": {"source_id": source_id, "target_id": target_id},
            "canonical_id": self.canonical(source_id),
        }

    def rollback_merge(self, operation: dict[str, Any]) -> dict[str, Any]:
        merge_id = operation.get("merge_id")
        rolled_back_by = operation.get("rolled_back_by")
        rolled_back_at = operation.get("rolled_back_at")
        reason = operation.get("reason")
        if (
            not isinstance(merge_id, str)
            or not isinstance(rolled_back_by, str)
            or not rolled_back_by.strip()
            or not _is_iso_utc(rolled_back_at)
            or not isinstance(reason, str)
            or not reason.strip()
        ):
            return self._refuse("invalid_rollback_shape")

        merge = next((m for m in self.merges if m["merge_id"] == merge_id), None)
        if merge is None:
            return self._refuse("unknown_merge")
        if merge["status"] == "rolled_back":
            return self._refuse("already_rolled_back")

        source_id = merge["source_id"]
        target_id = merge["target_id"]
        if merge["status"] == "accepted":
            if self.redirects.get(source_id) == target_id:
                self.redirects.pop(source_id, None)
            source_product = self.products[source_id]
            source_product["status"] = "active"
            source_product["successor_id"] = None
            source_product["merged_by_merge_id"] = None
            for alias_id, entry in list(self.alias_redirects.items()):
                if entry.get("merge_id") == merge_id:
                    self.alias_redirects.pop(alias_id, None)

        merge["status"] = "rolled_back"
        merge["rolled_back_by"] = rolled_back_by.strip()
        merge["rolled_back_at"] = rolled_back_at
        merge["rollback_reason"] = reason.strip()

        self._rollback_counter += 1
        rollback_id = f"rollback-{self._rollback_counter}"
        preserved_refs = self._impacted_references_for(source_id)
        audit_entry = {
            "rollback_id": rollback_id,
            "merge_id": merge_id,
            "source_id": source_id,
            "target_id": target_id,
            "rolled_back_by": rolled_back_by.strip(),
            "rolled_back_at": rolled_back_at,
            "reason": reason.strip(),
            "preserved_references": preserved_refs,
        }
        self.rollback_history.append(audit_entry)

        return {
            "disposition": "accepted",
            "reason": "ok",
            "rollback_id": rollback_id,
            "merge_id": merge_id,
            "restored_product_id": source_id,
            "canonical_id": self.canonical(source_id),
            "preserved_references": preserved_refs,
        }

    def resolve_reference(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Read-only lookup for a product ID, alias ID, or historical catalog reference."""
        ref_id = operation.get("reference_id")
        alias_id = operation.get("alias_id")
        product_id = operation.get("product_id")

        if isinstance(ref_id, str):
            ref = self.references.get(ref_id)
            if ref is None:
                return self._refuse("unknown_reference")
            original_id = ref["product_id"]
            chain = self._redirect_chain(original_id)
            return {
                "disposition": "accepted",
                "reason": "ok",
                "reference_id": ref_id,
                "original_product_id": original_id,
                "canonical_id": chain[-1],
                "redirect_chain": chain,
                "preserved": original_id in self.products,
            }

        if isinstance(alias_id, str):
            alias = self.aliases.get(alias_id)
            if alias is None:
                return self._refuse("unknown_alias")
            original_id = alias["target_id"]
            chain = self._redirect_chain(original_id)
            return {
                "disposition": "accepted",
                "reason": "ok",
                "alias_id": alias_id,
                "original_target_id": original_id,
                "canonical_id": chain[-1],
                "redirect_chain": chain,
                "redirect_entry": copy.deepcopy(self.alias_redirects.get(alias_id)),
            }

        if isinstance(product_id, str):
            if product_id not in self.products:
                return self._refuse("unknown_product")
            chain = self._redirect_chain(product_id)
            canonical_id = chain[-1]
            return {
                "disposition": "accepted",
                "reason": "ok",
                "original_product_id": product_id,
                "canonical_id": canonical_id,
                "redirect_chain": chain,
                "product": copy.deepcopy(self.products[canonical_id]),
                "source_status": self.products[product_id]["status"],
                "merged_by_merge_id": self.products[product_id]["merged_by_merge_id"],
            }

        return self._refuse("invalid_lookup_shape")

    def trace_merge(self, operation: dict[str, Any]) -> dict[str, Any]:
        merge_id = operation.get("merge_id")
        merge = next((m for m in self.merges if m["merge_id"] == merge_id), None)
        if merge is None:
            return self._refuse("unknown_merge")
        rollbacks = [r for r in self.rollback_history if r["merge_id"] == merge_id]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "trace": copy.deepcopy(merge),
            "rollbacks": copy.deepcopy(rollbacks),
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a versioned deduplication operation inside ``hardware_catalog``."""
        if not isinstance(operation, dict):
            return self._refuse("invalid_operation_shape")
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return self._refuse("forbidden_target_collection")

        source_byte_keys = find_source_byte_keys(operation)
        if source_byte_keys:
            return self._refuse("unapproved_source_bytes", forbidden_fields=source_byte_keys)

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return self._refuse("forbidden_unit_or_tenant_identifier", forbidden_fields=forbidden)

        op_type = operation.get("operation")
        handlers = {
            "register_product": self.register_product,
            "publish_product": self.publish_product,
            "register_alias": self.register_alias,
            "register_reference": self.register_reference,
            "stage_merge": self.stage_merge,
            "accept_merge": self.accept_merge,
            "auto_merge": self.auto_merge,
            "apply_redirect": self.apply_redirect,
            "rollback_merge": self.rollback_merge,
            "resolve_reference": self.resolve_reference,
            "trace_merge": self.trace_merge,
        }
        handler = handlers.get(op_type)
        if handler is None:
            return self._refuse("unknown_operation")
        return handler(operation)
