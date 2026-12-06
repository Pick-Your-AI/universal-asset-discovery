"""Software editions contract (UAD-E10-WP04-T01, #670). Standard library only; Python 3.12+.

Editions and product tiers under a software product (#668), backed by publisher evidence and
applicability. Three qualifiers are kept apart and never merged:

* ``ui_edition``: the edition the product presents (for example Community, Professional);
* ``package_flavor``: how the release is packaged (for example portable or a setup program);
* ``license_rights``: the contractual rights tier (for example free, commercial, evaluation).

Rules:

* An edition is identified by uuid5 over product id and a stable edition slug. Renaming keeps
  the id and the full name history; a claim using a former name resolves to the same edition.
* Registering an edition needs publisher evidence (a publisher document, feed or site).
* Each qualifier of a release is resolved from claims with explicit origins (submitted,
  observed, inferred). Inferred-only, conflicting, unregistered or not-applicable values leave
  the qualifier ``unknown`` with an explicit status. Nothing is filled in from defaults, and
  license rights are never taken from the edition.
* A release variant id covers product, version and all three qualifiers (``unknown``
  included). The same version with a different qualifier is a different variant, and
  variants are never consolidated automatically.
* software_catalog stores products, releases, packages and licensing claims, never device
  installations: tenant, device, installation and serial keys are refused at any depth.
"""

from __future__ import annotations

import copy
import re
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
EDITION_NAMESPACE = uuid.UUID("7e4b2c19-8d3a-4f61-b5e0-2a9c6d1f8e37")
VARIANT_NAMESPACE = uuid.UUID("c2a85f3d-1e6b-4d97-8a40-5f3e7b9c2d16")
AXES = ("ui_edition", "package_flavor", "license_rights")
PACKAGE_FLAVORS = ("setup_program", "portable", "archive", "app_store", "package_manager", "container")
LICENSE_RIGHTS = ("free", "commercial", "subscription", "evaluation", "academic")
PUBLISHER_SOURCE_TYPES = ("publisher_doc", "publisher_feed", "publisher_site")
CLAIM_ORIGINS = ("submitted", "observed", "inferred")
EVIDENCE_ORIGINS = ("submitted", "observed")
EXTRA_FORBIDDEN_SUBSTRINGS = ("tenant", "device")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

_PRODUCT_DIR = str(Path(__file__).resolve().parents[1] / "software-product-catalog")
if _PRODUCT_DIR not in sys.path:
    sys.path.insert(0, _PRODUCT_DIR)
import software_product_catalog as product_catalog  # noqa: E402


def find_forbidden_keys(payload: Any) -> list[str]:
    """#668's rule, plus any key containing 'tenant' or 'device'."""
    found = set(product_catalog.find_forbidden_keys(payload))
    stack = [payload]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            found.update(k for k in item if isinstance(k, str) and any(s in k.lower() for s in EXTRA_FORBIDDEN_SUBSTRINGS))
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return sorted(found)


class Refused(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _evidence(items: Any, require_publisher: bool) -> list[dict]:
    if not isinstance(items, list) or not items:
        raise Refused("missing_evidence")
    out = []
    for item in items:
        if not isinstance(item, dict) or not str(item.get("source_id", "")).strip() or not ISO_DT_RE.fullmatch(str(item.get("recorded_at", ""))):
            raise Refused("invalid_evidence_shape")
        out.append({"source_id": item["source_id"], "source_type": str(item.get("source_type", "catalog_entry")), "recorded_at": item["recorded_at"]})
    if require_publisher and not any(e["source_type"] in PUBLISHER_SOURCE_TYPES for e in out):
        raise Refused("publisher_evidence_required")
    return out


def _applicability(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise Refused("invalid_applicability")
    result = {}
    for key in ("versions", "platforms"):
        values = raw.get(key)
        if not isinstance(values, list) or not values or not all(isinstance(v, str) and v.strip() for v in values):
            raise Refused("invalid_applicability")
        result[key] = sorted(set(values))
    return result


def _applies(applicability: dict, version: str, platform: str | None) -> bool:
    versions, platforms = applicability["versions"], applicability["platforms"]
    return ("*" in versions or version in versions) and (platform is None or "*" in platforms or platform in platforms)


@dataclass
class SoftwareEditionsStore:
    """Editions under #668 products, and release variants with three separate qualifiers."""

    products: Any = field(default_factory=lambda: product_catalog.SoftwareProductCatalogStore())
    editions: dict[str, dict[str, Any]] = field(default_factory=dict)
    variants: dict[str, dict[str, Any]] = field(default_factory=dict)

    # -- editions --------------------------------------------------------------------------
    def _names_in_use(self, product_id: str, exclude: str | None = None) -> dict[str, str]:
        return {n["name"].casefold(): e["edition"]["edition_id"] for e in self.editions.values()
                if e["edition"]["product_id"] == product_id and e["edition"]["edition_id"] != exclude
                for n in e["edition"]["names"]}

    def register_edition(self, operation: dict) -> dict:
        product_id = str(operation.get("product_id") or "")
        if product_id not in self.products.products:
            raise Refused("unknown_product")
        slug, name = str(operation.get("edition_slug") or ""), str(operation.get("display_name") or "").strip()
        if not SLUG_RE.fullmatch(slug) or not name:
            raise Refused("invalid_edition_shape")
        effective = operation.get("effective_at")
        if not ISO_DT_RE.fullmatch(str(effective or "")):
            raise Refused("invalid_edition_shape")
        offered = operation.get("license_rights_offered", [])
        if not isinstance(offered, list) or any(r not in LICENSE_RIGHTS for r in offered):
            raise Refused("invalid_license_rights")
        evidence = _evidence(operation.get("evidence"), require_publisher=True)
        applicability = _applicability(operation.get("applicability"))
        edition_id = str(uuid.uuid5(EDITION_NAMESPACE, f"{product_id}\x1f{slug}"))
        if edition_id in self.editions:
            raise Refused("duplicate_edition")
        if name.casefold() in self._names_in_use(product_id):
            raise Refused("name_conflict")
        record = {"contract_version": CONTRACT_VERSION, "collection": COLLECTION, "edition": {
            "edition_id": edition_id, "product_id": product_id, "edition_slug": slug, "current_name": name,
            "names": [{"name": name, "valid_from": effective, "valid_to": None, "evidence": evidence}],
            "applicability": applicability, "license_rights_offered": sorted(set(offered)), "evidence": evidence}}
        self.editions[edition_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": copy.deepcopy(record)}

    def rename_edition(self, operation: dict) -> dict:
        record = self.editions.get(str(operation.get("edition_id") or ""))
        if record is None:
            raise Refused("unknown_edition")
        edition = record["edition"]
        name, effective = str(operation.get("new_name") or "").strip(), operation.get("effective_at")
        if not name or not ISO_DT_RE.fullmatch(str(effective or "")) or effective <= edition["names"][-1]["valid_from"]:
            raise Refused("invalid_rename")
        if name.casefold() in self._names_in_use(edition["product_id"], exclude=edition["edition_id"]):
            raise Refused("name_conflict")
        if name.casefold() == edition["current_name"].casefold():
            raise Refused("invalid_rename")
        evidence = _evidence(operation.get("evidence"), require_publisher=True)
        edition["names"][-1]["valid_to"] = effective
        edition["names"].append({"name": name, "valid_from": effective, "valid_to": None, "evidence": evidence})
        edition["current_name"] = name
        return {"disposition": "accepted", "reason": "ok", "record": copy.deepcopy(record)}

    # -- release variants ----------------------------------------------------------------------
    def _resolve_edition_name(self, product_id: str, value: str) -> tuple[dict | None, str | None]:
        for record in self.editions.values():
            edition = record["edition"]
            if edition["product_id"] != product_id:
                continue
            for entry in edition["names"]:
                if entry["name"].casefold() == value.casefold():
                    return edition, ("current_name" if entry["valid_to"] is None else "former_name")
        return None, None

    def _qualifier(self, axis: str, claims: list[dict], product_id: str, version: str, platform: str | None) -> dict:
        sources = [{k: c[k] for k in ("claim_id", "value", "claim_origin", "source_id", "recorded_at")} for c in claims]
        unknown = {"value": "unknown", "status": "no_claim", "sources": sources}
        evidence = [c for c in claims if c["claim_origin"] in EVIDENCE_ORIGINS]
        if not claims:
            return unknown
        if not evidence:
            return dict(unknown, status="inferred_only")
        if axis != "ui_edition":
            values = sorted({c["value"] for c in evidence})
            if len(values) > 1:
                return dict(unknown, status="conflicting")
            return {"value": values[0], "status": "evidenced", "sources": sources}
        resolved = {}
        for claim in evidence:
            edition, name_status = self._resolve_edition_name(product_id, claim["value"])
            if edition is None:
                return dict(unknown, status="unregistered_name")
            resolved.setdefault(edition["edition_id"], (edition, set()))[1].add(name_status)
        if len(resolved) > 1:
            return dict(unknown, status="conflicting")
        edition, name_statuses = next(iter(resolved.values()))
        if not _applies(edition["applicability"], version, platform):
            return dict(unknown, status="not_applicable")
        return {"value": edition["edition_id"], "status": "evidenced", "edition_slug": edition["edition_slug"],
                "current_name": edition["current_name"], "matched_names": sorted(name_statuses),
                "license_rights_offered": edition["license_rights_offered"], "sources": sources}

    def qualify_release(self, operation: dict) -> dict:
        product_id, version = str(operation.get("product_id") or ""), str(operation.get("version") or "").strip()
        if product_id not in self.products.products:
            raise Refused("unknown_product")
        if not version:
            raise Refused("invalid_release_shape")
        platform = operation.get("platform")
        claims = operation.get("claims")
        if not isinstance(claims, list):
            raise Refused("invalid_release_shape")
        by_axis = {axis: [] for axis in AXES}
        for claim in claims:
            if not isinstance(claim, dict) or claim.get("axis") not in AXES:
                raise Refused("invalid_axis")
            if claim.get("claim_origin") not in CLAIM_ORIGINS:
                raise Refused("invalid_claim_origin")
            if not str(claim.get("claim_id", "")).strip() or not str(claim.get("source_id", "")).strip() \
                    or not ISO_DT_RE.fullmatch(str(claim.get("recorded_at", ""))) or not isinstance(claim.get("value"), str):
                raise Refused("invalid_claim_shape")
            if claim["axis"] == "package_flavor" and claim["value"] not in PACKAGE_FLAVORS:
                raise Refused("invalid_package_flavor")
            if claim["axis"] == "license_rights" and claim["value"] not in LICENSE_RIGHTS:
                raise Refused("invalid_license_rights")
            by_axis[claim["axis"]].append(claim)
        qualifiers = {axis: self._qualifier(axis, by_axis[axis], product_id, version, platform) for axis in AXES}
        edition_q, rights_q = qualifiers["ui_edition"], qualifiers["license_rights"]
        rights_offered = None
        if edition_q["status"] == "evidenced" and rights_q["status"] == "evidenced":
            rights_offered = rights_q["value"] in edition_q["license_rights_offered"]
        variant_id = str(uuid.uuid5(VARIANT_NAMESPACE, "\x1f".join([product_id, version] + [qualifiers[a]["value"] for a in AXES])))
        variant = {"variant_id": variant_id, "product_id": product_id, "version": version, "platform": platform,
                   "qualifiers": qualifiers, "rights_offered_by_edition": rights_offered}
        self.variants.setdefault(variant_id, {"contract_version": CONTRACT_VERSION, "collection": COLLECTION, "variants": []})["variants"].append(variant)
        return {"disposition": "accepted", "reason": "ok", "variant": copy.deepcopy(variant)}

    def compare_variants(self, operation: dict) -> dict:
        a, b = (self.variants.get(str(operation.get(k) or "")) for k in ("variant_a", "variant_b"))
        if a is None or b is None:
            raise Refused("unknown_variant")
        va, vb = a["variants"][0], b["variants"][0]
        differing = [axis for axis in AXES if va["qualifiers"][axis]["value"] != vb["qualifiers"][axis]["value"]]
        unknown = sorted({axis for v in (va, vb) for axis in AXES if v["qualifiers"][axis]["value"] == "unknown"})
        same = va["variant_id"] == vb["variant_id"]
        return {"disposition": "accepted", "reason": "ok", "same_variant": same,
                "same_version": va["version"] == vb["version"] and va["product_id"] == vb["product_id"],
                "differing_axes": differing, "unknown_axes": unknown,
                "consolidation": "same_variant" if same else "not_automatic"}

    def apply(self, operation: dict) -> dict:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}
        op_type = operation.get("operation")
        if op_type in ("register_product", "add_claim"):
            return self.products.apply(operation)
        handlers = {"register_edition": self.register_edition, "rename_edition": self.rename_edition,
                    "qualify_release": self.qualify_release, "compare_variants": self.compare_variants}
        handler = handlers.get(op_type)
        if handler is None:
            return {"disposition": "refused", "reason": "unknown_operation"}
        try:
            return handler(operation)
        except Refused as error:
            return {"disposition": "refused", "reason": error.reason}
