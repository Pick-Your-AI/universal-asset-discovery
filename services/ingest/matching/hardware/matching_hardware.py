"""Ingest hardware matching: physical observations to product/revision candidates only (UAD-E12-WP09-T01, #901).

Contract: docs/architecture/contracts/e12-09-matching-hardware.md. Standard library only (Python 3.12+).
Builds on, without changing them:
  - #600 hardware catalog matching (packages/uad_hardware_catalog_matching/): the ranked,
    read-only matcher (exact identifiers, bounded aliases, name never resolves)
  - #597 hardware aliases (schemas/hardware-catalog/hardware-aliases/), through #600
  - #857 canonical normalization: the observation this stage receives
  - #1014 user_data.observations: the columns written (catalog_id, match_confidence,
    quality_state, quality_reasons)

Rules:
1. Unit identifiers stay tenant-side. The query sent to the catalog matcher is built from
   an allowlist of product-class fields (PCI, USB, SMBIOS manufacturer and product, a model
   name); serials, device and tenant ids, MAC addresses, host names and asset tags never
   leave the tenant-side record. The query is checked with #600's forbidden-key scan, and
   its string values are checked against the observation's own unit identifier values: a
   query carrying one is never sent (``unit_identifier_in_product_field``). Alias validity
   is evaluated at the observation's ``observed_at``. The catalog is only read.
2. A catalog entry is a product revision. Revisions of one product that share every
   documented identifier are separated only by an exact board revision from the
   observation. Without one, or when it matches no revision, or several, the observation
   stays unmatched (catalog_id NULL) with the reason, and every revision stays a separate
   candidate: revisions are never merged into a product match.
3. Anything short of one confirmed revision is unmatched with a reason: unconfirmed
   revision, board revision mismatch, shared identifier across products, alias collision,
   name only, an alias that names only a manufacturer or family (incomplete vendor
   alias), an expired alias, an SMBIOS placeholder, or no candidate. Nothing is invented.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_hardware_catalog_matching.hardware_catalog_matching import (  # noqa: E402
    ALGORITHM_REVISION as CATALOG_ALGORITHM_REVISION,
    HardwareCatalogMatcher,
    find_forbidden_keys,
)
from hardware_aliases import normalize_form  # noqa: E402  (on sys.path through #600)

CONTRACT_VERSION = "1.0.0"
INGEST_ALGORITHM_REVISION = "1.0.0"
#: Product-class fields that may be sent to the catalog matcher; everything else stays tenant-side.
QUERY_FIELDS = {"pci": ("vendor_id", "device_id", "subsystem_vendor", "subsystem_device"),
                "usb": ("vendor_id", "product_id"),
                "smbios": ("manufacturer", "product")}
QUALITY_MATCHED = "observed"
QUALITY_CANDIDATES = "partial"     # candidates exist, none resolved
QUALITY_NONE = "unknown"           # no usable candidate


class ObservationRefused(ValueError):
    pass


@dataclass(frozen=True)
class Revision:
    """Ingest-side view of a catalog revision: its product and board revision."""
    model_id: str
    product_id: str
    product_name: str
    board_revision: str | None


def normalize_revision(value):
    """Board revisions compare after whitespace collapse only: "1.0" != "rev 1.0" != "1.00"."""
    return None if value is None else normalize_form(str(value))


class HardwareIngestMatcher:
    """Wraps a read-only #600 matcher with the ingest rules above."""

    def __init__(self, catalog: HardwareCatalogMatcher, revisions: dict[str, Revision]):
        self.catalog = catalog
        self.revisions = revisions
        self.queries: list[dict] = []      # every payload sent to the catalog (for evidence)
        self._n = 0

    # -- tenant-side split ------------------------------------------------------------------
    def catalog_query(self, observation):
        """Only allowlisted product-class fields, under an opaque query id."""
        product = observation.get("product") or {}
        self._n += 1
        query = {"observation_id": f"query-{self._n}"}
        for field, keys in QUERY_FIELDS.items():
            if isinstance(product.get(field), dict):
                picked = {k: product[field][k] for k in keys if product[field].get(k) is not None}
                if picked:
                    query[field] = picked
        if isinstance(product.get("name"), str):
            query["name"] = product["name"]
        # Alias validity is evaluated at the observation's own observed time, never at a
        # caller-supplied "now".
        query["now"] = observation["observed_at"]
        leaked = find_forbidden_keys(query)
        if leaked:     # cannot happen with the allowlist; checked anyway
            raise ObservationRefused(f"unit identifiers in catalog query: {leaked}")
        return query

    # -- matching -----------------------------------------------------------------------------
    @staticmethod
    def unit_values_in(query, observation):
        """Unit identifier values (and tenant, device, observation ids) found inside the
        query's string values: keys alone are not enough, a host name can be typed into a
        product name."""
        secrets_of_unit = [str(v).casefold() for v in (observation.get("unit") or {}).values() if v not in (None, "")]
        secrets_of_unit += [str(observation[k]).casefold() for k in ("tenant_id", "device_id", "observation_id")]
        def strings(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key not in ("observation_id", "now"):
                        yield from strings(child)
            elif isinstance(value, str):
                yield value.casefold()
        return sorted({u for text in strings(query) for u in secrets_of_unit if len(u) >= 4 and u in text})

    def _ask(self, query):
        self.queries.append(query)
        return self.catalog.apply({"operation": "resolve_observation", "target_collection": "hardware_catalog",
                                   "observation": query})

    def match(self, observation) -> dict:
        for key in ("tenant_id", "device_id", "observation_id", "observed_at"):
            if not observation.get(key):
                raise ObservationRefused(f"{key} is required on the tenant-side observation")
        query = self.catalog_query(observation)
        if self.unit_values_in(query, observation):      # never sent
            return self._record(observation, None, "unit_identifier_in_product_field", [], None)
        result = self._ask(query)
        if result["disposition"] != "accepted":
            return self._record(observation, None, "catalog_refused", [], None, result["reason"])
        catalog_match = result["match"]
        board = normalize_revision(((observation.get("product") or {}).get("smbios") or {}).get("board_revision"))
        outcome, method, candidates = catalog_match["outcome"], catalog_match["method"], catalog_match["candidates"]

        if outcome == "resolved":
            return self._one(observation, candidates[0], board, method, catalog_match)
        if outcome == "ambiguous" and method == "shared_identifier":
            if any(c not in self.revisions for c in candidates):
                return self._record(observation, None, "revision_unknown", candidates, catalog_match)
            products = {self.revisions[c].product_id for c in candidates}
            if len(products) != 1:
                reason = "identifiers_disagree" if self._identifiers_disagree(query) else "shared_identifier_across_products"
                return self._record(observation, None, reason, candidates, catalog_match)
            if board is None:
                return self._record(observation, None, "ambiguous_revision", candidates, catalog_match)
            chosen = [c for c in candidates if normalize_revision(self.revisions[c].board_revision) == board]
            if not chosen:
                return self._record(observation, None, "board_revision_not_in_catalog", candidates, catalog_match)
            if len(chosen) > 1:
                return self._record(observation, None, "ambiguous_revision", chosen, catalog_match)
            return self._one(observation, chosen[0], board, "identifier_exact+board_revision", catalog_match)
        if outcome == "ambiguous":
            return self._record(observation, None, method, candidates, catalog_match)
        if outcome == "needs_review":
            return self._record(observation, None, "name_only_needs_review", candidates, catalog_match)
        if outcome == "unmatched_placeholder":
            return self._record(observation, None, "smbios_placeholder", [], catalog_match)
        return self._record(observation, None, self._no_candidate_reason(query), [], catalog_match)

    def _identifiers_disagree(self, query):
        """True when the observation's identifiers, asked one at a time, point at disjoint models."""
        kinds = [k for k in QUERY_FIELDS if k in query]
        if len(kinds) < 2:
            return False
        sets = []
        for kind in kinds:
            single = {"observation_id": query["observation_id"] + f"-{kind}", kind: query[kind], "now": query["now"]}
            sets.append(set(self._ask(single)["match"]["candidates"]))
        return all(a.isdisjoint(b) for i, a in enumerate(sets) for b in sets[i + 1:])

    def _one(self, observation, model_id, board, method, catalog_match):
        if model_id not in self.revisions:
            return self._record(observation, None, "revision_unknown", [model_id], catalog_match)
        if self.catalog.models[model_id]["revision_status"] != "confirmed":
            return self._record(observation, None, "revision_unconfirmed", [model_id], catalog_match)
        revision = self.revisions.get(model_id)
        catalog_board = normalize_revision(revision.board_revision) if revision else None
        if board is not None and catalog_board is not None and board != catalog_board:
            return self._record(observation, None, "board_revision_mismatch", [model_id], catalog_match)
        confidence = catalog_match["confidence"] if catalog_match["confidence"] is not None else 1.0
        return self._record(observation, model_id, None, [model_id], catalog_match, method=method, confidence=confidence)

    def _no_candidate_reason(self, query):
        name = query.get("name")
        if not name:
            return "no_candidate"
        lookup = self.catalog.alias_store.lookup(name, now=str(query.get("now") or ""))
        if lookup.disposition == "resolved" and lookup.candidates[0].target_entity_type in ("manufacturer", "family"):
            return "alias_not_specific_to_model"
        if lookup.disposition == "expired":
            return "alias_expired"
        return "no_candidate"

    def _record(self, observation, model_id, reason, candidates, catalog_match, detail=None, *, method=None,
                confidence=None):
        """The tenant-side match: the user_data.observations columns plus explanation."""
        product_ids = sorted({self.revisions[c].product_id for c in candidates if c in self.revisions})
        unit = dict(observation.get("unit") or {})              # every unit identifier, kept as received
        return {
            "tenant_id": observation["tenant_id"], "device_id": observation["device_id"],
            "observation_id": observation["observation_id"],
            "unit_identifiers": unit,                           # tenant-side only
            "catalog_id": model_id,
            "match_confidence": confidence if model_id else None,
            "quality_state": QUALITY_MATCHED if model_id else (QUALITY_CANDIDATES if candidates else QUALITY_NONE),
            "quality_reasons": [] if model_id else [reason],
            "match": {"method": method or (catalog_match or {}).get("method"),
                      "unmatched_reason": reason, "candidates": sorted(candidates),
                      "candidate_products": product_ids,
                      "catalog_explanation": (catalog_match or {}).get("explanation", detail),
                      "catalog_algorithm_revision": CATALOG_ALGORITHM_REVISION,
                      "ingest_algorithm_revision": INGEST_ALGORITHM_REVISION},
        }


def build_from_fixture(fixture: dict) -> HardwareIngestMatcher:
    catalog = HardwareCatalogMatcher()
    for op in fixture["catalog_operations"]:
        result = catalog.apply(op)
        if result["disposition"] != "accepted":
            raise ValueError(f"fixture catalog operation refused: {result}")
    revisions = {r["model_id"]: Revision(r["model_id"], r["product_id"], r["product_name"], r["board_revision"])
                 for r in fixture["revisions"]}
    return HardwareIngestMatcher(catalog, revisions)


def load_fixture(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
