"""Ingest software matching: installation evidence to product/version/platform/package (#902).

Contract: docs/architecture/contracts/e12-10-matching-software.md. Standard library only
(Python 3.12+). Flat module (no ``__init__.py``) so a full-repo pytest run never collides on
a bare ``software`` package name.

Builds on, without changing them:
  - #726 software version matching (packages/uad_software_version_matching): resolve_version
  - #724 software aliases (packages/uad_software_aliases): match_alias
  - #857 canonical normalization: the observation this stage receives

Rules:
1. Unit identifiers stay tenant-side. The catalog query is built from product-class fields
   (title, publisher, ecosystem, version, platform, package id) only; serials, device,
   tenant, installation and user ids never leave the record, and the query is checked with
   #726's forbidden-key scan.
2. A same display name is separated across publishers or ecosystems: an exact
   (publisher, name, ecosystem) match is required; otherwise the alias registry returns
   candidate products with ``conflict: true`` (never an automatic link).
3. flatpak, Debian and Windows records with identical product titles are distinguished by
   their ecosystem/platform qualifier.
4. Aliases and unconfirmed license conclusions are preserved, never forced.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_software_version_matching import SoftwareVersionMatcher  # noqa: E402
from uad_software_version_matching.software_version_matching import find_forbidden_keys  # noqa: E402
from uad_software_aliases import SoftwareAliasRegistry  # noqa: E402

CONTRACT_VERSION = "1.0.0"
INGEST_ALGORITHM_REVISION = "1.0.0"

#: Product-class fields that may be sent to the catalog matcher.
QUERY_FIELDS = ("title", "publisher_id", "ecosystem", "version", "platform", "package_id")

#: Package ecosystem -> #726 version-comparison ecosystem (flatpak is semver-like).
PACKAGE_TO_VERSION_ECOSYSTEM = {
    "flatpak": "semver",
    "deb": "deb",
    "rpm": "rpm",
    "msi": "msi",
    "brew": "brew",
    "macos_bundle": "macos_bundle",
}


class ObservationRefused(ValueError):
    pass


@dataclass(frozen=True)
class SoftwareProduct:
    """Ingest-side view of a catalog product."""

    product_id: str
    name: str
    publisher_id: str
    ecosystem: str
    license_state: str  # confirmed | unconfirmed


class SoftwareIngestMatcher:
    """Wraps #726 + #724 with the ingest rules above."""

    def __init__(
        self,
        versions: SoftwareVersionMatcher,
        aliases: SoftwareAliasRegistry,
        products: dict[str, SoftwareProduct],
    ) -> None:
        self.versions = versions
        self.aliases = aliases
        self.products = products
        self.queries: list[dict] = []

    def catalog_query(self, observation: dict) -> dict:
        """Only allowlisted product-class fields leave the tenant-side record."""
        product = observation.get("product") or {}
        query = {key: product[key] for key in QUERY_FIELDS if product.get(key) is not None}
        return query

    def match(self, observation: dict) -> dict:
        for key in ("tenant_id", "device_id", "observation_id", "observed_at"):
            if not observation.get(key):
                raise ObservationRefused(f"{key} is required on the tenant-side observation")

        query = self.catalog_query(observation)
        self.queries.append(query)
        leaked = find_forbidden_keys(query)
        if leaked:  # cannot happen with the allowlist; checked anyway
            raise ObservationRefused(f"unit identifiers in catalog query: {leaked}")

        product = observation.get("product") or {}
        title = product.get("title")
        publisher_id = product.get("publisher_id")
        ecosystem = product.get("ecosystem")
        version = product.get("version")
        product_id = product.get("product_id")

        matched_product: SoftwareProduct | None = None
        candidates: list[str] = []
        conflict = False
        match_method = None

        if product_id is not None:
            matched_product = self.products.get(product_id)
            if matched_product is None:
                return self._record(observation, None, None, None, [], "product_unknown", None, "product_id_not_found")
            match_method = "exact_product_id"
        elif title is not None and publisher_id is not None and ecosystem is not None:
            exact = [
                p for p in self.products.values()
                if p.name == title and p.publisher_id == publisher_id and p.ecosystem == ecosystem
            ]
            if len(exact) == 1:
                matched_product = exact[0]
                match_method = "exact_publisher_name_ecosystem"
            elif len(exact) > 1:
                candidates = sorted(p.product_id for p in exact)
                conflict = True
                match_method = "shared_display_name"
        if matched_product is None and title is not None:
            alias_result = self.aliases.match_alias(
                {"alias": title, "scope": "product", "ecosystem": ecosystem}
            )
            alias_match = alias_result["match"]
            if alias_match["outcome"] == "matched":
                matched_product = self.products.get(alias_match["product_id"])
                match_method = "alias_exact"
            elif alias_match["outcome"] == "candidates":
                candidates = sorted(alias_match["candidates"])
                conflict = True
                match_method = "alias_conflict"

        version_id = build_id = None
        candidate_builds: list[str] = []
        version_method = None
        version_outcome = None
        if matched_product is not None:
            version_ecosystem = PACKAGE_TO_VERSION_ECOSYSTEM.get(
                matched_product.ecosystem, matched_product.ecosystem
            )
            version_result = self.versions.resolve_version(
                {
                    "observation": {
                        "observed_version": version,
                        "ecosystem": version_ecosystem,
                        "product_id": matched_product.product_id,
                        "evidence": product.get("evidence", []),
                        "build_id": product.get("build_id"),
                    }
                }
            )
            if version_result["disposition"] == "accepted":
                vm = version_result["match"]
                version_id = vm.get("version_id")
                build_id = vm.get("build_id")
                candidate_builds = vm.get("candidate_builds", [])
                version_method = vm.get("method")
                version_outcome = vm.get("outcome")

        return self._record(
            observation,
            matched_product,
            version_id,
            build_id,
            candidate_builds,
            version_outcome,
            version_method,
            match_method,
            conflict,
            candidates,
        )

    def _record(
        self,
        observation,
        product,
        version_id,
        build_id,
        candidate_builds,
        version_outcome,
        version_method,
        match_method,
        conflict,
        candidates,
    ) -> dict:
        unit = dict(observation.get("unit") or {})
        return {
            "tenant_id": observation["tenant_id"],
            "device_id": observation["device_id"],
            "observation_id": observation["observation_id"],
            "unit_identifiers": unit,  # tenant-side only
            "product_id": product.product_id if product else None,
            "version_id": version_id,
            "build_id": build_id,
            "candidate_products": candidates,
            "candidate_builds": candidate_builds,
            "conflict": conflict,
            "license_state": product.license_state if product else None,  # preserved, never forced
            "quality_state": "observed" if product else ("partial" if candidates else "unknown"),
            "match": {
                "method": match_method,
                "version_method": version_method,
                "version_outcome": version_outcome,
                "ingest_algorithm_revision": INGEST_ALGORITHM_REVISION,
                "catalog_algorithm_revision": CONTRACT_VERSION,
            },
        }


def build_from_fixture(fixture: dict) -> SoftwareIngestMatcher:
    versions = SoftwareVersionMatcher()
    for op in fixture.get("version_operations", []):
        result = versions.apply(op)
        if result["disposition"] != "accepted":
            raise ValueError(f"fixture version operation refused: {result}")
    aliases = SoftwareAliasRegistry()
    for op in fixture.get("alias_operations", []):
        result = aliases.apply(op)
        if result["disposition"] != "accepted":
            raise ValueError(f"fixture alias operation refused: {result}")
    products = {
        p["product_id"]: SoftwareProduct(
            p["product_id"], p["name"], p["publisher_id"], p["ecosystem"], p["license_state"]
        )
        for p in fixture.get("products", [])
    }
    return SoftwareIngestMatcher(versions, aliases, products)


def load_fixture(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
