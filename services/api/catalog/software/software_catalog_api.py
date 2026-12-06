"""Read-only software catalog API contract (E13-10).

Serves ``software_catalog`` product, edition, release, package and license
records with evidence. The API is a shared-catalog-plane surface: tenant
agnostic, ``GET`` only, requiring ``catalog:read``. Package identities are
canonical PURLs; ecosystem-specific version syntax is preserved as published;
unknown licenses are explicit flags, never invented expressions; unit,
installation, device and serial data are rejected at load time and never
served.

The catalog dataset is validated with the E02 universal software catalog model
(#241) and the strict PURL parser (#718) so the API cannot drift from the
software catalog schema. Stdlib only.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, unquote

from services.api.architecture.contracts import (
    api_errors,
    boundaries,
    pagination,
    request_context,
)

ROOT = Path(__file__).resolve().parents[4]
_SCHEMA_ROOT = ROOT / "schemas/software-catalog"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {name} from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CATALOG_MODEL = _load_module(
    "uad_e02_software_catalog_model",
    _SCHEMA_ROOT / "universal-software-catalog-model/software_catalog.py",
)
PURL = _load_module("uad_package_purl", _SCHEMA_ROOT / "package-identifiers/purl.py")
VERSIONS = _load_module(
    "uad_package_versions", _SCHEMA_ROOT / "package-identifiers/versions.py"
)
CONTRACT: dict[str, Any] = CATALOG_MODEL.load_contract()

SERVICE = "software_catalog"
API_VERSION = "1.0.0"
BASE_PATH = "/api/v1/software/catalog"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_CURSOR_LENGTH = 1024
MAX_FILTER_LENGTH = 200

ALLOWED_QUERY_KEYS = frozenset(
    {"publisher_id", "purl", "subject_id", "license_status", "limit", "cursor"}
)
TENANT_QUERY_KEYS = frozenset({"tenant_id", "tenant", "tenant_uuid"})
UNIT_QUERY_TOKENS = (
    "serial",
    "device_id",
    "device_uuid",
    "udid",
    "hostname",
    "install",
    "enrollment_id",
    "observation_id",
    "mac_address",
    "raw_value",
    "raw_payload",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "user_id",
)
ECOSYSTEM_FOR_PURL = {
    "deb": "deb",
    "rpm": "rpm",
    "pypi": "pep440",
    "npm": "semver",
    "nuget": "opaque",
    "generic": "opaque",
}
PUBLISHABLE_RIGHTS = frozenset({"cleared", "synthetic"})
LICENSE_STATUSES = frozenset(CONTRACT["license_statuses"])


class CatalogAPIError(ValueError):
    """Raised when a software catalog dataset or request violates the contract."""


class CatalogTenantError(CatalogAPIError):
    """Raised when tenant context reaches the shared catalog plane."""


class CatalogLeakError(CatalogAPIError):
    """Raised when unit, device, installation, tenant or serial data would be served."""


class CatalogRightsError(CatalogAPIError):
    """Raised when evidence rights are explicitly not publishable."""


@dataclass(frozen=True)
class CatalogResponse:
    """One API response: status, headers and a JSON document."""

    http_status: int
    headers: dict[str, str]
    document: dict[str, Any]


@dataclass(frozen=True)
class CatalogResource:
    """One documented read-only resource."""

    name: str
    path: str
    description: str


CATALOG_RESOURCES: tuple[CatalogResource, ...] = (
    CatalogResource("index", BASE_PATH, "Service capabilities and resource list"),
    CatalogResource(
        "products", f"{BASE_PATH}/products", "Paginated software product identities"
    ),
    CatalogResource(
        "product",
        f"{BASE_PATH}/products/{{product_id}}",
        "Product, publisher, editions and release summaries",
    ),
    CatalogResource(
        "releases",
        f"{BASE_PATH}/releases",
        "Paginated release versions across the catalog",
    ),
    CatalogResource(
        "release",
        f"{BASE_PATH}/releases/{{release_id}}",
        "Version, packages, license claims and evidence for one release",
    ),
    CatalogResource(
        "packages",
        f"{BASE_PATH}/packages",
        "Paginated package identities; ?purl= resolves one canonical PURL",
    ),
    CatalogResource(
        "licenses",
        f"{BASE_PATH}/licenses",
        "Paginated license claims with unknown/incompatible flags",
    ),
)


def _iso_date(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


class SoftwareCatalogStore:
    """Validated, read-only in-memory view of one software catalog dataset."""

    def __init__(
        self, dataset: Mapping[str, Any], contract: Mapping[str, Any] | None = None
    ) -> None:
        self.contract = contract or CONTRACT
        self.dataset = json.loads(json.dumps(dict(dataset)))
        errors = CATALOG_MODEL.validate(self.dataset, dict(self.contract))
        if errors:
            raise CatalogAPIError("dataset_invalid: " + "; ".join(errors))
        self._publishers = {
            record["id"]: record for record in self.dataset.get("publishers", [])
        }
        self._products = {
            record["id"]: record for record in self.dataset.get("products", [])
        }
        self._editions = {
            record["id"]: record for record in self.dataset.get("editions", [])
        }
        self._releases = {
            record["id"]: record for record in self.dataset.get("releases", [])
        }
        self._packages = {
            record["id"]: record for record in self.dataset.get("packages", [])
        }
        self._license_claims = {
            record["id"]: record for record in self.dataset.get("license_claims", [])
        }
        for package in self._packages.values():
            self._check_package(package)
        self._editions_by_product: dict[str, list[dict]] = defaultdict(list)
        for edition in self._editions.values():
            self._editions_by_product[edition["product_id"]].append(edition)
        self._releases_by_product: dict[str, list[dict]] = defaultdict(list)
        for release in self._releases.values():
            self._releases_by_product[release["product_id"]].append(release)
        self._packages_by_release: dict[str, list[dict]] = defaultdict(list)
        for package in self._packages.values():
            self._packages_by_release[package["release_id"]].append(package)
        self._claims_by_subject: dict[str, list[dict]] = defaultdict(list)
        for claim in self._license_claims.values():
            self._claims_by_subject[claim["subject_id"]].append(claim)
        replaced = {
            claim.get("supersedes")
            for claim in self._license_claims.values()
            if claim.get("supersedes")
        }
        self._current_claim: dict[str, str | None] = {}
        self._ambiguous_license: set[str] = set()
        current: dict[str, list[str]] = defaultdict(list)
        for claim in self._license_claims.values():
            if claim["id"] not in replaced:
                current[claim["subject_id"]].append(claim["id"])
        for subject_id, claim_ids in current.items():
            self._current_claim[subject_id] = (
                claim_ids[0] if len(claim_ids) == 1 else None
            )
            if len(claim_ids) > 1:
                self._ambiguous_license.add(subject_id)

    def _check_package(self, package: Mapping[str, Any]) -> None:
        purl = package["id"]
        try:
            parsed = PURL.parse_purl(purl)
        except PURL.PurlError as exc:
            raise CatalogAPIError(
                f"package {purl!r} is not a valid PURL: {exc.reason}"
            ) from exc
        if PURL.canonical_purl(purl) != purl:
            raise CatalogAPIError(f"package {purl!r} is not a canonical PURL")
        if parsed["type"] not in self.contract["purl_types"]:
            raise CatalogAPIError(
                f"package {purl!r} has a PURL type outside the contract"
            )
        for key in parsed["qualifiers"]:
            lowered = key.lower()
            if lowered in self.contract["forbidden_fields"] or any(
                token in lowered for token in self.contract["forbidden_substrings"]
            ):
                raise CatalogAPIError(
                    f"forbidden qualifier {key!r} in package {purl!r}"
                )
        release = self._releases.get(package.get("release_id"))
        if release is not None and parsed["version"] != release.get("version_raw"):
            raise CatalogAPIError(
                f"package {purl!r} version differs from its release version"
            )

    def publisher(self, publisher_id: str) -> dict | None:
        return self._publishers.get(publisher_id)

    def product(self, product_id: str) -> dict | None:
        return self._products.get(product_id)

    def products(self) -> list[dict]:
        return [self._products[key] for key in sorted(self._products)]

    def edition(self, edition_id: str) -> dict | None:
        return self._editions.get(edition_id)

    def editions_for(self, product_id: str) -> list[dict]:
        return sorted(
            self._editions_by_product.get(product_id, []),
            key=lambda record: record["id"],
        )

    def release(self, release_id: str) -> dict | None:
        return self._releases.get(release_id)

    def releases(self) -> list[dict]:
        return [self._releases[key] for key in sorted(self._releases)]

    def releases_for(self, product_id: str) -> list[dict]:
        return sorted(
            self._releases_by_product.get(product_id, []),
            key=lambda record: record["id"],
        )

    def package(self, purl: str) -> dict | None:
        return self._packages.get(purl)

    def packages(self) -> list[dict]:
        return [self._packages[key] for key in sorted(self._packages)]

    def packages_for(self, release_id: str) -> list[dict]:
        return sorted(
            self._packages_by_release.get(release_id, []),
            key=lambda record: record["id"],
        )

    def license_claim(self, claim_id: str) -> dict | None:
        return self._license_claims.get(claim_id)

    def license_claims(self) -> list[dict]:
        return [self._license_claims[key] for key in sorted(self._license_claims)]

    def claims_for(self, subject_id: str) -> list[dict]:
        return sorted(
            self._claims_by_subject.get(subject_id, []), key=lambda record: record["id"]
        )

    def current_claim(self, subject_id: str) -> str | None:
        return self._current_claim.get(subject_id)

    def has_ambiguous_license(self, subject_id: str) -> bool:
        return subject_id in self._ambiguous_license


def _headers(request_id: str, content_type: str) -> dict[str, str]:
    return {"X-Request-Id": request_id, "Content-Type": content_type}


def _problem(request_id: str, code: str) -> CatalogResponse:
    spec = api_errors.ERROR_CATALOG[code]
    return CatalogResponse(
        http_status=spec.http_status,
        headers=_headers(request_id, api_errors.PROBLEM_MEDIA_TYPE),
        document=api_errors.build_problem_document(request_id=request_id, code=code),
    )


def _ok(request_id: str, document: Mapping[str, Any]) -> CatalogResponse:
    return CatalogResponse(
        http_status=200,
        headers=_headers(request_id, "application/json"),
        document=dict(document),
    )


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise CatalogAPIError("path_invalid")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise CatalogAPIError("path_invalid")
    return path.rstrip("/") or "/"


def _parse_query(query: Any) -> dict[str, str]:
    if query is None:
        return {}
    if isinstance(query, Mapping):
        pairs = list(query.items())
    elif isinstance(query, str):
        text = query[1:] if query.startswith("?") else query
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    else:
        raise CatalogAPIError("query_invalid")
    params: dict[str, str] = {}
    for key, value in pairs:
        if not isinstance(key, str) or not isinstance(value, str):
            raise CatalogAPIError("query_invalid")
        if key in params:
            raise CatalogAPIError(f"duplicate query parameter {key!r}")
        params[key] = value
    return params


def _validate_query(
    params: Mapping[str, str], contract: Mapping[str, Any]
) -> dict[str, Any]:
    validated: dict[str, Any] = {}
    for key, value in params.items():
        lowered = key.lower()
        if lowered in TENANT_QUERY_KEYS:
            raise CatalogTenantError(
                "tenant context is not accepted on catalog endpoints"
            )
        if any(token in lowered for token in UNIT_QUERY_TOKENS):
            raise CatalogAPIError(
                f"unit parameter {key!r} is not accepted on catalog endpoints"
            )
        if key not in ALLOWED_QUERY_KEYS:
            raise CatalogAPIError(f"unknown query parameter {key!r}")
    if "publisher_id" in params:
        value = params["publisher_id"]
        if not value.startswith("uad-sw-pub:") or len(value) > MAX_FILTER_LENGTH:
            raise CatalogAPIError("publisher_id is invalid")
        validated["publisher_id"] = value
    if "purl" in params:
        value = params["purl"]
        if len(value) > MAX_FILTER_LENGTH * 5:
            raise CatalogAPIError("purl is too long")
        try:
            PURL.parse_purl(value)
        except PURL.PurlError as exc:
            raise CatalogAPIError(f"purl is invalid: {exc.reason}") from exc
        if PURL.canonical_purl(value) != value:
            raise CatalogAPIError("purl must be canonical")
        if CATALOG_MODEL.canonical_purl(value) != value:
            raise CatalogAPIError("purl must be canonical for the catalog model")
        validated["purl"] = value
    if "subject_id" in params:
        value = params["subject_id"]
        if not value or len(value) > MAX_FILTER_LENGTH * 3:
            raise CatalogAPIError("subject_id is invalid")
        validated["subject_id"] = value
    if "license_status" in params:
        if params["license_status"] not in LICENSE_STATUSES:
            raise CatalogAPIError("license_status is not in the contract")
        validated["license_status"] = params["license_status"]
    if "limit" in params:
        if not params["limit"].isdigit():
            raise CatalogAPIError("limit must be an integer")
        limit = int(params["limit"])
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise CatalogAPIError(f"limit must be 1..{MAX_PAGE_LIMIT}")
        validated["limit"] = limit
    if "cursor" in params:
        cursor = params["cursor"]
        if not cursor or len(cursor) > MAX_CURSOR_LENGTH:
            raise CatalogAPIError("cursor is invalid")
        validated["cursor"] = cursor
    return validated


def _evidence(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    edges = []
    for item in record.get("evidence", []):
        rights = item.get("rights", "unknown")
        if rights not in PUBLISHABLE_RIGHTS and rights != "unknown":
            raise CatalogRightsError(f"evidence rights are not publishable: {rights!r}")
        edges.append(
            {
                "kind": item.get("kind"),
                "source": item.get("source"),
                "locator": item.get("locator"),
                "terms": item.get("terms"),
                "rights": rights,
                "rights_verified": rights in PUBLISHABLE_RIGHTS,
                "retrieved_at": item.get("retrieved_at"),
            }
        )
    if not edges:
        raise CatalogRightsError("every served record needs at least one evidence edge")
    return edges


def _identity(record: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {name: record.get(name) for name in fields}


def _license_flags(status: str, redistribution: str) -> dict[str, bool]:
    return {
        "license_unknown": status != "resolved",
        "license_incompatible": status == "conflicting"
        or redistribution == "blocked_until_reviewed",
        "redistribution_blocked": redistribution == "blocked_until_reviewed",
    }


def _license_view(claim: Mapping[str, Any], current: bool) -> dict[str, Any]:
    flags = _license_flags(claim["status"], claim["redistribution"])
    return {
        **_identity(
            claim,
            (
                "id",
                "subject_id",
                "status",
                "spdx_expression",
                "redistribution",
                "effective_from",
                "supersedes",
            ),
        ),
        "current": current,
        "flags": flags,
        "evidence": _evidence(claim),
    }


def _package_view(
    store: SoftwareCatalogStore, package: Mapping[str, Any]
) -> dict[str, Any]:
    parsed = PURL.parse_purl(package["id"])
    ecosystem = ECOSYSTEM_FOR_PURL.get(parsed["type"], "opaque")
    version_raw = parsed["version"]
    if ecosystem == "opaque":
        observed = "opaque"
    else:
        observed = VERSIONS.version_state(ecosystem, version_raw)
    release = store.release(package["release_id"]) or {}
    declared = release.get("version_state")
    return {
        "record_kind": "package_identity",
        **_identity(package, ("id", "release_id", "os", "arch")),
        "purl": {
            "raw": parsed["purl_raw"],
            "canonical": PURL.canonical_purl(package["id"]),
            "type": parsed["type"],
            "namespace": parsed["namespace"],
            "name": parsed["name"],
            "version": parsed["version"],
            "qualifiers": parsed["qualifiers"],
            "subpath": parsed["subpath"],
        },
        "version_raw": version_raw,
        "ecosystem": ecosystem,
        "version_state_observed": observed,
        "version_state_declared": declared,
        "version_state_conflict": declared is not None and observed != declared,
        "evidence": _evidence(package),
    }


def _release_summary(
    store: SoftwareCatalogStore, release: Mapping[str, Any]
) -> dict[str, Any]:
    return {
        **_identity(
            release,
            (
                "id",
                "product_id",
                "edition_id",
                "version_raw",
                "version_scheme",
                "version_state",
                "effective_from",
            ),
        ),
        "release_date_status": "known"
        if _iso_date(release.get("effective_from"))
        else "unknown",
        "package_count": len(store.packages_for(release["id"])),
        "license_claim_count": len(store.claims_for(release["id"])),
    }


def _product_summary(
    store: SoftwareCatalogStore, product: Mapping[str, Any]
) -> dict[str, Any]:
    publisher = store.publisher(product["publisher_id"])
    releases = store.releases_for(product["id"])
    packages = sum(len(store.packages_for(release["id"])) for release in releases)
    return {
        "id": product["id"],
        "publisher_id": product["publisher_id"],
        "publisher_name": publisher["name"] if publisher else None,
        "name": product["name"],
        "release_count": len(releases),
        "package_count": packages,
        "license_unknown_count": sum(
            1
            for release in releases
            for claim in store.claims_for(release["id"])
            if claim["status"] != "resolved"
        ),
    }


def _product_detail(store: SoftwareCatalogStore, product_id: str) -> dict[str, Any]:
    product = store.product(product_id)
    publisher = store.publisher(product["publisher_id"])
    return {
        "record_kind": "catalog_product",
        "product": {
            **_identity(product, ("id", "publisher_id", "name")),
            "publisher_name": publisher["name"] if publisher else None,
            "evidence": _evidence(product),
        },
        "editions": [
            {
                **_identity(edition, ("id", "product_id", "name")),
                "evidence": _evidence(edition),
            }
            for edition in store.editions_for(product_id)
        ],
        "releases": [
            _release_summary(store, release)
            for release in store.releases_for(product_id)
        ],
    }


def _release_detail(store: SoftwareCatalogStore, release_id: str) -> dict[str, Any]:
    release = store.release(release_id)
    product = store.product(release["product_id"])
    packages = store.packages_for(release_id)
    subjects = {release_id} | {package["id"] for package in packages}
    claims = [
        claim for subject in sorted(subjects) for claim in store.claims_for(subject)
    ]
    current = store.current_claim(release_id)
    views = [
        _license_view(claim, claim["id"] == store.current_claim(claim["subject_id"]))
        for claim in claims
    ]
    return {
        "record_kind": "catalog_release",
        "release": {
            **_release_summary(store, release),
            "product": {
                "id": product["id"],
                "name": product["name"],
                "publisher_id": product["publisher_id"],
            },
            "evidence": _evidence(release),
        },
        "packages": [_package_view(store, package) for package in packages],
        "license_claims": views,
        "license_summary": {
            "current_claim_id": current,
            "ambiguous": store.has_ambiguous_license(release_id),
            "unknown": any(view["flags"]["license_unknown"] for view in views),
            "incompatible": any(
                view["flags"]["license_incompatible"] for view in views
            ),
        },
    }


def assert_no_unit_data(
    document: Any, contract: Mapping[str, Any] | None = None
) -> None:
    """Reject unit, device, installation, tenant or serial fields at any depth.

    Reuses the E02 software catalog model's leak predicate so the API and the
    catalog schema cannot diverge.
    """
    contract = contract or CONTRACT
    leaks = list(CATALOG_MODEL._leaks(document, "$", dict(contract)))
    if leaks:
        raise CatalogLeakError("; ".join(leaks))


def _collection(
    items: list[dict[str, Any]],
    *,
    binding: str,
    cursor: str | None,
    limit: int,
    secret: bytes,
    now: int,
) -> dict[str, Any]:
    start = 0
    if cursor is not None:
        position = pagination.decode_cursor(
            cursor, secret, resource=binding, tenant_id=None, now=now
        )
        ids = [item["id"] for item in items]
        if position.last_key not in ids:
            raise api_errors.ContractValidationError(
                "UAD_REQ_INVALID_CURSOR", "cursor position is no longer present"
            )
        start = ids.index(position.last_key) + 1
    page = items[start : start + limit]
    next_cursor = None
    if page and start + limit < len(items):
        next_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=binding,
                tenant_id=None,
                last_key=page[-1]["id"],
                direction="next",
                issued_at=now,
            ),
            secret,
        )
    return pagination.Page(
        cursor=cursor, next_cursor=next_cursor, items=tuple(page)
    ).to_dict()


def _filter_binding(filters: Mapping[str, Any]) -> str:
    if not filters:
        return ""
    return ":" + "&".join(f"{key}={filters[key]}" for key in sorted(filters))


def serve(
    store: SoftwareCatalogStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal_kind: boundaries.PrincipalKind,
    scopes: frozenset[str] | set[str],
    secret: bytes,
    query: Any = None,
    now: int = 0,
    principal_tenant_id: str | None = None,
) -> CatalogResponse:
    """Serve one read-only software catalog request with authorization and leak guards."""
    if not isinstance(context, request_context.RequestContext):
        raise CatalogAPIError("context must be a RequestContext")
    request_id = context.request_id
    if (
        context.plane is not request_context.Plane.SHARED_CATALOG
        or context.tenant_id is not None
    ):
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    try:
        params = _validate_query(_parse_query(query), store.contract)
    except CatalogTenantError:
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    except CatalogAPIError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")

    decision = boundaries.authorize(
        principal_kind=principal_kind,
        scopes=scopes,
        method=method,
        path=BASE_PATH,
        principal_tenant_id=principal_tenant_id,
        context_tenant_id=None,
    )
    if not decision.allowed:
        return _problem(request_id, decision.code or "UAD_AUTH_FORBIDDEN")

    try:
        normalized = _normalize_path(path)
    except CatalogAPIError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")

    try:
        document = _dispatch(store, normalized, params=params, secret=secret, now=now)
    except KeyError:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    except api_errors.ContractValidationError:
        return _problem(request_id, "UAD_REQ_INVALID_CURSOR")
    except CatalogRightsError:
        return _problem(request_id, "UAD_INTERNAL")
    try:
        assert_no_unit_data(document, store.contract)
    except CatalogLeakError:
        return _problem(request_id, "UAD_INTERNAL")
    return _ok(request_id, document)


def _ensure_params(params: Mapping[str, Any], allowed: frozenset[str]) -> None:
    extra = set(params) - allowed
    if extra:
        raise CatalogAPIError(f"query parameters are not allowed here: {sorted(extra)}")


def _dispatch(
    store: SoftwareCatalogStore,
    path: str,
    *,
    params: Mapping[str, Any],
    secret: bytes,
    now: int,
) -> dict[str, Any]:
    prefix = BASE_PATH + "/"
    if path == BASE_PATH:
        _ensure_params(params, frozenset())
        return {
            "service": SERVICE,
            "api_version": API_VERSION,
            "contract": store.contract["contract"],
            "contract_version": store.contract["version"],
            "collection": "software_catalog",
            "plane": request_context.Plane.SHARED_CATALOG.value,
            "read_only": True,
            "resources": [
                {
                    "name": resource.name,
                    "path": resource.path,
                    "description": resource.description,
                }
                for resource in CATALOG_RESOURCES
            ],
            "pagination": {
                "default_limit": DEFAULT_PAGE_LIMIT,
                "max_limit": MAX_PAGE_LIMIT,
                "cursor": "opaque signed keyset cursor",
            },
            "package_identity": {
                "canonical": "PURL",
                "spec_pin": PURL.PURL_SPEC_PIN,
            },
            "version_semantics": {
                "schemes": store.contract["version_schemes"],
                "states": store.contract["version_states"],
                "raw_always_preserved": True,
            },
            "license_flags": {
                "unknown": "status != resolved",
                "incompatible": "status == conflicting or redistribution == blocked_until_reviewed",
                "note": "compatibility metadata only; not a legal determination",
            },
            "unknown_fields": "explicit: unknown license and release date are null with flags, never invented",
            "unit_data": "denied",
        }
    if path == prefix + "products":
        _ensure_params(params, frozenset({"publisher_id", "limit", "cursor"}))
        filters = {key: params[key] for key in ("publisher_id",) if key in params}
        products = [
            product
            for product in store.products()
            if all(product.get(key) == value for key, value in filters.items())
        ]
        items = [_product_summary(store, product) for product in products]
        return _collection(
            items,
            binding="products" + _filter_binding(filters),
            cursor=params.get("cursor"),
            limit=params.get("limit", DEFAULT_PAGE_LIMIT),
            secret=secret,
            now=now,
        )
    if path.startswith(prefix + "products/"):
        _ensure_params(params, frozenset())
        product_id = unquote(path[len(prefix + "products/") :])
        if store.product(product_id) is None:
            raise KeyError(product_id)
        return _product_detail(store, product_id)
    if path == prefix + "releases":
        _ensure_params(params, frozenset({"limit", "cursor"}))
        items = [_release_summary(store, release) for release in store.releases()]
        return _collection(
            items,
            binding="releases",
            cursor=params.get("cursor"),
            limit=params.get("limit", DEFAULT_PAGE_LIMIT),
            secret=secret,
            now=now,
        )
    if path.startswith(prefix + "releases/"):
        _ensure_params(params, frozenset())
        release_id = unquote(path[len(prefix + "releases/") :])
        if store.release(release_id) is None:
            raise KeyError(release_id)
        return _release_detail(store, release_id)
    if path == prefix + "packages":
        _ensure_params(params, frozenset({"purl", "limit", "cursor"}))
        if "purl" in params:
            package = store.package(params["purl"])
            if package is None:
                raise KeyError(params["purl"])
            return _package_view(store, package)
        items = [_package_view(store, package) for package in store.packages()]
        return _collection(
            items,
            binding="packages",
            cursor=params.get("cursor"),
            limit=params.get("limit", DEFAULT_PAGE_LIMIT),
            secret=secret,
            now=now,
        )
    if path == prefix + "licenses":
        _ensure_params(
            params, frozenset({"subject_id", "license_status", "limit", "cursor"})
        )
        filters = {
            key: params[key]
            for key in ("subject_id", "license_status")
            if key in params
        }
        claims = [
            claim
            for claim in store.license_claims()
            if all(
                claim.get({"license_status": "status"}.get(key, key)) == value
                for key, value in filters.items()
            )
        ]
        items = [
            _license_view(
                claim, claim["id"] == store.current_claim(claim["subject_id"])
            )
            for claim in claims
        ]
        return _collection(
            items,
            binding="licenses" + _filter_binding(filters),
            cursor=params.get("cursor"),
            limit=params.get("limit", DEFAULT_PAGE_LIMIT),
            secret=secret,
            now=now,
        )
    raise KeyError(path)


def render_resource_table() -> str:
    """Render the documented resources as Markdown."""
    lines = ["| resource | path | description |", "|---|---|---|"]
    for resource in CATALOG_RESOURCES:
        lines.append(
            f"| `{resource.name}` | `{resource.path}` | {resource.description} |"
        )
    return "\n".join(lines)


def render_request_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture request cases as Markdown."""
    lines = ["| case | method | path | expected |", "|---|---|---|---|"]
    for case in fixture["requests"]:
        expected = case["expected"]
        outcome = str(expected["http_status"])
        if expected.get("code"):
            outcome += f" {expected['code']}"
        lines.append(
            f"| `{case['id']}` | {case['method']} | `{case['path']}` | {outcome} |"
        )
    return "\n".join(lines)


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read the synthetic API fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CatalogAPIError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CatalogAPIError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise CatalogAPIError("fixture must be a synthetic object")
    return document
