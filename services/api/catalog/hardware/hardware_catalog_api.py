"""Read-only hardware catalog API contract (E13-09).

Serves ``hardware_catalog`` product and revision identities with traceable
specification evidence edges. The API is a shared-catalog-plane surface: it is
tenant-agnostic, rejects tenant context, requires ``catalog:read`` and supports
only ``GET``. Cursor pagination uses the E13-01 opaque signed cursor; unit,
device, tenant and serial data are rejected at load time and never served.

The catalog dataset is validated with the E02 universal hardware catalog model
(#239) so the API cannot drift from the catalog schema. Stdlib only.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, quote, unquote

from services.api.architecture.contracts import (
    api_errors,
    boundaries,
    pagination,
    request_context,
)

ROOT = Path(__file__).resolve().parents[4]
_MODEL_PATH = (
    ROOT
    / "schemas/hardware-catalog/universal-hardware-catalog-model/hardware_catalog.py"
)


def _load_catalog_model():
    spec = importlib.util.spec_from_file_location(
        "uad_e02_hardware_catalog_model", _MODEL_PATH
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load the hardware catalog model from {_MODEL_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CATALOG_MODEL = _load_catalog_model()
CONTRACT: dict[str, Any] = CATALOG_MODEL.load_contract()

SERVICE = "hardware_catalog"
API_VERSION = "1.0.0"
BASE_PATH = "/api/v1/hardware/catalog"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_CURSOR_LENGTH = 1024
MAX_FILTER_LENGTH = 200

ALLOWED_QUERY_KEYS = frozenset(
    {"vendor_id", "category", "namespace", "value", "limit", "cursor"}
)
TENANT_QUERY_KEYS = frozenset({"tenant_id", "tenant", "tenant_uuid"})
UNIT_QUERY_TOKENS = (
    "serial",
    "device_id",
    "device_uuid",
    "udid",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
)


class CatalogAPIError(ValueError):
    """Raised when a catalog dataset or request violates the contract."""


class CatalogTenantError(CatalogAPIError):
    """Raised when tenant context reaches the shared catalog plane."""


class CatalogLeakError(CatalogAPIError):
    """Raised when unit, device, tenant or serial data would be served."""


class CatalogRightsError(CatalogAPIError):
    """Raised when evidence is not rights-cleared for publication."""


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
        "products", f"{BASE_PATH}/products", "Paginated product identities"
    ),
    CatalogResource(
        "product",
        f"{BASE_PATH}/products/{{product_id}}",
        "Product identity, aliases, revisions and specifications",
    ),
    CatalogResource(
        "revisions", f"{BASE_PATH}/revisions", "Paginated revision identities"
    ),
    CatalogResource(
        "revision",
        f"{BASE_PATH}/revisions/{{revision_id}}",
        "Revision identity and traceable specification edges",
    ),
    CatalogResource(
        "identifiers",
        f"{BASE_PATH}/identifiers",
        "Resolve a governed identifier to its subject",
    ),
)


class HardwareCatalogStore:
    """Validated, read-only in-memory view of one hardware catalog dataset."""

    def __init__(
        self, dataset: Mapping[str, Any], contract: Mapping[str, Any] | None = None
    ) -> None:
        self.contract = contract or CONTRACT
        errors = CATALOG_MODEL.validate(dict(dataset), dict(self.contract))
        if errors:
            raise CatalogAPIError("dataset_invalid: " + "; ".join(errors))
        self._vendors = {record["id"]: record for record in dataset.get("vendors", [])}
        self._products = {
            record["id"]: record for record in dataset.get("products", [])
        }
        self._revisions = {
            record["id"]: record for record in dataset.get("revisions", [])
        }
        self._identifiers = {
            (record["namespace"], record["value"]): record
            for record in dataset.get("identifiers", [])
        }
        self._aliases: dict[str, list[dict]] = defaultdict(list)
        for record in dataset.get("aliases", []):
            self._aliases[record["product_id"]].append(record)
        self._identifiers_by_subject: dict[str, list[dict]] = defaultdict(list)
        for record in dataset.get("identifiers", []):
            self._identifiers_by_subject[record["subject_id"]].append(record)
        self._specs_by_subject: dict[str, list[dict]] = defaultdict(list)
        for record in dataset.get("specifications", []):
            self._specs_by_subject[record["subject_id"]].append(record)
        self._revisions_by_product: dict[str, list[dict]] = defaultdict(list)
        for record in dataset.get("revisions", []):
            self._revisions_by_product[record["product_id"]].append(record)

    def product(self, product_id: str) -> dict | None:
        return self._products.get(product_id)

    def products(self) -> list[dict]:
        return [self._products[key] for key in sorted(self._products)]

    def revision(self, revision_id: str) -> dict | None:
        return self._revisions.get(revision_id)

    def revisions(self) -> list[dict]:
        return [self._revisions[key] for key in sorted(self._revisions)]

    def revisions_for(self, product_id: str) -> list[dict]:
        return sorted(
            self._revisions_by_product.get(product_id, []),
            key=lambda record: record["id"],
        )

    def vendor(self, vendor_id: str) -> dict | None:
        return self._vendors.get(vendor_id)

    def aliases_for(self, product_id: str) -> list[dict]:
        return sorted(
            self._aliases.get(product_id, []), key=lambda record: record["id"]
        )

    def identifiers_for(self, subject_id: str) -> list[dict]:
        return sorted(
            self._identifiers_by_subject.get(subject_id, []),
            key=lambda record: record["id"],
        )

    def specifications_for(self, subject_id: str) -> list[dict]:
        return sorted(
            self._specs_by_subject.get(subject_id, []),
            key=lambda record: record["name"],
        )

    def identifier(self, namespace: str, value: str) -> dict | None:
        return self._identifiers.get((namespace, value))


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
    if "vendor_id" in params:
        value = params["vendor_id"]
        if not value.startswith("uad-hw-ven:") or len(value) > MAX_FILTER_LENGTH:
            raise CatalogAPIError("vendor_id is invalid")
        validated["vendor_id"] = value
    if "category" in params:
        if params["category"] not in contract["categories"]:
            raise CatalogAPIError("category is not in the catalog taxonomy")
        validated["category"] = params["category"]
    if ("namespace" in params) != ("value" in params):
        raise CatalogAPIError("namespace and value must be supplied together")
    if "namespace" in params:
        namespace, value = params["namespace"], params["value"]
        pattern = contract["identifier_patterns"].get(namespace)
        if pattern is None or len(value) > MAX_FILTER_LENGTH:
            raise CatalogAPIError("identifier is invalid")
        if not re.fullmatch(pattern, value):
            raise CatalogAPIError("identifier value does not match its namespace")
        validated["namespace"] = namespace
        validated["value"] = value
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


def _evidence(
    record: Mapping[str, Any], contract: Mapping[str, Any]
) -> list[dict[str, Any]]:
    edges = []
    for item in record.get("evidence", []):
        rights = item.get("rights")
        if rights not in contract["evidence_rights"]["publishable"]:
            raise CatalogRightsError(f"evidence rights are not publishable: {rights!r}")
        if rights == "cleared" and not item.get("terms"):
            raise CatalogRightsError("cleared evidence requires terms")
        edges.append(
            {
                "kind": item["kind"],
                "source": item["source"],
                "rights": rights,
                "terms": item.get("terms"),
                "retrieved_at": item["retrieved_at"],
            }
        )
    if not edges:
        raise CatalogRightsError("every served record needs at least one evidence edge")
    return edges


def _identity(record: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {name: record.get(name) for name in fields}


def _identifier_view(
    record: Mapping[str, Any], contract: Mapping[str, Any]
) -> dict[str, Any]:
    return {
        **_identity(record, ("id", "subject_id", "namespace", "value")),
        "evidence": _evidence(record, contract),
    }


def _spec_view(
    record: Mapping[str, Any], contract: Mapping[str, Any]
) -> dict[str, Any]:
    return {
        **_identity(
            record, ("id", "subject_id", "name", "unit", "value_status", "value")
        ),
        "present": True,
        "evidence": _evidence(record, contract),
    }


def _projected_unknown(name: str, unit: str) -> dict[str, Any]:
    return {
        "id": None,
        "subject_id": None,
        "name": name,
        "unit": unit,
        "value_status": "unknown",
        "value": None,
        "present": False,
        "evidence": [],
    }


def _specifications(
    store: HardwareCatalogStore, subject_id: str
) -> list[dict[str, Any]]:
    rows = store.specifications_for(subject_id)
    present = {record["name"] for record in rows}
    views = [_spec_view(record, store.contract) for record in rows]
    for name, unit in sorted(store.contract["spec_units"].items()):
        if name not in present:
            views.append(_projected_unknown(name, unit))
    return views


def _revision_view(
    store: HardwareCatalogStore, revision: Mapping[str, Any]
) -> dict[str, Any]:
    return {
        **_identity(
            revision, ("id", "product_id", "revision_label", "revision_status")
        ),
        "resolved": revision["revision_status"] == "evidenced",
        "identifiers": [
            _identifier_view(record, store.contract)
            for record in store.identifiers_for(revision["id"])
        ],
        "specifications": _specifications(store, revision["id"]),
        "evidence": _evidence(revision, store.contract),
    }


def _product_summary(
    store: HardwareCatalogStore, product: Mapping[str, Any]
) -> dict[str, Any]:
    vendor = store.vendor(product["vendor_id"])
    revisions = store.revisions_for(product["id"])
    return {
        "id": product["id"],
        "vendor_id": product["vendor_id"],
        "vendor_name": vendor["name"] if vendor else None,
        "category": product["category"],
        "title": product["title"],
        "revision_count": len(revisions),
        "unresolved_revision": any(
            revision["revision_status"] == "unresolved" for revision in revisions
        ),
        "identifier_count": len(store.identifiers_for(product["id"])),
    }


def _product_detail(store: HardwareCatalogStore, product_id: str) -> dict[str, Any]:
    product = store.product(product_id)
    vendor = store.vendor(product["vendor_id"])
    revisions = store.revisions_for(product_id)
    return {
        "product": {
            **_identity(product, ("id", "vendor_id", "category", "title")),
            "vendor_name": vendor["name"] if vendor else None,
            "evidence": _evidence(product, store.contract),
        },
        "aliases": [
            {
                **_identity(record, ("id", "product_id", "alias")),
                "evidence": _evidence(record, store.contract),
            }
            for record in store.aliases_for(product_id)
        ],
        "identifiers": [
            _identifier_view(record, store.contract)
            for record in store.identifiers_for(product_id)
        ],
        "revisions": [_revision_view(store, revision) for revision in revisions],
        "specifications": _specifications(store, product_id),
        "revision_ambiguity": {
            "revision_count": len(revisions),
            "unresolved_revision": any(
                revision["revision_status"] == "unresolved" for revision in revisions
            ),
            "unit_assignment": "never assigned by this API",
        },
    }


def _revision_detail(store: HardwareCatalogStore, revision_id: str) -> dict[str, Any]:
    revision = store.revision(revision_id)
    product = store.product(revision["product_id"])
    vendor = store.vendor(product["vendor_id"])
    return {
        "revision": _revision_view(store, revision),
        "product": {
            **_identity(product, ("id", "vendor_id", "category", "title")),
            "vendor_name": vendor["name"] if vendor else None,
        },
    }


def _identifier_detail(
    store: HardwareCatalogStore, namespace: str, value: str
) -> dict[str, Any]:
    record = store.identifier(namespace, value)
    if record is None:
        raise KeyError(namespace)
    subject_id = record["subject_id"]
    if store.product(subject_id) is not None:
        subject_type = "product"
        subject = _product_summary(store, store.product(subject_id))
    else:
        subject_type = "revision"
        subject = _revision_view(store, store.revision(subject_id))
    return {
        "identifier": _identifier_view(record, store.contract),
        "subject_type": subject_type,
        "subject": subject,
    }


def assert_no_unit_data(
    document: Any, contract: Mapping[str, Any] | None = None
) -> None:
    """Reject unit, device, tenant or serial fields at any depth.

    Reuses the E02 catalog model's leak predicate so the API and the catalog
    schema cannot diverge.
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
    store: HardwareCatalogStore,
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
    """Serve one read-only catalog request with authorization and leak guards."""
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
        document = _dispatch(
            store,
            normalized,
            params=params,
            secret=secret,
            now=now,
        )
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
    store: HardwareCatalogStore,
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
            "unknown_fields": "explicit: absent specs are served as value_status unknown with present=false",
            "unit_data": "denied",
        }
    if path == prefix + "products":
        _ensure_params(params, frozenset({"vendor_id", "category", "limit", "cursor"}))
        filters = {
            key: params[key] for key in ("vendor_id", "category") if key in params
        }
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
    if path == prefix + "revisions":
        _ensure_params(params, frozenset({"limit", "cursor"}))
        revisions = store.revisions()
        items = [_revision_view(store, revision) for revision in revisions]
        return _collection(
            items,
            binding="revisions",
            cursor=params.get("cursor"),
            limit=params.get("limit", DEFAULT_PAGE_LIMIT),
            secret=secret,
            now=now,
        )
    if path.startswith(prefix + "revisions/"):
        _ensure_params(params, frozenset())
        revision_id = unquote(path[len(prefix + "revisions/") :])
        if store.revision(revision_id) is None:
            raise KeyError(revision_id)
        return _revision_detail(store, revision_id)
    if path == prefix + "identifiers":
        _ensure_params(params, frozenset({"namespace", "value"}))
        if "namespace" not in params:
            raise CatalogAPIError("namespace and value are required")
        return _identifier_detail(store, params["namespace"], params["value"])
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
