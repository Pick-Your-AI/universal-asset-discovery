"""Build the UAD REST API OpenAPI 3.1 definition from the endpoint contracts (E13-18, UAD-E13-WP18-T01, #977).

Contract: docs/architecture/contracts/e13-18-openapi-spec.md. Stdlib only, Python 3.12+.
Nothing here is written by hand that a contract already states in code. The sources:
  - E13-01 (services/api/architecture/contracts/): ``boundaries.ROUTE_RULES`` (paths,
    methods, scopes, principal kinds, plane, device binding), ``api_errors.ERROR_CATALOG``
    (problem responses; every example is built and validated by ``build_problem_document``),
    the ``ProblemDocument`` and ``Page`` models, the X-Request-Id header
  - E13-09 / E13-10 catalog APIs: ``CATALOG_RESOURCES``, page limits, ``MAX_FILTER_LENGTH``,
    ``MAX_CURSOR_LENGTH``, and, per resource, the query keys its ``_dispatch`` accepts
    (``_ensure_params``), the keys it requires and whether it returns a page (``_collection``),
    read from the module source with ``ast``
Private-plane reads get no filter or pagination parameters: no private resource service
binds the #972 filter grammar or #973 pagination in code yet (an open item).
The output is deterministic: the same sources give byte-identical JSON (sorted keys).
"""
from __future__ import annotations

import ast
from dataclasses import fields
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]   # services/api/openapi/spec -> repo root
for path in (ROOT, ROOT / "packages"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from services.api.architecture.contracts import api_errors, boundaries, pagination, request_context  # noqa: E402


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    spec.loader.exec_module(module)
    return module


hardware_api = _load("openapi_spec_hardware_catalog_api", "services/api/catalog/hardware/hardware_catalog_api.py")
software_api = _load("openapi_spec_software_catalog_api", "services/api/catalog/software/software_catalog_api.py")

OPENAPI_VERSION = "3.1.0"
SPEC_VERSION = "1.0.0"          # info.version; a breaking change needs a new major version
SECURITY_SCHEME = "uadBearer"
EXAMPLE_REQUEST_ID = "req-openapi-example"
DEFAULT_PAGE_LIMIT = 50

PLANE_VISIBILITY = {request_context.Plane.PRIVATE_USER_DEVICE: "tenant", request_context.Plane.SHARED_CATALOG: "shared"}


def _slug(path):
    return re.sub(r"[^a-z0-9]+", "_", path.replace("/api/v1/", "").replace("{", "").replace("}", "").lower()).strip("_")


def _problem(code, status_detail=None):
    return api_errors.build_problem_document(request_id=EXAMPLE_REQUEST_ID, code=code, detail=status_detail)


def _error_responses(codes):
    """One response per status; one validated example per E13-01 code."""
    by_status: dict[str, dict] = {}
    for code in codes:
        spec = api_errors.ERROR_CATALOG[code]
        entry = by_status.setdefault(str(spec.http_status), {
            "description": "", "headers": {"X-Request-Id": {"$ref": "#/components/headers/XRequestId"}},
            "content": {api_errors.PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/Problem"}, "examples": {}}}})
        entry["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"][code] = {"$ref": f"#/components/examples/{code}"}
    for status, entry in by_status.items():
        entry["description"] = "; ".join(sorted(entry["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]))
    return by_status


def _pagination_parameters(max_limit, max_cursor=None):
    cursor_schema = {"type": "string", "minLength": 1}
    if max_cursor:
        cursor_schema["maxLength"] = max_cursor
    return [{"name": "limit", "in": "query", "required": False, "description": "Page size.",
             "schema": {"type": "integer", "minimum": 1, "maximum": max_limit, "default": DEFAULT_PAGE_LIMIT}},
            {"name": "cursor", "in": "query", "required": False,
             "description": "Opaque, signed E13-01 cursor from next_cursor; bound to tenant, resource, sort and filters.",
             "schema": cursor_schema}]


def catalog_dispatch_rules(module):
    """Per resource path: the query keys ``_dispatch`` accepts, the keys it requires and
    whether it returns a page, read from the catalog module's source."""
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    dispatch = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_dispatch")
    raises_key_error = {fn.name for fn in tree.body if isinstance(fn, ast.FunctionDef) and any(
        isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call) and getattr(n.exc.func, "id", None) == "KeyError"
        for n in ast.walk(fn))} - {"_dispatch"}
    rules = {}
    for node in ast.walk(dispatch):
        if not isinstance(node, ast.If):
            continue
        path = _branch_path(node.test, module.BASE_PATH)
        if path is None:
            continue
        allowed = required = None
        paginated, guarded, not_found = False, set(), False
        for inner in ast.walk(ast.Module(body=node.body, type_ignores=[])):
            if isinstance(inner, ast.Call) and getattr(inner.func, "id", None) == "_ensure_params" and allowed is None:
                allowed = set(ast.literal_eval(inner.args[1].args[0])) if inner.args[1].args else set()
            if isinstance(inner, ast.Call) and getattr(inner.func, "id", None) == "_collection":
                paginated = True
            if isinstance(inner, ast.Raise) and isinstance(inner.exc, ast.Call) and getattr(inner.exc.func, "id", None) == "KeyError":
                not_found = True     # serve() maps KeyError to UAD_RESOURCE_NOT_FOUND
            if isinstance(inner, ast.Call) and getattr(inner.func, "id", None) in raises_key_error:
                not_found = True     # a helper that raises KeyError (one level deep)
            if (isinstance(inner, ast.Compare) and isinstance(inner.ops[0], ast.NotIn)
                    and isinstance(inner.left, ast.Constant) and getattr(inner.comparators[0], "id", None) == "params"):
                required = (required or set()) | {inner.left.value}
            # params["x"] (not params.get) means the branch cannot run without x, unless the
            # read is guarded by a '"x" in params' test
            if (isinstance(inner, ast.Compare) and isinstance(inner.ops[0], ast.In)
                    and isinstance(inner.left, ast.Constant) and getattr(inner.comparators[0], "id", None) == "params"):
                guarded.add(inner.left.value)
            if (isinstance(inner, ast.Subscript) and getattr(inner.value, "id", None) == "params"
                    and isinstance(inner.slice, ast.Constant) and isinstance(inner.ctx, ast.Load)):
                required = (required or set()) | {inner.slice.value}
        rules[path] = {"allowed": allowed or set(), "required": (required or set()) - guarded, "paginated": paginated,
                       "not_found": not_found}
    return rules


def _branch_path(test, base_path):
    """``path == BASE_PATH`` / ``path == prefix + "x"`` / ``path.startswith(prefix + "x/")``."""
    def const_suffix(node):
        if isinstance(node, ast.BinOp) and isinstance(node.right, ast.Constant):
            return node.right.value
        return None
    if isinstance(test, ast.Compare) and getattr(test.left, "id", None) == "path" and isinstance(test.ops[0], ast.Eq):
        target = test.comparators[0]
        if getattr(target, "id", None) == "BASE_PATH":
            return base_path
        suffix = const_suffix(target)
        return f"{base_path}/{suffix}" if suffix else None
    if (isinstance(test, ast.Call) and getattr(test.func, "attr", None) == "startswith"
            and getattr(test.func.value, "id", None) == "path"):
        suffix = const_suffix(test.args[0])
        return f"{base_path}/{suffix}{{item}}" if suffix else None
    return None


def _path_parameters(template):
    out = []
    for name in re.findall(r"{([a-z_]+)}", template):
        schema = {"type": "string", "format": "uuid"} if name == "tenant_id" else {"type": "string", "minLength": 1}
        out.append({"name": name, "in": "path", "required": True, "schema": schema})
    return out


def _operation(*, operation_id, summary, plane, access, path, method, query_parameters, collection, item):
    codes = ["UAD_REQ_INVALID_FORMAT", "UAD_REQ_REQUEST_ID_REQUIRED", "UAD_AUTH_UNAUTHENTICATED",
             "UAD_AUTH_FORBIDDEN", "UAD_AUTH_TENANT_MISMATCH"]
    if collection:
        codes.append("UAD_REQ_INVALID_CURSOR")
    if item:
        codes.append("UAD_RESOURCE_NOT_FOUND")
    if method == "GET":
        success = {"200": {"description": "Page of items." if collection else "Resource document.",
                           "headers": {"X-Request-Id": {"$ref": "#/components/headers/XRequestId"}},
                           "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Page" if collection
                                                                       else "#/components/schemas/Document"}}}}}
    else:
        success = {"2XX": {"description": "Accepted or created; the exact status is set by the endpoint contract.",
                           "headers": {"X-Request-Id": {"$ref": "#/components/headers/XRequestId"}},
                           "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Document"}}}}}
    operation = {
        "operationId": operation_id, "summary": summary, "tags": [plane.value],
        "security": [{SECURITY_SCHEME: [access.scope]}],
        "parameters": [{"$ref": "#/components/parameters/XRequestId"}] + _path_parameters(path) + query_parameters,
        "responses": {**success, **_error_responses(codes)},
        "x-uad-plane": plane.value,
        "x-uad-visibility": PLANE_VISIBILITY[plane],
        "x-uad-principals": sorted(p.value for p in access.principals),
        "x-uad-action": access.action,
        "x-uad-device-bound": access.device_bound,
    }
    if method != "GET":
        operation["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Document"}}}}
    return operation


def build_spec() -> dict:
    paths: dict[str, dict] = {}
    for rule in boundaries.ROUTE_RULES:
        catalog_api = {hardware_api.BASE_PATH: hardware_api, software_api.BASE_PATH: software_api}.get(rule.template)
        if catalog_api is None:
            for method, access in sorted(rule.methods.items()):
                paths.setdefault(rule.template, {})[method.lower()] = _operation(
                    operation_id=f"{method.lower()}_{_slug(rule.template)}", summary=f"{method} {rule.template}",
                    plane=rule.plane, access=access, path=rule.template, method=method, query_parameters=[],
                    collection=False, item=False)
            continue
        access = rule.methods["GET"]
        dispatch = catalog_dispatch_rules(catalog_api)
        for resource in catalog_api.CATALOG_RESOURCES:
            key = re.sub(r"{[a-z_]+}$", "{item}", resource.path)
            if key not in dispatch:
                raise ValueError(f"{resource.path}: no _dispatch branch found")
            branch = dispatch[key]
            query = []
            if branch["paginated"]:
                query = _pagination_parameters(catalog_api.MAX_PAGE_LIMIT, catalog_api.MAX_CURSOR_LENGTH)
            query += [{"name": name, "in": "query", "required": name in branch["required"],
                       "schema": {"type": "string", "minLength": 1, "maxLength": catalog_api.MAX_FILTER_LENGTH},
                       "description": f"Catalog filter {name}."}
                      for name in sorted(branch["allowed"] - {"limit", "cursor"})]
            paths.setdefault(resource.path, {})["get"] = _operation(
                operation_id=f"get_{_slug(resource.path)}", summary=resource.description, plane=rule.plane,
                access=access, path=resource.path, method="GET", query_parameters=query,
                collection=branch["paginated"], item=branch["not_found"])
    problem_fields = {f.name: f for f in fields(api_errors.ProblemDocument)}
    problem_schema = {"type": "object", "additionalProperties": False,
                      "required": sorted(n for n, f in problem_fields.items() if n not in ("details", "instance")),
                      "properties": {
                          "type": {"type": "string", "format": "uri-reference"}, "title": {"type": "string"},
                          "status": {"type": "integer", "minimum": 400, "maximum": 599}, "detail": {"type": "string"},
                          "code": {"type": "string", "enum": sorted(api_errors.ERROR_CATALOG)},
                          "message": {"type": "string"},
                          "category": {"type": "string", "enum": sorted({s.category.value for s in api_errors.ERROR_CATALOG.values()})},
                          "retryable": {"type": "boolean"}, "request_id": {"type": "string"},
                          "details": {"type": "object"}, "instance": {"type": "string"}}}
    assert set(problem_schema["properties"]) == set(problem_fields), "Problem schema out of step with ProblemDocument"
    return {
        "openapi": OPENAPI_VERSION,
        "info": {"title": "Universal Asset Discovery REST API", "version": SPEC_VERSION,
                 "description": "Generated from the E13 endpoint contracts by services/api/openapi/spec/openapi_spec_builder.py. "
                                "Synthetic examples only."},
        "jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
        "servers": [{"url": "https://api.uad.example.invalid"}],
        "tags": [{"name": plane.value, "description": f"{plane.value} plane ({PLANE_VISIBILITY[plane]} visibility)"}
                 for plane in request_context.Plane],
        "paths": dict(sorted(paths.items())),
        "components": {
            "securitySchemes": {SECURITY_SCHEME: {
                "type": "http", "scheme": "bearer", "bearerFormat": "UAD+JWT",
                "description": "E13-02 signed token; the scope listed on each operation is required, and the principal "
                               "kinds in x-uad-principals may call it."}},
            "headers": {"XRequestId": {"required": True, "schema": {"type": "string", "pattern": "^[A-Za-z0-9._:-]{8,128}$"},
                                       "description": "Echo of the request's X-Request-Id."}},
            "parameters": {"XRequestId": {"name": request_context.HEADER_REQUEST_ID, "in": "header", "required": True,
                                          "schema": {"type": "string", "pattern": "^[A-Za-z0-9._:-]{8,128}$"}}},
            "examples": {code: {"summary": spec.title, "value": _problem(code)}
                         for code, spec in sorted(api_errors.ERROR_CATALOG.items())},
            "schemas": {
                "Problem": problem_schema,
                "Page": {"type": "object", "additionalProperties": False, "required": sorted(pagination.PAGE_FIELDS),
                         "properties": {"cursor": {"type": ["string", "null"]}, "next_cursor": {"type": ["string", "null"]},
                                        "items": {"type": "array", "items": {"type": "object"}}}},
                "Document": {"type": "object", "description": "Resource document defined by the endpoint contract."},
            },
        },
    }


def render(spec: dict) -> str:
    return json.dumps(spec, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render(build_spec()))
