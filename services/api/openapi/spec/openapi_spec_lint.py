"""Lint, drift diff and CI check for the generated OpenAPI definition (E13-18, #977).

Stdlib only, Python 3.12+. ``python3 openapi_spec_lint.py`` builds the spec, lints it and
diffs it against the pinned baseline ``openapi-v1.json``; it exits 1 on any lint finding,
on incompatible drift (unless info.version has a new major version), or on compatible
drift that has not been re-pinned. ``--write-baseline`` re-pins after review and refuses
incompatible drift unless info.version has a new major version. The test suite runs the
same check, so CI (``pytest -q``) fails on incompatible drift. A baseline edited by hand is
caught only in review.

Also generates the fixture-only client: ``generate_client(spec)`` returns Python source
for a client whose only transport is a fixture table; it opens no connection.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
BASELINE = HERE / "openapi-v1.json"
METHODS = ("get", "put", "post", "delete", "patch")
UNIT_PARAMETER_TOKENS = ("serial", "device_id", "device_uuid", "hostname", "mac_address", "tenant")


def _builder():
    name = "openapi_spec_builder_977"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, HERE / "openapi_spec_builder.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module          # before exec_module
        spec.loader.exec_module(module)
    return sys.modules[name]


def operations(spec):
    for path, item in spec.get("paths", {}).items():
        for method in METHODS:
            if method in item:
                yield path, method, item[method]


def resolve(spec, node):
    while isinstance(node, dict) and "$ref" in node:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            raise KeyError(ref)
        target = spec
        for part in ref[2:].split("/"):
            target = target[part.replace("~1", "/").replace("~0", "~")]
        node = target
    return node


# ---------------------------------------------------------------------------- lint
def lint(spec) -> list[str]:
    """Structural and contract rules; returns findings (empty = clean)."""
    api_errors = _builder().api_errors
    findings = []
    if spec.get("openapi") != "3.1.0":
        findings.append("openapi: must be 3.1.0")
    if not re.fullmatch(r"\d+\.\d+\.\d+", str(spec.get("info", {}).get("version", ""))):
        findings.append("info.version: must be MAJOR.MINOR.PATCH")
    schemes = spec.get("components", {}).get("securitySchemes", {})
    seen_ids = set()
    for path, method, op in operations(spec):
        where = f"{method.upper()} {path}"
        op_id = op.get("operationId")
        if not op_id or op_id in seen_ids:
            findings.append(f"{where}: missing or duplicate operationId")
        seen_ids.add(op_id)
        # authorization
        security = op.get("security") or []
        if not security or any(not req or any(name not in schemes or not scopes for name, scopes in req.items())
                               for req in security):
            findings.append(f"{where}: every operation needs a declared security scheme with a scope")
        if not op.get("x-uad-principals"):
            findings.append(f"{where}: x-uad-principals missing")
        # visibility
        plane, visibility = op.get("x-uad-plane"), op.get("x-uad-visibility")
        if (plane, visibility) not in (("private_user_device", "tenant"), ("shared_catalog", "shared")):
            findings.append(f"{where}: plane/visibility must be private_user_device/tenant or shared_catalog/shared")
        parameters = [resolve(spec, p) for p in op.get("parameters", [])]
        names = {(p["in"], p["name"]) for p in parameters}
        if plane == "private_user_device" and (not path.startswith("/api/v1/tenants/{tenant_id}/") or ("path", "tenant_id") not in names):
            findings.append(f"{where}: private plane operations live under /api/v1/tenants/{{tenant_id}}/")
        if plane == "shared_catalog" and any(tok in p["name"] for p in parameters if p["in"] in ("path", "query") for tok in UNIT_PARAMETER_TOKENS):
            findings.append(f"{where}: shared catalog operations take no tenant or unit parameters")
        if ("header", "X-Request-Id") not in names:
            findings.append(f"{where}: X-Request-Id header parameter required")
        for template_param in re.findall(r"{([a-z_]+)}", path):
            if ("path", template_param) not in names:
                findings.append(f"{where}: path parameter {template_param} not declared")
        # pagination
        responses = op.get("responses", {})
        success = [s for s in responses if s.startswith("2")]
        if not success:
            findings.append(f"{where}: no 2xx response")
        for status in success:
            schema = resolve(spec, responses[status]).get("content", {}).get("application/json", {}).get("schema", {})
            if schema.get("$ref") == "#/components/schemas/Page":
                limit = next((p for p in parameters if p["in"] == "query" and p["name"] == "limit"), None)
                if limit is None or ("query", "cursor") not in names or not 1 <= limit["schema"].get("maximum", 0) <= 200:
                    findings.append(f"{where}: paginated responses need limit (maximum 1..200) and cursor")
                if "400" not in responses or "UAD_REQ_INVALID_CURSOR" not in responses["400"]["content"]["application/problem+json"]["examples"]:
                    findings.append(f"{where}: paginated responses need an UAD_REQ_INVALID_CURSOR example")
        # errors
        for status in ("400", "401", "403"):
            if status not in responses:
                findings.append(f"{where}: {status} response missing")
        for status, response in responses.items():
            if status.startswith("2"):
                continue
            content = resolve(spec, response).get("content", {}).get(api_errors.PROBLEM_MEDIA_TYPE)
            if not content or not content.get("examples"):
                findings.append(f"{where}: {status} needs application/problem+json examples")
                continue
            for code, example in content["examples"].items():
                try:
                    document = api_errors.validate_problem_document(resolve(spec, example)["value"]).to_dict()
                except Exception as error:    # noqa: BLE001 - any invalid example is a finding
                    findings.append(f"{where}: {status} example {code} invalid: {error}")
                    continue
                if str(document["status"]) != status or document["code"] != code:
                    findings.append(f"{where}: example {code} does not belong under {status}")
        # filters
        for p in parameters:
            if p["in"] == "query" and not p.get("schema"):
                findings.append(f"{where}: query parameter {p['name']} has no schema")
    # every $ref resolves
    def refs(node):
        if isinstance(node, dict):
            if "$ref" in node:
                yield node["$ref"]
            for value in node.values():
                yield from refs(value)
        elif isinstance(node, list):
            for value in node:
                yield from refs(value)
    for ref in refs(spec):
        try:
            resolve(spec, {"$ref": ref})
        except (KeyError, TypeError):
            findings.append(f"unresolved $ref {ref}")
    return findings


# ---------------------------------------------------------------------------- drift
def _params(spec, op):
    return {(p["in"], p["name"]): p for p in (resolve(spec, x) for x in op.get("parameters", []))}


def diff(baseline, current) -> dict:
    """Classify every difference as breaking or compatible for existing clients."""
    breaking, compatible = [], []
    base_ops = {(p, m): o for p, m, o in operations(baseline)}
    cur_ops = {(p, m): o for p, m, o in operations(current)}
    for key in sorted(set(base_ops) - set(cur_ops)):
        breaking.append(f"operation removed: {key[1].upper()} {key[0]}")
    for key in sorted(set(cur_ops) - set(base_ops)):
        compatible.append(f"operation added: {key[1].upper()} {key[0]}")
    for key in sorted(set(base_ops) & set(cur_ops)):
        b, c, where = base_ops[key], cur_ops[key], f"{key[1].upper()} {key[0]}"
        recorded = len(breaking) + len(compatible)
        if b.get("security") != c.get("security"):
            breaking.append(f"{where}: required scopes changed {b.get('security')} -> {c.get('security')}")
        removed_principals = set(b.get("x-uad-principals", [])) - set(c.get("x-uad-principals", []))
        added_principals = set(c.get("x-uad-principals", [])) - set(b.get("x-uad-principals", []))
        if removed_principals:
            breaking.append(f"{where}: principal kinds removed {sorted(removed_principals)}")
        if added_principals:
            compatible.append(f"{where}: principal kinds added {sorted(added_principals)}")
        if b.get("requestBody") != c.get("requestBody"):
            breaking.append(f"{where}: requestBody changed")
        for field in ("x-uad-plane", "x-uad-visibility", "x-uad-device-bound", "x-uad-action", "operationId"):
            if b.get(field) != c.get(field):
                breaking.append(f"{where}: {field} changed {b.get(field)!r} -> {c.get(field)!r}")
        bp, cp = _params(baseline, b), _params(current, c)
        for name in sorted(set(bp) - set(cp)):
            breaking.append(f"{where}: parameter removed {name}")
        for name in sorted(set(cp) - set(bp)):
            (breaking if cp[name].get("required") else compatible).append(
                f"{where}: {'required' if cp[name].get('required') else 'optional'} parameter added {name}")
        for name in sorted(set(bp) & set(cp)):
            old, new = bp[name], cp[name]
            if not old.get("required") and new.get("required"):
                breaking.append(f"{where}: parameter {name} became required")
            os_, ns = old.get("schema", {}), new.get("schema", {})
            if os_.get("type") != ns.get("type") or os_.get("format") != ns.get("format"):
                breaking.append(f"{where}: parameter {name} type changed")
            if "enum" in os_ and set(os_["enum"]) - set(ns.get("enum", os_["enum"])):
                breaking.append(f"{where}: parameter {name} enum values removed {sorted(set(os_['enum']) - set(ns['enum']))}")
            if "enum" in ns and "enum" in os_ and set(ns["enum"]) - set(os_["enum"]):
                compatible.append(f"{where}: parameter {name} enum values added")
            for bound, tighter in (("maximum", lambda o, n: n < o), ("maxLength", lambda o, n: n < o),
                                   ("minimum", lambda o, n: n > o), ("minLength", lambda o, n: n > o)):
                if bound in os_ and bound in ns and tighter(os_[bound], ns[bound]):
                    breaking.append(f"{where}: parameter {name} {bound} tightened {os_[bound]} -> {ns[bound]}")
                elif bound in ns and bound not in os_:
                    breaking.append(f"{where}: parameter {name} {bound} added")
        br, cr = b.get("responses", {}), c.get("responses", {})
        for status in sorted(set(br) - set(cr)):
            breaking.append(f"{where}: response {status} removed")
        for status in sorted(set(cr) - set(br)):
            (compatible if not status.startswith("2") else breaking).append(f"{where}: response {status} added")
        for status in sorted(set(br) & set(cr)):
            be = (resolve(baseline, br[status]).get("content", {}).get("application/problem+json", {}).get("examples", {}))
            ce = (resolve(current, cr[status]).get("content", {}).get("application/problem+json", {}).get("examples", {}))
            if set(ce) - set(be):
                compatible.append(f"{where}: error codes added under {status} {sorted(set(ce) - set(be))}")
            if set(be) - set(ce):
                compatible.append(f"{where}: error codes no longer returned under {status} {sorted(set(be) - set(ce))}")
            if "content" in br[status] and resolve(baseline, br[status]).get("content", {}).get("application/json") != \
                    resolve(current, cr[status]).get("content", {}).get("application/json"):
                breaking.append(f"{where}: {status} response body schema changed")
        if b != c and len(breaking) + len(compatible) == recorded:      # fail closed
            breaking.append(f"{where}: unclassified operation change (treated as breaking)")
    bs, cs = baseline.get("components", {}).get("schemas", {}), current.get("components", {}).get("schemas", {})
    for name in sorted(set(bs) - set(cs)):
        breaking.append(f"schema removed: {name}")
    for name in sorted(set(bs) & set(cs)):
        recorded = len(breaking) + len(compatible)
        removed = set(bs[name].get("properties", {})) - set(cs[name].get("properties", {}))
        if removed:
            breaking.append(f"schema {name}: properties removed {sorted(removed)}")
        added = set(cs[name].get("properties", {})) - set(bs[name].get("properties", {}))
        if added and bs[name].get("additionalProperties") is False:
            compatible.append(f"schema {name}: properties added {sorted(added)}")
        if set(bs[name].get("required", [])) != set(cs[name].get("required", [])):
            (breaking if set(bs[name].get("required", [])) - set(cs[name].get("required", [])) else compatible).append(
                f"schema {name}: required properties changed")
        if bs[name] != cs[name] and len(breaking) + len(compatible) == recorded:   # fail closed
            breaking.append(f"schema {name}: unclassified change (treated as breaking)")
    if baseline.get("components", {}).get("securitySchemes") != current.get("components", {}).get("securitySchemes"):
        breaking.append("security schemes changed")
    for part in sorted(set(baseline.get("components", {})) | set(current.get("components", {}))):
        if part not in ("schemas", "examples", "securitySchemes") and \
                baseline.get("components", {}).get(part) != current.get("components", {}).get(part):
            breaking.append(f"components.{part} changed (treated as breaking)")
    be, ce = baseline.get("components", {}).get("examples", {}), current.get("components", {}).get("examples", {})
    for name in sorted(set(be) | set(ce)):
        if be.get(name) != ce.get(name):
            compatible.append(f"example {name} changed")
    rest = lambda s: {k: v for k, v in s.items() if k not in ("paths", "components", "info")}
    if rest(baseline) != rest(current) or baseline.get("info", {}).get("title") != current.get("info", {}).get("title"):
        compatible.append("document metadata changed")
    if baseline != current and not breaking and not compatible:
        compatible.append("unclassified change (review the JSON diff)")
    return {"breaking": breaking, "compatible": compatible}


def _major(spec):
    return int(str(spec.get("info", {}).get("version", "0")).split(".")[0])


def check(current=None, baseline=None) -> dict:
    """The CI gate. ``ok`` is false on lint findings, on incompatible drift without a
    major version change, or on any unpinned drift."""
    current = current if current is not None else _builder().build_spec()
    baseline = baseline if baseline is not None else json.loads(BASELINE.read_text(encoding="utf-8"))
    findings = lint(current)
    drift = diff(baseline, current)
    major_bumped = _major(current) > _major(baseline)
    problems = list(findings)
    if drift["breaking"] and not major_bumped:
        problems.append("incompatible drift against openapi-v1.json without a new major info.version")
    if current != baseline:
        problems.append("spec differs from the pinned baseline: review the drift, then re-pin with --write-baseline")
    return {"ok": not problems, "problems": problems, "lint": findings, "drift": drift}


# ---------------------------------------------------------------------------- fixture-only client
def generate_client(spec) -> str:
    """Python source for a client with one method per operationId. Its transport is a
    fixture table passed in; the generated code imports nothing that opens a connection."""
    lines = ['"""Fixture-only UAD API client generated from the OpenAPI definition. Do not edit."""',
             "", "", "class FixtureClient:",
             "    def __init__(self, fixtures, request_id):",
             "        self._fixtures, self._request_id, self.sent = fixtures, request_id, []",
             "", "    def _call(self, method, template, path_params, query, body, operation_id, allowed_query, required_path,",
             "              required_query):",
             "        missing = [name for name in required_path if name not in path_params]",
             "        if missing:", "            raise ValueError(f'{operation_id}: missing path parameters {missing}')",
             "        missing = [name for name in required_query if name not in query]",
             "        if missing:", "            raise ValueError(f'{operation_id}: missing required query parameters {missing}')",
             "        unknown = sorted(set(query) - set(allowed_query))",
             "        if unknown:", "            raise ValueError(f'{operation_id}: unknown query parameters {unknown}')",
             "        path = template", "        for name, value in path_params.items():",
             "            path = path.replace('{' + name + '}', str(value))",
             "        request = {'operationId': operation_id, 'method': method, 'path': path,",
             "                   'query': dict(sorted(query.items())), 'headers': {'X-Request-Id': self._request_id}}",
             "        if body is not None:", "            request['body'] = body",
             "        self.sent.append(request)",
             "        return self._fixtures[(operation_id, path, tuple(sorted(query.items())))]", ""]
    for path, method, op in sorted(operations(spec), key=lambda t: t[2]["operationId"]):
        params = [resolve(spec, p) for p in op.get("parameters", [])]
        path_names = [p["name"] for p in params if p["in"] == "path"]
        query_names = sorted(p["name"] for p in params if p["in"] == "query")
        required_query = sorted(p["name"] for p in params if p["in"] == "query" and p.get("required"))
        body = ", body" if "requestBody" in op else ""
        lines += [f"    def {op['operationId']}(self, path_params=None, query=None{body + '=None' if body else ''}):",
                  f"        return self._call({method.upper()!r}, {path!r}, path_params or {{}}, query or {{}}, "
                  f"{'body' if body else 'None'}, {op['operationId']!r}, {query_names!r}, {path_names!r}, {required_query!r})", ""]
    return "\n".join(lines)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    builder = _builder()
    current = builder.build_spec()
    if "--write-baseline" in argv:
        findings = lint(current)
        if findings:
            print("\n".join(findings))
            return 1
        if BASELINE.exists():
            pinned = json.loads(BASELINE.read_text(encoding="utf-8"))
            drift = diff(pinned, current)
            if drift["breaking"] and _major(current) <= _major(pinned):
                print("\n".join(f"breaking: {c}" for c in drift["breaking"]))
                print("REFUSED: incompatible drift needs a new major info.version before it can be pinned")
                return 1
        BASELINE.write_text(builder.render(current), encoding="utf-8")
        print(f"pinned {BASELINE.name}")
        return 0
    result = check(current)
    for kind in ("breaking", "compatible"):
        for change in result["drift"][kind]:
            print(f"{kind}: {change}")
    for problem in result["problems"]:
        print(f"FAIL {problem}")
    print("PASS openapi lint and drift" if result["ok"] else "FAIL openapi lint and drift")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
