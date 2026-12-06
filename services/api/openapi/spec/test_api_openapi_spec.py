"""Tests for the generated OpenAPI definition (E13-18, #977). Synthetic data only.

Covers the testing requirement "Lint schema and diff against pinned baseline; generate
fixture-only client" and the acceptance criterion: authorization, error examples,
filters, pagination and visibility are covered, and CI fails on incompatible drift
(CI runs ``pytest -q``; ``test_ci_gate_no_incompatible_drift_against_pinned_baseline``
is the gate). No __init__.py in services/api/openapi/: modules load under unique names.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

HERE = Path(__file__).resolve().parent


def load(name, filename):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    spec.loader.exec_module(module)
    return module


builder = load("openapi_spec_builder_977", "openapi_spec_builder.py")
oalint = load("openapi_spec_lint_977", "openapi_spec_lint.py")
ROOT = builder.ROOT
FIXTURE = json.loads((HERE / "openapi-spec-fixtures.json").read_text())
SPEC = builder.build_spec()
BASELINE = json.loads((HERE / "openapi-v1.json").read_text())
api_errors, boundaries = builder.api_errors, builder.boundaries


def apply_edits(document, edits):
    """RFC 6902 subset (add, remove, replace) plus '@copy:<pointer>' values."""
    doc = copy.deepcopy(document)

    def walk(pointer):
        parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.lstrip("/").split("/")]
        node = doc
        for part in parts[:-1]:
            node = node[int(part)] if isinstance(node, list) else node[part]
        return node, parts[-1]

    for edit in edits:
        value = edit.get("value")
        if isinstance(value, str) and value.startswith("@copy:"):
            source, key = walk(value[len("@copy:"):])
            value = copy.deepcopy(source[int(key)] if isinstance(source, list) else source[key])
            value["operationId"] = value["operationId"] + "_copy"
        parent, key = walk(edit["path"])
        if edit["op"] == "remove":
            del parent[int(key) if isinstance(parent, list) else key]
        elif edit["op"] == "replace":
            parent[int(key) if isinstance(parent, list) else key] = value
        elif isinstance(parent, list):
            parent.append(value) if key == "-" else parent.insert(int(key), value)
        else:
            parent[key] = value
    return doc


# --- generation and lint ---------------------------------------------------------------------------
def test_generation_is_deterministic():
    assert builder.render(builder.build_spec()) == builder.render(SPEC)


def test_generated_spec_lints_clean():
    assert oalint.lint(SPEC) == []


def test_every_e13_01_route_and_method_is_in_the_spec():
    for rule in boundaries.ROUTE_RULES:
        for method, access in rule.methods.items():
            op = SPEC["paths"][rule.template][method.lower()]
            assert op["security"] == [{"uadBearer": [access.scope]}]                    # authorization
            assert op["x-uad-principals"] == sorted(p.value for p in access.principals)
            assert op["x-uad-plane"] == rule.plane.value                                # visibility
            assert op["x-uad-device-bound"] is access.device_bound


def test_every_catalog_resource_is_in_the_spec():
    for api in (builder.hardware_api, builder.software_api):
        for resource in api.CATALOG_RESOURCES:
            op = SPEC["paths"][resource.path]["get"]
            assert op["x-uad-visibility"] == "shared" and op["security"] == [{"uadBearer": ["catalog:read"]}]
            assert not any(p.get("name") == "tenant_id" for p in op["parameters"])


def test_error_examples_are_valid_e13_01_problem_documents():
    examples = SPEC["components"]["examples"]
    assert set(examples) == set(api_errors.ERROR_CATALOG)
    for code, example in examples.items():
        document = api_errors.validate_problem_document(example["value"]).to_dict()
        assert document["code"] == code and document["status"] == api_errors.ERROR_CATALOG[code].http_status


CATALOG_APIS = (builder.hardware_api, builder.software_api)


def _query(op):
    return {p["name"]: p for p in op["parameters"] if "name" in p and p["in"] == "query"}


def test_catalog_filters_and_pagination_follow_each_resources_dispatch():
    for api in CATALOG_APIS:
        rules = builder.catalog_dispatch_rules(api)
        for resource in api.CATALOG_RESOURCES:
            rule = rules[re.sub(r"{[a-z_]+}$", "{item}", resource.path)]
            op = SPEC["paths"][resource.path]["get"]
            assert set(_query(op)) == rule["allowed"] | ({"limit", "cursor"} if rule["paginated"] else set()), resource.path
            assert {n for n, p in _query(op).items() if p["required"]} == rule["required"], resource.path
            page = op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"].endswith("/Page")
            assert page is rule["paginated"], resource.path
            if rule["paginated"]:
                assert _query(op)["limit"]["schema"]["maximum"] == api.MAX_PAGE_LIMIT
                assert _query(op)["cursor"]["schema"]["maxLength"] == api.MAX_CURSOR_LENGTH
            assert ("404" in op["responses"]) is rule["not_found"], resource.path
    assert set(SPEC["components"]["schemas"]["Page"]["required"]) == set(builder.pagination.PAGE_FIELDS)


def test_private_reads_claim_no_filters_or_pagination_not_bound_in_code():
    for path, method, op in oalint.operations(SPEC):
        if op["x-uad-plane"] == "private_user_device":
            assert _query(op) == {}, path
            assert "Page" not in json.dumps(op["responses"]), path


def test_conformance_undeclared_query_keys_are_refused_by_the_real_catalog_serve():
    """The spec says no other query key is accepted; the catalog code agrees."""
    import secrets as _secrets
    contexts = {}
    for api, folder in ((builder.hardware_api, "hardware"), (builder.software_api, "software")):
        fixture = api.load_fixture(ROOT / f"services/api/catalog/{folder}/fixtures.json")
        store_class = next(getattr(api, n) for n in dir(api) if n.endswith("CatalogStore"))
        contexts[api] = store_class(fixture["catalog"])
    for api, store in contexts.items():
        for resource in api.CATALOG_RESOURCES:
            if "{" in resource.path:
                continue
            context = builder.request_context.RequestContext(request_id="req-openapi-conformance",
                                                             plane=builder.request_context.Plane.SHARED_CATALOG)
            response = api.serve(store, method="GET", path=resource.path, context=context,
                                 principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER, scopes={"catalog:read"},
                                 secret=_secrets.token_bytes(32), query={"zz_undeclared": "1"})
            assert response.http_status == 400 and response.document["code"] == "UAD_REQ_INVALID_FORMAT", resource.path


@pytest.mark.parametrize("control", FIXTURE["lint_controls"], ids=lambda c: c["name"])
def test_lint_negative_control(control):
    findings = oalint.lint(apply_edits(SPEC, control["edits"]))
    assert any(control["expected"] in f for f in findings), findings


# --- drift against the pinned baseline ------------------------------------------------------------------
def test_ci_gate_no_incompatible_drift_against_pinned_baseline():
    """The CI gate: fails on lint findings, incompatible drift, or unpinned drift."""
    result = oalint.check(SPEC, BASELINE)
    assert result["ok"], result


def test_baseline_file_is_the_rendered_spec():
    assert (HERE / "openapi-v1.json").read_text() == builder.render(BASELINE)


@pytest.mark.parametrize("control", FIXTURE["drift_controls"], ids=lambda c: c["name"])
def test_drift_classification(control):
    base = apply_edits(BASELINE, control.get("base_edits", []))
    changed = apply_edits(base, control["edits"])
    drift = oalint.diff(base, changed)
    (kind, text), = control["expected"].items()
    assert any(text in change for change in drift[kind]), drift
    other = "compatible" if kind == "breaking" else "breaking"
    if kind == "compatible":
        assert drift[other] == [], drift


def test_incompatible_drift_fails_the_gate_unless_the_major_version_changes():
    removed = apply_edits(BASELINE, FIXTURE["drift_controls"][0]["edits"])
    result = oalint.check(removed, BASELINE)
    assert not result["ok"] and any("incompatible drift" in p for p in result["problems"])
    bumped = apply_edits(removed, [{"op": "replace", "path": "/info/version", "value": "2.0.0"}])
    result = oalint.check(bumped, BASELINE)
    assert not any("incompatible drift" in p for p in result["problems"])
    assert any("re-pin" in p for p in result["problems"])               # still needs review and a re-pin


def test_compatible_drift_still_needs_a_repin():
    added = apply_edits(BASELINE, [e for c in FIXTURE["drift_controls"] if c["name"] == "optional-parameter-added" for e in c["edits"]])
    result = oalint.check(added, BASELINE)
    assert result["drift"]["breaking"] == [] and not result["ok"]


def test_any_unclassified_difference_fails_the_gate():
    changed = apply_edits(BASELINE, [{"op": "replace", "path": "/servers/0/url", "value": "https://other.example.invalid"}])
    result = oalint.check(changed, BASELINE)
    assert not result["ok"] and result["drift"]["compatible"]


def test_cli_exit_codes(capsys):
    assert oalint.main([]) == 0
    assert "PASS openapi lint and drift" in capsys.readouterr().out


def test_repin_refuses_incompatible_drift_without_a_major_bump(tmp_path, monkeypatch, capsys):
    """Re-pinning cannot turn breaking drift green: the pinned baseline has an operation the
    current spec lacks (as if a contract removed it)."""
    pinned = apply_edits(BASELINE, [{"op": "add", "path": "/paths/~1api~1v1~1extra", "value": {"get": copy.deepcopy(
        BASELINE["paths"]["/api/v1/tenants/{tenant_id}/devices"]["get"])}}])
    target = tmp_path / "openapi-v1.json"
    target.write_text(builder.render(pinned))
    monkeypatch.setattr(oalint, "BASELINE", target)
    assert oalint.main(["--write-baseline"]) == 1
    assert "REFUSED" in capsys.readouterr().out and json.loads(target.read_text()) == pinned
    older = apply_edits(pinned, [{"op": "replace", "path": "/info/version", "value": "0.9.0"}])
    target.write_text(builder.render(older))
    assert oalint.main(["--write-baseline"]) == 0                     # a new major version may be pinned
    assert json.loads(target.read_text()) == SPEC


# --- fixture-only client ---------------------------------------------------------------------------------
def make_client():
    source = oalint.generate_client(SPEC)
    for forbidden in ("import", "socket", "urllib", "http.client", "requests", "open("):
        assert forbidden not in source, forbidden
    namespace = {}
    exec(compile(source, "<generated fixture client>", "exec"), namespace)
    fixtures = {}
    for call in FIXTURE["smoke_calls"]:
        expected = call["expected_request"]
        fixtures[(call["operationId"], expected["path"], tuple(sorted(expected["query"].items())))] = call["response"]
    return namespace["FixtureClient"](fixtures, "req-openapi-smoke")


def test_generated_client_has_one_method_per_operation():
    client = make_client()
    for _, _, op in oalint.operations(SPEC):
        assert callable(getattr(client, op["operationId"]))


@pytest.mark.parametrize("call", FIXTURE["smoke_calls"], ids=lambda c: c["name"])
def test_smoke_call(call):
    client = make_client()
    kwargs = {"path_params": call["path_params"], "query": call["query"]}
    if "body" in call:
        kwargs["body"] = call["body"]
    response = getattr(client, call["operationId"])(**kwargs)
    sent = client.sent[-1]
    assert {k: sent[k] for k in ("method", "path", "query")} == call["expected_request"]
    assert sent["headers"]["X-Request-Id"] == "req-openapi-smoke"
    # the fixture response is one the spec declares, with a valid body
    path, method, op = next(t for t in oalint.operations(SPEC) if t[2]["operationId"] == call["operationId"])
    status = str(response["status"])
    declared = status if status in op["responses"] else status[0] + "XX"
    assert declared in op["responses"], (status, sorted(op["responses"]))
    body = response["body"]
    if response["status"] >= 400:
        document = api_errors.validate_problem_document(body).to_dict()
        assert document["code"] in op["responses"][status]["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]
    elif op["responses"][declared]["content"]["application/json"]["schema"].get("$ref") == "#/components/schemas/Page":
        assert set(body) == set(builder.pagination.PAGE_FIELDS)


@pytest.mark.parametrize("refusal", FIXTURE["client_refusals"], ids=lambda c: c["name"])
def test_client_refuses_undeclared_input(refusal):
    client = make_client()
    with pytest.raises(ValueError, match=refusal["expected"]):
        getattr(client, refusal["operationId"])(path_params=refusal["path_params"], query=refusal["query"])
    assert client.sent == []


# --- fixture, contract and layout -------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_control_has_an_expected_result():
    assert FIXTURE["synthetic"] is True
    for group in ("smoke_calls", "client_refusals", "lint_controls", "drift_controls"):
        for item in FIXTURE[group]:
            assert item["name"] and (item.get("expected") or item.get("expected_request")), (group, item["name"])


def test_contract_names_every_control_and_the_path_mapping():
    contract = (ROOT / "docs/architecture/contracts/e13-18-openapi-spec.md").read_text()
    assert "`tests/fixtures/uad/e13/openapi/spec/`" in contract and "`tests/contracts/uad/e13/openapi/spec/`" in contract
    for group in ("smoke_calls", "client_refusals", "lint_controls", "drift_controls"):
        for item in FIXTURE[group]:
            assert f"`{item['name']}`" in contract, item["name"]


def test_no_init_files_and_unique_basenames():
    assert not list((ROOT / "services/api/openapi").rglob("__init__.py"))
    for filename in ("openapi_spec_builder.py", "openapi_spec_lint.py", "test_api_openapi_spec.py", "openapi-v1.json",
                     "openapi-spec-fixtures.json", "e13-18-openapi-spec.md"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)
