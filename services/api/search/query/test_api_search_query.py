"""Tests for the E13-12 search query contract (#971). Synthetic data only.

Covers the testing requirement "Synthetic shared term, ambiguous query and tenant
access tests" and the acceptance criterion: typed results from only the requested
plane; bounded query length; unsupported syntax refused. Every case in
search-query-fixtures.json has an explicit expected result and is run here.
No __init__.py in services/api/search/: the module is loaded under a unique name.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "search_query.py"


def load_module(source=None, name="search_query_971"):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(MODULE)
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


sq = load_module()
ROOT = sq.ROOT
FIXTURE = sq.load_fixture(HERE / "search-query-fixtures.json")
CASES = {c["name"]: c for c in FIXTURE["cases"]}
from services.api.architecture.contracts import boundaries, request_context  # noqa: E402


def run(case, module=sq, index=None):
    req = case["request"]
    plane = module.Plane(req["plane"])
    context = request_context.RequestContext(request_id=f"req-{case['name']}"[:120], plane=plane,
                                             tenant_id=req["tenant_id"])
    index = index or module.index_from_fixture(FIXTURE)
    return module.search(index, context=context, principal_kind=boundaries.PrincipalKind(req["principal_kind"]),
                         scopes=set(req["scopes"]), principal_tenant_id=req["principal_tenant_id"], query=req["query"],
                         limit=req.get("limit", module.DEFAULT_LIMIT))


def outcome(response):
    doc = response.document
    if response.http_status == 200:
        return {"status": 200, "ids": [r["id"] for r in doc["results"]], "ambiguous": doc["ambiguous"], "total": doc["total"]}
    out = {"status": response.http_status, "code": doc["code"]}
    if doc.get("details", {}).get("reason"):
        out["reason"] = doc["details"]["reason"]
    return out


# --- fixture rules (ST01) ------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_case_has_an_expected_result():
    assert FIXTURE["synthetic"] is True
    assert len(CASES) == len(FIXTURE["cases"])
    for case in FIXTURE["cases"]:
        assert case["expected"]["status"] in (200, 400, 403), case["name"]
    for prefix in ("shared-term", "ambiguous", "tenant-", "query-too-long", "boolean", "wildcard"):
        assert any(name.startswith(prefix) for name in CASES), prefix


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
def test_case(case):
    assert outcome(run(case)) == case["expected"]


# --- acceptance: typed results from only the requested plane ------------------------------------------
def test_every_result_is_typed_and_on_the_requested_plane():
    for case in FIXTURE["cases"]:
        response = run(case)
        if response.http_status != 200:
            continue
        plane = sq.Plane(case["request"]["plane"])
        for result in response.document["results"]:
            assert result["plane"] == plane.value and result["type"] in sq.TYPES[plane], case["name"]
            assert set(result) == {"type", "plane", "id", "display_name", "matched_fields", "match", "score"}
            assert result["type"] in response.document["types_searched"]


def test_inventory_results_belong_to_the_context_tenant_only():
    tenant_of = {r["id"]: r["tenant_id"] for r in FIXTURE["inventory_records"]}
    for case in FIXTURE["cases"]:
        response = run(case)
        if response.http_status == 200 and case["request"]["plane"] == "private_user_device":
            assert all(tenant_of[r["id"]] == case["request"]["tenant_id"] for r in response.document["results"])


def test_other_tenant_records_do_not_change_counts_or_ambiguity():
    case = CASES["shared-term-inventory-plane"]
    without_b = copy.deepcopy(FIXTURE)
    without_b["inventory_records"] = [r for r in without_b["inventory_records"] if r["tenant_id"] == case["request"]["tenant_id"]]
    assert run(case).document == run(case, index=sq.index_from_fixture(without_b)).document


def test_catalog_plane_with_tenant_context_is_refused():
    context = request_context.RequestContext(request_id="req-catalog-with-tenant",
                                             plane=sq.Plane.PRIVATE_USER_DEVICE, tenant_id=FIXTURE["inventory_records"][0]["tenant_id"])
    with pytest.raises(Exception):
        request_context.RequestContext(request_id="req-catalog-tenant", plane=sq.Plane.SHARED_CATALOG,
                                       tenant_id=FIXTURE["inventory_records"][0]["tenant_id"])
    assert context.plane is sq.Plane.PRIVATE_USER_DEVICE


def test_catalog_records_with_unit_fields_are_refused_at_load():
    bad = copy.deepcopy(FIXTURE["catalog_records"])
    bad[0]["fields"]["hostname"] = "synthetic-host"
    with pytest.raises(ValueError):
        sq.SearchIndex(bad, FIXTURE["inventory_records"])
    with pytest.raises(ValueError):
        sq.SearchIndex(FIXTURE["catalog_records"], [dict(FIXTURE["inventory_records"][0], tenant_id=None)])


# --- acceptance: bounded length, unsupported syntax refused -----------------------------------------
def test_length_bound_is_on_characters_after_nfkc():
    assert sq.parse_query("x" * sq.MAX_QUERY_LENGTH, sq.Plane.SHARED_CATALOG)
    with pytest.raises(sq.QueryRejected):
        sq.parse_query("x" * (sq.MAX_QUERY_LENGTH + 1), sq.Plane.SHARED_CATALOG)
    with pytest.raises(sq.QueryRejected):                     # one ligature expands past the bound under NFKC
        sq.parse_query("x" * (sq.MAX_QUERY_LENGTH - 1) + "ﬃ", sq.Plane.SHARED_CATALOG)


def test_raw_cap_is_checked_before_normalization(monkeypatch):
    def guarded(form, text):
        assert len(text) <= sq.RAW_LENGTH_CAP, "normalized an over-long query"
        return real(form, text)
    real = sq.unicodedata.normalize
    monkeypatch.setattr(sq.unicodedata, "normalize", guarded)
    with pytest.raises(sq.QueryRejected) as rejected:
        sq.parse_query("q" * 1_000_000, sq.Plane.SHARED_CATALOG)
    assert rejected.value.reason == "query_too_long"


def test_each_type_is_authorized_on_its_own_route():
    for plane, types in sq.TYPES.items():
        for result_type in types:
            route = sq.TYPE_ROUTE[result_type].format(tenant_id="a1111111-1111-4111-8111-111111111111")
            assert boundaries.plane_for(route) is plane


def test_refusal_says_why_and_leaks_nothing():
    response = run(CASES["wildcard"])
    assert response.document["details"] == {"reason": "unsupported_wildcard"}
    assert "nimb" not in json.dumps(response.document)


def test_normalization_matches_the_1024_rule():
    assert sq.normalize("  Aurora-14_LAPTOP!! ") == "aurora 14 laptop"
    assert sq.normalize("ＡＵＲＯＲＡ") == "aurora"            # NFKC full-width
    assert sq.normalize("CAFÉ") == "cafÉ"                     # non-ASCII kept, never locale-folded
    sql = (ROOT / "database/search/index/search_index.sql").read_text()
    assert "NFKC" in sql and "'ABCDEFGHIJKLMNOPQRSTUVWXYZ'" in sql


# --- negative controls ------------------------------------------------------------------------------
MUTATIONS = [
    ('        candidates = [r for r in candidates if r["tenant_id"] == tenant_id]   # before matching: no counts leak\n',
     '        pass\n', "tenant-a-never-sees-tenant-b-label"),
    ('    if len(text) > MAX_QUERY_LENGTH:\n', '    if False:\n', "query-too-long"),
    ('    if _BOOLEAN.search(outside_quotes):\n', '    if False:\n', "boolean-and"),
    ('        if char in outside_quotes:\n', '        if False:\n', "wildcard"),
    ('        if qualifier is not None and qualifier not in QUALIFIERS[plane]:\n', '        if False:\n', "unknown-qualifier"),
    ('            if value.replace(" ", "_") not in TYPES[plane]:\n', '            if False:\n', "inventory-type-on-catalog-plane-refused"),
    ('            "ambiguous": len(tied) > 1,', '            "ambiguous": False,', "ambiguous-exact-name-across-types"),
    ('    if len(terms) > MAX_TERMS:\n', '    if False:\n', "too-many-terms"),
    ('    allowed_types = tuple(t for t in TYPES[plane] if decisions[t].allowed)\n',
     '    allowed_types = tuple(TYPES[plane])\n', "tenant-collector-gets-devices-not-installations"),
]


@pytest.mark.parametrize("old, new, case_name", MUTATIONS, ids=[m[2] for m in MUTATIONS])
def test_negative_control(old, new, case_name):
    source = MODULE.read_text()
    assert source.count(old) == 1, old
    mutant = load_module(source.replace(old, new), name=f"search_query_971_mutant_{case_name.replace('-', '_')}")
    assert outcome(run(CASES[case_name], module=mutant)) != CASES[case_name]["expected"]


# --- contract and layout ---------------------------------------------------------------------------
def test_contract_names_every_case_and_the_path_mapping():
    contract = (ROOT / "docs/architecture/contracts/e13-12-search-query.md").read_text()
    assert "`tests/fixtures/uad/e13/search/query/`" in contract and "`tests/contracts/uad/e13/search/query/`" in contract
    for name in CASES:
        assert f"`{name}`" in contract, name


def test_no_init_files_and_unique_basenames():
    assert not list((ROOT / "services/api/search").rglob("__init__.py"))
    for filename in ("search_query.py", "test_api_search_query.py", "search-query-fixtures.json", "e13-12-search-query.md"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)
