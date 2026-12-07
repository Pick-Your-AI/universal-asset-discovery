"""Offline contract tests for UAD-E13-WP12-T01-ST01 (#995).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/search/query/`` against the parent T01 module
(``services/api/search/query/search_query.py``).
Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULE_PATH = ROOT / "services" / "api" / "search" / "query" / "search_query.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "search" / "query"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-12-search-query.md"


def load_search_module(source: str | None = None, name: str = "search_query_995"):
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), module.__dict__)
    return module


sq = load_search_module()

from services.api.architecture.contracts import api_errors, boundaries, request_context  # noqa: E402

CASES_DATA = sq.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CASES_BY_ID = {case["id"]: case for case in CASES}
CONTROLS = CONTROLS_DATA["controls"]
CONTROLS_BY_ID = {ctrl["control_id"]: ctrl for ctrl in CONTROLS}


def _resolve_query(req: dict) -> str:
    if "query_repeat" in req:
        spec = req["query_repeat"]
        return spec["char"] * spec["count"]
    return req["query"]


def _run_case(case: dict, module=sq, index=None, fixture_data=CASES_DATA):
    req = case["request"]
    plane = module.Plane(req["plane"])
    request_id = f"synthetic-e13-wp12-st01-{case['id']}"[:120]
    context = request_context.RequestContext(
        request_id=request_id,
        plane=plane,
        tenant_id=req["tenant_id"],
    )
    active_index = index or module.index_from_fixture(fixture_data)
    return module.search(
        active_index,
        context=context,
        principal_kind=boundaries.PrincipalKind(req["principal_kind"]),
        scopes=set(req["scopes"]),
        principal_tenant_id=req["principal_tenant_id"],
        query=_resolve_query(req),
        limit=req.get("limit", module.DEFAULT_LIMIT),
    )


def _summarize_outcome(response) -> dict:
    doc = response.document
    if response.http_status == 200:
        return {
            "status": 200,
            "ids": [item["id"] for item in doc["results"]],
            "ambiguous": doc["ambiguous"],
            "total": doc["total"],
        }
    out = {"status": response.http_status, "code": doc["code"]}
    reason = doc.get("details", {}).get("reason")
    if reason is not None:
        out["reason"] = reason
    return out


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not list((ROOT / "services" / "api" / "search").rglob("__init__.py"))

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 995
        assert data["work_item"] == "UAD-E13-WP12-T01-ST01"
        assert data["parent_work_item"] == "UAD-E13-WP12-T01"
        assert data["contract"] == "uad.e13.search.query"
        assert data["contract_version"] == sq.CONTRACT_VERSION
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    required_categories = {
        "synthetic_shared_term",
        "ambiguous_query",
        "tenant_access",
        "plane_and_syntax",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True and case["id"] for case in CASES)
    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len(CASES_BY_ID) == len(CASES)
    assert len(CONTROLS_BY_ID) == len(CONTROLS)
    assert "`tests/fixtures/uad/e13/search/query/`" in CONTRACT_DOC_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_search_fixture_cases(case: dict) -> None:
    response = _run_case(case)
    expected = case["expected"]
    expected_req_id = f"synthetic-e13-wp12-st01-{case['id']}"[:120]

    assert response.headers["X-Request-Id"] == expected_req_id
    assert response.http_status == expected["status"], case["id"]
    doc = response.document

    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
        assert doc["contract_version"] == sq.CONTRACT_VERSION
        assert doc["plane"] == case["request"]["plane"]
        assert doc["limit"] == case["request"].get("limit", sq.DEFAULT_LIMIT)
        assert [item["id"] for item in doc["results"]] == expected["ids"]
        assert doc["ambiguous"] is expected["ambiguous"]
        assert doc["total"] == expected["total"]
        if "truncated" in expected:
            assert doc["truncated"] is expected["truncated"]
        if "top_candidates" in expected:
            assert doc["top_candidates"] == expected["top_candidates"]
        if "types_searched" in expected:
            assert doc["types_searched"] == expected["types_searched"]

        plane = sq.Plane(case["request"]["plane"])
        for result in doc["results"]:
            assert result["plane"] == plane.value
            assert result["type"] in sq.TYPES[plane]
            assert result["type"] in doc["types_searched"]
    else:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        api_errors.validate_problem_document(doc)
        assert doc["request_id"] == expected_req_id
        assert doc["code"] == expected["code"]
        if "reason" in expected:
            assert doc["details"]["reason"] == expected["reason"]


def test_negative_control_cross_tenant_count_and_label_isolation() -> None:
    ctrl = CONTROLS_BY_ID["NC-SRCH-001-CROSS-TENANT-COUNT-AND-LABEL-ISOLATION"]
    baseline_case = CASES_BY_ID[ctrl["baseline_case_id"]]
    isolated_case = CASES_BY_ID[ctrl["isolated_case_id"]]

    tenant_a = baseline_case["request"]["tenant_id"]
    only_tenant_a = copy.deepcopy(CASES_DATA)
    only_tenant_a["inventory_records"] = [
        rec for rec in only_tenant_a["inventory_records"] if rec["tenant_id"] == tenant_a
    ]
    assert _run_case(baseline_case).document == _run_case(
        baseline_case, index=sq.index_from_fixture(only_tenant_a)
    ).document

    resp = _run_case(isolated_case)
    assert resp.http_status == ctrl["expected"]["http_status"]
    assert resp.document["total"] == ctrl["expected"]["total"]
    assert resp.document["ambiguous"] is ctrl["expected"]["ambiguous"]
    serialized = json.dumps(resp.document)
    for forbidden in ctrl["expected"]["forbidden_substrings"]:
        assert forbidden not in serialized

    tenant_of = {rec["id"]: rec["tenant_id"] for rec in CASES_DATA["inventory_records"]}
    for case in CASES:
        if case["request"]["plane"] != "private_user_device":
            continue
        case_resp = _run_case(case)
        if case_resp.http_status == 200:
            assert all(
                tenant_of[item["id"]] == case["request"]["tenant_id"]
                for item in case_resp.document["results"]
            )


def test_negative_control_plane_and_unit_field_load_rejection() -> None:
    ctrl = CONTROLS_BY_ID["NC-SRCH-002-PLANE-AND-UNIT-FIELD-LOAD-REJECTION"]

    with pytest.raises(api_errors.ContractValidationError):
        request_context.RequestContext(
            request_id="synthetic-catalog-tenant-context",
            plane=sq.Plane.SHARED_CATALOG,
            tenant_id=CASES_DATA["tenants"]["tenant_a"],
        )

    for unit_field in ctrl["unit_fields"]:
        bad_catalog = copy.deepcopy(CASES_DATA["catalog_records"])
        bad_catalog[0]["fields"][unit_field] = f"synthetic-{unit_field}"
        with pytest.raises(ValueError):
            sq.SearchIndex(bad_catalog, CASES_DATA["inventory_records"])

        bad_top_level = copy.deepcopy(CASES_DATA["catalog_records"])
        bad_top_level[0][unit_field] = f"synthetic-{unit_field}"
        with pytest.raises(ValueError):
            sq.SearchIndex(bad_top_level, CASES_DATA["inventory_records"])

    bad_inventory = copy.deepcopy(CASES_DATA["inventory_records"])
    bad_inventory[0]["tenant_id"] = None
    with pytest.raises(ValueError):
        sq.SearchIndex(CASES_DATA["catalog_records"], bad_inventory)

    wrong_cat_type = copy.deepcopy(CASES_DATA["catalog_records"])
    wrong_cat_type[0]["type"] = ctrl["invalid_catalog_type"]
    with pytest.raises(ValueError):
        sq.SearchIndex(wrong_cat_type, CASES_DATA["inventory_records"])

    wrong_inv_type = copy.deepcopy(CASES_DATA["inventory_records"])
    wrong_inv_type[0]["type"] = ctrl["invalid_inventory_type"]
    with pytest.raises(ValueError):
        sq.SearchIndex(CASES_DATA["catalog_records"], wrong_inv_type)

    bad_cat_field = copy.deepcopy(CASES_DATA["catalog_records"])
    bad_cat_field[0]["fields"][ctrl["unsearchable_catalog_field"]] = "synthetic-value"
    with pytest.raises(ValueError):
        sq.SearchIndex(bad_cat_field, CASES_DATA["inventory_records"])

    bad_inv_field = copy.deepcopy(CASES_DATA["inventory_records"])
    bad_inv_field[0]["fields"][ctrl["unsearchable_inventory_field"]] = "synthetic-value"
    with pytest.raises(ValueError):
        sq.SearchIndex(CASES_DATA["catalog_records"], bad_inv_field)


def test_negative_control_collector_per_type_authorization() -> None:
    ctrl = CONTROLS_BY_ID["NC-SRCH-003-COLLECTOR-PER-TYPE-AUTHORIZATION"]
    collector_resp = _run_case(CASES_BY_ID[ctrl["collector_case_id"]])
    assert collector_resp.http_status == 200
    assert collector_resp.document["types_searched"] == ctrl["expected"]["allowed_types"]
    assert all(
        item["type"] != ctrl["expected"]["forbidden_type"]
        for item in collector_resp.document["results"]
    )

    forbidden_resp = _run_case(CASES_BY_ID[ctrl["forbidden_type_case_id"]])
    assert forbidden_resp.http_status == ctrl["expected"]["denied_status"]
    assert forbidden_resp.document["code"] == ctrl["expected"]["denied_code"]
    api_errors.validate_problem_document(forbidden_resp.document)

    for plane, types in sq.TYPES.items():
        for result_type in types:
            route = sq.TYPE_ROUTE[result_type].format(tenant_id=CASES_DATA["tenants"]["tenant_a"])
            assert boundaries.plane_for(route) is plane


def test_negative_control_no_query_echo_and_projection_allowlist() -> None:
    ctrl = CONTROLS_BY_ID["NC-SRCH-004-NO-QUERY-ECHO-AND-PROJECTION-ALLOWLIST"]
    allowed_keys = set(ctrl["allowed_result_keys"])
    forbidden_keys = set(ctrl["forbidden_result_keys"])

    for case in CASES:
        resp = _run_case(case)
        if resp.http_status == 200:
            assert resp.headers["Content-Type"] == ctrl["expected"]["json_media_type"]
            for item in resp.document["results"]:
                assert set(item) == allowed_keys
                assert not (forbidden_keys & set(item))
        else:
            assert resp.headers["Content-Type"] == ctrl["expected"]["problem_media_type"]
            api_errors.validate_problem_document(resp.document)

    refusal_resp = _run_case(CASES_BY_ID[ctrl["refusal_case_id"]])
    serialized = json.dumps(refusal_resp.document)
    for token in ctrl["forbidden_echo_tokens"]:
        assert token not in serialized


def test_negative_control_nfkc_and_raw_cap_bounds(monkeypatch) -> None:
    ctrl = CONTROLS_BY_ID["NC-SRCH-005-NFKC-AND-RAW-CAP-BOUNDS"]
    with pytest.raises(sq.QueryRejected) as nfkc_exc:
        sq.parse_query(
            "x" * (sq.MAX_QUERY_LENGTH - 1) + ctrl["ligature_char"],
            sq.Plane.SHARED_CATALOG,
        )
    assert nfkc_exc.value.reason == ctrl["expected"]["reason"]

    real_normalize = sq.unicodedata.normalize

    def guarded(form, text):
        assert len(text) <= sq.RAW_LENGTH_CAP, "normalized an oversized raw query"
        return real_normalize(form, text)

    monkeypatch.setattr(sq.unicodedata, "normalize", guarded)
    with pytest.raises(sq.QueryRejected) as raw_exc:
        sq.parse_query("q" * ctrl["oversized_raw_length"], sq.Plane.SHARED_CATALOG)
    assert raw_exc.value.reason == ctrl["expected"]["reason"]


def test_negative_control_reference_module_mutations() -> None:
    ctrl = CONTROLS_BY_ID["NC-SRCH-006-REFERENCE-MODULE-MUTATIONS"]
    source = MODULE_PATH.read_text(encoding="utf-8")

    for mutation in ctrl["mutations"]:
        assert source.count(mutation["old"]) == 1, mutation["name"]
        mutant = load_search_module(
            source.replace(mutation["old"], mutation["new"]),
            name=f"search_query_995_mutant_{mutation['name'].replace('-', '_')}",
        )
        case = CASES_BY_ID[mutation["case_id"]]
        expected_summary = {
            key: val
            for key, val in case["expected"].items()
            if key in {"status", "ids", "ambiguous", "total", "code", "reason"}
        }
        assert _summarize_outcome(_run_case(case, module=mutant)) != expected_summary, mutation["name"]
