"""Offline stdlib-only contract verification suite for UAD-E13-WP18-T01-ST02 (#1034).

Verifies the E13-18 OpenAPI 3.1 Specification contract
(``docs/architecture/contracts/e13-18-openapi-spec.md``) and parent T01 modules
(``services/api/openapi/spec/openapi_spec_builder.py``,
``services/api/openapi/spec/openapi_spec_lint.py``, and
``services/api/openapi/spec/openapi-v1.json``, #977) against the sibling ST01
synthetic fixtures (``tests/fixtures/uad/e13/openapi/spec/``, #1033) and the
parent T01 fixture (``services/api/openapi/spec/openapi-spec-fixtures.json``).

Package-specific invariant verified:
    Cover authorization, error examples, filters, pagination and visibility;
    fail CI for incompatible drift.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
from dataclasses import fields
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT, ROOT / "packages"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    pagination,
    request_context,
)

WORK_ITEM_ID = "UAD-E13-WP18-T01-ST02"
ISSUE_NUMBER = 1034
PARENT_WORK_ITEM_ID = "UAD-E13-WP18-T01"
PARENT_ISSUE_NUMBER = 977
SIBLING_WORK_ITEM_ID = "UAD-E13-WP18-T01-ST01"
SIBLING_ISSUE_NUMBER = 1033

PACKAGE_INVARIANT = (
    "Cover authorization, error examples, filters, pagination and visibility; "
    "fail CI for incompatible drift."
)

OPENAPI_DIR = ROOT / "services" / "api" / "openapi" / "spec"
BUILDER_PATH = OPENAPI_DIR / "openapi_spec_builder.py"
LINT_PATH = OPENAPI_DIR / "openapi_spec_lint.py"
BASELINE_PATH = OPENAPI_DIR / "openapi-v1.json"
PARENT_FIXTURE_PATH = OPENAPI_DIR / "openapi-spec-fixtures.json"
PARENT_TEST_PATH = OPENAPI_DIR / "test_api_openapi_spec.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "openapi" / "spec"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp18_st01_openapi_specification.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-18-openapi-spec.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP18-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP18-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP18-T01-ST02.md"

SYNTHETIC_CURSOR_SECRET = b"synthetic-e13-wp18-st02-key-32b!"
SYNTHETIC_REQUEST_ID = "synthetic-req-e13-wp18-st02"
SYNTHETIC_PARENT_REQUEST_ID = "req-openapi-smoke"


def _load_module(name: str, path: Path, source: str | None = None) -> Any:
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(path)
        exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


builder = _load_module("openapi_spec_builder_st02_1034", BUILDER_PATH)
oalint = _load_module("openapi_spec_lint_st02_1034", LINT_PATH)

SPEC: dict[str, Any] = builder.build_spec()
BASELINE: dict[str, Any] = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_OPERATION_EXPECTATIONS: list[dict[str, Any]] = ST01_CASES_DATA["operation_expectations"]
ST01_CLIENT_SMOKE_CASES: list[dict[str, Any]] = ST01_CASES_DATA["client_smoke_cases"]
ST01_COMPATIBLE_DRIFT_CASES: list[dict[str, Any]] = ST01_CASES_DATA["compatible_drift_cases"]

ST01_LINT_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["lint_negative_controls"]
ST01_DRIFT_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["drift_breaking_controls"]
ST01_CLIENT_REFUSALS: list[dict[str, Any]] = ST01_CONTROLS_DATA["client_refusal_controls"]
ST01_MUTATION_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["module_mutation_controls"]

ST01_LINT_CONTROLS_BY_ID = {c["control_id"]: c for c in ST01_LINT_CONTROLS}
ST01_DRIFT_CONTROLS_BY_ID = {c["control_id"]: c for c in ST01_DRIFT_CONTROLS}
ST01_CLIENT_REFUSALS_BY_ID = {c["control_id"]: c for c in ST01_CLIENT_REFUSALS}

PARENT_SMOKE_CALLS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["smoke_calls"]
PARENT_CLIENT_REFUSALS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["client_refusals"]
PARENT_LINT_CONTROLS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["lint_controls"]
PARENT_DRIFT_CONTROLS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["drift_controls"]

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-OTHER-E13-SERVICES",
        "area": "OpenAPI route definitions for E13 services lacking code route tables",
        "detail": (
            "As documented in docs/architecture/contracts/e13-18-openapi-spec.md Section 1 and Section 9, "
            "users profile, memberships, enrollments, observation/installation item and receipt services "
            "expose base path templates without route tables in code; search (#971) and history (#974) "
            "share E13-01 routes. Only the 25 operations from boundaries.ROUTE_RULES and catalog "
            "CATALOG_RESOURCES are generated and verified."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-18-openapi-spec.md",
        "contract_deferred_keyword": "other e13 services",
    },
    {
        "capability_id": "UNEXERCISED-PRIVATE-PLANE-FILTERS-AND-PAGINATION",
        "area": "Filter grammar (#972) and pagination (#973) bindings on private-plane reads",
        "detail": (
            "Deferred in Section 2 and Section 9: no private resource service binds #972 filter grammar "
            "or #973 pagination in route tables yet, so private-plane operations advertise zero query "
            "parameters and non-paged Document responses."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-18-openapi-spec.md",
        "contract_deferred_keyword": "private-plane filters and pagination",
    },
    {
        "capability_id": "UNEXERCISED-WRITE-STATUSES-AND-RESOURCE-SCHEMAS",
        "area": "Exact write 2xx status codes and per-resource body schemas",
        "detail": (
            "Deferred in Section 3 and Section 9: POST operations declare wildcard '2XX' responses and "
            "resource bodies use generic '#/components/schemas/Document' until E13-01 fixes per-endpoint "
            "write statuses and typed payload schemas."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-18-openapi-spec.md",
        "contract_deferred_keyword": "success statuses and bodies",
    },
    {
        "capability_id": "UNEXERCISED-OFFICIAL-OPENAPI-31-JSON-SCHEMA",
        "area": "External OpenAPI 3.1 official JSON Schema meta-schema validation",
        "detail": (
            "Deferred in Section 9: Python's standard library lacks a JSON Schema 2020-12 validator, "
            "so offline verification relies on structural and contract rules in openapi_spec_lint.py."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-18-openapi-spec.md",
        "contract_deferred_keyword": "external validation",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-HTTP-TRANSPORT-AND-DATABASE",
        "area": "Live HTTP server transport, JWT verification, and PostgreSQL persistence",
        "detail": (
            "Section 6 and the ST02 offline contract mandate zero live network or database I/O; "
            "client execution uses the generated FixtureClient table transport and catalog conformance "
            "probes run against in-memory catalog stores."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-18-openapi-spec.md",
        "contract_deferred_keyword": "no network",
    },
)


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside ST01/T01 offline execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _block_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "socket",
            side_effect=AssertionError("Offline ST02 contract suite must not touch live network"),
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("Offline ST02 contract suite must not touch live network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("Offline ST02 contract suite must not touch live network"),
        ),
    ):
        yield


def _apply_edits(document: dict[str, Any], edits: list[dict[str, Any]]) -> dict[str, Any]:
    """Apply RFC 6902 JSON-pointer subset (add, remove, replace) plus '@copy:<pointer>'."""
    doc = copy.deepcopy(document)

    def walk(pointer: str) -> tuple[Any, str]:
        parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.lstrip("/").split("/")]
        node: Any = doc
        for part in parts[:-1]:
            node = node[int(part)] if isinstance(node, list) else node[part]
        return node, parts[-1]

    for edit in edits:
        value = edit.get("value")
        if isinstance(value, str) and value.startswith("@copy:"):
            source, src_key = walk(value[len("@copy:") :])
            copied = copy.deepcopy(source[int(src_key)] if isinstance(source, list) else source[src_key])
            copied["operationId"] = f"{copied['operationId']}_copy"
            value = copied
        parent, key = walk(edit["path"])
        op = edit["op"]
        if op == "remove":
            del parent[int(key) if isinstance(parent, list) else key]
        elif op == "replace":
            parent[int(key) if isinstance(parent, list) else key] = value
        elif op == "add":
            if isinstance(parent, list):
                if key == "-":
                    parent.append(value)
                else:
                    parent.insert(int(key), value)
            else:
                parent[key] = value
        else:
            raise AssertionError(f"Unsupported edit op: {op!r}")
    return doc


def _build_fixture_client(
    lint_mod: Any = oalint,
    calls: list[dict[str, Any]] | None = None,
    request_id: str = SYNTHETIC_REQUEST_ID,
) -> Any:
    source = lint_mod.generate_client(SPEC)
    for forbidden in ("import", "socket", "urllib", "http.client", "requests", "open("):
        assert forbidden not in source, forbidden
    namespace: dict[str, Any] = {}
    exec(compile(source, "<generated synthetic fixture client>", "exec"), namespace)
    fixtures: dict[tuple[str, str, tuple[tuple[str, Any], ...]], dict[str, Any]] = {}
    for call in calls if calls is not None else ST01_CLIENT_SMOKE_CASES:
        expected = call["expected_request"]
        fixtures[(call["operationId"], expected["path"], tuple(sorted(expected["query"].items())))] = call["response"]
    return namespace["FixtureClient"](fixtures, request_id)


def _assert_smoke_call_result(call: dict[str, Any], *, request_id: str) -> None:
    client = _build_fixture_client(calls=[call], request_id=request_id)
    kwargs: dict[str, Any] = {"path_params": call["path_params"], "query": call["query"]}
    if "body" in call:
        kwargs["body"] = call["body"]

    response = getattr(client, call["operationId"])(**kwargs)
    assert len(client.sent) == 1
    sent = client.sent[0]
    assert {k: sent[k] for k in ("method", "path", "query")} == call["expected_request"]
    assert sent["headers"]["X-Request-Id"] == request_id
    if "body" in call:
        assert sent["body"] == call["body"]

    _, _, op = next(t for t in oalint.operations(SPEC) if t[2]["operationId"] == call["operationId"])
    status = str(response["status"])
    declared = status if status in op["responses"] else f"{status[0]}XX"
    assert declared in op["responses"], (status, sorted(op["responses"]))
    body = response["body"]
    if response["status"] >= 400:
        document = api_errors.validate_problem_document(body).to_dict()
        assert document["code"] in op["responses"][status]["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]
    elif op["responses"][declared]["content"]["application/json"]["schema"].get("$ref") == "#/components/schemas/Page":
        assert set(body) == set(pagination.PAGE_FIELDS)


def _query_params(op: dict[str, Any]) -> dict[str, dict[str, Any]]:
    resolved = [oalint.resolve(SPEC, p) for p in op.get("parameters", [])]
    return {p["name"]: p for p in resolved if p["in"] == "query"}


def _run_repin_in_tmp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    base_spec: dict[str, Any],
    candidate_spec: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    target = tmp_path / "openapi-v1.json"
    target.write_text(builder.render(base_spec), encoding="utf-8")
    monkeypatch.setattr(oalint, "BASELINE", target)
    stub_builder = type(
        "StubBuilder",
        (),
        {
            "api_errors": api_errors,
            "build_spec": staticmethod(lambda: candidate_spec),
            "render": staticmethod(builder.render),
        },
    )()
    monkeypatch.setattr(oalint, "_builder", lambda: stub_builder)
    exit_code = oalint.main(["--write-baseline"])
    return exit_code, json.loads(target.read_text(encoding="utf-8"))


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks across ST01 and T01 fixtures and summarize coverage."""
    lint_findings = oalint.lint(SPEC)
    gate = oalint.check(SPEC, BASELINE)
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e13_wp18_st02_openapi_specification_contract.py "
            "tests/contracts/test_e13_wp18_st01_openapi_specification.py "
            "services/api/openapi/spec/test_api_openapi_spec.py"
        ),
        "all_passed": not lint_findings and gate["ok"],
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "openapi_operations": sum(1 for _ in oalint.operations(SPEC)),
            "st01_operation_expectations": len(ST01_OPERATION_EXPECTATIONS),
            "st01_client_smoke_cases": len(ST01_CLIENT_SMOKE_CASES),
            "st01_compatible_drift_cases": len(ST01_COMPATIBLE_DRIFT_CASES),
            "st01_lint_controls": len(ST01_LINT_CONTROLS),
            "st01_drift_controls": len(ST01_DRIFT_CONTROLS),
            "st01_client_refusals": len(ST01_CLIENT_REFUSALS),
            "st01_mutation_controls": len(ST01_MUTATION_CONTROLS),
            "parent_t01_smoke_calls": len(PARENT_SMOKE_CALLS),
            "parent_t01_client_refusals": len(PARENT_CLIENT_REFUSALS),
            "parent_t01_lint_controls": len(PARENT_LINT_CONTROLS),
            "parent_t01_drift_controls": len(PARENT_DRIFT_CONTROLS),
        },
        "invariant_verified": {
            "authorization": True,
            "error_examples": True,
            "filters": True,
            "pagination": True,
            "visibility": True,
            "fail_ci_incompatible_drift": True,
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Contract layout, traceability, stdlib-only & synthetic safety --------------------------


def test_contract_artifacts_layout_no_init_files_and_synthetic_markers() -> None:
    """Verify required artifacts, non-package directories, unique basename, and synthetic markers."""
    for path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        BUILDER_PATH,
        LINT_PATH,
        BASELINE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.exists(), f"Missing expected artifact: {path}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "services" / "api" / "openapi",
        OPENAPI_DIR,
        ROOT / "tests" / "fixtures" / "uad" / "e13" / "openapi",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    for payload in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert payload["contract"] == "uad.e13.openapi.spec"
        assert payload["contract_version"] == SPEC["info"]["version"]
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert PARENT_FIXTURE_DATA["contract"] == "uad.e13.openapi.spec"
    assert PARENT_FIXTURE_DATA["contract_version"] == SPEC["info"]["version"]

    for text_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH, BASELINE_PATH, Path(__file__)):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"


def test_contract_doc_three_collections_and_stdlib_only_alignment() -> None:
    """Verify contract doc traceability, three-collections separation, and stdlib-only parent modules."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert "UAD-E13-WP18-T01" in contract_doc
    assert "#977" in contract_doc
    assert "#1033" in contract_doc and "#1034" in contract_doc
    assert "`tests/fixtures/uad/e13/openapi/spec/`" in contract_doc
    assert "`tests/contracts/uad/e13/openapi/spec/`" in contract_doc
    assert PACKAGE_INVARIANT in st02_prompt

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    for path in SPEC["paths"]:
        assert f"`{path}`" in contract_doc, path

    for py_path in (BUILDER_PATH, LINT_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names, f"{py_path.name} imports {alias.name}"
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, f"{py_path.name} imports {alias.name}"
                    assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, f"{py_path.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level > 0 or node.module.startswith("services."):
                    continue
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names, f"{py_path.name} imports from {node.module}"
                assert top not in FORBIDDEN_RUNTIME_IMPORTS, f"{py_path.name} imports {node.module}"
                assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, f"{py_path.name} imports {node.module}"


# --- 2. Deterministic build, baseline CI gate, and ST01 operation expectations -------------------


def test_deterministic_spec_build_baseline_match_and_cli_gate(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify deterministic OpenAPI 3.1 build, clean lint, zero drift, and CLI exit 0."""
    expected = ST01_CASES_DATA["baseline_check_expected"]
    assert SPEC["openapi"] == expected["openapi_version"]
    assert SPEC["info"]["version"] == expected["spec_version"]
    assert SPEC["jsonSchemaDialect"] == "https://spec.openapis.org/oas/3.1/dialect/base"
    assert sum(1 for _ in oalint.operations(SPEC)) == expected["operation_count"]

    assert builder.render(builder.build_spec()) == builder.render(SPEC)
    assert BASELINE_PATH.read_text(encoding="utf-8") == builder.render(BASELINE)
    assert SPEC == BASELINE

    result = oalint.check(SPEC, BASELINE)
    assert result["lint"] == expected["lint_findings"]
    assert result["drift"] == expected["drift"]
    assert result["problems"] == []
    assert result["ok"] is expected["check_ok"]

    assert oalint.main([]) == 0
    assert "PASS openapi lint and drift" in capsys.readouterr().out


@pytest.mark.parametrize(
    "case",
    ST01_OPERATION_EXPECTATIONS,
    ids=[c["name"] for c in ST01_OPERATION_EXPECTATIONS],
)
def test_st01_operation_contract_expectations(case: dict[str, Any]) -> None:
    """Verify every ST01 operation expectation against the generated OpenAPI specification."""
    op = SPEC["paths"][case["path"]][case["method"]]
    exp = case["expected"]

    assert op["operationId"] == case["operationId"]
    assert op["security"] == [{"uadBearer": [exp["scope"]]}]
    assert op["x-uad-principals"] == exp["principals"]
    assert op["x-uad-plane"] == exp["plane"]
    assert op["x-uad-visibility"] == exp["visibility"]
    assert op["x-uad-action"] == exp["action"]
    assert op["x-uad-device-bound"] is exp["device_bound"]

    resolved_params = [oalint.resolve(SPEC, p) for p in op["parameters"]]
    path_params = [p["name"] for p in resolved_params if p["in"] == "path"]
    query_params = sorted(p["name"] for p in resolved_params if p["in"] == "query")
    required_query = sorted(p["name"] for p in resolved_params if p["in"] == "query" and p.get("required"))

    assert path_params == exp["required_path_params"]
    assert query_params == exp["query_params"]
    if "required_query_params" in exp:
        assert required_query == exp["required_query_params"]

    assert ("requestBody" in op) is exp.get("has_request_body", False)
    success_status = exp["success_status"]
    assert success_status in op["responses"]
    schema_ref = op["responses"][success_status]["content"]["application/json"]["schema"]["$ref"]
    assert (schema_ref == "#/components/schemas/Page") is exp["paginated"]
    if exp["paginated"]:
        limit_param = next(p for p in resolved_params if p["in"] == "query" and p["name"] == "limit")
        assert limit_param["schema"]["maximum"] == exp["max_limit"]
    assert sorted(op["responses"]) == sorted([success_status, *exp["error_statuses"]])


# --- 3. Package-specific invariant pillars -----------------------------------------------------


def test_invariant_authorization_every_route_and_scheme_covered() -> None:
    """Invariant pillar 1 (Authorization): all E13-01 routes and catalog resources declare scopes/principals."""
    schemes = SPEC["components"]["securitySchemes"]
    assert set(schemes) == {"uadBearer"}
    assert schemes["uadBearer"]["type"] == "http"
    assert schemes["uadBearer"]["scheme"] == "bearer"
    assert schemes["uadBearer"]["bearerFormat"] == "UAD+JWT"

    expected_paths: set[str] = set()
    for rule in boundaries.ROUTE_RULES:
        if rule.template in (builder.hardware_api.BASE_PATH, builder.software_api.BASE_PATH):
            continue
        expected_paths.add(rule.template)
        for method, access in rule.methods.items():
            op = SPEC["paths"][rule.template][method.lower()]
            assert op["security"] == [{"uadBearer": [access.scope]}]
            assert op["x-uad-principals"] == sorted(p.value for p in access.principals)
            assert op["x-uad-action"] == access.action
            assert op["x-uad-device-bound"] is access.device_bound

    for api in (builder.hardware_api, builder.software_api):
        for resource in api.CATALOG_RESOURCES:
            expected_paths.add(resource.path)
            op = SPEC["paths"][resource.path]["get"]
            assert op["security"] == [{"uadBearer": ["catalog:read"]}]
            assert op["x-uad-principals"] == ["collector_service", "interactive_user"]
            assert op["x-uad-action"] == "read"
            assert op["x-uad-device-bound"] is False

    assert set(SPEC["paths"]) == expected_paths


def test_invariant_error_examples_and_problem_schema_conform_to_e13_01() -> None:
    """Invariant pillar 2 (Error examples): every error example is a validated E13-01 ProblemDocument."""
    examples = SPEC["components"]["examples"]
    assert set(examples) == set(api_errors.ERROR_CATALOG)
    for code, example in examples.items():
        doc = api_errors.validate_problem_document(example["value"]).to_dict()
        assert doc["code"] == code
        assert doc["status"] == api_errors.ERROR_CATALOG[code].http_status

    problem_schema = SPEC["components"]["schemas"]["Problem"]
    problem_field_names = {f.name for f in fields(api_errors.ProblemDocument)}
    assert problem_schema["additionalProperties"] is False
    assert set(problem_schema["properties"]) == problem_field_names
    assert set(problem_schema["required"]) == problem_field_names - {"details", "instance"}

    for path, method, op in oalint.operations(SPEC):
        for status in ("400", "401", "403"):
            assert status in op["responses"], (method, path, status)
        for status, resp in op["responses"].items():
            if status.startswith("2"):
                continue
            assert resp["headers"]["X-Request-Id"]["$ref"] == "#/components/headers/XRequestId"
            content = resp["content"][api_errors.PROBLEM_MEDIA_TYPE]
            assert content["schema"] == {"$ref": "#/components/schemas/Problem"}
            assert content["examples"]
            for code, ref_obj in content["examples"].items():
                resolved = oalint.resolve(SPEC, ref_obj)
                assert resolved["value"]["code"] == code
                assert str(resolved["value"]["status"]) == status


def test_invariant_filters_and_pagination_match_catalog_dispatch_and_runtime_serve() -> None:
    """Invariant pillars 3 & 4 (Filters & Pagination): dispatch AST rules and offline serve() agree."""
    page_schema = SPEC["components"]["schemas"]["Page"]
    assert page_schema["additionalProperties"] is False
    assert set(page_schema["required"]) == set(pagination.PAGE_FIELDS)

    for api, folder in ((builder.hardware_api, "hardware"), (builder.software_api, "software")):
        rules = builder.catalog_dispatch_rules(api)
        fixture = api.load_fixture(ROOT / f"services/api/catalog/{folder}/fixtures.json")
        store_class = next(getattr(api, n) for n in dir(api) if n.endswith("CatalogStore"))
        store = store_class(fixture["catalog"])

        for resource in api.CATALOG_RESOURCES:
            rule = rules[re.sub(r"{[a-z_]+}$", "{item}", resource.path)]
            op = SPEC["paths"][resource.path]["get"]
            qparams = _query_params(op)
            expected_keys = rule["allowed"] | ({"limit", "cursor"} if rule["paginated"] else set())
            assert set(qparams) == expected_keys, resource.path
            assert {n for n, p in qparams.items() if p["required"]} == rule["required"], resource.path

            for name, param in qparams.items():
                if name not in ("limit", "cursor"):
                    assert param["schema"]["type"] == "string"
                    assert param["schema"]["minLength"] == 1
                    assert param["schema"]["maxLength"] == api.MAX_FILTER_LENGTH

            success_ref = op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
            assert (success_ref == "#/components/schemas/Page") is rule["paginated"], resource.path
            if rule["paginated"]:
                assert qparams["limit"]["schema"] == {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": api.MAX_PAGE_LIMIT,
                    "default": builder.DEFAULT_PAGE_LIMIT,
                }
                assert qparams["cursor"]["schema"] == {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": api.MAX_CURSOR_LENGTH,
                }
                assert "UAD_REQ_INVALID_CURSOR" in op["responses"]["400"]["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]
            assert ("404" in op["responses"]) is rule["not_found"], resource.path

            if "{" not in resource.path:
                ctx = request_context.RequestContext(
                    request_id=SYNTHETIC_REQUEST_ID,
                    plane=request_context.Plane.SHARED_CATALOG,
                )
                response = api.serve(
                    store,
                    method="GET",
                    path=resource.path,
                    context=ctx,
                    principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
                    scopes={"catalog:read"},
                    secret=SYNTHETIC_CURSOR_SECRET,
                    query={"zz_undeclared_synthetic": "1"},
                )
                assert response.http_status == 400, resource.path
                assert response.document["code"] == "UAD_REQ_INVALID_FORMAT", resource.path


def test_invariant_visibility_boundaries_private_vs_shared_plane() -> None:
    """Invariant pillar 5 (Visibility): tenant plane isolation and shared catalog unit-free parameters."""
    for path, method, op in oalint.operations(SPEC):
        resolved_params = [oalint.resolve(SPEC, p) for p in op["parameters"]]
        assert ("header", "X-Request-Id") in {(p["in"], p["name"]) for p in resolved_params}
        if op["x-uad-plane"] == "private_user_device":
            assert op["x-uad-visibility"] == "tenant"
            assert path.startswith("/api/v1/tenants/{tenant_id}/")
            tenant_param = next(p for p in resolved_params if p["in"] == "path" and p["name"] == "tenant_id")
            assert tenant_param["required"] is True
            assert tenant_param["schema"] == {"type": "string", "format": "uuid"}
            assert _query_params(op) == {}, (method, path)
            assert "Page" not in json.dumps(op["responses"]), (method, path)
        else:
            assert op["x-uad-plane"] == "shared_catalog"
            assert op["x-uad-visibility"] == "shared"
            assert not path.startswith("/api/v1/tenants/")
            for p in resolved_params:
                if p["in"] in ("path", "query"):
                    for tok in oalint.UNIT_PARAMETER_TOKENS:
                        assert tok not in p["name"], (path, p["name"])


# --- 4. Drift gate, fail-closed CI checks, lint controls, and mutation controls ----------------


@pytest.mark.parametrize(
    "case",
    ST01_COMPATIBLE_DRIFT_CASES,
    ids=[c["name"] for c in ST01_COMPATIBLE_DRIFT_CASES],
)
def test_compatible_drift_requires_repin_and_allows_same_major(
    case: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify additive drift has zero breaking changes, fails unpinned gate, and re-pins cleanly."""
    base = _apply_edits(BASELINE, case.get("base_edits", []))
    changed = _apply_edits(base, case["edits"])

    drift = oalint.diff(base, changed)
    assert drift["breaking"] == [], drift
    assert any(case["expected_compatible_substring"] in msg for msg in drift["compatible"]), drift

    gate = oalint.check(changed, base)
    assert not gate["ok"]
    assert not any("incompatible drift" in p for p in gate["problems"])
    assert any("re-pin" in p for p in gate["problems"])

    exit_code, written = _run_repin_in_tmp(tmp_path, monkeypatch, base_spec=base, candidate_spec=changed)
    assert exit_code == 0
    assert written == changed


@pytest.mark.parametrize(
    "control",
    ST01_LINT_CONTROLS,
    ids=[c["control_id"] for c in ST01_LINT_CONTROLS],
)
def test_st01_lint_negative_controls(control: dict[str, Any]) -> None:
    """Verify every ST01 lint negative control fails structural/contract lint."""
    mutated = _apply_edits(SPEC, control["edits"])
    findings = oalint.lint(mutated)
    assert any(control["expected_finding"] in finding for finding in findings), (control["control_id"], findings)


@pytest.mark.parametrize(
    "control",
    PARENT_LINT_CONTROLS,
    ids=[c["name"] for c in PARENT_LINT_CONTROLS],
)
def test_parent_t01_lint_controls(control: dict[str, Any]) -> None:
    """Verify every parent T01 lint control fails lint."""
    findings = oalint.lint(_apply_edits(SPEC, control["edits"]))
    assert any(control["expected"] in finding for finding in findings), (control["name"], findings)


@pytest.mark.parametrize(
    "control",
    ST01_DRIFT_CONTROLS,
    ids=[c["control_id"] for c in ST01_DRIFT_CONTROLS],
)
def test_st01_incompatible_drift_fails_ci_and_refuses_repin_without_major_bump(
    control: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invariant pillar 6 (Fail CI for incompatible drift): breaking drift blocks check() and --write-baseline."""
    base = _apply_edits(BASELINE, control.get("base_edits", []))
    changed = _apply_edits(base, control["edits"])

    drift = oalint.diff(base, changed)
    assert any(control["expected_breaking"] in msg for msg in drift["breaking"]), (control["control_id"], drift)

    gate = oalint.check(changed, base)
    assert not gate["ok"]
    assert any("incompatible drift" in problem for problem in gate["problems"]), gate

    exit_code, on_disk = _run_repin_in_tmp(tmp_path, monkeypatch, base_spec=base, candidate_spec=changed)
    assert exit_code == 1
    assert on_disk == base

    bumped = _apply_edits(changed, [{"op": "replace", "path": "/info/version", "value": "2.0.0"}])
    bumped_gate = oalint.check(bumped, base)
    assert not any("incompatible drift" in problem for problem in bumped_gate["problems"]), bumped_gate
    assert any("re-pin" in problem for problem in bumped_gate["problems"]), bumped_gate

    bumped_exit, bumped_written = _run_repin_in_tmp(tmp_path, monkeypatch, base_spec=base, candidate_spec=bumped)
    if oalint.lint(bumped):
        assert bumped_exit == 1
        assert bumped_written == base
    else:
        assert bumped_exit == 0
        assert bumped_written == bumped


@pytest.mark.parametrize(
    "control",
    PARENT_DRIFT_CONTROLS,
    ids=[c["name"] for c in PARENT_DRIFT_CONTROLS],
)
def test_parent_t01_drift_controls(control: dict[str, Any]) -> None:
    """Verify every parent T01 drift control matches its breaking/compatible classification."""
    base = _apply_edits(BASELINE, control.get("base_edits", []))
    changed = _apply_edits(base, control["edits"])
    drift = oalint.diff(base, changed)
    (kind, expected_text), = control["expected"].items()
    assert any(expected_text in change for change in drift[kind]), drift
    if kind == "compatible":
        assert drift["breaking"] == [], drift
    else:
        assert not oalint.check(changed, base)["ok"]


@pytest.mark.parametrize(
    "control",
    ST01_MUTATION_CONTROLS,
    ids=[c["control_id"] for c in ST01_MUTATION_CONTROLS],
)
def test_st01_source_mutation_controls_prove_guards_are_active(control: dict[str, Any]) -> None:
    """Verify mutating lint/diff/check/client guards in an in-memory copy lets controls slip past."""
    source = LINT_PATH.read_text(encoding="utf-8")
    old_snippet = control["old_snippet"]
    new_snippet = control["new_snippet"]
    assert source.count(old_snippet) == 1, control["control_id"]

    mutant_name = f"openapi_spec_lint_st02_mutant_{control['control_id'].lower().replace('-', '_')}"
    mutant = _load_module(mutant_name, LINT_PATH, source=source.replace(old_snippet, new_snippet))

    kind = control["kind"]
    if kind == "lint":
        target = ST01_LINT_CONTROLS_BY_ID[control["target_control"]]
        findings = mutant.lint(_apply_edits(SPEC, target["edits"]))
        assert not any(target["expected_finding"] in f for f in findings)
    elif kind == "drift":
        target = ST01_DRIFT_CONTROLS_BY_ID[control["target_control"]]
        base = _apply_edits(BASELINE, target.get("base_edits", []))
        changed = _apply_edits(base, target["edits"])
        drift = mutant.diff(base, changed)
        assert not any(target["expected_breaking"] in b for b in drift["breaking"])
    elif kind == "check":
        target = ST01_DRIFT_CONTROLS_BY_ID[control["target_control"]]
        changed = _apply_edits(BASELINE, target["edits"])
        gate = mutant.check(changed, BASELINE)
        assert not any("incompatible drift" in p for p in gate["problems"])
    elif kind == "client":
        target = ST01_CLIENT_REFUSALS_BY_ID[control["target_control"]]
        client = _build_fixture_client(lint_mod=mutant)
        with pytest.raises(KeyError):
            getattr(client, target["operationId"])(
                path_params=target["path_params"],
                query=target["query"],
            )
    else:
        pytest.fail(f"Unsupported mutation control kind: {kind!r}")


# --- 5. Fixture-only client generation, smoke calls, and refusals ------------------------------


def test_generated_fixture_client_has_all_operations_and_zero_network_imports() -> None:
    """Verify generated FixtureClient exposes all 25 operations and contains no network/file imports."""
    client = _build_fixture_client()
    op_ids = [op["operationId"] for _, _, op in oalint.operations(SPEC)]
    assert len(op_ids) == 25
    for op_id in op_ids:
        assert callable(getattr(client, op_id))


@pytest.mark.parametrize(
    "case",
    ST01_CLIENT_SMOKE_CASES,
    ids=[c["name"] for c in ST01_CLIENT_SMOKE_CASES],
)
def test_st01_fixture_client_smoke_cases(case: dict[str, Any]) -> None:
    """Execute every ST01 fixture-only client smoke case offline."""
    _assert_smoke_call_result(case, request_id=ST01_CASES_DATA["synthetic_request_id"])


@pytest.mark.parametrize(
    "call",
    PARENT_SMOKE_CALLS,
    ids=[c["name"] for c in PARENT_SMOKE_CALLS],
)
def test_parent_t01_fixture_client_smoke_calls(call: dict[str, Any]) -> None:
    """Execute every parent T01 fixture-only client smoke call offline."""
    _assert_smoke_call_result(call, request_id=SYNTHETIC_PARENT_REQUEST_ID)


@pytest.mark.parametrize(
    "control",
    ST01_CLIENT_REFUSALS,
    ids=[c["control_id"] for c in ST01_CLIENT_REFUSALS],
)
def test_st01_fixture_client_refusals(control: dict[str, Any]) -> None:
    """Verify every ST01 pre-dispatch client refusal raises ValueError before recording sent requests."""
    client = _build_fixture_client()
    with pytest.raises(ValueError, match=control["expected_error"]):
        getattr(client, control["operationId"])(
            path_params=control["path_params"],
            query=control["query"],
        )
    assert client.sent == []


@pytest.mark.parametrize(
    "refusal",
    PARENT_CLIENT_REFUSALS,
    ids=[c["name"] for c in PARENT_CLIENT_REFUSALS],
)
def test_parent_t01_fixture_client_refusals(refusal: dict[str, Any]) -> None:
    """Verify every parent T01 client refusal raises ValueError before dispatch."""
    client = _build_fixture_client(calls=PARENT_SMOKE_CALLS, request_id=SYNTHETIC_PARENT_REQUEST_ID)
    with pytest.raises(ValueError, match=refusal["expected"]):
        getattr(client, refusal["operationId"])(
            path_params=refusal["path_params"],
            query=refusal["query"],
        )
    assert client.sent == []


# --- 6. Scoped verification report & explicit unexercised capabilities -------------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic ST02 verification report and explicit unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "openapi_operations": 25,
        "st01_operation_expectations": 7,
        "st01_client_smoke_cases": 10,
        "st01_compatible_drift_cases": 8,
        "st01_lint_controls": 23,
        "st01_drift_controls": 23,
        "st01_client_refusals": 8,
        "st01_mutation_controls": 4,
        "parent_t01_smoke_calls": 7,
        "parent_t01_client_refusals": 5,
        "parent_t01_lint_controls": 8,
        "parent_t01_drift_controls": 18,
    }
    assert all(report["invariant_verified"].values())

    contract_doc_lower = CONTRACT_DOC_PATH.read_text(encoding="utf-8").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        assert (ROOT / item["evidence_ref"]).exists()
        assert item["contract_deferred_keyword"] in contract_doc_lower
