"""Offline contract tests for UAD-E13-WP18-T01-ST01 (#1033).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/openapi/spec/`` against the parent T01 OpenAPI modules
(``services/api/openapi/spec/openapi_spec_builder.py``,
``services/api/openapi/spec/openapi_spec_lint.py``, and
``services/api/openapi/spec/openapi-v1.json``).

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import api_errors, pagination  # noqa: E402

OPENAPI_DIR = ROOT / "services" / "api" / "openapi" / "spec"
BUILDER_PATH = OPENAPI_DIR / "openapi_spec_builder.py"
LINT_PATH = OPENAPI_DIR / "openapi_spec_lint.py"
BASELINE_PATH = OPENAPI_DIR / "openapi-v1.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-18-openapi-spec.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "openapi" / "spec"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_module(name: str, path: Path, source: str | None = None) -> Any:
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(path)
        exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


builder = _load_module("openapi_spec_builder_st01_1033", BUILDER_PATH)
oalint = _load_module("openapi_spec_lint_st01_1033", LINT_PATH)

SPEC: dict[str, Any] = builder.build_spec()
BASELINE: dict[str, Any] = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

OPERATION_EXPECTATIONS = CASES_DATA["operation_expectations"]
CLIENT_SMOKE_CASES = CASES_DATA["client_smoke_cases"]
COMPATIBLE_DRIFT_CASES = CASES_DATA["compatible_drift_cases"]

LINT_CONTROLS = CONTROLS_DATA["lint_negative_controls"]
DRIFT_CONTROLS = CONTROLS_DATA["drift_breaking_controls"]
CLIENT_REFUSALS = CONTROLS_DATA["client_refusal_controls"]
MUTATION_CONTROLS = CONTROLS_DATA["module_mutation_controls"]

LINT_CONTROLS_BY_ID = {c["control_id"]: c for c in LINT_CONTROLS}
DRIFT_CONTROLS_BY_ID = {c["control_id"]: c for c in DRIFT_CONTROLS}
CLIENT_REFUSALS_BY_ID = {c["control_id"]: c for c in CLIENT_REFUSALS}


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


def _build_fixture_client(lint_mod: Any = oalint, calls: list[dict[str, Any]] | None = None) -> Any:
    source = lint_mod.generate_client(SPEC)
    for forbidden in ("import", "socket", "urllib", "http.client", "requests", "open("):
        assert forbidden not in source, forbidden
    namespace: dict[str, Any] = {}
    exec(compile(source, "<generated synthetic fixture client>", "exec"), namespace)
    fixtures: dict[tuple[str, str, tuple[tuple[str, Any], ...]], dict[str, Any]] = {}
    for call in calls if calls is not None else CLIENT_SMOKE_CASES:
        expected = call["expected_request"]
        fixtures[(call["operationId"], expected["path"], tuple(sorted(expected["query"].items())))] = call["response"]
    return namespace["FixtureClient"](fixtures, CASES_DATA["synthetic_request_id"])


@pytest.fixture(autouse=True)
def _block_live_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Offline ST01 contract suite must not touch live network")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


# --- 1. Layout, synthetic labeling, and baseline contract checks -----------------------------------


def test_fixture_layout_synthetic_markers_and_no_init_files() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "uad" / "e13" / "openapi" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e13.openapi.spec"
        assert payload["contract_version"] == SPEC["info"]["version"]
        assert payload["issue"] == 1033
        assert payload["parent_issue"] == 977
        assert payload["work_item"] == "UAD-E13-WP18-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E13-WP18-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    for group in (OPERATION_EXPECTATIONS, CLIENT_SMOKE_CASES, COMPATIBLE_DRIFT_CASES):
        assert group
        assert all(item.get("synthetic") is True for item in group)
    assert len({item["name"] for item in CLIENT_SMOKE_CASES}) == len(CLIENT_SMOKE_CASES)
    assert len({item["name"] for item in COMPATIBLE_DRIFT_CASES}) == len(COMPATIBLE_DRIFT_CASES)

    for group in (LINT_CONTROLS, DRIFT_CONTROLS, CLIENT_REFUSALS, MUTATION_CONTROLS):
        assert group
        assert all(item.get("synthetic") is True for item in group)
    assert len(LINT_CONTROLS_BY_ID) == len(LINT_CONTROLS)
    assert len(DRIFT_CONTROLS_BY_ID) == len(DRIFT_CONTROLS)
    assert len(CLIENT_REFUSALS_BY_ID) == len(CLIENT_REFUSALS)


def test_baseline_lint_and_diff_match_expected_output() -> None:
    expected = CASES_DATA["baseline_check_expected"]
    assert SPEC["openapi"] == expected["openapi_version"]
    assert SPEC["info"]["version"] == expected["spec_version"]
    ops = list(oalint.operations(SPEC))
    assert len(ops) == expected["operation_count"]
    assert builder.render(builder.build_spec()) == builder.render(SPEC)

    result = oalint.check(SPEC, BASELINE)
    assert result["lint"] == expected["lint_findings"]
    assert result["drift"] == expected["drift"]
    assert result["ok"] is expected["check_ok"]


@pytest.mark.parametrize("case", OPERATION_EXPECTATIONS, ids=[c["name"] for c in OPERATION_EXPECTATIONS])
def test_operation_contract_expectations(case: dict[str, Any]) -> None:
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


# --- 2. Fixture-only client smoke cases and refusals -----------------------------------------------


def test_generated_client_covers_all_operations_and_stays_offline() -> None:
    client = _build_fixture_client()
    for _, _, op in oalint.operations(SPEC):
        assert callable(getattr(client, op["operationId"]))


@pytest.mark.parametrize("case", CLIENT_SMOKE_CASES, ids=[c["name"] for c in CLIENT_SMOKE_CASES])
def test_fixture_client_smoke_cases(case: dict[str, Any]) -> None:
    client = _build_fixture_client()
    kwargs: dict[str, Any] = {"path_params": case["path_params"], "query": case["query"]}
    if "body" in case:
        kwargs["body"] = case["body"]

    response = getattr(client, case["operationId"])(**kwargs)
    assert len(client.sent) == 1
    sent = client.sent[0]
    assert {k: sent[k] for k in ("method", "path", "query")} == case["expected_request"]
    assert sent["headers"]["X-Request-Id"] == CASES_DATA["synthetic_request_id"]
    if "body" in case:
        assert sent["body"] == case["body"]

    _, _, op = next(t for t in oalint.operations(SPEC) if t[2]["operationId"] == case["operationId"])
    status = str(response["status"])
    declared = status if status in op["responses"] else f"{status[0]}XX"
    assert declared in op["responses"]
    body = response["body"]
    if response["status"] >= 400:
        document = api_errors.validate_problem_document(body).to_dict()
        assert document["code"] in op["responses"][status]["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]
    elif op["responses"][declared]["content"]["application/json"]["schema"].get("$ref") == "#/components/schemas/Page":
        assert set(body) == set(pagination.PAGE_FIELDS)


@pytest.mark.parametrize("control", CLIENT_REFUSALS, ids=[c["control_id"] for c in CLIENT_REFUSALS])
def test_fixture_client_refusal_negative_controls(control: dict[str, Any]) -> None:
    client = _build_fixture_client()
    with pytest.raises(ValueError, match=control["expected_error"]):
        getattr(client, control["operationId"])(
            path_params=control["path_params"],
            query=control["query"],
        )
    assert client.sent == []


# --- 3. Compatible drift cases ----------------------------------------------------------------------


@pytest.mark.parametrize("case", COMPATIBLE_DRIFT_CASES, ids=[c["name"] for c in COMPATIBLE_DRIFT_CASES])
def test_compatible_drift_cases_have_no_breaking_changes_and_require_repin(
    case: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = _apply_edits(BASELINE, case.get("base_edits", []))
    changed = _apply_edits(base, case["edits"])

    drift = oalint.diff(base, changed)
    assert drift["breaking"] == [], drift
    assert any(case["expected_compatible_substring"] in msg for msg in drift["compatible"]), drift

    gate = oalint.check(changed, base)
    assert not gate["ok"]
    assert not any("incompatible drift" in p for p in gate["problems"])
    assert any("re-pin" in p for p in gate["problems"])

    # Compatible drift may be re-pinned without a major version bump.
    target = tmp_path / "openapi-v1.json"
    target.write_text(builder.render(base), encoding="utf-8")
    monkeypatch.setattr(oalint, "BASELINE", target)
    stub_builder = type(
        "StubBuilder",
        (),
        {
            "api_errors": api_errors,
            "build_spec": staticmethod(lambda: changed),
            "render": staticmethod(builder.render),
        },
    )()
    monkeypatch.setattr(oalint, "_builder", lambda: stub_builder)
    assert oalint.main(["--write-baseline"]) == 0
    assert json.loads(target.read_text(encoding="utf-8")) == changed


# --- 4. Lint and incompatible drift negative controls -----------------------------------------------


@pytest.mark.parametrize("control", LINT_CONTROLS, ids=[c["control_id"] for c in LINT_CONTROLS])
def test_lint_negative_controls(control: dict[str, Any]) -> None:
    mutated = _apply_edits(SPEC, control["edits"])
    findings = oalint.lint(mutated)
    assert any(control["expected_finding"] in finding for finding in findings), (control["control_id"], findings)


@pytest.mark.parametrize("control", DRIFT_CONTROLS, ids=[c["control_id"] for c in DRIFT_CONTROLS])
def test_incompatible_drift_negative_controls(
    control: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = _apply_edits(BASELINE, control.get("base_edits", []))
    changed = _apply_edits(base, control["edits"])

    drift = oalint.diff(base, changed)
    assert any(control["expected_breaking"] in msg for msg in drift["breaking"]), (control["control_id"], drift)

    gate = oalint.check(changed, base)
    assert not gate["ok"]
    assert any("incompatible drift" in problem for problem in gate["problems"]), gate

    bumped = _apply_edits(changed, [{"op": "replace", "path": "/info/version", "value": "2.0.0"}])
    bumped_gate = oalint.check(bumped, base)
    assert not any("incompatible drift" in problem for problem in bumped_gate["problems"]), bumped_gate
    assert any("re-pin" in problem for problem in bumped_gate["problems"]), bumped_gate

    target = tmp_path / "openapi-v1.json"
    target.write_text(builder.render(base), encoding="utf-8")
    monkeypatch.setattr(oalint, "BASELINE", target)
    stub_builder = type(
        "StubBuilder",
        (),
        {
            "api_errors": api_errors,
            "build_spec": staticmethod(lambda: changed),
            "render": staticmethod(builder.render),
        },
    )()
    monkeypatch.setattr(oalint, "_builder", lambda: stub_builder)
    assert oalint.main(["--write-baseline"]) == 1
    assert json.loads(target.read_text(encoding="utf-8")) == base


# --- 5. Source-mutation invariant controls ----------------------------------------------------------


@pytest.mark.parametrize("control", MUTATION_CONTROLS, ids=[c["control_id"] for c in MUTATION_CONTROLS])
def test_module_mutation_controls_prove_guards_are_active(control: dict[str, Any]) -> None:
    source = LINT_PATH.read_text(encoding="utf-8")
    old_snippet = control["old_snippet"]
    new_snippet = control["new_snippet"]
    assert source.count(old_snippet) == 1, control["control_id"]

    mutant_name = f"openapi_spec_lint_mutant_{control['control_id'].lower().replace('-', '_')}"
    mutant = _load_module(mutant_name, LINT_PATH, source=source.replace(old_snippet, new_snippet))

    kind = control["kind"]
    if kind == "lint":
        target = LINT_CONTROLS_BY_ID[control["target_control"]]
        findings = mutant.lint(_apply_edits(SPEC, target["edits"]))
        assert not any(target["expected_finding"] in f for f in findings)
    elif kind == "drift":
        target = DRIFT_CONTROLS_BY_ID[control["target_control"]]
        base = _apply_edits(BASELINE, target.get("base_edits", []))
        changed = _apply_edits(base, target["edits"])
        drift = mutant.diff(base, changed)
        assert not any(target["expected_breaking"] in b for b in drift["breaking"])
    elif kind == "check":
        target = DRIFT_CONTROLS_BY_ID[control["target_control"]]
        changed = _apply_edits(BASELINE, target["edits"])
        gate = mutant.check(changed, BASELINE)
        assert not any("incompatible drift" in p for p in gate["problems"])
    elif kind == "client":
        target = CLIENT_REFUSALS_BY_ID[control["target_control"]]
        client = _build_fixture_client(lint_mod=mutant)
        with pytest.raises(KeyError):
            getattr(client, target["operationId"])(
                path_params=target["path_params"],
                query=target["query"],
            )
    else:
        pytest.fail(f"Unsupported mutation control kind: {kind!r}")
