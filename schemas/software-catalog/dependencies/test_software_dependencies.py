"""Tests for the UAD Software Dependencies v1 contract (#720, UAD-E10-WP11-T01)."""

from __future__ import annotations

import copy
import json
import socket
import subprocess
import urllib.request
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import software_dependencies as sd  # noqa: E402
from software_dependencies import SoftwareDependenciesStore  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "dependencies.json"
SCHEMA = json.loads((HERE / "software-dependencies.schema.json").read_text(encoding="utf-8"))
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
LOCK = FIXTURE["lockfiles"]["synthetic-npm-lock"]
BUILD = FIXTURE["cases"][0]["operations"][0]["build_id"]


def _prepare(operation: dict) -> dict:
    op = {k: copy.deepcopy(v) for k, v in operation.items() if not k.startswith("expect")}
    if "lockfile_ref" in op:
        op["lockfile"] = copy.deepcopy(FIXTURE["lockfiles"][op.pop("lockfile_ref")])
    return op


def run_case(case: dict) -> tuple[list, SoftwareDependenciesStore]:
    store, failures = SoftwareDependenciesStore(), []
    for index, operation in enumerate(case["operations"]):
        result = store.apply(_prepare(operation))
        where = f"{case['case_id']} op {index}"
        if result["disposition"] != operation["expect"]:
            failures.append(f"{where}: {result}")
            continue
        if "expect_reason" in operation and result["reason"] != operation["expect_reason"]:
            failures.append(f"{where}: reason {result['reason']}")
        for key, value in operation.get("expect_fields", {}).items():
            if result.get(key) != value:
                failures.append(f"{where}: {key}={result.get(key)!r}")
        if "expect_edge_count" in operation and len(result["edge_ids"]) != operation["expect_edge_count"]:
            failures.append(f"{where}: {len(result['edge_ids'])} edges")
    if "expect_edge_count" in case and len(store.edges) != case["expect_edge_count"]:
        failures.append(f"{case['case_id']}: store holds {len(store.edges)} edges")
    for expected in case.get("expect_edges", []):
        matches = [r["edge"] for r in store.edges.values()
                   if (r["edge"]["from_node"], r["edge"]["target_node"]) == (expected["from_node"], expected["target_node"])]
        if len(matches) != 1 or any(matches[0][k] != v for k, v in expected.items()):
            failures.append(f"{case['case_id']}: edge {expected['target_node']} {matches}")
    return failures, store


def _recorded_store() -> SoftwareDependenciesStore:
    return run_case(FIXTURE["cases"][0])[1]


def test_fixture_metadata_matches_contract() -> None:
    assert FIXTURE["contract_version"] == sd.CONTRACT_VERSION
    assert FIXTURE["collection"] == sd.COLLECTION
    assert FIXTURE["input_contract"] and FIXTURE["output_shape"]
    for case in FIXTURE["cases"]:
        assert case["description"] and case["disposition"], case["case_id"]


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["case_id"] for c in FIXTURE["cases"]])
def test_each_case(case: dict) -> None:
    assert run_case(case)[0] == []


def _conforms(value, schema, path="$") -> list[str]:
    errors = []
    types = schema.get("type")
    if types is not None:
        allowed = types if isinstance(types, list) else [types]
        names = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
        if not any(isinstance(value, names[t]) for t in allowed):
            return [f"{path}: type"]
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: enum")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: const")
    if isinstance(value, dict):
        errors += [f"{path}.{k}: missing" for k in schema.get("required", []) if k not in value]
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            errors += [f"{path}.{k}: extra" for k in value if k not in props]
        for key, sub in props.items():
            if key in value:
                errors += _conforms(value[key], sub, f"{path}.{key}")
    return errors


def test_every_stored_record_conforms_to_the_schema() -> None:
    for case in FIXTURE["cases"]:
        for record in run_case(case)[1].edges.values():
            assert _conforms(record, SCHEMA) == [], record["edge"]["edge_id"]


def test_parsing_and_traversal_never_fetch_or_execute(monkeypatch) -> None:
    def refuse(*args, **kwargs):
        raise AssertionError("network or process use during dependency parsing")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    store = _recorded_store()
    assert store.apply({"operation": "traverse", "build_id": BUILD, "max_depth": 10, "max_nodes": 100})["disposition"] == "accepted"


def test_missing_version_is_never_inferred_from_the_constraint() -> None:
    edge = next(r["edge"] for r in _recorded_store().edges.values() if r["edge"]["target_node"] == "pkg:npm/delta")
    assert (edge["resolved_version"], edge["version_evidence"], edge["version_constraint"]) == (None, "missing", "^3.0.0")


def test_no_output_asserts_installation() -> None:
    store = _recorded_store()
    result = store.apply({"operation": "traverse", "build_id": BUILD, "max_depth": 10, "max_nodes": 100})
    text = json.dumps([result] + list(store.edges.values())).lower()
    assert "install" not in text


def test_long_cycle_is_bounded_and_reported() -> None:
    store = SoftwareDependenciesStore()
    names = [f"ring-{i:03d}" for i in range(200)]
    edges = [{"from_node": "root" if i == 0 else f"pkg:npm/{names[i - 1]}@1.0.0", "target": {"purl": f"pkg:npm/{n}"},
              "version_constraint": "1.0.0", "resolved_version": "1.0.0", "kind": "runtime", "optional": False,
              "platform_condition": None, "substitution": {"kind": "none"}, "locator": f"ring[{i}]"} for i, n in enumerate(names)]
    edges.append(dict(edges[1], from_node=f"pkg:npm/{names[-1]}@1.0.0", locator="ring[back]"))
    assert store.apply({"operation": "record_dependencies", "build_id": BUILD, "claim_origin": "submitted",
                        "source": {"source_id": "synthetic-ring", "recorded_at": "2026-01-01T00:00:00Z"}, "edges": edges})["disposition"] == "accepted"
    bounded = store.apply({"operation": "traverse", "build_id": BUILD, "max_depth": 64, "max_nodes": 10_000})
    assert bounded["truncated"] == ["max_depth"] and len(bounded["required"]) == 64
    full = store.apply({"operation": "traverse", "build_id": BUILD, "max_depth": 64, "max_nodes": 50})
    assert "max_nodes" in full["truncated"] and len(full["required"]) <= 50


def test_self_loop_and_component_detection() -> None:
    assert sd._cycles([("a", "a"), ("b", "c"), ("c", "b"), ("c", "d")]) == [["a"], ["b", "c"]]


class TestNegativeControls:
    """Weakened implementations must fail the fixture."""

    def _fixture_fails(self) -> bool:
        return any(run_case(case)[0] for case in FIXTURE["cases"])

    def test_treating_optional_as_required_is_caught(self, monkeypatch) -> None:
        original = sd.parse_npm_lockfile
        monkeypatch.setattr(sd, "parse_npm_lockfile", lambda lock: [dict(d, optional=False) for d in original(lock)])
        monkeypatch.setattr(sd, "NON_REQUIRING_KINDS", frozenset())
        assert self._fixture_fails()

    def test_ignoring_platform_conditions_is_caught(self, monkeypatch) -> None:
        monkeypatch.setattr(sd, "_platform_matches", lambda condition, platform: True)
        assert self._fixture_fails()

    def test_inferring_versions_from_constraints_is_caught(self, monkeypatch) -> None:
        original = sd.parse_npm_lockfile
        monkeypatch.setattr(sd, "parse_npm_lockfile", lambda lock: [
            dict(d, resolved_version=d["resolved_version"] or d["version_constraint"].lstrip("^~")) for d in original(lock)])
        assert self._fixture_fails()

    def test_missing_cycle_detection_is_caught(self, monkeypatch) -> None:
        monkeypatch.setattr(sd, "_cycles", lambda pairs: [])
        assert self._fixture_fails()
