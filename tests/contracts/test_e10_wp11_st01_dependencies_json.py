"""Offline contract tests for UAD-E10-WP11-T01-ST01 (#741).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/dependencies.json`` against
``schemas/software-catalog/dependencies/software_dependencies.py`` and verifies
positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 4 documented ST01/T01 cases
  (``lockfile_cycle_optional_platform_missing_version``, ``bounded_traversal``,
  ``claim_origins_distinct_service_and_replace``, ``refusals_fail_closed``)
  replayed against ``SoftwareDependenciesStore`` and validated against
  ``software-dependencies.schema.json`` with exact expected dispositions,
  fields, edges, and refusal reasons
- npm lockfile v3 parsing as pure data (nested vs hoisted resolution, scoped
  packages, ``npm:`` aliases, ``overrides``, platform conditions, missing
  version evidence never inferred, zero network/process execution)
- Bounded transitive traversal (``max_depth`` 1..64, ``max_nodes`` 1..10000),
  truncation reporting, iterative Tarjan cycle/self-loop SCC reporting, and
  non-requiring semantics for ``optional``, ``peer``, and ``service`` edges
- Distinct claim origins (``submitted``, ``observed``, ``inferred``) never
  merged or upgraded, zero ``installed`` assertions, atomic batch recording,
  and fail-closed refusals for forbidden keys and invalid inputs

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

DEPS_DIR = ROOT / "schemas" / "software-catalog" / "dependencies"
PKG_ID_DIR = ROOT / "schemas" / "software-catalog" / "package-identifiers"
VERSIONS_DIR = ROOT / "schemas" / "software-catalog" / "versions"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "dependencies.json"
MODULE_PATH = DEPS_DIR / "software_dependencies.py"
SCHEMA_PATH = DEPS_DIR / "software-dependencies.schema.json"
PARENT_TEST_PATH = DEPS_DIR / "test_software_dependencies.py"
README_PATH = DEPS_DIR / "README.md"
PURL_MODULE_PATH = PKG_ID_DIR / "purl.py"
VERSIONS_MODULE_PATH = VERSIONS_DIR / "software_versions.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "dependencies.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP11-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP11-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "lockfile_cycle_optional_platform_missing_version",
    "bounded_traversal",
    "claim_origins_distinct_service_and_replace",
    "refusals_fail_closed",
)

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "socket",
        "http.client",
        "http.server",
        "urllib.request",
        "requests",
        "httpx",
        "subprocess",
        "ftplib",
        "ssl",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a Python module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_SD_MOD = _load_module("uad_e10_wp11_st01_software_dependencies", MODULE_PATH)
_SV_MOD = _load_module("uad_e10_wp11_st01_software_versions", VERSIONS_MODULE_PATH)

COLLECTION: str = _SD_MOD.COLLECTION
CONTRACT_VERSION: str = _SD_MOD.CONTRACT_VERSION
KINDS: tuple[str, ...] = _SD_MOD.KINDS
NON_REQUIRING_KINDS: frozenset[str] = _SD_MOD.NON_REQUIRING_KINDS
SUBSTITUTIONS: tuple[str, ...] = _SD_MOD.SUBSTITUTIONS
CLAIM_ORIGINS: tuple[str, ...] = _SD_MOD.CLAIM_ORIGINS
LOCKFILE_FORMATS: tuple[str, ...] = _SD_MOD.LOCKFILE_FORMATS
MAX_DEPTH_LIMIT: int = _SD_MOD.MAX_DEPTH_LIMIT
MAX_NODES_LIMIT: int = _SD_MOD.MAX_NODES_LIMIT
ROOT_NODE: str = _SD_MOD.ROOT
DependencyRefused = _SD_MOD.DependencyRefused
SoftwareDependenciesStore = _SD_MOD.SoftwareDependenciesStore
parse_npm_lockfile = _SD_MOD.parse_npm_lockfile
FORBIDDEN_KEYS: set[str] = _SV_MOD.FORBIDDEN_KEYS
find_forbidden_keys = _SV_MOD.find_forbidden_keys

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
BUILD_UUID_A = "6d2f8a41-9c3e-4b7d-a5e1-2f0c8b6d4a93"
BUILD_UUID_B = "0a7e3c95-1d4b-4f62-8e9a-5b3c7d1f2e48"


def _prepare_operation(operation: dict[str, Any]) -> dict[str, Any]:
    op = {k: copy.deepcopy(v) for k, v in operation.items() if not k.startswith("expect")}
    if "lockfile_ref" in op:
        op["lockfile"] = copy.deepcopy(FIXTURE["lockfiles"][op.pop("lockfile_ref")])
    return op


def _apply_offline(store: SoftwareDependenciesStore, operation: dict[str, Any]) -> dict[str, Any]:
    with (
        unittest.mock.patch.object(
            socket.socket, "connect", side_effect=AssertionError("unexpected socket.connect")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected socket.create_connection")
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("unexpected subprocess.Popen")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("unexpected urllib.request.urlopen")
        ),
    ):
        return store.apply(copy.deepcopy(operation))


def _conforms_to_schema(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate stored dependency record against software-dependencies.schema.json (stdlib-only)."""
    errors: list[str] = []
    types = schema.get("type")
    if types is not None:
        allowed = types if isinstance(types, list) else [types]
        type_map = {
            "object": dict,
            "array": list,
            "string": str,
            "boolean": bool,
            "null": type(None),
        }
        if not any(
            isinstance(value, type_map[t]) and not (t != "boolean" and isinstance(value, bool))
            for t in allowed
        ):
            return [f"{path}: expected type {allowed}, got {type(value).__name__}"]

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string shorter than {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match pattern {schema['pattern']!r}")
        fmt = schema.get("format")
        if fmt == "uuid":
            try:
                parsed = uuid.UUID(value)
                if str(parsed) != value.lower():
                    errors.append(f"{path}: invalid UUID format {value!r}")
            except ValueError:
                errors.append(f"{path}: invalid UUID {value!r}")
        elif fmt == "date-time" and not ISO_DT_RE.fullmatch(value):
            errors.append(f"{path}: invalid ISO UTC date-time {value!r}")

    if isinstance(value, list) and "items" in schema:
        for idx, item in enumerate(value):
            errors.extend(_conforms_to_schema(item, schema["items"], f"{path}[{idx}]"))

    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}.{req}: missing required key")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}.{key}: unexpected additional property")
        for key, sub in props.items():
            if key in value:
                errors.extend(_conforms_to_schema(value[key], sub, f"{path}.{key}"))

    return errors


def _make_edge_draft(**overrides: Any) -> dict[str, Any]:
    draft: dict[str, Any] = {
        "from_node": "root",
        "target": {"purl": "pkg:npm/synthetic-example"},
        "version_constraint": "^1.0.0",
        "resolved_version": "1.2.3",
        "kind": "runtime",
        "optional": False,
        "platform_condition": None,
        "substitution": {"kind": "none"},
        "locator": "package-lock.json:node_modules/synthetic-example",
    }
    draft.update(overrides)
    return draft


def _make_record_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "record_dependencies",
        "target_collection": "software_catalog",
        "build_id": BUILD_UUID_A,
        "claim_origin": "submitted",
        "source": {
            "source_id": "synthetic-test-source",
            "source_type": "submission",
            "recorded_at": "2026-01-01T00:00:00Z",
        },
        "edges": [_make_edge_draft()],
    }
    op.update(overrides)
    return op


# ---------------------------------------------------------------------------
# 1. Deliverable structure, stdlib-only offline hygiene, schema & digest
# ---------------------------------------------------------------------------


def test_deliverables_structure_and_unique_test_basename() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        PURL_MODULE_PATH,
        VERSIONS_MODULE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    matches = list(ROOT.rglob(Path(__file__).name))
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_stdlib_only_and_no_network_imports() -> None:
    allowed_non_stdlib = {
        MODULE_PATH: {"software_versions"},
        PURL_MODULE_PATH: set(),
    }
    stdlib_names = sys.stdlib_module_names
    for path in (MODULE_PATH, PURL_MODULE_PATH):
        allowed = stdlib_names | allowed_non_stdlib[path]
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed, f"non-stdlib import {alias.name} in {path}"
                    assert alias.name not in FORBIDDEN_NETWORK_MODULES and top not in {
                        "socket",
                        "requests",
                        "httpx",
                        "subprocess",
                        "ftplib",
                        "ssl",
                    }, f"forbidden network/process import {alias.name} in {path}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in allowed, f"non-stdlib import {node.module} in {path}"
                assert node.module not in FORBIDDEN_NETWORK_MODULES and top not in {
                    "socket",
                    "requests",
                    "httpx",
                    "subprocess",
                    "ftplib",
                    "ssl",
                }, f"forbidden network/process import {node.module} in {path}"


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(text), f"secret-like pattern {pattern.pattern} matched fixture"

    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"
    assert FIXTURE["issue_refs"] == ["UAD-E10-WP11-T01"]
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["input_contract"] and FIXTURE["output_shape"]
    assert ".invalid" in FIXTURE["description"]
    for lock_name, lockfile in FIXTURE["lockfiles"].items():
        assert lock_name.startswith("synthetic-")
        assert lockfile["lockfileVersion"] == 3
        for entry in lockfile["packages"].values():
            resolved_url = entry.get("resolved")
            if resolved_url is not None:
                assert ".invalid/" in resolved_url

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"

    edge_props = SCHEMA["properties"]["edge"]["properties"]
    assert tuple(edge_props["kind"]["enum"]) == KINDS
    assert tuple(edge_props["substitution"]["properties"]["kind"]["enum"]) == SUBSTITUTIONS
    assert tuple(edge_props["claim_origin"]["enum"]) == CLAIM_ORIGINS
    assert edge_props["version_evidence"]["enum"] == ["present", "missing"]
    assert edge_props["source"]["properties"]["lockfile_format"]["enum"] == [*LOCKFILE_FORMATS, None]
    assert MAX_DEPTH_LIMIT == 64
    assert MAX_NODES_LIMIT == 10_000


# ---------------------------------------------------------------------------
# 2. Full fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_case_ids() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS)
    for case in CASES:
        assert case["description"] and case["disposition"], case["case_id"]
        assert isinstance(case["operations"], list) and case["operations"], case["case_id"]


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay_offline(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    store = SoftwareDependenciesStore()

    for idx, operation in enumerate(case["operations"]):
        before_edges = copy.deepcopy(store.edges)
        result = _apply_offline(store, _prepare_operation(operation))
        where = f"{case_id} op {idx} ({operation['operation']})"

        assert result["disposition"] == operation["expect"], f"{where}: {result!r}"
        if operation["expect"] == "refused":
            assert result["reason"] == operation["expect_reason"], where
            assert store.edges == before_edges, f"{where}: refused op mutated store"
            if result["reason"] == "forbidden_installation_or_tenant_data":
                assert isinstance(result.get("forbidden_fields"), list) and result["forbidden_fields"], where
        else:
            assert result["reason"] == "ok", where
            for field_name, expected_val in operation.get("expect_fields", {}).items():
                assert result.get(field_name) == expected_val, f"{where}: {field_name}"
            if "expect_edge_count" in operation:
                assert len(result["edge_ids"]) == operation["expect_edge_count"], where

    if "expect_edge_count" in case:
        assert len(store.edges) == case["expect_edge_count"], case_id

    for expected_edge in case.get("expect_edges", []):
        matches = [
            rec["edge"]
            for rec in store.edges.values()
            if (rec["edge"]["from_node"], rec["edge"]["target_node"])
            == (expected_edge["from_node"], expected_edge["target_node"])
        ]
        assert len(matches) == 1, f"{case_id}: expected 1 match for {expected_edge}, got {matches}"
        for key, val in expected_edge.items():
            assert matches[0][key] == val, f"{case_id}: edge {expected_edge['target_node']} field {key}"

    for record in store.edges.values():
        assert _conforms_to_schema(record, SCHEMA) == [], f"{case_id}: schema errors"
        assert find_forbidden_keys(record) == [], f"{case_id}: forbidden keys in stored record"
        serialized = json.dumps(record).lower()
        assert "install" not in serialized, f"{case_id}: stored record mentions install"


def test_fixture_operation_counts_and_refusal_summary() -> None:
    counts = {
        case["case_id"]: {
            "total": len(case["operations"]),
            "accepted": sum(1 for op in case["operations"] if op["expect"] == "accepted"),
            "refused": sum(1 for op in case["operations"] if op["expect"] == "refused"),
        }
        for case in CASES
    }
    assert counts == {
        "lockfile_cycle_optional_platform_missing_version": {"total": 5, "accepted": 5, "refused": 0},
        "bounded_traversal": {"total": 7, "accepted": 4, "refused": 3},
        "claim_origins_distinct_service_and_replace": {"total": 5, "accepted": 5, "refused": 0},
        "refusals_fail_closed": {"total": 14, "accepted": 1, "refused": 13},
    }


# ---------------------------------------------------------------------------
# 3. Lockfile parsing, substitutions, version evidence & platform conditions
# ---------------------------------------------------------------------------


def test_npm_lockfile_nested_vs_hoisted_scoped_and_negated_platform() -> None:
    lockfile = {
        "name": "synthetic-nested-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "dependencies": {
                    "@scope/pkg-a": "^1.0.0",
                    "shared": "^1.0.0",
                },
                "peerDependencies": {
                    "peer-required": "^1.0.0",
                },
            },
            "node_modules/@scope/pkg-a": {
                "version": "1.0.0",
                "dependencies": {
                    "shared": "^2.0.0",
                },
            },
            "node_modules/@scope/pkg-a/node_modules/shared": {
                "version": "2.1.0",
                "os": ["!win32"],
                "cpu": ["!ia32"],
            },
            "node_modules/shared": {
                "version": "1.0.5",
            },
            "node_modules/unversioned-entry": {
                "dependencies": {"ghost": "^1.0.0"},
            },
            "node_modules/peer-required": {
                "version": "1.4.0",
            },
        },
    }
    store = SoftwareDependenciesStore()
    rec = _apply_offline(
        store,
        {
            "operation": "record_dependencies",
            "target_collection": "software_catalog",
            "build_id": BUILD_UUID_A,
            "claim_origin": "submitted",
            "lockfile_format": "npm-package-lock-v3",
            "lockfile": lockfile,
            "source": {
                "source_id": "synthetic-nested-lock",
                "recorded_at": "2026-01-01T00:00:00Z",
            },
        },
    )
    assert rec["disposition"] == "accepted"
    assert rec["missing_version_evidence"] == []

    edges = {(r["edge"]["from_node"], r["edge"]["target_node"]): r["edge"] for r in store.edges.values()}
    # Root resolves hoisted shared@1.0.5 and scoped @scope/pkg-a@1.0.0
    assert ("root", "pkg:npm/%40scope/pkg-a@1.0.0") in edges
    assert ("root", "pkg:npm/shared@1.0.5") in edges
    # Nested node_modules takes precedence for @scope/pkg-a -> shared@2.1.0 with negated platform exclusion
    nested_edge = edges[("pkg:npm/%40scope/pkg-a@1.0.0", "pkg:npm/shared@2.1.0")]
    assert nested_edge["platform_condition"] == {
        "os_include": [],
        "os_exclude": ["win32"],
        "cpu_include": [],
        "cpu_exclude": ["ia32"],
    }
    assert nested_edge["source"]["locator"] == "node_modules/@scope/pkg-a/node_modules/shared"
    # Entry without version evidence produces no outgoing edge from unversioned-entry
    assert not any(k[0].startswith("pkg:npm/unversioned-entry") for k in edges)
    # Non-optional peer dependency still has kind=peer, optional=False, but is never required in traversal
    peer_edge = edges[("root", "pkg:npm/peer-required@1.4.0")]
    assert peer_edge["kind"] == "peer"
    assert peer_edge["optional"] is False

    win_trav = _apply_offline(
        store,
        {
            "operation": "traverse",
            "build_id": BUILD_UUID_A,
            "max_depth": 10,
            "max_nodes": 100,
            "platform": {"os": "win32", "cpu": "x64"},
        },
    )
    assert win_trav["disposition"] == "accepted"
    assert win_trav["required"] == ["pkg:npm/%40scope/pkg-a@1.0.0", "pkg:npm/shared@1.0.5"]
    assert win_trav["optional"] == ["pkg:npm/peer-required@1.4.0"]
    assert win_trav["excluded_by_platform"] == ["pkg:npm/shared@2.1.0"]

    linux_trav = _apply_offline(
        store,
        {
            "operation": "traverse",
            "build_id": BUILD_UUID_A,
            "max_depth": 10,
            "max_nodes": 100,
            "platform": {"os": "linux", "cpu": "x64"},
        },
    )
    assert linux_trav["required"] == [
        "pkg:npm/%40scope/pkg-a@1.0.0",
        "pkg:npm/shared@1.0.5",
        "pkg:npm/shared@2.1.0",
    ]
    assert linux_trav["excluded_by_platform"] == []


def test_alias_without_version_spec_defaults_to_star_constraint() -> None:
    lockfile = {
        "name": "synthetic-alias-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"my-alias": "npm:real-pkg"}},
            "node_modules/my-alias": {"name": "real-pkg", "version": "3.0.0"},
        },
    }
    drafts = parse_npm_lockfile(lockfile)
    assert len(drafts) == 1
    assert drafts[0]["target"] == {"purl": "pkg:npm/real-pkg"}
    assert drafts[0]["version_constraint"] == "*"
    assert drafts[0]["resolved_version"] == "3.0.0"
    assert drafts[0]["substitution"] == {"kind": "alias", "declared_name": "my-alias"}


# ---------------------------------------------------------------------------
# 4. Graph traversal, cycles, claim origins & non-installation invariants
# ---------------------------------------------------------------------------


def test_self_loop_three_cycle_and_bounded_ring_traversal() -> None:
    store = SoftwareDependenciesStore()
    names = [f"ring-synth-{i:03d}" for i in range(120)]
    edges = [
        _make_edge_draft(
            from_node="root" if i == 0 else f"pkg:npm/{names[i - 1]}@1.0.0",
            target={"purl": f"pkg:npm/{name}"},
            version_constraint="1.0.0",
            resolved_version="1.0.0",
            locator=f"ring[{i}]",
        )
        for i, name in enumerate(names)
    ]
    # Close ring and add a self-loop on node 0
    edges.append(
        _make_edge_draft(
            from_node=f"pkg:npm/{names[-1]}@1.0.0",
            target={"purl": f"pkg:npm/{names[0]}"},
            version_constraint="1.0.0",
            resolved_version="1.0.0",
            locator="ring[back]",
        )
    )
    edges.append(
        _make_edge_draft(
            from_node=f"pkg:npm/{names[0]}@1.0.0",
            target={"purl": f"pkg:npm/{names[0]}"},
            version_constraint="1.0.0",
            resolved_version="1.0.0",
            kind="test",
            optional=False,
            locator="ring[self]",
        )
    )
    rec = _apply_offline(store, _make_record_op(edges=edges))
    assert rec["disposition"] == "accepted"

    depth_bounded = _apply_offline(
        store,
        {"operation": "traverse", "build_id": BUILD_UUID_A, "max_depth": 64, "max_nodes": 10_000},
    )
    assert depth_bounded["truncated"] == ["max_depth"]
    assert len(depth_bounded["required"]) == 64
    assert depth_bounded["cycles"] == []

    node_bounded = _apply_offline(
        store,
        {"operation": "traverse", "build_id": BUILD_UUID_A, "max_depth": 64, "max_nodes": 25},
    )
    assert "max_nodes" in node_bounded["truncated"]
    assert len(node_bounded["required"]) <= 25

    assert _SD_MOD._cycles([("a", "a"), ("x", "y"), ("y", "z"), ("z", "x"), ("z", "w")]) == [
        ["a"],
        ["x", "y", "z"],
    ]


def test_claim_origins_never_merge_and_outputs_never_claim_installed() -> None:
    store = SoftwareDependenciesStore()
    for origin in CLAIM_ORIGINS:
        res = _apply_offline(
            store,
            _make_record_op(
                claim_origin=origin,
                source={
                    "source_id": "synthetic-shared-source",
                    "source_type": "submission",
                    "recorded_at": "2026-01-01T00:00:00Z",
                },
            ),
        )
        assert res["disposition"] == "accepted", origin

    # All 3 claim origins stay 3 separate records even with identical source_id and edge
    assert len(store.edges) == 3
    assert {r["edge"]["claim_origin"] for r in store.edges.values()} == set(CLAIM_ORIGINS)

    trav = _apply_offline(
        store,
        {"operation": "traverse", "build_id": BUILD_UUID_A, "max_depth": 10, "max_nodes": 100},
    )
    assert trav["disposition"] == "accepted"
    assert trav["claim_origin"] == "inferred"
    assert trav["required"] == ["pkg:npm/synthetic-example@1.2.3"]

    serialized = json.dumps([trav, list(store.edges.values())]).lower()
    assert "install" not in serialized


def test_non_matching_platform_blocks_transitive_children() -> None:
    store = SoftwareDependenciesStore()
    rec = _apply_offline(
        store,
        _make_record_op(
            edges=[
                _make_edge_draft(
                    from_node="root",
                    target={"purl": "pkg:npm/linux-gate"},
                    resolved_version="1.0.0",
                    platform_condition={"os": ["linux"]},
                    locator="gate",
                ),
                _make_edge_draft(
                    from_node="pkg:npm/linux-gate@1.0.0",
                    target={"purl": "pkg:npm/linux-child"},
                    resolved_version="1.0.0",
                    locator="child",
                ),
            ]
        ),
    )
    assert rec["disposition"] == "accepted"

    darwin_trav = _apply_offline(
        store,
        {
            "operation": "traverse",
            "build_id": BUILD_UUID_A,
            "max_depth": 10,
            "max_nodes": 100,
            "platform": {"os": "darwin", "cpu": "arm64"},
        },
    )
    assert darwin_trav["required"] == []
    assert darwin_trav["excluded_by_platform"] == ["pkg:npm/linux-gate@1.0.0"]


# ---------------------------------------------------------------------------
# 5. Comprehensive fail-closed refusal matrix & atomic batching
# ---------------------------------------------------------------------------


def test_forbidden_keys_and_collection_isolation_at_every_depth() -> None:
    store = SoftwareDependenciesStore()

    for col in ("user_data", "hardware_catalog", "other_collection"):
        assert _apply_offline(store, _make_record_op(target_collection=col)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }
        assert _apply_offline(
            store,
            {"operation": "traverse", "target_collection": col, "build_id": BUILD_UUID_A, "max_depth": 5, "max_nodes": 10},
        ) == {"disposition": "refused", "reason": "forbidden_target_collection"}

    for key in sorted(FORBIDDEN_KEYS):
        res = _apply_offline(store, _make_record_op(**{key: "synthetic-forbidden-value"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_installation_or_tenant_data", key
        assert key in res["forbidden_fields"], key

    for nested in ("install_path", "device_serial_hash"):
        res = _apply_offline(
            store,
            _make_record_op(edges=[_make_edge_draft(**{nested: "synthetic-value"})]),
        )
        assert res["disposition"] == "refused", nested
        assert res["reason"] == "forbidden_installation_or_tenant_data", nested
        assert nested in res["forbidden_fields"], nested

    # Explicit None for a forbidden key is allowed
    assert _apply_offline(store, _make_record_op(device_id=None))["disposition"] == "accepted"
    assert len(store.edges) == 1


def test_all_validation_refusal_reasons_and_atomic_batch_rollback() -> None:
    store = SoftwareDependenciesStore()

    refusal_cases: list[tuple[dict[str, Any], str]] = [
        ({"operation": "delete_dependencies"}, "unknown_operation"),
        (_make_record_op(build_id="not-a-uuid"), "invalid_build_id"),
        (_make_record_op(claim_origin="guessed"), "invalid_claim_origin"),
        (_make_record_op(source={"source_id": "", "recorded_at": "2026-01-01T00:00:00Z"}), "invalid_source"),
        (_make_record_op(source={"source_id": "s", "recorded_at": "2026-01-01"}), "invalid_source"),
        (_make_record_op(lockfile_format="poetry-lock-v1", lockfile={}), "unsupported_lockfile_format"),
        (_make_record_op(lockfile_format="npm-package-lock-v3", lockfile={"lockfileVersion": 2}), "invalid_lockfile"),
        (_make_record_op(edges=[]), "missing_edges"),
        (_make_record_op(edges="not-a-list"), "missing_edges"),
        (_make_record_op(edges=[_make_edge_draft(kind="optional")]), "invalid_kind"),
        (_make_record_op(edges=[_make_edge_draft(optional="yes")]), "invalid_optionality"),
        (_make_record_op(edges=[_make_edge_draft(resolved_version="   ")]), "invalid_version_evidence"),
        (_make_record_op(edges=[_make_edge_draft(resolved_version=123)]), "invalid_version_evidence"),
        (
            _make_record_op(edges=[_make_edge_draft(target={"service": "postgres"}, kind="runtime")]),
            "invalid_service_target",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(target={"service": "BAD SERVICE"}, kind="service")]),
            "invalid_service_target",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(target={"purl": "pkg:npm/a"}, kind="service")]),
            "invalid_service_target",
        ),
        (_make_record_op(edges=[_make_edge_draft(target={})]), "invalid_target"),
        (_make_record_op(edges=[_make_edge_draft(target={"name": "only-name"})]), "invalid_target"),
        (
            _make_record_op(edges=[_make_edge_draft(target={"purl": "pkg:npm/a", "service": "pg"}, kind="service")]),
            "invalid_service_target",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(target={"purl": "pkg:npm/a@1.0.0"})]),
            "invalid_target_purl",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(target={"purl": "pkg:npm/a?arch=amd64"})]),
            "invalid_target_purl",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(target={"purl": "pkg:npm/a#subpath"})]),
            "invalid_target_purl",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(target={"purl": "not-a-purl"})]),
            "invalid_target_purl",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(substitution={"kind": "patch"})]),
            "invalid_substitution",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(substitution={"kind": "replace", "replaced_purl": "bad"})]),
            "invalid_target_purl",
        ),
        (_make_record_op(edges=[_make_edge_draft(version_constraint=42)]), "invalid_version_constraint"),
        (_make_record_op(edges=[_make_edge_draft(from_node="")]), "invalid_from_node"),
        (
            _make_record_op(edges=[_make_edge_draft(platform_condition={"arch": ["x64"]})]),
            "invalid_platform_condition",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(platform_condition={"os": ["!"]})]),
            "invalid_platform_condition",
        ),
        (
            _make_record_op(edges=[_make_edge_draft(), _make_edge_draft(locator="second-copy")]),
            "duplicate_edge",
        ),
        (
            {
                "operation": "traverse",
                "build_id": BUILD_UUID_A,
                "max_depth": 0,
                "max_nodes": 100,
            },
            "invalid_traversal_bounds",
        ),
        (
            {
                "operation": "traverse",
                "build_id": BUILD_UUID_A,
                "max_depth": 10,
                "max_nodes": 10_001,
            },
            "invalid_traversal_bounds",
        ),
        (
            {
                "operation": "traverse",
                "build_id": BUILD_UUID_A,
                "max_depth": True,
                "max_nodes": 100,
            },
            "invalid_traversal_bounds",
        ),
        (
            {
                "operation": "traverse",
                "build_id": BUILD_UUID_A,
                "max_depth": 10,
                "max_nodes": 100,
                "kinds": ["unknown"],
            },
            "invalid_kind",
        ),
        (
            {
                "operation": "traverse",
                "build_id": BUILD_UUID_A,
                "max_depth": 10,
                "max_nodes": 100,
                "platform": {"os": "linux", "arch": "x64"},
            },
            "invalid_platform",
        ),
        (
            {
                "operation": "traverse",
                "build_id": BUILD_UUID_B,
                "max_depth": 10,
                "max_nodes": 100,
            },
            "no_edges_for_build",
        ),
    ]

    for op, expected_reason in refusal_cases:
        before = copy.deepcopy(store.edges)
        res = _apply_offline(store, op)
        assert res == {"disposition": "refused", "reason": expected_reason}, (op, res)
        assert store.edges == before

    # Atomic multi-edge rollback: 1 valid edge + 1 invalid edge stores 0 edges
    atomic_op = _make_record_op(
        edges=[
            _make_edge_draft(target={"purl": "pkg:npm/valid-first"}, locator="edge[0]"),
            _make_edge_draft(target={"purl": "pkg:npm/bad-second@1.0.0"}, locator="edge[1]"),
        ]
    )
    assert _apply_offline(store, atomic_op) == {"disposition": "refused", "reason": "invalid_target_purl"}
    assert store.edges == {}


# ---------------------------------------------------------------------------
# 6. Negative controls: weakened implementations must fail fixture replay
# ---------------------------------------------------------------------------


def _fixture_passes_all_cases() -> bool:
    for case in CASES:
        store = SoftwareDependenciesStore()
        for op in case["operations"]:
            res = store.apply(_prepare_operation(op))
            if res["disposition"] != op["expect"]:
                return False
            if "expect_reason" in op and res.get("reason") != op["expect_reason"]:
                return False
            for k, v in op.get("expect_fields", {}).items():
                if res.get(k) != v:
                    return False
            if "expect_edge_count" in op and len(res.get("edge_ids", [])) != op["expect_edge_count"]:
                return False
        if "expect_edge_count" in case and len(store.edges) != case["expect_edge_count"]:
            return False
    return True


def test_negative_controls_catch_contract_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _fixture_passes_all_cases() is True

    with monkeypatch.context() as mp:
        orig_parse = _SD_MOD.parse_npm_lockfile
        mp.setattr(_SD_MOD, "parse_npm_lockfile", lambda lock: [dict(d, optional=False) for d in orig_parse(lock)])
        mp.setattr(_SD_MOD, "NON_REQUIRING_KINDS", frozenset())
        assert _fixture_passes_all_cases() is False

    with monkeypatch.context() as mp:
        mp.setattr(_SD_MOD, "_platform_matches", lambda condition, platform: True)
        assert _fixture_passes_all_cases() is False

    with monkeypatch.context() as mp:
        orig_parse = _SD_MOD.parse_npm_lockfile
        mp.setattr(
            _SD_MOD,
            "parse_npm_lockfile",
            lambda lock: [dict(d, resolved_version=d["resolved_version"] or d["version_constraint"].lstrip("^~")) for d in orig_parse(lock)],
        )
        assert _fixture_passes_all_cases() is False

    with monkeypatch.context() as mp:
        mp.setattr(_SD_MOD, "_cycles", lambda pairs: [])
        assert _fixture_passes_all_cases() is False

    with monkeypatch.context() as mp:
        mp.setattr(_SD_MOD, "find_forbidden_keys", lambda payload: [])
        assert _fixture_passes_all_cases() is False
