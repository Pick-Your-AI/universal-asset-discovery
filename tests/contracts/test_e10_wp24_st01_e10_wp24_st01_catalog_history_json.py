"""Offline contract tests for UAD-E10-WP24-T01-ST01 (#754).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/catalog-history.json`` against the real
software catalog history module at
``schemas/software-catalog/catalog-history/software_catalog_history.py``:

- Verifies deliverable paths, globally unique test basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero secrets, and
  deterministic SHA-256 fixture digest.
- Replays all 14 planned ST01/T01 fixture cases (``CH-001`` through ``CH-014``)
  under mocked offline socket, subprocess, and file-open guards and asserts
  exact dispositions, refusal reasons, event metadata, historical/current
  views, and zero store mutation on refused operations.
- Verifies ST01 invariants and edge cases against ``CatalogHistoryStore`` and
  ``find_forbidden_keys``:
  * Append-only immutable event ledger (ingest, transition, correction,
    supersession, source release, redirect, dedup merge, dedup rollback).
  * Historical ``as_of`` folding resolves redirects, supersessions, lifecycle
    transitions, and dedup merges at exact timestamp boundaries without mutating
    prior snapshots.
  * License corrections never drop prior license values or advisory
    assertions in historical or current views.
  * ``submitted``, ``observed``, and ``inferred`` claim origins stay distinct.
  * Tenant, device, installation, serial, and user keys are refused at any depth.
  * Every documented refusal code fails closed without mutating store state.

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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

SCHEMA_DIR = ROOT / "schemas" / "software-catalog" / "catalog-history"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "catalog-history.json"
MODULE_PATH = SCHEMA_DIR / "software_catalog_history.py"
SCHEMA_PATH = SCHEMA_DIR / "catalog-history.schema.json"
PARENT_TEST_PATH = SCHEMA_DIR / "test_software_catalog_history.py"
README_PATH = SCHEMA_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "catalog-history.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP24-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP24-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CH_MOD = _load_module("uad_e10_wp24_st01_catalog_history", MODULE_PATH)

COLLECTION: str = _CH_MOD.COLLECTION
CONTRACT_VERSION: str = _CH_MOD.CONTRACT_VERSION
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _CH_MOD.FORBIDDEN_KEY_SUBSTRINGS
VALID_KINDS: tuple[str, ...] = _CH_MOD.VALID_KINDS
VALID_SOURCES: tuple[str, ...] = _CH_MOD.VALID_SOURCES
CatalogHistoryStore = _CH_MOD.CatalogHistoryStore
find_forbidden_keys = _CH_MOD.find_forbidden_keys

EXPECTED_CASE_NAMES = (
    "CH-001-TWO-INGESTIONS",
    "CH-002-RETRACTED-RELEASE",
    "CH-003-LICENSE-CORRECTION",
    "CH-004-SUPERSESSION",
    "CH-005-SOURCE-RELEASE",
    "CH-006-REDIRECT-RESOLVES-AT-AS-OF",
    "CH-007-DEDUP-ROLLBACK",
    "CH-008-NO-LOSS-OF-ADVISORY-ASSERTIONS",
    "CH-009-FORBIDDEN-KEYS",
    "CH-010-SOURCES-DISTINCT",
    "CH-011-UNKNOWN-ENTRY-VIEW",
    "CH-012-INVALID-TRANSITION",
    "CH-013-HISTORY-APPEND-ONLY",
    "CH-014-UNKNOWN-OPERATION",
)

EXPECTED_HISTORY_PROJECTION_KEYS = frozenset(
    {"redirect_to", "superseded_by", "source_release", "merged_into"}
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "subprocess", "ftplib", "ssl", "smtplib"}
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

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Execute CatalogHistoryStore.apply offline with socket, subprocess, and open blocked."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess call")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        return store.apply(copy.deepcopy(operation))


def _assert_record_conforms_to_schema(record: dict[str, Any]) -> None:
    """Assert an entry record satisfies catalog-history.schema.json plus history projection keys."""
    schema_props = SCHEMA["properties"]
    for req_key in SCHEMA["required"]:
        assert req_key in record, f"missing required record key: {req_key}"

    expected_keys = set(schema_props) | EXPECTED_HISTORY_PROJECTION_KEYS
    assert set(record.keys()) == expected_keys

    assert isinstance(record["entry_id"], str)
    assert re.fullmatch(schema_props["entry_id"]["pattern"], record["entry_id"])
    assert record["kind"] in schema_props["kind"]["enum"]
    assert record["product_id"] is None or isinstance(record["product_id"], str)
    assert isinstance(record["state"], str)
    assert record["license"] is None or isinstance(record["license"], str)
    assert isinstance(record["advisories"], list)
    assert all(isinstance(item, str) for item in record["advisories"])
    assert record["source"] in schema_props["source"]["enum"]
    assert find_forbidden_keys(record) == []


def _assert_op_expectation(
    case_name: str,
    position: int,
    operation: dict[str, Any],
    result: dict[str, Any],
    expect: dict[str, Any],
) -> None:
    """Assert exact disposition, reason, event shape, and view projections for one operation."""
    assert result["disposition"] == expect["disposition"], f"{case_name} op[{position}]"
    assert result["reason"] == expect.get("reason", "ok"), f"{case_name} op[{position}]"

    if expect["disposition"] == "refused":
        assert "event" not in result, f"{case_name} op[{position}]"
        assert "current" not in result, f"{case_name} op[{position}]"
        assert "view" not in result, f"{case_name} op[{position}]"
        return

    op_type = operation["operation"]
    if op_type in {"current_view", "historical_view"}:
        view_key = "current" if op_type == "current_view" else "view"
        assert view_key in result, f"{case_name} op[{position}] missing {view_key}"
        view = result[view_key]
        _assert_record_conforms_to_schema(view)
        assert result["entry_id"] == operation["entry_id"], case_name
        if op_type == "historical_view":
            assert result["as_of"] == operation["as_of"], case_name
        for key in (
            "state",
            "license",
            "advisories",
            "kind",
            "redirect_to",
            "superseded_by",
            "source_release",
            "merged_into",
        ):
            if key in expect:
                assert view.get(key) == expect[key], f"{case_name} op[{position}] {key}"
        if "history_event_count" in expect:
            assert result["history_event_count"] == expect["history_event_count"], case_name
        return

    event = result.get("event")
    assert isinstance(event, dict), f"{case_name} op[{position}] missing event"
    assert {"seq", "at", "type", "entry_id", "data"} == set(event.keys())
    if "event_type" in expect:
        assert event["type"] == expect["event_type"], case_name
    if "previous" in expect:
        assert event["data"]["previous"] == expect["previous"], case_name
        assert event["data"]["new_value"] == expect["new_value"], case_name
    if "source" in expect:
        record = event["data"]["record"]
        _assert_record_conforms_to_schema(record)
        assert record["source"] == expect["source"], case_name


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay all ops in one fixture case sequentially against a fresh CatalogHistoryStore."""
    store = CatalogHistoryStore()
    results: list[dict[str, Any]] = []
    case_name = case["name"]
    assert len(case["ops"]) == len(case["expects"]) > 0, case_name

    for position, (operation, expect) in enumerate(zip(case["ops"], case["expects"])):
        before_events = copy.deepcopy(store.events)
        before_entries = copy.deepcopy(store.entries)
        result = _apply_offline(store, operation)
        _assert_op_expectation(case_name, position, operation, result, expect)
        if result["disposition"] == "refused":
            assert store.events == before_events, f"{case_name} op[{position}] mutated events"
            assert store.entries == before_entries, f"{case_name} op[{position}] mutated entries"
        elif operation["operation"] not in {"current_view", "historical_view"}:
            # Append-only invariant: prior events remain byte-for-byte identical.
            assert len(store.events) == len(before_events) + 1, case_name
            assert store.events[:-1] == before_events, f"{case_name} op[{position}] mutated history"
            assert store.events[-1]["seq"] == len(store.events), case_name
        else:
            assert store.events == before_events, f"{case_name} op[{position}] read mutated events"
        results.append(result)
    return results


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_zero_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_offline_stdlib_only_and_zero_secrets() -> None:
    stdlib_names = sys.stdlib_module_names
    module_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(module_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"non-stdlib import {alias.name}"
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, f"non-stdlib import {node.module}"
            assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {node.module}"

    test_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names or top == "pytest", f"non-stdlib import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names or top == "pytest", f"non-stdlib import {node.module}"

    for text_path in (FIXTURE_PATH, SCHEMA_PATH, MODULE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


# --------------------------------------------------- fixture metadata, digest & docs


def test_fixture_metadata_digest_docs_and_schema() -> None:
    assert FIXTURE["fixture_id"] == "uad.catalog-history.v1"
    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    actual_names = tuple(case["name"] for case in CASES)
    assert actual_names == EXPECTED_CASE_NAMES
    assert len(CASES_BY_NAME) == len(EXPECTED_CASE_NAMES)

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b

    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert SCHEMA["additionalProperties"] is False
    assert tuple(SCHEMA["properties"]["kind"]["enum"]) == VALID_KINDS
    assert tuple(SCHEMA["properties"]["source"]["enum"]) == VALID_SOURCES

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-history.json" in prompt_text
    assert "catalog-history.json" in parent_prompt_text
    assert "catalog-history.json" in doc_text
    for case_name in EXPECTED_CASE_NAMES:
        prefix = case_name.split("-", 2)
        case_short_id = f"{prefix[0]}-{prefix[1]}"
        assert case_short_id in doc_text, f"{case_short_id} missing from {DOC_PATH}"
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text


# ----------------------------------------------------------- fixture replay


def test_replay_all_fixture_cases_and_determinism() -> None:
    first_run = [_replay_case(case) for case in CASES]
    second_run = [_replay_case(case) for case in CASES]
    assert first_run == second_run
    assert len(first_run) == 14


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_individual_fixture_case_replay(case_name: str) -> None:
    _replay_case(CASES_BY_NAME[case_name])


# -------------------------------------------------------- ST01 invariants & edge cases


def test_as_of_boundaries_and_prior_assertions_preserved() -> None:
    store = CatalogHistoryStore()
    ingest_res = _apply_offline(
        store,
        {
            "operation": "ingest",
            "source": "submitted",
            "at": "2026-05-01T00:00:00Z",
            "entry": {
                "entry_id": "ent-syn-edge-1",
                "kind": "edition",
                "product_id": "prod-syn-edge",
                "state": "released",
                "license": "MIT",
                "advisories": ["ADV-SYN-100", "ADV-SYN-101"],
            },
        },
    )
    assert ingest_res["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "correct",
            "entry_id": "ent-syn-edge-1",
            "field": "license",
            "new_value": "Apache-2.0",
            "at": "2026-05-03T12:00:00Z",
        },
    )["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "redirect",
            "entry_id": "ent-syn-edge-1",
            "redirect_to": "ent-syn-edge-2",
            "at": "2026-05-05T00:00:00Z",
        },
    )["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "correct",
            "entry_id": "ent-syn-edge-1",
            "field": "license",
            "new_value": "GPL-3.0",
            "at": "2026-05-07T00:00:00+00:00",
        },
    )["disposition"] == "accepted"

    # Exact timestamp boundary is inclusive on historical_view.
    at_ingest = _apply_offline(
        store,
        {"operation": "historical_view", "entry_id": "ent-syn-edge-1", "as_of": "2026-05-01T00:00:00Z"},
    )
    assert at_ingest["view"]["license"] == "MIT"
    assert at_ingest["view"]["advisories"] == ["ADV-SYN-100", "ADV-SYN-101"]
    assert at_ingest["view"]["redirect_to"] is None
    assert at_ingest["history_event_count"] == 1

    at_first_correction = _apply_offline(
        store,
        {"operation": "historical_view", "entry_id": "ent-syn-edge-1", "as_of": "2026-05-03T12:00:00Z"},
    )
    assert at_first_correction["view"]["license"] == "Apache-2.0"
    assert at_first_correction["view"]["advisories"] == ["ADV-SYN-100", "ADV-SYN-101"]
    assert at_first_correction["view"]["redirect_to"] is None
    assert at_first_correction["history_event_count"] == 2

    at_redirect = _apply_offline(
        store,
        {"operation": "historical_view", "entry_id": "ent-syn-edge-1", "as_of": "2026-05-05T00:00:00Z"},
    )
    assert at_redirect["view"]["license"] == "Apache-2.0"
    assert at_redirect["view"]["redirect_to"] == "ent-syn-edge-2"
    assert at_redirect["history_event_count"] == 3

    current = _apply_offline(store, {"operation": "current_view", "entry_id": "ent-syn-edge-1"})
    assert current["current"]["license"] == "GPL-3.0"
    assert current["current"]["advisories"] == ["ADV-SYN-100", "ADV-SYN-101"]
    assert current["current"]["redirect_to"] == "ent-syn-edge-2"
    assert current["history_event_count"] == 4

    # Returned view dictionaries are defensive copies.
    current["current"]["license"] = "TAMPERED"
    recheck = _apply_offline(store, {"operation": "current_view", "entry_id": "ent-syn-edge-1"})
    assert recheck["current"]["license"] == "GPL-3.0"


def test_dedup_merge_rollback_source_release_and_supersession_timeline() -> None:
    store = CatalogHistoryStore()
    for entry_id, source, kind in (
        ("ent-syn-primary", "submitted", "version"),
        ("ent-syn-dup", "observed", "build"),
    ):
        res = _apply_offline(
            store,
            {
                "operation": "ingest",
                "source": source,
                "at": "2026-05-01T00:00:00Z",
                "entry": {
                    "entry_id": entry_id,
                    "kind": kind,
                    "product_id": "prod-syn-timeline",
                    "state": "released",
                },
            },
        )
        assert res["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "release_source",
            "entry_id": "ent-syn-primary",
            "source_release": {"archive_ref": "arch-syn-example", "revision": "rev-syn-01"},
            "at": "2026-05-02T00:00:00Z",
        },
    )["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "dedup_merge",
            "entry_id": "ent-syn-dup",
            "merge_into": "ent-syn-primary",
            "at": "2026-05-03T00:00:00Z",
        },
    )["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "rollback_dedup",
            "entry_id": "ent-syn-dup",
            "at": "2026-05-04T00:00:00Z",
        },
    )["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "supersede",
            "entry_id": "ent-syn-primary",
            "replaced_by": "ent-syn-next",
            "at": "2026-05-05T00:00:00Z",
        },
    )["disposition"] == "accepted"

    mid_dup = _apply_offline(
        store,
        {"operation": "historical_view", "entry_id": "ent-syn-dup", "as_of": "2026-05-03T12:00:00Z"},
    )
    assert mid_dup["view"]["merged_into"] == "ent-syn-primary"

    end_dup = _apply_offline(store, {"operation": "current_view", "entry_id": "ent-syn-dup"})
    assert end_dup["current"]["merged_into"] is None
    assert end_dup["history_event_count"] == 3

    pre_sup = _apply_offline(
        store,
        {"operation": "historical_view", "entry_id": "ent-syn-primary", "as_of": "2026-05-01T12:00:00Z"},
    )
    assert pre_sup["view"]["source_release"] is None
    assert pre_sup["view"]["superseded_by"] is None

    cur_primary = _apply_offline(store, {"operation": "current_view", "entry_id": "ent-syn-primary"})
    assert cur_primary["current"]["source_release"] == {
        "archive_ref": "arch-syn-example",
        "revision": "rev-syn-01",
    }
    assert cur_primary["current"]["superseded_by"] == "ent-syn-next"


def test_refusal_codes_and_forbidden_keys_fail_closed() -> None:
    store = CatalogHistoryStore()
    seed = _apply_offline(
        store,
        {
            "operation": "ingest",
            "source": "submitted",
            "at": "2026-05-01T00:00:00Z",
            "entry": {
                "entry_id": "ent-syn-valid",
                "kind": "version",
                "product_id": "prod-syn-valid",
                "state": "released",
                "license": "MIT",
            },
        },
    )
    assert seed["disposition"] == "accepted"

    snapshot_events = copy.deepcopy(store.events)
    snapshot_entries = copy.deepcopy(store.entries)

    # All forbidden key substrings detected recursively across dicts and lists.
    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        nested_payload = {"entry": {"metadata": [{"nested_" + sub + "-id": "synthetic-val"}]}}
        assert find_forbidden_keys(nested_payload) == [f"nested_{sub}-id"]
        res = _apply_offline(
            store,
            {
                "operation": "ingest",
                "source": "observed",
                "at": "2026-05-02T00:00:00Z",
                "entry": {
                    "entry_id": f"ent-syn-forb-{sub}",
                    "kind": "version",
                    "product_id": "prod-syn-valid",
                    "nested": {f"sample_{sub}_ref": "synthetic-placeholder"},
                },
            },
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_keys_found"
        assert f"sample_{sub}_ref" in res["keys"]

    invalid_shape_ops = (
        {"operation": "ingest", "source": "submitted", "at": "2026-05-02T00:00:00Z", "entry": "bad"},
        {
            "operation": "ingest",
            "source": "submitted",
            "at": "not-a-timestamp",
            "entry": {"entry_id": "ent-syn-bad-ts", "kind": "version"},
        },
        {
            "operation": "ingest",
            "source": "submitted",
            "at": "2026-05-02T00:00:00Z",
            "entry": {"entry_id": "bad id with spaces", "kind": "version"},
        },
        {
            "operation": "ingest",
            "source": "submitted",
            "at": "2026-05-02T00:00:00Z",
            "entry": {"entry_id": "ent-syn-bad-kind", "kind": "unknown_kind"},
        },
        {
            "operation": "transition",
            "entry_id": "ent-syn-valid",
            "from_state": "released",
            "to_state": "retracted",
            "at": "bad-ts",
        },
        {
            "operation": "correct",
            "entry_id": "ent-syn-valid",
            "field": "kind",
            "new_value": "build",
            "at": "2026-05-02T00:00:00Z",
        },
        {
            "operation": "supersede",
            "entry_id": "ent-syn-valid",
            "replaced_by": "",
            "at": "2026-05-02T00:00:00Z",
        },
        {
            "operation": "release_source",
            "entry_id": "ent-syn-valid",
            "source_release": "not-a-dict",
            "at": "2026-05-02T00:00:00Z",
        },
        {
            "operation": "redirect",
            "entry_id": "ent-syn-valid",
            "redirect_to": "",
            "at": "2026-05-02T00:00:00Z",
        },
        {
            "operation": "dedup_merge",
            "entry_id": "ent-syn-valid",
            "merge_into": "ent-syn-valid",
            "at": "2026-05-02T00:00:00Z",
        },
        {
            "operation": "dedup_merge",
            "entry_id": "ent-syn-valid",
            "merge_into": "ent-syn-missing",
            "at": "2026-05-02T00:00:00Z",
        },
        {
            "operation": "rollback_dedup",
            "entry_id": "ent-syn-valid",
            "at": "bad-ts",
        },
        {
            "operation": "historical_view",
            "entry_id": "ent-syn-valid",
            "as_of": "2026-05-02",
        },
    )
    for bad_op in invalid_shape_ops:
        assert _apply_offline(store, bad_op) == {"disposition": "refused", "reason": "invalid_shape"}

    assert _apply_offline(
        store,
        {
            "operation": "ingest",
            "source": "guessed",
            "at": "2026-05-02T00:00:00Z",
            "entry": {"entry_id": "ent-syn-bad-src", "kind": "version"},
        },
    ) == {"disposition": "refused", "reason": "invalid_source"}

    assert _apply_offline(
        store,
        {
            "operation": "ingest",
            "source": "observed",
            "at": "2026-05-02T00:00:00Z",
            "entry": {"entry_id": "ent-syn-valid", "kind": "version"},
        },
    ) == {"disposition": "refused", "reason": "duplicate_entry"}

    assert _apply_offline(
        store,
        {
            "operation": "transition",
            "entry_id": "ent-syn-valid",
            "from_state": "archived",
            "to_state": "retracted",
            "at": "2026-05-02T00:00:00Z",
        },
    ) == {"disposition": "refused", "reason": "invalid_transition"}

    for op_name in (
        "transition",
        "correct",
        "supersede",
        "release_source",
        "redirect",
        "dedup_merge",
        "rollback_dedup",
        "current_view",
        "historical_view",
    ):
        op: dict[str, Any] = {"operation": op_name, "entry_id": "ent-syn-ghost"}
        if op_name == "historical_view":
            op["as_of"] = "2026-05-02T00:00:00Z"
        assert _apply_offline(store, op) == {"disposition": "refused", "reason": "unknown_entry"}

    assert _apply_offline(
        store, {"operation": "purge_history", "entry_id": "ent-syn-valid"}
    ) == {"disposition": "refused", "reason": "unknown_operation"}

    assert store.events == snapshot_events
    assert store.entries == snapshot_entries
