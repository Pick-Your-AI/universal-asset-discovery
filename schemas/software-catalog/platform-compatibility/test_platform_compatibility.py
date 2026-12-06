"""Offline tests for the software platform compatibility contract (#717).

Covers the minimum inclusive boundary, unsupported OS variants staying
explicit, stale tests qualified, conflicting vendor docs evidence-linked,
declared claims never promoted to observed outcomes, unknown minimum OS
and untested platforms explicit, exclusive bounds, and forbidden
installation keys refused at any depth. Standard library only (Python
3.12+); zero secrets; no __init__.py in this directory (flat import).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from platform_compatibility import (  # noqa: E402
    COLLECTION,
    CompatibilityError,
    CompatibilityStore,
    check_fixture_metadata,
    scan_forbidden_keys,
)

ROOT = MODULE_DIR.parents[2]  # schemas/software-catalog/platform-compatibility -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "platform-compatibility.json"
COMPAT_DOC = ROOT / "docs" / "planning" / "software-catalog" / "platform-compatibility.md"
SCHEMA_PATH = MODULE_DIR / "platform-compatibility.schema.json"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _resolve(store: CompatibilityStore, case: dict) -> dict:
    query = case["query"]
    first = case["claims"][0]
    return store.resolve(
        str(first["product"]),
        str(first["release"]),
        str(query["os_family"]),
        str(query["os_version"]),
    )


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == COLLECTION
    assert len(fixture["cases"]) == 9


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


def test_schema_file_describes_the_record() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["title"].startswith("UAD Software Platform Compatibility")
    kinds = schema["$defs"]["claim"]["properties"]["kind"]["enum"]
    assert set(kinds) == {"declared", "tested"}
    outcomes = schema["$defs"]["resolution"]["properties"]["outcome"]["enum"]
    assert {"observed_supported", "declared_supported", "unsupported", "unknown",
            "unknown_min_os", "contradictory"} <= set(outcomes)
    bounds = schema["$defs"]["claim"]["properties"]["bound"]["enum"]
    assert set(bounds) == {"inclusive", "exclusive"}


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        store = CompatibilityStore()
        if expected.get("disposition") == "forbidden_keys":
            try:
                for claim in case["claims"]:
                    store.admit(claim)
            except CompatibilityError as exc:
                assert exc.disposition == "forbidden_keys", case["case_id"]
            else:
                raise AssertionError("forbidden keys were accepted")
            continue
        for claim in case["claims"]:
            store.admit(claim)
        resolution = _resolve(store, case)
        if "outcome" in expected:
            assert resolution["outcome"] == expected["outcome"], case["case_id"]
        if "reason" in expected:
            assert resolution["reason"] == expected["reason"], case["case_id"]
        if "stale_evidence" in expected:
            assert resolution["stale_evidence"] == expected["stale_evidence"], case["case_id"]
        if "claim_origin" in expected:
            assert resolution["claim_origin"] == expected["claim_origin"], case["case_id"]
        if "evidence_sources" in expected:
            sources = [evidence["source"] for evidence in resolution["evidence"]]
            assert sources == expected["evidence_sources"], case["case_id"]


def test_declared_never_promoted_to_observed() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "COMPAT-005-DECLARED-NEVER-PROMOTED")
    store = CompatibilityStore()
    for claim in case["claims"]:
        store.admit(claim)
    resolution = _resolve(store, case)
    assert resolution["outcome"] == "declared_supported"
    assert resolution["outcome"] != "observed_supported"


def test_conflicting_evidence_is_linked() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "COMPAT-004-CONFLICTING-VENDOR-DOCS-EVIDENCE-LINKED")
    store = CompatibilityStore()
    for claim in case["claims"]:
        store.admit(claim)
    resolution = _resolve(store, case)
    assert resolution["outcome"] == "contradictory"
    assert len(resolution["evidence"]) == 2


def test_forbidden_keys_refused_at_any_depth() -> None:
    fixture = _fixture()
    deep = dict(fixture["cases"][0]["claims"][0])
    deep["nested"] = {"deep": [{"serial_number": "SN-9"}]}
    assert scan_forbidden_keys(deep) != []
    store = CompatibilityStore()
    try:
        store.admit(deep)
    except CompatibilityError as exc:
        assert exc.disposition == "forbidden_keys"
    else:
        raise AssertionError("deep forbidden keys were accepted")


def test_architecture_scoping() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "COMPAT-001-MINIMUM-INCLUSIVE-BOUNDARY")
    store = CompatibilityStore()
    claim = dict(case["claims"][0])
    claim["architecture"] = "arm64"
    store.admit(claim)
    query = case["query"]
    resolution = store.resolve("synthetic-app", "1.4.0", query["os_family"], query["os_version"], architecture="x86_64")
    assert resolution["outcome"] == "unknown"
    assert resolution["reason"] == "untested_platform"


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return COMPAT_DOC.read_text(encoding="utf-8")


def test_doc_outcomes_and_rules() -> None:
    doc = _doc()
    outcomes = doc.split("<!-- BEGIN outcomes -->", 1)[1].split("<!-- END outcomes -->", 1)[0]
    for phrase in ("observed_supported", "declared_supported", "unsupported", "unknown",
                   "unknown_min_os", "contradictory"):
        assert phrase in outcomes, phrase
    rules = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    for phrase in ("inclusive", "exclusive", "stale_evidence", "stay distinct", "any depth"):
        assert phrase in rules, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (COMPAT_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
