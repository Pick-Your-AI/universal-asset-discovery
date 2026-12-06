"""Offline tests for the software lifecycle information contract (#729).

Covers yanked builds screened, restored releases keeping their history,
overlapping LTS/rolling cohorts resolving independently without
overwriting history, no inferred EOL date, prerelease screening,
forbidden installation keys refused at any depth, and submitted /
observed / inferred claim origins staying distinct. Standard library
only (Python 3.12+); zero secrets; no __init__.py in this directory
(flat import).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from lifecycle_information import (  # noqa: E402
    COLLECTION,
    LifecycleError,
    LifecycleRegistry,
    check_fixture_metadata,
    scan_forbidden_keys,
)

ROOT = MODULE_DIR.parents[2]  # schemas/software-catalog/lifecycle-information -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "lifecycle-information.json"
LIFECYCLE_DOC = ROOT / "docs" / "planning" / "software-catalog" / "lifecycle-information.md"
SCHEMA_PATH = MODULE_DIR / "lifecycle-information.schema.json"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _registry_with_claims(case: dict) -> LifecycleRegistry:
    registry = LifecycleRegistry()
    for claim in case["claims"]:
        registry.apply(claim)
    return registry


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == COLLECTION
    assert len(fixture["cases"]) == 7


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


def test_schema_file_describes_the_record() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["title"].startswith("UAD Software Lifecycle Information")
    statuses = schema["$defs"]["claim"]["properties"]["status"]["enum"]
    assert set(statuses) == {"prerelease", "maintained", "archived", "yanked", "restored", "unknown"}
    origins = schema["$defs"]["claim"]["properties"]["claim_origin"]["enum"]
    assert set(origins) == {"submitted", "observed", "inferred"}
    resolution_keys = set(schema["$defs"]["resolution"]["required"])
    assert {"product", "version", "status", "screened", "claim_origin", "history"} <= resolution_keys


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        registry = LifecycleRegistry()
        if expected.get("disposition") == "forbidden_keys":
            try:
                for claim in case["claims"]:
                    registry.apply(claim)
            except LifecycleError as exc:
                assert exc.disposition == "forbidden_keys", case["case_id"]
            else:
                raise AssertionError("forbidden keys were accepted")
            continue
        for claim in case["claims"]:
            registry.apply(claim)
        first = case["claims"][0]
        resolution = registry.resolve(
            str(first["product"]), str(first["version"]), first.get("cohort")
        )
        if "status" in expected:
            assert resolution["status"] == expected["status"], case["case_id"]
        if "screened" in expected:
            assert resolution["screened"] == expected["screened"], case["case_id"]
        if "history_length" in expected:
            assert len(resolution["history"]) == expected["history_length"], case["case_id"]
        if "origins" in expected:
            assert [change["claim_origin"] for change in resolution["history"]] == expected["origins"], case["case_id"]
        if "transitions" in expected:
            transitions = [[change["from_status"], change["to_status"]] for change in resolution["history"]]
            assert transitions == expected["transitions"], case["case_id"]
        if "lts_status" in expected:
            lts = registry.resolve("synthetic-os", "1.0", "lts")
            rolling = registry.resolve("synthetic-os", "1.0", "rolling")
            assert lts["status"] == expected["lts_status"], case["case_id"]
            assert rolling["status"] == expected["rolling_status"], case["case_id"]
            assert len(lts["history"]) == expected["lts_history_length"], case["case_id"]
            assert len(rolling["history"]) == expected["rolling_history_length"], case["case_id"]
        if "resolution_has_eol_date" in expected:
            assert ("eol_date" in resolution) == expected["resolution_has_eol_date"], case["case_id"]
        if "origin" in expected:
            assert resolution["claim_origin"] == expected["origin"], case["case_id"]
        if "final_origin" in expected:
            assert resolution["claim_origin"] == expected["final_origin"], case["case_id"]


def test_restored_release_never_overwrites_history() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "LIFECYCLE-002-RESTORED-RELEASE-KEEPS-HISTORY")
    registry = _registry_with_claims(case)
    resolution = registry.resolve("synthetic-lib", "3.0.0")
    assert resolution["status"] == "restored"
    assert [change["to_status"] for change in resolution["history"]] == ["yanked", "restored"]
    assert resolution["history"][0]["from_status"] == "unknown"


def test_branch_cohorts_never_overwrite_each_other() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "LIFECYCLE-003-OVERLAPPING-LTS-ROLLING-INDEPENDENT")
    registry = _registry_with_claims(case)
    lts = registry.resolve("synthetic-os", "1.0", "lts")
    rolling = registry.resolve("synthetic-os", "1.0", "rolling")
    assert lts["status"] == "maintained"
    assert rolling["status"] == "archived"
    assert [change["cohort"] for change in lts["history"]] == ["lts"]
    assert [change["cohort"] for change in rolling["history"]] == ["rolling"]


def test_forbidden_keys_refused_at_any_depth() -> None:
    fixture = _fixture()
    deep = {
        "product": "synthetic-app",
        "version": "2.0.0",
        "status": "maintained",
        "claim_origin": "submitted",
        "source": "synthetic-publisher",
        "as_of": "2026-06-01T09:00:00Z",
        "nested": {"deep": [{"serial_number": "SN-1"}]},
    }
    assert scan_forbidden_keys(deep) != []
    registry = LifecycleRegistry()
    try:
        registry.apply(deep)
    except LifecycleError as exc:
        assert exc.disposition == "forbidden_keys"
    else:
        raise AssertionError("deep forbidden keys were accepted")
    clean = {k: v for k, v in deep.items() if k != "nested"}
    registry.apply(clean)  # clean claims pass
    assert registry.resolve("synthetic-app", "2.0.0")["status"] == "maintained"


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return LIFECYCLE_DOC.read_text(encoding="utf-8")


def test_doc_statuses_and_rules() -> None:
    doc = _doc()
    statuses = doc.split("<!-- BEGIN statuses -->", 1)[1].split("<!-- END statuses -->", 1)[0]
    for phrase in ("prerelease", "screened", "maintained", "archived", "yanked", "restored"):
        assert phrase in statuses, phrase
    contract = doc.split("<!-- BEGIN contract -->", 1)[1].split("<!-- END contract -->", 1)[0]
    for phrase in ("claim_origin", "never overwritten", "Forbidden keys", "any depth"):
        assert phrase in contract, phrase
    rules = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    for phrase in ("No EOL date is inferred", "stay distinct", "resolve independently"):
        assert phrase in rules, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (LIFECYCLE_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
