"""Offline asset discovery requirements validation for docs/planning/e01/asset-requirements.md (#180).

Verifies the discovery-state resolver against the synthetic fixture:
present and authoritative absent states, inaccessible never collapsing
into absence, staleness against the source freshness expectation,
unsupported platforms, conflicting duplicate observations preserving
accessibility (present_conflicting, never absent), and installed vs
observable staying distinct. Also machine-checks the typed requirement
matrix in the doc. Standard library only (Python 3.12+); no network
calls, no tokens. ZERO __init__.py in docs/planning/e01/.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

ASSET_DOC = ROOT / "docs" / "planning" / "e01" / "asset-requirements.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "asset-requirements.json"


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def resolve_state(fixture: dict, observations: list[dict]) -> dict:
    """Resolve one asset's discovery state from its source observations.

    Rules: unsupported platform -> unsupported; permission denial ->
    inaccessible (never absent); stale age -> stale; authoritative
    absence -> absent; conflicting duplicates -> present_conflicting
    (accessibility preserved); else present.
    """
    sources = {entry["source_id"]: entry for entry in fixture["sources"]}
    if len(observations) > 1:
        evidence = {obs["evidence"] for obs in observations}
        if {"found", "absent_confirmed"} <= evidence:
            return {"state": "present_conflicting", "types": [obs.get("type") for obs in observations]}

    results = []
    for obs in observations:
        source = sources[obs["source_id"]]
        if obs["platform"] not in source["platforms"]:
            results.append("unsupported")
            continue
        if obs["evidence"] == "permission_denied":
            results.append("inaccessible")
            continue
        if obs["last_success_age_seconds"] > source["freshness_seconds"]:
            results.append("stale")
            continue
        if obs["evidence"] == "absent_confirmed":
            results.append("absent")
            continue
        results.append("present")
    return {"state": results[0], "types": [obs.get("type") for obs in observations]}


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_sources() -> None:
    fixture = _fixture()
    assert fixture.get("synthetic_only") is True
    assert fixture.get("contains_real_pii_or_serials") is False
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["sources"]) == 6
    assert len(fixture["cases"]) == 7
    for source in fixture["sources"]:
        assert source["scope"], source["source_id"]
        assert source["platforms"], source["source_id"]
        assert source["freshness_seconds"] > 0, source["source_id"]


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        observations = case.get("observations", [case.get("observation")])
        resolution = resolve_state(fixture, observations)
        if "state" in expected:
            assert resolution["state"] == expected["state"], case["case_id"]
        if "types" in expected:
            assert resolution["types"] == expected["types"], case["case_id"]


def test_inaccessible_never_becomes_absent() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "ASSET-003-INACCESSIBLE-NOT-ABSENT")
    resolution = resolve_state(fixture, [case["observation"]])
    assert resolution["state"] == "inaccessible"
    assert resolution["state"] != "absent"


def test_conflicting_duplicates_preserve_accessibility() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "ASSET-006-CONFLICTING-DUPLICATES-NEVER-ABSENT")
    resolution = resolve_state(fixture, case["observations"])
    assert resolution["state"] == "present_conflicting"
    assert resolution["state"] != "absent"


def test_installed_and_observable_stay_distinct() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "ASSET-007-INSTALLED-VS-OBSERVABLE-DISTINCT")
    resolution = resolve_state(fixture, case["observations"])
    assert resolution["types"] == ["installed_declared", "observed"]
    assert len(set(resolution["types"])) == 2


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return ASSET_DOC.read_text(encoding="utf-8")


def test_doc_states_and_types() -> None:
    doc = _doc()
    states = doc.split("<!-- BEGIN states -->", 1)[1].split("<!-- END states -->", 1)[0]
    for phrase in ("present", "absent", "inaccessible", "stale", "unsupported", "present_conflicting"):
        assert phrase in states, phrase
    assert "NEVER reported as absent" in states
    types_block = doc.split("<!-- BEGIN types -->", 1)[1].split("<!-- END types -->", 1)[0]
    for phrase in ("installed_declared", "observed", "never count"):
        assert phrase in types_block, phrase


def test_doc_matrix_is_typed_with_scope_and_freshness() -> None:
    doc = _doc()
    fixture = _fixture()
    matrix = doc.split("<!-- BEGIN matrix -->", 1)[1].split("<!-- END matrix -->", 1)[0]
    for source in fixture["sources"]:
        assert source["source_id"].split(" ")[0] in matrix or source["source_id"] in matrix, source["source_id"]
    for phrase in ("hardware", "software", "Freshness expectation"):
        assert phrase in matrix, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (ASSET_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
