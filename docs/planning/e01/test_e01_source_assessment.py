"""Offline source capability assessment validation for docs/planning/e01/source-assessment.md (#188).

Verifies the versioned rubric, evidence-pinned scores with coverage,
explicit unsupported/unknown reasons, invented-column detection,
deterministic total recomputation, unpinned-evidence rejection, and the
read-only comparison guarantee (no install/mutate/execute actions).
Standard library only (Python 3.12+); no network calls, no tokens. ZERO
__init__.py in docs/planning/e01/.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

ASSESSMENT_DOC = ROOT / "docs" / "planning" / "e01" / "source-assessment.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "source-assessment.json"


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def validate_score(fixture: dict, candidate: dict, score: dict) -> list[str]:
    """Validate one score entry; returns disposition codes."""
    dispositions: list[str] = []
    if score.get("evidence") not in fixture["pinned_references"]:
        dispositions.append("unpinned_evidence")
    if "coverage" not in score:
        dispositions.append("missing_coverage")
    cited_columns = score.get("columns")
    if cited_columns:
        unknown = set(cited_columns) - set(candidate["approved_columns"])
        if unknown:
            dispositions.append("invented_column")
    return dispositions


def recompute_total(candidate: dict) -> int:
    return sum(score["value"] for score in candidate["scores"])


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    assert fixture.get("synthetic_only") is True
    assert fixture.get("contains_real_pii_or_serials") is False
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["candidates"]) == 3
    assert len(fixture["cases"]) == 8


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_rubric_versioned_and_complete() -> None:
    fixture = _fixture()
    expected = fixture["cases"][0]["expected"]
    assert fixture["rubric_version"] == expected["rubric_version"]
    assert fixture["rubric_dimensions"] == expected["dimensions"]


def test_every_score_has_pinned_evidence_and_coverage() -> None:
    fixture = _fixture()
    for candidate in fixture["candidates"]:
        for score in candidate["scores"]:
            dispositions = validate_score(fixture, candidate, score)
            assert "unpinned_evidence" not in dispositions, (candidate["source_id"], score["dimension"])
            assert "missing_coverage" not in dispositions, (candidate["source_id"], score["dimension"])


def test_unsupported_and_unknown_dimensions_explicit() -> None:
    fixture = _fixture()
    system_profiler = next(c for c in fixture["candidates"] if c["source_id"] == "system_profiler")
    for score in system_profiler["scores"]:
        if score.get("disposition") == "unsupported":
            assert score["reason"], score["dimension"]
    package_manager = next(c for c in fixture["candidates"] if c["source_id"] == "package_manager")
    for score in package_manager["scores"]:
        if score.get("disposition") == "unknown":
            assert score["reason"], score["dimension"]


def test_invented_column_flagged() -> None:
    fixture = _fixture()
    candidate = fixture["candidates"][0]
    case = fixture["cases"][4]
    dispositions = validate_score(fixture, candidate, case["score"])
    assert "invented_column" in dispositions


def test_recomputed_totals_match() -> None:
    fixture = _fixture()
    expected = fixture["cases"][5]["expected"]["totals"]
    for candidate in fixture["candidates"]:
        assert recompute_total(candidate) == expected[candidate["source_id"]], candidate["source_id"]
        assert recompute_total(candidate) == candidate["expected_total"], candidate["source_id"]


def test_unpinned_evidence_rejected() -> None:
    fixture = _fixture()
    candidate = fixture["candidates"][0]
    case = fixture["cases"][6]
    dispositions = validate_score(fixture, candidate, case["score"])
    assert "unpinned_evidence" in dispositions


def test_comparison_never_changes_systems() -> None:
    fixture = _fixture()
    actions = fixture.get("actions", [])
    assert actions == []
    forbidden = set(fixture["forbidden_actions"])
    rendered = json.dumps(fixture)
    for action in forbidden:
        assert f'"{action}"' not in rendered.split('"forbidden_actions"')[0], action


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return ASSESSMENT_DOC.read_text(encoding="utf-8")


def test_doc_rubric_and_scoring() -> None:
    doc = _doc()
    rubric = doc.split("<!-- BEGIN rubric -->", 1)[1].split("<!-- END rubric -->", 1)[0]
    for phrase in ("exposed_data", "install_permissions", "join_permissions",
                   "redistribution_license", "attribution"):
        assert phrase in rubric, phrase
    scoring = doc.split("<!-- BEGIN scoring -->", 1)[1].split("<!-- END scoring -->", 1)[0]
    for phrase in ("unpinned_evidence", "invented_column", "unsupported", "unknown",
                   "deterministic sum", "read-only"):
        assert phrase in scoring, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (ASSESSMENT_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
