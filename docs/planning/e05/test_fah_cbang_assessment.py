"""CBang dependency assessment tests (#412).

Validates the CBang dependency/interface matrix from
tests/fixtures/planning/e05/fah-cbang.json without building any client:
differing CBang versions and unresolved dynamic-link evidence must yield
`no_reuse` while evidence rows remain, the clean-room boundary (zero
linkage) attaches no obligation, and a boundary violation blocks reuse.
Standard library only (Python 3.12+); zero secrets.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e05 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

CBANG_DOC = ROOT / "docs" / "planning" / "e05" / "cbang.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-cbang.json"

CBANG_PIN = "8c9468c1ed451bfc6d55499879646ac34090a711"
BASTET_PIN = "7c4363ae7981ece320047e26200fc244442a91bf"

NO_BUILD_OPS = {"record_metadata", "read_matrix", "evaluate_rules"}


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class AssessmentResult:
    recommendation: str
    reasons: tuple[str, ...]
    op_log: tuple[str, ...]


def assess(fixture: dict) -> AssessmentResult:
    """Assess the matrix from recorded metadata only; never builds clients."""
    op_log = ["record_metadata", "read_matrix"]
    reasons: list[str] = []
    boundary = fixture["uad_boundary"]

    if any(
        (
            boundary.get("linked_cbang"),
            boundary.get("embedded_cbang"),
            boundary.get("vendored_source"),
        )
    ):
        reasons.append("boundary_violation")

    rows = fixture["matrix"]
    linked_rows = [row for row in rows if row["usage"] in ("linked", "embedded")]
    versions = {row["version"] for row in linked_rows if row.get("version")}
    if len(versions) > 1:
        reasons.append("differing_cbang_versions")

    unresolved = [row for row in linked_rows if row.get("link_evidence") == "unresolved"]
    if unresolved:
        reasons.append("unresolved_dynamic_link_evidence")

    embedded = [row for row in rows if row["usage"] == "embedded"]
    if embedded:
        reasons.append("embedded_use_requires_relinking_rights")

    op_log.append("evaluate_rules")
    if reasons:
        recommendation = "block_reuse_until_reviewed" if "boundary_violation" in reasons else "no_reuse"
    elif linked_rows:
        recommendation = "reuse_with_relinking_obligations"
    else:
        recommendation = "no_obligation"
    return AssessmentResult(
        recommendation=recommendation, reasons=tuple(sorted(set(reasons))), op_log=tuple(op_log)
    )


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_pins() -> None:
    fixture = _fixture()
    assert fixture["source"] == "foldingathome"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    upstreams = fixture["pinned_upstreams"]
    assert upstreams["bastet"]["pinned_revision"] == BASTET_PIN
    assert upstreams["bastet"]["license_spdx"] == "GPL-3.0-only"
    assert upstreams["cbang"]["pinned_revision"] == CBANG_PIN
    assert upstreams["cbang"]["license_spdx"] == "LGPL-2.1-only"


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "gui_rpc_auth"):
        assert marker not in rendered, marker


# --------------------------------------------------------------- matrix

def test_matrix_rows_carry_complete_evidence() -> None:
    fixture = _fixture()
    for row in fixture["matrix"]:
        assert row["component_id"], row
        assert row["license_spdx"] == "LGPL-2.1-only", row["component_id"]
        assert row["abi"], row["component_id"]
        assert row["provenance"]["source_url"], row["component_id"]
        assert row["provenance"]["build_ref"], row["component_id"]
        assert "version" in row and "link_evidence" in row, row["component_id"]


def test_differing_versions_recommend_no_reuse() -> None:
    fixture = _fixture()
    result = assess(fixture)
    assert "differing_cbang_versions" in result.reasons
    assert result.recommendation == "no_reuse"


def test_unresolved_dynamic_link_evidence_recommends_no_reuse() -> None:
    fixture = _fixture()
    result = assess(fixture)
    assert "unresolved_dynamic_link_evidence" in result.reasons
    assert result.recommendation == "no_reuse"
    # Evidence rows remain: the matrix still carries the unresolved row.
    unresolved = [row for row in fixture["matrix"] if row.get("link_evidence") == "unresolved"]
    assert unresolved


def test_consistent_resolved_matrix_without_embedding_is_reusable_with_obligations() -> None:
    fixture = _fixture()
    fixture["matrix"] = [
        row for row in fixture["matrix"] if row["usage"] != "embedded" and row.get("link_evidence") != "unresolved"
    ]
    result = assess(fixture)
    assert result.recommendation == "reuse_with_relinking_obligations", result.reasons


def test_clean_room_boundary_attaches_no_obligation() -> None:
    fixture = _fixture()
    boundary = fixture["uad_boundary"]
    assert boundary["linked_cbang"] is False
    assert boundary["embedded_cbang"] is False
    assert boundary["vendored_source"] is False
    assert boundary["adapter_license"] == "MIT"
    # With only the protocol-boundary row, the adapter itself has no obligation.
    fixture["matrix"] = [row for row in fixture["matrix"] if row["usage"] == "api_only"]
    result = assess(fixture)
    assert result.recommendation == "no_obligation", result.reasons
    assert result.reasons == ()


def test_boundary_violation_blocks_reuse() -> None:
    fixture = _fixture()
    fixture["uad_boundary"]["linked_cbang"] = True
    result = assess(fixture)
    assert result.recommendation == "block_reuse_until_reviewed"
    assert "boundary_violation" in result.reasons


def test_assessment_never_builds_clients() -> None:
    result = assess(_fixture())
    assert set(result.op_log) <= NO_BUILD_OPS
    assert not any("build" in op or "compile" in op or "link_" in op for op in result.op_log)


def test_assessment_is_deterministic() -> None:
    first = assess(_fixture())
    second = assess(_fixture())
    assert first == second


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return CBANG_DOC.read_text(encoding="utf-8")


def test_doc_matrix_table_matches_fixture() -> None:
    fixture = _fixture()
    doc = _doc()
    block = doc.split("<!-- BEGIN matrix -->", 1)[1].split("<!-- END matrix -->", 1)[0]
    rows: list[dict[str, str]] = []
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 6 or cells[0].startswith("-") or cells[0] == "Component" or not cells[0]:
            continue
        rows.append(
            {
                "component_id": cells[0],
                "version": cells[1],
                "abi": cells[2],
                "license": cells[3],
                "link_evidence": cells[4],
                "usage": cells[5],
            }
        )
    assert len(rows) == len(fixture["matrix"])
    for doc_row, fixture_row in zip(rows, fixture["matrix"]):
        assert doc_row["component_id"] == fixture_row["component_id"]
        assert doc_row["version"] == (fixture_row["version"] or "n/a (protocol boundary)")
        assert doc_row["link_evidence"] == fixture_row["link_evidence"]
        assert doc_row["usage"] == fixture_row["usage"]
        assert doc_row["license"] == fixture_row["license_spdx"]


def test_doc_records_reuse_rules() -> None:
    doc = _doc()
    for phrase in (
        "no_reuse",
        "Version consistency",
        "Unresolved dynamic link evidence",
        "reuse_with_relinking_obligations",
        "No build required",
        "block_reuse_until_reviewed",
        "LGPL-2.1-only",
    ):
        assert phrase in doc, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (CBANG_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
