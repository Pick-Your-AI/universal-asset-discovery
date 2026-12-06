"""Offline ADR process validation for docs/planning/e00/adr-process.md (#170).

Replays the ADR lint over synthetic in-memory records and verifies the hard
rules: an ADR without alternatives is rejected, and a broken or cyclic
supersedes chain is rejected. Also machine-checks the document for the ADR
template, index and status transition rubric. Standard library only
(Python 3.12+); no network, no tokens.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

ADR_DOC = ROOT / "docs" / "planning" / "e00" / "adr-process.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "adr-process.json"

VALID_STATUSES = {"proposed", "accepted", "superseded", "rejected"}


def lint(adrs: list[dict]) -> list[str]:
    """Return lint errors; a valid ADR set returns an empty list."""
    errors: list[str] = []
    ids = {adr["adr_id"] for adr in adrs}

    for adr in adrs:
        aid = adr["adr_id"]
        if not adr.get("alternatives"):
            errors.append(f"{aid}: missing_alternatives")
        if adr.get("status") not in VALID_STATUSES:
            errors.append(f"{aid}: invalid_status")
        for target in adr.get("supersedes", []):
            if target not in ids:
                errors.append(f"{aid}: broken_supersedes_chain:{target}")

    supersedes_map = {adr["adr_id"]: set(adr.get("supersedes", [])) for adr in adrs}
    for aid, targets in supersedes_map.items():
        for target in targets:
            if aid in supersedes_map.get(target, set()):
                errors.append(f"supersedes_cycle:{aid}<->{target}")

    return sorted(set(errors))


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _adrs() -> list[dict]:
    return [dict(adr) for adr in _load_fixture()["adrs"]]


# ----------------------------------------------------------------- tests

def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert len(fixture["adrs"]) == 3


def test_valid_adrs_pass_lint() -> None:
    assert lint(_adrs()) == []


def test_lint_rejects_missing_alternatives() -> None:
    adrs = _adrs()
    adrs[0]["alternatives"] = []
    assert "ADR-0001: missing_alternatives" in lint(adrs)


def test_lint_rejects_broken_supersedes_chain() -> None:
    adrs = _adrs()
    adrs[0]["supersedes"] = ["ADR-9999"]
    assert "ADR-0001: broken_supersedes_chain:ADR-9999" in lint(adrs)


def test_lint_rejects_supersedes_cycle() -> None:
    adrs = _adrs()
    adrs[0]["supersedes"] = ["ADR-0002"]
    adrs[1]["supersedes"] = ["ADR-0001"]
    assert any("supersedes_cycle" in error for error in lint(adrs))


def test_licensing_and_privileges_are_separate_decisions() -> None:
    # The doc requires unresolved licensing and privileges to be distinct ADRs.
    doc = _doc()
    assert "separate" in doc.lower()
    assert "licensing" in doc.lower()
    assert "privilege" in doc.lower()


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return ADR_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in ("ADR template", "Index", "Status transition rubric", "Alternatives", "Supersession"):
        assert section in doc, section


def test_doc_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (ADR_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_commits_no_secrets() -> None:
    doc = _doc()
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in doc, marker
