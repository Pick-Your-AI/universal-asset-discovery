"""Offline documentation foundation validation for docs/planning/e00/docs.md (#174).

Runs link lint over the docs index and inspects the Quickstart from an empty
config to verify it performs no network writes and no client execution.
Standard library only (Python 3.12+); no network calls, no tokens.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

DOCS_DOC = ROOT / "docs" / "planning" / "e00" / "docs.md"

FORBIDDEN_QUICKSTART_TOKENS = (
    "curl",
    "wget",
    "pip install",
    "docker run",
    "herdr run",
    "hc run",
    "collector start",
    "execute",
)


def _doc() -> str:
    return DOCS_DOC.read_text(encoding="utf-8")


def _quickstart_section() -> str:
    doc = _doc()
    if "## 7. Quickstart" in doc:
        return doc.split("## 7. Quickstart", 1)[1].split("## 8.", 1)[0]
    return doc.split("## 5. Snippets", 1)[1]


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "## 2. Documentation index",
        "## 3. Delivery phases",
        "## 4. Support matrix",
        "## 5. Snippets",
        "## 6. Owner escalation path",
    ):
        assert section in doc, section


def test_doc_links_four_delivery_phases() -> None:
    doc = _doc()
    for phase in ("Phase 1", "Phase 2", "Phase 3", "Phase 4"):
        assert phase in doc, phase


def test_link_lint_all_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith(("http", "#")):
            continue
        resolved = (DOCS_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_quickstart_has_no_network_writes_or_client_execution() -> None:
    section = _quickstart_section().lower()
    for token in FORBIDDEN_QUICKSTART_TOKENS:
        assert token not in section, token


def test_doc_does_not_claim_live_collectors() -> None:
    doc = _doc()
    assert "No live collectors exist yet" in doc
    assert "no live collector" in doc


def test_doc_commits_no_secrets() -> None:
    doc = _doc()
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in doc, marker
