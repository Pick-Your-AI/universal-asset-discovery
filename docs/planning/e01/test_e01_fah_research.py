"""Offline fixture-only review for docs/planning/e01/fah-research.md (#192).

Machine-checks the FAH client family comparison: every family carries its
own authorized read surface (legacy endpoint compatibility is never
assumed), read surfaces contain read-only verbs only, no-work prerequisites
are explicit, and versions lacking a provable nonmutating route are
recorded as unproven. Also verifies the review is fixture-only (no network
primitives) and carries no secrets or tokens. Standard library only
(Python 3.12+); no network, no secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FAH_DOC = ROOT / "docs" / "planning" / "e01" / "fah-research.md"

READ_VERBS = frozenset({"status", "health", "history", "read", "query", "get"})
MUTATING_VERBS = frozenset({
    "pause", "unpause", "start", "stop", "control", "config", "write", "set",
})


@dataclass
class FahFamilyRow:
    family: str
    version_range: str
    read_surface: str
    authorization: str
    nonmutating_route: str
    no_work_prereqs: str
    unknowns: str


@dataclass
class FahResearchReview:
    rows: list[FahFamilyRow] = field(default_factory=list)

    def surface_verbs(self, surface: str) -> set[str]:
        lowered = surface.lower()
        return {verb for verb in READ_VERBS | MUTATING_VERBS if verb in lowered}

    def mutating_verbs(self, row: FahFamilyRow) -> list[str]:
        lowered = row.read_surface.lower()
        return sorted(verb for verb in MUTATING_VERBS if verb in lowered)


def parse_manifest(document: Path) -> FahResearchReview:
    text = document.read_text(encoding="utf-8")
    match = re.search(r"<!-- fah-manifest\n(.*?)\n-->", text, re.DOTALL)
    assert match is not None, "fah-manifest block missing"
    review = FahResearchReview()
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        family, version, surface, auth, route, prereqs, unknowns = line.split("|")
        review.rows.append(
            FahFamilyRow(family.strip(), version.strip(), surface.strip(),
                         auth.strip(), route.strip(), prereqs.strip(), unknowns.strip())
        )
    return review


def load_review() -> FahResearchReview:
    return parse_manifest(FAH_DOC)


# ---------------------------------------------------------------- contract tests

def test_families_have_own_authorized_read_surfaces() -> None:
    review = load_review()
    assert len(review.rows) >= 3
    for row in review.rows:
        assert row.family, "family name missing"
        assert row.version_range, f"{row.family} version range missing"
        assert row.read_surface, f"{row.family} read surface missing"
        assert row.authorization == "authorized", f"{row.family} not authorized"
    surfaces = [row.read_surface for row in review.rows]
    assert len(surfaces) == len(set(surfaces)), "read surfaces shared across families"


def test_no_legacy_endpoint_compatibility_assumption() -> None:
    review = load_review()
    for row in review.rows:
        assert "same as" not in row.read_surface.lower(), row.family
        assert "shared" not in row.read_surface.lower(), row.family
    # Bastet (v8) never claims the legacy surface.
    bastet = next(row for row in review.rows if row.family == "fah-client-bastet")
    assert "legacy" not in bastet.read_surface.lower()
    legacy = next(row for row in review.rows if row.family == "fah-client-legacy")
    assert "legacy only" in legacy.read_surface.lower()


def test_read_surfaces_are_read_only() -> None:
    review = load_review()
    for row in review.rows:
        mutating = review.mutating_verbs(row)
        assert not mutating, f"{row.family} surface carries mutating verbs: {mutating}"
        verbs = review.surface_verbs(row.read_surface)
        assert verbs, f"{row.family} surface lists no read verbs"


def test_no_work_prerequisites_explicit() -> None:
    review = load_review()
    for row in review.rows:
        assert "no work assignment" in row.no_work_prereqs, row.family
        assert "installed" in row.no_work_prereqs, row.family


def test_release_and_platform_unknowns_recorded() -> None:
    review = load_review()
    for row in review.rows:
        assert row.unknowns, f"{row.family} unknowns missing"
        lowered = row.unknowns.lower()
        assert any(word in lowered for word in ("unverified", "partial", "deprecated")), row.family


def test_versions_lacking_provable_nonmutating_route_recorded() -> None:
    review = load_review()
    unproven = [row for row in review.rows if row.nonmutating_route == "unproven"]
    proven = [row for row in review.rows if row.nonmutating_route == "proven"]
    assert len(unproven) >= 2, "versions lacking a provable nonmutating route are not recorded"
    assert len(proven) >= 1
    for row in review.rows:
        assert row.nonmutating_route in ("proven", "unproven"), row.family
    # Only the documented proven route may claim provenance.
    assert all(row.family == "fah-client-bastet" for row in proven)


def test_fixture_only_review_no_network() -> None:
    # Document: no network client wording.
    doc_text = FAH_DOC.read_text(encoding="utf-8").lower()
    for needle in ("urlopen", "requests.get", "requests.post", "http.client"):
        assert needle not in doc_text, f"document carries network primitive {needle}"
    # Test source: no network imports (real import statements only, so the
    # needle list itself does not false-positive).
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "socket" not in stripped and "urllib" not in stripped and "requests" not in stripped, stripped


def test_no_secrets_or_tokens() -> None:
    review = load_review()
    for row in review.rows:
        for field_value in (row.family, row.version_range, row.read_surface, row.authorization,
                            row.nonmutating_route, row.no_work_prereqs, row.unknowns):
            lowered = field_value.lower()
            for needle in ("password", "secret", "api_key", "token"):
                assert needle not in lowered, f"{row.family} carries secret-bearing word {needle!r}"


def test_reference_sources_named() -> None:
    text = FAH_DOC.read_text(encoding="utf-8")
    assert "https://foldingathome.org/guides/" in text
    assert "fah-client-bastet" in text
