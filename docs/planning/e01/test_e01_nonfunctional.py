"""Offline nonfunctional requirements validation for docs/planning/e01/nonfunctional.md (#225).

Replays privacy isolation, availability, durability, diagnostics and
maintainability requirements through a minimal stdlib model and verifies the
requirements table distinguishes constraints from SLOs that are not yet
agreed, and that tracing an outage/backlog or a version skew stays open when
the corresponding SLO is unknown. Standard library only (Python 3.12+); no
network, no secrets.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

DOC = ROOT / "docs" / "planning" / "e01" / "nonfunctional.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "nonfunctional.json"

CATEGORIES = {"privacy_isolation", "availability", "durability", "diagnostics", "maintainability"}


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def distinguish(requirements: list[dict]) -> dict[str, list[dict]]:
    """Split the requirements table into constraints and not-yet-agreed SLOs."""
    return {
        "constraints": [r for r in requirements if r["status"] == "constraint"],
        "slo_open": [r for r in requirements if r["status"] == "slo_open"],
    }


def trace_outage(event: dict, availability_slo_pct: float | None) -> dict:
    """Trace an outage; stays open when the availability SLO is not agreed."""
    if availability_slo_pct is None:
        return {"status": "open", "reason": "availability_slo_not_agreed"}
    availability = 100.0 * (1 - event["outage_minutes"] / event["monthly_minutes"])
    return {
        "status": "breach" if availability < availability_slo_pct else "within_slo",
        "availability_pct": round(availability, 4),
    }


def trace_backlog(event: dict, backlog_slo: int | None) -> dict:
    """Trace ingestion backlog; stays open when the backlog SLO is not agreed."""
    if backlog_slo is None:
        return {"status": "open", "reason": "backlog_slo_not_agreed"}
    return {"status": "breach" if event["observed_records"] >= backlog_slo else "within_slo"}


def trace_version_skew(observed: dict, supported: dict[str, list[int]]) -> dict:
    """Trace version skew against supported-version norms (a constraint)."""
    collector_ok = observed["collector_version"] in supported["collector"]
    schema_ok = observed["schema_version"] in supported["schema"]
    return {"status": "within_norm" if collector_ok and schema_ok else "skewed"}


# ----------------------------------------------------------------- tests

def test_requirements_table_distinguishes_constraints_from_slos() -> None:
    fixture = _load_fixture()
    split = distinguish(fixture["requirements"])
    assert {r["id"] for r in split["constraints"]} == {
        "NFR-PRI-1", "NFR-PRI-2", "NFR-DUR-1", "NFR-DIA-1", "NFR-MNT-1",
    }
    assert {r["id"] for r in split["slo_open"]} == {
        "NFR-AVA-1", "NFR-DUR-2", "NFR-MNT-2",
    }
    assert all(r["status"] == "slo_open" for r in split["slo_open"])


def test_each_requirement_has_target_owner_measurement() -> None:
    fixture = _load_fixture()
    for req in fixture["requirements"]:
        assert req["category"] in CATEGORIES, req["id"]
        assert req["target"], req["id"]
        assert req["owner"], req["id"]
        assert req["measurement"], req["id"]


def test_outage_traced_to_unknown_slo_remains_open() -> None:
    fixture = _load_fixture()
    result = trace_outage(fixture["events"]["outage"], None)
    assert result["status"] == "open"
    assert result["reason"] == "availability_slo_not_agreed"


def test_outage_traced_to_agreed_slo_flags_breach() -> None:
    fixture = _load_fixture()
    result = trace_outage(fixture["events"]["outage"], 99.9)
    assert result["status"] == "breach"
    assert result["availability_pct"] < 99.9


def test_backlog_traced_to_unknown_slo_remains_open() -> None:
    fixture = _load_fixture()
    result = trace_backlog(fixture["events"]["backlog"], None)
    assert result["status"] == "open"
    assert result["reason"] == "backlog_slo_not_agreed"


def test_backlog_traced_to_agreed_slo_flags_breach() -> None:
    fixture = _load_fixture()
    result = trace_backlog(fixture["events"]["backlog"], 1000)
    assert result["status"] == "breach"


def test_version_skew_to_norms() -> None:
    fixture = _load_fixture()
    supported = fixture["supported_versions"]
    assert trace_version_skew(fixture["events"]["version_skew_ok"], supported)["status"] == "within_norm"
    assert trace_version_skew(fixture["events"]["version_skew_bad"], supported)["status"] == "skewed"


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in ("## 1. Purpose", "## 3. Requirements table"):
        assert section in doc, section


def test_doc_publishes_table_with_target_owner_measurement() -> None:
    doc = _doc()
    for phrase in ("target", "owner", "measurement"):
        assert phrase in doc.lower(), phrase
    assert "|" in doc  # a Markdown table is present


def test_doc_distinguishes_constraints_from_not_yet_agreed_slos() -> None:
    doc = _doc()
    assert "constraint" in doc.lower()
    assert "not yet agreed" in doc.lower()
    assert "slo" in doc.lower()


def test_doc_covers_all_five_categories() -> None:
    doc = _doc()
    for category in ("privacy isolation", "availability", "durability", "diagnostics", "maintainability"):
        assert category in doc.lower(), category


def test_doc_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith(("http", "#")):
            continue
        resolved = (DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_and_fixture_commit_no_secrets() -> None:
    doc = _doc()
    fixture = FIXTURE.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in doc, marker
        assert marker not in fixture, marker
