"""Offline project fields and views validation for docs/planning/e00/project-fields.md (#158).

Replays the field registrar and view filter contract against the synthetic
fixture: typed Status/Epic/Phase/Owner/dependency metadata with stable
option keys, duplicate field names refused, option collisions refused,
three view filters (board, roadmap, blocked) verified without assuming
API support, unknown view mutation staying manual, and every field/view
mapped to GraphQL or documented human setup. Also machine-checks the
document's marker blocks. Standard library only (Python 3.12+); no
network calls, no tokens. ZERO __init__.py in docs/planning/e00/.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PROJECT_FIELDS_DOC = ROOT / "docs" / "planning" / "e00" / "project-fields.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "project-fields.json"

VALID_FIELD_TYPES = ("single_select", "text")


class FieldRegistrarError(Exception):
    def __init__(self, disposition: str) -> None:
        self.disposition = disposition
        super().__init__(disposition)


@dataclass
class FieldRegistrar:
    """Typed field registration with stable option keys and collision gates."""

    fields: dict[str, dict] = field(default_factory=dict)
    option_owners: dict[str, str] = field(default_factory=dict)

    def register(self, name: str, field_type: str, option_keys: list[str]) -> None:
        if name in self.fields:
            raise FieldRegistrarError("duplicate_field_name")
        if field_type not in VALID_FIELD_TYPES:
            raise FieldRegistrarError("invalid_field_type")
        for key in option_keys:
            if key in self.option_owners and self.option_owners[key] != name:
                raise FieldRegistrarError("option_collision")
        for key in option_keys:
            self.option_owners[key] = name
        self.fields[name] = {"name": name, "type": field_type, "option_keys": list(option_keys)}

    def type_of(self, name: str) -> str:
        return self.fields[name]["type"]


@dataclass
class ViewRegistrar:
    """Views as filters; unknown view mutation stays manual."""

    known_views: dict[str, dict] = field(default_factory=dict)

    def register(self, name: str, definition: dict) -> None:
        self.known_views[name] = definition

    def mutate(self, name: str) -> str:
        """Unknown view mutation disposition; the contract never creates views."""
        if name not in self.known_views:
            return "manual"
        raise AssertionError(f"view mutation for known view {name} must stay out of scope")


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _build_registrar(fixture: dict) -> FieldRegistrar:
    registrar = FieldRegistrar()
    for entry in fixture["fields"]:
        registrar.register(entry["name"], entry["type"], entry["option_keys"])
    return registrar


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    assert fixture.get("synthetic_only") is True
    assert fixture.get("contains_real_pii_or_serials") is False
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["fields"]) == 5
    assert len(fixture["views"]) == 3


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_field_types_are_correct() -> None:
    fixture = _fixture()
    expected = fixture["cases"][0]["expected"]
    registrar = _build_registrar(fixture)
    assert registrar.type_of("Status") == expected["status_type"]
    assert registrar.type_of("Epic") == expected["epic_type"]
    assert registrar.type_of("Phase") == expected["phase_type"]
    assert registrar.type_of("Owner") == expected["owner_type"]
    assert registrar.type_of("Dependency metadata") == expected["dependency_type"]


def test_duplicate_field_name_refused() -> None:
    fixture = _fixture()
    registrar = _build_registrar(fixture)
    expected = fixture["cases"][1]["expected"]
    try:
        registrar.register("Status", "single_select", ["status::new"])
    except FieldRegistrarError as exc:
        assert exc.disposition == expected["disposition"]
    else:
        raise AssertionError("duplicate field name was accepted")


def test_option_collision_refused() -> None:
    fixture = _fixture()
    registrar = _build_registrar(fixture)
    expected = fixture["cases"][2]["expected"]
    try:
        registrar.register("Stage", "single_select", ["status::todo"])
    except FieldRegistrarError as exc:
        assert exc.disposition == expected["disposition"]
    else:
        raise AssertionError("option collision was accepted")


def test_three_view_filters_correct() -> None:
    fixture = _fixture()
    expected = fixture["cases"][3]["expected"]
    views = ViewRegistrar()
    for view in fixture["views"]:
        views.register(view["name"], view)
    assert sorted(views.known_views) == sorted(expected["view_names"])
    assert views.known_views["board"]["filter"]["field"] == expected["board_filter_field"]
    assert views.known_views["roadmap"]["filter"]["field"] == expected["roadmap_filter_field"]
    assert views.known_views["blocked"]["filter"]["field"] == expected["blocked_filter_field"]
    assert views.known_views["board"]["group_by"] == "Status"
    assert views.known_views["roadmap"]["sort_by"] == "Phase"


def test_unknown_view_mutation_stays_manual() -> None:
    fixture = _fixture()
    expected = fixture["cases"][4]["expected"]
    views = ViewRegistrar()
    for view in fixture["views"]:
        views.register(view["name"], view)
    assert views.mutate("capacity") == expected["disposition"]
    assert views.mutate("burndown") == expected["disposition"]


def test_every_field_and_view_maps_to_graphql_or_human_setup() -> None:
    fixture = _fixture()
    doc = _doc()
    fields_block = doc.split("<!-- BEGIN fields -->", 1)[1].split("<!-- END fields -->", 1)[0]
    views_block = doc.split("<!-- BEGIN views -->", 1)[1].split("<!-- END views -->", 1)[0]
    for entry in fixture["fields"]:
        assert entry["name"] in fields_block, entry["name"]
    for view in fixture["views"]:
        assert view["name"] in views_block, view["name"]
    for mapping in ("ProjectV2SingleSelectField", "ProjectV2View", "documented manual setup", "human"):
        assert mapping in fields_block + views_block, mapping


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return PROJECT_FIELDS_DOC.read_text(encoding="utf-8")


def test_doc_gates_record_refusals() -> None:
    doc = _doc()
    gates = doc.split("<!-- BEGIN gates -->", 1)[1].split("<!-- END gates -->", 1)[0]
    for phrase in ("duplicate_field_name", "option_collision", "manual", "read-shaped"):
        assert phrase in gates, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (PROJECT_FIELDS_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
