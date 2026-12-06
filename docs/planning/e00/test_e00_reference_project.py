"""Offline reference project configuration capture validation (#156).

Replays the allowlisted metadata capture against a synthetic in-memory GitHub
Project API stand-in and verifies the contract's hard rules: hidden user
fields are redacted, inaccessible settings stay unknown, and members and issue
bodies are never read. Standard library only (Python 3.12+); no network, no
tokens.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e00 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

REFERENCE_DOC = ROOT / "docs" / "planning" / "e00" / "reference-project.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e00" / "reference-project.json"

# Allowlisted field metadata only; never members or issue bodies.
ALLOWLISTED_FIELD_METADATA = ("name", "type", "options", "visibility")
HIDDEN_FIELD_TYPES = frozenset({"user", "assignee"})
HIDDEN_VISIBILITY = "hidden"

# Unsupported API view/automation properties recorded as a feature gap list.
FEATURE_GAPS = (
    "view.board_column_limit_override",
    "view.custom_field_sorting",
    "automation.sla_tracking",
    "automation.cross_project_rules",
)


@dataclass(frozen=True)
class ReferenceSnapshot:
    """Redacted, versioned reference snapshot of a project's configuration."""

    version: str
    captured_at: str
    fields: tuple[dict, ...]
    views: tuple[dict, ...]
    automation: tuple[dict, ...]
    feature_gaps: tuple[str, ...]


@dataclass
class SyntheticProjectAPI:
    """In-memory stand-in for the read-only GitHub Project configuration surface."""

    fields: dict[str, dict]
    views: list[dict]
    automation: dict[str, dict]
    inaccessible_settings: set[str] = field(default_factory=set)
    op_log: list[str] = field(default_factory=list)

    def read_fields(self):
        self.op_log.append("read_fields")
        return dict(self.fields)

    def read_views(self):
        self.op_log.append("read_views")
        return list(self.views)

    def read_automation(self):
        self.op_log.append("read_automation")
        return dict(self.automation)


def capture(api: SyntheticProjectAPI, *, version: str = "1.0.0",
            captured_at: str = "2026-01-01T00:00:00Z") -> ReferenceSnapshot:
    """Capture allowlisted metadata; hidden user fields redacted; inaccessible settings unknown."""
    fields = []
    for field_id, meta in sorted(api.read_fields().items()):
        entry: dict = {"field_id": field_id}
        if meta.get("type") in HIDDEN_FIELD_TYPES or meta.get("visibility") == HIDDEN_VISIBILITY:
            entry["redacted"] = True
            entry["type"] = meta.get("type")
            entry["visibility"] = meta.get("visibility")
        else:
            for key in ALLOWLISTED_FIELD_METADATA:
                if key in meta:
                    entry[key] = meta[key]
        fields.append(entry)

    views = [dict(view) for view in api.read_views()]

    automation = []
    for automation_id, meta in sorted(api.read_automation().items()):
        entry: dict = {"automation_id": automation_id}
        if automation_id in api.inaccessible_settings:
            entry["state"] = "unknown"  # inaccessible: explicit, never guessed
        else:
            entry.update(meta)
        automation.append(entry)

    return ReferenceSnapshot(
        version=version,
        captured_at=captured_at,
        fields=tuple(fields),
        views=tuple(views),
        automation=tuple(automation),
        feature_gaps=FEATURE_GAPS,
    )


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _api() -> SyntheticProjectAPI:
    fixture = _load_fixture()
    return SyntheticProjectAPI(
        fields=fixture["fields"],
        views=fixture["views"],
        automation=fixture["automation"],
        inaccessible_settings=set(fixture["inaccessible_settings"]),
    )


# ----------------------------------------------------------------- tests

def test_hidden_user_fields_are_redacted() -> None:
    snapshot = capture(_api())
    by_id = {f["field_id"]: f for f in snapshot.fields}
    # type "user" field is redacted.
    assert by_id["f-assignee"]["redacted"] is True
    assert "name" not in by_id["f-assignee"]
    assert "options" not in by_id["f-assignee"]
    # visibility "hidden" field is redacted.
    assert by_id["f-phone"]["redacted"] is True
    assert "name" not in by_id["f-phone"]
    # visible non-user fields keep their allowlisted metadata.
    assert by_id["f-status"]["name"] == "Status"
    assert by_id["f-status"]["options"] == ["Backlog", "In Progress", "Done"]


def test_inaccessible_settings_stay_unknown() -> None:
    snapshot = capture(_api())
    by_id = {a["automation_id"]: a for a in snapshot.automation}
    assert by_id["a-sla"]["state"] == "unknown"
    assert "state" not in by_id["a-auto-close"]  # accessible: full metadata, not unknown
    assert by_id["a-auto-close"]["enabled"] is True


def test_never_reads_members_or_issue_bodies() -> None:
    api = _api()
    capture(api)
    for entry in api.op_log:
        assert entry in {"read_fields", "read_views", "read_automation"}, entry
        assert "member" not in entry and "issue" not in entry


def test_feature_gap_list_records_unsupported_properties() -> None:
    snapshot = capture(_api())
    assert snapshot.feature_gaps == FEATURE_GAPS
    assert "automation.sla_tracking" in snapshot.feature_gaps
    assert "view.custom_field_sorting" in snapshot.feature_gaps


def test_snapshot_is_versioned() -> None:
    snapshot = capture(_api(), version="1.0.0")
    assert snapshot.version == "1.0.0"
    assert snapshot.captured_at == "2026-01-01T00:00:00Z"


# ------------------------------------------------------------ doc checks

def _doc() -> str:
    return REFERENCE_DOC.read_text(encoding="utf-8")


def test_doc_has_required_sections() -> None:
    doc = _doc()
    for section in (
        "Allowlisted metadata",
        "Redaction",
        "Feature gap list",
        "Never clone members or issue bodies",
    ):
        assert section in doc, section


def test_doc_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (REFERENCE_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_doc_commits_no_secrets() -> None:
    doc = _doc()
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in doc, marker
