"""Offline osquery research validation for docs/planning/e01/osquery-research.md (#217).

Verifies the versioned table/column map against the synthetic fixture:
tables unavailable per OS or privilege resolve explicitly (never empty),
unsupported tables remain explicit inventory records, allowlisted static
queries run while everything else is refused, and no script/shell/command
columns or statements exist. Standard library only (Python 3.12+); no
network calls, no tokens. ZERO __init__.py in docs/planning/e01/.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

OSQUERY_DOC = ROOT / "docs" / "planning" / "e01" / "osquery-research.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "osquery-research.json"

PRIVILEGE_ORDER = {"user": 0, "admin": 1, "root": 2}
FORBIDDEN_COLUMN_TOKENS = ("script", "shell", "command", "exec")


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def resolve_table(fixture: dict, table: str, platform: str, privilege: str) -> dict:
    """Resolve one table/OS/privilege question with explicit dispositions."""
    entry = fixture["tables"].get(table)
    if entry is None:
        return {
            "disposition": "unsupported",
            "record": {"table": table, "reason": "not_in_approved_map"},
        }
    if platform not in entry["platforms"]:
        return {
            "disposition": "unavailable_per_os",
            "record": {"table": table, "platforms": entry["platforms"]},
        }
    required = PRIVILEGE_ORDER[entry["privilege"]]
    actual = PRIVILEGE_ORDER[privilege]
    if actual < required:
        return {
            "disposition": "unavailable_per_privilege",
            "record": {"table": table, "required_privilege": entry["privilege"]},
        }
    return {
        "disposition": "available",
        "record": {"table": table, "columns": entry["columns"]},
    }


def check_query(fixture: dict, sql: str) -> dict:
    """Only allowlisted static queries execute; everything else is refused."""
    normalized = " ".join(sql.split())
    for entry in fixture["allowlisted_queries"]:
        if entry["sql"].strip() == normalized:
            return {"disposition": "allowed", "query_id": entry["query_id"]}
    return {"disposition": "query_not_allowlisted", "query_id": None}


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    assert fixture.get("synthetic_only") is True
    assert fixture.get("contains_real_pii_or_serials") is False
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["pinned_schema_revision"] == "5.18.1"
    assert len(fixture["cases"]) == 8


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_versioned_map_present() -> None:
    fixture = _fixture()
    case = fixture["cases"][0]["expected"]
    assert fixture["pinned_schema_revision"] == case["pinned_schema_revision"]
    assert len(fixture["tables"]) == case["table_count"]
    for table, entry in fixture["tables"].items():
        assert entry["platforms"], table
        assert entry["columns"], table
        assert entry["privilege"] in PRIVILEGE_ORDER, table


def test_table_unavailable_per_os_is_explicit() -> None:
    fixture = _fixture()
    query = fixture["cases"][1]["query"]
    expected = fixture["cases"][1]["expected"]
    resolution = resolve_table(fixture, query["table"], query["platform"], query["privilege"])
    assert resolution["disposition"] == expected["disposition"]
    assert resolution["record"]  # explicit record, never empty


def test_privilege_gate_refuses_and_passes() -> None:
    fixture = _fixture()
    refused_case = fixture["cases"][2]
    refused = resolve_table(
        fixture,
        refused_case["query"]["table"],
        refused_case["query"]["platform"],
        refused_case["query"]["privilege"],
    )
    assert refused["disposition"] == "unavailable_per_privilege"
    assert refused["record"]["required_privilege"] == "root"
    passed_case = fixture["cases"][3]
    passed = resolve_table(
        fixture,
        passed_case["query"]["table"],
        passed_case["query"]["platform"],
        passed_case["query"]["privilege"],
    )
    assert passed["disposition"] == "available"


def test_unsupported_is_not_empty_inventory() -> None:
    fixture = _fixture()
    case = fixture["cases"][4]
    resolution = resolve_table(
        fixture,
        case["query"]["table"],
        case["query"]["platform"],
        case["query"]["privilege"],
    )
    assert resolution["disposition"] == "unsupported"
    assert resolution["record"] is not None
    assert resolution["record"] != {}


def test_allowlisted_static_queries_only() -> None:
    fixture = _fixture()
    allowed_case = fixture["cases"][5]
    allowed = check_query(fixture, allowed_case["query_sql"])
    assert allowed["disposition"] == "allowed"
    assert allowed["query_id"] == allowed_case["expected"]["query_id"]
    refused_case = fixture["cases"][6]
    refused = check_query(fixture, refused_case["query_sql"])
    assert refused["disposition"] == "query_not_allowlisted"


def test_no_scripts_or_endpoint_shell() -> None:
    fixture = _fixture()
    for table, entry in fixture["tables"].items():
        for column in entry["columns"]:
            lowered = column.lower()
            assert not any(token in lowered for token in FORBIDDEN_COLUMN_TOKENS), (table, column)
    for entry in fixture["allowlisted_queries"]:
        lowered_sql = entry["sql"].lower()
        assert "script" not in lowered_sql, entry["query_id"]
        assert "shell" not in lowered_sql, entry["query_id"]
        assert "exec" not in lowered_sql, entry["query_id"]


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return OSQUERY_DOC.read_text(encoding="utf-8")


def test_doc_tables_and_rules() -> None:
    doc = _doc()
    fixture = _fixture()
    tables_block = doc.split("<!-- BEGIN tables -->", 1)[1].split("<!-- END tables -->", 1)[0]
    for table in fixture["tables"]:
        assert table in tables_block, table
    for phrase in ("5.18.1", "reviewed osquery schema revision"):
        assert phrase in doc, phrase
    rules = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    for phrase in ("unavailable_per_os", "unavailable_per_privilege", "unsupported",
                   "query_not_allowlisted", "No scripts, no endpoint shell"):
        assert phrase in rules, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (OSQUERY_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
