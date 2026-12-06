"""Offline tests for the BOINC license and dependency audit (#350).

Verifies the clean-room boundary declaration, per-component SPDX evidence,
rights classification (API access vs redistribution vs documentation),
the hard blocking rules for unknown and contradictory notices, gate
gating of copyleft redistribution, and exclusion handling — while proving
evidence assessment rows are always produced. Standard library only
(Python 3.12+); zero secrets.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from boinc_license_audit import (  # noqa: E402
    PINNED_REVISION,
    UNKNOWN_NOTICES,
    audit,
    check_fixture_metadata,
)

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-license-audit.json"
LICENSE_DOC = REPO_ROOT / "docs" / "planning" / "e04" / "license.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _fixture_without_blocking() -> dict:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    fixture["components"] = [
        component
        for component in fixture["components"]
        if component["component_id"]
        not in ("synthetic-unknown-notice", "synthetic-contradictory-gpl2", "synthetic-contradictory-gpl3")
    ]
    return fixture


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_pins() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["checked_date"] == "2026-12-06"


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "gui_rpc_auth", "nonce"):
        assert marker not in rendered, marker


def test_clean_room_boundary_is_declared() -> None:
    boundary = _fixture()["uad_boundary"]
    assert boundary["adapter_license"] == "MIT"
    assert boundary["copied_source"] is False
    assert boundary["linked_libraries"] == []
    assert boundary["bundled_binaries"] == []
    assert "out-of-process" in boundary["integration_mode"]
    assert "loopback" in boundary["integration_mode"]


# --------------------------------------------------------------------- audit

def test_every_component_gets_spdx_evidence_rows() -> None:
    fixture = _fixture()
    verdict = audit(fixture)
    non_excluded = [component for component in fixture["components"] if not component.get("excluded")]
    assert {row.component_id for row in verdict.rows} == {
        component["component_id"] for component in non_excluded
    }
    for row in verdict.rows:
        assert row.license_spdx is not None or row.reason == "unknown_notice"
        assert row.evidence, row.component_id
        assert "checked_date" in row.evidence


def test_api_access_rights_do_not_attach_copyleft() -> None:
    verdict = audit(_fixture())
    for row in verdict.rows:
        if row.usage_class == "api_access":
            assert row.rights == "api_access_only", row.component_id
            assert row.component_verdict == "allowed", row.component_id
            assert row.obligation == "copyleft_does_not_attach_clean_room", row.component_id


def test_documentation_rights_classified() -> None:
    verdict = audit(_fixture())
    docs = [row for row in verdict.rows if row.usage_class == "documentation"]
    assert docs and all(row.rights == "documentation" for row in docs)
    assert all(row.component_verdict == "allowed" for row in docs)


def test_unknown_notice_blocks_redistribution_but_keeps_evidence() -> None:
    fixture = _fixture()
    verdict = audit(fixture)
    assert verdict.redistribution == "blocked"
    assert "unknown_notice_blocks_redistribution" in verdict.reasons
    unknown_rows = [row for row in verdict.rows if row.component_id == "synthetic-unknown-notice"]
    assert unknown_rows, "evidence row must still be produced"
    assert unknown_rows[0].component_verdict == "blocked"
    assert unknown_rows[0].reason == "unknown_notice"
    assert unknown_rows[0].evidence


def test_contradictory_notices_block_redistribution() -> None:
    verdict = audit(_fixture())
    assert verdict.redistribution == "blocked"
    assert "contradictory_notices_block_redistribution" in verdict.reasons


def test_copyleft_redistribution_blocked_pending_gates() -> None:
    verdict = audit(_fixture())
    assert "component_blocked" in verdict.reasons
    blocked = [row for row in verdict.rows if row.component_verdict == "blocked" and row.reason == "redistribution_pending_gates"]
    assert blocked


def test_excluded_component_is_skipped() -> None:
    fixture = _fixture()
    verdict = audit(fixture)
    assert all(row.component_id != "boinc-mysql-server" for row in verdict.rows)
    # Its GPL-2.0-or-later notice must not participate in mixing rules.
    assert "boinc-mysql-server" not in {row.component_id for row in verdict.rows}


def test_verdict_is_allowed_after_gates_and_clean_set() -> None:
    fixture = _fixture_without_blocking()
    for gate in fixture["gates"]:
        gate["status"] = "approved"
    verdict = audit(fixture)
    assert verdict.redistribution == "allowed", verdict.reasons
    assert verdict.reasons == ()


def test_verdict_is_deterministic() -> None:
    first = audit(_fixture())
    second = audit(_fixture())
    assert first.redistribution == second.redistribution
    assert first.reasons == second.reasons


def test_unknown_notice_list_is_the_blocking_set() -> None:
    assert UNKNOWN_NOTICES == {"NOASSERTION", "NONE", "", None}


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return LICENSE_DOC.read_text(encoding="utf-8")


def test_doc_clean_room_table_matches_boundary() -> None:
    fixture = _fixture()
    doc = _doc()
    block = doc.split("<!-- BEGIN clean-room -->", 1)[1].split("<!-- END clean-room -->", 1)[0]
    recorded: dict[str, str] = {}
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) >= 2 and cells[0] and not cells[0].startswith("-") and cells[0] != "Field":
            recorded[cells[0]] = cells[1]
    assert recorded["adapter_license"] == "MIT"
    assert recorded["copied_source"] == "false"
    assert recorded["linked_libraries"] == "empty"
    assert recorded["bundled_binaries"] == "empty"


def test_doc_rights_table_covers_all_usage_classes() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN rights -->", 1)[1].split("<!-- END rights -->", 1)[0]
    classes: list[str] = []
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 3 or cells[0].startswith("-") or cells[0] == "Usage class" or not cells[0]:
            continue
        classes.append(cells[0])
    assert classes == ["api_access", "documentation", "redistribution", "bundled_binary", "linked"], classes


def test_doc_records_blocking_rules() -> None:
    doc = _doc()
    for phrase in (
        "NOASSERTION",
        "hard-block redistribution",
        "GPL-2.0-only",
        "gate_e04_boinc_file_headers",
        "gate_e04_boinc_link_boundary",
        "gate_e04_static_tls_closure",
        "Excluded components",
    ):
        assert phrase in doc, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (LICENSE_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(REPO_ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
