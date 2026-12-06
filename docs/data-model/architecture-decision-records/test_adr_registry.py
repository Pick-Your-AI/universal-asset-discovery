"""Tests for the architecture decision records registry (UAD-E02-WP19-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory, so it is imported flat after inserting its directory
into sys.path (repo convention).
"""

from __future__ import annotations

import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "docs" / "architecture" / "three-collections.md").is_file(), "repo root resolution is off"

if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from adr_registry import (  # noqa: E402
    ALLOWED_LINK_TARGETS,
    EDITABLE_STATUSES,
    STATUSES,
    TRANSITIONS,
    AdrRegistry,
    run_fixture,
)

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e02" / "adrs.json"


def test_fixture_replay_expectations() -> None:
    failures = run_fixture(FIXTURE_PATH)
    assert not failures, "\n".join(failures)


def test_status_lifecycle_shape() -> None:
    assert set(STATUSES) == {"draft", "proposed", "accepted", "rejected", "superseded"}
    assert TRANSITIONS["draft"] == ("proposed",)
    assert set(TRANSITIONS["proposed"]) == {"accepted", "rejected"}
    assert TRANSITIONS["accepted"] == ("superseded",)
    assert TRANSITIONS["rejected"] == ()
    assert TRANSITIONS["superseded"] == ()
    assert EDITABLE_STATUSES == ("draft", "proposed")


def test_accepted_and_superseded_are_immutable() -> None:
    registry = AdrRegistry()
    base = {
        "adr_id": "imm-1",
        "title": "Immutable",
        "decision": "v1",
        "alternatives": ["a"],
        "consequences": ["c"],
        "migration_cost": "m",
        "reversibility": "r",
        "decision_owners": ["data_architect"],
    }
    registry.create_adr({"adr": base})
    registry.propose_adr({"adr_id": "imm-1"})
    registry.accept_adr({"adr_id": "imm-1", "approvers": ["data_architect"]})
    assert registry.edit_adr({"adr_id": "imm-1", "decision": "v2"})["reason"] == "adr_immutable"

    registry.create_adr({"adr": {**base, "adr_id": "imm-2", "title": "Replacement"}})
    registry.propose_adr({"adr_id": "imm-2"})
    registry.accept_adr({"adr_id": "imm-2", "approvers": ["data_architect"]})
    superseded = registry.supersede_adr({"adr_id": "imm-1", "replacement_id": "imm-2"})
    assert superseded["disposition"] == "accepted"
    assert registry.records["imm-1"]["superseded_by"] == "imm-2"
    assert registry.records["imm-2"]["supersedes"] == "imm-1"
    assert registry.edit_adr({"adr_id": "imm-1", "decision": "v3"})["reason"] == "adr_immutable"


def test_existing_repo_adrs_load_with_correct_statuses() -> None:
    registry = AdrRegistry()
    result = registry.load_from_repo(REPO_ROOT / "docs" / "adrs")
    assert result["disposition"] == "accepted"
    assert set(result["loaded"]) >= {"0001", "0002", "0003"}
    assert registry.records["0001"]["status"] == "accepted"
    assert registry.records["0002"]["status"] == "accepted"
    assert registry.records["0003"]["status"] == "proposed"


def test_cross_links_cover_three_collections_and_passive_discovery() -> None:
    assert "docs/architecture/three-collections.md" in ALLOWED_LINK_TARGETS
    assert "docs/adrs/0001-separate-collections.md" in ALLOWED_LINK_TARGETS
    assert "docs/adrs/0002-passive-source-contract.md" in ALLOWED_LINK_TARGETS
    registry = AdrRegistry()
    registry.create_adr({"adr": {
        "adr_id": "link-1", "title": "Linked", "decision": "x",
        "alternatives": ["a"], "consequences": ["c"], "migration_cost": "m",
        "reversibility": "r", "decision_owners": ["data_architect"],
    }})
    assert registry.link_adr({"adr_id": "link-1", "target": "docs/architecture/three-collections.md"})["disposition"] == "accepted"
    assert registry.link_adr({"adr_id": "link-1", "target": "docs/adrs/0002-passive-source-contract.md"})["disposition"] == "accepted"
    assert registry.records["link-1"]["links"] == [
        "docs/architecture/three-collections.md",
        "docs/adrs/0002-passive-source-contract.md",
    ]


def test_unresolved_dependencies_carry_an_owner() -> None:
    registry = AdrRegistry()
    registry.create_adr({"adr": {
        "adr_id": "dep-1", "title": "Dependent", "decision": "x",
        "alternatives": ["a"], "consequences": ["c"], "migration_cost": "m",
        "reversibility": "r", "decision_owners": ["data_architect"],
    }})
    registry.link_adr({"adr_id": "dep-1", "target": "schemas/future/v1.json", "owner": "schema_owner"})
    dependencies = registry.records["dep-1"]["unresolved_dependencies"]
    assert dependencies == [{"target": "schemas/future/v1.json", "owner": "schema_owner"}]
    refused = registry.cross_check({"contract_ids": ["schemas/observations/v1.json"]})
    assert refused["disposition"] == "refused"
    assert refused["reason"] == "unresolved_dependency"
    passing = registry.cross_check({"contract_ids": ["schemas/observations/v1.json", "schemas/future/v1.json"]})
    assert passing["disposition"] == "accepted"
