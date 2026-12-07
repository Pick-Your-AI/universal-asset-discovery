"""Contract acceptance tests for UAD-E00-WP03-T02 (#155) and ST01 (#195).

Validates the synthetic Project V2 acceptance fixture at
tests/fixtures/planning/e00/projects.json against the parent T01 contract in
docs/planning/e00/test_e00_projects.py and docs/planning/e00/projects.md:
- Distinguishes exact existing project, missing project, same title under two
  owners, read-only token, private preview-only project, read-only + missing
  project, and reserved issue linking.
- Verifies inputs/preconditions, expected output, failure state, and observed
  outcome are recorded separately with live_pass=false.
- Verifies unsupported permissions/platforms are explicitly identified and zero
  credentials, device telemetry, or live operations exist.

100% offline, Python stdlib + pytest only.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "projects.json"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_projects.py"
PROJECTS_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "projects.md"
MANIFEST_PATH = ROOT / "project" / "manifest.yaml"

CANONICAL_PROJECT_URL_RE = re.compile(r"^https://github\.com/orgs/[^/]+/projects/\d+$")
FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "xoxb-",
    "AKIA",
    "token:",
    "password",
    "client_secret",
)


def _load_parent_contract() -> Any:
    """Load the T01 contract module with sys.modules registered pre-exec."""
    module_name = "e00_wp03_t01_projects_contract"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_contract()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id() -> dict[str, dict[str, Any]]:
    payload = _load_fixture()
    return {case["case_id"]: case for case in payload["cases"]}


def _replay_case(case: dict[str, Any]) -> tuple[Any, Any]:
    api = PARENT.SyntheticProjectApi(
        [PARENT.SyntheticProject(**project) for project in case["projects"]],
        token_scope=case["token_scope"],
    )
    receipt = PARENT.resolve_project(case["owner"], case["title"], api)
    return receipt, api


def test_fixture_metadata_and_synthetic_boundaries() -> None:
    payload = _load_fixture()
    assert payload["schema_version"] == "1.0.0"
    assert payload["fixture_id"] == "projects.v1"
    assert "#155" in payload["issue"]
    assert "#195" in payload["subtask"]
    assert payload["synthetic_only"] is True
    assert payload["contains_real_pii_or_serials"] is False
    assert payload["contains_credentials_or_telemetry"] is False
    assert payload["live_operations"] is False

    unsupported = payload["unsupported_permissions_and_platforms"]
    for key in (
        "user_owned_projects",
        "read_only_token_mutation",
        "issue_linking_in_resolver",
        "automatic_intake",
        "live_github_graphql",
    ):
        assert key in unsupported and isinstance(unsupported[key], str) and unsupported[key]


def test_fixture_has_no_credentials_or_telemetry_markers() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    for forbidden_telemetry in ("device_uuid", "mac_address", "serial_number", "hostname"):
        assert forbidden_telemetry not in raw, forbidden_telemetry


def test_required_cases_are_distinct_and_complete() -> None:
    cases = _cases_by_id()
    expected_ids = {
        "pj-01-exact-existing",
        "pj-02-missing-project",
        "pj-03-ambiguous-two-owners",
        "pj-04-read-only-token",
        "pj-05-private-preview-only",
        "pj-06-read-only-missing-project",
        "pj-07-issue-linking-reserved",
    }
    assert expected_ids <= set(cases)


def test_every_case_records_inputs_expected_failure_and_observed_separately() -> None:
    payload = _load_fixture()
    for case in payload["cases"]:
        cid = case["case_id"]
        assert case["kind"] in {"positive", "boundary", "negative"}, cid
        assert isinstance(case["preconditions"], dict), cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert isinstance(case["expected"], dict), cid
        assert "failure_state" in case, cid
        observed = case["observed"]
        assert isinstance(observed, dict), cid
        assert observed["live_pass"] is False, cid
        assert isinstance(observed["unsupported_permissions"], list), cid

        receipt, api = _replay_case(case)
        assert receipt.state == observed["state"], cid
        assert receipt.project_id == observed["project_id"], cid
        assert receipt.project_number == observed["project_number"], cid
        assert receipt.project_url == observed["project_url"], cid
        assert receipt.preview == observed["preview"], cid
        assert receipt.issue_linking == observed["issue_linking"], cid
        assert api.op_log == observed["op_log"], cid
        assert not any("create" in entry for entry in api.op_log), cid


def test_pj01_exact_existing_matches_manifest_and_canonical_receipt() -> None:
    case = _cases_by_id()["pj-01-exact-existing"]
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    project = manifest["project"]
    receipt, api = _replay_case(case)

    assert case["failure_state"] is None
    assert receipt.state == "resolved_existing"
    assert receipt.project_id == project["id"]
    assert receipt.project_number == project["number"]
    assert receipt.project_url == project["url"]
    assert CANONICAL_PROJECT_URL_RE.fullmatch(receipt.project_url)
    assert api.op_log == [f"resolve:{case['owner']}:{case['title']}"]


def test_pj02_missing_project_previews_private_with_no_intake() -> None:
    case = _cases_by_id()["pj-02-missing-project"]
    receipt, api = _replay_case(case)

    assert receipt.state == "missing_project"
    assert receipt.project_id == ""
    assert receipt.project_number is None
    assert receipt.project_url == ""
    assert receipt.preview == {
        "owner": "Pick-Your-AI",
        "title": "Synthetic Absent Project",
        "visibility": "private",
        "intake": "none",
    }
    assert case["failure_state"]["refusal"] == "create_not_attempted"
    assert case["failure_state"]["reason"] == "missing_project"
    assert "automatic_intake" in case["observed"]["unsupported_permissions"]
    assert "create_project" not in " ".join(api.op_log)


def test_pj03_same_title_under_two_owners_is_ambiguous() -> None:
    case = _cases_by_id()["pj-03-ambiguous-two-owners"]
    receipt, api = _replay_case(case)

    assert receipt.state == "ambiguous_title"
    assert receipt.project_id == ""
    assert receipt.project_number is None
    assert receipt.preview == {"owners": ["Other-Org", "Pick-Your-AI"]}
    assert case["failure_state"]["is_failure"] is True
    assert case["failure_state"]["reason"] == "same_title_under_two_owners"
    assert "create_project" not in " ".join(api.op_log)


@pytest.mark.parametrize(
    "case_id,expected_state",
    [
        ("pj-04-read-only-token", "resolved_existing"),
        ("pj-06-read-only-missing-project", "missing_project"),
    ],
)
def test_read_only_token_allows_read_and_refuses_mutation(
    case_id: str, expected_state: str
) -> None:
    case = _cases_by_id()[case_id]
    receipt, api = _replay_case(case)

    assert receipt.state == expected_state
    assert case["expected"]["read_allowed"] is True
    assert case["expected"]["create_refused"] is True
    assert case["failure_state"]["is_failure"] is True
    assert case["failure_state"]["error_class"] == "ReadOnlyTokenError"
    assert "create_project" in case["observed"]["unsupported_permissions"]

    with pytest.raises(PARENT.ReadOnlyTokenError):
        api.create_project(case["owner"], case["title"])
    assert not any("create" in entry for entry in api.op_log)


def test_pj05_private_organization_project_is_preview_only() -> None:
    case = _cases_by_id()["pj-05-private-preview-only"]
    receipt, _ = _replay_case(case)

    assert receipt.state == "preview_private"
    assert receipt.project_id == case["expected"]["project_id"]
    assert receipt.preview == {"intake": "none"}
    assert case["expected"]["no_intake"] is True
    assert "automatic_intake" in case["observed"]["unsupported_permissions"]


def test_pj07_issue_linking_remains_reserved_for_central_writer() -> None:
    case = _cases_by_id()["pj-07-issue-linking-reserved"]
    receipt, _ = _replay_case(case)

    assert receipt.state == "resolved_existing"
    assert receipt.issue_linking == "reserved"
    assert case["expected"]["link_issue_refused"] is True
    assert case["failure_state"]["error_class"] == "ReservedForCentralWriterError"
    assert "link_issue" in case["observed"]["unsupported_permissions"]

    with pytest.raises(PARENT.ReservedForCentralWriterError):
        PARENT.link_issue(receipt.project_id, "I_kwDO_synthetic_example_issue")


def test_contract_doc_and_three_collections_boundary_consistent() -> None:
    doc = PROJECTS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in doc
    assert "The resolver never creates" in doc
    assert "Issue linking is reserved" in doc
