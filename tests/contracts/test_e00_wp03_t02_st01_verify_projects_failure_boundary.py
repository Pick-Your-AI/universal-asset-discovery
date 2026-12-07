"""Negative & boundary contract replay tests for UAD-E00-WP03-T02-ST01 (#195).

Replays every negative and boundary case in
``tests/fixtures/planning/e00/projects.json`` against the real T01 Project V2
resolution contract at ``docs/planning/e00/test_e00_projects.py`` and
``docs/planning/e00/projects.md``:
- Verifies separate recording of inputs/preconditions, expected outcome,
  failure_state, and observed outcome.
- Verifies synthetic-only execution (``synthetic_only=True``,
  ``live_pass=False``, ``live_operations=False``) and explicit documentation of
  unsupported permissions and platforms.
- Replays missing project, same title under two owners, read-only token,
  private preview-only project, read-only + missing project, and reserved issue
  linking boundaries.

100% offline; Python 3.12+ standard library + pytest only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "projects.json"
CONTRACT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_projects.py"
PROJECTS_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "projects.md"
MANIFEST_PATH = ROOT / "project" / "manifest.yaml"

CONTRACT_MODULE_KEY = "uad_e00_wp03_t02_st01_projects_contract"
CANONICAL_ORG_PROJECT_URL_RE = re.compile(
    r"^https://github\.com/orgs/[A-Za-z0-9._-]+/projects/\d+$"
)
FORBIDDEN_SECRET_AND_TELEMETRY_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "xoxb-",
    "AKIA",
    "token:",
    "password",
    "client_secret",
    "device_uuid",
    "mac_address",
    "serial_number",
    "hostname",
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module with a unique sys.modules key registered pre-exec."""
    assert module_name.startswith("uad_e00_wp03_t02_st01_"), module_name
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CONTRACT = _load_module(CONTRACT_MODULE_KEY, CONTRACT_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases() -> list[dict[str, Any]]:
    return list(_load_fixture()["cases"])


def _cases_by_id() -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in _cases()}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [case for case in _cases() if case["kind"] in {"negative", "boundary"}]


def _replay(case: dict[str, Any]) -> tuple[Any, Any]:
    projects = [
        CONTRACT.SyntheticProject(**copy.deepcopy(project))
        for project in case["projects"]
    ]
    api = CONTRACT.SyntheticProjectApi(projects, token_scope=case["token_scope"])
    receipt = CONTRACT.resolve_project(case["owner"], case["title"], api)
    return receipt, api


def test_module_loaded_with_unique_sys_modules_key() -> None:
    assert CONTRACT_MODULE_KEY in sys.modules
    assert sys.modules[CONTRACT_MODULE_KEY] is CONTRACT
    assert CONTRACT.READ_OPS == {"resolve"}


def test_fixture_is_synthetic_only_not_live_pass_and_documents_unsupported() -> None:
    payload = _load_fixture()
    assert payload["schema_version"] == "1.0.0"
    assert payload["fixture_id"] == "projects.v1"
    assert payload["issue"] == "UAD-E00-WP03-T02 (#155)"
    assert payload["subtask"] == "UAD-E00-WP03-T02-ST01 (#195)"
    assert payload["synthetic_only"] is True
    assert payload["live_operations"] is False
    assert payload["contains_real_pii_or_serials"] is False
    assert payload["contains_credentials_or_telemetry"] is False

    unsupported = payload["unsupported_permissions_and_platforms"]
    expected_unsupported = {
        "user_owned_projects",
        "read_only_token_mutation",
        "issue_linking_in_resolver",
        "automatic_intake",
        "live_github_graphql",
    }
    assert expected_unsupported <= set(unsupported)
    for key in expected_unsupported:
        note = unsupported[key]
        assert isinstance(note, str) and note.startswith("unsupported:"), key
    assert "not a live pass" in unsupported["live_github_graphql"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in FORBIDDEN_SECRET_AND_TELEMETRY_MARKERS:
        assert marker not in raw_text, marker


def test_negative_and_boundary_case_inventory_is_complete() -> None:
    neg_boundary = {case["case_id"]: case for case in _negative_and_boundary_cases()}
    assert set(neg_boundary) == {
        "pj-02-missing-project",
        "pj-03-ambiguous-two-owners",
        "pj-04-read-only-token",
        "pj-05-private-preview-only",
        "pj-06-read-only-missing-project",
        "pj-07-issue-linking-reserved",
    }
    assert neg_boundary["pj-02-missing-project"]["kind"] == "boundary"
    assert neg_boundary["pj-05-private-preview-only"]["kind"] == "boundary"
    for cid in (
        "pj-03-ambiguous-two-owners",
        "pj-04-read-only-token",
        "pj-06-read-only-missing-project",
        "pj-07-issue-linking-reserved",
    ):
        assert neg_boundary[cid]["kind"] == "negative", cid


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_negative_and_boundary_cases_replay_with_separate_expected_and_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    preconditions = case["preconditions"]
    expected = case["expected"]
    failure_state = case["failure_state"]
    observed = case["observed"]

    # Input preconditions, expected contract outcome, failure_state, and
    # observed outcome must be recorded in separate structures.
    assert isinstance(preconditions, dict), cid
    assert isinstance(expected, dict), cid
    assert isinstance(failure_state, dict), cid
    assert isinstance(observed, dict), cid
    assert expected is not observed, cid
    assert set(expected) != set(observed), cid

    # Synthetic-only and non-live-pass guarantees.
    assert preconditions["live_operations"] is False, cid
    assert observed["live_pass"] is False, cid
    assert isinstance(observed["unsupported_permissions"], list), cid

    if case["kind"] == "negative":
        assert failure_state["is_failure"] is True, cid
    else:
        assert failure_state["is_failure"] is False, cid

    error_class = failure_state["error_class"]
    if error_class is not None:
        exc_type = getattr(CONTRACT, error_class)
        assert issubclass(exc_type, Exception), cid

    receipt, api = _replay(case)

    # Observed replay state must match the real T01 contract output exactly.
    assert receipt.owner == case["owner"], cid
    assert receipt.title == case["title"], cid
    assert receipt.state == observed["state"], cid
    assert receipt.project_id == observed["project_id"], cid
    assert receipt.project_number == observed["project_number"], cid
    assert receipt.project_url == observed["project_url"], cid
    assert receipt.preview == observed["preview"], cid
    assert receipt.issue_linking == observed["issue_linking"], cid
    assert api.op_log == observed["op_log"], cid
    assert not any("create" in op for op in api.op_log), cid

    # Expected contract assertions must also hold against the replayed receipt.
    assert receipt.state == expected["state"], cid
    if "preview" in expected:
        assert receipt.preview == expected["preview"], cid
    if "preview_owners" in expected:
        assert receipt.preview["owners"] == expected["preview_owners"], cid
    if "project_id" in expected:
        assert receipt.project_id == expected["project_id"], cid
    if "project_number" in expected:
        assert receipt.project_number == expected["project_number"], cid
    if "project_url" in expected:
        assert receipt.project_url == expected["project_url"], cid
    if expected.get("no_create_in_op_log"):
        assert not any("create" in op for op in api.op_log), cid
    if expected.get("no_intake"):
        assert receipt.preview.get("intake") == "none", cid
    if "issue_linking" in expected:
        assert receipt.issue_linking == expected["issue_linking"], cid


def test_pj02_missing_project_boundary_never_creates_even_with_write_scope() -> None:
    case = _cases_by_id()["pj-02-missing-project"]
    receipt, api = _replay(case)

    assert case["token_scope"] == "write"
    assert case["preconditions"]["matched_project_count"] == 0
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
    assert case["failure_state"] == {
        "is_failure": False,
        "refusal": "create_not_attempted",
        "reason": "missing_project",
        "error_class": None,
    }
    assert case["observed"]["unsupported_permissions"] == ["automatic_intake"]
    assert api.op_log == ["resolve:Pick-Your-AI:Synthetic Absent Project"]


def test_pj03_same_title_under_two_owners_refuses_guess_and_lists_sorted_owners() -> None:
    case = _cases_by_id()["pj-03-ambiguous-two-owners"]
    receipt, api = _replay(case)

    assert case["preconditions"]["matched_project_count"] == 2
    assert receipt.state == "ambiguous_title"
    assert receipt.project_id == ""
    assert receipt.project_number is None
    assert receipt.project_url == ""
    assert receipt.preview == {"owners": ["Other-Org", "Pick-Your-AI"]}
    assert case["failure_state"] == {
        "is_failure": True,
        "refusal": "ambiguous_title",
        "reason": "same_title_under_two_owners",
        "error_class": None,
    }
    assert api.op_log == ["resolve:Pick-Your-AI:Synthetic Shared Title"]


@pytest.mark.parametrize(
    ("case_id", "expected_state", "expected_reason", "expected_unsupported"),
    [
        (
            "pj-04-read-only-token",
            "resolved_existing",
            "read_only_token",
            ["create_project"],
        ),
        (
            "pj-06-read-only-missing-project",
            "missing_project",
            "read_only_token_and_missing_project",
            ["create_project", "automatic_intake"],
        ),
    ],
)
def test_read_only_token_allows_resolve_and_raises_on_create(
    case_id: str,
    expected_state: str,
    expected_reason: str,
    expected_unsupported: list[str],
) -> None:
    case = _cases_by_id()[case_id]
    receipt, api = _replay(case)

    assert case["token_scope"] == "read"
    assert receipt.state == expected_state
    assert case["expected"]["read_allowed"] is True
    assert case["expected"]["create_refused"] is True
    assert case["failure_state"]["refusal"] == "create_refused"
    assert case["failure_state"]["reason"] == expected_reason
    assert case["failure_state"]["error_class"] == "ReadOnlyTokenError"
    assert case["observed"]["unsupported_permissions"] == expected_unsupported

    projects_before = list(api.projects)
    op_log_before = list(api.op_log)
    with pytest.raises(CONTRACT.ReadOnlyTokenError):
        api.create_project(case["owner"], case["title"])
    assert api.projects == projects_before
    assert api.op_log == op_log_before


def test_pj05_private_project_is_preview_only_without_intake() -> None:
    case = _cases_by_id()["pj-05-private-preview-only"]
    receipt, api = _replay(case)

    assert receipt.state == "preview_private"
    assert receipt.project_id == "PVT_kwDOFHg4Xc4Priv3"
    assert receipt.project_number == 33
    assert CANONICAL_ORG_PROJECT_URL_RE.fullmatch(receipt.project_url)
    assert receipt.preview == {"intake": "none"}
    assert case["failure_state"] == {
        "is_failure": False,
        "refusal": "intake_disabled",
        "reason": "private_project_preview_only",
        "error_class": None,
    }
    assert case["observed"]["unsupported_permissions"] == ["automatic_intake"]
    assert api.op_log == ["resolve:Pick-Your-AI:Synthetic Private Project"]


def test_pj07_issue_linking_raises_reserved_for_central_writer() -> None:
    case = _cases_by_id()["pj-07-issue-linking-reserved"]
    receipt, api = _replay(case)

    assert receipt.state == "resolved_existing"
    assert receipt.issue_linking == "reserved"
    assert case["expected"]["link_issue_refused"] is True
    assert case["failure_state"] == {
        "is_failure": True,
        "refusal": "link_issue_refused",
        "reason": "reserved_for_central_writer",
        "error_class": "ReservedForCentralWriterError",
    }
    assert case["observed"]["unsupported_permissions"] == ["link_issue"]
    assert api.op_log == [
        "resolve:Pick-Your-AI:Synthetic Example Issue Linking Boundary"
    ]

    with pytest.raises(CONTRACT.ReservedForCentralWriterError):
        CONTRACT.link_issue(receipt.project_id, "I_kwDO_synthetic_example_issue")


def test_positive_control_baseline_matches_manifest_and_is_not_live_pass() -> None:
    case = _cases_by_id()["pj-01-exact-existing"]
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    receipt, api = _replay(case)

    assert case["kind"] == "positive"
    assert case["failure_state"] is None
    assert case["observed"]["live_pass"] is False
    assert case["observed"]["unsupported_permissions"] == []
    assert receipt.state == case["expected"]["state"] == case["observed"]["state"]
    assert receipt.project_id == manifest["project"]["id"]
    assert receipt.project_number == manifest["project"]["number"]
    assert receipt.project_url == manifest["project"]["url"]
    assert CANONICAL_ORG_PROJECT_URL_RE.fullmatch(receipt.project_url)
    assert api.op_log == case["observed"]["op_log"]


def test_contract_doc_enforces_org_only_and_three_collections_boundaries() -> None:
    doc = PROJECTS_DOC_PATH.read_text(encoding="utf-8")
    assert "never creates user-owned projects" in doc
    assert "The resolver never creates" in doc
    assert "Issue linking is reserved" in doc
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in doc
