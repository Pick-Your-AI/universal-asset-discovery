"""Offline contract tests for UAD-E00-WP13-T02 (#175) and UAD-E00-WP13-T02-ST01 (#205).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e00/docs.json` against the repository documentation
foundation contract (`docs/planning/e00/docs.md` and parent module
`docs/planning/e00/test_e00_docs.py`):
- Link lint over the documentation index (all local links resolve inside repo root;
  missing targets and path traversals outside repo root are rejected).
- Quickstart inspection from empty config (zero network writes, zero client
  execution; forbidden commands such as curl, pip install, docker run, and
  collector start are rejected).
- Required documentation sections, all four delivery phases (Phase 1..4),
  planned-only support matrix without live-collector claims, and owner escalation
  path.
- Secret-marker hygiene and explicit boundary refusals for unsupported platforms
  or live-execution permissions (`live_pass=False`, not a live pass).
- Separate `input`, `expected`, `failure_state`, and `observed` blocks with zero
  credentials, zero device/user telemetry, and zero live operations.

Python standard library only (>= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "docs.json"
DOC_PATH = ROOT / "docs" / "planning" / "e00" / "docs.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_docs.py"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
ALLOWED_READ_ONLY_PERMISSIONS = frozenset({"read_only_docs_lint"})
FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
        "device_id",
        "api_key",
        "access_token",
        "auth_token",
        "client_secret",
        "private_key",
        "password",
    }
)
FORBIDDEN_KEY_MATERIAL_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def _load_parent_module() -> Any:
    """Load the parent T01 docs module with sys.modules registered before exec."""
    module_name = "e00_wp13_t01_docs"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_walk_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


def _extract_quickstart_section(doc_text: str) -> str:
    if "## 7. Quickstart" in doc_text:
        return doc_text.split("## 7. Quickstart", 1)[1].split("## 8.", 1)[0]
    if "## 5. Snippets" in doc_text:
        return doc_text.split("## 5. Snippets", 1)[1]
    return ""


def evaluate_docs_case(case: dict[str, Any], preconditions: dict[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate a docs fixture case offline without writes or client execution."""
    case_input = case["input"]
    source_mode = case_input["source_mode"]
    if source_mode == "repo_file":
        target_path = (ROOT / case_input["doc_path"]).resolve()
        assert target_path.is_file(), target_path
        doc_dir = target_path.parent
        doc_text = target_path.read_text(encoding="utf-8")
    elif source_mode == "inline_synthetic_markdown":
        doc_dir = (ROOT / case_input["doc_rel_dir"]).resolve()
        doc_text = case_input["markdown"]
    else:
        raise AssertionError(f"Unsupported source_mode: {source_mode}")

    errors: list[str] = []
    broken_links: list[str] = []
    outside_links: list[str] = []

    for match in LINK_RE.finditer(doc_text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://", "#")):
            continue
        rel_target = target.split("#", 1)[0]
        resolved = (doc_dir / rel_target).resolve()
        try:
            resolved.relative_to(ROOT.resolve())
        except ValueError:
            outside_links.append(target)
            if "link_outside_repo" not in errors:
                errors.append("link_outside_repo")
            continue
        if not resolved.exists():
            broken_links.append(target)
            if "broken_link" not in errors:
                errors.append("broken_link")

    quickstart_lower = _extract_quickstart_section(doc_text).lower()
    forbidden_tokens_found = [
        token for token in t01.FORBIDDEN_QUICKSTART_TOKENS if token in quickstart_lower
    ]
    if forbidden_tokens_found:
        errors.append("forbidden_quickstart_token")

    support_statuses = case_input.get("support_matrix_statuses", {})
    allowed_statuses = set(preconditions["allowed_support_statuses"])
    claims_live_collectors = (
        "No live collectors exist yet" not in doc_text
        or "no live collector" not in doc_text
        or any(status not in allowed_statuses for status in support_statuses.values())
    )
    if claims_live_collectors:
        errors.append("live_collector_claim_not_allowed")

    missing_sections = [
        section for section in preconditions["required_sections"] if section not in doc_text
    ]
    if missing_sections:
        errors.append("missing_required_section")

    missing_phases = [
        phase for phase in preconditions["required_phases"] if phase not in doc_text
    ]
    if missing_phases:
        errors.append("missing_delivery_phase")

    secret_markers_found = [
        marker for marker in preconditions["forbidden_secret_markers"] if marker in doc_text
    ]
    if secret_markers_found:
        errors.append("secret_marker_detected")

    platform = case_input.get("platform")
    if platform is not None and platform not in preconditions["supported_platforms"]:
        errors.append("unsupported_platform")

    permission = case_input.get("requested_permission")
    if permission is not None and permission not in ALLOWED_READ_ONLY_PERMISSIONS:
        errors.append("unsupported_permission")

    return {
        "accepted": len(errors) == 0,
        "errors": errors,
        "link_lint_passed": not broken_links and not outside_links,
        "broken_links": broken_links,
        "outside_links": outside_links,
        "quickstart_offline_only": len(forbidden_tokens_found) == 0,
        "forbidden_tokens_found": forbidden_tokens_found,
        "claims_live_collectors": claims_live_collectors,
        "missing_sections": missing_sections,
        "missing_phases": missing_phases,
        "secret_markers_found": secret_markers_found,
        "network_writes_executed": 0,
        "client_executions": 0,
        "live_operations_executed": 0,
        "live_pass": False,
    }


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e00",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_constraints_and_synthetic_safety() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    fixture = json.loads(raw)

    assert fixture["fixture_id"] == "docs.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E00-WP13-T02"
    assert fixture["issue"] == 175
    assert fixture["subtask"] == {"id": "UAD-E00-WP13-T02-ST01", "issue": 205}
    assert fixture["parent_issue"] == 56
    assert fixture["parent_contract"] == "docs/planning/e00/docs.md"
    assert fixture["parent_test_module"] == "docs/planning/e00/test_e00_docs.py"

    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["live_operations"] is False
    assert fixture["passive_discovery_only"] is True
    assert fixture["compute_opt_in_default"] is False

    isolation = fixture["collection_isolation"]
    assert isolation["unit_records_schema"] == "user_data"
    assert isolation["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert isolation["preserve_source_payload_lineage"] is True
    assert isolation["unverified_fields_explicit"] is True
    assert isolation["separate_compute_opt_in_required"] is True

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["network_writes_allowed"] is False
    assert pre["client_execution_allowed"] is False
    assert pre["live_operations_allowed"] is False
    assert pre["empty_config_start"] is True
    assert pre["validator_mode"] == "read_only"
    assert pre["supported_platforms"] == ["linux", "macos", "windows"]
    assert pre["allowed_support_statuses"] == ["planned"]
    assert tuple(pre["forbidden_quickstart_tokens"]) == t01.FORBIDDEN_QUICKSTART_TOKENS

    for pattern in FORBIDDEN_KEY_MATERIAL_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    found_keys = _walk_keys(fixture)
    assert found_keys.isdisjoint(FORBIDDEN_TELEMETRY_KEYS), found_keys & FORBIDDEN_TELEMETRY_KEYS


def test_parent_t01_contract_suite_passes_directly() -> None:
    t01.test_doc_has_required_sections()
    t01.test_doc_links_four_delivery_phases()
    t01.test_link_lint_all_links_resolve()
    t01.test_quickstart_has_no_network_writes_or_client_execution()
    t01.test_doc_does_not_claim_live_collectors()
    t01.test_doc_commits_no_secrets()


def test_all_fixture_cases_have_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids))

    expected_ids = {
        "DOCS-01-POS-ACTUAL-DOCS-INDEX-AND-QUICKSTART",
        "DOCS-02-POS-SYNTHETIC-COMPLETE-INDEX",
        "DOCS-03-NEG-BROKEN-RELATIVE-LINK",
        "DOCS-04-NEG-LINK-ESCAPES-REPO-ROOT",
        "DOCS-05-NEG-QUICKSTART-NETWORK-WRITE",
        "DOCS-06-NEG-QUICKSTART-CLIENT-EXECUTION",
        "DOCS-07-NEG-LIVE-COLLECTOR-CLAIM-REJECTED",
        "DOCS-08-NEG-MISSING-SECTION-AND-PHASE",
        "DOCS-09-NEG-SECRET-MARKER-IN-DOCS",
        "DOCS-10-BND-UNSUPPORTED-PLATFORM-AND-PERMISSION",
        "DOCS-11-BND-EMPTY-CONFIG-QUICKSTART-READ-ONLY-BOUNDARY",
    }
    assert set(case_ids) == expected_ids

    for case in cases:
        cid = case["case_id"]
        assert case["kind"] in ALLOWED_KINDS, cid
        assert set(("input", "expected", "failure_state", "observed")) <= case.keys(), cid
        assert case["input"]["empty_config"] is True, cid
        assert case["expected"]["live_pass"] is False, cid
        assert case["expected"]["network_writes_executed"] == 0, cid
        assert case["expected"]["client_executions"] == 0, cid
        assert case["observed"]["live_pass"] is False, cid
        assert case["observed"]["live_operations_executed"] == 0, cid
        assert case["observed"]["network_writes_executed"] == 0, cid
        assert case["observed"]["client_executions"] == 0, cid
        assert case["failure_state"]["live_execution_blocked"] is True, cid


def test_replay_all_cases_matches_expected_and_observed_outcomes() -> None:
    fixture = _load_fixture()
    preconditions = fixture["preconditions"]

    for case in fixture["cases"]:
        cid = case["case_id"]
        result = evaluate_docs_case(case, preconditions)
        expected = case["expected"]
        observed = case["observed"]

        assert result["accepted"] == expected["accepted"] == observed["accepted"], cid
        assert result["errors"] == expected["errors"] == observed["errors"], cid
        assert result["network_writes_executed"] == 0, cid
        assert result["client_executions"] == 0, cid
        assert result["live_operations_executed"] == 0, cid
        assert result["live_pass"] is False, cid

        if "link_lint_passed" in expected:
            assert result["link_lint_passed"] == expected["link_lint_passed"] == observed["link_lint_passed"], cid
        if "broken_links" in expected:
            assert result["broken_links"] == expected["broken_links"], cid
        if "quickstart_offline_only" in expected:
            assert (
                result["quickstart_offline_only"]
                == expected["quickstart_offline_only"]
                == observed["quickstart_offline_only"]
            ), cid
        if "forbidden_tokens_found" in expected:
            assert result["forbidden_tokens_found"] == expected["forbidden_tokens_found"], cid
        if "claims_live_collectors" in expected:
            assert (
                result["claims_live_collectors"]
                == expected["claims_live_collectors"]
                == observed["claims_live_collectors"]
            ), cid
        if "missing_sections" in expected:
            assert result["missing_sections"] == expected["missing_sections"], cid
        if "missing_phases" in expected:
            assert result["missing_phases"] == expected["missing_phases"], cid
        if "secret_markers_found" in expected:
            assert result["secret_markers_found"] == expected["secret_markers_found"], cid

        assert case["failure_state"]["rejected"] is (not result["accepted"]), cid


def test_boundary_unsupported_platform_and_empty_config_quickstart() -> None:
    fixture = _load_fixture()
    preconditions = fixture["preconditions"]

    unsupported = _case_by_id(fixture, "DOCS-10-BND-UNSUPPORTED-PLATFORM-AND-PERMISSION")
    unsupported_result = evaluate_docs_case(unsupported, preconditions)
    assert unsupported_result["accepted"] is False
    assert unsupported_result["errors"] == ["unsupported_platform", "unsupported_permission"]
    assert unsupported["observed"]["status"] == "blocked_not_a_live_pass"
    assert unsupported["observed"]["live_pass"] is False
    assert unsupported["failure_state"]["unsupported_platforms"] == ["freebsd"]
    assert unsupported["failure_state"]["unsupported_permissions"] == ["live_collector_execution"]

    empty_qs = _case_by_id(fixture, "DOCS-11-BND-EMPTY-CONFIG-QUICKSTART-READ-ONLY-BOUNDARY")
    empty_result = evaluate_docs_case(empty_qs, preconditions)
    assert empty_result["accepted"] is True
    assert empty_result["link_lint_passed"] is True
    assert empty_result["quickstart_offline_only"] is True
    assert empty_result["claims_live_collectors"] is False
    assert empty_result["live_pass"] is False
    assert empty_qs["input"]["manifest_present"] is False
    assert empty_qs["input"]["compute_opt_in"] is False
    assert empty_qs["failure_state"]["compute_participation_blocked"] is True
    assert empty_qs["observed"]["status"] == "validated_offline_not_live_pass"


def test_evaluation_is_pure_and_fixture_digest_is_unchanged() -> None:
    before_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    for case in fixture["cases"]:
        evaluate_docs_case(case, fixture["preconditions"])

    assert fixture == snapshot
    after_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert before_digest == after_digest
