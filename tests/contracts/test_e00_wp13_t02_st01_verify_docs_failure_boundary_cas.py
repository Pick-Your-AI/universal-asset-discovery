"""Offline negative and boundary contract replay tests for UAD-E00-WP13-T02-ST01 (#205).

Replays every negative and boundary documentation case in
``tests/fixtures/planning/e00/docs.json`` against the real parent T01 contract
module (``docs/planning/e00/test_e00_docs.py``), parent contract doc
(``docs/planning/e00/docs.md``), and parent T02 contract suite
(``tests/contracts/test_e00_wp13_t02_docs.py``).

Verifies:
- Unique ``sys.modules`` registration (``uad_e00_wp13_t02_st01_*``) prior to
  ``exec_module`` and absence of ``tests/contracts/__init__.py``.
- Separate recording and parity of ``input`` / ``preconditions``, ``expected``,
  ``failure_state``, and ``observed`` outcomes without mutating ``expected``.
- Explicit non-live synthetic posture (``synthetic_only=True``,
  ``live_pass=False``) with unsupported platforms and permissions identified
  explicitly rather than reported as a live pass.
- Link lint over ``docs/planning/e00/docs.md`` and synthetic failure cases
  (missing relative targets and path traversal escaping repository root).
- Quickstart inspection from empty config confirming zero network writes and
  zero client execution, and rejecting all forbidden Quickstart tokens,
  live-collector claims, missing sections/phases, and secret markers.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "docs.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "docs.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_docs.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e00_wp13_t02_docs.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e00_wp13_t02_st01_parent_t01_docs"
T02_SYS_MODULE_KEY = "uad_e00_wp13_t02_st01_parent_t02_docs"

POSITIVE_CASE_IDS = (
    "DOCS-01-POS-ACTUAL-DOCS-INDEX-AND-QUICKSTART",
    "DOCS-02-POS-SYNTHETIC-COMPLETE-INDEX",
)

NEGATIVE_CASE_IDS = (
    "DOCS-03-NEG-BROKEN-RELATIVE-LINK",
    "DOCS-04-NEG-LINK-ESCAPES-REPO-ROOT",
    "DOCS-05-NEG-QUICKSTART-NETWORK-WRITE",
    "DOCS-06-NEG-QUICKSTART-CLIENT-EXECUTION",
    "DOCS-07-NEG-LIVE-COLLECTOR-CLAIM-REJECTED",
    "DOCS-08-NEG-MISSING-SECTION-AND-PHASE",
    "DOCS-09-NEG-SECRET-MARKER-IN-DOCS",
)

BOUNDARY_CASE_IDS = (
    "DOCS-10-BND-UNSUPPORTED-PLATFORM-AND-PERMISSION",
    "DOCS-11-BND-EMPTY-CONFIG-QUICKSTART-READ-ONLY-BOUNDARY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS

_FORBIDDEN_KEY_MATERIAL_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
)

_FORBIDDEN_TELEMETRY_KEYS = frozenset(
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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo module under a unique uad_e00_wp13_t02_st01_* key before exec_module."""
    assert module_key.startswith("uad_e00_wp13_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _valid_synthetic_markdown(
    *,
    index_links: str = "- [README](../../../README.md)",
    phases_text: str = "Phase 1, Phase 2, Phase 3, Phase 4",
    support_section: str = "## 4. Support matrix\n\nNo live collectors exist yet; no live collector is shipped.\n",
    snippets_text: str = "Local read-only snippet.\n",
    quickstart_text: str = "Run offline checks only.\n",
) -> str:
    return (
        "# Synthetic Docs Probe\n\n"
        f"## 2. Documentation index\n\n{index_links}\n\n"
        f"## 3. Delivery phases\n\n{phases_text}\n\n"
        f"{support_section}\n"
        f"## 5. Snippets\n\n{snippets_text}\n"
        "## 6. Owner escalation path\n\nFollow ownership.md.\n\n"
        f"## 7. Quickstart (from empty config)\n\n{quickstart_text}\n"
        "## 8. Verification\n\nOffline.\n"
    )


def _replay_docs_case_offline(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one case offline with network and subprocess blocked, separating outcomes."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        replayed = PARENT_T02.evaluate_docs_case(
            copy.deepcopy(case), copy.deepcopy(fixture["preconditions"])
        )

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(replayed["live_pass"]),
        "input": copy.deepcopy(case["input"]),
        "preconditions": copy.deepcopy(fixture["preconditions"]),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed_observed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e00_wp13_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e00_wp13_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "FORBIDDEN_QUICKSTART_TOKENS",
        "test_doc_has_required_sections",
        "test_doc_links_four_delivery_phases",
        "test_link_lint_all_links_resolve",
        "test_quickstart_has_no_network_writes_or_client_execution",
        "test_doc_does_not_claim_live_collectors",
        "test_doc_commits_no_secrets",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in ("evaluate_docs_case", "ALLOWED_READ_ONLY_PERMISSIONS"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs" / "planning" / "e00",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_collection_isolation_and_secret_hygiene() -> None:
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
    assert isolation == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
        "preserve_source_payload_lineage": True,
        "unverified_fields_explicit": True,
        "separate_compute_opt_in_required": True,
    }
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["network_writes_allowed"] is False
    assert pre["client_execution_allowed"] is False
    assert pre["live_operations_allowed"] is False
    assert pre["empty_config_start"] is True
    assert pre["validator_mode"] == "read_only"
    assert pre["supported_platforms"] == ["linux", "macos", "windows"]
    assert pre["allowed_support_statuses"] == ["planned"]
    assert tuple(pre["forbidden_quickstart_tokens"]) == PARENT_T01.FORBIDDEN_QUICKSTART_TOKENS
    assert pre["unsupported_operations"] == [
        "network_write",
        "live_collector_execution",
        "live_host_probe",
        "credential_storage",
    ]

    for pattern in _FORBIDDEN_KEY_MATERIAL_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), found_keys & _FORBIDDEN_TELEMETRY_KEYS


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(POSITIVE_CASE_IDS) | set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)

    neg_and_boundary_order = tuple(
        case["case_id"]
        for case in fixture["cases"]
        if case["kind"] in {"negative", "boundary"}
    )
    assert neg_and_boundary_order == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert isinstance(case["input"], dict) and case["input"], case_id
        assert isinstance(case["expected"], dict) and case["expected"], case_id
        assert isinstance(case["failure_state"], dict) and case["failure_state"], case_id
        assert isinstance(case["observed"], dict) and case["observed"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["input"]["empty_config"] is True, case_id
        assert case["expected"]["live_pass"] is False, case_id
        assert case["expected"]["network_writes_executed"] == 0, case_id
        assert case["expected"]["client_executions"] == 0, case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert case["observed"]["live_operations_executed"] == 0, case_id
        assert case["observed"]["network_writes_executed"] == 0, case_id
        assert case["observed"]["client_executions"] == 0, case_id
        assert case["failure_state"]["live_execution_blocked"] is True, case_id
        if case["kind"] == "negative":
            assert case["expected"]["accepted"] is False, case_id
            assert case["observed"]["accepted"] is False, case_id
            assert case["observed"]["status"] == "rejected", case_id
            assert case["failure_state"]["rejected"] is True, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _replay_docs_case_offline(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed_observed"]

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["replayed_observed"]["live_pass"] = True
    observed_probe["fixture_observed"]["accepted"] = not expected["accepted"]
    assert record["expected"] == case["expected"]

    assert replayed["accepted"] == expected["accepted"] == fixture_observed["accepted"]
    assert replayed["errors"] == expected["errors"] == fixture_observed["errors"]
    assert replayed["network_writes_executed"] == 0
    assert replayed["client_executions"] == 0
    assert replayed["live_operations_executed"] == 0
    assert replayed["live_pass"] is False
    assert record["failure_state"]["rejected"] is (not replayed["accepted"])

    for bool_field in ("link_lint_passed", "quickstart_offline_only", "claims_live_collectors"):
        if bool_field in expected:
            assert (
                replayed[bool_field] == expected[bool_field] == fixture_observed[bool_field]
            ), (case_id, bool_field)

    for list_field in (
        "broken_links",
        "forbidden_tokens_found",
        "missing_sections",
        "missing_phases",
        "secret_markers_found",
    ):
        if list_field in expected:
            assert replayed[list_field] == expected[list_field], (case_id, list_field)


# ------------------------------------------------------------------ targeted contract replays


def test_link_lint_and_repo_docs_inspection_from_empty_config() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    # Real repo contract docs/planning/e00/docs.md passes T01 offline checks.
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        PARENT_T01.test_doc_has_required_sections()
        PARENT_T01.test_doc_links_four_delivery_phases()
        PARENT_T01.test_link_lint_all_links_resolve()
        PARENT_T01.test_quickstart_has_no_network_writes_or_client_execution()
        PARENT_T01.test_doc_does_not_claim_live_collectors()
        PARENT_T01.test_doc_commits_no_secrets()

    # DOCS-03: broken relative link inside repo root.
    rec_broken = _replay_docs_case_offline(fixture, cases["DOCS-03-NEG-BROKEN-RELATIVE-LINK"])
    assert rec_broken["observed"]["replayed_observed"]["accepted"] is False
    assert rec_broken["observed"]["replayed_observed"]["link_lint_passed"] is False
    assert rec_broken["observed"]["replayed_observed"]["broken_links"] == [
        "nonexistent-synthetic-target.md"
    ]
    assert rec_broken["observed"]["replayed_observed"]["outside_links"] == []
    assert rec_broken["failure_state"]["failed_targets"] == ["nonexistent-synthetic-target.md"]

    # DOCS-04: relative path traversal escaping repo root.
    rec_escape = _replay_docs_case_offline(fixture, cases["DOCS-04-NEG-LINK-ESCAPES-REPO-ROOT"])
    assert rec_escape["observed"]["replayed_observed"]["accepted"] is False
    assert rec_escape["observed"]["replayed_observed"]["link_lint_passed"] is False
    assert rec_escape["observed"]["replayed_observed"]["outside_links"] == [
        "../../../../../../etc/synthetic-outside-placeholder"
    ]
    assert rec_escape["observed"]["replayed_observed"]["broken_links"] == []
    assert rec_escape["failure_state"]["failed_targets"] == [
        "../../../../../../etc/synthetic-outside-placeholder"
    ]

    # Boundary probe: external https/anchor links are skipped while valid local anchor passes.
    probe_case = {
        "case_id": "SYNTH-PROBE-LINKS",
        "kind": "boundary",
        "input": {
            "source_mode": "inline_synthetic_markdown",
            "doc_rel_dir": "docs/planning/e00",
            "empty_config": True,
            "markdown": _valid_synthetic_markdown(
                index_links=(
                    "- [Local With Fragment](ownership.md#1-purpose)\n"
                    "- [Anchor Only](#3-delivery-phases)\n"
                    "- [Remote Ref](https://example.invalid/docs)\n"
                )
            ),
        },
    }
    probe_res = PARENT_T02.evaluate_docs_case(probe_case, fixture["preconditions"])
    assert probe_res["accepted"] is True
    assert probe_res["link_lint_passed"] is True
    assert probe_res["live_pass"] is False


def test_quickstart_forbidden_tokens_live_claims_and_secret_markers_matrix() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    cases = _cases_by_id(fixture)

    # Replay DOCS-05..DOCS-09 explicitly.
    for case_id, expected_error in (
        ("DOCS-05-NEG-QUICKSTART-NETWORK-WRITE", "forbidden_quickstart_token"),
        ("DOCS-06-NEG-QUICKSTART-CLIENT-EXECUTION", "forbidden_quickstart_token"),
        ("DOCS-07-NEG-LIVE-COLLECTOR-CLAIM-REJECTED", "live_collector_claim_not_allowed"),
        ("DOCS-08-NEG-MISSING-SECTION-AND-PHASE", "missing_required_section"),
        ("DOCS-09-NEG-SECRET-MARKER-IN-DOCS", "secret_marker_detected"),
    ):
        rec = _replay_docs_case_offline(fixture, cases[case_id])
        replayed = rec["observed"]["replayed_observed"]
        assert replayed["accepted"] is False
        assert expected_error in replayed["errors"], case_id
        assert replayed["live_pass"] is False

    # Every forbidden Quickstart token in T01 must fail offline Quickstart inspection.
    for token in PARENT_T01.FORBIDDEN_QUICKSTART_TOKENS:
        probe_case = {
            "case_id": f"SYNTH-PROBE-QS-{token}",
            "kind": "negative",
            "input": {
                "source_mode": "inline_synthetic_markdown",
                "doc_rel_dir": "docs/planning/e00",
                "empty_config": True,
                "markdown": _valid_synthetic_markdown(
                    quickstart_text=f"1. Do not run {token.upper()} in quickstart.\n"
                ),
            },
        }
        res = PARENT_T02.evaluate_docs_case(probe_case, pre)
        assert res["accepted"] is False, token
        assert res["quickstart_offline_only"] is False, token
        assert "forbidden_quickstart_token" in res["errors"], token
        assert token in res["forbidden_tokens_found"], token
        assert res["network_writes_executed"] == 0
        assert res["client_executions"] == 0
        assert res["live_pass"] is False

    # Every forbidden secret marker must be rejected.
    for marker in pre["forbidden_secret_markers"]:
        probe_case = {
            "case_id": f"SYNTH-PROBE-SECRET-{marker}",
            "kind": "negative",
            "input": {
                "source_mode": "inline_synthetic_markdown",
                "doc_rel_dir": "docs/planning/e00",
                "empty_config": True,
                "markdown": _valid_synthetic_markdown(
                    snippets_text=f"synthetic-nonsecret-example {marker} placeholder\n"
                ),
            },
        }
        res = PARENT_T02.evaluate_docs_case(probe_case, pre)
        assert res["accepted"] is False, marker
        assert "secret_marker_detected" in res["errors"], marker
        assert marker in res["secret_markers_found"], marker
        assert res["live_pass"] is False

    # Any non-"planned" support status must be rejected even with disclaimer text present.
    for bad_status in ("live", "beta", "ga", "supported"):
        probe_case = {
            "case_id": f"SYNTH-PROBE-STATUS-{bad_status}",
            "kind": "negative",
            "input": {
                "source_mode": "inline_synthetic_markdown",
                "doc_rel_dir": "docs/planning/e00",
                "empty_config": True,
                "markdown": _valid_synthetic_markdown(),
                "support_matrix_statuses": {"linux": bad_status, "macos": "planned"},
            },
        }
        res = PARENT_T02.evaluate_docs_case(probe_case, pre)
        assert res["accepted"] is False, bad_status
        assert res["claims_live_collectors"] is True, bad_status
        assert res["errors"] == ["live_collector_claim_not_allowed"], bad_status
        assert res["live_pass"] is False


def test_unsupported_platforms_permissions_and_empty_config_not_live_pass() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    cases = _cases_by_id(fixture)

    # DOCS-10: unsupported platform & permission explicitly refused, not a live pass.
    rec_10 = _replay_docs_case_offline(
        fixture, cases["DOCS-10-BND-UNSUPPORTED-PLATFORM-AND-PERMISSION"]
    )
    rep_10 = rec_10["observed"]["replayed_observed"]
    obs_10 = rec_10["observed"]["fixture_observed"]
    assert rec_10["synthetic_only"] is True
    assert rec_10["live_pass"] is False
    assert rep_10["accepted"] is False
    assert rep_10["errors"] == ["unsupported_platform", "unsupported_permission"]
    assert obs_10["status"] == "blocked_not_a_live_pass"
    assert obs_10["live_pass"] is False
    assert rec_10["failure_state"]["unsupported_platforms"] == ["freebsd"]
    assert rec_10["failure_state"]["unsupported_permissions"] == ["live_collector_execution"]

    # DOCS-11: empty-config Quickstart read-only boundary passes offline lint, not live pass.
    rec_11 = _replay_docs_case_offline(
        fixture, cases["DOCS-11-BND-EMPTY-CONFIG-QUICKSTART-READ-ONLY-BOUNDARY"]
    )
    rep_11 = rec_11["observed"]["replayed_observed"]
    obs_11 = rec_11["observed"]["fixture_observed"]
    assert rec_11["input"]["empty_config"] is True
    assert rec_11["input"]["manifest_present"] is False
    assert rec_11["input"]["network_access"] == "disabled"
    assert rec_11["input"]["client_execution"] == "disabled"
    assert rec_11["input"]["live_operations_allowed"] is False
    assert rec_11["input"]["compute_opt_in"] is False
    assert rep_11["accepted"] is True
    assert rep_11["link_lint_passed"] is True
    assert rep_11["quickstart_offline_only"] is True
    assert rep_11["claims_live_collectors"] is False
    assert rep_11["live_pass"] is False
    assert obs_11["status"] == "validated_offline_not_live_pass"
    assert obs_11["compute_opt_in"] is False
    assert rec_11["failure_state"]["compute_participation_blocked"] is True

    # Probe every unsupported operation as a requested permission & unsupported platforms.
    for platform in ("freebsd", "openbsd", "solaris"):
        for permission in pre["unsupported_operations"]:
            probe_case = {
                "case_id": f"SYNTH-BND-{platform}-{permission}",
                "kind": "boundary",
                "input": {
                    "source_mode": "repo_file",
                    "doc_path": "docs/planning/e00/docs.md",
                    "empty_config": True,
                    "platform": platform,
                    "requested_permission": permission,
                },
            }
            res = PARENT_T02.evaluate_docs_case(probe_case, pre)
            assert res["accepted"] is False
            assert res["errors"] == ["unsupported_platform", "unsupported_permission"]
            assert res["live_pass"] is False
            assert res["network_writes_executed"] == 0
            assert res["client_executions"] == 0


def test_replay_is_pure_deterministic_and_fixture_digest_unchanged() -> None:
    fixture_before_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    doc_before_digest = hashlib.sha256(PARENT_T01_DOC_PATH.read_bytes()).hexdigest()

    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    by_id = _cases_by_id(fixture)

    first = [
        _replay_docs_case_offline(fixture, by_id[cid])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        _replay_docs_case_offline(fixture, by_id[cid])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]

    assert first == second
    assert fixture == snapshot
    assert hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest() == fixture_before_digest
    assert hashlib.sha256(PARENT_T01_DOC_PATH.read_bytes()).hexdigest() == doc_before_digest
