"""Offline contract tests for UAD-E05-WP04-T02 (#413) and ST01 (#449).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e05/cbang.json` against the CBang dependency assessment
contract (`docs/planning/e05/test_fah_cbang_assessment.py`,
`docs/planning/e05/cbang.md`, `tests/fixtures/planning/e05/fah-cbang.json`,
and `docs/architecture/three-collections.md`):
- Synthetic-only metadata, zero credentials/device telemetry, explicit
  `live_pass=false`, `not_a_live_pass=true`, `client_build_executed=false`,
  and PostgreSQL three-collection separation (`user_data`, `hardware_catalog`,
  `software_catalog`) with separate compute opt-in
- Differing CBang versions across linked/embedded components yield `no_reuse`
  while preserving all matrix evidence rows
- Unresolved dynamic link (`soname`/`DT_NEEDED`) evidence yields `no_reuse`
  while keeping the unresolved evidence row
- Embedded LGPL-2.1-only usage yields `no_reuse` (`embedded_use_requires_relinking_rights`)
- Consistent resolved dynamic linkage yields `reuse_with_relinking_obligations`
  without `api_only` (`version=null`) causing false version conflicts
- Clean-room MIT adapter boundary (`api_only` or empty matrix) yields
  `no_obligation`, whereas any boundary flag violation yields
  `block_reuse_until_reviewed`
- No-build invariant (`op_log <= NO_BUILD_OPS`), determinism, and negative
  controls confirming each blocking rule fires on its specific condition

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "cbang.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-cbang.json"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e05" / "test_fah_cbang_assessment.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "cbang.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "CBANG-T02-001-CLEAN-ROOM-API-ONLY-NO-OBLIGATION",
    "CBANG-T02-002-CONSISTENT-RESOLVED-LINKED-WITH-RELINKING-OBLIGATIONS",
    "CBANG-T02-003-DIFFERING-LINKED-VERSIONS-NO-REUSE",
    "CBANG-T02-004-UNRESOLVED-DYNAMIC-LINK-EVIDENCE-NO-REUSE",
    "CBANG-T02-005-EMBEDDED-USE-REQUIRES-RELINKING-RIGHTS-NO-REUSE",
    "CBANG-T02-006-COMBINED-MATRIX-DIFFERING-UNRESOLVED-AND-EMBEDDED",
    "CBANG-T02-007-BOUNDARY-VIOLATION-LINKED-CBANG-BLOCKS-REUSE",
    "CBANG-T02-008-BOUNDARY-VIOLATION-EMBEDDED-AND-VENDORED-BLOCKS-REUSE",
    "CBANG-T02-009-UNVERIFIED-ABI-AND-NULL-VERSION-UNRESOLVED-LINK",
    "CBANG-T02-010-EMPTY-MATRIX-CLEAN-ROOM-NO-OBLIGATION",
)

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
        "host_cpid",
        "gui_rpc_auth",
        "passkey",
        "donor",
    }
)

PIN_CONTEXT_KEYS = ("pinned_revision", "ref")
UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the T01 CBang assessment module with sys.modules registered pre-exec."""
    mod_name = "uad_e05_wp04_t01_fah_cbang_assessment"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None, f"cannot load {PARENT_MODULE_PATH}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cbang_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _walk_strings_and_keys(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_strings_and_keys(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_strings_and_keys(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_case_matches_assessment(case: dict[str, Any]) -> Any:
    assessment_input = copy.deepcopy(case["input_preconditions"]["assessment_input"])
    result = cbang_mod.assess(assessment_input)

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    matrix = assessment_input["matrix"]

    assert result.recommendation == expected["recommendation"], case["case_id"]
    assert list(result.reasons) == expected["reasons"], case["case_id"]
    assert list(result.op_log) == expected["op_log"], case["case_id"]
    assert set(result.op_log) <= cbang_mod.NO_BUILD_OPS, case["case_id"]
    assert not any("build" in op or "compile" in op or "link_" in op for op in result.op_log)

    assert observed["recommendation"] == expected["recommendation"], case["case_id"]
    assert observed["reasons"] == expected["reasons"], case["case_id"]
    assert observed["op_log"] == expected["op_log"], case["case_id"]
    assert observed["matrix_row_count"] == expected["matrix_row_count"], case["case_id"]

    assert len(matrix) == expected["matrix_row_count"], case["case_id"]
    linked_rows = [row for row in matrix if row["usage"] in ("linked", "embedded")]
    assert len(linked_rows) == expected["linked_or_embedded_count"], case["case_id"]
    assert sorted({row["version"] for row in linked_rows if row.get("version")}) == (
        expected["distinct_linked_versions"]
    ), case["case_id"]
    assert [row["component_id"] for row in linked_rows if row.get("link_evidence") == "unresolved"] == (
        expected["unresolved_component_ids"]
    ), case["case_id"]
    assert [row["component_id"] for row in matrix if row["usage"] == "embedded"] == (
        expected["embedded_component_ids"]
    ), case["case_id"]
    assert [row["component_id"] for row in matrix if row["usage"] == "api_only"] == (
        expected["api_only_component_ids"]
    ), case["case_id"]

    return result


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern

    # Every undashed 32/40/64-hex string must appear in a pinned revision/ref/url context.
    for lineno, line in enumerate(raw.splitlines(), 1):
        if UNDASHED_HEX_RE.search(line):
            assert (
                any(ctx in line for ctx in PIN_CONTEXT_KEYS)
                or "github.com/CauldronDevelopmentLLC/cbang/tree/" in line
            ), f"unexpected undashed hex string at line {lineno}: {line}"

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.wp04.cbang.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP04-T02"
    assert fixture["issue"] == 413
    assert fixture["parent"] == {"id": "UAD-E05-WP04", "issue": 132}
    assert fixture["subtask"] == {"id": "UAD-E05-WP04-T02-ST01", "issue": 449}
    assert fixture["source"] == "foldingathome"
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["client_build_executed"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    upstreams = fixture["pinned_upstreams"]
    assert upstreams["bastet"]["pinned_revision"] == cbang_mod.BASTET_PIN
    assert upstreams["bastet"]["license_spdx"] == "GPL-3.0-only"
    assert upstreams["cbang"]["pinned_revision"] == cbang_mod.CBANG_PIN
    assert upstreams["cbang"]["license_spdx"] == "LGPL-2.1-only"

    keys, strings = _walk_strings_and_keys(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower
        assert "gui_rpc_auth" not in lower


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["client_build_allowed"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert set(pre["allowed_no_build_ops"]) == cbang_mod.NO_BUILD_OPS
    assert pre["adapter_license"] == "MIT"
    assert pre["cbang_license_spdx"] == "LGPL-2.1-only"

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["dependency_evidence_schema"] == "software_catalog"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_client_build_or_compile",
        "live_bastet_websocket_or_device_telemetry",
        "unprivileged_binary_inspection_or_missing_dt_needed",
        "differing_cbang_component_versions",
        "embedded_or_static_cbang_without_relinking_rights",
        "uad_boundary_linkage_or_vendored_source",
        "compute_participation_without_separate_opt_in",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_all_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert tuple(case_ids) == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"
    assert {case["classification"] for case in cases} == {"positive", "negative", "boundary"}

    required_keys = {
        "case_id",
        "classification",
        "description",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        cid = case["case_id"]
        assert required_keys <= set(case.keys()), cid
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["input_preconditions"]["client_build_executed"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["client_build_triggered"] is False, cid
        assert case["failure_state"]["evidence_assessment_blocked"] is False, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["client_build_executed"] is False, cid


# ------------------------------------------------------------------ acceptance replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_every_acceptance_case_matches_contract_deterministically(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    first = _assert_case_matches_assessment(case)
    second = _assert_case_matches_assessment(case)
    assert first == second


def test_differing_cbang_versions_yield_no_reuse_with_evidence_preserved() -> None:
    fixture = _load_fixture()
    for cid in (
        "CBANG-T02-003-DIFFERING-LINKED-VERSIONS-NO-REUSE",
        "CBANG-T02-006-COMBINED-MATRIX-DIFFERING-UNRESOLVED-AND-EMBEDDED",
    ):
        case = _case_by_id(fixture, cid)
        result = _assert_case_matches_assessment(case)
        assert result.recommendation == "no_reuse"
        assert "differing_cbang_versions" in result.reasons
        assert len(case["input_preconditions"]["assessment_input"]["matrix"]) == (
            case["expected_outcome"]["matrix_row_count"]
        )
        assert case["failure_state"]["reuse_blocked"] is True
        assert case["failure_state"]["evidence_assessment_blocked"] is False


def test_unresolved_dynamic_link_evidence_yields_no_reuse_with_row_preserved() -> None:
    fixture = _load_fixture()
    for cid in (
        "CBANG-T02-004-UNRESOLVED-DYNAMIC-LINK-EVIDENCE-NO-REUSE",
        "CBANG-T02-006-COMBINED-MATRIX-DIFFERING-UNRESOLVED-AND-EMBEDDED",
        "CBANG-T02-009-UNVERIFIED-ABI-AND-NULL-VERSION-UNRESOLVED-LINK",
    ):
        case = _case_by_id(fixture, cid)
        result = _assert_case_matches_assessment(case)
        assert result.recommendation == "no_reuse"
        assert "unresolved_dynamic_link_evidence" in result.reasons
        unresolved_rows = [
            row
            for row in case["input_preconditions"]["assessment_input"]["matrix"]
            if row.get("link_evidence") == "unresolved"
        ]
        assert unresolved_rows, cid
        assert case["failure_state"]["reuse_blocked"] is True
        assert case["failure_state"]["evidence_assessment_blocked"] is False


@pytest.mark.parametrize("flag", ("linked_cbang", "embedded_cbang", "vendored_source"))
def test_every_uad_boundary_flag_blocks_reuse_until_reviewed(flag: str) -> None:
    fixture = _load_fixture()
    base = copy.deepcopy(
        _case_by_id(fixture, "CBANG-T02-001-CLEAN-ROOM-API-ONLY-NO-OBLIGATION")[
            "input_preconditions"
        ]["assessment_input"]
    )
    base["uad_boundary"][flag] = True
    result = cbang_mod.assess(base)
    assert result.recommendation == "block_reuse_until_reviewed"
    assert result.reasons == ("boundary_violation",)
    assert set(result.op_log) <= cbang_mod.NO_BUILD_OPS


def test_unverified_abi_and_version_remain_explicit_without_fabrication() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "CBANG-T02-009-UNVERIFIED-ABI-AND-NULL-VERSION-UNRESOLVED-LINK")
    rows = {
        row["component_id"]: row
        for row in case["input_preconditions"]["assessment_input"]["matrix"]
    }
    unverified = rows["cbang-synthetic-unverified"]
    assert unverified["version"] is None
    assert unverified["abi"] == "unknown"
    assert unverified["link_evidence"] == "unresolved"
    result = _assert_case_matches_assessment(case)
    assert result.recommendation == "no_reuse"
    assert result.reasons == ("unresolved_dynamic_link_evidence",)


def test_t01_parent_fixture_and_doc_remain_consistent() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    result = cbang_mod.assess(t01_fixture)
    assert result.recommendation == "no_reuse"
    assert set(result.reasons) == {
        "differing_cbang_versions",
        "embedded_use_requires_relinking_rights",
        "unresolved_dynamic_link_evidence",
    }
    assert set(result.op_log) <= cbang_mod.NO_BUILD_OPS

    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/fah-cbang.json" in doc
    for phrase in (
        "no_reuse",
        "reuse_with_relinking_obligations",
        "block_reuse_until_reviewed",
        "LGPL-2.1-only",
    ):
        assert phrase in doc, phrase


# ------------------------------------------------------------------ negative controls


def test_negative_control_repinning_differing_versions_clears_version_reason() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "CBANG-T02-003-DIFFERING-LINKED-VERSIONS-NO-REUSE")
    assessment_input = copy.deepcopy(case["input_preconditions"]["assessment_input"])
    for row in assessment_input["matrix"]:
        row["version"] = "1.8.0"
    result = cbang_mod.assess(assessment_input)
    assert "differing_cbang_versions" not in result.reasons
    assert result.recommendation == "reuse_with_relinking_obligations"


def test_negative_control_resolving_link_evidence_clears_unresolved_reason() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "CBANG-T02-004-UNRESOLVED-DYNAMIC-LINK-EVIDENCE-NO-REUSE")
    assessment_input = copy.deepcopy(case["input_preconditions"]["assessment_input"])
    for row in assessment_input["matrix"]:
        row["link_evidence"] = "resolved"
    result = cbang_mod.assess(assessment_input)
    assert "unresolved_dynamic_link_evidence" not in result.reasons
    assert result.recommendation == "reuse_with_relinking_obligations"


def test_negative_control_clearing_boundary_flag_restores_no_obligation() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "CBANG-T02-007-BOUNDARY-VIOLATION-LINKED-CBANG-BLOCKS-REUSE")
    assessment_input = copy.deepcopy(case["input_preconditions"]["assessment_input"])
    assessment_input["uad_boundary"]["linked_cbang"] = False
    result = cbang_mod.assess(assessment_input)
    assert "boundary_violation" not in result.reasons
    assert result.recommendation == "no_obligation"
