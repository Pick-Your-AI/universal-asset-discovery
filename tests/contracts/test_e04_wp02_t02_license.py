"""Offline contract tests for UAD-E04-WP02-T02 (#351) and ST01 (#389).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e04/license.json` against the BOINC license and
dependency audit contract (`collectors/boinc/license-and-dependency-audit/boinc_license_audit.py`
and `docs/planning/e04/license.md`):
- Synthetic-only metadata, zero credentials/device telemetry, explicit
  `live_pass=false` and `not_a_live_pass=true`, and three-collections
  architectural constraints (`user_data`, `hardware_catalog`, `software_catalog`)
- Clean-room out-of-process API access and documentation rights without
  attaching copyleft obligations to the MIT adapter
- Unknown notices (`NOASSERTION`, `NONE`, `""`, `None`) hard-block
  redistribution while still producing per-component evidence assessment rows
- Contradictory shipped notices (`GPL-2.0-only` paired with `GPL-3.0-*` or
  `LGPL-3.0-*`) hard-block redistribution while still producing evidence rows
- Copyleft redistribution blocked pending the three named owner gates, and
  allowed once all gates are approved
- Excluded components and out-of-process `api_access` boundaries do not
  falsely poison shipped-set contradiction checks
- Negative controls verifying weakened invariants are caught

Standard library only (Python 3.12+); 100% offline, synthetic data only.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "license.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "boinc-license-audit.json"
PARENT_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "license-and-dependency-audit" / "boinc_license_audit.py"
)
PARENT_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "license-and-dependency-audit" / "test_boinc_license_audit.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "license.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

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
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
        "host_cpid",
        "gui_rpc_auth",
    }
)

PIN_CONTEXT_KEYS = ("pinned_revision", "ref")
UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the T01 boinc_license_audit module with sys.modules registered pre-exec."""
    mod_name = "uad_e04_wp02_t01_boinc_license_audit"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


audit_mod = _load_parent_module()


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


def _assert_case_matches_audit(case: dict[str, Any]) -> Any:
    audit_input = copy.deepcopy(case["input_preconditions"]["audit_input"])
    audit_mod.check_fixture_metadata(audit_input)
    verdict = audit_mod.audit(audit_input)

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    # Evidence-only assessment rows are always produced for non-excluded components.
    assert len(verdict.rows) == expected["row_count"]
    assert observed["row_count"] == expected["row_count"]
    assert expected["evidence_only_assessment_produced"] is True
    assert observed["evidence_only_assessment_produced"] is True

    for outcome in (expected, observed):
        assert verdict.redistribution == outcome["redistribution"], case["case_id"]
        assert list(verdict.reasons) == outcome["reasons"], case["case_id"]

    rows_by_id = {row.component_id: row for row in verdict.rows}
    assert set(rows_by_id.keys()) == set(expected["rows"].keys()), case["case_id"]

    for comp_id, exp_row in expected["rows"].items():
        row = rows_by_id[comp_id]
        assert row.license_spdx == exp_row["license_spdx"], (case["case_id"], comp_id)
        assert row.usage_class == exp_row["usage_class"], (case["case_id"], comp_id)
        assert row.rights == exp_row["rights"], (case["case_id"], comp_id)
        assert row.obligation == exp_row["obligation"], (case["case_id"], comp_id)
        assert row.component_verdict == exp_row["component_verdict"], (case["case_id"], comp_id)
        assert row.reason == exp_row["reason"], (case["case_id"], comp_id)
        assert row.evidence and "checked_date" in row.evidence, (case["case_id"], comp_id)

    return verdict


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "collectors" / "boinc" / "license-and-dependency-audit",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern

    # Every undashed 40-hex hash in the fixture must appear in a pinned revision/ref context.
    for lineno, line in enumerate(raw.splitlines(), 1):
        if UNDASHED_HEX_RE.search(line):
            assert any(ctx in line for ctx in PIN_CONTEXT_KEYS) or "github.com/BOINC/boinc/tree/" in line, (
                f"unexpected undashed hex string at line {lineno}: {line}"
            )

    fixture = _load_fixture()
    audit_mod.check_fixture_metadata(fixture)
    assert fixture["fixture_id"] == "uad.e04.wp02.license.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP02-T02"
    assert fixture["issue"] == 351
    assert fixture["parent"] == {"id": "UAD-E04-WP02", "issue": 113}
    assert fixture["subtask"] == {"id": "UAD-E04-WP02-T02-ST01", "issue": 389}
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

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
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert tuple(pre["required_owner_gates"]) == audit_mod.REDISTRIBUTION_GATES
    assert set(pre["unknown_notice_values"]) == audit_mod.UNKNOWN_NOTICES
    assert {tuple(pair) for pair in pre["contradictory_license_pairs"]} == audit_mod.CONTRADICTORY_PAIRS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["license_evidence_schema"] == "software_catalog"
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
        "live_boinc_daemon_or_network_fetch",
        "live_device_or_user_telemetry",
        "redistributing_copyleft_without_owner_gates",
        "unknown_or_contradictory_spdx_notices",
        "unprivileged_host_file_permissions",
        "compute_participation_without_separate_opt_in",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_all_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) == 12
    case_ids = [case["case_id"] for case in cases]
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
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["evidence_assessment_blocked"] is False, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid


# ------------------------------------------------------------------ acceptance replay


@pytest.mark.parametrize(
    "case_id",
    [
        "LIC-T02-001-CLEAN-ROOM-API-AND-DOCS-ALLOWED",
        "LIC-T02-002-PERMISSIVE-SHIPPED-AND-APPROVED-GATES-ALLOWED",
        "LIC-T02-003-UNKNOWN-NOASSERTION-BLOCKS-REDISTRIBUTION-NOT-EVIDENCE",
        "LIC-T02-004-UNKNOWN-NONE-EMPTY-AND-NULL-NOTICES-BLOCK",
        "LIC-T02-005-CONTRADICTORY-GPL2-GPL3-BLOCKS-REDISTRIBUTION",
        "LIC-T02-006-CONTRADICTORY-GPL2-LGPL3-BLOCKS-REDISTRIBUTION",
        "LIC-T02-007-COPYLEFT-SHIPPED-PENDING-GATES-BLOCKED",
        "LIC-T02-008-NON-CLEAN-ROOM-BOUNDARY-BLOCKED",
        "LIC-T02-009-EXCLUDED-COMPONENTS-SKIPPED-BY-MIXING-AND-VERDICT",
        "LIC-T02-010-API-ACCESS-GPL2-AND-SHIPPED-GPL3-NOT-CONTRADICTORY",
        "LIC-T02-011-UNCLASSIFIED-LICENSE-AND-UNKNOWN-USAGE-BLOCKED",
        "LIC-T02-012-COMBINED-UNKNOWN-AND-CONTRADICTORY-BLOCKS-WITH-EVIDENCE",
    ],
)
def test_every_acceptance_case_matches_contract_deterministically(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    first = _assert_case_matches_audit(case)
    second = _assert_case_matches_audit(case)
    assert first == second


def test_unknown_notice_blocks_redistribution_not_evidence_only_assessment() -> None:
    fixture = _load_fixture()
    for cid in (
        "LIC-T02-003-UNKNOWN-NOASSERTION-BLOCKS-REDISTRIBUTION-NOT-EVIDENCE",
        "LIC-T02-004-UNKNOWN-NONE-EMPTY-AND-NULL-NOTICES-BLOCK",
    ):
        case = _case_by_id(fixture, cid)
        verdict = _assert_case_matches_audit(case)
        assert verdict.redistribution == "blocked"
        assert "unknown_notice_blocks_redistribution" in verdict.reasons
        assert len(verdict.rows) == len(case["input_preconditions"]["audit_input"]["components"])
        assert case["failure_state"]["redistribution_blocked"] is True
        assert case["failure_state"]["evidence_assessment_blocked"] is False


def test_contradictory_notices_block_redistribution_not_evidence_only_assessment() -> None:
    fixture = _load_fixture()
    for pair in sorted(audit_mod.CONTRADICTORY_PAIRS):
        synthetic_input = {
            "source": "boinc",
            "repository": audit_mod.BOINC_REPOSITORY,
            "pinned_revision": audit_mod.PINNED_REVISION,
            "checked_date": "2026-12-06",
            "synthetic_only": True,
            "contains_real_pii_or_serials": False,
            "uad_boundary": {
                "adapter_license": "MIT",
                "copied_source": False,
                "linked_libraries": [],
                "bundled_binaries": [],
            },
            "gates": [
                {"gate_id": gate, "status": "approved"}
                for gate in audit_mod.REDISTRIBUTION_GATES
            ],
            "components": [
                {
                    "component_id": f"synthetic-left-{pair[0]}",
                    "license_spdx": pair[0],
                    "usage_class": "bundled_binary",
                    "excluded": False,
                    "evidence": {"source_url": "https://example.invalid/left", "checked_date": "2026-12-06"},
                },
                {
                    "component_id": f"synthetic-right-{pair[1]}",
                    "license_spdx": pair[1],
                    "usage_class": "redistribution",
                    "excluded": False,
                    "evidence": {"source_url": "https://example.invalid/right", "checked_date": "2026-12-06"},
                },
            ],
        }
        verdict = audit_mod.audit(synthetic_input)
        assert verdict.redistribution == "blocked", pair
        assert "contradictory_notices_block_redistribution" in verdict.reasons, pair
        # Both rows are still emitted (evidence-only assessment is never suppressed).
        assert len(verdict.rows) == 2, pair
        assert all(row.component_verdict == "allowed" for row in verdict.rows), pair


def test_excluded_components_never_enter_rows_or_contradiction_check() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "LIC-T02-009-EXCLUDED-COMPONENTS-SKIPPED-BY-MIXING-AND-VERDICT")
    verdict = _assert_case_matches_audit(case)
    row_ids = {row.component_id for row in verdict.rows}
    for excluded_id in case["expected_outcome"]["excluded_component_ids"]:
        assert excluded_id not in row_ids


def test_t01_parent_fixture_and_doc_remain_consistent() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    audit_mod.check_fixture_metadata(t01_fixture)
    verdict = audit_mod.audit(t01_fixture)
    assert verdict.redistribution == "blocked"
    assert {
        "component_blocked",
        "contradictory_notices_block_redistribution",
        "unknown_notice_blocks_redistribution",
    } <= set(verdict.reasons)

    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e04/boinc-license-audit.json" in doc
    for gate_id in audit_mod.REDISTRIBUTION_GATES:
        assert gate_id in doc


# ------------------------------------------------------------------ negative controls


def test_negative_control_weakened_unknown_notice_set_fails_detection() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "LIC-T02-003-UNKNOWN-NOASSERTION-BLOCKS-REDISTRIBUTION-NOT-EVIDENCE")
    audit_input = copy.deepcopy(case["input_preconditions"]["audit_input"])
    # Mutate NOASSERTION to MIT: positive control proves NOASSERTION specifically triggered the block.
    for comp in audit_input["components"]:
        if comp["component_id"] == "synthetic-unknown-noassertion":
            comp["license_spdx"] = "MIT"
    verdict = audit_mod.audit(audit_input)
    assert verdict.redistribution == "allowed"
    assert "unknown_notice_blocks_redistribution" not in verdict.reasons


def test_negative_control_removing_contradictory_component_clears_block() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "LIC-T02-005-CONTRADICTORY-GPL2-GPL3-BLOCKS-REDISTRIBUTION")
    audit_input = copy.deepcopy(case["input_preconditions"]["audit_input"])
    audit_input["components"] = [
        comp for comp in audit_input["components"] if comp["component_id"] != "synthetic-shipped-gpl2"
    ]
    verdict = audit_mod.audit(audit_input)
    assert verdict.redistribution == "allowed"
    assert "contradictory_notices_block_redistribution" not in verdict.reasons
