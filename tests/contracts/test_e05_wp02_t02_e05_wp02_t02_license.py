"""Offline contract tests for UAD-E05-WP02-T02 (#383) and ST01 (#405).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/license.json`` against the Folding@home (Bastet
& CBang) license and dependency audit contract
(``collectors/foldingathome/license-and-dependency-audit/fah_license_audit.py``,
``docs/planning/e05/license.md``, and ``docs/architecture/three-collections.md``):
- Synthetic-only metadata, zero credentials/device telemetry, explicit
  ``live_pass=false`` and ``not_a_live_pass=true``, and three-collections
  architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``) with separate compute opt-in
- Separation of ``api_reference_only`` passive discovery from redistribution/reuse
  across ``uad-fah-passive-adapter``, ``fah-client-bastet``, ``fah-web-client``,
  ``cbang``, and ``cbang-transitive-packages``
- Archive header vs. file-level license mismatches block reuse until reviewed
  even when owner gates are approved or ``delivery_mode`` is
  ``api_reference_only``
- Unresolved/missing owner gates, unknown SPDX/archive markers, and missing
  notice obligations block binary or code reuse
- GPLv3-family licenses paired with ``GPL-2.0-only`` block combined reuse while
  out-of-process ``api_reference_only`` components do not poison reused sets
- Empty component inventory fails closed
- Separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` for every case, plus negative
  controls proving mutations clear/trigger expected gates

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "license.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-license-audit.json"
PARENT_MODULE_PATH = (
    ROOT / "collectors" / "foldingathome" / "license-and-dependency-audit" / "fah_license_audit.py"
)
PARENT_TEST_PATH = (
    ROOT / "collectors" / "foldingathome" / "license-and-dependency-audit" / "test_fah_license_audit.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "license.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

PINNED_BASTET = "7c4363ae7981ece320047e26200fc244442a91bf"
PINNED_CBANG = "8c9468c1ed451bfc6d55499879646ac34090a711"

EXPECTED_CASE_IDS = (
    "FAH-LIC-T02-001-API-REFERENCE-ONLY-ALLOWED",
    "FAH-LIC-T02-002-APPROVED-COMPATIBLE-REUSE-ALLOWED",
    "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE",
    "FAH-LIC-T02-004-MISMATCH-UNDER-API-REFERENCE-STILL-BLOCKS",
    "FAH-LIC-T02-005-UNRESOLVED-AND-MISSING-OWNER-GATE-BLOCKS",
    "FAH-LIC-T02-006-UNKNOWN-SPDX-MARKERS-BLOCK-COMPONENT-REUSE",
    "FAH-LIC-T02-007-MISSING-NOTICE-OBLIGATIONS-BLOCKS-REUSE",
    "FAH-LIC-T02-008-GPLV3-AND-GPL2-ONLY-INCOMPATIBLE-BLOCKS-REUSE",
    "FAH-LIC-T02-009-API-REF-GPL3-AND-REUSED-GPL2-ISOLATED-ALLOWED",
    "FAH-LIC-T02-010-EMPTY-COMPONENT-INVENTORY-BLOCKS",
    "FAH-LIC-T02-011-COMBINED-MISMATCH-GATE-AND-MIX-BLOCKS",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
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
        "passkey",
    }
)

PIN_CONTEXT_WORDS = ("pinned", "commit", "ref", "sha", "hash", "bastet", "cbang")
UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the T01 fah_license_audit module with sys.modules registered pre-exec."""
    mod_name = "uad_e05_wp02_t01_fah_license_audit"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None, f"cannot load {PARENT_MODULE_PATH}"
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
    manifest = copy.deepcopy(case["input_preconditions"]["manifest"])
    result = audit_mod.evaluate_fah_audit(manifest)

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    for outcome in (expected, observed):
        assert result.status == outcome["status"], case["case_id"]
        assert result.decision == outcome["decision"], case["case_id"]
        assert list(result.blocking_reasons) == outcome["blocking_reasons"], case["case_id"]
        assert result.component_count == outcome["component_count"], case["case_id"]

    return result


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
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "collectors" / "foldingathome" / "license-and-dependency-audit",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    for lineno, line in enumerate(raw.splitlines(), 1):
        if UNDASHED_HEX_RE.search(line):
            lower = line.lower()
            assert any(word in lower for word in PIN_CONTEXT_WORDS), (
                f"unexpected undashed hex string at line {lineno}: {line}"
            )

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.wp02.license.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP02-T02"
    assert fixture["issue"] == 383
    assert fixture["parent"] == {"id": "UAD-E05-WP02", "issue": 130}
    assert fixture["subtask"] == {"id": "UAD-E05-WP02-T02-ST01", "issue": 405}
    assert fixture["source"] == "foldingathome"
    assert fixture["pinned_revisions"]["bastet"] == PINNED_BASTET
    assert fixture["pinned_revisions"]["cbang"] == PINNED_CBANG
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
        assert "passkey" not in lower


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert set(pre["unknown_markers"]) == audit_mod.UNKNOWN_MARKERS
    assert set(pre["gplv3_family"]) == audit_mod.GPLV3_FAMILY
    assert pre["gpl2_only"] == audit_mod.GPL2_ONLY
    assert set(pre["unresolved_owner_gates"]) == {
        "gate_e05_bastet_redistribution",
        "gate_e05_web_client_inventory",
        "gate_e05_cbang_link_and_headers",
        "gate_e05_cbang_transitive_closure",
    }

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
        "live_fah_client_or_network_fetch",
        "live_device_or_user_telemetry",
        "archive_header_and_file_level_mismatch",
        "binary_or_code_reuse_without_owner_gate_approval",
        "unknown_spdx_or_archive_license_on_reuse",
        "missing_notice_obligations_on_reuse",
        "gplv3_family_and_gpl2_only_reuse_mix",
        "unprivileged_host_file_permissions",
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
        assert case["input_preconditions"]["compute_opt_in_granted"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid


# ------------------------------------------------------------------ acceptance replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_every_acceptance_case_matches_contract_deterministically(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    first = _assert_case_matches_audit(case)
    second = _assert_case_matches_audit(case)
    assert first == second


def test_api_reference_inventory_covers_all_five_components() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-LIC-T02-001-API-REFERENCE-ONLY-ALLOWED")
    components = case["input_preconditions"]["manifest"]["components"]
    by_id = {c["component_id"]: c for c in components}
    assert set(by_id) == {
        "uad-fah-passive-adapter",
        "fah-client-bastet",
        "fah-web-client",
        "cbang",
        "cbang-transitive-packages",
    }
    assert by_id["fah-client-bastet"]["pinned_ref"] == PINNED_BASTET
    assert by_id["cbang"]["pinned_ref"] == PINNED_CBANG
    assert by_id["uad-fah-passive-adapter"]["owner_gate_status"] == "approved"
    for unresolved_id in (
        "fah-client-bastet",
        "fah-web-client",
        "cbang",
        "cbang-transitive-packages",
    ):
        assert by_id[unresolved_id]["owner_gate_status"] == "unresolved"
        assert by_id[unresolved_id]["binary_or_code_reuse"] is False


def test_archive_header_and_file_mismatch_always_blocks_until_reviewed() -> None:
    fixture = _load_fixture()
    for cid in (
        "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE",
        "FAH-LIC-T02-004-MISMATCH-UNDER-API-REFERENCE-STILL-BLOCKS",
    ):
        case = _case_by_id(fixture, cid)
        result = _assert_case_matches_audit(case)
        assert result.status == "blocked"
        assert result.decision == "block_reuse_until_reviewed"
        assert case["failure_state"]["archive_header_file_mismatch"] is True
        assert any("archive_header_file_mismatch_blocks_reuse" in r for r in result.blocking_reasons)


@pytest.mark.parametrize("marker", sorted(audit_mod.UNKNOWN_MARKERS))
def test_every_unknown_marker_blocks_reuse_when_reused(marker: str) -> None:
    manifest = {
        "delivery_mode": "reuse",
        "components": [
            {
                "component_id": f"synthetic-unknown-{marker or 'empty'}",
                "pinned_ref": "example-pin-v1",
                "archive_header_license": marker,
                "file_level_licenses": [],
                "spdx_expression": marker,
                "usage_mode": "redistribution",
                "binary_or_code_reuse": True,
                "notice_obligations": ["Synthetic notice obligation"],
                "owner": "license_compliance_owner",
                "owner_gate_status": "approved",
            }
        ],
    }
    result = audit_mod.evaluate_fah_audit(manifest)
    assert result.status == "blocked"
    assert result.decision == "block_reuse_until_reviewed"
    assert any("unknown_license_blocks_reuse" in r for r in result.blocking_reasons)


@pytest.mark.parametrize("gpl3_license", sorted(audit_mod.GPLV3_FAMILY))
def test_every_gplv3_family_license_conflicts_with_gpl2_only_in_reuse(gpl3_license: str) -> None:
    manifest = {
        "delivery_mode": "reuse",
        "components": [
            {
                "component_id": f"synthetic-{gpl3_license}",
                "pinned_ref": PINNED_BASTET,
                "archive_header_license": gpl3_license,
                "file_level_licenses": [gpl3_license],
                "spdx_expression": gpl3_license,
                "usage_mode": "redistribution",
                "binary_or_code_reuse": True,
                "notice_obligations": ["Retain GPLv3/LGPLv3 notice"],
                "owner": "license_compliance_owner",
                "owner_gate_status": "approved",
            },
            {
                "component_id": "synthetic-gpl2-only",
                "pinned_ref": "example-gpl2-pin",
                "archive_header_license": "GPL-2.0-only",
                "file_level_licenses": ["GPL-2.0-only"],
                "spdx_expression": "GPL-2.0-only",
                "usage_mode": "redistribution",
                "binary_or_code_reuse": True,
                "notice_obligations": ["Retain GPL-2.0-only notice"],
                "owner": "license_compliance_owner",
                "owner_gate_status": "approved",
            },
        ],
    }
    result = audit_mod.evaluate_fah_audit(manifest)
    assert result.status == "blocked"
    assert result.decision == "block_reuse_until_reviewed"
    assert "incompatible_license_combination:GPLv3_family_with_GPL-2.0-only" in result.blocking_reasons


def test_t01_parent_fixture_and_doc_remain_consistent() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert t01_fixture["issue_ref"] == "UAD-E05-WP02-T01"
    assert t01_fixture["pinned_revisions"]["bastet"] == PINNED_BASTET
    assert t01_fixture["pinned_revisions"]["cbang"] == PINNED_CBANG

    pos_result = audit_mod.evaluate_fah_audit(t01_fixture["manifest"])
    assert pos_result.status == "allowed"
    assert pos_result.decision == "allow_api_reference_only"

    for neg in t01_fixture["negative_cases"]:
        neg_result = audit_mod.evaluate_fah_audit(neg["manifest"])
        assert neg_result.status == "blocked", neg["case_id"]
        assert any(neg["expected_reason"] in r for r in neg_result.blocking_reasons), neg["case_id"]

    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    assert PINNED_BASTET in doc
    assert PINNED_CBANG in doc
    assert "tests/fixtures/planning/e05/fah-license-audit.json" in doc
    for gate_id in (
        "gate_e05_bastet_redistribution",
        "gate_e05_web_client_inventory",
        "gate_e05_cbang_link_and_headers",
        "gate_e05_cbang_transitive_closure",
    ):
        assert gate_id in doc


# ------------------------------------------------------------------ negative controls


def test_negative_control_resolving_file_mismatch_unblocks_approved_reuse() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-LIC-T02-003-ARCHIVE-HEADER-FILE-MISMATCH-BLOCKS-REUSE")
    manifest = copy.deepcopy(case["input_preconditions"]["manifest"])
    manifest["components"][0]["file_level_licenses"] = ["LGPL-2.1-only"]
    result = audit_mod.evaluate_fah_audit(manifest)
    assert result.status == "allowed"
    assert result.decision == "allow_reuse"
    assert result.blocking_reasons == ()


def test_negative_control_approving_owner_gates_unblocks_reuse() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-LIC-T02-005-UNRESOLVED-AND-MISSING-OWNER-GATE-BLOCKS")
    manifest = copy.deepcopy(case["input_preconditions"]["manifest"])
    # Keep only the LGPL-2.1-only component (or approve both without GPL-2.0-only conflict).
    for comp in manifest["components"]:
        comp["owner_gate_status"] = "approved"
    result = audit_mod.evaluate_fah_audit(manifest)
    assert result.status == "allowed"
    assert result.decision == "allow_reuse"
    assert result.blocking_reasons == ()


def test_negative_control_removing_gpl2_peer_clears_incompatible_mix() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-LIC-T02-008-GPLV3-AND-GPL2-ONLY-INCOMPATIBLE-BLOCKS-REUSE")
    manifest = copy.deepcopy(case["input_preconditions"]["manifest"])
    manifest["components"] = [
        c for c in manifest["components"] if c["component_id"] != "synthetic-gpl2-only-artifact"
    ]
    result = audit_mod.evaluate_fah_audit(manifest)
    assert result.status == "allowed"
    assert result.decision == "allow_reuse"
    assert result.blocking_reasons == ()
