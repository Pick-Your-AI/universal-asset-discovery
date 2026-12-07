"""Offline contract tests for UAD-E01-WP13-T02 (#222) and UAD-E01-WP13-T02-ST01 (#261).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/compatibility.json` against the E01 platform
compatibility matrix contract (`docs/planning/e01/compatibility.md` and parent
module `docs/planning/e01/test_e01_specify_platform_compatibility_matrix_inputs_exp.py`):
- Independent `support`, `access`, and `license` capability columns
- Every claimed `supported` or `partial` cell links a pinned upstream contract
  or repository synthetic fixture with exact `(source, version, os_arch,
  collection_context)` scope (zero inherited parity)
- Explicit `untested` cells with named owners and `open_owner_gate` status
  (zero empty cells) and explicit `unsupported` cells with `closed_unsupported`
- Deterministic refusals for missing/unpinned evidence, inherited parity across
  OS/arch/version/context/source, missing owners, empty cells, collapsed
  column domains, compute/mutation contexts, unit identifier leaks, and
  duplicate matrix keys
- PostgreSQL three-collections boundary (`user_data`, `hardware_catalog`,
  `software_catalog`), source payload lineage, explicit unverified fields, and
  separate compute opt-in gating
- Separate `preconditions`, `input`, `expected`, `failure_state`, and `observed`
  sections per case with `live_pass=False`, zero telemetry, and zero secrets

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

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "compatibility.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "compatibility.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PARENT_TEST_PATH = (
    ROOT / "docs" / "planning" / "e01" / "test_e01_specify_platform_compatibility_matrix_inputs_exp.py"
)
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP13-T02.md"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)
FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
    }
)


def _load_parent_module() -> Any:
    """Load the parent WP13-T01 module with sys.modules registered pre-exec."""
    mod_name = "e01_wp13_t01_compatibility"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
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


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key))
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PARENT_TEST_PATH,
        WORK_ITEM_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "compatibility.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP13-T02"
    assert fixture["issue"] == 222
    assert fixture["parent"] == {"id": "UAD-E01-WP13", "issue": 70}
    assert fixture["subtask"] == {"id": "UAD-E01-WP13-T02-ST01", "issue": 261}
    assert fixture["t01_contract"] == {
        "id": "UAD-E01-WP13-T01",
        "issue": 221,
        "doc": "docs/planning/e01/compatibility.md",
        "module": "docs/planning/e01/test_e01_specify_platform_compatibility_matrix_inputs_exp.py",
    }
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["assessment_mode"] == "passive_read_only"
    assert pre["inherited_parity_allowed"] is False
    assert pre["empty_cells_allowed"] is False
    assert pre["supported_claims_require_pinned_evidence"] is True
    assert pre["supported_collections"] == ["user_data", "hardware_catalog", "software_catalog"]

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    vocab = fixture["independent_vocabularies"]
    assert set(vocab["support"]) == t01.VALID_SUPPORT
    assert set(vocab["access"]) == t01.VALID_ACCESS
    assert set(vocab["license"]) == t01.VALID_LICENSE_STATES
    assert set(vocab["gate_status"]) == t01.VALID_GATE_STATUS
    assert set(vocab["owners"]) == t01.VALID_OWNERS
    assert not (set(vocab["support"]) & set(vocab["access"]))
    assert not (set(vocab["support"]) & set(vocab["license"]))
    assert not (set(vocab["access"]) & set(vocab["license"]))

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not re.search(r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", raw_text, re.IGNORECASE)

    # Unit telemetry keys never appear as actual fixture fields anywhere.
    dict_keys = _collect_keys(fixture)
    assert dict_keys.isdisjoint(FORBIDDEN_TELEMETRY_KEYS), dict_keys & FORBIDDEN_TELEMETRY_KEYS


# ------------------------------------------------------------------ pinned refs & matrix sync


def test_pinned_evidence_refs_exist_and_cover_published_matrix_supported_cells() -> None:
    fixture = _load_fixture()
    pinned_refs = fixture["pinned_evidence_refs"]
    assert len(pinned_refs) >= 10
    for ref_id, rel_path in pinned_refs.items():
        assert not rel_path.startswith("http"), (ref_id, rel_path)
        resolved = (ROOT / rel_path).resolve()
        assert resolved.is_file(), f"missing pinned reference {ref_id}: {rel_path}"
        assert str(resolved).startswith(str(ROOT)), ref_id

    rows = t01._parse_matrix()
    claimed = [row for row in rows if row.support in {"supported", "partial"}]
    assert claimed
    for row in claimed:
        links = t01._extract_md_links(row.evidence_ref)
        assert links, row.row_id
        for link in links:
            assert not link.startswith("http"), (row.row_id, link)
            resolved = t01._resolve_repo_path(link)
            assert resolved.is_file(), (row.row_id, link)
            assert str(resolved).startswith(str(ROOT)), row.row_id

    untested = [row for row in rows if row.support == "untested"]
    assert untested
    for row in untested:
        assert row.owner in t01.VALID_OWNERS, row.row_id
        assert row.gate_status == "open_owner_gate", row.row_id


# ------------------------------------------------------------------ case structure & ST01


def test_every_case_records_preconditions_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) >= 15
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"

    kinds = {case["kind"] for case in cases}
    assert kinds == ALLOWED_KINDS

    for case in cases:
        cid = case["case_id"]
        assert case["kind"] in ALLOWED_KINDS, cid
        assert isinstance(case["description"], str) and case["description"].strip(), cid
        for section in ("preconditions", "input", "expected", "failure_state", "observed"):
            assert isinstance(case[section], dict) and case[section], (cid, section)
        assert case["preconditions"]["live_operations_allowed"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["mutation_applied"] is False, cid
        assert case["observed"]["live_pass"] is False, cid
        assert case["observed"]["actions_executed"] == [], cid
        assert case["observed"]["telemetry_present"] is False, cid
        assert case["observed"]["credentials_present"] is False, cid


# ------------------------------------------------------------------ positive & boundary replay


def test_positive_single_entries_replay_through_t01_contract() -> None:
    fixture = _load_fixture()
    for case_id in (
        "COMPAT-001-SUPPORTED-PINNED-EVIDENCE",
        "COMPAT-002-SUPPORTED-REQUIRES-ROOT-OPEN-GATE",
        "COMPAT-003-PARTIAL-IOS-SCOPED-USER",
        "COMPAT-004-UNTESTED-EXPLICIT-OWNER-UNKNOWN-LICENSE",
    ):
        case = _case_by_id(fixture, case_id)
        result = t01.evaluate_matrix_entry(case["input"]["entry"])
        assert result == case["expected"], case_id
        for key, value in case["expected"].items():
            assert case["observed"][key] == value, (case_id, key)
        assert case["failure_state"]["rejected"] is False, case_id


def test_positive_multi_source_combine_preserves_independent_dimensions_and_no_parity() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "COMPAT-006-MULTI-SOURCE-COMBINE-NO-INHERITED-PARITY")
    entries = case["input"]["entries"]
    result = t01.combine_matrix_entries(entries)
    assert result["disposition"] == case["expected"]["disposition"] == "accepted"
    rows = result["rows"]
    assert len(rows) == case["expected"]["row_count"] == 7
    assert [row["gate_status"] for row in rows] == case["expected"]["gate_statuses"]
    assert case["observed"]["row_count"] == len(rows)
    assert case["observed"]["gate_statuses"] == case["expected"]["gate_statuses"]

    # Independent access/license dimensions across supported rows and no x86-64->arm64 parity.
    assert rows[0]["support"] == "supported" and rows[1]["support"] == "untested"
    assert len({row["access"] for row in rows}) >= 4
    assert len({row["license"] for row in rows}) >= 3


def test_boundary_unsupported_platform_records_closed_gate_and_not_live_pass() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "COMPAT-005-UNSUPPORTED-EXPLICIT-CLOSED-GATE")
    result = t01.evaluate_matrix_entry(case["input"]["entry"])
    assert result == case["expected"]
    assert result["support"] == "unsupported"
    assert result["access"] == "denied_or_excluded"
    assert result["gate_status"] == "closed_unsupported"
    assert case["failure_state"]["unsupported_explicit"] is True
    assert case["observed"]["live_pass"] is False


# ------------------------------------------------------------------ negative refusal cases


def test_negative_missing_or_unpinned_evidence_refused() -> None:
    fixture = _load_fixture()

    missing_ev = _case_by_id(fixture, "COMPAT-007-REFUSE-SUPPORTED-WITHOUT-EVIDENCE")
    res_missing = t01.evaluate_matrix_entry(missing_ev["input"]["entry"])
    assert res_missing == missing_ev["expected"]
    assert res_missing["reason"] == missing_ev["failure_state"]["reason"]
    assert missing_ev["observed"]["disposition"] == "refused"
    assert missing_ev["observed"]["reason"] == res_missing["reason"]

    unpinned_ev = _case_by_id(fixture, "COMPAT-008-REFUSE-PARTIAL-WITH-EXTERNAL-OR-MISSING-REF")
    for variant in unpinned_ev["input"]["variants"]:
        res_unpinned = t01.evaluate_matrix_entry(variant["entry"])
        assert res_unpinned == unpinned_ev["expected"], variant["variant_id"]
        assert res_unpinned["reason"] == unpinned_ev["failure_state"]["reason"]


def test_negative_inherited_parity_across_arch_version_context_and_family_refused() -> None:
    fixture = _load_fixture()

    arch_case = _case_by_id(fixture, "COMPAT-009-REFUSE-INHERITED-PARITY-OS-ARCH")
    res_arch = t01.evaluate_matrix_entry(arch_case["input"]["entry"])
    assert res_arch == arch_case["expected"]
    assert arch_case["failure_state"]["inherited_parity_rejected"] is True
    assert arch_case["observed"]["reason"] == "inherited_parity_forbidden"

    ver_ctx_case = _case_by_id(fixture, "COMPAT-010-REFUSE-INHERITED-PARITY-VERSION-AND-CONTEXT")
    for variant in ver_ctx_case["input"]["variants"]:
        res_vc = t01.evaluate_matrix_entry(variant["entry"])
        assert res_vc == ver_ctx_case["expected"], variant["variant_id"]

    family_case = _case_by_id(fixture, "COMPAT-011-REFUSE-INHERITED-PARITY-SOURCE-FAMILY")
    res_fam = t01.evaluate_matrix_entry(family_case["input"]["entry"])
    assert res_fam == family_case["expected"]


def test_negative_empty_cell_missing_owner_and_collapsed_columns_refused() -> None:
    fixture = _load_fixture()

    missing_owner = _case_by_id(fixture, "COMPAT-012-REFUSE-UNTESTED-WITHOUT-OWNER")
    assert t01.evaluate_matrix_entry(missing_owner["input"]["entry"]) == missing_owner["expected"]

    empty_unknown = _case_by_id(fixture, "COMPAT-013-REFUSE-EMPTY-CELL-AND-UNKNOWN-OWNER")
    for variant in empty_unknown["input"]["variants"]:
        res = t01.evaluate_matrix_entry(variant["entry"])
        assert res["disposition"] == "refused"
        assert res["reason"] == variant["expected_reason"]
        assert res["reason"] == empty_unknown["expected"]["reasons_by_variant"][variant["variant_id"]]

    collapsed = _case_by_id(fixture, "COMPAT-014-REFUSE-COLLAPSED-COLUMNS")
    for variant in collapsed["input"]["variants"]:
        res = t01.evaluate_matrix_entry(variant["entry"])
        assert res == collapsed["expected"], variant["variant_id"]


def test_negative_passive_boundary_unit_leak_and_duplicate_key_refused() -> None:
    fixture = _load_fixture()

    passive_case = _case_by_id(fixture, "COMPAT-015-REFUSE-PASSIVE-BOUNDARY-COMPUTE-CONTEXT")
    for variant in passive_case["input"]["variants"]:
        res = t01.evaluate_matrix_entry(variant["entry"])
        assert res == passive_case["expected"], variant["variant_id"]

    leak_case = _case_by_id(fixture, "COMPAT-016-REFUSE-UNIT-DATA-LEAK")
    placeholder = leak_case["input"]["synthetic_placeholder_value"]
    assert "synthetic" in placeholder and "placeholder" in placeholder
    assert set(leak_case["input"]["forbidden_unit_keys"]) == t01.FORBIDDEN_UNIT_KEYS
    for unit_key in leak_case["input"]["forbidden_unit_keys"]:
        entry = copy.deepcopy(leak_case["input"]["base_entry"])
        entry[unit_key] = placeholder
        res = t01.evaluate_matrix_entry(entry)
        assert res == leak_case["expected"], unit_key

    dup_case = _case_by_id(fixture, "COMPAT-017-REFUSE-DUPLICATE-MATRIX-KEY")
    res_dup = t01.combine_matrix_entries(dup_case["input"]["entries"])
    assert res_dup == dup_case["expected"]


# ------------------------------------------------------------------ architectural & mobile boundaries


def test_boundary_three_collections_compute_opt_in_and_mobile_legacy_limits() -> None:
    fixture = _load_fixture()

    three_col = _case_by_id(fixture, "COMPAT-018-THREE-COLLECTIONS-AND-OPT-IN-BOUNDARY")
    inp = three_col["input"]
    assert inp["unit_observation_schema"] == "user_data"
    assert inp["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert inp["source_payload_lineage_preserved"] is True
    assert inp["unverified_fields_explicit"] is True
    assert inp["unit_keys_in_catalog"] == []
    assert inp["compute_opt_in"] is False
    assert three_col["expected"] == {
        "unit_records_target": "user_data",
        "catalog_unit_keys_count": 0,
        "passive_workload_starts": 0,
        "lineage_preserved": True,
        "unverified_fields_explicit": True,
    }
    assert three_col["failure_state"]["compute_opt_in_blocked"] is True
    assert three_col["observed"]["live_pass"] is False

    mobile_legacy = _case_by_id(fixture, "COMPAT-019-UNSUPPORTED-MOBILE-AND-LEGACY-BOUNDARY")
    combined = t01.combine_matrix_entries(mobile_legacy["input"]["entries"])
    assert combined["disposition"] == "accepted"
    rows = combined["rows"]
    assert [r["support"] for r in rows] == mobile_legacy["expected"]["supports"]
    assert [r["gate_status"] for r in rows] == mobile_legacy["expected"]["gate_statuses"]
    assert rows[2]["access"] == "sandbox_only"
    assert rows[3]["access"] == "requires_mdm"
    assert mobile_legacy["observed"]["live_pass"] is False


def test_no_network_imports_in_this_suite() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for forbidden in ("socket", "urllib", "requests", "http.client"):
                assert forbidden not in stripped, stripped
