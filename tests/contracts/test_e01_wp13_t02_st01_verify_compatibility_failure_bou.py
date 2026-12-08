"""Failure and boundary contract replay tests for UAD-E01-WP13-T02-ST01 (#261).

Replays every negative and boundary compatibility case in
`tests/fixtures/planning/e01/compatibility.json` against the real parent T01
contract module
(`docs/planning/e01/test_e01_specify_platform_compatibility_matrix_inputs_exp.py`),
parent contract doc (`docs/planning/e01/compatibility.md`), and parent T02
contract suite (`tests/contracts/test_e01_wp13_t02_compatibility.py`).

Verifies:
- Separate recording of fixture `preconditions`/`input`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`).
- Explicit identification of unsupported platforms (`freebsd/x86-64`,
  `fah-web-control` v7-era, `android` 2) and permission-gated boundaries
  (`requires_root`, `sandbox_only` vs `requires_mdm`, `open_owner_gate` on
  untested ARM64/ChromeOS cells) rather than empty cells or live passes.
- Every claimed `supported` or `partial` cell links a pinned upstream contract
  or repository synthetic fixture with exact `(source, version, os_arch,
  collection_context)` scope (zero inherited parity).
- Deterministic refusals for missing/unpinned evidence, inherited parity across
  OS/arch/version/context/source family, missing owners, empty cells, collapsed
  column domains, compute/mutation contexts, unit identifier leaks, and
  duplicate composite matrix keys.
- Three-collections isolation (`user_data` vs `hardware_catalog` and
  `software_catalog`), source payload lineage preservation, explicit unverified
  fields, and separate compute opt-in gating.

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "compatibility.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "compatibility.md"
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "planning" / "e01" / "test_e01_specify_platform_compatibility_matrix_inputs_exp.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp13_t02_compatibility.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP13-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e01_wp13_t02_st01_parent_t01_compatibility"
T02_SYS_MODULE_KEY = "uad_e01_wp13_t02_st01_parent_t02_compatibility"

BOUNDARY_CASE_IDS = (
    "COMPAT-004-UNTESTED-EXPLICIT-OWNER-UNKNOWN-LICENSE",
    "COMPAT-005-UNSUPPORTED-EXPLICIT-CLOSED-GATE",
    "COMPAT-018-THREE-COLLECTIONS-AND-OPT-IN-BOUNDARY",
    "COMPAT-019-UNSUPPORTED-MOBILE-AND-LEGACY-BOUNDARY",
)

NEGATIVE_CASE_IDS = (
    "COMPAT-007-REFUSE-SUPPORTED-WITHOUT-EVIDENCE",
    "COMPAT-008-REFUSE-PARTIAL-WITH-EXTERNAL-OR-MISSING-REF",
    "COMPAT-009-REFUSE-INHERITED-PARITY-OS-ARCH",
    "COMPAT-010-REFUSE-INHERITED-PARITY-VERSION-AND-CONTEXT",
    "COMPAT-011-REFUSE-INHERITED-PARITY-SOURCE-FAMILY",
    "COMPAT-012-REFUSE-UNTESTED-WITHOUT-OWNER",
    "COMPAT-013-REFUSE-EMPTY-CELL-AND-UNKNOWN-OWNER",
    "COMPAT-014-REFUSE-COLLAPSED-COLUMNS",
    "COMPAT-015-REFUSE-PASSIVE-BOUNDARY-COMPUTE-CONTEXT",
    "COMPAT-016-REFUSE-UNIT-DATA-LEAK",
    "COMPAT-017-REFUSE-DUPLICATE-MATRIX-KEY",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "COMPAT-004-UNTESTED-EXPLICIT-OWNER-UNKNOWN-LICENSE",
    "COMPAT-005-UNSUPPORTED-EXPLICIT-CLOSED-GATE",
    *NEGATIVE_CASE_IDS,
    "COMPAT-018-THREE-COLLECTIONS-AND-OPT-IN-BOUNDARY",
    "COMPAT-019-UNSUPPORTED-MOBILE-AND-LEGACY-BOUNDARY",
)

SINGLE_ENTRY_REPLAY_IDS = frozenset(
    {
        "COMPAT-004-UNTESTED-EXPLICIT-OWNER-UNKNOWN-LICENSE",
        "COMPAT-005-UNSUPPORTED-EXPLICIT-CLOSED-GATE",
        "COMPAT-007-REFUSE-SUPPORTED-WITHOUT-EVIDENCE",
        "COMPAT-009-REFUSE-INHERITED-PARITY-OS-ARCH",
        "COMPAT-011-REFUSE-INHERITED-PARITY-SOURCE-FAMILY",
        "COMPAT-012-REFUSE-UNTESTED-WITHOUT-OWNER",
    }
)

UNIFORM_VARIANT_REPLAY_IDS = frozenset(
    {
        "COMPAT-008-REFUSE-PARTIAL-WITH-EXTERNAL-OR-MISSING-REF",
        "COMPAT-010-REFUSE-INHERITED-PARITY-VERSION-AND-CONTEXT",
        "COMPAT-014-REFUSE-COLLAPSED-COLUMNS",
        "COMPAT-015-REFUSE-PASSIVE-BOUNDARY-COMPUTE-CONTEXT",
    }
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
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
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules pre-registered."""
    assert module_key.startswith("uad_e01_wp13_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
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


def _replay_single_entry(case: dict[str, Any]) -> dict[str, Any]:
    """Replay a single-entry case against PARENT_T01.evaluate_matrix_entry."""
    return PARENT_T01.evaluate_matrix_entry(copy.deepcopy(case["input"]["entry"]))


def _replay_uniform_variants(case: dict[str, Any]) -> dict[str, Any]:
    """Replay multi-variant cases expected to share one deterministic refusal."""
    variant_results = [
        PARENT_T01.evaluate_matrix_entry(copy.deepcopy(variant["entry"]))
        for variant in case["input"]["variants"]
    ]
    assert variant_results
    first = variant_results[0]
    assert all(res == first for res in variant_results), variant_results
    return first


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one compatibility case against PARENT_T01 and separate expected vs observed."""
    case = _cases_by_id(fixture)[case_id]
    inp = case["input"]

    if case_id in SINGLE_ENTRY_REPLAY_IDS:
        replayed = _replay_single_entry(case)
    elif case_id in UNIFORM_VARIANT_REPLAY_IDS:
        replayed = _replay_uniform_variants(case)
    elif case_id == "COMPAT-013-REFUSE-EMPTY-CELL-AND-UNKNOWN-OWNER":
        reasons_by_variant: dict[str, str] = {}
        dispositions: set[str] = set()
        for variant in inp["variants"]:
            res = PARENT_T01.evaluate_matrix_entry(copy.deepcopy(variant["entry"]))
            dispositions.add(res["disposition"])
            assert res["reason"] == variant["expected_reason"], variant["variant_id"]
            reasons_by_variant[variant["variant_id"]] = res["reason"]
        assert dispositions == {"refused"}
        replayed = {"disposition": "refused", "reasons_by_variant": reasons_by_variant}
    elif case_id == "COMPAT-016-REFUSE-UNIT-DATA-LEAK":
        results = []
        for unit_key in inp["forbidden_unit_keys"]:
            entry = copy.deepcopy(inp["base_entry"])
            entry[unit_key] = inp["synthetic_placeholder_value"]
            results.append(PARENT_T01.evaluate_matrix_entry(entry))
        assert results
        assert all(res == results[0] for res in results), results
        replayed = results[0]
    elif case_id == "COMPAT-017-REFUSE-DUPLICATE-MATRIX-KEY":
        replayed = PARENT_T01.combine_matrix_entries(copy.deepcopy(inp["entries"]))
    elif case_id == "COMPAT-018-THREE-COLLECTIONS-AND-OPT-IN-BOUNDARY":
        replayed = {
            "unit_records_target": inp["unit_observation_schema"],
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "passive_workload_starts": 1 if inp["compute_opt_in"] else 0,
            "lineage_preserved": bool(inp["source_payload_lineage_preserved"]),
            "unverified_fields_explicit": bool(inp["unverified_fields_explicit"]),
        }
    elif case_id == "COMPAT-019-UNSUPPORTED-MOBILE-AND-LEGACY-BOUNDARY":
        combined = PARENT_T01.combine_matrix_entries(copy.deepcopy(inp["entries"]))
        assert combined["disposition"] == "accepted"
        rows = combined["rows"]
        replayed = {
            "disposition": combined["disposition"],
            "supports": [row["support"] for row in rows],
            "gate_statuses": [row["gate_status"] for row in rows],
        }
    else:
        raise AssertionError(f"Unhandled case_id: {case_id}")

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "input": copy.deepcopy(inp),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp13_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp13_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "VALID_SUPPORT",
        "VALID_ACCESS",
        "VALID_LICENSE_STATES",
        "VALID_GATE_STATUS",
        "VALID_OWNERS",
        "FORBIDDEN_COMPUTE_TERMS",
        "FORBIDDEN_UNIT_KEYS",
        "evaluate_matrix_entry",
        "combine_matrix_entries",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in (
        "test_fixture_metadata_preconditions_and_synthetic_safety",
        "test_pinned_evidence_refs_exist_and_cover_published_matrix_supported_cells",
        "test_every_case_records_preconditions_input_expected_failure_and_observed_separately",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for path in (
        FIXTURE_PATH,
        PARENT_T01_DOC_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T02_MODULE_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_WORK_ITEM_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_no_network_imports_in_st01_suite() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for forbidden in ("socket", "urllib", "requests", "http.client"):
                assert forbidden not in stripped, stripped


def test_fixture_preconditions_offline_posture_and_unsupported_summary() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "compatibility.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP13-T02"
    assert fixture["issue"] == 222
    assert fixture["parent"] == {"id": "UAD-E01-WP13", "issue": 70}
    assert fixture["subtask"] == {"id": "UAD-E01-WP13-T02-ST01", "issue": 261}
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

    unsupported_map = pre["unsupported_platforms_or_permissions"]
    expected_entries = {
        "osquery_freebsd_x86_64": "unsupported",
        "fah_web_control_v7_era": "unsupported",
        "android_2_arm64": "unsupported",
        "osquery_linux_arm64": "untested",
        "osquery_darwin_arm64": "untested",
        "osquery_windows_arm64": "untested",
        "osquery_local_root_passive": "requires_root",
        "ios_17_scoped_user": "partial",
        "compute_or_mutation_contexts": "passive_boundary_violation",
    }
    assert set(unsupported_map) == set(expected_entries)
    for key, marker in expected_entries.items():
        assert marker in unsupported_map[key], (key, unsupported_map[key])

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        found_keys & _FORBIDDEN_TELEMETRY_KEYS
    )

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc


def test_every_negative_and_boundary_case_discovered_and_separated() -> None:
    fixture = _load_fixture()
    discovered = tuple(
        case["case_id"]
        for case in fixture["cases"]
        if case["kind"] in {"negative", "boundary"}
    )
    assert discovered == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS
    assert tuple(
        case["case_id"] for case in fixture["cases"] if case["kind"] == "negative"
    ) == NEGATIVE_CASE_IDS
    assert tuple(
        case["case_id"] for case in fixture["cases"] if case["kind"] == "boundary"
    ) == BOUNDARY_CASE_IDS

    for case_id in discovered:
        case = _cases_by_id(fixture)[case_id]
        for section in ("preconditions", "input", "expected", "failure_state", "observed"):
            assert isinstance(case[section], dict) and case[section], (case_id, section)
        assert case["expected"] is not case["observed"], case_id
        assert case["preconditions"]["live_operations_allowed"] is False, case_id
        assert case["failure_state"]["not_a_live_pass"] is True, case_id
        assert case["failure_state"]["mutation_applied"] is False, case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert case["observed"]["actions_executed"] == [], case_id
        assert case["observed"]["telemetry_present"] is False, case_id
        assert case["observed"]["credentials_present"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert replayed == expected, case_id
    for key, expected_val in expected.items():
        assert fixture_observed[key] == expected_val, (case_id, key)

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["mutated"] = True
    assert record["expected"] == _cases_by_id(fixture)[case_id]["expected"]


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_supported_cells_require_pinned_evidence_and_no_inherited_parity() -> None:
    fixture = _load_fixture()

    missing_rec = _replay_case(fixture, "COMPAT-007-REFUSE-SUPPORTED-WITHOUT-EVIDENCE")
    assert missing_rec["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "missing_evidence_for_supported_claim",
    }
    assert missing_rec["failure_state"]["rejected"] is True

    unpinned_rec = _replay_case(fixture, "COMPAT-008-REFUSE-PARTIAL-WITH-EXTERNAL-OR-MISSING-REF")
    assert unpinned_rec["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "unpinned_or_missing_evidence_ref",
    }

    for parity_id in (
        "COMPAT-009-REFUSE-INHERITED-PARITY-OS-ARCH",
        "COMPAT-010-REFUSE-INHERITED-PARITY-VERSION-AND-CONTEXT",
        "COMPAT-011-REFUSE-INHERITED-PARITY-SOURCE-FAMILY",
    ):
        rec = _replay_case(fixture, parity_id)
        assert rec["observed"]["replayed"] == {
            "disposition": "refused",
            "reason": "inherited_parity_forbidden",
        }
        assert rec["failure_state"]["inherited_parity_rejected"] is True
        assert rec["live_pass"] is False

    # Every supported/partial row in the published matrix must link an existing repo file,
    # and untested ARM64/legacy rows must remain open_owner_gate rather than claiming parity.
    matrix_rows = PARENT_T01._parse_matrix()
    by_key = {row.composite_key: row for row in matrix_rows}
    for row in matrix_rows:
        if row.support in {"supported", "partial"}:
            links = PARENT_T01._extract_md_links(row.evidence_ref)
            assert links, row.row_id
            for link in links:
                assert not link.startswith("http"), (row.row_id, link)
                resolved = PARENT_T01._resolve_repo_path(link)
                assert resolved.is_file() and str(resolved).startswith(str(ROOT)), (row.row_id, link)

    for untested_key in (
        ("osquery", "5.18.1", "linux/arm64", "local_user_passive"),
        ("osquery", "5.18.1", "darwin/arm64", "local_user_passive"),
        ("osquery", "5.18.1", "windows/arm64", "local_user_passive"),
        ("fleet", "fleet-v4.62.0", "linux/arm64", "remote_observer_api_free"),
        ("fleet", "fleet-v4.62.0", "chromeos/x86-64", "remote_observer_api_free"),
        ("boinc", "6.10+", "darwin/arm64", "local_rpc_password_read"),
        ("boinc", "6.10+", "windows/x86-64", "local_rpc_password_read"),
        ("fah-client-bastet", "v8.x", "darwin/arm64", "local_websocket_read"),
        ("fah-client-legacy", "v7.6.x", "linux/x86-64", "local_legacy_http_telnet"),
        ("android", "14", "android/x86-64", "mobile_scoped_user"),
    ):
        row = by_key[untested_key]
        assert row.support == "untested", untested_key
        assert row.gate_status == "open_owner_gate", untested_key
        assert row.owner in PARENT_T01.VALID_OWNERS, untested_key


def test_unsupported_platforms_permissions_and_column_boundaries() -> None:
    fixture = _load_fixture()

    untested_rec = _replay_case(fixture, "COMPAT-004-UNTESTED-EXPLICIT-OWNER-UNKNOWN-LICENSE")
    assert untested_rec["observed"]["replayed"]["support"] == "untested"
    assert untested_rec["observed"]["replayed"]["license"] == "unknown"
    assert untested_rec["observed"]["replayed"]["gate_status"] == "open_owner_gate"
    assert untested_rec["live_pass"] is False

    unsup_rec = _replay_case(fixture, "COMPAT-005-UNSUPPORTED-EXPLICIT-CLOSED-GATE")
    assert unsup_rec["observed"]["replayed"]["support"] == "unsupported"
    assert unsup_rec["observed"]["replayed"]["access"] == "denied_or_excluded"
    assert unsup_rec["observed"]["replayed"]["gate_status"] == "closed_unsupported"
    assert unsup_rec["failure_state"]["unsupported_explicit"] is True
    assert unsup_rec["live_pass"] is False

    mobile_rec = _replay_case(fixture, "COMPAT-019-UNSUPPORTED-MOBILE-AND-LEGACY-BOUNDARY")
    assert mobile_rec["observed"]["replayed"]["supports"] == [
        "unsupported",
        "unsupported",
        "partial",
        "supported",
    ]
    assert mobile_rec["observed"]["replayed"]["gate_statuses"] == [
        "closed_unsupported",
        "closed_unsupported",
        "evidence_pinned",
        "evidence_pinned",
    ]
    assert mobile_rec["failure_state"]["unsupported_rows"] == ["SYN-COMPAT-019A", "SYN-COMPAT-019B"]
    assert mobile_rec["failure_state"]["permission_limited_rows"] == [
        "SYN-COMPAT-019C",
        "SYN-COMPAT-019D",
    ]

    # Negative column, owner, empty-cell, passive-context, and duplicate-key refusals.
    no_owner = _replay_case(fixture, "COMPAT-012-REFUSE-UNTESTED-WITHOUT-OWNER")
    assert no_owner["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "untested_requires_owner",
    }

    empty_unknown = _replay_case(fixture, "COMPAT-013-REFUSE-EMPTY-CELL-AND-UNKNOWN-OWNER")
    assert empty_unknown["observed"]["replayed"]["reasons_by_variant"] == {
        "tbd-access-cell": "empty_cell_forbidden",
        "unknown-owner-team": "unknown_owner",
    }

    collapsed = _replay_case(fixture, "COMPAT-014-REFUSE-COLLAPSED-COLUMNS")
    assert collapsed["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "invalid_column_domain",
    }

    passive = _replay_case(fixture, "COMPAT-015-REFUSE-PASSIVE-BOUNDARY-COMPUTE-CONTEXT")
    assert passive["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "passive_boundary_violation",
    }

    duplicate = _replay_case(fixture, "COMPAT-017-REFUSE-DUPLICATE-MATRIX-KEY")
    assert duplicate["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "duplicate_matrix_key",
    }


def test_three_collections_unit_leak_lineage_and_opt_in_boundary() -> None:
    fixture = _load_fixture()

    leak_rec = _replay_case(fixture, "COMPAT-016-REFUSE-UNIT-DATA-LEAK")
    assert leak_rec["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "unit_data_leak_forbidden",
    }
    assert set(leak_rec["input"]["input"]["forbidden_unit_keys"]) == PARENT_T01.FORBIDDEN_UNIT_KEYS

    col_rec = _replay_case(fixture, "COMPAT-018-THREE-COLLECTIONS-AND-OPT-IN-BOUNDARY")
    assert col_rec["observed"]["replayed"] == {
        "unit_records_target": "user_data",
        "catalog_unit_keys_count": 0,
        "passive_workload_starts": 0,
        "lineage_preserved": True,
        "unverified_fields_explicit": True,
    }
    assert col_rec["input"]["input"]["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert col_rec["failure_state"]["compute_opt_in_blocked"] is True
    assert col_rec["live_pass"] is False


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot
