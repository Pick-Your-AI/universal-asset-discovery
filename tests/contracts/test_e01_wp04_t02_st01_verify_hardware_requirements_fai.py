"""Negative and boundary contract replay tests for UAD-E01-WP04-T02-ST01 (#209).

Replays every negative and boundary hardware-requirements case in
`tests/fixtures/planning/e01/hardware-requirements.json` against the real parent
T01 contract module (`docs/planning/e01/test_e01_hardware_requirements.py`) and
parent T02 contract suite
(`tests/contracts/test_e01_wp04_t02_hardware_requirements.py`).

Verifies:
- Separate recording of fixture inputs (`preconditions`, `record`),
  `expected`, `failure_state`, and `observed` outcomes.
- Explicit offline/synthetic posture (`synthetic_only=True`,
  `synthetic_replay_only=True`, `live_pass=False`) with unsupported platforms
  and missing permissions identified explicitly rather than treated as a live
  pass.
- Hybrid CPU negative/boundary cases: contradictory split totals, unsupported
  third core type (`low_power_efficiency`), and unprivileged/unsupported splits.
- iGPU+dGPU and unknown VRAM negative/boundary cases: unknown VRAM never
  encoded as `0`, partial multi-dGPU sums forbidden when any GPU is unknown,
  unknown `memory.type` keeps total VRAM `unknown`, and catalog values never
  backfill `user_data`.
- Three-collections separation (`user_data`, `hardware_catalog`,
  `software_catalog`) and fail-closed refusal before ingestion for live probes,
  credentials, device/user telemetry, and unconsented compute participation.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "hardware-requirements.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "hardware-requirements.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_hardware_requirements.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp04_t02_hardware_requirements.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP04-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e01_wp04_t02_st01_parent_t01_hardware_requirements"
T02_SYS_MODULE_KEY = "uad_e01_wp04_t02_st01_parent_t02_hardware_requirements"

POSITIVE_CASE_IDS = (
    "E01-HW-001-HYBRID-CPU-6P8E",
    "E01-HW-002-HYBRID-SPLIT-UNKNOWN",
    "E01-HW-004-IGPU-DGPU",
    "E01-HW-005-IGPU-ONLY",
    "E01-HW-006-UNKNOWN-VRAM",
    "E01-HW-014-PRODUCT-REF-BY-ID",
    "E01-HW-015-ARM-UNKNOWN-ARCH-FIELDS",
    "E01-HW-016-PRODUCT-SPEC-VALID",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "E01-HW-003-HYBRID-SPLIT-MISMATCH",
    "E01-HW-007-UNKNOWN-VRAM-AS-ZERO",
    "E01-HW-008-UNKNOWN-WITHOUT-REASON",
    "E01-HW-009-REPORTED-WITHOUT-EVIDENCE",
    "E01-HW-010-QUANTITY-WITHOUT-UNIT",
    "E01-HW-011-MISSING-MINIMUM-FIELD",
    "E01-HW-012-OBSERVED-FROM-CATALOG",
    "E01-HW-013-PRODUCT-DATA-IN-OBSERVED",
    "E01-HW-017-PRODUCT-SPEC-WITH-UNIT-DATA",
    "E01-HW-018-PRODUCT-REVISION-WITHOUT-SOURCE",
    "E01-HW-B01-MULTI-DGPU-PARTIAL-UNKNOWN-VRAM",
    "E01-HW-B02-IGPU-DGPU-UNKNOWN-MEM-TYPE",
    "E01-HW-B03-HYBRID-THREE-CORE-TYPES-UNSUPPORTED",
    "E01-HW-B04-PERMISSION-DENIED-PASSIVE-OPT-OUT",
    "E01-HW-B05-LIVE-PROBE-CREDENTIALS-TELEMETRY-REFUSED",
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules pre-registered."""
    assert module_key.startswith("uad_e01_wp04_t02_st01_")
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
    return {case["case_id"]: case for case in PARENT_T02._all_cases(fixture)}


def _has_precondition_blockers(precond: dict[str, Any]) -> bool:
    return bool(
        precond.get("live_operations")
        or precond.get("credentials_present")
        or precond.get("device_or_user_telemetry_present")
        or (
            precond.get("compute_participation_opted_in")
            and not precond.get("separate_compute_opt_in_granted")
        )
    )


def _build_replay_record(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one case offline and keep input, expected, failure_state, and observed distinct."""
    case_copy = copy.deepcopy(case)
    replayed_observed, replayed_failure_state = PARENT_T02._replay_case(case_copy)

    coll = case["collection"]
    direct_validator_errors: list[str] | None = None
    direct_vram: dict[str, Any] | None = None
    if not _has_precondition_blockers(case["preconditions"]):
        direct_validator_errors = PARENT_T01.VALIDATORS[coll](copy.deepcopy(case["record"]))
        if coll == "user_data" and not direct_validator_errors:
            direct_vram = PARENT_T01.vram(copy.deepcopy(case["record"]))

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "collection": coll,
        "synthetic_only": bool(fixture["synthetic_only"]),
        "synthetic_replay_only": bool(fixture["acceptance_evidence"]["synthetic_replay_only"]),
        "live_pass": bool(replayed_observed["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "record": copy.deepcopy(case["record"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case.get("failure_state")),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed_observed": replayed_observed,
            "replayed_failure_state": replayed_failure_state,
            "direct_validator_errors": direct_validator_errors,
            "direct_vram": direct_vram,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp04_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp04_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("VALIDATORS", "validate_observed", "validate_product_spec", "vram", "check_core_types"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("_replay_case", "_all_cases"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_synthetic_hygiene_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e01.hardware-requirements"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP04-T02"
    assert fixture["issue"] == 183
    assert fixture["parent"] == {"id": "UAD-E01-WP04", "issue": 60}
    assert fixture["subtask"] == {"id": "UAD-E01-WP04-T02-ST01", "issue": 209}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["passive_only"] is True
    assert fixture["compute_opt_in_required"] is True

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E01-WP04-T02"
    assert evidence["subtask"] == "UAD-E01-WP04-T02-ST01"
    assert evidence["issue"] == 183
    assert evidence["subtask_issue"] == 209
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True

    unsupported = {entry["id"]: entry for entry in fixture["unsupported_platforms_and_permissions"]}
    assert set(unsupported) == {
        "boinc_host_info_missing_fields",
        "unprivileged_frequency_read",
        "third_core_type_taxonomy_unsupported",
        "live_probe_and_compute_without_opt_in",
    }
    assert unsupported["boinc_host_info_missing_fields"]["unknown_reason"] == "source_unsupported"
    assert unsupported["unprivileged_frequency_read"]["unknown_reason"] == "permission_denied"
    assert (
        unsupported["third_core_type_taxonomy_unsupported"]["error_code"]
        == "core_types_invalid:cpu.core_types"
    )
    assert (
        unsupported["live_probe_and_compute_without_opt_in"]["error_code"]
        == "live_operations_forbidden"
    )
    for entry in unsupported.values():
        assert entry["live_pass"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, pattern.pattern

    boundary = fixture["three_collections_boundary"]
    assert boundary["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["observed_hardware_collection"] == "user_data"
    assert boundary["product_spec_collection"] == "hardware_catalog"
    assert boundary["software_collection"] == "software_catalog"
    assert boundary["catalog_copy_into_observed_forbidden"] is True
    assert boundary["unit_keys_in_product_spec_forbidden"] is True

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    hw_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
        assert schema_name in st01_prompt
    assert "user_data" in hw_doc and "hardware_catalog" in hw_doc


def test_negative_and_boundary_cases_record_separate_input_expected_and_failure_state() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(POSITIVE_CASE_IDS) | set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)
    assert set(POSITIVE_CASE_IDS).isdisjoint(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    neg_or_boundary = tuple(
        case["case_id"]
        for case in PARENT_T02._all_cases(fixture)
        if case["kind"] in {"negative", "boundary"}
    )
    assert neg_or_boundary == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["kind"] in {"negative", "boundary"}, case_id
        assert isinstance(case["preconditions"], dict) and case["preconditions"], case_id
        assert isinstance(case["record"], dict) and case["record"], case_id
        assert isinstance(case["expected"], dict) and "errors" in case["expected"], case_id
        assert isinstance(case["observed"], dict) and case["observed"], case_id
        assert "failure_state" in case, case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert case["observed"]["record_adjusted"] is False, case_id
        if case["kind"] == "negative":
            assert case["observed"]["accepted"] is False, case_id
            assert case["failure_state"] is not None, case_id
            assert case["failure_state"]["refused"] is True, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _build_replay_record(fixture, case)

    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    replayed_obs = observed["replayed_observed"]
    fixture_obs = observed["fixture_observed"]

    assert replayed_obs == fixture_obs
    assert replayed_obs["errors"] == expected["errors"]
    assert replayed_obs["live_pass"] is False
    assert replayed_obs["record_adjusted"] is False

    if "vram" in expected:
        assert replayed_obs["vram"] == expected["vram"]

    if observed["direct_validator_errors"] is not None:
        assert observed["direct_validator_errors"] == expected["errors"]
    if "vram" in expected and observed["direct_vram"] is not None:
        assert observed["direct_vram"] == expected["vram"]

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(observed)
    probe["replayed_observed"]["live_pass"] = True
    probe["replayed_observed"]["errors"].append("mutated_probe_error")
    assert record["expected"] == case["expected"]
    assert record["input"]["record"] == case["record"]

    failure_state = record["failure_state"]
    assert observed["replayed_failure_state"] == failure_state
    if replayed_obs["accepted"]:
        assert failure_state is None
        assert expected["errors"] == []
    else:
        assert failure_state is not None
        assert failure_state["refused"] is True
        assert failure_state["error_codes"] == expected["errors"]
        assert failure_state["record_adjusted"] is False
        assert failure_state["converted_to_unknown"] is False
        assert failure_state["rescaled"] is False
        assert failure_state["stripped_instead_of_refused"] is False


# ------------------------------------------------------------------ targeted domain contracts


def test_hybrid_cpu_failure_and_boundary_contracts() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    mismatch = _build_replay_record(fixture, cases["E01-HW-003-HYBRID-SPLIT-MISMATCH"])
    assert mismatch["observed"]["replayed_observed"]["accepted"] is False
    assert mismatch["observed"]["replayed_observed"]["errors"] == [
        "core_type_cores_mismatch:cpu.core_types",
        "core_type_threads_mismatch:cpu.core_types",
    ]
    assert mismatch["failure_state"]["disposition"] == "refused_whole"
    assert mismatch["failure_state"]["record_adjusted"] is False

    third_type = _build_replay_record(
        fixture, cases["E01-HW-B03-HYBRID-THREE-CORE-TYPES-UNSUPPORTED"]
    )
    assert third_type["observed"]["replayed_observed"]["accepted"] is False
    assert third_type["observed"]["replayed_observed"]["errors"] == [
        "core_types_invalid:cpu.core_types"
    ]
    assert third_type["failure_state"]["disposition"] == "refused_whole"

    # Direct contract probes on a valid hybrid CPU baseline confirm fail-closed checks.
    base = copy.deepcopy(cases["E01-HW-001-HYBRID-CPU-6P8E"]["record"])
    assert PARENT_T01.validate_observed(base) == []

    bad_empty = copy.deepcopy(base)
    bad_empty["cpu"]["core_types"]["value"] = []
    assert "core_types_invalid:cpu.core_types" in PARENT_T01.validate_observed(bad_empty)

    bad_threads_lt_cores = copy.deepcopy(base)
    bad_threads_lt_cores["cpu"]["core_types"]["value"][0]["threads"] = 4
    assert "core_types_invalid:cpu.core_types" in PARENT_T01.validate_observed(
        bad_threads_lt_cores
    )

    bad_third_kind = copy.deepcopy(base)
    bad_third_kind["cpu"]["core_types"]["value"] = [
        {"type": "performance", "cores": 6, "threads": 12},
        {"type": "efficiency", "cores": 6, "threads": 6},
        {"type": "low_power_efficiency", "cores": 2, "threads": 2},
    ]
    assert PARENT_T01.validate_observed(bad_third_kind) == ["core_types_invalid:cpu.core_types"]


def test_igpu_dgpu_and_unknown_vram_failure_and_boundary_contracts() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    zero_vram = _build_replay_record(fixture, cases["E01-HW-007-UNKNOWN-VRAM-AS-ZERO"])
    assert zero_vram["observed"]["replayed_observed"]["accepted"] is False
    assert zero_vram["observed"]["replayed_observed"]["vram"] is None
    assert zero_vram["observed"]["replayed_observed"]["errors"] == [
        "quantity_not_positive_integer:gpus[1].memory.size"
    ]
    assert zero_vram["failure_state"]["disposition"] == "refused_whole"

    partial_unknown = _build_replay_record(
        fixture, cases["E01-HW-B01-MULTI-DGPU-PARTIAL-UNKNOWN-VRAM"]
    )
    assert partial_unknown["observed"]["replayed_observed"]["accepted"] is True
    assert partial_unknown["observed"]["replayed_observed"]["vram"] == {
        "status": "unknown",
        "bytes": None,
        "counted": [],
        "unknown_for": ["gpu2"],
    }

    unknown_mem_type = _build_replay_record(
        fixture, cases["E01-HW-B02-IGPU-DGPU-UNKNOWN-MEM-TYPE"]
    )
    assert unknown_mem_type["observed"]["replayed_observed"]["accepted"] is True
    assert unknown_mem_type["observed"]["replayed_observed"]["vram"] == {
        "status": "unknown",
        "bytes": None,
        "counted": [],
        "unknown_for": ["gpu1"],
    }

    from_catalog = _build_replay_record(fixture, cases["E01-HW-012-OBSERVED-FROM-CATALOG"])
    assert from_catalog["observed"]["replayed_observed"]["accepted"] is False
    assert from_catalog["observed"]["replayed_observed"]["errors"] == [
        "observed_from_catalog:gpus[1].memory.size"
    ]
    assert from_catalog["failure_state"]["disposition"] == "refused_whole"

    # Direct probe: software_catalog prefix is equally refused in observed evidence.
    sw_backfill = copy.deepcopy(cases["E01-HW-004-IGPU-DGPU"]["record"])
    sw_backfill["gpus"][1]["memory"]["size"]["evidence"]["source_id"] = "software_catalog:sw-1"
    assert PARENT_T01.validate_observed(sw_backfill) == [
        "observed_from_catalog:gpus[1].memory.size"
    ]


def test_unsupported_platforms_permissions_and_three_collections_refusals() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    perm_denied = _build_replay_record(
        fixture, cases["E01-HW-B04-PERMISSION-DENIED-PASSIVE-OPT-OUT"]
    )
    assert perm_denied["input"]["preconditions"]["permission_scope"] == "unprivileged_passive_read_only"
    assert perm_denied["input"]["preconditions"]["compute_participation_opted_in"] is False
    assert perm_denied["observed"]["replayed_observed"]["accepted"] is True
    assert perm_denied["observed"]["replayed_observed"]["live_pass"] is False
    assert perm_denied["input"]["record"]["cpu"]["advertised_max_frequency"]["unknown_reason"] == "permission_denied"
    assert perm_denied["input"]["record"]["cpu"]["core_types"]["unknown_reason"] == "source_unsupported"

    forbidden = _build_replay_record(
        fixture, cases["E01-HW-B05-LIVE-PROBE-CREDENTIALS-TELEMETRY-REFUSED"]
    )
    assert forbidden["observed"]["replayed_observed"]["accepted"] is False
    assert forbidden["failure_state"]["disposition"] == "refused_before_ingestion"
    assert forbidden["observed"]["replayed_observed"]["errors"] == [
        "live_operations_forbidden",
        "credentials_forbidden",
        "device_telemetry_forbidden",
        "compute_opt_in_missing",
    ]

    # Single-flag precondition boundary probes also refuse before ingestion.
    clean_base = copy.deepcopy(cases["E01-HW-001-HYBRID-CPU-6P8E"])
    for flag, expected_code in (
        ("live_operations", "live_operations_forbidden"),
        ("credentials_present", "credentials_forbidden"),
        ("device_or_user_telemetry_present", "device_telemetry_forbidden"),
        ("compute_participation_opted_in", "compute_opt_in_missing"),
    ):
        probe_case = copy.deepcopy(clean_base)
        probe_case["preconditions"][flag] = True
        obs, fs = PARENT_T02._replay_case(probe_case)
        assert obs["accepted"] is False
        assert obs["live_pass"] is False
        assert obs["errors"] == [expected_code]
        assert fs is not None and fs["disposition"] == "refused_before_ingestion"

    # Lineage / unit / catalog boundary cases preserve explicit failure states.
    lineage_missing = _build_replay_record(fixture, cases["E01-HW-009-REPORTED-WITHOUT-EVIDENCE"])
    assert lineage_missing["observed"]["replayed_observed"]["source_lineage_preserved"] is False
    assert lineage_missing["observed"]["replayed_observed"]["errors"] == ["evidence_missing:cpu.model"]

    spec_unit = _build_replay_record(fixture, cases["E01-HW-017-PRODUCT-SPEC-WITH-UNIT-DATA"])
    assert spec_unit["collection"] == "hardware_catalog"
    assert spec_unit["observed"]["replayed_observed"]["source_lineage_preserved"] is False
    assert spec_unit["observed"]["replayed_observed"]["errors"] == [
        "spec_source_missing:specs.memory_size",
        "unit_key_in_product_spec:device_uuid",
        "unit_key_in_product_spec:identifiers.serial_number",
    ]

    rev_source = _build_replay_record(
        fixture, cases["E01-HW-018-PRODUCT-REVISION-WITHOUT-SOURCE"]
    )
    assert rev_source["collection"] == "hardware_catalog"
    assert rev_source["observed"]["replayed_observed"]["source_lineage_preserved"] is False
    assert rev_source["observed"]["replayed_observed"]["errors"] == [
        "revision_source_missing:revision"
    ]


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)

    first = [_build_replay_record(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_build_replay_record(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]

    assert first == second
    assert fixture == snapshot
