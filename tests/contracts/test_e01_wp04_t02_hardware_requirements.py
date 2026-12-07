"""Offline contract tests for UAD-E01-WP04-T02 (#183) and ST01 (#209).

Validates tests/fixtures/planning/e01/hardware-requirements.json and the parent
T01 contract module (docs/planning/e01/test_e01_hardware_requirements.py):
  - All baseline T01 fixture keys and 18 cases remain intact and pass T01 checks.
  - Every case records inputs/preconditions, expected output, observed output,
    and failure_state separately.
  - Hybrid CPU (reported split, unknown split, mismatched totals, unsupported
    third core type), iGPU+dGPU (separate entries, shared memory never VRAM,
    iGPU-only none_dedicated, unknown memory type), and unknown VRAM (stays
    unknown/null, never 0, never partial sum across GPUs, never copied from
    hardware_catalog) are verified explicitly.
  - Unsupported platforms/permissions (source_unsupported, permission_denied)
    and fail-closed refusals for live probes, credentials, device/user
    telemetry, and unconsented compute participation are tested offline.
  - Three-collections separation (user_data, hardware_catalog, software_catalog)
    and synthetic-only fixture hygiene (zero secrets, zero real PII/serials).

Python stdlib-only (>= 3.12) + pytest, 100% offline, no network calls.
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
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "hardware-requirements.json"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_hardware_requirements.py"
HARDWARE_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "hardware-requirements.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP04-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP04-T02-ST01.md"

ALLOWED_COLLECTIONS = frozenset({"user_data", "hardware_catalog"})
ALLOWED_CASE_KINDS = frozenset({"positive", "negative", "boundary"})
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_parent_module() -> Any:
    """Load parent T01 module with sys.modules registered before exec_module."""
    module_name = "e01_wp04_t01_hardware_requirements"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent contract module: {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _replay_case(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Replay a hardware-requirements fixture case offline and fail-closed."""
    precond = case["preconditions"]
    coll = case["collection"]
    record = copy.deepcopy(case["record"])

    pre_errors: list[str] = []
    if precond.get("live_operations"):
        pre_errors.append("live_operations_forbidden")
    if precond.get("credentials_present"):
        pre_errors.append("credentials_forbidden")
    if precond.get("device_or_user_telemetry_present"):
        pre_errors.append("device_telemetry_forbidden")
    if precond.get("compute_participation_opted_in") and not precond.get(
        "separate_compute_opt_in_granted"
    ):
        pre_errors.append("compute_opt_in_missing")

    if pre_errors:
        observed = {
            "accepted": False,
            "errors": pre_errors,
            "vram": None,
            "live_pass": False,
            "record_adjusted": False,
            "source_lineage_preserved": True,
        }
        failure_state = {
            "refused": True,
            "disposition": "refused_before_ingestion",
            "error_codes": pre_errors,
            "record_adjusted": False,
            "converted_to_unknown": False,
            "rescaled": False,
            "stripped_instead_of_refused": False,
        }
        return observed, failure_state

    errors = PARENT.VALIDATORS[coll](record)
    vram_result = PARENT.vram(record) if coll == "user_data" and not errors else None
    accepted = len(errors) == 0
    observed = {
        "accepted": accepted,
        "errors": errors,
        "vram": vram_result,
        "live_pass": False,
        "record_adjusted": False,
        "source_lineage_preserved": not any(
            err.startswith(
                ("evidence_missing:", "spec_source_missing:", "revision_source_missing:")
            )
            for err in errors
        ),
    }
    if accepted:
        return observed, None

    failure_state = {
        "refused": True,
        "disposition": "refused_whole",
        "error_codes": errors,
        "record_adjusted": False,
        "converted_to_unknown": False,
        "rescaled": False,
        "stripped_instead_of_refused": False,
    }
    return observed, failure_state


def _all_cases(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    return list(fixture["cases"]) + list(fixture["acceptance_evidence"]["boundary_cases"])


def test_baseline_t01_keys_preserved_and_parent_checks_pass() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e01.hardware-requirements"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert len(fixture["cases"]) == 18

    PARENT.test_fixture_is_synthetic_and_sanitized()
    PARENT.test_required_scenarios_are_present()
    PARENT.test_hybrid_cpu_split_is_kept_as_reported()
    PARENT.test_igpu_and_dgpu_stay_separate_and_shared_memory_is_never_vram()
    PARENT.test_unknown_vram_is_never_zero_or_a_partial_sum()
    PARENT.test_every_unknown_has_a_reason_and_every_reported_value_has_evidence()
    PARENT.test_quantities_keep_the_source_value_and_unit()
    PARENT.test_product_spec_has_no_unit_keys_and_observed_record_has_no_product_data()


def test_t02_metadata_synthetic_hygiene_and_three_collections_boundary() -> None:
    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E01-WP04-T02"
    assert fixture["issue"] == 183
    assert fixture["parent"] == {"id": "UAD-E01-WP04", "issue": 60}
    assert fixture["subtask"] == {"id": "UAD-E01-WP04-T02-ST01", "issue": 209}
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["passive_only"] is True
    assert fixture["compute_opt_in_required"] is True

    boundary = fixture["three_collections_boundary"]
    assert boundary["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["observed_hardware_collection"] == "user_data"
    assert boundary["product_spec_collection"] == "hardware_catalog"
    assert boundary["software_collection"] == "software_catalog"
    assert boundary["unit_specific_records_stay_in"] == "user_data"
    assert boundary["catalog_copy_into_observed_forbidden"] is True
    assert boundary["unit_keys_in_product_spec_forbidden"] is True

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, f"Forbidden secret pattern: {pattern.pattern}"


def test_unsupported_platforms_and_permissions_explicit_and_not_live_pass() -> None:
    fixture = _load_fixture()
    entries = fixture["unsupported_platforms_and_permissions"]
    assert len(entries) >= 4
    by_id = {entry["id"]: entry for entry in entries}
    assert {
        "boinc_host_info_missing_fields",
        "unprivileged_frequency_read",
        "third_core_type_taxonomy_unsupported",
        "live_probe_and_compute_without_opt_in",
    } <= set(by_id)

    for entry in entries:
        assert entry["live_pass"] is False
        assert isinstance(entry["description"], str) and entry["description"].strip()

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E01-WP04-T02"
    assert evidence["subtask"] == "UAD-E01-WP04-T02-ST01"
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True
    assert len(evidence["boundary_cases"]) >= 5


def test_cases_record_inputs_expected_observed_and_failure_state_separately() -> None:
    fixture = _load_fixture()
    all_cases = _all_cases(fixture)
    seen_ids: set[str] = set()
    kinds_present: set[str] = set()

    for case in all_cases:
        cid = case["case_id"]
        assert cid not in seen_ids, f"Duplicate case_id: {cid}"
        seen_ids.add(cid)

        assert case["kind"] in ALLOWED_CASE_KINDS
        kinds_present.add(case["kind"])
        assert case["collection"] in ALLOWED_COLLECTIONS
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["preconditions"], dict)
        assert isinstance(case["record"], dict)
        assert isinstance(case["expected"], dict)
        assert isinstance(case["observed"], dict)
        assert "failure_state" in case
        assert case["expected"] is not case["observed"]

    assert kinds_present == ALLOWED_CASE_KINDS


@pytest.mark.parametrize(
    "case",
    _all_cases(_load_fixture()),
    ids=lambda c: c["case_id"],
)
def test_fixture_case_replays_expected_observed_and_failure_state(case: dict[str, Any]) -> None:
    observed, failure_state = _replay_case(case)
    assert observed == case["observed"], f"{case['case_id']} observed mismatch"
    assert observed["errors"] == case["expected"]["errors"]
    assert observed["live_pass"] is False
    assert observed["record_adjusted"] is False

    if "vram" in case["expected"]:
        assert observed["vram"] == case["expected"]["vram"]

    assert failure_state == case["failure_state"], f"{case['case_id']} failure_state mismatch"
    if observed["accepted"]:
        assert failure_state is None
    else:
        assert failure_state is not None
        assert failure_state["refused"] is True
        assert failure_state["error_codes"] == case["expected"]["errors"]
        assert failure_state["record_adjusted"] is False
        assert failure_state["converted_to_unknown"] is False
        assert failure_state["rescaled"] is False
        assert failure_state["stripped_instead_of_refused"] is False


def test_hybrid_cpu_cases_positive_negative_and_boundary() -> None:
    fixture = _load_fixture()
    cases = {c["case_id"]: c for c in _all_cases(fixture)}

    reported = cases["E01-HW-001-HYBRID-CPU-6P8E"]
    assert reported["observed"]["accepted"] is True
    assert reported["record"]["cpu"]["core_types"]["value"] == [
        {"type": "performance", "cores": 6, "threads": 12},
        {"type": "efficiency", "cores": 8, "threads": 8},
    ]

    unknown_split = cases["E01-HW-002-HYBRID-SPLIT-UNKNOWN"]
    assert unknown_split["observed"]["accepted"] is True
    assert unknown_split["record"]["cpu"]["core_types"]["status"] == "unknown"
    assert unknown_split["record"]["cpu"]["core_types"]["unknown_reason"] == "source_unsupported"

    mismatch = cases["E01-HW-003-HYBRID-SPLIT-MISMATCH"]
    assert mismatch["observed"]["accepted"] is False
    assert mismatch["failure_state"]["disposition"] == "refused_whole"
    assert mismatch["observed"]["errors"] == [
        "core_type_cores_mismatch:cpu.core_types",
        "core_type_threads_mismatch:cpu.core_types",
    ]

    third_type = cases["E01-HW-B03-HYBRID-THREE-CORE-TYPES-UNSUPPORTED"]
    assert third_type["observed"]["accepted"] is False
    assert third_type["observed"]["errors"] == ["core_types_invalid:cpu.core_types"]


def test_igpu_dgpu_and_unknown_vram_cases_never_zero_or_partial_sum() -> None:
    fixture = _load_fixture()
    cases = {c["case_id"]: c for c in _all_cases(fixture)}

    igpu_dgpu = cases["E01-HW-004-IGPU-DGPU"]
    assert igpu_dgpu["observed"]["vram"] == {
        "status": "known",
        "bytes": 12884901888,
        "counted": ["gpu1"],
    }

    igpu_only = cases["E01-HW-005-IGPU-ONLY"]
    assert igpu_only["observed"]["vram"] == {
        "status": "none_dedicated",
        "bytes": None,
        "counted": [],
    }

    unknown_vram = cases["E01-HW-006-UNKNOWN-VRAM"]
    assert unknown_vram["observed"]["vram"] == {
        "status": "unknown",
        "bytes": None,
        "counted": [],
        "unknown_for": ["gpu1"],
    }

    partial_unknown = cases["E01-HW-B01-MULTI-DGPU-PARTIAL-UNKNOWN-VRAM"]
    assert partial_unknown["observed"]["accepted"] is True
    assert partial_unknown["observed"]["vram"] == {
        "status": "unknown",
        "bytes": None,
        "counted": [],
        "unknown_for": ["gpu2"],
    }

    unknown_mem_type = cases["E01-HW-B02-IGPU-DGPU-UNKNOWN-MEM-TYPE"]
    assert unknown_mem_type["observed"]["accepted"] is True
    assert unknown_mem_type["observed"]["vram"] == {
        "status": "unknown",
        "bytes": None,
        "counted": [],
        "unknown_for": ["gpu1"],
    }

    zero_vram = cases["E01-HW-007-UNKNOWN-VRAM-AS-ZERO"]
    assert zero_vram["observed"]["accepted"] is False
    assert zero_vram["observed"]["errors"] == ["quantity_not_positive_integer:gpus[1].memory.size"]


def test_permission_denied_and_forbidden_live_or_credential_boundaries() -> None:
    fixture = _load_fixture()
    cases = {c["case_id"]: c for c in _all_cases(fixture)}

    perm_denied = cases["E01-HW-B04-PERMISSION-DENIED-PASSIVE-OPT-OUT"]
    assert perm_denied["preconditions"]["compute_participation_opted_in"] is False
    assert perm_denied["observed"]["accepted"] is True
    assert perm_denied["observed"]["live_pass"] is False

    forbidden = cases["E01-HW-B05-LIVE-PROBE-CREDENTIALS-TELEMETRY-REFUSED"]
    assert forbidden["observed"]["accepted"] is False
    assert forbidden["failure_state"]["disposition"] == "refused_before_ingestion"
    assert forbidden["observed"]["errors"] == [
        "live_operations_forbidden",
        "credentials_forbidden",
        "device_telemetry_forbidden",
        "compute_opt_in_missing",
    ]


def test_docs_prompts_and_repo_hygiene() -> None:
    hw_doc = HARDWARE_DOC_PATH.read_text(encoding="utf-8")
    three_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")

    assert "user_data" in hw_doc and "hardware_catalog" in hw_doc
    for col in ("user_data", "hardware_catalog", "software_catalog"):
        assert col in three_doc
    assert "hybrid CPU, iGPU+dGPU, and unknown VRAM" in t02_prompt
    assert "hybrid CPU, iGPU+dGPU, and unknown VRAM" in st01_prompt

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    matches = [
        p
        for p in ROOT.rglob("test_e01_wp04_t02_hardware_requirements.py")
        if ".git" not in p.parts
    ]
    assert len(matches) == 1
