"""Offline contract tests for UAD-E06-WP09-T01-ST01 (#534).

Replays every planned positive, negative-control, refusal, and edge case in
``tests/fixtures/uad/initial-inventory/compute-capability-profiles.json`` against
the real passive capability profile builder at
``tests/integration/compute/compute-capability-profiles/e06_compute_capability_profiles.py``.

Verifies:
- All ST01 required replay cases (fresh reported vs qualified, stale observations,
  generic shared memory, disabled consent, partial multi-GPU, placeholder
  provenance refusal, unsupported backend refusal, no observations, failed
  qualification, cross-device observation refusal, control request logged not run,
  dedicated memory without unit, consent without source record, invalid consent).
- Exact expected outcome or ``ProfileRefused`` per input, exact fixture SHA-256
  digest reproducibility, and spec alignment.
- Zero scheduler or control invocations (``ControlTrap``), ``work_plan is None``,
  ``implicit_consent is False``, ``availability_guaranteed is False``, and
  ``user_data`` three-collections separation.

Python >= 3.12 stdlib + pytest only; 100% offline, synthetic data only.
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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "compute-capability-profiles.json"
)
SPEC_PATH = (
    ROOT / "docs" / "planning" / "initial-inventory" / "compute-capability-profiles.md"
)
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP09-T01-ST01.md"
MODULE_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "compute-capability-profiles"
    / "e06_compute_capability_profiles.py"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


prof = _load_module("uad_e06_wp09_st01_compute_capability_profiles", MODULE_PATH)

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE_SHA256 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: dict[str, dict[str, Any]] = {case["case_id"]: case for case in FIXTURE["cases"]}
REFUSAL_CASES: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["refusal_cases"]
}

PROVENANCE_FIELDS = (
    "device_uuid",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "adapter_version",
    "schema_version",
)

EXPECTED_CASE_IDS = (
    "E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED",
    "E06P-002-STALE-OBSERVATIONS",
    "E06P-003-GENERIC-SHARED-MEMORY",
    "E06P-004-DISABLED-CONSENT",
    "E06P-005-PARTIAL-MULTI-GPU",
    "E06P-006-PLACEHOLDER-PROVENANCE-REFUSED",
    "E06P-007-UNSUPPORTED-BACKEND-NOT-QUALIFIABLE",
    "E06P-008-NO-OBSERVATIONS",
    "E06P-009-QUALIFICATION-FAILED",
    "E06P-010-OTHER-DEVICE-OBSERVATION-REFUSED",
    "E06P-012-CONTROL-REQUEST-LOGGED-NOT-RUN",
    "E06P-014-DEDICATED-MEMORY-WITHOUT-UNIT",
)

EXPECTED_REFUSAL_CASE_IDS = (
    "E06P-013-CONSENT-WITHOUT-RECORD",
    "E06P-011-INVALID-CONSENT-STATE",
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


def _memory_summary(limit: dict[str, Any]) -> str:
    return "known" if limit["status"] == "known" else f"unknown:{limit['reason']}"


def _summarize_profile(profile: dict[str, Any]) -> dict[str, Any]:
    cpu = profile["cpu"]
    return {
        "cpu_status": cpu["status"],
        "cpu_freshness": cpu.get("freshness"),
        "logical_threads": cpu["limits"]["logical_threads"]["value"] if "limits" in cpu else None,
        "gpu_enumeration": profile["gpu"]["enumeration"],
        "gpus": [
            {
                "slot": g["slot_key"],
                "identity": g["identity"],
                "memory": _memory_summary(g["memory_limit"]),
                "support": g["backend"]["support"],
                "qualification": g["backend"]["qualification"]["status"],
            }
            for g in profile["gpu"]["gpus"]
        ],
        "eligibility": {
            "cpu": profile["eligibility"]["cpu"],
            "gpu_backends": profile["eligibility"]["gpu_backends"],
        },
        "opt_in": profile["participation"]["opt_in"],
        "budget": profile["resource_budget"]["status"],
        "refusals": len(profile["refusals"]),
        "work_plan": profile["work_plan"],
        "implicit_consent": profile["implicit_consent"],
        "availability_guaranteed": profile["availability_guaranteed"],
        "scheduler_calls": profile["scheduler_calls"],
        "adapter_control_log": profile["adapter_control_log"],
    }


def _replay(device: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    control = prof.ControlTrap()
    profile = prof.build_profile(copy.deepcopy(device), control=control)
    return profile, control


def test_fixture_metadata_digest_and_synthetic_hygiene() -> None:
    assert FIXTURE["fixture_id"] == "uad.e06.compute-capability-profiles"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "user_data"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_phase"] == "1-only"
    assert isinstance(FIXTURE["input_contract"], dict) and FIXTURE["input_contract"]
    assert isinstance(FIXTURE["output_contract"], dict) and FIXTURE["output_contract"]
    assert re.fullmatch(r"[0-9a-f]{64}", FIXTURE_SHA256)
    assert FIXTURE_SHA256 == hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()

    raw_text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden pattern matched: {pattern.pattern}"


def test_fixture_covers_all_st01_cases_and_spec_alignment() -> None:
    assert tuple(case["case_id"] for case in FIXTURE["cases"]) == EXPECTED_CASE_IDS
    assert tuple(case["case_id"] for case in FIXTURE["refusal_cases"]) == EXPECTED_REFUSAL_CASE_IDS
    assert len(CASES) == len(EXPECTED_CASE_IDS)
    assert len(REFUSAL_CASES) == len(EXPECTED_REFUSAL_CASE_IDS)
    assert set(CASES).isdisjoint(REFUSAL_CASES)

    assert CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]["kind"] == "positive"
    for case_id in EXPECTED_CASE_IDS[1:]:
        assert CASES[case_id]["kind"] == "negative_control"
    for case_id in EXPECTED_REFUSAL_CASE_IDS:
        assert REFUSAL_CASES[case_id]["kind"] == "negative_control"

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    for case_id in (*EXPECTED_CASE_IDS, *EXPECTED_REFUSAL_CASE_IDS):
        assert f"`{case_id}`" in spec_text, f"missing {case_id} in spec"

    work_item_text = WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "compute-capability-profiles.json" in work_item_text
    assert "stale observations" in work_item_text.lower()
    assert "generic shared memory" in work_item_text.lower()
    assert "disabled consent" in work_item_text.lower()
    assert "partial multi-gpu" in work_item_text.lower()


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["case_id"])
def test_replay_planned_case_matches_expected_outcome(case: dict[str, Any]) -> None:
    profile, control = _replay(case["device"])

    assert profile["profile_version"] == prof.PROFILE_VERSION == "1.0.0"
    assert profile["schema_version"] == prof.SCHEMA_VERSION == "1.0.0"
    assert profile["device_uuid"] == case["device"]["device_uuid"]
    assert profile["as_of"] == case["device"]["as_of"]

    assert _summarize_profile(profile) == case["expected"]

    assert control.calls == []
    assert profile["scheduler_calls"] == []
    assert profile["work_plan"] is None
    assert profile["implicit_consent"] is False
    assert profile["availability_guaranteed"] is False
    assert profile["participation"]["inferred"] is False
    assert profile["participation"]["may_execute_in_phase_1"] is False
    assert (
        profile["eligibility"]["meaning"]
        == "capability evidence only; not consent, budget, schedule or availability"
    )


@pytest.mark.parametrize("case", FIXTURE["refusal_cases"], ids=lambda c: c["case_id"])
def test_replay_planned_refusal_case_raises_expected_error(case: dict[str, Any]) -> None:
    control = prof.ControlTrap()
    expected_exc = getattr(prof, case["expected_error"])
    with pytest.raises(expected_exc):
        prof.build_profile(copy.deepcopy(case["device"]), control=control)
    assert control.calls == []


def test_e06p_001_fresh_profile_reported_vs_qualified_and_verbatim_provenance() -> None:
    case = CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]
    profile, _ = _replay(case["device"])

    cpu = profile["cpu"]
    assert cpu["freshness"] == "fresh"
    assert cpu["evidence_age_seconds"] == 24 * 3600
    assert cpu["limits"]["physical_cores"]["value"] == 8
    assert cpu["limits"]["sockets"]["value"] == 1
    assert cpu["limits"]["topology_status"] == "complete"
    for field in ("device_uuid", "source_id", "source_record_id", "observed_at", "ingested_at"):
        assert cpu["provenance"][field] == case["device"]["cpu"][field]

    gpus = profile["gpu"]["gpus"]
    assert len(gpus) == 2
    for gpu, raw_entry in zip(gpus, case["device"]["gpu"]["entries"]):
        assert gpu["provenance"] == {f: raw_entry[f] for f in PROVENANCE_FIELDS}
        assert gpu["memory_limit"] == {"status": "known", "value": 24.0, "unit": "GB", "type": "dedicated"}

    assert gpus[0]["backend"]["qualification"]["status"] == "qualified"
    assert {
        f: gpus[0]["backend"]["qualification"]["provenance"][f] for f in PROVENANCE_FIELDS
    } == {f: case["device"]["qualifications"][0][f] for f in PROVENANCE_FIELDS}
    assert gpus[1]["backend"]["qualification"] == {
        "status": "not_qualified",
        "reason": "no_runtime_qualification_observed",
    }
    assert profile["resource_budget"] == {
        "status": "set",
        "limits": case["device"]["budget"],
        "applies_to": "future opt-in work only; not used for eligibility",
    }


def test_e06p_002_stale_observations_preserve_values_and_block_eligibility() -> None:
    profile, _ = _replay(CASES["E06P-002-STALE-OBSERVATIONS"]["device"])

    assert profile["cpu"]["freshness"] == "stale"
    assert profile["cpu"]["evidence_age_seconds"] == 30 * 24 * 3600
    assert profile["cpu"]["limits"]["logical_threads"]["value"] == 16
    assert profile["eligibility"]["cpu"] == "stale_evidence"

    gpu0 = profile["gpu"]["gpus"][0]
    assert gpu0["freshness"] == "stale"
    assert gpu0["memory_limit"]["value"] == 24.0
    assert gpu0["backend"]["qualification"]["status"] == "not_qualified"
    assert gpu0["backend"]["qualification"]["reason"] == "qualification_evidence_stale"
    assert gpu0["backend"]["qualification"]["result"] == "passed"


def test_e06p_003_generic_shared_memory_is_never_dedicated_limit() -> None:
    profile, _ = _replay(CASES["E06P-003-GENERIC-SHARED-MEMORY"]["device"])

    gpu = profile["gpu"]["gpus"][0]
    assert gpu["adapter_kind"] == "integrated"
    assert gpu["memory_limit"] == {
        "status": "unknown",
        "reason": "shared_system_memory_is_not_a_dedicated_limit",
        "reported": {"value": 16.0, "unit": "GB", "type": "shared"},
    }
    assert "value" not in gpu["memory_limit"]


def test_e06p_004_disabled_consent_does_not_alter_eligibility() -> None:
    fresh_profile, _ = _replay(CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]["device"])
    disabled_profile, _ = _replay(CASES["E06P-004-DISABLED-CONSENT"]["device"])

    assert disabled_profile["participation"] == {
        "opt_in": "disabled",
        "source": "consent-2",
        "inferred": False,
        "may_execute_in_phase_1": False,
    }
    assert disabled_profile["eligibility"] == fresh_profile["eligibility"]


def test_e06p_005_partial_multi_gpu_keeps_missing_identity_and_memory_unknown() -> None:
    profile, _ = _replay(CASES["E06P-005-PARTIAL-MULTI-GPU"]["device"])

    assert profile["gpu"]["enumeration"] == "partial"
    assert profile["gpu"]["reported_gpu_count"] == 3
    assert len(profile["gpu"]["gpus"]) == 2
    second = profile["gpu"]["gpus"][1]
    assert second["slot_key"] == "enum:1"
    assert second["vendor_id"] == "unknown"
    assert second["device_id"] == "unknown"
    assert second["identity"] == "unknown"
    assert second["memory_limit"] == {"status": "unknown", "reason": "not_reported"}


def test_e06p_006_007_008_009_010_012_014_refusals_and_negative_controls() -> None:
    p6, _ = _replay(CASES["E06P-006-PLACEHOLDER-PROVENANCE-REFUSED"]["device"])
    assert p6["gpu"]["enumeration"] == "partial"
    assert len(p6["gpu"]["gpus"]) == 1
    assert len(p6["refusals"]) == 1
    assert "placeholder values" in p6["refusals"][0]
    assert "source_record_id" in p6["refusals"][0]

    p7, _ = _replay(CASES["E06P-007-UNSUPPORTED-BACKEND-NOT-QUALIFIABLE"]["device"])
    assert p7["gpu"]["gpus"][0]["backend"] == {
        "name": "unknown",
        "support": "unknown",
        "qualification": {"status": "not_applicable", "reason": "backend_not_reported"},
    }
    assert len(p7["refusals"]) == 1
    assert "matches no reported GPU backend" in p7["refusals"][0]

    p8, _ = _replay(CASES["E06P-008-NO-OBSERVATIONS"]["device"])
    assert p8["cpu"] == {"status": "unknown", "reason": "no_cpu_observation"}
    assert p8["gpu"] == {"enumeration": "unknown", "gpus": [], "backends": []}

    p9, _ = _replay(CASES["E06P-009-QUALIFICATION-FAILED"]["device"])
    assert p9["gpu"]["gpus"][0]["backend"]["qualification"]["status"] == "failed"
    assert p9["eligibility"]["gpu_backends"]["boinc:cuda"] == [
        {"slot_key": "pci:10de:2684:0", "status": "qualification_failed"}
    ]

    p10, _ = _replay(CASES["E06P-010-OTHER-DEVICE-OBSERVATION-REFUSED"]["device"])
    assert len(p10["refusals"]) == 1
    assert "another device" in p10["refusals"][0]
    assert p10["gpu"]["gpus"] == []

    p12, _ = _replay(CASES["E06P-012-CONTROL-REQUEST-LOGGED-NOT-RUN"]["device"])
    assert p12["adapter_control_log"] == ["boinc:run_benchmarks"]
    assert p12["cpu"] == {"status": "unknown", "reason": "no_admitted_cpu_observation"}

    p14, _ = _replay(CASES["E06P-014-DEDICATED-MEMORY-WITHOUT-UNIT"]["device"])
    assert p14["gpu"]["gpus"][0]["memory_limit"] == {
        "status": "unknown",
        "reason": "unit_not_reported",
        "reported": {"value": 24.0, "unit": None, "type": "dedicated"},
    }


def test_edge_cases_staleness_boundary_future_evidence_and_refusals() -> None:
    base = copy.deepcopy(CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]["device"])

    # Exact 7-day boundary: <= 604800s is fresh, 604801s is stale.
    at_limit = copy.deepcopy(base)
    at_limit["as_of"] = "2026-06-22T12:00:00Z"
    p_limit, _ = _replay(at_limit)
    assert p_limit["cpu"]["evidence_age_seconds"] == prof.STALE_AFTER_SECONDS
    assert p_limit["cpu"]["freshness"] == "fresh"

    past_limit = copy.deepcopy(base)
    past_limit["as_of"] = "2026-06-22T12:00:01Z"
    p_past, _ = _replay(past_limit)
    assert p_past["cpu"]["evidence_age_seconds"] == prof.STALE_AFTER_SECONDS + 1
    assert p_past["cpu"]["freshness"] == "stale"
    assert p_past["eligibility"]["cpu"] == "stale_evidence"

    # Observed after as_of: marked future, never stale, and cannot support eligibility.
    future_dev = copy.deepcopy(base)
    future_dev["as_of"] = "2026-06-15T06:00:00Z"
    p_future, _ = _replay(future_dev)
    assert p_future["cpu"]["freshness"] == "future"
    assert p_future["eligibility"]["cpu"] == "future_evidence"
    assert p_future["gpu"]["gpus"][0]["backend"]["qualification"]["reason"] == (
        "qualification_evidence_after_as_of"
    )

    # Invalid qualification result is refused rather than trusted.
    bad_qual = copy.deepcopy(base)
    bad_qual["qualifications"][0]["result"] = "unknown"
    p_bad_qual, _ = _replay(bad_qual)
    assert p_bad_qual["gpu"]["gpus"][0]["backend"]["qualification"]["status"] == "not_qualified"
    assert any("result must be passed or failed" in r for r in p_bad_qual["refusals"])

    # Disabled consent without a source record is also refused.
    no_record_disabled = {
        "device_uuid": "dddddddd-dddd-4ddd-8ddd-000000000099",
        "as_of": "2026-06-16T12:00:00Z",
        "consent": {"state": "disabled"},
    }
    with pytest.raises(prof.ProfileRefused):
        _replay(no_record_disabled)

    # ControlTrap blocks scheduler/control method calls and exposes normal private attribute behavior.
    trap = prof.ControlTrap()
    with pytest.raises(AttributeError):
        _ = trap._private_attr
    with pytest.raises(RuntimeError):
        trap.dispatch_job("synthetic-job")
    assert trap.calls == ["dispatch_job"]
