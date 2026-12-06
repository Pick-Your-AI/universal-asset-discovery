"""Tests for per-device passive compute capability profiles (UAD-E06-WP09-T01, #491).

Python 3.12+ standard library plus pytest. This directory has NO __init__.py (flat import).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import e06_compute_capability_profiles as prof  # noqa: E402

ROOT = MODULE_DIR.parents[3]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "compute-capability-profiles.json"
SPEC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "compute-capability-profiles.md"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = {case["case_id"]: case for case in FIXTURE["cases"]}
PROVENANCE = ("device_uuid", "source_id", "source_record_id", "observed_at", "ingested_at", "adapter_version", "schema_version")


def _memory(limit):
    return "known" if limit["status"] == "known" else f"unknown:{limit['reason']}"


def summarize(profile):
    cpu = profile["cpu"]
    return {
        "cpu_status": cpu["status"], "cpu_freshness": cpu.get("freshness"),
        "logical_threads": cpu["limits"]["logical_threads"]["value"] if "limits" in cpu else None,
        "gpu_enumeration": profile["gpu"]["enumeration"],
        "gpus": [{"slot": g["slot_key"], "identity": g["identity"], "memory": _memory(g["memory_limit"]),
                  "support": g["backend"]["support"], "qualification": g["backend"]["qualification"]["status"]}
                 for g in profile["gpu"]["gpus"]],
        "eligibility": {"cpu": profile["eligibility"]["cpu"], "gpu_backends": profile["eligibility"]["gpu_backends"]},
        "opt_in": profile["participation"]["opt_in"], "budget": profile["resource_budget"]["status"],
        "refusals": len(profile["refusals"]), "work_plan": profile["work_plan"],
        "implicit_consent": profile["implicit_consent"], "availability_guaranteed": profile["availability_guaranteed"],
        "scheduler_calls": profile["scheduler_calls"], "adapter_control_log": profile["adapter_control_log"],
    }


def build(module, device):
    control = module.ControlTrap()
    return module.build_profile(copy.deepcopy(device), control=control), control


def test_fixture_is_synthetic_and_sanitized() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_phase"] == "1-only"
    assert len(CASES) == len(FIXTURE["cases"])


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_case(case_id) -> None:
    profile, control = build(prof, CASES[case_id]["device"])
    assert summarize(profile) == CASES[case_id]["expected"]
    assert control.calls == []


@pytest.mark.parametrize("case", FIXTURE["refusal_cases"], ids=lambda c: c["case_id"])
def test_refusal_case(case) -> None:
    with pytest.raises(getattr(prof, case["expected_error"])):
        prof.build_profile(copy.deepcopy(case["device"]))


def test_testing_requirement_scenarios_are_present() -> None:
    kinds = {cid.split("-", 2)[2] for cid in CASES}
    for needed in ("STALE-OBSERVATIONS", "GENERIC-SHARED-MEMORY", "DISABLED-CONSENT", "PARTIAL-MULTI-GPU"):
        assert needed in kinds


def test_no_scheduler_or_control_invocations_and_no_work_plan() -> None:
    for case in CASES.values():
        profile, control = build(prof, case["device"])
        assert control.calls == [] and profile["scheduler_calls"] == []
        assert profile["adapter_control_log"] == case["expected"]["adapter_control_log"]
        if profile["adapter_control_log"]:          # a requested control op is logged and refused, never admitted
            assert profile["cpu"]["status"] == "unknown" and profile["gpu"]["gpus"] == []
        assert profile["work_plan"] is None
        assert profile["implicit_consent"] is False and profile["availability_guaranteed"] is False
        assert profile["participation"]["inferred"] is False
        assert profile["participation"]["may_execute_in_phase_1"] is False


def test_control_trap_records_and_refuses_any_call() -> None:
    trap = prof.ControlTrap()
    with pytest.raises(RuntimeError):
        trap.schedule_work("anything")
    assert trap.calls == ["schedule_work"]


def test_provenance_is_preserved_verbatim() -> None:
    device = CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]["device"]
    profile, _ = build(prof, device)
    cpu_in = device["cpu"]
    for field in ("device_uuid", "source_id", "source_record_id", "observed_at", "ingested_at"):
        assert profile["cpu"]["provenance"][field] == cpu_in[field]
    for gpu, entry in zip(profile["gpu"]["gpus"], device["gpu"]["entries"]):
        assert gpu["provenance"] == {field: entry[field] for field in PROVENANCE}
    qualification = profile["gpu"]["gpus"][0]["backend"]["qualification"]["provenance"]
    assert {f: qualification[f] for f in PROVENANCE} == {f: device["qualifications"][0][f] for f in PROVENANCE}


def test_consent_and_budget_never_change_eligibility() -> None:
    base = CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]["device"]
    reference, _ = build(prof, base)
    for consent in ({"state": "granted", "source_record_id": "c"}, {"state": "disabled", "source_record_id": "c"}, None):
        for budget in (None, {"max_logical_threads": 1}):
            device = {**copy.deepcopy(base), "consent": consent, "budget": budget}
            profile, _ = build(prof, device)
            assert profile["eligibility"] == reference["eligibility"]


def test_reported_backend_is_not_qualification() -> None:
    device = copy.deepcopy(CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]["device"])
    device["qualifications"] = []
    profile, _ = build(prof, device)
    for gpu in profile["gpu"]["gpus"]:
        assert gpu["backend"]["support"] == "reported"
        assert gpu["backend"]["qualification"]["status"] == "not_qualified"
    assert all(e["status"] == "reported_not_qualified" for e in profile["eligibility"]["gpu_backends"]["boinc:cuda"])


def test_shared_memory_is_never_a_dedicated_limit() -> None:
    for case in CASES.values():
        profile, _ = build(prof, case["device"])
        for gpu in profile["gpu"]["gpus"]:
            if gpu["memory_limit"]["status"] == "known":
                assert gpu["memory_limit"]["type"] == "dedicated"


def test_stale_values_are_kept() -> None:
    profile, _ = build(prof, CASES["E06P-002-STALE-OBSERVATIONS"]["device"])
    assert profile["cpu"]["limits"]["logical_threads"]["value"] == 16
    assert profile["cpu"]["evidence_age_seconds"] == 30 * 24 * 3600
    assert profile["gpu"]["gpus"][0]["memory_limit"]["value"] == 24.0


def test_evidence_after_as_of_is_not_called_stale() -> None:
    device = copy.deepcopy(CASES["E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"]["device"])
    device["as_of"] = "2026-06-15T06:00:00Z"
    profile, _ = build(prof, device)
    assert profile["cpu"]["freshness"] == "future"
    assert profile["eligibility"]["cpu"] == "future_evidence"
    assert {e["status"] for e in profile["eligibility"]["gpu_backends"]["boinc:cuda"]} == {"future_evidence"}
    assert profile["gpu"]["gpus"][0]["backend"]["qualification"]["reason"] == "qualification_evidence_after_as_of"


def test_spec_names_every_case_and_the_contracts() -> None:
    spec = SPEC_PATH.read_text(encoding="utf-8")
    for case_id in list(CASES) + [c["case_id"] for c in FIXTURE["refusal_cases"]]:
        assert f"`{case_id}`" in spec, case_id
    assert "## 2. Input contract" in spec and "## 3. Output contract" in spec


def test_no_init_file_and_unique_basenames() -> None:
    assert not list(MODULE_DIR.glob("__init__.py"))
    names = [p.name for p in (ROOT / "tests" / "integration").rglob("*.py")]
    for own in ("e06_compute_capability_profiles.py", "test_e06_compute_capability_profiles.py"):
        assert names.count(own) == 1


def _mutant(old, new):
    source = (MODULE_DIR / "e06_compute_capability_profiles.py").read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    name = f"e06_compute_capability_profiles_mutant_{abs(hash(old))}"
    spec = importlib.util.spec_from_file_location(name, MODULE_DIR / "e06_compute_capability_profiles.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec
    exec(compile(source.replace(old, new), spec.origin, "exec"), module.__dict__)
    return module


@pytest.mark.parametrize("old, new, case_id", [
    ('"stale" if age > STALE_AFTER_SECONDS else "fresh"', '"fresh"', "E06P-002-STALE-OBSERVATIONS"),
    ('    if age["freshness"] != "fresh":\n        reason = ', '    if False:\n        reason = ', "E06P-002-STALE-OBSERVATIONS"),
    ('    if gpu["memory_type"] == "shared":\n', '    if False:\n', "E06P-003-GENERIC-SHARED-MEMORY"),
    ('            status = "reported_not_qualified"', '            status = "capability_evidenced"', "E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED"),
    ('        enumeration = "partial"', '        enumeration = "complete"', "E06P-005-PARTIAL-MULTI-GPU"),
    ('    cpu_normalization.check_provenance(observation)', '    pass', "E06P-006-PLACEHOLDER-PROVENANCE-REFUSED"),
    ('    if observation["device_uuid"] != device_uuid:\n', '    if False:\n', "E06P-010-OTHER-DEVICE-OBSERVATION-REFUSED"),
    ('    if gpu["memory_unit"] in (None, "", "unknown"):\n', '    if False:\n', "E06P-014-DEDICATED-MEMORY-WITHOUT-UNIT"),
    ('    control_log = list(cpu_control_log) + list(gpu_control_log)', '    control_log = []', "E06P-012-CONTROL-REQUEST-LOGGED-NOT-RUN"),
    ('    if gpu["backend"]["support"] != "reported":\n        return {"status": "not_applicable"',
     '    if False:\n        return {"status": "not_applicable"', "E06P-007-UNSUPPORTED-BACKEND-NOT-QUALIFIABLE"),
])
def test_negative_control(old, new, case_id) -> None:
    case = CASES[case_id]
    profile, _ = build(_mutant(old, new), case["device"])
    assert summarize(profile) != case["expected"]
