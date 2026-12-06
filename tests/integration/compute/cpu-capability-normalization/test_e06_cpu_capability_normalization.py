"""Offline tests for CPU capability normalization (#442).

Replays every synthetic scenario in tests/fixtures/uad/initial-inventory/cpu-capability-normalization.json
through the #440 offline replay and normalizes each admitted observation: Intel, AMD and ARM rows
with 8 cores / 16 threads, partial flags, kHz-to-Hz, contradictory topology, nothing inferred from
model or architecture, and invalid inputs. Standard library only (Python 3.12+); zero secrets; no
__init__.py in this directory (flat import).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

import pytest

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import e06_cpu_capability_normalization as norm  # noqa: E402

ROOT = MODULE_DIR.parents[3]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "cpu-capability-normalization.json"
SPEC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "cpu-capability-normalization.md"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = {case["case_id"]: case for case in FIXTURE["cases"]}


def _frequency(entry):
    return entry["hz"] if entry["status"] != "invalid" else f"invalid:{entry['reason']}"


def outcome(result, expected):
    got = {"records": len(result["records"]), "refusals": len(result["refusals"])}
    if "control_log" in expected:
        got["control_log"] = result["control_log"]
    if result["records"]:
        record = result["records"][0]
        topology = record["topology"]
        got.update({
            "architecture": record["architecture"]["value"],
            "topology": {"status": topology["status"],
                         **{k: topology[k]["value"] if topology[k]["status"] == "reported" else None
                            for k in ("sockets", "physical_cores", "logical_threads")},
                         "contradictions": topology["contradictions"]},
            "capabilities": {c: record["instructions"]["capabilities"][c] for c in expected["capabilities"]},
            "flags_status": record["instructions"]["status"],
            "advertised_hz": _frequency(record["frequency"]["advertised"]),
            "observed_hz": _frequency(record["frequency"]["observed"]),
        })
    return got


def run(case, module=norm):
    return module.replay_and_normalize(case["scenario"])


# --- fixture rules (ST01) --------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_case_has_an_expected_result() -> None:
    assert FIXTURE["synthetic_only"] is True and FIXTURE["contains_real_pii_or_serials"] is False
    for case in FIXTURE["cases"]:
        assert case["kind"] in ("positive", "negative_control") and case["expected"], case["case_id"]
    def vendor(case):
        return case["scenario"]["payload"].get("vendor") or case["scenario"]["payload"].get("p_vendor")
    required = {"8c16t": lambda c: c["scenario"]["payload"].get("physical_cores") == 8 and c["scenario"]["payload"].get("logical_threads") == 16,
                "partial_flags": lambda c: c["scenario"]["payload"].get("flags_partial") is True,
                "khz": lambda c: "kHz" in json.dumps(c["scenario"]["payload"]),
                "contradictory": lambda c: c["expected"].get("topology", {}).get("status") == "contradictory"}
    for name, test in required.items():
        vendors = {vendor(c) for c in FIXTURE["cases"] if test(c)}
        assert vendors & {"GenuineIntel", "AuthenticAMD", "Synthetic ARM Ltd"}, name
    contradictory = {vendor(c) for c in FIXTURE["cases"] if required["contradictory"](c)}
    assert {"GenuineIntel", "AuthenticAMD", "Synthetic ARM Ltd"} <= contradictory


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["case_id"])
def test_case(case) -> None:
    assert outcome(run(case), case["expected"]) == case["expected"]


# --- passive Phase 1 and provenance --------------------------------------------------------------------
def test_provenance_is_preserved_verbatim_for_every_admitted_observation() -> None:
    for case in FIXTURE["cases"]:
        for record in run(case)["records"]:
            scenario = case["scenario"]
            provenance = record["provenance"]
            for field in ("device_uuid", "source_id", "source_record_id", "observed_at", "ingested_at"):
                assert provenance[field] == scenario[field], (case["case_id"], field)
            assert provenance["adapter_version"] and provenance["schema_version"]


def test_no_control_operation_is_ever_executed() -> None:
    for case in FIXTURE["cases"]:
        result = run(case)
        if case["case_id"] != "E06-CPU-013-NOT-ADMITTED-NOT-NORMALIZED":
            assert result["control_log"] == [], case["case_id"]
        assert all(entry.endswith(("allowlisted_read", "unsupported")) for entry in result["outbound_log"])


@pytest.mark.parametrize("field, value", [("device_uuid", "unknown-device"), ("source_id", "unknown-source"),
                                          ("source_record_id", "unknown-record"), ("device_uuid", "not-a-uuid"),
                                          ("observed_at", "2026-06-15 12:00:00")])
def test_placeholder_or_malformed_provenance_is_refused(field, value) -> None:
    observation = {"device_uuid": "dddddddd-dddd-4ddd-8ddd-000000000099", "source_id": "synthetic:boinc", "source_record_id": "x",
                   "observed_at": "2026-06-15T12:00:00Z", "ingested_at": "2026-06-15T12:00:30Z", "adapter_version": "1.0.0",
                   "schema_version": "1.0.0", "status": "ok", "payload": {"p_ncpus": 4}, field: value}
    with pytest.raises(norm.ObservationRefused):
        norm.normalize_observation(observation, "boinc_host_info")


def test_missing_provenance_is_refused() -> None:
    observation = {"device_uuid": "dddddddd-dddd-4ddd-8ddd-000000000099", "source_id": "synthetic:boinc", "source_record_id": "x",
                   "observed_at": "", "ingested_at": "2026-06-15T12:00:30Z", "adapter_version": "1.0.0", "schema_version": "1.0.0",
                   "status": "ok", "payload": {"p_ncpus": 4}}
    with pytest.raises(norm.ObservationRefused):
        norm.normalize_observation(observation, "boinc_host_info")


# --- rules ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw, hz", [({"value": 4200000, "unit": "kHz"}, 4_200_000_000), ({"value": 3.6, "unit": "GHz"}, 3_600_000_000),
                                     ({"value": 3800, "unit": "MHz"}, 3_800_000_000), ({"value": 2_000_000_000, "unit": "Hz"}, 2_000_000_000)])
def test_frequency_units_convert_to_integer_hz(raw, hz) -> None:
    result = norm.normalize_frequency(raw)
    assert result["status"] == "reported" and result["hz"] == hz and isinstance(result["hz"], int)


def test_advertised_and_observed_frequency_stay_separate() -> None:
    record = run(CASES["E06-CPU-001-INTEL-8C16T-FULL"])["records"][0]
    assert record["frequency"]["advertised"]["hz"] != record["frequency"]["observed"]["hz"]
    record = run(CASES["E06-CPU-002-AMD-8C16T-PARTIAL-FLAGS"])["records"][0]
    assert record["frequency"]["observed"]["status"] == "unknown"           # not copied from advertised


def test_no_capability_is_ever_reported_without_a_listed_flag() -> None:
    for case in FIXTURE["cases"]:
        for record in run(case)["records"]:
            listed = set(record["instructions"]["reported_flags"])
            for capability, state in record["instructions"]["capabilities"].items():
                if state == "reported":
                    assert listed & set(norm.CAPABILITY_FLAGS[capability]), (case["case_id"], capability)
                assert state in ("reported", "unknown")


def test_vendor_and_model_are_carried_but_never_decide() -> None:
    record = run(CASES["E06-CPU-005-X86-NO-FLAGS-NOTHING-INFERRED"])["records"][0]
    assert "AVX-512" in record["model"] and record["instructions"]["capabilities"]["avx512f"] == "unknown"
    record = run(CASES["E06-CPU-011-BOINC-HOST-INFO"])["records"][0]
    assert "x86_64" in record["model"] and record["architecture"]["status"] == "unknown"


def test_contradictory_topology_keeps_every_reported_value() -> None:
    record = run(CASES["E06-CPU-006-CONTRADICTORY-CORES-THREADS"])["records"][0]
    assert record["topology"]["physical_cores"]["value"] == 16 and record["topology"]["logical_threads"]["value"] == 8


# --- spec ----------------------------------------------------------------------------------------------
def test_spec_names_every_case_and_the_contracts() -> None:
    spec = SPEC_PATH.read_text(encoding="utf-8")
    for case_id in CASES:
        assert f"`{case_id}`" in spec, case_id
    for heading in ("## 2. Input contract", "## 3. Output contract"):
        assert heading in spec


def test_no_init_file_and_unique_basenames() -> None:
    assert not (MODULE_DIR / "__init__.py").exists()
    for filename in ("e06_cpu_capability_normalization.py", "test_e06_cpu_capability_normalization.py",
                     "cpu-capability-normalization.json", "cpu-capability-normalization.md"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)


# --- negative controls ------------------------------------------------------------------------------------
def _mutant(old, new):
    source = (MODULE_DIR / "e06_cpu_capability_normalization.py").read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    name = f"e06_cpu_capability_normalization_mutant_{abs(hash(old))}"
    spec = importlib.util.spec_from_file_location(name, MODULE_DIR / "e06_cpu_capability_normalization.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec
    exec(compile(source.replace(old, new), spec.origin, "exec"), module.__dict__)
    return module


@pytest.mark.parametrize("old, new, case_id", [
    ('    if c is not None and t is not None and c > t:\n', '    if False:\n', "E06-CPU-006-CONTRADICTORY-CORES-THREADS"),
    ('    if s is not None and p is not None and c is not None and s * p != c:\n', '    if False:\n', "E06-CPU-007-CONTRADICTORY-SOCKETS"),
    ('    if value < 1:\n', '    if False:\n', "E06-CPU-008-INVALID-TOPOLOGY"),
    ('    if value > bound:\n', '    if False:\n', "E06-CPU-009-UNBOUNDED-TOPOLOGY"),
    ('    if unit is None:\n        return {"status": "invalid", "hz": None, "reason": "unit_required", "reported": dict(raw)}\n',
     '    if unit is None:\n        unit = "MHz"\n', "E06-CPU-010-FREQUENCY-UNIT-REQUIRED"),
    ('    "neon": ("neon", "asimd"),', '    "neon": ("neon",),', "E06-CPU-003-ARM-8C8T-ASIMD-KHZ"),
    ('        listed = None\n', '        listed = ["sse2", "neon"]\n', "E06-CPU-004-ARM-NO-FLAGS-NOTHING-INFERRED"),
    ('"khz": 1_000,', '"khz": 1,', "E06-CPU-001-INTEL-8C16T-FULL"),
    ('    if not _UUID_RE.fullmatch(str(observation["device_uuid"])):\n', '    if False:\n', "E06-CPU-018-MALFORMED-DEVICE-UUID-REFUSED"),
    ('    if placeholders:\n', '    if False:\n', "E06-CPU-016-MISSING-SOURCE-RECORD-REFUSED"),
    ('                if declared is not None and declared != payload_format:\n', '                if False:\n',
     "E06-CPU-017-FORMAT-NOT-FOR-SOURCE-REFUSED"),
])
def test_negative_control(old, new, case_id) -> None:
    mutant = _mutant(old, new)
    case = CASES[case_id]
    try:
        got = outcome(run(case, mutant), case["expected"])
    except Exception:          # noqa: BLE001 - a crash also counts as broken
        return
    assert got != case["expected"]
