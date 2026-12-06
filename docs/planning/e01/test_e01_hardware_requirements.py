"""Offline contract verification for docs/planning/e01/hardware-requirements.md (#182).

Encodes the minimum hardware field contract as a small stdlib validator and replays the
synthetic cases in tests/fixtures/planning/e01/hardware-requirements.json through it:
every minimum CPU, GPU, architecture and memory field is reported (value, unit for
quantities, evidence) or unknown (no value, a reason); observed device hardware stays in
user_data and never takes values from the catalog; public product specs in
hardware_catalog carry no unit data. Hybrid CPU, iGPU+dGPU and unknown VRAM cases are
tested explicitly. Standard library only (Python 3.12+); no network, no secrets.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

DOC = ROOT / "docs" / "planning" / "e01" / "hardware-requirements.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "hardware-requirements.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = {case["case_id"]: case for case in FIXTURE["cases"]}

# ------------------------------------------------------------------ contract
UNKNOWN_REASONS = {"not_reported", "source_unsupported", "permission_denied", "contradictory", "not_evidenced"}
#: quantity field -> its one normalized unit (the source's own value and unit go in `raw`)
QUANTITY_UNITS = {
    "cpu.sockets": "count", "cpu.physical_cores": "count", "cpu.logical_threads": "count",
    "cpu.advertised_max_frequency": "Hz", "memory.total": "B", "gpu.memory.size": "B",
}
CPU_FIELDS = ("vendor", "model", "sockets", "physical_cores", "logical_threads", "core_types", "advertised_max_frequency")
GPU_FIELDS = ("kind", "vendor", "model")
GPU_KINDS = {"integrated", "discrete"}
MEMORY_TYPES = {"dedicated", "shared"}
CORE_TYPES = {"performance", "efficiency"}
CATALOG_SOURCE_PREFIXES = ("hardware_catalog:", "software_catalog:")
PRODUCT_REF_KEYS = {"catalog_id", "relation", "match_confidence"}
UNIT_KEYS = {"serial_number", "unit_serial", "device_uuid", "device_id", "tenant_id", "user_id",
             "source_record_id", "observed_at", "raw_value", "mac_address", "hostname"}


def check_field(field, path, quantity_key, errors):
    """One minimum field: reported (value, evidence, unit when a quantity) or unknown (no value, reason)."""
    if field is None:
        errors.append(f"field_missing:{path}")
        return
    status = field.get("status")
    if status == "unknown":
        if field.get("value") is not None:
            errors.append(f"unknown_has_value:{path}")
        if field.get("unknown_reason") not in UNKNOWN_REASONS:
            errors.append(f"unknown_reason_missing:{path}")
        return
    if status != "reported":
        errors.append(f"status_invalid:{path}")
        return
    evidence = field.get("evidence") or {}
    if not all(evidence.get(k) for k in ("source_id", "source_record_id", "observed_at")):
        errors.append(f"evidence_missing:{path}")
    elif str(evidence["source_id"]).startswith(CATALOG_SOURCE_PREFIXES):
        errors.append(f"observed_from_catalog:{path}")
    if quantity_key:
        if "unit" not in field:
            errors.append(f"unit_missing:{path}")
        elif field["unit"] != QUANTITY_UNITS[quantity_key]:
            errors.append(f"unit_invalid:{path}")
        value = field.get("value")
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            errors.append(f"quantity_not_positive_integer:{path}")


def _value(field):
    return field.get("value") if field and field.get("status") == "reported" else None


def check_core_types(cpu, errors):
    """Hybrid CPUs: a reported split must add up to the reported totals."""
    field = cpu.get("core_types")
    split = _value(field)
    if split is None:
        return
    if not isinstance(split, list) or not split or any(
            e.get("type") not in CORE_TYPES or not isinstance(e.get("cores"), int) or e["cores"] < 1
            or not isinstance(e.get("threads"), int) or e["threads"] < e["cores"] for e in split):
        errors.append("core_types_invalid:cpu.core_types")
        return
    cores, threads = _value(cpu.get("physical_cores")), _value(cpu.get("logical_threads"))
    if cores is not None and sum(e["cores"] for e in split) != cores:
        errors.append("core_type_cores_mismatch:cpu.core_types")
    if threads is not None and sum(e["threads"] for e in split) != threads:
        errors.append("core_type_threads_mismatch:cpu.core_types")


def validate_observed(record):
    errors = []
    check_field(record.get("architecture"), "architecture", None, errors)
    cpu = record.get("cpu") or {}
    for name in CPU_FIELDS:
        key = f"cpu.{name}" if f"cpu.{name}" in QUANTITY_UNITS else None
        check_field(cpu.get(name), f"cpu.{name}", key, errors)
    check_core_types(cpu, errors)
    check_field((record.get("memory") or {}).get("total"), "memory.total", "memory.total", errors)
    if not isinstance(record.get("gpus"), list):
        errors.append("field_missing:gpus")
    for i, gpu in enumerate(record.get("gpus") or []):
        for name in GPU_FIELDS:
            check_field(gpu.get(name), f"gpus[{i}].{name}", None, errors)
        memory = gpu.get("memory") or {}
        check_field(memory.get("type"), f"gpus[{i}].memory.type", None, errors)
        check_field(memory.get("size"), f"gpus[{i}].memory.size", "gpu.memory.size", errors)
        if _value(gpu.get("kind")) not in GPU_KINDS | {None}:
            errors.append(f"gpu_kind_invalid:gpus[{i}].kind")
        if _value(memory.get("type")) not in MEMORY_TYPES | {None}:
            errors.append(f"memory_type_invalid:gpus[{i}].memory.type")
    for i, ref in enumerate(record.get("product_refs") or []):
        for key in sorted(set(ref) - PRODUCT_REF_KEYS):
            errors.append(f"product_data_in_observed:product_refs[{i}].{key}")
    return sorted(errors)


def _unit_keys(value, path=""):
    if isinstance(value, dict):
        for key, inner in value.items():
            here = f"{path}.{key}" if path else key
            if key in UNIT_KEYS:
                yield here
            yield from _unit_keys(inner, here)
    elif isinstance(value, list):
        for i, inner in enumerate(value):
            yield from _unit_keys(inner, f"{path}[{i}]")


def validate_product_spec(record):
    errors = [f"unit_key_in_product_spec:{p}" for p in _unit_keys(record)]
    for name, spec in (record.get("specs") or {}).items():
        if not spec.get("source_ref"):
            errors.append(f"spec_source_missing:specs.{name}")
        if "value" in spec and spec.get("unit") not in {"B", "Hz", "count"}:
            errors.append(f"unit_missing:specs.{name}")
    revision = record.get("revision")
    if not isinstance(revision, dict) or (revision.get("status") == "unknown" and not revision.get("unknown_reason")):
        errors.append("revision_unknown_reason_missing:revision")
    elif revision.get("status") == "reported" and not revision.get("source_ref"):
        errors.append("revision_source_missing:revision")
    return sorted(errors)


def vram(record):
    """Total dedicated VRAM: only reported dedicated memory counts; shared memory never does;
    any GPU whose dedicated size or memory type is unknown makes the total unknown."""
    counted, unknown_for, total = [], [], 0
    for gpu in record.get("gpus", []):
        mtype = _value(gpu["memory"]["type"])
        if mtype == "shared":
            continue
        size = _value(gpu["memory"]["size"])
        if mtype is None or size is None:
            unknown_for.append(gpu["slot"])
        else:
            counted.append(gpu["slot"])
            total += size
    if unknown_for:
        return {"status": "unknown", "bytes": None, "counted": [], "unknown_for": unknown_for}
    if not counted:
        return {"status": "none_dedicated", "bytes": None, "counted": []}
    return {"status": "known", "bytes": total, "counted": counted}


VALIDATORS = {"user_data": validate_observed, "hardware_catalog": validate_product_spec}


# ------------------------------------------------------------------ tests
def test_fixture_is_synthetic_and_sanitized() -> None:
    assert FIXTURE["synthetic_only"] is True and FIXTURE["contains_real_pii_or_serials"] is False
    assert len(CASES) == len(FIXTURE["cases"])


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_case(case_id) -> None:
    case = CASES[case_id]
    assert VALIDATORS[case["collection"]](copy.deepcopy(case["record"])) == case["expected"]["errors"]
    if "vram" in case["expected"]:
        assert vram(case["record"]) == case["expected"]["vram"]


def test_required_scenarios_are_present() -> None:
    names = " ".join(CASES)
    for needed in ("HYBRID-CPU", "IGPU-DGPU", "UNKNOWN-VRAM"):
        assert needed in names, needed


def test_hybrid_cpu_split_is_kept_as_reported() -> None:
    split = CASES["E01-HW-001-HYBRID-CPU-6P8E"]["record"]["cpu"]["core_types"]["value"]
    assert {e["type"]: (e["cores"], e["threads"]) for e in split} == {"performance": (6, 12), "efficiency": (8, 8)}


def test_igpu_and_dgpu_stay_separate_and_shared_memory_is_never_vram() -> None:
    record = CASES["E01-HW-004-IGPU-DGPU"]["record"]
    kinds = [g["kind"]["value"] for g in record["gpus"]]
    assert kinds == ["integrated", "discrete"]
    shared = record["gpus"][0]["memory"]["size"]["value"]
    assert vram(record)["bytes"] == record["gpus"][1]["memory"]["size"]["value"] != shared + vram(record)["bytes"]


def test_unknown_vram_is_never_zero_or_a_partial_sum() -> None:
    record = CASES["E01-HW-006-UNKNOWN-VRAM"]["record"]
    assert record["gpus"][1]["memory"]["size"]["value"] is None
    assert vram(record)["status"] == "unknown" and vram(record)["bytes"] is None


def test_every_unknown_has_a_reason_and_every_reported_value_has_evidence() -> None:
    for case in CASES.values():
        if case["collection"] != "user_data" or case["expected"]["errors"]:
            continue
        stack = [case["record"]]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if node.get("status") == "unknown":
                    assert node["unknown_reason"] in UNKNOWN_REASONS
                if node.get("status") == "reported":
                    assert node["evidence"]["source_id"] and node["evidence"]["observed_at"]
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)


def test_quantities_keep_the_source_value_and_unit() -> None:
    record = CASES["E01-HW-001-HYBRID-CPU-6P8E"]["record"]
    assert record["cpu"]["advertised_max_frequency"]["raw"] == {"value": 5.4, "unit": "GHz"}
    assert record["cpu"]["advertised_max_frequency"]["value"] == 5_400_000_000
    assert record["gpus"][1]["memory"]["size"]["raw"] == {"value": 12288, "unit": "MiB"}
    assert record["gpus"][1]["memory"]["size"]["value"] == 12288 * 1024 ** 2


def test_product_spec_has_no_unit_keys_and_observed_record_has_no_product_data() -> None:
    spec = CASES["E01-HW-016-PRODUCT-SPEC-VALID"]["record"]
    assert list(_unit_keys(spec)) == []
    observed = CASES["E01-HW-014-PRODUCT-REF-BY-ID"]["record"]
    assert all(set(ref) <= PRODUCT_REF_KEYS for ref in observed["product_refs"])


@pytest.mark.parametrize("mutate, code", [
    (lambda r: r["cpu"].update(core_types={**r["cpu"]["core_types"], "value": r["cpu"]["core_types"]["value"][:1]}),
     "core_type_cores_mismatch:cpu.core_types"),
    (lambda r: r["gpus"][1]["memory"]["size"].update(unit="MiB"), "unit_invalid:gpus[1].memory.size"),
    (lambda r: r["gpus"][0]["kind"].update(value="external"), "gpu_kind_invalid:gpus[0].kind"),
    (lambda r: r["gpus"][1]["memory"]["type"].update(value="unified"), "memory_type_invalid:gpus[1].memory.type"),
    (lambda r: r["architecture"].update(status="guessed"), "status_invalid:architecture"),
    (lambda r: r["memory"]["total"].update(value=True), "quantity_not_positive_integer:memory.total"),
])
def test_further_violations_are_caught(mutate, code) -> None:
    record = copy.deepcopy(CASES["E01-HW-001-HYBRID-CPU-6P8E"]["record"])
    mutate(record)
    assert code in validate_observed(record)


# ------------------------------------------------------------------ the document
def _doc() -> str:
    return DOC.read_text(encoding="utf-8")


def test_doc_names_every_case_reason_and_unit() -> None:
    doc = _doc()
    for case_id in CASES:
        assert f"`{case_id}`" in doc, case_id
    for reason in UNKNOWN_REASONS:
        assert f"`{reason}`" in doc, reason
    for unit in set(QUANTITY_UNITS.values()):
        assert f"`{unit}`" in doc, unit
    for key in UNIT_KEYS:
        assert f"`{key}`" in doc, key


def test_doc_documents_the_observed_vs_product_boundary() -> None:
    doc = _doc().lower()
    for phrase in ("## 5. boundary: observed device hardware and public product data", "user_data", "hardware_catalog",
                   "never copied into an observed field", "unknown revisions remain unknown until evidenced",
                   "no serials in shared product specs", "## 2. inputs", "failure behavior", "## 8. traceability"):
        assert phrase in doc, phrase


def test_doc_links_resolve() -> None:
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", _doc()):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_no_init_file_and_unique_basename() -> None:
    assert not list(DOC.parent.glob("__init__.py"))
    names = [p.name for p in ROOT.rglob("test_e01_hardware_requirements.py") if ".git" not in p.parts]
    assert names == ["test_e01_hardware_requirements.py"]


def test_doc_and_fixture_commit_no_secrets() -> None:
    for text in (_doc(), FIXTURE_PATH.read_text(encoding="utf-8")):
        for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "password"):
            assert marker not in text, marker
