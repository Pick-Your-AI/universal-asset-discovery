"""Offline tests for the GPU capability normalization contract (#443).

Covers two same-model GPUs never collapsed, iGPU shared memory never
promoted to dedicated VRAM, decimal GB versus GiB preserved, missing
vendor ID explicit, backend reported without a device link, unsupported
backends staying unknown, and integrated/discrete staying distinct — all
with provenance preserved and no driver API assumptions. Standard
library only (Python 3.12+); zero secrets; no __init__.py in this
directory (flat import).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from e06_gpu_capability_normalization import (  # noqa: E402
    GpuNormalizationReplay,
    GpuRecord,
    check_fixture_metadata,
    preserve_provenance,
)

ROOT = MODULE_DIR.parents[3]  # tests/integration/compute/gpu-capability-normalization -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "gpu-capability-normalization.json"
GPU_DOC = ROOT / "docs" / "planning" / "initial-inventory" / "gpu-capability-normalization.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _replay(fixture: dict, case: dict) -> dict:
    replay = GpuNormalizationReplay()
    return replay.replay(case["entries"], driver_api_available=case["driver_api_available"])


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["cases"]) == 7


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        result = _replay(fixture, case)
        records = result["records"]
        if "record_count" in expected:
            assert len(records) == expected["record_count"], case["case_id"]
        if "distinct_slot_keys" in expected:
            slot_keys = [record["slot_key"] for record in records]
            assert len(set(slot_keys)) == expected["distinct_slot_keys"], case["case_id"]
        if "distinct_source_records" in expected:
            source_records = [record["provenance"]["source_record_id"] for record in records]
            assert source_records == expected["distinct_source_records"], case["case_id"]
        if "adapter_kind" in expected:
            assert records[0]["adapter_kind"] == expected["adapter_kind"], case["case_id"]
        if "memory_type" in expected:
            assert records[0]["memory_type"] == expected["memory_type"], case["case_id"]
        if "memory_unit" in expected:
            assert records[0]["memory_unit"] == expected["memory_unit"], case["case_id"]
        if "units" in expected:
            assert [record["memory_unit"] for record in records] == expected["units"], case["case_id"]
        if "values" in expected:
            assert [record["memory_value"] for record in records] == expected["values"], case["case_id"]
        if "vendor_id" in expected:
            assert records[0]["vendor_id"] == expected["vendor_id"], case["case_id"]
        if "device_id" in expected:
            assert records[0]["device_id"] == expected["device_id"], case["case_id"]
        if "memory_value" in expected and expected["memory_value"] is None:
            assert records[0]["memory_value"] is None, case["case_id"]
        if "driver_api_available" in expected:
            assert records[0]["driver_api_available"] == expected["driver_api_available"], case["case_id"]
        if "slot_key_prefix" in expected:
            assert records[0]["slot_key"].startswith(expected["slot_key_prefix"]), case["case_id"]
        if "backend" in expected:
            assert records[0]["backend"] == expected["backend"], case["case_id"]
        if "adapter_kinds" in expected:
            assert [record["adapter_kind"] for record in records] == expected["adapter_kinds"], case["case_id"]
        for record in records:
            restored = GpuRecord(
                slot_key=record["slot_key"],
                vendor_id=record["vendor_id"],
                device_id=record["device_id"],
                model=record["model"],
                backend=record["backend"],
                memory_value=record["memory_value"],
                memory_unit=record["memory_unit"],
                memory_type=record["memory_type"],
                adapter_kind=record["adapter_kind"],
                driver_api_available=record["driver_api_available"],
                provenance=record["provenance"],
            )
            assert preserve_provenance(restored), case["case_id"]
        assert result["control_log"] == [], case["case_id"]


def test_shared_memory_never_promoted_to_dedicated() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "E06G-002-IGPU-SHARED-NOT-DEDICATED")
    result = _replay(fixture, case)
    record = result["records"][0]
    assert record["memory_type"] == "shared"
    assert record["memory_type"] != "dedicated"


def test_units_never_converted_between_decimal_and_binary() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "E06G-003-DECIMAL-GB-VS-GIB-PRESERVED")
    result = _replay(fixture, case)
    units = [record["memory_unit"] for record in result["records"]]
    assert units == ["GB", "GiB"]
    assert len(set(units)) == 2


def test_same_model_gpus_never_collapsed_by_label() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "E06G-001-TWO-SAME-MODEL-GPUS-NOT-COLLAPSED")
    result = _replay(fixture, case)
    models = [record["model"] for record in result["records"]]
    assert models == ["Synthetic RTX", "Synthetic RTX"]
    assert len(result["records"]) == 2
    assert len({record["slot_key"] for record in result["records"]}) == 2


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return GPU_DOC.read_text(encoding="utf-8")


def test_doc_input_contract_covers_fields() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN input -->", 1)[1].split("<!-- END input -->", 1)[0]
    for phrase in ("vendor_id", "device_id", "backend", "memory.value", "memory.type",
                   "adapter_kind", "driver_api_available"):
        assert phrase in block, phrase


def test_doc_output_and_rules() -> None:
    doc = _doc()
    output = doc.split("<!-- BEGIN output -->", 1)[1].split("<!-- END output -->", 1)[0]
    for phrase in ("slot_key", "memory_unit", "memory_type", "provenance", "adapter_kind"):
        assert phrase in output, phrase
    rules = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    for phrase in ("never collapsed by model label", "never promoted to dedicated VRAM",
                   "never merged or converted", "never fabricated identifiers", "stay `unknown`"):
        assert phrase in rules, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (GPU_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
