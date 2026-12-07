"""Offline contract replay tests for UAD-E06-WP04-T01-ST01 (#466).

Replays the executable fixture at
``tests/fixtures/uad/initial-inventory/gpu-capability-normalization.json``
against ``tests/integration/compute/gpu-capability-normalization/e06_gpu_capability_normalization.py``
and verifies every planned case, refusal/boundary invariant, provenance field,
fixture digest determinism, and three-collection separation:

- ``E06G-001-TWO-SAME-MODEL-GPUS-NOT-COLLAPSED`` (positive): two same-model GPUs
  remain separate records with distinct ``slot_key`` values and distinct
  ``source_record_id`` provenance.
- ``E06G-002-IGPU-SHARED-NOT-DEDICATED`` (negative): integrated GPU shared
  memory remains ``shared`` and is never promoted to ``dedicated`` VRAM.
- ``E06G-003-DECIMAL-GB-VS-GIB-PRESERVED`` (positive): decimal ``GB`` and binary
  ``GiB`` memory units and numeric values stay verbatim without conversion.
- ``E06G-004-MISSING-VENDOR-ID-EXPLICIT-UNKNOWN`` (negative): missing
  ``vendor_id`` normalizes explicitly to ``"unknown"`` with ``enum:<index>``
  slot key rather than fabricating PCI tuple linkage.
- ``E06G-005-BACKEND-WITHOUT-DEVICE-LINK`` (negative): backend reported without
  a device link and with ``driver_api_available=False`` keeps ``vendor_id`` and
  ``device_id`` explicitly ``"unknown"`` and ``memory_value`` as ``None``.
- ``E06G-006-UNSUPPORTED-BACKEND-STAYS-UNKNOWN`` (negative): unsupported backend
  normalizes explicitly to ``"unknown"``.
- ``E06G-007-INTEGRATED-DISCRETE-DISTINCT`` (positive): integrated and discrete
  adapters remain distinct with separate slot keys and memory types.

Standard library only (Python >= 3.12) plus pytest; 100% offline; synthetic
data only.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "gpu-capability-normalization.json"
)
MODULE_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "gpu-capability-normalization"
    / "e06_gpu_capability_normalization.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "gpu-capability-normalization.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP04-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_MODULE_NAME = "uad_e06_wp04_t01_gpu_capability_normalization"
_SPEC = importlib.util.spec_from_file_location(_MODULE_NAME, MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None, f"cannot load {MODULE_PATH}"
_MOD = sys.modules.get(_MODULE_NAME)
if _MOD is None:
    _MOD = importlib.util.module_from_spec(_SPEC)
    sys.modules[_SPEC.name] = _MOD
    _SPEC.loader.exec_module(_MOD)

ADAPTER_VERSION: str = _MOD.ADAPTER_VERSION
REQUIRED_PROVENANCE_FIELDS: tuple[str, ...] = _MOD.REQUIRED_PROVENANCE_FIELDS
SCHEMA_VERSION: str = _MOD.SCHEMA_VERSION
SUPPORTED_BACKENDS: frozenset[str] = _MOD.SUPPORTED_BACKENDS
GpuNormalizationReplay = _MOD.GpuNormalizationReplay
GpuRecord = _MOD.GpuRecord
check_fixture_metadata = _MOD.check_fixture_metadata
normalize_entry = _MOD.normalize_entry
preserve_provenance = _MOD.preserve_provenance

EXPECTED_CASE_IDS = (
    "E06G-001-TWO-SAME-MODEL-GPUS-NOT-COLLAPSED",
    "E06G-002-IGPU-SHARED-NOT-DEDICATED",
    "E06G-003-DECIMAL-GB-VS-GIB-PRESERVED",
    "E06G-004-MISSING-VENDOR-ID-EXPLICIT-UNKNOWN",
    "E06G-005-BACKEND-WITHOUT-DEVICE-LINK",
    "E06G-006-UNSUPPORTED-BACKEND-STAYS-UNKNOWN",
    "E06G-007-INTEGRATED-DISCRETE-DISTINCT",
)

EXPECTED_CASE_KINDS = {
    "E06G-001-TWO-SAME-MODEL-GPUS-NOT-COLLAPSED": "positive",
    "E06G-002-IGPU-SHARED-NOT-DEDICATED": "negative",
    "E06G-003-DECIMAL-GB-VS-GIB-PRESERVED": "positive",
    "E06G-004-MISSING-VENDOR-ID-EXPLICIT-UNKNOWN": "negative",
    "E06G-005-BACKEND-WITHOUT-DEVICE-LINK": "negative",
    "E06G-006-UNSUPPORTED-BACKEND-STAYS-UNKNOWN": "negative",
    "E06G-007-INTEGRATED-DISCRETE-DISTINCT": "positive",
}

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
SHA256_RE = re.compile(r"^[\da-f]{64}$")

FORBIDDEN_SECRET_MARKERS = (
    "PRIVATE KEY-----",
    "ghp_",
    "github_pat_",
    "sk_live_",
    "xoxb-",
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case_id {case_id}")


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    replay = GpuNormalizationReplay()
    return replay.replay(
        case["entries"],
        driver_api_available=case["driver_api_available"],
    )


def _synthetic_entry(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "device_uuid": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "source_id": "synthetic:test-collector",
        "source_record_id": "synthetic-gpu-record-example",
        "observed_at": "2026-06-15T12:00:00Z",
        "ingested_at": "2026-06-15T12:01:00Z",
        "vendor_id": "10de",
        "device_id": "2684",
        "model": "Synthetic Test GPU",
        "backend": "boinc:cuda",
        "memory": {"value": 16, "unit": "GB", "type": "dedicated"},
        "adapter_kind": "discrete",
    }
    base.update(overrides)
    return base


# ------------------------------------------------ fixture structure & digest


def test_fixture_exists_metadata_and_digest_deterministic() -> None:
    assert FIXTURE_PATH.is_file(), f"missing fixture: {FIXTURE_PATH}"
    fixture = _load_fixture()
    check_fixture_metadata(fixture)

    assert fixture["fixture_id"] == "gpu-capability-normalization.v1"
    assert fixture["schema_version"] == SCHEMA_VERSION
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["passive_phase"] == "1-only"

    digest_first = _fixture_digest()
    digest_second = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert SHA256_RE.fullmatch(digest_first)
    assert digest_first == digest_second


def test_fixture_cases_inventory_and_synthetic_provenance() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = tuple(case["case_id"] for case in cases)

    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert case_ids == EXPECTED_CASE_IDS

    for case in cases:
        cid = case["case_id"]
        assert case["kind"] == EXPECTED_CASE_KINDS[cid], cid
        assert isinstance(case["driver_api_available"], bool), cid
        assert isinstance(case["entries"], list) and case["entries"], cid
        assert isinstance(case["expected"], dict) and case["expected"], cid
        for entry in case["entries"]:
            assert UUID_RE.fullmatch(entry["device_uuid"]), cid
            assert entry["source_id"].startswith("synthetic:"), cid
            assert entry["source_record_id"], cid
            assert entry["observed_at"].endswith("Z"), cid
            assert entry["ingested_at"].endswith("Z"), cid


def test_fixture_has_no_secrets_and_stays_in_user_data_collection() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw_text, marker
    for forbidden_key in ("password", "api_key", "secret", "hardware_catalog", "software_catalog"):
        assert f'"{forbidden_key}"' not in raw_text, forbidden_key
    assert THREE_COLLECTIONS_PATH.is_file()
    assert DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()
    assert "gpu-capability-normalization.json" in WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "gpu-capability-normalization.json" in DOC_PATH.read_text(encoding="utf-8")


# -------------------------------------------- full replay across all 7 cases


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_fixture_case_replay_universal_invariants(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    result = _replay_case(case)

    assert result["schema_version"] == SCHEMA_VERSION
    assert result["control_log"] == []
    records = result["records"]
    assert len(records) == len(case["entries"])

    for raw_entry, record in zip(case["entries"], records, strict=True):
        assert record["driver_api_available"] is case["driver_api_available"]
        restored = GpuRecord(**record)
        assert preserve_provenance(restored) is True
        assert record["provenance"] == {
            "device_uuid": raw_entry["device_uuid"],
            "source_id": raw_entry["source_id"],
            "source_record_id": raw_entry["source_record_id"],
            "observed_at": raw_entry["observed_at"],
            "ingested_at": raw_entry["ingested_at"],
            "adapter_version": ADAPTER_VERSION,
            "schema_version": SCHEMA_VERSION,
        }


def test_e06g_001_two_same_model_gpus_not_collapsed() -> None:
    case = _case_by_id(_load_fixture(), "E06G-001-TWO-SAME-MODEL-GPUS-NOT-COLLAPSED")
    expected = case["expected"]
    records = _replay_case(case)["records"]

    assert len(records) == expected["record_count"] == 2
    slot_keys = [r["slot_key"] for r in records]
    assert len(set(slot_keys)) == expected["distinct_slot_keys"] == 2
    assert slot_keys == ["pci:10de:2684:0", "pci:10de:2684:1"]
    assert [r["provenance"]["source_record_id"] for r in records] == expected["distinct_source_records"]
    assert all(r["model"] == "Synthetic RTX" for r in records)
    assert all(r["adapter_kind"] == "discrete" for r in records)
    assert all(r["memory_type"] == "dedicated" for r in records)
    assert all(r["memory_unit"] == "GB" and r["memory_value"] == 24.0 for r in records)


def test_e06g_002_igpu_shared_memory_not_promoted_to_dedicated() -> None:
    case = _case_by_id(_load_fixture(), "E06G-002-IGPU-SHARED-NOT-DEDICATED")
    expected = case["expected"]
    records = _replay_case(case)["records"]

    assert len(records) == 1
    rec = records[0]
    assert rec["slot_key"] == "pci:8086:46a6:0"
    assert rec["adapter_kind"] == expected["adapter_kind"] == "integrated"
    assert rec["memory_type"] == expected["memory_type"] == "shared"
    assert rec["memory_type"] != "dedicated"
    assert rec["memory_unit"] == expected["memory_unit"] == "GB"
    assert rec["memory_value"] == 16.0
    assert rec["backend"] == "fah:opencl"


def test_e06g_003_decimal_gb_vs_gib_preserved_verbatim() -> None:
    case = _case_by_id(_load_fixture(), "E06G-003-DECIMAL-GB-VS-GIB-PRESERVED")
    expected = case["expected"]
    records = _replay_case(case)["records"]

    assert len(records) == 2
    assert [r["memory_unit"] for r in records] == expected["units"] == ["GB", "GiB"]
    assert [r["memory_value"] for r in records] == expected["values"] == [8.0, 8.0]
    assert [r["slot_key"] for r in records] == ["pci:1002:73bf:0", "pci:10de:2216:1"]


def test_e06g_004_missing_vendor_id_explicit_unknown_no_fabricated_pci() -> None:
    case = _case_by_id(_load_fixture(), "E06G-004-MISSING-VENDOR-ID-EXPLICIT-UNKNOWN")
    expected = case["expected"]
    records = _replay_case(case)["records"]

    assert len(records) == 1
    rec = records[0]
    assert rec["vendor_id"] == expected["vendor_id"] == "unknown"
    assert rec["device_id"] == "1234"
    assert rec["slot_key"].startswith(expected["slot_key_prefix"])
    assert rec["slot_key"] == "enum:0"


def test_e06g_005_backend_without_device_link_keeps_unknown_and_null_memory() -> None:
    case = _case_by_id(_load_fixture(), "E06G-005-BACKEND-WITHOUT-DEVICE-LINK")
    expected = case["expected"]
    records = _replay_case(case)["records"]

    assert len(records) == 1
    rec = records[0]
    assert rec["vendor_id"] == expected["vendor_id"] == "unknown"
    assert rec["device_id"] == expected["device_id"] == "unknown"
    assert rec["memory_value"] is expected["memory_value"] is None
    assert rec["driver_api_available"] is expected["driver_api_available"] is False
    assert rec["memory_unit"] == "unknown"
    assert rec["memory_type"] == "unknown"
    assert rec["adapter_kind"] == "unknown"
    assert rec["model"] == "unreported"
    assert rec["backend"] == "boinc:cuda"
    assert rec["slot_key"] == "enum:0"


def test_e06g_006_unsupported_backend_stays_unknown() -> None:
    case = _case_by_id(_load_fixture(), "E06G-006-UNSUPPORTED-BACKEND-STAYS-UNKNOWN")
    expected = case["expected"]
    records = _replay_case(case)["records"]

    assert len(records) == 1
    rec = records[0]
    assert rec["backend"] == expected["backend"] == "unknown"
    assert rec["slot_key"] == "pci:10de:2684:0"


def test_e06g_007_integrated_and_discrete_adapters_remain_distinct() -> None:
    case = _case_by_id(_load_fixture(), "E06G-007-INTEGRATED-DISCRETE-DISTINCT")
    expected = case["expected"]
    records = _replay_case(case)["records"]

    assert len(records) == 2
    assert [r["adapter_kind"] for r in records] == expected["adapter_kinds"] == ["integrated", "discrete"]
    assert [r["memory_type"] for r in records] == ["shared", "dedicated"]
    assert [r["slot_key"] for r in records] == ["pci:8086:46a6:0", "pci:10de:2684:1"]


# ----------------------------------------- refusal, boundary, and edge cases


@pytest.mark.parametrize(
    "bad_metadata",
    [
        {"synthetic_only": False, "contains_real_pii_or_serials": False, "passive_phase": "1-only"},
        {"synthetic_only": True, "contains_real_pii_or_serials": True, "passive_phase": "1-only"},
        {"synthetic_only": True, "contains_real_pii_or_serials": False, "passive_phase": "2-active"},
        {},
    ],
)
def test_check_fixture_metadata_refuses_non_synthetic_or_non_passive(
    bad_metadata: dict[str, Any],
) -> None:
    with pytest.raises(AssertionError):
        check_fixture_metadata(bad_metadata)


@pytest.mark.parametrize("backend", sorted(SUPPORTED_BACKENDS))
def test_supported_backends_preserved_verbatim(backend: str) -> None:
    rec = normalize_entry(
        _synthetic_entry(backend=backend),
        index=0,
        driver_api_available=True,
    )
    assert rec.backend == backend


@pytest.mark.parametrize("unsupported_backend", ["", None, "vulkan", "metal", "rocm", "boinc:hip"])
def test_unsupported_backends_normalize_to_unknown(unsupported_backend: Any) -> None:
    rec = normalize_entry(
        _synthetic_entry(backend=unsupported_backend),
        index=0,
        driver_api_available=True,
    )
    assert rec.backend == "unknown"


def test_missing_device_id_with_vendor_falls_back_to_enum_slot_key() -> None:
    rec = normalize_entry(
        _synthetic_entry(vendor_id="10de", device_id=""),
        index=3,
        driver_api_available=True,
    )
    assert rec.vendor_id == "10de"
    assert rec.device_id == "unknown"
    assert rec.slot_key == "enum:3"


def test_missing_memory_depends_on_driver_api_availability() -> None:
    entry = _synthetic_entry()
    entry.pop("memory")

    without_driver = normalize_entry(entry, index=0, driver_api_available=False)
    assert without_driver.memory_value is None
    assert without_driver.memory_unit == "unknown"
    assert without_driver.memory_type == "unknown"

    with_driver = normalize_entry(entry, index=0, driver_api_available=True)
    assert with_driver.memory_value == 0.0
    assert with_driver.memory_unit == "unreported"
    assert with_driver.memory_type == "unknown"


def test_unrecognized_memory_type_and_adapter_kind_stay_unknown() -> None:
    rec = normalize_entry(
        _synthetic_entry(
            memory={"value": 12, "unit": "GiB", "type": "unified"},
            adapter_kind="virtual",
        ),
        index=1,
        driver_api_available=True,
    )
    assert rec.memory_value == 12.0
    assert rec.memory_unit == "GiB"
    assert rec.memory_type == "unknown"
    assert rec.adapter_kind == "unknown"


def test_preserve_provenance_rejects_missing_or_empty_required_field() -> None:
    rec = normalize_entry(_synthetic_entry(), index=0, driver_api_available=True)
    assert preserve_provenance(rec) is True

    for field_name in REQUIRED_PROVENANCE_FIELDS:
        broken_prov = dict(rec.provenance)
        broken_prov[field_name] = ""
        broken = GpuRecord(
            slot_key=rec.slot_key,
            vendor_id=rec.vendor_id,
            device_id=rec.device_id,
            model=rec.model,
            backend=rec.backend,
            memory_value=rec.memory_value,
            memory_unit=rec.memory_unit,
            memory_type=rec.memory_type,
            adapter_kind=rec.adapter_kind,
            driver_api_available=rec.driver_api_available,
            provenance=broken_prov,
        )
        assert preserve_provenance(broken) is False, field_name

        missing_prov = dict(rec.provenance)
        missing_prov.pop(field_name)
        missing = GpuRecord(
            slot_key=rec.slot_key,
            vendor_id=rec.vendor_id,
            device_id=rec.device_id,
            model=rec.model,
            backend=rec.backend,
            memory_value=rec.memory_value,
            memory_unit=rec.memory_unit,
            memory_type=rec.memory_type,
            adapter_kind=rec.adapter_kind,
            driver_api_available=rec.driver_api_available,
            provenance=missing_prov,
        )
        assert preserve_provenance(missing) is False, field_name


def test_gpu_record_is_immutable() -> None:
    rec = normalize_entry(_synthetic_entry(), index=0, driver_api_available=True)
    with pytest.raises(FrozenInstanceError):
        rec.backend = "fah:cuda"  # type: ignore[misc]
