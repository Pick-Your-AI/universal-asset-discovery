"""Offline tests for the Folding@home hardware metadata contract (#420)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
FOLDING_DIR = HERE.parent
for directory in (HERE, FOLDING_DIR):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from fah_hardware_metadata import (  # noqa: E402
    FORBIDDEN_CATALOG_KEYS,
    HardwareMetadataError,
    assert_catalog_admissible,
    normalize_hardware,
)
from client import BoundaryError  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "hardware.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _facts_by_kind(result, kind: str) -> list[dict]:
    return [fact for fact in result.catalog_facts if fact["kind"] == kind]


def _fact_by_kind(result, kind: str) -> dict:
    matches = _facts_by_kind(result, kind)
    return matches[0] if matches else {}


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert FORBIDDEN_CATALOG_KEYS == set(fixture["forbidden_catalog_keys"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        result = normalize_hardware({"info": case["info"]})
        expected = case["expected"]

        if "cpu" in expected:
            cpu = _fact_by_kind(result, "cpu")
            assert cpu["architecture"] == expected["cpu"]["architecture"], case["case_id"]
            assert cpu["brand"] == expected["cpu"]["brand"], case["case_id"]
            assert cpu["logical_processors"] == expected["cpu"]["logical_processors"], case["case_id"]

        if "os" in expected:
            os_fact = _fact_by_kind(result, "os")
            assert os_fact["name"] == expected["os"]["name"], case["case_id"]
            assert os_fact["version"] == expected["os"]["version"], case["case_id"]

        if "gpus" in expected:
            gpu_facts = _facts_by_kind(result, "gpu")
            assert len(gpu_facts) == len(expected["gpus"]), case["case_id"]
            for fact, exp_gpu in zip(gpu_facts, expected["gpus"]):
                assert fact["vendor"] == exp_gpu["vendor"], case["case_id"]
                assert fact["device"] == exp_gpu["device"], case["case_id"]
                assert fact["pci_bus"] == exp_gpu["pci_bus"], case["case_id"]
                assert fact["pci_slot"] == exp_gpu["pci_slot"], case["case_id"]
                assert fact["vram_bytes"] == exp_gpu["vram_bytes"], case["case_id"]

        assert result.unknown_fields == tuple(expected["unknown_fields"]), case["case_id"]
        assert result.workload_executed is expected["workload_executed"], case["case_id"]


def test_claims_carry_provenance_and_unverified() -> None:
    result = normalize_hardware(
        {"info": {"version": "8.5.7", "cpu": "amd64", "cpu_brand": "Intel", "cpus": 16}}
    )
    arch = next(c for c in result.claims if c.field == "architecture")
    assert arch.source_field == "cpu"
    assert arch.source_value == "amd64"
    assert arch.unverified is True
    assert arch.value == "amd64"


def test_large_vram_is_preserved_exactly() -> None:
    result = normalize_hardware(
        {"info": {"version": "8.5.7", "gpus": [{"vendor": "AMD", "vram_bytes": 1125899906842624}]}}
    )
    gpu = _fact_by_kind(result, "gpu")
    assert gpu["vram_bytes"] == 1125899906842624


def test_serial_is_redacted_from_catalog_facts() -> None:
    result = normalize_hardware(
        {"info": {"version": "8.5.7", "gpus": [
            {"vendor": "Apple", "device": "Apple M1 GPU", "vram_bytes": 1099511627776,
             "serial_number": "synthetic-serial-12345"}
        ]}}
    )
    gpu = _fact_by_kind(result, "gpu")
    assert "serial_number" not in gpu
    assert_catalog_admissible(gpu)  # must not raise


def test_assert_catalog_admissible_rejects_forbidden_keys() -> None:
    try:
        assert_catalog_admissible({"kind": "gpu", "serial_number": "leak"})
    except HardwareMetadataError:
        pass
    else:
        raise AssertionError("forbidden key must be rejected")


def test_malformed_snapshot_fails_closed() -> None:
    try:
        normalize_hardware({"info": {}})
    except BoundaryError:
        pass
    else:
        raise AssertionError("missing info.version must fail closed")
