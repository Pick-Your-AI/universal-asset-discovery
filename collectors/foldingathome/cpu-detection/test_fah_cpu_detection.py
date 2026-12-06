"""Offline tests for the Folding@home v8.5 CPU detection contract (#414)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
FOLDING_DIR = HERE.parent
for directory in (HERE, FOLDING_DIR):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from cpu_models import (  # noqa: E402
    VENDOR_MARKERS,
    CpuObservation,
)
from cpu_detector import (  # noqa: E402
    assert_no_probe_modules_loaded,
    derive_vendor,
    detect_cpu,
)
from client import BoundaryError  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "cpu.json"

PRIVACY_GATED_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "device_id", "serial_number", "tenant_id", "uuid"}
)


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["cpu_fields"] == ["cpu", "cpu_brand", "cpus"]
    assert VENDOR_MARKERS == fixture["vendor_markers"]
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        observation = detect_cpu({"info": case["info"]})
        expected = case["expected"]

        assert observation.architecture == expected["architecture"], case["case_id"]
        assert observation.vendor == expected["vendor"], case["case_id"]
        assert observation.brand == expected["brand"], case["case_id"]
        assert observation.logical_processors == expected["logical_processors"], case["case_id"]
        assert observation.physical_cores is None, case["case_id"]
        assert observation.quality_state.value == expected["quality"], case["case_id"]


def test_logical_processors_never_treated_as_cores() -> None:
    observation = detect_cpu(
        {"info": {"version": "8.5.7", "cpu": "amd64", "cpu_brand": "Intel(R) Core(TM) i7", "cpus": 20}}
    )
    assert observation.logical_processors == 20
    assert observation.physical_cores is None


def test_vendor_derivation_is_brand_only() -> None:
    assert derive_vendor("Intel(R) Core(TM) i7-12800H") == "Intel"
    assert derive_vendor("AMD Ryzen 9 7950X") == "AMD"
    assert derive_vendor("Apple M1") == "Apple"
    assert derive_vendor("QEMU Virtual CPU version 2.5+") == "QEMU"
    assert derive_vendor("Synthetic CPU Brand String") is None
    assert derive_vendor(None) is None


def test_absent_cpu_fields_are_unknown() -> None:
    observation = detect_cpu({"info": {"version": "8.5.7"}})
    assert observation.architecture is None
    assert observation.vendor is None
    assert observation.brand is None
    assert observation.logical_processors is None
    assert observation.quality_state.value == "unknown"


def test_no_privacy_gated_identifier_leaks() -> None:
    observation_fields = {f.name for f in fields(CpuObservation)}
    assert observation_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_workload_executed_is_always_false() -> None:
    observation = detect_cpu(
        {"info": {"version": "8.5.7", "cpu": "amd64", "cpu_brand": "Intel", "cpus": 8}}
    )
    assert observation.workload_executed is False


def test_no_probe_modules_loaded() -> None:
    assert_no_probe_modules_loaded()


def test_malformed_snapshot_fails_closed() -> None:
    try:
        detect_cpu({"info": {}})
    except BoundaryError:
        pass
    else:
        raise AssertionError("missing info.version must fail closed")
