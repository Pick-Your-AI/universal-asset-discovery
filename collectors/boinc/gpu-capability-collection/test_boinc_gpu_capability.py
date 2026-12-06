"""Offline tests for the BOINC <coprocs> GPU capability collection contract (#362)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from gpu_capability import (  # noqa: E402
    BACKEND_MAP,
    PRIVACY_GATED_FIELDS,
    VRAM_UNIT,
    GpuCapability,
    GpuCapabilityClaim,
    collect_gpu_capabilities,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "gpu-capability.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_host_info"
    assert fixture["vram_unit"] == "bytes"
    assert BACKEND_MAP == {k: tuple(v) for k, v in fixture["backend_map"].items()}
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        result = collect_gpu_capabilities(case["host_info"])
        expected = case["expected"]

        assert len(result.claims) == expected["claim_count"], case["case_id"]
        assert result.unknown is expected["unknown"], case["case_id"]
        assert result.partial is expected["partial"], case["case_id"]
        assert [c.backend for c in result.claims] == expected["backends"], case["case_id"]
        assert [c.runtime for c in result.claims] == expected["runtimes"], case["case_id"]
        assert [c.opencl_version for c in result.claims] == expected["opencl_versions"], case["case_id"]
        assert [c.available_vram_bytes for c in result.claims] == expected["available_vram_bytes"], case["case_id"]
        assert [c.total_vram_bytes for c in result.claims] == expected["total_vram_bytes"], case["case_id"]
        assert [c.unverified for c in result.claims] == expected["unverified"], case["case_id"]
        assert [c.unmapped for c in result.claims] == expected["unmapped"], case["case_id"]


def test_vram_is_reported_in_bytes() -> None:
    assert VRAM_UNIT == "bytes"
    result = collect_gpu_capabilities(
        "<host_info><coprocs><coproc_cuda type=\"CUDA\"><available_ram>10485760000</available_ram>"
        "<total_ram>10737418240</total_ram></coproc_cuda></coprocs></host_info>"
    )
    assert result.claims[0].available_vram_bytes == 10485760000
    assert result.claims[0].total_vram_bytes == 10737418240


def test_capabilities_are_always_unverified() -> None:
    result = collect_gpu_capabilities(
        "<host_info><coprocs><coproc_cuda type=\"CUDA\"><opencl_device_version>OpenCL 3.0 CUDA</opencl_device_version></coproc_cuda></coprocs></host_info>"
    )
    assert result.claims[0].unverified is True


def test_no_privacy_gated_identifier_leaks() -> None:
    for model in (GpuCapability, GpuCapabilityClaim):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_workload_executed_is_always_false() -> None:
    result = collect_gpu_capabilities(
        "<host_info><coprocs><coproc_cuda type=\"CUDA\"/></coprocs></host_info>"
    )
    assert result.workload_executed is False


def test_accepts_full_reply_envelope_with_etx() -> None:
    wrapped = (
        "<boinc_gui_rpc_reply>\n"
        "<host_info><coprocs><coproc_cuda type=\"CUDA\"><available_ram>10485760000</available_ram></coproc_cuda></coprocs></host_info>"
        "\n</boinc_gui_rpc_reply>\x03"
    )
    result = collect_gpu_capabilities(wrapped)
    assert len(result.claims) == 1
    assert result.claims[0].backend == "CUDA"


def test_missing_host_info_raises() -> None:
    try:
        collect_gpu_capabilities("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")
