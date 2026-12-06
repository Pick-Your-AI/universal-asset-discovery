"""Offline tests for the BOINC <coprocs> GPU discovery contract (#358)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from gpu_discovery import (  # noqa: E402
    BACKEND_MAP,
    PRIVACY_GATED_FIELDS,
    VRAM_UNIT,
    GpuClaim,
    GpuDiscovery,
    discover_gpus,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "gpu.json"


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
        result = discover_gpus(case["host_info"])
        expected = case["expected"]

        assert len(result.claims) == expected["claim_count"], case["case_id"]
        assert result.unknown is expected["unknown"], case["case_id"]
        assert result.partial is expected["partial"], case["case_id"]
        assert [c.vendor for c in result.claims] == expected["vendors"], case["case_id"]
        assert [c.backend for c in result.claims] == expected["backends"], case["case_id"]
        assert [c.available_ram_bytes for c in result.claims] == expected["vram_bytes"], case["case_id"]
        assert [c.unmapped for c in result.claims] == expected["unmapped"], case["case_id"]
        if "ordinals" in expected:
            assert [c.ordinal for c in result.claims] == expected["ordinals"], case["case_id"]
        if "names" in expected:
            assert [c.name for c in result.claims] == expected["names"], case["case_id"]


def test_vram_is_reported_in_bytes() -> None:
    assert VRAM_UNIT == "bytes"
    result = discover_gpus(
        "<host_info><coprocs><coproc_cuda><count>1</count><name>M</name>"
        "<available_ram>10485760000</available_ram></coproc_cuda></coprocs></host_info>"
    )
    assert result.claims[0].available_ram_bytes == 10485760000


def test_same_model_gpus_are_never_merged() -> None:
    result = discover_gpus(
        "<host_info><coprocs><coproc_cuda><count>2</count><name>Same Model</name>"
        "<available_ram>10485760000</available_ram></coproc_cuda></coprocs></host_info>"
    )
    assert len(result.claims) == 2
    assert [c.ordinal for c in result.claims] == [0, 1]
    assert result.claims[0].name == result.claims[1].name == "Same Model"


def test_unmapped_accelerator_is_preserved() -> None:
    result = discover_gpus(
        "<host_info><coprocs><coproc_hidden_accel><count>1</count>"
        "<name>Driver-Hidden Accelerator</name></coproc_hidden_accel></coprocs></host_info>"
    )
    assert len(result.claims) == 1
    assert result.claims[0].unmapped is True
    assert result.claims[0].vendor is None
    assert result.claims[0].backend is None
    assert result.unknown is False


def test_no_privacy_gated_identifier_leaks() -> None:
    claim_fields = {f.name for f in fields(GpuClaim)}
    discovery_fields = {f.name for f in fields(GpuDiscovery)}
    assert claim_fields.isdisjoint(PRIVACY_GATED_FIELDS)
    assert discovery_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_workload_executed_is_always_false() -> None:
    result = discover_gpus(
        "<host_info><coprocs><coproc_cuda><count>1</count><name>M</name></coproc_cuda></coprocs></host_info>"
    )
    assert result.workload_executed is False


def test_accepts_full_reply_envelope_with_etx() -> None:
    wrapped = (
        "<boinc_gui_rpc_reply>\n"
        "<host_info><coprocs><coproc_cuda><count>1</count><name>M</name>"
        "<available_ram>10485760000</available_ram></coproc_cuda></coprocs></host_info>"
        "\n</boinc_gui_rpc_reply>\x03"
    )
    result = discover_gpus(wrapped)
    assert len(result.claims) == 1
    assert result.claims[0].vendor == "NVIDIA"


def test_missing_host_info_raises() -> None:
    try:
        discover_gpus("<boinc_gui_rpc_reply></boinc_gui_rpc_reply>")
    except ValueError:
        pass
    else:
        raise AssertionError("missing <host_info> must raise ValueError")


def test_claims_are_frozen_typed_results() -> None:
    result = discover_gpus(
        "<host_info><coprocs><coproc_cuda><count>1</count><name>M</name></coproc_cuda></coprocs></host_info>"
    )
    assert isinstance(result, GpuDiscovery)
    assert isinstance(result.claims[0], GpuClaim)
