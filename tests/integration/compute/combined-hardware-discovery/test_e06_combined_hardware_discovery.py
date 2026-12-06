"""Tests for the combined hardware discovery harness (#441).

Replays identity-bound BOINC + Folding@home observations (through the #440
harness) into one time-stamped hardware view per (tenant, device UUID) with
separate source links; either source alone works; field disagreements are
retained per source; distinct device UUIDs never collapse by hostname;
identical hostnames in separate tenants stay separate. Passive Phase 1
only: synthetic replay, no workload/credentials/live endpoints/execution.
Standard library only (Python 3.12+).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))

import e06_combined_hardware_discovery as chd  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "combined-hardware-discovery.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _case(case_id: str) -> dict:
    return next(case for case in CASES if case["case_id"] == case_id)


def test_fixture_metadata_is_synthetic_and_pinned() -> None:
    chd.check_fixture_metadata(FIXTURE)


def test_both_sources_union_with_separate_links_and_retained_disagreement() -> None:
    case = _case("chd-01-both-sources-union")
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
    expected = case["expected"]

    views = replay.viewer().views()
    assert len(views) == expected["view_count"]
    device_uuid = case["scenarios"]["boinc"]["device_uuid"]
    view = replay.viewer().view(case["tenant_id"], device_uuid)
    assert view is not None
    assert [link.source_id for link in view.source_links] == expected["source_links"]
    assert len(view.fields["cpu_model"]) == expected["cpu_model_entries"]
    assert len({entry.value for entry in view.fields["cpu_model"]}) == expected["cpu_model_distinct_values"]
    assert len(view.fields["gpu_count"]) == expected["gpu_count_values"]
    assert list(replay.viewer().disagreements(case["tenant_id"], device_uuid)) == expected["disagreement_fields"]
    # Both source records retained, not merged or dropped.
    assert {(entry.source_id, entry.value) for entry in view.fields["gpu_count"]} == {
        ("boinc", 1),
        ("foldingathome", 2),
    }


def test_either_source_alone_works() -> None:
    for case_id in ("chd-02-boinc-alone", "chd-03-fah-alone"):
        case = _case(case_id)
        replay = chd.CombinedHardwareReplay()
        replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
        expected = case["expected"]
        assert len(replay.viewer().views()) == expected["view_count"]
        for (tenant, uuid), view in replay.viewer().views().items():
            assert [link.source_id for link in view.source_links] == expected["source_links"]


def test_same_device_replayed_twice_updates_view_and_retains_records() -> None:
    case = _case("chd-04-same-device-twice")
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at_first"], case["scenarios"])
    replay.replay_adapters(case["tenant_id"], case["generated_at_second"], case["scenarios"])
    expected = case["expected"]

    assert len(replay.viewer().views()) == expected["view_count"]
    device_uuid = case["scenarios"]["boinc"]["device_uuid"]
    view = replay.viewer().view(case["tenant_id"], device_uuid)
    assert view.generated_at == expected["final_generated_at"]
    assert [link.source_id for link in view.source_links] == expected["source_links"]
    assert len(view.fields["gpu_count"]) == expected["gpu_count_values"]


def test_distinct_devices_never_collapse_by_hostname() -> None:
    case = _case("chd-05-distinct-devices-same-hostname")
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_first"])
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_second"])
    assert len(replay.viewer().views()) == case["expected"]["view_count"]
    hostnames = {
        tuple(entry.value for entry in view.fields.get("hostname", ()))
        for view in replay.viewer().views().values()
    }
    assert hostnames == {("shared-hostname",)}


def test_identical_hostnames_in_separate_tenants_stay_separate() -> None:
    case = _case("chd-06-identical-hostnames-separate-tenants")
    expected = case["expected"]
    for tenant in (case["tenant_id_first"], case["tenant_id_second"]):
        replay = chd.CombinedHardwareReplay()
        replay.replay_adapters(tenant, case["generated_at"], case["scenarios"])
        assert len(replay.viewer().views()) == 1
        uuid = case["scenarios"]["boinc"]["device_uuid"]
        assert replay.viewer().view(tenant, uuid) is not None

    both = chd.CombinedHardwareReplay()
    both.replay_adapters(case["tenant_id_first"], case["generated_at"], case["scenarios"])
    both.replay_adapters(case["tenant_id_second"], case["generated_at"], case["scenarios"])
    assert len(both.viewer().views()) == expected["view_count"]
    assert both.viewer().view(case["tenant_id_first"], case["scenarios"]["boinc"]["device_uuid"]) is not None
    assert both.viewer().view(case["tenant_id_second"], case["scenarios"]["boinc"]["device_uuid"]) is not None


def test_provenance_preserved_on_every_admitted_observation() -> None:
    case = _case("chd-07-provenance-preserved")
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
    expected = case["expected"]
    view = replay.viewer().view(case["tenant_id"], case["scenarios"]["boinc"]["device_uuid"])
    assert view is not None
    link = view.source_links[0]
    assert link.observed_at == expected["observed_at"]
    assert link.ingested_at == expected["ingested_at"]
    assert link.adapter_version == expected["adapter_version"]
    assert link.schema_version == expected["schema_version"]
    assert link.source_record_id == expected["source_record_id"]
    assert view.device_uuid == case["scenarios"]["boinc"]["device_uuid"]


def test_440_module_loads_with_sys_modules_guardrail() -> None:
    module = sys.modules.get("e06_boinc_fah_adapter_integration_440")
    assert module is not None, "sys.modules must be registered before exec_module"
    assert module.BOINC_SPEC.adapter_id == "boinc"
    assert module.FAH_SPEC.adapter_id == "foldingathome"


def test_passive_phase_1_boundaries_hold() -> None:
    replay = chd.CombinedHardwareReplay()
    case = _case("chd-01-both-sources-union")
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
    assert replay._replay.control_log == []  # zero control traps executed
    for entry in replay._replay.outbound_log:
        assert "allowlisted_read" in entry or "unsupported" in entry
        assert "control" not in entry
    # Passive Phase 1: the fixture explicitly negates workload, credentials,
    # live endpoints and execution claims.
    dumped = json.dumps(FIXTURE)
    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in dumped, phrase


def test_malformed_observations_fail_closed() -> None:
    viewer = chd.CombinedHardwareViewer()
    with pytest.raises(chd.CombinedHardwareError, match="tenant_id must be"):
        viewer.add_observation("", "uuid", "2026-02-10T10:00:00Z", {})
    with pytest.raises(chd.CombinedHardwareError, match="device_uuid must be"):
        viewer.add_observation("tenant", "", "2026-02-10T10:00:00Z", {})
    with pytest.raises(chd.CombinedHardwareError, match="generated_at must be"):
        viewer.add_observation("tenant", "uuid", "", {})
    incomplete = {"device_uuid": "uuid", "source_id": "boinc"}
    assert viewer.add_observation("tenant", "uuid", "2026-02-10T10:00:00Z", incomplete) is False
    assert viewer.state().rejected[-1]["reason"] == "provenance_incomplete"
