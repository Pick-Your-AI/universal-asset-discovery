"""Offline contract tests for UAD-E06-WP02-T01-ST01 (#464) and parent #441.

Replays every planned synthetic case in
``tests/fixtures/uad/initial-inventory/combined-hardware-discovery.json`` against
``tests/integration/compute/combined-hardware-discovery/e06_combined_hardware_discovery.py``
and validates exact expected outcomes, refusals, provenance retention,
digest stability, and passive Phase 1 / three-collections boundaries:

- ``chd-01-both-sources-union``: BOINC + Folding@home union into one view per
  ``(tenant_id, device_uuid)`` with separate source links and retained field
  disagreement (``gpu_count``)
- ``chd-02-boinc-alone`` and ``chd-03-fah-alone``: either collector missing
  separately still yields a valid single-source device view
- ``chd-04-same-device-twice``: replaying the same device updates
  ``generated_at`` without duplicating source links or losing retained records
- ``chd-05-distinct-devices-same-hostname``: distinct device UUIDs sharing a
  hostname never collapse into one view
- ``chd-06-identical-hostnames-separate-tenants``: identical hostnames/UUIDs
  in separate tenants remain isolated views
- ``chd-07-provenance-preserved``: observed/ingested timestamps, record ID,
  adapter version, and schema version survive verbatim
- ``chd-08-both-collectors-missing``: both collectors absent/access-denied
  produce zero fabricated views with explicit ``unavailable`` dispositions
- ``chd-09-unsupported-and-control-ops-refused``: control traps and
  unsupported ops are trapped/logged and yield zero admitted observations
- ``chd-10-provenance-incomplete-rejected``: observations missing required
  provenance fail closed with ``provenance_incomplete``
- ``chd-11-malformed-identity-refused``: empty identity/timestamp arguments or
  device UUID mismatch raise ``CombinedHardwareError``

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic only.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "combined-hardware-discovery.json"
)
MODULE_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "combined-hardware-discovery"
    / "e06_combined_hardware_discovery.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "combined-hardware-discovery.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

EXPECTED_CASE_IDS = (
    "chd-01-both-sources-union",
    "chd-02-boinc-alone",
    "chd-03-fah-alone",
    "chd-04-same-device-twice",
    "chd-05-distinct-devices-same-hostname",
    "chd-06-identical-hostnames-separate-tenants",
    "chd-07-provenance-preserved",
    "chd-08-both-collectors-missing",
    "chd-09-unsupported-and-control-ops-refused",
    "chd-10-provenance-incomplete-rejected",
    "chd-11-malformed-identity-refused",
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "passkey",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
        "user_email",
        "host_cpid",
    }
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


chd = _load_module("uad_e06_wp02_st01_combined_hardware_discovery", MODULE_PATH)


def _load_fixture() -> tuple[dict[str, Any], str]:
    raw = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    return json.loads(raw.decode("utf-8")), digest


def _case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing fixture case {case_id}")


def _walk_keys(obj: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            keys.append(str(key))
            keys.extend(_walk_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


def _serialize_views(viewer: Any) -> dict[str, Any]:
    serialized: dict[str, Any] = {}
    for (tenant_id, device_uuid), view in sorted(viewer.views().items()):
        serialized[f"{tenant_id}::{device_uuid}"] = {
            "tenant_id": view.tenant_id,
            "device_uuid": view.device_uuid,
            "generated_at": view.generated_at,
            "source_links": [
                {
                    "source_id": link.source_id,
                    "source_record_id": link.source_record_id,
                    "adapter_version": link.adapter_version,
                    "schema_version": link.schema_version,
                    "observed_at": link.observed_at,
                    "ingested_at": link.ingested_at,
                }
                for link in view.source_links
            ],
            "fields": {
                name: [
                    {
                        "value": entry.value,
                        "source_id": entry.source_id,
                        "source_record_id": entry.source_record_id,
                        "observed_at": entry.observed_at,
                    }
                    for entry in entries
                ]
                for name, entries in sorted(view.fields.items())
            },
        }
    return serialized


def test_fixture_exists_digest_is_deterministic_and_cases_complete() -> None:
    assert FIXTURE_PATH.is_file()
    fixture, digest_first = _load_fixture()
    _, digest_second = _load_fixture()
    assert len(digest_first) == 64
    assert digest_first == digest_second

    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS


def test_fixture_metadata_synthetic_and_passive_boundaries() -> None:
    fixture, _ = _load_fixture()
    chd.check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in raw_text, f"missing passive boundary phrase: {phrase}"

    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, f"forbidden pattern matched: {pattern.pattern}"

    all_keys = {k.lower() for k in _walk_keys(fixture)}
    assert all_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"forbidden credential/telemetry keys present: {all_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )

    for case in fixture["cases"]:
        for key in ("scenarios", "scenarios_first", "scenarios_second"):
            for scenario in case.get(key, {}).values():
                if "device_uuid" in scenario:
                    assert UUID_RE.match(scenario["device_uuid"]), scenario["device_uuid"]


def test_module_and_sibling_440_registered_in_sys_modules() -> None:
    assert "uad_e06_wp02_st01_combined_hardware_discovery" in sys.modules
    mod_440 = sys.modules.get("e06_boinc_fah_adapter_integration_440")
    assert mod_440 is not None
    assert mod_440.BOINC_SPEC.adapter_id == "boinc"
    assert mod_440.FAH_SPEC.adapter_id == "foldingathome"
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()


def test_chd01_both_sources_union_and_disagreement_retained() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-01-both-sources-union")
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
    assert {(entry.source_id, entry.value) for entry in view.fields["gpu_count"]} == {
        ("boinc", 1),
        ("foldingathome", 2),
    }
    assert replay.viewer().state().rejected == []
    assert replay._replay.control_log == []
    assert all(entry.endswith(":allowlisted_read") for entry in replay._replay.outbound_log)


@pytest.mark.parametrize("case_id", ("chd-02-boinc-alone", "chd-03-fah-alone"))
def test_chd02_chd03_each_collector_missing_separately(case_id: str) -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, case_id)
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
    expected = case["expected"]

    views = replay.viewer().views()
    assert len(views) == expected["view_count"]
    view = next(iter(views.values()))
    assert [link.source_id for link in view.source_links] == expected["source_links"]
    assert replay.viewer().disagreements(view.tenant_id, view.device_uuid) == {}
    assert replay._replay.control_log == []
    assert len(replay._replay.outbound_log) == 1
    assert replay._replay.outbound_log[0].endswith(":allowlisted_read")


def test_chd04_same_device_replayed_twice() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-04-same-device-twice")
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at_first"], case["scenarios"])
    first_view = replay.viewer().view(case["tenant_id"], case["scenarios"]["boinc"]["device_uuid"])
    assert first_view is not None
    assert first_view.generated_at == case["generated_at_first"]

    replay.replay_adapters(case["tenant_id"], case["generated_at_second"], case["scenarios"])
    expected = case["expected"]
    assert len(replay.viewer().views()) == expected["view_count"]
    second_view = replay.viewer().view(case["tenant_id"], case["scenarios"]["boinc"]["device_uuid"])
    assert second_view is not None
    assert second_view.generated_at == expected["final_generated_at"]
    assert [link.source_id for link in second_view.source_links] == expected["source_links"]
    assert len(second_view.fields["gpu_count"]) == expected["gpu_count_values"]
    assert "gpu_count" in replay.viewer().disagreements(case["tenant_id"], second_view.device_uuid)


def test_chd05_distinct_devices_never_collapse_by_hostname() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-05-distinct-devices-same-hostname")
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_first"])
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_second"])

    views = replay.viewer().views()
    assert len(views) == case["expected"]["view_count"]
    uuid_first = case["scenarios_first"]["boinc"]["device_uuid"]
    uuid_second = case["scenarios_second"]["boinc"]["device_uuid"]
    assert uuid_first != uuid_second
    assert replay.viewer().view(case["tenant_id"], uuid_first) is not None
    assert replay.viewer().view(case["tenant_id"], uuid_second) is not None
    for view in views.values():
        assert [entry.value for entry in view.fields["hostname"]] == ["shared-hostname"]


def test_chd06_identical_hostnames_in_separate_tenants() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-06-identical-hostnames-separate-tenants")
    expected = case["expected"]
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id_first"], case["generated_at"], case["scenarios"])
    replay.replay_adapters(case["tenant_id_second"], case["generated_at"], case["scenarios"])

    assert len(replay.viewer().views()) == expected["view_count"]
    device_uuid = case["scenarios"]["boinc"]["device_uuid"]
    view_a = replay.viewer().view(case["tenant_id_first"], device_uuid)
    view_b = replay.viewer().view(case["tenant_id_second"], device_uuid)
    assert (view_a is not None) is expected["tenant_a_view"]
    assert (view_b is not None) is expected["tenant_b_view"]
    assert view_a.tenant_id == case["tenant_id_first"]
    assert view_b.tenant_id == case["tenant_id_second"]
    assert [entry.value for entry in view_a.fields["hostname"]] == ["identical-hostname"]
    assert [entry.value for entry in view_b.fields["hostname"]] == ["identical-hostname"]


def test_chd07_provenance_preserved_verbatim() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-07-provenance-preserved")
    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
    expected = case["expected"]

    device_uuid = case["scenarios"]["boinc"]["device_uuid"]
    view = replay.viewer().view(case["tenant_id"], device_uuid)
    assert view is not None
    assert len(view.source_links) == 1
    link = view.source_links[0]
    assert link.observed_at == expected["observed_at"]
    assert link.ingested_at == expected["ingested_at"]
    assert link.adapter_version == expected["adapter_version"]
    assert link.schema_version == expected["schema_version"]
    assert link.source_record_id == expected["source_record_id"]
    assert view.fields["cpu_model"][0].observed_at == expected["observed_at"]


def test_chd08_both_collectors_missing_yields_zero_views() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-08-both-collectors-missing")
    expected = case["expected"]

    mod_440 = sys.modules["e06_boinc_fah_adapter_integration_440"]
    direct_replay = mod_440.IntegratedReplay()
    boinc_res = direct_replay.run_adapter(mod_440.BOINC_SPEC, case["scenarios"]["boinc"])
    fah_res = direct_replay.run_adapter(mod_440.FAH_SPEC, case["scenarios"]["foldingathome"])
    assert boinc_res["status"] == expected["boinc_status"]
    assert boinc_res["reason"] == expected["boinc_reason"]
    assert fah_res["status"] == expected["fah_status"]
    assert fah_res["reason"] == expected["fah_reason"]

    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
    assert len(replay.viewer().views()) == expected["view_count"]
    assert len(replay._replay.outbound_log) == expected["outbound_log_count"]
    assert len(replay._replay.control_log) == expected["control_log_count"]


def test_chd09_unsupported_and_control_ops_refused() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-09-unsupported-and-control-ops-refused")
    expected = case["expected"]

    replay = chd.CombinedHardwareReplay()
    replay.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])

    assert len(replay.viewer().views()) == expected["view_count"]
    assert replay._replay.control_log == expected["control_trapped"]
    assert replay._replay.outbound_log == expected["outbound_unsupported"]
    assert sum(len(v.source_links) for v in replay.viewer().views().values()) == expected["admitted_observations"]


def test_chd10_provenance_incomplete_rejected_fail_closed() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-10-provenance-incomplete-rejected")
    expected = case["expected"]

    viewer = chd.CombinedHardwareViewer()
    for item in case["observations"]:
        admitted = viewer.add_observation(
            case["tenant_id"],
            case["device_uuid"],
            case["generated_at"],
            item["observation"],
        )
        assert admitted is item["expected_admitted"], item["input_id"]
        assert viewer.state().rejected[-1]["reason"] == item["expected_reason"], item["input_id"]

    assert len(viewer.views()) == expected["view_count"]
    assert len(viewer.state().rejected) == expected["rejected_count"]
    assert all(entry["reason"] == expected["rejected_reason"] for entry in viewer.state().rejected)


def test_chd11_malformed_identity_and_uuid_mismatch_refused() -> None:
    fixture, _ = _load_fixture()
    case = _case(fixture, "chd-11-malformed-identity-refused")
    expected = case["expected"]

    viewer = chd.CombinedHardwareViewer()
    refused = 0
    for item in case["inputs"]:
        assert item["expected_error"] == "CombinedHardwareError"
        with pytest.raises(chd.CombinedHardwareError, match=re.escape(item["expected_message"])):
            viewer.add_observation(
                item["tenant_id"],
                item["device_uuid"],
                item["generated_at"],
                item["observation"],
            )
        refused += 1

    assert refused == expected["refused_count"]
    assert len(viewer.views()) == expected["view_count"]


def test_full_fixture_replay_ledger_and_determinism() -> None:
    fixture, digest = _load_fixture()
    ledger: list[dict[str, Any]] = []

    for case in fixture["cases"]:
        cid = case["case_id"]
        if cid in ("chd-01-both-sources-union", "chd-02-boinc-alone", "chd-03-fah-alone", "chd-07-provenance-preserved"):
            r1 = chd.CombinedHardwareReplay()
            r2 = chd.CombinedHardwareReplay()
            r1.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
            r2.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
            assert _serialize_views(r1.viewer()) == _serialize_views(r2.viewer())
            ledger.append({"case_id": cid, "state": "pass", "views": len(r1.viewer().views())})
        elif cid == "chd-04-same-device-twice":
            r = chd.CombinedHardwareReplay()
            r.replay_adapters(case["tenant_id"], case["generated_at_first"], case["scenarios"])
            r.replay_adapters(case["tenant_id"], case["generated_at_second"], case["scenarios"])
            ledger.append({"case_id": cid, "state": "pass", "views": len(r.viewer().views())})
        elif cid == "chd-05-distinct-devices-same-hostname":
            r1 = chd.CombinedHardwareReplay()
            r2 = chd.CombinedHardwareReplay()
            r1.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_first"])
            r1.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_second"])
            r2.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_second"])
            r2.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios_first"])
            assert _serialize_views(r1.viewer()) == _serialize_views(r2.viewer())
            ledger.append({"case_id": cid, "state": "pass", "views": len(r1.viewer().views())})
        elif cid == "chd-06-identical-hostnames-separate-tenants":
            r = chd.CombinedHardwareReplay()
            r.replay_adapters(case["tenant_id_first"], case["generated_at"], case["scenarios"])
            r.replay_adapters(case["tenant_id_second"], case["generated_at"], case["scenarios"])
            ledger.append({"case_id": cid, "state": "pass", "views": len(r.viewer().views())})
        elif cid in ("chd-08-both-collectors-missing", "chd-09-unsupported-and-control-ops-refused"):
            r = chd.CombinedHardwareReplay()
            r.replay_adapters(case["tenant_id"], case["generated_at"], case["scenarios"])
            ledger.append({"case_id": cid, "state": "refused", "views": len(r.viewer().views())})
        elif cid == "chd-10-provenance-incomplete-rejected":
            v = chd.CombinedHardwareViewer()
            for item in case["observations"]:
                assert v.add_observation(case["tenant_id"], case["device_uuid"], case["generated_at"], item["observation"]) is False
            ledger.append({"case_id": cid, "state": "refused", "rejected": len(v.state().rejected)})
        elif cid == "chd-11-malformed-identity-refused":
            v = chd.CombinedHardwareViewer()
            for item in case["inputs"]:
                with pytest.raises(chd.CombinedHardwareError):
                    v.add_observation(item["tenant_id"], item["device_uuid"], item["generated_at"], item["observation"])
            ledger.append({"case_id": cid, "state": "refused", "refused": len(case["inputs"])})
        else:
            pytest.fail(f"unexpected fixture case_id: {cid}")

    assert len(digest) == 64
    assert [entry["case_id"] for entry in ledger] == list(EXPECTED_CASE_IDS)


def test_architecture_three_collections_and_schema_alignment() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text
    assert "user_data" in doc_text
    for cid in EXPECTED_CASE_IDS[:7]:
        assert cid in doc_text

    required_schema_fields = set(obs_schema["required"])
    for field_name in ("source_id", "source_record_id", "observed_at", "ingested_at", "schema_version"):
        assert field_name in required_schema_fields
