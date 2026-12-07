"""Offline tests for hardware inventory collector (UAD-E09-WP06-T01, #653).

Stdlib-only (Python 3.12+): uses ``importlib.util.spec_from_file_location`` and
registers ``sys.modules[spec.name] = mod`` before ``exec_module`` so full-repo
pytest has zero module import collisions.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def _load_sibling(module_name: str, filename: str):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = HERE / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_sibling(
    "e09_wp06_hardware_inventory_policy",
    "e09_wp06_hardware_inventory_policy.py",
)
collector = _load_sibling(
    "e09_wp06_hardware_inventory",
    "e09_wp06_hardware_inventory.py",
)

FIXTURE_PATH = ROOT / "tests/fixtures/uad/fleet-osquery/hardware-inventory.json"
DOC_PATH = ROOT / "docs/planning/fleet-osquery/hardware-inventory.md"
NOTICE_PATH = HERE / "NOTICE.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas/observations/v1.json"

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _raw_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _expect_fixture_error(doc) -> str:
    try:
        collector.validate_fixture(doc)
    except collector.HardwareInventoryError as exc:
        return str(exc)
    raise AssertionError("expected HardwareInventoryError")


def test_pins_license_separation_and_required_tags():
    doc = collector.load_fixture(FIXTURE_PATH)
    assert doc["synthetic"] is True
    assert doc["schema_version"] == "1.0.0"
    assert doc["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    for src in ("fleet", "osquery"):
        assert doc["license"][src]["selected_route"] is None
        assert doc["license"][src]["vendored_upstream_source"] is False

    tags = {tag for case in doc["cases"] for tag in case["tags"]}
    assert policy.REQUIRED_TAGS <= tags

    notice = NOTICE_PATH.read_text(encoding="utf-8")
    for token in ("fleet-v4.62.0", "5.14.1", "Apache-2.0", "GPL-2.0-only", "SELECTED_LICENSE_ROUTE = None"):
        assert token in notice


def test_docs_tables_and_fixture_digest_match():
    doc = collector.load_fixture(FIXTURE_PATH)
    md = DOC_PATH.read_text(encoding="utf-8")

    assert _markdown_block(md, "CAPABILITY TABLE") == policy.render_capability_table()
    assert _markdown_block(md, "CASE TABLE") == collector.render_case_table(doc)

    actual_sha = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert _markdown_block(md, "FIXTURE DIGEST") == f"sha256: {actual_sha}"


def test_replay_report_passes_all_cases_offline():
    with unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")), \
         unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")):
        report = collector.replay_report(FIXTURE_PATH)

    assert report.all_passed is True, report.case_outcomes
    assert report.failed_count == 0
    assert report.case_count == 24
    assert report.passed_count == 24
    assert re.fullmatch(r"[0-9a-f]{64}", report.fixture_sha256)
    for outcome in report.case_outcomes:
        assert outcome["matched"] is True, outcome
        assert outcome["unexpected_outputs"] == []


def test_missing_cpu_model_stays_explicit_unknown():
    doc = collector.load_fixture(FIXTURE_PATH)
    by_id = {c["id"]: c for c in doc["cases"]}

    osq_res = collector.collect(by_id["missing-cpu-model-osquery"], sku_catalog=doc["sku_catalog"])
    assert osq_res.disposition == policy.ACCEPTED_PARTIAL
    assert osq_res.missing_fields == ("cpu.model",)
    cpu_model_fact = next(f for f in osq_res.facts if f["field"] == "cpu.model")
    assert cpu_model_fact["value"] is None
    assert cpu_model_fact["verification_state"] == "unknown"
    assert cpu_model_fact["field_status"] == "sentinel"
    assert "cpu.model" not in osq_res.product_identifiers
    assert osq_res.creates_global_product is False

    fleet_res = collector.collect(by_id["missing-cpu-model-fleet"], sku_catalog=doc["sku_catalog"])
    assert fleet_res.disposition == policy.ACCEPTED_PARTIAL
    assert set(fleet_res.missing_fields) == {"cpu.brand", "cpu.model"}
    for f in fleet_res.facts:
        if f["field"] in ("cpu.brand", "cpu.model"):
            assert f["value"] is None
            assert f["verification_state"] == "unknown"


def test_sku_mismatch_quarantines_without_creating_global_product():
    doc = collector.load_fixture(FIXTURE_PATH)
    case = next(c for c in doc["cases"] if c["id"] == "sku-mismatch-quarantined")
    res = collector.collect(case, sku_catalog=doc["sku_catalog"])

    assert res.disposition == policy.QUARANTINED
    assert res.mapping_status == "mapped"
    assert res.quarantine_reason == "sku_mismatch"
    assert res.sku_conflict is not None
    assert res.sku_conflict["reason"] == "sku_mismatch"
    assert res.creates_global_product is False

    bundle = collector.build_persistence_bundle(
        res,
        observation_id="99999999-9999-4999-8999-999999999999",
        ingested_at="2026-06-01T12:01:00Z",
    )
    assert bundle["hardware_catalog_writes"] == []
    assert bundle["creates_global_product"] is False
    assert len(bundle["user_data_quarantine"]) == 1
    assert bundle["user_data_quarantine"][0]["reason"] == "sku_mismatch"
    assert len(bundle["user_data_observations"]) == 1
    obs = bundle["user_data_observations"][0]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["quality"]["state"] == "conflicting"
    assert obs["quality"]["reasons"] == ["sku_mismatch"]


def test_partial_hardware_does_not_coerce_incompatible_units():
    doc = collector.load_fixture(FIXTURE_PATH)
    case = next(c for c in doc["cases"] if c["id"] == "partial-hardware-incompatible-and-omitted")
    res = collector.collect(case, sku_catalog=doc["sku_catalog"])

    assert res.disposition == policy.ACCEPTED_PARTIAL
    assert res.incompatible_fields == ("physical_memory",)
    assert res.missing_fields == ("cpu.logical_cores",)
    mem_fact = next(f for f in res.facts if f["field"] == "memory.bytes")
    assert mem_fact["value"] is None
    assert mem_fact["unit"] == "bytes"
    assert mem_fact["field_status"] == "incompatible"
    assert "memory.bytes" not in res.product_identifiers


def test_serial_column_excluded_before_persistence_and_no_token_leak():
    doc = collector.load_fixture(FIXTURE_PATH)
    case = next(c for c in doc["cases"] if c["id"] == "serial-column-excluded-before-persistence")
    res = collector.collect(case, sku_catalog=doc["sku_catalog"])

    assert res.disposition == policy.ACCEPTED_PARTIAL
    assert set(res.excluded_columns) == {
        "asset_tag",
        "board_serial",
        "hardware_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
    }

    bundle = collector.build_persistence_bundle(
        res,
        observation_id="88888888-8888-4888-8888-888888888888",
        ingested_at="2026-06-01T12:01:00Z",
    )
    serialized = json.dumps(dataclasses.asdict(res)) + json.dumps(bundle)
    for forbidden_val in (
        "SN-SYNTHETIC-TEST-0001",
        "BSN-SYNTHETIC-TEST-0002",
        "TAG-SYNTHETIC-TEST-0003",
        "02:00:00:00:00:01",
        "192.0.2.10",
        "synth-host-01.example.internal",
        "synthetic-observer-token-placeholder",
    ):
        assert forbidden_val not in serialized


def test_device_uuid_quarantine_blocks_observation_and_retains_quarantine():
    doc = collector.load_fixture(FIXTURE_PATH)
    case = next(c for c in doc["cases"] if c["id"] == "missing-device-uuid-quarantined")
    res = collector.collect(case, sku_catalog=doc["sku_catalog"])

    assert res.disposition == policy.QUARANTINED
    assert res.mapping_status == "quarantined"
    assert res.device_uuid is None
    assert res.quarantine_reason == "invalid_device_uuid"
    assert res.facts == ()
    assert res.product_identifiers == {}

    try:
        collector.build_observation(
            res,
            observation_id="77777777-7777-4777-8777-777777777777",
            ingested_at="2026-06-01T12:01:00Z",
        )
    except collector.HardwareInventoryError:
        pass
    else:
        raise AssertionError("expected HardwareInventoryError for unmapped quarantined host")

    bundle = collector.build_persistence_bundle(
        res,
        observation_id="77777777-7777-4777-8777-777777777777",
        ingested_at="2026-06-01T12:01:00Z",
    )
    assert bundle["user_data_observations"] == []
    assert len(bundle["user_data_quarantine"]) == 1
    assert bundle["hardware_catalog_writes"] == []

    # Cross-tenant host UUID is also quarantined (never leaks across tenants).
    cross_tenant_case = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == "osquery-system-info-macos-accepted"))
    cross_tenant_case["device_registry"] = {
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc": {"22222222-2222-4222-8222-222222222222": "dddd2222-2222-4222-8222-222222222222"}
    }
    cross_res = collector.collect(cross_tenant_case)
    assert cross_res.disposition == policy.QUARANTINED
    assert cross_res.quarantine_reason == "unregistered_device_uuid"


def test_observation_envelope_matches_v1_schema_and_typed_units():
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    doc = collector.load_fixture(FIXTURE_PATH)
    for cid in (
        "fleet-host-detail-linux-accepted",
        "osquery-system-info-macos-accepted",
        "osquery-cpu-info-windows-accepted",
        "osquery-pci-devices-linux-accepted",
        "empty-hardware-result",
    ):
        case = next(c for c in doc["cases"] if c["id"] == cid)
        res = collector.collect(case, sku_catalog=doc["sku_catalog"])
        obs = collector.build_observation(
            res,
            observation_id="66666666-6666-4666-8666-666666666666",
            ingested_at="2026-06-01T12:02:00Z",
        )
        assert set(schema["required"]) <= set(obs)
        assert set(obs) <= set(schema["properties"])
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field]), (cid, uuid_field)
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] in {"observed", "partial", "unknown", "conflicting"}
        assert obs["normalized_value"]["collection"] == "user_data"
        assert obs["normalized_value"]["creates_global_product"] is False

    # Verify PCI slot lineage stays out of product_identifiers
    pci_case = next(c for c in doc["cases"] if c["id"] == "osquery-pci-devices-linux-accepted")
    pci_res = collector.collect(pci_case)
    assert "pci.slot" not in pci_res.product_identifiers
    assert pci_res.product_identifiers["pci.vendor_id"] == "0x8086"
    assert pci_res.product_identifiers["pci.model_id"] == "0xa700"
    assert any(f.get("slot") == {"pci_slot": "0000:00:02.0"} for f in pci_res.facts)


def test_boundary_edges_bool_negative_sql_and_transport_guards():
    # Bool and negative integers are never coerced to typed int units.
    for bad_int in (True, False, -1, "12.5", "bad"):
        val, state, status = policy.normalize_typed_fact_value(
            policy.HARDWARE_FIELD_SPECS["memory.bytes"], bad_int
        )
        assert val is None and state == "unverified" and status == "incompatible"

    # Insecure origin, IP-literal origin, missing TLS, missing credentials, non-observer role
    assert policy.validate_operator_origin("http://fleet.example.internal", dns_resolved=True, tls_verify=True) == policy.REJECTED_INSECURE_TRANSPORT
    assert policy.validate_operator_origin("https://192.0.2.10", dns_resolved=True, tls_verify=True) == policy.REJECTED_INSECURE_TRANSPORT
    assert policy.validate_operator_origin("https://fleet.example.internal", dns_resolved=True, tls_verify=False) == policy.REJECTED_TLS_ERROR

    # SQL boundary checks: LIMIT bounds, UNION, comments, mobile OS
    assert policy.evaluate_osquery_sql("SELECT hardware_vendor FROM system_info LIMIT 0;", runtime_os="linux", osquery_version="5.14.1").disposition == policy.REJECTED_QUERY_SHAPE
    assert policy.evaluate_osquery_sql("SELECT hardware_vendor FROM system_info LIMIT 101;", runtime_os="linux", osquery_version="5.14.1").disposition == policy.REJECTED_QUERY_SHAPE
    assert policy.evaluate_osquery_sql("SELECT hardware_vendor FROM system_info UNION SELECT model FROM cpu_info;", runtime_os="linux", osquery_version="5.14.1").disposition == policy.REJECTED_QUERY_SHAPE
    assert policy.evaluate_osquery_sql("SELECT hardware_vendor FROM system_info -- comment", runtime_os="linux", osquery_version="5.14.1").disposition == policy.REJECTED_QUERY_SHAPE
    assert policy.evaluate_osquery_sql("SELECT hardware_vendor FROM system_info;", runtime_os="android", osquery_version="5.14.1").disposition == policy.UNSUPPORTED_FOR_OS
    assert policy.evaluate_osquery_sql("SELECT hardware_vendor FROM system_info;", runtime_os=None, osquery_version="5.14.1").disposition == policy.NOT_YET_VERIFIED


def test_validate_fixture_fails_closed_on_mutations():
    base = _raw_fixture()

    bad_top = copy.deepcopy(base)
    bad_top["unexpected_key"] = True
    assert "unknown top-level" in _expect_fixture_error(bad_top)

    bad_synth = copy.deepcopy(base)
    bad_synth["synthetic"] = False
    assert "synthetic" in _expect_fixture_error(bad_synth)

    bad_pin = copy.deepcopy(base)
    bad_pin["pins"]["osquery"] = "5.99.0"
    assert "pins" in _expect_fixture_error(bad_pin)

    bad_lic = copy.deepcopy(base)
    bad_lic["license"]["osquery"]["selected_route"] = "Apache-2.0"
    assert "selected_route" in _expect_fixture_error(bad_lic)

    bad_cap = copy.deepcopy(base)
    bad_cap["capabilities"]["max_rows"] = 999
    assert "capabilities" in _expect_fixture_error(bad_cap)

    bad_global = copy.deepcopy(base)
    bad_global["cases"][0]["expected"]["creates_global_product"] = True
    assert "creates_global_product" in _expect_fixture_error(bad_global)

    missing_tag = copy.deepcopy(base)
    missing_tag["cases"] = [c for c in missing_tag["cases"] if "sku-mismatch" not in c["tags"]]
    assert "missing required replay coverage tags" in _expect_fixture_error(missing_tag)
