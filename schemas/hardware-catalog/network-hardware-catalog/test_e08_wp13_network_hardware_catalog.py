"""Offline tests for the UAD Network Hardware Catalog contract (UAD-E08-WP13-T01, #591).

Table-driven over tests/fixtures/uad/hardware-catalog/network-hardware-catalog.json,
plus dedicated unit, boundary, negative, and quarantine tests.
Standard library + pytest only; Python 3.12+.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"


def _load_catalog_module() -> Any:
    mod_name = "e08_wp13_network_hardware_catalog"
    spec = importlib.util.spec_from_file_location(
        mod_name, HERE / "e08_wp13_network_hardware_catalog.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_mod = _load_catalog_module()
NetworkHardwareCatalogStore = _mod.NetworkHardwareCatalogStore
find_mac_like_data = _mod.find_mac_like_data
find_forbidden_observation_specs = _mod.find_forbidden_observation_specs
find_forbidden_unit_keys = _mod.find_forbidden_unit_keys

SCHEMA_PATH = HERE / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "network-hardware-catalog.json"
)
SPEC_DOC_PATH = (
    REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "network-hardware-catalog.md"
)


def _base_licensing(state: str = "rights_cleared_synthetic") -> dict[str, Any]:
    return {"license_state": state, "rights_cleared": True}


def _base_evidence(source_id: str = "synthetic:test-source") -> list[dict[str, Any]]:
    return [
        {
            "source_id": source_id,
            "source_type": "synthetic_spec",
            "recorded_at": "2026-01-10T00:00:00Z",
        }
    ]


def _seed_controller(store: NetworkHardwareCatalogStore, slug: str = "ctrl-example-1") -> str:
    res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_controller_chip",
        "manufacturer_id": "mfr-synth-1",
        "controller_slug": slug,
        "effective_name": f"Example Controller {slug}",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": _base_evidence(),
        "licensing": _base_licensing(),
    })
    assert res["disposition"] == "accepted"
    return res["record"]["controller"]["controller_id"]


def test_schema_contract_structure() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    defs = schema["$defs"]
    assert defs["controller_chip_envelope"]["properties"]["collection"]["const"] == "hardware_catalog"
    assert defs["network_product_envelope"]["properties"]["collection"]["const"] == "hardware_catalog"
    assert defs["network_product_envelope"]["properties"]["entity_kind"]["enum"] == [
        "network_adapter",
        "board_product",
    ]
    assert defs["licensing_block"]["properties"]["source_bytes_published"]["const"] is False
    assert defs["quarantine_envelope"]["properties"]["quarantine"]["properties"]["admitted_to_catalog"]["const"] is False


def test_fixture_cases_replay_and_spec_coverage() -> None:
    raw_bytes = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    assert len(digest) == 64

    fixture = json.loads(raw_bytes.decode("utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    spec_text = SPEC_DOC_PATH.read_text(encoding="utf-8")

    store = NetworkHardwareCatalogStore()
    controllers_by_case: dict[str, str] = {}
    products_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        assert case_id in spec_text, f"{case_id} missing from planning spec"

        payload = dict(case["input"])
        if "controller_id_case" in payload:
            payload["controller_id"] = controllers_by_case[payload.pop("controller_id_case")]
        if "target_id_case" in payload:
            tcase = payload.pop("target_id_case")
            payload["target_id"] = (
                products_by_case[tcase]
                if tcase in products_by_case
                else controllers_by_case[tcase]
            )

        res = store.apply(payload)
        expected = case["expected"]
        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        if expected["disposition"] == "quarantined":
            assert res["quarantined_fields"] == expected["quarantined_fields"], case_id
            qrec = res["quarantine_record"]["quarantine"]
            assert qrec["admitted_to_catalog"] is expected["admitted_to_catalog"], case_id
            assert qrec["redacted_placeholder"] == "[REDACTED_MAC_LIKE]", case_id
            continue

        if "linked_products_count" in expected:
            assert len(res["products"]) == expected["linked_products_count"], case_id
            kinds = [p["entity_kind"] for p in res["products"]]
            assert kinds == expected["linked_entity_kinds"], case_id
            continue

        rec = res["record"]
        assert rec["collection"] == "hardware_catalog", case_id
        assert rec["entity_kind"] == expected.get("entity_kind", rec["entity_kind"]), case_id

        body = rec.get("controller") or rec.get("product")
        assert body is not None, case_id
        assert body["licensing"]["source_bytes_published"] is False, case_id

        if expected.get("controller_id_present"):
            controllers_by_case[case_id] = body["controller_id"]
        if expected.get("product_id_present"):
            products_by_case[case_id] = body["product_id"]
        if "taxonomy_class_id" in expected:
            assert body["taxonomy_class_id"] == expected["taxonomy_class_id"], case_id
        if "revision_status" in expected:
            assert body["revision_status"] == expected["revision_status"], case_id
        if "same_controller_as_case" in expected:
            assert body["controller_id"] == controllers_by_case[expected["same_controller_as_case"]], case_id
        if "distinct_product_from_case" in expected:
            assert body["product_id"] != products_by_case[expected["distinct_product_from_case"]], case_id
        if "port_types" in expected:
            assert [p["port_type"] for p in body["advertised_ports"]] == expected["port_types"], case_id
        if "port_counts" in expected:
            assert [p["count"] for p in body["advertised_ports"]] == expected["port_counts"], case_id
        if "source_maximums_count" in expected:
            assert len(body["source_maximums"]) == expected["source_maximums_count"], case_id
        if "source_maximums_sources" in expected:
            assert [m["source_id"] for m in body["source_maximums"]] == expected["source_maximums_sources"], case_id
        if "spec_verification_states" in expected:
            assert [c["verification_state"] for c in body["spec_claims"]] == expected["spec_verification_states"], case_id
        if "claimed_wifi_bands_count" in expected:
            assert len(body["claimed_wifi_bands"]) == expected["claimed_wifi_bands_count"], case_id
        if "wifi_band_verification_states" in expected:
            assert [b["verification_state"] for b in body["claimed_wifi_bands"]] == expected["wifi_band_verification_states"], case_id


def test_shared_chipset_differing_product_ports_and_kinds() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "shared-10g-asic")

    adapter = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_network_product",
        "product_kind": "network_adapter",
        "manufacturer_id": "mfr-synth-oem1",
        "product_slug": "oem1-1p-sfp-plus",
        "effective_name": "OEM1 1-Port SFP+ Card",
        "controller_id": ctrl_id,
        "model_id": "11111111-1111-4111-8111-111111111111",
        "family_id": "family-synth-nic",
        "advertised_ports": [{
            "port_type": "sfp_plus",
            "count": 1,
            "media_type": "fiber",
            "advertised_speeds_mbps": [10000, 1000],
            "source_id": "synthetic:oem1",
            "verification_state": "verified",
        }],
        "evidence": _base_evidence("synthetic:oem1"),
        "licensing": _base_licensing(),
        "registered_at": "2026-01-10T00:00:00Z",
    })
    board = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_network_product",
        "product_kind": "board_product",
        "manufacturer_id": "mfr-synth-oem2",
        "product_slug": "oem2-2p-rj45-lom",
        "effective_name": "OEM2 Dual 10GBASE-T Board",
        "controller_id": ctrl_id,
        "advertised_ports": [{
            "port_type": "rj45",
            "count": 2,
            "media_type": "copper",
            "advertised_speeds_mbps": [10000, 5000, 2500, 1000],
            "source_id": "synthetic:oem2",
            "verification_state": "verified",
        }],
        "evidence": _base_evidence("synthetic:oem2"),
        "licensing": _base_licensing(),
        "registered_at": "2026-01-10T00:00:00Z",
    })
    assert adapter["disposition"] == "accepted"
    assert board["disposition"] == "accepted"
    assert adapter["record"]["product"]["product_id"] != board["record"]["product"]["product_id"]
    assert adapter["record"]["product"]["model_id"] == "11111111-1111-4111-8111-111111111111"

    queried = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "query_products_by_controller",
        "controller_id": ctrl_id,
    })
    assert queried["disposition"] == "accepted"
    assert len(queried["products"]) == 2
    ports_by_kind = {
        p["entity_kind"]: p["product"]["advertised_ports"][0]["port_type"]
        for p in queried["products"]
    }
    assert ports_by_kind == {"network_adapter": "sfp_plus", "board_product": "rj45"}


def test_mac_like_quarantine_formats_and_no_false_positives() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "mac-probe-ctrl")

    mac_samples = [
        ("colon_mac48", {"mac": "02:00:00:aa:bb:cc"}),
        ("bssid_key", {"bssid": "02:00:00:aa:bb:dd"}),
        ("cisco_dot", {"spec_claims": [{"field": "note", "value": "unit 0200.00aa.bbee", "verification_state": "unverified"}]}),
        ("eui64_hyphen", {"spec_claims": [{"field": "note", "value": "eui 02-00-00-FF-FE-AA-BB-CC", "verification_state": "unverified"}]}),
    ]
    for idx, (label, extra) in enumerate(mac_samples):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_network_product",
            "product_kind": "network_adapter",
            "manufacturer_id": "mfr-synth-1",
            "product_slug": f"mac-probe-{idx}",
            "effective_name": f"Mac Probe {label}",
            "controller_id": ctrl_id,
            "advertised_ports": [{
                "port_type": "rj45",
                "count": 1,
                "media_type": "copper",
                "advertised_speeds_mbps": [1000],
                "source_id": "synthetic:probe",
                "verification_state": "unverified",
            }],
            "evidence": _base_evidence("synthetic:probe"),
            "licensing": _base_licensing(),
            "registered_at": "2026-01-10T00:00:00Z",
            **extra,
        })
        assert res["disposition"] == "quarantined", label
        assert res["reason"] == "quarantined_mac_like_data", label
    assert len(store.products) == 0
    assert len(store.quarantine) == len(mac_samples)

    # Ensure UUIDs, PCI IDs, USB IDs, and ISO UTC strings never false-trigger MAC detection
    clean_payload = {
        "controller_id": ctrl_id,
        "pci_vendor_device": "10ec:8125",
        "usb_vendor_product": "0bda:8156",
        "registered_at": "2026-01-10T12:34:56Z",
        "note": "Supports 802.11be and 1000BASE-T",
    }
    assert find_mac_like_data(clean_payload) == []


def test_forbidden_observation_specs_and_unit_keys() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "obs-guard-ctrl")

    for obs_key, obs_val in (
        ("ssid", "SyntheticGuestWiFi"),
        ("observed_link_speed", 2500),
        ("current_link_speed", 1000),
        ("negotiated_link_speed", 5000),
        ("ip_address", "192.0.2.10"),
    ):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_network_product",
            "product_kind": "network_adapter",
            "manufacturer_id": "mfr-synth-1",
            "product_slug": f"obs-probe-{obs_key}",
            "effective_name": "Obs Probe",
            "controller_id": ctrl_id,
            "advertised_ports": [{
                "port_type": "rj45",
                "count": 1,
                "media_type": "copper",
                "advertised_speeds_mbps": [2500],
                "source_id": "synthetic:obs",
                "verification_state": "unverified",
            }],
            "evidence": _base_evidence("synthetic:obs"),
            "licensing": _base_licensing(),
            "registered_at": "2026-01-10T00:00:00Z",
            obs_key: obs_val,
        })
        assert res["disposition"] == "refused", obs_key
        assert res["reason"] == "forbidden_observation_spec", obs_key

    for unit_key, unit_val in (
        ("serial_number", "SYNTH-SN-123"),
        ("device_uuid", "22222222-2222-4222-8222-222222222222"),
        ("installation_id", "inst-synth-01"),
        ("raw_payload", "synthetic-raw"),
    ):
        assert unit_key in find_forbidden_unit_keys({"nested": {unit_key: unit_val}})


def test_boundary_and_error_cases() -> None:
    store = NetworkHardwareCatalogStore()
    ctrl_id = _seed_controller(store, "boundary-ctrl")

    # Duplicate controller refused
    dup_ctrl = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_controller_chip",
        "manufacturer_id": "mfr-synth-1",
        "controller_slug": "boundary-ctrl",
        "effective_name": "Duplicate Controller",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": _base_evidence(),
        "licensing": _base_licensing(),
    })
    assert dup_ctrl == {"disposition": "refused", "reason": "duplicate_controller"}

    # Invalid PCI / USB IDs refused
    bad_pci = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_controller_chip",
        "manufacturer_id": "mfr-synth-1",
        "controller_slug": "bad-pci-ctrl",
        "effective_name": "Bad PCI",
        "pci_vendor_device": "ZZZZ:0001",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": _base_evidence(),
        "licensing": _base_licensing(),
    })
    assert bad_pci == {"disposition": "refused", "reason": "invalid_bus_identifier"}

    # Invalid product_kind, zero port count, bool port count, invalid Wi-Fi band, invalid maximum
    bad_kind = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_network_product",
        "product_kind": "switch_chassis",
        "manufacturer_id": "mfr-synth-1",
        "product_slug": "bad-kind",
        "effective_name": "Bad Kind",
        "controller_id": ctrl_id,
        "advertised_ports": [{
            "port_type": "rj45",
            "count": 1,
            "media_type": "copper",
            "advertised_speeds_mbps": [1000],
            "source_id": "synthetic:s",
        }],
        "evidence": _base_evidence(),
        "licensing": _base_licensing(),
        "registered_at": "2026-01-10T00:00:00Z",
    })
    assert bad_kind == {"disposition": "refused", "reason": "invalid_product_kind"}

    bad_port_count = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_network_product",
        "product_kind": "network_adapter",
        "manufacturer_id": "mfr-synth-1",
        "product_slug": "bad-port-count",
        "effective_name": "Bad Port Count",
        "controller_id": ctrl_id,
        "advertised_ports": [{
            "port_type": "rj45",
            "count": True,
            "media_type": "copper",
            "advertised_speeds_mbps": [1000],
            "source_id": "synthetic:s",
        }],
        "evidence": _base_evidence(),
        "licensing": _base_licensing(),
        "registered_at": "2026-01-10T00:00:00Z",
    })
    assert bad_port_count == {"disposition": "refused", "reason": "invalid_advertised_port"}

    bad_band = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_wifi_band_claim",
        "target_kind": "controller_chip",
        "target_id": ctrl_id,
        "wifi_band": {
            "band": "900MHz",
            "standards": ["802.11ah"],
            "source_id": "synthetic:s",
            "recorded_at": "2026-01-10T00:00:00Z",
        },
    })
    assert bad_band == {"disposition": "refused", "reason": "invalid_wifi_band_claim"}

    bad_max = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_source_maximum",
        "target_kind": "controller_chip",
        "target_id": ctrl_id,
        "maximum": {
            "metric": "max_line_rate_mbps",
            "value": -10,
            "unit": "Mbps",
            "source_id": "synthetic:s",
            "recorded_at": "2026-01-10T00:00:00Z",
        },
    })
    assert bad_max == {"disposition": "refused", "reason": "invalid_source_maximum"}

    assert store.apply({"target_collection": "hardware_catalog", "operation": "nope"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply("not-a-dict") == {  # type: ignore[arg-type]
        "disposition": "refused",
        "reason": "invalid_operation_shape",
    }
