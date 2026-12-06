"""Unit tests for collectors/network/import/inventory_import.py.

Covers UAD-E11-WP17-T01: bounded allowlisted source export, invalid
signatures, out-of-allowlist sources, SNMPv3 authPriv read-only boundary,
zero active scanning/probing, strict unknown/redaction handling, and unit
serials/MACs confined to user_data with catalog projections redacted.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "collectors" / "network" / "import"))

from inventory_import import (  # noqa: E402
    RFC_REFERENCES,
    SENSITIVE_OIDS,
    classify_oid,
    import_inventory,
    sign_export,
)

SIGNING_KEY = b"synthetic-owner-export-key"
SERIAL = "SYNTH-SERIAL-001"
MAC = "00:11:22:33:44:55"


def _base_export() -> dict:
    return {
        "schema_version": "1.0.0",
        "source_id": "network-owner-export",
        "protocol": {"name": "snmp", "version": 3, "security_level": "authPriv", "operation": "walk"},
        "exported_at": "2026-01-02T03:00:00Z",
        "devices": [
            {
                "device_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "oid_values": [
                    {"oid": "1.3.6.1.2.1.1.1.0", "value": "Synthetic Router OS 1.0"},
                    {"oid": "1.3.6.1.2.1.1.2.0", "value": "1.3.6.1.4.1.99999"},
                    {"oid": "1.3.6.1.2.1.47.31.1.1.1.11", "value": SERIAL},
                    {"oid": "1.3.6.1.2.1.2.2.1.6", "value": MAC},
                ],
            }
        ],
    }


def _signed_export(export: dict | None = None) -> dict:
    payload = export if export is not None else _base_export()
    payload["signature"] = sign_export(payload, SIGNING_KEY)
    return payload


def test_valid_owner_export_imports_with_redacted_catalog_projection() -> None:
    result = import_inventory(_signed_export(), signature_key=SIGNING_KEY)
    assert result["valid"] is True, result["errors"]
    assert result["source_id"] == "network-owner-export"
    assert result["exported_at"] == "2026-01-02T03:00:00Z"

    assert len(result["observations"]) == 1
    raw_values = result["observations"][0]["raw_value"]["oid_values"]
    serial_entries = [e for e in raw_values if e["name"] == "entPhysicalSerialNum"]
    mac_entries = [e for e in raw_values if e["name"] == "ifPhysAddress"]
    assert serial_entries and serial_entries[0]["value"] == SERIAL
    assert mac_entries and mac_entries[0]["value"] == MAC

    catalog_dump = json.dumps(result["catalog_records"], sort_keys=True)
    assert SERIAL not in catalog_dump and MAC not in catalog_dump
    assert result["catalog_records"][0]["redacted"] == [
        {"name": "entPhysicalSerialNum", "oid": "1.3.6.1.2.1.47.31.1.1.1.11"},
        {"name": "ifPhysAddress", "oid": "1.3.6.1.2.1.2.2.1.6"},
    ]


def test_out_of_allowlist_source_is_refused() -> None:
    export = _base_export()
    export["source_id"] = "rogue-exporter"
    export["signature"] = sign_export(export, SIGNING_KEY)
    result = import_inventory(export, signature_key=SIGNING_KEY)
    assert result["valid"] is False
    assert any(e["code"] == "out_of_allowlist_source" for e in result["errors"])


def test_invalid_or_missing_signature_fails_closed() -> None:
    tampered = _signed_export()
    tampered["devices"][0]["oid_values"][0]["value"] = "tampered-description"
    result = import_inventory(tampered, signature_key=SIGNING_KEY)
    assert result["valid"] is False
    assert any(e["code"] == "invalid_signature" for e in result["errors"])

    unsigned = _base_export()
    result = import_inventory(unsigned, signature_key=SIGNING_KEY)
    assert result["valid"] is False
    assert any(e["code"] == "invalid_signature" for e in result["errors"])

    wrong_key = _signed_export()
    result = import_inventory(wrong_key, signature_key=bytes(16))
    assert result["valid"] is False


def test_signature_key_is_never_stored_or_echoed() -> None:
    result = import_inventory(_signed_export(), signature_key=SIGNING_KEY)
    dumped = json.dumps(result, sort_keys=True)
    assert "synthetic-owner-export-key" not in dumped


def test_snmp_v2c_and_lower_security_levels_are_refused() -> None:
    v2c = _base_export()
    v2c["protocol"] = {"name": "snmp", "version": 2, "security_level": "authPriv", "operation": "walk"}
    v2c["signature"] = sign_export(v2c, SIGNING_KEY)
    result = import_inventory(v2c, signature_key=SIGNING_KEY)
    assert any(e["code"] == "insecure_transport" for e in result["errors"])

    no_auth = _base_export()
    no_auth["protocol"] = {"name": "snmp", "version": 3, "security_level": "noAuthNoPriv", "operation": "walk"}
    no_auth["signature"] = sign_export(no_auth, SIGNING_KEY)
    result = import_inventory(no_auth, signature_key=SIGNING_KEY)
    assert any(e["code"] == "insecure_security_level" for e in result["errors"])


def test_write_operations_are_refused() -> None:
    export = _base_export()
    export["protocol"]["operation"] = "set"
    export["signature"] = sign_export(export, SIGNING_KEY)
    result = import_inventory(export, signature_key=SIGNING_KEY)
    assert any(e["code"] == "non_read_only_operation" for e in result["errors"])


def test_scan_and_credential_material_is_refused_and_never_stored() -> None:
    export = _base_export()
    export["target_ranges"] = ["192.0.2.0/24"]
    export["signature"] = sign_export(export, SIGNING_KEY)
    result = import_inventory(export, signature_key=SIGNING_KEY)
    assert any(e["code"] == "active_probe_disallowed" for e in result["errors"])

    with_creds = _base_export()
    with_creds["devices"][0]["oid_values"].append(
        {"oid": "1.3.6.1.2.1.1.1.0", "value": "x", "priv_passphrase": "hunter2-value"}
    )
    with_creds["signature"] = sign_export(with_creds, SIGNING_KEY)
    result = import_inventory(with_creds, signature_key=SIGNING_KEY)
    assert any(e["code"] == "secret_present" for e in result["errors"])
    assert "hunter2-value" not in json.dumps(result, sort_keys=True)


def test_unknown_oid_and_unknown_fields_are_explicit() -> None:
    export = _base_export()
    export["devices"][0]["oid_values"].append({"oid": "1.3.6.1.4.1.99999.1.2", "value": "x"})
    export["signature"] = sign_export(export, SIGNING_KEY)
    result = import_inventory(export, signature_key=SIGNING_KEY)
    assert any(e["code"] == "unknown_oid" for e in result["errors"])
    assert "never fetched" in next(
        e["detail"] for e in result["errors"] if e["code"] == "unknown_oid"
    )

    unknown_field = _base_export()
    unknown_field["devices"][0]["location_hint"] = "rack 3"
    unknown_field["signature"] = sign_export(unknown_field, SIGNING_KEY)
    result = import_inventory(unknown_field, signature_key=SIGNING_KEY)
    assert any(e["code"] == "unknown_extension" for e in result["errors"])


def test_oid_allowlist_classifies_rfc_inventory_oids() -> None:
    assert classify_oid("1.3.6.1.2.1.1.1.0")["name"] == "sysDescr"
    assert classify_oid("1.3.6.1.2.1.25.3.2.1.3")["name"] == "hrDeviceTable"
    assert classify_oid("1.3.6.1.2.1.47.31.1.1.1.2")["name"] == "entPhysicalTable"
    assert classify_oid("1.3.6.1.2.1.47.31.1.1.1.11")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.2.2.1.6")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.1.5.0")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.4.1.99999") is None
    assert set(SENSITIVE_OIDS) == {"1.3.6.1.2.1.47.31.1.1.1.11", "1.3.6.1.2.1.2.2.1.6"}
    assert RFC_REFERENCES["RFC 4133"].startswith("https://www.rfc-editor.org/")


def test_invalid_timestamp_is_reported_and_never_invented() -> None:
    export = _base_export()
    export["exported_at"] = "not-a-timestamp"
    export["signature"] = sign_export(export, SIGNING_KEY)
    result = import_inventory(export, signature_key=SIGNING_KEY)
    assert any(e["code"] == "invalid_timestamp" for e in result["errors"])

    missing = _base_export()
    del missing["exported_at"]
    missing["signature"] = sign_export(missing, SIGNING_KEY)
    result = import_inventory(missing, signature_key=SIGNING_KEY)
    assert any(e["code"] == "missing_field" for e in result["errors"])
    assert result["exported_at"] is None


def test_importer_performs_no_network_activity() -> None:
    source = (ROOT / "collectors" / "network" / "import" / "inventory_import.py").read_text(
        encoding="utf-8"
    )
    for forbidden in ("socket", "urllib", "requests", "subprocess", "http.client"):
        assert forbidden not in source
