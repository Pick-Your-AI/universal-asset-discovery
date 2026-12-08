"""Offline contract verification suite for UAD-E11-WP17-T01-ST02 (#820).

Verifies the E11-17 owner-provided network equipment inventory import contract
(``docs/architecture/contracts/e11-17-network-import.md``) and the parent T01
collector module (``collectors/network/import/inventory_import.py``, #788)
against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/network/import/`` (#819).

Package-specific invariant:
    Use bounded allowlisted source export and source IDs; never scan ranges,
    probe unknown peers or store raw secrets.

Enforces explicit ``unknown``/``denied``/``malformed`` separation, zero
device-control commands, zero network I/O, and explicit unexercised-capability
reporting. 100% offline, Python 3.12+ standard library + pytest only.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "collectors" / "network" / "import" / "inventory_import.py"
UNIT_TEST_PATH = ROOT / "tests" / "unit" / "test_network_inventory_import.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-17-network-import.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "network" / "import"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_baseline_output.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e11_wp17_st01_network_device_discovery.py"

_MODULE_NAME = "uad_e11_wp17_st02_inventory_import"


def _load_importer_module() -> Any:
    if _MODULE_NAME in sys.modules:
        return sys.modules[_MODULE_NAME]
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load importer module from {MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = mod
    spec.loader.exec_module(mod)
    return mod


importer = _load_importer_module()

CASES_DOC: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

INVARIANT_STATEMENT = (
    "Use bounded allowlisted source export and source IDs; "
    "never scan ranges, probe unknown peers or store raw secrets."
)

# Explicit disjoint error-code classification enforcing unknown vs denied separation.
DENIED_ERROR_CODES = frozenset(
    {
        "out_of_allowlist_source",
        "invalid_signature",
        "insecure_transport",
        "insecure_security_level",
        "non_read_only_operation",
        "active_probe_disallowed",
        "secret_present",
    }
)
UNKNOWN_ERROR_CODES = frozenset(
    {
        "unknown_oid",
        "unknown_extension",
    }
)
MALFORMED_ERROR_CODES = frozenset(
    {
        "unsupported_schema_version",
        "invalid_type",
        "invalid_value",
        "invalid_uuid",
        "invalid_timestamp",
        "missing_field",
    }
)
ALL_CONTRACT_ERROR_CODES = DENIED_ERROR_CODES | UNKNOWN_ERROR_CODES | MALFORMED_ERROR_CODES

ALLOWED_STDLIB_IMPORTS = frozenset(
    {
        "__future__",
        "datetime",
        "hashlib",
        "hmac",
        "json",
        "typing",
        "uuid",
    }
)
FORBIDDEN_NETWORK_OR_CONTROL_TOKENS = frozenset(
    {
        "socket",
        "urllib",
        "requests",
        "httpx",
        "aiohttp",
        "http.client",
        "subprocess",
        "os.system",
        "popen",
        "pysnmp",
        "easysnmp",
        "netmiko",
        "paramiko",
        "scapy",
        "ctypes",
    }
)

# Explicit record of capabilities intentionally not exercised by this offline suite.
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-snmpv3-network-transport",
        "capability": "Live SNMPv3 authPriv USM handshake, AES/SHA encryption, and UDP transport",
        "scope": "network_transport",
        "reason": (
            "E11-17 importer is strictly offline file processing with zero network I/O; "
            "live SNMPv3 sessions are owned by the owner-side export producer and blocked here."
        ),
        "evidence_ref": "collectors/network/import/inventory_import.py",
    },
    {
        "id": "live-postgres-three-collection-persistence",
        "capability": "Live PostgreSQL persistence and schema isolation across user_data, hardware_catalog, and software_catalog",
        "scope": "database_storage",
        "reason": (
            "Importer returns in-memory observation and catalog_record dicts; "
            "SQL DDL, row-level access controls, and database writes are not exercised offline."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "catalog-matching-and-compute-opt-in",
        "capability": "Hardware/software catalog matching resolution and separate compute opt-in gating",
        "scope": "downstream_enrichment",
        "reason": (
            "Importer explicitly emits catalog_id=None and match_confidence=None; "
            "catalog matching and compute participation opt-in belong to downstream stages."
        ),
        "evidence_ref": "docs/architecture/contracts/e11-17-network-import.md",
    },
    {
        "id": "production-hmac-key-lifecycle",
        "capability": "KMS/HSM storage, issuance, and rotation of owner export HMAC-SHA256 keys",
        "scope": "key_management",
        "reason": (
            "Tests supply synthetic in-memory signing keys per import call; "
            "key distribution and rotation infrastructure are outside this collector boundary."
        ),
        "evidence_ref": "tests/fixtures/uad/e11/network/import/cases.json",
    },
)


def _build_case_export(fixture_doc: dict[str, Any], case: dict[str, Any]) -> Any:
    signing_keys: dict[str, str] = fixture_doc["signing_keys"]
    mode = case["signature_mode"]

    if "export" in case:
        payload = copy.deepcopy(case["export"])
    else:
        payload = copy.deepcopy(fixture_doc["baseline_export"])

    if isinstance(payload, dict):
        for key, value in case.get("top_level_set", {}).items():
            payload[key] = copy.deepcopy(value)
        for key in case.get("top_level_delete", []):
            payload.pop(key, None)
        if "protocol_set" in case:
            payload["protocol"].update(copy.deepcopy(case["protocol_set"]))
        if "device0_set" in case:
            payload["devices"][0].update(copy.deepcopy(case["device0_set"]))
        if "append_oid_values" in case:
            payload["devices"][0]["oid_values"].extend(
                copy.deepcopy(case["append_oid_values"])
            )

    if mode in ("presigned", "raw"):
        return payload
    if mode == "missing":
        if isinstance(payload, dict):
            payload.pop("signature", None)
        return payload
    if mode == "empty":
        payload["signature"] = ""
        return payload
    if mode == "malformed":
        payload["signature"] = "not-a-valid-hmac-sha256-test-signature"
        return payload

    sign_key_id = case["sign_with_key_id"]
    assert sign_key_id is not None, f"{case['name']}: sign_with_key_id required for mode {mode}"
    sign_key = signing_keys[sign_key_id].encode("utf-8")
    payload["signature"] = importer.sign_export(payload, sign_key)

    if mode in ("valid", "wrong_key"):
        return payload
    if mode == "tamper_oid_value":
        payload["devices"][0]["oid_values"][0]["value"] = "tampered-synthetic-os-value"
        return payload
    if mode == "tamper_exported_at":
        payload["exported_at"] = "2026-12-06T12:05:00Z"
        return payload

    raise AssertionError(f"unsupported signature_mode: {mode!r}")


def _signed_baseline(*, key: bytes = b"synthetic-st02-test-key") -> dict[str, Any]:
    payload = copy.deepcopy(CASES_DOC["baseline_export"])
    payload["signature"] = importer.sign_export(payload, key)
    return payload


def _extract_error_codes_from_source(source: str) -> set[str]:
    tree = ast.parse(source)
    codes: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_error"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            codes.add(node.args[0].value)
    return codes


def build_contract_verification_report() -> dict[str, Any]:
    """Execute all ST01 fixture cases offline and produce a verification summary."""
    case_summaries: list[dict[str, Any]] = []
    for case in CASES_DOC["cases"]:
        export = _build_case_export(CASES_DOC, case)
        verify_key = CASES_DOC["signing_keys"][case["signing_key_id"]].encode("utf-8")
        allowed = case.get("allowed_source_ids")
        result = importer.import_inventory(
            export, allowed_source_ids=allowed, signature_key=verify_key
        )
        codes = [err["code"] for err in result["errors"]]
        classification = [
            "denied"
            if code in DENIED_ERROR_CODES
            else "unknown"
            if code in UNKNOWN_ERROR_CODES
            else "malformed"
            if code in MALFORMED_ERROR_CODES
            else "unclassified"
            for code in codes
        ]
        case_summaries.append(
            {
                "name": case["name"],
                "category": case["category"],
                "valid": result["valid"],
                "error_codes": codes,
                "error_classes": classification,
                "observation_count": len(result["observations"]),
                "catalog_record_count": len(result["catalog_records"]),
            }
        )

    return {
        "issue": "UAD-E11-WP17-T01-ST02",
        "contract": "uad.e11.network.import",
        "invariant": INVARIANT_STATEMENT,
        "cases_verified": len(case_summaries),
        "valid_cases": sum(1 for c in case_summaries if c["valid"]),
        "negative_control_cases": sum(1 for c in case_summaries if not c["valid"]),
        "zero_network_io": True,
        "zero_device_control_commands": True,
        "error_class_partition": {
            "denied": sorted(DENIED_ERROR_CODES),
            "unknown": sorted(UNKNOWN_ERROR_CODES),
            "malformed": sorted(MALFORMED_ERROR_CODES),
        },
        "case_summaries": case_summaries,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


@pytest.fixture(autouse=True)
def _forbid_network_and_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket, HTTP opener, or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_repo_deliverables_and_added_only_layout_invariants() -> None:
    for required in (
        MODULE_PATH,
        UNIT_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        EXPECTED_OUTPUT_PATH,
        ST01_TEST_PATH,
    ):
        assert required.exists(), f"Missing required deliverable: {required}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert CASES_DOC["synthetic"] is True
    assert EXPECTED_DOC["synthetic"] is True
    assert CASES_DOC["contract"] == "uad.e11.network.import"

    names = [c["name"] for c in CASES_DOC["cases"]]
    assert len(names) == len(set(names))
    assert len(names) >= 25
    for case in CASES_DOC["cases"]:
        assert case.get("synthetic") is True, case["name"]


def test_module_loaded_under_wp_specific_sys_modules_key() -> None:
    assert _MODULE_NAME in sys.modules
    assert sys.modules[_MODULE_NAME] is importer
    assert importer.__name__ == _MODULE_NAME


def test_collector_ast_imports_only_pure_stdlib_with_zero_network_or_control() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)

    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    assert imported_roots <= ALLOWED_STDLIB_IMPORTS, imported_roots - ALLOWED_STDLIB_IMPORTS

    lowered = source.lower()
    for forbidden in FORBIDDEN_NETWORK_OR_CONTROL_TOKENS:
        assert forbidden not in lowered, f"Forbidden token {forbidden!r} in collector source"

    forbidden_calls = frozenset(
        {"socket", "create_connection", "urlopen", "Popen", "system", "snmpset", "connect", "bind", "listen"}
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in forbidden_calls, node.func.id
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in forbidden_calls, node.func.attr


def test_contract_doc_covers_all_emitter_error_codes_and_rfc_oids() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    emitted_codes = _extract_error_codes_from_source(source)
    assert emitted_codes <= ALL_CONTRACT_ERROR_CODES
    assert emitted_codes == ALL_CONTRACT_ERROR_CODES

    for code in sorted(emitted_codes):
        assert code in CONTRACT_DOC, f"Error code {code!r} missing from contract doc"

    for oid in (
        *importer.ALLOWED_OIDS.keys(),
        *importer.ALLOWED_OID_PREFIXES.keys(),
        *importer.SENSITIVE_OIDS.keys(),
    ):
        assert oid in CONTRACT_DOC, f"OID {oid!r} missing from contract doc"

    for rfc in importer.RFC_REFERENCES:
        assert rfc in CONTRACT_DOC, f"RFC reference {rfc!r} missing from contract doc"


@pytest.mark.parametrize("case", CASES_DOC["cases"], ids=[c["name"] for c in CASES_DOC["cases"]])
def test_st01_fixture_case_verified_against_collector(case: dict[str, Any]) -> None:
    export = _build_case_export(CASES_DOC, case)
    verify_key = CASES_DOC["signing_keys"][case["signing_key_id"]].encode("utf-8")
    allowed = case.get("allowed_source_ids")

    result = importer.import_inventory(
        export, allowed_source_ids=allowed, signature_key=verify_key
    )
    expect = case["expect"]

    assert result["valid"] is expect["valid"], f"{case['name']}: {result['errors']}"
    assert [e["code"] for e in result["errors"]] == expect["error_codes"], case["name"]

    if "error_paths" in expect:
        assert [e["path"] for e in result["errors"]] == expect["error_paths"], case["name"]

    if "detail_contains" in expect:
        assert any(expect["detail_contains"] in e.get("detail", "") for e in result["errors"])

    if expect.get("exported_at_is_none"):
        assert result["exported_at"] is None

    if "source_id" in expect:
        assert result["source_id"] == expect["source_id"]

    if "observation_count" in expect:
        assert len(result["observations"]) == expect["observation_count"]

    if "catalog_record_count" in expect:
        assert len(result["catalog_records"]) == expect["catalog_record_count"]

    dumped_result = json.dumps(result, sort_keys=True)
    for forbidden_str in expect.get("must_not_contain", []):
        assert forbidden_str not in dumped_result

    dumped_catalog = json.dumps(result["catalog_records"], sort_keys=True)
    for sensitive_str in expect.get("catalog_must_not_contain", []):
        assert sensitive_str not in dumped_catalog


def test_baseline_output_matches_expected_and_preserves_three_collections() -> None:
    baseline_case = next(
        c for c in CASES_DOC["cases"] if c["name"] == "valid-baseline-multi-device-walk"
    )
    export = _build_case_export(CASES_DOC, baseline_case)
    verify_key = CASES_DOC["signing_keys"][baseline_case["signing_key_id"]].encode("utf-8")
    result = importer.import_inventory(export, signature_key=verify_key)

    assert result == EXPECTED_DOC["expected_result"]
    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC

    for obs in result["observations"]:
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["observed_at"] == result["exported_at"] == "2026-12-06T12:00:00Z"
        assert obs["schema_version"] == "1.0.0"

    # Unit-specific identifiers remain in user_data raw_value and are redacted from catalog_records.
    first_raw = result["observations"][0]["raw_value"]["oid_values"]
    assert {e["name"] for e in first_raw} >= {"sysName", "entPhysicalSerialNum", "ifPhysAddress"}
    first_redacted_names = {r["name"] for r in result["catalog_records"][0]["redacted"]}
    assert first_redacted_names == {"sysName", "entPhysicalSerialNum", "ifPhysAddress"}
    first_catalog_field_names = {f["name"] for f in result["catalog_records"][0]["fields"]}
    assert first_catalog_field_names.isdisjoint(first_redacted_names)


def test_bounded_allowlisted_source_ids_invariant() -> None:
    assert importer.DEFAULT_ALLOWED_SOURCE_IDS == frozenset({"network-owner-export"})

    key = b"synthetic-source-allowlist-key"
    export = _signed_baseline(key=key)
    assert importer.import_inventory(export, signature_key=key)["valid"] is True

    # Whitelist restricts to custom allowlist when supplied.
    refused = importer.import_inventory(
        export, allowed_source_ids={"custom-owner-only"}, signature_key=key
    )
    assert refused["valid"] is False
    assert [e["code"] for e in refused["errors"]] == ["out_of_allowlist_source"]

    # Empty allowlist fails closed for every source.
    empty_allow = importer.import_inventory(export, allowed_source_ids=set(), signature_key=key)
    assert empty_allow["valid"] is False
    assert [e["code"] for e in empty_allow["errors"]] == ["out_of_allowlist_source"]


@pytest.mark.parametrize("scan_key", sorted(importer.SCAN_KEYS))
def test_never_scan_ranges_or_probe_or_control_keys_invariant(scan_key: str) -> None:
    key = b"synthetic-scan-key"
    export = copy.deepcopy(CASES_DOC["baseline_export"])
    export["devices"][0][scan_key] = ["192.0.2.0/24"]
    export["signature"] = importer.sign_export(export, key)

    result = importer.import_inventory(export, signature_key=key)
    assert result["valid"] is False
    codes = {e["code"] for e in result["errors"]}
    assert "active_probe_disallowed" in codes
    assert "unknown_extension" in codes
    assert any(e["path"] == f"$.devices[0].{scan_key}" for e in result["errors"])


@pytest.mark.parametrize("secret_key", sorted(importer.SECRET_KEYS))
def test_never_store_or_echo_raw_secrets_invariant(secret_key: str) -> None:
    key = b"synthetic-secret-test-key"
    sentinel_secret = f"synthetic-nonprod-{secret_key}-sentinel-99"
    export = copy.deepcopy(CASES_DOC["baseline_export"])
    export["devices"][0]["oid_values"][0][secret_key] = sentinel_secret
    export["signature"] = importer.sign_export(export, key)

    result = importer.import_inventory(export, signature_key=key)
    assert result["valid"] is False
    codes = {e["code"] for e in result["errors"]}
    assert "secret_present" in codes
    assert "unknown_extension" in codes

    dumped = json.dumps(result, sort_keys=True)
    assert sentinel_secret not in dumped
    assert "synthetic-secret-test-key" not in dumped


@pytest.mark.parametrize("write_op", importer.WRITE_OPERATIONS)
def test_zero_device_control_commands_refuses_write_operations(write_op: str) -> None:
    key = b"synthetic-write-op-key"
    export = copy.deepcopy(CASES_DOC["baseline_export"])
    export["protocol"]["operation"] = write_op
    export["signature"] = importer.sign_export(export, key)

    result = importer.import_inventory(export, signature_key=key)
    assert result["valid"] is False
    assert [e["code"] for e in result["errors"]] == ["non_read_only_operation"]
    assert result["errors"][0]["path"] == "protocol.operation"


@pytest.mark.parametrize("read_op", importer.READ_ONLY_OPERATIONS)
def test_read_only_snmp_operations_are_accepted(read_op: str) -> None:
    key = b"synthetic-read-op-key"
    export = copy.deepcopy(CASES_DOC["baseline_export"])
    export["protocol"]["operation"] = read_op
    export["signature"] = importer.sign_export(export, key)

    result = importer.import_inventory(export, signature_key=key)
    assert result["valid"] is True
    assert result["errors"] == []


def test_oid_prefix_dot_boundary_prevents_unintended_extension() -> None:
    # Exact prefix + '.' is allowed; sibling numeric prefix without '.' is unknown_oid.
    assert importer.classify_oid("1.3.6.1.2.1.25.3.2.1.3")["name"] == "hrDeviceTable"
    assert importer.classify_oid("1.3.6.1.2.1.25.30") is None
    assert importer.classify_oid("1.3.6.1.2.1.47.310.1") is None
    assert importer.classify_oid("1.3.6.1.2.1.47.31.1.1.1.11")["scope"] == "user_data_only"
    assert importer.classify_oid("1.3.6.1.2.1.47.31.1.1.1.2")["scope"] == "catalog_safe"


def test_explicit_unknown_denied_and_malformed_separation() -> None:
    assert DENIED_ERROR_CODES.isdisjoint(UNKNOWN_ERROR_CODES)
    assert DENIED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    assert UNKNOWN_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)

    # Combined export with both a denied condition (SNMPv2c) and unknown conditions
    # (unknown_oid + unknown_extension) must surface all three distinctly.
    key = b"synthetic-separation-key"
    export = copy.deepcopy(CASES_DOC["baseline_export"])
    export["protocol"]["version"] = 2
    export["unexpected_meta"] = "preserve-explicitly"
    export["devices"][0]["oid_values"].append(
        {"oid": "1.3.6.1.2.1.25.30", "value": "unallowlisted-sibling"}
    )
    export["signature"] = importer.sign_export(export, key)

    result = importer.import_inventory(export, signature_key=key)
    assert result["valid"] is False
    codes = {e["code"] for e in result["errors"]}
    assert "insecure_transport" in codes
    assert "unknown_extension" in codes
    assert "unknown_oid" in codes
    assert codes & DENIED_ERROR_CODES == {"insecure_transport"}
    assert codes & UNKNOWN_ERROR_CODES == {"unknown_extension", "unknown_oid"}


def test_timestamp_retained_verbatim_and_never_invented() -> None:
    key = b"synthetic-timestamp-key"
    export = copy.deepcopy(CASES_DOC["baseline_export"])
    export["exported_at"] = "2026-12-06T12:34:56.789000+00:00"
    export["signature"] = importer.sign_export(export, key)

    result = importer.import_inventory(export, signature_key=key)
    assert result["valid"] is True
    assert result["exported_at"] == "2026-12-06T12:34:56.789000+00:00"
    assert all(
        obs["observed_at"] == "2026-12-06T12:34:56.789000+00:00"
        for obs in result["observations"]
    )

    # Missing timestamp yields missing_field and exported_at=None (never synthesized).
    missing = copy.deepcopy(CASES_DOC["baseline_export"])
    del missing["exported_at"]
    missing["signature"] = importer.sign_export(missing, key)
    res_missing = importer.import_inventory(missing, signature_key=key)
    assert res_missing["valid"] is False
    assert res_missing["exported_at"] is None
    assert [e["code"] for e in res_missing["errors"]] == ["missing_field"]


def test_explicit_unexercised_capabilities_and_verification_report() -> None:
    report = build_contract_verification_report()

    assert report["issue"] == "UAD-E11-WP17-T01-ST02"
    assert report["contract"] == "uad.e11.network.import"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["cases_verified"] == len(CASES_DOC["cases"])
    assert report["valid_cases"] >= 6
    assert report["negative_control_cases"] >= 20
    assert report["zero_network_io"] is True
    assert report["zero_device_control_commands"] is True

    for summary in report["case_summaries"]:
        assert "unclassified" not in summary["error_classes"], summary

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
    seen_ids: set[str] = set()
    for entry in unexercised:
        assert set(entry) == {"id", "capability", "scope", "reason", "evidence_ref"}
        assert all(isinstance(v, str) and v.strip() for v in entry.values())
        assert entry["id"] not in seen_ids
        seen_ids.add(entry["id"])
        assert (ROOT / entry["evidence_ref"]).exists(), entry["evidence_ref"]
        assert not re.search(r"/(?:Users|home)/", entry["reason"])
