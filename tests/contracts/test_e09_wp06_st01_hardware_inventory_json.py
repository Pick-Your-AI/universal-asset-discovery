"""Offline contract tests for UAD-E09-WP06-T01-ST01 (#675).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/hardware-inventory.json`` against the real
hardware inventory collector at
``collectors/fleet/hardware-inventory/e09_wp06_hardware_inventory.py`` and
policy module at
``collectors/fleet/hardware-inventory/e09_wp06_hardware_inventory_policy.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest and tables matching the contract doc.
- Replays all 24 planned fixture cases (positive, partial, quarantine, and
  negative/refusal cases) under mocked offline socket guards and asserts exact
  disposition, mapping status, quarantine reason, typed facts, missing fields,
  incompatible fields, excluded columns, and ``creates_global_product == False``.
- Verifies ST01 invariants and edge cases against the real module:
  * Missing CPU model stays explicit ``unknown`` (``sentinel`` / ``missing``)
  * SKU/model conflicts quarantine without creating global catalog products
  * Partial hardware enforces typed units without coercing invalid values
  * Prohibited serial/asset/MAC/IP/hostname columns are rejected in SQL or
    excluded before persistence with zero value leakage
  * Device UUID mapping vs. quarantine and cross-tenant registry isolation
  * Three-collection separation (``user_data`` envelopes vs. zero
    ``hardware_catalog`` writes) and ``schemas/observations/v1.json`` conformance
  * Phase 1 gate, scope, edition, OS, version, permission, write, SQL shape,
    transport, and fail-closed fixture validation boundaries

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "hardware-inventory.json"
)
HARDWARE_DIR = ROOT / "collectors" / "fleet" / "hardware-inventory"
POLICY_PATH = HARDWARE_DIR / "e09_wp06_hardware_inventory_policy.py"
MODULE_PATH = HARDWARE_DIR / "e09_wp06_hardware_inventory.py"
PARENT_TEST_PATH = HARDWARE_DIR / "test_e09_wp06_hardware_inventory.py"
NOTICE_PATH = HARDWARE_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "hardware-inventory.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP06-T01-ST01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("e09_wp06_hardware_inventory_policy", POLICY_PATH)
collector = _load_module("e09_wp06_hardware_inventory", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "fleet-host-detail-linux-accepted",
    "osquery-system-info-macos-accepted",
    "osquery-cpu-info-windows-accepted",
    "osquery-pci-devices-linux-accepted",
    "missing-cpu-model-osquery",
    "missing-cpu-model-fleet",
    "sku-mismatch-quarantined",
    "partial-hardware-incompatible-and-omitted",
    "serial-column-excluded-before-persistence",
    "serial-column-sql-rejected",
    "missing-device-uuid-quarantined",
    "phase1-gate-not-passed",
    "scope-mismatch-tenant-org",
    "scope-mismatch-team",
    "edition-gated-free-team-filter",
    "os-gated-pci-devices-windows",
    "os-unverified-freebsd",
    "permission-denied-403",
    "permission-denied-osquery-tcc",
    "version-gated-npu-table",
    "prohibited-write-fleet-post",
    "disallowed-sql-wildcard",
    "empty-hardware-result",
    "malformed-recorded-payload",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http.client", "urllib.request", "requests", "httpx", "subprocess", "ftplib", "ssl"}
)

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

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = dict(collector.load_fixture(FIXTURE_PATH))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
SKU_CATALOG: dict[str, dict[str, str]] = FIXTURE["sku_catalog"]
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)


def _collect_offline(
    case: dict[str, Any],
    *,
    sku_catalog: dict[str, dict[str, str]] | None = SKU_CATALOG,
) -> Any:
    """Replay one fixture case with socket network calls blocked."""
    with unittest.mock.patch.object(
        socket, "socket", side_effect=AssertionError("unexpected socket creation")
    ):
        with unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ):
            return collector.collect(case, sku_catalog=sku_catalog)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        POLICY_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        OBSERVATION_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "collectors" / "fleet",
        HARDWARE_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    for py_path in (POLICY_PATH, MODULE_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in FORBIDDEN_NETWORK_IMPORTS, (
                        f"forbidden import {alias.name} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in FORBIDDEN_NETWORK_IMPORTS, (
                    f"forbidden import {node.module} in {py_path}"
                )

    test_tree = ast.parse(Path(__file__).resolve().read_text(encoding="utf-8"))
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in (FORBIDDEN_NETWORK_IMPORTS - {"socket"})
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in (FORBIDDEN_NETWORK_IMPORTS - {"socket"})

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_pins_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert FIXTURE["license"] == {
        "fleet": {
            "expression": "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary",
            "selected_route": None,
            "vendored_upstream_source": False,
        },
        "osquery": {
            "expression": "Apache-2.0 OR GPL-2.0-only",
            "selected_route": None,
            "vendored_upstream_source": False,
        },
    }
    assert FIXTURE["capabilities"] == policy.capabilities()
    assert set(SKU_CATALOG) == {"21HM-SYNTH-A", "MAC-SYNTH-M3"}

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert policy.REQUIRED_TAGS <= seen_tags

    actual_sha = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", actual_sha)

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "hardware-inventory.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {actual_sha}"
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == policy.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == collector.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay report determinism and full pass verification offline.
    with unittest.mock.patch.object(
        socket, "socket", side_effect=AssertionError("unexpected socket creation")
    ), unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("unexpected network connection")
    ):
        report_1 = collector.replay_report(FIXTURE_PATH)
        report_2 = collector.replay_report(FIXTURE_PATH)

    assert report_1 == report_2
    assert report_1.all_passed is True
    assert report_1.case_count == len(EXPECTED_CASE_IDS)
    assert report_1.passed_count == len(EXPECTED_CASE_IDS)
    assert report_1.failed_count == 0
    assert report_1.fixture_sha256 == actual_sha
    for outcome in report_1.case_outcomes:
        assert outcome["matched"] is True, outcome
        assert outcome["unexpected_outputs"] == []


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _collect_offline(case)
    assert result.case_id == case_id
    assert result.kind == case["kind"]
    assert result.disposition == expected["disposition"]
    assert result.mapping_status == expected["mapping_status"]
    assert result.quarantine_reason == expected["quarantine_reason"]

    actual_facts = [
        {
            "field": f["field"],
            "value": f["value"],
            "unit": f["unit"],
            "verification_state": f["verification_state"],
            "field_status": f["field_status"],
        }
        for f in result.facts
    ]
    assert actual_facts == expected["facts"]
    assert list(result.missing_fields) == expected["missing_fields"]
    assert list(result.incompatible_fields) == expected["incompatible_fields"]
    assert list(result.excluded_columns) == expected["excluded_columns"]
    assert result.creates_global_product is expected["creates_global_product"] is False

    # Invariant: Fleet requests are read-only GETs and never hit write paths.
    for req in result.requests_made:
        method, _path_part = req.split(" ", 1)
        assert method == "GET"

    # Invariant: three-collection separation and device UUID vs. quarantine enforcement.
    obs_id = "12345678-1234-4123-8123-1234567890ab"
    ingested_at = "2026-06-01T12:10:00Z"
    bundle = collector.build_persistence_bundle(
        result,
        observation_id=obs_id,
        ingested_at=ingested_at,
    )
    assert bundle["hardware_catalog_writes"] == []
    assert bundle["creates_global_product"] is False

    if result.disposition in policy.OBSERVABLE_DISPOSITIONS and result.device_uuid is not None:
        assert UUID_RE.fullmatch(result.device_uuid)
        obs = collector.build_observation(
            result,
            observation_id=obs_id,
            ingested_at=ingested_at,
        )
        assert set(OBSERVATION_SCHEMA["required"]) <= set(obs)
        assert set(obs) <= set(OBSERVATION_SCHEMA["properties"])
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["normalized_value"]["collection"] == "user_data"
        assert obs["normalized_value"]["creates_global_product"] is False
        assert len(bundle["user_data_observations"]) == 1
    else:
        with pytest.raises(collector.HardwareInventoryError):
            collector.build_observation(
                result,
                observation_id=obs_id,
                ingested_at=ingested_at,
            )
        assert bundle["user_data_observations"] == []

    # Invariant: zero token or prohibited raw asset values leak into outputs.
    serialized = json.dumps(dataclasses.asdict(result)) + json.dumps(bundle)
    token = (case.get("credentials") or {}).get("token")
    if token:
        assert token not in serialized
    for excluded_col in result.excluded_columns:
        assert excluded_col in policy.PROHIBITED_RAW_ASSET_FIELDS or excluded_col in policy.HOST_LOCAL_NON_PRODUCT_FIELDS


# ----------------------------------------------------------- ST01 case-specific checks


def test_st01_missing_cpu_model_stays_explicit_unknown() -> None:
    osq_res = _collect_offline(CASES_BY_ID["missing-cpu-model-osquery"])
    assert osq_res.disposition == policy.ACCEPTED_PARTIAL
    assert osq_res.mapping_status == "mapped"
    assert osq_res.missing_fields == ("cpu.model",)
    cpu_model_fact = next(f for f in osq_res.facts if f["field"] == "cpu.model")
    assert cpu_model_fact["value"] is None
    assert cpu_model_fact["verification_state"] == "unknown"
    assert cpu_model_fact["field_status"] == "sentinel"
    assert "cpu.model" not in osq_res.product_identifiers
    assert osq_res.creates_global_product is False

    fleet_res = _collect_offline(CASES_BY_ID["missing-cpu-model-fleet"])
    assert fleet_res.disposition == policy.ACCEPTED_PARTIAL
    assert fleet_res.mapping_status == "mapped"
    assert set(fleet_res.missing_fields) == {"cpu.brand", "cpu.model"}
    facts_by_field = {f["field"]: f for f in fleet_res.facts}
    assert facts_by_field["cpu.brand"]["field_status"] == "null"
    assert facts_by_field["cpu.model"]["field_status"] == "missing"
    for key in ("cpu.brand", "cpu.model"):
        assert facts_by_field[key]["value"] is None
        assert facts_by_field[key]["verification_state"] == "unknown"
        assert key not in fleet_res.product_identifiers


def test_st01_sku_mismatch_quarantines_without_global_product() -> None:
    res = _collect_offline(CASES_BY_ID["sku-mismatch-quarantined"])
    assert res.disposition == policy.QUARANTINED
    assert res.mapping_status == "mapped"
    assert res.quarantine_reason == "sku_mismatch"
    assert res.sku_conflict is not None
    assert res.sku_conflict["reason"] == "sku_mismatch"
    assert res.creates_global_product is False

    facts_by_field = {f["field"]: f for f in res.facts}
    assert facts_by_field["hardware.model"]["verification_state"] == "conflicting"
    assert facts_by_field["hardware.sku"]["verification_state"] == "conflicting"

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


def test_st01_partial_hardware_and_typed_units() -> None:
    partial_res = _collect_offline(CASES_BY_ID["partial-hardware-incompatible-and-omitted"])
    assert partial_res.disposition == policy.ACCEPTED_PARTIAL
    assert partial_res.incompatible_fields == ("physical_memory",)
    assert partial_res.missing_fields == ("cpu.logical_cores",)
    mem_fact = next(f for f in partial_res.facts if f["field"] == "memory.bytes")
    assert mem_fact["value"] is None
    assert mem_fact["unit"] == "bytes"
    assert mem_fact["verification_state"] == "unverified"
    assert mem_fact["field_status"] == "incompatible"
    assert "memory.bytes" not in partial_res.product_identifiers

    cpu_win = _collect_offline(CASES_BY_ID["osquery-cpu-info-windows-accepted"])
    assert cpu_win.disposition == policy.ACCEPTED
    units = {f["field"]: f["unit"] for f in cpu_win.facts}
    assert units["cpu.physical_cores"] == "cores"
    assert units["cpu.logical_cores"] == "cores"
    assert units["cpu.address_width_bits"] == "bits"
    assert units["cpu.max_clock_speed_mhz"] == "MHz"
    assert any(f.get("slot") == {"socket_designation": "CPU0-SYNTHETIC"} for f in cpu_win.facts)

    pci_linux = _collect_offline(CASES_BY_ID["osquery-pci-devices-linux-accepted"])
    assert pci_linux.disposition == policy.ACCEPTED
    assert "pci.slot" not in pci_linux.product_identifiers
    assert pci_linux.product_identifiers["pci.vendor_id"] == "0x8086"
    assert pci_linux.product_identifiers["pci.model_id"] == "0xa700"
    assert any(f.get("slot") == {"pci_slot": "0000:00:02.0"} for f in pci_linux.facts)


def test_st01_serial_column_exclusion_and_sql_rejection() -> None:
    rest_res = _collect_offline(CASES_BY_ID["serial-column-excluded-before-persistence"])
    assert rest_res.disposition == policy.ACCEPTED_PARTIAL
    assert rest_res.excluded_columns == (
        "asset_tag",
        "board_serial",
        "hardware_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
    )
    bundle = collector.build_persistence_bundle(
        rest_res,
        observation_id="88888888-8888-4888-8888-888888888888",
        ingested_at="2026-06-01T12:01:00Z",
    )
    serialized = json.dumps(dataclasses.asdict(rest_res)) + json.dumps(bundle)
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

    sql_res = _collect_offline(CASES_BY_ID["serial-column-sql-rejected"])
    assert sql_res.disposition == policy.REJECTED_RESTRICTED_COLUMN
    assert sql_res.mapping_status == "not_mapped"
    assert sql_res.facts == ()


def test_st01_device_uuid_quarantine_and_refusal_gates() -> None:
    q_res = _collect_offline(CASES_BY_ID["missing-device-uuid-quarantined"])
    assert q_res.disposition == policy.QUARANTINED
    assert q_res.mapping_status == "quarantined"
    assert q_res.device_uuid is None
    assert q_res.quarantine_reason == "invalid_device_uuid"
    assert q_res.facts == ()
    assert q_res.excluded_columns == ("hostname",)

    assert _collect_offline(CASES_BY_ID["phase1-gate-not-passed"]).disposition == policy.REJECTED_GATE_NOT_MET
    assert _collect_offline(CASES_BY_ID["scope-mismatch-tenant-org"]).disposition == policy.REJECTED_ORG_SCOPE
    assert _collect_offline(CASES_BY_ID["scope-mismatch-team"]).disposition == policy.REJECTED_ORG_SCOPE
    assert _collect_offline(CASES_BY_ID["edition-gated-free-team-filter"]).disposition == policy.REJECTED_EDITION_GATED
    assert _collect_offline(CASES_BY_ID["os-gated-pci-devices-windows"]).disposition == policy.UNSUPPORTED_FOR_OS
    assert _collect_offline(CASES_BY_ID["os-unverified-freebsd"]).disposition == policy.NOT_YET_VERIFIED
    assert _collect_offline(CASES_BY_ID["permission-denied-403"]).disposition == policy.REJECTED_PERMISSION
    assert _collect_offline(CASES_BY_ID["permission-denied-osquery-tcc"]).disposition == policy.OS_PERMISSION_LIMITED
    assert _collect_offline(CASES_BY_ID["version-gated-npu-table"]).disposition == policy.VERSION_GATED
    assert _collect_offline(CASES_BY_ID["prohibited-write-fleet-post"]).disposition == policy.PROHIBITED_WRITE
    assert _collect_offline(CASES_BY_ID["disallowed-sql-wildcard"]).disposition == policy.REJECTED_QUERY_SHAPE
    assert _collect_offline(CASES_BY_ID["empty-hardware-result"]).disposition == policy.ACCEPTED_EMPTY
    assert _collect_offline(CASES_BY_ID["malformed-recorded-payload"]).disposition == policy.REJECTED_UNEXPECTED_RESULT


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_cross_tenant_transport_sql_and_sku_conflict() -> None:
    # 1. Cross-tenant unregistered device UUID routes to quarantine.
    cross_tenant = copy.deepcopy(CASES_BY_ID["osquery-system-info-macos-accepted"])
    cross_tenant["device_registry"] = {
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc": {
            "22222222-2222-4222-8222-222222222222": "dddd2222-2222-4222-8222-222222222222"
        }
    }
    cross_res = _collect_offline(cross_tenant)
    assert cross_res.disposition == policy.QUARANTINED
    assert cross_res.quarantine_reason == "unregistered_device_uuid"
    assert cross_res.device_uuid is None
    assert cross_res.facts == ()

    # 2. Fleet REST transport & auth edge cases (401, 302, 429, 503, missing creds, non-readonly).
    base_fleet = copy.deepcopy(CASES_BY_ID["fleet-host-detail-linux-accepted"])

    missing_creds = copy.deepcopy(base_fleet)
    missing_creds["credentials"] = {}
    assert _collect_offline(missing_creds).disposition == policy.REJECTED_CREDENTIALS_MISSING

    insecure_http = copy.deepcopy(base_fleet)
    insecure_http["config"]["base_url"] = "http://fleet-synthetic.example.internal"
    assert _collect_offline(insecure_http).disposition == policy.REJECTED_INSECURE_TRANSPORT

    ip_literal = copy.deepcopy(base_fleet)
    ip_literal["config"]["base_url"] = "https://192.0.2.10"
    assert _collect_offline(ip_literal).disposition == policy.REJECTED_INSECURE_TRANSPORT

    tls_off = copy.deepcopy(base_fleet)
    tls_off["config"]["tls_verify"] = False
    assert _collect_offline(tls_off).disposition == policy.REJECTED_TLS_ERROR

    for status, expected_disp in (
        (401, policy.REJECTED_AUTH),
        (302, policy.REJECTED_REDIRECT),
        (429, policy.RETRYABLE_RATE_LIMITED),
        (503, policy.RETRYABLE_UPSTREAM_ERROR),
    ):
        mutated = copy.deepcopy(base_fleet)
        mutated["recorded"]["responses"]["GET /api/v1/fleet/hosts/101"] = [
            {"status": status, "body": {"message": f"synthetic-{status}"}}
        ]
        assert _collect_offline(mutated).disposition == expected_disp

    non_ro = copy.deepcopy(base_fleet)
    non_ro["recorded"]["responses"]["GET /api/v1/fleet/me"][0]["body"]["user"]["global_role"] = "admin"
    assert _collect_offline(non_ro).disposition == policy.REJECTED_NON_READONLY_IDENTITY

    # 3. Secondary SKU mismatch (different SKU between Fleet and secondary osquery).
    sec_sku = copy.deepcopy(CASES_BY_ID["sku-mismatch-quarantined"])
    sec_sku["recorded"]["responses"]["GET /api/v1/fleet/hosts/103"][0]["body"]["host"]["hardware_model"] = "Model-X1-Gen11"
    sec_sku["recorded"]["secondary_osquery_row"]["hardware_sku"] = "OTHER-SKU-SYNTH"
    sec_res = _collect_offline(sec_sku)
    assert sec_res.disposition == policy.QUARANTINED
    assert sec_res.quarantine_reason == "sku_mismatch"
    assert sec_res.sku_conflict is not None
    assert sec_res.sku_conflict["conflicting_fields"] == ["hardware.sku"]

    # 4. Typed unit boundary checks: bool and negative values never coerce.
    for bad_val in (True, False, -1, "12.5", "not-a-number"):
        val, state, status = policy.normalize_typed_fact_value(
            policy.HARDWARE_FIELD_SPECS["cpu.physical_cores"], bad_val
        )
        assert val is None and state == "unverified" and status == "incompatible"

    # 5. Conservative osquery SQL lexical bounds.
    assert (
        policy.evaluate_osquery_sql(
            "SELECT hardware_vendor FROM system_info LIMIT 0;",
            runtime_os="linux",
            osquery_version="5.14.1",
        ).disposition
        == policy.REJECTED_QUERY_SHAPE
    )
    assert (
        policy.evaluate_osquery_sql(
            "SELECT hardware_vendor FROM system_info LIMIT 101;",
            runtime_os="linux",
            osquery_version="5.14.1",
        ).disposition
        == policy.REJECTED_QUERY_SHAPE
    )
    assert (
        policy.evaluate_osquery_sql(
            "SELECT hardware_vendor FROM system_info;",
            runtime_os="android",
            osquery_version="5.14.1",
        ).disposition
        == policy.UNSUPPORTED_FOR_OS
    )


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("license"), "missing top-level fields"),
        (lambda doc: doc.__setitem__("unexpected_key", True), "unknown top-level fields"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic"),
        (lambda doc: doc["pins"].__setitem__("osquery", "5.0.0"), "pins"),
        (lambda doc: doc["license"]["osquery"].__setitem__("selected_route", "Apache-2.0"), "selected_route"),
        (lambda doc: doc["capabilities"].__setitem__("max_rows", 999), "capabilities"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "kebab-case"),
        (lambda doc: doc["cases"][0]["tags"].append("unsupported-tag"), "unsupported tags"),
        (lambda doc: doc["cases"][0]["expected"].__setitem__("creates_global_product", True), "creates_global_product"),
        (
            lambda doc: doc.__setitem__(
                "cases", [c for c in doc["cases"] if "sku-mismatch" not in c["tags"]]
            ),
            "missing required replay coverage tags",
        ),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(collector.HardwareInventoryError) as exc_info:
            collector.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)
