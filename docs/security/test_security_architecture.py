"""Pytest fail-closed contract checks for the E16 security architecture (#1156 / UAD-E16-WP02-T01).

Targets Python 3.12 with the standard library only; the sole test dependency
is pytest. Fixture under test: tests/fixtures/security/architecture.json
(paired with docs/security/architecture.md).

Coverage map:
  - the only allowed collector-to-tenant-storage path is the declared chain
    (role_collector_client -> interface_ingest_submit -> role_collector_ingest
    -> user_data) and the collector has zero direct database access
  - neither hardware_catalog nor software_catalog accepts device UUIDs or
    unit serials (acceptance criterion)
  - the schema/role matrix agrees with the synthetic read, insert, and
    catalog promotion examples (testing requirement)
  - every denied operation and every interface carries fail-closed behavior
    and a reason; undeclared interfaces are rejected
  - defensive defaults stay passive, aligned with threat model #1155: all
    optional capabilities off, bounded limits, distinct unavailability vs
    permission-denied semantics
  - zero raw value copying and zero PII/serials/secrets in the fixture
"""

from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent          # docs/security
ROOT = HERE.parents[1]                          # repository root
FIXTURE = ROOT / "tests/fixtures/security/architecture.json"

FORBIDDEN_CATALOG_FIELDS = {
    "device_id", "unit_serial", "serial_number", "tenant_id", "user_id",
    "raw_value",
}
CATALOG_SCHEMAS = ("hardware_catalog", "software_catalog")
EXPECTED_COLLECTOR_PATH = (
    "role_collector_client", "interface_ingest_submit",
    "role_collector_ingest", "user_data",
)
UNCLASSIFIED_INTERFACE = "interface_undocumented_debug_dump"
SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"), "Stripe live key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "email address"),
    (re.compile(r"[^0-9a-fA-F][0-9a-fA-F]{32}[^0-9a-fA-F]"), "undashed hex serial"),
)


def _model() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_only_allowed_collector_path_is_declared_chain():
    model = _model()
    assert tuple(model["only_allowed_collector_to_tenant_path"]) == EXPECTED_COLLECTOR_PATH
    matrix = model["schema_role_matrix"]
    client = matrix["role_collector_client"]
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert client[schema] == [], "collector must have no direct DB access"
    assert client["catalog_promotion"] is False
    ingest = matrix["role_collector_ingest"]
    assert ingest["user_data"] == ["insert"]
    assert ingest["hardware_catalog"] == [] and ingest["software_catalog"] == []
    assert ingest["catalog_promotion"] is False


def test_catalogs_reject_device_uuids_and_unit_serials():
    model = _model()
    schemas = model["schemas"]
    assert schemas["user_data"]["accepts_device_uuid"] is True
    assert schemas["user_data"]["tenant_isolated_rls"] is True
    for name in CATALOG_SCHEMAS:
        schema = schemas[name]
        assert schema["accepts_device_uuid"] is False, name
        assert schema["accepts_unit_serial"] is False, name
        assert schema["tenant_isolated_rls"] is False, name
        assert set(schema["forbidden_fields"]) == FORBIDDEN_CATALOG_FIELDS, name


def test_schema_role_matrix_consistent_with_synthetic_operations():
    model = _model()
    matrix = model["schema_role_matrix"]
    interfaces = {iface["interface_id"] for iface in model["declared_interfaces"]}
    for op in model["synthetic_operations"]:
        case_id = op["case_id"]
        assert op["role"] in matrix, case_id
        grants = matrix[op["role"]]
        if op["interface_id"] == UNCLASSIFIED_INTERFACE:
            assert op["expected_allowed"] is False, case_id
            assert op["expected_reason"] == "unclassified_interface_rejected", case_id
            continue
        assert op["interface_id"] in interfaces, f"{case_id}: undeclared interface"
        if op["operation"] == "catalog_promotion":
            payload_forbidden = set(op["payload_fields"]) & FORBIDDEN_CATALOG_FIELDS
            if payload_forbidden:
                assert op["expected_allowed"] is False, case_id
                assert op["expected_reason"] == "forbidden_unit_identifier_in_catalog", case_id
            else:
                assert op["expected_allowed"] is grants["catalog_promotion"], case_id
        else:
            actions = grants[op["target_schema"]]
            assert op["expected_allowed"] is (op["operation"] in actions), case_id


def test_catalog_promotion_examples_cover_device_and_serial_rejection():
    model = _model()
    cases = {op["case_id"]: op for op in model["synthetic_operations"]}
    assert cases["op_catalog_promotion_sanitized_allowed"]["expected_allowed"] is True
    assert cases["op_catalog_promotion_with_device_uuid_rejected"]["expected_allowed"] is False
    assert cases["op_catalog_promotion_with_unit_serial_rejected"]["expected_allowed"] is False


def test_fail_closed_denials_and_interfaces_carry_reasons():
    model = _model()
    for op in model["synthetic_operations"]:
        if op["expected_allowed"] is False:
            assert op.get("expected_reason"), op["case_id"]
    for iface in model["declared_interfaces"]:
        assert iface["fail_closed_behavior"], iface["interface_id"]
        assert iface["allowed_read_actions"] or iface["allowed_write_actions"], \
            f"{iface['interface_id']}: interface permits nothing but is declared"


def test_passive_defensive_defaults_align_with_threat_model():
    model = _model()
    defaults = model["defensive_defaults"]
    capabilities = defaults["capabilities"]
    assert capabilities, "missing capability defaults"
    assert all(value is False for value in capabilities.values()), \
        "optional capabilities must default off"
    assert capabilities["compute_participation"] is False
    limits = defaults["limits"]
    assert 0 < limits["max_cpu_percent"] <= 100
    assert limits["max_payload_bytes"] > 0
    assert limits["min_poll_interval_seconds"] > 0
    status = defaults["capability_status_distinction"]
    assert status["distinct"] is True
    assert {status["unavailable"], status["denied"], status["empty"]} == {
        "capability_unavailable", "permission_denied", "observed_empty"}


def test_zero_raw_value_copying():
    model = _model()
    text = FIXTURE.read_text(encoding="utf-8")
    assert "Example CPU A" not in text, "raw observation payload copied into fixture"
    assert "logical_cpus" not in text and "threads" not in text
    for iface in model["declared_interfaces"]:
        for action in iface["allowed_write_actions"]:
            assert "raw" not in action.lower(), iface["interface_id"]


def test_fixture_is_synthetic_without_pii_serials_or_secrets():
    model = _model()
    assert model["synthetic_only"] is True
    assert model["contains_real_pii_or_serials"] is False
    text = FIXTURE.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(text), f"fixture contains {label}"


def test_negative_configuration_cases_fail_closed():
    model = _model()
    cases = model["negative_config_cases"]
    reasons = {case["expected_reason"] for case in cases}
    assert reasons == {
        "missing_required_settings", "invalid_resource_limits",
        "unapproved_capability_enablement"}
    for case in cases:
        assert case["expected_valid"] is False, case["case_id"]


def test_roles_and_interfaces_declared_consistently():
    model = _model()
    matrix_roles = set(model["schema_role_matrix"])
    interface_roles = {iface["service_role"] for iface in model["declared_interfaces"]}
    assert matrix_roles == interface_roles
    assert len(model["declared_interfaces"]) == 7


def test_markdown_doc_declares_single_path_and_catalog_rejection():
    doc = (HERE / "architecture.md").read_text(encoding="utf-8")
    assert "Only allowed path from collector to tenant storage" in doc
    assert "role_collector_client" in doc and "interface_ingest_submit" in doc
    assert "Forbidden fields" in doc
