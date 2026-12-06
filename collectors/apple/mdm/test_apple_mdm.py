"""Tests for the Apple MDM inventory parser (UAD-E11-WP07-T01).

Stdlib-only; runs under the repository's pytest command. No Apple device or
MDM service is contacted: every case is a recorded synthetic response.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import apple_mdm as mdm  # noqa: E402
import apple_mdm_policy as policy  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e11-07-apple-mdm.md"

EXPECTED_ATTRS = {
    "status": lambda record: record.status,
    "partial_reasons": lambda record: list(record.partial_reasons),
    "enrollment_identifiers": lambda record: dict(record.enrollment_identifiers),
    "device_information": lambda record: dict(record.device_information),
    "installed_applications": lambda record: [
        dict(app) for app in record.installed_applications
    ],
    "security_info": lambda record: dict(record.security_info),
    "redacted_fields": lambda record: list(record.redacted_fields),
    "user_data_fields": lambda record: list(record.user_data_fields),
}


def _fixture():
    return mdm.load_fixture(FIXTURE_PATH)


def _raw_fixture():
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scope(case):
    data = {**_fixture()["base_scope"], **case["scope"]}
    if data.get("pagination") is not None:
        data["pagination"] = mdm.Pagination(**data["pagination"])
    return mdm.QueryScope(command=case["command"], **data)


def _record(case):
    return mdm.parse_inventory_response(case["response"], _scope(case))


def _case(case_id):
    return next(case for case in _fixture()["cases"] if case["id"] == case_id)


def _expect_error(document):
    try:
        mdm.validate_fixture(document)
    except mdm.MdmContractError as exc:
        return str(exc)
    raise AssertionError("expected MdmContractError")


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_synthetic_and_pinned():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert (
        fixture["apple_mdm"]["documentation_root"]
        == policy.APPLE_MDM_DOCUMENTATION_ROOT
    )
    assert fixture["apple_mdm"]["read_at"] == policy.DOCUMENTATION_READ_AT
    assert fixture["apple_mdm"]["platform_matrix_status"] == "not-yet-verified"
    assert set(fixture["apple_mdm"]["project_platforms"]) == policy.PROJECT_PLATFORMS


def test_only_inventory_commands_are_classified_as_inventory():
    for command in policy.INVENTORY_COMMANDS:
        assert policy.classify_command(command) == "inventory"
    for command in (
        "EraseDevice",
        "InstallProfile",
        "RemoveProfile",
        "DeviceConfigured",
        "",
        None,
        5,
    ):
        assert policy.classify_command(command) == "refused"


def test_command_references_and_platforms_are_pinned():
    for command in policy.INVENTORY_COMMANDS:
        assert policy.COMMAND_REFERENCES[command].startswith(
            policy.APPLE_MDM_DOCUMENTATION_ROOT
        )
        documented = {name.lower() for name, _ in policy.COMMAND_PLATFORMS[command]}
        assert {"macos", "ios", "ipados"} <= documented, command


def test_field_policy_is_explicit():
    for surface, retained, user_data in policy.RETENTION_POLICY:
        assert retained, surface
        assert user_data <= retained, surface
    assert policy.DEVICE_INFORMATION_USER_DATA <= policy.DEVICE_INFORMATION_RETAINED
    assert not set(policy.INSTALLED_APPLICATION_RETAINED) & policy.USER_DATA_ONLY_LEAVES


def test_catalog_admission_defaults_to_private():
    for name in (
        "SerialNumber",
        "UDID",
        "IMEI",
        "WiFiMAC",
        "EnrollmentID",
        "tenant_id",
        "device_id",
    ):
        assert policy.catalog_admission(f"x.{name}") == "user_data_only", name
    for name in ("ModelName", "Model", "ProductName", "Identifier", "Version"):
        assert policy.catalog_admission(f"x.{name}") == "catalog_safe", name
    assert policy.catalog_admission("x.SomeNewField") == "user_data_only"
    try:
        policy.catalog_admission("")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for an empty field path")


def test_replay_cases_match_expected():
    fixture = _fixture()
    for case in fixture["cases"]:
        record = _record(case)
        expected = case["expected"]
        for name, getter in EXPECTED_ATTRS.items():
            assert getter(record) == expected[name], (case["id"], name)
        dumped = record.to_dict()
        assert dumped["collection"] == "user_data"
        assert dumped["zero_device_control_commands"] is True
        assert dumped["source"] == "apple_mdm"
        assert dumped["source_record_id"].startswith(f"apple-mdm:{case['command']}:")
        assert record.source_record_id == _record(case).source_record_id


def test_query_scope_is_retained():
    fixture = _fixture()
    for case in fixture["cases"]:
        record = _record(case)
        scope = _scope(case)
        assert record.scope == scope
        dumped = record.to_dict()["query_scope"]
        assert dumped["tenant_id"] == scope.tenant_id
        assert dumped["device_id"] == scope.device_id
        assert dumped["enrollment_mode"] == scope.enrollment_mode
        assert dumped["command"] == scope.command
        assert dumped["queried_at"] == scope.queried_at
        expected_pagination = case["scope"].get("pagination")
        if expected_pagination is not None:
            assert dumped["pagination"] == expected_pagination
        else:
            assert dumped["pagination"] is None


def test_byod_never_retains_hardware_identifiers():
    fixture = _fixture()
    byod = [case for case in fixture["cases"] if "byod" in case["tags"]]
    assert byod
    for case in byod:
        record = _record(case)
        for name in policy.DEVICE_INFORMATION_USER_DATA:
            assert name not in record.device_information, case["id"]
        if case["id"] == "byod-unexpected-hardware-identifiers":
            for name in ("SerialNumber", "UDID", "IMEI", "WiFiMAC"):
                assert name in record.redacted_fields
            assert "EXAMPLE-SERIAL-0001" not in json.dumps(record.to_dict())


def test_recovery_key_is_never_retained():
    record = _record(_case("supervised-security-info"))
    assert "FDE_PersonalRecoveryKeyCMS" in record.redacted_fields
    assert "BootstrapTokenRequiredForSoftwareUpdate" in record.redacted_fields
    serialized = json.dumps(record.to_dict())
    assert "EXAMPLE-RECOVERY-KEY-VALUE-NEVER-RETAINED" not in serialized


def test_catalog_projection_is_product_identity_only():
    record = _record(_case("supervised-device-information"))
    projection = mdm.catalog_projection(record)
    assert projection["hardware_catalog"]["ModelName"] == "MacBookPro18,3"
    assert projection["hardware_catalog"]["ProductName"] == "Mac14,7"
    serialized = json.dumps(projection)
    scope = _scope(_case("supervised-device-information"))
    for forbidden in (
        "SerialNumber",
        "UDID",
        "WiFiMAC",
        scope.tenant_id,
        scope.device_id,
    ):
        assert forbidden not in serialized, forbidden
    for case in _fixture()["cases"]:
        json.dumps(mdm.catalog_projection(_record(case)))


def test_denied_and_unsupported_cases_parse_nothing():
    fixture = _fixture()
    for case in fixture["cases"]:
        record = _record(case)
        if record.status in {"denied", "unsupported"}:
            assert record.device_information == {}, case["id"]
            assert record.installed_applications == (), case["id"]
            assert record.security_info == {}, case["id"]
        if record.status == "unsupported":
            assert record.enrollment_identifiers == {}, case["id"]


def test_error_chain_is_preserved_without_payload():
    record = _record(_case("denied-error-chain"))
    assert record.status == "denied"
    assert record.partial_reasons == ("error_chain",)
    assert record.errors == (
        {
            "error_code": 9001,
            "error_domain": "EXAMPLE-ErrorDomain",
            "description": "Synthetic failure description",
        },
    )


def test_device_control_command_is_refused():
    fixture = _fixture()
    scope = mdm.QueryScope(command="EraseDevice", **fixture["base_scope"])
    record = mdm.parse_inventory_response({"Status": "Acknowledged"}, scope)
    assert record.status == "unsupported"
    assert record.partial_reasons == ("device_control_or_unknown_command",)
    assert record.to_dict()["zero_device_control_commands"] is True


def test_malformed_response_shapes():
    fixture = _fixture()
    base = fixture["base_scope"]
    device_scope = mdm.QueryScope(command="DeviceInformation", **base)
    assert mdm.parse_inventory_response(
        "not-an-object", device_scope
    ).partial_reasons == ("response_not_an_object",)
    assert mdm.parse_inventory_response(
        {"Status": "Bogus"}, device_scope
    ).partial_reasons == ("unknown_response_status",)
    apps_scope = mdm.QueryScope(command="InstalledApplicationList", **base)
    assert mdm.parse_inventory_response(
        {"Status": "Acknowledged"}, apps_scope
    ).partial_reasons == ("missing_installed_application_list",)
    security_scope = mdm.QueryScope(command="SecurityInfo", **base)
    assert mdm.parse_inventory_response(
        {"Status": "Acknowledged"}, security_scope
    ).partial_reasons == ("missing_security_info",)


def test_scope_validation_fails_closed():
    fixture = _fixture()
    base = fixture["base_scope"]
    invalid = (
        {"tenant_id": "not-a-uuid"},
        {"device_id": "15941709-AECA-49BD-BAD5-7BDA6F21A620"},
        {"enrollment_mode": "supervised "},
        {"queried_at": "2026-12-06 00:00:00"},
        {"managed_apps_only": "true"},
        {"pagination": {"page_index": -1, "page_size": 10}},
        {"pagination": {"page_index": 0, "page_size": 0}},
        {"pagination": {"page_index": 0, "page_size": 10, "next_token": ""}},
    )
    for override in invalid:
        data = {**base, **override}
        try:
            if isinstance(data.get("pagination"), dict):
                data["pagination"] = mdm.Pagination(**data["pagination"])
            mdm.QueryScope(command="DeviceInformation", **data)
        except mdm.MdmContractError:
            continue
        raise AssertionError(f"expected MdmContractError for {override}")


def test_validation_fails_closed():
    base = _raw_fixture()
    assert _expect_error({**base, "synthetic": False})

    duplicate = copy.deepcopy(base)
    duplicate["cases"][1]["id"] = duplicate["cases"][0]["id"]
    assert _expect_error(duplicate)

    missing_category = copy.deepcopy(base)
    for case in missing_category["cases"]:
        case["tags"] = [tag for tag in case["tags"] if tag != "byod"]
    assert _expect_error(missing_category)

    matrix_claim = copy.deepcopy(base)
    matrix_claim["apple_mdm"]["platform_matrix_status"] = "fully-supported"
    assert _expect_error(matrix_claim)

    unknown_status = copy.deepcopy(base)
    unknown_status["cases"][0]["expected"]["status"] = "verified"
    assert _expect_error(unknown_status)

    unknown_case_field = copy.deepcopy(base)
    unknown_case_field["cases"][0]["extra"] = True
    assert _expect_error(unknown_case_field)

    unknown_scope_field = copy.deepcopy(base)
    unknown_scope_field["cases"][0]["scope"]["tenant_override"] = "x"
    assert _expect_error(unknown_scope_field)


def test_document_matches_fixture():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "FIELD POLICY TABLE") == policy.render_field_policy_table()
    assert _block(text, "CASE TABLE") == mdm.render_case_table(fixture)


def test_load_rejects_malformed_json():
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "broken.json"
        path.write_text("not json", encoding="utf-8")
        for candidate in (path, Path(directory) / "missing.json"):
            try:
                mdm.load_fixture(candidate)
            except mdm.MdmContractError:
                pass
            else:
                raise AssertionError(f"expected MdmContractError for {candidate}")
