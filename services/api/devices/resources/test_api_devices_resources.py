"""Tests for the E13-06 device resource read contract (#965)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import api_errors, pagination  # noqa: E402
from services.api.devices.resources import device_resource_service as service_module  # noqa: E402

FIXTURE_PATH = HERE / "devices-resources-fixtures.json"
SECRET = b"synthetic-devices-resources-cursor-key"

DEVICE_D1 = "11111111-1111-4111-8111-111111111111"
DEVICE_D2 = "22222222-2222-4222-8222-222222222222"
DEVICE_D3 = "33333333-3333-4333-8333-333333333333"
DEVICE_D4 = "44444444-4444-4444-8444-444444444444"
DEVICE_D5 = "55555555-5555-4555-8555-555555555555"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _build_service(fixture: dict):
    secret = SECRET
    service = service_module.DeviceResourceService(cursor_secret=secret, stale_after_seconds=fixture["stale_after_seconds"])
    for enrollment in fixture["enrollments"]:
        service.enroll(**enrollment)
    for observation in fixture["observations"]:
        service.observe(device_id=observation["device_id"], envelope=observation["envelope"])
    for enrollment_id in fixture["deleted_enrollments"]:
        service.delete_enrollment(enrollment_id)
    return service, secret, fixture["now"]


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["stale_after_seconds"] == 7776000


def test_each_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        service, secret, now = _build_service(fixture)
        response = service.list_devices(case["tenant_id"], now=now, secret=secret)
        device_ids = [item["device_id"] for item in response.document["items"]]
        assert device_ids == case["expected_device_ids"], case["case_id"]

        if "display_names" in case:
            names = [item["display_name"] for item in response.document["items"]]
            assert names == case["display_names"], case["case_id"]

        if "statuses" in case:
            for device_id, expected in case["statuses"].items():
                item = next(i for i in response.document["items"] if i["device_id"] == device_id)
                assert item["status"] == expected, case["case_id"]


def test_distinguishes_unobserved_from_offline() -> None:
    fixture = _load_fixture()
    service, secret, now = _build_service(fixture)
    response = service.list_devices("t1", now=now, secret=secret)
    by_id = {item["device_id"]: item["status"] for item in response.document["items"]}
    assert by_id[DEVICE_D1] == "online"      # recent observation
    assert by_id[DEVICE_D2] == "unobserved"  # never observed
    assert by_id[DEVICE_D3] == "offline"     # stale last observation


def test_same_display_name_is_not_conflated() -> None:
    fixture = _load_fixture()
    service, secret, now = _build_service(fixture)
    response = service.list_devices("t1", now=now, secret=secret)
    laptops = [item for item in response.document["items"] if item["display_name"] == "laptop"]
    assert len(laptops) == 2
    assert {item["device_id"] for item in laptops} == {DEVICE_D1, DEVICE_D2}


def test_deleted_enrollment_is_excluded() -> None:
    fixture = _load_fixture()
    service, secret, now = _build_service(fixture)
    response = service.list_devices("t1", now=now, secret=secret)
    assert DEVICE_D4 not in [item["device_id"] for item in response.document["items"]]


def test_device_uuid_cannot_move_tenants_silently() -> None:
    fixture = _load_fixture()
    service, _, _ = _build_service(fixture)
    try:
        service.enroll(enrollment_id="e6", tenant_id="t2", device_id=DEVICE_D1,
                       display_name="hijack", status="enrolled")
    except api_errors.ContractValidationError:
        pass
    else:
        raise AssertionError("rebinding a device UUID to another tenant must be refused")


def test_cursor_is_tenant_bound() -> None:
    fixture = _load_fixture()
    service, secret, now = _build_service(fixture)
    response = service.list_devices("t1", limit=2, now=now, secret=secret)
    assert len(response.document["items"]) == 2
    next_cursor = response.document["next_cursor"]
    assert next_cursor is not None

    # Decodes for the bound tenant.
    pagination.decode_cursor(next_cursor, secret, resource="devices", tenant_id="t1", now=now)

    # Fails for another tenant (scope change).
    try:
        pagination.decode_cursor(next_cursor, secret, resource="devices", tenant_id="t2", now=now)
    except api_errors.ContractValidationError:
        pass
    else:
        raise AssertionError("cursor must be rejected on tenant scope change")
