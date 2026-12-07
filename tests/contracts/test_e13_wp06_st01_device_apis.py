"""Offline contract tests for UAD-E13-WP06-T01-ST01 (#983).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/devices/resources/`` against the parent T01 module
(``services/api/devices/resources/device_resource_service.py`` and
``device_resource_models.py``), covering two tenant device lists, same display
name, stale vs unobserved device distinction, and deleted enrollments.
Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import api_errors, pagination  # noqa: E402
from services.api.devices.resources import device_resource_models as models  # noqa: E402
from services.api.devices.resources import device_resource_service as service_module  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "devices" / "resources"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-06-devices-resources.md"
PARENT_FIXTURE_PATH = ROOT / "services" / "api" / "devices" / "resources" / "devices-resources-fixtures.json"

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

REQUIRED_CATEGORIES = frozenset(
    {
        "two_tenant_device_lists",
        "same_display_name",
        "stale_device",
        "deleted_enrollment",
    }
)


def _tenant(name: str) -> str:
    return CASES_DATA["tenants"][name]


def _device(key: str) -> str:
    return CASES_DATA["devices"][key]


def _secret() -> bytes:
    return CASES_DATA["cursor_secret"].encode("utf-8")


def _build_service(data: dict = CASES_DATA) -> tuple[service_module.DeviceResourceService, bytes, int]:
    secret = data["cursor_secret"].encode("utf-8")
    svc = service_module.DeviceResourceService(
        cursor_secret=secret,
        stale_after_seconds=data["stale_after_seconds"],
    )
    for enrollment in data["enrollments"]:
        svc.enroll(**enrollment)
    for observation in data["observations"]:
        svc.observe(device_id=observation["device_id"], envelope=observation["envelope"])
    for enrollment_id in data["deleted_enrollments"]:
        svc.delete_enrollment(enrollment_id)
    return svc, secret, data["now"]


def _collect_nested_keys(value: object) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            found.add(str(k))
            found.update(_collect_nested_keys(v))
    elif isinstance(value, list):
        for item in value:
            found.update(_collect_nested_keys(item))
    return found


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 983
        assert payload["work_item"] == "UAD-E13-WP06-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E13-WP06-T01"
        assert payload["contract_version"] == "1.0.0"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)
    assert REQUIRED_CATEGORIES <= {case["category"] for case in CASES}
    assert REQUIRED_CATEGORIES <= {ctrl["category"] for ctrl in CONTROLS}


def test_device_resource_models_and_constants() -> None:
    assert service_module.RESOURCE_DEVICES == "devices"
    assert service_module.DEFAULT_PAGE_LIMIT == 50
    assert service_module.MAX_PAGE_LIMIT == 200
    assert service_module.STALE_AFTER_SECONDS == 7776000
    assert CASES_DATA["stale_after_seconds"] == service_module.STALE_AFTER_SECONDS

    assert {s.value for s in models.DeviceStatus} == {"unobserved", "online", "offline"}
    assert models.ACTIVE_ENROLLMENT_STATUSES == frozenset({"issued", "redeemed", "enrolled", "registered"})
    assert models.DELETED_ENROLLMENT_STATUSES == frozenset({"revoked", "expired", "deleted"})
    assert models.ACTIVE_ENROLLMENT_STATUSES.isdisjoint(models.DELETED_ENROLLMENT_STATUSES)

    summary = models.DeviceSummary(
        device_id=_device("alpha_online_laptop"),
        tenant_id=_tenant("tenant_alpha"),
        display_name="workstation-laptop",
        enrollment_id="synthetic-enr-alpha-01",
        status=models.DeviceStatus.ONLINE,
        last_observation=None,
        last_observed_at=None,
        last_ingested_at=None,
    )
    with pytest.raises(FrozenInstanceError):
        summary.display_name = "mutated"  # type: ignore[misc]

    response = models.DeviceListResponse(
        http_status=200,
        headers={"content-type": "application/json"},
        document={"cursor": None, "next_cursor": None, "items": []},
    )
    with pytest.raises(FrozenInstanceError):
        response.http_status = 500  # type: ignore[misc]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_device_resources_fixture_cases(case: dict) -> None:
    svc, secret, now = _build_service()
    op = case["op"]
    expected = case["expected"]

    if op == "list":
        resp = svc.list_devices(_tenant(case["tenant"]), limit=case["limit"], now=now, secret=secret)
        assert isinstance(resp, models.DeviceListResponse)
        assert resp.http_status == expected["http_status"]
        assert resp.headers == {"content-type": "application/json"}
        page = pagination.Page.from_dict(resp.document)
        assert page.cursor == expected["cursor"]
        assert page.next_cursor == expected["next_cursor"]

        items = resp.document["items"]
        assert [item["device_id"] for item in items] == expected["device_ids"]
        assert [item["display_name"] for item in items] == expected["display_names"]
        assert all(item["tenant_id"] == _tenant(case["tenant"]) for item in items)

        if "statuses" in expected:
            actual_statuses = {item["device_id"]: item["status"] for item in items}
            assert actual_statuses == expected["statuses"]
        if "last_observation_ids" in expected:
            actual_obs_ids = {
                item["device_id"]: (
                    item["last_observation"]["observation_id"] if item["last_observation"] else None
                )
                for item in items
            }
            assert actual_obs_ids == expected["last_observation_ids"]
        if "last_observed_at" in expected:
            actual_observed = {item["device_id"]: item["last_observed_at"] for item in items}
            assert actual_observed == expected["last_observed_at"]
        if "last_ingested_at" in expected:
            actual_ingested = {item["device_id"]: item["last_ingested_at"] for item in items}
            assert actual_ingested == expected["last_ingested_at"]

    elif op == "same_display_name_check":
        alpha_resp = svc.list_devices(_tenant("tenant_alpha"), now=now, secret=secret)
        beta_resp = svc.list_devices(_tenant("tenant_beta"), now=now, secret=secret)
        assert alpha_resp.http_status == expected["http_status"]
        assert beta_resp.http_status == expected["http_status"]

        alpha_matches = [
            item for item in alpha_resp.document["items"] if item["display_name"] == case["display_name"]
        ]
        beta_matches = [
            item for item in beta_resp.document["items"] if item["display_name"] == case["display_name"]
        ]
        assert [item["device_id"] for item in alpha_matches] == expected["tenant_alpha_device_ids"]
        assert [item["device_id"] for item in beta_matches] == expected["tenant_beta_device_ids"]

        combined = {item["device_id"]: item["status"] for item in [*alpha_matches, *beta_matches]}
        assert combined == expected["statuses"]

    elif op == "status_boundary_check":
        for tenant_name, expected_statuses in expected.items():
            resp = svc.list_devices(_tenant(tenant_name), now=now, secret=secret)
            assert resp.http_status == 200
            actual = {item["device_id"]: item["status"] for item in resp.document["items"]}
            assert actual == expected_statuses

    elif op == "deleted_exclusion_check":
        alpha_resp = svc.list_devices(_tenant("tenant_alpha"), now=now, secret=secret)
        beta_resp = svc.list_devices(_tenant("tenant_beta"), now=now, secret=secret)
        alpha_ids = {item["device_id"] for item in alpha_resp.document["items"]}
        beta_ids = {item["device_id"] for item in beta_resp.document["items"]}
        assert alpha_ids.isdisjoint(set(expected["tenant_alpha_excluded_ids"]))
        assert beta_ids.isdisjoint(set(expected["tenant_beta_excluded_ids"]))

    elif op == "pagination_walk":
        tenant_id = _tenant(case["tenant"])
        cursor = None
        seen_pages: list[list[str]] = []
        while True:
            resp = svc.list_devices(tenant_id, cursor=cursor, limit=case["limit"], now=now, secret=secret)
            assert resp.http_status == expected["http_status"]
            page = pagination.Page.from_dict(resp.document)
            seen_pages.append([item["device_id"] for item in page.items])
            if page.next_cursor is None:
                break
            decoded = pagination.decode_cursor(
                page.next_cursor,
                secret,
                resource=service_module.RESOURCE_DEVICES,
                tenant_id=tenant_id,
                now=now,
            )
            assert decoded.last_key == page.items[-1]["device_id"]
            assert decoded.direction == "next"
            cursor = page.next_cursor
        assert seen_pages == expected["pages"]

    else:
        pytest.fail(f"Unsupported case op {op!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_device_resources_negative_controls(control: dict) -> None:
    svc, secret, now = _build_service()
    expected = control["expected"]
    assert expected["must_deny"] is True
    operation = control["operation"]

    if operation == "uuid_rebind_refused":
        before_alpha = svc.list_devices(_tenant("tenant_alpha"), now=now, secret=secret).document["items"]
        before_beta = svc.list_devices(_tenant("tenant_beta"), now=now, secret=secret).document["items"]
        for attempt in control["attempts"]:
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                svc.enroll(
                    enrollment_id=attempt["enrollment_id"],
                    tenant_id=_tenant(attempt["tenant"]),
                    device_id=_device(attempt["device_key"]),
                    display_name=attempt["display_name"],
                    status=attempt["status"],
                )
            assert exc_info.value.code == expected["code"]
        assert svc.list_devices(_tenant("tenant_alpha"), now=now, secret=secret).document["items"] == before_alpha
        assert svc.list_devices(_tenant("tenant_beta"), now=now, secret=secret).document["items"] == before_beta

    elif operation == "cross_tenant_cursor_replay":
        page1 = svc.list_devices(
            _tenant(control["source_tenant"]),
            limit=control["limit"],
            now=now,
            secret=secret,
        )
        cursor = page1.document["next_cursor"]
        assert cursor is not None
        for target_tenant in control["target_tenants"]:
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                svc.list_devices(_tenant(target_tenant), cursor=cursor, now=now, secret=secret)
            assert exc_info.value.code == expected["code"]

    elif operation == "cross_resource_cursor_replay":
        source_tenant_id = _tenant(control["source_tenant"])
        page1 = svc.list_devices(source_tenant_id, limit=control["limit"], now=now, secret=secret)
        cursor = page1.document["next_cursor"]
        assert cursor is not None

        for wrong_resource in control["wrong_resources"]:
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                pagination.decode_cursor(cursor, secret, resource=wrong_resource, tenant_id=source_tenant_id, now=now)
            assert exc_info.value.code == expected["code"]

        with pytest.raises(api_errors.ContractValidationError) as exc_info:
            pagination.decode_cursor(
                cursor,
                secret,
                resource=service_module.RESOURCE_DEVICES,
                tenant_id=None,
                now=now,
            )
        assert exc_info.value.code == expected["code"]

    elif operation == "tampered_cursor_rejected":
        source_tenant_id = _tenant(control["source_tenant"])
        page1 = svc.list_devices(source_tenant_id, limit=control["limit"], now=now, secret=secret)
        cursor = page1.document["next_cursor"]
        assert cursor is not None

        payload_b64, sig_b64 = cursor.split(".")
        tampered_sig = f"{payload_b64}.{'A' if sig_b64[0] != 'A' else 'B'}{sig_b64[1:]}"
        tampered_payload = f"{'A' if payload_b64[0] != 'A' else 'B'}{payload_b64[1:]}.{sig_b64}"

        for bad_cursor in [*control["malformed_cursors"], tampered_sig, tampered_payload]:
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                svc.list_devices(source_tenant_id, cursor=bad_cursor, now=now, secret=secret)
            assert exc_info.value.code == expected["code"]

        wrong_secret = control["wrong_secret"].encode("utf-8")
        with pytest.raises(api_errors.ContractValidationError) as exc_info:
            svc.list_devices(source_tenant_id, cursor=cursor, now=now, secret=wrong_secret)
        assert exc_info.value.code == expected["code"]

    elif operation == "cursor_ttl_and_skew_rejected":
        source_tenant_id = _tenant(control["source_tenant"])
        page1 = svc.list_devices(source_tenant_id, limit=control["limit"], now=now, secret=secret)
        cursor = page1.document["next_cursor"]
        assert cursor is not None

        with pytest.raises(api_errors.ContractValidationError) as exc_info:
            svc.list_devices(
                source_tenant_id,
                cursor=cursor,
                now=now + control["ttl_overrun_seconds"],
                secret=secret,
            )
        assert exc_info.value.code == expected["code"]

        future_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=service_module.RESOURCE_DEVICES,
                tenant_id=source_tenant_id,
                last_key=_device("alpha_online_laptop"),
                direction="next",
                issued_at=now + control["future_skew_seconds"],
            ),
            secret,
        )
        with pytest.raises(api_errors.ContractValidationError) as exc_info:
            svc.list_devices(source_tenant_id, cursor=future_cursor, now=now, secret=secret)
        assert exc_info.value.code == expected["code"]

    elif operation == "invalid_page_limits":
        tenant_id = _tenant(control["tenant"])
        for bad_limit in control["invalid_limits"]:
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                svc.list_devices(tenant_id, limit=bad_limit, now=now, secret=secret)
            assert exc_info.value.code == expected["code"]

    elif operation == "missing_observed_at_stays_unobserved":
        target_id = _device(control["device_key"])
        resp = svc.list_devices(_tenant(control["tenant"]), now=now, secret=secret)
        item = next(i for i in resp.document["items"] if i["device_id"] == target_id)
        assert item["status"] == expected["required_status"]
        assert item["status"] not in expected["forbidden_statuses"]
        assert item["last_observed_at"] is expected["last_observed_at"]
        assert item["last_ingested_at"] is not None

    elif operation == "inactive_enrollments_never_listed":
        svc.delete_enrollment(control["unknown_enrollment_id"])
        for check in control["checks"]:
            tenant_id = _tenant(check["tenant"])
            excluded = {_device(key) for key in check["excluded_device_keys"]}
            full_ids = {
                item["device_id"]
                for item in svc.list_devices(tenant_id, now=now, secret=secret).document["items"]
            }
            assert full_ids.isdisjoint(excluded)
            paged_ids: set[str] = set()
            cursor = None
            while True:
                page_doc = svc.list_devices(tenant_id, cursor=cursor, limit=2, now=now, secret=secret).document
                paged_ids.update(item["device_id"] for item in page_doc["items"])
                cursor = page_doc["next_cursor"]
                if cursor is None:
                    break
            assert paged_ids.isdisjoint(excluded)

    elif operation == "no_raw_payload_or_forbidden_keys":
        allowed_keys = set(control["allowed_item_keys"])
        forbidden_keys = set(control["forbidden_nested_keys"])
        for tenant_name in control["tenants"]:
            resp = svc.list_devices(_tenant(tenant_name), now=now, secret=secret)
            for item in resp.document["items"]:
                assert set(item.keys()) == allowed_keys
                nested_keys = _collect_nested_keys(item)
                assert nested_keys.isdisjoint(forbidden_keys)

    else:
        pytest.fail(f"Unsupported control operation {operation!r}")


def test_parent_t01_fixture_compatibility() -> None:
    parent_fixture = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
    svc = service_module.DeviceResourceService(
        cursor_secret=b"synthetic-test-parent-devices-cursor-key-32",
        stale_after_seconds=parent_fixture["stale_after_seconds"],
    )
    for enrollment in parent_fixture["enrollments"]:
        svc.enroll(**enrollment)
    for observation in parent_fixture["observations"]:
        svc.observe(device_id=observation["device_id"], envelope=observation["envelope"])
    for enrollment_id in parent_fixture["deleted_enrollments"]:
        svc.delete_enrollment(enrollment_id)

    for case in parent_fixture["cases"]:
        resp = svc.list_devices(case["tenant_id"], now=parent_fixture["now"])
        assert [item["device_id"] for item in resp.document["items"]] == case["expected_device_ids"]
