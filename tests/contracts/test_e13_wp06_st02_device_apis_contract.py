"""Offline contract verification suite for UAD-E13-WP06-T01-ST02 (#984).

Verifies the Device APIs contract
(``docs/architecture/contracts/e13-06-devices-resources.md``) and parent T01
implementation (``services/api/devices/resources/``, #965) against the sibling
ST01 synthetic fixtures under ``tests/fixtures/uad/e13/devices/resources/``
(#983) and the parent T01 fixture file
``services/api/devices/resources/devices-resources-fixtures.json``.

Package-specific invariant:
    Distinguish unobserved from offline/stale; UUID references prevent device
    ownership moving silently.

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
"""
from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError
import importlib.util
import json
from pathlib import Path
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEVICES_DIR = ROOT / "services" / "api" / "devices" / "resources"
PARENT_FIXTURE_PATH = DEVICES_DIR / "devices-resources-fixtures.json"
PARENT_TESTS_PATH = DEVICES_DIR / "test_api_devices_resources.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-06-devices-resources.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "devices" / "resources"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"

INVARIANT_STATEMENT = (
    "Distinguish unobserved from offline/stale; UUID references prevent device "
    "ownership moving silently."
)

SYNTHETIC_CURSOR_SECRET = b"synthetic-test-e13-06-cursor-key-32b"
WRONG_CURSOR_SECRET = b"wrong-synthetic-e13-06-cursor-key-32"

TENANT_ALPHA = "aaaaaaaa-aaaa-4aaa-8aaa-100000000001"
TENANT_BETA = "bbbbbbbb-bbbb-4bbb-8bbb-200000000002"
TENANT_GAMMA = "cccccccc-cccc-4ccc-8ccc-300000000003"

REQUIRED_CATEGORIES = frozenset(
    {
        "two_tenant_device_lists",
        "same_display_name",
        "stale_device",
        "deleted_enrollment",
    }
)

# Explicit record of capabilities outside the offline in-memory T01/ST01
# contract harness that are intentionally unexercised here.
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-http-transport-and-auth-middleware",
        "capability": "Live HTTP/ASGI dispatch for GET /api/v1/tenants/{tenant_id}/devices, bearer auth, scope checks, and RFC 9457 serialization",
        "reason": "Parent T01 DeviceResourceService is an I/O-free in-memory Python service returning DeviceListResponse without an ASGI/HTTP server.",
        "contract_reference": "list_devices(tenant_id, cursor, limit, now)",
    },
    {
        "id": "postgresql-user-data-persistence",
        "capability": "PostgreSQL user_data schema queries, enrollment/device-UUID foreign keys, and transactional read isolation",
        "reason": "Contract package is stdlib-only and I/O-free; database execution is excluded from offline contract verification.",
        "contract_reference": "in-memory",
    },
    {
        "id": "upstream-enrollment-and-uuid-lifecycle",
        "capability": "Live enrollment lifecycle state machine (#914) and upstream immutable device UUID provisioning (#499)",
        "reason": "Upstream dependencies are represented via synthetic enroll()/delete_enrollment() inputs in the offline fixture harness.",
        "contract_reference": "#914 (Enrollment lifecycle)",
    },
    {
        "id": "single-device-detail-and-mutations",
        "capability": "Individual device detail retrieval, display-name updates, and deletion endpoints",
        "reason": "E13-06 contract scope covers tenant-scoped device listing, status derivation, UUID ownership binding, and cursor pagination.",
        "contract_reference": "List enrolled devices and their scoped last observation/status",
    },
    {
        "id": "cursor-key-rotation-and-revocation",
        "capability": "Production HMAC signing key rotation and active cursor revocation across deployments",
        "reason": "Offline verification exercises static >=32-byte synthetic cursor secrets against pagination.encode_cursor/decode_cursor.",
        "contract_reference": "pagination.encode_cursor",
    },
)


def _load_devices_package() -> Any:
    module_name = "services.api.devices.resources"
    if module_name in sys.modules:
        return sys.modules[module_name]
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location(
        module_name,
        DEVICES_DIR / "__init__.py",
        submodule_search_locations=[str(DEVICES_DIR)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load device resources package from {DEVICES_DIR}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_load_devices_package()
from services.api.architecture.contracts import api_errors, boundaries, pagination  # noqa: E402
from services.api.devices.resources import device_resource_models as models  # noqa: E402
from services.api.devices.resources import device_resource_service as service_module  # noqa: E402

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract suite: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract suite: no network")
        ),
    ):
        yield


def _tenant(name: str) -> str:
    return CASES_DATA["tenants"][name]


def _device(key: str) -> str:
    return CASES_DATA["devices"][key]


def _build_st01_service() -> tuple[service_module.DeviceResourceService, bytes, int]:
    secret = CASES_DATA["cursor_secret"].encode("utf-8")
    svc = service_module.DeviceResourceService(
        cursor_secret=secret,
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )
    for enrollment in CASES_DATA["enrollments"]:
        svc.enroll(**enrollment)
    for observation in CASES_DATA["observations"]:
        svc.observe(device_id=observation["device_id"], envelope=observation["envelope"])
    for enrollment_id in CASES_DATA["deleted_enrollments"]:
        svc.delete_enrollment(enrollment_id)
    return svc, secret, CASES_DATA["now"]


def _collect_nested_keys(value: object) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, inner in value.items():
            found.add(str(key))
            found.update(_collect_nested_keys(inner))
    elif isinstance(value, list):
        for item in value:
            found.update(_collect_nested_keys(item))
    return found


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP06-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP06-T01-ST02",
        "issue": 984,
        "parent_issue": 965,
        "sibling_fixture_issue": 983,
        "contract": "uad.e13.devices.resources",
        "contract_version": CASES_DATA["contract_version"],
        "invariant": INVARIANT_STATEMENT,
        "resource": service_module.RESOURCE_DEVICES,
        "stale_after_seconds": service_module.STALE_AFTER_SECONDS,
        "exercised": {
            "st01_cases": len(CASES),
            "st01_negative_controls": len(CONTROLS),
            "st01_enrollments": len(CASES_DATA["enrollments"]),
            "st01_observations": len(CASES_DATA["observations"]),
            "st01_deleted_enrollments": len(CASES_DATA["deleted_enrollments"]),
            "parent_fixture_cases": len(PARENT_FIXTURE["cases"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, three-collections alignment & stdlib purity -


def test_contract_doc_three_collections_and_layout_alignment() -> None:
    assert "UAD-E13-WP06-T01" in CONTRACT_DOC
    assert "1.0.0" in CONTRACT_DOC
    assert "services/api/devices/resources/" in CONTRACT_DOC
    assert "STALE_AFTER_SECONDS" in CONTRACT_DOC
    assert "UAD_REQ_DEVICE_UUID_REBOUND" in CONTRACT_DOC
    for status in ("unobserved", "online", "offline"):
        assert status in CONTRACT_DOC

    # Three-collections architecture alignment: devices, enrollments, and
    # observations belong to the private user_data plane, not shared catalogs.
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "platform-generated device UUIDs" in THREE_COLLECTIONS_DOC
    assert "device observations" in THREE_COLLECTIONS_DOC

    devices_path = f"/api/v1/tenants/{TENANT_ALPHA}/devices"
    assert boundaries.plane_for(devices_path) is boundaries.Plane.PRIVATE_USER_DEVICE

    # Layout requirements: no __init__.py added under tests/contracts or fixtures.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert README_PATH.is_file()
    assert PARENT_TESTS_PATH.is_file()
    for fn_name in (
        "test_each_case",
        "test_distinguishes_unobserved_from_offline",
        "test_same_display_name_is_not_conflated",
        "test_deleted_enrollment_is_excluded",
        "test_device_uuid_cannot_move_tenants_silently",
        "test_cursor_is_tenant_bound",
    ):
        assert f"def {fn_name}" in PARENT_TESTS_SRC


def test_device_resources_package_is_stdlib_only_and_io_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
    }
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen"}
    runtime_files = (
        "__init__.py",
        "device_resource_models.py",
        "device_resource_service.py",
    )
    for filename in runtime_files:
        tree = ast.parse((DEVICES_DIR / filename).read_text(encoding="utf-8"), filename=filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden_modules, f"{filename} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in forbidden_modules, f"{filename} imports from {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{filename} calls {node.func.id}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, f"{filename} calls .{node.func.attr}"


# --- 2. Sibling ST01 & Parent T01 fixture verification ---------------------


def test_st01_and_parent_fixtures_are_synthetic_and_complete() -> None:
    discovered = sorted(FIXTURE_DIR.glob("*.json"))
    assert discovered == sorted([CASES_PATH, CONTROLS_PATH])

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

    assert PARENT_FIXTURE["contract_version"] == "1.0.0"
    assert PARENT_FIXTURE["stale_after_seconds"] == service_module.STALE_AFTER_SECONDS


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_positive_cases(case: dict[str, Any]) -> None:
    svc, secret, now = _build_st01_service()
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
            assert {item["device_id"]: item["status"] for item in items} == expected["statuses"]
        if "last_observation_ids" in expected:
            actual_obs_ids = {
                item["device_id"]: (
                    item["last_observation"]["observation_id"] if item["last_observation"] else None
                )
                for item in items
            }
            assert actual_obs_ids == expected["last_observation_ids"]
        if "last_observed_at" in expected:
            assert {item["device_id"]: item["last_observed_at"] for item in items} == expected["last_observed_at"]
        if "last_ingested_at" in expected:
            assert {item["device_id"]: item["last_ingested_at"] for item in items} == expected["last_ingested_at"]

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
        assert {
            item["device_id"]: item["status"] for item in [*alpha_matches, *beta_matches]
        } == expected["statuses"]

    elif op == "status_boundary_check":
        for tenant_name, expected_statuses in expected.items():
            resp = svc.list_devices(_tenant(tenant_name), now=now, secret=secret)
            assert resp.http_status == 200
            assert {item["device_id"]: item["status"] for item in resp.document["items"]} == expected_statuses

    elif op == "deleted_exclusion_check":
        alpha_ids = {
            item["device_id"]
            for item in svc.list_devices(_tenant("tenant_alpha"), now=now, secret=secret).document["items"]
        }
        beta_ids = {
            item["device_id"]
            for item in svc.list_devices(_tenant("tenant_beta"), now=now, secret=secret).document["items"]
        }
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
        pytest.fail(f"Unsupported ST01 case op {op!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls(control: dict[str, Any]) -> None:
    svc, secret, now = _build_st01_service()
    expected = control["expected"]
    assert expected["must_deny"] is True
    operation = control["operation"]

    if operation == "uuid_rebind_refused":
        before_alpha = copy.deepcopy(svc.list_devices(_tenant("tenant_alpha"), now=now, secret=secret).document["items"])
        before_beta = copy.deepcopy(svc.list_devices(_tenant("tenant_beta"), now=now, secret=secret).document["items"])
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
        page1 = svc.list_devices(_tenant(control["source_tenant"]), limit=control["limit"], now=now, secret=secret)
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
                cursor, secret, resource=service_module.RESOURCE_DEVICES, tenant_id=None, now=now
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
                assert _collect_nested_keys(item).isdisjoint(forbidden_keys)

    else:
        pytest.fail(f"Unsupported ST01 control operation {operation!r}")


def test_parent_t01_fixture_cases_also_pass() -> None:
    svc = service_module.DeviceResourceService(
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        stale_after_seconds=PARENT_FIXTURE["stale_after_seconds"],
    )
    for enrollment in PARENT_FIXTURE["enrollments"]:
        svc.enroll(**enrollment)
    for observation in PARENT_FIXTURE["observations"]:
        svc.observe(device_id=observation["device_id"], envelope=observation["envelope"])
    for enrollment_id in PARENT_FIXTURE["deleted_enrollments"]:
        svc.delete_enrollment(enrollment_id)

    for case in PARENT_FIXTURE["cases"]:
        resp = svc.list_devices(case["tenant_id"], now=PARENT_FIXTURE["now"])
        items = resp.document["items"]
        assert [item["device_id"] for item in items] == case["expected_device_ids"], case["case_id"]
        if "statuses" in case:
            actual_statuses = {item["device_id"]: item["status"] for item in items}
            assert actual_statuses == case["statuses"], case["case_id"]


# --- 3. Package-specific invariant: unobserved vs offline/stale & UUID lock --


def test_invariant_unobserved_vs_online_vs_offline_status_boundaries() -> None:
    assert {s.value for s in models.DeviceStatus} == {"unobserved", "online", "offline"}
    assert service_module.STALE_AFTER_SECONDS == 7_776_000

    # Anchor at 2026-01-01T00:00:00Z (1767225600) with a 100s freshness window
    # to test exact second-level boundaries and out-of-order ingestion.
    now = 1_767_225_600
    svc = service_module.DeviceResourceService(
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        stale_after_seconds=100,
    )

    dev_never = "10000000-0000-4000-8000-000000000001"
    dev_no_obs_ts = "10000000-0000-4000-8000-000000000002"
    dev_empty_obs_ts = "10000000-0000-4000-8000-000000000003"
    dev_exact_edge = "10000000-0000-4000-8000-000000000004"
    dev_one_past = "10000000-0000-4000-8000-000000000005"
    dev_out_of_order = "10000000-0000-4000-8000-000000000006"

    for idx, dev_id in enumerate(
        (dev_never, dev_no_obs_ts, dev_empty_obs_ts, dev_exact_edge, dev_one_past, dev_out_of_order),
        start=1,
    ):
        svc.enroll(
            enrollment_id=f"synthetic-enr-inv-{idx}",
            tenant_id=TENANT_ALPHA,
            device_id=dev_id,
            display_name="synthetic-invariant-node",
            status="enrolled",
        )

    # Missing or empty observed_at with fresh ingested_at must remain unobserved.
    svc.observe(
        device_id=dev_no_obs_ts,
        envelope={
            "observation_id": "synthetic-obs-none",
            "device_id": dev_no_obs_ts,
            "observed_at": None,
            "ingested_at": "2026-01-01T00:00:00Z",
            "normalized_value": {"kind": "cpu", "synthetic_flag": True},
        },
    )
    svc.observe(
        device_id=dev_empty_obs_ts,
        envelope={
            "observation_id": "synthetic-obs-empty",
            "device_id": dev_empty_obs_ts,
            "observed_at": "",
            "ingested_at": "2026-01-01T00:00:00Z",
            "normalized_value": {"kind": "cpu", "synthetic_flag": True},
        },
    )

    # Exact freshness boundary: now - 100s (2025-12-31T23:58:20Z) is online;
    # now - 101s (2025-12-31T23:58:19Z) is offline.
    svc.observe(
        device_id=dev_exact_edge,
        envelope={
            "observation_id": "synthetic-obs-edge",
            "device_id": dev_exact_edge,
            "observed_at": "2025-12-31T23:58:20Z",
            "ingested_at": "2025-12-31T23:58:21Z",
            "normalized_value": {"kind": "cpu", "synthetic_flag": True},
        },
    )
    svc.observe(
        device_id=dev_one_past,
        envelope={
            "observation_id": "synthetic-obs-stale",
            "device_id": dev_one_past,
            "observed_at": "2025-12-31T23:58:19Z",
            "ingested_at": "2026-01-01T00:00:00Z",
            "normalized_value": {"kind": "cpu", "synthetic_flag": True},
        },
    )

    # Out-of-order ingestion: newer observation arrives first, older observation second.
    svc.observe(
        device_id=dev_out_of_order,
        envelope={
            "observation_id": "synthetic-obs-newer",
            "device_id": dev_out_of_order,
            "observed_at": "2025-12-31T23:59:30Z",
            "ingested_at": "2025-12-31T23:59:31Z",
            "normalized_value": {"kind": "cpu", "synthetic_seq": 2},
        },
    )
    svc.observe(
        device_id=dev_out_of_order,
        envelope={
            "observation_id": "synthetic-obs-older",
            "device_id": dev_out_of_order,
            "observed_at": "2025-12-31T23:50:00Z",
            "ingested_at": "2025-12-31T23:59:59Z",
            "normalized_value": {"kind": "cpu", "synthetic_seq": 1},
        },
    )

    items = {
        item["device_id"]: item
        for item in svc.list_devices(TENANT_ALPHA, now=now).document["items"]
    }
    assert items[dev_never]["status"] == "unobserved"
    assert items[dev_never]["last_observed_at"] is None
    assert items[dev_never]["last_ingested_at"] is None

    assert items[dev_no_obs_ts]["status"] == "unobserved"
    assert items[dev_no_obs_ts]["last_observed_at"] is None
    assert items[dev_no_obs_ts]["last_ingested_at"] == "2026-01-01T00:00:00Z"

    assert items[dev_empty_obs_ts]["status"] == "unobserved"
    assert items[dev_empty_obs_ts]["last_observed_at"] == ""
    assert items[dev_empty_obs_ts]["last_ingested_at"] == "2026-01-01T00:00:00Z"

    assert items[dev_exact_edge]["status"] == "online"
    assert items[dev_one_past]["status"] == "offline"
    assert items[dev_out_of_order]["status"] == "online"
    assert items[dev_out_of_order]["last_observation"]["observation_id"] == "synthetic-obs-newer"

    # Advancing time far past staleness flips online -> offline, never unobserved -> offline.
    future_items = {
        item["device_id"]: item
        for item in svc.list_devices(TENANT_ALPHA, now=now + 1000).document["items"]
    }
    assert future_items[dev_never]["status"] == "unobserved"
    assert future_items[dev_no_obs_ts]["status"] == "unobserved"
    assert future_items[dev_empty_obs_ts]["status"] == "unobserved"
    assert future_items[dev_exact_edge]["status"] == "offline"
    assert future_items[dev_out_of_order]["status"] == "offline"


def test_invariant_uuid_ownership_lock_and_enrollment_status_filtering() -> None:
    svc = service_module.DeviceResourceService(cursor_secret=SYNTHETIC_CURSOR_SECRET)
    shared_name = "shared-display-name"

    alpha_uuids = (
        "20000000-0000-4000-8000-000000000001",
        "20000000-0000-4000-8000-000000000002",
        "20000000-0000-4000-8000-000000000003",
        "20000000-0000-4000-8000-000000000004",
    )
    active_statuses = sorted(models.ACTIVE_ENROLLMENT_STATUSES)
    for idx, (dev_id, enr_status) in enumerate(zip(alpha_uuids, active_statuses, strict=True), start=1):
        svc.enroll(
            enrollment_id=f"synthetic-enr-active-{idx}",
            tenant_id=TENANT_ALPHA,
            device_id=dev_id,
            display_name=shared_name,
            status=enr_status,
        )

    inactive_uuids = (
        "30000000-0000-4000-8000-000000000001",
        "30000000-0000-4000-8000-000000000002",
        "30000000-0000-4000-8000-000000000003",
        "30000000-0000-4000-8000-000000000004",
    )
    inactive_statuses = [*sorted(models.DELETED_ENROLLMENT_STATUSES), "unknown-status"]
    for idx, (dev_id, enr_status) in enumerate(zip(inactive_uuids, inactive_statuses, strict=True), start=1):
        svc.enroll(
            enrollment_id=f"synthetic-enr-inactive-{idx}",
            tenant_id=TENANT_ALPHA,
            device_id=dev_id,
            display_name=shared_name,
            status=enr_status,
        )

    beta_uuid = "40000000-0000-4000-8000-000000000001"
    svc.enroll(
        enrollment_id="synthetic-enr-beta-only",
        tenant_id=TENANT_BETA,
        device_id=beta_uuid,
        display_name=shared_name,
        status="enrolled",
    )

    # All 4 active statuses appear under TENANT_ALPHA; all inactive/unknown statuses are excluded.
    alpha_items = svc.list_devices(TENANT_ALPHA, now=1_767_225_600).document["items"]
    assert [item["device_id"] for item in alpha_items] == list(alpha_uuids)
    assert all(item["display_name"] == shared_name for item in alpha_items)

    # Deleting an active enrollment removes it from tenant listings, yet its UUID
    # remains permanently bound to TENANT_ALPHA and cannot move to TENANT_BETA or TENANT_GAMMA.
    svc.delete_enrollment("synthetic-enr-active-1")
    for blocked_uuid in (*alpha_uuids, *inactive_uuids):
        for target_tenant in (TENANT_BETA, TENANT_GAMMA):
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                svc.enroll(
                    enrollment_id=f"synthetic-hijack-{blocked_uuid[-4:]}",
                    tenant_id=target_tenant,
                    device_id=blocked_uuid,
                    display_name=shared_name,
                    status="enrolled",
                )
            assert exc_info.value.code == "UAD_REQ_DEVICE_UUID_REBOUND"

    # Same-tenant re-enrollment (preserving enrollment_id) is permitted.
    svc.enroll(
        enrollment_id="synthetic-enr-active-2",
        tenant_id=TENANT_ALPHA,
        device_id=alpha_uuids[1],
        display_name="renamed-in-same-tenant",
        status="enrolled",
    )
    after_alpha = svc.list_devices(TENANT_ALPHA, now=1_767_225_600).document["items"]
    assert [item["device_id"] for item in after_alpha] == list(alpha_uuids[1:])
    assert after_alpha[0]["display_name"] == "renamed-in-same-tenant"
    assert [
        item["device_id"] for item in svc.list_devices(TENANT_BETA, now=1_767_225_600).document["items"]
    ] == [beta_uuid]


def test_invariant_cursor_limits_immutability_and_envelope_isolation() -> None:
    svc = service_module.DeviceResourceService(cursor_secret=SYNTHETIC_CURSOR_SECRET)
    now = 1_767_225_600
    dev_id = "50000000-0000-4000-8000-000000000001"
    svc.enroll(
        enrollment_id="synthetic-enr-copy",
        tenant_id=TENANT_ALPHA,
        device_id=dev_id,
        display_name="copy-check-node",
        status="enrolled",
    )
    svc.observe(
        device_id=dev_id,
        envelope={
            "observation_id": "synthetic-obs-copy",
            "device_id": dev_id,
            "observed_at": "2025-12-31T23:59:00Z",
            "ingested_at": "2025-12-31T23:59:01Z",
            "normalized_value": {"kind": "cpu", "synthetic_model": "example-copy"},
        },
    )

    # Boundary page limits: 1 and MAX_PAGE_LIMIT (200) succeed; 0 and 201 fail.
    assert svc.list_devices(TENANT_ALPHA, limit=1, now=now).http_status == 200
    resp = svc.list_devices(TENANT_ALPHA, limit=service_module.MAX_PAGE_LIMIT, now=now)
    assert resp.http_status == 200

    for bad_limit in (0, -5, service_module.MAX_PAGE_LIMIT + 1):
        with pytest.raises(api_errors.ContractValidationError) as exc_limit:
            svc.list_devices(TENANT_ALPHA, limit=bad_limit, now=now)
        assert exc_limit.value.code == "UAD_REQ_INVALID_LIMIT"

    # Returned response objects are frozen dataclasses and top-level
    # last_observation mutations do not mutate the stored observation.
    with pytest.raises(FrozenInstanceError):
        resp.http_status = 500  # type: ignore[misc]
    resp.document["items"][0]["last_observation"]["observation_id"] = "mutated-by-caller"
    fresh = svc.list_devices(TENANT_ALPHA, now=now).document["items"][0]
    assert fresh["last_observation"]["observation_id"] == "synthetic-obs-copy"

    # Cursor TTL boundary: +300s allowed, +301s rejected.
    second_id = "50000000-0000-4000-8000-000000000002"
    svc.enroll(
        enrollment_id="synthetic-enr-copy-2",
        tenant_id=TENANT_ALPHA,
        device_id=second_id,
        display_name="copy-check-node-2",
        status="enrolled",
    )
    page1 = svc.list_devices(TENANT_ALPHA, limit=1, now=now)
    cursor = page1.document["next_cursor"]
    assert cursor is not None

    page2 = svc.list_devices(TENANT_ALPHA, cursor=cursor, limit=1, now=now + pagination.DEFAULT_CURSOR_TTL_SECONDS)
    assert [item["device_id"] for item in page2.document["items"]] == [second_id]
    assert page2.document["next_cursor"] is None

    with pytest.raises(api_errors.ContractValidationError) as exc_expired:
        svc.list_devices(
            TENANT_ALPHA,
            cursor=cursor,
            limit=1,
            now=now + pagination.DEFAULT_CURSOR_TTL_SECONDS + 1,
        )
    assert exc_expired.value.code == "UAD_REQ_INVALID_CURSOR"


# --- 4. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP06-T01-ST02"
    assert report["issue"] == 984
    assert report["parent_issue"] == 965
    assert report["sibling_fixture_issue"] == 983
    assert report["contract_version"] == "1.0.0"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["resource"] == "devices"
    assert report["stale_after_seconds"] == 7_776_000
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": 7,
        "st01_negative_controls": 9,
        "st01_enrollments": 11,
        "st01_observations": 11,
        "st01_deleted_enrollments": 2,
        "parent_fixture_cases": 4,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    combined_docs = (
        f"{CONTRACT_DOC}\n"
        f"{service_module.__doc__ or ''}\n"
        f"{service_module.DeviceResourceService.__doc__ or ''}"
    ).lower()
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_reference"].lower() in combined_docs
