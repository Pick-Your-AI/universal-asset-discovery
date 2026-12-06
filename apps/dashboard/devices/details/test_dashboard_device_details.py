"""Tests for the tenant-scoped device details view (UAD-E15-WP04-T01).

Stdlib-only; runs under the repository's pytest command. No browser, server or
real tenant data is used: every case is synthetic.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402
from apps.dashboard.devices.details import device_details_model as model  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-04-devices-details.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _tenant(fixture, name):
    return fixture["tenants"][name]


def _payload(fixture, case):
    return model.apply_patch(copy.deepcopy(fixture["base"]), case["patch"])


def _build(fixture, case, *, path=None):
    return model.build_device_details(
        _payload(fixture, case),
        path=path or f"/devices/{fixture['selection_key']}",
        current_tenant_id=_tenant(fixture, "tenant_a"),
        now=fixture["now"],
    )


def _fact(document, field):
    return next(
        fact
        for fact in document["content"]["device"]["facts"]
        if fact["field"] == field
    )


def _caveats(document):
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        document = _build(fixture, case)
        expected = case["expected"]
        assert document["access"]["status"] == expected["access"], case["id"]
        assert (document["content"].get("device") is not None) is expected[
            "device_rendered"
        ], case["id"]
        codes = _caveats(document)
        for code in expected.get("caveats", []):
            assert code in codes, (case["id"], code, codes)
        for field, check in expected.get("facts", {}).items():
            fact = _fact(document, field)
            for name, value in check.items():
                if name == "values":
                    assert len(fact["values"]) == value, (case["id"], field, name)
                else:
                    assert fact[name] == value, (case["id"], field, name)


def test_denied_views_have_no_stale_device_content():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    denied = [
        case for case in fixture["cases"] if not case["expected"]["device_rendered"]
    ]
    assert denied
    for case in denied:
        document = _build(fixture, case)
        content = document["content"]
        assert set(content) == {"state", "device", "caveats"}, case["id"]
        assert content["state"] == "denied"
        assert content["device"] is None
        assert document["access"]["aria"]["aria_live"] == "assertive"
        assert document["access"]["aria"]["role"] == "alert"
        serialized = json.dumps(document)
        for stale in (
            tenant_a,
            tenant_b,
            "Example Laptop",
            "MacBookPro18,3",
            "26.0",
            "17179869184",
        ):
            assert stale not in serialized, (case["id"], stale)


def test_authorized_view_has_no_unit_identifiers():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    for case in fixture["cases"]:
        if not case["expected"]["device_rendered"]:
            continue
        document = _build(fixture, case)
        serialized = json.dumps(document)
        for private in (
            tenant_a,
            tenant_b,
            "15941709-aeca-49bd-bad5-7bda6f21a620",
            "EXAMPLE-SERIAL",
        ):
            assert private not in serialized, (case["id"], private)
        assert shell_security.find_private_keys(document["content"]["device"]) == []


def test_conflicting_sources_are_not_coerced():
    fixture = _fixture()
    document = _build(
        fixture,
        next(case for case in fixture["cases"] if case["id"] == "conflicting-sources"),
    )
    fact = _fact(document, "os_version")
    assert fact["status"] == "conflicting"
    assert fact["display_value"] is None
    assert {value["source"] for value in fact["values"]} == {"fleet", "osquery"}
    assert {value["value"] for value in fact["values"]} == {"26.0", "25.4"}
    assert all(value["observed_at"] for value in fact["values"])
    assert fact["caveat"]


def test_unverified_unsupported_and_missing_are_explained():
    fixture = _fixture()
    unverified = _fact(
        _build(
            fixture, next(c for c in fixture["cases"] if c["id"] == "unverified-source")
        ),
        "model",
    )
    assert unverified["status"] == "unverified"
    assert unverified["display_value"] == "MacBookPro18,3"
    assert unverified["caveat"]

    unsupported = _fact(
        _build(
            fixture, next(c for c in fixture["cases"] if c["id"] == "unsupported-field")
        ),
        "disk_bytes",
    )
    assert unsupported["status"] == "unsupported"
    assert unsupported["display_value"] is None
    assert unsupported["caveat"]

    missing = _fact(
        _build(
            fixture, next(c for c in fixture["cases"] if c["id"] == "missing-field")
        ),
        "memory_bytes",
    )
    assert missing["status"] == "unknown"
    assert missing["display_value"] is None
    assert missing["values"] == []


def test_revision_status_is_explicit():
    fixture = _fixture()
    document = _build(
        fixture,
        next(
            case
            for case in fixture["cases"]
            if case["id"] == "authorized-missing-revision"
        ),
    )
    revision = document["content"]["device"]["revision"]
    assert revision["status"] == "unresolved"
    assert revision["label"] is None
    assert revision["resolved"] is False
    assert revision["caveat"]

    payload = _payload(
        fixture,
        next(
            case
            for case in fixture["cases"]
            if case["id"] == "authorized-missing-revision"
        ),
    )
    payload["device"]["revision"] = {
        "status": "evidenced",
        "label": "A0",
        "product_id": "uad-hw-prod:example-silicon/model-x100",
    }
    evidenced = model.build_device_details(
        payload,
        path=f"/devices/{fixture['selection_key']}",
        current_tenant_id=_tenant(fixture, "tenant_a"),
        now=fixture["now"],
    )["content"]["device"]["revision"]
    assert evidenced["status"] == "evidenced"
    assert evidenced["label"] == "A0"
    assert evidenced["resolved"] is True
    assert evidenced["caveat"] is None

    payload["device"]["revision"]["label"] = None
    try:
        model.build_device_details(
            payload,
            path=f"/devices/{fixture['selection_key']}",
            current_tenant_id=_tenant(fixture, "tenant_a"),
            now=fixture["now"],
        )
    except model.DeviceDetailsModelError:
        pass
    else:
        raise AssertionError(
            "expected DeviceDetailsModelError for an evidenced revision without a label"
        )


def test_route_is_url_safe():
    fixture = _fixture()
    assert (
        access.parse_selection_path(f"/devices/{fixture['selection_key']}")
        == fixture["selection_key"]
    )
    for path in (
        "/devices/15941709-aeca-49bd-bad5-7bda6f21a620",
        "/devices/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "/devices/02:00:00:00:00:01",
        "/devices/user@example.com",
        f"/devices/{fixture['selection_key']}?tenant_id=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    ):
        try:
            access.parse_selection_path(path)
        except access.DeviceDetailsSecurityError:
            pass
        else:
            raise AssertionError(f"expected DeviceDetailsSecurityError for {path}")
    for path in (
        "/devices",
        "/devices/EXAMPLE-SERIAL-0001",
        f"/devices/{fixture['selection_key']}/extra",
        "/devices/../secrets",
        f"/devices/{fixture['selection_key']}?tab=facts",
    ):
        try:
            access.parse_selection_path(path)
        except access.DeviceDetailsContractError as exc:
            assert not isinstance(exc, access.DeviceDetailsSecurityError)
        else:
            raise AssertionError(f"expected DeviceDetailsContractError for {path}")


def test_access_is_fail_closed():
    tenant_a, tenant_b = (
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    )
    allowed = access.evaluate_access(
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        device_tenant_id=tenant_a,
    )
    assert allowed.allowed is True
    assert allowed.code is None
    assert allowed.aria["aria_live"] == "polite"
    denied = (
        ({"status": "revoked", "tenant_id": tenant_a}, tenant_a, "membership_revoked"),
        ({"status": "expired", "tenant_id": tenant_a}, tenant_a, "membership_expired"),
        ({"status": "missing", "tenant_id": tenant_a}, tenant_a, "membership_missing"),
        ({"status": "active", "tenant_id": tenant_b}, tenant_a, "tenant_mismatch"),
        ({"status": "active", "tenant_id": tenant_a}, tenant_b, "tenant_mismatch"),
        (None, tenant_a, "membership_missing"),
    )
    for membership, device_tenant, code in denied:
        state = access.evaluate_access(
            current_tenant_id=tenant_a,
            membership=membership,
            device_tenant_id=device_tenant,
        )
        assert state.allowed is False
        assert state.code == code
        assert state.aria["aria_live"] == "assertive"
        assert tenant_a not in state.message
        assert tenant_b not in state.message
    try:
        access.evaluate_access(
            current_tenant_id=tenant_a,
            membership={"status": "pending", "tenant_id": tenant_a},
            device_tenant_id=tenant_a,
        )
    except access.DeviceDetailsContractError:
        pass
    else:
        raise AssertionError(
            "expected DeviceDetailsContractError for an unknown membership status"
        )


def test_passive_only():
    fixture = _fixture()
    document = _build(
        fixture,
        next(
            case
            for case in fixture["cases"]
            if case["id"] == "authorized-missing-revision"
        ),
    )
    assert document["capabilities"] == {"read_only": True, "actions": []}

    def keys(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from keys(item)
        elif isinstance(value, list):
            for item in value:
                yield from keys(item)

    forbidden = {
        "mdm_command",
        "command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
    }
    assert not set(keys(document)) & forbidden


def test_a11y_semantics():
    fixture = _fixture()
    authorized = _build(
        fixture,
        next(
            case
            for case in fixture["cases"]
            if case["id"] == "authorized-missing-revision"
        ),
    )
    headings = authorized["headings"]
    assert headings[0] == {
        "level": 1,
        "id": "device-details-heading",
        "text": "Device details",
    }
    assert {heading["id"] for heading in headings[1:]} == {
        "facts-heading",
        "sources-heading",
        "caveats-heading",
        "revision-heading",
    }
    assert all(heading["level"] == 2 for heading in headings[1:])
    assert authorized["access"]["aria"]["role"] == "status"
    assert authorized["access"]["aria"]["aria_live"] == "polite"
    assert authorized["access"]["aria"]["aria_atomic"] is True
    assert authorized["wcag"] == {
        "heading_levels": [1, 2],
        "regions_labeled": True,
        "live_regions_present": True,
        "status_text_not_color_only": True,
    }
    assert {region["aria_live"] for region in authorized["live_regions"]} == {
        "polite",
        "assertive",
    }

    denied = _build(
        fixture,
        next(case for case in fixture["cases"] if case["id"] == "revoked-membership"),
    )
    assert len(denied["headings"]) == 1
    assert denied["access"]["aria"]["role"] == "alert"
    assert denied["access"]["aria"]["aria_live"] == "assertive"


def test_no_tenant_id_in_any_document():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    for case in fixture["cases"]:
        serialized = json.dumps(_build(fixture, case))
        assert tenant_a not in serialized, case["id"]
        assert tenant_b not in serialized, case["id"]


def test_invalid_payloads_fail_closed():
    fixture = _fixture()
    tenant_a = _tenant(fixture, "tenant_a")

    def build(payload):
        return model.build_device_details(
            payload,
            path=f"/devices/{fixture['selection_key']}",
            current_tenant_id=tenant_a,
            now=fixture["now"],
        )

    mutations = (
        lambda payload: payload["membership"].__setitem__("status", "pending"),
        lambda payload: payload["device"]["facts"].__setitem__("secret_field", []),
        lambda payload: payload["device"]["facts"]["model"][0].__setitem__(
            "source", "undeclared"
        ),
        lambda payload: payload["device"]["facts"]["model"][0].__setitem__(
            "value", {"nested": True}
        ),
        lambda payload: payload["device"]["facts"]["model"][0].__setitem__(
            "status", "guessed"
        ),
        lambda payload: payload["device"]["facts"]["model"][0].__setitem__(
            "observed_at", "never"
        ),
        lambda payload: payload["device"]["sources"]["fleet"].__setitem__(
            "status", "fine"
        ),
        lambda payload: payload["device"]["sources"]["fleet"].__setitem__(
            "expected", "yes"
        ),
        lambda payload: payload["device"].__setitem__("extra", True),
        lambda payload: payload["device"].__setitem__("sources", {}),
    )
    for mutate in mutations:
        payload = copy.deepcopy(fixture["base"])
        mutate(payload)
        try:
            build(payload)
        except access.DeviceDetailsContractError:
            pass
        else:
            raise AssertionError(f"expected DeviceDetailsContractError for {payload}")


def test_apply_patch_sets_and_deletes():
    fixture = _fixture()
    patched = model.apply_patch(
        fixture["base"],
        [
            ["membership", "status", "revoked"],
            ["device", "facts", "model", model.DELETE],
        ],
    )
    assert patched["membership"]["status"] == "revoked"
    assert "model" not in patched["device"]["facts"]
    assert fixture["base"]["membership"]["status"] == "active"


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.DeviceDetailsModelError:
            pass
        else:
            raise AssertionError(
                "expected DeviceDetailsModelError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "FACT TABLE") == model.render_fact_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
