"""Tests for the tenant-scoped dashboard home overview (UAD-E15-WP02-T01).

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
from apps.dashboard.home.overview import overview_coverage as coverage  # noqa: E402
from apps.dashboard.home.overview import overview_model as model  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-02-home-overview.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _tenant(fixture, name):
    return fixture["tenants"][name] if name else None


def _payload(fixture, case):
    return model.apply_patch(copy.deepcopy(fixture["base_payload"]), case["patch"])


def _build(fixture, case):
    return model.build_overview(
        _payload(fixture, case),
        current_tenant_id=_tenant(fixture, case.get("current_tenant", "tenant_a")),
        now=fixture["now"],
    )


def _section(document, key):
    return next(
        section for section in document["sections"] if section["section"] == key
    )


def _case(fixture, case_id):
    return next(case for case in fixture["cases"] if case["id"] == case_id)


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        if "security_error" in expected:
            try:
                _build(fixture, case)
            except model.OverviewSecurityError as exc:
                assert exc.code == expected["security_error"], case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected OverviewSecurityError")
            continue
        document = _build(fixture, case)
        assert document["status"] == expected["page_status"], case["id"]
        for key, section_expected in expected["sections"].items():
            view = _section(document, key)
            for name, value in section_expected.items():
                if name == "items":
                    assert len(view["items"]) == value, (case["id"], key)
                else:
                    assert view[name] == value, (case["id"], key, name)


def test_scope_is_explicit_and_items_are_projected():
    fixture = _fixture()
    document = _build(fixture, _case(fixture, "full-tenant"))
    tenant = _tenant(fixture, "tenant_a")
    assert document["scope"] == {"tenant_id": tenant, "plane": "private_user_device"}
    for section in document["sections"]:
        assert section["tenant_scope"] == tenant
        assert shell_security.find_private_keys(section["items"]) == []
        assert shell_security.private_value_kind(json.dumps(section["items"])) is None


def test_no_cross_tenant_bleed():
    fixture = _fixture()
    tenant_b = _tenant(fixture, "tenant_b")
    document = _build(fixture, _case(fixture, "cross-tenant-device"))
    serialized = json.dumps(document)
    assert tenant_b not in serialized
    assert "Example Laptop" not in serialized
    assert _section(document, "devices")["status"] == "denied"
    assert _section(document, "devices")["items"] == []

    missing = _build(fixture, _case(fixture, "missing-tenant-item"))
    assert "Example Editor" not in json.dumps(missing)
    assert _section(missing, "software_installs")["status"] == "denied"

    for items in (
        [{"tenant_id": tenant_b, "display_name": "Foreign"}],
        [{"display_name": "No tenant"}],
    ):
        try:
            model.assert_tenant_scope(items, _tenant(fixture, "tenant_a"))
        except model.OverviewSecurityError as exc:
            assert exc.code == "cross_tenant_record"
        else:
            raise AssertionError("expected OverviewSecurityError")


def test_empty_is_not_unknown():
    fixture = _fixture()
    empty = _build(fixture, _case(fixture, "true-empty-tenant"))
    for section in empty["sections"]:
        assert section["status"] == "empty"
        assert section["message"].startswith("No ")
        assert section["coverage"] == "complete"
    assert empty["status"] == "empty"

    unknown = _build(fixture, _case(fixture, "missing-source-not-empty"))
    devices = _section(unknown, "devices")
    assert devices["status"] == "unknown"
    assert "coverage is unknown" in devices["message"]
    assert not devices["message"].startswith("No ")
    assert devices["message"] != _section(empty, "devices")["message"]


def test_counts_are_lower_bounds_when_incomplete():
    fixture = _fixture()
    full = _build(fixture, _case(fixture, "full-tenant"))
    for section in full["sections"]:
        assert section["count_is_lower_bound"] is False
        assert "At least" not in section["message"]
    for case_id in ("partial-devices", "stale-software", "unknown-refresh-time"):
        document = _build(fixture, _case(fixture, case_id))
        for section in document["sections"]:
            if (
                section["status"] in {"partial", "stale", "unknown"}
                and section["count"] > 0
            ):
                assert section["count_is_lower_bound"] is True, (
                    case_id,
                    section["section"],
                )
                assert section["message"].startswith("At least"), (
                    case_id,
                    section["section"],
                )
    assert full["coverage_summary"]["implied_full_inventory"] is False


def test_source_and_refresh_time_are_explained():
    fixture = _fixture()
    full = _build(fixture, _case(fixture, "full-tenant"))
    for section in full["sections"]:
        assert (
            section["source"]
            == fixture["base_payload"]["sections"][section["section"]]["source"]
        )
        assert section["refreshed_at"] == "2026-01-01T00:00:00Z"
        assert section["refresh_age_seconds"] == 0
        assert section["source"] in section["message"]
        assert "Last refreshed 0 seconds ago" in section["message"]
    stale = _build(fixture, _case(fixture, "stale-software"))
    software = _section(stale, "software_installs")
    assert software["freshness"] == "stale"
    assert "stale" in software["message"]
    assert str(software["refresh_age_seconds"]) in software["message"]


def test_a11y_semantics():
    fixture = _fixture()
    document = _build(fixture, _case(fixture, "full-tenant"))
    assert document["page"]["heading"] == {
        "level": 1,
        "id": "overview-heading",
        "text": "Home overview",
    }
    assert document["page"]["main_landmark"] == "main-content"
    heading_ids = set()
    for section in document["sections"]:
        assert section["heading"]["level"] == 2
        assert section["heading"]["id"] == f"{section['section']}-heading"
        assert section["heading"]["id"] not in heading_ids
        heading_ids.add(section["heading"]["id"])
        assert section["landmark"] == {
            "role": "region",
            "aria_labelledby": section["heading"]["id"],
        }
        assert section["aria"]["aria_atomic"] is True
        assert section["aria"]["aria_label"] == f"{section['label']} summary"
        if section["status"] in {"denied", "error"}:
            assert section["aria"]["role"] == "alert"
            assert section["aria"]["aria_live"] == "assertive"
        else:
            assert section["aria"]["role"] == "status"
            assert section["aria"]["aria_live"] == "polite"
    assert document["wcag"]["heading_levels"] == [1, 2]
    assert {region["aria_live"] for region in document["live_regions"]} == {
        "polite",
        "assertive",
    }

    denied = _build(fixture, _case(fixture, "permission-loss"))
    assert _section(denied, "observations")["aria"]["role"] == "alert"
    assert _section(denied, "observations")["aria"]["aria_live"] == "assertive"


def test_messages_are_safe():
    fixture = _fixture()
    tenant_a = _tenant(fixture, "tenant_a")
    tenant_b = _tenant(fixture, "tenant_b")
    for case in fixture["cases"]:
        if "security_error" in case["expected"]:
            continue
        document = _build(fixture, case)
        for section in document["sections"]:
            message = section["message"]
            for private in (
                tenant_a,
                tenant_b,
                "EXAMPLE-SERIAL",
                "15941709-aeca-49bd-bad5-7bda6f21a620",
            ):
                assert private not in message, (case["id"], section["section"], private)


def test_coverage_classifier_direct():
    fresh = "2026-01-01T00:00:00Z"
    old = "2025-12-30T00:00:00Z"
    now = 1767225600
    empty = coverage.classify(
        raw_status="ok",
        count=0,
        refreshed_at=fresh,
        now=now,
        sources_reported=2,
        sources_expected=2,
    )
    assert (empty.status, empty.coverage, empty.count_is_lower_bound) == (
        "empty",
        "complete",
        False,
    )
    unknown = coverage.classify(
        raw_status="ok",
        count=0,
        refreshed_at=fresh,
        now=now,
        sources_reported=1,
        sources_expected=2,
    )
    assert unknown.status == "unknown"
    stale = coverage.classify(
        raw_status="ok",
        count=4,
        refreshed_at=old,
        now=now,
        sources_reported=2,
        sources_expected=2,
    )
    assert (stale.status, stale.freshness, stale.count_is_lower_bound) == (
        "stale",
        "stale",
        True,
    )
    partial = coverage.classify(
        raw_status="partial",
        count=4,
        refreshed_at=fresh,
        now=now,
        sources_reported=1,
        sources_expected=2,
    )
    assert (partial.status, partial.coverage, partial.count_is_lower_bound) == (
        "partial",
        "partial",
        True,
    )
    no_refresh = coverage.classify(
        raw_status="ok",
        count=4,
        refreshed_at=None,
        now=now,
        sources_reported=2,
        sources_expected=2,
    )
    assert (no_refresh.status, no_refresh.freshness) == ("unknown", "unknown")
    denied = coverage.classify(
        raw_status="denied",
        count=4,
        refreshed_at=fresh,
        now=now,
        sources_reported=2,
        sources_expected=2,
    )
    assert (denied.status, denied.count) == ("denied", 0)
    for bad in (
        {"raw_status": "bogus"},
        {"count": -1},
        {"sources_reported": 3},
        {"sources_expected": 0},
        {"refreshed_at": "2026-01-02T00:00:00Z"},
        {"refreshed_at": "not-a-time"},
    ):
        arguments = {
            "raw_status": "ok",
            "count": 1,
            "refreshed_at": fresh,
            "now": now,
            "sources_reported": 1,
            "sources_expected": 1,
        }
        arguments.update(bad)
        try:
            coverage.classify(**arguments)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad}")


def test_invalid_payloads_fail_closed():
    fixture = _fixture()
    tenant = _tenant(fixture, "tenant_a")
    base = copy.deepcopy(fixture["base_payload"])
    mutations = (
        lambda payload: payload.__setitem__("tenant_id", "not-a-uuid"),
        lambda payload: payload.__setitem__("generated_at", "yesterday"),
        lambda payload: payload["sections"].pop("devices"),
        lambda payload: payload["sections"].__setitem__(
            "secrets", payload["sections"]["devices"]
        ),
        lambda payload: payload["sections"]["devices"].__setitem__("extra", True),
        lambda payload: payload["sections"]["devices"].__setitem__("count", 1),
        lambda payload: payload["sections"]["devices"].__setitem__("status", "fine"),
        lambda payload: payload["sections"]["devices"].__setitem__("count", -1),
        lambda payload: payload["sections"]["devices"]["sources"].__setitem__(
            "reported", 3
        ),
        lambda payload: payload["sections"]["devices"].__setitem__(
            "refreshed_at", "2026-01-02T00:00:00Z"
        ),
        lambda payload: payload["sections"]["devices"]["items"][0].pop("display_name"),
        lambda payload: payload["sections"]["devices"]["items"][0].__setitem__(
            "last_seen_at", "never"
        ),
        lambda payload: payload["sections"]["observations"]["items"][0].__setitem__(
            "record_count", -2
        ),
    )
    for mutate in mutations:
        payload = copy.deepcopy(base)
        mutate(payload)
        try:
            model.build_overview(payload, current_tenant_id=tenant, now=fixture["now"])
        except model.OverviewContractError:
            pass
        else:
            raise AssertionError(f"expected OverviewContractError for {payload}")


def test_payload_tenant_mismatch_is_a_security_error():
    fixture = _fixture()
    try:
        model.build_overview(
            fixture["base_payload"],
            current_tenant_id=_tenant(fixture, "tenant_b"),
            now=fixture["now"],
        )
    except model.OverviewSecurityError as exc:
        assert exc.code == "tenant_scope_mismatch"
    else:
        raise AssertionError("expected OverviewSecurityError")


def test_apply_patch_sets_and_deletes():
    fixture = _fixture()
    patched = model.apply_patch(
        fixture["base_payload"],
        [
            ["sections", "devices", "count", 9],
            ["sections", "devices", "source", model.DELETE],
        ],
    )
    assert patched["sections"]["devices"]["count"] == 9
    assert "source" not in patched["sections"]["devices"]
    assert fixture["base_payload"]["sections"]["devices"]["count"] == 2


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.OverviewContractError:
            pass
        else:
            raise AssertionError(
                "expected OverviewContractError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "SECTION TABLE") == model.render_section_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
