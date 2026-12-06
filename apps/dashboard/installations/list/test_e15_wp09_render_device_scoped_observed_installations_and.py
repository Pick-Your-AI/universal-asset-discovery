"""Tests for device-scoped observed installations and visibility limits (UAD-E15-WP09-T01).

Stdlib-only; runs under the repository's pytest command. No browser, server,
network, or real tenant/device data is used: every case is synthetic.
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
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_access as access,
    e15_wp09_render_device_scoped_observed_installations_and_model as model,
)

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-09-installations-list.md"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _tenant(fixture, name):
    return fixture["tenants"][name]


def _payload(fixture, case):
    return model.apply_patch(copy.deepcopy(fixture["base"]), case["patch"])


def _build(fixture, case, *, path=None, scopes=("tenant:read",)):
    return model.build_installations_list(
        _payload(fixture, case),
        path=path or f"/devices/{fixture['selection_key']}/installations",
        current_tenant_id=_tenant(fixture, "tenant_a"),
        now=fixture["now"],
        scopes=set(scopes) if scopes is not None else None,
    )


def _case(fixture, case_id):
    return next(c for c in fixture["cases"] if c["id"] == case_id)


def _caveat_codes(document):
    return [c["code"] for c in document["content"]["caveats"]]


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
        content = document["content"]
        assert content["state"] == expected["content_state"], case["id"]

        if "partial_visibility" in expected:
            assert (
                content["visibility"]["partial_visibility"]
                is expected["partial_visibility"]
            ), case["id"]
        if "permission_lost" in expected:
            assert (
                content["visibility"]["permission_lost"]
                is expected["permission_lost"]
            ), case["id"]
        if "has_conflicts" in expected:
            assert (
                content["visibility"]["has_conflicts"] is expected["has_conflicts"]
            ), case["id"]
        if "aria_busy" in expected:
            assert document["access"]["aria"]["aria_busy"] is expected["aria_busy"], (
                case["id"]
            )

        summary = content["summary"]
        for metric in ("total", "observed", "removed", "unknown"):
            if metric in expected:
                assert summary[metric] == expected[metric], (case["id"], metric)

        codes = _caveat_codes(document)
        for code in expected.get("caveats", []):
            assert code in codes, (case["id"], code, codes)

        if "first_item" in expected:
            item = content["installations"][0]
            first = expected["first_item"]
            for key in ("state", "partial_visibility", "has_source_conflict", "conflict_kind"):
                if key in first:
                    assert item[key] == first[key], (case["id"], key)
            if "removal_implied" in first:
                assert item["uncertainty"]["removal_implied"] is first["removal_implied"], (
                    case["id"]
                )
            if "upgraded" in first:
                assert item["version"]["upgraded"] is first["upgraded"], case["id"]
            if "current_version" in first:
                assert item["version"]["current"] == first["current_version"], case["id"]
            if "previous_versions" in first:
                assert item["version"]["previous"] == first["previous_versions"], case["id"]
            if "uncertainty_level" in first:
                assert item["uncertainty"]["level"] == first["uncertainty_level"], case["id"]


def test_synthetic_package_upgrade_and_reinstall():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "package-upgrade"))
    item = doc["content"]["installations"][0]
    assert item["state"] == "observed"
    assert item["version"]["current"] == "2.1.0"
    assert item["version"]["previous"] == ["1.0.0", "2.0.0"]
    assert item["version"]["upgraded"] is True
    assert item["version"]["conflict"] is False
    assert item["dates"]["removed_at"] is None
    assert item["uncertainty"]["removal_implied"] is False

    # Reinstall after explicit uninstall should be observed, not removed.
    payload = _payload(fixture, _case(fixture, "package-upgrade"))
    payload["installations"][0]["sightings"] = [
        {
            "kind": "snapshot",
            "at": "2025-12-28T00:00:00Z",
            "source": "osquery",
            "source_namespace": "osquery",
            "collector_version": "osquery-synthetic-1",
            "snapshot_id": "40000000-0000-4000-8000-000000000091",
            "coverage": "complete",
            "present": True,
            "version": "1.0.0",
            "reason": None,
        },
        {
            "kind": "uninstall",
            "at": "2025-12-30T00:00:00Z",
            "source": "osquery",
            "source_namespace": "osquery",
            "collector_version": "osquery-synthetic-1",
            "snapshot_id": None,
            "coverage": None,
            "present": None,
            "version": None,
            "reason": "explicit user uninstall",
        },
        {
            "kind": "snapshot",
            "at": "2026-01-01T00:00:00Z",
            "source": "osquery",
            "source_namespace": "osquery",
            "collector_version": "osquery-synthetic-1",
            "snapshot_id": "40000000-0000-4000-8000-000000000092",
            "coverage": "complete",
            "present": True,
            "version": "2.0.0",
            "reason": None,
        },
    ]
    reinstalled = model.build_installations_list(
        payload,
        path=f"/devices/{fixture['selection_key']}/installations",
        current_tenant_id=_tenant(fixture, "tenant_a"),
        now=fixture["now"],
    )["content"]["installations"][0]
    assert reinstalled["state"] == "observed"
    assert reinstalled["version"]["current"] == "2.0.0"
    assert reinstalled["dates"]["removed_at"] is None
    assert reinstalled["uncertainty"]["removal_implied"] is False


def test_limited_work_profile_visibility_and_isolation():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "limited-work-profile"))
    content = doc["content"]
    assert content["state"] == "partial"
    assert content["visibility"]["partial_visibility"] is True
    assert content["visibility"]["implied_full_inventory"] is False
    assert "limited_work_profile" in _caveat_codes(doc)

    profiles = {p["profile_kind"]: p for p in content["profiles"]}
    assert set(profiles) == {"user", "work"}
    assert profiles["work"]["visibility"] == "partial"
    assert profiles["work"]["visibility_limit"] == "limited_work_profile"
    assert profiles["work"]["count_is_lower_bound"] is True
    assert profiles["user"]["visibility"] == "complete"
    assert profiles["user"]["count_is_lower_bound"] is False

    by_profile = {i["profile_kind"]: i for i in content["installations"]}
    assert by_profile["user"]["profile_key"] != by_profile["work"]["profile_key"]
    assert by_profile["user"]["installation_key"] != by_profile["work"]["installation_key"]
    assert by_profile["user"]["state"] == "observed"
    assert by_profile["work"]["state"] == "unknown"
    assert by_profile["work"]["partial_visibility"] is True
    assert by_profile["work"]["uncertainty"]["removal_implied"] is False
    assert by_profile["work"]["dates"]["removed_at"] is None
    assert by_profile["work"]["dates"]["last_observed_at"] == "2025-12-30T00:00:00Z"
    assert "limited_work_profile" in by_profile["work"]["uncertainty"]["reasons"]


def test_observation_permission_loss_never_implies_removal_or_empty():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "observation-permission-loss"))
    content = doc["content"]
    assert content["state"] == "partial"
    assert content["visibility"]["permission_lost"] is True
    assert content["visibility"]["partial_visibility"] is True
    assert doc["access"]["aria"]["role"] == "alert"
    assert doc["access"]["aria"]["aria_live"] == "assertive"

    item = content["installations"][0]
    assert item["state"] == "unknown"
    assert item["partial_visibility"] is True
    assert item["uncertainty"]["removal_implied"] is False
    assert item["dates"]["removed_at"] is None
    assert "partial_snapshot_absence" in item["uncertainty"]["reasons"]
    assert "permission_denied" in item["uncertainty"]["reasons"]
    assert "observation_permission_lost" in item["uncertainty"]["reasons"]

    zero_doc = _build(fixture, _case(fixture, "permission-loss-zero-sightings"))
    assert zero_doc["content"]["state"] == "denied"
    assert zero_doc["content"]["visibility"]["status"] == "denied"
    assert zero_doc["content"]["visibility"]["permission_lost"] is True
    assert zero_doc["content"]["visibility"]["implied_full_inventory"] is False
    assert zero_doc["access"]["aria"]["role"] == "alert"
    assert zero_doc["access"]["aria"]["aria_live"] == "assertive"


def test_source_conflicts_preserve_claims_without_coercion():
    fixture = _fixture()

    presence_doc = _build(fixture, _case(fixture, "source-presence-conflict"))
    p_item = presence_doc["content"]["installations"][0]
    assert presence_doc["content"]["visibility"]["has_conflicts"] is True
    assert p_item["state"] == "unknown"
    assert p_item["has_source_conflict"] is True
    assert p_item["conflict_kind"] == "presence_conflict"
    assert p_item["uncertainty"]["removal_implied"] is False
    assert p_item["dates"]["removed_at"] is None
    assert "conflicting_evidence" in p_item["uncertainty"]["reasons"]
    assert {s["source"]: s["present"] for s in p_item["sources"]} == {
        "osquery": True,
        "fleet": False,
    }

    version_doc = _build(fixture, _case(fixture, "source-version-conflict"))
    v_item = version_doc["content"]["installations"][0]
    assert version_doc["content"]["visibility"]["has_conflicts"] is True
    assert v_item["state"] == "observed"
    assert v_item["has_source_conflict"] is True
    assert v_item["conflict_kind"] == "version_conflict"
    assert v_item["version"]["conflict"] is True
    assert v_item["version"]["current"] is None
    assert v_item["version"]["version_state"] == "conflicting"
    assert {r["source"]: r["version"] for r in v_item["version"]["reported"]} == {
        "osquery": "120.1",
        "fleet": "119.8",
    }


def test_removed_state_requires_explicit_evidence_and_negative_controls():
    fixture = _fixture()

    explicit_doc = _build(fixture, _case(fixture, "authorized-complete"))
    explicit_removed = next(
        i for i in explicit_doc["content"]["installations"] if i["state"] == "removed"
    )
    assert explicit_removed["uncertainty"]["removal_implied"] is True
    assert explicit_removed["dates"]["removed_at"] == "2026-01-01T00:00:00Z"
    assert "explicit_uninstall" in explicit_removed["uncertainty"]["reasons"]

    complete_doc = _build(fixture, _case(fixture, "complete-absence-removed"))
    c_item = complete_doc["content"]["installations"][0]
    assert c_item["state"] == "removed"
    assert c_item["uncertainty"]["removal_implied"] is True
    assert c_item["dates"]["removed_at"] == "2026-01-01T00:00:00Z"

    # Negative control: even if snapshot says coverage=complete & present=False,
    # a partial profile refuses to mark the installation removed.
    partial_prof_doc = _build(
        fixture, _case(fixture, "complete-absence-on-partial-profile-not-removed")
    )
    np_item = partial_prof_doc["content"]["installations"][0]
    assert np_item["state"] == "unknown"
    assert np_item["uncertainty"]["removal_implied"] is False
    assert np_item["dates"]["removed_at"] is None

    # Negative control: never observed remains unknown, never removed.
    never_doc = _build(fixture, _case(fixture, "never-observed-partial"))
    nv_item = never_doc["content"]["installations"][0]
    assert nv_item["state"] == "unknown"
    assert nv_item["uncertainty"]["removal_implied"] is False
    assert nv_item["dates"]["removed_at"] is None


def test_denied_and_authorized_views_never_leak_private_identifiers():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    device_1 = fixture["devices"]["device_1"]
    device_2 = fixture["devices"]["device_2"]

    denied_cases = [c for c in fixture["cases"] if c["expected"]["access"] == "denied"]
    assert denied_cases
    for case in denied_cases:
        doc = _build(fixture, case)
        assert doc["content"]["state"] == "denied"
        assert doc["content"]["device"] is None
        assert doc["content"]["visibility"] is None
        assert doc["content"]["profiles"] == []
        assert doc["content"]["installations"] == []
        assert doc["content"]["summary"] is None
        assert doc["access"]["aria"]["role"] == "alert"
        assert doc["access"]["aria"]["aria_live"] == "assertive"
        serialized = json.dumps(doc)
        for forbidden in (
            tenant_a,
            tenant_b,
            device_1,
            device_2,
            "Example Editor",
            "Example Synthetic Workstation",
        ):
            assert forbidden not in serialized, (case["id"], forbidden)

    # Missing tenant:read scope must also deny cleanly.
    scope_denied = _build(fixture, _case(fixture, "authorized-complete"), scopes=[])
    assert scope_denied["access"]["status"] == "denied"
    assert scope_denied["access"]["code"] == "missing_scope"
    assert scope_denied["content"]["installations"] == []

    # Authorized views must never contain raw tenant/device/installation UUIDs or private keys.
    for case in fixture["cases"]:
        doc = _build(fixture, case)
        serialized = json.dumps(doc)
        for private_id in (
            tenant_a,
            tenant_b,
            device_1,
            device_2,
            "10000000-0000-4000-8000-000000000001",
            "40000000-0000-4000-8000-000000000001",
        ):
            assert private_id not in serialized, (case["id"], private_id)
        assert shell_security.find_private_keys(doc) == [], case["id"]


def test_url_safe_routing_and_query_validation():
    fixture = _fixture()
    key = fixture["selection_key"]
    parsed_key, q = access.parse_installations_path(
        f"/devices/{key}/installations?profile_kind=work&state=unknown&sort=name&order=asc&page_size=25&q=mail"
    )
    assert parsed_key == key
    assert q.profile_kind == "work"
    assert q.state == "unknown"
    assert q.page_size == 25
    assert "order=asc" in q.to_query()
    assert "cursor" not in q.to_query()

    # Cursor reset on filter change and cursor omitted from URL.
    with_cursor = q.with_changes(cursor="cur_0123456789abcdef")
    assert with_cursor.cursor == "cur_0123456789abcdef"
    assert "cursor" not in with_cursor.to_query()
    reset = with_cursor.with_changes(state="observed")
    assert reset.cursor is None

    for bad_sec_path in (
        "/devices/15941709-aeca-49bd-bad5-7bda6f21a620/installations",
        "/devices/02:00:00:00:00:01/installations",
        "/devices/user@example.com/installations",
        f"/devices/{key}/installations?tenant_id=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        f"/devices/{key}/installations?device_id=15941709-aeca-49bd-bad5-7bda6f21a620",
        f"/devices/{key}/installations?serial=EXAMPLE-SERIAL",
        f"/devices/{key}/installations?cursor=opaque_cursor",
        f"/devices/{key}/installations?q=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        f"/devices/{key}/installations?q=serial:EXAMPLE",
    ):
        try:
            access.parse_installations_path(bad_sec_path)
        except access.InstallationsListSecurityError:
            pass
        else:
            raise AssertionError(
                f"expected InstallationsListSecurityError for {bad_sec_path}"
            )

    for bad_contract_path in (
        "/devices",
        f"/devices/{key}",
        f"/devices/{key}/installations/extra",
        "/devices/EXAMPLE-SERIAL/installations",
        f"/devices/{key}/../secrets/installations",
        f"/devices/{key}/installations?profile_kind=admin",
        f"/devices/{key}/installations?state=deleted",
        f"/devices/{key}/installations?sort=tenant_id",
        f"/devices/{key}/installations?order=sideways",
        f"/devices/{key}/installations?page_size=0",
        f"/devices/{key}/installations?page_size=201",
        f"/devices/{key}/installations?page_size=abc",
        f"/devices/{key}/installations?q=a&q=b",
    ):
        try:
            access.parse_installations_path(bad_contract_path)
        except access.InstallationsListContractError:
            pass
        else:
            raise AssertionError(
                f"expected InstallationsListContractError for {bad_contract_path}"
            )


def test_filtering_sorting_and_in_memory_pagination():
    fixture = _fixture()
    key = fixture["selection_key"]

    filtered = _build(
        fixture,
        _case(fixture, "authorized-complete"),
        path=f"/devices/{key}/installations?profile_kind=user&state=observed",
    )
    assert len(filtered["content"]["installations"]) == 1
    assert filtered["content"]["installations"][0]["software"]["name"] == "Example Editor"
    assert filtered["content"]["filtered_out_count"] == 2
    assert filtered["content"]["pagination"]["cursor_in_url"] is False

    paged = _build(
        fixture,
        _case(fixture, "authorized-complete"),
        path=f"/devices/{key}/installations?page_size=1&sort=name&order=asc",
    )
    assert len(paged["content"]["installations"]) == 1
    assert paged["content"]["pagination"]["has_next"] is True
    assert paged["content"]["pagination"]["total_matching"] == 3
    assert paged["content"]["pagination"]["next_cursor_in_memory"].startswith("cur_")
    assert paged["content"]["pagination"]["cursor_in_url"] is False


def test_passive_only_and_wcag_semantics():
    fixture = _fixture()
    doc = _build(fixture, _case(fixture, "authorized-complete"))
    assert doc["capabilities"] == {"read_only": True, "actions": []}

    def all_keys(node):
        if isinstance(node, dict):
            for k, v in node.items():
                yield k
                yield from all_keys(v)
        elif isinstance(node, list):
            for item in node:
                yield from all_keys(item)

    forbidden_actions = {
        "mdm_command",
        "command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
    }
    assert not (set(all_keys(doc)) & forbidden_actions)

    assert doc["headings"] == [
        {"level": 1, "id": "installations-list-heading", "text": "Observed installations"},
        {"level": 2, "id": "visibility-heading", "text": "Visibility and sources"},
        {"level": 2, "id": "profiles-heading", "text": "Profiles"},
        {"level": 2, "id": "installations-heading", "text": "Installations"},
        {"level": 2, "id": "caveats-heading", "text": "Caveats"},
    ]
    assert doc["wcag"]["list_semantics"] is True
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert doc["wcag"]["target_size_px"] == 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}

    denied = _build(fixture, _case(fixture, "revoked-membership"))
    assert len(denied["headings"]) == 1


def test_invalid_payloads_and_cross_tenant_records_fail_closed():
    fixture = _fixture()
    tenant_a = _tenant(fixture, "tenant_a")
    tenant_b = _tenant(fixture, "tenant_b")
    path = f"/devices/{fixture['selection_key']}/installations"

    def run(payload):
        return model.build_installations_list(
            payload, path=path, current_tenant_id=tenant_a, now=fixture["now"]
        )

    # Cross-tenant installation record inside device payload fails closed with SecurityError.
    cross_tenant = copy.deepcopy(fixture["base"])
    cross_tenant["installations"][0]["tenant_id"] = tenant_b
    try:
        run(cross_tenant)
    except access.InstallationsListSecurityError as exc:
        assert exc.code == "cross_tenant_record"
    else:
        raise AssertionError("expected InstallationsListSecurityError for cross-tenant item")

    # Cross-device installation record fails closed with SecurityError.
    cross_device = copy.deepcopy(fixture["base"])
    cross_device["installations"][0]["device_id"] = fixture["devices"]["device_2"]
    try:
        run(cross_device)
    except access.InstallationsListSecurityError as exc:
        assert exc.code == "cross_device_record"
    else:
        raise AssertionError("expected InstallationsListSecurityError for cross-device item")

    mutations = (
        lambda p: p["membership"].__setitem__("status", "pending"),
        lambda p: p["sources"]["osquery"].__setitem__("status", "unknown_status"),
        lambda p: p["sources"]["osquery"].__setitem__("permission_state", "superuser"),
        lambda p: p["sources"]["osquery"].__setitem__(
            "refreshed_at", "2026-01-02T00:00:00Z"
        ),
        lambda p: p["profiles"][0].__setitem__("visibility_limit", "unexpected_on_complete"),
        lambda p: p["installations"][0].__setitem__("profile_kind", "guest"),
        lambda p: p["installations"][0].__setitem__("profile_id", "undeclared"),
        lambda p: p["installations"][0]["sightings"][0].__setitem__("source", "undeclared"),
        lambda p: p["installations"][0]["sightings"][0].__setitem__("at", "not-a-timestamp"),
        lambda p: p["installations"][0]["sightings"][0].__setitem__("reason", "not_allowed_on_complete"),
        lambda p: p["installations"][2]["sightings"][1].__setitem__("version", "1.0.0"),
        lambda p: p["installations"][0].__setitem__(
            "catalog_match", {"status": "matched", "catalog_id": None, "match_confidence": 0.5}
        ),
        lambda p: p.__setitem__("extra", True),
    )
    for mutate in mutations:
        bad = copy.deepcopy(fixture["base"])
        mutate(bad)
        try:
            run(bad)
        except access.InstallationsListContractError:
            pass
        else:
            raise AssertionError("expected InstallationsListContractError for mutated payload")


def test_fixture_loader_and_contract_doc_sync():
    with tempfile.TemporaryDirectory() as directory:
        bad_path = Path(directory) / "fixture.json"
        bad_path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(bad_path)
        except model.InstallationsListModelError:
            pass
        else:
            raise AssertionError("expected InstallationsListModelError for non-synthetic fixture")

    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "STATE TABLE") == model.render_state_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
