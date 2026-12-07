"""Offline contract tests for UAD-E15-WP02-T01-ST01 (#1111).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/home/overview/`` against the parent T01 modules
(``apps/dashboard/home/overview/overview_model.py`` and
``apps/dashboard/home/overview/overview_coverage.py``), covering:
  - Ready full tenant, true empty tenant, and partial data plus permission loss
  - Stale vs unknown vs partial vs true empty coverage distinctions
  - Lower-bound count wording, source attribution, and refresh age explanation
  - Tenant-scope fail-closed isolation and zero cross-tenant bleed
  - Allowlist item projections preserving explicit unverified null fields
  - WCAG 2.2 AA heading/landmark/live-region semantics and safe announcements
  - Negative controls for malformed payloads, leaked private identifiers, and
    non-synthetic fixture rejection

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.home.overview import overview_coverage as coverage  # noqa: E402
from apps.dashboard.home.overview import overview_model as model  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "home" / "overview"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-02-home-overview.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def _section(document: dict, key: str) -> dict:
    return next(section for section in document["sections"] if section["section"] == key)


def _payload_for(patch: list) -> dict:
    return model.apply_patch(copy.deepcopy(CASES_DATA["base_payload"]), patch)


def _build_for(patch: list, current_tenant: str = "tenant_a") -> dict:
    return model.build_overview(
        _payload_for(patch),
        current_tenant_id=CASES_DATA["tenants"][current_tenant],
        now=CASES_DATA["now"],
    )


def test_fixture_files_and_synthetic_metadata() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    for dataset in (CASES_DATA, CONTROLS_DATA):
        assert dataset["synthetic"] is True
        assert dataset["synthetic_only"] is True
        assert dataset["contains_real_pii_or_serials"] is False
        assert dataset["issue"] == 1111
        assert dataset["work_item"] == "UAD-E15-WP02-T01-ST01"
        assert dataset["parent_issue"] == 1087
        assert dataset["parent_work_item"] == "UAD-E15-WP02-T01"

    readme = README_PATH.read_text(encoding="utf-8")
    assert "cases.json" in readme
    assert "negative-controls.json" in readme
    assert "synthetic" in readme.lower()


def test_required_scenario_and_control_coverage() -> None:
    categories = {case["category"] for case in CASES}
    assert {
        "ready_complete",
        "empty_tenant",
        "partial_data",
        "partial_plus_permission_loss",
        "permission_loss",
        "unknown_vs_empty",
        "stale_data",
        "unknown_refresh_time",
        "loading_state",
        "error_state",
        "freshness_clock_skew",
        "projection_privacy",
    } <= categories

    control_ids = [control["control_id"] for control in CONTROLS]
    assert len(control_ids) == len(set(control_ids))
    control_categories = {control["category"] for control in CONTROLS}
    assert {
        "tenant_isolation",
        "message_privacy",
        "contract_validation",
        "fixture_hygiene",
        "coverage_invariant",
    } <= control_categories


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_overview_fixture_case(case: dict) -> None:
    assert case["synthetic"] is True
    expected = case["expected"]
    document = _build_for(case["patch"], case.get("current_tenant", "tenant_a"))

    tenant_id = CASES_DATA["tenants"][case.get("current_tenant", "tenant_a")]
    assert document["status"] == expected["page_status"]
    assert document["scope"] == {"tenant_id": tenant_id, "plane": "private_user_device"}
    assert document["coverage_summary"]["implied_full_inventory"] is False
    if "coverage_summary" in expected:
        assert document["coverage_summary"] == expected["coverage_summary"]

    # WCAG 2.2 AA structure and live-region contract hold on every rendered overview.
    assert document["page"]["heading"] == {
        "level": 1,
        "id": "overview-heading",
        "text": "Home overview",
    }
    assert document["page"]["main_landmark"] == "main-content"
    assert document["wcag"] == {
        "heading_levels": [1, 2],
        "regions_labelled": True,
        "live_regions_present": True,
        "status_text_not_color_only": True,
    }

    for section_key, section_expected in expected["sections"].items():
        view = _section(document, section_key)
        assert view["tenant_scope"] == tenant_id
        assert view["heading"] == {
            "level": 2,
            "id": f"{section_key}-heading",
            "text": view["label"],
        }
        assert view["landmark"] == {
            "role": "region",
            "aria_labelledby": f"{section_key}-heading",
        }
        assert view["aria"]["aria_atomic"] is True
        assert view["aria"]["aria_label"] == f"{view['label']} summary"

        for field, value in section_expected.items():
            if field == "items":
                assert len(view["items"]) == value
            elif field == "aria_role":
                assert view["aria"]["role"] == value
            elif field == "aria_live":
                assert view["aria"]["aria_live"] == value
            elif field == "focus":
                assert view["aria"]["focus"] == value
            elif field == "message_prefix":
                assert view["message"].startswith(value)
            elif field == "message_contains":
                assert value in view["message"]
            else:
                assert view[field] == value

        if view["status"] not in {"loading", "denied", "error"}:
            if not (view["status"] == "unknown" and view["count"] == 0):
                assert view["source"] in view["message"]
        if view["count_is_lower_bound"]:
            assert view["message"].startswith("At least ")
        else:
            assert not view["message"].startswith("At least ")

        # Allowlisted items must never leak private keys or private identifiers.
        assert shell_security.find_private_keys(view["items"]) == []
        assert shell_security.private_value_kind(json.dumps(view["items"])) is None
        assert shell_security.private_value_kind(view["message"]) is None
        assert tenant_id not in view["message"]


def test_item_projection_allowlist_and_explicit_unverified_fields() -> None:
    case = next(c for c in CASES if c["id"] == "private-keys-stripped-and-unverified-explicit")
    document = _build_for(case["patch"])

    devices = _section(document, "devices")
    for item in devices["items"]:
        assert tuple(item.keys()) == model.ITEM_FIELDS["devices"]
        assert "serial_number" not in item
        assert "raw_payload" not in item
        assert "enrollment_id" not in item
        assert "device_id" not in item
        assert "tenant_id" not in item
    serialized = json.dumps(document)
    assert "SYNTHETIC-TEST-SERIAL-0001" not in serialized
    assert "35941709-aeca-49bd-bad5-7bda6f21a629" not in serialized

    software = _section(document, "software_installs")
    unverified_item = next(
        item for item in software["items"] if item["software_name"] == "Example Runtime"
    )
    assert unverified_item["version"] is None
    assert unverified_item["installed_at"] is None


def test_empty_tenant_and_unknown_coverage_are_distinct() -> None:
    empty_case = next(c for c in CASES if c["id"] == "true-empty-tenant")
    missing_case = next(c for c in CASES if c["id"] == "missing-source-not-empty")
    unknown_refresh_zero = next(c for c in CASES if c["id"] == "unknown-refresh-time-zero-records")

    empty_doc = _build_for(empty_case["patch"])
    missing_doc = _build_for(missing_case["patch"])
    unknown_doc = _build_for(unknown_refresh_zero["patch"])

    empty_devices = _section(empty_doc, "devices")
    missing_devices = _section(missing_doc, "devices")
    unknown_obs = _section(unknown_doc, "observations")

    assert empty_devices["status"] == "empty"
    assert empty_devices["message"].startswith("No devices")
    assert missing_devices["status"] == "unknown"
    assert "coverage is unknown" in missing_devices["message"]
    assert not missing_devices["message"].startswith("No ")
    assert unknown_obs["status"] == "unknown"
    assert "coverage is unknown" in unknown_obs["message"]
    assert not unknown_obs["message"].startswith("No ")


@pytest.mark.parametrize(
    "control", CONTROLS, ids=[control["control_id"] for control in CONTROLS]
)
def test_negative_control(control: dict) -> None:
    assert control["synthetic"] is True
    kind = control["kind"]
    expected = control["expected"]

    if kind == "build_security_error":
        with pytest.raises(model.OverviewSecurityError) as exc_info:
            _build_for(control["patch"], control.get("current_tenant", "tenant_a"))
        assert exc_info.value.code == expected["security_error"]
        return

    if kind == "section_cross_tenant_denied":
        document = _build_for(control["patch"], control.get("current_tenant", "tenant_a"))
        assert document["status"] == expected["page_status"]
        target = _section(document, control["target_section"])
        assert target["status"] == expected["section_status"]
        assert target["reason"] == expected["section_reason"]
        assert len(target["items"]) == expected["section_items_len"]
        assert target["count"] == expected["section_count"]
        assert target["aria"]["role"] == expected["aria_role"]
        assert target["aria"]["aria_live"] == expected["aria_live"]
        assert target["aria"]["focus"] == expected["focus"]
        for sibling_key in expected["sibling_sections_ready"]:
            assert _section(document, sibling_key)["status"] == "ready"
        serialized = json.dumps(document)
        for forbidden in control["forbidden_substrings"]:
            assert forbidden not in serialized
        return

    if kind == "build_contract_error":
        with pytest.raises(model.OverviewContractError) as exc_info:
            _build_for(control["patch"], control.get("current_tenant", "tenant_a"))
        assert expected["error_substring"] in str(exc_info.value)
        return

    if kind == "load_fixture_error":
        with tempfile.TemporaryDirectory() as directory:
            fixture_path = Path(directory) / "invalid-fixture.json"
            fixture_path.write_text(
                json.dumps(control["fixture_document"]), encoding="utf-8"
            )
            with pytest.raises(model.OverviewContractError) as exc_info:
                model.load_fixture(fixture_path)
            assert expected["error_substring"] in str(exc_info.value)
        return

    if kind == "classifier_invariant":
        classified = coverage.classify(**control["classify_args"])
        assert classified.status != expected["forbidden_status"]
        assert classified.status == expected["required_status"]
        if "required_coverage" in expected:
            assert classified.coverage == expected["required_coverage"]
        if "required_freshness" in expected:
            assert classified.freshness == expected["required_freshness"]
        assert classified.count_is_lower_bound is expected["count_is_lower_bound"]
        assert classified.reason == expected["reason"]
        return

    raise AssertionError(f"unsupported negative control kind: {kind!r}")
