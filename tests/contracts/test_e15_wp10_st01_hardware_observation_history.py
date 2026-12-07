"""Offline contract tests for UAD-E15-WP10-T01-ST01 (#1127).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/history/hardware/`` against the parent T01 module
(``apps/dashboard/history/hardware/e15_wp10_present_hardware_fact_timeline_by_observed_time.py``),
covering:
  - Chronological observed_at ordering (ASC NULLS LAST) and input-order independence
  - Late-arrival record ordering, thresholds, and non-color-only labels
    (out_of_order_ingestion, delayed_ingestion, ingested_after_as_of)
  - Same-time observations with explicit UTC offset normalization (agreed,
    disagreed/non-coerced conflict, multi_attribute, superseded_revision)
  - Unknown hardware revisions (null revision_id/revision_label) and unresolved
    product matches kept distinct (merged=false, never collapsed into resolved)
  - Expired evidence redaction (raw_ref_status=expired, raw_ref_id withheld,
    lineage preserved) and raw_ref_id=null (raw_ref_status=none)
  - Attributed facts, revision corrections/retractions, unverified status, and
    unknown observed_at placement
  - Query filtering (?attribute=...&late_only=...) and boundary states
  - Fail-closed access denials with zero stale data or tenant leakage, URL-safe
    routing security/contract checks, payload/fixture validation, and
    passive-only WCAG 2.2 AA boundaries

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import random
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PARENT_MODULE_PATH = (
    ROOT
    / "apps"
    / "dashboard"
    / "history"
    / "hardware"
    / "e15_wp10_present_hardware_fact_timeline_by_observed_time.py"
)


def _load_timeline_module():
    spec = importlib.util.spec_from_file_location(
        "e15_wp10_present_hardware_fact_timeline_by_observed_time",
        PARENT_MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_timeline_module()

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "history" / "hardware"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "history" / "hardware" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-10-history-hardware.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
ROUTES = CASES_DATA["routes"]
STATES = CASES_DATA["states"]
CONTROLS = CONTROLS_DATA["controls"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "HardwareHistorySecurityError": model.HardwareHistorySecurityError,
    "HardwareHistoryContractError": model.HardwareHistoryContractError,
    "DeviceDetailsContractError": access.DeviceDetailsContractError,
}


def _collect_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_collect_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _payload(case: dict[str, Any]) -> dict[str, Any]:
    return model.apply_patch(copy.deepcopy(CASES_DATA["base"]), case["patch"])


def _build_case(case: dict[str, Any], *, path: str | None = None) -> dict[str, Any]:
    raw_path = path or case.get("path") or f"/devices/{CASES_DATA['selection_key']}/history/hardware"
    resolved_path = raw_path.replace("{selection_key}", CASES_DATA["selection_key"])
    return model.build_hardware_timeline(
        _payload(case),
        path=resolved_path,
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        late_threshold_seconds=case.get(
            "late_threshold_seconds", model.DEFAULT_LATE_THRESHOLD_SECONDS
        ),
        as_of=case.get("as_of"),
    )


def _entry(document: dict[str, Any], history_id: str) -> dict[str, Any]:
    return next(
        entry
        for entry in document["content"]["timeline"]["entries"]
        if entry["history_id"] == history_id
    )


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def test_fixture_bundle_metadata_and_contract_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP10-T01-ST01" in readme_text
    assert "#1127" in readme_text

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.history.hardware"
        assert payload["issue"] == 1127
        assert payload["work_item"] == "UAD-E15-WP10-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E15-WP10-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert all(case.get("synthetic") is True and case["id"] for case in CASES)
    assert all(route.get("synthetic") is True and route["id"] for route in ROUTES)
    assert all(state.get("synthetic") is True and state["id"] for state in STATES)
    assert all(ctrl.get("synthetic") is True and ctrl["id"] for ctrl in CONTROLS)
    assert len({ctrl["id"] for ctrl in CONTROLS}) == len(CONTROLS)

    assert {case["category"] for case in CASES} >= {
        "chronological_ordering",
        "late_arrival",
        "same_time",
        "unknown_revision",
        "product_match",
        "expired_evidence",
        "correction_diff",
        "attribution_status",
        "unknown_observed_time",
        "combined",
        "query_filter",
        "boundary_state",
        "access_denial",
    }
    assert {control["category"] for control in CONTROLS} == {
        "route_security",
        "route_contract",
        "payload_validation",
        "fixture_validation",
        "denial_privacy_invariant",
        "expired_evidence_redaction_invariant",
        "passive_only_invariant",
    }

    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    assert {c["id"] for c in parent_fixture["cases"]} <= {c["id"] for c in CASES}
    assert {r["id"] for r in parent_fixture["routes"]} <= {r["id"] for r in ROUTES}
    assert {s["id"] for s in parent_fixture["states"]} <= {s["id"] for s in STATES}


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_hardware_history_fixture_cases(case: dict[str, Any]) -> None:
    document = _build_case(case)
    expected = case["expected"]

    assert document["plane"] == "private_user_device", case["id"]
    assert document["route"]["selection_key"] == CASES_DATA["selection_key"], case["id"]
    assert document["route"]["url_safe"] is True, case["id"]
    assert document["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }, case["id"]

    assert document["access"]["status"] == expected["access"], case["id"]
    if "access_code" in expected:
        assert document["access"]["code"] == expected["access_code"], case["id"]
    assert document["content"]["state"] == expected["state"], case["id"]

    codes = _caveat_codes(document)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    serialized = json.dumps(document)
    assert CASES_DATA["tenants"]["tenant_a"] not in serialized, case["id"]
    assert CASES_DATA["tenants"]["tenant_b"] not in serialized, case["id"]
    for token in expected.get("withheld_tokens", []):
        assert token not in serialized, (case["id"], token)

    if expected["access"] == "denied":
        assert document["content"]["timeline"] is None, case["id"]
        assert document["access"]["aria"]["role"] == "alert", case["id"]
        assert document["access"]["aria"]["aria_live"] == "assertive", case["id"]
        assert len(document["headings"]) == 1, case["id"]
        return

    timeline = document["content"]["timeline"]
    assert timeline is not None, case["id"]
    assert shell_security.find_private_keys(timeline) == [], case["id"]
    assert len(document["headings"]) == 6, case["id"]

    entries = timeline["entries"]
    assert [entry["history_id"] for entry in entries] == expected["order"], case["id"]
    late_ids = [entry["history_id"] for entry in entries if entry["late_arrival"]["is_late"]]
    assert late_ids == expected["late_ids"], case["id"]

    for key, val in expected.get("summary", {}).items():
        assert timeline["summary"][key] == val, (case["id"], key)

    pm_expected = expected.get("product_matches")
    if pm_expected is not None:
        pm_summary = timeline["product_matches"]
        assert pm_summary["unresolved_kept_distinct"] is pm_expected["unresolved_kept_distinct"]
        if "unknown_revision_ids" in pm_expected:
            assert [r["history_id"] for r in pm_summary["unknown_revisions"]] == pm_expected[
                "unknown_revision_ids"
            ], case["id"]
        if "unresolved_ids" in pm_expected:
            assert [u["history_id"] for u in pm_summary["unresolved"]] == pm_expected[
                "unresolved_ids"
            ], case["id"]
        if "resolved_count" in pm_expected:
            assert len(pm_summary["resolved"]) == pm_expected["resolved_count"], case["id"]
        if "excluded_resolved_product_ids" in pm_expected:
            resolved_ids = {r["product_id"] for r in pm_summary["resolved"]}
            for excluded in pm_expected["excluded_resolved_product_ids"]:
                assert excluded not in resolved_ids, (case["id"], excluded)

    for history_id, checks in expected.get("entries", {}).items():
        entry = _entry(document, history_id)
        for field, val in checks.items():
            if field == "late_is_late":
                assert entry["late_arrival"]["is_late"] is val, (case["id"], history_id)
            elif field == "late_label":
                assert entry["late_arrival"]["label"] == val, (case["id"], history_id)
            elif field == "late_reasons":
                assert entry["late_arrival"]["reasons"] == val, (case["id"], history_id)
            elif field == "delay_seconds":
                assert entry["late_arrival"]["delay_seconds"] == val, (case["id"], history_id)
            elif field == "same_time":
                assert entry["same_time"]["is_same_time"] is val, (case["id"], history_id)
            elif field == "same_time_agreement":
                assert entry["same_time"]["agreement"] == val, (case["id"], history_id)
            elif field == "diff_kind":
                assert entry["diff"]["diff_kind"] == val, (case["id"], history_id)
            elif field == "previous_value":
                assert entry["diff"]["previous_value"] == val, (case["id"], history_id)
            elif field == "revision_status":
                assert entry["product_match"]["revision_status"] == val, (case["id"], history_id)
            elif field == "revision_id":
                assert entry["product_match"]["revision_id"] == val, (case["id"], history_id)
            elif field == "revision_label":
                assert entry["product_match"]["revision_label"] == val, (case["id"], history_id)
            elif field == "product_resolved":
                assert entry["product_match"]["resolved"] is val, (case["id"], history_id)
            elif field == "product_status":
                assert entry["product_match"]["status"] == val, (case["id"], history_id)
            elif field == "merged":
                assert entry["product_match"]["merged"] is val, (case["id"], history_id)
            elif field == "candidate_count":
                assert entry["product_match"]["candidate_count"] == val, (case["id"], history_id)
            elif field == "raw_ref_status":
                assert entry["evidence"]["raw_ref_status"] == val, (case["id"], history_id)
            elif field == "raw_ref_id":
                assert entry["evidence"]["raw_ref_id"] == val, (case["id"], history_id)
            elif field == "expired":
                assert entry["evidence"]["expired"] is val, (case["id"], history_id)
            elif field == "lineage_preserved":
                assert entry["evidence"]["lineage_preserved"] is val, (case["id"], history_id)
            else:
                assert entry[field] == val, (case["id"], history_id, field)


@pytest.mark.parametrize("route_case", ROUTES, ids=[r["id"] for r in ROUTES])
def test_hardware_history_route_cases(route_case: dict[str, Any]) -> None:
    path = route_case["path"].replace("{selection_key}", CASES_DATA["selection_key"])
    expected = route_case["expected"]
    if expected.get("valid"):
        route = model.parse_history_route(path)
        assert route.canonical_query() == expected["canonical_query"], route_case["id"]
    elif expected.get("error") == "private_value_in_url":
        with pytest.raises(model.HardwareHistorySecurityError) as exc_info:
            model.parse_history_route(path)
        assert exc_info.value.code == "private_value_in_url", route_case["id"]
    else:
        with pytest.raises(model.HardwareHistoryContractError) as exc_info:
            model.parse_history_route(path)
        assert not isinstance(exc_info.value, model.HardwareHistorySecurityError), route_case["id"]


@pytest.mark.parametrize("state_case", STATES, ids=[s["id"] for s in STATES])
def test_hardware_history_boundary_states(state_case: dict[str, Any]) -> None:
    state = model.classify_boundary_state(**state_case["kwargs"])
    expected = state_case["expected"]
    assert state["status"] == expected["status"], state_case["id"]
    assert state["aria_busy"] is expected["aria_busy"], state_case["id"]
    assert state["aria"]["aria_live"] == expected["politeness"], state_case["id"]
    assert state["retryable"] is expected["retryable"], state_case["id"]
    if "code" in expected:
        assert state["code"] == expected["code"], state_case["id"]


def test_input_order_independence_on_combined_timeline() -> None:
    combined = next(
        case for case in CASES if case["id"] == "combined-late-unknown-rev-expired-unresolved"
    )
    baseline = _build_case(combined)
    shuffled = _payload(combined)
    rng = random.Random(1127)
    rng.shuffle(shuffled["device"]["records"])
    rebuilt = model.build_hardware_timeline(
        shuffled,
        path=f"/devices/{CASES_DATA['selection_key']}/history/hardware",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert rebuilt["content"]["timeline"] == baseline["content"]["timeline"]


@pytest.mark.parametrize("control", CONTROLS, ids=[control["id"] for control in CONTROLS])
def test_hardware_history_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(control["path"])
        assert exc_info.value.code == control["expected_code"]

    elif category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(control["path"])
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, model.HardwareHistorySecurityError)

    elif category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        operation = control["operation"]
        kwargs: dict[str, Any] = {
            "path": f"/devices/{CASES_DATA['selection_key']}/history/hardware",
            "current_tenant_id": CASES_DATA["tenants"]["tenant_a"],
            "now": CASES_DATA["now"],
        }
        if operation == "patch":
            payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        elif operation == "patch_correction":
            corr_case = next(c for c in CASES if c["id"] == "correction-and-difference")
            payload = model.apply_patch(_payload(corr_case), control["patch"])
        elif operation == "add_many_sources":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["sources"] = {
                f"synthetic_source_{idx}": {
                    "status": "ok",
                    "refreshed_at": "2026-03-09T23:00:00Z",
                    "expected": True,
                }
                for idx in range(control["count"])
            }
        elif operation == "add_many_records":
            payload = copy.deepcopy(CASES_DATA["base"])
            template = copy.deepcopy(payload["device"]["records"][0])
            payload["device"]["records"] = []
            for idx in range(control["count"]):
                rec = copy.deepcopy(template)
                rec["history_id"] = f"h_syn_{idx}"
                rec["source_record_id"] = f"fleet-syn-{idx}"
                payload["device"]["records"].append(rec)
        elif operation == "build_kwargs":
            payload = copy.deepcopy(CASES_DATA["base"])
            if "late_threshold_seconds" in control:
                kwargs["late_threshold_seconds"] = control["late_threshold_seconds"]
            if "as_of" in control:
                kwargs["as_of"] = control["as_of"]
        else:
            raise AssertionError(f"Unsupported payload_validation operation: {operation!r}")

        with pytest.raises(expected_exc):
            model.build_hardware_timeline(payload, **kwargs)

    elif category == "fixture_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with tempfile.TemporaryDirectory() as directory:
            fixture_file = Path(directory) / "fixture.json"
            if "raw_text" in control:
                fixture_file.write_text(control["raw_text"], encoding="utf-8")
            else:
                fixture_file.write_text(
                    json.dumps(control["fixture_payload"]), encoding="utf-8"
                )
            with pytest.raises(expected_exc):
                model.load_fixture(fixture_file)

    elif category == "denial_privacy_invariant":
        cases_by_id = {case["id"]: case for case in CASES}
        for case_id in control["denied_case_ids"]:
            document = _build_case(cases_by_id[case_id])
            assert document["access"]["status"] == "denied"
            assert document["content"]["state"] == "denied"
            assert document["content"]["timeline"] is None
            serialized = json.dumps(document)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)

    elif category == "expired_evidence_redaction_invariant":
        cases_by_id = {case["id"]: case for case in CASES}
        for case_id in control["expired_case_ids"]:
            document = _build_case(cases_by_id[case_id])
            entry = _entry(document, control["history_id"])
            assert entry["evidence"]["raw_ref_status"] == "expired"
            assert entry["evidence"]["raw_ref_id"] is None
            assert entry["evidence"]["expired"] is True
            assert entry["evidence"]["lineage_preserved"] is True
            assert control["withheld_token"] not in json.dumps(document), case_id

    elif category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            document = _build_case(case)
            assert document["capabilities"] == {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "actions": [],
            }, case["id"]
            assert not (_collect_keys(document) & forbidden), case["id"]

    else:
        raise AssertionError(f"Unexpected negative control category: {category!r}")


def test_apply_patch_preserves_base_fixture_immutability() -> None:
    snapshot = copy.deepcopy(CASES_DATA["base"])
    for case in CASES:
        _build_case(case)
    assert CASES_DATA["base"] == snapshot
