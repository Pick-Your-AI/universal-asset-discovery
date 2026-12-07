"""Offline contract tests for UAD-E15-WP12-T01-ST01 (#1163).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/evidence/source/`` against the parent T01 model
(``apps/dashboard/evidence/source/e15_wp12_show_source_observation_ingest_timestamps_confid_model.py``),
covering:
  - On-demand disclosure (closed by default; expanded only on demand)
  - Synthetic hidden raw excerpts and forbidden raw/identity fields never returned
  - Multi-source claims (conflicts without silent coercion, policy ties,
    authority arbitration, agreements, and query filtering)
  - Inaccessible retention tombstones (``raw_data``, ``projected_history``,
    ``platform_backups``, mixed active+tombstoned) and expired raw references
    withholding ``raw_ref_id`` while preserving lineage
  - Retained uncertainty labels when authorized and UTC timestamp normalization
    without synthesizing null ``observed_at``
  - Fail-closed tenant/membership/scope/selection denials, URL/query security,
    payload/fixture validation, passive-only ``user_data`` boundaries, and
    WCAG 2.2 AA semantics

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
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

MODEL_MODULE_NAME = "e15_wp12_show_source_observation_ingest_timestamps_confid_model"
MODEL_PATH = (
    ROOT / "apps" / "dashboard" / "evidence" / "source" / f"{MODEL_MODULE_NAME}.py"
)


def _load_model() -> Any:
    spec = importlib.util.spec_from_file_location(MODEL_MODULE_NAME, MODEL_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_model()

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "evidence" / "source"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "evidence" / "source" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-12-evidence-source.md"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
ROUTE_CASES = CASES_DATA["routes"]
STATE_CASES = CASES_DATA["states"]
CONTROLS = CONTROLS_DATA["controls"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "EvidenceSecurityError": model.EvidenceSecurityError,
    "EvidenceContractError": model.EvidenceContractError,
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


def _resolve_path(raw_path: str) -> str:
    return raw_path.replace("{selection_key}", CASES_DATA["selection_key"])


def _build_case(
    case: dict[str, Any],
    *,
    path: str | None = None,
    on_demand: bool | None = None,
) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), case["patch"])
    raw_path = path or case.get("path") or "/devices/{selection_key}/evidence/source?panel=open"
    return model.build_source_evidence_panel(
        payload,
        path=_resolve_path(raw_path),
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        on_demand=on_demand,
    )


def _field(document: dict[str, Any], field_name: str) -> dict[str, Any]:
    details = document["content"]["panel"]["details"]
    assert details is not None
    return next(f for f in details["fields"] if f["field"] == field_name)


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def test_fixture_bundle_metadata_and_parent_alignment() -> None:
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP12-T01-ST01" in readme_text
    assert "#1163" in readme_text

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.evidence.source"
        assert payload["issue"] == 1163
        assert payload["work_item"] == "UAD-E15-WP12-T01-ST01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert {case["category"] for case in CASES} >= {
        "on_demand",
        "hidden_raw",
        "multi_source",
        "retention_tombstone",
        "uncertainty_and_timestamps",
        "boundary_state",
        "access_denial",
    }
    assert {control["category"] for control in CONTROLS} == {
        "route_security",
        "route_contract",
        "payload_validation",
        "fixture_validation",
        "denial_privacy_invariant",
        "raw_redaction_invariant",
        "passive_only_invariant",
    }

    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    parent_case_ids = {case["id"] for case in parent_fixture["cases"]}
    st01_case_ids = {case["id"] for case in CASES}
    assert parent_case_ids <= st01_case_ids


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_source_attribution_fixture_cases(case: dict[str, Any]) -> None:
    doc = _build_case(case)
    expected = case["expected"]

    assert doc["plane"] == "private_user_device"
    assert doc["route"]["url_safe"] is True
    assert doc["collection_boundary"] == {
        "unit_records_collection": "user_data",
        "catalog_references_read_only": True,
        "raw_copied_to_catalog": False,
    }
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "raw_export_allowed": False,
        "actions": [],
    }
    assert doc["access"]["status"] == expected["access"], case["id"]
    assert doc["content"]["state"] == expected["state"], case["id"]

    codes = _caveat_codes(doc)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    serialized = json.dumps(doc)
    assert CASES_DATA["tenants"]["tenant_a"] not in serialized
    assert CASES_DATA["tenants"]["tenant_b"] not in serialized
    for forbidden in expected.get("forbidden_substrings", []):
        assert forbidden not in serialized, (case["id"], forbidden)

    if expected["access"] != "authorized":
        assert doc["access"]["aria"]["role"] == "alert"
        assert doc["access"]["aria"]["aria_live"] == "assertive"
        assert doc["content"]["panel"] is None, case["id"]
        assert doc["content"]["fields"] == [], case["id"]
        assert doc["content"]["sources"] == [], case["id"]
        assert len(doc["headings"]) == 1
        return

    shell_security.assert_no_private_keys(doc["content"], case["id"])
    assert doc["page"]["landmarks"] == [dict(item) for item in shell_a11y.LANDMARKS]
    assert doc["page"]["skip_link"] == dict(shell_a11y.SKIP_LINK)
    assert doc["wcag"]["target_size_px"] == 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert doc["wcag"]["disclosure_control"] is True
    assert doc["wcag"]["status_text_not_color_only"] is True

    panel = doc["content"]["panel"]
    assert panel["expanded"] is expected["expanded"], case["id"]
    assert panel["rendered_on_demand"] is expected["expanded"], case["id"]
    assert panel["trigger"]["aria_expanded"] is expected["expanded"], case["id"]
    assert panel["trigger"]["aria_controls"] == model.PANEL_ID
    assert panel["raw_evidence_policy"]["raw_payload_returned"] is False
    assert panel["summary"]["raw_payload_returned"] is False

    if not expected["expanded"]:
        assert panel["details"] is None, case["id"]
        return

    details = panel["details"]
    assert details is not None, case["id"]
    fields = details["fields"]

    if "visible_fields" in expected:
        assert [f["field"] for f in fields] == expected["visible_fields"], case["id"]

    conflicting = [f["field"] for f in fields if f["conflict"]["has_conflict"]]
    assert conflicting == expected["conflicting_fields"], case["id"]

    all_uncertainty = {
        lbl for f in fields for lbl in f["uncertainty"]["labels"]
    }
    for lbl in expected.get("uncertainty_labels", []):
        assert lbl in all_uncertainty, (case["id"], lbl, all_uncertainty)

    all_withheld = {w for f in fields for w in f["withheld_fields"]}
    for w in expected.get("withheld_fields", []):
        assert w in all_withheld, (case["id"], w, all_withheld)

    if fields:
        target_field = fields[0]
        if "conflict_status" in expected:
            assert target_field["conflict"]["status"] == expected["conflict_status"]
        if "display_value" in expected:
            assert target_field["display_value"] == expected["display_value"]
        if "policy_tie" in expected:
            assert target_field["policy_decision"]["tie"] is expected["policy_tie"]
        if "preferred_claim_id" in expected:
            assert (
                target_field["policy_decision"]["preferred_claim_id"]
                == expected["preferred_claim_id"]
            )
        if "decided_by" in expected:
            assert target_field["policy_decision"]["decided_by"] == expected["decided_by"]
        if "claim_order" in expected:
            assert [c["claim_id"] for c in target_field["claims"]] == expected["claim_order"]
        if "value_accessible" in expected:
            assert target_field["claims"][0]["value_accessible"] is expected["value_accessible"]


@pytest.mark.parametrize("entry", ROUTE_CASES, ids=[entry["id"] for entry in ROUTE_CASES])
def test_source_attribution_route_cases(entry: dict[str, Any]) -> None:
    path = _resolve_path(entry["path"])
    exp = entry["expected"]
    if exp["valid"]:
        route = model.parse_evidence_route(path)
        assert route.canonical_query() == exp["canonical_query"], entry["id"]
    else:
        expected_exc = (
            model.EvidenceSecurityError
            if exp.get("security_error")
            else model.EvidenceContractError
        )
        with pytest.raises(expected_exc):
            model.parse_evidence_route(path)


@pytest.mark.parametrize("entry", STATE_CASES, ids=[entry["id"] for entry in STATE_CASES])
def test_source_attribution_boundary_state_cases(entry: dict[str, Any]) -> None:
    result = model.classify_boundary_state(**entry["input"])
    exp = entry["expected"]
    assert result["status"] == exp["status"], entry["id"]
    assert result["aria"]["aria_live"] == exp["politeness"], entry["id"]
    assert result["aria_busy"] is exp["aria_busy"], entry["id"]
    assert result["aria"]["aria_atomic"] is True, entry["id"]


@pytest.mark.parametrize(
    "control", CONTROLS, ids=[control["id"] for control in CONTROLS]
)
def test_source_attribution_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_evidence_route(_resolve_path(control["path"]))
        assert exc_info.value.code == control["expected_code"]

    elif category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_evidence_route(_resolve_path(control["path"]))
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, model.EvidenceSecurityError)

    elif category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        operation = control["operation"]
        if operation == "replace_payload":
            payload: Any = copy.deepcopy(control["payload"])
        elif operation == "patch":
            payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        elif operation == "add_many_sources":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["sources"] = {
                f"synthetic_source_{idx}": {
                    "source_kind": "fleet",
                    "source_type": "agent_inventory",
                    "status": "ok",
                    "refreshed_at": "2026-03-09T23:00:00Z",
                    "expected": True,
                }
                for idx in range(control["count"])
            }
        elif operation == "duplicate_first_claim":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["claims"].append(copy.deepcopy(payload["device"]["claims"][0]))
        else:
            raise AssertionError(f"Unsupported payload_validation operation: {operation!r}")

        with pytest.raises(expected_exc) as exc_info:
            model.build_source_evidence_panel(
                payload,
                path=_resolve_path("/devices/{selection_key}/evidence/source?panel=open"),
                current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
                now=CASES_DATA["now"],
            )
        if "expected_code" in control:
            assert getattr(exc_info.value, "code", None) == control["expected_code"]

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
            doc = _build_case(cases_by_id[case_id])
            assert doc["access"]["status"] == "denied"
            assert doc["content"]["state"] == "denied"
            assert doc["content"]["panel"] is None
            assert doc["content"]["fields"] == []
            assert doc["content"]["sources"] == []
            serialized = json.dumps(doc)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)

    elif category == "raw_redaction_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            if case["expected"]["access"] != "authorized":
                continue
            doc = _build_case(case)
            panel = doc["content"]["panel"]
            assert panel["raw_evidence_policy"]["raw_payload_returned"] is False
            assert panel["summary"]["raw_payload_returned"] is False
            assert not (_collect_keys(doc["content"]) & forbidden), case["id"]
            if panel["details"] is not None:
                for field_doc in panel["details"]["fields"]:
                    for claim in field_doc["claims"]:
                        ev = claim["evidence"]
                        assert ev["raw_returned"] is False, case["id"]
                        assert ev["raw_excerpt_hidden"] is True, case["id"]
                        if ev["tombstone"]["present"] or ev["expired"]:
                            assert ev["raw_ref_id"] is None, case["id"]
                            assert ev["inaccessible"] is True, case["id"]

    elif category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            doc = _build_case(case)
            assert doc["capabilities"] == {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "raw_export_allowed": False,
                "actions": [],
            }
            assert doc["collection_boundary"] == {
                "unit_records_collection": "user_data",
                "catalog_references_read_only": True,
                "raw_copied_to_catalog": False,
            }
            assert not (_collect_keys(doc) & forbidden), case["id"]

    else:
        raise AssertionError(f"Unexpected negative control category: {category!r}")


def test_tombstone_and_timestamp_lineage_details() -> None:
    cases_by_id = {case["id"]: case for case in CASES}

    raw_tomb_doc = _build_case(cases_by_id["inaccessible-retention-tombstone-raw"])
    raw_ev = _field(raw_tomb_doc, "cpu.cores")["claims"][0]["evidence"]
    assert raw_ev["disposition"] == "tombstoned"
    assert raw_ev["raw_ref_status"] == "tombstoned"
    assert raw_ev["raw_ref_id"] is None
    assert raw_ev["inaccessible"] is True
    assert raw_ev["lineage_preserved"] is True
    assert raw_ev["collector_version"] == "fleet-synthetic-1.0.0"
    assert raw_ev["schema_version"] == "1.0.0"
    assert raw_ev["payload_sha256"] == "sha256:synthetic-example-cpu-1"

    mixed_doc = _build_case(
        cases_by_id["inaccessible-retention-tombstone-mixed-with-active-source"]
    )
    mixed_claims = _field(mixed_doc, "cpu.cores")["claims"]
    assert [c["claim_id"] for c in mixed_claims] == ["c_cpu_1", "c_cpu_active_2"]
    assert mixed_claims[0]["evidence"]["raw_ref_id"] is None
    assert mixed_claims[0]["evidence"]["tombstone"]["present"] is True
    assert mixed_claims[1]["evidence"]["raw_ref_id"] == "ref_synthetic_cpu_active_2"
    assert mixed_claims[1]["evidence"]["tombstone"]["present"] is False

    tz_doc = _build_case(cases_by_id["unknown-observed-time-and-timezone"])
    null_ts = _field(tz_doc, "cpu.cores")["claims"][0]["timestamps"]
    assert null_ts["observed_at"] is None
    assert null_ts["observed_time_status"] == "unknown"
    assert null_ts["ingest_lag_seconds"] is None

    tz_ts = _field(tz_doc, "memory.bytes")["claims"][0]["timestamps"]
    assert tz_ts["observed_at"] == "2026-03-09T10:00:00Z"
    assert tz_ts["recorded_at"] == "2026-03-09T10:00:00Z"
    assert tz_ts["ingested_at"] == "2026-03-09T12:30:00Z"
    assert tz_ts["ingest_lag_seconds"] == 9000
    assert tz_ts["late_arrival"] is True


def test_multi_source_input_order_independence_and_base_immutability() -> None:
    cases_by_id = {case["id"]: case for case in CASES}
    multi = cases_by_id["multi-source-three-sources-and-filters"]
    payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), multi["patch"])
    path = _resolve_path(multi["path"])

    baseline = model.build_source_evidence_panel(
        payload,
        path=path,
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    shuffled = copy.deepcopy(payload)
    random.Random(1163).shuffle(shuffled["device"]["claims"])
    rebuilt = model.build_source_evidence_panel(
        shuffled,
        path=path,
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert rebuilt == baseline

    snapshot = copy.deepcopy(CASES_DATA["base"])
    for case in CASES:
        _build_case(case)
    assert CASES_DATA["base"] == snapshot
