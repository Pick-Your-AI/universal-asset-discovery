"""Offline contract tests for UAD-E13-WP15-T01-ST01 (#1027).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/history/as-of/`` against the parent T01 module
(``services/api/history/as-of/history_as_of.py``), covering same observation
time ingested late, timezone boundaries, UTC range semantics, tenancy
isolation, and invariant-removal negative controls.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import boundaries, request_context  # noqa: E402

MODULE_PATH = ROOT / "services" / "api" / "history" / "as-of" / "history_as_of.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "history" / "as-of"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-15-history-as-of.md"


def _load_history_module(source: str | None = None, name: str = "history_as_of_st01_1027"):
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


ha = _load_history_module()
CASES_DATA = ha.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CASES_BY_NAME = {c["name"]: c for c in CASES}
CONTROLS = CONTROLS_DATA["controls"]
CONTROLS_BY_ID = {c["control_id"]: c for c in CONTROLS}


def _run_request(req: dict, label: str, module=ha, fixture: dict = CASES_DATA):
    plane_raw = req.get("plane", "private_user_device")
    plane = request_context.Plane(plane_raw)
    context = request_context.RequestContext(
        request_id=f"synthetic-req-{label}"[:120],
        plane=plane,
        tenant_id=req.get("tenant_id"),
    )
    reader = module.reader_from_fixture(fixture)
    common = {
        "context": context,
        "principal_kind": boundaries.PrincipalKind(req["principal_kind"]),
        "scopes": set(req["scopes"]),
        "principal_tenant_id": req.get("principal_tenant_id"),
        "device_id": req["device_id"],
    }
    if req["op"] == "as_of":
        return reader.as_of(
            **common,
            valid_at=req["valid_at"],
            known_at=req.get("known_at"),
            attribute=req.get("attribute"),
        )
    if req["op"] == "window":
        return reader.observed_window(
            **common,
            start=req["start"],
            end=req["end"],
            known_at=req.get("known_at"),
        )
    raise AssertionError(f"Unsupported op: {req['op']!r}")


def _extract_outcome(response) -> dict:
    doc = response.document
    if response.http_status != 200:
        out = {"status": response.http_status, "code": doc["code"]}
        reason = doc.get("details", {}).get("reason")
        if reason:
            out["reason"] = reason
        return out

    if "attributes" in doc:
        attributes = {}
        for entry in doc["attributes"]:
            current = entry["current"] or {"history_id": None, "late": None}
            got = {
                "history_id": current["history_id"],
                "late": current["late"],
                "changed_since_valid_at": entry["changed_since_valid_at"],
                "same_instant_disagreement": [
                    e["history_id"] for e in entry["same_instant_disagreement"]
                ],
            }
            if entry["changed_since_valid_at"]:
                got["known_at_valid_at"] = (
                    entry["known_at_valid_at"]["history_id"]
                    if entry["known_at_valid_at"] is not None
                    else None
                )
                got["changed_by"] = [e["history_id"] for e in entry["changed_by"]]
            attributes[entry["attribute"]] = got
        return {
            "status": 200,
            "valid_at": doc["valid_at"],
            "known_at": doc["known_at"],
            "known_at_defaulted": doc["known_at_defaulted"],
            "attributes": attributes,
            "later_evidence": [e["history_id"] for e in doc["later_evidence"]],
            "unknown_observed_time": doc["unknown_observed_time"],
        }

    return {
        "status": 200,
        "window": [doc["window"]["start"], doc["window"]["end"]],
        "known_at": doc["known_at"],
        "known_at_defaulted": doc["known_at_defaulted"],
        "items": [
            [
                item["history_id"],
                item["late_for_window"],
                item["is_current"],
                item["superseded_by"]["history_id"] if item["superseded_by"] else None,
            ]
            for item in doc["items"]
        ],
    }


def test_fixture_layout_synthetic_markers_and_coverage() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1027
        assert payload["work_item"] == "UAD-E13-WP15-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E13-WP15-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len(CASES_BY_NAME) == len(CASES)
    assert len(CONTROLS_BY_ID) == len(CONTROLS)
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    required_case_categories = {
        "same_observation_time",
        "timezone_boundary",
        "utc_range",
        "late_ingestion",
        "tenancy_isolation",
    }
    assert required_case_categories <= {case["category"] for case in CASES}
    assert {"timezone_boundary", "utc_range", "tenancy_isolation", "same_observation_time", "late_ingestion"} <= {
        ctrl["category"] for ctrl in CONTROLS
    }
    assert ha.CONTRACT_VERSION == CASES_DATA["contract_version"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_historical_query_fixture_cases(case: dict) -> None:
    response = _run_request(case["request"], case["name"])
    assert _extract_outcome(response) == case["expected"], case["name"]
    doc = response.document
    assert doc["contract_version"] == CASES_DATA["contract_version"]
    assert doc["device_id"] == case["request"]["device_id"]


def test_default_known_at_is_invariant_to_later_ingestion() -> None:
    case = CASES_BY_NAME["asof-default-known-at-is-valid-at"]
    valid = ha.parse_instant(case["request"]["valid_at"], "valid_at")
    early_only = copy.deepcopy(CASES_DATA)
    early_only["history"] = [
        row
        for row in early_only["history"]
        if ha.parse_instant(row["ingested_at"], "ingested_at") <= valid
    ]
    full_doc = _run_request(case["request"], f"{case['name']}-full").document
    early_doc = _run_request(case["request"], f"{case['name']}-early", fixture=early_only).document
    assert full_doc["attributes"] == early_doc["attributes"]
    assert full_doc["later_evidence"]
    assert early_doc["later_evidence"] == []


def test_all_returned_timestamps_are_utc_z_and_changes_carry_evidence() -> None:
    for case in CASES:
        response = _run_request(case["request"], f"ts-{case['name']}")
        assert response.http_status == 200
        doc = response.document
        assert doc["known_at"].endswith("Z")
        if "valid_at" in doc:
            assert doc["valid_at"].endswith("Z")
        if "window" in doc:
            assert doc["window"]["start"].endswith("Z")
            assert doc["window"]["end"].endswith("Z")
            assert doc["count"] == len(doc["items"])
            assert doc["truncated"] is False

        evidence_items = []
        for entry in doc.get("attributes", []):
            if entry["current"] is not None:
                evidence_items.append(entry["current"])
            if entry.get("known_at_valid_at") is not None:
                evidence_items.append(entry["known_at_valid_at"])
            evidence_items.extend(entry.get("changed_by", []))
            evidence_items.extend(entry["same_instant_disagreement"])
            if entry["changed_since_valid_at"]:
                assert "known_at_valid_at" in entry
                assert entry["changed_by"]
                assert all(
                    ev["ingested_at"] > doc["valid_at"] for ev in entry["changed_by"]
                )
        evidence_items.extend(doc.get("later_evidence", []))
        for item in doc.get("items", []):
            evidence_items.append(item)
            if item["superseded_by"] is not None:
                evidence_items.append(item["superseded_by"])
        for ev in evidence_items:
            assert ev["observed_at"].endswith("Z")
            assert ev["ingested_at"].endswith("Z")


def test_unknown_observed_time_never_placed_in_history_and_rows_immutable() -> None:
    before = json.dumps(CASES_DATA["history"], sort_keys=True)
    resp = _run_request(
        CASES_BY_NAME["asof-known-now-shows-late-evidence-and-change"]["request"],
        "unknown-check",
    )
    assert resp.http_status == 200
    assert all(
        (entry["current"] or {}).get("history_id") != "sh5"
        for entry in resp.document["attributes"]
    )
    assert resp.document["unknown_observed_time"] == 1
    assert json.dumps(CASES_DATA["history"], sort_keys=True) == before

    reader = ha.reader_from_fixture(CASES_DATA)
    with pytest.raises(FrozenInstanceError):
        reader.records[0].value = "mutated"


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_historical_query_negative_controls(control: dict) -> None:
    kind = control["kind"]

    if kind == "request_refusal":
        response = _run_request(control["request"], control["control_id"])
        assert _extract_outcome(response) == control["expected"], control["control_id"]
        assert response.headers["Content-Type"] == "application/problem+json"
        assert response.document["request_id"].startswith("synthetic-req-")

    elif kind == "indistinguishable_404":
        foreign_resp = _run_request(control["foreign_request"], "shared-404-id")
        unknown_resp = _run_request(control["unknown_request"], "shared-404-id")
        assert _extract_outcome(foreign_resp) == control["expected"]
        assert _extract_outcome(unknown_resp) == control["expected"]
        assert foreign_resp.document == unknown_resp.document

    elif kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_history_module(
            source.replace(old_snippet, new_snippet),
            name=f"history_as_of_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        if "target_case" in control:
            target = CASES_BY_NAME[control["target_case"]]
            req, expected = target["request"], target["expected"]
            got = _extract_outcome(_run_request(req, control["control_id"], module=mutant))
        else:
            target = CONTROLS_BY_ID[control["target_control"]]
            if target["kind"] == "indistinguishable_404":
                got = _extract_outcome(
                    _run_request(target["foreign_request"], control["control_id"], module=mutant)
                )
                expected = target["expected"]
            else:
                req, expected = target["request"], target["expected"]
                try:
                    got = _extract_outcome(
                        _run_request(req, control["control_id"], module=mutant)
                    )
                except (ValueError, OverflowError) as exc:
                    got = {"crash": type(exc).__name__}
        assert got != expected, control["control_id"]

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
