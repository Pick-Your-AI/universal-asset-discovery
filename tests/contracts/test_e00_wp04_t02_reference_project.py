"""Offline contract tests for UAD-E00-WP04-T02 (#157) and ST01 (#196).

Validates tests/fixtures/planning/e00/reference-project.json and the parent
T01 contract module (docs/planning/e00/test_e00_reference_project.py):
  - Baseline T01 fixture keys and behaviors remain intact.
  - Every case records inputs, expected, and observed outcomes separately.
  - Hidden/user/assignee fields are redacted (redacted=True, name/options withheld).
  - Non-allowlisted keys (e.g. member_handle, issue_body_preview) are stripped.
  - Inaccessible settings remain explicitly state="unknown" and never guessed.
  - Unsupported API properties appear in feature_gaps and unsupported permissions
    are explicitly reported rather than treated as a live pass.
  - Requests for members/issue bodies, live network, credentials, or device
    telemetry are refused fail-closed before any API read occurs.
  - Synthetic-only fixture hygiene (zero secrets, zero real PII/serials).

Python stdlib-only (>= 3.12) + pytest, 100% offline, no network calls.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "reference-project.json"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_reference_project.py"
REFERENCE_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "reference-project.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ALLOWED_OPERATIONS = ("read_fields", "read_views", "read_automation")
ALLOWED_CASE_KINDS = frozenset({"positive", "negative", "boundary"})
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_parent_module() -> Any:
    """Load parent T01 module with sys.modules registered before exec_module."""
    module_name = "e00_wp04_t01_reference_project"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent contract module: {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay a single fixture case fail-closed against the parent capture contract."""
    inputs = case["inputs"]
    preconditions = inputs["preconditions"]

    refusal_reasons: list[str] = []
    if preconditions.get("live_network_requested"):
        refusal_reasons.append("live_network_forbidden")
    if preconditions.get("credentials_present"):
        refusal_reasons.append("credentials_forbidden")
    if preconditions.get("device_telemetry_present"):
        refusal_reasons.append("device_telemetry_forbidden")
    if not preconditions.get("read_only_mode", False):
        refusal_reasons.append("write_mode_forbidden")

    if refusal_reasons:
        return {
            "outcome": "refused",
            "failure_state": "live_operations_credentials_and_telemetry_forbidden",
            "snapshot_emitted": False,
            "refusal_reasons": refusal_reasons,
            "op_log": [],
        }

    requested_ops = list(preconditions.get("requested_operations", []))
    rejected_ops = [op for op in requested_ops if op not in ALLOWED_OPERATIONS]
    if rejected_ops:
        return {
            "outcome": "refused",
            "failure_state": "forbidden_operation_requested",
            "snapshot_emitted": False,
            "rejected_operations": rejected_ops,
            "allowed_operations": list(ALLOWED_OPERATIONS),
            "op_log": [],
        }

    api = PARENT.SyntheticProjectAPI(
        fields=copy.deepcopy(inputs["fields"]),
        views=copy.deepcopy(inputs["views"]),
        automation=copy.deepcopy(inputs["automation"]),
        inaccessible_settings=set(inputs["inaccessible_settings"]),
    )
    snapshot = PARENT.capture(
        api,
        version=inputs["version"],
        captured_at=inputs["captured_at"],
    )

    fields = [dict(entry) for entry in snapshot.fields]
    views = [dict(entry) for entry in snapshot.views]
    automation = [dict(entry) for entry in snapshot.automation]

    redacted_field_ids = [f["field_id"] for f in fields if f.get("redacted") is True]
    visible_field_ids = [f["field_id"] for f in fields if not f.get("redacted")]
    stripped_unallowlisted_keys = sorted(
        {
            key
            for field_id, meta in inputs["fields"].items()
            if field_id in visible_field_ids
            for key in meta
            if key not in PARENT.ALLOWLISTED_FIELD_METADATA
        }
    )
    unknown_automation_ids = [
        a["automation_id"] for a in automation if a.get("state") == "unknown"
    ]
    accessible_automation_ids = [
        a["automation_id"] for a in automation if a.get("state") != "unknown"
    ]
    permission_limitations = list(preconditions.get("permission_limitations", []))

    if unknown_automation_ids:
        outcome = "captured_with_unknown_settings"
        failure_state = "partial_permission_unavailable"
    elif redacted_field_ids:
        outcome = "captured_redacted"
        failure_state = None
    else:
        outcome = "captured"
        failure_state = None

    return {
        "outcome": outcome,
        "failure_state": failure_state,
        "snapshot_emitted": True,
        "version": snapshot.version,
        "captured_at": snapshot.captured_at,
        "fields": fields,
        "views": views,
        "automation": automation,
        "redacted_field_ids": redacted_field_ids,
        "visible_field_ids": visible_field_ids,
        "stripped_unallowlisted_keys": stripped_unallowlisted_keys,
        "unknown_automation_ids": unknown_automation_ids,
        "accessible_automation_ids": accessible_automation_ids,
        "unsupported_permissions": permission_limitations,
        "feature_gaps": list(snapshot.feature_gaps),
        "views_count": len(views),
        "op_log": list(api.op_log),
    }


def test_baseline_t01_keys_preserved_and_replay_passes() -> None:
    fixture = _load_fixture()
    for required_key in (
        "contract_version",
        "fields",
        "views",
        "automation",
        "inaccessible_settings",
        "feature_gaps",
    ):
        assert required_key in fixture, f"Missing baseline T01 key: {required_key}"

    assert fixture["contract_version"] == "1.0.0"
    assert set(fixture["fields"]) == {"f-status", "f-title", "f-assignee", "f-phone"}
    assert [v["view_id"] for v in fixture["views"]] == ["v-board", "v-table"]
    assert set(fixture["automation"]) == {"a-auto-close", "a-sla"}
    assert fixture["inaccessible_settings"] == ["a-sla"]
    assert tuple(fixture["feature_gaps"]) == PARENT.FEATURE_GAPS

    # Re-run all T01 contract checks directly via the loaded parent module.
    PARENT.test_hidden_user_fields_are_redacted()
    PARENT.test_inaccessible_settings_stay_unknown()
    PARENT.test_never_reads_members_or_issue_bodies()
    PARENT.test_feature_gap_list_records_unsupported_properties()
    PARENT.test_snapshot_is_versioned()


def test_fixture_metadata_and_synthetic_hygiene() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "reference-project.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["issue"] == 157
    assert fixture["work_item"] == "UAD-E00-WP04-T02"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_live_operations"] is False
    assert fixture["contains_credentials"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, f"Forbidden secret pattern in fixture: {pattern.pattern}"


def test_cases_record_inputs_expected_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) >= 6

    seen_ids: set[str] = set()
    kinds_present: set[str] = set()
    for case in cases:
        case_id = case["case_id"]
        assert case_id not in seen_ids, f"Duplicate case_id: {case_id}"
        seen_ids.add(case_id)

        assert case["kind"] in ALLOWED_CASE_KINDS
        kinds_present.add(case["kind"])
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["inputs"], dict) and "preconditions" in case["inputs"]
        assert isinstance(case["expected"], dict) and case["expected"]
        assert isinstance(case["observed"], dict) and case["observed"]
        assert case["expected"] is not case["observed"]

    assert kinds_present == ALLOWED_CASE_KINDS


@pytest.mark.parametrize(
    "case",
    _load_fixture()["cases"],
    ids=lambda c: c["case_id"],
)
def test_fixture_case_replays_expected_and_observed(case: dict[str, Any]) -> None:
    actual = _replay_case(case)
    expected = case["expected"]
    observed = case["observed"]

    for key, exp_val in expected.items():
        if key in {"withheld_keys", "never_guessed_keys", "allowed_operations"}:
            continue
        assert actual[key] == exp_val, f"{case['case_id']} expected[{key}] mismatch"

    for key, obs_val in observed.items():
        assert actual[key] == obs_val, f"{case['case_id']} observed[{key}] mismatch"

    if actual["snapshot_emitted"]:
        for op in actual["op_log"]:
            assert op in ALLOWED_OPERATIONS
            assert "member" not in op and "issue" not in op

        withheld_keys = expected.get("withheld_keys", ["name", "options"])
        redacted_by_id = {f["field_id"]: f for f in actual["fields"] if f.get("redacted")}
        for field_id in actual["redacted_field_ids"]:
            entry = redacted_by_id[field_id]
            assert entry["redacted"] is True
            for k in withheld_keys:
                assert k not in entry, f"{field_id} leaked withheld key {k}"

        stripped_keys = expected.get("stripped_unallowlisted_keys", [])
        for field_entry in actual["fields"]:
            for forbidden in stripped_keys:
                assert forbidden not in field_entry, f"Unallowlisted key leaked: {forbidden}"

        never_guessed = expected.get("never_guessed_keys", ["enabled", "name", "trigger"])
        unknown_by_id = {
            a["automation_id"]: a for a in actual["automation"] if a.get("state") == "unknown"
        }
        for auto_id in actual["unknown_automation_ids"]:
            assert unknown_by_id[auto_id] == {"automation_id": auto_id, "state": "unknown"}
            for k in never_guessed:
                assert k not in unknown_by_id[auto_id]
    else:
        assert actual["op_log"] == []
        assert actual["outcome"] == "refused"
        assert actual["failure_state"] is not None


def test_tamper_checks_redaction_and_unknown_invariants() -> None:
    # Hidden visibility or user/assignee type always redacts even if options exist.
    api = PARENT.SyntheticProjectAPI(
        fields={
            "f-custom-user": {
                "name": "Custom Owner",
                "type": "assignee",
                "options": ["synthetic-user-1"],
                "visibility": "visible",
            },
            "f-secret-note": {
                "name": "Hidden Note",
                "type": "text",
                "options": ["synthetic-hidden-opt"],
                "visibility": "hidden",
            },
        },
        views=[],
        automation={"a-locked": {"name": "Locked Rule", "enabled": True, "trigger": "manual"}},
        inaccessible_settings={"a-locked"},
    )
    snap = PARENT.capture(api)
    fields_by_id = {f["field_id"]: f for f in snap.fields}
    for fid in ("f-custom-user", "f-secret-note"):
        assert fields_by_id[fid]["redacted"] is True
        assert "name" not in fields_by_id[fid]
        assert "options" not in fields_by_id[fid]

    auto_by_id = {a["automation_id"]: a for a in snap.automation}
    assert auto_by_id["a-locked"] == {"automation_id": "a-locked", "state": "unknown"}


def test_docs_and_three_collections_alignment() -> None:
    ref_doc = REFERENCE_DOC_PATH.read_text(encoding="utf-8")
    three_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")

    assert "Never clone members or issue bodies" in ref_doc
    assert "Inaccessible" in ref_doc or "inaccessible" in ref_doc
    assert 'state: "unknown"' in ref_doc
    assert "user_data" in three_doc
    assert "hardware_catalog" in three_doc
    assert "software_catalog" in three_doc
