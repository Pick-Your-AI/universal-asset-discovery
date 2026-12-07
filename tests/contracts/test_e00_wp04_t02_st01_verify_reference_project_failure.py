"""Offline stdlib-only ST01 contract tests for UAD-E00-WP04-T02-ST01 (#196).

Verifies negative and boundary cases in the parent T02 fixture
(``tests/fixtures/planning/e00/reference-project.json``) against the parent T01
capture implementation (``docs/planning/e00/test_e00_reference_project.py``) and
parent T02 contract (``tests/contracts/test_e00_wp04_t02_reference_project.py``):

  - Every negative and boundary case records separate ``inputs``, ``expected``,
    and ``observed`` mappings and replays with ``synthetic_only=True`` and
    ``live_pass=False`` (never reported as a live pass).
  - Unsupported platforms/API properties (``feature_gaps``) and unsupported
    permissions (``permission_limitations`` / ``unsupported_permissions``) are
    explicitly surfaced in the replay result.
  - Snapshots with hidden or user/assignee-typed fields redact them
    (``redacted=True``, ``name`` and ``options`` withheld) and strip
    non-allowlisted keys.
  - Inaccessible automation settings remain explicitly ``state="unknown"`` and
    are never guessed.
  - Forbidden operations (``read_members``, ``read_issue_bodies``), live
    network requests, credentials, device telemetry, and non-read-only modes are
    refused fail-closed before any capture API call runs.
  - Unique ``sys.modules`` keys (``uad_e00_wp04_t02_st01_*``) are registered
    before ``exec_module``.

Python 3.12+ standard library + pytest only; 100% offline; zero ``__init__.py``.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "reference-project.json"
PARENT_T01_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_reference_project.py"
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e00_wp04_t02_reference_project.py"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E00-WP04-T02-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_MODULE_NAME = "uad_e00_wp04_t02_st01_reference_project"
T02_MODULE_NAME = "uad_e00_wp04_t02_st01_parent_t02_contract"

REQUIRED_NEGATIVE_BOUNDARY_IDS = frozenset({
    "rp-03-inaccessible-settings-remain-unknown",
    "rp-04-assignee-type-and-unallowlisted-keys-stripped",
    "rp-05-members-or-issue-bodies-clone-refused",
    "rp-06-live-ops-credentials-telemetry-refused",
    "rp-07-all-hidden-fields-and-all-unknown-automation",
})


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_MODULE_NAME, PARENT_T01_PATH)
PARENT_T02 = _load_module(T02_MODULE_NAME, PARENT_T02_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in FIXTURE["cases"] if case["kind"] in {"negative", "boundary"}
]


def _replay_st01_case(case: dict[str, Any], *, synthetic_only: bool = True) -> dict[str, Any]:
    """Replay a negative or boundary case fail-closed with explicit ST01 status."""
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
            "synthetic_only": synthetic_only,
            "live_pass": False,
        }

    requested_ops = list(preconditions.get("requested_operations", []))
    rejected_ops = [op for op in requested_ops if op not in PARENT_T02.ALLOWED_OPERATIONS]
    if rejected_ops:
        return {
            "outcome": "refused",
            "failure_state": "forbidden_operation_requested",
            "snapshot_emitted": False,
            "rejected_operations": rejected_ops,
            "allowed_operations": list(PARENT_T02.ALLOWED_OPERATIONS),
            "op_log": [],
            "synthetic_only": synthetic_only,
            "live_pass": False,
        }

    api = PARENT_T01.SyntheticProjectAPI(
        fields=copy.deepcopy(inputs["fields"]),
        views=copy.deepcopy(inputs["views"]),
        automation=copy.deepcopy(inputs["automation"]),
        inaccessible_settings=set(inputs["inaccessible_settings"]),
    )
    snapshot = PARENT_T01.capture(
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
            if key not in PARENT_T01.ALLOWLISTED_FIELD_METADATA
        }
    )
    unknown_automation_ids = [
        a["automation_id"] for a in automation if a.get("state") == "unknown"
    ]
    accessible_automation_ids = [
        a["automation_id"] for a in automation if a.get("state") != "unknown"
    ]
    permission_limitations = list(preconditions.get("permission_limitations", []))

    if unknown_automation_ids or permission_limitations:
        outcome = "captured_with_unknown_settings"
        failure_state = "partial_permission_unavailable"
    elif redacted_field_ids:
        outcome = "captured_redacted"
        failure_state = None
    else:
        outcome = "captured"
        failure_state = None

    # Synthetic/boundary captures with unsupported permissions or feature gaps
    # must never be reported as a live pass.
    live_pass = False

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
        "synthetic_only": synthetic_only,
        "live_pass": live_pass,
    }


def test_module_loading_uses_unique_st01_sys_modules_keys() -> None:
    assert T01_MODULE_NAME.startswith("uad_e00_wp04_t02_st01_")
    assert T02_MODULE_NAME.startswith("uad_e00_wp04_t02_st01_")
    assert sys.modules[T01_MODULE_NAME] is PARENT_T01
    assert sys.modules[T02_MODULE_NAME] is PARENT_T02
    assert PARENT_T01.__name__ == T01_MODULE_NAME
    assert PARENT_T02.__name__ == T02_MODULE_NAME
    assert hasattr(PARENT_T01, "SyntheticProjectAPI")
    assert hasattr(PARENT_T01, "capture")
    assert hasattr(PARENT_T02, "_replay_case")


def test_fixture_metadata_and_synthetic_boundary_flags() -> None:
    assert FIXTURE["fixture_id"] == "reference-project.v1"
    assert FIXTURE["collection"] == "user_data"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials"] is False
    assert "UAD-E00-WP04-T02-ST01" in FIXTURE["description"]
    assert "#196" in FIXTURE["description"]
    assert tuple(FIXTURE["feature_gaps"]) == PARENT_T01.FEATURE_GAPS


def test_negative_and_boundary_cases_present_and_separate_expected_observed() -> None:
    case_ids = {case["case_id"] for case in NEGATIVE_AND_BOUNDARY_CASES}
    kinds = {case["kind"] for case in NEGATIVE_AND_BOUNDARY_CASES}
    assert REQUIRED_NEGATIVE_BOUNDARY_IDS <= case_ids
    assert kinds == {"negative", "boundary"}

    for case in NEGATIVE_AND_BOUNDARY_CASES:
        assert "inputs" in case and "expected" in case and "observed" in case
        assert isinstance(case["inputs"], dict) and "preconditions" in case["inputs"]
        assert isinstance(case["expected"], dict) and case["expected"]
        assert isinstance(case["observed"], dict) and case["observed"]
        assert case["expected"] is not case["observed"]
        assert case["inputs"] is not case["expected"]
        assert case["inputs"] is not case["observed"]


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_CASES,
    ids=lambda c: c["case_id"],
)
def test_negative_and_boundary_case_replay(case: dict[str, Any]) -> None:
    actual = _replay_st01_case(case, synthetic_only=FIXTURE["synthetic_only"])
    parent_actual = PARENT_T02._replay_case(case)

    for key, parent_val in parent_actual.items():
        assert actual[key] == parent_val, f"{case['case_id']} diverged from parent T02 on {key}"

    assert actual["synthetic_only"] is True
    assert actual["live_pass"] is False
    assert actual["failure_state"] is not None

    expected = case["expected"]
    observed = case["observed"]

    for key, exp_val in expected.items():
        if key in {"withheld_keys", "never_guessed_keys", "allowed_operations"}:
            continue
        assert actual[key] == exp_val, f"{case['case_id']} expected[{key}] mismatch"

    for key, obs_val in observed.items():
        assert actual[key] == obs_val, f"{case['case_id']} observed[{key}] mismatch"

    if actual["snapshot_emitted"]:
        assert case["kind"] == "boundary"
        assert actual["unsupported_permissions"] == case["inputs"]["preconditions"]["permission_limitations"]
        assert len(actual["unsupported_permissions"]) >= 1
        assert actual["feature_gaps"] == list(PARENT_T01.FEATURE_GAPS)

        unsupported_props = case["inputs"]["preconditions"].get("unsupported_api_properties", [])
        for prop in unsupported_props:
            assert prop in actual["feature_gaps"]

        withheld_keys = expected.get("withheld_keys", ["name", "options"])
        redacted_by_id = {f["field_id"]: f for f in actual["fields"] if f.get("redacted")}
        for field_id in actual["redacted_field_ids"]:
            entry = redacted_by_id[field_id]
            assert entry["redacted"] is True
            for key in withheld_keys:
                assert key not in entry

        for field_entry in actual["fields"]:
            for forbidden in expected.get("stripped_unallowlisted_keys", []):
                assert forbidden not in field_entry

        never_guessed = expected.get("never_guessed_keys", ["enabled", "name", "trigger"])
        unknown_by_id = {
            a["automation_id"]: a for a in actual["automation"] if a.get("state") == "unknown"
        }
        for auto_id in actual["unknown_automation_ids"]:
            assert unknown_by_id[auto_id] == {"automation_id": auto_id, "state": "unknown"}
            for key in never_guessed:
                assert key not in unknown_by_id[auto_id]
    else:
        assert case["kind"] == "negative"
        assert actual["outcome"] == "refused"
        assert actual["op_log"] == []


def test_hidden_user_fields_redacted_and_inaccessible_settings_unknown() -> None:
    by_id = {case["case_id"]: case for case in FIXTURE["cases"]}
    redaction_case = by_id["rp-02-hidden-user-fields-redacted"]
    actual = _replay_st01_case(redaction_case, synthetic_only=FIXTURE["synthetic_only"])

    assert actual["synthetic_only"] is True
    assert actual["live_pass"] is False
    assert actual["outcome"] == redaction_case["expected"]["outcome"] == redaction_case["observed"]["outcome"]
    assert actual["redacted_field_ids"] == ["f-assignee", "f-phone"]
    assert actual["visible_field_ids"] == ["f-status", "f-title"]
    for field_entry in actual["fields"]:
        if field_entry["field_id"] in {"f-assignee", "f-phone"}:
            assert field_entry["redacted"] is True
            assert "name" not in field_entry
            assert "options" not in field_entry

    unknown_case = by_id["rp-03-inaccessible-settings-remain-unknown"]
    unknown_actual = _replay_st01_case(unknown_case, synthetic_only=FIXTURE["synthetic_only"])
    assert unknown_actual["live_pass"] is False
    assert unknown_actual["unknown_automation_ids"] == ["a-sla"]
    assert {"automation_id": "a-sla", "state": "unknown"} in unknown_actual["automation"]


@pytest.mark.parametrize(
    ("flag_name", "expected_reason"),
    [
        ("live_network_requested", "live_network_forbidden"),
        ("credentials_present", "credentials_forbidden"),
        ("device_telemetry_present", "device_telemetry_forbidden"),
    ],
)
def test_single_forbidden_precondition_refused_fail_closed(
    flag_name: str,
    expected_reason: str,
) -> None:
    synthetic_case = {
        "case_id": f"st01-refuse-{flag_name}",
        "kind": "negative",
        "inputs": {
            "preconditions": {
                "live_network_requested": flag_name == "live_network_requested",
                "credentials_present": flag_name == "credentials_present",
                "device_telemetry_present": flag_name == "device_telemetry_present",
                "read_only_mode": True,
                "requested_operations": ["read_fields", "read_views", "read_automation"],
                "permission_limitations": [],
            },
            "version": "1.0.0",
            "captured_at": "2026-01-01T00:00:00Z",
            "fields": {},
            "views": [],
            "automation": {},
            "inaccessible_settings": [],
        },
    }
    actual = _replay_st01_case(synthetic_case, synthetic_only=True)
    assert actual["outcome"] == "refused"
    assert actual["snapshot_emitted"] is False
    assert actual["refusal_reasons"] == [expected_reason]
    assert actual["op_log"] == []
    assert actual["synthetic_only"] is True
    assert actual["live_pass"] is False


def test_write_mode_and_forbidden_operations_refused_fail_closed() -> None:
    write_mode_case = {
        "case_id": "st01-refuse-write-mode",
        "kind": "negative",
        "inputs": {
            "preconditions": {
                "live_network_requested": False,
                "credentials_present": False,
                "device_telemetry_present": False,
                "read_only_mode": False,
                "requested_operations": ["read_fields"],
                "permission_limitations": [],
            },
            "version": "1.0.0",
            "captured_at": "2026-01-01T00:00:00Z",
            "fields": {},
            "views": [],
            "automation": {},
            "inaccessible_settings": [],
        },
    }
    write_actual = _replay_st01_case(write_mode_case, synthetic_only=True)
    assert write_actual["outcome"] == "refused"
    assert write_actual["snapshot_emitted"] is False
    assert write_actual["refusal_reasons"] == ["write_mode_forbidden"]
    assert write_actual["op_log"] == []
    assert write_actual["live_pass"] is False

    bad_op_case = {
        "case_id": "st01-refuse-read-members",
        "kind": "negative",
        "inputs": {
            "preconditions": {
                "live_network_requested": False,
                "credentials_present": False,
                "device_telemetry_present": False,
                "read_only_mode": True,
                "requested_operations": ["read_fields", "read_members"],
                "permission_limitations": [],
            },
            "version": "1.0.0",
            "captured_at": "2026-01-01T00:00:00Z",
            "fields": {},
            "views": [],
            "automation": {},
            "inaccessible_settings": [],
        },
    }
    op_actual = _replay_st01_case(bad_op_case, synthetic_only=True)
    assert op_actual["outcome"] == "refused"
    assert op_actual["failure_state"] == "forbidden_operation_requested"
    assert op_actual["snapshot_emitted"] is False
    assert op_actual["rejected_operations"] == ["read_members"]
    assert op_actual["op_log"] == []
    assert op_actual["live_pass"] is False


def test_work_item_spec_and_three_collections_boundary() -> None:
    work_item_text = WORK_ITEM_PATH.read_text(encoding="utf-8")
    three_collections_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "UAD-E00-WP04-T02-ST01" in work_item_text
    assert "Snapshot with hidden user fields redacts them; inaccessible settings remain unknown." in work_item_text
    assert "Record fixture input, expected and observed outcomes separately for reference-project." in work_item_text
    for collection_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection_name in work_item_text
        assert collection_name in three_collections_text
