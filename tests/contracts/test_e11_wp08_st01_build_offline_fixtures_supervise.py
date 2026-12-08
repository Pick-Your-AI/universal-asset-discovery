"""Contract tests for UAD-E11-WP08-T01-ST01 (#801): offline Apple supervised fixtures.

Stdlib-only (plus pytest runner); 100% offline with synthetic data only.
Exercises every scenario and negative control in
``tests/fixtures/uad/e11/apple/supervised/`` against the parent collector at
``collectors/apple/supervised/``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SUP_DIR = ROOT / "collectors" / "apple" / "supervised"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "supervised"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "uad_e11_wp08_st01_supervised_policy", SUP_DIR / "e11_wp08_supervised_policy.py"
)
sup = _load_module(
    "uad_e11_wp08_st01_apple_supervised", SUP_DIR / "e11_wp08_apple_supervised.py"
)


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


_FIXTURE_DOC = _load_json(FIXTURES_PATH)
_NEGATIVE_CONTROLS = _load_json(NEGATIVE_CONTROLS_PATH)
_REVOCATION_CASES = [c for c in _FIXTURE_DOC["cases"] if "revocation_step" in c]


def _perm(
    case: dict[str, Any],
    base_perm: dict[str, Any] | None = None,
) -> Any:
    merged = {**(base_perm or _FIXTURE_DOC["base_permission"]), **case["permission"]}
    return sup.PermissionRecord(**merged)


def _query(
    case: dict[str, Any],
    base_query: dict[str, Any] | None = None,
) -> Any:
    merged = {**(base_query or _FIXTURE_DOC["base_query"]), **case["query"]}
    return sup.QueryContext(**merged)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["apple_supervised"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [tag for tag in case["tags"] if tag != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_fixtures_bundle_is_synthetic_pinned_and_complete(offline_guard: None) -> None:
    fixture = sup.load_fixture(FIXTURES_PATH)
    assert fixture["synthetic"] is True
    assert _NEGATIVE_CONTROLS["synthetic"] is True
    assert _NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False

    meta = fixture["apple_supervised"]
    assert meta["documentation_root"] == policy.APPLE_MDM_DOCUMENTATION_ROOT
    assert meta["supervision_guide"] == policy.SUPERVISION_DEPLOYMENT_GUIDE
    assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
    assert set(meta["project_platforms"]) == policy.PROJECT_PLATFORMS
    assert meta["platform_matrix_status"] == "not-yet-verified"

    commands = {
        {**fixture["base_query"], **case["query"]}["command"]
        for case in fixture["cases"]
    }
    assert set(policy.INVENTORY_COMMANDS) <= commands

    all_tags = {tag for case in fixture["cases"] for tag in case["tags"]}
    assert sup.REQUIRED_TAGS <= all_tags
    assert {
        "byod",
        "device_unsupervised",
        "contradiction",
        "expired",
        "denied",
        "unsupported",
        "redacted",
        "deferred",
        "partial",
        "malformed",
    } <= all_tags

    # Verify synthetic hygiene across serialized fixtures: locally administered MACs,
    # .example.invalid hostnames, and placeholder serials/UDIDs.
    raw_text = FIXTURES_PATH.read_text(encoding="utf-8")
    macs = re.findall(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", raw_text)
    assert macs, "expected synthetic locally administered MAC addresses"
    assert all(mac.startswith("02:00:00:") for mac in macs), macs
    assert ".example.invalid" in raw_text


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_expected_contract(
    case: dict[str, Any], offline_guard: None
) -> None:
    fixture = sup.load_fixture(FIXTURES_PATH)
    perm = _perm(case, fixture["base_permission"])
    query = _query(case, fixture["base_query"])
    record = sup.evaluate_supervised_response(perm, query, case["response"])
    expected = case["expected"]

    assert record.status == expected["status"]
    assert (
        record.qualification.supervised_fields_allowed
        is expected["supervised_fields_allowed"]
    )
    assert list(record.qualification.selected_fields) == expected["selected_fields"]
    assert (
        list(record.qualification.excluded_supervised_fields)
        == expected["excluded_supervised_fields"]
    )
    assert (
        dict(record.qualification.unsupported_for_os_fields)
        == expected["unsupported_for_os_fields"]
    )
    assert list(record.partial_reasons) == expected["partial_reasons"]
    assert list(record.retained_payload_fields) == expected["retained_payload_fields"]
    assert list(record.redacted_fields) == expected["redacted_fields"]
    assert list(record.user_data_fields) == expected["user_data_fields"]

    dumped = record.to_dict()
    assert dumped["source"] == sup.SOURCE
    assert dumped["collection"] == "user_data"
    assert dumped["platform_matrix_status"] == "not-yet-verified"
    assert dumped["zero_device_control_commands"] is True
    assert dumped["passive_discovery_only"] is True
    assert dumped["compute_opt_in_granted"] is False
    assert dumped["source_record_id"].startswith(
        f"apple-supervised:{query.command}:"
    )
    assert (
        record.source_record_id
        == sup.evaluate_supervised_response(perm, query, case["response"]).source_record_id
    )

    if record.status in {"denied", "unsupported", "deferred", "malformed"}:
        assert record.device_information == {}
        assert record.installed_applications == ()
        assert record.security_info == {}
    if record.status in {"denied", "unsupported"}:
        assert record.enrollment_identifiers == {}


@pytest.mark.parametrize(
    "case",
    _REVOCATION_CASES,
    ids=[case["id"] for case in _REVOCATION_CASES],
)
def test_revocation_transition_terminates_supervised_fields(
    case: dict[str, Any], offline_guard: None
) -> None:
    step = case["revocation_step"]
    active_perm = sup.PermissionRecord(
        **{
            **_FIXTURE_DOC["base_permission"],
            **case["permission"],
            **step["prior_active_permission"],
        }
    )
    query = _query(case)
    response = case["response"]

    before = sup.evaluate_supervised_response(active_perm, query, response)
    assert before.status == "complete"
    assert before.qualification.supervised_fields_allowed is True

    revoked_perm = sup.revoke_permission(
        active_perm,
        revoked_at=step["revoked_at"],
        reason=step["reason"],
    )
    assert revoked_perm == _perm(case)

    after = sup.evaluate_supervised_response(revoked_perm, query, response)
    assert after.status == "denied"
    assert after.qualification.supervised_fields_allowed is False
    assert after.partial_reasons == ("enrollment_revoked",)
    assert after.device_information == {}
    assert after.security_info == {}
    assert after.installed_applications == ()
    assert after.enrollment_identifiers == {}


def test_catalog_projection_isolation_and_secret_redaction(
    offline_guard: None,
) -> None:
    forbidden = _NEGATIVE_CONTROLS["catalog_admission_controls"][
        "forbidden_in_catalog_projection"
    ]
    for case in _FIXTURE_DOC["cases"]:
        record = sup.evaluate_supervised_response(
            _perm(case), _query(case), case["response"]
        )
        serialized_record = json.dumps(record.to_dict())
        for secret_marker in (
            "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED",
            "EXAMPLE-BYPASS-CODE-NEVER-RETAINED",
            "EXAMPLE-RECOVERY-KEY-NEVER-RETAINED",
            "EXAMPLE-BOOTSTRAP-TOKEN-NEVER-RETAINED",
        ):
            assert secret_marker not in serialized_record

        projection = sup.catalog_projection(record)
        serialized_projection = json.dumps(projection)
        for token in forbidden:
            assert token not in serialized_projection, (case["id"], token)

    controls = _NEGATIVE_CONTROLS["catalog_admission_controls"]
    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_permissions"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_permissions"]],
)
def test_negative_control_invalid_permission_fails_closed(
    case: dict[str, Any], offline_guard: None
) -> None:
    payload = {**_FIXTURE_DOC["base_permission"], **case["override"]}
    with pytest.raises(sup.SupervisedContractError) as exc_info:
        sup.PermissionRecord(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_queries"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_queries"]],
)
def test_negative_control_invalid_query_fails_closed(
    case: dict[str, Any], offline_guard: None
) -> None:
    payload = {**_FIXTURE_DOC["base_query"], **case["override"]}
    with pytest.raises(sup.SupervisedContractError) as exc_info:
        sup.QueryContext(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(
    case: dict[str, Any], offline_guard: None
) -> None:
    mutated = _apply_mutation(_FIXTURE_DOC, case["mutation"])
    with pytest.raises(sup.SupervisedContractError) as exc_info:
        sup.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("command", _NEGATIVE_CONTROLS["refused_commands"])
def test_negative_control_refused_command_fails_closed(
    command: str, offline_guard: None
) -> None:
    assert policy.classify_command(command) == "refused"
    if command:
        perm = sup.PermissionRecord(**_FIXTURE_DOC["base_permission"])
        query = sup.QueryContext(**{**_FIXTURE_DOC["base_query"], "command": command})
        record = sup.evaluate_supervised_response(
            perm, query, {"Status": "Acknowledged", command: "EXAMPLE-NEVER-RETAINED"}
        )
        assert record.status == "unsupported"
        assert record.qualification.supervised_fields_allowed is False
        assert record.partial_reasons == ("device_control_or_unknown_command",)
        assert record.enrollment_identifiers == {}
        assert record.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["scope_and_context_mismatches"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["scope_and_context_mismatches"]],
)
def test_negative_control_scope_and_context_mismatch_fails_closed(
    case: dict[str, Any], offline_guard: None
) -> None:
    perm = sup.PermissionRecord(
        **{**_FIXTURE_DOC["base_permission"], **case["permission_override"]}
    )
    query = sup.QueryContext(
        **{**_FIXTURE_DOC["base_query"], **case["query_override"]}
    )
    qual = sup.qualify_capabilities(perm, query)
    assert qual.disposition == case["expected_disposition"]
    assert qual.supervised_fields_allowed is False
    assert qual.selected_fields == ()
    assert qual.reasons == (case["expected_reason"],)

    rec = sup.evaluate_supervised_response(
        perm,
        query,
        {"Status": "Acknowledged", "QueryResponses": {"IsSupervised": True}},
    )
    assert rec.status == case["expected_status"]
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.device_information == {}
    assert rec.enrollment_identifiers == {}


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["malformed_and_error_responses"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["malformed_and_error_responses"]],
)
def test_negative_control_malformed_and_error_responses(
    case: dict[str, Any], offline_guard: None
) -> None:
    perm = sup.PermissionRecord(**_FIXTURE_DOC["base_permission"])
    query = sup.QueryContext(
        **{**_FIXTURE_DOC["base_query"], "command": case["command"]}
    )
    rec = sup.evaluate_supervised_response(perm, query, case["response"])
    assert rec.status == case["expected_status"]
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.device_information == {}
    assert rec.installed_applications == ()
    assert rec.security_info == {}
