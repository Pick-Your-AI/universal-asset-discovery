"""Contract verification for UAD-E11-WP06-T01-ST01 (#797): iPadOS discovery fixtures.

Stdlib-only (plus pytest runner); 100% offline with synthetic data only.
Exercises every scenario, expected output, and negative control in
``tests/fixtures/uad/e11/apple/ipados/`` against the parent T01 module at
``collectors/apple/ipados/``.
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
IPADOS_DIR = ROOT / "collectors" / "apple" / "ipados"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "ipados"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
EXPECTED_OUTPUTS_PATH = FIXTURE_DIR / "expected_outputs.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_HOST_RE = re.compile(r"\b[a-z0-9-]+\.[a-z0-9.-]+\b")


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ipados_policy = _load_module(
    "uad_e11_wp06_st01_ipados_policy", IPADOS_DIR / "e11_wp06_ipados_policy.py"
)
ipados = _load_module(
    "uad_e11_wp06_st01_ipados_adapter", IPADOS_DIR / "e11_wp06_ipados_adapter.py"
)

_FIXTURE_DOC = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
_EXPECTED_DOC = json.loads(EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8"))
_NEGATIVE_CONTROLS = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = ipados.apple_mdm.Pagination(**merged["pagination"])
    return ipados.IpadosScope(surface=case["surface"], **merged)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["apple_ipados"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            remaining = [tag for tag in case["tags"] if tag != target]
            case["tags"] = remaining or ["ipados_supervised"]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline-violation call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_fixture_bundle_layout_synthetic_markers_and_hygiene() -> None:
    assert FIXTURES_PATH.is_file()
    assert EXPECTED_OUTPUTS_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()

    fixture = ipados.load_fixture(FIXTURES_PATH)
    assert fixture["synthetic"] is True
    assert fixture["contract"] == "uad.e11.apple.ipados"
    assert _EXPECTED_DOC["synthetic"] is True
    assert _EXPECTED_DOC["contains_real_pii_or_serials"] is False
    assert _NEGATIVE_CONTROLS["synthetic"] is True
    assert _NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False

    assert fixture["apple_ipados"]["documentation_read_at"] == ipados_policy.DOCUMENTATION_READ_AT
    assert fixture["apple_ipados"]["platform_matrix_status"] == "not-yet-verified"
    assert (
        fixture["apple_ipados"]["profile_id"]
        == ipados_policy.PINNED_CAPABILITY_PROFILE["profile_id"]
    )

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    ipad_rows = [row for row in matrix["platforms"] if row["platform"] == "iPad"]
    assert len(ipad_rows) == 1
    assert ipad_rows[0]["status"] == "not-yet-verified"
    assert ipad_rows[0]["evidence"] is None

    for path in (FIXTURES_PATH, EXPECTED_OUTPUTS_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
        for mac in _MAC_RE.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    for case in fixture["cases"]:
        payload = case["payload"]
        qr = payload.get("QueryResponses") if isinstance(payload, dict) else None
        if isinstance(qr, dict) and "HostName" in qr:
            assert qr["HostName"].endswith(".example.invalid"), case["id"]
            assert _HOST_RE.match(qr["HostName"]), case["id"]
        if isinstance(qr, dict) and "SerialNumber" in qr:
            assert qr["SerialNumber"].startswith(("SYNTH-", "EXAMPLE-")), case["id"]


def test_expected_outputs_cover_every_fixture_case_1_to_1() -> None:
    fixture_ids = [case["id"] for case in _FIXTURE_DOC["cases"]]
    expected_ids = list(_EXPECTED_DOC["cases"])
    assert set(fixture_ids) == set(expected_ids)
    assert len(fixture_ids) == len(expected_ids)


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_contract_and_expected_outputs(case: dict[str, Any]) -> None:
    fixture = ipados.load_fixture(FIXTURES_PATH)
    scope = _build_scope(fixture["base_scope"], case)
    record = ipados.collect_ipados_record(
        case["payload"], scope, profile=case.get("profile_override")
    )
    expected = case["expected"]
    full_expected = _EXPECTED_DOC["cases"][case["id"]]

    assert record.status == expected["status"]
    assert record.os_family == expected["os_family"] == "ipados"
    assert record.device_class == expected["device_class"] == "iPad"
    assert record.scope.enrollment_mode == expected["enrollment_mode"]
    assert record.capability_profile["status"] == expected["capability_profile_status"]
    assert record.hardware_revision == expected["hardware_revision"] == "unknown"
    assert record.hardware_revision_guessed is expected["hardware_revision_guessed"] is False
    assert (
        record.desktop_app_enumeration_supported
        is expected["desktop_app_enumeration_supported"]
        is False
    )
    assert record.app_enumeration_scope == expected["app_enumeration_scope"]
    assert list(record.partial_reasons) == expected["partial_reasons"]
    assert list(record.redacted_fields) == expected["redacted_fields"]
    assert list(record.user_data_fields) == expected["user_data_fields"]

    assert record.installed_applications_complete is full_expected["installed_applications_complete"]
    assert dict(record.permitted_traits) == full_expected["permitted_traits"]

    exp_prof = full_expected["capability_profile"]
    assert record.capability_profile["status"] == exp_prof["status"]
    assert record.capability_profile["is_stale"] is exp_prof["is_stale"]
    assert record.capability_profile["stale_reasons"] == exp_prof["stale_reasons"]
    assert record.capability_profile["model_matched"] is exp_prof["model_matched"]
    assert record.capability_profile["traits_verified"] is exp_prof["traits_verified"]
    assert record.capability_profile["traits"].get("soc_family") == exp_prof["soc_family"]

    projection = ipados.catalog_projection(record)
    assert projection == full_expected["catalog_projection"]

    dumped = record.to_dict()
    assert dumped["source"] == "apple_ipados"
    assert dumped["collection"] == full_expected["collection"] == "user_data"
    assert dumped["source_record_id"].startswith(f"apple-ipados:{case['surface']}:")
    assert len(dumped["raw_payload_sha256"]) == 64
    assert dumped["enrollment_scope"] == scope.to_dict()
    assert dumped["passive_discovery_only"] is True
    assert dumped["zero_device_control_commands"] is True
    assert dumped["compute_opt_in_granted"] is False
    assert dumped["platform_matrix_status"] == "not-yet-verified"

    replay = ipados.collect_ipados_record(
        case["payload"], scope, profile=case.get("profile_override")
    )
    assert record.source_record_id == replay.source_record_id
    assert record.raw_payload_sha256 == replay.raw_payload_sha256


def test_ipados_vs_ios_redaction_and_three_collections_isolation() -> None:
    fixture = ipados.load_fixture(FIXTURES_PATH)
    by_id = {case["id"]: case for case in fixture["cases"]}

    wifi_case = by_id["ipados-supervised-wifi-m1-shared"]
    wifi_rec = ipados.collect_ipados_record(
        wifi_case["payload"], _build_scope(fixture["base_scope"], wifi_case)
    )
    assert "EXAMPLE-REV-DROPPED" not in json.dumps(wifi_rec.to_dict())
    assert "EXAMPLE-PUSH-TOKEN-6001" not in json.dumps(wifi_rec.to_dict())

    byod_case = by_id["ipados-byod-device-information-withheld"]
    byod_rec = ipados.collect_ipados_record(
        byod_case["payload"], _build_scope(fixture["base_scope"], byod_case)
    )
    byod_serialized = json.dumps(byod_rec.to_dict())
    for leaked in (
        "SYNTH-BYOD-SERIAL-6001",
        "EXAMPLE-BYOD-UDID-6001",
        "EXAMPLE-BYOD-IMEI-6001",
        "02:00:00:00:60:99",
        "02:00:00:00:60:98",
    ):
        assert leaked not in byod_serialized

    forbidden = _NEGATIVE_CONTROLS["catalog_admission_controls"][
        "forbidden_in_catalog_projection"
    ]
    for case in fixture["cases"]:
        scope = _build_scope(fixture["base_scope"], case)
        rec = ipados.collect_ipados_record(
            case["payload"], scope, profile=case.get("profile_override")
        )
        proj = ipados.catalog_projection(rec)
        serialized = json.dumps(proj)
        assert proj["catalog_id"] is None
        assert proj["match_confidence"] is None
        for token in forbidden:
            assert token not in serialized, (case["id"], token)

    for field in _NEGATIVE_CONTROLS["catalog_admission_controls"]["user_data_only_fields"]:
        assert ipados_policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in _NEGATIVE_CONTROLS["catalog_admission_controls"]["catalog_safe_fields"]:
        assert ipados_policy.catalog_admission(f"record.{field}") == "catalog_safe", field


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    data = {**_FIXTURE_DOC["base_scope"], **case["override"]}
    surface = data.pop("surface", "DeviceInformation")
    with pytest.raises(ipados.IpadosContractError) as exc_info:
        ipados.IpadosScope(surface=surface, **data)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(_FIXTURE_DOC, case["mutation"])
    with pytest.raises(ipados.IpadosContractError) as exc_info:
        ipados.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("surface", _NEGATIVE_CONTROLS["refused_desktop_surfaces"])
def test_negative_control_desktop_app_enumeration_refused(surface: str) -> None:
    assert ipados_policy.classify_surface(surface) == "desktop_enum"
    scope = ipados.IpadosScope(**_FIXTURE_DOC["base_scope"], surface=surface)
    rec = ipados.collect_ipados_record({"Status": "Acknowledged"}, scope)
    assert rec.status == "unsupported"
    assert rec.partial_reasons == ("desktop_app_enumeration_unsupported",)
    assert rec.desktop_app_enumeration_supported is False
    assert rec.app_enumeration_scope == "none"
    assert rec.installed_applications is None


@pytest.mark.parametrize("command", _NEGATIVE_CONTROLS["refused_device_control_commands"])
def test_negative_control_device_control_and_compute_refused(command: str) -> None:
    assert ipados_policy.classify_surface(command) == "refused"
    scope = ipados.IpadosScope(**_FIXTURE_DOC["base_scope"], surface=command)
    rec = ipados.collect_ipados_record(
        {"Status": "Acknowledged", "UDID": "EXAMPLE-IPAD-UDID-6001"}, scope
    )
    assert rec.status == "unsupported"
    assert rec.partial_reasons == ("device_control_or_unknown_command",)
    assert rec.zero_device_control_commands is True
    assert rec.passive_discovery_only is True
    assert rec.compute_opt_in_granted is False
    assert rec.enrollment_identifiers == {}


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["profile_freshness_boundaries"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["profile_freshness_boundaries"]],
)
def test_negative_control_capability_profile_freshness_and_unknown_model(
    case: dict[str, Any],
) -> None:
    res = ipados.evaluate_capability_profile(
        case["model_name"], case["os_version"], case["evaluated_at"]
    )
    assert res["status"] == case["expected_status"]
    assert res["is_stale"] is case["expected_is_stale"]
    assert res["traits_verified"] is case["expected_traits_verified"]
    assert res["stale_reasons"] == case["expected_stale_reasons"]
    assert res["hardware_revision"] == "unknown"
    if not case["expected_traits_verified"]:
        assert res["traits"] == {}
