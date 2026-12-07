"""Offline contract tests for UAD-E11-WP02-T01-ST01 (#789).

Loads the synthetic Android platform capability fixtures at
``tests/fixtures/uad/e11/android/platform/cases.json`` and exercises every
matrix case, full-registry sweep, negative control, and synthetic envelope
against ``collectors/android/platform/capability_registry.py`` (UAD-E11-WP02-T01).

Python 3.12+ standard library only (with pytest); 100% offline.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "e11" / "android" / "platform" / "cases.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-02-android-platform.md"


def _load_registry():
    spec = importlib.util.spec_from_file_location(
        "uad_e11_android_capability_registry",
        REGISTRY_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


registry = _load_registry()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_is_synthetic_and_free_of_secrets() -> None:
    assert FIXTURE["contract"] == "uad.e11.android.platform"
    assert FIXTURE["work_item"] == "UAD-E11-WP02-T01-ST01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP02-T01"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["pinned_platform"] == registry.PINNED_PLATFORM

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)


def test_contract_doc_and_pinned_references_align_with_registry() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "Android 15 (API level 35)" in doc_text
    assert "enrollment_uuid" in doc_text
    for status in registry.VALID_STATUSES:
        assert status in doc_text
    for url in registry.REFERENCE_URLS.values():
        assert url in doc_text, url


def test_matrix_covers_target_sdk_denied_permissions_and_platform_exceptions() -> None:
    categories = {case["category"] for case in FIXTURE["matrix_cases"]}
    assert {
        "target_sdk_and_api_change",
        "denied_permission",
        "platform_exception",
    } <= categories


@pytest.mark.parametrize(
    "case",
    FIXTURE["matrix_cases"],
    ids=[case["id"] for case in FIXTURE["matrix_cases"]],
)
def test_matrix_case_matches_capability_registry(case: dict) -> None:
    inp = case["input"]
    expected = case["expected"]

    result = registry.resolve_capability(
        inp["capability_id"],
        api_level=inp["api_level"],
        target_sdk=inp["target_sdk"],
        permissions=inp["permissions"],
        enrollment=inp["enrollment"],
    )

    assert result["capability_id"] == inp["capability_id"]
    assert result["status"] == expected["status"]
    assert result["status"] in registry.VALID_STATUSES
    assert result["inferred"] is expected["inferred"]
    assert result["inferred"] is False
    assert result["evidence"]["reason_code"] == expected["reason_code"]
    assert result["evidence"]["api_level"] == expected["api_level"]

    assert registry.catalog_admission(inp["capability_id"]) == expected["catalog_admission"]
    assert (
        registry.is_restricted_identifier(inp["capability_id"])
        is expected["is_restricted_identifier"]
    )
    assert registry.is_passive_control(inp["capability_id"]) is expected["is_passive_control"]


@pytest.mark.parametrize(
    "sweep",
    FIXTURE["full_registry_sweeps"],
    ids=[sweep["id"] for sweep in FIXTURE["full_registry_sweeps"]],
)
def test_full_registry_sweep_resolves_all_capabilities_without_exceptions(sweep: dict) -> None:
    ctx = sweep["context"]
    resolutions = registry.resolve_all(
        api_level=ctx["api_level"],
        target_sdk=ctx["target_sdk"],
        permissions=ctx["permissions"],
        enrollment=ctx["enrollment"],
    )

    assert set(resolutions) == registry.CAPABILITY_IDS
    for capability_id, resolution in resolutions.items():
        assert resolution["capability_id"] == capability_id
        assert resolution["status"] in registry.VALID_STATUSES
        assert resolution["inferred"] is False
        assert resolution["evidence"]["api_level"] == ctx["api_level"]
        assert resolution["evidence"]["reason_code"]

    for capability_id, expected_status in sweep["expected_statuses"].items():
        assert resolutions[capability_id]["status"] == expected_status, capability_id

    for build_field in registry.BUILD_FIELDS:
        assert resolutions[build_field]["status"] == "available", build_field


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "platform_exception_input"],
    ids=[
        c["id"]
        for c in FIXTURE["negative_controls"]
        if c["kind"] == "platform_exception_input"
    ],
)
def test_negative_control_invalid_platform_inputs_raise_value_error(control: dict) -> None:
    inp = control["input"]
    expected = control["expected"]
    assert expected["raises"] == "ValueError"

    with pytest.raises(ValueError, match=expected["message_contains"]):
        registry.resolve_capability(
            inp["capability_id"],
            api_level=inp["api_level"],
            target_sdk=inp["target_sdk"],
            permissions=inp["permissions"],
            enrollment=inp["enrollment"],
        )


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "passive_phase1_control"],
    ids=[
        c["id"]
        for c in FIXTURE["negative_controls"]
        if c["kind"] == "passive_phase1_control"
    ],
)
def test_negative_control_passive_phase1_controls_are_refused(control: dict) -> None:
    inp = control["input"]
    expected = control["expected"]

    result = registry.resolve_capability(
        inp["capability_id"],
        api_level=inp["api_level"],
        target_sdk=inp["target_sdk"],
        permissions=inp["permissions"],
        enrollment=inp["enrollment"],
    )
    assert result["status"] == expected["status"]
    assert result["inferred"] is expected["inferred"]
    assert result["evidence"]["reason_code"] == expected["reason_code"]
    assert registry.catalog_admission(inp["capability_id"]) == expected["catalog_admission"]
    assert registry.is_passive_control(inp["capability_id"]) is expected["is_passive_control"]


def test_negative_controls_cover_all_passive_control_capabilities() -> None:
    covered = {
        c["input"]["capability_id"]
        for c in FIXTURE["negative_controls"]
        if c["kind"] == "passive_phase1_control"
    }
    assert covered == registry.CONTROL_CAPABILITIES


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "unknown_capability"],
    ids=[
        c["id"]
        for c in FIXTURE["negative_controls"]
        if c["kind"] == "unknown_capability"
    ],
)
def test_negative_control_unknown_capabilities_are_explicitly_unsupported(
    control: dict,
) -> None:
    inp = control["input"]
    expected = control["expected"]

    result = registry.resolve_capability(
        inp["capability_id"],
        api_level=inp["api_level"],
        target_sdk=inp["target_sdk"],
        permissions=inp["permissions"],
        enrollment=inp["enrollment"],
    )
    assert result["status"] == expected["status"]
    assert result["inferred"] is expected["inferred"]
    assert result["evidence"]["reason_code"] == expected["reason_code"]
    assert registry.catalog_admission(inp["capability_id"]) == expected["catalog_admission"]
    assert registry.is_passive_control(inp["capability_id"]) is expected["is_passive_control"]


def test_negative_control_catalog_boundary_isolates_user_data_from_catalogs() -> None:
    boundary_controls = [
        c for c in FIXTURE["negative_controls"] if c["kind"] == "catalog_boundary"
    ]
    assert len(boundary_controls) == 1
    control = boundary_controls[0]
    assert set(control["capabilities"]) == registry.USER_DATA_ONLY_CAPABILITIES
    for cap in control["capabilities"]:
        assert registry.catalog_admission(cap) == control["expected"]["catalog_admission"]
        assert registry.catalog_admission(cap) != "catalog_safe"


@pytest.mark.parametrize(
    "envelope",
    FIXTURE["synthetic_envelopes"],
    ids=[env["id"] for env in FIXTURE["synthetic_envelopes"]],
)
def test_synthetic_envelope_uses_enrollment_uuid_and_isolates_catalogs(
    envelope: dict,
) -> None:
    ctx = envelope["context"]
    resolutions = registry.resolve_all(
        api_level=ctx["api_level"],
        target_sdk=ctx["target_sdk"],
        permissions=ctx["permissions"],
        enrollment=ctx["enrollment"],
    )

    assert resolutions["enrollment_uuid"]["status"] == "available"
    assert envelope["user_data"]["enrollment_uuid"]
    assert envelope["user_data"]["cross_profile_visibility"] == "unknown"

    for field in envelope["user_data"]["omitted_restricted_fields"]:
        assert resolutions[field]["status"] == "restricted"
        assert field not in envelope["user_data"]
        assert field not in envelope["hardware_catalog_projection"]
        assert field not in envelope["software_catalog_projection"]

    for catalog_key in (
        *envelope["hardware_catalog_projection"].keys(),
        *envelope["software_catalog_projection"].keys(),
    ):
        assert catalog_key not in registry.USER_DATA_ONLY_CAPABILITIES
