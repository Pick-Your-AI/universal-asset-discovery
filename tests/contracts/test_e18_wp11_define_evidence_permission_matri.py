"""Offline stdlib-only contract tests for UAD-E18-WP11-T01 (#1353).

Exercises ``tests/contracts/e18_wp11_define_evidence_permission_matri.py`` against:
  - ``docs/quality/platform-matrix.md``
  - ``schemas/quality/e18_wp11_platform_matrix_v1.json``
  - ``tests/fixtures/quality/e18-wp11-platform-matrix.json``
  - ``project/platform-matrix.yaml`` and ``project/source-matrix.yaml``
  - ``schemas/observations/v1.json`` and ``tests/fixtures/observations/dual-source.json``
  - Existing offline collector contracts (Android capability registry, Apple MDM parser)

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "quality" / "platform-matrix.md"
SCHEMA_PATH = ROOT / "schemas" / "quality" / "e18_wp11_platform_matrix_v1.json"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "quality" / "e18-wp11-platform-matrix.json"
VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp11_define_evidence_permission_matri.py"
)
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
SOURCE_MATRIX_PATH = ROOT / "project" / "source-matrix.yaml"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module cleanly, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


VERIFIER = _load_module("e18_wp11_define_evidence_permission_matri", VERIFIER_PATH)
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
SCHEMA_TEXT = SCHEMA_PATH.read_text(encoding="utf-8")
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
SCHEMA = json.loads(SCHEMA_TEXT)
FIXTURE = json.loads(FIXTURE_TEXT)
PLATFORM_MATRIX = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
SOURCE_MATRIX = json.loads(SOURCE_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. End-to-end deliverable verification, links, and repository hygiene
# ---------------------------------------------------------------------------


def test_deliverable_verifies_end_to_end() -> None:
    result = VERIFIER.verify_deliverable(ROOT)
    assert result["valid"] is True, result["errors"]
    assert result["errors"] == []
    assert result["platform_count"] == 22
    assert set(VERIFIER.REQUIRED_OS_FAMILIES) <= set(result["os_families"])
    assert "network" in result["os_families"]
    assert set(result["execution_modes"]) == {
        "emulator",
        "not_run",
        "parser-only",
        "unsupported",
    }

    assert FIXTURE["work_item"] == "UAD-E18-WP11-T01"
    assert FIXTURE["issue"] == 1353
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["operational_approval_granted"] is False


def test_markdown_links_and_repo_hygiene() -> None:
    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not m.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    assert len(links) >= 10
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken markdown link: {target}"
        assert str(resolved).startswith(str(ROOT.resolve())), f"escapes root: {target}"

    for text in (DOC_TEXT, SCHEMA_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None

    assert not (ROOT / "db").exists()
    assert not (ROOT / "schemas" / "quality" / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()


def test_pinned_digests_and_doc_parity_fail_closed_on_drift() -> None:
    for rel_path, expected_digest in FIXTURE["pinned_inputs"].items():
        actual_digest = "sha256:" + hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual_digest == expected_digest

    drifted_pins = copy.deepcopy(FIXTURE["pinned_inputs"])
    drifted_pins["docs/quality/strategy.md"] = "sha256:" + "0" * 64
    assert "pinned_digest_mismatch:docs/quality/strategy.md" in VERIFIER.verify_pinned_inputs(
        ROOT, drifted_pins
    )

    missing_pins = copy.deepcopy(FIXTURE["pinned_inputs"])
    missing_pins["docs/quality/nonexistent-synthetic.md"] = "sha256:" + "0" * 64
    assert (
        "missing_pinned_file:docs/quality/nonexistent-synthetic.md"
        in VERIFIER.verify_pinned_inputs(ROOT, missing_pins)
    )

    drifted_doc = DOC_TEXT.replace("`RTE-WIN-X64-PARSER`", "`RTE-WIN-X64-DRIFTED`")
    assert any(
        e.startswith("route_id_mismatch:") for e in VERIFIER.verify_doc_parity(drifted_doc, FIXTURE, ROOT)
    )

    drifted_denied_doc = DOC_TEXT.replace("`DENY-WIN-AUTH-401`", "`DENY-WIN-DRIFTED`")
    assert any(
        e.startswith("denied_case_id_mismatch:")
        for e in VERIFIER.verify_doc_parity(drifted_denied_doc, FIXTURE, ROOT)
    )


# ---------------------------------------------------------------------------
# 2. Matrix completeness: 5 OS families, network inventory, 22 platforms, 8 sources
# ---------------------------------------------------------------------------


def test_completeness_covers_five_os_families_network_and_all_22_platforms() -> None:
    assert VERIFIER.verify_matrix_completeness(FIXTURE, PLATFORM_MATRIX, SOURCE_MATRIX) == []

    # Removing any one of the 5 required OS families must fail completeness.
    for os_fam in ("windows", "linux", "macos", "android", "ios_ipados"):
        trimmed = copy.deepcopy(FIXTURE)
        trimmed["routes"] = [r for r in trimmed["routes"] if r["os_family"] != os_fam]
        errs = VERIFIER.verify_matrix_completeness(trimmed, PLATFORM_MATRIX, SOURCE_MATRIX)
        assert any(e.startswith("missing_os_families:") for e in errs), os_fam

    # Removing network inventory must fail completeness.
    no_network = copy.deepcopy(FIXTURE)
    no_network["routes"] = [r for r in no_network["routes"] if r["os_family"] != "network"]
    errs = VERIFIER.verify_matrix_completeness(no_network, PLATFORM_MATRIX, SOURCE_MATRIX)
    assert "missing_network_inventory_route" in errs

    # Removing a single platform (e.g. FreeBSD) must fail completeness.
    no_freebsd = copy.deepcopy(FIXTURE)
    no_freebsd["routes"] = [r for r in no_freebsd["routes"] if r["platform"] != "FreeBSD"]
    errs = VERIFIER.verify_matrix_completeness(no_freebsd, PLATFORM_MATRIX, SOURCE_MATRIX)
    assert any("FreeBSD" in e for e in errs)

    # Removing a source (e.g. snmp) must fail source coverage.
    no_snmp = copy.deepcopy(FIXTURE)
    for row in no_snmp["routes"]:
        row["supported_sources"] = [s for s in row["supported_sources"] if s != "snmp"]
    errs = VERIFIER.verify_matrix_completeness(no_snmp, PLATFORM_MATRIX, SOURCE_MATRIX)
    assert any("snmp" in e for e in errs)

    # Removing any denied case family must fail completeness.
    no_android_deny = copy.deepcopy(FIXTURE)
    no_android_deny["denied_cases"] = [
        c for c in no_android_deny["denied_cases"] if c["os_family"] != "android"
    ]
    errs = VERIFIER.verify_matrix_completeness(no_android_deny, PLATFORM_MATRIX, SOURCE_MATRIX)
    assert any(e.startswith("missing_denied_case_families:") for e in errs)


# ---------------------------------------------------------------------------
# 3. Positive and negative row validation (execution modes, stamps, anti-promotion)
# ---------------------------------------------------------------------------


def test_every_row_records_valid_mode_reason_and_evidence_id() -> None:
    known_platforms = {p["platform"] for p in PLATFORM_MATRIX["platforms"]}
    known_sources = {s["id"] for s in SOURCE_MATRIX["sources"]}
    known_denied = {c["case_id"] for c in FIXTURE["denied_cases"]}

    for row in FIXTURE["routes"]:
        assert row["execution_mode"] in VERIFIER.VALID_EXECUTION_MODES
        assert row["reason"].strip()
        assert row["evidence_id"].strip()
        assert (
            VERIFIER.validate_platform_row(
                row,
                known_platforms=known_platforms,
                known_sources=known_sources,
                known_denied_case_ids=known_denied,
                root=ROOT,
            )
            == []
        )


def test_synthetic_approved_native_row_with_stamp_and_proof_passes() -> None:
    native_row = copy.deepcopy(FIXTURE["routes"][0])
    native_row.update(
        {
            "route_id": "RTE-LIN-X64-NATIVE-SYNTHETIC-TEST",
            "execution_mode": "native",
            "emulated_or_native": "native",
            "fixture_tier": "F3",
            "evidence_grade": "approved-native",
            "native_proof_present": True,
            "environment_stamp": {
                "runner_kind": "approved-native-host",
                "runner_id": "synthetic-isolated-f3-native-lab-test",
                "isolated_only": True,
                "synthetic_only": True,
                "stamped_at": "2026-01-15T00:00:00Z",
            },
            "evidence_id": "EVD-E18-WP11-NATIVE-TEST-SYNTHETIC",
            "reason": "Synthetic test-only F3 native row with valid host environment stamp.",
        }
    )
    known_platforms = {p["platform"] for p in PLATFORM_MATRIX["platforms"]}
    known_sources = {s["id"] for s in SOURCE_MATRIX["sources"]}
    known_denied = {c["case_id"] for c in FIXTURE["denied_cases"]}
    assert (
        VERIFIER.validate_platform_row(
            native_row,
            known_platforms=known_platforms,
            known_sources=known_sources,
            known_denied_case_ids=known_denied,
            root=ROOT,
        )
        == []
    )


@pytest.mark.parametrize(
    ("mutation", "expected_code"),
    [
        ({"execution_mode": "native", "emulated_or_native": "emulated"}, "emulator_labeled_native"),
        ({"execution_mode": "native", "emulated_or_native": "native", "native_proof_present": False}, "missing_native_proof"),
        (
            {
                "execution_mode": "native",
                "emulated_or_native": "native",
                "native_proof_present": True,
                "fixture_tier": "F3",
                "evidence_grade": "approved-native",
                "environment_stamp": {
                    "runner_kind": "emulator",
                    "runner_id": "fake-emu",
                    "isolated_only": True,
                    "synthetic_only": True,
                    "stamped_at": "2026-01-15T00:00:00Z",
                },
            },
            "invalid_native_environment_stamp",
        ),
        ({"environment_stamp": None}, "missing_environment_stamp"),
        (
            {
                "environment_stamp": {
                    "runner_kind": "offline",
                    "runner_id": "non-isolated",
                    "isolated_only": False,
                    "synthetic_only": True,
                    "stamped_at": "2026-01-15T00:00:00Z",
                }
            },
            "environment_must_be_isolated",
        ),
        ({"execution_mode": "inferred-pass"}, "invalid_execution_mode:inferred-pass"),
        ({"reason": "   "}, "missing_reason"),
        ({"evidence_id": ""}, "missing_evidence_id"),
        ({"next_action": ""}, "missing_next_action"),
        ({"required_permissions": []}, "missing_required_permissions"),
        ({"denied_cases": []}, "missing_denied_cases"),
        (
            {
                "execution_mode": "unsupported",
                "emulated_or_native": "n/a",
                "evidence_grade": "unsupported-excluded",
                "supported_sources": ["boinc"],
            },
            "unsupported_route_cannot_list_supported_sources",
        ),
        (
            {
                "execution_mode": "not_run",
                "emulated_or_native": "n/a",
                "fixture_tier": "F3",
                "evidence_grade": "approved-native",
            },
            "emulator_labeled_native",
        ),
        (
            {"supported_sources": ["boinc"], "unsupported_sources": ["boinc"]},
            "overlapping_supported_and_unsupported_sources:['boinc']",
        ),
    ],
)
def test_negative_row_mutations_fail_closed(
    mutation: dict[str, Any], expected_code: str
) -> None:
    row = copy.deepcopy(FIXTURE["routes"][0])
    row.update(mutation)
    errs = VERIFIER.validate_platform_row(row)
    assert expected_code in errs, f"expected {expected_code!r} in {errs!r}"


# ---------------------------------------------------------------------------
# 4. Three-collection isolation, passive discovery, and collector alignment
# ---------------------------------------------------------------------------


def test_three_collection_and_passive_boundaries() -> None:
    for entry in PLATFORM_MATRIX["platforms"]:
        assert entry["status"] == "not-yet-verified"
        assert entry["evidence"] is None

    # Catalog schemas must reject unit-specific identifiers and raw payloads.
    for schema_name in ("hardware_catalog", "software_catalog"):
        assert VERIFIER.validate_catalog_boundary_record(
            schema_name, {"model": "Example CPU A", "architecture": "x86-64"}
        ) == []
        errs = VERIFIER.validate_catalog_boundary_record(
            schema_name,
            {
                "model": "Example CPU A",
                "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
                "serial_number": "synthetic-serial-example",
                "raw_value": {"label": "Example CPU A"},
            },
        )
        assert errs and "catalog_unit_leakage:" in errs[0]

    # Route-level passive boundary mutations must fail closed.
    bad_passive = copy.deepcopy(FIXTURE["routes"][0])
    bad_passive["collection_boundary"]["compute_opt_in_granted"] = True
    assert "compute_opt_in_must_be_false" in VERIFIER.validate_platform_row(bad_passive)

    bad_catalog = copy.deepcopy(FIXTURE["routes"][0])
    bad_catalog["collection_boundary"]["catalog_unit_fields_allowed"] = True
    assert "catalog_cannot_allow_unit_fields" in VERIFIER.validate_platform_row(bad_catalog)

    # Top-level schema structure check rejects passive opt-in flip.
    bad_matrix = copy.deepcopy(FIXTURE)
    bad_matrix["compute_opt_in_granted"] = True
    assert "invalid_top_const:compute_opt_in_granted" in VERIFIER.validate_matrix_schema_structure(
        bad_matrix, SCHEMA
    )

    # Observation v1 schema & dual-source fixture alignment.
    for obs in DUAL_SOURCE:
        assert set(OBS_SCHEMA["required"]) <= set(obs.keys())
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None


def test_collector_denied_and_unsupported_contracts_match_matrix() -> None:
    android_reg = _load_module(
        "uad_e18_wp11_android_registry",
        ROOT / "collectors" / "android" / "platform" / "capability_registry.py",
    )
    serial_res = android_reg.resolve_capability(
        "build_serial", api_level=35, target_sdk=35, permissions=(), enrollment="none"
    )
    assert serial_res["status"] == "restricted"
    assert serial_res["inferred"] is False
    assert serial_res["evidence"]["reason_code"] == "os_permission_limited"

    ctrl_res = android_reg.resolve_capability(
        "device_control", api_level=35, target_sdk=35, permissions=(), enrollment="device_owner"
    )
    assert ctrl_res["status"] == "unsupported"
    assert ctrl_res["evidence"]["reason_code"] == "passive_phase1_violation"

    apple_mdm_dir = ROOT / "collectors" / "apple" / "mdm"
    if str(apple_mdm_dir) not in sys.path:
        sys.path.insert(0, str(apple_mdm_dir))
    apple_mdm = _load_module("uad_e18_wp11_apple_mdm", apple_mdm_dir / "apple_mdm.py")
    apple_fixtures = json.loads((apple_mdm_dir / "fixtures.json").read_text(encoding="utf-8"))
    base_scope = apple_fixtures["base_scope"]
    cases_by_id = {c["id"]: c for c in apple_fixtures["cases"]}

    erase_case = cases_by_id["unsupported-device-control-command"]
    erase_res = apple_mdm.parse_inventory_response(
        erase_case["response"],
        apple_mdm.QueryScope(
            **{**base_scope, **erase_case.get("scope", {}), "command": erase_case["command"]}
        ),
    )
    assert erase_res.status == "unsupported"
