"""Offline stdlib-only contract tests for UAD-E16-WP17-T01-ST01 (#1247).

Exercises every synthetic normalized-inventory scenario, agreed schema profile,
canonical ordering rule, runtime-qualified identifier rule, evidence metadata
invariant, JSON round-trip validation with unknown/unverified/conflicting
licenses, and negative control in ``tests/fixtures/security/sbom.json`` and
``docs/security/sbom.md`` against the parent T01 module
(``docs/security/e16_wp17_specify_reproducible_sbom_for_release_outputs.py``).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp17_specify_reproducible_sbom_for_release_outputs.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp17_specify_reproducible_sbom_for_release_outputs.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "sbom.json"
DOC_PATH = ROOT / "docs" / "security" / "sbom.md"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_module("uad_e16_wp17_t01_sbom", PARENT_MODULE_PATH)
T01_TESTS = _load_module("uad_e16_wp17_t01_sbom_tests", PARENT_TEST_PATH)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _parse_st01_matrix_from_doc(markdown: str) -> list[dict[str, str]]:
    pattern = re.compile(
        r"<!--\s*BEGIN\s+st01-normalized-inventory-matrix\s*-->(.*?)<!--\s*END\s+st01-normalized-inventory-matrix\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, "missing st01-normalized-inventory-matrix marker block"
    rows: list[list[str]] = []
    for raw_line in match.group(1).strip().splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue
        rows.append(cells)
    assert len(rows) >= 2
    return [
        {
            "case_id": cells[0],
            "kind": cells[1],
            "valid": cells[2],
            "failure_code": cells[3],
        }
        for cells in rows[1:]
    ]


def _apply_negative_mutation(fixture: dict[str, Any], mutation: str) -> tuple[Any, str | None]:
    """Return (mutated_payload, policy_version_override) for a negative control."""
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])
    unknown_inv_idx = next(
        idx for idx, p in enumerate(inventory["packages"]) if p["license"]["status"] == "unknown"
    )
    verified_inv_idx = next(
        idx for idx, p in enumerate(inventory["packages"]) if p["license"]["status"] == "spdx_verified"
    )

    if mutation == "unknown_license_concluded_mit":
        inventory["packages"][unknown_inv_idx]["license"]["concluded"] = "MIT"
        return inventory, None
    if mutation == "unknown_license_missing_reason":
        inventory["packages"][unknown_inv_idx]["license"]["unknown_reason"] = None
        return inventory, None
    if mutation == "unknown_license_missing_unverified_field":
        inventory["packages"][unknown_inv_idx]["evidence"]["unverified_fields"] = [
            "supplier.name"
        ]
        return inventory, None
    if mutation == "spdx_verified_noassertion":
        inventory["packages"][verified_inv_idx]["license"]["concluded"] = "NOASSERTION"
        return inventory, None
    if mutation == "unverified_supplier_missing_unverified_field":
        inventory["packages"][unknown_inv_idx]["evidence"]["unverified_fields"] = [
            "license.concluded",
            "license.declared",
        ]
        return inventory, None
    if mutation == "duplicate_package_identity":
        inventory["packages"].append(copy.deepcopy(inventory["packages"][0]))
        return inventory, None
    if mutation == "unsorted_packages":
        sbom["packages"] = list(reversed(sbom["packages"]))
        return sbom, None
    if mutation == "unsorted_dependency_graph":
        sbom["dependency_graph"] = list(reversed(sbom["dependency_graph"]))
        return sbom, None
    if mutation == "unsupported_schema_profile":
        sbom["schema_profile"] = "uad-sbom-unsupported-profile-v99"
        return sbom, None
    if mutation == "empty_policy_version":
        return inventory, "   "
    if mutation == "forbidden_tenant_id_in_inventory":
        inventory["packages"][0]["evidence"]["tenant_id"] = "tenant-synthetic-placeholder-001"
        return inventory, None
    if mutation == "forbidden_unit_serial_in_sbom":
        sbom["packages"][0]["unit_serial"] = "unit-serial-synthetic-placeholder-001"
        return sbom, None
    if mutation == "forbidden_api_key_in_inventory":
        inventory["build_identity"]["api_key"] = "synthetic-example-placeholder-key"
        return inventory, None
    if mutation == "dangling_dependency_edge":
        sbom["dependency_graph"].append(
            {
                "parent_bom_ref": sbom["packages"][0]["bom_ref"],
                "child_bom_ref": "pkg:pypi/missing-synthetic@0.0.0?runtime=none&sha256=000000000000",
                "relationship": "DEPENDS_ON",
            }
        )
        sbom["evidence_metadata"]["edge_count"] = len(sbom["dependency_graph"])
        return sbom, None
    if mutation == "invalid_ecosystem_and_boundary":
        inventory["packages"][0]["ecosystem"] = "unknown-ecosystem-example"
        inventory["packages"][0]["capability_boundary"] = "unconstrained_exec"
        return inventory, None
    raise AssertionError(f"Unknown negative control mutation: {mutation!r}")


# --------------------------------------------------- layout, hygiene & doc-sync


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()

    for directory in (
        "tests/contracts",
        "docs",
        "schemas",
        "collectors",
        "apps",
        "tests/integration",
    ):
        assert not (ROOT / directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    fixture = _load_fixture()
    assert "UAD-E16-WP17-T01-ST01" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    st01 = fixture["st01_normalized_inventory_cases"]
    assert st01["issue"] == 1247
    assert st01["parent_issue"] == 1219
    assert st01["work_item"] == "UAD-E16-WP17-T01-ST01"
    assert st01["synthetic_only"] is True
    assert st01["contains_real_pii_or_serials"] is False
    assert st01["no_key_material_committed"] is True

    # Parent T01 invariants remain intact.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_forbidden_keys()
    T01_TESTS.test_doc_sync_schema_fields_and_failure_codes_match_fixture()


def test_doc_sync_agreed_profile_and_st01_matrix() -> None:
    fixture = _load_fixture()
    doc = _load_doc()

    assert "UAD-E16-WP17-T01-ST01" in doc
    assert "#1247" in doc
    assert "test_e16_wp17_st01_generate_normalized_inventory.py" in doc

    profile = fixture["st01_normalized_inventory_cases"]["agreed_profile"]
    assert profile["schema_profile"] == T01_MOD.SCHEMA_PROFILE
    assert profile["schema_version"] == T01_MOD.SCHEMA_VERSION
    assert profile["policy_version"] == T01_MOD.POLICY_VERSION
    assert profile["reproducibility_mode"] == "deterministic_canonical_json"
    assert profile["schema_profile"] in doc
    assert profile["schema_version"] in doc
    assert profile["policy_version"] in doc
    assert profile["reproducibility_mode"] in doc

    # Local markdown links inside docs/security/sbom.md must resolve inside repo root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken local link in sbom.md: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"

    doc_rows = _parse_st01_matrix_from_doc(doc)
    scenarios = fixture["st01_normalized_inventory_cases"]["scenarios"]
    assert len(doc_rows) == len(scenarios)
    for doc_row, scenario in zip(doc_rows, scenarios, strict=True):
        expected = scenario["expected"]
        assert doc_row == {
            "case_id": scenario["case_id"],
            "kind": scenario["kind"],
            "valid": str(expected["valid"]).lower(),
            "failure_code": expected["failure_code"],
        }


# --------------------------------------------------- parameterized ST01 scenarios


_FIXTURE_SNAPSHOT = _load_fixture()
_ST01_SCENARIOS = _FIXTURE_SNAPSHOT["st01_normalized_inventory_cases"]["scenarios"]
_ST01_POSITIVE = [s for s in _ST01_SCENARIOS if s["kind"] == "positive"]
_ST01_NEGATIVE = [s for s in _ST01_SCENARIOS if s["kind"] == "negative_control"]


@pytest.mark.parametrize("scenario", _ST01_POSITIVE, ids=[s["case_id"] for s in _ST01_POSITIVE])
def test_st01_positive_normalized_inventory_scenarios(scenario: dict[str, Any]) -> None:
    fixture = _load_fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    for extra_pkg in scenario.get("extra_packages", []):
        inventory["packages"].append(copy.deepcopy(extra_pkg))

    target = scenario["target"]
    if target == "generate_shuffled_and_compare":
        inventory["packages"] = list(reversed(inventory["packages"]))
        inventory["dependency_graph"] = list(reversed(inventory["dependency_graph"]))
        for pkg in inventory["packages"]:
            pkg["evidence"]["unverified_fields"] = list(
                reversed(pkg["evidence"]["unverified_fields"])
            )
    elif target == "generate_with_derived_digest":
        inventory["release_artifact"]["artifact_digest"] = ""

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        sbom_run_1 = T01_MOD.generate_sbom(copy.deepcopy(inventory))
        sbom_run_2 = T01_MOD.generate_sbom(copy.deepcopy(inventory))

    assert sbom_run_1 == sbom_run_2
    assert T01_MOD.canonical_json_bytes(sbom_run_1) == T01_MOD.canonical_json_bytes(sbom_run_2)

    round_tripped = json.loads(json.dumps(sbom_run_1, sort_keys=True))
    assert T01_MOD.validate_sbom_schema(round_tripped) == []
    T01_MOD.assert_valid_sbom_schema(round_tripped)

    expected = scenario["expected"]
    meta = round_tripped["evidence_metadata"]
    assert round_tripped["schema_profile"] == T01_MOD.SCHEMA_PROFILE
    assert round_tripped["schema_version"] == T01_MOD.SCHEMA_VERSION
    assert round_tripped["policy_version"] == T01_MOD.POLICY_VERSION
    assert meta["reproducibility_mode"] == "deterministic_canonical_json"
    assert meta["package_count"] == expected["package_count"]
    assert meta["edge_count"] == expected["edge_count"]
    assert meta["license_unknown_count"] == expected["license_unknown_count"]
    assert meta["unverified_field_count"] == expected["unverified_field_count"]
    assert meta["source_manifests"] == sorted(meta["source_manifests"])

    # Canonical sorting invariant on packages and dependency_graph.
    pkg_keys = [T01_MOD.package_sort_key(p) for p in round_tripped["packages"]]
    assert pkg_keys == sorted(pkg_keys)
    edge_keys = [T01_MOD.edge_sort_key(e) for e in round_tripped["dependency_graph"]]
    assert edge_keys == sorted(edge_keys)

    # All bom_refs remain globally unique across runtimes and versions.
    bom_refs = [p["bom_ref"] for p in round_tripped["packages"]]
    assert len(bom_refs) == len(set(bom_refs))

    if target in ("generate_and_roundtrip", "generate_shuffled_and_compare", "generate_with_derived_digest"):
        assert round_tripped == fixture["golden_sbom"]


@pytest.mark.parametrize("scenario", _ST01_NEGATIVE, ids=[s["case_id"] for s in _ST01_NEGATIVE])
def test_st01_negative_controls_fail_closed(scenario: dict[str, Any]) -> None:
    fixture = _load_fixture()
    payload, policy_override = _apply_negative_mutation(fixture, scenario["mutation"])
    expected = scenario["expected"]

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        if scenario["target"] == "generate_sbom":
            kwargs = {} if policy_override is None else {"policy_version": policy_override}
            with pytest.raises(T01_MOD.SbomValidationError) as exc_info:
                T01_MOD.generate_sbom(payload, **kwargs)
            assert exc_info.value.code.value == expected["failure_code"], scenario["case_id"]
            assert expected["error_substring"] in exc_info.value.message, scenario["case_id"]
        elif scenario["target"] == "validate_sbom_schema":
            errors = T01_MOD.validate_sbom_schema(payload)
            assert errors, scenario["case_id"]
            assert any(expected["error_substring"] in err for err in errors), (
                scenario["case_id"],
                errors,
            )
            with pytest.raises(T01_MOD.SbomValidationError) as exc_info:
                T01_MOD.assert_valid_sbom_schema(payload)
            assert exc_info.value.code.value == expected["failure_code"], scenario["case_id"]
        else:
            raise AssertionError(f"Unsupported negative target: {scenario['target']!r}")


# --------------------------------------------------- multi-runtime, lineage & isolation


def test_same_package_different_versions_across_runtimes_have_distinct_entries() -> None:
    fixture = _load_fixture()
    sbom = T01_MOD.generate_sbom(copy.deepcopy(fixture["synthetic_release_inventory"]))

    codec_entries = [p for p in sbom["packages"] if p["name"] == "uad-shared-codec-example"]
    assert len(codec_entries) == 2

    by_runtime = {p["runtime_id"]: p for p in codec_entries}
    assert set(by_runtime) == {"runtime-collector-py312", "runtime-api-py312"}

    collector = by_runtime["runtime-collector-py312"]
    api = by_runtime["runtime-api-py312"]
    assert collector["version"] == "1.2.0"
    assert api["version"] == "2.0.1"
    assert collector["bom_ref"] != api["bom_ref"]
    assert collector["purl"] != api["purl"]
    assert collector["hashes"]["sha256"] != api["hashes"]["sha256"]
    assert collector["shipped_artifact_path"] != api["shipped_artifact_path"]
    assert collector["capability_boundary"] == "passive_discovery"
    assert api["capability_boundary"] == "control_plane"


def test_evidence_lineage_and_unknown_license_round_trip_preserved() -> None:
    fixture = _load_fixture()
    generated = T01_MOD.generate_sbom(copy.deepcopy(fixture["synthetic_release_inventory"]))
    round_tripped = json.loads(T01_MOD.canonical_json_bytes(generated).decode("utf-8"))

    assert T01_MOD.validate_sbom_schema(round_tripped) == []

    for pkg in round_tripped["packages"]:
        evidence = pkg["evidence"]
        assert evidence["source_manifest"]
        assert evidence["source_record_id"]
        assert T01_MOD.ISO_UTC_RE.fullmatch(evidence["retrieval_date"])
        assert evidence["unverified_fields"] == sorted(set(evidence["unverified_fields"]))

    unknown = [p for p in round_tripped["packages"] if p["license"]["status"] == "unknown"]
    assert len(unknown) == 1
    assert unknown[0]["license"]["declared"] == "NOASSERTION"
    assert unknown[0]["license"]["concluded"] == "NOASSERTION"
    assert unknown[0]["license"]["unknown_reason"] == "upstream_manifest_omitted_license_field"
    assert unknown[0]["supplier"]["verified"] is False
    assert set(unknown[0]["evidence"]["unverified_fields"]) == {
        "license.concluded",
        "license.declared",
        "supplier.name",
    }


@pytest.mark.parametrize("forbidden_key", sorted(T01_MOD.FORBIDDEN_COLLECTION_KEYS))
def test_all_forbidden_collection_and_secret_keys_rejected_fail_closed(forbidden_key: str) -> None:
    fixture = _load_fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    inventory["packages"][0]["evidence"][forbidden_key] = "synthetic-test-placeholder-value"

    with pytest.raises(T01_MOD.SbomValidationError) as exc_info:
        T01_MOD.generate_sbom(inventory)
    assert exc_info.value.code == T01_MOD.SbomFailureCode.COLLECTION_BOUNDARY_VIOLATION

    bad_sbom = copy.deepcopy(fixture["golden_sbom"])
    bad_sbom["release"]["build_identity"][forbidden_key] = "synthetic-test-placeholder-value"
    errors = T01_MOD.validate_sbom_schema(bad_sbom)
    assert any(err.startswith("collection_boundary_violation") for err in errors)
