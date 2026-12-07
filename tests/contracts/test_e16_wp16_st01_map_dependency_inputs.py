"""Offline stdlib-only contract tests for UAD-E16-WP16-T01-ST01 (#1245).

Exercises every component lockfile inventory entry, package-manager resolution
metadata record, multi-version parent preservation case, diamond dependency
graph with a transitive advisory, and negative control in
``tests/fixtures/security/dependency-scanning.json`` and
``docs/security/dependency-scanning.md`` against the parent T01 module
(``docs/security/e16_wp16_lock_bound_dependency_checking.py``).

Python 3.12+ stdlib + pytest only. 100% offline, synthetic fixtures only.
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
    ROOT / "docs" / "security" / "e16_wp16_lock_bound_dependency_checking.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp16_lock_bound_dependency_checking.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "dependency-scanning.json"
DOC_PATH = ROOT / "docs" / "security" / "dependency-scanning.md"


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


T01_MOD = _load_module("e16_wp16_lock_bound_dependency_checking", PARENT_MODULE_PATH)
T01_TESTS = _load_module("uad_e16_wp16_t01_dependency_tests", PARENT_TEST_PATH)

DependencyCheckError = T01_MOD.DependencyCheckError
DependencyCheckReasonCode = T01_MOD.DependencyCheckReasonCode
DependencyGraph = T01_MOD.DependencyGraph
assert_collection_boundary = T01_MOD.assert_collection_boundary
canonical_advisory_snapshot_body = T01_MOD.canonical_advisory_snapshot_body
canonical_lockfile_body = T01_MOD.canonical_lockfile_body
compute_canonical_sha256 = T01_MOD.compute_canonical_sha256
parse_lock_inventory_from_doc = T01_MOD.parse_lock_inventory_from_doc
parse_reason_codes_from_doc = T01_MOD.parse_reason_codes_from_doc
scan_lock_snapshot = T01_MOD.scan_lock_snapshot
validate_lock_inventory_entry = T01_MOD.validate_lock_inventory_entry

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

FORBIDDEN_KEY_NAMES = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "passwd",
        "private_key",
        "secret",
        "token",
        "device_id",
        "tenant_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
    }
)


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _offline_guard():
    return (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    )


def _apply_graph_mutation(snapshot: dict[str, Any], mutation: str) -> dict[str, Any]:
    mutated = copy.deepcopy(snapshot)
    if mutation == "none":
        return mutated
    if mutation == "duplicate_first_node":
        mutated["nodes"].append(copy.deepcopy(mutated["nodes"][0]))
        return mutated
    if mutation == "missing_parent_ref":
        mutated["nodes"][1]["parent_ids"] = ["nonexistent-parent@0.0.0#production"]
        return mutated
    if mutation == "missing_root_ref":
        mutated["roots"]["production"] = ["nonexistent-root@0.0.0#production"]
        return mutated
    if mutation == "invalid_node_scope":
        mutated["nodes"][1]["scope"] = "staging_unscoped"
        return mutated
    if mutation == "inject_device_id":
        mutated["device_id"] = "synthetic-device-example-01"
        return mutated
    if mutation == "inject_tenant_id":
        mutated["nodes"][0]["tenant_id"] = "synthetic-tenant-example-01"
        return mutated
    raise AssertionError(f"Unknown mutation: {mutation!r}")


_FX_SNAPSHOT = _fixture()
_ST01 = _FX_SNAPSHOT["st01_dependency_input_cases"]
_INVENTORY_ENTRIES = _FX_SNAPSHOT["lock_inventory"]
_INVENTORY_NEG_CONTROLS = _ST01["inventory_negative_controls"]
_GRAPH_NEG_CONTROLS = _ST01["graph_negative_controls"]


# --------------------------------------------------- layout, hygiene & doc-sync


def test_layout_synthetic_markers_secret_hygiene_and_parent_invariants() -> None:
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    fixture = _fixture()
    assert "UAD-E16-WP16-T01-ST01" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["offline_only"] is True
    assert fixture["no_live_network_calls"] is True

    st01 = fixture["st01_dependency_input_cases"]
    assert st01["issue"] == 1245
    assert st01["parent_issue"] == 1218
    assert st01["work_item"] == "UAD-E16-WP16-T01-ST01"
    assert st01["synthetic_only"] is True
    assert st01["contains_real_pii_or_serials"] is False
    assert st01["offline_only"] is True
    assert st01["no_live_network_calls"] is True

    # Ensure no forbidden unit/user/credential keys appear anywhere in the fixture.
    found_keys: set[str] = set()

    def _collect_keys(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                found_keys.add(str(k).lower())
                _collect_keys(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect_keys(item)

    _collect_keys(fixture)
    assert not (found_keys & FORBIDDEN_KEY_NAMES), sorted(found_keys & FORBIDDEN_KEY_NAMES)
    assert_collection_boundary(fixture)

    # Parent T01 invariants remain intact.
    T01_TESTS.test_fixture_is_synthetic_offline_and_free_of_forbidden_keys()
    T01_TESTS.test_doc_tables_match_fixture_exact_parity()


def test_doc_sync_st01_inventory_and_reason_codes() -> None:
    fixture = _fixture()
    doc = _doc()

    assert "UAD-E16-WP16-T01-ST01" in doc
    assert "#1245" in doc
    assert parse_lock_inventory_from_doc(doc) == fixture["lock_inventory"]
    assert parse_reason_codes_from_doc(doc) == fixture["reason_codes"]


# --------------------------------------------------- ST01: lockfile inventory & metadata


@pytest.mark.parametrize(
    "entry",
    _INVENTORY_ENTRIES,
    ids=[item["component_id"] for item in _INVENTORY_ENTRIES],
)
def test_component_lock_inventory_and_resolution_metadata(entry: dict[str, Any]) -> None:
    validate_lock_inventory_entry(entry)
    assert entry["component_id"].endswith("-synthetic")
    assert entry["lockfile_path"]
    assert entry["package_manager"] in {"uv", "pnpm", "cargo"}
    assert entry["lockfile_format"]
    assert entry["resolution_algorithm"]
    if "optional_compute" in entry["root_scopes"]:
        assert entry["compute_opt_in_required"] is True


def test_inventory_covers_package_managers_and_collection_boundaries() -> None:
    fixture = _fixture()
    inventory = fixture["lock_inventory"]
    by_component = {item["component_id"]: item for item in inventory}

    assert {item["package_manager"] for item in inventory} == {"uv", "pnpm", "cargo"}
    assert {item["resolution_algorithm"] for item in inventory} == {
        "pubgrub_sat_deterministic",
        "pnpm_content_addressable_graph",
        "cargo_resolver_v2",
    }
    assert by_component["uad-dashboard-synthetic"]["lockfile_path"] == "apps/dashboard/pnpm-lock.yaml"
    assert by_component["uad-dashboard-synthetic"]["lockfile_format"] == "pnpm_lockfile_v9"
    assert by_component["uad-collector-passive-synthetic"]["lockfile_path"] == "collectors/passive/Cargo.lock"
    assert by_component["uad-collector-passive-synthetic"]["lockfile_format"] == "cargo_lock_v3"
    assert by_component["uad-compute-worker-synthetic"]["root_scopes"] == ["optional_compute", "development"]
    assert by_component["uad-compute-worker-synthetic"]["compute_opt_in_required"] is True
    assert by_component["uad-catalog-matcher-synthetic"]["collection_boundary"] == "software_catalog_only"


# --------------------------------------------------- ST01: diamond graphs & multi-version parents


def test_parent_diamond_transitive_advisory_and_duplicate_versions() -> None:
    T01_TESTS.test_diamond_dependency_traversal_with_transitive_advisory_st01()
    T01_TESTS.test_duplicate_versions_stay_distinct_and_separate_prod_vs_dev_scopes()


def test_st01_pnpm_diamond_multiversion_traversal_and_advisory() -> None:
    fixture = _fixture()
    st01 = fixture["st01_dependency_input_cases"]
    adv_snap = st01["st01_advisory_snapshot"]
    snap = st01["ecosystem_lock_snapshots"]["pnpm_diamond_multiversion"]

    assert (
        compute_canonical_sha256(canonical_advisory_snapshot_body(adv_snap))
        == adv_snap["advisory_snapshot_digest_sha256"]
    )
    assert (
        compute_canonical_sha256(canonical_lockfile_body(snap))
        == snap["lockfile_digest_sha256"]
    )

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        prod_report = scan_lock_snapshot(snap, adv_snap, scope="production")

    assert prod_report.scan_status == "vulnerable"
    assert prod_report.release_gate_blocked is True
    assert prod_report.unresolved_visible is False
    assert len(prod_report.findings) == 1

    finding = prod_report.findings[0]
    assert finding.advisory_id == "GHSA-0000-test-5005"
    assert finding.package_name == "example-query-codec"
    assert finding.ecosystem == "npm"
    assert finding.resolved_version == "0.8.4"
    assert finding.affected_paths == (
        (
            "uad-dashboard-synthetic@1.0.0#production",
            "example-router@3.1.0#production",
            "example-query-codec@0.8.4#production",
        ),
        (
            "uad-dashboard-synthetic@1.0.0#production",
            "example-state-store@2.0.0#production",
            "example-query-codec@0.8.4#production",
        ),
    )

    ui_tokens = [n for n in prod_report.traversed_nodes if n.package_name == "example-ui-tokens"]
    assert {(n.resolved_version, n.parent_ids) for n in ui_tokens} == {
        ("1.2.0", ("example-router@3.1.0#production",)),
        ("2.0.0", ("example-state-store@2.0.0#production",)),
    }


def test_st01_cargo_build_vs_production_scopes_and_distinct_parents() -> None:
    fixture = _fixture()
    st01 = fixture["st01_dependency_input_cases"]
    adv_snap = st01["st01_advisory_snapshot"]
    snap = st01["ecosystem_lock_snapshots"]["cargo_build_vs_production_scopes"]

    assert (
        compute_canonical_sha256(canonical_lockfile_body(snap))
        == snap["lockfile_digest_sha256"]
    )

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        prod_report = scan_lock_snapshot(snap, adv_snap, scope="production")
        build_report = scan_lock_snapshot(snap, adv_snap, scope="build")

    assert prod_report.scan_status == "verified_clean"
    assert prod_report.release_gate_blocked is False
    assert prod_report.findings == ()

    assert build_report.scan_status == "vulnerable"
    assert build_report.release_gate_blocked is True
    assert len(build_report.findings) == 1
    finding = build_report.findings[0]
    assert finding.advisory_id == "GHSA-0000-test-6006"
    assert finding.package_name == "example-bitflags"
    assert finding.ecosystem == "crates.io"
    assert finding.resolved_version == "1.3.2"
    assert finding.scope == "build"
    assert finding.affected_paths == (
        (
            "uad-collector-build-gen@0.2.0#build",
            "example-proc-macro@0.4.1#build",
            "example-bitflags@1.3.2#build",
        ),
    )

    all_nodes = DependencyGraph(snap).traverse_scope("all")
    bitflags_nodes = [n for n in all_nodes if n.package_name == "example-bitflags"]
    assert {(n.resolved_version, n.scope, n.parent_ids) for n in bitflags_nodes} == {
        ("2.5.0", "production", ("example-net-probe@1.3.0#production",)),
        ("1.3.2", "build", ("example-proc-macro@0.4.1#build",)),
    }


def test_st01_uv_multiversion_diamond_advisory_hits_only_vulnerable_version() -> None:
    fixture = _fixture()
    st01 = fixture["st01_dependency_input_cases"]
    adv_snap = st01["st01_advisory_snapshot"]
    snap = st01["ecosystem_lock_snapshots"]["uv_multiversion_diamond"]

    assert (
        compute_canonical_sha256(canonical_lockfile_body(snap))
        == snap["lockfile_digest_sha256"]
    )

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        report = scan_lock_snapshot(snap, adv_snap, scope="production")

    assert report.scan_status == "vulnerable"
    assert report.release_gate_blocked is True
    assert len(report.findings) == 1

    finding = report.findings[0]
    assert finding.advisory_id == "GHSA-0000-test-7007"
    assert finding.package_name == "example-semver-core"
    assert finding.resolved_version == "1.1.0"
    assert finding.affected_paths == (
        (
            "uad-catalog-matcher-synthetic@1.2.0#production",
            "example-alias-index@1.2.0#production",
            "example-semver-core@1.1.0#production",
        ),
        (
            "uad-catalog-matcher-synthetic@1.2.0#production",
            "example-matcher-engine@1.0.0#production",
            "example-semver-core@1.1.0#production",
        ),
    )

    semver_nodes = [n for n in report.traversed_nodes if n.package_name == "example-semver-core"]
    assert {(n.resolved_version, n.parent_ids) for n in semver_nodes} == {
        (
            "1.1.0",
            ("example-matcher-engine@1.0.0#production", "example-alias-index@1.2.0#production"),
        ),
        ("2.0.0", ("example-catalog-client@3.0.0#production",)),
    }


def test_st01_optional_compute_requires_explicit_opt_in() -> None:
    T01_TESTS.test_optional_compute_scope_requires_explicit_opt_in()


# --------------------------------------------------- ST01: negative controls


@pytest.mark.parametrize(
    "control",
    _INVENTORY_NEG_CONTROLS,
    ids=[c["case_id"] for c in _INVENTORY_NEG_CONTROLS],
)
def test_st01_inventory_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    fixture = _fixture()
    entry = copy.deepcopy(fixture["lock_inventory"][0])
    for field in control["remove_fields"]:
        entry.pop(field, None)
    for key, val in control["overrides"].items():
        entry[key] = copy.deepcopy(val)
    if "inject_forbidden_key" in control:
        entry[control["inject_forbidden_key"]] = "synthetic-forbidden-placeholder-01"

    with pytest.raises(DependencyCheckError) as exc_info:
        validate_lock_inventory_entry(entry)
    assert exc_info.value.reason_code.value == control["expected_reason_code"], control["case_id"]


@pytest.mark.parametrize(
    "control",
    _GRAPH_NEG_CONTROLS,
    ids=[c["case_id"] for c in _GRAPH_NEG_CONTROLS],
)
def test_st01_graph_negative_controls_fail_closed_or_stay_visible(
    control: dict[str, Any],
) -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    base_name = control.get("base_snapshot", "clean_shipped_lock_set")
    snap = _apply_graph_mutation(fixture["lock_snapshots"][base_name], control["mutation"])

    guard1, guard2 = _offline_guard()
    if control["expected_mode"] == "raises":
        with guard1, guard2, pytest.raises(DependencyCheckError) as exc_info:
            scan_lock_snapshot(
                snap,
                adv_snap,
                scope=control["target_scope"],
                compute_opt_in_granted=control["compute_opt_in_granted"],
            )
        assert exc_info.value.reason_code.value == control["expected_reason_code"], control["case_id"]
    elif control["expected_mode"] == "scan_report_unresolved":
        with guard1, guard2:
            report = scan_lock_snapshot(
                snap,
                adv_snap,
                scope=control["target_scope"],
                compute_opt_in_granted=control["compute_opt_in_granted"],
            )
        assert report.scan_status == "unresolved"
        assert report.unresolved_visible is True
        assert report.release_gate_blocked is True
        assert control["expected_reason_code"] in report.unresolved_reasons
    else:
        raise AssertionError(f"Unknown expected_mode: {control['expected_mode']!r}")
