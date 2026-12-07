"""Offline stdlib-only contract tests for UAD-E16-WP20-T01-ST01 (#1253).

Exercises every synthetic notice-selection scenario, dev-vs-runtime manifest
comparison case, required license/attribution lineage check, and negative control
in ``tests/fixtures/security/notices.json`` and ``docs/security/notices.md``
against the parent T01 module
(``docs/security/e16_wp20_assemble_third_party_release_notices.py``).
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
    ROOT / "docs" / "security" / "e16_wp20_assemble_third_party_release_notices.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp20_assemble_third_party_release_notices.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "notices.json"
DOC_PATH = ROOT / "docs" / "security" / "notices.md"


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


T01_MOD = _load_module("uad_e16_wp20_t01_notices", PARENT_MODULE_PATH)
T01_TESTS = _load_module("uad_e16_wp20_t01_notice_tests", PARENT_TEST_PATH)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_spec() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _parse_marked_table(markdown: str, marker_name: str) -> list[list[str]]:
    pattern = re.compile(
        rf"<!--\s*BEGIN\s+{re.escape(marker_name)}\s*-->(.*?)<!--\s*END\s+{re.escape(marker_name)}\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, f"missing {marker_name} marker block"
    rows: list[list[str]] = []
    for raw_line in match.group(1).strip().splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue
        rows.append(cells)
    assert len(rows) >= 2, f"expected header and data rows in {marker_name}"
    return rows[1:]


def _resolve_manifest_item(extra_records: dict[str, Any], item_ref: Any) -> dict[str, Any]:
    if isinstance(item_ref, str):
        entry = extra_records[item_ref]
        if "manifest_component" in entry:
            return copy.deepcopy(entry["manifest_component"])
        return copy.deepcopy(entry)
    return copy.deepcopy(item_ref)


def _materialize_manifest_inputs(
    spec: dict[str, Any],
    scenario: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    rel = copy.deepcopy(spec["synthetic_release"])
    extra_records = spec["st01_notice_selection_cases"]["extra_synthetic_records"]

    meta = rel["release_meta"]
    runtime_manifest = rel["runtime_manifest_components"]
    dev_manifest = rel["dev_manifest_components"]
    licenses = rel["license_records"]
    attrs = rel["attribution_records"]
    texts = rel["notice_texts"]

    replace_dev_keys = set(scenario.get("replace_dev_keys", []))
    if replace_dev_keys:
        dev_manifest = [
            item
            for item in dev_manifest
            if f"{item['component_id']}@{item['version']}" not in replace_dev_keys
        ]

    for ref in scenario.get("extra_dev_components", []):
        dev_manifest.append(_resolve_manifest_item(extra_records, ref))

    for ref in scenario.get("extra_runtime_components", []):
        runtime_manifest.append(_resolve_manifest_item(extra_records, ref))

    for record_key in scenario.get("extra_evidence_records", []):
        bundle = copy.deepcopy(extra_records[record_key])
        comp = bundle["manifest_component"]
        comp_key = f"{comp['component_id']}@{comp['version']}"
        licenses.append(bundle["license_record"])
        attrs.append(bundle["attribution_record"])
        texts[comp_key] = bundle["notice_text_entry"]

    drop_licenses = set(scenario.get("drop_license_keys", []))
    if drop_licenses:
        licenses = [
            rec
            for rec in licenses
            if f"{rec['component_id']}@{rec['version']}" not in drop_licenses
        ]

    return meta, runtime_manifest, dev_manifest, licenses, attrs, texts


# --------------------------------------------------- layout, hygiene & doc-sync


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    spec = _load_spec()
    assert "UAD-E16-WP20-T01-ST01" in spec["issue_refs"]
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    assert spec["no_key_material_committed"] is True

    st01 = spec["st01_notice_selection_cases"]
    assert st01["issue"] == 1253
    assert st01["parent_issue"] == 1222
    assert st01["work_item"] == "UAD-E16-WP20-T01-ST01"
    assert st01["synthetic_only"] is True

    # Parent T01 invariants remain intact.
    T01_TESTS.test_fixture_metadata_is_synthetic_and_software_catalog_scoped()
    T01_TESTS.test_doc_sync_notice_selection_rules_matches_fixture()
    T01_TESTS.test_doc_sync_demo_release_notices_matches_fixture()
    T01_TESTS.test_doc_sync_failure_codes_matches_fixture_and_enum()


def test_doc_sync_st01_selection_rules_and_scenario_matrices() -> None:
    spec = _load_spec()
    doc = _load_doc()

    assert "UAD-E16-WP20-T01-ST01" in doc
    assert "#1253" in doc
    assert "test_e16_wp20_st01_define_notice_selection_rules.py" in doc

    # §2 notice-selection-rules aligns exactly with T01_MOD scope sets.
    selection_rules = T01_MOD.parse_notice_selection_rules_from_doc(doc)
    assert selection_rules == spec["notice_selection_rules"]
    doc_scopes = {row["distribution_scope"] for row in selection_rules}
    assert doc_scopes == set(T01_MOD.ALLOWED_DISTRIBUTION_SCOPES)
    assert {
        row["distribution_scope"]
        for row in selection_rules
        if row["included_in_runtime_notices"] is True
    } == set(T01_MOD.INCLUDED_RUNTIME_SCOPES)
    assert {
        row["distribution_scope"]
        for row in selection_rules
        if row["included_in_runtime_notices"] is False
    } == set(T01_MOD.UNSHIPPED_EXCLUDED_SCOPES)

    # §6 component-selection matrix matches fixture scenarios 1:1.
    comp_rows = _parse_marked_table(doc, "st01-component-selection-matrix")
    comp_scenarios = spec["st01_notice_selection_cases"]["component_selection_scenarios"]
    assert len(comp_rows) == len(comp_scenarios)
    for row, scenario in zip(comp_rows, comp_scenarios, strict=True):
        expected = scenario["expected"]
        expected_inc = (
            "n/a"
            if expected["include_in_notices"] is None
            else str(expected["include_in_notices"]).lower()
        )
        expected_err = expected["error_code"] or "none"
        assert row == [
            scenario["case_id"],
            scenario["kind"],
            scenario["component"]["distribution_scope"],
            expected["status"],
            expected_inc,
            expected_err,
        ]

    # §6 manifest-comparison matrix matches fixture scenarios 1:1.
    cmp_rows = _parse_marked_table(doc, "st01-manifest-comparison-matrix")
    cmp_scenarios = spec["st01_notice_selection_cases"]["manifest_comparison_scenarios"]
    assert len(cmp_rows) == len(cmp_scenarios)
    for row, scenario in zip(cmp_rows, cmp_scenarios, strict=True):
        expected = scenario["expected"]
        assert row == [
            scenario["case_id"],
            scenario["kind"],
            str(expected["identical_notice_scope"]).lower(),
            expected["status"],
            expected["error_code"] or "none",
        ]


# --------------------------------------------------- ST01 component selection rules


_SPEC_SNAPSHOT = _load_spec()
_COMP_SCENARIOS = _SPEC_SNAPSHOT["st01_notice_selection_cases"]["component_selection_scenarios"]
_CMP_SCENARIOS = _SPEC_SNAPSHOT["st01_notice_selection_cases"]["manifest_comparison_scenarios"]


@pytest.mark.parametrize("scenario", _COMP_SCENARIOS, ids=[s["case_id"] for s in _COMP_SCENARIOS])
def test_st01_component_selection_rules(scenario: dict[str, Any]) -> None:
    expected = scenario["expected"]
    component = copy.deepcopy(scenario["component"])
    opt_in = bool(scenario["compute_opt_in_enabled"])

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        if expected["status"] == "evaluated":
            decision = T01_MOD.evaluate_component_selection(
                component, compute_opt_in_enabled=opt_in
            )
            assert decision.include_in_notices is expected["include_in_notices"], scenario["case_id"]
            assert decision.shipped_in_release is expected["shipped_in_release"], scenario["case_id"]
            assert decision.exclusion_reason == expected["exclusion_reason"], scenario["case_id"]
        else:
            with pytest.raises(T01_MOD.NoticeComplianceError) as exc_info:
                T01_MOD.evaluate_component_selection(component, compute_opt_in_enabled=opt_in)
            assert exc_info.value.code.value == expected["error_code"], scenario["case_id"]


# --------------------------------------------------- ST01 dev vs runtime manifest comparison


@pytest.mark.parametrize("scenario", _CMP_SCENARIOS, ids=[s["case_id"] for s in _CMP_SCENARIOS])
def test_st01_dev_and_runtime_manifest_comparison_and_lineage(scenario: dict[str, Any]) -> None:
    spec = _load_spec()
    meta, runtime_manifest, dev_manifest, licenses, attrs, texts = _materialize_manifest_inputs(
        spec, scenario
    )
    opt_in = bool(scenario["compute_opt_in_enabled"])
    expected = scenario["expected"]

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        if expected["status"] == "matched":
            comparison = T01_MOD.compare_dev_and_runtime_manifests(
                dev_manifest, runtime_manifest, compute_opt_in_enabled=opt_in
            )
            assert comparison["identical_notice_scope"] is expected["identical_notice_scope"]
            assert comparison["dev_included_keys"] == expected["included_keys"]
            assert comparison["runtime_included_keys"] == expected["included_keys"]
            assert comparison["dev_excluded_keys"] == expected["dev_excluded_keys"]

            dev_bundle = T01_MOD.assemble_release_notices(
                meta, dev_manifest, licenses, attrs, texts, compute_opt_in_enabled=opt_in
            )
            rt_bundle = T01_MOD.assemble_release_notices(
                meta, runtime_manifest, licenses, attrs, texts, compute_opt_in_enabled=opt_in
            )

            assert dev_bundle.notice_bundle_text == rt_bundle.notice_bundle_text
            assert dev_bundle.notice_bundle_sha256 == rt_bundle.notice_bundle_sha256
            assert dev_bundle.notice_index["components"] == rt_bundle.notice_index["components"]
            assert dev_bundle.attachments == rt_bundle.attachments
            assert (
                dev_bundle.release_evidence["included_component_keys"]
                == expected["included_keys"]
            )
            assert (
                rt_bundle.release_evidence["included_component_keys"]
                == expected["included_keys"]
            )

            # Verify every distributed component records required license & attribution refs.
            for entry in dev_bundle.entries:
                assert entry.source_license_ref
                assert entry.source_attribution_ref
                assert entry.license_text_ref
                assert T01_MOD.is_sha256_digest(entry.license_text_digest)
                assert T01_MOD.is_immutable_revision(entry.source_revision)
                assert entry.retained_copyright_text
                assert entry.unverified_fields == ()

            # Unshipped / dev-only packages never leak into NOTICE.txt or index components.
            included_set = set(expected["included_keys"])
            for excluded_key in expected["dev_excluded_keys"]:
                assert excluded_key not in included_set
                comp_name = excluded_key.split("@", 1)[0]
                assert comp_name not in dev_bundle.notice_bundle_text
                assert comp_name not in rt_bundle.notice_bundle_text
        else:
            with pytest.raises(T01_MOD.NoticeComplianceError) as exc_info:
                comparison = T01_MOD.compare_dev_and_runtime_manifests(
                    dev_manifest, runtime_manifest, compute_opt_in_enabled=opt_in
                )
                assert comparison["identical_notice_scope"] is True
                T01_MOD.assemble_release_notices(
                    meta, runtime_manifest, licenses, attrs, texts, compute_opt_in_enabled=opt_in
                )
            assert exc_info.value.code.value == expected["error_code"], scenario["case_id"]


# --------------------------------------------------- ST01 edge cases & fail-closed guards


def test_st01_bundled_and_referenced_duplicate_keeps_bundled_precedence() -> None:
    spec = _load_spec()
    rel = copy.deepcopy(spec["synthetic_release"])
    meta = rel["release_meta"]
    licenses = rel["license_records"]
    attrs = rel["attribution_records"]
    texts = rel["notice_texts"]

    manifest = [
        {
            "component_id": "synth-tls-shim",
            "version": "3.1.0",
            "distribution_scope": "referenced_runtime",
            "shipped_in_release": True,
            "notice_obligation": "required",
            "runtime_id": "runtime-collector-py312",
            "shipped_artifact_path": "runtimes/collector/lib/libsynth_tls_shim.so.3",
            "source_collection": "software_catalog",
        },
        {
            "component_id": "synth-tls-shim",
            "version": "3.1.0",
            "distribution_scope": "bundled_runtime",
            "shipped_in_release": True,
            "notice_obligation": "required",
            "runtime_id": "runtime-worker-py312",
            "shipped_artifact_path": "runtimes/worker/vendor/libsynth_tls_shim.so.3",
            "source_collection": "software_catalog",
        },
    ]

    bundle = T01_MOD.assemble_release_notices(meta, manifest, licenses, attrs, texts)
    assert len(bundle.entries) == 1
    entry = bundle.entries[0]
    assert entry.distribution_scope == "bundled_runtime"
    assert entry.shipped_in_runtimes == ("runtime-collector-py312", "runtime-worker-py312")


def test_st01_conflicting_scope_on_duplicate_component_fails_closed() -> None:
    spec = _load_spec()
    rel = copy.deepcopy(spec["synthetic_release"])
    meta = rel["release_meta"]
    licenses = rel["license_records"]
    attrs = rel["attribution_records"]
    texts = rel["notice_texts"]

    manifest = [
        copy.deepcopy(rel["runtime_manifest_components"][0]),
        {
            "component_id": "synth-json-codec",
            "version": "1.2.0",
            "distribution_scope": "compute_opt_in_optional",
            "shipped_in_release": True,
            "notice_obligation": "required",
            "runtime_id": "runtime-compute-opt",
            "shipped_artifact_path": "runtimes/compute/synth_json_codec-1.2.0.whl",
            "source_collection": "software_catalog",
        },
    ]
    with pytest.raises(T01_MOD.NoticeComplianceError) as exc_info:
        T01_MOD.assemble_release_notices(
            meta, manifest, licenses, attrs, texts, compute_opt_in_enabled=True
        )
    assert exc_info.value.code == T01_MOD.NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION


def test_st01_manifest_comparison_detects_runtime_scope_drift() -> None:
    spec = _load_spec()
    rel = copy.deepcopy(spec["synthetic_release"])
    dev_manifest = rel["dev_manifest_components"]
    runtime_without_tls = [
        item for item in rel["runtime_manifest_components"] if item["component_id"] != "synth-tls-shim"
    ]
    comparison = T01_MOD.compare_dev_and_runtime_manifests(dev_manifest, runtime_without_tls)
    assert comparison["identical_notice_scope"] is False
    assert "synth-tls-shim@3.1.0" in comparison["dev_included_keys"]
    assert "synth-tls-shim@3.1.0" not in comparison["runtime_included_keys"]
