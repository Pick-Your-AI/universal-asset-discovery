"""Offline contract verification suite for UAD-E12-WP10-T01-ST02 (#922).

Verifies the software matching contract (``docs/architecture/contracts/e12-10-matching-software.md``)
and parent T01 implementation (``services/ingest/matching/software/matching_software.py``, #902)
against the sibling ST01 fixtures (``tests/fixtures/uad/e12/matching/software/``, #921) and
parent T01 fixtures (``services/ingest/matching/software/matching-software-fixtures.json``).

Package-specific invariant:
  Separate same display name across publishers or ecosystems; preserve aliases
  and unconfirmed license conclusions.

Python 3.12+ standard library only (plus pytest test runner), 100% offline,
zero network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import inspect
import json
from pathlib import Path
import socket
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "matching" / "software"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"

PARENT_DIR = ROOT / "services" / "ingest" / "matching" / "software"
PARENT_MATCHER_PATH = PARENT_DIR / "matching_software.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "matching-software-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_ingest_matching_software.py"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp10_st01_software_matching.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-10-matching-software.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_matcher_module():
    module_name = "e12_wp10_st02_matching_software"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MATCHER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


matching_software = _load_matcher_module()

ST01_CASES_DATA = matching_software.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA = matching_software.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES = ST01_CASES_DATA["cases"]
ST01_CONTROLS = ST01_CONTROLS_DATA["controls"]
ST01_REFUSAL_CONTROLS = ST01_CONTROLS_DATA["refusal_controls"]
ST01_CATALOG_BOUNDARY_CONTROLS = ST01_CONTROLS_DATA["catalog_boundary_controls"]
PARENT_CASES = PARENT_FIXTURE_DATA["cases"]


def _build_st01_matcher():
    return matching_software.build_from_fixture(ST01_CASES_DATA)


def _build_parent_matcher():
    return matching_software.build_from_fixture(PARENT_FIXTURE_DATA)


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Inventory capabilities in the contract/dependencies not exercised by ST01 fixtures."""
    registered_ecosystems = {p["ecosystem"] for p in ST01_CASES_DATA["products"]}
    observed_ecosystems = {
        c["observation"].get("product", {}).get("ecosystem")
        for c in ST01_CASES
        if c["observation"].get("product", {}).get("ecosystem") is not None
    }
    alias_scopes = {op.get("scope") for op in ST01_CASES_DATA["alias_operations"]}
    alias_origins = {op.get("claim_origin") for op in ST01_CASES_DATA["alias_operations"]}
    alias_languages = {
        op.get("language")
        for op in ST01_CASES_DATA["alias_operations"]
        if op.get("language") is not None
    }
    observed_product_ids = {
        c["observation"].get("product", {}).get("product_id")
        for c in ST01_CASES
        if c["observation"].get("product", {}).get("product_id") is not None
    }
    registered_product_ids = {p["product_id"] for p in ST01_CASES_DATA["products"]}

    gaps: list[dict[str, str]] = []

    if "rpm" not in registered_ecosystems:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ECOSYSTEM-RPM-MATCH",
                "area": "matching_software.PACKAGE_TO_VERSION_ECOSYSTEM['rpm']",
                "detail": (
                    f"ST01 only sends rpm on unknown/negative observations "
                    f"(registered={sorted(registered_ecosystems)}, observed={sorted(observed_ecosystems)}); "
                    "positive rpm product+version matching is unexercised by ST01 fixtures."
                ),
            }
        )

    for opaque_eco in ("brew", "macos_bundle"):
        if opaque_eco not in registered_ecosystems and opaque_eco not in observed_ecosystems:
            gaps.append(
                {
                    "capability_id": f"UNEXERCISED-ECOSYSTEM-{opaque_eco.upper()}",
                    "area": f"matching_software.PACKAGE_TO_VERSION_ECOSYSTEM['{opaque_eco}']",
                    "detail": (
                        f"Opaque ecosystem '{opaque_eco}' (exact-raw-only equality and "
                        "'unmatched_opaque'/'opaque_no_coercion') is absent from ST01 fixtures."
                    ),
                }
            )

    if "pep440" not in registered_ecosystems and "pep440" not in observed_ecosystems:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ECOSYSTEM-PEP440",
                "area": "versions.VALID_ECOSYSTEMS['pep440']",
                "detail": (
                    "pep440 is supported in SoftwareVersionMatcher/versions.py and falls back "
                    "by identity in matching_software, but is unexercised in ST01 fixtures."
                ),
            }
        )

    if "package" not in alias_scopes:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ALIAS-SCOPE-PACKAGE",
                "area": "SoftwareAliasRegistry(scope='package')",
                "detail": (
                    f"ST01 aliases use scopes {sorted(alias_scopes)}; 'package' scope is "
                    "unexercised and matching_software hardcodes scope='product' on lookup."
                ),
            }
        )

    if "inferred" not in alias_origins:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ALIAS-ORIGIN-INFERRED",
                "area": "SoftwareAliasRegistry(claim_origin='inferred')",
                "detail": (
                    f"ST01 aliases use claim_origin values {sorted(alias_origins)}; "
                    "'inferred' origin is unexercised in ST01 fixtures."
                ),
            }
        )

    if not alias_languages:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ALIAS-LANGUAGE-QUALIFIER",
                "area": "SoftwareAliasRegistry(language=...)",
                "detail": (
                    "Localized alias 'language' metadata is unexercised in ST01 fixtures "
                    "and not forwarded by matching_software.match()."
                ),
            }
        )

    if observed_product_ids <= registered_product_ids:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-UNKNOWN-EXPLICIT-PRODUCT-ID",
                "area": "matching_software.SoftwareIngestMatcher.match(product_id_not_found)",
                "detail": (
                    "ST01 only provides registered explicit product_id values; unknown explicit "
                    "product_id path (matching_software.py line 119 calling _record with 8 args "
                    "vs 10 required args) is unexercised by ST01 fixtures."
                ),
            }
        )

    gaps.extend(
        [
            {
                "capability_id": "UNEXERCISED-SHARED-DISPLAY-NAME-EXACT-COLLISION",
                "area": "matching_software.SoftwareIngestMatcher.match(shared_display_name)",
                "detail": (
                    "ST01 catalog has unique (publisher_id, name, ecosystem) tuples, so the "
                    "len(exact) > 1 ('shared_display_name') branch is unexercised by ST01."
                ),
            },
            {
                "capability_id": "UNEXERCISED-UNMATCHED-OR-MISSING-VERSION-ON-MATCHED-PRODUCT",
                "area": "matching_software.SoftwareIngestMatcher.match(version_outcome='unmatched'|None)",
                "detail": (
                    "ST01 does not test a matched product with an unknown version string "
                    "('no_catalog_version'), missing version (None), or mismatched build_id."
                ),
            },
            {
                "capability_id": "UNEXERCISED-POSTGRES-AND-COLLECTOR-RUNTIME",
                "area": "user_data/software_catalog PostgreSQL persistence & live collector I/O",
                "detail": (
                    "ST01/T01 run strictly offline in-memory with synthetic JSON fixtures; live "
                    "PostgreSQL schema separation, RLS policies, and collector transport are unexercised."
                ),
            },
        ]
    )
    return gaps


def test_contract_artifacts_layout_and_synthetic_boundaries() -> None:
    """Verify required docs, modules, fixtures, and flat-module / synthetic guarantees."""
    for path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PARENT_MATCHER_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
    ):
        assert path.exists(), f"Missing expected contract artifact: {path}"

    # Repo flat-module & non-package directory rules.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (PARENT_DIR / "__init__.py").exists()

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for required_phrase in (
        "1.0.0",
        "Tenant-side split",
        "Exact product identity",
        "Alias fallback",
        "unconfirmed",
        "flatpak, Debian and Windows",
    ):
        assert required_phrase in contract_text, f"Contract doc missing '{required_phrase}'"

    assert matching_software.CONTRACT_VERSION == "1.0.0"
    assert matching_software.INGEST_ALGORITHM_REVISION == "1.0.0"
    assert ST01_CASES_DATA["contract"] == "uad.e12.matching.software"
    assert ST01_CASES_DATA["contract_version"] == "1.0.0"
    assert ST01_CASES_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert all(c.get("synthetic") is True for c in ST01_CASES)
    assert all(c.get("synthetic") is True for c in ST01_CONTROLS)
    assert all(c.get("synthetic") is True for c in ST01_REFUSAL_CONTROLS)
    assert all(c.get("synthetic") is True for c in ST01_CATALOG_BOUNDARY_CONTROLS)


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_positive_cases_contract(case: dict[str, Any]) -> None:
    """Execute every ST01 fixture case against the parent T01 SoftwareIngestMatcher."""
    matcher = _build_st01_matcher()
    before = copy.deepcopy(case["observation"])
    result = matcher.match(case["observation"])
    expected = case["expected"]

    assert result["tenant_id"] == before["tenant_id"]
    assert result["device_id"] == before["device_id"]
    assert result["observation_id"] == before["observation_id"]
    assert result["unit_identifiers"] == (before.get("unit") or {})

    assert result["product_id"] == expected["product_id"], case["case_id"]
    assert result["version_id"] == expected["version_id"], case["case_id"]
    assert result["build_id"] == expected["build_id"], case["case_id"]
    assert result["candidate_builds"] == expected["candidate_builds"], case["case_id"]
    assert result["candidate_products"] == expected["candidate_products"], case["case_id"]
    assert result["conflict"] is expected["conflict"], case["case_id"]
    assert result["license_state"] == expected["license_state"], case["case_id"]
    assert result["quality_state"] == expected["quality_state"], case["case_id"]

    assert result["match"]["method"] == expected["match_method"], case["case_id"]
    assert result["match"]["version_method"] == expected["version_method"], case["case_id"]
    assert result["match"]["version_outcome"] == expected["version_outcome"], case["case_id"]
    assert result["match"]["ingest_algorithm_revision"] == matching_software.INGEST_ALGORITHM_REVISION
    assert result["match"]["catalog_algorithm_revision"] == matching_software.CONTRACT_VERSION

    assert case["observation"] == before
    assert len(matcher.queries) == 1
    assert set(matcher.queries[0]) <= set(matching_software.QUERY_FIELDS)
    assert all(matching_software.find_forbidden_keys(q) == [] for q in matcher.queries)


@pytest.mark.parametrize("case", PARENT_CASES, ids=[c["case_id"] for c in PARENT_CASES])
def test_parent_t01_fixture_cases_contract(case: dict[str, Any]) -> None:
    """Verify the parent T01 fixture suite remains satisfied alongside ST01."""
    matcher = _build_parent_matcher()
    before = copy.deepcopy(case["observation"])
    result = matcher.match(case["observation"])
    expected = case["expected"]

    assert result["product_id"] == expected["product_id"], case["case_id"]
    assert result["version_id"] == expected.get("version_id"), case["case_id"]
    assert result["conflict"] is expected["conflict"], case["case_id"]
    if "license_state" in expected:
        assert result["license_state"] == expected["license_state"], case["case_id"]
    if "candidate_products" in expected:
        assert result["candidate_products"] == expected["candidate_products"], case["case_id"]
    assert case["observation"] == before
    assert all(matching_software.find_forbidden_keys(q) == [] for q in matcher.queries)


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_contract(control: dict[str, Any]) -> None:
    """Verify all ST01 negative controls enforce fail-closed boundaries."""
    matcher = _build_st01_matcher()
    before = copy.deepcopy(control["observation"])
    result = matcher.match(control["observation"])
    expected = control["expected"]

    assert result["product_id"] == expected["product_id"], control["control_id"]
    assert result["version_id"] == expected["version_id"], control["control_id"]
    assert result["conflict"] is expected["conflict"], control["control_id"]

    if "build_id" in expected:
        assert result["build_id"] == expected["build_id"], control["control_id"]
    if "candidate_builds" in expected:
        assert result["candidate_builds"] == expected["candidate_builds"], control["control_id"]
    if "candidate_products" in expected:
        assert result["candidate_products"] == expected["candidate_products"], control["control_id"]
    if "quality_state" in expected:
        assert result["quality_state"] == expected["quality_state"], control["control_id"]
    if "license_state" in expected:
        assert result["license_state"] == expected["license_state"], control["control_id"]
    if "version_outcome" in expected:
        assert result["match"]["version_outcome"] == expected["version_outcome"], control["control_id"]
    if "version_method" in expected:
        assert result["match"]["version_method"] == expected["version_method"], control["control_id"]
    if expected.get("must_not_auto_link"):
        assert result["product_id"] is None, control["control_id"]
    if expected.get("must_preserve_unconfirmed_license"):
        assert result["license_state"] == "unconfirmed", control["control_id"]

    for forbidden_key in expected.get("forbidden_query_keys", []):
        assert all(forbidden_key not in q for q in matcher.queries), control["control_id"]
    assert all(matching_software.find_forbidden_keys(q) == [] for q in matcher.queries)

    if "expected_unit_identifiers" in expected:
        assert result["unit_identifiers"] == expected["expected_unit_identifiers"]

    assert control["observation"] == before


@pytest.mark.parametrize(
    "control",
    ST01_REFUSAL_CONTROLS,
    ids=[c["control_id"] for c in ST01_REFUSAL_CONTROLS],
)
def test_st01_refusal_controls_contract(control: dict[str, Any]) -> None:
    """Verify tenant-side envelope refusals raise ObservationRefused without mutating input."""
    matcher = _build_st01_matcher()
    before = copy.deepcopy(control["observation"])
    with pytest.raises(matching_software.ObservationRefused) as exc_info:
        matcher.match(control["observation"])
    assert control["expected_error_substring"] in str(exc_info.value)
    assert matcher.queries == []
    assert control["observation"] == before


@pytest.mark.parametrize(
    "control",
    ST01_CATALOG_BOUNDARY_CONTROLS,
    ids=[c["control_id"] for c in ST01_CATALOG_BOUNDARY_CONTROLS],
)
def test_st01_catalog_boundary_controls_contract(control: dict[str, Any]) -> None:
    """Verify software_catalog registries reject user_data writes and unit/tenant keys."""
    matcher = _build_st01_matcher()
    before = copy.deepcopy(control["operation"])
    registry = getattr(matcher, control["target_registry"])
    res = registry.apply(control["operation"])
    assert res["disposition"] == control["expected"]["disposition"]
    assert res["reason"] == control["expected"]["reason"]
    assert control["operation"] == before


def test_invariant_separate_same_display_name_across_publishers_and_ecosystems() -> None:
    """Verify ST02 core invariant: identical display names stay distinct across publishers/ecosystems."""
    matcher = _build_st01_matcher()

    # 1. Identical title across flatpak, deb, and msi resolves to three distinct products/versions.
    studio_results = {
        cid: matcher.match(next(c["observation"] for c in ST01_CASES if c["case_id"] == cid))
        for cid in ("ST01-STUDIO-FLATPAK", "ST01-STUDIO-DEBIAN", "ST01-STUDIO-WINDOWS")
    }
    assert len({r["product_id"] for r in studio_results.values()}) == 3
    assert len({r["version_id"] for r in studio_results.values()}) == 3
    assert all(r["conflict"] is False for r in studio_results.values())

    # 2. Same publisher + identical title across flatpak vs deb stays distinct.
    vec_flatpak = matcher.match(
        next(c["observation"] for c in ST01_CASES if c["case_id"] == "ST01-SAME-PUBLISHER-DIFF-ECOSYSTEM-FLATPAK")
    )
    vec_deb = matcher.match(
        next(c["observation"] for c in ST01_CASES if c["case_id"] == "ST01-SAME-PUBLISHER-DIFF-ECOSYSTEM-DEB")
    )
    assert vec_flatpak["product_id"] == "prod-synthetic-vector-flatpak"
    assert vec_deb["product_id"] == "prod-synthetic-vector-deb"
    assert vec_flatpak["product_id"] != vec_deb["product_id"]

    # 3. Same ecosystem + identical title across distinct publishers stays distinct when qualified.
    ed_alpha = matcher.match(
        next(c["observation"] for c in ST01_CASES if c["case_id"] == "ST01-SAME-ECOSYSTEM-DIFF-PUBLISHER-ALPHA")
    )
    ed_beta = matcher.match(
        next(c["observation"] for c in ST01_CASES if c["case_id"] == "ST01-SAME-ECOSYSTEM-DIFF-PUBLISHER-BETA")
    )
    assert ed_alpha["product_id"] == "prod-synthetic-editor-alpha"
    assert ed_beta["product_id"] == "prod-synthetic-editor-beta"
    assert ed_alpha["product_id"] != ed_beta["product_id"]

    # 4. Omitting publisher_id or ecosystem on shared titles never auto-links; returns conflict + candidates.
    conflict_multi = matcher.match(
        next(c["observation"] for c in ST01_CASES if c["case_id"] == "ST01-ALIAS-CONFLICT-MULTI-ECOSYSTEM")
    )
    assert conflict_multi["product_id"] is None
    assert conflict_multi["conflict"] is True
    assert conflict_multi["candidate_products"] == [
        "prod-synthetic-studio-deb",
        "prod-synthetic-studio-flatpak",
        "prod-synthetic-studio-msi",
    ]


def test_invariant_preserve_aliases_and_unconfirmed_license_conclusions() -> None:
    """Verify aliases (raw strings, provenance, ambiguity) and unconfirmed licenses are preserved."""
    matcher = _build_st01_matcher()

    # Aliases keep raw display string, normalized_name, scope, claim_origin, source_id, recorded_at.
    alias_entries = list(matcher.aliases.aliases.values())
    assert len(alias_entries) == len(ST01_CASES_DATA["alias_operations"])
    raw_aliases = {entry["alias"]["alias"]: entry["alias"] for entry in alias_entries}
    assert "SynthStudio Flatpak Edition" in raw_aliases
    assert raw_aliases["SynthStudio Flatpak Edition"]["normalized_name"] == "synthstudio flatpak edition"
    assert raw_aliases["SynthStudio Flatpak Edition"]["claim_origin"] == "observed"
    assert raw_aliases["SynthStudio Flatpak Edition"]["scope"] == "product"
    assert raw_aliases["Synthetic Release Codename"]["scope"] == "release"

    # Unconfirmed licenses are preserved across exact match, explicit product_id, and OEM build match.
    unconfirmed_cases = [
        "ST01-STUDIO-WINDOWS",
        "ST01-SAME-PUBLISHER-DIFF-ECOSYSTEM-DEB",
        "ST01-SAME-ECOSYSTEM-DIFF-PUBLISHER-BETA",
        "ST01-WINDOWS-BUNDLED-OEM-BUILD",
        "ST01-EXPLICIT-PRODUCT-ID",
    ]
    for cid in unconfirmed_cases:
        obs = next(c["observation"] for c in ST01_CASES if c["case_id"] == cid)
        res = matcher.match(obs)
        assert res["license_state"] == "unconfirmed", cid

    # Unknown or conflicted products never fabricate a confirmed or unconfirmed license state.
    for cid in ("ST01-ALIAS-CONFLICT-MULTI-ECOSYSTEM", "ST01-UNKNOWN-PRODUCT"):
        obs = next(c["observation"] for c in ST01_CASES if c["case_id"] == cid)
        res = matcher.match(obs)
        assert res["license_state"] is None, cid


def test_offline_zero_network_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove the entire ST01 fixture run executes 100% offline with zero socket usage."""

    def _forbid_network(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("live network access is forbidden in software matching contract tests")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)

    matcher = _build_st01_matcher()
    for case in ST01_CASES:
        res = matcher.match(case["observation"])
        assert res["product_id"] == case["expected"]["product_id"]


def test_isolated_synthetic_probes_for_unexercised_capabilities() -> None:
    """Exercise opaque/rpm ecosystems and edge cases on isolated synthetic data without mutating ST01."""
    # 1. Verify rpm & opaque (brew, macos_bundle) resolution via SoftwareIngestMatcher on synthetic fixtures.
    synthetic_fixture = {
        "products": [
            {
                "product_id": "prod-synthetic-probe-rpm",
                "name": "Synthetic Probe Tool",
                "publisher_id": "pub-synthetic-rpm",
                "ecosystem": "rpm",
                "license_state": "unconfirmed",
            },
            {
                "product_id": "prod-synthetic-probe-brew",
                "name": "Synthetic Probe Tool",
                "publisher_id": "pub-synthetic-brew",
                "ecosystem": "brew",
                "license_state": "confirmed",
            },
            {
                "product_id": "prod-synthetic-probe-macos",
                "name": "Synthetic Probe Tool",
                "publisher_id": "pub-synthetic-macos",
                "ecosystem": "macos_bundle",
                "license_state": "unconfirmed",
            },
        ],
        "version_operations": [
            {
                "operation": "register_version",
                "target_collection": "software_catalog",
                "version_id": "ver-synthetic-probe-rpm-1",
                "product_id": "prod-synthetic-probe-rpm",
                "raw_version": "1.2.3-4.fc41",
                "ecosystem": "rpm",
            },
            {
                "operation": "register_version",
                "target_collection": "software_catalog",
                "version_id": "ver-synthetic-probe-brew-1",
                "product_id": "prod-synthetic-probe-brew",
                "raw_version": "2026.02.example",
                "ecosystem": "brew",
            },
            {
                "operation": "register_version",
                "target_collection": "software_catalog",
                "version_id": "ver-synthetic-probe-macos-1",
                "product_id": "prod-synthetic-probe-macos",
                "raw_version": "14.2 (build-example)",
                "ecosystem": "macos_bundle",
            },
        ],
        "alias_operations": [],
    }
    probe_matcher = matching_software.build_from_fixture(synthetic_fixture)

    rpm_res = probe_matcher.match(
        {
            "tenant_id": "tenant-synthetic-probe",
            "device_id": "device-synthetic-probe-1",
            "observation_id": "obs-synthetic-probe-1",
            "observed_at": "2026-02-01T12:00:00Z",
            "product": {
                "title": "Synthetic Probe Tool",
                "publisher_id": "pub-synthetic-rpm",
                "ecosystem": "rpm",
                "version": "1.2.3-4.fc41",
            },
        }
    )
    assert rpm_res["product_id"] == "prod-synthetic-probe-rpm"
    assert rpm_res["version_id"] == "ver-synthetic-probe-rpm-1"
    assert rpm_res["license_state"] == "unconfirmed"

    brew_exact = probe_matcher.match(
        {
            "tenant_id": "tenant-synthetic-probe",
            "device_id": "device-synthetic-probe-2",
            "observation_id": "obs-synthetic-probe-2",
            "observed_at": "2026-02-01T12:01:00Z",
            "product": {
                "title": "Synthetic Probe Tool",
                "publisher_id": "pub-synthetic-brew",
                "ecosystem": "brew",
                "version": "2026.02.example",
            },
        }
    )
    assert brew_exact["version_id"] == "ver-synthetic-probe-brew-1"
    assert brew_exact["match"]["version_outcome"] == "matched"

    macos_mismatch = probe_matcher.match(
        {
            "tenant_id": "tenant-synthetic-probe",
            "device_id": "device-synthetic-probe-3",
            "observation_id": "obs-synthetic-probe-3",
            "observed_at": "2026-02-01T12:02:00Z",
            "product": {
                "title": "Synthetic Probe Tool",
                "publisher_id": "pub-synthetic-macos",
                "ecosystem": "macos_bundle",
                "version": "14.2",
            },
        }
    )
    assert macos_mismatch["product_id"] == "prod-synthetic-probe-macos"
    assert macos_mismatch["version_id"] is None
    assert macos_mismatch["license_state"] == "unconfirmed"
    assert macos_mismatch["match"]["version_outcome"] == "unmatched_opaque"
    assert macos_mismatch["match"]["version_method"] == "opaque_no_coercion"

    # 2. Verify matched product with unknown version returns unmatched / no_catalog_version.
    rpm_unknown_ver = probe_matcher.match(
        {
            "tenant_id": "tenant-synthetic-probe",
            "device_id": "device-synthetic-probe-4",
            "observation_id": "obs-synthetic-probe-4",
            "observed_at": "2026-02-01T12:03:00Z",
            "product": {
                "title": "Synthetic Probe Tool",
                "publisher_id": "pub-synthetic-rpm",
                "ecosystem": "rpm",
                "version": "9.9.9-1.fc41",
            },
        }
    )
    assert rpm_unknown_ver["product_id"] == "prod-synthetic-probe-rpm"
    assert rpm_unknown_ver["version_id"] is None
    assert rpm_unknown_ver["match"]["version_outcome"] == "unmatched"
    assert rpm_unknown_ver["match"]["version_method"] == "no_catalog_version"


def test_unexercised_capabilities_inventory_and_parent_static_audit() -> None:
    """Record explicit unexercised capabilities and verify static T01 contract facts."""
    gaps = collect_unexercised_capabilities()
    gap_ids = {g["capability_id"] for g in gaps}
    expected_gap_ids = {
        "UNEXERCISED-ECOSYSTEM-RPM-MATCH",
        "UNEXERCISED-ECOSYSTEM-BREW",
        "UNEXERCISED-ECOSYSTEM-MACOS_BUNDLE",
        "UNEXERCISED-ECOSYSTEM-PEP440",
        "UNEXERCISED-ALIAS-SCOPE-PACKAGE",
        "UNEXERCISED-ALIAS-ORIGIN-INFERRED",
        "UNEXERCISED-ALIAS-LANGUAGE-QUALIFIER",
        "UNEXERCISED-UNKNOWN-EXPLICIT-PRODUCT-ID",
        "UNEXERCISED-SHARED-DISPLAY-NAME-EXACT-COLLISION",
        "UNEXERCISED-UNMATCHED-OR-MISSING-VERSION-ON-MATCHED-PRODUCT",
        "UNEXERCISED-POSTGRES-AND-COLLECTOR-RUNTIME",
    }
    assert expected_gap_ids <= gap_ids
    assert all(g["area"] and g["detail"] for g in gaps)

    # Confirm via AST + inspect.signature (without mutating parent T01 code) why the
    # unknown explicit product_id branch is unexercised: _record expects 10 args after self,
    # whereas the product_id_not_found call site passes 8 args.
    record_sig = inspect.signature(matching_software.SoftwareIngestMatcher._record)
    required_record_params = [
        name
        for name, param in record_sig.parameters.items()
        if name != "self" and param.default is inspect.Parameter.empty
    ]
    assert len(required_record_params) == 10

    tree = ast.parse(PARENT_MATCHER_PATH.read_text(encoding="utf-8"))
    not_found_calls: list[int] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "_record"
            and any(isinstance(arg, ast.Constant) and arg.value == "product_id_not_found" for arg in node.args)
        ):
            not_found_calls.append(len(node.args))
    assert not_found_calls == [8]
