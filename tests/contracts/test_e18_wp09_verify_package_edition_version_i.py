"""Offline contract tests for UAD-E18-WP09-T01 (#1351) and ST01 (#1373).

Verifies software identity across product, edition, version, build, platform,
and package coordinate with independently tracked licensing, stable ambiguity
reasons, explicit unsupported-input recording, and package-vs-install
separation between ``software_catalog`` and ``user_data``.

Coverage:
  - Fixture hygiene, three-collection isolation, QA F0/offline-synthetic evidence
    grade, and full relational ``software_catalog`` validation.
  - Two platforms (Linux/deb and Windows/msi, plus macOS/brew) keeping identical
    display names separate across platforms, package coordinates, and compatibilities.
  - Two editions (Community vs Professional/Studio) and distinct builds never
    collapsing through display names, with rename history preserved.
  - SemVer prerelease ordering, build metadata preservation, Debian epoch
    handling, truncated display handling, and unparseable/opaque non-coercion.
  - Missing version handling across ingest, version matcher, PURL, and package
    identifier stores.
  - Package coordinates (canonical PURL) and scoped package manager aliases
    (product vs package vs release scope, ecosystem and language qualification).
  - Stable ambiguity reasons across deterministic replays and explicit
    unsupported-input reporting (never coerced to ``pass``).
  - Independently tracked licensing where unknown/missing/marketing-label/custom
    licenses remain explicitly unknown/held and ``public_access: true`` is not a grant.
  - UAD-E18-WP09-T01-ST01 (#1373): one canonical package SKU installed on two
    synthetic devices with distinct collection evidence -> one canonical package
    identity, two ``user_data`` installations, and zero inferred license entitlement.
  - 100% offline stdlib + pytest only, zero network, synthetic data only.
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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

PKG_ID_DIR = ROOT / "schemas" / "software-catalog" / "package-identifiers"
if str(PKG_ID_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_ID_DIR))


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


SW_PURL = _load_module("purl", PKG_ID_DIR / "purl.py")
SW_VERSIONS = _load_module("versions", PKG_ID_DIR / "versions.py")
SW_PKG_VALIDATOR = _load_module("uad_e18_wp09_pkg_validator", PKG_ID_DIR / "validator.py")
SW_CATALOG_MODEL = _load_module(
    "uad_e18_wp09_sw_catalog_model",
    ROOT / "schemas" / "software-catalog" / "universal-software-catalog-model" / "software_catalog.py",
)
SW_PRODUCT_CATALOG = _load_module(
    "uad_e18_wp09_sw_product_catalog",
    ROOT / "schemas" / "software-catalog" / "software-product-catalog" / "software_product_catalog.py",
)
SW_EDITIONS = _load_module(
    "uad_e18_wp09_sw_editions",
    ROOT / "schemas" / "software-catalog" / "editions" / "software_editions.py",
)
SW_LICENSING = _load_module(
    "uad_e18_wp09_sw_licensing",
    ROOT / "schemas" / "software-catalog" / "licensing-metadata" / "licensing_metadata.py",
)
SW_COMPAT = _load_module(
    "uad_e18_wp09_sw_compat",
    ROOT / "schemas" / "software-catalog" / "platform-compatibility" / "platform_compatibility.py",
)
SW_INGEST_MATCHING = _load_module(
    "uad_e18_wp09_sw_ingest_matching",
    ROOT / "services" / "ingest" / "matching" / "software" / "matching_software.py",
)
POLICY_ORACLE = _load_module(
    "uad_e18_wp09_policy_oracle",
    ROOT / "tests" / "unit" / "test_quality_policy_oracle.py",
)

from uad_software_aliases.software_aliases import (  # noqa: E402
    SoftwareAliasRegistry,
    normalize_display_name,
)
from uad_software_product_matching.software_product_matching import (  # noqa: E402
    SoftwareProductMatcher,
)
from uad_software_version_matching.software_version_matching import (  # noqa: E402
    SoftwareVersionMatcher,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e18" / "software-matching"
FIXTURE_PATH = FIXTURE_DIR / "e18-wp09-software-identity-fixtures.json"
README_PATH = FIXTURE_DIR / "README.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

UUID_RE = re.compile(r"[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _build_ingest_matcher(matrix: dict[str, Any]) -> Any:
    return SW_INGEST_MATCHING.build_from_fixture(matrix)


def _assert_observation_envelope_conforms(record: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    allowed = set(OBS_SCHEMA["properties"].keys())
    assert required <= set(record.keys())
    assert set(record.keys()) <= allowed
    for field in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(record[field]), field
    assert record["schema_version"] == "1.0.0"
    assert isinstance(record["source_record_id"], str) and record["source_record_id"]
    assert isinstance(record["collector_version"], str) and record["collector_version"]
    assert record["catalog_id"] is None and record["match_confidence"] is None


# ---------------------------------------------------------------------------
# 1. Fixture layout, synthetic hygiene, QA evidence grade & catalog model
# ---------------------------------------------------------------------------


def test_e18_wp09_fixture_layout_hygiene_and_policy_oracle_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert FIXTURE_PATH.is_file()
    assert README_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP09-T01"
    assert FIXTURE["issue"] == 1351
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP09"
    assert FIXTURE["parent_issue"] == 1330
    assert FIXTURE["child_work_item"] == "UAD-E18-WP09-T01-ST01"
    assert FIXTURE["child_issue"] == 1373
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False

    # Check QA policy oracle alignment: F0 offline-synthetic, never approved-native.
    evidence = FIXTURE["evidence_record"]
    assert evidence["tier"] == "F0"
    assert evidence["evidence_grade"] == "offline-synthetic"
    assert evidence["actual_environment"] == "offline"
    assert POLICY_ORACLE.evaluate_policy_record(evidence, max_age_days=30) == []

    # An unsupported capability marked as pass must fail the policy oracle.
    unsupported_as_pass = {
        **evidence,
        "id": "E18-WP09-UNSUPPORTED-PROBE",
        "unsupported_capability": True,
        "status": "pass",
    }
    assert "unsupported_marked_as_pass" in POLICY_ORACLE.evaluate_policy_record(unsupported_as_pass)

    # Zero local home paths in fixture or README.
    for path in (FIXTURE_PATH, README_PATH):
        text = path.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(text), path

    # Relational software_catalog model validates cleanly with zero leaks.
    errors = SW_CATALOG_MODEL.validate(FIXTURE["catalog_model"])
    assert errors == []


# ---------------------------------------------------------------------------
# 2. Two platforms & package coordinates stay distinct with independent licensing
# ---------------------------------------------------------------------------


def test_two_platforms_keep_identities_package_coordinates_and_licenses_separate() -> None:
    matcher = _build_ingest_matcher(FIXTURE["matching_matrix"])
    cases = {c["case_id"]: c for c in FIXTURE["matching_matrix"]["cases"]}

    linux_obs = copy.deepcopy(cases["E18-WP09-LINUX-DEB-EPOCH-EXACT"]["observation"])
    win_obs = copy.deepcopy(cases["E18-WP09-WINDOWS-MSI-MULTI-BUILD-CANDIDATES"]["observation"])

    linux_res = matcher.match(linux_obs)
    win_res = matcher.match(win_obs)

    assert linux_res["product_id"] == "prod-synth-studio-deb"
    assert win_res["product_id"] == "prod-synth-studio-msi"
    assert linux_res["product_id"] != win_res["product_id"]
    assert linux_res["version_id"] != win_res["version_id"]

    # Licensing tracked independently per platform product.
    assert linux_res["license_state"] == "confirmed"
    assert win_res["license_state"] == "unconfirmed"

    # Package coordinates remain distinct canonical PURLs across platforms.
    pkg_store = SW_PKG_VALIDATOR.PackageIdentifierStore()
    deb_pkg = pkg_store.apply(
        {
            "operation": "store_package",
            "target_collection": "software_catalog",
            "purl": "pkg:deb/debian/synthetic-studio-community@2.1.0-1?distro=bookworm&arch=amd64",
            "raw_version": "2.1.0-1",
            "ecosystem_qualifier": "deb",
        }
    )
    win_pkg = pkg_store.apply(
        {
            "operation": "store_package",
            "target_collection": "software_catalog",
            "purl": "pkg:winget/SyntheticAcme.StudioSuite@2.1.0",
            "raw_version": "2.1.0",
            "ecosystem_qualifier": "msi",
        }
    )
    assert deb_pkg["disposition"] == "accepted"
    assert win_pkg["disposition"] == "accepted"
    assert deb_pkg["record"]["package"]["package_id"] != win_pkg["record"]["package"]["package_id"]
    assert deb_pkg["record"]["package"]["canonical_purl"] == (
        "pkg:deb/debian/synthetic-studio-community@2.1.0-1?arch=amd64&distro=bookworm"
    )
    assert win_pkg["record"]["package"]["canonical_purl"] == (
        "pkg:winget/SyntheticAcme.StudioSuite@2.1.0"
    )

    # Platform compatibility keeps tested vs declared vs untested distinct.
    compat = SW_COMPAT.CompatibilityStore()
    for claim in FIXTURE["editions_and_builds"]["platform_claims"]:
        compat.admit(claim)

    linux_ok = compat.resolve("prod-synthetic-studio", "2.1.0-rc.1", "linux", "12.0", "x86_64")
    linux_old = compat.resolve("prod-synthetic-studio", "2.1.0-rc.1", "linux", "11.0", "x86_64")
    win_declared = compat.resolve("prod-synthetic-studio", "2.1.0-rc.1", "windows", "10.0.19045", "x86_64")
    bsd_untested = compat.resolve("prod-synthetic-studio", "2.1.0-rc.1", "freebsd", "14.1", "x86_64")

    assert linux_ok["outcome"] == "observed_supported"
    assert linux_old["outcome"] == "unsupported"
    assert win_declared["outcome"] == "declared_supported"
    assert bsd_untested == {"outcome": "unknown", "reason": "untested_platform", "evidence": []}


# ---------------------------------------------------------------------------
# 3. Different editions or builds never collapse through display names
# ---------------------------------------------------------------------------


def test_two_editions_never_collapse_and_preserve_rename_history() -> None:
    spec = FIXTURE["editions_and_builds"]
    store = SW_EDITIONS.SoftwareEditionsStore()

    prod_res = store.apply(
        {
            "operation": "register_product",
            "target_collection": "software_catalog",
            "publisher_id": spec["publisher_id"],
            "product_slug": spec["product_slug"],
            "title": spec["title"],
            "product_kind": "upstream_project",
            "registered_at": spec["registered_at"],
            "evidence": [
                {
                    "source_id": "synthetic:publisher-catalog",
                    "source_type": "publisher_doc",
                    "recorded_at": spec["registered_at"],
                }
            ],
        }
    )
    assert prod_res["disposition"] == "accepted"
    product_id = prod_res["record"]["product"]["product_id"]

    edition_ids: dict[str, str] = {}
    for ed in spec["editions"]:
        ed_res = store.apply(
            {
                "operation": "register_edition",
                "target_collection": "software_catalog",
                "product_id": product_id,
                "edition_slug": ed["edition_slug"],
                "display_name": ed["display_name"],
                "effective_at": spec["registered_at"],
                "license_rights_offered": ed["license_rights_offered"],
                "applicability": {
                    "versions": spec["versions"],
                    "platforms": spec["platforms"],
                },
                "evidence": [
                    {
                        "source_id": "synthetic:publisher-editions",
                        "source_type": "publisher_doc",
                        "recorded_at": spec["registered_at"],
                    }
                ],
            }
        )
        assert ed_res["disposition"] == "accepted"
        edition_ids[ed["edition_slug"]] = ed_res["record"]["edition"]["edition_id"]

    assert edition_ids["community"] != edition_ids["professional"]

    # Qualify same version (2.1.0-rc.1) on linux across Community vs Professional.
    v_comm = store.apply(
        {
            "operation": "qualify_release",
            "target_collection": "software_catalog",
            "product_id": product_id,
            "version": "2.1.0-rc.1",
            "platform": "linux",
            "claims": [
                {
                    "claim_id": "c-ed-comm",
                    "axis": "ui_edition",
                    "value": "Community",
                    "claim_origin": "submitted",
                    "source_id": "synthetic:release-notes",
                    "recorded_at": spec["registered_at"],
                },
                {
                    "claim_id": "c-pkg-comm",
                    "axis": "package_flavor",
                    "value": "package_manager",
                    "claim_origin": "observed",
                    "source_id": "synthetic:apt-index",
                    "recorded_at": spec["registered_at"],
                },
                {
                    "claim_id": "c-lic-comm",
                    "axis": "license_rights",
                    "value": "free",
                    "claim_origin": "submitted",
                    "source_id": "synthetic:release-notes",
                    "recorded_at": spec["registered_at"],
                },
            ],
        }
    )
    v_pro = store.apply(
        {
            "operation": "qualify_release",
            "target_collection": "software_catalog",
            "product_id": product_id,
            "version": "2.1.0-rc.1",
            "platform": "windows",
            "claims": [
                {
                    "claim_id": "c-ed-pro",
                    "axis": "ui_edition",
                    "value": "Professional",
                    "claim_origin": "submitted",
                    "source_id": "synthetic:release-notes",
                    "recorded_at": spec["registered_at"],
                },
                {
                    "claim_id": "c-pkg-pro",
                    "axis": "package_flavor",
                    "value": "setup_program",
                    "claim_origin": "observed",
                    "source_id": "synthetic:winget-manifest",
                    "recorded_at": spec["registered_at"],
                },
                {
                    "claim_id": "c-lic-pro",
                    "axis": "license_rights",
                    "value": "commercial",
                    "claim_origin": "submitted",
                    "source_id": "synthetic:release-notes",
                    "recorded_at": spec["registered_at"],
                },
            ],
        }
    )
    assert v_comm["disposition"] == "accepted" and v_pro["disposition"] == "accepted"
    assert v_comm["variant"]["variant_id"] != v_pro["variant"]["variant_id"]

    cmp_res = store.apply(
        {
            "operation": "compare_variants",
            "target_collection": "software_catalog",
            "variant_a": v_comm["variant"]["variant_id"],
            "variant_b": v_pro["variant"]["variant_id"],
        }
    )
    assert cmp_res["same_variant"] is False
    assert cmp_res["same_version"] is True
    assert cmp_res["consolidation"] == "not_automatic"
    assert set(cmp_res["differing_axes"]) == {"ui_edition", "package_flavor", "license_rights"}

    # Rename Professional -> Studio: same edition_id, history preserved, collision refused.
    renamed = store.apply(
        {
            "operation": "rename_edition",
            "target_collection": "software_catalog",
            "edition_id": edition_ids["professional"],
            "new_name": "Studio",
            "effective_at": "2026-03-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic:publisher-rename-notice",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-03-01T00:00:00Z",
                }
            ],
        }
    )
    assert renamed["disposition"] == "accepted"
    assert renamed["record"]["edition"]["edition_id"] == edition_ids["professional"]
    assert [n["name"] for n in renamed["record"]["edition"]["names"]] == ["Professional", "Studio"]

    conflict_rename = store.apply(
        {
            "operation": "rename_edition",
            "target_collection": "software_catalog",
            "edition_id": edition_ids["professional"],
            "new_name": "Community",
            "effective_at": "2026-04-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic:publisher-rename-notice",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-04-01T00:00:00Z",
                }
            ],
        }
    )
    assert conflict_rename == {"disposition": "refused", "reason": "name_conflict"}


def test_different_builds_and_publishers_never_collapse_through_display_names() -> None:
    matcher = _build_ingest_matcher(FIXTURE["matching_matrix"])
    cases = {c["case_id"]: c for c in FIXTURE["matching_matrix"]["cases"]}

    # Version match without build metadata keeps build_id=None and preserves all candidates.
    multi_build = matcher.match(
        copy.deepcopy(cases["E18-WP09-WINDOWS-MSI-MULTI-BUILD-CANDIDATES"]["observation"])
    )
    assert multi_build["version_id"] == "ver-synth-msi-2.1.0"
    assert multi_build["build_id"] is None
    assert multi_build["candidate_builds"] == ["build-synth-msi-arm64", "build-synth-msi-x64"]

    # Bundled OEM build metadata selects only the matching build.
    arm_build = matcher.match(
        copy.deepcopy(cases["E18-WP09-WINDOWS-MSI-OEM-BUILD-SPECIFIC"]["observation"])
    )
    assert arm_build["build_id"] == "build-synth-msi-arm64"
    assert arm_build["match"]["version_method"] == "bundled_build_metadata"

    # Same display name under two publishers in the same ecosystem never collapses.
    acme_deb = matcher.match(
        {
            "tenant_id": "11111111-1111-4111-8111-111111111101",
            "device_id": "22222222-2222-4222-8222-222222222291",
            "observation_id": "33333333-3333-4333-8333-333333333391",
            "observed_at": "2026-02-10T11:00:00Z",
            "product": {
                "title": "Synthetic Studio Suite",
                "publisher_id": "pub-synth-acme",
                "ecosystem": "deb",
                "version": "1:2.1.0-1",
            },
        }
    )
    fork_deb = matcher.match(
        {
            "tenant_id": "11111111-1111-4111-8111-111111111101",
            "device_id": "22222222-2222-4222-8222-222222222292",
            "observation_id": "33333333-3333-4333-8333-333333333392",
            "observed_at": "2026-02-10T11:00:00Z",
            "product": {
                "title": "Synthetic Studio Suite",
                "publisher_id": "pub-synth-fork",
                "ecosystem": "deb",
                "version": "2.1.0-rc.1",
            },
        }
    )
    assert acme_deb["product_id"] == "prod-synth-studio-deb"
    assert fork_deb["product_id"] == "prod-synth-studio-fork-deb"
    assert acme_deb["product_id"] != fork_deb["product_id"]
    assert acme_deb["license_state"] == "confirmed"
    assert fork_deb["license_state"] == "unconfirmed"


# ---------------------------------------------------------------------------
# 4. SemVer prerelease, build metadata, Debian epoch, and missing versions
# ---------------------------------------------------------------------------


def test_semver_prerelease_ordering_and_raw_build_metadata_separation() -> None:
    chain = [
        "2.1.0-alpha.1",
        "2.1.0-alpha.beta",
        "2.1.0-beta.2",
        "2.1.0-rc.1",
        "2.1.0",
    ]
    for idx in range(len(chain) - 1):
        res = SW_VERSIONS.compare_versions("semver", chain[idx], chain[idx + 1])
        assert res == {"state": "comparable", "result": -1}, (chain[idx], chain[idx + 1])
        rev = SW_VERSIONS.compare_versions("semver", chain[idx + 1], chain[idx])
        assert rev == {"state": "comparable", "result": 1}, (chain[idx + 1], chain[idx])

    # Build metadata does not affect SemVer precedence, yet raw strings are not coerced.
    build_meta_cmp = SW_VERSIONS.compare_versions(
        "semver", "2.1.0-rc.1+build.42", "2.1.0-rc.1+build.99"
    )
    assert build_meta_cmp == {"state": "comparable", "result": 0}

    vm = SoftwareVersionMatcher()
    assert vm.apply(
        {
            "operation": "register_version",
            "target_collection": "software_catalog",
            "version_id": "ver-rc1",
            "product_id": "prod-semver",
            "raw_version": "2.1.0-rc.1",
            "ecosystem": "semver",
        }
    )["disposition"] == "accepted"
    assert vm.apply(
        {
            "operation": "register_version",
            "target_collection": "software_catalog",
            "version_id": "ver-stable",
            "product_id": "prod-semver",
            "raw_version": "2.1.0",
            "ecosystem": "semver",
        }
    )["disposition"] == "accepted"

    rc_match = vm.apply(
        {
            "operation": "resolve_version",
            "target_collection": "software_catalog",
            "observation": {
                "observed_version": "2.1.0-rc.1",
                "ecosystem": "semver",
                "product_id": "prod-semver",
            },
        }
    )
    stable_match = vm.apply(
        {
            "operation": "resolve_version",
            "target_collection": "software_catalog",
            "observation": {
                "observed_version": "2.1.0",
                "ecosystem": "semver",
                "product_id": "prod-semver",
            },
        }
    )
    build_meta_unmatched = vm.apply(
        {
            "operation": "resolve_version",
            "target_collection": "software_catalog",
            "observation": {
                "observed_version": "2.1.0-rc.1+build.42",
                "ecosystem": "semver",
                "product_id": "prod-semver",
            },
        }
    )
    assert rc_match["match"]["version_id"] == "ver-rc1"
    assert stable_match["match"]["version_id"] == "ver-stable"
    assert build_meta_unmatched["match"]["outcome"] == "unmatched"
    assert build_meta_unmatched["match"]["version_id"] is None


def test_missing_version_and_omitted_epoch_never_fabricate_versions() -> None:
    # 1. SoftwareVersionMatcher refuses missing/empty observed_version.
    vm = SoftwareVersionMatcher()
    for bad_ver in (None, "", "   "):
        refused = vm.apply(
            {
                "operation": "resolve_version",
                "target_collection": "software_catalog",
                "observation": {"observed_version": bad_ver, "ecosystem": "semver"},
            }
        )
        assert refused == {"disposition": "refused", "reason": "invalid_observation_shape"}

    # 2. SoftwareIngestMatcher with missing version resolves product only; version stays None.
    matcher = _build_ingest_matcher(FIXTURE["matching_matrix"])
    missing_case = next(
        c for c in FIXTURE["matching_matrix"]["cases"] if c["case_id"] == "E18-WP09-MISSING-VERSION-EXACT-PRODUCT"
    )
    res = matcher.match(copy.deepcopy(missing_case["observation"]))
    assert res["product_id"] == "prod-synth-studio-msi"
    assert res["version_id"] is None
    assert res["build_id"] is None
    assert res["match"]["version_outcome"] is None
    assert res["match"]["version_method"] is None

    # 3. Debian omitted epoch without evidence stays variant_unspecified; with evidence enriches.
    epoch_case = next(
        c
        for c in FIXTURE["matching_matrix"]["cases"]
        if c["case_id"] == "E18-WP09-DEBIAN-OMITTED-EPOCH-UNSPECIFIED"
    )
    no_ev = matcher.match(copy.deepcopy(epoch_case["observation"]))
    assert no_ev["version_id"] is None
    assert no_ev["match"]["version_outcome"] == "variant_unspecified"
    assert no_ev["match"]["version_method"] == "partial_requires_evidence"

    with_ev_obs = copy.deepcopy(epoch_case["observation"])
    with_ev_obs["product"]["evidence"] = [
        {
            "kind": "epoch_omission",
            "source_id": "synthetic:apt-manifest",
            "recorded_at": "2026-02-10T10:30:00Z",
        }
    ]
    with_ev = matcher.match(with_ev_obs)
    assert with_ev["version_id"] == "ver-synth-deb-2.1.0-1"
    assert with_ev["match"]["version_outcome"] == "matched"
    assert with_ev["match"]["version_method"] == "enriched_epoch_omission"

    # 4. PackageIdentifierStore refuses missing required version in deb/rpm PURLs and raw_version.
    pkg_store = SW_PKG_VALIDATOR.PackageIdentifierStore()
    for bad_purl in (
        "pkg:deb/debian/synthetic-studio-community",
        "pkg:rpm/fedora/synthetic-studio-community",
    ):
        res = pkg_store.apply({"operation": "validate_purl", "purl": bad_purl})
        assert res == {"disposition": "refused", "reason": "invalid_purl_missing_required_version"}

    missing_raw = pkg_store.apply(
        {
            "operation": "store_package",
            "purl": "pkg:pypi/synthetic-studio-community@2.1.0-rc.1",
            "raw_version": None,
            "ecosystem_qualifier": "pep440",
        }
    )
    assert missing_raw == {"disposition": "refused", "reason": "missing_raw_version"}


# ---------------------------------------------------------------------------
# 5. Package manager aliases, scopes, cross-ecosystem, and stable ambiguity
# ---------------------------------------------------------------------------


def test_package_manager_aliases_scope_ecosystem_and_curated_mapping() -> None:
    # 1. Alias registry: product vs package scope and ecosystem isolation.
    registry = SoftwareAliasRegistry()
    for op in FIXTURE["matching_matrix"]["alias_operations"]:
        res = registry.apply(op)
        assert res["disposition"] == "accepted"

    pkg_hit = registry.apply(
        {
            "operation": "match_alias",
            "target_collection": "software_catalog",
            "alias": "  SYNTH-STUDIO-APT ",
            "scope": "package",
            "ecosystem": "deb",
        }
    )
    assert pkg_hit["match"] == {
        "outcome": "matched",
        "product_id": "prod-synth-studio-deb",
        "candidates": ["prod-synth-studio-deb"],
        "conflict": False,
    }

    # Same alias queried under product scope does not match package-scoped alias.
    wrong_scope = registry.apply(
        {
            "operation": "match_alias",
            "target_collection": "software_catalog",
            "alias": "synth-studio-apt",
            "scope": "product",
            "ecosystem": "deb",
        }
    )
    assert wrong_scope["match"] == {"outcome": "unmatched", "candidates": []}

    # Wrong ecosystem does not match deb-scoped package alias.
    wrong_eco = registry.apply(
        {
            "operation": "match_alias",
            "target_collection": "software_catalog",
            "alias": "synth-studio-apt",
            "scope": "package",
            "ecosystem": "rpm",
        }
    )
    assert wrong_eco["match"] == {"outcome": "unmatched", "candidates": []}

    # 2. SoftwareProductMatcher: cross-ecosystem unmapped vs curated mapping.
    pm = SoftwareProductMatcher()
    pm.apply(
        {
            "operation": "register_product",
            "target_collection": "software_catalog",
            "product": {
                "product_id": "prod-synth-cross",
                "publisher_id": "pub-synth-acme",
                "title": "Synthetic Cross Tool",
                "identity_keys": [{"ecosystem": "npm", "key": "@synthetic/cross-tool"}],
            },
        }
    )
    unmapped = pm.apply(
        {
            "operation": "resolve_installation",
            "target_collection": "software_catalog",
            "installation": {
                "title": "Synthetic Cross Tool",
                "ecosystem": "deb",
                "identity_keys": [{"ecosystem": "npm", "key": "@synthetic/cross-tool"}],
            },
        }
    )
    assert unmapped["match"]["outcome"] == "cross_ecosystem_unmapped"
    assert unmapped["match"]["product_id"] is None
    assert unmapped["match"]["explanation"] == "cross_ecosystem_unmapped:npm->deb:@synthetic/cross-tool"

    assert pm.apply(
        {
            "operation": "register_curated_mapping",
            "target_collection": "software_catalog",
            "from_ecosystem": "npm",
            "to_ecosystem": "deb",
            "key": "@synthetic/cross-tool",
            "product_id": "prod-synth-cross",
            "source_id": "synthetic:curator-team",
        }
    )["disposition"] == "accepted"

    mapped = pm.apply(
        {
            "operation": "resolve_installation",
            "target_collection": "software_catalog",
            "installation": {
                "title": "Synthetic Cross Tool",
                "ecosystem": "deb",
                "identity_keys": [{"ecosystem": "npm", "key": "@synthetic/cross-tool"}],
            },
        }
    )
    assert mapped["match"]["outcome"] == "matched"
    assert mapped["match"]["product_id"] == "prod-synth-cross"
    assert mapped["match"]["explanation"] == "curated_mapping:npm->deb:@synthetic/cross-tool"


def test_stable_ambiguity_reasons_across_replays() -> None:
    # 1. Exact identity collision + verified publisher name collision + alias conflict in SoftwareProductMatcher.
    pm_a = SoftwareProductMatcher()
    pm_b = SoftwareProductMatcher()
    for pm in (pm_a, pm_b):
        for pid, pub in (("prod-amb-1", "pub-amb-1"), ("prod-amb-2", "pub-amb-2")):
            pm.apply(
                {
                    "operation": "register_product",
                    "target_collection": "software_catalog",
                    "product": {
                        "product_id": pid,
                        "publisher_id": pub,
                        "title": "Synthetic Ambiguous App",
                        "identity_keys": [{"ecosystem": "deb", "key": "synthetic-ambiguous"}],
                    },
                }
            )
            pm.apply(
                {
                    "operation": "register_alias",
                    "target_collection": "software_catalog",
                    "product_id": pid,
                    "alias": "Synthetic Ambiguous Alias",
                    "ecosystem": "deb",
                    "scope": "product",
                    "claim_origin": "observed",
                    "source_id": "synthetic:apt-index",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            )
        pm.apply(
            {
                "operation": "register_publisher",
                "target_collection": "software_catalog",
                "publisher_id": "pub-amb-1",
                "verified": True,
            }
        )

    queries = [
        (
            {
                "operation": "resolve_installation",
                "target_collection": "software_catalog",
                "installation": {
                    "title": "Synthetic Ambiguous App",
                    "ecosystem": "deb",
                    "identity_keys": [{"ecosystem": "deb", "key": "synthetic-ambiguous"}],
                },
            },
            "identity_ambiguous:",
        ),
        (
            {
                "operation": "resolve_installation",
                "target_collection": "software_catalog",
                "installation": {
                    "title": "  synthetic   ambiguous   app ",
                    "ecosystem": "deb",
                    "publisher_claim": "pub-amb-1",
                },
            },
            "publisher_verified_name_ambiguous:pub-amb-1",
        ),
        (
            {
                "operation": "resolve_installation",
                "target_collection": "software_catalog",
                "installation": {
                    "title": "Synthetic Ambiguous Alias",
                    "ecosystem": "deb",
                },
            },
            f"alias_ambiguous:{normalize_display_name('Synthetic Ambiguous Alias')}",
        ),
    ]

    for op, expected_reason_prefix in queries:
        res_a1 = pm_a.apply(op)
        res_a2 = pm_a.apply(op)
        res_b = pm_b.apply(op)
        assert res_a1 == res_a2 == res_b
        assert res_a1["match"]["outcome"] == "ambiguous"
        assert res_a1["match"]["product_id"] is None
        assert res_a1["match"]["candidates"] == ["prod-amb-1", "prod-amb-2"]
        assert res_a1["match"]["explanation"].startswith(expected_reason_prefix)

    # 2. Ambiguous ingest observation replays deterministically with conflict=True.
    amb_case = next(
        c
        for c in FIXTURE["matching_matrix"]["cases"]
        if c["case_id"] == "E18-WP09-AMBIGUOUS-DEB-ALIAS-CONFLICT"
    )
    m1 = _build_ingest_matcher(FIXTURE["matching_matrix"])
    m2 = _build_ingest_matcher(FIXTURE["matching_matrix"])
    r1 = m1.match(copy.deepcopy(amb_case["observation"]))
    r2 = m1.match(copy.deepcopy(amb_case["observation"]))
    r3 = m2.match(copy.deepcopy(amb_case["observation"]))
    assert r1 == r2 == r3
    assert r1["product_id"] is None
    assert r1["conflict"] is True
    assert r1["candidate_products"] == ["prod-synth-studio-deb", "prod-synth-studio-fork-deb"]
    assert r1["match"]["method"] == "alias_conflict"


@pytest.mark.parametrize(
    "case",
    FIXTURE["matching_matrix"]["cases"],
    ids=[c["case_id"] for c in FIXTURE["matching_matrix"]["cases"]],
)
def test_matching_matrix_golden_cases(case: dict[str, Any]) -> None:
    matcher = _build_ingest_matcher(FIXTURE["matching_matrix"])
    before = copy.deepcopy(case["observation"])
    result = matcher.match(case["observation"])
    expected = case["expected"]

    assert result["tenant_id"] == before["tenant_id"]
    assert result["device_id"] == before["device_id"]
    assert result["observation_id"] == before["observation_id"]
    assert result["unit_identifiers"] == (before.get("unit") or {})
    assert result["product_id"] == expected["product_id"]
    assert result["version_id"] == expected["version_id"]
    assert result["build_id"] == expected["build_id"]
    assert result["candidate_builds"] == expected["candidate_builds"]
    assert result["candidate_products"] == expected["candidate_products"]
    assert result["conflict"] is expected["conflict"]
    assert result["license_state"] == expected["license_state"]
    assert result["quality_state"] == expected["quality_state"]
    assert result["match"]["method"] == expected["match_method"]
    assert result["match"]["version_method"] == expected["version_method"]
    assert result["match"]["version_outcome"] == expected["version_outcome"]
    assert case["observation"] == before
    assert all(SW_INGEST_MATCHING.find_forbidden_keys(q) == [] for q in matcher.queries)


# ---------------------------------------------------------------------------
# 6. Unsupported inputs recorded explicitly (never coerced or marked pass)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry",
    FIXTURE["matching_matrix"]["unsupported_inputs"],
    ids=[u["id"] for u in FIXTURE["matching_matrix"]["unsupported_inputs"]],
)
def test_unsupported_inputs_recorded_explicitly_never_coerced(entry: dict[str, Any]) -> None:
    assert entry["never_marked_pass"] is True
    target = entry["target"]
    payload = entry["input"]

    if target == "PackageIdentifierStore.compare_versions":
        res = SW_PKG_VALIDATOR.PackageIdentifierStore().apply(payload)
        assert res["disposition"] == entry["expected_disposition"]
        assert res["reason"] == entry["expected_reason"]
    elif target == "versions.compare_versions":
        res = SW_VERSIONS.compare_versions(**payload)
        assert res["state"] == entry["expected_state"]
        assert res["result"] is entry["expected_result"]
    elif target == "PackageIdentifierStore.validate_purl":
        res = SW_PKG_VALIDATOR.PackageIdentifierStore().apply(payload)
        assert res["disposition"] == entry["expected_disposition"]
        assert res["reason"] == entry["expected_reason"]
    elif target == "CompatibilityStore.resolve":
        compat = SW_COMPAT.CompatibilityStore()
        for claim in FIXTURE["editions_and_builds"]["platform_claims"]:
            compat.admit(claim)
        res = compat.resolve(**payload)
        assert res["outcome"] == entry["expected_outcome"]
        assert res["reason"] == entry["expected_reason"]
    else:
        raise AssertionError(f"unexpected unsupported target: {target!r}")


# ---------------------------------------------------------------------------
# 7. Independently tracked licensing & unknown licenses remain unknown
# ---------------------------------------------------------------------------


def test_unknown_missing_and_marketing_licenses_remain_unknown_and_held() -> None:
    lic = SW_LICENSING.LicensingStore()

    # 1. Missing license, marketing label only, and custom license all stay held even with public_access=True.
    cases = [
        ("lc-synth-missing", {}, "missing"),
        ("lc-synth-marketing", {"marketing_label": "Free Personal Edition"}, "marketing_label_only"),
        ("lc-synth-custom", {"custom_text_ref": "synthetic/licenses/custom-eula.txt"}, "custom"),
    ]
    for claim_id, declared, expected_kind in cases:
        res = lic.apply(
            {
                "operation": "submit_claim",
                "license_claim_id": claim_id,
                "product_id": "prod-synth-studio-deb",
                "source": "observed",
                "declared_license": declared,
                "public_access": True,
                "source_revision": "synthetic-rev-1",
                "claim_text_ref": "synthetic/licenses/source-claim.txt",
            }
        )
        assert res["disposition"] == "accepted"
        claim = res["claim"]
        assert claim["license_kind"] == expected_kind
        assert claim["public_access"] is True
        assert claim["redistribution_decision"]["decision"] == "held"

    # Setting a redistribution decision without review is refused.
    no_review = lic.apply(
        {
            "operation": "set_decision",
            "license_claim_id": "lc-synth-missing",
            "decision": "approved",
            "reason": "synthetic attempt without review",
            "actor": "reviewer-synthetic",
            "at": "2026-02-05T00:00:00Z",
        }
    )
    assert no_review == {"disposition": "refused", "reason": "decision_without_review"}

    # Recording an unknown review conclusion leaves declared license intact and decision held.
    reviewed = lic.apply(
        {
            "operation": "record_review",
            "license_claim_id": "lc-synth-marketing",
            "reviewer": "reviewer-synthetic",
            "at": "2026-02-05T01:00:00Z",
            "concluded": {"license_kind": "unknown", "note": "marketing label is not a license grant"},
        }
    )
    assert reviewed["disposition"] == "accepted"
    assert reviewed["claim"]["declared_license"]["marketing_label"] == "Free Personal Edition"
    assert reviewed["claim"]["concluded_review"]["concluded"]["license_kind"] == "unknown"
    assert reviewed["claim"]["redistribution_decision"]["decision"] == "held"

    # 2. Edition qualifier: inferred-only / no_claim license_rights stays "unknown".
    ed_store = SW_EDITIONS.SoftwareEditionsStore()
    prod_id = ed_store.apply(
        {
            "operation": "register_product",
            "target_collection": "software_catalog",
            "publisher_id": "pub-synth-lic",
            "product_slug": "synth-lic-probe",
            "title": "Synthetic License Probe",
            "registered_at": "2026-02-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic:publisher-doc",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ],
        }
    )["record"]["product"]["product_id"]

    inferred_rel = ed_store.apply(
        {
            "operation": "qualify_release",
            "target_collection": "software_catalog",
            "product_id": prod_id,
            "version": "1.0.0",
            "platform": "linux",
            "claims": [
                {
                    "claim_id": "c-lic-inferred",
                    "axis": "license_rights",
                    "value": "free",
                    "claim_origin": "inferred",
                    "source_id": "synthetic:heuristic",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ],
        }
    )
    assert inferred_rel["variant"]["qualifiers"]["license_rights"]["value"] == "unknown"
    assert inferred_rel["variant"]["qualifiers"]["license_rights"]["status"] == "inferred_only"
    assert inferred_rel["variant"]["qualifiers"]["ui_edition"]["value"] == "unknown"
    assert inferred_rel["variant"]["qualifiers"]["ui_edition"]["status"] == "no_claim"


# ---------------------------------------------------------------------------
# 8. UAD-E18-WP09-T01-ST01 (#1373): Package-vs-install distinction
# ---------------------------------------------------------------------------


def test_st01_one_package_sku_two_devices_one_identity_two_installs_no_entitlement() -> None:
    st01 = FIXTURE["package_vs_install_st01"]
    assert st01["work_item"] == "UAD-E18-WP09-T01-ST01"
    assert st01["issue"] == 1373

    sku = st01["canonical_package_sku"]
    installations = st01["device_installations"]
    assert len(installations) == 2

    # 1. Register ONE canonical package SKU in software_catalog (PackageIdentifierStore).
    pkg_store = SW_PKG_VALIDATOR.PackageIdentifierStore()
    stored_pkg = pkg_store.apply(
        {
            "operation": "store_package",
            "target_collection": "software_catalog",
            "purl": sku["purl"],
            "raw_version": sku["version"],
            "ecosystem_qualifier": sku["ecosystem"],
        }
    )
    assert stored_pkg["disposition"] == "accepted"
    pkg_record = stored_pkg["record"]["package"]
    assert pkg_record["canonical_purl"] == sku["canonical_purl"]
    assert len(pkg_store.packages) == 1

    # Submitting the same SKU with re-ordered qualifiers yields the EXACT SAME canonical package_id.
    pkg_store_reordered = SW_PKG_VALIDATOR.PackageIdentifierStore()
    stored_pkg_2 = pkg_store_reordered.apply(
        {
            "operation": "store_package",
            "target_collection": "software_catalog",
            "purl": sku["canonical_purl"],
            "raw_version": sku["version"],
            "ecosystem_qualifier": sku["ecosystem"],
        }
    )
    assert stored_pkg_2["record"]["package"]["package_id"] == pkg_record["package_id"]

    # 2. Register the SKU's independent licensing claim (missing -> held, zero inferred entitlement).
    lic_store = SW_LICENSING.LicensingStore()
    lic_res = lic_store.apply(sku["license_claim"])
    assert lic_res["disposition"] == "accepted"
    assert lic_res["claim"]["license_kind"] == "missing"
    assert lic_res["claim"]["redistribution_decision"]["decision"] == "held"

    # 3. Validate the two user_data installation envelopes and resolve via SoftwareIngestMatcher.
    matcher = _build_ingest_matcher(
        {
            "products": [
                {
                    "product_id": sku["product_id"],
                    "name": sku["title"],
                    "publisher_id": sku["publisher_id"],
                    "ecosystem": sku["ecosystem"],
                    "license_state": "unconfirmed",
                }
            ],
            "version_operations": [
                {
                    "operation": "register_version",
                    "target_collection": "software_catalog",
                    "version_id": "ver-st01-compute-agent-2.1.0-rc.1",
                    "product_id": sku["product_id"],
                    "raw_version": sku["version"],
                    "ecosystem": sku["ecosystem"],
                }
            ],
            "alias_operations": [],
        }
    )

    resolved_installs: list[dict[str, Any]] = []
    for install in installations:
        assert install["passive_only"] is True
        assert install["compute_opt_in_granted"] is False
        _assert_observation_envelope_conforms(install["envelope"])
        res = matcher.match(copy.deepcopy(install["catalog_query_input"]))
        resolved_installs.append(res)

    # Assert: ONE canonical package identity, TWO distinct installations, ZERO inferred license entitlement.
    assert len(pkg_store.packages) == 1
    assert len(resolved_installs) == 2
    assert resolved_installs[0]["product_id"] == resolved_installs[1]["product_id"] == sku["product_id"]
    assert resolved_installs[0]["version_id"] == resolved_installs[1]["version_id"] == "ver-st01-compute-agent-2.1.0-rc.1"

    assert len({r["device_id"] for r in resolved_installs}) == 2
    assert len({r["observation_id"] for r in resolved_installs}) == 2
    assert len({r["tenant_id"] for r in resolved_installs}) == 2
    assert len({r["unit_identifiers"]["installation_id"] for r in resolved_installs}) == 2
    assert len({inst["envelope"]["source_id"] for inst in installations}) == 2
    assert len({inst["envelope"]["collector_version"] for inst in installations}) == 2

    # No inferred license entitlement from installation count or device observations.
    assert all(r["license_state"] == "unconfirmed" for r in resolved_installs)
    assert lic_store.claims[sku["license_claim"]["license_claim_id"]]["redistribution_decision"]["decision"] == "held"
    assert lic_store.claims[sku["license_claim"]["license_claim_id"]]["concluded_review"] is None

    # Queries sent to software_catalog never leak device/tenant/installation keys.
    assert len(matcher.queries) == 2
    assert all(SW_INGEST_MATCHING.find_forbidden_keys(q) == [] for q in matcher.queries)


# ---------------------------------------------------------------------------
# 9. Three-collections boundary refusals and offline zero-network guarantee
# ---------------------------------------------------------------------------


def test_catalog_boundaries_refuse_unit_data_and_wrong_collection() -> None:
    sample_install = FIXTURE["package_vs_install_st01"]["device_installations"][0]
    device_id = sample_install["envelope"]["device_id"]
    tenant_id = sample_install["tenant_id"]
    install_id = sample_install["installation_id"]

    # SoftwareProductMatcher refuses installation/device/tenant keys and user_data target.
    pm = SoftwareProductMatcher()
    for bad_key, bad_val in (
        ("device_id", device_id),
        ("tenant_id", tenant_id),
        ("installation_id", install_id),
        ("serial_number", "SYNTH-SERIAL-PLACEHOLDER"),
    ):
        refused = pm.apply(
            {
                "operation": "resolve_installation",
                "target_collection": "software_catalog",
                "installation": {"title": "Probe", bad_key: bad_val},
            }
        )
        assert refused["disposition"] == "refused", bad_key
        assert refused["reason"] == "forbidden_installation_or_tenant_data", bad_key

    wrong_col = pm.apply(
        {
            "operation": "resolve_installation",
            "target_collection": "user_data",
            "installation": {"title": "Probe"},
        }
    )
    assert wrong_col == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # LicensingStore refuses tenant/device/installation keys at any depth.
    lic = SW_LICENSING.LicensingStore()
    lic_refused = lic.apply(
        {
            "operation": "submit_claim",
            "license_claim_id": "lc-leak-probe",
            "product_id": "prod-x",
            "source": "observed",
            "declared_license": {"spdx": "MIT"},
            "nested": {"installation_id": install_id},
        }
    )
    assert lic_refused["disposition"] == "refused"
    assert lic_refused["reason"] == "forbidden_keys_found"

    # SoftwareIngestMatcher refuses tenant-side observation missing required provenance.
    matcher = _build_ingest_matcher(FIXTURE["matching_matrix"])
    missing_obs_ts = copy.deepcopy(FIXTURE["matching_matrix"]["cases"][0]["observation"])
    missing_obs_ts.pop("observed_at")
    with pytest.raises(SW_INGEST_MATCHING.ObservationRefused):
        matcher.match(missing_obs_ts)


def test_e18_wp09_offline_zero_network_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid_network(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("live network access is forbidden in E18-WP09 verification tests")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)

    matcher = _build_ingest_matcher(FIXTURE["matching_matrix"])
    for case in FIXTURE["matching_matrix"]["cases"]:
        res = matcher.match(copy.deepcopy(case["observation"]))
        assert res["product_id"] == case["expected"]["product_id"]
