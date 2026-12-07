"""Offline stdlib-only contract tests for UAD-E19-WP05-T01 (#1414) and ST01 (#1435).

Verifies ``docs/catalog/software.md`` against the source-pinned synthetic fixture at
``tests/fixtures/catalog/e19-wp05/software-identity-licensing.json`` and the
repository's merged software catalog, editions, package identifier/PURL/version,
licensing metadata, SPDX integration, platform compatibility, and ingest matching
contracts:

  - Every documented path and markdown link in ``docs/catalog/software.md`` resolves
    inside the repository with zero local home paths or secrets.
  - All pinned source SHA-256 digests match the repository files on disk.
  - Fixture software records round-trip cleanly across JSON, PURL canonicalization,
    version classification, and full identity tuples ``(publisher_id, product_id,
    edition_id, version_raw, version_scheme, os, arch, canonical_purl)``.
  - Two editions of the same product at the same version and platform-specific
    packages under a release remain distinguishable; unresolved/noassertion/conflicting
    licenses stay explicit and unknown.
  - All licensing attribution examples identify declared/source evidence,
    maintainer ``concluded_review``, ``redistribution_decision``, and platform
    compatibility states separately without treating a package or marketing label or
    ``public_access: true`` as approval.
  - Zero tenant, user, device, installation, or serial keys appear in
    ``software_catalog``; tenant-side observations conform to
    ``schemas/observations/v1.json``.
  - Fail-closed negative controls reject unit/install/serial leaks, wrong target
    collections, decisions without review, invalid PURLs, coerced opaque versions,
    invalid SPDX expressions, missing evidence, and drifted source pins.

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

DOC_DIR = ROOT / "docs" / "catalog"
DOC_PATH = DOC_DIR / "software.md"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "catalog"
    / "e19-wp05"
    / "software-identity-licensing.json"
)

UUID_RE = re.compile(r"[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}")
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
PATH_PREFIXES = (
    "../",
    "./",
    "docs/",
    "schemas/",
    "packages/",
    "services/",
    "database/",
    "scripts/",
    "tests/",
    "prompts/",
)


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


if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

PKG_ID_DIR = ROOT / "schemas" / "software-catalog" / "package-identifiers"
if str(PKG_ID_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_ID_DIR))

SW_CATALOG_MODEL = _load_module(
    "uad_e19_wp05_sw_catalog_model",
    ROOT / "schemas" / "software-catalog" / "universal-software-catalog-model" / "software_catalog.py",
)
SW_EDITIONS = _load_module(
    "uad_e19_wp05_sw_editions",
    ROOT / "schemas" / "software-catalog" / "editions" / "software_editions.py",
)
SW_LICENSING = _load_module(
    "uad_e19_wp05_sw_licensing",
    ROOT / "schemas" / "software-catalog" / "licensing-metadata" / "licensing_metadata.py",
)
SW_SPDX = _load_module(
    "uad_e19_wp05_sw_spdx",
    ROOT / "schemas" / "software-catalog" / "spdx-integration" / "spdx_integration.py",
)
SW_COMPAT = _load_module(
    "uad_e19_wp05_sw_compat",
    ROOT / "schemas" / "software-catalog" / "platform-compatibility" / "platform_compatibility.py",
)
SW_PURL = _load_module("purl", PKG_ID_DIR / "purl.py")
SW_VERSIONS = _load_module("versions", PKG_ID_DIR / "versions.py")
SW_PKG_VALIDATOR = _load_module("uad_e19_wp05_pkg_validator", PKG_ID_DIR / "validator.py")
SW_INGEST_MATCHING = _load_module(
    "uad_e19_wp05_sw_ingest_matching",
    ROOT / "services" / "ingest" / "matching" / "software" / "matching_software.py",
)
SW_VERSION_MATCHING = _load_module(
    "uad_e19_wp05_sw_version_matching",
    ROOT / "packages" / "uad_software_version_matching" / "software_version_matching.py",
)

from uad_software_aliases import SoftwareAliasRegistry  # noqa: E402

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


class SoftwareDocValidationError(ValueError):
    """Fail-closed validation error carrying a machine-checkable error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip()


def _validate_source_pins(pins: dict[str, dict[str, str]]) -> None:
    for rel_path, meta in pins.items():
        path = ROOT / rel_path
        if not path.is_file():
            raise SoftwareDocValidationError("source_pin_missing", rel_path)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != meta["sha256"]:
            raise SoftwareDocValidationError(
                "source_pin_digest_mismatch",
                f"{rel_path}: {actual} != {meta['sha256']}",
            )


def _identity_tuple_for_package(dataset: dict[str, Any], pkg: dict[str, Any]) -> list[Any]:
    releases = {r["id"]: r for r in dataset["releases"]}
    products = {p["id"]: p for p in dataset["products"]}
    rel = releases[pkg["release_id"]]
    prod = products[rel["product_id"]]
    return [
        prod["publisher_id"],
        prod["id"],
        rel["edition_id"],
        rel["version_raw"],
        rel["version_scheme"],
        pkg["os"],
        pkg["arch"],
        SW_PURL.canonical_purl(pkg["id"]),
    ]


# ---------------------------------------------------------------------------
# 1. Deliverables, repo hygiene, links, and source pins
# ---------------------------------------------------------------------------


def test_e19_wp05_deliverables_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert not (ROOT / "db").exists()

    for directory in (
        ROOT / "docs",
        DOC_DIR,
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
        ROOT / "tests" / "contracts",
    ):
        assert not (directory / "__init__.py").exists(), directory

    assert FIXTURE["work_item"] == "UAD-E19-WP05-T01"
    assert FIXTURE["issue_number"] == 1414
    assert FIXTURE["subtask_work_item"] == "UAD-E19-WP05-T01-ST01"
    assert FIXTURE["subtask_issue_number"] == 1435
    assert FIXTURE["deliverables"] == ["docs/catalog/software.md"]
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_real_device_values"] is False

    boundary = FIXTURE["collections_boundary"]
    assert boundary["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["unit_records_schema"] == "user_data"
    assert boundary["catalog_schema"] == "software_catalog"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["keep_unverified_fields_explicit"] is True
    assert boundary["passive_discovery_only"] is True
    assert boundary["separate_opt_in_required_for_compute"] is True
    assert boundary["compute_opt_in_default"] == "off"
    assert boundary["run_permission_implied"] is False


def test_documented_paths_resolve_and_doc_is_secret_and_local_path_free() -> None:
    doc_text = _doc()
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")

    for surface in (doc_text, raw_fixture):
        for pattern, label in SECRET_PATTERNS:
            assert not pattern.search(surface), label
        assert not LOCAL_PATH_RE.search(surface), "local home path leaked"

    candidates: set[str] = set()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip().split("#", 1)[0]
        if target and not target.startswith(("http://", "https://")):
            candidates.add(target)

    for match in re.finditer(r"`([^`]+)`", doc_text):
        token = match.group(1).strip()
        if (
            token.startswith(PATH_PREFIXES)
            and "://" not in token
            and " " not in token
            and "*" not in token
        ):
            candidates.add(token)

    assert candidates, "docs/catalog/software.md references no repo paths"
    for candidate in sorted(candidates):
        from_doc = (DOC_DIR / candidate).resolve()
        from_root = (ROOT / candidate).resolve()
        assert from_doc.exists() or from_root.exists(), candidate
        resolved = from_doc if from_doc.exists() else from_root
        assert str(resolved).startswith(str(ROOT)), candidate


def test_source_pins_match_repository_sha256_digests() -> None:
    _validate_source_pins(FIXTURE["source_pins"])


# ---------------------------------------------------------------------------
# 2. Universal software catalog model & round-trip identity tuples
# ---------------------------------------------------------------------------


def test_catalog_dataset_validates_and_round_trips_identity_tuples() -> None:
    dataset = copy.deepcopy(FIXTURE["catalog_dataset"])
    assert SW_CATALOG_MODEL.validate(dataset) == []

    # Round-trip JSON serialization must preserve dataset and validate identically.
    round_tripped = json.loads(json.dumps(dataset, sort_keys=True))
    assert round_tripped == dataset
    assert SW_CATALOG_MODEL.validate(round_tripped) == []

    # Forbidden-key scans across every software_catalog validator must be clean.
    assert SW_EDITIONS.find_forbidden_keys(dataset) == []
    assert SW_LICENSING.find_forbidden_keys(dataset) == []
    assert SW_PKG_VALIDATOR.find_forbidden_keys(dataset) == []
    assert SW_COMPAT.scan_forbidden_keys(dataset) == []

    # Verify current_license() resolves superseded community claim and preserves unresolved/noassertion.
    comm_claim = SW_CATALOG_MODEL.current_license(dataset, "uad-sw-rel:example-suite-community-2.4.0")
    assert comm_claim is not None and comm_claim["id"] == "uad-sw-lic:community-2.4.0-verified"
    assert comm_claim["status"] == "resolved"

    ent_claim = SW_CATALOG_MODEL.current_license(dataset, "uad-sw-rel:example-suite-enterprise-2.4.0")
    assert ent_claim is not None and ent_claim["status"] == "noassertion"
    assert ent_claim["spdx_expression"] == "NOASSERTION"
    assert ent_claim["redistribution"] == "blocked_until_reviewed"

    rpm_claim = SW_CATALOG_MODEL.current_license(dataset, "pkg:rpm/example/example-suite@2.4.0?arch=aarch64")
    assert rpm_claim is not None and rpm_claim["status"] == "unresolved"
    assert rpm_claim["spdx_expression"] is None
    assert rpm_claim["redistribution"] == "blocked_until_reviewed"


def test_two_editions_and_platform_packages_are_distinguishable_and_round_trip() -> None:
    doc_text = _doc()
    summary_table = _block(doc_text, "software-identity-summary")
    dataset = FIXTURE["catalog_dataset"]
    pkg_store = SW_PKG_VALIDATOR.PackageIdentifierStore()
    claims_by_subject = {
        c["subject_id"]: c
        for c in dataset["license_claims"]
        if c["id"] != "uad-sw-lic:community-2.4.0-initial"
    }
    releases_by_id = {r["id"]: r for r in dataset["releases"]}

    seen_tuples: list[tuple[Any, ...]] = []
    for sample in FIXTURE["identity_samples"]:
        sid = sample["sample_id"]
        assert sid in summary_table, sid
        pkg = dataset["packages"][sample["package_index"]]
        rel = releases_by_id[pkg["release_id"]]

        # Verify docs/catalog/software.md JSON snippet matches fixture package.
        if sample["doc_block"] is not None:
            doc_pkg = json.loads(_block(doc_text, sample["doc_block"]).strip("`json\n"))
            assert doc_pkg == pkg, sid

        # Round-trip PURL through both purl.py and software_catalog.py.
        canonical_a = SW_PURL.canonical_purl(pkg["id"])
        canonical_b = SW_CATALOG_MODEL.canonical_purl(pkg["id"])
        assert canonical_a == pkg["id"] and canonical_b == pkg["id"], sid

        val_res = pkg_store.apply({"operation": "validate_purl", "purl": pkg["id"]})
        assert val_res["disposition"] == "accepted"
        assert val_res["record"]["round_trip"] is True, sid

        stored = pkg_store.apply({
            "operation": "store_package",
            "purl": pkg["id"],
            "ecosystem_qualifier": sample["ecosystem_qualifier"],
            "raw_version": rel["version_raw"],
        })
        assert stored["disposition"] == "accepted", sid
        assert stored["record"]["package"]["version_state"] == sample["expected_version_state"], sid

        # Compare round-tripped identity tuple.
        ident_tuple = _identity_tuple_for_package(dataset, pkg)
        assert ident_tuple == sample["expected_identity_tuple"], sid
        seen_tuples.append(tuple(ident_tuple))

        # Check expected license status (either on package or parent release).
        lic = claims_by_subject.get(pkg["id"]) or claims_by_subject.get(pkg["release_id"])
        assert lic is not None, sid
        assert lic["status"] == sample["expected_license_status"], sid
        assert lic["redistribution"] == sample["expected_redistribution"], sid

    # All 5 identity tuples are mutually distinct.
    assert len(set(seen_tuples)) == len(FIXTURE["identity_samples"])

    # Two editions (Community vs Enterprise) at same version 2.4.0 stay distinct.
    ed_store = SW_EDITIONS.SoftwareEditionsStore()
    prod_res = ed_store.apply(copy.deepcopy(FIXTURE["editions_replay"]["product_registration"]))
    assert prod_res["disposition"] == "accepted"
    assert prod_res["record"]["product"]["product_id"] == FIXTURE["editions_replay"]["expected_product_id"]

    for ed_op in FIXTURE["editions_replay"]["editions"]:
        ed_res = ed_store.apply(copy.deepcopy(ed_op))
        assert ed_res["disposition"] == "accepted"

    variant_ids: list[str] = []
    for qual in FIXTURE["editions_replay"]["qualify_operations"]:
        q_res = ed_store.apply(copy.deepcopy(qual["operation"]))
        assert q_res["disposition"] == "accepted", qual["case_id"]
        v = q_res["variant"]
        assert v["qualifiers"]["ui_edition"]["value"] == qual["expected_edition_id"]
        assert v["qualifiers"]["license_rights"]["value"] == qual["expected_license_rights_value"]
        assert v["qualifiers"]["license_rights"]["status"] == qual["expected_license_rights_status"]
        assert v["rights_offered_by_edition"] is qual["expected_rights_offered_by_edition"]
        variant_ids.append(v["variant_id"])

    cmp_res = ed_store.apply({
        "operation": "compare_variants",
        "variant_a": variant_ids[0],
        "variant_b": variant_ids[1],
    })
    assert cmp_res["disposition"] == "accepted"
    assert cmp_res["same_variant"] is False
    assert cmp_res["same_version"] is True
    assert "ui_edition" in cmp_res["differing_axes"]
    assert "license_rights" in cmp_res["unknown_axes"]
    assert cmp_res["consolidation"] == "not_automatic"


# ---------------------------------------------------------------------------
# 3. ST01: Licensing attribution vs decision & compatibility state scan
# ---------------------------------------------------------------------------


def test_licensing_attribution_separates_evidence_review_decision_and_compat() -> None:
    doc_text = _doc()
    matrix_block = _block(doc_text, "license-attribution-matrix")

    lic_store = SW_LICENSING.LicensingStore()
    spdx_store = SW_SPDX.SpdxClaimStore()

    for case in FIXTURE["licensing_attribution_cases"]:
        cid = case["case_id"]
        assert cid in matrix_block, cid

        # Replay LicensingMetadata operations.
        last_claim: dict[str, Any] | None = None
        last_res: dict[str, Any] | None = None
        for op in case["licensing_ops"]:
            res = lic_store.apply(copy.deepcopy(op))
            assert res["disposition"] == "accepted", f"{cid}: {res}"
            last_res = res
            if "claim" in res:
                last_claim = res["claim"]

        assert last_claim is not None, cid
        assert last_claim["declared_license"]["spdx"] == case["expected_declared_spdx"], cid
        assert last_claim["concluded_review"] is not None, cid
        assert last_claim["concluded_review"]["concluded"]["license_kind"] == case["expected_concluded_kind"], cid
        assert last_claim["redistribution_decision"]["decision"] == case["expected_decision"], cid

        if case.get("expected_public_access_not_a_grant"):
            assert last_claim["public_access"] is True
            assert last_res is not None and last_res.get("public_access_is_not_a_grant") is True

        # Replay SPDX claim where present; parsing never verifies permission.
        if "spdx_op" in case:
            spdx_res = spdx_store.apply(copy.deepcopy(case["spdx_op"]))
            assert spdx_res["disposition"] == "accepted", f"{cid}: {spdx_res}"
            claim = spdx_res["record"]["claim"]
            assert claim["permission"] == "not_verified", cid
            for key, expected_val in case["expected_spdx"].items():
                assert claim[key] == expected_val, f"{cid}.{key}"

        # Replay platform compatibility scan.
        compat_store = SW_COMPAT.CompatibilityStore()
        for compat_claim in case["compat_claims"]:
            compat_store.admit(copy.deepcopy(compat_claim))
        q = case["compat_query"]
        first_claim = case["compat_claims"][0]
        compat_res = compat_store.resolve(
            first_claim["product"],
            first_claim["release"],
            q["os_family"],
            q["os_version"],
        )
        for key, expected_val in case["expected_compat"].items():
            assert compat_res[key] == expected_val, f"{cid}.compat.{key}"


def test_user_data_provenance_envelope_and_ingest_split() -> None:
    # Validate user_data observation envelope against schemas/observations/v1.json.
    obs_schema = json.loads((ROOT / "schemas" / "observations" / "v1.json").read_text(encoding="utf-8"))
    env = FIXTURE["user_data_provenance_envelope"]
    assert set(obs_schema["required"]) <= set(env)
    assert set(env) <= set(obs_schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id", "catalog_id"):
        assert UUID_RE.fullmatch(env[uuid_field]), uuid_field
    assert 0.0 <= env["match_confidence"] <= 1.0
    assert env["quality"]["state"] in obs_schema["properties"]["quality"]["properties"]["state"]["enum"]

    # Replay through SoftwareIngestMatcher verifying unit identifiers stay tenant-side.
    ver_matcher = SW_VERSION_MATCHING.SoftwareVersionMatcher()
    ver_matcher.apply({
        "operation": "register_version",
        "version_id": "ver-example-suite-2.4.0",
        "product_id": "uad-sw-prod:example-suite",
        "raw_version": "2.4.0",
        "ecosystem": "deb",
    })
    aliases = SoftwareAliasRegistry()
    products = {
        "uad-sw-prod:example-suite": SW_INGEST_MATCHING.SoftwareProduct(
            product_id="uad-sw-prod:example-suite",
            name="Example Suite",
            publisher_id="uad-sw-pub:example-publisher",
            ecosystem="deb",
            license_state="unconfirmed",
        )
    }
    ingest = SW_INGEST_MATCHING.SoftwareIngestMatcher(ver_matcher, aliases, products)
    result = ingest.match({
        "tenant_id": "tenant-synthetic-01",
        "device_id": env["device_id"],
        "observation_id": env["observation_id"],
        "observed_at": env["observed_at"],
        "unit": {"serial_number": "SYNTHETIC-UNIT-SERIAL-TEST", "install_path": "/opt/example-suite"},
        "product": {
            "title": "Example Suite",
            "publisher_id": "uad-sw-pub:example-publisher",
            "ecosystem": "deb",
            "version": "2.4.0",
            "platform": "linux",
            "package_id": "pkg:deb/example/example-suite@2.4.0?arch=amd64",
        },
    })
    assert result["product_id"] == "uad-sw-prod:example-suite"
    assert result["version_id"] == "ver-example-suite-2.4.0"
    assert result["license_state"] == "unconfirmed"  # preserved, never forced
    assert result["quality_state"] == "observed"
    for q in ingest.queries:
        assert SW_LICENSING.find_forbidden_keys(q) == []
        assert SW_VERSION_MATCHING.find_forbidden_keys(q) == []


# ---------------------------------------------------------------------------
# 4. Negative controls (fail-closed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["negative_controls"],
    ids=[item["case_id"] for item in FIXTURE["negative_controls"]],
)
def test_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    cid = control["case_id"]
    expected = control["expected_error_code"]

    if cid == "neg-installation-or-serial-in-catalog":
        bad_dataset = copy.deepcopy(FIXTURE["catalog_dataset"])
        bad_dataset["packages"][0]["installation_id"] = "install-synthetic-test"
        errors = SW_CATALOG_MODEL.validate(bad_dataset)
        assert any(err.startswith(expected) for err in errors), errors

        lic_res = SW_LICENSING.LicensingStore().apply({
            "operation": "submit_claim",
            "license_claim_id": "lc-neg-install",
            "product_id": "uad-sw-prod:example-suite",
            "source": "observed",
            "declared_license": {"spdx": "MIT"},
            "public_access": False,
            "unit_serial": "SYNTHETIC-UNIT-SERIAL-TEST",
        })
        assert lic_res["disposition"] == "refused"
        assert lic_res["reason"] == "forbidden_keys_found"

    elif cid == "neg-wrong-collection-target":
        res = SW_SPDX.SpdxClaimStore().apply({
            "target_collection": "user_data",
            "operation": "parse",
            "expression": "MIT",
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-decision-without-review":
        store = SW_LICENSING.LicensingStore()
        store.apply({
            "operation": "submit_claim",
            "license_claim_id": "lc-neg-no-review",
            "product_id": "uad-sw-prod:example-suite",
            "source": "submitted",
            "declared_license": {"spdx": "MIT"},
            "public_access": True,
        })
        res = store.apply({
            "operation": "set_decision",
            "license_claim_id": "lc-neg-no-review",
            "decision": "approved",
            "reason": "skip review attempt",
            "actor": "synthetic-actor",
            "at": "2026-12-02T00:00:00Z",
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-unresolved-allows-redistribution":
        bad = SW_CATALOG_MODEL.apply_patch(
            FIXTURE["catalog_dataset"],
            [{"op": "set", "path": ["license_claims", 3, "redistribution"], "value": "allowed_with_notices"}],
        )
        errors = SW_CATALOG_MODEL.validate(bad)
        assert any(err.startswith(expected) for err in errors), errors

    elif cid == "neg-resolved-with-noassertion":
        bad = SW_CATALOG_MODEL.apply_patch(
            FIXTURE["catalog_dataset"],
            [
                {"op": "set", "path": ["license_claims", 2, "status"], "value": "resolved"},
                {"op": "set", "path": ["license_claims", 2, "redistribution"], "value": "allowed_with_notices"},
            ],
        )
        errors = SW_CATALOG_MODEL.validate(bad)
        assert any(err.startswith(expected) for err in errors), errors

    elif cid == "neg-non-canonical-purl":
        bad = SW_CATALOG_MODEL.apply_patch(
            FIXTURE["catalog_dataset"],
            [{"op": "set", "path": ["packages", 3, "id"], "value": "pkg:generic/example-publisher/example-suite-enterprise@2.4.0?os=windows&arch=x86_64"}],
        )
        errors = SW_CATALOG_MODEL.validate(bad)
        assert any(err.startswith(expected) for err in errors), errors

    elif cid == "neg-purl-version-differs-from-release":
        bad = SW_CATALOG_MODEL.apply_patch(
            FIXTURE["catalog_dataset"],
            [{"op": "set", "path": ["packages", 2, "id"], "value": "pkg:pypi/example-suite@2.4.1"}],
        )
        errors = SW_CATALOG_MODEL.validate(bad)
        assert any(err.startswith(expected) for err in errors), errors

    elif cid == "neg-opaque-version-claimed-comparable":
        bad = SW_CATALOG_MODEL.apply_patch(
            FIXTURE["catalog_dataset"],
            [{"op": "set", "path": ["releases", 2, "version_state"], "value": "comparable"}],
        )
        errors = SW_CATALOG_MODEL.validate(bad)
        assert any(err.startswith(expected) for err in errors), errors

    elif cid == "neg-spdx-special-in-expression":
        res = SW_SPDX.SpdxClaimStore().apply({
            "target_collection": "software_catalog",
            "operation": "parse",
            "expression": "MIT AND NOASSERTION",
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-spdx-unknown-id-refused":
        res = SW_SPDX.SpdxClaimStore().apply({
            "target_collection": "software_catalog",
            "operation": "parse",
            "expression": "Not-An-SPDX-License-99",
            "policy": {"unknown_id": "refuse", "deprecated_id": "flag"},
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-missing-license-evidence":
        bad = SW_CATALOG_MODEL.apply_patch(
            FIXTURE["catalog_dataset"],
            [{"op": "set", "path": ["license_claims", 5, "evidence"], "value": []}],
        )
        errors = SW_CATALOG_MODEL.validate(bad)
        assert any(err.startswith(expected) for err in errors), errors

    elif cid == "neg-source-pin-digest-mismatch":
        pins = copy.deepcopy(FIXTURE["source_pins"])
        first_key = next(iter(pins))
        pins[first_key]["sha256"] = "0" * 64
        with pytest.raises(SoftwareDocValidationError) as exc_info:
            _validate_source_pins(pins)
        assert exc_info.value.code == expected

    else:
        raise AssertionError(f"unhandled negative control {cid!r}")
