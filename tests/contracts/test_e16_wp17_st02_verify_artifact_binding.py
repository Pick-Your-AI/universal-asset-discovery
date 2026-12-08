"""Offline stdlib-only contract verification suite for UAD-E16-WP17-T01-ST02 (#1248).

Independently verifies SBOM artifact binding, policy-version binding, and
completeness against the authoritative packaged manifest across:
  - ``docs/security/sbom.md`` (pinned policy & doc-sync contract tables)
  - ``tests/fixtures/security/sbom.json`` (synthetic inventory, golden SBOM,
    and negative controls)
  - ``docs/security/e16_wp17_specify_reproducible_sbom_for_release_outputs.py``
    (parent T01 SBOM generator, schema validator, and provenance verifier)
  - ``docs/security/test_e16_wp17_specify_reproducible_sbom_for_release_outputs.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp17_st01_generate_normalized_inventory.py``
    (sibling ST01 contract test suite)

Package-specific invariants verified:
  - Release artifact digest binding:
    ``release_artifact.artifact_digest == provenance_binding.release_digest
    == expected_release_digest == sha256(release_artifact_bytes)``.
  - Policy version binding:
    ``sbom.policy_version == provenance_binding.policy_version
    == expected_policy_version`` (non-empty and exact match).
  - Manifest, dependency graph, and canonical SBOM digest binding:
    ``manifest_digest``, ``dependency_graph_digest``, and
    ``sbom_canonical_sha256`` detect tampering fail closed.
  - Completeness against packaged manifest:
    omitted packaged dependencies, fictional missing inventory items, unexpected
    SBOM packages, package hash/scope/path mismatches, and missing or dangling
    dependency edges fail closed.
  - Explicit license & unverified-field distinction:
    provenance binding accepts explicit ``unknown``/``NOASSERTION`` licenses
    while surfacing ``license_gate_status = "blocked_unknown_or_conflicting_license"``
    vs. ``"cleared_all_spdx_verified"`` when all licenses are verified.
  - Three-collection isolation & passive-only posture:
    ``user_data`` / ``hardware_catalog`` / secret fields are rejected at any
    depth, ``passive_discovery_only: true`` / ``operational_approval_granted: false``
    holds, and unexercised capabilities (``unknown``, ``not_run``,
    ``not_supported``) are explicitly reported without mutating docs or fixtures.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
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

WORK_ITEM_ID = "UAD-E16-WP17-T01-ST02"
ISSUE_NUMBER = 1248
PARENT_WORK_ITEM_ID = "UAD-E16-WP17-T01"
PARENT_ISSUE_NUMBER = 1219
SIBLING_WORK_ITEM_ID = "UAD-E16-WP17-T01-ST01"
SIBLING_ISSUE_NUMBER = 1247

PARENT_MODULE_KEY = "uad_e16_wp17_st02_sbom_module"
PARENT_TESTS_KEY = "uad_e16_wp17_st02_sbom_parent_tests"
SIBLING_ST01_KEY = "uad_e16_wp17_st02_sibling_st01"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp17_specify_reproducible_sbom_for_release_outputs.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp17_specify_reproducible_sbom_for_release_outputs.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp17_st01_generate_normalized_inventory.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "sbom.json"
DOC_PATH = ROOT / "docs" / "security" / "sbom.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP17-T01-ST02.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_unique_module(PARENT_MODULE_KEY, PARENT_MODULE_PATH)
T01_TESTS = _load_unique_module(PARENT_TESTS_KEY, PARENT_TEST_PATH)

POLICY_VERSION = T01_MOD.POLICY_VERSION
SCHEMA_PROFILE = T01_MOD.SCHEMA_PROFILE
SCHEMA_VERSION = T01_MOD.SCHEMA_VERSION
SbomFailureCode = T01_MOD.SbomFailureCode
SbomValidationError = T01_MOD.SbomValidationError
ProvenanceVerificationReport = T01_MOD.ProvenanceVerificationReport
build_bom_ref = T01_MOD.build_bom_ref
canonical_json_bytes = T01_MOD.canonical_json_bytes
canonical_json_sha256 = T01_MOD.canonical_json_sha256
compute_manifest_digest = T01_MOD.compute_manifest_digest
compute_sha256_prefixed = T01_MOD.compute_sha256_prefixed
edge_sort_key = T01_MOD.edge_sort_key
generate_sbom = T01_MOD.generate_sbom
package_sort_key = T01_MOD.package_sort_key
parse_failure_codes_table = T01_MOD.parse_failure_codes_table
parse_schema_fields_table = T01_MOD.parse_schema_fields_table
validate_sbom_schema = T01_MOD.validate_sbom_schema
verify_sbom_provenance = T01_MOD.verify_sbom_provenance

ALLOWED_STDLIB_MODULES: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "dataclasses",
        "enum",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

OFFLINE_EXECUTION_POSTURE: dict[str, Any] = {
    "passive_discovery_only": True,
    "operational_approval_granted": False,
    "compute_opt_in_granted": False,
}

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-RELEASE-SIGNING-KMS",
        "area": "live_artifact_signature_and_kms_attestation",
        "status": "not_supported",
        "reason": (
            "Offline contract verification checks SHA-256 artifact digests and "
            "SLSA provenance refs only; live KMS signing or registry push is "
            "disabled (operational_approval_granted=false)."
        ),
        "evidence_ref": "docs/security/sbom.md",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PACKAGE-ARCHIVE-DOWNLOAD",
        "area": "live_binary_and_wheel_hash_recomputation",
        "status": "not_run",
        "reason": (
            "No network calls or package registry downloads run offline; package "
            "completeness and digests are verified against synthetic manifests."
        ),
        "evidence_ref": "tests/fixtures/security/sbom.json",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-THREE-COLLECTION-RLS",
        "area": "live_postgresql_rls_collection_isolation",
        "status": "not_run",
        "reason": (
            "No live PostgreSQL instance executes in offline stdlib tests; "
            "three-collection isolation is enforced via structural forbidden-key "
            "denial."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-COMPUTE-OPT-IN-EXECUTION",
        "area": "compute_opt_in_runtime_execution",
        "status": "not_supported",
        "reason": (
            "Passive discovery only (passive_discovery_only=true); packaging "
            "compute_opt_in artifacts in an SBOM never authorizes compute execution."
        ),
        "evidence_ref": "docs/security/sbom.md",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-RELEASE-DRIFT-RATE",
        "area": "production_release_manifest_drift_metrics",
        "status": "unknown",
        "reason": (
            "Real production release bundle sizes and live dependency drift rates "
            "cannot be derived from synthetic fixtures and remain explicitly unknown."
        ),
        "evidence_ref": "docs/security/sbom.md",
    },
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _offline_guard() -> tuple[Any, Any]:
    return (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    )


def _canonical_sbom_digest_payload(sbom: dict[str, Any]) -> dict[str, Any]:
    cloned = copy.deepcopy(sbom)
    binding = dict(cloned.get("provenance_binding", {}))
    binding.pop("sbom_canonical_sha256", None)
    cloned["provenance_binding"] = binding
    return cloned


def _build_synthetic_pkg(
    *,
    name: str,
    version: str,
    ecosystem: str = "pypi",
    runtime_id: str = "runtime-collector-py312",
    shipped_artifact_path: str | None = None,
    payload_seed: bytes | None = None,
    scope: str = "required",
    capability_boundary: str = "passive_discovery",
    license_declared: str = "MIT",
    license_concluded: str = "MIT",
    license_status: str = "spdx_verified",
    unknown_reason: str | None = None,
    supplier_verified: bool = True,
    unverified_fields: list[str] | None = None,
) -> dict[str, Any]:
    digest = compute_sha256_prefixed(
        payload_seed if payload_seed is not None else f"{ecosystem}:{name}:{version}:{runtime_id}".encode("utf-8")
    )
    artifact_path = (
        shipped_artifact_path
        if shipped_artifact_path is not None
        else f"runtimes/{runtime_id}/vendor/{name.replace('-', '_')}-{version}.whl"
    )
    return {
        "name": name,
        "version": version,
        "ecosystem": ecosystem,
        "runtime_id": runtime_id,
        "shipped_artifact_path": artifact_path,
        "hashes": {"sha256": digest},
        "scope": scope,
        "capability_boundary": capability_boundary,
        "supplier": {
            "name": f"Example Supplier for {name}",
            "kind": "upstream_oss",
            "source_url": f"https://example.invalid/{ecosystem}/{name}/{version}",
            "verified": supplier_verified,
        },
        "license": {
            "declared": license_declared,
            "concluded": license_concluded,
            "status": license_status,
            "unknown_reason": unknown_reason,
        },
        "evidence": {
            "source_manifest": "synthetic-test-manifest.json",
            "source_record_id": f"src-pkg-{name}-{version}-{runtime_id}",
            "retrieval_date": "2026-06-01T00:00:00Z",
            "unverified_fields": list(unverified_fields or []),
        },
    }


def _rebind_sbom_digests(sbom: dict[str, Any]) -> dict[str, Any]:
    """Recompute manifest, graph, and canonical SBOM digests after intentional edit."""
    updated = copy.deepcopy(sbom)
    updated["packages"] = sorted(updated["packages"], key=package_sort_key)
    updated["dependency_graph"] = sorted(updated["dependency_graph"], key=edge_sort_key)
    updated["evidence_metadata"]["package_count"] = len(updated["packages"])
    updated["evidence_metadata"]["edge_count"] = len(updated["dependency_graph"])
    updated["provenance_binding"]["manifest_digest"] = canonical_json_sha256(
        {
            "packages": updated["packages"],
            "dependency_graph": updated["dependency_graph"],
        }
    )
    updated["provenance_binding"]["dependency_graph_digest"] = canonical_json_sha256(
        updated["dependency_graph"]
    )
    updated["provenance_binding"]["sbom_canonical_sha256"] = canonical_json_sha256(
        _canonical_sbom_digest_payload(updated)
    )
    return updated


_FIXTURE_SNAPSHOT = _load_fixture()
_NEGATIVE_CONTROLS = _FIXTURE_SNAPSHOT["negative_controls"]


# --------------------------------------------------- layout, stdlib & doc-sync


def test_st02_layout_stdlib_only_imports_and_unique_sys_modules() -> None:
    for required_path in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
    ):
        assert required_path.is_file(), f"missing expected file: {required_path.name}"

    for directory in (
        "tests/contracts",
        "docs",
        "schemas",
        "collectors",
        "apps",
        "tests/integration",
    ):
        assert not (ROOT / directory / "__init__.py").exists(), (
            f"unexpected __init__.py in {directory}"
        )

    for source_path in (Path(__file__), PARENT_MODULE_PATH):
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=source_path.name)
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])
        assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS), sorted(
            imported_roots & FORBIDDEN_RUNTIME_IMPORTS
        )
        assert imported_roots <= ALLOWED_STDLIB_MODULES, sorted(
            imported_roots - ALLOWED_STDLIB_MODULES
        )

    assert PARENT_MODULE_KEY in sys.modules
    assert PARENT_TESTS_KEY in sys.modules
    sibling_st01 = _load_unique_module(SIBLING_ST01_KEY, SIBLING_ST01_PATH)
    assert SIBLING_ST01_KEY in sys.modules
    assert hasattr(sibling_st01, "test_st01_positive_normalized_inventory_scenarios")


def test_st02_fixture_hygiene_doc_sync_and_parent_invariants() -> None:
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    raw_self = Path(__file__).read_text(encoding="utf-8")
    for pattern in SECRET_PATTERNS:
        assert not pattern[0].search(raw_fixture), f"fixture matched secret pattern: {pattern[1]}"
        assert not pattern[0].search(raw_self), f"test suite matched secret pattern: {pattern[1]}"

    fixture = _load_fixture()
    assert WORK_ITEM_ID in fixture["issue_refs"]
    assert PARENT_WORK_ITEM_ID in fixture["issue_refs"]
    assert SIBLING_WORK_ITEM_ID in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    doc = _load_doc()
    assert WORK_ITEM_ID in doc
    assert f"#{ISSUE_NUMBER}" in doc
    for term in (
        "verify_sbom_provenance",
        "provenance_binding",
        "release_digest",
        "manifest_digest",
        "dependency_graph_digest",
        "sbom_canonical_sha256",
        "policy_version",
        "license_gate_status",
        "blocked_unknown_or_conflicting_license",
    ):
        assert term in doc, f"missing ST02 term {term!r} in docs/security/sbom.md"

    # Markdown local links must resolve inside repository root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken local link in sbom.md: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"

    assert parse_schema_fields_table(doc) == fixture["schema_fields"]
    parsed_failures = parse_failure_codes_table(doc)
    assert parsed_failures == fixture["provenance_failure_codes"]
    assert all(row["fail_closed"] == "true" for row in parsed_failures)
    assert {row["failure_code"] for row in parsed_failures} == {
        code.value for code in SbomFailureCode
    }

    # Parent T01 contract checks remain valid.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_forbidden_keys()
    T01_TESTS.test_doc_sync_schema_fields_and_failure_codes_match_fixture()
    T01_TESTS.test_provenance_verifies_against_schema_release_digest_and_dependency_graph()


# --------------------------------------------------- ST02 positive artifact binding


def test_st02_positive_golden_binding_checksums_policy_and_completeness() -> None:
    fixture = _load_fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])
    artifact_bytes = inventory["release_artifact"]["synthetic_payload_text"].encode("utf-8")
    expected_digest = compute_sha256_prefixed(artifact_bytes)

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        report = verify_sbom_provenance(
            sbom,
            expected_manifest=inventory,
            expected_release_digest=expected_digest,
            release_artifact_bytes=artifact_bytes,
            expected_policy_version=POLICY_VERSION,
        )

    assert isinstance(report, ProvenanceVerificationReport)
    assert report.verified is True
    assert report.status == "verified"
    assert report.failures == ()
    assert report.sbom_id == sbom["sbom_id"]
    assert report.policy_version == POLICY_VERSION
    assert report.release_digest == expected_digest
    assert sbom["release_artifact"]["artifact_digest"] == expected_digest
    assert sbom["provenance_binding"]["release_digest"] == expected_digest
    assert sbom["policy_version"] == POLICY_VERSION
    assert sbom["provenance_binding"]["policy_version"] == POLICY_VERSION
    assert sbom["provenance_binding"]["manifest_digest"] == compute_manifest_digest(inventory)
    assert sbom["provenance_binding"]["dependency_graph_digest"] == canonical_json_sha256(
        sorted(inventory["dependency_graph"], key=edge_sort_key)
    )
    assert sbom["provenance_binding"]["sbom_canonical_sha256"] == canonical_json_sha256(
        _canonical_sbom_digest_payload(sbom)
    )

    # Explicit unknown license stays visible and blocks the release license gate
    # without falsely invalidating artifact provenance binding.
    assert report.license_gate_status == "blocked_unknown_or_conflicting_license"
    assert report.unknown_license_packages == (
        "pkg:system-lib/libexample-telemetry-helper@0.9.4?runtime=runtime-collector-py312&sha256=1ddd779a9a56",
    )

    round_trip_report = json.loads(json.dumps(report.to_dict(), sort_keys=True))
    assert round_trip_report == {
        "verified": True,
        "status": "verified",
        "policy_version": POLICY_VERSION,
        "sbom_id": sbom["sbom_id"],
        "release_digest": expected_digest,
        "failures": [],
        "license_gate_status": "blocked_unknown_or_conflicting_license",
        "unknown_license_packages": list(report.unknown_license_packages),
    }


def test_st02_positive_shuffled_manifest_custom_policy_and_cleared_license_gate() -> None:
    fixture = _load_fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])

    # Replace unknown-license helper with an SPDX-verified synthetic package to
    # confirm license_gate_status transitions to cleared_all_spdx_verified.
    for idx, pkg in enumerate(inventory["packages"]):
        if pkg["license"]["status"] != "spdx_verified":
            inventory["packages"][idx] = _build_synthetic_pkg(
                name=pkg["name"],
                version=pkg["version"],
                ecosystem=pkg["ecosystem"],
                runtime_id=pkg["runtime_id"],
                shipped_artifact_path=pkg["shipped_artifact_path"],
                payload_seed=b"synthetic-spdx-verified-helper",
                scope=pkg["scope"],
                capability_boundary=pkg["capability_boundary"],
                license_declared="BSD-3-Clause",
                license_concluded="BSD-3-Clause",
                license_status="spdx_verified",
                unknown_reason=None,
                supplier_verified=True,
                unverified_fields=[],
            )
    # Update the edge referencing the replaced helper's bom_ref.
    new_helper_ref = build_bom_ref(
        "system-lib",
        "libexample-telemetry-helper",
        "0.9.4",
        "runtime-collector-py312",
        compute_sha256_prefixed(b"synthetic-spdx-verified-helper"),
    )
    for edge in inventory["dependency_graph"]:
        if "libexample-telemetry-helper" in edge["child_bom_ref"]:
            edge["child_bom_ref"] = new_helper_ref

    # Add a third runtime carrying the exact same package name & version 1.2.0.
    inventory["packages"].append(
        _build_synthetic_pkg(
            name="uad-shared-codec-example",
            version="1.2.0",
            ecosystem="pypi",
            runtime_id="runtime-edge-py312",
            payload_seed=b"synthetic-edge-codec-1.2.0",
        )
    )

    custom_policy = "e16-wp17-v2-synthetic-test"
    artifact_bytes = inventory["release_artifact"]["synthetic_payload_text"].encode("utf-8")
    expected_digest = compute_sha256_prefixed(artifact_bytes)

    shuffled_manifest = copy.deepcopy(inventory)
    shuffled_manifest["packages"] = list(reversed(shuffled_manifest["packages"]))
    shuffled_manifest["dependency_graph"] = list(reversed(shuffled_manifest["dependency_graph"]))

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        generated_sbom = generate_sbom(copy.deepcopy(inventory), policy_version=custom_policy)
        report = verify_sbom_provenance(
            generated_sbom,
            expected_manifest=shuffled_manifest,
            expected_release_digest=expected_digest,
            release_artifact_bytes=artifact_bytes,
            expected_policy_version=custom_policy,
        )

    assert report.verified is True
    assert report.status == "verified"
    assert report.failures == ()
    assert report.policy_version == custom_policy
    assert report.license_gate_status == "cleared_all_spdx_verified"
    assert report.unknown_license_packages == ()
    assert len(generated_sbom["packages"]) == 7


# --------------------------------------------------- ST02 negative controls (all fixture cases & all 14 codes)


def test_st02_fictional_missing_inventory_item_failure_report_validation() -> None:
    """Acceptance test: inject a fictional missing inventory item and validate report."""
    fixture = _load_fixture()
    manifest_with_fictional = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])
    artifact_bytes = manifest_with_fictional["release_artifact"]["synthetic_payload_text"].encode(
        "utf-8"
    )

    fictional_pkg = _build_synthetic_pkg(
        name="fictional-inventory-dependency-example",
        version="4.2.0",
        ecosystem="pypi",
        runtime_id="runtime-collector-py312",
        payload_seed=b"synthetic-fictional-missing-inventory-item-1248",
    )
    fictional_bom_ref = build_bom_ref(
        fictional_pkg["ecosystem"],
        fictional_pkg["name"],
        fictional_pkg["version"],
        fictional_pkg["runtime_id"],
        fictional_pkg["hashes"]["sha256"],
    )
    manifest_with_fictional["packages"].append(fictional_pkg)

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        report = verify_sbom_provenance(
            sbom,
            expected_manifest=manifest_with_fictional,
            expected_release_digest=sbom["release_artifact"]["artifact_digest"],
            release_artifact_bytes=artifact_bytes,
            expected_policy_version=POLICY_VERSION,
        )

    assert report.verified is False
    assert report.status == "failed"
    codes = {failure.code for failure in report.failures}
    assert SbomFailureCode.MISSING_PACKAGED_DEPENDENCY in codes
    assert SbomFailureCode.MANIFEST_DIGEST_MISMATCH in codes

    missing_items = [
        f for f in report.failures if f.code is SbomFailureCode.MISSING_PACKAGED_DEPENDENCY
    ]
    assert len(missing_items) == 1
    assert missing_items[0].target == fictional_bom_ref
    assert "fictional-inventory-dependency-example@4.2.0" in missing_items[0].detail
    assert "runtime-collector-py312" in missing_items[0].detail

    report_dict = report.to_dict()
    assert report_dict["verified"] is False
    assert report_dict["status"] == "failed"
    assert any(
        entry["code"] == "missing_packaged_dependency" and entry["target"] == fictional_bom_ref
        for entry in report_dict["failures"]
    )


@pytest.mark.parametrize(
    "control",
    _NEGATIVE_CONTROLS,
    ids=[item["id"] for item in _NEGATIVE_CONTROLS],
)
def test_st02_fixture_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    fixture = _load_fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])
    artifact_bytes = inventory["release_artifact"]["synthetic_payload_text"].encode("utf-8")
    expected_release_digest = sbom["release_artifact"]["artifact_digest"]
    expected_policy = POLICY_VERSION

    control_id = control["id"]
    if control_id == "neg-fictional-missing-inventory-item":
        inventory["packages"].append(
            _build_synthetic_pkg(
                name="fictional-control-missing-pkg",
                version="1.0.0",
                payload_seed=b"neg-fictional-missing-inventory-item",
            )
        )
    elif control_id == "neg-omitted-packaged-dependency":
        # Omit the standalone compute-optin leaf or pop first package.
        sbom["packages"] = [
            p for p in sbom["packages"] if p["name"] != "uad-ingest-api"
        ]
        sbom["evidence_metadata"]["package_count"] = len(sbom["packages"])
    elif control_id == "neg-wrong-release-artifact-digest":
        expected_release_digest = compute_sha256_prefixed(b"synthetic-wrong-release-digest")
    elif control_id == "neg-wrong-package-digest":
        mutated_digest = compute_sha256_prefixed(b"synthetic-mutated-package-digest")
        old_ref = sbom["packages"][0]["bom_ref"]
        p0 = sbom["packages"][0]
        new_ref = build_bom_ref(
            p0["ecosystem"], p0["name"], p0["version"], p0["runtime_id"], mutated_digest
        )
        p0["hashes"]["sha256"] = mutated_digest
        p0["bom_ref"] = new_ref
        for edge in sbom["dependency_graph"]:
            if edge["parent_bom_ref"] == old_ref:
                edge["parent_bom_ref"] = new_ref
            if edge["child_bom_ref"] == old_ref:
                edge["child_bom_ref"] = new_ref
        sbom = _rebind_sbom_digests(sbom)
    elif control_id == "neg-policy-version-mismatch":
        expected_policy = "e16-wp17-v999-stale-policy"
    elif control_id == "neg-collection-boundary-leak":
        sbom["packages"][0]["unit_serial"] = "synthetic-unit-serial-forbidden"
    else:
        raise AssertionError(f"Unhandled fixture negative control: {control_id!r}")

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        report = verify_sbom_provenance(
            sbom,
            expected_manifest=inventory,
            expected_release_digest=expected_release_digest,
            release_artifact_bytes=artifact_bytes,
            expected_policy_version=expected_policy,
        )

    assert report.verified is False, control_id
    assert report.status == "failed", control_id
    failure_codes = {f.code.value for f in report.failures}
    assert control["expected_failure_code"] in failure_codes, (control_id, failure_codes)


def test_st02_all_fourteen_provenance_failure_codes_triggered_fail_closed() -> None:
    """Exercise every single SbomFailureCode via isolated provenance tamper cases."""
    fixture = _load_fixture()
    base_inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    base_sbom = copy.deepcopy(fixture["golden_sbom"])
    artifact_bytes = base_inventory["release_artifact"]["synthetic_payload_text"].encode("utf-8")
    triggered_codes: set[SbomFailureCode] = set()

    def _run(
        sbom_payload: Any,
        *,
        manifest: dict[str, Any] = base_inventory,
        expected_digest: str | None = base_sbom["release_artifact"]["artifact_digest"],
        bytes_arg: bytes | None = artifact_bytes,
        policy: str = POLICY_VERSION,
    ) -> ProvenanceVerificationReport:
        guard1, guard2 = _offline_guard()
        with guard1, guard2:
            rep = verify_sbom_provenance(
                sbom_payload,
                expected_manifest=manifest,
                expected_release_digest=expected_digest,
                release_artifact_bytes=bytes_arg,
                expected_policy_version=policy,
            )
        assert rep.verified is False
        assert rep.status == "failed"
        triggered_codes.update(f.code for f in rep.failures)
        return rep

    # 1. schema_validation_failed (non-dict root + invalid schema field)
    non_dict_rep = _run(["not-an-sbom-object"])
    assert non_dict_rep.license_gate_status == "blocked_schema_invalid"
    assert {f.code for f in non_dict_rep.failures} == {SbomFailureCode.SCHEMA_VALIDATION_FAILED}

    bad_schema_sbom = copy.deepcopy(base_sbom)
    bad_schema_sbom["schema_profile"] = "unsupported-profile-v99"
    rep = _run(bad_schema_sbom)
    assert SbomFailureCode.SCHEMA_VALIDATION_FAILED in {f.code for f in rep.failures}

    # 2. collection_boundary_violation
    leak_sbom = copy.deepcopy(base_sbom)
    leak_sbom["release"]["build_identity"]["tenant_id"] = "synthetic-tenant-forbidden"
    rep = _run(leak_sbom)
    assert SbomFailureCode.COLLECTION_BOUNDARY_VIOLATION in {f.code for f in rep.failures}

    # 3. release_digest_mismatch (binding vs artifact & expected digest)
    wrong_digest = compute_sha256_prefixed(b"synthetic-wrong-release-bytes")
    binding_mismatch_sbom = copy.deepcopy(base_sbom)
    binding_mismatch_sbom["provenance_binding"]["release_digest"] = wrong_digest
    rep = _run(binding_mismatch_sbom, bytes_arg=None)
    assert SbomFailureCode.RELEASE_DIGEST_MISMATCH in {f.code for f in rep.failures}

    # 4. artifact_bytes_digest_mismatch
    rep = _run(copy.deepcopy(base_sbom), bytes_arg=b"synthetic-tampered-release-payload")
    assert {f.code for f in rep.failures} == {SbomFailureCode.ARTIFACT_BYTES_DIGEST_MISMATCH}

    # 5. policy_version_mismatch (both sbom.policy_version and binding.policy_version)
    binding_policy_sbom = copy.deepcopy(base_sbom)
    binding_policy_sbom["provenance_binding"]["policy_version"] = "e16-wp17-v0-stale"
    rep = _run(binding_policy_sbom)
    assert SbomFailureCode.POLICY_VERSION_MISMATCH in {f.code for f in rep.failures}

    # 6. sbom_canonical_digest_mismatch
    canon_sbom = copy.deepcopy(base_sbom)
    canon_sbom["provenance_binding"]["sbom_canonical_sha256"] = compute_sha256_prefixed(
        b"tampered-canonical"
    )
    rep = _run(canon_sbom)
    assert {f.code for f in rep.failures} == {SbomFailureCode.SBOM_CANONICAL_DIGEST_MISMATCH}

    # 7. manifest_digest_mismatch
    manifest_tamper_sbom = copy.deepcopy(base_sbom)
    manifest_tamper_sbom["provenance_binding"]["manifest_digest"] = compute_sha256_prefixed(
        b"tampered-manifest-digest"
    )
    rep = _run(manifest_tamper_sbom)
    assert SbomFailureCode.MANIFEST_DIGEST_MISMATCH in {f.code for f in rep.failures}

    # 8. dependency_graph_digest_mismatch
    graph_tamper_sbom = copy.deepcopy(base_sbom)
    graph_tamper_sbom["provenance_binding"]["dependency_graph_digest"] = compute_sha256_prefixed(
        b"tampered-graph-digest"
    )
    rep = _run(graph_tamper_sbom)
    assert SbomFailureCode.DEPENDENCY_GRAPH_DIGEST_MISMATCH in {f.code for f in rep.failures}

    # 9. missing_packaged_dependency
    omitted_sbom = copy.deepcopy(base_sbom)
    omitted_sbom["packages"].pop()
    omitted_sbom = _rebind_sbom_digests(omitted_sbom)
    rep = _run(omitted_sbom)
    assert SbomFailureCode.MISSING_PACKAGED_DEPENDENCY in {f.code for f in rep.failures}

    # 10. unexpected_sbom_package
    unexpected_sbom = copy.deepcopy(base_sbom)
    extra_digest = compute_sha256_prefixed(b"synthetic-unexpected-pkg-1248")
    unexpected_sbom["packages"].append(
        {
            "bom_ref": build_bom_ref(
                "pypi", "zzz-unexpected-pkg", "0.1.0", "runtime-api-py312", extra_digest
            ),
            "purl": "pkg:pypi/zzz-unexpected-pkg@0.1.0",
            "name": "zzz-unexpected-pkg",
            "version": "0.1.0",
            "ecosystem": "pypi",
            "runtime_id": "runtime-api-py312",
            "shipped_artifact_path": "runtimes/api-py312/vendor/zzz_unexpected-0.1.0.whl",
            "hashes": {"sha256": extra_digest},
            "scope": "optional",
            "capability_boundary": "control_plane",
            "supplier": {
                "name": "Example Supplier",
                "kind": "upstream_oss",
                "source_url": "https://example.invalid/zzz",
                "verified": True,
            },
            "license": {
                "declared": "MIT",
                "concluded": "MIT",
                "status": "spdx_verified",
                "unknown_reason": None,
            },
            "evidence": {
                "source_manifest": "api-lock-synthetic.json",
                "source_record_id": "src-pkg-unexpected-1248",
                "retrieval_date": "2026-06-01T00:00:00Z",
                "unverified_fields": [],
            },
        }
    )
    unexpected_sbom = _rebind_sbom_digests(unexpected_sbom)
    rep = _run(unexpected_sbom)
    assert SbomFailureCode.UNEXPECTED_SBOM_PACKAGE in {f.code for f in rep.failures}

    # 11. package_digest_mismatch (even when bom_ref & canonical digests are rebound)
    pkg_hash_sbom = copy.deepcopy(base_sbom)
    p0 = pkg_hash_sbom["packages"][0]
    old_ref = p0["bom_ref"]
    bad_hash = compute_sha256_prefixed(b"synthetic-wrong-pkg-binary")
    new_ref = build_bom_ref(p0["ecosystem"], p0["name"], p0["version"], p0["runtime_id"], bad_hash)
    p0["hashes"]["sha256"] = bad_hash
    p0["bom_ref"] = new_ref
    for edge in pkg_hash_sbom["dependency_graph"]:
        if edge["parent_bom_ref"] == old_ref:
            edge["parent_bom_ref"] = new_ref
        if edge["child_bom_ref"] == old_ref:
            edge["child_bom_ref"] = new_ref
    pkg_hash_sbom = _rebind_sbom_digests(pkg_hash_sbom)
    rep = _run(pkg_hash_sbom)
    assert SbomFailureCode.PACKAGE_DIGEST_MISMATCH in {f.code for f in rep.failures}

    # 12. package_version_or_runtime_mismatch (scope & shipped_artifact_path)
    scope_sbom = copy.deepcopy(base_sbom)
    scope_sbom["packages"][0]["scope"] = "build_only"
    scope_sbom = _rebind_sbom_digests(scope_sbom)
    rep_scope = _run(scope_sbom)
    assert SbomFailureCode.PACKAGE_VERSION_OR_RUNTIME_MISMATCH in {
        f.code for f in rep_scope.failures
    }

    path_sbom = copy.deepcopy(base_sbom)
    path_sbom["packages"][0]["shipped_artifact_path"] = "runtimes/wrong/path.so"
    path_sbom = _rebind_sbom_digests(path_sbom)
    rep_path = _run(path_sbom)
    assert SbomFailureCode.PACKAGE_VERSION_OR_RUNTIME_MISMATCH in {
        f.code for f in rep_path.failures
    }

    # 13. missing_dependency_edge
    missing_edge_sbom = copy.deepcopy(base_sbom)
    missing_edge_sbom["dependency_graph"].pop()
    missing_edge_sbom = _rebind_sbom_digests(missing_edge_sbom)
    rep = _run(missing_edge_sbom)
    assert SbomFailureCode.MISSING_DEPENDENCY_EDGE in {f.code for f in rep.failures}

    # 14. dangling_dependency_edge
    dangling_sbom = copy.deepcopy(base_sbom)
    dangling_sbom["dependency_graph"].append(
        {
            "parent_bom_ref": dangling_sbom["packages"][0]["bom_ref"],
            "child_bom_ref": "pkg:pypi/dangling-missing@0.0.1?runtime=none&sha256=000000000000",
            "relationship": "DEPENDS_ON",
        }
    )
    dangling_sbom = _rebind_sbom_digests(dangling_sbom)
    rep = _run(dangling_sbom)
    assert SbomFailureCode.DANGLING_DEPENDENCY_EDGE in {f.code for f in rep.failures}

    assert triggered_codes == set(SbomFailureCode)


def test_st02_runtime_and_version_drift_on_shared_package_fail_closed() -> None:
    """Verify multi-runtime shared packages cannot substitute one runtime/version for another."""
    fixture = _load_fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])

    # Change collector runtime's uad-shared-codec-example version from 1.2.0 to 2.0.1 in SBOM.
    drifted = copy.deepcopy(sbom)
    for pkg in drifted["packages"]:
        if pkg["name"] == "uad-shared-codec-example" and pkg["runtime_id"] == "runtime-collector-py312":
            pkg["version"] = "2.0.1"
            pkg["purl"] = "pkg:pypi/uad-shared-codec-example@2.0.1"
            pkg["bom_ref"] = build_bom_ref(
                pkg["ecosystem"],
                pkg["name"],
                "2.0.1",
                pkg["runtime_id"],
                pkg["hashes"]["sha256"],
            )
    drifted = _rebind_sbom_digests(drifted)

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        report = verify_sbom_provenance(drifted, expected_manifest=inventory)

    assert report.verified is False
    codes = {f.code for f in report.failures}
    assert SbomFailureCode.MISSING_PACKAGED_DEPENDENCY in codes
    assert SbomFailureCode.UNEXPECTED_SBOM_PACKAGE in codes


# --------------------------------------------------- isolation, posture & unexercised capabilities


@pytest.mark.parametrize("forbidden_key", sorted(T01_MOD.FORBIDDEN_COLLECTION_KEYS))
def test_st02_three_collection_isolation_rejects_all_forbidden_keys_in_provenance(
    forbidden_key: str,
) -> None:
    fixture = _load_fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    poisoned_sbom = copy.deepcopy(fixture["golden_sbom"])
    poisoned_sbom["provenance_binding"][forbidden_key] = "synthetic-forbidden-value"

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        report = verify_sbom_provenance(poisoned_sbom, expected_manifest=inventory)

    assert report.verified is False
    assert SbomFailureCode.COLLECTION_BOUNDARY_VIOLATION in {f.code for f in report.failures}


def test_st02_passive_posture_unexercised_capabilities_and_zero_mutations() -> None:
    watched_files = (
        DOC_PATH,
        FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
    )
    digests_before = {path: _sha256_file(path) for path in watched_files}

    assert OFFLINE_EXECUTION_POSTURE["passive_discovery_only"] is True
    assert OFFLINE_EXECUTION_POSTURE["operational_approval_granted"] is False
    assert OFFLINE_EXECUTION_POSTURE["compute_opt_in_granted"] is False

    # Verify capability boundaries stay distinct inside the verified golden SBOM.
    fixture = _load_fixture()
    sbom = fixture["golden_sbom"]
    boundaries = {pkg["name"]: pkg["capability_boundary"] for pkg in sbom["packages"]}
    assert boundaries["uad-passive-collector"] == "passive_discovery"
    assert boundaries["uad-ingest-api"] == "control_plane"
    assert boundaries["uad-compute-optin-runner-example"] == "compute_opt_in"

    # Verify explicit unexercised capabilities use only unknown / not_run / not_supported.
    allowed_unexercised_states = frozenset({"unknown", "not_run", "not_supported"})
    observed_states = {entry["status"] for entry in UNEXERCISED_CAPABILITIES}
    assert observed_states == allowed_unexercised_states
    for entry in UNEXERCISED_CAPABILITIES:
        assert entry["status"] in allowed_unexercised_states
        assert entry["reason"].strip()
        assert (ROOT / entry["evidence_ref"]).is_file()

    # Run provenance verification once more and confirm zero pinned-file mutations.
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    artifact_bytes = inventory["release_artifact"]["synthetic_payload_text"].encode("utf-8")
    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        report = verify_sbom_provenance(
            copy.deepcopy(sbom),
            expected_manifest=inventory,
            expected_release_digest=sbom["release_artifact"]["artifact_digest"],
            release_artifact_bytes=artifact_bytes,
            expected_policy_version=POLICY_VERSION,
        )
    assert report.verified is True

    for path, digest_before in digests_before.items():
        assert _sha256_file(path) == digest_before, f"unexpected mutation to {path.name}"
