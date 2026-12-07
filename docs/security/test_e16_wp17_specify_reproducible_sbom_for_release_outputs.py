"""Offline contract tests for reproducible release SBOM (#1219).

Covers UAD-E16-WP17 (#1203), UAD-E16-WP17-T01 (#1219), UAD-E16-WP17-T01-ST01 (#1247),
and UAD-E16-WP17-T01-ST02 (#1248) using Python 3.12+ stdlib + pytest:
  - Fixture sanity and doc-sync parity between `docs/security/sbom.md` and
    `tests/fixtures/security/sbom.json`.
  - Fixed synthetic release inventory reproducible output across two independent
    runs (including shuffled input packages and dependency edges).
  - Multi-runtime same-package different-version distinction (`uad-shared-codec-example`
    at `1.2.0` vs `2.0.1` across two shipped runtimes).
  - JSON round-trip validation against schema including explicit unknown license and
    unverified supplier fields (`NOASSERTION` + `unknown_reason` + `unverified_fields`).
  - Provenance verification against schema, release artifact digest, artifact bytes,
    policy version, canonical SBOM digest, and packaged dependency graph.
  - Fail-closed negative controls: fictional missing inventory item, omitted packaged
    dependency, wrong release artifact digest, mutated artifact bytes, mutated package
    hash, policy version mismatch, unexpected SBOM package, missing/dangling graph
    edges, unsorted ordering, ambiguous unknown license, and three-collection boundary
    violations (`tenant_id`, `device_id`, `unit_serial`, `serial_number`, `raw_value`).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent  # docs/security
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

MODULE_PATH = HERE / "e16_wp17_specify_reproducible_sbom_for_release_outputs.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp17_specify_reproducible_sbom_for_release_outputs",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

POLICY_VERSION = MOD.POLICY_VERSION
SCHEMA_PROFILE = MOD.SCHEMA_PROFILE
SCHEMA_VERSION = MOD.SCHEMA_VERSION
SbomFailureCode = MOD.SbomFailureCode
SbomValidationError = MOD.SbomValidationError
assert_valid_sbom_schema = MOD.assert_valid_sbom_schema
build_bom_ref = MOD.build_bom_ref
canonical_json_bytes = MOD.canonical_json_bytes
compute_sha256_prefixed = MOD.compute_sha256_prefixed
generate_sbom = MOD.generate_sbom
parse_failure_codes_table = MOD.parse_failure_codes_table
parse_schema_fields_table = MOD.parse_schema_fields_table
validate_sbom_schema = MOD.validate_sbom_schema
verify_sbom_provenance = MOD.verify_sbom_provenance

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "sbom.json"
DOC_PATH = HERE / "sbom.md"

FORBIDDEN_FIXTURE_KEYS = frozenset(
    {
        "tenant_id",
        "device_id",
        "user_id",
        "unit_serial",
        "serial_number",
        "raw_value",
        "password",
        "private_key",
        "client_secret",
        "api_key",
        "access_token",
    }
)


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


# --------------------------------------------------------------- fixture & doc-sync


def test_fixture_is_synthetic_and_free_of_forbidden_keys() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    def _collect_keys(obj: object, out: set[str]) -> None:
        if isinstance(obj, dict):
            for key, val in obj.items():
                out.add(str(key).lower())
                _collect_keys(val, out)
        elif isinstance(obj, list):
            for item in obj:
                _collect_keys(item, out)

    keys: set[str] = set()
    _collect_keys(fixture, keys)
    assert not (keys & FORBIDDEN_FIXTURE_KEYS), sorted(keys & FORBIDDEN_FIXTURE_KEYS)

    rendered = json.dumps(fixture)
    for marker in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "AKIA", "ghp_", "eyJ"):
        assert marker not in rendered, marker


def test_doc_sync_schema_fields_and_failure_codes_match_fixture() -> None:
    fixture = _fixture()
    doc_text = _doc()

    parsed_fields = parse_schema_fields_table(doc_text)
    assert parsed_fields == fixture["schema_fields"]

    parsed_failures = parse_failure_codes_table(doc_text)
    assert parsed_failures == fixture["provenance_failure_codes"]
    assert {row["failure_code"] for row in parsed_failures} == {
        code.value for code in SbomFailureCode
    }


# --------------------------------------------------------------- T01: reproducibility


def test_reproducible_output_across_two_runs_and_shuffled_inputs() -> None:
    fixture = _fixture()
    inventory_a = copy.deepcopy(fixture["synthetic_release_inventory"])
    inventory_b = copy.deepcopy(fixture["synthetic_release_inventory"])
    inventory_b["packages"] = list(reversed(inventory_b["packages"]))
    inventory_b["dependency_graph"] = list(reversed(inventory_b["dependency_graph"]))

    run_1 = generate_sbom(inventory_a)
    run_2 = generate_sbom(inventory_b)

    assert run_1 == run_2
    assert canonical_json_bytes(run_1) == canonical_json_bytes(run_2)
    assert (
        run_1["provenance_binding"]["sbom_canonical_sha256"]
        == run_2["provenance_binding"]["sbom_canonical_sha256"]
    )
    assert run_1 == fixture["golden_sbom"]


# --------------------------------------------------------------- ST01: profile, multi-runtime, unknown licenses


def test_same_package_different_versions_across_two_runtimes_stay_distinct() -> None:
    fixture = _fixture()
    sbom = generate_sbom(copy.deepcopy(fixture["synthetic_release_inventory"]))

    codec_entries = [
        pkg for pkg in sbom["packages"] if pkg["name"] == "uad-shared-codec-example"
    ]
    assert len(codec_entries) == 2

    by_runtime = {pkg["runtime_id"]: pkg for pkg in codec_entries}
    assert set(by_runtime) == {"runtime-collector-py312", "runtime-api-py312"}

    collector_pkg = by_runtime["runtime-collector-py312"]
    api_pkg = by_runtime["runtime-api-py312"]
    assert collector_pkg["version"] == "1.2.0"
    assert api_pkg["version"] == "2.0.1"
    assert collector_pkg["bom_ref"] != api_pkg["bom_ref"]
    assert collector_pkg["purl"] != api_pkg["purl"]
    assert collector_pkg["hashes"]["sha256"] != api_pkg["hashes"]["sha256"]


def test_round_trip_schema_validation_preserves_unknown_license_and_unverified_supplier() -> None:
    fixture = _fixture()
    generated = generate_sbom(copy.deepcopy(fixture["synthetic_release_inventory"]))
    serialized = json.dumps(generated, sort_keys=True)
    round_tripped = json.loads(serialized)

    assert validate_sbom_schema(round_tripped) == []
    assert_valid_sbom_schema(round_tripped)
    assert round_tripped["schema_profile"] == SCHEMA_PROFILE
    assert round_tripped["schema_version"] == SCHEMA_VERSION
    assert round_tripped["evidence_metadata"]["license_unknown_count"] == 1

    unknown_pkgs = [
        pkg for pkg in round_tripped["packages"] if pkg["license"]["status"] == "unknown"
    ]
    assert len(unknown_pkgs) == 1
    unknown_pkg = unknown_pkgs[0]
    assert unknown_pkg["name"] == "libexample-telemetry-helper"
    assert unknown_pkg["license"]["declared"] == "NOASSERTION"
    assert unknown_pkg["license"]["concluded"] == "NOASSERTION"
    assert unknown_pkg["license"]["unknown_reason"] == "upstream_manifest_omitted_license_field"
    assert unknown_pkg["supplier"]["verified"] is False
    assert set(unknown_pkg["evidence"]["unverified_fields"]) == {
        "license.concluded",
        "license.declared",
        "supplier.name",
    }


def test_ambiguous_or_silent_unknown_license_rejected_by_schema() -> None:
    fixture = _fixture()
    base_sbom = copy.deepcopy(fixture["golden_sbom"])
    target_idx = next(
        idx for idx, p in enumerate(base_sbom["packages"]) if p["license"]["status"] == "unknown"
    )

    # Case 1: unknown status without NOASSERTION concluded.
    bad_concluded = copy.deepcopy(base_sbom)
    bad_concluded["packages"][target_idx]["license"]["concluded"] = "MIT"
    errors = validate_sbom_schema(bad_concluded)
    assert any("license.concluded must be 'NOASSERTION'" in e for e in errors)

    # Case 2: unknown status without unknown_reason.
    bad_reason = copy.deepcopy(base_sbom)
    bad_reason["packages"][target_idx]["license"]["unknown_reason"] = None
    errors = validate_sbom_schema(bad_reason)
    assert any("license.unknown_reason required" in e for e in errors)

    # Case 3: unknown status missing from evidence.unverified_fields.
    bad_evidence = copy.deepcopy(base_sbom)
    bad_evidence["packages"][target_idx]["evidence"]["unverified_fields"] = ["supplier.name"]
    errors = validate_sbom_schema(bad_evidence)
    assert any("evidence.unverified_fields must include 'license.concluded'" in e for e in errors)

    # Case 4: spdx_verified claiming NOASSERTION is rejected.
    verified_idx = next(
        idx for idx, p in enumerate(base_sbom["packages"]) if p["license"]["status"] == "spdx_verified"
    )
    bad_verified = copy.deepcopy(base_sbom)
    bad_verified["packages"][verified_idx]["license"]["concluded"] = "NOASSERTION"
    errors = validate_sbom_schema(bad_verified)
    assert any("cannot use NOASSERTION/NONE" in e for e in errors)


def test_passive_discovery_and_compute_opt_in_scopes_preserved() -> None:
    fixture = _fixture()
    sbom = generate_sbom(copy.deepcopy(fixture["synthetic_release_inventory"]))
    boundaries = {pkg["name"]: pkg["capability_boundary"] for pkg in sbom["packages"]}
    assert boundaries["uad-passive-collector"] == "passive_discovery"
    assert boundaries["uad-ingest-api"] == "control_plane"
    assert boundaries["uad-compute-optin-runner-example"] == "compute_opt_in"


# --------------------------------------------------------------- ST02 & T01: provenance binding


def test_provenance_verifies_against_schema_release_digest_and_dependency_graph() -> None:
    fixture = _fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])
    artifact_bytes = inventory["release_artifact"]["synthetic_payload_text"].encode("utf-8")
    expected_digest = compute_sha256_prefixed(artifact_bytes)

    report = verify_sbom_provenance(
        sbom,
        expected_manifest=inventory,
        expected_release_digest=expected_digest,
        release_artifact_bytes=artifact_bytes,
        expected_policy_version=POLICY_VERSION,
    )
    assert report.verified is True
    assert report.status == "verified"
    assert report.failures == ()
    assert report.release_digest == expected_digest
    assert report.policy_version == POLICY_VERSION
    assert report.license_gate_status == "blocked_unknown_or_conflicting_license"
    assert len(report.unknown_license_packages) == 1


def test_fictional_missing_inventory_item_fails_provenance_st02() -> None:
    fixture = _fixture()
    inventory_with_fictional_item = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])

    fictional_digest = compute_sha256_prefixed(b"synthetic-fictional-missing-pkg")
    fictional_pkg = {
        "name": "fictional-missing-dependency-example",
        "version": "9.9.9",
        "ecosystem": "pypi",
        "runtime_id": "runtime-collector-py312",
        "shipped_artifact_path": "runtimes/collector-py312/vendor/fictional_missing-9.9.9.whl",
        "hashes": {"sha256": fictional_digest},
        "scope": "required",
        "capability_boundary": "passive_discovery",
        "supplier": {
            "name": "Example Fictional Supplier",
            "kind": "upstream_oss",
            "source_url": "https://example.invalid/fictional-missing-dependency",
            "verified": True,
        },
        "license": {
            "declared": "MIT",
            "concluded": "MIT",
            "status": "spdx_verified",
            "unknown_reason": None,
        },
        "evidence": {
            "source_manifest": "collector-lock-synthetic.json",
            "source_record_id": "src-pkg-fictional-missing-999",
            "retrieval_date": "2026-06-01T00:00:00Z",
            "unverified_fields": [],
        },
    }
    inventory_with_fictional_item["packages"].append(fictional_pkg)

    report = verify_sbom_provenance(
        sbom,
        expected_manifest=inventory_with_fictional_item,
        expected_release_digest=sbom["release_artifact"]["artifact_digest"],
    )
    assert report.verified is False
    assert report.status == "failed"
    codes = {f.code for f in report.failures}
    assert SbomFailureCode.MISSING_PACKAGED_DEPENDENCY in codes
    assert SbomFailureCode.MANIFEST_DIGEST_MISMATCH in codes
    missing_targets = [
        f.target
        for f in report.failures
        if f.code == SbomFailureCode.MISSING_PACKAGED_DEPENDENCY
    ]
    assert any("fictional-missing-dependency-example@9.9.9" in t for t in missing_targets)


def test_omitted_packaged_dependency_from_sbom_fails_provenance() -> None:
    fixture = _fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])

    omitted_pkg = sbom["packages"].pop(0)
    sbom["evidence_metadata"]["package_count"] = len(sbom["packages"])

    report = verify_sbom_provenance(
        sbom,
        expected_manifest=inventory,
        expected_release_digest=sbom["release_artifact"]["artifact_digest"],
    )
    assert report.verified is False
    codes = {f.code for f in report.failures}
    assert SbomFailureCode.MISSING_PACKAGED_DEPENDENCY in codes
    assert SbomFailureCode.SBOM_CANONICAL_DIGEST_MISMATCH in codes
    assert any(
        f.code == SbomFailureCode.MISSING_PACKAGED_DEPENDENCY and f.target == omitted_pkg["bom_ref"]
        for f in report.failures
    )


def test_wrong_release_artifact_digest_and_tampered_bytes_fail_provenance() -> None:
    fixture = _fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])

    wrong_digest = compute_sha256_prefixed(b"synthetic-wrong-release-artifact")
    report_wrong_expected = verify_sbom_provenance(
        sbom,
        expected_manifest=inventory,
        expected_release_digest=wrong_digest,
    )
    assert report_wrong_expected.verified is False
    assert {f.code for f in report_wrong_expected.failures} == {
        SbomFailureCode.RELEASE_DIGEST_MISMATCH
    }

    report_tampered_bytes = verify_sbom_provenance(
        sbom,
        expected_manifest=inventory,
        release_artifact_bytes=b"synthetic-tampered-release-bytes",
    )
    assert report_tampered_bytes.verified is False
    assert {f.code for f in report_tampered_bytes.failures} == {
        SbomFailureCode.ARTIFACT_BYTES_DIGEST_MISMATCH
    }

    tampered_sbom = copy.deepcopy(sbom)
    tampered_sbom["release_artifact"]["artifact_digest"] = wrong_digest
    report_tampered_sbom = verify_sbom_provenance(
        tampered_sbom,
        expected_manifest=inventory,
        expected_release_digest=sbom["release_artifact"]["artifact_digest"],
    )
    assert report_tampered_sbom.verified is False
    codes = {f.code for f in report_tampered_sbom.failures}
    assert SbomFailureCode.RELEASE_DIGEST_MISMATCH in codes
    assert SbomFailureCode.SBOM_CANONICAL_DIGEST_MISMATCH in codes


def test_wrong_package_digest_policy_version_and_canonical_tamper_fail_closed() -> None:
    fixture = _fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])

    # Wrong package digest (with updated bom_ref matching mutated hash).
    bad_pkg_sbom = copy.deepcopy(sbom)
    mutated_hash = compute_sha256_prefixed(b"synthetic-mutated-package-bytes")
    old_ref = bad_pkg_sbom["packages"][0]["bom_ref"]
    p0 = bad_pkg_sbom["packages"][0]
    new_ref = build_bom_ref(p0["ecosystem"], p0["name"], p0["version"], p0["runtime_id"], mutated_hash)
    p0["hashes"]["sha256"] = mutated_hash
    p0["bom_ref"] = new_ref
    for edge in bad_pkg_sbom["dependency_graph"]:
        if edge["parent_bom_ref"] == old_ref:
            edge["parent_bom_ref"] = new_ref
        if edge["child_bom_ref"] == old_ref:
            edge["child_bom_ref"] = new_ref
    bad_pkg_sbom["dependency_graph"].sort(key=lambda e: (e["parent_bom_ref"], e["child_bom_ref"], e["relationship"]))
    report_pkg = verify_sbom_provenance(bad_pkg_sbom, expected_manifest=inventory)
    assert report_pkg.verified is False
    assert SbomFailureCode.PACKAGE_DIGEST_MISMATCH in {f.code for f in report_pkg.failures}

    # Wrong policy version.
    report_policy = verify_sbom_provenance(
        copy.deepcopy(sbom),
        expected_manifest=inventory,
        expected_policy_version="e16-wp17-v999-mismatched",
    )
    assert report_policy.verified is False
    assert {f.code for f in report_policy.failures} == {
        SbomFailureCode.POLICY_VERSION_MISMATCH
    }

    # Tampered sbom_canonical_sha256.
    tampered_canon = copy.deepcopy(sbom)
    tampered_canon["provenance_binding"]["sbom_canonical_sha256"] = compute_sha256_prefixed(b"tampered")
    report_canon = verify_sbom_provenance(tampered_canon, expected_manifest=inventory)
    assert report_canon.verified is False
    assert {f.code for f in report_canon.failures} == {
        SbomFailureCode.SBOM_CANONICAL_DIGEST_MISMATCH
    }


def test_dependency_graph_edge_omission_dangling_and_unsorted_fail_closed() -> None:
    fixture = _fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])

    # Missing dependency edge.
    missing_edge_sbom = copy.deepcopy(sbom)
    missing_edge_sbom["dependency_graph"].pop()
    missing_edge_sbom["evidence_metadata"]["edge_count"] = len(missing_edge_sbom["dependency_graph"])
    report_edge = verify_sbom_provenance(missing_edge_sbom, expected_manifest=inventory)
    assert report_edge.verified is False
    assert SbomFailureCode.MISSING_DEPENDENCY_EDGE in {f.code for f in report_edge.failures}
    assert SbomFailureCode.DEPENDENCY_GRAPH_DIGEST_MISMATCH in {f.code for f in report_edge.failures}

    # Dangling edge.
    dangling_sbom = copy.deepcopy(sbom)
    dangling_sbom["dependency_graph"].append(
        {
            "parent_bom_ref": dangling_sbom["packages"][0]["bom_ref"],
            "child_bom_ref": "pkg:pypi/nonexistent@0.0.0?runtime=none&sha256=000000000000",
            "relationship": "DEPENDS_ON",
        }
    )
    dangling_sbom["evidence_metadata"]["edge_count"] = len(dangling_sbom["dependency_graph"])
    report_dangling = verify_sbom_provenance(dangling_sbom, expected_manifest=inventory)
    assert report_dangling.verified is False
    assert SbomFailureCode.DANGLING_DEPENDENCY_EDGE in {f.code for f in report_dangling.failures}

    # Unsorted packages rejected by schema validator.
    unsorted_sbom = copy.deepcopy(sbom)
    unsorted_sbom["packages"] = list(reversed(unsorted_sbom["packages"]))
    errors = validate_sbom_schema(unsorted_sbom)
    assert any("canonically sorted" in e for e in errors)


def test_unexpected_sbom_package_and_scope_mismatch_fail_provenance() -> None:
    fixture = _fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    sbom = copy.deepcopy(fixture["golden_sbom"])

    # Inject an unexpected package directly into SBOM that is absent from manifest.
    extra_digest = compute_sha256_prefixed(b"synthetic-unexpected-pkg")
    extra_pkg = {
        "bom_ref": build_bom_ref("pypi", "zzz-unexpected-example", "0.0.1", "runtime-api-py312", extra_digest),
        "purl": "pkg:pypi/zzz-unexpected-example@0.0.1",
        "name": "zzz-unexpected-example",
        "version": "0.0.1",
        "ecosystem": "pypi",
        "runtime_id": "runtime-api-py312",
        "shipped_artifact_path": "runtimes/api-py312/vendor/zzz_unexpected-0.0.1.whl",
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
            "source_record_id": "src-pkg-extra-999",
            "retrieval_date": "2026-06-01T00:00:00Z",
            "unverified_fields": [],
        },
    }
    sbom_extra = copy.deepcopy(sbom)
    sbom_extra["packages"].append(extra_pkg)
    sbom_extra["evidence_metadata"]["package_count"] = len(sbom_extra["packages"])
    report_extra = verify_sbom_provenance(sbom_extra, expected_manifest=inventory)
    assert report_extra.verified is False
    assert SbomFailureCode.UNEXPECTED_SBOM_PACKAGE in {f.code for f in report_extra.failures}
    report_dict = report_extra.to_dict()
    assert report_dict["verified"] is False
    assert report_dict["status"] == "failed"

    # Mutate scope on a manifest-matched package.
    sbom_scope = copy.deepcopy(sbom)
    sbom_scope["packages"][0]["scope"] = "build_only"
    report_scope = verify_sbom_provenance(sbom_scope, expected_manifest=inventory)
    assert report_scope.verified is False
    assert SbomFailureCode.PACKAGE_VERSION_OR_RUNTIME_MISMATCH in {f.code for f in report_scope.failures}


@pytest.mark.parametrize(
    "forbidden_key",
    ["tenant_id", "device_id", "unit_serial", "serial_number", "user_id", "raw_value"],
)
def test_three_collection_boundary_rejects_unit_or_tenant_fields(forbidden_key: str) -> None:
    fixture = _fixture()
    inventory = copy.deepcopy(fixture["synthetic_release_inventory"])
    inventory["packages"][0]["evidence"][forbidden_key] = "synthetic-forbidden-test-value"

    with pytest.raises(SbomValidationError) as exc_info:
        generate_sbom(inventory)
    assert exc_info.value.code == SbomFailureCode.COLLECTION_BOUNDARY_VIOLATION

    bad_sbom = copy.deepcopy(fixture["golden_sbom"])
    bad_sbom["packages"][0][forbidden_key] = "synthetic-forbidden-test-value"
    errors = validate_sbom_schema(bad_sbom)
    assert any(e.startswith("collection_boundary_violation") for e in errors)
