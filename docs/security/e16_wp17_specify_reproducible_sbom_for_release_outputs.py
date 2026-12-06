"""Reproducible SBOM generator, schema validator, and provenance verifier (UAD-E16-WP17-T01 / #1219).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP17-T01-ST01 (#1247): deterministic normalized SBOM generation under
    profile `uad-sbom-spdx-2.3-v1`, canonical ordering, runtime-qualified identifiers
    (preserving distinct entries for same-named packages at different versions across
    runtimes), explicit supplier/scope/hashes, and explicit unknown license fields.
  - UAD-E16-WP17-T01-ST02 (#1248): cryptographic binding of each SBOM to its release
    artifact SHA-256 digest, policy version, manifest digest, dependency graph digest,
    and canonical SBOM digest; fail-closed completeness and provenance verification.
  - Three-collection isolation: rejects tenant/user/device/unit-serial/raw-payload
    fields at any nesting depth so release SBOMs stay strictly in `release_integrity`.
  - Normative markdown table parsers for doc-fixture parity with `docs/security/sbom.md`.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re
from typing import Any


SCHEMA_PROFILE = "uad-sbom-spdx-2.3-v1"
SCHEMA_VERSION = "1.0.0"
POLICY_VERSION = "e16-wp17-v1"
GENERATOR_NAME = "uad-sbom-generator"
GENERATOR_VERSION = "1.0.0"

SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

ALLOWED_ECOSYSTEMS = frozenset(
    {"uad-first-party", "pypi", "system-lib", "oci-layer", "npm", "go"}
)
ALLOWED_SCOPES = frozenset({"required", "optional", "build_only", "dev_excluded"})
ALLOWED_CAPABILITY_BOUNDARIES = frozenset(
    {"passive_discovery", "control_plane", "compute_opt_in", "build_time"}
)
ALLOWED_SUPPLIER_KINDS = frozenset({"first_party", "upstream_oss", "vendor", "unknown"})
ALLOWED_LICENSE_STATUSES = frozenset(
    {"spdx_verified", "unverified", "unknown", "conflicting"}
)
ALLOWED_RELATIONSHIPS = frozenset(
    {"RUNTIME_COMPONENT", "DEPENDS_ON", "OPTIONAL_DEPENDENCY", "BUILD_TOOL"}
)

FORBIDDEN_COLLECTION_KEYS = frozenset(
    {
        "tenant_id",
        "device_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
        "raw_body",
        "source_body",
        "password",
        "private_key",
        "client_secret",
        "api_key",
        "access_token",
    }
)


class SbomFailureCode(str, Enum):
    """Fail-closed error codes for SBOM schema validation and provenance binding."""

    SCHEMA_VALIDATION_FAILED = "schema_validation_failed"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    RELEASE_DIGEST_MISMATCH = "release_digest_mismatch"
    ARTIFACT_BYTES_DIGEST_MISMATCH = "artifact_bytes_digest_mismatch"
    POLICY_VERSION_MISMATCH = "policy_version_mismatch"
    SBOM_CANONICAL_DIGEST_MISMATCH = "sbom_canonical_digest_mismatch"
    MANIFEST_DIGEST_MISMATCH = "manifest_digest_mismatch"
    DEPENDENCY_GRAPH_DIGEST_MISMATCH = "dependency_graph_digest_mismatch"
    MISSING_PACKAGED_DEPENDENCY = "missing_packaged_dependency"
    UNEXPECTED_SBOM_PACKAGE = "unexpected_sbom_package"
    PACKAGE_DIGEST_MISMATCH = "package_digest_mismatch"
    PACKAGE_VERSION_OR_RUNTIME_MISMATCH = "package_version_or_runtime_mismatch"
    MISSING_DEPENDENCY_EDGE = "missing_dependency_edge"
    DANGLING_DEPENDENCY_EDGE = "dangling_dependency_edge"


class SbomValidationError(ValueError):
    """Raised when inventory inputs or SBOM documents violate schema or isolation."""

    def __init__(self, code: SbomFailureCode, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ProvenanceFailure:
    """Single structured failure item emitted when provenance verification fails."""

    code: SbomFailureCode
    target: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code.value,
            "target": self.target,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ProvenanceVerificationReport:
    """Result of verifying an SBOM against schema, release digest, policy, and manifest."""

    verified: bool
    status: str
    policy_version: str
    sbom_id: str
    release_digest: str
    failures: tuple[ProvenanceFailure, ...]
    license_gate_status: str
    unknown_license_packages: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "status": self.status,
            "policy_version": self.policy_version,
            "sbom_id": self.sbom_id,
            "release_digest": self.release_digest,
            "failures": [f.to_dict() for f in self.failures],
            "license_gate_status": self.license_gate_status,
            "unknown_license_packages": list(self.unknown_license_packages),
        }


# --------------------------------------------------------------- hashing & canonicalization


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload as deterministic canonical UTF-8 JSON."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def compute_sha256_prefixed(data: bytes) -> str:
    """Return `sha256:<64-char lowercase hex>` digest of bytes."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def canonical_json_sha256(payload: Any) -> str:
    """Return prefixed SHA-256 digest of canonical JSON representation."""
    return compute_sha256_prefixed(canonical_json_bytes(payload))


def _scan_forbidden_collection_keys(payload: Any, path: str = "$") -> str | None:
    """Return dotted path if any forbidden user_data/unit-serial/secret key appears."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            if key_str.lower() in FORBIDDEN_COLLECTION_KEYS:
                return f"{path}.{key_str}"
            hit = _scan_forbidden_collection_keys(value, f"{path}.{key_str}")
            if hit is not None:
                return hit
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            hit = _scan_forbidden_collection_keys(item, f"{path}[{idx}]")
            if hit is not None:
                return hit
    return None


def _assert_no_forbidden_keys(payload: Any) -> None:
    hit = _scan_forbidden_collection_keys(payload)
    if hit is not None:
        raise SbomValidationError(
            SbomFailureCode.COLLECTION_BOUNDARY_VIOLATION,
            f"forbidden collection/unit/secret key at {hit}",
        )


# --------------------------------------------------------------- identifiers & sorting


def build_purl(ecosystem: str, name: str, version: str) -> str:
    """Construct canonical Package URL without runtime fragment."""
    return f"pkg:{ecosystem}/{name}@{version}"


def build_bom_ref(
    ecosystem: str,
    name: str,
    version: str,
    runtime_id: str,
    sha256_digest: str,
) -> str:
    """Construct collision-free bom_ref unique across (ecosystem, name, version, runtime, digest)."""
    if not SHA256_DIGEST_RE.fullmatch(sha256_digest):
        raise SbomValidationError(
            SbomFailureCode.SCHEMA_VALIDATION_FAILED,
            f"invalid sha256 digest for {name}@{version}: {sha256_digest!r}",
        )
    short_hex = sha256_digest.split(":", 1)[1][:12]
    return f"pkg:{ecosystem}/{name}@{version}?runtime={runtime_id}&sha256={short_hex}"


def package_sort_key(pkg: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Deterministic sort key ensuring stable ordering across runs."""
    return (
        str(pkg.get("name", "")).lower(),
        str(pkg.get("version", "")),
        str(pkg.get("runtime_id", "")),
        str(pkg.get("ecosystem", "")),
        str(pkg.get("bom_ref", "")),
    )


def edge_sort_key(edge: dict[str, Any]) -> tuple[str, str, str]:
    """Deterministic sort key for dependency graph edges."""
    return (
        str(edge.get("parent_bom_ref", "")),
        str(edge.get("child_bom_ref", "")),
        str(edge.get("relationship", "")),
    )


def _normalize_package_entry(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a single inventory package dict into canonical SBOM package format."""
    required = (
        "name",
        "version",
        "ecosystem",
        "runtime_id",
        "shipped_artifact_path",
        "hashes",
        "scope",
        "capability_boundary",
        "supplier",
        "license",
        "evidence",
    )
    for field in required:
        if field not in raw:
            raise SbomValidationError(
                SbomFailureCode.SCHEMA_VALIDATION_FAILED,
                f"package missing required field {field!r}",
            )

    name = str(raw["name"]).strip()
    version = str(raw["version"]).strip()
    ecosystem = str(raw["ecosystem"]).strip()
    runtime_id = str(raw["runtime_id"]).strip()
    shipped_artifact_path = str(raw["shipped_artifact_path"]).strip()
    hashes = dict(raw["hashes"])
    sha256_digest = str(hashes.get("sha256", "")).strip()
    scope = str(raw["scope"]).strip()
    capability_boundary = str(raw["capability_boundary"]).strip()

    if not name or not version or not runtime_id or not shipped_artifact_path:
        raise SbomValidationError(
            SbomFailureCode.SCHEMA_VALIDATION_FAILED,
            "package name, version, runtime_id, and shipped_artifact_path must be non-empty",
        )

    purl = build_purl(ecosystem, name, version)
    bom_ref = build_bom_ref(ecosystem, name, version, runtime_id, sha256_digest)

    supplier_in = raw["supplier"]
    supplier = {
        "name": str(supplier_in.get("name", "")).strip(),
        "kind": str(supplier_in.get("kind", "")).strip(),
        "source_url": str(supplier_in.get("source_url", "")).strip(),
        "verified": bool(supplier_in.get("verified")),
    }

    license_in = raw["license"]
    license_status = str(license_in.get("status", "")).strip()
    unknown_reason = license_in.get("unknown_reason")
    if unknown_reason is not None:
        unknown_reason = str(unknown_reason).strip() or None
    license_obj = {
        "declared": str(license_in.get("declared", "")).strip(),
        "concluded": str(license_in.get("concluded", "")).strip(),
        "status": license_status,
        "unknown_reason": unknown_reason,
    }

    evidence_in = raw["evidence"]
    unverified_fields = sorted({str(x).strip() for x in evidence_in.get("unverified_fields", []) if str(x).strip()})
    evidence = {
        "source_manifest": str(evidence_in.get("source_manifest", "")).strip(),
        "source_record_id": str(evidence_in.get("source_record_id", "")).strip(),
        "retrieval_date": str(evidence_in.get("retrieval_date", "")).strip(),
        "unverified_fields": unverified_fields,
    }

    normalized_hashes: dict[str, str] = {"sha256": sha256_digest}
    if "sha512" in hashes and hashes["sha512"]:
        normalized_hashes["sha512"] = str(hashes["sha512"]).strip()

    return {
        "bom_ref": bom_ref,
        "purl": purl,
        "name": name,
        "version": version,
        "ecosystem": ecosystem,
        "runtime_id": runtime_id,
        "shipped_artifact_path": shipped_artifact_path,
        "hashes": normalized_hashes,
        "scope": scope,
        "capability_boundary": capability_boundary,
        "supplier": supplier,
        "license": license_obj,
        "evidence": evidence,
    }


def compute_manifest_digest(manifest: dict[str, Any]) -> str:
    """Compute canonical digest over normalized manifest packages and dependency graph."""
    normalized_pkgs = sorted(
        (_normalize_package_entry(p) for p in manifest.get("packages", [])),
        key=package_sort_key,
    )
    normalized_edges = sorted(
        (
            {
                "parent_bom_ref": str(e["parent_bom_ref"]).strip(),
                "child_bom_ref": str(e["child_bom_ref"]).strip(),
                "relationship": str(e["relationship"]).strip(),
            }
            for e in manifest.get("dependency_graph", [])
        ),
        key=edge_sort_key,
    )
    return canonical_json_sha256(
        {
            "packages": normalized_pkgs,
            "dependency_graph": normalized_edges,
        }
    )


def _canonical_sbom_digest_payload(sbom: dict[str, Any]) -> dict[str, Any]:
    """Return deep copy of SBOM without self-referential sbom_canonical_sha256 field."""
    cloned = copy.deepcopy(sbom)
    binding = cloned.get("provenance_binding")
    if isinstance(binding, dict) and "sbom_canonical_sha256" in binding:
        binding = dict(binding)
        binding.pop("sbom_canonical_sha256", None)
        cloned["provenance_binding"] = binding
    return cloned


# --------------------------------------------------------------- SBOM generation


def generate_sbom(
    inventory: dict[str, Any],
    *,
    policy_version: str = POLICY_VERSION,
) -> dict[str, Any]:
    """Generate a deterministic, reproducible SBOM from a fixed release inventory."""
    if not isinstance(inventory, dict):
        raise SbomValidationError(
            SbomFailureCode.SCHEMA_VALIDATION_FAILED,
            "inventory must be a JSON object",
        )
    _assert_no_forbidden_keys(inventory)

    if not policy_version or not policy_version.strip():
        raise SbomValidationError(
            SbomFailureCode.POLICY_VERSION_MISMATCH,
            "policy_version must be non-empty",
        )

    for required_top in ("release_id", "collector_version", "source_commit_sha", "source_date_epoch", "build_timestamp_utc", "build_identity", "slsa_provenance_ref", "release_artifact", "packages", "dependency_graph"):
        if required_top not in inventory:
            raise SbomValidationError(
                SbomFailureCode.SCHEMA_VALIDATION_FAILED,
                f"inventory missing required field {required_top!r}",
            )

    raw_artifact = inventory["release_artifact"]
    artifact_digest = str(raw_artifact.get("artifact_digest", "")).strip()
    if "synthetic_payload_text" in raw_artifact and not artifact_digest:
        artifact_digest = compute_sha256_prefixed(
            str(raw_artifact["synthetic_payload_text"]).encode("utf-8")
        )

    release_artifact = {
        "artifact_id": str(raw_artifact["artifact_id"]).strip(),
        "artifact_name": str(raw_artifact["artifact_name"]).strip(),
        "artifact_version": str(raw_artifact["artifact_version"]).strip(),
        "target_platform": str(raw_artifact["target_platform"]).strip(),
        "digest_algorithm": "sha256",
        "artifact_digest": artifact_digest,
        "artifact_size_bytes": int(raw_artifact["artifact_size_bytes"]),
    }

    normalized_packages = sorted(
        (_normalize_package_entry(pkg) for pkg in inventory["packages"]),
        key=package_sort_key,
    )
    bom_refs = [pkg["bom_ref"] for pkg in normalized_packages]
    if len(bom_refs) != len(set(bom_refs)):
        raise SbomValidationError(
            SbomFailureCode.SCHEMA_VALIDATION_FAILED,
            "duplicate package bom_ref detected in inventory",
        )

    normalized_edges = sorted(
        (
            {
                "parent_bom_ref": str(edge["parent_bom_ref"]).strip(),
                "child_bom_ref": str(edge["child_bom_ref"]).strip(),
                "relationship": str(edge["relationship"]).strip(),
            }
            for edge in inventory["dependency_graph"]
        ),
        key=edge_sort_key,
    )

    manifest_digest = canonical_json_sha256(
        {"packages": normalized_packages, "dependency_graph": normalized_edges}
    )
    dependency_graph_digest = canonical_json_sha256(normalized_edges)
    source_manifests = sorted(
        {pkg["evidence"]["source_manifest"] for pkg in normalized_packages if pkg["evidence"]["source_manifest"]}
    )
    unknown_license_count = sum(
        1 for pkg in normalized_packages if pkg["license"]["status"] != "spdx_verified"
    )
    unverified_field_count = sum(
        len(pkg["evidence"]["unverified_fields"]) for pkg in normalized_packages
    )

    sbom_id_digest = canonical_json_sha256(
        {
            "release_id": inventory["release_id"],
            "artifact_digest": artifact_digest,
            "policy_version": policy_version,
            "manifest_digest": manifest_digest,
        }
    ).split(":", 1)[1][:16]
    sbom_id = f"sbom-{inventory['release_id']}-{sbom_id_digest}"

    sbom: dict[str, Any] = {
        "schema_profile": SCHEMA_PROFILE,
        "schema_version": SCHEMA_VERSION,
        "sbom_id": sbom_id,
        "policy_version": policy_version,
        "release": {
            "release_id": str(inventory["release_id"]).strip(),
            "collector_version": str(inventory["collector_version"]).strip(),
            "source_commit_sha": str(inventory["source_commit_sha"]).strip(),
            "source_date_epoch": int(inventory["source_date_epoch"]),
            "build_timestamp_utc": str(inventory["build_timestamp_utc"]).strip(),
            "build_identity": copy.deepcopy(inventory["build_identity"]),
        },
        "release_artifact": release_artifact,
        "provenance_binding": {
            "policy_version": policy_version,
            "release_digest": artifact_digest,
            "manifest_digest": manifest_digest,
            "dependency_graph_digest": dependency_graph_digest,
            "slsa_provenance_ref": str(inventory["slsa_provenance_ref"]).strip(),
        },
        "packages": normalized_packages,
        "dependency_graph": normalized_edges,
        "evidence_metadata": {
            "source_manifests": source_manifests,
            "generator_name": GENERATOR_NAME,
            "generator_version": GENERATOR_VERSION,
            "source_date_epoch": int(inventory["source_date_epoch"]),
            "reproducibility_mode": "deterministic_canonical_json",
            "package_count": len(normalized_packages),
            "edge_count": len(normalized_edges),
            "license_unknown_count": unknown_license_count,
            "unverified_field_count": unverified_field_count,
        },
    }
    sbom["provenance_binding"]["sbom_canonical_sha256"] = canonical_json_sha256(
        _canonical_sbom_digest_payload(sbom)
    )

    assert_valid_sbom_schema(sbom)
    return sbom


# --------------------------------------------------------------- schema validation


def validate_sbom_schema(sbom: Any) -> list[str]:
    """Validate an SBOM document against `uad-sbom-spdx-2.3-v1` and return error strings."""
    errors: list[str] = []
    if not isinstance(sbom, dict):
        return ["sbom root must be a JSON object"]

    forbidden_hit = _scan_forbidden_collection_keys(sbom)
    if forbidden_hit is not None:
        errors.append(f"collection_boundary_violation: forbidden key at {forbidden_hit}")

    required_top = (
        "schema_profile",
        "schema_version",
        "sbom_id",
        "policy_version",
        "release",
        "release_artifact",
        "provenance_binding",
        "packages",
        "dependency_graph",
        "evidence_metadata",
    )
    for field in required_top:
        if field not in sbom:
            errors.append(f"missing top-level field {field!r}")
    if errors:
        return errors

    if sbom["schema_profile"] != SCHEMA_PROFILE:
        errors.append(f"unsupported schema_profile {sbom['schema_profile']!r}")
    if sbom["schema_version"] != SCHEMA_VERSION:
        errors.append(f"unsupported schema_version {sbom['schema_version']!r}")
    if not isinstance(sbom["sbom_id"], str) or not sbom["sbom_id"].strip():
        errors.append("sbom_id must be a non-empty string")
    if not isinstance(sbom["policy_version"], str) or not sbom["policy_version"].strip():
        errors.append("policy_version must be a non-empty string")

    release = sbom["release"]
    if not isinstance(release, dict):
        errors.append("release must be an object")
    else:
        for rf in ("release_id", "collector_version", "source_commit_sha", "source_date_epoch", "build_timestamp_utc", "build_identity"):
            if rf not in release:
                errors.append(f"release missing {rf!r}")
        if "source_commit_sha" in release and not COMMIT_SHA_RE.fullmatch(str(release["source_commit_sha"])):
            errors.append("release.source_commit_sha must be 40 lowercase hex chars")
        if "build_timestamp_utc" in release and not ISO_UTC_RE.fullmatch(str(release["build_timestamp_utc"])):
            errors.append("release.build_timestamp_utc must be ISO-8601 UTC ending in Z")
        if "source_date_epoch" in release and (not isinstance(release["source_date_epoch"], int) or release["source_date_epoch"] < 0):
            errors.append("release.source_date_epoch must be non-negative int")

    artifact = sbom["release_artifact"]
    if not isinstance(artifact, dict):
        errors.append("release_artifact must be an object")
    else:
        for af in ("artifact_id", "artifact_name", "artifact_version", "target_platform", "digest_algorithm", "artifact_digest", "artifact_size_bytes"):
            if af not in artifact:
                errors.append(f"release_artifact missing {af!r}")
        if artifact.get("digest_algorithm") != "sha256":
            errors.append("release_artifact.digest_algorithm must be 'sha256'")
        if not SHA256_DIGEST_RE.fullmatch(str(artifact.get("artifact_digest", ""))):
            errors.append("release_artifact.artifact_digest must match sha256:<64hex>")
        if not isinstance(artifact.get("artifact_size_bytes"), int) or artifact.get("artifact_size_bytes", -1) <= 0:
            errors.append("release_artifact.artifact_size_bytes must be positive int")

    binding = sbom["provenance_binding"]
    if not isinstance(binding, dict):
        errors.append("provenance_binding must be an object")
    else:
        for bf in ("policy_version", "release_digest", "manifest_digest", "dependency_graph_digest", "sbom_canonical_sha256", "slsa_provenance_ref"):
            if bf not in binding:
                errors.append(f"provenance_binding missing {bf!r}")
        for df in ("release_digest", "manifest_digest", "dependency_graph_digest", "sbom_canonical_sha256"):
            if df in binding and not SHA256_DIGEST_RE.fullmatch(str(binding[df])):
                errors.append(f"provenance_binding.{df} must match sha256:<64hex>")
        if not str(binding.get("slsa_provenance_ref", "")).strip():
            errors.append("provenance_binding.slsa_provenance_ref must be non-empty")

    packages = sbom["packages"]
    seen_bom_refs: set[str] = set()
    if not isinstance(packages, list) or not packages:
        errors.append("packages must be a non-empty list")
    else:
        sort_keys: list[tuple[str, str, str, str, str]] = []
        for idx, pkg in enumerate(packages):
            prefix = f"packages[{idx}]"
            if not isinstance(pkg, dict):
                errors.append(f"{prefix} must be an object")
                continue
            for pf in ("bom_ref", "purl", "name", "version", "ecosystem", "runtime_id", "shipped_artifact_path", "hashes", "scope", "capability_boundary", "supplier", "license", "evidence"):
                if pf not in pkg:
                    errors.append(f"{prefix} missing {pf!r}")
            bom_ref = str(pkg.get("bom_ref", ""))
            if not bom_ref:
                errors.append(f"{prefix}.bom_ref must be non-empty")
            elif bom_ref in seen_bom_refs:
                errors.append(f"{prefix}.bom_ref duplicate: {bom_ref}")
            seen_bom_refs.add(bom_ref)

            if pkg.get("ecosystem") not in ALLOWED_ECOSYSTEMS:
                errors.append(f"{prefix}.ecosystem invalid: {pkg.get('ecosystem')!r}")
            if pkg.get("scope") not in ALLOWED_SCOPES:
                errors.append(f"{prefix}.scope invalid: {pkg.get('scope')!r}")
            if pkg.get("capability_boundary") not in ALLOWED_CAPABILITY_BOUNDARIES:
                errors.append(f"{prefix}.capability_boundary invalid: {pkg.get('capability_boundary')!r}")
            if not str(pkg.get("runtime_id", "")).strip():
                errors.append(f"{prefix}.runtime_id must be non-empty")
            if not str(pkg.get("shipped_artifact_path", "")).strip():
                errors.append(f"{prefix}.shipped_artifact_path must be non-empty")
            expected_purl = build_purl(str(pkg.get("ecosystem", "")), str(pkg.get("name", "")), str(pkg.get("version", "")))
            if pkg.get("purl") != expected_purl:
                errors.append(f"{prefix}.purl mismatch: expected {expected_purl!r}")

            hashes = pkg.get("hashes")
            if not isinstance(hashes, dict) or not SHA256_DIGEST_RE.fullmatch(str(hashes.get("sha256", ""))):
                errors.append(f"{prefix}.hashes.sha256 must match sha256:<64hex>")
            else:
                expected_ref = build_bom_ref(
                    str(pkg.get("ecosystem", "")),
                    str(pkg.get("name", "")),
                    str(pkg.get("version", "")),
                    str(pkg.get("runtime_id", "")),
                    str(hashes["sha256"]),
                )
                if bom_ref != expected_ref:
                    errors.append(f"{prefix}.bom_ref must equal canonical {expected_ref!r}")

            supplier = pkg.get("supplier")
            if not isinstance(supplier, dict):
                errors.append(f"{prefix}.supplier must be an object")
            else:
                if not str(supplier.get("name", "")).strip():
                    errors.append(f"{prefix}.supplier.name must be non-empty")
                if supplier.get("kind") not in ALLOWED_SUPPLIER_KINDS:
                    errors.append(f"{prefix}.supplier.kind invalid: {supplier.get('kind')!r}")
                if not isinstance(supplier.get("verified"), bool):
                    errors.append(f"{prefix}.supplier.verified must be boolean")

            lic = pkg.get("license")
            if not isinstance(lic, dict):
                errors.append(f"{prefix}.license must be an object")
            else:
                lic_status = lic.get("status")
                if lic_status not in ALLOWED_LICENSE_STATUSES:
                    errors.append(f"{prefix}.license.status invalid: {lic_status!r}")
                if not str(lic.get("declared", "")).strip() or not str(lic.get("concluded", "")).strip():
                    errors.append(f"{prefix}.license.declared and concluded must be non-empty")
                if lic_status in ("unknown", "unverified", "conflicting"):
                    if lic.get("concluded") != "NOASSERTION":
                        errors.append(f"{prefix}.license.concluded must be 'NOASSERTION' when status={lic_status!r}")
                    if not str(lic.get("unknown_reason") or "").strip():
                        errors.append(f"{prefix}.license.unknown_reason required when status={lic_status!r}")
                elif lic_status == "spdx_verified":
                    if lic.get("declared") in ("NOASSERTION", "NONE", "") or lic.get("concluded") in ("NOASSERTION", "NONE", ""):
                        errors.append(f"{prefix}.license verified status cannot use NOASSERTION/NONE")

            evidence = pkg.get("evidence")
            if not isinstance(evidence, dict):
                errors.append(f"{prefix}.evidence must be an object")
            else:
                for ef in ("source_manifest", "source_record_id", "retrieval_date"):
                    if not str(evidence.get(ef, "")).strip():
                        errors.append(f"{prefix}.evidence.{ef} must be non-empty")
                unverified = evidence.get("unverified_fields")
                if not isinstance(unverified, list):
                    errors.append(f"{prefix}.evidence.unverified_fields must be a list")
                else:
                    if isinstance(lic, dict) and lic.get("status") in ("unknown", "unverified", "conflicting"):
                        if "license.concluded" not in unverified:
                            errors.append(f"{prefix}.evidence.unverified_fields must include 'license.concluded' when license is {lic.get('status')!r}")
                    if isinstance(supplier, dict) and supplier.get("verified") is False:
                        if "supplier.name" not in unverified:
                            errors.append(f"{prefix}.evidence.unverified_fields must include 'supplier.name' when supplier.verified is false")

            sort_keys.append(package_sort_key(pkg))

        if sort_keys != sorted(sort_keys):
            errors.append("packages must be canonically sorted by (name.lower(), version, runtime_id, ecosystem, bom_ref)")

    edges = sbom["dependency_graph"]
    if not isinstance(edges, list):
        errors.append("dependency_graph must be a list")
    else:
        edge_keys: list[tuple[str, str, str]] = []
        for idx, edge in enumerate(edges):
            prefix = f"dependency_graph[{idx}]"
            if not isinstance(edge, dict):
                errors.append(f"{prefix} must be an object")
                continue
            parent_ref = str(edge.get("parent_bom_ref", ""))
            child_ref = str(edge.get("child_bom_ref", ""))
            rel = str(edge.get("relationship", ""))
            if parent_ref not in seen_bom_refs:
                errors.append(f"{prefix}.parent_bom_ref dangling reference: {parent_ref!r}")
            if child_ref not in seen_bom_refs:
                errors.append(f"{prefix}.child_bom_ref dangling reference: {child_ref!r}")
            if rel not in ALLOWED_RELATIONSHIPS:
                errors.append(f"{prefix}.relationship invalid: {rel!r}")
            edge_keys.append(edge_sort_key(edge))
        if edge_keys != sorted(edge_keys):
            errors.append("dependency_graph must be canonically sorted by (parent_bom_ref, child_bom_ref, relationship)")

    meta = sbom["evidence_metadata"]
    if not isinstance(meta, dict):
        errors.append("evidence_metadata must be an object")
    else:
        if meta.get("reproducibility_mode") != "deterministic_canonical_json":
            errors.append("evidence_metadata.reproducibility_mode must be 'deterministic_canonical_json'")
        if isinstance(packages, list) and meta.get("package_count") != len(packages):
            errors.append("evidence_metadata.package_count mismatch")
        if isinstance(edges, list) and meta.get("edge_count") != len(edges):
            errors.append("evidence_metadata.edge_count mismatch")

    return errors


def assert_valid_sbom_schema(sbom: Any) -> None:
    """Validate SBOM schema or raise SbomValidationError fail-closed."""
    errors = validate_sbom_schema(sbom)
    if errors:
        code = (
            SbomFailureCode.COLLECTION_BOUNDARY_VIOLATION
            if any(e.startswith("collection_boundary_violation") for e in errors)
            else SbomFailureCode.SCHEMA_VALIDATION_FAILED
        )
        raise SbomValidationError(code, "; ".join(errors))


# --------------------------------------------------------------- provenance & completeness verifier


def verify_sbom_provenance(
    sbom: dict[str, Any],
    *,
    expected_manifest: dict[str, Any],
    expected_release_digest: str | None = None,
    release_artifact_bytes: bytes | None = None,
    expected_policy_version: str = POLICY_VERSION,
) -> ProvenanceVerificationReport:
    """Verify SBOM against schema, release digest, policy version, and packaged dependency graph.

    Fail-closed: any omitted packaged dependency, unexpected package, wrong artifact
    digest, wrong package digest, policy version mismatch, canonical digest tamper, or
    dangling/missing dependency edge yields `verified=False` with explicit failure items.
    """
    failures: list[ProvenanceFailure] = []
    sbom_id = str(sbom.get("sbom_id", "")) if isinstance(sbom, dict) else ""
    release_digest = (
        str((sbom.get("release_artifact") or {}).get("artifact_digest", ""))
        if isinstance(sbom, dict)
        else ""
    )

    schema_errors = validate_sbom_schema(sbom)
    for err in schema_errors:
        code = (
            SbomFailureCode.COLLECTION_BOUNDARY_VIOLATION
            if err.startswith("collection_boundary_violation")
            else SbomFailureCode.SCHEMA_VALIDATION_FAILED
        )
        failures.append(ProvenanceFailure(code=code, target="sbom", detail=err))

    if not isinstance(sbom, dict):
        return ProvenanceVerificationReport(
            verified=False,
            status="failed",
            policy_version=expected_policy_version,
            sbom_id=sbom_id,
            release_digest=release_digest,
            failures=tuple(failures),
            license_gate_status="blocked_schema_invalid",
            unknown_license_packages=(),
        )

    binding = sbom.get("provenance_binding") or {}
    artifact = sbom.get("release_artifact") or {}

    if sbom.get("policy_version") != expected_policy_version or binding.get("policy_version") != expected_policy_version:
        failures.append(
            ProvenanceFailure(
                code=SbomFailureCode.POLICY_VERSION_MISMATCH,
                target="policy_version",
                detail=(
                    f"expected {expected_policy_version!r}, got sbom={sbom.get('policy_version')!r}, "
                    f"binding={binding.get('policy_version')!r}"
                ),
            )
        )

    if binding.get("release_digest") != artifact.get("artifact_digest"):
        failures.append(
            ProvenanceFailure(
                code=SbomFailureCode.RELEASE_DIGEST_MISMATCH,
                target="provenance_binding.release_digest",
                detail=f"binding={binding.get('release_digest')!r} != artifact={artifact.get('artifact_digest')!r}",
            )
        )

    if expected_release_digest is not None and artifact.get("artifact_digest") != expected_release_digest:
        failures.append(
            ProvenanceFailure(
                code=SbomFailureCode.RELEASE_DIGEST_MISMATCH,
                target="release_artifact.artifact_digest",
                detail=f"expected {expected_release_digest!r}, got {artifact.get('artifact_digest')!r}",
            )
        )

    if release_artifact_bytes is not None:
        actual_bytes_digest = compute_sha256_prefixed(release_artifact_bytes)
        if artifact.get("artifact_digest") != actual_bytes_digest or binding.get("release_digest") != actual_bytes_digest:
            failures.append(
                ProvenanceFailure(
                    code=SbomFailureCode.ARTIFACT_BYTES_DIGEST_MISMATCH,
                    target="release_artifact_bytes",
                    detail=f"computed {actual_bytes_digest!r}, sbom has {artifact.get('artifact_digest')!r}",
                )
            )

    expected_canonical = canonical_json_sha256(_canonical_sbom_digest_payload(sbom))
    if binding.get("sbom_canonical_sha256") != expected_canonical:
        failures.append(
            ProvenanceFailure(
                code=SbomFailureCode.SBOM_CANONICAL_DIGEST_MISMATCH,
                target="provenance_binding.sbom_canonical_sha256",
                detail=f"expected {expected_canonical!r}, got {binding.get('sbom_canonical_sha256')!r}",
            )
        )

    # Completeness against expected_manifest packages and dependency graph.
    expected_pkgs_list = [_normalize_package_entry(p) for p in expected_manifest.get("packages", [])]
    expected_manifest_digest = compute_manifest_digest(expected_manifest)
    actual_pkgs = sbom.get("packages") or []
    actual_edges = sbom.get("dependency_graph") or []
    actual_manifest_digest = canonical_json_sha256(
        {
            "packages": sorted(actual_pkgs, key=package_sort_key),
            "dependency_graph": sorted(actual_edges, key=edge_sort_key),
        }
    )
    if (
        binding.get("manifest_digest") != expected_manifest_digest
        or binding.get("manifest_digest") != actual_manifest_digest
    ):
        failures.append(
            ProvenanceFailure(
                code=SbomFailureCode.MANIFEST_DIGEST_MISMATCH,
                target="provenance_binding.manifest_digest",
                detail=(
                    f"binding={binding.get('manifest_digest')!r}, "
                    f"expected={expected_manifest_digest!r}, actual={actual_manifest_digest!r}"
                ),
            )
        )

    expected_edges_sorted = sorted(
        (
            {
                "parent_bom_ref": str(e["parent_bom_ref"]).strip(),
                "child_bom_ref": str(e["child_bom_ref"]).strip(),
                "relationship": str(e["relationship"]).strip(),
            }
            for e in expected_manifest.get("dependency_graph", [])
        ),
        key=edge_sort_key,
    )
    expected_graph_digest = canonical_json_sha256(expected_edges_sorted)
    actual_graph_digest = canonical_json_sha256(sorted(actual_edges, key=edge_sort_key))
    if (
        binding.get("dependency_graph_digest") != expected_graph_digest
        or binding.get("dependency_graph_digest") != actual_graph_digest
    ):
        failures.append(
            ProvenanceFailure(
                code=SbomFailureCode.DEPENDENCY_GRAPH_DIGEST_MISMATCH,
                target="provenance_binding.dependency_graph_digest",
                detail=(
                    f"binding={binding.get('dependency_graph_digest')!r}, "
                    f"expected={expected_graph_digest!r}, actual={actual_graph_digest!r}"
                ),
            )
        )
    actual_by_identity: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    actual_by_bom_ref: dict[str, dict[str, Any]] = {}
    for pkg in actual_pkgs:
        ident = (
            str(pkg.get("ecosystem", "")),
            str(pkg.get("name", "")),
            str(pkg.get("version", "")),
            str(pkg.get("runtime_id", "")),
        )
        actual_by_identity[ident] = pkg
        actual_by_bom_ref[str(pkg.get("bom_ref", ""))] = pkg

    expected_identities: set[tuple[str, str, str, str]] = set()
    for exp in expected_pkgs_list:
        ident = (exp["ecosystem"], exp["name"], exp["version"], exp["runtime_id"])
        expected_identities.add(ident)
        actual = actual_by_identity.get(ident)
        if actual is None:
            failures.append(
                ProvenanceFailure(
                    code=SbomFailureCode.MISSING_PACKAGED_DEPENDENCY,
                    target=exp["bom_ref"],
                    detail=f"omitted packaged dependency {exp['name']}@{exp['version']} for runtime {exp['runtime_id']}",
                )
            )
            continue
        if actual.get("hashes", {}).get("sha256") != exp["hashes"]["sha256"]:
            failures.append(
                ProvenanceFailure(
                    code=SbomFailureCode.PACKAGE_DIGEST_MISMATCH,
                    target=exp["bom_ref"],
                    detail=f"expected {exp['hashes']['sha256']}, got {actual.get('hashes', {}).get('sha256')}",
                )
            )
        if actual.get("scope") != exp["scope"] or actual.get("shipped_artifact_path") != exp["shipped_artifact_path"]:
            failures.append(
                ProvenanceFailure(
                    code=SbomFailureCode.PACKAGE_VERSION_OR_RUNTIME_MISMATCH,
                    target=exp["bom_ref"],
                    detail="scope or shipped_artifact_path differs from manifest",
                )
            )

    for ident, actual in actual_by_identity.items():
        if ident not in expected_identities:
            failures.append(
                ProvenanceFailure(
                    code=SbomFailureCode.UNEXPECTED_SBOM_PACKAGE,
                    target=str(actual.get("bom_ref", "")),
                    detail=f"unexpected SBOM package {ident!r} not in packaged manifest",
                )
            )

    actual_edge_tuples = {edge_sort_key(e) for e in actual_edges}
    expected_edge_tuples = {edge_sort_key(e) for e in expected_edges_sorted}

    for et in sorted(expected_edge_tuples - actual_edge_tuples):
        failures.append(
            ProvenanceFailure(
                code=SbomFailureCode.MISSING_DEPENDENCY_EDGE,
                target=f"{et[0]} -> {et[1]}",
                detail=f"missing packaged dependency graph edge ({et[2]})",
            )
        )
    for edge in actual_edges:
        if edge.get("parent_bom_ref") not in actual_by_bom_ref or edge.get("child_bom_ref") not in actual_by_bom_ref:
            failures.append(
                ProvenanceFailure(
                    code=SbomFailureCode.DANGLING_DEPENDENCY_EDGE,
                    target=f"{edge.get('parent_bom_ref')} -> {edge.get('child_bom_ref')}",
                    detail="dependency graph edge references package absent from sbom.packages",
                )
            )

    unknown_license_pkgs = tuple(
        str(p.get("bom_ref", ""))
        for p in actual_pkgs
        if isinstance(p, dict) and (p.get("license") or {}).get("status") != "spdx_verified"
    )
    license_gate_status = (
        "blocked_unknown_or_conflicting_license"
        if unknown_license_pkgs
        else "cleared_all_spdx_verified"
    )

    verified = len(failures) == 0
    return ProvenanceVerificationReport(
        verified=verified,
        status="verified" if verified else "failed",
        policy_version=expected_policy_version,
        sbom_id=sbom_id,
        release_digest=release_digest,
        failures=tuple(failures),
        license_gate_status=license_gate_status,
        unknown_license_packages=unknown_license_pkgs,
    )


# --------------------------------------------------------------- doc-sync parsers


def _parse_markdown_table(doc_text: str, marker: str, expected_cols: int) -> list[tuple[str, ...]]:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    block = doc_text.split(begin, 1)[1].split(end, 1)[0]
    rows: list[tuple[str, ...]] = []
    for idx, line in enumerate(block.strip().splitlines()):
        raw_cells = re.split(r"(?<!\\)\|", line.strip().strip("|"))
        cells = [cell.strip().strip("`").replace(r"\|", "|") for cell in raw_cells]
        if len(cells) != expected_cols:
            continue
        if idx < 2 or cells[0].startswith("-"):
            continue
        rows.append(tuple(cells))
    return rows


def parse_schema_fields_table(doc_text: str) -> list[dict[str, str]]:
    """Parse `sbom-schema-fields` table from `docs/security/sbom.md`."""
    return [
        {
            "field": row[0],
            "type_constraint": row[1],
            "required": row[2],
            "purpose": row[3],
        }
        for row in _parse_markdown_table(doc_text, "sbom-schema-fields", 4)
    ]


def parse_failure_codes_table(doc_text: str) -> list[dict[str, str]]:
    """Parse `provenance-failure-codes` table from `docs/security/sbom.md`."""
    return [
        {
            "failure_code": row[0],
            "fail_closed": row[1],
            "trigger_condition": row[2],
        }
        for row in _parse_markdown_table(doc_text, "provenance-failure-codes", 3)
    ]
