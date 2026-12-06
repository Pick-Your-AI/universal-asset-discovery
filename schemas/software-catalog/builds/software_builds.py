"""Reference resolver and validator for UAD Software Builds Catalog v1 (#715).

A build binds a product version to a distribution architecture and a set of
immutable artifact references. Rules:

* The same product version may have many builds: build identity is derived
  from version id + architecture + artifact digests, never from the display
  version, so two builds with the same display version but different digests
  are distinct.
* Every artifact reference is immutable; a missing digest is stored as
  ``null`` and reported explicitly (never inferred or fabricated).
* An upstream source commit relation is optional.
* software_catalog stores builds/licensing claims — never device
  installations: installation, device, tenant, user and serial keys are
  refused at any depth.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
import re
import sys
from pathlib import Path
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
BUILD_NAMESPACE = uuid.UUID("8b3f6a1d-4c2e-4d9a-9e7b-2f5c8a1d6b3e")

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SOURCE_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_ARCHITECTURES = frozenset({"amd64", "arm64", "x86_64", "aarch64", "universal", "noarch"})
VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}

_VERSIONS_DIR = str(Path(__file__).resolve().parents[1] / "versions")
if _VERSIONS_DIR not in sys.path:
    sys.path.insert(0, _VERSIONS_DIR)
from software_versions import find_forbidden_keys  # noqa: E402


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _build_id(version_id: str, architecture: str, digests: list[str]) -> str:
    return str(uuid.uuid5(
        BUILD_NAMESPACE,
        f"{version_id}\x1f{architecture}\x1f" + "\x1f".join(digests),
    ))


@dataclass
class SoftwareBuildsStore:
    """In-memory reference catalog for distribution builds under versions."""

    builds: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_build(self, operation: dict[str, Any]) -> dict[str, Any]:
        version_id = str(operation.get("version_id") or "")
        architecture = str(operation.get("architecture") or "").strip().lower()
        release_time = operation.get("release_time")

        if not version_id:
            return {"disposition": "refused", "reason": "invalid_build_shape"}
        if architecture not in VALID_ARCHITECTURES:
            return {"disposition": "refused", "reason": "invalid_architecture"}
        if not _is_iso_utc(release_time):
            return {"disposition": "refused", "reason": "invalid_build_shape"}

        upstream_commit = operation.get("upstream_source_commit")
        if upstream_commit is not None and not (
            isinstance(upstream_commit, str) and SOURCE_COMMIT_RE.fullmatch(upstream_commit)
        ):
            return {"disposition": "refused", "reason": "invalid_upstream_commit"}

        artifacts_in = operation.get("artifacts", [])
        if not isinstance(artifacts_in, list) or not artifacts_in:
            return {"disposition": "refused", "reason": "missing_artifacts"}

        digests: list[str] = []
        validated_artifacts: list[dict[str, Any]] = []
        for artifact in artifacts_in:
            if not isinstance(artifact, dict):
                return {"disposition": "refused", "reason": "invalid_artifact_shape"}
            artifact_id = str(artifact.get("artifact_id") or "")
            if not artifact_id:
                return {"disposition": "refused", "reason": "invalid_artifact_shape"}
            digest = artifact.get("digest")
            if digest is not None:
                if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
                    return {"disposition": "refused", "reason": "invalid_digest"}
                digests.append(digest)
            else:
                digests.append("missing")
            size = artifact.get("size_bytes")
            if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size < 0):
                return {"disposition": "refused", "reason": "invalid_artifact_shape"}
            validated_artifacts.append({
                "artifact_id": artifact_id,
                "digest": digest,
                "size_bytes": size,
                "url": str(artifact["url"]) if artifact.get("url") else None,
            })

        build_id = _build_id(version_id, architecture, sorted(digests))
        if build_id in self.builds:
            return {"disposition": "refused", "reason": "duplicate_build"}

        claims_in = operation.get("claims", [])
        if not isinstance(claims_in, list):
            return {"disposition": "refused", "reason": "invalid_claim_shape"}
        validated_claims: list[dict[str, Any]] = []
        for claim in claims_in:
            if not isinstance(claim, dict) or claim.get("claim_origin") not in VALID_CLAIM_ORIGINS:
                return {"disposition": "refused", "reason": "invalid_claim_shape"}
            if not str(claim.get("field", "")).strip() or not str(claim.get("source_id", "")).strip():
                return {"disposition": "refused", "reason": "invalid_claim_shape"}
            if not _is_iso_utc(claim.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_claim_shape"}
            validated_claims.append({
                "claim_id": str(claim.get("claim_id") or f"claim-{len(validated_claims) + 1}"),
                "field": str(claim["field"]),
                "value": claim.get("value"),
                "claim_origin": claim["claim_origin"],
                "source_id": str(claim["source_id"]),
                "recorded_at": claim["recorded_at"],
            })

        evidence_in = operation.get("evidence", [])
        if not isinstance(evidence_in, list) or not evidence_in:
            return {"disposition": "refused", "reason": "missing_evidence"}
        validated_evidence: list[dict[str, Any]] = []
        for item in evidence_in:
            if not isinstance(item, dict) or not str(item.get("source_id", "")).strip():
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            if not _is_iso_utc(item.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            validated_evidence.append({
                "source_id": str(item["source_id"]),
                "source_type": str(item.get("source_type", "catalog_entry")),
                "recorded_at": item["recorded_at"],
            })

        verification_state = "verified" if all(a["digest"] is not None for a in validated_artifacts) else "missing_digest"
        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "build": {
                "build_id": build_id,
                "version_id": version_id,
                "architecture": architecture,
                "release_time": release_time,
                "upstream_source_commit": upstream_commit,
                "verification_state": verification_state,
                "artifacts": validated_artifacts,
                "claims": validated_claims,
                "evidence": validated_evidence,
            },
        }
        self.builds[build_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def verify_artifact(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Verify an artifact digest against synthetic content (hex)."""
        build_id = str(operation.get("build_id") or "")
        artifact_id = str(operation.get("artifact_id") or "")
        content_hex = operation.get("content_hex")

        build = self.builds.get(build_id)
        if build is None:
            return {"disposition": "refused", "reason": "build_not_found"}
        artifact = next(
            (a for a in build["build"]["artifacts"] if a["artifact_id"] == artifact_id), None
        )
        if artifact is None:
            return {"disposition": "refused", "reason": "artifact_not_found"}
        if artifact["digest"] is None:
            return {"disposition": "refused", "reason": "missing_digest"}
        if not isinstance(content_hex, str):
            return {"disposition": "refused", "reason": "invalid_content"}
        try:
            content = bytes.fromhex(content_hex)
        except ValueError:
            return {"disposition": "refused", "reason": "invalid_content"}
        computed = "sha256:" + hashlib.sha256(content).hexdigest()
        if computed != artifact["digest"]:
            return {"disposition": "refused", "reason": "corrupted"}
        return {"disposition": "accepted", "reason": "verified", "digest": computed}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_installation_or_tenant_data",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "register_build")
        if op_type == "register_build":
            return self.register_build(operation)
        if op_type == "verify_artifact":
            return self.verify_artifact(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
