"""Software version matching contract (UAD-E10-WP17-T01, #726).

Matches observed version strings against catalog versions and builds under
ecosystem rules, without ever coercing opaque strings or inventing missing
catalog versions/builds. Standard library only; Python 3.12+.

Rules:

* Exact raw-string equality within one ecosystem matches a version. A matched
  version NEVER implies an edition, build or architecture: builds are listed
  as candidates and only resolve when the observation names the build id or
  carries bundled build metadata that identifies one build.
* Partial version strings (truncated display versions, missing Debian epoch)
  stay ``variant_unspecified`` unless evidence is supplied; with the right
  evidence kind they enrich to a deterministic match. Nothing is invented
  without evidence.
* Opaque ecosystems (brew, macos_bundle) compare by exact raw equality only.
  Unparseable observed strings never coerce and never fabricate a match.
* Comparison semantics come from the merged sibling comparator in
  ``schemas/software-catalog/package-identifiers/versions.py``.
* software_catalog never stores installations: installation, device, tenant
  and user keys are refused at any depth.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SIBLING_DIR = str(
    Path(__file__).resolve().parents[2]
    / "schemas" / "software-catalog" / "package-identifiers"
)
if _SIBLING_DIR not in sys.path:
    sys.path.insert(0, _SIBLING_DIR)
from versions import OPAQUE_ECOSYSTEMS, VALID_ECOSYSTEMS, compare_versions  # noqa: E402

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
MATCH_REVISION = "1.0.0"

EVIDENCE_KINDS = {"truncated_display", "epoch_omission"}

FORBIDDEN_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "installation_id",
    "installed_at",
    "installed_on",
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
}

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect installation, device, serial or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in FORBIDDEN_KEYS or any(
                token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
            )) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass
class SoftwareVersionMatcher:
    """Read-only matcher over catalog versions and builds."""

    versions: dict[str, dict[str, Any]] = field(default_factory=dict)
    builds: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_version(self, operation: dict[str, Any]) -> dict[str, Any]:
        version_id = str(operation.get("version_id") or "")
        raw_version = operation.get("raw_version")
        ecosystem = operation.get("ecosystem")
        product_id = str(operation.get("product_id") or "")
        if (not version_id or not isinstance(raw_version, str) or not raw_version.strip()
                or ecosystem not in VALID_ECOSYSTEMS or not product_id):
            return {"disposition": "refused", "reason": "invalid_version_shape"}
        if version_id in self.versions:
            return {"disposition": "refused", "reason": "duplicate_version"}
        self.versions[version_id] = {
            "version_id": version_id,
            "product_id": product_id,
            "raw_version": raw_version,
            "ecosystem": ecosystem,
        }
        return {"disposition": "accepted", "reason": "ok", "version": dict(self.versions[version_id])}

    def register_build(self, operation: dict[str, Any]) -> dict[str, Any]:
        build_id = str(operation.get("build_id") or "")
        version_id = str(operation.get("version_id") or "")
        if not build_id or version_id not in self.versions:
            return {"disposition": "refused", "reason": "invalid_build_shape"}
        architecture = operation.get("architecture")
        if not isinstance(architecture, str) or not architecture.strip():
            return {"disposition": "refused", "reason": "invalid_build_shape"}
        if build_id in self.builds:
            return {"disposition": "refused", "reason": "duplicate_build"}
        self.builds[build_id] = {
            "build_id": build_id,
            "version_id": version_id,
            "architecture": architecture,
            "build_metadata": operation.get("build_metadata"),
        }
        return {"disposition": "accepted", "reason": "ok", "build": dict(self.builds[build_id])}

    def resolve_version(self, operation: dict[str, Any]) -> dict[str, Any]:
        observation = operation.get("observation")
        if not isinstance(observation, dict):
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        observed = observation.get("observed_version")
        if not isinstance(observed, str) or not observed.strip():
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        ecosystem = observation.get("ecosystem")
        if ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "invalid_observation_shape"}

        evidence = observation.get("evidence", [])
        if not isinstance(evidence, list):
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        evidence_kinds: set[str] = set()
        for item in evidence:
            if not isinstance(item, dict) or not str(item.get("source_id", "")).strip():
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            kind = item.get("kind")
            if kind not in EVIDENCE_KINDS:
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            evidence_kinds.add(kind)

        product_id = observation.get("product_id")
        build_id = observation.get("build_id")

        def _candidate_builds(version_id: str) -> list[str]:
            return sorted(
                b["build_id"] for b in self.builds.values() if b["version_id"] == version_id
            )

        def _result(outcome: str, version_id: str | None, builds: list[str],
                    build_id_out: str | None, method: str, explanation: str) -> dict[str, Any]:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "match": {
                    "outcome": outcome,
                    "version_id": version_id,
                    "build_id": build_id_out,
                    "candidate_builds": builds,
                    "method": method,
                    "match_revision": MATCH_REVISION,
                    "explanation": explanation,
                },
            }

        same_ecosystem = [
            version for version in self.versions.values()
            if version["ecosystem"] == ecosystem
            and (product_id is None or version["product_id"] == product_id)
        ]

        # 1. Exact raw equality (the only rule for opaque ecosystems).
        exact = sorted(
            v["version_id"] for v in same_ecosystem if v["raw_version"] == observed
        )
        if exact:
            version_id = exact[0]
            builds = _candidate_builds(version_id)
            matched_build = None
            if build_id is not None and build_id in self.builds and self.builds[build_id]["version_id"] == version_id:
                matched_build = build_id
            return _result(
                "matched", version_id, builds, matched_build,
                "exact_raw", f"exact_raw:{observed}",
            )

        if ecosystem in OPAQUE_ECOSYSTEMS:
            return _result(
                "unmatched_opaque", None, [], None,
                "opaque_no_coercion", f"opaque_no_coercion:{observed}",
            )

        # 2. Bundled OEM/build metadata: observed == raw + "-" + metadata.
        for version in same_ecosystem:
            for build in self.builds.values():
                if build["version_id"] != version["version_id"]:
                    continue
                metadata = build.get("build_metadata")
                if isinstance(metadata, str) and metadata and observed == f"{version['raw_version']}-{metadata}":
                    return _result(
                        "matched", version["version_id"], _candidate_builds(version["version_id"]),
                        build["build_id"], "bundled_build_metadata",
                        f"bundled_build_metadata:{build['build_id']}",
                    )

        # 3. Evidence-backed enrichment from partial strings.
        for version in same_ecosystem:
            raw = version["raw_version"]
            if "truncated_display" in evidence_kinds:
                if raw.startswith(f"{observed}."):
                    return _result(
                        "matched", version["version_id"], _candidate_builds(version["version_id"]),
                        None, "enriched_truncated_display",
                        f"enriched_truncated_display:{observed}->{raw}",
                    )
            if "epoch_omission" in evidence_kinds:
                stripped = raw.split(":", 1)[1] if ":" in raw else raw
                comparison = compare_versions(ecosystem, observed, stripped)
                if comparison["state"] == "comparable" and comparison["result"] == 0:
                    return _result(
                        "matched", version["version_id"], _candidate_builds(version["version_id"]),
                        None, "enriched_epoch_omission",
                        f"enriched_epoch_omission:{observed}->{raw}",
                    )

        # 4. Partial string without evidence stays unspecified.
        partial = sorted(
            v["version_id"] for v in same_ecosystem
            if v["raw_version"].startswith(f"{observed}.")
            or any(
                v["raw_version"].count(":") == 1 and v["raw_version"].split(":", 1)[1] == observed
                for _ in (0,)
            )
        )
        if partial:
            return _result(
                "variant_unspecified", None, [], None,
                "partial_requires_evidence", f"partial_requires_evidence:{observed}",
            )

        return _result(
            "unmatched", None, [], None,
            "no_catalog_version", f"no_catalog_version:{observed}",
        )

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

        op_type = operation.get("operation", "resolve_version")
        if op_type == "register_version":
            return self.register_version(operation)
        if op_type == "register_build":
            return self.register_build(operation)
        if op_type == "resolve_version":
            return self.resolve_version(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
