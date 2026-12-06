"""Reference validator for UAD Package Identifiers v1."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

from purl import PurlError, canonical_purl, parse_purl
from versions import VALID_ECOSYSTEMS, OPAQUE_ECOSYSTEMS, compare_versions, version_state

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
PACKAGE_NAMESPACE = uuid.UUID("9d2e6b1f-4c7a-4e8b-9f0d-6a3e5c7d8e09")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

TYPE_TO_ECOSYSTEM = {
    "deb": "deb",
    "rpm": "rpm",
    "pypi": "pep440",
    "npm": "semver",
    "brew": "brew",
    "winget": "msi",
}

VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}

FORBIDDEN_PRIVATE_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "host_id",
    "installed_at",
    "installation_id",
    "raw_observation_payload",
}


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect device installation, unit serial, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in FORBIDDEN_PRIVATE_KEYS and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass
class PackageIdentifierStore:
    """In-memory reference validator for purl identities and version states."""

    packages: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a package-identifiers fixture operation."""
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "validate_purl")
        if op_type == "validate_purl":
            return self.validate_purl(operation)
        if op_type == "compare_versions":
            return self.compare_versions(operation)
        if op_type == "store_package":
            return self.store_package(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}

    def validate_purl(self, request: dict[str, Any]) -> dict[str, Any]:
        """Parse a purl strictly and return raw + decoded components."""
        purl = request.get("purl")
        if not isinstance(purl, str) or not purl:
            return {"disposition": "refused", "reason": "missing_purl"}
        try:
            parsed = parse_purl(purl)
        except PurlError as error:
            return {"disposition": "refused", "reason": f"invalid_purl_{error.reason}"}

        canonical = canonical_purl(purl)
        round_trip = parse_purl(canonical)
        components_equal = (
            round_trip["type"] == parsed["type"]
            and round_trip["namespace_raw"] == parsed["namespace_raw"]
            and round_trip["name_raw"] == parsed["name_raw"]
            and round_trip["version_raw"] == parsed["version_raw"]
            and round_trip["qualifiers_raw"] == parsed["qualifiers_raw"]
            and round_trip["subpath_raw"] == parsed["subpath_raw"]
        )

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "purl_raw": purl,
                "canonical_purl": canonical,
                "type": parsed["type"],
                "namespace": parsed["namespace"],
                "name": parsed["name"],
                "version": parsed["version"],
                "qualifiers": parsed["qualifiers"],
                "subpath": parsed["subpath"],
                "round_trip": components_equal,
            },
        }

    def compare_versions(self, request: dict[str, Any]) -> dict[str, Any]:
        """Compare two raw versions under one ecosystem's own ordering rules."""
        ecosystem = str(request.get("ecosystem", "")).strip().lower()
        if ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "unknown_ecosystem_qualifier"}
        version_a = request.get("version_a")
        version_b = request.get("version_b")
        if not isinstance(version_a, str) or not isinstance(version_b, str):
            return {"disposition": "refused", "reason": "missing_version_strings"}
        outcome = compare_versions(ecosystem, version_a, version_b)
        if ecosystem in OPAQUE_ECOSYSTEMS:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "record": {
                    "contract_version": CONTRACT_VERSION,
                    "collection": COLLECTION,
                    "ecosystem": ecosystem,
                    "version_a": version_a,
                    "version_b": version_b,
                    "version_state": "opaque",
                    "result": outcome["result"],
                },
            }
        if outcome["state"] == "unparseable":
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "record": {
                    "contract_version": CONTRACT_VERSION,
                    "collection": COLLECTION,
                    "ecosystem": ecosystem,
                    "version_a": version_a,
                    "version_b": version_b,
                    "version_state": "unparseable",
                    "result": None,
                },
            }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "ecosystem": ecosystem,
                "version_a": version_a,
                "version_b": version_b,
                "version_state": "comparable",
                "result": outcome["result"],
            },
        }

    def store_package(self, request: dict[str, Any]) -> dict[str, Any]:
        """Store a package identity with raw purl and explicit version state."""
        purl = request.get("purl")
        if not isinstance(purl, str) or not purl:
            return {"disposition": "refused", "reason": "missing_purl"}
        try:
            parsed = parse_purl(purl)
        except PurlError as error:
            return {"disposition": "refused", "reason": f"invalid_purl_{error.reason}"}

        ecosystem = str(request.get("ecosystem_qualifier", "")).strip().lower()
        if not ecosystem:
            ecosystem = TYPE_TO_ECOSYSTEM.get(parsed["type"], "")
        if ecosystem not in VALID_ECOSYSTEMS:
            return {"disposition": "refused", "reason": "missing_ecosystem_qualifier"}

        raw_version = request.get("raw_version")
        if not isinstance(raw_version, str) or not raw_version:
            return {"disposition": "refused", "reason": "missing_raw_version"}
        state = version_state(ecosystem, raw_version)

        claims_in = request.get("claims", [])
        if not isinstance(claims_in, list):
            return {"disposition": "refused", "reason": "invalid_claims_shape"}
        validated_claims: list[dict[str, Any]] = []
        for idx, claim in enumerate(claims_in, 1):
            origin = claim.get("claim_origin")
            if origin not in VALID_CLAIM_ORIGINS:
                return {"disposition": "refused", "reason": "invalid_claim_origin"}
            if not _is_iso_utc(claim.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_claim_timestamp"}
            validated_claims.append(
                {
                    "claim_id": str(claim.get("claim_id") or f"claim-{idx}"),
                    "field": str(claim["field"]),
                    "value": claim.get("value"),
                    "claim_origin": origin,
                    "source_id": str(claim["source_id"]),
                    "recorded_at": claim["recorded_at"],
                }
            )

        canonical = canonical_purl(purl)
        package_id = str(uuid.uuid5(PACKAGE_NAMESPACE, canonical))
        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "package": {
                "package_id": package_id,
                "purl": purl,
                "canonical_purl": canonical,
                "type": parsed["type"],
                "namespace": parsed["namespace"],
                "name": parsed["name"],
                "version": parsed["version"],
                "qualifiers": parsed["qualifiers"],
                "subpath": parsed["subpath"],
                "ecosystem_qualifier": ecosystem,
                "raw_version": raw_version,
                "version_state": state,
                "claims": validated_claims,
            },
        }
        self.packages[package_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": record,
        }
