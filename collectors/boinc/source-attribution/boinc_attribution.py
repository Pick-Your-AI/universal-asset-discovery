"""Passive BOINC source attribution contract (#372).

Bind the original BOINC source/version and read method to a minimized raw
digest and a tenant-scoped host match, then attach that provenance, an
unverified confidence tier, a lineage digest and evidence refs to a #370
normalized envelope. Competing claims are never overwritten, and sensitive
fields (``host_cpid`` and other unit/account identity) are excluded from the
projection and from catalog facts. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

BOINC_SOURCE = "boinc"
BOINC_PINNED_REVISION = "2feb97963f86a2e483d399adbf627696b8b05b82"

#: Sensitive fields that must never enter the normalized projection / catalogs.
SENSITIVE_FIELDS = frozenset(
    {"host_cpid", "domain_name", "ip_addr", "serial_number", "unit_serial",
     "uuid", "gpu_uuid", "device_uuid", "device_id", "tenant_id", "account_id", "username"}
)

#: Validity windows for the two named lineage claims (different windows).
GPU_CAPABILITY_VALIDITY = {"kind": "static"}
BENCHMARK_VALIDITY = {"kind": "stale_after_seconds", "seconds": 90 * 24 * 3600}

_IMPORT_DIRS = None


def _ensure_imports():
    global _IMPORT_DIRS
    if _IMPORT_DIRS is None:
        repo_root = Path(__file__).resolve().parents[3]
        dirs = (
            str(repo_root / "packages"),
            str(Path(__file__).resolve().parents[1] / "observation-normalization"),
        )
        for directory in dirs:
            if directory not in sys.path:
                sys.path.insert(0, directory)
        _IMPORT_DIRS = dirs


def _redact_sensitive(value: Any, path: str = "") -> tuple[Any, list[str]]:
    redacted_paths: list[str] = []
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_path = f"{path}.{key}" if path else key
            if str(key).lower() in SENSITIVE_FIELDS:
                result[key] = {"redacted": True}
                redacted_paths.append(key_path)
            else:
                redacted_item, sub_paths = _redact_sensitive(item, key_path)
                result[key] = redacted_item
                redacted_paths.extend(sub_paths)
        return result, redacted_paths
    if isinstance(value, list):
        result_list = []
        for index, item in enumerate(value):
            redacted_item, sub_paths = _redact_sensitive(item, f"{path}[{index}]")
            result_list.append(redacted_item)
            redacted_paths.extend(sub_paths)
        return result_list, redacted_paths
    return copy.deepcopy(value), redacted_paths


def assert_no_sensitive_fields(claims: dict) -> None:
    """Fail when any sensitive field appears in the normalized claims."""
    _, redacted = _redact_sensitive(claims)
    if redacted:
        raise ValueError(f"sensitive fields present in normalized output: {sorted(set(redacted))}")


def attribute_boinc(
    raw_xml: str,
    *,
    tenant_id: str,
    source_id: str,
    source_record_id: str,
    read_method: str,
    source_version: str = BOINC_PINNED_REVISION,
) -> dict:
    """Produce the BOINC source attribution record for a raw reply."""
    if not isinstance(raw_xml, str):
        raise ValueError("raw_xml must be a string")

    _ensure_imports()
    from uad_provenance.source_provenance import match_id, sha256  # noqa: PLC0415
    from boinc_normalize import extract_claims  # noqa: PLC0415

    raw_bytes = raw_xml.encode("utf-8")
    raw_digest = sha256(raw_bytes)
    mid = match_id(tenant_id, source_id, source_record_id, raw_digest)

    claims = extract_claims(raw_xml)
    projection, redacted_fields = _redact_sensitive(claims)
    projection_digest = sha256(
        json.dumps(projection, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )

    return {
        "source": BOINC_SOURCE,
        "source_version": source_version,
        "read_method": read_method,
        "raw_digest": raw_digest,
        "match_id": mid,
        "projection_digest": projection_digest,
        "lineage": [raw_digest, projection_digest],
        "confidence": "unverified",
        "redacted_fields": sorted(set(redacted_fields)),
        "evidence_ref": {
            "digest": raw_digest,
            "size_bytes": len(raw_bytes),
            "media_type": "application/xml",
            "location": "raw-store://boinc",
        },
        "claims": {
            "gpu.coprocessors": {
                "field": "gpu.coprocessors",
                "validity": GPU_CAPABILITY_VALIDITY,
                "unverified": True,
            },
            "benchmarks.fpops": {
                "field": "benchmarks.fpops",
                "validity": BENCHMARK_VALIDITY,
                "unverified": True,
            },
        },
    }


def merge_attribution(envelope: dict, attribution: dict) -> dict:
    """Attach an attribution record to a #370 envelope without overwriting claims."""
    result = dict(envelope)
    normalized = dict(result.get("normalized_value", {}))
    # setdefault: never clobber an existing attribution or claim.
    normalized.setdefault("attribution", attribution)
    result["normalized_value"] = normalized
    return result
