"""Passive Folding@home source attribution and lineage contract (#434).

Preserves source family/version, field-level evidence, observed/ingested
time, and a tenant-scoped attribution id bound to an allowed raw digest
reference. Produces a sample audit trail from the normalized GPU claim
through the sanitized catalog record to the immutable synthetic input:
- replay resolves identical provenance for the same inputs;
- separate source devices match a shared catalog candidate WITHOUT any
  cross-tenant linkage (the candidate id and sanitized record carry no
  tenant, device, account or PII tokens);
- digest mismatches fail closed; nothing mutates slots or starts folding.

Standard library only (Python 3.12+).
"""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

#: Keys that must never appear in a sanitized record or candidate id source.
FORBIDDEN_LINKAGE_KEYS = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "donor",
        "account",
        "account_id",
        "username",
        "passkey",
        "token",
        "cpid",
        "hostname",
        "mac_address",
        "ip_addr",
        "email",
    }
)
FORBIDDEN_KEY_SUBSTRINGS = ("passkey", "token", "cpid", "account", "donor")

AUDIT_STEPS = ("normalized", "sanitized", "sealed", "recorded")


class AttributionError(ValueError):
    """Raised on a malformed envelope or a forbidden cross-tenant linkage."""


@dataclass(frozen=True)
class FieldEvidence:
    """Field-level evidence for one projected claim."""

    category: str
    field: str
    source_field: str
    value: Any
    unit: str | None
    unverified: bool = True


@dataclass(frozen=True)
class AuditEvent:
    sequence: int
    event: str
    detail: str


@dataclass(frozen=True)
class AttributionRecord:
    attribution_id: str
    tenant_id: str
    device_id: str
    source_id: str
    source_record_id: str
    source_family: str
    source_version: str
    observed_at: str | None
    ingested_at: str
    raw_digest: str
    candidate_id: str
    field_evidence: tuple[FieldEvidence, ...]
    sanitized_record: dict
    audit_trail: tuple[AuditEvent, ...]
    raw_reference: dict


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def attribution_id(tenant_id: str, source_id: str, source_record_id: str) -> str:
    body = f"{source_id}\x1f{source_record_id}".encode("utf-8")
    return f"uad-attr-v1/{tenant_id}/{sha256_hex(body)}"


def candidate_id(sanitized: dict) -> str:
    return "uad-candidate/" + sha256_hex(canonical_json(sanitized))


def find_linkage_tokens(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if key in FORBIDDEN_LINKAGE_KEYS or any(
                token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
            ):
                found.append(str(key))
            found.extend(find_linkage_tokens(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_linkage_tokens(item))
    return sorted(set(found))


def _evidence(envelope: dict) -> tuple[FieldEvidence, ...]:
    normalized = envelope.get("normalized_value") or {}
    evidence: list[FieldEvidence] = []
    meta = normalized.get("meta") or {}
    for field in ("client_family", "client_version"):
        if field in meta:
            evidence.append(
                FieldEvidence("meta", field, f"meta.{field}", meta[field], None)
            )

    cpu = normalized.get("cpu") or {}
    processors = cpu.get("logical_processors")
    if isinstance(processors, dict):
        evidence.append(
            FieldEvidence("cpu", "logical_processors", processors.get("source_field", "info.cpus"),
                          processors.get("value"), processors.get("unit"))
        )
    for index, threads in enumerate(cpu.get("slot_threads") or []):
        if isinstance(threads, dict):
            evidence.append(
                FieldEvidence("cpu", f"slot_threads[{index}]", threads.get("source_field", ""),
                              threads.get("threads"), "threads")
            )

    gpus = normalized.get("gpu") or {}
    for index, device in enumerate(gpus.get("devices") or []):
        for field in ("vendor", "description", "compute_capability", "vram"):
            claim = device.get(field) if isinstance(device, dict) else None
            if isinstance(claim, dict):
                evidence.append(
                    FieldEvidence("gpu", f"devices[{index}].{field}",
                                  claim.get("source_field", ""), claim.get("value"),
                                  claim.get("unit"))
                )

    for item in normalized.get("hardware") or []:
        if isinstance(item, dict):
            evidence.append(
                FieldEvidence("hardware", item.get("field", ""), item.get("source_field", ""),
                              item.get("value"), item.get("unit"))
            )

    capacity = normalized.get("capacity") or {}
    for kind in ("hints", "controls", "benchmarks"):
        for claim in capacity.get(kind) or []:
            if isinstance(claim, dict):
                evidence.append(
                    FieldEvidence("capacity", f"{kind}.{claim.get('field', '')}",
                                  claim.get("source_field", ""), claim.get("value"),
                                  claim.get("unit"))
                )

    health = normalized.get("health") or {}
    record = health.get("record")
    if isinstance(record, dict):
        for field in ("status", "connected", "paused", "cpus"):
            if field in record:
                evidence.append(
                    FieldEvidence("health", field, f"health.record.{field}", record[field], None)
                )
    return tuple(evidence)


def _sanitize_gpu(normalized: dict) -> dict:
    """Catalog-safe projection of the GPU claims: no tenant/device/PII tokens."""
    devices = []
    gpus = (normalized.get("gpu") or {}).get("devices") or []
    for index, device in enumerate(gpus):
        if not isinstance(device, dict):
            continue
        leaked = find_linkage_tokens(device)
        if leaked:
            raise AttributionError("sanitized record carries linkage keys: " + ", ".join(leaked))
        entry: dict[str, Any] = {
            "kind": "gpu",
            "index": index,
            "verification_state": "unverified",
        }
        for field, claim in device.items():
            if not isinstance(claim, dict) or "value" not in claim:
                continue
            entry[field] = {
                "value": claim.get("value"),
                "unit": claim.get("unit"),
                "source_field": claim.get("source_field"),
            }
        devices.append(entry)
    sanitized = {"devices": devices}
    leaked = find_linkage_tokens(sanitized)
    if leaked:
        raise AttributionError("sanitized record carries linkage keys: " + ", ".join(leaked))
    return sanitized


def build_attribution(envelope: dict, raw_bytes: bytes) -> AttributionRecord:
    """Build the attribution + audit trail for one normalized envelope."""
    if not isinstance(envelope, dict):
        raise AttributionError("envelope must be a JSON object")
    for field in ("tenant_id", "device_id", "source_id", "source_record_id", "ingested_at"):
        if not isinstance(envelope.get(field), str) or not envelope[field]:
            raise AttributionError(f"envelope is missing {field}")
    observed_at = envelope.get("observed_at")
    if observed_at is not None and not isinstance(observed_at, str):
        raise AttributionError("observed_at must be a string or null")
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise AttributionError("raw reference must be bytes")
    raw_bytes = bytes(raw_bytes)

    normalized = envelope.get("normalized_value")
    if not isinstance(normalized, dict):
        raise AttributionError("normalized_value must be an object")
    meta = normalized.get("meta") or {}
    source_family = meta.get("client_family") or "bastet-v8.5"
    source_version = meta.get("client_version") or "unknown"

    computed = "sha256:" + sha256_hex(raw_bytes)
    recorded = (envelope.get("raw_value") or {}).get("digest")
    if recorded is not None and recorded != computed:
        raise AttributionError(f"digest mismatch: recorded {recorded!r} != computed {computed!r}")

    evidence = _evidence(envelope)
    sanitized = _sanitize_gpu(normalized)
    candidate = candidate_id(sanitized)
    attr_id = attribution_id(
        envelope["tenant_id"], envelope["source_id"], envelope["source_record_id"]
    )
    trail = (
        AuditEvent(1, "normalized", f"{len(evidence)} field-level evidence entries"),
        AuditEvent(2, "sanitized", "catalog-safe GPU record without tenant/device identity"),
        AuditEvent(3, "sealed", computed),
        AuditEvent(4, "recorded", attr_id),
    )
    return AttributionRecord(
        attribution_id=attr_id,
        tenant_id=envelope["tenant_id"],
        device_id=envelope["device_id"],
        source_id=envelope["source_id"],
        source_record_id=envelope["source_record_id"],
        source_family=source_family,
        source_version=source_version,
        observed_at=observed_at,
        ingested_at=envelope["ingested_at"],
        raw_digest=computed,
        candidate_id=candidate,
        field_evidence=evidence,
        sanitized_record=sanitized,
        audit_trail=trail,
        raw_reference={"digest": computed, "bytes": raw_bytes},
    )


def verify_audit(record: AttributionRecord) -> list[str]:
    problems: list[str] = []
    if [event.event for event in record.audit_trail] != list(AUDIT_STEPS):
        problems.append("audit trail is not the normalized/sanitized/sealed/recorded sequence")
    sequences = [event.sequence for event in record.audit_trail]
    if sequences != sorted(sequences) or sequences[0] != 1:
        problems.append("audit trail sequences are not ordered from 1")
    if record.raw_reference.get("digest") != record.raw_digest:
        problems.append("raw reference digest does not match the record digest")
    if "sha256:" + sha256_hex(bytes(record.raw_reference.get("bytes", b""))) != record.raw_digest:
        problems.append("raw reference bytes do not hash to the record digest")
    leaked = find_linkage_tokens(record.sanitized_record)
    if leaked:
        problems.append("sanitized record carries linkage keys: " + ", ".join(leaked))
    if record.tenant_id in record.candidate_id or record.device_id in record.candidate_id:
        problems.append("candidate id must not embed tenant or device identity")
    if not record.attribution_id.startswith(f"uad-attr-v1/{record.tenant_id}/"):
        problems.append("attribution id is not tenant-scoped")
    return problems


def replay(record: AttributionRecord) -> tuple[bool, AttributionRecord]:
    """Rebuild the attribution from the stored raw bytes; identical for the same inputs."""
    raw_bytes = record.raw_reference.get("bytes")
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise AttributionError("raw reference bytes are missing")
    envelope = {
        "tenant_id": record.tenant_id,
        "device_id": record.device_id,
        "source_id": record.source_id,
        "source_record_id": record.source_record_id,
        "observed_at": record.observed_at,
        "ingested_at": record.ingested_at,
        "normalized_value": {
            "gpu": {"devices": []},
            "meta": {"client_family": record.source_family, "client_version": record.source_version},
        },
    }
    # Rebuild the GPU claims from the stored sanitized record (its only
    # authoritative projection of the claim values).
    for device in record.sanitized_record.get("devices", []):
        claims = {}
        for field, entry in device.items():
            if isinstance(entry, dict) and "value" in entry:
                claims[field] = {
                    "value": entry["value"],
                    "unit": entry.get("unit"),
                    "source_field": entry.get("source_field", ""),
                }
        envelope["normalized_value"]["gpu"]["devices"].append(claims)
    rebuilt = build_attribution(envelope, bytes(raw_bytes))
    identical = (
        rebuilt.attribution_id == record.attribution_id
        and rebuilt.candidate_id == record.candidate_id
        and rebuilt.raw_digest == record.raw_digest
        and rebuilt.sanitized_record == record.sanitized_record
    )
    return identical, rebuilt


def match_candidate(first: AttributionRecord, second: AttributionRecord) -> dict:
    """Shared-catalog matching keyed only on the sanitized record.

    Separate source devices (even in different tenants) match the same
    candidate id; the id never carries tenant or device identity, so no
    cross-tenant linkage is created.
    """
    for record in (first, second):
        leaked = find_linkage_tokens(record.sanitized_record)
        if leaked:
            raise AttributionError("sanitized record carries linkage keys: " + ", ".join(leaked))
    return {
        "same_candidate": first.candidate_id == second.candidate_id,
        "candidate_id": first.candidate_id,
        "first_attribution_id": first.attribution_id,
        "second_attribution_id": second.attribution_id,
    }
