"""Reference contract implementation and validator for UAD Hardware Catalog Ingestion v1 (#599).

Implements UAD-E08-WP21-T01:
- Stages hardware source snapshots with pinned retrieval metadata, attribution,
  canonical SHA-256 checksum, mapping version, and explicit redistribution /
  licensing status inside ``hardware_catalog``.
- Quarantines unapproved (unknown/unapproved/restricted license or missing
  terms) and invalid (checksum mismatch, missing pinned retrieval or
  attribution, schema drift, malformed snapshot, SMBIOS placeholder, invalid
  spec verification state, snapshot_id conflict) rows so they never promote or
  publish into ``hardware_catalog``.
- Guarantees deterministic idempotent replay: re-ingesting identical snapshots
  returns ``duplicate_snapshot`` and leaves ``product_history`` and catalog
  digests intact; changed snapshots append to ``product_history`` without
  erasing prior revisions or lineage.
- Links every accepted product, revision, identifier, and spec field to an
  eligible source snapshot via ``field_provenance``.
- Enforces the ``hardware_catalog`` collection boundary (zero unit serials,
  device UUIDs, tenant/user keys, or raw observations) and blocks unapproved
  source bytes (``source_bytes_published: false``).

Standard library only; Python 3.12+.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import math
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
SUPPORTED_MAPPING_VERSIONS = frozenset({"1.0.0"})
PRODUCT_NAMESPACE = uuid.UUID("3d8e7f12-9a4b-4c6e-8b10-5c2d9e4f7a01")

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")

VALID_CLAIM_ORIGINS = frozenset({"submitted", "observed", "inferred"})
VALID_CATEGORIES = frozenset(
    {"cpu", "gpu", "memory", "storage", "motherboard", "network", "peripheral", "other"}
)
VALID_REVISION_STATUSES = frozenset({"evidenced", "unresolved"})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_IDENTIFIER_TYPES = frozenset({"pci", "usb", "smbios_product"})

APPROVED_REDISTRIBUTION_STATUSES = frozenset({"cleared", "synthetic"})
QUARANTINED_REDISTRIBUTION_STATUSES = frozenset({"unknown", "restricted", "unapproved"})
ALL_REDISTRIBUTION_STATUSES = (
    APPROVED_REDISTRIBUTION_STATUSES | QUARANTINED_REDISTRIBUTION_STATUSES
)

APPROVED_LICENSE_STATES = frozenset({
    "rights_cleared_cc0",
    "rights_cleared_mit",
    "rights_cleared_open_spec",
    "rights_cleared_synthetic",
})
QUARANTINED_LICENSE_STATES = frozenset({
    "unknown_license",
    "unapproved_proprietary",
    "restricted_no_redistribution",
})
ALL_LICENSE_STATES = APPROVED_LICENSE_STATES | QUARANTINED_LICENSE_STATES

SMBIOS_PLACEHOLDERS = frozenset({
    "",
    "to be filled by o.e.m.",
    "not specified",
    "default string",
    "system manufacturer",
    "system product name",
})

SOURCE_BYTE_KEYS = frozenset({
    "raw_source_bytes",
    "source_bytes",
    "raw_html",
    "raw_pdf_bytes",
    "source_payload_bytes",
    "unapproved_source_bytes",
})

FORBIDDEN_KEYS = frozenset({
    "tenant_id",
    "user_id",
    "principal_id",
    "device_id",
    "device_uuid",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "installed_at",
    "installed_on",
    "host_id",
    "hostname",
    "mac_address",
    "ip_addr",
    "ip_address",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "email",
    "unit_id",
    "unit_uuid",
    "unit_serial",
    "physical_serial",
    "serial_number",
    "raw_payload",
    "raw_observation",
    "raw_observation_payload",
    "device_observation",
    "unit_observation",
    "runtime_observation",
    "telemetry_observation",
})
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_iso_utc(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_UTC_RE.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _is_placeholder(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return value.strip().lower() in SMBIOS_PLACEHOLDERS


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"disposition": "refused", "reason": reason}
    out.update(extra)
    return out


def _is_pci_identifier_dict(payload: dict[str, Any], parent_key: str | None) -> bool:
    return payload.get("type") == "pci" or payload.get("namespace") == "pci" or parent_key == "pci"


def find_forbidden_keys(payload: Any, *, _parent_key: str | None = None) -> list[str]:
    """Recursively detect unit serials, tenant/user/device keys, or observations.

    ``device_id`` is allowed strictly as a 4-hex structural PCI field inside a
    PCI identifier mapping; everywhere else it is rejected.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        is_pci = _is_pci_identifier_dict(payload, _parent_key)
        for key, value in payload.items():
            lowered = str(key).strip().lower()
            exempt_pci_device = (
                is_pci
                and lowered == "device_id"
                and isinstance(value, str)
                and bool(HEX4_RE.fullmatch(value))
            )
            if not exempt_pci_device:
                if lowered in FORBIDDEN_KEYS or any(
                    sub in lowered for sub in FORBIDDEN_KEY_SUBSTRINGS
                ):
                    found.append(str(key))
            found.extend(find_forbidden_keys(value, _parent_key=lowered))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item, _parent_key=_parent_key))
    return sorted(set(found))


def find_unapproved_source_bytes(payload: Any) -> list[str]:
    """Detect raw source bytes or attempts to publish source bytes."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).strip().lower()
            if lowered in SOURCE_BYTE_KEYS and value is not None:
                found.append(str(key))
            if lowered in ("publish_source_bytes", "source_bytes_published") and value is True:
                found.append(str(key))
            found.extend(find_unapproved_source_bytes(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_unapproved_source_bytes(item))
    return sorted(set(found))


def compute_snapshot_checksum(snapshot: dict[str, Any]) -> str:
    """Return canonical SHA-256 hex digest of a hardware snapshot dictionary."""
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _normalize_checksum(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if val.startswith("sha256:"):
        val = val[len("sha256:") :]
    if not HEX64_RE.fullmatch(val):
        return None
    return val


def _validate_identifier(entry: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(entry, dict):
        return None, "malformed_snapshot"
    id_type = entry.get("type")
    if id_type not in VALID_IDENTIFIER_TYPES:
        return None, "malformed_snapshot"

    if id_type == "pci":
        vid = entry.get("vendor_id")
        did = entry.get("device_id")
        if not (isinstance(vid, str) and HEX4_RE.fullmatch(vid)):
            return None, "malformed_snapshot"
        if not (isinstance(did, str) and HEX4_RE.fullmatch(did)):
            return None, "malformed_snapshot"
        out: dict[str, Any] = {
            "type": "pci",
            "vendor_id": vid.lower(),
            "device_id": did.lower(),
        }
        svid = entry.get("subsystem_vendor")
        sdid = entry.get("subsystem_device")
        if svid is not None or sdid is not None:
            if not (
                isinstance(svid, str)
                and HEX4_RE.fullmatch(svid)
                and isinstance(sdid, str)
                and HEX4_RE.fullmatch(sdid)
            ):
                return None, "malformed_snapshot"
            out["subsystem_vendor"] = svid.lower()
            out["subsystem_device"] = sdid.lower()
        return out, None

    if id_type == "usb":
        vid = entry.get("vendor_id")
        pid = entry.get("product_id")
        if not (isinstance(vid, str) and HEX4_RE.fullmatch(vid)):
            return None, "malformed_snapshot"
        if not (isinstance(pid, str) and HEX4_RE.fullmatch(pid)):
            return None, "malformed_snapshot"
        return {"type": "usb", "vendor_id": vid.lower(), "product_id": pid.lower()}, None

    # smbios_product
    mfr = entry.get("manufacturer")
    prod = entry.get("product")
    if not _is_nonempty_str(mfr) or not _is_nonempty_str(prod):
        return None, "malformed_snapshot"
    if _is_placeholder(mfr) or _is_placeholder(prod):
        return None, "smbios_placeholder"
    return {
        "type": "smbios_product",
        "manufacturer": mfr.strip(),
        "product": prod.strip(),
    }, None


def _validate_spec(entry: Any, claim_origin: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(entry, dict):
        return None, "malformed_snapshot"
    spec_name = entry.get("spec_name")
    spec_type = entry.get("spec_type")
    verification_state = entry.get("verification_state")
    value = entry.get("value")
    unit = entry.get("unit")
    condition = entry.get("condition")

    if not _is_nonempty_str(spec_name) or not _is_nonempty_str(spec_type):
        return None, "malformed_snapshot"
    if verification_state not in VALID_VERIFICATION_STATES:
        return None, "invalid_spec_verification"
    if condition is not None and not isinstance(condition, dict):
        return None, "malformed_snapshot"

    if verification_state == "unknown":
        if value is not None:
            return None, "invalid_spec_verification"
    else:
        if value is None:
            return None, "invalid_spec_verification"
        if isinstance(value, float) and not math.isfinite(value):
            return None, "malformed_snapshot"

    if claim_origin == "inferred" and verification_state == "verified":
        return None, "invalid_spec_verification"

    if unit is not None and not isinstance(unit, str):
        return None, "malformed_snapshot"

    return {
        "spec_name": spec_name.strip(),
        "spec_type": spec_type.strip(),
        "value": value,
        "unit": unit.strip() if isinstance(unit, str) else None,
        "condition": copy.deepcopy(condition) if isinstance(condition, dict) else {},
        "verification_state": verification_state,
    }, None


def _revision_key(rev: dict[str, Any]) -> str:
    if rev["revision_status"] == "unresolved":
        return "unresolved"
    return rev["revision_id"] or f"label:{rev['revision_label']}"


def _spec_provenance_key(spec: dict[str, Any]) -> str:
    cond = spec.get("condition") or {}
    if not cond:
        return f"specs.{spec['spec_name']}"
    cond_part = ",".join(f"{k}={cond[k]}" for k in sorted(cond))
    return f"specs.{spec['spec_name']}[{cond_part}]"


@dataclass
class HardwareCatalogIngestionStore:
    """In-memory staging, quarantine, and promotion store for hardware_catalog ingestion."""

    stages: dict[str, dict[str, Any]] = field(default_factory=dict)
    products: dict[str, dict[str, Any]] = field(default_factory=dict)
    _stage_seq: int = 0
    _snapshot_index: dict[str, str] = field(default_factory=dict)
    _identity_index: dict[tuple[str, str, str, str], str] = field(default_factory=dict)

    def _next_stage_id(self) -> str:
        self._stage_seq += 1
        return f"stage-{self._stage_seq:04d}"

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a hardware_catalog ingestion operation."""
        if not isinstance(operation, dict):
            return _refuse("invalid_operation")

        op_name = operation.get("operation")
        if not _is_nonempty_str(op_name):
            return _refuse("invalid_operation")

        target_collection = operation.get("target_collection")
        read_only_ops = {"get_stage", "get_product", "verify_provenance", "snapshot_catalog_state"}
        if op_name not in read_only_ops or target_collection is not None:
            if target_collection != COLLECTION:
                return _refuse("forbidden_target_collection")

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return _refuse(
                "forbidden_unit_or_tenant_identifier",
                forbidden_fields=forbidden,
            )

        byte_keys = find_unapproved_source_bytes(operation)
        if byte_keys:
            return _refuse(
                "unapproved_source_bytes_refused",
                forbidden_fields=byte_keys,
            )

        if op_name == "stage_feed":
            return self.stage_feed(operation)
        if op_name == "promote_staged":
            return self.promote_staged(operation)
        if op_name == "get_stage":
            return self.get_stage(operation)
        if op_name == "get_product":
            return self.get_product(operation)
        if op_name == "verify_provenance":
            return self.verify_provenance(operation)
        if op_name == "snapshot_catalog_state":
            return self.snapshot_catalog_state()
        return _refuse("unknown_operation")

    def stage_feed(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Stage a synthetic or verified hardware feed with per-row validation and quarantine."""
        feed = operation.get("feed")
        if not isinstance(feed, dict):
            return _refuse("malformed_feed")

        feed_id = feed.get("feed_id")
        rows = feed.get("rows")
        if not _is_nonempty_str(feed_id) or not isinstance(rows, list) or len(rows) == 0:
            return _refuse("malformed_feed")

        row_results: list[dict[str, Any]] = []
        for raw_row in rows:
            row_results.append(self._stage_row(feed_id.strip(), raw_row))

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "feed_id": feed_id.strip(),
            "source_bytes_published": False,
            "row_results": row_results,
            "summary": {
                "staged_eligible": sum(1 for r in row_results if r["status"] == "staged_eligible"),
                "quarantined": sum(1 for r in row_results if r["status"] == "quarantined"),
                "duplicate_snapshot": sum(
                    1 for r in row_results if r["status"] == "duplicate_snapshot"
                ),
                "refused": sum(1 for r in row_results if r["status"] == "refused"),
            },
        }

    def _stage_row(self, feed_id: str, row: Any) -> dict[str, Any]:
        if not isinstance(row, dict):
            return {"status": "refused", "reason": "malformed_row"}

        row_id = row.get("row_id")
        snapshot_id = row.get("snapshot_id")
        if not _is_nonempty_str(row_id) or not _is_nonempty_str(snapshot_id):
            return {"status": "refused", "reason": "malformed_row"}

        row_id = row_id.strip()
        snapshot_id = snapshot_id.strip()
        quarantine_reasons: list[str] = []

        # 1. Mapping version (schema drift)
        mapping_version = row.get("mapping_version")
        if mapping_version not in SUPPORTED_MAPPING_VERSIONS:
            quarantine_reasons.append("schema_drift")

        # 2. Pinned retrieval validation
        retrieval_raw = row.get("retrieval")
        if not isinstance(retrieval_raw, dict):
            quarantine_reasons.append("missing_pinned_retrieval")
            retrieval = {
                "source_url": None,
                "pinned_ref": None,
                "retrieved_at": None,
                "retrieval_method": None,
            }
        else:
            source_url = retrieval_raw.get("source_url")
            pinned_ref = retrieval_raw.get("pinned_ref")
            retrieved_at = retrieval_raw.get("retrieved_at")
            retrieval_method = retrieval_raw.get("retrieval_method")
            if (
                not _is_nonempty_str(source_url)
                or not _is_nonempty_str(pinned_ref)
                or not _is_iso_utc(retrieved_at)
            ):
                quarantine_reasons.append("missing_pinned_retrieval")
            retrieval = {
                "source_url": source_url.strip() if _is_nonempty_str(source_url) else None,
                "pinned_ref": pinned_ref.strip() if _is_nonempty_str(pinned_ref) else None,
                "retrieved_at": retrieved_at if _is_iso_utc(retrieved_at) else None,
                "retrieval_method": (
                    retrieval_method.strip() if _is_nonempty_str(retrieval_method) else "pinned_snapshot"
                ),
            }

        # 3. Attribution validation
        attr_raw = row.get("attribution")
        if not isinstance(attr_raw, dict):
            quarantine_reasons.append("missing_attribution")
            attribution = {
                "source_id": None,
                "issuer_id": None,
                "claim_origin": None,
                "attributed_by": None,
            }
        else:
            source_id = attr_raw.get("source_id")
            issuer_id = attr_raw.get("issuer_id")
            claim_origin = attr_raw.get("claim_origin")
            attributed_by = attr_raw.get("attributed_by")
            if (
                not _is_nonempty_str(source_id)
                or not _is_nonempty_str(issuer_id)
                or claim_origin not in VALID_CLAIM_ORIGINS
                or not _is_nonempty_str(attributed_by)
            ):
                quarantine_reasons.append("missing_attribution")
            attribution = {
                "source_id": source_id.strip() if _is_nonempty_str(source_id) else None,
                "issuer_id": issuer_id.strip() if _is_nonempty_str(issuer_id) else None,
                "claim_origin": claim_origin if claim_origin in VALID_CLAIM_ORIGINS else None,
                "attributed_by": attributed_by.strip() if _is_nonempty_str(attributed_by) else None,
            }

        # 4. Redistribution & licensing status
        red_raw = row.get("redistribution")
        if not isinstance(red_raw, dict):
            quarantine_reasons.append("unknown_redistribution_status")
            quarantine_reasons.append("unapproved_license_state")
            redistribution = {
                "redistribution_status": None,
                "license_state": None,
                "spdx_license": None,
                "terms": None,
                "eligible_for_promotion": False,
            }
        else:
            red_status = red_raw.get("redistribution_status")
            lic_state = red_raw.get("license_state")
            spdx = red_raw.get("spdx_license")
            terms = red_raw.get("terms")

            if red_status not in APPROVED_REDISTRIBUTION_STATUSES:
                quarantine_reasons.append("unknown_redistribution_status")
            if lic_state not in APPROVED_LICENSE_STATES:
                quarantine_reasons.append("unapproved_license_state")
            if red_status == "cleared" and not _is_nonempty_str(terms):
                quarantine_reasons.append("cleared_rights_require_terms")
            if red_status == "cleared" and lic_state == "rights_cleared_synthetic":
                quarantine_reasons.append("unapproved_license_state")

            redistribution = {
                "redistribution_status": red_status if isinstance(red_status, str) else None,
                "license_state": lic_state if isinstance(lic_state, str) else None,
                "spdx_license": spdx.strip() if _is_nonempty_str(spdx) else None,
                "terms": terms.strip() if _is_nonempty_str(terms) else None,
                "eligible_for_promotion": False,
            }

        # 5. Snapshot body & checksum verification
        snapshot_raw = row.get("snapshot")
        declared_checksum = _normalize_checksum(row.get("checksum"))
        computed_checksum: str | None = None
        parsed_snapshot: dict[str, Any] | None = None

        if not isinstance(snapshot_raw, dict) or not snapshot_raw:
            quarantine_reasons.append("malformed_snapshot")
        else:
            computed_checksum = compute_snapshot_checksum(snapshot_raw)
            if declared_checksum is None or declared_checksum != computed_checksum:
                quarantine_reasons.append("checksum_mismatch")
            parsed_snapshot, snap_reasons = self._validate_snapshot_body(
                snapshot_raw, attribution.get("claim_origin")
            )
            quarantine_reasons.extend(snap_reasons)

        # 6. Duplicate snapshot replay & snapshot_id conflict detection
        existing_stage_id = self._snapshot_index.get(snapshot_id)
        if existing_stage_id is not None:
            existing_stage = self.stages[existing_stage_id]
            if (
                computed_checksum is not None
                and existing_stage["computed_checksum"] == computed_checksum
                and existing_stage["mapping_version"] == mapping_version
                and existing_stage["retrieval"] == retrieval
                and existing_stage["attribution"] == attribution
                and existing_stage["redistribution"]["redistribution_status"]
                == redistribution["redistribution_status"]
                and existing_stage["redistribution"]["license_state"]
                == redistribution["license_state"]
            ):
                return {
                    "row_id": row_id,
                    "snapshot_id": snapshot_id,
                    "stage_id": existing_stage_id,
                    "status": "duplicate_snapshot",
                    "idempotent": True,
                    "eligible": existing_stage["eligible"],
                    "quarantine_reasons": list(existing_stage["quarantine_reasons"]),
                    "source_bytes_published": False,
                }
            quarantine_reasons.append("snapshot_id_conflict")

        if (
            computed_checksum is not None
            and parsed_snapshot is not None
            and attribution["source_id"] is not None
            and isinstance(mapping_version, str)
        ):
            rev_key = _revision_key(parsed_snapshot["revision"])
            identity_key = (
                attribution["source_id"],
                parsed_snapshot["product_id"],
                rev_key,
                computed_checksum,
            )
            dup_stage_id = self._identity_index.get(identity_key)
            if dup_stage_id is not None and snapshot_id not in self._snapshot_index:
                existing_stage = self.stages[dup_stage_id]
                if existing_stage["mapping_version"] == mapping_version:
                    return {
                        "row_id": row_id,
                        "snapshot_id": snapshot_id,
                        "stage_id": dup_stage_id,
                        "status": "duplicate_snapshot",
                        "idempotent": True,
                        "eligible": existing_stage["eligible"],
                        "quarantine_reasons": list(existing_stage["quarantine_reasons"]),
                        "source_bytes_published": False,
                    }

        unique_reasons = sorted(set(quarantine_reasons))
        eligible = len(unique_reasons) == 0
        status = "staged_eligible" if eligible else "quarantined"
        redistribution["eligible_for_promotion"] = eligible

        stage_id = self._next_stage_id()
        stage_record = {
            "stage_id": stage_id,
            "feed_id": feed_id,
            "row_id": row_id,
            "snapshot_id": snapshot_id,
            "mapping_version": mapping_version if isinstance(mapping_version, str) else None,
            "declared_checksum": declared_checksum,
            "computed_checksum": computed_checksum,
            "retrieval": retrieval,
            "attribution": attribution,
            "redistribution": redistribution,
            "snapshot": parsed_snapshot if eligible else copy.deepcopy(snapshot_raw)
            if isinstance(snapshot_raw, dict)
            else None,
            "status": status,
            "eligible": eligible,
            "quarantine_reasons": unique_reasons,
            "published": False,
            "source_bytes_published": False,
            "promoted": False,
        }
        self.stages[stage_id] = stage_record

        if snapshot_id not in self._snapshot_index:
            self._snapshot_index[snapshot_id] = stage_id
        if (
            eligible
            and computed_checksum is not None
            and parsed_snapshot is not None
            and attribution["source_id"] is not None
            and isinstance(mapping_version, str)
        ):
            rev_key = _revision_key(parsed_snapshot["revision"])
            identity_key = (
                attribution["source_id"],
                parsed_snapshot["product_id"],
                rev_key,
                computed_checksum,
            )
            self._identity_index.setdefault(identity_key, stage_id)

        return {
            "row_id": row_id,
            "snapshot_id": snapshot_id,
            "stage_id": stage_id,
            "status": status,
            "idempotent": False,
            "eligible": eligible,
            "quarantine_reasons": unique_reasons,
            "source_bytes_published": False,
        }

    def _validate_snapshot_body(
        self, snapshot: dict[str, Any], claim_origin: str | None
    ) -> tuple[dict[str, Any] | None, list[str]]:
        reasons: list[str] = []
        product_id = snapshot.get("product_id")
        manufacturer_id = snapshot.get("manufacturer_id")
        model_slug = snapshot.get("model_slug")
        display_name = snapshot.get("display_name")
        category = snapshot.get("category")

        for text_val in (manufacturer_id, model_slug, display_name):
            if _is_placeholder(text_val):
                reasons.append("smbios_placeholder")

        if (
            not _is_nonempty_str(product_id)
            or not _is_nonempty_str(manufacturer_id)
            or not _is_nonempty_str(model_slug)
            or not _is_nonempty_str(display_name)
            or category not in VALID_CATEGORIES
        ):
            reasons.append("malformed_snapshot")

        rev_raw = snapshot.get("revision")
        parsed_rev: dict[str, Any] | None = None
        if not isinstance(rev_raw, dict):
            reasons.append("malformed_snapshot")
        else:
            rev_status = rev_raw.get("revision_status")
            rev_id = rev_raw.get("revision_id")
            rev_label = rev_raw.get("revision_label")
            if rev_status not in VALID_REVISION_STATUSES:
                reasons.append("malformed_snapshot")
            elif rev_status == "evidenced":
                if not _is_nonempty_str(rev_id) or not _is_nonempty_str(rev_label):
                    reasons.append("malformed_snapshot")
                else:
                    parsed_rev = {
                        "revision_id": rev_id.strip(),
                        "revision_label": rev_label.strip(),
                        "revision_status": "evidenced",
                    }
            else:
                # unresolved revision must never carry a guessed revision_label
                if rev_label is not None:
                    reasons.append("malformed_snapshot")
                elif rev_id is not None and not _is_nonempty_str(rev_id):
                    reasons.append("malformed_snapshot")
                else:
                    parsed_rev = {
                        "revision_id": rev_id.strip() if isinstance(rev_id, str) else None,
                        "revision_label": None,
                        "revision_status": "unresolved",
                    }

        identifiers_raw = snapshot.get("identifiers", [])
        parsed_identifiers: list[dict[str, Any]] = []
        if not isinstance(identifiers_raw, list):
            reasons.append("malformed_snapshot")
        else:
            for item in identifiers_raw:
                ident, err = _validate_identifier(item)
                if err is not None:
                    reasons.append(err)
                elif ident is not None:
                    parsed_identifiers.append(ident)

        specs_raw = snapshot.get("specs", [])
        parsed_specs: list[dict[str, Any]] = []
        if not isinstance(specs_raw, list):
            reasons.append("malformed_snapshot")
        else:
            for item in specs_raw:
                spec, err = _validate_spec(item, claim_origin)
                if err is not None:
                    reasons.append(err)
                elif spec is not None:
                    parsed_specs.append(spec)

        if reasons or parsed_rev is None:
            return None, reasons

        return {
            "product_id": product_id.strip(),
            "manufacturer_id": manufacturer_id.strip(),
            "model_slug": model_slug.strip(),
            "display_name": display_name.strip(),
            "category": category,
            "revision": parsed_rev,
            "identifiers": parsed_identifiers,
            "specs": parsed_specs,
        }, []

    def promote_staged(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Promote eligible staged snapshots into hardware_catalog products and history."""
        stage_ids = operation.get("stage_ids")
        if isinstance(operation.get("stage_id"), str) and stage_ids is None:
            stage_ids = [operation["stage_id"]]
        promoted_by = operation.get("promoted_by")
        promoted_at = operation.get("promoted_at")

        if (
            not isinstance(stage_ids, list)
            or len(stage_ids) == 0
            or not _is_nonempty_str(promoted_by)
            or not _is_iso_utc(promoted_at)
        ):
            return _refuse("invalid_promote_shape")

        promoted: list[dict[str, Any]] = []
        refusals: list[dict[str, Any]] = []

        for stage_id in stage_ids:
            if not _is_nonempty_str(stage_id) or stage_id not in self.stages:
                refusals.append({"stage_id": stage_id, "reason": "unknown_stage_id"})
                continue

            stage = self.stages[stage_id]
            if not stage["eligible"] or stage["status"] != "staged_eligible":
                refusals.append({
                    "stage_id": stage_id,
                    "snapshot_id": stage["snapshot_id"],
                    "reason": "row_quarantined",
                    "quarantine_reasons": list(stage["quarantine_reasons"]),
                })
                continue

            product_record, idempotent = self._apply_promotion(stage, promoted_at)
            promoted.append({
                "stage_id": stage_id,
                "snapshot_id": stage["snapshot_id"],
                "product_id": product_record["product_id"],
                "idempotent": idempotent,
                "history_length": len(product_record["product_history"]),
                "source_bytes_published": False,
                "product": copy.deepcopy(product_record),
            })

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "promoted": promoted,
            "refusals": refusals,
        }

    def _build_provenance_entry(
        self, stage: dict[str, Any], field_path: str, verification_state: str
    ) -> dict[str, Any]:
        return {
            "field_path": field_path,
            "snapshot_id": stage["snapshot_id"],
            "stage_id": stage["stage_id"],
            "source_id": stage["attribution"]["source_id"],
            "issuer_id": stage["attribution"]["issuer_id"],
            "pinned_ref": stage["retrieval"]["pinned_ref"],
            "retrieved_at": stage["retrieval"]["retrieved_at"],
            "checksum": stage["computed_checksum"],
            "mapping_version": stage["mapping_version"],
            "redistribution_status": stage["redistribution"]["redistribution_status"],
            "license_state": stage["redistribution"]["license_state"],
            "verification_state": verification_state,
        }

    def _apply_promotion(
        self, stage: dict[str, Any], promoted_at: str
    ) -> tuple[dict[str, Any], bool]:
        snap = stage["snapshot"]
        product_id = snap["product_id"]
        snapshot_id = stage["snapshot_id"]
        claim_verif = "unverified" if stage["attribution"]["claim_origin"] == "inferred" else "verified"

        if stage["promoted"] and product_id in self.products:
            return self.products[product_id], True

        existing = self.products.get(product_id)
        if existing is not None and snapshot_id in existing["snapshot_lineage"]:
            stage["promoted"] = True
            return existing, True

        rev = copy.deepcopy(snap["revision"])
        rev["snapshot_id"] = snapshot_id
        rev_key = _revision_key(rev)

        if existing is None:
            field_prov: dict[str, dict[str, Any]] = {}
            for base_field in ("manufacturer_id", "model_slug", "display_name", "category"):
                field_prov[base_field] = self._build_provenance_entry(
                    stage, base_field, claim_verif
                )
            field_prov[f"revisions.{rev_key}"] = self._build_provenance_entry(
                stage,
                f"revisions.{rev_key}",
                "unverified" if rev["revision_status"] == "unresolved" else claim_verif,
            )

            identifiers_out = [copy.deepcopy(i) for i in snap["identifiers"]]
            for idx, _ in enumerate(identifiers_out):
                fp = f"identifiers.{idx}"
                field_prov[fp] = self._build_provenance_entry(stage, fp, claim_verif)

            specs_out: list[dict[str, Any]] = []
            for spec in snap["specs"]:
                spec_copy = copy.deepcopy(spec)
                spec_copy["snapshot_id"] = snapshot_id
                specs_out.append(spec_copy)
                fp = _spec_provenance_key(spec_copy)
                field_prov[fp] = self._build_provenance_entry(
                    stage, fp, spec_copy["verification_state"]
                )

            product_record = {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "product_id": product_id,
                "product_uuid": str(uuid.uuid5(PRODUCT_NAMESPACE, product_id)),
                "manufacturer_id": snap["manufacturer_id"],
                "model_slug": snap["model_slug"],
                "display_name": snap["display_name"],
                "category": snap["category"],
                "revisions": [rev],
                "identifiers": identifiers_out,
                "specs": specs_out,
                "field_provenance": field_prov,
                "snapshot_lineage": [snapshot_id],
                "product_history": [
                    {
                        "history_seq": 1,
                        "event_type": "initial_import",
                        "snapshot_id": snapshot_id,
                        "stage_id": stage["stage_id"],
                        "checksum": stage["computed_checksum"],
                        "mapping_version": stage["mapping_version"],
                        "pinned_ref": stage["retrieval"]["pinned_ref"],
                        "source_id": stage["attribution"]["source_id"],
                        "promoted_at": promoted_at,
                        "previous_snapshot_id": None,
                        "changed_fields": sorted(field_prov.keys()),
                    }
                ],
                "published": True,
                "source_bytes_published": False,
            }
            self.products[product_id] = product_record
            stage["promoted"] = True
            return product_record, False

        # Snapshot update on existing product: preserve prior revisions & history
        changed_fields: list[str] = []
        previous_snapshot_id = existing["snapshot_lineage"][-1]
        for base_field in ("manufacturer_id", "model_slug", "display_name", "category"):
            if existing[base_field] != snap[base_field]:
                existing[base_field] = snap[base_field]
                existing["field_provenance"][base_field] = self._build_provenance_entry(
                    stage, base_field, claim_verif
                )
                changed_fields.append(base_field)

        # Revisions: append new or update matching revision_key without dropping earlier revisions
        rev_idx = next(
            (i for i, r in enumerate(existing["revisions"]) if _revision_key(r) == rev_key),
            None,
        )
        rev_fp = f"revisions.{rev_key}"
        rev_verif = "unverified" if rev["revision_status"] == "unresolved" else claim_verif
        if rev_idx is None:
            existing["revisions"].append(rev)
            existing["field_provenance"][rev_fp] = self._build_provenance_entry(
                stage, rev_fp, rev_verif
            )
            changed_fields.append(rev_fp)
        elif existing["revisions"][rev_idx] != rev:
            existing["revisions"][rev_idx] = rev
            existing["field_provenance"][rev_fp] = self._build_provenance_entry(
                stage, rev_fp, rev_verif
            )
            changed_fields.append(rev_fp)

        # Identifiers: append new distinct identifiers without losing existing ones
        for ident in snap["identifiers"]:
            if ident not in existing["identifiers"]:
                idx = len(existing["identifiers"])
                existing["identifiers"].append(copy.deepcopy(ident))
                fp = f"identifiers.{idx}"
                existing["field_provenance"][fp] = self._build_provenance_entry(
                    stage, fp, claim_verif
                )
                changed_fields.append(fp)

        # Specs: update matching (spec_name, spec_type, condition) or append new
        for spec in snap["specs"]:
            spec_copy = copy.deepcopy(spec)
            spec_copy["snapshot_id"] = snapshot_id
            match_idx = next(
                (
                    i
                    for i, s in enumerate(existing["specs"])
                    if s["spec_name"] == spec_copy["spec_name"]
                    and s["spec_type"] == spec_copy["spec_type"]
                    and s["condition"] == spec_copy["condition"]
                ),
                None,
            )
            fp = _spec_provenance_key(spec_copy)
            if match_idx is None:
                existing["specs"].append(spec_copy)
                existing["field_provenance"][fp] = self._build_provenance_entry(
                    stage, fp, spec_copy["verification_state"]
                )
                changed_fields.append(fp)
            else:
                old_comparable = {k: v for k, v in existing["specs"][match_idx].items() if k != "snapshot_id"}
                new_comparable = {k: v for k, v in spec_copy.items() if k != "snapshot_id"}
                if old_comparable != new_comparable:
                    existing["specs"][match_idx] = spec_copy
                    existing["field_provenance"][fp] = self._build_provenance_entry(
                        stage, fp, spec_copy["verification_state"]
                    )
                    changed_fields.append(fp)

        existing["snapshot_lineage"].append(snapshot_id)
        existing["product_history"].append({
            "history_seq": len(existing["product_history"]) + 1,
            "event_type": "snapshot_update",
            "snapshot_id": snapshot_id,
            "stage_id": stage["stage_id"],
            "checksum": stage["computed_checksum"],
            "mapping_version": stage["mapping_version"],
            "pinned_ref": stage["retrieval"]["pinned_ref"],
            "source_id": stage["attribution"]["source_id"],
            "promoted_at": promoted_at,
            "previous_snapshot_id": previous_snapshot_id,
            "changed_fields": sorted(set(changed_fields)),
        })
        stage["promoted"] = True
        return existing, False

    def get_stage(self, operation: dict[str, Any]) -> dict[str, Any]:
        stage_id = operation.get("stage_id")
        if not _is_nonempty_str(stage_id) or stage_id not in self.stages:
            return _refuse("unknown_stage_id")
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "stage": copy.deepcopy(self.stages[stage_id]),
        }

    def get_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        product_id = operation.get("product_id")
        if not _is_nonempty_str(product_id) or product_id not in self.products:
            return _refuse("unknown_product")
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "product": copy.deepcopy(self.products[product_id]),
        }

    def verify_provenance(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Verify that every accepted field on a product points to an eligible source snapshot."""
        product_id = operation.get("product_id")
        if not _is_nonempty_str(product_id) or product_id not in self.products:
            return _refuse("unknown_product")

        product = self.products[product_id]
        eligible_snapshot_ids = {
            st["snapshot_id"]
            for st in self.stages.values()
            if st["eligible"] and st["status"] == "staged_eligible"
        }
        provenance_entries = list(product["field_provenance"].values())
        linked_snapshots = [entry["snapshot_id"] for entry in provenance_entries]
        all_eligible = bool(provenance_entries) and all(
            sid in eligible_snapshot_ids
            and entry["redistribution_status"] in APPROVED_REDISTRIBUTION_STATUSES
            and entry["license_state"] in APPROVED_LICENSE_STATES
            for sid, entry in zip(linked_snapshots, provenance_entries)
        )
        forbidden_in_product = find_forbidden_keys(product)

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "verification": {
                "product_id": product_id,
                "field_count": len(provenance_entries),
                "all_fields_linked_to_eligible_snapshot": all_eligible,
                "unit_identifiers_present": len(forbidden_in_product) > 0,
                "source_bytes_published": product["source_bytes_published"],
                "snapshot_ids": sorted(set(linked_snapshots)),
                "history_length": len(product["product_history"]),
            },
        }

    def snapshot_catalog_state(self) -> dict[str, Any]:
        """Return a deterministic canonical view & digest of the current store state."""
        doc = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "stages": [copy.deepcopy(self.stages[k]) for k in sorted(self.stages)],
            "products": [copy.deepcopy(self.products[k]) for k in sorted(self.products)],
        }
        canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "state": {
                "staged_eligible_count": sum(
                    1 for s in self.stages.values() if s["status"] == "staged_eligible"
                ),
                "quarantined_count": sum(
                    1 for s in self.stages.values() if s["status"] == "quarantined"
                ),
                "product_count": len(self.products),
                "total_history_entries": sum(
                    len(p["product_history"]) for p in self.products.values()
                ),
                "catalog_digest": digest,
                "document": doc,
            },
        }
