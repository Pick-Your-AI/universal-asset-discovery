"""Reference contract and store for UAD Motherboard Catalog v1 (UAD-E08-WP12-T01, #590).

Catalogs board models, documented PCB revisions, sockets, chipsets, supported
memory, and revision/firmware-scoped compatibility notes inside
``hardware_catalog``.

Invariants enforced:
* Collection boundary: ``hardware_catalog`` only; unit serials (``board_serial``,
  ``serial_number``, etc.), host asset tags (``host_asset_tag``, ``asset_tag``),
  device UUIDs, tenant/user keys, and raw observation payloads are rejected at
  any depth.
* Licensing & provenance: Decision 5A rights-cleared licensing and provenance
  are mandatory; unproven specs and licensing states remain explicit; raw or
  unapproved source bytes are never published.
* Revision discipline: model-level facts stay available when PCB revision is
  unknown; multiple PCB revisions under the same board marketing name remain
  distinct and never infer a default revision.
* Compatibility qualifiers: every compatibility note requires explicit board
  (``pcb_revision``) and firmware (``firmware_vendor`` + version bound)
  qualifiers; generic firmware support claims are refused.

Standard library only (Python 3.12+).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
MOTHERBOARD_NAMESPACE = uuid.UUID("3c8f4a2b-7e1d-4b9a-9c52-8d3e6f1a2b40")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
ISO_DATE_OR_DT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)?$"
)

VALID_FORM_FACTORS = frozenset(
    {
        "ATX",
        "Micro-ATX",
        "Mini-ITX",
        "E-ATX",
        "SSI-EEB",
        "SSI-CEB",
        "Proprietary",
        "unknown",
    }
)
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_REVISION_STATUSES = frozenset({"documented", "uncertain"})
VALID_COMPAT_CLASSES = frozenset(
    {"cpu", "memory", "pcie_device", "storage", "firmware_feature"}
)
VALID_COMPAT_STATUSES = frozenset(
    {"supported", "unsupported", "conditional", "unverified"}
)
APPROVED_LICENSE_STATES = frozenset(
    {
        "rights_cleared_cc0",
        "rights_cleared_mit",
        "rights_cleared_open_spec",
        "rights_cleared_synthetic",
        "cleared",
        "synthetic",
        "open",
    }
)
REJECTED_LICENSE_STATES = frozenset(
    {
        "unapproved_proprietary",
        "unknown_license",
        "restricted_scrape",
        "not_cleared",
        "unverified",
        "unknown",
    }
)
VALID_EVIDENCE_RIGHTS = frozenset({"cleared", "synthetic"})

GENERIC_QUALIFIER_TOKENS = frozenset(
    {
        "",
        "generic",
        "any",
        "all",
        "*",
        "latest",
        "unknown",
        "default",
        "n/a",
        "none",
        "tbd",
    }
)

FORBIDDEN_KEYS = frozenset(
    {
        "board_serial",
        "baseboard_serial",
        "serial_number",
        "unit_serial",
        "physical_serial",
        "host_asset_tag",
        "asset_tag",
        "chassis_asset_tag",
        "device_id",
        "device_uuid",
        "unit_id",
        "unit_uuid",
        "tenant_id",
        "user_id",
        "principal_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "host_id",
        "hostname",
        "mac_address",
        "ip_addr",
        "ip_address",
        "system_uuid",
        "uuid",
        "sku_number",
        "system_sku",
        "raw_value",
        "raw_payload",
        "raw_observation",
        "raw_observation_payload",
        "owner",
        "account",
        "email",
    }
)
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "asset_tag", "install", "telemetry")
SOURCE_BYTES_KEYS = frozenset(
    {"raw_source_bytes", "source_bytes", "unapproved_source_bytes"}
)

SUPPORTED_MEMORY_KEYS = frozenset(
    {
        "memory_type",
        "max_capacity_gb",
        "slots",
        "channels",
        "ecc_supported",
        "max_speed_mts",
        "verification_state",
    }
)


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _is_iso_date_or_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DATE_OR_DT_RE.fullmatch(value))


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_generic_qualifier(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    return value.strip().casefold() in GENERIC_QUALIFIER_TOKENS


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"disposition": "refused", "reason": reason}
    out.update(extra)
    return out


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serials, host asset tags, device, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if (
                lowered in FORBIDDEN_KEYS
                or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS)
            ) and value is not None:
                found.append(str(key))
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def has_unapproved_source_bytes(payload: Any) -> bool:
    """Return True if raw source bytes or publish_source_bytes=True appears."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in SOURCE_BYTES_KEYS and value is not None:
                return True
            if lowered == "publish_source_bytes" and value is True:
                return True
            if has_unapproved_source_bytes(value):
                return True
    elif isinstance(payload, list):
        return any(has_unapproved_source_bytes(item) for item in payload)
    return False


def _validate_licensing(licensing: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(licensing, dict):
        return None, _refuse("missing_licensing")
    license_state = licensing.get("license_state")
    rights_cleared = licensing.get("rights_cleared")
    if (
        not isinstance(license_state, str)
        or license_state in REJECTED_LICENSE_STATES
        or license_state not in APPROVED_LICENSE_STATES
        or rights_cleared is not True
    ):
        return None, _refuse(
            "unapproved_source_bytes_or_license",
            license_state=license_state,
        )
    return {
        "license_state": license_state,
        "rights_cleared": True,
        "source_bytes_published": False,
    }, None


def _validate_evidence(
    evidence: Any,
) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(evidence, list) or not evidence:
        return None, _refuse("missing_evidence")
    validated: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict):
            return None, _refuse("invalid_evidence_shape")
        rights = item.get("rights")
        if rights not in VALID_EVIDENCE_RIGHTS:
            return None, _refuse("unapproved_source_bytes_or_license")
        terms = item.get("terms")
        if rights == "cleared" and (not isinstance(terms, str) or not terms.strip()):
            return None, _refuse("cleared_rights_require_terms")
        source_id = item.get("source_id")
        source_type = item.get("source_type")
        retrieved_at = item.get("retrieved_at")
        if (
            not isinstance(source_id, str)
            or not source_id.strip()
            or not isinstance(source_type, str)
            or not source_type.strip()
            or not _is_iso_utc(retrieved_at)
        ):
            return None, _refuse("invalid_evidence_shape")
        validated.append(
            {
                "source_id": source_id.strip(),
                "source_type": source_type.strip(),
                "rights": rights,
                "terms": terms.strip() if isinstance(terms, str) and terms.strip() else None,
                "retrieved_at": retrieved_at,
            }
        )
    return validated, None


def _validate_qualified_spec(spec: Any) -> dict[str, Any] | None:
    if not isinstance(spec, dict):
        return None
    if set(spec) - {"value", "verification_state"}:
        return None
    ver_state = spec.get("verification_state")
    if ver_state not in VALID_VERIFICATION_STATES:
        return None
    value = spec.get("value")
    if ver_state == "unknown":
        if value is not None:
            return None
        return {"value": None, "verification_state": "unknown"}
    if not isinstance(value, str) or not value.strip():
        return None
    return {"value": value.strip(), "verification_state": ver_state}


def _validate_supported_memory(mem: Any) -> dict[str, Any] | None:
    if not isinstance(mem, dict):
        return None
    if set(mem) - SUPPORTED_MEMORY_KEYS:
        return None
    ver_state = mem.get("verification_state")
    if ver_state not in VALID_VERIFICATION_STATES:
        return None
    memory_type = mem.get("memory_type")
    max_capacity_gb = mem.get("max_capacity_gb")
    slots = mem.get("slots")
    channels = mem.get("channels")
    ecc_supported = mem.get("ecc_supported")
    max_speed_mts = mem.get("max_speed_mts")

    if memory_type is not None and (not isinstance(memory_type, str) or not memory_type.strip()):
        return None
    for numeric in (max_capacity_gb, slots, channels, max_speed_mts):
        if numeric is not None and not _is_positive_int(numeric):
            return None
    if ecc_supported is not None and not isinstance(ecc_supported, bool):
        return None

    if ver_state == "unknown":
        if any(
            val is not None
            for val in (memory_type, max_capacity_gb, slots, channels, ecc_supported, max_speed_mts)
        ):
            return None
    elif memory_type is None and all(
        val is None for val in (max_capacity_gb, slots, channels, ecc_supported, max_speed_mts)
    ):
        return None

    return {
        "memory_type": memory_type.strip() if isinstance(memory_type, str) else None,
        "max_capacity_gb": max_capacity_gb,
        "slots": slots,
        "channels": channels,
        "ecc_supported": ecc_supported,
        "max_speed_mts": max_speed_mts,
        "verification_state": ver_state,
    }


def _validate_spec_claims(claims: Any) -> list[dict[str, Any]] | None:
    if not isinstance(claims, list):
        return None
    parsed: list[dict[str, Any]] = []
    for item in claims:
        if not isinstance(item, dict):
            return None
        if set(item) - {"field", "value", "unit", "verification_state"}:
            return None
        field_name = item.get("field")
        ver_state = item.get("verification_state")
        if (
            not isinstance(field_name, str)
            or not field_name.strip()
            or ver_state not in VALID_VERIFICATION_STATES
        ):
            return None
        value = item.get("value")
        if ver_state == "unknown" and value is not None:
            return None
        unit = item.get("unit")
        if unit is not None and (not isinstance(unit, str) or not unit.strip()):
            return None
        parsed.append(
            {
                "field": field_name.strip(),
                "value": value,
                "unit": unit.strip() if isinstance(unit, str) else None,
                "verification_state": ver_state,
            }
        )
    return parsed


def _parse_version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    tokens = re.split(r"[.\-_]+", version.strip().casefold())
    key: list[tuple[int, int | str]] = []
    for token in tokens:
        if not token:
            continue
        if token.isdigit():
            key.append((0, int(token)))
        else:
            key.append((1, token))
    return tuple(key)


def _version_matches(firmware_version: str, qualifier: dict[str, Any]) -> bool:
    actual = _parse_version_key(firmware_version)
    exact = qualifier.get("exact_version")
    min_ver = qualifier.get("min_version")
    max_ver = qualifier.get("max_version")
    if exact is not None and actual != _parse_version_key(exact):
        return False
    if min_ver is not None and actual < _parse_version_key(min_ver):
        return False
    if max_ver is not None and actual > _parse_version_key(max_ver):
        return False
    return True


def _board_model_id(manufacturer_id: str, model_slug: str) -> str:
    return str(
        uuid.uuid5(MOTHERBOARD_NAMESPACE, f"{manufacturer_id}\x1f{model_slug}")
    )


def _pcb_revision_id(board_model_id: str, pcb_revision: str) -> str:
    return str(
        uuid.uuid5(
            MOTHERBOARD_NAMESPACE,
            f"{board_model_id}\x1fpcb:{pcb_revision.strip().casefold()}",
        )
    )


def _compatibility_note_id(
    board_model_id: str,
    pcb_revision: str,
    target_component_class: str,
    target_identifier: str,
    firmware_qualifier: dict[str, Any],
    source_id: str,
) -> str:
    fw_key = "|".join(
        [
            firmware_qualifier["firmware_vendor"].strip().casefold(),
            str(firmware_qualifier.get("exact_version") or ""),
            str(firmware_qualifier.get("min_version") or ""),
            str(firmware_qualifier.get("max_version") or ""),
        ]
    )
    payload = "\x1f".join(
        [
            board_model_id,
            pcb_revision.strip().casefold(),
            target_component_class,
            target_identifier.strip().casefold(),
            fw_key,
            source_id.strip().casefold(),
        ]
    )
    return str(uuid.uuid5(MOTHERBOARD_NAMESPACE, payload))


@dataclass
class MotherboardCatalogStore:
    """In-memory reference store for motherboard models, PCB revisions, and compatibility notes."""

    models: dict[str, dict[str, Any]] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return _refuse("invalid_operation_shape")
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return _refuse("forbidden_target_collection")

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return _refuse(
                "forbidden_unit_or_tenant_identifier",
                forbidden_fields=forbidden,
            )

        if has_unapproved_source_bytes(operation):
            return _refuse("unapproved_source_bytes_or_license")

        op_type = operation.get("operation", "register_board_model")
        handlers = {
            "register_board_model": self.register_board_model,
            "register_pcb_revision": self.register_pcb_revision,
            "record_compatibility_note": self.record_compatibility_note,
            "lookup_board_by_marketing_name": self.lookup_board_by_marketing_name,
            "resolve_compatibility": self.resolve_compatibility,
        }
        handler = handlers.get(op_type)
        if handler is None:
            return _refuse("unknown_operation")
        return handler(operation)

    def register_board_model(self, operation: dict[str, Any]) -> dict[str, Any]:
        licensing, lic_err = _validate_licensing(operation.get("licensing"))
        if lic_err is not None:
            return lic_err
        evidence, ev_err = _validate_evidence(operation.get("evidence"))
        if ev_err is not None:
            return ev_err

        manufacturer_id = operation.get("manufacturer_id")
        model_slug = operation.get("model_slug")
        marketing_name = operation.get("marketing_name")
        form_factor = operation.get("form_factor", "unknown")
        registered_at = operation.get("registered_at")
        if (
            not isinstance(manufacturer_id, str)
            or not manufacturer_id.strip()
            or not isinstance(model_slug, str)
            or not model_slug.strip()
            or not isinstance(marketing_name, str)
            or not marketing_name.strip()
            or form_factor not in VALID_FORM_FACTORS
            or not _is_iso_utc(registered_at)
        ):
            return _refuse("invalid_board_model_shape")

        socket = _validate_qualified_spec(operation.get("socket"))
        chipset = _validate_qualified_spec(operation.get("chipset"))
        supported_memory = _validate_supported_memory(operation.get("supported_memory"))
        spec_claims = _validate_spec_claims(operation.get("spec_claims", []))
        if socket is None or chipset is None or supported_memory is None or spec_claims is None:
            return _refuse("invalid_board_model_shape")

        norm_mfr = manufacturer_id.strip()
        norm_slug = model_slug.strip().lower()
        board_model_id = _board_model_id(norm_mfr, norm_slug)
        if board_model_id in self.models:
            return _refuse("duplicate_board_model")

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "board_model": {
                "board_model_id": board_model_id,
                "category": "motherboard",
                "manufacturer_id": norm_mfr,
                "model_slug": norm_slug,
                "marketing_name": marketing_name.strip(),
                "form_factor": form_factor,
                "socket": socket,
                "chipset": chipset,
                "supported_memory": supported_memory,
                "spec_claims": spec_claims,
                "pcb_revisions": [],
                "compatibility_notes": [],
                "licensing": licensing,
                "evidence": evidence,
                "registered_at": registered_at,
            },
        }
        self.models[board_model_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "record": copy.deepcopy(record),
        }

    def register_pcb_revision(self, operation: dict[str, Any]) -> dict[str, Any]:
        board_model_id = str(operation.get("board_model_id") or "")
        record = self.models.get(board_model_id)
        if record is None:
            return _refuse("unknown_board_model")

        licensing, lic_err = _validate_licensing(operation.get("licensing"))
        if lic_err is not None:
            return lic_err
        evidence, ev_err = _validate_evidence(operation.get("evidence"))
        if ev_err is not None:
            return ev_err

        pcb_revision = operation.get("pcb_revision")
        if _is_generic_qualifier(pcb_revision):
            return _refuse("invalid_pcb_revision")
        norm_pcb = str(pcb_revision).strip()

        revision_status = operation.get("revision_status", "documented")
        recorded_at = operation.get("recorded_at")
        if revision_status not in VALID_REVISION_STATUSES or not _is_iso_utc(recorded_at):
            return _refuse("invalid_pcb_revision_shape")

        valid_from = operation.get("valid_from")
        valid_until = operation.get("valid_until")
        if valid_from is not None and not _is_iso_date_or_utc(valid_from):
            return _refuse("invalid_pcb_revision_shape")
        if valid_until is not None and not _is_iso_date_or_utc(valid_until):
            return _refuse("invalid_pcb_revision_shape")

        socket = None
        if operation.get("socket") is not None:
            socket = _validate_qualified_spec(operation["socket"])
            if socket is None:
                return _refuse("invalid_pcb_revision_shape")

        chipset = None
        if operation.get("chipset") is not None:
            chipset = _validate_qualified_spec(operation["chipset"])
            if chipset is None:
                return _refuse("invalid_pcb_revision_shape")

        supported_memory = None
        if operation.get("supported_memory") is not None:
            supported_memory = _validate_supported_memory(operation["supported_memory"])
            if supported_memory is None:
                return _refuse("invalid_pcb_revision_shape")

        spec_claims = _validate_spec_claims(operation.get("spec_claims", []))
        if spec_claims is None:
            return _refuse("invalid_pcb_revision_shape")

        existing = record["board_model"]["pcb_revisions"]
        if any(rev["pcb_revision"].casefold() == norm_pcb.casefold() for rev in existing):
            return _refuse("duplicate_pcb_revision")

        revision_entry = {
            "revision_id": _pcb_revision_id(board_model_id, norm_pcb),
            "pcb_revision": norm_pcb,
            "revision_status": revision_status,
            "socket": socket,
            "chipset": chipset,
            "supported_memory": supported_memory,
            "spec_claims": spec_claims,
            "valid_from": valid_from,
            "valid_until": valid_until,
            "licensing": licensing,
            "evidence": evidence,
            "recorded_at": recorded_at,
        }
        existing.append(revision_entry)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "revision_id": revision_entry["revision_id"],
            "record": copy.deepcopy(record),
        }

    def record_compatibility_note(self, operation: dict[str, Any]) -> dict[str, Any]:
        board_model_id = str(operation.get("board_model_id") or "")
        record = self.models.get(board_model_id)
        if record is None:
            return _refuse("unknown_board_model")

        licensing, lic_err = _validate_licensing(operation.get("licensing"))
        if lic_err is not None:
            return lic_err
        evidence, ev_err = _validate_evidence(operation.get("evidence"))
        if ev_err is not None:
            return ev_err

        board_qual = operation.get("board_qualifier")
        fw_qual = operation.get("firmware_qualifier")
        missing_qualifiers: list[str] = []

        pcb_revision: str | None = None
        if not isinstance(board_qual, dict) or _is_generic_qualifier(
            board_qual.get("pcb_revision")
        ):
            missing_qualifiers.append("board_qualifier.pcb_revision")
        else:
            pcb_revision = str(board_qual["pcb_revision"]).strip()

        fw_vendor: str | None = None
        exact_ver: str | None = None
        min_ver: str | None = None
        max_ver: str | None = None
        agesa_or_microcode: str | None = None

        if not isinstance(fw_qual, dict):
            missing_qualifiers.append("firmware_qualifier")
        else:
            if _is_generic_qualifier(fw_qual.get("firmware_vendor")):
                missing_qualifiers.append("firmware_qualifier.firmware_vendor")
            else:
                fw_vendor = str(fw_qual["firmware_vendor"]).strip()

            raw_exact = fw_qual.get("exact_version")
            raw_min = fw_qual.get("min_version")
            raw_max = fw_qual.get("max_version")
            has_any_bound = any(val is not None for val in (raw_exact, raw_min, raw_max))
            if not has_any_bound:
                missing_qualifiers.append("firmware_qualifier.version_bound")
            else:
                for label, raw_val in (
                    ("exact_version", raw_exact),
                    ("min_version", raw_min),
                    ("max_version", raw_max),
                ):
                    if raw_val is not None and _is_generic_qualifier(raw_val):
                        missing_qualifiers.append(f"firmware_qualifier.{label}")
                if raw_exact is not None and not _is_generic_qualifier(raw_exact):
                    exact_ver = str(raw_exact).strip()
                if raw_min is not None and not _is_generic_qualifier(raw_min):
                    min_ver = str(raw_min).strip()
                if raw_max is not None and not _is_generic_qualifier(raw_max):
                    max_ver = str(raw_max).strip()

            raw_microcode = fw_qual.get("agesa_or_microcode")
            if raw_microcode is not None:
                if not isinstance(raw_microcode, str) or not raw_microcode.strip():
                    return _refuse("invalid_compatibility_note_shape")
                agesa_or_microcode = raw_microcode.strip()

        if missing_qualifiers:
            return _refuse(
                "missing_compatibility_qualifiers",
                missing_qualifiers=missing_qualifiers,
            )

        assert pcb_revision is not None and fw_vendor is not None

        revisions = record["board_model"]["pcb_revisions"]
        matched_rev = next(
            (
                rev
                for rev in revisions
                if rev["pcb_revision"].casefold() == pcb_revision.casefold()
            ),
            None,
        )
        if matched_rev is None:
            return _refuse("unknown_pcb_revision")

        target_class = operation.get("target_component_class")
        target_id = operation.get("target_identifier")
        compat_status = operation.get("compatibility_status")
        ver_state = operation.get("verification_state")
        note_text = operation.get("note")
        recorded_at = operation.get("recorded_at")
        if (
            target_class not in VALID_COMPAT_CLASSES
            or not isinstance(target_id, str)
            or not target_id.strip()
            or compat_status not in VALID_COMPAT_STATUSES
            or ver_state not in VALID_VERIFICATION_STATES
            or not isinstance(note_text, str)
            or not note_text.strip()
            or not _is_iso_utc(recorded_at)
        ):
            return _refuse("invalid_compatibility_note_shape")

        assert evidence is not None
        normalized_fw_qual = {
            "firmware_vendor": fw_vendor,
            "exact_version": exact_ver,
            "min_version": min_ver,
            "max_version": max_ver,
            "agesa_or_microcode": agesa_or_microcode,
        }
        note_id = _compatibility_note_id(
            board_model_id,
            matched_rev["pcb_revision"],
            target_class,
            target_id.strip(),
            normalized_fw_qual,
            evidence[0]["source_id"],
        )

        notes = record["board_model"]["compatibility_notes"]
        if any(existing["note_id"] == note_id for existing in notes):
            return _refuse("duplicate_compatibility_note")

        note_entry = {
            "note_id": note_id,
            "board_qualifier": {"pcb_revision": matched_rev["pcb_revision"]},
            "firmware_qualifier": normalized_fw_qual,
            "target_component_class": target_class,
            "target_identifier": target_id.strip(),
            "compatibility_status": compat_status,
            "verification_state": ver_state,
            "note": note_text.strip(),
            "licensing": licensing,
            "evidence": evidence,
            "recorded_at": recorded_at,
        }
        notes.append(note_entry)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "note_id": note_id,
            "record": copy.deepcopy(record),
        }

    def lookup_board_by_marketing_name(
        self, operation: dict[str, Any]
    ) -> dict[str, Any]:
        marketing_name = operation.get("marketing_name")
        if not isinstance(marketing_name, str) or not marketing_name.strip():
            return _refuse("invalid_lookup_query")
        needle = marketing_name.strip().casefold()

        pcb_filter: str | None = None
        if "pcb_revision" in operation and operation["pcb_revision"] is not None:
            if _is_generic_qualifier(operation["pcb_revision"]):
                return _refuse("invalid_pcb_revision")
            pcb_filter = str(operation["pcb_revision"]).strip().casefold()

        matching_models = [
            rec["board_model"]
            for rec in self.models.values()
            if rec["board_model"]["marketing_name"].casefold() == needle
        ]

        candidates: list[dict[str, Any]] = []
        for model in matching_models:
            revs = model["pcb_revisions"]
            if pcb_filter is not None:
                for rev in revs:
                    if rev["pcb_revision"].casefold() == pcb_filter:
                        candidates.append(
                            {
                                "board_model_id": model["board_model_id"],
                                "manufacturer_id": model["manufacturer_id"],
                                "marketing_name": model["marketing_name"],
                                "pcb_revision": rev["pcb_revision"],
                                "revision_id": rev["revision_id"],
                                "supported_memory": rev["supported_memory"]
                                or model["supported_memory"],
                            }
                        )
            elif not revs:
                candidates.append(
                    {
                        "board_model_id": model["board_model_id"],
                        "manufacturer_id": model["manufacturer_id"],
                        "marketing_name": model["marketing_name"],
                        "pcb_revision": None,
                        "revision_id": None,
                        "supported_memory": model["supported_memory"],
                    }
                )
            else:
                for rev in revs:
                    candidates.append(
                        {
                            "board_model_id": model["board_model_id"],
                            "manufacturer_id": model["manufacturer_id"],
                            "marketing_name": model["marketing_name"],
                            "pcb_revision": rev["pcb_revision"],
                            "revision_id": rev["revision_id"],
                            "supported_memory": rev["supported_memory"]
                            or model["supported_memory"],
                        }
                    )

        if not candidates:
            status = "not_found"
            ambiguous = False
        elif pcb_filter is None:
            if all(item["pcb_revision"] is None for item in candidates):
                status = "model_only_revision_unknown"
                ambiguous = False
            elif len(candidates) > 1:
                status = "ambiguous_revision"
                ambiguous = True
            else:
                status = "single_documented_revision"
                ambiguous = False
        else:
            status = "ambiguous_board_model" if len(candidates) > 1 else "resolved"
            ambiguous = len(candidates) > 1

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "lookup": {
                "marketing_name": marketing_name.strip(),
                "pcb_revision_filter": operation.get("pcb_revision"),
                "resolution_status": status,
                "ambiguous": ambiguous,
                "default_revision_inferred": False,
                "candidates": copy.deepcopy(candidates),
            },
        }

    def resolve_compatibility(self, operation: dict[str, Any]) -> dict[str, Any]:
        board_model_id = str(operation.get("board_model_id") or "")
        record = self.models.get(board_model_id)
        if record is None:
            return _refuse("unknown_board_model")

        pcb_revision = operation.get("pcb_revision")
        firmware_version = operation.get("firmware_version")
        firmware_vendor = operation.get("firmware_vendor")

        missing_qualifiers: list[str] = []
        if _is_generic_qualifier(pcb_revision):
            missing_qualifiers.append("pcb_revision")
        if _is_generic_qualifier(firmware_version):
            missing_qualifiers.append("firmware_version")
        if firmware_vendor is not None and _is_generic_qualifier(firmware_vendor):
            missing_qualifiers.append("firmware_vendor")
        if missing_qualifiers:
            return _refuse(
                "missing_compatibility_qualifiers",
                missing_qualifiers=missing_qualifiers,
            )

        assert isinstance(pcb_revision, str) and isinstance(firmware_version, str)
        norm_pcb = pcb_revision.strip()
        revisions = record["board_model"]["pcb_revisions"]
        if not any(rev["pcb_revision"].casefold() == norm_pcb.casefold() for rev in revisions):
            return _refuse("unknown_pcb_revision")

        target_class = operation.get("target_component_class")
        target_id = operation.get("target_identifier")
        matched: list[dict[str, Any]] = []
        all_notes = record["board_model"]["compatibility_notes"]

        for note in all_notes:
            if note["board_qualifier"]["pcb_revision"].casefold() != norm_pcb.casefold():
                continue
            fw_qual = note["firmware_qualifier"]
            if (
                firmware_vendor is not None
                and fw_qual["firmware_vendor"].casefold() != str(firmware_vendor).strip().casefold()
            ):
                continue
            if not _version_matches(firmware_version, fw_qual):
                continue
            if target_class is not None and note["target_component_class"] != target_class:
                continue
            if (
                target_id is not None
                and note["target_identifier"].casefold() != str(target_id).strip().casefold()
            ):
                continue
            matched.append(copy.deepcopy(note))

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "resolution": {
                "board_model_id": board_model_id,
                "pcb_revision": norm_pcb,
                "firmware_version": firmware_version.strip(),
                "firmware_vendor": firmware_vendor.strip() if isinstance(firmware_vendor, str) else None,
                "matched_notes": matched,
                "unmatched_note_count": len(all_notes) - len(matched),
            },
        }


def replay_fixture(fixture_path: Path | str) -> dict[str, Any]:
    """Replay motherboard-catalog fixture cases and return digest + per-case results."""
    path = Path(fixture_path)
    raw_bytes = path.read_bytes()
    fixture_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    fixture = json.loads(raw_bytes.decode("utf-8"))

    store = MotherboardCatalogStore()
    models_by_case: dict[str, str] = {}
    results: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []

    for case in fixture["cases"]:
        case_id = case["case_id"]
        input_payload = copy.deepcopy(case["input"])
        if "board_model_id_case" in input_payload:
            ref_case = input_payload.pop("board_model_id_case")
            input_payload["board_model_id"] = models_by_case[ref_case]

        actual = store.apply(input_payload)
        expected = case["expected"]

        passed = (
            actual.get("disposition") == expected.get("disposition")
            and actual.get("reason") == expected.get("reason")
        )
        if passed and "board_model_id_present" in expected:
            model_id = (
                (actual.get("record") or {}).get("board_model", {}).get("board_model_id")
            )
            if not model_id:
                passed = False
            else:
                models_by_case[case_id] = model_id

        if passed and "forbidden_fields" in expected:
            if actual.get("forbidden_fields") != expected["forbidden_fields"]:
                passed = False
        if passed and "missing_qualifiers" in expected:
            if actual.get("missing_qualifiers") != expected["missing_qualifiers"]:
                passed = False
        if passed and "resolution_status" in expected:
            lookup = actual.get("lookup") or {}
            if lookup.get("resolution_status") != expected["resolution_status"]:
                passed = False
        if passed and "candidate_revisions" in expected:
            lookup = actual.get("lookup") or {}
            revs = [c.get("pcb_revision") for c in lookup.get("candidates", [])]
            if revs != expected["candidate_revisions"]:
                passed = False
        if passed and "default_revision_inferred" in expected:
            lookup = actual.get("lookup") or {}
            if lookup.get("default_revision_inferred") != expected["default_revision_inferred"]:
                passed = False
        if passed and "matched_note_count" in expected:
            resolution = actual.get("resolution") or {}
            if len(resolution.get("matched_notes", [])) != expected["matched_note_count"]:
                passed = False

        entry = {
            "case_id": case_id,
            "passed": passed,
            "disposition": actual.get("disposition"),
            "reason": actual.get("reason"),
        }
        results.append(entry)
        if not passed:
            unexpected_outputs.append(
                {
                    "case_id": case_id,
                    "expected": expected,
                    "actual": actual,
                }
            )

    return {
        "fixture_id": fixture.get("fixture_id"),
        "fixture_sha256": fixture_sha256,
        "case_count": len(results),
        "passed_count": sum(1 for r in results if r["passed"]),
        "failed_count": sum(1 for r in results if not r["passed"]),
        "cases": results,
        "unexpected_outputs": unexpected_outputs,
    }
