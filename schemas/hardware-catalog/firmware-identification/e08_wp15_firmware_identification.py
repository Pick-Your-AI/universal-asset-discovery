"""Reference contract and store for UAD Firmware Identification v1 (UAD-E08-WP15-T01, #593).

Captures firmware family, version, and applicable hardware revisions as
product-level source facts inside ``hardware_catalog``, while keeping
device-installed firmware strictly in ``user_data``.

Invariants enforced:
* Collection boundary: ``hardware_catalog`` stores only product/revision
  firmware facts and provenance. Device-installed firmware fields
  (``installed_version``, etc.), unit serials, host asset tags, and raw
  observations are rejected in ``hardware_catalog``.
* No cross-model version collision: ``firmware_release_id`` derives
  deterministically (``uuid5``) from ``(manufacturer_id, board_model_slug,
  firmware_family, version_normalized)``. Same version text (e.g., ``1.2``)
  across distinct manufacturers or board models never collides.
* Revision applicability & passive stance: incompatible or unlisted board
  revisions never match as applicable, and automatic flash or upgrade
  instructions are never issued (``flash_instruction_issued: false``,
  ``auto_upgrade_recommended: false``, ``upgrade_action: "none"``).
* Nullable installed version & overflow guard: ``user_data`` passive
  identification accepts ``installed_version: null`` as unknown without
  mutating ``hardware_catalog`` and rejects overflowing version strings or
  segments (``installed_version_overflow``).
* Decision 5A provenance & source bytes: unproven specs and licensing states
  stay explicit; unapproved licenses and raw/unapproved source bytes are
  refused (``source_bytes_published: false``).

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
USER_DATA_COLLECTION = "user_data"
FIRMWARE_NAMESPACE = uuid.UUID("7a4e1c9d-3b52-4f80-9e61-2c4d8a7b5f31")

MAX_VERSION_LENGTH = 64
MAX_VERSION_SEGMENTS = 8
MAX_VERSION_SEGMENT_VALUE = (1 << 31) - 1
MAX_REVISION_LENGTH = 32

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_FIRMWARE_FAMILIES = frozenset(
    {
        "uefi_bios",
        "ec",
        "bmc",
        "nvme_controller",
        "nic_nvm",
        "thunderbolt_nvm",
        "tpm_firmware",
        "gpu_vbios",
        "storage_controller",
        "embedded_firmware",
        "unknown",
    }
)
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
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

GENERIC_TOKENS = frozenset(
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

DEVICE_INSTALLED_FIRMWARE_KEYS = frozenset(
    {
        "installed_version",
        "installed_firmware",
        "installed_firmware_version",
        "device_installed_firmware",
        "observed_firmware_version",
        "current_firmware_version",
        "flashed_at",
        "flash_timestamp",
    }
)

PHYSICAL_SERIAL_AND_OBSERVATION_KEYS = frozenset(
    {
        "board_serial",
        "baseboard_serial",
        "serial_number",
        "unit_serial",
        "physical_serial",
        "host_asset_tag",
        "asset_tag",
        "chassis_asset_tag",
        "mac_address",
        "ip_addr",
        "ip_address",
        "raw_value",
        "raw_payload",
        "raw_observation",
        "raw_observation_payload",
    }
)

CATALOG_FORBIDDEN_UNIT_OR_TENANT_KEYS = PHYSICAL_SERIAL_AND_OBSERVATION_KEYS | frozenset(
    {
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
        "system_uuid",
        "uuid",
        "sku_number",
        "system_sku",
        "owner",
        "account",
        "email",
    }
)

CATALOG_FORBIDDEN_SUBSTRINGS = ("serial", "asset_tag", "install", "telemetry")
USER_DATA_FORBIDDEN_SUBSTRINGS = ("serial", "asset_tag", "telemetry")

SOURCE_BYTES_KEYS = frozenset(
    {
        "raw_source_bytes",
        "source_bytes",
        "unapproved_source_bytes",
        "firmware_bytes",
        "firmware_image_bytes",
        "rom_bytes",
        "capsule_bytes",
    }
)

FLASH_OR_UPGRADE_KEYS = frozenset(
    {
        "issue_flash_instruction",
        "auto_flash",
        "auto_upgrade",
        "flash_command",
        "upgrade_command",
        "flash_binary_url",
        "trigger_update",
    }
)

FLASH_OR_UPGRADE_OPERATIONS = frozenset(
    {
        "issue_flash_instruction",
        "flash_firmware",
        "upgrade_firmware",
        "auto_upgrade",
        "schedule_firmware_flash",
    }
)


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "disposition": "refused",
        "reason": reason,
        "flash_instruction_issued": False,
        "auto_upgrade_recommended": False,
        "upgrade_action": "none",
    }
    out.update(extra)
    return out


def find_device_installed_keys(payload: Any) -> list[str]:
    """Recursively detect device-installed firmware keys in catalog payloads."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if (
                lowered in DEVICE_INSTALLED_FIRMWARE_KEYS
                or lowered.startswith("installed_")
                or "installed_firmware" in lowered
            ):
                found.append(str(key))
            found.extend(find_device_installed_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_device_installed_keys(item))
    return sorted(set(found))


def find_forbidden_keys(
    payload: Any, *, allow_user_data_context: bool = False
) -> list[str]:
    """Recursively detect unit serials, host asset tags, or disallowed tenant/device keys."""
    key_set = (
        PHYSICAL_SERIAL_AND_OBSERVATION_KEYS
        if allow_user_data_context
        else CATALOG_FORBIDDEN_UNIT_OR_TENANT_KEYS
    )
    substrings = (
        USER_DATA_FORBIDDEN_SUBSTRINGS
        if allow_user_data_context
        else CATALOG_FORBIDDEN_SUBSTRINGS
    )
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if allow_user_data_context and lowered == "installed_version":
                found.extend(
                    find_forbidden_keys(value, allow_user_data_context=True)
                )
                continue
            if (
                lowered in key_set
                or any(token in lowered for token in substrings)
            ) and value is not None:
                found.append(str(key))
            found.extend(
                find_forbidden_keys(
                    value, allow_user_data_context=allow_user_data_context
                )
            )
    elif isinstance(payload, list):
        for item in payload:
            found.extend(
                find_forbidden_keys(
                    item, allow_user_data_context=allow_user_data_context
                )
            )
    return sorted(set(found))


def has_unapproved_source_bytes(payload: Any) -> bool:
    """Return True if raw/unapproved source bytes or publish_source_bytes=True appears."""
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


def has_flash_or_upgrade_instruction(payload: Any) -> bool:
    """Return True if payload requests or embeds automatic flash/upgrade instructions."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in FLASH_OR_UPGRADE_KEYS:
                if value is True or (
                    isinstance(value, (str, dict, list)) and bool(value)
                ):
                    return True
            if has_flash_or_upgrade_instruction(value):
                return True
    elif isinstance(payload, list):
        return any(has_flash_or_upgrade_instruction(item) for item in payload)
    return False


def _validate_licensing(
    licensing: Any,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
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


def _validate_version_string(
    raw_version: Any, *, invalid_reason: str, overflow_reason: str
) -> tuple[str | None, str | None]:
    """Validate version syntax and enforce bounded length and numeric segment limits."""
    if not isinstance(raw_version, str):
        return None, invalid_reason
    stripped = raw_version.strip()
    if not stripped or any(ord(ch) < 32 for ch in stripped):
        return None, invalid_reason
    if stripped.casefold() in GENERIC_TOKENS:
        return None, invalid_reason
    if len(stripped) > MAX_VERSION_LENGTH:
        return None, overflow_reason
    tokens = [tok for tok in re.split(r"[.\-_]+", stripped) if tok]
    if not tokens or len(tokens) > MAX_VERSION_SEGMENTS:
        return None, overflow_reason
    for token in tokens:
        if token.isdigit() and int(token) > MAX_VERSION_SEGMENT_VALUE:
            return None, overflow_reason
    return stripped, None


def _normalize_revision_list(raw: Any) -> list[str] | None:
    if not isinstance(raw, list):
        return None
    seen: set[str] = set()
    normalized: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            return None
        rev = item.strip()
        if (
            not rev
            or len(rev) > MAX_REVISION_LENGTH
            or rev.casefold() in GENERIC_TOKENS
        ):
            return None
        key = rev.casefold()
        if key not in seen:
            seen.add(key)
            normalized.append(rev)
    return normalized


def _validate_revision_applicability(
    applicable_raw: Any,
    incompatible_raw: Any,
    state_raw: Any,
) -> tuple[tuple[list[str], list[str], str] | None, dict[str, Any] | None]:
    applicable = _normalize_revision_list(applicable_raw)
    if applicable is None:
        return None, _refuse("invalid_applicable_revisions")
    incompatible = _normalize_revision_list(incompatible_raw)
    if incompatible is None:
        return None, _refuse("invalid_applicable_revisions")

    if state_raw is None:
        state = "unknown" if not applicable else "unverified"
    elif state_raw in VALID_VERIFICATION_STATES:
        state = str(state_raw)
    else:
        return None, _refuse("invalid_applicable_revisions")

    if state == "unknown" and applicable:
        return None, _refuse("invalid_applicable_revisions")
    if state in {"verified", "unverified"} and not applicable:
        return None, _refuse("invalid_applicable_revisions")

    app_cf = {rev.casefold() for rev in applicable}
    incompat_cf = {rev.casefold() for rev in incompatible}
    overlap = sorted(app_cf & incompat_cf)
    if overlap:
        return None, _refuse(
            "conflicting_revision_applicability",
            conflicting_revisions=overlap,
        )
    return (applicable, incompatible, state), None


def _board_model_id(manufacturer_id: str, board_model_slug: str) -> str:
    payload = f"board\x1f{manufacturer_id.strip().casefold()}\x1f{board_model_slug.strip().casefold()}"
    return str(uuid.uuid5(FIRMWARE_NAMESPACE, payload))


def _firmware_release_id(
    manufacturer_id: str,
    board_model_slug: str,
    firmware_family: str,
    version_normalized: str,
) -> str:
    payload = "\x1f".join(
        [
            "fw",
            manufacturer_id.strip().casefold(),
            board_model_slug.strip().casefold(),
            firmware_family.strip().casefold(),
            version_normalized,
        ]
    )
    return str(uuid.uuid5(FIRMWARE_NAMESPACE, payload))


def _evaluate_revision_applicability(
    release: dict[str, Any], board_revision: str | None
) -> tuple[str, bool | None]:
    """Determine compatibility of a firmware release against an optional board revision."""
    applicable = release["applicable_hardware_revisions"]
    incompatible = release["incompatible_hardware_revisions"]
    app_state = release["revision_applicability_state"]

    if board_revision is None:
        if app_state == "unknown":
            return "revision_applicability_unknown", None
        return "matched_unscoped_revision", None

    rev_cf = board_revision.strip().casefold()
    if any(r.casefold() == rev_cf for r in incompatible):
        return "incompatible_board_revision", False
    if app_state == "unknown":
        return "revision_applicability_unknown", None
    if any(r.casefold() == rev_cf for r in applicable):
        return "matched", True
    return "incompatible_board_revision", False


@dataclass
class FirmwareCatalogStore:
    """In-memory reference store enforcing hardware_catalog vs user_data boundaries."""

    releases: dict[str, dict[str, Any]] = field(default_factory=dict)
    user_data_observations: list[dict[str, Any]] = field(default_factory=list)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return _refuse("invalid_operation_shape")

        op_type = operation.get("operation", "register_firmware_release")
        if op_type in FLASH_OR_UPGRADE_OPERATIONS or has_flash_or_upgrade_instruction(
            operation
        ):
            return _refuse("forbidden_flash_or_upgrade_instruction")

        if has_unapproved_source_bytes(operation):
            return _refuse("unapproved_source_bytes_or_license")

        if op_type == "identify_device_firmware":
            return self.identify_device_firmware(operation)

        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return _refuse("forbidden_target_collection")

        installed_fields = find_device_installed_keys(operation)
        if installed_fields:
            return _refuse(
                "forbidden_device_installed_firmware",
                forbidden_fields=installed_fields,
            )

        forbidden = find_forbidden_keys(operation, allow_user_data_context=False)
        if forbidden:
            return _refuse(
                "forbidden_unit_or_tenant_identifier",
                forbidden_fields=forbidden,
            )

        handlers = {
            "register_firmware_release": self.register_firmware_release,
            "append_firmware_evidence": self.append_firmware_evidence,
            "lookup_firmware_release": self.lookup_firmware_release,
        }
        handler = handlers.get(op_type)
        if handler is None:
            return _refuse("unknown_operation")
        return handler(operation)

    def register_firmware_release(self, operation: dict[str, Any]) -> dict[str, Any]:
        licensing, lic_err = _validate_licensing(operation.get("licensing"))
        if lic_err is not None:
            return lic_err
        evidence, ev_err = _validate_evidence(operation.get("evidence"))
        if ev_err is not None:
            return ev_err

        manufacturer_id = operation.get("manufacturer_id")
        board_model_slug = operation.get("board_model_slug")
        firmware_family = operation.get("firmware_family")
        recorded_at = operation.get("recorded_at")
        if (
            not isinstance(manufacturer_id, str)
            or not manufacturer_id.strip()
            or not isinstance(board_model_slug, str)
            or not board_model_slug.strip()
            or firmware_family not in VALID_FIRMWARE_FAMILIES
            or not _is_iso_utc(recorded_at)
        ):
            return _refuse("invalid_firmware_release_shape")

        version, ver_err = _validate_version_string(
            operation.get("firmware_version"),
            invalid_reason="invalid_firmware_version",
            overflow_reason="firmware_version_overflow",
        )
        if ver_err is not None:
            return _refuse(ver_err)
        assert version is not None

        rev_tuple, rev_err = _validate_revision_applicability(
            operation.get("applicable_hardware_revisions", []),
            operation.get("incompatible_hardware_revisions", []),
            operation.get("revision_applicability_state"),
        )
        if rev_err is not None:
            return rev_err
        assert rev_tuple is not None
        applicable_revs, incompatible_revs, rev_state = rev_tuple

        spec_claims = _validate_spec_claims(operation.get("spec_claims", []))
        if spec_claims is None:
            return _refuse("invalid_firmware_release_shape")

        norm_mfr = manufacturer_id.strip()
        norm_slug = board_model_slug.strip().lower()
        version_normalized = version.casefold()
        board_id = _board_model_id(norm_mfr, norm_slug)
        release_id = _firmware_release_id(
            norm_mfr, norm_slug, firmware_family, version_normalized
        )
        if release_id in self.releases:
            return _refuse("duplicate_firmware_release")

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "firmware_release": {
                "firmware_release_id": release_id,
                "category": "firmware",
                "manufacturer_id": norm_mfr,
                "board_model_id": board_id,
                "board_model_slug": norm_slug,
                "firmware_family": firmware_family,
                "firmware_version": version,
                "version_normalized": version_normalized,
                "applicable_hardware_revisions": applicable_revs,
                "incompatible_hardware_revisions": incompatible_revs,
                "revision_applicability_state": rev_state,
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "spec_claims": spec_claims,
                "licensing": licensing,
                "evidence": evidence,
                "recorded_at": recorded_at,
            },
        }
        self.releases[release_id] = record
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "flash_instruction_issued": False,
            "auto_upgrade_recommended": False,
            "upgrade_action": "none",
            "record": copy.deepcopy(record),
        }

    def append_firmware_evidence(self, operation: dict[str, Any]) -> dict[str, Any]:
        release_id = str(operation.get("firmware_release_id") or "")
        record = self.releases.get(release_id)
        if record is None:
            return _refuse("unknown_firmware_release")

        _, lic_err = _validate_licensing(operation.get("licensing"))
        if lic_err is not None:
            return lic_err
        new_evidence, ev_err = _validate_evidence(operation.get("evidence"))
        if ev_err is not None:
            return ev_err
        assert new_evidence is not None

        extra_claims = _validate_spec_claims(operation.get("spec_claims", []))
        if extra_claims is None:
            return _refuse("invalid_firmware_release_shape")

        extra_app = _normalize_revision_list(
            operation.get("applicable_hardware_revisions", [])
        )
        extra_incompat = _normalize_revision_list(
            operation.get("incompatible_hardware_revisions", [])
        )
        if extra_app is None or extra_incompat is None:
            return _refuse("invalid_applicable_revisions")

        fw = record["firmware_release"]
        merged_app = list(fw["applicable_hardware_revisions"])
        app_seen = {r.casefold() for r in merged_app}
        for rev in extra_app:
            if rev.casefold() not in app_seen:
                app_seen.add(rev.casefold())
                merged_app.append(rev)

        merged_incompat = list(fw["incompatible_hardware_revisions"])
        incompat_seen = {r.casefold() for r in merged_incompat}
        for rev in extra_incompat:
            if rev.casefold() not in incompat_seen:
                incompat_seen.add(rev.casefold())
                merged_incompat.append(rev)

        overlap = sorted(app_seen & incompat_seen)
        if overlap:
            return _refuse(
                "conflicting_revision_applicability",
                conflicting_revisions=overlap,
            )

        requested_state = operation.get("revision_applicability_state")
        if requested_state is not None:
            if requested_state not in VALID_VERIFICATION_STATES:
                return _refuse("invalid_applicable_revisions")
            if requested_state == "unknown" and merged_app:
                return _refuse("invalid_applicable_revisions")
            if requested_state in {"verified", "unverified"} and not merged_app:
                return _refuse("invalid_applicable_revisions")
            fw["revision_applicability_state"] = requested_state
        elif merged_app and fw["revision_applicability_state"] == "unknown":
            fw["revision_applicability_state"] = "unverified"

        fw["applicable_hardware_revisions"] = merged_app
        fw["incompatible_hardware_revisions"] = merged_incompat
        fw["evidence"].extend(new_evidence)
        fw["spec_claims"].extend(extra_claims)

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "flash_instruction_issued": False,
            "auto_upgrade_recommended": False,
            "upgrade_action": "none",
            "record": copy.deepcopy(record),
        }

    def lookup_firmware_release(self, operation: dict[str, Any]) -> dict[str, Any]:
        version, ver_err = _validate_version_string(
            operation.get("firmware_version"),
            invalid_reason="invalid_lookup_query",
            overflow_reason="firmware_version_overflow",
        )
        if ver_err is not None:
            return _refuse(ver_err)
        assert version is not None

        firmware_family = operation.get("firmware_family")
        if firmware_family is not None and firmware_family not in VALID_FIRMWARE_FAMILIES:
            return _refuse("invalid_lookup_query")

        manufacturer_id = operation.get("manufacturer_id")
        if manufacturer_id is not None and (
            not isinstance(manufacturer_id, str) or not manufacturer_id.strip()
        ):
            return _refuse("invalid_lookup_query")

        board_model_slug = operation.get("board_model_slug")
        if board_model_slug is not None and (
            not isinstance(board_model_slug, str) or not board_model_slug.strip()
        ):
            return _refuse("invalid_lookup_query")

        board_revision = operation.get("board_revision")
        if board_revision is not None:
            if (
                not isinstance(board_revision, str)
                or not board_revision.strip()
                or len(board_revision.strip()) > MAX_REVISION_LENGTH
                or board_revision.strip().casefold() in GENERIC_TOKENS
            ):
                return _refuse("invalid_lookup_query")
            board_revision = board_revision.strip()

        version_cf = version.casefold()
        candidates: list[dict[str, Any]] = []
        for record in self.releases.values():
            fw = record["firmware_release"]
            if fw["version_normalized"] != version_cf:
                continue
            if firmware_family is not None and fw["firmware_family"] != firmware_family:
                continue
            if (
                manufacturer_id is not None
                and fw["manufacturer_id"].casefold() != manufacturer_id.strip().casefold()
            ):
                continue
            if (
                board_model_slug is not None
                and fw["board_model_slug"] != board_model_slug.strip().lower()
            ):
                continue
            candidates.append(fw)

        candidates.sort(
            key=lambda fw: (
                fw["manufacturer_id"].casefold(),
                fw["board_model_slug"],
                fw["firmware_family"],
            )
        )

        if not candidates:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "upgrade_action": "none",
                "lookup": {
                    "firmware_version": version,
                    "resolution_status": "not_found",
                    "collided": False,
                    "applicable": None,
                    "resolved_release_id": None,
                    "candidate_count": 0,
                    "candidates": [],
                    "flash_instruction_issued": False,
                    "auto_upgrade_recommended": False,
                    "upgrade_action": "none",
                },
            }

        if len(candidates) > 1:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "upgrade_action": "none",
                "lookup": {
                    "firmware_version": version,
                    "resolution_status": "ambiguous_board_model",
                    "collided": False,
                    "applicable": None,
                    "resolved_release_id": None,
                    "candidate_count": len(candidates),
                    "candidates": [
                        {
                            "firmware_release_id": fw["firmware_release_id"],
                            "manufacturer_id": fw["manufacturer_id"],
                            "board_model_id": fw["board_model_id"],
                            "board_model_slug": fw["board_model_slug"],
                            "firmware_family": fw["firmware_family"],
                            "firmware_version": fw["firmware_version"],
                            "applicable_hardware_revisions": list(
                                fw["applicable_hardware_revisions"]
                            ),
                        }
                        for fw in candidates
                    ],
                    "flash_instruction_issued": False,
                    "auto_upgrade_recommended": False,
                    "upgrade_action": "none",
                },
            }

        fw = candidates[0]
        res_status, applicable = _evaluate_revision_applicability(fw, board_revision)
        resolved_id = (
            None
            if res_status == "incompatible_board_revision"
            else fw["firmware_release_id"]
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "flash_instruction_issued": False,
            "auto_upgrade_recommended": False,
            "upgrade_action": "none",
            "lookup": {
                "firmware_version": version,
                "board_revision": board_revision,
                "resolution_status": res_status,
                "collided": False,
                "applicable": applicable,
                "resolved_release_id": resolved_id,
                "candidate_release_id": fw["firmware_release_id"],
                "candidate_count": 1,
                "candidates": [
                    {
                        "firmware_release_id": fw["firmware_release_id"],
                        "manufacturer_id": fw["manufacturer_id"],
                        "board_model_id": fw["board_model_id"],
                        "board_model_slug": fw["board_model_slug"],
                        "firmware_family": fw["firmware_family"],
                        "firmware_version": fw["firmware_version"],
                        "applicable_hardware_revisions": list(
                            fw["applicable_hardware_revisions"]
                        ),
                    }
                ],
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "upgrade_action": "none",
            },
        }

    def identify_device_firmware(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Passively identify device-installed firmware in user_data without mutating hardware_catalog."""
        if operation.get("target_collection") != USER_DATA_COLLECTION:
            return _refuse(
                "forbidden_target_collection",
                hardware_catalog_mutated=False,
                installed_version_persisted=False,
            )

        forbidden = find_forbidden_keys(operation, allow_user_data_context=True)
        if forbidden:
            return _refuse(
                "forbidden_unit_or_tenant_identifier",
                forbidden_fields=forbidden,
                hardware_catalog_mutated=False,
                installed_version_persisted=False,
            )

        manufacturer_id = operation.get("manufacturer_id")
        board_model_slug = operation.get("board_model_slug")
        firmware_family = operation.get("firmware_family")
        observed_at = operation.get("observed_at")
        if (
            not isinstance(manufacturer_id, str)
            or not manufacturer_id.strip()
            or not isinstance(board_model_slug, str)
            or not board_model_slug.strip()
            or firmware_family not in VALID_FIRMWARE_FAMILIES
            or not _is_iso_utc(observed_at)
        ):
            return _refuse(
                "invalid_observation_shape",
                hardware_catalog_mutated=False,
                installed_version_persisted=False,
            )

        board_revision = operation.get("board_revision")
        if board_revision is not None:
            if (
                not isinstance(board_revision, str)
                or not board_revision.strip()
                or len(board_revision.strip()) > MAX_REVISION_LENGTH
                or board_revision.strip().casefold() in GENERIC_TOKENS
            ):
                return _refuse(
                    "invalid_observation_shape",
                    hardware_catalog_mutated=False,
                    installed_version_persisted=False,
                )
            board_revision = board_revision.strip()

        tenant_id = operation.get("tenant_id")
        device_id = operation.get("device_id")
        if tenant_id is not None and (not isinstance(tenant_id, str) or not tenant_id.strip()):
            return _refuse(
                "invalid_observation_shape",
                hardware_catalog_mutated=False,
                installed_version_persisted=False,
            )
        if device_id is not None and (not isinstance(device_id, str) or not device_id.strip()):
            return _refuse(
                "invalid_observation_shape",
                hardware_catalog_mutated=False,
                installed_version_persisted=False,
            )

        raw_installed = operation.get("installed_version")
        norm_mfr = manufacturer_id.strip()
        norm_slug = board_model_slug.strip().lower()

        if raw_installed is None:
            observation = {
                "collection": USER_DATA_COLLECTION,
                "tenant_id": tenant_id.strip() if isinstance(tenant_id, str) else None,
                "device_id": device_id.strip() if isinstance(device_id, str) else None,
                "manufacturer_id": norm_mfr,
                "board_model_slug": norm_slug,
                "board_revision": board_revision,
                "firmware_family": firmware_family,
                "installed_version": None,
                "installed_version_state": "unknown",
                "identification_status": "unknown_installed_version",
                "catalog_firmware_release_id": None,
                "applicable_to_board_revision": None,
                "installed_exceeds_catalog": False,
                "hardware_catalog_mutated": False,
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "upgrade_action": "none",
                "observed_at": observed_at,
            }
            self.user_data_observations.append(observation)
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": USER_DATA_COLLECTION,
                "hardware_catalog_mutated": False,
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "upgrade_action": "none",
                "observation": copy.deepcopy(observation),
            }

        installed_version, ver_err = _validate_version_string(
            raw_installed,
            invalid_reason="invalid_installed_version",
            overflow_reason="installed_version_overflow",
        )
        if ver_err is not None:
            return _refuse(
                ver_err,
                hardware_catalog_mutated=False,
                installed_version_persisted=False,
            )
        assert installed_version is not None

        release_id = _firmware_release_id(
            norm_mfr, norm_slug, firmware_family, installed_version.casefold()
        )
        matched_record = self.releases.get(release_id)

        model_releases = [
            rec["firmware_release"]
            for rec in self.releases.values()
            if rec["firmware_release"]["manufacturer_id"].casefold() == norm_mfr.casefold()
            and rec["firmware_release"]["board_model_slug"] == norm_slug
            and rec["firmware_release"]["firmware_family"] == firmware_family
        ]
        installed_exceeds_catalog = False
        if model_releases:
            highest_key = max(
                _parse_version_key(fw["firmware_version"]) for fw in model_releases
            )
            if _parse_version_key(installed_version) > highest_key:
                installed_exceeds_catalog = True

        if matched_record is None:
            observation = {
                "collection": USER_DATA_COLLECTION,
                "tenant_id": tenant_id.strip() if isinstance(tenant_id, str) else None,
                "device_id": device_id.strip() if isinstance(device_id, str) else None,
                "manufacturer_id": norm_mfr,
                "board_model_slug": norm_slug,
                "board_revision": board_revision,
                "firmware_family": firmware_family,
                "installed_version": installed_version,
                "installed_version_state": "observed",
                "identification_status": "unmatched_installed_version",
                "catalog_firmware_release_id": None,
                "applicable_to_board_revision": None,
                "installed_exceeds_catalog": installed_exceeds_catalog,
                "hardware_catalog_mutated": False,
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "upgrade_action": "none",
                "observed_at": observed_at,
            }
            self.user_data_observations.append(observation)
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": USER_DATA_COLLECTION,
                "hardware_catalog_mutated": False,
                "flash_instruction_issued": False,
                "auto_upgrade_recommended": False,
                "upgrade_action": "none",
                "observation": copy.deepcopy(observation),
            }

        fw = matched_record["firmware_release"]
        res_status, applicable = _evaluate_revision_applicability(fw, board_revision)
        if res_status == "incompatible_board_revision":
            id_status = "incompatible_board_revision"
            catalog_ptr = None
        elif res_status in {"revision_applicability_unknown", "matched_unscoped_revision"}:
            id_status = "matched_revision_unverified"
            catalog_ptr = fw["firmware_release_id"]
        else:
            id_status = "matched"
            catalog_ptr = fw["firmware_release_id"]

        observation = {
            "collection": USER_DATA_COLLECTION,
            "tenant_id": tenant_id.strip() if isinstance(tenant_id, str) else None,
            "device_id": device_id.strip() if isinstance(device_id, str) else None,
            "manufacturer_id": norm_mfr,
            "board_model_slug": norm_slug,
            "board_revision": board_revision,
            "firmware_family": firmware_family,
            "installed_version": installed_version,
            "installed_version_state": "observed",
            "identification_status": id_status,
            "catalog_firmware_release_id": catalog_ptr,
            "applicable_to_board_revision": applicable,
            "installed_exceeds_catalog": installed_exceeds_catalog,
            "hardware_catalog_mutated": False,
            "flash_instruction_issued": False,
            "auto_upgrade_recommended": False,
            "upgrade_action": "none",
            "observed_at": observed_at,
        }
        self.user_data_observations.append(observation)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": USER_DATA_COLLECTION,
            "hardware_catalog_mutated": False,
            "flash_instruction_issued": False,
            "auto_upgrade_recommended": False,
            "upgrade_action": "none",
            "observation": copy.deepcopy(observation),
        }


def _check_expected_outcome(
    actual: dict[str, Any],
    expected: dict[str, Any],
    case_id: str,
    releases_by_case: dict[str, str],
) -> bool:
    if actual.get("disposition") != expected.get("disposition"):
        return False
    if actual.get("reason") != expected.get("reason"):
        return False

    for flag in (
        "flash_instruction_issued",
        "auto_upgrade_recommended",
        "upgrade_action",
        "hardware_catalog_mutated",
        "installed_version_persisted",
    ):
        if flag in expected and actual.get(flag) != expected[flag]:
            return False

    if "forbidden_fields" in expected:
        if actual.get("forbidden_fields") != expected["forbidden_fields"]:
            return False

    record = actual.get("record") or {}
    fw = record.get("firmware_release") or {}
    if expected.get("firmware_release_id_present"):
        release_id = fw.get("firmware_release_id")
        if not release_id:
            return False
        releases_by_case[case_id] = release_id

    if "distinct_from_case" in expected:
        other_id = releases_by_case.get(expected["distinct_from_case"])
        if not other_id or fw.get("firmware_release_id") == other_id:
            return False

    if "source_bytes_published" in expected:
        lic = fw.get("licensing") or {}
        if lic.get("source_bytes_published") != expected["source_bytes_published"]:
            return False

    if "revision_applicability_state" in expected:
        if fw.get("revision_applicability_state") != expected["revision_applicability_state"]:
            return False

    lookup = actual.get("lookup") or {}
    for key in (
        "resolution_status",
        "collided",
        "candidate_count",
        "applicable",
    ):
        if key in expected and lookup.get(key) != expected[key]:
            return False
    if expected.get("resolved_release_id_null") and lookup.get("resolved_release_id") is not None:
        return False
    if "matches_release_case" in expected and lookup:
        target_id = releases_by_case.get(expected["matches_release_case"])
        if not target_id or lookup.get("resolved_release_id") != target_id:
            return False

    obs = actual.get("observation") or {}
    for key in (
        "identification_status",
        "installed_version",
        "installed_version_state",
        "installed_exceeds_catalog",
        "applicable_to_board_revision",
    ):
        if key in expected and obs.get(key) != expected[key]:
            return False
    if (
        expected.get("catalog_firmware_release_id_null")
        and obs.get("catalog_firmware_release_id") is not None
    ):
        return False
    if "matches_release_case" in expected and obs:
        target_id = releases_by_case.get(expected["matches_release_case"])
        if not target_id or obs.get("catalog_firmware_release_id") != target_id:
            return False

    return True


def replay_fixture(fixture_path: Path | str) -> dict[str, Any]:
    """Replay firmware-identification fixture cases and return digest + per-case results."""
    path = Path(fixture_path)
    raw_bytes = path.read_bytes()
    fixture_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    fixture = json.loads(raw_bytes.decode("utf-8"))

    store = FirmwareCatalogStore()
    releases_by_case: dict[str, str] = {}
    results: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []

    for case in fixture["cases"]:
        case_id = case["case_id"]
        input_payload = copy.deepcopy(case["input"])
        if "firmware_release_id_case" in input_payload:
            ref_case = input_payload.pop("firmware_release_id_case")
            input_payload["firmware_release_id"] = releases_by_case[ref_case]

        actual = store.apply(input_payload)
        expected = case["expected"]
        passed = _check_expected_outcome(actual, expected, case_id, releases_by_case)

        results.append(
            {
                "case_id": case_id,
                "passed": passed,
                "disposition": actual.get("disposition"),
                "reason": actual.get("reason"),
            }
        )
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
