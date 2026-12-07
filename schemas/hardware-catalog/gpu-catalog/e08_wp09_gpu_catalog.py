"""Reference contract implementation for UAD GPU Catalog v1 (#587 / UAD-E08-WP09-T01).

Represents GPU products/revisions, memory variants (dedicated vs integrated
shared memory), bus/PCI interfaces, documented/marketed hardware capabilities
with context, and explicit uninferred runtime API compatibility. Enforces:

* Variant distinction: same marketing name with differing VRAM, differing
  form factor (laptop vs desktop), or integrated shared memory yields distinct
  deterministic ``gpu_variant_id`` UUIDs and never collapses by text.
* Marketed capability vs runtime compatibility: marketed hardware features
  never infer unavailable or unrecorded runtime APIs.
* Contradictory source specs: parallel claims from distinct sources survive in
  ``spec_claims``, consensus transitions to ``contradictory`` (``value: None``),
  and clean curated publication is blocked until resolved.
* Explicit unproven specs & licensing states: unapproved licenses block
  publication; unverified/unknown specs stay explicit (never fabricated zero).
* Collection boundary (``hardware_catalog`` only): unit serials, user/device
  observations, tenant keys, compute dispatch state, and unapproved source
  bytes are refused at any depth.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
CATALOG_ROLE = "passive_reference_only"
GPU_VARIANT_NAMESPACE = uuid.UUID("6c8e2a1f-4b93-4e7a-9d12-5a7c8b3f1042")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX4_RE = re.compile(r"^[0-9a-f]{4}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

VALID_FORM_FACTORS = frozenset(
    {"desktop", "laptop", "workstation", "datacenter", "embedded", "unknown"}
)
VALID_REVISION_STATUSES = frozenset({"evidenced", "unresolved"})
VALID_REVISION_SCOPES = frozenset({"silicon", "board", "vbios", "none"})
VALID_MEMORY_KINDS = frozenset({"dedicated", "integrated_shared", "hybrid", "unknown"})
VALID_SHARED_POOLS = frozenset({"none", "system_ram_shared", "bios_carveout", "unknown"})
VALID_BUS_TYPES = frozenset(
    {
        "pcie",
        "integrated_soc",
        "mxm",
        "sxm",
        "oam",
        "usb4_egpu",
        "thunderbolt_egpu",
        "unknown",
    }
)
VALID_PCIE_LANES = frozenset({1, 2, 4, 8, 16, 32})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_RUNTIME_STATUSES = frozenset({"supported", "unsupported", "unavailable", "unknown"})
VALID_CURATION_STATUSES = frozenset({"curated", "disputed"})

PUBLISHABLE_LICENSE_STATES = frozenset(
    {
        "rights_cleared_cc0",
        "rights_cleared_mit",
        "rights_cleared_open_spec",
        "rights_cleared_synthetic",
    }
)
UNPUBLISHABLE_LICENSE_STATES = frozenset(
    {
        "unapproved_proprietary",
        "unknown_license",
        "restricted_scrape",
        "unverified",
    }
)
VALID_LICENSE_STATES = PUBLISHABLE_LICENSE_STATES | UNPUBLISHABLE_LICENSE_STATES

SOURCE_BYTE_KEYS = frozenset(
    {
        "raw_source_bytes",
        "publish_source_bytes",
        "source_bytes",
        "unapproved_source_bytes",
        "raw_payload",
        "raw_value",
        "binary_blob",
        "html_snapshot",
    }
)

FORBIDDEN_UNIT_KEYS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "physical_serial",
        "unit_id",
        "unit_uuid",
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "principal_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "installed_at",
        "host_id",
        "hostname",
        "mac_address",
        "ip_address",
        "email",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "compute_opt_in",
        "workload_id",
        "benchmark_run_id",
        "active_benchmark",
    }
)

# Note: "device" is intentionally omitted from substrings so structural PCI
# keys (pci_device_id, pci_subsystem_device_id) remain valid; unit-level
# device_id / device_uuid are blocked via FORBIDDEN_UNIT_KEYS above.
FORBIDDEN_UNIT_SUBSTRINGS = ("serial", "install", "tenant", "unit_")


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _find_matching_keys(payload: Any, exact_keys: frozenset[str], substrings: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            lowered = key_str.lower()
            if value is not None and (
                lowered in exact_keys or any(token in lowered for token in substrings)
            ):
                found.append(key_str)
            found.extend(_find_matching_keys(value, exact_keys, substrings))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(_find_matching_keys(item, exact_keys, substrings))
    return sorted(set(found))


def find_source_byte_keys(payload: Any) -> list[str]:
    """Recursively detect unapproved raw source-byte keys."""
    return _find_matching_keys(payload, SOURCE_BYTE_KEYS, ("source_bytes",))


def find_forbidden_unit_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, tenant, device, or workload telemetry keys."""
    return _find_matching_keys(payload, FORBIDDEN_UNIT_KEYS, FORBIDDEN_UNIT_SUBSTRINGS)


def _compute_variant_id(
    *,
    manufacturer_id: str,
    family_id: str,
    model_slug: str,
    form_factor: str,
    revision: dict[str, Any],
    memory_variant: dict[str, Any],
    interface: dict[str, Any],
) -> str:
    rev_sig = f"{revision['revision_status']}|{revision['revision_scope']}|{revision['revision_label'] or 'unresolved'}"
    mem_sig = (
        f"{memory_variant['memory_kind']}|"
        f"{memory_variant['dedicated_vram_bytes'] if memory_variant['dedicated_vram_bytes'] is not None else 'unknown'}|"
        f"{memory_variant['shared_memory_pool']}|"
        f"{memory_variant['memory_type']}"
    )
    if_sig = (
        f"{interface['bus_type']}|"
        f"{interface['pcie_generation'] if interface['pcie_generation'] is not None else 'unknown'}|"
        f"{interface['pcie_lanes'] if interface['pcie_lanes'] is not None else 'unknown'}|"
        f"{interface['pci_vendor_id'] or 'none'}:{interface['pci_device_id'] or 'none'}:"
        f"{interface['pci_subsystem_vendor_id'] or 'none'}:{interface['pci_subsystem_device_id'] or 'none'}"
    )
    key = "\x1f".join(
        [manufacturer_id, family_id, model_slug, form_factor, rev_sig, mem_sig, if_sig]
    )
    return str(uuid.uuid5(GPU_VARIANT_NAMESPACE, key))


def _validate_revision(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_revision"
    status = raw.get("revision_status", "unresolved")
    scope = raw.get("revision_scope", "none")
    label = raw.get("revision_label")
    if status not in VALID_REVISION_STATUSES or scope not in VALID_REVISION_SCOPES:
        return None, "invalid_revision"
    if status == "evidenced":
        if not _is_nonempty_str(label) or scope == "none":
            return None, "invalid_revision"
        label = label.strip()
    else:
        if label is not None:
            return None, "invalid_revision"
    return {
        "revision_status": status,
        "revision_scope": scope,
        "revision_label": label,
    }, None


def _validate_memory_variant(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_memory_variant"
    kind = raw.get("memory_kind")
    pool = raw.get("shared_memory_pool", "none" if kind == "dedicated" else "unknown")
    vram = raw.get("dedicated_vram_bytes")
    max_shared = raw.get("max_shared_memory_bytes")
    mem_type = raw.get("memory_type")
    bus_width = raw.get("bus_width_bits")
    ver_state = raw.get("verification_state", "unverified")
    context = raw.get("context")

    if (
        kind not in VALID_MEMORY_KINDS
        or pool not in VALID_SHARED_POOLS
        or ver_state not in VALID_VERIFICATION_STATES
        or not _is_nonempty_str(mem_type)
        or not _is_nonempty_str(context)
    ):
        return None, "invalid_memory_variant"

    if vram is not None and (not _is_non_bool_int(vram) or vram < 0):
        return None, "invalid_memory_variant"
    if max_shared is not None and (not _is_non_bool_int(max_shared) or max_shared < 0):
        return None, "invalid_memory_variant"
    if bus_width is not None and (not _is_non_bool_int(bus_width) or bus_width <= 0):
        return None, "invalid_memory_variant"

    if kind == "dedicated":
        if vram is None and ver_state == "verified":
            return None, "invalid_memory_variant"
        if vram == 0:
            return None, "invalid_memory_variant"
    elif kind == "integrated_shared":
        if pool == "none":
            return None, "invalid_memory_variant"
        if vram is not None and vram > 0:
            return None, "invalid_memory_variant"

    return {
        "memory_kind": kind,
        "dedicated_vram_bytes": vram,
        "shared_memory_pool": pool,
        "max_shared_memory_bytes": max_shared,
        "memory_type": mem_type.strip(),
        "bus_width_bits": bus_width,
        "verification_state": ver_state,
        "context": context.strip(),
    }, None


def _validate_hex4_optional(value: Any) -> str | None | bool:
    if value is None:
        return None
    if isinstance(value, str):
        norm = value.strip().lower()
        if HEX4_RE.fullmatch(norm):
            return norm
    return False


def _validate_interface(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_interface"
    bus_type = raw.get("bus_type")
    pcie_gen = raw.get("pcie_generation")
    pcie_lanes = raw.get("pcie_lanes")
    ver_state = raw.get("verification_state", "unverified")

    if bus_type not in VALID_BUS_TYPES or ver_state not in VALID_VERIFICATION_STATES:
        return None, "invalid_interface"
    if pcie_gen is not None and (not _is_non_bool_int(pcie_gen) or not 1 <= pcie_gen <= 7):
        return None, "invalid_interface"
    if pcie_lanes is not None and (not _is_non_bool_int(pcie_lanes) or pcie_lanes not in VALID_PCIE_LANES):
        return None, "invalid_interface"

    pci_fields: dict[str, str | None] = {}
    for key in (
        "pci_vendor_id",
        "pci_device_id",
        "pci_subsystem_vendor_id",
        "pci_subsystem_device_id",
    ):
        parsed = _validate_hex4_optional(raw.get(key))
        if parsed is False:
            return None, "invalid_interface"
        pci_fields[key] = parsed  # type: ignore[assignment]

    if (pci_fields["pci_subsystem_vendor_id"] is None) != (
        pci_fields["pci_subsystem_device_id"] is None
    ):
        return None, "invalid_interface"

    return {
        "bus_type": bus_type,
        "pcie_generation": pcie_gen,
        "pcie_lanes": pcie_lanes,
        **pci_fields,
        "verification_state": ver_state,
    }, None


def _validate_evidence_list(raw: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(raw, list) or not raw:
        return None, "missing_evidence"
    validated: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            return None, "invalid_evidence_shape"
        source_id = item.get("source_id")
        source_type = item.get("source_type", "catalog_entry")
        license_state = item.get("license_state")
        recorded_at = item.get("recorded_at")
        context = item.get("context", "synthetic catalog evidence")
        if (
            not _is_nonempty_str(source_id)
            or not _is_nonempty_str(source_type)
            or license_state not in VALID_LICENSE_STATES
            or not _is_iso_utc(recorded_at)
            or not _is_nonempty_str(context)
        ):
            return None, "invalid_evidence_shape"
        validated.append(
            {
                "source_id": source_id.strip(),
                "source_type": source_type.strip(),
                "license_state": license_state,
                "recorded_at": recorded_at,
                "context": context.strip(),
            }
        )
    return validated, None


def _validate_marketed_capability(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_capability_shape"
    cap = raw.get("capability")
    level = raw.get("spec_version_or_level")
    context = raw.get("context")
    ver_state = raw.get("verification_state", "unverified")
    source_id = raw.get("source_id")
    recorded_at = raw.get("recorded_at")
    if (
        not _is_nonempty_str(cap)
        or (level is not None and not _is_nonempty_str(level))
        or not _is_nonempty_str(context)
        or ver_state not in VALID_VERIFICATION_STATES
        or not _is_nonempty_str(source_id)
        or not _is_iso_utc(recorded_at)
    ):
        return None, "invalid_capability_shape"
    return {
        "capability": cap.strip().lower(),
        "claim_scope": "marketed_hardware",
        "spec_version_or_level": level.strip() if isinstance(level, str) else None,
        "context": context.strip(),
        "verification_state": ver_state,
        "source_id": source_id.strip(),
        "recorded_at": recorded_at,
    }, None


def _validate_runtime_compatibility(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_runtime_compatibility_shape"
    if raw.get("inferred_from_marketed") or raw.get("inferred") or raw.get("claim_origin") == "inferred":
        return None, "cannot_infer_runtime_api"
    api = raw.get("api")
    platform = raw.get("platform")
    driver = raw.get("driver_constraint")
    status = raw.get("status")
    context = raw.get("context")
    ver_state = raw.get("verification_state", "unverified")
    source_id = raw.get("source_id")
    recorded_at = raw.get("recorded_at")
    if (
        not _is_nonempty_str(api)
        or not _is_nonempty_str(platform)
        or (driver is not None and not _is_nonempty_str(driver))
        or status not in VALID_RUNTIME_STATUSES
        or not _is_nonempty_str(context)
        or ver_state not in VALID_VERIFICATION_STATES
        or not _is_nonempty_str(source_id)
        or not _is_iso_utc(recorded_at)
    ):
        return None, "invalid_runtime_compatibility_shape"
    return {
        "api": api.strip().lower(),
        "platform": platform.strip().lower(),
        "driver_constraint": driver.strip() if isinstance(driver, str) else None,
        "status": status,
        "inferred": False,
        "context": context.strip(),
        "verification_state": ver_state,
        "source_id": source_id.strip(),
        "recorded_at": recorded_at,
    }, None


def _validate_spec_claim(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "invalid_spec_claim"
    claim_id = raw.get("claim_id")
    field_name = raw.get("field")
    unit = raw.get("unit")
    ver_state = raw.get("verification_state", "unverified")
    context = raw.get("context")
    source_id = raw.get("source_id")
    recorded_at = raw.get("recorded_at")
    value = raw.get("value")
    if (
        not _is_nonempty_str(claim_id)
        or not _is_nonempty_str(field_name)
        or (unit is not None and not _is_nonempty_str(unit))
        or ver_state not in VALID_VERIFICATION_STATES
        or not _is_nonempty_str(context)
        or not _is_nonempty_str(source_id)
        or not _is_iso_utc(recorded_at)
    ):
        return None, "invalid_spec_claim"
    if ver_state == "unknown" and value is not None:
        return None, "invalid_spec_claim"
    if ver_state != "unknown" and value is None:
        return None, "invalid_spec_claim"
    return {
        "claim_id": claim_id.strip(),
        "field": field_name.strip(),
        "value": value,
        "unit": unit.strip() if isinstance(unit, str) else None,
        "verification_state": ver_state,
        "context": context.strip(),
        "source_id": source_id.strip(),
        "recorded_at": recorded_at,
    }, None


def _compute_spec_consensus(spec_claims: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], bool]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for claim in spec_claims:
        grouped.setdefault(claim["field"], []).append(claim)

    consensus: dict[str, dict[str, Any]] = {}
    has_contradiction = False
    for field_name, claims in sorted(grouped.items()):
        sources = sorted({c["source_id"] for c in claims})
        non_null_pairs = [
            (json.dumps(c["value"], sort_keys=True), c["value"], c["unit"])
            for c in claims
            if c["value"] is not None
        ]
        distinct_keys = {(val_key, unit) for val_key, _, unit in non_null_pairs}
        if not non_null_pairs:
            consensus[field_name] = {
                "status": "unknown",
                "value": None,
                "unit": claims[0]["unit"],
                "sources": sources,
                "values": [],
            }
        elif len(distinct_keys) > 1:
            has_contradiction = True
            seen_vals: list[Any] = []
            seen_keys: set[tuple[str, str | None]] = set()
            for val_key, raw_val, unit in non_null_pairs:
                if (val_key, unit) not in seen_keys:
                    seen_keys.add((val_key, unit))
                    seen_vals.append(raw_val)
            consensus[field_name] = {
                "status": "contradictory",
                "value": None,
                "unit": None,
                "sources": sources,
                "values": seen_vals,
            }
        else:
            _, sole_val, sole_unit = non_null_pairs[0]
            all_verified = all(c["verification_state"] == "verified" for c in claims if c["value"] is not None)
            consensus[field_name] = {
                "status": "agreed" if all_verified else "unverified",
                "value": sole_val,
                "unit": sole_unit,
                "sources": sources,
                "values": [sole_val],
            }
    return consensus, has_contradiction


@dataclass
class GpuCatalogStore:
    """In-memory reference catalog for GPU product/revision and memory variants."""

    variants: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_gpu_variant(self, operation: dict[str, Any]) -> dict[str, Any]:
        manufacturer_id = operation.get("manufacturer_id")
        family_id = operation.get("family_id")
        model_slug = operation.get("model_slug")
        marketing_name = operation.get("marketing_name")
        form_factor = operation.get("form_factor")
        registered_at = operation.get("registered_at")

        if (
            not _is_nonempty_str(manufacturer_id)
            or not _is_nonempty_str(family_id)
            or not _is_nonempty_str(model_slug)
            or not _is_nonempty_str(marketing_name)
            or form_factor not in VALID_FORM_FACTORS
            or not _is_iso_utc(registered_at)
        ):
            return {"disposition": "refused", "reason": "invalid_variant_shape"}

        revision, err = _validate_revision(operation.get("revision", {}))
        if err:
            return {"disposition": "refused", "reason": err}
        assert revision is not None

        memory_variant, err = _validate_memory_variant(operation.get("memory_variant"))
        if err:
            return {"disposition": "refused", "reason": err}
        assert memory_variant is not None

        interface, err = _validate_interface(operation.get("interface"))
        if err:
            return {"disposition": "refused", "reason": err}
        assert interface is not None

        evidence, err = _validate_evidence_list(operation.get("evidence"))
        if err:
            return {"disposition": "refused", "reason": err}
        assert evidence is not None

        marketed_caps: list[dict[str, Any]] = []
        raw_caps = operation.get("marketed_capabilities", [])
        if not isinstance(raw_caps, list):
            return {"disposition": "refused", "reason": "invalid_capability_shape"}
        for item in raw_caps:
            parsed_cap, cap_err = _validate_marketed_capability(item)
            if cap_err:
                return {"disposition": "refused", "reason": cap_err}
            assert parsed_cap is not None
            marketed_caps.append(parsed_cap)

        runtime_compat: list[dict[str, Any]] = []
        raw_rt = operation.get("runtime_compatibility", [])
        if not isinstance(raw_rt, list):
            return {"disposition": "refused", "reason": "invalid_runtime_compatibility_shape"}
        for item in raw_rt:
            parsed_rt, rt_err = _validate_runtime_compatibility(item)
            if rt_err:
                return {"disposition": "refused", "reason": rt_err}
            assert parsed_rt is not None
            runtime_compat.append(parsed_rt)

        spec_claims: list[dict[str, Any]] = []
        raw_specs = operation.get("spec_claims", [])
        if not isinstance(raw_specs, list):
            return {"disposition": "refused", "reason": "invalid_spec_claim"}
        for item in raw_specs:
            parsed_spec, spec_err = _validate_spec_claim(item)
            if spec_err:
                return {"disposition": "refused", "reason": spec_err}
            assert parsed_spec is not None
            spec_claims.append(parsed_spec)

        norm_mfr = manufacturer_id.strip()
        norm_fam = family_id.strip()
        norm_slug = model_slug.strip().lower()
        variant_id = _compute_variant_id(
            manufacturer_id=norm_mfr,
            family_id=norm_fam,
            model_slug=norm_slug,
            form_factor=form_factor,
            revision=revision,
            memory_variant=memory_variant,
            interface=interface,
        )
        if variant_id in self.variants:
            return {"disposition": "refused", "reason": "duplicate_variant"}

        spec_consensus, has_contradiction = _compute_spec_consensus(spec_claims)
        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "catalog_role": CATALOG_ROLE,
            "gpu_variant": {
                "gpu_variant_id": variant_id,
                "manufacturer_id": norm_mfr,
                "family_id": norm_fam,
                "model_slug": norm_slug,
                "marketing_name": marketing_name.strip(),
                "form_factor": form_factor,
                "revision": revision,
                "memory_variant": memory_variant,
                "interface": interface,
                "marketed_capabilities": marketed_caps,
                "runtime_compatibility": runtime_compat,
                "spec_claims": spec_claims,
                "spec_consensus": spec_consensus,
                "has_contradictory_specs": has_contradiction,
                "evidence": evidence,
                "published": False,
                "curation": None,
                "registered_at": registered_at,
            },
        }
        self.variants[variant_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_marketed_capability(self, operation: dict[str, Any]) -> dict[str, Any]:
        variant_id = str(operation.get("variant_id") or "")
        record = self.variants.get(variant_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_variant"}
        parsed, err = _validate_marketed_capability(operation)
        if err:
            return {"disposition": "refused", "reason": err}
        assert parsed is not None
        record["gpu_variant"]["marketed_capabilities"].append(parsed)
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_runtime_compatibility(self, operation: dict[str, Any]) -> dict[str, Any]:
        variant_id = str(operation.get("variant_id") or "")
        record = self.variants.get(variant_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_variant"}
        parsed, err = _validate_runtime_compatibility(operation)
        if err:
            return {"disposition": "refused", "reason": err}
        assert parsed is not None
        record["gpu_variant"]["runtime_compatibility"].append(parsed)
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def record_spec_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        variant_id = str(operation.get("variant_id") or "")
        record = self.variants.get(variant_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_variant"}
        parsed, err = _validate_spec_claim(operation)
        if err:
            return {"disposition": "refused", "reason": err}
        assert parsed is not None

        claims = record["gpu_variant"]["spec_claims"]
        replaced = False
        for idx, existing in enumerate(claims):
            if (existing["source_id"], existing["claim_id"]) == (
                parsed["source_id"],
                parsed["claim_id"],
            ):
                claims[idx] = parsed
                replaced = True
                break
        if not replaced:
            claims.append(parsed)

        consensus, has_contradiction = _compute_spec_consensus(claims)
        record["gpu_variant"]["spec_consensus"] = consensus
        record["gpu_variant"]["has_contradictory_specs"] = has_contradiction
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def publish_variant(self, operation: dict[str, Any]) -> dict[str, Any]:
        variant_id = str(operation.get("variant_id") or "")
        record = self.variants.get(variant_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_variant"}

        curated_by = operation.get("curated_by")
        curation_status = operation.get("curation_status")
        curated_at = operation.get("curated_at")
        if (
            not _is_nonempty_str(curated_by)
            or curation_status not in VALID_CURATION_STATUSES
            or not _is_iso_utc(curated_at)
        ):
            return {"disposition": "refused", "reason": "curation_required"}

        variant = record["gpu_variant"]
        unapproved_licenses = sorted(
            {
                ev["license_state"]
                for ev in variant["evidence"]
                if ev["license_state"] not in PUBLISHABLE_LICENSE_STATES
            }
        )
        if unapproved_licenses:
            return {
                "disposition": "refused",
                "reason": "unapproved_license_state",
                "unapproved_license_states": unapproved_licenses,
            }

        if variant["has_contradictory_specs"] and curation_status == "curated":
            return {"disposition": "refused", "reason": "contradictory_spec_conflict"}

        variant["published"] = True
        variant["curation"] = {
            "curated_by": curated_by.strip(),
            "curation_status": curation_status,
            "curated_at": curated_at,
        }
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def query_runtime_compatibility(self, operation: dict[str, Any]) -> dict[str, Any]:
        variant_id = str(operation.get("variant_id") or "")
        record = self.variants.get(variant_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_variant"}
        api = operation.get("api")
        platform = operation.get("platform")
        if not _is_nonempty_str(api) or not _is_nonempty_str(platform):
            return {"disposition": "refused", "reason": "invalid_runtime_query"}

        norm_api = api.strip().lower()
        norm_platform = platform.strip().lower()
        variant = record["gpu_variant"]
        marketed_present = any(
            cap["capability"] == norm_api for cap in variant["marketed_capabilities"]
        )
        matches = [
            entry
            for entry in variant["runtime_compatibility"]
            if entry["api"] == norm_api and entry["platform"] == norm_platform
        ]
        if not matches:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "runtime_compatibility": {
                    "variant_id": variant_id,
                    "api": norm_api,
                    "platform": norm_platform,
                    "status": "unknown",
                    "inferred": False,
                    "conflict": False,
                    "marketed_capability_present": marketed_present,
                    "note": "Runtime API availability is not inferred from marketed device capability.",
                },
            }

        statuses = {m["status"] for m in matches}
        if len(statuses) > 1:
            return {
                "disposition": "accepted",
                "reason": "ok",
                "runtime_compatibility": {
                    "variant_id": variant_id,
                    "api": norm_api,
                    "platform": norm_platform,
                    "status": "unknown",
                    "inferred": False,
                    "conflict": True,
                    "marketed_capability_present": marketed_present,
                    "note": "Conflicting runtime compatibility claims preserved without inference.",
                },
            }

        return {
            "disposition": "accepted",
            "reason": "ok",
            "runtime_compatibility": {
                "variant_id": variant_id,
                "api": norm_api,
                "platform": norm_platform,
                "status": next(iter(statuses)),
                "inferred": False,
                "conflict": False,
                "marketed_capability_present": marketed_present,
                "note": matches[-1]["context"],
            },
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return {"disposition": "refused", "reason": "invalid_operation"}

        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        source_bytes = find_source_byte_keys(operation)
        if source_bytes:
            return {
                "disposition": "refused",
                "reason": "unapproved_source_bytes",
                "forbidden_fields": source_bytes,
            }

        forbidden = find_forbidden_unit_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        op_type = operation.get("operation", "register_gpu_variant")
        if op_type == "register_gpu_variant":
            return self.register_gpu_variant(operation)
        if op_type == "record_marketed_capability":
            return self.record_marketed_capability(operation)
        if op_type == "record_runtime_compatibility":
            return self.record_runtime_compatibility(operation)
        if op_type == "record_spec_claim":
            return self.record_spec_claim(operation)
        if op_type == "publish_variant":
            return self.publish_variant(operation)
        if op_type == "query_runtime_compatibility":
            return self.query_runtime_compatibility(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}


def validate_gpu_record(record: Any) -> list[str]:
    """Validate a canonical GPU catalog record against the v1 contract."""
    problems: list[str] = []
    if not isinstance(record, dict):
        return ["record must be an object"]
    expected_top = {"contract_version", "collection", "catalog_role", "gpu_variant"}
    if set(record) != expected_top:
        problems.append(f"top-level keys mismatch: {sorted(set(record) ^ expected_top)}")
    if record.get("contract_version") != CONTRACT_VERSION:
        problems.append(f"contract_version must be {CONTRACT_VERSION!r}")
    if record.get("collection") != COLLECTION:
        problems.append(f"collection must be {COLLECTION!r}")
    if record.get("catalog_role") != CATALOG_ROLE:
        problems.append(f"catalog_role must be {CATALOG_ROLE!r}")

    if find_source_byte_keys(record):
        problems.append("record contains unapproved source bytes")
    if find_forbidden_unit_keys(record):
        problems.append("record contains forbidden unit or tenant keys")

    gv = record.get("gpu_variant")
    if not isinstance(gv, dict):
        problems.append("gpu_variant must be an object")
        return problems

    expected_gv = {
        "gpu_variant_id",
        "manufacturer_id",
        "family_id",
        "model_slug",
        "marketing_name",
        "form_factor",
        "revision",
        "memory_variant",
        "interface",
        "marketed_capabilities",
        "runtime_compatibility",
        "spec_claims",
        "spec_consensus",
        "has_contradictory_specs",
        "evidence",
        "published",
        "curation",
        "registered_at",
    }
    if set(gv) != expected_gv:
        problems.append(f"gpu_variant keys mismatch: {sorted(set(gv) ^ expected_gv)}")

    vid = gv.get("gpu_variant_id")
    if not isinstance(vid, str) or not UUID_RE.fullmatch(vid):
        problems.append("gpu_variant_id must be a UUID")
    if gv.get("form_factor") not in VALID_FORM_FACTORS:
        problems.append("invalid form_factor")
    if not _is_iso_utc(gv.get("registered_at")):
        problems.append("invalid registered_at")
    if not isinstance(gv.get("published"), bool):
        problems.append("published must be boolean")
    if not isinstance(gv.get("has_contradictory_specs"), bool):
        problems.append("has_contradictory_specs must be boolean")

    _, rev_err = _validate_revision(gv.get("revision"))
    if rev_err:
        problems.append(rev_err)
    _, mem_err = _validate_memory_variant(gv.get("memory_variant"))
    if mem_err:
        problems.append(mem_err)
    _, if_err = _validate_interface(gv.get("interface"))
    if if_err:
        problems.append(if_err)
    _, ev_err = _validate_evidence_list(gv.get("evidence"))
    if ev_err:
        problems.append(ev_err)

    for cap in gv.get("marketed_capabilities", []):
        if cap.get("claim_scope") != "marketed_hardware":
            problems.append("marketed capability claim_scope must be marketed_hardware")
        _, cap_err = _validate_marketed_capability(cap)
        if cap_err:
            problems.append(cap_err)

    for rt in gv.get("runtime_compatibility", []):
        if rt.get("inferred") is not False:
            problems.append("runtime_compatibility inferred must be false")
        _, rt_err = _validate_runtime_compatibility(rt)
        if rt_err:
            problems.append(rt_err)

    return problems


def verify_fixture_file(fixture_path: Path) -> dict[str, Any]:
    """Replay a gpu-catalog JSON fixture and retain digest, cases, and states."""
    raw_bytes = fixture_path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    fixture = json.loads(raw_bytes.decode("utf-8"))

    store = GpuCatalogStore()
    variants_by_case: dict[str, str] = {}
    case_results: list[dict[str, Any]] = []
    unexpected: list[str] = []

    for case in fixture["cases"]:
        case_id = case["case_id"]
        payload = dict(case["input"])
        if "variant_id_case" in payload:
            payload["variant_id"] = variants_by_case[payload.pop("variant_id_case")]

        result = store.apply(payload)
        expected = case["expected"]
        passed = True

        if result.get("disposition") != expected.get("disposition"):
            passed = False
            unexpected.append(
                f"{case_id}: disposition {result.get('disposition')!r} != {expected.get('disposition')!r}"
            )
        if result.get("reason") != expected.get("reason"):
            passed = False
            unexpected.append(
                f"{case_id}: reason {result.get('reason')!r} != {expected.get('reason')!r}"
            )

        if expected.get("disposition") == "accepted":
            record = result.get("record")
            if record is not None:
                problems = validate_gpu_record(record)
                if problems:
                    passed = False
                    unexpected.append(f"{case_id}: schema validation errors {problems}")
                vid = record["gpu_variant"]["gpu_variant_id"]
                if expected.get("variant_id_present"):
                    variants_by_case[case_id] = vid
                if "same_variant_id_as_case" in expected:
                    if vid != variants_by_case[expected["same_variant_id_as_case"]]:
                        passed = False
                        unexpected.append(f"{case_id}: expected same variant_id")
                if "distinct_variant_from_case" in expected:
                    if vid == variants_by_case[expected["distinct_variant_from_case"]]:
                        passed = False
                        unexpected.append(f"{case_id}: expected distinct variant_id")
                if "has_contradictory_specs" in expected:
                    if record["gpu_variant"]["has_contradictory_specs"] != expected["has_contradictory_specs"]:
                        passed = False
                        unexpected.append(f"{case_id}: contradiction flag mismatch")
                if "published" in expected:
                    if record["gpu_variant"]["published"] != expected["published"]:
                        passed = False
                        unexpected.append(f"{case_id}: published mismatch")
                if "memory_kind" in expected:
                    if record["gpu_variant"]["memory_variant"]["memory_kind"] != expected["memory_kind"]:
                        passed = False
                        unexpected.append(f"{case_id}: memory_kind mismatch")
                if "dedicated_vram_bytes" in expected:
                    if record["gpu_variant"]["memory_variant"]["dedicated_vram_bytes"] != expected["dedicated_vram_bytes"]:
                        passed = False
                        unexpected.append(f"{case_id}: dedicated_vram_bytes mismatch")
            if "runtime_status" in expected:
                rt = result.get("runtime_compatibility", {})
                if rt.get("status") != expected["runtime_status"]:
                    passed = False
                    unexpected.append(f"{case_id}: runtime status mismatch")
                if "runtime_inferred" in expected and rt.get("inferred") != expected["runtime_inferred"]:
                    passed = False
                    unexpected.append(f"{case_id}: runtime inferred mismatch")
                if (
                    "marketed_capability_present" in expected
                    and rt.get("marketed_capability_present") != expected["marketed_capability_present"]
                ):
                    passed = False
                    unexpected.append(f"{case_id}: marketed_capability_present mismatch")
        else:
            if "forbidden_fields" in expected:
                if result.get("forbidden_fields") != expected["forbidden_fields"]:
                    passed = False
                    unexpected.append(f"{case_id}: forbidden_fields mismatch")
            if "unapproved_license_states" in expected:
                if result.get("unapproved_license_states") != expected["unapproved_license_states"]:
                    passed = False
                    unexpected.append(f"{case_id}: unapproved_license_states mismatch")

        case_results.append(
            {
                "case_id": case_id,
                "disposition": result.get("disposition"),
                "reason": result.get("reason"),
                "passed": passed,
            }
        )

    return {
        "fixture_id": fixture["fixture_id"],
        "fixture_sha256": digest,
        "case_count": len(case_results),
        "cases": case_results,
        "unexpected_outputs": unexpected,
        "all_passed": not unexpected,
    }
