"""Reference resolver and validator for UAD CPU Catalog v1 (#586, UAD-E08-WP08-T01).

Captures CPU architecture and verified topology, supported feature claims,
power definitions with SI units, and optional stepping (including explicit
preproduction stepping). Enforces hardware_catalog boundaries:

* hardware_catalog stores products/revisions and provenance — never individual
  unit serials, device/tenant identifiers, or user/device observations.
* Mixed topology (performance vs efficiency cores) cannot be flattened into an
  unsupported package-wide feature claim or collapsed into a homogeneous layout.
* SMT-disabled unit/runtime observations are not accepted as product specs.
* Preproduction steppings stay explicitly marked and cannot be published as
  production baseline specs.
* Unproven specs and licensing states remain explicit; unapproved source bytes
  are never published.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
CANONICAL_CLASS_ID = "hw.class.compute.cpu"
CPU_NAMESPACE = uuid.UUID("4d8e2c1a-7b3f-4e9d-8a1c-5f6e3d2b9a04")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

VALID_ISAS = {"x86_64", "x86", "aarch64", "armv7", "riscv64", "ppc64le", "s390x", "other"}
VALID_ENDIANNESS = {"little", "big", "bi"}
VALID_BIT_WIDTHS = {32, 64}
VALID_VERIFICATION_STATES = {"verified", "unverified", "unknown"}
VALID_STEPPING_STAGES = {"production", "preproduction", "unknown"}
VALID_CORE_TYPES = {
    "performance",
    "efficiency",
    "low_power_efficiency",
    "homogeneous",
    "unknown",
}
VALID_FEATURE_SCOPES = {"package", "core_type", "cluster"}
VALID_POWER_TYPES = {
    "base_tdp",
    "max_turbo_power",
    "configurable_tdp_up",
    "configurable_tdp_down",
    "sustained_power_limit",
    "package_power",
    "unknown",
}
VALID_CACHE_LEVELS = {"l1d", "l1i", "l2", "l3", "l4"}
VALID_CACHE_SCOPES = {"per_core", "per_cluster", "shared_package", "per_ccd", "unknown"}
VALID_CURATION_STATUSES = {"curated", "disputed"}
VALID_PUBLICATION_SCOPES = {"production", "preproduction_reference"}

APPROVED_LICENSE_STATES = {
    "rights_cleared_cc0",
    "rights_cleared_mit",
    "rights_cleared_open_spec",
    "rights_cleared_synthetic",
}
REJECTED_LICENSE_STATES = {
    "unapproved_proprietary",
    "unknown_license",
    "restricted_scrape",
}
ALL_LICENSE_STATES = APPROVED_LICENSE_STATES | REJECTED_LICENSE_STATES

OBSERVATION_SOURCE_TYPES = {
    "unit_observation",
    "device_observation",
    "runtime_observation",
    "host_observation",
    "telemetry_observation",
}
SMT_DISABLED_MARKERS = (
    "smt_disabled",
    "hyperthreading_disabled",
    "smt_off",
    "bios_smt_disabled",
    "os_smt_disabled",
)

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
    "observation_id",
    "installation_id",
    "installed_at",
    "host_id",
    "hostname",
    "mac_address",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "raw_value",
    "raw_payload",
    "raw_observation_payload",
}
FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_positive_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def _string_list(value: Any) -> list[str] | None:
    if value is None:
        return []
    if not isinstance(value, list):
        return None
    cleaned: list[str] = []
    for item in value:
        if not _is_nonempty_str(item):
            return None
        cleaned.append(item.strip())
    return cleaned


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, device, installation, or tenant keys."""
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


def _has_unapproved_source_bytes(payload: Any) -> bool:
    if isinstance(payload, dict):
        if payload.get("raw_source_bytes") is not None:
            return True
        if payload.get("publish_source_bytes") is True:
            return True
        if payload.get("source_bytes_published") is True:
            return True
        return any(_has_unapproved_source_bytes(v) for v in payload.values())
    if isinstance(payload, list):
        return any(_has_unapproved_source_bytes(item) for item in payload)
    return False


def _has_observation_spec_origin(payload: Any) -> bool:
    """Detect unit/device observation payloads masquerading as product specs."""
    if isinstance(payload, dict):
        for key in ("source_type", "spec_origin", "origin"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip().lower() in OBSERVATION_SOURCE_TYPES:
                return True
        for key in ("observation_condition", "runtime_condition", "firmware_observation"):
            val = payload.get(key)
            if isinstance(val, str) and any(m in val.lower() for m in SMT_DISABLED_MARKERS):
                return True
        for value in payload.values():
            if _has_observation_spec_origin(value):
                return True
    elif isinstance(payload, list):
        return any(_has_observation_spec_origin(item) for item in payload)
    return False


def _cpu_id(
    manufacturer_id: str,
    family_id: str,
    model_slug: str,
    stepping_key: str,
    stage_key: str,
) -> str:
    seed = f"{manufacturer_id}\x1f{family_id}\x1f{model_slug}\x1f{stepping_key}\x1f{stage_key}"
    return str(uuid.uuid5(CPU_NAMESPACE, seed))


def _validate_frequency(spec: Any) -> tuple[dict[str, Any] | None, str | None]:
    if spec is None:
        return None, None
    if not isinstance(spec, dict):
        return None, "invalid_topology_shape"
    if spec.get("unit") != "Hz":
        return None, "invalid_unit"
    state = spec.get("verification_state", "unverified")
    if state not in VALID_VERIFICATION_STATES:
        return None, "invalid_spec_claim"
    value = spec.get("value")
    if value is None:
        if state != "unknown":
            return None, "invalid_spec_claim"
    else:
        if state == "unknown" or not _is_strict_int(value) or value <= 0:
            return None, "invalid_spec_claim"
    conditions = _string_list(spec.get("conditions"))
    if conditions is None:
        return None, "invalid_spec_claim"
    return {
        "value": value,
        "unit": "Hz",
        "verification_state": state,
        "conditions": conditions,
    }, None


def _validate_cache_obj(
    spec: Any, *, default_scope: str = "unknown"
) -> tuple[dict[str, Any] | None, str | None]:
    if spec is None:
        return None, None
    if not isinstance(spec, dict):
        return None, "invalid_topology_shape"
    if spec.get("unit") != "byte":
        return None, "invalid_unit"
    state = spec.get("verification_state", "unverified")
    if state not in VALID_VERIFICATION_STATES:
        return None, "invalid_spec_claim"
    scope = spec.get("scope", default_scope)
    if scope not in VALID_CACHE_SCOPES:
        return None, "invalid_spec_claim"
    value = spec.get("value")
    if value is None:
        if state != "unknown":
            return None, "invalid_spec_claim"
    else:
        if state == "unknown" or not _is_strict_int(value) or value <= 0:
            return None, "invalid_spec_claim"
    return {
        "value": value,
        "unit": "byte",
        "scope": scope,
        "verification_state": state,
    }, None


def _validate_count_spec(spec: Any, expected_total: int) -> tuple[dict[str, Any] | None, str | None]:
    if spec is None:
        return {
            "value": expected_total,
            "unit": "count",
            "verification_state": "unverified",
        }, None
    if not isinstance(spec, dict):
        return None, "invalid_topology_shape"
    if spec.get("unit") != "count":
        return None, "invalid_unit"
    state = spec.get("verification_state", "unverified")
    if state not in VALID_VERIFICATION_STATES:
        return None, "invalid_spec_claim"
    value = spec.get("value")
    if value is None:
        if state != "unknown":
            return None, "invalid_spec_claim"
    else:
        if state == "unknown" or not _is_strict_int(value) or value != expected_total:
            return None, "invalid_topology_shape"
    return {
        "value": value,
        "unit": "count",
        "verification_state": state,
    }, None


def _validate_power_entry(entry: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(entry, dict):
        return None, "invalid_power_definition"
    def_type = entry.get("definition_type")
    if def_type not in VALID_POWER_TYPES:
        return None, "invalid_power_definition"
    if entry.get("unit") != "W":
        return None, "invalid_unit"
    state = entry.get("verification_state", "unverified")
    if state not in VALID_VERIFICATION_STATES:
        return None, "invalid_power_definition"
    value = entry.get("value")
    if value is None:
        if state != "unknown":
            return None, "invalid_power_definition"
    else:
        if state == "unknown" or not _is_positive_number(value):
            return None, "invalid_power_definition"
    source_id = entry.get("source_id")
    if not _is_nonempty_str(source_id):
        return None, "invalid_power_definition"
    conditions = _string_list(entry.get("conditions"))
    if conditions is None:
        return None, "invalid_power_definition"
    return {
        "definition_type": def_type,
        "value": float(value) if isinstance(value, float) else value,
        "unit": "W",
        "conditions": conditions,
        "verification_state": state,
        "source_id": source_id.strip(),
    }, None


def _validate_feature_claim_for_topology(
    claim: Any,
    topology: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(claim, dict):
        return None, "invalid_feature_claim"
    feature_id = claim.get("feature_id")
    if not _is_nonempty_str(feature_id):
        return None, "invalid_feature_claim"
    feature_id = feature_id.strip()

    state = claim.get("verification_state", "unverified")
    if state not in VALID_VERIFICATION_STATES:
        return None, "invalid_feature_claim"
    supported = claim.get("supported")
    if supported is None:
        if state != "unknown":
            return None, "invalid_feature_claim"
    elif not isinstance(supported, bool) or state == "unknown":
        return None, "invalid_feature_claim"

    scope = claim.get("scope")
    if scope not in VALID_FEATURE_SCOPES:
        return None, "invalid_feature_claim"
    source_id = claim.get("source_id")
    if not _is_nonempty_str(source_id):
        return None, "invalid_feature_claim"
    conditions = _string_list(claim.get("conditions"))
    if conditions is None:
        return None, "invalid_feature_claim"

    # Reject SMT-disabled runtime/firmware condition disguised as product feature spec.
    if feature_id == "topology.smt" and supported is False:
        if any(any(m in cond.lower() for m in SMT_DISABLED_MARKERS) for cond in conditions):
            return None, "observation_not_accepted_as_product_spec"

    clusters = topology["core_clusters"]
    cluster_by_id = {c["cluster_id"]: c for c in clusters}
    cluster_core_types = {c["core_type"] for c in clusters}

    target_core_types = _string_list(claim.get("target_core_types"))
    target_cluster_ids = _string_list(claim.get("target_cluster_ids"))
    if target_core_types is None or target_cluster_ids is None:
        return None, "invalid_feature_claim"

    if scope == "package":
        if not target_core_types:
            target_core_types = sorted(cluster_core_types)
        targeted_clusters = list(clusters)
    elif scope == "core_type":
        if not target_core_types or not set(target_core_types) <= VALID_CORE_TYPES:
            return None, "invalid_feature_claim"
        if not set(target_core_types) <= cluster_core_types:
            return None, "invalid_feature_claim"
        targeted_clusters = [c for c in clusters if c["core_type"] in target_core_types]
    else:  # scope == "cluster"
        if not target_cluster_ids or not set(target_cluster_ids) <= set(cluster_by_id):
            return None, "invalid_feature_claim"
        targeted_clusters = [cluster_by_id[cid] for cid in target_cluster_ids]
        if not target_core_types:
            target_core_types = sorted({c["core_type"] for c in targeted_clusters})

    # Mixed topology flattening check: cannot claim a feature as supported across
    # mixed/multiple clusters if any targeted cluster explicitly marks it unsupported
    # (or for topology.smt, has smt_capable=False).
    if supported is True:
        conflicting = []
        for cluster in targeted_clusters:
            if feature_id in cluster["unsupported_features"]:
                conflicting.append(cluster["cluster_id"])
            elif feature_id == "topology.smt" and cluster["smt_capable"] is False:
                conflicting.append(cluster["cluster_id"])
        if conflicting:
            if topology["is_hybrid"] or len(targeted_clusters) > 1:
                return None, "mixed_topology_flatten_refused"
            return None, "invalid_feature_claim"

    return {
        "feature_id": feature_id,
        "supported": supported,
        "scope": scope,
        "target_core_types": target_core_types,
        "target_cluster_ids": target_cluster_ids,
        "conditions": conditions,
        "verification_state": state,
        "source_id": source_id.strip(),
    }, None


@dataclass
class CpuCatalogStore:
    """In-memory reference store for UAD CPU Catalog v1 records."""

    cpus: dict[str, dict[str, Any]] = field(default_factory=dict)

    def register_cpu(self, operation: dict[str, Any]) -> dict[str, Any]:
        manufacturer_id = str(operation.get("manufacturer_id") or "").strip()
        family_id = str(operation.get("family_id") or "").strip()
        model_slug = str(operation.get("model_slug") or "").strip().lower()
        effective_name = str(operation.get("effective_name") or "").strip()
        registered_at = operation.get("registered_at")
        if (
            not manufacturer_id
            or not family_id
            or not model_slug
            or not effective_name
            or not _is_iso_utc(registered_at)
        ):
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}

        model_id = operation.get("model_id")
        if model_id is not None and not _is_nonempty_str(model_id):
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}

        # Evidence (mandatory; reject observation-derived specs)
        evidence = operation.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            return {"disposition": "refused", "reason": "missing_evidence"}
        validated_evidence: list[dict[str, Any]] = []
        for item in evidence:
            if not isinstance(item, dict) or not _is_nonempty_str(item.get("source_id")):
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            if not _is_iso_utc(item.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            source_type = str(item.get("source_type") or "catalog_entry").strip()
            if not source_type:
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            validated_evidence.append({
                "source_id": item["source_id"].strip(),
                "source_type": source_type,
                "recorded_at": item["recorded_at"],
            })

        # Licensing (explicit state preserved; must conform to closed vocabulary)
        licensing_in = operation.get("licensing")
        if not isinstance(licensing_in, dict):
            return {"disposition": "refused", "reason": "invalid_licensing_shape"}
        license_state = licensing_in.get("license_state")
        rights_cleared = licensing_in.get("rights_cleared")
        rights_basis = licensing_in.get("rights_basis")
        if (
            license_state not in ALL_LICENSE_STATES
            or not isinstance(rights_cleared, bool)
            or not _is_nonempty_str(rights_basis)
        ):
            return {"disposition": "refused", "reason": "invalid_licensing_shape"}
        if license_state in REJECTED_LICENSE_STATES and rights_cleared:
            return {"disposition": "refused", "reason": "invalid_licensing_shape"}
        if license_state in APPROVED_LICENSE_STATES and not rights_cleared:
            return {"disposition": "refused", "reason": "invalid_licensing_shape"}
        licensing = {
            "license_state": license_state,
            "rights_cleared": rights_cleared,
            "rights_basis": rights_basis.strip(),
            "source_bytes_published": False,
        }

        # Architecture
        arch_in = operation.get("architecture")
        if not isinstance(arch_in, dict) or arch_in.get("isa") not in VALID_ISAS:
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}
        microarch = arch_in.get("microarchitecture")
        if microarch is not None and not _is_nonempty_str(microarch):
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}
        bit_width = arch_in.get("bit_width", 64)
        if bit_width not in VALID_BIT_WIDTHS or isinstance(bit_width, bool):
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}
        endianness = arch_in.get("endianness", "little")
        if endianness not in VALID_ENDIANNESS:
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}
        arch_state = arch_in.get("verification_state", "unverified")
        if arch_state not in VALID_VERIFICATION_STATES:
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}
        architecture = {
            "isa": arch_in["isa"],
            "microarchitecture": microarch.strip() if isinstance(microarch, str) else None,
            "bit_width": bit_width,
            "endianness": endianness,
            "verification_state": arch_state,
        }

        # Optional stepping
        stepping_in = operation.get("stepping")
        if stepping_in is None:
            stepping = {
                "stepping_status": "unresolved",
                "label": None,
                "stage": "unresolved",
                "cpuid_signature": None,
                "conditions": [],
                "verification_state": "unknown",
            }
            stepping_key = "unresolved"
            stage_key = "unresolved"
        elif isinstance(stepping_in, dict):
            label = stepping_in.get("label")
            stage = stepping_in.get("stage", "unknown")
            cpuid_sig = stepping_in.get("cpuid_signature")
            step_state = stepping_in.get("verification_state", "unverified")
            step_conds = _string_list(stepping_in.get("conditions"))
            if (
                not _is_nonempty_str(label)
                or stage not in VALID_STEPPING_STAGES
                or step_state not in VALID_VERIFICATION_STATES
                or step_conds is None
            ):
                return {"disposition": "refused", "reason": "invalid_cpu_shape"}
            if cpuid_sig is not None and not _is_nonempty_str(cpuid_sig):
                return {"disposition": "refused", "reason": "invalid_cpu_shape"}
            stepping = {
                "stepping_status": "evidenced",
                "label": label.strip(),
                "stage": stage,
                "cpuid_signature": cpuid_sig.strip() if isinstance(cpuid_sig, str) else None,
                "conditions": step_conds,
                "verification_state": step_state,
            }
            stepping_key = label.strip().lower()
            stage_key = stage
        else:
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}

        cpu_id = _cpu_id(manufacturer_id, family_id, model_slug, stepping_key, stage_key)
        if cpu_id in self.cpus:
            return {"disposition": "refused", "reason": "duplicate_cpu"}

        # Topology & P/E core clusters
        topo_in = operation.get("topology")
        if not isinstance(topo_in, dict):
            return {"disposition": "refused", "reason": "invalid_topology_shape"}
        if topo_in.get("flatten_topology") is True:
            return {"disposition": "refused", "reason": "mixed_topology_flatten_refused"}

        clusters_in = topo_in.get("core_clusters")
        if not isinstance(clusters_in, list) or not clusters_in:
            return {"disposition": "refused", "reason": "invalid_topology_shape"}

        validated_clusters: list[dict[str, Any]] = []
        seen_cluster_ids: set[str] = set()
        sum_cores = 0
        sum_threads = 0

        for cluster in clusters_in:
            if not isinstance(cluster, dict):
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            cid = cluster.get("cluster_id")
            core_type = cluster.get("core_type")
            core_count = cluster.get("core_count")
            tpc = cluster.get("threads_per_core")
            smt_cap = cluster.get("smt_capable")
            if (
                not _is_nonempty_str(cid)
                or cid.strip() in seen_cluster_ids
                or core_type not in VALID_CORE_TYPES
                or not _is_strict_int(core_count)
                or core_count < 1
                or not _is_strict_int(tpc)
                or tpc < 1
            ):
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            if smt_cap is not None and not isinstance(smt_cap, bool):
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            if tpc > 1 and smt_cap is False:
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            if tpc == 1 and smt_cap is True:
                return {"disposition": "refused", "reason": "invalid_topology_shape"}

            base_freq, err = _validate_frequency(cluster.get("base_frequency"))
            if err:
                return {"disposition": "refused", "reason": err}
            max_freq, err = _validate_frequency(cluster.get("max_frequency"))
            if err:
                return {"disposition": "refused", "reason": err}
            if (
                base_freq is not None
                and max_freq is not None
                and base_freq["value"] is not None
                and max_freq["value"] is not None
                and max_freq["value"] < base_freq["value"]
            ):
                return {"disposition": "refused", "reason": "invalid_topology_shape"}

            cache_l2, err = _validate_cache_obj(cluster.get("cache_l2"), default_scope="per_cluster")
            if err:
                return {"disposition": "refused", "reason": err}

            supp_feats = _string_list(cluster.get("supported_features"))
            unsupp_feats = _string_list(cluster.get("unsupported_features"))
            conds = _string_list(cluster.get("conditions"))
            if supp_feats is None or unsupp_feats is None or conds is None:
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            if set(supp_feats) & set(unsupp_feats):
                return {"disposition": "refused", "reason": "invalid_topology_shape"}

            seen_cluster_ids.add(cid.strip())
            sum_cores += core_count
            sum_threads += core_count * tpc
            validated_clusters.append({
                "cluster_id": cid.strip(),
                "core_type": core_type,
                "core_count": core_count,
                "threads_per_core": tpc,
                "smt_capable": smt_cap,
                "base_frequency": base_freq,
                "max_frequency": max_freq,
                "cache_l2": cache_l2,
                "supported_features": supp_feats,
                "unsupported_features": unsupp_feats,
                "conditions": conds,
            })

        distinct_core_types = {c["core_type"] for c in validated_clusters}
        # A single cluster labeled performance or efficiency alone is still homogeneous
        # unless multiple distinct core types exist.
        is_hybrid = len(distinct_core_types) > 1
        expected_topo_type = "hybrid" if is_hybrid else "homogeneous"
        declared_topo_type = topo_in.get("topology_type")
        if declared_topo_type is not None:
            if declared_topo_type not in {"homogeneous", "hybrid"}:
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            if is_hybrid and declared_topo_type == "homogeneous":
                return {"disposition": "refused", "reason": "mixed_topology_flatten_refused"}
            if not is_hybrid and declared_topo_type == "hybrid":
                return {"disposition": "refused", "reason": "invalid_topology_shape"}

        total_cores, err = _validate_count_spec(topo_in.get("total_cores"), sum_cores)
        if err:
            return {"disposition": "refused", "reason": err}
        total_threads, err = _validate_count_spec(topo_in.get("total_threads"), sum_threads)
        if err:
            return {"disposition": "refused", "reason": err}

        any_smt_true = any(c["smt_capable"] is True for c in validated_clusters)
        all_smt_false = all(c["smt_capable"] is False for c in validated_clusters)
        smt_supported = topo_in.get("smt_supported")
        if smt_supported is not None:
            if not isinstance(smt_supported, bool):
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            if any_smt_true and smt_supported is False:
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
            if all_smt_false and smt_supported is True:
                return {"disposition": "refused", "reason": "invalid_topology_shape"}
        else:
            if any_smt_true:
                smt_supported = True
            elif all_smt_false:
                smt_supported = False
            else:
                smt_supported = None

        cache_l3, err = _validate_cache_obj(topo_in.get("cache_l3"), default_scope="shared_package")
        if err:
            return {"disposition": "refused", "reason": err}

        topology = {
            "topology_type": expected_topo_type,
            "is_hybrid": is_hybrid,
            "total_cores": total_cores,
            "total_threads": total_threads,
            "smt_supported": smt_supported,
            "core_clusters": validated_clusters,
            "cache_l3": cache_l3,
        }

        # Power definitions
        power_in = operation.get("power_definitions", [])
        if not isinstance(power_in, list):
            return {"disposition": "refused", "reason": "invalid_power_definition"}
        validated_power: list[dict[str, Any]] = []
        for entry in power_in:
            validated_entry, err = _validate_power_entry(entry)
            if err:
                return {"disposition": "refused", "reason": err}
            validated_power.append(validated_entry)

        # Cache specs (optional additional explicit cache entries)
        cache_specs_in = operation.get("cache_specs", [])
        if not isinstance(cache_specs_in, list):
            return {"disposition": "refused", "reason": "invalid_spec_claim"}
        validated_caches: list[dict[str, Any]] = []
        for entry in cache_specs_in:
            if not isinstance(entry, dict) or entry.get("level") not in VALID_CACHE_LEVELS:
                return {"disposition": "refused", "reason": "invalid_spec_claim"}
            cache_obj, err = _validate_cache_obj(entry)
            if err:
                return {"disposition": "refused", "reason": err}
            conds = _string_list(entry.get("conditions"))
            if conds is None:
                return {"disposition": "refused", "reason": "invalid_spec_claim"}
            validated_caches.append({
                "level": entry["level"],
                **cache_obj,
                "conditions": conds,
            })

        # Feature claims (validated against topology; prevents mixed-topology flattening)
        features_in = operation.get("feature_claims", [])
        if not isinstance(features_in, list):
            return {"disposition": "refused", "reason": "invalid_feature_claim"}
        validated_features: list[dict[str, Any]] = []
        for claim in features_in:
            validated_claim, err = _validate_feature_claim_for_topology(claim, topology)
            if err:
                return {"disposition": "refused", "reason": err}
            validated_features.append(validated_claim)

        record = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "canonical_class_id": CANONICAL_CLASS_ID,
            "cpu": {
                "cpu_id": cpu_id,
                "manufacturer_id": manufacturer_id,
                "family_id": family_id,
                "model_slug": model_slug,
                "effective_name": effective_name,
                "model_id": model_id.strip() if isinstance(model_id, str) else None,
                "registered_at": registered_at,
                "architecture": architecture,
                "stepping": stepping,
                "topology": topology,
                "feature_claims": validated_features,
                "power_definitions": validated_power,
                "cache_specs": validated_caches,
                "evidence": validated_evidence,
                "licensing": licensing,
                "published": False,
                "published_as_production": False,
                "curation": None,
            },
        }
        self.cpus[cpu_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def add_power_definition(self, operation: dict[str, Any]) -> dict[str, Any]:
        cpu_id = str(operation.get("cpu_id") or "")
        record = self.cpus.get(cpu_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_cpu"}
        validated_entry, err = _validate_power_entry(operation.get("power_definition"))
        if err:
            return {"disposition": "refused", "reason": err}
        record["cpu"]["power_definitions"].append(validated_entry)
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def add_feature_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        cpu_id = str(operation.get("cpu_id") or "")
        record = self.cpus.get(cpu_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_cpu"}
        validated_claim, err = _validate_feature_claim_for_topology(
            operation.get("feature_claim"),
            record["cpu"]["topology"],
        )
        if err:
            return {"disposition": "refused", "reason": err}
        record["cpu"]["feature_claims"].append(validated_claim)
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def publish_cpu(self, operation: dict[str, Any]) -> dict[str, Any]:
        cpu_id = str(operation.get("cpu_id") or "")
        record = self.cpus.get(cpu_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_cpu"}

        licensing = record["cpu"]["licensing"]
        if (
            licensing["rights_cleared"] is not True
            or licensing["license_state"] not in APPROVED_LICENSE_STATES
        ):
            return {"disposition": "refused", "reason": "unapproved_license_state"}

        publication_scope = operation.get("publication_scope", "production")
        if publication_scope not in VALID_PUBLICATION_SCOPES:
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}

        stepping_stage = record["cpu"]["stepping"]["stage"]
        if stepping_stage == "preproduction" and publication_scope == "production":
            return {"disposition": "refused", "reason": "preproduction_stepping_not_production"}

        curator_source = str(operation.get("curated_by") or "").strip()
        status = operation.get("curation_status")
        curated_at = operation.get("curated_at")
        if (
            not curator_source
            or status not in VALID_CURATION_STATUSES
            or not _is_iso_utc(curated_at)
        ):
            return {"disposition": "refused", "reason": "curation_required"}

        record["cpu"]["published"] = True
        record["cpu"]["published_as_production"] = publication_scope == "production"
        record["cpu"]["curation"] = {
            "curated_by": curator_source,
            "curation_status": status,
            "publication_scope": publication_scope,
            "curated_at": curated_at,
        }
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return {"disposition": "refused", "reason": "invalid_cpu_shape"}

        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}

        if _has_unapproved_source_bytes(operation):
            return {"disposition": "refused", "reason": "unapproved_source_bytes_refused"}

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_unit_or_tenant_identifier",
                "forbidden_fields": forbidden,
            }

        if _has_observation_spec_origin(operation):
            return {
                "disposition": "refused",
                "reason": "observation_not_accepted_as_product_spec",
            }

        op_type = operation.get("operation", "register_cpu")
        if op_type == "register_cpu":
            return self.register_cpu(operation)
        if op_type == "publish_cpu":
            return self.publish_cpu(operation)
        if op_type == "add_power_definition":
            return self.add_power_definition(operation)
        if op_type == "add_feature_claim":
            return self.add_feature_claim(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
