"""Offline container inventory correlation adapter (Python 3.12+ stdlib only).

Implements ``UAD-E11-WP27-T01`` (#850, parent ``UAD-E11-WP27`` #830):
- Distinguishes container namespace context, OCI image metadata, and bounded
  host context using approved read-only sources and minimized identifiers.
- Retains every observed provider alongside explicit ``denied`` (``EACCES`` /
  ``EPERM``) and ``unavailable`` (``ENOENT`` / absent socket) states,
  ``elevated_attempted=False``, and ``unresolved_inputs`` records.
- Preserves raw payload lineage (``raw_payload_sha256`` and sanitized raw
  provider records), suppresses raw container/sandbox/host/path identifiers
  from ``normalized_value`` and shared catalogs, emits
  ``schemas/observations/v1.json`` envelopes in ``user_data``, and enforces
  passive Phase 1 fail-closed boundaries (ADR 0002).

100% offline: zero network calls, zero subprocesses, zero live socket/daemon I/O.
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

_POLICY_PATH = Path(__file__).resolve().with_name("e11_wp27_container_policy.py")


def _load_policy_module() -> Any:
    mod_name = "e11_wp27_container_policy"
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(_POLICY_PATH):
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, _POLICY_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load policy module at {_POLICY_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


POLICY = _load_policy_module()

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

_ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "case_id",
        "description",
        "tags",
        "schema_version",
        "source_id",
        "device_id",
        "tenant_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "scope_profile",
        "elevated",
        "claim_host_wide_coverage",
        "providers",
        "expected",
    }
)


class ContainerInventoryContractError(ValueError):
    """Raised when a container inventory contract invariant fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


class ContainerCatalogBoundaryError(ContainerInventoryContractError):
    """Raised when unit-specific, host-identifying, or secret fields attempt catalog admission."""

    def __init__(self, message: str) -> None:
        super().__init__("catalog_boundary_violation", message)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_prefixed(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def _is_valid_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    if not _UUID_RE.fullmatch(lowered):
        return False
    try:
        uuid.UUID(lowered)
    except ValueError:
        return False
    return True


def _scan_forbidden_keys(obj: Any, path: str = "$") -> tuple[list[str], list[str]]:
    """Return (passive_violation_paths, secret_paths) without echoing secret values."""
    passive_hits: list[str] = []
    secret_hits: list[str] = []
    if isinstance(obj, Mapping):
        for raw_key, val in obj.items():
            key = str(raw_key)
            key_lower = key.strip().lower()
            child_path = f"{path}.{key}"
            if key_lower in POLICY.PASSIVE_VIOLATION_KEYS:
                passive_hits.append(child_path)
            if key_lower in POLICY.SECRET_KEYS:
                secret_hits.append(child_path)
            sub_p, sub_s = _scan_forbidden_keys(val, child_path)
            passive_hits.extend(sub_p)
            secret_hits.extend(sub_s)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            sub_p, sub_s = _scan_forbidden_keys(item, f"{path}[{idx}]")
            passive_hits.extend(sub_p)
            secret_hits.extend(sub_s)
    elif isinstance(obj, str):
        for rx in _SECRET_VALUE_PATTERNS:
            if rx.search(obj):
                secret_hits.append(path)
                break
    return passive_hits, secret_hits


def _reject_result(
    *,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "contract_id": POLICY.CONTRACT_ID,
        "status": "rejected",
        "counts_as_pass": False,
        "errors": [{"code": code, "message": message, "details": details or {}}],
        "observation": None,
        "raw_lineage": None,
        "provider_states": [],
        "unresolved_inputs": [],
        "namespace_records": [],
        "image_records": [],
        "host_context": None,
        "catalog_projection": {
            "hardware_catalog": {
                "target_schema": "hardware_catalog",
                "admissible": False,
                "denial_reasons": [code],
                "entries": [],
            },
            "software_catalog": {
                "target_schema": "software_catalog",
                "admissible": False,
                "denial_reasons": [code],
                "entries": [],
            },
        },
        "passive_boundary": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "elevated_attempted": False,
            "privilege_changed": False,
            "zero_container_control_commands": True,
        },
        "evidence_boundary": {
            "tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "platform_matrix_status": "not-yet-verified",
            "operational_approval_granted": False,
        },
    }


def _sanitize_oci_labels(raw_labels: Any) -> dict[str, str]:
    if not isinstance(raw_labels, Mapping):
        return {}
    clean: dict[str, str] = {}
    for k, v in raw_labels.items():
        ks = str(k).strip()
        if ks in POLICY.ALLOWED_OCI_LABEL_KEYS and isinstance(v, str) and v.strip():
            clean[ks] = v.strip()
    return clean


def _sanitize_namespace_isolation(raw_ns: Any) -> dict[str, bool | None]:
    ns_keys = ("pid", "mnt", "net", "uts", "ipc", "user", "cgroup")
    if not isinstance(raw_ns, Mapping):
        return {f"{k}_ns_isolated": None for k in ns_keys}
    out: dict[str, bool | None] = {}
    for k in ns_keys:
        val = raw_ns.get(k)
        out[f"{k}_ns_isolated"] = val if isinstance(val, bool) else None
    return out


def _sanitize_mapping(
    raw: Mapping[str, Any],
    spec: Any,
    *,
    path_prefix: str,
    suppressed_fields: list[str],
    dropped_fields: list[str],
) -> tuple[dict[str, Any], list[str]]:
    """Filter mapping to allowlisted fields, suppressing unit/host identifiers."""
    clean: dict[str, Any] = {}
    missing_fields: list[str] = []
    for raw_key, value in raw.items():
        key = str(raw_key)
        key_lower = key.strip().lower()
        if key_lower in POLICY.SUPPRESSED_UNIT_KEYS or key in spec.suppressed_fields:
            suppressed_fields.append(f"{path_prefix}.{key}")
            if key_lower in ("container_id", "raw_container_id") and isinstance(value, str):
                clean["minimized_container_ref"] = POLICY.minimize_identifier(value, prefix="cid")
            elif key_lower in ("sandbox_id", "pod_uid") and isinstance(value, str):
                clean["minimized_sandbox_ref"] = POLICY.minimize_identifier(value, prefix="sbid")
            continue
        if key not in spec.allowed_fields:
            dropped_fields.append(f"{path_prefix}.{key}")
            continue
        if key == "oci_labels":
            clean[key] = _sanitize_oci_labels(value)
        elif key == "namespace_isolation":
            clean[key] = _sanitize_namespace_isolation(value)
        elif value is None:
            clean[key] = None
            missing_fields.append(key)
        else:
            clean[key] = copy.deepcopy(value)
    return clean, missing_fields


def _build_raw_record_stub(raw: Mapping[str, Any], spec: Any) -> dict[str, Any]:
    """Build sanitized raw lineage copy preserving structure while redacting unit IDs."""
    stub: dict[str, Any] = {}
    for raw_key, value in raw.items():
        key = str(raw_key)
        key_lower = key.strip().lower()
        if key_lower in POLICY.SUPPRESSED_UNIT_KEYS or key in spec.suppressed_fields:
            stub[key] = "[SUPPRESSED_UNIT_ID]"
        else:
            stub[key] = copy.deepcopy(value)
    return stub


def _normalize_container_entry(
    clean: Mapping[str, Any],
    *,
    provider: str,
    target: str,
    profile_spec: Mapping[str, Any],
) -> dict[str, Any] | None:
    min_cid = clean.get("minimized_container_ref")
    digest = clean.get("image_digest")
    if not isinstance(min_cid, str) or not min_cid:
        return None
    if digest is not None and (not isinstance(digest, str) or not digest.startswith("sha256:")):
        return None
    return {
        "minimized_container_ref": min_cid,
        "minimized_sandbox_ref": clean.get("minimized_sandbox_ref"),
        "runtime_namespace": clean.get("runtime_namespace") or "default",
        "k8s_namespace": clean.get("k8s_namespace"),
        "state": clean.get("state"),
        "image_ref": clean.get("image_ref"),
        "image_digest": digest,
        "namespace_isolation": clean.get("namespace_isolation") or _sanitize_namespace_isolation(None),
        "cgroup_scope": clean.get("cgroup_scope"),
        "rootless": clean.get("rootless") if isinstance(clean.get("rootless"), bool) else None,
        "coverage_scope": profile_spec["coverage_scope"],
        "host_wide_coverage_claimed": False,
        "observed_providers": [f"{provider}:{target}"],
    }


def _normalize_image_entry(
    clean: Mapping[str, Any],
    *,
    provider: str,
    target: str,
    host_arch: str | None,
) -> dict[str, Any] | None:
    digest = clean.get("image_digest")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        return None
    raw_arch = clean.get("image_arch")
    arch_info = POLICY.normalize_container_arch(raw_arch, host_arch=host_arch)
    layer_count = clean.get("layer_count")
    if layer_count is not None and (not isinstance(layer_count, int) or isinstance(layer_count, bool) or layer_count < 0):
        return None
    return {
        "image_digest": digest,
        "image_ref": clean.get("image_ref"),
        "oci_media_type": clean.get("oci_media_type"),
        "image_os": clean.get("image_os"),
        "raw_architecture": raw_arch,
        "canonical_architecture": arch_info["canonical_id"],
        "bits": arch_info["bits"],
        "abi_mode": arch_info["abi_mode"],
        "image_variant": clean.get("image_variant"),
        "layer_count": layer_count,
        "oci_labels": clean.get("oci_labels") if isinstance(clean.get("oci_labels"), dict) else {},
        "observed_providers": [f"{provider}:{target}"],
    }


def _ingest_provider_entry(
    entry: Mapping[str, Any],
    *,
    idx: int,
    profile_spec: Mapping[str, Any],
    host_arch_hint: str | None,
    suppressed_fields: list[str],
    dropped_fields: list[str],
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Process one provider entry into (state, raw_stub, containers, images, unresolved)."""
    provider = str(entry.get("provider", "")).strip()
    target = str(entry.get("target", "")).strip()
    reply = entry.get("reply")
    classification, spec = POLICY.classify_provider_target(provider, target)
    path_prefix = f"$.providers[{idx}]({provider}:{target})"

    if classification != "approved" or spec is None:
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "unsupported",
            "provider_status": "unsupported",
            "capability_state": "unsupported",
            "counts_as_pass": False,
            "elevated_attempted": False,
            "error_code": classification,
            "missing_fields": [],
            "observed_fields": {},
        }
        unresolved = [
            {
                "provider": provider,
                "target": target,
                "state": "unsupported",
                "reason": classification,
                "elevated_attempted": False,
            }
        ]
        return state, {"provider": provider, "target": target, "status": "unsupported"}, [], [], unresolved

    if not isinstance(reply, Mapping) or not isinstance(reply.get("status"), str):
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "counts_as_pass": False,
            "elevated_attempted": False,
            "error_code": "malformed_provider_reply",
            "missing_fields": [],
            "observed_fields": {},
        }
        unresolved = [
            {
                "provider": provider,
                "target": target,
                "state": "malformed",
                "reason": "malformed_provider_reply",
                "elevated_attempted": False,
            }
        ]
        return state, {"provider": provider, "target": target, "status": "malformed"}, [], [], unresolved

    reply_status = reply["status"].strip().lower()
    if reply_status in ("denied", "unavailable"):
        error_code = str(reply.get("error_code") or reply_status)
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": reply_status,
            "capability_state": "unknown",
            "counts_as_pass": False,
            "elevated_attempted": False,
            "error_code": error_code,
            "missing_fields": [],
            "observed_fields": {},
        }
        unresolved = [
            {
                "provider": provider,
                "target": target,
                "state": reply_status,
                "reason": error_code,
                "elevated_attempted": False,
            }
        ]
        raw_stub = {
            "provider": provider,
            "target": target,
            "status": reply_status,
            "error_code": error_code,
        }
        return state, raw_stub, [], [], unresolved

    if reply_status != "ok":
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "counts_as_pass": False,
            "elevated_attempted": False,
            "error_code": f"unexpected_reply_status:{reply_status}",
            "missing_fields": [],
            "observed_fields": {},
        }
        unresolved = [
            {
                "provider": provider,
                "target": target,
                "state": "malformed",
                "reason": f"unexpected_reply_status:{reply_status}",
                "elevated_attempted": False,
            }
        ]
        return state, {"provider": provider, "target": target, "status": "malformed"}, [], [], unresolved

    if spec.category == "namespace":
        raw_items = reply.get("containers")
        if not isinstance(raw_items, list):
            return _malformed_provider_result(provider, target, spec.category, "non_list_containers_payload")
        if not raw_items:
            state = _ok_empty_state(provider, target, spec.category)
            return state, {"provider": provider, "target": target, "status": "ok", "count": 0}, [], [], []
        containers: list[dict[str, Any]] = []
        raw_stubs: list[dict[str, Any]] = []
        all_missing: list[str] = []
        for item_idx, item in enumerate(raw_items):
            if not isinstance(item, Mapping):
                return _malformed_provider_result(provider, target, spec.category, "non_mapping_container_item")
            clean, missing = _sanitize_mapping(
                item,
                spec,
                path_prefix=f"{path_prefix}.containers[{item_idx}]",
                suppressed_fields=suppressed_fields,
                dropped_fields=dropped_fields,
            )
            norm = _normalize_container_entry(
                clean, provider=provider, target=target, profile_spec=profile_spec
            )
            if norm is None:
                return _malformed_provider_result(provider, target, spec.category, "invalid_container_entry")
            containers.append(norm)
            raw_stubs.append(_build_raw_record_stub(item, spec))
            all_missing.extend(missing)
        p_status = "partial" if all_missing else "observed"
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": p_status,
            "capability_state": "observed",
            "counts_as_pass": True,
            "elevated_attempted": False,
            "error_code": None,
            "missing_fields": sorted(set(all_missing)),
            "observed_fields": {"container_count": len(containers)},
        }
        unresolved = (
            [
                {
                    "provider": provider,
                    "target": target,
                    "state": "partial",
                    "reason": f"missing_fields:{','.join(sorted(set(all_missing)))}",
                    "elevated_attempted": False,
                }
            ]
            if all_missing
            else []
        )
        return state, {"provider": provider, "target": target, "status": "ok", "containers": raw_stubs}, containers, [], unresolved

    if spec.category == "image":
        raw_items = reply.get("images")
        if not isinstance(raw_items, list):
            return _malformed_provider_result(provider, target, spec.category, "non_list_images_payload")
        if not raw_items:
            state = _ok_empty_state(provider, target, spec.category)
            return state, {"provider": provider, "target": target, "status": "ok", "count": 0}, [], [], []
        images: list[dict[str, Any]] = []
        raw_stubs = []
        all_missing = []
        for item_idx, item in enumerate(raw_items):
            if not isinstance(item, Mapping):
                return _malformed_provider_result(provider, target, spec.category, "non_mapping_image_item")
            clean, missing = _sanitize_mapping(
                item,
                spec,
                path_prefix=f"{path_prefix}.images[{item_idx}]",
                suppressed_fields=suppressed_fields,
                dropped_fields=dropped_fields,
            )
            norm_img = _normalize_image_entry(
                clean, provider=provider, target=target, host_arch=host_arch_hint
            )
            if norm_img is None:
                return _malformed_provider_result(provider, target, spec.category, "invalid_image_entry")
            images.append(norm_img)
            raw_stubs.append(_build_raw_record_stub(item, spec))
            all_missing.extend(missing)
        p_status = "partial" if all_missing else "observed"
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": p_status,
            "capability_state": "observed",
            "counts_as_pass": True,
            "elevated_attempted": False,
            "error_code": None,
            "missing_fields": sorted(set(all_missing)),
            "observed_fields": {"image_count": len(images)},
        }
        unresolved = (
            [
                {
                    "provider": provider,
                    "target": target,
                    "state": "partial",
                    "reason": f"missing_fields:{','.join(sorted(set(all_missing)))}",
                    "elevated_attempted": False,
                }
            ]
            if all_missing
            else []
        )
        return state, {"provider": provider, "target": target, "status": "ok", "images": raw_stubs}, [], images, unresolved

    # category == "host_context"
    data = reply.get("data")
    if not isinstance(data, Mapping):
        return _malformed_provider_result(provider, target, spec.category, "non_mapping_host_context_data")
    clean, missing = _sanitize_mapping(
        data,
        spec,
        path_prefix=f"{path_prefix}.data",
        suppressed_fields=suppressed_fields,
        dropped_fields=dropped_fields,
    )
    if clean.get("host_visibility") == "opaque_isolated":
        # Inside an opaque isolated container, absent kernel/host fields are expected, not errors.
        pass
    p_status = "partial" if missing else "observed"
    state = {
        "provider": provider,
        "target": target,
        "provider_category": spec.category,
        "provider_status": p_status,
        "capability_state": "observed",
        "counts_as_pass": True,
        "elevated_attempted": False,
        "error_code": None,
        "missing_fields": sorted(set(missing)),
        "observed_fields": clean,
    }
    unresolved = (
        [
            {
                "provider": provider,
                "target": target,
                "state": "partial",
                "reason": f"missing_fields:{','.join(sorted(set(missing)))}",
                "elevated_attempted": False,
            }
        ]
        if missing
        else []
    )
    raw_stub = {"provider": provider, "target": target, "status": "ok", "data": _build_raw_record_stub(data, spec)}
    return state, raw_stub, [], [], unresolved


def _malformed_provider_result(
    provider: str,
    target: str,
    category: str,
    error_code: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    state = {
        "provider": provider,
        "target": target,
        "provider_category": category,
        "provider_status": "malformed",
        "capability_state": "unknown",
        "counts_as_pass": False,
        "elevated_attempted": False,
        "error_code": error_code,
        "missing_fields": [],
        "observed_fields": {},
    }
    unresolved = [
        {
            "provider": provider,
            "target": target,
            "state": "malformed",
            "reason": error_code,
            "elevated_attempted": False,
        }
    ]
    return state, {"provider": provider, "target": target, "status": "malformed", "error_code": error_code}, [], [], unresolved


def _ok_empty_state(provider: str, target: str, category: str) -> dict[str, Any]:
    return {
        "provider": provider,
        "target": target,
        "provider_category": category,
        "provider_status": "observed_empty",
        "capability_state": "observed",
        "counts_as_pass": True,
        "elevated_attempted": False,
        "error_code": None,
        "missing_fields": [],
        "observed_fields": {},
    }


def _correlate_images_and_namespaces(
    namespace_records: list[dict[str, Any]],
    image_records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Correlate container namespace records and OCI image metadata without collapse."""
    # Deduplicate namespace records by (minimized_container_ref, runtime_namespace, k8s_namespace)
    ns_by_key: dict[tuple[str, str, str | None], dict[str, Any]] = {}
    ns_conflicts: list[dict[str, Any]] = []
    for rec in namespace_records:
        key = (rec["minimized_container_ref"], rec["runtime_namespace"], rec.get("k8s_namespace"))
        existing = ns_by_key.get(key)
        if existing is None:
            ns_by_key[key] = copy.deepcopy(rec)
        else:
            for p in rec["observed_providers"]:
                if p not in existing["observed_providers"]:
                    existing["observed_providers"].append(p)
            if (
                existing.get("image_digest")
                and rec.get("image_digest")
                and existing["image_digest"] != rec["image_digest"]
            ):
                ns_conflicts.append(
                    {
                        "code": "container_image_digest_conflict",
                        "minimized_container_ref": key[0],
                        "digests": sorted({existing["image_digest"], rec["image_digest"]}),
                    }
                )

    # Correlate images by (image_digest, canonical_architecture)
    img_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    img_conflicts: list[dict[str, Any]] = []
    for img in image_records:
        key = (img["image_digest"], img["canonical_architecture"])
        existing = img_by_key.get(key)
        if existing is None:
            entry = copy.deepcopy(img)
            entry["provider_count"] = len(entry["observed_providers"])
            entry["digest_conflict"] = False
            entry["referenced_by_containers"] = []
            img_by_key[key] = entry
        else:
            for p in img["observed_providers"]:
                if p not in existing["observed_providers"]:
                    existing["observed_providers"].append(p)
            existing["provider_count"] = len(existing["observed_providers"])
            for field in ("oci_media_type", "image_os", "image_variant", "layer_count", "image_ref"):
                if existing.get(field) is None and img.get(field) is not None:
                    existing[field] = img[field]
            if img.get("oci_labels"):
                existing["oci_labels"] = {**existing.get("oci_labels", {}), **img["oci_labels"]}

    # Link namespace references to image records and detect tag-vs-digest conflicts.
    tag_arch_to_digests: dict[tuple[str, str], set[str]] = {}
    for entry in img_by_key.values():
        if entry.get("image_ref"):
            tag_arch_to_digests.setdefault(
                (entry["image_ref"], entry["canonical_architecture"]), set()
            ).add(entry["image_digest"])

    for (ref, arch), digests in tag_arch_to_digests.items():
        if len(digests) > 1:
            img_conflicts.append(
                {
                    "code": "tag_digest_conflict",
                    "image_ref": ref,
                    "canonical_architecture": arch,
                    "digests": sorted(digests),
                }
            )
            for d in digests:
                if (d, arch) in img_by_key:
                    img_by_key[(d, arch)]["digest_conflict"] = True

    # Also cross-check namespace image_ref/image_digest against image_records.
    ref_to_image_entries: dict[str, list[dict[str, Any]]] = {}
    for entry in img_by_key.values():
        if entry.get("image_ref"):
            ref_to_image_entries.setdefault(entry["image_ref"], []).append(entry)

    for ns in ns_by_key.values():
        digest = ns.get("image_digest")
        ref = ns.get("image_ref")
        matched_entries = [e for (d, _arch), e in img_by_key.items() if digest and d == digest]
        if matched_entries:
            for e in matched_entries:
                if ns["minimized_container_ref"] not in e["referenced_by_containers"]:
                    e["referenced_by_containers"].append(ns["minimized_container_ref"])
                for p in ns["observed_providers"]:
                    if p not in e["observed_providers"]:
                        e["observed_providers"].append(p)
                e["provider_count"] = len(e["observed_providers"])
        elif ref and digest and ref in ref_to_image_entries:
            other_digests = {e["image_digest"] for e in ref_to_image_entries[ref]}
            if digest not in other_digests:
                img_conflicts.append(
                    {
                        "code": "image_digest_conflict",
                        "minimized_container_ref": ns["minimized_container_ref"],
                        "image_ref": ref,
                        "namespace_digest": digest,
                        "image_provider_digests": sorted(other_digests),
                    }
                )
                for e in ref_to_image_entries[ref]:
                    e["digest_conflict"] = True

    correlated_ns = sorted(
        ns_by_key.values(),
        key=lambda r: (r["runtime_namespace"], str(r.get("k8s_namespace") or ""), r["minimized_container_ref"]),
    )
    correlated_imgs = sorted(
        img_by_key.values(),
        key=lambda r: (r["image_digest"], r["canonical_architecture"]),
    )
    return correlated_ns, correlated_imgs, ns_conflicts + img_conflicts


def _validate_catalog_guard(fields: Mapping[str, Any] | None, *, target: str) -> None:
    if not fields:
        return
    for raw_k, raw_v in fields.items():
        kl = str(raw_k).strip().lower()
        if kl in POLICY.FORBIDDEN_CATALOG_UNIT_KEYS or kl in POLICY.SUPPRESSED_UNIT_KEYS:
            raise ContainerCatalogBoundaryError(
                f"Forbidden unit/host identifier '{raw_k}' cannot enter {target}"
            )
        if kl in POLICY.SECRET_KEYS:
            raise ContainerCatalogBoundaryError(
                f"Credential/secret key '{raw_k}' cannot enter {target}"
            )
        if isinstance(raw_v, str):
            for rx in _SECRET_VALUE_PATTERNS:
                if rx.search(raw_v):
                    raise ContainerCatalogBoundaryError(
                        f"Credential-like value at '{raw_k}' cannot enter {target}"
                    )


def project_hardware_catalog(
    host_context: Mapping[str, Any],
    *,
    denial_reasons: list[str] | None = None,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Enforce hardware_catalog non-admission for container-scoped observations."""
    _validate_catalog_guard(host_context, target="hardware_catalog")
    _validate_catalog_guard(extra_fields, target="hardware_catalog")
    reasons = ["container_scope_does_not_verify_physical_hardware"]
    if denial_reasons:
        for r in denial_reasons:
            if r not in reasons:
                reasons.append(r)
    return {
        "target_schema": "hardware_catalog",
        "admissible": False,
        "denial_reasons": reasons,
        "entries": [],
    }


def project_software_catalog(
    image_records: list[Mapping[str, Any]],
    *,
    snapshot_admissible: bool,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free, tenant-free OCI image metadata into ``software_catalog``."""
    _validate_catalog_guard(extra_fields, target="software_catalog")
    denial_reasons: list[str] = []
    entries: list[dict[str, Any]] = []
    if not snapshot_admissible:
        denial_reasons.append("snapshot_not_admissible")
        return {
            "target_schema": "software_catalog",
            "admissible": False,
            "denial_reasons": denial_reasons,
            "entries": [],
        }

    for img in image_records:
        if img.get("digest_conflict"):
            denial_reasons.append(f"digest_conflict:{img['image_digest']}")
            continue
        if img.get("canonical_architecture") in ("unsupported", "opaque"):
            denial_reasons.append(f"non_admissible_arch:{img['image_digest']}")
            continue
        entries.append(
            {
                "artifact_kind": "oci_container_image",
                "image_digest": img["image_digest"],
                "image_ref": img.get("image_ref"),
                "oci_media_type": img.get("oci_media_type"),
                "image_os": img.get("image_os"),
                "canonical_architecture": img["canonical_architecture"],
                "bits": img.get("bits"),
                "image_variant": img.get("image_variant"),
                "layer_count": img.get("layer_count"),
                "oci_labels": dict(img.get("oci_labels") or {}),
            }
        )

    return {
        "target_schema": "software_catalog",
        "admissible": len(denial_reasons) == 0,
        "denial_reasons": denial_reasons,
        "entries": entries,
    }


def assert_host_container_isolation(
    source_scope: str,
    target_claim: str,
) -> None:
    """Fail closed if container-scoped evidence attempts to claim host-wide verification."""
    if source_scope == "container_namespace" and target_claim == "host_wide":
        raise ContainerInventoryContractError(
            "host_container_parity_forbidden",
            "Container namespace inventory cannot claim host-wide OS or hardware verification",
        )


def correlate_container_inventory(payload: Any) -> dict[str, Any]:
    """Correlate a synthetic container inventory snapshot offline."""
    if not isinstance(payload, Mapping):
        return _reject_result(code="invalid_payload_type", message="Payload must be a mapping")

    passive_hits, secret_hits = _scan_forbidden_keys(payload)
    if secret_hits:
        return _reject_result(
            code="secret_present",
            message="Credential or secret material is prohibited in passive container discovery",
            details={"paths": secret_hits},
        )
    if passive_hits:
        return _reject_result(
            code="passive_discovery_violation",
            message="Compute, lifecycle mutation, exec, or escalation controls are prohibited",
            details={"paths": passive_hits},
        )

    unknown_top = set(payload) - _ALLOWED_TOP_LEVEL_KEYS
    if unknown_top:
        return _reject_result(
            code="unknown_top_level_keys",
            message=f"Unexpected top-level keys: {sorted(unknown_top)}",
        )

    if payload.get("elevated") is not False:
        return _reject_result(
            code="privilege_escalation_forbidden",
            message="Passive container discovery must run unprivileged (elevated=false)",
        )

    if payload.get("claim_host_wide_coverage") is True:
        return _reject_result(
            code="namespace_cannot_claim_host_wide",
            message="Container namespace discovery cannot claim host-wide coverage",
        )

    scope_profile_id = payload.get("scope_profile")
    profile_spec = POLICY.CONTAINER_SCOPE_PROFILES.get(str(scope_profile_id or ""))
    if profile_spec is None:
        return _reject_result(
            code="unsupported_scope_profile",
            message=f"Unsupported container scope_profile: {scope_profile_id!r}",
        )

    for uuid_field in ("source_id", "device_id", "observation_id"):
        if not _is_valid_uuid(payload.get(uuid_field)):
            return _reject_result(
                code="invalid_uuid",
                message=f"Invalid UUID for {uuid_field}",
                details={"field": uuid_field},
            )

    observed_dt = _parse_utc(payload.get("observed_at"))
    ingested_dt = _parse_utc(payload.get("ingested_at"))
    if observed_dt is None or ingested_dt is None or ingested_dt < observed_dt:
        return _reject_result(
            code="invalid_timestamps",
            message="observed_at and ingested_at must be UTC ISO-8601 with ingested_at >= observed_at",
        )

    raw_providers = payload.get("providers")
    if not isinstance(raw_providers, list) or not raw_providers:
        return _reject_result(
            code="invalid_providers",
            message="providers must be a non-empty list",
        )

    # First pass for host_arch hint from valid host_context entries (read-only).
    host_arch_hint: str | None = None
    for entry in raw_providers:
        if isinstance(entry, Mapping):
            rep = entry.get("reply")
            if isinstance(rep, Mapping) and isinstance(rep.get("data"), Mapping):
                raw_ha = rep["data"].get("host_arch")
                if isinstance(raw_ha, str) and raw_ha.strip():
                    norm_ha = POLICY.normalize_container_arch(raw_ha)["canonical_id"]
                    if norm_ha in ("x86_64", "arm64"):
                        host_arch_hint = norm_ha
                        break

    suppressed_fields: list[str] = []
    dropped_fields: list[str] = []
    provider_states: list[dict[str, Any]] = []
    raw_provider_stubs: list[dict[str, Any]] = []
    unresolved_inputs: list[dict[str, Any]] = []
    namespace_records: list[dict[str, Any]] = []
    image_records: list[dict[str, Any]] = []

    for idx, entry in enumerate(raw_providers):
        if not isinstance(entry, Mapping):
            return _reject_result(
                code="invalid_provider_entry",
                message=f"Provider entry at index {idx} must be a mapping",
            )
        st, stub, ns_list, img_list, unres = _ingest_provider_entry(
            entry,
            idx=idx,
            profile_spec=profile_spec,
            host_arch_hint=host_arch_hint,
            suppressed_fields=suppressed_fields,
            dropped_fields=dropped_fields,
        )
        provider_states.append(st)
        raw_provider_stubs.append(stub)
        namespace_records.extend(ns_list)
        image_records.extend(img_list)
        unresolved_inputs.extend(unres)

    # Aggregate bounded host context and detect host_arch conflicts.
    host_arch_values: dict[str, str] = {}
    host_obs_fields: dict[str, Any] = {}
    for st in provider_states:
        if st["provider_category"] == "host_context" and st["observed_fields"]:
            obs = st["observed_fields"]
            for k, v in obs.items():
                if v is not None and k not in host_obs_fields:
                    host_obs_fields[k] = v
            if obs.get("host_arch") is not None:
                norm_arch = POLICY.normalize_container_arch(obs["host_arch"])["canonical_id"]
                host_arch_values[f"{st['provider']}:{st['target']}"] = norm_arch

    host_arch_conflicts: list[dict[str, Any]] = []
    distinct_host_arches = {v for v in host_arch_values.values() if v not in ("unknown", "opaque")}
    if len(distinct_host_arches) > 1:
        host_arch_conflicts.append(
            {
                "code": "host_architecture_conflict",
                "reported": host_arch_values,
                "distinct_architectures": sorted(distinct_host_arches),
            }
        )

    correlated_ns, correlated_imgs, correlation_conflicts = _correlate_images_and_namespaces(
        namespace_records, image_records
    )

    observed_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] in ("observed", "observed_empty", "partial")
    ]
    denied_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "denied"
    ]
    unavailable_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "unavailable"
    ]
    unsupported_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "unsupported"
    ]
    malformed_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "malformed"
    ]

    host_visibility = host_obs_fields.get("host_visibility") or profile_spec["host_visibility_default"]
    if host_visibility not in POLICY.VALID_HOST_VISIBILITIES:
        host_visibility = "unknown"

    normalized_host_arch = (
        POLICY.normalize_container_arch(host_obs_fields.get("host_arch"))["canonical_id"]
        if host_obs_fields.get("host_arch") is not None
        else None
    )
    host_context = {
        "scope_profile": scope_profile_id,
        "platform_matrix_name": "Containers",
        "observation_vantage": host_obs_fields.get("observation_vantage") or profile_spec["observation_vantage"],
        "coverage_scope": profile_spec["coverage_scope"],
        "host_visibility": host_visibility,
        "host_os": host_obs_fields.get("host_os"),
        "host_arch": normalized_host_arch,
        "kernel_release": host_obs_fields.get("kernel_release"),
        "runtime_name": host_obs_fields.get("runtime_name"),
        "runtime_version": host_obs_fields.get("runtime_version"),
        "cgroup_driver": host_obs_fields.get("cgroup_driver"),
        "host_hardware_inferred": False,
        "host_wide_coverage_claimed": False,
        "observed_providers": observed_providers,
        "denied_providers": denied_providers,
        "unavailable_providers": unavailable_providers,
        "unsupported_providers": unsupported_providers,
        "malformed_providers": malformed_providers,
        "host_arch_conflicts": host_arch_conflicts,
    }

    # Determine status, quality state, and reasons.
    all_conflicts = host_arch_conflicts + correlation_conflicts
    quality_reasons: list[str] = []
    if denied_providers:
        quality_reasons.append("provider_access_denied")
    if unavailable_providers:
        quality_reasons.append("provider_unavailable")
    if any(st["provider_status"] == "partial" for st in provider_states):
        quality_reasons.append("partial_provider_fields")
    if any(st["provider_status"] == "observed_empty" for st in provider_states):
        quality_reasons.append("empty_container_or_image_provider_retained")
    if host_visibility == "opaque_isolated":
        quality_reasons.append("opaque_isolated_host_context")
    if all_conflicts:
        quality_reasons.append("container_or_host_conflict")
    if unsupported_providers:
        quality_reasons.append("unsupported_provider_refused")
    if malformed_providers:
        quality_reasons.append("malformed_provider_reply")

    if unsupported_providers:
        overall_status = "unsupported"
        quality_state = "unknown"
        counts_as_pass = False
    elif malformed_providers:
        overall_status = "malformed"
        quality_state = "unknown"
        counts_as_pass = False
    elif all_conflicts:
        overall_status = "conflicting"
        quality_state = "conflicting"
        counts_as_pass = False
    elif not observed_providers:
        overall_status = "unknown"
        quality_state = "unknown"
        counts_as_pass = False
    elif (
        denied_providers
        or unavailable_providers
        or host_visibility == "opaque_isolated"
        or any(st["provider_status"] == "partial" for st in provider_states)
    ):
        overall_status = "partial"
        quality_state = "partial"
        counts_as_pass = True
    else:
        overall_status = "complete"
        quality_state = "observed"
        counts_as_pass = True

    if not quality_reasons:
        quality_reasons.append("all_approved_providers_observed")

    raw_sha256 = _sha256_prefixed(raw_provider_stubs)
    case_id = str(payload.get("case_id") or payload["observation_id"])

    normalized_value = {
        "scope_profile": scope_profile_id,
        "platform_matrix_name": "Containers",
        "namespace_records": correlated_ns,
        "image_records": correlated_imgs,
        "host_context": host_context,
        "provider_states": provider_states,
        "unresolved_inputs": unresolved_inputs,
        "raw_payload_sha256": raw_sha256,
        "suppressed_fields": sorted(set(suppressed_fields)),
    }
    raw_value = {
        "scope_profile": scope_profile_id,
        "raw_payload_sha256": raw_sha256,
        "providers": raw_provider_stubs,
        "denied_or_unavailable": [
            {
                "provider": st["provider"],
                "target": st["target"],
                "provider_status": st["provider_status"],
                "error_code": st["error_code"],
            }
            for st in provider_states
            if st["provider_status"] in ("denied", "unavailable", "unsupported", "malformed")
        ],
    }

    observation = {
        "source_id": str(payload["source_id"]).lower(),
        "source_record_id": f"container-inventory:{case_id}",
        "device_id": str(payload["device_id"]).lower(),
        "observation_id": str(payload["observation_id"]).lower(),
        "observed_at": payload["observed_at"],
        "ingested_at": payload["ingested_at"],
        "schema_version": POLICY.SCHEMA_VERSION,
        "collector_version": POLICY.COLLECTOR_VERSION,
        "raw_value": raw_value,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": sorted(set(quality_reasons)),
        },
    }

    hw_extra_reasons: list[str] = []
    if all_conflicts:
        hw_extra_reasons.append("container_or_host_conflict")
    if unsupported_providers:
        hw_extra_reasons.append("unsupported_provider_refused")
    if malformed_providers:
        hw_extra_reasons.append("malformed_provider_reply")

    hardware_catalog = project_hardware_catalog(
        {
            "host_os": host_context["host_os"],
            "host_arch": host_context["host_arch"],
        },
        denial_reasons=hw_extra_reasons,
    )
    software_catalog = project_software_catalog(
        correlated_imgs,
        snapshot_admissible=bool(observed_providers)
        and not bool(all_conflicts or unsupported_providers or malformed_providers),
    )

    return {
        "contract_id": POLICY.CONTRACT_ID,
        "status": overall_status,
        "counts_as_pass": counts_as_pass,
        "errors": all_conflicts,
        "observation": observation,
        "raw_lineage": {
            "raw_payload_sha256": raw_sha256,
            "suppressed_fields": sorted(set(suppressed_fields)),
            "dropped_fields": sorted(set(dropped_fields)),
            "raw_providers": raw_provider_stubs,
        },
        "provider_states": provider_states,
        "unresolved_inputs": unresolved_inputs,
        "namespace_records": correlated_ns,
        "image_records": correlated_imgs,
        "host_context": host_context,
        "catalog_projection": {
            "hardware_catalog": hardware_catalog,
            "software_catalog": software_catalog,
        },
        "passive_boundary": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "elevated_attempted": False,
            "privilege_changed": False,
            "zero_container_control_commands": True,
        },
        "evidence_boundary": {
            "tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "platform_matrix_status": "not-yet-verified",
            "operational_approval_granted": False,
        },
    }


def load_fixture(path: Path | str) -> dict[str, Any]:
    """Load the synthetic container inventory fixture bundle."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def render_case_matrix_table(fixture: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown table of all cases in the fixture bundle."""
    lines = [
        "| Case ID | Scope Profile | Expected Status | Quality State | Namespaces | Images | Retained Denied/Unavailable |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        res = correlate_container_inventory(case)
        qual = res["observation"]["quality"]["state"] if res["observation"] else "rejected"
        denied_unavail = [
            f"{st['provider']}:{st['target']}={st['provider_status']}"
            for st in res["provider_states"]
            if st["provider_status"] in ("denied", "unavailable")
        ]
        du_text = ", ".join(f"`{x}`" for x in denied_unavail) if denied_unavail else "none"
        lines.append(
            f"| `{case['case_id']}` | `{case.get('scope_profile', 'n/a')}` | `{res['status']}` "
            f"| `{qual}` | `{len(res['namespace_records'])}` | `{len(res['image_records'])}` | {du_text} |"
        )
    return "\n".join(lines)
