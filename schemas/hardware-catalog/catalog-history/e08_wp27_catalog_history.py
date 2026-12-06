"""Reference contract implementation for UAD Hardware Catalog History v1 (#605).

Implements UAD-E08-WP27-T01:
- Stores append-only time/version transitions for hardware_catalog products and
  revisions including snapshot_id, merges, unmerges, corrections, lifecycle
  transitions, supersessions, and publications.
- Enforces bitemporal semantics separating effective_at (valid time) from
  ingested_at (monotonic transaction time), enabling deterministic replay of
  late specification updates and time-travel reconstruction of prior accepted
  states.
- Keeps historical catalog IDs (product IDs, revision IDs, snapshot IDs)
  referentially resolvable across merges, unmerges, corrections, and
  supersessions, and supports canonical as-of snapshot comparison.
- Enforces hardware_catalog collection boundaries (zero unit serials, device
  UUIDs, tenant/user keys, or observations), keeps unproven specs and
  licensing states explicit, and refuses unapproved source bytes.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"

ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
ID_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")

VALID_SUBJECT_KINDS = frozenset({"product", "revision"})
VALID_CATEGORIES = frozenset(
    {"cpu", "gpu", "memory", "storage", "motherboard", "network", "peripheral", "other"}
)
VALID_CLAIM_ORIGINS = frozenset({"submitted", "observed", "inferred"})
VALID_REVISION_STATUSES = frozenset({"evidenced", "unresolved"})
VALID_VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
VALID_TRANSITION_STATES = frozenset({"active", "deprecated", "retracted"})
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
UNAPPROVED_LICENSE_STATES = frozenset({
    "unknown_license",
    "unapproved_proprietary",
    "restricted_no_redistribution",
})
ALL_LICENSE_STATES = APPROVED_LICENSE_STATES | UNAPPROVED_LICENSE_STATES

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


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"disposition": "refused", "reason": reason}
    out.update(extra)
    return out


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_id(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and bool(ID_RE.fullmatch(value))


def _is_placeholder(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower() in SMBIOS_PLACEHOLDERS


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not ISO_TS_RE.fullmatch(value):
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _is_pci_identifier_dict(payload: dict[str, Any], parent_key: str | None) -> bool:
    return payload.get("type") == "pci" or payload.get("namespace") == "pci" or parent_key == "pci"


def find_forbidden_keys(payload: Any, *, _parent_key: str | None = None) -> list[str]:
    """Detect unit serials, tenant/user/device keys, or observations at any depth.

    A structural 4-hex ``device_id`` inside a PCI identifier dictionary is
    permitted; everywhere else ``device_id`` and unit/tenant keys are refused.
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
    """Detect raw source byte keys or attempts to publish source bytes."""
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


def compute_canonical_digest(payload: dict[str, Any]) -> str:
    """Return canonical SHA-256 hex digest for a catalog snapshot dictionary."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _is_license_approved(
    license_state: str, redistribution_status: str, terms: str | None
) -> bool:
    if license_state not in APPROVED_LICENSE_STATES:
        return False
    if redistribution_status not in APPROVED_REDISTRIBUTION_STATUSES:
        return False
    if redistribution_status == "cleared" and not _is_nonempty_str(terms):
        return False
    return True


def _validate_provenance(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "missing_provenance"
    source_id = raw.get("source_id")
    source_record_id = raw.get("source_record_id")
    claim_origin = raw.get("claim_origin")
    recorded_by = raw.get("recorded_by")
    if not (
        _is_nonempty_str(source_id)
        and _is_nonempty_str(source_record_id)
        and claim_origin in VALID_CLAIM_ORIGINS
        and _is_nonempty_str(recorded_by)
    ):
        return None, "missing_provenance"
    evidence_ref = raw.get("evidence_ref")
    if evidence_ref is not None and not _is_nonempty_str(evidence_ref):
        return None, "invalid_operation_shape"
    return {
        "source_id": str(source_id).strip(),
        "source_record_id": str(source_record_id).strip(),
        "claim_origin": claim_origin,
        "recorded_by": str(recorded_by).strip(),
        "evidence_ref": str(evidence_ref).strip() if evidence_ref is not None else None,
    }, None


def _validate_license(
    license_state: Any, redistribution_status: Any, spdx_license: Any, terms: Any
) -> tuple[dict[str, Any] | None, str | None]:
    if license_state not in ALL_LICENSE_STATES:
        return None, "invalid_license_state"
    if redistribution_status not in ALL_REDISTRIBUTION_STATUSES:
        return None, "invalid_license_state"
    if spdx_license is not None and not _is_nonempty_str(spdx_license):
        return None, "invalid_license_state"
    if terms is not None and not _is_nonempty_str(terms):
        return None, "invalid_license_state"
    return {
        "license_state": license_state,
        "redistribution_status": redistribution_status,
        "spdx_license": str(spdx_license).strip() if spdx_license is not None else None,
        "terms": str(terms).strip() if terms is not None else None,
    }, None


def _validate_identifier(entry: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(entry, dict):
        return None, "invalid_operation_shape"
    id_type = entry.get("type")
    if id_type not in VALID_IDENTIFIER_TYPES:
        return None, "invalid_operation_shape"
    if id_type == "pci":
        vid = entry.get("vendor_id")
        did = entry.get("device_id")
        if not (isinstance(vid, str) and HEX4_RE.fullmatch(vid)):
            return None, "invalid_operation_shape"
        if not (isinstance(did, str) and HEX4_RE.fullmatch(did)):
            return None, "invalid_operation_shape"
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
                return None, "invalid_operation_shape"
            out["subsystem_vendor"] = svid.lower()
            out["subsystem_device"] = sdid.lower()
        return out, None
    if id_type == "usb":
        vid = entry.get("vendor_id")
        pid = entry.get("product_id")
        if not (isinstance(vid, str) and HEX4_RE.fullmatch(vid)):
            return None, "invalid_operation_shape"
        if not (isinstance(pid, str) and HEX4_RE.fullmatch(pid)):
            return None, "invalid_operation_shape"
        return {"type": "usb", "vendor_id": vid.lower(), "product_id": pid.lower()}, None
    manufacturer = entry.get("manufacturer")
    product = entry.get("product")
    if not (_is_nonempty_str(manufacturer) and _is_nonempty_str(product)):
        return None, "invalid_operation_shape"
    if _is_placeholder(manufacturer) or _is_placeholder(product):
        return None, "smbios_placeholder"
    return {
        "type": "smbios_product",
        "manufacturer": str(manufacturer).strip(),
        "product": str(product).strip(),
    }, None


def _validate_specs(
    raw_specs: Any,
    *,
    claim_origin: str,
    snapshot_id: str,
    effective_at: str,
    ingested_at: str,
    source_id: str,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if raw_specs is None:
        return [], None
    if not isinstance(raw_specs, list):
        return None, "invalid_operation_shape"
    normalized: list[dict[str, Any]] = []
    for item in raw_specs:
        if not isinstance(item, dict):
            return None, "invalid_operation_shape"
        spec_name = item.get("spec_name")
        spec_type = item.get("spec_type")
        verification_state = item.get("verification_state")
        if not (_is_nonempty_str(spec_name) and _is_nonempty_str(spec_type)):
            return None, "invalid_operation_shape"
        if verification_state not in VALID_VERIFICATION_STATES:
            return None, "invalid_spec_verification"
        value = item.get("value")
        if isinstance(value, float) and not math.isfinite(value):
            return None, "invalid_operation_shape"
        if verification_state == "unknown" and value is not None:
            return None, "invalid_spec_verification"
        if verification_state == "verified" and claim_origin == "inferred":
            return None, "invalid_spec_verification"
        if value is not None and not isinstance(value, (int, float, str, bool)):
            return None, "invalid_operation_shape"
        unit = item.get("unit")
        if unit is not None and not _is_nonempty_str(unit):
            return None, "invalid_operation_shape"
        condition = item.get("condition")
        if condition is None:
            condition = {}
        elif not isinstance(condition, dict):
            return None, "invalid_operation_shape"
        normalized.append({
            "spec_name": str(spec_name).strip(),
            "spec_type": str(spec_type).strip(),
            "value": value,
            "unit": str(unit).strip() if unit is not None else None,
            "condition": copy.deepcopy(condition),
            "verification_state": verification_state,
            "snapshot_id": snapshot_id,
            "effective_at": effective_at,
            "ingested_at": ingested_at,
            "source_id": source_id,
        })
    return normalized, None


def _validate_revision_fields(
    revision_status: Any, revision_label: Any
) -> tuple[str | None, str | None, str | None]:
    if revision_status not in VALID_REVISION_STATUSES:
        return None, None, "invalid_revision_state"
    if revision_status == "evidenced":
        if not _is_nonempty_str(revision_label):
            return None, None, "invalid_revision_state"
        if _is_placeholder(revision_label):
            return None, None, "smbios_placeholder"
        return "evidenced", str(revision_label).strip(), None
    if revision_label is not None:
        return None, None, "invalid_revision_state"
    return "unresolved", None, None


@dataclass
class HardwareCatalogHistoryStore:
    """Append-only bitemporal history store for ``hardware_catalog``."""

    events: list[dict[str, Any]] = field(default_factory=list)
    _subject_meta: dict[str, dict[str, Any]] = field(default_factory=dict)
    _event_ids: set[str] = field(default_factory=set)
    _seq: int = 0
    _max_ingested_dt: datetime | None = None

    # ---------------------------------------------------------------- helpers

    def _check_envelope(
        self, operation: dict[str, Any], *, write: bool
    ) -> dict[str, Any] | None:
        if not isinstance(operation, dict):
            return _refuse("invalid_operation_shape")
        if find_unapproved_source_bytes(operation):
            return _refuse(
                "unapproved_source_bytes",
                forbidden_fields=find_unapproved_source_bytes(operation),
            )
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return _refuse(
                "forbidden_unit_or_tenant_identifier",
                forbidden_fields=forbidden,
            )
        target = operation.get("target_collection")
        if write:
            if target != COLLECTION:
                return _refuse("forbidden_target_collection")
        elif target is not None and target != COLLECTION:
            return _refuse("forbidden_target_collection")
        return None

    def _validate_write_header(
        self, operation: dict[str, Any], *, require_subject: bool = True
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        snapshot_id = operation.get("snapshot_id")
        if not _is_valid_id(snapshot_id):
            return None, _refuse("invalid_operation_shape")
        effective_at = operation.get("effective_at")
        ingested_at = operation.get("ingested_at")
        effective_dt = _parse_ts(effective_at)
        ingested_dt = _parse_ts(ingested_at)
        if effective_dt is None or ingested_dt is None:
            return None, _refuse("invalid_timestamp")
        if self._max_ingested_dt is not None and ingested_dt < self._max_ingested_dt:
            return None, _refuse("ingest_time_regression")
        provenance, prov_err = _validate_provenance(operation.get("provenance"))
        if prov_err is not None or provenance is None:
            return None, _refuse(prov_err or "missing_provenance")
        event_id = operation.get("event_id")
        if event_id is not None:
            if not _is_valid_id(event_id):
                return None, _refuse("invalid_operation_shape")
            if event_id in self._event_ids:
                return None, _refuse("duplicate_event_id")
        subject_id = operation.get("subject_id")
        if require_subject and not _is_valid_id(subject_id):
            return None, _refuse("invalid_operation_shape")
        return {
            "snapshot_id": snapshot_id,
            "effective_at": effective_at,
            "ingested_at": ingested_at,
            "effective_dt": effective_dt,
            "ingested_dt": ingested_dt,
            "provenance": provenance,
            "event_id": event_id,
            "subject_id": subject_id,
        }, None

    def _append_event(
        self,
        *,
        event_type: str,
        subject_kind: str,
        subject_id: str,
        snapshot_id: str,
        effective_at: str,
        ingested_at: str,
        ingested_dt: datetime,
        license_state: str,
        redistribution_status: str,
        spdx_license: str | None,
        terms: str | None,
        provenance: dict[str, Any],
        payload: dict[str, Any],
        supersedes_event_id: str | None = None,
        explicit_event_id: str | None = None,
    ) -> dict[str, Any]:
        self._seq += 1
        meta = self._subject_meta[subject_id]
        meta["ledger_version"] += 1
        event_id = explicit_event_id or f"evt-synth-{self._seq:06d}"
        self._event_ids.add(event_id)
        if self._max_ingested_dt is None or ingested_dt > self._max_ingested_dt:
            self._max_ingested_dt = ingested_dt
        event = {
            "seq": self._seq,
            "event_id": event_id,
            "event_type": event_type,
            "subject_kind": subject_kind,
            "subject_id": subject_id,
            "subject_version": meta["ledger_version"],
            "snapshot_id": snapshot_id,
            "effective_at": effective_at,
            "ingested_at": ingested_at,
            "license_state": license_state,
            "redistribution_status": redistribution_status,
            "spdx_license": spdx_license,
            "terms": terms,
            "provenance": copy.deepcopy(provenance),
            "supersedes_event_id": supersedes_event_id,
            "source_bytes_published": False,
            "payload": copy.deepcopy(payload),
        }
        self.events.append(event)
        return copy.deepcopy(event)

    def _check_existing_subject(
        self, hdr: dict[str, Any], expected_version: Any = None
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        subject_id = hdr["subject_id"]
        meta = self._subject_meta.get(subject_id)
        if meta is None:
            return None, _refuse("unknown_subject")
        if hdr["effective_dt"] < meta["created_effective_dt"]:
            return None, _refuse("effective_before_creation")
        if expected_version is not None:
            if not isinstance(expected_version, int) or isinstance(expected_version, bool):
                return None, _refuse("invalid_operation_shape")
            if expected_version != meta["ledger_version"]:
                return None, _refuse(
                    "stale_version",
                    expected_version=expected_version,
                    current_version=meta["ledger_version"],
                )
        return meta, None

    # ---------------------------------------------------------------- folding

    def _fold_snapshot(
        self,
        *,
        effective_dt: datetime | None,
        ingested_dt: datetime | None,
        subject_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        eligible: list[tuple[datetime, datetime, int, dict[str, Any]]] = []
        for event in self.events:
            if subject_ids is not None and event["subject_id"] not in subject_ids:
                continue
            ev_eff = _parse_ts(event["effective_at"])
            ev_ing = _parse_ts(event["ingested_at"])
            assert ev_eff is not None and ev_ing is not None
            if ingested_dt is not None and ev_ing > ingested_dt:
                continue
            if effective_dt is not None and ev_eff > effective_dt:
                continue
            eligible.append((ev_eff, ev_ing, event["seq"], event))

        eligible.sort(key=lambda item: (item[0], item[1], item[2]))

        states: dict[str, dict[str, Any]] = {}
        pre_merge_status: dict[str, str] = {}
        applied_events_by_subject: dict[str, list[dict[str, Any]]] = {}

        for _, _, _, event in eligible:
            sid = event["subject_id"]
            etype = event["event_type"]
            payload = event["payload"]
            if etype == "register":
                specs_map = {
                    spec["spec_name"]: copy.deepcopy(spec)
                    for spec in payload.get("specs", [])
                }
                states[sid] = {
                    "subject_id": sid,
                    "subject_kind": event["subject_kind"],
                    "product_id": payload["product_id"],
                    "manufacturer_id": payload["manufacturer_id"],
                    "display_name": payload["display_name"],
                    "category": payload["category"],
                    "revision_label": payload["revision_label"],
                    "revision_status": payload["revision_status"],
                    "status": payload.get("status", "active"),
                    "folded_version": 1,
                    "ledger_version": event["subject_version"],
                    "canonical_id": sid,
                    "merged_into": None,
                    "active_merge_id": None,
                    "merged_from": [],
                    "superseded_by": None,
                    "aliases": list(payload.get("aliases", [])),
                    "identifiers": copy.deepcopy(payload.get("identifiers", [])),
                    "specs": specs_map,
                    "license_state": event["license_state"],
                    "redistribution_status": event["redistribution_status"],
                    "spdx_license": event["spdx_license"],
                    "terms": event["terms"],
                    "published": bool(payload.get("published", False)),
                    "source_bytes_published": False,
                    "last_snapshot_id": event["snapshot_id"],
                    "effective_at": event["effective_at"],
                    "ingested_at": event["ingested_at"],
                    "history_event_ids": [event["event_id"]],
                }
                applied_events_by_subject[sid] = [copy.deepcopy(event)]
                continue

            state = states.get(sid)
            if state is None:
                continue

            state["folded_version"] += 1
            state["ledger_version"] = max(state["ledger_version"], event["subject_version"])
            state["last_snapshot_id"] = event["snapshot_id"]
            state["effective_at"] = event["effective_at"]
            state["ingested_at"] = event["ingested_at"]
            state["history_event_ids"].append(event["event_id"])
            applied_events_by_subject[sid].append(copy.deepcopy(event))

            if etype == "spec_update":
                for spec in payload.get("specs", []):
                    state["specs"][spec["spec_name"]] = copy.deepcopy(spec)
                if payload.get("update_license"):
                    state["license_state"] = event["license_state"]
                    state["redistribution_status"] = event["redistribution_status"]
                    state["spdx_license"] = event["spdx_license"]
                    state["terms"] = event["terms"]
                    if not _is_license_approved(
                        state["license_state"], state["redistribution_status"], state["terms"]
                    ):
                        state["published"] = False
            elif etype == "correction":
                changes = payload.get("changes", {})
                for field_name in (
                    "display_name",
                    "category",
                    "revision_label",
                    "revision_status",
                    "aliases",
                ):
                    if field_name in changes:
                        state[field_name] = copy.deepcopy(changes[field_name])
                if payload.get("update_license"):
                    state["license_state"] = event["license_state"]
                    state["redistribution_status"] = event["redistribution_status"]
                    state["spdx_license"] = event["spdx_license"]
                    state["terms"] = event["terms"]
                    if not _is_license_approved(
                        state["license_state"], state["redistribution_status"], state["terms"]
                    ):
                        state["published"] = False
                for spec in payload.get("specs", []):
                    state["specs"][spec["spec_name"]] = copy.deepcopy(spec)
            elif etype == "transition":
                state["status"] = payload["to_state"]
            elif etype == "merge":
                pre_merge_status[sid] = state["status"]
                state["status"] = "merged"
                state["merged_into"] = payload["target_id"]
                state["active_merge_id"] = payload["merge_id"]
            elif etype == "unmerge":
                state["status"] = pre_merge_status.pop(sid, "active")
                state["merged_into"] = None
                state["active_merge_id"] = None
            elif etype == "supersede":
                state["status"] = "superseded"
                state["superseded_by"] = payload["replaced_by"]
            elif etype == "publish":
                state["published"] = True

        # Resolve canonical IDs and merged_from lists across the folded snapshot
        for sid, state in states.items():
            target = state["merged_into"]
            if target is not None and target in states:
                states[target]["merged_from"].append(sid)

        redirect_chains: dict[str, list[str]] = {}
        redirects: dict[str, str] = {}
        for sid, state in states.items():
            state["merged_from"].sort()
            chain = [sid]
            seen = {sid}
            cur = state["merged_into"]
            while cur is not None and cur not in seen:
                chain.append(cur)
                seen.add(cur)
                next_state = states.get(cur)
                cur = next_state["merged_into"] if next_state is not None else None
            canonical_id = chain[-1]
            state["canonical_id"] = canonical_id
            redirect_chains[sid] = chain if len(chain) > 1 else []
            if canonical_id != sid:
                redirects[sid] = canonical_id

        return {
            "subjects": {k: states[k] for k in sorted(states)},
            "redirects": {k: redirects[k] for k in sorted(redirects)},
            "redirect_chains": redirect_chains,
            "applied_events": applied_events_by_subject,
        }

    def _live_folded(self) -> dict[str, Any]:
        return self._fold_snapshot(effective_dt=None, ingested_dt=None)

    # ---------------------------------------------------------------- write ops

    def register_product(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        subject_id = hdr["subject_id"]
        if subject_id in self._subject_meta:
            return _refuse("duplicate_subject")

        manufacturer_id = operation.get("manufacturer_id")
        display_name = operation.get("display_name")
        category = operation.get("category")
        if not (_is_valid_id(manufacturer_id) and _is_nonempty_str(display_name)):
            return _refuse("invalid_operation_shape")
        if _is_placeholder(display_name) or _is_placeholder(manufacturer_id):
            return _refuse("smbios_placeholder")
        if category not in VALID_CATEGORIES:
            return _refuse("invalid_operation_shape")

        lic, lic_err = _validate_license(
            operation.get("license_state"),
            operation.get("redistribution_status"),
            operation.get("spdx_license"),
            operation.get("terms"),
        )
        if lic_err is not None or lic is None:
            return _refuse(lic_err or "invalid_license_state")

        published = operation.get("published", False)
        if not isinstance(published, bool):
            return _refuse("invalid_operation_shape")
        if published and not _is_license_approved(
            lic["license_state"], lic["redistribution_status"], lic["terms"]
        ):
            return _refuse("unapproved_license_state")

        identifiers_raw = operation.get("identifiers", [])
        if not isinstance(identifiers_raw, list):
            return _refuse("invalid_operation_shape")
        identifiers: list[dict[str, Any]] = []
        for entry in identifiers_raw:
            ident, id_err = _validate_identifier(entry)
            if id_err is not None or ident is None:
                return _refuse(id_err or "invalid_operation_shape")
            identifiers.append(ident)

        aliases_raw = operation.get("aliases", [])
        if not isinstance(aliases_raw, list) or not all(_is_nonempty_str(a) for a in aliases_raw):
            return _refuse("invalid_operation_shape")
        aliases = [str(a).strip() for a in aliases_raw]

        specs, spec_err = _validate_specs(
            operation.get("specs"),
            claim_origin=hdr["provenance"]["claim_origin"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            source_id=hdr["provenance"]["source_id"],
        )
        if spec_err is not None or specs is None:
            return _refuse(spec_err or "invalid_operation_shape")

        self._subject_meta[subject_id] = {
            "subject_kind": "product",
            "product_id": subject_id,
            "manufacturer_id": manufacturer_id,
            "created_effective_dt": hdr["effective_dt"],
            "ledger_version": 0,
        }
        event = self._append_event(
            event_type="register",
            subject_kind="product",
            subject_id=subject_id,
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=lic["license_state"],
            redistribution_status=lic["redistribution_status"],
            spdx_license=lic["spdx_license"],
            terms=lic["terms"],
            provenance=hdr["provenance"],
            explicit_event_id=hdr["event_id"],
            payload={
                "product_id": subject_id,
                "manufacturer_id": manufacturer_id,
                "display_name": str(display_name).strip(),
                "category": category,
                "revision_label": None,
                "revision_status": None,
                "status": "active",
                "published": published,
                "aliases": aliases,
                "identifiers": identifiers,
                "specs": specs,
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def register_revision(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        subject_id = hdr["subject_id"]
        if subject_id in self._subject_meta:
            return _refuse("duplicate_subject")

        product_id = operation.get("product_id")
        if not _is_valid_id(product_id):
            return _refuse("invalid_operation_shape")
        parent_meta = self._subject_meta.get(product_id)
        if parent_meta is None or parent_meta["subject_kind"] != "product":
            return _refuse("unknown_product")

        rev_status, rev_label, rev_err = _validate_revision_fields(
            operation.get("revision_status"), operation.get("revision_label")
        )
        if rev_err is not None or rev_status is None:
            return _refuse(rev_err or "invalid_revision_state")

        lic, lic_err = _validate_license(
            operation.get("license_state"),
            operation.get("redistribution_status"),
            operation.get("spdx_license"),
            operation.get("terms"),
        )
        if lic_err is not None or lic is None:
            return _refuse(lic_err or "invalid_license_state")

        published = operation.get("published", False)
        if not isinstance(published, bool):
            return _refuse("invalid_operation_shape")
        if published and not _is_license_approved(
            lic["license_state"], lic["redistribution_status"], lic["terms"]
        ):
            return _refuse("unapproved_license_state")

        parent_state = self._live_folded()["subjects"][product_id]
        display_name = operation.get("display_name") or (
            f"{parent_state['display_name']} ({rev_label or 'unresolved'})"
        )
        if _is_placeholder(display_name):
            return _refuse("smbios_placeholder")

        specs, spec_err = _validate_specs(
            operation.get("specs"),
            claim_origin=hdr["provenance"]["claim_origin"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            source_id=hdr["provenance"]["source_id"],
        )
        if spec_err is not None or specs is None:
            return _refuse(spec_err or "invalid_operation_shape")

        identifiers_raw = operation.get("identifiers", [])
        if not isinstance(identifiers_raw, list):
            return _refuse("invalid_operation_shape")
        identifiers: list[dict[str, Any]] = []
        for entry in identifiers_raw:
            ident, id_err = _validate_identifier(entry)
            if id_err is not None or ident is None:
                return _refuse(id_err or "invalid_operation_shape")
            identifiers.append(ident)

        self._subject_meta[subject_id] = {
            "subject_kind": "revision",
            "product_id": product_id,
            "manufacturer_id": parent_meta["manufacturer_id"],
            "created_effective_dt": hdr["effective_dt"],
            "ledger_version": 0,
        }
        event = self._append_event(
            event_type="register",
            subject_kind="revision",
            subject_id=subject_id,
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=lic["license_state"],
            redistribution_status=lic["redistribution_status"],
            spdx_license=lic["spdx_license"],
            terms=lic["terms"],
            provenance=hdr["provenance"],
            explicit_event_id=hdr["event_id"],
            payload={
                "product_id": product_id,
                "manufacturer_id": parent_meta["manufacturer_id"],
                "display_name": str(display_name).strip(),
                "category": parent_state["category"],
                "revision_label": rev_label,
                "revision_status": rev_status,
                "status": "active",
                "published": published,
                "aliases": [],
                "identifiers": identifiers,
                "specs": specs,
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def spec_update(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        meta, sub_err = self._check_existing_subject(hdr, operation.get("expected_version"))
        if sub_err is not None or meta is None:
            return sub_err or _refuse("unknown_subject")

        raw_specs = operation.get("specs")
        if not isinstance(raw_specs, list) or not raw_specs:
            return _refuse("invalid_operation_shape")
        specs, spec_err = _validate_specs(
            raw_specs,
            claim_origin=hdr["provenance"]["claim_origin"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            source_id=hdr["provenance"]["source_id"],
        )
        if spec_err is not None or specs is None:
            return _refuse(spec_err or "invalid_operation_shape")

        live_state = self._live_folded()["subjects"][hdr["subject_id"]]
        update_license = "license_state" in operation or "redistribution_status" in operation
        if update_license:
            lic, lic_err = _validate_license(
                operation.get("license_state", live_state["license_state"]),
                operation.get("redistribution_status", live_state["redistribution_status"]),
                operation.get("spdx_license", live_state["spdx_license"]),
                operation.get("terms", live_state["terms"]),
            )
            if lic_err is not None or lic is None:
                return _refuse(lic_err or "invalid_license_state")
        else:
            lic = {
                "license_state": live_state["license_state"],
                "redistribution_status": live_state["redistribution_status"],
                "spdx_license": live_state["spdx_license"],
                "terms": live_state["terms"],
            }

        event = self._append_event(
            event_type="spec_update",
            subject_kind=meta["subject_kind"],
            subject_id=hdr["subject_id"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=lic["license_state"],
            redistribution_status=lic["redistribution_status"],
            spdx_license=lic["spdx_license"],
            terms=lic["terms"],
            provenance=hdr["provenance"],
            supersedes_event_id=operation.get("supersedes_event_id"),
            explicit_event_id=hdr["event_id"],
            payload={
                "specs": specs,
                "reason": operation.get("reason"),
                "update_license": update_license,
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def correct(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        meta, sub_err = self._check_existing_subject(hdr, operation.get("expected_version"))
        if sub_err is not None or meta is None:
            return sub_err or _refuse("unknown_subject")

        reason_code = operation.get("reason_code")
        reason = operation.get("reason")
        changes = operation.get("changes")
        if not (_is_nonempty_str(reason_code) and _is_nonempty_str(reason)):
            return _refuse("invalid_operation_shape")
        if not isinstance(changes, dict) or not changes:
            return _refuse("invalid_operation_shape")

        allowed_fields = {
            "display_name",
            "category",
            "revision_label",
            "revision_status",
            "aliases",
            "license_state",
            "redistribution_status",
            "spdx_license",
            "terms",
            "specs",
        }
        unknown_fields = set(changes) - allowed_fields
        if unknown_fields:
            return _refuse("invalid_operation_shape", unknown_fields=sorted(unknown_fields))

        live_state = self._live_folded()["subjects"][hdr["subject_id"]]
        sanitized_changes: dict[str, Any] = {}
        if "display_name" in changes:
            dn = changes["display_name"]
            if not _is_nonempty_str(dn):
                return _refuse("invalid_operation_shape")
            if _is_placeholder(dn):
                return _refuse("smbios_placeholder")
            sanitized_changes["display_name"] = str(dn).strip()
        if "category" in changes:
            if changes["category"] not in VALID_CATEGORIES:
                return _refuse("invalid_operation_shape")
            sanitized_changes["category"] = changes["category"]
        if "aliases" in changes:
            als = changes["aliases"]
            if not isinstance(als, list) or not all(_is_nonempty_str(a) for a in als):
                return _refuse("invalid_operation_shape")
            sanitized_changes["aliases"] = [str(a).strip() for a in als]
        if "revision_status" in changes or "revision_label" in changes:
            if meta["subject_kind"] != "revision":
                return _refuse("invalid_revision_state")
            new_rs = changes.get("revision_status", live_state["revision_status"])
            new_rl = changes.get("revision_label", live_state["revision_label"])
            rev_status, rev_label, rev_err = _validate_revision_fields(new_rs, new_rl)
            if rev_err is not None or rev_status is None:
                return _refuse(rev_err or "invalid_revision_state")
            sanitized_changes["revision_status"] = rev_status
            sanitized_changes["revision_label"] = rev_label

        update_license = any(
            k in changes
            for k in ("license_state", "redistribution_status", "spdx_license", "terms")
        )
        if update_license:
            lic, lic_err = _validate_license(
                changes.get("license_state", live_state["license_state"]),
                changes.get("redistribution_status", live_state["redistribution_status"]),
                changes.get("spdx_license", live_state["spdx_license"]),
                changes.get("terms", live_state["terms"]),
            )
            if lic_err is not None or lic is None:
                return _refuse(lic_err or "invalid_license_state")
        else:
            lic = {
                "license_state": live_state["license_state"],
                "redistribution_status": live_state["redistribution_status"],
                "spdx_license": live_state["spdx_license"],
                "terms": live_state["terms"],
            }

        specs: list[dict[str, Any]] = []
        if "specs" in changes:
            if not isinstance(changes["specs"], list) or not changes["specs"]:
                return _refuse("invalid_operation_shape")
            validated_specs, spec_err = _validate_specs(
                changes["specs"],
                claim_origin=hdr["provenance"]["claim_origin"],
                snapshot_id=hdr["snapshot_id"],
                effective_at=hdr["effective_at"],
                ingested_at=hdr["ingested_at"],
                source_id=hdr["provenance"]["source_id"],
            )
            if spec_err is not None or validated_specs is None:
                return _refuse(spec_err or "invalid_operation_shape")
            specs = validated_specs

        supersedes_event_id = operation.get("supersedes_event_id")
        if supersedes_event_id is None and live_state["history_event_ids"]:
            supersedes_event_id = live_state["history_event_ids"][-1]

        event = self._append_event(
            event_type="correction",
            subject_kind=meta["subject_kind"],
            subject_id=hdr["subject_id"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=lic["license_state"],
            redistribution_status=lic["redistribution_status"],
            spdx_license=lic["spdx_license"],
            terms=lic["terms"],
            provenance=hdr["provenance"],
            supersedes_event_id=supersedes_event_id,
            explicit_event_id=hdr["event_id"],
            payload={
                "reason_code": str(reason_code).strip(),
                "reason": str(reason).strip(),
                "changes": sanitized_changes,
                "specs": specs,
                "update_license": update_license,
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def transition(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        meta, sub_err = self._check_existing_subject(hdr, operation.get("expected_version"))
        if sub_err is not None or meta is None:
            return sub_err or _refuse("unknown_subject")

        to_state = operation.get("to_state")
        if to_state not in VALID_TRANSITION_STATES:
            return _refuse("invalid_transition")

        live_state = self._live_folded()["subjects"][hdr["subject_id"]]
        if live_state["status"] == "merged":
            return _refuse("invalid_transition")
        from_state = operation.get("from_state")
        if from_state is not None and live_state["status"] != from_state:
            return _refuse("invalid_transition")

        event = self._append_event(
            event_type="transition",
            subject_kind=meta["subject_kind"],
            subject_id=hdr["subject_id"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=live_state["license_state"],
            redistribution_status=live_state["redistribution_status"],
            spdx_license=live_state["spdx_license"],
            terms=live_state["terms"],
            provenance=hdr["provenance"],
            explicit_event_id=hdr["event_id"],
            payload={
                "from_state": live_state["status"],
                "to_state": to_state,
                "reason": operation.get("reason"),
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def merge(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        meta, sub_err = self._check_existing_subject(hdr, operation.get("expected_version"))
        if sub_err is not None or meta is None:
            return sub_err or _refuse("unknown_subject")

        target_id = operation.get("target_id")
        merge_id = operation.get("merge_id")
        reason = operation.get("reason")
        if not (_is_valid_id(target_id) and _is_valid_id(merge_id) and _is_nonempty_str(reason)):
            return _refuse("invalid_operation_shape")
        target_meta = self._subject_meta.get(target_id)
        if target_meta is None:
            return _refuse("unknown_subject")
        if target_meta["subject_kind"] != meta["subject_kind"]:
            return _refuse("incompatible_subject_kind")

        source_id = hdr["subject_id"]
        if source_id == target_id:
            return _refuse("redirect_cycle")

        live = self._live_folded()["subjects"]
        source_state = live[source_id]
        if source_state["merged_into"] is not None:
            return _refuse("already_merged")

        # Cycle check along live target redirect chain
        seen = {source_id}
        cur: str | None = target_id
        while cur is not None:
            if cur in seen:
                return _refuse("redirect_cycle")
            seen.add(cur)
            cur = live[cur]["merged_into"] if cur in live else None

        event = self._append_event(
            event_type="merge",
            subject_kind=meta["subject_kind"],
            subject_id=source_id,
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=source_state["license_state"],
            redistribution_status=source_state["redistribution_status"],
            spdx_license=source_state["spdx_license"],
            terms=source_state["terms"],
            provenance=hdr["provenance"],
            explicit_event_id=hdr["event_id"],
            payload={
                "merge_id": merge_id,
                "target_id": target_id,
                "reason": str(reason).strip(),
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def unmerge(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        meta, sub_err = self._check_existing_subject(hdr, operation.get("expected_version"))
        if sub_err is not None or meta is None:
            return sub_err or _refuse("unknown_subject")

        merge_id = operation.get("merge_id")
        reason = operation.get("reason")
        if not (_is_valid_id(merge_id) and _is_nonempty_str(reason)):
            return _refuse("invalid_operation_shape")

        source_id = hdr["subject_id"]
        live_state = self._live_folded()["subjects"][source_id]
        if live_state["merged_into"] is None:
            return _refuse("not_merged")
        if live_state["active_merge_id"] != merge_id:
            return _refuse("merge_id_mismatch")

        event = self._append_event(
            event_type="unmerge",
            subject_kind=meta["subject_kind"],
            subject_id=source_id,
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=live_state["license_state"],
            redistribution_status=live_state["redistribution_status"],
            spdx_license=live_state["spdx_license"],
            terms=live_state["terms"],
            provenance=hdr["provenance"],
            explicit_event_id=hdr["event_id"],
            payload={
                "merge_id": merge_id,
                "unmerged_from": live_state["merged_into"],
                "reason": str(reason).strip(),
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def supersede(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        meta, sub_err = self._check_existing_subject(hdr, operation.get("expected_version"))
        if sub_err is not None or meta is None:
            return sub_err or _refuse("unknown_subject")

        replaced_by = operation.get("replaced_by")
        reason = operation.get("reason")
        if not (_is_valid_id(replaced_by) and _is_nonempty_str(reason)):
            return _refuse("invalid_operation_shape")
        if replaced_by == hdr["subject_id"]:
            return _refuse("redirect_cycle")
        if replaced_by not in self._subject_meta:
            return _refuse("unknown_subject")

        live_state = self._live_folded()["subjects"][hdr["subject_id"]]
        event = self._append_event(
            event_type="supersede",
            subject_kind=meta["subject_kind"],
            subject_id=hdr["subject_id"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=live_state["license_state"],
            redistribution_status=live_state["redistribution_status"],
            spdx_license=live_state["spdx_license"],
            terms=live_state["terms"],
            provenance=hdr["provenance"],
            explicit_event_id=hdr["event_id"],
            payload={
                "replaced_by": replaced_by,
                "reason": str(reason).strip(),
            },
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    def publish(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=True)
        if err is not None:
            return err
        hdr, hdr_err = self._validate_write_header(operation, require_subject=True)
        if hdr_err is not None or hdr is None:
            return hdr_err or _refuse("invalid_operation_shape")
        meta, sub_err = self._check_existing_subject(hdr, operation.get("expected_version"))
        if sub_err is not None or meta is None:
            return sub_err or _refuse("unknown_subject")

        live_state = self._live_folded()["subjects"][hdr["subject_id"]]
        if not _is_license_approved(
            live_state["license_state"],
            live_state["redistribution_status"],
            live_state["terms"],
        ):
            return _refuse("unapproved_license_state")

        event = self._append_event(
            event_type="publish",
            subject_kind=meta["subject_kind"],
            subject_id=hdr["subject_id"],
            snapshot_id=hdr["snapshot_id"],
            effective_at=hdr["effective_at"],
            ingested_at=hdr["ingested_at"],
            ingested_dt=hdr["ingested_dt"],
            license_state=live_state["license_state"],
            redistribution_status=live_state["redistribution_status"],
            spdx_license=live_state["spdx_license"],
            terms=live_state["terms"],
            provenance=hdr["provenance"],
            explicit_event_id=hdr["event_id"],
            payload={"published": True},
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event": event,
        }

    # ---------------------------------------------------------------- read ops

    def _parse_as_of_args(
        self, operation: dict[str, Any], *, require_effective: bool
    ) -> tuple[str | None, datetime | None, str | None, datetime | None, dict[str, Any] | None]:
        as_of_effective = operation.get("effective_at")
        if as_of_effective is None:
            if require_effective:
                return None, None, None, None, _refuse("invalid_timestamp")
            eff_dt: datetime | None = None
        else:
            eff_dt = _parse_ts(as_of_effective)
            if eff_dt is None:
                return None, None, None, None, _refuse("invalid_timestamp")

        as_of_ingest = operation.get("ingested_at")
        if as_of_ingest is None:
            ing_dt: datetime | None = None
        else:
            ing_dt = _parse_ts(as_of_ingest)
            if ing_dt is None:
                return None, None, None, None, _refuse("invalid_timestamp")

        return as_of_effective, eff_dt, as_of_ingest, ing_dt, None

    def as_of_view(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=False)
        if err is not None:
            return err
        subject_id = operation.get("subject_id")
        if subject_id is not None and not _is_valid_id(subject_id):
            return _refuse("invalid_operation_shape")
        as_of_eff, eff_dt, as_of_ing, ing_dt, ts_err = self._parse_as_of_args(
            operation, require_effective=(subject_id is None)
        )
        if ts_err is not None:
            return ts_err

        folded = self._fold_snapshot(effective_dt=eff_dt, ingested_dt=ing_dt)
        if subject_id is not None:
            if subject_id not in self._subject_meta:
                return _refuse("unknown_subject")
            view = folded["subjects"].get(subject_id)
            if view is None:
                return _refuse("not_yet_effective", subject_id=subject_id)
            chain = folded["redirect_chains"][subject_id]
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "source_bytes_published": False,
                "subject_id": subject_id,
                "as_of_effective": as_of_eff,
                "as_of_ingest": as_of_ing,
                "view": view,
                "canonical_id": view["canonical_id"],
                "redirect_chain": chain,
                "folded_version": view["folded_version"],
                "ledger_version": view["ledger_version"],
                "applied_event_count": len(folded["applied_events"].get(subject_id, [])),
                "applied_event_ids": list(view["history_event_ids"]),
            }

        assert as_of_eff is not None
        snapshot_core = {
            "subjects": folded["subjects"],
            "redirects": folded["redirects"],
        }
        snapshot = {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "as_of_effective": as_of_eff,
            "as_of_ingest": as_of_ing,
            "source_bytes_published": False,
            "catalog_digest": compute_canonical_digest(snapshot_core),
            "subject_count": len(folded["subjects"]),
            "subjects": folded["subjects"],
            "redirects": folded["redirects"],
        }
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "snapshot": snapshot,
        }

    def resolve_id(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=False)
        if err is not None:
            return err
        catalog_id = operation.get("catalog_id")
        if not _is_valid_id(catalog_id):
            return _refuse("invalid_operation_shape")
        lookup_type = operation.get("lookup_type", "subject")
        if lookup_type not in ("subject", "snapshot"):
            return _refuse("invalid_operation_shape")

        as_of_eff, eff_dt, as_of_ing, ing_dt, ts_err = self._parse_as_of_args(
            operation, require_effective=False
        )
        if ts_err is not None:
            return ts_err

        if lookup_type == "snapshot":
            matched = [
                copy.deepcopy(ev)
                for ev in self.events
                if ev["snapshot_id"] == catalog_id
                and (eff_dt is None or _parse_ts(ev["effective_at"]) <= eff_dt)  # type: ignore[operator]
                and (ing_dt is None or _parse_ts(ev["ingested_at"]) <= ing_dt)  # type: ignore[operator]
            ]
            if not matched:
                return _refuse("unknown_snapshot")
            subject_ids = sorted({ev["subject_id"] for ev in matched})
            return {
                "disposition": "accepted",
                "reason": "ok",
                "collection": COLLECTION,
                "source_bytes_published": False,
                "lookup_type": "snapshot",
                "catalog_id": catalog_id,
                "resolvable": True,
                "snapshot_id": catalog_id,
                "subject_ids": subject_ids,
                "events": matched,
            }

        if catalog_id not in self._subject_meta:
            return _refuse("unknown_subject")
        folded = self._fold_snapshot(effective_dt=eff_dt, ingested_dt=ing_dt)
        record = folded["subjects"].get(catalog_id)
        if record is None:
            return {
                "disposition": "accepted",
                "reason": "not_yet_effective",
                "collection": COLLECTION,
                "source_bytes_published": False,
                "lookup_type": "subject",
                "catalog_id": catalog_id,
                "resolvable": False,
                "exists_at_as_of": False,
                "known_in_ledger": True,
                "as_of_effective": as_of_eff,
                "as_of_ingest": as_of_ing,
            }
        canonical_id = record["canonical_id"]
        canonical_record = folded["subjects"].get(canonical_id, record)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "lookup_type": "subject",
            "catalog_id": catalog_id,
            "resolvable": True,
            "exists_at_as_of": True,
            "known_in_ledger": True,
            "as_of_effective": as_of_eff,
            "as_of_ingest": as_of_ing,
            "status": record["status"],
            "canonical_id": canonical_id,
            "redirect_chain": folded["redirect_chains"][catalog_id],
            "historical_record": record,
            "canonical_record": canonical_record,
        }

    def compare_snapshots(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=False)
        if err is not None:
            return err
        left_cfg = operation.get("left")
        right_cfg = operation.get("right")
        if not isinstance(left_cfg, dict) or not isinstance(right_cfg, dict):
            return _refuse("invalid_operation_shape")

        subject_ids_raw = operation.get("subject_ids")
        subject_ids: set[str] | None = None
        if subject_ids_raw is not None:
            if not isinstance(subject_ids_raw, list) or not all(
                _is_valid_id(sid) for sid in subject_ids_raw
            ):
                return _refuse("invalid_operation_shape")
            subject_ids = set(subject_ids_raw)

        def _build_side(cfg: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
            eff_str = cfg.get("effective_at")
            ing_str = cfg.get("ingested_at")
            eff_dt = _parse_ts(eff_str)
            if eff_dt is None:
                return None, _refuse("invalid_timestamp")
            ing_dt: datetime | None = None
            if ing_str is not None:
                ing_dt = _parse_ts(ing_str)
                if ing_dt is None:
                    return None, _refuse("invalid_timestamp")
            folded = self._fold_snapshot(
                effective_dt=eff_dt, ingested_dt=ing_dt, subject_ids=subject_ids
            )
            core = {
                "subjects": folded["subjects"],
                "redirects": folded["redirects"],
            }
            return {
                "contract_version": CONTRACT_VERSION,
                "collection": COLLECTION,
                "as_of_effective": eff_str,
                "as_of_ingest": ing_str,
                "source_bytes_published": False,
                "catalog_digest": compute_canonical_digest(core),
                "subject_count": len(folded["subjects"]),
                "subjects": folded["subjects"],
                "redirects": folded["redirects"],
            }, None

        left_snap, left_err = _build_side(left_cfg)
        if left_err is not None or left_snap is None:
            return left_err or _refuse("invalid_operation_shape")
        right_snap, right_err = _build_side(right_cfg)
        if right_err is not None or right_snap is None:
            return right_err or _refuse("invalid_operation_shape")

        left_subs = left_snap["subjects"]
        right_subs = right_snap["subjects"]
        added = sorted(set(right_subs) - set(left_subs))
        removed = sorted(set(left_subs) - set(right_subs))
        changed: dict[str, Any] = {}
        for sid in sorted(set(left_subs) & set(right_subs)):
            lsub = left_subs[sid]
            rsub = right_subs[sid]
            if lsub == rsub:
                continue
            changed_fields: dict[str, Any] = {}
            for key in sorted(set(lsub) | set(rsub)):
                if key == "specs":
                    continue
                if lsub.get(key) != rsub.get(key):
                    changed_fields[key] = {"before": lsub.get(key), "after": rsub.get(key)}
            spec_diffs: dict[str, Any] = {}
            lspecs = lsub["specs"]
            rspecs = rsub["specs"]
            for sname in sorted(set(lspecs) | set(rspecs)):
                if lspecs.get(sname) != rspecs.get(sname):
                    spec_diffs[sname] = {"before": lspecs.get(sname), "after": rspecs.get(sname)}
            changed[sid] = {
                "changed_fields": changed_fields,
                "spec_diffs": spec_diffs,
            }

        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "equal": left_snap["catalog_digest"] == right_snap["catalog_digest"],
            "left_digest": left_snap["catalog_digest"],
            "right_digest": right_snap["catalog_digest"],
            "added_subjects": added,
            "removed_subjects": removed,
            "changed_subjects": changed,
            "left_snapshot": left_snap,
            "right_snapshot": right_snap,
        }

    def get_history(self, operation: dict[str, Any]) -> dict[str, Any]:
        err = self._check_envelope(operation, write=False)
        if err is not None:
            return err
        subject_id = operation.get("subject_id")
        if subject_id is not None:
            if not _is_valid_id(subject_id):
                return _refuse("invalid_operation_shape")
            if subject_id not in self._subject_meta:
                return _refuse("unknown_subject")
            events = [copy.deepcopy(ev) for ev in self.events if ev["subject_id"] == subject_id]
        else:
            events = [copy.deepcopy(ev) for ev in self.events]
        return {
            "disposition": "accepted",
            "reason": "ok",
            "collection": COLLECTION,
            "source_bytes_published": False,
            "event_count": len(events),
            "events": events,
        }

    def export_document(self) -> dict[str, Any]:
        live = self._live_folded()
        return {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "source_bytes_published": False,
            "events": copy.deepcopy(self.events),
            "subjects": live["subjects"],
        }

    # ---------------------------------------------------------------- dispatch

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(operation, dict):
            return _refuse("invalid_operation_shape")
        op_name = operation.get("operation")
        if op_name == "register_product":
            return self.register_product(operation)
        if op_name == "register_revision":
            return self.register_revision(operation)
        if op_name == "spec_update":
            return self.spec_update(operation)
        if op_name == "correct":
            return self.correct(operation)
        if op_name == "transition":
            return self.transition(operation)
        if op_name == "merge":
            return self.merge(operation)
        if op_name == "unmerge":
            return self.unmerge(operation)
        if op_name == "supersede":
            return self.supersede(operation)
        if op_name == "publish":
            return self.publish(operation)
        if op_name == "as_of_view":
            return self.as_of_view(operation)
        if op_name == "resolve_id":
            return self.resolve_id(operation)
        if op_name == "compare_snapshots":
            return self.compare_snapshots(operation)
        if op_name == "get_history":
            return self.get_history(operation)
        return _refuse("unknown_operation")
