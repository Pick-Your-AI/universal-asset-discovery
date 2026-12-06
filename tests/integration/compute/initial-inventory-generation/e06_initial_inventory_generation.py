"""Initial inventory generation harness (UAD-E06-WP11-T01, #493).

Renders the first device, CPU/GPU and compute inventory from reconciled
views (the #441 combined-hardware-discovery output shape), with source
links and times and optional catalog/benchmark facets, into a deterministic
synthetic-only reference report:

- one row per authorized device, sorted by (tenant, device_uuid);
- source evidence per row carries observed/ingested times, device UUID,
  source record and adapter/schema versions verbatim;
- absent optional facets are explicit (`null` + `unavailable_facets`);
- orphan observations (no device view) and cross-tenant views are listed
  separately, never silently merged;
- out-of-order replays yield the identical report.

Passive Phase 1 only: no workload, no credentials, no live endpoints, no
execution claim. Standard library only (Python 3.12+); self-contained, no
sibling loading.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

SCHEMA_VERSION = "1.0.0"
CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

OPTIONAL_FACETS = ("cpu", "gpu", "compute", "catalog", "benchmark")

FACET_FIELD_MAP = {
    "cpu": {"model": "cpu_model", "cores": "cpu_cores", "vendor": "cpu_vendor"},
    "gpu": {"vendor": "gpu_vendor", "count": "gpu_count"},
    "compute": {"capability": "compute_capability", "profile": "compute_profile"},
}


class InventoryRenderError(ValueError):
    """Raised on a malformed view, orphan note or tenant list."""


def first_value(entries: list[dict]) -> Any:
    """Deterministic first value: entries sorted by (source_id, source_record_id)."""
    ordered = sorted(entries, key=lambda entry: (entry.get("source_id", ""), entry.get("source_record_id", "")))
    return ordered[0]["value"]


def render_facet(name: str, fields: Mapping[str, Any]) -> dict | None:
    if name in ("catalog", "benchmark"):
        return None  # passed through from the view, not derived from fields
    mapping = FACET_FIELD_MAP[name]
    facet: dict[str, Any] = {}
    for short_key, full_key in mapping.items():
        entries = fields.get(full_key)
        if isinstance(entries, list) and entries:
            facet[short_key] = first_value(entries)
    return facet if facet else None


def render_row(view: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(view, Mapping):
        raise InventoryRenderError("view must be an object")
    for field in ("tenant_id", "device_uuid", "generated_at"):
        if not isinstance(view.get(field), str) or not view[field]:
            raise InventoryRenderError(f"view {field} must be a non-empty string")
    links = view.get("source_links")
    if not isinstance(links, list):
        raise InventoryRenderError("view source_links must be an array")
    evidence = sorted(
        [
            {
                "source_id": link["source_id"],
                "source_record_id": link["source_record_id"],
                "adapter_version": link["adapter_version"],
                "schema_version": link["schema_version"],
                "observed_at": link["observed_at"],
                "ingested_at": link["ingested_at"],
            }
            for link in links
        ],
        key=lambda entry: entry["source_id"],
    )
    fields = view.get("fields", {})
    hostname_entries = fields.get("hostname")
    hostname = first_value(hostname_entries) if isinstance(hostname_entries, list) and hostname_entries else None

    facets: dict[str, Any] = {}
    for name in OPTIONAL_FACETS:
        if name in ("catalog", "benchmark"):
            facets[name] = view.get(name) if isinstance(view.get(name), dict) else None
        else:
            facets[name] = render_facet(name, fields)
    unavailable = sorted(name for name in OPTIONAL_FACETS if facets[name] is None)

    return {
        "tenant_id": view["tenant_id"],
        "device_uuid": view["device_uuid"],
        "generated_at": view["generated_at"],
        "hostname": hostname,
        "facets": facets,
        "unavailable_facets": unavailable,
        "source_evidence": evidence,
    }


@dataclass
class InventoryRenderer:
    """Deterministic report renderer over reconciled views."""

    authorized_tenants: list[str] = field(default_factory=list)

    def render(
        self,
        generated_at: str,
        views: list[Mapping[str, Any]],
        orphans: list[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(generated_at, str) or not generated_at:
            raise InventoryRenderError("generated_at must be a non-empty string")
        authorized = set(self.authorized_tenants)

        rows: list[dict[str, Any]] = []
        denied: list[dict[str, Any]] = []
        for view in views:
            row = render_row(view)
            if row["tenant_id"] not in authorized:
                denied.append(
                    {
                        "tenant_id": row["tenant_id"],
                        "device_uuid": row["device_uuid"],
                        "reason": "cross_tenant_denied",
                    }
                )
                continue
            rows.append(row)
        rows.sort(key=lambda row: (row["tenant_id"], row["device_uuid"]))

        view_uuids = {(row["tenant_id"], row["device_uuid"]) for row in rows}
        orphan_notes: list[dict[str, Any]] = []
        for orphan in orphans or []:
            if not isinstance(orphan, Mapping):
                raise InventoryRenderError("orphan entries must be objects")
            key = (orphan.get("tenant_id", ""), orphan.get("device_uuid", ""))
            if key not in view_uuids:
                orphan_notes.append(
                    {
                        "observation_id": orphan.get("observation_id", ""),
                        "tenant_id": orphan.get("tenant_id", ""),
                        "device_uuid": orphan.get("device_uuid", ""),
                        "reason": "no_device_view",
                    }
                )
        orphan_notes.sort(key=lambda note: note["observation_id"])
        denied.sort(key=lambda note: (note["tenant_id"], note["device_uuid"]))

        return {
            "schema_version": SCHEMA_VERSION,
            "generated_at": generated_at,
            "devices": rows,
            "orphans": orphan_notes,
            "denied": denied,
        }

    def export(self, report: Mapping[str, Any]) -> str:
        """Deterministic synthetic-only reference output."""
        return json.dumps(report, sort_keys=True, indent=2)
