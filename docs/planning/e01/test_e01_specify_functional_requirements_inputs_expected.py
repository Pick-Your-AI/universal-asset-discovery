"""Offline functional requirements validation for docs/planning/e01/functional.md (#223).

Verifies traceable acceptance across the six lifecycle phases (consent,
inventory, normalization, catalog_match, correction, export):
- One end-to-end synthetic success flow spanning all six phases
- One deterministic degraded flow per phase
- Feature-to-requirement-ID mapping with explicit out-of-scope failure responses
- Three-collection boundaries (user_data, hardware_catalog, software_catalog),
  raw provenance preservation, explicit unknown/unverified states, and
  passive-only default (separate opt-in before compute participation).

Standard library only (Python 3.12+); 100% offline, synthetic data only,
no secrets. ZERO __init__.py in docs/planning/e01/.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FUNCTIONAL_DOC = ROOT / "docs" / "planning" / "e01" / "functional.md"

PHASES = ("consent", "inventory", "normalization", "catalog_match", "correction", "export")
READ_OPS = frozenset({"get_host_info", "get_state_snapshot", "get_installed_packages", "read_client_state"})
COMPUTE_OPS = frozenset({"start_compute", "attach_to_project", "run_benchmarks", "set_resource_ceiling"})
FORBIDDEN_CATALOG_UNIT_KEYS = frozenset({
    "device_id",
    "device_uuid",
    "serial_number",
    "unit_serial",
    "tenant_id",
    "user_id",
    "account_id",
    "mac_address",
})
PUBLIC_EXPORT_FIELDS = frozenset({"cpu_model", "os_name", "gpu_model", "memory_bytes", "catalog_id"})
PRIVATE_EXPORT_FIELDS = frozenset({"account_id", "serial_number", "device_uuid", "mac_address"})
CANONICAL_HW_UNITS = frozenset({"count", "Hz", "B"})


@dataclass(frozen=True)
class PhaseSpec:
    phase: str
    req_id: str
    inputs: str
    expected_output: str
    degraded_flow: str
    owner_gate: str
    collections: str
    out_of_scope_response: str


@dataclass(frozen=True)
class FeatureSpec:
    feature: str
    phase: str
    req_id: str
    out_of_scope_response: str
    boundary_rule: str


def _parse_markdown_table(doc_text: str, marker: str) -> list[list[str]]:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    assert begin in doc_text and end in doc_text, f"missing {marker} block"
    block = doc_text.split(begin, 1)[1].split(end, 1)[0].strip()
    rows: list[list[str]] = []
    for idx, line in enumerate(block.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        if idx < 2:  # header + separator
            continue
        cells = [cell.strip().strip("`") for cell in stripped.strip("|").split("|")]
        rows.append(cells)
    return rows


def load_phase_specs() -> dict[str, PhaseSpec]:
    doc_text = FUNCTIONAL_DOC.read_text(encoding="utf-8")
    specs: dict[str, PhaseSpec] = {}
    for cells in _parse_markdown_table(doc_text, "phases"):
        assert len(cells) == 8, f"unexpected phase row width: {cells}"
        spec = PhaseSpec(*cells)
        specs[spec.phase] = spec
    return specs


def load_feature_specs() -> dict[str, FeatureSpec]:
    doc_text = FUNCTIONAL_DOC.read_text(encoding="utf-8")
    specs: dict[str, FeatureSpec] = {}
    for cells in _parse_markdown_table(doc_text, "feature_map"):
        assert len(cells) == 5, f"unexpected feature row width: {cells}"
        spec = FeatureSpec(*cells)
        specs[spec.feature] = spec
    return specs


# ----------------------------------------------------------- phase evaluators

def evaluate_consent(payload: dict) -> dict:
    """Evaluate FR-CON-1 / FR-CON-2 consent phase."""
    tenant_id = payload.get("tenant_id")
    device_id = payload.get("device_id")
    if not tenant_id or not device_id:
        return {"disposition": "refused", "reason": "missing_tenant_or_device_context", "req_id": "FR-CON-1"}
    purpose = payload.get("purpose", "passive_inventory")
    if purpose == "compute_scheduling":
        if payload.get("from_passive_consent", False):
            return {
                "disposition": "refused",
                "reason": "scope_excluded_compute_scheduling",
                "req_id": "FR-CON-1",
            }
        if not payload.get("separate_compute_opt_in", False):
            return {
                "disposition": "refused",
                "reason": "scope_excluded_unconsented_compute",
                "req_id": "FR-CON-2",
            }
    consents = payload.get("consents", {})
    source_id = payload.get("source_id")
    state = consents.get(source_id, payload.get("consent_state", "absent"))
    if state != "granted":
        outcome = "consent_revoked" if state == "revoked" else f"consent_{state}"
        active_sources = sorted(src for src, st in consents.items() if st == "granted")
        return {
            "disposition": "degraded",
            "req_id": "FR-CON-1",
            "collection": "user_data",
            "source_id": source_id,
            "outcome": outcome,
            "admitted_records": 0,
            "active_sources": active_sources,
            "compute_opt_in": False,
            "workload_starts": 0,
        }
    return {
        "disposition": "accepted",
        "req_id": "FR-CON-1",
        "collection": "user_data",
        "source_id": source_id,
        "purpose": "passive_inventory",
        "compute_opt_in": False,
        "workload_starts": 0,
    }


def evaluate_inventory(payload: dict) -> dict:
    """Evaluate FR-INV-1 / FR-INV-2 passive inventory phase."""
    if not payload.get("tenant_id"):
        return {"disposition": "refused", "reason": "missing_tenant_context", "req_id": "FR-INV-1"}
    op_log = payload.get("op_log", [])
    if any(op in COMPUTE_OPS or op not in READ_OPS for op in op_log):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_passive_only",
            "req_id": "FR-INV-1",
        }
    if payload.get("collapse_inaccessible_to_absent", False):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_collapsed_inaccessible",
            "req_id": "FR-INV-2",
        }
    if payload.get("conflicting_reads", False):
        return {
            "disposition": "degraded",
            "req_id": "FR-INV-2",
            "collection": "user_data",
            "discovery_state": "present_conflicting",
            "degraded_reason": "conflicting_source_observations",
            "raw_value": payload.get("raw_value"),
            "workload_starts": 0,
        }
    access = payload.get("source_access", "ok")
    if access == "unsupported_platform":
        return {
            "disposition": "degraded",
            "req_id": "FR-INV-2",
            "collection": "user_data",
            "discovery_state": "unsupported",
            "degraded_reason": "unsupported_platform",
            "raw_value": payload.get("raw_value"),
            "workload_starts": 0,
        }
    if access == "permission_denied":
        return {
            "disposition": "degraded",
            "req_id": "FR-INV-2",
            "collection": "user_data",
            "discovery_state": "inaccessible",
            "degraded_reason": "permission_denied",
            "raw_value": payload.get("raw_value"),
            "workload_starts": 0,
        }
    age = payload.get("last_success_age_seconds", 0)
    freshness = payload.get("freshness_seconds", 3600)
    if age > freshness:
        return {
            "disposition": "degraded",
            "req_id": "FR-INV-2",
            "collection": "user_data",
            "discovery_state": "stale",
            "degraded_reason": "freshness_exceeded",
            "raw_value": payload.get("raw_value"),
            "workload_starts": 0,
        }
    return {
        "disposition": "accepted",
        "req_id": "FR-INV-1",
        "collection": "user_data",
        "discovery_state": "present",
        "evidence_type": payload.get("evidence_type", "observed"),
        "envelope": {
            "source_id": payload["source_id"],
            "source_record_id": payload["source_record_id"],
            "device_id": payload["device_id"],
            "observed_at": payload["observed_at"],
            "ingested_at": payload["ingested_at"],
            "collector_version": payload["collector_version"],
            "schema_version": payload["schema_version"],
            "raw_value": payload["raw_value"],
            "normalized_value": None,
            "catalog_id": None,
            "match_confidence": None,
        },
        "workload_starts": 0,
    }


def evaluate_normalization(payload: dict) -> dict:
    """Evaluate FR-NRM-1 / FR-NRM-2 normalization phase."""
    if payload.get("drop_raw_value", False) or payload.get("infer_missing_from_model", False):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_destructive_or_fabricated_normalization",
            "req_id": "FR-NRM-1",
        }
    if payload.get("coerce_missing_to_zero", False):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_fabricated_field",
            "req_id": "FR-NRM-2",
        }
    raw_value = payload.get("raw_value")
    if not raw_value or not payload.get("source_id") or not payload.get("source_record_id"):
        return {"disposition": "refused", "reason": "missing_provenance_envelope", "req_id": "FR-NRM-1"}

    fields = payload.get("fields", {})
    normalized_fields: dict[str, dict] = {}
    has_degraded = False
    for name, spec in fields.items():
        if spec.get("contradictory"):
            has_degraded = True
            normalized_fields[name] = {
                "status": "unknown",
                "value": None,
                "unknown_reason": "contradictory",
            }
        elif spec.get("missing"):
            has_degraded = True
            normalized_fields[name] = {
                "status": "unknown",
                "value": None,
                "unknown_reason": spec.get("unknown_reason", "source_unsupported"),
            }
        else:
            unit = spec.get("unit")
            val = spec.get("value")
            if unit is not None and unit not in CANONICAL_HW_UNITS:
                return {"disposition": "refused", "reason": "non_canonical_unit", "req_id": "FR-NRM-1"}
            if isinstance(val, int) and val <= 0:
                return {"disposition": "refused", "reason": "zero_or_negative_quantity_invalid", "req_id": "FR-NRM-2"}
            normalized_fields[name] = {
                "status": "reported",
                "value": val,
                "unit": unit,
                "raw": spec.get("raw"),
            }
    return {
        "disposition": "degraded" if has_degraded else "accepted",
        "req_id": "FR-NRM-2" if has_degraded else "FR-NRM-1",
        "collection": "user_data",
        "raw_value": raw_value,
        "normalized_fields": normalized_fields,
    }


def evaluate_catalog_match(payload: dict) -> dict:
    """Evaluate FR-MAT-1 / FR-MAT-2 catalog match phase."""
    target_catalog = payload.get("target_catalog", "hardware_catalog")
    if target_catalog not in {"hardware_catalog", "software_catalog"}:
        return {"disposition": "refused", "reason": "invalid_target_catalog", "req_id": "FR-MAT-1"}
    catalog_input = payload.get("catalog_input", {})
    if FORBIDDEN_CATALOG_UNIT_KEYS & set(catalog_input):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_unit_in_catalog",
            "req_id": "FR-MAT-1",
        }
    if payload.get("fabricate_unverified_revision", False):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_fabricated_revision",
            "req_id": "FR-MAT-2",
        }
    confidence = payload.get("match_confidence", 0.0)
    if not (0.0 <= float(confidence) <= 1.0):
        return {"disposition": "refused", "reason": "invalid_confidence", "req_id": "FR-MAT-1"}
    if not payload.get("revision_verified", True):
        return {
            "disposition": "degraded",
            "req_id": "FR-MAT-2",
            "collection": "user_data",
            "target_catalog": target_catalog,
            "catalog_id": None,
            "match_confidence": 0.0,
            "match_status": "unverified_revision",
        }
    catalog_id = payload.get("matched_catalog_id")
    if not catalog_id:
        return {
            "disposition": "degraded",
            "req_id": "FR-MAT-2",
            "collection": "user_data",
            "target_catalog": target_catalog,
            "catalog_id": None,
            "match_confidence": 0.0,
            "match_status": "unmatched",
        }
    return {
        "disposition": "accepted",
        "req_id": "FR-MAT-1",
        "collection": "user_data",
        "target_catalog": target_catalog,
        "catalog_id": catalog_id,
        "relation": payload.get("relation", "exact_product"),
        "match_confidence": float(confidence),
        "match_status": "matched",
    }


def evaluate_correction(payload: dict) -> dict:
    """Evaluate FR-COR-1 / FR-COR-2 correction phase."""
    actor = payload.get("actor_persona")
    if actor in {"auditor", "non-member"}:
        return {
            "disposition": "refused",
            "reason": "scope_excluded_unauthorized_or_destructive_mutation",
            "req_id": "FR-COR-1",
        }
    if payload.get("overwrite_raw_payload", False):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_raw_fact_overwrite",
            "req_id": "FR-COR-2",
        }
    target_collection = payload.get("target_collection", "user_data")
    if target_collection in {"hardware_catalog", "software_catalog"} and actor != "catalog-curator":
        return {
            "disposition": "refused",
            "reason": "scope_excluded_unauthorized_or_destructive_mutation",
            "req_id": "FR-COR-1",
        }
    if target_collection == "user_data" and actor not in {"device-owner", "fleet-admin"}:
        return {
            "disposition": "refused",
            "reason": "scope_excluded_unauthorized_or_destructive_mutation",
            "req_id": "FR-COR-1",
        }
    if target_collection == "user_data" and payload.get("tenant_id") != payload.get("record_tenant_id"):
        return {
            "disposition": "refused",
            "reason": "scope_excluded_unauthorized_or_destructive_mutation",
            "req_id": "FR-COR-1",
        }
    if not payload.get("evidence_verified", True):
        return {
            "disposition": "degraded",
            "req_id": "FR-COR-2",
            "collection": target_collection,
            "status": "pending_verification",
            "conflict_preserved": True,
            "raw_payload_preserved": True,
        }
    return {
        "disposition": "accepted",
        "req_id": "FR-COR-1",
        "collection": target_collection,
        "status": "versioned_correction_recorded",
        "raw_payload_preserved": True,
        "audit_event_recorded": True,
    }


def evaluate_export(payload: dict) -> dict:
    """Evaluate FR-EXP-1 / FR-EXP-2 export phase."""
    actor = payload.get("actor_persona")
    tenant_id = payload.get("tenant_id")
    target_tenant_id = payload.get("target_tenant_id")
    if not tenant_id or not target_tenant_id or tenant_id != target_tenant_id:
        return {
            "disposition": "refused",
            "reason": "scope_excluded_unauthorized_export",
            "req_id": "FR-EXP-1",
        }
    if actor in {"catalog-curator", "non-member"}:
        return {
            "disposition": "refused",
            "reason": "scope_excluded_unauthorized_export",
            "req_id": "FR-EXP-1",
        }
    device_id = payload.get("device_id")
    if device_id in set(payload.get("deleted_device_ids", [])):
        if payload.get("force_export_deleted", False):
            return {
                "disposition": "refused",
                "reason": "scope_excluded_deleted_record_export",
                "req_id": "FR-EXP-2",
            }
        return {
            "disposition": "degraded",
            "req_id": "FR-EXP-2",
            "collection": "user_data",
            "exported_records": [],
            "reason": "tombstone_excluded",
        }
    requested = payload.get("requested_fields", [])
    include_private = payload.get("include_private_approved", False)
    exported_fields = [f for f in requested if f in PUBLIC_EXPORT_FIELDS]
    excluded_fields = [f for f in requested if f in PRIVATE_EXPORT_FIELDS and not include_private]
    if include_private:
        exported_fields.extend(f for f in requested if f in PRIVATE_EXPORT_FIELDS)
    if excluded_fields:
        return {
            "disposition": "degraded",
            "req_id": "FR-EXP-1",
            "collection": "user_data",
            "exported_fields": exported_fields,
            "excluded_fields": excluded_fields,
            "reason": "private_excluded_pending_owner_review",
        }
    return {
        "disposition": "accepted",
        "req_id": "FR-EXP-1",
        "collection": "user_data",
        "exported_fields": exported_fields,
        "excluded_fields": [],
        "exported_records": [{"device_id": device_id, "fields": exported_fields}],
    }


PHASE_EVALUATORS = {
    "consent": evaluate_consent,
    "inventory": evaluate_inventory,
    "normalization": evaluate_normalization,
    "catalog_match": evaluate_catalog_match,
    "correction": evaluate_correction,
    "export": evaluate_export,
}


def evaluate_feature_boundary(feature: str, request: dict) -> dict:
    """Dispatch a feature request through its requirement and out-of-scope gate."""
    specs = load_feature_specs()
    spec = specs.get(feature)
    if spec is None:
        return {"disposition": "refused", "reason": "unknown_feature"}
    if request.get("out_of_scope", False):
        return {
            "disposition": "refused",
            "feature": feature,
            "req_id": spec.req_id,
            "reason": spec.out_of_scope_response,
        }
    evaluator = PHASE_EVALUATORS[spec.phase]
    result = evaluator(request["payload"])
    result["feature"] = feature
    return result


def run_end_to_end_journey(journey: dict) -> dict[str, dict]:
    """Execute all six phases in order and return per-phase outcomes."""
    return {phase: PHASE_EVALUATORS[phase](journey[phase]) for phase in PHASES}


def _synthetic_success_journey() -> dict:
    return {
        "consent": {
            "tenant_id": "synthetic-tenant-01",
            "device_id": "synthetic-device-01",
            "actor_persona": "device-owner",
            "source_id": "osquery",
            "purpose": "passive_inventory",
            "consents": {"osquery": "granted", "package_manager": "granted"},
        },
        "inventory": {
            "tenant_id": "synthetic-tenant-01",
            "device_id": "synthetic-device-01",
            "source_id": "osquery",
            "source_record_id": "synthetic-rec-001",
            "observed_at": "2026-12-06T20:00:00Z",
            "ingested_at": "2026-12-06T20:00:02Z",
            "collector_version": "0.1.0-synthetic",
            "schema_version": "1.0.0",
            "op_log": ["get_host_info", "get_installed_packages"],
            "source_access": "ok",
            "last_success_age_seconds": 120,
            "freshness_seconds": 3600,
            "evidence_type": "observed",
            "raw_value": {"memory": "32 GiB", "cpu_model": "Synthetic CPU X1"},
        },
        "normalization": {
            "source_id": "osquery",
            "source_record_id": "synthetic-rec-001",
            "raw_value": {"memory": "32 GiB", "cpu_model": "Synthetic CPU X1"},
            "fields": {
                "memory.total": {"value": 34359738368, "unit": "B", "raw": "32 GiB"},
                "cpu.physical_cores": {"value": 8, "unit": "count", "raw": "8"},
                "cpu.advertised_max_frequency": {"value": 4200000000, "unit": "Hz", "raw": "4.2 GHz"},
            },
        },
        "catalog_match": {
            "target_catalog": "hardware_catalog",
            "catalog_input": {"vendor": "SyntheticVendor", "model": "Synthetic-X1", "revision": "rev-1"},
            "matched_catalog_id": "hw-catalog-synthetic-01",
            "match_confidence": 0.96,
            "revision_verified": True,
        },
        "correction": {
            "actor_persona": "catalog-curator",
            "target_collection": "hardware_catalog",
            "evidence_verified": True,
        },
        "export": {
            "actor_persona": "fleet-admin",
            "tenant_id": "synthetic-tenant-01",
            "target_tenant_id": "synthetic-tenant-01",
            "device_id": "synthetic-device-01",
            "deleted_device_ids": [],
            "requested_fields": ["cpu_model", "os_name", "gpu_model", "memory_bytes", "catalog_id"],
            "include_private_approved": False,
        },
    }


# --------------------------------------------------------------- contract tests

def test_doc_covers_all_six_phases_and_contracts() -> None:
    specs = load_phase_specs()
    assert tuple(specs.keys()) == PHASES
    for phase, spec in specs.items():
        assert spec.req_id.startswith("FR-"), phase
        assert spec.inputs, phase
        assert spec.expected_output, phase
        assert spec.degraded_flow, phase
        assert spec.owner_gate, phase
        assert spec.collections, phase
        assert spec.out_of_scope_response.startswith("scope_excluded_"), phase


def test_every_feature_maps_to_requirement_id_and_out_of_scope_response() -> None:
    specs = load_feature_specs()
    assert len(specs) >= 12
    req_ids: set[str] = set()
    for feature, spec in specs.items():
        assert spec.phase in PHASES, feature
        assert re.fullmatch(r"FR-[A-Z]{3}-\d+", spec.req_id), spec.req_id
        assert spec.req_id not in req_ids, f"duplicate req_id {spec.req_id}"
        req_ids.add(spec.req_id)
        assert spec.out_of_scope_response.startswith("scope_excluded_"), feature
        assert spec.boundary_rule, feature
        refused = evaluate_feature_boundary(feature, {"out_of_scope": True, "payload": {}})
        assert refused["disposition"] == "refused"
        assert refused["req_id"] == spec.req_id
        assert refused["reason"] == spec.out_of_scope_response


def test_unknown_feature_refused() -> None:
    res = evaluate_feature_boundary("nonexistent-feature", {"payload": {}})
    assert res["disposition"] == "refused"
    assert res["reason"] == "unknown_feature"


def test_end_to_end_synthetic_success_across_all_six_phases() -> None:
    results = run_end_to_end_journey(_synthetic_success_journey())
    assert set(results.keys()) == set(PHASES)
    for phase, outcome in results.items():
        assert outcome["disposition"] == "accepted", (phase, outcome)
    assert results["consent"]["compute_opt_in"] is False
    assert results["consent"]["workload_starts"] == 0
    assert results["inventory"]["discovery_state"] == "present"
    assert results["inventory"]["workload_starts"] == 0
    assert results["inventory"]["envelope"]["normalized_value"] is None
    assert results["normalization"]["raw_value"] == {"memory": "32 GiB", "cpu_model": "Synthetic CPU X1"}
    assert results["catalog_match"]["catalog_id"] == "hw-catalog-synthetic-01"
    assert results["correction"]["raw_payload_preserved"] is True
    assert results["export"]["excluded_fields"] == []
    assert results["export"]["exported_records"][0]["device_id"] == "synthetic-device-01"


# ----------------------------------------------------------- per-phase degraded

def test_degraded_consent_revoked_isolates_source() -> None:
    res = evaluate_consent({
        "tenant_id": "synthetic-tenant-01",
        "device_id": "synthetic-device-01",
        "source_id": "osquery",
        "consents": {"osquery": "revoked", "package_manager": "granted"},
    })
    assert res["disposition"] == "degraded"
    assert res["outcome"] == "consent_revoked"
    assert res["admitted_records"] == 0
    assert res["active_sources"] == ["package_manager"]
    assert res["compute_opt_in"] is False


def test_degraded_inventory_preserves_inaccessible_stale_and_conflicting() -> None:
    base = _synthetic_success_journey()["inventory"]
    inaccessible = evaluate_inventory({**base, "source_access": "permission_denied"})
    assert inaccessible["disposition"] == "degraded"
    assert inaccessible["discovery_state"] == "inaccessible"
    assert inaccessible["discovery_state"] != "absent"

    stale = evaluate_inventory({**base, "last_success_age_seconds": 3601, "freshness_seconds": 3600})
    assert stale["disposition"] == "degraded"
    assert stale["discovery_state"] == "stale"

    unsupported = evaluate_inventory({**base, "source_access": "unsupported_platform"})
    assert unsupported["disposition"] == "degraded"
    assert unsupported["discovery_state"] == "unsupported"

    conflicting = evaluate_inventory({**base, "conflicting_reads": True})
    assert conflicting["disposition"] == "degraded"
    assert conflicting["discovery_state"] == "present_conflicting"


def test_degraded_normalization_keeps_unknowns_explicit_and_raw_intact() -> None:
    res = evaluate_normalization({
        "source_id": "boinc",
        "source_record_id": "synthetic-boinc-01",
        "raw_value": {"p_model": "Synthetic BOINC Host"},
        "fields": {
            "architecture": {"missing": True, "unknown_reason": "source_unsupported"},
            "cpu.physical_cores": {"contradictory": True},
        },
    })
    assert res["disposition"] == "degraded"
    assert res["raw_value"] == {"p_model": "Synthetic BOINC Host"}
    assert res["normalized_fields"]["architecture"] == {
        "status": "unknown",
        "value": None,
        "unknown_reason": "source_unsupported",
    }
    assert res["normalized_fields"]["cpu.physical_cores"]["unknown_reason"] == "contradictory"


def test_degraded_catalog_match_keeps_unverified_revision_explicit() -> None:
    unverified = evaluate_catalog_match({
        "target_catalog": "hardware_catalog",
        "catalog_input": {"vendor": "SyntheticVendor", "model": "Synthetic-X1", "revision": "rev-unverified"},
        "revision_verified": False,
        "match_confidence": 0.0,
    })
    assert unverified["disposition"] == "degraded"
    assert unverified["catalog_id"] is None
    assert unverified["match_status"] == "unverified_revision"

    unmatched = evaluate_catalog_match({
        "target_catalog": "software_catalog",
        "catalog_input": {"vendor": "SyntheticPublisher", "product_name": "UnknownTool"},
        "matched_catalog_id": None,
        "match_confidence": 0.0,
    })
    assert unmatched["disposition"] == "degraded"
    assert unmatched["match_status"] == "unmatched"


def test_degraded_correction_preserves_pending_conflict_without_mutating_raw() -> None:
    res = evaluate_correction({
        "actor_persona": "fleet-admin",
        "target_collection": "user_data",
        "tenant_id": "synthetic-tenant-01",
        "record_tenant_id": "synthetic-tenant-01",
        "evidence_verified": False,
    })
    assert res["disposition"] == "degraded"
    assert res["status"] == "pending_verification"
    assert res["conflict_preserved"] is True
    assert res["raw_payload_preserved"] is True


def test_degraded_export_excludes_private_and_tombstoned_devices() -> None:
    priv_res = evaluate_export({
        "actor_persona": "fleet-admin",
        "tenant_id": "synthetic-tenant-01",
        "target_tenant_id": "synthetic-tenant-01",
        "device_id": "synthetic-device-01",
        "deleted_device_ids": [],
        "requested_fields": ["cpu_model", "serial_number", "account_id"],
        "include_private_approved": False,
    })
    assert priv_res["disposition"] == "degraded"
    assert priv_res["reason"] == "private_excluded_pending_owner_review"
    assert priv_res["exported_fields"] == ["cpu_model"]
    assert priv_res["excluded_fields"] == ["serial_number", "account_id"]

    del_res = evaluate_export({
        "actor_persona": "fleet-admin",
        "tenant_id": "synthetic-tenant-01",
        "target_tenant_id": "synthetic-tenant-01",
        "device_id": "synthetic-device-deleted",
        "deleted_device_ids": ["synthetic-device-deleted"],
        "requested_fields": ["cpu_model"],
    })
    assert del_res["disposition"] == "degraded"
    assert del_res["exported_records"] == []
    assert del_res["reason"] == "tombstone_excluded"


# ------------------------------------------------ negative & boundary tests

def test_out_of_scope_failures_across_all_phases() -> None:
    # Consent: compute scheduling under passive consent refused
    c_ref = evaluate_consent({
        "tenant_id": "synthetic-tenant-01",
        "device_id": "synthetic-device-01",
        "purpose": "compute_scheduling",
        "from_passive_consent": True,
    })
    assert c_ref["disposition"] == "refused"
    assert c_ref["reason"] == "scope_excluded_compute_scheduling"

    # Inventory: compute command on passive path refused
    inv_base = _synthetic_success_journey()["inventory"]
    i_ref = evaluate_inventory({**inv_base, "op_log": ["get_host_info", "run_benchmarks"]})
    assert i_ref["disposition"] == "refused"
    assert i_ref["reason"] == "scope_excluded_passive_only"

    # Normalization: zero coercion or raw destruction refused
    n_ref = evaluate_normalization({
        "source_id": "osquery",
        "source_record_id": "synthetic-rec-001",
        "raw_value": {"memory": "unknown"},
        "coerce_missing_to_zero": True,
    })
    assert n_ref["disposition"] == "refused"
    assert n_ref["reason"] == "scope_excluded_fabricated_field"

    # Catalog match: unit keys leaked into catalog refused
    for unit_key in ("serial_number", "device_id", "tenant_id", "user_id", "account_id", "mac_address"):
        m_ref = evaluate_catalog_match({
            "target_catalog": "hardware_catalog",
            "catalog_input": {"vendor": "SyntheticVendor", unit_key: f"synthetic-{unit_key}-01"},
        })
        assert m_ref["disposition"] == "refused"
        assert m_ref["reason"] == "scope_excluded_unit_in_catalog"

    # Correction: auditor mutation and cross-tenant mutation refused
    cor_aud = evaluate_correction({"actor_persona": "auditor", "target_collection": "user_data"})
    assert cor_aud["disposition"] == "refused"
    assert cor_aud["reason"] == "scope_excluded_unauthorized_or_destructive_mutation"

    cor_xt = evaluate_correction({
        "actor_persona": "fleet-admin",
        "target_collection": "user_data",
        "tenant_id": "synthetic-tenant-01",
        "record_tenant_id": "synthetic-tenant-02",
    })
    assert cor_xt["disposition"] == "refused"
    assert cor_xt["reason"] == "scope_excluded_unauthorized_or_destructive_mutation"

    # Export: cross-tenant and curator exports refused
    exp_xt = evaluate_export({
        "actor_persona": "fleet-admin",
        "tenant_id": "synthetic-tenant-01",
        "target_tenant_id": "synthetic-tenant-02",
        "device_id": "synthetic-device-01",
        "requested_fields": ["cpu_model"],
    })
    assert exp_xt["disposition"] == "refused"
    assert exp_xt["reason"] == "scope_excluded_unauthorized_export"

    exp_cur = evaluate_export({
        "actor_persona": "catalog-curator",
        "tenant_id": "synthetic-tenant-01",
        "target_tenant_id": "synthetic-tenant-01",
        "device_id": "synthetic-device-01",
        "requested_fields": ["cpu_model"],
    })
    assert exp_cur["disposition"] == "refused"
    assert exp_cur["reason"] == "scope_excluded_unauthorized_export"


def test_boundary_conditions() -> None:
    inv_base = _synthetic_success_journey()["inventory"]
    # Exact freshness boundary is still present; +1 second is stale
    exact = evaluate_inventory({**inv_base, "last_success_age_seconds": 3600, "freshness_seconds": 3600})
    assert exact["discovery_state"] == "present"
    over = evaluate_inventory({**inv_base, "last_success_age_seconds": 3601, "freshness_seconds": 3600})
    assert over["discovery_state"] == "stale"

    # Zero reported hardware quantity is invalid
    zero_qty = evaluate_normalization({
        "source_id": "osquery",
        "source_record_id": "synthetic-rec-002",
        "raw_value": {"cores": 0},
        "fields": {"cpu.physical_cores": {"value": 0, "unit": "count", "raw": "0"}},
    })
    assert zero_qty["disposition"] == "refused"
    assert zero_qty["reason"] == "zero_or_negative_quantity_invalid"

    # Confidence bounds [0.0, 1.0]
    bad_conf = evaluate_catalog_match({
        "target_catalog": "hardware_catalog",
        "catalog_input": {"vendor": "SyntheticVendor", "model": "Synthetic-X1"},
        "match_confidence": 1.2,
    })
    assert bad_conf["disposition"] == "refused"
    assert bad_conf["reason"] == "invalid_confidence"

    # Missing tenant fails closed
    no_tenant = evaluate_export({
        "actor_persona": "fleet-admin",
        "tenant_id": "",
        "target_tenant_id": "",
        "device_id": "synthetic-device-01",
        "requested_fields": ["cpu_model"],
    })
    assert no_tenant["disposition"] == "refused"
    assert no_tenant["reason"] == "scope_excluded_unauthorized_export"


# ------------------------------------------------------------- doc integrity

def test_doc_links_resolve_and_no_secrets_or_network() -> None:
    doc_text = FUNCTIONAL_DOC.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip()
        if target.startswith(("http", "#")):
            continue
        resolved = (FUNCTIONAL_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "password", "urlopen", "requests.get"):
        assert marker not in doc_text, marker

    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "socket" not in stripped and "urllib" not in stripped and "requests" not in stripped, stripped
