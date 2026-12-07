"""Offline stdlib-only contract tests for UAD-E19-WP02-T01 (#1411) and ST01 (#1432).

Verifies docs/architecture/discovery.md against
tests/fixtures/architecture/e19-wp02-discovery-flow.json and the executable
verifier tests/contracts/e19_wp02_draw_trust_boundaries_phased_dat.py:

  - Mermaid diagram explicitly labels tenant boundary, consent gate,
    observed_at and ingested_at timestamps at their respective hops, intake vs
    single-tenant vs shared catalog planes, and unresolved routes.
  - Normative markdown table parity across phased-sources, hop-contracts,
    plane-separation, and edge-checklist.
  - ST01 contract inspection: every boundary maps to a controlling component,
    unknown ownership is explicitly named on unresolved routes, and edge
    checklist covers passive_source, normalization, storage, and readback.
  - T01 testing requirement: walks a sample source record (aligned with
    schemas/observations/v1.json and tests/fixtures/observations/dual-source.json)
    and a rejected cross-tenant read through every depicted hop, plus negative
    mutations for consent, timestamps, tenant spoofing, catalog leaks, and
    unresolved routes.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "architecture" / "discovery.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "architecture" / "e19-wp02-discovery-flow.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp02_draw_trust_boundaries_phased_dat.py"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "e19_wp02_draw_trust_boundaries_phased_dat",
        VERIFIER_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


# --- 1. Doc parity, diagram labels, links, and pinned digests ----------------


def test_discovery_fixture_validates_and_matches_doc_tables_and_diagram() -> None:
    assert v.validate_discovery_flow(copy.deepcopy(FIXTURE)) == []
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []


def test_all_relative_links_in_discovery_doc_resolve_inside_repo() -> None:
    links = [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not match.group(1).strip().startswith(("http://", "https://"))
    ]
    assert links, "expected relative links in discovery.md"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link in discovery.md: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"


def test_diagram_label_negative_mutation_fails_closed() -> None:
    stripped = DOC_TEXT.replace("Consent Gate", "Gate")
    violations = v.verify_diagram_labels(stripped, FIXTURE["diagram_required_labels"])
    assert any(item.startswith("missing_diagram_label:consent_gate:") for item in violations)


def test_pinned_input_digest_mismatch_fails_closed() -> None:
    bad = copy.deepcopy(FIXTURE)
    bad["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    violations = v.verify_pinned_inputs(ROOT, bad)
    assert any(item.startswith("pinned_digest_mismatch:schemas/observations/v1.json:") for item in violations)


# --- 2. ST01 ownership, unresolved routes, and edge checklist ----------------


def test_st01_all_boundaries_map_to_components_and_unresolved_routes_name_unknown_ownership() -> None:
    hops = FIXTURE["hops"]
    assigned = [h for h in hops if h["ownership_status"] == "assigned"]
    unresolved = [h for h in hops if h["ownership_status"] == "unresolved_route"]

    assert len(assigned) == 8
    assert len(unresolved) == 3
    for hop in assigned:
        assert hop["controlling_component"]
        assert hop["primary_owner"] and hop["primary_owner"] != "unknown_ownership"
    for hop in unresolved:
        assert hop["controlling_component"]
        assert hop["primary_owner"] == "unknown_ownership"

    edge_stages = {e["edge_stage"] for e in FIXTURE["edge_checklist"]}
    assert edge_stages == set(v.REQUIRED_EDGE_STAGES)


def test_st01_ownership_negative_mutations_fail_closed() -> None:
    missing_owner = copy.deepcopy(FIXTURE)
    missing_owner["hops"][0]["primary_owner"] = ""
    assert "assigned_hop_missing_owner:H1" in v.validate_discovery_flow(missing_owner)

    hidden_unknown = copy.deepcopy(FIXTURE)
    unresolved_idx = next(
        i for i, h in enumerate(hidden_unknown["hops"]) if h["ownership_status"] == "unresolved_route"
    )
    hidden_unknown["hops"][unresolved_idx]["primary_owner"] = "Unverified Team"
    assert any(
        item.startswith("unresolved_route_must_name_unknown_ownership:")
        for item in v.validate_discovery_flow(hidden_unknown)
    )

    missing_edge = copy.deepcopy(FIXTURE)
    missing_edge["edge_checklist"] = [
        e for e in missing_edge["edge_checklist"] if e["edge_stage"] != "readback"
    ]
    assert "missing_edge_stage:readback" in v.validate_discovery_flow(missing_edge)


# --- 3. T01 sample source record walk through every depicted hop -------------


def test_sample_source_record_matches_schema_and_walks_all_hops() -> None:
    walk = copy.deepcopy(FIXTURE["sample_source_record_walk"])
    boinc_fixture_record = DUAL_SOURCE[0]

    # Verify source-pinned alignment with dual-source.json and v1 observation schema
    assert set(OBS_SCHEMA["required"]) <= set(boinc_fixture_record.keys())
    assert walk["record"]["source_id"] == boinc_fixture_record["source_id"]
    assert walk["record"]["source_record_id"] == boinc_fixture_record["source_record_id"]
    assert walk["record"]["device_id"] == boinc_fixture_record["device_id"]
    assert walk["record"]["observation_id"] == boinc_fixture_record["observation_id"]
    assert walk["record"]["observed_at"] == boinc_fixture_record["observed_at"]
    assert walk["expected_ingested_at"] == boinc_fixture_record["ingested_at"]

    result = v.walk_sample_source_record(FIXTURE, walk)
    assert result["valid"] is True, result
    assert result["visited_hops"] == ["H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8"]
    assert result["persisted_schemas"] == ["user_data"]
    assert result["read_schemas"] == ["hardware_catalog"]
    assert result["observed_at"] == "2026-01-01T00:00:00Z"
    assert result["ingested_at"] == "2026-01-01T00:00:01Z"
    assert result["catalog_id"] is None
    assert result["match_confidence"] is None


def test_sample_walk_preserves_unknown_null_observed_at_and_second_dual_source() -> None:
    fah_fixture_record = DUAL_SOURCE[1]
    walk = copy.deepcopy(FIXTURE["sample_source_record_walk"])
    walk["source_id"] = fah_fixture_record["source_id"]
    walk["source_record_id"] = fah_fixture_record["source_record_id"]
    walk["observation_id"] = fah_fixture_record["observation_id"]
    walk["source_namespace"] = "foldingathome"
    walk["record"] = copy.deepcopy(fah_fixture_record)
    walk["record"]["observed_at"] = None
    walk["record"]["ingested_at"] = None
    for hop in walk["hops"]:
        if "observed_at" in hop:
            hop["observed_at"] = None
        if hop["hop_id"] in ("H4", "H5", "H6", "H7"):
            hop["ingested_at"] = fah_fixture_record["ingested_at"]

    result = v.walk_sample_source_record(FIXTURE, walk)
    assert result["valid"] is True, result
    assert result["observed_at"] is None
    assert result["ingested_at"] == "2026-01-01T00:00:02Z"


@pytest.mark.parametrize(
    ("mutation_name", "mutator", "expected_prefix"),
    [
        (
            "inactive_passive_consent",
            lambda w: w["consent_state"].__setitem__("passive_discovery", "revoked"),
            "passive_discovery_consent_not_active",
        ),
        (
            "compute_opt_in_enabled",
            lambda w: w["consent_state"].__setitem__("compute_participation", "active"),
            "compute_participation_must_remain_off",
        ),
        (
            "hop_compute_opt_in_enabled",
            lambda w: w["hops"][0].__setitem__("compute_opt_in", "active"),
            "compute_opt_in_violation:H1",
        ),
        (
            "workload_key_in_raw_value",
            lambda w: w["record"]["raw_value"].__setitem__("attach_project", "https://example.invalid"),
            "forbidden_workload_key:attach_project",
        ),
        (
            "unit_serial_in_catalog_query",
            lambda w: w["catalog_query_fields"].__setitem__("unit_serial", "SYNTH-SERIAL-001"),
            "unit_or_tenant_key_in_catalog_query:unit_serial",
        ),
        (
            "credential_tenant_mismatch_h2",
            lambda w: w["hops"][1].__setitem__("credential_tenant_id", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            "credential_binding_mismatch",
        ),
        (
            "body_tenant_override_h3",
            lambda w: w["hops"][2].__setitem__("body_tenant_id", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            "body_tenant_mismatch_rejected",
        ),
        (
            "premature_ingested_at_h2",
            lambda w: w["hops"][1].__setitem__("ingested_at", "2026-01-01T00:00:01Z"),
            "premature_ingested_at:H2",
        ),
        (
            "observed_at_copied_from_ingested_at_h5",
            lambda w: w["hops"][4].__setitem__("observed_at", "2026-01-01T00:00:01Z"),
            "observed_at_mutated_or_fabricated:H5",
        ),
        (
            "ingested_at_precedes_observed_at_h4",
            lambda w: w["hops"][3].__setitem__("ingested_at", "2025-12-31T23:59:59Z"),
            "ingested_at_precedes_observed_at:H4",
        ),
        (
            "catalog_write_from_observation_h6",
            lambda w: w["hops"][5].__setitem__("persisted_schema", "hardware_catalog"),
            "catalog_write_from_observation_forbidden:hardware_catalog",
        ),
        (
            "unredacted_raw_payload_h7",
            lambda w: w["hops"][6].__setitem__("raw_evidence_disposition", "full"),
            "h7_raw_payload_must_be_redacted",
        ),
        (
            "tenant_context_leak_on_shared_catalog_h8",
            lambda w: w["hops"][7].__setitem__("tenant_context", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            "h8_shared_catalog_tenant_leak",
        ),
        (
            "executing_unresolved_route",
            lambda w: w["hops"].append({"hop_id": "H_UNRESOLVED_RAW_EXPORT"}),
            "unresolved_route_executed:H_UNRESOLVED_RAW_EXPORT",
        ),
    ],
)
def test_sample_walk_negative_controls_fail_closed(
    mutation_name: str,
    mutator,
    expected_prefix: str,
) -> None:
    walk = copy.deepcopy(FIXTURE["sample_source_record_walk"])
    mutator(walk)
    result = v.walk_sample_source_record(FIXTURE, walk)
    assert result["valid"] is False, f"{mutation_name} unexpectedly succeeded"
    assert result["reason"].startswith(expected_prefix), (mutation_name, result)


# --- 4. T01 rejected cross-tenant read walk through every depicted hop ------


def test_rejected_cross_tenant_read_walk_fails_closed_at_every_hop() -> None:
    walk = copy.deepcopy(FIXTURE["rejected_cross_tenant_read_walk"])
    result = v.walk_rejected_cross_tenant_read(FIXTURE, walk)
    assert result["all_rejected"] is True, result
    assert [s["step_id"] for s in result["steps"]] == [
        "XT-01-PATH-MISMATCH",
        "XT-02-OBJECT-ID-PROBE",
        "XT-03-RLS-TENANT-B",
        "XT-04-RLS-EMPTY-CONTEXT",
        "XT-05-RAW-ENVELOPE-DENIED",
        "XT-06-CATALOG-WITH-TENANT-CONTEXT",
    ]
    for step_res in result["steps"]:
        assert step_res["allowed"] is False
        assert step_res["rows_returned"] == 0
        assert step_res["matched_expectation"] is True


def test_legitimate_same_tenant_read_and_tenant_free_catalog_read_succeed() -> None:
    stored = FIXTURE["rejected_cross_tenant_read_walk"]["stored_rows"]
    same_tenant = v.evaluate_cross_tenant_read_step(
        stored,
        {
            "plane": "private_user_device",
            "principal_tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "path_tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "request_context_tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "object_id": "fa58fb8a-6f0c-4dfe-8d2d-ea111e7c5fae",
            "db_role": "uad_tenant_reader",
            "target_table": "observations",
        },
    )
    assert same_tenant == {"allowed": True, "http_status": 200, "code": "OK", "rows_returned": 1}

    tenant_free_catalog = v.evaluate_cross_tenant_read_step(
        stored,
        {
            "plane": "shared_catalog",
            "tenant_context": None,
        },
    )
    assert tenant_free_catalog["allowed"] is True
    assert tenant_free_catalog["http_status"] == 200


# --- 5. Synthetic-only and secret hygiene -----------------------------------


def test_deliverables_remain_synthetic_and_free_of_secrets_or_local_paths() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False

    for path in (DOC_PATH, FIXTURE_PATH, VERIFIER_PATH):
        raw = path.read_text(encoding="utf-8")
        assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", raw), path
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), path
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), path
        assert "/Users/" not in raw and "/home/" not in raw, path
