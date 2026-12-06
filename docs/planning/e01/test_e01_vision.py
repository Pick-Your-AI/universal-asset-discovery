"""Offline scope-boundary verification for docs/planning/e01/vision.md (#176).

Replays the charter's two user journeys — a passive-only discovery journey
(in scope) and a compute request (out of scope) — through a minimal
stdlib scope gate, and verifies the charter's boundaries: three-collection
separation, passive-default with separately-consented compute, provenance-
first rules, and the explicit scope exclusions. Standard library only
(Python 3.12+); no network, no secrets.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

VISION_DOC = ROOT / "docs" / "planning" / "e01" / "vision.md"
MANIFEST = ROOT / "project" / "manifest.yaml"
THREE_COLLECTIONS = ROOT / "docs" / "architecture" / "three-collections.md"

READ_OPS = {"get_host_info", "get_state_snapshot", "get_installed_packages", "read_client_state"}
COMPUTE_OPS = {"start_compute", "attach_to_project", "run_benchmarks", "set_resource_ceiling", "set_gpu_mode"}

ENVELOPE_KEYS = {
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_value",
    "normalized_value",
    "match_confidence",
}

FORBIDDEN_UNIT_KEYS = {"serial_number", "unit_serial", "device_id", "device_uuid", "tenant_id", "user_id"}


# --------------------------------------------------------------- scope gate

def decide_scope(journey: dict) -> tuple[str, str]:
    """Classify a journey; returns (decision, reason)."""
    kind = journey.get("kind")
    commands = [op for op in journey.get("op_log", [])]
    if kind == "passive_discovery":
        forbidden = [op for op in commands if op in COMPUTE_OPS]
        if forbidden:
            return "denied", "passive_path_carries_compute_command"
        return "allowed", "passive_discovery"
    if kind == "compute_scheduling":
        return "denied", "scope_excluded_compute_scheduling"
    if kind == "fleet_administration":
        return "denied", "scope_excluded_fleet_administration"
    return "denied", "unknown_journey_kind"


# --------------------------------------------------------- collection rules

def allowed_collection_for_record(record: dict) -> set[str]:
    """Which collections may store a record, per the charter boundaries."""
    allowed = {"user_data"}
    if record.get("catalog_id") and not (FORBIDDEN_UNIT_KEYS & set(record)):
        allowed.add("software_catalog" if record.get("kind") == "software" else "hardware_catalog")
    return allowed


def normalize_observation(observation: dict) -> dict:
    """Provenance-first normalization: raw evidence survives."""
    return {**observation, "normalized_value": observation.get("normalized_value") or observation["raw_value"]}


# ------------------------------------------------------------------ tests

def test_passive_only_journey_is_in_scope() -> None:
    journey = {
        "kind": "passive_discovery",
        "op_log": ["get_host_info", "get_state_snapshot", "read_client_state"],
    }
    decision, reason = decide_scope(journey)
    assert decision == "allowed"
    assert reason == "passive_discovery"
    assert all(op in READ_OPS for op in journey["op_log"])


def test_out_of_scope_compute_request_is_denied() -> None:
    journey = {
        "kind": "compute_scheduling",
        "op_log": ["start_compute", "attach_to_project"],
    }
    decision, reason = decide_scope(journey)
    assert decision == "denied"
    assert reason == "scope_excluded_compute_scheduling"


def test_out_of_scope_fleet_administration_is_denied() -> None:
    journey = {"kind": "fleet_administration", "op_log": ["remote_exec", "enforce_policy"]}
    decision, reason = decide_scope(journey)
    assert decision == "denied"
    assert reason == "scope_excluded_fleet_administration"


def test_passive_journey_carrying_compute_command_is_rejected() -> None:
    journey = {
        "kind": "passive_discovery",
        "op_log": ["get_host_info", "run_benchmarks"],
    }
    decision, reason = decide_scope(journey)
    assert decision == "denied"
    assert reason == "passive_path_carries_compute_command"


def test_catalog_boundary_refuses_unit_keys() -> None:
    unit_record = {
        "kind": "hardware",
        "catalog_id": "catalog-0001",
        "serial_number": "synthetic-serial-01",
    }
    assert allowed_collection_for_record(unit_record) == {"user_data"}
    product_record = {
        "kind": "hardware",
        "catalog_id": "catalog-0001",
        "revision": "rev-2",
    }
    assert allowed_collection_for_record(product_record) == {"user_data", "hardware_catalog"}


def test_provenance_survives_normalization() -> None:
    observation = {
        "source_id": "synthetic-boinc",
        "source_record_id": "obs-001",
        "raw_value": "<host_info><p_vendor>GenuineIntel</p_vendor></host_info>",
    }
    normalized = normalize_observation(observation)
    assert normalized["raw_value"] == observation["raw_value"]
    assert normalized["source_record_id"] == "obs-001"


# ------------------------------------------------------------ charter docs

def _doc() -> str:
    return VISION_DOC.read_text(encoding="utf-8")


def test_charter_names_scope_and_non_goals() -> None:
    doc = _doc()
    for phrase in (
        "user-controlled asset discovery and catalog referencing",
        "not fleet administration",
        "not compute scheduling",
        "global device IDs",
        "four phases",
    ):
        assert phrase in doc, phrase


def test_charter_has_measurable_and_deployment_boundaries() -> None:
    doc = _doc()
    for phrase in (
        "Measurable trust boundaries",
        "Deployment boundaries",
        "Alpha",
        "Beta",
        "Production-readiness",
        "Production",
        "Zero workload starts during inventory",
        "Catalog writers see no units",
    ):
        assert phrase in doc, phrase


def test_charter_records_passive_default_and_separate_opt_in() -> None:
    doc = _doc()
    assert "separate" in doc and "opt-in" in doc and "opt-in" in doc.lower()
    assert "recorded informed consent" in doc
    assert "fails closed" in doc


def test_charter_records_provenance_first_rules() -> None:
    doc = _doc()
    assert "never destroy raw evidence or source provenance" in doc
    for key in ENVELOPE_KEYS:
        assert key in doc, key


def test_charter_documents_three_collections() -> None:
    doc = _doc()
    for name in ("user_data", "hardware_catalog", "software_catalog"):
        assert name in doc, name
    architecture = THREE_COLLECTIONS.read_text(encoding="utf-8")
    assert "PostgreSQL" in architecture
    assert "never destroy raw evidence" in architecture


def test_charter_links_resolve() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (VISION_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_charter_matches_manifest_identity() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    doc = _doc()
    assert manifest["repository"] == "Pick-Your-AI/universal-asset-discovery"
    assert "Pick-Your-AI/universal-asset-discovery" in doc


def test_charter_commits_no_secrets() -> None:
    doc = _doc()
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "password"):
        assert marker not in doc, marker
