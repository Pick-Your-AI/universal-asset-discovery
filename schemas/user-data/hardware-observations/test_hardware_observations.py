"""Offline tests for the hardware observations contract (#515).

Drives HardwareObservationStore with the synthetic fixture: exact / no /
ambiguous catalog matches, missing model kept explicit, serial-like
exclusion and catalog-boundary redaction, per-field provenance and
confidence, slot/component lineage, type mismatches, and cross-tenant
isolation. Standard library only (Python 3.12+); zero secrets.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # schemas/user-data/hardware-observations -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from hardware_observations import (  # noqa: E402
    SERIAL_LIKE_FIELDS,
    TYPED_FIELDS,
    HardwareObservationStore,
    check_fixture_metadata,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "hardware-observations.json"
OBSERVATIONS_DOC = ROOT / "docs" / "planning" / "tenant-device" / "hardware-observations.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_collection() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["catalog"]["rev-001"]["fact_field"] == "cpu.model"


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "raw_value", "raw_payload"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        store = HardwareObservationStore()  # fresh store per case
        expected = case["expected"]
        disposition, reason = store.admit(case["input"])
        assert disposition == expected["admission"], (case["case_id"], reason)
        if expected["admission"] == "refused":
            assert reason == expected["reason"], case["case_id"]
            continue

        observation_id = case["input"]["observation_id"]
        pointers = store.resolve_catalog(observation_id, fixture["catalog"])
        if "match_status" in expected:
            statuses = {pointer.match_status for pointer in pointers}
            assert expected["match_status"] in statuses, case["case_id"]
            if expected.get("catalog_revision_id") is not None:
                assert any(
                    pointer.catalog_revision_id == expected["catalog_revision_id"]
                    for pointer in pointers
                ), case["case_id"]
            else:
                assert all(
                    pointer.catalog_revision_id is None for pointer in pointers
                ), case["case_id"]
            if "match_confidence" in expected and expected["match_confidence"] is not None:
                assert any(
                    pointer.match_confidence == expected["match_confidence"]
                    for pointer in pointers
                ), case["case_id"]
        if expected.get("value_null"):
            facts = store.facts_for(
                case["input"]["tenant_id"], case["input"]["device_uuid"]
            )
            assert any(fact["value"] is None for fact in facts), case["case_id"]
        if expected.get("slot_preserved"):
            facts = store.facts_for(
                case["input"]["tenant_id"], case["input"]["device_uuid"]
            )
            assert any(
                fact.get("slot") == expected["slot_preserved"] for fact in facts
            ), case["case_id"]
        if "fact_count" in expected:
            facts = store.facts_for(
                case["input"]["tenant_id"], case["input"]["device_uuid"]
            )
            assert len(facts) == expected["fact_count"], case["case_id"]
        if "tenant_a_visible_count" in expected:
            tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
            device_a = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
            assert (
                len(store.facts_for(tenant_a, device_a))
                == expected["tenant_a_visible_count"]
            ), case["case_id"]


def test_no_match_observation_survives() -> None:
    fixture = _fixture()
    store = HardwareObservationStore()
    case = next(c for c in fixture["cases"] if c["case_id"] == "HW-002-NO-MATCH-SURVIVES-WITH-NULL-POINTER")
    disposition, _ = store.admit(case["input"])
    assert disposition == "accepted"
    pointers = store.resolve_catalog(case["input"]["observation_id"], fixture["catalog"])
    assert pointers[0].match_status == "no_match"
    assert pointers[0].catalog_revision_id is None
    facts = store.facts_for(case["input"]["tenant_id"], case["input"]["device_uuid"])
    assert facts and facts[0]["verification_state"] == "unverified"


def test_serial_like_fields_excluded_and_redacted_at_catalog_boundary() -> None:
    fixture = _fixture()
    store = HardwareObservationStore()
    case = next(c for c in fixture["cases"] if c["case_id"] == "HW-005-SERIAL-REDACTED-AT-CATALOG-BOUNDARY")
    disposition, reason = store.admit(case["input"])
    assert (disposition, reason) == ("refused", "serial_like_field_excluded")
    # Boundary projection of an admitted observation never carries unit data.
    good = next(c for c in fixture["cases"] if c["case_id"] == "HW-001-EXACT-CATALOG-MATCH")
    store.admit(good["input"])
    projection = store.to_catalog_projection(good["input"]["observation_id"])
    rendered = json.dumps(projection)
    assert all(field not in rendered for field in SERIAL_LIKE_FIELDS)
    assert "device_uuid" not in rendered and "tenant_id" not in rendered


def test_per_field_provenance_and_confidence_preserved() -> None:
    fixture = _fixture()
    store = HardwareObservationStore()
    case = next(c for c in fixture["cases"] if c["case_id"] == "HW-006-PER-FIELD-PROVENANCE-AND-CONFIDENCE")
    store.admit(case["input"])
    facts = store.facts_for(case["input"]["tenant_id"], case["input"]["device_uuid"])
    assert {fact["field"] for fact in facts} == {"cpu.logical_processors", "memory.bytes"}
    for fact in facts:
        assert fact["provenance"]["source_id"] == "synthetic:boinc"
        assert fact["provenance"]["source_record_id"] == "src-6"
        assert fact["provenance"]["observed_at"] == "2026-06-01T10:25:00Z"
    assert any(fact.get("match_confidence") == 1.0 for fact in facts)


def test_typed_fields_known_map() -> None:
    assert TYPED_FIELDS["cpu.logical_processors"] == "int"
    assert TYPED_FIELDS["memory.bytes"] == "int"
    assert TYPED_FIELDS["cpu.model"] == "str"


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return OBSERVATIONS_DOC.read_text(encoding="utf-8")


def test_doc_input_table_covers_fact_shape() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN input -->", 1)[1].split("<!-- END input -->", 1)[0]
    for phrase in ("observation_id", "tenant_id", "device_uuid", "facts[]",
                   "verification_state", "match_confidence", "slot", "source_record_id"):
        assert phrase in block, phrase


def test_doc_output_table_covers_dispositions() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN output -->", 1)[1].split("<!-- END output -->", 1)[0]
    for phrase in ("accepted", "serial_like_field_excluded", "fact_type_mismatch",
                   "missing_fact_provenance", "exact", "no_match", "ambiguous"):
        assert phrase in block, phrase


def test_doc_records_catalog_boundary_redaction() -> None:
    doc = _doc()
    assert "to_catalog_projection" in doc
    assert "redacted" in doc and "never enter" in doc


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (OBSERVATIONS_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
