"""Offline tests for the conflicting observation handling contract (#446).

Covers conflicting quantities, stale versus current evidence, arrival
order reversal determinism, equally credible facts staying unresolved
and retrievable, different fields never compared, higher confidence
winning at equal time, and late stale evidence never erasing a newer
fact. Standard library only (Python 3.12+); zero secrets; no
__init__.py in this directory (flat import).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from e06_conflicting_observation_handling import (  # noqa: E402
    FactStore,
    check_fixture_metadata,
    preserve_provenance,
)

ROOT = MODULE_DIR.parents[3]  # tests/integration/compute/conflicting-observation-handling -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "conflicting-observation-handling.json"
CONFLICT_DOC = ROOT / "docs" / "planning" / "initial-inventory" / "conflicting-observation-handling.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _store(fixture: dict, case: dict) -> FactStore:
    store = FactStore()
    device_uuid = fixture["device_uuid"]
    for arrival in case["arrivals"]:
        observation = {
            "device_uuid": device_uuid,
            **{k: v for k, v in arrival.items() if k != "device_uuid"},
        }
        store.admit(observation)
    return store


def _resolution(store: FactStore, fixture: dict, case: dict, field: str | None = None) -> dict:
    device_uuid = fixture["device_uuid"]
    if field is None:
        field = str(case["arrivals"][0]["field"])
    return store.resolve(device_uuid, field)


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["cases"]) == 7


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        store = _store(fixture, case)
        resolution = _resolution(store, fixture, case)
        if "resolution" in expected:
            assert resolution["resolution"] == expected["resolution"], case["case_id"]
        if "value" in expected:
            assert resolution["value"] == expected["value"], case["case_id"]
        if "reason" in expected:
            assert resolution["reason"] == expected["reason"], case["case_id"]
        if "facts_retained" in expected:
            assert len(store.retrievable(fixture["device_uuid"], case["arrivals"][0]["field"])) == expected["facts_retained"], case["case_id"]
        if "candidate_values" in expected:
            assert resolution["candidate_values"] == expected["candidate_values"], case["case_id"]
        if "cpu_resolution" in expected:
            cpu = store.resolve(fixture["device_uuid"], "cpu_cores")
            memory = store.resolve(fixture["device_uuid"], "memory_bytes")
            assert cpu["resolution"] == expected["cpu_resolution"], case["case_id"]
            assert cpu["reason"] == expected["cpu_reason"], case["case_id"]
            assert memory["resolution"] == expected["memory_resolution"], case["case_id"]
            assert memory["reason"] == expected["memory_reason"], case["case_id"]
        if "same_as_forward_order" in expected:
            forward = fixture["cases"][0]
            store_forward = _store(fixture, forward)
            forward_resolution = _resolution(store_forward, fixture, forward)
            assert resolution["value"] == forward_resolution["value"], case["case_id"]
            assert resolution["reason"] == forward_resolution["reason"], case["case_id"]
        if "late_fact_retained" in expected:
            retained = store.retrievable(fixture["device_uuid"], "cpu_cores")
            assert len(retained) == 2, case["case_id"]
            assert resolution["value"] == expected["value"], case["case_id"]
        for fact in store.retrievable(fixture["device_uuid"], case["arrivals"][0]["field"]):
            assert preserve_provenance(fact), case["case_id"]
        assert store.control_log == [], case["case_id"]


def test_arrival_order_never_decides() -> None:
    fixture = _fixture()
    forward = next(c for c in fixture["cases"] if c["case_id"] == "CONF-001-CONFLICTING-QUANTITIES-NEWER-WINS")
    reversed_case = next(c for c in fixture["cases"] if c["case_id"] == "CONF-003-ARRIVAL-ORDER-REVERSAL-DETERMINISTIC")
    forward_store = _store(fixture, forward)
    reversed_store = _store(fixture, reversed_case)
    forward_resolution = _resolution(forward_store, fixture, forward)
    reversed_resolution = _resolution(reversed_store, fixture, reversed_case)
    assert forward_resolution["value"] == reversed_resolution["value"]
    assert forward_resolution["reason"] == reversed_resolution["reason"]


def test_equally_credible_facts_retrievable() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "CONF-004-EQUALLY-CREDIBLE-STAYS-UNRESOLVED")
    store = _store(fixture, case)
    resolution = _resolution(store, fixture, case)
    assert resolution["resolution"] == "unresolved"
    assert resolution["reason"] == "equal_credibility"
    facts = store.retrievable(fixture["device_uuid"], "cpu_cores")
    assert {fact["value"] for fact in facts} == {8, 4}


def test_late_stale_evidence_never_erases_newer_fact() -> None:
    fixture = _fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "CONF-007-LATE-STALE-EVIDENCE-CANNOT-ERASE-NEWER")
    store = _store(fixture, case)
    resolution = _resolution(store, fixture, case)
    assert resolution["value"] == 4
    assert resolution["reason"] == "newer_evidence"
    late_fact = store.retrievable(fixture["device_uuid"], "cpu_cores")[-1]
    assert late_fact["value"] == 8
    assert late_fact["observed_at"] == "2026-06-15T12:00:00Z"  # older evidence, arrived late


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return CONFLICT_DOC.read_text(encoding="utf-8")


def test_doc_input_contract_and_rules() -> None:
    doc = _doc()
    inputs = doc.split("<!-- BEGIN input -->", 1)[1].split("<!-- END input -->", 1)[0]
    for phrase in ("device_uuid", "confidence", "observed_at", "ingested_at",
                   "source_record_id", "adapter_version", "schema_version"):
        assert phrase in inputs, phrase
    rules = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    for phrase in ("newer_evidence", "equal_credibility", "single_fact", "Arrival order plays no role", "Nothing is ever deleted"):
        assert phrase in rules, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (CONFLICT_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
