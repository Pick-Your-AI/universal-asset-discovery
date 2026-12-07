"""Offline contract tests for UAD-E08-WP27-T01-ST01 (#627).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/catalog-history.json`` against
``schemas/hardware-catalog/catalog-history/e08_wp27_catalog_history.py`` and
verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 14 documented ST01/T01 cases (``HCH-001-REGISTER-PRODUCT-AND-REVISION``
  through ``HCH-014-IMMUTABLE-LEDGER-AND-MALFORMED-OPS-REFUSED``) replayed
  against ``HardwareCatalogHistoryStore`` and validated against
  ``schema.v1.json`` with exact expected outcomes and refusal reasons
- Append-only immutable transition ledger with zero mutation on refused ops,
  non-mutating read return copies, and automatic ``supersedes_event_id``
- Bitemporal semantics separating ``effective_at`` (valid time) from
  ``ingested_at`` (monotonic transaction time): late specification update
  replay, deterministic ``(effective_at, ingested_at, seq)`` folding,
  time-travel reconstruction, and canonical as-of snapshot comparison
- Referential resolvability of historical product IDs, revision IDs, and
  ``snapshot_id`` values across corrections, lifecycle transitions,
  supersessions, transitive merges, and unmerges
- Explicit ``unverified`` / ``unknown`` specs, ``unresolved`` revisions,
  approved vs. unapproved licensing states, zero published source bytes, and
  strict ``hardware_catalog`` collection boundaries (with structural 4-hex PCI
  ``device_id`` exemption)

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-history.json"
)
MODULE_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "catalog-history"
    / "e08_wp27_catalog_history.py"
)
SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "catalog-history" / "schema.v1.json"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "catalog-history"
    / "test_e08_wp27_catalog_history.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-history.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP27-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP27-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "HCH-001-REGISTER-PRODUCT-AND-REVISION",
    "HCH-002-LATE-SPECIFICATION-UPDATE-BITEMPORAL",
    "HCH-003-MERGE-AND-UNMERGE-WITH-SNAPSHOT-COMPARE",
    "HCH-004-CORRECTION-WITHOUT-MUTATING-HISTORY",
    "HCH-005-LIFECYCLE-TRANSITION-AND-SUPERSESSION",
    "HCH-006-SNAPSHOT-ID-REFERENTIAL-RESOLUTION",
    "HCH-007-REDIRECT-CYCLE-AND-INVALID-UNMERGE-REFUSED",
    "HCH-008-STALE-VERSION-AND-INVALID-TRANSITION-REFUSED",
    "HCH-009-TEMPORAL-GUARDS-INGEST-REGRESSION-AND-EFFECTIVE-BEFORE-CREATION",
    "HCH-010-UNPROVEN-SPECS-AND-REVISION-STATUS-EXPLICIT",
    "HCH-011-UNAPPROVED-LICENSE-AND-SOURCE-BYTES-REFUSED",
    "HCH-012-COLLECTION-BOUNDARY-AND-UNIT-KEYS-REFUSED",
    "HCH-013-SMBIOS-PLACEHOLDER-AND-UNKNOWN-SUBJECT-REFUSED",
    "HCH-014-IMMUTABLE-LEDGER-AND-MALFORMED-OPS-REFUSED",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ftplib", "ssl"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a Python module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HCH_MOD = _load_module("uad_e08_wp27_st01_catalog_history", MODULE_PATH)

ALL_LICENSE_STATES: frozenset[str] = _HCH_MOD.ALL_LICENSE_STATES
ALL_REDISTRIBUTION_STATUSES: frozenset[str] = _HCH_MOD.ALL_REDISTRIBUTION_STATUSES
APPROVED_LICENSE_STATES: frozenset[str] = _HCH_MOD.APPROVED_LICENSE_STATES
APPROVED_REDISTRIBUTION_STATUSES: frozenset[str] = _HCH_MOD.APPROVED_REDISTRIBUTION_STATUSES
COLLECTION: str = _HCH_MOD.COLLECTION
CONTRACT_VERSION: str = _HCH_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: frozenset[str] = _HCH_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _HCH_MOD.FORBIDDEN_KEY_SUBSTRINGS
SMBIOS_PLACEHOLDERS: frozenset[str] = _HCH_MOD.SMBIOS_PLACEHOLDERS
SOURCE_BYTE_KEYS: frozenset[str] = _HCH_MOD.SOURCE_BYTE_KEYS
UNAPPROVED_LICENSE_STATES: frozenset[str] = _HCH_MOD.UNAPPROVED_LICENSE_STATES
HardwareCatalogHistoryStore = _HCH_MOD.HardwareCatalogHistoryStore
compute_canonical_digest = _HCH_MOD.compute_canonical_digest
find_forbidden_keys = _HCH_MOD.find_forbidden_keys
find_unapproved_source_bytes = _HCH_MOD.find_unapproved_source_bytes

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _prov(
    *,
    source_id: str = "src-synth-example",
    source_record_id: str = "rec-synth-example-01",
    claim_origin: str = "submitted",
    recorded_by: str = "curator:synthetic-tester",
    evidence_ref: str | None = None,
) -> dict[str, Any]:
    prov: dict[str, Any] = {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "claim_origin": claim_origin,
        "recorded_by": recorded_by,
    }
    if evidence_ref is not None:
        prov["evidence_ref"] = evidence_ref
    return prov


def _base_register_product(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "subject_id": "uad-hw-prod:synth-example-prod",
        "manufacturer_id": "mfr-synth-example",
        "display_name": "Synthetic Example Product",
        "category": "cpu",
        "snapshot_id": "snap-synth-example-001",
        "effective_at": "2026-01-01T00:00:00Z",
        "ingested_at": "2026-01-01T01:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "spdx_license": "Synthetic-Test",
        "terms": None,
        "published": False,
        "provenance": _prov(),
    }
    op.update(overrides)
    return op


def _assert_event_conforms(ev: dict[str, Any], schema: dict[str, Any]) -> None:
    defs = schema["$defs"]
    ev_req = set(defs["history_event"]["required"])
    prov_req = set(defs["provenance"]["required"])
    assert set(ev.keys()) == ev_req
    assert isinstance(ev["seq"], int) and ev["seq"] >= 1
    assert isinstance(ev["event_id"], str) and ev["event_id"]
    assert ev["event_type"] in defs["event_type"]["enum"]
    assert ev["subject_kind"] in defs["subject_kind"]["enum"]
    assert isinstance(ev["subject_id"], str) and ev["subject_id"]
    assert isinstance(ev["subject_version"], int) and ev["subject_version"] >= 1
    assert isinstance(ev["snapshot_id"], str) and ev["snapshot_id"]
    assert isinstance(ev["effective_at"], str) and ev["effective_at"]
    assert isinstance(ev["ingested_at"], str) and ev["ingested_at"]
    assert ev["license_state"] in defs["license_state"]["enum"]
    assert ev["redistribution_status"] in defs["redistribution_status"]["enum"]
    assert ev["source_bytes_published"] is False
    assert prov_req <= set(ev["provenance"].keys())
    assert set(ev["provenance"].keys()) <= set(defs["provenance"]["properties"].keys())
    assert ev["provenance"]["claim_origin"] in defs["claim_origin"]["enum"]
    assert isinstance(ev["payload"], dict)


def _assert_subject_state_conforms(sub: dict[str, Any], schema: dict[str, Any]) -> None:
    defs = schema["$defs"]
    sub_req = set(defs["subject_state"]["required"])
    spec_req = set(defs["spec_entry"]["required"])
    assert set(sub.keys()) == sub_req
    assert sub["subject_kind"] in defs["subject_kind"]["enum"]
    assert sub["category"] in defs["category"]["enum"]
    assert sub["status"] in defs["subject_status"]["enum"]
    assert isinstance(sub["folded_version"], int) and sub["folded_version"] >= 1
    assert isinstance(sub["ledger_version"], int) and sub["ledger_version"] >= 1
    assert sub["source_bytes_published"] is False
    assert isinstance(sub["published"], bool)
    assert sub["license_state"] in defs["license_state"]["enum"]
    assert sub["redistribution_status"] in defs["redistribution_status"]["enum"]
    if sub["revision_status"] is not None:
        assert sub["revision_status"] in defs["revision_status"]["enum"]
    for spec_name, spec in sub["specs"].items():
        assert set(spec.keys()) == spec_req, spec_name
        assert spec["verification_state"] in defs["verification_state"]["enum"]


def _assert_snapshot_conforms(snap: dict[str, Any], schema: dict[str, Any]) -> None:
    snap_schema = schema["$defs"]["canonical_snapshot"]
    assert set(snap.keys()) == set(snap_schema["required"])
    assert snap["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert snap["collection"] == COLLECTION == "hardware_catalog"
    assert snap["source_bytes_published"] is False
    assert HEX64_RE.fullmatch(snap["catalog_digest"])
    assert snap["subject_count"] == len(snap["subjects"])
    for sid, sub in snap["subjects"].items():
        assert sub["subject_id"] == sid
        _assert_subject_state_conforms(sub, schema)


def _assert_document_conforms(doc: dict[str, Any], schema: dict[str, Any]) -> None:
    assert set(doc.keys()) == set(schema["required"])
    assert doc["contract_version"] == CONTRACT_VERSION
    assert doc["collection"] == COLLECTION
    assert doc["source_bytes_published"] is False
    for idx, ev in enumerate(doc["events"], start=1):
        assert ev["seq"] == idx
        _assert_event_conforms(ev, schema)
    for sid, sub in doc["subjects"].items():
        assert sub["subject_id"] == sid
        _assert_subject_state_conforms(sub, schema)


def _assert_op_expectation(
    case_id: str,
    idx: int,
    expect: dict[str, Any],
    res: dict[str, Any],
    *,
    ledger_mutated: bool | None = None,
) -> None:
    assert res["disposition"] == expect["disposition"], f"{case_id} op[{idx}]: {res}"
    assert res["reason"] == expect["reason"], f"{case_id} op[{idx}]: {res}"

    if expect["disposition"] == "refused":
        assert "event" not in res, f"{case_id} op[{idx}]"
        if ledger_mutated is not None:
            assert ledger_mutated is False, f"{case_id} op[{idx}]: refused op mutated store"
        if "current_version" in expect:
            assert res["current_version"] == expect["current_version"], case_id
        return

    assert res["collection"] == COLLECTION, case_id
    assert res["source_bytes_published"] is False, case_id
    if "source_bytes_published" in expect:
        assert res["source_bytes_published"] is expect["source_bytes_published"], case_id

    ev = res.get("event")
    if ev is not None:
        _assert_event_conforms(ev, SCHEMA)
        assert find_forbidden_keys(ev) == [], case_id
        assert find_unapproved_source_bytes(ev) == [], case_id
        if "event_type" in expect:
            assert ev["event_type"] == expect["event_type"], case_id
        if "subject_version" in expect:
            assert ev["subject_version"] == expect["subject_version"], case_id

    if "resolvable" in expect:
        assert res["resolvable"] is expect["resolvable"], case_id
    if "canonical_id" in expect:
        assert res["canonical_id"] == expect["canonical_id"], case_id
    if "redirect_chain" in expect:
        assert res["redirect_chain"] == expect["redirect_chain"], case_id
    if "status" in expect:
        assert res["status"] == expect["status"], case_id
    if "subject_ids" in expect:
        assert res["subject_ids"] == expect["subject_ids"], case_id
    if "folded_version" in expect:
        assert res["folded_version"] == expect["folded_version"], case_id
    if "event_count" in expect:
        assert res["event_count"] == expect["event_count"], case_id
    if "first_event_display_name" in expect:
        assert res["events"][0]["payload"]["display_name"] == expect["first_event_display_name"]

    hist_rec = res.get("historical_record") or res.get("view") or {}
    if hist_rec:
        _assert_subject_state_conforms(hist_rec, SCHEMA)
    if "canonical_record" in res:
        _assert_subject_state_conforms(res["canonical_record"], SCHEMA)

    if "revision_status" in expect:
        assert hist_rec["revision_status"] == expect["revision_status"], case_id
    if "revision_label" in expect:
        assert hist_rec["revision_label"] == expect["revision_label"], case_id
    if "superseded_by" in expect:
        assert hist_rec["superseded_by"] == expect["superseded_by"], case_id
    if "display_name" in expect:
        assert hist_rec["display_name"] == expect["display_name"], case_id
    if "spec_tdp_value" in expect:
        assert hist_rec["specs"]["tdp"]["value"] == expect["spec_tdp_value"], case_id
        assert hist_rec["specs"]["tdp"]["verification_state"] == expect["spec_tdp_state"], case_id
    if "has_boost_clock" in expect:
        assert ("boost_clock_mhz" in hist_rec["specs"]) is expect["has_boost_clock"], case_id

    if "equal" in expect:
        assert res["equal"] is expect["equal"], case_id
        _assert_snapshot_conforms(res["left_snapshot"], SCHEMA)
        _assert_snapshot_conforms(res["right_snapshot"], SCHEMA)
    if "changed_subject_ids" in expect:
        assert sorted(res["changed_subjects"].keys()) == expect["changed_subject_ids"], case_id


def _replay_case(case: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    store = HardwareCatalogHistoryStore()
    results: list[dict[str, Any]] = []
    for idx, (op, expect) in enumerate(zip(case["ops"], case["expects"])):
        before_events = copy.deepcopy(store.events)
        before_doc = store.export_document()
        res = copy.deepcopy(store.apply(copy.deepcopy(op)))
        ledger_mutated = (store.events != before_events) or (store.export_document() != before_doc)
        _assert_op_expectation(
            case["case_id"],
            idx,
            expect,
            res,
            ledger_mutated=ledger_mutated,
        )
        results.append(res)
    doc = store.export_document()
    _assert_document_conforms(doc, SCHEMA)
    assert find_forbidden_keys(doc) == [], case["case_id"]
    assert find_unapproved_source_bytes(doc) == [], case["case_id"]
    return results, doc


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "schemas" / "hardware-catalog",
        ROOT / "schemas" / "hardware-catalog" / "catalog-history",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_no_secrets_in_deliverables() -> None:
    for py_path in (MODULE_PATH, Path(__file__).resolve()):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".")[0]
                    assert top_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                        f"forbidden import {alias.name} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_mod = node.module.split(".")[0]
                assert top_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                    f"forbidden import {node.module} in {py_path}"
                )

    for text_path in (FIXTURE_PATH, MODULE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"

    # Verify positive/accepted fixture ops never introduce forbidden unit/tenant keys or source bytes
    for case in CASES:
        for op, expect in zip(case["ops"], case["expects"]):
            if expect["disposition"] == "accepted":
                assert find_forbidden_keys(op) == [], case["case_id"]
                assert find_unapproved_source_bytes(op) == [], case["case_id"]


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.hardware-catalog.catalog-history.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["ops"], list) and case["ops"]
        assert isinstance(case["expects"], list) and len(case["ops"]) == len(case["expects"])
        for expect in case["expects"]:
            assert expect["disposition"] in {"accepted", "refused"}
            assert isinstance(expect["reason"], str) and expect["reason"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-history.json" in prompt_text
    assert "catalog-history.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    # Deterministic SHA-256 fixture digest and replay determinism
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert HEX64_RE.fullmatch(digest_1)

    first_run = [_replay_case(c) for c in CASES]
    second_run = [_replay_case(c) for c in CASES]
    assert first_run == second_run


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_isolated(case_id: str) -> None:
    """Replay each planned ST01 fixture case in an isolated store and verify all expects."""
    _replay_case(CASES_BY_ID[case_id])


# -------------------------------------------------------- ST01 invariant & edge checks


def test_bitemporal_late_spec_update_full_snapshots_and_tie_breaking() -> None:
    store = HardwareCatalogHistoryStore()
    assert store.apply(_base_register_product(
        subject_id="uad-hw-prod:synth-bitemp-1",
        snapshot_id="snap-bitemp-1",
        effective_at="2026-01-10T00:00:00Z",
        ingested_at="2026-01-10T01:00:00Z",
        specs=[
            {
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 120,
                "unit": "W",
                "condition": {"profile": "base"},
                "verification_state": "unverified",
            }
        ],
    ))["disposition"] == "accepted"

    # Future-effective spec update ingested in February
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "spec_update",
        "subject_id": "uad-hw-prod:synth-bitemp-1",
        "snapshot_id": "snap-bitemp-2",
        "effective_at": "2026-03-01T00:00:00Z",
        "ingested_at": "2026-02-01T00:00:00Z",
        "provenance": _prov(source_record_id="rec-bitemp-2"),
        "specs": [
            {
                "spec_name": "boost_clock_mhz",
                "spec_type": "frequency",
                "value": 2400,
                "unit": "MHz",
                "condition": {},
                "verification_state": "verified",
            }
        ],
    })["disposition"] == "accepted"

    # Late spec update effective Jan 20, ingested April 1
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "spec_update",
        "subject_id": "uad-hw-prod:synth-bitemp-1",
        "snapshot_id": "snap-bitemp-3",
        "effective_at": "2026-01-20T00:00:00Z",
        "ingested_at": "2026-04-01T00:00:00Z",
        "provenance": _prov(source_record_id="rec-bitemp-3"),
        "specs": [
            {
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 135,
                "unit": "W",
                "condition": {"profile": "sustained"},
                "verification_state": "verified",
            }
        ],
    })["disposition"] == "accepted"

    # Same effective_at tie-break by (effective_at, ingested_at, seq)
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "spec_update",
        "subject_id": "uad-hw-prod:synth-bitemp-1",
        "snapshot_id": "snap-bitemp-4",
        "effective_at": "2026-01-20T00:00:00Z",
        "ingested_at": "2026-04-02T00:00:00Z",
        "provenance": _prov(source_record_id="rec-bitemp-4"),
        "specs": [
            {
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 140,
                "unit": "W",
                "condition": {"profile": "sustained"},
                "verification_state": "verified",
            }
        ],
    })["disposition"] == "accepted"

    # Before creation -> not_yet_effective
    pre = store.apply({
        "operation": "as_of_view",
        "subject_id": "uad-hw-prod:synth-bitemp-1",
        "effective_at": "2026-01-05T00:00:00Z",
    })
    assert pre == {
        "disposition": "refused",
        "reason": "not_yet_effective",
        "subject_id": "uad-hw-prod:synth-bitemp-1",
    }

    # Full catalog as_of_view (no subject_id) before vs after late ingestion
    snap_before = store.apply({
        "operation": "as_of_view",
        "effective_at": "2026-02-15T00:00:00Z",
        "ingested_at": "2026-03-01T00:00:00Z",
    })
    assert snap_before["disposition"] == "accepted"
    _assert_snapshot_conforms(snap_before["snapshot"], SCHEMA)
    assert snap_before["snapshot"]["subject_count"] == 1
    assert snap_before["snapshot"]["subjects"]["uad-hw-prod:synth-bitemp-1"]["specs"]["tdp"]["value"] == 120

    snap_after = store.apply({
        "operation": "as_of_view",
        "effective_at": "2026-02-15T00:00:00Z",
        "ingested_at": "2026-04-05T00:00:00Z",
    })
    assert snap_after["disposition"] == "accepted"
    _assert_snapshot_conforms(snap_after["snapshot"], SCHEMA)
    assert snap_after["snapshot"]["subjects"]["uad-hw-prod:synth-bitemp-1"]["specs"]["tdp"]["value"] == 140
    assert snap_before["snapshot"]["catalog_digest"] != snap_after["snapshot"]["catalog_digest"]

    # Mutating returned snapshot/view does not mutate store
    snap_after["snapshot"]["subjects"]["uad-hw-prod:synth-bitemp-1"]["display_name"] = "TAMPERED"
    recheck = store.apply({"operation": "as_of_view", "subject_id": "uad-hw-prod:synth-bitemp-1"})
    assert recheck["view"]["display_name"] == "Synthetic Example Product"

    # Full catalog as_of_view without effective_at is refused with invalid_timestamp
    assert store.apply({"operation": "as_of_view"}) == {
        "disposition": "refused",
        "reason": "invalid_timestamp",
    }
    assert store.apply({
        "operation": "as_of_view",
        "effective_at": "2026-02-15T00:00:00Z",
        "ingested_at": "bad-ts",
    }) == {"disposition": "refused", "reason": "invalid_timestamp"}
    assert store.apply({
        "operation": "compare_snapshots",
        "left": {"effective_at": "bad-ts"},
        "right": {"effective_at": "2026-02-15T00:00:00Z"},
    }) == {"disposition": "refused", "reason": "invalid_timestamp"}


def test_transitive_merge_unmerge_supersede_and_snapshot_lookup() -> None:
    store = HardwareCatalogHistoryStore()
    for idx, sid in enumerate(
        ("uad-hw-prod:synth-chain-a", "uad-hw-prod:synth-chain-b", "uad-hw-prod:synth-chain-c"),
        start=1,
    ):
        assert store.apply(_base_register_product(
            subject_id=sid,
            display_name=f"Chain Product {idx}",
            snapshot_id=f"snap-chain-{idx}",
            effective_at=f"2026-01-0{idx}T00:00:00Z",
            ingested_at=f"2026-01-0{idx}T01:00:00Z",
            provenance=_prov(source_record_id=f"rec-chain-{idx}"),
        ))["disposition"] == "accepted"

    # Merge A -> B on Feb 1, then B -> C on Feb 5
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "merge",
        "subject_id": "uad-hw-prod:synth-chain-a",
        "target_id": "uad-hw-prod:synth-chain-b",
        "merge_id": "merge-chain-ab",
        "snapshot_id": "snap-chain-m1",
        "effective_at": "2026-02-01T00:00:00Z",
        "ingested_at": "2026-02-01T01:00:00Z",
        "reason": "Merge A into B",
        "provenance": _prov(source_record_id="rec-chain-m1"),
    })["disposition"] == "accepted"

    # Already merged A cannot merge again while active merge exists
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "merge",
        "subject_id": "uad-hw-prod:synth-chain-a",
        "target_id": "uad-hw-prod:synth-chain-c",
        "merge_id": "merge-chain-ac",
        "snapshot_id": "snap-chain-m-dup",
        "effective_at": "2026-02-02T00:00:00Z",
        "ingested_at": "2026-02-02T01:00:00Z",
        "reason": "Double merge",
        "provenance": _prov(source_record_id="rec-chain-m-dup"),
    }) == {"disposition": "refused", "reason": "already_merged"}

    # Merged subject cannot undergo lifecycle transition
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "transition",
        "subject_id": "uad-hw-prod:synth-chain-a",
        "to_state": "deprecated",
        "snapshot_id": "snap-chain-bad-tr",
        "effective_at": "2026-02-03T00:00:00Z",
        "ingested_at": "2026-02-03T01:00:00Z",
        "provenance": _prov(source_record_id="rec-chain-bad-tr"),
    }) == {"disposition": "refused", "reason": "invalid_transition"}

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "merge",
        "subject_id": "uad-hw-prod:synth-chain-b",
        "target_id": "uad-hw-prod:synth-chain-c",
        "merge_id": "merge-chain-bc",
        "snapshot_id": "snap-chain-m2",
        "effective_at": "2026-02-05T00:00:00Z",
        "ingested_at": "2026-02-05T01:00:00Z",
        "reason": "Merge B into C",
        "provenance": _prov(source_record_id="rec-chain-m2"),
    })["disposition"] == "accepted"

    # Resolve A before merge, mid-chain (Feb 2), and full chain (Feb 10)
    res_pre = store.apply({
        "operation": "resolve_id",
        "catalog_id": "uad-hw-prod:synth-chain-c",
        "effective_at": "2026-01-02T00:00:00Z",
    })
    assert res_pre["disposition"] == "accepted"
    assert res_pre["reason"] == "not_yet_effective"
    assert res_pre["resolvable"] is False
    assert res_pre["known_in_ledger"] is True

    res_feb2 = store.apply({
        "operation": "resolve_id",
        "catalog_id": "uad-hw-prod:synth-chain-a",
        "effective_at": "2026-02-02T00:00:00Z",
    })
    assert res_feb2["canonical_id"] == "uad-hw-prod:synth-chain-b"
    assert res_feb2["redirect_chain"] == [
        "uad-hw-prod:synth-chain-a",
        "uad-hw-prod:synth-chain-b",
    ]

    res_feb10 = store.apply({
        "operation": "resolve_id",
        "catalog_id": "uad-hw-prod:synth-chain-a",
        "effective_at": "2026-02-10T00:00:00Z",
    })
    assert res_feb10["canonical_id"] == "uad-hw-prod:synth-chain-c"
    assert res_feb10["redirect_chain"] == [
        "uad-hw-prod:synth-chain-a",
        "uad-hw-prod:synth-chain-b",
        "uad-hw-prod:synth-chain-c",
    ]

    # Unmerge B from C on Mar 1 -> A now resolves to B while pre-unmerge time travel still resolves to C
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "unmerge",
        "subject_id": "uad-hw-prod:synth-chain-b",
        "merge_id": "merge-chain-bc",
        "snapshot_id": "snap-chain-u1",
        "effective_at": "2026-03-01T00:00:00Z",
        "ingested_at": "2026-03-01T01:00:00Z",
        "reason": "Separate B from C",
        "provenance": _prov(source_record_id="rec-chain-u1"),
    })["disposition"] == "accepted"

    res_mar5 = store.apply({
        "operation": "resolve_id",
        "catalog_id": "uad-hw-prod:synth-chain-a",
        "effective_at": "2026-03-05T00:00:00Z",
    })
    assert res_mar5["canonical_id"] == "uad-hw-prod:synth-chain-b"
    assert res_mar5["redirect_chain"] == [
        "uad-hw-prod:synth-chain-a",
        "uad-hw-prod:synth-chain-b",
    ]

    # Pre-unmerge still yields C
    res_past = store.apply({
        "operation": "resolve_id",
        "catalog_id": "uad-hw-prod:synth-chain-a",
        "effective_at": "2026-02-10T00:00:00Z",
    })
    assert res_past["canonical_id"] == "uad-hw-prod:synth-chain-c"

    # Snapshot lookup with bitemporal filter & invalid lookup_type
    snap_ok = store.apply({
        "operation": "resolve_id",
        "lookup_type": "snapshot",
        "catalog_id": "snap-chain-m2",
        "effective_at": "2026-02-05T00:00:00Z",
    })
    assert snap_ok["disposition"] == "accepted"
    assert snap_ok["subject_ids"] == ["uad-hw-prod:synth-chain-b"]

    assert store.apply({
        "operation": "resolve_id",
        "lookup_type": "snapshot",
        "catalog_id": "snap-chain-m2",
        "effective_at": "2026-02-01T00:00:00Z",
    }) == {"disposition": "refused", "reason": "unknown_snapshot"}

    assert store.apply({
        "operation": "resolve_id",
        "lookup_type": "invalid_type",
        "catalog_id": "snap-chain-m2",
    }) == {"disposition": "refused", "reason": "invalid_operation_shape"}

    # Supersede self-cycle and unknown replacement refused
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "supersede",
        "subject_id": "uad-hw-prod:synth-chain-c",
        "replaced_by": "uad-hw-prod:synth-chain-c",
        "snapshot_id": "snap-sup-self",
        "effective_at": "2026-03-05T00:00:00Z",
        "ingested_at": "2026-03-05T01:00:00Z",
        "reason": "Self supersede",
        "provenance": _prov(source_record_id="rec-sup-self"),
    }) == {"disposition": "refused", "reason": "redirect_cycle"}

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "supersede",
        "subject_id": "uad-hw-prod:synth-chain-c",
        "replaced_by": "uad-hw-prod:synth-nonexistent",
        "snapshot_id": "snap-sup-unk",
        "effective_at": "2026-03-05T00:00:00Z",
        "ingested_at": "2026-03-05T01:00:00Z",
        "reason": "Missing target",
        "provenance": _prov(source_record_id="rec-sup-unk"),
    }) == {"disposition": "refused", "reason": "unknown_subject"}


def test_corrections_immutability_and_optimistic_concurrency() -> None:
    store = HardwareCatalogHistoryStore()
    reg = store.apply(_base_register_product(
        subject_id="uad-hw-prod:synth-corr-1",
        license_state="rights_cleared_cc0",
        redistribution_status="cleared",
        spdx_license="CC0-1.0",
        terms="Cleared Synthetic CC0 Terms",
        published=True,
    ))
    assert reg["disposition"] == "accepted"
    first_event_id = reg["event"]["event_id"]

    # Mutating returned event never mutates ledger
    reg["event"]["payload"]["display_name"] = "TAMPERED"
    hist = store.apply({"operation": "get_history", "subject_id": "uad-hw-prod:synth-corr-1"})
    assert hist["events"][0]["payload"]["display_name"] == "Synthetic Example Product"

    # Unknown field in changes refused
    bad_field = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "correct",
        "subject_id": "uad-hw-prod:synth-corr-1",
        "snapshot_id": "snap-corr-bad-field",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "reason_code": "bad_field",
        "reason": "Attempt disallowed field",
        "changes": {"manufacturer_id": "mfr-other"},
        "provenance": _prov(source_record_id="rec-corr-bad"),
    })
    assert bad_field == {
        "disposition": "refused",
        "reason": "invalid_operation_shape",
        "unknown_fields": ["manufacturer_id"],
    }

    # Changing revision_status on a product refused
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "correct",
        "subject_id": "uad-hw-prod:synth-corr-1",
        "snapshot_id": "snap-corr-bad-rev",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "reason_code": "bad_rev",
        "reason": "Revision field on product",
        "changes": {"revision_status": "evidenced", "revision_label": "A0"},
        "provenance": _prov(source_record_id="rec-corr-rev"),
    }) == {"disposition": "refused", "reason": "invalid_revision_state"}

    # Correction downgrading license automatically sets supersedes_event_id and unpublishes
    corr = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "correct",
        "subject_id": "uad-hw-prod:synth-corr-1",
        "expected_version": 1,
        "snapshot_id": "snap-corr-2",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "reason_code": "license_audit",
        "reason": "Mark license unapproved pending review",
        "changes": {
            "license_state": "unapproved_proprietary",
            "redistribution_status": "restricted",
        },
        "provenance": _prov(source_record_id="rec-corr-2"),
    })
    assert corr["disposition"] == "accepted"
    assert corr["event"]["supersedes_event_id"] == first_event_id
    assert corr["event"]["subject_version"] == 2

    view = store.apply({"operation": "as_of_view", "subject_id": "uad-hw-prod:synth-corr-1"})
    assert view["view"]["published"] is False
    assert view["view"]["license_state"] == "unapproved_proprietary"

    # Non-integer expected_version refused
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "correct",
        "subject_id": "uad-hw-prod:synth-corr-1",
        "expected_version": True,
        "snapshot_id": "snap-corr-bool",
        "effective_at": "2026-01-03T00:00:00Z",
        "ingested_at": "2026-01-03T01:00:00Z",
        "reason_code": "bad_ver",
        "reason": "Bool version",
        "changes": {"display_name": "Nope"},
        "provenance": _prov(source_record_id="rec-corr-bool"),
    }) == {"disposition": "refused", "reason": "invalid_operation_shape"}


def test_unproven_specs_revisions_licensing_and_boundary_variants() -> None:
    store = HardwareCatalogHistoryStore()
    assert store.apply(_base_register_product(
        subject_id="uad-hw-prod:synth-edge-1",
        identifiers=[
            {"type": "pci", "vendor_id": "1ABC", "device_id": "2801", "subsystem_vendor": "1ABC", "subsystem_device": "0001"},
            {"type": "usb", "vendor_id": "1abc", "product_id": "0002"},
        ],
    ))["disposition"] == "accepted"

    # Non-4-hex PCI device_id or non-PCI device_id is refused
    assert store.apply(_base_register_product(
        subject_id="uad-hw-prod:synth-bad-pci",
        snapshot_id="snap-bad-pci",
        identifiers=[{"type": "pci", "vendor_id": "1abc", "device_id": "not-hex"}],
    ))["reason"] == "forbidden_unit_or_tenant_identifier"

    assert store.apply(_base_register_product(
        subject_id="uad-hw-prod:synth-top-devid",
        snapshot_id="snap-top-devid",
        device_id="2801",
    ))["reason"] == "forbidden_unit_or_tenant_identifier"

    # Every FORBIDDEN_KEYS entry refused at nested depth
    for bad_key in sorted(FORBIDDEN_KEYS):
        res = store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-fk-{bad_key}",
            snapshot_id=f"snap-fk-{bad_key}",
            nested={bad_key: "synthetic-placeholder-value"},
        ))
        assert res["disposition"] == "refused", bad_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", bad_key
        assert bad_key in res["forbidden_fields"], bad_key

    # Substring checks for FORBIDDEN_KEY_SUBSTRINGS
    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        key_name = f"custom_{sub}_ref"
        res = store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-sub-{sub}",
            snapshot_id=f"snap-sub-{sub}",
            nested={key_name: "synthetic-placeholder-value"},
        ))
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [key_name],
        }

    # Every SOURCE_BYTE_KEYS and publish flags refused
    for byte_key in sorted(SOURCE_BYTE_KEYS):
        res = store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-sb-{byte_key}",
            snapshot_id=f"snap-sb-{byte_key}",
            **{byte_key: "synthetic-placeholder-bytes"},
        ))
        assert res == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes",
            "forbidden_fields": [byte_key],
        }

    for flag_key in ("publish_source_bytes", "source_bytes_published"):
        assert store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-flag-{flag_key}",
            snapshot_id=f"snap-flag-{flag_key}",
            **{flag_key: True},
        )) == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes",
            "forbidden_fields": [flag_key],
        }

    # All SMBIOS_PLACEHOLDERS refused
    for idx, placeholder in enumerate(sorted(SMBIOS_PLACEHOLDERS)):
        if not placeholder:
            continue
        assert store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-smbios-{idx}",
            snapshot_id=f"snap-smbios-{idx}",
            display_name=placeholder,
        )) == {"disposition": "refused", "reason": "smbios_placeholder"}

    # Licensing matrix: all unapproved states refused on publish; cleared without terms refused
    for bad_lic in sorted(UNAPPROVED_LICENSE_STATES):
        assert store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-lic-{bad_lic}",
            snapshot_id=f"snap-lic-{bad_lic}",
            license_state=bad_lic,
            redistribution_status="unknown",
            published=True,
        )) == {"disposition": "refused", "reason": "unapproved_license_state"}

    for approved_lic in sorted(APPROVED_LICENSE_STATES):
        assert store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-noterms-{approved_lic}",
            snapshot_id=f"snap-noterms-{approved_lic}",
            license_state=approved_lic,
            redistribution_status="cleared",
            terms=None,
            published=True,
        )) == {"disposition": "refused", "reason": "unapproved_license_state"}

    # Invalid license/redistribution state
    assert store.apply(_base_register_product(
        subject_id="uad-hw-prod:synth-bad-lic-enum",
        snapshot_id="snap-bad-lic-enum",
        license_state="made_up_license",
    )) == {"disposition": "refused", "reason": "invalid_license_state"}

    # Spec validation edges: non-finite float, unknown with value, inferred + verified
    for bad_val in (math.nan, math.inf):
        assert store.apply(_base_register_product(
            subject_id="uad-hw-prod:synth-nan",
            snapshot_id="snap-nan",
            specs=[{
                "spec_name": "tdp",
                "spec_type": "power",
                "value": bad_val,
                "unit": "W",
                "condition": {},
                "verification_state": "unverified",
            }],
        )) == {"disposition": "refused", "reason": "invalid_operation_shape"}

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "spec_update",
        "subject_id": "uad-hw-prod:synth-edge-1",
        "snapshot_id": "snap-unk-val",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "provenance": _prov(source_record_id="rec-unk-val"),
        "specs": [{
            "spec_name": "tdp",
            "spec_type": "power",
            "value": 50,
            "unit": "W",
            "condition": {},
            "verification_state": "unknown",
        }],
    }) == {"disposition": "refused", "reason": "invalid_spec_verification"}

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "spec_update",
        "subject_id": "uad-hw-prod:synth-edge-1",
        "snapshot_id": "snap-inf-ver",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "provenance": _prov(source_record_id="rec-inf-ver", claim_origin="inferred"),
        "specs": [{
            "spec_name": "tdp",
            "spec_type": "power",
            "value": 50,
            "unit": "W",
            "condition": {},
            "verification_state": "verified",
        }],
    }) == {"disposition": "refused", "reason": "invalid_spec_verification"}

    # Evidenced revision with empty or placeholder label refused
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_revision",
        "subject_id": "uad-hw-rev:synth-edge-1/empty",
        "product_id": "uad-hw-prod:synth-edge-1",
        "revision_status": "evidenced",
        "revision_label": "",
        "snapshot_id": "snap-rev-empty",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "provenance": _prov(source_record_id="rec-rev-empty"),
    }) == {"disposition": "refused", "reason": "invalid_revision_state"}

    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_revision",
        "subject_id": "uad-hw-rev:synth-edge-1/ph",
        "product_id": "uad-hw-prod:synth-edge-1",
        "revision_status": "evidenced",
        "revision_label": "Default string",
        "snapshot_id": "snap-rev-ph",
        "effective_at": "2026-01-02T00:00:00Z",
        "ingested_at": "2026-01-02T01:00:00Z",
        "license_state": "rights_cleared_synthetic",
        "redistribution_status": "synthetic",
        "provenance": _prov(source_record_id="rec-rev-ph"),
    }) == {"disposition": "refused", "reason": "smbios_placeholder"}

    # Collection boundary on read and write
    for wrong_col in ("user_data", "software_catalog"):
        assert store.apply({
            "target_collection": wrong_col,
            "operation": "get_history",
        }) == {"disposition": "refused", "reason": "forbidden_target_collection"}
        assert store.apply(_base_register_product(
            subject_id=f"uad-hw-prod:synth-col-{wrong_col}",
            snapshot_id=f"snap-col-{wrong_col}",
            target_collection=wrong_col,
        )) == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # compute_canonical_digest determinism
    d1 = compute_canonical_digest({"b": 2, "a": 1})
    d2 = compute_canonical_digest({"a": 1, "b": 2})
    assert d1 == d2 and HEX64_RE.fullmatch(d1)
