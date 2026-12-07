"""Offline contract tests for UAD-E08-WP21-T01-ST01 (#621).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/catalog-ingestion.json`` against
``schemas/hardware-catalog/catalog-ingestion/e08_wp21_catalog_ingestion.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 18 documented ST01/T01 cases (``HCI-001-VALID-FEED-STAGE`` through
  ``HCI-018-PCI-STRUCTURAL-DEVICE-ID-ALLOWED-AND-PROVENANCE-VERIFIED``)
  replayed sequentially and verified against ``schema.v1.json`` and exact
  expected outcomes/refusals
- Valid, changed, malformed, and unknown-license synthetic feeds plus
  duplicated snapshot replay (idempotent ``duplicate_snapshot`` leaving
  ``product_history`` and ``catalog_digest`` intact)
- Field-level snapshot provenance linking every accepted product, revision,
  identifier, and spec field to an eligible source snapshot
- Explicit ``unverified`` / ``unknown`` specs, ``unresolved`` revisions,
  SMBIOS placeholder quarantine, checksum & schema-drift guards, and
  ``snapshot_id_conflict`` protection
- ``hardware_catalog`` collection boundary, recursive unit-serial/tenant/device
  exclusion (with 4-hex structural PCI ``device_id`` exemption), and zero
  published source bytes

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-ingestion.json"
)
MODULE_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "catalog-ingestion"
    / "e08_wp21_catalog_ingestion.py"
)
SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "catalog-ingestion" / "schema.v1.json"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "catalog-ingestion"
    / "test_e08_wp21_catalog_ingestion.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-ingestion.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP21-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "HCI-001-VALID-FEED-STAGE",
    "HCI-002-VALID-FEED-PROMOTE",
    "HCI-003-DUPLICATE-SNAPSHOT-REPLAY",
    "HCI-004-CHANGED-FEED-STAGE-AND-PROMOTE",
    "HCI-005-UNKNOWN-LICENSE-QUARANTINED",
    "HCI-006-UNAPPROVED-PROPRIETARY-AND-MISSING-TERMS-QUARANTINED",
    "HCI-007-PROMOTE-QUARANTINED-REFUSED",
    "HCI-008-MALFORMED-FEED-EMPTY-ROWS-REFUSED",
    "HCI-009-MALFORMED-ROW-MISSING-FIELDS-QUARANTINED",
    "HCI-010-CHECKSUM-MISMATCH-QUARANTINED",
    "HCI-011-SCHEMA-DRIFT-MAPPING-VERSION-QUARANTINED",
    "HCI-012-SNAPSHOT-ID-CONFLICT-QUARANTINED",
    "HCI-013-SMBIOS-PLACEHOLDER-QUARANTINED",
    "HCI-014-UNPROVEN-SPEC-VALIDATION-QUARANTINED",
    "HCI-015-RAW-SOURCE-BYTES-REFUSED",
    "HCI-016-UNIT-SERIAL-AND-OBSERVATION-REFUSED",
    "HCI-017-FORBIDDEN-TARGET-COLLECTION-REFUSED",
    "HCI-018-PCI-STRUCTURAL-DEVICE-ID-ALLOWED-AND-PROVENANCE-VERIFIED",
)

STANDALONE_STAGE_CASE_IDS = (
    "HCI-001-VALID-FEED-STAGE",
    "HCI-005-UNKNOWN-LICENSE-QUARANTINED",
    "HCI-006-UNAPPROVED-PROPRIETARY-AND-MISSING-TERMS-QUARANTINED",
    "HCI-008-MALFORMED-FEED-EMPTY-ROWS-REFUSED",
    "HCI-009-MALFORMED-ROW-MISSING-FIELDS-QUARANTINED",
    "HCI-010-CHECKSUM-MISMATCH-QUARANTINED",
    "HCI-011-SCHEMA-DRIFT-MAPPING-VERSION-QUARANTINED",
    "HCI-013-SMBIOS-PLACEHOLDER-QUARANTINED",
    "HCI-014-UNPROVEN-SPEC-VALIDATION-QUARANTINED",
    "HCI-015-RAW-SOURCE-BYTES-REFUSED",
    "HCI-016-UNIT-SERIAL-AND-OBSERVATION-REFUSED",
    "HCI-017-FORBIDDEN-TARGET-COLLECTION-REFUSED",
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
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


_HCI_MOD = _load_module("uad_e08_wp21_st01_catalog_ingestion", MODULE_PATH)

ALL_LICENSE_STATES: frozenset[str] = _HCI_MOD.ALL_LICENSE_STATES
ALL_REDISTRIBUTION_STATUSES: frozenset[str] = _HCI_MOD.ALL_REDISTRIBUTION_STATUSES
APPROVED_LICENSE_STATES: frozenset[str] = _HCI_MOD.APPROVED_LICENSE_STATES
APPROVED_REDISTRIBUTION_STATUSES: frozenset[str] = _HCI_MOD.APPROVED_REDISTRIBUTION_STATUSES
COLLECTION: str = _HCI_MOD.COLLECTION
CONTRACT_VERSION: str = _HCI_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: frozenset[str] = _HCI_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _HCI_MOD.FORBIDDEN_KEY_SUBSTRINGS
PRODUCT_NAMESPACE: uuid.UUID = _HCI_MOD.PRODUCT_NAMESPACE
QUARANTINED_LICENSE_STATES: frozenset[str] = _HCI_MOD.QUARANTINED_LICENSE_STATES
QUARANTINED_REDISTRIBUTION_STATUSES: frozenset[str] = _HCI_MOD.QUARANTINED_REDISTRIBUTION_STATUSES
SMBIOS_PLACEHOLDERS: frozenset[str] = _HCI_MOD.SMBIOS_PLACEHOLDERS
SOURCE_BYTE_KEYS: frozenset[str] = _HCI_MOD.SOURCE_BYTE_KEYS
SUPPORTED_MAPPING_VERSIONS: frozenset[str] = _HCI_MOD.SUPPORTED_MAPPING_VERSIONS
VALID_CATEGORIES: frozenset[str] = _HCI_MOD.VALID_CATEGORIES
VALID_CLAIM_ORIGINS: frozenset[str] = _HCI_MOD.VALID_CLAIM_ORIGINS
VALID_VERIFICATION_STATES: frozenset[str] = _HCI_MOD.VALID_VERIFICATION_STATES
HardwareCatalogIngestionStore = _HCI_MOD.HardwareCatalogIngestionStore
compute_snapshot_checksum = _HCI_MOD.compute_snapshot_checksum
find_forbidden_keys = _HCI_MOD.find_forbidden_keys
find_unapproved_source_bytes = _HCI_MOD.find_unapproved_source_bytes

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _assert_stage_conforms(stage: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a stage record against schema.v1.json."""
    defs = schema["$defs"]
    stage_schema = defs["stage_record"]
    assert set(stage.keys()) == set(stage_schema["required"])
    assert stage["status"] in stage_schema["properties"]["status"]["enum"]
    assert isinstance(stage["eligible"], bool)
    assert stage["published"] is False
    assert stage["source_bytes_published"] is False
    assert isinstance(stage["promoted"], bool)
    assert isinstance(stage["quarantine_reasons"], list)
    assert set(stage["retrieval"].keys()) == set(defs["retrieval_pin"]["required"])
    assert set(stage["attribution"].keys()) == set(defs["attribution"]["required"])
    assert set(stage["redistribution"].keys()) == set(defs["redistribution_policy"]["required"])
    assert isinstance(stage["redistribution"]["eligible_for_promotion"], bool)
    if stage["status"] == "staged_eligible":
        assert stage["eligible"] is True
        assert stage["quarantine_reasons"] == []
        assert stage["redistribution"]["eligible_for_promotion"] is True
        assert HEX64_RE.fullmatch(stage["computed_checksum"])
        assert stage["mapping_version"] == "1.0.0"
    else:
        assert stage["eligible"] is False
        assert len(stage["quarantine_reasons"]) >= 1
        assert stage["redistribution"]["eligible_for_promotion"] is False


def _assert_product_conforms(product: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a promoted product record against schema.v1.json."""
    defs = schema["$defs"]
    prod_schema = defs["product_record"]
    assert set(product.keys()) == set(prod_schema["required"])
    assert product["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert product["collection"] == COLLECTION == "hardware_catalog"
    assert UUID_RE.fullmatch(product["product_uuid"])
    assert product["product_uuid"] == str(uuid.uuid5(PRODUCT_NAMESPACE, product["product_id"]))
    assert product["category"] in defs["category"]["enum"]
    assert product["published"] is True
    assert product["source_bytes_published"] is False
    assert find_forbidden_keys(product) == []
    assert find_unapproved_source_bytes(product) == []

    assert len(product["revisions"]) >= 1
    rev_req = set(defs["revision_entry"]["required"])
    for rev in product["revisions"]:
        assert set(rev.keys()) == rev_req
        assert rev["revision_status"] in defs["revision_entry"]["properties"]["revision_status"]["enum"]
        assert isinstance(rev["snapshot_id"], str) and rev["snapshot_id"]

    spec_req = set(defs["spec_entry"]["required"])
    for spec in product["specs"]:
        assert set(spec.keys()) == spec_req
        assert spec["verification_state"] in defs["verification_state"]["enum"]
        assert isinstance(spec["snapshot_id"], str) and spec["snapshot_id"]

    assert len(product["field_provenance"]) >= 1
    fp_req = set(defs["field_provenance_entry"]["required"])
    for fp_key, entry in product["field_provenance"].items():
        assert set(entry.keys()) == fp_req, fp_key
        assert entry["field_path"] == fp_key
        assert HEX64_RE.fullmatch(entry["checksum"])
        assert entry["mapping_version"] == "1.0.0"
        assert entry["redistribution_status"] in ("cleared", "synthetic")
        assert entry["license_state"] in defs["approved_license_state"]["enum"]
        assert entry["verification_state"] in defs["verification_state"]["enum"]

    assert len(product["snapshot_lineage"]) >= 1
    assert len(product["product_history"]) >= 1
    hist_req = set(defs["history_entry"]["required"])
    for idx, hist in enumerate(product["product_history"], start=1):
        assert set(hist.keys()) == hist_req
        assert hist["history_seq"] == idx
        assert hist["event_type"] in ("initial_import", "snapshot_update")
        assert HEX64_RE.fullmatch(hist["checksum"])
        assert hist["mapping_version"] == "1.0.0"


def _make_synthetic_row(
    *,
    row_id: str,
    snapshot_id: str,
    product_id: str,
    display_name: str,
    category: str = "cpu",
    revision_label: str | None = "A0",
    revision_status: str = "evidenced",
    redistribution_status: str = "synthetic",
    license_state: str = "rights_cleared_synthetic",
    spdx_license: str | None = "Synthetic-Test",
    terms: str | None = None,
    claim_origin: str = "submitted",
    mapping_version: str = "1.0.0",
    source_id: str = "src-synth-example",
    pinned_ref: str = "git:synthetic-example-0001",
    retrieved_at: str = "2026-02-01T00:00:00Z",
    specs: list[dict[str, Any]] | None = None,
    identifiers: list[dict[str, Any]] | None = None,
    checksum_override: str | None = None,
) -> dict[str, Any]:
    revision = {
        "revision_id": (
            f"uad-hw-rev:{product_id.split(':')[-1]}/{revision_label.lower()}"
            if revision_status == "evidenced" and revision_label
            else f"uad-hw-rev:{product_id.split(':')[-1]}/unresolved"
        ),
        "revision_label": revision_label if revision_status == "evidenced" else None,
        "revision_status": revision_status,
    }
    snapshot = {
        "product_id": product_id,
        "manufacturer_id": "mfr-synth-example",
        "model_slug": product_id.split(":")[-1],
        "display_name": display_name,
        "category": category,
        "revision": revision,
        "identifiers": identifiers or [],
        "specs": specs or [],
    }
    return {
        "row_id": row_id,
        "snapshot_id": snapshot_id,
        "mapping_version": mapping_version,
        "checksum": (
            checksum_override
            if checksum_override is not None
            else compute_snapshot_checksum(snapshot)
        ),
        "retrieval": {
            "source_url": f"https://catalog.synthetic.invalid/feeds/{snapshot_id}.json",
            "pinned_ref": pinned_ref,
            "retrieved_at": retrieved_at,
            "retrieval_method": "pinned_mirror",
        },
        "attribution": {
            "source_id": source_id,
            "issuer_id": "issuer:synthetic-example",
            "claim_origin": claim_origin,
            "attributed_by": "synthetic-curator-example",
        },
        "redistribution": {
            "redistribution_status": redistribution_status,
            "license_state": license_state,
            "spdx_license": spdx_license,
            "terms": terms,
        },
        "snapshot": snapshot,
    }


def _replay_all_cases() -> list[dict[str, Any]]:
    """Replay all 18 fixture cases sequentially through a fresh store."""
    store = HardwareCatalogIngestionStore()
    outcomes: list[dict[str, Any]] = []
    for case in CASES:
        before_digest = store.snapshot_catalog_state()["state"]["catalog_digest"]
        before_stages = copy.deepcopy(store.stages)
        before_products = copy.deepcopy(store.products)
        if "input" in case:
            results = [copy.deepcopy(store.apply(copy.deepcopy(case["input"])))]
        else:
            results = [
                copy.deepcopy(store.apply(copy.deepcopy(op)))
                for op in case["input_sequence"]
            ]
        after_digest = store.snapshot_catalog_state()["state"]["catalog_digest"]
        state_mutated = (store.stages != before_stages) or (store.products != before_products)
        outcomes.append(
            {
                "case_id": case["case_id"],
                "expected": case["expected"],
                "results": results,
                "before_digest": before_digest,
                "after_digest": after_digest,
                "state_mutated": state_mutated,
                "stages_snapshot": copy.deepcopy(store.stages),
                "products_snapshot": copy.deepcopy(store.products),
            }
        )
    return outcomes


def _assert_replay_entry(entry: dict[str, Any]) -> None:
    """Assert expected outcome, state invariants, and schema conformance for a replayed case."""
    case_id = entry["case_id"]
    expected = entry["expected"]
    results = entry["results"]
    products = entry["products_snapshot"]
    stages = entry["stages_snapshot"]

    for stage in stages.values():
        _assert_stage_conforms(stage, SCHEMA)
    for prod in products.values():
        _assert_product_conforms(prod, SCHEMA)

    if len(results) == 1 and "input" in CASES_BY_ID[case_id]:
        res = results[0]
        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            assert entry["state_mutated"] is False, f"{case_id}: refused op must not mutate store"
            assert entry["after_digest"] == entry["before_digest"], case_id
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            return

        assert res["collection"] == COLLECTION, case_id
        if "source_bytes_published" in expected:
            assert res.get("source_bytes_published") is expected["source_bytes_published"], case_id
        if "summary" in expected:
            assert res["summary"] == expected["summary"], case_id
        if "row_statuses" in expected:
            assert [r["status"] for r in res["row_results"]] == expected["row_statuses"], case_id
        if "quarantine_reasons" in expected:
            assert [r["quarantine_reasons"] for r in res["row_results"]] == expected["quarantine_reasons"], case_id
        if "promoted_count" in expected:
            assert len(res["promoted"]) == expected["promoted_count"], case_id
        if "refusal_count" in expected:
            assert len(res["refusals"]) == expected["refusal_count"], case_id
        if "refusal_reasons" in expected:
            assert [r["reason"] for r in res["refusals"]] == expected["refusal_reasons"], case_id
        if "products_check" in expected:
            for pcheck in expected["products_check"]:
                prod = products[pcheck["product_id"]]
                assert len(prod["product_history"]) == pcheck["history_length"], case_id
                assert prod["snapshot_lineage"] == pcheck["snapshot_lineage"], case_id
                if "unverified_spec" in pcheck:
                    spec = next(
                        s for s in prod["specs"] if s["spec_name"] == pcheck["unverified_spec"]
                    )
                    assert spec["verification_state"] == "unverified", case_id
                if pcheck.get("unresolved_revision"):
                    assert prod["revisions"][0]["revision_status"] == "unresolved", case_id
                    assert prod["revisions"][0]["revision_label"] is None, case_id
                if "unknown_spec" in pcheck:
                    spec = next(
                        s for s in prod["specs"] if s["spec_name"] == pcheck["unknown_spec"]
                    )
                    assert spec["verification_state"] == "unknown", case_id
                    assert spec["value"] is None, case_id
        if "product_history_lengths" in expected:
            for pid, hist_len in expected["product_history_lengths"].items():
                assert len(products[pid]["product_history"]) == hist_len, case_id
        if "absent_products" in expected:
            for pid in expected["absent_products"]:
                assert pid not in products, case_id
        if "preserved_display_name" in expected:
            info = expected["preserved_display_name"]
            assert products[info["product_id"]]["display_name"] == info["display_name"], case_id
        if expected.get("summary", {}).get("duplicate_snapshot", 0) > 0 and expected["summary"]["staged_eligible"] == 0:
            assert entry["after_digest"] == entry["before_digest"], case_id
        return

    # input_sequence cases (HCI-004 and HCI-018)
    last = results[-1]
    if "stage_status" in expected:
        assert results[0]["disposition"] == "accepted", case_id
        assert results[0]["row_results"][0]["status"] == expected["stage_status"], case_id
    if "promoted_count" in expected:
        assert results[1]["disposition"] == "accepted", case_id
        assert len(results[1]["promoted"]) == expected["promoted_count"], case_id
    if "product_id" in expected:
        prod = products[expected["product_id"]]
        assert len(prod["product_history"]) == expected["history_length"], case_id
        assert [r["revision_label"] for r in prod["revisions"]] == expected["revision_labels"], case_id
        assert prod["snapshot_lineage"] == expected["snapshot_lineage"], case_id
        for fp_key, snap_id in expected["field_snapshot_checks"].items():
            assert prod["field_provenance"][fp_key]["snapshot_id"] == snap_id, case_id
    if "verification" in expected:
        assert last["disposition"] == expected["disposition"], case_id
        assert last["reason"] == expected["reason"], case_id
        for k, v in expected["verification"].items():
            assert last["verification"][k] == v, f"{case_id}: {k}"


_REPLAY_OUTCOMES = _replay_all_cases()
_REPLAY_BY_ID: dict[str, dict[str, Any]] = {
    entry["case_id"]: entry for entry in _REPLAY_OUTCOMES
}


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "schemas" / "hardware-catalog",
        ROOT / "schemas" / "hardware-catalog" / "catalog-ingestion",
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

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.hardware-catalog.catalog-ingestion.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert ("input" in case) ^ ("input_sequence" in case)
        if "input" in case:
            assert isinstance(case["input"], dict) and case["input"]
        else:
            assert isinstance(case["input_sequence"], list) and len(case["input_sequence"]) >= 2
        expected = case["expected"]
        assert isinstance(expected, dict) and expected

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-ingestion.json" in prompt_text
    assert "catalog-ingestion.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    # Deterministic SHA-256 digest and replay determinism across independent runs.
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and HEX64_RE.fullmatch(digest_1)

    second_outcomes = _replay_all_cases()
    assert second_outcomes == _REPLAY_OUTCOMES


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_sequential(case_id: str) -> None:
    _assert_replay_entry(_REPLAY_BY_ID[case_id])


@pytest.mark.parametrize("case_id", STANDALONE_STAGE_CASE_IDS)
def test_replay_standalone_stage_cases_in_isolated_store(case_id: str) -> None:
    """Every self-contained stage_feed case yields identical disposition in an isolated store."""
    case = CASES_BY_ID[case_id]
    store = HardwareCatalogIngestionStore()
    res = store.apply(copy.deepcopy(case["input"]))
    expected = case["expected"]
    assert res["disposition"] == expected["disposition"], case_id
    assert res["reason"] == expected["reason"], case_id
    if expected["disposition"] == "refused":
        assert len(store.stages) == 0
        assert len(store.products) == 0
        if "forbidden_fields" in expected:
            assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
    else:
        assert res["summary"] == expected["summary"], case_id
        if "row_statuses" in expected:
            assert [r["status"] for r in res["row_results"]] == expected["row_statuses"], case_id
        if "quarantine_reasons" in expected:
            assert [r["quarantine_reasons"] for r in res["row_results"]] == expected["quarantine_reasons"], case_id


def test_final_replayed_store_provenance_and_snapshot_state() -> None:
    final_products = _REPLAY_OUTCOMES[-1]["products_snapshot"]
    assert sorted(final_products.keys()) == [
        "uad-hw-prod:synth-cpu-a1",
        "uad-hw-prod:synth-gpu-v1",
        "uad-hw-prod:synth-pci-struct",
    ]
    assert len(final_products["uad-hw-prod:synth-cpu-a1"]["product_history"]) == 2
    assert len(final_products["uad-hw-prod:synth-gpu-v1"]["product_history"]) == 1
    assert len(final_products["uad-hw-prod:synth-pci-struct"]["product_history"]) == 1

    # Re-run replay into a live store to check verify_provenance on every promoted product.
    store = HardwareCatalogIngestionStore()
    for case in CASES:
        if "input" in case:
            store.apply(copy.deepcopy(case["input"]))
        else:
            for op in case["input_sequence"]:
                store.apply(copy.deepcopy(op))

    state_res = store.apply({"operation": "snapshot_catalog_state"})
    assert state_res["disposition"] == "accepted"
    assert state_res["state"]["product_count"] == 3
    assert state_res["state"]["staged_eligible_count"] == 4
    assert state_res["state"]["quarantined_count"] == 10
    assert state_res["state"]["total_history_entries"] == 4

    for pid in final_products:
        ver = store.apply({"operation": "verify_provenance", "product_id": pid})
        assert ver["disposition"] == "accepted"
        assert ver["verification"]["all_fields_linked_to_eligible_snapshot"] is True
        assert ver["verification"]["unit_identifiers_present"] is False
        assert ver["verification"]["source_bytes_published"] is False


# -------------------------------------------------------- ST01 invariant & edge checks


def test_valid_changed_malformed_unknown_license_and_replay_invariants() -> None:
    store = HardwareCatalogIngestionStore()

    valid_row = _make_synthetic_row(
        row_id="r-valid",
        snapshot_id="snap-synth-st01-1",
        product_id="uad-hw-prod:synth-st01-cpu",
        display_name="Synthetic ST01 CPU",
        specs=[
            {
                "spec_name": "cores",
                "spec_type": "count",
                "value": 12,
                "unit": "count",
                "condition": {"topology": "physical"},
                "verification_state": "verified",
            },
            {
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 95,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "verification_state": "unverified",
            },
        ],
    )
    unknown_lic_row = _make_synthetic_row(
        row_id="r-unknown-lic",
        snapshot_id="snap-synth-st01-unk",
        product_id="uad-hw-prod:synth-st01-unk",
        display_name="Synthetic Unknown License",
        redistribution_status="unknown",
        license_state="unknown_license",
        spdx_license=None,
    )
    malformed_row = _make_synthetic_row(
        row_id="r-malformed-chk",
        snapshot_id="snap-synth-st01-badchk",
        product_id="uad-hw-prod:synth-st01-badchk",
        display_name="Synthetic Bad Checksum",
        checksum_override="f" * 64,
    )

    stage_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {
            "feed_id": "feed-synth-st01-1",
            "rows": [valid_row, unknown_lic_row, malformed_row],
        },
    })
    assert stage_res["summary"] == {
        "staged_eligible": 1,
        "quarantined": 2,
        "duplicate_snapshot": 0,
        "refused": 0,
    }
    assert stage_res["row_results"][1]["quarantine_reasons"] == [
        "unapproved_license_state",
        "unknown_redistribution_status",
    ]
    assert stage_res["row_results"][2]["quarantine_reasons"] == ["checksum_mismatch"]

    prom_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "promote_staged",
        "stage_ids": [r["stage_id"] for r in stage_res["row_results"]],
        "promoted_by": "curator:synthetic-st01",
        "promoted_at": "2026-02-01T01:00:00Z",
    })
    assert len(prom_res["promoted"]) == 1
    assert len(prom_res["refusals"]) == 2
    assert all(r["reason"] == "row_quarantined" for r in prom_res["refusals"])

    digest_before = store.snapshot_catalog_state()["state"]["catalog_digest"]

    # Replay 3 times (both exact snapshot_id and distinct mirror snapshot_id with identical content)
    for idx in range(3):
        replay_row = copy.deepcopy(valid_row)
        if idx == 2:
            replay_row["snapshot_id"] = "snap-synth-st01-1-mirror"
        rep = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": f"feed-synth-st01-replay-{idx}", "rows": [replay_row]},
        })
        assert rep["summary"]["duplicate_snapshot"] == 1
        assert rep["row_results"][0]["idempotent"] is True
        assert store.snapshot_catalog_state()["state"]["catalog_digest"] == digest_before

    # Changed snapshot: updates TDP and adds A1 revision while preserving A0 & history
    changed_row = _make_synthetic_row(
        row_id="r-changed",
        snapshot_id="snap-synth-st01-2",
        product_id="uad-hw-prod:synth-st01-cpu",
        display_name="Synthetic ST01 CPU",
        revision_label="A1",
        pinned_ref="git:synthetic-example-0002",
        retrieved_at="2026-02-02T00:00:00Z",
        specs=[
            {
                "spec_name": "tdp",
                "spec_type": "power",
                "value": 105,
                "unit": "W",
                "condition": {"power_profile": "sustained"},
                "verification_state": "verified",
            }
        ],
    )
    chg_stage = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-synth-st01-2", "rows": [changed_row]},
    })
    chg_prom = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "promote_staged",
        "stage_ids": [chg_stage["row_results"][0]["stage_id"]],
        "promoted_by": "curator:synthetic-st01",
        "promoted_at": "2026-02-02T01:00:00Z",
    })
    prod = chg_prom["promoted"][0]["product"]
    _assert_product_conforms(prod, SCHEMA)
    assert [r["revision_label"] for r in prod["revisions"]] == ["A0", "A1"]
    assert prod["snapshot_lineage"] == ["snap-synth-st01-1", "snap-synth-st01-2"]
    assert len(prod["product_history"]) == 2
    assert prod["product_history"][1]["event_type"] == "snapshot_update"
    assert prod["product_history"][1]["previous_snapshot_id"] == "snap-synth-st01-1"
    assert prod["field_provenance"]["revisions.uad-hw-rev:synth-st01-cpu/a0"]["snapshot_id"] == "snap-synth-st01-1"
    assert prod["field_provenance"]["revisions.uad-hw-rev:synth-st01-cpu/a1"]["snapshot_id"] == "snap-synth-st01-2"
    assert prod["field_provenance"]["specs.cores[topology=physical]"]["snapshot_id"] == "snap-synth-st01-1"
    assert prod["field_provenance"]["specs.tdp[power_profile=sustained]"]["snapshot_id"] == "snap-synth-st01-2"


def test_all_redistribution_and_license_gate_combinations() -> None:
    store = HardwareCatalogIngestionStore()

    for lic in sorted(APPROVED_LICENSE_STATES - {"rights_cleared_synthetic"}):
        row = _make_synthetic_row(
            row_id=f"r-ok-{lic}",
            snapshot_id=f"snap-ok-{lic}",
            product_id=f"uad-hw-prod:synth-ok-{lic}",
            display_name=f"Synthetic OK {lic}",
            redistribution_status="cleared",
            license_state=lic,
            spdx_license="CC0-1.0",
            terms="Synthetic Cleared Terms v1",
        )
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": f"feed-ok-{lic}", "rows": [row]},
        })
        assert res["summary"]["staged_eligible"] == 1, lic

    # Cleared status cannot use rights_cleared_synthetic or empty terms
    for bad_lic, terms, expected_reason in (
        ("rights_cleared_synthetic", "Synthetic Terms", "unapproved_license_state"),
        ("rights_cleared_mit", "", "cleared_rights_require_terms"),
        ("rights_cleared_cc0", None, "cleared_rights_require_terms"),
    ):
        row = _make_synthetic_row(
            row_id=f"r-bad-clr-{bad_lic}",
            snapshot_id=f"snap-bad-clr-{bad_lic}-{expected_reason}",
            product_id=f"uad-hw-prod:synth-bad-clr-{bad_lic}",
            display_name="Synthetic Bad Cleared",
            redistribution_status="cleared",
            license_state=bad_lic,
            terms=terms,
        )
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-bad-clr", "rows": [row]},
        })
        assert res["summary"]["quarantined"] == 1
        assert expected_reason in res["row_results"][0]["quarantine_reasons"]

    # Every quarantined redistribution_status and license_state is quarantined and unpromotable
    for red_status in sorted(QUARANTINED_REDISTRIBUTION_STATUSES):
        for lic_state in sorted(QUARANTINED_LICENSE_STATES):
            row = _make_synthetic_row(
                row_id=f"r-q-{red_status}-{lic_state}",
                snapshot_id=f"snap-q-{red_status}-{lic_state}",
                product_id=f"uad-hw-prod:synth-q-{red_status}-{lic_state}",
                display_name="Synthetic Quarantined License",
                redistribution_status=red_status,
                license_state=lic_state,
                spdx_license=None,
            )
            res = store.apply({
                "target_collection": "hardware_catalog",
                "operation": "stage_feed",
                "feed": {"feed_id": "feed-q-matrix", "rows": [row]},
            })
            assert res["summary"]["quarantined"] == 1
            sid = res["row_results"][0]["stage_id"]
            prom = store.apply({
                "target_collection": "hardware_catalog",
                "operation": "promote_staged",
                "stage_ids": [sid],
                "promoted_by": "curator:synthetic-test",
                "promoted_at": "2026-02-01T01:00:00Z",
            })
            assert prom["promoted"] == []
            assert prom["refusals"][0]["reason"] == "row_quarantined"


def test_retrieval_attribution_checksum_schema_drift_and_smbios_edges() -> None:
    store = HardwareCatalogIngestionStore()

    # Uppercase sha256: prefix checksum is accepted and normalized to lowercase 64-hex
    ok_row = _make_synthetic_row(
        row_id="r-sha-prefix",
        snapshot_id="snap-sha-prefix",
        product_id="uad-hw-prod:synth-sha-prefix",
        display_name="Synthetic SHA Prefix",
    )
    raw_hex = ok_row["checksum"]
    ok_row["checksum"] = f"SHA256:{raw_hex.upper()}"
    ok_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-sha-prefix", "rows": [ok_row]},
    })
    assert ok_res["summary"]["staged_eligible"] == 1
    st = store.apply({"operation": "get_stage", "stage_id": ok_res["row_results"][0]["stage_id"]})
    assert st["stage"]["computed_checksum"] == raw_hex
    assert st["stage"]["declared_checksum"] == raw_hex

    # Mutated snapshot under existing snapshot_id triggers snapshot_id_conflict
    conflict_row = copy.deepcopy(ok_row)
    conflict_row["snapshot"]["display_name"] = "Synthetic SHA Prefix MUTATED"
    conflict_row["checksum"] = compute_snapshot_checksum(conflict_row["snapshot"])
    conflict_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-conflict", "rows": [conflict_row]},
    })
    assert conflict_res["row_results"][0]["status"] == "quarantined"
    assert conflict_res["row_results"][0]["quarantine_reasons"] == ["snapshot_id_conflict"]

    # Every SMBIOS placeholder string is quarantined
    for idx, placeholder in enumerate(sorted(SMBIOS_PLACEHOLDERS)):
        ph_row = _make_synthetic_row(
            row_id=f"r-ph-{idx}",
            snapshot_id=f"snap-ph-{idx}",
            product_id=f"uad-hw-prod:synth-ph-{idx}",
            display_name="Synthetic Valid Board",
            identifiers=[
                {
                    "type": "smbios_product",
                    "manufacturer": "Synthetic Corp",
                    "product": placeholder,
                }
            ],
        )
        ph_res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-ph", "rows": [ph_row]},
        })
        assert ph_res["summary"]["quarantined"] == 1
        reasons = ph_res["row_results"][0]["quarantine_reasons"]
        assert "smbios_placeholder" in reasons or "malformed_snapshot" in reasons

    # Unsupported mapping_version, invalid timestamps, invalid claim_origin, and bad specs
    drift_row = _make_synthetic_row(
        row_id="r-drift",
        snapshot_id="snap-drift",
        product_id="uad-hw-prod:synth-drift",
        display_name="Synthetic Drift",
        mapping_version="0.9.0",
    )
    bad_ts_row = _make_synthetic_row(
        row_id="r-bad-ts",
        snapshot_id="snap-bad-ts",
        product_id="uad-hw-prod:synth-bad-ts",
        display_name="Synthetic Bad Timestamp",
        retrieved_at="2026-02-01T00:00:00+00:00",
    )
    bad_origin_row = _make_synthetic_row(
        row_id="r-bad-origin",
        snapshot_id="snap-bad-origin",
        product_id="uad-hw-prod:synth-bad-origin",
        display_name="Synthetic Bad Origin",
        claim_origin="rumor",
    )
    null_verified_row = _make_synthetic_row(
        row_id="r-null-ver",
        snapshot_id="snap-null-ver",
        product_id="uad-hw-prod:synth-null-ver",
        display_name="Synthetic Null Verified",
        specs=[
            {
                "spec_name": "tdp",
                "spec_type": "power",
                "value": None,
                "unit": "W",
                "condition": {},
                "verification_state": "verified",
            }
        ],
    )
    assert set(VALID_CLAIM_ORIGINS) == {"submitted", "observed", "inferred"}
    assert set(SUPPORTED_MAPPING_VERSIONS) == {"1.0.0"}
    assert set(VALID_CATEGORIES) >= {"cpu", "gpu", "motherboard", "network"}
    assert set(VALID_VERIFICATION_STATES) == {"verified", "unverified", "unknown"}

    bad_batch = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {
            "feed_id": "feed-edge-quarantine",
            "rows": [drift_row, bad_ts_row, bad_origin_row, null_verified_row],
        },
    })
    assert bad_batch["summary"]["quarantined"] == 4
    assert bad_batch["row_results"][0]["quarantine_reasons"] == ["schema_drift"]
    assert bad_batch["row_results"][1]["quarantine_reasons"] == ["missing_pinned_retrieval"]
    assert bad_batch["row_results"][2]["quarantine_reasons"] == ["missing_attribution"]
    assert bad_batch["row_results"][3]["quarantine_reasons"] == ["invalid_spec_verification"]


def test_collection_boundary_unit_identifiers_and_source_bytes_refusals() -> None:
    store = HardwareCatalogIngestionStore()

    # Every forbidden key is rejected at nested depth without mutating store
    for key in sorted(FORBIDDEN_KEYS):
        row = _make_synthetic_row(
            row_id="r-forbid",
            snapshot_id=f"snap-forbid-{key}",
            product_id="uad-hw-prod:synth-forbid",
            display_name="Synthetic Forbidden",
        )
        row["snapshot"]["nested"] = {key: "synthetic-placeholder-value"}
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-forbid", "rows": [row]},
        })
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res["forbidden_fields"], key

    # Substring rules (*serial*, *install*) also trigger refusal
    for sub_key in ("custom_serial_ref", "host_install_marker"):
        assert any(sub in sub_key for sub in FORBIDDEN_KEY_SUBSTRINGS)
        row = _make_synthetic_row(
            row_id="r-sub",
            snapshot_id=f"snap-{sub_key}",
            product_id="uad-hw-prod:synth-sub",
            display_name="Synthetic Substring",
        )
        row["snapshot"][sub_key] = "synthetic-placeholder-value"
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-sub", "rows": [row]},
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_unit_or_tenant_identifier"
        assert res["forbidden_fields"] == [sub_key]

    # Non-4-hex PCI device_id is refused; valid 4-hex PCI device_id is accepted
    bad_pci_row = _make_synthetic_row(
        row_id="r-bad-pci",
        snapshot_id="snap-bad-pci",
        product_id="uad-hw-prod:synth-bad-pci",
        display_name="Synthetic Bad PCI",
        identifiers=[{"type": "pci", "vendor_id": "1abc", "device_id": "synthetic-device-99"}],
    )
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-bad-pci", "rows": [bad_pci_row]},
    })["reason"] == "forbidden_unit_or_tenant_identifier"

    # Every source-byte key and publish flag is refused
    for byte_key in sorted(SOURCE_BYTE_KEYS):
        row = _make_synthetic_row(
            row_id="r-bytes",
            snapshot_id=f"snap-{byte_key}",
            product_id="uad-hw-prod:synth-bytes",
            display_name="Synthetic Source Bytes",
        )
        row[byte_key] = "synthetic-placeholder-bytes"
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-bytes", "rows": [row]},
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == "unapproved_source_bytes_refused"
        assert res["forbidden_fields"] == [byte_key]

    for flag_key in ("publish_source_bytes", "source_bytes_published"):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            flag_key: True,
            "feed": {"feed_id": "feed-flag", "rows": []},
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == "unapproved_source_bytes_refused"

    # Target collection boundary and operation shape errors
    for wrong_col in ("user_data", "software_catalog", None):
        assert store.apply({
            "target_collection": wrong_col,
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-col", "rows": []},
        }) == {"disposition": "refused", "reason": "forbidden_target_collection"}

    assert store.apply("invalid") == {"disposition": "refused", "reason": "invalid_operation"}  # type: ignore[arg-type]
    assert store.apply({"target_collection": "hardware_catalog"}) == {
        "disposition": "refused",
        "reason": "invalid_operation",
    }
    assert store.apply({"target_collection": "hardware_catalog", "operation": "nonexistent"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "", "rows": []},
    }) == {"disposition": "refused", "reason": "malformed_feed"}
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "promote_staged",
        "stage_ids": ["stage-0001"],
        "promoted_by": "",
        "promoted_at": "bad-date",
    }) == {"disposition": "refused", "reason": "invalid_promote_shape"}
    assert store.apply({"operation": "get_stage", "stage_id": "stage-9999"}) == {
        "disposition": "refused",
        "reason": "unknown_stage_id",
    }
    assert store.apply({"operation": "get_product", "product_id": "uad-hw-prod:none"}) == {
        "disposition": "refused",
        "reason": "unknown_product",
    }
    assert store.apply({"operation": "verify_provenance", "product_id": "uad-hw-prod:none"}) == {
        "disposition": "refused",
        "reason": "unknown_product",
    }
    assert len(store.stages) == 0
    assert len(store.products) == 0
