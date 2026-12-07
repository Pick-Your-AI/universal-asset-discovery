"""Offline contract tests for UAD-E08-WP06-T01-ST01 (#563).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/hardware-generations.json`` against
``schemas/hardware-catalog/hardware-generations/e08_wp06_hardware_generations.py``
and validates all positive, negative/refusal, and boundary invariants:

- All 24 documented ST01 cases (``HG-001`` through ``HG-024``) replay cleanly
  against a fresh ``HardwareGenerationCatalogStore`` with exact disposition,
  reason, schema validation, round-trip fidelity, and zero state mutation on
  refusals
- Overlapping vendor labels (e.g. ``Gen 4`` under ``synthetic-alpha`` vs
  ``synthetic-beta``) produce distinct vendor-scoped UUID5 ``generation_id``
  identities and never collide
- Unverified technical generation claims, marketing-only records, disputed
  parallel claims, and out-of-window claims leave ``generation_status`` non-
  verified (``unknown`` or ``disputed``), ``effective_generation == "unknown"``,
  and ``resolved_generation is None``
- Vendor marketing names never overwrite or synthesize technical generation
  claims
- Mixed-generation product families and ``source_date`` values independent of
  ``launch_date`` are preserved accurately
- Revised publications preserve supersession lineage (``superseded_by``) and
  enforce non-regressing ``source_date`` values
- Collection boundaries (``hardware_catalog`` only), unit/tenant/device key
  prohibitions, raw source byte prohibitions, unapproved-source publication
  refusals, controlled vocabularies, validity windows, and evidence/date rules
  all fail closed

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic only.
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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-generations.json"
)
MODULE_DIR = ROOT / "schemas" / "hardware-catalog" / "hardware-generations"
MODULE_PATH = MODULE_DIR / "e08_wp06_hardware_generations.py"
SCHEMA_PATH = MODULE_DIR / "hardware-generations.schema.json"
PARENT_TEST_PATH = MODULE_DIR / "test_e08_wp06_hardware_generations.py"
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "hardware-generations.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP06-T01-ST01.md"

EXPECTED_CASE_IDS = tuple(f"HG-{idx:03d}" for idx in range(1, 25))
EXPECTED_ACCEPTED_COUNT = 15
EXPECTED_REFUSED_COUNT = 9

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "subprocess",
        "urllib",
    }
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


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HG_MOD = _load_module("uad_e08_wp06_t01_hardware_generations", MODULE_PATH)

COLLECTION: str = _HG_MOD.COLLECTION
CONTRACT_VERSION: str = _HG_MOD.CONTRACT_VERSION
HardwareGenerationCatalogStore = _HG_MOD.HardwareGenerationCatalogStore
HardwareGenerationError = _HG_MOD.HardwareGenerationError
RAW_SOURCE_BYTE_KEYS: frozenset[str] = _HG_MOD.RAW_SOURCE_BYTE_KEYS
VALID_CLAIM_STATUSES: tuple[str, ...] = _HG_MOD.VALID_CLAIM_STATUSES
VALID_LICENSE_STATES: tuple[str, ...] = _HG_MOD.VALID_LICENSE_STATES
VALID_SOURCE_APPROVAL_STATES: tuple[str, ...] = _HG_MOD.VALID_SOURCE_APPROVAL_STATES
VALID_SUBJECT_TYPES: tuple[str, ...] = _HG_MOD.VALID_SUBJECT_TYPES
VALID_VERIFICATION_STATES: tuple[str, ...] = _HG_MOD.VALID_VERIFICATION_STATES
VALID_VOCABULARIES: tuple[str, ...] = _HG_MOD.VALID_VOCABULARIES
compute_generation_id = _HG_MOD.compute_generation_id
find_forbidden_keys = _HG_MOD.find_forbidden_keys
find_raw_source_byte_keys = _HG_MOD.find_raw_source_byte_keys
load_document = _HG_MOD.load_document
parse_iso_instant = _HG_MOD.parse_iso_instant
validate_document = _HG_MOD.validate_document

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _make_evidence(source_id: str = "synthetic-example-source") -> list[dict[str, Any]]:
    return [
        {
            "source_id": source_id,
            "recorded_at": "2025-05-01T00:00:00Z",
            "evidence_ref": f"synthetic://example/{source_id}",
        }
    ]


def _make_definition_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "register_generation_definition",
        "target_collection": "hardware_catalog",
        "vendor_id": "uad-hw-ven:synthetic-example",
        "vocabulary": "silicon_generation",
        "generation_code": "gen-example-1",
        "canonical_label": "Example Gen 1",
        "source_id": "synthetic-example-arch-spec",
        "source_date": "2025-01-15",
        "verification_state": "verified",
        "license_state": "open",
        "source_approval_state": "synthetic",
        "evidence": _make_evidence("synthetic-example-arch-spec"),
    }
    op.update(overrides)
    return op


def _make_claim_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "record_generation_claim",
        "target_collection": "hardware_catalog",
        "claim_id": "claim-synthetic-example-1",
        "vendor_id": "uad-hw-ven:synthetic-example",
        "subject_type": "product_model",
        "subject_id": "uad-hw-prod:synthetic-example-p1",
        "vocabulary": "silicon_generation",
        "generation_code": "gen-example-1",
        "source_id": "synthetic-example-datasheet",
        "source_date": "2025-02-01",
        "verification_state": "verified",
        "license_state": "open",
        "source_approval_state": "synthetic",
        "evidence": _make_evidence("synthetic-example-datasheet"),
    }
    op.update(overrides)
    return op


def _assert_expected_outcome(
    case: dict[str, Any],
    result: dict[str, Any],
    prior_results: dict[str, dict[str, Any]],
    store: HardwareGenerationCatalogStore,
) -> None:
    case_id = case["case_id"]
    op = case["operation"]
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], (case_id, result)
    assert result["reason"] == expected["reason"], (case_id, result)

    if expected["disposition"] == "refused":
        assert "record" not in result
        assert "definition" not in result
        return

    if "definition" in result:
        defn = result["definition"]
        assert defn["generation_id"] == compute_generation_id(
            defn["vendor_id"], defn["vocabulary"], defn["generation_code"]
        )
        if "distinct_definition_from_case" in expected:
            other = prior_results[expected["distinct_definition_from_case"]]["definition"]
            assert defn["generation_id"] != other["generation_id"]
            assert defn["vendor_id"] != other["vendor_id"]

    record = result.get("record")
    if record is None:
        return

    assert validate_document(record) == [], (case_id, validate_document(record))
    rebuilt = load_document(copy.deepcopy(record))
    assert rebuilt.to_document(record["vendor_id"], record["subject_id"]) == record, case_id

    if "generation_status" in expected:
        assert record["generation_status"] == expected["generation_status"], case_id
    if "effective_generation" in expected:
        assert record["effective_generation"] == expected["effective_generation"], case_id
    if expected.get("resolved_generation_is_null"):
        assert record["resolved_generation"] is None, case_id
    if "launch_date" in expected:
        assert record["launch_date"] == expected["launch_date"], case_id
    if "claim_source_date" in expected:
        assert record["technical_claims"][-1]["source_date"] == expected["claim_source_date"], case_id
    if "spec_verification_state" in expected:
        assert record["spec_claims"][0]["verification_state"] == expected["spec_verification_state"], case_id
    if "spec_license_state" in expected:
        assert record["spec_claims"][0]["license_state"] == expected["spec_license_state"], case_id
    if "marketing_names_count" in expected:
        assert len(record["marketing_names"]) == expected["marketing_names_count"], case_id
    if "same_family_different_generation_from_case" in expected:
        other_rec = prior_results[expected["same_family_different_generation_from_case"]]["record"]
        assert record["product_family_id"] == other_rec["product_family_id"]
        assert record["effective_generation"] != other_rec["effective_generation"]
    if "superseded_claim_id" in expected:
        prior = next(
            c for c in record["technical_claims"] if c["claim_id"] == expected["superseded_claim_id"]
        )
        assert prior["status"] == "superseded"
        assert prior["superseded_by"] == op["claim_id"]
    if "technical_claims_count" in expected:
        assert len(record["technical_claims"]) == expected["technical_claims_count"], case_id
    if "published" in expected:
        assert record["published"] is expected["published"], case_id

    if "resolve_inside_at" in expected:
        inside = store.apply(
            {
                "operation": "resolve_generation",
                "vendor_id": op["vendor_id"],
                "subject_id": op["subject_id"],
                "at": expected["resolve_inside_at"],
            }
        )
        outside = store.apply(
            {
                "operation": "resolve_generation",
                "vendor_id": op["vendor_id"],
                "subject_id": op["subject_id"],
                "at": expected["resolve_outside_at"],
            }
        )
        assert inside["disposition"] == "accepted"
        assert outside["disposition"] == "accepted"
        assert inside["record"]["generation_status"] == expected["resolve_inside_status"]
        assert outside["record"]["generation_status"] == expected["resolve_outside_status"]
        assert validate_document(inside["record"]) == []
        assert validate_document(outside["record"]) == []


def _replay_up_to(stop_case_id: str | None = None) -> tuple[HardwareGenerationCatalogStore, dict[str, dict[str, Any]]]:
    store = HardwareGenerationCatalogStore()
    results: dict[str, dict[str, Any]] = {}

    for case in CASES:
        case_id = case["case_id"]
        op = copy.deepcopy(case["operation"])
        if "use_generation_id_from_case" in op:
            ref_case = op.pop("use_generation_id_from_case")
            op["generation_id"] = results[ref_case]["definition"]["generation_id"]

        op_snapshot = copy.deepcopy(op)
        docs_before = copy.deepcopy(store.documents())
        defs_before = copy.deepcopy(store.definitions)

        result = store.apply(op)
        assert op == op_snapshot, f"{case_id} mutated caller operation"

        if case["expected"]["disposition"] == "refused":
            assert store.documents() == docs_before, f"{case_id} refusal mutated documents"
            assert store.definitions == defs_before, f"{case_id} refusal mutated definitions"

        _assert_expected_outcome(case, result, results, store)
        results[case_id] = result
        if case_id == stop_case_id:
            break

    return store, results


# ------------------------------------------------ fixture metadata & alignment


def test_fixture_metadata_digest_and_case_inventory() -> None:
    """Verify fixture metadata, SHA-256 digest stability, case IDs, and key hygiene."""
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
    ):
        assert required_path.is_file(), f"missing expected file: {required_path}"

    digest_1 = _fixture_digest()
    digest_2 = _fixture_digest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION
    assert FIXTURE_DATA["collection"] == COLLECTION
    assert FIXTURE_DATA["synthetic_only"] is True

    case_ids = tuple(case["case_id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(set(case_ids)) == len(EXPECTED_CASE_IDS)

    accepted = 0
    refused = 0
    for case in CASES:
        case_id = case["case_id"]
        assert isinstance(case.get("description"), str) and case["description"].strip(), case_id
        assert isinstance(case.get("operation"), dict), case_id
        expected = case["expected"]
        assert expected["disposition"] in {"accepted", "refused"}, case_id
        assert isinstance(expected.get("reason"), str) and expected["reason"], case_id
        if expected["disposition"] == "accepted":
            accepted += 1
        else:
            refused += 1

        forbidden = find_forbidden_keys(case["operation"])
        raw_bytes = find_raw_source_byte_keys(case["operation"])
        if case_id == "HG-017":
            assert forbidden == ["device_id", "tenant_id", "unit_serial"]
        else:
            assert forbidden == [], (case_id, forbidden)
        if case_id == "HG-019":
            assert raw_bytes == ["raw_source_bytes"]
        else:
            assert raw_bytes == [], (case_id, raw_bytes)

    assert accepted == EXPECTED_ACCEPTED_COUNT
    assert refused == EXPECTED_REFUSED_COUNT


def test_prompt_spec_and_schema_align_with_fixture() -> None:
    """Verify ST01 prompt, planning spec, and JSON schema align with fixture cases."""
    st01_text = PROMPT_PATH.read_text(encoding="utf-8")
    spec_text = DOC_PATH.read_text(encoding="utf-8")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert "hardware-generations.json" in st01_text
    assert "tests/fixtures/uad/hardware-catalog/hardware-generations.json" in st01_text
    assert "tests/fixtures/uad/hardware-catalog/hardware-generations.json" in spec_text

    for case in CASES:
        assert case["case_id"] in spec_text, case["case_id"]
        assert case["expected"]["reason"] in spec_text, case["case_id"]

    assert schema["additionalProperties"] is False
    assert schema["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    assert schema["properties"]["collection"]["const"] == COLLECTION
    assert schema["properties"]["subject_type"]["enum"] == list(VALID_SUBJECT_TYPES)
    assert schema["properties"]["generation_status"]["enum"] == ["verified", "unknown", "disputed"]
    assert tuple(schema["properties"]["resolved_generation"]["properties"]["vocabulary"]["enum"]) == VALID_VOCABULARIES
    claim_props = schema["properties"]["technical_claims"]["items"]["properties"]
    assert tuple(claim_props["vocabulary"]["enum"]) == VALID_VOCABULARIES
    assert tuple(claim_props["verification_state"]["enum"]) == VALID_VERIFICATION_STATES
    assert tuple(claim_props["license_state"]["enum"]) == VALID_LICENSE_STATES
    assert tuple(claim_props["source_approval_state"]["enum"]) == VALID_SOURCE_APPROVAL_STATES
    assert tuple(claim_props["status"]["enum"]) == VALID_CLAIM_STATUSES


# ------------------------------------------------ planned fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_planned_fixture_case_replay(case_id: str) -> None:
    """Replay every planned ST01 case sequentially up to case_id and verify exact outcome."""
    _store, results = _replay_up_to(case_id)
    assert case_id in results


def test_replay_report_retains_case_ids_digest_and_pass_states() -> None:
    """Replay all 24 cases and verify digest, pass/refusal counts, and zero unexpected outputs."""
    digest = _fixture_digest()
    store, results = _replay_up_to()

    report: list[dict[str, Any]] = []
    for case in CASES:
        cid = case["case_id"]
        res = results[cid]
        report.append(
            {
                "case_id": cid,
                "disposition": res["disposition"],
                "reason": res["reason"],
                "status": "pass",
            }
        )

    assert len(digest) == 64
    assert [row["case_id"] for row in report] == list(EXPECTED_CASE_IDS)
    assert sum(1 for row in report if row["disposition"] == "accepted") == EXPECTED_ACCEPTED_COUNT
    assert sum(1 for row in report if row["disposition"] == "refused") == EXPECTED_REFUSED_COUNT
    assert all(row["status"] == "pass" for row in report)

    # Explicit refusal payload assertions for HG-017 and HG-019
    assert results["HG-017"]["forbidden_fields"] == ["device_id", "tenant_id", "unit_serial"]
    assert results["HG-019"]["forbidden_fields"] == ["raw_source_bytes"]

    # Every stored document passes validate_document and round-trips through load_document
    docs = store.documents()
    assert len(docs) == 8
    for (vendor_id, subject_id), doc in docs.items():
        assert validate_document(doc) == []
        assert load_document(copy.deepcopy(doc)).to_document(vendor_id, subject_id) == doc


# ------------------------------------------------ domain invariant & edge tests


def test_overlapping_vendor_labels_and_controlled_vocabularies() -> None:
    """Vendor-scoped UUID5 definitions isolate overlapping labels and vocabularies."""
    _, results = _replay_up_to("HG-003")
    alpha_gen4 = results["HG-001"]["definition"]
    beta_gen4 = results["HG-002"]["definition"]
    alpha_gen3 = results["HG-003"]["definition"]

    assert alpha_gen4["canonical_label"] == beta_gen4["canonical_label"] == "Gen 4"
    assert alpha_gen4["generation_code"] == beta_gen4["generation_code"] == "gen-4"
    assert alpha_gen4["generation_id"] != beta_gen4["generation_id"]
    assert alpha_gen4["generation_id"] != alpha_gen3["generation_id"]

    # Every controlled vocabulary produces distinct vendor-scoped UUID5s
    store = HardwareGenerationCatalogStore()
    seen_ids: set[str] = set()
    for vocab in VALID_VOCABULARIES:
        res = store.apply(
            _make_definition_op(
                vocabulary=vocab,
                generation_code="gen-shared",
                canonical_label="Shared Code",
            )
        )
        assert res["disposition"] == "accepted", vocab
        gid = res["definition"]["generation_id"]
        assert gid not in seen_ids
        seen_ids.add(gid)

    for bad_vocab in ("", None, "marketing_buzzword", "SILICON_GENERATION"):
        bad = store.apply(_make_definition_op(vocabulary=bad_vocab, generation_code="gen-bad"))
        assert bad == {"disposition": "refused", "reason": "invalid_vocabulary"}


def test_unverified_and_marketing_claims_never_synthesize_or_overwrite_generation() -> None:
    """Unverified/unknown claims stay unknown; marketing names never overwrite technical claims."""
    _, results = _replay_up_to("HG-008")

    # HG-004: unverified claim + unverified spec/license states
    m1 = results["HG-004"]["record"]
    assert m1["generation_status"] == "unknown"
    assert m1["effective_generation"] == "unknown"
    assert m1["resolved_generation"] is None
    assert m1["spec_claims"] == [
        {
            "field": "tdp_watts",
            "value": 170,
            "verification_state": "unverified",
            "license_state": "unverified",
        }
    ]

    # HG-005 + HG-006: marketing name preserves verified technical generation
    m2 = results["HG-006"]["record"]
    assert m2["generation_status"] == "verified"
    assert m2["effective_generation"] == "gen-4"
    assert m2["resolved_generation"]["canonical_label"] == "Gen 4"
    assert len(m2["marketing_names"]) == 1
    assert m2["marketing_names"][0]["marketing_name"] == "Alpha Ultra Series 9000"

    # HG-007: marketing name alone leaves generation unknown
    m3 = results["HG-007"]["record"]
    assert m3["generation_status"] == "unknown"
    assert m3["effective_generation"] == "unknown"
    assert m3["resolved_generation"] is None
    assert m3["technical_claims"] == []
    assert len(m3["marketing_names"]) == 1

    # Explicit verification_state="unknown" also leaves effective_generation="unknown"
    store = HardwareGenerationCatalogStore()
    assert store.apply(_make_definition_op())["disposition"] == "accepted"
    res = store.apply(
        _make_claim_op(
            claim_id="claim-unknown-state",
            verification_state="unknown",
            license_state="unknown",
        )
    )
    assert res["disposition"] == "accepted"
    assert res["record"]["generation_status"] == "unknown"
    assert res["record"]["effective_generation"] == "unknown"
    assert res["record"]["resolved_generation"] is None


def test_mixed_generation_product_family_and_launch_date_independence() -> None:
    """Same family and launch_date support distinct technical generations and source_dates."""
    _, results = _replay_up_to("HG-008")
    m2 = results["HG-005"]["record"]
    m4 = results["HG-008"]["record"]

    assert m2["product_family_id"] == m4["product_family_id"] == "uad-hw-fam:synthetic-alpha-omega"
    assert m2["launch_date"] == m4["launch_date"] == "2025-04-01"
    assert m2["effective_generation"] == "gen-4"
    assert m4["effective_generation"] == "gen-3"
    assert m2["technical_claims"][0]["source_date"] == "2025-01-10"
    assert m4["technical_claims"][0]["source_date"] == "2024-09-12"

    # source_date may also be later than launch_date (post-launch errata) and use UTC Z timestamps
    store = HardwareGenerationCatalogStore()
    assert store.apply(_make_definition_op())["disposition"] == "accepted"
    post_launch = store.apply(
        _make_claim_op(
            claim_id="claim-post-launch",
            source_date="2025-09-01T10:30:00Z",
            launch_date="2025-01-15",
            observed_at="2025-09-02T00:00:00.250Z",
        )
    )
    assert post_launch["disposition"] == "accepted"
    rec = post_launch["record"]
    assert rec["launch_date"] == "2025-01-15"
    assert rec["technical_claims"][0]["source_date"] == "2025-09-01T10:30:00Z"


def test_revised_publication_lineage_and_source_date_monotonicity() -> None:
    """Supersession updates lineage cleanly, allows equal source_date, and refuses regressions."""
    store, results = _replay_up_to("HG-011")
    rev2_doc = results["HG-010"]["record"]
    claims_by_id = {c["claim_id"]: c for c in rev2_doc["technical_claims"]}
    assert claims_by_id["claim-alpha-05-rev1"]["status"] == "superseded"
    assert claims_by_id["claim-alpha-05-rev1"]["superseded_by"] == "claim-alpha-05-rev2"
    assert claims_by_id["claim-alpha-05-rev2"]["status"] == "active"
    assert claims_by_id["claim-alpha-05-rev2"]["supersedes_claim_id"] == "claim-alpha-05-rev1"
    assert claims_by_id["claim-alpha-05-rev2"]["superseded_by"] is None

    # Equal source_date on superseding claim is accepted (non-regressing)
    same_date_rev = store.apply(
        {
            "operation": "record_generation_claim",
            "target_collection": "hardware_catalog",
            "claim_id": "claim-alpha-05-rev3-same-date",
            "supersedes_claim_id": "claim-alpha-05-rev2",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_type": "hardware_revision",
            "subject_id": "uad-hw-rev:synthetic-alpha-m5-b0",
            "vocabulary": "silicon_generation",
            "generation_code": "gen-4",
            "source_id": "synthetic-vendor-alpha-errata",
            "source_date": "2025-04-15",
            "verification_state": "verified",
            "license_state": "open",
            "source_approval_state": "synthetic",
            "evidence": _make_evidence("synthetic-vendor-alpha-errata"),
        }
    )
    assert same_date_rev["disposition"] == "accepted"
    assert len(same_date_rev["record"]["technical_claims"]) == 3

    # Unknown superseded claim (nonexistent subject or nonexistent claim_id) fails closed
    missing_subj = store.apply(
        {
            "operation": "record_generation_claim",
            "target_collection": "hardware_catalog",
            "claim_id": "claim-missing-parent-1",
            "supersedes_claim_id": "claim-does-not-exist",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_type": "product_model",
            "subject_id": "uad-hw-prod:synthetic-alpha-unseen",
            "vocabulary": "silicon_generation",
            "generation_code": "gen-4",
            "source_id": "synthetic-vendor-alpha-errata",
            "source_date": "2025-05-01",
            "source_approval_state": "synthetic",
            "evidence": _make_evidence("synthetic-vendor-alpha-errata"),
        }
    )
    assert missing_subj == {"disposition": "refused", "reason": "unknown_superseded_claim"}

    missing_claim = store.apply(
        {
            "operation": "record_generation_claim",
            "target_collection": "hardware_catalog",
            "claim_id": "claim-missing-parent-2",
            "supersedes_claim_id": "claim-does-not-exist",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_type": "hardware_revision",
            "subject_id": "uad-hw-rev:synthetic-alpha-m5-b0",
            "vocabulary": "silicon_generation",
            "generation_code": "gen-4",
            "source_id": "synthetic-vendor-alpha-errata",
            "source_date": "2025-05-01",
            "source_approval_state": "synthetic",
            "evidence": _make_evidence("synthetic-vendor-alpha-errata"),
        }
    )
    assert missing_claim == {"disposition": "refused", "reason": "unknown_superseded_claim"}


def test_parallel_conflict_disputed_corroboration_and_vocabulary_filter() -> None:
    """Conflicting parallel claims produce disputed; agreeing claims and vocab filters resolve cleanly."""
    _, results = _replay_up_to("HG-013")
    m6 = results["HG-013"]["record"]
    assert m6["generation_status"] == "disputed"
    assert m6["effective_generation"] == "unknown"
    assert m6["resolved_generation"] is None
    assert len(m6["technical_claims"]) == 2

    # Two independent verified claims agreeing on target resolve as verified,
    # and vocabulary filter isolates claims in different vocabularies.
    store = HardwareGenerationCatalogStore()
    assert store.apply(_make_definition_op(vocabulary="silicon_generation", generation_code="gen-4"))["disposition"] == "accepted"
    assert store.apply(_make_definition_op(vocabulary="microarchitecture", generation_code="arch-5", canonical_label="Arch 5"))["disposition"] == "accepted"

    assert store.apply(
        _make_claim_op(
            claim_id="claim-corrob-1",
            vocabulary="silicon_generation",
            generation_code="gen-4",
            source_id="synthetic-source-a",
        )
    )["disposition"] == "accepted"
    corrob = store.apply(
        _make_claim_op(
            claim_id="claim-corrob-2",
            vocabulary="silicon_generation",
            generation_code="gen-4",
            source_id="synthetic-source-b",
        )
    )
    assert corrob["record"]["generation_status"] == "verified"
    assert corrob["record"]["effective_generation"] == "gen-4"

    # Adding a second vocabulary claim creates multi-target conflict without vocabulary filter,
    # while filtering by each vocabulary resolves cleanly.
    store.apply(
        _make_claim_op(
            claim_id="claim-arch-1",
            vocabulary="microarchitecture",
            generation_code="arch-5",
            source_id="synthetic-source-c",
        )
    )
    unfiltered = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_id": "uad-hw-prod:synthetic-example-p1",
        }
    )
    assert unfiltered["record"]["generation_status"] == "disputed"

    only_silicon = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_id": "uad-hw-prod:synthetic-example-p1",
            "vocabulary": "silicon_generation",
        }
    )
    only_arch = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_id": "uad-hw-prod:synthetic-example-p1",
            "vocabulary": "microarchitecture",
        }
    )
    assert only_silicon["record"]["generation_status"] == "verified"
    assert only_silicon["record"]["effective_generation"] == "gen-4"
    assert only_arch["record"]["generation_status"] == "verified"
    assert only_arch["record"]["effective_generation"] == "arch-5"


def test_validity_window_boundaries_and_query_validation() -> None:
    """valid_from is inclusive, valid_until is exclusive, and invalid query args fail closed."""
    store, _ = _replay_up_to("HG-014")
    before = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "at": "2024-12-31T23:59:59Z",
        }
    )
    start_inclusive = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "at": "2025-01-01",
        }
    )
    end_exclusive = store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "at": "2025-12-31",
        }
    )
    assert before["record"]["generation_status"] == "unknown"
    assert start_inclusive["record"]["generation_status"] == "verified"
    assert end_exclusive["record"]["generation_status"] == "unknown"

    assert store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "at": "2025-02-30",
        }
    ) == {"disposition": "refused", "reason": "invalid_query_date"}
    assert store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "vocabulary": "not_a_vocab",
        }
    ) == {"disposition": "refused", "reason": "invalid_vocabulary"}
    assert store.apply(
        {
            "operation": "resolve_generation",
            "vendor_id": "uad-hw-ven:synthetic-alpha",
            "subject_id": "uad-hw-prod:synthetic-alpha-m7",
            "at": "2025-06-01",
        }
    )["record"]["effective_generation"] == "gen-4"


def test_collection_forbidden_keys_raw_bytes_and_publish_gate() -> None:
    """Enforce collection isolation, nested key bans, raw bytes bans, and publish approval gate."""
    store = HardwareGenerationCatalogStore()
    assert store.apply(_make_definition_op())["disposition"] == "accepted"

    # Collection boundaries
    for bad_collection in ("user_data", "software_catalog", ""):
        res = store.apply(_make_definition_op(target_collection=bad_collection, generation_code="gen-col"))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Forbidden unit/tenant/device/observation keys at any depth
    for bad_key in ("serial_number", "unit_serial", "device_id", "tenant_id", "mac_address", "hostname"):
        top_bad = store.apply(_make_claim_op(**{bad_key: "synthetic-placeholder-val"}))
        assert top_bad["disposition"] == "refused"
        assert top_bad["reason"] == "forbidden_unit_or_tenant_identifier"
        assert bad_key in top_bad["forbidden_fields"]

        nested_bad = store.apply(
            _make_claim_op(
                evidence=[
                    {
                        "source_id": "synthetic-example-datasheet",
                        "recorded_at": "2025-02-01T00:00:00Z",
                        "evidence_ref": "synthetic://example/nested",
                        bad_key: "synthetic-placeholder-val",
                    }
                ]
            )
        )
        assert nested_bad["disposition"] == "refused"
        assert nested_bad["reason"] == "forbidden_unit_or_tenant_identifier"

    # Raw source byte keys at any depth
    for raw_key in sorted(RAW_SOURCE_BYTE_KEYS):
        res = store.apply(_make_claim_op(**{raw_key: "SYNTHETIC_PLACEHOLDER_BYTES"}))
        assert res["disposition"] == "refused"
        assert res["reason"] == "unapproved_source_bytes_refused"
        assert raw_key in res["forbidden_fields"]

    # Unapproved definition blocks publish even if claim itself is synthetic
    assert (
        store.apply(
            _make_definition_op(
                generation_code="gen-unapproved-def",
                canonical_label="Unapproved Def",
                source_approval_state="unapproved",
            )
        )["disposition"]
        == "accepted"
    )
    assert (
        store.apply(
            _make_claim_op(
                claim_id="claim-on-unapproved-def",
                subject_id="uad-hw-prod:synthetic-example-p-unapproved-def",
                generation_code="gen-unapproved-def",
                source_approval_state="synthetic",
            )
        )["disposition"]
        == "accepted"
    )
    assert store.apply(
        {
            "operation": "publish_generation_record",
            "target_collection": "hardware_catalog",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_id": "uad-hw-prod:synthetic-example-p-unapproved-def",
        }
    ) == {"disposition": "refused", "reason": "unapproved_source_refused"}

    # Unapproved claim blocks publish until superseded by an approved/synthetic claim
    assert (
        store.apply(
            _make_claim_op(
                claim_id="claim-unapproved-1",
                subject_id="uad-hw-prod:synthetic-example-p2",
                source_date="2025-02-01",
                source_approval_state="unapproved",
            )
        )["disposition"]
        == "accepted"
    )
    assert store.apply(
        {
            "operation": "publish_generation_record",
            "target_collection": "hardware_catalog",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_id": "uad-hw-prod:synthetic-example-p2",
        }
    ) == {"disposition": "refused", "reason": "unapproved_source_refused"}

    assert (
        store.apply(
            _make_claim_op(
                claim_id="claim-approved-2",
                supersedes_claim_id="claim-unapproved-1",
                subject_id="uad-hw-prod:synthetic-example-p2",
                source_date="2025-03-01",
                source_approval_state="approved",
            )
        )["disposition"]
        == "accepted"
    )
    pub_ok = store.apply(
        {
            "operation": "publish_generation_record",
            "target_collection": "hardware_catalog",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_id": "uad-hw-prod:synthetic-example-p2",
        }
    )
    assert pub_ok["disposition"] == "accepted"
    assert pub_ok["record"]["published"] is True


def test_input_validation_refusals_and_document_validator_edges() -> None:
    """Exercise all remaining refusal codes, date parsing, and document validator edges."""
    store = HardwareGenerationCatalogStore()
    assert store.apply("not-a-dict") == {"disposition": "refused", "reason": "invalid_operation"}  # type: ignore[arg-type]
    assert store.apply({"operation": "unknown_op"}) == {"disposition": "refused", "reason": "unknown_operation"}

    # Definition validation edges
    assert store.apply(_make_definition_op(vendor_id="")) == {
        "disposition": "refused",
        "reason": "invalid_generation_definition",
    }
    assert store.apply(_make_definition_op(launch_date="2025-13-01")) == {
        "disposition": "refused",
        "reason": "invalid_launch_date",
    }
    assert store.apply(_make_definition_op(verification_state="bogus")) == {
        "disposition": "refused",
        "reason": "invalid_generation_definition",
    }
    assert store.apply(_make_definition_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    assert store.apply(_make_definition_op(evidence=[{"source_id": "s", "recorded_at": "bad"}])) == {
        "disposition": "refused",
        "reason": "invalid_evidence_shape",
    }
    assert store.apply(_make_definition_op(spec_claims=[{"field": "tdp"}])) == {
        "disposition": "refused",
        "reason": "invalid_spec_claims",
    }

    # Register two definitions to test generation_id mismatches
    def1 = store.apply(_make_definition_op(generation_code="gen-a", canonical_label="Gen A"))["definition"]
    assert store.apply(_make_definition_op(generation_code="gen-b", canonical_label="Gen B"))["disposition"] == "accepted"
    assert store.apply(_make_definition_op(generation_code="gen-a", canonical_label="Gen A")) == {
        "disposition": "refused",
        "reason": "duplicate_generation_definition",
    }

    # Claim validation edges
    assert store.apply(_make_claim_op(generation_code="gen-missing")) == {
        "disposition": "refused",
        "reason": "unknown_generation_definition",
    }
    assert store.apply(
        _make_claim_op(generation_code="gen-b", generation_id=def1["generation_id"])
    ) == {"disposition": "refused", "reason": "generation_definition_mismatch"}
    assert store.apply(_make_claim_op(subject_type="user_device")) == {
        "disposition": "refused",
        "reason": "invalid_claim_shape",
    }
    assert store.apply(_make_claim_op(valid_from="2025-05-01", valid_until="2025-04-01")) == {
        "disposition": "refused",
        "reason": "invalid_validity_window",
    }
    assert store.apply(_make_claim_op(source_date="not-a-date")) == {
        "disposition": "refused",
        "reason": "invalid_source_date",
    }

    # Marketing validation edges
    assert store.apply(
        {
            "operation": "record_marketing_name",
            "target_collection": "hardware_catalog",
            "claim_id": "mkt-bad",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_type": "product_model",
            "subject_id": "uad-hw-prod:synthetic-example-p1",
            "marketing_name": "",
            "source_id": "synthetic-press",
            "source_date": "2025-02-01",
            "evidence": _make_evidence(),
        }
    ) == {"disposition": "refused", "reason": "invalid_marketing_claim"}

    # Publish on unknown subject
    assert store.apply(
        {
            "operation": "publish_generation_record",
            "target_collection": "hardware_catalog",
            "vendor_id": "uad-hw-ven:synthetic-example",
            "subject_id": "uad-hw-prod:does-not-exist",
        }
    ) == {"disposition": "refused", "reason": "unknown_subject"}

    # Date parser rejects non-UTC offsets and non-strings
    assert parse_iso_instant("2025-01-01T00:00:00+02:00") is None
    assert parse_iso_instant(20250101) is None

    # validate_document and load_document edge enforcement
    _, results = _replay_up_to("HG-022")
    valid_doc = copy.deepcopy(results["HG-022"]["record"])
    assert validate_document(valid_doc) == []

    bad_extra = copy.deepcopy(valid_doc)
    bad_extra["unexpected_field"] = True
    assert any("unknown document fields" in p for p in validate_document(bad_extra))

    bad_resolved = copy.deepcopy(valid_doc)
    bad_resolved["generation_status"] = "unknown"
    assert any("resolved_generation must be null" in p for p in validate_document(bad_resolved))
    with pytest.raises(HardwareGenerationError):
        load_document(bad_resolved)


# ------------------------------------------------ offline / stdlib / no-secrets


def test_module_and_contract_tests_are_offline_stdlib_only() -> None:
    """Verify implementation module and this test suite use stdlib-only offline imports."""
    for path in (MODULE_PATH, Path(__file__)):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline import(s) in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
        )


def test_fixture_docs_module_and_tests_contain_no_secrets() -> None:
    """Verify no secret-like patterns exist across fixture, schema, docs, module, or tests."""
    for path in (FIXTURE_PATH, SCHEMA_PATH, MODULE_PATH, DOC_PATH, PROMPT_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern!r} in {path}"
    assert FIXTURE_DATA["synthetic_only"] is True
