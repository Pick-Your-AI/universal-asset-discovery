"""Offline tests for hardware catalog verification contract (UAD-E08-WP26-T01, #604).

Standard library only; Python 3.12+. Imported by dotted package name with
PYTHONPATH=packages.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from uad_hardware_catalog_verification import (
    ALGORITHM_REVISION,
    COLLECTION,
    CONTRACT_VERSION,
    HardwareCatalogVerificationEngine,
    normalize_unit_claim,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_hardware_catalog_verification").is_dir()

FIXTURE_PATH = (
    REPO_ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "hardware-catalog"
    / "catalog-verification.json"
)
SPEC_PATH = (
    REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-verification.md"
)
POINTER_DIR = REPO_ROOT / "packages" / "hardware-matching" / "catalog-verification"


def _seed_subject(
    engine: HardwareCatalogVerificationEngine,
    *,
    product_id: str = "prod-synth-test-1",
    revisions: list[dict] | None = None,
) -> None:
    res = engine.apply({
        "operation": "register_subject",
        "target_collection": COLLECTION,
        "subject": {
            "product_id": product_id,
            "manufacturer_id": "mfg-synth-test",
            "model_slug": f"slug-{product_id}",
            "revisions": revisions
            if revisions is not None
            else [
                {
                    "revision_id": "rev-synth-b1",
                    "scope": "stepping",
                    "revision_label": "B1",
                    "supported": True,
                    "revision_status": "resolved",
                },
                {
                    "revision_id": "rev-synth-board-2",
                    "scope": "board",
                    "revision_label": "2.0",
                    "supported": True,
                    "revision_status": "resolved",
                },
                {
                    "revision_id": "rev-synth-unresolved",
                    "scope": "stepping",
                    "revision_label": None,
                    "supported": False,
                    "revision_status": "unresolved",
                },
            ],
        },
    })
    assert res["disposition"] == "accepted"


def _seed_source(
    engine: HardwareCatalogVerificationEngine,
    *,
    source_id: str = "synthetic:vendor-a",
    locator: str = "https://synthetic.example.invalid/catalog/test-a",
    expected_digest: str = "sha256:" + "a" * 64,
    observed_digest: str | None = None,
    availability: str = "available",
    license_state: str = "synthetic",
    redistribution_status: str = "synthetic_only",
    terms: str | None = None,
) -> dict:
    payload: dict = {
        "source_id": source_id,
        "evidence_locator": locator,
        "pinned_ref": "rev-1.0",
        "expected_digest": expected_digest,
        "availability": availability,
        "retrieved_at": "2026-03-01T00:00:00Z",
        "reviewed_by": "actor-synth-rev",
        "reviewed_at": "2026-03-01T00:10:00Z",
        "license_state": license_state,
        "redistribution_status": redistribution_status,
    }
    if observed_digest is not None:
        payload["observed_digest"] = observed_digest
    if terms is not None:
        payload["terms"] = terms
    return engine.apply({
        "operation": "register_source",
        "target_collection": COLLECTION,
        "source": payload,
    })


def test_fixture_cases_replay() -> None:
    raw_bytes = FIXTURE_PATH.read_bytes()
    fixture_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    assert len(fixture_sha256) == 64

    fixture = json.loads(raw_bytes.decode("utf-8"))
    assert fixture["collection"] == COLLECTION
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert CONTRACT_VERSION == "1.0.0"
    assert ALGORITHM_REVISION == "1.0.0"

    for case in fixture["cases"]:
        case_id = case["name"]
        engine = HardwareCatalogVerificationEngine()
        assert len(case["ops"]) == len(case["expects"]), case_id
        for idx, op in enumerate(case["ops"]):
            result = engine.apply(op)
            expect = case["expects"][idx]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{idx}] -> {result}"
            assert result["reason"] == expect["reason"], f"{case_id} op[{idx}] -> {result}"
            assert result["source_bytes_published"] is False

            if "checklist_status" in expect:
                chk = result["checklist"]
                assert chk["checklist_status"] == expect["checklist_status"], case_id
            if "verified_field_count" in expect:
                container = result.get("checklist") or result.get("audit")
                if "verified_fields" in container:
                    assert len(container["verified_fields"]) == expect["verified_field_count"], case_id
                else:
                    assert container["verified_field_count"] == expect["verified_field_count"], case_id
            if "unresolved_field_count" in expect:
                container = result.get("checklist") or result.get("audit")
                if "unresolved_fields" in container:
                    assert len(container["unresolved_fields"]) == expect["unresolved_field_count"], case_id
                else:
                    assert container["unresolved_field_count"] == expect["unresolved_field_count"], case_id
            if "redistribution_decision" in expect:
                assert (
                    result["checklist"]["redistribution_decision"]["decision"]
                    == expect["redistribution_decision"]
                ), case_id
            if "published" in expect:
                assert result["checklist"]["published"] is expect["published"], case_id
            if "every_verified_field_has_one_eligible_locator" in expect:
                assert (
                    result["audit"]["every_verified_field_has_one_eligible_locator"]
                    is expect["every_verified_field_has_one_eligible_locator"]
                ), case_id
            if "disputed_claims_unresolved" in expect:
                assert (
                    result["audit"]["disputed_claims_unresolved"]
                    is expect["disputed_claims_unresolved"]
                ), case_id


def test_verified_fields_have_single_stable_locator_and_disputed_stay_unresolved() -> None:
    engine = HardwareCatalogVerificationEngine()
    _seed_subject(engine)
    _seed_source(
        engine,
        source_id="synthetic:vendor-a",
        locator="https://synthetic.example.invalid/catalog/test-a",
        expected_digest="sha256:" + "1" * 64,
    )
    _seed_source(
        engine,
        source_id="synthetic:vendor-b",
        locator="https://synthetic.example.invalid/catalog/test-b",
        expected_digest="sha256:" + "2" * 64,
    )

    res = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-unit-1",
        "subject": {"product_id": "prod-synth-test-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-ghz",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "specification",
                "attribute": "clock",
                "value": "4.0",
                "spec_type": "frequency",
                "unit": "GHz",
                "condition": {"clock_mode": "base"},
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:vendor-a",
                "source_record_id": "r1",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#base",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
            {
                "claim_id": "c-mhz",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "specification",
                "attribute": "clock",
                "value": "4000",
                "spec_type": "frequency",
                "unit": "MHz",
                "condition": {"clock_mode": "base"},
                "claim_origin": "observed",
                "verification_state": "verified",
                "source_id": "synthetic:vendor-b",
                "source_record_id": "r2",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-b#base",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
            {
                "claim_id": "c-tdp-1",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "specification",
                "attribute": "tdp",
                "value": "65",
                "spec_type": "power",
                "unit": "W",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:vendor-a",
                "source_record_id": "r3",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#tdp",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
            {
                "claim_id": "c-tdp-2",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "specification",
                "attribute": "tdp",
                "value": "85",
                "spec_type": "power",
                "unit": "W",
                "claim_origin": "observed",
                "verification_state": "verified",
                "source_id": "synthetic:vendor-b",
                "source_record_id": "r4",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-b#tdp",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
        ],
    })
    assert res["disposition"] == "accepted"
    chk = res["checklist"]
    assert chk["checklist_status"] == "partial_unresolved"
    assert len(chk["verified_fields"]) == 1
    vf = chk["verified_fields"][0]
    assert vf["evidence_locator"] == "https://synthetic.example.invalid/catalog/test-a#base"
    assert vf["supporting_claim_ids"] == ["c-ghz", "c-mhz"]
    assert vf["unit_check"]["normalized_value"] == "4000000000"
    assert vf["unit_check"]["normalized_unit"] == "Hz"

    assert len(chk["unresolved_fields"]) == 1
    uf = chk["unresolved_fields"][0]
    assert uf["evidence_locator"] is None
    assert uf["status"] == "unresolved"
    assert "disputed_claims" in uf["unresolved_reasons"]
    assert len(uf["claims"]) == 2


def test_sample_source_digest_changes() -> None:
    engine = HardwareCatalogVerificationEngine()
    _seed_subject(engine)
    _seed_source(
        engine,
        source_id="synthetic:digest-src",
        locator="https://synthetic.example.invalid/catalog/test-a",
        expected_digest="sha256:" + "a" * 64,
        observed_digest="sha256:" + "a" * 64,
    )

    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-digest-1",
        "subject": {"product_id": "prod-synth-test-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-dig-1",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "specification",
                "attribute": "tdp",
                "value": "45",
                "spec_type": "power",
                "unit": "W",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:digest-src",
                "source_record_id": "rec-1",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#tdp",
                "recorded_at": "2026-03-01T00:00:00Z",
            }
        ],
    })
    assert built["checklist"]["checklist_status"] == "verified"

    upd = engine.apply({
        "operation": "update_source",
        "target_collection": COLLECTION,
        "source_id": "synthetic:digest-src",
        "observed_digest": "sha256:" + "b" * 64,
        "updated_at": "2026-03-01T02:00:00Z",
    })
    assert upd["disposition"] == "accepted"
    assert upd["source"]["digest_matches"] is False
    assert upd["source"]["eligible"] is False
    assert "source_digest_changed" in upd["source"]["ineligibility_reasons"]
    assert len(engine.source_history["synthetic:digest-src"]) == 2

    pub = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-digest-1",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T02:10:00Z",
    })
    assert pub["disposition"] == "refused"
    assert pub["reason"] == "source_digest_changed"


def test_unavailable_source_and_missing_source() -> None:
    engine = HardwareCatalogVerificationEngine()
    _seed_subject(engine)
    _seed_source(
        engine,
        source_id="synthetic:down-src",
        locator="https://synthetic.example.invalid/catalog/down",
        availability="unavailable",
    )

    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-unavail",
        "subject": {"product_id": "prod-synth-test-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-down",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "product",
                "attribute": "model_slug",
                "value": "slug-prod-synth-test-1",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:down-src",
                "source_record_id": "rec-down",
                "evidence_locator": "https://synthetic.example.invalid/catalog/down#model",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
            {
                "claim_id": "c-missing",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "product",
                "attribute": "manufacturer",
                "value": "SynthCorp",
                "claim_origin": "observed",
                "verification_state": "verified",
                "source_id": "synthetic:never-registered",
                "source_record_id": "rec-miss",
                "evidence_locator": "https://synthetic.example.invalid/catalog/miss#mfg",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
        ],
    })
    assert built["checklist"]["checklist_status"] == "blocked"
    assert len(built["checklist"]["unresolved_fields"]) == 2
    assert all(
        "source_unavailable" in uf["unresolved_reasons"]
        for uf in built["checklist"]["unresolved_fields"]
    )
    pub = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-unavail",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T01:10:00Z",
    })
    assert pub["disposition"] == "refused"
    assert pub["reason"] == "source_unavailable"


@pytest.mark.parametrize(
    "license_state,redistribution_status,terms,expected_eligible,expected_decision",
    [
        ("cleared", "approved", "Cleared catalog spec rights", True, "approved"),
        ("synthetic", "synthetic_only", None, True, "synthetic_only"),
        ("cleared", "approved", None, False, "blocked"),
        ("unapproved_proprietary", "unapproved", None, False, "blocked"),
        ("unknown", "unknown", None, False, "blocked"),
        ("restricted", "restricted", None, False, "blocked"),
    ],
)
def test_unapproved_license_and_redistribution_decisions(
    license_state: str,
    redistribution_status: str,
    terms: str | None,
    expected_eligible: bool,
    expected_decision: str,
) -> None:
    engine = HardwareCatalogVerificationEngine()
    _seed_subject(engine)
    src_res = _seed_source(
        engine,
        source_id="synthetic:lic-src",
        locator="https://synthetic.example.invalid/catalog/lic",
        license_state=license_state,
        redistribution_status=redistribution_status,
        terms=terms,
    )
    assert src_res["source"]["eligible"] is expected_eligible

    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-lic",
        "subject": {"product_id": "prod-synth-test-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-lic",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "product",
                "attribute": "manufacturer",
                "value": "SynthCorp",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:lic-src",
                "source_record_id": "rec-lic",
                "evidence_locator": "https://synthetic.example.invalid/catalog/lic#mfg",
                "recorded_at": "2026-03-01T00:00:00Z",
            }
        ],
    })
    chk = built["checklist"]
    assert chk["redistribution_decision"]["decision"] == expected_decision
    assert chk["redistribution_decision"]["allowed"] is expected_eligible
    assert chk["source_bytes_published"] is False

    pub = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-lic",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T01:10:00Z",
    })
    if expected_eligible:
        assert pub["disposition"] == "accepted"
    else:
        assert pub["disposition"] == "refused"
        assert pub["reason"] == "unapproved_license"


def test_unsupported_revision_assertions() -> None:
    engine = HardwareCatalogVerificationEngine()
    _seed_subject(engine)
    _seed_source(engine)

    claims = [
        # 1. Uncatalogued revision_id
        {
            "claim_id": "c-rev-uncat",
            "level": "revision",
            "product_id": "prod-synth-test-1",
            "revision_id": "rev-synth-nonexistent",
            "revision_scope": "stepping",
            "scope": "stepping",
            "attribute": "stepping_code",
            "value": "C0",
            "claim_origin": "submitted",
            "verification_state": "verified",
            "source_id": "synthetic:vendor-a",
            "source_record_id": "r1",
            "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#c0",
            "recorded_at": "2026-03-01T00:00:00Z",
        },
        # 2. Cataloged but unsupported/unresolved revision
        {
            "claim_id": "c-rev-unres",
            "level": "revision",
            "product_id": "prod-synth-test-1",
            "revision_id": "rev-synth-unresolved",
            "revision_scope": "stepping",
            "scope": "specification",
            "attribute": "tdp",
            "value": "75",
            "spec_type": "power",
            "unit": "W",
            "claim_origin": "submitted",
            "verification_state": "verified",
            "source_id": "synthetic:vendor-a",
            "source_record_id": "r2",
            "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#unres",
            "recorded_at": "2026-03-01T00:00:00Z",
        },
        # 3. Product-level claim illegally carrying revision_id
        {
            "claim_id": "c-prod-with-rev",
            "level": "product",
            "product_id": "prod-synth-test-1",
            "revision_id": "rev-synth-b1",
            "scope": "product",
            "attribute": "model_slug",
            "value": "slug-prod-synth-test-1",
            "claim_origin": "submitted",
            "verification_state": "verified",
            "source_id": "synthetic:vendor-a",
            "source_record_id": "r3",
            "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#prod",
            "recorded_at": "2026-03-01T00:00:00Z",
        },
    ]
    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-rev-bad",
        "subject": {"product_id": "prod-synth-test-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": claims,
    })
    chk = built["checklist"]
    assert chk["checklist_status"] == "blocked"
    assert len(chk["verified_fields"]) == 0
    assert len(chk["unsupported_assertions"]) == 3
    for uf in chk["unresolved_fields"]:
        assert "unsupported_revision_assertion" in uf["unresolved_reasons"]

    pub = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-rev-bad",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T01:10:00Z",
    })
    assert pub["disposition"] == "refused"
    assert pub["reason"] == "unsupported_revision_assertion"


@pytest.mark.parametrize(
    "kwargs,expected_status,expected_reason,expected_norm,expected_unit",
    [
        (
            {"spec_type": "power", "value": "1500", "unit": "mW", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "1.5",
            "W",
        ),
        (
            {"spec_type": "energy", "value": "72000", "unit": "mWh", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "72",
            "Wh",
        ),
        (
            {"spec_type": "capacity", "value": "1", "unit": "TiB", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "1099511627776",
            "byte",
        ),
        (
            {"spec_type": "capacity", "value": "1", "unit": "TB", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "1000000000000",
            "byte",
        ),
        (
            {"spec_type": "power", "value": "50", "unit": "Wh", "unit_standard": None, "verification_state": "verified"},
            "failed",
            "incompatible_unit_dimension",
            None,
            None,
        ),
        (
            {"spec_type": "capacity", "value": "8", "unit": "GB", "unit_standard": "iec_binary", "verification_state": "verified"},
            "failed",
            "ambiguous_unit_standard",
            None,
            None,
        ),
        (
            {"spec_type": "power", "value": -5, "unit": "W", "unit_standard": None, "verification_state": "verified"},
            "failed",
            "invalid_spec_value",
            None,
            None,
        ),
        (
            {"spec_type": "power", "value": None, "unit": "W", "unit_standard": None, "verification_state": "unknown"},
            "not_applicable",
            "unknown_value",
            None,
            None,
        ),
        (
            {"spec_type": "power", "value": "65", "unit": "W", "unit_standard": None, "verification_state": "unknown"},
            "failed",
            "unknown_claim_must_have_null_value",
            None,
            None,
        ),
    ],
)
def test_unit_checks_all_dimensions_and_boundary_cases(
    kwargs: dict,
    expected_status: str,
    expected_reason: str,
    expected_norm: str | None,
    expected_unit: str | None,
) -> None:
    uc = normalize_unit_claim(**kwargs)
    assert uc["status"] == expected_status
    assert uc["reason"] == expected_reason
    assert uc["normalized_value"] == expected_norm
    assert uc["normalized_unit"] == expected_unit


def test_product_and_revision_levels_and_publish_modes() -> None:
    engine = HardwareCatalogVerificationEngine()
    _seed_subject(engine)
    _seed_source(engine)

    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-levels",
        "subject": {"product_id": "prod-synth-test-1", "revision_id": "rev-synth-b1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-prod-1",
                "level": "product",
                "product_id": "prod-synth-test-1",
                "scope": "product",
                "attribute": "manufacturer",
                "value": "SynthCo",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:vendor-a",
                "source_record_id": "r1",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#mfg",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
            {
                "claim_id": "c-rev-1",
                "level": "revision",
                "product_id": "prod-synth-test-1",
                "revision_id": "rev-synth-b1",
                "revision_scope": "stepping",
                "scope": "stepping",
                "attribute": "stepping_code",
                "value": "B1",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:vendor-a",
                "source_record_id": "r2",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#b1",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
            {
                "claim_id": "c-rev-unproven",
                "level": "revision",
                "product_id": "prod-synth-test-1",
                "revision_id": "rev-synth-b1",
                "revision_scope": "stepping",
                "scope": "specification",
                "attribute": "tdp",
                "value": "75",
                "spec_type": "power",
                "unit": "W",
                "claim_origin": "submitted",
                "verification_state": "unverified",
                "source_id": "synthetic:vendor-a",
                "source_record_id": "r3",
                "evidence_locator": "https://synthetic.example.invalid/catalog/test-a#tdp",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
        ],
    })
    chk = built["checklist"]
    assert chk["levels"]["product"]["verified_count"] == 1
    assert chk["levels"]["product"]["unresolved_count"] == 0
    assert chk["levels"]["revision"]["verified_count"] == 1
    assert chk["levels"]["revision"]["unresolved_count"] == 1

    # Strict publish refuses, allow_unresolved=True publishes verified fields while keeping unresolved explicit
    assert engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-levels",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T01:10:00Z",
    })["reason"] == "unproven_spec"

    pub_ok = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-levels",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T01:15:00Z",
        "allow_unresolved": True,
    })
    assert pub_ok["disposition"] == "accepted"
    assert pub_ok["publication"]["published_verified_field_count"] == 2
    assert pub_ok["publication"]["recorded_unresolved_field_count"] == 1

    # Duplicate identical publish is idempotent; conflicting publish refused
    pub_dup = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-levels",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T01:16:00Z",
        "allow_unresolved": True,
    })
    assert pub_dup["reason"] == "duplicate"
    assert engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-levels",
        "published_by": "actor-synth-other",
        "published_at": "2026-03-01T01:17:00Z",
    })["reason"] == "already_published"


@pytest.mark.parametrize(
    "payload,expected_reason",
    [
        ({"operation": "register_subject", "target_collection": "user_data"}, "forbidden_target_collection"),
        ({"operation": "register_subject", "target_collection": "software_catalog"}, "forbidden_target_collection"),
        ({"operation": "register_source", "target_collection": COLLECTION, "raw_source_bytes": "example"}, "unapproved_source_bytes"),
        ({"operation": "build_checklist", "target_collection": COLLECTION, "nested": {"source_bytes": "example"}}, "unapproved_source_bytes"),
        ({"operation": "build_checklist", "target_collection": COLLECTION, "publish_source_bytes": True}, "unapproved_source_bytes"),
        ({"operation": "register_subject", "target_collection": COLLECTION, "subject": {"device_uuid": "synthetic-dev-1"}}, "forbidden_unit_or_tenant_identifier"),
        ({"operation": "register_subject", "target_collection": COLLECTION, "subject": {"nested": {"serial_number": "SYNTH-001"}}}, "forbidden_unit_or_tenant_identifier"),
        ({"operation": "register_subject", "target_collection": COLLECTION, "subject": {"observation_id": "obs-1"}}, "forbidden_unit_or_tenant_identifier"),
        ({"operation": "register_subject", "target_collection": COLLECTION, "subject": {"installation_id": "inst-1"}}, "forbidden_unit_or_tenant_identifier"),
    ],
)
def test_collection_privacy_smbios_and_source_bytes_boundaries(
    payload: dict, expected_reason: str
) -> None:
    engine = HardwareCatalogVerificationEngine()
    res = engine.apply(payload)
    assert res["disposition"] == "refused"
    assert res["reason"] == expected_reason
    assert res["source_bytes_published"] is False


def test_deterministic_replay_identical_digests() -> None:
    ops = [
        {
            "operation": "register_subject",
            "target_collection": COLLECTION,
            "subject": {
                "product_id": "prod-synth-det",
                "manufacturer_id": "mfg-synth-det",
                "model_slug": "synth-det",
            },
        },
        {
            "operation": "register_source",
            "target_collection": COLLECTION,
            "source": {
                "source_id": "synthetic:det",
                "evidence_locator": "https://synthetic.example.invalid/det/spec",
                "pinned_ref": "v1",
                "expected_digest": "sha256:" + "9" * 64,
                "availability": "available",
                "retrieved_at": "2026-03-01T00:00:00Z",
                "reviewed_by": "actor-synth-rev",
                "reviewed_at": "2026-03-01T00:10:00Z",
                "license_state": "synthetic",
                "redistribution_status": "synthetic_only",
            },
        },
        {
            "operation": "build_checklist",
            "target_collection": COLLECTION,
            "checklist_id": "chk-det",
            "subject": {"product_id": "prod-synth-det"},
            "built_by": "actor-synth-rev",
            "built_at": "2026-03-01T01:00:00Z",
            "claims": [
                {
                    "claim_id": "c-det-1",
                    "level": "product",
                    "product_id": "prod-synth-det",
                    "scope": "product",
                    "attribute": "manufacturer",
                    "value": "SynthDet",
                    "claim_origin": "submitted",
                    "verification_state": "verified",
                    "source_id": "synthetic:det",
                    "source_record_id": "rec-det",
                    "evidence_locator": "https://synthetic.example.invalid/det/spec#mfg",
                    "recorded_at": "2026-03-01T00:00:00Z",
                }
            ],
        },
    ]

    e1 = HardwareCatalogVerificationEngine()
    e2 = HardwareCatalogVerificationEngine()
    r1 = [e1.apply(op) for op in ops]
    r2 = [e2.apply(op) for op in ops]
    assert r1 == r2
    assert r1[-1]["checklist"]["checklist_digest"].startswith("sha256:")


def test_malformed_inputs_and_lifecycle_refusals() -> None:
    engine = HardwareCatalogVerificationEngine()
    assert engine.apply("not-a-dict")["reason"] == "invalid_operation_shape"  # type: ignore[arg-type]
    assert engine.apply({"target_collection": COLLECTION})["reason"] == "invalid_operation_shape"
    assert engine.apply({"operation": "unknown_op", "target_collection": COLLECTION})["reason"] == "unknown_operation"
    assert engine.apply({"operation": "get_checklist", "checklist_id": ""})["reason"] == "invalid_lookup_shape"
    assert engine.apply({"operation": "audit_checklist", "checklist_id": "missing"})["reason"] == "unknown_checklist"
    assert engine.apply({
        "operation": "update_source",
        "target_collection": COLLECTION,
        "source_id": "missing",
        "updated_at": "2026-03-01T00:00:00Z",
    })["reason"] == "unknown_source"


def test_spec_doc_and_pointer_conventions() -> None:
    assert (POINTER_DIR / "README.md").is_file()
    assert list(POINTER_DIR.glob("*.py")) == []
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    for case in fixture["cases"]:
        case_prefix = "-".join(case["name"].split("-", 2)[:2])
        assert case_prefix in spec_text, case["name"]
