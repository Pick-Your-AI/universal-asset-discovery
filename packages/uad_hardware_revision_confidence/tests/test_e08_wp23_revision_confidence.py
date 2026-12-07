"""Offline tests for the revision confidence contract (UAD-E08-WP23-T01, #601).

Standard library + pytest only; Python 3.12+; 100% offline with synthetic data.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from uad_hardware_revision_confidence import (
    ALGORITHM_REVISION,
    COLLECTION,
    THRESHOLDS,
    RevisionConfidenceEngine,
    find_forbidden_keys,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "revision-confidence.json"
)
SPEC_PATH = (
    REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "revision-confidence.md"
)
POINTER_DIR = REPO_ROOT / "packages" / "hardware-matching" / "revision-confidence"


def test_e08_wp23_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == COLLECTION
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    for case in fixture["cases"]:
        case_id = case["name"]
        engine = RevisionConfidenceEngine()
        evaluated: list[dict | None] = []

        for pos, op in enumerate(case["ops"]):
            result = engine.apply(op)
            expect = case["expects"][pos]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{pos}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{pos}]"

            if result["disposition"] == "refused" or "revision_match" not in result:
                evaluated.append(None)
                continue

            mm = result["model_match"]
            rm = result["revision_match"]
            assert rm["algorithm_revision"] == ALGORITHM_REVISION, f"{case_id} op[{pos}]"
            assert rm["thresholds"] == THRESHOLDS, f"{case_id} op[{pos}]"
            assert isinstance(rm["rationale"], list) and rm["rationale"], f"{case_id} op[{pos}]"

            if "model_outcome" in expect:
                assert mm["outcome"] == expect["model_outcome"], f"{case_id} op[{pos}]"
            if "model_confidence" in expect:
                assert mm["confidence"] == expect["model_confidence"], f"{case_id} op[{pos}]"
            if "revision_outcome" in expect:
                assert rm["outcome"] == expect["revision_outcome"], f"{case_id} op[{pos}]"
            if "revision_id" in expect:
                assert rm["revision_id"] == expect["revision_id"], f"{case_id} op[{pos}]"
            if "revision_label" in expect:
                assert rm["revision_label"] == expect["revision_label"], f"{case_id} op[{pos}]"
            if "revision_confidence" in expect:
                assert rm["confidence"] == expect["revision_confidence"], f"{case_id} op[{pos}]"
            if "confidence_tier" in expect:
                assert rm["confidence_tier"] == expect["confidence_tier"], f"{case_id} op[{pos}]"
            if "granularity" in expect:
                assert rm["granularity"] == expect["granularity"], f"{case_id} op[{pos}]"
            if "verification_state" in expect:
                assert rm["verification_state"] == expect["verification_state"], f"{case_id} op[{pos}]"
            if "license_state" in expect:
                assert rm["license_state"] == expect["license_state"], f"{case_id} op[{pos}]"
            if "qualified" in expect:
                assert rm["qualified"] is expect["qualified"], f"{case_id} op[{pos}]"
            if "needs_review" in expect:
                assert rm["needs_review"] is expect["needs_review"], f"{case_id} op[{pos}]"
            if "auto_merge_allowed" in expect:
                assert rm["auto_merge_allowed"] is expect["auto_merge_allowed"], f"{case_id} op[{pos}]"
            if "tied_revision_labels" in expect:
                labels = sorted(item["revision_label"] for item in rm["tied_candidates"])
                assert labels == expect["tied_revision_labels"], f"{case_id} op[{pos}]"
            if "min_contradictions" in expect:
                assert len(rm["contradicting_evidence"]) >= expect["min_contradictions"], f"{case_id} op[{pos}]"
            if "independent_source_count" in expect:
                ind = [src for src in rm["provenance_sources"] if src["independent"]]
                assert len(ind) == expect["independent_source_count"], f"{case_id} op[{pos}]"
            if "same_revision_match_as" in expect:
                prev = evaluated[expect["same_revision_match_as"]]
                assert prev is not None
                assert rm == prev["revision_match"], f"{case_id} op[{pos}]"
                assert mm == prev["model_match"], f"{case_id} op[{pos}]"

            evaluated.append({"model_match": mm, "revision_match": rm})


def _seed_model_and_revision(
    engine: RevisionConfidenceEngine,
    *,
    scope: str,
    rev_label: str,
    rev_ident: dict,
    claims: list[dict],
) -> None:
    assert engine.apply({
        "operation": "register_model",
        "target_collection": COLLECTION,
        "model": {
            "model_id": "model-synth-table",
            "name": "Synthetic Table Model",
            "identifiers": [
                {"type": "pci", "vendor_id": "1022", "device_id": "14d8",
                 "subsystem_vendor": "1022", "subsystem_device": "14d8"}
            ],
        },
    })["disposition"] == "accepted"
    assert engine.apply({
        "operation": "register_revision",
        "target_collection": COLLECTION,
        "revision": {
            "revision_id": f"rev-synth-{scope}-{rev_label}",
            "model_id": "model-synth-table",
            "scope": scope,
            "revision_label": rev_label,
            "identifiers": [rev_ident],
        },
    })["disposition"] == "accepted"
    for claim in claims:
        assert engine.apply({
            "operation": "record_provenance",
            "target_collection": COLLECTION,
            "claim": claim,
        })["disposition"] == "accepted"


@pytest.mark.parametrize(
    "scenario,scope,claims,obs_rev_ident,expected_outcome,expected_conf,expected_qualified",
    [
        (
            "exact_board_revision_verified",
            "board",
            [
                {
                    "model_id": "model-synth-table",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:vendor-a",
                    "source_claim_id": "c-1",
                    "evidence": "Synthetic board spec 2.1",
                    "verification_state": "verified",
                    "license_state": "open",
                },
                {
                    "model_id": "model-synth-table",
                    "scope": "board",
                    "revision_label": "2.1",
                    "source_id": "synthetic:vendor-b",
                    "source_claim_id": "c-2",
                    "evidence": "Synthetic board confirm 2.1",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "smbios_board_revision",
                "manufacturer": "SynthBoard",
                "product": "TableModel",
                "board_revision": "2.1",
            },
            "resolved",
            1.0,
            True,
        ),
        (
            "two_tied_provenance_sources",
            "stepping",
            [
                {
                    "model_id": "model-synth-table",
                    "scope": "stepping",
                    "revision_label": "B0",
                    "source_id": "synthetic:source-alpha",
                    "source_claim_id": "c-tie-1",
                    "evidence": "Synthetic stepping B0",
                    "verification_state": "verified",
                    "license_state": "open",
                },
                {
                    "model_id": "model-synth-table",
                    "scope": "stepping",
                    "revision_label": "B2",
                    "source_id": "synthetic:source-beta",
                    "source_claim_id": "c-tie-2",
                    "evidence": "Synthetic stepping B2",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": "B0",
            },
            "ambiguous_contradiction",
            0.0,
            False,
        ),
        (
            "unknown_stepping_omitted",
            "stepping",
            [
                {
                    "model_id": "model-synth-table",
                    "scope": "stepping",
                    "revision_label": "C0",
                    "source_id": "synthetic:source-gamma",
                    "source_claim_id": "c-unk-1",
                    "evidence": "Synthetic stepping C0",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            None,
            "unknown_revision",
            0.0,
            False,
        ),
        (
            "unknown_stepping_placeholder",
            "stepping",
            [
                {
                    "model_id": "model-synth-table",
                    "scope": "stepping",
                    "revision_label": "C0",
                    "source_id": "synthetic:source-gamma",
                    "source_claim_id": "c-unk-2",
                    "evidence": "Synthetic stepping C0",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": "unknown",
            },
            "unknown_revision",
            0.0,
            False,
        ),
        (
            "unknown_stepping_question_suffix",
            "stepping",
            [
                {
                    "model_id": "model-synth-table",
                    "scope": "stepping",
                    "revision_label": "C0",
                    "source_id": "synthetic:source-gamma",
                    "source_claim_id": "c-unk-3",
                    "evidence": "Synthetic stepping C0",
                    "verification_state": "verified",
                    "license_state": "open",
                },
            ],
            {
                "type": "cpuid_stepping",
                "vendor": "SynthAMD",
                "family": "19",
                "model": "61",
                "stepping": "C0-?",
            },
            "unknown_revision",
            0.0,
            False,
        ),
    ],
)
def test_e08_wp23_table_driven_core_scenarios(
    scenario: str,
    scope: str,
    claims: list[dict],
    obs_rev_ident: dict | None,
    expected_outcome: str,
    expected_conf: float,
    expected_qualified: bool,
) -> None:
    engine = RevisionConfidenceEngine()
    registered_ident = (
        {
            "type": "smbios_board_revision",
            "manufacturer": "SynthBoard",
            "product": "TableModel",
            "board_revision": "2.1",
        }
        if scope == "board"
        else {
            "type": "cpuid_stepping",
            "vendor": "SynthAMD",
            "family": "19",
            "model": "61",
            "stepping": claims[0]["revision_label"],
        }
    )
    _seed_model_and_revision(
        engine,
        scope=scope,
        rev_label=claims[0]["revision_label"],
        rev_ident=registered_ident,
        claims=claims,
    )

    obs: dict = {
        "observation_id": f"obs-synth-{scenario}",
        "scope": scope,
        "model_identifiers": [
            {"type": "pci", "vendor_id": "1022", "device_id": "14d8",
             "subsystem_vendor": "1022", "subsystem_device": "14d8"}
        ],
    }
    if obs_rev_ident is not None:
        obs["revision_identifier"] = obs_rev_ident

    res = engine.apply({
        "operation": "evaluate_revision_confidence",
        "target_collection": COLLECTION,
        "observation": obs,
    })
    assert res["disposition"] == "accepted", scenario
    assert res["model_match"]["outcome"] == "resolved", scenario
    assert res["model_match"]["confidence"] == 1.0, scenario
    assert res["revision_match"]["outcome"] == expected_outcome, scenario
    assert res["revision_match"]["confidence"] == expected_conf, scenario
    assert res["revision_match"]["qualified"] is expected_qualified, scenario


def test_e08_wp23_evaluation_is_read_only() -> None:
    engine = RevisionConfidenceEngine()
    _seed_model_and_revision(
        engine,
        scope="board",
        rev_label="2.1",
        rev_ident={
            "type": "smbios_board_revision",
            "manufacturer": "SynthBoard",
            "product": "TableModel",
            "board_revision": "2.1",
        },
        claims=[{
            "model_id": "model-synth-table",
            "scope": "board",
            "revision_label": "2.1",
            "source_id": "synthetic:vendor-a",
            "source_claim_id": "c-ro-1",
            "evidence": "Synthetic board spec 2.1",
            "verification_state": "verified",
            "license_state": "open",
        }],
    )
    before_models = copy.deepcopy(engine.models)
    before_revs = copy.deepcopy(engine.revisions)
    before_prov = copy.deepcopy(engine.provenance)

    res = engine.apply({
        "operation": "evaluate_revision_confidence",
        "target_collection": COLLECTION,
        "observation": {
            "observation_id": "obs-synth-ro",
            "scope": "board",
            "model_identifiers": [
                {"type": "pci", "vendor_id": "1022", "device_id": "14d8",
                 "subsystem_vendor": "1022", "subsystem_device": "14d8"}
            ],
            "revision_identifier": {
                "type": "smbios_board_revision",
                "manufacturer": "SynthBoard",
                "product": "TableModel",
                "board_revision": "2.1",
            },
        },
    })
    assert res["revision_match"]["outcome"] == "resolved"
    assert engine.models == before_models
    assert engine.revisions == before_revs
    assert engine.provenance == before_prov


def test_e08_wp23_privacy_and_unapproved_bytes_refusals() -> None:
    engine = RevisionConfidenceEngine()
    for bad_key, bad_val in (
        ("serial_number", "SYNTH-SN-001"),
        ("unit_serial", "SYNTH-UNIT-001"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("device_id", "synth-unit-device-1"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("user_id", "synth-user-1"),
        ("hostname", "synth-host.example.invalid"),
        ("mac_address", "02:00:00:00:00:01"),
        ("ip_addr", "192.0.2.10"),
        ("email", "synth@example.invalid"),
    ):
        res = engine.apply({
            "operation": "evaluate_revision_confidence",
            "target_collection": COLLECTION,
            "observation": {
                "observation_id": "obs-synth-bad",
                "scope": "board",
                bad_key: bad_val,
            },
        })
        assert res["disposition"] == "refused", bad_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", bad_key
        assert bad_key in res["forbidden_fields"], bad_key

    # Structural PCI device_id must NOT trigger forbidden key detection.
    assert find_forbidden_keys({
        "type": "pci",
        "vendor_id": "10de",
        "device_id": "2805",
    }) == []

    # Unapproved source bytes refused across payload keys.
    for byte_key in ("raw_source_bytes", "source_bytes", "unapproved_bytes", "raw_payload"):
        res = engine.apply({
            "operation": "evaluate_revision_confidence",
            "target_collection": COLLECTION,
            "observation": {
                "observation_id": "obs-synth-bytes",
                "scope": "board",
                byte_key: "placeholder-bytes",
            },
        })
        assert res["disposition"] == "refused", byte_key
        assert res["reason"] == "unapproved_source_bytes", byte_key


def test_e08_wp23_validation_and_boundary_refusals() -> None:
    engine = RevisionConfidenceEngine()

    assert engine.apply("not-a-dict")["reason"] == "invalid_operation_shape"
    assert engine.apply({"target_collection": "software_catalog"})["reason"] == "forbidden_target_collection"
    assert engine.apply({"operation": "unknown_op"})["reason"] == "unknown_operation"
    assert engine.apply({"operation": "register_model", "model": {}})["reason"] == "invalid_model_shape"
    assert engine.apply({
        "operation": "register_model",
        "model": {"model_id": "m1", "name": "Synth", "identifiers": [{"type": "bogus"}]},
    })["reason"] == "invalid_identifier_shape"

    engine.apply({
        "operation": "register_model",
        "model": {"model_id": "m1", "name": "Synth Model"},
    })
    assert engine.apply({
        "operation": "register_model",
        "model": {"model_id": "m1", "name": "Synth Model"},
    })["reason"] == "duplicate_model"

    assert engine.apply({
        "operation": "register_revision",
        "revision": {"revision_id": "r1", "model_id": "missing", "scope": "board", "revision_label": "1.0"},
    })["reason"] == "unknown_model"
    assert engine.apply({
        "operation": "register_revision",
        "revision": {"revision_id": "r1", "model_id": "m1", "scope": "watts", "revision_label": "1.0"},
    })["reason"] == "invalid_scope"

    engine.apply({
        "operation": "register_revision",
        "revision": {"revision_id": "r1", "model_id": "m1", "scope": "board", "revision_label": "1.0"},
    })
    assert engine.apply({
        "operation": "register_revision",
        "revision": {"revision_id": "r1", "model_id": "m1", "scope": "board", "revision_label": "1.0"},
    })["reason"] == "duplicate_revision"

    assert engine.apply({
        "operation": "record_provenance",
        "claim": {
            "model_id": "m1", "scope": "board", "revision_label": "1.0",
            "source_id": "synthetic:s", "source_claim_id": "c1", "evidence": "e",
            "verification_state": "magic",
        },
    })["reason"] == "invalid_verification_state"
    assert engine.apply({
        "operation": "record_provenance",
        "claim": {
            "model_id": "m1", "scope": "board", "revision_label": "1.0",
            "source_id": "synthetic:s", "source_claim_id": "c1", "evidence": "e",
            "license_state": "public_domain_magic",
        },
    })["reason"] == "invalid_license_state"
    assert engine.apply({
        "operation": "evaluate_revision_confidence",
        "observation": {"observation_id": "o1", "scope": "invalid"},
    })["reason"] == "invalid_scope"


def test_e08_wp23_validity_window_boundaries() -> None:
    engine = RevisionConfidenceEngine()
    _seed_model_and_revision(
        engine,
        scope="silicon",
        rev_label="A0",
        rev_ident={
            "type": "silicon_stepping",
            "vendor": "SynthWin",
            "part": "W1",
            "stepping": "A0",
        },
        claims=[{
            "model_id": "model-synth-table",
            "scope": "silicon",
            "revision_label": "A0",
            "source_id": "synthetic:window-src",
            "source_claim_id": "c-win",
            "evidence": "Synthetic bounded claim",
            "verification_state": "verified",
            "license_state": "open",
            "valid_from": "2025-01-01",
            "valid_until": "2025-12-31",
        }],
    )
    base_obs = {
        "observation_id": "obs-synth-win",
        "scope": "silicon",
        "model_identifiers": [
            {"type": "pci", "vendor_id": "1022", "device_id": "14d8",
             "subsystem_vendor": "1022", "subsystem_device": "14d8"}
        ],
        "revision_identifier": {
            "type": "silicon_stepping",
            "vendor": "SynthWin",
            "part": "W1",
            "stepping": "A0",
        },
    }
    # valid_from inclusive
    at_start = engine.apply({
        "operation": "evaluate_revision_confidence",
        "observation": {**base_obs, "now": "2025-01-01"},
    })
    assert at_start["revision_match"]["outcome"] == "resolved"
    # valid_until exclusive
    at_end = engine.apply({
        "operation": "evaluate_revision_confidence",
        "observation": {**base_obs, "now": "2025-12-31"},
    })
    assert at_end["revision_match"]["outcome"] == "unknown_revision"


def test_e08_wp23_spec_and_pointer_conventions() -> None:
    assert (POINTER_DIR / "README.md").is_file()
    assert list(POINTER_DIR.glob("*.py")) == []

    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    for case in fixture["cases"]:
        assert case["name"] in spec_text, f"missing fixture case {case['name']} in spec"
