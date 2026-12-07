"""Offline contract tests for UAD-E18-WP08-T01 (#1350).

Verifies product and revision matching with synthetic vendor IDs, normalized
model strings, ambiguous revisions, and cross-vendor shared model aliases against
the repository's hardware catalog, alias, ingest matching, and revision
confidence contracts using Python 3.12+ standard library only, 100% offline,
and strictly synthetic fixtures.

Covers:
  - Exact product and revision deterministic resolution (`identifier_exact`,
    `identifier_exact+board_revision`, active single-owner `alias`).
  - Normalized model strings (NFC Unicode normalization, whitespace collapse,
    case and punctuation preservation) and exact whitespace-only board revision
    comparison.
  - Ambiguous candidates returning uncertainty, reasons, and all candidates
    without guessing or auto-merging:
      * Two synthetic vendors sharing a model alias (`alias_collision`).
      * Two confirmed revisions of one product without disambiguating board
        revision (`ambiguous_revision`) or with non-catalog revision strings
        (`board_revision_not_in_catalog`).
      * Shared identifiers across products (`shared_identifier_across_products`)
        and disjoint identifiers (`identifiers_disagree`).
      * Contradicting revision provenance in `RevisionConfidenceEngine`
        (`ambiguous_contradiction`).
  - Input-order permutation invariance across catalog registration order, alias
    registration order, revision table order, observation key order, and
    provenance claim order.
  - Explicit recording of unsupported inputs and unverified fields (unconfirmed
    revisions, family/vendor aliases, expired aliases, SMBIOS placeholders,
    unknown hardware, unindexed revisions, unknown revision tokens).
  - Three-collections boundary (`user_data`, `hardware_catalog`,
    `software_catalog`), zero unit serials in `hardware_catalog`, tenant-side
    source lineage preservation, and passive discovery boundary.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import random
import re
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "matching"
    / "e18-wp08-verify-product-revision-matching.json"
)
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP08-T01.md"

UUID_RE = re.compile(r"[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}")
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


HW_CATALOG_MODEL = _load_module(
    "uad_e18_wp08_hw_catalog_model",
    ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model" / "hardware_catalog.py",
)
HW_ALIASES = _load_module(
    "uad_e18_wp08_hw_aliases",
    ROOT / "schemas" / "hardware-catalog" / "hardware-aliases" / "hardware_aliases.py",
)
HW_MATCHING = _load_module(
    "uad_e18_wp08_hw_matching",
    ROOT / "packages" / "uad_hardware_catalog_matching" / "hardware_catalog_matching.py",
)
REV_CONFIDENCE = _load_module(
    "uad_e18_wp08_rev_confidence",
    ROOT / "packages" / "uad_hardware_revision_confidence" / "e08_wp23_revision_confidence.py",
)
INGEST_MATCHING = _load_module(
    "uad_e18_wp08_ingest_matching",
    ROOT / "services" / "ingest" / "matching" / "hardware" / "matching_hardware.py",
)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]
CASES_BY_ID = {case["case_id"]: case for case in CASES}
NEGATIVE_CONTROLS = FIXTURE["negative_controls"]


def _extract_outcome(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "catalog_id": record["catalog_id"],
        "match_confidence": record["match_confidence"],
        "quality_state": record["quality_state"],
        "quality_reasons": record["quality_reasons"],
        "method": record["match"]["method"],
        "candidates": record["match"]["candidates"],
        "candidate_products": record["match"]["candidate_products"],
    }


def _permute_dict(obj: Any, rng: random.Random) -> Any:
    """Return a deep copy with dictionary key order deterministically shuffled."""
    if isinstance(obj, dict):
        keys = list(obj.keys())
        rng.shuffle(keys)
        return {k: _permute_dict(obj[k], rng) for k in keys}
    if isinstance(obj, list):
        return [_permute_dict(item, rng) for item in obj]
    return obj


def _build_permuted_matcher(
    fixture_data: dict[str, Any],
    *,
    ops_order: list[dict[str, Any]],
    revs_order: list[dict[str, Any]],
) -> Any:
    """Build HardwareIngestMatcher from permuted model/alias/revision lists."""
    permuted = {
        "catalog_operations": ops_order,
        "revisions": revs_order,
    }
    return INGEST_MATCHING.build_from_fixture(permuted)


def _assert_unit_isolation(
    observation: dict[str, Any],
    record: dict[str, Any],
    matcher: Any,
    case_id: str,
) -> None:
    """Assert unit serials and tenant/device IDs never leak into catalog queries."""
    assert record["unit_identifiers"] == observation.get("unit", {}), case_id
    assert record["tenant_id"] == observation["tenant_id"], case_id
    assert record["device_id"] == observation["device_id"], case_id
    assert record["observation_id"] == observation["observation_id"], case_id

    sent_json = json.dumps(matcher.queries)
    assert "board_revision" not in sent_json, case_id
    for query in matcher.queries:
        assert HW_MATCHING.find_forbidden_keys(query) == [], (case_id, query)
        assert str(query.get("observation_id", "")).startswith("query-"), (case_id, query)

    unit_values = {str(v) for v in (observation.get("unit") or {}).values() if v}
    context_ids = {
        str(observation["tenant_id"]),
        str(observation["device_id"]),
        str(observation["observation_id"]),
    }
    for value in unit_values | context_ids:
        assert value.casefold() not in sent_json.casefold(), (case_id, value)


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo layout, and three-collections schema validation
# ---------------------------------------------------------------------------


def test_layout_synthetic_hygiene_and_catalog_schema_validation() -> None:
    assert WORK_ITEM_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert OBSERVATION_SCHEMA_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_PATH.parent / "__init__.py").exists()

    # Ensure unique basename across repository.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert len(matches) == 1, matches

    # Ensure zero local machine paths in test file and fixture.
    for path in (Path(__file__), FIXTURE_PATH):
        text = path.read_text(encoding="utf-8")
        for m in LOCAL_PATH_RE.finditer(text):
            raise AssertionError(f"local home path {m.group(0)!r} in {path}")

    assert FIXTURE["issue"] == 1350
    assert FIXTURE["work_item"] == "UAD-E18-WP08-T01"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["collections"] == ["user_data", "hardware_catalog", "software_catalog"]

    # Validate catalog_dataset against universal-hardware-catalog-model contract.
    catalog_errors = HW_CATALOG_MODEL.validate(FIXTURE["catalog_dataset"])
    assert catalog_errors == [], catalog_errors

    # Synthetic vendor IDs must never use real commercial PCI vendor IDs.
    for op in FIXTURE["catalog_operations"]:
        if op["operation"] == "register_model":
            for ident in op["model"].get("identifiers", []):
                if ident["type"] in ("pci", "usb"):
                    assert ident["vendor_id"].startswith("fff"), ident


# ---------------------------------------------------------------------------
# 2. Replay all positive, ambiguous, normalized, and unsupported cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_fixture_cases_replay_deterministically(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["case_id"]
    obs_before = copy.deepcopy(case["observation"])
    matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)
    record = matcher.match(copy.deepcopy(case["observation"]))

    assert case["observation"] == obs_before
    assert _extract_outcome(record) == case["expected"], case["case_id"]
    _assert_unit_isolation(case["observation"], record, matcher, case["case_id"])

    # catalog_id is always a revision UUID or None, never a product ID.
    product_ids = {rev["product_id"] for rev in FIXTURE["revisions"]}
    assert record["catalog_id"] not in product_ids, case["case_id"]
    if record["catalog_id"] is not None:
        uuid.UUID(record["catalog_id"])
        assert record["quality_state"] == "observed"
        assert record["quality_reasons"] == []
        assert 0.0 <= record["match_confidence"] <= 1.0
    else:
        assert record["match_confidence"] is None
        assert len(record["quality_reasons"]) == 1
        assert record["match"]["unmatched_reason"] == record["quality_reasons"][0]


def test_catalog_and_alias_registries_are_read_only() -> None:
    matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)
    models_before = copy.deepcopy(matcher.catalog.models)
    aliases_before = [a.to_dict() for a in matcher.catalog.alias_store.records()]

    for case in CASES:
        matcher.match(copy.deepcopy(case["observation"]))

    assert matcher.catalog.models == models_before
    assert [a.to_dict() for a in matcher.catalog.alias_store.records()] == aliases_before


# ---------------------------------------------------------------------------
# 3. Testing requirement: Two vendors sharing alias + two revisions of one
#    product, with input-order permutation invariance
# ---------------------------------------------------------------------------


def test_cross_vendor_shared_alias_and_two_revisions_return_uncertainty_and_evidence() -> None:
    matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)

    # Exact product + revision 1.0 and 2.0 resolve deterministically.
    rev1 = matcher.match(copy.deepcopy(CASES_BY_ID["E18-WP08-EXACT-ALPHA-REV-1-0"]["observation"]))
    rev2 = matcher.match(copy.deepcopy(CASES_BY_ID["E18-WP08-EXACT-ALPHA-REV-2-0-WHITESPACE"]["observation"]))
    assert rev1["catalog_id"] == "a1000001-0000-4000-8000-000000000101"
    assert rev2["catalog_id"] == "a1000002-0000-4000-8000-000000000102"
    assert rev1["catalog_id"] != rev2["catalog_id"]
    assert rev1["match_confidence"] == 1.0
    assert rev2["match_confidence"] == 1.0

    # Two revisions of one product without board_revision -> ambiguous_revision + evidence.
    ambig_rev = matcher.match(
        copy.deepcopy(CASES_BY_ID["E18-WP08-AMBIGUOUS-REVISION-MISSING-BOARD-REV"]["observation"])
    )
    assert ambig_rev["catalog_id"] is None
    assert ambig_rev["match_confidence"] is None
    assert ambig_rev["quality_state"] == "partial"
    assert ambig_rev["quality_reasons"] == ["ambiguous_revision"]
    assert ambig_rev["match"]["candidates"] == [
        "a1000001-0000-4000-8000-000000000101",
        "a1000002-0000-4000-8000-000000000102",
        "a1000003-0000-4000-8000-000000000103",
    ]
    assert ambig_rev["match"]["candidate_products"] == [
        "uad-hw-prod:synthetic-vendor-alpha/board-m100"
    ]
    assert ambig_rev["match"]["catalog_explanation"]

    # Two vendors sharing a model alias ("Falcon Pro") -> alias_collision + both vendors' evidence.
    ambig_alias = matcher.match(
        copy.deepcopy(CASES_BY_ID["E18-WP08-CROSS-VENDOR-SHARED-ALIAS-COLLISION"]["observation"])
    )
    assert ambig_alias["catalog_id"] is None
    assert ambig_alias["match_confidence"] is None
    assert ambig_alias["quality_state"] == "partial"
    assert ambig_alias["quality_reasons"] == ["alias_collision"]
    assert ambig_alias["match"]["method"] == "alias_collision"
    assert ambig_alias["match"]["candidates"] == [
        "a1000001-0000-4000-8000-000000000101",
        "b2000001-0000-4000-8000-000000000201",
    ]
    assert ambig_alias["match"]["candidate_products"] == [
        "uad-hw-prod:synthetic-vendor-alpha/board-m100",
        "uad-hw-prod:synthetic-vendor-beta/board-b200",
    ]
    assert "alias_collision" in ambig_alias["match"]["catalog_explanation"]


def test_permuted_input_order_yields_identical_matching_results() -> None:
    """Permute vendors, models, aliases, revisions, observation keys, and probe order."""
    baseline_matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)
    baseline = {
        case["case_id"]: _extract_outcome(
            baseline_matcher.match(copy.deepcopy(case["observation"]))
        )
        for case in CASES
    }

    ops = list(FIXTURE["catalog_operations"])
    revs = list(FIXTURE["revisions"])
    rng = random.Random(1350)

    # Test deterministic permutations: reverse + 6 independent seeded shuffles.
    permutations: list[tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]] = [
        (list(reversed(ops)), list(reversed(revs)), list(reversed(CASES))),
    ]
    for _ in range(6):
        p_ops = copy.deepcopy(ops)
        p_revs = copy.deepcopy(revs)
        p_cases = copy.deepcopy(CASES)
        rng.shuffle(p_ops)
        rng.shuffle(p_revs)
        rng.shuffle(p_cases)
        p_ops = [_permute_dict(op, rng) for op in p_ops]
        p_cases = [
            {**case, "observation": _permute_dict(case["observation"], rng)}
            for case in p_cases
        ]
        permutations.append((p_ops, p_revs, p_cases))

    for idx, (p_ops, p_revs, p_cases) in enumerate(permutations):
        matcher = _build_permuted_matcher(FIXTURE, ops_order=p_ops, revs_order=p_revs)
        for case in p_cases:
            got = _extract_outcome(matcher.match(copy.deepcopy(case["observation"])))
            assert got == baseline[case["case_id"]], (
                f"permutation {idx} diverged on {case['case_id']}: {got} != {baseline[case['case_id']]}"
            )


def test_revision_confidence_permutation_invariance_and_ambiguity() -> None:
    """Verify RevisionConfidenceEngine under exact, ambiguous/conflicting, and permuted inputs."""
    base_models = [
        {
            "model_id": "model-alpha-m100",
            "name": "Board M100",
            "identifiers": [
                {
                    "type": "pci",
                    "vendor_id": "fffe",
                    "device_id": "0100",
                    "subsystem_vendor": "fffe",
                    "subsystem_device": "0001",
                },
                {
                    "type": "smbios_product",
                    "manufacturer": "Synthetic Vendor Alpha",
                    "product": "Board M100",
                },
            ],
        },
        {
            "model_id": "model-beta-b200",
            "name": "Board B200",
            "identifiers": [
                {
                    "type": "pci",
                    "vendor_id": "fffd",
                    "device_id": "0200",
                    "subsystem_vendor": "fffd",
                    "subsystem_device": "0002",
                }
            ],
        },
    ]
    base_revisions = [
        {
            "revision_id": "rev-alpha-m100-1.0",
            "model_id": "model-alpha-m100",
            "scope": "board",
            "revision_label": "1.0",
            "identifiers": [
                {
                    "type": "smbios_board_revision",
                    "manufacturer": "Synthetic Vendor Alpha",
                    "product": "Board M100",
                    "board_revision": "1.0",
                }
            ],
        },
        {
            "revision_id": "rev-alpha-m100-2.0",
            "model_id": "model-alpha-m100",
            "scope": "board",
            "revision_label": "2.0",
            "identifiers": [
                {
                    "type": "smbios_board_revision",
                    "manufacturer": "Synthetic Vendor Alpha",
                    "product": "Board M100",
                    "board_revision": "2.0",
                }
            ],
        },
    ]
    # Exact verified claims for 1.0 on board scope, plus conflicting claims for beta on stepping scope.
    base_claims = [
        {
            "model_id": "model-alpha-m100",
            "scope": "board",
            "revision_label": "1.0",
            "source_id": "synthetic:vendor-alpha-sheet",
            "source_claim_id": "claim-alpha-1",
            "evidence": "Synthetic Vendor Alpha board revision 1.0 datasheet.",
            "verification_state": "verified",
            "license_state": "open",
        },
        {
            "model_id": "model-alpha-m100",
            "scope": "board",
            "revision_label": "1.0",
            "source_id": "synthetic:dmi-corroboration",
            "source_claim_id": "claim-alpha-2",
            "evidence": "Synthetic independent DMI confirmation for revision 1.0.",
            "verification_state": "verified",
            "license_state": "open",
        },
        {
            "model_id": "model-alpha-m100",
            "scope": "stepping",
            "revision_label": "A0",
            "source_id": "synthetic:source-x",
            "source_claim_id": "claim-step-1",
            "evidence": "Synthetic stepping claim A0.",
            "verification_state": "verified",
            "license_state": "open",
        },
        {
            "model_id": "model-alpha-m100",
            "scope": "stepping",
            "revision_label": "B0",
            "source_id": "synthetic:source-y",
            "source_claim_id": "claim-step-2",
            "evidence": "Synthetic contradicting stepping claim B0.",
            "verification_state": "verified",
            "license_state": "open",
        },
    ]

    exact_obs = {
        "observation_id": "obs-rc-exact-1",
        "scope": "board",
        "model_identifiers": [
            {
                "type": "pci",
                "vendor_id": "fffe",
                "device_id": "0100",
                "subsystem_vendor": "fffe",
                "subsystem_device": "0001",
            }
        ],
        "revision_identifier": {
            "type": "smbios_board_revision",
            "manufacturer": "Synthetic Vendor Alpha",
            "product": "Board M100",
            "board_revision": "1.0",
        },
    }
    conflict_obs = {
        "observation_id": "obs-rc-conflict-2",
        "scope": "stepping",
        "model_identifiers": [
            {
                "type": "smbios_product",
                "manufacturer": "Synthetic Vendor Alpha",
                "product": "Board M100",
            }
        ],
        "revision_identifier": {
            "type": "silicon_stepping",
            "vendor": "Synthetic Vendor Alpha",
            "part": "M100",
            "stepping": "A0",
        },
    }
    stepping_rev = {
        "revision_id": "rev-alpha-m100-step-a0",
        "model_id": "model-alpha-m100",
        "scope": "stepping",
        "revision_label": "A0",
        "identifiers": [
            {
                "type": "silicon_stepping",
                "vendor": "Synthetic Vendor Alpha",
                "part": "M100",
                "stepping": "A0",
            }
        ],
    }

    all_revs = base_revisions + [stepping_rev]
    rng = random.Random(1350)
    exact_snapshots: list[dict[str, Any]] = []
    conflict_snapshots: list[dict[str, Any]] = []

    for run_idx in range(5):
        m_order = list(base_models)
        r_order = list(all_revs)
        c_order = list(base_claims)
        if run_idx == 1:
            m_order.reverse()
            r_order.reverse()
            c_order.reverse()
        elif run_idx > 1:
            rng.shuffle(m_order)
            rng.shuffle(r_order)
            rng.shuffle(c_order)

        engine = REV_CONFIDENCE.RevisionConfidenceEngine()
        for m in m_order:
            assert engine.apply({
                "target_collection": "hardware_catalog",
                "operation": "register_model",
                "model": m,
            })["disposition"] == "accepted"
        for r in r_order:
            assert engine.apply({
                "target_collection": "hardware_catalog",
                "operation": "register_revision",
                "revision": r,
            })["disposition"] == "accepted"
        for c in c_order:
            assert engine.apply({
                "target_collection": "hardware_catalog",
                "operation": "record_provenance",
                "claim": c,
            })["disposition"] == "accepted"

        res_exact = engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "evaluate_revision_confidence",
            "observation": copy.deepcopy(exact_obs),
        })
        res_conflict = engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "evaluate_revision_confidence",
            "observation": copy.deepcopy(conflict_obs),
        })
        exact_snapshots.append(res_exact)
        conflict_snapshots.append(res_conflict)

    # Exact match verified & identical across all permutations.
    first_exact = exact_snapshots[0]
    assert first_exact["model_match"]["outcome"] == "resolved"
    assert first_exact["revision_match"]["outcome"] == "resolved"
    assert first_exact["revision_match"]["revision_id"] == "rev-alpha-m100-1.0"
    assert first_exact["revision_match"]["confidence"] == 1.0
    assert first_exact["revision_match"]["confidence_tier"] == "verified"
    assert first_exact["revision_match"]["auto_merge_allowed"] is True
    for snap in exact_snapshots[1:]:
        assert snap == first_exact

    # Contradiction returns uncertainty + evidence and stays identical across permutations.
    first_conflict = conflict_snapshots[0]
    assert first_conflict["model_match"]["outcome"] == "resolved"
    assert first_conflict["revision_match"]["outcome"] == "ambiguous_contradiction"
    assert first_conflict["revision_match"]["revision_id"] is None
    assert first_conflict["revision_match"]["confidence"] == 0.0
    assert first_conflict["revision_match"]["confidence_tier"] == "conflicted"
    assert first_conflict["revision_match"]["needs_review"] is True
    assert first_conflict["revision_match"]["auto_merge_allowed"] is False
    assert len(first_conflict["revision_match"]["tied_candidates"]) == 2
    assert len(first_conflict["revision_match"]["contradicting_evidence"]) == 2
    for snap in conflict_snapshots[1:]:
        assert snap == first_conflict


# ---------------------------------------------------------------------------
# 4. Normalization rules, PCI subsystem specificity, and unsupported inputs
# ---------------------------------------------------------------------------


def test_model_string_and_revision_normalization_boundaries() -> None:
    # normalize_form collapses whitespace and NFC-normalizes without folding case or punctuation.
    assert HW_ALIASES.normalize_form("  Falcon\u00a0\tPro  ") == "Falcon Pro"
    assert HW_ALIASES.normalize_form("Cafe\u0301 Board") == "Caf\u00e9 Board"
    assert HW_ALIASES.normalize_form("Board M100") != HW_ALIASES.normalize_form("board m100")
    assert HW_ALIASES.normalize_form("Board-M100") != HW_ALIASES.normalize_form("Board M100")

    # normalize_revision collapses whitespace only; "1.0" != "rev 1.0" != "1.00".
    assert INGEST_MATCHING.normalize_revision("  1.0\t ") == "1.0"
    assert INGEST_MATCHING.normalize_revision("rev 1.0") != "1.0"
    assert INGEST_MATCHING.normalize_revision("1.00") != "1.0"

    # PCI subsystem mismatch never silently falls back to vendor:device.
    matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)
    obs = {
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "device_id": "22222222-2222-4222-8222-222222222250",
        "observation_id": "33333333-3333-4333-8333-333333333350",
        "observed_at": "2026-04-01T12:00:00Z",
        "unit": {"serial_number": "SYNTHETIC-SN-SUBSYS-01"},
        "product": {
            "pci": {
                "vendor_id": "fffe",
                "device_id": "0100",
                "subsystem_vendor": "fffe",
                "subsystem_device": "9999",
            },
            "name": "Board M100",
        },
    }
    rec = matcher.match(obs)
    assert rec["catalog_id"] is None
    assert rec["match_confidence"] is None
    assert rec["quality_state"] == "partial"
    assert rec["quality_reasons"] == ["name_only_needs_review"]


@pytest.mark.parametrize(
    "placeholder",
    ["To Be Filled By O.E.M.", "Not Specified", "Default string", "", "   "],
)
def test_all_smbios_placeholders_remain_explicitly_unmatched(placeholder: str) -> None:
    matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)
    obs = {
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "device_id": "22222222-2222-4222-8222-222222222260",
        "observation_id": "33333333-3333-4333-8333-333333333360",
        "observed_at": "2026-04-01T12:00:00Z",
        "unit": {"serial_number": "SYNTHETIC-SN-PLACEHOLDER"},
        "product": {
            "smbios": {
                "manufacturer": "Synthetic Vendor Alpha",
                "product": placeholder,
            }
        },
    }
    rec = matcher.match(obs)
    assert rec["catalog_id"] is None
    assert rec["match_confidence"] is None
    assert rec["quality_state"] == "unknown"
    assert rec["quality_reasons"] == ["smbios_placeholder"]


@pytest.mark.parametrize("token", ["unknown", "N/A", "??", "To Be Filled By O.E.M.", None])
def test_unsupported_revision_tokens_and_weak_models_explicit_in_revision_engine(
    token: str | None,
) -> None:
    engine = REV_CONFIDENCE.RevisionConfidenceEngine()
    engine.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "model": {
            "model_id": "model-synth-alpha",
            "name": "Board M100",
            "identifiers": [{"type": "usb", "vendor_id": "fffc", "product_id": "0301"}],
        },
    })

    rev_ident = (
        {
            "type": "smbios_board_revision",
            "manufacturer": "Synthetic Vendor Alpha",
            "product": "Board M100",
            "board_revision": token,
        }
        if token is not None
        else None
    )
    res = engine.apply({
        "target_collection": "hardware_catalog",
        "operation": "evaluate_revision_confidence",
        "observation": {
            "observation_id": "obs-unsupported-token",
            "scope": "board",
            "model_identifiers": [{"type": "usb", "vendor_id": "fffc", "product_id": "0301"}],
            "revision_identifier": rev_ident,
        },
    })
    assert res["disposition"] == "accepted"
    assert res["model_match"]["outcome"] == "resolved"
    assert res["revision_match"]["outcome"] == "unknown_revision"
    assert res["revision_match"]["confidence"] == 0.0
    assert res["revision_match"]["needs_review"] is True

    # Weak model-only observation never qualifies a revision.
    weak = engine.apply({
        "target_collection": "hardware_catalog",
        "operation": "evaluate_revision_confidence",
        "observation": {
            "observation_id": "obs-weak-name-only",
            "scope": "board",
            "name": "Board M100",
        },
    })
    assert weak["revision_match"]["outcome"] == "disqualified_weak_model"
    assert weak["revision_match"]["confidence"] == 0.0
    assert weak["revision_match"]["qualified"] is False


# ---------------------------------------------------------------------------
# 5. Negative controls: serial/tenant leaks, wrong collection, lineage, passive
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS,
    ids=[c["control_id"] for c in NEGATIVE_CONTROLS],
)
def test_ingest_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)
    obs = copy.deepcopy(control["observation"])
    expected = control["expected"]

    if control["kind"] == "ingest_refusal":
        with pytest.raises(INGEST_MATCHING.ObservationRefused) as exc_info:
            matcher.match(obs)
        assert expected["missing_field"] in str(exc_info.value)
        assert matcher.queries == []
    else:
        assert control["kind"] == "ingest_unit_leak_block"
        record = matcher.match(obs)
        assert len(matcher.queries) == expected["queries_sent"] == 0
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["quality_state"] == expected["quality_state"]
        assert record["quality_reasons"] == expected["quality_reasons"]


@pytest.mark.parametrize(
    ("forbidden_key", "forbidden_value"),
    [
        ("serial_number", "SYNTHETIC-SERIAL-LEAK-01"),
        ("unit_serial", "SYNTHETIC-UNIT-LEAK-02"),
        ("physical_serial", "SYNTHETIC-PHYS-LEAK-03"),
        ("device_uuid", "22222222-2222-4222-8222-222222222299"),
        ("tenant_id", "11111111-1111-4111-8111-111111111199"),
        ("user_id", "synthetic-user-99"),
    ],
)
def test_catalog_and_revision_engines_reject_unit_serials_and_tenant_keys(
    forbidden_key: str,
    forbidden_value: str,
) -> None:
    hw_matcher = HW_MATCHING.HardwareCatalogMatcher()
    res_hw = hw_matcher.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "model": {
            "model_id": "model-leak-test",
            "name": "Leak Test",
            forbidden_key: forbidden_value,
        },
    })
    assert res_hw["disposition"] == "refused"
    assert res_hw["reason"] == "forbidden_unit_or_tenant_identifier"

    rev_engine = REV_CONFIDENCE.RevisionConfidenceEngine()
    res_rev = rev_engine.apply({
        "target_collection": "hardware_catalog",
        "operation": "evaluate_revision_confidence",
        "observation": {
            "observation_id": "obs-leak-test",
            "scope": "board",
            forbidden_key: forbidden_value,
        },
    })
    assert res_rev["disposition"] == "refused"
    assert res_rev["reason"] == "forbidden_unit_or_tenant_identifier"

    # Wrong collection and unapproved raw source bytes are refused.
    assert hw_matcher.apply({"target_collection": "user_data", "operation": "resolve_observation"}) == {
        "disposition": "refused",
        "reason": "forbidden_target_collection",
    }
    assert rev_engine.apply({
        "target_collection": "hardware_catalog",
        "operation": "evaluate_revision_confidence",
        "observation": {
            "observation_id": "obs-raw-bytes",
            "scope": "board",
            "raw_source_bytes": "c3ludGhldGljLWJ5dGVz",
        },
    }) == {
        "disposition": "refused",
        "reason": "unapproved_source_bytes",
    }

    # Universal hardware catalog validator also rejects leaked serial fields.
    mutated = copy.deepcopy(FIXTURE["catalog_dataset"])
    mutated["products"][0][forbidden_key] = forbidden_value
    errors = HW_CATALOG_MODEL.validate(mutated)
    assert any(err.startswith("leak:") for err in errors), errors


def test_dual_source_observations_preserve_distinct_lineage_in_user_data() -> None:
    """Two distinct sources resolving to the same catalog entry preserve independent lineage."""
    matcher = INGEST_MATCHING.build_from_fixture(FIXTURE)
    observations = copy.deepcopy(FIXTURE["dual_source_observations"])
    assert len(observations) == 2

    records = []
    for obs in observations:
        matched = matcher.match(copy.deepcopy(obs))
        envelope = {
            "source_id": obs["source_id"],
            "source_record_id": obs["source_record_id"],
            "device_id": obs["device_id"],
            "observation_id": obs["observation_id"],
            "observed_at": obs["observed_at"],
            "ingested_at": obs["ingested_at"],
            "collector_version": obs["collector_version"],
            "schema_version": obs["schema_version"],
            "raw_value": obs["raw_value"],
            "normalized_value": obs["product"],
            "catalog_id": matched["catalog_id"],
            "match_confidence": matched["match_confidence"],
            "quality": {
                "state": matched["quality_state"],
                "reasons": matched["quality_reasons"],
            },
        }
        assert set(OBS_SCHEMA["required"]) <= set(envelope.keys())
        for uuid_field in ("source_id", "device_id", "observation_id", "catalog_id"):
            assert UUID_RE.fullmatch(envelope[uuid_field]), uuid_field
        records.append((envelope, matched))

    # Both resolve to the exact same catalog revision while preserving distinct source evidence.
    assert records[0][0]["catalog_id"] == records[1][0]["catalog_id"] == "a1000001-0000-4000-8000-000000000101"
    assert records[0][0]["source_id"] != records[1][0]["source_id"]
    assert records[0][0]["observation_id"] != records[1][0]["observation_id"]
    assert records[0][0]["observed_at"] != records[1][0]["observed_at"]
    assert records[0][0]["raw_value"] != records[1][0]["raw_value"]
    assert records[0][1]["unit_identifiers"] == {"serial_number": "SYNTHETIC-UNIT-DUAL-0001"}

    # Passive discovery boundary: no compute/workload keys emitted in match output.
    serialized = json.dumps([r[1] for r in records]).lower()
    for forbidden_compute in ("start_workload", "benchmark", "project_attach", "compute_opt_in"):
        assert forbidden_compute not in serialized
