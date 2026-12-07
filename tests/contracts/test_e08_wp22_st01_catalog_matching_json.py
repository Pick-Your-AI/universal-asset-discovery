"""Offline contract tests for UAD-E08-WP22-T01-ST01 (#622).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/catalog-matching.json`` against
``packages/uad_hardware_catalog_matching/hardware_catalog_matching.py`` and
verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 16 documented ST01/T01 cases (``HM-001-PCI-SUBSYSTEM-EXACT`` through
  ``HM-016-DETERMINISM``) replayed with exact expected disposition, reason,
  outcome, subject, candidates, method, confidence, revision flag,
  ``algorithm_revision``, and deterministic ``explanation``
- Ordered evidence-backed ranking (exact documented identifier -> bounded alias
  -> name_only review -> unresolved_unknown), read-only matching guarantees,
  and non-auto-merge of unconfirmed revisions and tied candidates
- PCI/USB/SMBIOS full-specificity matching, SMBIOS placeholder exclusion, alias
  expiry boundary and missing-model fallback, and recursive unit/tenant
  identifier and collection-boundary refusals

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "schemas/hardware-catalog marker missing"

_PACKAGES_DIR = str(ROOT / "packages")
if _PACKAGES_DIR not in sys.path:
    sys.path.insert(0, _PACKAGES_DIR)

from uad_hardware_catalog_matching.hardware_catalog_matching import (  # noqa: E402
    ALGORITHM_REVISION,
    ALIAS_CONFIDENCE,
    COLLECTION,
    CONTRACT_VERSION,
    FORBIDDEN_KEY_SUBSTRINGS,
    FORBIDDEN_KEYS,
    IDENTIFIER_CONFIDENCE,
    SMBIOS_PLACEHOLDERS,
    STRUCTURAL_KEY_EXEMPTIONS,
    HardwareCatalogMatcher,
    find_forbidden_keys,
)

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-matching.json"
)
MODULE_PATH = (
    ROOT / "packages" / "uad_hardware_catalog_matching" / "hardware_catalog_matching.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_hardware_catalog_matching"
    / "tests"
    / "test_hardware_catalog_matching.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-matching.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP22-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP22-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "HM-001-PCI-SUBSYSTEM-EXACT",
    "HM-002-PCI-SUBSYSTEM-MISMATCH-NAME-ONLY",
    "HM-003-SHARED-USB-IDENTIFIER",
    "HM-004-SMBIOS-PLACEHOLDER-UNMATCHED",
    "HM-005-SMBIOS-PRODUCT-EXACT",
    "HM-006-ALIAS-SINGLE-OWNER",
    "HM-007-ALIAS-COLLISION-WITH-REASON",
    "HM-008-NAME-ONLY-NEVER-RESOLVES",
    "HM-009-UNCONFIRMED-REVISION-NO-AUTO-MERGE",
    "HM-010-TIED-CANDIDATES-NO-AUTO-MERGE",
    "HM-011-NO-CANDIDATE",
    "HM-012-EXPIRED-ALIAS-UNRESOLVABLE",
    "HM-013-SERIAL-TENANT-REFUSED",
    "HM-014-WRONG-COLLECTION-REFUSED",
    "HM-015-UNKNOWN-OPERATION-REFUSED",
    "HM-016-DETERMINISM",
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

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _make_alias(
    *,
    alias_id: str,
    raw_form: str,
    target_id: str,
    effective_from: str = "2026-01-01T00:00:00Z",
    effective_until: str | None = None,
    alias_type: str = "oem",
) -> dict[str, Any]:
    return {
        "alias_id": alias_id,
        "raw_form": raw_form,
        "normalized_form": raw_form,
        "locale": "en",
        "source": {
            "source_id": "synthetic:example-alias-registry",
            "recorded_at": effective_from,
        },
        "validity": {
            "effective_from": effective_from,
            "effective_until": effective_until,
        },
        "target": {
            "entity_type": "model",
            "target_id": target_id,
        },
        "alias_type": alias_type,
        "curation_status": "curated",
        "verification_state": "verified",
    }


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay every operation of one fixture case on a fresh matcher."""
    matcher = HardwareCatalogMatcher()
    steps: list[dict[str, Any]] = []
    explanations: list[str | None] = []

    for pos, op in enumerate(case["ops"]):
        models_before = copy.deepcopy(matcher.models)
        aliases_before = matcher.alias_store.records()

        result = copy.deepcopy(matcher.apply(copy.deepcopy(op)))
        expect = case["expects"][pos]

        models_mutated = matcher.models != models_before
        aliases_mutated = matcher.alias_store.records() != aliases_before
        explanation = result.get("match", {}).get("explanation") if "match" in result else None
        explanations.append(explanation)

        steps.append(
            {
                "pos": pos,
                "op": op,
                "expect": expect,
                "result": result,
                "models_mutated": models_mutated,
                "aliases_mutated": aliases_mutated,
                "same_explanation_ref": (
                    explanations[expect["same_explanation_as"]]
                    if "same_explanation_as" in expect
                    else None
                ),
            }
        )

    return {
        "name": case["name"],
        "steps": steps,
        "final_models": copy.deepcopy(matcher.models),
        "final_aliases": matcher.alias_store.records(),
    }


def _replay_all_cases() -> dict[str, dict[str, Any]]:
    return {case["name"]: _replay_case(case) for case in CASES}


_REPLAY_BY_NAME: dict[str, dict[str, Any]] = _replay_all_cases()


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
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
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "packages" / "hardware-matching" / "catalog-matching",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_imports_and_zero_secrets() -> None:
    for py_path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__).resolve()):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline import in {py_path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
        )

    for text_path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, Path(__file__).resolve()):
        text = text_path.read_text(encoding="utf-8")
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret pattern {rx.pattern} matched in {text_path}"


def test_fixture_metadata_doc_alignment_and_deterministic_digest() -> None:
    assert FIXTURE["fixture_id"] == "uad.hardware-catalog-matching.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert CONTRACT_VERSION == "1.0.0"

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["ops"], list) and case["ops"]
        assert isinstance(case["expects"], list)
        assert len(case["ops"]) == len(case["expects"]), case["name"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-matching.json" in prompt_text
    for phrase in (
        "PCI subsystem exact",
        "shared USB identifier",
        "SMBIOS placeholder",
        "alias collision",
    ):
        assert phrase in prompt_text, f"{phrase!r} missing from {PROMPT_PATH}"

    assert "catalog-matching.json" in doc_text
    for idx in range(1, 17):
        assert f"HM-{idx:03d}" in doc_text, f"HM-{idx:03d} missing from {DOC_PATH}"
    for refusal_code in (
        "forbidden_unit_or_tenant_identifier",
        "forbidden_target_collection",
        "unknown_operation",
    ):
        assert refusal_code in doc_text, f"{refusal_code} missing from {DOC_PATH}"

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    second_replay = _replay_all_cases()
    assert second_replay == _REPLAY_BY_NAME


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_name", EXPECTED_CASE_IDS)
def test_replay_planned_fixture_case(case_name: str) -> None:
    """Every planned ST01/T01 fixture case replays with exact expected outcome or refusal."""
    replay = _REPLAY_BY_NAME[case_name]
    for step in replay["steps"]:
        op = step["op"]
        expect = step["expect"]
        result = step["result"]
        tag = f"{case_name} op[{step['pos']}]"

        assert result["disposition"] == expect["disposition"], tag
        assert result["reason"] == expect.get("reason", "ok"), tag

        if expect["disposition"] == "refused":
            assert "match" not in result, tag
            assert step["models_mutated"] is False, f"{tag}: refused op mutated models"
            assert step["aliases_mutated"] is False, f"{tag}: refused op mutated aliases"
            continue

        if op.get("operation", "resolve_observation") == "resolve_observation":
            assert step["models_mutated"] is False, f"{tag}: resolve mutated models"
            assert step["aliases_mutated"] is False, f"{tag}: resolve mutated aliases"

        if "match" not in result:
            continue

        match = result["match"]
        assert match["algorithm_revision"] == ALGORITHM_REVISION, tag
        assert isinstance(match["explanation"], str) and match["explanation"], tag

        for field in ("outcome", "subject_id", "candidates", "method", "confidence"):
            if field in expect:
                assert match[field] == expect[field], f"{tag}:{field}"

        if "revision_unconfirmed" in expect:
            assert match.get("revision_unconfirmed") is expect["revision_unconfirmed"], tag

        if "same_explanation_as" in expect:
            assert match["explanation"] == step["same_explanation_ref"], tag


def test_fixture_case_specific_invariants() -> None:
    """Verify detailed post-conditions across key positive and negative fixture cases."""
    hm009 = _REPLAY_BY_NAME["HM-009-UNCONFIRMED-REVISION-NO-AUTO-MERGE"]
    hm009_match = hm009["steps"][1]["result"]["match"]
    assert hm009_match["method"] == "identifier_exact"
    assert hm009_match["confidence"] == IDENTIFIER_CONFIDENCE == 1.0
    assert hm009_match["revision_status"] == "unconfirmed"
    assert hm009_match["revision_unconfirmed"] is True

    hm012 = _REPLAY_BY_NAME["HM-012-EXPIRED-ALIAS-UNRESOLVABLE"]
    assert len(hm012["final_aliases"]) == 1
    assert hm012["final_aliases"][0].alias_id == "alias-syn-4"
    assert hm012["steps"][2]["result"]["match"]["candidates"] == []

    hm013 = _REPLAY_BY_NAME["HM-013-SERIAL-TENANT-REFUSED"]
    assert hm013["steps"][0]["result"]["forbidden_fields"] == ["serial_number", "tenant_id"]

    hm016 = _REPLAY_BY_NAME["HM-016-DETERMINISM"]
    assert hm016["steps"][1]["result"]["match"] == hm016["steps"][2]["result"]["match"]


# -------------------------------------------------------- ranking, specificity & edges


def test_ranking_precedence_and_identifier_specificity() -> None:
    """Exact documented identifiers outrank aliases, which outrank name_only review."""
    matcher = HardwareCatalogMatcher()
    for mid, name, identifiers in (
        (
            "model-synth-pci-sub",
            "Synth PCI Card",
            [
                {
                    "type": "pci",
                    "vendor_id": "10de",
                    "device_id": "2805",
                    "subsystem_vendor": "1458",
                    "subsystem_device": "4109",
                }
            ],
        ),
        (
            "model-synth-pci-base",
            "Synth Base PCI Card",
            [{"type": "pci", "vendor_id": "10de", "device_id": "2806"}],
        ),
        (
            "model-synth-alias-owner",
            "Synth Alias Owner",
            [{"type": "usb", "vendor_id": "cafe", "product_id": "0001"}],
        ),
    ):
        assert (
            matcher.apply(
                {
                    "target_collection": COLLECTION,
                    "operation": "register_model",
                    "model": {"model_id": mid, "name": name, "identifiers": identifiers},
                }
            )["disposition"]
            == "accepted"
        )

    assert (
        matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_alias",
                "alias": _make_alias(
                    alias_id="alias-synth-rank-1",
                    raw_form="Synth PCI Card",
                    target_id="model-synth-alias-owner",
                ),
            }
        )["disposition"]
        == "accepted"
    )

    # 1. Exact PCI subsystem match (uppercase hex normalizes to lowercase) beats alias on name.
    exact_sub = matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-synth-rank-1",
                "name": "Synth PCI Card",
                "pci": {
                    "vendor_id": "10DE",
                    "device_id": "2805",
                    "subsystem_vendor": "1458",
                    "subsystem_device": "4109",
                },
            },
        }
    )["match"]
    assert exact_sub["outcome"] == "resolved"
    assert exact_sub["subject_id"] == "model-synth-pci-sub"
    assert exact_sub["method"] == "identifier_exact"
    assert exact_sub["confidence"] == IDENTIFIER_CONFIDENCE == 1.0
    assert exact_sub["revision_status"] == "confirmed"
    assert exact_sub["revision_unconfirmed"] is False

    # 2. Base PCI without subsystem does NOT match subsystem-qualified model; falls through to alias.
    base_vs_sub = matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-synth-rank-2",
                "name": "Synth PCI Card",
                "pci": {"vendor_id": "10de", "device_id": "2805"},
            },
        }
    )["match"]
    assert base_vs_sub["outcome"] == "resolved"
    assert base_vs_sub["subject_id"] == "model-synth-alias-owner"
    assert base_vs_sub["method"] == "alias"
    assert base_vs_sub["confidence"] == ALIAS_CONFIDENCE == 0.5

    # 3. Base PCI matches model registered without subsystem.
    base_exact = matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-synth-rank-3",
                "pci": {"vendor_id": "10DE", "device_id": "2806"},
            },
        }
    )["match"]
    assert base_exact["outcome"] == "resolved"
    assert base_exact["subject_id"] == "model-synth-pci-base"
    assert base_exact["method"] == "identifier_exact"

    # 4. Partial subsystem on observation is ignored and falls through cleanly.
    partial_sub = matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-synth-rank-4",
                "name": "Synth Base PCI Card",
                "pci": {"vendor_id": "10de", "device_id": "2806", "subsystem_vendor": "1458"},
            },
        }
    )["match"]
    assert partial_sub["outcome"] == "needs_review"
    assert partial_sub["method"] == "name_only"
    assert partial_sub["candidates"] == ["model-synth-pci-base"]


def test_smbios_placeholder_variants_and_case_sensitivity() -> None:
    """Every SMBIOS placeholder value returns unmatched_placeholder; real SMBIOS stays case-sensitive."""
    matcher = HardwareCatalogMatcher()
    assert (
        matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_model",
                "model": {
                    "model_id": "model-synth-smbios-1",
                    "name": "Synth Mainboard",
                    "identifiers": [
                        {
                            "type": "smbios_product",
                            "manufacturer": "SynthCorp",
                            "product": "Board-Z90",
                        }
                    ],
                },
            }
        )["disposition"]
        == "accepted"
    )

    placeholder_inputs = [
        "To Be Filled By O.E.M.",
        "  to be filled by o.e.m.  ",
        "Not Specified",
        "Default string",
        "   ",
        "",
    ]
    assert SMBIOS_PLACEHOLDERS == frozenset(
        {"to be filled by o.e.m.", "not specified", "default string", ""}
    )
    for idx, product in enumerate(placeholder_inputs):
        res = matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "resolve_observation",
                "observation": {
                    "observation_id": f"obs-synth-ph-{idx}",
                    "name": "Synth Mainboard",
                    "smbios": {"manufacturer": "SynthCorp", "product": product},
                },
            }
        )["match"]
        assert res["outcome"] == "unmatched_placeholder", product
        assert res["subject_id"] is None, product
        assert res["candidates"] == [], product
        assert res["method"] == "smbios_placeholder", product
        assert res["confidence"] is None, product

    # Wrong casing on SMBIOS product does not match exact identifier; falls through to name_only.
    wrong_case = matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-synth-smbios-case",
                "name": "Synth Mainboard",
                "smbios": {"manufacturer": "SynthCorp", "product": "board-z90"},
            },
        }
    )["match"]
    assert wrong_case["outcome"] == "needs_review"
    assert wrong_case["method"] == "name_only"


def test_alias_expiry_boundary_missing_target_and_multi_identifier_tie() -> None:
    """Verify alias expiry boundary, dangling alias fallback, and multi-identifier conflict."""
    matcher = HardwareCatalogMatcher()
    for mid, name, ident in (
        (
            "model-synth-m1",
            "Synth Multi One",
            {"type": "pci", "vendor_id": "1111", "device_id": "0001"},
        ),
        (
            "model-synth-m2",
            "Synth Multi Two",
            {"type": "usb", "vendor_id": "2222", "product_id": "0002"},
        ),
    ):
        assert (
            matcher.apply(
                {
                    "target_collection": COLLECTION,
                    "operation": "register_model",
                    "model": {"model_id": mid, "name": name, "identifiers": [ident]},
                }
            )["disposition"]
            == "accepted"
        )

    assert (
        matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_alias",
                "alias": _make_alias(
                    alias_id="alias-synth-expiry",
                    raw_form="Synth Multi One",
                    target_id="model-synth-m1",
                    effective_from="2026-01-01T00:00:00Z",
                    effective_until="2026-02-01T00:00:00Z",
                ),
            }
        )["disposition"]
        == "accepted"
    )
    assert (
        matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_alias",
                "alias": _make_alias(
                    alias_id="alias-synth-dangling",
                    raw_form="Dangling Target Alias",
                    target_id="model-synth-unregistered",
                ),
            }
        )["disposition"]
        == "accepted"
    )

    # Strictly before effective_until -> alias resolves.
    before = matcher.apply(
        {
            "observation": {
                "observation_id": "obs-synth-exp-before",
                "name": "Synth Multi One",
                "now": "2026-01-31T23:59:59Z",
            }
        }
    )["match"]
    assert before["outcome"] == "resolved"
    assert before["method"] == "alias"
    assert before["subject_id"] == "model-synth-m1"

    # At effective_until -> expired alias falls through to name_only review.
    at_boundary = matcher.apply(
        {
            "observation": {
                "observation_id": "obs-synth-exp-at",
                "name": "Synth Multi One",
                "now": "2026-02-01T00:00:00Z",
            }
        }
    )["match"]
    assert at_boundary["outcome"] == "needs_review"
    assert at_boundary["method"] == "name_only"
    assert at_boundary["candidates"] == ["model-synth-m1"]

    # Alias whose target_id is absent from matcher.models never invents a match.
    dangling = matcher.apply(
        {
            "observation": {
                "observation_id": "obs-synth-dangling",
                "name": "Dangling Target Alias",
            }
        }
    )["match"]
    assert dangling["outcome"] == "unresolved_unknown"
    assert dangling["method"] == "no_candidate"
    assert dangling["candidates"] == []

    # Observation matching two different models across PCI + USB becomes ambiguous.
    multi = matcher.apply(
        {
            "observation": {
                "observation_id": "obs-synth-multi-tie",
                "pci": {"vendor_id": "1111", "device_id": "0001"},
                "usb": {"vendor_id": "2222", "product_id": "0002"},
            }
        }
    )["match"]
    assert multi["outcome"] == "ambiguous"
    assert multi["subject_id"] is None
    assert multi["method"] == "shared_identifier"
    assert multi["candidates"] == ["model-synth-m1", "model-synth-m2"]


# -------------------------------------------------------- refusals & collection boundary


def test_collection_boundary_and_recursive_forbidden_keys() -> None:
    """Wrong collections and unit/tenant/serial keys refuse recursively while structural IDs pass."""
    matcher = HardwareCatalogMatcher()

    for bad_collection in ("user_data", "software_catalog", "", None):
        refused = matcher.apply(
            {
                "target_collection": bad_collection,
                "operation": "resolve_observation",
                "observation": {"observation_id": "obs-synth-coll", "name": "Synth Widget"},
            }
        )
        assert refused == {"disposition": "refused", "reason": "forbidden_target_collection"}

    non_exempt_forbidden = sorted(FORBIDDEN_KEYS - STRUCTURAL_KEY_EXEMPTIONS)
    for key in non_exempt_forbidden:
        payload = {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-synth-forbid",
                "pci": {"vendor_id": "10de", "device_id": "2805", key: f"synthetic-{key}"},
            },
        }
        res = matcher.apply(payload)
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res["forbidden_fields"], key

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        custom_key = f"example_{sub}_code"
        res = matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_model",
                "model": {
                    "model_id": "model-synth-bad-sub",
                    "name": "Synth Bad",
                    "meta": {custom_key: "synthetic-placeholder-value"},
                },
            }
        )
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [custom_key],
        }

    # Null values on forbidden keys are ignored and structural exemptions are never flagged.
    assert find_forbidden_keys({"serial_number": None, "vendor_id": "10de", "device_id": "2805"}) == []
    assert matcher.models == {}
    assert matcher.alias_store.records() == []


def test_validation_refusals_across_operations() -> None:
    """Malformed models, identifiers, aliases, observations, and unknown ops fail closed."""
    matcher = HardwareCatalogMatcher()
    matcher.alias_store.register_documented_identifier("Synth Doc Model", "model-doc-1")

    invalid_models = [
        ("not-a-dict", "invalid_model_shape"),
        ({"model_id": "", "name": "Synth"}, "invalid_model_shape"),
        ({"model_id": "m-1", "name": "   "}, "invalid_model_shape"),
        ({"model_id": "m-1", "name": "Synth", "identifiers": "bad"}, "invalid_model_shape"),
        (
            {"model_id": "m-1", "name": "Synth", "revision_status": "verified"},
            "invalid_revision_status",
        ),
        (
            {
                "model_id": "m-1",
                "name": "Synth",
                "identifiers": [{"type": "nvme", "vendor_id": "1234"}],
            },
            "invalid_identifier_shape",
        ),
        (
            {
                "model_id": "m-1",
                "name": "Synth",
                "identifiers": [{"type": "pci", "vendor_id": "10de", "device_id": "2805", "subsystem_vendor": "1458"}],
            },
            "invalid_identifier_shape",
        ),
        (
            {
                "model_id": "m-1",
                "name": "Synth",
                "identifiers": [{"type": "usb", "vendor_id": "1234"}],
            },
            "invalid_identifier_shape",
        ),
        (
            {
                "model_id": "m-1",
                "name": "Synth",
                "identifiers": [{"type": "smbios_product", "manufacturer": "SynthCorp"}],
            },
            "invalid_identifier_shape",
        ),
    ]
    for model_payload, expected_reason in invalid_models:
        res = matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_model",
                "model": model_payload,
            }
        )
        assert res == {"disposition": "refused", "reason": expected_reason}, model_payload

    assert (
        matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_model",
                "model": {"model_id": "model-synth-dup", "name": "Synth Dup"},
            }
        )["disposition"]
        == "accepted"
    )
    assert matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "register_model",
            "model": {"model_id": "model-synth-dup", "name": "Synth Dup Again"},
        }
    ) == {"disposition": "refused", "reason": "duplicate_model"}

    # Forwarded alias registration refusals.
    assert matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "register_alias",
            "alias": _make_alias(
                alias_id="alias-override",
                raw_form="Synth Doc Model",
                target_id="model-synth-dup",
            ),
        }
    ) == {
        "disposition": "refused",
        "reason": "would_override_documented_identifier",
        "alias_id": None,
    }
    assert matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "register_alias",
            "alias": {"raw_form": "Incomplete Alias"},
        }
    ) == {
        "disposition": "refused",
        "reason": "missing_required_field",
        "alias_id": None,
    }

    # Invalid observation shapes & unknown operation.
    for bad_obs in ("not-a-dict", {}, {"observation_id": ""}):
        assert matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "resolve_observation",
                "observation": bad_obs,
            }
        ) == {"disposition": "refused", "reason": "invalid_observation_shape"}

    assert matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "auto_merge_models",
        }
    ) == {"disposition": "refused", "reason": "unknown_operation"}
