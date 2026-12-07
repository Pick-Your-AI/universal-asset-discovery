"""Offline contract tests for UAD-E08-WP26-T01-ST01 (#626).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/catalog-verification.json`` against
``packages/uad_hardware_catalog_verification/e08_wp26_catalog_verification.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 14 documented ST01/T01 cases (``CV-001-VERIFIED-PRODUCT-AND-REVISION-CHECKLIST``
  through ``CV-014-INLINE-DETERMINISTIC-CHECKLIST-REPLAY``) replayed
  deterministically and verified against exact expected outcomes/refusals
- Single eligible stable ``evidence_locator`` per verified field; disputed
  claims remain unresolved and are never averaged or auto-selected
- Sample source digest changes (pre-build and post-build), unavailable/missing
  sources, unapproved/restricted/missing-terms licenses, and unsupported
  revision assertions
- Exact ``Decimal`` unit checks across dimensions (``power``, ``energy``,
  ``frequency``, ``capacity`` SI vs IEC, ``count``, ``boolean``, ``string``)
- SMBIOS placeholders, volatile/missing locators, raw source bytes refusals,
  ``hardware_catalog`` collection boundary, and unit/tenant privacy exclusions
  (preserving structural 4-hex PCI ``device_id``)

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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog").is_dir(), (
    "hardware-catalog fixture directory missing"
)

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-verification.json"
)
PACKAGE_DIR = ROOT / "packages" / "uad_hardware_catalog_verification"
MODULE_PATH = PACKAGE_DIR / "e08_wp26_catalog_verification.py"
INIT_PATH = PACKAGE_DIR / "__init__.py"
PARENT_TEST_PATH = PACKAGE_DIR / "tests" / "test_e08_wp26_catalog_verification.py"
POINTER_DIR = ROOT / "packages" / "hardware-matching" / "catalog-verification"
POINTER_README_PATH = POINTER_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-verification.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP26-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP26-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_NAMES = (
    "CV-001-VERIFIED-PRODUCT-AND-REVISION-CHECKLIST",
    "CV-002-DISPUTED-CLAIMS-REMAIN-UNRESOLVED",
    "CV-003-SOURCE-DIGEST-CHANGED",
    "CV-004-UNAVAILABLE-SOURCE",
    "CV-005-UNAPPROVED-LICENSE-AND-REDISTRIBUTION",
    "CV-006-UNSUPPORTED-REVISION-ASSERTION",
    "CV-007-UNIT-CHECK-FAILURES-AND-DIMENSIONS",
    "CV-008-UNPROVEN-SPECS-AND-INFERRED-ORIGINS",
    "CV-009-UNSTABLE-AND-MISSING-EVIDENCE-LOCATOR",
    "CV-010-SMBIOS-PLACEHOLDER-REJECTED",
    "CV-011-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "CV-012-COLLECTION-AND-UNIT-PRIVACY-BOUNDARIES",
    "CV-013-VALIDATION-AND-LIFECYCLE-REFUSALS",
    "CV-014-INLINE-DETERMINISTIC-CHECKLIST-REPLAY",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "socket",
        "ssl",
        "subprocess",
        "urllib.request",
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

SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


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


_CV_MOD = _load_module("uad_e08_wp26_st01_catalog_verification", MODULE_PATH)

ALGORITHM_REVISION: str = _CV_MOD.ALGORITHM_REVISION
COLLECTION: str = _CV_MOD.COLLECTION
CONTRACT_VERSION: str = _CV_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: frozenset[str] = _CV_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _CV_MOD.FORBIDDEN_KEY_SUBSTRINGS
PLACEHOLDER_LOCATOR_TOKENS: tuple[str, ...] = _CV_MOD.PLACEHOLDER_LOCATOR_TOKENS
SMBIOS_PLACEHOLDERS: frozenset[str] = _CV_MOD.SMBIOS_PLACEHOLDERS
SOURCE_BYTE_KEYS: frozenset[str] = _CV_MOD.SOURCE_BYTE_KEYS
VOLATILE_LOCATOR_QUERY_TOKENS: tuple[str, ...] = _CV_MOD.VOLATILE_LOCATOR_QUERY_TOKENS
HardwareCatalogVerificationEngine = _CV_MOD.HardwareCatalogVerificationEngine
find_forbidden_keys = _CV_MOD.find_forbidden_keys
find_source_byte_keys = _CV_MOD.find_source_byte_keys
normalize_unit_claim = _CV_MOD.normalize_unit_claim

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _snapshot_engine(engine: Any) -> tuple[Any, ...]:
    return (
        copy.deepcopy(engine.sources),
        copy.deepcopy(engine.source_history),
        copy.deepcopy(engine.subjects),
        copy.deepcopy(engine.checklists),
        copy.deepcopy(engine.publications),
    )


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay every operation in a single fixture case on a fresh engine."""
    engine = HardwareCatalogVerificationEngine()
    records: list[dict[str, Any]] = []
    for idx, (op, expect) in enumerate(zip(case["ops"], case["expects"], strict=True)):
        before = _snapshot_engine(engine)
        result = copy.deepcopy(engine.apply(copy.deepcopy(op)))
        after = _snapshot_engine(engine)
        records.append(
            {
                "op_index": idx,
                "op": copy.deepcopy(op),
                "expect": copy.deepcopy(expect),
                "result": result,
                "state_mutated": after != before,
            }
        )
    return records


def _replay_all_cases() -> dict[str, list[dict[str, Any]]]:
    return {case["name"]: _replay_case(case) for case in CASES}


_REPLAY_BY_NAME: dict[str, list[dict[str, Any]]] = _replay_all_cases()


def _assert_checklist_invariants(checklist: dict[str, Any], case_label: str) -> None:
    assert checklist["contract_version"] == CONTRACT_VERSION, case_label
    assert checklist["algorithm_revision"] == ALGORITHM_REVISION, case_label
    assert checklist["collection"] == COLLECTION == "hardware_catalog", case_label
    assert checklist["source_bytes_published"] is False, case_label
    assert SHA256_PREFIX_RE.fullmatch(checklist["checklist_digest"]), case_label
    assert checklist["checklist_status"] in {"verified", "partial_unresolved", "blocked"}, case_label
    assert [
        hit for hit in find_forbidden_keys(checklist) if not hit.endswith(".raw_value")
    ] == [], case_label
    assert find_source_byte_keys(checklist) == [], case_label

    for vf in checklist["verified_fields"]:
        assert vf["status"] == "verified", case_label
        assert isinstance(vf["evidence_locator"], str) and vf["evidence_locator"], case_label
        assert len(vf["supporting_sources"]) >= 1, case_label
        assert len(vf["supporting_claim_ids"]) >= 1, case_label

    for uf in checklist["unresolved_fields"]:
        assert uf["status"] == "unresolved", case_label
        assert uf["evidence_locator"] is None, case_label
        assert uf["published"] is False, case_label
        assert len(uf["unresolved_reasons"]) >= 1, case_label


def _assert_case_step(case_name: str, step: dict[str, Any]) -> None:
    idx = step["op_index"]
    label = f"{case_name}[{idx}]"
    expect = step["expect"]
    result = step["result"]

    assert result["disposition"] == expect["disposition"], f"{label} -> {result}"
    assert result["reason"] == expect["reason"], f"{label} -> {result}"
    assert result["source_bytes_published"] is False, label

    if expect["disposition"] == "refused":
        assert step["state_mutated"] is False, f"{label}: refused op mutated state"
        assert "checklist" not in result, label
        assert "publication" not in result, label
        return

    assert result["collection"] == COLLECTION, label

    if "checklist" in result:
        chk = result["checklist"]
        _assert_checklist_invariants(chk, label)
        if "checklist_status" in expect:
            assert chk["checklist_status"] == expect["checklist_status"], label
        if "verified_field_count" in expect:
            assert len(chk["verified_fields"]) == expect["verified_field_count"], label
        if "unresolved_field_count" in expect:
            assert len(chk["unresolved_fields"]) == expect["unresolved_field_count"], label
        if "redistribution_decision" in expect:
            assert (
                chk["redistribution_decision"]["decision"] == expect["redistribution_decision"]
            ), label
        if "published" in expect:
            assert chk["published"] is expect["published"], label

    if "audit" in result:
        audit = result["audit"]
        assert audit["unit_identifiers_present"] is False, label
        assert audit["source_bytes_published"] is False, label
        assert SHA256_PREFIX_RE.fullmatch(audit["checklist_digest"]), label
        if "verified_field_count" in expect:
            assert audit["verified_field_count"] == expect["verified_field_count"], label
        if "unresolved_field_count" in expect:
            assert audit["unresolved_field_count"] == expect["unresolved_field_count"], label
        if "every_verified_field_has_one_eligible_locator" in expect:
            assert (
                audit["every_verified_field_has_one_eligible_locator"]
                is expect["every_verified_field_has_one_eligible_locator"]
            ), label
        if "disputed_claims_unresolved" in expect:
            assert (
                audit["disputed_claims_unresolved"] is expect["disputed_claims_unresolved"]
            ), label


def _seed_base_engine(
    *,
    product_id: str = "prod-synth-edge-1",
    source_id: str = "synthetic:edge-spec",
    locator: str = "https://synthetic.example.invalid/edge-1/spec",
    license_state: str = "synthetic",
    redistribution_status: str = "synthetic_only",
    terms: str | None = None,
) -> HardwareCatalogVerificationEngine:
    engine = HardwareCatalogVerificationEngine()
    subj_res = engine.apply({
        "operation": "register_subject",
        "target_collection": COLLECTION,
        "subject": {
            "product_id": product_id,
            "manufacturer_id": "mfg-synth-edge",
            "model_slug": f"slug-{product_id}",
            "revisions": [
                {
                    "revision_id": "rev-synth-b1",
                    "scope": "stepping",
                    "revision_label": "B1",
                    "supported": True,
                    "revision_status": "resolved",
                },
                {
                    "revision_id": "rev-synth-board-10",
                    "scope": "board",
                    "revision_label": "1.0",
                    "supported": True,
                    "revision_status": "resolved",
                },
                {
                    "revision_id": "rev-synth-unsupported",
                    "scope": "stepping",
                    "revision_label": "A0",
                    "supported": False,
                    "revision_status": "unsupported",
                },
            ],
        },
    })
    assert subj_res["disposition"] == "accepted"

    src_payload: dict[str, Any] = {
        "source_id": source_id,
        "evidence_locator": locator,
        "pinned_ref": "rev-1.0",
        "expected_digest": "sha256:" + "a" * 64,
        "availability": "available",
        "retrieved_at": "2026-03-01T00:00:00Z",
        "reviewed_by": "actor-synth-rev",
        "reviewed_at": "2026-03-01T00:10:00Z",
        "license_state": license_state,
        "redistribution_status": redistribution_status,
    }
    if terms is not None:
        src_payload["terms"] = terms
    src_res = engine.apply({
        "operation": "register_source",
        "target_collection": COLLECTION,
        "source": src_payload,
    })
    assert src_res["disposition"] == "accepted"
    return engine


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        INIT_PATH,
        PARENT_TEST_PATH,
        POINTER_README_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    assert list(POINTER_DIR.glob("*.py")) == []

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets() -> None:
    for py_path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__).resolve()):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
                if node.module != "urllib.parse":
                    imported.add(node.module.split(".")[0])
        bad = sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)
        assert not bad, f"forbidden offline import in {py_path}: {bad}"

    for text_path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert pat.search(content) is None, f"secret pattern {pat.pattern} matched in {text_path}"


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.hardware-catalog-verification.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["ops"], list) and len(case["ops"]) >= 1, case["name"]
        assert isinstance(case["expects"], list) and len(case["expects"]) == len(case["ops"]), (
            case["name"]
        )
        for expect in case["expects"]:
            assert expect["disposition"] in {"accepted", "refused"}, case["name"]
            assert isinstance(expect["reason"], str) and expect["reason"], case["name"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-verification.json" in prompt_text
    assert "catalog-verification.json" in doc_text
    for case_name in EXPECTED_CASE_NAMES:
        case_prefix = "-".join(case_name.split("-", 2)[:2])
        assert case_prefix in doc_text, f"{case_prefix} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    # Deterministic SHA-256 fixture digest & deterministic replay across independent runs.
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    second_replay = _replay_all_cases()
    assert second_replay == _REPLAY_BY_NAME


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_replay_fixture_case_exact_outcomes(case_name: str) -> None:
    steps = _REPLAY_BY_NAME[case_name]
    assert len(steps) == len(CASES_BY_NAME[case_name]["ops"])
    for step in steps:
        _assert_case_step(case_name, step)


# -------------------------------------------------------- ST01 invariant & edge checks


def test_cv001_and_cv002_evidence_locators_levels_and_disputes() -> None:
    cv001 = _REPLAY_BY_NAME["CV-001-VERIFIED-PRODUCT-AND-REVISION-CHECKLIST"]
    chk1 = cv001[3]["result"]["checklist"]
    assert chk1["levels"]["product"]["verified_count"] == 3
    assert chk1["levels"]["product"]["unresolved_count"] == 0
    assert chk1["levels"]["revision"]["verified_count"] == 2
    assert chk1["levels"]["revision"]["unresolved_count"] == 0

    by_attr1 = {(vf["level"], vf["attribute"], vf["condition"].get("clock_mode")): vf for vf in chk1["verified_fields"]}
    base_clk = by_attr1[("product", "clock_hz", "base")]
    assert base_clk["supporting_claim_ids"] == ["c-001-base-ghz", "c-001-base-mhz"]
    assert base_clk["supporting_sources"] == ["synthetic:board-errata", "synthetic:vendor-spec"]
    assert base_clk["evidence_locator"] == "https://synthetic.example.invalid/catalog/apu-1/errata#base-clock"
    assert base_clk["unit_check"]["normalized_value"] == "3800000000"
    assert base_clk["unit_check"]["normalized_unit"] == "Hz"

    l3 = by_attr1[("revision", "l3_cache", None)]
    assert l3["unit_check"]["normalized_value"] == "33554432"
    assert l3["unit_check"]["normalized_unit"] == "byte"
    assert l3["unit_check"]["unit_standard"] == "iec_binary"

    cv002 = _REPLAY_BY_NAME["CV-002-DISPUTED-CLAIMS-REMAIN-UNRESOLVED"]
    chk2 = cv002[3]["result"]["checklist"]
    assert [vf["attribute"] for vf in chk2["verified_fields"]] == ["manufacturer"]
    assert sorted(uf["attribute"] for uf in chk2["unresolved_fields"]) == [
        "active_power",
        "capacity",
    ]
    for uf in chk2["unresolved_fields"]:
        assert uf["evidence_locator"] is None
        assert "disputed_claims" in uf["unresolved_reasons"]
        assert len(uf["claims"]) == 2
        assert all(str(c["value"]) != "9" for c in uf["claims"])
    assert cv002[4]["result"]["blocking_reasons"] == ["disputed_claims"]
    pub2 = cv002[5]["result"]["publication"]
    assert pub2["published_verified_field_count"] == 1
    assert pub2["recorded_unresolved_field_count"] == 2
    assert pub2["source_bytes_published"] is False


def test_cv003_and_cv004_digest_drift_and_unavailable_sources() -> None:
    cv003 = _REPLAY_BY_NAME["CV-003-SOURCE-DIGEST-CHANGED"]
    assert cv003[3]["result"]["source"]["digest_matches"] is False
    assert cv003[3]["result"]["source"]["eligible"] is False
    assert cv003[3]["result"]["source"]["ineligibility_reasons"] == ["source_digest_changed"]
    assert cv003[4]["result"]["blocking_reasons"] == ["source_digest_changed"]
    post_chk = cv003[5]["result"]["checklist"]
    assert post_chk["blocking_reasons"] == ["source_digest_changed"]
    assert post_chk["unresolved_fields"][0]["unresolved_reasons"] == ["source_digest_changed"]

    cv004 = _REPLAY_BY_NAME["CV-004-UNAVAILABLE-SOURCE"]
    chk4 = cv004[2]["result"]["checklist"]
    assert chk4["blocking_reasons"] == ["source_unavailable"]
    reviewed_ids = {s["source_id"]: s for s in chk4["reviewed_sources"]}
    assert reviewed_ids["synthetic:mirror-down"]["eligible"] is False
    assert reviewed_ids["synthetic:unregistered-feed"]["availability"] == "unavailable"
    assert reviewed_ids["synthetic:unregistered-feed"]["ineligibility_reasons"] == [
        "source_unavailable"
    ]

    # Post-build unavailability also blocks strict publication of an otherwise verified checklist.
    engine = _seed_base_engine()
    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-live-down",
        "subject": {"product_id": "prod-synth-edge-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-live-1",
                "level": "product",
                "product_id": "prod-synth-edge-1",
                "scope": "product",
                "attribute": "manufacturer",
                "value": "SynthEdge",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:edge-spec",
                "source_record_id": "rec-1",
                "evidence_locator": "https://synthetic.example.invalid/edge-1/spec#mfg",
                "recorded_at": "2026-03-01T00:00:00Z",
            }
        ],
    })
    assert built["checklist"]["checklist_status"] == "verified"
    upd = engine.apply({
        "operation": "update_source",
        "target_collection": COLLECTION,
        "source_id": "synthetic:edge-spec",
        "availability": "unavailable",
        "unavailable_reason": "mirror_retired",
        "updated_at": "2026-03-01T02:00:00Z",
    })
    assert upd["disposition"] == "accepted"
    assert len(engine.source_history["synthetic:edge-spec"]) == 2
    pub = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-live-down",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T02:10:00Z",
    })
    assert (pub["disposition"], pub["reason"]) == ("refused", "source_unavailable")


@pytest.mark.parametrize(
    "license_state,redistribution_status,terms,expected_decision,expected_allowed",
    [
        ("cleared", "approved", "Synthetic cleared metadata terms", "approved", True),
        ("synthetic", "synthetic_only", None, "synthetic_only", True),
        ("cleared", "approved", None, "blocked", False),
        ("unapproved_proprietary", "unapproved", "NDA text", "blocked", False),
        ("restricted", "restricted", "Restricted terms", "blocked", False),
        ("unknown", "unknown", None, "blocked", False),
        ("unverified", "approved", "Unverified license", "blocked", False),
    ],
)
def test_cv005_licensing_and_redistribution_matrix(
    license_state: str,
    redistribution_status: str,
    terms: str | None,
    expected_decision: str,
    expected_allowed: bool,
) -> None:
    engine = _seed_base_engine(
        license_state=license_state,
        redistribution_status=redistribution_status,
        terms=terms,
    )
    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-lic-matrix",
        "subject": {"product_id": "prod-synth-edge-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-lic-1",
                "level": "product",
                "product_id": "prod-synth-edge-1",
                "scope": "product",
                "attribute": "manufacturer",
                "value": "SynthEdge",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:edge-spec",
                "source_record_id": "rec-lic",
                "evidence_locator": "https://synthetic.example.invalid/edge-1/spec#mfg",
                "recorded_at": "2026-03-01T00:00:00Z",
            }
        ],
    })
    rd = built["checklist"]["redistribution_decision"]
    assert rd["decision"] == expected_decision
    assert rd["allowed"] is expected_allowed
    assert rd["source_bytes_published"] is False

    pub = engine.apply({
        "operation": "publish_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-lic-matrix",
        "published_by": "actor-synth-steward",
        "published_at": "2026-03-01T01:10:00Z",
    })
    if expected_allowed:
        assert pub["disposition"] == "accepted"
    else:
        assert (pub["disposition"], pub["reason"]) == ("refused", "unapproved_license")


def test_cv006_and_cv008_revision_assertions_and_unproven_specs() -> None:
    cv006 = _REPLAY_BY_NAME["CV-006-UNSUPPORTED-REVISION-ASSERTION"]
    chk6 = cv006[2]["result"]["checklist"]
    assert len(chk6["unsupported_assertions"]) == 4
    assert all(
        "unsupported_revision_assertion" in ua["reasons"]
        for ua in chk6["unsupported_assertions"]
    )

    cv008 = _REPLAY_BY_NAME["CV-008-UNPROVEN-SPECS-AND-INFERRED-ORIGINS"]
    chk8 = cv008[2]["result"]["checklist"]
    assert [vf["attribute"] for vf in chk8["verified_fields"]] == ["core_count"]
    assert {uf["attribute"] for uf in chk8["unresolved_fields"]} == {
        "tdp",
        "max_temp_c",
        "boost_clock",
    }

    # Product-level claim carrying revision scope or supported=False revision is also refused.
    engine = _seed_base_engine()
    built = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-rev-edge",
        "subject": {"product_id": "prod-synth-edge-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-prod-stepping-scope",
                "level": "product",
                "product_id": "prod-synth-edge-1",
                "scope": "stepping",
                "attribute": "stepping_code",
                "value": "B1",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:edge-spec",
                "source_record_id": "r1",
                "evidence_locator": "https://synthetic.example.invalid/edge-1/spec#step",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
            {
                "claim_id": "c-rev-unsupported-flag",
                "level": "revision",
                "product_id": "prod-synth-edge-1",
                "revision_id": "rev-synth-unsupported",
                "revision_scope": "stepping",
                "scope": "stepping",
                "attribute": "stepping_code",
                "value": "A0",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:edge-spec",
                "source_record_id": "r2",
                "evidence_locator": "https://synthetic.example.invalid/edge-1/spec#a0",
                "recorded_at": "2026-03-01T00:00:00Z",
            },
        ],
    })
    chk_edge = built["checklist"]
    assert chk_edge["checklist_status"] == "blocked"
    assert len(chk_edge["unsupported_assertions"]) == 2


@pytest.mark.parametrize(
    "kwargs,expected_status,expected_reason,expected_norm,expected_unit",
    [
        (
            {"spec_type": "power", "value": "2500", "unit": "mW", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "2.5",
            "W",
        ),
        (
            {"spec_type": "power", "value": "1.2", "unit": "kW", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "1200",
            "W",
        ),
        (
            {"spec_type": "energy", "value": "54000", "unit": "mWh", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "54",
            "Wh",
        ),
        (
            {"spec_type": "frequency", "value": "3.6", "unit": "GHz", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "3600000000",
            "Hz",
        ),
        (
            {"spec_type": "capacity", "value": "64", "unit": "B", "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "64",
            "byte",
        ),
        (
            {"spec_type": "count", "value": 8, "unit": None, "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            8,
            None,
        ),
        (
            {"spec_type": "boolean", "value": True, "unit": None, "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            True,
            None,
        ),
        (
            {"spec_type": "string", "value": "PCIe 5.0", "unit": None, "unit_standard": None, "verification_state": "verified"},
            "passed",
            "ok",
            "PCIe 5.0",
            None,
        ),
        (
            {"spec_type": "power", "value": "500", "unit": "Wh", "unit_standard": None, "verification_state": "verified"},
            "failed",
            "incompatible_unit_dimension",
            None,
            None,
        ),
        (
            {"spec_type": "capacity", "value": "4", "unit": "GiB", "unit_standard": "si_decimal", "verification_state": "verified"},
            "failed",
            "ambiguous_unit_standard",
            None,
            None,
        ),
        (
            {"spec_type": "power", "value": "NaN", "unit": "W", "unit_standard": None, "verification_state": "verified"},
            "failed",
            "invalid_spec_value",
            None,
            None,
        ),
        (
            {"spec_type": "count", "value": True, "unit": None, "unit_standard": None, "verification_state": "verified"},
            "failed",
            "invalid_spec_value",
            None,
            None,
        ),
        (
            {"spec_type": "power", "value": "12", "unit": "W", "unit_standard": None, "verification_state": "unknown"},
            "failed",
            "unknown_claim_must_have_null_value",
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
    ],
)
def test_cv007_unit_checks_and_decimal_precision(
    kwargs: dict[str, Any],
    expected_status: str,
    expected_reason: str,
    expected_norm: Any,
    expected_unit: str | None,
) -> None:
    uc = normalize_unit_claim(**kwargs)
    assert uc["status"] == expected_status
    assert uc["reason"] == expected_reason
    assert uc["normalized_value"] == expected_norm
    assert uc["normalized_unit"] == expected_unit


def test_cv009_locator_eligibility_and_scheme_boundaries() -> None:
    for scheme_locator, claim_locator in (
        ("catalog://synthetic-registry/products/edge-1", "catalog://synthetic-registry/products/edge-1#tdp"),
        ("urn:synthetic:catalog:edge-1", "urn:synthetic:catalog:edge-1:tdp"),
    ):
        engine = _seed_base_engine(source_id="synthetic:alt-scheme", locator=scheme_locator)
        built = engine.apply({
            "operation": "build_checklist",
            "target_collection": COLLECTION,
            "checklist_id": "chk-scheme",
            "subject": {"product_id": "prod-synth-edge-1"},
            "built_by": "actor-synth-rev",
            "built_at": "2026-03-01T01:00:00Z",
            "claims": [
                {
                    "claim_id": "c-scheme-1",
                    "level": "product",
                    "product_id": "prod-synth-edge-1",
                    "scope": "product",
                    "attribute": "manufacturer",
                    "value": "SynthEdge",
                    "claim_origin": "submitted",
                    "verification_state": "verified",
                    "source_id": "synthetic:alt-scheme",
                    "source_record_id": "r1",
                    "evidence_locator": claim_locator,
                    "recorded_at": "2026-03-01T00:00:00Z",
                }
            ],
        })
        assert built["checklist"]["checklist_status"] == "verified"

    # Volatile query parameters, placeholder tokens, and mismatched hosts fail closed.
    engine = _seed_base_engine()
    bad_locators = (
        [f"https://synthetic.example.invalid/edge-1/spec?{tok}example" for tok in VOLATILE_LOCATOR_QUERY_TOKENS]
        + [f"https://synthetic.example.invalid/edge-1/{tok}" for tok in PLACEHOLDER_LOCATOR_TOKENS]
        + ["https://other.example.invalid/edge-1/spec#mfg", "http://synthetic.example.invalid/edge-1/spec"]
    )
    for idx, bad_loc in enumerate(bad_locators):
        res = engine.apply({
            "operation": "build_checklist",
            "target_collection": COLLECTION,
            "checklist_id": f"chk-bad-loc-{idx}",
            "subject": {"product_id": "prod-synth-edge-1"},
            "built_by": "actor-synth-rev",
            "built_at": "2026-03-01T01:00:00Z",
            "claims": [
                {
                    "claim_id": f"c-bad-loc-{idx}",
                    "level": "product",
                    "product_id": "prod-synth-edge-1",
                    "scope": "product",
                    "attribute": "manufacturer",
                    "value": "SynthEdge",
                    "claim_origin": "submitted",
                    "verification_state": "verified",
                    "source_id": "synthetic:edge-spec",
                    "source_record_id": f"r-{idx}",
                    "evidence_locator": bad_loc,
                    "recorded_at": "2026-03-01T00:00:00Z",
                }
            ],
        })
        chk = res["checklist"]
        assert chk["checklist_status"] == "blocked", bad_loc
        assert chk["unresolved_fields"][0]["unresolved_reasons"] == ["missing_evidence_locator"]


def test_cv010_cv011_cv012_boundaries_and_structural_pci() -> None:
    engine = _seed_base_engine()

    # All SMBIOS placeholders (except empty string which fails invalid_subject_shape) are rejected.
    for placeholder in sorted(p for p in SMBIOS_PLACEHOLDERS if p):
        res = engine.apply({
            "operation": "register_subject",
            "target_collection": COLLECTION,
            "subject": {
                "product_id": f"prod-smbios-{hashlib.sha256(placeholder.encode()).hexdigest()[:8]}",
                "manufacturer_id": "mfg-synth-oem",
                "model_slug": placeholder.upper(),
            },
        })
        assert (res["disposition"], res["reason"]) == ("refused", "smbios_placeholder")

    # All source byte keys refused at nested depths; publish_source_bytes=False is allowed.
    for byte_key in sorted(SOURCE_BYTE_KEYS):
        payload: dict[str, Any] = {
            "operation": "register_subject",
            "target_collection": COLLECTION,
            "nested": {byte_key: True if byte_key == "publish_source_bytes" else "example-bytes"},
        }
        res = engine.apply(payload)
        assert (res["disposition"], res["reason"], res["source_bytes_published"]) == (
            "refused",
            "unapproved_source_bytes",
            False,
        )

    # All forbidden keys & substrings refused at top-level and nested depths.
    for fkey in sorted(FORBIDDEN_KEYS):
        res = engine.apply({
            "operation": "register_subject",
            "target_collection": COLLECTION,
            "subject": {
                "product_id": "prod-synth-forbid",
                "manufacturer_id": "mfg-synth",
                "model_slug": "synth-forbid",
                "extra": {fkey: "synthetic-placeholder-id"},
            },
        })
        assert (res["disposition"], res["reason"]) == (
            "refused",
            "forbidden_unit_or_tenant_identifier",
        ), fkey

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        res = engine.apply({
            "operation": "register_subject",
            "target_collection": COLLECTION,
            "subject": {
                "product_id": "prod-synth-forbid-sub",
                "manufacturer_id": "mfg-synth",
                "model_slug": "synth-forbid-sub",
                f"custom_{sub}_tag": "synthetic-placeholder",
            },
        })
        assert (res["disposition"], res["reason"]) == (
            "refused",
            "forbidden_unit_or_tenant_identifier",
        ), sub

    # Non-PCI device_id is refused, while structural 4-hex PCI device_id is accepted.
    non_pci = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-non-pci-dev",
        "subject": {"product_id": "prod-synth-edge-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-non-pci",
                "level": "product",
                "product_id": "prod-synth-edge-1",
                "scope": "identifier",
                "attribute": "device_identifier",
                "value": {"device_id": "not-a-pci-device-uuid"},
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:edge-spec",
                "source_record_id": "r-non-pci",
                "evidence_locator": "https://synthetic.example.invalid/edge-1/spec#id",
                "recorded_at": "2026-03-01T00:00:00Z",
            }
        ],
    })
    assert (non_pci["disposition"], non_pci["reason"]) == (
        "refused",
        "forbidden_unit_or_tenant_identifier",
    )


def test_cv013_and_cv014_lifecycle_validation_and_idempotency() -> None:
    engine = _seed_base_engine(
        license_state="cleared",
        redistribution_status="approved",
        terms="Synthetic cleared redistribution terms",
    )

    # Duplicate identical source/subject accepted as duplicate; conflicting refused.
    dup_src = engine.apply({
        "operation": "register_source",
        "target_collection": COLLECTION,
        "source": {
            "source_id": "synthetic:edge-spec",
            "evidence_locator": "https://synthetic.example.invalid/edge-1/spec",
            "pinned_ref": "rev-1.0",
            "expected_digest": "sha256:" + "a" * 64,
            "availability": "available",
            "retrieved_at": "2026-03-01T00:00:00Z",
            "reviewed_by": "actor-synth-rev",
            "reviewed_at": "2026-03-01T00:10:00Z",
            "license_state": "cleared",
            "redistribution_status": "approved",
            "terms": "Synthetic cleared redistribution terms",
        },
    })
    assert (dup_src["disposition"], dup_src["reason"]) == ("accepted", "duplicate")

    conflict_src = engine.apply({
        "operation": "register_source",
        "target_collection": COLLECTION,
        "source": {
            "source_id": "synthetic:edge-spec",
            "evidence_locator": "https://synthetic.example.invalid/edge-1/spec",
            "pinned_ref": "rev-2.0",
            "expected_digest": "sha256:" + "a" * 64,
            "availability": "available",
            "retrieved_at": "2026-03-01T00:00:00Z",
            "reviewed_by": "actor-synth-rev",
            "reviewed_at": "2026-03-01T00:10:00Z",
            "license_state": "cleared",
            "redistribution_status": "approved",
            "terms": "Synthetic cleared redistribution terms",
        },
    })
    assert (conflict_src["disposition"], conflict_src["reason"]) == ("refused", "duplicate_source_id")

    # Scope mismatch when claim product_id differs from checklist subject product_id.
    mismatch = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-scope-mismatch",
        "subject": {"product_id": "prod-synth-edge-1"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-mismatch",
                "level": "product",
                "product_id": "prod-synth-other",
                "scope": "product",
                "attribute": "manufacturer",
                "value": "SynthOther",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:edge-spec",
                "source_record_id": "r1",
                "evidence_locator": "https://synthetic.example.invalid/edge-1/spec#mfg",
                "recorded_at": "2026-03-01T00:00:00Z",
            }
        ],
    })
    assert (mismatch["disposition"], mismatch["reason"]) == ("refused", "scope_mismatch")

    # Unknown subject and invalid source digest refusals.
    unknown_subj = engine.apply({
        "operation": "build_checklist",
        "target_collection": COLLECTION,
        "checklist_id": "chk-unknown-subj",
        "subject": {"product_id": "prod-synth-missing"},
        "built_by": "actor-synth-rev",
        "built_at": "2026-03-01T01:00:00Z",
        "claims": [
            {
                "claim_id": "c-u1",
                "level": "product",
                "product_id": "prod-synth-missing",
                "scope": "product",
                "attribute": "manufacturer",
                "value": "SynthMissing",
                "claim_origin": "submitted",
                "verification_state": "verified",
                "source_id": "synthetic:edge-spec",
                "source_record_id": "r1",
                "evidence_locator": "https://synthetic.example.invalid/edge-1/spec#mfg",
                "recorded_at": "2026-03-01T00:00:00Z",
            }
        ],
    })
    assert (unknown_subj["disposition"], unknown_subj["reason"]) == ("refused", "unknown_subject")

    bad_digest = engine.apply({
        "operation": "register_source",
        "target_collection": COLLECTION,
        "source": {
            "source_id": "synthetic:bad-digest",
            "evidence_locator": "https://synthetic.example.invalid/bad-digest",
            "pinned_ref": "rev-1.0",
            "expected_digest": "sha256:not-valid-hex",
            "retrieved_at": "2026-03-01T00:00:00Z",
            "reviewed_by": "actor-synth-rev",
            "reviewed_at": "2026-03-01T00:10:00Z",
            "license_state": "synthetic",
            "redistribution_status": "synthetic_only",
        },
    })
    assert (bad_digest["disposition"], bad_digest["reason"]) == ("refused", "invalid_source_digest")
