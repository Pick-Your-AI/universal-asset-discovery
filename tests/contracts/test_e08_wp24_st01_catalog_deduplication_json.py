"""Offline contract tests for UAD-E08-WP24-T01-ST01 (#624).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/catalog-deduplication.json`` against
``packages/uad_hardware_catalog_deduplication/e08_wp24_catalog_deduplication.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, zero Python files in hyphenated ``packages/`` directories, stdlib-only
  offline imports, zero secrets, and deterministic SHA-256 fixture digest
- All 15 documented ST01/T01 cases
  (``CD-001-EQUIVALENT-DUPLICATE-REIMPORT`` through
  ``CD-015-SMBIOS-PLACEHOLDER-REJECTED``) replayed sequentially and verified for
  exact expected dispositions, reasons, redirects, references, and traces
- Equivalent duplicate re-import idempotency vs ``product_id_conflict``,
  conflicting PCI/USB/SMBIOS identifiers, contradictory manufacturers vs
  ``manufacturer_errata`` / ``alias_rebrand`` evidence, and SMBIOS placeholder
  rejection
- Tied candidates and differing or unconfirmed revision claims preventing
  ``auto_merge``
- Direct 2-node and transitive 3-node cyclic redirect prevention, staged vs
  accepted merge lifecycle, and rollback restoring source products while
  preserving historical references and immutable rollback audit history
- ``hardware_catalog`` collection boundary, explicit unproven specs and
  licensing states, zero published source bytes, and recursive exclusion of
  unit serials, tenant keys, and non-PCI ``device_id`` fields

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
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-deduplication.json"
)
MODULE_PATH = (
    ROOT
    / "packages"
    / "uad_hardware_catalog_deduplication"
    / "e08_wp24_catalog_deduplication.py"
)
PACKAGE_INIT_PATH = ROOT / "packages" / "uad_hardware_catalog_deduplication" / "__init__.py"
POINTER_README_PATH = (
    ROOT / "packages" / "hardware-matching" / "catalog-deduplication" / "README.md"
)
PARENT_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_hardware_catalog_deduplication"
    / "tests"
    / "test_e08_wp24_catalog_deduplication.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-deduplication.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP24-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP24-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_NAMES = (
    "CD-001-EQUIVALENT-DUPLICATE-REIMPORT",
    "CD-002-STAGED-EQUIVALENT-MERGE-WITH-REDIRECTS",
    "CD-003-AUTO-MERGE-EQUIVALENT-UNAMBIGUOUS",
    "CD-004-CONFLICTING-IDENTIFIERS-REFUSED",
    "CD-005-CONTRADICTORY-MANUFACTURER-AND-REBRAND",
    "CD-006-TIED-CANDIDATES-PREVENT-AUTO-MERGE",
    "CD-007-DIFFERING-REVISION-CLAIMS-PREVENT-MERGE",
    "CD-008-CYCLIC-REDIRECT-DIRECT-TWO-NODE",
    "CD-009-CYCLIC-REDIRECT-TRANSITIVE-THREE-NODE",
    "CD-010-ROLLBACK-WITH-HISTORICAL-REFERENCES",
    "CD-011-EXPLICIT-UNPROVEN-SPECS-AND-UNAPPROVED-LICENSE",
    "CD-012-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "CD-013-FORBIDDEN-UNIT-SERIAL-AND-TENANT-KEYS",
    "CD-014-COLLECTION-BOUNDARY-AND-MISSING-EVIDENCE",
    "CD-015-SMBIOS-PLACEHOLDER-REJECTED",
)

EXPECTED_REFUSAL_REASONS = frozenset(
    {
        "invalid_operation_shape",
        "invalid_product_shape",
        "invalid_license_state",
        "unapproved_license_state",
        "product_id_conflict",
        "invalid_publish_shape",
        "unknown_product",
        "invalid_alias_shape",
        "duplicate_alias_id",
        "invalid_reference_shape",
        "duplicate_reference_id",
        "invalid_merge_shape",
        "missing_evidence",
        "tied_candidates",
        "conflicting_manufacturer",
        "conflicting_identifiers",
        "differing_revision_claims",
        "redirect_cycle",
        "invalid_accept_shape",
        "unknown_merge",
        "invalid_merge_state",
        "invalid_redirect_shape",
        "invalid_rollback_shape",
        "already_rolled_back",
        "invalid_lookup_shape",
        "unknown_reference",
        "unknown_alias",
        "forbidden_target_collection",
        "unapproved_source_bytes",
        "forbidden_unit_or_tenant_identifier",
        "unknown_operation",
    }
)

READ_ONLY_OPERATIONS = frozenset({"resolve_reference", "trace_merge"})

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


_CD_MOD = _load_module("uad_e08_wp24_st01_catalog_deduplication", MODULE_PATH)

ALGORITHM_REVISION: str = _CD_MOD.ALGORITHM_REVISION
COLLECTION: str = _CD_MOD.COLLECTION
CONTRACT_VERSION: str = _CD_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: frozenset[str] = _CD_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _CD_MOD.FORBIDDEN_KEY_SUBSTRINGS
PUBLISHABLE_LICENSE_STATES: frozenset[str] = _CD_MOD.PUBLISHABLE_LICENSE_STATES
SMBIOS_PLACEHOLDERS: frozenset[str] = _CD_MOD.SMBIOS_PLACEHOLDERS
SOURCE_BYTE_KEYS: frozenset[str] = _CD_MOD.SOURCE_BYTE_KEYS
VALID_EVIDENCE_KINDS: frozenset[str] = _CD_MOD.VALID_EVIDENCE_KINDS
VALID_LICENSE_STATES: frozenset[str] = _CD_MOD.VALID_LICENSE_STATES
HardwareCatalogDeduplicator = _CD_MOD.HardwareCatalogDeduplicator
find_forbidden_keys = _CD_MOD.find_forbidden_keys
find_source_byte_keys = _CD_MOD.find_source_byte_keys
normalize_form = _CD_MOD.normalize_form

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _store_snapshot(dedup: Any) -> tuple[Any, ...]:
    return (
        copy.deepcopy(dedup.products),
        copy.deepcopy(dedup.aliases),
        copy.deepcopy(dedup.references),
        copy.deepcopy(dedup.merges),
        copy.deepcopy(dedup.redirects),
        copy.deepcopy(dedup.alias_redirects),
        copy.deepcopy(dedup.rollback_history),
    )


def _register_op(
    product_id: str,
    *,
    name: str = "Synthetic Test Product",
    manufacturer_id: str = "mfg-synth-test",
    identifiers: list[dict[str, Any]] | None = None,
    revision: dict[str, Any] | None = None,
    specs: list[dict[str, Any]] | None = None,
    license_state: str = "synthetic",
    published: bool | None = None,
    provenance: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    product: dict[str, Any] = {
        "product_id": product_id,
        "name": name,
        "manufacturer_id": manufacturer_id,
        "license_state": license_state,
    }
    if identifiers is not None:
        product["identifiers"] = identifiers
    if revision is not None:
        product["revision"] = revision
    if specs is not None:
        product["specs"] = specs
    if published is not None:
        product["published"] = published
    if provenance is not None:
        product["provenance"] = provenance
    product.update(extra)
    return {
        "operation": "register_product",
        "target_collection": COLLECTION,
        "product": product,
    }


def _evidence(
    kind: str = "equivalent_identifier",
    *,
    license_state: str = "synthetic",
    verification_state: str = "verified",
) -> dict[str, Any]:
    return {
        "kind": kind,
        "source_id": "synthetic:test-dedup-audit",
        "recorded_at": "2026-02-15T00:00:00Z",
        "license_state": license_state,
        "verification_state": verification_state,
    }


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay all ops in a single fixture case on a fresh deduplicator."""
    dedup = HardwareCatalogDeduplicator()
    outcomes: list[dict[str, Any]] = []
    for idx, (op, expect) in enumerate(zip(case["ops"], case["expects"], strict=True)):
        before = _store_snapshot(dedup)
        result = copy.deepcopy(dedup.apply(copy.deepcopy(op)))
        after = _store_snapshot(dedup)
        mutated = after != before
        if expect["disposition"] == "refused" or op.get("operation") in READ_ONLY_OPERATIONS:
            assert not mutated, f"{case['name']} op[{idx}] unexpectedly mutated store"
        if expect["disposition"] == "accepted":
            assert find_forbidden_keys(result) == [], f"{case['name']} op[{idx}] leaked forbidden key"
            assert find_source_byte_keys(result) == [], f"{case['name']} op[{idx}] leaked source bytes"
        outcomes.append(result)
    return outcomes


def _assert_op_outcome(
    case_name: str,
    idx: int,
    op: dict[str, Any],
    expect: dict[str, Any],
    result: dict[str, Any],
) -> None:
    assert result["disposition"] == expect["disposition"], f"{case_name} op[{idx}]"
    assert result["reason"] == expect["reason"], f"{case_name} op[{idx}]"

    if expect["disposition"] == "refused":
        assert expect["reason"] in EXPECTED_REFUSAL_REASONS, f"{case_name} op[{idx}]"
        if "candidates" in expect:
            assert result.get("candidates") == expect["candidates"], f"{case_name} op[{idx}]"
        return

    assert expect["reason"] in {"ok", "duplicate"}, f"{case_name} op[{idx}]"
    for key in (
        "merge_id",
        "status",
        "canonical_id",
        "impacted_references",
        "impacted_aliases",
        "original_product_id",
        "original_target_id",
        "redirect_chain",
        "preserved",
        "restored_product_id",
        "preserved_references",
    ):
        if key in expect:
            assert result.get(key) == expect[key], f"{case_name} op[{idx}] key={key}"

    if "trace_status" in expect:
        assert result["trace"]["status"] == expect["trace_status"], f"{case_name} op[{idx}]"

    if op.get("operation") == "rollback_merge" and expect["disposition"] == "accepted":
        assert result["rollback_id"].startswith("rollback-"), f"{case_name} op[{idx}]"


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PACKAGE_INIT_PATH,
        POINTER_README_PATH,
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
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    hyphenated_py = [
        p
        for p in (ROOT / "packages" / "hardware-matching").rglob("*.py")
        if ".git" not in p.parts
    ]
    assert hyphenated_py == [], f"unexpected .py files under hyphenated packages dir: {hyphenated_py}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_imports_and_zero_secrets() -> None:
    for py_path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__)):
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

    for text_path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, PROMPT_PATH, Path(__file__)):
        text = text_path.read_text(encoding="utf-8")
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret pattern {rx.pattern!r} matched in {text_path}"


def test_fixture_metadata_digest_docs_and_deterministic_replay() -> None:
    assert FIXTURE["fixture_id"] == "uad.hardware-catalog-deduplication.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert CONTRACT_VERSION == "1.0.0"
    assert ALGORITHM_REVISION == "1.0.0"

    names = [case["name"] for case in CASES]
    assert len(names) == len(set(names)), "duplicate case name in fixture"
    assert tuple(names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["ops"], list) and case["ops"], case["name"]
        assert isinstance(case["expects"], list) and len(case["ops"]) == len(case["expects"]), (
            case["name"]
        )
        for idx, expect in enumerate(case["expects"]):
            assert expect["disposition"] in {"accepted", "refused"}, f"{case['name']} op[{idx}]"
            if expect["disposition"] == "refused":
                assert expect["reason"] in EXPECTED_REFUSAL_REASONS, f"{case['name']} op[{idx}]"

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-deduplication.json" in prompt_text
    assert "tests/fixtures/uad/hardware-catalog/catalog-deduplication.json" in prompt_text
    assert "catalog-deduplication.json" in doc_text
    for case_name in EXPECTED_CASE_NAMES:
        short_id = case_name.split("-", 2)[:2]
        assert "-".join(short_id) in doc_text, f"{short_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    run_a = [_replay_case(case) for case in CASES]
    run_b = [_replay_case(case) for case in CASES]
    assert run_a == run_b


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_replay_fixture_case(case_name: str) -> None:
    case = CASES_BY_NAME[case_name]
    outcomes = _replay_case(case)
    for idx, (op, expect, result) in enumerate(zip(case["ops"], case["expects"], outcomes, strict=True)):
        _assert_op_outcome(case_name, idx, op, expect, result)


# -------------------------------------------------------- ST01 invariant & boundary checks


def test_equivalent_duplicate_idempotency_and_mutation_refusal() -> None:
    dedup = HardwareCatalogDeduplicator()
    pci = [
        {
            "type": "pci",
            "vendor_id": "10de",
            "device_id": "2805",
            "subsystem_vendor": "1458",
            "subsystem_device": "4109",
        }
    ]
    rev = {"label": "A1", "status": "confirmed", "scope": "silicon"}
    prov = {"source_id": "synthetic:pci-ids", "recorded_at": "2026-02-01T00:00:00Z"}

    first = dedup.apply(
        _register_op("prod-synth-eq-dup", identifiers=pci, revision=rev, provenance=prov)
    )
    assert first["disposition"] == "accepted"
    assert first["reason"] == "ok"

    exact_dup = dedup.apply(
        _register_op("prod-synth-eq-dup", identifiers=pci, revision=rev, provenance=prov)
    )
    assert exact_dup["disposition"] == "accepted"
    assert exact_dup["reason"] == "duplicate"
    assert len(dedup.products) == 1

    mutated = dedup.apply(
        _register_op(
            "prod-synth-eq-dup",
            name="Synthetic Mutated Product",
            identifiers=pci,
            revision=rev,
            provenance=prov,
        )
    )
    assert mutated == {"disposition": "refused", "reason": "product_id_conflict"}


def test_smbios_normalization_placeholders_and_product_shape_refusals() -> None:
    assert normalize_form("  Synth\tBoard \n e\u0301dition  ") == "Synth Board \u00e9dition"

    dedup = HardwareCatalogDeduplicator()
    for placeholder in sorted(SMBIOS_PLACEHOLDERS):
        res = dedup.apply(
            _register_op(
                "prod-synth-ph",
                identifiers=[
                    {
                        "type": "smbios_product",
                        "manufacturer": "SynthBoard",
                        "product": placeholder,
                    }
                ],
            )
        )
        assert res == {"disposition": "refused", "reason": "invalid_product_shape"}

    malformed_cases = [
        {"operation": "register_product", "target_collection": COLLECTION, "product": "not-dict"},
        _register_op("", name="Missing ID"),
        _register_op("prod-bad-name", name="   "),
        _register_op("prod-bad-mfg", manufacturer_id=" "),
        _register_op("prod-bad-pci", identifiers=[{"type": "pci", "vendor_id": "zzzz", "device_id": "2805"}]),
        _register_op("prod-bad-usb", identifiers=[{"type": "usb", "vendor_id": "1234", "product_id": "xyz"}]),
        _register_op("prod-bad-rev", revision={"label": None, "status": "confirmed", "scope": "silicon"}),
        _register_op("prod-bad-rev-2", revision={"label": "A1", "status": "unresolved", "scope": "silicon"}),
        _register_op("prod-bad-spec", specs=[{"name": "tdp", "value": 100, "verification_state": "bogus"}]),
        _register_op("prod-bad-prov", provenance={"source_id": "synthetic:x", "recorded_at": "invalid-ts"}),
    ]
    for payload in malformed_cases:
        assert dedup.apply(payload) == {"disposition": "refused", "reason": "invalid_product_shape"}

    assert dedup.apply(_register_op("prod-bad-lic", license_state="made_up")) == {
        "disposition": "refused",
        "reason": "invalid_license_state",
    }
    assert dedup.apply(_register_op("prod-unpub-lic", license_state="unverified", published=True)) == {
        "disposition": "refused",
        "reason": "unapproved_license_state",
    }


def test_cross_manufacturer_evidence_and_conflicting_identifiers() -> None:
    dedup = HardwareCatalogDeduplicator()
    smbios = [{"type": "smbios_product", "manufacturer": "SynthOEM", "product": "Board X1"}]
    dedup.apply(_register_op("prod-mfg-a", manufacturer_id="mfg-oem-a", identifiers=smbios))
    dedup.apply(_register_op("prod-mfg-b", manufacturer_id="mfg-oem-b", identifiers=smbios))

    for kind in ("equivalent_identifier", "duplicate_feed"):
        res = dedup.apply(
            {
                "operation": "stage_merge",
                "target_collection": COLLECTION,
                "source_id": "prod-mfg-a",
                "target_id": "prod-mfg-b",
                "evidence": _evidence(kind),
            }
        )
        assert res == {"disposition": "refused", "reason": "conflicting_manufacturer"}

    for kind in ("manufacturer_errata", "alias_rebrand"):
        res = dedup.apply(
            {
                "operation": "stage_merge",
                "target_collection": COLLECTION,
                "source_id": "prod-mfg-a",
                "target_id": "prod-mfg-b",
                "evidence": _evidence(kind),
            }
        )
        assert res["disposition"] == "accepted"
        assert res["status"] == "staged"

    # Disjoint identifiers or partial mismatch across identifier kinds refuse as conflicting_identifiers.
    dedup.apply(
        _register_op(
            "prod-multi-1",
            identifiers=[
                {"type": "pci", "vendor_id": "10de", "device_id": "2805"},
                {"type": "usb", "vendor_id": "1234", "product_id": "aaaa"},
            ],
        )
    )
    dedup.apply(
        _register_op(
            "prod-multi-2",
            identifiers=[
                {"type": "pci", "vendor_id": "10de", "device_id": "2805"},
                {"type": "usb", "vendor_id": "1234", "product_id": "bbbb"},
            ],
        )
    )
    assert dedup.apply(
        {
            "operation": "stage_merge",
            "target_collection": COLLECTION,
            "source_id": "prod-multi-1",
            "target_id": "prod-multi-2",
            "evidence": _evidence("equivalent_identifier"),
        }
    ) == {"disposition": "refused", "reason": "conflicting_identifiers"}

    dedup.apply(_register_op("prod-noid-1", identifiers=[]))
    dedup.apply(_register_op("prod-noid-2", identifiers=[]))
    assert dedup.apply(
        {
            "operation": "stage_merge",
            "target_collection": COLLECTION,
            "source_id": "prod-noid-1",
            "target_id": "prod-noid-2",
            "evidence": _evidence("equivalent_identifier"),
        }
    ) == {"disposition": "refused", "reason": "conflicting_identifiers"}


def test_ties_and_revision_claims_prevent_auto_merge_while_allowing_manual_unconfirmed() -> None:
    dedup = HardwareCatalogDeduplicator()
    usb = [{"type": "usb", "vendor_id": "cafe", "product_id": "0101"}]
    for pid in ("tie-src", "tie-cand-1", "tie-cand-2"):
        dedup.apply(
            _register_op(
                pid,
                identifiers=usb,
                revision={"label": "R1", "status": "confirmed", "scope": "board"},
            )
        )

    auto_tie = dedup.apply(
        {
            "operation": "auto_merge",
            "target_collection": COLLECTION,
            "source_id": "tie-src",
            "target_id": "tie-cand-1",
            "approved_at": "2026-02-15T01:00:00Z",
            "evidence": _evidence(),
        }
    )
    assert auto_tie == {
        "disposition": "refused",
        "reason": "tied_candidates",
        "candidates": ["tie-cand-1", "tie-cand-2"],
    }

    for op_name in ("stage_merge", "auto_merge"):
        payload: dict[str, Any] = {
            "operation": op_name,
            "target_collection": COLLECTION,
            "source_id": "tie-src",
            "candidate_ids": ["tie-cand-2", "tie-cand-1"],
            "evidence": _evidence(),
        }
        if op_name == "auto_merge":
            payload["approved_at"] = "2026-02-15T01:00:00Z"
        assert dedup.apply(payload) == {
            "disposition": "refused",
            "reason": "tied_candidates",
            "candidates": ["tie-cand-1", "tie-cand-2"],
        }

    # Unconfirmed identical revisions block auto_merge, but manual stage_merge is permitted.
    rev_dedup = HardwareCatalogDeduplicator()
    pci = [{"type": "pci", "vendor_id": "1002", "device_id": "744c"}]
    rev_dedup.apply(
        _register_op(
            "unconf-1",
            identifiers=pci,
            revision={"label": "B0", "status": "unconfirmed", "scope": "stepping"},
        )
    )
    rev_dedup.apply(
        _register_op(
            "unconf-2",
            identifiers=pci,
            revision={"label": "B0", "status": "unconfirmed", "scope": "stepping"},
        )
    )
    rev_dedup.apply(
        _register_op(
            "conf-board",
            identifiers=pci,
            revision={"label": "B0", "status": "confirmed", "scope": "board"},
        )
    )
    auto_unconf = rev_dedup.apply(
        {
            "operation": "auto_merge",
            "target_collection": COLLECTION,
            "source_id": "unconf-1",
            "target_id": "unconf-2",
            "approved_at": "2026-02-15T01:00:00Z",
            "evidence": _evidence(),
        }
    )
    assert auto_unconf["disposition"] == "refused"
    assert auto_unconf["reason"] == "differing_revision_claims"

    scope_mismatch = rev_dedup.apply(
        {
            "operation": "stage_merge",
            "target_collection": COLLECTION,
            "source_id": "unconf-1",
            "target_id": "conf-board",
            "evidence": _evidence(),
        }
    )
    assert scope_mismatch["disposition"] == "refused"
    assert scope_mismatch["reason"] == "differing_revision_claims"

    manual_unconf = rev_dedup.apply(
        {
            "operation": "stage_merge",
            "target_collection": COLLECTION,
            "source_id": "unconf-1",
            "target_id": "unconf-2",
            "evidence": _evidence(),
        }
    )
    assert manual_unconf["disposition"] == "accepted"
    assert manual_unconf["status"] == "staged"


def test_transitive_redirect_chain_and_rollback_audit_lineage() -> None:
    dedup = HardwareCatalogDeduplicator()
    pci = [{"type": "pci", "vendor_id": "8086", "device_id": "56a0"}]
    rev = {"label": "C0", "status": "confirmed", "scope": "silicon"}
    for pid in ("hop-a", "hop-b", "hop-c"):
        dedup.apply(_register_op(pid, identifiers=pci, revision=rev))

    dedup.apply(
        {
            "operation": "register_alias",
            "target_collection": COLLECTION,
            "alias": {
                "alias_id": "alias-hop-a",
                "raw_form": "Hop A Legacy",
                "target_id": "hop-a",
                "source_id": "synthetic:alias",
                "recorded_at": "2026-02-15T02:00:00Z",
            },
        }
    )
    dedup.apply(
        {
            "operation": "register_reference",
            "target_collection": COLLECTION,
            "reference": {
                "reference_id": "ref-hop-a",
                "product_id": "hop-a",
                "reference_kind": "historical_observation_summary",
                "source_id": "synthetic:history",
                "recorded_at": "2026-02-15T02:01:00Z",
            },
        }
    )

    m1 = dedup.apply(
        {
            "operation": "stage_merge",
            "target_collection": COLLECTION,
            "source_id": "hop-a",
            "target_id": "hop-b",
            "evidence": _evidence(),
        }
    )
    dedup.apply(
        {
            "operation": "accept_merge",
            "target_collection": COLLECTION,
            "merge_id": m1["merge_id"],
            "approved_by": "synthetic-curator",
            "approved_at": "2026-02-15T02:02:00Z",
        }
    )
    m2 = dedup.apply(
        {
            "operation": "stage_merge",
            "target_collection": COLLECTION,
            "source_id": "hop-b",
            "target_id": "hop-c",
            "evidence": _evidence(),
        }
    )
    dedup.apply(
        {
            "operation": "accept_merge",
            "target_collection": COLLECTION,
            "merge_id": m2["merge_id"],
            "approved_by": "synthetic-curator",
            "approved_at": "2026-02-15T02:03:00Z",
        }
    )

    assert dedup.canonical("hop-a") == "hop-c"
    resolved_ref = dedup.apply(
        {
            "operation": "resolve_reference",
            "target_collection": COLLECTION,
            "reference_id": "ref-hop-a",
        }
    )
    assert resolved_ref["canonical_id"] == "hop-c"
    assert resolved_ref["redirect_chain"] == ["hop-a", "hop-b", "hop-c"]
    assert resolved_ref["preserved"] is True

    resolved_prod = dedup.apply(
        {
            "operation": "resolve_reference",
            "target_collection": COLLECTION,
            "product_id": "hop-a",
        }
    )
    assert resolved_prod["canonical_id"] == "hop-c"
    assert resolved_prod["source_status"] == "merged"
    assert resolved_prod["merged_by_merge_id"] == m1["merge_id"]

    # Attempting to close a cycle via stage_merge or accept_merge is refused.
    assert dedup.apply(
        {
            "operation": "stage_merge",
            "target_collection": COLLECTION,
            "source_id": "hop-c",
            "target_id": "hop-a",
            "evidence": _evidence(),
        }
    ) == {"disposition": "refused", "reason": "redirect_cycle"}

    # Rollback m1 restores hop-a, removes alias_redirects for m1, and preserves m2 + audit log.
    rb1 = dedup.apply(
        {
            "operation": "rollback_merge",
            "target_collection": COLLECTION,
            "merge_id": m1["merge_id"],
            "rolled_back_by": "synthetic-curator",
            "rolled_back_at": "2026-02-15T02:05:00Z",
            "reason": "distinct_sku_confirmed",
        }
    )
    assert rb1["disposition"] == "accepted"
    assert rb1["restored_product_id"] == "hop-a"
    assert rb1["canonical_id"] == "hop-a"
    assert rb1["preserved_references"] == ["ref-hop-a"]
    assert dedup.products["hop-a"]["status"] == "active"
    assert dedup.products["hop-a"]["successor_id"] is None
    assert "alias-hop-a" not in dedup.alias_redirects

    traced = dedup.apply(
        {"operation": "trace_merge", "target_collection": COLLECTION, "merge_id": m1["merge_id"]}
    )
    assert traced["trace"]["status"] == "rolled_back"
    assert len(traced["rollbacks"]) == 1
    assert traced["rollbacks"][0]["reason"] == "distinct_sku_confirmed"
    assert traced["rollbacks"][0]["preserved_references"] == ["ref-hop-a"]


def test_collection_boundary_source_bytes_forbidden_keys_and_lookup_errors() -> None:
    dedup = HardwareCatalogDeduplicator()
    dedup.apply(_register_op("prod-clean", identifiers=[{"type": "pci", "vendor_id": "10de", "device_id": "2805"}]))

    assert dedup.apply("not-a-dict") == {  # type: ignore[arg-type]
        "disposition": "refused",
        "reason": "invalid_operation_shape",
    }
    for bad_col in ("user_data", "software_catalog", "", None):
        res = dedup.apply(
            {
                "operation": "register_product",
                "target_collection": bad_col,
                "product": {"product_id": "p", "name": "n", "manufacturer_id": "m"},
            }
        )
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    for sb_key in sorted(SOURCE_BYTE_KEYS):
        res = dedup.apply(
            {
                "operation": "register_product",
                "target_collection": COLLECTION,
                "product": {
                    "product_id": "prod-sb",
                    "name": "SB",
                    "manufacturer_id": "mfg-sb",
                    "provenance": {
                        "source_id": "synthetic:sb",
                        "recorded_at": "2026-02-15T00:00:00Z",
                        sb_key: "synthetic-bytes-placeholder",
                    },
                },
            }
        )
        assert res == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes",
            "forbidden_fields": [sb_key],
        }

    for fk in sorted(FORBIDDEN_KEYS):
        res = dedup.apply(_register_op("prod-fk", **{fk: "SYNTH-TEST-PLACEHOLDER"}))
        assert res["disposition"] == "refused", fk
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", fk
        assert fk in res["forbidden_fields"], fk

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        nested_key = f"nested_{sub}_marker"
        res = dedup.apply(
            _register_op(
                "prod-sub",
                provenance={
                    "source_id": "synthetic:nested",
                    "recorded_at": "2026-02-15T00:00:00Z",
                    nested_key: "SYNTH-TEST-PLACEHOLDER",
                },
            )
        )
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [nested_key],
        }

    # Non-4-hex PCI device_id is refused; valid 4-hex PCI device_id was accepted above.
    non_hex_pci = dedup.apply(
        _register_op(
            "prod-bad-devid",
            identifiers=[{"type": "pci", "vendor_id": "10de", "device_id": "device-test-uuid"}],
        )
    )
    assert non_hex_pci["reason"] == "forbidden_unit_or_tenant_identifier"

    assert dedup.apply(
        {"operation": "resolve_reference", "target_collection": COLLECTION, "reference_id": "missing"}
    ) == {"disposition": "refused", "reason": "unknown_reference"}
    assert dedup.apply(
        {"operation": "resolve_reference", "target_collection": COLLECTION, "alias_id": "missing"}
    ) == {"disposition": "refused", "reason": "unknown_alias"}
    assert dedup.apply(
        {"operation": "resolve_reference", "target_collection": COLLECTION, "product_id": "missing"}
    ) == {"disposition": "refused", "reason": "unknown_product"}
    assert dedup.apply({"operation": "resolve_reference", "target_collection": COLLECTION}) == {
        "disposition": "refused",
        "reason": "invalid_lookup_shape",
    }
    assert dedup.apply(
        {"operation": "trace_merge", "target_collection": COLLECTION, "merge_id": "merge-999"}
    ) == {"disposition": "refused", "reason": "unknown_merge"}
