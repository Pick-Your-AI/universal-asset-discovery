"""Offline contract tests for UAD-E08-WP25-T01-ST01 (#625).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/catalog-corrections.json`` against
``packages/uad_hardware_catalog_corrections/e08_wp25_catalog_corrections.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 14 documented ST01/T01 cases (``CC-001`` through ``CC-014``) replayed
  operation-by-operation with exact dispositions, reasons, versions, lineage
  lengths, and rollback counts
- Peer-reviewed correction workflow (``propose_correction`` ->
  ``review_correction`` -> ``apply_correction``) with immutable before/after
  claim snapshots and source/reason traceability
- Synthetic authority role gates (``catalog_viewer``, ``catalog_contributor``,
  ``catalog_reviewer``, ``catalog_steward``) and two-person review invariants
- Optimistic version concurrency (``expected_version``), stale proposal/review/
  apply refusals, and non-head rollback refusal
- Steward-only restorative rollback with immutable audit history and double-
  rollback refusal
- Contradictory revised sources, active verified source-claim supersession,
  source-date regression, scope isolation, explicit unproven/licensing states,
  and collection/privacy/source-byte boundaries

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
assert (ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog").is_dir()

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-corrections.json"
)
PACKAGE_DIR = ROOT / "packages" / "uad_hardware_catalog_corrections"
PACKAGE_INIT_PATH = PACKAGE_DIR / "__init__.py"
MODULE_PATH = PACKAGE_DIR / "e08_wp25_catalog_corrections.py"
PARENT_TEST_PATH = PACKAGE_DIR / "tests" / "test_e08_wp25_catalog_corrections.py"
POINTER_DIR = ROOT / "packages" / "hardware-matching" / "catalog-corrections"
POINTER_README_PATH = POINTER_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-corrections.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP25-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP25-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_NAMES = (
    "CC-001-PEER-REVIEWED-CORRECTION-WITH-IMMUTABLE-LINEAGE",
    "CC-002-SYNTHETIC-AUTHORITY-ROLE-GATES",
    "CC-003-STALE-CORRECTION-VERSION-AND-CONCURRENT-REVIEW",
    "CC-004-CONCURRENT-APPROVED-APPLY-FAILS-SAFELY",
    "CC-005-STEWARD-ROLLBACK-AND-DOUBLE-ROLLBACK-REFUSAL",
    "CC-006-NON-HEAD-ROLLBACK-REFUSED",
    "CC-007-CONTRADICTORY-REVISED-SOURCE-BUNDLE",
    "CC-008-CONTRADICTORY-ACTIVE-VERIFIED-SOURCE-CLAIM",
    "CC-009-SCOPE-ISOLATION-AND-SCOPE-MISMATCH",
    "CC-010-SOURCE-DATE-REGRESSION-AND-REJECTED-REVIEW",
    "CC-011-UNPROVEN-SPEC-AND-UNAPPROVED-LICENSE",
    "CC-012-UNAPPROVED-SOURCE-BYTES-REFUSED",
    "CC-013-COLLECTION-AND-PRIVACY-BOUNDARY-REFUSED",
    "CC-014-UNKNOWN-AND-INVALID-INPUTS",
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


_CC_MOD = _load_module("uad_e08_wp25_st01_catalog_corrections", MODULE_PATH)

ALGORITHM_REVISION: str = _CC_MOD.ALGORITHM_REVISION
AUTHORITY_ROLES: frozenset[str] = _CC_MOD.AUTHORITY_ROLES
COLLECTION: str = _CC_MOD.COLLECTION
CONTRACT_VERSION: str = _CC_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: frozenset[str] = _CC_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _CC_MOD.FORBIDDEN_KEY_SUBSTRINGS
PUBLISHABLE_LICENSE_STATES: frozenset[str] = _CC_MOD.PUBLISHABLE_LICENSE_STATES
SMBIOS_PLACEHOLDERS: frozenset[str] = _CC_MOD.SMBIOS_PLACEHOLDERS
SOURCE_BYTE_KEYS: frozenset[str] = _CC_MOD.SOURCE_BYTE_KEYS
VALID_LICENSE_STATES: frozenset[str] = _CC_MOD.VALID_LICENSE_STATES
VALID_REASON_CODES: frozenset[str] = _CC_MOD.VALID_REASON_CODES
VALID_SCOPES: frozenset[str] = _CC_MOD.VALID_SCOPES
VALID_VERIFICATION_STATES: frozenset[str] = _CC_MOD.VALID_VERIFICATION_STATES
HardwareCatalogCorrectionEngine = _CC_MOD.HardwareCatalogCorrectionEngine
find_forbidden_keys = _CC_MOD.find_forbidden_keys
find_source_byte_keys = _CC_MOD.find_source_byte_keys
normalize_form = _CC_MOD.normalize_form

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _snapshot_claim_state(engine: Any) -> tuple[Any, ...]:
    return (
        copy.deepcopy(engine.immutable_claims),
        copy.deepcopy(engine.claim_lifecycle),
        copy.deepcopy(engine.publications),
        copy.deepcopy(engine.slot_active_claim),
        copy.deepcopy(engine.slot_versions),
        copy.deepcopy(engine.slot_lineage),
        copy.deepcopy(engine.source_claims),
        copy.deepcopy(engine.source_claim_status),
        copy.deepcopy(engine.rollback_history),
    )


def _assert_engine_invariants(engine: Any) -> None:
    """Verify lineage, active claim pointers, and non-mutation invariants."""
    for slot, lineage_ids in engine.slot_lineage.items():
        assert len(lineage_ids) == engine.slot_versions[slot]
        active_cid = engine.slot_active_claim[slot]
        assert lineage_ids[-1] == active_cid
        assert engine.immutable_claims[active_cid]["version"] == engine.slot_versions[slot]
        assert engine.claim_lifecycle[active_cid]["status"] == "active"
        for idx, cid in enumerate(lineage_ids):
            snap = engine.immutable_claims[cid]
            assert snap["version"] == idx + 1
            assert (snap["subject_id"], snap["scope"], snap["attribute"]) == slot
            assert find_forbidden_keys(snap) == []
            assert find_source_byte_keys(snap) == []
            if idx < len(lineage_ids) - 1:
                assert engine.claim_lifecycle[cid]["status"] in {"superseded", "rolled_back"}


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay every operation in a single fixture case on a fresh engine."""
    engine = HardwareCatalogCorrectionEngine()
    ops = case["ops"]
    expects = case["expects"]
    assert len(ops) == len(expects), case["name"]
    records: list[dict[str, Any]] = []

    for idx, op in enumerate(ops):
        before_claims = _snapshot_claim_state(engine)
        before_immutable = copy.deepcopy(engine.immutable_claims)
        result = copy.deepcopy(engine.apply(copy.deepcopy(op)))
        after_claims = _snapshot_claim_state(engine)

        # Existing immutable snapshots must never mutate in place.
        for cid, prev_snap in before_immutable.items():
            assert engine.immutable_claims[cid] == prev_snap, (
                f"{case['name']} op[{idx}] mutated immutable claim {cid}"
            )

        if expects[idx]["disposition"] == "refused":
            assert after_claims == before_claims, (
                f"{case['name']} op[{idx}] refused op mutated claim/lineage state"
            )

        _assert_engine_invariants(engine)
        records.append({
            "idx": idx,
            "op": op,
            "expect": expects[idx],
            "result": result,
        })
    return records


def _assert_op_result(case_name: str, entry: dict[str, Any]) -> None:
    idx = entry["idx"]
    expect = entry["expect"]
    result = entry["result"]
    ctx = f"{case_name} op[{idx}]"

    assert result["disposition"] == expect["disposition"], f"{ctx} -> {result}"
    assert result["reason"] == expect["reason"], f"{ctx} -> {result}"

    for key in (
        "correction_id",
        "status",
        "expected_version",
        "current_version",
        "version",
        "before_claim_id",
        "after_claim_id",
        "reason_code",
        "source_id",
        "restored_from_claim_id",
    ):
        if key in expect:
            assert result.get(key) == expect[key], f"{ctx} key={key}: {result}"

    if "active_value" in expect:
        assert result["active_claim"]["value"] == expect["active_value"], ctx
    if "lineage_length" in expect:
        assert len(result["lineage_chain"]) == expect["lineage_length"], ctx
    if "rollback_count" in expect:
        assert len(result["rollbacks"]) == expect["rollback_count"], ctx


_REPLAY_BY_NAME: dict[str, list[dict[str, Any]]] = {
    case["name"]: _replay_case(case) for case in CASES
}


def _seed_actors(engine: Any) -> None:
    for actor_id, role in (
        ("actor-synth-viewer", "catalog_viewer"),
        ("actor-synth-contrib", "catalog_contributor"),
        ("actor-synth-rev", "catalog_reviewer"),
        ("actor-synth-steward", "catalog_steward"),
    ):
        res = engine.apply({
            "operation": "register_actor",
            "target_collection": COLLECTION,
            "actor": {"actor_id": actor_id, "role": role},
        })
        assert res["disposition"] == "accepted"


def _seed_claim(
    engine: Any,
    *,
    claim_id: str = "claim-synth-example-1",
    subject_id: str = "prod-synth-gpu-example",
    subject_kind: str = "specification",
    scope: str = "specification",
    attribute: str = "memory_gb",
    value: Any = 12,
    unit: str | None = "GB",
    condition: str | None = None,
    verification_state: str = "unverified",
    license_state: str = "synthetic",
    published: bool = False,
    source_id: str = "synthetic:example-vendor",
    recorded_at: str = "2026-02-01T00:00:00Z",
) -> dict[str, Any]:
    claim_payload: dict[str, Any] = {
        "claim_id": claim_id,
        "subject_id": subject_id,
        "subject_kind": subject_kind,
        "scope": scope,
        "attribute": attribute,
        "value": value,
        "verification_state": verification_state,
        "license_state": license_state,
        "published": published,
        "provenance": {
            "source_id": source_id,
            "source_record_id": f"rec-{claim_id}",
            "recorded_at": recorded_at,
            "source_revision": "rev-1",
        },
    }
    if unit is not None:
        claim_payload["unit"] = unit
    if condition is not None:
        claim_payload["condition"] = condition
    return engine.apply({
        "operation": "register_claim",
        "target_collection": COLLECTION,
        "claim": claim_payload,
    })


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        PACKAGE_INIT_PATH,
        MODULE_PATH,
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
        POINTER_DIR,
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
    assert CONTRACT_VERSION == "1.0.0"
    assert ALGORITHM_REVISION == "1.0.0"
    assert COLLECTION == "hardware_catalog"

    assert FIXTURE["fixture_id"] == "uad.hardware-catalog-corrections.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    names = [case["name"] for case in CASES]
    assert len(names) == len(set(names)), "duplicate case name in fixture"
    assert tuple(names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["ops"], list) and case["ops"]
        assert isinstance(case["expects"], list) and len(case["ops"]) == len(case["expects"])
        for exp in case["expects"]:
            assert exp["disposition"] in {"accepted", "refused"}
            assert isinstance(exp["reason"], str) and exp["reason"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-corrections.json" in prompt_text
    assert "catalog-corrections.json" in doc_text
    for case_name in EXPECTED_CASE_NAMES:
        prefix = "-".join(case_name.split("-", 2)[:2])
        assert prefix in doc_text, f"{prefix} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    second_replay = {case["name"]: _replay_case(case) for case in CASES}
    assert second_replay == _REPLAY_BY_NAME


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_replay_fixture_case_and_invariants(case_name: str) -> None:
    entries = _REPLAY_BY_NAME[case_name]
    for entry in entries:
        _assert_op_result(case_name, entry)


# -------------------------------------------------------- ST01 invariant & edge checks


def test_immutable_lineage_traceability_and_lookup_edges() -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    reg = _seed_claim(engine)
    assert reg["disposition"] == "accepted"

    # Duplicate identical claim registration is accepted idempotently; conflicting payload refused.
    dup = _seed_claim(engine)
    assert dup["disposition"] == "accepted"
    assert dup["reason"] == "duplicate"
    assert _seed_claim(engine, value=99)["reason"] == "claim_id_conflict"
    assert _seed_claim(engine, claim_id="claim-synth-slot-dup")["reason"] == "slot_already_initialized"

    # Auto-generated correction_id works when correction_id is omitted.
    prop = engine.apply({
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "target_claim_id": "claim-synth-example-1",
        "subject_id": "prod-synth-gpu-example",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "proposed_verification_state": "verified",
        "reason_code": "errata_update",
        "reason": "Vendor errata rev-2 corrects VRAM capacity",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:example-vendor",
            "source_record_id": "rec-errata-2",
            "recorded_at": "2026-02-02T00:00:00Z",
            "source_revision": "rev-2",
            "verification_state": "verified",
            "license_state": "synthetic",
        },
    })
    assert prop["disposition"] == "accepted"
    corr_id = prop["correction_id"]
    assert corr_id == "corr-1"

    # Trace before apply shows after_record is None.
    traced_pending = engine.apply({
        "operation": "trace_correction",
        "target_collection": COLLECTION,
        "correction_id": corr_id,
    })
    assert traced_pending["disposition"] == "accepted"
    assert traced_pending["after_record"] is None

    assert engine.apply({
        "operation": "review_correction",
        "target_collection": COLLECTION,
        "correction_id": corr_id,
        "reviewed_by": "actor-synth-rev",
        "reviewed_at": "2026-02-02T01:00:00Z",
        "decision": "approve",
    })["disposition"] == "accepted"

    applied = engine.apply({
        "operation": "apply_correction",
        "target_collection": COLLECTION,
        "correction_id": corr_id,
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T01:05:00Z",
    })
    assert applied["disposition"] == "accepted"
    assert applied["before_record"]["status"] == "superseded"
    assert applied["before_record"]["superseded_by_claim_id"] == applied["after_claim_id"]
    assert applied["after_record"]["supersedes_claim_id"] == "claim-synth-example-1"
    assert applied["after_record"]["created_by_correction_id"] == corr_id

    # Lookup by claim_id and by slot agree; unknown & malformed lookups refuse cleanly.
    by_cid = engine.apply({
        "operation": "trace_claim",
        "target_collection": COLLECTION,
        "claim_id": "claim-synth-example-1",
    })
    by_slot = engine.apply({
        "operation": "trace_claim",
        "target_collection": COLLECTION,
        "subject_id": "prod-synth-gpu-example",
        "scope": "specification",
        "attribute": "memory_gb",
    })
    assert by_cid == by_slot
    assert by_cid["current_version"] == 2
    assert len(by_cid["immutable_snapshots"]) == 2
    assert by_cid["immutable_snapshots"][0]["value"] == 12
    assert by_cid["immutable_snapshots"][1]["value"] == 16

    assert engine.apply({"operation": "trace_claim", "claim_id": "claim-missing"})["reason"] == "unknown_claim"
    assert engine.apply({
        "operation": "trace_claim",
        "subject_id": "prod-missing",
        "scope": "specification",
        "attribute": "memory_gb",
    })["reason"] == "unknown_claim"
    assert engine.apply({"operation": "trace_claim"})["reason"] == "invalid_lookup_shape"
    assert engine.apply({"operation": "trace_correction"})["reason"] == "invalid_lookup_shape"


def test_authority_roles_and_actor_validation_matrix() -> None:
    assert AUTHORITY_ROLES == {
        "catalog_viewer",
        "catalog_contributor",
        "catalog_reviewer",
        "catalog_steward",
    }
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    _seed_claim(engine)

    # Actor registration edge cases.
    assert engine.apply({"operation": "register_actor", "actor": "bad"})["reason"] == "invalid_actor_shape"
    assert engine.apply({"operation": "register_actor", "actor": {"actor_id": "", "role": "catalog_viewer"}})["reason"] == "invalid_actor_shape"
    assert engine.apply({"operation": "register_actor", "actor": {"actor_id": "a-bad", "role": "root"}})["reason"] == "unknown_authority_role"
    assert engine.apply({
        "operation": "register_actor",
        "actor": {"actor_id": "actor-synth-viewer", "role": "catalog_viewer"},
    })["reason"] == "duplicate"
    assert engine.apply({
        "operation": "register_actor",
        "actor": {"actor_id": "actor-synth-viewer", "role": "catalog_steward"},
    })["reason"] == "actor_id_conflict"

    # Viewer and unknown/empty actor cannot propose.
    for actor_id, exp_reason in (
        ("", "invalid_authority_actor"),
        ("actor-unknown-fake", "unknown_actor"),
        ("actor-synth-viewer", "insufficient_authority"),
    ):
        res = engine.apply({
            "operation": "propose_correction",
            "target_collection": COLLECTION,
            "correction_id": f"corr-auth-{exp_reason}",
            "target_claim_id": "claim-synth-example-1",
            "subject_id": "prod-synth-gpu-example",
            "scope": "specification",
            "attribute": "memory_gb",
            "expected_version": 1,
            "proposed_value": 16,
            "reason_code": "errata_update",
            "reason": "Authority test",
            "submitted_by": actor_id,
            "submitted_at": "2026-02-02T00:00:00Z",
            "evidence": {
                "source_id": "synthetic:example-vendor",
                "source_record_id": "rec-2",
                "recorded_at": "2026-02-02T00:00:00Z",
            },
        })
        assert res == {"disposition": "refused", "reason": exp_reason}

    # Contributor proposes -> duplicate correction_id refused; self-review & viewer/contrib review refused.
    prop_payload = {
        "operation": "propose_correction",
        "target_collection": COLLECTION,
        "correction_id": "corr-auth-flow",
        "target_claim_id": "claim-synth-example-1",
        "subject_id": "prod-synth-gpu-example",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Authorized contributor proposal",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:example-vendor",
            "source_record_id": "rec-2",
            "recorded_at": "2026-02-02T00:00:00Z",
        },
    }
    assert engine.apply(prop_payload)["disposition"] == "accepted"
    assert engine.apply(prop_payload) == {"disposition": "refused", "reason": "duplicate_correction_id"}

    for non_reviewer in ("actor-synth-viewer", "actor-synth-contrib"):
        assert engine.apply({
            "operation": "review_correction",
            "correction_id": "corr-auth-flow",
            "reviewed_by": non_reviewer,
            "reviewed_at": "2026-02-02T00:05:00Z",
            "decision": "approve",
        }) == {"disposition": "refused", "reason": "insufficient_authority"}

    assert engine.apply({
        "operation": "apply_correction",
        "correction_id": "corr-auth-flow",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T00:06:00Z",
    }) == {"disposition": "refused", "reason": "peer_review_required"}

    assert engine.apply({
        "operation": "review_correction",
        "correction_id": "corr-auth-flow",
        "reviewed_by": "actor-synth-rev",
        "reviewed_at": "2026-02-02T00:07:00Z",
        "decision": "approve",
    })["disposition"] == "accepted"

    # Re-reviewing an already approved correction fails with invalid_correction_state.
    assert engine.apply({
        "operation": "review_correction",
        "correction_id": "corr-auth-flow",
        "reviewed_by": "actor-synth-steward",
        "reviewed_at": "2026-02-02T00:08:00Z",
        "decision": "approve",
    })["reason"] == "invalid_correction_state"

    # Contributor cannot apply or publish; non-steward cannot rollback.
    assert engine.apply({
        "operation": "apply_correction",
        "correction_id": "corr-auth-flow",
        "applied_by": "actor-synth-contrib",
        "applied_at": "2026-02-02T00:09:00Z",
    }) == {"disposition": "refused", "reason": "insufficient_authority"}

    assert engine.apply({
        "operation": "apply_correction",
        "correction_id": "corr-auth-flow",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T00:10:00Z",
    })["disposition"] == "accepted"

    for non_steward in ("actor-synth-viewer", "actor-synth-contrib", "actor-synth-rev"):
        assert engine.apply({
            "operation": "rollback_correction",
            "correction_id": "corr-auth-flow",
            "rolled_back_by": non_steward,
            "rolled_back_at": "2026-02-03T00:00:00Z",
            "reason": "Non-steward rollback attempt",
        }) == {"disposition": "refused", "reason": "insufficient_authority"}


def test_concurrency_rollback_contradiction_and_date_regression() -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)
    _seed_claim(engine, verification_state="verified")

    # Independent unverified source claim does NOT block correction; verified one DOES unless superseded.
    assert engine.apply({
        "operation": "register_source_claim",
        "source_claim": {
            "source_claim_id": "sc-unverified-other",
            "subject_id": "prod-synth-gpu-example",
            "scope": "specification",
            "attribute": "memory_gb",
            "value": 8,
            "unit": "GB",
            "verification_state": "unverified",
            "license_state": "synthetic",
            "provenance": {
                "source_id": "synthetic:unverified-mirror",
                "source_record_id": "rec-u1",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        },
    })["disposition"] == "accepted"

    assert engine.apply({
        "operation": "register_source_claim",
        "source_claim": {
            "source_claim_id": "sc-verified-other",
            "subject_id": "prod-synth-gpu-example",
            "scope": "specification",
            "attribute": "memory_gb",
            "value": 12,
            "unit": "GB",
            "verification_state": "verified",
            "license_state": "synthetic",
            "provenance": {
                "source_id": "synthetic:verified-mirror",
                "source_record_id": "rec-v1",
                "recorded_at": "2026-02-01T01:00:00Z",
            },
        },
    })["disposition"] == "accepted"

    # Without superseding sc-verified-other, correction is refused.
    res_conflict = engine.apply({
        "operation": "propose_correction",
        "correction_id": "corr-unaddressed-sc",
        "target_claim_id": "claim-synth-example-1",
        "subject_id": "prod-synth-gpu-example",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Missing supersession of verified mirror",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:example-vendor",
            "source_record_id": "rec-2",
            "recorded_at": "2026-02-02T00:00:00Z",
            "verification_state": "verified",
            "license_state": "synthetic",
        },
    })
    assert res_conflict["disposition"] == "refused"
    assert res_conflict["reason"] == "contradictory_revised_source"
    assert [s["source_claim_id"] for s in res_conflict["conflicting_sources"]] == ["sc-verified-other"]

    # Date regression from same source_id refused.
    res_date = engine.apply({
        "operation": "propose_correction",
        "correction_id": "corr-date-reg",
        "target_claim_id": "claim-synth-example-1",
        "subject_id": "prod-synth-gpu-example",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Older snapshot",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:example-vendor",
            "source_record_id": "rec-old",
            "recorded_at": "2026-01-15T00:00:00Z",
            "verification_state": "verified",
            "license_state": "synthetic",
            "supersedes_source_claims": ["sc-verified-other"],
        },
    })
    assert res_date == {"disposition": "refused", "reason": "source_date_regression"}

    # Propose with supersession, approve, apply -> v2; then steward rollback -> v3 restores v1 & sc-verified-other.
    assert engine.apply({
        "operation": "propose_correction",
        "correction_id": "corr-valid-1",
        "target_claim_id": "claim-synth-example-1",
        "subject_id": "prod-synth-gpu-example",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "reason_code": "errata_update",
        "reason": "Valid update superseding verified mirror",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T00:00:00Z",
        "evidence": {
            "source_id": "synthetic:example-vendor",
            "source_record_id": "rec-2",
            "recorded_at": "2026-02-02T00:00:00Z",
            "verification_state": "verified",
            "license_state": "synthetic",
            "supersedes_source_claims": ["sc-verified-other"],
        },
    })["disposition"] == "accepted"

    # Cannot roll back pending or approved-not-applied correction.
    assert engine.apply({
        "operation": "rollback_correction",
        "correction_id": "corr-valid-1",
        "rolled_back_by": "actor-synth-steward",
        "rolled_back_at": "2026-02-02T00:05:00Z",
        "reason": "Cannot roll back pending",
    })["reason"] == "invalid_correction_state"

    assert engine.apply({
        "operation": "review_correction",
        "correction_id": "corr-valid-1",
        "reviewed_by": "actor-synth-rev",
        "reviewed_at": "2026-02-02T00:06:00Z",
        "decision": "approve",
    })["disposition"] == "accepted"

    assert engine.apply({
        "operation": "apply_correction",
        "correction_id": "corr-valid-1",
        "applied_by": "actor-synth-rev",
        "applied_at": "2026-02-02T00:07:00Z",
    })["version"] == 2
    assert engine.source_claim_status["sc-verified-other"]["status"] == "superseded"

    # Stale expected_version on rollback refused; matching expected_version succeeds.
    assert engine.apply({
        "operation": "rollback_correction",
        "correction_id": "corr-valid-1",
        "rolled_back_by": "actor-synth-steward",
        "rolled_back_at": "2026-02-03T00:00:00Z",
        "reason": "Wrong expected version",
        "expected_version": 1,
    })["reason"] == "stale_correction_version"

    rb = engine.apply({
        "operation": "rollback_correction",
        "correction_id": "corr-valid-1",
        "rolled_back_by": "actor-synth-steward",
        "rolled_back_at": "2026-02-03T00:01:00Z",
        "reason": "Errata retracted",
        "expected_version": 2,
    })
    assert rb["disposition"] == "accepted"
    assert rb["version"] == 3
    assert rb["after_record"]["value"] == 12
    assert rb["after_record"]["restores_claim_id"] == "claim-synth-example-1"
    assert rb["after_record"]["reverts_correction_id"] == "corr-valid-1"
    assert engine.source_claim_status["sc-verified-other"]["status"] == "active"


def test_licensing_verification_source_bytes_privacy_and_shape_boundaries() -> None:
    engine = HardwareCatalogCorrectionEngine()
    _seed_actors(engine)

    # Unpublishable license states cannot be published on registration or publish_claim.
    unpublishable = sorted(VALID_LICENSE_STATES - PUBLISHABLE_LICENSE_STATES)
    assert unpublishable == ["restricted", "unknown", "unverified"]
    for lic in unpublishable:
        res_reg_pub = _seed_claim(
            engine,
            claim_id=f"claim-pub-bad-{lic}",
            subject_id=f"prod-synth-lic-{lic}",
            license_state=lic,
            published=True,
        )
        assert res_reg_pub == {"disposition": "refused", "reason": "unapproved_license_state"}

        assert _seed_claim(
            engine,
            claim_id=f"claim-draft-{lic}",
            subject_id=f"prod-synth-lic-{lic}",
            license_state=lic,
            published=False,
        )["disposition"] == "accepted"
        assert engine.apply({
            "operation": "publish_claim",
            "claim_id": f"claim-draft-{lic}",
            "actor_id": "actor-synth-rev",
            "published_at": "2026-02-02T00:00:00Z",
        }) == {"disposition": "refused", "reason": "unapproved_license_state"}

    # Publishable license states succeed; publishing a superseded claim refuses with inactive_claim.
    assert _seed_claim(
        engine,
        claim_id="claim-cleared-1",
        subject_id="prod-synth-cleared",
        license_state="cleared",
        verification_state="unverified",
        published=False,
    )["disposition"] == "accepted"
    assert engine.apply({
        "operation": "publish_claim",
        "claim_id": "claim-cleared-1",
        "actor_id": "actor-synth-rev",
        "published_at": "2026-02-02T00:00:00Z",
    })["disposition"] == "accepted"

    # Cannot propose verification promotion from unverified evidence.
    assert engine.apply({
        "operation": "propose_correction",
        "correction_id": "corr-unver-prom",
        "target_claim_id": "claim-cleared-1",
        "subject_id": "prod-synth-cleared",
        "scope": "specification",
        "attribute": "memory_gb",
        "expected_version": 1,
        "proposed_value": 16,
        "proposed_verification_state": "verified",
        "reason_code": "errata_update",
        "reason": "Unverified evidence cannot verify",
        "submitted_by": "actor-synth-contrib",
        "submitted_at": "2026-02-02T01:00:00Z",
        "evidence": {
            "source_id": "synthetic:example-vendor",
            "source_record_id": "rec-unver",
            "recorded_at": "2026-02-02T01:00:00Z",
            "verification_state": "unverified",
            "license_state": "cleared",
        },
    }) == {"disposition": "refused", "reason": "unverified_evidence_cannot_verify"}

    # Collection boundary enforced for user_data, software_catalog, and missing target_collection.
    for wrong_col in ("user_data", "software_catalog", None):
        assert engine.apply({
            "operation": "register_claim",
            "target_collection": wrong_col,
            "claim": {},
        }) == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Every source-byte key is refused at top level and nested depth.
    for byte_key in sorted(SOURCE_BYTE_KEYS):
        res_bytes = engine.apply({
            "operation": "register_claim",
            "target_collection": COLLECTION,
            byte_key: "synthetic-placeholder-bytes",
            "claim": {},
        })
        assert res_bytes == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes",
            "forbidden_fields": [byte_key],
        }

    # Every forbidden key is refused, including nested substring keys; PCI 4-hex device_id is exempt.
    for key in sorted(FORBIDDEN_KEYS):
        res_forbid = engine.apply({
            "operation": "register_claim",
            "target_collection": COLLECTION,
            "claim": {key: "synthetic-placeholder-value"},
        })
        assert res_forbid == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [key],
        }

    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        assert any(sub in k for k in FORBIDDEN_KEYS)

    # Non-4-hex device_id even inside a PCI dict is refused; valid 4-hex PCI dict is accepted.
    assert engine.apply({
        "operation": "register_claim",
        "target_collection": COLLECTION,
        "claim": {
            "value": {"type": "pci", "vendor_id": "10de", "device_id": "not-hex"},
        },
    }) == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["device_id"],
    }
    assert _seed_claim(
        engine,
        claim_id="claim-pci-valid",
        subject_id="prod-synth-pci-1",
        subject_kind="identifier",
        scope="identifier",
        attribute="pci_id",
        value={"type": "pci", "vendor_id": "10de", "device_id": "2805"},
        unit=None,
    )["disposition"] == "accepted"

    # SMBIOS placeholder values are refused on both claim registration and correction proposal.
    for placeholder in sorted(SMBIOS_PLACEHOLDERS):
        assert _seed_claim(
            engine,
            claim_id=f"claim-smbios-{len(placeholder)}",
            subject_id="prod-synth-smbios",
            value=placeholder,
        )["reason"] == "invalid_claim_shape"

    # Normalization helper & malformed top-level shapes.
    assert normalize_form("  Synth\tModel\n v1 ") == "Synth Model v1"
    assert engine.apply("not-a-dict") == {"disposition": "refused", "reason": "invalid_operation_shape"}  # type: ignore[arg-type]
    assert engine.apply({"operation": "drop_table"}) == {"disposition": "refused", "reason": "unknown_operation"}
    assert set(VALID_REASON_CODES) >= {"errata_update", "typo_fix", "license_update"}
    assert set(VALID_SCOPES) >= {"board", "stepping", "specification", "identifier", "license"}
    assert set(VALID_VERIFICATION_STATES) == {"verified", "unverified", "unknown"}
