"""Offline contract tests for UAD-E10-WP03-T01-ST01 (#691).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/product-families.json`` against the
product families contract module
(``schemas/software-catalog/product-families/product_families.py``) and
validates every positive, negative/refusal, and edge-case invariant:

- All 31 documented ST01 cases (``PFAM-001-REGISTER-SUITE-FAMILY`` through
  ``PFAM-031-UNKNOWN-OPERATION-REFUSED``) replay deterministically with exact
  expected dispositions, reasons, stable family IDs, name histories, current vs
  historical membership lists, and refusals.
- Legacy top-level fixture keys (``contract_version``, ``family``, ``rename``,
  ``members``) remain intact for parent tests in ``test_product_families.py``.
- Identity stability: ``family_id`` is ``uuid5`` over ``(publisher_id,
  normalized family_slug)`` — never the display name — so an evidenced rename
  preserves ``family_id`` and appends to ``name_history``.
- Membership isolation: ``add_member`` / ``remove_member`` are versioned and
  append-only, never mutate ``product_id``, keep ``submitted`` / ``observed`` /
  ``inferred`` claim origins distinct, and distinguish ``current_members`` from
  ``historical_members`` across product moves and re-additions.
- Collection boundary (``software_catalog`` only) and deep recursive refusal of
  tenant, device, installation, serial, and raw payload keys.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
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
assert (ROOT / "schemas" / "software-catalog").is_dir(), "software-catalog schemas marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "product-families.json"
MODULE_DIR = ROOT / "schemas" / "software-catalog" / "product-families"
MODULE_PATH = MODULE_DIR / "product_families.py"
SCHEMA_PATH = MODULE_DIR / "product-families.schema.json"
PARENT_TEST_PATH = MODULE_DIR / "test_product_families.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "product-families.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP03-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP03-T01.md"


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


_PF_MOD = _load_module("uad_e10_wp03_t01_product_families", MODULE_PATH)

CONTRACT_VERSION: str = _PF_MOD.CONTRACT_VERSION
COLLECTION: str = _PF_MOD.COLLECTION
FAMILY_NAMESPACE: uuid.UUID = _PF_MOD.FAMILY_NAMESPACE
VALID_CLAIM_ORIGINS: set[str] = _PF_MOD.VALID_CLAIM_ORIGINS
FORBIDDEN_KEYS: set[str] = _PF_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _PF_MOD.FORBIDDEN_KEY_SUBSTRINGS
SoftwareProductFamiliesStore = _PF_MOD.SoftwareProductFamiliesStore
find_forbidden_keys = _PF_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "PFAM-001-REGISTER-SUITE-FAMILY",
    "PFAM-002-SAME-SLUG-SECOND-PUBLISHER-DISTINCT",
    "PFAM-003-ADD-MEMBER-WORD-OBSERVED",
    "PFAM-004-ADD-MEMBER-EXCEL-OBSERVED",
    "PFAM-005-ADD-MEMBER-POWERPOINT-INFERRED",
    "PFAM-006-RENAME-SUITE-KEEPS-STABLE-ID",
    "PFAM-007-REMOVE-MOVED-PRODUCT-EXCEL",
    "PFAM-008-ADD-MOVED-PRODUCT-TO-SECOND-FAMILY",
    "PFAM-009-CURRENT-MEMBERS-AFTER-MOVE",
    "PFAM-010-HISTORICAL-MEMBERS-RETAINS-MOVED-PRODUCT",
    "PFAM-011-SECOND-FAMILY-CURRENT-MEMBERS",
    "PFAM-012-READD-PREVIOUSLY-REMOVED-PRODUCT",
    "PFAM-013-CURRENT-MEMBERS-AFTER-READD",
    "PFAM-014-DUPLICATE-FAMILY-REFUSED",
    "PFAM-015-RENAME-MISSING-EVIDENCE-REFUSED",
    "PFAM-016-RENAME-UNKNOWN-FAMILY-REFUSED",
    "PFAM-017-REGISTER-MISSING-EVIDENCE-REFUSED",
    "PFAM-018-REGISTER-INVALID-EVIDENCE-SHAPE-REFUSED",
    "PFAM-019-REGISTER-INVALID-FAMILY-SHAPE-REFUSED",
    "PFAM-020-REGISTER-INVALID-CLAIM-ORIGIN-REFUSED",
    "PFAM-021-DUPLICATE-ACTIVE-MEMBER-REFUSED",
    "PFAM-022-ADD-MEMBER-UNKNOWN-FAMILY-REFUSED",
    "PFAM-023-ADD-MEMBER-INVALID-SHAPE-REFUSED",
    "PFAM-024-ADD-MEMBER-INVALID-CLAIM-ORIGIN-REFUSED",
    "PFAM-025-REMOVE-UNKNOWN-MEMBER-REFUSED",
    "PFAM-026-REMOVE-INVALID-TIMESTAMP-REFUSED",
    "PFAM-027-WRONG-COLLECTION-USER-DATA-REFUSED",
    "PFAM-028-TOP-LEVEL-DEVICE-KEY-REFUSED",
    "PFAM-029-NESTED-INSTALLATION-TENANT-REFUSED",
    "PFAM-030-UNKNOWN-FAMILY-MEMBER-QUERY-REFUSED",
    "PFAM-031-UNKNOWN-OPERATION-REFUSED",
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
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

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
SCHEMA_DATA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: "
        f"{sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _assert_matches_registered_family_schema(record: dict[str, Any]) -> None:
    """Validate an initial registered family record against product-families.schema.json."""
    envelope = {
        "contract_version": CONTRACT_VERSION,
        "collection": COLLECTION,
        "family": record,
    }
    assert set(envelope.keys()) == set(SCHEMA_DATA["required"])
    assert envelope["contract_version"] == SCHEMA_DATA["properties"]["contract_version"]["const"]
    assert envelope["collection"] == SCHEMA_DATA["properties"]["collection"]["const"]

    family_schema = SCHEMA_DATA["properties"]["family"]
    assert set(record.keys()) == set(family_schema["required"])
    assert UUID_RE.fullmatch(record["family_id"])
    assert isinstance(record["family_slug"], str) and record["family_slug"]
    assert isinstance(record["name"], str) and record["name"]
    assert isinstance(record["publisher_id"], str) and record["publisher_id"]
    assert record["claim_origin"] in VALID_CLAIM_ORIGINS

    assert isinstance(record["evidence"], list) and len(record["evidence"]) >= 1
    ev_required = set(family_schema["properties"]["evidence"]["items"]["required"])
    for ev in record["evidence"]:
        assert set(ev.keys()) == ev_required
        assert isinstance(ev["source_id"], str) and ev["source_id"]
        assert isinstance(ev["source_type"], str) and ev["source_type"]
        assert ISO_DT_RE.fullmatch(ev["recorded_at"])

    assert isinstance(record["name_history"], list) and len(record["name_history"]) >= 1
    nh_required = set(family_schema["properties"]["name_history"]["items"]["required"])
    for entry in record["name_history"]:
        assert set(entry.keys()) == nh_required
        assert isinstance(entry["name"], str) and entry["name"]
        assert ISO_DT_RE.fullmatch(entry["at"])


def _replay_single_case(
    store: SoftwareProductFamiliesStore,
    families_by_case: dict[str, str],
    case: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Apply one fixture case to store and return (result, assertion_errors)."""
    case_id = case["case_id"]
    payload = copy.deepcopy(case["input"])
    if "family_id_case" in payload:
        payload["family_id"] = families_by_case[payload.pop("family_id_case")]

    original_product_id = payload.get("product_id")
    result = store.apply(payload)
    expected = case["expected"]
    errors: list[str] = []

    if result.get("disposition") != expected["disposition"]:
        errors.append(
            f"{case_id}: disposition {result.get('disposition')!r} != {expected['disposition']!r}"
        )
    if result.get("reason") != expected["reason"]:
        errors.append(f"{case_id}: reason {result.get('reason')!r} != {expected['reason']!r}")

    if expected["disposition"] == "refused":
        if "forbidden_fields" in expected:
            if result.get("forbidden_fields") != expected["forbidden_fields"]:
                errors.append(
                    f"{case_id}: forbidden_fields {result.get('forbidden_fields')!r} "
                    f"!= {expected['forbidden_fields']!r}"
                )
        return result, errors

    record = result.get("record")
    if expected.get("family_id_present"):
        if not isinstance(record, dict) or not record.get("family_id"):
            errors.append(f"{case_id}: expected non-empty family_id in record")
        else:
            families_by_case[case_id] = record["family_id"]
            _assert_matches_registered_family_schema(record)

    if "family_slug" in expected:
        actual_slug = record["family_slug"]
        if actual_slug != expected["family_slug"]:
            errors.append(f"{case_id}: family_slug {actual_slug!r} != {expected['family_slug']!r}")

    if "claim_origin" in expected:
        actual_origin = record["claim_origin"]
        if actual_origin != expected["claim_origin"]:
            errors.append(
                f"{case_id}: claim_origin {actual_origin!r} != {expected['claim_origin']!r}"
            )

    if "distinct_family_from_case" in expected:
        other_id = families_by_case[expected["distinct_family_from_case"]]
        actual_id = record["family_id"]
        if actual_id == other_id:
            errors.append(f"{case_id}: family_id {actual_id!r} unexpectedly matched {other_id!r}")

    if "same_family_id_as_case" in expected:
        expected_id = families_by_case[expected["same_family_id_as_case"]]
        actual_id = result.get("family_id")
        if actual_id != expected_id:
            errors.append(f"{case_id}: family_id {actual_id!r} != {expected_id!r}")

    if "name" in expected:
        actual_name = result.get("name")
        if actual_name != expected["name"]:
            errors.append(f"{case_id}: name {actual_name!r} != {expected['name']!r}")

    if "name_history_names" in expected:
        target_family_id = (
            record["family_id"] if isinstance(record, dict) else result.get("family_id")
        )
        actual_names = [
            entry["name"] for entry in store.families[target_family_id]["name_history"]
        ]
        if actual_names != expected["name_history_names"]:
            errors.append(
                f"{case_id}: name_history {actual_names!r} != {expected['name_history_names']!r}"
            )

    if "product_id_unchanged" in expected:
        expected_pid = expected["product_id_unchanged"]
        if payload.get("product_id") != expected_pid or original_product_id != expected_pid:
            errors.append(
                f"{case_id}: product_id mutated from {expected_pid!r} to {payload.get('product_id')!r}"
            )

    if "members" in expected:
        actual_members = result.get("members")
        if actual_members != expected["members"]:
            errors.append(f"{case_id}: members {actual_members!r} != {expected['members']!r}")

    return result, errors


def _run_full_fixture_replay() -> dict[str, Any]:
    """Replay all cases in product-families.json and retain digest and dispositions."""
    fixture_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    store = SoftwareProductFamiliesStore()
    families_by_case: dict[str, str] = {}
    case_results: list[dict[str, Any]] = []
    unexpected_outputs: list[str] = []

    for case in CASES:
        result, errors = _replay_single_case(store, families_by_case, case)
        unexpected_outputs.extend(errors)
        case_results.append(
            {
                "case_id": case["case_id"],
                "disposition": result["disposition"],
                "reason": result["reason"],
                "passed": not errors,
            }
        )

    return {
        "fixture_path": str(FIXTURE_PATH.relative_to(ROOT)),
        "fixture_sha256": fixture_digest,
        "case_results": case_results,
        "unexpected_outputs": unexpected_outputs,
        "store": store,
        "families_by_case": families_by_case,
    }


def _register_payload(
    *,
    publisher_id: str = "pub-synthetic-test",
    family_slug: str = "synthetic-suite",
    name: str = "Synthetic Suite",
    claim_origin: str = "submitted",
    registered_at: str = "2026-01-01T00:00:00Z",
    **extra: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": COLLECTION,
        "operation": "register_family",
        "publisher_id": publisher_id,
        "family_slug": family_slug,
        "name": name,
        "claim_origin": claim_origin,
        "registered_at": registered_at,
        "evidence": [
            {
                "source_id": "synthetic-example-catalog",
                "source_type": "catalog_entry",
                "recorded_at": registered_at,
            }
        ],
    }
    payload.update(extra)
    return payload


def test_offline_imports_secret_scan_and_no_unwanted_init_files() -> None:
    _assert_no_forbidden_imports(Path(__file__))
    _assert_no_forbidden_imports(MODULE_PATH)

    for scanned_path in (FIXTURE_PATH, Path(__file__)):
        text = scanned_path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern} in {scanned_path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (MODULE_DIR / "__init__.py").exists()


def test_fixture_metadata_legacy_compatibility_and_doc_alignment() -> None:
    assert FIXTURE_DATA["fixture_id"] == "uad.product-families.v1"
    assert FIXTURE_DATA["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["collection"] == COLLECTION == "software_catalog"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

    # Preserve legacy keys consumed by schemas/software-catalog/product-families/test_product_families.py
    assert FIXTURE_DATA["family"]["publisher_id"] == "pub-microsoft"
    assert FIXTURE_DATA["family"]["family_slug"] == "office-suite"
    assert FIXTURE_DATA["family"]["name"] == "Microsoft Office Suite"
    assert FIXTURE_DATA["rename"]["new_name"] == "Microsoft 365"
    assert FIXTURE_DATA["members"] == ["word", "excel", "powerpoint"]

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["input"], dict) and case["input"]
        assert isinstance(case["expected"], dict)
        assert case["expected"]["disposition"] in {"accepted", "refused"}
        assert isinstance(case["expected"]["reason"], str) and case["expected"]["reason"]

    assert SCHEMA_DATA["properties"]["collection"]["const"] == COLLECTION
    assert SCHEMA_DATA["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    family_props = SCHEMA_DATA["properties"]["family"]["properties"]
    assert set(family_props["claim_origin"]["enum"]) == VALID_CLAIM_ORIGINS

    for required_file in (PROMPT_PATH, PARENT_PROMPT_PATH, DOC_PATH, PARENT_TEST_PATH):
        assert required_file.is_file(), f"missing {required_file}"

    assert "product-families.json" in PROMPT_PATH.read_text(encoding="utf-8")
    assert "product-families.json" in PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    assert "product-families.json" in DOC_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize("case_index", range(len(EXPECTED_CASE_IDS)), ids=EXPECTED_CASE_IDS)
def test_fixture_case_replay_against_module(case_index: int) -> None:
    store = SoftwareProductFamiliesStore()
    families_by_case: dict[str, str] = {}
    for idx in range(case_index + 1):
        _, errors = _replay_single_case(store, families_by_case, CASES[idx])
        assert errors == [], f"case {CASES[idx]['case_id']} failed: {errors}"


def test_full_fixture_replay_determinism_digest_and_final_state() -> None:
    first = _run_full_fixture_replay()
    second = _run_full_fixture_replay()

    assert first["fixture_sha256"] == second["fixture_sha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", first["fixture_sha256"])
    assert first["unexpected_outputs"] == []
    assert second["unexpected_outputs"] == []
    assert first["case_results"] == second["case_results"]

    by_id = {row["case_id"]: row for row in first["case_results"]}
    assert tuple(by_id.keys()) == EXPECTED_CASE_IDS
    assert all(row["passed"] for row in by_id.values())

    accepted_ids = [cid for cid, row in by_id.items() if row["disposition"] == "accepted"]
    refused_ids = [cid for cid, row in by_id.items() if row["disposition"] == "refused"]
    assert accepted_ids == list(EXPECTED_CASE_IDS[:13])
    assert refused_ids == list(EXPECTED_CASE_IDS[13:])

    store = first["store"]
    families_by_case = first["families_by_case"]
    primary_id = families_by_case["PFAM-001-REGISTER-SUITE-FAMILY"]
    secondary_id = families_by_case["PFAM-002-SAME-SLUG-SECOND-PUBLISHER-DISTINCT"]
    assert primary_id != secondary_id
    assert len(store.families) == 2

    primary_record = store.families[primary_id]
    assert primary_record["name"] == "Microsoft 365"
    assert primary_record["name_history"] == [
        {"name": "Microsoft Office Suite", "at": "2026-01-01T00:00:00Z"},
        {
            "name": "Microsoft 365",
            "at": "2026-02-01T00:00:00Z",
            "evidence": {"source_id": "catalog-entry", "recorded_at": "2026-02-01T00:00:00Z"},
        },
    ]

    # Append-only membership history keeps every ever-added entry, even across remove + re-add.
    assert store.current_members(primary_id) == ["excel", "powerpoint", "word"]
    assert store.historical_members(primary_id) == ["excel", "excel", "powerpoint", "word"]
    assert store.current_members(secondary_id) == ["excel"]
    assert store.historical_members(secondary_id) == ["excel"]

    origins = {m["product_id"]: m["claim_origin"] for m in store.memberships if m["family_id"] == primary_id}
    assert origins == {"word": "observed", "excel": "observed", "powerpoint": "inferred"}


def test_identity_uuid5_slug_normalization_and_claim_origins() -> None:
    store = SoftwareProductFamiliesStore()
    expected_uuid = str(uuid.uuid5(FAMILY_NAMESPACE, "pub-synthetic-one\x1foffice-suite"))

    res_a = store.apply(
        _register_payload(
            publisher_id="pub-synthetic-one",
            family_slug="  Office-Suite  ",
            name="Synthetic Office One",
            claim_origin="submitted",
        )
    )
    assert res_a["disposition"] == "accepted"
    family_id_a = res_a["record"]["family_id"]
    assert family_id_a == expected_uuid
    assert res_a["record"]["family_slug"] == "office-suite"

    # Renaming never changes family_id and preserves uuid5 derivation from slug, not name.
    renamed = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id_a,
            "new_name": "Completely Different Suite Name",
            "at": "2026-02-10T00:00:00Z",
            "evidence": {"source_id": "synthetic-catalog", "recorded_at": "2026-02-10T00:00:00Z"},
        }
    )
    assert renamed == {
        "disposition": "accepted",
        "reason": "ok",
        "family_id": family_id_a,
        "name": "Completely Different Suite Name",
    }

    # Same slug under a different publisher produces a distinct family_id.
    res_b = store.apply(
        _register_payload(
            publisher_id="pub-synthetic-two",
            family_slug="office-suite",
            name="Synthetic Office One",
            claim_origin="inferred",
        )
    )
    assert res_b["disposition"] == "accepted"
    assert res_b["record"]["family_id"] != family_id_a
    assert res_b["record"]["claim_origin"] == "inferred"

    # All three claim_origin values remain distinct on memberships.
    for idx, origin in enumerate(sorted(VALID_CLAIM_ORIGINS), start=1):
        add_res = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "add_member",
                "family_id": family_id_a,
                "product_id": f"prod-synthetic-{idx}",
                "claim_origin": origin,
                "at": "2026-02-11T00:00:00Z",
            }
        )
        assert add_res == {"disposition": "accepted", "reason": "ok"}

    stored_origins = [m["claim_origin"] for m in store.memberships]
    assert stored_origins == sorted(VALID_CLAIM_ORIGINS)


def test_boundary_refusals_deep_forbidden_keys_and_validation_edges() -> None:
    store = SoftwareProductFamiliesStore()
    reg = store.apply(_register_payload())
    family_id = reg["record"]["family_id"]

    # Non-software_catalog collections are refused regardless of operation.
    for target in ("user_data", "hardware_catalog", None):
        assert store.apply(_register_payload(target_collection=target)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    # Forbidden keys (explicit set and substring tokens) are refused at any nesting depth.
    for key, val in (
        ("serial_number", "SYNTHETIC-SN-TEST-01"),
        ("unit_serial", "SYNTHETIC-UNIT-TEST-01"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "tenant-synthetic-placeholder"),
        ("user_id", "user-synthetic-placeholder"),
        ("installation_id", "install-synthetic-placeholder"),
        ("raw_payload", {"placeholder": True}),
        ("custom_serial_ref", "synthetic-ref"),
        ("install_path", "/opt/synthetic-example"),
    ):
        nested = _register_payload(
            family_slug=f"nested-{key}",
            evidence=[
                {
                    "source_id": "synthetic-example-catalog",
                    "recorded_at": "2026-01-01T00:00:00Z",
                    "nested": [{key: val}],
                }
            ],
        )
        res = store.apply(nested)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_installation_or_tenant_data"
        assert res["forbidden_fields"] == [key]

    # None-valued forbidden keys are ignored by find_forbidden_keys.
    assert find_forbidden_keys({"serial_number": None, "evidence": [{"installed_at": None}]}) == []

    # Invalid family shapes on register_family.
    for idx, bad in enumerate((
        {"publisher_id": ""},
        {"family_slug": "   "},
        {"name": ""},
        {"family_slug": "bad-registered-at-suite", "registered_at": "2026-01-01"},
    )):
        assert store.apply(_register_payload(**bad)) == {
            "disposition": "refused",
            "reason": "invalid_family_shape",
        }, f"bad index {idx}: {bad}"

    # Invalid evidence shape on register_family.
    for idx, bad_ev in enumerate((
        [{"source_id": " ", "recorded_at": "2026-01-01T00:00:00Z"}],
        ["not-a-dict"],
    )):
        assert store.apply(_register_payload(family_slug=f"bad-ev-suite-{idx}", evidence=bad_ev)) == {
            "disposition": "refused",
            "reason": "invalid_evidence_shape",
        }

    # Invalid rename_family shapes and missing evidence variants.
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id,
            "new_name": "   ",
            "at": "2026-02-01T00:00:00Z",
            "evidence": {"source_id": "synthetic-example", "recorded_at": "2026-02-01T00:00:00Z"},
        }
    ) == {"disposition": "refused", "reason": "invalid_family_shape"}
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id,
            "new_name": "Renamed Suite",
            "at": "2026-02-01",
            "evidence": {"source_id": "synthetic-example", "recorded_at": "2026-02-01T00:00:00Z"},
        }
    ) == {"disposition": "refused", "reason": "invalid_family_shape"}
    for bad_rename_ev in (
        {"source_id": "   ", "recorded_at": "2026-02-01T00:00:00Z"},
        {"source_id": "synthetic-example", "recorded_at": "2026-02-01"},
    ):
        assert store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "rename_family",
                "family_id": family_id,
                "new_name": "Renamed Suite",
                "at": "2026-02-01T00:00:00Z",
                "evidence": bad_rename_ev,
            }
        ) == {"disposition": "refused", "reason": "missing_evidence"}

    # Invalid add_member timestamp and unknown_family on historical_members.
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "add_member",
            "family_id": family_id,
            "product_id": "prod-synthetic",
            "claim_origin": "observed",
            "at": "2026-02-01",
        }
    ) == {"disposition": "refused", "reason": "invalid_membership_shape"}
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "historical_members",
            "family_id": "00000000-0000-4000-8000-000000000099",
        }
    ) == {"disposition": "refused", "reason": "unknown_family"}
