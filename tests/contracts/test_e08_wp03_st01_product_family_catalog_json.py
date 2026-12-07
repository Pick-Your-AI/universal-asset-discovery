"""Offline contract tests for UAD-E08-WP03-T01-ST01 (#560).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/product-family-catalog.json`` against the
product family catalog module
(``schemas/hardware-catalog/product-family-catalog/product_family_catalog.py``)
and validates every positive, negative/refusal, and boundary invariant:

- All 18 documented ST01 cases (``PF-001-REGISTER-VALID-FAMILY`` through
  ``PF-018-INVALID-ALIAS-TYPE-REFUSED``) replay deterministically with exact
  expected dispositions, reasons, family IDs, as-of labels, links, aliases,
  revision states, and refusals.
- Manufacturer-scoped canonical identities: ``uuid5`` over ``manufacturer_id``
  plus normalized ``family_slug`` keeps family IDs stable across renames and
  never shares identity across manufacturers based on text.
- As-of effective name boundaries: renames require strictly advancing UTC
  timestamps and close the prior ``until`` boundary; ``family_as_of`` honors
  half-open ``[as_of, until)`` intervals.
- Marketing aliases, microarchitecture, and revision remain separate fields,
  and missing revisions stay ``unresolved`` rather than being invented.
- Explicit inter-family links (``rebrand``, ``acquisition``, ``spin_off``) link
  two distinct registered families while refusing self-links and unknown IDs.
- Collection boundary (``hardware_catalog`` only) and deep recursive refusal of
  tenant, serial, unit, device, installation, and raw observation keys.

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
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), "hardware-catalog schemas marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "product-family-catalog.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "product-family-catalog" / "product_family_catalog.py"
)
SCHEMA_PATH = ROOT / "schemas" / "hardware-catalog" / "product-family-catalog" / "schema.v1.json"
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "product-family-catalog"
    / "test_hardware_product_family_catalog.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "product-family-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP03-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP03-T01.md"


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


_PFC_MOD = _load_module("uad_e08_wp03_t01_product_family_catalog", MODULE_PATH)

CONTRACT_VERSION: str = _PFC_MOD.CONTRACT_VERSION
COLLECTION: str = _PFC_MOD.COLLECTION
FAMILY_NAMESPACE: uuid.UUID = _PFC_MOD.FAMILY_NAMESPACE
VALID_ALIAS_TYPES: set[str] = _PFC_MOD.VALID_ALIAS_TYPES
VALID_RELATIONSHIPS: set[str] = _PFC_MOD.VALID_RELATIONSHIPS
VALID_VERIFICATION_STATES: set[str] = _PFC_MOD.VALID_VERIFICATION_STATES
FORBIDDEN_KEYS: set[str] = _PFC_MOD.FORBIDDEN_KEYS
ProductFamilyCatalogStore = _PFC_MOD.ProductFamilyCatalogStore
find_forbidden_keys = _PFC_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "PF-001-REGISTER-VALID-FAMILY",
    "PF-002-SAME-SLUG-TWO-MANUFACTURERS-DISTINCT-IDS",
    "PF-003-RENAME-KEEPS-STABLE-ID",
    "PF-004-AS-OF-LOOKUP-ACROSS-RENAME",
    "PF-005-AS-OF-LOOKUP-AFTER-RENAME",
    "PF-006-MARKETING-ALIAS-SEPARATE",
    "PF-007-MICROARCHITECTURE-SEPARATE-FIELD",
    "PF-008-REBRAND-LINK-TWO-FAMILIES",
    "PF-009-REBRAND-SELF-REFUSED",
    "PF-010-TENANT-SERIAL-REFUSED",
    "PF-011-NESTED-UNIT-LEAK-REFUSED",
    "PF-012-WRONG-COLLECTION-REFUSED",
    "PF-013-MISSING-EVIDENCE-REFUSED",
    "PF-014-DUPLICATE-FAMILY-REFUSED",
    "PF-015-RENAME-UNKNOWN-FAMILY-REFUSED",
    "PF-016-RENAME-TIME-MUST-ADVANCE",
    "PF-017-ALIAS-FOR-UNKNOWN-FAMILY-REFUSED",
    "PF-018-INVALID-ALIAS-TYPE-REFUSED",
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


def _assert_matches_family_schema(record: dict[str, Any]) -> None:
    """Validate a family record envelope against schema.v1.json rules."""
    assert set(record.keys()) == set(SCHEMA_DATA["required"])
    assert record["contract_version"] == CONTRACT_VERSION
    assert record["collection"] == COLLECTION

    family = record["family"]
    family_schema = SCHEMA_DATA["properties"]["family"]
    assert set(family.keys()) == set(family_schema["required"])
    assert UUID_RE.fullmatch(family["family_id"])
    assert isinstance(family["manufacturer_id"], str) and family["manufacturer_id"]
    assert isinstance(family["family_slug"], str) and family["family_slug"]
    assert family["revision_status"] in {"verified", "unresolved"}
    assert family["microarchitecture"] is None or isinstance(family["microarchitecture"], str)
    assert family["revision_id"] is None or isinstance(family["revision_id"], str)

    assert isinstance(family["effective_names"], list) and len(family["effective_names"]) >= 1
    for entry in family["effective_names"]:
        assert set(entry.keys()) == {"name", "as_of", "until"}
        assert isinstance(entry["name"], str) and entry["name"]
        assert ISO_DT_RE.fullmatch(entry["as_of"])
        assert entry["until"] is None or ISO_DT_RE.fullmatch(entry["until"])

    for alias in family["aliases"]:
        assert set(alias.keys()) == {"alias", "alias_type", "source_id", "recorded_at"}
        assert isinstance(alias["alias"], str) and alias["alias"]
        assert alias["alias_type"] in VALID_ALIAS_TYPES
        assert isinstance(alias["source_id"], str) and alias["source_id"]
        assert ISO_DT_RE.fullmatch(alias["recorded_at"])

    for claim in family["spec_claims"]:
        assert set(claim.keys()) == {"field", "value", "verification_state"}
        assert isinstance(claim["field"], str) and claim["field"]
        assert claim["verification_state"] in VALID_VERIFICATION_STATES

    assert isinstance(family["evidence"], list) and len(family["evidence"]) >= 1
    for ev in family["evidence"]:
        assert set(ev.keys()) == {"source_id", "source_type", "recorded_at"}
        assert isinstance(ev["source_id"], str) and ev["source_id"]
        assert isinstance(ev["source_type"], str) and ev["source_type"]
        assert ISO_DT_RE.fullmatch(ev["recorded_at"])


def _replay_single_case(
    store: ProductFamilyCatalogStore,
    families_by_case: dict[str, str],
    case: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Apply one fixture case to store and return (result, assertion_errors)."""
    case_id = case["case_id"]
    payload = copy.deepcopy(case["input"])
    if "family_id_case" in payload:
        payload["family_id"] = families_by_case[payload.pop("family_id_case")]
    if "other_family_id_case" in payload:
        payload["other_family_id"] = families_by_case[payload.pop("other_family_id_case")]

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
        if not isinstance(record, dict) or not record.get("family", {}).get("family_id"):
            errors.append(f"{case_id}: expected non-empty family_id in record")
        else:
            families_by_case[case_id] = record["family"]["family_id"]

    if record is not None and "family" in record:
        _assert_matches_family_schema(record)

    if "same_family_id_as_case" in expected:
        expected_id = families_by_case[expected["same_family_id_as_case"]]
        actual_id = record["family"]["family_id"]
        if actual_id != expected_id:
            errors.append(f"{case_id}: family_id {actual_id!r} != {expected_id!r}")

    if "distinct_family_from_case" in expected:
        other_id = families_by_case[expected["distinct_family_from_case"]]
        actual_id = record["family"]["family_id"]
        if actual_id == other_id:
            errors.append(f"{case_id}: family_id {actual_id!r} unexpectedly matched {other_id!r}")

    if "effective_names_count" in expected:
        actual_count = len(record["family"]["effective_names"])
        if actual_count != expected["effective_names_count"]:
            errors.append(
                f"{case_id}: effective_names count {actual_count} != {expected['effective_names_count']}"
            )

    if "microarchitecture" in expected:
        actual_uarch = record["family"]["microarchitecture"]
        if actual_uarch != expected["microarchitecture"]:
            errors.append(
                f"{case_id}: microarchitecture {actual_uarch!r} != {expected['microarchitecture']!r}"
            )

    if "revision_status" in expected:
        actual_rev = record["family"]["revision_status"]
        if actual_rev != expected["revision_status"]:
            errors.append(
                f"{case_id}: revision_status {actual_rev!r} != {expected['revision_status']!r}"
            )

    if "spec_verification_states" in expected:
        actual_states = [claim["verification_state"] for claim in record["family"]["spec_claims"]]
        if actual_states != expected["spec_verification_states"]:
            errors.append(
                f"{case_id}: spec_verification_states {actual_states!r} "
                f"!= {expected['spec_verification_states']!r}"
            )

    if "effective_name" in expected:
        assert isinstance(record, dict)
        actual_name = (
            record["family"]["effective_names"][0]["name"]
            if "family" in record
            else record["effective_name"]
        )
        if actual_name != expected["effective_name"]:
            errors.append(
                f"{case_id}: effective_name {actual_name!r} != {expected['effective_name']!r}"
            )

    if "aliases_count" in expected:
        actual_aliases = len(record["family"]["aliases"])
        if actual_aliases != expected["aliases_count"]:
            errors.append(
                f"{case_id}: aliases_count {actual_aliases} != {expected['aliases_count']}"
            )

    if "alias_type" in expected:
        actual_alias_type = record["family"]["aliases"][0]["alias_type"]
        if actual_alias_type != expected["alias_type"]:
            errors.append(
                f"{case_id}: alias_type {actual_alias_type!r} != {expected['alias_type']!r}"
            )

    if "relationship" in expected:
        actual_rel = result.get("link", {}).get("relationship")
        if actual_rel != expected["relationship"]:
            errors.append(f"{case_id}: relationship {actual_rel!r} != {expected['relationship']!r}")

    return result, errors


def _run_full_fixture_replay() -> dict[str, Any]:
    """Replay all cases in product-family-catalog.json and retain digest and dispositions."""
    fixture_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    store = ProductFamilyCatalogStore()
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
    manufacturer_id: str = "mfr-synth-test",
    family_slug: str = "synth-family",
    effective_name: str = "Synth Family Series",
    registered_at: str = "2026-01-10T00:00:00Z",
    **extra: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": COLLECTION,
        "operation": "register_family",
        "manufacturer_id": manufacturer_id,
        "family_slug": family_slug,
        "effective_name": effective_name,
        "registered_at": registered_at,
        "evidence": [
            {
                "source_id": "synthetic:family-registry-example",
                "recorded_at": registered_at,
            }
        ],
    }
    payload.update(extra)
    return payload


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    assert FIXTURE_DATA["fixture_id"] == "uad.product-family-catalog.v1"
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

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
    assert set(family_props["aliases"]["items"]["properties"]["alias_type"]["enum"]) == VALID_ALIAS_TYPES
    assert set(family_props["spec_claims"]["items"]["properties"]["verification_state"]["enum"]) == (
        VALID_VERIFICATION_STATES
    )
    assert family_props["revision_status"]["enum"] == ["verified", "unresolved"]
    assert family_props["evidence"]["minItems"] == 1

    assert PROMPT_PATH.is_file()
    assert PARENT_PROMPT_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()

    assert "product-family-catalog.json" in PROMPT_PATH.read_text(encoding="utf-8")
    assert "product-family-catalog.json" in PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "product-family-catalog.json" in doc_text
    assert "18 cases" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        prefix = case_id.split("-", 2)[:2]
        short_id = "-".join(prefix)
        assert short_id in doc_text, f"{short_id} missing from {DOC_PATH}"


@pytest.mark.parametrize("case_index", range(len(EXPECTED_CASE_IDS)), ids=EXPECTED_CASE_IDS)
def test_fixture_case_replay_against_module(case_index: int) -> None:
    store = ProductFamilyCatalogStore()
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
    assert accepted_ids == list(EXPECTED_CASE_IDS[:8])
    assert refused_ids == list(EXPECTED_CASE_IDS[8:])

    store = first["store"]
    families_by_case = first["families_by_case"]
    pf1_id = families_by_case["PF-001-REGISTER-VALID-FAMILY"]
    pf2_id = families_by_case["PF-002-SAME-SLUG-TWO-MANUFACTURERS-DISTINCT-IDS"]
    assert pf1_id != pf2_id
    assert len(store.families) == 3  # PF-001, PF-002, PF-007
    assert len(store.links) == 1
    assert store.links[0] == {
        "family_id": pf1_id,
        "other_family_id": pf2_id,
        "relationship": "rebrand",
        "recorded_at": "2026-02-05T00:00:00Z",
    }

    pf1 = store.families[pf1_id]["family"]
    assert pf1["effective_names"] == [
        {
            "name": "Desktop 7000 Series",
            "as_of": "2026-01-10T00:00:00Z",
            "until": "2026-02-01T00:00:00Z",
        },
        {
            "name": "Desktop 7000 Pro Series",
            "as_of": "2026-02-01T00:00:00Z",
            "until": None,
        },
    ]
    assert pf1["aliases"] == [
        {
            "alias": "UltraSpeed 7K Marketing Name",
            "alias_type": "marketing",
            "source_id": "synthetic:marketing-site",
            "recorded_at": "2026-01-20T00:00:00Z",
        }
    ]
    assert pf1["revision_id"] is None
    assert pf1["revision_status"] == "unresolved"


def test_manufacturer_scoped_uuid5_slug_normalization_and_links() -> None:
    store = ProductFamilyCatalogStore()
    expected_uuid = str(uuid.uuid5(FAMILY_NAMESPACE, "mfr-synth-one\x1fdesktop-7000"))

    res_a = store.apply(
        _register_payload(
            manufacturer_id="mfr-synth-one",
            family_slug="  Desktop-7000  ",
            effective_name="Desktop 7000",
        )
    )
    assert res_a["disposition"] == "accepted"
    id_a = res_a["record"]["family"]["family_id"]
    assert id_a == expected_uuid
    assert res_a["record"]["family"]["family_slug"] == "desktop-7000"

    # Normalized slug collision under the same manufacturer is refused.
    dup = store.apply(
        _register_payload(
            manufacturer_id="mfr-synth-one",
            family_slug="desktop-7000",
            effective_name="Desktop 7000 Duplicate",
        )
    )
    assert dup == {"disposition": "refused", "reason": "duplicate_family"}

    # Identical slug under a second manufacturer produces a distinct identity.
    res_b = store.apply(
        _register_payload(
            manufacturer_id="mfr-synth-two",
            family_slug="desktop-7000",
            effective_name="Desktop 7000",
        )
    )
    res_c = store.apply(
        _register_payload(
            manufacturer_id="mfr-synth-three",
            family_slug="desktop-7000",
            effective_name="Desktop 7000",
        )
    )
    id_b = res_b["record"]["family"]["family_id"]
    id_c = res_c["record"]["family"]["family_id"]
    assert len({id_a, id_b, id_c}) == 3

    # All documented link relationships succeed between distinct families.
    for rel, other_id in (("rebrand", id_b), ("acquisition", id_c), ("spin_off", id_b)):
        linked = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "link_families",
                "family_id": id_a,
                "other_family_id": other_id,
                "relationship": rel,
                "recorded_at": "2026-02-10T00:00:00Z",
            }
        )
        assert linked["disposition"] == "accepted"
        assert linked["link"]["relationship"] == rel

    # Refusal paths for link_families.
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "link_families",
            "family_id": id_a,
            "other_family_id": id_a,
            "relationship": "rebrand",
            "recorded_at": "2026-02-10T00:00:00Z",
        }
    ) == {"disposition": "refused", "reason": "self_link_refused"}
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "link_families",
            "family_id": id_a,
            "other_family_id": id_b,
            "relationship": "merged_guess",
            "recorded_at": "2026-02-10T00:00:00Z",
        }
    ) == {"disposition": "refused", "reason": "invalid_relationship"}
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "link_families",
            "family_id": id_a,
            "other_family_id": id_b,
            "relationship": "rebrand",
            "recorded_at": "2026-02-10",
        }
    ) == {"disposition": "refused", "reason": "invalid_relationship"}
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "link_families",
            "family_id": id_a,
            "other_family_id": "00000000-0000-0000-0000-000000000099",
            "relationship": "rebrand",
            "recorded_at": "2026-02-10T00:00:00Z",
        }
    ) == {"disposition": "refused", "reason": "unknown_family"}


def test_rename_as_of_half_open_boundaries_and_aliases() -> None:
    store = ProductFamilyCatalogStore()
    reg = store.apply(
        _register_payload(
            manufacturer_id="mfr-synth-rename",
            family_slug="timeline-family",
            effective_name="Gen One",
            registered_at="2026-01-10T00:00:00Z",
        )
    )
    family_id = reg["record"]["family"]["family_id"]

    # Equal timestamp to registration must be refused.
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id,
            "new_effective_name": "Same Timestamp",
            "as_of": "2026-01-10T00:00:00Z",
        }
    ) == {"disposition": "refused", "reason": "rename_time_must_advance"}

    # Invalid rename shapes.
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id,
            "new_effective_name": "   ",
            "as_of": "2026-02-01T00:00:00Z",
        }
    ) == {"disposition": "refused", "reason": "invalid_family_shape"}
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id,
            "new_effective_name": "Gen Two",
            "as_of": "2026-02-01",
        }
    ) == {"disposition": "refused", "reason": "invalid_family_shape"}

    # Two advancing renames keep the same family_id.
    r1 = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id,
            "new_effective_name": "Gen Two",
            "as_of": "2026-02-01T00:00:00Z",
        }
    )
    r2 = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "rename_family",
            "family_id": family_id,
            "new_effective_name": "Gen Three",
            "as_of": "2026-03-01T00:00:00Z",
        }
    )
    assert r1["record"]["family"]["family_id"] == family_id
    assert r2["record"]["family"]["family_id"] == family_id

    # Half-open interval [as_of, until) lookups.
    for ts, expected_name in (
        ("2026-01-09T23:59:59Z", None),
        ("2026-01-10T00:00:00Z", "Gen One"),
        ("2026-01-31T23:59:59Z", "Gen One"),
        ("2026-02-01T00:00:00Z", "Gen Two"),
        ("2026-02-28T23:59:59Z", "Gen Two"),
        ("2026-03-01T00:00:00Z", "Gen Three"),
    ):
        lookup = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "family_as_of",
                "family_id": family_id,
                "at": ts,
            }
        )
        assert lookup["disposition"] == "accepted"
        assert lookup["record"]["effective_name"] == expected_name, ts

    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "family_as_of",
            "family_id": "00000000-0000-0000-0000-000000000000",
            "at": "2026-02-01T00:00:00Z",
        }
    ) == {"disposition": "refused", "reason": "unknown_family"}
    assert store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "family_as_of",
            "family_id": family_id,
            "at": "not-a-timestamp",
        }
    ) == {"disposition": "refused", "reason": "invalid_family_shape"}

    # All alias types succeed and never alter canonical effective_names.
    for alias_type in sorted(VALID_ALIAS_TYPES):
        alias_res = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "record_alias",
                "family_id": family_id,
                "alias": f"Synth Alias {alias_type}",
                "alias_type": alias_type,
                "source_id": "synthetic:alias-source",
                "recorded_at": "2026-03-05T00:00:00Z",
            }
        )
        assert alias_res["disposition"] == "accepted"
    assert len(store.families[family_id]["family"]["effective_names"]) == 3
    assert len(store.families[family_id]["family"]["aliases"]) == 3

    # Invalid alias shapes (empty alias, empty source_id, non-UTC timestamp).
    for bad_alias in (
        {"alias": "  ", "alias_type": "marketing", "source_id": "synthetic:s", "recorded_at": "2026-03-05T00:00:00Z"},
        {"alias": "Valid", "alias_type": "marketing", "source_id": " ", "recorded_at": "2026-03-05T00:00:00Z"},
        {"alias": "Valid", "alias_type": "oem", "source_id": "synthetic:s", "recorded_at": "2026-03-05"},
    ):
        res = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "record_alias",
                "family_id": family_id,
                **bad_alias,
            }
        )
        assert res == {"disposition": "refused", "reason": "invalid_alias_shape"}


def test_collection_boundary_forbidden_keys_and_validation_refusals() -> None:
    store = ProductFamilyCatalogStore()

    # Non-hardware_catalog collections are refused regardless of operation.
    for target in ("user_data", "software_catalog", None):
        res = store.apply(_register_payload(target_collection=target))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Forbidden keys (both explicit set and substring matches) refused at any depth.
    for key, val in (
        ("serial_number", "SYNTHETIC-SN-001"),
        ("unit_serial", "SYNTHETIC-UNIT-001"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("raw_payload", {"placeholder": True}),
        ("custom_serial_ref", "synthetic-ref"),
        ("install_path", "/opt/synthetic"),
    ):
        nested_ev = _register_payload(
            family_slug=f"nested-{key}",
            evidence=[
                {
                    "source_id": "synthetic:family-registry-example",
                    "recorded_at": "2026-01-10T00:00:00Z",
                    "nested": [{key: val}],
                }
            ],
        )
        res = store.apply(nested_ev)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_unit_or_tenant_identifier"
        assert res["forbidden_fields"] == [key]

    # None-valued forbidden key is ignored by find_forbidden_keys.
    assert find_forbidden_keys({"serial_number": None, "evidence": [{"installed_at": None}]}) == []

    # Evidence validation errors.
    assert store.apply(_register_payload(evidence="not-a-list")) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    assert store.apply(_register_payload(evidence=[{"source_id": " ", "recorded_at": "2026-01-10T00:00:00Z"}])) == {
        "disposition": "refused",
        "reason": "invalid_evidence_shape",
    }
    assert store.apply(_register_payload(evidence=[{"source_id": "synthetic:s", "recorded_at": "2026-01-10"}])) == {
        "disposition": "refused",
        "reason": "invalid_evidence_shape",
    }

    # Family shape validation errors (missing fields, bad registered_at, bad uarch, bad spec_claims).
    for bad_fields in (
        {"manufacturer_id": ""},
        {"family_slug": "   "},
        {"effective_name": ""},
        {
            "registered_at": "2026-01-10",
            "evidence": [{"source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}],
        },
        {"microarchitecture": 123},
        {"spec_claims": "not-a-list"},
        {"spec_claims": [{"field": "", "value": 1, "verification_state": "unverified"}]},
        {"spec_claims": [{"field": "tdp_w", "value": 65, "verification_state": "guessed"}]},
    ):
        res = store.apply(_register_payload(**bad_fields))
        assert res == {"disposition": "refused", "reason": "invalid_family_shape"}, bad_fields

    # Default verification state on spec_claims is explicit "unverified".
    claimed = store.apply(
        _register_payload(
            family_slug="default-claim-state",
            spec_claims=[{"field": "tdp_w", "value": 95}],
        )
    )
    assert claimed["disposition"] == "accepted"
    assert claimed["record"]["family"]["spec_claims"] == [
        {"field": "tdp_w", "value": 95, "verification_state": "unverified"}
    ]

    # Unknown operation is refused.
    assert store.apply(_register_payload(operation="unknown_op")) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }


def test_offline_stdlib_and_secret_hygiene() -> None:
    _assert_no_forbidden_imports(Path(__file__))
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(PARENT_TEST_PATH)

    for path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, DOC_PATH, PROMPT_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret pattern {pattern.pattern} in {path}"
