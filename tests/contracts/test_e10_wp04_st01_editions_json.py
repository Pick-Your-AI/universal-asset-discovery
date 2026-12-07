"""Offline contract tests for UAD-E10-WP04-T01-ST01 (#692).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/editions.json`` against
``schemas/software-catalog/editions/software_editions.py`` and verifies positive,
negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest
- All 6 documented ST01/T01 cases (``free_and_commercial_same_version``,
  ``portable_package``, ``renamed_edition``, ``unknown_edition_remains_unknown``,
  ``separate_qualifiers``, ``claim_origins_and_refusals``) replayed against
  ``SoftwareEditionsStore`` and validated against ``software-editions.schema.json``
  with exact expected outcomes, qualifier tuples, fields, and refusal reasons
- Zero state mutation on refused operations and non-mutating return copies
- Distinct qualifiers (``ui_edition``, ``package_flavor``, ``license_rights``)
  never merged or coerced; ``unknown`` stays ``unknown`` with explicit status
  and never consolidates automatically
- Stable uuid5 edition identity across renames with full name history and
  former-name resolution
- Strict ``software_catalog`` collection boundary and recursive refusal of
  installation, device, tenant, and serial keys

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime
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
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "editions.json"
MODULE_PATH = ROOT / "schemas" / "software-catalog" / "editions" / "software_editions.py"
PRODUCT_MODULE_PATH = (
    ROOT / "schemas" / "software-catalog" / "software-product-catalog" / "software_product_catalog.py"
)
SCHEMA_PATH = ROOT / "schemas" / "software-catalog" / "editions" / "software-editions.schema.json"
PARENT_TEST_PATH = ROOT / "schemas" / "software-catalog" / "editions" / "test_software_editions.py"
README_PATH = ROOT / "schemas" / "software-catalog" / "editions" / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "editions.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP04-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP04-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "free_and_commercial_same_version",
    "portable_package",
    "renamed_edition",
    "unknown_edition_remains_unknown",
    "separate_qualifiers",
    "claim_origins_and_refusals",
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

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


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


_SE_MOD = _load_module("uad_e10_wp04_st01_software_editions", MODULE_PATH)

AXES: tuple[str, ...] = _SE_MOD.AXES
CLAIM_ORIGINS: tuple[str, ...] = _SE_MOD.CLAIM_ORIGINS
COLLECTION: str = _SE_MOD.COLLECTION
CONTRACT_VERSION: str = _SE_MOD.CONTRACT_VERSION
EDITION_NAMESPACE: uuid.UUID = _SE_MOD.EDITION_NAMESPACE
EVIDENCE_ORIGINS: tuple[str, ...] = _SE_MOD.EVIDENCE_ORIGINS
LICENSE_RIGHTS: tuple[str, ...] = _SE_MOD.LICENSE_RIGHTS
PACKAGE_FLAVORS: tuple[str, ...] = _SE_MOD.PACKAGE_FLAVORS
PUBLISHER_SOURCE_TYPES: tuple[str, ...] = _SE_MOD.PUBLISHER_SOURCE_TYPES
VARIANT_NAMESPACE: uuid.UUID = _SE_MOD.VARIANT_NAMESPACE
SoftwareEditionsStore = _SE_MOD.SoftwareEditionsStore
find_forbidden_keys = _SE_MOD.find_forbidden_keys
product_catalog = _SE_MOD.product_catalog

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _sub(value: Any, refs: dict[str, str]) -> Any:
    if isinstance(value, str) and value.startswith("$"):
        return refs.get(value[1:], value)
    if isinstance(value, dict):
        return {k: _sub(v, refs) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub(v, refs) for v in value]
    return value


def _saved_id(result: dict[str, Any]) -> str | None:
    record = result.get("record") or {}
    if "product" in record:
        return record["product"]["product_id"]
    if "edition" in record:
        return record["edition"]["edition_id"]
    return (result.get("variant") or {}).get("variant_id")


def _conforms(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate value against software-editions.schema.json (stdlib-only)."""
    if "$ref" in schema:
        schema = SCHEMA["$defs"][schema["$ref"].rsplit("/", 1)[-1]]

    types = schema.get("type")
    if types is not None:
        py_types = {
            "object": dict,
            "array": list,
            "string": str,
            "boolean": bool,
            "null": type(None),
        }
        allowed = types if isinstance(types, list) else [types]
        matched = False
        for t in allowed:
            if t == "string" and isinstance(value, str):
                matched = True
            elif t != "boolean" and isinstance(value, bool):
                continue
            elif isinstance(value, py_types[t]):
                matched = True
        if not matched:
            return [f"{path}: expected type {allowed}, got {type(value).__name__}"]

    errors: list[str] = []
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum {schema['enum']}")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: {value!r} != const {schema['const']!r}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: len({value!r}) < {schema['minLength']}")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            errors.append(f"{path}: {value!r} fails pattern {schema['pattern']}")
        fmt = schema.get("format")
        if fmt == "uuid":
            try:
                parsed = uuid.UUID(value)
                if str(parsed) != value.lower():
                    errors.append(f"{path}: {value!r} not canonical uuid")
            except ValueError:
                errors.append(f"{path}: {value!r} invalid uuid")
        elif fmt == "date-time":
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                errors.append(f"{path}: {value!r} invalid date-time")

    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}.{req}: missing")
        if schema.get("additionalProperties") is False:
            allowed_keys = set(schema.get("properties", {}))
            for k in value:
                if k not in allowed_keys:
                    errors.append(f"{path}.{k}: unexpected property")
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                errors.extend(_conforms(value[key], sub, f"{path}.{key}"))

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: len {len(value)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(value):
                errors.extend(_conforms(item, schema["items"], f"{path}[{idx}]"))

    return errors


def _snapshot_store(store: SoftwareEditionsStore) -> tuple[Any, Any, Any]:
    return (
        copy.deepcopy(store.products.products),
        copy.deepcopy(store.editions),
        copy.deepcopy(store.variants),
    )


def _replay_case(case: dict[str, Any]) -> tuple[list[dict[str, Any]], SoftwareEditionsStore, dict[str, str]]:
    store = SoftwareEditionsStore()
    refs: dict[str, str] = {}
    results: list[dict[str, Any]] = []

    for idx, operation in enumerate(case["operations"]):
        op = _sub(
            {
                k: copy.deepcopy(v)
                for k, v in operation.items()
                if not k.startswith("expect") and k != "save_as"
            },
            refs,
        )
        before_state = _snapshot_store(store)
        result = store.apply(copy.deepcopy(op))
        after_state = _snapshot_store(store)
        where = f"{case['case_id']} op[{idx}] ({operation.get('operation')})"

        assert result["disposition"] == operation["expect"], f"{where}: {result}"
        if operation["expect"] == "refused":
            assert after_state == before_state, f"{where}: refused op mutated store"
            assert result["reason"] == operation["expect_reason"], f"{where}: {result}"
            assert "record" not in result and "variant" not in result, where
            results.append(result)
            continue

        assert result["reason"] == "ok", f"{where}: {result}"
        if "save_as" in operation:
            saved = _saved_id(result)
            assert isinstance(saved, str) and saved, f"{where}: missing saved id"
            refs[operation["save_as"]] = saved

        record = result.get("record") or {}
        if "edition" in record:
            assert _conforms(record, {"$ref": "#/$defs/edition_record"}) == [], where
            assert find_forbidden_keys(record) == [], where

        variant = result.get("variant") or {}
        if variant:
            assert _conforms(variant, {"$ref": "#/$defs/variant"}) == [], where
            assert find_forbidden_keys(variant) == [], where

        edition = record.get("edition") or {}
        view = {
            **result,
            **variant,
            **edition,
            "name_history": [n["name"] for n in edition.get("names", [])],
        }
        for key, expected_val in operation.get("expect_fields", {}).items():
            assert view.get(key) == expected_val, f"{where}: {key}={view.get(key)!r} != {expected_val!r}"

        for axis, (expected_val, expected_status) in operation.get("expect_qualifiers", {}).items():
            got = variant["qualifiers"][axis]
            resolved_val = _sub(expected_val, refs)
            assert (got["value"], got["status"]) == (resolved_val, expected_status), (
                f"{where}: {axis}=({got['value']!r}, {got['status']!r}) != ({resolved_val!r}, {expected_status!r})"
            )

        for key, expected_val in operation.get("expect_edition", {}).items():
            assert variant["qualifiers"]["ui_edition"].get(key) == expected_val, (
                f"{where}: ui_edition.{key}={variant['qualifiers']['ui_edition'].get(key)!r}"
            )

        results.append(result)

    if "expect_edition_count" in case:
        assert len(store.editions) == case["expect_edition_count"], case["case_id"]

    for record in store.editions.values():
        assert _conforms(record, {"$ref": "#/$defs/edition_record"}) == []
        assert find_forbidden_keys(record) == []
    for bucket in store.variants.values():
        assert bucket["contract_version"] == CONTRACT_VERSION
        assert bucket["collection"] == COLLECTION
        for variant in bucket["variants"]:
            assert _conforms(variant, {"$ref": "#/$defs/variant"}) == []
            assert find_forbidden_keys(variant) == []

    return results, store, refs


def _register_base_product_and_editions(store: SoftwareEditionsStore) -> tuple[str, str, str]:
    prod_res = store.apply(
        {
            "operation": "register_product",
            "target_collection": COLLECTION,
            "publisher_id": "pub-syn-example-editions",
            "product_slug": "synthetic-example-editor",
            "title": "Synthetic Example Editor",
            "product_kind": "upstream_project",
            "registered_at": "2026-01-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic-example-product-page",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-01-01T00:00:00Z",
                }
            ],
        }
    )
    assert prod_res["disposition"] == "accepted"
    product_id = prod_res["record"]["product"]["product_id"]

    comm_res = store.apply(
        {
            "operation": "register_edition",
            "product_id": product_id,
            "edition_slug": "community",
            "display_name": "Community",
            "effective_at": "2026-01-01T00:00:00Z",
            "license_rights_offered": ["free"],
            "applicability": {"versions": ["5.0.0", "6.0.0"], "platforms": ["linux", "windows"]},
            "evidence": [
                {
                    "source_id": "synthetic-example-editions-doc",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-01-01T00:00:00Z",
                }
            ],
        }
    )
    assert comm_res["disposition"] == "accepted"

    pro_res = store.apply(
        {
            "operation": "register_edition",
            "product_id": product_id,
            "edition_slug": "professional",
            "display_name": "Professional",
            "effective_at": "2026-01-01T00:00:00Z",
            "license_rights_offered": ["commercial", "evaluation"],
            "applicability": {"versions": ["5.0.0", "6.0.0"], "platforms": ["linux", "windows"]},
            "evidence": [
                {
                    "source_id": "synthetic-example-editions-feed",
                    "source_type": "publisher_feed",
                    "recorded_at": "2026-01-01T00:00:00Z",
                }
            ],
        }
    )
    assert pro_res["disposition"] == "accepted"

    return (
        product_id,
        comm_res["record"]["edition"]["edition_id"],
        pro_res["record"]["edition"]["edition_id"],
    )


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PRODUCT_MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "software-catalog",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "schemas" / "software-catalog",
        ROOT / "schemas" / "software-catalog" / "editions",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_no_secrets_in_deliverables() -> None:
    for py_path in (MODULE_PATH, PRODUCT_MODULE_PATH, Path(__file__).resolve()):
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

    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"

    for case in CASES:
        for op in case["operations"]:
            if op["expect"] == "accepted":
                assert find_forbidden_keys(op) == [], case["case_id"]


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.software-editions.v1"
    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["input_contract"] and FIXTURE["output_shape"]

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["operations"], list) and case["operations"]
        for op in case["operations"]:
            assert op["expect"] in {"accepted", "refused"}
            if op["expect"] == "refused":
                assert isinstance(op["expect_reason"], str) and op["expect_reason"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "editions.json" in prompt_text
    assert "editions.json" in parent_prompt_text
    assert "editions.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert HEX64_RE.fullmatch(digest_1)

    first_run = [_replay_case(c)[0] for c in CASES]
    second_run = [_replay_case(c)[0] for c in CASES]
    assert first_run == second_run


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_isolated(case_id: str) -> None:
    """Replay each planned ST01 fixture case in an isolated store and verify all expectations."""
    _replay_case(CASES_BY_ID[case_id])


# -------------------------------------------------------- ST01 invariant & edge checks


def test_free_and_commercial_same_version_not_consolidated() -> None:
    _, store, refs = _replay_case(CASES_BY_ID["free_and_commercial_same_version"])
    assert refs["community"] != refs["professional"]
    assert refs["v-community"] != refs["v-pro"]

    cmp_res = store.apply(
        {
            "operation": "compare_variants",
            "variant_a": refs["v-community"],
            "variant_b": refs["v-pro"],
        }
    )
    assert cmp_res == {
        "disposition": "accepted",
        "reason": "ok",
        "same_variant": False,
        "same_version": True,
        "differing_axes": ["ui_edition", "license_rights"],
        "unknown_axes": [],
        "consolidation": "not_automatic",
    }


def test_portable_package_separate_qualifier_and_multi_source_same_variant() -> None:
    _, store, refs = _replay_case(CASES_BY_ID["portable_package"])
    assert refs["v-setup"] != refs["v-portable"]
    assert refs["v-setup"] == refs["v-setup-again"]

    # Both independent observations of the same variant are retained without overwriting.
    bucket = store.variants[refs["v-setup"]]
    assert len(bucket["variants"]) == 2
    origins = {v["qualifiers"]["ui_edition"]["sources"][0]["claim_origin"] for v in bucket["variants"]}
    assert origins == {"submitted", "observed"}


def test_renamed_edition_identity_history_and_refusals() -> None:
    _, store, refs = _replay_case(CASES_BY_ID["renamed_edition"])
    edition = store.editions[refs["professional"]]["edition"]
    expected_id = str(uuid.uuid5(EDITION_NAMESPACE, f"{refs['product']}\x1fprofessional"))
    assert edition["edition_id"] == expected_id
    assert edition["current_name"] == "Studio"
    assert [entry["name"] for entry in edition["names"]] == ["Professional", "Studio"]
    assert edition["names"][0]["valid_to"] == "2026-03-01T00:00:00Z"
    assert edition["names"][1]["valid_from"] == "2026-03-01T00:00:00Z"
    assert edition["names"][1]["valid_to"] is None

    # Equal-timestamp rename and no-op case-insensitive rename are refused.
    assert store.apply(
        {
            "operation": "rename_edition",
            "edition_id": refs["professional"],
            "new_name": "Studio Pro",
            "effective_at": "2026-03-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic-example-rename-doc",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-03-01T00:00:00Z",
                }
            ],
        }
    ) == {"disposition": "refused", "reason": "invalid_rename"}

    assert store.apply(
        {
            "operation": "rename_edition",
            "edition_id": refs["professional"],
            "new_name": "studio",
            "effective_at": "2026-04-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic-example-rename-doc",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-04-01T00:00:00Z",
                }
            ],
        }
    ) == {"disposition": "refused", "reason": "invalid_rename"}

    assert store.apply(
        {
            "operation": "rename_edition",
            "edition_id": "00000000-0000-4000-8000-000000000000",
            "new_name": "Ghost",
            "effective_at": "2026-04-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic-example-rename-doc",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-04-01T00:00:00Z",
                }
            ],
        }
    ) == {"disposition": "refused", "reason": "unknown_edition"}


def test_unknown_statuses_wildcard_applicability_and_inferred_coexistence() -> None:
    _, store, refs = _replay_case(CASES_BY_ID["unknown_edition_remains_unknown"])
    for key in ("v-none", "v-unregistered", "v-inferred", "v-conflict", "v-na-version", "v-na-platform"):
        variant = store.variants[refs[key]]["variants"][0]
        assert variant["qualifiers"]["ui_edition"]["value"] == "unknown", key
        assert variant["rights_offered_by_edition"] is None, key
        assert refs[key] != refs["v-known"]

    # Wildcard applicability + inferred claim alongside evidenced claim.
    fresh = SoftwareEditionsStore()
    product_id, _, _ = _register_base_product_and_editions(fresh)
    wild_ed = fresh.apply(
        {
            "operation": "register_edition",
            "product_id": product_id,
            "edition_slug": "enterprise",
            "display_name": "Enterprise",
            "effective_at": "2026-01-01T00:00:00Z",
            "license_rights_offered": ["subscription"],
            "applicability": {"versions": ["*"], "platforms": ["*"]},
            "evidence": [
                {
                    "source_id": "synthetic-example-editions-site",
                    "source_type": "publisher_site",
                    "recorded_at": "2026-01-01T00:00:00Z",
                }
            ],
        }
    )
    assert wild_ed["disposition"] == "accepted"
    wild_id = wild_ed["record"]["edition"]["edition_id"]

    qual = fresh.apply(
        {
            "operation": "qualify_release",
            "product_id": product_id,
            "version": "9.9.9",
            "platform": "bsd",
            "claims": [
                {
                    "claim_id": "c-ev",
                    "axis": "ui_edition",
                    "value": "Enterprise",
                    "claim_origin": "submitted",
                    "source_id": "synthetic-example-publisher-notes",
                    "recorded_at": "2026-01-01T00:00:00Z",
                },
                {
                    "claim_id": "c-inf",
                    "axis": "ui_edition",
                    "value": "Community",
                    "claim_origin": "inferred",
                    "source_id": "synthetic-example-heuristic",
                    "recorded_at": "2026-01-01T00:00:00Z",
                },
            ],
        }
    )
    assert qual["disposition"] == "accepted"
    ui_q = qual["variant"]["qualifiers"]["ui_edition"]
    assert ui_q["value"] == wild_id
    assert ui_q["status"] == "evidenced"
    assert len(ui_q["sources"]) == 2
    assert qual["variant"]["qualifiers"]["license_rights"]["value"] == "unknown"
    assert qual["variant"]["rights_offered_by_edition"] is None


def test_vocabularies_and_separate_qualifier_conflicts() -> None:
    store = SoftwareEditionsStore()
    product_id, _, _ = _register_base_product_and_editions(store)

    for flavor in PACKAGE_FLAVORS:
        for rights in LICENSE_RIGHTS:
            res = store.apply(
                {
                    "operation": "qualify_release",
                    "product_id": product_id,
                    "version": "5.0.0",
                    "platform": "linux",
                    "claims": [
                        {
                            "claim_id": f"c-flav-{flavor}-{rights}",
                            "axis": "package_flavor",
                            "value": flavor,
                            "claim_origin": "observed",
                            "source_id": "synthetic-example-scan",
                            "recorded_at": "2026-01-01T00:00:00Z",
                        },
                        {
                            "claim_id": f"c-lic-{flavor}-{rights}",
                            "axis": "license_rights",
                            "value": rights,
                            "claim_origin": "submitted",
                            "source_id": "synthetic-example-manifest",
                            "recorded_at": "2026-01-01T00:00:00Z",
                        },
                    ],
                }
            )
            assert res["disposition"] == "accepted"
            assert res["variant"]["qualifiers"]["package_flavor"]["value"] == flavor
            assert res["variant"]["qualifiers"]["license_rights"]["value"] == rights
            assert res["variant"]["rights_offered_by_edition"] is None

    # Conflicting package_flavor values keep package_flavor as unknown/conflicting.
    conflict_flavor = store.apply(
        {
            "operation": "qualify_release",
            "product_id": product_id,
            "version": "5.0.0",
            "platform": "linux",
            "claims": [
                {
                    "claim_id": "c-f1",
                    "axis": "package_flavor",
                    "value": "portable",
                    "claim_origin": "submitted",
                    "source_id": "synthetic-example-doc",
                    "recorded_at": "2026-01-01T00:00:00Z",
                },
                {
                    "claim_id": "c-f2",
                    "axis": "package_flavor",
                    "value": "archive",
                    "claim_origin": "observed",
                    "source_id": "synthetic-example-scan",
                    "recorded_at": "2026-01-01T00:00:00Z",
                },
            ],
        }
    )
    assert conflict_flavor["disposition"] == "accepted"
    assert conflict_flavor["variant"]["qualifiers"]["package_flavor"]["value"] == "unknown"
    assert conflict_flavor["variant"]["qualifiers"]["package_flavor"]["status"] == "conflicting"


def test_refusal_matrix_validation_collection_and_forbidden_keys() -> None:
    store = SoftwareEditionsStore()
    product_id, comm_id, _ = _register_base_product_and_editions(store)

    # All publisher source types accepted.
    for idx, src_type in enumerate(PUBLISHER_SOURCE_TYPES):
        res = store.apply(
            {
                "operation": "register_edition",
                "product_id": product_id,
                "edition_slug": f"tier-{idx}",
                "display_name": f"Tier {idx}",
                "effective_at": "2026-01-01T00:00:00Z",
                "license_rights_offered": [],
                "applicability": {"versions": ["5.0.0"], "platforms": ["linux"]},
                "evidence": [
                    {
                        "source_id": f"synthetic-example-src-{idx}",
                        "source_type": src_type,
                        "recorded_at": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        )
        assert res["disposition"] == "accepted", src_type

    before = _snapshot_store(store)

    # Refusal cases covering shapes, evidence, unknown operation, and collection boundaries.
    refusals: list[tuple[dict[str, Any], str]] = [
        ({"operation": "unknown_op"}, "unknown_operation"),
        ({"target_collection": "hardware_catalog", "operation": "register_edition"}, "forbidden_target_collection"),
        ({"target_collection": "user_data", "operation": "compare_variants"}, "forbidden_target_collection"),
        (
            {
                "operation": "register_edition",
                "product_id": "00000000-0000-4000-8000-000000000000",
                "edition_slug": "missing-prod",
                "display_name": "Missing",
                "effective_at": "2026-01-01T00:00:00Z",
                "applicability": {"versions": ["1.0.0"], "platforms": ["linux"]},
                "evidence": [
                    {
                        "source_id": "synthetic-example-src",
                        "source_type": "publisher_doc",
                        "recorded_at": "2026-01-01T00:00:00Z",
                    }
                ],
            },
            "unknown_product",
        ),
        (
            {
                "operation": "register_edition",
                "product_id": product_id,
                "edition_slug": "Bad_Slug!",
                "display_name": "Bad Slug",
                "effective_at": "2026-01-01T00:00:00Z",
                "applicability": {"versions": ["5.0.0"], "platforms": ["linux"]},
                "evidence": [
                    {
                        "source_id": "synthetic-example-src",
                        "source_type": "publisher_doc",
                        "recorded_at": "2026-01-01T00:00:00Z",
                    }
                ],
            },
            "invalid_edition_shape",
        ),
        (
            {
                "operation": "register_edition",
                "product_id": product_id,
                "edition_slug": "bad-ev-shape",
                "display_name": "Bad Evidence",
                "effective_at": "2026-01-01T00:00:00Z",
                "applicability": {"versions": ["5.0.0"], "platforms": ["linux"]},
                "evidence": [{"source_id": "", "source_type": "publisher_doc", "recorded_at": "not-iso"}],
            },
            "invalid_evidence_shape",
        ),
        (
            {
                "operation": "register_edition",
                "product_id": product_id,
                "edition_slug": "bad-app",
                "display_name": "Bad Applicability",
                "effective_at": "2026-01-01T00:00:00Z",
                "applicability": {"versions": ["5.0.0"], "platforms": []},
                "evidence": [
                    {
                        "source_id": "synthetic-example-src",
                        "source_type": "publisher_doc",
                        "recorded_at": "2026-01-01T00:00:00Z",
                    }
                ],
            },
            "invalid_applicability",
        ),
        (
            {
                "operation": "qualify_release",
                "product_id": product_id,
                "version": "",
                "claims": [],
            },
            "invalid_release_shape",
        ),
        (
            {
                "operation": "qualify_release",
                "product_id": product_id,
                "version": "5.0.0",
                "claims": [
                    {
                        "claim_id": "",
                        "axis": "ui_edition",
                        "value": "Community",
                        "claim_origin": "submitted",
                        "source_id": "synthetic-example-src",
                        "recorded_at": "2026-01-01T00:00:00Z",
                    }
                ],
            },
            "invalid_claim_shape",
        ),
    ]

    for op, expected_reason in refusals:
        res = store.apply(op)
        assert res == {"disposition": "refused", "reason": expected_reason}, op

    # Forbidden keys from #668 plus tenant/device substrings refused at any nested depth.
    for key in sorted(product_catalog.FORBIDDEN_KEYS | {"tenant_id", "custom_device_ref", "host_serial"}):
        res = store.apply(
            {
                "operation": "qualify_release",
                "product_id": product_id,
                "version": "5.0.0",
                "claims": [],
                "nested": {key: "synthetic-placeholder"},
            }
        )
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_installation_or_tenant_data", key
        assert key in res["forbidden_fields"], key

    assert _snapshot_store(store) == before

    # Mutating returned records or variants must not affect stored state.
    edition_copy = copy.deepcopy(store.editions[comm_id])
    renamed = store.apply(
        {
            "operation": "rename_edition",
            "edition_id": comm_id,
            "new_name": "Community LTS",
            "effective_at": "2026-05-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic-example-rename",
                    "source_type": "publisher_doc",
                    "recorded_at": "2026-05-01T00:00:00Z",
                }
            ],
        }
    )
    assert renamed["disposition"] == "accepted"
    renamed["record"]["edition"]["current_name"] = "TAMPERED"
    assert store.editions[comm_id]["edition"]["current_name"] == "Community LTS"
    assert store.editions[comm_id]["edition"]["edition_id"] == edition_copy["edition"]["edition_id"]
