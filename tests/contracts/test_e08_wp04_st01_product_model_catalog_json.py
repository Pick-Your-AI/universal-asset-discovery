"""Offline contract tests for UAD-E08-WP04-T01-ST01 (#561).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/product-model-catalog.json`` against the
product model catalog implementation
(``schemas/hardware-catalog/product-model-catalog/product_model_catalog.py``),
verifies every record against the JSON schema contract
(``schemas/hardware-catalog/product-model-catalog/model-catalog.v1.json``),
and checks alignment with the planning specification
(``docs/planning/hardware-catalog/product-model-catalog.md``) and
three-collections boundaries (``docs/architecture/three-collections.md``):

- Verifies deliverable paths, unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, synthetic-only hygiene, and SHA-256 digest
- Verifies all 17 documented ``PM-001``..``PM-017`` cases exist in order with
  explicit input and expected disposition/reason
- Replays every fixture case both sequentially across a shared store and
  individually per parametrized case, validating schema conformance on all
  accepted records
- Verifies edge cases and refusal invariants: UUIDv5 determinism across
  manufacturer/family/slug, slug normalization, all alias and curation
  vocabularies, spec claim verification states, missing/invalid evidence and
  timestamps, ``user_data``/``software_catalog`` collection boundary refusals,
  and recursive forbidden-key detection at any nesting depth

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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "product-model-catalog.json"
MODULE_DIR = ROOT / "schemas" / "hardware-catalog" / "product-model-catalog"
MODULE_PATH = MODULE_DIR / "product_model_catalog.py"
SCHEMA_PATH = MODULE_DIR / "model-catalog.v1.json"
PARENT_TEST_PATH = MODULE_DIR / "test_hardware_product_model_catalog.py"
SPEC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "product-model-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP04-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP04-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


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


pmc = _load_module("uad_e08_wp04_st01_product_model_catalog", MODULE_PATH)

ProductModelCatalogStore = pmc.ProductModelCatalogStore
find_forbidden_keys = pmc.find_forbidden_keys

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}

EXPECTED_CASE_IDS = (
    "PM-001-REGISTER-VALID-MODEL",
    "PM-002-SAME-PLAIN-LABEL-ACROSS-FAMILIES-STAYS-SEPARATE",
    "PM-003-SAME-LABEL-OTHER-MANUFACTURER-STAYS-SEPARATE",
    "PM-004-PUBLISH-REQUIRES-CURATION",
    "PM-005-PUBLISH-WITH-CURATED-SOURCE",
    "PM-006-PART-REFERENCE-EVIDENCE-BACKED",
    "PM-007-REGIONAL-NAMES-DO-NOT-SPLIT-IDENTITY",
    "PM-008-OEM-RELABEL-ALIAS",
    "PM-009-TENANT-SERIAL-REFUSED",
    "PM-010-NESTED-UNIT-LEAK-REFUSED",
    "PM-011-SOURCE-BYTES-REFUSED",
    "PM-012-WRONG-COLLECTION-REFUSED",
    "PM-013-MISSING-EVIDENCE-REFUSED",
    "PM-014-DUPLICATE-MODEL-REFUSED",
    "PM-015-PUBLISH-UNKNOWN-MODEL-REFUSED",
    "PM-016-INVALID-ALIAS-TYPE-REFUSED",
    "PM-017-PART-REFERENCE-UNKNOWN-MODEL-REFUSED",
)

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ssl", "ftplib", "smtplib"}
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


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _validate_against_schema(value: Any, schema: dict[str, Any], path: str = "$") -> None:
    """Validate an accepted record against model-catalog.v1.json using stdlib only."""
    if "const" in schema:
        assert value == schema["const"], f"{path}: expected const {schema['const']!r}, got {value!r}"
    if "enum" in schema:
        assert value in schema["enum"], f"{path}: {value!r} not in enum {schema['enum']!r}"

    schema_type = schema.get("type")
    if schema_type is not None:
        allowed_types = schema_type if isinstance(schema_type, list) else [schema_type]
        if value is None:
            assert "null" in allowed_types, f"{path}: unexpected null"
            return
        type_checks = {
            "object": isinstance(value, dict),
            "array": isinstance(value, list),
            "string": isinstance(value, str),
            "boolean": isinstance(value, bool),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        }
        assert any(type_checks[t] for t in allowed_types if t != "null"), (
            f"{path}: expected type {allowed_types!r}, got {type(value).__name__}"
        )

    if isinstance(value, str):
        if "minLength" in schema:
            assert len(value) >= schema["minLength"], f"{path}: shorter than {schema['minLength']}"
        fmt = schema.get("format")
        if fmt == "uuid":
            parsed = uuid.UUID(value)
            assert str(parsed) == value, f"{path}: non-canonical uuid {value!r}"
        elif fmt == "date-time":
            assert ISO_UTC_RE.fullmatch(value), f"{path}: invalid UTC date-time {value!r}"

    if isinstance(value, dict):
        required = schema.get("required", [])
        for req_key in required:
            assert req_key in value, f"{path}: missing required key {req_key!r}"
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            assert not extra, f"{path}: unexpected additional properties {sorted(extra)}"
        for key, prop_schema in props.items():
            if key in value:
                _validate_against_schema(value[key], prop_schema, f"{path}.{key}")

    if isinstance(value, list):
        if "minItems" in schema:
            assert len(value) >= schema["minItems"], f"{path}: fewer than {schema['minItems']} items"
        item_schema = schema.get("items")
        if item_schema is not None:
            for idx, item in enumerate(value):
                _validate_against_schema(item, item_schema, f"{path}[{idx}]")


def _assert_case_outcome(
    case: dict[str, Any],
    result: dict[str, Any],
    models_by_case: dict[str, str],
) -> None:
    case_id = case["case_id"]
    expected = case["expected"]
    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    record = result.get("record")
    assert isinstance(record, dict), case_id
    _validate_against_schema(record, SCHEMA)

    model = record["model"]
    if expected.get("model_id_present"):
        assert model["model_id"], case_id
    if case["input"].get("operation", "register_model") == "register_model":
        models_by_case[case_id] = model["model_id"]
    if "same_model_id_as_case" in expected:
        assert model["model_id"] == models_by_case[expected["same_model_id_as_case"]], case_id
    if "distinct_model_from_case" in expected:
        assert model["model_id"] != models_by_case[expected["distinct_model_from_case"]], case_id
    if "published" in expected:
        assert model["published"] is expected["published"], case_id
    if "curation_status" in expected:
        assert model["curation"] is not None, case_id
        assert model["curation"]["curation_status"] == expected["curation_status"], case_id
    if "spec_verification_states" in expected:
        states = [claim["verification_state"] for claim in model["spec_claims"]]
        assert states == expected["spec_verification_states"], case_id
    if "part_references_count" in expected:
        assert len(model["part_references"]) == expected["part_references_count"], case_id
    if "regional_names_count" in expected:
        assert len(model["regional_names"]) == expected["regional_names_count"], case_id
    if "aliases_count" in expected:
        assert len(model["aliases"]) == expected["aliases_count"], case_id
    if "alias_type" in expected:
        assert model["aliases"][0]["alias_type"] == expected["alias_type"], case_id


def _register_synthetic_model(
    store: Any,
    *,
    manufacturer_id: str = "mfr-synth-test",
    family_id: str = "family-synth-test",
    model_slug: str = "synth-model-test",
    effective_name: str = "Synthetic Test Model",
    registered_at: str = "2026-01-10T00:00:00Z",
    evidence: list[dict[str, Any]] | None = None,
    spec_claims: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "manufacturer_id": manufacturer_id,
        "family_id": family_id,
        "model_slug": model_slug,
        "effective_name": effective_name,
        "registered_at": registered_at,
        "evidence": (
            [{"source_id": "synthetic:test-registry", "recorded_at": registered_at}]
            if evidence is None
            else evidence
        ),
    }
    if spec_claims is not None:
        payload["spec_claims"] = spec_claims
    return store.apply(payload)


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        SPEC_PATH,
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
        ROOT / "schemas" / "hardware-catalog",
        MODULE_DIR,
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_synthetic_hygiene_and_fixture_digest() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))

    assert FIXTURE["fixture_id"] == "uad.product-model-catalog.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    for path in (FIXTURE_PATH, SCHEMA_PATH, MODULE_PATH, SPEC_PATH, PROMPT_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret-like pattern in {path}"


def test_fixture_covers_all_documented_st01_cases_and_three_collections_boundary() -> None:
    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case.get("description"), str) and case["description"].strip()
        assert isinstance(case.get("input"), dict) and case["input"]
        assert isinstance(case.get("expected"), dict)
        assert case["expected"].get("disposition") in {"accepted", "refused"}
        assert isinstance(case["expected"].get("reason"), str) and case["expected"]["reason"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "product-model-catalog.json" in prompt_text
    assert "product-model-catalog.json" in spec_text
    assert "17 cases" in spec_text
    for short_id in (f"PM-{idx:03d}" for idx in range(1, 18)):
        assert f"`{short_id}`" in spec_text, f"{short_id} missing from {SPEC_PATH}"

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text


def test_replay_all_fixture_cases_sequentially_and_validate_schema() -> None:
    store = ProductModelCatalogStore()
    models_by_case: dict[str, str] = {}

    for case in CASES:
        input_payload = copy.deepcopy(case["input"])
        if "model_id_case" in input_payload:
            input_payload["model_id"] = models_by_case[input_payload.pop("model_id_case")]
        result = store.apply(input_payload)
        _assert_case_outcome(case, result, models_by_case)

    assert len(store.models) == 3
    primary_id = models_by_case["PM-001-REGISTER-VALID-MODEL"]
    secondary_family_id = models_by_case["PM-002-SAME-PLAIN-LABEL-ACROSS-FAMILIES-STAYS-SEPARATE"]
    other_mfr_id = models_by_case["PM-003-SAME-LABEL-OTHER-MANUFACTURER-STAYS-SEPARATE"]
    assert len({primary_id, secondary_family_id, other_mfr_id}) == 3

    primary = store.models[primary_id]["model"]
    assert primary["published"] is True
    assert primary["curation"] == {
        "curated_by": "synthetic:curator-team",
        "curation_status": "curated",
        "curated_at": "2026-02-01T00:00:00Z",
    }
    assert primary["part_references"] == [
        {
            "part_number": "SYNTH-MPN-7600-16G",
            "source_id": "synthetic:vendor-datasheet",
            "recorded_at": "2026-01-20T00:00:00Z",
        }
    ]
    assert primary["regional_names"] == [
        {
            "name": "GTX 7600 Super (Nordic Edition)",
            "region": "nordic",
            "source_id": "synthetic:regional-listing",
            "recorded_at": "2026-01-21T00:00:00Z",
        }
    ]
    assert primary["aliases"] == [
        {
            "alias": "OEM Brand 7600X Variant",
            "alias_type": "oem",
            "source_id": "synthetic:oem-catalog",
            "recorded_at": "2026-01-22T00:00:00Z",
        }
    ]

    for other_id in (secondary_family_id, other_mfr_id):
        assert store.models[other_id]["model"]["published"] is False
        assert store.models[other_id]["model"]["curation"] is None


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["case_id"])
def test_replay_each_fixture_case_with_prerequisites(case: dict[str, Any]) -> None:
    store = ProductModelCatalogStore()
    models_by_case: dict[str, str] = {}
    case_id = case["case_id"]
    expected = case["expected"]

    needs_pm001 = (
        case["input"].get("model_id_case") == "PM-001-REGISTER-VALID-MODEL"
        or expected.get("same_model_id_as_case") == "PM-001-REGISTER-VALID-MODEL"
        or expected.get("distinct_model_from_case") == "PM-001-REGISTER-VALID-MODEL"
        or case_id == "PM-014-DUPLICATE-MODEL-REFUSED"
    )
    if needs_pm001 and case_id != "PM-001-REGISTER-VALID-MODEL":
        pm001 = CASES_BY_ID["PM-001-REGISTER-VALID-MODEL"]
        pm001_res = store.apply(copy.deepcopy(pm001["input"]))
        _assert_case_outcome(pm001, pm001_res, models_by_case)

    payload = copy.deepcopy(case["input"])
    if "model_id_case" in payload:
        payload["model_id"] = models_by_case[payload.pop("model_id_case")]

    result = store.apply(payload)
    _assert_case_outcome(case, result, models_by_case)


def test_ambiguous_plain_labels_uuid5_determinism_and_model_shape_edges() -> None:
    store_a = ProductModelCatalogStore()
    store_b = ProductModelCatalogStore()

    res_a = _register_synthetic_model(
        store_a,
        manufacturer_id="mfr-synth-1",
        family_id="family-synth-1",
        model_slug="  GTX-7600-Super  ",
        effective_name="GTX 7600 Super",
    )
    res_b = _register_synthetic_model(
        store_b,
        manufacturer_id="mfr-synth-1",
        family_id="family-synth-1",
        model_slug="gtx-7600-super",
        effective_name="GTX 7600 Super",
    )
    assert res_a["disposition"] == "accepted" and res_b["disposition"] == "accepted"
    model_id = res_a["record"]["model"]["model_id"]
    assert model_id == res_b["record"]["model"]["model_id"]
    assert res_a["record"]["model"]["model_slug"] == "gtx-7600-super"
    assert model_id == str(
        uuid.uuid5(pmc.MODEL_NAMESPACE, "mfr-synth-1\x1ffamily-synth-1\x1fgtx-7600-super")
    )

    # Case/whitespace variant of the same slug in same (manufacturer, family) is a duplicate.
    dup = _register_synthetic_model(
        store_a,
        manufacturer_id="mfr-synth-1",
        family_id="family-synth-1",
        model_slug="GTX-7600-SUPER",
        effective_name="GTX 7600 Super Duplicate",
    )
    assert dup == {"disposition": "refused", "reason": "duplicate_model"}

    # Missing required model fields or non-UTC timestamps refuse with invalid_model_shape.
    for overrides in (
        {"manufacturer_id": ""},
        {"family_id": ""},
        {"model_slug": "   "},
        {"effective_name": "   "},
        {"registered_at": "2026-01-10T00:00:00+00:00"},
        {"registered_at": "2026-01-10"},
        {"spec_claims": "not-a-list"},
        {"spec_claims": [{"field": "", "value": 8}]},
        {"spec_claims": [{"field": "vram_gb", "value": 8, "verification_state": "guessed"}]},
    ):
        bad = _register_synthetic_model(store_a, **{**{"model_slug": f"bad-{len(overrides)}"}, **overrides})
        assert bad == {"disposition": "refused", "reason": "invalid_model_shape"}, overrides

    # Evidence shape validation (missing, non-list, empty source_id, non-UTC timestamp).
    assert _register_synthetic_model(store_a, model_slug="ev-empty", evidence=[]) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    assert _register_synthetic_model(store_a, model_slug="ev-bad-type", evidence="bad") == {  # type: ignore[arg-type]
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    for bad_ev in (
        ["not-a-dict"],
        [{"source_id": "   ", "recorded_at": "2026-01-10T00:00:00Z"}],
        [{"source_id": "synthetic:reg", "recorded_at": "2026-01-10T00:00:00"}],
    ):
        res = _register_synthetic_model(store_a, model_slug="ev-bad-item", evidence=bad_ev)  # type: ignore[arg-type]
        assert res == {"disposition": "refused", "reason": "invalid_evidence_shape"}, bad_ev


def test_aliases_regional_names_part_references_spec_claims_and_curation_edges() -> None:
    store = ProductModelCatalogStore()
    reg = _register_synthetic_model(
        store,
        model_slug="multi-alias-model",
        spec_claims=[
            {"field": "tdp_w", "value": 220},
            {"field": "bus_width", "value": 256, "verification_state": "verified"},
            {"field": "boost_mhz", "value": None, "verification_state": "unknown"},
        ],
    )
    assert reg["disposition"] == "accepted"
    model = reg["record"]["model"]
    model_id = model["model_id"]
    assert [c["verification_state"] for c in model["spec_claims"]] == [
        "unverified",
        "verified",
        "unknown",
    ]
    assert model["evidence"][0]["source_type"] == "catalog_entry"

    # All four closed-vocabulary alias types attach to the same model identity.
    for idx, alias_type in enumerate(("oem", "regional", "marketing", "historical")):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_alias",
            "model_id": model_id,
            "alias": f"Synthetic Alias {idx}",
            "alias_type": alias_type,
            "source_id": "synthetic:alias-source",
            "recorded_at": "2026-01-20T00:00:00Z",
        })
        assert res["disposition"] == "accepted"
        assert res["record"]["model"]["model_id"] == model_id
    assert len(store.models) == 1
    assert [a["alias_type"] for a in store.models[model_id]["model"]["aliases"]] == [
        "oem",
        "regional",
        "marketing",
        "historical",
    ]

    # Disputed and curated statuses are both valid curation states; invalid ones refuse.
    for bad_pub in (
        {"curated_by": "", "curation_status": "curated", "curated_at": "2026-02-01T00:00:00Z"},
        {"curated_by": "synthetic:cur", "curation_status": "approved", "curated_at": "2026-02-01T00:00:00Z"},
        {"curated_by": "synthetic:cur", "curation_status": "curated", "curated_at": "not-a-timestamp"},
    ):
        refused = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "publish_model",
            "model_id": model_id,
            **bad_pub,
        })
        assert refused == {"disposition": "refused", "reason": "curation_required"}, bad_pub

    disputed = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_model",
        "model_id": model_id,
        "curated_by": "synthetic:curator-board",
        "curation_status": "disputed",
        "curated_at": "2026-02-02T00:00:00.500Z",
    })
    assert disputed["disposition"] == "accepted"
    assert disputed["record"]["model"]["published"] is True
    assert disputed["record"]["model"]["curation"]["curation_status"] == "disputed"
    _validate_against_schema(disputed["record"], SCHEMA)

    # Unknown model refusals and invalid sub-operation payloads.
    unknown_id = "00000000-0000-0000-0000-000000000099"
    for op in ("record_regional_name", "record_alias", "record_part_reference", "publish_model"):
        assert store.apply({"operation": op, "model_id": unknown_id}) == {
            "disposition": "refused",
            "reason": "unknown_model",
        }

    assert store.apply({
        "operation": "record_part_reference",
        "model_id": model_id,
        "part_number": "",
        "source_id": "synthetic:ds",
        "recorded_at": "2026-01-20T00:00:00Z",
    }) == {"disposition": "refused", "reason": "invalid_part_reference"}

    assert store.apply({
        "operation": "record_regional_name",
        "model_id": model_id,
        "name": "Nordic",
        "region": "",
        "source_id": "synthetic:ds",
        "recorded_at": "2026-01-20T00:00:00Z",
    }) == {"disposition": "refused", "reason": "invalid_regional_name"}

    assert store.apply({
        "operation": "record_alias",
        "model_id": model_id,
        "alias": "",
        "alias_type": "oem",
        "source_id": "synthetic:ds",
        "recorded_at": "2026-01-20T00:00:00Z",
    }) == {"disposition": "refused", "reason": "invalid_alias_shape"}

    assert store.apply({"operation": "merge_by_name"}) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }


def test_collection_boundary_and_forbidden_keys_at_any_depth() -> None:
    store = ProductModelCatalogStore()

    for bad_collection in ("user_data", "software_catalog", "", None):
        res = store.apply({
            "target_collection": bad_collection,
            "operation": "register_model",
            "manufacturer_id": "mfr-synth-a",
            "family_id": "family-synth-a1",
            "model_slug": "wrong-target",
            "effective_name": "Wrong Target",
            "registered_at": "2026-01-10T00:00:00Z",
            "evidence": [{"source_id": "synthetic:reg", "recorded_at": "2026-01-10T00:00:00Z"}],
        })
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Every explicit FORBIDDEN_KEY and substring ("serial", "install") is refused recursively.
    for key in sorted(pmc.FORBIDDEN_KEYS):
        nested_payload = {
            "target_collection": "hardware_catalog",
            "operation": "register_model",
            "manufacturer_id": "mfr-synth-a",
            "family_id": "family-synth-a1",
            "model_slug": f"nested-{key}",
            "effective_name": "Nested Leak Probe",
            "registered_at": "2026-01-10T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic:reg",
                    "recorded_at": "2026-01-10T00:00:00Z",
                    "deep": [{"inner": {key: "synthetic-value"}}],
                }
            ],
        }
        res = store.apply(nested_payload)
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res["forbidden_fields"], key

    for substring_key in ("custom_Serial_Tag", "preInstalledFlag"):
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_model",
            "manufacturer_id": "mfr-synth-a",
            "family_id": "family-synth-a1",
            "model_slug": "substring-leak",
            "effective_name": "Substring Leak",
            "registered_at": "2026-01-10T00:00:00Z",
            "evidence": [{"source_id": "synthetic:reg", "recorded_at": "2026-01-10T00:00:00Z"}],
            "spec_claims": [{"field": "note", "value": {substring_key: "synthetic"}}],
        })
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [substring_key],
        }

    # Explicit None values do not trigger forbidden key refusal, while multiple non-None keys sort uniquely.
    assert find_forbidden_keys({"serial_number": None, "nested": [{"tenant_id": None}]}) == []
    assert find_forbidden_keys(
        {"tenant_id": "t-synth", "nested": [{"serial_number": "s-synth", "tenant_id": "t-synth"}]}
    ) == ["serial_number", "tenant_id"]
    assert len(store.models) == 0
