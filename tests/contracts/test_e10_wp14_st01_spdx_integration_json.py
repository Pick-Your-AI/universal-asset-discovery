"""Offline contract tests for UAD-E10-WP14-T01-ST01 (#744).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/spdx-integration.json`` against the real
module at ``schemas/software-catalog/spdx-integration/spdx_integration.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, runtime socket guard,
  zero real secrets, pinned SPDX License List v3.29.0 integrity, and
  deterministic SHA-256 fixture digest.
- Replays all 6 planned fixture cases (49 operations total) sequentially and in
  isolated stores, verifying exact dispositions, refusal reasons, canonical
  round-trips, operator counts, AST trees, identifier statuses, document
  scopes, ``permission == "not_verified"``, and JSON schema conformance.
- Verifies ST01 invariants and edge cases against ``SpdxClaimStore``,
  ``parse_expression``, ``render``, ``to_licensing_declared_license``, and
  ``find_forbidden_keys``:
  * Mixed operator precedence (``+``, ``WITH``, ``AND``, ``OR``), parentheses,
    associative flattening, case-sensitive operators, case-insensitive IDs
  * ``WITH`` exception and ``AdditionRef-`` constraints and policy handling
  * Document-scoped ``LicenseRef-`` / ``DocumentRef-`` isolation and malformed
    reference refusals
  * ``NOASSERTION`` / ``NONE`` / ``null`` whole-field semantics and
    non-verification handoff to ``LicensingStore`` (#722)
  * Unknown/deprecated identifier policies and invalid-policy fail-closed
    refusals
  * Distinct ``submitted`` / ``observed`` / ``inferred`` claim origins,
    ``software_catalog`` collection isolation, and recursive
    tenant/device/installation/serial/user key refusal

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
import socket
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "software-catalog marker missing"

MODULE_DIR = ROOT / "schemas" / "software-catalog" / "spdx-integration"
LICENSING_DIR = ROOT / "schemas" / "software-catalog" / "licensing-metadata"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "spdx-integration.json"
)
MODULE_PATH = MODULE_DIR / "spdx_integration.py"
LIST_PATH = MODULE_DIR / "spdx-license-list-3.29.0.json"
SCHEMA_PATH = MODULE_DIR / "spdx-integration.schema.json"
PARENT_TEST_PATH = MODULE_DIR / "test_spdx_integration.py"
README_PATH = MODULE_DIR / "README.md"
LICENSING_MODULE_PATH = LICENSING_DIR / "licensing_metadata.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "spdx-integration.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP14-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP14-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_FIXTURE_SHA256 = "7c3ae8f6c5926be296be2876ea8cff51973fa51c6362fc747561a769fd634551"

EXPECTED_CASE_IDS = (
    "mixed_expression_precedence",
    "with_exception",
    "license_ref_scope_and_malformed",
    "noassertion_and_none_are_not_permission",
    "unknown_and_deprecated_policy",
    "claim_origins_distinct_and_refusals",
)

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

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
    }
)

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
SYNTHETIC_NS = "https://synthetic.invalid/spdx/doc-1"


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


spdx_mod = _load_module("uad_e10_wp14_st01_spdx_integration", MODULE_PATH)
licensing_mod = _load_module("uad_e10_wp14_st01_licensing_metadata", LICENSING_MODULE_PATH)

SpdxClaimStore = spdx_mod.SpdxClaimStore
SpdxRefused = spdx_mod.SpdxRefused
parse_expression = spdx_mod.parse_expression
render = spdx_mod.render
to_licensing_declared_license = spdx_mod.to_licensing_declared_license
find_forbidden_keys = spdx_mod.find_forbidden_keys

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
SPDX_LIST: dict[str, Any] = json.loads(LIST_PATH.read_text(encoding="utf-8"))
CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["cases"]
}

FLATTENED_OPERATIONS: list[tuple[str, int, dict[str, Any]]] = [
    (case["case_id"], idx, op)
    for case in FIXTURE["cases"]
    for idx, op in enumerate(case["operations"])
]


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail fast if any code path attempts outbound socket I/O."""

    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access is forbidden in offline contract tests")

    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_walk_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    return imported


def _assert_uuid_str(value: Any, label: str) -> None:
    assert isinstance(value, str), f"{label} must be str"
    parsed = uuid.UUID(value)
    assert str(parsed) == value, f"{label} must be canonical lowercase uuid"


def _assert_iso_utc(value: Any, label: str) -> None:
    assert isinstance(value, str) and ISO_UTC_RE.fullmatch(value), (
        f"{label} must be ISO-8601 UTC timestamp, got {value!r}"
    )


def _assert_record_conforms_to_schema(record: dict[str, Any], label: str) -> None:
    """Verify accepted record_expression output conforms to spdx-integration.schema.json."""
    top_req = set(SCHEMA["required"])
    assert set(record.keys()) == top_req, f"{label}: top-level keys mismatch"
    assert record["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert record["collection"] == SCHEMA["properties"]["collection"]["const"]

    claim = record["claim"]
    claim_schema = SCHEMA["properties"]["claim"]
    claim_props = claim_schema["properties"]
    assert set(claim.keys()) == set(claim_schema["required"]), f"{label}: claim keys mismatch"

    _assert_uuid_str(claim["claim_id"], f"{label}.claim_id")
    assert claim["subject_kind"] in claim_props["subject_kind"]["enum"]
    assert isinstance(claim["subject_id"], str) and len(claim["subject_id"]) >= 1
    assert claim["claim_origin"] in claim_props["claim_origin"]["enum"]
    assert claim["spdx_field"] in claim_props["spdx_field"]["enum"]

    source = claim["source"]
    src_schema = claim_props["source"]
    assert isinstance(source, dict)
    assert set(source.keys()) == set(src_schema["required"]), f"{label}: source keys mismatch"
    assert isinstance(source["source_id"], str) and len(source["source_id"]) >= 1
    assert source["document_namespace"] is None or isinstance(source["document_namespace"], str)
    _assert_iso_utc(source["recorded_at"], f"{label}.source.recorded_at")

    assert claim["expression_raw"] is None or isinstance(claim["expression_raw"], str)
    assert claim["license_list_version"] == claim_props["license_list_version"]["const"]
    assert claim["assertion_kind"] in claim_props["assertion_kind"]["enum"]
    assert isinstance(claim["canonical"], str) and len(claim["canonical"]) >= 1
    assert claim["tree"] is None or isinstance(claim["tree"], dict)

    operators = claim["operators"]
    op_schema = claim_props["operators"]
    assert isinstance(operators, dict)
    assert set(operators.keys()) == set(op_schema["required"])
    for op_key in op_schema["required"]:
        assert type(operators[op_key]) is int and operators[op_key] >= 0

    ident_item_schema = claim_props["identifiers"]["items"]
    assert isinstance(claim["identifiers"], list)
    for ident in claim["identifiers"]:
        assert isinstance(ident, dict)
        assert set(ident_item_schema["required"]) <= set(ident.keys())
        assert ident["type"] in ident_item_schema["properties"]["type"]["enum"]
        assert ident["status"] in ident_item_schema["properties"]["status"]["enum"]

    assert claim["list_status"] in claim_props["list_status"]["enum"]
    assert isinstance(claim["contains_document_scoped_refs"], bool)
    assert claim["permission"] == claim_props["permission"]["const"] == "not_verified"


def _strip_expect(operation: dict[str, Any]) -> dict[str, Any]:
    return {k: copy.deepcopy(v) for k, v in operation.items() if not k.startswith("expect")}


def _result_view(result: dict[str, Any]) -> dict[str, Any]:
    return result.get("parsed") or (result.get("record") or {}).get("claim") or {}


def _assert_operation_result(
    result: dict[str, Any],
    operation: dict[str, Any],
    label: str,
) -> None:
    assert result["disposition"] == operation["expect"], f"{label}: {result}"
    if operation["expect"] == "refused":
        assert "record" not in result, label
        assert "parsed" not in result, label
        if "expect_reason" in operation:
            assert result["reason"] == operation["expect_reason"], label
        return

    assert result["reason"] == "ok", label
    if operation["operation"] == "record_expression":
        assert "record" in result, label
        _assert_record_conforms_to_schema(result["record"], label)
        assert result["record"]["claim"]["expression_raw"] == operation.get("expression"), label
    else:
        assert "parsed" in result, label

    view = _result_view(result)
    assert view["license_list_version"] == spdx_mod.LICENSE_LIST_VERSION, label
    assert view["permission"] == "not_verified", label

    for key, expected_value in operation.get("expect_fields", {}).items():
        assert view.get(key) == expected_value, f"{label}: field {key}={view.get(key)!r}"

    if "expect_tree" in operation:
        assert view.get("tree") == operation["expect_tree"], f"{label}: tree mismatch"


def _minimal_record_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "record_expression",
        "target_collection": "software_catalog",
        "subject_kind": "package",
        "subject_id": "pkg:npm/synthetic-example-pkg",
        "claim_origin": "submitted",
        "spdx_field": "declared",
        "expression": "MIT",
        "source": {
            "source_id": "synthetic-spdx-example-1",
            "document_namespace": SYNTHETIC_NS,
            "recorded_at": "2026-01-01T00:00:00Z",
        },
    }
    op.update(overrides)
    return op


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        LIST_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        LICENSING_MODULE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_path.is_file(), f"missing deliverable/reference: {required_path}"

    this_file = Path(__file__).resolve()
    matches = list((ROOT / "tests").rglob(this_file.name))
    assert matches == [this_file], f"basename {this_file.name} is not globally unique: {matches}"

    for guarded_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "integration",
        ROOT / "tests" / "fixtures" / "uad" / "software-catalog",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        if guarded_dir.is_dir():
            init_files = list(guarded_dir.rglob("__init__.py"))
            assert init_files == [], f"unexpected __init__.py under {guarded_dir}: {init_files}"


def test_offline_stdlib_only_imports_and_no_real_secrets() -> None:
    for mod_path in (MODULE_PATH, LICENSING_MODULE_PATH):
        mod_imports = _imported_top_level_modules(mod_path)
        assert mod_imports.isdisjoint(FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline imports in {mod_path}: {mod_imports & FORBIDDEN_OFFLINE_IMPORTS}"
        )

    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert "socket" in test_imports  # used only for _block_network monkeypatch
    assert (test_imports - {"socket"}).isdisjoint(FORBIDDEN_OFFLINE_IMPORTS)

    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, LIST_PATH, Path(__file__).resolve()):
        raw = text_path.read_text(encoding="utf-8")
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert rx.search(raw) is None, f"secret-like pattern matched in {text_path}"

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    walked_keys = _walk_keys(FIXTURE)
    assert walked_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"unexpected credential keys in fixture: {walked_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_fixture_digest_metadata_and_st01_coverage() -> None:
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2 == EXPECTED_FIXTURE_SHA256

    assert FIXTURE["fixture_id"] == "uad.spdx-integration.v1"
    assert FIXTURE["contract_version"] == spdx_mod.CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == spdx_mod.COLLECTION == "software_catalog"
    assert FIXTURE["license_list_version"] == spdx_mod.LICENSE_LIST_VERSION == "3.29.0"
    assert FIXTURE["input_contract"] and FIXTURE["output_shape"]

    actual_ids = tuple(case["case_id"] for case in FIXTURE["cases"])
    assert len(actual_ids) == len(set(actual_ids)), "duplicate case_id in fixture"
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(FLATTENED_OPERATIONS) == 49

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "spdx-integration.json" in prompt_text
    assert "spdx-integration.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text


def test_schema_and_pinned_spdx_list_match_module_contract() -> None:
    assert SCHEMA["properties"]["contract_version"]["const"] == spdx_mod.CONTRACT_VERSION
    assert SCHEMA["properties"]["collection"]["const"] == spdx_mod.COLLECTION
    claim_props = SCHEMA["properties"]["claim"]["properties"]
    assert tuple(claim_props["subject_kind"]["enum"]) == spdx_mod.SUBJECT_KINDS
    assert tuple(claim_props["claim_origin"]["enum"]) == spdx_mod.CLAIM_ORIGINS
    assert tuple(claim_props["spdx_field"]["enum"]) == spdx_mod.SPDX_FIELDS
    assert claim_props["license_list_version"]["const"] == spdx_mod.LICENSE_LIST_VERSION
    assert claim_props["permission"]["const"] == "not_verified"

    source = SPDX_LIST["source"]
    assert SPDX_LIST["license_list_version"] == "3.29.0"
    assert source["tag"] == "v3.29.0"
    assert len(source["commit"]) == 40
    assert len(SPDX_LIST["grammar"]["commit"]) == 40
    assert len(SPDX_LIST["licenses"]) == source["files"]["json/licenses.json"]["entries"] == 740
    assert len(SPDX_LIST["exceptions"]) == source["files"]["json/exceptions.json"]["entries"] == 86
    assert sum(1 for dep in SPDX_LIST["licenses"].values() if dep) == 32
    assert sum(1 for dep in SPDX_LIST["exceptions"].values() if dep) == 1
    assert all(len(f["sha256"]) == 64 for f in source["files"].values())


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_sequential(case_id: str) -> None:
    """Replay every operation of each planned case in order against a fresh store."""
    case = CASES_BY_ID[case_id]
    store = SpdxClaimStore()

    for idx, operation in enumerate(case["operations"]):
        before_claims = copy.deepcopy(store.claims)
        result = store.apply(_strip_expect(operation))
        label = f"{case_id}[{idx}]"
        _assert_operation_result(result, operation, label)

        if operation["expect"] == "refused":
            assert store.claims == before_claims, f"{label}: refused op mutated store"
        elif operation["operation"] == "parse":
            assert store.claims == before_claims, f"{label}: parse op mutated store"
        else:
            assert len(store.claims) == len(before_claims) + 1, label

    if "expect_claim_count" in case:
        assert len(store.claims) == case["expect_claim_count"], case_id


@pytest.mark.parametrize(
    ("case_id", "op_index", "operation"),
    FLATTENED_OPERATIONS,
    ids=[f"{cid}#{idx:02d}" for cid, idx, _op in FLATTENED_OPERATIONS],
)
def test_replay_individual_operation_isolated(
    case_id: str,
    op_index: int,
    operation: dict[str, Any],
) -> None:
    """Replay each of the 49 fixture operations in isolation (seeding duplicate prerequisite)."""
    store = SpdxClaimStore()
    if operation.get("expect_reason") == "duplicate_claim":
        seed_res = store.apply(_strip_expect(CASES_BY_ID[case_id]["operations"][0]))
        assert seed_res["disposition"] == "accepted"

    before_claims = copy.deepcopy(store.claims)
    result = store.apply(_strip_expect(operation))
    _assert_operation_result(result, operation, f"{case_id}#{op_index:02d}")
    if operation["expect"] == "refused":
        assert store.claims == before_claims


def test_fixture_accepted_expressions_round_trip_and_deterministic_replay() -> None:
    checked = 0
    first_pass: list[tuple[str, int, dict[str, Any]]] = []
    second_pass: list[tuple[str, int, dict[str, Any]]] = []

    for pass_out in (first_pass, second_pass):
        for case in FIXTURE["cases"]:
            store = SpdxClaimStore()
            for idx, op in enumerate(case["operations"]):
                res = store.apply(_strip_expect(op))
                pass_out.append((case["case_id"], idx, res))
                if pass_out is first_pass and res["disposition"] == "accepted":
                    view = _result_view(res)
                    if view["assertion_kind"] == "expression":
                        policy = {"unknown_id": "flag", "deprecated_id": "flag"}
                        scope = view["identifiers"][0].get("scope", "")
                        ns = (
                            scope.removeprefix("document:")
                            if scope.startswith("document:")
                            else SYNTHETIC_NS
                        )
                        reparsed = parse_expression(view["canonical"], policy, ns)
                        assert reparsed["canonical"] == view["canonical"]
                        assert reparsed["tree"] == view["tree"]
                        assert reparsed["operators"] == view["operators"]
                        assert reparsed["identifiers"] == view["identifiers"]
                        assert reparsed["list_status"] == view["list_status"]
                        assert (
                            reparsed["contains_document_scoped_refs"]
                            == view["contains_document_scoped_refs"]
                        )
                        checked += 1

    assert checked >= 15
    assert first_pass == second_pass


# ------------------------------------------------------------------ ST01 invariants & edge cases


def test_mixed_precedence_associativity_case_rules_and_malformed_inputs() -> None:
    # WITH binds tighter than AND, which binds tighter than OR
    parsed = parse_expression("MIT OR Apache-2.0 WITH LLVM-exception AND BSD-3-Clause")
    assert parsed["canonical"] == "MIT OR Apache-2.0 WITH LLVM-exception AND BSD-3-Clause"
    assert parsed["operators"] == {"AND": 1, "OR": 1, "WITH": 1}
    assert parsed["tree"] == {
        "type": "or",
        "args": [
            {"type": "license", "id": "MIT", "or_later": False, "status": "listed"},
            {
                "type": "and",
                "args": [
                    {
                        "type": "with",
                        "license": {
                            "type": "license",
                            "id": "Apache-2.0",
                            "or_later": False,
                            "status": "listed",
                        },
                        "exception": {
                            "type": "exception",
                            "id": "LLVM-exception",
                            "status": "listed",
                        },
                    },
                    {"type": "license", "id": "BSD-3-Clause", "or_later": False, "status": "listed"},
                ],
            },
        ],
    }

    # Redundant outer parens collapse; parens around OR under AND remain
    collapsed = parse_expression("((MIT AND BSD-3-Clause)) AND Apache-2.0")
    assert collapsed["canonical"] == "MIT AND BSD-3-Clause AND Apache-2.0"
    assert collapsed["operators"] == {"AND": 2, "OR": 0, "WITH": 0}

    # Lowercase operators and identifiers normalize cleanly
    lowered = parse_expression("mit or (apache-2.0 and bsd-3-clause)")
    assert lowered["canonical"] == "MIT OR Apache-2.0 AND BSD-3-Clause"

    # Mixed-case operators and syntactic errors refuse with malformed_expression
    malformed_inputs: list[Any] = [
        "",
        "   ",
        None,
        123,
        "MIT\nAND Apache-2.0",
        "MIT " + ("OR MIT " * 700),
        "MIT Or Apache-2.0",
        "MIT wItH LLVM-exception",
        "AND MIT",
        "MIT OR",
        "MIT Apache-2.0",
        "()",
        "(MIT",
        "MIT)",
        "MIT++",
        "MIT +",
    ]
    for bad in malformed_inputs:
        if bad is None:
            # None is whole-field NOASSERTION, not malformed
            assert parse_expression(bad)["assertion_kind"] == "no_assertion"
            continue
        with pytest.raises(SpdxRefused) as exc:
            parse_expression(bad)
        assert exc.value.reason == "malformed_expression", bad

    # Deep nesting past MAX_DEPTH refuses with expression_too_deep
    with pytest.raises(SpdxRefused) as depth_exc:
        parse_expression("(" * (spdx_mod.MAX_DEPTH + 1) + "MIT" + ")" * (spdx_mod.MAX_DEPTH + 1))
    assert depth_exc.value.reason == "expression_too_deep"


def test_with_exception_and_addition_ref_edge_cases() -> None:
    # DocumentRef-scoped AdditionRef works without local document_namespace
    ext_add = parse_expression("GPL-2.0-only WITH DocumentRef-synthetic-1:AdditionRef-Custom-1")
    assert ext_add["canonical"] == "GPL-2.0-only WITH DocumentRef-synthetic-1:AdditionRef-Custom-1"
    assert ext_add["contains_document_scoped_refs"] is True
    assert ext_add["identifiers"][1] == {
        "type": "addition_ref",
        "ref": "AdditionRef-Custom-1",
        "scope": "external:DocumentRef-synthetic-1",
        "status": "document_scoped",
    }

    # Local AdditionRef without document_namespace fails closed
    with pytest.raises(SpdxRefused) as missing_ns:
        parse_expression("GPL-2.0-only WITH AdditionRef-Local-Only")
    assert missing_ns.value.reason == "missing_document_namespace"

    # Unknown exception refused by default, flagged when unknown_id == "flag"
    with pytest.raises(SpdxRefused) as unk_exc:
        parse_expression("MIT WITH Synthetic-Unknown-Exception")
    assert unk_exc.value.reason == "unknown_exception_id"

    flagged_exc = parse_expression(
        "MIT WITH Synthetic-Unknown-Exception",
        policy={"unknown_id": "flag"},
    )
    assert flagged_exc["list_status"] == "contains_unknown"
    assert flagged_exc["identifiers"][1] == {
        "type": "exception",
        "id": "Synthetic-Unknown-Exception",
        "status": "unknown",
    }

    # Malformed AdditionRef tokens
    for bad_add in (
        "MIT WITH AdditionRef-",
        "MIT WITH additionref-lower",
        "MIT WITH AdditionRef-bad_underscore",
        "MIT WITH DocumentRef-x:LicenseRef-y",
    ):
        with pytest.raises(SpdxRefused) as exc:
            parse_expression(bad_add, document_namespace=SYNTHETIC_NS)
        assert exc.value.reason == "malformed_additionref", bad_add


def test_licenseref_document_scoping_and_malformed_refs() -> None:
    p1 = parse_expression("LicenseRef-Example-1", document_namespace="https://synthetic.invalid/doc-a")
    p2 = parse_expression("LicenseRef-Example-1", document_namespace="https://synthetic.invalid/doc-b")
    assert p1["identifiers"][0]["scope"] == "document:https://synthetic.invalid/doc-a"
    assert p2["identifiers"][0]["scope"] == "document:https://synthetic.invalid/doc-b"
    assert p1["identifiers"][0]["scope"] != p2["identifiers"][0]["scope"]
    assert p1["list_status"] == "all_listed"
    assert p1["contains_document_scoped_refs"] is True

    # External DocumentRef succeeds without local document_namespace
    ext = parse_expression("DocumentRef-synth-ext:LicenseRef-Custom-2")
    assert ext["identifiers"][0]["scope"] == "external:DocumentRef-synth-ext"

    for bad_ref in (
        "LicenseRef-",
        "LicenseRef-invalid_char",
        "licenseref-case",
        "DocumentRef-synth:",
        "DocumentRef-:LicenseRef-1",
        "DocumentRef-synth:AdditionRef-1",
        "AdditionRef-1",
    ):
        with pytest.raises(SpdxRefused) as exc:
            parse_expression(bad_ref, document_namespace=SYNTHETIC_NS)
        assert exc.value.reason == "malformed_licenseref", bad_ref


def test_noassertion_none_and_licensing_handoff_never_grant_permission() -> None:
    licensing_store = licensing_mod.LicensingStore()

    for raw_val, expected_kind, expected_canonical, expected_lic_kind in (
        ("NOASSERTION", "no_assertion", "NOASSERTION", "missing"),
        (None, "no_assertion", "NOASSERTION", "missing"),
        ("NONE", "no_license_information", "NONE", "missing"),
        ("MIT AND Apache-2.0", "expression", "MIT AND Apache-2.0", "declared"),
    ):
        parsed = parse_expression(raw_val)
        assert parsed["assertion_kind"] == expected_kind
        assert parsed["canonical"] == expected_canonical
        assert parsed["permission"] == "not_verified"
        if expected_kind != "expression":
            assert parsed["tree"] is None
            assert parsed["list_status"] == "not_applicable"
            assert parsed["operators"] == {"AND": 0, "OR": 0, "WITH": 0}
            assert parsed["identifiers"] == []
            assert to_licensing_declared_license(parsed) == {}
        else:
            assert to_licensing_declared_license(parsed) == {"spdx": "MIT AND Apache-2.0"}

        handoff = licensing_store.apply(
            {
                "operation": "submit_claim",
                "license_claim_id": f"lc-synth-{expected_kind}-{len(licensing_store.claims)}",
                "product_id": "prod-synthetic-spdx",
                "source": "observed",
                "declared_license": to_licensing_declared_license(parsed),
            }
        )
        assert handoff["disposition"] == "accepted"
        assert handoff["claim"]["license_kind"] == expected_lic_kind
        assert handoff["claim"]["redistribution_decision"]["decision"] == "held"

    for embedded in (
        "NOASSERTION OR MIT",
        "MIT AND NONE",
        "NOASSERTION WITH LLVM-exception",
        "NONE WITH Classpath-exception-2.0",
    ):
        with pytest.raises(SpdxRefused) as exc:
            parse_expression(embedded)
        assert exc.value.reason == "special_value_in_expression", embedded

    for lower_special in ("noassertion", "none"):
        with pytest.raises(SpdxRefused) as exc:
            parse_expression(lower_special)
        assert exc.value.reason == "unknown_license_id", lower_special


def test_unknown_and_deprecated_policy_matrix() -> None:
    # Default policy: unknown refused, deprecated flagged
    with pytest.raises(SpdxRefused) as unk_def:
        parse_expression("Synthetic-Missing-1.0")
    assert unk_def.value.reason == "unknown_license_id"

    dep_def = parse_expression("GPL-2.0+")
    assert dep_def["list_status"] == "contains_deprecated"
    assert dep_def["identifiers"] == [
        {"type": "license", "id": "GPL-2.0", "status": "deprecated", "or_later": True}
    ]

    # When both unknown and deprecated are flagged, unknown takes precedence in list_status
    combined = parse_expression(
        "GPL-2.0+ OR Synthetic-Missing-1.0",
        policy={"unknown_id": "flag", "deprecated_id": "flag"},
    )
    assert combined["list_status"] == "contains_unknown"
    assert [i["status"] for i in combined["identifiers"]] == ["deprecated", "unknown"]

    # Refusing deprecated rejects GPL-2.0+
    with pytest.raises(SpdxRefused) as dep_ref:
        parse_expression("GPL-2.0+", policy={"deprecated_id": "refuse"})
    assert dep_ref.value.reason == "deprecated_license_id"

    # Invalid policy choices or unknown policy keys fail closed
    for bad_policy in (
        {"unknown_id": "ignore"},
        {"deprecated_id": "allow"},
        {"extra_key": "flag"},
    ):
        with pytest.raises(SpdxRefused) as pol_exc:
            parse_expression("MIT", policy=bad_policy)
        assert pol_exc.value.reason == "invalid_policy"


def test_claim_store_boundaries_forbidden_keys_and_refusals() -> None:
    store = SpdxClaimStore()

    # Submitted, observed, inferred, and declared vs concluded stay distinct claims
    for origin in spdx_mod.CLAIM_ORIGINS:
        for spdx_field in spdx_mod.SPDX_FIELDS:
            res = store.apply(
                _minimal_record_op(
                    claim_origin=origin,
                    spdx_field=spdx_field,
                    expression="Apache-2.0 OR MIT",
                )
            )
            assert res["disposition"] == "accepted"
            _assert_record_conforms_to_schema(res["record"], f"{origin}:{spdx_field}")

    assert len(store.claims) == 6
    before_claims = copy.deepcopy(store.claims)

    # Duplicate exact claim is refused without mutation
    dup = store.apply(_minimal_record_op(expression="apache-2.0 or mit"))
    assert dup == {"disposition": "refused", "reason": "duplicate_claim"}

    # Collection boundary
    for bad_coll in ("user_data", "hardware_catalog", "", None):
        res = store.apply(_minimal_record_op(target_collection=bad_coll))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Forbidden keys at top-level and nested paths
    for forbidden_key in ("tenant_id", "device_uuid", "installed_on", "serial_number", "user_id"):
        top_res = store.apply(_minimal_record_op(**{forbidden_key: "synthetic-placeholder"}))
        assert top_res["disposition"] == "refused"
        assert top_res["reason"] == "forbidden_installation_or_tenant_data"
        assert forbidden_key in top_res["forbidden_fields"]

        nested_res = store.apply(
            _minimal_record_op(
                source={
                    "source_id": "synthetic-spdx-example-1",
                    "document_namespace": SYNTHETIC_NS,
                    "recorded_at": "2026-01-01T00:00:00Z",
                    "meta": {forbidden_key: "synthetic-placeholder"},
                }
            )
        )
        assert nested_res["disposition"] == "refused"
        assert nested_res["reason"] == "forbidden_installation_or_tenant_data"
        assert forbidden_key in nested_res["forbidden_fields"]

    # Invalid subject, origin, spdx_field, source, and unknown operation
    invalid_cases: list[tuple[dict[str, Any], str]] = [
        (_minimal_record_op(subject_kind="device"), "invalid_subject"),
        (_minimal_record_op(subject_id=""), "invalid_subject"),
        (_minimal_record_op(claim_origin="guessed"), "invalid_claim_origin"),
        (_minimal_record_op(spdx_field="effective"), "invalid_spdx_field"),
        (
            _minimal_record_op(
                source={
                    "source_id": " ",
                    "document_namespace": SYNTHETIC_NS,
                    "recorded_at": "2026-01-01T00:00:00Z",
                }
            ),
            "invalid_source",
        ),
        (
            _minimal_record_op(
                source={
                    "source_id": "synthetic-1",
                    "document_namespace": SYNTHETIC_NS,
                    "recorded_at": "2026-01-01T00:00:00+00:00",
                }
            ),
            "invalid_source",
        ),
        ({"operation": "approve_permission", "target_collection": "software_catalog"}, "unknown_operation"),
    ]
    for bad_op, expected_reason in invalid_cases:
        res = store.apply(bad_op)
        assert res["disposition"] == "refused"
        assert res["reason"] == expected_reason

    assert store.claims == before_claims


class TestWeakenedParserNegativeControls:
    """Verify weakened parser behaviors are caught by the fixture replay."""

    @staticmethod
    def _fixture_has_failure() -> bool:
        for case in FIXTURE["cases"]:
            store = SpdxClaimStore()
            for idx, op in enumerate(case["operations"]):
                try:
                    _assert_operation_result(
                        store.apply(_strip_expect(op)),
                        op,
                        f"{case['case_id']}[{idx}]",
                    )
                except AssertionError:
                    return True
        return False

    def test_equal_precedence_breaks_fixture(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def flat_or_and(self):
            node = self.with_expr()
            while spdx_mod._OPERATORS.get(self.peek()) in ("AND", "OR"):
                op = spdx_mod._OPERATORS[self.take()].lower()
                node = {"type": op, "args": [node, self.with_expr()]}
            return node

        monkeypatch.setattr(spdx_mod._Parser, "or_expr", flat_or_and)
        assert self._fixture_has_failure()

    def test_dropping_document_scope_breaks_fixture(self, monkeypatch: pytest.MonkeyPatch) -> None:
        orig_ref = spdx_mod._Parser._ref

        def global_ref(self, token, kind):
            node = orig_ref(self, token, kind)
            node["scope"] = "global"
            return node

        monkeypatch.setattr(spdx_mod._Parser, "_ref", global_ref)
        assert self._fixture_has_failure()

    def test_noassertion_as_normal_license_breaks_fixture(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(spdx_mod, "_SPECIAL", ())
        monkeypatch.setitem(spdx_mod._LICENSES, "noassertion", ("NOASSERTION", False))
        assert self._fixture_has_failure()

    def test_ignoring_policy_breaks_fixture(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            spdx_mod._Parser,
            "_status",
            lambda self, deprecated, known, what: (
                "unknown" if not known else ("deprecated" if deprecated else "listed")
            ),
        )
        assert self._fixture_has_failure()
