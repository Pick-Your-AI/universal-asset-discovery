"""Offline contract tests for UAD-E10-WP23-T01-ST01 (#753).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/catalog-verification.json`` against the
real contract module at
``schemas/software-catalog/catalog-verification/catalog_verification.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest.
- Replays all 6 planned ST01/T01 fixture cases
  (``paired_matching_source_digests``, ``paired_mismatching_source_digests``,
  ``competing_license_declarations``, ``incomplete_version_match``,
  ``unsupported_claims_recorded_independently``, and
  ``claim_origins_distinct_and_refusals``) under mocked offline socket,
  subprocess, and file-open guards and verifies exact expected outcomes,
  blocking reasons, schema conformance, and non-mutation on refusals.
- Verifies ST01 invariants and edge cases against ``CatalogVerificationStore``
  and ``find_forbidden_keys``:
  * Paired matching source digests across distinct non-inferred sources verify
    with exact sources, ``version_id``, ``build_id``, and reviewer decision.
  * Paired mismatching source digests block verification while keeping separate
    scopes independent (``source_archive`` never merges with ``artifact``).
  * Competing license declarations keep all claims side by side, refuse
    unselected or inferred license selections, and preserve all competing
    declarations in the verified record once a reviewer selects one.
  * Incomplete version matches (``variant_unspecified``), uncatalogued
    versions, missing licenses, and competing versions leave ``version_id``,
    ``build_id``, and unknown license values ``null`` without auto-filling.
  * Unsupported fields, invalid values, and missing-scope claims are recorded
    independently in ``unsupported_claims`` and never feed verified fields.
  * Claim origins (``submitted``, ``observed``, ``inferred``) stay distinct,
    signatures stay ``recorded_not_verified``, ``software_catalog`` collection
    boundaries and deep tenant/device/installation/serial/user refusals fail
    closed, and promoted #731 ingestion stage IDs trace into verified records.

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
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

SCHEMA_DIR = ROOT / "schemas" / "software-catalog" / "catalog-verification"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "catalog-verification.json"
)
MODULE_PATH = SCHEMA_DIR / "catalog_verification.py"
SCHEMA_PATH = SCHEMA_DIR / "catalog-verification.schema.json"
PARENT_TEST_PATH = SCHEMA_DIR / "test_catalog_verification.py"
README_PATH = SCHEMA_DIR / "README.md"
INGESTION_MODULE_PATH = (
    ROOT / "schemas" / "software-catalog" / "catalog-ingestion" / "catalog_ingestion.py"
)
VERSION_MATCHER_PATH = (
    ROOT / "packages" / "uad_software_version_matching" / "software_version_matching.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "catalog-verification.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP23-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP23-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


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


_CV_MOD = _load_module("uad_e10_wp23_st01_catalog_verification", MODULE_PATH)

CLAIM_ORIGINS: tuple[str, ...] = _CV_MOD.CLAIM_ORIGINS
COLLECTION: str = _CV_MOD.COLLECTION
CONTRACT_VERSION: str = _CV_MOD.CONTRACT_VERSION
DECISIONS: tuple[str, ...] = _CV_MOD.DECISIONS
DIGEST_COVERAGE: tuple[str, ...] = _CV_MOD.DIGEST_COVERAGE
EVIDENCE_ORIGINS: tuple[str, ...] = _CV_MOD.EVIDENCE_ORIGINS
SUPPORTED_FIELDS: tuple[str, ...] = _CV_MOD.SUPPORTED_FIELDS
CatalogVerificationStore = _CV_MOD.CatalogVerificationStore
find_forbidden_keys = _CV_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "paired_matching_source_digests",
    "paired_mismatching_source_digests",
    "competing_license_declarations",
    "incomplete_version_match",
    "unsupported_claims_recorded_independently",
    "claim_origins_distinct_and_refusals",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "subprocess",
        "urllib",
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

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Execute CatalogVerificationStore.apply offline with socket, subprocess, and open blocked."""
    with (
        unittest.mock.patch(
            "socket.socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch(
            "subprocess.run", side_effect=AssertionError("unexpected subprocess call")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        return store.apply(copy.deepcopy(operation))


def _conforms_to_schema(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate stored review record against catalog-verification.schema.json."""
    if "$ref" in schema:
        ref_name = schema["$ref"].rsplit("/", 1)[-1]
        schema = SCHEMA["$defs"][ref_name]
    types = schema.get("type")
    if types is not None:
        type_map = {
            "object": dict,
            "array": list,
            "string": str,
            "boolean": bool,
            "null": type(None),
            "integer": int,
        }
        allowed = types if isinstance(types, list) else [types]
        if not any(
            isinstance(value, type_map[t]) and not (t == "integer" and isinstance(value, bool))
            for t in allowed
        ):
            return [f"{path}: expected type {allowed}, got {type(value).__name__}"]
    errors: list[str] = []
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum {schema['enum']}")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: {value!r} != const {schema['const']!r}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            errors.append(f"{path}: {value!r} failed pattern {schema['pattern']}")
        if schema.get("format") == "date-time" and not ISO_DT_RE.fullmatch(value):
            errors.append(f"{path}: {value!r} is not ISO-8601 UTC date-time")
    if isinstance(value, dict):
        for req_key in schema.get("required", []):
            if req_key not in value:
                errors.append(f"{path}.{req_key}: missing required property")
        if schema.get("additionalProperties") is False:
            allowed_props = schema.get("properties", {})
            for key in value:
                if key not in allowed_props:
                    errors.append(f"{path}.{key}: unexpected property")
        for key, subschema in schema.get("properties", {}).items():
            if key in value:
                errors.extend(_conforms_to_schema(value[key], subschema, f"{path}.{key}"))
    if isinstance(value, list) and "items" in schema:
        for idx, item in enumerate(value):
            errors.extend(_conforms_to_schema(item, schema["items"], f"{path}[{idx}]"))
    return errors


def _review_view(result: dict[str, Any]) -> dict[str, Any]:
    review = result.get("review")
    if not review:
        return {}
    return {
        **review,
        "digest_status": {
            f"{d['scope']['artifact_id']}/{d['scope']['covers']}": d["status"]
            for d in review["digests"]
        },
        "license_status": review["license"]["status"],
        "license_value": review["license"]["value"],
        "license_declaration_ids": [d["claim_id"] for d in review["license"]["declarations"]],
        "signature_status": [s["status"] for s in review["signatures"]],
        "unsupported": [[u["claim_id"], u["reason"]] for u in review["unsupported_claims"]],
        "version_status": review["version"]["status"],
        "version_id": review["version"]["version_id"],
        "version": {
            k: review["version"][k]
            for k in ("status", "version_id", "build_id", "match_outcome", "match_method")
        },
    }


def _replay_case(case: dict[str, Any]) -> tuple[CatalogVerificationStore, list[dict[str, Any]]]:
    """Replay every operation in a single fixture case offline on a fresh store."""
    store = CatalogVerificationStore()
    steps: list[dict[str, Any]] = []
    for idx, operation in enumerate(case["operations"]):
        before = copy.deepcopy(store.reviews)
        payload = {k: copy.deepcopy(v) for k, v in operation.items() if not k.startswith("expect")}
        result = copy.deepcopy(_apply_offline(store, payload))
        after = copy.deepcopy(store.reviews)
        steps.append(
            {
                "op_index": idx,
                "operation": copy.deepcopy(operation),
                "result": result,
                "state_mutated": after != before,
            }
        )
    return store, steps


def _replay_all_cases() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for case in CASES:
        store, steps = _replay_case(case)
        out[case["case_id"]] = {"reviews": copy.deepcopy(store.reviews), "steps": steps}
    return out


_REPLAY_BY_ID: dict[str, dict[str, Any]] = _replay_all_cases()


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


def _base_catalog() -> dict[str, list[dict[str, Any]]]:
    return {
        "versions": [
            {
                "version_id": "v-2.1.3",
                "product_id": "prod-syn-widget",
                "raw_version": "2.1.3",
                "ecosystem": "semver",
            },
            {
                "version_id": "v-2.2.0",
                "product_id": "prod-syn-widget",
                "raw_version": "2.2.0",
                "ecosystem": "semver",
            },
        ],
        "builds": [
            {
                "build_id": "b-2.1.3-amd64",
                "version_id": "v-2.1.3",
                "architecture": "amd64",
            }
        ],
    }


def _base_claims() -> list[dict[str, Any]]:
    return [
        {
            "claim_id": "c-ver-pub",
            "field": "version",
            "value": "2.1.3",
            "claim_origin": "submitted",
            "source_id": "synthetic-publisher-feed",
            "recorded_at": "2026-01-01T00:00:00Z",
        },
        {
            "claim_id": "c-ver-mir",
            "field": "version",
            "value": "2.1.3",
            "claim_origin": "observed",
            "source_id": "synthetic-mirror-scan",
            "recorded_at": "2026-01-01T00:00:00Z",
        },
        {
            "claim_id": "c-build-mir",
            "field": "build",
            "value": "b-2.1.3-amd64",
            "claim_origin": "observed",
            "source_id": "synthetic-mirror-scan",
            "recorded_at": "2026-01-01T00:00:00Z",
        },
        {
            "claim_id": "c-dig-pub",
            "field": "digest",
            "value": "sha256:" + "a" * 64,
            "claim_origin": "submitted",
            "source_id": "synthetic-publisher-feed",
            "recorded_at": "2026-01-01T00:00:00Z",
            "scope": {"artifact_id": "widget-2.1.3-amd64.tar.gz", "covers": "artifact"},
        },
        {
            "claim_id": "c-dig-mir",
            "field": "digest",
            "value": "sha256:" + "a" * 64,
            "claim_origin": "observed",
            "source_id": "synthetic-mirror-scan",
            "recorded_at": "2026-01-01T00:00:00Z",
            "scope": {"artifact_id": "widget-2.1.3-amd64.tar.gz", "covers": "artifact"},
        },
        {
            "claim_id": "c-lic-pub",
            "field": "license",
            "value": "MIT",
            "claim_origin": "submitted",
            "source_id": "synthetic-publisher-feed",
            "recorded_at": "2026-01-01T00:00:00Z",
        },
    ]


def _build_op(review_id: str = "rv-test-1", claims: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "operation": "build_evidence",
        "target_collection": COLLECTION,
        "review_id": review_id,
        "subject": {"product_id": "prod-syn-widget", "ecosystem": "semver"},
        "catalog": _base_catalog(),
        "claims": _base_claims() if claims is None else claims,
    }


# ------------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        INGESTION_MODULE_PATH,
        VERSION_MATCHER_PATH,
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
        SCHEMA_DIR,
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets() -> None:
    allowed_non_stdlib = {"pytest", "uad_software_version_matching"}
    for py_path in (MODULE_PATH, PARENT_TEST_PATH, Path(__file__).resolve()):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        bad = sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)
        assert not bad, f"forbidden offline import in {py_path}: {bad}"
        non_stdlib = sorted(
            mod
            for mod in imported
            if mod not in sys.stdlib_module_names
            and mod not in allowed_non_stdlib
            and mod != "catalog_verification"
        )
        assert not non_stdlib, f"non-stdlib import in {py_path}: {non_stdlib}"

    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, DOC_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert pat.search(content) is None, f"secret pattern {pat.pattern} matched in {text_path}"

    assert (_walk_keys(FIXTURE) & FORBIDDEN_CREDENTIAL_KEYS) == set()


def test_fixture_metadata_digest_and_st01_coverage() -> None:
    assert FIXTURE["fixture_id"] == "uad.catalog-verification.v1"
    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert set(FIXTURE["input_contract"].keys()) == {"build_evidence", "decide", "verified_record"}
    assert set(FIXTURE["output_shape"].keys()) == {
        "build_evidence",
        "decide",
        "verified_record",
        "refusal",
    }

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"].strip(), case["case_id"]
        assert isinstance(case["disposition"], str) and case["disposition"].strip(), case["case_id"]
        assert isinstance(case["operations"], list) and len(case["operations"]) >= 1, case["case_id"]
        for idx, op in enumerate(case["operations"]):
            assert op["expect"] in {"accepted", "refused"}, f"{case['case_id']}[{idx}]"
            if op["expect"] == "refused":
                assert isinstance(op.get("expect_reason"), str) and op["expect_reason"], (
                    f"{case['case_id']}[{idx}] missing expect_reason"
                )

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    readme_text = README_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-verification.json" in prompt_text
    assert "catalog-verification.json" in parent_prompt_text
    assert "catalog-verification.json" in doc_text
    assert "catalog-verification.json" in readme_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    # Deterministic SHA-256 fixture digest & deterministic replay across independent runs.
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert HEX64_RE.fullmatch(digest_1)

    second_replay = _replay_all_cases()
    assert second_replay == _REPLAY_BY_ID


# ------------------------------------------------------------------ parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_exact_outcomes_and_schema(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    replay = _REPLAY_BY_ID[case_id]
    steps = replay["steps"]
    assert len(steps) == len(case["operations"])

    for step in steps:
        idx = step["op_index"]
        op = step["operation"]
        result = step["result"]
        label = f"{case_id}[{idx}]"

        assert result["disposition"] == op["expect"], f"{label}: {result}"
        if op["expect"] == "refused":
            assert step["state_mutated"] is False, f"{label}: refused op mutated state"
            assert "review" not in result and "verified" not in result, label
        if "expect_reason" in op:
            assert result["reason"] == op["expect_reason"], f"{label}: {result}"
        if "expect_blocking" in op:
            assert result.get("blocking") == op["expect_blocking"], f"{label}: {result}"

        view = _review_view(result)
        for key, expected_value in op.get("expect_fields", {}).items():
            assert view.get(key) == expected_value, f"{label} field {key}"

        verified = result.get("verified") or {}
        for key, expected_value in op.get("expect_verified", {}).items():
            assert verified.get(key) == expected_value, f"{label} verified.{key}"

        if "expect_verified_license" in op:
            lic = verified["license"]
            got = {
                "value": lic["value"],
                "selected_claim_id": lic["selected_claim_id"],
                "competing_ids": [d["claim_id"] for d in lic["competing_declarations"]],
            }
            assert got == op["expect_verified_license"], label

        if "expect_verified_unsupported" in op:
            got_ids = [u["claim_id"] for u in verified["unsupported_claims"]]
            assert got_ids == op["expect_verified_unsupported"], label

    if "expect_review_count" in case:
        assert len(replay["reviews"]) == case["expect_review_count"], case_id

    for review_id, record in replay["reviews"].items():
        assert _conforms_to_schema(record, SCHEMA) == [], f"{case_id}/{review_id}"
        assert find_forbidden_keys(record) == [], f"{case_id}/{review_id}"


# ------------------------------------------------------------------ ST01 invariant checks


def test_case1_paired_matching_digests_and_verified_record_lineage() -> None:
    replay = _REPLAY_BY_ID["paired_matching_source_digests"]
    steps = replay["steps"]

    review_after_build = steps[0]["result"]["review"]
    assert review_after_build["state"] == "pending_review"
    assert review_after_build["blocking"] == []
    assert review_after_build["version"]["version_id"] == "v-2.1.3"
    assert review_after_build["version"]["build_id"] == "b-2.1.3-amd64"
    assert review_after_build["signatures"] == [
        {
            "scope": {
                "artifact_id": "widget-2.1.3-amd64.tar.gz",
                "covers": "artifact",
                "signer_key_id": "synthetic-key-01",
            },
            "status": "recorded_not_verified",
            "sources": [
                {
                    "claim_id": "c-sig-pub",
                    "source_id": "synthetic-publisher-feed",
                    "claim_origin": "submitted",
                    "recorded_at": "2026-01-01T00:00:00Z",
                    "ingestion_stage_id": None,
                }
            ],
        }
    ]

    verified = steps[2]["result"]["verified"]
    assert verified["review_id"] == "rv-match"
    assert verified["subject"] == {"product_id": "prod-syn-widget", "ecosystem": "semver"}
    assert verified["version_id"] == "v-2.1.3"
    assert verified["build_id"] == "b-2.1.3-amd64"
    assert [s["source_id"] for s in verified["digests"][0]["sources"]] == [
        "synthetic-mirror-scan",
        "synthetic-publisher-feed",
    ]
    assert verified["digests"][0]["sources"][1]["ingestion_stage_id"] == "stage-1"
    assert SHA256_RE.fullmatch(verified["digests"][0]["digest"])
    assert verified["signatures"][0]["status"] == "recorded_not_verified"
    assert verified["decision"]["decision"] == "verified"
    assert verified["decision"]["reviewer"] == "synthetic-reviewer-1"

    assert steps[3]["result"] == {"disposition": "refused", "reason": "already_decided"}
    assert steps[3]["state_mutated"] is False


def test_case2_paired_mismatching_digests_and_scope_isolation() -> None:
    replay = _REPLAY_BY_ID["paired_mismatching_source_digests"]
    steps = replay["steps"]

    digests_by_scope = {
        (d["scope"]["artifact_id"], d["scope"]["covers"]): d
        for d in steps[0]["result"]["review"]["digests"]
    }
    artifact = digests_by_scope[("widget-2.1.3-amd64.tar.gz", "artifact")]
    src_archive = digests_by_scope[("widget-2.1.3-src.tar.gz", "source_archive")]

    assert artifact["status"] == "mismatch"
    assert artifact["digest"] is None
    assert len(artifact["values"]) == 2
    assert src_archive["status"] == "single_source"
    assert src_archive["digest"] is None

    assert steps[1]["result"]["disposition"] == "refused"
    assert steps[1]["result"]["reason"] == "cannot_verify"
    assert steps[2]["result"]["review"]["decision"]["note"] == "ask the publisher to re-sign"
    assert steps[3]["result"] == {
        "disposition": "refused",
        "reason": "not_verified",
        "state": "needs_more_evidence",
    }


def test_case3_competing_licenses_preserve_all_and_refuse_inferred_selection() -> None:
    replay = _REPLAY_BY_ID["competing_license_declarations"]
    steps = replay["steps"]

    lic_build = steps[0]["result"]["review"]["license"]
    assert lic_build["status"] == "competing"
    assert lic_build["value"] is None
    assert lic_build["selected_claim_id"] is None
    assert [d["claim_origin"] for d in lic_build["declarations"]] == [
        "inferred",
        "observed",
        "submitted",
    ]

    assert steps[1]["result"]["reason"] == "cannot_verify"
    assert steps[2]["result"]["reason"] == "invalid_license_selection"
    assert steps[3]["result"]["review"]["license"]["value"] == "MIT"
    assert steps[3]["result"]["review"]["license"]["selected_claim_id"] == "c-lic-pub"

    verified_lic = steps[4]["result"]["verified"]["license"]
    assert verified_lic["value"] == "MIT"
    assert verified_lic["selected_claim_id"] == "c-lic-pub"
    assert [s["claim_id"] for s in verified_lic["sources"]] == ["c-lic-pub"]
    assert [d["claim_id"] for d in verified_lic["competing_declarations"]] == [
        "c-lic-heu",
        "c-lic-mir",
        "c-lic-pub",
    ]


def test_case4_incomplete_unmatched_and_competing_versions_never_autofill() -> None:
    replay = _REPLAY_BY_ID["incomplete_version_match"]
    for review_id, record in replay["reviews"].items():
        review = record["review"]
        assert review["version"]["version_id"] is None, review_id
        assert review["version"]["build_id"] is None, review_id
        if review["license"]["status"] == "unknown":
            assert review["license"]["value"] is None
            assert review["license"]["selected_claim_id"] is None


def test_case5_unsupported_claims_never_pollute_supported_fields() -> None:
    replay = _REPLAY_BY_ID["unsupported_claims_recorded_independently"]
    verified = replay["steps"][2]["result"]["verified"]
    assert verified["version_id"] == "v-2.1.3"
    assert verified["build_id"] == "b-2.1.3-amd64"
    assert verified["signatures"] == []
    assert [
        (u["claim_id"], u["field"], u["reason"]) for u in verified["unsupported_claims"]
    ] == [
        ("c-audit", "security_audit_passed", "unsupported_field"),
        ("c-md5", "digest", "invalid_value"),
        ("c-sig-nokey", "signature", "missing_scope"),
    ]


def test_case6_inferred_origins_distinct_and_single_source_duplicate_guard() -> None:
    replay = _REPLAY_BY_ID["claim_origins_distinct_and_refusals"]
    digests = {
        (d["scope"]["artifact_id"], d["scope"]["covers"]): d
        for d in replay["steps"][0]["result"]["review"]["digests"]
    }
    assert digests[("widget-2.1.3-amd64.tar.gz", "artifact")]["status"] == "inferred_only"
    assert digests[("widget-2.1.3-amd64.tar.gz", "artifact")]["digest"] is None
    assert digests[("widget-2.1.3-src.tar.gz", "source_archive")]["status"] == "single_source"
    assert digests[("widget-2.1.3-src.tar.gz", "source_archive")]["digest"] is None

    # Two claims from the same non-inferred source_id must remain single_source, not match.
    store = CatalogVerificationStore()
    claims = [
        c
        for c in _base_claims()
        if c["claim_id"] != "c-dig-mir"
    ] + [
        {
            "claim_id": "c-dig-pub-dup-source",
            "field": "digest",
            "value": "sha256:" + "a" * 64,
            "claim_origin": "observed",
            "source_id": "synthetic-publisher-feed",
            "recorded_at": "2026-01-01T00:00:00Z",
            "scope": {"artifact_id": "widget-2.1.3-amd64.tar.gz", "covers": "artifact"},
        }
    ]
    res = _apply_offline(store, _build_op("rv-same-src", claims))
    assert res["disposition"] == "accepted"
    assert res["review"]["digests"][0]["status"] == "single_source"
    assert res["review"]["digests"][0]["digest"] is None
    assert "digest_single_source:widget-2.1.3-amd64.tar.gz/artifact" in res["review"]["blocking"]


def test_blocking_rules_for_missing_build_missing_digest_and_rejected_decision() -> None:
    store = CatalogVerificationStore()

    # Matched version without a build claim blocks verification with build_not_resolved.
    no_build_claims = [c for c in _base_claims() if c["field"] != "build"]
    res_no_build = _apply_offline(store, _build_op("rv-no-build", no_build_claims))
    assert res_no_build["disposition"] == "accepted"
    assert res_no_build["review"]["version"]["status"] == "matched"
    assert res_no_build["review"]["version"]["build_id"] is None
    assert res_no_build["review"]["blocking"] == ["build_not_resolved"]

    refuse_verify = _apply_offline(
        store,
        {
            "operation": "decide",
            "review_id": "rv-no-build",
            "reviewer": "synthetic-reviewer-1",
            "decision": "verified",
            "decided_at": "2026-01-02T00:00:00Z",
        },
    )
    assert refuse_verify == {
        "disposition": "refused",
        "reason": "cannot_verify",
        "blocking": ["build_not_resolved"],
    }

    # Rejected is allowed even with blocking reasons, and verified_record refuses it.
    reject_res = _apply_offline(
        store,
        {
            "operation": "decide",
            "review_id": "rv-no-build",
            "reviewer": "synthetic-reviewer-1",
            "decision": "rejected",
            "decided_at": "2026-01-02T00:00:00Z",
            "note": "missing build evidence",
        },
    )
    assert reject_res["disposition"] == "accepted"
    assert reject_res["review"]["state"] == "rejected"
    assert _apply_offline(store, {"operation": "verified_record", "review_id": "rv-no-build"}) == {
        "disposition": "refused",
        "reason": "not_verified",
        "state": "rejected",
    }

    # Missing digests blocks verification with digest_missing.
    no_digest_claims = [c for c in _base_claims() if c["field"] != "digest"]
    res_no_digest = _apply_offline(store, _build_op("rv-no-digest", no_digest_claims))
    assert res_no_digest["review"]["blocking"] == ["digest_missing"]


def test_unsupported_claim_reason_variants_and_competing_builds() -> None:
    store = CatalogVerificationStore()
    claims = _base_claims() + [
        {
            "claim_id": "c-empty-lic",
            "field": "license",
            "value": "   ",
            "claim_origin": "submitted",
            "source_id": "synthetic-publisher-feed",
            "recorded_at": "2026-01-01T00:00:00Z",
        },
        {
            "claim_id": "c-bad-covers",
            "field": "digest",
            "value": "sha256:" + "b" * 64,
            "claim_origin": "submitted",
            "source_id": "synthetic-publisher-feed",
            "recorded_at": "2026-01-01T00:00:00Z",
            "scope": {"artifact_id": "widget-2.1.3-amd64.tar.gz", "covers": "changelog"},
        },
        {
            "claim_id": "c-build-alt",
            "field": "build",
            "value": "b-2.1.3-arm64",
            "claim_origin": "observed",
            "source_id": "synthetic-other-scan",
            "recorded_at": "2026-01-01T00:00:00Z",
        },
    ]
    res = _apply_offline(store, _build_op("rv-edge-claims", claims))
    assert res["disposition"] == "accepted"
    review = res["review"]
    assert [(u["claim_id"], u["reason"]) for u in review["unsupported_claims"]] == [
        ("c-bad-covers", "missing_scope"),
        ("c-empty-lic", "invalid_value"),
    ]
    assert review["version"]["status"] == "competing"
    assert "version_competing" in review["blocking"]


@pytest.mark.parametrize(
    "bad_op,expected_reason",
    [
        ({"operation": "unknown_op", "target_collection": COLLECTION}, "unknown_operation"),
        (
            {**_build_op("rv-col"), "target_collection": "hardware_catalog"},
            "forbidden_target_collection",
        ),
        (
            {**_build_op("rv-col"), "target_collection": "user_data"},
            "forbidden_target_collection",
        ),
        (
            {**_build_op("rv-tenant"), "tenant_id": "t-synthetic-1"},
            "forbidden_installation_or_tenant_data",
        ),
        (
            {
                **_build_op("rv-serial"),
                "subject": {
                    "product_id": "prod-syn-widget",
                    "ecosystem": "semver",
                    "serial_number": "SYNTH-SERIAL-0001",
                },
            },
            "forbidden_installation_or_tenant_data",
        ),
        (
            {
                **_build_op("rv-user"),
                "claims": [{**_base_claims()[0], "user_id": "u-synthetic-1"}],
            },
            "forbidden_installation_or_tenant_data",
        ),
        (
            {**_build_op(""), },
            "invalid_review_shape",
        ),
        (
            {**_build_op("rv-no-prod"), "subject": {"product_id": "", "ecosystem": "semver"}},
            "invalid_review_shape",
        ),
        (
            {**_build_op("rv-empty-claims"), "claims": []},
            "missing_claims",
        ),
        (
            {**_build_op("rv-bad-claim"), "claims": ["not-a-dict"]},
            "invalid_claim_shape",
        ),
        (
            {
                **_build_op("rv-bad-dt"),
                "claims": [{**_base_claims()[0], "recorded_at": "2026-01-01"}],
            },
            "invalid_claim_shape",
        ),
        (
            {
                **_build_op("rv-bad-origin"),
                "claims": [{**_base_claims()[0], "claim_origin": "guessed"}],
            },
            "invalid_claim_origin",
        ),
        (
            {
                **_build_op("rv-dup-claim"),
                "claims": [_base_claims()[0], {**_base_claims()[0], "source_id": "other"}],
            },
            "duplicate_claim_id",
        ),
        (
            {
                **_build_op("rv-bad-cat"),
                "catalog": {
                    "versions": [
                        {
                            "version_id": "v-1",
                            "product_id": "prod-syn-widget",
                            "raw_version": "",
                            "ecosystem": "semver",
                        }
                    ],
                    "builds": [],
                },
            },
            "invalid_catalog:invalid_version_shape",
        ),
        (
            {
                "operation": "decide",
                "target_collection": COLLECTION,
                "review_id": "rv-nonexistent",
                "reviewer": "synthetic-reviewer-1",
                "decision": "verified",
                "decided_at": "2026-01-02T00:00:00Z",
            },
            "unknown_review",
        ),
        (
            {
                "operation": "verified_record",
                "target_collection": COLLECTION,
                "review_id": "rv-nonexistent",
            },
            "unknown_review",
        ),
    ],
)
def test_refusal_matrix_fails_closed_without_mutation(
    bad_op: dict[str, Any], expected_reason: str
) -> None:
    store = CatalogVerificationStore()
    before = copy.deepcopy(store.reviews)
    result = _apply_offline(store, bad_op)
    assert result["disposition"] == "refused"
    assert result["reason"] == expected_reason
    assert store.reviews == before


def test_decision_shape_and_license_selection_refusals_without_mutation() -> None:
    store = CatalogVerificationStore()
    assert _apply_offline(store, _build_op("rv-dec-refuse"))["disposition"] == "accepted"
    before = copy.deepcopy(store.reviews)

    for bad_decide in (
        {
            "operation": "decide",
            "review_id": "rv-dec-refuse",
            "reviewer": "",
            "decision": "verified",
            "decided_at": "2026-01-02T00:00:00Z",
        },
        {
            "operation": "decide",
            "review_id": "rv-dec-refuse",
            "reviewer": "synthetic-reviewer-1",
            "decision": "approved",
            "decided_at": "2026-01-02T00:00:00Z",
        },
        {
            "operation": "decide",
            "review_id": "rv-dec-refuse",
            "reviewer": "synthetic-reviewer-1",
            "decision": "verified",
            "decided_at": "invalid-dt",
        },
    ):
        res = _apply_offline(store, bad_decide)
        assert res == {"disposition": "refused", "reason": "invalid_decision_shape"}
        assert store.reviews == before

    bad_sel = _apply_offline(
        store,
        {
            "operation": "decide",
            "review_id": "rv-dec-refuse",
            "reviewer": "synthetic-reviewer-1",
            "decision": "verified",
            "decided_at": "2026-01-02T00:00:00Z",
            "selected_license_claim_id": "c-does-not-exist",
        },
    )
    assert bad_sel == {"disposition": "refused", "reason": "invalid_license_selection"}
    assert store.reviews == before


def test_promoted_ingestion_stage_lineage_preserved_in_verified_record() -> None:
    ingestion = sys.modules["uad_catalog_ingestion_for_verification"]
    staging = ingestion.CatalogIngestionStore()
    snapshot = {"version": "2.1.3", "license": "MIT"}
    checksum = hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    staged = staging.apply(
        {
            "operation": "ingest",
            "feed": {
                "rows": [
                    {
                        "publisher_id": "pub-syn",
                        "package_id": "prod-syn-widget",
                        "source_id": "synthetic-publisher-feed",
                        "source": "submitted",
                        "mapping_version": "1.0.0",
                        "snapshot": snapshot,
                        "checksum": checksum,
                        "provenance": {"version": "feed", "license": "feed"},
                        "consent": {"metadata_consent": True},
                        "redistribution_policy": {"authorized": True, "license": "MIT"},
                    }
                ]
            },
        }
    )
    stage_id = staged["stages"][0]["stage_id"]
    assert staging.apply({"operation": "promote", "stage_id": stage_id})["disposition"] == "accepted"

    build_op = _build_op("rv-lineage")
    for claim in build_op["claims"]:
        if claim["source_id"] == "synthetic-publisher-feed":
            claim["ingestion_stage_id"] = stage_id

    store = CatalogVerificationStore()
    assert _apply_offline(store, build_op)["disposition"] == "accepted"
    assert (
        _apply_offline(
            store,
            {
                "operation": "decide",
                "review_id": "rv-lineage",
                "reviewer": "synthetic-reviewer-1",
                "decision": "verified",
                "decided_at": "2026-01-02T00:00:00Z",
            },
        )["disposition"]
        == "accepted"
    )
    verified = _apply_offline(store, {"operation": "verified_record", "review_id": "rv-lineage"})[
        "verified"
    ]
    all_sources = (
        verified["version_sources"]
        + verified["digests"][0]["sources"]
        + verified["license"]["sources"]
    )
    pub_stage_ids = {
        s["ingestion_stage_id"]
        for s in all_sources
        if s["source_id"] == "synthetic-publisher-feed"
    }
    assert pub_stage_ids == {stage_id}


def test_negative_controls_weakened_rules_fail_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fixture_has_failure() -> bool:
        for case in CASES:
            _, steps = _replay_case(case)
            for step in steps:
                op = step["operation"]
                res = step["result"]
                if res["disposition"] != op["expect"]:
                    return True
                if "expect_reason" in op and res.get("reason") != op["expect_reason"]:
                    return True
                if "expect_blocking" in op and res.get("blocking") != op["expect_blocking"]:
                    return True
                view = _review_view(res)
                for key, val in op.get("expect_fields", {}).items():
                    if view.get(key) != val:
                        return True
        return False

    # 1. Treating inferred claims as evidence breaks inferred-only / license tests.
    with monkeypatch.context() as mp:
        mp.setattr(_CV_MOD, "EVIDENCE_ORIGINS", CLAIM_ORIGINS)
        assert _fixture_has_failure()

    # 2. Auto-selecting a competing license breaks competing_license_declarations.
    original_license = CatalogVerificationStore._license
    with monkeypatch.context() as mp:
        def _auto_select(claims: list[dict[str, Any]]) -> dict[str, Any]:
            res = original_license(claims)
            if res["declarations"]:
                res.update(status="consistent", value=res["declarations"][0]["value"])
            return res

        mp.setattr(CatalogVerificationStore, "_license", staticmethod(_auto_select))
        assert _fixture_has_failure()

    # 3. Auto-filling an incomplete version breaks incomplete_version_match.
    original_version = CatalogVerificationStore._version
    with monkeypatch.context() as mp:
        def _autofill_version(matcher, subject, version_claims, build_claims):
            res = original_version(matcher, subject, version_claims, build_claims)
            if res["status"] == "incomplete":
                res.update(status="matched", version_id="v-2.1.3", build_id="b-2.1.3-amd64")
            return res

        mp.setattr(CatalogVerificationStore, "_version", staticmethod(_autofill_version))
        assert _fixture_has_failure()

    # 4. Merging digest scopes breaks paired_mismatching_source_digests.
    original_digests = CatalogVerificationStore._digests
    with monkeypatch.context() as mp:
        mp.setattr(
            CatalogVerificationStore,
            "_digests",
            staticmethod(
                lambda claims: original_digests(
                    [dict(c, scope=dict(c["scope"], covers="artifact")) for c in claims]
                )
            ),
        )
        assert _fixture_has_failure()
