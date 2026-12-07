"""Offline contract tests for UAD-E10-WP13-T01-ST01 (#743).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/licensing-metadata.json`` against the real
licensing metadata module at
``schemas/software-catalog/licensing-metadata/licensing_metadata.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero secrets, and
  deterministic SHA-256 fixture digest.
- Replays all 15 planned ST01/T01 fixture cases (``LM-001`` through ``LM-015``)
  under mocked offline socket, subprocess, and file-open guards and asserts exact
  dispositions, refusal reasons, forbidden keys, and claim states.
- Verifies ST01 invariants and edge cases against ``LicensingStore`` and
  ``find_forbidden_keys``:
  * Package declared ``MIT`` vs source ``custom`` license keeps declared claim
    immutable while storing ``concluded_review`` separately with ``held``.
  * Missing license, unknown license, and marketing-label-only claims hold
    redistribution decisions with no auto-approval path.
  * ``public_access: true`` is never equated with a grant; ``view_claim``
    preserves ``claim_text_ref``, ``source_revision``, and ``attribution``.
  * ``submitted``, ``observed``, and ``inferred`` claims stay distinct.
  * Tenant, device, installation, serial, and user keys are refused at any depth.
  * Every documented refusal code fails closed without mutating store state.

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
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

SCHEMA_DIR = ROOT / "schemas" / "software-catalog" / "licensing-metadata"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "licensing-metadata.json"
)
MODULE_PATH = SCHEMA_DIR / "licensing_metadata.py"
SCHEMA_PATH = SCHEMA_DIR / "licensing-metadata.schema.json"
PARENT_TEST_PATH = SCHEMA_DIR / "test_licensing_metadata.py"
README_PATH = SCHEMA_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "licensing-metadata.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP13-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP13-T01.md"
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


_LM_MOD = _load_module("uad_e10_wp13_st01_licensing_metadata", MODULE_PATH)

COLLECTION: str = _LM_MOD.COLLECTION
CONTRACT_VERSION: str = _LM_MOD.CONTRACT_VERSION
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _LM_MOD.FORBIDDEN_KEY_SUBSTRINGS
VALID_DECISIONS: tuple[str, ...] = _LM_MOD.VALID_DECISIONS
VALID_LICENSE_KINDS: tuple[str, ...] = _LM_MOD.VALID_LICENSE_KINDS
VALID_SOURCES: tuple[str, ...] = _LM_MOD.VALID_SOURCES
LicensingStore = _LM_MOD.LicensingStore
find_forbidden_keys = _LM_MOD.find_forbidden_keys

EXPECTED_CASE_NAMES = (
    "LM-001-DECLARED-MIT-ACCEPTED",
    "LM-002-PUBLIC-ACCESS-NOT-A-GRANT",
    "LM-003-SUBMITTED-OBSERVED-INFERRED-DISTINCT",
    "LM-004-REVIEW-SPLITS-DECLARED-CONCLUDED",
    "LM-005-UNKNOWN-LICENSE-HOLDS-DECISION",
    "LM-006-MISSING-LICENSE",
    "LM-007-MARKETING-LABEL-NOT-LICENSE",
    "LM-008-DECISION-AFTER-REVIEW",
    "LM-009-DECISION-WITHOUT-REVIEW-REFUSED",
    "LM-010-INSTALLATION-KEYS-REFUSED",
    "LM-011-TENANT-SERIAL-NESTED-REFUSED",
    "LM-012-ATTRIBUTION-AND-REVISION-TRACEABLE",
    "LM-013-INVALID-SOURCE-REFUSED",
    "LM-014-REVIEW-MATCH-NO-AUTO-APPROVAL",
    "LM-015-EXPLICIT-DENIAL",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "subprocess", "ftplib", "ssl", "smtplib"}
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

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Execute LicensingStore.apply offline with socket, subprocess, and open blocked."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess call")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        return store.apply(copy.deepcopy(operation))


def _assert_claim_conforms_to_contract(claim: dict[str, Any]) -> None:
    """Assert an accepted licensing claim satisfies schema-declared types and enums."""
    schema_props = SCHEMA["properties"]
    for req_key in SCHEMA["required"]:
        assert req_key in claim, f"missing required claim key: {req_key}"

    id_pattern = schema_props["license_claim_id"]["pattern"]
    assert isinstance(claim["license_claim_id"], str)
    assert re.fullmatch(id_pattern, claim["license_claim_id"])
    assert isinstance(claim["product_id"], str) and len(claim["product_id"]) >= 1
    assert claim["source"] in schema_props["source"]["enum"]
    assert claim["license_kind"] in VALID_LICENSE_KINDS
    assert isinstance(claim["public_access"], bool)

    declared = claim["declared_license"]
    declared_props = schema_props["declared_license"]["properties"]
    assert isinstance(declared, dict)
    assert set(declared) <= set(declared_props)
    for field_name in ("spdx", "custom_text_ref", "marketing_label"):
        assert declared[field_name] is None or isinstance(declared[field_name], str)

    assert isinstance(claim["attribution"], list)
    assert all(isinstance(entry, str) for entry in claim["attribution"])
    assert claim["source_revision"] is None or isinstance(claim["source_revision"], str)
    assert claim["claim_text_ref"] is None or isinstance(claim["claim_text_ref"], str)

    decision_obj = claim["redistribution_decision"]
    decision_props = schema_props["redistribution_decision"]["properties"]
    assert isinstance(decision_obj, dict)
    assert decision_obj["decision"] in decision_props["decision"]["enum"]
    for opt_str in ("reason", "actor", "at"):
        assert decision_obj[opt_str] is None or isinstance(decision_obj[opt_str], str)

    review = claim["concluded_review"]
    if review is not None:
        review_props = schema_props["concluded_review"]["properties"]
        assert isinstance(review, dict)
        assert isinstance(review["review_id"], str) and review["review_id"].startswith("rev-")
        assert review["license_claim_id"] == claim["license_claim_id"]
        assert review["reviewer"] is None or isinstance(review["reviewer"], str)
        assert review["at"] is None or isinstance(review["at"], str)
        concluded = review["concluded"]
        concluded_props = review_props["concluded"]["properties"]
        assert isinstance(concluded, dict)
        assert concluded["license_kind"] in concluded_props["license_kind"]["enum"]
        assert isinstance(review["attribution"], list)
        assert all(isinstance(entry, str) for entry in review["attribution"])

    assert find_forbidden_keys(claim) == []


def _assert_op_expectation(
    case_name: str, position: int, result: dict[str, Any], expect: dict[str, Any]
) -> None:
    """Verify exact disposition, reason, and expected claim assertions for one operation."""
    assert result["disposition"] == expect["disposition"], f"{case_name} op[{position}]"
    assert result["reason"] == expect.get("reason", "ok"), f"{case_name} op[{position}]"

    if expect["disposition"] == "refused":
        assert "claim" not in result, f"{case_name} op[{position}]"
        return

    claim = result["claim"]
    _assert_claim_conforms_to_contract(claim)

    if "decision" in expect:
        assert claim["redistribution_decision"]["decision"] == expect["decision"], case_name
    if "license_kind" in expect:
        assert claim["license_kind"] == expect["license_kind"], case_name
    if "declared_spdx" in expect:
        assert claim["declared_license"]["spdx"] == expect["declared_spdx"], case_name
    if "concluded_kind" in expect:
        assert claim["concluded_review"]["concluded"]["license_kind"] == expect["concluded_kind"], (
            case_name
        )
    if "declared_spdx_still" in expect:
        assert claim["declared_license"]["spdx"] == expect["declared_spdx_still"], case_name
    if "public_access_is_not_a_grant" in expect:
        assert result["public_access_is_not_a_grant"] is expect["public_access_is_not_a_grant"], (
            case_name
        )
    if "source_revision" in expect:
        assert claim["source_revision"] == expect["source_revision"], case_name
    if "claim_text_ref" in expect:
        assert claim["claim_text_ref"] == expect["claim_text_ref"], case_name
    if "attribution" in expect:
        assert claim["attribution"] == expect["attribution"], case_name


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay all ops in one fixture case sequentially against a fresh LicensingStore."""
    store = LicensingStore()
    results: list[dict[str, Any]] = []
    case_name = case["name"]
    assert len(case["ops"]) == len(case["expects"]) > 0, case_name
    for position, (operation, expect) in enumerate(zip(case["ops"], case["expects"])):
        before_claims = copy.deepcopy(store.claims)
        before_counters = copy.deepcopy(store.review_counters)
        result = _apply_offline(store, operation)
        _assert_op_expectation(case_name, position, result, expect)
        if result["disposition"] == "refused":
            assert store.claims == before_claims, f"{case_name} op[{position}] mutated claims"
            assert store.review_counters == before_counters, (
                f"{case_name} op[{position}] mutated counters"
            )
        results.append(result)
    return results


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_zero_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_offline_stdlib_only_and_zero_secrets() -> None:
    stdlib_names = sys.stdlib_module_names
    module_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(module_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"non-stdlib import {alias.name}"
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, f"non-stdlib import {node.module}"
            assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {node.module}"

    for text_path in (FIXTURE_PATH, SCHEMA_PATH, MODULE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


# --------------------------------------------------- fixture metadata, digest & docs


def test_fixture_metadata_digest_docs_and_determinism() -> None:
    assert FIXTURE["fixture_id"] == "uad.licensing-metadata.v1"
    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    actual_names = tuple(case["name"] for case in CASES)
    assert actual_names == EXPECTED_CASE_NAMES
    assert len(CASES_BY_NAME) == len(EXPECTED_CASE_NAMES)

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b

    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert set(SCHEMA["properties"]["source"]["enum"]) == set(VALID_SOURCES)
    assert set(SCHEMA["properties"]["redistribution_decision"]["properties"]["decision"]["enum"]) == set(
        VALID_DECISIONS
    )
    assert (
        set(
            SCHEMA["properties"]["concluded_review"]["properties"]["concluded"]["properties"][
                "license_kind"
            ]["enum"]
        )
        == set(VALID_LICENSE_KINDS)
    )

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "licensing-metadata.json" in prompt_text
    assert "licensing-metadata.json" in doc_text
    for case_name in EXPECTED_CASE_NAMES:
        prefix = case_name.split("-", 2)
        case_short_id = f"{prefix[0]}-{prefix[1]}"
        assert case_short_id in doc_text, f"{case_short_id} missing from {DOC_PATH}"
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    run_1 = {case["name"]: _replay_case(case) for case in CASES}
    run_2 = {case["name"]: _replay_case(case) for case in CASES}
    assert run_1 == run_2


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_replay_fixture_case_and_expected_outcomes(case_name: str) -> None:
    case = CASES_BY_NAME[case_name]
    results = _replay_case(case)

    if case_name == "LM-003-SUBMITTED-OBSERVED-INFERRED-DISTINCT":
        claim_ids = [r["claim"]["license_claim_id"] for r in results]
        sources = [r["claim"]["source"] for r in results]
        product_ids = {r["claim"]["product_id"] for r in results}
        assert claim_ids == ["lc-syn-3a", "lc-syn-3b", "lc-syn-3c"]
        assert sources == ["submitted", "observed", "inferred"]
        assert product_ids == {"prod-syn-c"}
    elif case_name == "LM-004-REVIEW-SPLITS-DECLARED-CONCLUDED":
        assert results[1]["claim"]["license_kind"] == "declared"
        assert results[1]["claim"]["declared_license"]["spdx"] == "MIT"
        assert results[1]["claim"]["concluded_review"]["concluded"]["custom_text_ref"] == (
            "licenses/custom-syn-4.txt"
        )
    elif case_name == "LM-010-INSTALLATION-KEYS-REFUSED":
        assert results[0] == {
            "disposition": "refused",
            "reason": "forbidden_keys_found",
            "keys": ["installed_count"],
        }
    elif case_name == "LM-011-TENANT-SERIAL-NESTED-REFUSED":
        assert results[0] == {
            "disposition": "refused",
            "reason": "forbidden_keys_found",
            "keys": ["tenant_id", "unit_serial"],
        }


# ----------------------------------------------------------- ST01 invariants & edge cases


def test_st01_declared_vs_concluded_and_no_auto_approval_invariants() -> None:
    store = LicensingStore()

    # Precedence of declared classification: spdx > custom_text_ref > marketing_label > missing.
    submitted = _apply_offline(
        store,
        {
            "operation": "submit_claim",
            "license_claim_id": "lc-example-mit-custom",
            "product_id": "prod-example-1",
            "source": "submitted",
            "declared_license": {"spdx": "MIT", "marketing_label": "Free Community"},
            "public_access": True,
            "source_revision": "rev-example-1",
            "claim_text_ref": "licenses/example-mit.txt",
            "attribution": ["Example Author"],
        },
    )
    assert submitted["disposition"] == "accepted"
    assert submitted["claim"]["license_kind"] == "declared"
    assert submitted["claim"]["public_access"] is True
    assert submitted["claim"]["redistribution_decision"]["decision"] == "held"

    # Reviewing as custom, unknown, missing, or matching declared never mutates declaration or auto-approves.
    reviewed = _apply_offline(
        store,
        {
            "operation": "record_review",
            "license_claim_id": "lc-example-mit-custom",
            "reviewer": "rev-example",
            "at": "2026-03-01T00:00:00Z",
            "concluded": {
                "license_kind": "custom",
                "custom_text_ref": "licenses/example-custom.txt",
                "note": "source carries custom terms",
            },
            "attribution": ["Reviewer Attribution"],
        },
    )
    assert reviewed["disposition"] == "accepted"
    claim = reviewed["claim"]
    assert claim["declared_license"] == {
        "spdx": "MIT",
        "custom_text_ref": None,
        "marketing_label": "Free Community",
    }
    assert claim["license_kind"] == "declared"
    assert claim["attribution"] == ["Example Author"]
    assert claim["concluded_review"]["review_id"] == "rev-1"
    assert claim["concluded_review"]["attribution"] == ["Reviewer Attribution"]
    assert claim["concluded_review"]["concluded"]["license_kind"] == "custom"
    assert claim["redistribution_decision"]["decision"] == "held"

    # Missing, custom, and marketing-label-only declarations all start held.
    for cid, declared, expected_kind in (
        ("lc-example-custom", {"custom_text_ref": "licenses/c.txt"}, "custom"),
        ("lc-example-mkt", {"marketing_label": "Community Free"}, "marketing_label_only"),
        ("lc-example-none", {}, "missing"),
    ):
        res = _apply_offline(
            store,
            {
                "operation": "submit_claim",
                "license_claim_id": cid,
                "product_id": "prod-example-2",
                "source": "observed",
                "declared_license": declared,
                "public_access": True,
            },
        )
        assert res["disposition"] == "accepted"
        assert res["claim"]["license_kind"] == expected_kind
        assert res["claim"]["redistribution_decision"]["decision"] == "held"

    # Explicit decision transitions work only after review (approved -> denied -> held).
    for decision_value in ("approved", "denied", "held"):
        dec = _apply_offline(
            store,
            {
                "operation": "set_decision",
                "license_claim_id": "lc-example-mit-custom",
                "decision": decision_value,
                "reason": f"explicit {decision_value}",
                "actor": "rev-example",
                "at": "2026-03-02T00:00:00Z",
            },
        )
        assert dec["disposition"] == "accepted"
        assert dec["claim"]["redistribution_decision"]["decision"] == decision_value


def test_st01_forbidden_keys_at_any_depth_and_all_refusal_codes() -> None:
    assert FORBIDDEN_KEY_SUBSTRINGS == ("tenant", "device", "install", "serial", "user")
    assert find_forbidden_keys(
        {
            123: {"Tenant-ID": "t-test"},
            "nested": [
                [{"Device_UUID": "d-test"}],
                {"custom_install_path": "/opt/test", "hostSerial": "S-TEST", "user_email": "x"},
            ],
            "declared_license": {"spdx": "MIT"},
        }
    ) == ["Device_UUID", "Tenant-ID", "custom_install_path", "hostSerial", "user_email"]

    store = LicensingStore()
    base_submit = {
        "operation": "submit_claim",
        "license_claim_id": "lc-edge-1",
        "product_id": "prod-edge-1",
        "source": "submitted",
        "declared_license": {"spdx": "MIT"},
        "public_access": False,
    }

    # invalid_shape on submit_claim
    for bad_submit in (
        {**base_submit, "license_claim_id": ""},
        {**base_submit, "license_claim_id": "lc/bad space"},
        {**base_submit, "product_id": ""},
        {**base_submit, "declared_license": "MIT"},
        {**base_submit, "declared_license": None},
    ):
        assert _apply_offline(store, bad_submit) == {
            "disposition": "refused",
            "reason": "invalid_shape",
        }

    # invalid_source
    for bad_source in ("guessed", "", None):
        assert _apply_offline(store, {**base_submit, "source": bad_source}) == {
            "disposition": "refused",
            "reason": "invalid_source",
        }

    # forbidden_keys_found inside declared_license or nested list
    forged = copy.deepcopy(base_submit)
    forged["declared_license"] = {"spdx": "MIT", "device_note": "synthetic-device"}
    res_forbidden = _apply_offline(store, forged)
    assert res_forbidden == {
        "disposition": "refused",
        "reason": "forbidden_keys_found",
        "keys": ["device_note"],
    }
    assert "lc-edge-1" not in store.claims

    # Seed valid claim, then verify duplicate_claim, unknown_claim, review & decision refusals.
    assert _apply_offline(store, base_submit)["disposition"] == "accepted"
    assert _apply_offline(store, base_submit) == {
        "disposition": "refused",
        "reason": "duplicate_claim",
    }

    for op_name in ("record_review", "set_decision", "view_claim"):
        assert _apply_offline(
            store, {"operation": op_name, "license_claim_id": "lc-nonexistent"}
        ) == {"disposition": "refused", "reason": "unknown_claim"}

    assert _apply_offline(
        store,
        {
            "operation": "set_decision",
            "license_claim_id": "lc-edge-1",
            "decision": "held",
            "reason": "not reviewed",
            "actor": "rev-test",
            "at": "2026-03-01T00:00:00Z",
        },
    ) == {"disposition": "refused", "reason": "decision_without_review"}

    assert _apply_offline(
        store,
        {
            "operation": "record_review",
            "license_claim_id": "lc-edge-1",
            "reviewer": "rev-test",
            "at": "2026-03-01T00:00:00Z",
            "concluded": "not-a-dict",
        },
    ) == {"disposition": "refused", "reason": "invalid_shape"}

    assert _apply_offline(
        store,
        {
            "operation": "record_review",
            "license_claim_id": "lc-edge-1",
            "reviewer": "rev-test",
            "at": "2026-03-01T00:00:00Z",
            "concluded": {"license_kind": "auto_approved"},
        },
    ) == {"disposition": "refused", "reason": "invalid_license_kind"}

    assert store.review_counters == {}

    ok_review = _apply_offline(
        store,
        {
            "operation": "record_review",
            "license_claim_id": "lc-edge-1",
            "reviewer": "rev-test",
            "at": "2026-03-01T00:00:00Z",
            "concluded": {"license_kind": "declared", "spdx": "MIT"},
        },
    )
    assert ok_review["disposition"] == "accepted"

    assert _apply_offline(
        store,
        {
            "operation": "record_review",
            "license_claim_id": "lc-edge-1",
            "reviewer": "rev-test-2",
            "at": "2026-03-02T00:00:00Z",
            "concluded": {"license_kind": "declared", "spdx": "MIT"},
        },
    ) == {"disposition": "refused", "reason": "duplicate_review"}

    assert _apply_offline(
        store,
        {
            "operation": "set_decision",
            "license_claim_id": "lc-edge-1",
            "decision": "auto_approved",
            "reason": "invalid",
            "actor": "rev-test",
            "at": "2026-03-02T00:00:00Z",
        },
    ) == {"disposition": "refused", "reason": "invalid_decision"}

    assert _apply_offline(
        store, {"operation": "auto_approve_all", "license_claim_id": "lc-edge-1"}
    ) == {"disposition": "refused", "reason": "unknown_operation"}
