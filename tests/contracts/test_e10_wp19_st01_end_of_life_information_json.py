"""Offline contract tests for UAD-E10-WP19-T01-ST01 (#749).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/end-of-life-information.json`` against the
real module at ``schemas/software-catalog/end-of-life-information/end_of_life_information.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest.
- Replays all 12 planned fixture cases (90 operations total) sequentially and
  under mocked offline socket, subprocess, and file-open guards, checking exact
  dispositions, refusal reasons, forbidden fields, correction histories,
  resolutions, and conformance to ``end-of-life-information.schema.json``.
- Verifies ST01/T01 invariants and edge cases against ``EndOfLifeStore``,
  ``date_interval``, ``dates_agree``, and ``find_forbidden_keys``:
  * Unavailable EOL is ``unknown``; no default or inferred fill-in.
  * Year/month/day/instant granularities preserved; date-only values preserve
    stated timezone or ``null``; instants carry offsets and compare at UTC or
    wall-clock when mixed with date-only values.
  * Extended support is its own contract (requiring ``offering``) and date type
    (``end_of_extended_support``) and never answers standard-support queries;
    one release supports multiple independent contracts.
  * Published (``submitted``/``observed``) vs ``inferred`` claim origins stay
    distinct.
  * Non-overlapping published dates surface ``disputed`` with pairwise
    disagreement IDs; overlapping dates resolve to the narrowest interval.
  * Late corrections append chains from the same source and origin without
    mutating original records.
  * Scope specificity (``*``, specific edition/platform, ``null``) selects the
    most specific published claims while surfacing ``general_claims``.
  * All 30 documented refusal reasons fail closed without mutating state, and
    installation/device/tenant/user/serial keys are refused at any depth.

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

SCHEMA_DIR = ROOT / "schemas" / "software-catalog" / "end-of-life-information"
VERSIONS_DIR = ROOT / "schemas" / "software-catalog" / "versions"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "end-of-life-information.json"
)
MODULE_PATH = SCHEMA_DIR / "end_of_life_information.py"
SCHEMA_PATH = SCHEMA_DIR / "end-of-life-information.schema.json"
PARENT_TEST_PATH = SCHEMA_DIR / "test_end_of_life_information.py"
README_PATH = SCHEMA_DIR / "README.md"
VERSIONS_MODULE_PATH = VERSIONS_DIR / "software_versions.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "end-of-life-information.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP19-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP19-T01.md"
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


_EOL_MOD = _load_module("uad_e10_wp19_st01_end_of_life_information", MODULE_PATH)
_VER_MOD = _load_module("uad_e10_wp19_st01_software_versions", VERSIONS_MODULE_PATH)

COLLECTION: str = _EOL_MOD.COLLECTION
CONTRACT_VERSION: str = _EOL_MOD.CONTRACT_VERSION
CONTRACT_KINDS: tuple[str, ...] = _EOL_MOD.CONTRACT_KINDS
DATE_TYPES: tuple[str, ...] = _EOL_MOD.DATE_TYPES
DATE_TYPES_BY_KIND: dict[str, set[str]] = _EOL_MOD.DATE_TYPES_BY_KIND
GRANULARITIES: tuple[str, ...] = _EOL_MOD.GRANULARITIES
VALID_CLAIM_ORIGINS: tuple[str, ...] = _EOL_MOD.VALID_CLAIM_ORIGINS
EndOfLifeStore = _EOL_MOD.EndOfLifeStore
date_interval = _EOL_MOD.date_interval
dates_agree = _EOL_MOD.dates_agree
find_forbidden_keys = _EOL_MOD.find_forbidden_keys
FORBIDDEN_KEYS: set[str] = _VER_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _VER_MOD.FORBIDDEN_KEY_SUBSTRINGS

EXPECTED_FIXTURE_SHA256 = "36f415c25fec11758f4a8c6f838864a56bd2976fae9cca6355f8231d133ebf2a"

EXPECTED_CASE_IDS = (
    "year_only_date_stays_a_year",
    "year_and_day_in_that_year_agree",
    "year_and_day_outside_it_disagree",
    "extended_offering_is_not_standard_support",
    "late_correction_keeps_history",
    "same_release_distinct_support_contracts",
    "unavailable_date_is_unknown",
    "inferred_claims_stay_separate",
    "edition_and_platform_scope",
    "timezone_and_instant",
    "malformed_dates_refused",
    "installation_data_refused",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

SYNTHETIC_PRODUCT_ID = "7c1a2b3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
SYNTHETIC_VERSION_ID = "5e7c2a9b-3d4f-4b6a-8e1d-9c3f5a7b2e64"

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Execute EndOfLifeStore.apply offline with socket, subprocess, and open blocked."""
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


def _strip_expect(operation: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in operation.items() if not k.startswith("expect")}


def _compare_result(result: dict[str, Any], expect: dict[str, Any]) -> dict[str, Any]:
    got: dict[str, Any] = {"disposition": result["disposition"], "reason": result["reason"]}
    if "forbidden_fields" in expect:
        got["forbidden_fields"] = result.get("forbidden_fields")
    if "resolution" in expect:
        res = result["record"]["resolution"]
        got["resolution"] = {
            "status": res["status"],
            "date": res["date"],
            "claims": [c["claim_id"] for c in res["claims"]],
            "disagreements": res["disagreements"],
            "inferred": [c["claim_id"] for c in res["inferred"]],
            "general_claims": [c["claim_id"] for c in res["general_claims"]],
        }
        if "decided_by" in res:
            got["resolution"]["decided_by"] = res["decided_by"]
    return got


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[tuple[dict[str, Any], dict[str, Any]]]]:
    store = EndOfLifeStore()
    outcomes: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for op in case["operations"]:
        result = _apply_offline(store, _strip_expect(op))
        outcomes.append((op, result))
    return store, outcomes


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


def _assert_date_conforms(date_obj: dict[str, Any], label: str) -> None:
    date_def = SCHEMA["$defs"]["date"]
    assert isinstance(date_obj, dict), label
    assert set(date_obj.keys()) == set(date_def["required"]), label
    granularity = date_obj["granularity"]
    assert granularity in date_def["properties"]["granularity"]["enum"], label
    value = date_obj["value"]
    assert isinstance(value, str), label
    tz = date_obj["timezone"]
    assert tz is None or isinstance(tz, str), label
    if granularity == "instant":
        assert tz is None, label
        assert re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(Z|[+-]\d{2}:\d{2})", value
        ), label
    elif granularity == "year":
        assert re.fullmatch(r"\d{4}", value), label
    elif granularity == "month":
        assert re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", value), label
    elif granularity == "day":
        assert re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])", value), label


def _assert_record_conforms_to_schema(record: dict[str, Any], label: str) -> None:
    """Validate an accepted EndOfLifeStore output record against the JSON schema."""
    top_props = set(SCHEMA["properties"].keys())
    assert set(record.keys()) <= top_props, label
    assert {"contract_version", "collection"} <= set(record.keys()), label
    assert record["contract_version"] == SCHEMA["properties"]["contract_version"]["const"] == "1.0.0"
    assert record["collection"] == SCHEMA["properties"]["collection"]["const"] == "software_catalog"
    body_keys = set(record.keys()) - {"contract_version", "collection"}
    assert len(body_keys) == 1, f"{label}: expected exactly one record body, got {body_keys}"

    if "contract" in record:
        c_def = SCHEMA["$defs"]["contract"]
        c_rec = record["contract"]
        assert set(c_rec.keys()) == set(c_def["required"]), label
        assert isinstance(c_rec["contract_id"], str) and len(c_rec["contract_id"]) >= 1
        assert c_rec["kind"] in c_def["properties"]["kind"]["enum"]
        assert isinstance(c_rec["name"], str) and len(c_rec["name"]) >= 1
        if c_rec["kind"] == "extended":
            assert isinstance(c_rec["offering"], str) and len(c_rec["offering"]) >= 1
        else:
            assert c_rec["offering"] is None or (
                isinstance(c_rec["offering"], str) and len(c_rec["offering"]) >= 1
            )
    elif "claim" in record:
        cl_def = SCHEMA["$defs"]["claim"]
        cl_rec = record["claim"]
        assert set(cl_def["required"]) <= set(cl_rec.keys()), label
        assert set(cl_rec.keys()) <= set(cl_def["properties"].keys()), label
        assert isinstance(cl_rec["claim_id"], str) and len(cl_rec["claim_id"]) >= 1
        assert UUID_RE.fullmatch(cl_rec["product_id"]), label
        assert UUID_RE.fullmatch(cl_rec["version_id"]), label
        for scope_key in ("edition", "platform"):
            sv = cl_rec[scope_key]
            assert sv is None or (isinstance(sv, str) and len(sv) >= 1), label
        assert cl_rec["date_type"] in cl_def["properties"]["date_type"]["enum"], label
        assert cl_rec["availability"] in cl_def["properties"]["availability"]["enum"], label
        if cl_rec["availability"] == "unknown":
            assert cl_rec["date"] is None, label
        else:
            _assert_date_conforms(cl_rec["date"], f"{label}.claim.date")
        assert cl_rec["claim_origin"] in cl_def["properties"]["claim_origin"]["enum"], label
        if cl_rec["claim_origin"] == "inferred":
            assert isinstance(cl_rec.get("inference_basis"), str) and len(
                cl_rec["inference_basis"]
            ) >= 1
        assert isinstance(cl_rec["source"], dict)
        assert isinstance(cl_rec["source"]["source_id"], str) and cl_rec["source"]["source_id"]
        assert ISO_UTC_RE.fullmatch(cl_rec["recorded_at"]), label
    elif "resolution" in record:
        r_def = SCHEMA["$defs"]["resolution"]
        r_rec = record["resolution"]
        assert set(r_def["required"]) <= set(r_rec.keys()), label
        assert set(r_rec.keys()) <= set(r_def["properties"].keys()), label
        assert r_rec["status"] in r_def["properties"]["status"]["enum"], label
        if r_rec["date"] is None:
            assert r_rec["status"] in ("unknown", "disputed"), label
        else:
            _assert_date_conforms(r_rec["date"], f"{label}.resolution.date")
            assert r_rec["status"] in ("known", "inferred_only"), label
            assert isinstance(r_rec.get("decided_by"), str) and len(r_rec["decided_by"]) >= 1
        assert isinstance(r_rec["disagreements"], list)
        for pair in r_rec["disagreements"]:
            assert isinstance(pair, list) and len(pair) == 2
            assert all(isinstance(item, str) for item in pair)
        assert isinstance(r_rec["query"], dict)


def _contract_op(
    contract_id: str = "c-standard",
    kind: str = "standard",
    name: str = "Synthetic Standard Support",
    **extra: Any,
) -> dict[str, Any]:
    contract: dict[str, Any] = {"contract_id": contract_id, "kind": kind, "name": name}
    contract.update(extra)
    return {
        "operation": "register_contract",
        "target_collection": "software_catalog",
        "contract": contract,
    }


def _claim_op(claim_id: str = "claim-synth-1", **overrides: Any) -> dict[str, Any]:
    claim: dict[str, Any] = {
        "claim_id": claim_id,
        "product_id": SYNTHETIC_PRODUCT_ID,
        "version_id": SYNTHETIC_VERSION_ID,
        "edition": "*",
        "platform": "*",
        "contract_id": "c-standard",
        "date_type": "end_of_life",
        "availability": "published",
        "date": {"value": "2027-06-30", "granularity": "day", "timezone": None},
        "claim_origin": "submitted",
        "source": {
            "source_id": "synthetic-vendor-lifecycle-page",
            "url": "https://example.invalid/lifecycle",
            "published_at": "2026-01-01",
        },
        "recorded_at": "2026-01-10T00:00:00Z",
    }
    claim.update(overrides)
    return {
        "operation": "register_claim",
        "target_collection": "software_catalog",
        "claim": claim,
    }


def _resolve_op(**overrides: Any) -> dict[str, Any]:
    query: dict[str, Any] = {
        "product_id": SYNTHETIC_PRODUCT_ID,
        "version_id": SYNTHETIC_VERSION_ID,
        "edition": "pro",
        "platform": "windows",
        "contract_id": "c-standard",
        "date_type": "end_of_life",
    }
    query.update(overrides)
    return {
        "operation": "resolve",
        "target_collection": "software_catalog",
        "query": query,
    }


def _seeded_store() -> Any:
    store = EndOfLifeStore()
    assert _apply_offline(store, _contract_op("c-standard", "standard", "Standard"))["disposition"] == "accepted"
    assert (
        _apply_offline(
            store,
            _contract_op(
                "c-esu",
                "extended",
                "Extended",
                offering="Synthetic Extended Security Updates",
            ),
        )["disposition"]
        == "accepted"
    )
    assert _apply_offline(store, _contract_op("c-lts", "long_term", "Long-term"))["disposition"] == "accepted"
    return store


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        VERSIONS_MODULE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_path.is_file(), f"missing expected deliverable/reference: {required_path}"

    this_file = Path(__file__).resolve()
    matches = [p for p in ROOT.rglob(this_file.name) if ".git" not in p.parts]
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


def test_offline_stdlib_only_imports_and_no_secrets_in_deliverables() -> None:
    for mod_path in (MODULE_PATH, VERSIONS_MODULE_PATH):
        mod_imports = _imported_top_level_modules(mod_path)
        assert mod_imports.isdisjoint(FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline imports in {mod_path}: {mod_imports & FORBIDDEN_OFFLINE_IMPORTS}"
        )

    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert (test_imports - {"socket", "subprocess"}).isdisjoint(FORBIDDEN_OFFLINE_IMPORTS)

    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, DOC_PATH, Path(__file__).resolve()):
        raw = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert pat.search(raw) is None, f"secret-like pattern matched in {text_path}"

    assert FIXTURE["synthetic"] is True
    walked_keys = _walk_keys(FIXTURE)
    assert walked_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"unexpected credential keys in fixture: {walked_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_fixture_digest_metadata_docs_and_replay_determinism() -> None:
    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2 == EXPECTED_FIXTURE_SHA256

    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"
    assert FIXTURE["product_id"] == SYNTHETIC_PRODUCT_ID
    assert FIXTURE["version_id"] == SYNTHETIC_VERSION_ID
    assert set(FIXTURE["input_contract"].keys()) == {
        "register_contract",
        "register_claim",
        "correct_claim",
        "resolve",
    }
    assert set(FIXTURE["output_contract"].keys()) == {"accepted", "refused", "resolution"}

    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(actual_ids) == len(set(actual_ids)) == 12
    assert sum(len(case["operations"]) for case in CASES) == 90

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "end-of-life-information.json" in prompt_text
    assert "end-of-life-information.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert f"`{case_id}`" in doc_text, f"{case_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    run1 = [_replay_case(case)[1] for case in CASES]
    run2 = [_replay_case(case)[1] for case in CASES]
    assert run1 == run2


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_fixture_case_replay_exact_expectations_and_schema(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    store, outcomes = _replay_case(case)

    for idx, (op, result) in enumerate(outcomes):
        label = f"{case_id}[{idx}]"
        expect = op["expect"]
        assert _compare_result(result, expect) == expect, f"{label}: {result}"
        if expect["disposition"] == "accepted":
            assert "record" in result, label
            _assert_record_conforms_to_schema(result["record"], label)
            raw_json = json.dumps(result)
            for forbidden_tok in ("installed", "device", "tenant"):
                assert forbidden_tok not in raw_json, f"{label} leaked {forbidden_tok}"
        else:
            assert "record" not in result, label

    for claim_id, expected_chain in case.get("expect_history", {}).items():
        assert store.history(claim_id) == expected_chain, f"{case_id} history({claim_id})"


# ------------------------------------------------------------------ ST01 invariants & edge cases


def test_granularity_month_year_day_instant_and_timezone_comparison() -> None:
    assert date_interval("2027", "year") == (
        date_interval("2027-01-01", "day")[0],
        date_interval("2028-01-01", "day")[0],
    )
    assert date_interval("2027-06", "month") == (
        date_interval("2027-06-01", "day")[0],
        date_interval("2027-07-01", "day")[0],
    )
    assert date_interval("2027-12", "month") == (
        date_interval("2027-12-01", "day")[0],
        date_interval("2028-01-01", "day")[0],
    )

    # Month overlaps its parent year and contained day, disagrees with adjacent month/day.
    assert dates_agree(
        {"value": "2027", "granularity": "year"},
        {"value": "2027-06", "granularity": "month"},
    )
    assert dates_agree(
        {"value": "2027-06", "granularity": "month"},
        {"value": "2027-06-15", "granularity": "day"},
    )
    assert not dates_agree(
        {"value": "2027-06", "granularity": "month"},
        {"value": "2027-07-01", "granularity": "day"},
    )

    # Instants compare in UTC against each other; instant vs date-only uses wall clock.
    assert dates_agree(
        {"value": "2026-05-01T06:59:59Z", "granularity": "instant"},
        {"value": "2026-04-30T23:59:59-07:00", "granularity": "instant"},
    )
    assert not dates_agree(
        {"value": "2026-05-01T07:00:00Z", "granularity": "instant"},
        {"value": "2026-04-30T23:59:59-07:00", "granularity": "instant"},
    )
    assert dates_agree(
        {"value": "2026-04-30", "granularity": "day"},
        {"value": "2026-04-30T23:59:59-07:00", "granularity": "instant"},
    )
    assert not dates_agree(
        {"value": "2026-05-01", "granularity": "day"},
        {"value": "2026-04-30T23:59:59-07:00", "granularity": "instant"},
    )

    # Store keeps date-only timezone verbatim and narrows year > month > day > instant.
    store = _seeded_store()
    assert (
        _apply_offline(
            store,
            _claim_op(
                "c-year",
                date={"value": "2027", "granularity": "year", "timezone": "UTC"},
            ),
        )["disposition"]
        == "accepted"
    )
    assert (
        _apply_offline(
            store,
            _claim_op(
                "c-month",
                date={"value": "2027-06", "granularity": "month", "timezone": "America/New_York"},
            ),
        )["disposition"]
        == "accepted"
    )
    res_month = _apply_offline(store, _resolve_op())["record"]["resolution"]
    assert res_month["status"] == "known"
    assert res_month["decided_by"] == "c-month"
    assert res_month["date"] == {
        "value": "2027-06",
        "granularity": "month",
        "timezone": "America/New_York",
    }

    assert (
        _apply_offline(
            store,
            _claim_op(
                "c-day",
                date={"value": "2027-06-30", "granularity": "day", "timezone": "America/Los_Angeles"},
            ),
        )["disposition"]
        == "accepted"
    )
    res_day = _apply_offline(store, _resolve_op())["record"]["resolution"]
    assert res_day["decided_by"] == "c-day"
    assert res_day["date"] == {
        "value": "2027-06-30",
        "granularity": "day",
        "timezone": "America/Los_Angeles",
    }


def test_extended_and_long_term_contracts_and_date_type_matrix() -> None:
    store = _seeded_store()

    # Standard and long_term accept active/security/eol, refuse end_of_extended_support.
    for contract_id in ("c-standard", "c-lts"):
        for idx, dt in enumerate(("end_of_active_support", "end_of_security_support", "end_of_life")):
            res = _apply_offline(store, _claim_op(f"{contract_id}-{idx}", contract_id=contract_id, date_type=dt))
            assert res["disposition"] == "accepted"
        bad = _apply_offline(
            store,
            _claim_op(f"{contract_id}-bad-esu", contract_id=contract_id, date_type="end_of_extended_support"),
        )
        assert bad == {"disposition": "refused", "reason": "date_type_not_for_contract"}

    # Extended accepts end_of_extended_support and refuses standard/long_term date types.
    assert (
        _apply_offline(
            store,
            _claim_op("c-esu-ok", contract_id="c-esu", date_type="end_of_extended_support"),
        )["disposition"]
        == "accepted"
    )
    for dt in ("end_of_active_support", "end_of_security_support", "end_of_life"):
        bad = _apply_offline(
            store,
            _claim_op(f"c-esu-bad-{dt}", contract_id="c-esu", date_type=dt),
        )
        assert bad == {"disposition": "refused", "reason": "date_type_not_for_contract"}


def test_scope_specificity_platform_and_null_handling() -> None:
    store = _seeded_store()

    # Claim with null edition/platform ("not stated") answers null query only, never "pro"/"windows".
    assert (
        _apply_offline(store, _claim_op("eol-unstated", edition=None, platform=None))["disposition"]
        == "accepted"
    )
    assert _apply_offline(store, _resolve_op())["record"]["resolution"]["status"] == "unknown"
    null_res = _apply_offline(store, _resolve_op(edition=None, platform=None))["record"]["resolution"]
    assert null_res["status"] == "known"
    assert null_res["decided_by"] == "eol-unstated"

    # Specificity ladder: ("*", "*") < ("pro", "*") / ("*", "windows") < ("pro", "windows").
    assert (
        _apply_offline(
            store,
            _claim_op(
                "eol-wild",
                edition="*",
                platform="*",
                date={"value": "2027-01-01", "granularity": "day", "timezone": None},
            ),
        )["disposition"]
        == "accepted"
    )
    assert (
        _apply_offline(
            store,
            _claim_op(
                "eol-ed",
                edition="pro",
                platform="*",
                date={"value": "2028-01-01", "granularity": "day", "timezone": None},
            ),
        )["disposition"]
        == "accepted"
    )
    assert (
        _apply_offline(
            store,
            _claim_op(
                "eol-exact",
                edition="pro",
                platform="windows",
                date={"value": "2029-01-01", "granularity": "day", "timezone": None},
            ),
        )["disposition"]
        == "accepted"
    )
    res_exact = _apply_offline(store, _resolve_op(edition="pro", platform="windows"))["record"]["resolution"]
    assert res_exact["status"] == "known"
    assert res_exact["decided_by"] == "eol-exact"
    assert [c["claim_id"] for c in res_exact["claims"]] == ["eol-exact"]
    assert [c["claim_id"] for c in res_exact["general_claims"]] == ["eol-ed", "eol-wild"]

    # On linux, ("pro", "windows") does not match; ("pro", "*") wins over ("*", "*").
    res_linux = _apply_offline(store, _resolve_op(edition="pro", platform="linux"))["record"]["resolution"]
    assert res_linux["decided_by"] == "eol-ed"
    assert [c["claim_id"] for c in res_linux["general_claims"]] == ["eol-wild"]


def test_inferred_claims_and_correction_chain_invariants() -> None:
    store = _seeded_store()

    # Inferred claim differing from published claim never triggers disputed.
    assert (
        _apply_offline(
            store,
            _claim_op(
                "eol-inf",
                claim_origin="inferred",
                inference_basis="synthetic cadence model",
                date={"value": "2030-12-31", "granularity": "day", "timezone": None},
            ),
        )["disposition"]
        == "accepted"
    )
    assert (
        _apply_offline(
            store,
            _claim_op(
                "eol-pub",
                claim_origin="observed",
                date={"value": "2027-06-30", "granularity": "day", "timezone": None},
            ),
        )["disposition"]
        == "accepted"
    )
    res = _apply_offline(store, _resolve_op())["record"]["resolution"]
    assert res["status"] == "known"
    assert res["decided_by"] == "eol-pub"
    assert [c["claim_id"] for c in res["inferred"]] == ["eol-inf"]
    assert res["disagreements"] == []

    # Correction chain of length 3 (equal recorded_at allowed, later allowed).
    assert (
        _apply_offline(
            store,
            {
                "operation": "correct_claim",
                "target_collection": "software_catalog",
                "corrects": "eol-pub",
                "claim": _claim_op(
                    "eol-pub-v2",
                    claim_origin="observed",
                    date={"value": "2027-07-31", "granularity": "day", "timezone": None},
                    recorded_at="2026-01-10T00:00:00Z",
                )["claim"],
            },
        )["disposition"]
        == "accepted"
    )
    assert (
        _apply_offline(
            store,
            {
                "operation": "correct_claim",
                "target_collection": "software_catalog",
                "corrects": "eol-pub-v2",
                "claim": _claim_op(
                    "eol-pub-v3",
                    claim_origin="observed",
                    date={"value": "2027-08-31", "granularity": "day", "timezone": None},
                    recorded_at="2028-02-01T00:00:00Z",
                )["claim"],
            },
        )["disposition"]
        == "accepted"
    )
    res_chain = _apply_offline(store, _resolve_op())["record"]["resolution"]
    assert res_chain["decided_by"] == "eol-pub-v3"
    assert res_chain["claims"][0]["history"] == ["eol-pub", "eol-pub-v2", "eol-pub-v3"]
    assert store.history("eol-pub-v3") == ["eol-pub", "eol-pub-v2", "eol-pub-v3"]


def test_all_documented_refusal_reasons_fail_closed_without_mutating_state() -> None:
    store = _seeded_store()
    assert (
        _apply_offline(store, _claim_op("base-claim", recorded_at="2026-02-01T00:00:00Z"))[
            "disposition"
        ]
        == "accepted"
    )
    assert (
        _apply_offline(
            store,
            {
                "operation": "correct_claim",
                "target_collection": "software_catalog",
                "corrects": "base-claim",
                "claim": _claim_op("base-claim-v2", recorded_at="2026-03-01T00:00:00Z")["claim"],
            },
        )["disposition"]
        == "accepted"
    )

    refusal_cases: list[tuple[str, dict[str, Any]]] = [
        ("invalid_contract_shape", {"operation": "register_contract", "contract": "not-a-dict"}),
        ("invalid_contract_shape", _contract_op("c-bad-kind", kind="lifetime")),
        ("invalid_contract_shape", _contract_op("c-empty-name", name="   ")),
        ("duplicate_contract", _contract_op("c-standard", "standard", "Dup")),
        ("extended_support_needs_offering", _contract_op("c-esu-no-off", kind="extended", offering="  ")),
        ("invalid_claim_shape", {"operation": "register_claim", "claim": "not-a-dict"}),
        ("invalid_claim_shape", _claim_op("")),
        ("duplicate_claim", _claim_op("base-claim")),
        ("invalid_release_reference", _claim_op("bad-rel", product_id="not-a-uuid")),
        ("invalid_release_reference", _claim_op("bad-ver", version_id="1234")),
        ("invalid_scope", _claim_op("bad-ed", edition="  ")),
        ("invalid_scope", _claim_op("bad-plat", platform=123)),
        ("unknown_contract", _claim_op("bad-ctr", contract_id="missing-contract")),
        ("invalid_date_type", _claim_op("bad-dt", date_type="end_of_marketing")),
        (
            "date_type_not_for_contract",
            _claim_op("bad-dt-ctr", contract_id="c-standard", date_type="end_of_extended_support"),
        ),
        ("invalid_availability", _claim_op("bad-avail", availability="estimated")),
        ("unknown_date_has_value", _claim_op("bad-unk", availability="unknown")),
        ("missing_date", _claim_op("bad-miss", availability="published", date=None)),
        ("invalid_date", _claim_op("bad-date-1", date={"value": 2027, "granularity": "year", "timezone": None})),
        ("invalid_date", _claim_op("bad-date-2", date={"value": "2027-02-30", "granularity": "day", "timezone": None})),
        ("granularity_mismatch", _claim_op("bad-gran", date={"value": "2027-06", "granularity": "year", "timezone": None})),
        (
            "instant_carries_its_offset",
            _claim_op("bad-inst-tz", date={"value": "2027-06-30T00:00:00Z", "granularity": "instant", "timezone": "UTC"}),
        ),
        (
            "invalid_timezone",
            _claim_op("bad-tz", date={"value": "2027-06-30", "granularity": "day", "timezone": "UTC+2"}),
        ),
        ("invalid_claim_origin", _claim_op("bad-orig", claim_origin="rumored")),
        ("missing_source", _claim_op("bad-src", source={"source_id": "  "})),
        ("invalid_recorded_at", _claim_op("bad-rec", recorded_at="2026-01-10T00:00:00+00:00")),
        ("inferred_claim_needs_basis", _claim_op("bad-inf", claim_origin="inferred", inference_basis="")),
        (
            "corrected_claim_not_found",
            {"operation": "correct_claim", "corrects": "nonexistent", "claim": _claim_op("x1")["claim"]},
        ),
        (
            "claim_already_corrected",
            {"operation": "correct_claim", "corrects": "base-claim", "claim": _claim_op("x2")["claim"]},
        ),
        (
            "correction_changes_key",
            {
                "operation": "correct_claim",
                "corrects": "base-claim-v2",
                "claim": _claim_op("x3", contract_id="c-lts", recorded_at="2026-04-01T00:00:00Z")["claim"],
            },
        ),
        (
            "correction_predates_claim",
            {
                "operation": "correct_claim",
                "corrects": "base-claim-v2",
                "claim": _claim_op("x4", recorded_at="2026-02-15T00:00:00Z")["claim"],
            },
        ),
        (
            "correction_from_other_source",
            {
                "operation": "correct_claim",
                "corrects": "base-claim-v2",
                "claim": _claim_op(
                    "x5",
                    source={"source_id": "synthetic-other-source", "url": None, "published_at": None},
                    recorded_at="2026-04-01T00:00:00Z",
                )["claim"],
            },
        ),
        (
            "correction_changes_origin",
            {
                "operation": "correct_claim",
                "corrects": "base-claim-v2",
                "claim": _claim_op("x6", claim_origin="observed", recorded_at="2026-04-01T00:00:00Z")["claim"],
            },
        ),
        (
            "forbidden_installation_or_tenant_data",
            _claim_op("bad-inst-key", device_id="synth-device-1"),
        ),
        (
            "forbidden_target_collection",
            {"operation": "resolve", "target_collection": "user_data", "query": {}},
        ),
        ("unknown_operation", {"operation": "delete_claim", "target_collection": "software_catalog"}),
    ]

    expected_all_reasons = {
        "invalid_contract_shape",
        "duplicate_contract",
        "invalid_claim_shape",
        "duplicate_claim",
        "extended_support_needs_offering",
        "invalid_release_reference",
        "invalid_scope",
        "unknown_contract",
        "invalid_date_type",
        "date_type_not_for_contract",
        "invalid_availability",
        "unknown_date_has_value",
        "missing_date",
        "invalid_date",
        "granularity_mismatch",
        "instant_carries_its_offset",
        "invalid_timezone",
        "invalid_claim_origin",
        "missing_source",
        "invalid_recorded_at",
        "inferred_claim_needs_basis",
        "corrected_claim_not_found",
        "claim_already_corrected",
        "correction_changes_key",
        "correction_predates_claim",
        "correction_from_other_source",
        "correction_changes_origin",
        "forbidden_installation_or_tenant_data",
        "forbidden_target_collection",
        "unknown_operation",
    }
    assert {reason for reason, _ in refusal_cases} == expected_all_reasons

    contracts_before = copy.deepcopy(store.contracts)
    claims_before = copy.deepcopy(store.claims)
    for expected_reason, op in refusal_cases:
        res = _apply_offline(store, op)
        assert res["disposition"] == "refused", (expected_reason, res)
        assert res["reason"] == expected_reason, (expected_reason, res)
        assert "record" not in res, expected_reason
    assert store.contracts == contracts_before
    assert store.claims == claims_before


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_KEYS))
def test_every_forbidden_key_refused_top_level_and_nested(forbidden_key: str) -> None:
    store = _seeded_store()

    top_op = _claim_op("forb-top")
    top_op[forbidden_key] = "synthetic-placeholder"
    assert _apply_offline(store, top_op) == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }

    nested_op = _claim_op("forb-nested")
    nested_op["claim"]["source"]["extra"] = [{forbidden_key: "synthetic-placeholder"}]
    assert _apply_offline(store, nested_op) == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }

    resolve_op = _resolve_op()
    resolve_op["query"][forbidden_key] = "synthetic-placeholder"
    assert _apply_offline(store, resolve_op) == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }
    assert store.claims == {}


def test_forbidden_substrings_null_handling_and_collection_boundary() -> None:
    assert find_forbidden_keys({"install_path": "/opt/synthetic"}) == ["install_path"]
    assert find_forbidden_keys({"SerialTag": "SYNTH-TEST-1"}) == ["SerialTag"]
    assert find_forbidden_keys({"device_id": None, "installed_at": None}) == []
    assert find_forbidden_keys({"installed_count": 0}) == ["installed_count"]
    assert find_forbidden_keys({"is_installed": False}) == ["is_installed"]
    assert find_forbidden_keys({"device_id": ""}) == ["device_id"]

    store = _seeded_store()
    for bad_collection in ("user_data", "hardware_catalog", "", None, "other"):
        res = _apply_offline(store, {**_resolve_op(), "target_collection": bad_collection})
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Omitted target_collection defaults to software_catalog.
    omitted = _resolve_op()
    omitted.pop("target_collection")
    res_omitted = _apply_offline(store, omitted)
    assert res_omitted["disposition"] == "accepted"
    assert res_omitted["record"]["collection"] == "software_catalog"
