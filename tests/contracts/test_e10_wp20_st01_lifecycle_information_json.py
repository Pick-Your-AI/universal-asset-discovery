"""Offline contract tests for UAD-E10-WP20-T01-ST01 (#750).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/lifecycle-information.json`` against the
real lifecycle information module at
``schemas/software-catalog/lifecycle-information/lifecycle_information.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, runtime socket/subprocess/
  file-open guards, zero real secrets, and deterministic SHA-256 fixture digest.
- Replays all 7 planned ST01/T01 fixture cases (``LIFECYCLE-001`` through
  ``LIFECYCLE-007``) both individually and in a shared registry, verifying exact
  expected statuses, screening flags, history transitions, independent branch
  cohorts, claim origins, absence of inferred EOL dates, and forbidden-key
  refusals.
- Verifies ST01/T01 contract invariants and edge cases against
  ``LifecycleRegistry``, ``StatusChange``, ``LifecycleError``,
  ``scan_forbidden_keys``, and ``check_fixture_metadata``:
  * Screening rules for ``prerelease`` and ``yanked`` vs ``maintained``,
    ``archived``, ``restored``, and ``unknown``.
  * Traceable append-only status history without overwriting prior transitions.
  * Independent resolution and history per ``(product, version, cohort)``.
  * No inferred EOL date synthesized on any resolution.
  * Distinct ``submitted``, ``observed``, and ``inferred`` claim origins.
  * Fail-closed refusals (``forbidden_keys``, ``invalid_claim``,
    ``invalid_status``, ``invalid_claim_origin``) with zero registry mutation.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError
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

SCHEMA_DIR = ROOT / "schemas" / "software-catalog" / "lifecycle-information"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "lifecycle-information.json"
)
MODULE_PATH = SCHEMA_DIR / "lifecycle_information.py"
SCHEMA_PATH = SCHEMA_DIR / "lifecycle-information.schema.json"
PARENT_TEST_PATH = SCHEMA_DIR / "test_lifecycle_information.py"
README_PATH = SCHEMA_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "lifecycle-information.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP20-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP20-T01.md"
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


_LI_MOD = _load_module("uad_e10_wp20_st01_lifecycle_information", MODULE_PATH)

CLAIM_ORIGINS: tuple[str, ...] = _LI_MOD.CLAIM_ORIGINS
COLLECTION: str = _LI_MOD.COLLECTION
CONTRACT_VERSION: str = _LI_MOD.CONTRACT_VERSION
FORBIDDEN_KEY_TOKENS: tuple[str, ...] = _LI_MOD.FORBIDDEN_KEY_TOKENS
REQUIRED_CLAIM_FIELDS: tuple[str, ...] = _LI_MOD.REQUIRED_CLAIM_FIELDS
SCREENED_STATUSES: frozenset[str] = _LI_MOD.SCREENED_STATUSES
STATUSES: tuple[str, ...] = _LI_MOD.STATUSES
LifecycleError = _LI_MOD.LifecycleError
LifecycleRegistry = _LI_MOD.LifecycleRegistry
StatusChange = _LI_MOD.StatusChange
check_fixture_metadata = _LI_MOD.check_fixture_metadata
scan_forbidden_keys = _LI_MOD.scan_forbidden_keys

EXPECTED_FIXTURE_SHA256 = "639607e387f524829b954675c30e6d368eababf380d401ebfb11c3e735856c71"

EXPECTED_CASE_IDS = (
    "LIFECYCLE-001-YANKED-BUILD-SCREENED",
    "LIFECYCLE-002-RESTORED-RELEASE-KEEPS-HISTORY",
    "LIFECYCLE-003-OVERLAPPING-LTS-ROLLING-INDEPENDENT",
    "LIFECYCLE-004-NO-INFERRED-EOL-DATE",
    "LIFECYCLE-005-PRERELEASE-SCREENED",
    "LIFECYCLE-006-FORBIDDEN-KEYS-REFUSED-ANY-DEPTH",
    "LIFECYCLE-007-CLAIM-ORIGINS-DISTINCT",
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

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _apply_offline(registry: LifecycleRegistry, claim: dict[str, Any]) -> Any:
    """Execute LifecycleRegistry.apply offline with socket, subprocess, and open blocked."""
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
        return registry.apply(copy.deepcopy(claim))


def _resolve_offline(
    registry: LifecycleRegistry,
    product: str,
    version: str,
    cohort: str | None = None,
) -> dict[str, Any]:
    """Execute LifecycleRegistry.resolve offline with socket, subprocess, and open blocked."""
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
        return registry.resolve(product, version, cohort)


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


def _assert_claim_conforms_to_schema(claim: dict[str, Any], label: str) -> None:
    """Validate a clean claim against lifecycle-information.schema.json."""
    claim_def = SCHEMA["$defs"]["claim"]
    claim_props = claim_def["properties"]
    assert set(claim.keys()) <= set(claim_props.keys()), f"{label}: unexpected claim keys"
    for req_key in claim_def["required"]:
        assert req_key in claim, f"{label}: missing required claim key {req_key}"
        assert isinstance(claim[req_key], str) and len(claim[req_key]) >= 1, (
            f"{label}: {req_key} must be non-empty string"
        )
    if "cohort" in claim and claim["cohort"] is not None:
        assert isinstance(claim["cohort"], str) and len(claim["cohort"]) >= 1
    assert claim["status"] in claim_props["status"]["enum"], f"{label}: invalid status"
    assert claim["claim_origin"] in claim_props["claim_origin"]["enum"], (
        f"{label}: invalid claim_origin"
    )
    assert ISO_UTC_RE.fullmatch(claim["as_of"]), f"{label}: invalid as_of {claim['as_of']!r}"
    assert scan_forbidden_keys(claim) == [], f"{label}: forbidden keys present"


def _assert_resolution_conforms_to_schema(resolution: dict[str, Any], label: str) -> None:
    """Validate a resolution dict against lifecycle-information.schema.json."""
    res_def = SCHEMA["$defs"]["resolution"]
    res_props = res_def["properties"]
    change_def = SCHEMA["$defs"]["status_change"]
    change_props = change_def["properties"]

    assert set(resolution.keys()) <= set(res_props.keys()), f"{label}: unexpected resolution keys"
    for req_key in res_def["required"]:
        assert req_key in resolution, f"{label}: missing required resolution key {req_key}"

    assert isinstance(resolution["product"], str)
    assert isinstance(resolution["version"], str)
    assert resolution["cohort"] is None or isinstance(resolution["cohort"], str)
    assert resolution["status"] in res_props["status"]["enum"]
    assert isinstance(resolution["screened"], bool)
    assert resolution["screened"] is (resolution["status"] in SCREENED_STATUSES)
    assert resolution["claim_origin"] in res_props["claim_origin"]["enum"]
    if "as_of" in resolution and resolution["as_of"] is not None:
        assert isinstance(resolution["as_of"], str)
        assert ISO_UTC_RE.fullmatch(resolution["as_of"])
    assert "eol_date" not in resolution, f"{label}: resolution must never synthesize eol_date"

    history = resolution["history"]
    assert isinstance(history, list)
    for idx, entry in enumerate(history):
        assert isinstance(entry, dict), f"{label}.history[{idx}] must be dict"
        assert set(entry.keys()) <= set(change_props.keys()), (
            f"{label}.history[{idx}]: unexpected keys"
        )
        for req_key in change_def["required"]:
            assert req_key in entry, f"{label}.history[{idx}]: missing {req_key}"
        assert entry["from_status"] in change_props["from_status"]["enum"]
        assert entry["to_status"] in change_props["to_status"]["enum"]
        assert isinstance(entry["as_of"], str) and ISO_UTC_RE.fullmatch(entry["as_of"])
        assert entry["claim_origin"] in change_props["claim_origin"]["enum"]
        assert isinstance(entry["source"], str) and len(entry["source"]) >= 1
        assert entry.get("cohort") is None or isinstance(entry.get("cohort"), str)

    assert scan_forbidden_keys(resolution) == []


def _assert_case_expectations(
    registry: LifecycleRegistry, case: dict[str, Any]
) -> None:
    """Assert every expected assertion for one fixture case against registry state."""
    case_id = case["case_id"]
    expected = case["expected"]
    first = case["claims"][0]

    resolution = _resolve_offline(
        registry,
        str(first["product"]),
        str(first["version"]),
        first.get("cohort"),
    )
    _assert_resolution_conforms_to_schema(resolution, case_id)

    if "status" in expected:
        assert resolution["status"] == expected["status"], case_id
    if "screened" in expected:
        assert resolution["screened"] is expected["screened"], case_id
    if "history_length" in expected:
        assert len(resolution["history"]) == expected["history_length"], case_id
    if "origins" in expected:
        origins = [change["claim_origin"] for change in resolution["history"]]
        assert origins == expected["origins"], case_id
    if "transitions" in expected:
        transitions = [
            [change["from_status"], change["to_status"]] for change in resolution["history"]
        ]
        assert transitions == expected["transitions"], case_id
    if "lts_status" in expected:
        lts = _resolve_offline(registry, "synthetic-os", "1.0", "lts")
        rolling = _resolve_offline(registry, "synthetic-os", "1.0", "rolling")
        _assert_resolution_conforms_to_schema(lts, f"{case_id}.lts")
        _assert_resolution_conforms_to_schema(rolling, f"{case_id}.rolling")
        assert lts["status"] == expected["lts_status"], case_id
        assert rolling["status"] == expected["rolling_status"], case_id
        assert len(lts["history"]) == expected["lts_history_length"], case_id
        assert len(rolling["history"]) == expected["rolling_history_length"], case_id
        assert [c["cohort"] for c in lts["history"]] == ["lts"] * len(lts["history"])
        assert [c["cohort"] for c in rolling["history"]] == ["rolling"] * len(rolling["history"])
    if "resolution_has_eol_date" in expected:
        assert ("eol_date" in resolution) is expected["resolution_has_eol_date"], case_id
    if "origin" in expected:
        assert resolution["claim_origin"] == expected["origin"], case_id
    if "final_origin" in expected:
        assert resolution["claim_origin"] == expected["final_origin"], case_id


# ---------------------------------------------------------------------------
# 1. Deliverable layout, stdlib-only offline hygiene, schema & digest
# ---------------------------------------------------------------------------


def test_deliverables_exist_unique_basename_and_no_unwanted_inits() -> None:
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
        assert path.is_file(), f"missing deliverable or reference: {path}"

    matches = list(ROOT.rglob(Path(__file__).name))
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_stdlib_only_and_no_network_imports() -> None:
    module_imports = _imported_top_level_modules(MODULE_PATH)
    assert module_imports <= sys.stdlib_module_names, (
        f"non-stdlib imports in {MODULE_PATH}: {module_imports - sys.stdlib_module_names}"
    )
    assert module_imports.isdisjoint(FORBIDDEN_NETWORK_IMPORTS), (
        f"forbidden network imports in {MODULE_PATH}: {module_imports & FORBIDDEN_NETWORK_IMPORTS}"
    )

    test_imports = _imported_top_level_modules(Path(__file__))
    allowed_non_stdlib = {"pytest"}
    # socket & subprocess are imported only in tests to monkeypatch/block offline access.
    assert test_imports - allowed_non_stdlib <= sys.stdlib_module_names, (
        f"non-stdlib test imports: {test_imports - allowed_non_stdlib - sys.stdlib_module_names}"
    )


def test_fixture_metadata_digest_and_secret_hygiene() -> None:
    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    check_fixture_metadata(FIXTURE)
    assert FIXTURE["fixture_id"] == "lifecycle-information.v1"
    assert FIXTURE["schema_version"] == CONTRACT_VERSION
    assert FIXTURE["collection"] == COLLECTION
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    case_ids = tuple(case["case_id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(set(case_ids)) == len(CASES)

    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, DOC_PATH):
        text = text_path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"{text_path}: matched secret pattern {pattern.pattern}"

    all_keys = _walk_keys(FIXTURE)
    assert all_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"forbidden credential keys in fixture: {all_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_schema_matches_module_contract() -> None:
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION

    claim_def = SCHEMA["$defs"]["claim"]
    assert tuple(claim_def["required"]) == REQUIRED_CLAIM_FIELDS
    assert tuple(claim_def["properties"]["status"]["enum"]) == STATUSES
    assert tuple(claim_def["properties"]["claim_origin"]["enum"]) == CLAIM_ORIGINS

    res_def = SCHEMA["$defs"]["resolution"]
    assert tuple(res_def["properties"]["status"]["enum"]) == STATUSES
    assert tuple(res_def["properties"]["claim_origin"]["enum"]) == CLAIM_ORIGINS
    assert "eol_date" not in res_def["properties"]


# ---------------------------------------------------------------------------
# 2. Fixture case replay (isolated per case + sequential shared registry)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_isolated(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    assert case["kind"] in {"positive", "negative"}, case_id
    assert len(case["claims"]) >= 1, case_id

    registry = LifecycleRegistry()
    expected = case["expected"]

    if expected.get("disposition") == "forbidden_keys":
        assert case["kind"] == "negative", case_id
        before_history = copy.deepcopy(registry.history)
        before_claims = copy.deepcopy(registry.claims)
        with pytest.raises(LifecycleError) as exc_info:
            for claim in case["claims"]:
                _apply_offline(registry, claim)
        assert exc_info.value.disposition == "forbidden_keys", case_id
        assert exc_info.value.audit_reason != "", case_id
        assert registry.history == before_history, "refusal must not mutate history"
        assert registry.claims == before_claims, "refusal must not mutate claims"
        return

    applied_changes: list[StatusChange] = []
    for claim in case["claims"]:
        _assert_claim_conforms_to_schema(claim, case_id)
        change = _apply_offline(registry, claim)
        assert isinstance(change, StatusChange)
        assert change.to_status == claim["status"]
        assert change.as_of == claim["as_of"]
        assert change.claim_origin == claim["claim_origin"]
        assert change.source == claim["source"]
        assert change.cohort == claim.get("cohort")
        applied_changes.append(change)

    assert len(applied_changes) == len(case["claims"])
    _assert_case_expectations(registry, case)


def test_replay_all_fixture_cases_sequentially_without_interference() -> None:
    shared_registry = LifecycleRegistry()

    for case in CASES:
        case_id = case["case_id"]
        expected = case["expected"]
        if expected.get("disposition") == "forbidden_keys":
            before_history = copy.deepcopy(shared_registry.history)
            before_claims = copy.deepcopy(shared_registry.claims)
            with pytest.raises(LifecycleError) as exc_info:
                for claim in case["claims"]:
                    _apply_offline(shared_registry, claim)
            assert exc_info.value.disposition == "forbidden_keys", case_id
            assert shared_registry.history == before_history
            assert shared_registry.claims == before_claims
            continue

        for claim in case["claims"]:
            _apply_offline(shared_registry, claim)

    # Verify every non-refused case still satisfies its expected assertions
    # in the shared registry after all cases have been replayed.
    for case in CASES:
        if case["expected"].get("disposition") == "forbidden_keys":
            continue
        _assert_case_expectations(shared_registry, case)


# ---------------------------------------------------------------------------
# 3. ST01/T01 contract invariants & refusal edge cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "expected_screened"),
    [
        ("prerelease", True),
        ("yanked", True),
        ("maintained", False),
        ("archived", False),
        ("restored", False),
        ("unknown", False),
    ],
)
def test_screening_flag_for_every_supported_status(
    status: str, expected_screened: bool
) -> None:
    registry = LifecycleRegistry()
    _apply_offline(
        registry,
        {
            "product": "synthetic-screen-test",
            "version": "1.0.0",
            "status": status,
            "claim_origin": "submitted",
            "source": "synthetic-publisher",
            "as_of": "2026-06-01T00:00:00Z",
        },
    )
    resolution = _resolve_offline(registry, "synthetic-screen-test", "1.0.0")
    _assert_resolution_conforms_to_schema(resolution, f"screen-{status}")
    assert resolution["status"] == status
    assert resolution["screened"] is expected_screened


def test_unresolved_product_version_defaults_without_eol_date() -> None:
    registry = LifecycleRegistry()
    resolution = _resolve_offline(registry, "synthetic-unregistered", "0.0.1")
    _assert_resolution_conforms_to_schema(resolution, "unresolved")
    assert resolution == {
        "product": "synthetic-unregistered",
        "version": "0.0.1",
        "cohort": None,
        "status": "unknown",
        "screened": False,
        "claim_origin": "inferred",
        "history": [],
    }
    assert "eol_date" not in resolution


def test_multistep_history_append_only_and_status_change_immutable() -> None:
    registry = LifecycleRegistry()
    sequence = [
        ("prerelease", "submitted", "synthetic-ci", "2026-06-01T08:00:00Z"),
        ("maintained", "submitted", "synthetic-publisher", "2026-06-02T08:00:00Z"),
        ("yanked", "observed", "synthetic-registry", "2026-06-03T08:00:00Z"),
        ("restored", "submitted", "synthetic-publisher", "2026-06-04T08:00:00Z"),
        ("archived", "inferred", "synthetic-analysis", "2026-06-05T08:00:00Z"),
    ]
    for status, origin, source, as_of in sequence:
        _apply_offline(
            registry,
            {
                "product": "synthetic-suite",
                "version": "4.2.0",
                "status": status,
                "claim_origin": origin,
                "source": source,
                "as_of": as_of,
            },
        )

    resolution = _resolve_offline(registry, "synthetic-suite", "4.2.0")
    _assert_resolution_conforms_to_schema(resolution, "multistep")
    assert resolution["status"] == "archived"
    assert resolution["screened"] is False
    assert resolution["claim_origin"] == "inferred"
    assert resolution["as_of"] == "2026-06-05T08:00:00Z"

    history = resolution["history"]
    assert [(h["from_status"], h["to_status"]) for h in history] == [
        ("unknown", "prerelease"),
        ("prerelease", "maintained"),
        ("maintained", "yanked"),
        ("yanked", "restored"),
        ("restored", "archived"),
    ]
    assert [h["claim_origin"] for h in history] == [item[1] for item in sequence]
    assert [h["source"] for h in history] == [item[2] for item in sequence]
    assert [h["as_of"] for h in history] == [item[3] for item in sequence]

    change_obj = registry.history[("synthetic-suite", "4.2.0", None)][0]
    with pytest.raises(FrozenInstanceError):
        change_obj.to_status = "maintained"  # type: ignore[misc]


def test_overlapping_cohorts_including_default_none_stay_isolated() -> None:
    registry = LifecycleRegistry()
    claims = [
        (None, "maintained", "submitted", "synthetic-publisher", "2026-06-01T00:00:00Z"),
        ("lts", "maintained", "submitted", "synthetic-publisher", "2026-06-01T01:00:00Z"),
        ("rolling", "prerelease", "observed", "synthetic-mirror", "2026-06-01T02:00:00Z"),
        ("rolling", "yanked", "observed", "synthetic-mirror", "2026-06-01T03:00:00Z"),
        ("lts", "restored", "submitted", "synthetic-publisher", "2026-06-01T04:00:00Z"),
    ]
    for cohort, status, origin, source, as_of in claims:
        claim: dict[str, Any] = {
            "product": "synthetic-platform",
            "version": "2026.6",
            "status": status,
            "claim_origin": origin,
            "source": source,
            "as_of": as_of,
        }
        if cohort is not None:
            claim["cohort"] = cohort
        _apply_offline(registry, claim)

    default_res = _resolve_offline(registry, "synthetic-platform", "2026.6", None)
    lts_res = _resolve_offline(registry, "synthetic-platform", "2026.6", "lts")
    rolling_res = _resolve_offline(registry, "synthetic-platform", "2026.6", "rolling")

    for res, label in ((default_res, "default"), (lts_res, "lts"), (rolling_res, "rolling")):
        _assert_resolution_conforms_to_schema(res, label)

    assert default_res["status"] == "maintained"
    assert default_res["screened"] is False
    assert len(default_res["history"]) == 1

    assert lts_res["status"] == "restored"
    assert lts_res["screened"] is False
    assert [(h["from_status"], h["to_status"]) for h in lts_res["history"]] == [
        ("unknown", "maintained"),
        ("maintained", "restored"),
    ]

    assert rolling_res["status"] == "yanked"
    assert rolling_res["screened"] is True
    assert [(h["from_status"], h["to_status"]) for h in rolling_res["history"]] == [
        ("unknown", "prerelease"),
        ("prerelease", "yanked"),
    ]


@pytest.mark.parametrize(
    ("bad_payload_fn", "expected_token"),
    [
        (lambda base: {**base, "tenant_id": "synthetic-tenant-1"}, "tenant_id"),
        (lambda base: {**base, "meta": {"DeviceUUID": "example-device-1"}}, "meta.DeviceUUID"),
        (
            lambda base: {**base, "extra": [{"installation_count": 4}]},
            "extra[0].installation_count",
        ),
        (
            lambda base: {**base, "nested": {"deep": [{"serial_number": "TEST-SERIAL-001"}]}},
            "nested.deep[0].serial_number",
        ),
        (lambda base: {**base, "owner": {"user_id": "synthetic-user-1"}}, "owner.user_id"),
    ],
)
def test_forbidden_key_tokens_refused_at_any_depth_without_mutation(
    bad_payload_fn: Any, expected_token: str
) -> None:
    base = {
        "product": "synthetic-app",
        "version": "1.0.0",
        "status": "maintained",
        "claim_origin": "submitted",
        "source": "synthetic-publisher",
        "as_of": "2026-06-01T00:00:00Z",
    }
    bad = bad_payload_fn(base)
    hits = scan_forbidden_keys(bad)
    assert expected_token in hits

    registry = LifecycleRegistry()
    _apply_offline(registry, base)
    before_history = copy.deepcopy(registry.history)
    before_claims = copy.deepcopy(registry.claims)

    with pytest.raises(LifecycleError) as exc_info:
        _apply_offline(registry, bad)
    assert exc_info.value.disposition == "forbidden_keys"
    assert expected_token in exc_info.value.audit_reason
    assert registry.history == before_history
    assert registry.claims == before_claims


@pytest.mark.parametrize("missing_field", REQUIRED_CLAIM_FIELDS)
@pytest.mark.parametrize("bad_value", [None, ""])
def test_missing_or_empty_required_field_refused(
    missing_field: str, bad_value: Any
) -> None:
    registry = LifecycleRegistry()
    claim: dict[str, Any] = {
        "product": "synthetic-app",
        "version": "1.0.0",
        "status": "maintained",
        "claim_origin": "submitted",
        "source": "synthetic-publisher",
        "as_of": "2026-06-01T00:00:00Z",
    }
    if bad_value is None:
        claim.pop(missing_field)
    else:
        claim[missing_field] = bad_value

    with pytest.raises(LifecycleError) as exc_info:
        _apply_offline(registry, claim)
    assert exc_info.value.disposition == "invalid_claim"
    assert exc_info.value.audit_reason == f"missing:{missing_field}"
    assert registry.history == {}
    assert registry.claims == {}


@pytest.mark.parametrize("bad_status", ["eol", "deprecated", "active", "MAINTAINED", "unknown_x"])
def test_invalid_status_refused_without_mutation(bad_status: str) -> None:
    registry = LifecycleRegistry()
    claim = {
        "product": "synthetic-app",
        "version": "1.0.0",
        "status": bad_status,
        "claim_origin": "submitted",
        "source": "synthetic-publisher",
        "as_of": "2026-06-01T00:00:00Z",
    }
    with pytest.raises(LifecycleError) as exc_info:
        _apply_offline(registry, claim)
    assert exc_info.value.disposition == "invalid_status"
    assert exc_info.value.audit_reason == bad_status
    assert registry.history == {}
    assert registry.claims == {}


@pytest.mark.parametrize("bad_origin", ["guessed", "automatic", "SUBMITTED", "derived"])
def test_invalid_claim_origin_refused_without_mutation(bad_origin: str) -> None:
    registry = LifecycleRegistry()
    claim = {
        "product": "synthetic-app",
        "version": "1.0.0",
        "status": "maintained",
        "claim_origin": bad_origin,
        "source": "synthetic-publisher",
        "as_of": "2026-06-01T00:00:00Z",
    }
    with pytest.raises(LifecycleError) as exc_info:
        _apply_offline(registry, claim)
    assert exc_info.value.disposition == "invalid_claim_origin"
    assert exc_info.value.audit_reason == bad_origin
    assert registry.history == {}
    assert registry.claims == {}


def test_doc_contract_and_links_stay_synced() -> None:
    doc = DOC_PATH.read_text(encoding="utf-8")
    statuses_block = doc.split("<!-- BEGIN statuses -->", 1)[1].split("<!-- END statuses -->", 1)[0]
    for status in STATUSES:
        assert status in statuses_block

    contract_block = doc.split("<!-- BEGIN contract -->", 1)[1].split("<!-- END contract -->", 1)[0]
    for token in FORBIDDEN_KEY_TOKENS:
        assert token in contract_block

    rules_block = doc.split("<!-- BEGIN rules -->", 1)[1].split("<!-- END rules -->", 1)[0]
    assert "No EOL date is inferred" in rules_block
    assert "Submitted, observed and inferred" in rules_block
    assert "resolve independently" in rules_block

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link in {DOC_PATH}: {target}"
        assert str(resolved).startswith(str(ROOT)), target
