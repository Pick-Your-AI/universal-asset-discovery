"""Offline contract verification suite for UAD-E11-WP03-T01-ST02 (#792).

Verifies the Android Enterprise read-only enrollment import contract
(``docs/architecture/contracts/e11-03-android-enterprise.md``) and parent T01
collector implementation (``collectors/android/enterprise/e11_wp03_android_enterprise.py``
and ``collectors/android/enterprise/e11_wp03_android_enterprise_policy.py``, #774)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e11/android/enterprise/`` (#791) and the parent fixture file
``collectors/android/enterprise/fixtures.json``.

Package-specific invariant:
    Map synthetic managed device refs and policy capabilities without importing
    personal apps; unavailable admin scopes fail closed.

Enforces:
    - All ST01 fixture cases, parent fixture cases, expected outputs, and
      negative controls against the real collector module.
    - Explicit separation of ``unknown`` (unsupported enrollment / unverified
      attributes) from ``denied`` (insufficient or write-capable admin scopes,
      401/403 API errors), ``retired``, and ``malformed`` dispositions, with
      zero fabrication (``inferred: false``).
    - Zero device-control commands (runtime refusal of all write/control
      operations before payload inspection; ``zero_device_control_commands: true``;
      static AST verification of stdlib-only passive collector modules with no
      network/subprocess imports or calls).
    - Explicit reporting of unexercised live Android Enterprise OAuth/API,
      device provisioning, and PostgreSQL persistence capabilities.

Python 3.12+ standard library only (with pytest); 100% offline.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENTERPRISE_DIR = ROOT / "collectors" / "android" / "enterprise"
POLICY_PATH = ENTERPRISE_DIR / "e11_wp03_android_enterprise_policy.py"
IMPORTER_PATH = ENTERPRISE_DIR / "e11_wp03_android_enterprise.py"
PARENT_FIXTURES_PATH = ENTERPRISE_DIR / "fixtures.json"
PARENT_CONTRACT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp03_import_approved_android_enterpri.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "android" / "enterprise"
ST01_FIXTURES_PATH = ST01_FIXTURE_DIR / "fixtures.json"
ST01_EXPECTED_OUTPUTS_PATH = ST01_FIXTURE_DIR / "expected-outputs.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-03-android-enterprise.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

POLICY_MODULE_KEY = "uad_e11_wp03_st02_android_enterprise_policy"
IMPORTER_MODULE_KEY = "uad_e11_wp03_st02_android_enterprise"

INVARIANT_STATEMENT = (
    "Map synthetic managed device refs and policy capabilities without importing "
    "personal apps; unavailable admin scopes fail closed."
)

ALLOWED_COLLECTOR_STDLIB_MODULES = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "e11_wp03_android_enterprise_policy",
        "hashlib",
        "importlib.util",
        "json",
        "pathlib",
        "re",
        "sys",
        "typing",
    }
)

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "imaplib",
        "os",
        "poplib",
        "psycopg",
        "psycopg2",
        "pty",
        "requests",
        "shutil",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
    }
)

FORBIDDEN_AST_CALLS = frozenset(
    {
        "Popen",
        "call",
        "check_call",
        "check_output",
        "create_connection",
        "eval",
        "exec",
        "popen",
        "run",
        "socket",
        "system",
        "urlopen",
    }
)

# Explicit record of capabilities intentionally not exercised offline.
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-android-management-api-oauth-exchange",
        "capability": "Live Google OAuth 2.0 admin token exchange and Android Management API HTTP calls",
        "reason": "Offline verification consumes recorded synthetic JSON payloads; live network sockets and HTTP clients are forbidden.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-android-enterprise-device-enrollment",
        "capability": "Live Android 15 (API level 35) Fully Managed, Work Profile BYOD, COPE, and Dedicated Device provisioning",
        "reason": "Enrollment modes and device responses are replayed from synthetic fixtures; no physical device or DPC runtime is attached.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-device-policy-manager-enforcement",
        "capability": "Live DevicePolicyManager policy sync, compliance reporting, and Managed Play applicationReports",
        "reason": "Policy capabilities and applicationReports are verified against recorded synthetic payloads rather than live DPC enforcement.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-postgres-three-collections-persistence",
        "capability": "Live PostgreSQL user_data, hardware_catalog, and software_catalog table writes and isolation checks",
        "reason": "Three-collection isolation is verified via ParsedEnterpriseRecord and catalog_projection() without database I/O.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-passive-compute-opt-in-gating",
        "capability": "Runtime compute-participation opt-in enforcement (ADR 0002) in downstream scheduling pipelines",
        "reason": "Collector emits passive_compute_opt_in_required: true and zero_device_control_commands: true; scheduler execution is out of scope.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
)


def _load_module(
    name: str,
    path: Path,
    *,
    temp_aliases: dict[str, ModuleType] | None = None,
) -> ModuleType:
    """Load a module under a per-WP sys.modules key before exec_module."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod

    sentinel = object()
    saved: dict[str, Any] = {}
    if temp_aliases:
        for alias, target in temp_aliases.items():
            saved[alias] = sys.modules.get(alias, sentinel)
            sys.modules[alias] = target
    try:
        spec.loader.exec_module(mod)
    finally:
        for alias, prev in saved.items():
            if prev is sentinel:
                sys.modules.pop(alias, None)
            else:
                sys.modules[alias] = prev
    return mod


policy = _load_module(POLICY_MODULE_KEY, POLICY_PATH)
ent = _load_module(
    IMPORTER_MODULE_KEY,
    IMPORTER_PATH,
    temp_aliases={"e11_wp03_android_enterprise_policy": policy},
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_RAW: str = PARENT_FIXTURES_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_DOC: dict[str, Any] = json.loads(PARENT_FIXTURE_RAW)
ST01_FIXTURE_RAW: str = ST01_FIXTURES_PATH.read_text(encoding="utf-8")
ST01_FIXTURE_DOC: dict[str, Any] = json.loads(ST01_FIXTURE_RAW)
ST01_EXPECTED_RAW: str = ST01_EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8")
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_RAW)
ST01_NEGATIVE_RAW: str = ST01_NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
ST01_NEGATIVE_DOC: dict[str, Any] = json.loads(ST01_NEGATIVE_RAW)


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = ent.EnterprisePagination(**merged["pagination"])
    return ent.EnterpriseQueryScope(operation=case["operation"], **merged)


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _apply_fixture_mutation(
    document: dict[str, Any], mutation: dict[str, Any]
) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["android_enterprise"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [t for t in case["tags"] if t != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee all verification runs offline with zero external commands."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(
            f"offline contract suite: network/subprocess call forbidden ({args!r})"
        )

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)
    for attr in ("system", "popen"):
        if hasattr(os, attr):
            monkeypatch.setattr(os, attr, _blocked)


def build_contract_verification_report() -> dict[str, Any]:
    """Return a deterministic verification summary for UAD-E11-WP03-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP03-T01-ST02",
        "issue": 792,
        "parent_work_item": "UAD-E11-WP03-T01",
        "parent_issue": 774,
        "sibling_fixture_work_item": "UAD-E11-WP03-T01-ST01",
        "sibling_fixture_issue": 791,
        "contract": "uad.e11.android.enterprise",
        "pinned_platform": dict(policy.PINNED_PLATFORM),
        "platform_matrix_status": policy.PLATFORM_MATRIX_STATUS,
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "allowed_operations": len(policy.ALLOWED_OPERATIONS),
            "enrollment_modes": len(policy.ENROLLMENT_MODES),
            "parent_fixture_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "st01_fixture_cases": len(ST01_FIXTURE_DOC["cases"]),
            "st01_catalog_projections": len(ST01_EXPECTED_DOC["catalog_projections"]),
            "negative_invalid_scopes": len(ST01_NEGATIVE_DOC["invalid_scopes"]),
            "negative_invalid_pagination_replays": len(
                ST01_NEGATIVE_DOC["invalid_pagination_replays"]
            ),
            "negative_invalid_fixtures": len(ST01_NEGATIVE_DOC["invalid_fixtures"]),
            "negative_refused_operations": len(
                ST01_NEGATIVE_DOC["refused_operations"]
            ),
            "negative_malformed_responses": len(
                ST01_NEGATIVE_DOC["malformed_responses"]
            ),
            "negative_application_classifications": len(
                ST01_NEGATIVE_DOC["application_classifications"]
            ),
            "negative_invisible_and_denied_controls": len(
                ST01_NEGATIVE_DOC["invisible_and_denied_controls"]
            ),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module loading, contract doc, platform matrix & three-collections -----


def test_collector_modules_loaded_under_per_wp_sys_modules_keys() -> None:
    assert POLICY_MODULE_KEY in sys.modules
    assert IMPORTER_MODULE_KEY in sys.modules
    assert sys.modules[POLICY_MODULE_KEY] is policy
    assert sys.modules[IMPORTER_MODULE_KEY] is ent
    assert ent.policy is policy
    assert policy.__file__ == str(POLICY_PATH)
    assert ent.__file__ == str(IMPORTER_PATH)


def test_contract_doc_platform_matrix_and_three_collections_align() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()
    assert PARENT_CONTRACT_TEST_PATH.is_file()

    assert "UAD-E11-WP03-T01" in CONTRACT_DOC
    assert "#774" in CONTRACT_DOC
    assert "#791" in CONTRACT_DOC
    assert "#792" in CONTRACT_DOC
    assert "collectors/android/enterprise/e11_wp03_android_enterprise_policy.py" in CONTRACT_DOC
    assert "collectors/android/enterprise/e11_wp03_android_enterprise.py" in CONTRACT_DOC
    assert "collectors/android/enterprise/fixtures.json" in CONTRACT_DOC
    assert "Android 15 (API level 35)" in CONTRACT_DOC
    assert "2026-12-06" in CONTRACT_DOC
    assert policy.PINNED_PLATFORM == {"platform_version": "Android 15", "api_level": 35}

    for url in (
        policy.ANDROID_ENTERPRISE_DOCUMENTATION_ROOT,
        policy.ANDROID_MANAGEMENT_API_DOCS,
        policy.MANAGED_PROFILES_GUIDE,
        policy.DEVICE_POLICY_MANAGER_DOCS,
    ):
        assert url in CONTRACT_DOC, url

    for op in policy.ALLOWED_OPERATIONS:
        assert op in CONTRACT_DOC, op
    for status in ent.STATUSES:
        assert status in CONTRACT_DOC, status

    assert _extract_doc_block(CONTRACT_DOC, "FIELD POLICY TABLE") == policy.render_field_policy_table()
    assert _extract_doc_block(CONTRACT_DOC, "CASE TABLE") == ent.render_case_table(
        PARENT_FIXTURE_DOC
    )

    android_entries = [
        item for item in PLATFORM_MATRIX["platforms"] if item["platform"] == "Android"
    ]
    assert len(android_entries) == 1
    assert android_entries[0]["status"] == "not-yet-verified"
    assert android_entries[0]["evidence"] is None
    assert policy.PLATFORM_MATRIX_STATUS == "not-yet-verified"

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC
    assert "Physical serial numbers" in THREE_COLLECTIONS_DOC


# --- 2. Fixture bundle metadata, secret hygiene & completeness ----------------


def test_st01_and_parent_fixture_metadata_and_secret_hygiene() -> None:
    st01_loaded = ent.load_fixture(ST01_FIXTURES_PATH)
    parent_loaded = ent.load_fixture(PARENT_FIXTURES_PATH)

    assert st01_loaded["synthetic"] is True
    assert parent_loaded["synthetic"] is True
    assert ST01_EXPECTED_DOC["synthetic"] is True
    assert ST01_EXPECTED_DOC["contains_real_pii_or_serials"] is False
    assert ST01_NEGATIVE_DOC["synthetic"] is True
    assert ST01_NEGATIVE_DOC["contains_real_pii_or_serials"] is False

    parent_ids = {c["id"] for c in parent_loaded["cases"]}
    st01_ids = {c["id"] for c in st01_loaded["cases"]}
    assert parent_ids <= st01_ids
    assert len(st01_loaded["cases"]) == 24

    all_tags = {tag for case in st01_loaded["cases"] for tag in case["tags"]}
    assert ent.REQUIRED_TAGS <= all_tags
    assert {
        "fully-managed",
        "work-profile-byod",
        "cope",
        "dedicated-device",
        "personal-apps-excluded",
        "redacted-pagination",
        "retired-enrollment",
        "insufficient-scope",
        "unsupported",
        "malformed",
        "partial",
        "redacted",
        "unverified-fields",
    } <= all_tags

    for label, raw in (
        ("parent_fixtures", PARENT_FIXTURE_RAW),
        ("st01_fixtures", ST01_FIXTURE_RAW),
        ("st01_expected_outputs", ST01_EXPECTED_RAW),
        ("st01_negative_controls", ST01_NEGATIVE_RAW),
    ):
        assert "BEGIN " not in raw, label
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), label
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), label
        assert not re.search(r"xox[baprs]-[A-Za-z0-9-]{10,}", raw), label
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", raw), label
        assert not re.search(
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", raw
        ), label


# --- 3. ST01 & parent fixture cases, expected outputs & negative controls -----


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in ST01_FIXTURE_DOC["cases"]],
)
def test_st01_fixture_cases_against_real_collector(case: dict[str, Any]) -> None:
    scope = _build_scope(ST01_FIXTURE_DOC["base_scope"], case)
    record = ent.parse_enterprise_response(case["response"], scope)
    dumped = record.to_dict()

    for key, expected_val in case["expected"].items():
        assert dumped[key] == expected_val, (case["id"], key)

    for key, inv_val in ST01_EXPECTED_DOC["envelope_invariants"].items():
        assert dumped[key] == inv_val, (case["id"], key)

    assert dumped["source_record_id"].startswith(
        f"android-enterprise:{case['operation']}:"
    )
    assert re.fullmatch(r"[0-9a-f]{64}", dumped["source_payload_sha256"])
    assert dumped["query_scope"] == scope.to_dict()

    replay = ent.parse_enterprise_response(case["response"], scope)
    assert replay.to_dict() == dumped

    if record.status in {ent.STATUS_DENIED, ent.STATUS_UNSUPPORTED, ent.STATUS_MALFORMED}:
        assert record.managed_device_refs == ()
        assert record.policy_capabilities == {}
        assert record.managed_applications == ()


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE_DOC["cases"]],
)
def test_parent_fixture_cases_against_real_collector(case: dict[str, Any]) -> None:
    scope = _build_scope(PARENT_FIXTURE_DOC["base_scope"], case)
    record = ent.parse_enterprise_response(case["response"], scope)
    dumped = record.to_dict()

    for key, expected_val in case["expected"].items():
        assert dumped[key] == expected_val, (case["id"], key)
    assert dumped["inferred"] is False
    assert dumped["zero_device_control_commands"] is True
    assert dumped["passive_compute_opt_in_required"] is True


def test_st01_redacted_pagination_replay_and_empty_terminal_page() -> None:
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}
    cfg = ST01_EXPECTED_DOC["pagination_replay"]
    expected = cfg["expected"]

    pages = [
        (_build_scope(ST01_FIXTURE_DOC["base_scope"], by_id[cid]), by_id[cid]["response"])
        for cid in cfg["case_ids"]
    ]
    summary = ent.replay_paginated_devices(pages)

    assert summary["page_count"] == expected["page_count"]
    assert len(summary["managed_device_refs"]) == expected["managed_device_count"]
    assert len(summary["managed_applications"]) == expected["managed_application_count"]
    assert (
        summary["excluded_personal_apps_count"]
        == expected["excluded_personal_apps_count"]
    )
    assert (
        summary["excluded_unverified_apps_count"]
        == expected["excluded_unverified_apps_count"]
    )
    assert summary["redacted_fields"] == expected["redacted_fields"]
    assert summary["terminal_next_token"] is None

    p0, p1, p2 = summary["records"]
    assert p0.response_pagination is not None
    assert p0.response_pagination.token_redacted is True
    assert p0.response_pagination.next_token == expected["page_0_next_token"]
    assert p0.response_pagination.next_token == p1.scope.pagination.next_token
    assert ent.REASON_PAGE_TOKEN_REDACTED in p0.partial_reasons

    assert p1.response_pagination is not None
    assert p1.response_pagination.token_redacted is True
    assert p1.response_pagination.next_token == expected["page_1_next_token"]
    assert ent.REASON_PAGE_TOKEN_REDACTED in p1.partial_reasons

    # Terminal empty devices: [] page is valid and never infers uninstall.
    assert p2.response_pagination is not None
    assert p2.response_pagination.next_token is None
    assert p2.status == expected["terminal_status"] == ent.STATUS_COMPLETE
    assert p2.managed_device_refs == ()
    assert p2.partial_reasons == ()

    serialized = json.dumps([r.to_dict() for r in summary["records"]])
    for raw_token in cfg["forbidden_raw_tokens"]:
        assert raw_token not in serialized


@pytest.mark.parametrize(
    ("case_id", "expected_projection"),
    list(ST01_EXPECTED_DOC["catalog_projections"].items()),
    ids=list(ST01_EXPECTED_DOC["catalog_projections"].keys()),
)
def test_st01_expected_catalog_projections_and_isolation(
    case_id: str, expected_projection: dict[str, Any]
) -> None:
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}
    case = by_id[case_id]
    record = ent.parse_enterprise_response(
        case["response"], _build_scope(ST01_FIXTURE_DOC["base_scope"], case)
    )
    assert ent.catalog_projection(record) == expected_projection


def test_st01_catalog_projection_rejects_all_forbidden_unit_tokens() -> None:
    controls = ST01_NEGATIVE_DOC["catalog_admission_controls"]
    for case in ST01_FIXTURE_DOC["cases"]:
        record = ent.parse_enterprise_response(
            case["response"], _build_scope(ST01_FIXTURE_DOC["base_scope"], case)
        )
        projection = ent.catalog_projection(record)
        serialized = json.dumps(projection)
        for token in controls["forbidden_in_catalog_projection"]:
            assert token not in serialized, (case["id"], token)

    for leaf in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{leaf}") == "user_data_only", leaf
    for leaf in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{leaf}") == "catalog_safe", leaf

    with pytest.raises(ValueError):
        policy.catalog_admission("")
    with pytest.raises(ent.EnterpriseContractError):
        ent.catalog_projection({"not": "a-record"})


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_DOC["invalid_scopes"],
    ids=[case["id"] for case in ST01_NEGATIVE_DOC["invalid_scopes"]],
)
def test_st01_negative_invalid_scopes_fail_closed(case: dict[str, Any]) -> None:
    data = {
        **ST01_FIXTURE_DOC["base_scope"],
        "operation": "enterprises.devices.list",
        **case["override"],
    }
    with pytest.raises(ent.EnterpriseContractError, match=case["expected_error"]):
        if isinstance(data.get("pagination"), dict):
            data["pagination"] = ent.EnterprisePagination(**data["pagination"])
        ent.EnterpriseQueryScope(**data)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_DOC["invalid_pagination_replays"],
    ids=[case["id"] for case in ST01_NEGATIVE_DOC["invalid_pagination_replays"]],
)
def test_st01_negative_invalid_pagination_replays_fail_closed(
    case: dict[str, Any],
) -> None:
    by_id = {c["id"]: c for c in ST01_FIXTURE_DOC["cases"]}
    kind = case["kind"]

    if kind == "empty":
        pages: list[Any] = []
    elif kind in {"non_contiguous", "wrong_operation"}:
        pages = [
            (_build_scope(ST01_FIXTURE_DOC["base_scope"], by_id[cid]), by_id[cid]["response"])
            for cid in case["case_ids"]
        ]
    elif kind == "denied_page":
        denied_case = copy.deepcopy(by_id[case["case_ids"][0]])
        denied_case["scope"] = {
            **denied_case["scope"],
            "pagination": {"page_index": 0, "page_size": 2},
        }
        pages = [(_build_scope(ST01_FIXTURE_DOC["base_scope"], denied_case), denied_case["response"])]
    elif kind == "missing_next_token":
        c0 = by_id["redacted-pagination-page-0"]
        c2 = by_id["redacted-pagination-last-page"]
        pages = [
            (_build_scope(ST01_FIXTURE_DOC["base_scope"], c0), {"devices": []}),
            (_build_scope(ST01_FIXTURE_DOC["base_scope"], c2), c2["response"]),
        ]
    elif kind == "dangling_next_token":
        c0 = by_id["redacted-pagination-page-0"]
        c1 = by_id["redacted-pagination-page-1"]
        pages = [
            (_build_scope(ST01_FIXTURE_DOC["base_scope"], c0), c0["response"]),
            (
                _build_scope(ST01_FIXTURE_DOC["base_scope"], c1),
                {"devices": [], "nextPageToken": "synthetic-dangling-token"},
            ),
        ]
    else:
        raise AssertionError(f"unknown invalid_pagination_replays kind: {kind!r}")

    with pytest.raises(ent.EnterpriseContractError, match=case["expected_error"]):
        ent.replay_paginated_devices(pages)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_DOC["invalid_fixtures"],
    ids=[case["id"] for case in ST01_NEGATIVE_DOC["invalid_fixtures"]],
)
def test_st01_negative_invalid_fixture_mutations_fail_closed(
    case: dict[str, Any],
) -> None:
    mutated = _apply_fixture_mutation(ST01_FIXTURE_DOC, case["mutation"])
    with pytest.raises(ent.EnterpriseContractError, match=case["expected_error"]):
        ent.validate_fixture(mutated)


@pytest.mark.parametrize("operation", ST01_NEGATIVE_DOC["refused_operations"])
def test_st01_negative_refused_operations(operation: str) -> None:
    assert policy.classify_operation(operation) == "refused"
    if operation:
        scope = ent.EnterpriseQueryScope(
            operation=operation, **ST01_FIXTURE_DOC["base_scope"]
        )
        rec = ent.parse_enterprise_response({"devices": []}, scope)
        assert rec.status == ent.STATUS_UNSUPPORTED
        assert rec.partial_reasons == (ent.REASON_WRITE_OR_CONTROL,)
        assert rec.managed_device_refs == ()
        assert rec.policy_capabilities == {}
        assert rec.managed_applications == ()
        assert rec.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_DOC["malformed_responses"],
    ids=[case["id"] for case in ST01_NEGATIVE_DOC["malformed_responses"]],
)
def test_st01_negative_malformed_responses(case: dict[str, Any]) -> None:
    scope = ent.EnterpriseQueryScope(
        operation=case["operation"], **ST01_FIXTURE_DOC["base_scope"]
    )
    rec = ent.parse_enterprise_response(case["response"], scope)
    assert rec.status == case["expected_status"] == ent.STATUS_MALFORMED
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.managed_device_refs == ()
    assert rec.policy_capabilities == {}
    assert rec.managed_applications == ()


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_DOC["application_classifications"],
    ids=[
        f"app-class-{idx}"
        for idx in range(len(ST01_NEGATIVE_DOC["application_classifications"]))
    ],
)
def test_st01_application_classifications(case: dict[str, Any]) -> None:
    assert policy.classify_application_entry(case["entry"]) == case["expected"]


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_DOC["invisible_and_denied_controls"],
    ids=[case["id"] for case in ST01_NEGATIVE_DOC["invisible_and_denied_controls"]],
)
def test_st01_negative_invisible_and_denied_controls(case: dict[str, Any]) -> None:
    scope_dict = {**ST01_FIXTURE_DOC["base_scope"], **case["scope_override"]}
    scope = ent.EnterpriseQueryScope(operation=case["operation"], **scope_dict)
    rec = ent.parse_enterprise_response(case["response"], scope)
    assert rec.status == case["expected_status"]
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.managed_device_refs == ()
    assert rec.policy_capabilities == {}
    assert rec.managed_applications == ()
    if "expected_api_error_status" in case:
        assert rec.errors[0]["status"] == case["expected_api_error_status"]


def test_st01_boundary_truncation_limits() -> None:
    scope_list = ent.EnterpriseQueryScope(
        operation="enterprises.devices.list",
        **ST01_FIXTURE_DOC["base_scope"],
    )
    many_devices = [
        {"name": f"enterprises/EXAMPLE-ENT-0001/devices/SYNTH-D-{i}", "state": "ACTIVE"}
        for i in range(policy.MAX_DEVICES_PER_PAGE + 4)
    ]
    bounded_devices = ent.parse_enterprise_response({"devices": many_devices}, scope_list)
    assert bounded_devices.status == ent.STATUS_PARTIAL
    assert ent.REASON_DEVICE_LIMIT in bounded_devices.partial_reasons
    assert len(bounded_devices.managed_device_refs) == policy.MAX_DEVICES_PER_PAGE

    scope_get = ent.EnterpriseQueryScope(
        operation="enterprises.devices.get",
        **ST01_FIXTURE_DOC["base_scope"],
    )
    many_apps = [
        {
            "packageName": f"com.example.managed.app{i}",
            "displayName": f"Example Managed App {i}",
            "applicationSource": "FULLY_MANAGED",
        }
        for i in range(policy.MAX_APPLICATIONS_PER_DEVICE + 2)
    ]
    bounded_apps = ent.parse_enterprise_response(
        {
            "name": "enterprises/EXAMPLE-ENT-0001/devices/SYNTH-D-1",
            "state": "ACTIVE",
            "applicationReports": many_apps,
        },
        scope_get,
    )
    assert bounded_apps.status == ent.STATUS_PARTIAL
    assert ent.REASON_APP_LIMIT in bounded_apps.partial_reasons
    assert len(bounded_apps.managed_applications) == policy.MAX_APPLICATIONS_PER_DEVICE


# --- 4. Package-specific invariants -------------------------------------------


def test_package_invariant_managed_refs_and_policy_capabilities_across_enrollments() -> None:
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    # Fully managed & dedicated policy capabilities preserve core policy knobs + invariants.
    fm = ent.parse_enterprise_response(
        by_id["fully-managed-device-get"]["response"],
        _build_scope(ST01_FIXTURE_DOC["base_scope"], by_id["fully-managed-device-get"]),
    )
    assert fm.status == ent.STATUS_COMPLETE
    assert fm.policy_capabilities["work_profile_isolated"] is False
    assert fm.policy_capabilities["personal_apps_blocked"] is True
    assert fm.policy_capabilities["passive_compute_opt_in_required"] is True
    assert [app["packageName"] for app in fm.managed_applications] == [
        "com.example.managed.workmail"
    ]

    ded = ent.parse_enterprise_response(
        by_id["dedicated-device-policy-get"]["response"],
        _build_scope(ST01_FIXTURE_DOC["base_scope"], by_id["dedicated-device-policy-get"]),
    )
    assert ded.status == ent.STATUS_COMPLETE
    assert ded.managed_device_refs == ()
    assert ded.policy_capabilities["work_profile_isolated"] is False
    assert ded.policy_capabilities["personal_apps_blocked"] is True
    assert ded.policy_capabilities["passive_compute_opt_in_required"] is True

    # BYOD and COPE enforce work_profile_isolated=True while excluding personal apps.
    for case_id in ("work-profile-byod-personal-apps-excluded", "cope-work-and-personal-isolation"):
        rec = ent.parse_enterprise_response(
            by_id[case_id]["response"],
            _build_scope(ST01_FIXTURE_DOC["base_scope"], by_id[case_id]),
        )
        assert rec.status == ent.STATUS_PARTIAL
        assert rec.policy_capabilities["work_profile_isolated"] is True
        assert rec.policy_capabilities["personal_apps_blocked"] is True
        assert rec.excluded_personal_apps_count >= 1
        assert ent.REASON_PERSONAL_APPS_EXCLUDED in rec.partial_reasons


def test_package_invariant_personal_apps_never_imported_in_any_enrollment_mode() -> None:
    personal_variants = [
        {
            "packageName": "com.example.personal.source.alpha",
            "displayName": "Personal Source Alpha",
            "versionName": "9.0.1",
            "applicationSource": src,
        }
        for src in sorted(policy.PERSONAL_APP_SOURCES)
    ] + [
        {
            "packageName": "com.example.personal.marker.beta",
            "displayName": "Personal Marker Beta",
            "versionName": "1.2.3",
            "applicationSource": "WORK_PROFILE",
            "profileScope": marker,
        }
        for marker in sorted(policy.PERSONAL_PROFILE_MARKERS)
    ] + [
        {
            "packageName": "com.example.personal.flag.ispersonal",
            "displayName": "Personal Flag Gamma",
            "applicationSource": "MANAGED_PLAY",
            "isPersonalProfile": True,
        },
        {
            "packageName": "com.example.personal.flag.notwork",
            "displayName": "Personal Flag Delta",
            "applicationSource": "WORK_PROFILE",
            "isWorkProfile": False,
        },
        {
            "packageName": "com.example.personal.flag.unmanaged",
            "displayName": "Personal Flag Epsilon",
            "applicationSource": "ENTERPRISE_MANAGED",
            "managed": False,
        },
    ]
    managed_entry = {
        "packageName": "com.example.managed.allowed",
        "displayName": "Example Managed Allowed",
        "versionName": "2.0.0",
        "versionCode": 200,
        "applicationSource": "WORK_PROFILE",
        "state": "INSTALLED",
    }

    for mode, mgmt, own in (
        (policy.FULLY_MANAGED, "DEVICE_OWNER", "COMPANY_OWNED"),
        (policy.WORK_PROFILE_BYOD, "PROFILE_OWNER", "PERSONALLY_OWNED"),
        (policy.COPE, "PROFILE_OWNER", "COMPANY_OWNED"),
        (policy.DEDICATED_DEVICE, "DEVICE_OWNER", "COMPANY_OWNED"),
    ):
        scope = ent.EnterpriseQueryScope(
            operation="enterprises.devices.get",
            **{**ST01_FIXTURE_DOC["base_scope"], "enrollment_mode": mode},
        )
        payload = {
            "name": f"enterprises/EXAMPLE-ENT-0001/devices/SYNTH-{mode}",
            "state": "ACTIVE",
            "managementMode": mgmt,
            "ownership": own,
            "apiLevel": 35,
            "appliedPolicyVersion": "1",
            "hardwareInfo": {"manufacturer": "ExampleMaker", "model": "Example 15"},
            "softwareInfo": {"androidVersion": "15", "securityPatchLevel": "2026-11-05"},
            "applicationReports": [managed_entry, *personal_variants],
        }
        rec = ent.parse_enterprise_response(payload, scope)
        assert rec.excluded_personal_apps_count == len(personal_variants), mode
        assert [app["packageName"] for app in rec.managed_applications] == [
            "com.example.managed.allowed"
        ]
        assert ent.REASON_PERSONAL_APPS_EXCLUDED in rec.partial_reasons

        dumped_json = json.dumps(rec.to_dict())
        proj_json = json.dumps(ent.catalog_projection(rec))
        for p_app in personal_variants:
            assert p_app["packageName"] not in dumped_json
            assert p_app["displayName"] not in dumped_json
            assert p_app["packageName"] not in proj_json
            assert p_app["displayName"] not in proj_json


def test_package_invariant_byod_withholds_and_redacts_unexpected_hardware_ids() -> None:
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}
    privacy = ST01_NEGATIVE_DOC["privacy_and_scope_controls"]
    case = by_id["work-profile-byod-unexpected-hardware-identifiers"]

    rec = ent.parse_enterprise_response(
        case["response"], _build_scope(ST01_FIXTURE_DOC["base_scope"], case)
    )
    assert rec.status == ent.STATUS_PARTIAL
    assert ent.REASON_HARDWARE_WITHHELD in rec.partial_reasons
    assert ent.REASON_UNEXPECTED_HARDWARE in rec.partial_reasons
    for withheld_field in (
        "serialNumber",
        "imei",
        "meid",
        "wifiMacAddress",
        "bluetoothMacAddress",
    ):
        assert withheld_field in rec.redacted_fields
        assert withheld_field not in rec.managed_device_refs[0]["hardwareInfo"]

    dumped_json = json.dumps(rec.to_dict())
    for forbidden_token in privacy["forbidden_byod_hardware_tokens"]:
        assert forbidden_token not in dumped_json


def test_package_invariant_unavailable_and_write_admin_scopes_fail_closed() -> None:
    valid_device_payload = {
        "name": "enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-DEV-0001",
        "state": "ACTIVE",
        "managementMode": "DEVICE_OWNER",
        "ownership": "COMPANY_OWNED",
    }
    valid_policy_payload = {
        "name": "enterprises/EXAMPLE-ENT-0001/policies/EXAMPLE-POLICY",
        "version": "1",
        "cameraDisabled": False,
    }
    matrix = [
        ("enterprises.devices.list", (), ent.REASON_INSUFFICIENT_SCOPE, {"devices": [valid_device_payload]}),
        ("enterprises.devices.list", ("androidmanagement.policies.readonly",), ent.REASON_INSUFFICIENT_SCOPE, {"devices": [valid_device_payload]}),
        ("enterprises.devices.list", ("https://www.googleapis.com/auth/userinfo.email",), ent.REASON_INSUFFICIENT_SCOPE, {"devices": [valid_device_payload]}),
        ("enterprises.devices.get", (), ent.REASON_INSUFFICIENT_SCOPE, valid_device_payload),
        ("enterprises.devices.get", ("androidmanagement.policies.readonly",), ent.REASON_INSUFFICIENT_SCOPE, valid_device_payload),
        ("enterprises.policies.get", (), ent.REASON_INSUFFICIENT_SCOPE, valid_policy_payload),
        ("enterprises.policies.get", ("androidmanagement.devices.readonly",), ent.REASON_INSUFFICIENT_SCOPE, valid_policy_payload),
        ("enterprises.devices.list", ("androidmanagement",), ent.REASON_WRITE_SCOPE_DISALLOWED, {"devices": [valid_device_payload]}),
        ("enterprises.devices.get", ("https://www.googleapis.com/auth/androidmanagement",), ent.REASON_WRITE_SCOPE_DISALLOWED, valid_device_payload),
        ("enterprises.policies.get", ("androidmanagement.readonly", "androidmanagement.write"), ent.REASON_WRITE_SCOPE_DISALLOWED, valid_policy_payload),
        ("enterprises.devices.get", ("androidmanagement.readonly", "androidmanagement.devices.write"), ent.REASON_WRITE_SCOPE_DISALLOWED, valid_device_payload),
        ("enterprises.policies.get", ("androidmanagement.readonly", "androidmanagement.policies.write"), ent.REASON_WRITE_SCOPE_DISALLOWED, valid_policy_payload),
    ]
    for op, scopes, expected_reason, payload in matrix:
        scope = ent.EnterpriseQueryScope(
            operation=op,
            **{**ST01_FIXTURE_DOC["base_scope"], "granted_scopes": list(scopes)},
        )
        rec = ent.parse_enterprise_response(payload, scope)
        assert rec.status == ent.STATUS_DENIED, (op, scopes)
        assert rec.partial_reasons == (expected_reason,), (op, scopes)
        assert rec.managed_device_refs == ()
        assert rec.policy_capabilities == {}
        assert rec.managed_applications == ()
        assert ent.catalog_projection(rec) == {
            "hardware_catalog": [],
            "software_catalog": {"operating_systems": [], "managed_applications": []},
        }


# --- 5. Explicit unknown / denied separation ----------------------------------


def test_explicit_unknown_denied_retired_and_unverified_separation() -> None:
    # 1. Unknown enrollment mode always fails closed as "unsupported" (never "denied" or "retired").
    for op in policy.ALLOWED_OPERATIONS:
        unknown_scope = ent.EnterpriseQueryScope(
            operation=op,
            **{**ST01_FIXTURE_DOC["base_scope"], "enrollment_mode": policy.UNKNOWN_ENROLLMENT},
        )
        rec = ent.parse_enterprise_response(
            {
                "name": "enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-DEV-UNVERIFIED",
                "state": "ACTIVE",
            },
            unknown_scope,
        )
        assert rec.status == ent.STATUS_UNSUPPORTED
        assert rec.partial_reasons == (ent.REASON_UNSUPPORTED_ENROLLMENT,)
        assert rec.managed_device_refs == ()
        assert rec.policy_capabilities == {}
        assert rec.managed_applications == ()

    # 2. Missing/insufficient/write admin scopes & 401/403 API errors always resolve "denied"
    #    (never coerced to "unsupported" or "unknown").
    denied_scope = ent.EnterpriseQueryScope(
        operation="enterprises.devices.get",
        **{**ST01_FIXTURE_DOC["base_scope"], "granted_scopes": ()},
    )
    denied_rec = ent.parse_enterprise_response({"name": "d", "state": "ACTIVE"}, denied_scope)
    assert denied_rec.status == ent.STATUS_DENIED
    assert denied_rec.partial_reasons == (ent.REASON_INSUFFICIENT_SCOPE,)

    for code, api_status in (
        (401, "UNAUTHENTICATED"),
        (403, "PERMISSION_DENIED"),
        (403, "INSUFFICIENT_SCOPE"),
    ):
        api_err_scope = ent.EnterpriseQueryScope(
            operation="enterprises.devices.list",
            **ST01_FIXTURE_DOC["base_scope"],
        )
        api_err_rec = ent.parse_enterprise_response(
            {"error": {"code": code, "status": api_status, "message": "Synthetic denied"}},
            api_err_scope,
        )
        assert api_err_rec.status == ent.STATUS_DENIED
        assert api_err_rec.partial_reasons == (ent.REASON_INSUFFICIENT_SCOPE,)
        assert api_err_rec.errors[0]["status"] == api_status

    # 3. Missing/unverified fields & unverified app sources stay explicit in unverified_fields
    #    with inferred=False (never fabricated or conflated with denied).
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}
    unverified_case = by_id["unverified-fields-explicit"]
    unverified_rec = ent.parse_enterprise_response(
        unverified_case["response"],
        _build_scope(ST01_FIXTURE_DOC["base_scope"], unverified_case),
    )
    assert unverified_rec.status == ent.STATUS_COMPLETE
    assert unverified_rec.to_dict()["inferred"] is False
    assert set(unverified_rec.unverified_fields) == {
        "device.apiLevel",
        "device.appliedPolicyVersion",
        "device.hardwareInfo.model",
        "device.softwareInfo.securityPatchLevel",
        "policy_capabilities.encryptionPolicy",
        "policy_capabilities.playStoreMode",
        "policy_capabilities.screenCaptureDisabled",
    }
    assert "policy_capabilities.cameraDisabled" not in unverified_rec.unverified_fields

    cope_case = by_id["cope-work-and-personal-isolation"]
    cope_rec = ent.parse_enterprise_response(
        cope_case["response"],
        _build_scope(ST01_FIXTURE_DOC["base_scope"], cope_case),
    )
    assert cope_rec.excluded_unverified_apps_count == 1
    assert any(
        field.endswith(".applicationSource") for field in cope_rec.unverified_fields
    )

    # 4. Retired enrollment clears active apps and never fabricates active capabilities.
    retired_case = by_id["retired-enrollment-deleted"]
    retired_rec = ent.parse_enterprise_response(
        retired_case["response"],
        _build_scope(ST01_FIXTURE_DOC["base_scope"], retired_case),
    )
    assert retired_rec.status == ent.STATUS_RETIRED
    assert retired_rec.partial_reasons == (ent.REASON_RETIRED,)
    assert retired_rec.managed_applications == ()
    assert retired_rec.policy_capabilities == {}


# --- 6. Zero device-control commands (runtime + static AST) -----------------


def test_zero_device_control_commands_runtime_and_source_ast() -> None:
    # Runtime: all non-readonly/device-control ops are refused BEFORE payload inspection.
    control_ops = (
        *ST01_NEGATIVE_DOC["refused_operations"],
        "enterprises.devices.reboot",
        "enterprises.devices.wipe",
        "enterprises.devices.lock",
        "enterprises.policies.create",
    )
    for op in control_ops:
        assert policy.classify_operation(op) == "refused", op
        if not op:
            continue
        # Even with full read-only scopes and a synthetic device payload, control ops refuse immediately.
        scope = ent.EnterpriseQueryScope(
            operation=op,
            **ST01_FIXTURE_DOC["base_scope"],
        )
        rec = ent.parse_enterprise_response(
            {
                "name": "enterprises/EXAMPLE-ENT-0001/devices/EXAMPLE-DEV-0001",
                "state": "ACTIVE",
                "command": "WIPE",
            },
            scope,
        )
        assert rec.status == ent.STATUS_UNSUPPORTED
        assert rec.partial_reasons == (ent.REASON_WRITE_OR_CONTROL,)
        assert rec.managed_device_refs == ()
        assert rec.policy_capabilities == {}
        assert rec.managed_applications == ()
        assert rec.to_dict()["zero_device_control_commands"] is True

    # Static AST check: both collector modules are stdlib-only and contain zero
    # network, subprocess, shell, or dynamic code execution imports/calls.
    for path in (POLICY_PATH, IMPORTER_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported_roots: set[str] = set()
        imported_full: set[str] = set()
        called_names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_full.add(alias.name)
                    imported_roots.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_full.add(node.module)
                imported_roots.add(node.module.split(".", 1)[0])
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called_names.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called_names.add(node.func.attr)

        assert imported_roots.isdisjoint(FORBIDDEN_RUNTIME_IMPORTS), (
            path.name,
            imported_roots & FORBIDDEN_RUNTIME_IMPORTS,
        )
        assert imported_full <= ALLOWED_COLLECTOR_STDLIB_MODULES, (
            path.name,
            imported_full - ALLOWED_COLLECTOR_STDLIB_MODULES,
        )
        assert called_names.isdisjoint(FORBIDDEN_AST_CALLS), (
            path.name,
            called_names & FORBIDDEN_AST_CALLS,
        )


# --- 7. Explicit unexercised-capability reporting ---------------------------


def test_unexercised_capabilities_are_explicitly_reported_without_inference() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP03-T01-ST02"
    assert report["issue"] == 792
    assert report["parent_work_item"] == "UAD-E11-WP03-T01"
    assert report["parent_issue"] == 774
    assert report["sibling_fixture_work_item"] == "UAD-E11-WP03-T01-ST01"
    assert report["sibling_fixture_issue"] == 791
    assert report["contract"] == "uad.e11.android.enterprise"
    assert report["pinned_platform"] == {"platform_version": "Android 15", "api_level": 35}
    assert report["platform_matrix_status"] == "not-yet-verified"
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_device_used"] is False
    assert report["device_runtime_proven"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True

    assert report["exercised"]["parent_fixture_cases"] == len(PARENT_FIXTURE_DOC["cases"])
    assert report["exercised"]["st01_fixture_cases"] == len(ST01_FIXTURE_DOC["cases"])
    assert report["exercised"]["st01_catalog_projections"] == len(
        ST01_EXPECTED_DOC["catalog_projections"]
    )

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    ids = [item["id"] for item in unexercised]
    assert len(ids) == len(set(ids))
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["status"] == "unexercised_offline"
        assert item["device_runtime_proven"] is False
