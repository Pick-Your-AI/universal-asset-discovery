"""Offline stdlib-only contract verification suite for UAD-E13-WP04-T01-ST02 (#948).

Executes all contract checks for ``docs/architecture/contracts/e13-04-users-profile.md``
against the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e13/users/profile/``,
#947) and the parent T01 implementation (``services/api/users/profile/``, #915), using
Python 3.12+ standard library only (plus pytest), 100% offline.

Package-specific invariant:
    Permit only allowlisted own fields; exclude other tenant membership and
    credential information.

Records explicit unexercised capabilities aligned with E13-04 Section 11 without
mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROFILE_PKG_DIR = ROOT / "services" / "api" / "users" / "profile"
PROFILE_MODELS_PATH = PROFILE_PKG_DIR / "user_profile_models.py"
PROFILE_SERVICE_PATH = PROFILE_PKG_DIR / "user_profile_service.py"
PARENT_FIXTURE_PATH = PROFILE_PKG_DIR / "fixtures.json"
PARENT_TESTS_PATH = PROFILE_PKG_DIR / "test_api_users_profile.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "users" / "profile"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TESTS_PATH = ROOT / "tests" / "contracts" / "test_e13_wp04_st01_user_apis.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-04-users-profile.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

INVARIANT_STATEMENT = (
    "Permit only allowlisted own fields; exclude other tenant membership and "
    "credential information."
)

PROJECTION_KEYS: frozenset[str] = frozenset(
    {
        "principal_id",
        "display_name",
        "email",
        "preferences",
        "explicit_preferences",
        "version",
        "updated_at",
    }
)

ALLOWLISTED_PREFERENCES: frozenset[str] = frozenset(
    {
        "theme",
        "density",
        "items_per_page",
        "notifications_email",
        "timezone",
        "locale",
    }
)

FORBIDDEN_LEAK_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "tenants",
        "membership",
        "memberships",
        "role",
        "roles",
        "scope",
        "scopes",
        "permission",
        "permissions",
        "credential_id",
        "credentials",
        "session_id",
        "subject_id",
        "collector_id",
        "device_id",
        "password",
        "access_token",
        "refresh_token",
        "issuer",
        "audience",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "postgresql-user-data-persistence",
        "capability": "PostgreSQL user_data persistence, row locking, and transactional DDL",
        "boundary": "E13-04 Section 11 / PostgreSQL user_data schema",
        "verified_offline": False,
        "reason": (
            "Parent implementation uses in-memory ProfileStore; live PostgreSQL "
            "connections, schema migrations, and concurrent SQL row locks are deferred."
        ),
    },
    {
        "id": "live-http-transport-and-tls",
        "capability": "Live ASGI/WSGI HTTP server, TLS termination, and HTTP middleware routing",
        "boundary": "E13-04 Section 11 / HTTP transport layer",
        "verified_offline": False,
        "reason": (
            "Contract verification dispatches directly to handle_request() without "
            "opening sockets or running an HTTP server."
        ),
    },
    {
        "id": "upstream-token-signature-verification",
        "capability": "OIDC JWT/mTLS token parsing, signature verification, and principal resolution",
        "boundary": "E13-02 auth identity / E13-03 membership lookup",
        "verified_offline": False,
        "reason": (
            "InteractiveUserPrincipal, CollectorServicePrincipal, and membership mappings "
            "are supplied as pre-verified synthetic objects."
        ),
    },
    {
        "id": "profile-claim-mutation-history",
        "capability": "Email and display_name claim updates and historical claim audit log",
        "boundary": "E07 user identity model / E13-04 Section 11",
        "verified_offline": False,
        "reason": (
            "Claim mutation history is owned by the user identity model; this API "
            "exposes current display_name and email read-only."
        ),
    },
    {
        "id": "rate-limiting-audit-and-retention",
        "capability": "Per-principal rate limiting, audit-event emission, and data retention policies",
        "boundary": "E13-19 rate limiting / E14 retention policy",
        "verified_offline": False,
        "reason": (
            "Deferred in E13-04 Section 11 to separate E13/E14 packages."
        ),
    },
    {
        "id": "multi-process-idempotency-coordination",
        "capability": "Distributed multi-worker idempotency cache consistency across pods",
        "boundary": "ProfileStore._idempotency bounded per-principal cache",
        "verified_offline": False,
        "reason": (
            "Bounded 32-entry idempotency behavior is verified in-process only; "
            "cross-process store replication is unexercised offline."
        ),
    },
)


def _load_profile_package() -> tuple[Any, Any]:
    """Load the parent T01 profile package via spec_from_file_location."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    pkg_name = "services.api.users.profile"
    if pkg_name not in sys.modules:
        pkg_spec = importlib.util.spec_from_file_location(
            pkg_name,
            PROFILE_PKG_DIR / "__init__.py",
            submodule_search_locations=[str(PROFILE_PKG_DIR)],
        )
        assert pkg_spec is not None and pkg_spec.loader is not None
        pkg_mod = importlib.util.module_from_spec(pkg_spec)
        sys.modules[pkg_spec.name] = pkg_mod
        pkg_spec.loader.exec_module(pkg_mod)

    models_name = f"{pkg_name}.user_profile_models"
    if models_name in sys.modules:
        models_mod = sys.modules[models_name]
    else:
        m_spec = importlib.util.spec_from_file_location(models_name, PROFILE_MODELS_PATH)
        assert m_spec is not None and m_spec.loader is not None
        models_mod = importlib.util.module_from_spec(m_spec)
        sys.modules[m_spec.name] = models_mod
        m_spec.loader.exec_module(models_mod)

    service_name = f"{pkg_name}.user_profile_service"
    if service_name in sys.modules:
        service_mod = sys.modules[service_name]
    else:
        s_spec = importlib.util.spec_from_file_location(service_name, PROFILE_SERVICE_PATH)
        assert s_spec is not None and s_spec.loader is not None
        service_mod = importlib.util.module_from_spec(s_spec)
        sys.modules[s_spec.name] = service_mod
        s_spec.loader.exec_module(service_mod)

    return models_mod, service_mod


models, service = _load_profile_package()
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)

ST01_CASES_DATA: dict[str, Any] = service.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]

PARENT_FIXTURE_DATA: dict[str, Any] = service.load_fixture(PARENT_FIXTURE_PATH)
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocess() -> Any:
    """Guarantee every test executes 100% offline with zero network or subprocess I/O."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline contract suite: no sockets")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no urlopen"),
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("offline contract suite: no subprocess")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline contract suite: no subprocess")
        ),
    ):
        yield


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _build_principal(fixture: dict[str, Any], name: str | None) -> Any:
    if name is None:
        return None
    raw = fixture["principals"][name]
    common = {
        "principal_id": raw["principal_id"],
        "tenant_id": fixture["tenants"][raw["tenant_id"]],
        "scopes": frozenset(raw["scopes"]),
        "issuer": raw["issuer"],
        "audience": raw["audience"],
        "issued_at": _dt(raw["issued_at"]),
        "expires_at": _dt(raw["expires_at"]),
    }
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            collector_id=raw["collector_id"],
            device_id=raw["device_id"],
            credential_id=raw["credential_id"],
            collector_type=raw["collector_type"],
            **common,
        )
    return InteractiveUserPrincipal(
        subject_id=raw["subject_id"],
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        **common,
    )


def _build_membership(fixture: dict[str, Any], name: str | None) -> dict[str, Any] | None:
    if name is None:
        return None
    raw = fixture["memberships"][name]
    return {**raw, "tenant_id": fixture["tenants"][raw["tenant_id"]]}


def _path_for_case(fixture: dict[str, Any], case: dict[str, Any]) -> str:
    if "path_principal_id" in case:
        principal_id = case["path_principal_id"]
    elif "path_principal" in case:
        principal_id = fixture["principals"][case["path_principal"]]["principal_id"]
    else:
        principal_id = fixture["unknown_principal_id"]
    path = f"/api/v1/users/{principal_id}/profile"
    if case["op"] == "patch":
        path += "/preferences"
    if case.get("query"):
        path += "?" + case["query"]
    return path


def _snapshot_store(fixture: dict[str, Any], store: Any) -> dict[str, tuple[Any, ...]]:
    snap: dict[str, tuple[Any, ...]] = {}
    for profile in fixture["profiles"]:
        rec = store.get(profile["principal_id"])
        assert rec is not None
        snap[rec.principal_id] = (
            rec.tenant_id,
            rec.display_name,
            rec.email,
            rec.version,
            rec.updated_at,
            copy.deepcopy(rec.preferences),
        )
    return snap


def _dispatch(
    fixture: dict[str, Any],
    store: Any,
    *,
    method: str,
    path: str,
    principal_name: str | None,
    membership_name: str | None,
    body: Any = None,
    request_id: str | None = None,
    now: int | None = None,
) -> Any:
    return service.handle_request(
        store,
        method=method,
        path=path,
        principal=_build_principal(fixture, principal_name),
        membership=_build_membership(fixture, membership_name),
        request_id=fixture["request_id"] if request_id is None else request_id,
        body=body,
        now=fixture["now"] if now is None else now,
    )


def _run_fixture_case(fixture: dict[str, Any], case: dict[str, Any]) -> tuple[Any, Any, dict[str, Any]]:
    store = service.ProfileStore(fixture["profiles"])
    before = _snapshot_store(fixture, store)
    method = case.get("method", "PATCH" if case["op"] == "patch" else "GET")
    path = _path_for_case(fixture, case)

    response = _dispatch(
        fixture,
        store,
        method=method,
        path=path,
        principal_name=case.get("principal"),
        membership_name=case.get("membership"),
        body=copy.deepcopy(case.get("body")),
    )
    if case.get("replay"):
        assert response.http_status == 200, case["id"]
        response = _dispatch(
            fixture,
            store,
            method=method,
            path=path,
            principal_name=case.get("principal"),
            membership_name=case.get("membership"),
            body=copy.deepcopy(case["body"]),
        )
    elif case.get("replay_conflict"):
        assert response.http_status == 200, case["id"]
        response = _dispatch(
            fixture,
            store,
            method=method,
            path=path,
            principal_name=case.get("principal"),
            membership_name=case.get("membership"),
            body=copy.deepcopy(case["replay_body"]),
        )
    return response, store, before


def _collect_dict_keys(obj: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            keys.add(str(key))
            keys.update(_collect_dict_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_dict_keys(item))
    return keys


def _assert_no_tenant_membership_or_credential_leak(
    fixture: dict[str, Any],
    response: Any,
    *,
    caller_name: str | None = None,
    label: str = "",
) -> None:
    doc = response.document
    dict_keys = _collect_dict_keys(doc)
    leaked_keys = dict_keys & FORBIDDEN_LEAK_KEYS
    assert not leaked_keys, f"{label}: leaked forbidden keys {sorted(leaked_keys)}"

    serialized = json.dumps(doc)
    for tenant_uuid in fixture["tenants"].values():
        assert tenant_uuid not in serialized, f"{label}: leaked tenant UUID {tenant_uuid}"

    caller_id = fixture["principals"][caller_name]["principal_id"] if caller_name else None
    for pname, praw in fixture["principals"].items():
        if praw.get("credential_id"):
            assert praw["credential_id"] not in serialized, f"{label}: leaked credential_id"
        if praw.get("session_id"):
            assert praw["session_id"] not in serialized, f"{label}: leaked session_id"
        if praw.get("subject_id"):
            assert praw["subject_id"] not in serialized, f"{label}: leaked subject_id"
        if praw.get("collector_id"):
            assert praw["collector_id"] not in serialized, f"{label}: leaked collector_id"
        if praw.get("device_id"):
            assert praw["device_id"] not in serialized, f"{label}: leaked device_id"
        if praw["principal_id"] != caller_id:
            assert praw["principal_id"] not in serialized, (
                f"{label}: leaked other principal_id {pname}"
            )

    caller_email = next(
        (p["email"] for p in fixture["profiles"] if p["principal_id"] == caller_id),
        None,
    )
    for profile in fixture["profiles"]:
        if profile["principal_id"] != caller_id:
            assert profile["display_name"] not in serialized, f"{label}: leaked other display_name"
            if profile["email"] and profile["email"] != caller_email:
                assert profile["email"] not in serialized, f"{label}: leaked other email"

    if response.http_status == 200:
        assert set(doc) <= (PROJECTION_KEYS | {"idempotent_replay"}), label
        assert PROJECTION_KEYS <= set(doc), label
        assert set(doc["preferences"]) == ALLOWLISTED_PREFERENCES, label


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP04-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP04-T01-ST02",
        "issue": 948,
        "parent_issue": 915,
        "sibling_fixture_issue": 947,
        "contract": "uad.e13.users.profile",
        "contract_version": service.API_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "allowlisted_preferences": sorted(ALLOWLISTED_PREFERENCES),
        "projection_keys": sorted(PROJECTION_KEYS),
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_cases": len(PARENT_CASES),
            "categories": sorted({c["category"] for c in ST01_CASES}),
        },
        "offline_only": True,
        "synthetic_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Artifact layout, doc alignment, three-collections & stdlib purity ---


def test_st02_layout_doc_sync_and_three_collections_alignment() -> None:
    for path in (
        PROFILE_PKG_DIR,
        PROFILE_MODELS_PATH,
        PROFILE_SERVICE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TESTS_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.exists(), f"Missing required artifact: {path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()

    assert "#915" in CONTRACT_DOC
    assert "#947" in CONTRACT_DOC and "#948" in CONTRACT_DOC
    assert _extract_doc_block(CONTRACT_DOC, "PREFERENCE TABLE") == service.render_preference_table()
    assert _extract_doc_block(CONTRACT_DOC, "CASE TABLE") == service.render_case_table(
        PARENT_FIXTURE_DATA
    )

    # Three-collections constraint: user_data owns user/tenant records, separated from catalogs.
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "User Data" in THREE_COLLECTIONS_DOC
    assert "never a catalog row" in models.ProfileRecord.__doc__

    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["issue"] == 947
        assert data["work_item"] == "UAD-E13-WP04-T01-ST01"
        assert data["parent_work_item"] == "UAD-E13-WP04-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert {"synthetic_users", "stale_edit_version", "hidden_field_write", "forbidden_cross_user_fetch"} <= {
        c["category"] for c in ST01_CASES
    }
    for fixture_file in (ST01_CASES_PATH, ST01_CONTROLS_PATH, ST01_README_PATH, PARENT_FIXTURE_PATH):
        raw = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{fixture_file.name}: matched {rx.pattern}"


def test_parent_profile_modules_are_stdlib_only_and_io_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib.request",
        "urllib.error",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
    }
    allowed_roots = set(sys.stdlib_module_names) | {"services"}
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen"}
    for path in (PROFILE_MODELS_PATH, PROFILE_SERVICE_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] in allowed_roots, path.name
                    assert alias.name not in forbidden_modules, path.name
                    assert alias.name.split(".")[0] not in forbidden_modules, path.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level == 0:
                    assert node.module.split(".")[0] in allowed_roots, path.name
                assert node.module not in forbidden_modules, path.name
                assert node.module.split(".")[0] not in forbidden_modules, path.name
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, path.name
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, path.name


# --- 2. Sibling ST01 fixtures & parent T01 fixture execution ----------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_fixture_cases_and_isolation(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    response, store, before = _run_fixture_case(ST01_CASES_DATA, case)
    expected = case["expected"]
    doc = response.document

    assert response.headers["X-Request-Id"] == ST01_CASES_DATA["request_id"]
    assert response.http_status == expected["http_status"], case["id"]

    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
        for field in ("version", "email", "updated_at", "explicit_preferences", "preferences"):
            if field in expected:
                assert doc[field] == expected[field], (case["id"], field)
        if "idempotent_replay" in expected:
            assert doc.get("idempotent_replay") is expected["idempotent_replay"], case["id"]
    else:
        assert response.headers["Content-Type"] == service.api_errors.PROBLEM_MEDIA_TYPE
        service.api_errors.validate_problem_document(doc)
        assert doc["request_id"] == ST01_CASES_DATA["request_id"]
        assert doc["code"] == expected["code"], case["id"]
        if "current_version" in expected:
            assert doc["details"]["current_version"] == expected["current_version"]
        if "reason" in expected:
            assert doc["details"]["reason"] == expected["reason"]
        if expected.get("mutates_store") is False:
            assert _snapshot_store(ST01_CASES_DATA, store) == before

    _assert_no_tenant_membership_or_credential_leak(
        ST01_CASES_DATA,
        response,
        caller_name=case.get("principal"),
        label=case["id"],
    )


@pytest.mark.parametrize("case", PARENT_CASES, ids=[c["id"] for c in PARENT_CASES])
def test_parent_t01_fixture_cases_and_isolation(case: dict[str, Any]) -> None:
    response, _, _ = _run_fixture_case(PARENT_FIXTURE_DATA, case)
    expected = case["expected"]
    doc = response.document

    assert response.headers["X-Request-Id"] == PARENT_FIXTURE_DATA["request_id"]
    assert response.http_status == expected["http_status"], case["id"]
    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
        if "version" in expected:
            assert doc["version"] == expected["version"]
        if "theme" in expected:
            assert doc["preferences"]["theme"] == expected["theme"]
        if "items_per_page" in expected:
            assert doc["preferences"]["items_per_page"] == expected["items_per_page"]
        if "idempotent_replay" in expected:
            assert doc.get("idempotent_replay") is expected["idempotent_replay"]
    else:
        assert response.headers["Content-Type"] == service.api_errors.PROBLEM_MEDIA_TYPE
        service.api_errors.validate_problem_document(doc)
        assert doc["code"] == expected["code"]
        if "current_version" in expected:
            assert doc["details"]["current_version"] == expected["current_version"]

    _assert_no_tenant_membership_or_credential_leak(
        PARENT_FIXTURE_DATA,
        response,
        caller_name=case.get("principal"),
        label=f"parent:{case['id']}",
    )


def _control_by_id(control_id: str) -> dict[str, Any]:
    return next(ctrl for ctrl in ST01_CONTROLS if ctrl["control_id"] == control_id)


def test_st01_negative_control_cross_user_indistinguishable() -> None:
    ctrl = _control_by_id("NC-USR-001-CROSS-USER-INDISTINGUISHABLE")
    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    expected = ctrl["expected"]

    unknown_resp = _dispatch(
        ST01_CASES_DATA,
        store,
        method="GET",
        path=f"/api/v1/users/{ctrl['unknown_principal_id']}/profile",
        principal_name=ctrl["caller_principal"],
        membership_name=ctrl["caller_membership"],
    )
    assert unknown_resp.http_status == expected["http_status"]
    assert unknown_resp.document["code"] == expected["code"]
    assert unknown_resp.document["details"] == expected["details"]
    service.api_errors.validate_problem_document(unknown_resp.document)

    for target_name in ctrl["target_principals"]:
        target_id = ST01_CASES_DATA["principals"][target_name]["principal_id"]
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=f"/api/v1/users/{target_id}/profile",
            principal_name=ctrl["caller_principal"],
            membership_name=ctrl["caller_membership"],
        )
        assert resp == unknown_resp
        serialized = json.dumps(resp.document)
        for forbidden in expected["forbidden_substrings"]:
            assert forbidden not in serialized


def test_st01_negative_control_stale_version_matrix() -> None:
    ctrl = _control_by_id("NC-USR-002-STALE-VERSION-ZERO-MUTATION")
    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    principal_id = ST01_CASES_DATA["principals"][ctrl["principal"]]["principal_id"]
    path = f"/api/v1/users/{principal_id}/profile/preferences"
    before = _snapshot_store(ST01_CASES_DATA, store)

    for probe in ctrl["probes"]:
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=ctrl["principal"],
            membership_name=ctrl["membership"],
            body={"expected_version": probe["expected_version"], "changes": {"theme": "light"}},
        )
        assert resp.http_status == probe["http_status"]
        assert resp.document["code"] == probe["code"]
        service.api_errors.validate_problem_document(resp.document)
        if "current_version" in probe:
            assert resp.document["details"] == {"current_version": probe["current_version"]}
        else:
            assert resp.document["details"] == {}
        assert _snapshot_store(ST01_CASES_DATA, store) == before

    rec = store.get(principal_id)
    assert rec is not None
    assert rec.version == ctrl["expected"]["preserved_version"]
    assert rec.updated_at == ctrl["expected"]["preserved_updated_at"]
    assert rec.preferences == ctrl["expected"]["preserved_preferences"]


def test_st01_negative_control_hidden_field_matrix() -> None:
    ctrl = _control_by_id("NC-USR-003-HIDDEN-FIELD-WRITE-REFUSED")
    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    principal_id = ST01_CASES_DATA["principals"][ctrl["principal"]]["principal_id"]
    path = f"/api/v1/users/{principal_id}/profile/preferences"
    before = _snapshot_store(ST01_CASES_DATA, store)
    expected = ctrl["expected"]

    for field, value in ctrl["nested_forbidden_changes"].items():
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=ctrl["principal"],
            membership_name=ctrl["membership"],
            body={"expected_version": 3, "changes": {field: value}},
        )
        assert resp.http_status == expected["http_status"], field
        assert resp.document["code"] == expected["code"], field
        assert resp.document["details"] == {}
        service.api_errors.validate_problem_document(resp.document)
        assert _snapshot_store(ST01_CASES_DATA, store) == before

    for field, value in ctrl["top_level_forbidden_fields"].items():
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=ctrl["principal"],
            membership_name=ctrl["membership"],
            body={field: value, "expected_version": 3, "changes": {"theme": "light"}},
        )
        assert resp.http_status == expected["http_status"], field
        assert resp.document["code"] == expected["code"], field
        assert resp.document["details"] == {}
        service.api_errors.validate_problem_document(resp.document)
        assert _snapshot_store(ST01_CASES_DATA, store) == before


def test_st01_negative_control_projection_isolation_and_preferences() -> None:
    proj_ctrl = _control_by_id("NC-USR-004-NO-TENANT-OR-CREDENTIAL-PROJECTION-LEAK")
    pref_ctrl = _control_by_id("NC-USR-005-PREFERENCE-BOUNDARY-AND-TYPE-SAFETY")
    _control_by_id("NC-USR-006-STORE-AND-FIXTURE-VALIDATION")

    for case in ST01_CASES:
        resp, _, _ = _run_fixture_case(ST01_CASES_DATA, case)
        serialized = json.dumps(resp.document)
        for key in proj_ctrl["forbidden_keys"]:
            assert f'"{key}"' not in serialized, (case["id"], key)
        if resp.http_status == 200:
            assert set(resp.document) <= set(proj_ctrl["expected"]["projection_keys"]) | {
                "idempotent_replay"
            }

    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    principal_id = ST01_CASES_DATA["principals"][pref_ctrl["principal"]]["principal_id"]
    path = f"/api/v1/users/{principal_id}/profile/preferences"
    before = _snapshot_store(ST01_CASES_DATA, store)

    for body in pref_ctrl["invalid_bodies"]:
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=pref_ctrl["principal"],
            membership_name=pref_ctrl["membership"],
            body=body,
        )
        assert resp.http_status == pref_ctrl["expected"]["http_status"], body
        assert resp.document["code"] == pref_ctrl["expected"]["code"], body
        service.api_errors.validate_problem_document(resp.document)
        assert _snapshot_store(ST01_CASES_DATA, store) == before


# --- 3. Package-specific invariant verification -----------------------------


def test_invariant_allowlisted_own_fields_and_atomic_escalation_refusal() -> None:
    """Only allowlisted own fields may be read or written; mixed patches fail atomically."""
    assert {spec.name for spec in models.PREFERENCES} == ALLOWLISTED_PREFERENCES
    assert set(models.DEFAULT_PREFERENCES) == ALLOWLISTED_PREFERENCES

    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    principal_id = ST01_CASES_DATA["principals"]["user_alpha_1"]["principal_id"]
    patch_path = f"/api/v1/users/{principal_id}/profile/preferences"
    before = _snapshot_store(ST01_CASES_DATA, store)

    # Case/delimiter obfuscated escalation names must still resolve to 403 UAD_AUTH_FORBIDDEN,
    # even when bundled with a valid allowlisted preference change.
    obfuscated_escalation_keys = (
        "Tenant_ID",
        "isAdmin",
        "Access-Token",
        "Refresh_Token",
        "Credential-Id",
        "Principal_Id",
        "USER_ID",
        "Subject_Id",
        "Principal_Type",
        "Device_Id",
        "Permissions",
        "Roles",
        "Scopes",
        "Membership",
        "Issuer",
        "Audience",
        "Email",
    )
    for key in obfuscated_escalation_keys:
        nested_resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=patch_path,
            principal_name="user_alpha_1",
            membership_name="active_alpha",
            body={"expected_version": 3, "changes": {"theme": "light", key: "synthetic-override"}},
        )
        assert nested_resp.http_status == 403, key
        assert nested_resp.document["code"] == "UAD_AUTH_FORBIDDEN", key
        assert _snapshot_store(ST01_CASES_DATA, store) == before

        top_resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=patch_path,
            principal_name="user_alpha_1",
            membership_name="active_alpha",
            body={key: "synthetic-override", "expected_version": 3, "changes": {"theme": "light"}},
        )
        assert top_resp.http_status == 403, key
        assert top_resp.document["code"] == "UAD_AUTH_FORBIDDEN", key
        assert _snapshot_store(ST01_CASES_DATA, store) == before

    # Mixed valid + unlisted non-privileged preference fails atomically with 400.
    mixed_unlisted = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=patch_path,
        principal_name="user_alpha_1",
        membership_name="active_alpha",
        body={"expected_version": 3, "changes": {"theme": "light", "custom_widget": True}},
    )
    assert mixed_unlisted.http_status == 400
    assert mixed_unlisted.document["code"] == "UAD_REQ_INVALID_FORMAT"
    assert _snapshot_store(ST01_CASES_DATA, store) == before

    # Unknown non-privileged top-level field fails with 400.
    unknown_top = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=patch_path,
        principal_name="user_alpha_1",
        membership_name="active_alpha",
        body={"extra_envelope_key": 1, "expected_version": 3, "changes": {"theme": "light"}},
    )
    assert unknown_top.http_status == 400
    assert unknown_top.document["code"] == "UAD_REQ_INVALID_FORMAT"
    assert _snapshot_store(ST01_CASES_DATA, store) == before

    # GET with body and PATCH with non-mapping body fail with 400.
    get_with_body = _dispatch(
        ST01_CASES_DATA,
        store,
        method="GET",
        path=f"/api/v1/users/{principal_id}/profile",
        principal_name="user_alpha_1",
        membership_name="active_alpha",
        body={"unexpected": True},
    )
    assert get_with_body.http_status == 400
    assert get_with_body.document["code"] == "UAD_REQ_INVALID_FORMAT"

    for bad_body in (None, [], "string-body", {"expected_version": 3}):
        bad_patch = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=patch_path,
            principal_name="user_alpha_1",
            membership_name="active_alpha",
            body=bad_body,
        )
        assert bad_patch.http_status == 400, bad_body
        assert bad_patch.document["code"] == "UAD_REQ_INVALID_FORMAT", bad_body


def test_invariant_preference_bounds_positive_and_negative_controls() -> None:
    """Verify exact allowlisted preference domain boundaries."""
    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    principal_id = ST01_CASES_DATA["principals"]["user_beta_1"]["principal_id"]
    path = f"/api/v1/users/{principal_id}/profile/preferences"

    # Positive boundary values all succeed and bump version from 1 to 2.
    valid_boundary = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=path,
        principal_name="user_beta_1",
        membership_name="active_beta",
        body={
            "expected_version": 1,
            "changes": {
                "theme": "light",
                "density": "compact",
                "items_per_page": 10,
                "notifications_email": True,
                "timezone": "Z",
                "locale": "zh-Hans-CN",
            },
        },
    )
    assert valid_boundary.http_status == 200
    assert valid_boundary.document["version"] == 2
    assert valid_boundary.document["explicit_preferences"] == sorted(ALLOWLISTED_PREFERENCES)

    # Upper boundary values succeed and bump version from 2 to 3.
    upper_boundary = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=path,
        principal_name="user_beta_1",
        membership_name="active_beta",
        body={
            "expected_version": 2,
            "changes": {
                "items_per_page": 200,
                "timezone": "A" * 64,
                "locale": "fil-PH-1996",
                "notifications_email": False,
            },
        },
    )
    assert upper_boundary.http_status == 200
    assert upper_boundary.document["version"] == 3
    _assert_no_tenant_membership_or_credential_leak(
        ST01_CASES_DATA, upper_boundary, caller_name="user_beta_1", label="upper_boundary"
    )

    # Negative controls: type confusion, out-of-range, regex mismatch, bad idempotency key.
    before = _snapshot_store(ST01_CASES_DATA, store)
    invalid_changes_list = [
        {"theme": "SYSTEM"},
        {"theme": ""},
        {"density": "dense"},
        {"items_per_page": 9},
        {"items_per_page": 201},
        {"items_per_page": False},
        {"items_per_page": 25.0},
        {"items_per_page": "25"},
        {"notifications_email": 1},
        {"notifications_email": 0},
        {"timezone": ""},
        {"timezone": "A" * 65},
        {"timezone": "America/New York"},
        {"locale": "e"},
        {"locale": "en_US"},
        {"locale": "en-TOOLONGSUBTAG"},
    ]
    for changes in invalid_changes_list:
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name="user_beta_1",
            membership_name="active_beta",
            body={"expected_version": 3, "changes": changes},
        )
        assert resp.http_status == 400, changes
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT", changes
        assert _snapshot_store(ST01_CASES_DATA, store) == before

    for bad_key in ("short7", "k" * 129, "bad space key", "bad/slash/key", 12345):
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name="user_beta_1",
            membership_name="active_beta",
            body={"expected_version": 3, "changes": {"theme": "dark"}, "idempotency_key": bad_key},
        )
        assert resp.http_status == 400, bad_key
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT", bad_key
        assert _snapshot_store(ST01_CASES_DATA, store) == before


def test_invariant_tenant_membership_credential_and_route_isolation() -> None:
    """Exclude other tenant/membership/credential info across all auth, route, and query paths."""
    # Store with a mismatched-tenant record for user_alpha_1 must still return the exact same 404
    # as an unknown UUID or cross-user fetch (zero existence/tenant leak).
    corrupted_profiles = copy.deepcopy(ST01_CASES_DATA["profiles"])
    corrupted_profiles[0]["tenant_id"] = ST01_CASES_DATA["tenants"]["tenant_beta"]
    mismatched_store = service.ProfileStore(corrupted_profiles)

    alpha_id = ST01_CASES_DATA["principals"]["user_alpha_1"]["principal_id"]
    unknown_id = ST01_CASES_DATA["unknown_principal_id"]

    mismatched_resp = _dispatch(
        ST01_CASES_DATA,
        mismatched_store,
        method="GET",
        path=f"/api/v1/users/{alpha_id}/profile",
        principal_name="user_alpha_1",
        membership_name="active_alpha",
    )
    unknown_resp = _dispatch(
        ST01_CASES_DATA,
        mismatched_store,
        method="GET",
        path=f"/api/v1/users/{unknown_id}/profile",
        principal_name="user_alpha_1",
        membership_name="active_alpha",
    )
    assert mismatched_resp.http_status == 404
    assert mismatched_resp == unknown_resp

    store = service.ProfileStore(ST01_CASES_DATA["profiles"])

    # Unauthenticated and non-InteractiveUserPrincipal objects -> 401.
    for principal_obj in (None, object(), "synthetic-raw-token"):
        resp = service.handle_request(
            store,
            method="GET",
            path=f"/api/v1/users/{alpha_id}/profile",
            principal=principal_obj,
            membership=None,
            request_id=ST01_CASES_DATA["request_id"],
            now=ST01_CASES_DATA["now"],
        )
        assert resp.http_status == 401
        assert resp.document["code"] == "UAD_AUTH_UNAUTHENTICATED"
        _assert_no_tenant_membership_or_credential_leak(
            ST01_CASES_DATA, resp, label="unauthenticated"
        )

    # Collector principal, missing/non-mapping membership, suspended status -> 403.
    collector = _build_principal(ST01_CASES_DATA, "collector_alpha")
    collector_resp = service.handle_request(
        store,
        method="GET",
        path=f"/api/v1/users/{collector.principal_id}/profile",
        principal=collector,
        membership=_build_membership(ST01_CASES_DATA, "active_alpha"),
        request_id=ST01_CASES_DATA["request_id"],
        now=ST01_CASES_DATA["now"],
    )
    assert collector_resp.http_status == 403
    assert collector_resp.document["code"] == "UAD_AUTH_FORBIDDEN"
    _assert_no_tenant_membership_or_credential_leak(
        ST01_CASES_DATA, collector_resp, caller_name="collector_alpha", label="collector"
    )

    user_alpha = _build_principal(ST01_CASES_DATA, "user_alpha_1")
    for bad_membership in (
        None,
        "active",
        {"status": "suspended", "tenant_id": ST01_CASES_DATA["tenants"]["tenant_alpha"]},
        {"status": "active", "tenant_id": ST01_CASES_DATA["tenants"]["tenant_beta"]},
    ):
        resp = service.handle_request(
            store,
            method="GET",
            path=f"/api/v1/users/{alpha_id}/profile",
            principal=user_alpha,
            membership=bad_membership,
            request_id=ST01_CASES_DATA["request_id"],
            now=ST01_CASES_DATA["now"],
        )
        assert resp.http_status == 403, bad_membership
        assert resp.document["code"] == "UAD_AUTH_FORBIDDEN", bad_membership

    # Method mismatches on both documented routes -> 403 UAD_AUTH_FORBIDDEN.
    for bad_method, target_path in (
        ("POST", f"/api/v1/users/{alpha_id}/profile"),
        ("PUT", f"/api/v1/users/{alpha_id}/profile"),
        ("DELETE", f"/api/v1/users/{alpha_id}/profile"),
        ("PATCH", f"/api/v1/users/{alpha_id}/profile"),
        ("GET", f"/api/v1/users/{alpha_id}/profile/preferences"),
        ("POST", f"/api/v1/users/{alpha_id}/profile/preferences"),
        ("DELETE", f"/api/v1/users/{alpha_id}/profile/preferences"),
    ):
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method=bad_method,
            path=target_path,
            principal_name="user_alpha_1",
            membership_name="active_alpha",
        )
        assert resp.http_status == 403, (bad_method, target_path)
        assert resp.document["code"] == "UAD_AUTH_FORBIDDEN", (bad_method, target_path)

    # Unknown sub-routes -> 404 UAD_RESOURCE_NOT_FOUND.
    for unknown_route in (
        f"/api/v1/users/{alpha_id}/credentials",
        f"/api/v1/users/{alpha_id}/tenants",
        f"/api/v1/users/{alpha_id}/profile/extra",
        f"/api/v1/tenants/{ST01_CASES_DATA['tenants']['tenant_alpha']}/profile",
    ):
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=unknown_route,
            principal_name="user_alpha_1",
            membership_name="active_alpha",
        )
        assert resp.http_status == 404, unknown_route
        assert resp.document["code"] == "UAD_RESOURCE_NOT_FOUND", unknown_route

    # Query string tampering checks.
    for query, expected_code in (
        ("tenant_id=22222222-2222-4222-8222-222222222222", "UAD_AUTH_TENANT_MISMATCH"),
        ("TenantUuid=22222222-2222-4222-8222-222222222222", "UAD_AUTH_TENANT_MISMATCH"),
        ("credential_id=example-synthetic-cred", "UAD_AUTH_FORBIDDEN"),
        ("access_token=example-synthetic-tok", "UAD_AUTH_FORBIDDEN"),
        ("serial_number=example-synthetic-sn", "UAD_AUTH_FORBIDDEN"),
        ("role=admin", "UAD_AUTH_FORBIDDEN"),
        ("include=roles", "UAD_REQ_INVALID_FORMAT"),
    ):
        resp = _dispatch(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=f"/api/v1/users/{alpha_id}/profile?{query}",
            principal_name="user_alpha_1",
            membership_name="active_alpha",
        )
        assert resp.document["code"] == expected_code, query
        assert resp.http_status == (400 if expected_code == "UAD_REQ_INVALID_FORMAT" else 403)
        _assert_no_tenant_membership_or_credential_leak(
            ST01_CASES_DATA, resp, caller_name="user_alpha_1", label=f"query:{query}"
        )


def test_invariant_versioning_and_bounded_idempotency_per_principal() -> None:
    """Verify monotonic versioning, default materialization, replay after bump, and 32-key cap."""
    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    alpha_id = ST01_CASES_DATA["principals"]["user_alpha_1"]["principal_id"]
    beta_id = ST01_CASES_DATA["principals"]["user_beta_1"]["principal_id"]
    alpha_path = f"/api/v1/users/{alpha_id}/profile/preferences"
    beta_path = f"/api/v1/users/{beta_id}/profile/preferences"

    # Explicitizing a preference to its default when not yet explicit is a material write (+1).
    first = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=alpha_path,
        principal_name="user_alpha_1",
        membership_name="active_alpha",
        body={
            "expected_version": 3,
            "changes": {"timezone": "UTC"},
            "idempotency_key": "synthetic-key-alpha-01",
        },
        now=ST01_CASES_DATA["now"],
    )
    assert first.http_status == 200
    assert first.document["version"] == 4
    assert "timezone" in first.document["explicit_preferences"]

    # Advance version to 5 with a second key; replaying first key still succeeds with replay=True.
    second = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=alpha_path,
        principal_name="user_alpha_1",
        membership_name="active_alpha",
        body={
            "expected_version": 4,
            "changes": {"theme": "light"},
            "idempotency_key": "synthetic-key-alpha-02",
        },
        now=ST01_CASES_DATA["now"] + 60,
    )
    assert second.http_status == 200
    assert second.document["version"] == 5

    replay_first = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=alpha_path,
        principal_name="user_alpha_1",
        membership_name="active_alpha",
        body={
            "expected_version": 3,
            "changes": {"timezone": "UTC"},
            "idempotency_key": "synthetic-key-alpha-01",
        },
    )
    assert replay_first.http_status == 200
    assert replay_first.document["idempotent_replay"] is True
    assert replay_first.document["version"] == 5

    # Principal isolation: user_beta_1 can use the same idempotency_key independently.
    beta_first = _dispatch(
        ST01_CASES_DATA,
        store,
        method="PATCH",
        path=beta_path,
        principal_name="user_beta_1",
        membership_name="active_beta",
        body={
            "expected_version": 1,
            "changes": {"theme": "dark"},
            "idempotency_key": "synthetic-key-alpha-01",
        },
    )
    assert beta_first.http_status == 200
    assert beta_first.document["version"] == 2
    assert "idempotent_replay" not in beta_first.document

    # Bounded cache: MAX_IDEMPOTENCY_ENTRIES == 32; 33rd unique key evicts oldest key.
    assert service.MAX_IDEMPOTENCY_ENTRIES == 32
    idem_store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    for idx in range(service.MAX_IDEMPOTENCY_ENTRIES + 1):
        resp = _dispatch(
            ST01_CASES_DATA,
            idem_store,
            method="PATCH",
            path=beta_path,
            principal_name="user_beta_1",
            membership_name="active_beta",
            body={
                "expected_version": idx + 1,
                "changes": {"items_per_page": 10 + idx},
                "idempotency_key": f"synthetic-cap-key-{idx:03d}",
            },
        )
        assert resp.http_status == 200, idx

    # Key 000 was evicted -> replaying it hits version check (409), while key 001 is retained (200).
    evicted = _dispatch(
        ST01_CASES_DATA,
        idem_store,
        method="PATCH",
        path=beta_path,
        principal_name="user_beta_1",
        membership_name="active_beta",
        body={
            "expected_version": 1,
            "changes": {"items_per_page": 10},
            "idempotency_key": "synthetic-cap-key-000",
        },
    )
    assert evicted.http_status == 409
    assert evicted.document["details"] == {"current_version": 34}

    retained = _dispatch(
        ST01_CASES_DATA,
        idem_store,
        method="PATCH",
        path=beta_path,
        principal_name="user_beta_1",
        membership_name="active_beta",
        body={
            "expected_version": 2,
            "changes": {"items_per_page": 11},
            "idempotency_key": "synthetic-cap-key-001",
        },
    )
    assert retained.http_status == 200
    assert retained.document["idempotent_replay"] is True


def test_fail_closed_request_path_store_and_fixture_validation() -> None:
    """Verify fail-closed ProfileContractError and ContractValidationError paths."""
    store = service.ProfileStore(ST01_CASES_DATA["profiles"])
    alpha_id = ST01_CASES_DATA["principals"]["user_alpha_1"]["principal_id"]

    for bad_request_id in ("", "short", "bad/request"):
        with pytest.raises(service.api_errors.ContractValidationError):
            _dispatch(
                ST01_CASES_DATA,
                store,
                method="GET",
                path=f"/api/v1/users/{alpha_id}/profile",
                principal_name="user_alpha_1",
                membership_name="active_alpha",
                request_id=bad_request_id,
            )

    for bad_path in (
        "api/v1/users/relative",
        f"https://example.invalid/api/v1/users/{alpha_id}/profile",
        f"/api/v1/users/{alpha_id}/profile#frag",
        f"/api/v1/users/{alpha_id}/profile with space",
        f"/api/v1/users/../users/{alpha_id}/profile",
        f"/api/v1/users/./{alpha_id}/profile",
    ):
        with pytest.raises(service.ProfileContractError):
            _dispatch(
                ST01_CASES_DATA,
                store,
                method="GET",
                path=bad_path,
                principal_name="user_alpha_1",
                membership_name="active_alpha",
            )

    with pytest.raises(service.ProfileContractError):
        service.handle_request(
            {"not": "a-store"},  # type: ignore[arg-type]
            method="GET",
            path=f"/api/v1/users/{alpha_id}/profile",
            principal=_build_principal(ST01_CASES_DATA, "user_alpha_1"),
            membership=_build_membership(ST01_CASES_DATA, "active_alpha"),
            request_id=ST01_CASES_DATA["request_id"],
        )

    # ProfileStore record validation edge cases.
    base = copy.deepcopy(ST01_CASES_DATA["profiles"])
    invalid_records = [
        [{**base[0], "extra": 1}],
        [{k: v for k, v in base[0].items() if k != "email"}],
        [{**base[0], "principal_id": base[0]["principal_id"].upper()}],
        [{**base[0], "tenant_id": "invalid-uuid"}],
        [{**base[0], "display_name": "   "}],
        [{**base[0], "email": 123}],
        [{**base[0], "updated_at": "2026-01-01 00:00:00"}],
        [{**base[0], "preferences": []}],
        [{**base[0], "preferences": {"theme": "midnight"}}],
    ]
    for bad_records in invalid_records:
        with pytest.raises(service.ProfileContractError):
            service.ProfileStore(bad_records)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        missing_path = tmp / "missing.json"
        with pytest.raises(service.ProfileContractError):
            service.load_fixture(missing_path)

        bad_json = tmp / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(service.ProfileContractError):
            service.load_fixture(bad_json)

        missing_key = copy.deepcopy(ST01_CASES_DATA)
        del missing_key["profiles"]
        missing_key_path = tmp / "missing_key.json"
        missing_key_path.write_text(json.dumps(missing_key), encoding="utf-8")
        with pytest.raises(service.ProfileContractError):
            service.load_fixture(missing_key_path)


# --- 4. Explicit unexercised capabilities & verification report ------------


def test_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP04-T01-ST02"
    assert report["issue"] == 948
    assert report["parent_issue"] == 915
    assert report["sibling_fixture_issue"] == 947
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"]["st01_cases"] == len(ST01_CASES)
    assert report["exercised"]["st01_negative_controls"] == len(ST01_CONTROLS)
    assert report["exercised"]["parent_t01_cases"] == len(PARENT_CASES)

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({item["id"] for item in unexercised}) == len(unexercised)
    for item in unexercised:
        assert item["verified_offline"] is False
        assert item["capability"]
        assert item["boundary"]
        assert item["reason"]
