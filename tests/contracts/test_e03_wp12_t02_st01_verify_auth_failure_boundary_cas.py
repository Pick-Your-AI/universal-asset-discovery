"""Offline negative & boundary contract replay tests for UAD-E03-WP12-T02-ST01 (#339).

Replays every negative and boundary case (plus positive parity checks) in
``tests/fixtures/planning/e03/auth.json`` against the real agent
authentication contract module
(``packages/uad_agent_authentication/agent_authentication.py``) and the parent
T02 contract suite (``tests/contracts/test_e03_wp12_t02_auth.py``):

- Registers unique ``sys.modules`` keys (``uad_e03_wp12_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions plus
  three-collections architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, raw payload lineage, explicit unverified fields, and
  separate compute opt-in).
- Replays all negative and boundary cases under an offline guard blocking
  network sockets and subprocesses, confirming cross-tenant tokens, expired
  credentials (including exact 3600s TTL boundary), and revoked agents cannot
  submit or renew, least-privilege ``collector`` role enforcement, unauthorized
  revoker refusal, and duplicate/unknown/shape guards.
- Exercises redaction assertions (``assert_no_secret_in_diagnostic`` and
  ``find_secret_keys``) and negative controls confirming weakened invariants fail.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "auth.json"
T01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-authentication.json"
)
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_agent_authentication" / "agent_authentication.py"
)
PARENT_T01_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_agent_authentication"
    / "tests"
    / "test_agent_authentication.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp12_t02_auth.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "auth.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP12-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp12_t02_st01_"
AUTH_MODULE_KEY = f"{MODULE_KEY_PREFIX}agent_authentication"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_auth"

POSITIVE_CASE_IDS = (
    "AUTH-T02-001-ENROLL-AND-OS-CREDENTIAL-REF",
    "AUTH-T02-002-VALID-SUBMIT-AND-DIAGNOSTIC-REDACTION",
    "AUTH-T02-008-RENEWAL-ROTATES-AND-INVALIDATES-OLD-TOKEN",
)

NEGATIVE_CASE_IDS = (
    "AUTH-T02-003-CROSS-TENANT-TOKEN-CANNOT-SUBMIT",
    "AUTH-T02-004-EXPIRED-CREDENTIAL-CANNOT-SUBMIT",
    "AUTH-T02-006-REVOKED-AGENT-CANNOT-SUBMIT",
    "AUTH-T02-007-REVOKED-AGENT-CANNOT-RENEW",
    "AUTH-T02-009-EXPIRED-CREDENTIAL-CANNOT-RENEW",
    "AUTH-T02-010-SECRET-IN-ENVELOPE-AND-REDACTION",
    "AUTH-T02-012-UNAUTHORIZED-AND-CROSS-TENANT-REVOKER",
    "AUTH-T02-013-DUPLICATE-ENROLLMENT-AND-UNKNOWN-AGENT",
    "AUTH-T02-014-INVALID-CREDENTIAL-AND-SHAPE-GUARD",
)

BOUNDARY_CASE_IDS = (
    "AUTH-T02-005-EXPIRY-BOUNDARY-BEFORE-AND-AT-TTL",
    "AUTH-T02-011-LEAST-PRIVILEGE-ROLE-BOUNDARY",
    "AUTH-T02-015-NO-SECRET-IN-DIAGNOSTIC-INVARIANT",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_os_keychain_access",
        "live_idp_or_control_plane_token_exchange",
        "live_device_or_user_telemetry",
        "unprivileged_os_credential_store_access",
        "compute_participation_without_separate_opt_in",
        "cross_collection_catalog_write_by_collector_agent",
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

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "user_email",
        "mac_address",
        "hostname",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

PLACEHOLDER_MARKERS = ("fake", "placeholder", "example", "test", "redact")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


AUTH_MOD = _load_module(AUTH_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections and subprocess calls during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _walk_items(node: Any) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            items.append((str(key).lower(), value))
            items.extend(_walk_items(value))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


def _replay_case_to_observed(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay a fixture case through AgentAuthStore under _offline_guard()."""
    cid = case["case_id"]
    ops = copy.deepcopy(case["input_preconditions"]["ops"])
    store = AUTH_MOD.AgentAuthStore()
    initial_tokens: dict[str, str] = {}
    current_tokens: dict[str, str] = {}
    results: list[dict[str, Any]] = []

    for idx, operation in enumerate(ops):
        payload = copy.deepcopy(operation)
        op_type = payload.get("operation")
        agent_id = payload.get("agent_id")
        token_ref = payload.pop("use_token_ref", "current")
        explicit_token = payload.get("token")
        if op_type in ("submit", "renew") and "token" not in payload and agent_id:
            if token_ref == "initial":
                payload["token"] = initial_tokens.get(agent_id)
            else:
                payload["token"] = current_tokens.get(agent_id)

        payload_snapshot = copy.deepcopy(payload)
        result = store.apply(payload)
        # apply() must not mutate caller input payloads
        assert payload == payload_snapshot, (cid, idx)
        results.append(result)

        tracked_tokens: set[str] = set()
        if isinstance(explicit_token, str):
            tracked_tokens.add(explicit_token)
        if agent_id:
            for tok in (initial_tokens.get(agent_id), current_tokens.get(agent_id)):
                if tok is not None:
                    tracked_tokens.add(tok)

        if tracked_tokens:
            for tracked in tracked_tokens:
                AUTH_MOD.assert_no_secret_in_diagnostic(result, tracked)
        else:
            AUTH_MOD.assert_no_secret_in_diagnostic(result)

        if "diagnostic" in result:
            assert AUTH_MOD.find_secret_keys(result["diagnostic"]) == [], (cid, idx)

        provisioning = result.get("provisioning")
        if result["disposition"] == "accepted" and isinstance(provisioning, dict):
            tok = provisioning["token"]
            assert tok.startswith("fake-token-") and len(tok) < 40, (cid, idx)
            if provisioning["agent_id"] not in initial_tokens:
                initial_tokens[provisioning["agent_id"]] = tok
            current_tokens[provisioning["agent_id"]] = tok

    return results


def _assert_results_match_outcome_block(
    cid: str,
    results: list[dict[str, Any]],
    outcome_block: dict[str, Any],
    *,
    label: str,
) -> None:
    """Assert replayed AgentAuthStore outputs satisfy an expected or observed block."""
    op_expectations = outcome_block["op_results"]
    assert len(results) == len(op_expectations), (cid, label)

    initial_tokens: dict[str, str] = {}
    current_tokens: dict[str, str] = {}
    for idx, (result, expected) in enumerate(zip(results, op_expectations)):
        assert result["disposition"] == expected["disposition"], (
            f"{cid} {label} op[{idx}] disposition"
        )
        assert result["reason"] == expected["reason"], (
            f"{cid} {label} op[{idx}] reason"
        )
        provisioning = result.get("provisioning")
        if result["disposition"] == "accepted" and isinstance(provisioning, dict):
            aid = provisioning["agent_id"]
            if aid not in initial_tokens:
                initial_tokens[aid] = provisioning["token"]
            current_tokens[aid] = provisioning["token"]

        if "token_prefix" in expected:
            assert isinstance(provisioning, dict), (cid, label, idx)
            assert provisioning["token"].startswith(expected["token_prefix"]), (cid, label, idx)
            assert len(provisioning["token"]) < 40, (cid, label, idx)
        if "ttl_seconds" in expected:
            assert isinstance(provisioning, dict), (cid, label, idx)
            assert provisioning["ttl_seconds"] == expected["ttl_seconds"], (cid, label, idx)
        if "expires_at" in expected:
            assert isinstance(provisioning, dict), (cid, label, idx)
            assert provisioning["expires_at"] == expected["expires_at"], (cid, label, idx)
        if expected.get("rotated_from_initial"):
            assert isinstance(provisioning, dict), (cid, label, idx)
            assert provisioning["token"] != initial_tokens[provisioning["agent_id"]], (
                cid,
                label,
                idx,
            )
        if "backend" in expected:
            assert result["credential_reference"]["backend"] == expected["backend"], (
                cid,
                label,
                idx,
            )
        if expected.get("no_token_in_reference"):
            assert "token" not in str(result["credential_reference"]).lower(), (
                cid,
                label,
                idx,
            )
        if "diagnostic_keys" in expected:
            assert sorted(result["diagnostic"].keys()) == expected["diagnostic_keys"], (
                cid,
                label,
                idx,
            )
        if expected.get("no_secret_in_diagnostic"):
            agent_id = result.get("diagnostic", {}).get("agent_id", "")
            AUTH_MOD.assert_no_secret_in_diagnostic(
                result, current_tokens.get(agent_id)
            )
        if "redacted_fields" in expected:
            assert result["redacted_fields"] == expected["redacted_fields"], (
                cid,
                label,
                idx,
            )
        for forbidden in expected.get("forbidden_substrings", []):
            assert forbidden not in json.dumps(result), (cid, label, idx, forbidden)


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert AUTH_MODULE_KEY in sys.modules
    assert sys.modules[AUTH_MODULE_KEY] is AUTH_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.auth_mod is not AUTH_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_supporting_docs_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP12-T02-ST01" in prompt_text
    assert (
        "Cross-tenant token, expired credential and revoked agent cannot submit; "
        "redaction assertion verifies no secret in diagnostic."
    ) in prompt_text
    assert "tests/fixtures/planning/e03/auth.json" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for refusal_code in (
        "cross_tenant_credential",
        "expired_credential",
        "revoked_agent",
        "invalid_credential",
        "secret_in_envelope",
        "invalid_role",
        "unauthorized_revoker",
        "duplicate_enrollment",
        "unknown_agent",
        "invalid_shape",
        "unknown_operation",
        "assert_no_secret_in_diagnostic",
    ):
        assert refusal_code in doc_text, refusal_code

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.wp12.auth.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == AUTH_MOD.CONTRACT_VERSION
    assert fixture["work_item"] == "UAD-E03-WP12-T02"
    assert fixture["issue"] == 315
    assert fixture["parent"] == {
        "id": "UAD-E03-WP12",
        "issue": 106,
        "t01_issue": 314,
        "package": "uad_agent_authentication",
        "module": "packages/uad_agent_authentication/agent_authentication.py",
    }
    assert fixture["subtask"] == {"id": "UAD-E03-WP12-T02-ST01", "issue": 339}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["os_credential_backend"] == "system_keychain"
    assert pre["short_ttl_seconds"] == AUTH_MOD.SHORT_TTL_SECONDS
    assert tuple(pre["valid_roles"]) == AUTH_MOD.VALID_ROLES
    assert pre["passive_discovery_only"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key in (
        "live_os_keychain_access",
        "live_idp_or_control_plane_token_exchange",
        "live_device_or_user_telemetry",
        "unprivileged_os_credential_store_access",
    ):
        assert isinstance(unsupported[key], str) and "not_a_live_pass" in unsupported[key], key
    assert "requires_separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]
    assert (
        "user_data_only"
        in unsupported["cross_collection_catalog_write_by_collector_agent"]
    )

    items = _walk_items(fixture)
    keys = {k for k, _ in items}
    assert not (keys & FORBIDDEN_TELEMETRY_KEYS), sorted(keys & FORBIDDEN_TELEMETRY_KEYS)
    for key, value in items:
        if key in ("password", "api_key", "secret", "private_key") and isinstance(value, str):
            lowered = value.lower()
            assert any(marker in lowered for marker in PLACEHOLDER_MARKERS), (key, value)


# ------------------------------------------------------------------ case inventory


def test_negative_and_boundary_case_inventory_and_separate_records() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 15

    by_id = _cases_by_id(fixture)
    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert len(negative_ids) + len(boundary_ids) == 12

    for case in cases:
        cid = case["case_id"]
        pre = case["input_preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure_state, dict), cid
        assert isinstance(observed, dict), cid
        assert expected is not observed, cid
        assert set(expected) != set(observed), cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid
        assert expected["redaction_verified"] is True, cid
        assert observed["redaction_verified"] is True, cid
        assert len(pre["ops"]) == len(expected["op_results"]), cid
        assert len(pre["ops"]) == len(observed["op_results"]), cid

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = by_id[cid]
        assert case["classification"] in {"negative", "boundary"}, cid
        assert case["failure_state"]["failed"] is True, cid
        assert case["failure_state"]["disposition"] == "refused", cid


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    recorded_observed = case["observed_outcome"]

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert recorded_observed["offline_verification"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    with _offline_guard():
        live_results = _replay_case_to_observed(case)

    _assert_results_match_outcome_block(cid, live_results, expected, label="expected_outcome")
    _assert_results_match_outcome_block(
        cid, live_results, recorded_observed, label="observed_outcome"
    )

    refusal_reasons = {
        r["reason"] for r in live_results if r["disposition"] == "refused"
    }
    assert refusal_reasons, f"{cid} expected at least one refusal"
    if "reason" in failure_state:
        assert failure_state["reason"] in refusal_reasons, cid
    if "reasons" in failure_state:
        assert set(failure_state["reasons"]) <= refusal_reasons, cid


def test_positive_cases_replay_and_match_expected_vs_observed() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        recorded_observed = case["observed_outcome"]

        assert failure_state["not_a_live_pass"] is True, cid
        assert recorded_observed["offline_verification"] is True, cid
        assert recorded_observed["live_pass"] is False, cid

        with _offline_guard():
            live_results = _replay_case_to_observed(case)

        _assert_results_match_outcome_block(cid, live_results, expected, label="expected_outcome")
        _assert_results_match_outcome_block(
            cid, live_results, recorded_observed, label="observed_outcome"
        )

    c008 = by_id["AUTH-T02-008-RENEWAL-ROTATES-AND-INVALIDATES-OLD-TOKEN"]
    assert c008["failure_state"]["failed"] is False
    assert c008["failure_state"]["intermediate_old_token_refusal"] == "invalid_credential"


# ------------------------------------------------------------------ boundary & negative controls


@pytest.mark.parametrize(
    ("at_timestamp", "expected_disposition", "expected_reason"),
    (
        ("2026-01-10T00:59:59Z", "accepted", "ok"),
        ("2026-01-10T01:00:00Z", "refused", "expired_credential"),
        ("2026-01-10T01:00:01Z", "refused", "expired_credential"),
        ("2026-01-10T02:59:59+02:00", "accepted", "ok"),
        ("2026-01-10T03:00:00+02:00", "refused", "expired_credential"),
    ),
)
def test_ttl_expiry_boundary_on_submit_and_renew(
    at_timestamp: str,
    expected_disposition: str,
    expected_reason: str,
) -> None:
    with _offline_guard():
        store = AUTH_MOD.AgentAuthStore()
        enroll = store.apply(
            {
                "operation": "enroll",
                "agent_id": "agent-syn-ttl-edge",
                "tenant_id": "tenant-syn-alpha",
                "role": "collector",
                "nonce": "ttl-edge-1",
                "issued_at": "2026-01-10T00:00:00Z",
            }
        )
        token = enroll["provisioning"]["token"]
        submit_res = store.apply(
            {
                "operation": "submit",
                "agent_id": "agent-syn-ttl-edge",
                "tenant_id": "tenant-syn-alpha",
                "token": token,
                "at": at_timestamp,
                "envelope": {"collection": "user_data", "observation": "synthetic-ttl"},
            }
        )
        assert submit_res["disposition"] == expected_disposition
        assert submit_res["reason"] == expected_reason
        AUTH_MOD.assert_no_secret_in_diagnostic(submit_res, token)

        renew_res = store.apply(
            {
                "operation": "renew",
                "agent_id": "agent-syn-ttl-edge",
                "tenant_id": "tenant-syn-alpha",
                "token": token,
                "at": at_timestamp,
                "nonce": "ttl-edge-renew",
            }
        )
        assert renew_res["disposition"] == expected_disposition
        assert renew_res["reason"] == expected_reason
        AUTH_MOD.assert_no_secret_in_diagnostic(renew_res, token)


def test_refusal_precedence_and_revocation_permanence() -> None:
    with _offline_guard():
        store = AUTH_MOD.AgentAuthStore()
        store.apply(
            {
                "operation": "register_tenant_admin",
                "tenant_id": "tenant-syn-alpha",
                "account_id": "admin-syn-alpha",
            }
        )
        enroll = store.apply(
            {
                "operation": "enroll",
                "agent_id": "agent-syn-prec",
                "tenant_id": "tenant-syn-alpha",
                "role": "collector",
                "nonce": "prec-1",
                "issued_at": "2026-01-10T00:00:00Z",
            }
        )
        token = enroll["provisioning"]["token"]

        # Secret in envelope refuses before credential/expiry/tenant checks on submit
        secret_first = store.apply(
            {
                "operation": "submit",
                "agent_id": "agent-syn-prec",
                "tenant_id": "tenant-syn-beta",
                "token": "fake-token-wrong",
                "at": "2026-01-10T05:00:00Z",
                "envelope": {
                    "collection": "user_data",
                    "items": [{"auth_token": "fake-example-secret-1"}],
                    "nested": {"db_password": "fake-example-secret-2"},
                },
            }
        )
        assert secret_first["disposition"] == "refused"
        assert secret_first["reason"] == "secret_in_envelope"
        assert secret_first["redacted_fields"] == ["auth_token", "db_password"]
        assert "fake-example-secret-1" not in json.dumps(secret_first)
        assert "fake-example-secret-2" not in json.dumps(secret_first)

        # Cross-tenant check takes precedence over wrong token and expiry
        cross = store.apply(
            {
                "operation": "submit",
                "agent_id": "agent-syn-prec",
                "tenant_id": "tenant-syn-beta",
                "token": "fake-token-wrong",
                "at": "2026-01-10T05:00:00Z",
                "envelope": {"collection": "user_data", "observation": "synthetic"},
            }
        )
        assert cross == {"disposition": "refused", "reason": "cross_tenant_credential"}

        # Revocation takes precedence over wrong token and expiry
        rev = store.apply(
            {
                "operation": "revoke",
                "agent_id": "agent-syn-prec",
                "tenant_id": "tenant-syn-alpha",
                "actor": "admin-syn-alpha",
            }
        )
        assert rev["disposition"] == "accepted"
        AUTH_MOD.assert_no_secret_in_diagnostic(rev, token)

        revoked_submit = store.apply(
            {
                "operation": "submit",
                "agent_id": "agent-syn-prec",
                "tenant_id": "tenant-syn-alpha",
                "token": "fake-token-wrong",
                "at": "2026-01-10T05:00:00Z",
                "envelope": {"collection": "user_data", "observation": "synthetic"},
            }
        )
        assert revoked_submit == {"disposition": "refused", "reason": "revoked_agent"}

        # Wrong token takes precedence over expired timestamp on active agent
        enroll_active = store.apply(
            {
                "operation": "enroll",
                "agent_id": "agent-syn-active",
                "tenant_id": "tenant-syn-alpha",
                "role": "collector",
                "nonce": "prec-2",
                "issued_at": "2026-01-10T00:00:00Z",
            }
        )
        active_token = enroll_active["provisioning"]["token"]
        bad_tok = store.apply(
            {
                "operation": "submit",
                "agent_id": "agent-syn-active",
                "tenant_id": "tenant-syn-alpha",
                "token": "fake-token-wrong",
                "at": "2026-01-10T05:00:00Z",
                "envelope": {"collection": "user_data", "observation": "synthetic"},
            }
        )
        assert bad_tok == {"disposition": "refused", "reason": "invalid_credential"}
        AUTH_MOD.assert_no_secret_in_diagnostic(bad_tok, active_token)


@pytest.mark.parametrize(
    "bad_op",
    (
        {"operation": "register_tenant_admin", "tenant_id": "", "account_id": "admin"},
        {"operation": "register_tenant_admin", "tenant_id": "tenant-syn", "account_id": ""},
        {
            "operation": "enroll",
            "agent_id": "",
            "tenant_id": "tenant-syn",
            "role": "collector",
            "issued_at": "2026-01-10T00:00:00Z",
        },
        {
            "operation": "enroll",
            "agent_id": "agent-syn-bad-ts",
            "tenant_id": "tenant-syn",
            "role": "collector",
            "issued_at": "2026-01-10T00:00:00",  # naive timestamp without timezone
        },
        {
            "operation": "submit",
            "agent_id": "agent-syn-x",
            "tenant_id": "tenant-syn",
            "at": "2026-01-10T00:00:00",  # naive timestamp without timezone
            "envelope": {"collection": "user_data"},
        },
        {
            "operation": "submit",
            "agent_id": "agent-syn-x",
            "tenant_id": "tenant-syn",
            "at": "2026-01-10T00:00:00Z",
            "envelope": ["not", "a", "dict"],
        },
        {
            "operation": "renew",
            "agent_id": "agent-syn-x",
            "tenant_id": "tenant-syn",
            "at": "not-an-iso-ts",
        },
    ),
)
def test_shape_validation_rejects_malformed_inputs(bad_op: dict[str, Any]) -> None:
    with _offline_guard():
        store = AUTH_MOD.AgentAuthStore()
        res = store.apply(bad_op)
        assert res == {"disposition": "refused", "reason": "invalid_shape"}


def test_redaction_assertion_negative_controls() -> None:
    with _offline_guard():
        for leaked_payload, token in (
            (
                {
                    "disposition": "refused",
                    "reason": "invalid_credential",
                    "diagnostic": {"detail": "token fake-token-leaked123456"},
                },
                "fake-token-leaked123456",
            ),
            (
                {
                    "disposition": "refused",
                    "reason": "expired_credential",
                    "extra": "fake-token-leaked123456",
                },
                "fake-token-leaked123456",
            ),
            (
                {
                    "disposition": "accepted",
                    "reason": "ok",
                    "diagnostic": {"token_hint": "redacted"},
                },
                None,
            ),
            (
                {
                    "disposition": "accepted",
                    "reason": "ok",
                    "diagnostic": {"secret_field": "redacted"},
                },
                None,
            ),
        ):
            with pytest.raises(AssertionError):
                AUTH_MOD.assert_no_secret_in_diagnostic(leaked_payload, token)


def test_negative_controls_catch_weakened_invariants() -> None:
    by_id = _cases_by_id(FIXTURE)

    # 1. Weakening _verify tenant check breaks AUTH-T02-003.
    case_003 = by_id["AUTH-T02-003-CROSS-TENANT-TOKEN-CANNOT-SUBMIT"]
    orig_verify = AUTH_MOD.AgentAuthStore._verify

    def _no_tenant_verify(self: Any, operation: dict[str, Any], at: Any) -> tuple[Any, str | None]:
        agent = self.agents.get(str(operation.get("agent_id") or ""))
        return agent, None if agent is not None else "cross_tenant_credential"

    AUTH_MOD.AgentAuthStore._verify = _no_tenant_verify
    try:
        replayed = _replay_case_to_observed(case_003)
        assert replayed[-1]["disposition"] != case_003["expected_outcome"]["op_results"][-1]["disposition"]
    finally:
        AUTH_MOD.AgentAuthStore._verify = orig_verify

    # 2. Weakening revoke to a no-op breaks AUTH-T02-006.
    case_006 = by_id["AUTH-T02-006-REVOKED-AGENT-CANNOT-SUBMIT"]
    orig_revoke = AUTH_MOD.AgentAuthStore.revoke
    AUTH_MOD.AgentAuthStore.revoke = lambda self, operation: {"disposition": "accepted", "reason": "ok"}
    try:
        replayed = _replay_case_to_observed(case_006)
        assert replayed[-1]["disposition"] != case_006["expected_outcome"]["op_results"][-1]["disposition"]
    finally:
        AUTH_MOD.AgentAuthStore.revoke = orig_revoke

    # 3. Extending SHORT_TTL_SECONDS breaks AUTH-T02-005 exact boundary.
    case_005 = by_id["AUTH-T02-005-EXPIRY-BOUNDARY-BEFORE-AND-AT-TTL"]
    orig_ttl = AUTH_MOD.SHORT_TTL_SECONDS
    AUTH_MOD.SHORT_TTL_SECONDS = 7200
    try:
        replayed = _replay_case_to_observed(case_005)
        assert replayed[-1]["disposition"] != case_005["expected_outcome"]["op_results"][-1]["disposition"]
    finally:
        AUTH_MOD.SHORT_TTL_SECONDS = orig_ttl

    # 4. Weakening find_secret_keys breaks AUTH-T02-010.
    case_010 = by_id["AUTH-T02-010-SECRET-IN-ENVELOPE-AND-REDACTION"]
    orig_find = AUTH_MOD.find_secret_keys
    AUTH_MOD.find_secret_keys = lambda payload: []
    try:
        replayed = _replay_case_to_observed(case_010)
        assert replayed[-1]["disposition"] != case_010["expected_outcome"]["op_results"][-1]["disposition"]
    finally:
        AUTH_MOD.find_secret_keys = orig_find
