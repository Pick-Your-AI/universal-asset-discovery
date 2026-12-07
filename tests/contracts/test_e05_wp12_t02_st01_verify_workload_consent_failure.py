"""Offline ST01 negative and boundary contract replay tests for UAD-E05-WP12-T02-ST01 (#457).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/workload-consent.json``
against the real Folding@home explicit workload opt-in and discovery-gate contracts:
- ``collectors/foldingathome/explicit-workload-opt-in/workload_consent.py``
- ``collectors/foldingathome/discovery-only-operation/discovery_gate.py``

Verifies:
- Unique ``sys.modules`` keys (``uad_e05_wp12_t02_st01_*``) registered before
  ``exec_module`` so module state stays isolated across contract suites
- Separate recording and verification of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``,
  ``workload_executed=False``, and ``control_plane_calls=0``
- Missing/off, pending (unconfirmed), stale/expired, and withdrawn/revoked
  opt-in states all resolve to ``DENY_COMPUTE`` with ``compute_authorized=False``,
  preserve the full consent audit trail, and issue zero control-plane calls
- Invalid transitions (``confirm`` from ``off``/``revoked``/``expired`` without
  a pending request, and owner confirmation mismatch) fail closed with
  ``ConsentError``
- Passive discovery operations stay isolated from compute consent and
  forbidden compute commands remain refused fail-closed under ``DiscoveryGateError``
- Unsupported platforms/permissions, PostgreSQL three-collection separation
  (``user_data`` vs ``hardware_catalog`` / ``software_catalog``),
  ``schemas/observations/v1.json`` envelope compliance, and zero secrets,
  credentials, or real telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "workload-consent.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp12_t02_workload_consent.py"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP12-T02-ST01.md"
CONSENT_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "explicit-workload-opt-in"
    / "workload_consent.py"
)
GATE_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "discovery-only-operation"
    / "discovery_gate.py"
)
CONSENT_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "workload-consent.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_CONSENT_MOD_KEY = "uad_e05_wp12_t02_st01_workload_consent"
ST01_GATE_MOD_KEY = "uad_e05_wp12_t02_st01_discovery_gate"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module using a unique uad_e05_wp12_t02_st01_* sys.modules key pre-exec."""
    assert mod_name.startswith("uad_e05_wp12_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CONSENT_MOD = _load_st01_module(ST01_CONSENT_MOD_KEY, CONSENT_MODULE_PATH)
_GATE_MOD = _load_st01_module(ST01_GATE_MOD_KEY, GATE_MODULE_PATH)

CONTRACT_VERSION_STR: str = _CONSENT_MOD.CONTRACT_VERSION_STR
ConsentError = _CONSENT_MOD.ConsentError
ConsentEvent = _CONSENT_MOD.ConsentEvent
ConsentState = _CONSENT_MOD.ConsentState
WorkloadConsent = _CONSENT_MOD.WorkloadConsent
WorkloadPolicy = _CONSENT_MOD.WorkloadPolicy

ALLOWED_READ_OPERATIONS: frozenset[str] = _GATE_MOD.ALLOWED_READ_OPERATIONS
FORBIDDEN_OPERATIONS: dict[str, str] = _GATE_MOD.FORBIDDEN_OPERATIONS
DiscoveryGateError = _GATE_MOD.DiscoveryGateError
MockTransport = _GATE_MOD.MockTransport
OperationPolicy = _GATE_MOD.OperationPolicy
assert_discovery_only = _GATE_MOD.assert_discovery_only

NEGATIVE_CASE_IDS = (
    "WC-001-NEGATIVE-MISSING-OPT-IN-DEFAULT-OFF",
    "WC-004-NEGATIVE-STALE-EXPIRED-OPT-IN",
    "WC-005-NEGATIVE-WITHDRAWN-REVOKED-OPT-IN-AUDIT-PRESERVED",
    "WC-006-NEGATIVE-CONFIRM-WITHOUT-PENDING-REFUSED",
    "WC-007-NEGATIVE-OWNER-CONFIRMATION-MISMATCH-REFUSED",
    "WC-010-NEGATIVE-UNVERIFIED-OR-FORBIDDEN-CONTROL-PLANE-HANDOFF",
)

BOUNDARY_CASE_IDS = (
    "WC-002-BOUNDARY-PENDING-AWAITING-OWNER-CONFIRMATION",
    "WC-008-BOUNDARY-PASSIVE-DISCOVERY-SEPARATE-FROM-WORKLOAD-CONSENT",
    "WC-009-BOUNDARY-REOPT-IN-AFTER-REVOCATION-AND-EXPIRY",
)

POSITIVE_CASE_IDS = ("WC-003-POSITIVE-OWNER-CONFIRMED-ACTIVE-OPT-IN",)

ALL_ACCEPTANCE_CASE_IDS = (
    "WC-001-NEGATIVE-MISSING-OPT-IN-DEFAULT-OFF",
    "WC-002-BOUNDARY-PENDING-AWAITING-OWNER-CONFIRMATION",
    "WC-003-POSITIVE-OWNER-CONFIRMED-ACTIVE-OPT-IN",
    "WC-004-NEGATIVE-STALE-EXPIRED-OPT-IN",
    "WC-005-NEGATIVE-WITHDRAWN-REVOKED-OPT-IN-AUDIT-PRESERVED",
    "WC-006-NEGATIVE-CONFIRM-WITHOUT-PENDING-REFUSED",
    "WC-007-NEGATIVE-OWNER-CONFIRMATION-MISMATCH-REFUSED",
    "WC-008-BOUNDARY-PASSIVE-DISCOVERY-SEPARATE-FROM-WORKLOAD-CONSENT",
    "WC-009-BOUNDARY-REOPT-IN-AFTER-REVOCATION-AND-EXPIRY",
    "WC-010-NEGATIVE-UNVERIFIED-OR-FORBIDDEN-CONTROL-PLANE-HANDOFF",
)

T01_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "missing_opt_in",
    "pending_opt_in",
    "stale_expired_opt_in",
    "withdrawn_revoked_opt_in",
)

T01_ALL_CASE_IDS = (
    "missing_opt_in",
    "pending_opt_in",
    "active_opt_in",
    "stale_expired_opt_in",
    "withdrawn_revoked_opt_in",
)

EXPECTED_UNSUPPORTED_DISPOSITIONS = {
    "live_control_plane_enrollment_or_call": False,
    "live_workload_or_fold_execution": False,
    "passive_discovery_as_compute_consent": False,
    "missing_opt_in_default_off": True,
    "unconfirmed_pending_opt_in": True,
    "stale_or_expired_opt_in": True,
    "withdrawn_or_revoked_opt_in": True,
    "confirmation_without_pending_request": False,
    "owner_confirmation_mismatch": False,
}

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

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

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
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
        "hardware_serial",
        "serial_number",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "passkey",
        "host_cpid",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _replay_events(
    consent: WorkloadConsent, workload_id: str, events: list[dict[str, Any]]
) -> None:
    for step in events:
        action = step["action"]
        if action == "request":
            consent.request(workload_id, step["owner"], expires_at=step.get("expires_at"))
        elif action == "confirm":
            consent.confirm(workload_id, step["owner"], granted_at=step.get("granted_at"))
        elif action == "revoke":
            consent.revoke(workload_id, reason=step.get("reason", "withdrawn"))
        elif action == "mark_expired":
            consent.mark_expired(workload_id)
        else:
            raise AssertionError(f"unexpected action {action!r}")


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_separate_non_live_records(case: dict[str, Any]) -> None:
    """Assert preconditions, input, expected, failure_state, and observed are separate and non-live."""
    cid = case["case_id"]
    pre = case["preconditions"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    assert pre is not inp, cid
    assert inp is not expected, cid
    assert expected is not observed, cid
    assert failure is not observed, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert pre["live_pass"] is False, cid
    assert pre["control_plane_calls_allowed"] is False, cid
    assert pre["passive_discovery_active"] is True, cid
    assert pre["target_collection"] == "user_data", cid

    assert failure["not_a_live_pass"] is True, cid
    assert failure["control_plane_calls"] == 0, cid
    assert failure["workload_executed"] is False, cid

    assert "live_pass" not in expected, cid
    assert "not_a_live_pass" not in expected, cid
    assert expected["control_plane_calls"] == 0, cid
    assert expected["workload_executed"] is False, cid

    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["workload_executed"] is False, cid
    assert observed["control_plane_calls"] == 0, cid


# ------------------------------------------------------------------ isolation & preconditions


def test_st01_module_isolation_and_repo_hygiene() -> None:
    for mod_key, mod_obj, expected_path in (
        (ST01_CONSENT_MOD_KEY, _CONSENT_MOD, CONSENT_MODULE_PATH),
        (ST01_GATE_MOD_KEY, _GATE_MOD, GATE_MODULE_PATH),
    ):
        assert mod_key.startswith("uad_e05_wp12_t02_st01_"), mod_key
        assert sys.modules.get(mod_key) is mod_obj
        assert Path(mod_obj.__file__).resolve() == expected_path.resolve()

    assert FIXTURE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()
    assert CONSENT_DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_st01_fixture_metadata_preconditions_and_three_collections() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.workload_consent.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP12-T02"
    assert fixture["issue"] == 429
    assert fixture["parent"] == {"id": "UAD-E05-WP12", "issue": 140, "impl_issue": 428}
    assert fixture["subtask"] == {"id": "UAD-E05-WP12-T02-ST01", "issue": 457}
    assert fixture["issue_refs"] == [
        "UAD-E05-WP12-T01",
        "UAD-E05-WP12-T02",
        "UAD-E05-WP12-T02-ST01",
    ]
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["control_plane_calls_allowed"] is False
    assert pre["control_plane_calls"] == 0
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["passive_discovery_implies_compute_opt_in"] is False
    assert pre["default_consent_state"] == ConsentState.OFF.value == "off"
    assert pre["default_policy"] == WorkloadPolicy.DENY_COMPUTE.value == "DENY_COMPUTE"

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["consent_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["audit_trail_preserved_on_revocation"] is True
    assert arch["control_plane_handoff_only"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc


# ------------------------------------------------------------------ unsupported & permissions


def test_st01_unsupported_platforms_and_permissions_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(EXPECTED_UNSUPPORTED_DISPOSITIONS.keys()) <= set(unsupported.keys())

    for key, expected_supported in EXPECTED_UNSUPPORTED_DISPOSITIONS.items():
        entry = unsupported[key]
        assert entry["supported"] is expected_supported, key
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


# ------------------------------------------------------------------ negative & boundary replay


def test_st01_negative_and_boundary_case_inventory_is_complete() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)
    assert tuple(by_id.keys()) == ALL_ACCEPTANCE_CASE_IDS

    neg_ids = {c["case_id"] for c in cases if c["classification"] == "negative"}
    bnd_ids = {c["case_id"] for c in cases if c["classification"] == "boundary"}
    pos_ids = {c["case_id"] for c in cases if c["classification"] == "positive"}

    assert neg_ids == set(NEGATIVE_CASE_IDS)
    assert bnd_ids == set(BOUNDARY_CASE_IDS)
    assert pos_ids == set(POSITIVE_CASE_IDS)


@pytest.mark.parametrize(
    "case_id",
    [
        "WC-001-NEGATIVE-MISSING-OPT-IN-DEFAULT-OFF",
        "WC-002-BOUNDARY-PENDING-AWAITING-OWNER-CONFIRMATION",
        "WC-004-NEGATIVE-STALE-EXPIRED-OPT-IN",
        "WC-005-NEGATIVE-WITHDRAWN-REVOKED-OPT-IN-AUDIT-PRESERVED",
    ],
)
def test_st01_replay_missing_pending_stale_and_withdrawn_opt_in(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] in {"negative", "boundary"}
    _assert_separate_non_live_records(case)

    inp = copy.deepcopy(case["input"])
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["denied"] is True, case_id
    assert isinstance(failure["reason_code"], str) and failure["reason_code"], case_id

    consent = WorkloadConsent()
    _replay_events(consent, inp["workload_id"], inp["events"])

    state = consent.state_of(inp["workload_id"])
    authorized = consent.compute_authorized(inp["workload_id"])
    policy = consent.policy(inp["workload_id"])
    trail = consent.audit_trail()
    trail_states = [e.state.value for e in trail]

    # Assert against expected_outcome independently.
    assert state.value == expected["state"], case_id
    assert authorized is expected["compute_authorized"] is False, case_id
    assert policy.value == expected["policy"] == "DENY_COMPUTE", case_id
    assert consent.control_plane_calls == expected["control_plane_calls"] == 0, case_id
    assert trail_states == expected["audit_trail_states"], case_id
    assert len(trail) == expected["audit_trail_length"], case_id
    assert all(isinstance(e, ConsentEvent) for e in trail), case_id
    if "expires_at" in expected:
        assert trail[-1].expires_at == expected["expires_at"], case_id
    if "latest_reason" in expected:
        assert trail[-1].reason == expected["latest_reason"], case_id

    # Assert against observed_outcome independently.
    assert state.value == observed["state"], case_id
    assert authorized is observed["compute_authorized"] is False, case_id
    assert policy.value == observed["policy"] == "DENY_COMPUTE", case_id
    assert consent.control_plane_calls == observed["control_plane_calls"] == 0, case_id
    assert trail_states == observed["audit_trail_states"], case_id


def test_st01_replay_confirm_without_pending_and_owner_mismatch() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # WC-006: confirm without pending request fails closed from off, revoked, and expired states.
    no_pending_case = cases["WC-006-NEGATIVE-CONFIRM-WITHOUT-PENDING-REFUSED"]
    assert no_pending_case["classification"] == "negative"
    _assert_separate_non_live_records(no_pending_case)

    np_inp = copy.deepcopy(no_pending_case["input"])
    np_exp = no_pending_case["expected_outcome"]
    np_obs = no_pending_case["observed_outcome"]
    np_fail = no_pending_case["failure_state"]

    assert np_fail["rejected"] is True
    assert np_fail["reason_code"] == "CONFIRM_WITHOUT_PENDING_REQUEST"
    assert np_exp["raises"] == "ConsentError"
    assert np_obs["rejected"] is True

    workload = np_inp["workload_id"]
    owner = np_inp["owner"]
    for prior_state in np_inp["confirm_from_states"]:
        consent = WorkloadConsent()
        if prior_state == "revoked":
            consent.request(workload, owner)
            consent.confirm(workload, owner)
            consent.revoke(workload)
        elif prior_state == "expired":
            consent.request(workload, owner)
            consent.confirm(workload, owner)
            consent.mark_expired(workload)

        trail_before = consent.audit_trail()
        with pytest.raises(ConsentError) as exc_info:
            consent.confirm(workload, owner)
        assert np_exp["error_substring"] in str(exc_info.value), prior_state
        assert consent.state_of(workload).value == prior_state, prior_state
        assert consent.audit_trail() == trail_before, prior_state
        assert consent.compute_authorized(workload) is np_exp["compute_authorized"] is False
        assert consent.policy(workload).value == np_exp["policy"] == np_obs["policy"] == "DENY_COMPUTE"
        assert consent.control_plane_calls == np_exp["control_plane_calls"] == np_obs["control_plane_calls"] == 0

    # WC-007: owner confirmation mismatch leaves state pending and preserves audit trail.
    mismatch_case = cases["WC-007-NEGATIVE-OWNER-CONFIRMATION-MISMATCH-REFUSED"]
    assert mismatch_case["classification"] == "negative"
    _assert_separate_non_live_records(mismatch_case)

    m_inp = copy.deepcopy(mismatch_case["input"])
    m_exp = mismatch_case["expected_outcome"]
    m_obs = mismatch_case["observed_outcome"]
    m_fail = mismatch_case["failure_state"]

    assert m_fail["rejected"] is True
    assert m_fail["reason_code"] == "OWNER_CONFIRMATION_MISMATCH"
    assert m_exp["raises"] == "ConsentError"
    assert m_obs["rejected"] is True

    m_consent = WorkloadConsent()
    m_consent.request(m_inp["workload_id"], m_inp["request_owner"])

    with pytest.raises(ConsentError) as exc_info:
        m_consent.confirm(m_inp["workload_id"], m_inp["confirm_owner"])
    assert m_exp["error_substring"] in str(exc_info.value)

    m_state = m_consent.state_of(m_inp["workload_id"]).value
    m_authorized = m_consent.compute_authorized(m_inp["workload_id"])
    m_policy = m_consent.policy(m_inp["workload_id"]).value
    m_trail_states = [e.state.value for e in m_consent.audit_trail()]

    # Assert against expected_outcome independently.
    assert m_state == m_exp["state"] == "pending"
    assert m_authorized is m_exp["compute_authorized"] is False
    assert m_policy == m_exp["policy"] == "DENY_COMPUTE"
    assert m_trail_states == m_exp["audit_trail_states"]
    assert m_consent.control_plane_calls == m_exp["control_plane_calls"] == 0

    # Assert against observed_outcome independently.
    assert m_state == m_obs["state"] == "pending"
    assert m_policy == m_obs["policy"] == "DENY_COMPUTE"
    assert m_consent.control_plane_calls == m_obs["control_plane_calls"] == 0


def test_st01_replay_passive_discovery_boundary_and_reopt_in() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture["acceptance_cases"])

    # WC-008: passive discovery operations and active consent on one workload
    # never grant compute authorization to an unconsented workload.
    sep_case = cases["WC-008-BOUNDARY-PASSIVE-DISCOVERY-SEPARATE-FROM-WORKLOAD-CONSENT"]
    assert sep_case["classification"] == "boundary"
    _assert_separate_non_live_records(sep_case)

    s_inp = copy.deepcopy(sep_case["input"])
    s_exp = sep_case["expected_outcome"]
    s_obs = sep_case["observed_outcome"]
    s_fail = sep_case["failure_state"]

    assert s_fail["denied"] is True
    assert s_fail["reason_code"] == "SEPARATE_WORKLOAD_OPT_IN_REQUIRED"

    transport = MockTransport()
    for op in s_inp["discovery_operations"]:
        assert transport.attempt(op) is OperationPolicy.ALLOW_READ
    assert transport.captured == s_inp["discovery_operations"]
    assert transport.refused == []
    assert transport.unsupported == []

    consent = WorkloadConsent()
    consent.request(s_inp["consented_workload_id"], s_inp["owner"])
    consent.confirm(s_inp["consented_workload_id"], s_inp["owner"])

    c_state = consent.state_of(s_inp["consented_workload_id"]).value
    c_policy = consent.policy(s_inp["consented_workload_id"]).value
    u_state = consent.state_of(s_inp["unconsented_workload_id"]).value
    u_policy = consent.policy(s_inp["unconsented_workload_id"]).value
    u_auth = consent.compute_authorized(s_inp["unconsented_workload_id"])

    # Assert against expected_outcome independently.
    assert c_state == s_exp["consented_state"] == "active"
    assert c_policy == s_exp["consented_policy"] == "ALLOW_COMPUTE"
    assert u_state == s_exp["unconsented_state"] == "off"
    assert u_policy == s_exp["unconsented_policy"] == "DENY_COMPUTE"
    assert u_auth is s_exp["unconsented_compute_authorized"] is False
    assert consent.control_plane_calls == s_exp["control_plane_calls"] == 0

    # Assert against observed_outcome independently.
    assert c_policy == s_obs["consented_policy"] == "ALLOW_COMPUTE"
    assert u_policy == s_obs["unconsented_policy"] == "DENY_COMPUTE"
    assert consent.control_plane_calls == s_obs["control_plane_calls"] == 0

    # WC-009: re-opt-in after revocation (and expiry) remains pending/DENY_COMPUTE
    # until reconfirmed, preserving the entire audit trail.
    reopt_case = cases["WC-009-BOUNDARY-REOPT-IN-AFTER-REVOCATION-AND-EXPIRY"]
    assert reopt_case["classification"] == "boundary"
    _assert_separate_non_live_records(reopt_case)

    r_inp = copy.deepcopy(reopt_case["input"])
    r_exp = reopt_case["expected_outcome"]
    r_obs = reopt_case["observed_outcome"]
    r_fail = reopt_case["failure_state"]

    assert r_fail["denied_until_reconfirmed"] is True
    assert r_fail["reason_code"] == "RECONFIRMATION_REQUIRED_AFTER_WITHDRAWAL"

    r_consent = WorkloadConsent()
    _replay_events(r_consent, r_inp["workload_id"], r_inp["events"][:4])
    assert r_consent.state_of(r_inp["workload_id"]).value == r_exp["intermediate_state_after_re_request"] == "pending"
    assert r_consent.policy(r_inp["workload_id"]).value == r_exp["intermediate_policy_after_re_request"] == "DENY_COMPUTE"
    assert r_consent.compute_authorized(r_inp["workload_id"]) is False

    _replay_events(r_consent, r_inp["workload_id"], r_inp["events"][4:])
    r_state = r_consent.state_of(r_inp["workload_id"]).value
    r_auth = r_consent.compute_authorized(r_inp["workload_id"])
    r_policy = r_consent.policy(r_inp["workload_id"]).value
    r_trail_states = [e.state.value for e in r_consent.audit_trail()]

    # Assert against expected_outcome independently.
    assert r_state == r_exp["state"] == "active"
    assert r_auth is r_exp["compute_authorized"] is True
    assert r_policy == r_exp["policy"] == "ALLOW_COMPUTE"
    assert r_trail_states == r_exp["audit_trail_states"]
    assert len(r_trail_states) == r_exp["audit_trail_length"] == 5
    assert r_consent.control_plane_calls == r_exp["control_plane_calls"] == 0

    # Assert against observed_outcome independently.
    assert r_state == r_obs["state"] == "active"
    assert r_auth is r_obs["compute_authorized"] is True
    assert r_policy == r_obs["policy"] == "ALLOW_COMPUTE"
    assert r_trail_states == r_obs["audit_trail_states"]
    assert r_consent.control_plane_calls == r_obs["control_plane_calls"] == 0

    # Boundary check for re-opt-in after expiry as referenced by WC-009's case ID.
    exp_consent = WorkloadConsent()
    exp_consent.request(r_inp["workload_id"], r_inp["owner"], expires_at="2026-12-06T00:00:00Z")
    exp_consent.confirm(r_inp["workload_id"], r_inp["owner"])
    exp_consent.mark_expired(r_inp["workload_id"])
    assert exp_consent.policy(r_inp["workload_id"]) is WorkloadPolicy.DENY_COMPUTE
    exp_consent.request(r_inp["workload_id"], r_inp["owner"], expires_at="2026-12-31T23:59:59Z")
    assert exp_consent.state_of(r_inp["workload_id"]) is ConsentState.PENDING
    assert exp_consent.policy(r_inp["workload_id"]) is WorkloadPolicy.DENY_COMPUTE
    exp_consent.confirm(r_inp["workload_id"], r_inp["owner"])
    assert exp_consent.state_of(r_inp["workload_id"]) is ConsentState.ACTIVE
    assert [e.state.value for e in exp_consent.audit_trail()] == [
        "pending",
        "active",
        "expired",
        "pending",
        "active",
    ]
    assert exp_consent.control_plane_calls == 0


def test_st01_replay_forbidden_control_plane_handoff_across_denied_states() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "WC-010-NEGATIVE-UNVERIFIED-OR-FORBIDDEN-CONTROL-PLANE-HANDOFF"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    inp = copy.deepcopy(case["input"])
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["refused"] is True
    assert failure["reason_code"] == "NO_CONTROL_PLANE_CALL_IN_PHASE"
    assert expected["refused"] is True
    assert observed["refused"] is True

    # All forbidden compute/control commands fail closed under the discovery gate.
    transport = MockTransport()
    for cmd in inp["forbidden_compute_commands"]:
        assert cmd in FORBIDDEN_OPERATIONS
        assert transport.attempt(cmd) is OperationPolicy.DENY_WRITE
        with pytest.raises(DiscoveryGateError):
            assert_discovery_only(cmd)
    assert transport.captured == []
    assert transport.refused == inp["forbidden_compute_commands"]
    assert transport.unsupported == []

    # All four denied consent scenarios resolve to DENY_COMPUTE with zero control-plane calls.
    wid = inp["workload_id"]
    owner = inp["owner"]
    scenario_policies: dict[str, str] = {}

    missing = WorkloadConsent()
    scenario_policies["missing"] = missing.policy(wid).value
    assert missing.compute_authorized(wid) is False
    assert missing.control_plane_calls == 0

    pending = WorkloadConsent()
    pending.request(wid, owner)
    scenario_policies["pending"] = pending.policy(wid).value
    assert pending.compute_authorized(wid) is False
    assert pending.control_plane_calls == 0

    stale = WorkloadConsent()
    stale.request(wid, owner, expires_at="2026-12-06T00:00:00Z")
    stale.confirm(wid, owner)
    stale.mark_expired(wid)
    scenario_policies["stale_expired"] = stale.policy(wid).value
    assert stale.compute_authorized(wid) is False
    assert stale.control_plane_calls == 0

    withdrawn = WorkloadConsent()
    withdrawn.request(wid, owner)
    withdrawn.confirm(wid, owner)
    withdrawn.revoke(wid)
    scenario_policies["withdrawn_revoked"] = withdrawn.policy(wid).value
    assert withdrawn.compute_authorized(wid) is False
    assert withdrawn.control_plane_calls == 0

    assert set(scenario_policies.keys()) == set(inp["denied_scenarios"])
    assert all(p == expected["all_denied_policies"] == "DENY_COMPUTE" for p in scenario_policies.values())


def test_st01_replay_positive_control_and_legacy_t01_cases() -> None:
    fixture = _load_fixture()

    # Positive control WC-003: policy handoff only, zero control-plane calls, no execution.
    pos = _cases_by_id(fixture["acceptance_cases"])[POSITIVE_CASE_IDS[0]]
    assert pos["classification"] == "positive"
    _assert_separate_non_live_records(pos)
    pos_inp = copy.deepcopy(pos["input"])
    pos_exp = pos["expected_outcome"]
    pos_obs = pos["observed_outcome"]

    pos_consent = WorkloadConsent()
    _replay_events(pos_consent, pos_inp["workload_id"], pos_inp["events"])
    pos_state = pos_consent.state_of(pos_inp["workload_id"]).value
    pos_auth = pos_consent.compute_authorized(pos_inp["workload_id"])
    pos_policy = pos_consent.policy(pos_inp["workload_id"]).value
    pos_trail_states = [e.state.value for e in pos_consent.audit_trail()]

    assert pos_state == pos_exp["state"] == pos_obs["state"] == "active"
    assert pos_auth is pos_exp["compute_authorized"] is pos_obs["compute_authorized"] is True
    assert pos_policy == pos_exp["policy"] == pos_obs["policy"] == "ALLOW_COMPUTE"
    assert pos_trail_states == pos_exp["audit_trail_states"] == pos_obs["audit_trail_states"]
    assert pos_consent.control_plane_calls == pos_exp["control_plane_calls"] == pos_obs["control_plane_calls"] == 0

    # Legacy T01 cases remain intact and replay identically.
    t01_by_id = _cases_by_id(fixture["cases"])
    assert tuple(t01_by_id.keys()) == T01_ALL_CASE_IDS

    replayed: dict[str, WorkloadConsent] = {}
    for cid in T01_ALL_CASE_IDS:
        c = WorkloadConsent()
        wid = f"fah-fold-t01-{cid}"
        if cid == "pending_opt_in":
            c.request(wid, "synthetic-owner")
        elif cid == "active_opt_in":
            c.request(wid, "synthetic-owner")
            c.confirm(wid, "synthetic-owner")
        elif cid == "stale_expired_opt_in":
            c.request(wid, "synthetic-owner", expires_at="2026-12-06T00:00:00Z")
            c.confirm(wid, "synthetic-owner")
            c.mark_expired(wid)
        elif cid == "withdrawn_revoked_opt_in":
            c.request(wid, "synthetic-owner")
            c.confirm(wid, "synthetic-owner")
            c.revoke(wid)
        replayed[cid] = c
        assert c.policy(wid).value == t01_by_id[cid]["expected_policy"], cid
        assert c.control_plane_calls == 0, cid

    for cid in T01_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        wid = f"fah-fold-t01-{cid}"
        assert replayed[cid].compute_authorized(wid) is False, cid
        assert replayed[cid].policy(wid) is WorkloadPolicy.DENY_COMPUTE, cid


def test_st01_acceptance_evidence_records_separate_observed_outcomes() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)
    ev = fixture["acceptance_evidence"]

    assert ev["work_item"] == "UAD-E05-WP12-T02"
    assert ev["issue"] == 429
    assert ev["subtask"] == {"id": "UAD-E05-WP12-T02-ST01", "issue": 457}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["control_plane_calls"] == 0
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True

    observations = ev["case_observations"]
    assert [o["case_id"] for o in observations] == list(ALL_ACCEPTANCE_CASE_IDS)

    for idx, obs_entry in enumerate(observations):
        cid = obs_entry["case_id"]
        case = by_id[cid]
        assert obs_entry["classification"] == case["classification"], cid
        assert obs_entry["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions", cid
        assert obs_entry["input_ref"] == f"acceptance_cases[{idx}].input", cid
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome", cid
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state", cid

        ev_obs = obs_entry["observed_outcome"]
        case_obs = case["observed_outcome"]
        assert ev_obs is not case["expected_outcome"], cid
        assert ev_obs["live_pass"] is False, cid
        assert ev_obs["not_a_live_pass"] is True, cid
        assert ev_obs["workload_executed"] is False, cid
        assert ev_obs["control_plane_calls"] == 0, cid
        for key in ("state", "policy", "rejected", "refused", "consented_policy", "unconsented_policy"):
            if key in ev_obs:
                assert ev_obs[key] == case_obs[key], (cid, key)


# ------------------------------------------------------------------ envelope & offline safety


def test_st01_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_with_obs = [
        case for case in fixture["acceptance_cases"] if "synthetic_observation" in case["input"]
    ]
    assert [c["case_id"] for c in cases_with_obs] == [
        "WC-001-NEGATIVE-MISSING-OPT-IN-DEFAULT-OFF",
        "WC-002-BOUNDARY-PENDING-AWAITING-OWNER-CONFIRMATION",
        "WC-003-POSITIVE-OWNER-CONFIRMED-ACTIVE-OPT-IN",
        "WC-004-NEGATIVE-STALE-EXPIRED-OPT-IN",
        "WC-005-NEGATIVE-WITHDRAWN-REVOKED-OPT-IN-AUDIT-PRESERVED",
        "WC-008-BOUNDARY-PASSIVE-DISCOVERY-SEPARATE-FROM-WORKLOAD-CONSENT",
    ]

    for case in cases_with_obs:
        cid = case["case_id"]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert isinstance(record["raw_value"], dict), cid
        assert record["normalized_value"]["control_plane_calls"] == 0, cid
        assert record["quality"]["state"] in allowed_quality_states, cid


def test_st01_modules_are_offline_and_fixture_has_zero_secrets_or_telemetry() -> None:
    for mod_path in (CONSENT_MODULE_PATH, GATE_MODULE_PATH):
        source = mod_path.read_text(encoding="utf-8")
        for forbidden_import in (
            "socket",
            "subprocess",
            "urllib",
            "http",
            "ctypes",
            "requests",
            "httpx",
        ):
            assert f"import {forbidden_import}" not in source, (mod_path.name, forbidden_import)
            assert f"from {forbidden_import}" not in source, (mod_path.name, forbidden_import)

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    fixture = _load_fixture()
    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
