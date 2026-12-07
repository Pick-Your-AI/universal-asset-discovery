"""Offline contract tests for UAD-E05-WP12-T02 (#429) and UAD-E05-WP12-T02-ST01 (#457).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/workload-consent.json`` against the Folding@home
explicit workload opt-in contract
(``collectors/foldingathome/explicit-workload-opt-in/workload_consent.py``,
``docs/planning/e05/workload-consent.md``, ``schemas/observations/v1.json``,
and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys and 5 original ``cases`` unchanged so
  parent T01 tests continue to pass
- Replays all 10 T02/ST01 acceptance cases (``WC-001`` through ``WC-010``)
  covering missing/off, pending, owner-confirmed active, stale/expired,
  withdrawn/revoked (preserving audit history), invalid confirm transitions,
  owner confirmation mismatch, passive-discovery separation, re-opt-in after
  revocation/expiry, and zero control-plane calls
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``workload_executed=False``,
  and ``control_plane_calls=0``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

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
WORKLOAD_CONSENT_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "explicit-workload-opt-in"
    / "workload_consent.py"
)
WORKLOAD_CONSENT_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "workload-consent.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e05_wp12_t01_workload_consent", WORKLOAD_CONSENT_MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_CONSENT_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _CONSENT_MOD
_MOD_SPEC.loader.exec_module(_CONSENT_MOD)

CONTRACT_VERSION_STR: str = _CONSENT_MOD.CONTRACT_VERSION_STR
ConsentError = _CONSENT_MOD.ConsentError
ConsentEvent = _CONSENT_MOD.ConsentEvent
ConsentState = _CONSENT_MOD.ConsentState
WorkloadConsent = _CONSENT_MOD.WorkloadConsent
WorkloadPolicy = _CONSENT_MOD.WorkloadPolicy

EXPECTED_T01_CASE_IDS = (
    "missing_opt_in",
    "pending_opt_in",
    "active_opt_in",
    "stale_expired_opt_in",
    "withdrawn_revoked_opt_in",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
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

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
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
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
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


def test_t01_keys_and_original_cases_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["consent_scope"] == "workload (compute/fold)"
    assert fixture["distinct_from_discovery_consent"] is True
    assert fixture["default_state"] == ConsentState.OFF.value == "off"
    assert set(fixture["states"]) == {s.value for s in ConsentState}

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    t01_by_id = _index_by_id(t01_cases)

    # Replay all 5 original T01 cases against WorkloadConsent.
    missing = WorkloadConsent()
    assert missing.policy("fah-fold-t01-missing").value == t01_by_id["missing_opt_in"]["expected_policy"]
    assert missing.control_plane_calls == 0

    pending = WorkloadConsent()
    pending.request("fah-fold-t01-pending", "synthetic-owner")
    assert pending.policy("fah-fold-t01-pending").value == t01_by_id["pending_opt_in"]["expected_policy"]
    assert pending.control_plane_calls == 0

    active = WorkloadConsent()
    active.request("fah-fold-t01-active", "synthetic-owner")
    active.confirm("fah-fold-t01-active", "synthetic-owner")
    assert active.policy("fah-fold-t01-active").value == t01_by_id["active_opt_in"]["expected_policy"]
    assert active.control_plane_calls == 0

    stale = WorkloadConsent()
    stale.request("fah-fold-t01-stale", "synthetic-owner", expires_at="2026-12-06T00:00:00Z")
    stale.confirm("fah-fold-t01-stale", "synthetic-owner")
    stale.mark_expired("fah-fold-t01-stale")
    assert stale.policy("fah-fold-t01-stale").value == t01_by_id["stale_expired_opt_in"]["expected_policy"]
    assert stale.control_plane_calls == 0

    withdrawn = WorkloadConsent()
    withdrawn.request("fah-fold-t01-withdrawn", "synthetic-owner")
    withdrawn.confirm("fah-fold-t01-withdrawn", "synthetic-owner")
    withdrawn.revoke("fah-fold-t01-withdrawn")
    assert (
        withdrawn.policy("fah-fold-t01-withdrawn").value
        == t01_by_id["withdrawn_revoked_opt_in"]["expected_policy"]
    )
    assert withdrawn.control_plane_calls == 0


def test_t02_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.workload_consent.v1"
    assert fixture["schema_version"] == "1.0.0"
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
    assert pre["default_consent_state"] == ConsentState.OFF.value
    assert pre["default_policy"] == WorkloadPolicy.DENY_COMPUTE.value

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

    doc_text = WORKLOAD_CONSENT_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/workload-consent.json" in doc_text
    assert "WorkloadConsent" in doc_text
    assert "control_plane_calls" in doc_text


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
        "live_control_plane_enrollment_or_call",
        "live_workload_or_fold_execution",
        "passive_discovery_as_compute_consent",
        "missing_opt_in_default_off",
        "unconfirmed_pending_opt_in",
        "stale_or_expired_opt_in",
        "withdrawn_or_revoked_opt_in",
        "confirmation_without_pending_request",
        "owner_confirmation_mismatch",
    }
    assert required_keys <= set(unsupported.keys())
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_acceptance_evidence_and_separated_case_records() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    cases_by_id = _index_by_id(cases)
    assert tuple(cases_by_id.keys()) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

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
    assert [o["case_id"] for o in observations] == list(EXPECTED_ACCEPTANCE_CASE_IDS)

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict) and case[section], f"{cid}: {section}"

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["live_pass"] is False, cid
        assert case["preconditions"]["control_plane_calls_allowed"] is False, cid
        assert case["preconditions"]["target_collection"] == "user_data", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["control_plane_calls"] == 0, cid
        assert case["failure_state"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["control_plane_calls"] == 0, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["control_plane_calls"] == 0, cid


@pytest.mark.parametrize(
    "case_id",
    (
        "WC-001-NEGATIVE-MISSING-OPT-IN-DEFAULT-OFF",
        "WC-002-BOUNDARY-PENDING-AWAITING-OWNER-CONFIRMATION",
        "WC-003-POSITIVE-OWNER-CONFIRMED-ACTIVE-OPT-IN",
        "WC-004-NEGATIVE-STALE-EXPIRED-OPT-IN",
        "WC-005-NEGATIVE-WITHDRAWN-REVOKED-OPT-IN-AUDIT-PRESERVED",
    ),
)
def test_replay_lifecycle_cases_with_zero_control_plane_calls(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    inp = case["input"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    consent = WorkloadConsent()
    _replay_events(consent, inp["workload_id"], inp["events"])

    state = consent.state_of(inp["workload_id"])
    authorized = consent.compute_authorized(inp["workload_id"])
    policy = consent.policy(inp["workload_id"])
    trail = consent.audit_trail()
    trail_states = [e.state.value for e in trail]

    assert state.value == expected["state"] == observed["state"]
    assert authorized is expected["compute_authorized"] is observed["compute_authorized"]
    assert policy.value == expected["policy"] == observed["policy"]
    assert consent.control_plane_calls == expected["control_plane_calls"] == observed["control_plane_calls"] == 0
    assert trail_states == expected["audit_trail_states"] == observed["audit_trail_states"]
    assert len(trail) == expected["audit_trail_length"]
    assert all(isinstance(e, ConsentEvent) for e in trail)

    if "expires_at" in expected:
        assert trail[-1].expires_at == expected["expires_at"]
    if "granted_at" in expected:
        assert trail[-1].granted_at == expected["granted_at"]
    if "latest_reason" in expected:
        assert trail[-1].reason == expected["latest_reason"]


def test_invalid_transitions_confirm_without_pending_and_owner_mismatch() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    # WC-006: confirm without pending request from off, revoked, and expired states.
    no_pending_case = cases["WC-006-NEGATIVE-CONFIRM-WITHOUT-PENDING-REFUSED"]
    workload = no_pending_case["input"]["workload_id"]
    owner = no_pending_case["input"]["owner"]
    err_sub = no_pending_case["expected_outcome"]["error_substring"]

    for prior_state in no_pending_case["input"]["confirm_from_states"]:
        consent = WorkloadConsent()
        if prior_state == "revoked":
            consent.request(workload, owner)
            consent.confirm(workload, owner)
            consent.revoke(workload)
        elif prior_state == "expired":
            consent.request(workload, owner)
            consent.confirm(workload, owner)
            consent.mark_expired(workload)

        with pytest.raises(ConsentError) as exc_info:
            consent.confirm(workload, owner)
        assert err_sub in str(exc_info.value)
        assert consent.compute_authorized(workload) is False
        assert consent.policy(workload) is WorkloadPolicy.DENY_COMPUTE
        assert consent.control_plane_calls == 0

    # WC-007: owner confirmation mismatch leaves state pending and denies compute.
    mismatch_case = cases["WC-007-NEGATIVE-OWNER-CONFIRMATION-MISMATCH-REFUSED"]
    m_inp = mismatch_case["input"]
    m_exp = mismatch_case["expected_outcome"]
    m_consent = WorkloadConsent()
    m_consent.request(m_inp["workload_id"], m_inp["request_owner"])

    with pytest.raises(ConsentError) as exc_info:
        m_consent.confirm(m_inp["workload_id"], m_inp["confirm_owner"])
    assert m_exp["error_substring"] in str(exc_info.value)
    assert m_consent.state_of(m_inp["workload_id"]).value == m_exp["state"] == "pending"
    assert m_consent.compute_authorized(m_inp["workload_id"]) is False
    assert m_consent.policy(m_inp["workload_id"]).value == m_exp["policy"] == "DENY_COMPUTE"
    assert [e.state.value for e in m_consent.audit_trail()] == m_exp["audit_trail_states"]
    assert m_consent.control_plane_calls == 0


def test_passive_discovery_separate_and_re_opt_in_preserves_audit_trail() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    # WC-008: active consent on one workload does not authorize an unconsented workload.
    sep_case = cases["WC-008-BOUNDARY-PASSIVE-DISCOVERY-SEPARATE-FROM-WORKLOAD-CONSENT"]
    s_inp = sep_case["input"]
    s_exp = sep_case["expected_outcome"]
    consent = WorkloadConsent()
    consent.request(s_inp["consented_workload_id"], s_inp["owner"])
    consent.confirm(s_inp["consented_workload_id"], s_inp["owner"])

    assert consent.state_of(s_inp["consented_workload_id"]).value == s_exp["consented_state"]
    assert consent.policy(s_inp["consented_workload_id"]).value == s_exp["consented_policy"]
    assert consent.state_of(s_inp["unconsented_workload_id"]).value == s_exp["unconsented_state"]
    assert consent.policy(s_inp["unconsented_workload_id"]).value == s_exp["unconsented_policy"]
    assert consent.compute_authorized(s_inp["unconsented_workload_id"]) is False
    assert consent.control_plane_calls == 0

    # WC-009: re-requesting after revocation stays pending until reconfirmed; audit trail preserved.
    reopt_case = cases["WC-009-BOUNDARY-REOPT-IN-AFTER-REVOCATION-AND-EXPIRY"]
    r_inp = reopt_case["input"]
    r_exp = reopt_case["expected_outcome"]
    r_consent = WorkloadConsent()
    _replay_events(r_consent, r_inp["workload_id"], r_inp["events"][:4])
    assert r_consent.state_of(r_inp["workload_id"]).value == r_exp["intermediate_state_after_re_request"]
    assert r_consent.policy(r_inp["workload_id"]).value == r_exp["intermediate_policy_after_re_request"]

    _replay_events(r_consent, r_inp["workload_id"], r_inp["events"][4:])
    assert r_consent.state_of(r_inp["workload_id"]).value == r_exp["state"]
    assert r_consent.compute_authorized(r_inp["workload_id"]) is True
    assert r_consent.policy(r_inp["workload_id"]).value == r_exp["policy"]
    assert [e.state.value for e in r_consent.audit_trail()] == r_exp["audit_trail_states"]
    assert len(r_consent.audit_trail()) == r_exp["audit_trail_length"]
    assert r_consent.control_plane_calls == 0


def test_no_control_plane_calls_or_network_imports_across_denied_states() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "WC-010-NEGATIVE-UNVERIFIED-OR-FORBIDDEN-CONTROL-PLANE-HANDOFF"
    ]
    assert set(case["input"]["denied_scenarios"]) == {
        "missing",
        "pending",
        "stale_expired",
        "withdrawn_revoked",
    }
    assert case["expected_outcome"]["refused"] is True
    assert case["expected_outcome"]["control_plane_calls"] == 0
    assert case["expected_outcome"]["workload_executed"] is False

    module_source = WORKLOAD_CONSENT_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in (
        "socket",
        "subprocess",
        "ctypes",
        "urllib",
        "http",
        "requests",
        "httpx",
    ):
        assert f"import {forbidden_import}" not in module_source
        assert f"from {forbidden_import}" not in module_source

    wid = case["input"]["workload_id"]
    owner = case["input"]["owner"]
    consent = WorkloadConsent()
    assert consent.policy(wid) is WorkloadPolicy.DENY_COMPUTE
    consent.request(wid, owner)
    assert consent.policy(wid) is WorkloadPolicy.DENY_COMPUTE
    consent.confirm(wid, owner)
    consent.mark_expired(wid)
    assert consent.policy(wid) is WorkloadPolicy.DENY_COMPUTE
    consent.revoke(wid)
    assert consent.policy(wid) is WorkloadPolicy.DENY_COMPUTE
    assert consent.control_plane_calls == 0


def test_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for cid in (
        "WC-001-NEGATIVE-MISSING-OPT-IN-DEFAULT-OFF",
        "WC-002-BOUNDARY-PENDING-AWAITING-OWNER-CONFIRMATION",
        "WC-003-POSITIVE-OWNER-CONFIRMED-ACTIVE-OPT-IN",
        "WC-004-NEGATIVE-STALE-EXPIRED-OPT-IN",
        "WC-005-NEGATIVE-WITHDRAWN-REVOKED-OPT-IN-AUDIT-PRESERVED",
        "WC-008-BOUNDARY-PASSIVE-DISCOVERY-SEPARATE-FROM-WORKLOAD-CONSENT",
    ):
        case = cases_by_id[cid]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert record["raw_value"] is not None, cid
        assert record["quality"]["state"] in allowed_quality_states, cid


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
