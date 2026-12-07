"""Offline ST01 negative and boundary contract replay tests for UAD-E05-WP13-T02-ST01 (#458).

Replays every negative and boundary case in
``tests/fixtures/planning/e05/resource-controls.json`` against the real
Folding@home resource-limitations policy contract
(``collectors/foldingathome/resource-limitations/fah_resource_controls.py``)
and verifies:
- Unique ``sys.modules`` key (``uad_e05_wp13_t02_st01_*``) registered before
  ``exec_module`` so module state stays isolated across contract suites
- Separate recording and assertion of ``input_preconditions``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``,
  ``compute_enabled=False``, and ``command_accepted=False``
- Unsupported platforms/permissions boundaries and PostgreSQL
  three-collections separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), source payload lineage, explicit unverified fields,
  and separate compute opt-in
- All boundary and negative failure cases:
  * exact platform/ceiling limits, zero claims, and empty claims
  * missing ceilings (including empty ceilings map) -> ``missing_ceiling:<kind>``
  * expired consent (``expires_at < now`` and ``expires_at == now``) and
    missing expiry -> ``consent_expired`` / ``consent_missing_expiry``
  * non-active consent states (``off``, ``pending``, ``revoked``, ``expired``,
    missing state) -> ``consent_not_active:<state>``
  * ceiling exceeded (including off-by-one and over-zero) -> ``ceiling_exceeded:<kind>``
  * ceiling above platform limit -> ``ceiling_above_platform_limit:<kind>``
  * unresolved owner approval gates (claimed and unclaimed) -> ``approval_unresolved``
  * all 8 ``WORKLOAD_COMMAND_KEYS`` refused outright with ``refuse_command``
    and ``command_accepted=False``
  * ``emergency_stop`` precedence recorded as ``deny`` (``emergency_stop_requested``)
  * malformed ceilings, claims, timestamps, consent, and request objects
    failing closed with ``ResourcePolicyError``
- Legacy T01 negative and boundary cases in ``fah-resource-controls.json`` and
  positive controls continue to replay identically with zero input mutation.

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "resource-controls.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-resource-controls.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp13_t02_resource_controls.py"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP13-T02-ST01.md"
PARENT_MODULE_PATH = (
    ROOT / "collectors" / "foldingathome" / "resource-limitations" / "fah_resource_controls.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e05" / "resource-controls.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_MOD_KEY = "uad_e05_wp13_t02_st01_fah_resource_controls"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique uad_e05_wp13_t02_st01_* sys.modules key pre-exec."""
    assert mod_name.startswith("uad_e05_wp13_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_RC_MOD = _load_st01_module(ST01_MOD_KEY, PARENT_MODULE_PATH)

ALLOW: str = _RC_MOD.ALLOW
CONTRACT_VERSION_STR: str = _RC_MOD.CONTRACT_VERSION_STR
DENY: str = _RC_MOD.DENY
KINDS: tuple[str, ...] = _RC_MOD.KINDS
PLATFORM_LIMITS: dict[str, int] = _RC_MOD.PLATFORM_LIMITS
REFUSE_COMMAND: str = _RC_MOD.REFUSE_COMMAND
WORKLOAD_COMMAND_KEYS: frozenset[str] = _RC_MOD.WORKLOAD_COMMAND_KEYS
OwnerCeiling = _RC_MOD.OwnerCeiling
PolicyDecision = _RC_MOD.PolicyDecision
ResourcePolicyError = _RC_MOD.ResourcePolicyError
ResourceRequest = _RC_MOD.ResourceRequest
evaluate_policy = _RC_MOD.evaluate_policy
unresolved_approval_gates = _RC_MOD.unresolved_approval_gates

POSITIVE_CASE_IDS = ("RC-T02-001-ALLOW-WITHIN-CEILINGS",)

BOUNDARY_CASE_IDS = (
    "RC-T02-002-BOUNDARY-EXACT-LIMITS-AND-ZERO-CLAIMS",
    "RC-T02-004-BOUNDARY-EXPIRED-AND-MISSING-EXPIRY-CONSENT",
    "RC-T02-010-BOUNDARY-EMERGENCY-STOP-AND-PRECEDENCE",
)

NEGATIVE_CASE_IDS = (
    "RC-T02-003-NEGATIVE-MISSING-CEILING",
    "RC-T02-005-NEGATIVE-NON-ACTIVE-CONSENT-STATES",
    "RC-T02-006-NEGATIVE-CEILING-EXCEEDED",
    "RC-T02-007-NEGATIVE-CEILING-ABOVE-PLATFORM-LIMIT",
    "RC-T02-008-NEGATIVE-UNRESOLVED-APPROVAL-GATES",
    "RC-T02-009-NEGATIVE-WORKLOAD-COMMANDS-REFUSED",
    "RC-T02-011-NEGATIVE-MALFORMED-INPUTS-FAIL-CLOSED",
)

ALL_CASE_IDS = (
    "RC-T02-001-ALLOW-WITHIN-CEILINGS",
    "RC-T02-002-BOUNDARY-EXACT-LIMITS-AND-ZERO-CLAIMS",
    "RC-T02-003-NEGATIVE-MISSING-CEILING",
    "RC-T02-004-BOUNDARY-EXPIRED-AND-MISSING-EXPIRY-CONSENT",
    "RC-T02-005-NEGATIVE-NON-ACTIVE-CONSENT-STATES",
    "RC-T02-006-NEGATIVE-CEILING-EXCEEDED",
    "RC-T02-007-NEGATIVE-CEILING-ABOVE-PLATFORM-LIMIT",
    "RC-T02-008-NEGATIVE-UNRESOLVED-APPROVAL-GATES",
    "RC-T02-009-NEGATIVE-WORKLOAD-COMMANDS-REFUSED",
    "RC-T02-010-BOUNDARY-EMERGENCY-STOP-AND-PRECEDENCE",
    "RC-T02-011-NEGATIVE-MALFORMED-INPUTS-FAIL-CLOSED",
)

T01_NEGATIVE_CASE_IDS = (
    "rc-02-missing-ceiling",
    "rc-03-expired-consent",
    "rc-04-non-active-consent",
    "rc-05-ceiling-exceeded",
    "rc-06-unresolved-approval",
    "rc-07-workload-command-refused",
    "rc-08-emergency-stop",
    "rc-09-ceiling-above-platform",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_bastet_client_or_compute_execution",
        "live_device_or_user_telemetry",
        "workload_command_submission",
        "missing_owner_ceiling",
        "expired_or_non_active_consent",
        "unapproved_owner_gate",
        "ceiling_above_platform_enforceability_limit",
        "compute_participation_without_separate_opt_in",
        "malformed_policy_inputs",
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
        "passkey",
        "account_token",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
        "hostname",
        "user_email",
        "machine_id",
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


def _build_ceilings(raw_ceilings: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        kind: OwnerCeiling(kind=kind, limit=entry["limit"], approved=entry["approved"])
        for kind, entry in raw_ceilings.items()
    }


def _decision_summary(decision: PolicyDecision) -> dict[str, Any]:
    return {
        "decision": decision.decision,
        "reason": decision.reason,
        "unresolved_approvals": list(decision.unresolved_approvals),
        "command_accepted": decision.command_accepted,
    }


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _assert_separate_non_live_records(case: dict[str, Any]) -> None:
    """Assert input_preconditions, expected_outcome, failure_state, and observed_outcome are distinct and non-live."""
    cid = case["case_id"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert pre is not exp, cid
    assert exp is not obs, cid
    assert failure is not obs, cid
    assert pre is not failure, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid

    assert exp["command_accepted"] is False, cid
    assert exp["compute_enabled"] is False, cid
    assert "live_pass" not in exp, cid
    assert "not_a_live_pass" not in exp, cid
    assert "offline_verification" not in exp, cid

    assert failure["not_a_live_pass"] is True, cid
    assert failure["compute_started"] is False, cid
    assert failure["workload_command_executed"] is False, cid
    assert failure["mutation_applied"] is False, cid

    assert obs["live_pass"] is False, cid
    assert obs["not_a_live_pass"] is True, cid
    assert obs["offline_verification"] is True, cid
    assert obs["compute_enabled"] is False, cid
    assert obs["command_accepted"] is False, cid
    assert obs["input_mutated"] is False, cid
    assert obs["telemetry_present"] is False, cid
    assert obs["credentials_present"] is False, cid


def _evaluate_isolated(
    *,
    ceilings: dict[str, Any],
    consent: Any,
    request: Any,
    now: Any,
) -> PolicyDecision:
    """Evaluate policy while verifying none of the caller inputs are mutated."""
    consent_before = copy.deepcopy(consent)
    request_before = copy.deepcopy(request)
    ceilings_before = copy.deepcopy(ceilings)
    decision = evaluate_policy(
        ceilings=ceilings,
        consent=consent,
        request=request,
        now=now,
    )
    assert consent == consent_before
    assert request == request_before
    assert ceilings == ceilings_before
    assert isinstance(decision, PolicyDecision)
    assert decision.command_accepted is False
    return decision


# ------------------------------------------------------------------ isolation & hygiene


def test_st01_module_isolation_and_repo_hygiene() -> None:
    assert ST01_MOD_KEY.startswith("uad_e05_wp13_t02_st01_")
    assert sys.modules.get(ST01_MOD_KEY) is _RC_MOD
    assert Path(_RC_MOD.__file__).resolve() == PARENT_MODULE_PATH.resolve()

    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_TEST_PATH,
        WORK_ITEM_PATH,
        PARENT_MODULE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "collectors",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    assert not (ROOT / "db").exists()


def test_st01_fixture_metadata_preconditions_and_three_collections() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, pattern.pattern

    fixture = json.loads(raw_text)
    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    )

    assert fixture["fixture_id"] == "uad.e05.resource-controls.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP13-T02"
    assert fixture["issue"] == 431
    assert fixture["subtask"] == {"id": "UAD-E05-WP13-T02-ST01", "issue": 458}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["bastet_websocket_connection"] == "disabled"
    assert pre["compute_enabled"] is False
    assert pre["workload_commands_accepted"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["mock_only_policy_evaluation"] is True

    assert fixture["platform_limits"] == PLATFORM_LIMITS
    assert set(fixture["workload_command_keys"]) == WORKLOAD_COMMAND_KEYS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["mock_only_no_compute_execution"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    lineage = fixture["unit_record_lineage_template"]
    assert lineage["collection"] == "user_data"
    assert lineage["catalog_id"] is None
    assert lineage["match_confidence"] is None
    assert lineage["verification_status"] == "unverified"
    assert lineage["raw_lineage"]["source_id"] == lineage["source_id"]
    assert lineage["raw_lineage"]["source_record_id"] == lineage["source_record_id"]
    assert lineage["raw_lineage"]["lineage_preserved"] is True


def test_st01_unsupported_platforms_permissions_and_acceptance_evidence() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert EXPECTED_UNSUPPORTED_KEYS <= set(unsupported.keys())
    for key in EXPECTED_UNSUPPORTED_KEYS:
        assert isinstance(unsupported[key], str) and unsupported[key].strip(), key

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E05-WP13-T02"
    assert evidence["issue"] == 431
    assert evidence["subtask"] == {"id": "UAD-E05-WP13-T02-ST01", "issue": 458}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["compute_enabled"] is False
    assert evidence["workload_commands_accepted"] == 0
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True


def test_st01_case_inventory_completeness_and_separate_outcomes() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    by_id = _cases_by_id(cases)
    assert tuple(c["case_id"] for c in cases) == ALL_CASE_IDS

    assert {c["case_id"] for c in cases if c["classification"] == "positive"} == set(
        POSITIVE_CASE_IDS
    )
    assert {c["case_id"] for c in cases if c["classification"] == "boundary"} == set(
        BOUNDARY_CASE_IDS
    )
    assert {c["case_id"] for c in cases if c["classification"] == "negative"} == set(
        NEGATIVE_CASE_IDS
    )

    for case in cases:
        _assert_separate_non_live_records(case)
        if case["classification"] == "negative":
            assert case["failure_state"]["rejected"] is True, case["case_id"]
        elif case["case_id"] in (
            "RC-T02-004-BOUNDARY-EXPIRED-AND-MISSING-EXPIRY-CONSENT",
            "RC-T02-010-BOUNDARY-EMERGENCY-STOP-AND-PRECEDENCE",
        ):
            assert case["failure_state"]["rejected"] is True, case["case_id"]
        else:
            assert case["failure_state"]["rejected"] is False, case["case_id"]


# ------------------------------------------------------------------ boundary replay


def test_st01_replay_boundary_exact_limits_and_zero_claims() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["cases"])[
        "RC-T02-002-BOUNDARY-EXACT-LIMITS-AND-ZERO-CLAIMS"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]["decisions_by_variant"]
    assert exp["all_variants_allow"] is True

    for variant in pre["variants"]:
        vid = variant["variant_id"]
        ceilings = _build_ceilings(variant["ceilings"])
        decision = _evaluate_isolated(
            ceilings=ceilings,
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )
        dc_decision = _evaluate_isolated(
            ceilings=ceilings,
            consent=copy.deepcopy(variant["consent"]),
            request=ResourceRequest(**variant["request"]),
            now=pre["now"],
        )
        assert decision == dc_decision, vid

        # Assert expected_outcome independently.
        assert decision.decision == exp["decision"] == ALLOW, vid
        assert decision.reason is exp["reason"] is None, vid
        assert list(decision.unresolved_approvals) == exp["unresolved_approvals"] == [], vid
        assert decision.command_accepted is exp["command_accepted"] is False, vid

        # Assert observed_outcome independently.
        assert _decision_summary(decision) == obs[vid], vid


def test_st01_replay_boundary_expired_and_missing_expiry_consent() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["cases"])[
        "RC-T02-004-BOUNDARY-EXPIRED-AND-MISSING-EXPIRY-CONSENT"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]["decisions_by_variant"]

    assert failure["rejected"] is True
    assert failure["disposition"] == "denied_expired_or_missing_expiry_consent"

    for variant in pre["variants"]:
        vid = variant["variant_id"]
        decision = _evaluate_isolated(
            ceilings=_build_ceilings(variant["ceilings"]),
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )
        assert decision.decision == exp["decision"] == DENY, vid
        assert decision.reason == exp["reasons_by_variant"][vid], vid
        assert decision.command_accepted is exp["command_accepted"] is False, vid
        assert _decision_summary(decision) == obs[vid], vid


def test_st01_replay_boundary_emergency_stop_and_precedence() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["cases"])[
        "RC-T02-010-BOUNDARY-EMERGENCY-STOP-AND-PRECEDENCE"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]["decisions_by_variant"]

    assert failure["rejected"] is True
    assert failure["disposition"] == "denied_emergency_stop_intent_recorded_only"

    for variant in pre["variants"]:
        vid = variant["variant_id"]
        ceilings = _build_ceilings(variant["ceilings"])
        decision = _evaluate_isolated(
            ceilings=ceilings,
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )
        dc_decision = _evaluate_isolated(
            ceilings=ceilings,
            consent=copy.deepcopy(variant["consent"]),
            request=ResourceRequest(**variant["request"]),
            now=pre["now"],
        )
        assert decision == dc_decision, vid

        assert decision.decision == exp["decision"] == DENY, vid
        assert decision.reason == exp["reason"] == "emergency_stop_requested", vid
        assert list(decision.unresolved_approvals) == exp["unresolved_by_variant"][vid], vid
        assert tuple(exp["unresolved_by_variant"][vid]) == unresolved_approval_gates(ceilings), vid
        assert _decision_summary(decision) == obs[vid], vid


# ------------------------------------------------------------------ negative replay


@pytest.mark.parametrize(
    "case_id",
    (
        "RC-T02-003-NEGATIVE-MISSING-CEILING",
        "RC-T02-005-NEGATIVE-NON-ACTIVE-CONSENT-STATES",
        "RC-T02-006-NEGATIVE-CEILING-EXCEEDED",
        "RC-T02-007-NEGATIVE-CEILING-ABOVE-PLATFORM-LIMIT",
        "RC-T02-008-NEGATIVE-UNRESOLVED-APPROVAL-GATES",
    ),
)
def test_st01_replay_negative_policy_deny_cases(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["cases"])[case_id]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]["decisions_by_variant"]

    assert failure["rejected"] is True, case_id

    for variant in pre["variants"]:
        vid = variant["variant_id"]
        ceilings = _build_ceilings(variant["ceilings"])
        decision = _evaluate_isolated(
            ceilings=ceilings,
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )

        # Assert expected_outcome independently.
        assert decision.decision == exp["decision"] == DENY, (case_id, vid)
        assert decision.reason == exp["reasons_by_variant"][vid], (case_id, vid)
        assert decision.command_accepted is exp["command_accepted"] is False, (case_id, vid)
        if "unresolved_by_variant" in exp:
            expected_unresolved = exp["unresolved_by_variant"][vid]
            assert list(decision.unresolved_approvals) == expected_unresolved, (case_id, vid)
            assert tuple(expected_unresolved) == unresolved_approval_gates(ceilings), (
                case_id,
                vid,
            )

        # Assert observed_outcome independently.
        assert _decision_summary(decision) == obs[vid], (case_id, vid)


def test_st01_replay_negative_workload_commands_refused_zero_accepted() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["cases"])[
        "RC-T02-009-NEGATIVE-WORKLOAD-COMMANDS-REFUSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert failure["rejected"] is True
    assert failure["disposition"] == "refused_workload_command"
    assert exp["zero_commands_accepted"] is True
    assert obs["all_variants_refused"] is True

    variants = pre["variants"]
    assert len(variants) == obs["variant_count"] == 9

    seen_command_keys: set[str] = set()
    for variant in variants:
        vid = variant["variant_id"]
        seen_command_keys.update(set(variant["request"].keys()) & WORKLOAD_COMMAND_KEYS)
        decision = _evaluate_isolated(
            ceilings=_build_ceilings(variant["ceilings"]),
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )

        # Assert expected_outcome independently.
        assert decision.decision == exp["decision"] == REFUSE_COMMAND, vid
        assert decision.reason == exp["reason"], vid
        assert list(decision.unresolved_approvals) == exp["unresolved_approvals"] == [], vid
        assert decision.command_accepted is exp["command_accepted"] is False, vid

        # Assert observed_outcome independently.
        assert decision.decision == obs["decision"], vid
        assert decision.reason == obs["reason"], vid
        assert decision.command_accepted is obs["command_accepted"] is False, vid

    assert seen_command_keys == WORKLOAD_COMMAND_KEYS


def test_st01_replay_negative_malformed_inputs_fail_closed() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["cases"])[
        "RC-T02-011-NEGATIVE-MALFORMED-INPUTS-FAIL-CLOSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    failure = case["failure_state"]
    obs = case["observed_outcome"]

    assert failure["rejected"] is True
    assert failure["error_type"] == "ResourcePolicyError"
    assert exp["all_variants_raise"] is True
    assert obs["all_variants_raised"] is True
    assert exp["error_type"] == obs["error_type"] == "ResourcePolicyError"

    variants = pre["variants"]
    assert len(variants) == obs["variant_count"] == 10

    for variant in variants:
        vid = variant["variant_id"]
        consent_before = copy.deepcopy(variant["consent"])
        request_before = copy.deepcopy(variant["request"])
        ceilings = _build_ceilings(variant["ceilings"])

        with pytest.raises(ResourcePolicyError) as exc_info:
            evaluate_policy(
                ceilings=ceilings,
                consent=variant["consent"],
                request=variant["request"],
                now=variant["now"],
            )
        assert variant["expected_error_substring"] in str(exc_info.value), vid
        assert variant["consent"] == consent_before, vid
        assert variant["request"] == request_before, vid


# ------------------------------------------------------------------ controls & T01 parity


def test_st01_positive_control_and_legacy_t01_negative_cases_replay() -> None:
    fixture = _load_fixture()
    pos = _cases_by_id(fixture["cases"])[POSITIVE_CASE_IDS[0]]
    assert pos["classification"] == "positive"
    _assert_separate_non_live_records(pos)

    pre = pos["input_preconditions"]
    exp = pos["expected_outcome"]
    obs = pos["observed_outcome"]
    decision = _evaluate_isolated(
        ceilings=_build_ceilings(pre["ceilings"]),
        consent=copy.deepcopy(pre["consent"]),
        request=copy.deepcopy(pre["request"]),
        now=pre["now"],
    )
    assert _decision_summary(decision) == {
        "decision": exp["decision"],
        "reason": exp["reason"],
        "unresolved_approvals": exp["unresolved_approvals"],
        "command_accepted": exp["command_accepted"],
    }
    assert _decision_summary(decision) == {
        "decision": obs["decision"],
        "reason": obs["reason"],
        "unresolved_approvals": obs["unresolved_approvals"],
        "command_accepted": obs["command_accepted"],
    }

    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    t01_by_id = _cases_by_id(t01_fixture["cases"])
    t01_now = t01_fixture["now"]
    for cid in T01_NEGATIVE_CASE_IDS:
        t01_case = t01_by_id[cid]
        t01_decision = _evaluate_isolated(
            ceilings=_build_ceilings(t01_case["ceilings"]),
            consent=copy.deepcopy(t01_case["consent"]),
            request=copy.deepcopy(t01_case["request"]),
            now=t01_now,
        )
        t01_expected = t01_case["expected"]
        assert t01_decision.decision == t01_expected["decision"], cid
        assert t01_decision.command_accepted is False, cid
        if "reason" in t01_expected:
            assert t01_decision.reason == t01_expected["reason"], cid
        if "unresolved_approvals" in t01_expected:
            assert list(t01_decision.unresolved_approvals) == t01_expected[
                "unresolved_approvals"
            ], cid


def test_st01_fail_closed_precedence_and_boundary_invariants() -> None:
    fixture = _load_fixture()
    allow_pre = _cases_by_id(fixture["cases"])[POSITIVE_CASE_IDS[0]]["input_preconditions"]
    base_ceilings = _build_ceilings(allow_pre["ceilings"])
    base_consent = copy.deepcopy(allow_pre["consent"])
    base_request = copy.deepcopy(allow_pre["request"])
    now = allow_pre["now"]

    # 1. Workload command beats emergency_stop, expired consent, and missing ceilings.
    cmd_res = _evaluate_isolated(
        ceilings={},
        consent={"state": "revoked", "expires_at": "2020-01-01T00:00:00Z"},
        request={"cmd": "start", "emergency_stop": True, "cpu_threads": 1},
        now=now,
    )
    assert cmd_res.decision == REFUSE_COMMAND
    assert cmd_res.command_accepted is False

    # 2. Emergency stop beats non-active/expired consent and missing ceilings.
    stop_res = _evaluate_isolated(
        ceilings={},
        consent={"state": "off"},
        request={"emergency_stop": True, "cpu_threads": 1},
        now=now,
    )
    assert stop_res.decision == DENY
    assert stop_res.reason == "emergency_stop_requested"

    # 3. Missing ceiling check catches every single omitted resource kind.
    for kind in KINDS:
        trimmed = {k: v for k, v in base_ceilings.items() if k != kind}
        res = _evaluate_isolated(
            ceilings=trimmed,
            consent=base_consent,
            request=base_request,
            now=now,
        )
        assert res.decision == DENY
        assert res.reason == f"missing_ceiling:{kind}"

    # 4. Off-by-one boundary above platform limit fails even when claim is 0.
    for kind, p_limit in PLATFORM_LIMITS.items():
        over_ceilings = dict(base_ceilings)
        over_ceilings[kind] = OwnerCeiling(kind=kind, limit=p_limit + 1, approved=True)
        res = _evaluate_isolated(
            ceilings=over_ceilings,
            consent=base_consent,
            request={kind: 0},
            now=now,
        )
        assert res.decision == DENY
        assert res.reason == f"ceiling_above_platform_limit:{kind}"

    # 5. Exact consent expiry boundary (now == expires_at) fails closed.
    exp_res = _evaluate_isolated(
        ceilings=base_ceilings,
        consent={"state": "active", "expires_at": now},
        request=base_request,
        now=now,
    )
    assert exp_res.decision == DENY
    assert exp_res.reason == "consent_expired"


def test_st01_modules_and_suite_have_no_network_imports() -> None:
    for path in (PARENT_MODULE_PATH, Path(__file__)):
        source = path.read_text(encoding="utf-8")
        for line in source.splitlines():
            stripped = line.strip()
            if stripped.startswith(("import ", "from ")):
                for forbidden in (
                    "socket",
                    "subprocess",
                    "urllib",
                    "requests",
                    "http",
                    "httpx",
                    "ctypes",
                ):
                    assert forbidden not in stripped, (path.name, stripped)
