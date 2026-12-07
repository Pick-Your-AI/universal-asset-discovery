"""Offline contract tests for UAD-E05-WP13-T02 (#431) and UAD-E05-WP13-T02-ST01 (#458).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/resource-controls.json`` against the Folding@home
resource-limitations policy contract
(``collectors/foldingathome/resource-limitations/fah_resource_controls.py``,
``tests/fixtures/planning/e05/fah-resource-controls.json``,
``docs/planning/e05/resource-controls.md``, and
``docs/architecture/three-collections.md``):
- Preserves zero unintended ``__init__.py`` files and validates all deliverable
  and prompt references
- Enforces synthetic-only hygiene, zero credentials/secrets/device telemetry,
  explicit ``live_pass=False`` / ``not_a_live_pass=True``, and PostgreSQL
  three-collections separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``) with source payload lineage, explicit unverified fields,
  and separate compute opt-in
- Replays all 11 positive, boundary, and negative acceptance cases
  (``RC-T02-001`` through ``RC-T02-011``) offline through ``evaluate_policy``:
  * valid approved ceilings within platform limits + active consent -> ``allow``
  * exact platform-limit ceilings, zero claims, and empty claims boundaries
  * missing ceilings (including empty ceilings map) -> ``missing_ceiling:<kind>``
  * expired consent (``expires_at < now`` and ``expires_at == now``) and missing
    expiry -> ``consent_expired`` / ``consent_missing_expiry``
  * non-active consent states (``off``, ``pending``, ``revoked``, ``expired``,
    missing state) -> ``consent_not_active:<state>``
  * ceiling exceeded (including off-by-one and over-zero) -> ``ceiling_exceeded:<kind>``
  * ceiling above published platform enforceability limit -> ``ceiling_above_platform_limit:<kind>``
  * unresolved approval gates (claimed and unclaimed) -> ``approval_unresolved``
  * all 8 ``WORKLOAD_COMMAND_KEYS`` refused outright with ``refuse_command`` and
    ``command_accepted=False`` (winning over valid consent, expired consent, and
    emergency stop)
  * ``emergency_stop`` intent recorded as ``deny`` (``emergency_stop_requested``)
  * malformed ceilings, claims, timestamps, consent, and request objects fail
    closed with ``ResourcePolicyError``
- Verifies parent T01 fixture cases (``fah-resource-controls.json``) still pass
  and exercises negative controls proving weakened guards are caught.

Standard library only (Python >= 3.12) + pytest; 100% offline, synthetic data.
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
PARENT_MODULE_PATH = (
    ROOT / "collectors" / "foldingathome" / "resource-limitations" / "fah_resource_controls.py"
)
PARENT_TEST_PATH = (
    ROOT / "collectors" / "foldingathome" / "resource-limitations" / "test_fah_resource_controls.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e05" / "resource-controls.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP13-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP13-T02-ST01.md"


def _load_parent_module() -> Any:
    """Load fah_resource_controls.py with sys.modules registered before exec_module."""
    mod_name = "uad_e05_wp13_t01_fah_resource_controls"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None, f"cannot load {PARENT_MODULE_PATH}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rc_mod = _load_parent_module()

EXPECTED_CASE_IDS = (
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

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})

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


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _build_ceilings(raw_ceilings: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        kind: rc_mod.OwnerCeiling(kind=kind, limit=entry["limit"], approved=entry["approved"])
        for kind, entry in raw_ceilings.items()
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


def _decision_summary(decision: Any) -> dict[str, Any]:
    return {
        "decision": decision.decision,
        "reason": decision.reason,
        "unresolved_approvals": list(decision.unresolved_approvals),
        "command_accepted": decision.command_accepted,
    }


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T02_PROMPT_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    matches = [
        p for p in ROOT.rglob("test_e05_wp13_t02_resource_controls.py") if ".git" not in p.parts
    ]
    assert len(matches) == 1


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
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
    assert fixture["contract_version"] == rc_mod.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP13-T02"
    assert fixture["issue"] == 431
    assert fixture["parent"] == {"id": "UAD-E05-WP13", "issue": 141}
    assert fixture["subtask"] == {"id": "UAD-E05-WP13-T02-ST01", "issue": 458}
    assert fixture["parent_contract"] == {
        "id": "UAD-E05-WP13-T01",
        "issue": 430,
        "module": "collectors/foldingathome/resource-limitations/fah_resource_controls.py",
        "doc": "docs/planning/e05/resource-controls.md",
        "fixture": "tests/fixtures/planning/e05/fah-resource-controls.json",
    }
    assert fixture["source"] == "foldingathome"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    assert fixture["platform_limits"] == rc_mod.PLATFORM_LIMITS
    assert set(fixture["workload_command_keys"]) == rc_mod.WORKLOAD_COMMAND_KEYS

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


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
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

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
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
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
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


# ------------------------------------------------------------------ ST01 structure


def test_all_cases_record_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    required_keys = {
        "case_id",
        "classification",
        "description",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        cid = case["case_id"]
        assert required_keys <= set(case.keys()), cid
        assert isinstance(case["description"], str) and case["description"].strip(), cid
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["expected_outcome"]["command_accepted"] is False, cid
        assert case["expected_outcome"]["compute_enabled"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["compute_started"] is False, cid
        assert case["failure_state"]["workload_command_executed"] is False, cid
        assert case["failure_state"]["mutation_applied"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["compute_enabled"] is False, cid
        assert case["observed_outcome"]["command_accepted"] is False, cid
        assert case["observed_outcome"]["telemetry_present"] is False, cid
        assert case["observed_outcome"]["credentials_present"] is False, cid
        assert case["observed_outcome"]["input_mutated"] is False, cid


# ------------------------------------------------------------------ replay cases


def test_rc_t02_001_allow_within_ceilings_dict_and_dataclass() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "RC-T02-001-ALLOW-WITHIN-CEILINGS")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    snapshot = copy.deepcopy(pre)
    decision_dict = rc_mod.evaluate_policy(
        ceilings=_build_ceilings(pre["ceilings"]),
        consent=copy.deepcopy(pre["consent"]),
        request=copy.deepcopy(pre["request"]),
        now=pre["now"],
    )
    decision_dc = rc_mod.evaluate_policy(
        ceilings=_build_ceilings(pre["ceilings"]),
        consent=copy.deepcopy(pre["consent"]),
        request=rc_mod.ResourceRequest(**pre["request"]),
        now=pre["now"],
    )
    assert pre == snapshot  # pure function never mutates input
    assert decision_dict == decision_dc
    assert _decision_summary(decision_dict) == {
        "decision": exp["decision"],
        "reason": exp["reason"],
        "unresolved_approvals": exp["unresolved_approvals"],
        "command_accepted": exp["command_accepted"],
    }
    assert obs["decision"] == decision_dict.decision
    assert obs["reason"] == decision_dict.reason
    assert obs["unresolved_approvals"] == list(decision_dict.unresolved_approvals)
    assert obs["command_accepted"] is False


def test_rc_t02_002_boundary_exact_limits_and_zero_claims() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "RC-T02-002-BOUNDARY-EXACT-LIMITS-AND-ZERO-CLAIMS")
    pre = case["input_preconditions"]
    obs = case["observed_outcome"]["decisions_by_variant"]

    for variant in pre["variants"]:
        vid = variant["variant_id"]
        before = copy.deepcopy(variant)
        decision = rc_mod.evaluate_policy(
            ceilings=_build_ceilings(variant["ceilings"]),
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )
        assert variant == before
        assert decision.decision == "allow", vid
        assert decision.reason is None, vid
        assert decision.unresolved_approvals == (), vid
        assert decision.command_accepted is False, vid
        assert _decision_summary(decision) == obs[vid], vid


@pytest.mark.parametrize(
    "case_id",
    (
        "RC-T02-003-NEGATIVE-MISSING-CEILING",
        "RC-T02-004-BOUNDARY-EXPIRED-AND-MISSING-EXPIRY-CONSENT",
        "RC-T02-005-NEGATIVE-NON-ACTIVE-CONSENT-STATES",
        "RC-T02-006-NEGATIVE-CEILING-EXCEEDED",
        "RC-T02-007-NEGATIVE-CEILING-ABOVE-PLATFORM-LIMIT",
        "RC-T02-008-NEGATIVE-UNRESOLVED-APPROVAL-GATES",
        "RC-T02-010-BOUNDARY-EMERGENCY-STOP-AND-PRECEDENCE",
    ),
)
def test_deny_variant_cases_replay_exact_decisions(case_id: str) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]["decisions_by_variant"]

    for variant in pre["variants"]:
        vid = variant["variant_id"]
        before = copy.deepcopy(variant)
        decision = rc_mod.evaluate_policy(
            ceilings=_build_ceilings(variant["ceilings"]),
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )
        assert variant == before
        assert decision.decision == exp["decision"] == "deny", (case_id, vid)
        assert decision.command_accepted is False, (case_id, vid)
        if "reasons_by_variant" in exp:
            assert decision.reason == exp["reasons_by_variant"][vid], (case_id, vid)
        else:
            assert decision.reason == exp["reason"], (case_id, vid)
        if "unresolved_by_variant" in exp:
            assert list(decision.unresolved_approvals) == exp["unresolved_by_variant"][vid], (
                case_id,
                vid,
            )
        assert _decision_summary(decision) == obs[vid], (case_id, vid)


def test_rc_t02_009_all_workload_command_keys_refused_with_highest_precedence() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "RC-T02-009-NEGATIVE-WORKLOAD-COMMANDS-REFUSED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    obs = case["observed_outcome"]

    seen_command_keys: set[str] = set()
    variants = pre["variants"]
    assert len(variants) == obs["variant_count"] == 9

    for variant in variants:
        vid = variant["variant_id"]
        seen_command_keys.update(set(variant["request"].keys()) & rc_mod.WORKLOAD_COMMAND_KEYS)
        before = copy.deepcopy(variant)
        decision = rc_mod.evaluate_policy(
            ceilings=_build_ceilings(variant["ceilings"]),
            consent=copy.deepcopy(variant["consent"]),
            request=copy.deepcopy(variant["request"]),
            now=pre["now"],
        )
        assert variant == before
        assert decision.decision == exp["decision"] == "refuse_command", vid
        assert decision.reason == exp["reason"], vid
        assert list(decision.unresolved_approvals) == exp["unresolved_approvals"], vid
        assert decision.command_accepted is False, vid

    # Every published workload command key must be explicitly exercised.
    assert seen_command_keys == rc_mod.WORKLOAD_COMMAND_KEYS


def test_rc_t02_011_malformed_inputs_fail_closed_with_resource_policy_error() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "RC-T02-011-NEGATIVE-MALFORMED-INPUTS-FAIL-CLOSED")
    pre = case["input_preconditions"]
    obs = case["observed_outcome"]

    variants = pre["variants"]
    assert len(variants) == obs["variant_count"] == 10

    for variant in variants:
        vid = variant["variant_id"]
        with pytest.raises(rc_mod.ResourcePolicyError) as exc_info:
            rc_mod.evaluate_policy(
                ceilings=_build_ceilings(variant["ceilings"]),
                consent=copy.deepcopy(variant["consent"]),
                request=copy.deepcopy(variant["request"]),
                now=variant["now"],
            )
        assert variant["expected_error_substring"] in str(exc_info.value), vid


# ------------------------------------------------------------------ parent T01 parity & negative controls


def test_parent_t01_fixture_and_doc_remain_consistent() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    t01_now = t01_fixture["now"]
    for case in t01_fixture["cases"]:
        decision = rc_mod.evaluate_policy(
            ceilings=_build_ceilings(case["ceilings"]),
            consent=copy.deepcopy(case["consent"]),
            request=copy.deepcopy(case["request"]),
            now=t01_now,
        )
        expected = case["expected"]
        assert decision.decision == expected["decision"], case["case_id"]
        assert decision.command_accepted is False, case["case_id"]
        if "reason" in expected:
            assert decision.reason == expected["reason"], case["case_id"]
        if "unresolved_approvals" in expected:
            assert list(decision.unresolved_approvals) == expected["unresolved_approvals"], case[
                "case_id"
            ]

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "cpu_threads",
        "gpu_slots",
        "memory_mb",
        "vram_mb",
        "time_hours_per_day",
        "energy_wh_per_day",
        "refuse_command",
        "consent_expired",
        "missing_ceiling",
        "emergency_stop_requested",
    ):
        assert token in doc_text, token

    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/resource-controls.json" in t02_prompt
    assert "tests/fixtures/planning/e05/resource-controls.json" in st01_prompt


def test_negative_controls_detect_tampered_ceilings_consent_and_commands() -> None:
    fixture = _load_fixture()
    allow_case = _case_by_id(fixture, "RC-T02-001-ALLOW-WITHIN-CEILINGS")["input_preconditions"]
    base_ceilings = _build_ceilings(allow_case["ceilings"])
    base_consent = copy.deepcopy(allow_case["consent"])
    base_request = copy.deepcopy(allow_case["request"])
    now = allow_case["now"]

    # Sanity: baseline allows.
    assert (
        rc_mod.evaluate_policy(
            ceilings=base_ceilings, consent=base_consent, request=base_request, now=now
        ).decision
        == "allow"
    )

    # Removing any single ceiling must immediately fail closed with missing_ceiling:<kind>.
    for kind in rc_mod.KINDS:
        trimmed = {k: v for k, v in base_ceilings.items() if k != kind}
        res = rc_mod.evaluate_policy(
            ceilings=trimmed, consent=base_consent, request=base_request, now=now
        )
        assert res.decision == "deny"
        assert res.reason == f"missing_ceiling:{kind}"
        assert res.command_accepted is False

    # Expiring consent at `now` must fail closed.
    expired_res = rc_mod.evaluate_policy(
        ceilings=base_ceilings,
        consent={"state": "active", "expires_at": now},
        request=base_request,
        now=now,
    )
    assert expired_res.decision == "deny"
    assert expired_res.reason == "consent_expired"

    # Injecting any workload command key into an otherwise valid request must refuse.
    for cmd_key in sorted(rc_mod.WORKLOAD_COMMAND_KEYS):
        injected = dict(base_request)
        injected[cmd_key] = "synthetic-command"
        cmd_res = rc_mod.evaluate_policy(
            ceilings=base_ceilings, consent=base_consent, request=injected, now=now
        )
        assert cmd_res.decision == "refuse_command"
        assert cmd_res.command_accepted is False


def test_no_network_imports_in_this_suite() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for forbidden in ("socket", "urllib", "requests", "http.client", "httpx"):
                assert forbidden not in stripped, stripped
