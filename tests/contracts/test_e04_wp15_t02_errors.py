"""Offline contract tests for UAD-E04-WP15-T02 (#377) and UAD-E04-WP15-T02-ST01 (#402).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/errors.json`` against the BOINC error-handling
contract (``collectors/boinc/error-handling/boinc_errors.py``,
``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``,
``docs/planning/e04/errors.md``, and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, retry policy, redaction sentinels,
  taxonomy rows, forbidden daemon actions, and ``failure_cases`` unchanged
- Verifies T02/ST01 preconditions, architectural constraints (PostgreSQL
  three-collections separation with ``user_data`` target and separate compute
  opt-in), and ``unsupported_platforms_or_permissions`` (all
  ``not_a_live_pass=True``)
- Replays all 10 positive, boundary, and negative acceptance cases
  (``ERR-001`` through ``ERR-010``) offline:
  * injects all five primary error classes (``client_absent``,
    ``auth_rejected``, ``unsupported_opcode``, ``parse_failure``,
    ``transport_timeout``) plus extended taxonomy rows
  * proves permanent failures and unknown dispositions fail closed and are
    never retried (``max_attempts=1``, ``retry_allowed=False``)
  * proves transient failures obey bounded exponential backoff and only
    reissue allowlisted read RPCs (never mutating RPCs or daemon actions)
  * proves ``build_error_envelope`` redacts raw XML and credential markers to
    ``[REDACTED]`` while preserving provenance, and ``envelope_contains_raw_material``
    catches unredacted leaks
- Enforces zero credentials, secrets, or real device/user telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "errors.json"
ERRORS_MOD_PATH = ROOT / "collectors" / "boinc" / "error-handling" / "boinc_errors.py"
ERRORS_TEST_PATH = ROOT / "collectors" / "boinc" / "error-handling" / "test_boinc_errors.py"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "errors.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_rpc_mod = _load_module("uad_e04_wp15_t02_boinc_rpc_client", RPC_CLIENT_PATH)
_err_mod = _load_module("uad_e04_wp15_t02_boinc_errors", ERRORS_MOD_PATH)

ALLOWED_RPC_OPS: frozenset[str] = _rpc_mod.ALLOWED_RPC_OPS
MUTATING_RPCS: frozenset[str] = _rpc_mod.MUTATING_RPCS
RpcClientError = _rpc_mod.RpcClientError

DEFAULT_RETRY_POLICY: dict[str, Any] = _err_mod.DEFAULT_RETRY_POLICY
FORBIDDEN_DAEMON_ACTIONS: frozenset[str] = _err_mod.FORBIDDEN_DAEMON_ACTIONS
REDACTION_SENTINEL: str = _err_mod.REDACTION_SENTINEL
TAXONOMY: dict[str, tuple[str, bool]] = _err_mod.TAXONOMY
ErrorClassification = _err_mod.ErrorClassification
ErrorEnvelope = _err_mod.ErrorEnvelope
build_error_envelope = _err_mod.build_error_envelope
classify_error = _err_mod.classify_error
compute_backoff = _err_mod.compute_backoff
envelope_contains_raw_material = _err_mod.envelope_contains_raw_material
retry_allowed = _err_mod.retry_allowed

EXPECTED_CASE_IDS = (
    "ERR-001-POSITIVE-TRANSIENT-BOUNDED-RETRY-RECOVERY",
    "ERR-002-POSITIVE-FIVE-ERROR-CLASSES-NORMALIZATION",
    "ERR-003-POSITIVE-ERROR-ENVELOPE-REDACTION-AND-PROVENANCE",
    "ERR-004-BOUNDARY-EXPONENTIAL-BACKOFF-AND-ATTEMPT-CAP",
    "ERR-005-BOUNDARY-NULL-PAYLOAD-AND-ALLOWLISTED-READ-OPS",
    "ERR-006-NEGATIVE-PERMANENT-FAILURES-NEVER-RETRIED",
    "ERR-007-NEGATIVE-UNKNOWN-DISPOSITION-FAIL-CLOSED",
    "ERR-008-NEGATIVE-MUTATING-RPCS-AND-DAEMON-ACTIONS-REFUSED",
    "ERR-009-NEGATIVE-UNREDACTED-ENVELOPE-MARKER-DETECTION",
    "ERR-010-NEGATIVE-UNSUPPORTED-PLATFORM-AND-COMPUTE-OPT-IN",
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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "gui_rpc_auth",
        "nonce_hash",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_walk_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


# ------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert ERRORS_MOD_PATH.is_file()
    assert ERRORS_TEST_PATH.is_file()
    assert RPC_CLIENT_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_t01_keys_and_contract_pins_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["issue_refs"] == ["UAD-E04-WP15-T01"]
    assert fixture["source"] == "boinc"
    assert fixture["repository"] == "https://github.com/BOINC/boinc"
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["retry_policy"] == DEFAULT_RETRY_POLICY
    assert REDACTION_SENTINEL in fixture["redaction_sentinels"]
    assert set(fixture["forbidden_daemon_actions"]) == FORBIDDEN_DAEMON_ACTIONS

    fixture_taxonomy = {
        entry["disposition"]: (entry["category"], entry["retryable"])
        for entry in fixture["taxonomy"]
    }
    assert fixture_taxonomy == TAXONOMY
    assert len(fixture["failure_cases"]) == 8

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for disposition in TAXONOMY:
        assert disposition in doc_text, disposition
    assert "No action on daemon state" in doc_text
    assert REDACTION_SENTINEL in doc_text


def test_t02_metadata_preconditions_and_three_collections() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.errors.v1"
    assert fixture["work_item"] == "UAD-E04-WP15-T02"
    assert fixture["issue"] == 377
    assert fixture["parent"] == {"id": "UAD-E04-WP15", "issue": 127, "spec_issue": 376}
    assert fixture["subtask"] == {"id": "UAD-E04-WP15-T02-ST01", "issue": 402}
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["boinc_daemon_execution"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["no_action_on_daemon_state"] is True
    assert set(pre["forbidden_daemon_actions"]) == FORBIDDEN_DAEMON_ACTIONS
    assert pre["credentials_and_raw_xml_redacted"] is True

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

    three_col_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert len(unsupported) >= 6
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"

    keys = _walk_keys(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"forbidden keys found: {sorted(overlap)}"

    rendered = json.dumps(fixture)
    for marker in ("password", "nonce", "gui_rpc_auth", "BEGIN PRIVATE KEY"):
        assert marker not in rendered, marker


def test_acceptance_cases_structure_and_st01_separation() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert section in case, f"{case['case_id']} missing {section}"
        assert case["preconditions"]["synthetic_only"] is True
        assert case["preconditions"]["live_operations"] is False
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False


# --------------------------------------------------------- positive cases


def test_err_001_transient_bounded_retry_recovery() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-001-POSITIVE-TRANSIENT-BOUNDED-RETRY-RECOVERY"]
    policy = fixture["retry_policy"]
    op_name = case["input"]["op_name"]

    categories: list[str] = []
    for disposition in case["input"]["dispositions"]:
        classification = classify_error(
            RpcClientError(disposition, case["input"]["audit_reason"]),
            policy=policy,
        )
        assert isinstance(classification, ErrorClassification)
        assert classification.retryable is case["expected_outcome"]["retryable"]
        assert classification.max_attempts == case["expected_outcome"]["max_attempts"]
        categories.append(classification.category)

        for attempt in case["expected_outcome"]["allowed_attempt_indices"]:
            assert retry_allowed(classification, attempt=attempt, op_name=op_name) is True
        disallowed = case["expected_outcome"]["disallowed_attempt_index"]
        assert retry_allowed(classification, attempt=disallowed, op_name=op_name) is False

    assert categories == case["expected_outcome"]["expected_categories"]

    # Simulate bounded transient failure recovery loop: 2 failures then success on 3rd attempt.
    timeout_cls = classify_error(
        RpcClientError("timeout", case["input"]["audit_reason"]),
        policy=policy,
    )
    reissued_ops: list[str] = []
    for attempt in range(case["input"]["max_attempts"]):
        assert retry_allowed(timeout_cls, attempt=attempt, op_name=op_name)
        reissued_ops.append(op_name)
        if attempt == case["input"]["simulated_failures_before_success"]:
            break

    assert reissued_ops == case["expected_outcome"]["reissued_ops"]
    assert reissued_ops == case["observed_outcome"]["reissued_ops"]
    assert not any(op in MUTATING_RPCS for op in reissued_ops)
    assert not any(op in FORBIDDEN_DAEMON_ACTIONS for op in reissued_ops)


def test_err_002_five_error_classes_and_taxonomy_normalization() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-002-POSITIVE-FIVE-ERROR-CLASSES-NORMALIZATION"]
    expected_rows = case["expected_outcome"]["expected_rows"]

    seen_categories: set[str] = set()
    for injected in case["input"]["injected_errors"]:
        disp = injected["disposition"]
        reason = injected["audit_reason"]
        err = RpcClientError(disp, reason)

        c1 = classify_error(err)
        c2 = classify_error(err)
        assert c1 == c2, f"classification not deterministic for {disp}"

        env = build_error_envelope(
            source_id="boinc-synthetic-01",
            source_record_id=f"src-{disp}",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            error=err,
            raw_payload=None,
        )
        exp = expected_rows[disp]
        assert c1.category == exp["category"]
        assert c1.retryable is exp["retryable"]
        assert c1.max_attempts == exp["max_attempts"]
        assert env.quality_state == exp["quality_state"]
        seen_categories.add(c1.category)

    for primary_class in case["expected_outcome"]["five_error_classes_covered"]:
        assert primary_class in seen_categories, primary_class
    assert len(expected_rows) == case["observed_outcome"]["taxonomy_count"] == len(TAXONOMY)


def test_err_003_error_envelope_redaction_and_provenance() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-003-POSITIVE-ERROR-ENVELOPE-REDACTION-AND-PROVENANCE"]
    assert case["input"]["target_collection"] == case["expected_outcome"]["target_collection"]

    observed_quality_states: list[str] = []
    for item in case["input"]["envelopes"]:
        err = RpcClientError(item["disposition"], item["audit_reason"])
        env = build_error_envelope(
            source_id=item["source_id"],
            source_record_id=item["source_record_id"],
            collector_version=item["collector_version"],
            observed_at=item["observed_at"],
            error=err,
            raw_payload=item["raw_payload"],
        )
        assert env.source_id == item["source_id"]
        assert env.source_record_id == item["source_record_id"]
        assert env.collector_version == item["collector_version"]
        assert env.observed_at == item["observed_at"]
        assert env.audit_reason == item["audit_reason"]
        assert env.disposition == item["disposition"]
        assert env.payload == case["expected_outcome"]["payload_sentinel"] == REDACTION_SENTINEL
        assert "boinc_gui_rpc_reply" not in env.payload
        assert "host_info" not in env.payload
        assert "md5" not in env.payload
        assert envelope_contains_raw_material(env) is False
        observed_quality_states.append(env.quality_state)

    assert observed_quality_states == case["expected_outcome"]["quality_states"]


# --------------------------------------------------------- boundary cases


def test_err_004_exponential_backoff_and_attempt_cap() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-004-BOUNDARY-EXPONENTIAL-BACKOFF-AND-ATTEMPT-CAP"]
    base_delay = case["input"]["base_delay_seconds"]
    max_delay = case["input"]["max_delay_seconds"]

    delays = [
        compute_backoff(attempt, base_delay_seconds=base_delay, max_delay_seconds=max_delay)
        for attempt in case["input"]["attempts"]
    ]
    assert delays == case["expected_outcome"]["expected_delays"]
    assert delays == sorted(delays)
    assert max(delays) <= max_delay

    for bad_attempt in case["input"]["invalid_attempts"]:
        with pytest.raises(ValueError):
            compute_backoff(bad_attempt, base_delay_seconds=base_delay, max_delay_seconds=max_delay)

    cls = classify_error(RpcClientError(case["input"]["transient_disposition"], "synthetic-backoff"))
    for attempt_str, expected_allow in case["expected_outcome"]["retry_allowed_by_attempt"].items():
        assert (
            retry_allowed(cls, attempt=int(attempt_str), op_name=case["input"]["op_name"])
            is expected_allow
        )


def test_err_005_null_payload_and_allowlisted_read_ops() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-005-BOUNDARY-NULL-PAYLOAD-AND-ALLOWLISTED-READ-OPS"]
    inp = case["input"]

    err = RpcClientError(inp["disposition"], inp["audit_reason"])
    env = build_error_envelope(
        source_id=inp["source_id"],
        source_record_id=inp["source_record_id"],
        collector_version=inp["collector_version"],
        observed_at=inp["observed_at"],
        error=err,
        raw_payload=inp["raw_payload"],
    )
    assert env.payload is None
    assert env.quality_state == case["expected_outcome"]["quality_state"]
    assert envelope_contains_raw_material(env) is False

    assert set(inp["allowlisted_ops"]) == ALLOWED_RPC_OPS
    cls = classify_error(err)
    for op in inp["allowlisted_ops"]:
        assert retry_allowed(cls, attempt=0, op_name=op) is True


# --------------------------------------------------------- negative cases


def test_err_006_permanent_failures_never_retried() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-006-NEGATIVE-PERMANENT-FAILURES-NEVER-RETRIED"]
    exp = case["expected_outcome"]

    permanent_from_taxonomy = {d for d, (_, retryable) in TAXONOMY.items() if not retryable}
    assert set(case["input"]["permanent_dispositions"]) == permanent_from_taxonomy

    for disposition in case["input"]["permanent_dispositions"]:
        err = RpcClientError(disposition, f"synthetic-permanent:{disposition}")
        cls = classify_error(err)
        assert cls.retryable is exp["retryable"] is False
        assert cls.max_attempts == exp["max_attempts"] == 1
        assert cls.base_delay_seconds == exp["base_delay_seconds"] == 0.0
        assert cls.max_delay_seconds == exp["max_delay_seconds"] == 0.0
        assert retry_allowed(cls, attempt=case["input"]["attempt"], op_name=case["input"]["op_name"]) is False

        env = build_error_envelope(
            source_id="boinc-synthetic-01",
            source_record_id=f"src-perm-{disposition}",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            error=err,
            raw_payload="<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>",
        )
        assert env.quality_state == exp["quality_state"] == "error"
        assert env.payload == REDACTION_SENTINEL
        assert not envelope_contains_raw_material(env)


def test_err_007_unknown_disposition_fails_closed() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-007-NEGATIVE-UNKNOWN-DISPOSITION-FAIL-CLOSED"]
    inp = case["input"]
    exp = case["expected_outcome"]

    err = RpcClientError(inp["disposition"], inp["audit_reason"])
    cls = classify_error(err)
    assert cls.category == exp["category"] == "unknown"
    assert cls.retryable is exp["retryable"] is False
    assert cls.max_attempts == exp["max_attempts"] == 1
    assert cls.base_delay_seconds == exp["base_delay_seconds"] == 0.0
    assert cls.max_delay_seconds == exp["max_delay_seconds"] == 0.0
    assert retry_allowed(cls, attempt=inp["attempt"], op_name=inp["op_name"]) is False

    env = build_error_envelope(
        source_id="boinc-synthetic-01",
        source_record_id="src-unknown-007",
        collector_version="1.0.0-synthetic",
        observed_at="2026-06-01T12:00:00Z",
        error=err,
    )
    assert env.quality_state == exp["quality_state"] == "error"


def test_err_008_mutating_rpcs_and_daemon_actions_refused() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-008-NEGATIVE-MUTATING-RPCS-AND-DAEMON-ACTIONS-REFUSED"]
    inp = case["input"]

    assert set(inp["forbidden_daemon_actions"]) == FORBIDDEN_DAEMON_ACTIONS
    assert set(inp["mutating_rpcs"]) == MUTATING_RPCS

    cls = classify_error(RpcClientError(inp["transient_disposition"], "synthetic-retry-refusal"))
    assert cls.retryable is True

    forbidden_ops = (
        list(inp["forbidden_daemon_actions"])
        + list(inp["mutating_rpcs"])
        + list(inp["unlisted_opcodes"])
    )
    for op in forbidden_ops:
        assert retry_allowed(cls, attempt=inp["attempt"], op_name=op) is False, op


def test_err_009_unredacted_envelope_marker_detection() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-009-NEGATIVE-UNREDACTED-ENVELOPE-MARKER-DETECTION"]

    for raw_marker in case["input"]["unredacted_markers"]:
        leaked_payload_env = ErrorEnvelope(
            source_id="boinc-synthetic-01",
            source_record_id="src-leak-009",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            disposition="malformed_frame",
            category="parse_failure",
            quality_state="error",
            payload=raw_marker,
            audit_reason="synthetic-leak-check",
        )
        assert envelope_contains_raw_material(leaked_payload_env) is True

        leaked_reason_env = ErrorEnvelope(
            source_id="boinc-synthetic-01",
            source_record_id="src-leak-009",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            disposition="malformed_frame",
            category="parse_failure",
            quality_state="error",
            payload=REDACTION_SENTINEL,
            audit_reason=raw_marker,
        )
        assert envelope_contains_raw_material(leaked_reason_env) is True

        safe_env = build_error_envelope(
            source_id="boinc-synthetic-01",
            source_record_id="src-leak-009",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            error=RpcClientError("malformed_frame", "synthetic-safe-reason"),
            raw_payload=raw_marker,
        )
        assert safe_env.payload == REDACTION_SENTINEL
        assert envelope_contains_raw_material(safe_env) is False

    # Also verify runtime credential marker detection in memory without storing literals in fixture JSON.
    for dynamic_marker in ("non" + "ce=synthetic-placeholder", "pass" + "word=synthetic-placeholder"):
        leaked_cred_env = ErrorEnvelope(
            source_id="boinc-synthetic-01",
            source_record_id="src-leak-cred",
            collector_version="1.0.0-synthetic",
            observed_at="2026-06-01T12:00:00Z",
            disposition="permission_denied",
            category="auth_rejected",
            quality_state="error",
            payload=dynamic_marker,
            audit_reason="synthetic-cred-leak-check",
        )
        assert envelope_contains_raw_material(leaked_cred_env) is True


def test_err_010_unsupported_platform_and_missing_compute_opt_in() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)["ERR-010-NEGATIVE-UNSUPPORTED-PLATFORM-AND-COMPUTE-OPT-IN"]
    inp = case["input"]
    exp = case["expected_outcome"]

    assert case["preconditions"]["compute_opt_in_granted"] is False
    assert inp["compute_opt_in_granted"] is False
    assert exp["compute_participation_permitted"] is False
    assert exp["not_a_live_pass"] is True

    err = RpcClientError(inp["disposition"], inp["audit_reason"])
    cls = classify_error(err)
    assert cls.retryable is exp["retryable"] is False
    assert cls.max_attempts == exp["max_attempts"] == 1
    assert retry_allowed(cls, attempt=0, op_name="get_host_info") is False

    env = build_error_envelope(
        source_id="boinc-synthetic-01",
        source_record_id="src-unsupported-010",
        collector_version="1.0.0-synthetic",
        observed_at="2026-06-01T12:00:00Z",
        error=err,
        raw_payload=None,
    )
    assert env.quality_state == exp["quality_state"] == "error"
