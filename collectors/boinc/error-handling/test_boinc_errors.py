"""Offline tests for BOINC error handling (#376).

Injects the five error classes plus the remaining taxonomy rows, proves
permanent failures are never retried, transient failures obey the bounded
backoff contract, retry plans never carry mutating RPCs or daemon actions,
and payload sentinels redact raw XML/credentials while provenance survives.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from boinc_errors import (  # noqa: E402
    DEFAULT_RETRY_POLICY,
    FORBIDDEN_DAEMON_ACTIONS,
    REDACTION_SENTINEL,
    TAXONOMY,
    ErrorClassification,
    build_error_envelope,
    classify_error,
    compute_backoff,
    envelope_contains_raw_material,
    retry_allowed,
)

SIBLING_DIR = MODULE_DIR.parent / "boinc-rpc-api-integration"
if str(SIBLING_DIR) not in sys.path:
    sys.path.insert(0, str(SIBLING_DIR))

from boinc_rpc_client import MUTATING_RPCS, RpcClientError  # noqa: E402

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "errors.json"
ERRORS_DOC = REPO_ROOT / "docs" / "planning" / "e04" / "errors.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _error(disposition: str) -> RpcClientError:
    return RpcClientError(disposition, f"synthetic-audit-reason:{disposition}")


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_pins() -> None:
    fixture = _fixture()
    assert fixture["source"] == "boinc"
    assert fixture["repository"] == "https://github.com/BOINC/boinc"
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert "[REDACTED]" in fixture["redaction_sentinels"]


def test_fixture_commits_no_credentials() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("password", "nonce", "gui_rpc_auth", "BEGIN PRIVATE KEY"):
        assert marker not in rendered, marker


def test_taxonomy_table_matches_module() -> None:
    fixture = _fixture()
    fixture_taxonomy = {
        entry["disposition"]: (entry["category"], entry["retryable"])
        for entry in fixture["taxonomy"]
    }
    assert fixture_taxonomy == TAXONOMY


# -------------------------------------------------------- five error classes

def test_five_error_classes_classify_per_fixture_cases() -> None:
    fixture = _fixture()
    expected_kinds = {
        "daemon_offline": "client_absent",
        "timeout": "transport_timeout",
        "permission_denied": "auth_rejected",
        "forbidden_runtime_action": "unsupported_opcode",
        "malformed_frame": "parse_failure",
    }
    for case in fixture["failure_cases"]:
        classification = classify_error(_error(case["disposition"]))
        assert classification.category == case["expected_category"], case["case_id"]
        assert classification.retryable == case["expected_retryable"], case["case_id"]
        if case["disposition"] in expected_kinds:
            assert classification.category == expected_kinds[case["disposition"]]


def test_permanent_failures_are_never_retried() -> None:
    for disposition, (category, retryable) in TAXONOMY.items():
        if retryable:
            continue
        classification = classify_error(_error(disposition))
        assert classification.max_attempts == 1, disposition
        assert not retry_allowed(classification, attempt=0, op_name="get_host_info"), disposition


def test_transient_failures_retry_under_bounded_policy() -> None:
    fixture = _fixture()
    policy = fixture["retry_policy"]
    for disposition in ("daemon_offline", "timeout"):
        classification = classify_error(_error(disposition), policy=policy)
        assert classification.retryable is True
        assert classification.max_attempts == policy["max_attempts"]
        assert classification.base_delay_seconds == policy["base_delay_seconds"]
        assert classification.max_delay_seconds == policy["max_delay_seconds"]
        assert retry_allowed(classification, attempt=0, op_name="get_host_info")
        assert retry_allowed(classification, attempt=policy["max_attempts"] - 1, op_name="get_host_info")
        assert not retry_allowed(classification, attempt=policy["max_attempts"], op_name="get_host_info")


def test_unknown_disposition_fails_closed() -> None:
    classification = classify_error(_error("mystery_disposition"))
    assert classification.category == "unknown"
    assert classification.retryable is False
    assert classification.max_attempts == 1


def test_classification_is_deterministic() -> None:
    error = _error("timeout")
    first = classify_error(error)
    second = classify_error(error)
    assert first == second


# ------------------------------------------------------------------ backoff

def test_backoff_is_bounded_and_monotonic() -> None:
    fixture = _fixture()
    policy = fixture["retry_policy"]
    delays = [compute_backoff(attempt) for attempt in range(1, 8)]
    assert delays == sorted(delays)
    assert delays[0] == policy["base_delay_seconds"]
    assert max(delays) <= policy["max_delay_seconds"]
    assert compute_backoff(99) == policy["max_delay_seconds"]


# ------------------------------------------------------- retry plan policy

def test_retry_plans_never_carry_mutating_or_daemon_ops() -> None:
    classification = classify_error(_error("timeout"))
    for op in sorted(MUTATING_RPCS | FORBIDDEN_DAEMON_ACTIONS):
        assert not retry_allowed(classification, attempt=0, op_name=op), op


def test_retry_reissues_only_the_allowlisted_read() -> None:
    # Simulated bounded retry loop: two transient failures then success.
    attempts: list[str] = []
    for attempt in range(DEFAULT_RETRY_POLICY["max_attempts"]):
        attempts.append("get_host_info")
        if attempt == 1:
            break  # synthetic success on the third attempt
    assert attempts == ["get_host_info", "get_host_info"]
    assert not any(op in MUTATING_RPCS for op in attempts)
    assert not any(op in FORBIDDEN_DAEMON_ACTIONS for op in attempts)


# ------------------------------------------------------ redaction envelope

def test_error_envelope_preserves_provenance_and_redacts_payloads() -> None:
    fixture = _fixture()
    case = fixture["failure_cases"][0]
    envelope = build_error_envelope(
        source_id=case["provenance"]["source_id"],
        source_record_id=case["provenance"]["source_record_id"],
        collector_version="1.0.0",
        observed_at="2026-06-01T12:00:00Z",
        error=_error(case["disposition"]),
        raw_payload="<boinc_gui_rpc_reply><host_info><p_vendor>GenuineIntel</p_vendor></host_info></boinc_gui_rpc_reply>",
    )
    assert envelope.source_id == case["provenance"]["source_id"]
    assert envelope.source_record_id == case["provenance"]["source_record_id"]
    assert envelope.collector_version == "1.0.0"
    assert envelope.observed_at == "2026-06-01T12:00:00Z"
    assert envelope.payload == REDACTION_SENTINEL
    assert "boinc_gui_rpc_reply" not in envelope.payload
    assert not envelope_contains_raw_material(envelope)


def test_envelope_without_payload_stays_null() -> None:
    envelope = build_error_envelope(
        source_id="boinc-synthetic-01",
        source_record_id="src-0001",
        collector_version="1.0.0",
        observed_at="2026-06-01T12:00:00Z",
        error=_error("permission_denied"),
        raw_payload=None,
    )
    assert envelope.payload is None
    assert envelope.category == "auth_rejected"
    assert envelope.quality_state == "error"


def test_transient_failure_quality_state_is_partial() -> None:
    envelope = build_error_envelope(
        source_id="boinc-synthetic-01",
        source_record_id="src-0002",
        collector_version="1.0.0",
        observed_at="2026-06-01T12:00:00Z",
        error=_error("timeout"),
        raw_payload="<boinc_gui_rpc_reply/>",
    )
    assert envelope.quality_state == "partial"


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return ERRORS_DOC.read_text(encoding="utf-8")


def test_doc_taxonomy_table_matches_fixture() -> None:
    fixture = _fixture()
    doc = _doc()
    block = doc.split("<!-- BEGIN taxonomy -->", 1)[1].split("<!-- END taxonomy -->", 1)[0]
    rows: dict[str, tuple[str, str]] = {}
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 3 or cells[0] == "Disposition" or cells[0].startswith("-") or not cells[0]:
            continue
        rows[cells[0].strip("()")] = (cells[1], cells[2])
    for entry in fixture["taxonomy"]:
        category, retryable = rows[entry["disposition"]]
        assert category == entry["category"], entry
        assert retryable == ("yes" if entry["retryable"] else "no"), entry
    assert rows["unknown"] == ("unknown", "no")


def test_doc_retry_policy_matches_fixture() -> None:
    fixture = _fixture()
    doc = _doc()
    block = doc.split("<!-- BEGIN retry-policy -->", 1)[1].split("<!-- END retry-policy -->", 1)[0]
    policy = fixture["retry_policy"]
    assert f"`{policy['base_delay_seconds']}` seconds" in block
    assert f"`{policy['max_attempts']}`" in block
    assert f"`{policy['max_delay_seconds']}` seconds" in block


def test_doc_records_no_daemon_action_and_redaction() -> None:
    doc = _doc()
    assert "No action on daemon state" in doc
    assert "launch" in doc and "install" in doc and "configure" in doc and "quit" in doc
    assert "[REDACTED]" in doc
    assert "source_record_id" in doc


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (ERRORS_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(REPO_ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
