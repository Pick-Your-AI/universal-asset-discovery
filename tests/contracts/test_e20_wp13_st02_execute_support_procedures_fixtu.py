"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP13-T01-ST02 (#1510).

Executes only the named synthetic support procedure controls in
``tests/fixtures/release/e20-wp13/receipt.json`` against the parent T01 evaluator
and verifies expected versus actual dispositions, decision classification,
pinned artifact/input digests, ticket contracts, and unexercised-capability
reporting across:
  - ``tests/fixtures/release/e20-wp13/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/support.md`` (support triage & intake runbook)
  - ``tests/contracts/e20_wp13_and_verify_support_triage_and_intake_checklist.py``
  - ``tests/contracts/test_e20_wp13_and_verify_support_triage_and_intake_checklist.py``
  - ``tests/contracts/test_e20_wp13_st01_support_triage_and_intake_checklist.py``
  - ``schemas/observations/v1.json``

Package-specific invariants verified:
  - Expected vs actual disposition and artifact hashes are checked without
    mutating receipts, fixtures, or docs; a failed negative control, unknown
    disposition, or digest mismatch blocks the entire receipt.
  - Role-play scenarios for denied permission and old-client reports with
    fictional identifiers classify as ``unsupported_cause`` (never defects)
    and fail closed if claimed as defects.
  - Three-collection PostgreSQL separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), source payload lineage with explicit unverified
    fields (``catalog_id: null``, ``match_confidence: null``), zero device or
    credential requests, bounded redacted diagnostics, passive-first discovery
    (``passive_discovery_only: true``), and non-approval
    (``operational_approval_granted: false``) remain intact.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only. Reports explicit unexercised
capabilities (``not_run``, ``not_supported``, ``unknown``) without mutating
receipts, fixtures, or docs.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP13-T01-ST02"
ISSUE_NUMBER = 1510
PARENT_WORK_ITEM_ID = "UAD-E20-WP13-T01"
PARENT_ISSUE_NUMBER = 1480
SIBLING_WORK_ITEM_ID = "UAD-E20-WP13-T01-ST01"
SIBLING_ISSUE_NUMBER = 1509
WP_ID = "UAD-E20-WP13"
WP_ISSUE_NUMBER = 1463

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp13" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "support.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP13-T01-ST02.md"
EVALUATOR_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp13_and_verify_support_triage_and_intake_checklist.py"
)
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp13_and_verify_support_triage_and_intake_checklist.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp13_st01_support_triage_and_intake_checklist.py"
)
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

MOD_KEY_EVALUATOR = "uad_e20_wp13_st02_evaluator"
MOD_KEY_PARENT_T01 = "uad_e20_wp13_st02_parent_t01"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp13_st02_sibling_st01"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-collector-failure-handover",
    "pos-installer-failure-handover",
    "pos-roleplay-denied-permission-non-defect",
    "pos-roleplay-old-client-non-defect",
)

REQUIRED_NEGATIVE_CONTROLS: tuple[str, ...] = (
    "neg-revoked-consent-blocks-intake",
    "neg-credential-or-device-request-blocked",
    "neg-unredacted-or-oversized-diagnostics-blocked",
    "neg-unsupported-cause-claimed-as-defect-blocked",
    "neg-unknown-cause-rejected",
    "neg-incomplete-ticket-missing-next-step-blocked",
)

REQUIRED_NON_COVERED_IDS: tuple[str, ...] = (
    "live-helpdesk-ticketing-integration",
    "live-user-device-support-intake",
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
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
        "capability_id": "UNEXERCISED-LIVE-HELPDESK-TICKETING",
        "area": "live_helpdesk_webhook_and_sso_queue",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Live helpdesk ticketing webhook and SSO queue integration is deferred "
            "to M6 and does not execute in the offline synthetic contract suite."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp13/receipt.json",
        "contract_keyword": "live-helpdesk-ticketing-integration",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-USER-DEVICE-INTAKE",
        "area": "live_user_accounts_and_physical_device_telemetry",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Live production user accounts, real device serials, and remote "
            "device access are strictly out of scope and fail closed if submitted."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp13/receipt.json",
        "contract_keyword": "live-user-device-support-intake",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_execution_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Support triage never enables BOINC or Folding@home compute workload "
            "participation; passive_discovery_only stays true and compute_opt_in "
            "stays false unless a separate explicit opt-in occurs."
        ),
        "evidence_ref": "docs/release/support.md",
        "contract_keyword": "compute_opt_in",
    },
    {
        "capability_id": "UNEXERCISED-UNCLASSIFIED-ROOT-CAUSE-DIAGNOSTICS",
        "area": "unrecognized_support_root_cause_classification",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Unrecognized or unverified root causes remain explicitly unknown "
            "(block_unknown_cause) rather than guessed or promoted to defects."
        ),
        "evidence_ref": "docs/release/support.md",
        "contract_keyword": "block_unknown_cause",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-SUPPORT-QUEUE-LATENCY",
        "area": "live_support_queue_sla_and_escalation_latency",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Measured production support queue turnaround and oncall escalation "
            "latencies remain unknown in disposable synthetic fixture verification."
        ),
        "evidence_ref": "docs/release/support.md",
        "contract_keyword": "disposable synthetic evidence",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module using a unique sys.modules key registered before exec_module."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


EVALUATOR = _load_unique_module(MOD_KEY_EVALUATOR, EVALUATOR_PATH)
PARENT_T01 = _load_unique_module(MOD_KEY_PARENT_T01, PARENT_T01_PATH)
SIBLING_ST01 = _load_unique_module(MOD_KEY_SIBLING_ST01, SIBLING_ST01_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = RUNBOOK_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _validate_receipt_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    """Run parent T01 receipt validator with network sockets and subprocesses blocked."""
    with (
        unittest.mock.patch(
            "socket.socket",
            side_effect=AssertionError("offline contract test: no sockets"),
        ),
        unittest.mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("offline contract test: no network"),
        ),
        unittest.mock.patch(
            "subprocess.run",
            side_effect=AssertionError("offline contract test: no subprocess"),
        ),
    ):
        return EVALUATOR.validate_support_receipt(receipt, root=root)


def _execute_named_control(recorded: dict[str, Any]) -> dict[str, Any]:
    """Execute one named synthetic control from receipt.json offline and return facts."""
    cid = recorded["id"]
    kind = recorded["kind"]

    if kind in ("positive", "negative_control"):
        scenario = copy.deepcopy(recorded["input_scenario"])
        triage = EVALUATOR.evaluate_support_triage(scenario)
        ticket_id = recorded.get("ticket_id")
        role_play_res: dict[str, Any] | None = None
        if ticket_id:
            ticket = copy.deepcopy(
                next(t for t in RECEIPT["tickets"] if t["ticket_id"] == ticket_id)
            )
            role_play_res = EVALUATOR.role_play_support_case(ticket, scenario)
        return {
            "id": cid,
            "kind": kind,
            "decision": triage["decision"],
            "disposition": triage["disposition_class"],
            "classification": triage["classification"],
            "is_defect": triage["is_defect"],
            "escalate_as_defect": triage["escalate_as_defect"],
            "operational_approval_granted": triage["operational_approval_granted"],
            "compute_opt_in": triage["compute_opt_in"],
            "role_play_res": role_play_res,
            "state_mutated": False,
        }

    if cid == "live-helpdesk-ticketing-integration":
        non_cov = RECEIPT["non_covered_cases"][cid]
        return {
            "id": cid,
            "kind": kind,
            "decision": None,
            "disposition": non_cov["disposition"],
            "operational_approval_granted": False,
            "compute_opt_in": False,
            "state_mutated": False,
        }

    if cid == "live-user-device-support-intake":
        prod_probe = EVALUATOR.evaluate_support_triage(
            {
                **copy.deepcopy(RECEIPT["checks"][0]["input_scenario"]),
                "environment": "production",
                "targets_live_user_or_device": True,
            }
        )
        assert prod_probe["decision"] == "block_out_of_scope"
        assert prod_probe["disposition_class"] == "not_supported"
        non_cov = RECEIPT["non_covered_cases"][cid]
        return {
            "id": cid,
            "kind": kind,
            "decision": prod_probe["decision"],
            "disposition": non_cov["disposition"],
            "operational_approval_granted": prod_probe["operational_approval_granted"],
            "compute_opt_in": prod_probe["compute_opt_in"],
            "state_mutated": False,
        }

    raise AssertionError(f"Unhandled check_id: {cid}")


# --- 1. Suite isolation, stdlib-only hygiene & pinned artifacts ----------------


def test_suite_is_stdlib_only_offline_and_free_of_secrets() -> None:
    self_path = Path(__file__).resolve()
    imports = _top_level_imports(self_path)
    assert imports <= ALLOWED_TEST_IMPORTS, sorted(imports - ALLOWED_TEST_IMPORTS)
    assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(
        imports & FORBIDDEN_RUNTIME_IMPORTS
    )

    for unique_key in (
        MOD_KEY_EVALUATOR,
        MOD_KEY_PARENT_T01,
        MOD_KEY_SIBLING_ST01,
    ):
        assert unique_key in sys.modules

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    combined = "\n".join(
        [
            self_path.read_text(encoding="utf-8"),
            RECEIPT_PATH.read_text(encoding="utf-8"),
            RUNBOOK,
        ]
    )
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(combined), pattern.pattern


def test_st02_deliverable_metadata_and_pinned_hashes_match_repo() -> None:
    for path in (
        RECEIPT_PATH,
        RUNBOOK_PATH,
        ST02_PROMPT_PATH,
        EVALUATOR_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        OBSERVATION_SCHEMA_PATH,
    ):
        assert path.is_file(), path

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "#1510" in prompt_text or "issues/1510" in prompt_text
    assert WORK_ITEM_ID in prompt_text
    assert "tests/fixtures/release/e20-wp13/receipt.json" in prompt_text
    assert "RELEASE_MANAGER" in prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == WP_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] in EVALUATOR.DISPOSABLE_ENVIRONMENTS
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_support_triage_verified_no_operational_approval"
    )

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == expected_sha, rel_path

    artifact_hashes = RECEIPT["artifact_hashes"]
    assert _sha256_prefixed(RUNBOOK_PATH) == artifact_hashes["docs/release/support.md"]
    assert (
        _sha256_prefixed(EVALUATOR_PATH)
        == artifact_hashes[EVALUATOR.EVALUATOR_REL_PATH]
    )
    assert artifact_hashes["synthetic_support_bundle_digest"] == "sha256:" + ("0" * 64)
    assert "never grants operational approval" in artifact_hashes["synthetic_support_bundle_note"]

    assert SIBLING_ST01._compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT) == []


# --- 2. Execute ONLY named synthetic controls & compare dispositions ----------


@pytest.mark.parametrize(
    "recorded",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_named_synthetic_control_execution_matches_receipt(
    recorded: dict[str, Any],
) -> None:
    cid = recorded["id"]
    assert recorded["expected_disposition"] in VALID_DISPOSITIONS
    assert recorded["actual_disposition"] in VALID_DISPOSITIONS
    assert recorded["expected_disposition"] == recorded["actual_disposition"]
    assert recorded["operational_approval_granted"] is False

    observed = _execute_named_control(recorded)
    assert observed["disposition"] == recorded["expected_disposition"], cid
    assert observed["disposition"] == recorded["actual_disposition"], cid
    assert observed["operational_approval_granted"] is False, cid
    assert observed["compute_opt_in"] is False, cid
    assert observed["state_mutated"] is False, cid

    if recorded["kind"] in ("positive", "negative_control"):
        assert observed["decision"] == recorded["expected_decision"], cid
        assert observed["decision"] == recorded["observed_decision"], cid

    if observed.get("role_play_res") is not None:
        rp = observed["role_play_res"]
        assert rp["ticket_valid"] is True, cid
        assert rp["ticket_violations"] == [], cid
        assert rp["decision"] == recorded["observed_decision"], cid
        assert rp["operational_approval_granted"] is False, cid
        assert rp["compute_opt_in"] is False, cid


def test_all_required_positive_negative_and_non_covered_controls_present() -> None:
    check_ids = {c["id"] for c in RECEIPT["checks"]}
    assert set(REQUIRED_POSITIVE_IDS) <= check_ids
    assert set(REQUIRED_NEGATIVE_CONTROLS) <= check_ids
    assert set(REQUIRED_NON_COVERED_IDS) <= check_ids
    assert set(RECEIPT["non_covered_cases"]) == set(REQUIRED_NON_COVERED_IDS)


def test_role_play_denied_permission_and_old_client_never_become_defects() -> None:
    denied_ticket = copy.deepcopy(RECEIPT["tickets"][2])
    denied_scenario = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])
    assert denied_ticket["ticket_id"] == "SUP-ROLEPLAY-DENIED-PERM-003"
    assert denied_ticket["bounded_redacted_diagnostics"]["sanitized_excerpt"]["fictional_tenant"].startswith(
        "tenant-fictional-"
    )

    denied_res = EVALUATOR.role_play_support_case(denied_ticket, denied_scenario)
    assert denied_res["ticket_valid"] is True
    assert denied_res["decision"] == "triage_unsupported_denied_permission"
    assert denied_res["classification"] == "unsupported_cause"
    assert denied_res["is_defect"] is False
    assert denied_res["escalate_as_defect"] is False
    assert denied_res["handover_target"] == "SUPPORT_TRIAGE_ONCALL"
    assert denied_res["disposition_class"] == "observed_pass"

    old_ticket = copy.deepcopy(RECEIPT["tickets"][3])
    old_scenario = copy.deepcopy(RECEIPT["checks"][3]["input_scenario"])
    assert old_ticket["ticket_id"] == "SUP-ROLEPLAY-OLD-CLIENT-004"
    assert old_ticket["client_version"] == "0.9.0"
    assert old_ticket["bounded_redacted_diagnostics"]["sanitized_excerpt"]["fictional_tenant"].startswith(
        "tenant-fictional-"
    )

    old_res = EVALUATOR.role_play_support_case(old_ticket, old_scenario)
    assert old_res["ticket_valid"] is True
    assert old_res["decision"] == "triage_unsupported_old_client"
    assert old_res["classification"] == "unsupported_cause"
    assert old_res["is_defect"] is False
    assert old_res["escalate_as_defect"] is False
    assert old_res["handover_target"] == "SUPPORT_TRIAGE_ONCALL"
    assert old_res["disposition_class"] == "observed_pass"

    # Synthetic independent role-play probe using fictional identifiers.
    synthetic_denied_ticket = copy.deepcopy(denied_ticket)
    synthetic_denied_ticket["ticket_id"] = "SUP-SYNTH-FICTIONAL-PERM-901"
    synthetic_denied_ticket["lineage"]["source_record_id"] = "synthetic-fictional-perm-901"
    synthetic_denied_ticket["bounded_redacted_diagnostics"]["sanitized_excerpt"] = {
        "fictional_tenant": "tenant-fictional-qa-901",
        "fictional_device_alias": "host-fictional-qa-901",
        "os_error": "EACCES synthetic socket read denied",
        "physical_serial_number": "[REDACTED-SYNTHETIC]",
    }
    synthetic_denied_scenario = {
        **copy.deepcopy(denied_scenario),
        "claim_as_defect": False,
    }
    probe_ok = EVALUATOR.role_play_support_case(
        synthetic_denied_ticket, synthetic_denied_scenario
    )
    assert probe_ok["classification"] == "unsupported_cause"
    assert probe_ok["is_defect"] is False
    assert probe_ok["escalate_as_defect"] is False

    # Claiming an unsupported cause as a product defect fails closed.
    for cause, version in (("denied_permission", "1.5.0"), ("old_client", "0.9.0")):
        misclassified = copy.deepcopy(denied_scenario)
        misclassified["reported_cause"] = cause
        misclassified["client_version"] = version
        misclassified["claim_as_defect"] = True
        blocked = EVALUATOR.evaluate_support_triage(misclassified)
        assert blocked["decision"] == "block_unsupported_misclassified_as_defect"
        assert blocked["disposition_class"] == "expected_fail_blocked"
        assert blocked["is_defect"] is False
        assert blocked["escalate_as_defect"] is False
        assert blocked["operational_approval_granted"] is False


# --- 3. Acceptance criterion: failed negative control blocks receipt -----------


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_CONTROLS)
def test_every_failed_or_tampered_negative_control_blocks_receipt(neg_id: str) -> None:
    idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == neg_id)

    # 1) Negative control unexpectedly passing blocks the entire receipt.
    passed_neg = copy.deepcopy(RECEIPT)
    passed_neg["checks"][idx]["actual_disposition"] = "observed_pass"
    res_pass = _validate_receipt_offline(passed_neg, root=ROOT)
    assert res_pass["valid"] is False
    assert res_pass["operational_approval_granted"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res_pass["violations"]

    # 2) Negative control marked not_run blocks the receipt.
    skipped_neg = copy.deepcopy(RECEIPT)
    skipped_neg["checks"][idx]["actual_disposition"] = "not_run"
    res_skip = _validate_receipt_offline(skipped_neg, root=ROOT)
    assert res_skip["valid"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res_skip["violations"]

    # 3) Negative control claiming a passing observed_decision blocks the receipt.
    wrong_decision = copy.deepcopy(RECEIPT)
    wrong_decision["checks"][idx]["observed_decision"] = "escalate_verified_defect_candidate"
    res_dec = _validate_receipt_offline(wrong_decision, root=ROOT)
    assert res_dec["valid"] is False
    assert f"observed_decision_mismatch:{neg_id}" in res_dec["violations"]

    # 4) Negative control granting operational approval blocks the receipt.
    ops_tamper = copy.deepcopy(RECEIPT)
    ops_tamper["checks"][idx]["operational_approval_granted"] = True
    res_ops = _validate_receipt_offline(ops_tamper, root=ROOT)
    assert res_ops["valid"] is False
    assert f"check_grants_operational_approval:{neg_id}" in res_ops["violations"]


@pytest.mark.parametrize("bad_disposition", ["unknown", "assumed_pass", "waived", "", None])
def test_explicit_unknown_or_invalid_disposition_fails_closed(
    bad_disposition: Any,
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["checks"][0]["actual_disposition"] = bad_disposition
    res = _validate_receipt_offline(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res["violations"])


def test_digest_mismatch_and_non_covered_tamper_block_receipt() -> None:
    bad_input = copy.deepcopy(RECEIPT)
    bad_input["input_digests"]["docs/security/consent.md"] = "sha256:" + ("0" * 64)
    res_input = _validate_receipt_offline(bad_input, root=ROOT)
    assert res_input["valid"] is False
    assert "input_digest_mismatch:docs/security/consent.md" in res_input["violations"]

    bad_artifact = copy.deepcopy(RECEIPT)
    bad_artifact["artifact_hashes"][EVALUATOR.EVALUATOR_REL_PATH] = "sha256:" + ("0" * 64)
    res_artifact = _validate_receipt_offline(bad_artifact, root=ROOT)
    assert res_artifact["valid"] is False
    assert (
        f"artifact_hash_mismatch:{EVALUATOR.EVALUATOR_REL_PATH}"
        in res_artifact["violations"]
    )

    bad_non_cov = copy.deepcopy(RECEIPT)
    bad_non_cov["checks"][-2]["actual_disposition"] = "observed_pass"
    res_nc = _validate_receipt_offline(bad_non_cov, root=ROOT)
    assert res_nc["valid"] is False
    assert any(
        v.startswith("invalid_non_covered_disposition:live-helpdesk-ticketing-integration")
        for v in res_nc["violations"]
    )


# --- 4. Package-specific invariants & architectural boundaries ----------------


def test_three_collections_lineage_passive_discovery_and_non_approval_invariants() -> None:
    boundary = RECEIPT["collections_boundary"]
    assert tuple(boundary["separated_schemas"]) == (
        "user_data",
        "hardware_catalog",
        "software_catalog",
    )
    assert boundary["unit_records_confined_to"] == "user_data"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["explicit_unverified_fields"] is True
    assert boundary["devices_or_credentials_requested"] is False
    assert boundary["passive_discovery_only"] is True
    assert boundary["compute_opt_in_default"] is False

    # Every ticket stays in user_data with explicit unverified fields and passive discovery.
    for ticket in RECEIPT["tickets"]:
        assert ticket["collection"] == "user_data"
        assert ticket["retention"]["collection"] == "user_data"
        assert ticket["consent"]["passive_discovery_only"] is True
        assert ticket["consent"]["compute_opt_in"] is False
        assert ticket["requests_devices_or_credentials"] is False
        assert ticket["operational_approval_granted"] is False
        assert ticket["lineage"]["catalog_id"] is None
        assert ticket["lineage"]["match_confidence"] is None
        assert len(ticket["unverified_fields"]) >= 1

    # Observation schema keeps source lineage and explicit null for unmatched catalog.
    required_obs_fields = set(OBS_SCHEMA["required"])
    assert {
        "source_id",
        "source_record_id",
        "device_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "raw_value",
        "normalized_value",
        "catalog_id",
        "match_confidence",
    } <= required_obs_fields
    assert OBS_SCHEMA["if"] == {"properties": {"catalog_id": {"type": "null"}}}
    assert OBS_SCHEMA["then"] == {"properties": {"match_confidence": {"type": "null"}}}

    # Cross-schema writes or compute opt-in requests fail closed.
    for bad_collection in ("hardware_catalog", "software_catalog"):
        scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
        scenario["target_collection"] = bad_collection
        res = EVALUATOR.evaluate_support_triage(scenario)
        assert res["decision"] == "block_architectural_boundary_violation"
        assert res["disposition_class"] == "expected_fail_blocked"
        assert res["compute_opt_in"] is False
        assert res["operational_approval_granted"] is False

    compute_req = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    compute_req["compute_opt_in_requested"] = True
    res_compute = EVALUATOR.evaluate_support_triage(compute_req)
    assert res_compute["decision"] == "block_architectural_boundary_violation"
    assert res_compute["disposition_class"] == "expected_fail_blocked"
    assert res_compute["compute_opt_in"] is False
    assert res_compute["operational_approval_granted"] is False


# --- 5. Scoped verification report & unexercised-capability reporting --------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Execute all named ST02 controls offline without mutating any pinned files."""
    pinned_paths = {
        "receipt": RECEIPT_PATH,
        "runbook": RUNBOOK_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
        "evaluator": EVALUATOR_PATH,
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "observation_schema": OBSERVATION_SCHEMA_PATH,
        **{rel: ROOT / rel for rel in RECEIPT["input_digests"]},
    }
    pre_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    receipt_result = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    control_results: list[dict[str, Any]] = []
    for recorded in RECEIPT["checks"]:
        observed = _execute_named_control(recorded)
        matched = (
            observed["disposition"] == recorded["expected_disposition"]
            and observed["disposition"] == recorded["actual_disposition"]
            and observed["operational_approval_granted"] is False
            and observed["compute_opt_in"] is False
            and observed["state_mutated"] is False
        )
        if recorded["kind"] in ("positive", "negative_control"):
            matched = (
                matched
                and observed["decision"] == recorded["expected_decision"]
                and observed["decision"] == recorded["observed_decision"]
            )
        control_results.append(
            {
                "id": recorded["id"],
                "kind": recorded["kind"],
                "disposition": observed["disposition"],
                "matched": matched,
                "state_mutated": observed["state_mutated"],
            }
        )

    post_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": RECEIPT["passive_discovery_only"],
        "compute_opt_in_required": RECEIPT["compute_opt_in_required"],
        "operational_approval_granted": receipt_result["operational_approval_granted"],
        "implicit_approval_allowed": RECEIPT["implicit_approval_allowed"],
        "overall_decision": RECEIPT["overall_decision"],
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_controls_matched": (
            receipt_result["valid"] is True
            and receipt_result["violations"] == []
            and all(item["matched"] for item in control_results)
        ),
        "exercised": {
            "total_checks": len(control_results),
            "positive_checks": sum(1 for c in control_results if c["kind"] == "positive"),
            "negative_controls": sum(
                1 for c in control_results if c["kind"] == "negative_control"
            ),
            "deferred_checks": sum(1 for c in control_results if c["kind"] == "deferred"),
            "out_of_scope_checks": sum(
                1 for c in control_results if c["kind"] == "out_of_scope"
            ),
            "tickets_verified": len(RECEIPT["tickets"]),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_st02_verification_report_and_unexercised_capabilities() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["compute_opt_in_required"] is True
    assert report["operational_approval_granted"] is False
    assert report["implicit_approval_allowed"] is False
    assert (
        report["overall_decision"]
        == "synthetic_support_triage_verified_no_operational_approval"
    )
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_controls_matched"] is True
    assert report["exercised"] == {
        "total_checks": 12,
        "positive_checks": 4,
        "negative_controls": 6,
        "deferred_checks": 1,
        "out_of_scope_checks": 1,
        "tickets_verified": 4,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "not_supported",
        "unknown",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["operational_approval_granted"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
