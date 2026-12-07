"""Offline stdlib-only contract verification suite for UAD-E16-WP18-T01-ST02 (#1250).

Validates approval-state progression across ``evidence_pending``,
``compatibility_review``, ``authorized_exception``, ``rejected``, and
``cleared`` transitions, together with fail-closed release-gate invariants,
across:
  - ``docs/security/licenses.md`` (pinned license compatibility & state-machine doc)
  - ``tests/fixtures/security/licenses.json`` (synthetic fixture specification)
  - ``docs/security/e16_wp18_record_compatibility_and_unresolved_license_inta.py``
    (parent T01 license intake and approval-gate implementation)
  - ``docs/security/test_e16_wp18_record_compatibility_and_unresolved_license_inta.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp18_st01_build_a_license_evidence_table.py``
    (sibling ST01 contract suite)

Package-specific invariants verified:
  - Every catalog license record starts in ``evidence_pending`` with
    ``release_gate_status == "hold"``; no evidence condition auto-clears.
  - Approval state progresses strictly along the 8 documented transitions in
    ``docs/security/licenses.md``; direct skips (e.g., ``evidence_pending ->
    cleared``), backward regressions, and exits from terminal ``rejected``
    fail closed with ``invalid_approval_transition``.
  - Unknown, missing-issuer, unauthorized-role, unresolved-license,
    missing-license-text, or expired approvals never clear the release gate.
  - Three-collection isolation confines catalog evidence to
    ``software_catalog``, rejects ``user_data`` / unit-specific / secret keys at
    any nesting depth, preserves ``source_lineage`` and explicit
    ``unverified_fields``, and keeps ``compute_worker_optional`` opt-in
    separate from passive discovery (``passive_discovery_only: true``,
    ``operational_approval_granted: false``).
  - Unexercised offline capabilities (``unknown``, ``not_run``,
    ``not_supported``) are reported explicitly without mutating pinned docs or
    fixtures.

Python 3.12+ standard library + pytest only; 100% offline; zero network,
subprocess, or database I/O; synthetic fixtures only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP18-T01-ST02"
ISSUE_NUMBER = 1250
PARENT_WORK_ITEM_ID = "UAD-E16-WP18-T01"
PARENT_ISSUE_NUMBER = 1220
SIBLING_WORK_ITEM_ID = "UAD-E16-WP18-T01-ST01"
SIBLING_ISSUE_NUMBER = 1249
WP_ID = "UAD-E16-WP18"
WP_ISSUE_NUMBER = 1204

PACKAGE_INVARIANT = (
    "Enforce strict approval-state progression across evidence_pending, "
    "compatibility_review, authorized_exception, rejected, and cleared; "
    "fail closed on unknown, missing-issuer, unauthorized-role, unresolved, "
    "text-less, or expired approvals while keeping software_catalog isolated "
    "from user_data and passive discovery separate from compute opt-in."
)

PARENT_MODULE_KEY = "uad_e16_wp18_st02_parent_module"
PARENT_TEST_KEY = "uad_e16_wp18_st02_parent_tests"
SIBLING_ST01_KEY = "uad_e16_wp18_st02_sibling_st01"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp18_record_compatibility_and_unresolved_license_inta.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp18_record_compatibility_and_unresolved_license_inta.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp18_st01_build_a_license_evidence_table.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "licenses.json"
DOC_PATH = ROOT / "docs" / "security" / "licenses.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP18-T01-ST02.md"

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
        "socket",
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
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-THREE-COLLECTION-RLS",
        "area": "live_postgresql_rls_collection_isolation",
        "status": "not_run",
        "detail": (
            "No live PostgreSQL cluster or Row-Level Security enforcement across "
            "user_data, hardware_catalog, and software_catalog executes in offline "
            "stdlib contract verification."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-SPDX-AND-REGISTRY-FETCH",
        "area": "live_upstream_license_registry_fetch",
        "status": "not_run",
        "detail": (
            "No live network requests to package registries, source repositories, "
            "or external SPDX feeds execute offline; intake and approval gates "
            "run solely against synthetic fixtures."
        ),
        "evidence_ref": "docs/security/licenses.md",
        "contract_keyword": "synthetic only",
    },
    {
        "capability_id": "UNEXERCISED-AUTOMATED-RELEASE-PROMOTION-AND-COMPUTE-ACTIVATION",
        "area": "live_release_promotion_and_compute_execution",
        "status": "not_supported",
        "detail": (
            "Automatic release clearance is forbidden (auto_clear_allowed = false), "
            "operational release promotion remains disabled (operational_approval_granted=false, "
            "passive_discovery_only=true), and compute_worker_optional requires separate opt-in."
        ),
        "evidence_ref": "docs/security/licenses.md",
        "contract_keyword": "auto_clear_allowed = false",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-EXCEPTION-RENEWAL-VOLUME",
        "area": "production_exception_expiry_and_audit_telemetry",
        "status": "unknown",
        "detail": (
            "Live production exception renewal rates, approval turnaround durations, "
            "and real release-gate rejection volumes cannot be observed from "
            "synthetic offline fixtures and remain explicitly unknown."
        ),
        "evidence_ref": "docs/security/licenses.md",
        "contract_keyword": "unknown",
    },
)


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_unique_module(PARENT_MODULE_KEY, PARENT_MODULE_PATH)
T01_TESTS = _load_unique_module(PARENT_TEST_KEY, PARENT_TEST_PATH)

InMemoryLicenseIntakeStore = T01_MOD.InMemoryLicenseIntakeStore
LicenseErrorCode = T01_MOD.LicenseErrorCode
LicenseIntakeError = T01_MOD.LicenseIntakeError
parse_approval_transitions_from_doc = T01_MOD.parse_approval_transitions_from_doc
parse_compatibility_rules_from_doc = T01_MOD.parse_compatibility_rules_from_doc
parse_evidence_table_from_doc = T01_MOD.parse_evidence_table_from_doc


def _load_spec() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _offline_guard():
    return (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    )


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


def _base_record(
    spec: dict[str, Any],
    record_id: str = "lic-synth-0001",
    *,
    evidence_id: str | None = None,
    component_id: str | None = None,
    version: str | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    for raw in spec["intake_records"]:
        if raw["evidence_id"] == record_id:
            rec = copy.deepcopy(raw)
            if evidence_id is not None:
                rec["evidence_id"] = evidence_id
            if component_id is not None:
                rec["component_id"] = component_id
            if version is not None:
                rec["version"] = version
            if platform is not None:
                rec["platform"] = platform
            return rec
    raise KeyError(record_id)


def _advance_to_state(
    store: Any,
    evidence_id: str,
    target_state: str,
    *,
    concluded_expression: str = "MIT",
    conclude_before_clear: bool = True,
) -> dict[str, Any]:
    """Advance an ingested record deterministically to ``target_state``."""
    if target_state == "evidence_pending":
        return store.get(evidence_id)

    store.transition_approval(
        evidence_id,
        to_state="compatibility_review",
        issuer_id="reviewer-synth-01",
        issuer_role="release_ops_reviewer",
        issued_at="2026-06-01T11:00:00Z",
    )
    if target_state == "compatibility_review":
        return store.get(evidence_id)

    if target_state == "authorized_exception":
        return store.transition_approval(
            evidence_id,
            to_state="authorized_exception",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T11:15:00Z",
            expires_at="2026-06-20T00:00:00Z",
            rationale="Time-bounded synthetic exception pending upstream alignment",
            exception_scope="linux-x86_64:bundled_distribution",
        )

    if target_state == "cleared":
        if conclude_before_clear:
            store.record_conclusion(
                evidence_id,
                concluded_expression=concluded_expression,
                reviewer_id="officer-synth-01",
                reviewer_role="license_compliance_officer",
                concluded_at="2026-06-01T11:30:00Z",
            )
        return store.transition_approval(
            evidence_id,
            to_state="cleared",
            issuer_id="officer-synth-01",
            issuer_role="license_compliance_officer",
            issued_at="2026-06-01T12:00:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )

    if target_state == "rejected":
        return store.transition_approval(
            evidence_id,
            to_state="rejected",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T12:30:00Z",
            rationale="Synthetic denial for transition coverage",
        )

    raise ValueError(f"Unsupported target_state '{target_state}'")


_SPEC_SNAPSHOT = _load_spec()
_DOCUMENTED_TRANSITIONS = _SPEC_SNAPSHOT["approval_transitions"]
_NEGATIVE_GATE_CASES = _SPEC_SNAPSHOT["negative_gate_cases"]


# --------------------------------------------------- 1. Layout, hygiene & doc-sync


def test_layout_stdlib_only_imports_and_hygiene() -> None:
    for required in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PROMPT_PATH,
    ):
        assert required.is_file(), f"missing expected file: {required.name}"

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), (
            f"unexpected __init__.py in {directory}"
        )

    assert _top_level_imports(Path(__file__)) <= ALLOWED_TEST_IMPORTS
    for source_path in (Path(__file__), PARENT_MODULE_PATH):
        imported = _top_level_imports(source_path)
        assert not (imported & FORBIDDEN_RUNTIME_IMPORTS), sorted(
            imported & FORBIDDEN_RUNTIME_IMPORTS
        )

    for key in (PARENT_MODULE_KEY, PARENT_TEST_KEY):
        assert key in sys.modules

    raw_self = Path(__file__).read_text(encoding="utf-8")
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for text, label_prefix in ((raw_self, "test_file"), (raw_fixture, "fixture")):
        for pattern, label in SECRET_PATTERNS:
            assert not pattern.search(text), f"{label_prefix} matched {label}"
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith("LOCAL_HOME_PATH_RE"):
                continue
            assert not LOCAL_HOME_PATH_RE.search(line), (
                f"{label_prefix}:{lineno} contains local home path"
            )

    spec = _load_spec()
    assert WORK_ITEM_ID in spec["issue_refs"]
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    assert spec["approval_states"] == [
        "evidence_pending",
        "compatibility_review",
        "authorized_exception",
        "rejected",
        "cleared",
    ]

    # Existing parent T01 and doc-sync checks remain intact.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_forbidden_keys()
    T01_TESTS.test_doc_sync_evidence_table_compatibility_rules_and_transitions()


def test_doc_sync_st02_state_machine_and_fail_closed_invariants() -> None:
    spec = _load_spec()
    doc = _load_doc()

    assert WORK_ITEM_ID in doc
    assert f"#{ISSUE_NUMBER}" in doc
    assert parse_evidence_table_from_doc(doc) == spec["evidence_table"]
    assert parse_compatibility_rules_from_doc(doc) == spec["compatibility_rules"]
    assert parse_approval_transitions_from_doc(doc) == spec["approval_transitions"]

    for state in spec["approval_states"]:
        assert f"`{state}`" in doc, f"missing documented approval state {state}"
    for invariant_heading in (
        "No issuer, no clearance.",
        "Unknown approval state cannot clear.",
        "Expired approval cannot clear.",
        "Unresolved or text-less evidence cannot clear.",
        "Direct skipping forbidden.",
    ):
        assert invariant_heading in doc, f"missing invariant heading: {invariant_heading}"


# --------------------------------------------------- 2. Positive transition coverage


def _documented_transition_role_cases() -> list[tuple[str, str, str, dict[str, Any]]]:
    cases: list[tuple[str, str, str, dict[str, Any]]] = []
    for transition in _DOCUMENTED_TRANSITIONS:
        for role in transition["allowed_roles"]:
            cases.append(
                (transition["from_state"], transition["to_state"], role, transition)
            )
    return cases


_TRANSITION_ROLE_CASES = _documented_transition_role_cases()


@pytest.mark.parametrize(
    "from_state,to_state,role,transition_rule",
    _TRANSITION_ROLE_CASES,
    ids=[f"{f}__to__{t}__as__{r}" for f, t, r, _ in _TRANSITION_ROLE_CASES],
)
def test_every_documented_transition_and_allowed_role_succeeds_deterministically(
    from_state: str,
    to_state: str,
    role: str,
    transition_rule: dict[str, Any],
) -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)
    evidence_id = f"lic-synth-st02-{from_state}-{to_state}-{role}"
    rec = _base_record(
        spec,
        "lic-synth-0001",
        evidence_id=evidence_id,
        component_id=f"comp-st02-{from_state}-{to_state}-{role}",
    )

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        initial = store.ingest(rec)
        assert initial["approval_state"] == "evidence_pending"
        assert initial["release_gate_status"] == "hold"

        _advance_to_state(store, evidence_id, from_state)
        if transition_rule["requires_concluded_license"]:
            concluded = store.record_conclusion(
                evidence_id,
                concluded_expression="MIT",
                reviewer_id="officer-synth-01",
                reviewer_role="license_compliance_officer",
                concluded_at="2026-06-01T11:45:00Z",
            )
            assert concluded["concluded_license"]["status"] == "concluded"
            assert concluded["release_gate_status"] == "hold"

        kwargs: dict[str, Any] = {
            "to_state": to_state,
            "issuer_id": f"{role}-synth-01",
            "issuer_role": role,
            "issued_at": "2026-06-01T12:15:00Z",
        }
        if transition_rule["requires_expiry"]:
            kwargs["expires_at"] = "2026-08-15T00:00:00Z"
        if to_state in ("authorized_exception", "rejected"):
            kwargs["rationale"] = f"Synthetic rationale for {from_state} -> {to_state}"
        if to_state == "authorized_exception":
            kwargs["exception_scope"] = "linux-x86_64:bundled_distribution"

        updated = store.transition_approval(evidence_id, **kwargs)
        verdict = store.evaluate_release_gate(
            evidence_id, evaluation_time_utc="2026-06-15T00:00:00Z"
        )

    assert updated["approval_state"] == to_state
    assert updated["source_collection"] == "software_catalog"
    assert updated["declared_license"] == rec["declared_license"]
    assert updated["detected_license"] == rec["detected_license"]
    assert updated["source_lineage"] == rec["source_lineage"]
    assert updated["transition_history"][-1]["from_state"] == from_state
    assert updated["transition_history"][-1]["to_state"] == to_state
    assert updated["transition_history"][-1]["issuer_id"] == f"{role}-synth-01"
    assert updated["transition_history"][-1]["issuer_role"] == role

    if to_state == "cleared":
        assert updated["release_gate_status"] == "cleared"
        assert verdict.cleared is True
        assert verdict.gate_status == "cleared"
        assert verdict.reason_code == "release_gate_cleared"
    elif to_state == "rejected":
        assert updated["release_gate_status"] == "blocked"
        assert verdict.cleared is False
        assert verdict.gate_status == "blocked"
        assert verdict.reason_code == "approval_rejected"
    else:
        assert updated["release_gate_status"] == "hold"
        assert verdict.cleared is False
        assert verdict.gate_status == "hold"
        assert verdict.reason_code == "approval_not_cleared"


def test_full_authorized_exception_to_cleared_and_revocation_lifecycle_and_boundaries() -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)
    rec = _base_record(spec, "lic-synth-0005", evidence_id="lic-synth-st02-lifecycle")

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        stored = store.ingest(rec)
        assert stored["evidence_condition"] == "obsolete_expression"
        assert stored["approval_state"] == "evidence_pending"
        assert stored["release_gate_status"] == "hold"

        review = store.transition_approval(
            "lic-synth-st02-lifecycle",
            to_state="compatibility_review",
            issuer_id="reviewer-synth-01",
            issuer_role="release_ops_reviewer",
            issued_at="2026-06-01T10:30:00Z",
        )
        assert review["approval_state"] == "compatibility_review"
        assert review["release_gate_status"] == "hold"

        exception_rec = store.transition_approval(
            "lic-synth-st02-lifecycle",
            to_state="authorized_exception",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T11:00:00Z",
            expires_at="2026-06-20T00:00:00Z",
            rationale="Bounded remediation window while upstream replaces GPL-2.0+ header",
            exception_scope="linux-arm64:linked_library",
        )
        assert exception_rec["approval_state"] == "authorized_exception"
        assert exception_rec["release_gate_status"] == "hold"
        assert (
            store.evaluate_release_gate(
                "lic-synth-st02-lifecycle", evaluation_time_utc="2026-06-05T00:00:00Z"
            ).cleared
            is False
        )

        store.record_conclusion(
            "lic-synth-st02-lifecycle",
            concluded_expression="GPL-2.0-only",
            reviewer_id="counsel-synth-01",
            reviewer_role="legal_counsel",
            concluded_at="2026-06-05T09:00:00Z",
        )
        cleared = store.transition_approval(
            "lic-synth-st02-lifecycle",
            to_state="cleared",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-05T10:00:00Z",
            expires_at="2026-06-20T00:00:00Z",
        )
        assert cleared["approval_state"] == "cleared"
        assert cleared["release_gate_status"] == "cleared"

        # Active window boundaries: at issued_at and 1s before expires_at -> cleared.
        at_issued = store.evaluate_release_gate(
            "lic-synth-st02-lifecycle", evaluation_time_utc="2026-06-05T10:00:00Z"
        )
        before_expiry = store.evaluate_release_gate(
            "lic-synth-st02-lifecycle", evaluation_time_utc="2026-06-19T23:59:59Z"
        )
        # Before issued_at, at exact expiry, and after expiry -> fail closed to hold.
        before_issued = store.evaluate_release_gate(
            "lic-synth-st02-lifecycle", evaluation_time_utc="2026-06-05T09:59:59Z"
        )
        at_expiry = store.evaluate_release_gate(
            "lic-synth-st02-lifecycle", evaluation_time_utc="2026-06-20T00:00:00Z"
        )
        after_expiry = store.evaluate_release_gate(
            "lic-synth-st02-lifecycle", evaluation_time_utc="2026-06-20T00:00:01Z"
        )

        assert at_issued.cleared is True and at_issued.gate_status == "cleared"
        assert before_expiry.cleared is True and before_expiry.gate_status == "cleared"
        for expired_verdict in (before_issued, at_expiry, after_expiry):
            assert expired_verdict.cleared is False
            assert expired_verdict.gate_status == "hold"
            assert expired_verdict.reason_code == "expired_approval"

        # Revocation from cleared moves to terminal rejected (blocked).
        rejected = store.transition_approval(
            "lic-synth-st02-lifecycle",
            to_state="rejected",
            issuer_id="officer-synth-01",
            issuer_role="license_compliance_officer",
            issued_at="2026-06-10T00:00:00Z",
            rationale="Synthetic post-clearance revocation test",
        )
        assert rejected["approval_state"] == "rejected"
        assert rejected["release_gate_status"] == "blocked"
        assert [t["to_state"] for t in rejected["transition_history"]] == [
            "compatibility_review",
            "authorized_exception",
            "cleared",
            "rejected",
        ]
        assert rejected["declared_license"] == rec["declared_license"]
        assert rejected["detected_license"] == rec["detected_license"]
        assert rejected["source_lineage"] == rec["source_lineage"]


# --------------------------------------------------- 3. Disallowed transitions & negative controls


def _disallowed_transition_pairs() -> list[tuple[str, str]]:
    states = _SPEC_SNAPSHOT["approval_states"]
    allowed = {(t["from_state"], t["to_state"]) for t in _DOCUMENTED_TRANSITIONS}
    return [(src, dst) for src in states for dst in states if (src, dst) not in allowed]


_DISALLOWED_TRANSITIONS = _disallowed_transition_pairs()


def test_disallowed_transition_matrix_covers_all_17_invalid_edges() -> None:
    assert len(_DOCUMENTED_TRANSITIONS) == 8
    assert len(_DISALLOWED_TRANSITIONS) == 17


@pytest.mark.parametrize(
    "from_state,to_state",
    _DISALLOWED_TRANSITIONS,
    ids=[f"{f}__cannot_go_to__{t}" for f, t in _DISALLOWED_TRANSITIONS],
)
def test_every_disallowed_transition_fails_closed(from_state: str, to_state: str) -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)
    evidence_id = f"lic-synth-disallowed-{from_state}-{to_state}"
    rec = _base_record(
        spec,
        "lic-synth-0001",
        evidence_id=evidence_id,
        component_id=f"comp-disallowed-{from_state}-{to_state}",
    )

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        store.ingest(rec)
        _advance_to_state(store, evidence_id, from_state)
        before_snapshot = store.get(evidence_id)

        with pytest.raises(LicenseIntakeError) as exc_info:
            store.transition_approval(
                evidence_id,
                to_state=to_state,
                issuer_id="counsel-synth-01",
                issuer_role="legal_counsel",
                issued_at="2026-06-02T00:00:00Z",
                expires_at="2026-09-01T00:00:00Z",
                rationale="Disallowed transition test",
                exception_scope="linux-x86_64:bundled_distribution",
            )

    assert exc_info.value.code is LicenseErrorCode.INVALID_TRANSITION
    assert exc_info.value.to_sanitized_dict()["details"] == {}
    assert store.get(evidence_id) == before_snapshot


@pytest.mark.parametrize(
    "case", _NEGATIVE_GATE_CASES, ids=[c["case_id"] for c in _NEGATIVE_GATE_CASES]
)
def test_fixture_negative_gate_cases_fail_closed(case: dict[str, Any]) -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)

    guard1, guard2 = _offline_guard()
    with guard1, guard2:
        verdict = store.evaluate_release_gate(
            case["entry"], evaluation_time_utc=case["evaluation_time_utc"]
        )

    assert verdict.cleared is case["expected_cleared"]
    assert verdict.gate_status == case["expected_gate_status"]
    assert verdict.reason_code == case["expected_reason_code"]
    assert verdict.catalog_fact_preserved is True


def _valid_cleared_gate_entry() -> dict[str, Any]:
    return {
        "evidence_id": "lic-synth-st02-gate-base",
        "approval_state": "cleared",
        "concluded_license": {
            "expression": "MIT",
            "status": "concluded",
            "reviewer_id": "officer-synth-01",
            "reviewer_role": "license_compliance_officer",
            "concluded_at": "2026-06-01T11:30:00Z",
        },
        "approval": {
            "issuer_id": "officer-synth-01",
            "issuer_role": "license_compliance_officer",
            "issued_at": "2026-06-01T12:00:00Z",
            "expires_at": "2026-09-01T00:00:00Z",
        },
        "detected_license": {"license_text_present": True},
        "source_lineage": {
            "license_text_ref": "license-text://synthetic/comp-synth-perm-01/1.2.0/LICENSE.txt"
        },
    }


@pytest.mark.parametrize(
    "bad_state",
    ["unknown", "UNKNOWN", "", None, "auto_approved", "pending_clearance", "waived"],
)
def test_unknown_or_fabricated_approval_states_cannot_clear_gate(
    bad_state: str | None,
) -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)
    entry = _valid_cleared_gate_entry()
    entry["approval_state"] = bad_state

    verdict = store.evaluate_release_gate(entry, evaluation_time_utc="2026-06-15T00:00:00Z")
    assert verdict.cleared is False
    assert verdict.gate_status == "hold"
    assert verdict.reason_code == "unknown_approval_state"


def test_fake_entries_missing_issuer_unauthorized_role_and_bad_dates_cannot_clear() -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)

    # Control baseline clears cleanly.
    baseline = store.evaluate_release_gate(
        _valid_cleared_gate_entry(), evaluation_time_utc="2026-06-15T00:00:00Z"
    )
    assert baseline.cleared is True
    assert baseline.gate_status == "cleared"

    # Missing approval block, empty/whitespace issuer_id, or unauthorized role -> no clearance.
    no_approval = _valid_cleared_gate_entry()
    del no_approval["approval"]
    blank_issuer = _valid_cleared_gate_entry()
    blank_issuer["approval"]["issuer_id"] = "   "
    unauthorized_role_cases = []
    for role in ("collector_service", "automated_scanner", "release_ops_reviewer", None):
        item = _valid_cleared_gate_entry()
        item["approval"]["issuer_role"] = role
        unauthorized_role_cases.append(item)

    for entry in (no_approval, blank_issuer, *unauthorized_role_cases):
        verdict = store.evaluate_release_gate(entry, evaluation_time_utc="2026-06-15T00:00:00Z")
        assert verdict.cleared is False
        assert verdict.gate_status == "hold"
        assert verdict.reason_code == "missing_or_unauthorized_issuer"

    # Naive, non-UTC, missing, equal, or inverted expiry timestamps -> no clearance.
    for bad_expires in (
        None,
        "",
        "2026-09-01T00:00:00",
        "2026-09-01T00:00:00+02:00",
        "not-a-timestamp",
        "2026-06-01T12:00:00Z",
        "2026-05-01T00:00:00Z",
    ):
        entry = _valid_cleared_gate_entry()
        entry["approval"]["expires_at"] = bad_expires
        verdict = store.evaluate_release_gate(entry, evaluation_time_utc="2026-06-15T00:00:00Z")
        assert verdict.cleared is False
        assert verdict.gate_status == "hold"
        assert verdict.reason_code == "expired_approval"

    # Invalid evaluation_time_utc fails closed.
    for bad_eval in ("", "2026-06-15T00:00:00", "2026-06-15T00:00:00+02:00", "bad"):
        verdict = store.evaluate_release_gate(
            _valid_cleared_gate_entry(), evaluation_time_utc=bad_eval
        )
        assert verdict.cleared is False
        assert verdict.gate_status == "hold"
        assert verdict.reason_code == LicenseErrorCode.INVALID_TIMESTAMP.value

    # Obsolete or unasserted concluded_license expression cannot clear gate.
    for bad_expr in ("GPL-2.0+", "NOASSERTION", "Custom-Unverified-Notice-Example", ""):
        entry = _valid_cleared_gate_entry()
        entry["concluded_license"]["expression"] = bad_expr
        verdict = store.evaluate_release_gate(entry, evaluation_time_utc="2026-06-15T00:00:00Z")
        assert verdict.cleared is False
        assert verdict.gate_status == "hold"
        assert verdict.reason_code == "unresolved_concluded_license"

    # Missing license text or license_text_ref cannot clear gate.
    no_text = _valid_cleared_gate_entry()
    no_text["detected_license"]["license_text_present"] = False
    no_ref = _valid_cleared_gate_entry()
    no_ref["source_lineage"]["license_text_ref"] = None
    for entry in (no_text, no_ref):
        verdict = store.evaluate_release_gate(entry, evaluation_time_utc="2026-06-15T00:00:00Z")
        assert verdict.cleared is False
        assert verdict.gate_status == "hold"
        assert verdict.reason_code == "missing_license_text"


def test_transition_guards_for_issuer_role_timestamps_rationale_scope_and_unresolved_license() -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)
    store.ingest(_base_record(spec, "lic-synth-0001", evidence_id="lic-synth-st02-guards"))

    # Unknown evidence_id fails closed.
    with pytest.raises(LicenseIntakeError) as unknown_exc:
        store.transition_approval(
            "lic-synth-does-not-exist",
            to_state="compatibility_review",
            issuer_id="reviewer-synth-01",
            issuer_role="release_ops_reviewer",
            issued_at="2026-06-01T11:00:00Z",
        )
    assert unknown_exc.value.code is LicenseErrorCode.UNKNOWN_EVIDENCE

    # Missing/whitespace issuer fails closed.
    for bad_issuer in (None, "", "   "):
        with pytest.raises(LicenseIntakeError) as issuer_exc:
            store.transition_approval(
                "lic-synth-st02-guards",
                to_state="compatibility_review",
                issuer_id=bad_issuer,
                issuer_role="release_ops_reviewer",
                issued_at="2026-06-01T11:00:00Z",
            )
        assert issuer_exc.value.code is LicenseErrorCode.MISSING_ISSUER

    # Unauthorized roles rejected for evidence_pending -> compatibility_review and rejected.
    for bad_role in ("collector_service", "automated_scanner", None):
        with pytest.raises(LicenseIntakeError) as role_exc:
            store.transition_approval(
                "lic-synth-st02-guards",
                to_state="compatibility_review",
                issuer_id="actor-synth-01",
                issuer_role=bad_role,
                issued_at="2026-06-01T11:00:00Z",
            )
        assert role_exc.value.code is LicenseErrorCode.UNAUTHORIZED_ROLE

    with pytest.raises(LicenseIntakeError) as ops_reject_exc:
        store.transition_approval(
            "lic-synth-st02-guards",
            to_state="rejected",
            issuer_id="reviewer-synth-01",
            issuer_role="release_ops_reviewer",
            issued_at="2026-06-01T11:00:00Z",
            rationale="Ops reviewer cannot reject",
        )
    assert ops_reject_exc.value.code is LicenseErrorCode.UNAUTHORIZED_ROLE

    # Advance to compatibility_review.
    store.transition_approval(
        "lic-synth-st02-guards",
        to_state="compatibility_review",
        issuer_id="reviewer-synth-01",
        issuer_role="release_ops_reviewer",
        issued_at="2026-06-01T11:00:00Z",
    )

    # release_ops_reviewer cannot grant authorized_exception, cleared, or rejected.
    for restricted_target in ("authorized_exception", "cleared", "rejected"):
        with pytest.raises(LicenseIntakeError) as ops_exc:
            store.transition_approval(
                "lic-synth-st02-guards",
                to_state=restricted_target,
                issuer_id="reviewer-synth-01",
                issuer_role="release_ops_reviewer",
                issued_at="2026-06-01T11:15:00Z",
                expires_at="2026-09-01T00:00:00Z",
                rationale="Ops reviewer unauthorized",
                exception_scope="linux-x86_64:bundled_distribution",
            )
        assert ops_exc.value.code is LicenseErrorCode.UNAUTHORIZED_ROLE

    # Missing/non-UTC/inverted timestamps fail closed.
    with pytest.raises(LicenseIntakeError) as missing_exp_exc:
        store.transition_approval(
            "lic-synth-st02-guards",
            to_state="authorized_exception",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T11:15:00Z",
            expires_at=None,
            rationale="Missing expiry",
            exception_scope="linux-x86_64:bundled_distribution",
        )
    assert missing_exp_exc.value.code is LicenseErrorCode.MISSING_TIMESTAMP

    with pytest.raises(LicenseIntakeError) as order_exc:
        store.transition_approval(
            "lic-synth-st02-guards",
            to_state="authorized_exception",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T11:15:00Z",
            expires_at="2026-06-01T11:15:00Z",
            rationale="Zero-length window",
            exception_scope="linux-x86_64:bundled_distribution",
        )
    assert order_exc.value.code is LicenseErrorCode.INVALID_TIMESTAMP_ORDER

    # Missing rationale or exception_scope fails closed.
    with pytest.raises(LicenseIntakeError) as scope_exc:
        store.transition_approval(
            "lic-synth-st02-guards",
            to_state="authorized_exception",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T11:15:00Z",
            expires_at="2026-07-01T00:00:00Z",
            rationale="Valid rationale",
            exception_scope="   ",
        )
    assert scope_exc.value.code is LicenseErrorCode.INVALID_SCHEMA

    with pytest.raises(LicenseIntakeError) as rat_exc:
        store.transition_approval(
            "lic-synth-st02-guards",
            to_state="rejected",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-01T11:15:00Z",
            rationale="   ",
        )
    assert rat_exc.value.code is LicenseErrorCode.MISSING_RATIONALE

    # Recording NOASSERTION or obsolete expression keeps concluded_license=unknown & blocks clear.
    unasserted = store.record_conclusion(
        "lic-synth-st02-guards",
        concluded_expression="NOASSERTION",
        reviewer_id="officer-synth-01",
        reviewer_role="license_compliance_officer",
        concluded_at="2026-06-01T11:20:00Z",
    )
    assert unasserted["concluded_license"]["status"] == "unknown"
    assert unasserted["release_gate_status"] == "hold"

    with pytest.raises(LicenseIntakeError) as unresolved_exc:
        store.transition_approval(
            "lic-synth-st02-guards",
            to_state="cleared",
            issuer_id="officer-synth-01",
            issuer_role="license_compliance_officer",
            issued_at="2026-06-01T11:30:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )
    assert unresolved_exc.value.code is LicenseErrorCode.UNRESOLVED_LICENSE


def test_expired_authorized_exception_at_exact_boundary_cannot_clear() -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)
    store.ingest(_base_record(spec, "lic-synth-0005", evidence_id="lic-synth-st02-exp-edge"))
    store.transition_approval(
        "lic-synth-st02-exp-edge",
        to_state="compatibility_review",
        issuer_id="reviewer-synth-01",
        issuer_role="release_ops_reviewer",
        issued_at="2026-06-01T10:00:00Z",
    )
    store.transition_approval(
        "lic-synth-st02-exp-edge",
        to_state="authorized_exception",
        issuer_id="counsel-synth-01",
        issuer_role="legal_counsel",
        issued_at="2026-06-01T11:00:00Z",
        expires_at="2026-06-10T00:00:00Z",
        rationale="Short exception boundary check",
        exception_scope="linux-arm64:linked_library",
    )
    store.record_conclusion(
        "lic-synth-st02-exp-edge",
        concluded_expression="GPL-2.0-only",
        reviewer_id="counsel-synth-01",
        reviewer_role="legal_counsel",
        concluded_at="2026-06-09T12:00:00Z",
    )
    with pytest.raises(LicenseIntakeError) as exp_exc:
        store.transition_approval(
            "lic-synth-st02-exp-edge",
            to_state="cleared",
            issuer_id="counsel-synth-01",
            issuer_role="legal_counsel",
            issued_at="2026-06-10T00:00:00Z",
            expires_at="2026-09-01T00:00:00Z",
        )
    assert exp_exc.value.code is LicenseErrorCode.EXPIRED_APPROVAL
    assert store.get("lic-synth-st02-exp-edge")["approval_state"] == "authorized_exception"
    assert store.get("lic-synth-st02-exp-edge")["release_gate_status"] == "hold"


# --------------------------------------------------- 4. Package invariants & boundaries


def test_component_platform_isolation_three_collections_and_compute_opt_in_posture() -> None:
    spec = _load_spec()
    store = InMemoryLicenseIntakeStore(spec)

    linux_rec = _base_record(
        spec, "lic-synth-0001", evidence_id="lic-synth-st02-linux", platform="linux-x86_64"
    )
    darwin_rec = _base_record(
        spec, "lic-synth-0001", evidence_id="lic-synth-st02-darwin", platform="darwin-arm64"
    )
    compute_rec = _base_record(
        spec, "lic-synth-0007", evidence_id="lic-synth-st02-compute"
    )

    store.ingest(linux_rec)
    store.ingest(darwin_rec)
    store.ingest(compute_rec)

    # Clearing linux-x86_64 leaves darwin-arm64 of the same component/version on hold.
    _advance_to_state(store, "lic-synth-st02-linux", "cleared", concluded_expression="MIT")
    assert (
        store.evaluate_release_gate(
            "lic-synth-st02-linux", evaluation_time_utc="2026-06-15T00:00:00Z"
        ).cleared
        is True
    )
    darwin_verdict = store.evaluate_release_gate(
        "lic-synth-st02-darwin", evaluation_time_utc="2026-06-15T00:00:00Z"
    )
    assert darwin_verdict.cleared is False
    assert darwin_verdict.gate_status == "hold"
    assert darwin_verdict.reason_code == "approval_not_cleared"

    # Optional compute component retains compute_opt_in_required=True even if cleared.
    cleared_compute = _advance_to_state(
        store, "lic-synth-st02-compute", "cleared", concluded_expression="LGPL-2.1-only"
    )
    assert cleared_compute["compute_opt_in_required"] is True
    assert cleared_compute["distribution_use"] == "compute_worker_optional"
    assert cleared_compute["source_collection"] == "software_catalog"

    # Three-collection boundary & forbidden user_data/secret keys fail closed.
    for bad_collection in ("user_data", "hardware_catalog"):
        bad_rec = _base_record(
            spec,
            "lic-synth-0001",
            evidence_id=f"lic-synth-st02-col-{bad_collection}",
            component_id=f"comp-st02-col-{bad_collection}",
        )
        bad_rec["source_collection"] = bad_collection
        with pytest.raises(LicenseIntakeError) as col_exc:
            store.ingest(bad_rec)
        assert col_exc.value.code is LicenseErrorCode.COLLECTION_BOUNDARY_VIOLATION

    for forbidden_key in ("tenant_id", "device_id", "installation_id", "serial_number", "user_id"):
        poisoned = _base_record(
            spec,
            "lic-synth-0001",
            evidence_id=f"lic-synth-st02-forb-{forbidden_key}",
            component_id=f"comp-st02-forb-{forbidden_key}",
        )
        poisoned["source_lineage"][forbidden_key] = "synthetic-forbidden-placeholder"
        with pytest.raises(LicenseIntakeError) as forb_exc:
            store.ingest(poisoned)
        assert forb_exc.value.code is LicenseErrorCode.FORBIDDEN_PAYLOAD_FIELD


# --------------------------------------------------- 5. Scoped report & unexercised capabilities


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay ST02 transition & gate checks in memory with zero pinned mutations."""
    pinned_paths = {
        "licenses_doc": DOC_PATH,
        "licenses_fixture": FIXTURE_PATH,
        "parent_t01_module": PARENT_MODULE_PATH,
        "parent_t01_tests": PARENT_TEST_PATH,
        "sibling_st01_tests": SIBLING_ST01_PATH,
    }
    pre_hashes = {name: _sha256_hex(path) for name, path in pinned_paths.items()}

    spec = _load_spec()
    transition_results: list[dict[str, Any]] = []
    for from_state, to_state, role, rule in _TRANSITION_ROLE_CASES:
        store = InMemoryLicenseIntakeStore(spec)
        eid = f"lic-synth-report-{from_state}-{to_state}-{role}"
        rec = _base_record(
            spec,
            "lic-synth-0001",
            evidence_id=eid,
            component_id=f"comp-report-{from_state}-{to_state}-{role}",
        )
        store.ingest(rec)
        _advance_to_state(store, eid, from_state)
        if rule["requires_concluded_license"]:
            store.record_conclusion(
                eid,
                concluded_expression="MIT",
                reviewer_id="officer-synth-01",
                reviewer_role="license_compliance_officer",
                concluded_at="2026-06-01T11:45:00Z",
            )
        kwargs: dict[str, Any] = {
            "to_state": to_state,
            "issuer_id": f"{role}-synth-01",
            "issuer_role": role,
            "issued_at": "2026-06-01T12:15:00Z",
        }
        if rule["requires_expiry"]:
            kwargs["expires_at"] = "2026-08-15T00:00:00Z"
        if to_state in ("authorized_exception", "rejected"):
            kwargs["rationale"] = f"Report check for {from_state} -> {to_state}"
        if to_state == "authorized_exception":
            kwargs["exception_scope"] = "linux-x86_64:bundled_distribution"
        updated = store.transition_approval(eid, **kwargs)
        transition_results.append(
            {
                "from_state": from_state,
                "to_state": to_state,
                "role": role,
                "passed": updated["approval_state"] == to_state,
            }
        )

    negative_gate_results: list[dict[str, Any]] = []
    gate_store = InMemoryLicenseIntakeStore(spec)
    for case in spec["negative_gate_cases"]:
        verdict = gate_store.evaluate_release_gate(
            case["entry"], evaluation_time_utc=case["evaluation_time_utc"]
        )
        passed = (
            verdict.cleared is case["expected_cleared"]
            and verdict.gate_status == case["expected_gate_status"]
            and verdict.reason_code == case["expected_reason_code"]
        )
        negative_gate_results.append({"case_id": case["case_id"], "passed": passed})

    post_hashes = {name: _sha256_hex(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_passed": all(r["passed"] for r in transition_results)
        and all(r["passed"] for r in negative_gate_results),
        "exercised": {
            "approval_states": len(spec["approval_states"]),
            "documented_transitions": len(spec["approval_transitions"]),
            "documented_transition_role_cases": len(transition_results),
            "disallowed_transitions": len(_DISALLOWED_TRANSITIONS),
            "negative_gate_cases": len(negative_gate_results),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_explicit_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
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
    assert report["operational_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "approval_states": 5,
        "documented_transitions": 8,
        "documented_transition_role_cases": 17,
        "disallowed_transitions": 17,
        "negative_gate_cases": 4,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 4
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
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
