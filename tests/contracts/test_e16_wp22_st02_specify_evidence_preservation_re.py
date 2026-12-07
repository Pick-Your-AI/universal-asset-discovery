"""Offline stdlib-only contract verification suite for UAD-E16-WP22-T01-ST02 (#1300).

Independently verifies non-sensitive evidence provenance, UTC timestamp causal
ordering, explicit unverified-field accounting, hash-chained custody receipts,
pre-action authorization, and operator-gated credential/key renewal across:
  - ``docs/security/incident-response.md`` (pinned policy & ST02 contract)
  - ``tests/fixtures/security/incident-response.json`` (synthetic dossiers)
  - ``docs/security/e16_wp22_incident_triage_control_and_communication_requir.py``
    (parent T01 triage, custody, authorization, and communication validator)
  - ``docs/security/test_e16_wp22_incident_triage_control_and_communication_requir.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp22_st01_design_incident_decision_matrix.py``
    (sibling ST01 decision matrix test suite)

Package-specific invariants verified:
  - Evidence items record only non-sensitive identifiers and provenance
    lineage inside ``user_data``, with timezone-aware UTC timestamps ordered
    ``observed_at <= collected_at <= preserved_at``, zero credential contents,
    and explicit ``unverified_fields`` / ``verification_status: "unverified"``.
  - Hash-chained custody receipts maintain contiguous ``sequence`` starting at
    ``1``, matching ``artifact_sha256``, role handoff continuity, non-decreasing
    UTC timestamps at or after ``collected_at``, ``"genesis"`` anchor, exact
    ``sha256(canonical_json(prev_receipt))`` links, and storage restricted to
    ``encrypted_evidence_vault``.
  - Production actions require prior custody receipts (``receipt_ts <=
    executed_at``) and ``authorized_at <= executed_at``; credential and key
    actions (``rotate_kms_key``, ``revoke_collector_credential``,
    ``reissue_collector_identity``) require ``operator_authority_verified: true``,
    an authorized approver role, and a non-empty ``signed_opt_in_ref``.
  - Three-collection boundaries (``user_data``, ``hardware_catalog``,
    ``software_catalog``), passive-vs-compute opt-in separation
    (``passive_discovery_only: true``, ``operational_approval_granted: false``),
    and explicit unexercised-capability reporting (``not_run``, ``unknown``,
    ``not_supported``) hold without mutating receipts, fixtures, or docs.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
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

WORK_ITEM_ID = "UAD-E16-WP22-T01-ST02"
ISSUE_NUMBER = 1300
PARENT_WORK_ITEM_ID = "UAD-E16-WP22-T01"
PARENT_ISSUE_NUMBER = 1224
SIBLING_WORK_ITEM_ID = "UAD-E16-WP22-T01-ST01"
SIBLING_ISSUE_NUMBER = 1299
WP_ID = "UAD-E16-WP22"
WP_ISSUE_NUMBER = 1208

PACKAGE_INVARIANT = (
    "Capture non-sensitive identifiers, hash-chained custody receipts, and prior "
    "authorization before production actions; rotate credentials and KMS keys "
    "only with verified operator authority while keeping evidence inside "
    "user_data, unverified fields explicit, and passive discovery separated "
    "from compute participation."
)

THIS_TEST_PATH = Path(__file__).resolve()
PARENT_MODULE_KEY = "uad_e16_wp22_st02_incident_response"
PARENT_TESTS_KEY = "uad_e16_wp22_st02_parent_tests"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp22_incident_triage_control_and_communication_requir.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp22_incident_triage_control_and_communication_requir.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp22_st01_design_incident_decision_matrix.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "incident-response.json"
DOC_PATH = ROOT / "docs" / "security" / "incident-response.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP22-T01-ST02.md"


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
T01_TESTS = _load_unique_module(PARENT_TESTS_KEY, PARENT_TEST_PATH)

IncidentPolicyError = T01_MOD.IncidentPolicyError
IncidentPolicyErrorCode = T01_MOD.IncidentPolicyErrorCode
DEFAULT_FORBIDDEN_EVIDENCE_KEYS = T01_MOD.DEFAULT_FORBIDDEN_EVIDENCE_KEYS
PRODUCTION_CREDENTIAL_ACTIONS = T01_MOD.PRODUCTION_CREDENTIAL_ACTIONS
PRODUCTION_GATED_ACTIONS = T01_MOD.PRODUCTION_GATED_ACTIONS
RAW_SECRET_PATTERNS = T01_MOD.RAW_SECRET_PATTERNS
compute_receipt_sha256 = T01_MOD.compute_receipt_sha256
evaluate_incident_dossier = T01_MOD.evaluate_incident_dossier
parse_utc_timestamp = T01_MOD.parse_utc_timestamp
scan_for_credential_contents = T01_MOD.scan_for_credential_contents
validate_communications = T01_MOD.validate_communications
validate_evidence_and_custody = T01_MOD.validate_evidence_and_custody
validate_production_authorizations = T01_MOD.validate_production_authorizations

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
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

ALLOWED_OPERATOR_APPROVERS: tuple[str, ...] = (
    "platform_operator",
    "platform_kms_custodian",
    "platform_security_lead",
    "incident_commander",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-ENCRYPTED-EVIDENCE-VAULT-STORAGE",
        "area": "live_encrypted_evidence_vault_persistence",
        "status": "not_run",
        "detail": (
            "No live encrypted evidence vault service or external WORM storage "
            "executes offline; hash-chained custody receipts are verified in "
            "memory against synthetic dossiers."
        ),
        "evidence_ref": "docs/security/incident-response.md",
        "contract_keyword": "encrypted_evidence_vault",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-KMS-ROTATION-AND-KEYSTORE-REVOCATION",
        "area": "live_kms_key_rotation_and_collector_revocation",
        "status": "not_run",
        "detail": (
            "No live Cloud KMS key-version rotation or endpoint collector OS "
            "keystore revocation executes offline; operator-authority gating "
            "is verified with synthetic ProductionAuthorization records."
        ),
        "evidence_ref": "docs/security/incident-response.md",
        "contract_keyword": "operator_authority_verified: true",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RLS-CONTAINMENT-FREEZE",
        "area": "live_postgresql_rls_and_export_freeze",
        "status": "not_run",
        "detail": (
            "No live PostgreSQL cluster or Row-Level Security export freeze "
            "runs in offline stdlib verification; user_data vs catalog "
            "boundaries are verified on synthetic dossier records."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-REACTIVATION",
        "area": "passive_discovery_vs_compute_opt_in_reactivation",
        "status": "not_supported",
        "detail": (
            "Incident containment pauses compute participation and offline "
            "verification never grants operational approval or enables compute "
            "execution (passive_discovery_only=true, operational_approval_granted=false)."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "capabilities.compute_participation",
    },
    {
        "capability_id": "UNEXERCISED-UNCORROBORATED-FORENSIC-ATTRIBUTION",
        "area": "uncorroborated_tamper_and_clone_attribution",
        "status": "unknown",
        "detail": (
            "Unverified incident claims (such as suspected host clone origin, "
            "notification sender authenticity, or external egress scope) remain "
            "explicitly unverified/unknown in offline verification."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "Unknown revisions remain unknown until evidenced.",
    },
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def _offline_guard():
    return (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline only")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    )


def _get_exercise(exercise_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    fixture = _load_fixture()
    for ex in fixture["paper_exercises"]:
        if ex["exercise_id"] == exercise_id:
            return copy.deepcopy(ex), fixture
    raise KeyError(exercise_id)


def _rechain_receipts(receipts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recompute previous_receipt_sha256 links across a synthetic receipt list."""
    chained = copy.deepcopy(receipts)
    for idx, rcpt in enumerate(chained):
        rcpt["previous_receipt_sha256"] = (
            "genesis" if idx == 0 else compute_receipt_sha256(chained[idx - 1])
        )
    return chained


# ------------------------------------------- 1. layout, stdlib purity & doc-sync


def test_layout_stdlib_purity_and_synthetic_hygiene() -> None:
    for path in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel / "__init__.py").exists(), f"unexpected __init__.py in {rel}"
    assert not (ROOT / "db").exists(), "forbidden top-level db/ directory present"

    assert PARENT_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_MODULE_KEY] is T01_MOD
    assert PARENT_TESTS_KEY in sys.modules
    assert sys.modules[PARENT_TESTS_KEY] is T01_TESTS

    parent_imports = _top_level_imports(PARENT_MODULE_PATH)
    assert not (parent_imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(
        parent_imports & FORBIDDEN_RUNTIME_IMPORTS
    )

    test_imports = _top_level_imports(THIS_TEST_PATH)
    assert test_imports <= ALLOWED_TEST_IMPORTS, sorted(test_imports - ALLOWED_TEST_IMPORTS)

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    raw_doc = _load_doc()
    for rx, label in RAW_SECRET_PATTERNS:
        assert not rx.search(raw_fixture), f"fixture matched secret pattern: {label}"
        assert not rx.search(raw_doc), f"doc matched secret pattern: {label}"

    fixture = _load_fixture()
    assert WORK_ITEM_ID in fixture["issue_refs"]
    assert PARENT_WORK_ITEM_ID in fixture["issue_refs"]
    assert SIBLING_WORK_ITEM_ID in fixture["issue_refs"]
    assert fixture["source_collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    # Parent T01 fixture and doc-sync invariants remain intact.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_forbidden_keys()
    T01_TESTS.test_doc_sync_incident_classes_matches_fixture()
    T01_TESTS.test_doc_sync_severity_matrix_matches_fixture()
    T01_TESTS.test_doc_sync_state_transitions_matches_fixture()
    T01_TESTS.test_doc_sync_communication_channels_matches_fixture()


def test_st02_doc_contract_clauses_and_links_intact() -> None:
    doc = _load_doc()
    for required_phrase in (
        WORK_ITEM_ID,
        f"#{ISSUE_NUMBER}",
        "observed_at <= collected_at <= preserved_at",
        'verification_status: "unverified"',
        'previous_receipt_sha256 = "genesis"',
        'storage_channel: "encrypted_evidence_vault"',
        "custody_digest_mismatch",
        "operator_authority_verified: true",
        "signed_opt_in_ref",
        "authorized_at <= executed_at",
        "credential_content_forbidden_in_evidence",
        "paused_by_containment",
    ):
        assert required_phrase in doc, f"missing ST02 clause in doc: {required_phrase}"

    for action in sorted(PRODUCTION_GATED_ACTIONS):
        assert action in doc, f"missing gated production action in doc: {action}"

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"


# ------------------- 2. positive evidence preservation, custody & renewal cases


_SNAPSHOT = _load_fixture()
_ALL_EXERCISES = [
    *_SNAPSHOT["paper_exercises"],
    *_SNAPSHOT["st01_decision_matrix_tabletops"]["positive_tabletops"],
]


@pytest.mark.parametrize(
    "dossier",
    _ALL_EXERCISES,
    ids=[d["exercise_id"] for d in _ALL_EXERCISES],
)
def test_all_synthetic_dossiers_preserve_provenance_custody_and_operator_renewal(
    dossier: dict[str, Any],
) -> None:
    policy = _load_fixture()
    sock_patch, conn_patch = _offline_guard()
    with sock_patch, conn_patch:
        summary = evaluate_incident_dossier(copy.deepcopy(dossier), policy)
        custody_index = validate_evidence_and_custody(dossier["evidence_items"])
        validate_production_authorizations(
            dossier["production_authorizations"],
            custody_index,
            incident_id=dossier["incident_id"],
        )

    assert summary["final_state"] == "CLOSED"
    assert summary["evidence_count"] == len(dossier["evidence_items"])
    assert summary["custody_receipt_count"] == len(custody_index)

    for item in dossier["evidence_items"]:
        assert item["collection"] == "user_data"
        assert scan_for_credential_contents(item) == []
        observed = parse_utc_timestamp(item["observed_at"], "observed_at")
        collected = parse_utc_timestamp(item["collected_at"], "collected_at")
        preserved = parse_utc_timestamp(item["preserved_at"], "preserved_at")
        assert observed <= collected <= preserved
        assert item["unverified_fields"], item["evidence_id"]
        assert item["verification_status"] == "unverified"

        receipts = item["custody_receipts"]
        assert receipts[0]["previous_receipt_sha256"] == "genesis"
        for idx, receipt in enumerate(receipts):
            assert receipt["sequence"] == idx + 1
            assert receipt["artifact_sha256"] == item["artifact_sha256"]
            assert receipt["storage_channel"] == "encrypted_evidence_vault"
            rcpt_ts = parse_utc_timestamp(receipt["timestamp"], "receipt.timestamp")
            assert rcpt_ts >= collected
            if idx > 0:
                prev = receipts[idx - 1]
                assert receipt["from_custodian_role"] == prev["to_custodian_role"]
                assert rcpt_ts >= parse_utc_timestamp(prev["timestamp"], "prev.timestamp")
                assert receipt["previous_receipt_sha256"] == compute_receipt_sha256(prev)

    for auth in dossier["production_authorizations"]:
        assert scan_for_credential_contents(auth) == []
        auth_ts = parse_utc_timestamp(auth["authorized_at"], "authorized_at")
        exec_ts = parse_utc_timestamp(auth["executed_at"], "executed_at")
        assert auth_ts <= exec_ts
        for rid in auth["custody_receipt_ids"]:
            _, rcpt_ts = custody_index[rid]
            assert rcpt_ts <= exec_ts
        if auth.get("environment") == "production" or auth["action"] in PRODUCTION_CREDENTIAL_ACTIONS:
            assert auth["operator_authority_verified"] is True
            assert auth["approved_by_role"] in ALLOWED_OPERATOR_APPROVERS
            assert str(auth["signed_opt_in_ref"]).strip()


def test_exact_timestamp_boundaries_verified_empty_unverified_and_utc_offset_succeed() -> None:
    dossier, policy = _get_exercise("exercise_tampered_backup_notification")
    item = dossier["evidence_items"][0]

    # Exact timestamp equality observed_at == collected_at == preserved_at == receipt[0].timestamp
    # and +00:00 UTC offset representation, plus verified status with empty unverified_fields.
    exact_utc = "2026-12-02T02:04:00+00:00"
    item["observed_at"] = exact_utc
    item["collected_at"] = exact_utc
    item["preserved_at"] = exact_utc
    item["verification_status"] = "verified"
    item["unverified_fields"] = []
    item["custody_receipts"][0]["timestamp"] = exact_utc
    item["custody_receipts"] = _rechain_receipts(item["custody_receipts"])

    # Exact boundary authorized_at == executed_at == referenced receipt timestamp.
    rcpt_3_ts = item["custody_receipts"][2]["timestamp"]
    dossier["production_authorizations"][1]["authorized_at"] = rcpt_3_ts
    dossier["production_authorizations"][1]["executed_at"] = rcpt_3_ts

    sock_patch, conn_patch = _offline_guard()
    with sock_patch, conn_patch:
        summary = evaluate_incident_dossier(dossier, policy)
    assert summary["final_state"] == "CLOSED"


@pytest.mark.parametrize("action", sorted(PRODUCTION_CREDENTIAL_ACTIONS))
@pytest.mark.parametrize("approver_role", ALLOWED_OPERATOR_APPROVERS)
def test_credential_and_key_actions_succeed_with_every_authorized_operator_role(
    action: str,
    approver_role: str,
) -> None:
    dossier, _ = _get_exercise("exercise_tampered_backup_notification")
    custody_index = validate_evidence_and_custody(dossier["evidence_items"])
    auth = copy.deepcopy(dossier["production_authorizations"][1])
    auth["action"] = action
    auth["approved_by_role"] = approver_role
    auth["operator_authority_verified"] = True
    auth["signed_opt_in_ref"] = f"optin-synthetic-{action}-{approver_role}"

    validate_production_authorizations(
        [auth],
        custody_index,
        incident_id=dossier["incident_id"],
    )


def test_non_production_non_credential_action_succeeds_with_prior_custody() -> None:
    dossier, _ = _get_exercise("exercise_suspected_exposure_dossier")
    custody_index = validate_evidence_and_custody(dossier["evidence_items"])
    nonprod_auth = {
        "authorization_id": "auth-synthetic-nonprod-freeze-01",
        "incident_id": dossier["incident_id"],
        "action": "freeze_tenant_exports",
        "environment": "staging",
        "requested_by_role": "security_oncall_responder",
        "approved_by_role": "security_oncall_responder",
        "operator_authority_verified": False,
        "signed_opt_in_ref": "",
        "custody_receipt_ids": ["ev-synthetic-exp-001-rcpt-02"],
        "authorized_at": "2026-12-03T14:18:00Z",
        "executed_at": "2026-12-03T14:20:00Z",
    }
    validate_production_authorizations(
        [nonprod_auth],
        custody_index,
        incident_id=dossier["incident_id"],
    )


# ------------------------------------ 3. negative controls: evidence & secrets


@pytest.mark.parametrize("forbidden_key", sorted(DEFAULT_FORBIDDEN_EVIDENCE_KEYS))
def test_every_forbidden_evidence_key_rejected_even_when_nested(forbidden_key: str) -> None:
    dossier, _ = _get_exercise("exercise_duplicate_enrollment")
    item = dossier["evidence_items"][0]
    item["custody_receipts"][0]["metadata"] = {forbidden_key: "synthetic-placeholder-value"}
    item["custody_receipts"] = _rechain_receipts(item["custody_receipts"])

    with pytest.raises(IncidentPolicyError) as exc_info:
        validate_evidence_and_custody([item])
    assert exc_info.value.code is IncidentPolicyErrorCode.CREDENTIAL_CONTENT_FORBIDDEN_IN_EVIDENCE
    assert exc_info.value.to_sanitized_dict()["details"] == {}


@pytest.mark.parametrize(
    "secret_sample",
    [
        "-----BEGIN EC PRIVATE KEY-----",
        "AKIA" + "0123456789ABCDEF",
        "ghp_" + ("a" * 24),
        "xoxb-" + ("12345-" * 3),
        "sk_live_" + ("a" * 16),
        "rk_live_" + ("b" * 16),
        "AIza" + ("A" * 24),
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.signaturepart123",
        "ssh-ed25519 AAAA" + ("B" * 24),
        "password=placeholder_not_real",
        "client_secret: example_not_real",
    ],
)
def test_inline_secret_patterns_rejected_in_evidence_and_communications(secret_sample: str) -> None:
    dossier, policy = _get_exercise("exercise_suspected_exposure_dossier")
    bad_evidence = copy.deepcopy(dossier["evidence_items"])
    bad_evidence[0]["notes"] = f"diagnostic sample {secret_sample}"
    with pytest.raises(IncidentPolicyError) as exc_ev:
        validate_evidence_and_custody(bad_evidence)
    assert exc_ev.value.code is IncidentPolicyErrorCode.CREDENTIAL_CONTENT_FORBIDDEN_IN_EVIDENCE

    channels = {c["channel_id"]: c for c in policy["communication_channels"]}
    inc_class = {c["incident_class"]: c for c in policy["incident_classes"]}[
        dossier["incident_class"]
    ]
    bad_comms = copy.deepcopy(dossier["communications"])
    bad_comms[0]["summary"] = f"leaked sample {secret_sample}"
    with pytest.raises(IncidentPolicyError) as exc_comm:
        validate_communications(
            bad_comms,
            channels=channels,
            incident_class_row=inc_class,
        )
    assert exc_comm.value.code is IncidentPolicyErrorCode.CREDENTIAL_CONTENT_FORBIDDEN_IN_EVIDENCE


def test_missing_or_malformed_evidence_provenance_fails_closed() -> None:
    with pytest.raises(IncidentPolicyError) as exc_empty:
        validate_evidence_and_custody([])
    assert exc_empty.value.code is IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE

    base_dossier, _ = _get_exercise("exercise_duplicate_enrollment")
    base_item = base_dossier["evidence_items"][0]

    mutations: list[dict[str, Any]] = [
        {"evidence_id": "   "},
        {"tenant_id": "not-a-uuid"},
        {"device_id": "bad-device-uuid"},
        {"artifact_sha256": "md5:deadbeef"},
        {"artifact_sha256": "sha256:" + ("G" * 64)},
        {
            "source_id": "",
            "source_record_id": "",
            "observation_id": "",
            "backup_manifest_id": "",
            "enrollment_id": "",
            "key_ref": "",
        },
    ]
    for patch in mutations:
        bad = copy.deepcopy(base_item)
        bad.update(patch)
        with pytest.raises(IncidentPolicyError) as exc_info:
            validate_evidence_and_custody([bad])
        assert exc_info.value.code is IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE, patch


def test_evidence_timestamp_ordering_and_timezone_violations_fail_closed() -> None:
    base_dossier, _ = _get_exercise("exercise_duplicate_enrollment")
    base_item = base_dossier["evidence_items"][0]

    # Non-UTC offsets and naive timestamps on evidence items.
    for ts_field in ("observed_at", "collected_at", "preserved_at"):
        for bad_ts in ("", "2026-12-01T10:00:00", "2026-12-01T10:00:00+02:00", "invalid"):
            bad = copy.deepcopy(base_item)
            bad[ts_field] = bad_ts
            with pytest.raises(IncidentPolicyError) as exc_info:
                validate_evidence_and_custody([bad])
            assert exc_info.value.code is IncidentPolicyErrorCode.INVALID_TIMESTAMP

    # Causal inversions: observed_at > collected_at and collected_at > preserved_at.
    inv_obs = copy.deepcopy(base_item)
    inv_obs["observed_at"] = "2026-12-01T10:02:01Z"
    with pytest.raises(IncidentPolicyError) as exc_obs:
        validate_evidence_and_custody([inv_obs])
    assert exc_obs.value.code is IncidentPolicyErrorCode.INVALID_TIMESTAMP

    inv_col = copy.deepcopy(base_item)
    inv_col["preserved_at"] = "2026-12-01T10:01:59Z"
    with pytest.raises(IncidentPolicyError) as exc_col:
        validate_evidence_and_custody([inv_col])
    assert exc_col.value.code is IncidentPolicyErrorCode.INVALID_TIMESTAMP

    # Receipt timestamp preceding collected_at.
    early_rcpt = copy.deepcopy(base_item)
    early_rcpt["custody_receipts"][0]["timestamp"] = "2026-12-01T10:01:59Z"
    with pytest.raises(IncidentPolicyError) as exc_rcpt:
        validate_evidence_and_custody([early_rcpt])
    assert exc_rcpt.value.code is IncidentPolicyErrorCode.INVALID_TIMESTAMP


def test_unverified_fields_must_be_explicit_and_never_claimed_verified() -> None:
    base_dossier, _ = _get_exercise("exercise_tampered_backup_notification")
    base_item = base_dossier["evidence_items"][0]

    missing_key = copy.deepcopy(base_item)
    del missing_key["unverified_fields"]
    with pytest.raises(IncidentPolicyError) as exc_missing:
        validate_evidence_and_custody([missing_key])
    assert exc_missing.value.code is IncidentPolicyErrorCode.UNVERIFIED_FIELDS_NOT_EXPLICIT

    wrong_type = copy.deepcopy(base_item)
    wrong_type["unverified_fields"] = "notification_sender_authenticity"
    with pytest.raises(IncidentPolicyError) as exc_type:
        validate_evidence_and_custody([wrong_type])
    assert exc_type.value.code is IncidentPolicyErrorCode.UNVERIFIED_FIELDS_NOT_EXPLICIT

    claimed_verified = copy.deepcopy(base_item)
    claimed_verified["verification_status"] = "verified"
    with pytest.raises(IncidentPolicyError) as exc_ver:
        validate_evidence_and_custody([claimed_verified])
    assert exc_ver.value.code is IncidentPolicyErrorCode.UNVERIFIED_FIELDS_NOT_EXPLICIT


# ------------------------------------ 4. negative controls: custody & renewal


def test_custody_chain_negative_controls_fail_closed() -> None:
    base_dossier, _ = _get_exercise("exercise_duplicate_enrollment")
    base_item = base_dossier["evidence_items"][0]

    # Empty custody_receipts
    no_rcpts = copy.deepcopy(base_item)
    no_rcpts["custody_receipts"] = []
    with pytest.raises(IncidentPolicyError) as exc_none:
        validate_evidence_and_custody([no_rcpts])
    assert exc_none.value.code is IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN

    # Duplicate receipt_id across receipts
    dup_id = copy.deepcopy(base_item)
    dup_id["custody_receipts"][1]["receipt_id"] = dup_id["custody_receipts"][0]["receipt_id"]
    with pytest.raises(IncidentPolicyError) as exc_dup:
        validate_evidence_and_custody([dup_id])
    assert exc_dup.value.code is IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN

    # Evidence ID mismatch inside receipt
    wrong_ev = copy.deepcopy(base_item)
    wrong_ev["custody_receipts"][0]["evidence_id"] = "ev-other-999"
    with pytest.raises(IncidentPolicyError) as exc_ev:
        validate_evidence_and_custody([wrong_ev])
    assert exc_ev.value.code is IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN

    # Sequence starting at 0 or skipped
    bad_seq = copy.deepcopy(base_item)
    bad_seq["custody_receipts"][0]["sequence"] = 0
    with pytest.raises(IncidentPolicyError) as exc_seq:
        validate_evidence_and_custody([bad_seq])
    assert exc_seq.value.code is IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN

    # First receipt missing genesis anchor
    bad_genesis = copy.deepcopy(base_item)
    bad_genesis["custody_receipts"][0]["previous_receipt_sha256"] = "sha256:" + ("a" * 64)
    with pytest.raises(IncidentPolicyError) as exc_gen:
        validate_evidence_and_custody([bad_genesis])
    assert exc_gen.value.code is IncidentPolicyErrorCode.CUSTODY_DIGEST_MISMATCH

    # Retroactive edit of receipt[0] breaks receipt[1] hash link without touching receipt[1]
    tampered_prev = copy.deepcopy(base_item)
    tampered_prev["custody_receipts"][0]["custodian_actor_id"] = "actor-tampered"
    with pytest.raises(IncidentPolicyError) as exc_chain:
        validate_evidence_and_custody([tampered_prev])
    assert exc_chain.value.code is IncidentPolicyErrorCode.CUSTODY_DIGEST_MISMATCH

    # Artifact digest mismatch on receipt
    bad_digest = copy.deepcopy(base_item)
    bad_digest["custody_receipts"][0]["artifact_sha256"] = "sha256:" + ("f" * 64)
    with pytest.raises(IncidentPolicyError) as exc_dig:
        validate_evidence_and_custody([bad_digest])
    assert exc_dig.value.code is IncidentPolicyErrorCode.CUSTODY_DIGEST_MISMATCH

    # Storage channel outside encrypted_evidence_vault
    for bad_channel in ("public_issue_tracker", "private_security_ir_channel", ""):
        bad_chan = copy.deepcopy(base_item)
        bad_chan["custody_receipts"][0]["storage_channel"] = bad_channel
        with pytest.raises(IncidentPolicyError) as exc_chan:
            validate_evidence_and_custody([bad_chan])
        assert exc_chan.value.code is IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION


@pytest.mark.parametrize("action", sorted(PRODUCTION_CREDENTIAL_ACTIONS))
@pytest.mark.parametrize("environment", ("production", "staging"))
def test_credential_actions_require_operator_authority_and_opt_in_in_all_envs(
    action: str,
    environment: str,
) -> None:
    dossier, _ = _get_exercise("exercise_tampered_backup_notification")
    custody_index = validate_evidence_and_custody(dossier["evidence_items"])
    base_auth = copy.deepcopy(dossier["production_authorizations"][1])
    base_auth["action"] = action
    base_auth["environment"] = environment

    # 1. operator_authority_verified=False
    no_auth = copy.deepcopy(base_auth)
    no_auth["operator_authority_verified"] = False
    with pytest.raises(IncidentPolicyError) as exc_flag:
        validate_production_authorizations(
            [no_auth], custody_index, incident_id=dossier["incident_id"]
        )
    assert exc_flag.value.code is IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED

    # 2. Disallowed approver role
    bad_role = copy.deepcopy(base_auth)
    bad_role["approved_by_role"] = "tenant_enrollment_responder"
    with pytest.raises(IncidentPolicyError) as exc_role:
        validate_production_authorizations(
            [bad_role], custody_index, incident_id=dossier["incident_id"]
        )
    assert exc_role.value.code is IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED

    # 3. Missing/blank signed_opt_in_ref
    no_opt_in = copy.deepcopy(base_auth)
    no_opt_in["signed_opt_in_ref"] = "   "
    with pytest.raises(IncidentPolicyError) as exc_opt:
        validate_production_authorizations(
            [no_opt_in], custody_index, incident_id=dossier["incident_id"]
        )
    assert exc_opt.value.code is IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED


def test_pre_action_authorization_negative_controls_fail_closed() -> None:
    dossier, policy = _get_exercise("exercise_duplicate_enrollment")
    custody_index = validate_evidence_and_custody(dossier["evidence_items"])

    # Incident ID mismatch
    bad_inc = copy.deepcopy(dossier["production_authorizations"][0])
    bad_inc["incident_id"] = "inc-other-999"
    with pytest.raises(IncidentPolicyError) as exc_inc:
        validate_production_authorizations(
            [bad_inc], custody_index, incident_id=dossier["incident_id"]
        )
    assert exc_inc.value.code is IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION

    # Unknown production action
    bad_act = copy.deepcopy(dossier["production_authorizations"][0])
    bad_act["action"] = "bypass_rls_and_dump_table"
    with pytest.raises(IncidentPolicyError) as exc_act:
        validate_production_authorizations(
            [bad_act], custody_index, incident_id=dossier["incident_id"]
        )
    assert exc_act.value.code is IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION

    # authorized_at > executed_at
    bad_order = copy.deepcopy(dossier["production_authorizations"][0])
    bad_order["authorized_at"] = "2026-12-01T10:15:01Z"
    with pytest.raises(IncidentPolicyError) as exc_ord:
        validate_production_authorizations(
            [bad_order], custody_index, incident_id=dossier["incident_id"]
        )
    assert exc_ord.value.code is IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED

    # Unknown custody receipt ID
    bad_rcpt = copy.deepcopy(dossier["production_authorizations"][0])
    bad_rcpt["custody_receipt_ids"] = ["ev-missing-rcpt-99"]
    with pytest.raises(IncidentPolicyError) as exc_rcpt:
        validate_production_authorizations(
            [bad_rcpt], custody_index, incident_id=dossier["incident_id"]
        )
    assert exc_rcpt.value.code is IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED

    # Production non-credential action without operator authority fails closed
    exp_dossier, _ = _get_exercise("exercise_suspected_exposure_dossier")
    exp_custody = validate_evidence_and_custody(exp_dossier["evidence_items"])
    exp_auth = copy.deepcopy(exp_dossier["production_authorizations"][0])
    exp_auth["operator_authority_verified"] = False
    with pytest.raises(IncidentPolicyError) as exc_prod:
        validate_production_authorizations(
            [exp_auth], exp_custody, incident_id=exp_dossier["incident_id"]
        )
    assert exc_prod.value.code is IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED

    # Timeline approve_recovery without operator_authority_verified=True fails closed
    bad_tl = copy.deepcopy(dossier)
    bad_tl["timeline"][3]["operator_authority_verified"] = False
    with pytest.raises(IncidentPolicyError) as exc_tl:
        evaluate_incident_dossier(bad_tl, policy)
    assert exc_tl.value.code is IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED


# ---------------- 5. three-collection isolation, channel redaction & compute


def test_three_collection_isolation_and_passive_vs_compute_separation() -> None:
    for catalog_name in ("hardware_catalog", "software_catalog"):
        dossier, policy = _get_exercise("exercise_duplicate_enrollment")
        dossier["evidence_items"][0]["collection"] = catalog_name
        with pytest.raises(IncidentPolicyError) as exc_ev_col:
            evaluate_incident_dossier(dossier, policy)
        assert exc_ev_col.value.code is IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION

        dossier2, policy2 = _get_exercise("exercise_tampered_backup_notification")
        dossier2["source_collection"] = catalog_name
        with pytest.raises(IncidentPolicyError) as exc_src_col:
            evaluate_incident_dossier(dossier2, policy2)
        assert exc_src_col.value.code is IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION

    for active_state in ("active", "enabled", "resumed"):
        dossier3, policy3 = _get_exercise("exercise_suspected_exposure_dossier")
        dossier3["compute_participation_state_after_containment"] = active_state
        with pytest.raises(IncidentPolicyError) as exc_compute:
            evaluate_incident_dossier(dossier3, policy3)
        assert exc_compute.value.code is IncidentPolicyErrorCode.COMPUTE_OPT_IN_VIOLATION


def test_channel_redaction_blocks_identifiers_on_tenant_and_public_channels() -> None:
    dossier, policy = _get_exercise("exercise_tampered_backup_notification")
    channels = {c["channel_id"]: c for c in policy["communication_channels"]}
    inc_class = {c["incident_class"]: c for c in policy["incident_classes"]}[
        dossier["incident_class"]
    ]

    # Public channel cannot leak tenant_id, key_ref, or backup_manifest_id.
    leaked_tenant_pub = copy.deepcopy(dossier["communications"])
    leaked_tenant_pub[2]["tenant_id"] = "22222222-2222-4222-8222-222222222222"
    with pytest.raises(IncidentPolicyError) as exc_pub_tid:
        validate_communications(
            leaked_tenant_pub, channels=channels, incident_class_row=inc_class
        )
    assert exc_pub_tid.value.code is IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION

    leaked_manifest_pub = copy.deepcopy(dossier["communications"])
    leaked_manifest_pub[2]["summary"] = (
        "Resolved alert for manifest-synthetic-backup-2026-12-01."
    )
    with pytest.raises(IncidentPolicyError) as exc_pub_man:
        validate_communications(
            leaked_manifest_pub,
            channels=channels,
            incident_class_row=inc_class,
            restricted_identifiers=["manifest-synthetic-backup-2026-12-01"],
        )
    assert exc_pub_man.value.code is IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION

    # Tenant portal allows tenant_id (tenant_scoped_redacted) but rejects device_id / enrollment_id.
    dup_dossier, _ = _get_exercise("exercise_duplicate_enrollment")
    dup_class = {c["incident_class"]: c for c in policy["incident_classes"]}[
        dup_dossier["incident_class"]
    ]
    leaked_device_tenant = copy.deepcopy(dup_dossier["communications"])
    leaked_device_tenant[1]["device_id"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
    with pytest.raises(IncidentPolicyError) as exc_ten_dev:
        validate_communications(
            leaked_device_tenant, channels=channels, incident_class_row=dup_class
        )
    assert exc_ten_dev.value.code is IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION


# ----------------------- 6. scoped verification report & unexercised capabilities


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Replay ST02 checks in-memory and emit a non-sensitive verification report."""
    pinned_paths = {
        "incident_response_doc": DOC_PATH,
        "incident_response_fixture": FIXTURE_PATH,
        "parent_t01_module": PARENT_MODULE_PATH,
        "parent_t01_tests": PARENT_TEST_PATH,
        "sibling_st01_tests": SIBLING_ST01_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
    }
    pre_hashes = {name: _sha256_hex(path) for name, path in pinned_paths.items()}

    policy = _load_fixture()
    dossier_reports: list[dict[str, Any]] = []
    sock_patch, conn_patch = _offline_guard()
    with sock_patch, conn_patch:
        for dossier in [*policy["paper_exercises"], *policy["st01_decision_matrix_tabletops"]["positive_tabletops"]]:
            summary = evaluate_incident_dossier(copy.deepcopy(dossier), policy)
            custody_index = validate_evidence_and_custody(dossier["evidence_items"])
            evidence_summaries = [
                {
                    "evidence_id": item["evidence_id"],
                    "collection": item["collection"],
                    "artifact_sha256": item["artifact_sha256"],
                    "observed_at": item["observed_at"],
                    "collected_at": item["collected_at"],
                    "preserved_at": item["preserved_at"],
                    "verification_status": item["verification_status"],
                    "unverified_fields": list(item["unverified_fields"]),
                    "custody_receipt_count": len(item["custody_receipts"]),
                }
                for item in dossier["evidence_items"]
            ]
            dossier_reports.append(
                {
                    "exercise_id": dossier["exercise_id"],
                    "incident_id": dossier["incident_id"],
                    "incident_class": summary["incident_class"],
                    "detected_at": dossier["detected_at"],
                    "final_state": summary["final_state"],
                    "custody_receipt_count": len(custody_index),
                    "authorization_count": summary["authorization_count"],
                    "evidence_provenance": evidence_summaries,
                }
            )

    post_hashes = {name: _sha256_hex(path) for name, path in pinned_paths.items()}
    assert scan_for_credential_contents(dossier_reports) == []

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
        "all_passed": all(r["final_state"] == "CLOSED" for r in dossier_reports),
        "exercised": {
            "paper_exercises": len(policy["paper_exercises"]),
            "st01_positive_tabletops": len(
                policy["st01_decision_matrix_tabletops"]["positive_tabletops"]
            ),
            "forbidden_evidence_keys": len(DEFAULT_FORBIDDEN_EVIDENCE_KEYS),
            "production_credential_actions": len(PRODUCTION_CREDENTIAL_ACTIONS),
            "production_gated_actions": len(PRODUCTION_GATED_ACTIONS),
        },
        "dossier_reports": dossier_reports,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_st02_verification_report_includes_timestamps_provenance_and_unexercised_capabilities() -> None:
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
    assert report["operational_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "paper_exercises": 3,
        "st01_positive_tabletops": 6,
        "forbidden_evidence_keys": 30,
        "production_credential_actions": 3,
        "production_gated_actions": 6,
    }
    assert len(report["dossier_reports"]) == 9
    assert scan_for_credential_contents(report) == []

    for dr in report["dossier_reports"]:
        assert parse_utc_timestamp(dr["detected_at"], "detected_at") is not None
        assert dr["evidence_provenance"]
        for ev in dr["evidence_provenance"]:
            assert ev["collection"] == "user_data"
            assert parse_utc_timestamp(ev["observed_at"], "observed_at") is not None
            assert parse_utc_timestamp(ev["collected_at"], "collected_at") is not None
            assert parse_utc_timestamp(ev["preserved_at"], "preserved_at") is not None
            assert ev["custody_receipt_count"] >= 2

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {"not_run", "unknown", "not_supported"}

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
