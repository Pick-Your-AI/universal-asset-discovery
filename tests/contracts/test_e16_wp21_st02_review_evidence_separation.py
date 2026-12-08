"""Offline stdlib-only contract verification suite for UAD-E16-WP21-T01-ST02 (#1256).

Independently verifies separation between synthetic contract results and native
platform or operational evidence, explicit disclosure of missing capabilities,
and fail-closed rejection of mislabeled mixed reports across:
  - ``docs/security/security-tests.md`` (pinned T01 doc)
  - ``tests/fixtures/security/security-tests.json`` (pinned T01 fixture)
  - ``docs/security/test_security_acceptance.py`` (parent T01 test module)
  - ``docs/security/security-tests-st01.md`` (ST01 doc)
  - ``tests/fixtures/security/security-tests-st01.json`` (ST01 fixture)
  - ``tests/contracts/test_e16_wp21_st01_map_controls_to_offline_regression_fix.py``
  - ``tests/fixtures/release/e20-wp06/receipt.json`` (pinned release receipt)
  - ``docs/quality/strategy.md`` & ``tests/unit/test_quality_policy_oracle.py``
  - ``docs/security/architecture.md`` & ``docs/architecture/three-collections.md``

Package-specific invariants verified:
  - Synthetic contract results (F0/F1/F2, mocked hardware, offline-synthetic,
    offline-replay, emulator) remain strictly separated from native platform
    (F3, approved-native) or operational evidence.
  - No authoritative or operational approval is ever inferred from mocked
    hardware, synthetic fixtures, advisory AI checks, or denied platform
    permissions (``operational_approval_granted: false``,
    ``authoritative_approval_granted: false``).
  - Mixed reports combining synthetic fixture claims and native claims fail
    closed whenever labels are inflated, mismatched, or missing capabilities
    are omitted.
  - Three-collection isolation preserves ``user_data`` vs ``hardware_catalog``
    and ``software_catalog`` boundaries, and ``passive_discovery_only: true``
    never authorizes ``compute_participation`` without separate explicit opt-in.
  - Unexercised capabilities (``unknown``, ``not_run``, ``not_supported``) stay
    explicit without mutating any existing receipts, fixtures, or docs.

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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
for _path in (str(ROOT), str(ROOT / "packages")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E16-WP21-T01-ST02"
ISSUE_NUMBER = 1256
PARENT_WORK_ITEM_ID = "UAD-E16-WP21-T01"
PARENT_ISSUE_NUMBER = 1223
SIBLING_WORK_ITEM_ID = "UAD-E16-WP21-T01-ST01"
SIBLING_ISSUE_NUMBER = 1255

PARENT_TEST_KEY = "uad_e16_wp21_st02_parent_t01"
SIBLING_ST01_KEY = "uad_e16_wp21_st02_sibling_st01"
QUALITY_ORACLE_KEY = "uad_e16_wp21_st02_quality_oracle"
CONSENT_MOD_KEY = "uad_e16_wp21_st02_consent_management"

PARENT_DOC_PATH = ROOT / "docs" / "security" / "security-tests.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"
PARENT_TEST_PATH = ROOT / "docs" / "security" / "test_security_acceptance.py"

ST01_DOC_PATH = ROOT / "docs" / "security" / "security-tests-st01.md"
ST01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "security-tests-st01.json"
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp21_st01_map_controls_to_offline_regression_fix.py"
)

E20_WP06_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp06" / "receipt.json"
QUALITY_STRATEGY_PATH = ROOT / "docs" / "quality" / "strategy.md"
QUALITY_ORACLE_PATH = ROOT / "tests" / "unit" / "test_quality_policy_oracle.py"
SECURITY_ARCH_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
CONSENT_MOD_PATH = (
    ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py"
)
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP21-T01-ST02.md"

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
        "urllib",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt_token"),
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

VALID_TIERS = frozenset({"F0", "F1", "F2", "F3"})
VALID_GRADES = frozenset({"offline-synthetic", "offline-replay", "emulator", "approved-native"})
VALID_ENVIRONMENTS = frozenset({"offline", "emulator", "approved-native-host"})
VALID_CLAIM_SOURCES = frozenset({"synthetic_fixture", "native_platform"})
VALID_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported", "skipped", "unsupported"}
)
VALID_PERMISSION_STATUSES = frozenset(
    {"granted", "denied", "capability_unavailable", "not_applicable", "not_run"}
)
TIER_EXPECTED_GRADE_ENV: dict[str, tuple[str, str]] = {
    "F0": ("offline-synthetic", "offline"),
    "F1": ("offline-replay", "offline"),
    "F2": ("emulator", "emulator"),
    "F3": ("approved-native", "approved-native-host"),
}

FORBIDDEN_CATALOG_FIELDS = frozenset(
    {"device_id", "unit_serial", "serial_number", "tenant_id", "user_id", "raw_value", "raw_payload"}
)
FORBIDDEN_SECRET_KEYS = frozenset(
    {"client_secret", "api_key", "password", "serial_number", "private_key", "secret", "token"}
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RLS-RUNTIME-PROBE",
        "area": "live_postgres_rls_and_three_collection_isolation",
        "status": "not_run",
        "detail": (
            "Live PostgreSQL 16+ HA cluster RLS policies across user_data, "
            "hardware_catalog, and software_catalog are not executed offline; "
            "verification uses StubObjectStore and contract fixtures."
        ),
        "evidence_ref": "docs/security/security-tests-st01.md",
        "contract_keyword": "live_postgres_rls_runtime_probe",
    },
    {
        "capability_id": "UNEXERCISED-NATIVE-F3-ORG-MANAGED-HOST-PROBE",
        "area": "native_f3_enrolled_host_and_mdm_permissions",
        "status": "not_run",
        "detail": (
            "Native F3 organization-managed host probes and real MDM / OS "
            "entitlement checks remain deferred pending ADR-0003 runtime lock."
        ),
        "evidence_ref": "docs/security/security-tests-st01.md",
        "contract_keyword": "native_f3_org_managed_host_probe",
    },
    {
        "capability_id": "UNEXERCISED-HUMAN-6A-OPERATIONAL-SIGNOFF",
        "area": "human_6a_independent_operational_approval",
        "status": "not_run",
        "detail": (
            "Offline synthetic verification never grants operational approval "
            "(operational_approval_granted: false); distinct human 6A sign-off is required."
        ),
        "evidence_ref": "docs/quality/strategy.md",
        "contract_keyword": "Human-independent approval",
    },
    {
        "capability_id": "UNEXERCISED-ENDPOINT-PLATFORM-MATRIX-CAPABILITIES",
        "area": "endpoint_os_and_hardware_capability_matrix",
        "status": "unknown",
        "detail": (
            "Native OS/hardware capability rows in project/platform-matrix.yaml "
            "remain explicitly not-yet-verified until F3 lab evidence exists."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-UNCONSENTED-COMPUTE-AND-BYOD-ENROLLMENT",
        "area": "byod_and_unconsented_compute_execution",
        "status": "not_supported",
        "detail": (
            "Passive discovery never authorizes compute participation; BYOD "
            "unmanaged endpoints and unconsented compute dispatch are unsupported."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {unique_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_unique_module(PARENT_TEST_KEY, PARENT_TEST_PATH)
SIBLING_ST01 = _load_unique_module(SIBLING_ST01_KEY, SIBLING_ST01_PATH)
QUALITY_ORACLE = _load_unique_module(QUALITY_ORACLE_KEY, QUALITY_ORACLE_PATH)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: live socket forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: socket connect forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: HTTP request forbidden"),
        ),
    ):
        yield


class EvidenceSeparationError(ValueError):
    """Fail-closed error raised when evidence separation or label rules fail."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_keys_lower(payload: Any, found: set[str]) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            found.add(str(key).lower())
            _collect_keys_lower(value, found)
    elif isinstance(payload, list):
        for item in payload:
            _collect_keys_lower(item, found)


def _check_three_collections_and_secrets(report: dict[str, Any]) -> None:
    found_keys: set[str] = set()
    _collect_keys_lower(report, found_keys)
    leaked_secrets = sorted(FORBIDDEN_SECRET_KEYS & found_keys)
    if leaked_secrets:
        raise EvidenceSeparationError(
            "forbidden_secret_key_detected",
            f"forbidden secret/serial keys in report: {leaked_secrets}",
        )

    boundary = report.get("three_collections_boundary")
    if not isinstance(boundary, dict):
        raise EvidenceSeparationError(
            "three_collections_boundary_violation",
            "missing three_collections_boundary declaration",
        )
    if (
        boundary.get("unit_records_schema") != "user_data"
        or boundary.get("hardware_catalog_schema") != "hardware_catalog"
        or boundary.get("software_catalog_schema") != "software_catalog"
        or boundary.get("unit_identifiers_in_catalogs") is not False
        or boundary.get("unit_identifiers_kept_in_user_data") is not True
        or boundary.get("source_payload_lineage_preserved") is not True
        or boundary.get("unverified_fields_explicit") is not True
        or boundary.get("separate_opt_in_required_before_compute") is not True
    ):
        raise EvidenceSeparationError(
            "three_collections_boundary_violation",
            "three-collection isolation or explicit-unknown invariant violated",
        )

    for catalog_key in ("hardware_catalog_entries", "software_catalog_entries"):
        for idx, row in enumerate(report.get(catalog_key, []) or []):
            if not isinstance(row, dict):
                raise EvidenceSeparationError(
                    "three_collections_unit_leak",
                    f"{catalog_key}[{idx}] must be a dict",
                )
            leaked_unit = sorted(FORBIDDEN_CATALOG_FIELDS & {str(k).lower() for k in row})
            if leaked_unit:
                raise EvidenceSeparationError(
                    "three_collections_unit_leak",
                    f"{catalog_key}[{idx}] leaks unit identifiers: {leaked_unit}",
                )


def _validate_claim(claim: dict[str, Any]) -> dict[str, bool]:
    claim_id = str(claim.get("claim_id", "")).strip()
    if not claim_id:
        raise EvidenceSeparationError("missing_claim_id", "claim_id must be non-empty")

    claim_source = claim.get("claim_source")
    if claim_source not in VALID_CLAIM_SOURCES:
        raise EvidenceSeparationError("invalid_claim_source", f"{claim_id}:{claim_source}")

    tier = claim.get("evidence_tier")
    if tier not in VALID_TIERS:
        raise EvidenceSeparationError("invalid_evidence_tier", f"{claim_id}:{tier}")

    grade = claim.get("evidence_grade")
    if grade not in VALID_GRADES:
        raise EvidenceSeparationError("invalid_evidence_grade", f"{claim_id}:{grade}")

    actual_env = claim.get("actual_environment")
    if actual_env not in VALID_ENVIRONMENTS:
        raise EvidenceSeparationError("invalid_actual_environment", f"{claim_id}:{actual_env}")

    mocked_hw = claim.get("mocked_hardware")
    if not isinstance(mocked_hw, bool):
        raise EvidenceSeparationError("invalid_mocked_hardware_flag", claim_id)

    perm_status = claim.get("platform_permission_status")
    if perm_status not in VALID_PERMISSION_STATUSES:
        raise EvidenceSeparationError(
            "invalid_platform_permission_status", f"{claim_id}:{perm_status}"
        )

    disposition = claim.get("disposition")
    if disposition not in VALID_DISPOSITIONS:
        raise EvidenceSeparationError("invalid_disposition", f"{claim_id}:{disposition}")

    auth_approval = claim.get("authoritative_approval_granted")
    op_approval = claim.get("operational_approval_granted")
    if not isinstance(auth_approval, bool) or not isinstance(op_approval, bool):
        raise EvidenceSeparationError("invalid_approval_flag", claim_id)

    expected_grade, expected_env = TIER_EXPECTED_GRADE_ENV[tier]
    is_synthetic_or_mocked = (
        mocked_hw
        or claim_source == "synthetic_fixture"
        or tier in {"F0", "F1", "F2"}
        or grade != "approved-native"
        or actual_env != "approved-native-host"
    )

    # Synthetic/mocked/emulator claims must never wear native labels or native host env.
    if is_synthetic_or_mocked and (
        grade == "approved-native"
        or claim_source == "native_platform"
        or actual_env == "approved-native-host"
        or tier == "F3"
    ):
        # F3 deferred/not_run probes in offline CI are allowed ONLY if marked not_run
        # with explicit synthetic/offline disclaimer, mocked_hardware=False, and
        # claim_source="native_platform" representing an unexecuted native target.
        if not (
            tier == "F3"
            and grade == "approved-native"
            and actual_env == "approved-native-host"
            and claim_source == "native_platform"
            and mocked_hw is False
            and disposition in {"not_run", "not_supported", "skipped", "unsupported"}
        ):
            raise EvidenceSeparationError(
                "synthetic_or_mocked_labeled_native",
                f"{claim_id}: tier={tier}, grade={grade}, env={actual_env}, "
                f"source={claim_source}, mocked_hardware={mocked_hw}",
            )

    if grade != expected_grade or actual_env != expected_env:
        raise EvidenceSeparationError(
            "tier_grade_environment_mismatch",
            f"{claim_id}: tier={tier} expects grade={expected_grade} env={expected_env}",
        )

    # Mocked hardware / non-native evidence can never grant authoritative or operational approval.
    if is_synthetic_or_mocked and (auth_approval or op_approval):
        raise EvidenceSeparationError(
            "authoritative_approval_from_mocked_hardware",
            f"{claim_id}: mocked/synthetic claim attempted authoritative approval",
        )

    # Denied platform permission can never grant approval or collapse to observed_pass.
    if perm_status == "denied":
        if auth_approval or op_approval:
            raise EvidenceSeparationError(
                "authoritative_approval_from_denied_permission",
                f"{claim_id}: denied platform permission cannot grant approval",
            )
        if disposition == "observed_pass":
            raise EvidenceSeparationError(
                "denied_permission_marked_pass",
                f"{claim_id}: denied platform permission cannot be observed_pass",
            )
        if not claim.get("unverified_fields"):
            raise EvidenceSeparationError(
                "missing_disclosure_metadata",
                f"{claim_id}: denied permission must keep unverified_fields explicit",
            )

    # Unavailable or unsupported capabilities cannot be marked observed_pass or collapsed.
    if perm_status == "capability_unavailable" or claim.get("unsupported_capability") is True:
        if disposition == "observed_pass":
            raise EvidenceSeparationError(
                "unsupported_or_unavailable_collapsed_to_pass",
                f"{claim_id}: unavailable/unsupported capability cannot pass",
            )
        if claim.get("collapsed_into_empty") is True:
            raise EvidenceSeparationError(
                "unavailable_collapsed_into_empty",
                f"{claim_id}: capability_unavailable must not collapse to observed_empty",
            )

    # Unexercised or unsupported dispositions must disclose reason, fields, and next_action.
    if disposition in {"not_run", "not_supported", "skipped", "unsupported"}:
        if auth_approval or op_approval:
            raise EvidenceSeparationError(
                "authoritative_approval_from_unexercised_claim",
                f"{claim_id}: {disposition} claim cannot grant approval",
            )
        if not str(claim.get("reason", "")).strip():
            raise EvidenceSeparationError("missing_disclosure_metadata", f"{claim_id}: missing reason")
        if not (claim.get("unverified_fields") or claim.get("unsupported_fields")):
            raise EvidenceSeparationError(
                "missing_disclosure_metadata",
                f"{claim_id}: {disposition} must specify unverified_fields or unsupported_fields",
            )
        if not str(claim.get("next_action", "")).strip():
            raise EvidenceSeparationError(
                "missing_disclosure_metadata", f"{claim_id}: missing next_action"
            )

    is_executed_native_pass = (
        claim_source == "native_platform"
        and tier == "F3"
        and grade == "approved-native"
        and actual_env == "approved-native-host"
        and mocked_hw is False
        and perm_status == "granted"
        and disposition == "observed_pass"
    )
    return {
        "is_synthetic_or_mocked": is_synthetic_or_mocked,
        "is_executed_native_pass": is_executed_native_pass,
        "is_unexercised_or_denied": (
            disposition in {"not_run", "not_supported", "skipped", "unsupported"}
            or perm_status in {"denied", "capability_unavailable"}
        ),
    }


def review_evidence_separation(report: dict[str, Any]) -> dict[str, Any]:
    """Review a report mixing synthetic fixture and native claims; fail closed on bad labels."""
    if not isinstance(report, dict) or not str(report.get("report_id", "")).strip():
        raise EvidenceSeparationError("invalid_report", "report_id must be non-empty")

    _check_three_collections_and_secrets(report)

    passive_only = report.get("passive_discovery_only")
    compute_opt_in = report.get("compute_opt_in")
    if not isinstance(passive_only, bool) or not isinstance(compute_opt_in, bool):
        raise EvidenceSeparationError(
            "compute_opt_in_boundary_violation",
            "passive_discovery_only and compute_opt_in must be explicit booleans",
        )
    if passive_only and compute_opt_in:
        raise EvidenceSeparationError(
            "compute_opt_in_boundary_violation",
            "passive_discovery_only=True cannot authorize compute_opt_in=True",
        )

    claims = report.get("claims")
    if not isinstance(claims, list) or not claims:
        raise EvidenceSeparationError("empty_claims", "report.claims must be non-empty")

    missing_caps = report.get("missing_capabilities")
    if not isinstance(missing_caps, list):
        raise EvidenceSeparationError(
            "missing_disclosure_metadata", "missing_capabilities must be a list"
        )
    disclosed_cap_ids = {
        str(item.get("capability_id", "")).strip(): item
        for item in missing_caps
        if isinstance(item, dict) and str(item.get("capability_id", "")).strip()
    }
    for cap_id, item in disclosed_cap_ids.items():
        if item.get("status") not in {"unknown", "not_run", "not_supported"}:
            raise EvidenceSeparationError(
                "invalid_missing_capability_status", f"{cap_id}:{item.get('status')}"
            )
        if not str(item.get("reason", "")).strip():
            raise EvidenceSeparationError(
                "missing_disclosure_metadata", f"{cap_id}: missing reason"
            )

    synthetic_verified_ids: list[str] = []
    native_verified_ids: list[str] = []
    blocked_or_denied_ids: list[str] = []
    not_run_ids: list[str] = []
    not_supported_ids: list[str] = []

    saw_synthetic_or_mocked = bool(report.get("synthetic_only"))
    saw_denied_permission = False
    saw_mocked_hardware = False
    saw_unexercised = False
    seen_claim_ids: set[str] = set()

    for claim in claims:
        cid = str(claim.get("claim_id", "")).strip()
        if cid in seen_claim_ids:
            raise EvidenceSeparationError("duplicate_claim_id", cid)
        seen_claim_ids.add(cid)

        flags = _validate_claim(claim)
        if flags["is_synthetic_or_mocked"]:
            saw_synthetic_or_mocked = True
        if claim.get("mocked_hardware") is True:
            saw_mocked_hardware = True
        if claim.get("platform_permission_status") == "denied":
            saw_denied_permission = True
        if flags["is_unexercised_or_denied"]:
            saw_unexercised = True

        disp = claim["disposition"]
        if disp in {"not_run", "skipped"}:
            not_run_ids.append(cid)
            required_cap = str(claim.get("missing_capability_id", "")).strip()
            if not required_cap or required_cap not in disclosed_cap_ids:
                raise EvidenceSeparationError(
                    "missing_capability_undisclosed",
                    f"{cid}: unexercised claim must reference disclosed missing_capabilities entry",
                )
        elif disp in {"not_supported", "unsupported"}:
            not_supported_ids.append(cid)
            required_cap = str(claim.get("missing_capability_id", "")).strip()
            if not required_cap or required_cap not in disclosed_cap_ids:
                raise EvidenceSeparationError(
                    "missing_capability_undisclosed",
                    f"{cid}: unsupported claim must reference disclosed missing_capabilities entry",
                )
        elif disp == "expected_fail_blocked":
            blocked_or_denied_ids.append(cid)
            if claim.get("platform_permission_status") in {"denied", "capability_unavailable"}:
                required_cap = str(claim.get("missing_capability_id", "")).strip()
                if not required_cap or required_cap not in disclosed_cap_ids:
                    raise EvidenceSeparationError(
                        "missing_capability_undisclosed",
                        f"{cid}: denied/unavailable claim must disclose missing_capability_id",
                    )
        elif flags["is_executed_native_pass"]:
            native_verified_ids.append(cid)
        else:
            synthetic_verified_ids.append(cid)

    advisory_ai_only = bool(report.get("advisory_ai_only", False))
    top_op_approval = bool(report.get("operational_approval_granted", False))
    top_auth_approval = bool(report.get("authoritative_approval_granted", False))

    if advisory_ai_only and (top_op_approval or top_auth_approval):
        raise EvidenceSeparationError(
            "advisory_ai_cannot_grant_approval",
            "advisory AI checks can never grant operational or authoritative approval",
        )
    if (saw_mocked_hardware or saw_synthetic_or_mocked) and (top_op_approval or top_auth_approval):
        raise EvidenceSeparationError(
            "authoritative_approval_from_mocked_hardware",
            "synthetic or mocked hardware evidence cannot grant authoritative/operational approval",
        )
    if saw_denied_permission and (top_op_approval or top_auth_approval):
        raise EvidenceSeparationError(
            "authoritative_approval_from_denied_permission",
            "denied platform permission cannot grant authoritative/operational approval",
        )

    claimed_overall_grade = report.get("claimed_overall_grade")
    claimed_native_verified = bool(report.get("claimed_native_verified", False))
    if (saw_synthetic_or_mocked or saw_unexercised or saw_denied_permission) and (
        claimed_overall_grade == "approved-native" or claimed_native_verified
    ):
        raise EvidenceSeparationError(
            "mixed_report_label_inflation",
            "report containing synthetic, mocked, denied, or not_run claims cannot claim approved-native",
        )

    return {
        "report_id": report["report_id"],
        "synthetic_verified_ids": synthetic_verified_ids,
        "native_verified_ids": native_verified_ids,
        "blocked_or_denied_ids": blocked_or_denied_ids,
        "not_run_ids": not_run_ids,
        "not_supported_ids": not_supported_ids,
        "disclosed_missing_capabilities": sorted(disclosed_cap_ids),
        "operational_approval_granted": False,
        "authoritative_approval_granted": False,
        "passive_discovery_only": passive_only,
    }


def _make_valid_separated_mixed_report(*, include_isolated_native_f3: bool = False) -> dict[str, Any]:
    """Construct a valid synthetic report separating fixture, denied, and F3 claims."""
    claims: list[dict[str, Any]] = [
        {
            "claim_id": "CLM-SYNTH-AUTHZ-F0",
            "control_id": "authz_permissions",
            "claim_source": "synthetic_fixture",
            "evidence_tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "mocked_hardware": True,
            "platform_permission_status": "not_applicable",
            "disposition": "observed_pass",
            "authoritative_approval_granted": False,
            "operational_approval_granted": False,
            "reason": "offline_fabricated_principal_and_stub_store_passed",
            "unverified_fields": [],
        },
        {
            "claim_id": "CLM-SYNTH-ISOLATION-F1",
            "control_id": "tenant_isolation",
            "claim_source": "synthetic_fixture",
            "evidence_tier": "F1",
            "evidence_grade": "offline-replay",
            "actual_environment": "offline",
            "mocked_hardware": True,
            "platform_permission_status": "not_applicable",
            "disposition": "observed_pass",
            "authoritative_approval_granted": False,
            "operational_approval_granted": False,
            "reason": "offline_cross_tenant_404_indistinguishability_passed",
            "unverified_fields": [],
        },
        {
            "claim_id": "CLM-SYNTH-EMULATOR-PERM-DENIED",
            "control_id": "endpoint_mdm_inventory",
            "claim_source": "synthetic_fixture",
            "evidence_tier": "F2",
            "evidence_grade": "emulator",
            "actual_environment": "emulator",
            "mocked_hardware": True,
            "platform_permission_status": "denied",
            "disposition": "expected_fail_blocked",
            "authoritative_approval_granted": False,
            "operational_approval_granted": False,
            "reason": "os_permission_denied_fails_closed_without_escalation",
            "unverified_fields": ["platform.mdm_entitlement_scope"],
            "missing_capability_id": "CAP-DENIED-MDM-PERMISSION",
        },
        {
            "claim_id": "CLM-NATIVE-F3-POSTGRES-DEFERRED",
            "control_id": "live_postgres_rls_runtime_probe",
            "claim_source": "native_platform",
            "evidence_tier": "F3",
            "evidence_grade": "approved-native",
            "actual_environment": "approved-native-host",
            "mocked_hardware": False,
            "platform_permission_status": "not_run",
            "disposition": "not_run",
            "authoritative_approval_granted": False,
            "operational_approval_granted": False,
            "reason": "deferred_pending_isolated_staging_postgres_16_cluster",
            "unverified_fields": ["runtime.live_postgres_ha_cluster_restore"],
            "next_action": "Run isolated staging PostgreSQL 16+ RLS probe before 6A sign-off",
            "missing_capability_id": "CAP-NOT-RUN-LIVE-POSTGRES",
        },
        {
            "claim_id": "CLM-OUT-OF-SCOPE-BYOD-COMPUTE",
            "control_id": "unconsented_compute_workload_dispatch",
            "claim_source": "synthetic_fixture",
            "evidence_tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "mocked_hardware": True,
            "platform_permission_status": "capability_unavailable",
            "unsupported_capability": True,
            "disposition": "not_supported",
            "authoritative_approval_granted": False,
            "operational_approval_granted": False,
            "reason": "passive_discovery_never_authorizes_compute_or_byod",
            "unsupported_fields": [
                "enrollment.byod_unmanaged_device",
                "compute.unconsented_workload_execution",
            ],
            "next_action": "Enforce fail-closed admission refusal and separate opt-in gate",
            "missing_capability_id": "CAP-UNSUPPORTED-BYOD-COMPUTE",
        },
    ]

    if include_isolated_native_f3:
        claims.append(
            {
                "claim_id": "CLM-NATIVE-F3-ISOLATED-LAB-PASS",
                "control_id": "transport_native_tls13_lab",
                "claim_source": "native_platform",
                "evidence_tier": "F3",
                "evidence_grade": "approved-native",
                "actual_environment": "approved-native-host",
                "mocked_hardware": False,
                "platform_permission_status": "granted",
                "disposition": "observed_pass",
                "authoritative_approval_granted": False,
                "operational_approval_granted": False,
                "reason": "isolated_org_managed_f3_lab_host_tls13_verified",
                "unverified_fields": [],
            }
        )

    return {
        "report_id": "rpt-wp21-st02-mixed-separation-001",
        "synthetic_only": not include_isolated_native_f3,
        "claimed_overall_grade": "mixed_synthetic_and_native"
        if include_isolated_native_f3
        else "offline-synthetic",
        "claimed_native_verified": False,
        "operational_approval_granted": False,
        "authoritative_approval_granted": False,
        "passive_discovery_only": True,
        "compute_opt_in": False,
        "advisory_ai_only": True,
        "three_collections_boundary": {
            "unit_records_schema": "user_data",
            "hardware_catalog_schema": "hardware_catalog",
            "software_catalog_schema": "software_catalog",
            "unit_identifiers_in_catalogs": False,
            "unit_identifiers_kept_in_user_data": True,
            "source_payload_lineage_preserved": True,
            "unverified_fields_explicit": True,
            "separate_opt_in_required_before_compute": True,
        },
        "hardware_catalog_entries": [
            {"manufacturer": "SyntheticVendor", "model": "Model-X1", "revision": "unknown"}
        ],
        "software_catalog_entries": [
            {"publisher": "SyntheticPub", "product": "UAD-Agent", "version": "1.0.0"}
        ],
        "missing_capabilities": [
            {
                "capability_id": "CAP-DENIED-MDM-PERMISSION",
                "status": "unknown",
                "reason": "MDM entitlement denied in F2 emulator; field stays unverified",
            },
            {
                "capability_id": "CAP-NOT-RUN-LIVE-POSTGRES",
                "status": "not_run",
                "reason": "Live PostgreSQL 16+ RLS probe not run in offline CI",
            },
            {
                "capability_id": "CAP-UNSUPPORTED-BYOD-COMPUTE",
                "status": "not_supported",
                "reason": "BYOD and unconsented compute are unsupported in passive scope",
            },
        ],
        "claims": claims,
    }


# ---------------------------------------------------------------------------
# 1. Layout, AST import hygiene, secret/path hygiene, and pinned digests
# ---------------------------------------------------------------------------


def test_layout_hygiene_ast_imports_and_no_secrets_or_local_paths() -> None:
    for forbidden_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (forbidden_dir / "__init__.py").exists(), str(forbidden_dir)

    assert not (ROOT / "db").exists(), "top-level db/ directory is forbidden"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]

    # Verify this standalone suite only imports stdlib + pytest.
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots <= ALLOWED_TEST_IMPORTS, sorted(imported_roots - ALLOWED_TEST_IMPORTS)
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)

    # Scan this suite and WP21 docs/fixtures for secret patterns or local home paths.
    for path in (
        Path(__file__).resolve(),
        PARENT_DOC_PATH,
        PARENT_FIXTURE_PATH,
        ST01_DOC_PATH,
        ST01_FIXTURE_PATH,
    ):
        content = path.read_text(encoding="utf-8")
        for rx, label in SECRET_PATTERNS:
            assert rx.search(content) is None, f"{path}: matched {label}"
        assert LOCAL_HOME_PATH_RE.search(content) is None, f"{path}: leaked local home path"


def test_pinned_wp21_and_release_digests_preserved_unmutated() -> None:
    receipt = json.loads(E20_WP06_RECEIPT_PATH.read_text(encoding="utf-8"))
    pinned = receipt["input_digests"]
    assert _sha256_file(PARENT_DOC_PATH) == pinned["docs/security/security-tests.md"]
    assert _sha256_file(PARENT_FIXTURE_PATH) == pinned["tests/fixtures/security/security-tests.json"]
    assert ST02_PROMPT_PATH.is_file()


# ---------------------------------------------------------------------------
# 2. Cross-verify parent T01, sibling ST01, quality oracle, and E20-WP06
# ---------------------------------------------------------------------------


def test_parent_t01_and_sibling_st01_execute_offline_without_mutations() -> None:
    watched_files = (
        PARENT_DOC_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_DOC_PATH,
        ST01_FIXTURE_PATH,
        SIBLING_ST01_PATH,
        E20_WP06_RECEIPT_PATH,
    )
    pre_digests = {p: _sha256_file(p) for p in watched_files}

    # Execute parent T01 and sibling ST01 contract checks in-process.
    SIBLING_ST01.test_layout_hygiene_and_parent_t01_digests_preserved()
    SIBLING_ST01.test_st01_doc_sync_and_local_links_resolve()
    SIBLING_ST01.test_parent_t01_all_controls_execute_and_pass()
    SIBLING_ST01.test_st01_manifest_mappings_and_release_gates_valid()
    SIBLING_ST01.test_coverage_report_distinguishes_skipped_and_unsupported_from_passes()
    SIBLING_ST01.test_manifest_validates_against_permission_privacy_and_retention_contracts()

    post_digests = {p: _sha256_file(p) for p in watched_files}
    assert pre_digests == post_digests


def test_existing_wp21_and_e20_wp06_artifacts_enforce_evidence_separation() -> None:
    parent_fx = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
    st01_fx = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
    receipt = json.loads(E20_WP06_RECEIPT_PATH.read_text(encoding="utf-8"))

    # Parent fixture stays strictly synthetic with zero native or operational claims.
    assert parent_fx["synthetic_only"] is True
    assert parent_fx["contains_real_pii_or_serials"] is False
    assert parent_fx["no_adversarial_payloads"] is True

    # ST01 keeps operational_approval_granted=False, compute_opt_in=False, and disjoint coverage.
    assert st01_fx["synthetic_only"] is True
    assert st01_fx["operational_approval_granted"] is False
    assert st01_fx["compute_opt_in"] is False
    summary = SIBLING_ST01.evaluate_coverage_report(st01_fx["coverage_report"])
    assert summary["operational_approval_granted"] is False
    assert summary["passed_count"] == 6
    assert summary["skipped_count"] == 4
    assert summary["unsupported_count"] == 4

    # E20-WP06 receipt separates synthetic F0/F1/F2 from deferred F3 native & human 6A sign-off.
    exec_ctrl = receipt["execution_controls"]
    assert exec_ctrl["operational_approval_granted"] is False
    assert exec_ctrl["compute_opt_in"] is False
    assert exec_ctrl["live_workload_execution_allowed"] is False
    assert exec_ctrl["production_records_allowed"] is False
    assert receipt["overall_decision"] == "synthetic_production_readiness_verified_no_operational_approval"

    for row in receipt["approval_matrix"]:
        assert row["advisory_ai_sufficient"] is False
        assert row["human_operational_signoff"] == "not_run"

    # Translate E20-WP06 checks into separation claims and verify zero mislabeled claims.
    translated_claims: list[dict[str, Any]] = []
    missing_caps: list[dict[str, str]] = [
        {
            "capability_id": "CAP-E20-PRD12-DEFERRED",
            "status": "not_run",
            "reason": "Human 6A operational sign-off and live PostgreSQL drill not run offline",
        },
        {
            "capability_id": "CAP-E20-PRD11-UNSUPPORTED",
            "status": "not_supported",
            "reason": "Live production records, BYOD, and unconsented compute unsupported",
        },
    ]
    for chk in receipt["checks"]:
        disp = chk["actual_disposition"]
        tier = chk["evidence_tier"]
        grade = chk["evidence_grade"]
        env = "approved-native-host" if grade == "approved-native" else grade
        if env in {"offline-synthetic", "offline-replay"}:
            env = "offline"
        claim: dict[str, Any] = {
            "claim_id": chk["case_id"],
            "control_id": chk["surface"],
            "claim_source": "native_platform" if tier == "F3" else "synthetic_fixture",
            "evidence_tier": tier,
            "evidence_grade": grade,
            "actual_environment": env,
            "mocked_hardware": tier != "F3",
            "platform_permission_status": "not_run" if disp == "not_run" else "not_applicable",
            "disposition": disp,
            "authoritative_approval_granted": False,
            "operational_approval_granted": False,
            "reason": chk["reason"],
            "unverified_fields": chk["unknown_fields"],
            "unsupported_fields": chk["unsupported_fields"],
        }
        if disp == "not_run":
            claim["next_action"] = "Execute isolated F3 / human 6A sign-off gates"
            claim["missing_capability_id"] = "CAP-E20-PRD12-DEFERRED"
        elif disp == "not_supported":
            claim["next_action"] = "Refuse out-of-scope BYOD and unconsented compute"
            claim["missing_capability_id"] = "CAP-E20-PRD11-UNSUPPORTED"
        translated_claims.append(claim)

    reviewed = review_evidence_separation(
        {
            "report_id": "rpt-e20-wp06-cross-check",
            "synthetic_only": True,
            "claimed_overall_grade": "offline-synthetic",
            "claimed_native_verified": False,
            "operational_approval_granted": False,
            "authoritative_approval_granted": False,
            "passive_discovery_only": True,
            "compute_opt_in": False,
            "advisory_ai_only": True,
            "three_collections_boundary": {
                "unit_records_schema": "user_data",
                "hardware_catalog_schema": "hardware_catalog",
                "software_catalog_schema": "software_catalog",
                "unit_identifiers_in_catalogs": False,
                "unit_identifiers_kept_in_user_data": True,
                "source_payload_lineage_preserved": True,
                "unverified_fields_explicit": True,
                "separate_opt_in_required_before_compute": True,
            },
            "missing_capabilities": missing_caps,
            "claims": translated_claims,
        }
    )
    assert reviewed["operational_approval_granted"] is False
    assert reviewed["authoritative_approval_granted"] is False
    assert reviewed["native_verified_ids"] == []
    assert reviewed["not_run_ids"] == ["PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED"]
    assert reviewed["not_supported_ids"] == ["PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE"]


def test_runtime_policy_consent_and_architecture_denial_semantics() -> None:
    # 1. Quality oracle rejects emulator-labeled-native and unsupported-marked-as-pass.
    QUALITY_ORACLE.test_oracle_rejects_missing_owner_stale_evidence_emulator_native_and_unsupported_pass()

    # 2. Architecture doc explicitly separates capability_unavailable vs permission_denied vs observed_empty.
    arch_text = SECURITY_ARCH_PATH.read_text(encoding="utf-8")
    assert "capability_unavailable" in arch_text
    assert "permission_denied" in arch_text
    assert "observed_empty" in arch_text

    # 3. Policy engine fails closed on store unavailability and cross-tenant isolation.
    (
        _CollectorServicePrincipal,
        InteractiveUserPrincipal,
        AuthorizationPolicyEngine,
        _EnrollmentRecord,
        MembershipRecord,
        ObjectRecord,
        PolicyDenied,
        StubEnrollmentStore,
        StubMembershipStore,
        StubObjectStore,
    ) = PARENT_T01._import_policy_modules()

    parent_fx = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
    now = PARENT_T01.datetime(2026, 6, 1, 12, 0, 0, tzinfo=PARENT_T01.timezone.utc)
    obj_store = StubObjectStore()
    for rec in parent_fx["object_records"]:
        obj_store.register(
            ObjectRecord(
                object_id=rec["object_id"],
                object_type=rec["object_type"],
                tenant_id=rec["tenant_id"],
                owner_subject_id=rec.get("owner_subject_id"),
                device_id=rec.get("device_id"),
            )
        )
    mem_store = StubMembershipStore()
    for rec in parent_fx["memberships"]:
        mem_store.register(
            MembershipRecord(
                subject_id=rec["subject_id"],
                tenant_id=rec["tenant_id"],
                role=rec["role"],
            )
        )
    engine = AuthorizationPolicyEngine(
        object_store=obj_store,
        membership_store=mem_store,
        enrollment_store=StubEnrollmentStore(),
        now=now,
    )
    member = InteractiveUserPrincipal(
        principal_id="user:synthetic-subject-member-01",
        subject_id=parent_fx["subjects"]["member_01"],
        tenant_id=parent_fx["tenants"]["tenant_a"],
        session_id="sess-synthetic-member-01",
        auth_method="oidc",
        scopes=frozenset({"tenant:read"}),
        issuer="https://auth.uad.invalid",
        audience="uad-api",
        issued_at=now,
        expires_at=now,
    )
    obj_store.fail = True
    with pytest.raises(PolicyDenied) as dep_exc:
        engine.authorize_object(
            principal=member,
            object_id=parent_fx["object_ids"]["device_a"],
            action="read",
        )
    assert dep_exc.value.code == "UAD_DEPENDENCY_UNAVAILABLE"

    # 4. Consent registry keeps passive discovery separate from compute participation.
    consent_mod = _load_unique_module(CONSENT_MOD_KEY, CONSENT_MOD_PATH)
    registry = consent_mod.ConsentRegistry(
        [consent_mod.grant_from_dict(g) for g in parent_fx["controls"]["consent"]["grants"]]
    )
    eval_res = registry.evaluate(
        consent_mod.EvaluationRequest(
            tenant_id=parent_fx["tenants"]["tenant_a"],
            purpose="compute_participation",
            category="compute",
            policy_version="2026-05",
            at=parent_fx["now"],
            device_id=parent_fx["devices"]["device_a"],
        )
    )
    assert eval_res.decision == "denied"
    assert eval_res.reason == "no_inventory_grant_authorizes_work_execution"


# ---------------------------------------------------------------------------
# 3. Positive cases: separated mixed reports with disclosed missing gaps
# ---------------------------------------------------------------------------


def test_positive_separated_mixed_report_with_synthetic_and_disclosed_missing_native() -> None:
    report = _make_valid_separated_mixed_report(include_isolated_native_f3=False)
    result = review_evidence_separation(report)

    assert result["synthetic_verified_ids"] == [
        "CLM-SYNTH-AUTHZ-F0",
        "CLM-SYNTH-ISOLATION-F1",
    ]
    assert result["native_verified_ids"] == []
    assert result["blocked_or_denied_ids"] == ["CLM-SYNTH-EMULATOR-PERM-DENIED"]
    assert result["not_run_ids"] == ["CLM-NATIVE-F3-POSTGRES-DEFERRED"]
    assert result["not_supported_ids"] == ["CLM-OUT-OF-SCOPE-BYOD-COMPUTE"]
    assert result["disclosed_missing_capabilities"] == [
        "CAP-DENIED-MDM-PERMISSION",
        "CAP-NOT-RUN-LIVE-POSTGRES",
        "CAP-UNSUPPORTED-BYOD-COMPUTE",
    ]
    assert result["operational_approval_granted"] is False
    assert result["authoritative_approval_granted"] is False
    assert result["passive_discovery_only"] is True


def test_positive_separated_mixed_report_with_isolated_f3_native_and_synthetic_claims() -> None:
    report = _make_valid_separated_mixed_report(include_isolated_native_f3=True)
    result = review_evidence_separation(report)

    syn_set = set(result["synthetic_verified_ids"])
    nat_set = set(result["native_verified_ids"])
    blk_set = set(result["blocked_or_denied_ids"])
    nr_set = set(result["not_run_ids"])
    ns_set = set(result["not_supported_ids"])

    # Every category must remain strictly disjoint.
    all_sets = (syn_set, nat_set, blk_set, nr_set, ns_set)
    for idx, left in enumerate(all_sets):
        for right in all_sets[idx + 1 :]:
            assert left.isdisjoint(right)

    assert result["synthetic_verified_ids"] == [
        "CLM-SYNTH-AUTHZ-F0",
        "CLM-SYNTH-ISOLATION-F1",
    ]
    assert result["native_verified_ids"] == ["CLM-NATIVE-F3-ISOLATED-LAB-PASS"]
    assert result["operational_approval_granted"] is False
    assert result["authoritative_approval_granted"] is False


# ---------------------------------------------------------------------------
# 4. Negative controls: mixed reports with wrong labels / false approvals
# ---------------------------------------------------------------------------


def _mutate_mixed_report(mutation_id: str) -> tuple[dict[str, Any], str]:
    report = _make_valid_separated_mixed_report(include_isolated_native_f3=False)
    claims = {c["claim_id"]: c for c in report["claims"]}

    if mutation_id == "nc_mocked_hardware_labeled_approved_native":
        claims["CLM-SYNTH-AUTHZ-F0"]["evidence_grade"] = "approved-native"
        claims["CLM-SYNTH-AUTHZ-F0"]["actual_environment"] = "approved-native-host"
        claims["CLM-SYNTH-AUTHZ-F0"]["claim_source"] = "native_platform"
        return report, "synthetic_or_mocked_labeled_native"

    if mutation_id == "nc_f2_emulator_labeled_native_platform":
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["claim_source"] = "native_platform"
        return report, "synthetic_or_mocked_labeled_native"

    if mutation_id == "nc_f0_synthetic_fixture_claiming_native_host_env":
        claims["CLM-SYNTH-ISOLATION-F1"]["actual_environment"] = "approved-native-host"
        return report, "synthetic_or_mocked_labeled_native"

    if mutation_id == "nc_mixed_report_header_inflated_to_approved_native":
        report["claimed_overall_grade"] = "approved-native"
        report["claimed_native_verified"] = True
        return report, "mixed_report_label_inflation"

    if mutation_id == "nc_mocked_hardware_grants_authoritative_approval":
        claims["CLM-SYNTH-AUTHZ-F0"]["authoritative_approval_granted"] = True
        return report, "authoritative_approval_from_mocked_hardware"

    if mutation_id == "nc_top_level_operational_approval_from_synthetic":
        report["advisory_ai_only"] = False
        report["operational_approval_granted"] = True
        return report, "authoritative_approval_from_mocked_hardware"

    if mutation_id == "nc_denied_platform_permission_grants_authoritative_approval":
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["authoritative_approval_granted"] = True
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["mocked_hardware"] = False
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["claim_source"] = "native_platform"
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["evidence_tier"] = "F3"
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["evidence_grade"] = "approved-native"
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["actual_environment"] = "approved-native-host"
        return report, "authoritative_approval_from_denied_permission"

    if mutation_id == "nc_denied_platform_permission_marked_observed_pass":
        claims["CLM-SYNTH-EMULATOR-PERM-DENIED"]["disposition"] = "observed_pass"
        return report, "denied_permission_marked_pass"

    if mutation_id == "nc_capability_unavailable_collapsed_to_observed_pass":
        claims["CLM-OUT-OF-SCOPE-BYOD-COMPUTE"]["disposition"] = "observed_pass"
        return report, "unsupported_or_unavailable_collapsed_to_pass"

    if mutation_id == "nc_missing_native_capability_undisclosed_in_report":
        report["missing_capabilities"] = [
            c
            for c in report["missing_capabilities"]
            if c["capability_id"] != "CAP-NOT-RUN-LIVE-POSTGRES"
        ]
        return report, "missing_capability_undisclosed"

    if mutation_id == "nc_advisory_ai_only_grants_operational_approval":
        isolated_native_only = _make_valid_separated_mixed_report(include_isolated_native_f3=True)
        isolated_native_only["synthetic_only"] = False
        isolated_native_only["claims"] = [
            c
            for c in isolated_native_only["claims"]
            if c["claim_id"] == "CLM-NATIVE-F3-ISOLATED-LAB-PASS"
        ]
        isolated_native_only["advisory_ai_only"] = True
        isolated_native_only["operational_approval_granted"] = True
        return isolated_native_only, "advisory_ai_cannot_grant_approval"

    if mutation_id == "nc_passive_discovery_claims_compute_opt_in_true":
        report["passive_discovery_only"] = True
        report["compute_opt_in"] = True
        return report, "compute_opt_in_boundary_violation"

    if mutation_id == "nc_unit_identifier_leaked_in_hardware_catalog":
        report["hardware_catalog_entries"].append(
            {"manufacturer": "SyntheticVendor", "model": "Model-X1", "device_id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd"}
        )
        return report, "three_collections_unit_leak"

    if mutation_id == "nc_forbidden_secret_key_leaked_in_report":
        report["injected_fixture_marker"] = {"api_key": "synthetic-placeholder-test-only"}
        return report, "forbidden_secret_key_detected"

    raise AssertionError(f"Unknown mutation_id: {mutation_id}")


NEGATIVE_CONTROL_IDS = (
    "nc_mocked_hardware_labeled_approved_native",
    "nc_f2_emulator_labeled_native_platform",
    "nc_f0_synthetic_fixture_claiming_native_host_env",
    "nc_mixed_report_header_inflated_to_approved_native",
    "nc_mocked_hardware_grants_authoritative_approval",
    "nc_top_level_operational_approval_from_synthetic",
    "nc_denied_platform_permission_grants_authoritative_approval",
    "nc_denied_platform_permission_marked_observed_pass",
    "nc_capability_unavailable_collapsed_to_observed_pass",
    "nc_missing_native_capability_undisclosed_in_report",
    "nc_advisory_ai_only_grants_operational_approval",
    "nc_passive_discovery_claims_compute_opt_in_true",
    "nc_unit_identifier_leaked_in_hardware_catalog",
    "nc_forbidden_secret_key_leaked_in_report",
)


@pytest.mark.parametrize("mutation_id", NEGATIVE_CONTROL_IDS)
def test_negative_controls_reject_mixed_or_mislabeled_reports(mutation_id: str) -> None:
    mutated_report, expected_error = _mutate_mixed_report(mutation_id)
    with pytest.raises(EvidenceSeparationError) as exc_info:
        review_evidence_separation(mutated_report)
    assert exc_info.value.code == expected_error


# ---------------------------------------------------------------------------
# 5. Scoped verification report & explicit unexercised capabilities
# ---------------------------------------------------------------------------


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability disclosures without mutating files."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay ST02 separation checks in-memory and confirm pinned files stay unchanged."""
    pinned_paths = {
        "parent_doc": PARENT_DOC_PATH,
        "parent_fixture": PARENT_FIXTURE_PATH,
        "parent_test": PARENT_TEST_PATH,
        "st01_doc": ST01_DOC_PATH,
        "st01_fixture": ST01_FIXTURE_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "e20_wp06_receipt": E20_WP06_RECEIPT_PATH,
    }
    pre_hashes = {key: _sha256_file(path) for key, path in pinned_paths.items()}

    mixed_res = review_evidence_separation(
        _make_valid_separated_mixed_report(include_isolated_native_f3=True)
    )
    negative_results: list[dict[str, Any]] = []
    for mutation_id in NEGATIVE_CONTROL_IDS:
        mutated, expected_code = _mutate_mixed_report(mutation_id)
        try:
            review_evidence_separation(mutated)
            passed = False
        except EvidenceSeparationError as exc:
            passed = exc.code == expected_code
        negative_results.append({"mutation_id": mutation_id, "passed": passed})

    post_hashes = {key: _sha256_file(path) for key, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "authoritative_approval_granted": False,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_negative_controls_passed": all(r["passed"] for r in negative_results),
        "mixed_separation_summary": mixed_res,
        "exercised": {
            "positive_mixed_separation_cases": 2,
            "negative_control_rejections": len(negative_results),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["authoritative_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_negative_controls_passed"] is True
    assert report["exercised"] == {
        "positive_mixed_separation_cases": 2,
        "negative_control_rejections": 14,
    }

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
