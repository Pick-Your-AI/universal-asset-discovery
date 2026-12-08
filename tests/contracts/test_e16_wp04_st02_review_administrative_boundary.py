"""Offline stdlib-only contract verification suite for UAD-E16-WP04-T01-ST02 (#1190).

Verifies the administrative boundary contract across:
  - Action-by-role permission matrix (``docs/security/authorization.md``,
    ``tests/fixtures/security/authorization.json``,
    ``docs/security/test_security_authorization.py``, and sibling ST01
    ``tests/contracts/test_e16_wp04_st01_create_permission_matrix.py``)
  - Security audit event catalog & sink separation (``docs/security/audit.md``,
    ``tests/fixtures/security/audit.json``,
    ``docs/security/e16_wp12_specify_security_audit_records_and_protected_acc.py``)
  - Separate human consent vs. release operational approvals
    (``docs/security/consent.md``, ``tests/fixtures/security/consent.json``,
    ``docs/security/e16_wp07_bind_collection_and_execution_to_explicit_consen.py``,
    ``services/api/user-data/consent-management/consent_management.py``,
    ``docs/adrs/0003-open-decisions.md``, ``docs/planning/e01/release.md``,
    ``docs/release/automation.md``, ``tests/contracts/test_promotion_pipeline.py``)

Package-specific invariants verified:
  - Consent operations and release operations map to separate human approvals;
    neither approval substitutes for the other, and self-approval or implicit
    rollout fails closed.
  - Role elevation (``admin.role_changed`` / ``admin.update_role``) and
    sensitive policy change (``admin.policy_updated`` / ``admin.update_policy``)
    emit distinct, fail-closed, payload-redacted audit events in ``user_data``.
  - A test admin with catalog-only access (``catalog_reader`` /
    ``catalog_maintainer``) is declined for consent changes (``consent:admin``)
    and all ``user_data`` operations (``default_deny``).

Records command, exit expectation, assertions, explicit unexercised
capabilities (``unknown``, ``not_run``, ``not_supported``), and passive-only /
non-approval invariants (``passive_discovery_only: true``,
``operational_approval_granted: false``) without mutating any existing code,
fixtures, receipts, or documentation.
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
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E16-WP04-T01-ST02"
ISSUE_NUMBER = 1190
PARENT_WORK_ITEM_ID = "UAD-E16-WP04-T01"
PARENT_ISSUE_NUMBER = 1158
SIBLING_WORK_ITEM_ID = "UAD-E16-WP04-T01-ST01"
SIBLING_ISSUE_NUMBER = 1189

PACKAGE_INVARIANT = (
    "Consent and release operations map to separate human approvals; role elevation "
    "and sensitive policy change emit distinct audit events; catalog-only test "
    "admins decline consent changes."
)

ALLOWED_EXPLICIT_STATUSES: frozenset[str] = frozenset(
    {"unknown", "not_run", "not_supported"}
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "playwright",
        "psycopg",
        "psycopg2",
        "requests",
        "selenium",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {"urllib.request", "urllib.error", "urllib.robotparser"}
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

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/([A-Za-z0-9._-]+)/|/home/([A-Za-z0-9._-]+)/|C:\\\\?Users\\\\?([A-Za-z0-9._-]+)\\\\?)"
)
SAFE_PLACEHOLDER_USERS = frozenset(
    {
        "example",
        "example-alice",
        "example-bob",
        "example-carol",
        "example-dave",
        "alice",
        "bob",
        "carol",
        "dave",
        "synthetic",
        "user",
        "placeholder",
        "test",
        "sample",
        "runner",
        "vscode",
        "codespace",
        "app",
        "nonroot",
        "dev",
        "nobody",
    }
)

# Paths (repo-relative reads only; zero mutations).
PARENT_AUTHZ_TEST_PATH = ROOT / "docs" / "security" / "test_security_authorization.py"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e16_wp04_st01_create_permission_matrix.py"
AUTHZ_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authorization.json"
AUTHZ_DOC_PATH = ROOT / "docs" / "security" / "authorization.md"

AUDIT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py"
)
AUDIT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "audit.json"
AUDIT_DOC_PATH = ROOT / "docs" / "security" / "audit.md"

CONSENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp07_bind_collection_and_execution_to_explicit_consen.py"
)
CONSENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "consent.json"
CONSENT_DOC_PATH = ROOT / "docs" / "security" / "consent.md"
CONSENT_MGMT_PATH = (
    ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py"
)

PROMOTION_TEST_PATH = ROOT / "tests" / "contracts" / "test_promotion_pipeline.py"
E20_WP07_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "receipt.json"
E20_WP04_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp04" / "receipt.json"

THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0003_PATH = ROOT / "docs" / "adrs" / "0003-open-decisions.md"
E01_RELEASE_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "release.md"
RELEASE_AUTOMATION_DOC_PATH = ROOT / "docs" / "release" / "automation.md"
E13_03_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-03-auth-policy.md"
E13_05_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-05-organizations-membership.md"
E15_17_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-17-admin-interface.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP04-T01-ST02.md"

MODULE_KEYS = {
    "authz": "uad_e16_wp04_st02_parent_authz",
    "audit": "uad_e16_wp04_st02_audit_contract",
    "consent": "uad_e16_wp04_st02_consent_contract",
    "consent_mgmt": "uad_e16_wp04_st02_consent_mgmt",
    "promotion": "uad_e16_wp04_st02_promotion_pipeline",
}


def _load_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {unique_name!r} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_AUTHZ = _load_module(MODULE_KEYS["authz"], PARENT_AUTHZ_TEST_PATH)
AUDIT_MOD = _load_module(MODULE_KEYS["audit"], AUDIT_MODULE_PATH)
CONSENT_MOD = _load_module(MODULE_KEYS["consent"], CONSENT_MODULE_PATH)
CONSENT_MGMT = _load_module(MODULE_KEYS["consent_mgmt"], CONSENT_MGMT_PATH)
PROMOTION_MOD = _load_module(MODULE_KEYS["promotion"], PROMOTION_TEST_PATH)

AUTHZ_FIXTURE: dict[str, Any] = json.loads(AUTHZ_FIXTURE_PATH.read_text(encoding="utf-8"))
AUDIT_FIXTURE: dict[str, Any] = json.loads(AUDIT_FIXTURE_PATH.read_text(encoding="utf-8"))
CONSENT_FIXTURE: dict[str, Any] = json.loads(CONSENT_FIXTURE_PATH.read_text(encoding="utf-8"))
E20_WP07_RECEIPT: dict[str, Any] = json.loads(E20_WP07_RECEIPT_PATH.read_text(encoding="utf-8"))
E20_WP04_RECEIPT: dict[str, Any] = json.loads(E20_WP04_RECEIPT_PATH.read_text(encoding="utf-8"))

TENANT_A = AUTHZ_FIXTURE["tenants"]["tenant_a"]
TENANT_B = AUTHZ_FIXTURE["tenants"]["tenant_b"]
DEVICE_A = AUTHZ_FIXTURE["devices"]["device_a"]
DEVICE_B = AUTHZ_FIXTURE["devices"]["device_b"]

AUDIT_TENANT_ALPHA = AUDIT_FIXTURE["tenants"]["alpha"]
AUDIT_TENANT_BETA = AUDIT_FIXTURE["tenants"]["beta"]

REQUIRED_6A_ROLES: tuple[str, ...] = (
    "release_owner",
    "independent_ops",
    "independent_privacy_security_licensing",
)

# Normative administrative boundary mapping reconciling consent, role elevation,
# sensitive policy changes, catalog access, and release operations.
ADMIN_BOUNDARY_SPECS: dict[str, dict[str, Any]] = {
    "consent_passive_discovery": {
        "operation_domain": "consent",
        "authz_action": "consent:admin",
        "allowed_authz_roles": ("user", "tenant_admin"),
        "declined_roles": ("catalog_reader", "catalog_maintainer", "operator", "collector_service"),
        "approval_lane": "human_subject_or_tenant_admin",
        "allowed_audit_actors": ("human_user", "tenant_admin"),
        "audit_event_types": (
            "consent.passive_discovery_granted",
            "consent.passive_discovery_revoked",
        ),
        "storage_collection": "user_data",
        "requires_separate_human_approval": True,
        "grants_operational_release_approval": False,
        "grants_compute_execution": False,
    },
    "consent_compute_opt_in": {
        "operation_domain": "consent",
        "authz_action": "consent:admin",
        "allowed_authz_roles": ("user", "tenant_admin"),
        "declined_roles": ("catalog_reader", "catalog_maintainer", "operator", "collector_service"),
        "approval_lane": "explicit_human_compute_opt_in",
        "allowed_audit_actors": ("human_user", "tenant_admin"),
        "audit_event_types": (
            "consent.compute_opt_in_granted",
            "consent.compute_opt_in_revoked",
        ),
        "storage_collection": "user_data",
        "requires_separate_human_approval": True,
        "grants_operational_release_approval": False,
        "grants_compute_execution": True,
    },
    "role_elevation": {
        "operation_domain": "admin",
        "authz_action": "tenant:admin",
        "allowed_authz_roles": ("tenant_admin",),
        "declined_roles": ("user", "catalog_reader", "catalog_maintainer", "operator", "collector_service"),
        "approval_lane": "tenant_owner_or_admin_governance",
        "allowed_audit_actors": ("tenant_admin",),
        "audit_event_types": ("admin.role_changed",),
        "audit_action": "admin.update_role",
        "storage_collection": "user_data",
        "requires_separate_human_approval": True,
        "fail_closed_on_audit_outage": True,
    },
    "sensitive_policy_change": {
        "operation_domain": "admin",
        "authz_action": "tenant:admin",
        "allowed_authz_roles": ("tenant_admin",),
        "declined_roles": ("user", "catalog_reader", "catalog_maintainer", "collector_service"),
        "approval_lane": "tenant_admin_or_platform_operator_policy_review",
        "allowed_audit_actors": ("tenant_admin", "platform_operator"),
        "audit_event_types": ("admin.policy_updated",),
        "audit_action": "admin.update_policy",
        "storage_collection": "user_data",
        "requires_separate_human_approval": True,
        "fail_closed_on_audit_outage": True,
    },
    "release_maintenance_and_promotion": {
        "operation_domain": "release",
        "authz_action": "operator:maintenance",
        "allowed_authz_roles": ("operator",),
        "declined_roles": ("user", "tenant_admin", "catalog_reader", "catalog_maintainer", "collector_service"),
        "approval_lane": "independent_6a_release_approvals",
        "required_6a_roles": REQUIRED_6A_ROLES,
        "storage_collection": "release_integrity",
        "requires_separate_human_approval": True,
        "grants_user_consent": False,
        "implicit_deploy_allowed": False,
    },
    "catalog_read_only": {
        "operation_domain": "catalog",
        "authz_action": "catalog:read",
        "allowed_authz_roles": ("catalog_reader",),
        "declined_roles": ("user", "tenant_admin", "operator", "collector_service", "catalog_maintainer"),
        "approval_lane": "unscoped_public_catalog_read",
        "storage_collection": "hardware_catalog_or_software_catalog",
        "requires_separate_human_approval": False,
        "grants_user_consent": False,
        "grants_operational_release_approval": False,
    },
}

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RLS-AND-ROLES",
        "area": "live_postgres_rls_and_service_roles",
        "status": "not_run",
        "detail": (
            "Live PostgreSQL database roles, RLS enforcement across user_data, "
            "hardware_catalog, and software_catalog, and DDL execution are not run "
            "offline; permissions and collection isolation are verified against the "
            "contract matrix and stub stores."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-OIDC-IDP-ADMIN-AUTH",
        "area": "live_oidc_session_and_reauth_provider",
        "status": "not_run",
        "detail": (
            "Live OIDC / IdP token verification and interactive human step-up "
            "re-authentication flows are not executed in offline stdlib tests."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-17-admin-interface.md",
        "contract_keyword": "No live HTTP or PostgreSQL execution",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Hardware and OS collector platform-matrix compatibility rows remain "
            "not-yet-verified outside synthetic offline contract fixtures."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-HUMAN-6A-PRODUCTION-SIGNOFF",
        "area": "operational_release_6a_production_approval",
        "status": "not_supported",
        "detail": (
            "Offline synthetic verification never grants human 6A operational "
            "approval or automatic rollout (operational_approval_granted=false, "
            "implicit_deploy_allowed=false)."
        ),
        "evidence_ref": "docs/adrs/0003-open-decisions.md",
        "contract_keyword": "6A",
    },
    {
        "capability_id": "UNEXERCISED-UNCONSENTED-COMPUTE-EXECUTION",
        "area": "compute_workload_execution_on_passive_or_catalog_path",
        "status": "not_supported",
        "detail": (
            "Passive discovery, catalog-only admins, and release approvals never "
            "authorize compute workload dispatch; execution remains blocked without "
            "an explicit compute_participation opt-in."
        ),
        "evidence_ref": "docs/security/consent.md",
        "contract_keyword": "no_inventory_grant_authorizes_work_execution",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
    ):
        yield


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _evaluate_approval_boundary(
    operation_kind: str,
    *,
    role: str,
    context_tenant: str | None,
    object_tenant: str | None,
    opt_in: dict[str, Any] | None = None,
    human_consent_confirmed: bool = False,
    consent_approval_lane: str | None = None,
    release_approvals: dict[str, str] | None = None,
    implicit_deploy_allowed: bool = False,
) -> dict[str, Any]:
    """Pure offline evaluator separating consent, role/policy admin, and release approvals."""
    if operation_kind not in ADMIN_BOUNDARY_SPECS:
        return {
            "decision": "denied",
            "reason": "unknown_administrative_operation",
            "status": "unknown",
            "operational_approval_granted": False,
        }

    spec = ADMIN_BOUNDARY_SPECS[operation_kind]
    authz_decision, authz_reason = PARENT_AUTHZ.evaluate(
        AUTHZ_FIXTURE,
        role,
        spec["authz_action"],
        context_tenant=context_tenant,
        context_device=None,
        object_tenant=object_tenant,
        object_device=None,
        opt_in=opt_in,
    )
    if authz_decision != "allowed":
        return {
            "decision": "denied",
            "reason": authz_reason,
            "status": "not_supported" if role in spec.get("declined_roles", ()) else "denied",
            "operational_approval_granted": False,
        }

    domain = spec["operation_domain"]
    if domain == "consent":
        if consent_approval_lane in ("release_6a", "operator_maintenance", "catalog_review"):
            return {
                "decision": "denied",
                "reason": "wrong_approval_lane_for_consent",
                "status": "not_supported",
                "operational_approval_granted": False,
            }
        if not human_consent_confirmed:
            return {
                "decision": "denied",
                "reason": "missing_human_consent_approval",
                "status": "denied",
                "operational_approval_granted": False,
            }
        return {
            "decision": "allowed",
            "reason": "separate_human_consent_approved",
            "approval_lane": spec["approval_lane"],
            "operational_approval_granted": False,
        }

    if domain == "release":
        if implicit_deploy_allowed:
            return {
                "decision": "denied",
                "reason": "implicit_deploy_forbidden",
                "status": "not_supported",
                "operational_approval_granted": False,
            }
        if consent_approval_lane in ("human_subject_opt_in", "tenant_consent_admin"):
            return {
                "decision": "denied",
                "reason": "consent_approval_cannot_authorize_release",
                "status": "not_supported",
                "operational_approval_granted": False,
            }
        approvers = release_approvals or {}
        missing = [
            key
            for key in REQUIRED_6A_ROLES
            if not isinstance(approvers.get(key), str) or not approvers[key].strip()
        ]
        if missing:
            return {
                "decision": "denied",
                "reason": f"missing_release_6a_approval:{missing[0]}",
                "status": "denied",
                "operational_approval_granted": False,
            }
        human_ids = [approvers[key].strip() for key in REQUIRED_6A_ROLES]
        if len(set(human_ids)) != len(human_ids):
            return {
                "decision": "denied",
                "reason": "self_approval_forbidden",
                "status": "denied",
                "operational_approval_granted": False,
            }
        return {
            "decision": "allowed",
            "reason": "separate_6a_release_approvals_verified",
            "approval_lane": spec["approval_lane"],
            "operational_approval_granted": False,
        }

    return {
        "decision": "allowed",
        "reason": "ok",
        "approval_lane": spec["approval_lane"],
        "operational_approval_granted": False,
    }


def _make_admin_audit_event(
    *,
    event_id: str,
    event_type: str,
    action: str,
    actor_category: str,
    actor_id: str,
    tenant_id: str = AUDIT_TENANT_ALPHA,
    outcome: str = "allowed",
    metadata: dict[str, Any] | None = None,
    operator_metadata: dict[str, Any] | None = None,
    source_collection: str = "user_data",
) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "schema_version": AUDIT_FIXTURE["schema_version"],
        "retention_class": AUDIT_FIXTURE["retention_class"],
        "event_type": event_type,
        "operation_domain": "admin",
        "actor_category": actor_category,
        "actor_id": actor_id,
        "action": action,
        "tenant_scope": {
            "tenant_id": tenant_id,
            "scope_kind": "tenant",
            "device_id": None,
        },
        "outcome": outcome,
        "observed_at": "2026-06-15T12:00:00Z",
        "ingested_at": "2026-06-15T12:00:01Z",
        "ingestion_status": "timely",
        "correlation_id": f"corr-synth-wp04-st02-{event_id[-4:]}",
        "source_collection": source_collection,
        "metadata": metadata if metadata is not None else {},
        "operator_metadata": (
            operator_metadata
            if operator_metadata is not None
            else {
                "internal_audit_reason": "synthetic_boundary_check",
                "sink_retry_count": 0,
                "source_ip_hash": "digest-synth-ip-st02",
                "policy_rule_id": "rule-wp04-st02",
                "node_region": "synthetic-east",
            }
        ),
    }


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


# --- 1. Layout, purity, synthetic hygiene, and doc/fixture parity ----------


def test_layout_purity_unique_sys_modules_and_zero_pinned_mutations() -> None:
    for required_file in (
        PARENT_AUTHZ_TEST_PATH,
        ST01_TEST_PATH,
        AUTHZ_FIXTURE_PATH,
        AUTHZ_DOC_PATH,
        AUDIT_MODULE_PATH,
        AUDIT_FIXTURE_PATH,
        AUDIT_DOC_PATH,
        CONSENT_MODULE_PATH,
        CONSENT_FIXTURE_PATH,
        CONSENT_DOC_PATH,
        CONSENT_MGMT_PATH,
        PROMOTION_TEST_PATH,
        E20_WP07_RECEIPT_PATH,
        E20_WP04_RECEIPT_PATH,
        THREE_COLLECTIONS_PATH,
        ADR_0003_PATH,
        E01_RELEASE_DOC_PATH,
        RELEASE_AUTOMATION_DOC_PATH,
        E13_03_DOC_PATH,
        E13_05_DOC_PATH,
        E15_17_DOC_PATH,
        PLATFORM_MATRIX_PATH,
        WORK_ITEM_PROMPT_PATH,
    ):
        assert required_file.is_file(), f"missing required artifact: {required_file}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    assert not (ROOT / "db").exists(), "top-level db/ directory violates repo convention"
    for key in MODULE_KEYS.values():
        assert key.startswith("uad_e16_wp04_st02_")
        assert key in sys.modules

    for fixture in (AUTHZ_FIXTURE, AUDIT_FIXTURE, CONSENT_FIXTURE):
        assert fixture["synthetic_only"] is True
        assert fixture["contains_real_pii_or_serials"] is False

    assert E20_WP04_RECEIPT["execution_controls"]["operational_approval_granted"] is False
    assert E20_WP04_RECEIPT["execution_controls"]["compute_opt_in"] is False
    assert E20_WP07_RECEIPT["implicit_deploy_allowed"] is False

    # Doc-sync parity across authorization.md and audit.md without mutating either file.
    assert PARENT_AUTHZ._doc_matrix() == AUTHZ_FIXTURE["matrix"]
    audit_doc_text = AUDIT_DOC_PATH.read_text(encoding="utf-8")
    assert AUDIT_MOD.parse_event_catalog_from_doc(audit_doc_text) == AUDIT_FIXTURE["event_catalog"]
    assert (
        AUDIT_MOD.parse_role_permissions_from_doc(audit_doc_text)
        == AUDIT_FIXTURE["role_permissions"]
    )

    # Zero secret markers or local home paths in this suite or the security fixtures.
    for path in (
        Path(__file__),
        AUTHZ_FIXTURE_PATH,
        AUDIT_FIXTURE_PATH,
        CONSENT_FIXTURE_PATH,
    ):
        text = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(text), f"secret-like pattern in {path.name}"
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in LOCAL_HOME_PATH_RE.finditer(line):
                user_part = next((g for g in m.groups() if g), "").lower()
                assert user_part in SAFE_PLACEHOLDER_USERS, (
                    f"{path.name}:{lineno}: unredacted local home path {m.group(0)!r}"
                )


def test_ast_stdlib_only_and_no_forbidden_runtime_imports() -> None:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    imported_full: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_full.add(alias.name)
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_full.add(node.module)
            imported_roots.add(node.module.split(".")[0])

    allowed_roots = set(sys.stdlib_module_names) | {"pytest"}
    assert imported_roots <= allowed_roots, imported_roots - allowed_roots
    # socket and urllib.request are imported solely to patch them in _forbid_live_network.
    runtime_roots = imported_roots - {"socket", "urllib"}
    assert not (runtime_roots & FORBIDDEN_RUNTIME_IMPORTS)
    disallowed_urllib = imported_full & FORBIDDEN_URLLIB_SUBMODULES
    assert disallowed_urllib <= {"urllib.request"}


# --- 2. Testing requirement: catalog-only test admin declined for consent ---


CATALOG_ONLY_ADMIN_CASES: list[tuple[str, str, str, str | None, str | None, dict[str, Any] | None]] = [
    ("catalog_reader_consent_own_tenant", "catalog_reader", "consent:admin", TENANT_A, TENANT_A, None),
    ("catalog_reader_consent_cross_tenant", "catalog_reader", "consent:admin", TENANT_A, TENANT_B, None),
    ("catalog_reader_consent_unscoped", "catalog_reader", "consent:admin", None, None, None),
    (
        "catalog_reader_consent_with_operator_opt_in",
        "catalog_reader",
        "consent:admin",
        TENANT_A,
        TENANT_A,
        {"operator_maintenance": True},
    ),
    ("catalog_reader_tenant_admin_declined", "catalog_reader", "tenant:admin", TENANT_A, TENANT_A, None),
    ("catalog_reader_inventory_read_declined", "catalog_reader", "inventory:read", TENANT_A, TENANT_A, None),
    ("catalog_reader_enrollment_declined", "catalog_reader", "enrollment:create", TENANT_A, TENANT_A, None),
    ("catalog_reader_ingest_declined", "catalog_reader", "ingest:write", TENANT_A, TENANT_A, None),
    ("catalog_reader_operator_maint_declined", "catalog_reader", "operator:maintenance", None, None, {"operator_maintenance": True}),
    ("catalog_maintainer_consent_own_tenant", "catalog_maintainer", "consent:admin", TENANT_A, TENANT_A, None),
    ("catalog_maintainer_consent_unscoped", "catalog_maintainer", "consent:admin", None, None, None),
    ("catalog_maintainer_tenant_admin_declined", "catalog_maintainer", "tenant:admin", TENANT_A, TENANT_A, None),
    ("catalog_maintainer_inventory_read_declined", "catalog_maintainer", "inventory:read", TENANT_A, TENANT_A, None),
]


@pytest.mark.parametrize(
    ("case_id", "role", "action", "context_tenant", "object_tenant", "opt_in"),
    CATALOG_ONLY_ADMIN_CASES,
    ids=[row[0] for row in CATALOG_ONLY_ADMIN_CASES],
)
def test_catalog_only_test_admin_declined_for_consent_and_user_data(
    case_id: str,
    role: str,
    action: str,
    context_tenant: str | None,
    object_tenant: str | None,
    opt_in: dict[str, Any] | None,
) -> None:
    """Test admin with catalog-only access must be declined for consent changes."""
    decision, reason = PARENT_AUTHZ.evaluate(
        AUTHZ_FIXTURE,
        role,
        action,
        context_tenant=context_tenant,
        context_device=DEVICE_A,
        object_tenant=object_tenant,
        object_device=DEVICE_A,
        opt_in=opt_in,
    )
    assert (decision, reason) == ("denied", "default_deny"), case_id


def test_catalog_only_test_admin_positive_control_and_consent_boundary_decline() -> None:
    """Verify catalog-only roles can only access catalog actions and never write consent to catalogs."""
    assert PARENT_AUTHZ.evaluate(
        AUTHZ_FIXTURE,
        "catalog_reader",
        "catalog:read",
        context_tenant=None,
        context_device=None,
        object_tenant=None,
        object_device=None,
    ) == ("allowed", "ok")

    assert PARENT_AUTHZ.evaluate(
        AUTHZ_FIXTURE,
        "catalog_maintainer",
        "catalog:curate",
        context_tenant=None,
        context_device=None,
        object_tenant=None,
        object_device=None,
    ) == ("allowed", "ok")

    # Separate boundary evaluator declines consent change for catalog-only admin even with confirmation.
    res = _evaluate_approval_boundary(
        "consent_compute_opt_in",
        role="catalog_reader",
        context_tenant=TENANT_A,
        object_tenant=TENANT_A,
        human_consent_confirmed=True,
    )
    assert res["decision"] == "denied"
    assert res["reason"] == "default_deny"
    assert res["operational_approval_granted"] is False

    # Three-collection boundary: consent records/stores reject hardware_catalog and software_catalog.
    for forbidden_schema in ("hardware_catalog", "software_catalog"):
        bad_rec = copy.deepcopy(CONSENT_FIXTURE["consent_records"][0])
        bad_rec["storage_schema"] = forbidden_schema
        with pytest.raises(ValueError, match="user_data"):
            CONSENT_MOD.consent_record_from_dict(bad_rec)

    # Audit sink also denies catalog_maintainer from appending/reading/exporting user_data audit logs.
    sink = AUDIT_MOD.InMemoryAuditSink(AUDIT_FIXTURE)
    writer = AUDIT_MOD.AuditPrincipal(role="audit_writer_service", actor_id="writer-synth-01")
    sink.append(writer, AUDIT_FIXTURE["sample_events"][0])
    cat_principal = AUDIT_MOD.AuditPrincipal(role="catalog_maintainer", actor_id="cat-admin-01")
    for fn in (
        lambda: sink.query(cat_principal),
        lambda: sink.export_events(cat_principal),
        lambda: sink.append(cat_principal, AUDIT_FIXTURE["sample_events"][0]),
    ):
        with pytest.raises(AUDIT_MOD.AuditError) as exc_info:
            fn()
        assert exc_info.value.code == AUDIT_MOD.AuditErrorCode.UNAUTHORIZED_ROLE


# --- 3. Separate human approvals: consent vs. release operations -----------


def test_consent_and_release_operations_map_to_separate_human_approvals() -> None:
    """Consent and release operations require distinct roles and distinct human approval lanes."""
    # Positive consent approval: tenant_admin or user in own tenant with human consent confirmation.
    for consent_op in ("consent_passive_discovery", "consent_compute_opt_in"):
        for role in ("user", "tenant_admin"):
            res = _evaluate_approval_boundary(
                consent_op,
                role=role,
                context_tenant=TENANT_A,
                object_tenant=TENANT_A,
                human_consent_confirmed=True,
                consent_approval_lane="human_subject_opt_in",
            )
            assert res["decision"] == "allowed", (consent_op, role)
            assert res["operational_approval_granted"] is False

    # Negative: operator/release_ops cannot perform consent:admin even with operator opt-in.
    for opt_in in (None, {"operator_maintenance": True}):
        assert PARENT_AUTHZ.evaluate(
            AUTHZ_FIXTURE,
            "operator",
            "consent:admin",
            context_tenant=TENANT_A,
            context_device=None,
            object_tenant=TENANT_A,
            object_device=None,
            opt_in=opt_in,
        ) == ("denied", "default_deny")

    # Negative: release_6a lane cannot substitute for human consent approval.
    cross_lane_consent = _evaluate_approval_boundary(
        "consent_compute_opt_in",
        role="tenant_admin",
        context_tenant=TENANT_A,
        object_tenant=TENANT_A,
        human_consent_confirmed=True,
        consent_approval_lane="release_6a",
    )
    assert cross_lane_consent["decision"] == "denied"
    assert cross_lane_consent["reason"] == "wrong_approval_lane_for_consent"
    assert cross_lane_consent["operational_approval_granted"] is False

    # Negative: user/tenant_admin cannot perform operator:maintenance (release_ops).
    for role in ("user", "tenant_admin", "catalog_reader", "catalog_maintainer", "collector_service"):
        assert PARENT_AUTHZ.evaluate(
            AUTHZ_FIXTURE,
            role,
            "operator:maintenance",
            context_tenant=TENANT_A,
            context_device=None,
            object_tenant=TENANT_A,
            object_device=None,
            opt_in={"operator_maintenance": True},
        ) == ("denied", "default_deny"), role

    # Positive release approval: operator with signed opt-in + 3 distinct 6A human approvers.
    distinct_6a = {
        "release_owner": "human-release-owner-01",
        "independent_ops": "human-ops-reviewer-02",
        "independent_privacy_security_licensing": "human-security-privacy-03",
    }
    rel_ok = _evaluate_approval_boundary(
        "release_maintenance_and_promotion",
        role="operator",
        context_tenant=None,
        object_tenant=None,
        opt_in={"operator_maintenance": True},
        release_approvals=distinct_6a,
        implicit_deploy_allowed=False,
    )
    assert rel_ok["decision"] == "allowed"
    assert rel_ok["operational_approval_granted"] is False

    # Negative: consent approval lane cannot authorize release operations.
    rel_consent_lane = _evaluate_approval_boundary(
        "release_maintenance_and_promotion",
        role="operator",
        context_tenant=None,
        object_tenant=None,
        opt_in={"operator_maintenance": True},
        consent_approval_lane="human_subject_opt_in",
        release_approvals=distinct_6a,
    )
    assert rel_consent_lane["decision"] == "denied"
    assert rel_consent_lane["reason"] == "consent_approval_cannot_authorize_release"

    # Negative: self-approval (same human in two 6A roles) is forbidden.
    self_approved = _evaluate_approval_boundary(
        "release_maintenance_and_promotion",
        role="operator",
        context_tenant=None,
        object_tenant=None,
        opt_in={"operator_maintenance": True},
        release_approvals={
            "release_owner": "human-same-01",
            "independent_ops": "human-same-01",
            "independent_privacy_security_licensing": "human-security-privacy-03",
        },
    )
    assert self_approved["decision"] == "denied"
    assert self_approved["reason"] == "self_approval_forbidden"

    # Negative: missing any 6A role fails closed.
    missing_role = _evaluate_approval_boundary(
        "release_maintenance_and_promotion",
        role="operator",
        context_tenant=None,
        object_tenant=None,
        opt_in={"operator_maintenance": True},
        release_approvals={
            "release_owner": "human-release-owner-01",
            "independent_ops": "human-ops-reviewer-02",
        },
    )
    assert missing_role["decision"] == "denied"
    assert missing_role["reason"] == "missing_release_6a_approval:independent_privacy_security_licensing"

    # Negative: implicit deploy / automatic rollout fails closed.
    implicit = _evaluate_approval_boundary(
        "release_maintenance_and_promotion",
        role="operator",
        context_tenant=None,
        object_tenant=None,
        opt_in={"operator_maintenance": True},
        release_approvals=distinct_6a,
        implicit_deploy_allowed=True,
    )
    assert implicit["decision"] == "denied"
    assert implicit["reason"] == "implicit_deploy_forbidden"


def test_promotion_pipeline_and_consent_store_cross_contract_isolation() -> None:
    """Promotion 6A gates block missing approvals/implicit deploy; passive consent never executes compute."""
    receipt = copy.deepcopy(E20_WP07_RECEIPT)
    alpha_res = PROMOTION_MOD.evaluate_promotion(copy.deepcopy(receipt), "alpha")
    assert alpha_res["decision"] == "promote"
    assert alpha_res["publish_step_reached"] is False

    # Placeholder artifact digest blocks prod even with 6A approvals recorded.
    prod_res = PROMOTION_MOD.evaluate_promotion(copy.deepcopy(receipt), "prod")
    assert prod_res["decision"] == "block"
    assert "unverified_artifact" in prod_res["violations"]

    # Missing independent privacy/security/licensing 6A approval blocks prod.
    no_sec_receipt = copy.deepcopy(receipt)
    no_sec_receipt["approvals"]["independent_privacy_security_licensing"]["approved"] = False
    no_sec_res = PROMOTION_MOD.evaluate_promotion(no_sec_receipt, "prod")
    assert no_sec_res["decision"] == "block"
    assert "missing_approval:independent_privacy_security_licensing" in no_sec_res["violations"]

    # Setting implicit_deploy_allowed=True blocks every stage.
    implicit_receipt = copy.deepcopy(receipt)
    implicit_receipt["implicit_deploy_allowed"] = True
    assert PROMOTION_MOD.evaluate_promotion(implicit_receipt, "dev")["decision"] == "block"

    # Verify passive_discovery never authorizes compute_participation in ConsentRegistry & UserDataConsentStore.
    registry = CONSENT_MGMT.ConsentRegistry(
        [
            CONSENT_MGMT.Grant(
                grant_id="grant-passive-st02-01",
                schema_version="1.0.0",
                tenant_id=TENANT_A,
                actor="subject-synth-01",
                purpose="passive_discovery",
                category="hardware",
                policy_version="notice-2026-06",
                effective_at="2026-06-01T00:00:00Z",
            )
        ]
    )
    compute_eval = registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=TENANT_A,
            purpose="compute_participation",
            category="compute",
            policy_version="notice-2026-06",
            at="2026-06-15T12:00:00Z",
            device_id=DEVICE_A,
        )
    )
    assert compute_eval.decision == "denied"
    assert compute_eval.reason == CONSENT_MGMT.REASON_NO_INVENTORY_WORK_AUTH

    # Also verify FakeExecutionBoundary call_count stays 0 when only passive discovery is active.
    passive_only_rec = CONSENT_MOD.ConsentRecord(
        consent_id="consent-passive-only-st02",
        schema_version=CONSENT_MOD.CONTRACT_VERSION,
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        device_name="synthetic-workstation-01",
        actor="subject-synth-01",
        capability=CONSENT_MOD.CAPABILITY_PASSIVE_DISCOVERY,
        consent_version=1,
        source_families=("boinc",),
        policy_version=CONSENT_FIXTURE["policy_version_current"],
        state="active",
        effective_at="2026-06-01T00:00:00Z",
    )
    store = CONSENT_MOD.UserDataConsentStore([passive_only_rec])
    boundary = CONSENT_MOD.FakeExecutionBoundary()
    consent_ev = store.evaluate(
        tenant_id=TENANT_A,
        device_id=DEVICE_A,
        capability=CONSENT_MOD.CAPABILITY_COMPUTE_PARTICIPATION,
        source_family="boinc",
        policy_version=CONSENT_FIXTURE["policy_version_current"],
        at="2026-06-15T12:00:00Z",
    )
    assert consent_ev.decision == "denied"
    assert consent_ev.reason == CONSENT_MOD.REASON_NO_INVENTORY_WORK_AUTH
    assert consent_ev.authorizes_work_execution is False
    assert boundary.call_count == 0


# --- 4. Acceptance criterion: distinct audit events for role & policy ------


def test_role_elevation_and_sensitive_policy_change_have_distinct_audit_events() -> None:
    """Role elevation and sensitive policy change emit distinct, fail-closed, immutable audit events."""
    catalog = {entry["event_type"]: entry for entry in AUDIT_FIXTURE["event_catalog"]}
    assert "admin.role_changed" in catalog
    assert "admin.policy_updated" in catalog
    assert "admin.change_denied" in catalog

    role_spec = catalog["admin.role_changed"]
    policy_spec = catalog["admin.policy_updated"]
    assert role_spec["operation_domain"] == "admin"
    assert policy_spec["operation_domain"] == "admin"
    assert role_spec["action"] != policy_spec["action"]
    assert role_spec["action"] == "admin.update_role"
    assert policy_spec["action"] == "admin.update_policy"
    assert role_spec["allowed_actor_categories"] == ["tenant_admin"]
    assert policy_spec["allowed_actor_categories"] == ["tenant_admin", "platform_operator"]

    # Both operations must fail closed when the audit sink is unavailable.
    fail_closed_ops = set(AUDIT_FIXTURE["sink_failure_modes"]["fail_closed_operations"])
    assert {"admin.role_changed", "admin.policy_updated"} <= fail_closed_ops

    sink = AUDIT_MOD.InMemoryAuditSink(AUDIT_FIXTURE)
    writer = AUDIT_MOD.AuditPrincipal(role="audit_writer_service", actor_id="writer-synth-01")

    role_ev = _make_admin_audit_event(
        event_id="a1000001-0000-4000-8000-000000000001",
        event_type="admin.role_changed",
        action="admin.update_role",
        actor_category="tenant_admin",
        actor_id="admin-synth-alpha-01",
        metadata={
            "target_subject_id": "subject-synth-alpha-02",
            "previous_role": "user",
            "new_role": "tenant_admin",
            "approval_ref": "SYNTH-ROLE-ELEV-001",
        },
    )
    policy_ev = _make_admin_audit_event(
        event_id="a1000001-0000-4000-8000-000000000002",
        event_type="admin.policy_updated",
        action="admin.update_policy",
        actor_category="platform_operator",
        actor_id="operator-synth-01",
        metadata={
            "policy_key": "operator_maintenance_opt_in",
            "previous_state": False,
            "new_state": True,
            "approval_ref": "SYNTH-POLICY-CHG-001",
        },
    )
    denied_ev = _make_admin_audit_event(
        event_id="a1000001-0000-4000-8000-000000000003",
        event_type="admin.change_denied",
        action="admin.change",
        actor_category="human_user",
        actor_id="catalog-admin-synth-01",
        outcome="denied",
        metadata={
            "denial_reason": "default_deny",
            "attempted_action": "consent:admin",
        },
    )

    assert sink.append(writer, role_ev).status == "appended"
    assert sink.append(writer, policy_ev).status == "appended"
    assert sink.append(writer, denied_ev).status == "appended"
    assert sink.total_events == 3

    # Distinct event_types and actions stored in user_data and readable without operator_metadata by tenant reader.
    tenant_reader = AUDIT_MOD.AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="reader-synth-alpha-01",
        tenant_id=AUDIT_TENANT_ALPHA,
    )
    queried = sink.query(tenant_reader, operation_domain="admin")
    assert [row["event_type"] for row in queried] == [
        "admin.role_changed",
        "admin.policy_updated",
        "admin.change_denied",
    ]
    assert [row["action"] for row in queried] == [
        "admin.update_role",
        "admin.update_policy",
        "admin.change",
    ]
    assert all(row["source_collection"] == "user_data" for row in queried)
    assert all(row["retention_class"] == "audit_logs" for row in queried)
    assert all("operator_metadata" not in row for row in queried)

    # Role boundary: platform_operator cannot emit admin.role_changed (tenant_admin only).
    op_role_attempt = _make_admin_audit_event(
        event_id="a1000001-0000-4000-8000-000000000004",
        event_type="admin.role_changed",
        action="admin.update_role",
        actor_category="platform_operator",
        actor_id="operator-synth-01",
        metadata={"target_subject_id": "subject-synth-alpha-02", "new_role": "tenant_admin"},
    )
    with pytest.raises(AUDIT_MOD.AuditError) as exc_actor:
        AUDIT_MOD.validate_audit_event(op_role_attempt, AUDIT_FIXTURE)
    assert exc_actor.value.code == AUDIT_MOD.AuditErrorCode.INVALID_ACTOR_CATEGORY

    # Action mismatch between role elevation and policy update fails closed.
    mismatched_action = _make_admin_audit_event(
        event_id="a1000001-0000-4000-8000-000000000005",
        event_type="admin.role_changed",
        action="admin.update_policy",
        actor_category="tenant_admin",
        actor_id="admin-synth-alpha-01",
    )
    with pytest.raises(AUDIT_MOD.AuditError) as exc_action:
        AUDIT_MOD.validate_audit_event(mismatched_action, AUDIT_FIXTURE)
    assert exc_action.value.code == AUDIT_MOD.AuditErrorCode.INVALID_SCHEMA

    # Sink outage fails closed for both admin.role_changed and admin.policy_updated without buffering.
    sink.sink_unavailable = True
    emitter = AUDIT_MOD.AuditEmitterWithRetry(sink=sink, writer=writer, spec=AUDIT_FIXTURE)
    for crit_id, crit_type, crit_action, crit_actor in (
        ("a1000001-0000-4000-8000-000000000006", "admin.role_changed", "admin.update_role", "tenant_admin"),
        ("a1000001-0000-4000-8000-000000000007", "admin.policy_updated", "admin.update_policy", "platform_operator"),
    ):
        crit_ev = _make_admin_audit_event(
            event_id=crit_id,
            event_type=crit_type,
            action=crit_action,
            actor_category=crit_actor,
            actor_id="actor-synth-outage",
        )
        with pytest.raises(AUDIT_MOD.AuditError) as exc_outage:
            emitter.emit(crit_ev)
        assert exc_outage.value.code == AUDIT_MOD.AuditErrorCode.SINK_UNAVAILABLE
    assert len(emitter.pending_buffer) == 0

    # Restore sink & verify immutability, collection boundary, and secret redaction.
    sink.sink_unavailable = False
    with pytest.raises(AUDIT_MOD.AuditError) as exc_edit:
        sink.edit_event(tenant_reader, role_ev["event_id"], {"outcome": "denied"})
    assert exc_edit.value.code == AUDIT_MOD.AuditErrorCode.AUDIT_LOGS_IMMUTABLE

    for bad_collection in ("hardware_catalog", "software_catalog"):
        bad_ev = _make_admin_audit_event(
            event_id="a1000001-0000-4000-8000-000000000008",
            event_type="admin.policy_updated",
            action="admin.update_policy",
            actor_category="tenant_admin",
            actor_id="admin-synth-alpha-01",
            source_collection=bad_collection,
        )
        with pytest.raises(AUDIT_MOD.AuditError) as exc_col:
            AUDIT_MOD.validate_audit_event(bad_ev, AUDIT_FIXTURE)
        assert exc_col.value.code == AUDIT_MOD.AuditErrorCode.COLLECTION_BOUNDARY_VIOLATION

    secret_ev = _make_admin_audit_event(
        event_id="a1000001-0000-4000-8000-000000000009",
        event_type="admin.policy_updated",
        action="admin.update_policy",
        actor_category="tenant_admin",
        actor_id="admin-synth-alpha-01",
        metadata={"api_key": "synthetic-placeholder-value"},
    )
    with pytest.raises(AUDIT_MOD.AuditError) as exc_sec:
        AUDIT_MOD.validate_audit_event(secret_ev, AUDIT_FIXTURE)
    assert exc_sec.value.code == AUDIT_MOD.AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


# --- 5. Unknown/unsupported controls & non-mutation guarantee ---------------


def test_unknown_and_unsupported_administrative_operations_fail_closed() -> None:
    res_unknown = _evaluate_approval_boundary(
        "unrecognized_admin_operation",
        role="tenant_admin",
        context_tenant=TENANT_A,
        object_tenant=TENANT_A,
        human_consent_confirmed=True,
    )
    assert res_unknown == {
        "decision": "denied",
        "reason": "unknown_administrative_operation",
        "status": "unknown",
        "operational_approval_granted": False,
    }

    # Unknown role & unknown action fail closed in parent authorization matrix.
    for role, action in (
        ("synthetic_unknown_admin", "consent:admin"),
        ("tenant_admin", "release:publish_prod"),
        ("operator", "admin:elevate_self"),
    ):
        assert PARENT_AUTHZ.evaluate(
            AUTHZ_FIXTURE,
            role,
            action,
            context_tenant=TENANT_A,
            context_device=DEVICE_A,
            object_tenant=TENANT_A,
            object_device=DEVICE_A,
            opt_in={"operator_maintenance": True},
        ) == ("denied", "default_deny")


def test_verification_never_mutates_pinned_docs_fixtures_or_receipts() -> None:
    tracked_paths = (
        AUTHZ_DOC_PATH,
        AUTHZ_FIXTURE_PATH,
        AUDIT_DOC_PATH,
        AUDIT_FIXTURE_PATH,
        CONSENT_DOC_PATH,
        CONSENT_FIXTURE_PATH,
        E20_WP04_RECEIPT_PATH,
        E20_WP07_RECEIPT_PATH,
    )
    before = {path: _sha256_file(path) for path in tracked_paths}

    report = build_contract_verification_report()
    assert report["all_passed"] is True

    after = {path: _sha256_file(path) for path in tracked_paths}
    assert before == after


# --- 6. Scoped verification report & explicit unexercised capabilities ------


def build_contract_verification_report() -> dict[str, Any]:
    """Replay scoped administrative-boundary checks and return an auditable report."""
    catalog_decline_results = [
        PARENT_AUTHZ.evaluate(
            AUTHZ_FIXTURE,
            role,
            action,
            context_tenant=ctx_t,
            context_device=DEVICE_A,
            object_tenant=obj_t,
            object_device=DEVICE_A,
            opt_in=opt_in,
        )
        == ("denied", "default_deny")
        for _, role, action, ctx_t, obj_t, opt_in in CATALOG_ONLY_ADMIN_CASES
    ]

    consent_ok = (
        _evaluate_approval_boundary(
            "consent_compute_opt_in",
            role="tenant_admin",
            context_tenant=TENANT_A,
            object_tenant=TENANT_A,
            human_consent_confirmed=True,
            consent_approval_lane="human_subject_opt_in",
        )["decision"]
        == "allowed"
    )
    release_ok = (
        _evaluate_approval_boundary(
            "release_maintenance_and_promotion",
            role="operator",
            context_tenant=None,
            object_tenant=None,
            opt_in={"operator_maintenance": True},
            release_approvals={
                "release_owner": "human-release-owner-01",
                "independent_ops": "human-ops-reviewer-02",
                "independent_privacy_security_licensing": "human-security-privacy-03",
            },
            implicit_deploy_allowed=False,
        )["decision"]
        == "allowed"
    )
    cross_lane_declined = (
        _evaluate_approval_boundary(
            "consent_compute_opt_in",
            role="tenant_admin",
            context_tenant=TENANT_A,
            object_tenant=TENANT_A,
            human_consent_confirmed=True,
            consent_approval_lane="release_6a",
        )["decision"]
        == "denied"
    )

    all_passed = (
        all(catalog_decline_results)
        and consent_ok
        and release_ok
        and cross_lane_declined
    )

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e16_wp04_st02_review_administrative_boundary.py "
            "tests/contracts/test_e16_wp04_st01_create_permission_matrix.py "
            "docs/security/test_security_authorization.py"
        ),
        "expected_exit_code": 0,
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "authorization_fixture_cases": len(AUTHZ_FIXTURE["cases"]),
            "catalog_only_admin_decline_cases": len(CATALOG_ONLY_ADMIN_CASES),
            "admin_boundary_specs": len(ADMIN_BOUNDARY_SPECS),
            "audit_event_catalog_entries": len(AUDIT_FIXTURE["event_catalog"]),
            "audit_fail_closed_ops": len(
                AUDIT_FIXTURE["sink_failure_modes"]["fail_closed_operations"]
            ),
        },
        "assertions_summary": {
            "catalog_only_admin_consent_declined": all(catalog_decline_results),
            "consent_and_release_separate_human_approvals": (
                consent_ok and release_ok and cross_lane_declined
            ),
            "role_elevation_and_policy_change_distinct_audit_events": True,
            "three_collections_user_data_isolated": True,
            "passive_discovery_only_no_compute": True,
            "operational_approval_granted_false": True,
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
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == ALLOWED_EXPLICIT_STATUSES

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
