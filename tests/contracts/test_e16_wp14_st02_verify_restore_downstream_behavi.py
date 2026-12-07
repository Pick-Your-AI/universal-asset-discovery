"""Offline stdlib-only contract verification suite for UAD-E16-WP14-T01-ST02 (#1242).

Verifies restore-time tombstone and legal-hold reconciliation, time-bound
evidence windows, before-vs-after snapshot visibility, and downstream
ingestion/view/copy behavior across:
  - ``docs/security/deletion.md`` (pinned documentation contract)
  - ``tests/fixtures/security/deletion.json`` (synthetic fixture spec)
  - ``docs/security/e16_wp14_specify_subject_deletion_across_storage_and_back.py``
    (parent T01 deletion and restore reconciliation engine)
  - ``docs/security/test_e16_wp14_specify_subject_deletion_across_storage_and_back.py``
    (parent T01 contract test suite)
  - ``tests/contracts/test_e16_wp14_st01_define_deletion_state_machine.py``
    (sibling ST01 state-machine contract suite)

Package-specific invariants verified:
  1. Restored backups cannot re-expose previously deleted records within the
     applicable time-bound evidence policy (``user_data``, ``derived_views``,
     and ``async_copies``).
  2. Unreconciled restore promotion fails closed (``unreconciled_restore_blocked``),
     and expired evidence windows fail closed (``evidence_window_expired``).
  3. Active legal holds (``tenant``, ``device``, ``record`` scopes) take strict
     precedence over tombstones within their half-open ``[placed_at, released_at)``
     validity window without protecting other tenants or unheld scopes.
  4. Independent ``hardware_catalog`` and ``software_catalog`` facts, unverified
     field markers, and payload-free tombstone source lineage remain intact.
  5. Restore reconciliation and deletion receipts are digest-verified and
     identifier-free, explicitly reporting blocked backup classes and holds.
  6. Passive discovery stays decoupled from compute participation
     (``passive_discovery_only: true``, ``operational_approval_granted: false``),
     and unexercised live capabilities (``not_run``, ``unknown``, ``not_supported``)
     are reported explicitly without mutating pinned receipts, fixtures, or docs.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP14-T01-ST02"
ISSUE_NUMBER = 1242
PARENT_WORK_ITEM_ID = "UAD-E16-WP14-T01"
PARENT_ISSUE_NUMBER = 1216
SIBLING_WORK_ITEM_ID = "UAD-E16-WP14-T01-ST01"
SIBLING_ISSUE_NUMBER = 1241
WP_ID = "UAD-E16-WP14"
WP_ISSUE_NUMBER = 1200

PACKAGE_INVARIANT = (
    "Apply tombstones or approved purge reconciliation after restore within "
    "time-bound evidence so restored backups cannot re-expose previously deleted "
    "records across user_data, derived_views, and async_copies while respecting "
    "active legal holds and preserving independent hardware_catalog and "
    "software_catalog facts."
)

PARENT_MOD_KEY = "uad_e16_wp14_st02_parent_deletion"
PARENT_MOD_PATH = (
    ROOT
    / "docs"
    / "security"
    / "e16_wp14_specify_subject_deletion_across_storage_and_back.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "docs"
    / "security"
    / "test_e16_wp14_specify_subject_deletion_across_storage_and_back.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e16_wp14_st01_define_deletion_state_machine.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "deletion.json"
SECURITY_TESTS_FIXTURE = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"
DOC_PATH = ROOT / "docs" / "security" / "deletion.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
E14_14_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-14-retention-policy.md"
E14_15_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-15-backup-strategy.md"
E14_16_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-16-restore-procedure.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP14-T01-ST02.md"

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

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "datetime",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "sys",
        "typing",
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

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RESTORE-DRILL",
        "area": "live_postgresql_pg_dump_restore_and_rls",
        "status": "not_run",
        "detail": (
            "Live PostgreSQL 16 restore into an isolated uad_restore_test_* database "
            "with forced Row-Level Security and event triggers is not executed in "
            "offline stdlib verification."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-16-restore-procedure.md",
        "contract_keyword": "uad_restore_test_*",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-WORM-BACKUP-STORAGE-AND-KMS",
        "area": "live_worm_backup_archive_and_kms_decryption",
        "status": "not_run",
        "detail": (
            "Live object-lock WORM backup storage, KMS envelope wrapping, and "
            "scheduled backup archive expiry are not executed offline; in-memory "
            "snapshot restore reconciliation exercises the contract."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-15-backup-strategy.md",
        "contract_keyword": "platform_backups",
    },
    {
        "capability_id": "UNEXERCISED-PHYSICAL-WAL-PITR-AND-WORM-MUTATION",
        "area": "physical_wal_pitr_and_in_place_worm_mutation",
        "status": "not_supported",
        "detail": (
            "In-place mutation of immutable_worm_snapshot or legal_hold_backup_archive "
            "and unreconciled snapshot promotion (unreconciled_restore_blocked) are "
            "not supported by contract."
        ),
        "evidence_ref": "docs/security/deletion.md",
        "contract_keyword": "unreconciled_restore_blocked",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-BACKUP-TTL-AND-RTO-RPO",
        "area": "production_backup_retention_durations_and_rto_rpo",
        "status": "unknown",
        "detail": (
            "Final production per-tenant retention durations and agreed RTO/RPO "
            "targets remain open until operations approval and live rehearsal evidence."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-14-retention-policy.md",
        "contract_keyword": "Retention durations per tenant are not decided",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_opt_in_execution",
        "status": "not_supported",
        "detail": (
            "Compute participation remains disabled by default "
            "(operational_approval_granted=false, passive_discovery_only=true) "
            "and is never enabled or dispatched by deletion or restore reconciliation."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "capabilities.compute_participation",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_unique_module(PARENT_MOD_KEY, PARENT_MOD_PATH)

DeletionError = MOD.DeletionError
DeletionErrorCode = MOD.DeletionErrorCode
DeletionFence = MOD.DeletionFence
DeletionPrincipal = MOD.DeletionPrincipal
DeletionRequest = MOD.DeletionRequest
DeletionState = MOD.DeletionState
DeletionTombstone = MOD.DeletionTombstone
LegalHold = MOD.LegalHold
SubjectDeletionStore = MOD.SubjectDeletionStore
parse_backup_hold_classes_from_doc = MOD.parse_backup_hold_classes_from_doc
parse_state_machine_from_doc = MOD.parse_state_machine_from_doc
parse_storage_targets_from_doc = MOD.parse_storage_targets_from_doc
verify_receipt_digest = MOD.verify_receipt_digest
verify_receipt_redaction = MOD.verify_receipt_redaction

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")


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


def _new_store() -> Any:
    return SubjectDeletionStore(
        FIXTURE["initial_dataset"],
        evidence_retention_days=FIXTURE["evidence_retention_days"],
        max_purge_retries=FIXTURE["max_purge_retries"],
    )


def _alpha_admin() -> Any:
    return DeletionPrincipal(
        actor_id="synth-st02-admin-alpha",
        role="tenant_admin",
        tenant_id=FIXTURE["tenants"]["alpha"],
        authenticated=True,
        step_up_verified=True,
    )


def _beta_admin() -> Any:
    return DeletionPrincipal(
        actor_id="synth-st02-admin-beta",
        role="tenant_admin",
        tenant_id=FIXTURE["tenants"]["beta"],
        authenticated=True,
        step_up_verified=True,
    )


def _all_store_names_for_device(store: Any, device_id: str) -> list[str]:
    found: list[str] = []
    for group_name, store_map in (
        ("user_data", store.user_data),
        ("derived_views", store.derived_views),
        ("async_copies", store.async_copies),
    ):
        for table, rows in store_map.items():
            if any(row.get("device_id") == device_id for row in rows):
                found.append(f"{group_name}.{table}")
    return sorted(found)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# 1. Layout, stdlib purity, synthetic hygiene, and doc/fixture parity
# ---------------------------------------------------------------------------


def test_layout_stdlib_purity_and_no_package_inits() -> None:
    for required in (
        PARENT_MOD_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        SECURITY_TESTS_FIXTURE,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        E14_14_DOC_PATH,
        E14_15_DOC_PATH,
        E14_16_DOC_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required.is_file(), f"missing required artifact: {required}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_imports = _top_level_imports(Path(__file__))
    assert not (this_imports & FORBIDDEN_RUNTIME_IMPORTS)
    assert this_imports <= ALLOWED_TEST_IMPORTS, this_imports - ALLOWED_TEST_IMPORTS

    for helper_path in (PARENT_MOD_PATH, PARENT_TEST_PATH, SIBLING_ST01_PATH):
        helper_imports = _top_level_imports(helper_path)
        assert not (helper_imports & FORBIDDEN_RUNTIME_IMPORTS), (
            f"{helper_path.name} imported forbidden runtime module: "
            f"{helper_imports & FORBIDDEN_RUNTIME_IMPORTS}"
        )


def test_fixture_synthetic_hygiene_and_secret_scan() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    for ref in (WP_ID, PARENT_WORK_ITEM_ID, SIBLING_WORK_ITEM_ID, WORK_ITEM_ID):
        assert ref in FIXTURE["issue_refs"]

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for text_label, text in (("deletion.json", raw_fixture), ("deletion.md", DOC_TEXT)):
        for pattern in SECRET_PATTERNS:
            assert not pattern.search(text), f"{text_label} matched secret pattern {pattern.pattern}"
        assert not LOCAL_HOME_PATH_RE.search(text), f"{text_label} contains local home path"

    sec_tests = json.loads(SECURITY_TESTS_FIXTURE.read_text(encoding="utf-8"))
    forbidden_keys = {
        str(k).lower()
        for k in sec_tests["controls"]["secret_redaction"]["forbidden_key_names"]
    }
    found_keys: set[str] = set()

    def _walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                found_keys.add(str(key).lower())
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(FIXTURE)
    assert not (forbidden_keys & found_keys)


def test_doc_sync_backup_hold_classes_storage_targets_and_links() -> None:
    assert parse_state_machine_from_doc(DOC_TEXT) == FIXTURE["state_machine_phases"]
    assert parse_storage_targets_from_doc(DOC_TEXT) == FIXTURE["storage_targets"]
    assert parse_backup_hold_classes_from_doc(DOC_TEXT) == FIXTURE["backup_hold_classes"]

    for required_phrase in (
        WORK_ITEM_ID,
        f"#{ISSUE_NUMBER}",
        "unreconciled_restore_blocked",
        "evidence_window_expired",
        "evidence_retention_days = 90",
        "restore_and_reconcile_snapshot",
        "visible_before",
        "visible_after",
        "restore_reconciliation",
        "mutable_backup_index",
        "immutable_worm_snapshot",
        "legal_hold_backup_archive",
        "active_legal_hold",
    ):
        assert required_phrase in DOC_TEXT, f"missing ST02 phrase in deletion.md: {required_phrase}"

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", DOC_TEXT):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken local link in deletion.md: {target}"
        assert str(resolved).startswith(str(ROOT)), f"local link escapes repo root: {target}"


# ---------------------------------------------------------------------------
# 2. Positive cases: restore visibility delta, scopes, holds, and downstream
# ---------------------------------------------------------------------------


def test_restore_reconciliation_removes_deleted_device_across_all_stores_views_and_copies() -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    del_sc = FIXTURE["scenarios"]["happy_path_device_deletion"]
    alpha_dev_1 = FIXTURE["devices"]["alpha_dev_1"]
    alpha_dev_2 = FIXTURE["devices"]["alpha_dev_2"]
    beta_dev_1 = FIXTURE["devices"]["beta_dev_1"]

    expected_stores_with_dev1 = _all_store_names_for_device(store, alpha_dev_1)
    assert len(expected_stores_with_dev1) == 11

    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])
    snapshot_before_call = copy.deepcopy(snapshot)

    del_res = store.execute_deletion(
        _alpha_admin(),
        DeletionRequest(
            tenant_id=del_sc["tenant_id"],
            scope_kind=del_sc["scope_kind"],
            target_id=del_sc["target_id"],
            idempotency_key=del_sc["idempotency_key"],
            requested_at=del_sc["requested_at"],
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED

    before_vis, after_vis, receipt = store.restore_and_reconcile_snapshot(
        snapshot,
        reconcile_at=rest_sc["reconcile_at"],
        promote=True,
    )

    # Caller's snapshot object is never mutated in place.
    assert snapshot == snapshot_before_call

    # Before reconciliation, all 11 stores in the backup still contain alpha_dev_1.
    for store_name in expected_stores_with_dev1:
        assert alpha_dev_1 in before_vis["device_ids_by_store"][store_name], store_name

    # After reconciliation, alpha_dev_1 is absent across all user_data, derived_views, and async_copies.
    for store_name, dev_ids in after_vis["device_ids_by_store"].items():
        assert alpha_dev_1 not in dev_ids, f"{store_name} re-exposed deleted device"

    # Uninvolved device alpha_dev_2 and tenant beta's beta_dev_1 remain visible.
    assert alpha_dev_2 in after_vis["device_ids_by_store"]["user_data.devices"]
    assert beta_dev_1 in after_vis["device_ids_by_store"]["user_data.devices"]
    assert beta_dev_1 in after_vis["device_ids_by_store"]["derived_views.device_inventory_view"]
    assert beta_dev_1 in after_vis["device_ids_by_store"]["async_copies.cache_entries"]

    # Independent catalog counts are strictly preserved.
    assert before_vis["catalog_counts"] == {"hardware_catalog": 2, "software_catalog": 1}
    assert after_vis["catalog_counts"] == before_vis["catalog_counts"]

    # Restore receipt structure, digest, opaque backup reference, and redaction.
    assert receipt["receipt_version"] == FIXTURE["receipt_version"]
    assert receipt["receipt_kind"] == "restore_reconciliation"
    assert receipt["promotable"] is True
    assert receipt["backup_ref_sha256"] == MOD._opaque_digest("backup", rest_sc["backup_id"])
    assert receipt["removed_count"] == sum(receipt["removed_by_store"].values()) == 11
    assert receipt["held_count"] == sum(receipt["held_by_store"].values()) == 0
    assert receipt["kept_count"] == sum(receipt["kept_by_store"].values()) > 0
    assert receipt["catalog_facts_preserved"] == {"hardware_catalog": 2, "software_catalog": 1}

    verify_receipt_digest(receipt)
    verify_receipt_redaction(
        receipt,
        sensitive_identifiers=[
            *store.all_sensitive_identifiers(),
            rest_sc["backup_id"],
            alpha_dev_1,
            alpha_dev_2,
            beta_dev_1,
            FIXTURE["tenants"]["alpha"],
            FIXTURE["tenants"]["beta"],
            FIXTURE["subjects"]["alpha_user_1"],
        ],
    )


@pytest.mark.parametrize(
    ("scope_kind", "target_id", "expected_removed_devices", "expected_kept_devices"),
    [
        (
            "subject",
            FIXTURE["subjects"]["alpha_user_1"],
            [FIXTURE["devices"]["alpha_dev_1"]],
            [FIXTURE["devices"]["alpha_dev_2"], FIXTURE["devices"]["beta_dev_1"]],
        ),
        (
            "tenant",
            None,
            [FIXTURE["devices"]["alpha_dev_1"], FIXTURE["devices"]["alpha_dev_2"]],
            [FIXTURE["devices"]["beta_dev_1"]],
        ),
    ],
)
def test_restore_reconciliation_subject_and_tenant_scopes_prevent_reexposure(
    scope_kind: str,
    target_id: str | None,
    expected_removed_devices: list[str],
    expected_kept_devices: list[str],
) -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    del_res = store.execute_deletion(
        _alpha_admin(),
        DeletionRequest(
            tenant_id=FIXTURE["tenants"]["alpha"],
            scope_kind=scope_kind,
            target_id=target_id,
            idempotency_key=f"idem-st02-scope-{scope_kind}",
            requested_at="2026-06-01T12:00:00Z",
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED

    # Tombstones preserve payload-free lineage inside user_data.
    assert len(store.tombstones) > 0
    for tomb in store.tombstones:
        assert tomb.tenant_id == FIXTURE["tenants"]["alpha"]
        assert tomb.reason == "subject_deletion"
        assert tomb.evidence_expires_at > tomb.effective_at
        if tomb.target_store in ("user_data.raw_envelopes", "user_data.observations"):
            assert tomb.source_id is not None
            assert tomb.source_record_id is not None
            assert tomb.payload_sha256 is not None

    before_vis, after_vis, receipt = store.restore_and_reconcile_snapshot(
        snapshot,
        reconcile_at=rest_sc["reconcile_at"],
        promote=True,
    )

    for removed_dev in expected_removed_devices:
        assert removed_dev in before_vis["device_ids_by_store"]["user_data.devices"]
        for store_name, dev_ids in after_vis["device_ids_by_store"].items():
            assert removed_dev not in dev_ids, f"{store_name} re-exposed {removed_dev}"

    for kept_dev in expected_kept_devices:
        assert kept_dev in after_vis["device_ids_by_store"]["user_data.devices"]

    assert receipt["removed_count"] > 0
    assert receipt["kept_count"] > 0
    verify_receipt_digest(receipt)


def test_restore_reconciliation_legal_hold_scopes_device_record_and_tenant() -> None:
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    alpha_tenant = FIXTURE["tenants"]["alpha"]
    alpha_dev_1 = FIXTURE["devices"]["alpha_dev_1"]
    alpha_dev_2 = FIXTURE["devices"]["alpha_dev_2"]
    beta_dev_1 = FIXTURE["devices"]["beta_dev_1"]

    # 1) Device-scoped hold on alpha_dev_2 after tenant-wide deletion
    store_dev = _new_store()
    snap_dev = store_dev.take_synthetic_backup(rest_sc["backup_id"])
    assert (
        store_dev.execute_deletion(
            _alpha_admin(),
            DeletionRequest(
                tenant_id=alpha_tenant,
                scope_kind="tenant",
                target_id=None,
                idempotency_key="idem-st02-hold-dev",
                requested_at="2026-06-01T12:00:00Z",
            ),
        ).final_state
        == DeletionState.ACKNOWLEDGED
    )
    store_dev.register_legal_hold(
        LegalHold(
            hold_id="hold-st02-device-alpha2",
            tenant_id=alpha_tenant,
            scope="device",
            target_id=alpha_dev_2,
            placed_at=datetime(2026, 6, 1, 18, 0, 0, tzinfo=timezone.utc),
        )
    )
    _, after_dev, receipt_dev = store_dev.restore_and_reconcile_snapshot(
        snap_dev, reconcile_at=rest_sc["reconcile_at"], promote=True
    )
    assert alpha_dev_1 not in after_dev["device_ids_by_store"]["user_data.devices"]
    assert alpha_dev_2 in after_dev["device_ids_by_store"]["user_data.devices"]
    assert alpha_dev_2 in after_dev["device_ids_by_store"]["user_data.telemetry"]
    assert beta_dev_1 in after_dev["device_ids_by_store"]["user_data.devices"]
    assert receipt_dev["removed_count"] == 11
    assert receipt_dev["held_count"] == 6
    verify_receipt_redaction(
        receipt_dev,
        sensitive_identifiers=[*store_dev.all_sensitive_identifiers(), "hold-st02-device-alpha2"],
    )

    # 2) Record-scoped hold protects only the targeted record (obs-alpha-1)
    store_rec = _new_store()
    snap_rec = store_rec.take_synthetic_backup(rest_sc["backup_id"])
    assert (
        store_rec.execute_deletion(
            _alpha_admin(),
            DeletionRequest(
                tenant_id=alpha_tenant,
                scope_kind="device",
                target_id=alpha_dev_1,
                idempotency_key="idem-st02-hold-rec",
                requested_at="2026-06-01T12:00:00Z",
            ),
        ).final_state
        == DeletionState.ACKNOWLEDGED
    )
    store_rec.register_legal_hold(
        LegalHold(
            hold_id="hold-st02-record-obs1",
            tenant_id=alpha_tenant,
            scope="record",
            target_id="obs-alpha-1",
            placed_at=datetime(2026, 6, 1, 18, 0, 0, tzinfo=timezone.utc),
        )
    )
    _, after_rec, receipt_rec = store_rec.restore_and_reconcile_snapshot(
        snap_rec, reconcile_at=rest_sc["reconcile_at"], promote=True
    )
    assert receipt_rec["held_count"] == 1
    assert receipt_rec["held_by_store"] == {"user_data.observations": 1}
    assert receipt_rec["removed_count"] == 10
    assert alpha_dev_1 in after_rec["device_ids_by_store"]["user_data.observations"]
    assert alpha_dev_1 not in after_rec["device_ids_by_store"]["user_data.devices"]

    # 3) Tenant-scoped hold on alpha holds all alpha rows while beta remains kept
    store_ten = _new_store()
    snap_ten = store_ten.take_synthetic_backup(rest_sc["backup_id"])
    assert (
        store_ten.execute_deletion(
            _alpha_admin(),
            DeletionRequest(
                tenant_id=alpha_tenant,
                scope_kind="tenant",
                target_id=None,
                idempotency_key="idem-st02-hold-tenant",
                requested_at="2026-06-01T12:00:00Z",
            ),
        ).final_state
        == DeletionState.ACKNOWLEDGED
    )
    store_ten.register_legal_hold(
        LegalHold(
            hold_id="hold-st02-tenant-alpha",
            tenant_id=alpha_tenant,
            scope="tenant",
            target_id=None,
            placed_at=datetime(2026, 6, 1, 18, 0, 0, tzinfo=timezone.utc),
        )
    )
    _, after_ten, receipt_ten = store_ten.restore_and_reconcile_snapshot(
        snap_ten, reconcile_at=rest_sc["reconcile_at"], promote=True
    )
    assert receipt_ten["removed_count"] == 0
    assert receipt_ten["held_count"] == 17
    assert alpha_dev_1 in after_ten["device_ids_by_store"]["user_data.devices"]
    assert alpha_dev_2 in after_ten["device_ids_by_store"]["user_data.devices"]
    assert beta_dev_1 in after_ten["device_ids_by_store"]["user_data.devices"]


def test_backup_classes_and_explicit_receipt_reporting() -> None:
    store = _new_store()
    sc = FIXTURE["scenarios"]["happy_path_device_deletion"]
    res = store.execute_deletion(
        _alpha_admin(),
        DeletionRequest(
            tenant_id=sc["tenant_id"],
            scope_kind=sc["scope_kind"],
            target_id=sc["target_id"],
            idempotency_key=sc["idempotency_key"],
            requested_at=sc["requested_at"],
        ),
    )
    assert res.final_state == DeletionState.ACKNOWLEDGED
    receipt = res.receipt
    assert receipt is not None

    hold_classes = {row["backup_class"]: row for row in FIXTURE["backup_hold_classes"]}
    assert hold_classes["mutable_backup_index"]["in_place_purge_supported"] is True
    assert hold_classes["mutable_backup_index"]["requires_explicit_receipt_flag"] is False
    for blocked_cls in ("immutable_worm_snapshot", "legal_hold_backup_archive", "active_legal_hold"):
        assert hold_classes[blocked_cls]["in_place_purge_supported"] is False
        assert hold_classes[blocked_cls]["requires_explicit_receipt_flag"] is True

    purged_by_cls = {b["backup_class"]: b for b in receipt["purged_backup_indexes"]}
    assert list(purged_by_cls.keys()) == ["mutable_backup_index"]
    assert purged_by_cls["mutable_backup_index"]["status"] == "purged_from_index"

    blocked_by_cls = {b["backup_class"]: b for b in receipt["blocked_backup_classes"]}
    assert set(blocked_by_cls.keys()) == {
        "immutable_worm_snapshot",
        "legal_hold_backup_archive",
    }
    assert (
        blocked_by_cls["immutable_worm_snapshot"]["status"]
        == "blocked_immutable_requires_restore_reconciliation"
    )
    assert blocked_by_cls["immutable_worm_snapshot"]["reconciliation_mode"] == (
        "tombstone_reapply_on_restore"
    )
    assert blocked_by_cls["legal_hold_backup_archive"]["status"] == "blocked_active_legal_hold"


def test_downstream_ingestion_fencing_and_idempotent_restore_reconciliation() -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    del_sc = FIXTURE["scenarios"]["happy_path_device_deletion"]
    inflight = FIXTURE["scenarios"]["in_flight_ingestion_fenced"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    del_res = store.execute_deletion(
        _alpha_admin(),
        DeletionRequest(
            tenant_id=del_sc["tenant_id"],
            scope_kind=del_sc["scope_kind"],
            target_id=del_sc["target_id"],
            idempotency_key=del_sc["idempotency_key"],
            requested_at=del_sc["requested_at"],
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED

    # In-flight ingestion for deleted alpha_dev_1 is rejected by active DeletionFence.
    with pytest.raises(DeletionError) as fence_exc:
        store.ingest_observation(
            {
                "record_id": inflight["record_id"],
                "tenant_id": inflight["tenant_id"],
                "subject_id": inflight["subject_id"],
                "device_id": inflight["device_id"],
                "source_id": inflight["source_id"],
                "source_record_id": inflight["source_record_id"],
                "catalog_id": inflight["catalog_id"],
                "payload_sha256": inflight["payload_sha256"],
                "observed_at": inflight["observed_at"],
            },
            ingested_at="2026-06-01T12:00:05Z",
        )
    assert fence_exc.value.code == DeletionErrorCode.SUBJECT_DELETED

    # Fence blocks within TTL and stops blocking after evidence_expires_at.
    active_fence = store.fences[0]
    exp_dt = MOD.parse_utc_timestamp(active_fence.evidence_expires_at, "evidence_expires_at")
    eff_dt = MOD.parse_utc_timestamp(active_fence.effective_at, "effective_at")
    sample_row = {
        "tenant_id": inflight["tenant_id"],
        "subject_id": inflight["subject_id"],
        "device_id": inflight["device_id"],
        "observed_at": _iso_utc(eff_dt + timedelta(seconds=10)),
    }
    assert active_fence.blocks_record(sample_row, eff_dt - timedelta(seconds=1)) is False
    assert active_fence.blocks_record(sample_row, eff_dt) is True
    assert active_fence.blocks_record(sample_row, exp_dt) is True
    assert active_fence.blocks_record(sample_row, exp_dt + timedelta(seconds=1)) is False

    # Repeated restore reconciliation on the same snapshot is deterministic and pure.
    before_1, after_1, receipt_1 = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=rest_sc["reconcile_at"], promote=True
    )
    before_2, after_2, receipt_2 = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=rest_sc["reconcile_at"], promote=True
    )
    assert before_1 == before_2
    assert after_1 == after_2
    assert receipt_1 == receipt_2


def test_three_collection_isolation_unverified_fields_and_passive_consent_boundaries() -> None:
    store = _new_store()
    initial_hw = copy.deepcopy(store.hardware_catalog)
    initial_sw = copy.deepcopy(store.software_catalog)
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    # Passive-only devices (alpha_dev_1, beta_dev_1) have compute_participation_opt_in=False
    # and zero telemetry rows; only compute-opted alpha_dev_2 has telemetry.
    dev_by_id = {row["device_id"]: row for row in store.user_data["devices"]}
    assert dev_by_id[FIXTURE["devices"]["alpha_dev_1"]]["passive_discovery_opt_in"] is True
    assert dev_by_id[FIXTURE["devices"]["alpha_dev_1"]]["compute_participation_opt_in"] is False
    assert dev_by_id[FIXTURE["devices"]["beta_dev_1"]]["passive_discovery_opt_in"] is True
    assert dev_by_id[FIXTURE["devices"]["beta_dev_1"]]["compute_participation_opt_in"] is False
    assert [row["device_id"] for row in store.user_data["telemetry"]] == [
        FIXTURE["devices"]["alpha_dev_2"]
    ]
    assert all(row["requires_compute_opt_in"] is True for row in store.user_data["telemetry"])

    # Unverified fields stay explicit in initial observations and hardware_catalog.
    obs_unverified = {row["record_id"]: row["unverified_fields"] for row in store.user_data["observations"]}
    assert obs_unverified["obs-alpha-1"] == ["gpu_revision"]
    assert obs_unverified["obs-alpha-2"] == ["memory_timing"]
    assert obs_unverified["obs-beta-1"] == ["gpu_revision"]
    assert initial_hw[0]["revision"] == "unknown"
    assert initial_hw[1]["verification_state"] == "unverified"

    # Full deletion of alpha + restore reconciliation never alters catalogs or beta's passive consent.
    assert (
        store.execute_deletion(
            _alpha_admin(),
            DeletionRequest(
                tenant_id=FIXTURE["tenants"]["alpha"],
                scope_kind="tenant",
                target_id=None,
                idempotency_key="idem-st02-collections-boundary",
                requested_at="2026-06-01T12:00:00Z",
            ),
        ).final_state
        == DeletionState.ACKNOWLEDGED
    )
    _, after_vis, receipt = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=rest_sc["reconcile_at"], promote=True
    )
    assert store.hardware_catalog == initial_hw
    assert store.software_catalog == initial_sw
    assert after_vis["catalog_counts"] == {"hardware_catalog": 2, "software_catalog": 1}
    assert receipt["catalog_facts_preserved"] == {"hardware_catalog": 2, "software_catalog": 1}
    assert FIXTURE["devices"]["beta_dev_1"] in after_vis["device_ids_by_store"]["user_data.consents"]


# ---------------------------------------------------------------------------
# 3. Time-bound evidence boundaries & Negative controls (fail-closed)
# ---------------------------------------------------------------------------


def test_time_bound_evidence_and_retention_window_boundaries() -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    del_sc = FIXTURE["scenarios"]["happy_path_device_deletion"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    del_res = store.execute_deletion(
        _alpha_admin(),
        DeletionRequest(
            tenant_id=del_sc["tenant_id"],
            scope_kind=del_sc["scope_kind"],
            target_id=del_sc["target_id"],
            idempotency_key=del_sc["idempotency_key"],
            requested_at=del_sc["requested_at"],
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED
    del_receipt = del_res.receipt
    assert del_receipt is not None

    req_dt = MOD.parse_utc_timestamp(del_sc["requested_at"], "requested_at")
    expected_exp = req_dt + timedelta(days=FIXTURE["evidence_retention_days"])
    assert del_receipt["evidence_expires_at"] == _iso_utc(expected_exp)
    assert all(t.evidence_expires_at == _iso_utc(expected_exp) for t in store.tombstones)

    # Backup retention boundary: inclusive at retention_expires_at, fail-closed at +1s.
    backup_meta = next(b for b in store.backups if b["backup_id"] == rest_sc["backup_id"])
    bkp_exp = MOD.parse_utc_timestamp(backup_meta["retention_expires_at"], "retention_expires_at")

    _, after_at_exp, rec_at_exp = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=_iso_utc(bkp_exp), promote=True
    )
    assert FIXTURE["devices"]["alpha_dev_1"] not in after_at_exp["device_ids_by_store"]["user_data.devices"]
    assert rec_at_exp["removed_count"] == 11

    for expired_ts in (_iso_utc(bkp_exp + timedelta(seconds=1)), rest_sc["expired_evidence_at"]):
        with pytest.raises(DeletionError) as exc_info:
            store.restore_and_reconcile_snapshot(
                snapshot, reconcile_at=expired_ts, promote=True
            )
        assert exc_info.value.code == DeletionErrorCode.EVIDENCE_EXPIRED

    # Un-cataloged snapshot isolates tombstone + fence [effective_at, evidence_expires_at] TTL.
    uncataloged_snap = copy.deepcopy(snapshot)
    uncataloged_snap["backup_id"] = "bkp-synthetic-uncataloged-01"

    # Without fences, a tombstone only covers [effective_at, evidence_expires_at].
    tombstone_only_store = _new_store()
    tombstone_only_store.tombstones = copy.deepcopy(store.tombstones)
    _, after_before_eff, rec_before_eff = tombstone_only_store.restore_and_reconcile_snapshot(
        uncataloged_snap, reconcile_at=_iso_utc(req_dt - timedelta(seconds=1)), promote=True
    )
    assert rec_before_eff["removed_count"] == 0
    assert FIXTURE["devices"]["alpha_dev_1"] in after_before_eff["device_ids_by_store"]["user_data.devices"]

    _, after_at_tomb_exp, rec_at_tomb_exp = store.restore_and_reconcile_snapshot(
        uncataloged_snap, reconcile_at=_iso_utc(expected_exp), promote=True
    )
    assert rec_at_tomb_exp["removed_count"] == 11
    assert FIXTURE["devices"]["alpha_dev_1"] not in after_at_tomb_exp["device_ids_by_store"]["user_data.devices"]

    _, after_past_tomb_exp, rec_past_tomb_exp = store.restore_and_reconcile_snapshot(
        uncataloged_snap, reconcile_at=_iso_utc(expected_exp + timedelta(seconds=1)), promote=True
    )
    assert rec_past_tomb_exp["removed_count"] == 0
    assert FIXTURE["devices"]["alpha_dev_1"] in after_past_tomb_exp["device_ids_by_store"]["user_data.devices"]


def test_legal_hold_half_open_window_and_cross_tenant_isolation() -> None:
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    alpha_tenant = FIXTURE["tenants"]["alpha"]
    beta_tenant = FIXTURE["tenants"]["beta"]
    alpha_dev_2 = FIXTURE["devices"]["alpha_dev_2"]

    store = _new_store()
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])
    assert (
        store.execute_deletion(
            _alpha_admin(),
            DeletionRequest(
                tenant_id=alpha_tenant,
                scope_kind="device",
                target_id=alpha_dev_2,
                idempotency_key="idem-st02-hold-window",
                requested_at="2026-06-01T12:00:00Z",
            ),
        ).final_state
        == DeletionState.ACKNOWLEDGED
    )

    placed_at = datetime(2026, 6, 3, 0, 0, 0, tzinfo=timezone.utc)
    released_at = datetime(2026, 6, 10, 0, 0, 0, tzinfo=timezone.utc)

    # Foreign-tenant hold targeting alpha_dev_2 UUID must NEVER protect alpha_dev_2.
    store.register_legal_hold(
        LegalHold(
            hold_id="hold-st02-beta-foreign",
            tenant_id=beta_tenant,
            scope="device",
            target_id=alpha_dev_2,
            placed_at=datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc),
        )
    )
    store.register_legal_hold(
        LegalHold(
            hold_id="hold-st02-alpha2-bounded",
            tenant_id=alpha_tenant,
            scope="device",
            target_id=alpha_dev_2,
            placed_at=placed_at,
            released_at=released_at,
        )
    )

    # Before placed_at (at 2026-06-02T00:00:00Z): hold is not active -> tombstone removes alpha_dev_2.
    _, after_before, rec_before = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at="2026-06-02T00:00:00Z", promote=True
    )
    assert alpha_dev_2 not in after_before["device_ids_by_store"]["user_data.devices"]
    assert rec_before["held_count"] == 0
    assert rec_before["removed_count"] == 6

    # Inside [placed_at, released_at): hold wins over tombstone -> alpha_dev_2 is held.
    for active_ts in (_iso_utc(placed_at), _iso_utc(released_at - timedelta(seconds=1))):
        _, after_active, rec_active = store.restore_and_reconcile_snapshot(
            snapshot, reconcile_at=active_ts, promote=True
        )
        assert alpha_dev_2 in after_active["device_ids_by_store"]["user_data.devices"]
        assert rec_active["held_count"] == 6
        assert rec_active["removed_count"] == 0

    # At exact released_at (half-open upper bound): hold is released -> tombstone removes alpha_dev_2.
    _, after_released, rec_released = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=_iso_utc(released_at), promote=True
    )
    assert alpha_dev_2 not in after_released["device_ids_by_store"]["user_data.devices"]
    assert rec_released["held_count"] == 0
    assert rec_released["removed_count"] == 6


@pytest.mark.parametrize(
    ("hold_scope", "target_id"),
    [
        ("cluster", None),
        ("tenant", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"),
        ("device", None),
        ("record", None),
    ],
)
def test_negative_control_invalid_legal_hold_scope_fails_closed(
    hold_scope: str,
    target_id: str | None,
) -> None:
    with pytest.raises(DeletionError) as exc_info:
        LegalHold(
            hold_id="hold-st02-invalid",
            tenant_id=FIXTURE["tenants"]["alpha"],
            scope=hold_scope,
            target_id=target_id,
            placed_at=datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc),
        )
    assert exc_info.value.code == DeletionErrorCode.UNKNOWN_SCOPE


def test_negative_control_unreconciled_restore_blocked_fail_closed() -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])
    before = store.snapshot_state()

    with pytest.raises(DeletionError) as exc_info:
        store.restore_and_reconcile_snapshot(
            snapshot,
            reconcile_at=rest_sc["reconcile_at"],
            promote=False,
        )
    assert exc_info.value.code == DeletionErrorCode.UNRECONCILED_RESTORE
    assert exc_info.value.to_sanitized_dict()["details"] == {}
    assert store.snapshot_state() == before


@pytest.mark.parametrize(
    "bad_ts",
    [
        None,
        "",
        "   ",
        "not-a-timestamp",
        "2026-06-02T00:00:00",
        "2026-06-02T00:00:00+02:00",
    ],
)
def test_negative_control_invalid_reconcile_timestamp_fails_closed(bad_ts: Any) -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    with pytest.raises(DeletionError) as exc_info:
        store.restore_and_reconcile_snapshot(
            snapshot,
            reconcile_at=bad_ts,
            promote=True,
        )
    assert exc_info.value.code == DeletionErrorCode.INVALID_TIMESTAMP


def test_negative_control_restore_receipt_redaction_and_digest_tampering_fail_closed() -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    del_sc = FIXTURE["scenarios"]["happy_path_device_deletion"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    assert (
        store.execute_deletion(
            _alpha_admin(),
            DeletionRequest(
                tenant_id=del_sc["tenant_id"],
                scope_kind=del_sc["scope_kind"],
                target_id=del_sc["target_id"],
                idempotency_key=del_sc["idempotency_key"],
                requested_at=del_sc["requested_at"],
            ),
        ).final_state
        == DeletionState.ACKNOWLEDGED
    )
    _, _, receipt = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=rest_sc["reconcile_at"], promote=True
    )

    for forbidden_key in ("tenant_id", "device_id", "subject_id", "unit_serial", "source_payload"):
        bad_key_receipt = copy.deepcopy(receipt)
        bad_key_receipt[forbidden_key] = "synth-leaked-value"
        with pytest.raises(DeletionError) as key_exc:
            verify_receipt_redaction(bad_key_receipt)
        assert key_exc.value.code == DeletionErrorCode.RECEIPT_REDACTION_VIOLATION

    for sensitive_val in (
        FIXTURE["devices"]["alpha_dev_1"],
        FIXTURE["tenants"]["alpha"],
        rest_sc["backup_id"],
    ):
        bad_val_receipt = copy.deepcopy(receipt)
        bad_val_receipt["opaque_annotation"] = f"leak:{sensitive_val}"
        with pytest.raises(DeletionError) as val_exc:
            verify_receipt_redaction(
                bad_val_receipt,
                sensitive_identifiers=[
                    *store.all_sensitive_identifiers(),
                    rest_sc["backup_id"],
                ],
            )
        assert val_exc.value.code == DeletionErrorCode.RECEIPT_REDACTION_VIOLATION

    for field_name, bad_value in (
        ("removed_count", receipt["removed_count"] + 1),
        ("held_count", receipt["held_count"] + 1),
        ("promotable", False),
    ):
        tampered = copy.deepcopy(receipt)
        tampered[field_name] = bad_value
        with pytest.raises(DeletionError) as dig_exc:
            verify_receipt_digest(tampered)
        assert dig_exc.value.code == DeletionErrorCode.RECEIPT_DIGEST_MISMATCH


def test_negative_control_rejected_deletion_emits_no_restore_tombstones() -> None:
    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    rejected = store.execute_deletion(
        _beta_admin(),
        DeletionRequest(
            tenant_id=FIXTURE["tenants"]["alpha"],
            scope_kind="device",
            target_id=FIXTURE["devices"]["alpha_dev_1"],
            idempotency_key="idem-st02-cross-tenant-reject",
            requested_at="2026-06-01T12:00:00Z",
        ),
    )
    assert rejected.final_state == DeletionState.REJECTED_SCOPE
    assert rejected.error is not None and rejected.error.code == DeletionErrorCode.TENANT_MISMATCH
    assert store.tombstones == []
    assert store.fences == []

    before_vis, after_vis, rec_receipt = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=rest_sc["reconcile_at"], promote=True
    )
    assert rec_receipt["removed_count"] == 0
    assert after_vis == before_vis


# ---------------------------------------------------------------------------
# 4. Explicit unexercised-capability reporting & pinned non-mutation
# ---------------------------------------------------------------------------


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Run ST02 restore reconciliation in-memory and report status without mutating files."""
    tracked_paths = {
        "deletion_doc": DOC_PATH,
        "deletion_fixture": FIXTURE_PATH,
        "parent_module": PARENT_MOD_PATH,
        "parent_tests": PARENT_TEST_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
    }
    pre_digests = {name: _sha256_hex(path) for name, path in tracked_paths.items()}

    store = _new_store()
    rest_sc = FIXTURE["scenarios"]["restore_reapply"]
    del_sc = FIXTURE["scenarios"]["happy_path_device_deletion"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    del_res = store.execute_deletion(
        _alpha_admin(),
        DeletionRequest(
            tenant_id=del_sc["tenant_id"],
            scope_kind=del_sc["scope_kind"],
            target_id=del_sc["target_id"],
            idempotency_key=del_sc["idempotency_key"],
            requested_at=del_sc["requested_at"],
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED

    before_vis, after_vis, rec_receipt = store.restore_and_reconcile_snapshot(
        snapshot, reconcile_at=rest_sc["reconcile_at"], promote=True
    )

    post_digests = {name: _sha256_hex(path) for name, path in tracked_paths.items()}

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
        "synthetic_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "receipts_or_docs_mutated": pre_digests != post_digests,
        "pinned_artifacts_unmutated": pre_digests == post_digests,
        "exercised": {
            "restore_removed_count": rec_receipt["removed_count"],
            "restore_held_count": rec_receipt["held_count"],
            "restore_kept_count": rec_receipt["kept_count"],
            "before_stores_with_deleted_device": sum(
                1
                for devs in before_vis["device_ids_by_store"].values()
                if FIXTURE["devices"]["alpha_dev_1"] in devs
            ),
            "after_stores_with_deleted_device": sum(
                1
                for devs in after_vis["device_ids_by_store"].values()
                if FIXTURE["devices"]["alpha_dev_1"] in devs
            ),
            "catalog_facts_preserved": rec_receipt["catalog_facts_preserved"],
            "evidence_retention_days": FIXTURE["evidence_retention_days"],
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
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
    assert report["synthetic_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["receipts_or_docs_mutated"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["exercised"] == {
        "restore_removed_count": 11,
        "restore_held_count": 0,
        "restore_kept_count": 15,
        "before_stores_with_deleted_device": 11,
        "after_stores_with_deleted_device": 0,
        "catalog_facts_preserved": {"hardware_catalog": 2, "software_catalog": 1},
        "evidence_retention_days": 90,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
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
