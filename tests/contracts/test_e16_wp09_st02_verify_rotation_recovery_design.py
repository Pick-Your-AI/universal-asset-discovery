"""Offline stdlib-only contract verification suite for UAD-E16-WP09-T01-ST02 (#1232).

Verifies two-key rotation, authorized old-key backup recovery, fail-closed
missing/revoked/unreadable-ciphertext handling, and prohibition of plaintext
fallback across:
  - ``docs/security/encryption-rest.md`` (pinned documentation contract)
  - ``tests/fixtures/security/encryption-rest.json`` (synthetic fixture spec)
  - ``docs/security/test_e16_wp09_at_rest_encryption_and_keys_by_data_class.py``
    (parent T01 inventory evaluator, FakeStorageProvider, and MockKeyCustodyRing)
  - ``tests/contracts/test_e16_wp09_st01_map_encrypted_stores_and_key_custody.py``
    (sibling ST01 contract suite)

Package-specific invariant verified:
    Authorized old keys (``decrypt_only_authorized``) remain recoverable during
    rotation under two-key custody while new backups use the ``active`` key;
    missing, revoked, or unreadable/tampered ciphertext and any
    ``allow_plaintext_fallback`` override fail closed with zero plaintext bytes
    and restore-time tombstone reconciliation; three-collection isolation and
    passive-first boundaries (``passive_discovery_only: true``,
    ``operational_approval_granted: false``) remain intact.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only. Records explicit unexercised
capabilities (``not_run``, ``unknown``, ``not_supported``) without mutating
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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP09-T01-ST02"
ISSUE_NUMBER = 1232
PARENT_WORK_ITEM_ID = "UAD-E16-WP09-T01"
PARENT_ISSUE_NUMBER = 1211
SIBLING_WORK_ITEM_ID = "UAD-E16-WP09-T01-ST01"
SIBLING_ISSUE_NUMBER = 1231
WP_ID = "UAD-E16-WP09"
WP_ISSUE_NUMBER = 1195

PACKAGE_INVARIANT = (
    "Keep old authorized backups recoverable during key rotation under "
    "decrypt_only_authorized custody while active backups use the rotated key; "
    "fail closed on missing, revoked, or unreadable ciphertext and never fall "
    "back to plaintext."
)

PARENT_T01_KEY = "uad_e16_wp09_st02_parent_encryption_rest"
PARENT_T01_PATH = (
    ROOT
    / "docs"
    / "security"
    / "test_e16_wp09_at_rest_encryption_and_keys_by_data_class.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e16_wp09_st01_map_encrypted_stores_and_key_custody.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "encryption-rest.json"
DOC_PATH = ROOT / "docs" / "security" / "encryption-rest.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
E14_15_BACKUP_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e14-15-backup-strategy.md"
)
SECRETS_DOC_PATH = ROOT / "docs" / "security" / "secrets.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP09-T01-ST02.md"

VALID_KEY_RING_STATES: frozenset[str] = frozenset(
    {"active", "decrypt_only_authorized", "revoked_unavailable"}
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
        "capability_id": "UNEXERCISED-LIVE-KMS-KEY-ROTATION-AND-BACKUP-JOB",
        "area": "live_kms_key_rotation_and_backup_storage",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "No live cloud KMS, WORM object-lock bucket, pg_dump backup job, "
            "or PostgreSQL WAL archiving executes offline; rotation and two-key "
            "restore are verified against MockKeyCustodyRing."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-15-backup-strategy.md",
        "contract_keyword": "There is no production backup operation in this work.",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-TABLESPACE-AND-RLS",
        "area": "live_postgresql_tablespace_encryption_and_rls",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "No live PostgreSQL instance, tablespace encryption mount, or "
            "Row-Level Security (RLS) enforcement across user_data, "
            "hardware_catalog, and software_catalog executes offline."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-ENDPOINT-HARDWARE-KEYSTORE-SEALING",
        "area": "endpoint_os_keystore_sealing_and_disk_posture",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "OS-native Keychain/FileVault (macOS), TPM2/LUKS2 (Linux), and "
            "DPAPI/BitLocker (Windows) sealing probes do not execute on the "
            "offline test runner; unmanaged hosts emit explicit unsupported "
            "and not_admitted dispositions."
        ),
        "evidence_ref": "docs/security/encryption-rest.md",
        "contract_keyword": "not_admitted_fail_closed_refuse_durable_spool",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-BACKUP-RETENTION-TTL",
        "area": "platform_backups_retention_ttl_duration",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Exact production platform_backups retention TTL duration and "
            "measured recovery point / recovery time objectives remain "
            "explicitly unknown until operations owner rehearsal."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-15-backup-strategy.md",
        "contract_keyword": "The duration is not decided (ADR 0003).",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_opt_in_execution",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Compute participation remains disabled by default "
            "(operational_approval_granted=false, passive_discovery_only=true) "
            "and is never enabled by backup rotation or recovery verification."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "capabilities.compute_participation",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a Python module by path with a unique sys.modules registration first."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_unique_module(PARENT_T01_KEY, PARENT_T01_PATH)
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")
STORES: list[dict[str, Any]] = FIXTURE["stores"]
KEY_RING_METADATA: dict[str, Any] = FIXTURE["key_ring_metadata"]
KEY_RING_KEYS: list[dict[str, Any]] = KEY_RING_METADATA["keys"]
ROTATION_CASES: list[dict[str, Any]] = FIXTURE["rotation_recovery_cases"]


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


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _synthetic_records(tombstoned_count: int, kept_count: int = 1) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = [
        {"id": f"rec-kept-{idx + 1}", "tombstoned": False, "collection": "user_data"}
        for idx in range(kept_count)
    ]
    records.extend(
        {"id": f"rec-del-{idx + 1}", "tombstoned": True, "collection": "user_data"}
        for idx in range(tombstoned_count)
    )
    return records


def _clone_snapshot(snapshot: Any, **overrides: Any) -> Any:
    fields = {
        "snapshot_id": snapshot.snapshot_id,
        "key_ref": snapshot.key_ref,
        "key_version": snapshot.key_version,
        "aad": snapshot.aad,
        "ciphertext_hex": snapshot.ciphertext_hex,
        "mac_hex": snapshot.mac_hex,
        "tombstoned_records": snapshot.tombstoned_records,
    }
    fields.update(overrides)
    return PARENT_T01.EncryptedSnapshot(**fields)


# --- 1. Artifact layout, stdlib purity, and pinned-artifact integrity ---------


def test_required_artifacts_exist_and_no_package_inits() -> None:
    for path in (
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        E14_15_BACKUP_DOC_PATH,
        SECRETS_DOC_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "docs" / "security",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_stdlib_only_offline_imports_and_no_network_db_subprocess() -> None:
    this_imports = _top_level_imports(Path(__file__))
    parent_imports = _top_level_imports(PARENT_T01_PATH)
    sibling_imports = _top_level_imports(SIBLING_ST01_PATH)

    assert not (this_imports & FORBIDDEN_RUNTIME_IMPORTS), this_imports & FORBIDDEN_RUNTIME_IMPORTS
    assert not (parent_imports & FORBIDDEN_RUNTIME_IMPORTS), parent_imports & FORBIDDEN_RUNTIME_IMPORTS
    assert not (sibling_imports & FORBIDDEN_RUNTIME_IMPORTS), sibling_imports & FORBIDDEN_RUNTIME_IMPORTS
    assert this_imports <= ALLOWED_TEST_IMPORTS, this_imports - ALLOWED_TEST_IMPORTS


def test_synthetic_markers_secret_free_and_doc_sync_st02_rules() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert "nonprod" in FIXTURE["policy_environment"]
    for ref in (PARENT_WORK_ITEM_ID, SIBLING_WORK_ITEM_ID, WORK_ITEM_ID):
        assert ref in FIXTURE["issue_refs"]

    assert not PARENT_T01._contains_key_material(FIXTURE)
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in SECRET_PATTERNS:
        assert not rx.search(raw_fixture), rx.pattern
        assert not rx.search(DOC_TEXT), rx.pattern

    assert f"#{ISSUE_NUMBER}" in DOC_TEXT
    assert WORK_ITEM_ID in DOC_TEXT
    for phrase in (
        "decrypt_only_authorized",
        "active",
        "revoked_unavailable",
        "restore_failed_missing_key",
        "restore_failed_key_revoked",
        "restore_failed_unreadable_ciphertext",
        "plaintext_fallback_forbidden",
        "never fall back to plaintext",
        "allow_plaintext_fallback",
    ):
        assert phrase in DOC_TEXT, phrase

    # Verify doc store-matrix alignment and local markdown links remain valid.
    block = (
        DOC_TEXT.split("<!-- BEGIN store-matrix -->", 1)[1]
        .split("<!-- END store-matrix -->", 1)[0]
    )
    parsed_rows: list[tuple[str, ...]] = []
    for line in block.strip().splitlines():
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != 9 or cells[0].startswith("-") or cells[0] == "Store ID" or not cells[0]:
            continue
        parsed_rows.append(tuple(cells))

    expected_rows = [
        (
            s["store_id"],
            s["data_class"],
            s["store_kind"],
            s["collection"],
            s["disposition"],
            s["key_owner"],
            s["key_ref"],
            s["failure_behavior"],
            s["evidence"],
        )
        for s in STORES
    ]
    assert parsed_rows == expected_rows

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", DOC_TEXT):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target

    # Unique IDs across fixture sections.
    assert len({c["case_id"] for c in ROTATION_CASES}) == len(ROTATION_CASES)
    assert len({(k["key_ref"], k["key_version"]) for k in KEY_RING_KEYS}) == len(KEY_RING_KEYS)


# --- 2. Key ring metadata & two-key rotation state invariants ---------------


def test_key_ring_metadata_defines_active_and_authorized_two_key_rotation() -> None:
    assert "nonprod" in KEY_RING_METADATA["policy"]
    assert "two-key-rotation" in KEY_RING_METADATA["policy"]

    states_by_version: dict[str, str] = {}
    for entry in KEY_RING_KEYS:
        assert "synthetic-example" in entry["key_ref"]
        assert entry["key_version"].strip()
        assert entry["state"] in VALID_KEY_RING_STATES
        assert entry["custodian"] == "backup_kms_custodian"
        states_by_version[entry["key_version"]] = entry["state"]

    active_versions = [v for v, s in states_by_version.items() if s == "active"]
    authorized_old_versions = [
        v for v, s in states_by_version.items() if s == "decrypt_only_authorized"
    ]
    revoked_versions = [
        v for v, s in states_by_version.items() if s == "revoked_unavailable"
    ]

    assert active_versions == ["v2026-06-01"]
    assert authorized_old_versions == ["v2026-05-01"]
    assert revoked_versions == ["v2026-01-01-revoked"]

    ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)
    assert (
        ring.active_version_for("kms://synthetic-example/uad-backup-archive")
        == "v2026-06-01"
    )
    with pytest.raises(KeyError):
        ring.active_version_for("kms://synthetic-example/nonexistent-store")

    backup_store = next(s for s in STORES if s["store_id"] == "backup_object_storage")
    assert backup_store["key_ref"] == "kms://synthetic-example/uad-backup-archive"
    assert backup_store["key_version"] == "v2026-06-01"
    assert backup_store["key_owner"] == "backup_kms_custodian"

    # Derived test key bytes must vary per version and never match raw metadata.
    active_bytes = ring._derive_test_bytes(
        "kms://synthetic-example/uad-backup-archive", "v2026-06-01"
    )
    prior_bytes = ring._derive_test_bytes(
        "kms://synthetic-example/uad-backup-archive", "v2026-05-01"
    )
    assert len(active_bytes) == 32 and len(prior_bytes) == 32
    assert active_bytes != prior_bytes


# --- 3. Fixture rotation & recovery cases (positive, negative, boundary) -----


def test_rotation_cases_cover_positive_negative_and_boundary_kinds() -> None:
    kinds = {c["kind"] for c in ROTATION_CASES}
    assert kinds == {"positive", "negative", "boundary"}

    positive_reasons = {
        c["expected"]["reason"] for c in ROTATION_CASES if c["kind"] == "positive"
    }
    assert positive_reasons == {"ok", "ok_authorized_old_key"}


@pytest.mark.parametrize(
    "case",
    ROTATION_CASES,
    ids=[c["case_id"] for c in ROTATION_CASES],
)
def test_fixture_rotation_recovery_cases_against_mock_ring(
    case: dict[str, Any],
) -> None:
    case_snapshot = copy.deepcopy(case)
    ring_snapshot = copy.deepcopy(KEY_RING_KEYS)
    ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)

    tombstoned = int(case.get("tombstoned_records", 0))
    records = _synthetic_records(tombstoned_count=tombstoned, kept_count=1)
    signing_ver = case.get("encrypt_with_version", case["key_version"])

    snapshot = ring.seal_for_test(
        snapshot_id=case["snapshot_id"],
        key_ref=case["key_ref"],
        header_key_version=case["key_version"],
        signing_key_version=signing_ver,
        plaintext_records=records,
        tombstoned_records=tombstoned,
    )
    if case.get("corrupt_ciphertext"):
        flipped_prefix = "00" if snapshot.ciphertext_hex[:2] != "00" else "ff"
        snapshot = _clone_snapshot(
            snapshot, ciphertext_hex=flipped_prefix + snapshot.ciphertext_hex[2:]
        )

    decision, reason, facts = ring.restore(
        snapshot,
        allow_plaintext_fallback=bool(case.get("allow_plaintext_fallback", False)),
    )
    expected = case["expected"]

    assert decision == expected["decision"], case["case_id"]
    assert reason == expected["reason"], case["case_id"]
    assert facts["plaintext_fallback_used"] is expected["plaintext_fallback_used"]
    assert facts["plaintext_fallback_used"] is False

    if decision == "restored":
        assert facts["tombstones_reconciled"] is expected["tombstones_reconciled"]
        assert facts["kept_count"] == 1
        assert facts["removed_count"] == tombstoned
    else:
        assert "kept_count" not in facts
        assert "tombstones_reconciled" not in facts

    assert case == case_snapshot
    assert KEY_RING_KEYS == ring_snapshot


# --- 4. Two-key lifecycle, unreadable ciphertext, & zero plaintext fallback ---


def test_two_key_rotation_lifecycle_preserves_old_backup_while_new_uses_active_key() -> None:
    key_ref = "kms://synthetic-example/uad-backup-archive"
    custodian = "backup_kms_custodian"

    # Phase 1: pre-rotation, v2026-05-01 is active.
    pre_ring = PARENT_T01.MockKeyCustodyRing(
        [
            {
                "key_ref": key_ref,
                "key_version": "v2026-05-01",
                "state": "active",
                "custodian": custodian,
            }
        ]
    )
    assert pre_ring.active_version_for(key_ref) == "v2026-05-01"
    historical_snap = pre_ring.seal_for_test(
        snapshot_id="snap-lifecycle-pre-rot",
        key_ref=key_ref,
        header_key_version="v2026-05-01",
        signing_key_version="v2026-05-01",
        plaintext_records=_synthetic_records(tombstoned_count=2, kept_count=2),
        tombstoned_records=2,
    )

    # Phase 2: during rotation (two-key overlap), v2026-05-01 -> decrypt_only_authorized,
    # v2026-06-01 -> active. Both old and new backups restore cleanly.
    rotation_ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)
    assert rotation_ring.active_version_for(key_ref) == "v2026-06-01"
    current_snap = rotation_ring.seal_for_test(
        snapshot_id="snap-lifecycle-post-rot",
        key_ref=key_ref,
        header_key_version=rotation_ring.active_version_for(key_ref),
        signing_key_version=rotation_ring.active_version_for(key_ref),
        plaintext_records=_synthetic_records(tombstoned_count=1, kept_count=3),
        tombstoned_records=1,
    )

    old_decision, old_reason, old_facts = rotation_ring.restore(historical_snap)
    assert old_decision == "restored"
    assert old_reason == "ok_authorized_old_key"
    assert old_facts == {
        "plaintext_fallback_used": False,
        "tombstones_reconciled": True,
        "kept_count": 2,
        "removed_count": 2,
    }

    new_decision, new_reason, new_facts = rotation_ring.restore(current_snap)
    assert new_decision == "restored"
    assert new_reason == "ok"
    assert new_facts == {
        "plaintext_fallback_used": False,
        "tombstones_reconciled": True,
        "kept_count": 3,
        "removed_count": 1,
    }

    # Phase 3: once v2026-05-01 is revoked or purged, old snapshot fails closed.
    revoked_ring = PARENT_T01.MockKeyCustodyRing(
        [
            {
                "key_ref": key_ref,
                "key_version": "v2026-06-01",
                "state": "active",
                "custodian": custodian,
            },
            {
                "key_ref": key_ref,
                "key_version": "v2026-05-01",
                "state": "revoked_unavailable",
                "custodian": custodian,
            },
        ]
    )
    rev_decision, rev_reason, rev_facts = revoked_ring.restore(historical_snap)
    assert rev_decision == "failed_closed"
    assert rev_reason == "restore_failed_key_revoked"
    assert rev_facts == {"plaintext_fallback_used": False}

    purged_ring = PARENT_T01.MockKeyCustodyRing(
        [
            {
                "key_ref": key_ref,
                "key_version": "v2026-06-01",
                "state": "active",
                "custodian": custodian,
            }
        ]
    )
    purged_decision, purged_reason, purged_facts = purged_ring.restore(historical_snap)
    assert purged_decision == "failed_closed"
    assert purged_reason == "restore_failed_missing_key"
    assert purged_facts == {"plaintext_fallback_used": False}


@pytest.mark.parametrize(
    ("variant", "mutator", "expected_reason"),
    [
        (
            "empty_ciphertext",
            lambda s: _clone_snapshot(s, ciphertext_hex=""),
            "restore_failed_unreadable_ciphertext",
        ),
        (
            "non_hex_ciphertext",
            lambda s: _clone_snapshot(s, ciphertext_hex="not-valid-hex!!"),
            "restore_failed_unreadable_ciphertext",
        ),
        (
            "truncated_ciphertext",
            lambda s: _clone_snapshot(s, ciphertext_hex=s.ciphertext_hex[:-4]),
            "restore_failed_unreadable_ciphertext",
        ),
        (
            "flipped_mac",
            lambda s: _clone_snapshot(
                s,
                mac_hex=("00" if s.mac_hex[:2] != "00" else "ff") + s.mac_hex[2:],
            ),
            "restore_failed_unreadable_ciphertext",
        ),
        (
            "truncated_mac",
            lambda s: _clone_snapshot(s, mac_hex=s.mac_hex[:16]),
            "restore_failed_unreadable_ciphertext",
        ),
        (
            "tampered_aad_snapshot_id",
            lambda s: _clone_snapshot(
                s, aad=f"tampered-snap|{s.key_ref}|{s.key_version}"
            ),
            "restore_failed_unreadable_ciphertext",
        ),
        (
            "tampered_aad_key_version",
            lambda s: _clone_snapshot(
                s, aad=f"{s.snapshot_id}|{s.key_ref}|v2026-05-01"
            ),
            "restore_failed_unreadable_ciphertext",
        ),
        (
            "unknown_key_ref",
            lambda s: _clone_snapshot(
                s, key_ref="kms://synthetic-example/unknown-archive"
            ),
            "restore_failed_missing_key",
        ),
        (
            "header_claimed_old_key_signed_by_active",
            lambda s: _clone_snapshot(
                s,
                key_version="v2026-05-01",
                aad=f"{s.snapshot_id}|{s.key_ref}|v2026-05-01",
            ),
            "restore_failed_unreadable_ciphertext",
        ),
    ],
)
def test_unreadable_and_tampered_ciphertext_variants_fail_closed(
    variant: str,
    mutator: Any,
    expected_reason: str,
) -> None:
    ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)
    base_snap = ring.seal_for_test(
        snapshot_id="snap-synthetic-tamper-base",
        key_ref="kms://synthetic-example/uad-backup-archive",
        header_key_version="v2026-06-01",
        signing_key_version="v2026-06-01",
        plaintext_records=_synthetic_records(tombstoned_count=1, kept_count=1),
        tombstoned_records=1,
    )
    tampered = mutator(base_snap)
    decision, reason, facts = ring.restore(tampered)
    assert decision == "failed_closed", variant
    assert reason == expected_reason, variant
    assert facts == {"plaintext_fallback_used": False}, variant


def test_empty_key_ring_and_unknown_key_state_fail_closed() -> None:
    empty_ring = PARENT_T01.MockKeyCustodyRing([])
    with pytest.raises(KeyError):
        empty_ring.active_version_for("kms://synthetic-example/uad-backup-archive")

    writer_ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)
    snap = writer_ring.seal_for_test(
        snapshot_id="snap-synthetic-unknown-state",
        key_ref="kms://synthetic-example/uad-backup-archive",
        header_key_version="v2026-06-01",
        signing_key_version="v2026-06-01",
        plaintext_records=_synthetic_records(tombstoned_count=0, kept_count=1),
    )

    decision_empty, reason_empty, facts_empty = empty_ring.restore(snap)
    assert (decision_empty, reason_empty, facts_empty) == (
        "failed_closed",
        "restore_failed_missing_key",
        {"plaintext_fallback_used": False},
    )

    unknown_state_ring = PARENT_T01.MockKeyCustodyRing(
        [
            {
                "key_ref": "kms://synthetic-example/uad-backup-archive",
                "key_version": "v2026-06-01",
                "state": "pending_rotation_unknown",
                "custodian": "backup_kms_custodian",
            }
        ]
    )
    decision_unk, reason_unk, facts_unk = unknown_state_ring.restore(snap)
    assert (decision_unk, reason_unk, facts_unk) == (
        "failed_closed",
        "restore_failed_missing_key",
        {"plaintext_fallback_used": False},
    )


@pytest.mark.parametrize("key_version", ["v2026-06-01", "v2026-05-01", "v2026-01-01-revoked", "v2025-12-01"])
def test_plaintext_fallback_always_refused_even_for_valid_keys(key_version: str) -> None:
    ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)
    snap = ring.seal_for_test(
        snapshot_id=f"snap-no-plaintext-{key_version}",
        key_ref="kms://synthetic-example/uad-backup-archive",
        header_key_version=key_version,
        signing_key_version=key_version,
        plaintext_records=_synthetic_records(tombstoned_count=0, kept_count=1),
    )
    decision, reason, facts = ring.restore(snap, allow_plaintext_fallback=True)
    assert (decision, reason, facts) == (
        "failed_closed",
        "plaintext_fallback_forbidden",
        {"plaintext_fallback_used": False},
    )


@pytest.mark.parametrize(
    ("key_version", "expected_reason"),
    [
        ("v2026-06-01", "ok"),
        ("v2026-05-01", "ok_authorized_old_key"),
    ],
)
@pytest.mark.parametrize(
    ("kept_count", "tombstoned_count"),
    [
        (2, 0),
        (1, 3),
        (0, 2),
    ],
)
def test_tombstone_reconciliation_holds_across_active_and_old_keys(
    key_version: str,
    expected_reason: str,
    kept_count: int,
    tombstoned_count: int,
) -> None:
    ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)
    snap = ring.seal_for_test(
        snapshot_id=f"snap-tombstone-{key_version}-{kept_count}-{tombstoned_count}",
        key_ref="kms://synthetic-example/uad-backup-archive",
        header_key_version=key_version,
        signing_key_version=key_version,
        plaintext_records=_synthetic_records(
            tombstoned_count=tombstoned_count, kept_count=kept_count
        ),
        tombstoned_records=tombstoned_count,
    )
    decision, reason, facts = ring.restore(snap)
    assert decision == "restored"
    assert reason == expected_reason
    assert facts == {
        "plaintext_fallback_used": False,
        "tombstones_reconciled": True,
        "kept_count": kept_count,
        "removed_count": tombstoned_count,
    }


# --- 5. Three-collection, lineage, and passive-first invariants --------------


def test_three_collections_and_passive_discovery_invariants_preserved() -> None:
    data_classes = FIXTURE["data_classes"]
    assert data_classes["user_data_restricted"]["collection"] == "user_data"
    assert data_classes["user_data_restricted"]["passive_discovery_isolated_from_compute"] is True

    catalog_dc = data_classes["catalog_public_curated"]
    assert catalog_dc["unit_specific_allowed"] is False
    assert catalog_dc["tenant_scoped"] is False
    assert {"device_id", "unit_serial", "tenant_id", "user_id", "raw_value"} <= set(
        catalog_dc["forbidden_fields"]
    )

    queue_dc = data_classes["collector_local_queue"]
    assert queue_dc["collection"] == "user_data"
    assert queue_dc["preserves_source_payload_lineage"] is True
    assert queue_dc["passive_discovery_isolated_from_compute"] is True

    for backup_dc in ("platform_backup_snapshot", "platform_backup_wal"):
        assert data_classes[backup_dc]["collection"] == "all_collections_platform_artifact"
        assert data_classes[backup_dc]["restore_tombstone_reconciliation_required"] is True

    # Catalog stores reject unit-specific fields fail-closed.
    for catalog_store_id in ("pg_hardware_catalog", "pg_software_catalog"):
        mutated = PARENT_T01._apply_inventory_mutation(
            STORES,
            {
                "target_store_id": catalog_store_id,
                "patch": {"declared_fields": ["catalog_id", "device_id"]},
            },
        )
        review = PARENT_T01.evaluate_storage_inventory(mutated)
        assert review.rollout_allowed is False
        assert review.blocking_reasons == ("catalog_boundary_violation",)

    # Provider output stays non-leaking and nonproduction-only.
    provider = PARENT_T01.FakeStorageProvider(FIXTURE["policy_environment"], STORES)
    decision, report = provider.report_state("backup_object_storage")
    assert decision == "reported"
    assert isinstance(report, dict)
    assert report["key_version"] == "v2026-06-01"
    assert not PARENT_T01._contains_key_material(report)


# --- 6. Scoped verification report & explicit unexercised capabilities -------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay ST02 rotation/recovery checks in-memory without mutating pinned files."""
    pinned_paths = {
        "encryption_rest_doc": DOC_PATH,
        "encryption_rest_fixture": FIXTURE_PATH,
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "backup_strategy_doc": E14_15_BACKUP_DOC_PATH,
    }
    pre_hashes = {name: _sha256_hex(path) for name, path in pinned_paths.items()}

    ring = PARENT_T01.MockKeyCustodyRing(KEY_RING_KEYS)
    case_results: list[dict[str, Any]] = []
    for case in ROTATION_CASES:
        tombstoned = int(case.get("tombstoned_records", 0))
        signing_ver = case.get("encrypt_with_version", case["key_version"])
        snap = ring.seal_for_test(
            snapshot_id=case["snapshot_id"],
            key_ref=case["key_ref"],
            header_key_version=case["key_version"],
            signing_key_version=signing_ver,
            plaintext_records=_synthetic_records(tombstoned_count=tombstoned, kept_count=1),
            tombstoned_records=tombstoned,
        )
        if case.get("corrupt_ciphertext"):
            flipped = "00" if snap.ciphertext_hex[:2] != "00" else "ff"
            snap = _clone_snapshot(snap, ciphertext_hex=flipped + snap.ciphertext_hex[2:])
        decision, reason, facts = ring.restore(
            snap,
            allow_plaintext_fallback=bool(case.get("allow_plaintext_fallback", False)),
        )
        expected = case["expected"]
        passed = (
            decision == expected["decision"]
            and reason == expected["reason"]
            and facts["plaintext_fallback_used"] is False
            and (
                decision != "restored"
                or (
                    facts.get("tombstones_reconciled") is expected["tombstones_reconciled"]
                    and facts.get("kept_count") == 1
                    and facts.get("removed_count") == tombstoned
                )
            )
        )
        case_results.append(
            {
                "case_id": case["case_id"],
                "passed": passed,
                "plaintext_fallback_used": facts["plaintext_fallback_used"],
            }
        )

    baseline_inventory = PARENT_T01.evaluate_storage_inventory(STORES)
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
        "plaintext_fallback_used": any(r["plaintext_fallback_used"] for r in case_results),
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_passed": (
            all(r["passed"] for r in case_results) and baseline_inventory.rollout_allowed
        ),
        "exercised": {
            "rotation_recovery_cases": len(case_results),
            "key_ring_keys": len(KEY_RING_KEYS),
            "stores": len(STORES),
            "inventory_cases": len(FIXTURE["inventory_cases"]),
            "provider_status_cases": len(FIXTURE["provider_status_cases"]),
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
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["plaintext_fallback_used"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "rotation_recovery_cases": 7,
        "key_ring_keys": 3,
        "stores": 11,
        "inventory_cases": 9,
        "provider_status_cases": 4,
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
        assert item["operational_approval_granted"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
