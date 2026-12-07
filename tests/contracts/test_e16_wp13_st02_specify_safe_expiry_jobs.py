"""Offline stdlib-only contract verification suite for UAD-E16-WP13-T01-ST02 (#1240).

Verifies safe, idempotent, restartable expiry jobs with repeatable ``cutoff_at``
and independent tenant and catalog preservation across:
  - ``docs/security/retention.md`` (normative contract, especially Section 5)
  - ``tests/fixtures/security/retention.json`` (synthetic fixture spec)
  - ``docs/security/e16_wp13_enforceable_retention_by_data_class.py``
    (parent T01 enforceable retention engine)
  - ``docs/security/test_e16_wp13_enforceable_retention_by_data_class.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp13_st01_map_schedule_and_exceptions.py``
    (sibling ST01 contract suite)
  - ``database/retention/retention_policy.py`` (upstream E14-14 policy engine)

Package-specific invariants verified:
  1. Three-collection isolation: ``user_data``, ``hardware_catalog``, and
     ``software_catalog`` stay isolated; unit-specific bindings
     (``normalized_catalog_references``) expire in ``user_data`` while shared
     ``catalog_curated`` definitions remain exempt and untouched.
  2. Source payload lineage and explicit unverified fields (``unverified: true``,
     ``catalog_id: null``, ``match_confidence: null``) are preserved until expiry;
     tombstones are deterministic UUIDv5 lineage markers with zero raw payload.
  3. Repeatable ``cutoff_at`` excludes records with ``ingested_at > cutoff_at``,
     deterministic keyset batching ``(tenant_id, data_class, record_id)``
     supports mid-scan restart/resume across multiple tenants, and rerunning
     the same scan modifies zero additional rows and writes zero duplicate
     tombstones.
  4. Active legal holds prevent expiry across sweeps and consent revocations;
     retention sweeps remain storage lifecycle control only
     (``passive_discovery_only: true``, ``operational_approval_granted: false``).
  5. Unexercised live-DB, live-backup, unknown policy-target, and unsupported
     capabilities are reported explicitly (``not_run``, ``unknown``,
     ``not_supported``) without mutating pinned docs, fixtures, or receipts.

Python 3.12+ standard library only (plus pytest runner), 100% offline, synthetic
data only.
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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP13-T01-ST02"
ISSUE_NUMBER = 1240
PARENT_WORK_ITEM_ID = "UAD-E16-WP13-T01"
PARENT_ISSUE_NUMBER = 1215
SIBLING_WORK_ITEM_ID = "UAD-E16-WP13-T01-ST01"
SIBLING_ISSUE_NUMBER = 1239
WP_ID = "UAD-E16-WP13"
WP_ISSUE_NUMBER = 1199

PACKAGE_INVARIANT = (
    "PostgreSQL separates user_data, hardware_catalog, and software_catalog; "
    "expiry jobs freeze a repeatable cutoff_at, advance via deterministic keyset "
    "batching, survive mid-scan restarts across tenants idempotently with zero "
    "duplicate tombstones or extra row changes, honor active legal holds, "
    "preserve source lineage and explicit unverified fields, keep "
    "catalog_curated unaffected, and never initiate passive discovery or "
    "compute participation."
)

PARENT_IMPL_PATH = (
    ROOT / "docs" / "security" / "e16_wp13_enforceable_retention_by_data_class.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp13_enforceable_retention_by_data_class.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp13_st01_map_schedule_and_exceptions.py"
)
UPSTREAM_RETENTION_PATH = ROOT / "database" / "retention" / "retention_policy.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "retention.json"
DOC_PATH = ROOT / "docs" / "security" / "retention.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
E14_14_CONTRACT_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e14-14-retention-policy.md"
)
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP13-T01-ST02.md"
E20_WP13_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp13" / "receipt.json"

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
        "uuid",
    }
)

ALLOWED_IMPL_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "dataclasses",
        "datetime",
        "enum",
        "re",
        "typing",
        "uuid",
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
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RETENTION-RLS-AND-BATCHING",
        "area": "live_postgresql_user_data_rls_and_keyset_cursors",
        "status": "not_run",
        "verified_offline": False,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "detail": (
            "No live PostgreSQL 16 instance or forced Row-Level Security "
            "uad.tenant_id session enforcement runs offline; batched keyset "
            "expiry and checkpointing are verified against RetentionStoreEngine."
        ),
        "evidence_ref": "docs/security/retention.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-BACKUP-OBJECT-STORE-SWEEP",
        "area": "live_backup_object_storage_and_wal_expiry",
        "status": "not_run",
        "verified_offline": False,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "detail": (
            "No live object storage bucket or WAL archive retention sweep runs "
            "offline; platform_backups TTL tombstones and restore-time "
            "reconciliation are verified against synthetic records."
        ),
        "evidence_ref": "docs/security/retention.md",
        "contract_keyword": "reconcile_restore",
    },
    {
        "capability_id": "UNEXERCISED-UNKNOWN-TENANT-TTL-TARGETS-AND-UNVERIFIED-CATALOG",
        "area": "production_ttl_durations_and_unverified_catalog_resolution",
        "status": "unknown",
        "verified_offline": False,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "detail": (
            "Production tenant numeric TTL targets remain undecided per ADR 0003, "
            "and unverified source records retain catalog_id=null and "
            "match_confidence=null until evidenced."
        ),
        "evidence_ref": "docs/architecture/contracts/e14-14-retention-policy.md",
        "contract_keyword": "Retention durations per tenant are not decided",
    },
    {
        "capability_id": "UNEXERCISED-IN-PLACE-BACKUP-MUTATION-OR-CATALOG-TTL-EXPIRY",
        "area": "in_place_backup_edit_catalog_expiry_and_compute_dispatch",
        "status": "not_supported",
        "verified_offline": False,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "detail": (
            "Mutating immutable backup archives in place, expiring shared "
            "catalog_curated definitions by tenant TTL/consent, or triggering "
            "passive discovery / compute workloads from expiry jobs is "
            "not_supported by contract."
        ),
        "evidence_ref": "docs/security/retention.md",
        "contract_keyword": "single_platform_schedule_ttl_expiry_no_in_place_edit",
    },
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with pre-registered sys.modules."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_module("uad_e16_wp13_st02_retention_engine", PARENT_IMPL_PATH)
UPSTREAM_RP = _load_module("uad_e16_wp13_st02_upstream_retention_policy", UPSTREAM_RETENTION_PATH)

CatalogCuratedEntry = T01.CatalogCuratedEntry
ConsentState = T01.ConsentState
DataClass = T01.DataClass
FakeClock = T01.FakeClock
LegalHold = T01.LegalHold
RetentionAction = T01.RetentionAction
RetentionError = T01.RetentionError
RetentionErrorCode = T01.RetentionErrorCode
RetentionRecord = T01.RetentionRecord
RetentionStoreEngine = T01.RetentionStoreEngine
TenantRetentionPolicy = T01.TenantRetentionPolicy
TOMBSTONE_NAMESPACE = T01.TOMBSTONE_NAMESPACE
parse_data_class_matrix_from_doc = T01.parse_data_class_matrix_from_doc
parse_utc_timestamp = T01.parse_utc_timestamp


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture() -> dict[str, Any]:
    return copy.deepcopy(json.loads(FIXTURE_PATH.read_text(encoding="utf-8")))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _build_policy(raw_policy: dict[str, Any], max_future_skew_seconds: int) -> Any:
    return TenantRetentionPolicy(
        tenant_id=raw_policy["tenant_id"],
        ttl={
            DataClass(cls_name): timedelta(seconds=seconds)
            for cls_name, seconds in raw_policy["ttl_seconds"].items()
        },
        consent_grace=timedelta(seconds=raw_policy["consent_grace_seconds"]),
        max_future_skew=timedelta(seconds=max_future_skew_seconds),
    )


def _record_from_dict(raw: dict[str, Any]) -> Any:
    data_class = DataClass(raw["data_class"])
    collection = (
        "all_collections_platform_artifact"
        if data_class is DataClass.PLATFORM_BACKUPS
        else "user_data"
    )
    return RetentionRecord(
        record_id=raw["record_id"],
        tenant_id=raw["tenant_id"],
        data_class=data_class,
        observed_at=raw.get("observed_at"),
        ingested_at=raw["ingested_at"],
        created_at=raw["created_at"],
        payload_sha256=raw["payload_sha256"],
        device_id=raw.get("device_id"),
        source_id=raw.get("source_id"),
        source_record_id=raw.get("source_record_id"),
        reprocessed_at=raw.get("reprocessed_at"),
        catalog_id=raw.get("catalog_id"),
        match_confidence=raw.get("match_confidence"),
        unverified=raw.get("unverified", True),
        collection=collection,
    )


def _build_engine(
    start: str = "2026-01-01T00:00:00Z",
    *,
    reverse_record_order: bool = False,
) -> tuple[dict[str, Any], Any, Any]:
    spec = _fixture()
    clock = FakeClock(start)
    engine = RetentionStoreEngine(clock=clock)
    skew = spec["max_future_skew_seconds"]
    for raw_pol in spec["synthetic_policies"].values():
        engine.set_policy(_build_policy(raw_pol, max_future_skew_seconds=skew))
    for raw_cat in spec["synthetic_catalog_entries"]:
        engine.add_catalog_entry(
            CatalogCuratedEntry(
                catalog_id=raw_cat["catalog_id"],
                collection=raw_cat["collection"],
                status=raw_cat["status"],
                attributes={
                    k: v
                    for k, v in raw_cat.items()
                    if k not in ("catalog_id", "collection", "status")
                },
            )
        )
    raw_records = list(spec["synthetic_records"])
    if reverse_record_order:
        raw_records.reverse()
    for raw_rec in raw_records:
        engine.add_record(_record_from_dict(raw_rec))
    return spec, clock, engine


def _place_scenario_hold(engine: Any, spec: dict[str, Any], hold_id: str = "hold-st02-dev2") -> None:
    hold_cfg = spec["fake_clock_scenarios"]["expiry_and_hold_release"]["hold"]
    engine.place_hold(
        LegalHold(
            hold_id=hold_id,
            tenant_id=hold_cfg["tenant_id"],
            scope=hold_cfg["scope"],
            target_id=hold_cfg["target_id"],
            placed_at=parse_utc_timestamp(hold_cfg["placed_at"]),
        )
    )


def _imported_roots(source: str) -> set[str]:
    tree = ast.parse(source)
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


def _pinned_digests() -> dict[str, str]:
    return {
        "retention_doc": _sha256_hex(DOC_PATH),
        "retention_fixture": _sha256_hex(FIXTURE_PATH),
        "parent_impl": _sha256_hex(PARENT_IMPL_PATH),
        "parent_tests": _sha256_hex(PARENT_TEST_PATH),
        "sibling_st01": _sha256_hex(SIBLING_ST01_PATH),
        "upstream_retention": _sha256_hex(UPSTREAM_RETENTION_PATH),
        "e20_wp13_receipt": _sha256_hex(E20_WP13_RECEIPT_PATH),
    }


# ---------------------------------------------------------------------------
# 1. Hygiene, stdlib-only AST gate, pinned digest & doc-sync verification
# ---------------------------------------------------------------------------


def test_layout_hygiene_stdlib_only_imports_and_pinned_receipt_integrity() -> None:
    for parent in (
        ROOT / "tests" / "contracts",
        ROOT / "docs" / "security",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (parent / "__init__.py").exists(), str(parent)
    assert not (ROOT / "db").exists()

    # Verify both this test suite and the parent retention module are stdlib-only and offline.
    self_imports = _imported_roots(Path(__file__).read_text(encoding="utf-8"))
    assert self_imports <= ALLOWED_TEST_IMPORTS
    assert not (self_imports & FORBIDDEN_RUNTIME_IMPORTS)

    impl_imports = _imported_roots(PARENT_IMPL_PATH.read_text(encoding="utf-8"))
    assert impl_imports <= ALLOWED_IMPL_IMPORTS
    assert not (impl_imports & FORBIDDEN_RUNTIME_IMPORTS)

    # Confirm pinned receipt digest for docs/security/retention.md matches on-disk SHA-256.
    receipt = json.loads(E20_WP13_RECEIPT_PATH.read_text(encoding="utf-8"))
    assert receipt["operational_approval_granted"] is False
    assert receipt["passive_discovery_only"] is True
    assert receipt["input_digests"]["docs/security/retention.md"] == f"sha256:{_sha256_hex(DOC_PATH)}"


def test_fixture_and_doc_section5_safe_expiry_jobs_spec_match() -> None:
    spec = _fixture()
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    assert spec["silently_extend_retention"] is False
    assert WORK_ITEM_ID in spec["issue_refs"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, pattern.pattern

    doc = _doc()
    for required_phrase in (
        WORK_ITEM_ID,
        f"#{ISSUE_NUMBER}",
        "Repeatable `cutoff_at`",
        "Deterministic keyset batching",
        "(tenant_id ASC, data_class ASC, record_id ASC)",
        "Idempotent rerun guarantee",
        "Crash / restart midway through multiple tenants",
        "hardware_catalog",
        "software_catalog",
    ):
        assert required_phrase in doc, required_phrase

    # Doc matrix parity with fixture data_classes.
    assert [r["data_class"] for r in parse_data_class_matrix_from_doc(doc)] == [
        r["data_class"] for r in spec["data_classes"]
    ]

    # ST02 prompt exists and specifies acceptance/testing scope.
    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "idempotent batch progression" in prompt_text.lower()
    assert "active holds prevent expiry" in prompt_text.lower()
    assert "two tenants" in prompt_text.lower()

    # Relative markdown links resolve inside repo root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------------------------------------------
# 2. Mid-scan restart across two tenants, idempotent reruns, active/catalog
# ---------------------------------------------------------------------------


def test_mid_scan_restart_two_tenants_and_idempotent_reruns() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    scenario = spec["fake_clock_scenarios"]["mid_scan_restart_two_tenants"]
    _place_scenario_hold(engine, spec)

    cutoff = scenario["cutoff_at"]
    batch_size = scenario["batch_size"]
    crash_after = scenario["crash_after_batches"]
    catalog_before = copy.deepcopy(engine.catalog_entries)

    # Phase 1: execute bounded batches then simulate worker stop mid-scan.
    part1 = engine.run_expiry_job(
        "job-st02-restart-main",
        cutoff_at=cutoff,
        batch_size=batch_size,
        stop_after_batches=crash_after,
    )
    assert part1.status == "paused_mid_scan"
    assert part1.batches_executed == crash_after
    assert part1.changed_rows == len(part1.expired_ids)
    assert engine.checkpoints["job-st02-restart-main"].completed is False
    # Tenant beta has not been reached yet because alpha sorts first.
    assert "rec-beta-raw-01" in engine.records
    assert "rec-beta-catref-active-02" in engine.records

    # Phase 2: resume from checkpoint with identical repeatable cutoff_at.
    part2 = engine.run_expiry_job(
        "job-st02-restart-main",
        cutoff_at=cutoff,
        batch_size=batch_size,
    )
    assert part2.status == "completed"
    assert part2.changed_rows == len(part2.expired_ids)
    assert engine.checkpoints["job-st02-restart-main"].completed is True

    # Phase 1 and Phase 2 expired IDs must be strictly disjoint and cover exact expected set.
    assert set(part1.expired_ids).isdisjoint(set(part2.expired_ids))
    all_expired = sorted(set(part1.expired_ids) | set(part2.expired_ids))
    assert all_expired == sorted(scenario["expected_expired_ids"])

    # Held records, unaffected active records (both tenants), and curated catalogs stay intact.
    for held_id in scenario["expected_held_ids"]:
        assert held_id in engine.records
        assert held_id not in engine.tombstones
    for active_id in scenario["expected_unaffected_active_ids"]:
        assert active_id in engine.records
        assert active_id not in engine.tombstones
    assert engine.catalog_entries == catalog_before
    assert sorted(engine.catalog_entries) == sorted(scenario["expected_unaffected_catalog_ids"])

    # Unit-level expired catalog ref removed only user_data row; shared catalog and active refs survive.
    assert "rec-alpha-catref-05" not in engine.records
    assert "rec-alpha-catref-05" in engine.tombstones
    assert "rec-alpha-catref-active-06" in engine.records
    assert "rec-beta-catref-active-02" in engine.records

    # Deterministic UUIDv5 tombstones with zero raw_value payload.
    alpha_id = spec["tenants"]["alpha"]
    expected_raw_tomb_id = str(uuid.uuid5(TOMBSTONE_NAMESPACE, f"{alpha_id}:rec-alpha-raw-01"))
    assert engine.tombstones["rec-alpha-raw-01"].tombstone_id == expected_raw_tomb_id
    assert not hasattr(engine.tombstones["rec-alpha-raw-01"], "raw_value")
    assert "rec-alpha-audit-07" not in engine.tombstones
    assert "rec-alpha-backup-08" in engine.tombstones

    records_snapshot = copy.deepcopy(engine.records)
    tombstones_snapshot = copy.deepcopy(engine.tombstones)
    counts_snapshot = copy.deepcopy(engine.audit_counts)

    # Phase 3a: rerunning completed job_id changes zero rows, zero tombstones, zero audit counts.
    rerun_same = engine.run_expiry_job(
        "job-st02-restart-main",
        cutoff_at=cutoff,
        batch_size=batch_size,
    )
    assert rerun_same.status == "completed"
    assert rerun_same.changed_rows == 0
    assert rerun_same.batches_executed == 0
    assert rerun_same.expired_ids == ()
    assert rerun_same.tombstones_written == ()
    assert engine.records == records_snapshot
    assert engine.tombstones == tombstones_snapshot
    assert engine.audit_counts == counts_snapshot

    # Phase 3b: running a brand-new scan at the same cutoff_at changes zero rows and zero tombstones.
    rerun_fresh = engine.run_expiry_job(
        "job-st02-fresh-same-cutoff",
        cutoff_at=cutoff,
        batch_size=batch_size,
    )
    assert rerun_fresh.status == "completed"
    assert rerun_fresh.changed_rows == 0
    assert rerun_fresh.expired_ids == ()
    assert rerun_fresh.tombstones_written == ()
    assert sorted(rerun_fresh.held_ids) == sorted(scenario["expected_held_ids"])
    assert sorted(rerun_fresh.retained_ids) == sorted(scenario["expected_unaffected_active_ids"])
    assert engine.records == records_snapshot
    assert engine.tombstones == tombstones_snapshot


@pytest.mark.parametrize(
    ("batch_size", "crash_after_batches", "reverse_order"),
    [
        (1, 3, False),
        (2, 4, True),  # crash right at alpha -> beta tenant boundary with reversed insertion
        (3, 3, False),  # crash midway through tenant beta
        (100, None, True),  # single-shot complete run
    ],
)
def test_deterministic_keyset_batching_equivalence_across_crash_points(
    batch_size: int,
    crash_after_batches: int | None,
    reverse_order: bool,
) -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z", reverse_record_order=reverse_order)
    scenario = spec["fake_clock_scenarios"]["mid_scan_restart_two_tenants"]
    _place_scenario_hold(engine, spec)
    cutoff = scenario["cutoff_at"]

    # Dry run before mutation predicts exact expired/held/retained sets without changing state.
    dry = engine.run_expiry_job("job-dry-preview", cutoff_at=cutoff, batch_size=batch_size, dry_run=True)
    assert dry.changed_rows == 0
    assert dry.tombstones_written == ()
    assert "job-dry-preview" not in engine.checkpoints
    assert sorted(dry.expired_ids) == sorted(scenario["expected_expired_ids"])
    assert sorted(dry.held_ids) == sorted(scenario["expected_held_ids"])
    assert sorted(dry.retained_ids) == sorted(scenario["expected_unaffected_active_ids"])

    # Verify deterministic keyset sort order in dry-run decisions: (tenant_id, data_class, record_id).
    decision_keys = [(d.tenant_id, d.data_class.value, d.record_id) for d in dry.decisions]
    assert decision_keys == sorted(decision_keys)

    collected_expired: list[str] = []
    if crash_after_batches is not None:
        p1 = engine.run_expiry_job(
            "job-keyset-equiv",
            cutoff_at=cutoff,
            batch_size=batch_size,
            stop_after_batches=crash_after_batches,
        )
        assert p1.status == "paused_mid_scan"
        collected_expired.extend(p1.expired_ids)

    p2 = engine.run_expiry_job("job-keyset-equiv", cutoff_at=cutoff, batch_size=batch_size)
    assert p2.status == "completed"
    collected_expired.extend(p2.expired_ids)

    assert sorted(collected_expired) == sorted(scenario["expected_expired_ids"])
    assert sorted(engine.records) == sorted(
        scenario["expected_held_ids"] + scenario["expected_unaffected_active_ids"]
    )
    assert sorted(engine.catalog_entries) == sorted(scenario["expected_unaffected_catalog_ids"])


def test_repeatable_cutoff_excludes_post_cutoff_ingested_records_across_resume() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    scenario = spec["fake_clock_scenarios"]["mid_scan_restart_two_tenants"]
    _place_scenario_hold(engine, spec)
    cutoff = scenario["cutoff_at"]  # 2026-04-05T00:00:00Z

    # Add a record ingested AFTER cutoff_at (even though observed_at is old) before Phase 1.
    post_cutoff_rec = RetentionRecord(
        record_id="rec-beta-raw-post-cutoff-99",
        tenant_id=spec["tenants"]["beta"],
        device_id=spec["devices"]["beta_device_1"],
        data_class=DataClass.RAW_LINEAGE,
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-04-06T00:00:00Z",
        created_at="2026-04-06T00:00:00Z",
        source_id=spec["sources"]["boinc_synthetic"],
        source_record_id="synth-post-cutoff-99",
        payload_sha256="f" * 64,
        unverified=True,
    )
    engine.add_record(post_cutoff_rec)

    part1 = engine.run_expiry_job(
        "job-repeatable-cutoff",
        cutoff_at=cutoff,
        batch_size=2,
        stop_after_batches=2,
    )
    assert part1.status == "paused_mid_scan"

    # Inject another late arrival ingested after cutoff_at while job is paused mid-scan.
    late_arrived_after_cutoff = RetentionRecord(
        record_id="rec-beta-obs-post-cutoff-100",
        tenant_id=spec["tenants"]["beta"],
        device_id=spec["devices"]["beta_device_2"],
        data_class=DataClass.DEVICE_OBSERVATIONS,
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-04-05T00:00:01Z",
        created_at="2026-04-05T00:00:01Z",
        source_id=spec["sources"]["fah_synthetic"],
        source_record_id="synth-post-cutoff-100",
        payload_sha256="e" * 64,
        unverified=True,
    )
    engine.add_record(late_arrived_after_cutoff)

    part2 = engine.run_expiry_job(
        "job-repeatable-cutoff",
        cutoff_at=cutoff,
        batch_size=2,
    )
    assert part2.status == "completed"
    assert sorted(part2.excluded_after_cutoff_ids) == [
        "rec-beta-obs-post-cutoff-100",
        "rec-beta-raw-post-cutoff-99",
    ]
    assert "rec-beta-raw-post-cutoff-99" in engine.records
    assert "rec-beta-obs-post-cutoff-100" in engine.records
    assert "rec-beta-raw-post-cutoff-99" not in engine.tombstones
    assert "rec-beta-obs-post-cutoff-100" not in engine.tombstones

    # A later cutoff (2026-04-06T00:00:00Z) DOES pick up those newly eligible records cleanly.
    later_job = engine.run_expiry_job(
        "job-later-cutoff",
        cutoff_at="2026-04-06T00:00:00Z",
        batch_size=10,
    )
    assert sorted(later_job.expired_ids) == [
        "rec-beta-obs-post-cutoff-100",
        "rec-beta-raw-post-cutoff-99",
    ]


# ---------------------------------------------------------------------------
# 3. Active holds, lineage/unverified invariants, and upstream alignment
# ---------------------------------------------------------------------------


def test_active_holds_across_scopes_prevent_expiry_and_consent_revocation() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    alpha = spec["tenants"]["alpha"]
    beta = spec["tenants"]["beta"]

    # Place record hold on rec-alpha-raw-01, device hold on alpha_device_2, tenant hold on beta.
    engine.place_hold(
        LegalHold(
            hold_id="hold-rec-alpha-01",
            tenant_id=alpha,
            scope="record",
            target_id="rec-alpha-raw-01",
            placed_at=parse_utc_timestamp("2026-01-10T00:00:00Z"),
        )
    )
    engine.place_hold(
        LegalHold(
            hold_id="hold-dev-alpha-2",
            tenant_id=alpha,
            scope="device",
            target_id=spec["devices"]["alpha_device_2"],
            placed_at=parse_utc_timestamp("2026-01-10T00:00:00Z"),
        )
    )
    engine.place_hold(
        LegalHold(
            hold_id="hold-tenant-beta",
            tenant_id=beta,
            scope="tenant",
            target_id=None,
            placed_at=parse_utc_timestamp("2026-01-10T00:00:00Z"),
        )
    )

    # Revoke consent for both tenants before cutoff.
    engine.set_consent(ConsentState(tenant_id=alpha, device_id=None, revoked_at="2026-01-12T00:00:00Z"))
    engine.set_consent(ConsentState(tenant_id=beta, device_id=None, revoked_at="2026-01-12T00:00:00Z"))

    rep = engine.run_expiry_job(
        "job-holds-plus-consent",
        cutoff_at="2026-04-05T00:00:00Z",
        batch_size=3,
    )
    # Held records across all three scopes must stay in engine.records and out of tombstones.
    expected_held = {
        "rec-alpha-raw-01",
        "rec-alpha-raw-held-02",
        "rec-beta-raw-01",
        "rec-beta-catref-active-02",
    }
    assert set(rep.held_ids) == expected_held
    for rid in expected_held:
        assert rid in engine.records
        assert rid not in engine.tombstones

    # Unheld consent-scoped alpha records expire by consent/TTL; audit_logs stays retained.
    assert "rec-alpha-audit-07" in engine.records
    assert "rec-alpha-raw-late-03" not in engine.records

    # Rerunning the same job changes zero additional rows.
    rerun = engine.run_expiry_job(
        "job-holds-plus-consent",
        cutoff_at="2026-04-05T00:00:00Z",
        batch_size=3,
    )
    assert rerun.changed_rows == 0
    assert rerun.expired_ids == ()


def test_source_lineage_unverified_preservation_and_upstream_alignment() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")

    # Source-derived unverified records preserve full lineage and explicit unverified=True.
    raw_01 = engine.records["rec-alpha-raw-01"]
    obs_04 = engine.records["rec-alpha-obs-04"]
    assert raw_01.unverified is True and raw_01.catalog_id is None and raw_01.match_confidence is None
    assert obs_04.unverified is True and obs_04.catalog_id is None and obs_04.match_confidence is None
    for rec in (raw_01, obs_04):
        assert rec.source_id is not None
        assert rec.source_record_id is not None
        assert rec.device_id is not None
        assert rec.observed_at is not None
        assert rec.ingested_at is not None
        assert len(rec.payload_sha256) == 64

    # When expired, tombstone keeps lineage identifiers without raw payload.
    rep = engine.run_expiry_job("job-lineage-check", cutoff_at="2026-04-05T00:00:00Z")
    assert "rec-alpha-raw-01" in rep.expired_ids
    tomb = engine.tombstones["rec-alpha-raw-01"]
    assert tomb.tenant_id == raw_01.tenant_id
    assert tomb.device_id == raw_01.device_id
    assert tomb.source_id == raw_01.source_id
    assert tomb.source_record_id == raw_01.source_record_id
    assert tomb.payload_sha256 == raw_01.payload_sha256
    assert tomb.reason is RetentionAction.EXPIRED_TTL

    # Upstream database/retention/retention_policy.py aligns on precedence and tombstone behavior.
    assert {a.value for a in UPSTREAM_RP.Action} <= {a.value for a in RetentionAction}
    assert UPSTREAM_RP.RetentionClass.AUDIT_LOGS.value not in {
        c.value for c in UPSTREAM_RP.TOMBSTONED
    }
    assert DataClass.AUDIT_LOGS not in T01.TOMBSTONED_CLASSES
    assert DataClass.CATALOG_CURATED not in T01.TENANT_GOVERNED_CLASSES
    assert len(spec["synthetic_catalog_entries"]) == 2


# ---------------------------------------------------------------------------
# 4. Negative controls (fail-closed)
# ---------------------------------------------------------------------------


def test_negative_controls_fail_closed_with_zero_mutation() -> None:
    spec, clock, engine = _build_engine("2026-01-01T00:00:00Z")
    _place_scenario_hold(engine, spec)
    cutoff = "2026-04-05T00:00:00Z"

    # Pause job first.
    p1 = engine.run_expiry_job("job-neg-cutoff", cutoff_at=cutoff, batch_size=2, stop_after_batches=1)
    assert p1.status == "paused_mid_scan"
    snapshot_records = copy.deepcopy(engine.records)
    snapshot_tombstones = copy.deepcopy(engine.tombstones)

    # 1. Resuming same job_id with shifted cutoff_at fails closed.
    with pytest.raises(RetentionError) as exc_cutoff:
        engine.run_expiry_job("job-neg-cutoff", cutoff_at="2026-04-06T00:00:00Z", batch_size=2)
    assert exc_cutoff.value.code == RetentionErrorCode.JOB_CUTOFF_MISMATCH
    assert exc_cutoff.value.to_sanitized_dict()["details"] == {}
    assert engine.records == snapshot_records
    assert engine.tombstones == snapshot_tombstones

    # 2. Zero or negative batch_size fails closed.
    for bad_batch in (0, -5):
        with pytest.raises(RetentionError) as exc_batch:
            engine.run_expiry_job("job-neg-batch", cutoff_at=cutoff, batch_size=bad_batch)
        assert exc_batch.value.code == RetentionErrorCode.INVALID_BATCH_SIZE
    assert engine.records == snapshot_records

    # 3. Naive cutoff_at fails closed.
    with pytest.raises(RetentionError) as exc_naive:
        engine.run_expiry_job("job-neg-naive", cutoff_at=datetime(2026, 4, 5), batch_size=2)
    assert exc_naive.value.code == RetentionErrorCode.INVALID_TIMESTAMP
    assert engine.records == snapshot_records

    # 4. Missing policy for ANY tenant in store fails closed BEFORE mutating alpha OR beta.
    del engine.policies[spec["tenants"]["beta"]]
    with pytest.raises(RetentionError) as exc_pol:
        engine.run_expiry_job("job-neg-missing-policy", cutoff_at=cutoff, batch_size=2)
    assert exc_pol.value.code == RetentionErrorCode.POLICY_ERROR
    assert engine.records == snapshot_records
    assert engine.tombstones == snapshot_tombstones

    # 5. Cross-tenant hold never protects another tenant's records.
    engine.set_policy(_build_policy(spec["synthetic_policies"]["beta"], spec["max_future_skew_seconds"]))
    engine.place_hold(
        LegalHold(
            hold_id="hold-beta-only",
            tenant_id=spec["tenants"]["beta"],
            scope="tenant",
            target_id=None,
            placed_at=parse_utc_timestamp("2026-01-01T00:00:00Z"),
        )
    )
    assert engine.decide(engine.records["rec-alpha-raw-01"], cutoff).action is RetentionAction.EXPIRED_TTL

    # 6. Collection boundary & forbidden catalog fields fail closed.
    with pytest.raises(RetentionError) as exc_cat:
        CatalogCuratedEntry(
            catalog_id="cat-neg-serial",
            collection="hardware_catalog",
            attributes={"unit_serial": "synthetic-forbidden-serial"},
        )
    assert exc_cat.value.code == RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION

    with pytest.raises(RetentionError) as exc_rec_col:
        RetentionRecord(
            record_id="rec-neg-col",
            tenant_id=spec["tenants"]["alpha"],
            data_class=DataClass.RAW_LINEAGE,
            observed_at="2026-01-01T00:00:00Z",
            ingested_at="2026-01-01T00:01:00Z",
            created_at="2026-01-01T00:01:00Z",
            payload_sha256="a" * 64,
            collection="software_catalog",
        )
    assert exc_rec_col.value.code == RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION

    # 7. Clock rewind fails closed.
    with pytest.raises(RetentionError) as exc_rewind:
        clock.advance(timedelta(seconds=-1))
    assert exc_rewind.value.code == RetentionErrorCode.CLOCK_REWIND


# ---------------------------------------------------------------------------
# 5. Scoped verification report & explicit unexercised capability reporting
# ---------------------------------------------------------------------------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records without mutating receipts."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay ST02 safe-expiry-job checks in-memory and emit an immutable summary."""
    pre_hashes = _pinned_digests()

    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    scenario = spec["fake_clock_scenarios"]["mid_scan_restart_two_tenants"]
    _place_scenario_hold(engine, spec)
    cutoff = scenario["cutoff_at"]

    p1 = engine.run_expiry_job(
        "job-st02-report",
        cutoff_at=cutoff,
        batch_size=scenario["batch_size"],
        stop_after_batches=scenario["crash_after_batches"],
    )
    p2 = engine.run_expiry_job(
        "job-st02-report",
        cutoff_at=cutoff,
        batch_size=scenario["batch_size"],
    )
    rerun = engine.run_expiry_job(
        "job-st02-report",
        cutoff_at=cutoff,
        batch_size=scenario["batch_size"],
    )
    all_expired = sorted(set(p1.expired_ids) | set(p2.expired_ids))

    post_hashes = _pinned_digests()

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
        "all_passed": (
            p1.status == "paused_mid_scan"
            and p2.status == "completed"
            and all_expired == sorted(scenario["expected_expired_ids"])
            and rerun.changed_rows == 0
            and rerun.expired_ids == ()
            and rerun.tombstones_written == ()
            and all(hid in engine.records for hid in scenario["expected_held_ids"])
            and all(aid in engine.records for aid in scenario["expected_unaffected_active_ids"])
            and all(cid in engine.catalog_entries for cid in scenario["expected_unaffected_catalog_ids"])
        ),
        "exercised": {
            "tenants_verified": len(spec["tenants"]),
            "synthetic_records_verified": len(spec["synthetic_records"]),
            "synthetic_catalog_entries_verified": len(spec["synthetic_catalog_entries"]),
            "expected_expired_count": len(scenario["expected_expired_ids"]),
            "expected_held_count": len(scenario["expected_held_ids"]),
            "expected_unaffected_active_count": len(scenario["expected_unaffected_active_ids"]),
            "rerun_changed_rows": rerun.changed_rows,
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
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "tenants_verified": 2,
        "synthetic_records_verified": 10,
        "synthetic_catalog_entries_verified": 2,
        "expected_expired_count": 6,
        "expected_held_count": 1,
        "expected_unaffected_active_count": 3,
        "rerun_changed_rows": 0,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 4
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
        assert item["verified_offline"] is False
        assert item["operational_approval_granted"] is False
        assert item["passive_discovery_only"] is True
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
