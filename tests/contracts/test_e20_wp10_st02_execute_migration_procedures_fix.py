"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP10-T01-ST02 (#1504).

Executes the named synthetic migration procedure controls and verifies expected
vs actual dispositions, pinned input digests and artifact hashes, disposable
three-schema forward migration and backfill reconciliation, interruption rollback
recovery, idempotent replay, malformed-row quarantine, and fail-closed receipt
gating across:
  - ``tests/fixtures/release/e20-wp10/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/migration.md`` (migration & reconciliation runbook)
  - ``docs/architecture/three-collections.md`` (three-collection boundary spec)
  - ``tests/contracts/e20_wp10_and_verify_migration_and_reconciliation_runbook.py``
  - ``tests/contracts/test_e20_wp10_st01_migration_and_reconciliation_runbook.py``
  - ``database/verify_postgres.py`` & ``database/migrate/releases/migrate.py``
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``

Package-specific invariants verified:
  - PostgreSQL separates ``user_data``, ``hardware_catalog``, and
    ``software_catalog``; unit-specific records remain in ``user_data``, and
    ``serial_number``, ``device_id``, ``tenant_id``, and ``raw_payload`` are
    rejected at any JSON depth in catalog tables.
  - Observation backfills preserve ``device_id`` UUID, ``observation_id``,
    ``envelope_id``, ``source_id``, ``source_record_id``, ``observed_at``,
    ``ingested_at``, ``collector_version``, ``schema_version``, and
    ``payload_sha256``, keeping unverified catalog links explicit
    (``catalog_id: null``, ``match_confidence: null``, ``quality.state: "partial"``).
  - Interruption rollback leaves zero partial mutations, identical replay
    produces zero duplicates, malformed rows route to
    ``user_data.quarantined_rows``, and any failed negative control, unknown
    disposition, or digest mismatch blocks the receipt.
  - Passive-first discovery remains enforced (``passive_discovery_only: true``,
    ``compute_participation_opt_in: false``, ``operational_approval_granted: false``,
    ``implicit_deploy_allowed: false``).

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/subprocess I/O, synthetic data only. Reports explicit unexercised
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
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP10-T01-ST02"
ISSUE_NUMBER = 1504
PARENT_WORK_ITEM_ID = "UAD-E20-WP10-T01"
PARENT_ISSUE_NUMBER = 1477
SIBLING_WORK_ITEM_ID = "UAD-E20-WP10-T01-ST01"
SIBLING_ISSUE_NUMBER = 1503
WP_ID = "UAD-E20-WP10"
WP_ISSUE_NUMBER = 1460

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp10" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "migration.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP10-T01-ST02.md"
HARNESS_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp10_and_verify_migration_and_reconciliation_runbook.py"
)
PARENT_T01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp10_and_verify_migration_and_reconciliation_runbook.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp10_st01_migration_and_reconciliation_runbook.py"
)
VERIFY_POSTGRES_PATH = ROOT / "database" / "verify_postgres.py"
MIGRATE_RELEASES_PATH = ROOT / "database" / "migrate" / "releases" / "migrate.py"
SYNTHETIC_RELEASES_DIR = ROOT / "database" / "migrate" / "releases" / "synthetic"
FORWARD_SQL_PATH = ROOT / "database" / "migrations" / "0001_three_schemas_and_rls.sql"
ROLLBACK_SQL_PATH = ROOT / "database" / "migrations" / "0001_rollback.sql"
BOOTSTRAP_SQL_PATH = ROOT / "database" / "migrate" / "releases" / "bootstrap.sql"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

MOD_KEY_HARNESS = "uad_e20_wp10_st02_harness"
MOD_KEY_VERIFY_POSTGRES = "uad_e20_wp10_st02_verify_postgres"
MOD_KEY_MIGRATE_RELEASES = "uad_e20_wp10_st02_migrate_releases"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp10_st02_sibling_st01"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-forward-migration-and-backfill",
    "pos-interruption-rollback-recovery",
    "pos-idempotent-replay-no-duplication",
    "pos-malformed-row-quarantine",
)

REQUIRED_NEGATIVE_CONTROLS: tuple[str, ...] = (
    "neg-cross-schema-unit-leakage",
    "neg-lineage-or-timestamp-mutation",
    "neg-unknown-disposition-rejected",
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

TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
DEVICE_A = "15941709-aeca-49bd-bad5-7bda6f21a620"
DEVICE_B = "00000000-0000-4000-8000-000000000d03"
CREATED_AT = "2026-01-01T00:00:00Z"

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-CONTAINER-EXECUTION",
        "area": "live_postgresql_16_migration_execution",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Live PostgreSQL 16+ container execution of 0001_three_schemas_and_rls.sql, "
            "rollback, and RLS role checks requires UAD_TEST_PG_CONTAINER or "
            "UAD_TEST_PG_DSN and blocks operational approval when unset."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp10/receipt.json",
        "contract_keyword": "live-postgres-container-execution",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PROD-CLUSTER-MIGRATION",
        "area": "production_database_and_real_telemetry",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Live production cluster migrations and real user or device telemetry "
            "remain explicitly unsupported in synthetic offline ST02 verification."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp10/receipt.json",
        "contract_keyword": "live-prod-cluster-migration",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_participation_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "BOINC or Folding@home compute participation is never enabled by passive "
            "discovery migration or backfill procedures and requires a separate opt-in."
        ),
        "evidence_ref": "docs/release/migration.md",
        "contract_keyword": "BOINC or Folding@home",
    },
    {
        "capability_id": "UNEXERCISED-MULTI-REGION-HA-FAILOVER",
        "area": "multi_region_ha_failover_and_cutover",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Multi-region HA failover and live traffic cutover remain deferred to M6 "
            "and are out of scope for synthetic migration rehearsal."
        ),
        "evidence_ref": "docs/release/migration.md",
        "contract_keyword": "Multi-region HA failover",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-BACKFILL-LOCK-CONTENTION-METRICS",
        "area": "production_postgresql_lock_wait_and_throughput",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Live PostgreSQL lock-wait latency and production backfill throughput "
            "distributions remain explicitly unknown under offline disposable targets."
        ),
        "evidence_ref": "docs/release/migration.md",
        "contract_keyword": "disposable/synthetic fixtures only",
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


HARNESS = _load_unique_module(MOD_KEY_HARNESS, HARNESS_PATH)
VERIFY_POSTGRES = _load_unique_module(MOD_KEY_VERIFY_POSTGRES, VERIFY_POSTGRES_PATH)
MIGRATE_RELEASES = _load_unique_module(MOD_KEY_MIGRATE_RELEASES, MIGRATE_RELEASES_PATH)
SIBLING_ST01 = _load_unique_module(MOD_KEY_SIBLING_ST01, SIBLING_ST01_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = RUNBOOK_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE: list[dict[str, Any]] = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _synthetic_tree_sha256(tree_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in tree_dir.rglob("*") if p.is_file()):
        rel = path.relative_to(tree_dir).as_posix()
        digest.update(rel.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return "sha256:" + digest.hexdigest()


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


def _malformed_row(record_suffix: str = "001") -> dict[str, Any]:
    return {
        "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
        "source_record_id": f"synthetic-st02-malformed-row-{record_suffix}",
        "device_id": "not-a-valid-uuid",
        "observation_id": "00000000-0000-4000-8000-000000009999",
        "observed_at": "invalid-timestamp",
        "ingested_at": "",
        "schema_version": "1.0.0",
        "collector_version": "fixture-1",
        "raw_value": {"label": "Example Malformed CPU"},
        "normalized_value": {"kind": "cpu"},
    }


def _evaluate_receipt_offline(receipt: Any, stage: str = "rehearsal") -> dict[str, Any]:
    """Run parent T01 receipt evaluator with socket and subprocess blocked."""
    with (
        unittest.mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("offline contract test: no network"),
        ),
        unittest.mock.patch(
            "subprocess.run",
            side_effect=AssertionError("offline contract test: no subprocess"),
        ),
    ):
        return HARNESS.evaluate_migration_receipt(receipt, stage=stage)


def _seed_disposable_target(target: Any) -> None:
    target.bootstrap_and_apply_0001()
    target.seed_tenant_and_device(TENANT_A, DEVICE_A, CREATED_AT)
    target.seed_tenant_and_device(TENANT_B, DEVICE_B, CREATED_AT)
    target.insert_device_label(DEVICE_A, TENANT_A, "Example CPU A")
    target.insert_device_label(DEVICE_B, TENANT_B, "Example GPU C")
    target.insert_hardware_product(
        "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f400001",
        "ExampleVendor",
        "Example CPU A",
        {"architecture": "x86_64", "logical_processors": 8},
    )
    target.insert_software_release(
        "8c2d0b5e-4e3f-4a71-8c1d-2e3f4a500001",
        "ExamplePublisher",
        "ExampleAgent",
        "1.0.0",
        {"spdx_license": "MIT"},
    )


def _execute_named_control(check_id: str) -> dict[str, Any]:
    """Execute one named synthetic control from receipt.json offline and return facts."""
    with (
        unittest.mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("offline contract test: no network"),
        ),
        unittest.mock.patch(
            "subprocess.run",
            side_effect=AssertionError("offline contract test: no subprocess"),
        ),
    ):
        if check_id == "pos-forward-migration-and-backfill":
            target = HARNESS.DisposableMigrationTarget("uad_st02_pos_forward_synthetic")
            try:
                _seed_disposable_target(target)
                updated = target.rehearse_expand_backfill_display_name(inject_failure=False)
                batch = target.backfill_observations(
                    TENANT_A, [*DUAL_SOURCE, _malformed_row()], quarantine_invalid=True
                )
                replay = target.backfill_observations(TENANT_A, DUAL_SOURCE)
                after_counts = target.counts_by_schema()
                mutations = target.mutations_by_schema()
                reconciled = all(
                    after_counts[schema] == expected["after_counts"]
                    and mutations[schema] == expected["mutations"]
                    for schema, expected in RECEIPT["reconciliation_by_schema"].items()
                )
                ok = (
                    updated == 2
                    and batch == HARNESS.BackfillBatchSummary(inserted=4, deduplicated_skips=0, quarantined=1)
                    and replay == HARNESS.BackfillBatchSummary(inserted=0, deduplicated_skips=2, quarantined=0)
                    and reconciled
                )
                return {
                    "disposition": "observed_pass" if ok else "failed",
                    "mutation_committed": True,
                    "operational_approval_granted": False,
                    "after_counts": after_counts,
                    "mutations": mutations,
                }
            finally:
                target.close()

        if check_id == "pos-interruption-rollback-recovery":
            target = HARNESS.DisposableMigrationTarget("uad_st02_pos_interruption_synthetic")
            try:
                _seed_disposable_target(target)
                expand_rolled_back = False
                try:
                    target.rehearse_expand_backfill_display_name(inject_failure=True)
                except HARNESS.MigrationRehearsalError as exc:
                    expand_rolled_back = exc.code == "INTERRUPTED_MIGRATION_STEP"
                null_display = target.conn.execute(
                    "SELECT count(*) FROM user_data__device_labels WHERE display_name IS NULL"
                ).fetchone()[0]
                retry_updated = target.rehearse_expand_backfill_display_name(inject_failure=False)

                batch_rolled_back = False
                try:
                    target.backfill_observations(TENANT_A, DUAL_SOURCE, inject_failure_after=1)
                except HARNESS.MigrationRehearsalError as exc:
                    batch_rolled_back = exc.code == "INTERRUPTED_BACKFILL_BATCH"
                mid_counts = target.counts_by_schema()["user_data"]
                retry_batch = target.backfill_observations(TENANT_A, DUAL_SOURCE)
                ok = (
                    expand_rolled_back
                    and null_display == 2
                    and retry_updated == 2
                    and batch_rolled_back
                    and mid_counts["raw_envelopes"] == 0
                    and mid_counts["observations"] == 0
                    and retry_batch.inserted == 4
                )
                return {
                    "disposition": "observed_pass" if ok else "failed",
                    "mutation_committed": True,
                    "operational_approval_granted": False,
                }
            finally:
                target.close()

        if check_id == "pos-idempotent-replay-no-duplication":
            target = HARNESS.DisposableMigrationTarget("uad_st02_pos_replay_synthetic")
            try:
                _seed_disposable_target(target)
                first = target.backfill_observations(TENANT_A, DUAL_SOURCE)
                replay_1 = target.backfill_observations(TENANT_A, DUAL_SOURCE)
                replay_2 = target.backfill_observations(TENANT_A, DUAL_SOURCE)
                counts = target.counts_by_schema()["user_data"]
                ok = (
                    first.inserted == 4
                    and replay_1 == HARNESS.BackfillBatchSummary(inserted=0, deduplicated_skips=2, quarantined=0)
                    and replay_2 == HARNESS.BackfillBatchSummary(inserted=0, deduplicated_skips=2, quarantined=0)
                    and counts["raw_envelopes"] == 2
                    and counts["observations"] == 2
                )
                return {
                    "disposition": "observed_pass" if ok else "failed",
                    "mutation_committed": False,
                    "operational_approval_granted": False,
                }
            finally:
                target.close()

        if check_id == "pos-malformed-row-quarantine":
            target = HARNESS.DisposableMigrationTarget("uad_st02_pos_quarantine_synthetic")
            try:
                _seed_disposable_target(target)
                summary = target.backfill_observations(
                    TENANT_A, [*DUAL_SOURCE, _malformed_row()], quarantine_invalid=True
                )
                counts = target.counts_by_schema()
                q_row = target.conn.execute(
                    "SELECT quarantine_reason, payload_sha256 FROM user_data__quarantined_rows"
                ).fetchone()
                ok = (
                    summary == HARNESS.BackfillBatchSummary(inserted=4, deduplicated_skips=0, quarantined=1)
                    and counts["user_data"]["observations"] == 2
                    and counts["user_data"]["quarantined_rows"] == 1
                    and q_row is not None
                    and "invalid_device_id" in q_row["quarantine_reason"]
                    and HARNESS.SHA256_HEX_RE.fullmatch(q_row["payload_sha256"]) is not None
                )
                return {
                    "disposition": "observed_pass" if ok else "failed",
                    "mutation_committed": True,
                    "operational_approval_granted": False,
                }
            finally:
                target.close()

        if check_id == "neg-cross-schema-unit-leakage":
            target = HARNESS.DisposableMigrationTarget("uad_st02_neg_cross_schema_synthetic")
            try:
                target.bootstrap_and_apply_0001()
                blocked_hw = False
                blocked_sw = False
                try:
                    target.insert_hardware_product(
                        "7b1c9a4f-3d2e-4f60-9b0c-1d2e3f400099",
                        "ExampleVendor",
                        "Example CPU B",
                        {"nested": {"serial_number": "SYNTHETIC-UNIT-001"}},
                    )
                except HARNESS.MigrationRehearsalError as exc:
                    blocked_hw = exc.code == "CROSS_SCHEMA_UNIT_DATA_REJECTED"
                try:
                    target.insert_software_release(
                        "8c2d0b5e-4e3f-4a71-8c1d-2e3f4a500099",
                        "ExamplePublisher",
                        "ExampleAgent",
                        "1.0.0",
                        {"device_id": DEVICE_A},
                    )
                except HARNESS.MigrationRehearsalError as exc:
                    blocked_sw = exc.code == "CROSS_SCHEMA_UNIT_DATA_REJECTED"
                counts = target.counts_by_schema()
                blocked = (
                    blocked_hw
                    and blocked_sw
                    and counts["hardware_catalog"]["hardware_products"] == 0
                    and counts["software_catalog"]["software_releases"] == 0
                )
                return {
                    "disposition": "expected_fail_blocked" if blocked else "observed_pass",
                    "mutation_committed": not blocked,
                    "failure_reason": "CROSS_SCHEMA_UNIT_DATA_REJECTED",
                }
            finally:
                target.close()

        if check_id == "neg-lineage-or-timestamp-mutation":
            target = HARNESS.DisposableMigrationTarget("uad_st02_neg_lineage_synthetic")
            try:
                _seed_disposable_target(target)
                target.backfill_observations(TENANT_A, DUAL_SOURCE[:1])
                mutated = {**DUAL_SOURCE[0], "observed_at": "2026-02-02T00:00:00Z"}
                blocked_code = ""
                try:
                    target.backfill_observations(TENANT_A, [mutated])
                except HARNESS.MigrationRehearsalError as exc:
                    blocked_code = exc.code
                counts = target.counts_by_schema()["user_data"]
                blocked = blocked_code == "LINEAGE_MUTATION_REJECTED" and counts["observations"] == 1
                return {
                    "disposition": "expected_fail_blocked" if blocked else "observed_pass",
                    "mutation_committed": not blocked,
                    "failure_reason": "LINEAGE_MUTATION_REJECTED",
                }
            finally:
                target.close()

        if check_id == "neg-unknown-disposition-rejected":
            tampered = copy.deepcopy(RECEIPT)
            tampered["checks"].append(
                {
                    "id": "synthetic-unknown-disposition-probe",
                    "kind": "positive",
                    "expected_disposition": "observed_pass",
                    "actual_disposition": "unknown",
                    "mutation_committed": False,
                }
            )
            res_unknown = HARNESS.evaluate_migration_receipt(tampered, stage="rehearsal")

            approval_probe = copy.deepcopy(RECEIPT)
            approval_probe["operational_approval_granted"] = True
            res_approval = HARNESS.evaluate_migration_receipt(approval_probe, stage="rehearsal")

            blocked = (
                res_unknown["decision"] == "block"
                and "unknown_disposition:synthetic-unknown-disposition-probe:unknown"
                in res_unknown["violations"]
                and res_approval["decision"] == "block"
                and "synthetic_rehearsal_cannot_grant_operational_approval"
                in res_approval["violations"]
            )
            return {
                "disposition": "expected_fail_blocked" if blocked else "observed_pass",
                "mutation_committed": False,
                "failure_reason": "UNKNOWN_DISPOSITION_REJECTED",
            }

        if check_id == "live-postgres-container-execution":
            with unittest.mock.patch.dict("os.environ", {}, clear=True):
                assert VERIFY_POSTGRES.admin_from_env() is None
                assert MIGRATE_RELEASES.Psql.from_env() is None
            return {
                "disposition": "not_run",
                "mutation_committed": False,
            }

        if check_id == "live-prod-cluster-migration":
            unsafe_rejected = False
            try:
                HARNESS.DisposableMigrationTarget("prod_primary_database")
            except HARNESS.MigrationRehearsalError as exc:
                unsafe_rejected = exc.code == "UNSAFE_TARGET"
            assert unsafe_rejected
            return {
                "disposition": "not_supported",
                "mutation_committed": False,
            }

    raise AssertionError(f"Unhandled check_id: {check_id}")


# --- 1. Suite isolation, stdlib-only hygiene & pinned artifacts ----------------


def test_suite_is_stdlib_only_offline_and_free_of_secrets() -> None:
    self_path = Path(__file__).resolve()
    imports = _top_level_imports(self_path)
    assert imports <= ALLOWED_TEST_IMPORTS, sorted(imports - ALLOWED_TEST_IMPORTS)
    assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(imports & FORBIDDEN_RUNTIME_IMPORTS)

    for unique_key in (
        MOD_KEY_HARNESS,
        MOD_KEY_VERIFY_POSTGRES,
        MOD_KEY_MIGRATE_RELEASES,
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


def test_st02_deliverable_metadata_pinned_digests_and_artifact_hashes() -> None:
    for path in (
        RECEIPT_PATH,
        RUNBOOK_PATH,
        THREE_COLLECTIONS_PATH,
        ST02_PROMPT_PATH,
        HARNESS_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        VERIFY_POSTGRES_PATH,
        MIGRATE_RELEASES_PATH,
        FORWARD_SQL_PATH,
        ROLLBACK_SQL_PATH,
        BOOTSTRAP_SQL_PATH,
        OBSERVATION_SCHEMA_PATH,
        DUAL_SOURCE_PATH,
    ):
        assert path.is_file(), path

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "#1504" in prompt_text or "issues/1504" in prompt_text
    assert "tests/fixtures/release/e20-wp10/receipt.json" in prompt_text
    assert "RELEASE_MANAGER" in prompt_text
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "disposable-synthetic-target (1A)"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["compute_participation_opt_in"] is False
    assert RECEIPT["overall_decision"] == "synthetic_rehearsal_recorded_no_operational_approval"

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == expected_sha, rel_path

    expected_artifact_hashes = {
        "0001_three_schemas_and_rls_sql": _sha256_prefixed(FORWARD_SQL_PATH),
        "0001_rollback_sql": _sha256_prefixed(ROLLBACK_SQL_PATH),
        "bootstrap_sql": _sha256_prefixed(BOOTSTRAP_SQL_PATH),
        "synthetic_release_tree": _synthetic_tree_sha256(SYNTHETIC_RELEASES_DIR),
    }
    assert RECEIPT["artifact_hashes"] == expected_artifact_hashes

    assert HARNESS.compare_runbook_and_receipt(RUNBOOK, RECEIPT) == []
    assert SIBLING_ST01.compare_runbook_with_receipt_independently(RUNBOOK, RECEIPT, root=ROOT) == []


# --- 2. Execute every named synthetic control in receipt.json ----------------


@pytest.mark.parametrize(
    "recorded",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_named_synthetic_control_execution_matches_receipt(recorded: dict[str, Any]) -> None:
    cid = recorded["id"]
    assert recorded["expected_disposition"] in VALID_DISPOSITIONS
    assert recorded["actual_disposition"] in VALID_DISPOSITIONS
    assert recorded["expected_disposition"] == recorded["actual_disposition"]

    observed = _execute_named_control(cid)
    assert observed["disposition"] == recorded["expected_disposition"], cid
    assert observed["disposition"] == recorded["actual_disposition"], cid
    assert observed["mutation_committed"] is recorded["mutation_committed"], cid

    if recorded["kind"] == "positive":
        assert recorded["operational_approval_granted"] is False
        assert observed["operational_approval_granted"] is False
    elif recorded["kind"] == "negative_control":
        assert observed["mutation_committed"] is False
        assert observed["failure_reason"] == recorded["failure_reason"], cid
    elif recorded["kind"] == "out_of_scope":
        assert any(recorded["non_covered_ref"] in entry for entry in RECEIPT["non_covered_cases"])


def test_all_required_positive_negative_and_deferred_controls_are_present() -> None:
    check_ids = {c["id"] for c in RECEIPT["checks"]}
    assert set(REQUIRED_POSITIVE_IDS) <= check_ids
    assert set(REQUIRED_NEGATIVE_CONTROLS) <= check_ids
    assert {"live-postgres-container-execution", "live-prod-cluster-migration"} <= check_ids


# --- 3. Acceptance criterion: failed negative control & explicit gating ------


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_CONTROLS)
def test_every_failed_or_mutated_negative_control_blocks_receipt(neg_id: str) -> None:
    idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == neg_id)

    # 1) Negative control unexpectedly passing blocks the receipt.
    passed_neg = copy.deepcopy(RECEIPT)
    passed_neg["checks"][idx]["actual_disposition"] = "observed_pass"
    res_pass = _evaluate_receipt_offline(passed_neg, stage="rehearsal")
    assert res_pass["decision"] == "block"
    assert res_pass["operational_approval_granted"] is False
    assert f"negative_control_not_blocked:{neg_id}" in res_pass["violations"]

    # 2) Negative control committing a mutation blocks the receipt.
    mutated_neg = copy.deepcopy(RECEIPT)
    mutated_neg["checks"][idx]["mutation_committed"] = True
    res_mut = _evaluate_receipt_offline(mutated_neg, stage="rehearsal")
    assert res_mut["decision"] == "block"
    assert res_mut["operational_approval_granted"] is False
    assert f"negative_control_not_blocked:{neg_id}" in res_mut["violations"]


@pytest.mark.parametrize("bad_disp", ["unknown", "not_verified", "skipped", "pass"])
def test_explicit_unknown_or_unrecognized_dispositions_block_receipt(bad_disp: str) -> None:
    bad_actual = copy.deepcopy(RECEIPT)
    bad_actual["checks"].append(
        {
            "id": "st02-explicit-unknown-disposition-check",
            "kind": "positive",
            "expected_disposition": "observed_pass",
            "actual_disposition": bad_disp,
            "mutation_committed": False,
        }
    )
    res_actual = _evaluate_receipt_offline(bad_actual, stage="rehearsal")
    assert res_actual["decision"] == "block"
    assert res_actual["operational_approval_granted"] is False
    assert (
        f"unknown_disposition:st02-explicit-unknown-disposition-check:{bad_disp}"
        in res_actual["violations"]
    )

    bad_expected = copy.deepcopy(RECEIPT)
    bad_expected["checks"][0]["expected_disposition"] = bad_disp
    res_expected = _evaluate_receipt_offline(bad_expected, stage="rehearsal")
    assert res_expected["decision"] == "block"
    assert (
        f"unknown_expected_disposition:pos-forward-migration-and-backfill:{bad_disp}"
        in res_expected["violations"]
    )


def test_operational_approval_and_not_run_fail_closed() -> None:
    rehearsal = _evaluate_receipt_offline(copy.deepcopy(RECEIPT), stage="rehearsal")
    assert rehearsal["decision"] == "recorded"
    assert rehearsal["violations"] == []
    assert rehearsal["operational_approval_granted"] is False

    operational = _evaluate_receipt_offline(copy.deepcopy(RECEIPT), stage="operational")
    assert operational["decision"] == "block"
    assert operational["operational_approval_granted"] is False
    assert (
        "not_run_blocks_operational:live-postgres-container-execution"
        in operational["violations"]
    )
    assert "operational_approval_not_granted" in operational["violations"]


# --- 4. Package-specific invariants & static SQL / release verification ------


def test_three_collections_lineage_unverified_fields_and_passive_invariants() -> None:
    iso = RECEIPT["schema_isolation"]
    assert tuple(RECEIPT["schemas"]) == ("user_data", "hardware_catalog", "software_catalog")
    assert iso["cross_schema_mixing_detected"] is False
    assert iso["unit_data_schema"] == "user_data"
    assert set(iso["forbidden_catalog_keys"]) == {
        "serial_number",
        "device_id",
        "tenant_id",
        "raw_payload",
    }
    assert iso["unverified_fields_explicit"] is True

    user_rec = RECEIPT["reconciliation_by_schema"]["user_data"]
    assert user_rec["unverified_catalog_links_explicit"] == {
        "catalog_id": None,
        "match_confidence": None,
        "quality_state": "partial",
    }
    for schema, rec in RECEIPT["reconciliation_by_schema"].items():
        assert rec["delta_reconciled"] is True, schema
        before_total = sum(rec["before_counts"].values())
        after_total = sum(rec["after_counts"].values())
        mut = rec["mutations"]
        assert before_total + mut["inserted"] - mut["deleted"] + mut["quarantined"] == after_total
        if schema in ("hardware_catalog", "software_catalog"):
            assert rec["unit_records_present"] == 0

    # Observation schema & dual-source fixture preserve lineage and explicit null links.
    required_fields = set(OBS_SCHEMA["required"])
    assert set(user_rec["preserved_identities_and_lineage"]) - {"envelope_id", "payload_sha256"} <= required_fields
    assert OBS_SCHEMA["if"] == {"properties": {"catalog_id": {"type": "null"}}}
    assert OBS_SCHEMA["then"] == {"properties": {"match_confidence": {"type": "null"}}}
    for rec in DUAL_SOURCE:
        assert rec["catalog_id"] is None
        assert rec["match_confidence"] is None
        assert rec["quality"]["state"] == "partial"

    # Passive-first boundary: synthetic rehearsal never enables compute participation.
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["compute_participation_opt_in"] is False


def test_static_postgres_sql_and_synthetic_release_dry_run_invariants() -> None:
    forward_sql = FORWARD_SQL_PATH.read_text(encoding="utf-8")
    rollback_sql = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
    assert VERIFY_POSTGRES.check_sql(forward_sql, rollback_sql) == []

    releases, readers = MIGRATE_RELEASES.load(SYNTHETIC_RELEASES_DIR)
    assert [r.id for r in releases] == ["0001", "0002", "0003"]
    assert [r.phase for r in releases] == ["expand", "expand", "contract"]
    steps = MIGRATE_RELEASES.plan_upgrade(releases, [], {1}, target="0002")
    dry_run_sql = MIGRATE_RELEASES.render_dry_run(steps, readers, releases)
    assert dry_run_sql.startswith("BEGIN;\n")
    assert dry_run_sql.endswith("ROLLBACK;\n")
    assert "COMMIT" not in dry_run_sql


@pytest.mark.parametrize(
    ("bad_patch", "expected_reason"),
    [
        ({"device_id": "invalid-uuid"}, "invalid_device_id"),
        ({"observed_at": "2026-01-01"}, "invalid_observed_at"),
        ({"ingested_at": ""}, "invalid_ingested_at"),
        ({"source_record_id": ""}, "invalid_source_record_id"),
        ({"schema_version": "2.0.0"}, "unsupported_schema_version"),
        ({"match_confidence": 0.95, "catalog_id": None}, "match_confidence_without_catalog_id"),
    ],
)
def test_malformed_observation_variants_quarantine_and_fail_strict_mode(
    bad_patch: dict[str, Any], expected_reason: str
) -> None:
    bad = {**DUAL_SOURCE[0], **bad_patch}
    target = HARNESS.DisposableMigrationTarget("uad_st02_malformed_variant_synthetic")
    try:
        _seed_disposable_target(target)
        summary = target.backfill_observations(TENANT_A, [bad], quarantine_invalid=True)
        assert summary == HARNESS.BackfillBatchSummary(inserted=0, deduplicated_skips=0, quarantined=1)
        q_row = target.conn.execute(
            "SELECT quarantine_reason FROM user_data__quarantined_rows"
        ).fetchone()
        assert q_row is not None and expected_reason in q_row["quarantine_reason"]

        with pytest.raises(HARNESS.MigrationRehearsalError, match="MALFORMED_BACKFILL_ROW"):
            target.backfill_observations(TENANT_A, [bad], quarantine_invalid=False)
    finally:
        target.close()


# --- 5. Scoped verification report & unexercised-capability reporting --------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Execute all named ST02 controls offline without mutating any pinned files."""
    pinned_paths = {
        "receipt": RECEIPT_PATH,
        "runbook": RUNBOOK_PATH,
        "three_collections": THREE_COLLECTIONS_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
        "harness": HARNESS_PATH,
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "verify_postgres": VERIFY_POSTGRES_PATH,
        "migrate_releases": MIGRATE_RELEASES_PATH,
        "forward_sql": FORWARD_SQL_PATH,
        "rollback_sql": ROLLBACK_SQL_PATH,
        "bootstrap_sql": BOOTSTRAP_SQL_PATH,
        "observation_schema": OBSERVATION_SCHEMA_PATH,
        "dual_source": DUAL_SOURCE_PATH,
    }
    pre_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    eval_result = _evaluate_receipt_offline(copy.deepcopy(RECEIPT), stage="rehearsal")
    control_results: list[dict[str, Any]] = []
    for recorded in RECEIPT["checks"]:
        observed = _execute_named_control(recorded["id"])
        matched = (
            observed["disposition"] == recorded["expected_disposition"]
            and observed["disposition"] == recorded["actual_disposition"]
            and observed["mutation_committed"] is recorded["mutation_committed"]
        )
        control_results.append(
            {
                "id": recorded["id"],
                "kind": recorded["kind"],
                "disposition": observed["disposition"],
                "matched": matched,
                "mutation_committed": observed["mutation_committed"],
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
        "passive_discovery_only": True,
        "compute_participation_opt_in": RECEIPT["compute_participation_opt_in"],
        "operational_approval_granted": eval_result["operational_approval_granted"],
        "implicit_deploy_allowed": RECEIPT["implicit_deploy_allowed"],
        "receipt_decision": eval_result["decision"],
        "overall_decision": RECEIPT["overall_decision"],
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_controls_matched": (
            eval_result["violations"] == []
            and all(item["matched"] for item in control_results)
        ),
        "exercised": {
            "total_checks": len(control_results),
            "positive_checks": sum(1 for c in control_results if c["kind"] == "positive"),
            "negative_controls": sum(
                1 for c in control_results if c["kind"] == "negative_control"
            ),
            "deferred_live_checks": sum(
                1 for c in control_results if c["kind"] == "deferred_live"
            ),
            "out_of_scope_checks": sum(
                1 for c in control_results if c["kind"] == "out_of_scope"
            ),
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
    assert report["compute_participation_opt_in"] is False
    assert report["operational_approval_granted"] is False
    assert report["implicit_deploy_allowed"] is False
    assert report["receipt_decision"] == "recorded"
    assert report["overall_decision"] == "synthetic_rehearsal_recorded_no_operational_approval"
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_controls_matched"] is True
    assert report["exercised"] == {
        "total_checks": 9,
        "positive_checks": 4,
        "negative_controls": 3,
        "deferred_live_checks": 1,
        "out_of_scope_checks": 1,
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
