"""Offline stdlib-only ST01 contract tests for UAD-E19-WP03-T01-ST01 (#1433).

Verifies example SQL joins in ``docs/data-model/lineage.md`` against synthetic
rows for two tenants using overlapping source names and overlapping
``source_record_id`` values, anchored to
``tests/fixtures/architecture/e19-wp03-st01/verify_example_joins_synthetic_r.json``
and the parent T01 suite
(``tests/contracts/test_e19_wp03_publish_synthetic_table_key_mapp.py``):

  - Queries preserve tenant isolation and bind distinct observations across
    overlapping source names to exactly one ``device_id`` UUID per tenant.
  - Observed row counts, ``observed_at`` / ``ingested_at`` clock pairs, and
    explicit ``NULL`` unknowns match fixture expectations.
  - Bounded-cardinality labels (closed enum sets; zero unit/tenant/serial keys)
    and single-line scrubbed messages (<=256 chars, no newlines/UUIDs/markers).
  - Restricted lineage isolation via opaque ``auditref://user_data/...``
    tokens with ``collection_boundary == "user_data_ref_only"``.
  - 4A retention tombstone and legal-hold precedence on a single platform
    backup schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` (pinned to ``database/architecture/storage/access_matrix.json``)
    and single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (NC-01..NC-20).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

DOC_PATH = ROOT / "docs" / "data-model" / "lineage.md"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "data-model" / "e19-wp03-t01" / "synthetic-table-key-lineage.json"
)
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e19_wp03_publish_synthetic_table_key_mapp.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp03-st01"
    / "verify_example_joins_synthetic_r.json"
)
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")


def _load_parent_t01() -> Any:
    """Load parent T01 contract module with a unique sys.modules key before exec_module."""
    mod_name = "uad_e19_wp03_st01_parent_t01"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_t01()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))


class JoinVerificationError(ValueError):
    """Fail-closed validation error carrying a machine-checkable error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _reconcile_4a_record(record: dict[str, Any]) -> str:
    """Apply ADR 0003 4A restore-time precedence: legal_hold > tombstone > expired_ttl > kept."""
    if record.get("active_legal_hold") is True:
        return "held"
    if record.get("tombstoned") is True:
        return "removed"
    if record.get("expired_ttl") is True:
        return "removed"
    return "kept"


def _seed_overlay(conn: sqlite3.Connection, overlay: dict[str, Any]) -> None:
    """Insert dual-tenant overlap overlay rows into an already-seeded disposable schema."""
    for ident in overlay["device_identifiers"]:
        conn.execute(
            "INSERT INTO user_data_device_identifiers "
            "(tenant_id, device_id, namespace, identifier, source_id, first_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                ident["tenant_id"],
                ident["device_id"],
                ident["namespace"],
                ident["identifier"],
                ident["source_id"],
                ident["first_seen_at"],
            ),
        )
    for env in overlay["raw_envelopes"]:
        raw_bytes = PARENT.canonical(env["raw_value"])
        computed_sha = PARENT.sha256(raw_bytes)
        if computed_sha != f"sha256:{env['payload_sha256']}":
            raise JoinVerificationError("overlay_digest_mismatch", env["envelope_id"])
        conn.execute(
            "INSERT INTO user_data_raw_envelopes "
            "(envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at, "
            "ingested_at, collector_version, schema_version, raw_value, payload_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                env["envelope_id"],
                env["tenant_id"],
                env["device_id"],
                env["source_id"],
                env["source_record_id"],
                env["observed_at"],
                env["ingested_at"],
                env["collector_version"],
                env["schema_version"],
                raw_bytes.decode("utf-8"),
                env["payload_sha256"],
            ),
        )
    for obs in overlay["observations"]:
        conn.execute(
            "INSERT INTO user_data_observations "
            "(observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id, "
            "observed_at, ingested_at, collector_version, schema_version, normalized_value, "
            "catalog_id, match_confidence, quality_state, quality_reasons) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                obs["observation_id"],
                obs["tenant_id"],
                obs["device_id"],
                obs["envelope_id"],
                obs["source_id"],
                obs["source_record_id"],
                obs["observed_at"],
                obs["ingested_at"],
                obs["collector_version"],
                obs["schema_version"],
                json.dumps(obs["normalized_value"], sort_keys=True),
                obs["catalog_id"],
                obs["match_confidence"],
                obs["quality_state"],
                json.dumps(obs["quality_reasons"]),
            ),
        )
    for inst in overlay["software_installations"]:
        conn.execute(
            "INSERT INTO user_data_software_installations "
            "(tenant_id, installation_id, device_id, envelope_id, source_id, source_record_id, "
            "observed_at, ingested_at, collector_version, schema_version, normalized_value, "
            "software_catalog_id, match_confidence) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                inst["tenant_id"],
                inst["installation_id"],
                inst["device_id"],
                inst["envelope_id"],
                inst["source_id"],
                inst["source_record_id"],
                inst["observed_at"],
                inst["ingested_at"],
                inst["collector_version"],
                inst["schema_version"],
                json.dumps(inst["normalized_value"], sort_keys=True),
                inst["software_catalog_id"],
                inst["match_confidence"],
            ),
        )
    conn.commit()


def _verify_tenant_join_results(
    conn: sqlite3.Connection,
    lineage_sql: str,
    install_sql: str,
    tenant_key: str,
    spec: dict[str, Any],
) -> None:
    """Run example join SQL for one tenant and verify row counts, clocks, UUIDs, and unknown nulls."""
    tenant_id = spec["tenant_id"]
    expected_device_id = spec["expected_device_id"]

    lineage_rows = conn.execute(lineage_sql, {"tenant_id": tenant_id}).fetchall()
    install_rows = conn.execute(install_sql, {"tenant_id": tenant_id}).fetchall()

    if len(lineage_rows) != spec["lineage_query_row_count"]:
        raise JoinVerificationError(
            "query_row_count_mismatch",
            f"{tenant_key} lineage rows {len(lineage_rows)} != {spec['lineage_query_row_count']}",
        )
    if len(install_rows) != spec["installations_query_row_count"]:
        raise JoinVerificationError(
            "query_row_count_mismatch",
            f"{tenant_key} install rows {len(install_rows)} != {spec['installations_query_row_count']}",
        )

    distinct_devices = {row["device_id"] for row in lineage_rows}
    if len(distinct_devices) != spec["expected_distinct_device_count"]:
        raise JoinVerificationError(
            "tenant_boundary_or_device_uuid_violation",
            f"{tenant_key} distinct devices {len(distinct_devices)} != {spec['expected_distinct_device_count']}",
        )
    for row in lineage_rows:
        if row["tenant_id"] != tenant_id or row["device_id"] != expected_device_id:
            raise JoinVerificationError(
                "tenant_boundary_or_device_uuid_violation",
                f"{tenant_key} leaked tenant/device {row['tenant_id']}/{row['device_id']}",
            )

    for actual, expected in zip(lineage_rows, spec["lineage_rows"]):
        if (actual["observed_at"], actual["ingested_at"]) != (
            expected["observed_at"],
            expected["ingested_at"],
        ):
            raise JoinVerificationError(
                "clock_field_mismatch",
                f"{tenant_key} {actual['source_record_id']} clocks "
                f"({actual['observed_at']}, {actual['ingested_at']}) != "
                f"({expected['observed_at']}, {expected['ingested_at']})",
            )
        if actual["quality_state"] == "unknown" and (
            actual["catalog_id"] is not None
            or actual["match_confidence"] is not None
            or actual["hw_manufacturer"] is not None
            or actual["sw_product_name"] is not None
        ):
            raise JoinVerificationError(
                "unknown_match_leak_or_invention",
                f"{tenant_key} unknown row {actual['source_record_id']} resolved catalog fields",
            )
        for field in (
            "source_record_id",
            "source_id",
            "catalog_id",
            "match_confidence",
            "quality_state",
            "hw_manufacturer",
            "hw_model_name",
            "sw_product_name",
            "sw_version",
        ):
            if actual[field] != expected[field]:
                raise JoinVerificationError(
                    "unknown_match_leak_or_invention"
                    if field in ("catalog_id", "match_confidence", "quality_state")
                    else "query_projection_mismatch",
                    f"{tenant_key} {actual['source_record_id']} field {field}: "
                    f"{actual[field]!r} != {expected[field]!r}",
                )

    for actual, expected in zip(install_rows, spec["installation_rows"]):
        if actual["tenant_id"] != tenant_id or actual["device_id"] != expected_device_id:
            raise JoinVerificationError(
                "tenant_boundary_or_device_uuid_violation",
                f"{tenant_key} install leaked tenant/device",
            )
        if (actual["observed_at"], actual["ingested_at"]) != (
            expected["observed_at"],
            expected["ingested_at"],
        ):
            raise JoinVerificationError(
                "clock_field_mismatch",
                f"{tenant_key} install {actual['installation_id']} clock mismatch",
            )
        for field in (
            "installation_id",
            "source_record_id",
            "software_catalog_id",
            "match_confidence",
            "publisher",
            "product_name",
            "version",
        ):
            if actual[field] != expected[field]:
                raise JoinVerificationError(
                    "query_projection_mismatch",
                    f"{tenant_key} install {actual['installation_id']} field {field} mismatch",
                )


def _validate_logging_policy(st01_fixture: dict[str, Any]) -> None:
    """Validate bounded-cardinality labels, single-line scrubbed messages, and audit_ref isolation."""
    policy = st01_fixture["bounded_cardinality_and_logging_policy"]
    allowed_label_keys = set(policy["allowed_label_keys"])
    forbidden_unbounded = set(policy["forbidden_unbounded_keys"])
    allowed_enums = {k: set(v) for k, v in policy["allowed_label_enums"].items()}
    line_re = re.compile(policy["single_line_message_regex"])
    audit_ref_re = re.compile(policy["audit_ref_regex"])
    forbidden_markers = tuple(policy["synthetic_forbidden_markers"])

    for evt in policy["positive_inspection_events"]:
        evt_id = evt.get("event_id", "<unknown>")
        labels = evt.get("labels", {})
        for key, val in labels.items():
            if key in forbidden_unbounded or key not in allowed_label_keys:
                raise JoinVerificationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise JoinVerificationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise JoinVerificationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise JoinVerificationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise JoinVerificationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise JoinVerificationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise JoinVerificationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise JoinVerificationError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise JoinVerificationError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )


def _validate_four_a_precedence(st01_fixture: dict[str, Any]) -> None:
    """Validate 4A single-platform backup schedule and legal_hold > tombstone > expired_ttl > kept."""
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise JoinVerificationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise JoinVerificationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise JoinVerificationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise JoinVerificationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise JoinVerificationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise JoinVerificationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise JoinVerificationError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )


def _validate_one_writer_boundaries(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate one-writer collection ownership, read-only role enforcement, and artifact leases."""
    ow = st01_fixture["one_writer_boundaries"]
    expected_schema_writer = {
        "user_data": "uad_ingest_writer",
        "hardware_catalog": "uad_hw_catalog_writer",
        "software_catalog": "uad_sw_catalog_writer",
    }
    grants = access_matrix.get("grants", {})
    for schema_name, writer_spec in ow["schema_writers"].items():
        writers = writer_spec.get("assigned_writers", [])
        if len(writers) != 1:
            raise JoinVerificationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise JoinVerificationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise JoinVerificationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise JoinVerificationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise JoinVerificationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise JoinVerificationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise JoinVerificationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise JoinVerificationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the ST01 synthetic join and Track 4 boundary bundle end-to-end, failing closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("contains_real_device_values") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_opt_in_default") != "off"
        or st01_fixture.get("run_permission_implied") is not False
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise JoinVerificationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    dataset = parent_fixture["synthetic_dataset"]
    for hw in dataset["hardware_catalog"]["hardware_products"]:
        if PARENT._has_no_unit_keys(json.dumps(hw["specs"])) != 1:
            raise JoinVerificationError(
                "catalog_unit_key_violation",
                f"hardware_product {hw['product_id']} specs contain forbidden unit/serial key",
            )
    for sw in dataset["software_catalog"]["software_releases"]:
        if PARENT._has_no_unit_keys(json.dumps(sw["metadata"])) != 1:
            raise JoinVerificationError(
                "catalog_unit_key_violation",
                f"software_release {sw['release_id']} metadata contain forbidden unit/serial key",
            )

    join_spec = st01_fixture["example_join_verification"]
    if tuple(join_spec.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise JoinVerificationError(
            "three_collections_mismatch",
            f"unexpected collections {join_spec.get('three_collections')!r}",
        )

    lineage_sql = PARENT._extract_sql_block(doc_text, "sql-tenant-lineage-join")
    install_sql = PARENT._extract_sql_block(doc_text, "sql-tenant-installations-join")

    conn = PARENT._create_disposable_schema()
    try:
        PARENT._seed_disposable_schema(conn, dataset)
    except sqlite3.IntegrityError as exc:
        raise JoinVerificationError("disposable_schema_integrity_error", str(exc)) from exc

    for tenant in dataset["tenants"]:
        tid = tenant["tenant_id"]
        if not PARENT._has_active_consent(conn, tid, "passive_discovery"):
            raise JoinVerificationError(
                "passive_discovery_boundary_violation",
                f"{tid} missing passive_discovery consent",
            )
        if PARENT._has_active_consent(conn, tid, "compute_participation"):
            raise JoinVerificationError(
                "passive_discovery_boundary_violation",
                f"{tid} granted compute_participation under passive-only ST01 fixture",
            )

    baseline = join_spec["baseline_join_expectations"]
    for tenant_key in ("tenant_alpha", "tenant_beta"):
        _verify_tenant_join_results(conn, lineage_sql, install_sql, tenant_key, baseline[tenant_key])

    overlay = join_spec["dual_tenant_overlap_overlay"]
    _seed_overlay(conn, overlay)
    alpha_after = conn.execute(
        lineage_sql, {"tenant_id": baseline["tenant_alpha"]["tenant_id"]}
    ).fetchall()
    if len(alpha_after) != baseline["tenant_alpha"]["lineage_query_row_count"]:
        raise JoinVerificationError(
            "tenant_boundary_or_device_uuid_violation",
            "tenant_alpha row count changed after seeding tenant_beta overlay",
        )
    beta_after = conn.execute(
        lineage_sql, {"tenant_id": baseline["tenant_beta"]["tenant_id"]}
    ).fetchall()
    if len(beta_after) != overlay["expected_beta_lineage_row_count"]:
        raise JoinVerificationError(
            "query_row_count_mismatch",
            f"overlay tenant_beta rows {len(beta_after)} != {overlay['expected_beta_lineage_row_count']}",
        )
    if len({r["device_id"] for r in beta_after}) != overlay["expected_beta_distinct_device_count"]:
        raise JoinVerificationError(
            "tenant_boundary_or_device_uuid_violation",
            "overlay tenant_beta distinct device_id count mismatch",
        )
    for actual, expected in zip(beta_after, overlay["expected_beta_clocks"]):
        if (actual["source_record_id"], actual["observed_at"], actual["ingested_at"]) != (
            expected["source_record_id"],
            expected["observed_at"],
            expected["ingested_at"],
        ):
            raise JoinVerificationError(
                "clock_field_mismatch",
                f"overlay tenant_beta clock mismatch on {actual['source_record_id']}",
            )
    beta_installs_after = conn.execute(
        install_sql, {"tenant_id": baseline["tenant_beta"]["tenant_id"]}
    ).fetchall()
    if len(beta_installs_after) != overlay["expected_beta_installation_count"]:
        raise JoinVerificationError(
            "query_row_count_mismatch",
            f"overlay tenant_beta installs {len(beta_installs_after)} != {overlay['expected_beta_installation_count']}",
        )

    _validate_logging_policy(st01_fixture)
    _validate_four_a_precedence(st01_fixture)
    _validate_one_writer_boundaries(st01_fixture, access_matrix)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned SHA-256 inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP03-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1433
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP03-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1412
    assert ST01_FIXTURE["deliverables"] == ["docs/data-model/lineage.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("lineage.md", DOC_TEXT),
        ("verify_example_joins_synthetic_r.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp03_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 parity, log-schema alignment, and ST01 positive verification
# ---------------------------------------------------------------------------


def test_parent_t01_functions_and_st01_positive_bundle_pass() -> None:
    PARENT.test_doc_exists_and_all_relative_links_resolve()
    PARENT.test_documented_schema_and_key_tables_match_source_migrations()
    PARENT.test_fixture_synthetic_hygiene_and_observation_envelope_contract()
    PARENT.test_three_collections_validator_accepts_synthetic_dataset()
    PARENT.test_disposable_schema_multi_tenant_joins_and_single_device_uuid()
    PARENT.test_source_replay_identifies_dedupe_keys_and_preserves_both_clocks()

    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def test_log_schema_regex_and_enum_alignment() -> None:
    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["severity"] == LOG_SCHEMA["properties"]["severity"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert (
        policy["allowed_label_enums"]["collection_boundary"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["collection_boundary"]["enum"]
    )


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_pass(case: dict[str, Any]) -> None:
    assert case["case_id"]
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-20)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "root_flag":
        st01_fixture.update(mutation["patch"])
    elif target == "baseline_expectation":
        tenant = mutation["tenant"]
        st01_fixture["example_join_verification"]["baseline_join_expectations"][tenant].update(
            mutation["patch"]
        )
    elif target == "baseline_row_clock":
        tenant = mutation["tenant"]
        idx = mutation["row_index"]
        st01_fixture["example_join_verification"]["baseline_join_expectations"][tenant][
            "lineage_rows"
        ][idx].update(mutation["patch"])
    elif target == "parent_observation_patch":
        obs_id = mutation["observation_id"]
        for obs in parent_fixture["synthetic_dataset"]["observations"]:
            if obs["observation_id"] == obs_id:
                obs.update(mutation["patch"])
    elif target == "parent_consent_grant_compute":
        tid = mutation["tenant_id"]
        parent_fixture["synthetic_dataset"]["consent_events"].append(
            {
                "tenant_id": tid,
                "consent_event_id": "50000000-0000-4000-8000-000000000099",
                "member_id": "30000000-0000-4000-8000-000000000001",
                "purpose": "compute_participation",
                "decision": "granted",
                "recorded_at": "2026-01-01T00:10:00Z",
                "supersedes_event_id": None,
            }
        )
    elif target == "parent_catalog_specs_patch":
        prod_id = mutation["product_id"]
        for prod in parent_fixture["synthetic_dataset"]["hardware_catalog"]["hardware_products"]:
            if prod["product_id"] == prod_id:
                prod["specs"].update(mutation["patch"])
    elif target == "event_labels":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"][
            "positive_inspection_events"
        ]:
            if evt["event_id"] == evt_id:
                if "add_label" in mutation:
                    evt["labels"].update(mutation["add_label"])
                if "patch_labels" in mutation:
                    evt["labels"].update(mutation["patch_labels"])
    elif target == "event_message":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"][
            "positive_inspection_events"
        ]:
            if evt["event_id"] == evt_id:
                evt["message"] = mutation["message"]
    elif target == "event_field":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"][
            "positive_inspection_events"
        ]:
            if evt["event_id"] == evt_id:
                evt.update(mutation["patch"])
    elif target == "four_a_field":
        st01_fixture["four_a_retention_tombstone_precedence"].update(mutation["patch"])
    elif target == "reconciliation_record":
        rec_id = mutation["record_id"]
        for rec in st01_fixture["four_a_retention_tombstone_precedence"][
            "reconciliation_records"
        ]:
            if rec["record_id"] == rec_id:
                rec.update(mutation["patch"])
    elif target == "schema_writer":
        schema = mutation["schema"]
        st01_fixture["one_writer_boundaries"]["schema_writers"][schema].update(mutation["patch"])
    elif target == "access_matrix_grant":
        role = mutation["role"]
        table = mutation["table"]
        access_matrix["grants"][role][table] = list(mutation["operations"])
    elif target == "artifact_lease":
        lease_id = mutation["lease_id"]
        for lease in st01_fixture["one_writer_boundaries"]["artifact_writer_leases"]:
            if lease["lease_id"] == lease_id:
                lease.update(mutation["patch"])
    else:
        raise AssertionError(f"Unsupported mutation target: {target}")
    return doc_text, parent_fixture, st01_fixture, access_matrix


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    doc_text, parent_fix, st01_fix, matrix = _apply_negative_mutation(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        control["mutation"],
    )
    with pytest.raises(JoinVerificationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
