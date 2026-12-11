#!/usr/bin/env python3
"""Versioned migration journal validation gate and offline/live verifier.

Covers UAD-E17-WP09 (#1265), UAD-E17-WP09-T01 (#1286), and
UAD-E17-WP09-T01-ST01 (#1309).

100% offline by default (Python >= 3.12 stdlib only) using a disposable
three-schema SQLite target and synthetic fixtures. Optional live PostgreSQL 16
verification runs only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN is
explicitly set and never prints actual connection strings or credentials.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
from typing import Any
from urllib.parse import urlsplit, urlunsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
POLICY_PATH = HERE / "policy.json"
FIXTURES_DIR = HERE / "fixtures"
READERS_PATH = FIXTURES_DIR / "readers.json"
RELEASES_ROOT = FIXTURES_DIR / "releases"
N_MINUS_1_SNAPSHOT_PATH = FIXTURES_DIR / "n_minus_1_snapshot.json"

SCHEMAS: tuple[str, ...] = ("user_data", "hardware_catalog", "software_catalog")
ALLOWED_RELEASE_FILES: frozenset[str] = frozenset(
    {"manifest.json", "up.sql", "down.sql", "up_archive.sql", "down_archive.sql"}
)
FORBIDDEN_CATALOG_KEYS: frozenset[str] = frozenset(
    {"serial_number", "device_id", "tenant_id", "raw_payload"}
)
KNOWN_OBSERVATION_RAW_KEYS: frozenset[str] = frozenset(
    {"label", "logical_cpus", "threads", "vram_gb"}
)
_RELEASE_DIR_RE = re.compile(r"^(\d{4})_[a-z0-9_]+$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DURATION_RE = re.compile(r"^(\d+)(ms|s|min|h)?$")
_DURATION_UNIT_MS: dict[str, int] = {"ms": 1, "s": 1000, "min": 60_000, "h": 3_600_000}

CONNECTION_DATA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"postgres(?:ql)?://\S+", re.IGNORECASE),
    re.compile(r"\b(?:host|hostaddr|password|passfile|sslkey)\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"UAD_TEST_PG_DSN\s*=\s*\S+"),
)


class MigrationCheckError(RuntimeError):
    """Base error raised when any migration journal or compatibility gate fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


class ReleaseValidationError(MigrationCheckError):
    """Raised when numbered migration directories or manifests violate static rules."""

    def __init__(self, message: str) -> None:
        super().__init__("RELEASE_VALIDATION_FAILED", message)


class ChecksumDriftError(MigrationCheckError):
    """Raised when applied journal history disagrees with migration files."""

    def __init__(self, message: str) -> None:
        super().__init__("CHECKSUM_DRIFT_DETECTED", message)


class CompatibilityGateError(MigrationCheckError):
    """Raised when a migration violates reader compatibility or destructive approval."""

    def __init__(self, message: str) -> None:
        super().__init__("COMPATIBILITY_GATE_REFUSED", message)


class LeaseContentionError(MigrationCheckError):
    """Raised when another migration runner holds an active single-run lease."""

    def __init__(self, message: str) -> None:
        super().__init__("SINGLE_RUN_LEASE_HELD", message)


class LockTimeoutError(MigrationCheckError):
    """Raised when DDL cannot acquire locks within the configured lock_timeout."""

    def __init__(self, message: str) -> None:
        super().__init__("LOCK_TIMEOUT_EXCEEDED", message)


class TransactionInterruptedError(MigrationCheckError):
    """Raised when a migration transaction is interrupted before commit."""

    def __init__(self, message: str) -> None:
        super().__init__("TRANSACTION_INTERRUPTED", message)


class LineageMutationError(MigrationCheckError):
    """Raised when replay attempts to mutate device UUID, timestamps, or payload hash."""

    def __init__(self, message: str) -> None:
        super().__init__("LINEAGE_MUTATION_REJECTED", message)


class RoleSeparationError(MigrationCheckError):
    """Raised when a non-migrator role attempts DDL or role separation fails."""

    def __init__(self, message: str) -> None:
        super().__init__("ROLE_SEPARATION_VIOLATION", message)


@dataclass(frozen=True)
class MigrationRelease:
    release_id: str
    name: str
    phase: str
    readers: frozenset[int]
    files: dict[str, str]
    checksum: str

    @property
    def manifest(self) -> dict[str, Any]:
        return json.loads(self.files["manifest.json"])

    def is_destructive(self, action: str) -> bool:
        return bool(self.manifest[action]["destructive"])


@dataclass(frozen=True)
class PlannedStep:
    release: MigrationRelease
    action: str
    expected_readers: frozenset[int]

    @property
    def approval_token(self) -> str:
        return f"{self.action}:{self.release.release_id}:{self.release.checksum[:16]}"


def canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_release_checksum(files: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode("utf-8") + b"\0" + files[name].encode("utf-8") + b"\0")
    return digest.hexdigest()


def contains_connection_data(text: str) -> list[str]:
    return [rx.pattern for rx in CONNECTION_DATA_PATTERNS if rx.search(text)]


def assert_no_connection_data(payload: Any) -> None:
    serialized = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    hits = contains_connection_data(serialized)
    if hits:
        raise ValueError(f"Connection data detected in output: {hits}")


def _contains_forbidden_catalog_key(value: Any) -> str | None:
    if isinstance(value, dict):
        for key, child in value.items():
            if key in FORBIDDEN_CATALOG_KEYS:
                return str(key)
            nested = _contains_forbidden_catalog_key(child)
            if nested is not None:
                return nested
    elif isinstance(value, list):
        for child in value:
            nested = _contains_forbidden_catalog_key(child)
            if nested is not None:
                return nested
    return None


def load_policy(path: Path = POLICY_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _duration_ms(value: Any) -> int | None:
    """Milliseconds for a PostgreSQL duration string such as ``5s`` or ``5000ms``."""
    if not isinstance(value, str):
        return None
    match = _DURATION_RE.fullmatch(value.strip())
    if not match:
        return None
    return int(match.group(1)) * _DURATION_UNIT_MS[match.group(2) or "ms"]


def validate_policy(policy: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    pg = policy.get("pinned_postgres_release", {})
    if pg.get("image") != "postgres:16.8-alpine":
        problems.append("pinned_postgres_release.image must be postgres:16.8-alpine")
    if pg.get("server_version_num_min") != 160000 or pg.get("server_version_num_max_exclusive") != 170000:
        problems.append("pinned_postgres_release version bounds must be 160000..170000")

    roles = policy.get("roles", {})
    if roles.get("migration_role") != "uad_migrator":
        problems.append("roles.migration_role must be uad_migrator")
    if roles.get("compatibility_reader_role") != "uad_app_reader":
        problems.append("roles.compatibility_reader_role must be uad_app_reader")
    if "uad_migrator" in set(roles.get("forbidden_ddl_roles", [])):
        problems.append("uad_migrator cannot be listed in forbidden_ddl_roles")

    if tuple(policy.get("schemas", [])) != SCHEMAS:
        problems.append(f"schemas must equal {list(SCHEMAS)}")

    lease = policy.get("lease", {})
    if not lease.get("single_run_required"):
        problems.append("lease.single_run_required must be true")
    ttl = lease.get("default_ttl_seconds", 0)
    min_ttl = lease.get("min_ttl_seconds", 30)
    max_ttl = lease.get("max_ttl_seconds", 3600)
    if not (isinstance(ttl, int) and min_ttl <= ttl <= max_ttl):
        problems.append("lease.default_ttl_seconds out of bounds")

    deadlines = policy.get("deadlines", {})
    lock_ms = deadlines.get("lock_timeout_ms", 0)
    lock_bounds = deadlines.get("lock_timeout_bounds_ms", {})
    if not (
        isinstance(lock_ms, int)
        and lock_bounds.get("min", 100) <= lock_ms <= lock_bounds.get("max", 30000)
    ):
        problems.append("deadlines.lock_timeout_ms out of bounds")
    stmt_ms = deadlines.get("statement_timeout_ms", 0)
    stmt_bounds = deadlines.get("statement_timeout_bounds_ms", {})
    if not (
        isinstance(stmt_ms, int)
        and stmt_bounds.get("min", 500) <= stmt_ms <= stmt_bounds.get("max", 300000)
    ):
        problems.append("deadlines.statement_timeout_ms out of bounds")
    idle_ms = deadlines.get("idle_in_transaction_session_timeout_ms", 0)
    if not (isinstance(idle_ms, int) and not isinstance(idle_ms, bool) and idle_ms > 0):
        problems.append("deadlines.idle_in_transaction_session_timeout_ms must be a positive integer")
    # The strings are what render_step_sql emits as SET LOCAL; they must state
    # the same bounded deadline as the checked *_ms value ("0" disables it).
    for name, expected_ms in (
        ("lock_timeout", lock_ms),
        ("statement_timeout", stmt_ms),
        ("idle_in_transaction_session_timeout", idle_ms),
    ):
        if _duration_ms(deadlines.get(name)) != expected_ms:
            problems.append(f"deadlines.{name} must state the same duration as deadlines.{name}_ms")

    invariants = policy.get("invariants", {})
    if invariants.get("passive_discovery_only") is not True:
        problems.append("invariants.passive_discovery_only must be true")
    if invariants.get("compute_participation_opt_in") is not False:
        problems.append("invariants.compute_participation_opt_in must be false")

    return problems


def load_releases(
    releases_root: Path = RELEASES_ROOT,
    readers_path: Path = READERS_PATH,
) -> tuple[list[MigrationRelease], dict[int, str]]:
    """Load and validate numbered, checksummed migration releases."""
    raw_readers = json.loads(readers_path.read_text(encoding="utf-8"))
    readers = {int(k): v.strip().rstrip(";") for k, v in raw_readers.items()}
    if not readers:
        raise ReleaseValidationError("readers.json must define at least one reader version")

    releases: list[MigrationRelease] = []
    previous: MigrationRelease | None = None
    for path in sorted(p for p in releases_root.iterdir() if p.is_dir()):
        match = _RELEASE_DIR_RE.fullmatch(path.name)
        if not match:
            raise ReleaseValidationError(
                f"{path.name}: release directories must match NNNN_lowercase_name"
            )
        release_id = match.group(1)
        files = {f.name: f.read_text(encoding="utf-8") for f in path.iterdir() if f.is_file()}
        unknown = set(files) - ALLOWED_RELEASE_FILES
        if unknown or "manifest.json" not in files or "up.sql" not in files:
            raise ReleaseValidationError(
                f"{path.name}: requires manifest.json and up.sql; unknown files {sorted(unknown)}"
            )
        manifest = json.loads(files["manifest.json"])
        phase = manifest.get("phase")
        if phase not in ("expand", "contract"):
            raise ReleaseValidationError(f"{path.name}: phase must be 'expand' or 'contract'")

        reader_set = frozenset(int(r) for r in manifest.get("readers", ()))
        if not reader_set or not reader_set <= set(readers):
            raise ReleaseValidationError(
                f"{path.name}: readers must be a non-empty subset of readers.json"
            )

        for action in ("up", "down"):
            action_cfg = manifest.get(action)
            if not isinstance(action_cfg, dict) or not isinstance(action_cfg.get("destructive"), bool):
                raise ReleaseValidationError(
                    f"{path.name}: {action}.destructive must be a boolean"
                )
            if action_cfg["destructive"] and f"{action}_archive.sql" not in files:
                raise ReleaseValidationError(
                    f"{path.name}: destructive {action} requires {action}_archive.sql"
                )

        if phase == "contract":
            # policy compatibility.contract_requires_retired_old_readers: a
            # contract release must retire at least one reader of the release
            # before it; otherwise it removes nothing an old reader stopped using.
            if previous is None or not previous.readers - reader_set:
                raise ReleaseValidationError(
                    f"{path.name}: contract release must retire at least one previous reader"
                )

        if phase == "expand":
            if manifest["up"]["destructive"]:
                raise ReleaseValidationError(f"{path.name}: expand release cannot be destructive")
            if previous is not None and not previous.readers <= reader_set:
                raise ReleaseValidationError(
                    f"{path.name}: expand release must preserve previous readers {sorted(previous.readers)}"
                )

        if previous is not None:
            if release_id <= previous.release_id:
                raise ReleaseValidationError(f"{path.name}: duplicate or out-of-order release id")
            if int(release_id) != int(previous.release_id) + 1:
                raise ReleaseValidationError(
                    f"{path.name}: non-contiguous migration number after {previous.release_id}"
                )

        release = MigrationRelease(
            release_id=release_id,
            name=path.name,
            phase=phase,
            readers=reader_set,
            files=files,
            checksum=compute_release_checksum(files),
        )
        releases.append(release)
        previous = release

    if not releases:
        raise ReleaseValidationError(f"{releases_root}: no migration releases found")
    return releases, readers


def replay_journal(events: list[tuple[str, str, str]]) -> list[tuple[str, str]]:
    """Replay journal (release_id, action, checksum) events into active applied list."""
    applied: list[tuple[str, str]] = []
    for release_id, action, checksum in events:
        if action == "up":
            if any(rid == release_id for rid, _ in applied):
                raise ChecksumDriftError(
                    f"journal contains duplicate active 'up' entry for {release_id}"
                )
            applied.append((release_id, checksum))
        elif action == "down":
            if not applied or applied[-1][0] != release_id:
                raise ChecksumDriftError(
                    f"journal 'down' for {release_id} does not match latest applied release"
                )
            if applied[-1][1] != checksum:
                raise ChecksumDriftError(
                    f"journal 'down' checksum mismatch for {release_id}"
                )
            applied.pop()
        else:
            raise ChecksumDriftError(f"unknown journal action {action!r}")
    return applied


def validate_journal_against_releases(
    releases: list[MigrationRelease],
    applied: list[tuple[str, str]],
) -> None:
    """Ensure applied journal entries match release prefix in order and checksum."""
    if len(applied) > len(releases):
        raise ChecksumDriftError(
            "journal has more applied releases than exist in release directory"
        )
    for (release_id, checksum), release in zip(applied, releases):
        if release_id != release.release_id:
            raise ChecksumDriftError(
                f"journal has {release_id} where release directory has {release.release_id}"
            )
        if checksum != release.checksum:
            raise ChecksumDriftError(
                f"release {release_id} checksum altered after apply "
                f"(journal={checksum[:12]} file={release.checksum[:12]}); add a forward-repair release"
            )


def _gate_step(
    step: PlannedStep,
    approvals: set[str] | tuple[str, ...] | list[str],
    active_readers: set[int] | frozenset[int],
) -> None:
    if step.release.is_destructive(step.action) and step.approval_token not in set(approvals):
        raise CompatibilityGateError(
            f"{step.action} {step.release.name} is destructive; approve with {step.approval_token}"
        )
    missing = set(active_readers) - set(step.expected_readers)
    if missing:
        raise CompatibilityGateError(
            f"{step.action} {step.release.name} breaks active readers {sorted(missing)}"
        )


def plan_upgrade(
    releases: list[MigrationRelease],
    applied: list[tuple[str, str]],
    active_readers: set[int] | frozenset[int],
    target: str | None = None,
    approvals: tuple[str, ...] | list[str] | set[str] = (),
) -> list[PlannedStep]:
    validate_journal_against_releases(releases, applied)
    steps: list[PlannedStep] = []
    for release in releases[len(applied) :]:
        if target is not None and release.release_id > target:
            break
        step = PlannedStep(release=release, action="up", expected_readers=release.readers)
        _gate_step(step, approvals, active_readers)
        steps.append(step)
    return steps


def plan_rollback(
    releases: list[MigrationRelease],
    applied: list[tuple[str, str]],
    active_readers: set[int] | frozenset[int],
    target: str,
    approvals: tuple[str, ...] | list[str] | set[str] = (),
) -> list[PlannedStep]:
    validate_journal_against_releases(releases, applied)
    steps: list[PlannedStep] = []
    for idx in range(len(applied) - 1, -1, -1):
        release = releases[idx]
        if release.release_id <= target:
            break
        if "down.sql" not in release.files:
            raise CompatibilityGateError(
                f"{release.name} has no down.sql; forward-repair release required"
            )
        readers_after = releases[idx - 1].readers if idx > 0 else frozenset()
        step = PlannedStep(release=release, action="down", expected_readers=readers_after)
        _gate_step(step, approvals, active_readers)
        steps.append(step)
    return steps


def _sql_literal(value: str | None) -> str:
    if value is None:
        return "NULL"
    return "'" + value.replace("'", "''") + "'"


def render_step_sql(
    step: PlannedStep,
    readers: dict[int, str],
    policy: dict[str, Any],
    *,
    approved: bool,
    holder_id: str = "synthetic-runner-1",
) -> str:
    """Render one atomic PostgreSQL transaction enforcing role, lease, deadlines, and readers."""
    deadlines = policy["deadlines"]
    roles = policy["roles"]
    migration_role = roles["migration_role"]
    reader_role = roles["compatibility_reader_role"]
    lease_cfg = policy["lease"]
    advisory_key = lease_cfg["advisory_lock_key"]
    ttl_seconds = int(lease_cfg["default_ttl_seconds"])
    r = step.release

    parts: list[str] = [
        f"-- {step.action} {r.name} (checksum={r.checksum})",
        f"SET LOCAL lock_timeout = {_sql_literal(deadlines['lock_timeout'])};",
        f"SET LOCAL statement_timeout = {_sql_literal(deadlines['statement_timeout'])};",
        f"SET LOCAL idle_in_transaction_session_timeout = {_sql_literal(deadlines['idle_in_transaction_session_timeout'])};",
        f"SET LOCAL ROLE {migration_role};",
        (
            "DO $$ BEGIN\n"
            f"    IF NOT pg_try_advisory_xact_lock(hashtext({_sql_literal(advisory_key)})) THEN\n"
            f"        RAISE EXCEPTION 'SINGLE_RUN_LEASE_HELD: another migration holds %', {_sql_literal(advisory_key)};\n"
            "    END IF;\n"
            "END $$;"
        ),
        (
            f"INSERT INTO {lease_cfg['table']} (lease_id, holder_id, release_id, acquired_at, expires_at)\n"
            f"VALUES (1, {_sql_literal(holder_id)}, {_sql_literal(r.release_id)}, now(), now() + interval '{ttl_seconds} seconds')\n"
            "ON CONFLICT (lease_id) DO UPDATE\n"
            "SET holder_id = EXCLUDED.holder_id,\n"
            "    release_id = EXCLUDED.release_id,\n"
            "    acquired_at = EXCLUDED.acquired_at,\n"
            "    expires_at = EXCLUDED.expires_at\n"
            f"WHERE {lease_cfg['table']}.expires_at <= now() OR {lease_cfg['table']}.holder_id = EXCLUDED.holder_id;"
        ),
    ]

    if r.is_destructive(step.action):
        parts.append(r.files[f"{step.action}_archive.sql"].rstrip())
    parts.append(r.files[f"{step.action}.sql"].rstrip())

    if step.expected_readers:
        parts.append(f"SET LOCAL ROLE {reader_role};")
        for version in sorted(step.expected_readers):
            parts.append(
                f"SELECT count(*) AS reader_{version}_ok FROM ({readers[version]}) AS reader_{version};"
            )
        parts.append(f"SET LOCAL ROLE {migration_role};")

    parts.append(
        f"""DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM unnest(ARRAY{list(SCHEMAS)}) AS s(name)
        WHERE has_schema_privilege('{reader_role}', s.name, 'CREATE')
    ) THEN
        RAISE EXCEPTION 'ROLE_SEPARATION_VIOLATION: {reader_role} may create objects';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY(ARRAY{list(SCHEMAS)}) AND c.relowner <> '{migration_role}'::regrole
    ) THEN
        RAISE EXCEPTION 'ROLE_SEPARATION_VIOLATION: schema object not owned by {migration_role}';
    END IF;
END $$;"""
    )

    approval_value = step.approval_token if approved and r.is_destructive(step.action) else None
    parts.append(
        f"INSERT INTO {policy['journal_table']} (release_id, action, checksum, approval) VALUES "
        f"({_sql_literal(r.release_id)}, {_sql_literal(step.action)}, {_sql_literal(r.checksum)}, {_sql_literal(approval_value)});"
    )
    parts.append(f"DELETE FROM {lease_cfg['table']} WHERE lease_id = 1 AND holder_id = {_sql_literal(holder_id)};")
    return "\n".join(parts) + "\n"


def render_bootstrap_lease_sql(policy: dict[str, Any]) -> str:
    """DDL for the single-run lease table owned by uad_migrator."""
    lease_table = policy["lease"]["table"]
    migration_role = policy["roles"]["migration_role"]
    return (
        f"CREATE TABLE IF NOT EXISTS {lease_table} (\n"
        "    lease_id integer PRIMARY KEY CHECK (lease_id = 1),\n"
        "    holder_id text NOT NULL CHECK (length(holder_id) >= 1),\n"
        "    release_id text NOT NULL CHECK (release_id ~ '^[0-9]{4}$'),\n"
        "    acquired_at timestamptz NOT NULL DEFAULT now(),\n"
        "    expires_at timestamptz NOT NULL\n"
        ");\n"
        f"ALTER TABLE {lease_table} OWNER TO {migration_role};\n"
        f"REVOKE ALL ON {lease_table} FROM PUBLIC;\n"
    )


class DisposableJournalTarget:
    """In-memory disposable three-schema SQLite3 target for offline journal & compatibility checks."""

    def __init__(
        self,
        policy: dict[str, Any] | None = None,
        releases: list[MigrationRelease] | None = None,
        readers: dict[int, str] | None = None,
    ) -> None:
        self.policy = policy or load_policy()
        if releases is None or readers is None:
            loaded_releases, loaded_readers = load_releases()
            self.releases = releases or loaded_releases
            self.readers = readers or loaded_readers
        else:
            self.releases = releases
            self.readers = readers

        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.compute_participation_opt_in = False
        self._init_control_tables()

    def close(self) -> None:
        self.conn.close()

    def _init_control_tables(self) -> None:
        self.conn.executescript(
            """
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS public__uad_migration_ledger (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                release_id TEXT NOT NULL,
                action TEXT NOT NULL CHECK (action IN ('up', 'down')),
                checksum TEXT NOT NULL CHECK (length(checksum) = 64),
                approval TEXT NULL,
                executed_by TEXT NOT NULL,
                executed_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS public__uad_migration_lease (
                lease_id INTEGER PRIMARY KEY CHECK (lease_id = 1),
                holder_id TEXT NOT NULL,
                release_id TEXT NOT NULL,
                acquired_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            """
        )

    def read_journal_events(self) -> list[tuple[str, str, str]]:
        rows = self.conn.execute(
            "SELECT release_id, action, checksum FROM public__uad_migration_ledger ORDER BY event_id"
        ).fetchall()
        return [(row["release_id"], row["action"], row["checksum"]) for row in rows]

    def applied_releases(self) -> list[tuple[str, str]]:
        return replay_journal(self.read_journal_events())

    def acquire_lease(
        self,
        holder_id: str,
        release_id: str,
        *,
        now_epoch: int = 1000,
        ttl_seconds: int | None = None,
    ) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else int(self.policy["lease"]["default_ttl_seconds"])
        if ttl < self.policy["lease"]["min_ttl_seconds"] or ttl > self.policy["lease"]["max_ttl_seconds"]:
            raise LeaseContentionError(f"lease ttl {ttl} outside policy bounds")
        existing = self.conn.execute(
            "SELECT holder_id, release_id, expires_at FROM public__uad_migration_lease WHERE lease_id = 1"
        ).fetchone()
        if existing is not None:
            if existing["expires_at"] > now_epoch and existing["holder_id"] != holder_id:
                raise LeaseContentionError(
                    f"active lease held by {existing['holder_id']} for release {existing['release_id']}"
                )
            self.conn.execute("DELETE FROM public__uad_migration_lease WHERE lease_id = 1")
        self.conn.execute(
            """
            INSERT INTO public__uad_migration_lease (lease_id, holder_id, release_id, acquired_at, expires_at)
            VALUES (1, ?, ?, ?, ?)
            """,
            (holder_id, release_id, now_epoch, now_epoch + ttl),
        )

    def release_lease(self, holder_id: str) -> None:
        self.conn.execute(
            "DELETE FROM public__uad_migration_lease WHERE lease_id = 1 AND holder_id = ?",
            (holder_id,),
        )

    def active_lease(self, now_epoch: int = 1000) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT holder_id, release_id, acquired_at, expires_at FROM public__uad_migration_lease WHERE lease_id = 1"
        ).fetchone()
        if row is None or row["expires_at"] <= now_epoch:
            return None
        return dict(row)

    def _apply_0001_ddl(self) -> None:
        statements = (
            """
            CREATE TABLE IF NOT EXISTS user_data__tenants (
                tenant_id TEXT PRIMARY KEY
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS user_data__devices (
                device_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                UNIQUE (device_id, tenant_id),
                FOREIGN KEY (tenant_id) REFERENCES user_data__tenants (tenant_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS user_data__raw_envelopes (
                envelope_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                raw_value TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                UNIQUE (envelope_id, tenant_id),
                UNIQUE (tenant_id, source_id, source_record_id),
                FOREIGN KEY (device_id, tenant_id) REFERENCES user_data__devices (device_id, tenant_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS user_data__observations (
                observation_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                envelope_id TEXT NOT NULL UNIQUE,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                normalized_value TEXT NOT NULL,
                catalog_id TEXT NULL,
                match_confidence REAL NULL,
                quality_state TEXT NULL,
                quality_reasons TEXT NOT NULL DEFAULT '[]',
                CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL),
                FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data__raw_envelopes (envelope_id, tenant_id),
                FOREIGN KEY (device_id, tenant_id) REFERENCES user_data__devices (device_id, tenant_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS user_data__device_labels (
                device_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                label TEXT NOT NULL,
                FOREIGN KEY (device_id, tenant_id) REFERENCES user_data__devices (device_id, tenant_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS user_data__quarantined_rows (
                quarantine_id TEXT PRIMARY KEY,
                tenant_id TEXT NULL,
                source_id TEXT NULL,
                source_record_id TEXT NULL,
                quarantine_reason TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                raw_payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS hardware_catalog__hardware_products (
                product_id TEXT PRIMARY KEY,
                manufacturer TEXT NOT NULL,
                model_name TEXT NOT NULL,
                specs TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS software_catalog__software_releases (
                release_id TEXT PRIMARY KEY,
                publisher TEXT NOT NULL,
                product_name TEXT NOT NULL,
                version TEXT NOT NULL,
                metadata TEXT NOT NULL
            )
            """,
        )
        for stmt in statements:
            self.conn.execute(stmt)

    def _execute_step_ddl(self, step: PlannedStep) -> None:
        rid = step.release.release_id
        action = step.action
        if (rid, action) == ("0001", "up"):
            self._apply_0001_ddl()
        elif (rid, action) == ("0001", "down"):
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_data__archive_0001_device_labels AS
                SELECT device_id, tenant_id, label FROM user_data__device_labels
                """
            )
            for tbl in (
                "user_data__device_labels",
                "user_data__observations",
                "user_data__raw_envelopes",
                "user_data__quarantined_rows",
                "user_data__devices",
                "user_data__tenants",
                "hardware_catalog__hardware_products",
                "software_catalog__software_releases",
            ):
                self.conn.execute(f"DROP TABLE IF EXISTS {tbl}")
        elif (rid, action) == ("0002", "up"):
            self.conn.execute("ALTER TABLE user_data__device_labels ADD COLUMN display_name TEXT")
            self.conn.execute(
                "UPDATE user_data__device_labels SET display_name = label WHERE display_name IS NULL"
            )
        elif (rid, action) == ("0002", "down"):
            self.conn.execute("ALTER TABLE user_data__device_labels DROP COLUMN display_name")
        elif (rid, action) == ("0003", "up"):
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_data__archive_0003_device_labels_label (
                    device_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    label TEXT NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                INSERT OR REPLACE INTO user_data__archive_0003_device_labels_label (device_id, tenant_id, label)
                SELECT device_id, tenant_id, label FROM user_data__device_labels
                """
            )
            self.conn.execute("ALTER TABLE user_data__device_labels DROP COLUMN label")
        elif (rid, action) == ("0003", "down"):
            self.conn.execute("ALTER TABLE user_data__device_labels ADD COLUMN label TEXT")
            self.conn.execute(
                """
                UPDATE user_data__device_labels
                SET label = COALESCE(
                    (
                        SELECT a.label
                        FROM user_data__archive_0003_device_labels_label AS a
                        WHERE a.device_id = user_data__device_labels.device_id
                    ),
                    display_name
                )
                WHERE label IS NULL
                """
            )
        else:
            raise ReleaseValidationError(f"unsupported synthetic step {rid} {action}")

    def query_reader(self, version: int, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """Execute a versioned reader query against user_data__device_labels."""
        if version not in self.readers:
            raise CompatibilityGateError(f"unknown reader version {version}")
        sqlite_sql = self.readers[version].replace("user_data.device_labels", "user_data__device_labels")
        if tenant_id is not None:
            sqlite_sql += " WHERE tenant_id = ? ORDER BY device_id"
            rows = self.conn.execute(sqlite_sql, (tenant_id,)).fetchall()
        else:
            sqlite_sql += " ORDER BY device_id"
            rows = self.conn.execute(sqlite_sql).fetchall()
        return [dict(row) for row in rows]

    def table_columns(self, table_name: str) -> list[str]:
        rows = self.conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return [row["name"] for row in rows]

    def apply_step(
        self,
        step: PlannedStep,
        *,
        role: str = "uad_migrator",
        active_readers: set[int] | frozenset[int] = (),
        approvals: tuple[str, ...] | list[str] | set[str] = (),
        holder_id: str = "synthetic-runner-1",
        now_epoch: int = 1000,
        held_lock_duration_ms: int = 0,
        lock_timeout_ms: int | None = None,
        inject_interruption: bool = False,
    ) -> dict[str, Any]:
        """Run one migration step under migration role, single-run lease, and lock deadline."""
        if role != self.policy["roles"]["migration_role"]:
            raise RoleSeparationError(
                f"role {role!r} cannot execute DDL; required {self.policy['roles']['migration_role']!r}"
            )
        validate_journal_against_releases(self.releases, self.applied_releases())
        _gate_step(step, approvals, active_readers)

        deadline_ms = (
            lock_timeout_ms
            if lock_timeout_ms is not None
            else int(self.policy["deadlines"]["lock_timeout_ms"])
        )
        bounds = self.policy["deadlines"]["lock_timeout_bounds_ms"]
        if deadline_ms < bounds["min"] or deadline_ms > bounds["max"]:
            raise LockTimeoutError(f"lock_timeout_ms={deadline_ms} outside policy bounds")

        self.acquire_lease(holder_id, step.release.release_id, now_epoch=now_epoch)
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                if held_lock_duration_ms > deadline_ms:
                    raise LockTimeoutError(
                        f"DDL blocked for {held_lock_duration_ms}ms exceeding lock_timeout {deadline_ms}ms"
                    )

                self._execute_step_ddl(step)

                if inject_interruption:
                    raise TransactionInterruptedError(
                        f"injected interruption during {step.action} {step.release.name}"
                    )

                for reader_ver in sorted(step.expected_readers):
                    self.query_reader(reader_ver)

                approval_val = (
                    step.approval_token
                    if step.release.is_destructive(step.action)
                    else None
                )
                self.conn.execute(
                    """
                    INSERT INTO public__uad_migration_ledger
                        (release_id, action, checksum, approval, executed_by, executed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        step.release.release_id,
                        step.action,
                        step.release.checksum,
                        approval_val,
                        role,
                        now_epoch,
                    ),
                )
                self.conn.execute("COMMIT")
            except Exception:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")
                raise
        finally:
            self.release_lease(holder_id)

        return {
            "release_id": step.release.release_id,
            "action": step.action,
            "checksum": step.release.checksum,
            "expected_readers": sorted(step.expected_readers),
        }

    def upgrade(
        self,
        *,
        active_readers: set[int] | frozenset[int],
        target: str | None = None,
        approvals: tuple[str, ...] | list[str] | set[str] = (),
        role: str = "uad_migrator",
        holder_id: str = "synthetic-runner-1",
        now_epoch: int = 1000,
    ) -> list[dict[str, Any]]:
        steps = plan_upgrade(
            self.releases,
            self.applied_releases(),
            active_readers=active_readers,
            target=target,
            approvals=approvals,
        )
        results: list[dict[str, Any]] = []
        for step in steps:
            results.append(
                self.apply_step(
                    step,
                    role=role,
                    active_readers=active_readers,
                    approvals=approvals,
                    holder_id=holder_id,
                    now_epoch=now_epoch,
                )
            )
        return results

    def rollback(
        self,
        *,
        active_readers: set[int] | frozenset[int],
        target: str,
        approvals: tuple[str, ...] | list[str] | set[str] = (),
        role: str = "uad_migrator",
        holder_id: str = "synthetic-runner-1",
        now_epoch: int = 1000,
    ) -> list[dict[str, Any]]:
        steps = plan_rollback(
            self.releases,
            self.applied_releases(),
            active_readers=active_readers,
            target=target,
            approvals=approvals,
        )
        results: list[dict[str, Any]] = []
        for step in steps:
            results.append(
                self.apply_step(
                    step,
                    role=role,
                    active_readers=active_readers,
                    approvals=approvals,
                    holder_id=holder_id,
                    now_epoch=now_epoch,
                )
            )
        return results

    def ingest_observations(self, records: list[dict[str, Any]]) -> dict[str, int]:
        """Ingest synthetic observation records with idempotent deduplication & quarantine."""
        inserted = 0
        deduplicated_skips = 0
        quarantined = 0

        for idx, rec in enumerate(records):
            raw_val = rec.get("raw_value", {})
            computed_sha = canonical_sha256(raw_val)
            tenant_id = str(rec.get("tenant_id", ""))
            device_id = str(rec.get("device_id", ""))
            source_id = str(rec.get("source_id", ""))
            source_record_id = str(rec.get("source_record_id", ""))
            envelope_id = str(rec.get("envelope_id", ""))
            observation_id = str(rec.get("observation_id", ""))
            observed_at = str(rec.get("observed_at", ""))
            ingested_at = str(rec.get("ingested_at", ""))
            collector_version = str(rec.get("collector_version", ""))
            schema_version = str(rec.get("schema_version", ""))

            malformed_reason = None
            if not _UUID_RE.fullmatch(device_id) or not _UUID_RE.fullmatch(tenant_id):
                malformed_reason = "invalid_uuid"
            elif not _UUID_RE.fullmatch(source_id) or not source_record_id:
                malformed_reason = "missing_source_lineage"
            elif schema_version != "1.0.0":
                malformed_reason = "unsupported_schema_version"
            elif not _SHA256_RE.fullmatch(rec.get("payload_sha256", "")):
                malformed_reason = "invalid_payload_sha256"

            if malformed_reason is not None:
                self.conn.execute(
                    """
                    INSERT INTO user_data__quarantined_rows
                        (quarantine_id, tenant_id, source_id, source_record_id, quarantine_reason, payload_sha256, raw_payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"00000000-0000-4000-8000-00000000q{idx:03d}",
                        tenant_id or None,
                        source_id or None,
                        source_record_id or None,
                        malformed_reason,
                        computed_sha,
                        json.dumps(rec, sort_keys=True),
                    ),
                )
                quarantined += 1
                continue

            if rec["payload_sha256"] != computed_sha:
                raise LineageMutationError(
                    f"payload_sha256 mismatch for {source_record_id}: expected {computed_sha}"
                )

            existing = self.conn.execute(
                """
                SELECT envelope_id, device_id, observed_at, payload_sha256
                FROM user_data__raw_envelopes
                WHERE tenant_id = ? AND source_id = ? AND source_record_id = ?
                """,
                (tenant_id, source_id, source_record_id),
            ).fetchone()
            if existing is not None:
                if (
                    existing["device_id"] != device_id
                    or existing["observed_at"] != observed_at
                    or existing["payload_sha256"] != computed_sha
                ):
                    raise LineageMutationError(
                        f"duplicate ingestion attempted to mutate lineage for ({tenant_id}, {source_id}, {source_record_id})"
                    )
                deduplicated_skips += 1
                continue

            raw_keys = set(raw_val.keys()) if isinstance(raw_val, dict) else set()
            unknown_keys = sorted(raw_keys - KNOWN_OBSERVATION_RAW_KEYS)
            quality = rec.get("quality", {})
            reasons = list(quality.get("reasons", []))
            if unknown_keys and "unknown_source_fields_preserved" not in reasons:
                reasons.append("unknown_source_fields_preserved")
            quality_state = quality.get("state") or ("partial" if unknown_keys else "observed")

            if rec.get("catalog_id") is None and rec.get("match_confidence") is not None:
                raise LineageMutationError("match_confidence must be null when catalog_id is null")

            self.conn.execute(
                """
                INSERT INTO user_data__raw_envelopes (
                    envelope_id, tenant_id, device_id, source_id, source_record_id,
                    observed_at, ingested_at, collector_version, schema_version,
                    raw_value, payload_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope_id,
                    tenant_id,
                    device_id,
                    source_id,
                    source_record_id,
                    observed_at,
                    ingested_at,
                    collector_version,
                    schema_version,
                    json.dumps(raw_val, sort_keys=True),
                    computed_sha,
                ),
            )
            self.conn.execute(
                """
                INSERT INTO user_data__observations (
                    observation_id, tenant_id, device_id, envelope_id, source_id,
                    source_record_id, observed_at, ingested_at, collector_version,
                    schema_version, normalized_value, catalog_id, match_confidence,
                    quality_state, quality_reasons
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation_id,
                    tenant_id,
                    device_id,
                    envelope_id,
                    source_id,
                    source_record_id,
                    observed_at,
                    ingested_at,
                    collector_version,
                    schema_version,
                    json.dumps(rec.get("normalized_value", {}), sort_keys=True),
                    rec.get("catalog_id"),
                    rec.get("match_confidence"),
                    quality_state,
                    json.dumps(reasons),
                ),
            )
            inserted += 1

        return {
            "inserted": inserted,
            "deduplicated_skips": deduplicated_skips,
            "quarantined": quarantined,
        }

    def load_n_minus_1_snapshot(self, snapshot: dict[str, Any] | None = None) -> dict[str, int]:
        """Bootstrap 0001 N-1 release and populate synthetic snapshot fixtures."""
        data = snapshot or json.loads(N_MINUS_1_SNAPSHOT_PATH.read_text(encoding="utf-8"))
        if data.get("compute_participation_opt_in") is not False:
            raise CompatibilityGateError("snapshot must keep compute_participation_opt_in=false")

        self.upgrade(active_readers={1}, target="0001")

        for tenant in data["tenants"]:
            self.conn.execute(
                "INSERT INTO user_data__tenants (tenant_id) VALUES (?)",
                (tenant["tenant_id"],),
            )
        for device in data["devices"]:
            self.conn.execute(
                "INSERT INTO user_data__devices (device_id, tenant_id) VALUES (?, ?)",
                (device["device_id"], device["tenant_id"]),
            )
            self.conn.execute(
                "INSERT INTO user_data__device_labels (device_id, tenant_id, label) VALUES (?, ?, ?)",
                (device["device_id"], device["tenant_id"], device["label"]),
            )

        for prod in data.get("hardware_products", []):
            forbidden = _contains_forbidden_catalog_key(prod.get("specs", {}))
            if forbidden:
                raise CompatibilityGateError(f"hardware_catalog forbidden unit key: {forbidden}")
            self.conn.execute(
                """
                INSERT INTO hardware_catalog__hardware_products (product_id, manufacturer, model_name, specs)
                VALUES (?, ?, ?, ?)
                """,
                (
                    prod["product_id"],
                    prod["manufacturer"],
                    prod["model_name"],
                    json.dumps(prod["specs"], sort_keys=True),
                ),
            )

        for rel in data.get("software_releases", []):
            forbidden = _contains_forbidden_catalog_key(rel.get("metadata", {}))
            if forbidden:
                raise CompatibilityGateError(f"software_catalog forbidden unit key: {forbidden}")
            self.conn.execute(
                """
                INSERT INTO software_catalog__software_releases (release_id, publisher, product_name, version, metadata)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    rel["release_id"],
                    rel["publisher"],
                    rel["product_name"],
                    rel["version"],
                    json.dumps(rel["metadata"], sort_keys=True),
                ),
            )

        return self.ingest_observations(data["observations"])

    def capture_lineage_snapshot(self) -> dict[str, Any]:
        devices = [
            dict(r)
            for r in self.conn.execute(
                "SELECT device_id, tenant_id FROM user_data__devices ORDER BY device_id"
            ).fetchall()
        ]
        envelopes = [
            dict(r)
            for r in self.conn.execute(
                """
                SELECT envelope_id, tenant_id, device_id, source_id, source_record_id,
                       observed_at, ingested_at, collector_version, schema_version,
                       raw_value, payload_sha256
                FROM user_data__raw_envelopes
                ORDER BY envelope_id
                """
            ).fetchall()
        ]
        observations = [
            dict(r)
            for r in self.conn.execute(
                """
                SELECT observation_id, tenant_id, device_id, envelope_id, source_id,
                       source_record_id, observed_at, ingested_at, catalog_id,
                       match_confidence, quality_state, quality_reasons
                FROM user_data__observations
                ORDER BY observation_id
                """
            ).fetchall()
        ]
        return {
            "devices": devices,
            "raw_envelopes": envelopes,
            "observations": observations,
        }


def run_offline_verification() -> dict[str, Any]:
    """Execute static, journal, lease, lock-deadline, overlap, and interruption checks."""
    policy = load_policy()
    policy_problems = validate_policy(policy)
    if policy_problems:
        raise ReleaseValidationError("; ".join(policy_problems))

    releases, readers = load_releases()
    snapshot = json.loads(N_MINUS_1_SNAPSHOT_PATH.read_text(encoding="utf-8"))

    target = DisposableJournalTarget(policy=policy, releases=releases, readers=readers)
    try:
        ingest_summary = target.load_n_minus_1_snapshot(snapshot)
        dup_summary = target.ingest_observations(snapshot["duplicate_ingestion_batch"])
        baseline_lineage = target.capture_lineage_snapshot()

        # Verify expand overlap window (0002): both reader 1 (v1) and reader 2 (v2) succeed.
        target.upgrade(active_readers={1}, target="0002")
        r1_rows = target.query_reader(1)
        r2_rows = target.query_reader(2)
        assert [row["device_id"] for row in r1_rows] == [row["device_id"] for row in r2_rows]

        # Repeat invocation is an explicit idempotent no-op.
        repeat_steps = target.upgrade(active_readers={1, 2}, target="0002")
        assert repeat_steps == []
        assert target.capture_lineage_snapshot() == baseline_lineage

        # Held lock on 0003 times out cleanly without partial version mark.
        r3 = releases[2]
        token3 = PlannedStep(r3, "up", r3.readers).approval_token
        lock_timed_out = False
        try:
            target.apply_step(
                PlannedStep(r3, "up", r3.readers),
                active_readers={2},
                approvals=[token3],
                held_lock_duration_ms=7500,
                lock_timeout_ms=5000,
            )
        except LockTimeoutError:
            lock_timed_out = True
        assert lock_timed_out
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]

        # Transaction interruption on 0003 rolls back cleanly without partial version mark.
        interrupted = False
        try:
            target.apply_step(
                PlannedStep(r3, "up", r3.readers),
                active_readers={2},
                approvals=[token3],
                inject_interruption=True,
            )
        except TransactionInterruptedError:
            interrupted = True
        assert interrupted
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002"]
        assert "label" in target.table_columns("user_data__device_labels")

        # Complete contract step 0003 cleanly once old reader 1 is retired.
        target.upgrade(active_readers={2}, approvals=[token3])
        assert [rid for rid, _ in target.applied_releases()] == ["0001", "0002", "0003"]
        assert target.capture_lineage_snapshot() == baseline_lineage

        report = {
            "contract_id": policy["contract_id"],
            "connection_data_redacted": True,
            "compute_participation_opt_in": target.compute_participation_opt_in,
            "releases": [
                {"release_id": rel.release_id, "phase": rel.phase, "checksum": rel.checksum}
                for rel in releases
            ],
            "n_minus_1_ingest": ingest_summary,
            "duplicate_ingestion_replay": dup_summary,
            "overlap_window_reader_counts": {"reader_1": len(r1_rows), "reader_2": len(r2_rows)},
            "held_lock_blocked": lock_timed_out,
            "interrupted_ddl_rolled_back": interrupted,
            "applied_after_contract": [rid for rid, _ in target.applied_releases()],
            "preserved_device_uuids": [d["device_id"] for d in baseline_lineage["devices"]],
        }
        assert_no_connection_data(report)
        return report
    finally:
        target.close()


# ---------------------------------------------------------------------------
# Optional live PostgreSQL 16 verification (explicit opt-in via env)
# ---------------------------------------------------------------------------
class LiveSqlError(RuntimeError):
    pass


class LivePsqlClient:
    def __init__(self, container: str | None, dsn: str | None, user: str = "postgres", database: str | None = None):
        self.container = container
        self.dsn = dsn
        self.user = user
        self.database = database

    def on(self, database: str) -> "LivePsqlClient":
        return LivePsqlClient(self.container, self.dsn, self.user, database)

    @staticmethod
    def redact_dsn(dsn: str | None) -> str:
        if not dsn:
            return ""
        parsed = urlsplit(dsn)
        if parsed.username or parsed.password:
            host = parsed.hostname or "redacted"
            port = f":{parsed.port}" if parsed.port else ""
            return urlunsplit((parsed.scheme, f"redacted@{host}{port}", parsed.path, "", ""))
        return "redacted-dsn"

    def run(self, sql: str, *, single_transaction: bool = True) -> str:
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"]
        if single_transaction:
            flags.append("--single-transaction")
        if self.container:
            cmd = [
                "docker",
                "exec",
                "-i",
                self.container,
                "psql",
                "-U",
                self.user,
                "-d",
                self.database or "postgres",
                *flags,
            ]
        else:
            dsn = self.dsn if not self.database else f"{self.dsn} dbname={self.database}"
            cmd = ["psql", "-d", dsn, *flags]
        proc = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"psql exited {proc.returncode}"
            if contains_connection_data(err):
                err = "psql command failed (connection details redacted)"
            raise LiveSqlError(err)
        return proc.stdout.strip()


def admin_from_env() -> LivePsqlClient | None:
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    if not (container or dsn):
        return None
    return LivePsqlClient(container, dsn, os.environ.get("UAD_TEST_PG_USER", "postgres"))


def run_live(admin: LivePsqlClient) -> dict[str, Any]:
    ver = int(admin.run("SHOW server_version_num;", single_transaction=False))
    if not (160000 <= ver < 170000):
        raise LiveSqlError(f"Pinned PostgreSQL 16 required, got {ver}")
    policy = load_policy()
    releases, readers = load_releases()
    bootstrap_path = ROOT / "deploy" / "postgres" / "bootstrap.sql"
    scratch = "uad_e17_wp09_" + secrets.token_hex(4)
    admin.run(f'CREATE DATABASE "{scratch}";', single_transaction=False)
    db = admin.on(scratch)
    try:
        db.run(bootstrap_path.read_text(encoding="utf-8"))
        db.run(render_bootstrap_lease_sql(policy))
        for step in plan_upgrade(releases, [], active_readers={1}, target="0002"):
            db.run(render_step_sql(step, readers, policy, approved=False))
        r3 = releases[2]
        step3 = PlannedStep(r3, "up", r3.readers)
        db.run(render_step_sql(step3, readers, policy, approved=True))
        count = db.run("SELECT count(*) FROM public.uad_migration_ledger;")
        assert count == "3", count
        return {"live_ledger_events": int(count), "connection_data_redacted": True}
    finally:
        admin.run(f'DROP DATABASE IF EXISTS "{scratch}";', single_transaction=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-only", action="store_true", help="run offline checks only")
    parser.add_argument("--json", action="store_true", help="print redacted JSON summary")
    args = parser.parse_args(argv)

    try:
        report = run_offline_verification()
    except (MigrationCheckError, AssertionError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"FAIL offline: {exc}")
        return 1

    if args.json:
        out = json.dumps(report, indent=2, sort_keys=True)
        assert_no_connection_data(out)
        print(out)
    else:
        print(
            f"PASS offline migration journal gate ({len(report['releases'])} releases, "
            f"{len(report['preserved_device_uuids'])} synthetic devices preserved)"
        )

    if args.check_only:
        print("SKIP live checks (--check-only)")
        return 0

    admin = admin_from_env()
    if admin is None:
        print("ERROR set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN, or pass --check-only", file=sys.stderr)
        return 2

    try:
        run_live(admin)
    except (LiveSqlError, AssertionError, subprocess.SubprocessError, OSError) as exc:
        assert_no_connection_data(str(exc))
        print(f"FAIL live: {exc}")
        return 1
    print("PASS live checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
