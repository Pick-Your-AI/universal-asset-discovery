#!/usr/bin/env python3
"""Forward migrations with a reversible gate and role separation (UAD-E14-WP05-T01).

Contract: docs/architecture/contracts/e14-05-migrate-releases.md.
Standard library only (Python 3.12+). SQL runs through psql, either
`docker exec -i $UAD_TEST_PG_CONTAINER psql` or host psql with $UAD_TEST_PG_DSN.

A release is a directory NNNN_name/ with manifest.json, up.sql and optional
down.sql, up_archive.sql, down_archive.sql. A releases root also holds
readers.json: reader version -> the query that reader runs.

Planning is pure (no database): it checks the ledger against the files,
then gates every step (approval and archive for destructive steps, the
mixed-version reader window). Each planned step renders to one SQL script
that runs in one transaction as uad_migrator, re-runs the compatible reader
queries as uad_app_reader, checks role separation, and appends to the ledger.
A dry run renders every step into one transaction that ends in ROLLBACK.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit

HERE = Path(__file__).resolve().parent
BOOTSTRAP = HERE / "bootstrap.sql"
MIGRATOR, APP_READER = "uad_migrator", "uad_app_reader"
SCHEMAS = ("user_data", "hardware_catalog", "software_catalog")
ALLOWED_FILES = {"manifest.json", "up.sql", "down.sql", "up_archive.sql", "down_archive.sql"}
_RELEASE_DIR = re.compile(r"(\d{4})_[a-z0-9_]+")


class ReleaseError(ValueError):
    """The release files break a static rule."""


class DriftError(RuntimeError):
    """The ledger and the release files disagree."""


class GateError(RuntimeError):
    """A step is refused: missing approval or archive, or it breaks the reader window."""


class TargetError(GateError):
    """--target is not a known release id (or 0000, for a full rollback)."""


BASE_TARGET = "0000"  # rollback target before the first release


@dataclass(frozen=True)
class Release:
    id: str
    name: str
    phase: str            # "expand" | "contract"
    readers: frozenset    # reader versions that work after this release
    files: dict           # file name -> text
    checksum: str         # SHA-256 over all files, names included

    def destructive(self, action):
        return self.manifest[action]["destructive"]

    @property
    def manifest(self):
        return json.loads(self.files["manifest.json"])


@dataclass(frozen=True)
class Step:
    release: Release
    action: str  # "up" | "down"

    @property
    def token(self):
        """The approval a person gives for this exact step and file content."""
        return f"{self.action}:{self.release.id}:{self.release.checksum[:16]}"


def checksum(files):
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + files[name].encode() + b"\0")
    return digest.hexdigest()


def load(root):
    """Return (releases in order, readers) after the static checks."""
    root = Path(root)
    readers = {int(k): v.strip().rstrip(";") for k, v in json.loads((root / "readers.json").read_text()).items()}
    releases, previous = [], None
    for path in sorted(p for p in root.iterdir() if p.is_dir()):
        match = _RELEASE_DIR.fullmatch(path.name)
        if not match:
            raise ReleaseError(f"{path.name}: release directories are NNNN_lowercase_name")
        files = {f.name: f.read_text() for f in path.iterdir() if f.is_file()}
        unknown = set(files) - ALLOWED_FILES
        if unknown or "up.sql" not in files or "manifest.json" not in files:
            raise ReleaseError(f"{path.name}: needs manifest.json and up.sql; unknown files {sorted(unknown)}")
        m = json.loads(files["manifest.json"])
        if m.get("phase") not in ("expand", "contract"):
            raise ReleaseError(f"{path.name}: phase must be expand or contract")
        rs = frozenset(m.get("readers", ()))
        if not rs or not rs <= set(readers):
            raise ReleaseError(f"{path.name}: readers must be a non-empty subset of readers.json")
        for action in ("up", "down"):
            if not isinstance(m.get(action, {}).get("destructive"), bool):
                raise ReleaseError(f"{path.name}: {action}.destructive must be true or false")
            if m[action]["destructive"] and f"{action}_archive.sql" not in files:
                raise ReleaseError(f"{path.name}: destructive {action} needs {action}_archive.sql")
        if m["phase"] == "expand":
            if m["up"]["destructive"]:
                raise ReleaseError(f"{path.name}: an expand release cannot be destructive")
            if previous and not previous.readers <= rs:
                raise ReleaseError(f"{path.name}: an expand release must keep readers {sorted(previous.readers)}")
        release = Release(match.group(1), path.name, m["phase"], rs, files, checksum(files))
        if previous and release.id <= previous.id:
            raise ReleaseError(f"{path.name}: duplicate or out-of-order id")
        releases.append(release)
        previous = release
    return releases, readers


def applied_from_ledger(events):
    """Replay ledger events (release_id, action, checksum) into the applied list."""
    applied = []
    for release_id, action, digest in events:
        if action == "up":
            applied.append((release_id, digest))
        elif not applied or applied[-1][0] != release_id:
            raise DriftError(f"ledger: down of {release_id} is not the last applied release")
        else:
            applied.pop()
    return applied


def _check_applied(releases, applied):
    if len(applied) > len(releases):
        raise DriftError("ledger has releases that are not in the release directory")
    for (release_id, digest), release in zip(applied, releases):
        if release_id != release.id:
            raise DriftError(f"ledger has {release_id} where the files have {release.id}")
        if digest != release.checksum:
            raise DriftError(f"release {release.id} changed after it was applied; add a forward-repair release")


def _gate(step, approvals, readers_after, active_readers):
    if step.release.destructive(step.action) and step.token not in approvals:
        raise GateError(f"{step.action} {step.release.name} is destructive: approve with {step.token}")
    missing = set(active_readers) - set(readers_after)
    if missing:
        raise GateError(f"{step.action} {step.release.name} breaks deployed readers {sorted(missing)}")


def _target_count(releases, target, rollback):
    """Number of releases at or before target, by release order. Unknown targets are refused."""
    if rollback and target == BASE_TARGET:
        return 0
    ids = [r.id for r in releases]
    if target not in ids:
        known = ids + [BASE_TARGET] if rollback else ids
        raise TargetError(f"unknown target {target!r}: use one of {known}")
    return ids.index(target) + 1


def plan_upgrade(releases, applied, active_readers, target=None, approvals=()):
    _check_applied(releases, applied)
    stop = len(releases) if target is None else _target_count(releases, target, rollback=False)
    steps = []
    for release in releases[len(applied):stop]:
        step = Step(release, "up")
        _gate(step, approvals, release.readers, active_readers)
        steps.append(step)
    return steps


def plan_rollback(releases, applied, active_readers, target, approvals=()):
    _check_applied(releases, applied)
    keep = _target_count(releases, target, rollback=True)
    steps = []
    for index in range(len(applied) - 1, keep - 1, -1):
        release = releases[index]
        if "down.sql" not in release.files:
            raise GateError(f"{release.name} has no down.sql: use a forward-repair release")
        readers_after = releases[index - 1].readers if index else frozenset()
        step = Step(release, "down")
        _gate(step, approvals, readers_after, active_readers)
        steps.append(step)
    return steps


def _literal(value):
    return "NULL" if value is None else "'" + str(value).replace("'", "''") + "'"


def render_step(step, readers, releases, approved):
    """SQL for one step. Run it in one transaction (psql --single-transaction)."""
    r = step.release
    if step.action == "up":
        check = r.readers
    else:
        index = [x.id for x in releases].index(r.id)
        check = releases[index - 1].readers if index else frozenset()
    parts = [f"-- {step.action} {r.name}",
             "SET LOCAL lock_timeout = '5s';",
             f"SET LOCAL ROLE {MIGRATOR};"]
    if r.destructive(step.action):
        parts += [f"-- archive before the destructive step", r.files[f"{step.action}_archive.sql"]]
    parts.append(r.files[f"{step.action}.sql"])
    parts.append(f"SET LOCAL ROLE {APP_READER};")
    for version in sorted(check):
        parts.append(f"SELECT count(*) AS reader_{version}_ok FROM ({readers[version]}) AS reader_{version};")
    parts.append(f"SET LOCAL ROLE {MIGRATOR};")
    parts.append(ROLE_SEPARATION_CHECK)
    parts.append("INSERT INTO public.uad_migration_ledger (release_id, action, checksum, approval) VALUES "
                 f"({_literal(r.id)}, {_literal(step.action)}, {_literal(r.checksum)}, "
                 f"{_literal(step.token if approved else None)});")
    return "\n".join(parts) + "\n"


def render_dry_run(steps, readers, releases):
    body = "".join(render_step(s, readers, releases, s.release.destructive(s.action)) for s in steps)
    return "BEGIN;\n" + body + "ROLLBACK;\n"


ROLE_SEPARATION_CHECK = f"""DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM unnest(ARRAY{list(SCHEMAS)}) AS s(name)
               WHERE has_schema_privilege('{APP_READER}', s.name, 'CREATE')) THEN
        RAISE EXCEPTION 'role separation: {APP_READER} may create objects';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = ANY(ARRAY{list(SCHEMAS)}) AND c.relowner <> '{MIGRATOR}'::regrole) THEN
        RAISE EXCEPTION 'role separation: an object is not owned by {MIGRATOR}';
    END IF;
END $$;"""


# ---------------------------------------------------------------------------
# psql execution
# ---------------------------------------------------------------------------
class PsqlError(RuntimeError):
    pass


class Psql:
    def __init__(self, container=None, dsn=None, user="postgres", database=None):
        self.container, self.dsn, self.user, self.database = container, dsn, user, database

    @staticmethod
    def _dsn_for(dsn, database):
        if not database:
            return dsn
        if dsn.startswith(("postgres://", "postgresql://")):
            parts = urlsplit(dsn)
            return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))
        return f"{dsn} dbname={database}"

    @classmethod
    def from_env(cls, database=None):
        container, dsn = os.environ.get("UAD_TEST_PG_CONTAINER"), os.environ.get("UAD_TEST_PG_DSN")
        if not (container or dsn):
            return None
        return cls(container, dsn, os.environ.get("UAD_TEST_PG_USER", "postgres"), database)

    def on(self, database):
        return Psql(self.container, self.dsn, self.user, database)

    def run(self, sql, transaction=True):
        flags = ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        if transaction:
            flags.append("--single-transaction")
        if self.container:
            cmd = ["docker", "exec", "-i", self.container, "psql", "-U", self.user,
                   "-d", self.database or "postgres", *flags]
        else:
            cmd = ["psql", "-d", self._dsn_for(self.dsn, self.database), *flags]
        result = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            raise PsqlError(result.stderr.strip() or f"psql exited {result.returncode}")
        return result.stdout.strip()


def read_ledger(db):
    out = db.run("SELECT release_id || ' ' || action || ' ' || checksum "
                 "FROM public.uad_migration_ledger ORDER BY event_id;")
    return [tuple(line.split()) for line in out.splitlines() if line]


def execute(db, steps, readers, releases):
    """Apply steps one transaction each. Stops at the first failure."""
    for step in steps:
        db.run(render_step(step, readers, releases, step.release.destructive(step.action)))


def main(argv=None):
    ap = argparse.ArgumentParser(description="UAD forward migrations with a reversible gate")
    ap.add_argument("command", choices=["check", "bootstrap", "status", "plan", "dry-run", "upgrade", "rollback"])
    ap.add_argument("--releases", type=Path, required=True)
    ap.add_argument("--target", help="release id to stop at (upgrade) or return to (rollback; 0000 rolls back every release)")
    ap.add_argument("--active-readers", default="", help="deployed reader versions, comma separated")
    ap.add_argument("--approve", action="append", default=[], help="approval token printed by a refused step")
    ap.add_argument("--direction", choices=["up", "down"], default="up", help="for plan and dry-run")
    args = ap.parse_args(argv)
    releases, readers = load(args.releases)
    if args.command == "check":
        print(f"{len(releases)} releases valid: {', '.join(r.name for r in releases)}")
        return 0
    planning = args.command in ("plan", "dry-run", "upgrade", "rollback")
    if planning and args.target is not None:
        # Refuse an unknown target before any database is needed, so a typo fails the same way everywhere.
        try:
            _target_count(releases, args.target, rollback=args.command == "rollback" or args.direction == "down")
        except TargetError as error:
            print(f"refused: {error}", file=sys.stderr)
            return 1
    db = Psql.from_env()
    if db is None:
        print("set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN", file=sys.stderr)
        return 2
    if args.command == "bootstrap":
        db.run(BOOTSTRAP.read_text())
        return 0
    applied = applied_from_ledger(read_ledger(db))
    if args.command == "status":
        print("\n".join(f"{rid} {digest}" for rid, digest in applied) or "nothing applied")
        return 0
    active = {int(v) for v in args.active_readers.split(",") if v}
    try:
        if args.command == "rollback" or args.direction == "down":
            if args.target is None:
                ap.error("rollback needs --target")
            steps = plan_rollback(releases, applied, active, args.target, args.approve)
        else:
            steps = plan_upgrade(releases, applied, active, args.target, args.approve)
    except (GateError, DriftError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    if args.command == "plan":
        print("\n".join(f"{s.action} {s.release.name}" for s in steps) or "nothing to do")
    elif args.command == "dry-run":
        db.run(render_dry_run(steps, readers, releases), transaction=False)
        print(f"dry run ok, rolled back: {len(steps)} steps")
    else:
        execute(db, steps, readers, releases)
        print(f"applied {len(steps)} steps")
    return 0


if __name__ == "__main__":
    sys.exit(main())
