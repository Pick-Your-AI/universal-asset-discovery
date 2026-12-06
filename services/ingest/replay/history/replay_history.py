"""Replay raw or approved sanitized observations into isolated projection versions (UAD-E12-WP16-T01, #908).

Contract: docs/architecture/contracts/e12-16-replay-history.md.
Standard library only (Python 3.12+) plus the repo's stdlib-only ``uad_provenance``.
Builds on, without changing them:
  - #857 canonical normalizer (services/ingest/normalize/canonical/): the projection
  - #858 provenance lineage (services/ingest/provenance/lineage/): lineage per row,
    a missing observed_at is reported, never invented
  - #856 envelope validator: its passive-only workload control keys

A replay is described by a ReplaySpec: tenant, ingest-time window, the digest of
the pinned input, the pinned normalizer version, the accepted schema versions and
the target projection version. Three rules:

1. Isolation. Rows go only to the target projection version, which must be a
   ``replay-...`` name; the live projection can never be a target.
2. Determinism. The plan (status of every record and every row) is a pure function
   of the pinned input and the spec (approvals of sanitized inputs included): records
   are ordered by (ingested_at, source_id, source_record_id, raw digest, canonical
   item), a total order that never falls back to input order, and no clock is read. The same pinned input and versions give the same output digest in any
   projection version.
3. Restart. Rows are committed in batches; each batch and its checkpoint commit in
   one SQLite transaction. After an interruption, a replay with the same spec
   resumes from the checkpoint; a different spec is refused.

Replay causes no outbound workload: this module imports no network, process or
queue code, calls no collector, and a record that carries workload control keys
is not projected (status ``passive_only``). A dry run computes the full plan and
writes nothing.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import importlib.util
import json
from pathlib import Path
import re
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec: dataclasses look the module up by name
    spec.loader.exec_module(module)
    return module


normalizer = _load("replay_history_canonical_normalizer_857", "services/ingest/normalize/canonical/canonical_normalizer.py")
lineage = _load("replay_history_ingest_lineage_858", "services/ingest/provenance/lineage/ingest_lineage.py")
CONTROL_KEYS = _load("replay_history_envelope_validator_856", "services/ingest/validate/envelope/envelope_validator.py").CONTROL_KEYS

REPLAY_CONTRACT_VERSION = "1.0.0"
SUPPORTED_SCHEMA_VERSIONS = ("1.0.0",)
AVAILABLE_NORMALIZER_VERSIONS = (normalizer.NORMALIZER_VERSION,)
PROJECTION_VERSION_RE = re.compile(r"^replay-[a-z0-9][a-z0-9-]{0,62}$")
SOURCE_CLASSES = ("raw", "sanitized")
MAX_BATCH_SIZE = 500                     # provisional, not measured
STATUSES = ("projected", "duplicate", "conflict", "schema_mismatch", "sanitized_not_approved",
            "passive_only", "normalize_failed", "lineage_failed")


class ReplayRefused(Exception):
    """The whole replay is refused before anything is written."""

    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class ReplayInterrupted(Exception):
    """Raised by the fault hooks used to prove restart; committed batches stay."""


@dataclass(frozen=True)
class ReplaySpec:
    tenant_id: str
    window_start: str            # ingested_at >= window_start (ISO-8601 UTC)
    window_end: str              # ingested_at <  window_end
    input_digest: str            # pinned: digest of the input items (see input_digest())
    normalizer_version: str
    schema_versions: tuple[str, ...]
    projection_version: str
    batch_size: int = 50
    approvals: tuple[str, ...] = ()   # approval ids of sanitized inputs a data owner approved for replay

    def input_fingerprint(self) -> str:
        """Everything that decides the output, i.e. all but the target version and batch size."""
        body = {k: v for k, v in asdict(self).items() if k not in ("projection_version", "batch_size")}
        body["schema_versions"] = sorted(body["schema_versions"])
        body["approvals"] = sorted(body["approvals"])
        return sha256(canonical(body))

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


def input_digest(items) -> str:
    """Digest of the replay input, independent of item order. Each item is
    {"source_class": "raw"|"sanitized", "approval_id": str|None, "envelope": {...}}."""
    return sha256(canonical(sorted(canonical(item).decode() for item in items)))


def _keys_at_any_depth(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _keys_at_any_depth(child)
    elif isinstance(value, list):
        for child in value:
            yield from _keys_at_any_depth(child)


def _check_spec(spec, items):
    if not PROJECTION_VERSION_RE.fullmatch(spec.projection_version or ""):
        raise ReplayRefused("projection_version_not_isolated", "target must be a replay-... version, never live")
    if spec.normalizer_version not in AVAILABLE_NORMALIZER_VERSIONS:
        raise ReplayRefused("normalizer_version_unavailable", f"available: {list(AVAILABLE_NORMALIZER_VERSIONS)}")
    if not spec.schema_versions or not set(spec.schema_versions) <= set(SUPPORTED_SCHEMA_VERSIONS):
        raise ReplayRefused("schema_version_unsupported", f"supported: {list(SUPPORTED_SCHEMA_VERSIONS)}")
    start, end = (lineage._parse_utc(spec.window_start), lineage._parse_utc(spec.window_end))
    if start is None or end is None or not start < end:
        raise ReplayRefused("invalid_window", "need ISO-8601 UTC window_start < window_end")
    if not 1 <= spec.batch_size <= MAX_BATCH_SIZE:
        raise ReplayRefused("invalid_batch_size", f"1 to {MAX_BATCH_SIZE}")
    if input_digest(items) != spec.input_digest:
        raise ReplayRefused("input_not_pinned", "the input differs from the pinned input digest")
    return start, end


def _content_digest(envelope):
    """Same content rule as #251/#854: raw, raw reference, normalized value, observed_at, payload schema."""
    return sha256(canonical({k: envelope.get(k) for k in ("raw_value", "raw_ref", "normalized_value", "observed_at", "payload_schema")}))


def plan(spec: ReplaySpec, items):
    """Pure: (statuses, rows) for the spec."""
    start, end = _check_spec(spec, items)
    in_scope = []
    for item in items:
        envelope = item.get("envelope") if isinstance(item, dict) else None
        if not isinstance(envelope, dict) or envelope.get("tenant_id") != spec.tenant_id:
            continue
        ingested = lineage._parse_utc(envelope.get("ingested_at", ""))
        if ingested is None or not start <= ingested < end:
            continue
        raw = envelope.get("raw_value")
        digest = sha256(canonical(raw)) if isinstance(raw, dict) else ""
        in_scope.append(((envelope["ingested_at"], str(envelope.get("source_id")),
                          str(envelope.get("source_record_id")), digest), item))
    in_scope.sort(key=lambda pair: pair[0] + (canonical(pair[1]).decode(),))   # total order: ties never fall back to input order

    statuses, rows, seen = [], [], {}
    fingerprint, approvals = spec.input_fingerprint(), set(spec.approvals)
    for (_, source_id, source_record_id, digest, *_), item in in_scope:
        envelope, key = item["envelope"], f"{source_id}/{source_record_id}"

        def status(value, detail=""):
            statuses.append({"key": key, "raw_sha256": digest, "status": value, "detail": detail})

        if item.get("source_class") not in SOURCE_CLASSES or (
                item["source_class"] == "sanitized" and item.get("approval_id") not in approvals):
            status("sanitized_not_approved")
            continue
        if envelope.get("schema_version") not in spec.schema_versions:
            status("schema_mismatch", f"schema_version {envelope.get('schema_version')!r}")
            continue
        found = CONTROL_KEYS.intersection(_keys_at_any_depth([envelope.get("raw_value"), envelope.get("normalized_value")]))
        if found:
            status("passive_only", f"workload keys {sorted(found)}")
            continue
        content = _content_digest(envelope)
        if key in seen:
            status("duplicate" if seen[key] == content else "conflict",
                   "" if seen[key] == content else "same source record with other content; first in replay order kept")
            continue
        try:
            record_lineage = lineage.build_lineage(envelope)
        except lineage.LineageError as error:
            status("lineage_failed", getattr(error, "code", type(error).__name__))
            continue
        result = normalizer.normalize_record(envelope)
        if not result["ok"]:
            status("normalize_failed", ",".join(e["code"] for e in result["errors"]))
            continue
        seen[key] = content
        # #857 already puts (source_id, source_record_id, raw_digest) under "lineage"; the #858
        # attributable subset (versions, observed_at, ingested_at) goes beside it, redacted of device and tenant.
        projection = dict(result["catalog_projection"], provenance=record_lineage.projection_lineage())
        rows.append({"key": key, "observation": result["observation"], "catalog_projection": projection,
                     "lineage": record_lineage.to_dict(),
                     "replay": {"contract_version": REPLAY_CONTRACT_VERSION, "input_fingerprint": fingerprint,
                                "input_digest": spec.input_digest, "normalizer_version": spec.normalizer_version,
                                "approvals": sorted(spec.approvals), "source_class": item["source_class"],
                                "approval_id": item.get("approval_id")}})
        status("projected")
    return statuses, rows


def output_digest(rows) -> str:
    """Digest of a replay's rows; it does not depend on the projection version they went to."""
    return sha256(canonical(sorted(rows, key=lambda row: row["key"])))


class ProjectionStore:
    """Versioned projection rows plus one checkpoint per version (SQLite reference store).
    Production: per-version projection tables in user_data, written in the same way."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS projection_rows (
            projection_version TEXT NOT NULL, key TEXT NOT NULL, row_json TEXT NOT NULL,
            PRIMARY KEY (projection_version, key))""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS replay_checkpoints (
            projection_version TEXT PRIMARY KEY, spec_json TEXT NOT NULL, input_fingerprint TEXT NOT NULL,
            next_row INTEGER NOT NULL, status TEXT NOT NULL CHECK (status IN ('running', 'complete')))""")

    def checkpoint(self, version):
        row = self.db.execute("SELECT spec_json, input_fingerprint, next_row, status FROM replay_checkpoints "
                              "WHERE projection_version = ?", (version,)).fetchone()
        return None if row is None else {"spec_json": row[0], "input_fingerprint": row[1], "next_row": row[2], "status": row[3]}

    def rows(self, version):
        return [json.loads(r[0]) for r in self.db.execute(
            "SELECT row_json FROM projection_rows WHERE projection_version = ? ORDER BY key", (version,))]

    def versions(self):
        return [r[0] for r in self.db.execute("SELECT DISTINCT projection_version FROM projection_rows ORDER BY 1")]

    def close(self):
        self.db.close()


def replay(spec: ReplaySpec, items, store: ProjectionStore | None, *, dry_run=False,
           stop_after_batches=None, fail_inside_batch=None):
    """Run (or resume) a replay. Returns a report. ``stop_after_batches`` and
    ``fail_inside_batch`` are fault hooks: stop after n committed batches, or raise
    inside batch n after its rows are inserted but before its commit."""
    statuses, rows = plan(spec, items)
    counts = {s: sum(1 for x in statuses if x["status"] == s) for s in STATUSES}
    report = {"projection_version": spec.projection_version, "dry_run": dry_run, "input_digest": spec.input_digest,
              "input_fingerprint": spec.input_fingerprint(), "output_digest": output_digest(rows), "counts": counts,
              "statuses": statuses, "rows_planned": len(rows), "rows_written": 0, "batches_committed": 0,
              "resumed_from_row": 0, "already_complete": False}
    if dry_run:
        return report

    existing = store.checkpoint(spec.projection_version)
    if existing is not None:
        if existing["input_fingerprint"] != spec.input_fingerprint():
            raise ReplayRefused("checkpoint_spec_mismatch", "this projection version belongs to another replay")
        if existing["status"] == "complete":
            report["already_complete"] = True
            return report
        start = existing["next_row"]
    else:
        if store.rows(spec.projection_version):
            raise ReplayRefused("projection_version_not_empty", "rows without a checkpoint")
        store.db.execute("INSERT INTO replay_checkpoints VALUES (?, ?, ?, 0, 'running')",
                         (spec.projection_version, spec.to_json(), spec.input_fingerprint()))
        start = 0
    report["resumed_from_row"] = start

    batch_index = 0
    for offset in range(start, len(rows), spec.batch_size):
        batch = rows[offset:offset + spec.batch_size]
        store.db.execute("BEGIN IMMEDIATE")
        try:
            store.db.executemany("INSERT INTO projection_rows VALUES (?, ?, ?)",
                                 [(spec.projection_version, r["key"], json.dumps(r, sort_keys=True)) for r in batch])
            if fail_inside_batch == batch_index:
                raise ReplayInterrupted(f"fault inside batch {batch_index}")
            store.db.execute("UPDATE replay_checkpoints SET next_row = ? WHERE projection_version = ?",
                             (offset + len(batch), spec.projection_version))
        except BaseException:
            store.db.execute("ROLLBACK")
            raise
        store.db.execute("COMMIT")
        report["rows_written"] += len(batch)
        report["batches_committed"] += 1
        batch_index += 1
        if stop_after_batches is not None and report["batches_committed"] >= stop_after_batches \
                and offset + len(batch) < len(rows):
            raise ReplayInterrupted(f"stopped after {report['batches_committed']} batches")

    store.db.execute("UPDATE replay_checkpoints SET status = 'complete' WHERE projection_version = ?",
                     (spec.projection_version,))
    return report
