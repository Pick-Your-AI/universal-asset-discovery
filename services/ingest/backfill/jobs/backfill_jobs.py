"""Bounded backfill jobs: owner-approved tenant and time window, checkpointed (UAD-E12-WP17-T01, #909).

Contract: docs/architecture/contracts/e12-17-backfill-jobs.md.
Standard library only (Python 3.12+) plus the repo's stdlib-only packages.
Builds on, without changing them:
  - #908 replay (services/ingest/replay/history/): the same pinning idea; a
    backfill brings source history INTO ingestion, a replay re-projects what is
    already there. A backfill never writes projections.
  - #904 durable queue (services/ingest/queue/durable/): records are enqueued
    with its idempotent enqueue (same envelope id and content -> same message)
  - #859 idempotency (services/ingest/dedup/idempotency/): the tenant-scoped
    idempotency key and canonical payload digest of every record

Rules:
1. Bounded. A job runs only under a BackfillApproval made by a tenant owner: one
   tenant, one source namespace, a time window, a record ceiling and a per-period
   ceiling. The job's window must lie inside the approved window.
2. Dry run first. plan() fetches every period still to do and counts what would
   happen, writing nothing. run() needs that dry-run report and refuses if the plan
   has changed since (the counts the owner saw are the counts that get enqueued).
   A resume has its own dry run, of its pending periods.
3. No overwrite of newer observations by default. A record older than the latest
   observation already held for the same (tenant, device, source namespace,
   field) is skipped as ``newer_exists``. Only an approval with
   ``allow_older_than_current`` enqueues it, and the report counts it.
4. Resumable. Progress is kept per period in SQLite. Each record is stored (its
   payload, keyed by envelope id) before it is enqueued: the queue carries
   identifiers only (#904). The approval's record ceiling counts every record stored
   under it, across jobs, resumes and retries. A period is marked done
   after its records are enqueued. After a crash between the two, the resumed run
   re-plans that period: its records are already in the queue (``already_enqueued``)
   and are not enqueued again; were they, the queue's idempotent enqueue would
   return the same messages.
5. Cancel and resume. cancel() takes effect at the next period boundary; run()
   on a cancelled job resumes at the first period not done.
6. Missing source period. If the source has no data retained for a period, the
   period is marked ``missing`` (never silently done), the job ends as
   ``complete_with_gaps``, and a later run retries only the missing periods.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import uuid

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


idempotency = _load("backfill_jobs_ingest_idempotency_859", "services/ingest/dedup/idempotency/ingest_idempotency.py")
durable_queue = _load("backfill_jobs_durable_queue_904", "services/ingest/queue/durable/durable_queue.py")

BACKFILL_CONTRACT_VERSION = "1.0.0"
ENVELOPE_NAMESPACE = uuid.UUID("6f1c2b7e-4a90-4d2e-9b31-e12170000909")
APPROVER_ROLE = "owner"
MAX_PERIODS = 366                 # provisional, not measured
MAX_RECORDS_CEILING = 1_000_000   # provisional, not measured
OUTCOMES = ("enqueue", "already_enqueued", "newer_exists", "duplicate_in_source", "outside_period")


class BackfillRefused(Exception):
    """Refused before anything is enqueued."""

    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class PeriodMissing(Exception):
    """Raised by a source that has no data retained for the requested period."""


class BackfillInterrupted(Exception):
    """Fault hook used to prove resume; periods already marked done stay done."""


@dataclass(frozen=True)
class BackfillApproval:
    approval_id: str
    tenant_id: str
    approved_by: str
    source_namespace: str
    window_start: str                 # ISO-8601 UTC, inclusive
    window_end: str                   # exclusive
    max_records: int
    max_records_per_period: int
    allow_older_than_current: bool = False


@dataclass(frozen=True)
class BackfillJob:
    job_id: str
    approval_id: str
    window_start: str
    window_end: str
    period_seconds: int = 86400


def _utc(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return parsed if parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0) else None


def _iso(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def periods(job):
    start, end = _utc(job.window_start), _utc(job.window_end)
    step, out = timedelta(seconds=job.period_seconds), []
    while start < end:
        out.append((start, min(start + step, end)))
        start += step
    return out


def check(job, approval, roles):
    """Refuse a job that is not covered by an owner's approval."""
    if roles.get((approval.tenant_id, approval.approved_by)) != APPROVER_ROLE:
        raise BackfillRefused("approval_not_by_owner", "a backfill needs a tenant owner's approval")
    if job.approval_id != approval.approval_id:
        raise BackfillRefused("approval_mismatch")
    a_start, a_end, j_start, j_end = (_utc(v) for v in (approval.window_start, approval.window_end,
                                                         job.window_start, job.window_end))
    if None in (a_start, a_end, j_start, j_end) or not (a_start < a_end and j_start < j_end):
        raise BackfillRefused("invalid_window", "ISO-8601 UTC, start before end")
    if not (a_start <= j_start and j_end <= a_end):
        raise BackfillRefused("window_outside_approval")
    if not 0 < approval.max_records <= MAX_RECORDS_CEILING or not 0 < approval.max_records_per_period <= approval.max_records:
        raise BackfillRefused("invalid_ceiling")
    if job.period_seconds <= 0 or len(periods(job)) > MAX_PERIODS:
        raise BackfillRefused("too_many_periods", f"at most {MAX_PERIODS}")


def envelope_id(approval, record):
    """Deterministic envelope id from the #859 tenant-scoped key and payload digest."""
    binding = idempotency.bind(idempotency.AuthenticatedNamespace(approval.tenant_id, approval.source_namespace),
                               record["source_record_id"], record["raw_value"])
    return str(uuid.uuid5(ENVELOPE_NAMESPACE, binding.idempotency_key + "\x1f" + binding.payload_digest)), binding


def _period_plan(approval, start, end, records, latest, queued):
    """Outcome of every record of one period, in a stable order."""
    rows, seen = [], set()
    for record in sorted(records, key=lambda r: (r["observed_at"], r["source_record_id"], canonical(r["raw_value"]))):
        eid, binding = envelope_id(approval, record)
        observed = _utc(record["observed_at"])
        current = latest.get((approval.tenant_id, record["device_id"], approval.source_namespace, record["field_name"]))
        if observed is None or not start <= observed < end:
            outcome = "outside_period"
        elif eid in seen:
            outcome = "duplicate_in_source"
        elif eid in queued:
            outcome = "already_enqueued"
        elif current is not None and observed < _utc(current) and not approval.allow_older_than_current:
            outcome = "newer_exists"
        else:
            outcome = "enqueue"
        seen.add(eid)
        envelope = {"tenant_id": approval.tenant_id, "source_namespace": approval.source_namespace,
                    "idempotency_key": binding.idempotency_key, **record}
        rows.append({"envelope_id": eid, "envelope": envelope, "device_id": record["device_id"],
                     "source_record_id": record["source_record_id"],
                     "raw_sha256": binding.payload_digest.removeprefix("sha256:"), "outcome": outcome,
                     "older_than_current": current is not None and observed is not None and observed < _utc(current)})
    return rows


def _queued_ids(queue):
    return {r[0] for r in queue.db.execute("SELECT envelope_id FROM raw_receipts")}


def pending_periods(job, progress):
    """Indexes of periods not done yet (all of them for a job never started)."""
    done = progress.periods(job.job_id) if progress is not None else {}
    return {i for i in range(len(periods(job))) if done.get(i, ("",))[0] != "done"}


def plan(job, approval, roles, source, latest, queue, progress=None):
    """Dry run: fetch every period still to do and count outcomes. Writes nothing.

    With ``progress``, a job already started is planned for its pending periods only
    (the dry run of a resume)."""
    check(job, approval, roles)
    only_periods = pending_periods(job, progress)
    queued, report = _queued_ids(queue), []
    for index, (start, end) in enumerate(periods(job)):
        if index not in only_periods:
            continue
        try:
            records = source.fetch(approval.tenant_id, approval.source_namespace, _iso(start), _iso(end))
        except PeriodMissing:
            report.append({"index": index, "start": _iso(start), "end": _iso(end), "missing": True, "rows": []})
            continue
        report.append({"index": index, "start": _iso(start), "end": _iso(end), "missing": False,
                       "rows": _period_plan(approval, start, end, records, latest, queued)})
    counts = {o: sum(1 for p in report for r in p["rows"] if r["outcome"] == o) for o in OUTCOMES}
    counts["missing_periods"] = sum(1 for p in report if p["missing"])
    counts["older_than_current_enqueued"] = sum(1 for p in report for r in p["rows"]
                                                if r["outcome"] == "enqueue" and r["older_than_current"])
    for p in report:
        if sum(r["outcome"] == "enqueue" for r in p["rows"]) > approval.max_records_per_period:
            raise BackfillRefused("exceeds_period_ceiling", f"period {p['index']}")
    # Cumulative over every job and run under this approval: records already stored for it,
    # not counting those this plan would (re)enqueue (a crash between payload and enqueue).
    planned = {r["envelope_id"] for p in report for r in p["rows"] if r["outcome"] == "enqueue"}
    used = len(progress.approval_payload_ids(approval.approval_id) - planned) if progress is not None else 0
    counts["approval_used_before"] = used
    if used + counts["enqueue"] > approval.max_records:
        raise BackfillRefused("exceeds_approved_volume", f"{used} + {counts['enqueue']} > {approval.max_records}")
    digest = sha256(canonical({"job": asdict(job), "approval": asdict(approval), "periods": report, "used": used}))
    return {"job_id": job.job_id, "dry_run": True, "plan_digest": digest, "counts": counts, "periods": report,
            "pending_periods": sorted(only_periods)}


class ProgressStore:
    """Job state and per-period progress (SQLite reference store)."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS backfill_jobs (
            job_id TEXT PRIMARY KEY, job_json TEXT NOT NULL, approval_json TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('running', 'cancelled', 'complete', 'complete_with_gaps')));
        CREATE TABLE IF NOT EXISTS backfill_periods (
            job_id TEXT NOT NULL REFERENCES backfill_jobs (job_id), period_index INTEGER NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('done', 'missing')), enqueued INTEGER NOT NULL,
            PRIMARY KEY (job_id, period_index));
        CREATE TABLE IF NOT EXISTS backfill_payloads (
            envelope_id TEXT PRIMARY KEY, approval_id TEXT NOT NULL, job_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL, raw_sha256 TEXT NOT NULL, envelope_json TEXT NOT NULL);""")

    def state(self, job_id):
        row = self.db.execute("SELECT state FROM backfill_jobs WHERE job_id = ?", (job_id,)).fetchone()
        return None if row is None else row[0]

    def periods(self, job_id):
        return {i: (s, n) for i, s, n in self.db.execute(
            "SELECT period_index, status, enqueued FROM backfill_periods WHERE job_id = ?", (job_id,))}

    def approval_payload_ids(self, approval_id):
        return {r[0] for r in self.db.execute("SELECT envelope_id FROM backfill_payloads WHERE approval_id = ?", (approval_id,))}

    def payload(self, envelope_id):
        row = self.db.execute("SELECT envelope_json FROM backfill_payloads WHERE envelope_id = ?", (envelope_id,)).fetchone()
        return None if row is None else json.loads(row[0])

    def cancel(self, job_id):
        if self.state(job_id) != "running":
            raise BackfillRefused("not_running", f"job is {self.state(job_id)}")
        self.db.execute("UPDATE backfill_jobs SET state = 'cancelled' WHERE job_id = ?", (job_id,))

    def close(self):
        self.db.close()


def run(job, approval, roles, source, latest, queue, progress, dry_run_report, *, on_period_done=None,
        fail_after_enqueue_in_period=None):
    """Enqueue the approved backfill, or resume it. Returns a report.

    ``dry_run_report`` must be plan(..., progress) for the same job and its pending
    periods, and must still match: a resume needs its own dry run.
    ``on_period_done(index)`` is called after each period is checkpointed (tests use it
    to cancel); ``fail_after_enqueue_in_period`` raises after a period's records are
    enqueued but before its checkpoint, to prove resume is idempotent.
    """
    check(job, approval, roles)
    state = progress.state(job.job_id)
    if state in ("complete",):
        return {"job_id": job.job_id, "state": state, "enqueued": 0, "periods_done_now": [], "already_complete": True}
    if state is not None:
        stored = progress.db.execute("SELECT job_json, approval_json FROM backfill_jobs WHERE job_id = ?",
                                     (job.job_id,)).fetchone()
        if stored != (json.dumps(asdict(job), sort_keys=True), json.dumps(asdict(approval), sort_keys=True)):
            raise BackfillRefused("job_definition_changed")
    pending = pending_periods(job, progress)

    if dry_run_report is None or dry_run_report.get("job_id") != job.job_id:
        raise BackfillRefused("dry_run_required", "run plan() and review its counts first")
    current = plan(job, approval, roles, source, latest, queue, progress)
    if current["plan_digest"] != dry_run_report["plan_digest"]:
        raise BackfillRefused("dry_run_stale", "the source, current observations or progress changed since the dry run")
    if state is None:
        progress.db.execute("INSERT INTO backfill_jobs VALUES (?, ?, ?, 'running')",
                            (job.job_id, json.dumps(asdict(job), sort_keys=True), json.dumps(asdict(approval), sort_keys=True)))
    else:
        progress.db.execute("UPDATE backfill_jobs SET state = 'running' WHERE job_id = ?", (job.job_id,))

    report = {"job_id": job.job_id, "state": None, "enqueued": 0, "periods_done_now": [], "missing_now": [],
              "resumed": state is not None, "already_complete": False}
    for period in current["periods"]:
        if period["index"] not in pending:
            continue
        if progress.state(job.job_id) == "cancelled":
            report["state"] = "cancelled"
            return report
        if period["missing"]:
            progress.db.execute("INSERT OR REPLACE INTO backfill_periods VALUES (?, ?, 'missing', 0)",
                                (job.job_id, period["index"]))
            report["missing_now"].append(period["index"])
            continue
        count = 0
        for row in period["rows"]:
            if row["outcome"] == "enqueue":
                # The queue carries identifiers only (#904); the record itself is stored first,
                # keyed by envelope id, so every queued message has its payload.
                progress.db.execute("INSERT OR IGNORE INTO backfill_payloads VALUES (?, ?, ?, ?, ?, ?)",
                                    (row["envelope_id"], approval.approval_id, job.job_id, approval.tenant_id,
                                     row["raw_sha256"], json.dumps(row["envelope"], sort_keys=True)))
                queue.enqueue(row["envelope_id"], approval.tenant_id, row["device_id"], approval.source_namespace,
                              row["raw_sha256"])
                count += 1
        if fail_after_enqueue_in_period == period["index"]:
            raise BackfillInterrupted(f"after enqueue, before checkpoint of period {period['index']}")
        progress.db.execute("INSERT OR REPLACE INTO backfill_periods VALUES (?, ?, 'done', ?)",
                            (job.job_id, period["index"], count))
        report["enqueued"] += count
        report["periods_done_now"].append(period["index"])
        if on_period_done is not None:
            on_period_done(period["index"])

    final = progress.periods(job.job_id)
    state = "complete" if all(final.get(i, ("",))[0] == "done" for i in range(len(periods(job)))) else "complete_with_gaps"
    if progress.state(job.job_id) == "cancelled":
        state = "cancelled"
    progress.db.execute("UPDATE backfill_jobs SET state = ? WHERE job_id = ?", (state, job.job_id))
    report["state"] = state
    return report
