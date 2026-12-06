"""Tests for bounded backfill jobs (#909). Synthetic data only.

Covers the testing requirement "Synthetic incremental backfill, cancel/resume
and missing source period" and the acceptance criterion: dry-run counts before
enqueue, resumable progress, default no overwrite of newer observations. Every
case in backfill-jobs-fixtures.json has an explicit expected result and is run
here, against the real #904 durable queue.
"""
import copy
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "backfill_jobs.py"


def load_module(source=None, name="backfill_jobs_909"):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    if source is None:
        spec.loader.exec_module(module)
    else:
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


bj = load_module()
FIXTURE = json.loads((HERE / "backfill-jobs-fixtures.json").read_text())
CASES = {c["name"]: c for c in FIXTURE["cases"]}
EXPECTED = FIXTURE["expected"]
ROLES = {(r["tenant_id"], r["principal_id"]): r["role"] for r in FIXTURE["roles"]}
LATEST = {(o["tenant_id"], o["device_id"], o["source_namespace"], o["field_name"]): o["observed_at"]
          for o in FIXTURE["latest_observations"]}


def expect(case, key):
    value = CASES[case]["expect"][key]
    return EXPECTED[value[1:]] if isinstance(value, str) and value.startswith("=") else value


class FixtureSource:
    """Synthetic history source: returns the fixture's records for a period, or PeriodMissing."""

    def __init__(self, module=bj):
        self.module = module
        self.data = copy.deepcopy(FIXTURE["source"])
        self.fetches = []

    def fetch(self, tenant_id, source_namespace, start, end):
        self.fetches.append(start)
        records = self.data.get(start, "missing")
        if records == "missing" or tenant_id != FIXTURE["approval"]["tenant_id"]:
            raise self.module.PeriodMissing(start)
        return copy.deepcopy(records)

    def make_available(self, start, records):
        self.data[start] = copy.deepcopy(records)


class World:
    def __init__(self, tmp_path, module=bj, **approval_changes):
        self.m = module
        self.approval = module.BackfillApproval(**{**FIXTURE["approval"], **approval_changes})
        self.job = module.BackfillJob(**FIXTURE["job"])
        self.source = FixtureSource(module)
        self.queue = module.durable_queue.DurableQueue(str(tmp_path / "queue.sqlite"), clock=lambda: 1_767_225_600.0)
        self.progress = module.ProgressStore(str(tmp_path / "progress.sqlite"))

    def plan(self, job=None, approval=None):
        return self.m.plan(job or self.job, approval or self.approval, ROLES, self.source, LATEST, self.queue, self.progress)

    def run(self, job=None, report="plan", approval=None, **kwargs):
        job = job or self.job
        dry = self.plan(job, approval) if report == "plan" else report
        return self.m.run(job, approval or self.approval, ROLES, self.source, LATEST, self.queue, self.progress, dry, **kwargs)

    def receipts(self):
        return self.queue.counts()["receipts"]

    def close(self):
        self.queue.close()
        self.progress.close()


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path)
    yield w
    w.close()


def outcome_of(report, source_record_id):
    return [r["outcome"] for p in report["periods"] for r in p["rows"] if r["source_record_id"] == source_record_id]


# --- fixture rules (ST01) -----------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_case_has_an_expected_result():
    assert FIXTURE["synthetic"] is True
    for case in FIXTURE["cases"]:
        assert case.get("run") and case.get("expect"), case["name"]
    assert {"incremental-backfill", "cancel-and-resume", "missing-source-period", "dry-run-counts-before-enqueue",
            "no-overwrite-of-newer-by-default"} <= set(CASES)


# --- acceptance: dry-run counts before enqueue -----------------------------------------------------------
def test_dry_run_counts_before_enqueue(world):
    report = world.plan()
    assert report["counts"] == expect("dry-run-counts-before-enqueue", "counts")
    assert [{"index": p["index"], **({"missing": True} if p["missing"] else
             {"enqueue": sum(r["outcome"] == "enqueue" for r in p["rows"])})} for p in report["periods"]] == EXPECTED["periods"]
    assert world.receipts() == expect("dry-run-counts-before-enqueue", "queue_receipts")
    assert world.progress.state(world.job.job_id) is expect("dry-run-counts-before-enqueue", "job_state")


def test_run_needs_a_dry_run(world):
    with pytest.raises(bj.BackfillRefused) as refused:
        world.run(report=None)
    assert refused.value.reason == expect("run-without-dry-run", "refused")
    assert world.receipts() == expect("run-without-dry-run", "queue_receipts")


def test_run_refuses_a_stale_dry_run(world):
    dry = world.plan()
    world.source.data["2026-01-01T00:00:00Z"].append(
        {"source_record_id": "bf-0099", "device_id": FIXTURE["source"]["2026-01-01T00:00:00Z"][0]["device_id"],
         "field_name": "gpu_model", "observed_at": "2026-01-01T09:00:00Z", "raw_value": {"gpu": "Example GPU"}})
    with pytest.raises(bj.BackfillRefused) as refused:
        world.run(report=dry)
    assert refused.value.reason == expect("stale-dry-run", "refused")
    assert world.receipts() == expect("stale-dry-run", "queue_receipts")


def test_full_run_enqueues_exactly_the_dry_run_counts(world):
    dry = world.plan()
    report = world.run(report=dry)
    assert report["enqueued"] == dry["counts"]["enqueue"] == expect("full-run", "enqueued")
    assert report["state"] == expect("full-run", "state")
    assert report["missing_now"] == expect("full-run", "missing_now")
    assert world.receipts() == expect("full-run", "queue_receipts")


# --- acceptance: default no overwrite of newer observations ------------------------------------------------
def test_no_overwrite_of_newer_by_default(world):
    report = world.plan()
    assert outcome_of(report, "bf-0004") == [expect("no-overwrite-of-newer-by-default", "outcome")]
    world.run(report=report)
    queued = {r[0] for r in world.queue.db.execute("SELECT envelope_id FROM raw_receipts")}
    row = next(r for p in report["periods"] for r in p["rows"] if r["source_record_id"] == "bf-0004")
    assert (row["envelope_id"] in queued) is expect("no-overwrite-of-newer-by-default", "enqueued")


def test_older_than_current_is_enqueued_only_under_an_approval_that_says_so(tmp_path):
    w = World(tmp_path, allow_older_than_current=True)
    report = w.plan()
    assert outcome_of(report, "bf-0004") == [expect("older-than-current-only-with-approval", "outcome")]
    assert report["counts"]["older_than_current_enqueued"] == expect("older-than-current-only-with-approval", "older_than_current_enqueued")
    w.close()


# --- testing requirement: incremental backfill ---------------------------------------------------------------
def test_incremental_backfill(world):
    first = bj.BackfillJob(**FIXTURE["incremental_job"])
    assert world.run(job=first)["enqueued"] == expect("incremental-backfill", "first_enqueued")
    dry = world.plan()
    assert dry["counts"]["already_enqueued"] == expect("incremental-backfill", "second_already_enqueued")
    assert world.run(report=dry)["enqueued"] == expect("incremental-backfill", "second_enqueued")
    assert world.receipts() == expect("incremental-backfill", "queue_receipts")


# --- acceptance: resumable progress; testing requirement: cancel/resume -----------------------------------------
def test_cancel_and_resume(world):
    report = world.run(on_period_done=lambda index: world.progress.cancel(world.job.job_id) if index == 0 else None)
    assert report["state"] == expect("cancel-and-resume", "state_after_cancel")
    assert sorted(i for i, (s, _) in world.progress.periods(world.job.job_id).items() if s == "done") == \
           expect("cancel-and-resume", "done_after_cancel")
    resumed = world.run()
    assert resumed["resumed"] is True
    assert sorted(resumed["periods_done_now"] + resumed["missing_now"]) == expect("cancel-and-resume", "resumed_periods")
    assert world.receipts() == expect("cancel-and-resume", "queue_receipts")


def test_crash_after_enqueue_before_checkpoint_resumes_without_duplicates(world):
    with pytest.raises(bj.BackfillInterrupted):
        world.run(fail_after_enqueue_in_period=1)
    assert world.receipts() == expect("crash-after-enqueue-before-checkpoint", "receipts_after_fault")
    assert 1 not in world.progress.periods(world.job.job_id)
    replanned = world.plan()
    assert replanned["pending_periods"] == [1, 2, 3]
    assert {r["outcome"] for r in replanned["periods"][0]["rows"] if r["source_record_id"] in ("bf-0005", "bf-0006")} == \
           {expect("crash-after-enqueue-before-checkpoint", "period_1_outcome_on_resume")}
    world.run()
    assert world.receipts() == expect("crash-after-enqueue-before-checkpoint", "queue_receipts")


def test_progress_survives_a_new_connection(tmp_path):
    w = World(tmp_path)
    w.run(on_period_done=lambda index: w.progress.cancel(w.job.job_id) if index == 1 else None)
    w.close()
    again = World(tmp_path)
    resumed = again.run()
    assert resumed["resumed"] is True and resumed["periods_done_now"] == [3] and resumed["missing_now"] == [2]
    assert again.receipts() == EXPECTED["queue_receipts"]
    again.close()


def test_resume_with_another_job_definition_is_refused(world):
    world.run(on_period_done=lambda index: world.progress.cancel(world.job.job_id) if index == 0 else None)
    with pytest.raises(bj.BackfillRefused) as refused:
        world.run(job=replace(world.job, period_seconds=43200))
    assert refused.value.reason == expect("job-definition-changed-on-resume", "refused")


# --- testing requirement: missing source period ----------------------------------------------------------------
def test_missing_source_period_is_recorded_not_skipped(world):
    report = world.run()
    assert world.progress.periods(world.job.job_id)[2][0] == expect("missing-source-period", "period_2_status")
    assert report["state"] == expect("missing-source-period", "state")


def test_missing_period_is_retried_later_and_only_it(world):
    world.run()
    world.source.make_available("2026-01-03T00:00:00Z", FIXTURE["missing_period_later_available"])
    world.source.fetches.clear()
    dry = world.plan()
    assert dry["pending_periods"] == [2] and world.source.fetches == ["2026-01-03T00:00:00Z"]
    report = world.run(report=dry)
    assert report["periods_done_now"] == expect("missing-period-retried-later", "retried_periods")
    assert report["enqueued"] == expect("missing-period-retried-later", "enqueued")
    assert report["state"] == expect("missing-period-retried-later", "state")
    assert world.receipts() == expect("missing-period-retried-later", "queue_receipts")
    again = world.run()
    assert again["already_complete"] is expect("completed-job-not-rerun", "already_complete")
    assert again["enqueued"] == expect("completed-job-not-rerun", "enqueued")


# --- bounds (negative controls) -----------------------------------------------------------------------------
@pytest.mark.parametrize("case, approval_changes, job_changes", [
    ("member-approval-refused", {"approved_by": FIXTURE["roles"][1]["principal_id"]}, {}),
    ("window-outside-approval-refused", {}, {"window_end": "2026-01-06T00:00:00Z"}),
    ("volume-over-approval-refused", {"max_records": 5, "max_records_per_period": 5}, {}),
    ("period-ceiling-refused", {"max_records_per_period": 1}, {}),
])
def test_bounds(tmp_path, case, approval_changes, job_changes):
    w = World(tmp_path, **approval_changes)
    with pytest.raises(bj.BackfillRefused) as refused:
        w.run(job=replace(w.job, **job_changes))
    assert refused.value.reason == expect(case, "refused")
    assert w.receipts() == 0 and w.progress.state(w.job.job_id) is None
    w.close()


def test_cumulative_volume_bound_across_runs(tmp_path):
    w = World(tmp_path, max_records=6, max_records_per_period=6)
    assert w.run()["enqueued"] == 6
    w.source.make_available("2026-01-03T00:00:00Z", FIXTURE["missing_period_later_available"])
    with pytest.raises(bj.BackfillRefused) as refused:
        w.run()
    assert refused.value.reason == expect("cumulative-volume-bound", "refused")
    assert w.receipts() == expect("cumulative-volume-bound", "queue_receipts")
    w.close()


def test_cumulative_bound_spans_jobs_under_one_approval(tmp_path):
    w = World(tmp_path, max_records=5, max_records_per_period=5)
    assert w.run(job=bj.BackfillJob(**FIXTURE["incremental_job"]))["enqueued"] == 4
    with pytest.raises(bj.BackfillRefused) as refused:              # 4 used + 2 planned > 5
        w.run()
    assert refused.value.reason == "exceeds_approved_volume"
    w.close()


def test_every_queued_message_has_its_payload(world):
    world.run()
    receipts = world.queue.db.execute("SELECT envelope_id, tenant_id, device_id, raw_sha256 FROM raw_receipts").fetchall()
    assert len(receipts) == expect("every-queued-message-has-its-payload", "payloads")
    for envelope_id, tenant_id, device_id, raw_sha256 in receipts:
        payload = world.progress.payload(envelope_id)
        assert payload is not None and (payload["tenant_id"], payload["device_id"]) == (tenant_id, device_id)
        assert bj.sha256(bj.canonical(payload["raw_value"])) == "sha256:" + raw_sha256
        assert bj.envelope_id(world.approval, {k: payload[k] for k in ("source_record_id", "raw_value")})[0] == envelope_id


def test_only_the_approved_tenant_is_enqueued(world):
    world.run()
    tenants = sorted({r[0] for r in world.queue.db.execute("SELECT tenant_id FROM raw_receipts")})
    assert tenants == expect("other-tenant-untouched", "queue_tenants")


def test_envelope_ids_are_the_859_tenant_scoped_keys():
    approval = bj.BackfillApproval(**FIXTURE["approval"])
    record = FIXTURE["source"]["2026-01-01T00:00:00Z"][0]
    eid, binding = bj.envelope_id(approval, record)
    other_tenant = replace(approval, tenant_id="e2b94a17-6c03-4d58-8a7f-51c9d0e3b726")
    assert eid == bj.envelope_id(approval, copy.deepcopy(record))[0]
    assert eid != bj.envelope_id(other_tenant, record)[0]
    assert binding.idempotency_key.startswith(approval.tenant_id) or approval.tenant_id in binding.idempotency_key


# --- negative controls: each guard, removed, changes the result -------------------------------------------------
MUTATIONS = [
    ('        elif current is not None and observed < _utc(current) and not approval.allow_older_than_current:\n',
     '        elif False:\n', "newer"),
    ('    if current["plan_digest"] != dry_run_report["plan_digest"]:\n', '    if False:\n', "stale"),
    ('        if progress.state(job.job_id) == "cancelled":\n            report["state"] = "cancelled"\n            return report\n',
     '', "cancel"),
    ("    return {i for i in range(len(periods(job))) if done.get(i, (\"\",))[0] != \"done\"}\n",
     "    return set(range(len(periods(job))))\n", "resume"),
    ('        if period["missing"]:\n            progress.db.execute("INSERT OR REPLACE INTO backfill_periods VALUES (?, ?, \'missing\', 0)",\n',
     '        if period["missing"]:\n            progress.db.execute("INSERT OR REPLACE INTO backfill_periods VALUES (?, ?, \'done\', 0)",\n', "missing"),
    ('    if not (a_start <= j_start and j_end <= a_end):\n', '    if False:\n', "window"),
    ("    if used + counts[\"enqueue\"] > approval.max_records:\n", "    if counts[\"enqueue\"] > approval.max_records:\n", "cumulative"),
]


@pytest.mark.parametrize("old, new, label", MUTATIONS, ids=[m[2] for m in MUTATIONS])
def test_negative_control(tmp_path, old, new, label):
    source = MODULE.read_text()
    assert source.count(old) == 1, old
    mutant = load_module(source.replace(old, new), name=f"backfill_jobs_909_mutant_{label}")
    w = World(tmp_path, module=mutant)
    try:
        if label == "newer":
            assert outcome_of(w.plan(), "bf-0004") == ["enqueue"]
        elif label == "stale":
            dry = w.plan()
            w.source.data["2026-01-01T00:00:00Z"].append(dict(FIXTURE["source"]["2026-01-01T00:00:00Z"][0], source_record_id="bf-0099"))
            w.run(report=dry)                                            # no refusal: enqueues counts the owner never saw
            assert w.receipts() != dry["counts"]["enqueue"]
        elif label == "cancel":
            report = w.run(on_period_done=lambda i: w.progress.cancel(w.job.job_id) if i == 0 else None)
            assert sorted(i for i, (s, _) in w.progress.periods(w.job.job_id).items() if s == "done") != [0]
        elif label == "resume":
            w.run(on_period_done=lambda i: w.progress.cancel(w.job.job_id) if i == 0 else None)
            dry = w.m.plan(w.job, w.approval, ROLES, w.source, LATEST, w.queue, w.progress)
            report = w.run(report=dry)
            assert 0 in report["periods_done_now"]                        # redoes a period already done
        elif label == "missing":
            report = w.run()
            assert report["state"] == "complete"                          # a gap reported as complete
        elif label == "cumulative":
            w.close()
            (tmp_path / "c").mkdir()
            w = World(tmp_path / "c", module=mutant, max_records=6, max_records_per_period=6)
            w.run()
            w.source.make_available("2026-01-03T00:00:00Z", FIXTURE["missing_period_later_available"])
            w.run()
            assert w.receipts() == 7                                      # the approved ceiling of 6 is exceeded
        elif label == "window":
            w.run(job=replace(w.job, window_end="2026-01-06T00:00:00Z"))
            assert w.progress.state(w.job.job_id) is not None
    finally:
        w.close()


def test_contract_names_every_case_and_the_path_mapping():
    contract = (bj.ROOT / "docs/architecture/contracts/e12-17-backfill-jobs.md").read_text()
    assert "`tests/fixtures/uad/e12/backfill/jobs/`" in contract and "`tests/contracts/uad/e12/backfill/jobs/`" in contract
    for case in FIXTURE["cases"]:
        assert f"`{case['name']}`" in contract, case["name"]


def test_unique_basenames():
    for filename in ("backfill_jobs.py", "test_ingest_backfill_jobs.py", "backfill-jobs-fixtures.json", "e12-17-backfill-jobs.md"):
        found = [p for p in bj.ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)
