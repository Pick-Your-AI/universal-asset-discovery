"""Offline stdlib-only contract verification suite for UAD-E12-WP17-T01-ST02 (#936).

Executes all contract checks for ``docs/architecture/contracts/e12-17-backfill-jobs.md``
against both:
- the sibling ``UAD-E12-WP17-T01-ST01`` (#935) synthetic fixtures and negative
  controls (``tests/fixtures/uad/e12/backfill/jobs/``), and
- the parent ``UAD-E12-WP17-T01`` (#909) implementation and fixture
  (``services/ingest/backfill/jobs/backfill_jobs.py`` and
  ``services/ingest/backfill/jobs/backfill-jobs-fixtures.json``), wired to the
  #904 durable queue (``services/ingest/queue/durable/durable_queue.py``) and
  #859 idempotency module (``services/ingest/dedup/idempotency/ingest_idempotency.py``).

Package-specific invariant verified:
  Dry-run counts before enqueue, resumable progress, default no overwrite of
  newer observations.

Python 3.12+ standard library only (plus pytest test runner), 100% offline,
zero network, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP17-T01-ST02.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP17-T01.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-17-backfill-jobs.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

PARENT_DIR = ROOT / "services" / "ingest" / "backfill" / "jobs"
BACKFILL_MODULE_PATH = PARENT_DIR / "backfill_jobs.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "backfill-jobs-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_ingest_backfill_jobs.py"

DURABLE_QUEUE_PATH = ROOT / "services" / "ingest" / "queue" / "durable" / "durable_queue.py"
IDEMPOTENCY_PATH = ROOT / "services" / "ingest" / "dedup" / "idempotency" / "ingest_idempotency.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "backfill" / "jobs"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp17_st01_backfill.py"

PACKAGE_INVARIANT = (
    "Dry-run counts before enqueue, resumable progress, default no overwrite of newer observations"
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
        "capability_id": "UNEXERCISED-POSTGRES-USER-DATA-RLS",
        "area": "docs/architecture/contracts/e12-17-backfill-jobs.md#11-open-items",
        "verified_offline": False,
        "detail": (
            "ProgressStore and DurableQueue run against local SQLite files; live PostgreSQL "
            "user_data raw-envelope writes, backfill progress tables, Row-Level Security (RLS), "
            "and cross-table transaction atomicity are unexercised offline."
        ),
    },
    {
        "capability_id": "UNEXERCISED-LIVE-OBSERVATION-AND-MEMBERSHIP-SERVICES",
        "area": "backfill_jobs.plan(roles=..., latest=...)",
        "verified_offline": False,
        "detail": (
            "Owner role bindings and held latest_observations are passed as static in-memory "
            "dicts; live membership service lookups, observation-store queries, and concurrent "
            "held-observation updates during job execution are unexercised."
        ),
    },
    {
        "capability_id": "UNEXERCISED-LIVE-COLLECTOR-HISTORY-ADAPTERS",
        "area": "source.fetch(tenant_id, source_namespace, start, end)",
        "verified_offline": False,
        "detail": (
            "History source reads are served by offline synthetic FixtureSource objects; "
            "real BOINC/Folding@home collector history exports, pagination, and network "
            "transport are unexercised."
        ),
    },
    {
        "capability_id": "UNEXERCISED-DOWNSTREAM-QUEUE-CONSUMPTION-AND-REPLAY",
        "area": "services/ingest/queue/durable/durable_queue.py & services/ingest/replay/history/",
        "verified_offline": False,
        "detail": (
            "Backfill verifies transactional enqueue into raw_receipts/outbox and "
            "backfill_payloads, while downstream lease/ack/nack/apply_once/requeue_dead "
            "consumption, #908 projection replay, and #904 multi-tenant fairness pacing are "
            "unexercised in this contract suite."
        ),
    },
    {
        "capability_id": "UNEXERCISED-PROVISIONAL-SCALE-CEILINGS",
        "area": "backfill_jobs.MAX_PERIODS=366 / MAX_RECORDS_CEILING=1_000_000",
        "verified_offline": False,
        "detail": (
            "ST01 and parent fixtures exercise 4 daily periods and up to 7 records (plus "
            "too_many_periods rejection at period_seconds=60); full 366-period and "
            "1,000,000-record throughput, latency, and memory envelopes are unmeasured."
        ),
    },
    {
        "capability_id": "UNEXERCISED-ST01-ADDITIONAL-EDGE-CONTROLS",
        "area": "tests/fixtures/uad/e12/backfill/jobs/negative-controls.json",
        "verified_offline": False,
        "detail": (
            "ST01 negative-controls.json does not include invalid_ceiling (<=0 or >ceiling), "
            "period_seconds<=0, malformed observed_at->outside_period, approval-definition "
            "change on resume, or cancel-on-final-period; these are covered via isolated "
            "synthetic probes in this ST02 suite without mutating ST01 fixtures."
        ),
    },
    {
        "capability_id": "UNEXERCISED-MULTI-PROCESS-CONCURRENCY-AND-PASSIVE-OPT-IN",
        "area": "prompts/work-items/UAD-E12-WP17-T01-ST02.md",
        "verified_offline": False,
        "detail": (
            "Multi-process worker lock contention on SQLite/Postgres and passive-discovery "
            "compute opt-in gating are outside the offline single-process contract scope."
        ),
    },
)


def _load_module(name: str, path: Path = BACKFILL_MODULE_PATH, source_override: str | None = None) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec."""
    if source_override is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source_override is None:
        spec.loader.exec_module(mod)
    else:
        exec(compile(source_override, str(path), "exec"), mod.__dict__)
    return mod


bj = _load_module("e12_wp17_st02_backfill_jobs")

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_CASES: dict[str, dict[str, Any]] = {c["name"]: c for c in PARENT_FIXTURE_DATA["cases"]}


def _offline_guard():
    return (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline-only: no sockets")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline-only: no network")
        ),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("offline-only: no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("offline-only: no subprocess")),
    )


class FixtureSource:
    """Synthetic history source returning fixture periods or raising PeriodMissing."""

    def __init__(self, fixture_data: dict[str, Any], module: Any = bj) -> None:
        self.fixture_data = fixture_data
        self.module = module
        self.data: dict[str, Any] = copy.deepcopy(fixture_data["source"])
        self.fetches: list[str] = []

    def fetch(self, tenant_id: str, source_namespace: str, start: str, _end: str) -> list[dict[str, Any]]:
        self.fetches.append(start)
        records = self.data.get(start, "missing")
        if (
            records == "missing"
            or tenant_id != self.fixture_data["approval"]["tenant_id"]
            or source_namespace != self.fixture_data["approval"]["source_namespace"]
        ):
            raise self.module.PeriodMissing(start)
        return copy.deepcopy(records)

    def make_available(self, start: str, records: list[dict[str, Any]]) -> None:
        self.data[start] = copy.deepcopy(records)


class BackfillHarness:
    """Isolated offline test harness combining ProgressStore and DurableQueue."""

    def __init__(
        self,
        tmp_path: Path,
        fixture_data: dict[str, Any] = ST01_CASES_DATA,
        module: Any = bj,
        approval_overrides: dict[str, Any] | None = None,
        job_overrides: dict[str, Any] | None = None,
        roles_override: dict[tuple[str, str], str] | None = None,
        latest_override: dict[tuple[str, str, str, str], str] | None = None,
    ) -> None:
        self.m = module
        self.tmp_path = tmp_path
        self.fixture_data = fixture_data
        self.roles: dict[tuple[str, str], str] = (
            dict(roles_override)
            if roles_override is not None
            else {(r["tenant_id"], r["principal_id"]): r["role"] for r in fixture_data["roles"]}
        )
        self.latest: dict[tuple[str, str, str, str], str] = (
            dict(latest_override)
            if latest_override is not None
            else {
                (o["tenant_id"], o["device_id"], o["source_namespace"], o["field_name"]): o["observed_at"]
                for o in fixture_data["latest_observations"]
            }
        )
        self.approval = module.BackfillApproval(**{**fixture_data["approval"], **(approval_overrides or {})})
        self.job = module.BackfillJob(**{**fixture_data["job"], **(job_overrides or {})})
        self.source = FixtureSource(fixture_data, module)
        self.queue = module.durable_queue.DurableQueue(
            str(tmp_path / "queue.sqlite"),
            clock=lambda: 1_770_000_000.0,
        )
        self.progress = module.ProgressStore(str(tmp_path / "progress.sqlite"))

    def plan(self, job: Any = None, approval: Any = None) -> dict[str, Any]:
        return self.m.plan(
            job or self.job,
            approval or self.approval,
            self.roles,
            self.source,
            self.latest,
            self.queue,
            self.progress,
        )

    def run(
        self,
        job: Any = None,
        report: Any = "plan",
        approval: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        target_job = job or self.job
        target_approval = approval or self.approval
        dry = self.plan(target_job, target_approval) if report == "plan" else report
        return self.m.run(
            target_job,
            target_approval,
            self.roles,
            self.source,
            self.latest,
            self.queue,
            self.progress,
            dry,
            **kwargs,
        )

    def reopen_progress(self) -> None:
        self.progress.close()
        self.progress = self.m.ProgressStore(str(self.tmp_path / "progress.sqlite"))

    def receipts(self) -> int:
        return self.queue.counts()["receipts"]

    def outbox_count(self) -> int:
        return self.queue.db.execute("SELECT count(*) FROM outbox").fetchone()[0]

    def payload_count(self) -> int:
        return self.progress.db.execute("SELECT count(*) FROM backfill_payloads").fetchone()[0]

    def close(self) -> None:
        self.queue.close()
        self.progress.close()


def _row_for_record(report: dict[str, Any], source_record_id: str) -> dict[str, Any]:
    matches = [
        row
        for period in report["periods"]
        for row in period["rows"]
        if row["source_record_id"] == source_record_id
    ]
    assert len(matches) == 1, (source_record_id, matches)
    return matches[0]


def _execute_st01_case(tmp_path: Path, case: dict[str, Any]) -> None:
    """Execute one ST01 fixture case against backfill_jobs + DurableQueue."""
    op = case["operation"]
    expected = case["expected"]

    if op == "dry_run_plan":
        h = BackfillHarness(tmp_path)
        try:
            report = h.plan()
            assert report["dry_run"] is True
            assert report["counts"] == expected["counts"]
            period_summary = [
                {
                    "index": p["index"],
                    **({"missing": True} if p["missing"] else {"enqueue": sum(r["outcome"] == "enqueue" for r in p["rows"])}),
                }
                for p in report["periods"]
            ]
            assert period_summary == expected["periods"]
            assert h.receipts() == expected["queue_receipts"]
            assert h.outbox_count() == expected["queue_receipts"]
            assert h.payload_count() == expected["queue_receipts"]
            assert h.progress.state(h.job.job_id) is expected["job_state"]
        finally:
            h.close()

    elif op == "full_run":
        h = BackfillHarness(tmp_path)
        try:
            dry = h.plan()
            result = h.run(report=dry)
            assert result["enqueued"] == dry["counts"]["enqueue"] == expected["enqueued"]
            assert result["state"] == expected["state"]
            assert result["periods_done_now"] == expected["periods_done_now"]
            assert result["missing_now"] == expected["missing_now"]
            assert h.receipts() == expected["queue_receipts"]
            assert h.outbox_count() == expected["queue_receipts"]
            assert h.payload_count() == expected["queue_receipts"]
        finally:
            h.close()

    elif op == "incremental_backfill":
        h = BackfillHarness(tmp_path)
        try:
            incr_job = bj.BackfillJob(**ST01_CASES_DATA["incremental_job"])
            first_result = h.run(job=incr_job)
            assert first_result["enqueued"] == expected["first_enqueued"]

            second_plan = h.plan()
            assert second_plan["counts"] == expected["second_plan_counts"]
            second_result = h.run(report=second_plan)
            assert second_result["enqueued"] == expected["second_enqueued"]
            assert second_result["state"] == expected["second_state"]
            assert h.receipts() == expected["queue_receipts"]
        finally:
            h.close()

    elif op == "no_overwrite_default":
        h = BackfillHarness(tmp_path)
        try:
            report = h.plan()
            skipped_row = _row_for_record(report, case["skipped_record_id"])
            allowed_row = _row_for_record(report, case["cross_namespace_allowed_record_id"])
            assert skipped_row["outcome"] == expected["skipped_outcome"]
            assert skipped_row["older_than_current"] is True
            assert allowed_row["outcome"] == expected["cross_namespace_outcome"]

            h.run(report=report)
            queued = {r[0] for r in h.queue.db.execute("SELECT envelope_id FROM raw_receipts")}
            assert (skipped_row["envelope_id"] in queued) is expected["skipped_enqueued"]
            assert (allowed_row["envelope_id"] in queued) is expected["cross_namespace_enqueued"]
            assert h.progress.payload(skipped_row["envelope_id"]) is None
            assert h.progress.payload(allowed_row["envelope_id"]) is not None
        finally:
            h.close()

    elif op == "allow_older_override":
        h = BackfillHarness(tmp_path, approval_overrides={"allow_older_than_current": True})
        try:
            report = h.plan()
            row = _row_for_record(report, case["record_id"])
            assert row["outcome"] == expected["outcome"]
            assert row["older_than_current"] is True
            assert report["counts"]["older_than_current_enqueued"] == expected["older_than_current_enqueued"]
            result = h.run(report=report)
            assert result["enqueued"] == expected["enqueued"]
            assert h.receipts() == expected["queue_receipts"]
        finally:
            h.close()

    elif op == "cancel_and_resume":
        h = BackfillHarness(tmp_path)
        try:
            cancel_idx = case["cancel_after_period"]
            paused = h.run(
                on_period_done=lambda idx: h.progress.cancel(h.job.job_id) if idx == cancel_idx else None
            )
            assert paused["state"] == expected["state_after_cancel"]
            done_after_cancel = sorted(
                idx for idx, (status, _) in h.progress.periods(h.job.job_id).items() if status == "done"
            )
            assert done_after_cancel == expected["done_after_cancel"]

            h.reopen_progress()
            resume_plan = h.plan()
            assert resume_plan["pending_periods"] == expected["pending_on_resume"]
            resumed = h.run(report=resume_plan)
            assert resumed["resumed"] is expected["resumed"]
            assert resumed["periods_done_now"] == expected["periods_done_now"]
            assert resumed["missing_now"] == expected["missing_now"]
            assert resumed["enqueued"] == expected["resumed_enqueued"]
            assert resumed["state"] == expected["final_state"]
            assert h.receipts() == expected["queue_receipts"]
        finally:
            h.close()

    elif op == "crash_before_checkpoint":
        h = BackfillHarness(tmp_path)
        try:
            with pytest.raises(bj.BackfillInterrupted):
                h.run(fail_after_enqueue_in_period=case["fail_in_period"])
            assert h.receipts() == expected["receipts_after_fault"]
            assert sorted(h.progress.periods(h.job.job_id)) == expected["checkpointed_periods_after_fault"]

            replanned = h.plan()
            assert replanned["pending_periods"] == expected["pending_on_resume"]
            assert replanned["counts"]["approval_used_before"] == expected["approval_used_before_on_resume"]
            for rec_id in case["period_1_record_ids"]:
                assert _row_for_record(replanned, rec_id)["outcome"] == expected["period_1_outcome_on_resume"]

            resumed = h.run(report=replanned)
            assert resumed["enqueued"] == expected["resumed_enqueued"]
            assert resumed["state"] == expected["final_state"]
            assert h.receipts() == expected["queue_receipts"]
        finally:
            h.close()

    elif op == "missing_period_and_retry":
        h = BackfillHarness(tmp_path)
        try:
            initial = h.run()
            assert h.progress.periods(h.job.job_id)[case["missing_period_index"]][0] == expected["initial_period_status"]
            assert initial["state"] == expected["initial_state"]

            h.source.make_available(case["missing_period_start"], ST01_CASES_DATA["missing_period_later_available"])
            h.source.fetches.clear()

            retry_plan = h.plan()
            assert retry_plan["pending_periods"] == expected["retry_pending_periods"]
            assert h.source.fetches == expected["retry_fetched_starts"]

            retried = h.run(report=retry_plan)
            assert retried["periods_done_now"] == expected["retry_periods_done_now"]
            assert retried["enqueued"] == expected["retry_enqueued"]
            assert retried["state"] == expected["final_state"]
            assert h.receipts() == expected["queue_receipts"]

            rerun = h.run()
            assert rerun["already_complete"] is expected["rerun_already_complete"]
            assert rerun["enqueued"] == expected["rerun_enqueued"]
        finally:
            h.close()

    elif op == "payload_lineage":
        h = BackfillHarness(tmp_path)
        try:
            h.run()
            receipts = h.queue.db.execute(
                "SELECT envelope_id, tenant_id, device_id, raw_sha256 FROM raw_receipts"
            ).fetchall()
            assert len(receipts) == expected["payload_count"]
            for env_id, tenant_id, device_id, raw_sha256 in receipts:
                stored = h.progress.payload(env_id)
                assert stored is not None
                assert (stored["tenant_id"], stored["device_id"]) == (tenant_id, device_id)
                assert sha256(canonical(stored["raw_value"])) == "sha256:" + raw_sha256
                recomputed_id, binding = bj.envelope_id(
                    h.approval,
                    {"source_record_id": stored["source_record_id"], "raw_value": stored["raw_value"]},
                )
                assert recomputed_id == env_id
                assert stored["idempotency_key"] == binding.idempotency_key

            tenants = sorted({r[0] for r in h.queue.db.execute("SELECT tenant_id FROM raw_receipts")})
            assert tenants == expected["queue_tenants"]

            sample_rec = ST01_CASES_DATA["source"]["2026-02-01T00:00:00Z"][0]
            alpha_eid, alpha_binding = bj.envelope_id(h.approval, sample_rec)
            other_approval = replace(h.approval, tenant_id=case["other_tenant_id"])
            beta_eid, _ = bj.envelope_id(other_approval, sample_rec)
            assert alpha_eid != beta_eid
            assert h.approval.tenant_id in alpha_binding.idempotency_key
        finally:
            h.close()

    else:
        pytest.fail(f"Unhandled case operation: {op!r}")


def _execute_st01_negative_control(tmp_path: Path, control: dict[str, Any]) -> None:
    """Execute one ST01 negative control (refusal boundary or module-guard mutation)."""
    op = control["operation"]
    expected = control["expected"]

    if op == "refusal_bounds":
        h = BackfillHarness(
            tmp_path,
            approval_overrides=control.get("approval_overrides"),
            job_overrides=control.get("job_overrides"),
        )
        try:
            with pytest.raises(bj.BackfillRefused) as refused:
                h.run()
            assert refused.value.reason == expected["refused"]
            assert h.receipts() == expected["queue_receipts"]
            assert h.outbox_count() == expected["queue_receipts"]
            assert h.payload_count() == expected["queue_receipts"]
            assert h.progress.state(h.job.job_id) is expected["job_state"]
        finally:
            h.close()

    elif op == "cumulative_volume_retry":
        h = BackfillHarness(tmp_path, approval_overrides=control["approval_overrides"])
        try:
            first = h.run()
            assert first["enqueued"] == expected["first_enqueued"]
            h.source.make_available("2026-02-03T00:00:00Z", ST01_CASES_DATA["missing_period_later_available"])
            with pytest.raises(bj.BackfillRefused) as refused:
                h.run()
            assert refused.value.reason == expected["refused"]
            assert h.receipts() == expected["queue_receipts"]
        finally:
            h.close()

    elif op == "run_without_dry_run":
        h = BackfillHarness(tmp_path)
        try:
            with pytest.raises(bj.BackfillRefused) as refused:
                h.run(report=None)
            assert refused.value.reason == expected["refused"]
            assert h.receipts() == expected["queue_receipts"]
            assert h.progress.state(h.job.job_id) is expected["job_state"]
        finally:
            h.close()

    elif op == "stale_dry_run":
        h = BackfillHarness(tmp_path)
        try:
            dry = h.plan()
            h.source.data["2026-02-01T00:00:00Z"].append(copy.deepcopy(control["extra_record"]))
            with pytest.raises(bj.BackfillRefused) as refused:
                h.run(report=dry)
            assert refused.value.reason == expected["refused"]
            assert h.receipts() == expected["queue_receipts"]
            assert h.progress.state(h.job.job_id) is expected["job_state"]
        finally:
            h.close()

    elif op == "job_definition_changed":
        h = BackfillHarness(tmp_path)
        try:
            cancel_idx = control["cancel_after_period"]
            h.run(on_period_done=lambda idx: h.progress.cancel(h.job.job_id) if idx == cancel_idx else None)
            modified_job = replace(h.job, period_seconds=control["modified_period_seconds"])
            with pytest.raises(bj.BackfillRefused) as refused:
                h.run(job=modified_job)
            assert refused.value.reason == expected["refused"]
            assert h.progress.state(h.job.job_id) == expected["state_after_refusal"]
        finally:
            h.close()

    elif op == "cancel_non_running":
        h = BackfillHarness(tmp_path)
        try:
            with pytest.raises(bj.BackfillRefused) as unstarted:
                h.progress.cancel(h.job.job_id)
            assert unstarted.value.reason == expected["refused"]

            h.run()
            with pytest.raises(bj.BackfillRefused) as finished:
                h.progress.cancel(h.job.job_id)
            assert finished.value.reason == expected["refused"]
        finally:
            h.close()

    elif op == "module_mutation":
        source_text = BACKFILL_MODULE_PATH.read_text(encoding="utf-8")
        target = control["target"]
        replacement = control["replacement"]
        assert source_text.count(target) == 1, control["control_id"]
        mutant = _load_module(
            f"e12_wp17_st02_mutant_{control['mutation_label']}",
            source_override=source_text.replace(target, replacement),
        )
        label = control["mutation_label"]
        if label == "cumulative":
            h = BackfillHarness(
                tmp_path,
                module=mutant,
                approval_overrides={
                    "max_records": expected["max_records"],
                    "max_records_per_period": expected["max_records"],
                },
            )
        else:
            h = BackfillHarness(tmp_path, module=mutant)

        try:
            if label == "newer":
                report = h.plan()
                assert _row_for_record(report, expected["record_id"])["outcome"] == expected["mutated_outcome"]
            elif label == "stale":
                dry = h.plan()
                assert dry["counts"]["enqueue"] == expected["planned_enqueue"]
                h.source.data["2026-02-01T00:00:00Z"].append(
                    {
                        "source_record_id": "bf-syn-0099",
                        "device_id": ST01_CASES_DATA["source"]["2026-02-01T00:00:00Z"][0]["device_id"],
                        "field_name": "synthetic_metric",
                        "observed_at": "2026-02-01T09:00:00Z",
                        "raw_value": {"synthetic_metric": 99},
                    }
                )
                h.run(report=dry)
                assert h.receipts() == expected["mutated_receipts"]
            elif label == "cancel":
                h.run(
                    on_period_done=lambda idx: h.progress.cancel(h.job.job_id)
                    if idx == expected["cancel_after_period"]
                    else None
                )
                done = sorted(idx for idx, (s, _) in h.progress.periods(h.job.job_id).items() if s == "done")
                assert done != expected["expected_done_without_bug"]
            elif label == "resume":
                h.run(on_period_done=lambda idx: h.progress.cancel(h.job.job_id) if idx == 0 else None)
                dry = mutant.plan(h.job, h.approval, h.roles, h.source, h.latest, h.queue, h.progress)
                resumed = h.run(report=dry)
                assert expected["reprocessed_period"] in resumed["periods_done_now"]
            elif label == "missing":
                result = h.run()
                assert result["state"] == expected["mutated_state"]
            elif label == "window":
                h.run(job=replace(h.job, window_end=expected["out_of_window_end"]))
                assert h.progress.state(h.job.job_id) == expected["mutated_job_state"]
            elif label == "cumulative":
                h.run()
                h.source.make_available("2026-02-03T00:00:00Z", ST01_CASES_DATA["missing_period_later_available"])
                h.run()
                assert h.receipts() == expected["mutated_receipts"]
            else:
                pytest.fail(f"Unhandled mutation label: {label!r}")
        finally:
            h.close()

    else:
        pytest.fail(f"Unhandled negative control operation: {op!r}")


def build_contract_verification_report(tmp_path: Path) -> dict[str, Any]:
    """Run all ST01 cases/controls offline and assemble the scoped #936 report."""
    for idx, case in enumerate(ST01_CASES):
        case_dir = tmp_path / f"case_{idx:02d}"
        case_dir.mkdir()
        _execute_st01_case(case_dir, case)

    for idx, control in enumerate(ST01_CONTROLS):
        ctrl_dir = tmp_path / f"ctrl_{idx:02d}"
        ctrl_dir.mkdir()
        _execute_st01_negative_control(ctrl_dir, control)

    return {
        "work_item": "UAD-E12-WP17-T01-ST02",
        "issue": 936,
        "parent_issue": 909,
        "sibling_issue": 935,
        "contract": "uad.e12.backfill.jobs",
        "contract_version": bj.BACKFILL_CONTRACT_VERSION,
        "offline_only": True,
        "synthetic": True,
        "package_specific_invariant": PACKAGE_INVARIANT,
        "invariant_verified": {
            "dry_run_counts_before_enqueue": True,
            "resumable_progress": True,
            "default_no_overwrite_of_newer_observations": True,
        },
        "assertions_summary": {
            "st01_cases_verified": len(ST01_CASES),
            "st01_negative_controls_verified": len(ST01_CONTROLS),
            "parent_cases_documented": len(PARENT_CASES),
            "mutation_controls_caught": sum(1 for c in ST01_CONTROLS if c["operation"] == "module_mutation"),
            "refusal_controls_verified": sum(1 for c in ST01_CONTROLS if c["operation"] != "module_mutation"),
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


# --- 1. Contract artifacts, directory hygiene, stdlib-only & offline checks ---


def test_contract_artifacts_layout_stdlib_and_synthetic_boundaries() -> None:
    for required_path in (
        WORK_ITEM_PROMPT_PATH,
        PARENT_PROMPT_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        BACKFILL_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        DURABLE_QUEUE_PATH,
        IDEMPOTENCY_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
    ):
        assert required_path.exists(), f"Missing contract artifact: {required_path}"

    # Gate requirement: zero __init__.py in tests/contracts/ or ST01 fixture dir.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()

    # Work-item prompt states the exact package-specific invariant.
    prompt_text = WORK_ITEM_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in prompt_text

    # Contract doc matches version, path mapping, and all parent cases.
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert bj.BACKFILL_CONTRACT_VERSION == "1.0.0"
    assert bj.BACKFILL_CONTRACT_VERSION in contract_doc
    assert "`tests/fixtures/uad/e12/backfill/jobs/`" in contract_doc
    assert "`tests/contracts/uad/e12/backfill/jobs/`" in contract_doc
    for case_name in PARENT_CASES:
        assert f"`{case_name}`" in contract_doc, case_name

    # Synthetic-only labeling on parent and sibling fixtures, plus secret lint check.
    assert PARENT_FIXTURE_DATA["synthetic"] is True
    for payload in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert payload["issue"] == 935
        assert payload["parent_issue"] == 909
        assert payload["work_item"] == "UAD-E12-WP17-T01-ST01"
        assert payload["contract"] == "uad.e12.backfill.jobs"
        assert payload["contract_version"] == bj.BACKFILL_CONTRACT_VERSION
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    for path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, ST01_README_PATH, PARENT_FIXTURE_PATH):
        raw = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{path.name}: matched {rx.pattern}"

    # Parent module uses stdlib + uad_provenance only, and registers sys.modules before exec_module.
    source_text = BACKFILL_MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source_text)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    allowed = set(sys.stdlib_module_names) | {"uad_provenance"}
    assert imported_roots <= allowed, f"Unexpected non-stdlib imports: {imported_roots - allowed}"
    assert "sys.modules[spec.name] = module" in source_text


# --- 2. Sibling ST01 fixture cases & negative controls -----------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_cases_against_parent_module(tmp_path: Path, case: dict[str, Any]) -> None:
    guard_sock, guard_conn, guard_popen, guard_run = _offline_guard()
    with guard_sock, guard_conn, guard_popen, guard_run:
        _execute_st01_case(tmp_path, case)


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_against_parent_module(tmp_path: Path, control: dict[str, Any]) -> None:
    guard_sock, guard_conn, guard_popen, guard_run = _offline_guard()
    with guard_sock, guard_conn, guard_popen, guard_run:
        _execute_st01_negative_control(tmp_path, control)


# --- 3. Parent T01 fixture verification --------------------------------------


def test_parent_t01_fixture_dry_run_full_run_and_lineage(tmp_path: Path) -> None:
    """Verify parent T01 fixture counts, full run, payload lineage, and tenant isolation."""
    h = BackfillHarness(tmp_path, fixture_data=PARENT_FIXTURE_DATA)
    try:
        dry = h.plan()
        assert dry["counts"] == PARENT_FIXTURE_DATA["expected"]["dry_run_counts"]
        assert h.receipts() == 0
        assert h.progress.state(h.job.job_id) is None

        run_report = h.run(report=dry)
        assert run_report["enqueued"] == PARENT_CASES["full-run"]["expect"]["enqueued"]
        assert run_report["state"] == PARENT_FIXTURE_DATA["expected"]["final_state"]
        assert run_report["missing_now"] == PARENT_CASES["full-run"]["expect"]["missing_now"]
        assert h.receipts() == PARENT_FIXTURE_DATA["expected"]["queue_receipts"]

        tenants = sorted({r[0] for r in h.queue.db.execute("SELECT tenant_id FROM raw_receipts")})
        assert tenants == PARENT_CASES["other-tenant-untouched"]["expect"]["queue_tenants"]

        receipts = h.queue.db.execute(
            "SELECT envelope_id, tenant_id, device_id, raw_sha256 FROM raw_receipts"
        ).fetchall()
        assert len(receipts) == PARENT_CASES["every-queued-message-has-its-payload"]["expect"]["payloads"]
        for env_id, tenant_id, device_id, raw_sha256 in receipts:
            stored = h.progress.payload(env_id)
            assert stored is not None
            assert (stored["tenant_id"], stored["device_id"]) == (tenant_id, device_id)
            assert sha256(canonical(stored["raw_value"])) == "sha256:" + raw_sha256
    finally:
        h.close()


def test_parent_t01_fixture_cancel_resume_and_missing_retry_across_connections(tmp_path: Path) -> None:
    """Verify parent T01 cancel/resume across reopened SQLite stores and missing period retry."""
    h = BackfillHarness(tmp_path, fixture_data=PARENT_FIXTURE_DATA)
    try:
        paused = h.run(on_period_done=lambda idx: h.progress.cancel(h.job.job_id) if idx == 1 else None)
        assert paused["state"] == "cancelled"
        assert sorted(h.progress.periods(h.job.job_id)) == [0, 1]
    finally:
        h.close()

    reopened = BackfillHarness(tmp_path, fixture_data=PARENT_FIXTURE_DATA)
    try:
        resumed = reopened.run()
        assert resumed["resumed"] is True
        assert resumed["periods_done_now"] == [3]
        assert resumed["missing_now"] == [2]
        assert resumed["state"] == "complete_with_gaps"
        assert reopened.receipts() == PARENT_FIXTURE_DATA["expected"]["queue_receipts"]

        reopened.source.make_available(
            "2026-01-03T00:00:00Z", PARENT_FIXTURE_DATA["missing_period_later_available"]
        )
        reopened.source.fetches.clear()
        retry_dry = reopened.plan()
        assert retry_dry["pending_periods"] == [2]
        assert reopened.source.fetches == ["2026-01-03T00:00:00Z"]
        retried = reopened.run(report=retry_dry)
        assert retried["periods_done_now"] == PARENT_CASES["missing-period-retried-later"]["expect"]["retried_periods"]
        assert retried["enqueued"] == PARENT_CASES["missing-period-retried-later"]["expect"]["enqueued"]
        assert retried["state"] == PARENT_CASES["missing-period-retried-later"]["expect"]["state"]
        assert reopened.receipts() == PARENT_CASES["missing-period-retried-later"]["expect"]["queue_receipts"]
    finally:
        reopened.close()


def test_parent_t01_cumulative_bound_spans_jobs_under_one_approval(tmp_path: Path) -> None:
    """Cumulative approval max_records counts payloads stored by earlier jobs under the same approval."""
    h = BackfillHarness(
        tmp_path,
        fixture_data=PARENT_FIXTURE_DATA,
        approval_overrides={"max_records": 5, "max_records_per_period": 5},
    )
    try:
        incr_job = bj.BackfillJob(**PARENT_FIXTURE_DATA["incremental_job"])
        assert h.run(job=incr_job)["enqueued"] == 4
        with pytest.raises(bj.BackfillRefused) as refused:
            h.run()
        assert refused.value.reason == "exceeds_approved_volume"
        assert h.receipts() == 4
    finally:
        h.close()


# --- 4. Package-specific invariant deep checks & unexercised probes ----------


def test_invariant_dry_run_counts_before_enqueue_tamper_and_stale_triggers(tmp_path: Path) -> None:
    """Prove dry-run report is mandatory, tamper-evident, and exact across state transitions."""
    h = BackfillHarness(tmp_path)
    try:
        dry = h.plan()
        expected_digest = sha256(
            canonical(
                {
                    "job": {
                        "job_id": h.job.job_id,
                        "approval_id": h.approval.approval_id,
                        "window_start": h.job.window_start,
                        "window_end": h.job.window_end,
                        "period_seconds": h.job.period_seconds,
                    },
                    "approval": {
                        "approval_id": h.approval.approval_id,
                        "tenant_id": h.approval.tenant_id,
                        "approved_by": h.approval.approved_by,
                        "source_namespace": h.approval.source_namespace,
                        "window_start": h.approval.window_start,
                        "window_end": h.approval.window_end,
                        "max_records": h.approval.max_records,
                        "max_records_per_period": h.approval.max_records_per_period,
                        "allow_older_than_current": h.approval.allow_older_than_current,
                    },
                    "periods": dry["periods"],
                    "used": dry["counts"]["approval_used_before"],
                }
            )
        )
        assert dry["plan_digest"] == expected_digest
        assert h.receipts() == 0
        assert h.outbox_count() == 0
        assert h.payload_count() == 0

        # Mismatched job_id on dry_run_report is refused as dry_run_required.
        with pytest.raises(bj.BackfillRefused) as wrong_job:
            h.run(report={**dry, "job_id": "bf-synthetic-other-job"})
        assert wrong_job.value.reason == "dry_run_required"

        # Tampered plan_digest is refused as dry_run_stale.
        with pytest.raises(bj.BackfillRefused) as tampered:
            h.run(report={**dry, "plan_digest": "sha256:0000000000000000"})
        assert tampered.value.reason == "dry_run_stale"

        # Adding a held newer observation after plan() invalidates the digest.
        key = (
            h.approval.tenant_id,
            "d1000000-0000-4000-8000-000000000001",
            h.approval.source_namespace,
            "cpu_clock_mhz",
        )
        h.latest[key] = "2026-02-10T00:00:00Z"
        with pytest.raises(bj.BackfillRefused) as latest_changed:
            h.run(report=dry)
        assert latest_changed.value.reason == "dry_run_stale"
        assert h.receipts() == 0
    finally:
        h.close()


def test_invariant_no_overwrite_strict_comparison_and_namespace_isolation(tmp_path: Path) -> None:
    """Older (<) is blocked by default; equal (==), newer (>), and other namespaces are allowed."""
    tenant = ST01_CASES_DATA["approval"]["tenant_id"]
    device = "d1000000-0000-4000-8000-000000000001"
    ns = ST01_CASES_DATA["approval"]["source_namespace"]
    latest = {
        (tenant, device, ns, "os_name"): "2026-02-02T03:00:00Z",  # exact equality with bf-syn-0004
        (tenant, device, ns, "cpu_logical_processors"): "2026-02-01T00:30:00Z",  # held is older
        (tenant, device, ns, "firmware_version"): "2026-02-02T06:00:01Z",  # held is 1s newer
        (tenant, device, "other-synthetic-ns", "cpu_clock_mhz"): "2099-01-01T00:00:00Z",
    }
    h = BackfillHarness(tmp_path, latest_override=latest)
    try:
        report = h.plan()
        assert _row_for_record(report, "bf-syn-0004")["outcome"] == "enqueue"
        assert _row_for_record(report, "bf-syn-0001")["outcome"] == "enqueue"
        assert _row_for_record(report, "bf-syn-0006")["outcome"] == "newer_exists"
        assert _row_for_record(report, "bf-syn-0007")["outcome"] == "enqueue"
        assert report["counts"]["newer_exists"] == 1
        assert report["counts"]["older_than_current_enqueued"] == 0
    finally:
        h.close()


def test_additional_fail_closed_boundaries_not_in_st01_controls(tmp_path: Path) -> None:
    """Exercise valid edges omitted from ST01 negative-controls.json without mutating ST01."""
    # 1. invalid_ceiling (0, > MAX_RECORDS_CEILING, per_period > max_records, per_period <= 0)
    for bad_bounds in (
        {"max_records": 0, "max_records_per_period": 1},
        {"max_records": bj.MAX_RECORDS_CEILING + 1, "max_records_per_period": 10},
        {"max_records": 5, "max_records_per_period": 6},
        {"max_records": 5, "max_records_per_period": 0},
    ):
        sub = tmp_path / f"ceiling_{bad_bounds['max_records']}_{bad_bounds['max_records_per_period']}"
        sub.mkdir()
        h = BackfillHarness(sub, approval_overrides=bad_bounds)
        try:
            with pytest.raises(bj.BackfillRefused) as refused:
                h.plan()
            assert refused.value.reason == "invalid_ceiling"
        finally:
            h.close()

    # 2. period_seconds <= 0 -> too_many_periods
    sub_period = tmp_path / "bad_period"
    sub_period.mkdir()
    h_period = BackfillHarness(sub_period, job_overrides={"period_seconds": 0})
    try:
        with pytest.raises(bj.BackfillRefused) as refused:
            h_period.plan()
        assert refused.value.reason == "too_many_periods"
    finally:
        h_period.close()

    # 3. Non-UTC offset timestamp in window -> invalid_window
    sub_tz = tmp_path / "non_utc"
    sub_tz.mkdir()
    h_tz = BackfillHarness(sub_tz, job_overrides={"window_start": "2026-02-01T00:00:00+02:00"})
    try:
        with pytest.raises(bj.BackfillRefused) as refused:
            h_tz.plan()
        assert refused.value.reason == "invalid_window"
    finally:
        h_tz.close()

    # 4. Malformed observed_at on source record -> outside_period (never enqueued)
    sub_obs = tmp_path / "bad_observed"
    sub_obs.mkdir()
    h_obs = BackfillHarness(sub_obs)
    try:
        h_obs.source.data["2026-02-01T00:00:00Z"].append(
            {
                "source_record_id": "bf-syn-bad-ts",
                "device_id": "d1000000-0000-4000-8000-000000000001",
                "field_name": "synthetic_bad_ts",
                "observed_at": "not-a-timestamp",
                "raw_value": {"synthetic": True},
            }
        )
        dry = h_obs.plan()
        bad_row = _row_for_record(dry, "bf-syn-bad-ts")
        assert bad_row["outcome"] == "outside_period"
        assert bad_row["older_than_current"] is False
    finally:
        h_obs.close()

    # 5. Changed approval definition on resume -> job_definition_changed
    sub_app = tmp_path / "changed_approval"
    sub_app.mkdir()
    h_app = BackfillHarness(sub_app)
    try:
        h_app.run(on_period_done=lambda idx: h_app.progress.cancel(h_app.job.job_id) if idx == 0 else None)
        changed_approval = replace(h_app.approval, max_records=25)
        with pytest.raises(bj.BackfillRefused) as refused:
            h_app.run(approval=changed_approval)
        assert refused.value.reason == "job_definition_changed"
        assert h_app.progress.state(h_app.job.job_id) == "cancelled"
    finally:
        h_app.close()

    # 6. Cancel triggered on the final pending period leaves state cancelled, and next run completes it
    sub_last = tmp_path / "cancel_last"
    sub_last.mkdir()
    h_last = BackfillHarness(sub_last)
    try:
        h_last.source.make_available("2026-02-03T00:00:00Z", ST01_CASES_DATA["missing_period_later_available"])
        paused = h_last.run(on_period_done=lambda idx: h_last.progress.cancel(h_last.job.job_id) if idx == 3 else None)
        assert paused["state"] == "cancelled"
        assert h_last.progress.state(h_last.job.job_id) == "cancelled"
        finished = h_last.run()
        assert finished["resumed"] is True
        assert finished["enqueued"] == 0
        assert finished["state"] == "complete"
    finally:
        h_last.close()


# --- 5. Scoped verification report & explicit unexercised capabilities --------


def test_scoped_verification_report_and_unexercised_capabilities(tmp_path: Path) -> None:
    guard_sock, guard_conn, guard_popen, guard_run = _offline_guard()
    with guard_sock, guard_conn, guard_popen, guard_run:
        report = build_contract_verification_report(tmp_path)

    assert report["work_item"] == "UAD-E12-WP17-T01-ST02"
    assert report["issue"] == 936
    assert report["parent_issue"] == 909
    assert report["sibling_issue"] == 935
    assert report["contract"] == "uad.e12.backfill.jobs"
    assert report["contract_version"] == "1.0.0"
    assert report["offline_only"] is True
    assert report["synthetic"] is True
    assert report["package_specific_invariant"] == PACKAGE_INVARIANT
    assert report["invariant_verified"] == {
        "dry_run_counts_before_enqueue": True,
        "resumable_progress": True,
        "default_no_overwrite_of_newer_observations": True,
    }

    summary = report["assertions_summary"]
    assert summary["st01_cases_verified"] == len(ST01_CASES) == 9
    assert summary["st01_negative_controls_verified"] == len(ST01_CONTROLS) == 19
    assert summary["parent_cases_documented"] == len(PARENT_CASES) == 20
    assert summary["mutation_controls_caught"] == 7
    assert summary["refusal_controls_verified"] == 12

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert {u["capability_id"] for u in unexercised} == {
        "UNEXERCISED-POSTGRES-USER-DATA-RLS",
        "UNEXERCISED-LIVE-OBSERVATION-AND-MEMBERSHIP-SERVICES",
        "UNEXERCISED-LIVE-COLLECTOR-HISTORY-ADAPTERS",
        "UNEXERCISED-DOWNSTREAM-QUEUE-CONSUMPTION-AND-REPLAY",
        "UNEXERCISED-PROVISIONAL-SCALE-CEILINGS",
        "UNEXERCISED-ST01-ADDITIONAL-EDGE-CONTROLS",
        "UNEXERCISED-MULTI-PROCESS-CONCURRENCY-AND-PASSIVE-OPT-IN",
    }
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["area"]
        assert entry["detail"]
