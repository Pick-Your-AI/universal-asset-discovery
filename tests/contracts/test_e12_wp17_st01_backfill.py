"""Offline contract tests for UAD-E12-WP17-T01-ST01 (#935).

Exercises every synthetic scenario (incremental backfill, cancel/resume,
missing source period, newer-observation guard, lineage) and negative control
at ``tests/fixtures/uad/e12/backfill/jobs/`` against the parent T01 module
(``services/ingest/backfill/jobs/backfill_jobs.py``) and the #904 durable queue.
Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "backfill" / "jobs"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
BACKFILL_MODULE_PATH = ROOT / "services" / "ingest" / "backfill" / "jobs" / "backfill_jobs.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-17-backfill-jobs.md"


def _load_module(name: str, source_override: str | None = None) -> Any:
    """Load backfill_jobs via spec_from_file_location with sys.modules registered first."""
    if source_override is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, BACKFILL_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source_override is None:
        spec.loader.exec_module(mod)
    else:
        exec(compile(source_override, str(BACKFILL_MODULE_PATH), "exec"), mod.__dict__)
    return mod


bj = _load_module("e12_wp17_st01_backfill_jobs")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

ROLES: dict[tuple[str, str], str] = {
    (r["tenant_id"], r["principal_id"]): r["role"]
    for r in CASES_DATA["roles"]
}
LATEST: dict[tuple[str, str, str, str], str] = {
    (o["tenant_id"], o["device_id"], o["source_namespace"], o["field_name"]): o["observed_at"]
    for o in CASES_DATA["latest_observations"]
}


class FixtureSource:
    """Synthetic history source returning fixture periods or raising PeriodMissing."""

    def __init__(self, module: Any = bj) -> None:
        self.module = module
        self.data: dict[str, Any] = copy.deepcopy(CASES_DATA["source"])
        self.fetches: list[str] = []

    def fetch(self, tenant_id: str, source_namespace: str, start: str, _end: str) -> list[dict[str, Any]]:
        self.fetches.append(start)
        records = self.data.get(start, "missing")
        if records == "missing" or tenant_id != CASES_DATA["approval"]["tenant_id"]:
            raise self.module.PeriodMissing(start)
        return copy.deepcopy(records)

    def make_available(self, start: str, records: list[dict[str, Any]]) -> None:
        self.data[start] = copy.deepcopy(records)


class BackfillHarness:
    """Isolated offline harness combining ProgressStore and DurableQueue."""

    def __init__(
        self,
        tmp_path: Path,
        module: Any = bj,
        approval_overrides: dict[str, Any] | None = None,
        job_overrides: dict[str, Any] | None = None,
    ) -> None:
        self.m = module
        self.tmp_path = tmp_path
        approval_kwargs = {**CASES_DATA["approval"], **(approval_overrides or {})}
        job_kwargs = {**CASES_DATA["job"], **(job_overrides or {})}
        self.approval = module.BackfillApproval(**approval_kwargs)
        self.job = module.BackfillJob(**job_kwargs)
        self.source = FixtureSource(module)
        self.queue = module.durable_queue.DurableQueue(
            str(tmp_path / "queue.sqlite"),
            clock=lambda: 1_770_000_000.0,
        )
        self.progress = module.ProgressStore(str(tmp_path / "progress.sqlite"))

    def plan(self, job: Any = None, approval: Any = None) -> dict[str, Any]:
        return self.m.plan(
            job or self.job,
            approval or self.approval,
            ROLES,
            self.source,
            LATEST,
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
        dry = self.plan(target_job, approval) if report == "plan" else report
        return self.m.run(
            target_job,
            approval or self.approval,
            ROLES,
            self.source,
            LATEST,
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


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 935
        assert payload["parent_issue"] == 909
        assert payload["work_item"] == "UAD-E12-WP17-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E12-WP17-T01"
        assert payload["contract"] == "uad.e12.backfill.jobs"
        assert payload["contract_version"] == bj.BACKFILL_CONTRACT_VERSION
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    required_case_categories = {
        "dry_run",
        "incremental_backfill",
        "newer_observation_guard",
        "cancel_resume",
        "missing_source_period",
        "lineage_and_isolation",
    }
    assert required_case_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True and case.get("expected") for case in CASES)
    assert all(ctrl.get("synthetic") is True and ctrl.get("expected") for ctrl in CONTROLS)
    assert len({case["case_id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert bj.BACKFILL_CONTRACT_VERSION in contract_doc
    assert "tests/fixtures/uad/e12/backfill/jobs/" in contract_doc


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_backfill_fixture_cases(tmp_path: Path, case: dict[str, Any]) -> None:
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
            assert h.progress.state(h.job.job_id) is expected["job_state"]
        finally:
            h.close()

    elif op == "full_run":
        h = BackfillHarness(tmp_path)
        try:
            dry = h.plan()
            result = h.run(report=dry)
            assert result["enqueued"] == expected["enqueued"]
            assert result["state"] == expected["state"]
            assert result["periods_done_now"] == expected["periods_done_now"]
            assert result["missing_now"] == expected["missing_now"]
            assert h.receipts() == expected["queue_receipts"]
        finally:
            h.close()

    elif op == "incremental_backfill":
        h = BackfillHarness(tmp_path)
        try:
            incr_job = bj.BackfillJob(**CASES_DATA["incremental_job"])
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
            assert allowed_row["outcome"] == expected["cross_namespace_outcome"]

            h.run(report=report)
            queued = {r[0] for r in h.queue.db.execute("SELECT envelope_id FROM raw_receipts")}
            assert (skipped_row["envelope_id"] in queued) is expected["skipped_enqueued"]
            assert (allowed_row["envelope_id"] in queued) is expected["cross_namespace_enqueued"]
        finally:
            h.close()

    elif op == "allow_older_override":
        h = BackfillHarness(tmp_path, approval_overrides={"allow_older_than_current": True})
        try:
            report = h.plan()
            row = _row_for_record(report, case["record_id"])
            assert row["outcome"] == expected["outcome"]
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
            paused = h.run(on_period_done=lambda idx: h.progress.cancel(h.job.job_id) if idx == cancel_idx else None)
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
            checkpointed = sorted(h.progress.periods(h.job.job_id))
            assert checkpointed == expected["checkpointed_periods_after_fault"]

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

            h.source.make_available(case["missing_period_start"], CASES_DATA["missing_period_later_available"])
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
                assert bj.sha256(bj.canonical(stored["raw_value"])) == "sha256:" + raw_sha256
                recomputed_id, _ = bj.envelope_id(
                    h.approval,
                    {"source_record_id": stored["source_record_id"], "raw_value": stored["raw_value"]},
                )
                assert recomputed_id == env_id

            tenants = sorted({r[0] for r in h.queue.db.execute("SELECT tenant_id FROM raw_receipts")})
            assert tenants == expected["queue_tenants"]

            sample_rec = CASES_DATA["source"]["2026-02-01T00:00:00Z"][0]
            alpha_eid, alpha_binding = bj.envelope_id(h.approval, sample_rec)
            other_approval = replace(h.approval, tenant_id=case["other_tenant_id"])
            beta_eid, _ = bj.envelope_id(other_approval, sample_rec)
            assert alpha_eid != beta_eid
            assert h.approval.tenant_id in alpha_binding.idempotency_key
        finally:
            h.close()

    else:
        pytest.fail(f"Unhandled case operation: {op!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_backfill_negative_controls(tmp_path: Path, control: dict[str, Any]) -> None:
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
            assert h.progress.state(h.job.job_id) is expected["job_state"]
        finally:
            h.close()

    elif op == "cumulative_volume_retry":
        h = BackfillHarness(tmp_path, approval_overrides=control["approval_overrides"])
        try:
            first = h.run()
            assert first["enqueued"] == expected["first_enqueued"]
            h.source.make_available("2026-02-03T00:00:00Z", CASES_DATA["missing_period_later_available"])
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
            f"e12_wp17_st01_mutant_{control['mutation_label']}",
            source_override=source_text.replace(target, replacement),
        )
        label = control["mutation_label"]
        if label == "cumulative":
            h = BackfillHarness(
                tmp_path,
                module=mutant,
                approval_overrides={"max_records": expected["max_records"], "max_records_per_period": expected["max_records"]},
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
                        "device_id": CASES_DATA["source"]["2026-02-01T00:00:00Z"][0]["device_id"],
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
                dry = mutant.plan(h.job, h.approval, ROLES, h.source, LATEST, h.queue, h.progress)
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
                h.source.make_available("2026-02-03T00:00:00Z", CASES_DATA["missing_period_later_available"])
                h.run()
                assert h.receipts() == expected["mutated_receipts"]
            else:
                pytest.fail(f"Unhandled mutation label: {label!r}")
        finally:
            h.close()

    else:
        pytest.fail(f"Unhandled negative control operation: {op!r}")
