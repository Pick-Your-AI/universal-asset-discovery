"""Offline contract tests for UAD-E16-WP13-T01-ST01 (#1239).

Verifies schedule and expiry-clock exception mapping against the parent T01
module (``docs/security/e16_wp13_enforceable_retention_by_data_class.py``),
the normative specification (``docs/security/retention.md``), and every
synthetic scenario and negative control in
``tests/fixtures/security/retention.json``:
  - Layout hygiene (no __init__.py in tests/contracts/ or docs/security/)
    and synthetic/secret-free fixture checks.
  - Doc-sync parity between ``docs/security/retention.md`` (both
    ``data-class-matrix`` and ``schedule-and-exceptions``) and the fixture,
    plus relative link integrity.
  - Dual-timestamp preservation (``observed_at`` and ``ingested_at``) and
    explicit expiry clock resolution per data class.
  - At-boundary, late-ingestion, and future-dated synthetic inputs across
    ``raw_lineage``, ``device_observations``,
    ``normalized_catalog_references``, ``audit_logs``, and
    ``platform_backups``, plus ``catalog_curated`` exemption.
  - Late ingestion never silently extends retention unless explicitly
    documented (``audit_logs`` sink-commit compliance window).
  - Reprocessing preserves source clocks without extending TTL and fails
    closed on expired/tombstoned records.
  - Fail-closed negative controls for naive timestamps, missing
    ``observed_at``, missing tenant policy, three-collection boundary
    violations, expired reprocessing, and clock rewind.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp13_enforceable_retention_by_data_class.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "retention.json"
DOC_PATH = ROOT / "docs" / "security" / "retention.md"


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_module("uad_e16_wp13_t01_retention", PARENT_MODULE_PATH)

CatalogCuratedEntry = T01.CatalogCuratedEntry
ConsentState = T01.ConsentState
DataClass = T01.DataClass
FakeClock = T01.FakeClock
RetentionAction = T01.RetentionAction
RetentionError = T01.RetentionError
RetentionErrorCode = T01.RetentionErrorCode
RetentionRecord = T01.RetentionRecord
RetentionStoreEngine = T01.RetentionStoreEngine
TenantRetentionPolicy = T01.TenantRetentionPolicy
parse_data_class_matrix_from_doc = T01.parse_data_class_matrix_from_doc
parse_utc_timestamp = T01.parse_utc_timestamp
resolve_expiry_anchor = T01.resolve_expiry_anchor
validate_intake_timestamps = T01.validate_intake_timestamps


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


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


def _build_engine(start: str = "2026-01-01T00:00:00Z") -> tuple[dict[str, Any], Any, Any]:
    spec = _fixture()
    clock = FakeClock(start)
    engine = RetentionStoreEngine(clock=clock)
    skew = spec["max_future_skew_seconds"]
    for raw_pol in spec["synthetic_policies"].values():
        engine.set_policy(_build_policy(raw_pol, skew))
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
    for raw_rec in spec["synthetic_records"]:
        data_class = DataClass(raw_rec["data_class"])
        collection = (
            "all_collections_platform_artifact"
            if data_class is DataClass.PLATFORM_BACKUPS
            else "user_data"
        )
        engine.add_record(
            RetentionRecord(
                record_id=raw_rec["record_id"],
                tenant_id=raw_rec["tenant_id"],
                data_class=data_class,
                observed_at=raw_rec.get("observed_at"),
                ingested_at=raw_rec["ingested_at"],
                created_at=raw_rec["created_at"],
                payload_sha256=raw_rec["payload_sha256"],
                device_id=raw_rec.get("device_id"),
                source_id=raw_rec.get("source_id"),
                source_record_id=raw_rec.get("source_record_id"),
                reprocessed_at=raw_rec.get("reprocessed_at"),
                catalog_id=raw_rec.get("catalog_id"),
                match_confidence=raw_rec.get("match_confidence"),
                unverified=raw_rec.get("unverified", True),
                collection=collection,
            )
        )
    return spec, clock, engine


def _parse_schedule_matrix_from_doc(markdown_text: str) -> list[dict[str, Any]]:
    match = re.search(
        r"<!-- BEGIN schedule-and-exceptions -->\s*(.*?)\s*<!-- END schedule-and-exceptions -->",
        markdown_text,
        re.DOTALL,
    )
    assert match is not None, "missing schedule-and-exceptions markers in docs/security/retention.md"
    lines = [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip().startswith("|")
    ]
    assert len(lines) >= 3
    rows: list[dict[str, Any]] = []
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        assert len(cells) == 7, f"unexpected column count: {cells}"
        rows.append(
            {
                "data_class": cells[0],
                "collection": cells[1],
                "preserves_both_time_fields": cells[2] == "true",
                "expiry_clock": cells[3],
                "silently_extend_on_late_ingestion": cells[4] == "true",
                "documented_exception": cells[5],
                "exception_justification": cells[6],
            }
        )
    return rows


def _record_from_case(spec: dict[str, Any], case: dict[str, Any]) -> Any:
    data_class = DataClass(case["data_class"])
    collection = (
        "all_collections_platform_artifact"
        if data_class is DataClass.PLATFORM_BACKUPS
        else "user_data"
    )
    tenant_id = spec["tenants"][case["tenant_key"]]
    device_key = case.get("device_key")
    device_id = spec["devices"][device_key] if device_key else None
    return RetentionRecord(
        record_id=case["record_id"],
        tenant_id=tenant_id,
        device_id=device_id,
        data_class=data_class,
        observed_at=case.get("observed_at"),
        ingested_at=case["ingested_at"],
        created_at=case["created_at"],
        reprocessed_at=case.get("reprocessed_at"),
        source_id=spec["sources"]["boinc_synthetic"] if data_class in T01.SOURCE_DERIVED_CLASSES else None,
        source_record_id=f"synth-{case['case_id']}",
        payload_sha256="a" * 64,
        catalog_id=case.get("catalog_id"),
        match_confidence=case.get("match_confidence"),
        unverified=case.get("unverified", True),
        collection=collection,
    )


# ---------------------------------------------------------------------------
# 1. Layout hygiene, synthetic markers & doc-sync parity
# ---------------------------------------------------------------------------


def test_layout_has_no_package_init_and_fixture_is_synthetic() -> None:
    for parent in (
        ROOT / "tests" / "contracts",
        ROOT / "docs" / "security",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (parent / "__init__.py").exists(), str(parent)

    spec = _fixture()
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False
    assert spec["silently_extend_retention"] is False

    st01 = spec["schedule_and_exceptions"]
    assert st01["work_item"] == "UAD-E16-WP13-T01-ST01"
    assert st01["issue"] == 1239
    assert st01["parent_work_item"] == "UAD-E16-WP13-T01"
    assert st01["parent_issue"] == 1215
    assert st01["synthetic_only"] is True
    assert st01["contains_real_pii_or_serials"] is False
    assert st01["silently_extend_retention"] is False

    raw = json.dumps(spec)
    for forbidden in ("BEGIN PRIVATE KEY", "-----BEGIN", "ghp_", "github_pat_", "AKIA", "eyJ"):
        assert forbidden not in raw, forbidden


def test_doc_schedule_and_exceptions_matches_fixture_and_links() -> None:
    spec = _fixture()
    doc = _doc()

    for required_phrase in (
        "UAD-E16-WP13-T01-ST01",
        "#1239",
        "observed_at",
        "ingested_at",
        "silently_extend_retention = false",
        "future_dated_timestamp_rejected",
        "test_e16_wp13_st01_map_schedule_and_exceptions.py",
    ):
        assert required_phrase in doc, required_phrase

    # Parent matrix remains synced.
    doc_matrix = parse_data_class_matrix_from_doc(doc)
    assert [r["data_class"] for r in doc_matrix] == [r["data_class"] for r in spec["data_classes"]]

    # ST01 schedule & exceptions matrix matches fixture verbatim.
    parsed_st01 = _parse_schedule_matrix_from_doc(doc)
    expected_st01 = spec["schedule_and_exceptions"]["clock_schedule_matrix"]
    assert parsed_st01 == expected_st01

    # Every class in data_classes is represented in clock_schedule_matrix with identical expiry_clock.
    by_class_parent = {r["data_class"]: r for r in spec["data_classes"]}
    by_class_st01 = {r["data_class"]: r for r in expected_st01}
    assert set(by_class_st01) == set(by_class_parent) == {c.value for c in DataClass}
    for cls_name, row in by_class_st01.items():
        assert row["expiry_clock"] == by_class_parent[cls_name]["expiry_clock"], cls_name
        assert row["collection"] == by_class_parent[cls_name]["collection"], cls_name
        assert row["silently_extend_on_late_ingestion"] is False, cls_name

    # Relative markdown links resolve inside repo root.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------------------------------------------
# 2. Schedule & exception evaluation across at-boundary, late, future inputs
# ---------------------------------------------------------------------------


def test_st01_evaluation_cases_cover_at_boundary_late_and_future_inputs() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    st01 = spec["schedule_and_exceptions"]
    cases = st01["evaluation_cases"]
    skew = timedelta(seconds=st01["max_future_skew_seconds"])

    categories = {c["category"] for c in cases}
    assert categories == {"at_boundary", "late", "future_dated"}

    for case in cases:
        case_id = case["case_id"]
        record = _record_from_case(spec, case)

        # Dual-timestamp preservation on source-derived records.
        if record.data_class in T01.SOURCE_DERIVED_CLASSES:
            assert record.observed_at is not None, case_id
            assert record.ingested_at is not None, case_id
            assert record.observed_at.tzinfo is not None, case_id
            assert record.ingested_at.tzinfo is not None, case_id

        # Intake check for future-dated cases.
        if "expected_intake_error" in case:
            expected_err = case["expected_intake_error"]
            if expected_err is None:
                obs, ing = validate_intake_timestamps(
                    observed_at=case["observed_at"],
                    ingested_at=case["ingested_at"],
                    max_future_skew=skew,
                )
                assert obs == parse_utc_timestamp(case["observed_at"]), case_id
                assert ing == parse_utc_timestamp(case["ingested_at"]), case_id
            else:
                with pytest.raises(RetentionError) as exc_info:
                    validate_intake_timestamps(
                        observed_at=case["observed_at"],
                        ingested_at=case["ingested_at"],
                        max_future_skew=skew,
                    )
                assert exc_info.value.code.value == expected_err, case_id

        # Exact expiry anchor and decision verification.
        anchor = resolve_expiry_anchor(record)
        assert anchor == parse_utc_timestamp(case["expected_expiry_anchor"]), case_id

        decision = engine.decide(record, case["cutoff_at"])
        assert decision.action.value == case["expected_action"], case_id
        assert decision.expiry_anchor == anchor, case_id


def test_parent_late_and_future_inputs_fixture_cases_pass() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    alpha = spec["tenants"]["alpha"]
    dev1 = spec["devices"]["alpha_device_1"]
    skew = timedelta(seconds=spec["max_future_skew_seconds"])
    legacy = spec["fake_clock_scenarios"]["late_and_future_inputs"]

    for key, case in legacy.items():
        rec = RetentionRecord(
            record_id=case["record_id"],
            tenant_id=alpha,
            device_id=dev1,
            data_class=DataClass.RAW_LINEAGE,
            observed_at=case["observed_at"],
            ingested_at=case["ingested_at"],
            created_at=case["ingested_at"],
            payload_sha256="b" * 64,
        )
        if "expected_intake_error" in case:
            with pytest.raises(RetentionError) as exc_info:
                validate_intake_timestamps(
                    observed_at=case["observed_at"],
                    ingested_at=case["ingested_at"],
                    max_future_skew=skew,
                )
            assert exc_info.value.code.value == case["expected_intake_error"], key
            assert engine.decide(rec, case["cutoff_at"]).action.value == case["expected_clamped_action"], key
        elif "expected_eligibility" in case:
            assert engine.decide(rec, case["cutoff_at"]).action.value == case["expected_eligibility"], key
        else:
            assert engine.decide(rec, case["cutoff_at"]).action.value == case["expected_action"], key


def test_late_ingestion_never_extends_source_classes_and_audit_exception_holds() -> None:
    spec, _, engine = _build_engine("2026-01-01T00:00:00Z")
    alpha = spec["tenants"]["alpha"]
    dev1 = spec["devices"]["alpha_device_1"]

    # Source-derived classes (raw_lineage, device_observations, normalized_catalog_references)
    # ingested 19 days late still expire from observed_at.
    for data_class, ttl_days in (
        (DataClass.RAW_LINEAGE, 30),
        (DataClass.DEVICE_OBSERVATIONS, 90),
        (DataClass.NORMALIZED_CATALOG_REFERENCES, 90),
    ):
        observed = parse_utc_timestamp("2026-01-01T00:00:00Z")
        ingested = parse_utc_timestamp("2026-01-20T00:00:00Z")
        rec = RetentionRecord(
            record_id=f"rec-st01-late-check-{data_class.value}",
            tenant_id=alpha,
            device_id=dev1,
            data_class=data_class,
            observed_at=observed,
            ingested_at=ingested,
            created_at=ingested,
            payload_sha256="c" * 64,
            unverified=True,
            catalog_id=None,
            match_confidence=None,
        )
        expiry_at = observed + timedelta(days=ttl_days)
        assert resolve_expiry_anchor(rec) == observed
        assert engine.decide(rec, expiry_at - timedelta(seconds=1)).action is RetentionAction.RETAINED
        assert engine.decide(rec, expiry_at).action is RetentionAction.EXPIRED_TTL
        # Unverified metadata stays explicit until expiry.
        assert rec.unverified is True
        assert rec.catalog_id is None
        assert rec.match_confidence is None

    # Audit logs explicit exception: uses ingested_at and ignores consent revocation.
    audit_rec = engine.records["rec-alpha-audit-07"]
    engine.set_consent(ConsentState(tenant_id=alpha, device_id=None, revoked_at="2026-01-05T00:00:00Z"))
    assert resolve_expiry_anchor(audit_rec) == audit_rec.ingested_at
    assert engine.decide(audit_rec, "2027-01-01T23:59:59Z").action is RetentionAction.RETAINED
    assert engine.decide(audit_rec, "2027-01-02T00:00:00Z").action is RetentionAction.EXPIRED_TTL


def test_catalog_curated_exempt_from_tenant_ttl_and_reprocessing_preserves_clocks() -> None:
    spec, clock, engine = _build_engine("2026-01-01T00:00:00Z")

    # Reprocessing normalized_catalog_references updates match fields without moving observed_at/ingested_at.
    before = engine.records["rec-alpha-catref-05"]
    after = engine.reprocess_record(
        "rec-alpha-catref-05",
        reprocessed_at="2026-02-01T00:00:00Z",
        catalog_id="cat-hw-synthetic-cpu-001",
        match_confidence=0.99,
        unverified=False,
    )
    assert after.observed_at == before.observed_at
    assert after.ingested_at == before.ingested_at
    assert resolve_expiry_anchor(after) == before.observed_at
    assert engine.decide(after, "2026-03-31T23:59:59Z").action is RetentionAction.RETAINED
    assert engine.decide(after, "2026-04-01T00:00:00Z").action is RetentionAction.EXPIRED_TTL

    # Advance well past all tenant TTLs and run expiry sweep: catalog_curated stays untouched.
    clock.advance(timedelta(days=400))
    engine.run_expiry_job("job-st01-catalog-exempt")
    assert set(engine.catalog_entries) == {
        entry["catalog_id"] for entry in spec["synthetic_catalog_entries"]
    }


# ---------------------------------------------------------------------------
# 3. Negative controls (fail-closed enforcement)
# ---------------------------------------------------------------------------


def test_st01_negative_controls_fail_closed() -> None:
    spec, clock, engine = _build_engine("2026-01-01T00:00:00Z")
    alpha = spec["tenants"]["alpha"]
    dev1 = spec["devices"]["alpha_device_1"]
    controls = spec["schedule_and_exceptions"]["negative_controls"]
    assert controls

    for ctrl in controls:
        case_id = ctrl["case_id"]
        op = ctrl["operation"]
        expected_err = ctrl["expected_error"]

        if op == "validate_intake_timestamps":
            with pytest.raises(RetentionError) as exc_info:
                validate_intake_timestamps(
                    observed_at=ctrl["observed_at"],
                    ingested_at=ctrl["ingested_at"],
                )
            assert exc_info.value.code.value == expected_err, case_id

        elif op == "decide":
            tenant_id = ctrl.get("tenant_id", alpha)
            rec = RetentionRecord(
                record_id=f"rec-{case_id}",
                tenant_id=tenant_id,
                device_id=dev1,
                data_class=DataClass.RAW_LINEAGE,
                observed_at="2026-01-01T00:00:00Z",
                ingested_at="2026-01-01T00:01:00Z",
                created_at="2026-01-01T00:01:00Z",
                payload_sha256="d" * 64,
            )
            with pytest.raises(RetentionError) as exc_info:
                engine.decide(rec, ctrl["cutoff_at"])
            assert exc_info.value.code.value == expected_err, case_id

        elif op == "construct_record":
            with pytest.raises(RetentionError) as exc_info:
                RetentionRecord(
                    record_id=f"rec-{case_id}",
                    tenant_id=alpha,
                    device_id=dev1,
                    data_class=DataClass(ctrl["data_class"]),
                    observed_at=ctrl.get("observed_at"),
                    ingested_at=ctrl.get("ingested_at", "2026-01-01T00:01:00Z"),
                    created_at=ctrl.get("ingested_at", "2026-01-01T00:01:00Z"),
                    payload_sha256="e" * 64,
                    collection=ctrl.get("collection", "user_data"),
                )
            assert exc_info.value.code.value == expected_err, case_id

        elif op == "construct_catalog_entry":
            with pytest.raises(RetentionError) as exc_info:
                CatalogCuratedEntry(
                    catalog_id="cat-st01-negative-01",
                    collection=ctrl["collection"],
                    attributes={ctrl["forbidden_key"]: ctrl["forbidden_value"]},
                )
            assert exc_info.value.code.value == expected_err, case_id

        elif op == "reprocess_record":
            with pytest.raises(RetentionError) as exc_info:
                engine.reprocess_record(
                    ctrl["record_id"],
                    reprocessed_at=ctrl["reprocessed_at"],
                )
            assert exc_info.value.code.value == expected_err, case_id

        elif op == "advance_clock":
            with pytest.raises(RetentionError) as exc_info:
                clock.advance(timedelta(seconds=ctrl["delta_seconds"]))
            assert exc_info.value.code.value == expected_err, case_id

        else:
            raise AssertionError(f"Unhandled negative control operation: {op}")
