"""Offline stdlib-only contract verification suite for UAD-E12-WP16-T01-ST02 (#934).

Verifies the historical replay contract (``docs/architecture/contracts/e12-16-replay-history.md``)
and parent T01 implementation (``services/ingest/replay/history/replay_history.py``, #908)
against both:
- the sibling ST01 synthetic fixtures and negative controls
  (``tests/fixtures/uad/e12/replay/history/``, #933), and
- the parent T01 reference fixture
  (``services/ingest/replay/history/replay-history-fixtures.json``, #908).

Package-specific invariant:
  "Same pinned input/version produces same output with lineage and no outbound
  workload; checkpoint supports restart."

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network, synthetic data only. Records explicit unexercised capabilities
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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP16-T01-ST02.md"
PARENT_WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP16-T01.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-16-replay-history.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

PARENT_DIR = ROOT / "services" / "ingest" / "replay" / "history"
REPLAY_MODULE_PATH = PARENT_DIR / "replay_history.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "replay-history-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_ingest_replay_history.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "replay" / "history"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp16_st01_historical_replay.py"

PACKAGE_INVARIANT = (
    "Same pinned input/version produces same output with lineage and no outbound "
    "workload; checkpoint supports restart."
)

FORBIDDEN_NETWORK_PROCESS_MODULES = frozenset(
    {
        "socket",
        "subprocess",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "multiprocessing",
        "durable_queue",
        "observations_endpoint",
    }
)

SECRET_PATTERNS = (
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
        "capability_id": "UNEXERCISED-POSTGRESQL-USER-DATA-TABLES-AND-RLS",
        "boundary": "docs/architecture/contracts/e12-16-replay-history.md#10-open-items",
        "verified_offline": False,
        "reason": (
            "ProjectionStore is a SQLite reference store; production per-version "
            "projection tables inside PostgreSQL user_data with Row-Level Security (RLS) "
            "and explicit promotion of a verified replay version to live are outside "
            "this offline contract."
        ),
    },
    {
        "capability_id": "UNEXERCISED-APPROVAL-REGISTRY-SOURCE-OF-TRUTH",
        "boundary": "docs/architecture/contracts/e12-16-replay-history.md#10-open-items",
        "verified_offline": False,
        "reason": (
            "ReplaySpec.approvals carries caller-pinned synthetic approval IDs; "
            "integration with the upstream redaction/approval registry and data-owner "
            "revocation lifecycle is unexercised."
        ),
    },
    {
        "capability_id": "UNEXERCISED-DEAD-LETTER-QUARANTINE-REPLAY",
        "boundary": "docs/architecture/contracts/e12-16-replay-history.md#10-open-items",
        "verified_offline": False,
        "reason": (
            "Replay of quarantined dead-letter items (E12-14/E12-15) is governed by a "
            "separate contract and is not exercised by historical replay."
        ),
    },
    {
        "capability_id": "UNEXERCISED-PROVISIONAL-BATCH-SIZE-CALIBRATION",
        "boundary": "services/ingest/replay/history/replay_history.py#MAX_BATCH_SIZE",
        "verified_offline": False,
        "reason": (
            "MAX_BATCH_SIZE=500 is provisional and not load-measured; ST01 and parent "
            "fixtures only exercise small batch sizes (batch_size=2 and batch_size=3)."
        ),
    },
    {
        "capability_id": "UNEXERCISED-CONCURRENT-MULTIPROCESS-WRITER-CONTENTION",
        "boundary": "services/ingest/replay/history/replay_history.py#ProjectionStore",
        "verified_offline": False,
        "reason": (
            "Checkpoint restart is verified sequentially across closed/reopened SQLite "
            "connections; concurrent multi-process replay writers and PostgreSQL lock "
            "contention are unexercised."
        ),
    },
    {
        "capability_id": "UNEXERCISED-MULTI-SCHEMA-UPGRADE-PATHS",
        "boundary": "services/ingest/replay/history/replay_history.py#SUPPORTED_SCHEMA_VERSIONS",
        "verified_offline": False,
        "reason": (
            "SUPPORTED_SCHEMA_VERSIONS contains only ('1.0.0',); multi-version schema "
            "co-existence and cross-version normalizer migrations are unexercised."
        ),
    },
)


def _load_replay_module(
    source: str | None = None,
    module_name: str = "e12_wp16_st02_replay_history",
) -> Any:
    """Load replay_history.py via spec_from_file_location with sys.modules pre-registered."""
    if source is None and module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, REPLAY_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        exec(compile(source, str(REPLAY_MODULE_PATH), "exec"), mod.__dict__)
    return mod


rh = _load_replay_module()

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_SPEC_DICT: dict[str, Any] = ST01_CASES_DATA["spec"]
ST01_ITEMS: list[dict[str, Any]] = ST01_CASES_DATA["items"]
ST01_EXPECTED: dict[str, Any] = ST01_CASES_DATA["expected"]
ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]

PARENT_SPEC_DICT: dict[str, Any] = PARENT_FIXTURE_DATA["spec"]
PARENT_ITEMS: list[dict[str, Any]] = PARENT_FIXTURE_DATA["items"]
PARENT_EXPECTED: dict[str, Any] = PARENT_FIXTURE_DATA["expected"]
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]


def _make_spec(spec_dict: dict[str, Any] = ST01_SPEC_DICT, module: Any = rh, **overrides: Any) -> Any:
    merged = {
        **spec_dict,
        "schema_versions": tuple(spec_dict["schema_versions"]),
        "approvals": tuple(spec_dict["approvals"]),
        **overrides,
    }
    if isinstance(merged.get("schema_versions"), list):
        merged["schema_versions"] = tuple(merged["schema_versions"])
    if isinstance(merged.get("approvals"), list):
        merged["approvals"] = tuple(merged["approvals"])
    return module.ReplaySpec(**merged)


def _resolve_expected(value: Any, key: str, expected_map: dict[str, Any] = ST01_EXPECTED) -> Any:
    return expected_map[key] if value == "=expected" else value


def _offline_guard():
    return (
        unittest.mock.patch.object(socket.socket, "connect", side_effect=AssertionError("offline-only: no connect")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("offline-only: no sockets")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("offline-only: no Popen")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("offline-only: no run")),
        unittest.mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("offline-only: no urlopen")),
    )


def _assert_projected_rows_lineage_and_isolation(
    rows: list[dict[str, Any]],
    spec: Any,
    items: list[dict[str, Any]],
) -> None:
    """Verify lineage, three-collections isolation, replay pin metadata, and zero control keys."""
    approvals = set(spec.approvals)
    expected_projection_lineage_keys = set(rh.lineage.PROJECTION_LINEAGE_FIELDS)

    for row in rows:
        lin = row["lineage"]
        source_env = next(
            item["envelope"]
            for item in items
            if (
                f"{item['envelope']['source_id']}/{item['envelope']['source_record_id']}" == row["key"]
                and rh.sha256(rh.canonical(item["envelope"]["raw_value"])) == lin["raw_sha256"]
            )
        )
        assert lin["provenance_version"] == rh.lineage.PROVENANCE_VERSION
        assert lin["source_id"] == source_env["source_id"]
        assert lin["source_record_id"] == source_env["source_record_id"]
        assert lin["device_id"] == source_env["device_id"]
        assert lin["observed_at"] == source_env["observed_at"]
        assert lin["ingested_at"] == source_env["ingested_at"]
        assert lin["collector_version"] == source_env["collector_version"]
        assert lin["schema_version"] == source_env["schema_version"]

        assert lin["raw_sha256"] == row["observation"]["raw_lineage"]["raw_digest"]
        assert lin["raw_sha256"] == row["catalog_projection"]["lineage"]["raw_digest"]

        # Three-collections boundary: catalog_projection stays free of unit/tenant identity.
        assert rh.normalizer.projection_leaks_unit_identity(row["catalog_projection"]) == []
        prov = row["catalog_projection"]["provenance"]
        assert set(prov.keys()) == expected_projection_lineage_keys
        assert "device_id" not in prov
        assert "tenant_id" not in prov
        assert prov["raw_sha256"] == lin["raw_sha256"]

        # Pinned replay provenance block.
        replay_meta = row["replay"]
        assert replay_meta["contract_version"] == rh.REPLAY_CONTRACT_VERSION
        assert replay_meta["input_digest"] == spec.input_digest
        assert replay_meta["input_fingerprint"] == spec.input_fingerprint()
        assert replay_meta["normalizer_version"] == spec.normalizer_version
        assert replay_meta["approvals"] == sorted(spec.approvals)
        if replay_meta["source_class"] == "sanitized":
            assert replay_meta["approval_id"] in approvals

        # Zero workload control keys anywhere in persisted row.
        assert not rh.CONTROL_KEYS.intersection(rh._keys_at_any_depth(row))


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Inspect ST01 fixtures against replay_history.py and report fixture/contract gaps."""
    gaps = [dict(item) for item in UNEXERCISED_CAPABILITIES]

    source_classes = {item.get("source_class") for item in ST01_ITEMS}
    has_raw_ref = any(
        isinstance(item.get("envelope"), dict) and "raw_ref" in item["envelope"]
        for item in ST01_ITEMS
    )
    has_payload_schema = any(
        isinstance(item.get("envelope"), dict) and "payload_schema" in item["envelope"]
        for item in ST01_ITEMS
    )
    nested_control_in_normalized = any(
        isinstance(item.get("envelope"), dict)
        and rh.CONTROL_KEYS.intersection(rh._keys_at_any_depth(item["envelope"].get("normalized_value")))
        for item in ST01_ITEMS
    )

    if not (source_classes - set(rh.SOURCE_CLASSES)):
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ST01-UNKNOWN-SOURCE-CLASS",
                "boundary": "services/ingest/replay/history/replay_history.py#plan(source_class)",
                "verified_offline": True,
                "reason": (
                    f"ST01 items only use source_class values {sorted(source_classes)}; "
                    "unknown source_class -> sanitized_not_approved is covered by ST02 edge test."
                ),
            }
        )
    if not has_raw_ref and not has_payload_schema:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ST01-RAW-REF-AND-PAYLOAD-SCHEMA-DIGEST",
                "boundary": "services/ingest/replay/history/replay_history.py#_content_digest",
                "verified_offline": True,
                "reason": (
                    "ST01 items do not populate optional raw_ref or payload_schema envelope fields; "
                    "_content_digest sensitivity to raw_ref/payload_schema is verified by ST02 edge test."
                ),
            }
        )
    if not nested_control_in_normalized:
        gaps.append(
            {
                "capability_id": "UNEXERCISED-ST01-NESTED-CONTROL-KEY-IN-NORMALIZED",
                "boundary": "services/ingest/replay/history/replay_history.py#plan(passive_only)",
                "verified_offline": True,
                "reason": (
                    "ST01 passive_only item places run_benchmarks only in top-level raw_value; "
                    "deeply nested control keys inside normalized_value are verified by ST02 edge test."
                ),
            }
        )
    return gaps


def build_contract_verification_report() -> dict[str, Any]:
    """Build structured ST02 verification evidence summary including unexercised items."""
    return {
        "work_item": "UAD-E12-WP16-T01-ST02",
        "issue": 934,
        "parent_issue": 908,
        "sibling_fixture_issue": 933,
        "contract": "uad.e12.replay.history",
        "contract_version": rh.REPLAY_CONTRACT_VERSION,
        "package_invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "st01_cases_verified": len(ST01_CASES),
        "st01_negative_controls_verified": len(ST01_CONTROLS),
        "parent_cases_verified": len(PARENT_CASES),
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_st02_contract_artifacts_static_discipline_and_uniqueness() -> None:
    for required_path in (
        WORK_ITEM_PROMPT_PATH,
        PARENT_WORK_ITEM_PROMPT_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        REPLAY_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
    ):
        assert required_path.exists(), f"Missing required artifact: {required_path}"

    # No __init__.py in forbidden directories.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()

    # Globally unique basename for this contract test file.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    # Synthetic-only and secret-lint checks across ST01 and parent fixtures + this suite.
    for data, expected_issue in ((ST01_CASES_DATA, 933), (ST01_CONTROLS_DATA, 933)):
        assert data["issue"] == expected_issue
        assert data["parent_issue"] == 908
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
    assert PARENT_FIXTURE_DATA["synthetic"] is True

    for path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, ST01_README_PATH, PARENT_FIXTURE_PATH, Path(__file__)):
        raw = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{path.name}: matched forbidden secret pattern {rx.pattern}"

    # AST verification of replay_history.py: stdlib + uad_provenance only, no network/process/clock.
    source_text = REPLAY_MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source_text)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    assert imported_roots <= (set(sys.stdlib_module_names) | {"uad_provenance"})
    assert not (imported_roots & FORBIDDEN_NETWORK_PROCESS_MODULES)
    assert "time" not in imported_roots
    assert "datetime" not in imported_roots

    # Contract doc traceability against ST01 spec and parent cases.
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "ReplaySpec",
        "input_digest",
        "output_digest",
        "ProjectionStore",
        "user_data",
        "passive_only",
        "checkpoint_spec_mismatch",
        "projection_version_not_isolated",
    ):
        assert token in contract_doc, f"Contract doc missing token: {token}"


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_positive_contract_cases(tmp_path: Path, case: dict[str, Any]) -> None:
    op = case["operation"]
    exp = case["expected"]
    spec = _make_spec(ST01_SPEC_DICT)
    db_path = str(tmp_path / f"{case['case_id'].lower()}.sqlite")

    if op == "dry_run":
        store = rh.ProjectionStore(db_path) if case["use_store"] else None
        try:
            g1, g2, g3, g4, g5 = _offline_guard()
            with g1, g2, g3, g4, g5:
                report = rh.replay(spec, copy.deepcopy(ST01_ITEMS), store, dry_run=True)
            assert report["dry_run"] is exp["dry_run"]
            assert report["rows_planned"] == exp["rows_planned"]
            assert report["rows_written"] == exp["rows_written"]
            assert report["batches_committed"] == exp["batches_committed"]
            assert report["output_digest"] == _resolve_expected(exp["output_digest"], "output_digest")
            if "counts" in exp:
                assert report["counts"] == _resolve_expected(exp["counts"], "counts")
            if store is not None:
                assert len(store.rows(spec.projection_version)) == exp["store_rows"]
                assert store.checkpoint(spec.projection_version) is exp["checkpoint"]
        finally:
            if store is not None:
                store.close()
        return

    if op == "full_replay":
        store = rh.ProjectionStore(db_path)
        try:
            g1, g2, g3, g4, g5 = _offline_guard()
            with g1, g2, g3, g4, g5:
                report = rh.replay(spec, copy.deepcopy(ST01_ITEMS), store)
            assert report["rows_written"] == exp["rows_written"]
            assert report["batches_committed"] == exp["batches_committed"]
            assert report["output_digest"] == _resolve_expected(exp["output_digest"], "output_digest")
            rows = store.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
            assert store.versions() == exp["versions"]
            ckpt = store.checkpoint(spec.projection_version)
            assert ckpt is not None
            assert ckpt["status"] == exp["checkpoint_status"]
            assert ckpt["next_row"] == exp["checkpoint_next_row"]
            _assert_projected_rows_lineage_and_isolation(rows, spec, ST01_ITEMS)
        finally:
            store.close()
        return

    if op == "reversed_input":
        reversed_items = list(reversed(copy.deepcopy(ST01_ITEMS)))
        assert rh.input_digest(reversed_items) == spec.input_digest
        statuses, rows = rh.plan(spec, reversed_items)
        assert [[s["key"].split("/")[1], s["status"]] for s in statuses] == ST01_EXPECTED["statuses_in_replay_order"]
        assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
        kept = next(r for r in rows if r["key"].endswith("st01-rec-0001"))
        assert kept["replay"]["source_class"] == exp["kept_source_class_for_rec_0001"]
        assert kept["replay"]["approval_id"] == exp["kept_approval_id_for_rec_0001"]
        return

    if op == "nonmatching_schema_record":
        statuses, rows = rh.plan(spec, copy.deepcopy(ST01_ITEMS))
        target = case["target_record_id"]
        assert [s["status"] for s in statuses if s["key"].endswith(target)] == [exp["status"]]
        assert any(r["key"].endswith(target) for r in rows) is exp["projected"]
        return

    if op == "nonmatching_schema_spec":
        store = rh.ProjectionStore(db_path)
        bad_spec = _make_spec(ST01_SPEC_DICT, schema_versions=tuple(case["schema_versions"]))
        try:
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(bad_spec, copy.deepcopy(ST01_ITEMS), store)
            assert exc_info.value.reason == exp["refused"]
            assert len(store.rows(bad_spec.projection_version)) == exp["store_rows"]
            assert store.checkpoint(bad_spec.projection_version) is exp["checkpoint"]
        finally:
            store.close()
        return

    if op == "interrupted_stop_and_resume":
        store = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ST01_ITEMS), store, stop_after_batches=case["stop_after_batches"])
            assert len(store.rows(spec.projection_version)) == exp["rows_after_stop"]
            ckpt = store.checkpoint(spec.projection_version)
            assert ckpt is not None
            assert ckpt["status"] == exp["checkpoint_status_after_stop"]
            assert ckpt["next_row"] == exp["checkpoint_next_row_after_stop"]

            resumed = rh.replay(spec, copy.deepcopy(ST01_ITEMS), store)
            assert resumed["resumed_from_row"] == exp["resumed_from_row"]
            assert resumed["rows_written"] == exp["rows_written_on_resume"]
            assert resumed["batches_committed"] == exp["batches_committed_on_resume"]
            rows = store.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
            assert store.checkpoint(spec.projection_version)["status"] == exp["checkpoint_status_after_resume"]
        finally:
            store.close()
        return

    if op == "interrupted_fault_inside_batch":
        store = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ST01_ITEMS), store, fail_inside_batch=case["fail_inside_batch"])
            assert len(store.rows(spec.projection_version)) == exp["rows_after_fault"]
            ckpt = store.checkpoint(spec.projection_version)
            assert ckpt is not None
            assert ckpt["next_row"] == exp["checkpoint_next_row_after_fault"]
            assert ckpt["status"] == exp["checkpoint_status_after_fault"]
        finally:
            store.close()

        reopened = rh.ProjectionStore(db_path)
        try:
            resumed = rh.replay(spec, copy.deepcopy(ST01_ITEMS), reopened)
            assert resumed["resumed_from_row"] == exp["resumed_from_row"]
            assert resumed["rows_written"] == exp["rows_written_on_resume"]
            rows = reopened.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
        finally:
            reopened.close()
        return

    if op == "interrupted_reopen_store":
        first = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ST01_ITEMS), first, stop_after_batches=case["stop_after_batches"])
            assert len(first.rows(spec.projection_version)) == exp["rows_after_stop"]
        finally:
            first.close()

        second = rh.ProjectionStore(db_path)
        try:
            resumed = rh.replay(spec, copy.deepcopy(ST01_ITEMS), second)
            assert resumed["resumed_from_row"] == exp["resumed_from_row"]
            assert resumed["rows_written"] == exp["rows_written_on_resume"]
            assert resumed["batches_committed"] == exp["batches_committed_on_resume"]
            rows = second.rows(spec.projection_version)
            assert len(rows) == exp["store_rows"]
            assert rh.output_digest(rows) == _resolve_expected(exp["output_digest"], "output_digest")
        finally:
            second.close()
        return

    if op == "duplicate_replay_same_version":
        store = rh.ProjectionStore(db_path)
        try:
            rh.replay(spec, copy.deepcopy(ST01_ITEMS), store)
            second = rh.replay(spec, copy.deepcopy(ST01_ITEMS), store)
            assert second["already_complete"] is exp["already_complete"]
            assert second["rows_written"] == exp["rows_written"]
            assert second["batches_committed"] == exp["batches_committed"]
            assert second["output_digest"] == _resolve_expected(exp["output_digest"], "output_digest")
            assert len(store.rows(spec.projection_version)) == exp["store_rows"]
        finally:
            store.close()
        return

    if op == "duplicate_replay_other_version":
        store = rh.ProjectionStore(db_path)
        try:
            rh.replay(spec, copy.deepcopy(ST01_ITEMS), store)
            before_v1 = store.rows(spec.projection_version)
            other_spec = replace(
                spec,
                projection_version=case["other_projection_version"],
                batch_size=case["other_batch_size"],
            )
            report = rh.replay(other_spec, copy.deepcopy(ST01_ITEMS), store)
            assert report["rows_written"] == exp["rows_written"]
            assert report["batches_committed"] == exp["batches_committed"]
            other_rows = store.rows(other_spec.projection_version)
            assert len(other_rows) == exp["store_rows"]
            assert rh.output_digest(other_rows) == _resolve_expected(exp["output_digest"], "output_digest")
            assert store.rows(spec.projection_version) == before_v1
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "duplicate_and_conflict_records":
        statuses, rows = rh.plan(spec, copy.deepcopy(ST01_ITEMS))
        assert [s["status"] for s in statuses if s["key"].endswith("st01-rec-0001")] == exp["rec_0001_statuses"]
        assert sum(1 for r in rows if r["key"].endswith("st01-rec-0001")) == exp["rec_0001_rows"]

        assert [s["status"] for s in statuses if s["key"].endswith("st01-rec-0002")] == exp["rec_0002_statuses"]
        kept_0002 = next(r for r in rows if r["key"].endswith("st01-rec-0002"))
        assert kept_0002["observation"]["raw_value"] == exp["rec_0002_kept_raw_value"]

        assert [s["status"] for s in statuses if s["key"].endswith("st01-rec-0003")] == exp["rec_0003_statuses"]
        kept_0003 = next(r for r in rows if r["key"].endswith("st01-rec-0003"))
        assert kept_0003["observation"]["normalized_value"]["value_state"] == exp["rec_0003_kept_value_state"]
        return

    if op == "status_and_scope_coverage":
        statuses, rows = rh.plan(spec, copy.deepcopy(ST01_ITEMS))
        assert {k: sum(1 for s in statuses if s["status"] == k) for k in rh.STATUSES} == _resolve_expected(
            exp["counts"], "counts"
        )
        assert [[s["key"].split("/")[1], s["status"]] for s in statuses] == _resolve_expected(
            exp["statuses_in_replay_order"], "statuses_in_replay_order"
        )
        seen_ids = {s["key"].split("/")[1] for s in statuses}
        for excluded_id in _resolve_expected(exp["out_of_scope_record_ids"], "out_of_scope_record_ids"):
            assert excluded_id not in seen_ids
            assert not any(r["key"].endswith(excluded_id) for r in rows)
        return

    pytest.fail(f"Unhandled ST01 case operation: {op!r}")


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls(tmp_path: Path, control: dict[str, Any]) -> None:
    op = control["operation"]
    exp = control["expected"]
    spec = _make_spec(ST01_SPEC_DICT)
    db_path = str(tmp_path / f"{control['control_id'].lower()}.sqlite")

    if op == "spec_refusal":
        store = rh.ProjectionStore(db_path)
        try:
            for bad_version in control["bad_projection_versions"]:
                with pytest.raises(rh.ReplayRefused) as exc_info:
                    rh.replay(replace(spec, projection_version=bad_version), copy.deepcopy(ST01_ITEMS), store)
                assert exc_info.value.reason == exp["refused"]
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "unpinned_input_refusal":
        store = rh.ProjectionStore(db_path)
        mutated = copy.deepcopy(ST01_ITEMS)
        mutated[control["item_index"]]["envelope"]["raw_value"] = control["mutated_raw_value"]
        try:
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(spec, mutated, store)
            assert exc_info.value.reason == exp["refused"]
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "spec_override_refusal":
        store = rh.ProjectionStore(db_path)
        try:
            for overrides in control["overrides_list"]:
                bad_spec = _make_spec(ST01_SPEC_DICT, **overrides)
                with pytest.raises(rh.ReplayRefused) as exc_info:
                    rh.replay(bad_spec, copy.deepcopy(ST01_ITEMS), store)
                assert exc_info.value.reason == exp["refused"]
            assert store.versions() == exp["versions"]
        finally:
            store.close()
        return

    if op == "resume_mismatch_refusal":
        store = rh.ProjectionStore(db_path)
        try:
            with pytest.raises(rh.ReplayInterrupted):
                rh.replay(spec, copy.deepcopy(ST01_ITEMS), store, stop_after_batches=control["stop_after_batches"])
            mismatched = _make_spec(ST01_SPEC_DICT, **control["resume_overrides"])
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(mismatched, copy.deepcopy(ST01_ITEMS), store)
            assert exc_info.value.reason == exp["refused"]
            assert len(store.rows(spec.projection_version)) == exp["rows_preserved"]
        finally:
            store.close()
        return

    if op == "nonempty_without_checkpoint":
        store = rh.ProjectionStore(db_path)
        try:
            store.db.execute(
                "INSERT INTO projection_rows VALUES (?, ?, ?)",
                (spec.projection_version, "synthetic/preexisting", json.dumps({"synthetic": True})),
            )
            with pytest.raises(rh.ReplayRefused) as exc_info:
                rh.replay(spec, copy.deepcopy(ST01_ITEMS), store)
            assert exc_info.value.reason == exp["refused"]
            assert len(store.rows(spec.projection_version)) == exp["rows_preserved"]
            assert store.checkpoint(spec.projection_version) is None
        finally:
            store.close()
        return

    if op == "unapproved_sanitized":
        statuses, rows = rh.plan(replace(spec, approvals=()), copy.deepcopy(ST01_ITEMS))
        denied = sorted({s["key"].split("/")[1] for s in statuses if s["status"] == "sanitized_not_approved"})
        assert denied == sorted(exp["sanitized_not_approved_record_ids"])
        for record_id in denied:
            assert not any(
                r["key"].endswith(record_id) and r["replay"]["source_class"] == "sanitized" for r in rows
            )
        for record_id in exp["absent_without_raw_fallback_ids"]:
            assert not any(r["key"].endswith(record_id) for r in rows)
        return

    if op == "blocked_records_absent":
        store = rh.ProjectionStore(db_path)
        try:
            report = rh.replay(spec, copy.deepcopy(ST01_ITEMS), store)
            rows = store.rows(spec.projection_version)
            for record_id, expected_status in control["blocked_records"].items():
                matched = [s["status"] for s in report["statuses"] if s["key"].endswith(record_id)]
                assert matched == [expected_status], record_id
                assert sum(1 for r in rows if r["key"].endswith(record_id)) == exp["projected_count_for_blocked"]
        finally:
            store.close()
        return

    if op == "guard_mutation":
        source = REPLAY_MODULE_PATH.read_text(encoding="utf-8")
        old = control["old"]
        new = control["new"]
        label = control["mutation_label"]
        assert source.count(old) == 1, f"{control['control_id']}: expected unique snippet"
        mutant = _load_replay_module(
            source.replace(old, new),
            module_name=f"e12_wp16_st02_mutant_{label}",
        )
        m_spec = _make_spec(ST01_SPEC_DICT, module=mutant)
        m_store = mutant.ProjectionStore(str(tmp_path / f"mutant_{label}.sqlite"))
        try:
            if label == "order":
                reversed_statuses = [
                    s["status"] for s in mutant.plan(m_spec, list(reversed(copy.deepcopy(ST01_ITEMS))))[0]
                ]
                assert reversed_statuses != [status for _, status in ST01_EXPECTED["statuses_in_replay_order"]]
            elif label == "tiebreak":
                kept_classes = {
                    next(r for r in mutant.plan(m_spec, dataset)[1] if r["key"].endswith("st01-rec-0001"))[
                        "replay"
                    ]["source_class"]
                    for dataset in (copy.deepcopy(ST01_ITEMS), list(reversed(copy.deepcopy(ST01_ITEMS))))
                }
                assert len(kept_classes) == 2
            elif label == "atomic":
                with pytest.raises(mutant.ReplayInterrupted):
                    mutant.replay(m_spec, copy.deepcopy(ST01_ITEMS), m_store, fail_inside_batch=1)
                assert len(m_store.rows(m_spec.projection_version)) != 2
            elif label == "fingerprint":
                with pytest.raises(mutant.ReplayInterrupted):
                    mutant.replay(m_spec, copy.deepcopy(ST01_ITEMS), m_store, stop_after_batches=1)
                mutant.replay(replace(m_spec, window_end="2026-04-10T18:00:00Z"), copy.deepcopy(ST01_ITEMS), m_store)
                assert mutant.output_digest(m_store.rows(m_spec.projection_version)) != ST01_EXPECTED["output_digest"]
            elif label == "approvals":
                with pytest.raises(mutant.ReplayInterrupted):
                    mutant.replay(m_spec, copy.deepcopy(ST01_ITEMS), m_store, stop_after_batches=1)
                with pytest.raises(Exception) as exc_info:
                    mutant.replay(replace(m_spec, approvals=()), copy.deepcopy(ST01_ITEMS), m_store)
                    assert mutant.output_digest(m_store.rows(m_spec.projection_version)) != ST01_EXPECTED["output_digest"]
                    raise AssertionError("mixed approvals without ReplayRefused")
                assert not isinstance(exc_info.value, mutant.ReplayRefused)
            elif label == "isolation":
                mutant.replay(replace(m_spec, projection_version="live"), copy.deepcopy(ST01_ITEMS), m_store)
                assert m_store.versions() == ["live"]
            elif label == "passive":
                assert any(r["key"].endswith("st01-rec-0012") for r in mutant.plan(m_spec, copy.deepcopy(ST01_ITEMS))[1])
            else:
                pytest.fail(f"Unknown mutation_label: {label!r}")
        finally:
            m_store.close()
        return

    pytest.fail(f"Unhandled ST01 negative control operation: {op!r}")


def test_parent_t01_fixture_compatibility_and_determinism(tmp_path: Path) -> None:
    """Cross-verify the parent T01 fixture alongside ST01 to confirm full contract compatibility."""
    spec = _make_spec(PARENT_SPEC_DICT)
    assert rh.input_digest(PARENT_ITEMS) == PARENT_SPEC_DICT["input_digest"]

    statuses, rows = rh.plan(spec, copy.deepcopy(PARENT_ITEMS))
    assert [[s["key"].split("/")[1], s["status"]] for s in statuses] == PARENT_EXPECTED["statuses_in_replay_order"]
    assert {k: sum(1 for s in statuses if s["status"] == k) for k in rh.STATUSES} == PARENT_EXPECTED["counts"]
    assert len(rows) == PARENT_EXPECTED["rows_planned"]
    assert rh.output_digest(rows) == PARENT_EXPECTED["output_digest"]

    store = rh.ProjectionStore(str(tmp_path / "parent_compat.sqlite"))
    try:
        g1, g2, g3, g4, g5 = _offline_guard()
        with g1, g2, g3, g4, g5:
            dry = rh.replay(spec, copy.deepcopy(PARENT_ITEMS), store, dry_run=True)
            assert dry["output_digest"] == PARENT_EXPECTED["output_digest"]
            assert dry["rows_written"] == 0
            assert store.checkpoint(spec.projection_version) is None

            report = rh.replay(spec, copy.deepcopy(PARENT_ITEMS), store)
            assert report["rows_written"] == PARENT_EXPECTED["rows_planned"]
            assert report["output_digest"] == PARENT_EXPECTED["output_digest"]
            _assert_projected_rows_lineage_and_isolation(store.rows(spec.projection_version), spec, PARENT_ITEMS)
    finally:
        store.close()


def test_invariant_determinism_batch_size_and_fingerprint_sensitivity(tmp_path: Path) -> None:
    """Verify same pinned input/version -> same output across permutations, batch sizes, and versions."""
    base_spec = _make_spec(ST01_SPEC_DICT)
    rotated = ST01_ITEMS[5:] + ST01_ITEMS[:5]
    reversed_items = list(reversed(copy.deepcopy(ST01_ITEMS)))
    interleaved = ST01_ITEMS[::2] + ST01_ITEMS[1::2]

    for permutation in (ST01_ITEMS, rotated, reversed_items, interleaved):
        assert rh.input_digest(permutation) == base_spec.input_digest
        statuses, rows = rh.plan(base_spec, copy.deepcopy(permutation))
        assert [[s["key"].split("/")[1], s["status"]] for s in statuses] == ST01_EXPECTED["statuses_in_replay_order"]
        assert rh.output_digest(rows) == ST01_EXPECTED["output_digest"]

    # input_fingerprint ignores projection_version & batch_size, and normalizes tuple order.
    same_fp_spec = replace(
        base_spec,
        projection_version="replay-st02-synthetic-other",
        batch_size=7,
        schema_versions=("1.0.0",),
        approvals=("appr-synthetic-st01-ok",),
    )
    assert same_fp_spec.input_fingerprint() == base_spec.input_fingerprint()

    # Changing any output-deciding field must alter input_fingerprint().
    for field_override in (
        {"tenant_id": ST01_CASES_DATA["tenants"]["tenant_beta"]},
        {"window_start": "2026-04-10T00:00:01Z"},
        {"window_end": "2026-04-11T00:00:01Z"},
        {"input_digest": "sha256:" + "0" * 64},
        {"normalizer_version": "1.0.1"},
        {"schema_versions": ("1.0.0", "2.0.0")},
        {"approvals": ()},
    ):
        assert replace(base_spec, **field_override).input_fingerprint() != base_spec.input_fingerprint()

    # Batch sizes 1, 2, 3, 7, 500 across distinct isolated versions yield identical rows & output_digest.
    store = rh.ProjectionStore(str(tmp_path / "batch_sweep.sqlite"))
    try:
        expected_rows = None
        for idx, batch_size in enumerate((1, 2, 3, 7, rh.MAX_BATCH_SIZE)):
            version = f"replay-st02-synthetic-bs-{batch_size}"
            v_spec = replace(base_spec, projection_version=version, batch_size=batch_size)
            report = rh.replay(v_spec, copy.deepcopy(ST01_ITEMS), store)
            assert report["output_digest"] == ST01_EXPECTED["output_digest"]
            rows = store.rows(version)
            assert rh.output_digest(rows) == ST01_EXPECTED["output_digest"]
            if expected_rows is None:
                expected_rows = rows
            else:
                assert rows == expected_rows
            if idx == 0:
                assert report["batches_committed"] == 7
            elif batch_size == rh.MAX_BATCH_SIZE:
                assert report["batches_committed"] == 1
    finally:
        store.close()


def test_invariant_checkpoint_multistage_restart_and_sqlite_durability(tmp_path: Path) -> None:
    """Verify WAL+FULL pragmas and multi-stage stop/fault/reopen checkpoint recovery."""
    db_path = str(tmp_path / "multistage_restart.sqlite")
    spec = _make_spec(ST01_SPEC_DICT, projection_version="replay-st02-synthetic-restart", batch_size=1)

    store1 = rh.ProjectionStore(db_path)
    try:
        journal_mode = store1.db.execute("PRAGMA journal_mode").fetchone()[0]
        synchronous_mode = store1.db.execute("PRAGMA synchronous").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        assert int(synchronous_mode) == 2  # SQLite synchronous = FULL

        with pytest.raises(rh.ReplayInterrupted):
            rh.replay(spec, copy.deepcopy(ST01_ITEMS), store1, stop_after_batches=2)
        assert len(store1.rows(spec.projection_version)) == 2
        assert store1.checkpoint(spec.projection_version)["next_row"] == 2
        assert store1.checkpoint(spec.projection_version)["status"] == "running"
    finally:
        store1.close()

    # Reopen, advance 1 more batch, then fault inside the following batch (batch_index=1 in resumed loop).
    store2 = rh.ProjectionStore(db_path)
    try:
        with pytest.raises(rh.ReplayInterrupted):
            rh.replay(spec, copy.deepcopy(ST01_ITEMS), store2, fail_inside_batch=1)
        assert len(store2.rows(spec.projection_version)) == 3
        ckpt = store2.checkpoint(spec.projection_version)
        assert ckpt is not None
        assert ckpt["next_row"] == 3
        assert ckpt["status"] == "running"
    finally:
        store2.close()

    # Final resume completes remaining 4 rows cleanly.
    store3 = rh.ProjectionStore(db_path)
    try:
        g1, g2, g3, g4, g5 = _offline_guard()
        with g1, g2, g3, g4, g5:
            final_report = rh.replay(spec, copy.deepcopy(ST01_ITEMS), store3)
        assert final_report["resumed_from_row"] == 3
        assert final_report["rows_written"] == 4
        assert final_report["batches_committed"] == 4
        assert final_report["output_digest"] == ST01_EXPECTED["output_digest"]
        assert store3.checkpoint(spec.projection_version)["status"] == "complete"
        assert store3.checkpoint(spec.projection_version)["next_row"] == 7
        _assert_projected_rows_lineage_and_isolation(store3.rows(spec.projection_version), spec, ST01_ITEMS)
    finally:
        store3.close()


def test_edge_cases_isolation_pattern_nested_control_keys_raw_ref_and_empty_scope(tmp_path: Path) -> None:
    """Exercise synthetic boundary cases not directly present in ST01 fixture items."""
    # 1. projection_version regex boundaries (^replay-[a-z0-9][a-z0-9-]{0,62}$)
    for bad_ver in ("live", "replay-", "replay-Upper", "replay_under", "replay-" + "a" * 64):
        spec = _make_spec(ST01_SPEC_DICT, projection_version=bad_ver)
        with pytest.raises(rh.ReplayRefused) as exc_info:
            rh.plan(spec, copy.deepcopy(ST01_ITEMS))
        assert exc_info.value.reason == "projection_version_not_isolated", bad_ver

    # 2. Unknown source_class -> sanitized_not_approved
    bad_source_class_item = copy.deepcopy(ST01_ITEMS[0])
    bad_source_class_item["source_class"] = "derived-synthetic"
    bad_source_class_item["envelope"]["source_record_id"] = "st02-edge-source-class"

    # 3. Deeply nested control key inside normalized_value -> passive_only
    nested_control_item = copy.deepcopy(ST01_ITEMS[0])
    nested_control_item["envelope"]["source_record_id"] = "st02-edge-nested-control"
    nested_control_item["envelope"]["normalized_value"]["nested_meta"] = [{"workload_control": "deny"}]

    # 4. Same raw_value/normalized_value with differing raw_ref -> conflict (not duplicate)
    raw_ref_a = copy.deepcopy(ST01_ITEMS[0])
    raw_ref_a["envelope"]["source_record_id"] = "st02-edge-raw-ref"
    raw_ref_a["envelope"]["raw_ref"] = "synthetic://blob/part-1"
    raw_ref_b = copy.deepcopy(raw_ref_a)
    raw_ref_b["envelope"]["raw_ref"] = "synthetic://blob/part-2"

    edge_items = [bad_source_class_item, nested_control_item, raw_ref_a, raw_ref_b]
    edge_spec = _make_spec(
        ST01_SPEC_DICT,
        projection_version="replay-st02-synthetic-edge",
        input_digest=rh.input_digest(edge_items),
    )
    statuses, rows = rh.plan(edge_spec, edge_items)
    by_rec = {}
    for entry in statuses:
        rec = entry["key"].split("/")[1]
        by_rec.setdefault(rec, []).append(entry["status"])
    assert by_rec["st02-edge-source-class"] == ["sanitized_not_approved"]
    assert by_rec["st02-edge-nested-control"] == ["passive_only"]
    assert by_rec["st02-edge-raw-ref"] == ["projected", "conflict"]
    assert len(rows) == 1

    # 5. Empty in-scope result (tenant with zero matching items) completes cleanly
    empty_spec = _make_spec(
        ST01_SPEC_DICT,
        tenant_id="9e2a1b40-7c11-4f88-c303-000000000934",
        projection_version="replay-st02-synthetic-empty",
    )
    store = rh.ProjectionStore(str(tmp_path / "empty_scope.sqlite"))
    try:
        report = rh.replay(empty_spec, copy.deepcopy(ST01_ITEMS), store)
        assert report["rows_planned"] == 0
        assert report["rows_written"] == 0
        assert report["batches_committed"] == 0
        assert store.checkpoint(empty_spec.projection_version)["status"] == "complete"
        again = rh.replay(empty_spec, copy.deepcopy(ST01_ITEMS), store)
        assert again["already_complete"] is True
    finally:
        store.close()


def test_unexercised_capabilities_and_verification_report() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP16-T01-ST02"
    assert report["issue"] == 934
    assert report["parent_issue"] == 908
    assert report["sibling_fixture_issue"] == 933
    assert report["package_invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["st01_cases_verified"] == len(ST01_CASES)
    assert report["st01_negative_controls_verified"] == len(ST01_CONTROLS)

    gaps = report["unexercised_capabilities"]
    gap_ids = {g["capability_id"] for g in gaps}
    assert {item["capability_id"] for item in UNEXERCISED_CAPABILITIES} <= gap_ids
    for gap in gaps:
        assert gap["capability_id"]
        assert gap["boundary"]
        assert isinstance(gap["verified_offline"], bool)
        assert gap["reason"]
