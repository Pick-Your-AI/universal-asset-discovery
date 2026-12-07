"""Offline contract tests for UAD-E06-WP05-T01-ST01 (#467) and parent T01 (#444).

Validates and replays ``tests/fixtures/uad/initial-inventory/benchmark-normalization.json``
against the benchmark normalization contract
(``tests/integration/compute/benchmark-normalization/e06_benchmark_normalization.py``)
and verifies:
- Deliverable layout and zero unwanted ``__init__.py`` files
- Synthetic-only fixture hygiene, zero secrets/credentials/real serials, and
  deterministic SHA-256 fixture digest
- Exact replay of all 13 planned fixture cases (``BN-001`` through ``BN-013``),
  including FLOP-rate scale factors, shared ``comparable_key`` semantics,
  incomparable FAH credit vs. BOINC throughput values, unrecognized units with
  raw evidence, negative/NaN refusals, undated preservation without timestamp
  fabrication, passive lineage preservation, non-normalize trigger refusal, and
  source version capture
- Additional boundary and refusal invariants for all supported FLOP scales,
  unit formatting variants, zero values, invalid shapes, non-finite/boolean
  values, and architectural constraints.

Python >= 3.12, standard library only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "benchmark-normalization.json"
)
MODULE_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "benchmark-normalization"
    / "e06_benchmark_normalization.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "benchmark-normalization"
    / "test_e06_benchmark_normalization.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "benchmark-normalization.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP05-T01-ST01.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from disk with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


bn_mod = _load_module("uad_e06_wp05_benchmark_normalization", MODULE_PATH)
BenchmarkNormalizer = bn_mod.BenchmarkNormalizer

EXPECTED_CASE_IDS = (
    "BN-001-GFLOPS-SCALE-FACTOR",
    "BN-002-TFLOPS-SCALE-FACTOR",
    "BN-003-MFLOPS-SCALE-FACTOR",
    "BN-004-COMPARABLE-READINGS-SHARE-SEMANTICS",
    "BN-005-FAH-CREDIT-PRESERVED",
    "BN-006-BOINC-THROUGHPUT-NOT-INTERCHANGEABLE",
    "BN-007-UNRECOGNIZED-UNIT-RAW-EVIDENCE",
    "BN-008-NEGATIVE-REFUSED",
    "BN-009-NAN-REFUSED",
    "BN-010-UNDATED-PRESERVED",
    "BN-011-PASSIVE-PRESERVATION",
    "BN-012-MEASURE-OP-REFUSED",
    "BN-013-SOURCE-VERSION-CAPTURED",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)
UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

PRESERVED_EXPECT_MAP = (
    ("preserves_observed_at", "observed_at"),
    ("preserves_ingested_at", "ingested_at"),
    ("preserves_device_uuid", "device_uuid"),
    ("preserves_source_record", "source_record"),
    ("preserves_adapter_version", "adapter_version"),
    ("preserves_schema_version", "schema_version"),
)


def _load_fixture_and_digest() -> tuple[dict[str, Any], str, str]:
    raw_bytes = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    raw_text = raw_bytes.decode("utf-8")
    return json.loads(raw_text), raw_text, digest


def _make_measurement(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "metric_id": "flop-rate-syn",
        "value": 1.0,
        "unit": "GFLOPS",
        "workload": "synthetic-linpack",
        "device_uuid": "dev-syn-test-1",
        "conditions": {"cooling": "synthetic"},
        "observed_at": "2026-03-01T00:00:00Z",
        "ingested_at": "2026-03-01T00:01:00Z",
        "source": {"name": "synthetic-adapter", "version": "1.0.0"},
        "source_record": "rec-syn-test-1",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
    }
    base.update(overrides)
    return base


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
        MODULE_PATH.parent,
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"


def test_fixture_metadata_digest_and_synthetic_hygiene() -> None:
    fixture, raw_text, digest = _load_fixture_and_digest()

    assert fixture["fixture_id"] == "uad.benchmark-normalization.v1"
    assert fixture["contract_version"] == bn_mod.CONTRACT_VERSION == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert re.fullmatch(r"[0-9a-f]{64}", digest) is not None

    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden pattern matched: {pattern.pattern}"
    assert not UNDASHED_HEX_RE.search(raw_text), "unexpected undashed hex serial in fixture"

    cases = fixture["cases"]
    case_names = tuple(case["name"] for case in cases)
    assert case_names == EXPECTED_CASE_IDS
    assert len(set(case_names)) == len(EXPECTED_CASE_IDS)

    for case in cases:
        assert isinstance(case["ops"], list) and case["ops"], case["name"]
        assert isinstance(case["expects"], list) and len(case["expects"]) == len(case["ops"]), (
            case["name"]
        )


def test_fixture_replay_all_cases() -> None:
    fixture, _, digest = _load_fixture_and_digest()
    assert len(digest) == 64

    replay_summary: list[dict[str, Any]] = []

    for case in fixture["cases"]:
        case_id = case["name"]
        normalizer = BenchmarkNormalizer()
        readings: list[dict[str, Any]] = []
        op_states: list[tuple[str, str]] = []

        for idx, operation in enumerate(case["ops"]):
            before_count = len(normalizer.normalized)
            op_snapshot = copy.deepcopy(operation)
            result = normalizer.apply(operation)
            assert operation == op_snapshot, f"{case_id} op[{idx}] mutated input"

            expect = case["expects"][idx]
            expected_reason = expect.get("reason", "ok")
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{idx}]"
            assert result["reason"] == expected_reason, f"{case_id} op[{idx}]"
            op_states.append((result["disposition"], result["reason"]))

            if result["disposition"] == "refused":
                assert "reading" not in result, f"{case_id} op[{idx}] refused should omit reading"
                assert len(normalizer.normalized) == before_count, f"{case_id} op[{idx}]"
                continue

            assert len(normalizer.normalized) == before_count + 1, f"{case_id} op[{idx}]"
            reading = result["reading"]
            readings.append(reading)
            normalized = reading["normalized"]

            for key in ("kind", "normalized_value", "normalized_unit", "scale_factor"):
                if key in expect:
                    assert normalized[key] == expect[key], f"{case_id} op[{idx}] {key}"

            if "raw_value" in expect:
                assert normalized["raw_evidence"]["raw_value"] == expect["raw_value"], case_id
            if "raw_unit" in expect:
                assert normalized["raw_evidence"]["raw_unit"] == expect["raw_unit"], case_id
            if "comparable_key" in expect:
                assert reading["comparable_key"] == expect["comparable_key"], case_id
            if expect.get("distinct_from_credit"):
                assert normalized["scale_factor"] is None, case_id
                assert reading["comparable_key"] != readings[0]["comparable_key"], case_id
            if "observed_at" in expect:
                assert reading["observed_at"] == expect["observed_at"], case_id
            if expect.get("raw_evidence_kept"):
                assert "raw_value" in normalized["raw_evidence"], case_id
                assert "raw_unit" in normalized["raw_evidence"], case_id
            if "source_name" in expect:
                assert reading["source"]["name"] == expect["source_name"], case_id
            if "source_version" in expect:
                assert reading["source"]["version"] == expect["source_version"], case_id

            for expect_key, field_name in PRESERVED_EXPECT_MAP:
                if expect_key in expect:
                    assert reading[field_name] == expect[expect_key], f"{case_id} {field_name}"

        if case_id == "BN-004-COMPARABLE-READINGS-SHARE-SEMANTICS":
            assert len(readings) == 3
            assert readings[0]["comparable_key"] == readings[1]["comparable_key"]
            assert readings[0]["comparable_key"] == "flop-rate-syn|synthetic-linpack|flops"
            assert readings[1]["comparable_key"] != readings[2]["comparable_key"]
            assert readings[2]["comparable_key"] == "flop-rate-syn|other-workload|flops"

        replay_summary.append({"case_id": case_id, "states": op_states})

    assert len(replay_summary) == len(EXPECTED_CASE_IDS)
    refused_cases = {
        entry["case_id"]
        for entry in replay_summary
        if any(disp == "refused" for disp, _ in entry["states"])
    }
    assert refused_cases == {
        "BN-008-NEGATIVE-REFUSED",
        "BN-009-NAN-REFUSED",
        "BN-012-MEASURE-OP-REFUSED",
    }


def test_flop_rate_scale_factors_and_unit_variants() -> None:
    normalizer = BenchmarkNormalizer()
    variants = (
        ("FLOPS", 3.5, 1.0),
        ("KFLOPS", 2.0, 1e3),
        ("MFLOPS", 500, 1e6),
        ("GFLOPS", 2.5, 1e9),
        ("TFLOPS", 1.2, 1e12),
        ("PFLOPS", 0.5, 1e15),
        ("gflops", 1.5, 1e9),
        ("G-FLOPS", 1.5, 1e9),
        (" tflops ", 2.0, 1e12),
        ("FLOPS", 0, 1.0),
        ("GFLOPS", 0.0, 1e9),
    )

    for raw_unit, raw_value, expected_scale in variants:
        result = normalizer.apply(
            {
                "operation": "normalize",
                "measurement": _make_measurement(value=raw_value, unit=raw_unit),
            }
        )
        assert result["disposition"] == "accepted", raw_unit
        reading = result["reading"]
        norm = reading["normalized"]
        assert norm["kind"] == "flop_rate_normalized"
        assert norm["normalized_unit"] == "FLOPS"
        assert norm["scale_factor"] == expected_scale
        assert math.isclose(norm["normalized_value"], float(raw_value) * expected_scale)
        assert norm["raw_evidence"] == {"raw_value": raw_value, "raw_unit": raw_unit}
        assert reading["comparable_key"] == "flop-rate-syn|synthetic-linpack|flops"


def test_credit_throughput_and_unrecognized_remain_distinct() -> None:
    normalizer = BenchmarkNormalizer()

    credit_units = ("credit", "FAH-Credit")
    throughput_units = (
        "throughput",
        "BOINC throughput",
        "work units per day",
        "wu/day",
        "tasks per day",
    )
    unknown_units = ("widgets", "synthetic-bogomips")

    credit_keys: set[str] = set()
    for unit in credit_units:
        res = normalizer.apply(
            {
                "operation": "normalize",
                "measurement": _make_measurement(
                    metric_id="fah-credit-syn",
                    value=100,
                    unit=unit,
                    workload="fah-wu-syn",
                ),
            }
        )
        assert res["disposition"] == "accepted", unit
        reading = res["reading"]
        assert reading["normalized"]["kind"] == "credit_preserved"
        assert reading["normalized"]["normalized_unit"] == "credit"
        assert reading["normalized"]["scale_factor"] is None
        assert reading["normalized"]["raw_evidence"] == {"raw_value": 100, "raw_unit": unit}
        credit_keys.add(reading["comparable_key"])

    throughput_keys: set[str] = set()
    for unit in throughput_units:
        res = normalizer.apply(
            {
                "operation": "normalize",
                "measurement": _make_measurement(
                    metric_id="boinc-throughput-syn",
                    value=250,
                    unit=unit,
                    workload="boinc-wu-syn",
                ),
            }
        )
        assert res["disposition"] == "accepted", unit
        reading = res["reading"]
        assert reading["normalized"]["kind"] == "throughput_preserved"
        assert reading["normalized"]["normalized_unit"] == "throughput"
        assert reading["normalized"]["scale_factor"] is None
        assert reading["normalized"]["raw_evidence"] == {"raw_value": 250, "raw_unit": unit}
        throughput_keys.add(reading["comparable_key"])

    unknown_keys: set[str] = set()
    for unit in unknown_units:
        res = normalizer.apply(
            {
                "operation": "normalize",
                "measurement": _make_measurement(
                    metric_id="mystery-metric-syn",
                    value=7,
                    unit=unit,
                    workload="",
                ),
            }
        )
        assert res["disposition"] == "accepted", unit
        reading = res["reading"]
        assert reading["normalized"]["kind"] == "unit_unrecognized"
        assert reading["normalized"]["normalized_unit"] == unit
        assert reading["normalized"]["scale_factor"] is None
        assert reading["normalized"]["raw_evidence"] == {"raw_value": 7, "raw_unit": unit}
        assert reading["comparable_key"] == f"mystery-metric-syn|none|{unit.lower()}"
        unknown_keys.add(reading["comparable_key"])

    assert credit_keys.isdisjoint(throughput_keys)
    assert credit_keys.isdisjoint(unknown_keys)
    assert throughput_keys.isdisjoint(unknown_keys)


def test_undated_measurements_preserved_without_fabrication() -> None:
    normalizer = BenchmarkNormalizer()

    for observed_at in ("", None):
        measurement = _make_measurement(
            value=2.0,
            unit="GFLOPS",
            observed_at=observed_at,
            source={"name": "legacy-adapter", "version": "0.9.0"},
        )
        res = normalizer.apply({"operation": "normalize", "measurement": measurement})
        assert res["disposition"] == "accepted"
        reading = res["reading"]
        assert reading["observed_at"] == observed_at
        assert reading["normalized"] == {
            "kind": "undated_preserved",
            "normalized_value": 2.0,
            "normalized_unit": "GFLOPS",
            "scale_factor": None,
            "raw_evidence": {"raw_value": 2.0, "raw_unit": "GFLOPS"},
        }

    omitted = _make_measurement(value=3.0, unit="TFLOPS")
    omitted.pop("observed_at")
    res_omitted = normalizer.apply({"operation": "normalize", "measurement": omitted})
    assert res_omitted["disposition"] == "accepted"
    assert res_omitted["reading"]["observed_at"] is None
    assert res_omitted["reading"]["normalized"]["kind"] == "undated_preserved"


def test_refusals_negative_nan_inf_invalid_shape_and_triggers() -> None:
    normalizer = BenchmarkNormalizer()

    bad_values: tuple[Any, ...] = (
        -1.5,
        -0.0001,
        float("nan"),
        float("inf"),
        float("-inf"),
        "NaN",
        "12.5",
        True,
        False,
        None,
    )
    for bad_value in bad_values:
        res = normalizer.apply(
            {
                "operation": "normalize",
                "measurement": _make_measurement(value=bad_value),
            }
        )
        assert res == {"disposition": "refused", "reason": "invalid_measurement_value"}, bad_value

    bad_shapes: tuple[dict[str, Any], ...] = (
        {"operation": "normalize"},
        {"operation": "normalize", "measurement": "not-a-dict"},
        {"operation": "normalize", "measurement": _make_measurement(metric_id="")},
        {"operation": "normalize", "measurement": _make_measurement(unit=123)},
        {"operation": "normalize", "measurement": _make_measurement(source="not-a-dict")},
    )
    for payload in bad_shapes:
        res = normalizer.apply(payload)
        assert res == {"disposition": "refused", "reason": "invalid_shape"}, payload

    for op in ("measure", "schedule", "run", "", None):
        res = normalizer.apply({"operation": op, "metric_id": "flop-rate-syn"})
        assert res == {"disposition": "refused", "reason": "unknown_operation"}, op

    assert normalizer.normalized == []


def test_architectural_constraints_and_offline_purity() -> None:
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for case_id in EXPECTED_CASE_IDS:
        short_id = case_id.split("-", 2)[:2]
        assert "-".join(short_id) in doc_text, f"missing {short_id} in {DOC_PATH}"

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    forbidden_modules = {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
    assert imported_roots.isdisjoint(forbidden_modules)
