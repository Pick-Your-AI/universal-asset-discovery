"""Independent normalization & DB ingest benchmark harness (UAD-E18-WP18-T01 #1360, ST01 #1382).

Measures normalization and disposable 3-collection database ingest independently
at fixed deterministic synthetic batch sizes (100 / 1,000 / 10,000 rows) under
pinned resource profiles, with warmups excluded and zero external network access.

Architectural invariants enforced:
- Three independent PostgreSQL-modeled schemas (`user_data`, `hardware_catalog`,
  `software_catalog`): unit/tenant/device/raw evidence stays in `user_data`;
  catalog tables accept only unit-redacted product projections and source lineage.
- Synthetic or separately approved isolated runner evidence only; live user/device
  measurements and unapproved hosts are refused fail-closed.
- Passive discovery only (`passive_only: true`, `compute_opt_in_granted: false`);
  workload/control keys are rejected and recorded explicitly.
- Unsupported inputs are recorded explicitly rather than coerced or marked pass.
- Reproducible comparison harness (ST01 #1382) persists machine-readable pre/post
  evidence and refuses mismatched seed, runner profile, or workload before
  claiming any regression.

Python 3.12+ standard library only; 100% offline.
"""
from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
import time
from typing import Any, Callable, Iterable, Sequence

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DEFAULT_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp18-measure-normalization-database-t.json"
)

WORK_ITEM = "UAD-E18-WP18-T01"
SUBTASK_WORK_ITEM = "UAD-E18-WP18-T01-ST01"
ISSUE_NUMBER = 1360
SUBTASK_ISSUE_NUMBER = 1382
EVIDENCE_SCHEMA_VERSION = "1.0.0"

STAGE_NORMALIZATION = "normalization"
STAGE_DB_INGEST = "db_ingest"
STAGES: tuple[str, ...] = (STAGE_NORMALIZATION, STAGE_DB_INGEST)
SUPPORTED_BATCH_SIZES: tuple[int, ...] = (100, 1000, 10000)

ALLOWED_RUNNER_GRADES: frozenset[str] = frozenset(
    {"offline-synthetic", "approved-isolated-runner"}
)
FORBIDDEN_LIVE_GRADES: frozenset[str] = frozenset(
    {"live-user-device", "production", "user-machine"}
)
THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
FORBIDDEN_CATALOG_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "serial",
        "serial_number",
        "unit_serial",
        "mac_address",
        "hostname",
        "raw_value",
        "raw_payload",
        "observation_id",
        "installation_id",
    }
)

BOINC_SOURCE_ID = "b418a908-a91a-4e19-aea9-6313375a8a53"
FAH_SOURCE_ID = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"
SOURCE_ID_TO_NAME: dict[str, str] = {
    BOINC_SOURCE_ID: "boinc",
    FAH_SOURCE_ID: "foldingathome",
}
TENANT_ALPHA = "11111111-1111-4111-8111-111111111360"
TENANT_BETA = "22222222-2222-4222-8222-222222221360"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a repository module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {module_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

envelope_validator = _load_module(
    "uad_e18_wp18_envelope_validator",
    ROOT / "services" / "ingest" / "validate" / "envelope" / "envelope_validator.py",
)
canonical_normalizer = _load_module(
    "uad_e18_wp18_canonical_normalizer",
    ROOT / "services" / "ingest" / "normalize" / "canonical" / "canonical_normalizer.py",
)


# ---------------------------------------------------------------------------
# Typed errors
# ---------------------------------------------------------------------------


class BenchmarkPolicyError(ValueError):
    """Fail-closed benchmark policy or input validation error."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class RunnerEvidenceError(BenchmarkPolicyError):
    """Raised when execution targets live user data or an unapproved runner."""


class ResourceProfileError(BenchmarkPolicyError):
    """Raised when a resource profile is missing, incomplete, or unpinned."""


class PassiveBoundaryError(BenchmarkPolicyError):
    """Raised when passive-discovery or compute-opt-in boundaries are violated."""


class LikeForLikeMismatchError(BenchmarkPolicyError):
    """Raised when pre/post baselines differ in seed, runner profile, or workload."""


# ---------------------------------------------------------------------------
# Canonical hashing & math helpers
# ---------------------------------------------------------------------------


def canonical_bytes(value: Any) -> bytes:
    """Serialize value deterministically to canonical UTF-8 JSON bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    """Return prefixed SHA-256 digest of canonical JSON bytes."""
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


def _deterministic_uuid(seed: int, namespace: str, index: int) -> str:
    """Derive a deterministic RFC-4122 v4-formatted lowercase UUID from (seed, namespace, index)."""
    raw = hashlib.sha256(f"{seed}:{namespace}:{index}".encode("utf-8")).digest()
    buf = bytearray(raw[:16])
    buf[6] = (buf[6] & 0x0F) | 0x40
    buf[8] = (buf[8] & 0x3F) | 0x80
    hx = buf.hex()
    return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


def _is_pos_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_nonneg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_finite_nonneg(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0.0


def compute_percentile_ms(samples_ms: Sequence[float], quantile: float) -> float:
    """Compute nearest-rank percentile over non-empty finite non-negative timings."""
    if not samples_ms:
        raise BenchmarkPolicyError("empty_timing_samples", "cannot compute percentile over empty samples")
    if not (0.0 < quantile <= 1.0):
        raise BenchmarkPolicyError("invalid_quantile", f"quantile must be in (0, 1], got {quantile}")
    ordered = sorted(float(v) for v in samples_ms)
    for val in ordered:
        if not math.isfinite(val) or val < 0.0:
            raise BenchmarkPolicyError("invalid_timing_sample", f"non-finite or negative duration: {val}")
    idx = max(0, min(len(ordered) - 1, math.ceil(quantile * len(ordered)) - 1))
    return round(ordered[idx], 6)


def summarize_timings(
    *,
    batch_size: int,
    iteration_timings_ms: Sequence[float],
) -> dict[str, float]:
    """Compute p50_ms, p95_ms, elapsed_ms, and rows_per_sec for measured iterations."""
    if not _is_pos_int(batch_size):
        raise BenchmarkPolicyError("unsupported_batch_size", f"batch_size must be positive int, got {batch_size!r}")
    if not iteration_timings_ms:
        raise BenchmarkPolicyError("empty_timing_samples", "at least one measured iteration is required")
    p50_ms = compute_percentile_ms(iteration_timings_ms, 0.50)
    p95_ms = compute_percentile_ms(iteration_timings_ms, 0.95)
    elapsed_ms = round(sum(float(v) for v in iteration_timings_ms), 6)
    if elapsed_ms <= 0.0:
        raise BenchmarkPolicyError("non_positive_elapsed_time", f"elapsed_ms must be > 0, got {elapsed_ms}")
    total_rows = batch_size * len(iteration_timings_ms)
    rows_per_sec = round(total_rows / (elapsed_ms / 1000.0), 3)
    return {
        "p50_ms": p50_ms,
        "p95_ms": p95_ms,
        "elapsed_ms": elapsed_ms,
        "rows_per_sec": rows_per_sec,
    }


# ---------------------------------------------------------------------------
# Pinned profiles, workload specs, and configurable thresholds
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ResourceProfile:
    """Pinned execution and resource profile for deterministic benchmark runs."""

    profile_id: str
    runner_id: str
    runner_grade: str
    platform: str
    cpu_cores: int
    memory_limit_mib: int
    disk_iops_cap: int
    db_engine: str
    db_journal_mode: str
    isolation_mode: str
    approved_by: str
    synthetic_only: bool = True

    def validate(self) -> None:
        if not self.synthetic_only or self.runner_grade in FORBIDDEN_LIVE_GRADES:
            raise RunnerEvidenceError(
                "live_user_data_forbidden",
                f"live or non-synthetic runner grade {self.runner_grade!r} is forbidden",
            )
        if self.runner_grade not in ALLOWED_RUNNER_GRADES:
            raise RunnerEvidenceError(
                "unapproved_runner_forbidden",
                f"runner_grade {self.runner_grade!r} is not in {sorted(ALLOWED_RUNNER_GRADES)}",
            )
        for field_name in ("profile_id", "runner_id", "platform", "db_engine", "db_journal_mode", "isolation_mode", "approved_by"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ResourceProfileError("unpinned_resource_profile", f"missing pinned field {field_name}")
        for int_field in ("cpu_cores", "memory_limit_mib", "disk_iops_cap"):
            if not _is_pos_int(getattr(self, int_field)):
                raise ResourceProfileError("unpinned_resource_profile", f"{int_field} must be a positive integer")

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "runner_id": self.runner_id,
            "runner_grade": self.runner_grade,
            "platform": self.platform,
            "cpu_cores": self.cpu_cores,
            "memory_limit_mib": self.memory_limit_mib,
            "disk_iops_cap": self.disk_iops_cap,
            "db_engine": self.db_engine,
            "db_journal_mode": self.db_journal_mode,
            "isolation_mode": self.isolation_mode,
            "approved_by": self.approved_by,
            "synthetic_only": self.synthetic_only,
        }

    def profile_sha256(self) -> str:
        return canonical_sha256(self.canonical_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ResourceProfile":
        if not isinstance(data, dict):
            raise ResourceProfileError("unpinned_resource_profile", "resource profile must be a dict")
        profile = cls(
            profile_id=str(data.get("profile_id", "")),
            runner_id=str(data.get("runner_id", "")),
            runner_grade=str(data.get("runner_grade", "")),
            platform=str(data.get("platform", "")),
            cpu_cores=data.get("cpu_cores", 0),
            memory_limit_mib=data.get("memory_limit_mib", 0),
            disk_iops_cap=data.get("disk_iops_cap", 0),
            db_engine=str(data.get("db_engine", "")),
            db_journal_mode=str(data.get("db_journal_mode", "")),
            isolation_mode=str(data.get("isolation_mode", "")),
            approved_by=str(data.get("approved_by", "")),
            synthetic_only=bool(data.get("synthetic_only", True)),
        )
        profile.validate()
        return profile


@dataclass(frozen=True)
class WorkloadSpec:
    """Pinned deterministic benchmark workload specification."""

    workload_id: str
    schema_version: str
    collector_version: str
    source_distribution: tuple[str, ...]
    batch_sizes: tuple[int, ...]
    warmup_iterations: int
    measured_iterations: int
    passive_only: bool = True
    compute_opt_in_granted: bool = False

    def validate(self) -> None:
        if self.passive_only is not True or self.compute_opt_in_granted is not False:
            raise PassiveBoundaryError(
                "passive_boundary_violation",
                "benchmarks require passive_only=True and compute_opt_in_granted=False",
            )
        if not isinstance(self.workload_id, str) or not self.workload_id.strip():
            raise BenchmarkPolicyError("invalid_workload", "workload_id is required")
        if self.schema_version not in envelope_validator.SUPPORTED_SCHEMA_VERSIONS:
            raise BenchmarkPolicyError("unsupported_schema_version", f"unsupported schema_version {self.schema_version!r}")
        if not isinstance(self.collector_version, str) or not self.collector_version.strip():
            raise BenchmarkPolicyError("invalid_workload", "collector_version is required")
        if not self.source_distribution or not all(s in envelope_validator.SOURCE_PAYLOAD_SCHEMAS for s in self.source_distribution):
            raise BenchmarkPolicyError("unsupported_source", "source_distribution must name registered sources")
        if not self.batch_sizes or not all(_is_pos_int(b) for b in self.batch_sizes):
            raise BenchmarkPolicyError("unsupported_batch_size", "batch_sizes must contain positive integers")
        if not _is_nonneg_int(self.warmup_iterations):
            raise BenchmarkPolicyError("invalid_workload", "warmup_iterations must be >= 0")
        if not _is_pos_int(self.measured_iterations):
            raise BenchmarkPolicyError("invalid_workload", "measured_iterations must be >= 1")

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "workload_id": self.workload_id,
            "schema_version": self.schema_version,
            "collector_version": self.collector_version,
            "source_distribution": list(self.source_distribution),
            "batch_sizes": list(self.batch_sizes),
            "warmup_iterations": self.warmup_iterations,
            "measured_iterations": self.measured_iterations,
            "passive_only": self.passive_only,
            "compute_opt_in_granted": self.compute_opt_in_granted,
        }

    def workload_sha256(self) -> str:
        return canonical_sha256(self.canonical_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WorkloadSpec":
        if not isinstance(data, dict):
            raise BenchmarkPolicyError("invalid_workload", "workload must be a dict")
        spec = cls(
            workload_id=str(data.get("workload_id", "")),
            schema_version=str(data.get("schema_version", "")),
            collector_version=str(data.get("collector_version", "")),
            source_distribution=tuple(data.get("source_distribution", ())),
            batch_sizes=tuple(data.get("batch_sizes", ())),
            warmup_iterations=data.get("warmup_iterations", -1),
            measured_iterations=data.get("measured_iterations", 0),
            passive_only=data.get("passive_only", True),
            compute_opt_in_granted=data.get("compute_opt_in_granted", False),
        )
        spec.validate()
        return spec


@dataclass(frozen=True)
class ComparisonThresholds:
    """Owner-approved configurable regression thresholds for pre/post comparison."""

    threshold_version: str
    approved_by: str
    max_p50_regression_pct: float
    max_p95_regression_pct: float
    max_elapsed_regression_pct: float
    min_rows_per_sec_ratio: float

    def validate(self) -> None:
        if not isinstance(self.threshold_version, str) or not self.threshold_version.strip():
            raise BenchmarkPolicyError("unapproved_thresholds", "threshold_version is required")
        if not isinstance(self.approved_by, str) or not self.approved_by.strip():
            raise BenchmarkPolicyError("unapproved_thresholds", "approved_by owner is required")
        for attr in ("max_p50_regression_pct", "max_p95_regression_pct", "max_elapsed_regression_pct"):
            if not _is_finite_nonneg(getattr(self, attr)):
                raise BenchmarkPolicyError("unapproved_thresholds", f"{attr} must be finite >= 0")
        if not _is_finite_nonneg(self.min_rows_per_sec_ratio) or not (0.0 < float(self.min_rows_per_sec_ratio) <= 1.0):
            raise BenchmarkPolicyError("unapproved_thresholds", "min_rows_per_sec_ratio must be in (0, 1]")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ComparisonThresholds":
        if not isinstance(data, dict):
            raise BenchmarkPolicyError("unapproved_thresholds", "thresholds must be a dict")
        thr = cls(
            threshold_version=str(data.get("threshold_version", "")),
            approved_by=str(data.get("approved_by", "")),
            max_p50_regression_pct=data.get("max_p50_regression_pct", -1.0),
            max_p95_regression_pct=data.get("max_p95_regression_pct", -1.0),
            max_elapsed_regression_pct=data.get("max_elapsed_regression_pct", -1.0),
            min_rows_per_sec_ratio=data.get("min_rows_per_sec_ratio", -1.0),
        )
        thr.validate()
        return thr


@dataclass(frozen=True)
class UnsupportedInputRecord:
    """Explicit record for any unsupported or policy-rejected input encountered."""

    index: int
    input_id: str
    stage: str
    reason_code: str
    detail: str
    status: str = "unsupported"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Deterministic synthetic batch generation & input partitioning
# ---------------------------------------------------------------------------


_HARDWARE_TEMPLATES_BOINC: tuple[tuple[str, Any, str, str], ...] = (
    ("cpu_logical_processors", 8, "observed", "structured_attribute"),
    ("gpu_vram_mb", 0, "observed", "structured_attribute"),
    ("gpu_vram_mb", 8192, "observed", "structured_attribute"),
    ("memory_total_bytes", 17179869184, "observed", "structured_attribute"),
    ("cpu_model", "Synthetic Example CPU Model-X", "observed", "heuristic_label"),
    ("cuda_capable", None, "unknown", "heuristic_label"),
)

_SOFTWARE_TEMPLATES_FAH: tuple[tuple[str, Any, str, str], ...] = (
    ("os_name", "SyntheticOS", "observed", "structured_attribute"),
    ("os_version", "15.0-synthetic", "observed", "structured_attribute"),
    ("installed_software_name", "synthetic-fah-client", "observed", "exact_identifier"),
    ("opencl_capable", None, "unknown", "heuristic_label"),
)


def generate_synthetic_batch(
    batch_size: int,
    *,
    seed: int,
    schema_version: str = "1.0.0",
    collector_version: str = "synthetic-bench-1.0.0",
) -> list[dict[str, Any]]:
    """Generate a fixed deterministic synthetic batch of v1 observation envelopes."""
    if not _is_pos_int(batch_size):
        raise BenchmarkPolicyError("unsupported_batch_size", f"batch_size must be positive int, got {batch_size!r}")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise BenchmarkPolicyError("invalid_seed", f"seed must be an integer, got {seed!r}")
    if schema_version not in envelope_validator.SUPPORTED_SCHEMA_VERSIONS:
        raise BenchmarkPolicyError("unsupported_schema_version", f"unsupported schema_version {schema_version!r}")

    rng = random.Random(seed)
    tenants = (TENANT_ALPHA, TENANT_BETA)
    devices = tuple(_deterministic_uuid(seed, "device", i) for i in range(16))

    batch: list[dict[str, Any]] = []
    for idx in range(batch_size):
        use_boinc = (idx % 2 == 0)
        device_id = devices[rng.randrange(len(devices))]
        _tenant_id = tenants[idx % len(tenants)]  # kept out of envelope v1 schema; bound at ingest tenant context
        obs_id = _deterministic_uuid(seed, "observation", idx)
        sec_offset = idx % 59
        observed_at = f"2026-06-15T12:00:{sec_offset:02d}Z"
        ingested_at = f"2026-06-15T12:01:{sec_offset:02d}Z"

        if use_boinc:
            field_name, value, value_state, specificity = _HARDWARE_TEMPLATES_BOINC[
                rng.randrange(len(_HARDWARE_TEMPLATES_BOINC))
            ]
            source_id = BOINC_SOURCE_ID
            raw_value = {
                "p_ncpus": 8,
                "p_vendor": "ExampleVendor",
                "p_model": "Synthetic Example CPU",
                "m_nbytes": 17179869184,
                "gpu_ram": 0 if field_name == "gpu_vram_mb" and value == 0 else 8192,
                "os_name": "SyntheticOS",
                "os_version": "15.0-synthetic",
            }
            source_record_id = f"synthetic-boinc-{seed}-{idx:06d}"
        else:
            field_name, value, value_state, specificity = _SOFTWARE_TEMPLATES_FAH[
                rng.randrange(len(_SOFTWARE_TEMPLATES_FAH))
            ]
            source_id = FAH_SOURCE_ID
            raw_value = {
                "cpus": 8,
                "gpus": 0,
                "os": "SyntheticOS",
                "os_version": "15.0-synthetic",
                "slot": "00",
                "status": "READY",
            }
            source_record_id = f"synthetic-fah-{seed}-{idx:06d}"

        permission_state = "denied" if value_state == "unknown" else "granted"
        quality_state = "unknown" if value_state == "unknown" else "observed"
        quality_reasons = ["capability_unknown_synthetic"] if value_state == "unknown" else ["synthetic_fixture_ok"]

        batch.append(
            {
                "source_id": source_id,
                "source_record_id": source_record_id,
                "device_id": device_id,
                "observation_id": obs_id,
                "observed_at": observed_at,
                "ingested_at": ingested_at,
                "collector_version": collector_version,
                "schema_version": schema_version,
                "raw_value": raw_value,
                "normalized_value": {
                    "field_name": field_name,
                    "value": value,
                    "value_state": value_state,
                    "specificity": specificity,
                    "permission_state": permission_state,
                    "lineage_group": f"synthetic-tenant-{_tenant_id[-4:]}",
                    "passive_only": True,
                },
                "catalog_id": None,
                "match_confidence": None,
                "quality": {"state": quality_state, "reasons": quality_reasons},
            }
        )
    return batch


def _classify_validation_errors(errors: list[dict[str, Any]]) -> str:
    codes = [e.get("code", "invalid_input") for e in errors]
    for priority in (
        "passive_phase1_violation",
        "unsupported_schema_version",
        "explicit_unknown_requires_null",
        "invalid_timestamp",
        "unsupported_source",
    ):
        if priority in codes:
            return "passive_boundary_violation" if priority == "passive_phase1_violation" else priority
    return codes[0] if codes else "unsupported_input"


def partition_batch_inputs(
    records: Iterable[Any],
    *,
    stage: str,
) -> tuple[list[dict[str, Any]], list[UnsupportedInputRecord]]:
    """Validate records and partition supported envelopes from explicit unsupported inputs."""
    valid_records: list[dict[str, Any]] = []
    unsupported: list[UnsupportedInputRecord] = []

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            unsupported.append(
                UnsupportedInputRecord(
                    index=idx,
                    input_id=f"row-{idx}",
                    stage=stage,
                    reason_code="invalid_record_type",
                    detail=f"expected dict envelope, got {type(rec).__name__}",
                )
            )
            continue

        source_id = rec.get("source_id")
        source_name = SOURCE_ID_TO_NAME.get(source_id, "")
        record_id = str(rec.get("source_record_id") or f"row-{idx}")

        if not source_name:
            unsupported.append(
                UnsupportedInputRecord(
                    index=idx,
                    input_id=record_id,
                    stage=stage,
                    reason_code="unsupported_source",
                    detail=f"unregistered source_id {source_id!r}",
                )
            )
            continue

        res = envelope_validator.validate_observation(rec, source=source_name)
        if not res["valid"]:
            reason_code = _classify_validation_errors(res["errors"])
            unsupported.append(
                UnsupportedInputRecord(
                    index=idx,
                    input_id=record_id,
                    stage=stage,
                    reason_code=reason_code,
                    detail="; ".join(f"{e['code']}@{e['path']}" for e in res["errors"]),
                )
            )
            continue

        valid_records.append(rec)

    return valid_records, unsupported


# ---------------------------------------------------------------------------
# Disposable 3-collection SQLite database (user_data / hardware_catalog / software_catalog)
# ---------------------------------------------------------------------------


def _scan_forbidden_keys(node: Any, path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            key_s = str(k)
            if key_s in FORBIDDEN_CATALOG_KEYS:
                hits.append(f"{path}.{key_s}")
            hits.extend(_scan_forbidden_keys(v, f"{path}.{key_s}"))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            hits.extend(_scan_forbidden_keys(item, f"{path}[{i}]"))
    return hits


class DisposableThreeCollectionDB:
    """Isolated disposable SQLite database modeling the 3 independent UAD schemas."""

    def __init__(self, *, journal_mode: str = "MEMORY", db_dir: Path | None = None) -> None:
        self._journal_mode = journal_mode
        self._db_dir = db_dir
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self.conn: sqlite3.Connection | None = None

    def __enter__(self) -> "DisposableThreeCollectionDB":
        if self._db_dir is not None:
            base = self._db_dir
            main_db = str(base / "main.sqlite")
            ud_db = str(base / "user_data.sqlite")
            hw_db = str(base / "hardware_catalog.sqlite")
            sw_db = str(base / "software_catalog.sqlite")
        elif self._journal_mode == "WAL":
            self._temp_dir = tempfile.TemporaryDirectory(prefix="uad-wp18-bench-")
            base = Path(self._temp_dir.name)
            main_db = str(base / "main.sqlite")
            ud_db = str(base / "user_data.sqlite")
            hw_db = str(base / "hardware_catalog.sqlite")
            sw_db = str(base / "software_catalog.sqlite")
        else:
            main_db = ":memory:"
            ud_db = ":memory:"
            hw_db = ":memory:"
            sw_db = ":memory:"

        conn = sqlite3.connect(main_db)
        conn.execute(f"PRAGMA journal_mode={self._journal_mode}")
        conn.execute("ATTACH DATABASE ? AS user_data", (ud_db,))
        conn.execute("ATTACH DATABASE ? AS hardware_catalog", (hw_db,))
        conn.execute("ATTACH DATABASE ? AS software_catalog", (sw_db,))

        conn.execute(
            """
            CREATE TABLE user_data.raw_envelopes (
                envelope_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                raw_sha256 TEXT NOT NULL,
                raw_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE user_data.observations (
                observation_id TEXT PRIMARY KEY,
                envelope_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                field_name TEXT NOT NULL,
                observation_type TEXT NOT NULL,
                verification_state TEXT NOT NULL,
                typed_value_json TEXT NOT NULL,
                raw_sha256 TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE hardware_catalog.products (
                projection_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                field_name TEXT NOT NULL,
                typed_value_json TEXT NOT NULL,
                verification_state TEXT NOT NULL,
                source_id TEXT NOT NULL,
                raw_digest TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE software_catalog.products (
                projection_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                field_name TEXT NOT NULL,
                typed_value_json TEXT NOT NULL,
                verification_state TEXT NOT NULL,
                source_id TEXT NOT NULL,
                raw_digest TEXT NOT NULL
            )
            """
        )
        conn.commit()
        self.conn = conn
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None

    def ingest_prepared_batch(self, prepared_rows: Sequence[dict[str, Any]]) -> dict[str, int]:
        """Insert pre-normalized rows across user_data and redacted catalog tables."""
        assert self.conn is not None
        raw_rows: list[tuple[str, ...]] = []
        obs_rows: list[tuple[str, ...]] = []
        hw_rows: list[tuple[str, ...]] = []
        sw_rows: list[tuple[str, ...]] = []

        for row in prepared_rows:
            raw_rows.append(row["raw_tuple"])
            obs_rows.append(row["obs_tuple"])
            if row["record_kind"] == "hardware_product":
                hw_rows.append(row["cat_tuple"])
            else:
                sw_rows.append(row["cat_tuple"])

        with self.conn:
            self.conn.executemany(
                "INSERT INTO user_data.raw_envelopes VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                raw_rows,
            )
            self.conn.executemany(
                "INSERT INTO user_data.observations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                obs_rows,
            )
            if hw_rows:
                self.conn.executemany(
                    "INSERT INTO hardware_catalog.products VALUES (?,?,?,?,?,?,?)",
                    hw_rows,
                )
            if sw_rows:
                self.conn.executemany(
                    "INSERT INTO software_catalog.products VALUES (?,?,?,?,?,?,?)",
                    sw_rows,
                )

        return self.collection_counts()

    def collection_counts(self) -> dict[str, int]:
        assert self.conn is not None
        return {
            "user_data_raw_envelopes": self.conn.execute(
                "SELECT COUNT(*) FROM user_data.raw_envelopes"
            ).fetchone()[0],
            "user_data_observations": self.conn.execute(
                "SELECT COUNT(*) FROM user_data.observations"
            ).fetchone()[0],
            "hardware_catalog_products": self.conn.execute(
                "SELECT COUNT(*) FROM hardware_catalog.products"
            ).fetchone()[0],
            "software_catalog_products": self.conn.execute(
                "SELECT COUNT(*) FROM software_catalog.products"
            ).fetchone()[0],
        }

    def schema_columns(self) -> dict[str, list[str]]:
        assert self.conn is not None
        return {
            "user_data.raw_envelopes": [
                r[1] for r in self.conn.execute("PRAGMA user_data.table_info(raw_envelopes)").fetchall()
            ],
            "user_data.observations": [
                r[1] for r in self.conn.execute("PRAGMA user_data.table_info(observations)").fetchall()
            ],
            "hardware_catalog.products": [
                r[1] for r in self.conn.execute("PRAGMA hardware_catalog.table_info(products)").fetchall()
            ],
            "software_catalog.products": [
                r[1] for r in self.conn.execute("PRAGMA software_catalog.table_info(products)").fetchall()
            ],
        }


def prepare_db_ingest_rows(
    envelopes: Sequence[dict[str, Any]],
    *,
    tenant_id: str = TENANT_ALPHA,
) -> list[dict[str, Any]]:
    """Normalize envelopes outside the DB timer and enforce catalog boundary rules."""
    prepared: list[dict[str, Any]] = []
    for idx, env in enumerate(envelopes):
        norm = canonical_normalizer.normalize_record(env)
        if not norm["ok"]:
            raise BenchmarkPolicyError("normalization_failed", f"row {idx} failed normalization: {norm['errors']}")
        obs = norm["observation"]
        proj = norm["catalog_projection"]
        leaks = canonical_normalizer.projection_leaks_unit_identity(proj) + _scan_forbidden_keys(proj)
        if leaks:
            raise BenchmarkPolicyError("catalog_unit_leak", f"catalog projection leaked unit identity: {leaks}")

        lineage = obs["raw_lineage"]
        envelope_id = f"env-{env['observation_id']}"
        raw_json = json.dumps(obs["raw_value"], sort_keys=True, separators=(",", ":"))
        typed_json = json.dumps(obs["typed_value"], sort_keys=True, separators=(",", ":"))
        proj_id = f"proj-{idx}-{lineage['raw_digest'][-12:]}"

        prepared.append(
            {
                "record_kind": proj["record_kind"],
                "raw_tuple": (
                    envelope_id,
                    tenant_id,
                    str(lineage["device_id"]),
                    str(lineage["source_id"]),
                    str(lineage["source_record_id"]),
                    str(lineage["observed_at"]),
                    str(lineage["ingested_at"]),
                    str(lineage["collector_version"]),
                    str(lineage["schema_version"]),
                    str(lineage["raw_digest"]),
                    raw_json,
                ),
                "obs_tuple": (
                    str(env["observation_id"]),
                    envelope_id,
                    tenant_id,
                    str(lineage["device_id"]),
                    str(lineage["source_id"]),
                    str(lineage["source_record_id"]),
                    str(obs["field_name"]),
                    str(obs["observation_type"]),
                    str(obs["verification_state"]),
                    typed_json,
                    str(lineage["raw_digest"]),
                ),
                "cat_tuple": (
                    proj_id,
                    str(proj["kind"]),
                    str(proj["field_name"]),
                    typed_json,
                    str(proj["verification_state"]),
                    str(proj["lineage"]["source_id"]),
                    str(proj["lineage"]["raw_digest"]),
                ),
            }
        )
    return prepared


# ---------------------------------------------------------------------------
# Independent stage runners (normalization vs db_ingest)
# ---------------------------------------------------------------------------


def _run_timed_iterations(
    fn: Callable[[], Any],
    *,
    warmup_iterations: int,
    measured_iterations: int,
    clock_ns: Callable[[], int],
) -> tuple[list[float], list[float], Any]:
    warmup_ms: list[float] = []
    for _ in range(warmup_iterations):
        t0 = clock_ns()
        fn()
        t1 = clock_ns()
        warmup_ms.append(round((t1 - t0) / 1_000_000.0, 6))

    measured_ms: list[float] = []
    last_result: Any = None
    for _ in range(measured_iterations):
        t0 = clock_ns()
        last_result = fn()
        t1 = clock_ns()
        measured_ms.append(round((t1 - t0) / 1_000_000.0, 6))

    return warmup_ms, measured_ms, last_result


def measure_normalization_stage(
    records: Sequence[Any],
    *,
    batch_size: int,
    seed: int,
    runner_profile: ResourceProfile,
    workload: WorkloadSpec,
    clock_ns: Callable[[], int] | None = None,
) -> dict[str, Any]:
    """Measure pure normalization independently of DB ingest (warmups excluded)."""
    runner_profile.validate()
    workload.validate()
    if not _is_pos_int(batch_size):
        raise BenchmarkPolicyError("unsupported_batch_size", f"batch_size must be positive int, got {batch_size!r}")
    if len(records) != batch_size:
        raise BenchmarkPolicyError("batch_size_mismatch", f"expected {batch_size} records, got {len(records)}")

    supported, unsupported = partition_batch_inputs(records, stage=STAGE_NORMALIZATION)
    if not supported:
        raise BenchmarkPolicyError("no_supported_records", "all records in normalization batch were unsupported")

    clk = clock_ns or time.perf_counter_ns
    last_counts = {"user_data_observations": 0, "hardware_catalog_products": 0, "software_catalog_products": 0}

    def _run_once() -> dict[str, int]:
        hw_count = 0
        sw_count = 0
        obs_count = 0
        for env in supported:
            norm = canonical_normalizer.normalize_record(env)
            if not norm["ok"]:
                raise BenchmarkPolicyError("normalization_failed", f"normalization error: {norm['errors']}")
            proj = norm["catalog_projection"]
            leaks = canonical_normalizer.projection_leaks_unit_identity(proj) + _scan_forbidden_keys(proj)
            if leaks:
                raise BenchmarkPolicyError("catalog_unit_leak", f"projection leaked unit keys: {leaks}")
            obs_count += 1
            if proj["record_kind"] == "hardware_product":
                hw_count += 1
            else:
                sw_count += 1
        return {
            "user_data_observations": obs_count,
            "hardware_catalog_products": hw_count,
            "software_catalog_products": sw_count,
        }

    warmup_ms, measured_ms, last_counts = _run_timed_iterations(
        _run_once,
        warmup_iterations=workload.warmup_iterations,
        measured_iterations=workload.measured_iterations,
        clock_ns=clk,
    )
    stats = summarize_timings(batch_size=len(supported), iteration_timings_ms=measured_ms)

    return {
        "stage": STAGE_NORMALIZATION,
        "batch_size": batch_size,
        "supported_rows": len(supported),
        "unsupported_rows": len(unsupported),
        "unsupported_inputs": [u.to_dict() for u in unsupported],
        "seed": seed,
        "runner_id": runner_profile.runner_id,
        "runner_grade": runner_profile.runner_grade,
        "resource_profile_id": runner_profile.profile_id,
        "resource_profile_sha256": runner_profile.profile_sha256(),
        "workload_id": workload.workload_id,
        "workload_sha256": workload.workload_sha256(),
        "warmup_excluded": True,
        "warmup_iterations": workload.warmup_iterations,
        "warmup_elapsed_ms": round(sum(warmup_ms), 6),
        "measured_iterations": workload.measured_iterations,
        "iteration_timings_ms": measured_ms,
        "p50_ms": stats["p50_ms"],
        "p95_ms": stats["p95_ms"],
        "elapsed_ms": stats["elapsed_ms"],
        "rows_per_sec": stats["rows_per_sec"],
        "collection_counts": last_counts,
        "database_touched": False,
    }


def measure_db_ingest_stage(
    records: Sequence[Any],
    *,
    batch_size: int,
    seed: int,
    runner_profile: ResourceProfile,
    workload: WorkloadSpec,
    clock_ns: Callable[[], int] | None = None,
    tenant_id: str = TENANT_ALPHA,
) -> dict[str, Any]:
    """Measure disposable 3-collection DB ingest independently of normalization."""
    runner_profile.validate()
    workload.validate()
    if not _is_pos_int(batch_size):
        raise BenchmarkPolicyError("unsupported_batch_size", f"batch_size must be positive int, got {batch_size!r}")
    if len(records) != batch_size:
        raise BenchmarkPolicyError("batch_size_mismatch", f"expected {batch_size} records, got {len(records)}")

    supported, unsupported = partition_batch_inputs(records, stage=STAGE_DB_INGEST)
    if not supported:
        raise BenchmarkPolicyError("no_supported_records", "all records in db_ingest batch were unsupported")

    # Pre-normalize outside the DB timer so DB ingest excludes normalization time.
    prepared_rows = prepare_db_ingest_rows(supported, tenant_id=tenant_id)
    clk = clock_ns or time.perf_counter_ns

    def _run_once() -> dict[str, int]:
        with DisposableThreeCollectionDB(journal_mode=runner_profile.db_journal_mode) as db:
            return db.ingest_prepared_batch(prepared_rows)

    warmup_ms, measured_ms, last_counts = _run_timed_iterations(
        _run_once,
        warmup_iterations=workload.warmup_iterations,
        measured_iterations=workload.measured_iterations,
        clock_ns=clk,
    )
    stats = summarize_timings(batch_size=len(prepared_rows), iteration_timings_ms=measured_ms)

    return {
        "stage": STAGE_DB_INGEST,
        "batch_size": batch_size,
        "supported_rows": len(prepared_rows),
        "unsupported_rows": len(unsupported),
        "unsupported_inputs": [u.to_dict() for u in unsupported],
        "seed": seed,
        "runner_id": runner_profile.runner_id,
        "runner_grade": runner_profile.runner_grade,
        "resource_profile_id": runner_profile.profile_id,
        "resource_profile_sha256": runner_profile.profile_sha256(),
        "workload_id": workload.workload_id,
        "workload_sha256": workload.workload_sha256(),
        "warmup_excluded": True,
        "warmup_iterations": workload.warmup_iterations,
        "warmup_elapsed_ms": round(sum(warmup_ms), 6),
        "measured_iterations": workload.measured_iterations,
        "iteration_timings_ms": measured_ms,
        "p50_ms": stats["p50_ms"],
        "p95_ms": stats["p95_ms"],
        "elapsed_ms": stats["elapsed_ms"],
        "rows_per_sec": stats["rows_per_sec"],
        "collection_counts": last_counts,
        "normalization_excluded": True,
    }


# ---------------------------------------------------------------------------
# Full suite execution & machine-readable evidence persistence
# ---------------------------------------------------------------------------


def run_benchmark_suite(
    *,
    seed: int,
    runner_profile: ResourceProfile,
    workload: WorkloadSpec,
    clock_ns: Callable[[], int] | None = None,
) -> dict[str, Any]:
    """Execute normalization and DB ingest independently across all workload batch sizes."""
    runner_profile.validate()
    workload.validate()
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise BenchmarkPolicyError("invalid_seed", f"seed must be an integer, got {seed!r}")

    stage_results: list[dict[str, Any]] = []
    unsupported_all: list[dict[str, Any]] = []

    for batch_size in workload.batch_sizes:
        batch = generate_synthetic_batch(
            batch_size,
            seed=seed,
            schema_version=workload.schema_version,
            collector_version=workload.collector_version,
        )
        norm_res = measure_normalization_stage(
            batch,
            batch_size=batch_size,
            seed=seed,
            runner_profile=runner_profile,
            workload=workload,
            clock_ns=clock_ns,
        )
        db_res = measure_db_ingest_stage(
            batch,
            batch_size=batch_size,
            seed=seed,
            runner_profile=runner_profile,
            workload=workload,
            clock_ns=clock_ns,
        )
        stage_results.extend([norm_res, db_res])
        unsupported_all.extend(norm_res["unsupported_inputs"])
        unsupported_all.extend(db_res["unsupported_inputs"])

    body: dict[str, Any] = {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "work_item": WORK_ITEM,
        "subtask_work_item": SUBTASK_WORK_ITEM,
        "issue": ISSUE_NUMBER,
        "subtask_issue": SUBTASK_ISSUE_NUMBER,
        "synthetic_only": runner_profile.synthetic_only,
        "passive_discovery_only": workload.passive_only,
        "compute_opt_in_granted": workload.compute_opt_in_granted,
        "three_collections": list(THREE_COLLECTIONS),
        "seed": seed,
        "runner_profile": runner_profile.canonical_dict(),
        "runner_profile_sha256": runner_profile.profile_sha256(),
        "workload": workload.canonical_dict(),
        "workload_sha256": workload.workload_sha256(),
        "stage_results": stage_results,
        "unsupported_inputs": unsupported_all,
    }
    body["evidence_sha256"] = canonical_sha256(body)
    return body


def build_pre_post_evidence_bundle(
    *,
    pre_baseline: dict[str, Any],
    post_candidate: dict[str, Any],
    thresholds: ComparisonThresholds,
) -> dict[str, Any]:
    """Evaluate pre/post evidence and build a machine-readable persisted bundle."""
    comparison = compare_pre_post_evidence(
        pre_baseline=pre_baseline,
        post_candidate=post_candidate,
        thresholds=thresholds,
    )
    bundle: dict[str, Any] = {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "work_item": WORK_ITEM,
        "subtask_work_item": SUBTASK_WORK_ITEM,
        "issue": ISSUE_NUMBER,
        "subtask_issue": SUBTASK_ISSUE_NUMBER,
        "synthetic_only": bool(pre_baseline.get("synthetic_only")) and bool(post_candidate.get("synthetic_only")),
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "thresholds": thresholds.to_dict(),
        "pre_baseline": pre_baseline,
        "post_candidate": post_candidate,
        "comparison": comparison,
    }
    bundle["bundle_sha256"] = canonical_sha256(bundle)
    return bundle


def save_evidence_bundle(bundle: dict[str, Any], path: Path) -> Path:
    """Persist machine-readable evidence bundle JSON to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def load_evidence_bundle(path: Path) -> dict[str, Any]:
    """Load persisted evidence bundle and verify tamper-detection digest."""
    bundle = json.loads(path.read_text(encoding="utf-8"))
    recorded_sha = bundle.get("bundle_sha256")
    if not isinstance(recorded_sha, str) or not recorded_sha.startswith("sha256:"):
        raise BenchmarkPolicyError("invalid_evidence_bundle", "bundle_sha256 missing or malformed")
    check_copy = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    recomputed = canonical_sha256(check_copy)
    if recomputed != recorded_sha:
        raise BenchmarkPolicyError(
            "evidence_digest_mismatch",
            f"expected {recorded_sha}, recomputed {recomputed}",
        )
    return bundle


# ---------------------------------------------------------------------------
# Reproducible like-for-like comparison harness (ST01 #1382)
# ---------------------------------------------------------------------------


def _refusal(code: str, detail: str) -> dict[str, Any]:
    return {
        "status": "refused",
        "like_for_like_verified": False,
        "regression_claimed": False,
        "regression_detected": False,
        "refusal_code": code,
        "refusal_reasons": [{"code": code, "detail": detail}],
        "comparisons": [],
        "regressions": [],
    }


def _validate_evidence_grade(evidence: dict[str, Any], label: str) -> tuple[str, str] | None:
    if evidence.get("synthetic_only") is not True:
        return ("unapproved_runner_or_non_synthetic", f"{label} evidence is not synthetic_only=True")
    if evidence.get("passive_discovery_only") is not True or evidence.get("compute_opt_in_granted") is not False:
        return ("passive_boundary_violation", f"{label} violated passive-only policy")
    try:
        profile = ResourceProfile.from_dict(evidence.get("runner_profile"))
    except BenchmarkPolicyError as exc:
        return ("unapproved_runner_or_non_synthetic", f"{label} invalid runner_profile: {exc}")
    if profile.runner_grade not in ALLOWED_RUNNER_GRADES:
        return ("unapproved_runner_or_non_synthetic", f"{label} runner_grade {profile.runner_grade!r} not allowed")
    return None


def assert_like_for_like(
    *,
    pre_baseline: dict[str, Any],
    post_candidate: dict[str, Any],
    thresholds: ComparisonThresholds,
) -> None:
    """Validate thresholds and like-for-like equivalence; raise LikeForLikeMismatchError on mismatch."""
    for label, evidence in (("pre_baseline", pre_baseline), ("post_candidate", post_candidate)):
        err = _validate_evidence_grade(evidence, label)
        if err is not None:
            raise LikeForLikeMismatchError(err[0], err[1])

    try:
        thresholds.validate()
    except BenchmarkPolicyError as exc:
        raise LikeForLikeMismatchError(exc.code, exc.detail) from exc

    if pre_baseline.get("seed") != post_candidate.get("seed"):
        raise LikeForLikeMismatchError(
            "seed_mismatch",
            f"pre seed {pre_baseline.get('seed')!r} != post seed {post_candidate.get('seed')!r}",
        )

    pre_prof = ResourceProfile.from_dict(pre_baseline["runner_profile"])
    post_prof = ResourceProfile.from_dict(post_candidate["runner_profile"])
    if pre_prof.profile_sha256() != post_prof.profile_sha256():
        raise LikeForLikeMismatchError(
            "runner_profile_mismatch",
            f"pre profile {pre_prof.profile_id!r} ({pre_prof.profile_sha256()[:18]}) != "
            f"post profile {post_prof.profile_id!r} ({post_prof.profile_sha256()[:18]})",
        )

    pre_work = WorkloadSpec.from_dict(pre_baseline["workload"])
    post_work = WorkloadSpec.from_dict(post_candidate["workload"])
    if pre_work.workload_sha256() != post_work.workload_sha256():
        raise LikeForLikeMismatchError(
            "workload_mismatch",
            f"pre workload {pre_work.workload_id!r} != post workload {post_work.workload_id!r}",
        )

    pre_keys = {(r["stage"], r["batch_size"]): r for r in pre_baseline.get("stage_results", [])}
    post_keys = {(r["stage"], r["batch_size"]): r for r in post_candidate.get("stage_results", [])}
    if not pre_keys or set(pre_keys) != set(post_keys):
        raise LikeForLikeMismatchError(
            "incomplete_comparison_pair",
            f"pre stage/batch keys {sorted(pre_keys)} != post keys {sorted(post_keys)}",
        )


def compare_pre_post_evidence(
    *,
    pre_baseline: dict[str, Any],
    post_candidate: dict[str, Any],
    thresholds: ComparisonThresholds,
    strict: bool = False,
) -> dict[str, Any]:
    """Compare pre/post benchmark evidence only when seed, runner profile, and workload match.

    Refuses mismatched seed, runner profile, workload, unapproved thresholds, or
    non-synthetic evidence BEFORE claiming any regression.
    """
    try:
        assert_like_for_like(
            pre_baseline=pre_baseline,
            post_candidate=post_candidate,
            thresholds=thresholds,
        )
    except LikeForLikeMismatchError as exc:
        if strict:
            raise
        return _refusal(exc.code, exc.detail)

    pre_map = {(r["stage"], r["batch_size"]): r for r in pre_baseline["stage_results"]}
    post_map = {(r["stage"], r["batch_size"]): r for r in post_candidate["stage_results"]}

    comparisons: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []

    for key in sorted(pre_map):
        stage, batch_size = key
        pre_r = pre_map[key]
        post_r = post_map[key]

        # Enforce row-level identity as well in case stage entries were edited individually.
        if pre_r.get("seed") != post_r.get("seed"):
            err = _refusal("seed_mismatch", f"stage {key} seed mismatch")
            if strict:
                raise LikeForLikeMismatchError("seed_mismatch", f"stage {key} seed mismatch")
            return err
        if pre_r.get("resource_profile_sha256") != post_r.get("resource_profile_sha256"):
            err = _refusal("runner_profile_mismatch", f"stage {key} runner profile mismatch")
            if strict:
                raise LikeForLikeMismatchError("runner_profile_mismatch", f"stage {key} runner profile mismatch")
            return err
        if pre_r.get("workload_sha256") != post_r.get("workload_sha256"):
            err = _refusal("workload_mismatch", f"stage {key} workload mismatch")
            if strict:
                raise LikeForLikeMismatchError("workload_mismatch", f"stage {key} workload mismatch")
            return err

        p50_delta_pct = round(((post_r["p50_ms"] - pre_r["p50_ms"]) / pre_r["p50_ms"]) * 100.0, 3)
        p95_delta_pct = round(((post_r["p95_ms"] - pre_r["p95_ms"]) / pre_r["p95_ms"]) * 100.0, 3)
        elapsed_delta_pct = round(((post_r["elapsed_ms"] - pre_r["elapsed_ms"]) / pre_r["elapsed_ms"]) * 100.0, 3)
        rps_ratio = round(post_r["rows_per_sec"] / pre_r["rows_per_sec"], 4)

        stage_regressions: list[dict[str, Any]] = []
        if p50_delta_pct > thresholds.max_p50_regression_pct:
            stage_regressions.append(
                {
                    "stage": stage,
                    "batch_size": batch_size,
                    "metric": "p50_ms",
                    "pre": pre_r["p50_ms"],
                    "post": post_r["p50_ms"],
                    "delta_pct": p50_delta_pct,
                    "threshold": thresholds.max_p50_regression_pct,
                }
            )
        if p95_delta_pct > thresholds.max_p95_regression_pct:
            stage_regressions.append(
                {
                    "stage": stage,
                    "batch_size": batch_size,
                    "metric": "p95_ms",
                    "pre": pre_r["p95_ms"],
                    "post": post_r["p95_ms"],
                    "delta_pct": p95_delta_pct,
                    "threshold": thresholds.max_p95_regression_pct,
                }
            )
        if elapsed_delta_pct > thresholds.max_elapsed_regression_pct:
            stage_regressions.append(
                {
                    "stage": stage,
                    "batch_size": batch_size,
                    "metric": "elapsed_ms",
                    "pre": pre_r["elapsed_ms"],
                    "post": post_r["elapsed_ms"],
                    "delta_pct": elapsed_delta_pct,
                    "threshold": thresholds.max_elapsed_regression_pct,
                }
            )
        if rps_ratio < thresholds.min_rows_per_sec_ratio:
            stage_regressions.append(
                {
                    "stage": stage,
                    "batch_size": batch_size,
                    "metric": "rows_per_sec",
                    "pre": pre_r["rows_per_sec"],
                    "post": post_r["rows_per_sec"],
                    "ratio": rps_ratio,
                    "threshold": thresholds.min_rows_per_sec_ratio,
                }
            )

        regressions.extend(stage_regressions)
        comparisons.append(
            {
                "stage": stage,
                "batch_size": batch_size,
                "seed": pre_r["seed"],
                "runner_id": pre_r["runner_id"],
                "pre_p50_ms": pre_r["p50_ms"],
                "post_p50_ms": post_r["p50_ms"],
                "p50_delta_pct": p50_delta_pct,
                "pre_p95_ms": pre_r["p95_ms"],
                "post_p95_ms": post_r["p95_ms"],
                "p95_delta_pct": p95_delta_pct,
                "pre_elapsed_ms": pre_r["elapsed_ms"],
                "post_elapsed_ms": post_r["elapsed_ms"],
                "elapsed_delta_pct": elapsed_delta_pct,
                "pre_rows_per_sec": pre_r["rows_per_sec"],
                "post_rows_per_sec": post_r["rows_per_sec"],
                "rows_per_sec_ratio": rps_ratio,
                "regression_detected": bool(stage_regressions),
            }
        )

    regression_detected = bool(regressions)
    return {
        "status": "regression_detected" if regression_detected else "pass",
        "like_for_like_verified": True,
        "regression_claimed": regression_detected,
        "regression_detected": regression_detected,
        "refusal_code": None,
        "refusal_reasons": [],
        "threshold_version": thresholds.threshold_version,
        "approved_by": thresholds.approved_by,
        "comparisons": comparisons,
        "regressions": regressions,
    }


def make_replay_clock(durations_ms: Sequence[float]) -> Callable[[], int]:
    """Build a deterministic nanosecond clock that advances by each duration in order."""
    iter_ns = iter([int(round(ms * 1_000_000.0)) for ms in durations_ms])
    current = 1_000_000_000
    toggle = False

    def _clock() -> int:
        nonlocal current, toggle
        if not toggle:
            toggle = True
            return current
        toggle = False
        try:
            delta = next(iter_ns)
        except StopIteration as exc:
            raise RuntimeError("replay clock exhausted") from exc
        current += delta
        return current

    return _clock
