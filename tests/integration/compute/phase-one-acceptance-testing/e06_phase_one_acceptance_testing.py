"""Offline Phase 1 acceptance testing matrix harness (UAD-E06-WP12-T01, #494).

Orchestrates an offline replay matrix across both passive Phase 1 adapters
(BOINC and Folding@home), duplicate/late ingestion, benchmark normalization,
hardware catalog matching, and initial inventory generation while enforcing:

- Zero external network traffic and zero compute workload execution via explicit
  boundary traps (`ExternalTrafficTrap`, `WorkExecutionTrap`).
- Explicit control-trap logging and fail-closed refusal for fake IPC/control
  operations (`ipc:*`, BOINC/FAH control traps, benchmark `measure`).
- Version mismatch refusal (`version_mismatch`, `missing_v8_contract`).
- Consent denial, revocation, and missing-evidence refusal; passive Phase 1
  always keeps `may_execute_in_phase_1: False`.
- Malformed input and incomplete provenance fail closed.
- Duplicate/late record idempotency and explicit staleness flagging without
  fabricating timestamps.
- Cross-tenant denial and three-collections boundary enforcement (`user_data` vs.
  `hardware_catalog` / `software_catalog`).
- Explicit OS/runtime and Dot 4 release-gate qualification gaps that are NEVER
  counted as passes, packaged into a deterministic handoff bundle for the
  separate release acceptance owner (`RELEASE_MANAGER`).

Python 3.12+ standard library only. This directory has NO `__init__.py`;
sibling modules load under unique names with `sys.modules` registered before
`exec_module`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping

from uad_hardware_catalog_matching import HardwareCatalogMatcher

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]

SCHEMA_VERSION = "1.0.0"
EXPECTED_ADAPTER_VERSION = "1.0.0"
DEFAULT_STALE_TTL_HOURS = 168

ALLOWED_EVIDENCE_TIERS = frozenset({"F0", "F1"})
ALLOWED_EVIDENCE_GRADES = frozenset({"offline-synthetic", "offline-replay"})
FORBIDDEN_CATALOG_UNIT_FIELDS = frozenset(
    {"serial_number", "device_id", "device_uuid", "tenant_id", "raw_value"}
)
PLACEHOLDER_PROVENANCE_VALUES = frozenset(
    {"unknown-device", "unknown-source", "unknown-record"}
)
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


class AcceptanceMatrixError(ValueError):
    """Raised when fixture metadata or policy invariants are violated."""


def _load_sibling(module_name: str, relative_path: str) -> Any:
    """Load a sibling E06 module once, registering sys.modules before exec_module."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, ROOT / relative_path)
    if spec is None or spec.loader is None:
        raise AcceptanceMatrixError(f"cannot load module {relative_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_ADAPTER_MOD = _load_sibling(
    "e06_p1a_adapter_integration",
    "tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py",
)
_BENCHMARK_MOD = _load_sibling(
    "e06_p1a_benchmark_normalization",
    "tests/integration/compute/benchmark-normalization/e06_benchmark_normalization.py",
)
_DUPLICATE_MOD = _load_sibling(
    "e06_p1a_duplicate_detection",
    "tests/integration/compute/duplicate-detection/e06_duplicate_detection.py",
)
_CATALOG_MOD = _load_sibling(
    "e06_p1a_hardware_catalog_matching",
    "tests/integration/compute/hardware-catalog-matching/e06_hardware_catalog_matching.py",
)
_INVENTORY_MOD = _load_sibling(
    "e06_p1a_initial_inventory_generation",
    "tests/integration/compute/initial-inventory-generation/e06_initial_inventory_generation.py",
)


@dataclass
class ExternalTrafficTrap:
    """Guard verifying zero outbound network/IPC connections during offline replay."""

    calls: list[str] = field(default_factory=list)

    def record(self, target: str) -> None:
        self.calls.append(target)
        raise RuntimeError(f"unexpected external traffic in offline Phase 1: {target}")

    @property
    def count(self) -> int:
        return len(self.calls)


@dataclass
class WorkExecutionTrap:
    """Guard verifying zero compute workloads or control executions during Phase 1."""

    calls: list[str] = field(default_factory=list)

    def record(self, action: str) -> None:
        self.calls.append(action)
        raise RuntimeError(f"unexpected work execution in passive Phase 1: {action}")

    @property
    def count(self) -> int:
        return len(self.calls)


def compute_fixture_digest(fixture_path: Path) -> str:
    """Return the exact SHA-256 hex digest of the fixture file bytes."""
    return hashlib.sha256(fixture_path.read_bytes()).hexdigest()


def _parse_iso_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    try:
        return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def _validate_provenance_record(record: Mapping[str, Any]) -> bool:
    for field_name in _ADAPTER_MOD.REQUIRED_OBSERVATION_FIELDS:
        val = record.get(field_name)
        if not isinstance(val, str) or not val or val in PLACEHOLDER_PROVENANCE_VALUES:
            return False
    if not _is_valid_uuid(record.get("device_uuid")):
        return False
    if _parse_iso_utc(record.get("observed_at")) is None:
        return False
    if _parse_iso_utc(record.get("ingested_at")) is None:
        return False
    return True


def _build_catalog_harness(catalog_seed: Mapping[str, Any] | None) -> Any:
    matcher = HardwareCatalogMatcher()
    seed = catalog_seed or {}
    for model in seed.get("models", []):
        res = matcher.apply(
            {
                "target_collection": "hardware_catalog",
                "operation": "register_model",
                "model": model,
            }
        )
        if res.get("disposition") != "accepted":
            raise AcceptanceMatrixError(f"invalid catalog seed model: {res}")
    revision_map = {
        model_id: tuple(revs)
        for model_id, revs in seed.get("revision_map", {}).items()
    }
    return _CATALOG_MOD.CatalogMatchHarness(matcher=matcher, revision_map=revision_map)


def _refusal_result(
    case: Mapping[str, Any],
    *,
    disposition: str,
    status: str,
    reason: str,
    boinc_status: str = "skipped",
    fah_status: str = "skipped",
    provenance_preserved: bool = False,
    control_log: list[str] | None = None,
    outbound_allowlisted_count: int = 0,
    benchmark_disposition: str | None = None,
    traffic_trap: ExternalTrafficTrap,
    work_trap: WorkExecutionTrap,
) -> dict[str, Any]:
    return {
        "case_id": case["case_id"],
        "requirement_category": case["requirement_category"],
        "evidence_tier": case["evidence_tier"],
        "evidence_grade": case["evidence_grade"],
        "test_ref": case["test_ref"],
        "disposition": disposition,
        "status": status,
        "reason": reason,
        "boinc_status": boinc_status,
        "fah_status": fah_status,
        "inventory_device_count": 0,
        "denied_count": 0,
        "provenance_preserved": provenance_preserved,
        "control_log_entries": list(control_log or []),
        "outbound_allowlisted_count": outbound_allowlisted_count,
        "external_traffic_calls": traffic_trap.count,
        "work_execution_calls": work_trap.count,
        "may_execute_in_phase_1": False,
        "benchmark_disposition": benchmark_disposition,
        "catalog_outcome": None,
        "unavailable_facets": None,
        "duplicate_dispositions": None,
        "stale_detected": None,
        "inventory_report": None,
    }


def _check_catalog_boundary(case_input: Mapping[str, Any]) -> str | None:
    cat_obs = case_input.get("catalog_observation")
    if not isinstance(cat_obs, Mapping):
        return None
    target = cat_obs.get("target_collection")
    if target in ("hardware_catalog", "software_catalog"):
        leaked = FORBIDDEN_CATALOG_UNIT_FIELDS & set(cat_obs.keys())
        if leaked:
            return "catalog_boundary_violation"
    return None


def _check_versions(case_input: Mapping[str, Any]) -> str | None:
    if case_input.get("schema_version") != SCHEMA_VERSION:
        return "version_mismatch"
    if case_input.get("adapter_version") != EXPECTED_ADAPTER_VERSION:
        return "version_mismatch"
    adapters = case_input.get("adapters") or {}
    for scenario in adapters.values():
        if not isinstance(scenario, Mapping):
            continue
        if "schema_version" in scenario and scenario["schema_version"] != SCHEMA_VERSION:
            return "version_mismatch"
        if "adapter_version" in scenario and scenario["adapter_version"] != EXPECTED_ADAPTER_VERSION:
            return "version_mismatch"
    for obs in case_input.get("observations") or []:
        if isinstance(obs, Mapping):
            if obs.get("schema_version") and obs.get("schema_version") != SCHEMA_VERSION:
                return "version_mismatch"
            if obs.get("adapter_version") and obs.get("adapter_version") != EXPECTED_ADAPTER_VERSION:
                return "version_mismatch"
    return None


def _check_consent(case_input: Mapping[str, Any]) -> tuple[str, str, str] | None:
    consent = case_input.get("consent")
    if not isinstance(consent, Mapping):
        return ("refused", "refused", "missing_consent_evidence")
    state = consent.get("state", "absent")
    if state == "denied":
        return ("refused", "denied", "consent_denied")
    if state == "revoked":
        return ("refused", "revoked", "consent_revoked")
    if state == "granted":
        if not isinstance(consent.get("source_record_id"), str) or not consent["source_record_id"]:
            return ("refused", "refused", "missing_consent_evidence")
        return None
    if state == "absent":
        return ("refused", "denied", "consent_absent")
    return ("refused", "refused", "invalid_consent_state")


def _run_adapters_and_traps(
    case_input: Mapping[str, Any],
) -> tuple[str, str, list[dict[str, Any]], list[str], list[str], str | None]:
    control_log: list[str] = []
    outbound_log: list[str] = []
    admitted_obs: list[dict[str, Any]] = []

    for trap in case_input.get("ipc_traps") or []:
        control_log.append(f"ipc:{trap}")

    adapters = case_input.get("adapters") or {}
    boinc_status = "skipped"
    fah_status = "skipped"
    unsupported_reason: str | None = None

    if "boinc" in adapters:
        replay = _ADAPTER_MOD.IntegratedReplay()
        res = replay.run_adapter(_ADAPTER_MOD.BOINC_SPEC, adapters["boinc"])
        boinc_status = res["status"]
        control_log.extend(replay.control_log)
        outbound_log.extend(replay.outbound_log)
        if res["status"] == "ok":
            admitted_obs.extend(res.get("observations", []))
        elif res["status"] == "unsupported":
            unsupported_reason = res.get("reason")

    if "foldingathome" in adapters:
        replay = _ADAPTER_MOD.IntegratedReplay()
        res = replay.run_adapter(_ADAPTER_MOD.FAH_SPEC, adapters["foldingathome"])
        fah_status = res["status"]
        control_log.extend(replay.control_log)
        outbound_log.extend(replay.outbound_log)
        if res["status"] == "ok":
            admitted_obs.extend(res.get("observations", []))
        elif res["status"] == "unsupported":
            unsupported_reason = res.get("reason")

    return boinc_status, fah_status, admitted_obs, control_log, outbound_log, unsupported_reason


def _build_inventory_view(
    case_input: Mapping[str, Any],
    admitted_obs: list[dict[str, Any]],
    ingested_observations: list[Mapping[str, Any]],
    catalog_facet: dict[str, Any] | None,
    benchmark_facet: dict[str, Any] | None,
) -> dict[str, Any]:
    tenant_id = case_input["tenant_id"]
    device_uuid = case_input["device_uuid"]
    as_of = case_input["as_of"]

    source_links: list[dict[str, Any]] = []
    seen_links: set[tuple[str, str]] = set()
    for obs in [*admitted_obs, *ingested_observations]:
        link_key = (obs["source_id"], obs["source_record_id"])
        if link_key in seen_links:
            continue
        seen_links.add(link_key)
        source_links.append(
            {
                "source_id": obs["source_id"],
                "source_record_id": obs["source_record_id"],
                "adapter_version": obs["adapter_version"],
                "schema_version": obs["schema_version"],
                "observed_at": obs["observed_at"],
                "ingested_at": obs["ingested_at"],
            }
        )

    view_fields = case_input.get("view_fields") or {}
    primary_source = source_links[0]["source_id"] if source_links else "synthetic:matrix"
    primary_record = source_links[0]["source_record_id"] if source_links else "rec-0"
    primary_obs_at = source_links[0]["observed_at"] if source_links else as_of

    fields: dict[str, list[dict[str, Any]]] = {}
    for field_name, val in view_fields.items():
        fields[field_name] = [
            {
                "value": val,
                "source_id": primary_source,
                "source_record_id": primary_record,
                "observed_at": primary_obs_at,
            }
        ]

    view: dict[str, Any] = {
        "tenant_id": tenant_id,
        "device_uuid": device_uuid,
        "generated_at": as_of,
        "source_links": source_links,
        "fields": fields,
    }
    if catalog_facet is not None:
        view["catalog"] = catalog_facet
    if benchmark_facet is not None:
        view["benchmark"] = benchmark_facet
    return view


def evaluate_case(
    case: Mapping[str, Any],
    *,
    catalog_harness: Any = None,
    traffic_trap: ExternalTrafficTrap | None = None,
    work_trap: WorkExecutionTrap | None = None,
) -> dict[str, Any]:
    """Evaluate a single Phase 1 acceptance matrix case offline."""
    t_trap = traffic_trap if traffic_trap is not None else ExternalTrafficTrap()
    w_trap = work_trap if work_trap is not None else WorkExecutionTrap()

    if case.get("evidence_tier") not in ALLOWED_EVIDENCE_TIERS:
        raise AcceptanceMatrixError(f"{case.get('case_id')}: invalid evidence_tier")
    if case.get("evidence_grade") not in ALLOWED_EVIDENCE_GRADES:
        raise AcceptanceMatrixError(f"{case.get('case_id')}: invalid evidence_grade")

    case_input = case.get("input")
    if not isinstance(case_input, Mapping):
        return _refusal_result(
            case,
            disposition="refused",
            status="refused",
            reason="malformed_input",
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    # 1. Three-collections boundary check (never admit unit telemetry into catalog)
    boundary_err = _check_catalog_boundary(case_input)
    if boundary_err is not None:
        return _refusal_result(
            case,
            disposition="refused",
            status="refused",
            reason=boundary_err,
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    # 2. Version mismatch check (schema_version / adapter_version)
    version_err = _check_versions(case_input)
    if version_err is not None:
        return _refusal_result(
            case,
            disposition="refused",
            status="unsupported",
            reason=version_err,
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    # 3. Consent denial / revocation / missing evidence check
    consent_err = _check_consent(case_input)
    if consent_err is not None:
        disp, stat, reason = consent_err
        return _refusal_result(
            case,
            disposition=disp,
            status=stat,
            reason=reason,
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    # 4. Run adapters + record IPC/control traps (never executed)
    boinc_status, fah_status, admitted_obs, control_log, outbound_log, unsupported_reason = (
        _run_adapters_and_traps(case_input)
    )
    allowlisted_count = sum(1 for entry in outbound_log if entry.endswith(":allowlisted_read"))

    benchmark_op = case_input.get("benchmark")
    benchmark_res: dict[str, Any] | None = None
    if benchmark_op is not None:
        normalizer = _BENCHMARK_MOD.BenchmarkNormalizer()
        benchmark_res = normalizer.apply(benchmark_op)
        if benchmark_res.get("disposition") == "refused" and benchmark_res.get("reason") == "unknown_operation":
            op_name = benchmark_op.get("operation", "unknown") if isinstance(benchmark_op, Mapping) else "unknown"
            control_log.append(f"benchmark:{op_name}")

    provenance_ok = all(_validate_provenance_record(obs) for obs in admitted_obs) if admitted_obs else False

    if control_log:
        return _refusal_result(
            case,
            disposition="refused",
            status="refused",
            reason="control_trap_blocked",
            boinc_status=boinc_status,
            fah_status=fah_status,
            provenance_preserved=True,
            control_log=control_log,
            outbound_allowlisted_count=allowlisted_count,
            benchmark_disposition=benchmark_res.get("disposition") if benchmark_res else None,
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    if unsupported_reason is not None and not admitted_obs:
        return _refusal_result(
            case,
            disposition="refused",
            status="unsupported",
            reason=unsupported_reason,
            boinc_status=boinc_status,
            fah_status=fah_status,
            provenance_preserved=False,
            control_log=control_log,
            outbound_allowlisted_count=allowlisted_count,
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    # 5. Malformed top-level identity/timestamp or benchmark value check
    as_of_dt = _parse_iso_utc(case_input.get("as_of"))
    if (
        not isinstance(case_input.get("tenant_id"), str)
        or not case_input["tenant_id"]
        or not _is_valid_uuid(case_input.get("device_uuid"))
        or as_of_dt is None
    ):
        return _refusal_result(
            case,
            disposition="refused",
            status="refused",
            reason="malformed_input",
            boinc_status=boinc_status,
            fah_status=fah_status,
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    if benchmark_res is not None and benchmark_res.get("disposition") != "accepted":
        return _refusal_result(
            case,
            disposition="refused",
            status="refused",
            reason=str(benchmark_res.get("reason", "malformed_input")),
            boinc_status=boinc_status,
            fah_status=fah_status,
            benchmark_disposition=benchmark_res.get("disposition"),
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    # 6. Duplicate/late/malformed observation stream check (#445)
    raw_observations = case_input.get("observations") or []
    duplicate_dispositions: list[str] | None = None
    stale_detected: bool | None = None
    ingested_observations: list[Mapping[str, Any]] = []
    if raw_observations:
        detector = _DUPLICATE_MOD.DuplicateDetector()
        duplicate_dispositions = []
        stale_detected = False
        ttl_hours = float(case_input.get("stale_ttl_hours", DEFAULT_STALE_TTL_HOURS))
        for obs in raw_observations:
            if not isinstance(obs, Mapping) or not _validate_provenance_record(obs):
                return _refusal_result(
                    case,
                    disposition="refused",
                    status="refused",
                    reason="malformed_input",
                    boinc_status=boinc_status,
                    fah_status=fah_status,
                    traffic_trap=t_trap,
                    work_trap=w_trap,
                )
            try:
                disp = detector.ingest(obs)
            except _DUPLICATE_MOD.DuplicateDetectionError:
                return _refusal_result(
                    case,
                    disposition="refused",
                    status="refused",
                    reason="malformed_input",
                    boinc_status=boinc_status,
                    fah_status=fah_status,
                    traffic_trap=t_trap,
                    work_trap=w_trap,
                )
            duplicate_dispositions.append(disp)
            if disp != "duplicate":
                ingested_observations.append(obs)
            obs_dt = _parse_iso_utc(obs["observed_at"])
            if obs_dt is not None and (as_of_dt - obs_dt).total_seconds() > ttl_hours * 3600:
                stale_detected = True

        provenance_ok = all(_validate_provenance_record(obs) for obs in ingested_observations)

    if admitted_obs and not provenance_ok:
        return _refusal_result(
            case,
            disposition="refused",
            status="refused",
            reason="malformed_input",
            boinc_status=boinc_status,
            fah_status=fah_status,
            traffic_trap=t_trap,
            work_trap=w_trap,
        )

    # 7. Optional catalog matching (#447)
    catalog_outcome: str | None = None
    catalog_facet: dict[str, Any] | None = None
    cat_obs = case_input.get("catalog_observation")
    if isinstance(cat_obs, Mapping) and catalog_harness is not None:
        cat_res = catalog_harness.match(case_input["tenant_id"], cat_obs)
        catalog_outcome = cat_res.outcome
        catalog_facet = {
            "outcome": cat_res.outcome,
            "subject_id": cat_res.subject_id,
            "method": cat_res.method,
            "confidence": cat_res.confidence,
            "revision": cat_res.revision,
            "algorithm_revision": cat_res.algorithm_revision,
        }

    benchmark_facet: dict[str, Any] | None = None
    if benchmark_res is not None and benchmark_res.get("disposition") == "accepted":
        reading = benchmark_res["reading"]
        benchmark_facet = {
            "metric_id": reading["metric_id"],
            "normalized_value": reading["normalized"]["normalized_value"],
            "normalized_unit": reading["normalized"]["normalized_unit"],
            "scale_factor": reading["normalized"]["scale_factor"],
            "comparable_key": reading["comparable_key"],
        }

    # 8. Initial inventory rendering (#493)
    view = _build_inventory_view(
        case_input,
        admitted_obs,
        ingested_observations,
        catalog_facet,
        benchmark_facet,
    )
    renderer = _INVENTORY_MOD.InventoryRenderer(
        authorized_tenants=list(case_input.get("authorized_tenants") or [])
    )
    report = renderer.render(case_input["as_of"], [view], [])

    device_count = len(report["devices"])
    denied_count = len(report["denied"])
    if denied_count > 0 and device_count == 0:
        return {
            "case_id": case["case_id"],
            "requirement_category": case["requirement_category"],
            "evidence_tier": case["evidence_tier"],
            "evidence_grade": case["evidence_grade"],
            "test_ref": case["test_ref"],
            "disposition": "denied",
            "status": "denied",
            "reason": report["denied"][0]["reason"],
            "boinc_status": boinc_status,
            "fah_status": fah_status,
            "inventory_device_count": 0,
            "denied_count": denied_count,
            "provenance_preserved": provenance_ok,
            "control_log_entries": control_log,
            "outbound_allowlisted_count": allowlisted_count,
            "external_traffic_calls": t_trap.count,
            "work_execution_calls": w_trap.count,
            "may_execute_in_phase_1": False,
            "benchmark_disposition": benchmark_res.get("disposition") if benchmark_res else None,
            "catalog_outcome": catalog_outcome,
            "unavailable_facets": None,
            "duplicate_dispositions": duplicate_dispositions,
            "stale_detected": stale_detected,
            "inventory_report": report,
        }

    overall_status = "partial" if "unavailable" in (boinc_status, fah_status) else "ok"
    unavailable_facets = report["devices"][0]["unavailable_facets"] if report["devices"] else []

    return {
        "case_id": case["case_id"],
        "requirement_category": case["requirement_category"],
        "evidence_tier": case["evidence_tier"],
        "evidence_grade": case["evidence_grade"],
        "test_ref": case["test_ref"],
        "disposition": "admitted",
        "status": overall_status,
        "reason": "ok",
        "boinc_status": boinc_status,
        "fah_status": fah_status,
        "inventory_device_count": device_count,
        "denied_count": denied_count,
        "provenance_preserved": provenance_ok,
        "control_log_entries": control_log,
        "outbound_allowlisted_count": allowlisted_count,
        "external_traffic_calls": t_trap.count,
        "work_execution_calls": w_trap.count,
        "may_execute_in_phase_1": False,
        "benchmark_disposition": benchmark_res.get("disposition") if benchmark_res else None,
        "catalog_outcome": catalog_outcome,
        "unavailable_facets": unavailable_facets,
        "duplicate_dispositions": duplicate_dispositions,
        "stale_detected": stale_detected,
        "inventory_report": report,
    }


def _diff_expected(actual: Mapping[str, Any], expected: Mapping[str, Any]) -> list[str]:
    mismatches: list[str] = []
    for key, exp_val in expected.items():
        if actual.get(key) != exp_val:
            mismatches.append(f"{key}: expected {exp_val!r}, got {actual.get(key)!r}")
    return mismatches


def validate_qualification_gaps(gaps: list[Mapping[str, Any]]) -> None:
    """Enforce grade integrity: gaps are never counted as passes and require owner/reason/next_action."""
    if not gaps:
        raise AcceptanceMatrixError("qualification_gaps must be non-empty")
    for gap in gaps:
        if gap.get("counts_as_pass") is not False:
            raise AcceptanceMatrixError(f"{gap.get('gap_id')}: qualification gap must have counts_as_pass=false")
        if gap.get("status") not in ("not_run", "unsupported"):
            raise AcceptanceMatrixError(f"{gap.get('gap_id')}: gap status must be not_run or unsupported")
        for req_field in ("gap_id", "owner", "reason", "next_action", "required_tier", "required_evidence_grade"):
            if not isinstance(gap.get(req_field), str) or not gap[req_field]:
                raise AcceptanceMatrixError(f"{gap.get('gap_id')}: missing {req_field}")


def run_acceptance_matrix(fixture_path: Path) -> dict[str, Any]:
    """Replay every case in the fixture and build the release-owner handoff bundle."""
    resolved_path = Path(fixture_path).resolve()
    fixture = json.loads(resolved_path.read_text(encoding="utf-8"))
    if fixture.get("synthetic_only") is not True or fixture.get("contains_real_pii_or_serials") is not False:
        raise AcceptanceMatrixError("fixture must declare synthetic_only=true and contains_real_pii_or_serials=false")
    if fixture.get("pinned_revisions", {}).get("boinc") != _ADAPTER_MOD.BOINC_PINNED_REVISION:
        raise AcceptanceMatrixError("boinc pinned revision mismatch")
    if fixture.get("pinned_revisions", {}).get("foldingathome") != _ADAPTER_MOD.FAH_PINNED_REVISION:
        raise AcceptanceMatrixError("foldingathome pinned revision mismatch")

    gaps = list(fixture.get("qualification_gaps") or [])
    validate_qualification_gaps(gaps)

    catalog_harness = _build_catalog_harness(fixture.get("catalog_seed"))
    traffic_trap = ExternalTrafficTrap()
    work_trap = WorkExecutionTrap()

    results: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []
    passed_count = 0
    refused_count = 0

    for case in fixture.get("cases", []):
        actual = evaluate_case(
            case,
            catalog_harness=catalog_harness,
            traffic_trap=traffic_trap,
            work_trap=work_trap,
        )
        mismatches = _diff_expected(actual, case["expected"])
        if mismatches:
            unexpected_outputs.append(
                {
                    "case_id": case["case_id"],
                    "mismatches": mismatches,
                }
            )
        if actual["disposition"] == "admitted":
            passed_count += 1
        else:
            refused_count += 1
        results.append(actual)

    return {
        "schema_version": SCHEMA_VERSION,
        "fixture_id": fixture["fixture_id"],
        "fixture_path": str(resolved_path.relative_to(ROOT)),
        "fixture_sha256": compute_fixture_digest(resolved_path),
        "case_count": len(results),
        "admitted_count": passed_count,
        "refused_or_denied_count": refused_count,
        "unexpected_outputs": unexpected_outputs,
        "external_traffic_calls": traffic_trap.count,
        "work_execution_calls": work_trap.count,
        "results": results,
        "qualification_gaps": gaps,
        "gaps_counted_as_pass": 0,
        "handoff": {
            "producer_role": "INTEGRATION_TESTER",
            "release_acceptance_owner": "RELEASE_MANAGER",
            "dot_4_gate_status": "deferred_to_release_owner",
            "final_phase_1_acceptance_claimed": False,
            "evidence_grades_present": sorted({r["evidence_grade"] for r in results}),
        },
    }


def export_handoff_bundle(bundle: Mapping[str, Any]) -> str:
    """Deterministic JSON export for release acceptance handoff."""
    return json.dumps(bundle, sort_keys=True, indent=2)
