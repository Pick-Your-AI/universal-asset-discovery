# Passive Collector Adapter & Fixture Development Guide (`UAD-E19-WP07-T01`)

- **Work items:** [UAD-E19-WP07-T01 (#1416)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1416) · parent [UAD-E19-WP07 (#1394)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1394) · subtask [UAD-E19-WP07-T01-ST01 (#1437)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1437)
- **Authoritative architecture & contracts:** [Three independent collections](../architecture/three-collections.md), [Collector architecture](../architecture/collector-architecture.md), [Discovery trust boundaries](../architecture/discovery.md), [ADR 0001 — Separate collections](../adrs/0001-separate-collections.md), [ADR 0002 — Passive source contract](../adrs/0002-passive-source-contract.md), [Common collector interface](../planning/e03/interface.md) ([`interface.py`](../../packages/uad_collector_interface/interface.py)), [Data model lineage](../data-model/lineage.md), [Source provenance](../data-model/source-provenance.md) ([`source_provenance.py`](../../packages/uad_provenance/source_provenance.py)), [Observation envelope v1](../../schemas/observations/v1.json) & [v2](../../schemas/observations/observation-envelope/envelope.schema.json) ([`observation_envelope.py`](../../schemas/observations/observation-envelope/observation_envelope.py))
- **Separate workload consent & resource-limit design (`ST01`):** [Explicit consent binding](../security/consent.md), [Agent resource controls](../planning/e03/limits.md) ([`resource_controls.py`](../../packages/uad_resource_controls/resource_controls.py)), [Folding@home workload opt-in](../planning/e05/workload-consent.md) ([`workload_consent.py`](../../collectors/foldingathome/explicit-workload-opt-in/workload_consent.py)), [Folding@home resource limitations](../planning/e05/resource-controls.md) ([`fah_resource_controls.py`](../../collectors/foldingathome/resource-limitations/fah_resource_controls.py))
- **Source-pinned synthetic fixture & contract tests:** [`tests/fixtures/collectors/e19-wp07/adapter-fixture-tutorial.json`](../../tests/fixtures/collectors/e19-wp07/adapter-fixture-tutorial.json), [`tests/contracts/e19_wp07_adapter_fixture_tutorial.py`](../../tests/contracts/e19_wp07_adapter_fixture_tutorial.py), [`tests/contracts/test_e19_wp07_write_adapter_fixture_tutorial.py`](../../tests/contracts/test_e19_wp07_write_adapter_fixture_tutorial.py)

This tutorial specifies how to build, test, and verify a **passive discovery adapter and synthetic fixture** using Python 3.12+ standard library only, without launching subprocesses, calling live endpoints, or implicating compute participation. Every example is synthetic and source-pinned against the repository contracts above.

---

## 1. Architectural Invariants

1. **Three independent PostgreSQL collections (`user_data`, `hardware_catalog`, `software_catalog`):**
   Unit-specific observations, `tenant_id`, `device_id`, `installation_id`, `source_record_id`, raw payloads, and consent events stay strictly in `user_data` ([ADR 0001](../adrs/0001-separate-collections.md)). Adapter fixtures must never write device UUIDs, tenant keys, or physical serial numbers into `hardware_catalog` or `software_catalog`.
2. **Passive discovery only (`ADR 0002`):**
   Passive adapters implement read-only `probe`, `collect`, `cancel`, and `health` operations ([`interface.py`](../../packages/uad_collector_interface/interface.py)). They emit zero subprocess launches (`subprocess`, `os.system`, `os.popen`, `os.spawn*`, `os.exec*`) and never start, attach, configure, or benchmark workloads.
3. **Consent opt-out fails closed before any source read (`ST01`):**
   When `passive_discovery` consent is absent, `off`, `pending`, `revoked`, or `expired`, the adapter stops before reading the source (`source_reads = 0`, `workload_launches = 0`, `subprocess_calls = 0`).
4. **Installation ID and source availability never authorize workload execution (`ST01`):**
   Discovering a synthetic `installation_id` or confirming `source_available = true` records passive inventory in `user_data.software_installations` only. Compute execution remains `DENY_COMPUTE` (`compute_participation = off`) and requires a separate, explicit owner-confirmed opt-in bound to complete resource ceilings as defined in [Explicit consent binding](../security/consent.md), [Agent resource controls](../planning/e03/limits.md), [Workload opt-in](../planning/e05/workload-consent.md), and [Resource limitations](../planning/e05/resource-controls.md).
5. **Source lineage and explicit unknowns preserved:**
   Every emitted observation retains `source_id`, `source_record_id`, `observed_at` (or explicit `null`), `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id = null`, `match_confidence = null`, and `unverified = true` claims.

---

## 2. Timestamp Normalization Rules

Adapter probes preserve **valid time (`observed_at`)** separately from **ingestion transaction time (`ingested_at`)** in conformance with [`observation_envelope.py`](../../schemas/observations/observation-envelope/observation_envelope.py) and [Data model lineage](../data-model/lineage.md):

<!-- BEGIN timestamp-normalization-rules -->
| Rule ID | Input Example | Normalized `observed_at` | `clock.origin` | `clock.quality` | Contract Notes |
| --- | --- | --- | --- | --- | --- |
| `utc_offset_conversion` | `2026-12-07T19:45:00+02:00` | `2026-12-07T17:45:00Z` | `source_record` | `synchronized` | Convert offset-aware ISO-8601 timestamps to UTC `Z` without altering the instant |
| `missing_observed_at_preserved` | `null` | `null` | `none` | `missing` | Keep `null` explicit when source omits time; never copy `ingested_at` |
| `stale_window_detected` | `2026-12-06T12:00:00Z` | `2026-12-06T12:00:00Z` | `source_record` | `unsynchronized` | Age > `max_staleness_seconds` sets `stale=true` and `quality.reasons=["stale_result"]` |
| `synchronized_future_skew_rejected` | `2026-12-07T19:00:00Z` | `rejected` | `source_record` | `synchronized` | Synchronized `observed_at` after `ingested_at` fails validation (`synchronized_clock_after_ingest`) |
<!-- END timestamp-normalization-rules -->

Never fabricate `observed_at` from `datetime.now()` or `ingested_at`. If the source provides no timestamp, emit `observed_at: null` with `clock: {"origin": "none", "quality": "missing", "skew_ms": null}` and include `"missing_observed_at"` in `quality.reasons`.

---

## 3. Deterministic Source Key Normalization

Keys are tenant-qualified and anchored in `user_data` so overlapping `source_id` / `source_record_id` values across tenants never collide and unmatched software stays source-local ([`source_provenance.py`](../../packages/uad_provenance/source_provenance.py), [`lineage.md`](../data-model/lineage.md)):

<!-- BEGIN source-key-rules -->
| Key Name | Canonical Format | Collection Owner | Purpose |
| --- | --- | --- | --- |
| `idempotency_key` | `uad-idem-v1/<tenant_id>/<sha256(source_id + \x1f + source_record_id)>` | `user_data` | Tenant-qualified replay deduplication and conflict detection |
| `match_id` | `uad-match-v1/<tenant_id>/<sha256(tenant_id + \x1f + source_id + \x1f + source_record_id + \x1f + raw_digest)>` | `user_data` | Immutable source-specific provenance binding for projections and unmatched records |
| `installation_id` | UUID in `user_data.software_installations` | `user_data` | Passive install discovery identity; never authorizes compute workloads |
| `package_identity` | `local:<normalized_source_slug>@<version>` or verified `pkg:<ecosystem>/<name>@<version>` | `user_data` | Source-local software key when `software_catalog_id` remains `null` |
<!-- END source-key-rules -->

---

## 4. Status Mapping (Success, Stale, Timeout, Permission Refusal, Opt-Out, Unsupported)

Every probe outcome maps deterministically to the [`OperationStatus`](../../packages/uad_collector_interface/interface.py) and [`boinc_errors.py`](../../collectors/boinc/error-handling/boinc_errors.py) dispositions. `timeout` (retryable) is strictly separate from `unsupported` (permanent capability gap), and `permission_denied` / `consent_opt_out` fail closed with redacted payloads (`[REDACTED]`):

<!-- BEGIN status-mapping-table -->
| Disposition | Adapter Status (`OperationStatus`) | Category | Retryable | Envelope `quality.state` | Emit Records |
| --- | --- | --- | --- | --- | --- |
| `ok` | `ok` | `passive_observed` | `false` | `observed` | `true` |
| `stale` | `partial` | `stale_observation` | `false` | `partial` | `true` |
| `timeout` | `timeout` | `transport_timeout` | `true` | `partial` | `false` |
| `permission_denied` | `error` | `auth_rejected` | `false` | `error` | `false` |
| `consent_opt_out` | `error` | `consent_denied` | `false` | `error` | `false` |
| `unsupported_capability` | `unsupported` | `unsupported_capability` | `false` | `unknown` | `false` |
| `cancelled` | `cancelled` | `operation_cancelled` | `false` | `partial` | `false` |
<!-- END status-mapping-table -->

---

## 5. Passive Discovery vs. Resource-Limit Consent Separation (`UAD-E19-WP07-T01-ST01`)

This tutorial demonstrates **passive install discovery only**. Even when a host has a valid `installation_id` (`a4000000-0000-4000-8000-000000000070`) and an available, healthy source endpoint (`source_available = true`), the adapter:

1. Emits passive `user_data` discovery claims only (`compute_participation = off`).
2. Refuses any workload or process-launch command (`refuse_command`, `DENY_COMPUTE`, `workload_launches = 0`).
3. Links separately to the resource-limit consent design for any future compute participation workflow:
   - [Explicit consent binding (`docs/security/consent.md`)](../security/consent.md) — independent `passive_discovery` vs. `compute_participation` grants and mandatory `ResourceLimits`.
   - [Agent resource controls (`docs/planning/e03/limits.md`)](../planning/e03/limits.md) — worker concurrency, timeout, queue bounds, and `refused_workload` enforcement.
   - [Folding@home explicit workload opt-in (`docs/planning/e05/workload-consent.md`)](../planning/e05/workload-consent.md) — owner-confirmed opt-in state machine (`off` -> `pending` -> `active` / `revoked` / `expired`).
   - [Folding@home resource limitations (`docs/planning/e05/resource-controls.md`)](../planning/e05/resource-controls.md) — owner ceilings, platform limits, and fail-closed `evaluate_policy()`.

<!-- BEGIN consent-separation-table -->
| Capability | Default State | Authorizes Source Read | Authorizes Workload Launch | Resource-Limit Consent Design |
| --- | --- | --- | --- | --- |
| `passive_discovery` | `off` | `true` (when `active`) | `false` | Bounded by collector `Bounds` and `ResourceBudget`; no compute workloads |
| `compute_participation` | `off` | `false` | `true` (only via separate opt-in path) | Requires separate explicit opt-in plus complete approved `OwnerCeiling` / `ResourceLimits` in `user_data` |
<!-- END consent-separation-table -->

---

## 6. In-Process Synthetic Probe & Adapter Tutorial Script

Save or extract the self-contained Python 3.12+ standard-library tutorial script below into a **disposable workspace** alongside [`adapter-fixture-tutorial.json`](../../tests/fixtures/collectors/e19-wp07/adapter-fixture-tutorial.json). It runs completely in-process inside a `ForbiddenLaunchSentinel` that blocks all `subprocess` and `os` process-launch primitives:

<!-- BEGIN tutorial-adapter-script -->
```python
"""Self-contained synthetic collector adapter tutorial (Python 3.12+ stdlib only)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

REDACTION_SENTINEL = "[REDACTED]"
SECRET_FIELD_KEYS = frozenset(
    {"auth_token", "access_token", "api_key", "client_secret", "password", "private_key", "secret_note"}
)
WORKLOAD_COMMAND_KEYS = frozenset({"cmd", "command", "launch", "start", "run", "fold", "run_benchmarks"})

STATUS_MAPPING: dict[str, dict[str, Any]] = {
    "ok": {
        "adapter_status": "ok",
        "category": "passive_observed",
        "retryable": False,
        "quality_state": "observed",
        "emit_records": True,
    },
    "stale": {
        "adapter_status": "partial",
        "category": "stale_observation",
        "retryable": False,
        "quality_state": "partial",
        "emit_records": True,
    },
    "timeout": {
        "adapter_status": "timeout",
        "category": "transport_timeout",
        "retryable": True,
        "quality_state": "partial",
        "emit_records": False,
    },
    "permission_denied": {
        "adapter_status": "error",
        "category": "auth_rejected",
        "retryable": False,
        "quality_state": "error",
        "emit_records": False,
    },
    "consent_opt_out": {
        "adapter_status": "error",
        "category": "consent_denied",
        "retryable": False,
        "quality_state": "error",
        "emit_records": False,
    },
    "unsupported_capability": {
        "adapter_status": "unsupported",
        "category": "unsupported_capability",
        "retryable": False,
        "quality_state": "unknown",
        "emit_records": False,
    },
    "cancelled": {
        "adapter_status": "cancelled",
        "category": "operation_cancelled",
        "retryable": False,
        "quality_state": "partial",
        "emit_records": False,
    },
}


class ForbiddenLaunchError(RuntimeError):
    """Raised immediately if an adapter attempts any subprocess or workload launch."""


class ForbiddenLaunchSentinel:
    """In-process guard patching subprocess and os launch primitives to fail closed."""

    _SUBPROCESS_ATTRS = ("run", "Popen", "call", "check_call", "check_output")
    _OS_ATTRS = (
        "system",
        "popen",
        "spawnl",
        "spawnlp",
        "spawnv",
        "spawnvp",
        "execl",
        "execlp",
        "execv",
        "execvp",
    )

    def __init__(self) -> None:
        self.blocked_calls: int = 0
        self.attempted_APIs: list[str] = []
        self._saved: list[tuple[Any, str, Any]] = []

    def _blocker(self, api_name: str):
        def _fail(*_args: Any, **_kwargs: Any) -> Any:
            self.blocked_calls += 1
            self.attempted_APIs.append(api_name)
            raise ForbiddenLaunchError(f"forbidden process launch blocked: {api_name}")

        return _fail

    def __enter__(self) -> "ForbiddenLaunchSentinel":
        for attr in self._SUBPROCESS_ATTRS:
            if hasattr(subprocess, attr):
                self._saved.append((subprocess, attr, getattr(subprocess, attr)))
                setattr(subprocess, attr, self._blocker(f"subprocess.{attr}"))
        for attr in self._OS_ATTRS:
            if hasattr(os, attr):
                self._saved.append((os, attr, getattr(os, attr)))
                setattr(os, attr, self._blocker(f"os.{attr}"))
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        for obj, attr, original in reversed(self._saved):
            setattr(obj, attr, original)
        self._saved.clear()


def _parse_iso_utc(raw_value: str) -> datetime:
    parsed = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp must include timezone offset: {raw_value!r}")
    return parsed.astimezone(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_timestamps(
    *,
    raw_observed_at: str | None,
    ingested_at: str,
    clock_origin: str,
    clock_quality: str,
    max_staleness_seconds: int,
) -> tuple[str | None, str, dict[str, Any], bool, list[str]]:
    """Normalize observed_at/ingested_at to UTC Z while keeping missing times explicit."""
    ingested_dt = _parse_iso_utc(ingested_at)
    ingested_utc = _format_utc(ingested_dt)

    if raw_observed_at is None:
        return (
            None,
            ingested_utc,
            {"origin": "none", "quality": "missing", "skew_ms": None},
            False,
            ["missing_observed_at"],
        )

    observed_dt = _parse_iso_utc(raw_observed_at)
    observed_utc = _format_utc(observed_dt)
    if clock_quality == "synchronized" and observed_dt > ingested_dt:
        raise ValueError("synchronized_clock_after_ingest")

    age_seconds = (ingested_dt - observed_dt).total_seconds()
    stale = age_seconds > max_staleness_seconds
    reasons = ["stale_result"] if stale else []
    clock = {"origin": clock_origin, "quality": clock_quality, "skew_ms": None}
    return observed_utc, ingested_utc, clock, stale, reasons


def normalize_source_keys(
    *,
    tenant_id: str,
    source_id: str,
    source_record_id: str,
    package_name: str | None,
    package_version: str | None,
    raw_value: dict[str, Any],
) -> dict[str, str]:
    """Derive deterministic tenant-scoped idempotency, match, and local package keys."""
    idem_hash = hashlib.sha256(f"{source_id}\x1f{source_record_id}".encode("utf-8")).hexdigest()
    idempotency_key = f"uad-idem-v1/{tenant_id}/{idem_hash}"

    canonical_raw = json.dumps(raw_value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    raw_digest = "sha256:" + hashlib.sha256(canonical_raw).hexdigest()
    match_body = "\x1f".join((tenant_id, source_id, source_record_id, raw_digest)).encode("utf-8")
    match_id = f"uad-match-v1/{tenant_id}/{hashlib.sha256(match_body).hexdigest()}"

    raw_slug = re.sub(r"[^a-z0-9]+", "-", (package_name or "unknown").lower()).strip("-") or "unknown"
    ver = (package_version or "unknown").strip() or "unknown"
    package_identity = f"local:{raw_slug}@{ver}"
    return {
        "idempotency_key": idempotency_key,
        "raw_digest": raw_digest,
        "match_id": match_id,
        "package_identity": package_identity,
    }


def redact_raw_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Replace any credential-like fields with REDACTION_SENTINEL before persistence."""
    redacted: dict[str, Any] = {}
    removed: list[str] = []
    for key, value in payload.items():
        if key.lower() in SECRET_FIELD_KEYS:
            redacted[key] = REDACTION_SENTINEL
            removed.append(key)
        else:
            redacted[key] = value
    return redacted, sorted(removed)


def map_status(disposition: str) -> dict[str, Any]:
    """Map an adapter disposition to canonical status, retryability, and quality."""
    if disposition not in STATUS_MAPPING:
        raise ValueError(f"unknown disposition: {disposition!r}")
    return dict(STATUS_MAPPING[disposition])


def evaluate_workload_attempt(
    *,
    consent: dict[str, Any],
    workload_attempt: dict[str, Any] | None,
) -> dict[str, Any]:
    """Verify passive discovery never authorizes compute workloads."""
    compute_state = consent.get("compute_participation", "off")
    compute_policy = "ALLOW_COMPUTE" if compute_state == "active" else "DENY_COMPUTE"
    if workload_attempt is None:
        return {
            "compute_policy": compute_policy,
            "workload_decision": None,
            "workload_launches": 0,
        }
    if any(key in workload_attempt for key in WORKLOAD_COMMAND_KEYS):
        return {
            "compute_policy": "DENY_COMPUTE",
            "workload_decision": "refuse_command",
            "workload_launches": 0,
            "reason": "passive discovery adapter never accepts workload commands",
        }
    return {
        "compute_policy": compute_policy,
        "workload_decision": "deny" if compute_policy == "DENY_COMPUTE" else "refuse_command",
        "workload_launches": 0,
    }


@dataclass
class InProcessSyntheticProbe:
    """Deterministic in-process probe that never launches subprocesses."""

    defaults: dict[str, Any]
    source_reads: int = 0
    workload_launches: int = 0

    def probe_and_collect(self, case: dict[str, Any]) -> dict[str, Any]:
        consent = case["consent"]
        behavior = case["probe_behavior"]
        payload = case["source_payload"]
        workload_eval = evaluate_workload_attempt(
            consent=consent,
            workload_attempt=case.get("workload_attempt"),
        )

        # Opt-out fails closed BEFORE any source read or workload action.
        if consent.get("passive_discovery") != "active":
            mapped = map_status("consent_opt_out")
            return {
                "case_id": case["case_id"],
                "probe_status": "error",
                "collect_status": mapped["adapter_status"],
                "disposition": "consent_opt_out",
                "category": mapped["category"],
                "retryable": mapped["retryable"],
                "quality_state": mapped["quality_state"],
                "record_count": 0,
                "source_reads": 0,
                "workload_launches": 0,
                "envelopes": [],
                "error_envelope": {
                    "disposition": "consent_opt_out",
                    "category": mapped["category"],
                    "payload": REDACTION_SENTINEL,
                },
                **workload_eval,
            }

        # Consent is active for passive discovery: perform exactly one in-process read.
        self.source_reads += 1
        if not behavior.get("supported", True):
            mapped = map_status("unsupported_capability")
            return {
                "case_id": case["case_id"],
                "probe_status": "unsupported",
                "collect_status": mapped["adapter_status"],
                "disposition": "unsupported_capability",
                "category": mapped["category"],
                "retryable": mapped["retryable"],
                "quality_state": mapped["quality_state"],
                "record_count": 0,
                "source_reads": 1,
                "workload_launches": 0,
                "envelopes": [],
                **workload_eval,
            }

        if not behavior.get("permission_granted", True):
            mapped = map_status("permission_denied")
            return {
                "case_id": case["case_id"],
                "probe_status": "error",
                "collect_status": mapped["adapter_status"],
                "disposition": "permission_denied",
                "category": mapped["category"],
                "retryable": mapped["retryable"],
                "quality_state": mapped["quality_state"],
                "record_count": 0,
                "source_reads": 1,
                "workload_launches": 0,
                "envelopes": [],
                "error_envelope": {
                    "disposition": "permission_denied",
                    "category": mapped["category"],
                    "audit_reason": behavior.get("error_reason", "permission_denied"),
                    "payload": REDACTION_SENTINEL,
                },
                **workload_eval,
            }

        if float(behavior.get("simulated_elapsed_seconds", 0.0)) > float(
            behavior.get("deadline_seconds", 30.0)
        ):
            mapped = map_status("timeout")
            return {
                "case_id": case["case_id"],
                "probe_status": "timeout",
                "collect_status": mapped["adapter_status"],
                "disposition": "timeout",
                "category": mapped["category"],
                "retryable": mapped["retryable"],
                "quality_state": mapped["quality_state"],
                "record_count": 0,
                "source_reads": 1,
                "workload_launches": 0,
                "envelopes": [],
                **workload_eval,
            }

        observed_utc, ingested_utc, clock, stale, time_reasons = normalize_timestamps(
            raw_observed_at=payload.get("observed_at"),
            ingested_at=self.defaults["ingested_at"],
            clock_origin=payload.get("clock_origin", "source_record"),
            clock_quality=payload.get("clock_quality", "synchronized"),
            max_staleness_seconds=int(self.defaults["max_staleness_seconds"]),
        )

        redacted_raw, redacted_keys = redact_raw_payload(payload)
        keys = normalize_source_keys(
            tenant_id=self.defaults["tenant_id"],
            source_id=self.defaults["source_id"],
            source_record_id=payload["source_record_id"],
            package_name=payload.get("package_name"),
            package_version=payload.get("package_version"),
            raw_value=redacted_raw,
        )

        disposition = "stale" if stale else "ok"
        mapped = map_status(disposition)
        collect_status = "partial" if (stale or observed_utc is None) else mapped["adapter_status"]
        quality_state = "partial" if (stale or observed_utc is None) else mapped["quality_state"]

        envelope = {
            "tenant_id": self.defaults["tenant_id"],
            "device_id": self.defaults["device_id"],
            "observation_id": payload["observation_id"],
            "idempotency_key": keys["idempotency_key"],
            "source_id": self.defaults["source_id"],
            "source_record_id": payload["source_record_id"],
            "observed_at": observed_utc,
            "ingested_at": ingested_utc,
            "clock": clock,
            "collector_version": self.defaults["collector_version"],
            "schema_version": self.defaults["schema_version"],
            "consent": {
                "purpose": "passive_discovery",
                "consent_event_id": consent["consent_event_id"],
            },
            "payload_schema": dict(self.defaults["payload_schema"]),
            "raw_value": {
                "payload": redacted_raw,
                "redacted_keys": redacted_keys,
            },
            "normalized_value": {
                "target_collection": self.defaults["target_collection"],
                "installation_id": payload.get("installation_id"),
                "package_identity": keys["package_identity"],
                "match_id": keys["match_id"],
                "raw_digest": keys["raw_digest"],
                "logical_cpus": {"value": payload.get("logical_cpus"), "unit": "count", "unverified": True},
                "stale": stale,
            },
            "catalog_id": None,
            "match_confidence": None,
            "quality": {
                "state": quality_state,
                "reasons": time_reasons,
            },
        }
        return {
            "case_id": case["case_id"],
            "probe_status": "ok",
            "collect_status": collect_status,
            "disposition": disposition,
            "category": mapped["category"],
            "retryable": mapped["retryable"],
            "quality_state": quality_state,
            "quality_reasons": time_reasons,
            "observed_at_utc": observed_utc,
            "stale": stale,
            "record_count": 1,
            "source_reads": 1,
            "workload_launches": 0,
            "target_collection": self.defaults["target_collection"],
            "envelopes": [envelope],
            **workload_eval,
        }


def run_tutorial_fixture(fixture: dict[str, Any]) -> dict[str, Any]:
    """Execute every synthetic case in-process under ForbiddenLaunchSentinel."""
    probe = InProcessSyntheticProbe(defaults=fixture["defaults"])
    results: list[dict[str, Any]] = []
    with ForbiddenLaunchSentinel() as sentinel:
        for case in fixture["cases"]:
            res = probe.probe_and_collect(case)
            res["subprocess_calls"] = sentinel.blocked_calls
            results.append(res)
    return {
        "fixture_id": fixture["fixture_id"],
        "sentinel_blocked_calls": sentinel.blocked_calls,
        "total_source_reads": probe.source_reads,
        "total_workload_launches": probe.workload_launches,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        print("usage: tutorial_probe.py <fixture.json>", file=sys.stderr)
        return 2
    fixture = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    report = run_tutorial_fixture(fixture)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```
<!-- END tutorial-adapter-script -->

---

## 7. Running in a Disposable Workspace with a Forbidden-Launch Sentinel

Follow these steps from `<worktree>` to run the tutorial inside a disposable workspace (`/tmp` or `tmp_path` in pytest) with zero repository writes and zero subprocess calls:

```bash
cd <worktree>
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/contracts/test_e19_wp07_write_adapter_fixture_tutorial.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
```

The contract suite extracts the `tutorial-adapter-script` block directly from `docs/collectors/development.md`, writes it and a copy of [`adapter-fixture-tutorial.json`](../../tests/fixtures/collectors/e19-wp07/adapter-fixture-tutorial.json) into an isolated temporary workspace, runs the adapter twice in-process inside `ForbiddenLaunchSentinel`, and asserts byte-for-byte reproducible outputs across success, missing timestamp, timeout, permission denial, stale observation, opt-out (zero source reads), and workload refusal (zero launches despite `installation_id` and `source_available = true`).
