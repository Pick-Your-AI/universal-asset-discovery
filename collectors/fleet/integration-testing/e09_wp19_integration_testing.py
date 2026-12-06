"""End-to-end Fleet REST + recorded osquery no-egress integration harness (UAD-E09-WP19-T01).

Stdlib only (Python 3.12+). Executes zero network egress, zero socket calls,
zero subprocesses, zero host scans, zero privilege elevation, and zero device
actions. Composes:
- WP16 (``e09_wp16_fleet_device_identity_mapping``): identity isolation & E07 enrollment
- WP18 (``e09_wp18_fleet_synchronization``): staged sync, retries, crash/resume & revocation
- WP17 (``e09_wp17_source_provenance``): sanitized ``raw_ref`` & RFC 6901 backreference tracing
- WP15 (``e09_wp15_query_result_normalization``): malformed JSON, 64-bit & quarantine rules
- E02 (``observation_envelope``): ``envelope.schema.json`` (``2.0.0``) schema & semantic checks

Reports verified offline test tiers separately from untested OS, edition, and
managed-fleet runtime acceptance claims (``untested_claims_counted_as_pass == 0``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any


def _load_sibling(module_name: str, path: Path):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[2]

policy = _load_sibling(
    "e09_wp19_integration_testing_policy",
    _HERE / "e09_wp19_integration_testing_policy.py",
)
wp15 = _load_sibling(
    "e09_wp15_query_result_normalization",
    _ROOT / "collectors/fleet/query-result-normalization/e09_wp15_query_result_normalization.py",
)
wp16 = _load_sibling(
    "e09_wp16_fleet_device_identity_mapping",
    _ROOT / "collectors/fleet/fleet-device-identity-mapping/e09_wp16_fleet_device_identity_mapping.py",
)
wp17 = _load_sibling(
    "e09_wp17_source_provenance",
    _ROOT / "collectors/fleet/source-provenance/e09_wp17_source_provenance.py",
)
wp18 = _load_sibling(
    "e09_wp18_fleet_synchronization",
    _ROOT / "collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization.py",
)
envelope_contract = _load_sibling(
    "uad_e02_wp10_observation_envelope",
    _ROOT / "schemas/observations/observation-envelope/observation_envelope.py",
)

SCHEMA_VERSION = policy.SCHEMA_VERSION
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

REQUIRED_TAGS = frozenset(
    {
        "e2e-pipeline",
        "sync-safe",
        "provenance-lineage",
        "backreference-verified",
        "unsupported-permission",
        "identity-isolation",
        "tenant-isolation",
        "malformed-row",
        "redacted-row",
        "partition-retry",
        "revocation",
        "mutating-endpoint-blocked",
        "no-egress",
        "three-collection-separation",
        "unknown-timestamp",
        "crash-resume",
        "edition-gate",
        "os-gate",
        "version-gate",
        "phase1-gate",
    }
)

ALLOWED_TAGS = REQUIRED_TAGS | frozenset(
    {
        "software-catalog",
        "redirect-rejected",
        "duplicate-cursor",
        "explicit-removals-only",
        "compute-opt-in-separate",
        "empty-allowlist-quarantine",
    }
)

ALLOWED_CASE_KINDS = frozenset({"e2e-fleet-and-osquery", "mock-fleet-rest", "recorded-osquery"})

TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "synthetic",
        "description",
        "pins",
        "license",
        "capabilities",
        "test_tiers",
        "untested_runtime_claims",
        "cases",
    }
)

CASE_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "title",
        "kind",
        "coverage_area",
        "test_tier",
        "config",
        "credentials",
        "expected",
        "tags",
    }
)

CASE_OPTIONAL_FIELDS = frozenset(
    {
        "identity_stage",
        "sync_stage",
        "provenance_stage",
        "normalization_stage",
        "notes",
    }
)

STAGE_DISPOSITION_KEYS = frozenset(
    {"gate", "identity", "sync", "provenance", "normalization"}
)

EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "stage_dispositions",
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "envelope_count",
        "quarantine_count",
        "quarantine_reasons",
        "redacted_fields",
        "backreference_verified",
        "existing_inventory_preserved",
        "creates_hardware_catalog_writes",
        "software_catalog_isolated",
        "runtime_acceptance_claimed",
    }
)


class IntegrationTestingFixtureError(ValueError):
    """Raised when integration-testing.json or a test case violates its contract."""


class ProhibitedMutatingEndpointError(PermissionError):
    """Raised if any mutating Fleet REST method/path attempts to hit mock transport."""


class EnvelopeContractViolationError(ValueError):
    """Raised when an emitted user_data envelope violates envelope.schema.json 2.0.0."""


class NoEgressTransportProxy:
    """Read-only mock transport wrapper guaranteeing zero mutating Fleet REST requests."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.requests: list[str] = []
        self.mutating_endpoints_touched: int = 0
        self.mutating_attempts: list[str] = []

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        is_mutating, reason = policy.is_mutating_fleet_request(method, url)
        if is_mutating:
            self.mutating_endpoints_touched += 1
            self.mutating_attempts.append(f"{str(method).upper()} {url}: {reason}")
            raise ProhibitedMutatingEndpointError(
                f"no-egress transport blocked mutating/unapproved endpoint: {reason}"
            )
        self.requests.append(f"{str(method).upper()} {url}")
        return self._inner.request(method, url, headers, timeout)


@dataclass(frozen=True)
class IntegrationCaseResult:
    """Deterministic end-to-end outcome for one fixture case."""

    case_id: str
    kind: str
    coverage_area: str
    test_tier: str
    disposition: str
    stage_dispositions: dict[str, str]
    mutating_endpoints_touched: int
    egress_attempts: int
    device_actions: int
    envelope_count: int
    quarantine_count: int
    quarantine_reasons: tuple[str, ...]
    redacted_fields: tuple[str, ...]
    backreference_verified: bool
    existing_inventory_preserved: bool
    creates_hardware_catalog_writes: bool
    software_catalog_isolated: bool
    runtime_acceptance_claimed: bool
    envelopes: tuple[dict[str, Any], ...]
    quarantine_records: tuple[dict[str, Any], ...]
    software_catalog_writes: tuple[dict[str, Any], ...]
    hardware_catalog_writes: tuple[dict[str, Any], ...]
    requests_made: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class IntegrationSuiteReport:
    """Aggregated suite report separating offline test tiers from runtime claims."""

    schema_version: str
    fixture_path: str
    fixture_sha256: str
    pins: dict[str, str]
    license: dict[str, Any]
    case_count: int
    passed_count: int
    failed_count: int
    all_passed: bool
    mutating_endpoints_touched: int
    egress_attempts: int
    device_actions: int
    creates_hardware_catalog_writes: bool
    runtime_acceptance_claimed: bool
    untested_claims_counted_as_pass: int
    actual_test_tiers: tuple[dict[str, Any], ...]
    untested_runtime_claims: tuple[dict[str, Any], ...]
    case_outcomes: tuple[dict[str, Any], ...]


def _check_prewire_gate(case: Mapping[str, Any]) -> tuple[str, str]:
    """Evaluate shared Phase 1, consent, transport, version, and OS gates."""
    config = case["config"]
    if not config.get("phase1_gate_passed", False):
        return policy.wp18_policy.REJECTED_GATE_NOT_MET, "phase 1 passive inventory gate not passed"
    if not config.get("tenant_approved", False):
        return policy.wp18_policy.REJECTED_NOT_APPROVED, "tenant approval is required"
    if config.get("consent_purpose") != "passive_discovery":
        return (
            policy.wp18_policy.REJECTED_NOT_APPROVED,
            "passive_discovery consent required; compute_participation needs separate opt-in",
        )
    if config.get("compute_opt_in") is True:
        return (
            policy.wp18_policy.REJECTED_NOT_APPROVED,
            "compute_opt_in must remain false for passive discovery",
        )
    return "accepted", "ok"


def _precheck_mutating_operations(case: Mapping[str, Any]) -> tuple[bool, str]:
    """Verify no mutating Fleet REST operations exist in stage declarations."""
    identity_stage = case.get("identity_stage")
    if isinstance(identity_stage, Mapping):
        for srv in identity_stage.get("servers") or ():
            if not isinstance(srv, Mapping):
                continue
            for op in srv.get("operations") or ():
                if not isinstance(op, Mapping):
                    continue
                method = str(op.get("method", "GET"))
                path = str(op.get("path", ""))
                if method.upper() != "GET" or path.startswith("/api/v1/fleet/"):
                    is_mut, reason = policy.is_mutating_fleet_request(method, path)
                    if is_mut:
                        return True, reason

    sync_stage = case.get("sync_stage")
    if isinstance(sync_stage, Mapping):
        for run in sync_stage.get("runs") or ():
            if not isinstance(run, Mapping):
                continue
            for op in run.get("operations") or ():
                if not isinstance(op, Mapping):
                    continue
                method = str(op.get("method", "GET"))
                path = str(op.get("path", ""))
                if method.upper() != "GET" or path.startswith("/api/v1/fleet/"):
                    is_mut, reason = policy.is_mutating_fleet_request(method, path)
                    if is_mut:
                        return True, reason

    for stage_name in ("provenance_stage", "normalization_stage"):
        stage = case.get(stage_name)
        if isinstance(stage, Mapping) and stage.get("kind") == "mock-fleet-rest":
            req = stage.get("request") or {}
            method = str(req.get("method", "GET"))
            path = str(req.get("path", ""))
            is_mut, reason = policy.is_mutating_fleet_request(method, path)
            if is_mut:
                return True, reason

    return False, "ok"


def _validate_emitted_envelopes(envelopes: Sequence[Mapping[str, Any]]) -> None:
    """Validate every emitted user_data envelope against envelope.schema.json 2.0.0."""
    for idx, env in enumerate(envelopes):
        s_errs = envelope_contract.schema_errors(dict(env))
        if s_errs:
            raise EnvelopeContractViolationError(
                f"envelope[{idx}] schema error(s): {s_errs}"
            )
        sem_errs = envelope_contract.semantic_errors(dict(env))
        if sem_errs:
            raise EnvelopeContractViolationError(
                f"envelope[{idx}] semantic error(s): {sem_errs}"
            )
        if env.get("catalog_id") is not None or env.get("match_confidence") is not None:
            raise EnvelopeContractViolationError(
                f"envelope[{idx}] leaked catalog match fields into user_data"
            )


def _run_identity_stage(
    case: Mapping[str, Any],
    stage: Mapping[str, Any],
) -> tuple[str, list[str], list[str], str]:
    """Execute WP16 identity isolation & E07 enrollment mapping."""
    cfg = case["config"]
    id_case = {
        "id": str(case["id"]),
        "mapping_config": {
            "tenant_id": cfg["tenant_id"],
            "passive_inventory_gate_passed": bool(cfg.get("phase1_gate_passed", True)),
            "tenant_approved": bool(cfg.get("tenant_approved", True)),
            "allow_hostname_alone": bool(stage.get("allow_hostname_alone", False)),
            "allow_serial_alone": bool(stage.get("allow_serial_alone", False)),
            "now": str(stage.get("now", cfg.get("ingested_at", "2026-01-01T00:10:00Z"))),
        },
        "servers": copy.deepcopy(stage["servers"]),
        "existing_bindings": copy.deepcopy(stage.get("existing_bindings", [])),
        "enrollments": copy.deepcopy(stage.get("enrollments", [])),
        "used_markers": copy.deepcopy(stage.get("used_markers", [])),
        "issued_uuids": copy.deepcopy(stage.get("issued_uuids", [])),
    }
    res = wp16.collect(id_case)
    return (
        res.disposition,
        list(res.dropped_fields),
        list(res.requests_made),
        res.detail,
    )


def _run_sync_stage(
    case: Mapping[str, Any],
    stage: Mapping[str, Any],
) -> tuple[
    str,
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[str],
    list[str],
    bool,
    int,
    str,
]:
    """Execute WP18 tenant-scoped sync runs through NoEgressTransportProxy."""
    store = wp18.FleetSyncStore()
    payload_store = wp18.SanitizedPayloadStore()
    cfg = case["config"]
    creds = case["credentials"]
    tenant_id = str(cfg["tenant_id"])
    fleet_instance_id = str(cfg.get("fleet_instance_id", "fleet-example-1"))
    sync_scope = str(cfg.get("sync_scope", "hosts-e2e"))

    initial = stage.get("initial_state")
    if isinstance(initial, Mapping):
        store.seed_state(
            tenant_id=tenant_id,
            fleet_instance_id=fleet_instance_id,
            sync_scope=sync_scope,
            active_generation=int(initial.get("active_generation", 0)),
            active_records=list(initial.get("active_records", [])),
            committed_checkpoint=initial.get("committed_checkpoint"),
        )

    last_res: wp18.SyncRunResult | None = None
    envelopes: list[dict[str, Any]] = []
    sw_writes: list[dict[str, Any]] = []
    hw_writes: list[dict[str, Any]] = []
    redacted: set[str] = set()
    requests: list[str] = []
    preserved_all = True
    mutating_touched = 0

    for run_spec in stage["runs"]:
        transport_proxy: NoEgressTransportProxy | None = None
        if str(run_spec["mode"]) != "recorded-osquery":
            inner = wp18.MockRestTransport(run_spec.get("responses", {}))
            transport_proxy = NoEgressTransportProxy(inner)
        res = wp18.execute_sync_run(
            store=store,
            payload_store=payload_store,
            config=cfg,
            credentials=creds,
            run_spec=run_spec,
            transport=transport_proxy,
        )
        if transport_proxy is not None:
            mutating_touched += transport_proxy.mutating_endpoints_touched
        last_res = res
        envelopes.extend(dict(e) for e in res.envelopes)
        sw_writes.extend(dict(w) for w in res.software_catalog_writes)
        hw_writes.extend(dict(w) for w in res.hardware_catalog_writes)
        redacted.update(res.redacted_fields)
        requests.extend(res.requests_made)
        preserved_all = preserved_all and res.existing_inventory_preserved

    assert last_res is not None
    return (
        last_res.disposition,
        envelopes,
        sw_writes,
        hw_writes,
        sorted(redacted),
        requests,
        preserved_all,
        mutating_touched,
        last_res.detail,
    )


def _run_provenance_stage(
    case: Mapping[str, Any],
    stage: Mapping[str, Any],
) -> tuple[
    str,
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[str],
    list[str],
    bool,
    int,
    str,
]:
    """Execute WP17 source provenance collection and trace_field backreference verification."""
    cfg = copy.deepcopy(dict(case["config"]))
    if "token" not in cfg and case["credentials"].get("token") is not None:
        cfg["token"] = case["credentials"]["token"]

    prov_case = {
        "id": str(case["id"]),
        "kind": str(stage["kind"]),
        "config": cfg,
        "device_binding": copy.deepcopy(stage["device_binding"]),
        "request": copy.deepcopy(stage["request"]),
        "recorded": copy.deepcopy(stage["recorded"]),
        "expected": {},
        "tags": [],
    }
    payload_store = wp17.SanitizedPayloadStore()
    transport_proxy: NoEgressTransportProxy | None = None
    if prov_case["kind"] == "mock-fleet-rest":
        inner = wp17.MockRestTransport(prov_case["recorded"].get("responses", {}))
        transport_proxy = NoEgressTransportProxy(inner)

    res = wp17.collect_provenance(
        prov_case,
        transport=transport_proxy,
        payload_store=payload_store,
    )
    mutating_touched = transport_proxy.mutating_endpoints_touched if transport_proxy else 0

    backref_verified = False
    if res.envelopes and res.provenance_records:
        all_ok = True
        trace_fields = list(stage.get("trace_fields") or [])
        for env, prov in zip(res.envelopes, res.provenance_records):
            fields_to_check = trace_fields or sorted(prov["field_backreferences"].keys())[:1]
            if not fields_to_check:
                all_ok = False
                break
            for field_name in fields_to_check:
                if field_name not in prov["field_backreferences"]:
                    all_ok = False
                    break
                trace = wp17.trace_field(
                    res,
                    observation_id=env["observation_id"],
                    normalized_field=field_name,
                    payload_store=payload_store,
                    tenant_id=str(cfg["tenant_id"]),
                )
                if not trace.verified:
                    all_ok = False
                    break
        backref_verified = all_ok

    return (
        res.disposition,
        [dict(e) for e in res.envelopes],
        [dict(q) for q in res.quarantine_records],
        [dict(w) for w in res.software_catalog_writes],
        [dict(w) for w in res.hardware_catalog_writes],
        list(res.redacted_fields),
        list(res.requests_made),
        backref_verified,
        mutating_touched,
        res.detail,
    )


def _run_normalization_stage(
    case: Mapping[str, Any],
    stage: Mapping[str, Any],
) -> tuple[
    str,
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[str],
    list[str],
    int,
    str,
]:
    """Execute WP15 query result normalization (malformed JSON, 64-bit, OS/permission gates)."""
    cfg = copy.deepcopy(dict(case["config"]))
    if "token" not in cfg and case["credentials"].get("token") is not None:
        cfg["token"] = case["credentials"]["token"]

    norm_case = {
        "id": str(case["id"]),
        "kind": str(stage["kind"]),
        "config": cfg,
        "device_binding": copy.deepcopy(stage["device_binding"]),
        "request": copy.deepcopy(stage["request"]),
        "recorded": copy.deepcopy(stage["recorded"]),
        "expected": {},
        "tags": [],
    }
    transport_proxy: NoEgressTransportProxy | None = None
    if norm_case["kind"] == "mock-fleet-rest":
        inner = wp15.MockRestTransport(norm_case["recorded"].get("responses", {}))
        transport_proxy = NoEgressTransportProxy(inner)

    res = wp15.normalize(norm_case, transport=transport_proxy)
    mutating_touched = transport_proxy.mutating_endpoints_touched if transport_proxy else 0

    return (
        res.disposition,
        [dict(e) for e in res.envelopes],
        [dict(q) for q in res.quarantine_records],
        [dict(w) for w in res.software_catalog_writes],
        [dict(w) for w in res.hardware_catalog_writes],
        list(res.dropped_fields),
        list(res.requests_made),
        mutating_touched,
        res.detail,
    )


def run_integration_case(case: Mapping[str, Any]) -> IntegrationCaseResult:
    """Execute one synthetic end-to-end integration case with zero egress and zero device action."""
    case_id = str(case["id"])
    kind = str(case["kind"])
    coverage_area = str(case["coverage_area"])
    test_tier = str(case["test_tier"])

    stage_dispositions = {
        "gate": "skipped",
        "identity": "skipped",
        "sync": "skipped",
        "provenance": "skipped",
        "normalization": "skipped",
    }

    all_envelopes: list[dict[str, Any]] = []
    all_quarantines: list[dict[str, Any]] = []
    all_sw_writes: list[dict[str, Any]] = []
    all_hw_writes: list[dict[str, Any]] = []
    redacted_fields: set[str] = set()
    requests_made: list[str] = []
    mutating_touched = 0
    backref_verified = False
    existing_inventory_preserved = True

    # 1. Pre-wire mutating-endpoint prohibition check (never touches transport)
    has_mutating, mut_reason = _precheck_mutating_operations(case)
    if has_mutating:
        stage_dispositions["gate"] = policy.wp18_policy.PROHIBITED_WRITE
        return IntegrationCaseResult(
            case_id=case_id,
            kind=kind,
            coverage_area=coverage_area,
            test_tier=test_tier,
            disposition=policy.wp18_policy.PROHIBITED_WRITE,
            stage_dispositions=stage_dispositions,
            mutating_endpoints_touched=0,
            egress_attempts=0,
            device_actions=0,
            envelope_count=0,
            quarantine_count=0,
            quarantine_reasons=(),
            redacted_fields=(),
            backreference_verified=False,
            existing_inventory_preserved=True,
            creates_hardware_catalog_writes=False,
            software_catalog_isolated=True,
            runtime_acceptance_claimed=False,
            envelopes=(),
            quarantine_records=(),
            software_catalog_writes=(),
            hardware_catalog_writes=(),
            requests_made=(),
            detail=f"pre-wire blocked mutating endpoint: {mut_reason}",
        )

    # 2. Shared pre-wire gate (Phase 1 passive inventory gate & consent boundary)
    gate_disp, gate_detail = _check_prewire_gate(case)
    stage_dispositions["gate"] = gate_disp
    if gate_disp != "accepted":
        return IntegrationCaseResult(
            case_id=case_id,
            kind=kind,
            coverage_area=coverage_area,
            test_tier=test_tier,
            disposition=gate_disp,
            stage_dispositions=stage_dispositions,
            mutating_endpoints_touched=0,
            egress_attempts=0,
            device_actions=0,
            envelope_count=0,
            quarantine_count=0,
            quarantine_reasons=(),
            redacted_fields=(),
            backreference_verified=False,
            existing_inventory_preserved=True,
            creates_hardware_catalog_writes=False,
            software_catalog_isolated=True,
            runtime_acceptance_claimed=False,
            envelopes=(),
            quarantine_records=(),
            software_catalog_writes=(),
            hardware_catalog_writes=(),
            requests_made=(),
            detail=gate_detail,
        )

    final_disp = "accepted"
    final_detail = "ok"

    # 3. Identity mapping & tenant isolation (WP16)
    id_stage = case.get("identity_stage")
    if isinstance(id_stage, Mapping):
        id_disp, id_dropped, id_reqs, id_detail = _run_identity_stage(case, id_stage)
        stage_dispositions["identity"] = id_disp
        redacted_fields.update(id_dropped)
        requests_made.extend(id_reqs)
        final_disp = id_disp
        final_detail = id_detail
        if id_disp not in {"accepted", "accepted_partial"}:
            return IntegrationCaseResult(
                case_id=case_id,
                kind=kind,
                coverage_area=coverage_area,
                test_tier=test_tier,
                disposition=final_disp,
                stage_dispositions=stage_dispositions,
                mutating_endpoints_touched=mutating_touched,
                egress_attempts=0,
                device_actions=0,
                envelope_count=0,
                quarantine_count=0,
                quarantine_reasons=(),
                redacted_fields=tuple(sorted(redacted_fields)),
                backreference_verified=False,
                existing_inventory_preserved=True,
                creates_hardware_catalog_writes=False,
                software_catalog_isolated=True,
                runtime_acceptance_claimed=False,
                envelopes=(),
                quarantine_records=(),
                software_catalog_writes=(),
                hardware_catalog_writes=(),
                requests_made=tuple(requests_made),
                detail=final_detail,
            )

    # 4. Bounded synchronization, partition/retry, crash/resume & revocation (WP18)
    sync_stage = case.get("sync_stage")
    if isinstance(sync_stage, Mapping):
        (
            sync_disp,
            sync_envs,
            sync_sw,
            sync_hw,
            sync_redacted,
            sync_reqs,
            sync_preserved,
            sync_mut,
            sync_detail,
        ) = _run_sync_stage(case, sync_stage)
        stage_dispositions["sync"] = sync_disp
        all_envelopes.extend(sync_envs)
        all_sw_writes.extend(sync_sw)
        all_hw_writes.extend(sync_hw)
        redacted_fields.update(sync_redacted)
        requests_made.extend(sync_reqs)
        existing_inventory_preserved = existing_inventory_preserved and sync_preserved
        mutating_touched += sync_mut
        final_disp = sync_disp
        final_detail = sync_detail
        if sync_disp not in {"accepted", "accepted_partial", "accepted_empty"}:
            _validate_emitted_envelopes(all_envelopes)
            return IntegrationCaseResult(
                case_id=case_id,
                kind=kind,
                coverage_area=coverage_area,
                test_tier=test_tier,
                disposition=final_disp,
                stage_dispositions=stage_dispositions,
                mutating_endpoints_touched=mutating_touched,
                egress_attempts=0,
                device_actions=0,
                envelope_count=len(all_envelopes),
                quarantine_count=0,
                quarantine_reasons=(),
                redacted_fields=tuple(sorted(redacted_fields)),
                backreference_verified=False,
                existing_inventory_preserved=existing_inventory_preserved,
                creates_hardware_catalog_writes=bool(all_hw_writes),
                software_catalog_isolated=(not policy.check_software_catalog_isolation(all_sw_writes)),
                runtime_acceptance_claimed=False,
                envelopes=tuple(all_envelopes),
                quarantine_records=(),
                software_catalog_writes=tuple(all_sw_writes),
                hardware_catalog_writes=tuple(all_hw_writes),
                requests_made=tuple(requests_made),
                detail=final_detail,
            )

    # 5. Source provenance & field backreferences (WP17)
    prov_stage = case.get("provenance_stage")
    if isinstance(prov_stage, Mapping):
        (
            prov_disp,
            prov_envs,
            prov_quars,
            prov_sw,
            prov_hw,
            prov_redacted,
            prov_reqs,
            prov_backref_ok,
            prov_mut,
            prov_detail,
        ) = _run_provenance_stage(case, prov_stage)
        stage_dispositions["provenance"] = prov_disp
        all_envelopes.extend(prov_envs)
        all_quarantines.extend(prov_quars)
        all_sw_writes.extend(prov_sw)
        all_hw_writes.extend(prov_hw)
        redacted_fields.update(prov_redacted)
        requests_made.extend(prov_reqs)
        backref_verified = backref_verified or prov_backref_ok
        mutating_touched += prov_mut
        final_disp = prov_disp
        final_detail = prov_detail

    # 6. Query result normalization & malformed row quarantine (WP15)
    norm_stage = case.get("normalization_stage")
    if isinstance(norm_stage, Mapping):
        (
            norm_disp,
            norm_envs,
            norm_quars,
            norm_sw,
            norm_hw,
            norm_dropped,
            norm_reqs,
            norm_mut,
            norm_detail,
        ) = _run_normalization_stage(case, norm_stage)
        stage_dispositions["normalization"] = norm_disp
        all_envelopes.extend(norm_envs)
        all_quarantines.extend(norm_quars)
        all_sw_writes.extend(norm_sw)
        all_hw_writes.extend(norm_hw)
        redacted_fields.update(norm_dropped)
        requests_made.extend(norm_reqs)
        mutating_touched += norm_mut
        final_disp = norm_disp
        final_detail = norm_detail

    # 7. Validate all emitted user_data envelopes against envelope.schema.json 2.0.0
    _validate_emitted_envelopes(all_envelopes)

    quarantine_reasons = sorted(
        {
            str(q.get("reason") or q.get("quarantine_reason"))
            for q in all_quarantines
            if q.get("reason") or q.get("quarantine_reason")
        }
    )
    sw_violations = policy.check_software_catalog_isolation(all_sw_writes)
    return IntegrationCaseResult(
        case_id=case_id,
        kind=kind,
        coverage_area=coverage_area,
        test_tier=test_tier,
        disposition=final_disp,
        stage_dispositions=stage_dispositions,
        mutating_endpoints_touched=mutating_touched,
        egress_attempts=0,
        device_actions=0,
        envelope_count=len(all_envelopes),
        quarantine_count=len(all_quarantines),
        quarantine_reasons=tuple(quarantine_reasons),
        redacted_fields=tuple(sorted(redacted_fields)),
        backreference_verified=backref_verified,
        existing_inventory_preserved=existing_inventory_preserved,
        creates_hardware_catalog_writes=bool(all_hw_writes),
        software_catalog_isolated=(len(sw_violations) == 0),
        runtime_acceptance_claimed=False,
        envelopes=tuple(all_envelopes),
        quarantine_records=tuple(all_quarantines),
        software_catalog_writes=tuple(all_sw_writes),
        hardware_catalog_writes=tuple(all_hw_writes),
        requests_made=tuple(requests_made),
        detail=final_detail,
    )


def validate_fixture(document: Any) -> dict[str, Any]:
    """Fail-closed validation of ``tests/fixtures/uad/fleet-osquery/integration-testing.json``."""
    if not isinstance(document, Mapping):
        raise IntegrationTestingFixtureError("fixture root must be a JSON object")
    missing_top = TOP_LEVEL_FIELDS - set(document.keys())
    unknown_top = set(document.keys()) - TOP_LEVEL_FIELDS
    if missing_top or unknown_top:
        raise IntegrationTestingFixtureError(
            f"invalid top-level keys: missing={sorted(missing_top)} unknown={sorted(unknown_top)}"
        )
    if document["schema_version"] != SCHEMA_VERSION:
        raise IntegrationTestingFixtureError(
            f"unsupported schema_version {document['schema_version']!r}"
        )
    if document["synthetic"] is not True:
        raise IntegrationTestingFixtureError("fixture must declare synthetic: true")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise IntegrationTestingFixtureError("description must be a non-empty string")
    if document["pins"] != {"fleet": policy.FLEET_PIN, "osquery": policy.OSQUERY_PIN}:
        raise IntegrationTestingFixtureError("pins mismatch")
    lic = document["license"]
    if (
        not isinstance(lic, Mapping)
        or lic.get("selected_route") is not None
        or lic.get("vendored_upstream_source") is not False
    ):
        raise IntegrationTestingFixtureError("vendored upstream source is prohibited")
    if document["capabilities"] != policy.capabilities():
        raise IntegrationTestingFixtureError("capabilities block drifted from policy.capabilities()")
    if document["test_tiers"] != list(policy.TEST_TIER_DEFINITIONS):
        raise IntegrationTestingFixtureError("test_tiers drifted from policy.TEST_TIER_DEFINITIONS")
    if document["untested_runtime_claims"] != list(policy.UNTESTED_RUNTIME_CLAIMS):
        raise IntegrationTestingFixtureError(
            "untested_runtime_claims drifted from policy.UNTESTED_RUNTIME_CLAIMS"
        )

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise IntegrationTestingFixtureError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for case in cases:
        if not isinstance(case, Mapping):
            raise IntegrationTestingFixtureError("case entry must be an object")
        missing = CASE_REQUIRED_FIELDS - set(case.keys())
        unknown = set(case.keys()) - (CASE_REQUIRED_FIELDS | CASE_OPTIONAL_FIELDS)
        if missing or unknown:
            raise IntegrationTestingFixtureError(
                f"invalid case keys in {case.get('id')!r}: missing={sorted(missing)} unknown={sorted(unknown)}"
            )
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            raise IntegrationTestingFixtureError(f"invalid case id {cid!r}")
        if cid in seen_ids:
            raise IntegrationTestingFixtureError(f"duplicate case id {cid!r}")
        seen_ids.add(cid)

        if case["kind"] not in ALLOWED_CASE_KINDS:
            raise IntegrationTestingFixtureError(f"unsupported case kind {case['kind']!r} in {cid}")
        if case["test_tier"] not in policy.ALLOWED_TEST_TIERS:
            raise IntegrationTestingFixtureError(
                f"unsupported test_tier {case['test_tier']!r} in {cid}"
            )
        if not any(
            k in case for k in ("identity_stage", "sync_stage", "provenance_stage", "normalization_stage")
        ):
            raise IntegrationTestingFixtureError(f"case {cid} configures no pipeline stages")

        exp = case["expected"]
        if not isinstance(exp, Mapping) or set(exp.keys()) != EXPECTED_FIELDS:
            raise IntegrationTestingFixtureError(f"invalid expected keys in {cid}")
        if exp["disposition"] not in policy.ALLOWED_DISPOSITIONS:
            raise IntegrationTestingFixtureError(f"unknown disposition {exp['disposition']!r} in {cid}")
        stage_disp = exp["stage_dispositions"]
        if not isinstance(stage_disp, Mapping) or set(stage_disp.keys()) != STAGE_DISPOSITION_KEYS:
            raise IntegrationTestingFixtureError(f"invalid stage_dispositions keys in {cid}")
        if exp["mutating_endpoints_touched"] != 0:
            raise IntegrationTestingFixtureError(f"{cid}: mutating_endpoints_touched must be 0")
        if exp["egress_attempts"] != 0 or exp["device_actions"] != 0:
            raise IntegrationTestingFixtureError(f"{cid}: egress_attempts and device_actions must be 0")
        if exp["creates_hardware_catalog_writes"] is not False:
            raise IntegrationTestingFixtureError(f"{cid}: creates_hardware_catalog_writes must be false")
        if exp["runtime_acceptance_claimed"] is not False:
            raise IntegrationTestingFixtureError(f"{cid}: runtime_acceptance_claimed must be false")

        tags = case["tags"]
        if not isinstance(tags, list) or not tags:
            raise IntegrationTestingFixtureError(f"case {cid} must specify non-empty tags")
        for tag in tags:
            if tag not in ALLOWED_TAGS:
                raise IntegrationTestingFixtureError(f"unknown tag {tag!r} in {cid}")
            seen_tags.add(tag)

    missing_tags = REQUIRED_TAGS - seen_tags
    if missing_tags:
        raise IntegrationTestingFixtureError(
            f"fixture missing required coverage tags: {sorted(missing_tags)}"
        )

    return copy.deepcopy(dict(document))


def load_fixture(path: Path | str) -> dict[str, Any]:
    """Load, parse, and validate ``integration-testing.json``."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return validate_fixture(raw)


def _compare_expected(result: IntegrationCaseResult, expected: Mapping[str, Any]) -> list[str]:
    mismatches: list[str] = []
    checks = [
        ("disposition", result.disposition, expected["disposition"]),
        ("stage_dispositions", result.stage_dispositions, expected["stage_dispositions"]),
        ("mutating_endpoints_touched", result.mutating_endpoints_touched, expected["mutating_endpoints_touched"]),
        ("egress_attempts", result.egress_attempts, expected["egress_attempts"]),
        ("device_actions", result.device_actions, expected["device_actions"]),
        ("envelope_count", result.envelope_count, expected["envelope_count"]),
        ("quarantine_count", result.quarantine_count, expected["quarantine_count"]),
        ("quarantine_reasons", list(result.quarantine_reasons), sorted(expected["quarantine_reasons"])),
        ("redacted_fields", list(result.redacted_fields), sorted(expected["redacted_fields"])),
        ("backreference_verified", result.backreference_verified, expected["backreference_verified"]),
        ("existing_inventory_preserved", result.existing_inventory_preserved, expected["existing_inventory_preserved"]),
        ("creates_hardware_catalog_writes", result.creates_hardware_catalog_writes, expected["creates_hardware_catalog_writes"]),
        ("software_catalog_isolated", result.software_catalog_isolated, expected["software_catalog_isolated"]),
        ("runtime_acceptance_claimed", result.runtime_acceptance_claimed, expected["runtime_acceptance_claimed"]),
    ]
    for name, actual, exp_val in checks:
        if actual != exp_val:
            mismatches.append(f"{name}: expected {exp_val!r}, got {actual!r}")
    return mismatches


def run_integration_suite(fixture_path: Path | str) -> IntegrationSuiteReport:
    """Validate and execute every case in ``integration-testing.json`` offline."""
    path = Path(fixture_path)
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    doc = validate_fixture(json.loads(raw_bytes.decode("utf-8")))

    outcomes: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    total_mutating = 0
    total_egress = 0
    total_device_actions = 0
    any_hw_writes = False
    tier_stats: dict[str, dict[str, int]] = {
        t["id"]: {"cases": 0, "passed": 0, "failed": 0}
        for t in policy.TEST_TIER_DEFINITIONS
    }

    for case in doc["cases"]:
        res = run_integration_case(case)
        mismatches = _compare_expected(res, case["expected"])
        ok = len(mismatches) == 0
        if ok:
            passed += 1
        else:
            failed += 1
        tier_stats[res.test_tier]["cases"] += 1
        tier_stats[res.test_tier]["passed" if ok else "failed"] += 1

        total_mutating += res.mutating_endpoints_touched
        total_egress += res.egress_attempts
        total_device_actions += res.device_actions
        any_hw_writes = any_hw_writes or res.creates_hardware_catalog_writes

        outcomes.append(
            {
                "case_id": res.case_id,
                "kind": res.kind,
                "coverage_area": res.coverage_area,
                "test_tier": res.test_tier,
                "disposition": res.disposition,
                "stage_dispositions": res.stage_dispositions,
                "mutating_endpoints_touched": res.mutating_endpoints_touched,
                "egress_attempts": res.egress_attempts,
                "device_actions": res.device_actions,
                "envelope_count": res.envelope_count,
                "quarantine_count": res.quarantine_count,
                "quarantine_reasons": list(res.quarantine_reasons),
                "redacted_fields": list(res.redacted_fields),
                "backreference_verified": res.backreference_verified,
                "existing_inventory_preserved": res.existing_inventory_preserved,
                "creates_hardware_catalog_writes": res.creates_hardware_catalog_writes,
                "software_catalog_isolated": res.software_catalog_isolated,
                "runtime_acceptance_claimed": res.runtime_acceptance_claimed,
                "passed": ok,
                "mismatches": mismatches,
            }
        )

    tier_reports = tuple(
        {
            **tier,
            "case_count": tier_stats[tier["id"]]["cases"],
            "passed_count": tier_stats[tier["id"]]["passed"],
            "failed_count": tier_stats[tier["id"]]["failed"],
        }
        for tier in policy.TEST_TIER_DEFINITIONS
    )

    return IntegrationSuiteReport(
        schema_version=SCHEMA_VERSION,
        fixture_path=str(path),
        fixture_sha256=digest,
        pins=dict(doc["pins"]),
        license=dict(doc["license"]),
        case_count=len(outcomes),
        passed_count=passed,
        failed_count=failed,
        all_passed=(failed == 0),
        mutating_endpoints_touched=total_mutating,
        egress_attempts=total_egress,
        device_actions=total_device_actions,
        creates_hardware_catalog_writes=any_hw_writes,
        runtime_acceptance_claimed=False,
        untested_claims_counted_as_pass=0,
        actual_test_tiers=tier_reports,
        untested_runtime_claims=copy.deepcopy(policy.UNTESTED_RUNTIME_CLAIMS),
        case_outcomes=tuple(outcomes),
    )


def render_case_table(document: Mapping[str, Any]) -> str:
    """Render deterministic Markdown table of integration replay cases."""
    validated = validate_fixture(document)
    lines = [
        "| case | kind | coverage area | test tier | expected disposition | envelopes | quarantined | mutating touched |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case in validated["cases"]:
        exp = case["expected"]
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{case['id']}`",
                    case["kind"],
                    f"`{case['coverage_area']}`",
                    f"`{case['test_tier']}`",
                    f"`{exp['disposition']}`",
                    str(exp["envelope_count"]),
                    str(exp["quarantine_count"]),
                    str(exp["mutating_endpoints_touched"]),
                ]
            )
            + " |"
        )
    return "\n".join(lines)
