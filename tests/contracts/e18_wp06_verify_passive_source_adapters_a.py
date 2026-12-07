"""Offline passive source adapter fixture verifier and spy harness (UAD-E18-WP06-T01 / #1348).

Exercises recorded-format synthetic BOINC and Folding@home responses first, then
separates Fleet and osquery contract vectors behind explicit source gates.
Provides:
  - ``SyntheticClock`` for deterministic staleness and ``ingested_at`` evaluation
    without mutating or fabricating original ``observed_at`` timestamps.
  - ``PassiveOperationSpy`` with a per-fixture ``probe_log``, explicit
    ``supported_operations`` allowlist, and fail-closed workload-execution guard
    (ensuring BOINC/Folding@home never submit, resume, attach, or change
    resource limits during discovery; ST01 #1370).
  - Distinct classification across ``installed``, ``missing_client``,
    ``unreachable``, ``access_denied``, ``incompatible_data``, ``stale_reply``,
    ``unsupported``, and ``gate_blocked``.
  - Direct verification against the repository's BOINC, Folding@home, Fleet,
    osquery, and v2 observation envelope contracts.

100% offline, Python 3.12+ stdlib only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "sources" / "e18-wp06-passive-adapter-fixtures.json"
)

SUPPORTED_PLATFORMS_BY_ADAPTER: dict[str, frozenset[str]] = {
    "boinc": frozenset(
        {
            "linux-x86_64",
            "linux-arm64",
            "macos-intel",
            "macos-apple-silicon",
            "windows-x86_64",
        }
    ),
    "foldingathome": frozenset(
        {
            "linux-x86_64",
            "macos-intel",
            "macos-apple-silicon",
            "windows-x86_64",
        }
    ),
    "fleet": frozenset(
        {
            "linux-x86_64",
            "linux-arm64",
            "macos-intel",
            "macos-apple-silicon",
            "windows-x86_64",
            "windows-arm64",
        }
    ),
    "osquery": frozenset(
        {
            "linux-x86_64",
            "linux-arm64",
            "macos-intel",
            "macos-apple-silicon",
            "windows-x86_64",
        }
    ),
}

WORKLOAD_AND_MUTATING_OPS: frozenset[str] = frozenset(
    {
        "submit",
        "resume",
        "attach",
        "change_resource_limits",
        "project_attach",
        "project_attach_poll",
        "project_op",
        "run_benchmarks",
        "set_run_mode",
        "set_gpu_mode",
        "set_network_mode",
        "set_host_info",
        "set_global_prefs_override",
        "read_cc_config",
        "result_op",
        "file_transfer_op",
        "acct_mgr_rpc",
        "quit",
        "get_messages",
        "launch",
        "install",
        "configure",
        "state",
        "fold",
        "pause",
        "finish",
        "config",
        "link",
        "dump",
        "reset",
        "viz",
        "log",
        "register",
        "start",
        "slot",
        "set_slot",
        "network_fallback",
        "workload",
        "legacy_v7_tcp_36330",
        "POST /api/v1/fleet/scripts/run",
        "POST /api/v1/fleet/queries/{id}/run",
        "GET /api/v1/fleet/queries/run",
        "POST /api/v1/fleet/hosts/{id}/lock",
        "POST /api/v1/fleet/hosts/{id}/unlock",
        "POST /api/v1/fleet/hosts/{id}/wipe",
        "GET /api/v1/fleet/enroll_secret",
        "SELECT *",
        "JOIN",
        "UNION",
        "PRAGMA",
        "ATTACH",
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "LOAD_EXTENSION",
        "INTO OUTFILE",
        "osqueryd_live_exec",
    }
)

FORBIDDEN_UNIT_KEYS_IN_CATALOG: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "host_cpid",
        "serial_number",
        "unit_serial",
        "hardware_serial",
        "board_serial",
        "primary_ip",
        "primary_mac",
        "passkey",
        "gui_rpc_auth",
    }
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {mod_name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_repo_adapters() -> dict[str, Any]:
    """Load the repository's passive adapter modules in dependency order."""
    obs_env = _load_module(
        "observation_envelope",
        ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py",
    )
    boinc_rpc = _load_module(
        "boinc_rpc_client",
        ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py",
    )
    boinc_err = _load_module(
        "boinc_errors",
        ROOT / "collectors" / "boinc" / "error-handling" / "boinc_errors.py",
    )
    boinc_norm = _load_module(
        "boinc_normalize",
        ROOT / "collectors" / "boinc" / "observation-normalization" / "boinc_normalize.py",
    )
    boinc_attr = _load_module(
        "boinc_attribution",
        ROOT / "collectors" / "boinc" / "source-attribution" / "boinc_attribution.py",
    )
    fah_client = _load_module(
        "fah_client",
        ROOT / "collectors" / "foldingathome" / "client.py",
    )
    fah_gate = _load_module(
        "fah_discovery_gate",
        ROOT / "collectors" / "foldingathome" / "discovery-only-operation" / "discovery_gate.py",
    )
    fah_norm = _load_module(
        "fah_normalize",
        ROOT / "collectors" / "foldingathome" / "observation-normalization" / "fah_normalize.py",
    )
    fah_attr = _load_module(
        "fah_attribution",
        ROOT / "collectors" / "foldingathome" / "source-attribution" / "fah_attribution.py",
    )
    fleet_client = _load_module(
        "e09_wp03_fleet_api_integration",
        ROOT / "collectors" / "fleet" / "fleet-api-integration" / "e09_wp03_fleet_api_integration.py",
    )
    osquery_pol = _load_module(
        "osquery_policy",
        ROOT / "collectors" / "osquery" / "osquery-integration" / "osquery_policy.py",
    )
    osquery_adp = _load_module(
        "osquery_adapter",
        ROOT / "collectors" / "osquery" / "osquery-integration" / "osquery_adapter.py",
    )
    return {
        "observation_envelope": obs_env,
        "boinc_rpc": boinc_rpc,
        "boinc_err": boinc_err,
        "boinc_norm": boinc_norm,
        "boinc_attr": boinc_attr,
        "fah_client": fah_client,
        "fah_gate": fah_gate,
        "fah_norm": fah_norm,
        "fah_attr": fah_attr,
        "fleet_client": fleet_client,
        "osquery_pol": osquery_pol,
        "osquery_adp": osquery_adp,
    }


ADAPTERS = _load_repo_adapters()


class AdapterClassification(str, Enum):
    """Distinct passive adapter fixture classifications."""

    INSTALLED = "installed"
    MISSING_CLIENT = "missing_client"
    UNREACHABLE = "unreachable"
    ACCESS_DENIED = "access_denied"
    INCOMPATIBLE_DATA = "incompatible_data"
    STALE_REPLY = "stale_reply"
    UNSUPPORTED = "unsupported"
    GATE_BLOCKED = "gate_blocked"


class PassiveOperationViolation(PermissionError):
    """Raised fail-closed when a forbidden or unsupported operation is attempted."""


@dataclass
class SyntheticClock:
    """Deterministic injectable clock for offline reply-staleness checks."""

    now_utc: str

    def now_dt(self) -> datetime:
        parsed = datetime.fromisoformat(self.now_utc)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed

    def advance(self, seconds: int) -> str:
        ts = self.now_dt().timestamp() + seconds
        updated = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.now_utc = updated
        return updated

    def age_seconds(self, observed_at: str | None) -> float | None:
        if observed_at is None:
            return None
        parsed = datetime.fromisoformat(observed_at)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return (self.now_dt() - parsed).total_seconds()

    def is_stale(self, observed_at: str | None, max_age_seconds: int) -> bool:
        age = self.age_seconds(observed_at)
        return age is not None and age > max_age_seconds


@dataclass(frozen=True)
class ProbeCallEntry:
    """Single entry recorded by the capability and passive-operation spy."""

    adapter_id: str
    install_id: str
    operation: str
    target: str
    clock_utc: str
    allowed: bool
    outcome: str


@dataclass
class PassiveOperationSpy:
    """Spy enforcing supported operations and zero workload/control calls."""

    adapter_id: str
    supported_operations: tuple[str, ...]
    forbidden_operations: frozenset[str]
    clock: SyntheticClock
    probe_log: list[ProbeCallEntry] = field(default_factory=list)
    workload_calls: list[ProbeCallEntry] = field(default_factory=list)
    mutating_calls_blocked: list[ProbeCallEntry] = field(default_factory=list)

    def check_and_record(self, install_id: str, operation: str, target: str) -> None:
        """Gate an operation before any transport or parser action executes."""
        if operation in self.forbidden_operations or operation in WORKLOAD_AND_MUTATING_OPS:
            entry = ProbeCallEntry(
                adapter_id=self.adapter_id,
                install_id=install_id,
                operation=operation,
                target=target,
                clock_utc=self.clock.now_utc,
                allowed=False,
                outcome="blocked_forbidden_operation",
            )
            self.probe_log.append(entry)
            self.mutating_calls_blocked.append(entry)
            raise PassiveOperationViolation(
                f"{self.adapter_id} refused forbidden operation {operation!r}"
            )
        if operation not in self.supported_operations:
            entry = ProbeCallEntry(
                adapter_id=self.adapter_id,
                install_id=install_id,
                operation=operation,
                target=target,
                clock_utc=self.clock.now_utc,
                allowed=False,
                outcome="blocked_unsupported_operation",
            )
            self.probe_log.append(entry)
            raise PassiveOperationViolation(
                f"{self.adapter_id} refused unsupported operation {operation!r}"
            )

    def record(self, install_id: str, operation: str, target: str, outcome: str) -> None:
        self.probe_log.append(
            ProbeCallEntry(
                adapter_id=self.adapter_id,
                install_id=install_id,
                operation=operation,
                target=target,
                clock_utc=self.clock.now_utc,
                allowed=True,
                outcome=outcome,
            )
        )


@dataclass(frozen=True)
class InstallOutcome:
    """Verified outcome for one synthetic install or recorded target."""

    install_id: str
    adapter_id: str
    classification: AdapterClassification
    source_id: str
    source_record_id: str
    original_observed_at: str | None
    ingested_at: str
    collection_scope: str | None
    detail: str
    envelope: dict[str, Any] | None = None
    attribution: dict[str, Any] | None = None
    error_envelope: dict[str, Any] | None = None


@dataclass(frozen=True)
class CaseVerificationResult:
    """Aggregated verification result for one fixture vector."""

    case_id: str
    adapter_id: str
    classification: AdapterClassification
    install_outcomes: tuple[InstallOutcome, ...]
    probe_log: tuple[ProbeCallEntry, ...]
    workload_calls: int
    supported_operations: tuple[str, ...]
    clock_utc: str
    collection_scope: str | None


class _SpyBoincTransport:
    """Offline loopback transport driven exclusively by recorded BOINC replies."""

    def __init__(self, install: Mapping[str, Any], spy: PassiveOperationSpy) -> None:
        self._install = install
        self._spy = spy
        self.connected_to: tuple[str, int] | None = None
        self.sent_frames: list[bytes] = []
        self._last_op = ""

    def connect(self, host: str, port: int) -> None:
        fault = self._install.get("transport_fault")
        if fault == "connect_refused" or not self._install.get("reachable", True):
            raise ConnectionRefusedError(f"synthetic refusal for {host}:{port}")
        self.connected_to = (host, port)

    def send(self, frame: bytes) -> None:
        text = frame.decode("utf-8", errors="replace")
        for op in self._spy.supported_operations:
            if f"<{op}/>" in text:
                self._last_op = op
                break
        self.sent_frames.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        if self._install.get("transport_fault") == "timeout":
            raise TimeoutError("synthetic timeout")
        if self._last_op == "get_state":
            reply = self._install.get("recorded_state_reply", "")
        else:
            reply = self._install.get("recorded_host_reply", "")
        return reply.encode("utf-8")


def _build_clock_meta(observed_at: str | None) -> dict[str, Any]:
    if observed_at is None:
        return {"origin": "none", "quality": "missing", "skew_ms": None}
    return {"origin": "collector", "quality": "synchronized", "skew_ms": 0}


def _build_spy(
    fixture: Mapping[str, Any],
    case: Mapping[str, Any],
    clock: SyntheticClock,
) -> PassiveOperationSpy:
    adapter_id = str(case["adapter_id"])
    contracts = fixture.get("capability_contracts", {})
    contract = contracts.get(adapter_id, {})
    forbidden = frozenset(contract.get("forbidden_operations", ()))
    supported = tuple(case.get("supported_operations", ()))
    return PassiveOperationSpy(
        adapter_id=adapter_id,
        supported_operations=supported,
        forbidden_operations=forbidden,
        clock=clock,
    )


def _check_source_gate(
    fixture: Mapping[str, Any],
    case: Mapping[str, Any],
    gate_overrides: Mapping[str, bool] | None,
) -> bool:
    adapter_id = str(case["adapter_id"])
    gates = fixture.get("source_gates", {})
    gate_cfg = gates.get(adapter_id, {})
    if not case.get("requires_source_gate", False):
        return True
    if gate_overrides and adapter_id in gate_overrides:
        return bool(gate_overrides[adapter_id])
    return bool(gate_cfg.get("default_gate_cleared", False))


def _verify_boinc_install(
    install: Mapping[str, Any],
    case: Mapping[str, Any],
    clock: SyntheticClock,
    spy: PassiveOperationSpy,
) -> InstallOutcome:
    boinc_rpc = ADAPTERS["boinc_rpc"]
    boinc_err = ADAPTERS["boinc_err"]
    boinc_norm = ADAPTERS["boinc_norm"]
    boinc_attr = ADAPTERS["boinc_attr"]
    obs_env = ADAPTERS["observation_envelope"]

    install_id = str(install["install_id"])
    source_id = str(install["source_id"])
    source_record_id = str(install["source_record_id"])
    original_ts = install.get("original_observed_at")
    endpoint = install.get("endpoint", {})
    host = str(endpoint.get("host", boinc_rpc.DEFAULT_HOST))
    port = int(endpoint.get("port", boinc_rpc.DEFAULT_PORT))
    target = f"{host}:{port}"
    platform = str(case.get("platform", ""))

    if platform not in SUPPORTED_PLATFORMS_BY_ADAPTER["boinc"]:
        spy.record(install_id, "get_state", target, "unsupported_platform")
        return InstallOutcome(
            install_id=install_id,
            adapter_id="boinc",
            classification=AdapterClassification.UNSUPPORTED,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail=f"platform {platform!r} unsupported by BOINC passive adapter",
        )

    if not install.get("installed", False):
        spy.record(install_id, "get_state", target, "missing_client")
        return InstallOutcome(
            install_id=install_id,
            adapter_id="boinc",
            classification=AdapterClassification.MISSING_CLIENT,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail="boinc client not installed; zero launch attempts",
        )

    transport = _SpyBoincTransport(install, spy)
    client = boinc_rpc.BoincRpcClient(transport, host=host, port=port)

    try:
        spy.check_and_record(install_id, "get_state", target)
        state_reply = client.rpc("get_state")
        spy.record(install_id, "get_state", target, "ok")
        client.extract_client_version(state_reply)

        spy.check_and_record(install_id, "get_host_info", target)
        host_reply = client.rpc("get_host_info")
        spy.record(install_id, "get_host_info", target, "ok")
    except boinc_rpc.RpcClientError as exc:
        classification = _map_boinc_disposition(exc.disposition)
        spy.record(install_id, "get_host_info", target, exc.disposition)
        raw_sample = install.get("recorded_host_reply") or install.get("recorded_state_reply")
        err_env = boinc_err.build_error_envelope(
            source_id=source_id,
            source_record_id=source_record_id,
            collector_version=str(install.get("collector_version", "boinc-passive-1.1.0+synthetic")),
            observed_at=original_ts or clock.now_utc,
            error=exc,
            raw_payload=raw_sample,
        )
        assert not boinc_err.envelope_contains_raw_material(err_env)
        return InstallOutcome(
            install_id=install_id,
            adapter_id="boinc",
            classification=classification,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail=f"{exc.disposition}:{exc.audit_reason}",
            error_envelope={
                "disposition": err_env.disposition,
                "category": err_env.category,
                "quality_state": err_env.quality_state,
                "payload": err_env.payload,
                "source_id": err_env.source_id,
                "source_record_id": err_env.source_record_id,
                "observed_at": err_env.observed_at,
            },
        )

    context = {
        "tenant_id": install["tenant_id"],
        "device_id": install["device_id"],
        "observation_id": install["observation_id"],
        "source_id": source_id,
        "source_record_id": source_record_id,
        "observed_at": original_ts,
        "ingested_at": clock.now_utc,
        "clock": _build_clock_meta(original_ts),
        "collector_version": install["collector_version"],
        "consent_event_id": install["consent_event_id"],
    }
    try:
        envelope = boinc_norm.normalize_observation(host_reply.raw, context)
        attribution = boinc_attr.attribute_boinc(
            host_reply.raw,
            tenant_id=install["tenant_id"],
            source_id=source_id,
            source_record_id=source_record_id,
            read_method="gui_rpc_loopback",
        )
    except ValueError as exc:
        return InstallOutcome(
            install_id=install_id,
            adapter_id="boinc",
            classification=AdapterClassification.INCOMPATIBLE_DATA,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail=f"normalization_failed:{exc}",
        )

    problems = obs_env.validate(envelope)
    assert problems == [], f"invalid v2 envelope for {install_id}: {problems}"
    envelope = boinc_attr.merge_attribution(envelope, attribution)
    boinc_attr.assert_no_sensitive_fields(attribution["claims"])

    max_age = int(case.get("max_reply_age_seconds", 86400))
    classification = (
        AdapterClassification.STALE_REPLY
        if clock.is_stale(original_ts, max_age)
        else AdapterClassification.INSTALLED
    )
    return InstallOutcome(
        install_id=install_id,
        adapter_id="boinc",
        classification=classification,
        source_id=source_id,
        source_record_id=source_record_id,
        original_observed_at=original_ts,
        ingested_at=clock.now_utc,
        collection_scope="user_data",
        detail="boinc passive host_info verified",
        envelope=envelope,
        attribution=attribution,
    )


def _map_boinc_disposition(disposition: str) -> AdapterClassification:
    if disposition in {"daemon_offline", "timeout"}:
        return AdapterClassification.UNREACHABLE
    if disposition == "permission_denied":
        return AdapterClassification.ACCESS_DENIED
    if disposition in {"malformed_frame", "reply_too_large", "unsupported_version"}:
        return AdapterClassification.INCOMPATIBLE_DATA
    if disposition in {"unsupported_transport", "forbidden_runtime_action"}:
        return AdapterClassification.UNSUPPORTED
    return AdapterClassification.INCOMPATIBLE_DATA


def _verify_fah_install(
    install: Mapping[str, Any],
    case: Mapping[str, Any],
    clock: SyntheticClock,
    spy: PassiveOperationSpy,
) -> InstallOutcome:
    fah_client = ADAPTERS["fah_client"]
    fah_gate = ADAPTERS["fah_gate"]
    fah_norm = ADAPTERS["fah_norm"]
    fah_attr = ADAPTERS["fah_attr"]
    obs_env = ADAPTERS["observation_envelope"]

    install_id = str(install["install_id"])
    source_id = str(install["source_id"])
    source_record_id = str(install["source_record_id"])
    original_ts = install.get("original_observed_at")
    endpoint = str(install.get("endpoint", fah_client.BASTET_WEBSOCKET_ENDPOINT))
    platform = str(case.get("platform", ""))

    if platform not in SUPPORTED_PLATFORMS_BY_ADAPTER["foldingathome"]:
        spy.record(install_id, "receive_initial_snapshot", endpoint, "unsupported_platform")
        return InstallOutcome(
            install_id=install_id,
            adapter_id="foldingathome",
            classification=AdapterClassification.UNSUPPORTED,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail=f"platform {platform!r} unsupported by Folding@home passive adapter",
        )

    if install.get("transport_mode") == "legacy_v7_tcp_36330" or f":{fah_client.LEGACY_V7_TCP_PORT}" in endpoint:
        spy.record(install_id, "receive_initial_snapshot", endpoint, "legacy_v7_refused")
        return InstallOutcome(
            install_id=install_id,
            adapter_id="foldingathome",
            classification=AdapterClassification.UNSUPPORTED,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail="legacy_v7_tcp_36330 unselected and unsupported",
        )

    spy.check_and_record(install_id, "receive_initial_snapshot", endpoint)
    assert fah_gate.gate_operation("receive_initial_snapshot") is fah_gate.OperationPolicy.ALLOW_READ
    fah_gate.assert_discovery_only("receive_initial_snapshot")

    decision = fah_client.assess_client(
        {
            "installed": install.get("installed", False),
            "running": install.get("running", False),
            "version": install.get("version"),
            "reachable": install.get("reachable", False),
            "origin_rejected": install.get("origin_rejected", False),
        }
    )
    assert decision.side_effects == ()

    state_map = {
        fah_client.DiscoveryState.MISSING: AdapterClassification.MISSING_CLIENT,
        fah_client.DiscoveryState.STOPPED: AdapterClassification.UNREACHABLE,
        fah_client.DiscoveryState.UNAVAILABLE: AdapterClassification.UNREACHABLE,
        fah_client.DiscoveryState.PERMISSION_DENIED: AdapterClassification.ACCESS_DENIED,
        fah_client.DiscoveryState.UNSUPPORTED: AdapterClassification.INCOMPATIBLE_DATA,
    }
    if decision.state is not fah_client.DiscoveryState.READY:
        mapped = state_map[decision.state]
        spy.record(install_id, "receive_initial_snapshot", endpoint, decision.state.value)
        return InstallOutcome(
            install_id=install_id,
            adapter_id="foldingathome",
            classification=mapped,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail=decision.reason,
        )

    raw_frame = str(install.get("recorded_frame", ""))
    try:
        parsed = json.loads(raw_frame)
        fah_client.assert_passive_frame(parsed)
        snapshot = fah_client.validate_state_snapshot(parsed)
    except (json.JSONDecodeError, fah_client.BoundaryError) as exc:
        spy.record(install_id, "receive_initial_snapshot", endpoint, "malformed_frame")
        return InstallOutcome(
            install_id=install_id,
            adapter_id="foldingathome",
            classification=AdapterClassification.INCOMPATIBLE_DATA,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail=f"malformed_snapshot:{exc}",
        )

    if not str(snapshot["info"]["version"]).startswith("8.5."):
        spy.record(install_id, "receive_initial_snapshot", endpoint, "incompatible_version")
        return InstallOutcome(
            install_id=install_id,
            adapter_id="foldingathome",
            classification=AdapterClassification.INCOMPATIBLE_DATA,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=None,
            detail=f"unsupported Bastet snapshot version: {snapshot['info']['version']!r}",
        )

    spy.check_and_record(install_id, "read_info", endpoint)
    spy.record(install_id, "read_info", endpoint, "ok")

    context = {
        "tenant_id": install["tenant_id"],
        "device_id": install["device_id"],
        "observation_id": install["observation_id"],
        "source_id": source_id,
        "source_record_id": source_record_id,
        "observed_at": original_ts,
        "ingested_at": clock.now_utc,
        "clock": _build_clock_meta(original_ts),
        "collector_version": install["collector_version"],
        "consent_event_id": install["consent_event_id"],
    }
    envelope = fah_norm.normalize_observation(snapshot, context)
    problems = obs_env.validate(envelope)
    assert problems == [], f"invalid F@H v2 envelope for {install_id}: {problems}"

    raw_bytes = raw_frame.encode("utf-8")
    attribution_rec = fah_attr.build_attribution(envelope, raw_bytes)
    assert fah_attr.verify_audit(attribution_rec) == []

    max_age = int(case.get("max_reply_age_seconds", 86400))
    classification = (
        AdapterClassification.STALE_REPLY
        if clock.is_stale(original_ts, max_age)
        else AdapterClassification.INSTALLED
    )
    return InstallOutcome(
        install_id=install_id,
        adapter_id="foldingathome",
        classification=classification,
        source_id=source_id,
        source_record_id=source_record_id,
        original_observed_at=original_ts,
        ingested_at=clock.now_utc,
        collection_scope="user_data",
        detail="foldingathome passive Bastet snapshot verified",
        envelope=envelope,
        attribution={
            "attribution_id": attribution_rec.attribution_id,
            "raw_digest": attribution_rec.raw_digest,
            "candidate_id": attribution_rec.candidate_id,
            "source_family": attribution_rec.source_family,
            "source_version": attribution_rec.source_version,
            "observed_at": attribution_rec.observed_at,
            "ingested_at": attribution_rec.ingested_at,
        },
    )


def _verify_fleet_install(
    install: Mapping[str, Any],
    case: Mapping[str, Any],
    clock: SyntheticClock,
    spy: PassiveOperationSpy,
) -> InstallOutcome:
    fleet_mod = ADAPTERS["fleet_client"]
    fleet_policy = fleet_mod.policy

    install_id = str(install["install_id"])
    source_id = str(install["source_id"])
    source_record_id = str(install["source_record_id"])
    original_ts = install.get("original_observed_at")
    target = str(install.get("config", {}).get("base_url", "https://fleet.example.internal"))

    spy.check_and_record(install_id, "GET /api/v1/fleet/version", target)
    for op in install.get("operations", ()):
        op_key = f"{str(op.get('method', '')).upper()} {op.get('path', '')}"
        spy.check_and_record(install_id, op_key, target)

    cfg = fleet_mod._build_operator_config(install["config"])
    token = install.get("credentials", {}).get("token")
    transport = fleet_mod.MockRestTransport(install.get("responses", {}))
    client = fleet_mod.FleetApiClient(cfg, lambda: token, transport)
    result = client.execute(case["case_id"], install.get("operations", ()))

    for req in result.requests_made:
        base_req = req.split("?", 1)[0]
        spy.record(install_id, base_req, target, result.disposition)

    disp = result.disposition
    if disp in {fleet_policy.ACCEPTED, fleet_policy.ACCEPTED_EMPTY, fleet_policy.ACCEPTED_PARTIAL}:
        max_age = int(case.get("max_reply_age_seconds", 86400))
        classification = (
            AdapterClassification.STALE_REPLY
            if clock.is_stale(original_ts, max_age)
            else AdapterClassification.INSTALLED
        )
        collection_scope = "user_data"
        if result.records:
            assert all(r["collection_target"] == "user_data" for r in result.records)
        return InstallOutcome(
            install_id=install_id,
            adapter_id="fleet",
            classification=classification,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope=collection_scope,
            detail=f"fleet:{disp}",
            envelope={"records": list(result.records), "dropped_fields": list(result.dropped_fields)},
        )

    if disp in {fleet_policy.RETRYABLE_UPSTREAM_ERROR, fleet_policy.RETRYABLE_RATE_LIMITED}:
        classification = AdapterClassification.UNREACHABLE
    elif disp in {
        fleet_policy.REJECTED_AUTH,
        fleet_policy.REJECTED_PERMISSION,
        fleet_policy.REJECTED_CREDENTIALS_MISSING,
        fleet_policy.REJECTED_ORG_SCOPE,
        fleet_policy.REJECTED_NON_READONLY_IDENTITY,
        fleet_policy.REJECTED_NOT_APPROVED,
        fleet_policy.REJECTED_EDITION_GATED,
    }:
        classification = AdapterClassification.ACCESS_DENIED
    elif disp in {
        fleet_policy.REJECTED_INCOMPATIBLE_FIELD,
        fleet_policy.REJECTED_UNEXPECTED_RESULT,
        fleet_policy.NOT_YET_VERIFIED,
    }:
        classification = AdapterClassification.INCOMPATIBLE_DATA
    else:
        classification = AdapterClassification.UNSUPPORTED

    return InstallOutcome(
        install_id=install_id,
        adapter_id="fleet",
        classification=classification,
        source_id=source_id,
        source_record_id=source_record_id,
        original_observed_at=original_ts,
        ingested_at=clock.now_utc,
        collection_scope=None,
        detail=f"{disp}:{result.detail}",
    )


def _verify_osquery_install(
    install: Mapping[str, Any],
    case: Mapping[str, Any],
    clock: SyntheticClock,
    spy: PassiveOperationSpy,
) -> InstallOutcome:
    osquery_adp = ADAPTERS["osquery_adp"]

    install_id = str(install["install_id"])
    source_id = str(install["source_id"])
    original_ts = install.get("original_observed_at")
    operation = str(install.get("operation", "SELECT system_info"))
    os_name = case.get("os")

    spy.check_and_record(install_id, operation, f"osquery:{os_name}")
    res = osquery_adp.collect(
        {
            "id": case["case_id"],
            "os": os_name,
            "query": install["query"],
            "recorded": install["recorded"],
        }
    )
    spy.record(install_id, operation, f"osquery:{os_name}", res.disposition)

    disp = res.disposition
    if disp in {osquery_adp.ACCEPTED, osquery_adp.ACCEPTED_PARTIAL, osquery_adp.ACCEPTED_EMPTY}:
        envelope = None
        source_record_id = f"osquery:{res.table}:empty"
        if res.rows:
            envelope = osquery_adp.build_observation(
                res,
                0,
                source_id=source_id,
                device_id=str(install["device_id"]),
                observation_id=str(install["observation_id"]),
                observed_at=original_ts or clock.now_utc,
                ingested_at=clock.now_utc,
                collector_version=str(install["collector_version"]),
            )
            if original_ts is None:
                envelope["observed_at"] = None
            source_record_id = envelope["source_record_id"]
        max_age = int(case.get("max_reply_age_seconds", 86400))
        classification = (
            AdapterClassification.STALE_REPLY
            if clock.is_stale(original_ts, max_age)
            else AdapterClassification.INSTALLED
        )
        return InstallOutcome(
            install_id=install_id,
            adapter_id="osquery",
            classification=classification,
            source_id=source_id,
            source_record_id=source_record_id,
            original_observed_at=original_ts,
            ingested_at=clock.now_utc,
            collection_scope="user_data",
            detail=f"osquery:{disp}",
            envelope=envelope,
        )

    if disp == osquery_adp.OS_PERMISSION_LIMITED:
        classification = AdapterClassification.ACCESS_DENIED
    elif disp in {osquery_adp.UNSUPPORTED_FOR_OS, osquery_adp.NOT_YET_VERIFIED, osquery_adp.NOT_COLLECTED}:
        classification = AdapterClassification.UNSUPPORTED
    elif disp == osquery_adp.RETRYABLE_RUNTIME_ERROR:
        classification = AdapterClassification.UNREACHABLE
    else:
        classification = AdapterClassification.INCOMPATIBLE_DATA

    return InstallOutcome(
        install_id=install_id,
        adapter_id="osquery",
        classification=classification,
        source_id=source_id,
        source_record_id=f"osquery:{res.table or 'unknown'}:{install_id}",
        original_observed_at=original_ts,
        ingested_at=clock.now_utc,
        collection_scope=None,
        detail=f"{disp}:{res.detail}",
    )


def verify_case(
    fixture: Mapping[str, Any],
    case: Mapping[str, Any],
    *,
    source_gate_overrides: Mapping[str, bool] | None = None,
) -> CaseVerificationResult:
    """Verify one recorded-format fixture vector with spy, clock, and allowlist."""
    case_id = str(case["case_id"])
    adapter_id = str(case["adapter_id"])
    clock = SyntheticClock(str(case["synthetic_clock_utc"]))
    spy = _build_spy(fixture, case, clock)

    if not _check_source_gate(fixture, case, source_gate_overrides):
        outcomes = tuple(
            InstallOutcome(
                install_id=str(inst["install_id"]),
                adapter_id=adapter_id,
                classification=AdapterClassification.GATE_BLOCKED,
                source_id=str(inst["source_id"]),
                source_record_id=str(inst.get("source_record_id", inst["install_id"])),
                original_observed_at=inst.get("original_observed_at"),
                ingested_at=clock.now_utc,
                collection_scope=None,
                detail=f"{adapter_id} blocked until phase_2 source gate clears",
            )
            for inst in case["installs"]
        )
        return CaseVerificationResult(
            case_id=case_id,
            adapter_id=adapter_id,
            classification=AdapterClassification.GATE_BLOCKED,
            install_outcomes=outcomes,
            probe_log=tuple(spy.probe_log),
            workload_calls=len(spy.workload_calls),
            supported_operations=spy.supported_operations,
            clock_utc=clock.now_utc,
            collection_scope=None,
        )

    runners = {
        "boinc": _verify_boinc_install,
        "foldingathome": _verify_fah_install,
        "fleet": _verify_fleet_install,
        "osquery": _verify_osquery_install,
    }

    install_outcomes: list[InstallOutcome] = []
    for install in case["installs"]:
        runner = runners.get(adapter_id)
        if runner is None:
            install_outcomes.append(
                InstallOutcome(
                    install_id=str(install["install_id"]),
                    adapter_id=adapter_id,
                    classification=AdapterClassification.UNSUPPORTED,
                    source_id=str(install["source_id"]),
                    source_record_id=str(install.get("source_record_id", install["install_id"])),
                    original_observed_at=install.get("original_observed_at"),
                    ingested_at=clock.now_utc,
                    collection_scope=None,
                    detail=f"adapter {adapter_id!r} is unrecognized/unsupported",
                )
            )
        else:
            install_outcomes.append(runner(install, case, clock, spy))

    classifications = {o.classification for o in install_outcomes}
    if len(classifications) == 1:
        top_classification = next(iter(classifications))
    elif AdapterClassification.INCOMPATIBLE_DATA in classifications:
        top_classification = AdapterClassification.INCOMPATIBLE_DATA
    else:
        top_classification = install_outcomes[0].classification

    scopes = {o.collection_scope for o in install_outcomes if o.collection_scope is not None}
    collection_scope = next(iter(scopes)) if len(scopes) == 1 else None

    return CaseVerificationResult(
        case_id=case_id,
        adapter_id=adapter_id,
        classification=top_classification,
        install_outcomes=tuple(install_outcomes),
        probe_log=tuple(spy.probe_log),
        workload_calls=len(spy.workload_calls),
        supported_operations=spy.supported_operations,
        clock_utc=clock.now_utc,
        collection_scope=collection_scope,
    )


def verify_fixture_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate synthetic-only markers, three-collection isolation, and no local paths."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only must be true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials must be false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only must be true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted must be false")

    boundaries = fixture.get("collection_boundaries", {})
    if boundaries.get("unit_observations_schema") != "user_data":
        errors.append("unit_observations_schema must be 'user_data'")
    if boundaries.get("hardware_catalog_accepts_unit_records") is not False:
        errors.append("hardware_catalog_accepts_unit_records must be false")
    if boundaries.get("software_catalog_accepts_unit_records") is not False:
        errors.append("software_catalog_accepts_unit_records must be false")

    serialized = json.dumps(fixture)
    if LOCAL_HOME_PATH_RE.search(serialized):
        errors.append("fixture contains local home path")

    return errors


def load_fixture(path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_all_cases(
    fixture: Mapping[str, Any] | None = None,
    *,
    source_gate_overrides: Mapping[str, bool] | None = None,
) -> list[CaseVerificationResult]:
    """Run every case in the fixture catalog."""
    loaded = load_fixture() if fixture is None else fixture
    return [
        verify_case(loaded, case, source_gate_overrides=source_gate_overrides)
        for case in loaded["cases"]
    ]
