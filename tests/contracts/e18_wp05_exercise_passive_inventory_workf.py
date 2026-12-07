"""Offline end-to-end passive inventory workflow harness (UAD-E18-WP05-T01, #1347).

Traces synthetic BOINC and Folding@home passive discovery through:
  1. Passive read-only adapter probes & v2 observation normalization
  2. Opt-in collection grant gate & permission revocation (UAD-E18-WP05-T01-ST01, #1369)
  3. HTTP batch intake (/v1/observations:batch), v1 validation, pipeline & canonical normalization
  4. Hardware & software catalog resolution with strict three-collection isolation
  5. User-scoped read APIs & dashboard views (Overview, Installations, Source Evidence, Consent)

100% offline, Python 3.12+ stdlib only, zero live accounts, zero workload starts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import secrets
import sys
import tempfile
from typing import Any
import uuid

ROOT = Path(__file__).resolve().parents[2]
for _path in (str(ROOT), str(ROOT / "packages")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from services.api.architecture.contracts import (  # noqa: E402
    Plane,
    PrincipalKind,
    RequestContext,
)
from services.api.auth.identity import (  # noqa: E402
    IdentityRecord,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    sign_identity_token,
)
from services.api.installations.resources import (  # noqa: E402
    installation_resource_service as inst_api,
)
from services.api.observations.resources import (  # noqa: E402
    observation_read_service as obs_api,
)


def load_module(module_name: str, relative_path: str | Path) -> Any:
    """Load a flat repo module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    file_path = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name!r} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


boinc_rpc = load_module(
    "e18_wp05_boinc_rpc_client",
    "collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py",
)
boinc_norm = load_module(
    "e18_wp05_boinc_normalize",
    "collectors/boinc/observation-normalization/boinc_normalize.py",
)
fah_client = load_module(
    "e18_wp05_fah_client",
    "collectors/foldingathome/client.py",
)
fah_gate = load_module(
    "e18_wp05_fah_discovery_gate",
    "collectors/foldingathome/discovery-only-operation/discovery_gate.py",
)
fah_consent = load_module(
    "e18_wp05_fah_workload_consent",
    "collectors/foldingathome/explicit-workload-opt-in/workload_consent.py",
)
fah_norm = load_module(
    "e18_wp05_fah_normalize",
    "collectors/foldingathome/observation-normalization/fah_normalize.py",
)
rollout_mod = load_module(
    "e18_wp05_rollout_controller",
    "deploy/collector/e17_wp10_an_opt_in_passive_collector_rollout.py",
)
ingest_http = load_module(
    "e18_wp05_observations_endpoint",
    "services/ingest/http/observations/observations_endpoint.py",
)
pipeline_mod = load_module(
    "e18_wp05_ingest_pipeline",
    "services/ingest/architecture/pipeline/pipeline.py",
)
env_validator = load_module(
    "e18_wp05_envelope_validator",
    "services/ingest/validate/envelope/envelope_validator.py",
)
canon_norm = load_module(
    "e18_wp05_canonical_normalizer",
    "services/ingest/normalize/canonical/canonical_normalizer.py",
)
hw_matcher_mod = load_module(
    "e18_wp05_matching_hardware",
    "services/ingest/matching/hardware/matching_hardware.py",
)
sw_matcher_mod = load_module(
    "e18_wp05_matching_software",
    "services/ingest/matching/software/matching_software.py",
)
hw_catalog_api = load_module(
    "e18_wp05_hardware_catalog_api",
    "services/api/catalog/hardware/hardware_catalog_api.py",
)
sw_catalog_api = load_module(
    "e18_wp05_software_catalog_api",
    "services/api/catalog/software/software_catalog_api.py",
)
overview_mod = load_module(
    "e18_wp05_dashboard_overview_model",
    Path("apps", "dashboard", "home", "overview", "overview_model.py"),
)
installations_mod = load_module(
    "e18_wp05_dashboard_installations_model",
    "apps/dashboard/installations/list/e15_wp09_render_device_scoped_observed_installations_and_model.py",
)
evidence_mod = load_module(
    "e18_wp05_dashboard_evidence_model",
    "apps/dashboard/evidence/source/e15_wp12_show_source_observation_ingest_timestamps_confid_model.py",
)
consent_mod = load_module(
    "e18_wp05_dashboard_consent_model",
    "apps/dashboard/consent/interface/e15_wp18_show_grant_scope_source_and_revoke_consequences.py",
)

ISSUER = "https://auth.uad.example.invalid"
AUDIENCE = "uad-api"
DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp05-passive-inventory-journey.json"
)
HW_MATCHING_FIXTURE_PATH = (
    ROOT / "services" / "ingest" / "matching" / "hardware" / "matching-hardware-fixtures.json"
)
HW_CATALOG_API_FIXTURE_PATH = (
    ROOT / "services" / "api" / "catalog" / "hardware" / "fixtures.json"
)
SW_CATALOG_API_FIXTURE_PATH = (
    ROOT / "services" / "api" / "catalog" / "software" / "fixtures.json"
)

FORBIDDEN_CATALOG_KEYS = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "serial_number",
        "board_serial",
        "unit_serial",
        "mac_address",
        "hostname",
        "asset_tag",
        "raw_value",
        "raw_payload",
        "installation_id",
    }
)


@dataclass
class ProcessLaunchRecorder:
    """Mocked process-launch and workload-control dispatch recorder."""

    launch_calls: list[dict[str, Any]] = field(default_factory=list)
    workload_start_counter: int = 0
    control_dispatch_calls: list[dict[str, Any]] = field(default_factory=list)

    def record_launch(self, target: str, **details: Any) -> None:
        self.launch_calls.append({"target": target, "details": details})

    def record_workload_start(self, source: str, reason: str) -> None:
        self.workload_start_counter += 1
        self.control_dispatch_calls.append(
            {"kind": "workload_start", "source": source, "reason": reason}
        )

    def record_control_dispatch(self, source: str, action: str) -> None:
        self.control_dispatch_calls.append(
            {"kind": "control_dispatch", "source": source, "action": action}
        )


class OfflineBoincTransport:
    """Deterministic in-memory loopback transport for offline BOINC passive reads."""

    def __init__(self, xml_by_rpc: dict[str, str]) -> None:
        self.connected_to: tuple[str, int] | None = None
        self.sent_frames: list[bytes] = []
        self._xml_by_rpc = dict(xml_by_rpc)
        self._last_rpc = ""

    def connect(self, host: str, port: int) -> None:
        self.connected_to = (host, port)

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)
        text = frame.decode("utf-8", errors="replace")
        for op in boinc_rpc.ALLOWED_RPC_OPS:
            if f"<{op}/>" in text:
                self._last_rpc = op
                return
        self._last_rpc = ""

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        reply = self._xml_by_rpc.get(
            self._last_rpc,
            "<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>",
        )
        return (reply + boinc_rpc.FRAME_DELIMITER).encode("utf-8")


def load_fixture(path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    """Load and validate baseline metadata of the synthetic E18-WP05 fixture."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("synthetic_only") is not True or data.get("contains_real_pii_or_serials") is not False:
        raise ValueError("fixture must be synthetic_only=true and contains_real_pii_or_serials=false")
    if data.get("live_accounts_used") is not False:
        raise ValueError("fixture must declare live_accounts_used=false")
    return data


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _probe_boinc_passive(
    tenant_cfg: dict[str, Any],
    *,
    recorder: ProcessLaunchRecorder,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run passive BOINC RPC probe and normalize into an E02 v2 envelope without launching jobs."""
    del recorder  # passive path must never invoke recorder
    boinc_cfg = tenant_cfg["boinc"]
    state_xml = (
        "<boinc_gui_rpc_reply><client_state>"
        f"<client_version>{boinc_cfg['client_version']}</client_version>"
        "</client_state></boinc_gui_rpc_reply>"
    )
    transport = OfflineBoincTransport(
        {
            "get_host_info": boinc_cfg["xml_reply"],
            "get_state": state_xml,
        }
    )
    client = boinc_rpc.BoincRpcClient(transport)
    state_reply = client.rpc("get_state")
    client_version = client.extract_client_version(state_reply)
    host_reply = client.rpc("get_host_info")

    context = {
        "tenant_id": tenant_cfg["tenant_id"],
        "device_id": tenant_cfg["device_id"],
        "observation_id": boinc_cfg["observation_id"],
        "source_id": boinc_cfg["source_id"],
        "source_record_id": boinc_cfg["source_record_id"],
        "observed_at": boinc_cfg["observed_at"],
        "ingested_at": boinc_cfg["ingested_at"],
        "clock": {"origin": "device", "quality": "synchronized", "skew_ms": 0},
        "collector_version": boinc_cfg["collector_version"],
        "consent_event_id": boinc_cfg["consent_event_id"],
    }
    envelope = boinc_norm.normalize_observation(host_reply.raw, context)
    probe_meta = {
        "adapter": "boinc",
        "client_version": client_version,
        "connected_to": transport.connected_to,
        "sent_frame_count": len(transport.sent_frames),
        "raw_sha256": _sha256_json(envelope["raw_value"]),
    }
    return envelope, probe_meta


def _probe_fah_passive(
    tenant_cfg: dict[str, Any],
    *,
    recorder: ProcessLaunchRecorder,
    observed_at_override: str | None = "__unset__",
    observation_id_override: str | None = None,
    source_record_id_override: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run passive Folding@home v8.5 probe and normalize into an E02 v2 envelope."""
    del recorder  # passive path must never invoke recorder
    fah_cfg = tenant_cfg["foldingathome"]
    snapshot = json.loads(json.dumps(fah_cfg["snapshot"]))
    decision = fah_client.assess_client(
        {
            "installed": True,
            "running": True,
            "version": fah_cfg["client_version"],
            "reachable": True,
            "origin_rejected": False,
        }
    )
    if decision.state is not fah_client.DiscoveryState.READY or decision.side_effects != ():
        raise RuntimeError(f"unexpected FAH discovery decision: {decision}")

    fah_client.validate_state_snapshot(snapshot)
    policy = fah_gate.gate_operation("receive_initial_snapshot")
    if policy is not fah_gate.OperationPolicy.ALLOW_READ:
        raise RuntimeError(f"unexpected FAH gate policy: {policy}")
    fah_gate.assert_discovery_only("receive_initial_snapshot")

    consent = fah_consent.WorkloadConsent()
    if consent.compute_authorized(f"synthetic-fah-{tenant_cfg['tenant_id']}"):
        raise RuntimeError("compute must default to OFF")

    observed_at = fah_cfg["observed_at"] if observed_at_override == "__unset__" else observed_at_override
    clock = (
        {"origin": "none", "quality": "missing", "skew_ms": None}
        if observed_at is None
        else {"origin": "device", "quality": "synchronized", "skew_ms": 0}
    )
    context = {
        "tenant_id": tenant_cfg["tenant_id"],
        "device_id": tenant_cfg["device_id"],
        "observation_id": observation_id_override or fah_cfg["observation_id"],
        "source_id": fah_cfg["source_id"],
        "source_record_id": source_record_id_override or fah_cfg["source_record_id"],
        "observed_at": observed_at,
        "ingested_at": fah_cfg["ingested_at"],
        "clock": clock,
        "collector_version": fah_cfg["collector_version"],
        "consent_event_id": fah_cfg["consent_event_id"],
    }
    envelope = fah_norm.normalize_observation(snapshot, context)
    probe_meta = {
        "adapter": "foldingathome",
        "client_version": fah_cfg["client_version"],
        "discovery_state": decision.state.value,
        "side_effects": list(decision.side_effects),
        "compute_control_plane_calls": consent.control_plane_calls,
        "raw_sha256": _sha256_json(envelope["raw_value"]),
    }
    return envelope, probe_meta


def _find_forbidden_keys(obj: Any) -> list[str]:
    found: list[str] = []

    def walk(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if str(key) in FORBIDDEN_CATALOG_KEYS:
                    found.append(f"{path}.{key}".lstrip("."))
                walk(child, f"{path}.{key}".lstrip("."))
        elif isinstance(value, list):
            for idx, child in enumerate(value):
                walk(child, f"{path}[{idx}]")

    walk(obj, "")
    return sorted(found)


def _record_unsupported_inputs(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    """Exercise documented unsupported/rejected inputs and capture explicit dispositions."""
    records: list[dict[str, Any]] = []
    for item in fixture["unsupported_inputs"]:
        case_id = item["id"]
        src = item["source_kind"]
        inp = item["input"]
        if case_id == "boinc-mutating-rpc":
            transport = OfflineBoincTransport({})
            client = boinc_rpc.BoincRpcClient(transport)
            try:
                client.rpc(inp["operation"])
                raise AssertionError("mutating BOINC RPC unexpectedly succeeded")
            except boinc_rpc.RpcClientError as exc:
                records.append(
                    {
                        "id": case_id,
                        "source_kind": src,
                        "status": "rejected",
                        "reason": exc.disposition,
                        "sent_frames": len(transport.sent_frames),
                    }
                )
        elif case_id == "fah-legacy-v7-client":
            dec = fah_client.assess_client(inp)
            records.append(
                {
                    "id": case_id,
                    "source_kind": src,
                    "status": dec.state.value,
                    "reason": dec.reason,
                    "side_effects": list(dec.side_effects),
                }
            )
        elif case_id == "fah-unknown-read-route":
            pol = fah_gate.gate_operation(inp["operation"])
            records.append(
                {
                    "id": case_id,
                    "source_kind": src,
                    "status": "unsupported" if pol is fah_gate.OperationPolicy.UNSUPPORTED else pol.value,
                    "reason": fah_gate.refusal_reason(inp["operation"]),
                }
            )
        elif case_id == "unsupported-envelope-schema-version":
            sample = {
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synthetic-unsupported-version",
                "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
                "observation_id": "90000000-0000-4000-8000-000000000901",
                "observed_at": "2026-03-01T11:55:00Z",
                "ingested_at": "2026-03-01T11:55:01Z",
                "collector_version": "boinc-passive-synthetic-1.0.0",
                "schema_version": inp["schema_version"],
                "raw_value": {"p_ncpus": 8},
                "normalized_value": {
                    "field_name": "cpu_logical_processors",
                    "value": 8,
                    "value_state": "observed",
                    "permission_state": "granted",
                    "specificity": "structured_attribute",
                    "passive_only": True,
                },
                "catalog_id": None,
                "match_confidence": None,
            }
            res = env_validator.validate_observation(sample, source="boinc")
            records.append(
                {
                    "id": case_id,
                    "source_kind": src,
                    "status": "rejected" if not res["valid"] else "accepted",
                    "errors": [e["code"] for e in res["errors"]],
                }
            )
        elif case_id == "unregistered-source-adapter":
            sample = {
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synthetic-unknown-source",
                "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
                "observation_id": "90000000-0000-4000-8000-000000000902",
                "observed_at": "2026-03-01T11:55:00Z",
                "ingested_at": "2026-03-01T11:55:01Z",
                "collector_version": "unknown-synthetic-1.0.0",
                "schema_version": "1.0.0",
                "raw_value": {"cpus": 8},
                "normalized_value": {
                    "field_name": "cpu_logical_processors",
                    "value": 8,
                    "value_state": "observed",
                    "permission_state": "granted",
                    "specificity": "structured_attribute",
                    "passive_only": True,
                },
                "catalog_id": None,
                "match_confidence": None,
            }
            res = env_validator.validate_observation(sample, source=inp["source"])
            records.append(
                {
                    "id": case_id,
                    "source_kind": src,
                    "status": "rejected" if not res["valid"] else "accepted",
                    "errors": [e["code"] for e in res["errors"]],
                }
            )
    return records


def _build_v1_envelope_for_capability(
    tenant_cfg: dict[str, Any],
    *,
    source_id: str,
    source_record_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
    raw_value: dict[str, Any],
    normalized_value: dict[str, Any],
    quality: dict[str, Any],
) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": tenant_cfg["device_id"],
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "collector_version": collector_version,
        "schema_version": "1.0.0",
        "raw_value": raw_value,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": quality,
    }


def run_passive_inventory_journey(
    fixture: dict[str, Any],
    *,
    process_recorder: ProcessLaunchRecorder | None = None,
    revoke_tenant_a_between_observations: bool = False,
) -> dict[str, Any]:
    """Execute the full synthetic two-tenant passive inventory workflow end-to-end."""
    recorder = process_recorder if process_recorder is not None else ProcessLaunchRecorder()
    now_epoch = int(fixture["now_epoch"])
    now_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
    now_iso = str(fixture["now_iso"])
    policy_version = str(fixture["current_policy_version"])

    # Ephemeral runtime keys (never persisted or hardcoded in fixtures).
    signing_secret = secrets.token_bytes(32)
    cursor_secret = secrets.token_bytes(32)

    identity_store = StubIdentityStore()
    keyring = {
        "kid-e18-wp05": SigningKeyRecord(
            "kid-e18-wp05",
            signing_secret,
            datetime(2026, 1, 1, tzinfo=timezone.utc),
            datetime(2027, 1, 1, tzinfo=timezone.utc),
        )
    }
    resolver = PrincipalResolver(
        expected_issuer=ISSUER,
        expected_audience=AUDIENCE,
        keyring=keyring,
        identity_store=identity_store,
    )

    # Catalog matchers & read-only catalog API stores (strictly tenant-free).
    hw_fixture = hw_matcher_mod.load_fixture(HW_MATCHING_FIXTURE_PATH)
    hw_matcher = hw_matcher_mod.build_from_fixture(hw_fixture)
    sw_matcher = sw_matcher_mod.build_from_fixture(fixture["software_catalog_fixture"])
    hw_api_store = hw_catalog_api.HardwareCatalogStore(
        hw_catalog_api.load_fixture(HW_CATALOG_API_FIXTURE_PATH)["catalog"]
    )
    sw_api_store = sw_catalog_api.SoftwareCatalogStore(
        sw_catalog_api.load_fixture(SW_CATALOG_API_FIXTURE_PATH)["catalog"]
    )

    # Rollout grant controller (used to enforce passive_discovery consent & revocation).
    manifest = rollout_mod.load_manifest()
    rollout_ctrl = rollout_mod.PassiveCollectorRolloutController(manifest)

    # Shared durable ingest pipeline (v1) + HTTP batch endpoint (v2) in ephemeral temp dir.
    pipeline_sources = []
    pipeline_creds = []
    tenants_cfg = fixture["tenants"]

    with tempfile.TemporaryDirectory(prefix="uad-e18-wp05-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        source_tree_root = tmp_dir / "source_tree"
        rollout_mod.populate_synthetic_source_tree(source_tree_root)
        sink = ingest_http.SqliteObservationSink(str(tmp_dir / "user_data_ingest.sqlite3"))

        def _clock() -> datetime:
            return now_dt

        endpoint = ingest_http.ObservationsEndpoint(resolver, sink, _clock)

        user_tokens: dict[str, str] = {}
        collector_tokens: dict[str, str] = {}
        probe_results: dict[str, dict[str, Any]] = {}
        collection_gates: dict[str, dict[str, Any]] = {}
        http_ingest_receipts: dict[str, dict[str, Any]] = {}
        raw_api_observations: list[dict[str, Any]] = []
        raw_api_receipts: list[dict[str, Any]] = []
        raw_installations: list[dict[str, Any]] = []
        catalog_resolutions: dict[str, dict[str, Any]] = {}
        normalizer_outputs: dict[str, dict[str, Any]] = {}
        consent_controllers: dict[str, Any] = {}
        revocation_outcomes: dict[str, Any] = {}

        try:
            for tenant_key, tcfg in tenants_cfg.items():
                tenant_id = tcfg["tenant_id"]
                device_id = tcfg["device_id"]
                boinc_cfg = tcfg["boinc"]
                fah_cfg = tcfg["foldingathome"]

                # Register interactive user + collector credentials in identity store.
                identity_store.register(
                    IdentityRecord(
                        tcfg["session_id"],
                        PrincipalType.INTERACTIVE_USER,
                        tenant_id,
                        subject_id=tcfg["subject_id"],
                    )
                )
                cred_id = f"cred-synthetic-{tenant_key}"
                identity_store.register(
                    IdentityRecord(
                        cred_id,
                        PrincipalType.COLLECTOR_SERVICE,
                        tenant_id,
                        device_id=device_id,
                    )
                )

                user_tokens[tenant_key] = sign_identity_token(
                    {
                        "iss": ISSUER,
                        "aud": AUDIENCE,
                        "iat": now_epoch - 60,
                        "exp": now_epoch + 3600,
                        "principal_type": "interactive_user",
                        "tenant_id": tenant_id,
                        "sub": tcfg["subject_id"],
                        "session_id": tcfg["session_id"],
                        "auth_method": "oidc",
                        "scopes": ["tenant:read", "catalog:read", "consent:read", "consent:write"],
                    },
                    kid="kid-e18-wp05",
                    secret=signing_secret,
                )
                collector_tokens[tenant_key] = sign_identity_token(
                    {
                        "iss": ISSUER,
                        "aud": AUDIENCE,
                        "iat": now_epoch - 60,
                        "exp": now_epoch + 3600,
                        "principal_type": "collector_service",
                        "tenant_id": tenant_id,
                        "device_id": device_id,
                        "collector_id": f"collector-{tenant_key}",
                        "credential_id": cred_id,
                        "collector_type": "boinc",
                        "scopes": ["ingest:write", "tenant:read", "catalog:read"],
                    },
                    kid="kid-e18-wp05",
                    secret=signing_secret,
                )

                # Register pipeline v1 sources & credential.
                pipeline_sources.append(
                    pipeline_mod.Source(
                        source_id=boinc_cfg["source_id"],
                        namespace="boinc",
                        allowlist=frozenset({"label", "logical_cpus"}),
                        passive=True,
                    )
                )
                pipeline_sources.append(
                    pipeline_mod.Source(
                        source_id=fah_cfg["source_id"],
                        namespace="fah",
                        allowlist=frozenset({"label", "threads"}),
                        passive=True,
                    )
                )
                pipeline_creds.append(
                    pipeline_mod.Credential(
                        credential_id=cred_id,
                        tenant_id=tenant_id,
                        device_id=device_id,
                    )
                )

                # Register device in rollout controller & grant passive_discovery only.
                rollout_ctrl.register_device(
                    tenant_id, device_id, tcfg["platform"], tenant_enabled=True
                )
                rollout_ctrl.install(tenant_id, device_id, "boinc")
                rollout_ctrl.install(tenant_id, device_id, "foldingathome")
                rollout_ctrl.grant_consent(
                    tenant_id, device_id, "boinc", capability="passive_discovery"
                )
                rollout_ctrl.grant_consent(
                    tenant_id, device_id, "foldingathome", capability="passive_discovery"
                )

                # Initialize dashboard consent controller with passive_discovery active.
                c_ctrl = consent_mod.ConsentInterfaceController(
                    tenant_id=tenant_id,
                    membership={"status": "active", "tenant_id": tenant_id},
                    scopes={"consent:read", "consent:write"},
                    current_policy_version=policy_version,
                    now=now_iso,
                )
                c_ctrl.grant_consent(
                    grant_id=f"grant-synthetic-passive-{tenant_key}",
                    purpose="passive_discovery",
                    scope_type="device",
                    selection_key=tcfg["selection_key"],
                    device_label=tcfg["device_display_name"],
                    source={
                        "origin_channel": "dashboard_ui",
                        "actor_role": "tenant_admin",
                        "actor_label": f"Synthetic Admin ({tenant_key})",
                        "source_id": f"src_synthetic_dashboard_{tenant_key}",
                        "source_record_id": f"rec-synthetic-grant-{tenant_key}",
                        "collector_version": "ui-synthetic-1.0.0",
                        "schema_version": "1.0.0",
                        "verification_state": "verified",
                        "confidence_tier": "verified",
                    },
                    grace_period_hours=72,
                )
                consent_controllers[tenant_key] = c_ctrl

                # Stage 1 & 2: Collection gate check -> Observation 1 passive probes.
                transmissions_1: list[dict[str, Any]] = []
                gate_boinc_1 = rollout_ctrl.evaluate_and_collect(
                    tenant_id,
                    device_id,
                    "boinc",
                    source_root=source_tree_root,
                    transport_fn=transmissions_1.append,
                )
                gate_fah_1 = rollout_ctrl.evaluate_and_collect(
                    tenant_id,
                    device_id,
                    "foldingathome",
                    source_root=source_tree_root,
                    transport_fn=transmissions_1.append,
                )
                collection_gates[tenant_key] = {
                    "observation_1": {"boinc": gate_boinc_1, "foldingathome": gate_fah_1}
                }

                boinc_env_v2, boinc_meta = _probe_boinc_passive(tcfg, recorder=recorder)
                fah_env_v2, fah_meta = _probe_fah_passive(tcfg, recorder=recorder)

                envelopes_for_batch = [boinc_env_v2, fah_env_v2]
                if "null_observed_at_record" in tcfg:
                    null_cfg = tcfg["null_observed_at_record"]
                    fah_null_env, _ = _probe_fah_passive(
                        tcfg,
                        recorder=recorder,
                        observed_at_override=None,
                        observation_id_override=null_cfg["observation_id"],
                        source_record_id_override=null_cfg["source_record_id"],
                    )
                    envelopes_for_batch.append(fah_null_env)

                probe_results[tenant_key] = {
                    "boinc": boinc_meta,
                    "foldingathome": fah_meta,
                    "v2_envelopes": envelopes_for_batch,
                }

                # Stage 3a: HTTP batch ingest (/v1/observations:batch).
                batch_payload = {
                    "batch_version": "1.0.0",
                    "batch_id": str(uuid.uuid4()),
                    "observations": envelopes_for_batch,
                }
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {collector_tokens[tenant_key]}",
                    "X-Request-Id": f"req-e18-wp05-{tenant_key}",
                }
                resp = endpoint.handle(
                    "POST", headers, json.dumps(batch_payload).encode("utf-8")
                )
                if resp.status != 202:
                    raise RuntimeError(f"HTTP ingest failed for {tenant_key}: {resp.body}")

                # Retry same batch to prove idempotent duplicate handling.
                retry_resp = endpoint.handle(
                    "POST", headers, json.dumps(batch_payload).encode("utf-8")
                )
                http_ingest_receipts[tenant_key] = {
                    "initial": resp.body,
                    "retry": retry_resp.body,
                }
                receipt_record = dict(
                    resp.body["receipt"],
                    received_at=resp.body["receipt"]["received_at"].replace("+00:00", "Z"),
                    records=resp.body["records"],
                )
                raw_api_receipts.append(receipt_record)

                # Stage 3b: v1 validation + canonical normalization for unrecognized capability.
                unrec = tcfg["unrecognized_capability"]
                unrec_source = unrec.get("source", "boinc")
                unrec_src_cfg = fah_cfg if unrec_source == "foldingathome" else boinc_cfg
                unrec_v1 = _build_v1_envelope_for_capability(
                    tcfg,
                    source_id=unrec_src_cfg["source_id"],
                    source_record_id=unrec["source_record_id"],
                    observation_id=unrec["observation_id"],
                    observed_at=unrec_src_cfg["observed_at"],
                    ingested_at=unrec_src_cfg["ingested_at"],
                    collector_version=unrec_src_cfg["collector_version"],
                    raw_value=unrec["raw_value"],
                    normalized_value=unrec["normalized_value"],
                    quality={"state": "unknown", "reasons": ["unrecognized_capability"]},
                )
                val_res = env_validator.validate_observation(unrec_v1, source=unrec_source)
                if not val_res["valid"]:
                    raise RuntimeError(f"unrecognized capability validation failed: {val_res}")
                norm_res = canon_norm.normalize_record(unrec_v1)
                if not norm_res["ok"]:
                    raise RuntimeError(f"canonical normalizer failed: {norm_res}")
                normalizer_outputs[tenant_key] = {
                    "validation": val_res,
                    "normalized": norm_res,
                    "projection_unit_leaks": canon_norm.projection_leaks_unit_identity(
                        norm_res["catalog_projection"]
                    ),
                }

                # Stage 4: Catalog resolution (hardware & software) with unit isolation.
                hw_boinc_obs = {
                    "tenant_id": tenant_id,
                    "device_id": device_id,
                    "observation_id": boinc_cfg["observation_id"],
                    "unit": tcfg["unit"],
                    "product": boinc_cfg["hardware_product"],
                    "observed_at": boinc_cfg["observed_at"],
                }
                hw_unrec_obs = {
                    "tenant_id": tenant_id,
                    "device_id": device_id,
                    "observation_id": unrec["observation_id"],
                    "unit": tcfg["unit"],
                    "product": unrec["hardware_product"],
                    "observed_at": boinc_cfg["observed_at"],
                }
                hw_boinc_match = hw_matcher.match(hw_boinc_obs)
                hw_unrec_match = hw_matcher.match(hw_unrec_obs)

                sw_boinc_match = sw_matcher.match(
                    {
                        "tenant_id": tenant_id,
                        "device_id": device_id,
                        "observation_id": boinc_cfg["observation_id"],
                        "observed_at": boinc_cfg["observed_at"],
                        "unit": tcfg["unit"],
                        "product": {
                            "title": boinc_cfg["software_product"]["title"],
                            "publisher_id": boinc_cfg["software_product"]["publisher_id"],
                            "ecosystem": boinc_cfg["software_product"]["ecosystem"],
                            "version": boinc_cfg["software_product"]["version"],
                            "evidence": [],
                        },
                    }
                )
                sw_fah_match = sw_matcher.match(
                    {
                        "tenant_id": tenant_id,
                        "device_id": device_id,
                        "observation_id": fah_cfg["observation_id"],
                        "observed_at": fah_cfg["observed_at"],
                        "unit": tcfg["unit"],
                        "product": {
                            "title": fah_cfg["software_product"]["title"],
                            "publisher_id": fah_cfg["software_product"]["publisher_id"],
                            "ecosystem": fah_cfg["software_product"]["ecosystem"],
                            "version": fah_cfg["software_product"]["version"],
                            "evidence": [],
                        },
                    }
                )
                sw_unrec_match = sw_matcher.match(
                    {
                        "tenant_id": tenant_id,
                        "device_id": device_id,
                        "observation_id": unrec["observation_id"],
                        "observed_at": boinc_cfg["observed_at"],
                        "unit": tcfg["unit"],
                        "product": {
                            **unrec["software_product"],
                            "evidence": [],
                        },
                    }
                )
                catalog_resolutions[tenant_key] = {
                    "hw_boinc": hw_boinc_match,
                    "hw_unrecognized": hw_unrec_match,
                    "sw_boinc": sw_boinc_match,
                    "sw_fah": sw_fah_match,
                    "sw_unrecognized": sw_unrec_match,
                }

                # Populate user_data observation & installation read stores.
                raw_api_observations.extend(
                    [
                        {
                            "observation_id": boinc_cfg["observation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "source_id": boinc_cfg["source_id"],
                            "source_record_id": boinc_cfg["source_record_id"],
                            "source_namespace": "boinc",
                            "collector_version": boinc_cfg["collector_version"],
                            "schema_version": "1.0.0",
                            "observed_at": boinc_cfg["observed_at"],
                            "ingested_at": boinc_cfg["ingested_at"],
                            "normalized_value": boinc_env_v2["normalized_value"],
                            "raw_value": boinc_env_v2["raw_value"],
                            "catalog_id": hw_boinc_match["catalog_id"],
                            "match_confidence": hw_boinc_match["match_confidence"],
                            "quality_state": hw_boinc_match["quality_state"],
                            "quality_reasons": hw_boinc_match["quality_reasons"],
                        },
                        {
                            "observation_id": fah_cfg["observation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "source_id": fah_cfg["source_id"],
                            "source_record_id": fah_cfg["source_record_id"],
                            "source_namespace": "foldingathome",
                            "collector_version": fah_cfg["collector_version"],
                            "schema_version": "1.0.0",
                            "observed_at": fah_cfg["observed_at"],
                            "ingested_at": fah_cfg["ingested_at"],
                            "normalized_value": fah_env_v2["normalized_value"],
                            "raw_value": fah_env_v2["raw_value"],
                            "catalog_id": None,
                            "match_confidence": None,
                            "quality_state": "partial",
                            "quality_reasons": ["unverified_source_claim"],
                        },
                        {
                            "observation_id": unrec["observation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "source_id": boinc_cfg["source_id"],
                            "source_record_id": unrec["source_record_id"],
                            "source_namespace": "boinc",
                            "collector_version": boinc_cfg["collector_version"],
                            "schema_version": "1.0.0",
                            "observed_at": boinc_cfg["observed_at"],
                            "ingested_at": boinc_cfg["ingested_at"],
                            "normalized_value": norm_res["observation"]["normalized_value"],
                            "raw_value": norm_res["observation"]["raw_value"],
                            "catalog_id": None,
                            "match_confidence": None,
                            "quality_state": "unknown",
                            "quality_reasons": ["unrecognized_capability"],
                        },
                    ]
                )
                if "null_observed_at_record" in tcfg:
                    null_cfg = tcfg["null_observed_at_record"]
                    raw_api_observations.append(
                        {
                            "observation_id": null_cfg["observation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "source_id": fah_cfg["source_id"],
                            "source_record_id": null_cfg["source_record_id"],
                            "source_namespace": "foldingathome",
                            "collector_version": fah_cfg["collector_version"],
                            "schema_version": "1.0.0",
                            "observed_at": None,
                            "ingested_at": null_cfg["ingested_at"],
                            "normalized_value": fah_env_v2["normalized_value"],
                            "raw_value": fah_env_v2["raw_value"],
                            "catalog_id": None,
                            "match_confidence": None,
                            "quality_state": "unknown",
                            "quality_reasons": ["observed_at_unknown"],
                        }
                    )

                raw_installations.extend(
                    [
                        {
                            "installation_id": boinc_cfg["installation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "profile_kind": "system",
                            "profile_id": "system",
                            "software_name": boinc_cfg["software_product"]["title"],
                            "software_publisher": boinc_cfg["software_product"]["publisher_id"],
                            "software_bundle_id": None,
                            "software_purl": boinc_cfg["software_product"]["purl"],
                            "package_manager": boinc_cfg["software_product"]["package_manager"],
                            "source_id": boinc_cfg["source_id"],
                            "source_namespace": "boinc",
                            "collector_version": boinc_cfg["collector_version"],
                            "sightings": [
                                {
                                    "kind": "snapshot",
                                    "at": boinc_cfg["observed_at"],
                                    "snapshot_id": boinc_cfg["snapshot_id"],
                                    "coverage": "complete",
                                    "present": True,
                                    "version": boinc_cfg["software_product"]["version"],
                                    "reason": None,
                                }
                            ],
                        },
                        {
                            "installation_id": fah_cfg["installation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "profile_kind": "system",
                            "profile_id": "system",
                            "software_name": fah_cfg["software_product"]["title"],
                            "software_publisher": fah_cfg["software_product"]["publisher_id"],
                            "software_bundle_id": None,
                            "software_purl": fah_cfg["software_product"]["purl"],
                            "package_manager": fah_cfg["software_product"]["package_manager"],
                            "source_id": fah_cfg["source_id"],
                            "source_namespace": "foldingathome",
                            "collector_version": fah_cfg["collector_version"],
                            "sightings": [
                                {
                                    "kind": "snapshot",
                                    "at": fah_cfg["observed_at"],
                                    "snapshot_id": fah_cfg["snapshot_id"],
                                    "coverage": "complete",
                                    "present": True,
                                    "version": fah_cfg["software_product"]["version"],
                                    "reason": None,
                                }
                            ],
                        },
                    ]
                )

                # Stage 2b (ST01): Revoke synthetic collection grant between observations for tenant_a.
                if revoke_tenant_a_between_observations and tenant_key == "tenant_a":
                    rev_cfg = tcfg["revocation_journey"]
                    rev_boinc = rollout_ctrl.revoke(tenant_id, device_id, "boinc")
                    rev_fah = rollout_ctrl.revoke(tenant_id, device_id, "foldingathome")
                    transmissions_2: list[dict[str, Any]] = []
                    obs2_boinc = rollout_ctrl.evaluate_and_collect(
                        tenant_id,
                        device_id,
                        "boinc",
                        source_root=source_tree_root,
                        transport_fn=transmissions_2.append,
                        prompt_if_eligible=True,
                    )
                    obs2_fah = rollout_ctrl.evaluate_and_collect(
                        tenant_id,
                        device_id,
                        "foldingathome",
                        source_root=source_tree_root,
                        transport_fn=transmissions_2.append,
                        prompt_if_eligible=True,
                    )
                    consent_revoke_resp = c_ctrl.revoke_consent(
                        f"grant-synthetic-passive-{tenant_key}",
                        confirmed=True,
                        at=rev_cfg["revoked_at"],
                    )
                    dispatch_gate_after_revoke = consent_mod.evaluate_workload_dispatch_gate(
                        c_ctrl.records,
                        tenant_id=tenant_id,
                        selection_key=tcfg["selection_key"],
                        current_policy_version=policy_version,
                        now=now_dt,
                    )
                    revocation_outcomes[tenant_key] = {
                        "revoke_actions": {"boinc": rev_boinc, "foldingathome": rev_fah},
                        "observation_2_attempt": {
                            "boinc": obs2_boinc,
                            "foldingathome": obs2_fah,
                            "transmissions_sent": len(transmissions_2),
                        },
                        "consent_revocation": consent_revoke_resp,
                        "workload_dispatch_gate": dispatch_gate_after_revoke,
                    }

            # Run the durable six-stage v1 ingest pipeline for both tenants.
            durable = pipeline_mod.Durable()
            pipe = pipeline_mod.Pipeline(
                durable,
                sources=pipeline_sources,
                credentials=pipeline_creds,
            )
            for tenant_key, tcfg in tenants_cfg.items():
                cred_id = f"cred-synthetic-{tenant_key}"
                boinc_cfg = tcfg["boinc"]
                fah_cfg = tcfg["foldingathome"]
                pipe.submit(
                    cred_id,
                    json.dumps(
                        _build_v1_envelope_for_capability(
                            tcfg,
                            source_id=boinc_cfg["source_id"],
                            source_record_id=boinc_cfg["source_record_id"],
                            observation_id=boinc_cfg["observation_id"],
                            observed_at=boinc_cfg["observed_at"],
                            ingested_at=boinc_cfg["ingested_at"],
                            collector_version=boinc_cfg["collector_version"],
                            raw_value={"label": "Example CPU X100", "logical_cpus": 8},
                            normalized_value={
                                "kind": "cpu",
                                "product_display": "Example CPU X100",
                                "logical_processors": 8,
                            },
                            quality={"state": "partial", "reasons": ["physical_core_count_unknown"]},
                        )
                    ).encode("utf-8"),
                )
                pipe.submit(
                    cred_id,
                    json.dumps(
                        _build_v1_envelope_for_capability(
                            tcfg,
                            source_id=fah_cfg["source_id"],
                            source_record_id=fah_cfg["source_record_id"],
                            observation_id=fah_cfg["observation_id"],
                            observed_at=fah_cfg["observed_at"],
                            ingested_at=fah_cfg["ingested_at"],
                            collector_version=fah_cfg["collector_version"],
                            raw_value={"label": "Example CPU X100", "threads": 8},
                            normalized_value={
                                "kind": "cpu",
                                "product_display": "Example CPU X100",
                                "logical_processors": 8,
                            },
                            quality={"state": "partial", "reasons": ["physical_core_count_unknown"]},
                        )
                    ).encode("utf-8"),
                )
            pipe.run_until_idle()

            # Ensure zero unit/tenant keys ever reached hardware_catalog or software_catalog queries.
            hw_query_leaks = [
                leaked
                for q in hw_matcher.queries
                for leaked in [hw_matcher_mod.find_forbidden_keys(q)]
                if leaked
            ]
            sw_query_leaks = [
                leaked
                for q in sw_matcher.queries
                for leaked in [sw_matcher_mod.find_forbidden_keys(q)]
                if leaked
            ]

            # Shared catalog API checks (tenant-free).
            shared_ctx = RequestContext(request_id="req-e18-wp05-catalog", plane=Plane.SHARED_CATALOG)
            hw_cat_resp = hw_catalog_api.serve(
                hw_api_store,
                method="GET",
                path="/api/v1/hardware/catalog/products",
                context=shared_ctx,
                principal_kind=PrincipalKind.INTERACTIVE_USER,
                scopes={"catalog:read"},
                secret=cursor_secret,
                now=now_epoch,
            )
            sw_cat_resp = sw_catalog_api.serve(
                sw_api_store,
                method="GET",
                path="/api/v1/software/catalog/products",
                context=shared_ctx,
                principal_kind=PrincipalKind.INTERACTIVE_USER,
                scopes={"catalog:read"},
                secret=cursor_secret,
                now=now_epoch,
            )

            # Stage 5: User-scoped read API + Dashboard Views per tenant.
            obs_store = obs_api.ObservationReadStore(raw_api_observations, raw_api_receipts)
            inst_store = inst_api.InstallationStore(raw_installations)

            tenant_views: dict[str, dict[str, Any]] = {}
            for tenant_key, tcfg in tenants_cfg.items():
                tenant_id = tcfg["tenant_id"]
                device_id = tcfg["device_id"]
                boinc_cfg = tcfg["boinc"]
                fah_cfg = tcfg["foldingathome"]
                unrec = tcfg["unrecognized_capability"]
                is_revoked = (
                    revoke_tenant_a_between_observations and tenant_key == "tenant_a"
                )

                principal = resolver.resolve(user_tokens[tenant_key], now=now_dt)
                priv_ctx = RequestContext(
                    request_id=f"req-e18-wp05-read-{tenant_key}",
                    plane=Plane.PRIVATE_USER_DEVICE,
                    tenant_id=tenant_id,
                )
                obs_read = obs_api.serve(
                    obs_store,
                    method="GET",
                    path=f"/api/v1/tenants/{tenant_id}/observations",
                    context=priv_ctx,
                    principal=principal,
                    scopes=set(principal.scopes),
                    secret=cursor_secret,
                    now=now_epoch,
                )
                inst_read = inst_api.serve(
                    inst_store,
                    method="GET",
                    path=f"/api/v1/tenants/{tenant_id}/installations",
                    context=priv_ctx,
                    principal=principal,
                    scopes=set(principal.scopes),
                    cursor_secret=cursor_secret,
                    now=now_epoch,
                )

                # Dashboard: Home overview
                overview_payload = {
                    "tenant_id": tenant_id,
                    "generated_at": now_iso,
                    "sections": {
                        "devices": {
                            "source": "inventory-api",
                            "refreshed_at": boinc_cfg["ingested_at"],
                            "status": "ok",
                            "count": 1,
                            "sources": {"reported": 1, "expected": 1},
                            "items": [
                                {
                                    "tenant_id": tenant_id,
                                    "device_id": device_id,
                                    "display_name": tcfg["device_display_name"],
                                    "platform": tcfg["platform"],
                                    "last_seen_at": fah_cfg["ingested_at"],
                                }
                            ],
                        },
                        "software_installs": {
                            "source": "software-inventory",
                            "refreshed_at": fah_cfg["ingested_at"],
                            "status": "partial" if is_revoked else "ok",
                            "count": 2,
                            "sources": {"reported": 2, "expected": 2},
                            "items": [
                                {
                                    "tenant_id": tenant_id,
                                    "software_name": boinc_cfg["software_product"]["title"],
                                    "version": boinc_cfg["software_product"]["version"],
                                    "installed_at": boinc_cfg["observed_at"],
                                },
                                {
                                    "tenant_id": tenant_id,
                                    "software_name": fah_cfg["software_product"]["title"],
                                    "version": fah_cfg["software_product"]["version"],
                                    "installed_at": fah_cfg["observed_at"],
                                },
                            ],
                        },
                        "observations": {
                            "source": "observation-ingest",
                            "refreshed_at": fah_cfg["ingested_at"],
                            "status": "denied" if is_revoked else "ok",
                            "count": 0 if is_revoked else len(obs_read.document["items"]),
                            "sources": {"reported": 0 if is_revoked else 2, "expected": 2},
                            "items": (
                                []
                                if is_revoked
                                else [
                                    {
                                        "tenant_id": tenant_id,
                                        "collector": "boinc",
                                        "observed_at": boinc_cfg["observed_at"],
                                        "record_count": 2,
                                    },
                                    {
                                        "tenant_id": tenant_id,
                                        "collector": "foldingathome",
                                        "observed_at": fah_cfg["observed_at"],
                                        "record_count": 1,
                                    },
                                ]
                            ),
                        },
                    },
                }
                overview_view = overview_mod.build_overview(
                    overview_payload, current_tenant_id=tenant_id, now=now_epoch
                )

                # Dashboard: Device-scoped observed installations
                source_status = "denied" if is_revoked else "ok"
                perm_state = "revoked" if is_revoked else "granted"
                sw_boinc = catalog_resolutions[tenant_key]["sw_boinc"]
                sw_fah = catalog_resolutions[tenant_key]["sw_fah"]
                sw_unrec = catalog_resolutions[tenant_key]["sw_unrecognized"]

                unrec_sightings = [
                    {
                        "kind": "snapshot",
                        "at": boinc_cfg["observed_at"],
                        "source": "boinc",
                        "source_namespace": "boinc",
                        "collector_version": boinc_cfg["collector_version"],
                        "snapshot_id": boinc_cfg["snapshot_id"],
                        "coverage": "partial",
                        "present": False,
                        "version": None,
                        "reason": "unrecognized_capability",
                    }
                ]
                boinc_sightings = [
                    {
                        "kind": "snapshot",
                        "at": boinc_cfg["observed_at"],
                        "source": "boinc",
                        "source_namespace": "boinc",
                        "collector_version": boinc_cfg["collector_version"],
                        "snapshot_id": boinc_cfg["snapshot_id"],
                        "coverage": "complete",
                        "present": True,
                        "version": boinc_cfg["software_product"]["version"],
                        "reason": None,
                    }
                ]
                fah_sightings = [
                    {
                        "kind": "snapshot",
                        "at": fah_cfg["observed_at"],
                        "source": "foldingathome",
                        "source_namespace": "foldingathome",
                        "collector_version": fah_cfg["collector_version"],
                        "snapshot_id": fah_cfg["snapshot_id"],
                        "coverage": "complete",
                        "present": True,
                        "version": fah_cfg["software_product"]["version"],
                        "reason": None,
                    }
                ]
                if is_revoked:
                    rev_at = tcfg["revocation_journey"]["obs2_at"]
                    fah_sightings.append(
                        {
                            "kind": "snapshot",
                            "at": rev_at,
                            "source": "foldingathome",
                            "source_namespace": "foldingathome",
                            "collector_version": fah_cfg["collector_version"],
                            "snapshot_id": "40000000-0000-4000-8000-000000000999",
                            "coverage": "partial",
                            "present": False,
                            "version": None,
                            "reason": "permission_revoked",
                        }
                    )

                installations_payload = {
                    "membership": {"status": "active", "tenant_id": tenant_id},
                    "device": {
                        "selection_key": tcfg["selection_key"],
                        "tenant_id": tenant_id,
                        "device_id": device_id,
                        "display_name": tcfg["device_display_name"],
                        "platform": tcfg["platform"],
                    },
                    "sources": {
                        "boinc": {
                            "status": source_status,
                            "refreshed_at": boinc_cfg["ingested_at"],
                            "expected": True,
                            "permission_state": perm_state,
                            "reason": "collection_grant_revoked" if is_revoked else None,
                        },
                        "foldingathome": {
                            "status": source_status,
                            "refreshed_at": fah_cfg["ingested_at"],
                            "expected": True,
                            "permission_state": perm_state,
                            "reason": "collection_grant_revoked" if is_revoked else None,
                        },
                    },
                    "profiles": [
                        {
                            "profile_kind": "system",
                            "profile_id": "system",
                            "label": "System profile",
                            "visibility": "denied" if is_revoked else "complete",
                        }
                    ],
                    "installations": [
                        {
                            "installation_id": boinc_cfg["installation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "profile_kind": "system",
                            "profile_id": "system",
                            "software": {
                                "name": boinc_cfg["software_product"]["title"],
                                "publisher": boinc_cfg["software_product"]["publisher_id"],
                                "bundle_id": None,
                                "purl": boinc_cfg["software_product"]["purl"],
                                "package_manager": boinc_cfg["software_product"]["package_manager"],
                            },
                            "catalog_match": {
                                "status": "matched" if sw_boinc["product_id"] else "unmatched",
                                "catalog_id": sw_boinc["product_id"],
                                "match_confidence": 1.0 if sw_boinc["product_id"] else None,
                            },
                            "sightings": boinc_sightings,
                        },
                        {
                            "installation_id": fah_cfg["installation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "profile_kind": "system",
                            "profile_id": "system",
                            "software": {
                                "name": fah_cfg["software_product"]["title"],
                                "publisher": fah_cfg["software_product"]["publisher_id"],
                                "bundle_id": None,
                                "purl": fah_cfg["software_product"]["purl"],
                                "package_manager": fah_cfg["software_product"]["package_manager"],
                            },
                            "catalog_match": {
                                "status": "unverified" if sw_fah["license_state"] == "unconfirmed" else "matched",
                                "catalog_id": sw_fah["product_id"],
                                "match_confidence": 0.9 if sw_fah["product_id"] else None,
                            },
                            "sightings": fah_sightings,
                        },
                        {
                            "installation_id": unrec["observation_id"],
                            "tenant_id": tenant_id,
                            "device_id": device_id,
                            "profile_kind": "system",
                            "profile_id": "system",
                            "software": {
                                "name": unrec["software_product"]["title"],
                                "publisher": unrec["software_product"].get("publisher_id"),
                                "bundle_id": None,
                                "purl": None,
                                "package_manager": None,
                            },
                            "catalog_match": {
                                "status": "unmatched" if sw_unrec["product_id"] is None else "unverified",
                                "catalog_id": sw_unrec["product_id"],
                                "match_confidence": None,
                            },
                            "sightings": unrec_sightings,
                        },
                    ],
                }
                installations_view = installations_mod.build_installations_list(
                    installations_payload,
                    path=f"/devices/{tcfg['selection_key']}/installations",
                    current_tenant_id=tenant_id,
                    now=now_epoch,
                    scopes={"tenant:read"},
                )

                # Dashboard: Source attribution & evidence panel
                hw_boinc = catalog_resolutions[tenant_key]["hw_boinc"]
                evidence_claims: list[dict[str, Any]] = [
                    {
                        "claim_id": f"claim-boinc-cpu-{tenant_key}",
                        "field": "cpu.cores",
                        "value": 8 if tenant_key == "tenant_a" else 16,
                        "source_id": "boinc",
                        "source_record_id": boinc_cfg["source_record_id"],
                        "observed_at": boinc_cfg["observed_at"],
                        "ingested_at": boinc_cfg["ingested_at"],
                        "recorded_at": boinc_cfg["observed_at"],
                        "confidence_tier": "evidence_backed",
                        "precision": "exact",
                        "catalog_match": {
                            "status": "resolved" if hw_boinc["catalog_id"] else "unmatched",
                            "catalog_id": hw_boinc["catalog_id"],
                            "match_confidence": "evidence_backed" if hw_boinc["catalog_id"] else "unknown",
                            "revision_status": "evidenced" if hw_boinc["catalog_id"] else "unknown",
                            "revision_label": (
                                boinc_cfg["hardware_product"]["smbios"]["board_revision"]
                                if hw_boinc["catalog_id"]
                                else None
                            ),
                            "reason": None if hw_boinc["catalog_id"] else "unresolved_catalog_match",
                        },
                        "evidence": {
                            "raw_ref_id": f"ref-synthetic-boinc-{tenant_key}",
                            "expires_at": "2026-06-01T00:00:00Z",
                            "collector_version": boinc_cfg["collector_version"],
                            "schema_version": "1.0.0",
                            "payload_sha256": f"sha256:{boinc_meta['raw_sha256']}",
                            "raw_present": True,
                        },
                    },
                    {
                        "claim_id": f"claim-fah-cpu-{tenant_key}",
                        "field": "cpu.cores",
                        "value": 8 if tenant_key == "tenant_a" else 16,
                        "source_id": "foldingathome",
                        "source_record_id": fah_cfg["source_record_id"],
                        "observed_at": (
                            None
                            if "null_observed_at_record" in tcfg
                            else fah_cfg["observed_at"]
                        ),
                        "ingested_at": fah_cfg["ingested_at"],
                        "recorded_at": fah_cfg["observed_at"],
                        "confidence_tier": "unknown",
                        "precision": "unknown",
                        "catalog_match": {
                            "status": "unmatched",
                            "catalog_id": None,
                            "match_confidence": "unknown",
                            "revision_status": "unknown",
                            "revision_label": None,
                            "reason": "unrecognized_hardware_revision",
                        },
                        "evidence": {
                            "raw_ref_id": f"ref-synthetic-fah-{tenant_key}",
                            "expires_at": "2026-06-01T00:00:00Z",
                            "collector_version": fah_cfg["collector_version"],
                            "schema_version": "1.0.0",
                            "payload_sha256": f"sha256:{fah_meta['raw_sha256']}",
                            "raw_present": True,
                        },
                    },
                ]
                evidence_payload = {
                    "membership": {
                        "status": "active",
                        "tenant_id": tenant_id,
                        "scopes": ["tenant:read"],
                    },
                    "device": {
                        "selection_key": tcfg["selection_key"],
                        "tenant_id": tenant_id,
                        "sources": {
                            "boinc": {
                                "source_kind": "boinc",
                                "source_type": "passive_rpc",
                                "status": source_status,
                                "refreshed_at": boinc_cfg["ingested_at"],
                                "expected": True,
                            },
                            "foldingathome": {
                                "source_kind": "foldingathome",
                                "source_type": "passive_websocket",
                                "status": source_status,
                                "refreshed_at": fah_cfg["ingested_at"],
                                "expected": True,
                            },
                        },
                        "claims": evidence_claims,
                    },
                }
                evidence_view = evidence_mod.build_source_evidence_panel(
                    evidence_payload,
                    path=f"/devices/{tcfg['selection_key']}/evidence/source?panel=open",
                    current_tenant_id=tenant_id,
                    now=now_epoch,
                )

                # Dashboard: Consent view
                consent_view = consent_controllers[tenant_key].view()

                tenant_views[tenant_key] = {
                    "api_observations": obs_read.document,
                    "api_installations": inst_read.document,
                    "dashboard_overview": overview_view,
                    "dashboard_installations": installations_view,
                    "dashboard_evidence": evidence_view,
                    "dashboard_consent": consent_view,
                }

            # Cross-tenant API readback checks (403 tenant mismatch & 404 non-existence parity).
            ta_cfg = tenants_cfg["tenant_a"]
            tb_cfg = tenants_cfg["tenant_b"]
            principal_b = resolver.resolve(user_tokens["tenant_b"], now=now_dt)
            cross_path_obs = obs_api.serve(
                obs_store,
                method="GET",
                path=f"/api/v1/tenants/{ta_cfg['tenant_id']}/observations",
                context=RequestContext(
                    request_id="req-e18-wp05-cross-path",
                    plane=Plane.PRIVATE_USER_DEVICE,
                    tenant_id=ta_cfg["tenant_id"],
                ),
                principal=principal_b,
                scopes=set(principal_b.scopes),
                secret=cursor_secret,
                now=now_epoch,
            )
            cross_obj_obs = obs_api.serve(
                obs_store,
                method="GET",
                path=f"/api/v1/tenants/{tb_cfg['tenant_id']}/observations/{ta_cfg['boinc']['observation_id']}",
                context=RequestContext(
                    request_id="req-e18-wp05-cross-obj",
                    plane=Plane.PRIVATE_USER_DEVICE,
                    tenant_id=tb_cfg["tenant_id"],
                ),
                principal=principal_b,
                scopes=set(principal_b.scopes),
                secret=cursor_secret,
                now=now_epoch,
            )
            cross_obj_inst = inst_api.serve(
                inst_store,
                method="GET",
                path=f"/api/v1/tenants/{tb_cfg['tenant_id']}/installations/{ta_cfg['boinc']['installation_id']}",
                context=RequestContext(
                    request_id="req-e18-wp05-cross-inst",
                    plane=Plane.PRIVATE_USER_DEVICE,
                    tenant_id=tb_cfg["tenant_id"],
                ),
                principal=principal_b,
                scopes=set(principal_b.scopes),
                cursor_secret=cursor_secret,
                now=now_epoch,
            )

            return {
                "synthetic_only": True,
                "live_accounts_used": False,
                "workload_start_counter": recorder.workload_start_counter,
                "process_launch_calls": list(recorder.launch_calls),
                "control_dispatch_calls": list(recorder.control_dispatch_calls),
                "probes": probe_results,
                "collection_gates": collection_gates,
                "revocation_outcomes": revocation_outcomes,
                "http_ingest": http_ingest_receipts,
                "pipeline_durable": {
                    "raw_count": len(durable.raw),
                    "observations_count": len(durable.observations),
                    "outbox_states": sorted(set(durable.outbox.values())),
                    "projection_states": {
                        f"{k[0]}:{k[2]}": v["state"] for k, v in durable.projections.items()
                    },
                },
                "normalizer_outputs": normalizer_outputs,
                "catalog_resolutions": catalog_resolutions,
                "hw_catalog_query_leaks": hw_query_leaks,
                "sw_catalog_query_leaks": sw_query_leaks,
                "shared_catalog_api": {
                    "hardware_status": hw_cat_resp.http_status,
                    "hardware_items": len(hw_cat_resp.document.get("items", [])),
                    "software_status": sw_cat_resp.http_status,
                    "software_items": len(sw_cat_resp.document.get("items", [])),
                },
                "cross_tenant_api_checks": {
                    "cross_path_status": cross_path_obs.http_status,
                    "cross_path_code": cross_path_obs.document.get("code"),
                    "cross_obs_obj_status": cross_obj_obs.http_status,
                    "cross_obs_obj_code": cross_obj_obs.document.get("code"),
                    "cross_inst_obj_status": cross_obj_inst.http_status,
                    "cross_inst_obj_code": cross_obj_inst.document.get("code"),
                },
                "tenant_views": tenant_views,
                "unsupported_inputs": _record_unsupported_inputs(fixture),
                "sqlite_ingested_count": sink.count(),
            }
        finally:
            sink.db.close()
