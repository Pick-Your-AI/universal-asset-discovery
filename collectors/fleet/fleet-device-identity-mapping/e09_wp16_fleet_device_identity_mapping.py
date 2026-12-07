"""Fleet device identity mapping engine and recorded contract replay harness.

Stdlib only (Python 3.12+). Executes zero network, socket, process, or live
host-enrollment operations. Every Fleet interaction uses an injected mock REST
transport and recorded osquery evidence:

1. Enforce Phase 1 passive-inventory gate, tenant approval, HTTPS/TLS, operator
   DNS, read-only Observer identity, and version/edition/OS/permission gates.
2. Map Fleet ``(fleet_instance_id, team_id, host_id, installation_id)``
   identities to tenant-local ``device_uuid`` strictly through either:
   - a preexisting active approved binding (survives inventory refresh), or
   - an authorized E07 enrollment exchange (issues a fresh opaque UUID v4).
3. Never trust ``hostname`` or ``hardware_serial`` alone; never collapse deleted/
   re-enrolled hosts, recycled ``host_id`` values, shared hostnames, or
   multi-server teams; isolate tenants completely.
4. Wrap verified mappings in ``schemas/observations/v1.json`` envelopes inside
   ``user_data`` only, preserving provenance and scrubbing all secrets/serials.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Protocol
import uuid


def _load_policy():
    module_name = "e09_wp16_fleet_device_identity_mapping_policy"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name(f"{module_name}.py")
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


policy = _load_policy()

SCHEMA_VERSION = policy.SCHEMA_VERSION
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

REQUIRED_TAGS = frozenset(
    {
        "approved-binding",
        "refresh-preserved",
        "authorized-enrollment",
        "e07-gate",
        "shared-name",
        "untrusted-heuristic",
        "recycled-host-id",
        "deleted-reenrolled",
        "multi-server-teams",
        "tenant-mismatch",
        "unresolved-binding",
        "enrollment-denied",
        "partial-failure",
        "edition-gate",
        "phase1-gate",
        "prohibited-write",
        "version-gate",
        "os-gate",
        "redacted-tokens",
    }
)

ALLOWED_TAGS = REQUIRED_TAGS | frozenset(
    {
        "recorded-osquery",
        "non-readonly",
        "scope-mismatch",
        "credentials-missing",
        "insecure-transport",
        "mdm",
    }
)

TOP_LEVEL_FIELDS = frozenset(
    {"schema_version", "fleet", "license", "identity_boundary", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "mapping_config",
        "servers",
        "existing_bindings",
        "enrollments",
        "expected",
        "tags",
    }
)
CASE_OPTIONAL_FIELDS = frozenset({"used_markers", "issued_uuids", "notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "error_type",
        "mapped_count",
        "preserved_count",
        "new_enrollment_count",
        "unresolved_count",
        "refused_count",
        "device_uuids",
        "mapping_statuses",
        "requests_made",
        "health_status",
        "dropped_fields",
    }
)


class IdentityFixtureError(ValueError):
    """Raised when the Fleet device identity mapping fixture violates its schema."""


class RestTransport(Protocol):
    """Injected offline mock REST transport; never opens sockets."""

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
    ) -> Mapping[str, Any]:
        ...


class MockRestTransport:
    """Deterministic FIFO mock REST transport backed by synthetic fixture queues."""

    def __init__(self, responses: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        self._queues: dict[str, list[dict[str, Any]]] = {
            key: [dict(item) for item in items] for key, items in responses.items()
        }
        self.requests: list[str] = []
        self.seen_headers: list[dict[str, str]] = []

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
    ) -> Mapping[str, Any]:
        path_and_query = url
        if "://" in url:
            path_and_query = "/" + url.split("://", 1)[1].split("/", 1)[1]
        key = f"{method.upper()} {path_and_query}"
        self.requests.append(key)
        self.seen_headers.append(dict(headers))
        queue = self._queues.get(key)
        if not queue:
            return {
                "status": 404,
                "body": {"message": f"no synthetic mock response queued for {key}"},
            }
        if len(queue) > 1:
            return queue.pop(0)
        return dict(queue[0])


@dataclass(frozen=True)
class HostMappingOutcome:
    fleet_instance_id: str
    org_id: str
    team_id: int | None
    host_id: int
    scoped_token: str
    mapping_status: str
    disposition: str
    device_uuid: str | None
    binding_id: str | None
    enrollment_id: str | None
    re_enrollment_of: str | None
    collection_target: str
    untrusted_signals_ignored: tuple[str, ...]
    osquery_evidence: dict[str, Any] | None
    detail: str


@dataclass(frozen=True)
class MappingResult:
    case_id: str
    tenant_id: str
    disposition: str
    error_type: str | None
    mapped_count: int
    preserved_count: int
    new_enrollment_count: int
    unresolved_count: int
    refused_count: int
    device_uuids: tuple[str, ...]
    mapping_statuses: tuple[str, ...]
    outcomes: tuple[HostMappingOutcome, ...]
    requests_made: tuple[str, ...]
    dropped_fields: tuple[str, ...]
    health_event: dict[str, Any]
    detail: str


def _format_request_path(path: str, query: Mapping[str, Any] | None) -> str:
    if not query:
        return path
    parts = [f"{k}={query[k]}" for k in sorted(query)]
    return f"{path}?{'&'.join(parts)}"


class FleetIdentityLedger:
    """In-memory tenant-isolated ledger implementing E07 enrollment + verified bindings."""

    MAX_UUID_ATTEMPTS = 8

    def __init__(
        self,
        *,
        tenant_id: str,
        now: str,
        existing_bindings: Sequence[Mapping[str, Any]] = (),
        enrollments: Sequence[Mapping[str, Any]] = (),
        used_markers: Sequence[str] = (),
        issued_uuids: Sequence[str] = (),
        secret: bytes = policy.DEFAULT_BINDING_SECRET,
    ) -> None:
        self.tenant_id = tenant_id
        self.now = policy.parse_utc(now)
        self._secret = secret
        self._issued_uuids: set[str] = {str(u) for u in issued_uuids}
        self._used_marker_hashes: set[str] = set()
        for raw_m in used_markers:
            text = str(raw_m)
            self._used_marker_hashes.add(
                text if text.startswith("sha256:") else policy.marker_sha256(text)
            )

        self._bindings_by_scoped: dict[tuple[str, str], dict[str, Any]] = {}
        self._all_bindings_by_coord: dict[tuple[str, int | None, int, str], list[dict[str, Any]]] = {}
        self._bindings_by_host: dict[tuple[str, str, int], list[dict[str, Any]]] = {}

        for raw_b in existing_bindings:
            b = dict(raw_b)
            b_tenant = str(b["tenant_id"])
            inst_id = str(b["fleet_instance_id"])
            team_id = b.get("team_id")
            host_id = int(b["host_id"])
            installation_id = str(b["installation_id"])
            dev_uuid = str(b["device_uuid"])
            self._issued_uuids.add(dev_uuid)
            token = policy.scoped_installation_token(
                self._secret,
                tenant_id=b_tenant,
                fleet_instance_id=inst_id,
                team_id=team_id,
                host_id=host_id,
                installation_id=installation_id,
            )
            b["scoped_token"] = token
            self._bindings_by_scoped[(b_tenant, token)] = b
            self._all_bindings_by_coord.setdefault(
                (inst_id, team_id, host_id, installation_id), []
            ).append(b)
            self._bindings_by_host.setdefault((b_tenant, inst_id, host_id), []).append(b)

        self._enrollments_by_coord: dict[tuple[str, int | None, int, str], list[dict[str, Any]]] = {}
        for raw_e in enrollments:
            e = dict(raw_e)
            coord = (
                str(e["fleet_instance_id"]),
                e.get("team_id"),
                int(e["host_id"]),
                str(e["installation_id"]),
            )
            self._enrollments_by_coord.setdefault(coord, []).append(e)

    def _issue_uuid(self, injected: str | None = None) -> str:
        if injected is not None:
            candidate = str(uuid.UUID(injected))
            if candidate in self._issued_uuids:
                raise policy.EnrollmentGateError(
                    f"injected UUID {candidate} collided with an already-issued UUID"
                )
            self._issued_uuids.add(candidate)
            return candidate
        for _ in range(self.MAX_UUID_ATTEMPTS):
            candidate = str(uuid.uuid4())
            if candidate not in self._issued_uuids:
                self._issued_uuids.add(candidate)
                return candidate
        raise policy.EnrollmentGateError("UUID generator exhausted collision attempts")

    def _validate_enrollment(
        self, enrollment: Mapping[str, Any]
    ) -> tuple[bool, str, str]:
        """Validate E07 enrollment gate. Returns (ok, disposition, detail)."""
        e_tenant = str(enrollment.get("tenant_id") or "")
        if e_tenant != self.tenant_id:
            return (
                False,
                policy.REJECTED_TENANT_MISMATCH,
                f"enrollment tenant {e_tenant!r} mismatches active tenant {self.tenant_id!r}",
            )
        role = str(enrollment.get("approver_role") or "")
        if role not in policy.ADMIN_APPROVER_ROLES:
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: approver role is not tenant owner or admin",
            )
        if enrollment.get("approval_revoked") is True:
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: approval has been revoked",
            )
        if (
            enrollment.get("collector_type") != "fleet"
            or enrollment.get("collector_version") != policy.FLEET_PIN
        ):
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: collector type or version is not approved",
            )
        preview = enrollment.get("preview_categories")
        accepted = enrollment.get("accepted_categories")
        if (
            not isinstance(preview, list)
            or not isinstance(accepted, list)
            or not preview
            or sorted(str(x) for x in preview) != sorted(str(x) for x in accepted)
        ):
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: consented categories do not match preview",
            )
        issued_at = policy.parse_utc(enrollment.get("issued_at"))
        expires_at = policy.parse_utc(enrollment.get("expires_at"))
        if issued_at is None or expires_at is None or self.now is None:
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: invalid enrollment timestamps",
            )
        ttl = (expires_at - issued_at).total_seconds()
        if not 0 < ttl <= policy.MAX_MARKER_TTL_SECONDS:
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: marker TTL outside approved 1..900s window",
            )
        if self.now < issued_at or self.now >= expires_at:
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: enrollment marker expired or not yet active",
            )
        marker = enrollment.get("marker")
        if not isinstance(marker, str) or not marker:
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: missing single-use enrollment marker",
            )
        m_hash = policy.marker_sha256(marker)
        if m_hash in self._used_marker_hashes:
            return (
                False,
                policy.REJECTED_ENROLLMENT_DENIED,
                "enrollment_denied: single-use enrollment marker already redeemed",
            )
        self._used_marker_hashes.add(m_hash)
        return True, policy.ACCEPTED, "authorized E07 enrollment verified"

    def resolve_or_enroll(
        self,
        *,
        fleet_instance_id: str,
        org_id: str,
        host: Mapping[str, Any],
        osquery_evidence: dict[str, Any] | None,
    ) -> HostMappingOutcome:
        host_id = int(host["id"])
        raw_team = host.get("team_id")
        team_id = int(raw_team) if isinstance(raw_team, int) and not isinstance(raw_team, bool) else None
        installation_id = str(host.get("installation_id") or "")
        claim_heuristic = bool(host.get("claim_heuristic_match")) or (
            host.get("match_by") in {"hostname", "hardware_serial", "serial", "mac"}
        )

        untrusted_present = tuple(
            sorted(
                sig
                for sig in policy.UNTRUSTED_IDENTITY_SIGNALS
                if sig in host and host.get(sig) not in (None, "")
            )
        )

        scoped_tok = policy.scoped_installation_token(
            self._secret,
            tenant_id=self.tenant_id,
            fleet_instance_id=fleet_instance_id,
            team_id=team_id,
            host_id=host_id,
            installation_id=installation_id or "__missing__",
        )

        def _refuse(
            disposition: str,
            status: str,
            detail: str,
            *,
            enrollment_id: str | None = None,
        ) -> HostMappingOutcome:
            return HostMappingOutcome(
                fleet_instance_id=fleet_instance_id,
                org_id=org_id,
                team_id=team_id,
                host_id=host_id,
                scoped_token=scoped_tok,
                mapping_status=status,
                disposition=disposition,
                device_uuid=None,
                binding_id=None,
                enrollment_id=enrollment_id,
                re_enrollment_of=None,
                collection_target=policy.COLLECTION_TARGET,
                untrusted_signals_ignored=untrusted_present,
                osquery_evidence=osquery_evidence,
                detail=detail,
            )

        if not installation_id:
            if claim_heuristic:
                return _refuse(
                    policy.REJECTED_UNVERIFIED_SIGNAL,
                    policy.MAPPING_REFUSED_UNTRUSTED_HEURISTIC,
                    "refused heuristic identity match based on hostname or hardware_serial without installation_id",
                )
            return _refuse(
                policy.REJECTED_UNRESOLVED_BINDING,
                policy.MAPPING_REFUSED_UNRESOLVED_BINDING,
                "missing Fleet installation_id and no verified binding",
            )

        coord = (fleet_instance_id, team_id, host_id, installation_id)

        # 1. Cross-tenant isolation check on preexisting bindings.
        for candidate_b in self._all_bindings_by_coord.get(coord, ()):
            if str(candidate_b["tenant_id"]) != self.tenant_id:
                return _refuse(
                    policy.REJECTED_TENANT_MISMATCH,
                    policy.MAPPING_REFUSED_TENANT_MISMATCH,
                    "binding belongs to a different tenant; cross-tenant identity resolution refused",
                )

        # 2. Preexisting active approved link in the current tenant survives refresh.
        existing = self._bindings_by_scoped.get((self.tenant_id, scoped_tok))
        if existing is not None:
            status = str(existing.get("status") or "")
            if status == "active":
                return HostMappingOutcome(
                    fleet_instance_id=fleet_instance_id,
                    org_id=org_id,
                    team_id=team_id,
                    host_id=host_id,
                    scoped_token=scoped_tok,
                    mapping_status=policy.MAPPING_PRESERVED_APPROVED,
                    disposition=policy.ACCEPTED,
                    device_uuid=str(existing["device_uuid"]),
                    binding_id=str(existing["binding_id"]),
                    enrollment_id=existing.get("enrollment_id"),
                    re_enrollment_of=existing.get("re_enrollment_of"),
                    collection_target=policy.COLLECTION_TARGET,
                    untrusted_signals_ignored=untrusted_present,
                    osquery_evidence=osquery_evidence,
                    detail="preexisting approved binding preserved across refresh",
                )
            if status == "pending":
                return _refuse(
                    policy.REJECTED_UNRESOLVED_BINDING,
                    policy.MAPPING_REFUSED_UNRESOLVED_BINDING,
                    "binding is pending approval and cannot resolve to a device_uuid",
                )

        # 3. Check for recycled host_id or retired installation in this Fleet instance.
        prior_for_host_id = self._bindings_by_host.get((self.tenant_id, fleet_instance_id, host_id), [])
        recycled_host_id = any(
            str(b["installation_id"]) != installation_id or str(b.get("status")) in {"retired", "revoked"}
            for b in prior_for_host_id
        )

        # 4. Heuristic-only refusal when no approved link or E07 enrollment exists.
        enroll_candidates = self._enrollments_by_coord.get(coord, [])
        if not enroll_candidates:
            if claim_heuristic:
                return _refuse(
                    policy.REJECTED_UNVERIFIED_SIGNAL,
                    policy.MAPPING_REFUSED_UNTRUSTED_HEURISTIC,
                    "never trust hostname or hardware serial alone without authorized enrollment or verified binding",
                )
            if recycled_host_id:
                return _refuse(
                    policy.REJECTED_UNRESOLVED_BINDING,
                    policy.MAPPING_REFUSED_UNRESOLVED_BINDING,
                    f"recycled Fleet host_id {host_id} has no authorized E07 enrollment",
                )
            return _refuse(
                policy.REJECTED_UNRESOLVED_BINDING,
                policy.MAPPING_REFUSED_UNRESOLVED_BINDING,
                f"no verified binding or E07 enrollment for host_id {host_id}",
            )

        # 5. E07 Authorized Enrollment Gate.
        enrollment = enroll_candidates[0]
        ok, disp, detail = self._validate_enrollment(enrollment)
        if not ok:
            mapped_status = (
                policy.MAPPING_REFUSED_TENANT_MISMATCH
                if disp == policy.REJECTED_TENANT_MISMATCH
                else policy.MAPPING_REFUSED_ENROLLMENT_DENIED
            )
            return _refuse(
                disp,
                mapped_status,
                detail,
                enrollment_id=str(enrollment.get("enrollment_id") or "") or None,
            )

        try:
            new_uuid = self._issue_uuid(enrollment.get("injected_device_uuid"))
        except policy.EnrollmentGateError as exc:
            return _refuse(
                policy.REJECTED_ENROLLMENT_DENIED,
                policy.MAPPING_REFUSED_ENROLLMENT_DENIED,
                exc.detail,
                enrollment_id=str(enrollment.get("enrollment_id") or "") or None,
            )

        re_enrollment_of = enrollment.get("re_enrollment_of")
        is_reenroll = recycled_host_id or (re_enrollment_of is not None)
        mapping_status = (
            policy.MAPPING_RE_ENROLLED_NEW_UUID if is_reenroll else policy.MAPPING_NEWLY_ENROLLED
        )
        binding_id = f"bind-{fleet_instance_id}-{team_id if team_id is not None else 'none'}-{host_id}-{scoped_tok[:8]}"
        new_binding = {
            "binding_id": binding_id,
            "tenant_id": self.tenant_id,
            "fleet_instance_id": fleet_instance_id,
            "team_id": team_id,
            "host_id": host_id,
            "installation_id": installation_id,
            "device_uuid": new_uuid,
            "approval_id": str(enrollment["approval_id"]),
            "approved_by": str(enrollment["approved_by"]),
            "enrollment_id": str(enrollment["enrollment_id"]),
            "re_enrollment_of": str(re_enrollment_of) if re_enrollment_of is not None else None,
            "status": "active",
            "scoped_token": scoped_tok,
        }
        self._bindings_by_scoped[(self.tenant_id, scoped_tok)] = new_binding
        self._all_bindings_by_coord.setdefault(coord, []).append(new_binding)
        self._bindings_by_host.setdefault((self.tenant_id, fleet_instance_id, host_id), []).append(
            new_binding
        )

        return HostMappingOutcome(
            fleet_instance_id=fleet_instance_id,
            org_id=org_id,
            team_id=team_id,
            host_id=host_id,
            scoped_token=scoped_tok,
            mapping_status=mapping_status,
            disposition=policy.ACCEPTED,
            device_uuid=new_uuid,
            binding_id=binding_id,
            enrollment_id=str(enrollment["enrollment_id"]),
            re_enrollment_of=str(re_enrollment_of) if re_enrollment_of is not None else None,
            collection_target=policy.COLLECTION_TARGET,
            untrusted_signals_ignored=untrusted_present,
            osquery_evidence=osquery_evidence,
            detail=(
                "recycled or re-enrolled host mapped to distinct new device_uuid via E07 enrollment"
                if is_reenroll
                else "new Fleet installation mapped to tenant-local device_uuid via E07 enrollment"
            ),
        )


def _extract_hosts_from_response(
    path: str, body: Mapping[str, Any]
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if path == "/api/v1/fleet/hosts":
        hosts = body.get("hosts")
        if not isinstance(hosts, list):
            return None, "GET /api/v1/fleet/hosts response missing 'hosts' array"
        return [dict(h) for h in hosts if isinstance(h, Mapping)], None
    if re.fullmatch(r"/api/v1/fleet/hosts/\d+", path):
        host = body.get("host")
        if not isinstance(host, Mapping):
            return None, f"GET {path} response missing 'host' object"
        return [dict(host)], None
    return [], None


def _collect_sensitive_dropped(host: Mapping[str, Any]) -> list[str]:
    _, dropped = policy.scrub_mapping(host)
    return list(dropped)


class FleetIdentityMapper:
    """Offline Phase 2 Fleet device identity mapper over mock REST + recorded osquery."""

    def __init__(
        self,
        mapping_config: policy.MappingConfig,
        ledger: FleetIdentityLedger,
    ) -> None:
        self.mapping_config = mapping_config
        self.ledger = ledger

    def execute(
        self,
        case_id: str,
        servers: Sequence[Mapping[str, Any]],
    ) -> MappingResult:
        all_secrets: list[str] = []
        fleet_instance_ids: list[str] = []
        for srv in servers:
            cfg = srv.get("config") or {}
            if cfg.get("fleet_instance_id"):
                fleet_instance_ids.append(str(cfg["fleet_instance_id"]))
            if isinstance(cfg.get("token"), str) and cfg["token"]:
                all_secrets.append(cfg["token"])
        for e_list in self.ledger._enrollments_by_coord.values():
            for e in e_list:
                if isinstance(e.get("marker"), str) and e["marker"]:
                    all_secrets.append(e["marker"])

        requests_made: list[str] = []
        dropped_fields: set[str] = set()

        def _fail_result(
            disposition: str,
            detail: str,
            *,
            outcomes: Sequence[HostMappingOutcome] = (),
        ) -> MappingResult:
            typed_err = policy.build_typed_error(
                disposition, detail, extra_secrets=all_secrets
            )
            health = policy.build_health_event(
                case_id=case_id,
                tenant_id=self.mapping_config.tenant_id,
                fleet_instance_ids=fleet_instance_ids,
                disposition=disposition,
                detail=typed_err.detail,
                error_type=type(typed_err).__name__,
                mapped_count=sum(1 for o in outcomes if o.device_uuid is not None),
                unresolved_count=sum(
                    1
                    for o in outcomes
                    if o.mapping_status == policy.MAPPING_REFUSED_UNRESOLVED_BINDING
                ),
                refused_count=sum(1 for o in outcomes if o.device_uuid is None),
                extra_secrets=all_secrets,
                extra_redacted_fields=sorted(dropped_fields),
            )
            return MappingResult(
                case_id=case_id,
                tenant_id=self.mapping_config.tenant_id,
                disposition=disposition,
                error_type=type(typed_err).__name__,
                mapped_count=health["mapped_count"],
                preserved_count=sum(
                    1
                    for o in outcomes
                    if o.mapping_status == policy.MAPPING_PRESERVED_APPROVED
                ),
                new_enrollment_count=sum(
                    1
                    for o in outcomes
                    if o.mapping_status
                    in {policy.MAPPING_NEWLY_ENROLLED, policy.MAPPING_RE_ENROLLED_NEW_UUID}
                ),
                unresolved_count=health["unresolved_count"],
                refused_count=health["refused_count"],
                device_uuids=tuple(
                    o.device_uuid for o in outcomes if o.device_uuid is not None
                ),
                mapping_statuses=tuple(o.mapping_status for o in outcomes),
                outcomes=tuple(outcomes),
                requests_made=tuple(requests_made),
                dropped_fields=tuple(sorted(dropped_fields)),
                health_event=health,
                detail=health["detail"],
            )

        cfg_dec = policy.validate_mapping_config(self.mapping_config)
        if not cfg_dec.allowed:
            return _fail_result(cfg_dec.disposition, cfg_dec.detail)

        if not servers:
            return _fail_result(
                policy.REJECTED_INVALID_REQUEST, "at least one Fleet server entry is required"
            )

        outcomes: list[HostMappingOutcome] = []

        for srv in servers:
            raw_cfg = srv["config"]
            server_cfg = policy.ServerConfig(
                fleet_instance_id=str(raw_cfg.get("fleet_instance_id") or ""),
                org_id=str(raw_cfg.get("org_id") or ""),
                base_url=str(raw_cfg.get("base_url") or ""),
                expected_edition=raw_cfg.get("expected_edition"),
                allowed_team_ids=tuple(raw_cfg.get("allowed_team_ids") or ()),
                team_scope_required=bool(raw_cfg.get("team_scope_required", False)),
                tls_verify=bool(raw_cfg.get("tls_verify", True)),
                operator_dns_resolved=bool(raw_cfg.get("operator_dns_resolved", True)),
                token=raw_cfg.get("token"),
            )
            srv_dec = policy.validate_server_config(server_cfg)
            if not srv_dec.allowed:
                return _fail_result(srv_dec.disposition, srv_dec.detail, outcomes=outcomes)

            operations = srv.get("operations") or []
            if not operations:
                return _fail_result(
                    policy.REJECTED_INVALID_REQUEST,
                    f"server {server_cfg.fleet_instance_id}: operations must be non-empty",
                    outcomes=outcomes,
                )

            validated_ops: list[tuple[str, dict[str, Any] | None]] = []
            for op in operations:
                method = str(op.get("method") or "")
                path = str(op.get("path") or "")
                query = dict(op["query"]) if isinstance(op.get("query"), Mapping) else None
                host_os = str(op["host_os"]) if isinstance(op.get("host_os"), str) else None
                req_dec = policy.evaluate_request(method, path, query, host_os=host_os)
                if not req_dec.allowed:
                    return _fail_result(req_dec.disposition, req_dec.detail, outcomes=outcomes)
                if query and "team_id" in query and server_cfg.allowed_team_ids:
                    raw_tid = query["team_id"]
                    if isinstance(raw_tid, bool) or not isinstance(raw_tid, int):
                        return _fail_result(
                            policy.REJECTED_INVALID_REQUEST,
                            "team_id query parameter must be an integer",
                            outcomes=outcomes,
                        )
                    if raw_tid not in server_cfg.allowed_team_ids:
                        return _fail_result(
                            policy.REJECTED_ORG_SCOPE,
                            f"team_id {raw_tid} is outside server allowed_team_ids",
                            outcomes=outcomes,
                        )
                validated_ops.append((path, query))

            transport = MockRestTransport(srv.get("responses") or {})
            headers = {
                "Authorization": f"Bearer {server_cfg.token}",
                "Accept": "application/json",
            }

            # Handshake: /version and /me
            v_resp = transport.request(
                policy.READ_ONLY_METHOD,
                f"{server_cfg.base_url.rstrip('/')}/api/v1/fleet/version",
                headers,
            )
            requests_made.extend(
                f"{server_cfg.fleet_instance_id}:{r}" for r in transport.requests[-1:]
            )
            if v_resp.get("fault") == "tls_error":
                return _fail_result(
                    policy.REJECTED_TLS_ERROR,
                    str(v_resp.get("detail", "TLS verification failed")),
                    outcomes=outcomes,
                )
            if v_resp.get("status") != 200 or not isinstance(v_resp.get("body"), Mapping):
                status = v_resp.get("status")
                disp = (
                    policy.REJECTED_AUTH
                    if status == 401
                    else policy.REJECTED_UNEXPECTED_RESULT
                )
                return _fail_result(
                    disp,
                    f"version handshake failed with status {status}",
                    outcomes=outcomes,
                )

            m_resp = transport.request(
                policy.READ_ONLY_METHOD,
                f"{server_cfg.base_url.rstrip('/')}/api/v1/fleet/me",
                headers,
            )
            requests_made.extend(
                f"{server_cfg.fleet_instance_id}:{r}" for r in transport.requests[-1:]
            )
            if m_resp.get("status") != 200 or not isinstance(m_resp.get("body"), Mapping):
                status = m_resp.get("status")
                disp = (
                    policy.REJECTED_AUTH
                    if status == 401
                    else policy.REJECTED_UNEXPECTED_RESULT
                )
                return _fail_result(
                    disp,
                    f"/me handshake failed with status {status}",
                    outcomes=outcomes,
                )

            hs = policy.evaluate_handshake(
                self.mapping_config, server_cfg, v_resp["body"], m_resp["body"]
            )
            if hs.disposition != policy.ACCEPTED:
                return _fail_result(hs.disposition, hs.detail, outcomes=outcomes)

            # Validate optional recorded osquery evidence per server/host
            osquery_by_host: dict[int, dict[str, Any]] = {}
            default_osq: dict[str, Any] | None = None
            for raw_ev in srv.get("osquery_evidence") or ():
                ev_host_os = str(raw_ev.get("host_os") or "")
                proj_ev, ev_dropped, ev_disp, ev_detail = policy.validate_osquery_evidence(
                    raw_ev, host_os=ev_host_os
                )
                dropped_fields.update(ev_dropped)
                if ev_disp is not None or proj_ev is None:
                    return _fail_result(
                        ev_disp or policy.NOT_YET_VERIFIED,
                        ev_detail or "recorded osquery evidence failed validation",
                        outcomes=outcomes,
                    )
                if "host_id" in raw_ev and raw_ev["host_id"] is not None:
                    osquery_by_host[int(raw_ev["host_id"])] = proj_ev
                else:
                    default_osq = proj_ev

            for path, query in validated_ops:
                if query and "team_id" in query and hs.edition == "free":
                    return _fail_result(
                        policy.REJECTED_EDITION_GATED,
                        "team_id filtering requires Fleet Premium",
                        outcomes=outcomes,
                    )
                if (
                    query
                    and "team_id" in query
                    and hs.allowed_team_ids is not None
                    and int(query["team_id"]) not in hs.allowed_team_ids
                ):
                    return _fail_result(
                        policy.REJECTED_ORG_SCOPE,
                        f"team_id {query['team_id']} is outside token team scope",
                        outcomes=outcomes,
                    )
                if path == "/api/v1/fleet/teams" and hs.edition == "free":
                    return _fail_result(
                        policy.REJECTED_EDITION_GATED,
                        "/api/v1/fleet/teams requires Fleet Premium",
                        outcomes=outcomes,
                    )

                req_path = _format_request_path(path, query)
                resp = transport.request(
                    policy.READ_ONLY_METHOD,
                    f"{server_cfg.base_url.rstrip('/')}{req_path}",
                    headers,
                )
                requests_made.extend(
                    f"{server_cfg.fleet_instance_id}:{r}" for r in transport.requests[-1:]
                )
                status = resp.get("status")
                if status in policy.REDIRECT_STATUS_CODES or resp.get("fault") == "redirect":
                    return _fail_result(
                        policy.REJECTED_REDIRECT,
                        f"redirect response refused on {req_path}",
                        outcomes=outcomes,
                    )
                if status == 401:
                    return _fail_result(policy.REJECTED_AUTH, f"HTTP 401 on {req_path}", outcomes=outcomes)
                if status == 402:
                    return _fail_result(
                        policy.REJECTED_EDITION_GATED,
                        f"HTTP 402 edition gated on {req_path}",
                        outcomes=outcomes,
                    )
                if status == 403:
                    return _fail_result(
                        policy.REJECTED_PERMISSION,
                        f"HTTP 403 permission denied on {req_path}",
                        outcomes=outcomes,
                    )
                if status != 200 or not isinstance(resp.get("body"), Mapping):
                    return _fail_result(
                        policy.REJECTED_UNEXPECTED_RESULT,
                        f"unexpected response {status} on {req_path}",
                        outcomes=outcomes,
                    )

                hosts, parse_err = _extract_hosts_from_response(path, resp["body"])
                if parse_err is not None or hosts is None:
                    return _fail_result(
                        policy.REJECTED_UNEXPECTED_RESULT,
                        parse_err or "malformed hosts payload",
                        outcomes=outcomes,
                    )

                for host in hosts:
                    dropped_fields.update(_collect_sensitive_dropped(host))
                    raw_id = host.get("id")
                    if isinstance(raw_id, bool) or not isinstance(raw_id, int):
                        return _fail_result(
                            policy.REJECTED_INVALID_REQUEST,
                            "host record missing integer 'id'",
                            outcomes=outcomes,
                        )
                    h_team = host.get("team_id")
                    if (
                        hs.allowed_team_ids is not None
                        and h_team is not None
                        and int(h_team) not in hs.allowed_team_ids
                    ):
                        return _fail_result(
                            policy.REJECTED_ORG_SCOPE,
                            f"returned host {raw_id} team_id {h_team} outside token scope",
                            outcomes=outcomes,
                        )
                    outcome = self.ledger.resolve_or_enroll(
                        fleet_instance_id=server_cfg.fleet_instance_id,
                        org_id=server_cfg.org_id,
                        host=host,
                        osquery_evidence=osquery_by_host.get(raw_id, default_osq),
                    )
                    outcomes.append(outcome)

        if not outcomes:
            return _fail_result(
                policy.REJECTED_UNRESOLVED_BINDING,
                "no Fleet hosts returned for identity mapping",
            )

        mapped_count = sum(1 for o in outcomes if o.device_uuid is not None)
        preserved_count = sum(
            1 for o in outcomes if o.mapping_status == policy.MAPPING_PRESERVED_APPROVED
        )
        new_enrollment_count = sum(
            1
            for o in outcomes
            if o.mapping_status
            in {policy.MAPPING_NEWLY_ENROLLED, policy.MAPPING_RE_ENROLLED_NEW_UUID}
        )
        unresolved_count = sum(
            1
            for o in outcomes
            if o.mapping_status == policy.MAPPING_REFUSED_UNRESOLVED_BINDING
        )
        refused_count = sum(1 for o in outcomes if o.device_uuid is None)

        if refused_count == 0:
            final_disposition = policy.ACCEPTED
            err_type: str | None = None
            detail = (
                f"mapped {mapped_count} Fleet installation(s) "
                f"({preserved_count} preserved, {new_enrollment_count} newly enrolled)"
            )
        elif mapped_count > 0:
            final_disposition = policy.ACCEPTED_PARTIAL
            first_refusal = next(o for o in outcomes if o.device_uuid is None)
            typed_err = policy.build_typed_error(
                first_refusal.disposition,
                first_refusal.detail,
                extra_secrets=all_secrets,
            )
            err_type = type(typed_err).__name__
            detail = (
                f"partial mapping: {mapped_count} mapped, {refused_count} refused "
                f"({first_refusal.disposition})"
            )
        else:
            first_refusal = outcomes[0]
            return _fail_result(
                first_refusal.disposition,
                first_refusal.detail,
                outcomes=outcomes,
            )

        health = policy.build_health_event(
            case_id=case_id,
            tenant_id=self.mapping_config.tenant_id,
            fleet_instance_ids=fleet_instance_ids,
            disposition=final_disposition,
            detail=detail,
            error_type=err_type,
            mapped_count=mapped_count,
            unresolved_count=unresolved_count,
            refused_count=refused_count,
            extra_secrets=all_secrets,
            extra_redacted_fields=sorted(dropped_fields),
        )
        return MappingResult(
            case_id=case_id,
            tenant_id=self.mapping_config.tenant_id,
            disposition=final_disposition,
            error_type=err_type,
            mapped_count=mapped_count,
            preserved_count=preserved_count,
            new_enrollment_count=new_enrollment_count,
            unresolved_count=unresolved_count,
            refused_count=refused_count,
            device_uuids=tuple(
                o.device_uuid for o in outcomes if o.device_uuid is not None
            ),
            mapping_statuses=tuple(o.mapping_status for o in outcomes),
            outcomes=tuple(outcomes),
            requests_made=tuple(requests_made),
            dropped_fields=tuple(sorted(dropped_fields)),
            health_event=health,
            detail=health["detail"],
        )


def build_observations(
    result: MappingResult,
    *,
    source_id: str,
    observed_at: str,
    ingested_at: str,
    observation_id_prefix: str = "40000000-0000-4000-8000-",
    collector_version: str = "fleet-device-identity-mapping-1",
) -> list[dict[str, Any]]:
    """Wrap verified user_data identity mappings in ``schemas/observations/v1.json`` envelopes."""
    if result.disposition not in {policy.ACCEPTED, policy.ACCEPTED_PARTIAL}:
        raise IdentityFixtureError(f"case {result.case_id}: no accepted mappings to observe")
    if not policy.is_valid_uuid(source_id):
        raise IdentityFixtureError("source_id must be a lowercase UUID")

    envelopes: list[dict[str, Any]] = []
    mapped_outcomes = [o for o in result.outcomes if o.device_uuid is not None]
    for index, outcome in enumerate(mapped_outcomes):
        obs_id = f"{observation_id_prefix}{index + 1:012x}"
        if not policy.is_valid_uuid(obs_id):
            raise IdentityFixtureError(f"generated observation_id {obs_id!r} is not a UUID")
        team_part = "none" if outcome.team_id is None else str(outcome.team_id)
        is_partial = result.disposition == policy.ACCEPTED_PARTIAL or bool(
            outcome.untrusted_signals_ignored
        )
        quality_state = "partial" if result.disposition == policy.ACCEPTED_PARTIAL else "observed"
        reasons = [result.detail] if quality_state == "partial" else []
        envelopes.append(
            {
                "source_id": source_id,
                "source_record_id": (
                    f"fleet:identity:{outcome.fleet_instance_id}:{team_part}:"
                    f"{outcome.host_id}:{outcome.scoped_token[:16]}"
                ),
                "device_id": outcome.device_uuid,
                "observation_id": obs_id,
                "observed_at": observed_at,
                "ingested_at": ingested_at,
                "schema_version": "1.0.0",
                "collector_version": collector_version,
                "raw_value": {
                    "fleet_instance_id": outcome.fleet_instance_id,
                    "org_id": outcome.org_id,
                    "team_id": outcome.team_id,
                    "host_id": outcome.host_id,
                    "scoped_token": outcome.scoped_token,
                    "mapping_status": outcome.mapping_status,
                    "untrusted_signals_ignored": list(outcome.untrusted_signals_ignored),
                },
                "normalized_value": {
                    "collection_target": policy.COLLECTION_TARGET,
                    "tenant_id": result.tenant_id,
                    "fleet_instance_id": outcome.fleet_instance_id,
                    "team_id": outcome.team_id,
                    "host_id": outcome.host_id,
                    "device_uuid": outcome.device_uuid,
                    "binding_id": outcome.binding_id,
                    "enrollment_id": outcome.enrollment_id,
                    "re_enrollment_of": outcome.re_enrollment_of,
                    "mapping_status": outcome.mapping_status,
                },
                "catalog_id": None,
                "match_confidence": None,
                "quality": {
                    "state": quality_state,
                    "reasons": reasons,
                },
            }
        )
        del is_partial
    return envelopes


def _fail(where: str, message: str) -> None:
    raise IdentityFixtureError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(where, "expected JSON object")
    return value


def _string_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        _fail(where, "expected list of strings")
    return list(value)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate ``fleet-device-identity-mapping.json``; fail closed on drift."""
    fixture = _mapping(document, "fixture")
    keys = set(fixture)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")

    fleet = _mapping(fixture["fleet"], "fleet")
    if set(fleet) != {"pin", "commit", "docs_url", "osquery_pin"}:
        _fail("fleet", "expected exactly pin, commit, docs_url, and osquery_pin")
    if fleet["pin"] != policy.FLEET_PIN:
        _fail("fleet.pin", f"expected {policy.FLEET_PIN!r}")
    if fleet["commit"] != policy.FLEET_COMMIT:
        _fail("fleet.commit", f"expected {policy.FLEET_COMMIT!r}")
    if fleet["docs_url"] != policy.FLEET_DOCS_URL:
        _fail("fleet.docs_url", f"expected {policy.FLEET_DOCS_URL!r}")
    if fleet["osquery_pin"] != policy.OSQUERY_PIN:
        _fail("fleet.osquery_pin", f"expected {policy.OSQUERY_PIN!r}")

    lic = _mapping(fixture["license"], "license")
    if set(lic) != {"expression", "selected_route", "vendored_upstream_source"}:
        _fail("license", "expected expression, selected_route, and vendored_upstream_source")
    if lic["expression"] != policy.UPSTREAM_LICENSE_EXPRESSION:
        _fail("license.expression", f"expected {policy.UPSTREAM_LICENSE_EXPRESSION!r}")
    if lic["selected_route"] is not None:
        _fail("license.selected_route", "expected null")
    if lic["vendored_upstream_source"] is not False:
        _fail("license.vendored_upstream_source", "expected false")

    boundary = _mapping(fixture["identity_boundary"], "identity_boundary")
    if (
        boundary.get("trust_hostname_alone") is not False
        or boundary.get("trust_hardware_serial_alone") is not False
    ):
        _fail("identity_boundary", "hostname and hardware_serial alone must never be trusted")
    if boundary.get("e07_enrollment_gate_required") is not True:
        _fail("identity_boundary", "E07 enrollment gate must be required")
    if boundary.get("collection_target") != policy.COLLECTION_TARGET:
        _fail("identity_boundary", "collection_target must be 'user_data'")

    cases = fixture["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for idx, raw in enumerate(cases):
        where = f"cases[{idx}]"
        case = _mapping(raw, where)
        c_keys = set(case)
        missing_c = CASE_REQUIRED_FIELDS - c_keys
        if missing_c:
            _fail(where, f"missing required fields: {sorted(missing_c)}")
        extra_c = c_keys - CASE_REQUIRED_FIELDS - CASE_OPTIONAL_FIELDS
        if extra_c:
            _fail(where, f"unknown fields: {sorted(extra_c)}")

        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            _fail(f"{where}.id", "expected kebab-case id")
        if cid in seen_ids:
            _fail(where, f"duplicate case id {cid!r}")
        seen_ids.add(cid)

        _mapping(case["mapping_config"], f"{where}.mapping_config")
        if not isinstance(case["servers"], list) or not case["servers"]:
            _fail(f"{where}.servers", "expected non-empty servers list")
        if not isinstance(case["existing_bindings"], list):
            _fail(f"{where}.existing_bindings", "expected list")
        if not isinstance(case["enrollments"], list):
            _fail(f"{where}.enrollments", "expected list")

        tags = _string_list(case["tags"], f"{where}.tags")
        for tag in tags:
            if tag not in ALLOWED_TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        seen_tags.update(tags)

        exp = _mapping(case["expected"], f"{where}.expected")
        if set(exp) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if exp["disposition"] not in policy.DISPOSITIONS:
            _fail(f"{where}.expected.disposition", "unsupported disposition")
        for ms in _string_list(exp["mapping_statuses"], f"{where}.expected.mapping_statuses"):
            if ms not in policy.MAPPING_STATUSES:
                _fail(f"{where}.expected.mapping_statuses", f"unsupported mapping status {ms!r}")
        _string_list(exp["device_uuids"], f"{where}.expected.device_uuids")
        _string_list(exp["requests_made"], f"{where}.expected.requests_made")
        _string_list(exp["dropped_fields"], f"{where}.expected.dropped_fields")

    missing_tags = REQUIRED_TAGS - seen_tags
    if missing_tags:
        _fail("cases", f"missing required replay coverage tags: {sorted(missing_tags)}")
    return dict(fixture)


def load_fixture(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise IdentityFixtureError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IdentityFixtureError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def collect(case: Mapping[str, Any]) -> MappingResult:
    """Execute a single fixture case offline."""
    raw_mc = case["mapping_config"]
    mc = policy.MappingConfig(
        tenant_id=str(raw_mc.get("tenant_id") or ""),
        passive_inventory_gate_passed=bool(raw_mc.get("passive_inventory_gate_passed", True)),
        tenant_approved=bool(raw_mc.get("tenant_approved", True)),
        allow_hostname_alone=bool(raw_mc.get("allow_hostname_alone", False)),
        allow_serial_alone=bool(raw_mc.get("allow_serial_alone", False)),
        now=str(raw_mc.get("now") or "2026-01-01T00:00:00Z"),
    )
    ledger = FleetIdentityLedger(
        tenant_id=mc.tenant_id,
        now=mc.now,
        existing_bindings=case["existing_bindings"],
        enrollments=case["enrollments"],
        used_markers=case.get("used_markers") or (),
        issued_uuids=case.get("issued_uuids") or (),
    )
    return FleetIdentityMapper(mc, ledger).execute(str(case["id"]), case["servers"])


def replay(fixture: Mapping[str, Any]) -> tuple[MappingResult, ...]:
    return tuple(collect(case) for case in fixture["cases"])


def render_boundary_table() -> str:
    lines = [
        "| id | method | path | editions | host OS | permission | phase | gates |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for op in policy.APPROVED_OPERATIONS:
        lines.append(
            f"| `{op.id}` | `{op.method}` | `{op.path_template}` | "
            f"{', '.join(sorted(op.editions))} | {', '.join(sorted(op.host_oses))} | "
            f"{op.permission} | {op.phase} | {', '.join(op.gates) or 'none'} |"
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    lines = [
        "| case | disposition | error type | mapped | preserved | new | unresolved | refused | health |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | `{exp['disposition']}` | `{exp['error_type'] or 'none'}` | "
            f"{exp['mapped_count']} | {exp['preserved_count']} | {exp['new_enrollment_count']} | "
            f"{exp['unresolved_count']} | {exp['refused_count']} | `{exp['health_status']}` |"
        )
    return "\n".join(lines)
