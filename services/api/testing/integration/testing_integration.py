"""Isolated offline API integration harness: read, enroll, ingest and leave flows (E13-21, UAD-E13-WP21-T01, #980).

Contract: docs/architecture/contracts/e13-21-testing-integration.md. Stdlib only, Python 3.12+.
No network, no database, no secrets: every service is the real module running in memory, keys
come from ``secrets.token_bytes`` at run time, and one fake clock drives every layer.

Every request goes through the same pipeline, and every step is recorded:
  1. identity  - the real E13-02 ``PrincipalResolver`` (bearer token -> typed principal)
  2. policy    - the real E13-03 ``AuthorizationPolicyEngine.authorize_endpoint`` when the
                 route is in the E13-01 matrix; a route outside it is recorded as "no_rule",
                 a coverage gap, never as agreement
  3. spec in   - the pinned #977 OpenAPI document: operation match, declared query keys,
                 required path parameters, X-Request-Id; a route outside it is "no_operation"
  4. service   - the real service: E13-07 enrollments, #854 ingest, E13-08 observation and
                 receipt reads, #965 devices, E13-09/E13-10 catalogs, E13-05 memberships
  5. spec out  - the status must be declared and an error body must be an E13-01 problem
                 document whose code is among the operation's examples
  6. cross     - a policy allow followed by a service 401/403 is a divergence; the two
                 membership authorities (E13-03 policy store, E13-05 membership store) must agree
Policy is enforced before the service, as a gateway would: a policy denial is answered with
the policy's problem document and the service is not called.

Where the code has no route or the layers disagree, the harness bridges only with a named
adapter and reports it; ``coverage_gaps()`` computes the full gap report from the run.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import secrets
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]   # services/api/testing/integration -> repo root
for path in (ROOT, ROOT / "packages"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from services.api.architecture.contracts import api_errors, boundaries, request_context  # noqa: E402
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal, IdentityRecord, IdentityResolutionError, InteractiveUserPrincipal, PrincipalResolver,
    PrincipalType, SigningKeyRecord, StubIdentityStore, sign_identity_token)
from services.api.auth.policy.policy_engine import AuthorizationPolicyEngine  # noqa: E402
from services.api.auth.policy.policy_models import (  # noqa: E402
    EnrollmentRecord as PolicyEnrollment, MembershipRecord as PolicyMembership, PolicyDenied, StubEnrollmentStore,
    StubMembershipStore, StubObjectStore)
from services.api.devices.resources.device_resource_service import DeviceResourceService  # noqa: E402
from services.api.enrollments.lifecycle import enrollment_lifecycle_service as enrollments  # noqa: E402
from services.api.observations.resources import observation_read_service as observation_reads  # noqa: E402
from services.api.organizations.membership import membership_service as memberships  # noqa: E402


def _load(name, relative):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    spec.loader.exec_module(module)
    return module


ingest_http = _load("testing_integration_observations_endpoint_854", "services/ingest/http/observations/observations_endpoint.py")
openapi_lint = _load("testing_integration_openapi_spec_lint_977", "services/api/openapi/spec/openapi_spec_lint.py")
hardware_api = _load("testing_integration_hardware_catalog_api", "services/api/catalog/hardware/hardware_catalog_api.py")
software_api = _load("testing_integration_software_catalog_api", "services/api/catalog/software/software_catalog_api.py")

CONTRACT_VERSION = "1.0.0"
ISSUER, AUDIENCE = "https://auth.uad.example.invalid", "uad-api"
SPEC_PATH = ROOT / "services/api/openapi/spec/openapi-v1.json"
ENVELOPE_FIXTURE = ROOT / "tests/fixtures/planning/e02/envelope.json"
#: Named adapters: each bridges one disagreement between layers and is reported as a gap.
ADAPTER_PRINCIPAL_ID = "principal_id_to_member_id"      # E13-02 "user:<subject>" vs E13-05/E13-07 member UUID
ADAPTER_RECEIPT_TIME = "receipt_received_at_to_z"       # #854 "+00:00" vs E13-08 "Z"
ADAPTER_CREDENTIAL = "collector_credential_minting"     # no route issues a collector credential after redeem
ADAPTER_INGEST_PATH = "ingest_route_to_854_batch"       # E13-01 POST .../observations served by #854 /v1/observations:batch
ADAPTER_ANONYMOUS_CATALOG = "anonymous_catalog_answered_by_harness"  # catalog serve() cannot take an anonymous caller


@dataclass
class Response:
    status: int
    body: dict
    headers: dict = field(default_factory=dict)


@dataclass
class StepRecord:
    """Everything one request went through."""
    method: str
    path: str
    template: str | None
    actor: str
    identity: str = "anonymous"           # anonymous | principal kind | denied:<reason>
    policy: str = "no_rule"               # allow | deny:<code> | no_rule | skipped
    spec_request: str = "no_operation"    # checked | no_operation | violation:<detail>
    service: str = ""
    status: int = 0
    code: str | None = None
    spec_response: str = "no_operation"   # checked | no_operation | violation:<detail>
    divergences: list = field(default_factory=list)
    adapters: list = field(default_factory=list)


class Harness:
    """Ephemeral services for two (or more) synthetic tenants under one fake clock."""

    def __init__(self, fixture, *, epoch=1_772_366_400, spec=None):
        self.fixture = fixture
        self.now = epoch                                  # seconds; every layer reads it
        self.spec = spec if spec is not None else json.loads(SPEC_PATH.read_text(encoding="utf-8"))
        self._templates = [(path, re.compile("^" + re.sub(r"{[a-z_]+}", "[^/]+", path) + "$"))
                           for path in self.spec["paths"]]
        self.keys = {"kid-harness": secrets.token_bytes(32)}
        self.cursor_secret = secrets.token_bytes(32)
        self.identity_store = StubIdentityStore()
        self.policy_members = StubMembershipStore()
        self.policy_enrollments = StubEnrollmentStore()
        self.members = {}                                 # subject_id -> {tenant_id, role, status}
        self.collectors = {}                              # credential_id -> {...}
        self.records: list[StepRecord] = []
        self.propagate_revoke_to = ("identity", "policy")  # negative controls change this
        self.propagate_leave_to = ("policy", "membership")
        tenants = fixture["tenants"]
        rows = []
        for name, tenant in tenants.items():
            for member in tenant["members"]:
                self.members[member["subject_id"]] = {"tenant_id": tenant["tenant_id"], "role": member["role"],
                                                      "status": "active", "name": member["name"]}
                self.identity_store.register(IdentityRecord(member["session_id"], PrincipalType.INTERACTIVE_USER,
                                                            tenant["tenant_id"], subject_id=member["subject_id"]))
                rows.append(self._membership_row(member["subject_id"]))
        self.membership_store = memberships.MembershipStore(rows)
        self._sync_policy_members()
        self.enrollment_store = enrollments.EnrollmentLifecycleStore([], self.membership_store)
        self.devices = DeviceResourceService(cursor_secret=self.cursor_secret)
        self._sink_dir = tempfile.TemporaryDirectory()
        self.sink = ingest_http.SqliteObservationSink(str(Path(self._sink_dir.name) / "observations.sqlite"))
        self.receipts: list[dict] = []
        self.hardware = hardware_api.HardwareCatalogStore(
            hardware_api.load_fixture(ROOT / "services/api/catalog/hardware/fixtures.json")["catalog"])
        self.software = software_api.SoftwareCatalogStore(
            software_api.load_fixture(ROOT / "services/api/catalog/software/fixtures.json")["catalog"])
        envelope = json.loads(ENVELOPE_FIXTURE.read_text())["cases"][0]["envelope"]
        self._envelope_template = envelope

    def close(self):
        self.sink.db.close()
        self._sink_dir.cleanup()

    # -------------------------------------------------------------------- time and tokens
    def clock(self):
        return datetime.fromtimestamp(self.now, tz=timezone.utc)

    def advance(self, seconds):
        self.now += seconds

    def _token(self, claims):
        claims = {"iss": ISSUER, "aud": AUDIENCE, "iat": self.now - 5, "exp": self.now + 600, **claims}
        return sign_identity_token(claims, kid="kid-harness", secret=self.keys["kid-harness"])

    def user_token(self, subject_id, scopes=None):
        member = self.members[subject_id]
        session = next(m["session_id"] for t in self.fixture["tenants"].values() for m in t["members"]
                       if m["subject_id"] == subject_id)
        role_scopes = {"owner": ["tenant:read", "tenant:write", "tenant:admin"], "admin": ["tenant:read", "tenant:write", "tenant:admin"],
                       "member": ["tenant:read"]}[member["role"]] + ["catalog:read"]
        return self._token({"principal_type": "interactive_user", "tenant_id": member["tenant_id"], "sub": subject_id,
                            "session_id": session, "auth_method": "oidc", "scopes": sorted(scopes or role_scopes)})

    def collector_token(self, credential_id):
        c = self.collectors[credential_id]
        return self._token({"principal_type": "collector_service", "tenant_id": c["tenant_id"], "device_id": c["device_id"],
                            "collector_id": c["collector_id"], "credential_id": credential_id,
                            "collector_type": c["collector_type"], "scopes": ["ingest:write", "tenant:read", "catalog:read"]})

    # -------------------------------------------------------------------- shared state
    def _membership_row(self, subject_id):
        m = self.members[subject_id]
        stamp = "2026-01-01T00:00:00Z"
        return {"tenant_id": m["tenant_id"], "member_id": subject_id, "organization_id": None, "role": m["role"],
                "status": m["status"], "display_name": m["name"], "version": 1, "effective_from": stamp,
                "effective_to": None, "updated_at": stamp}

    def _sync_policy_members(self):
        for subject_id, m in self.members.items():
            policy_role = "admin" if m["role"] in ("owner", "admin") else "member"
            self.policy_members.register(PolicyMembership(subject_id, m["tenant_id"], policy_role,
                                                          revoked=m["status"] != "active"))

    def leave(self, subject_id):
        """Leave: no route exists (E13-05 has GET and PATCH role only), so leave is a state
        transition in the shared membership, propagated to both membership authorities."""
        self.members[subject_id]["status"] = "revoked"
        if "policy" in self.propagate_leave_to:
            self._sync_policy_members()
        if "membership" in self.propagate_leave_to:
            self.membership_store.put(memberships._record(self._membership_row(subject_id)))

    def revoke_session(self, subject_id):
        """The session is revoked in the identity store; the membership stays as it is."""
        session = next(m["session_id"] for t in self.fixture["tenants"].values() for m in t["members"]
                       if m["subject_id"] == subject_id)
        self.identity_store.revoke(session)

    def demote(self, subject_id, role):
        self.members[subject_id]["role"] = role
        self._sync_policy_members()
        self.membership_store.put(memberships._record(self._membership_row(subject_id)))

    def mint_collector_credential(self, *, tenant_id, device_id, enrollment_id, collector_type):
        """No route issues a collector credential after redeem; the harness mints one and
        registers it in both the identity store and the policy enrollment store."""
        credential_id = f"cred-{enrollment_id[:8]}"
        self.collectors[credential_id] = {"tenant_id": tenant_id, "device_id": device_id, "enrollment_id": enrollment_id,
                                          "collector_id": f"collector-{enrollment_id[:8]}", "collector_type": collector_type}
        self.identity_store.register(IdentityRecord(credential_id, PrincipalType.COLLECTOR_SERVICE, tenant_id, device_id=device_id))
        self.policy_enrollments.register(PolicyEnrollment(credential_id, self.collectors[credential_id]["collector_id"],
                                                          tenant_id, device_id))
        return credential_id

    def _propagate_revoke(self, enrollment_id):
        for credential_id, c in self.collectors.items():
            if c["enrollment_id"] != enrollment_id:
                continue
            if "identity" in self.propagate_revoke_to:
                self.identity_store.revoke(credential_id)
            if "policy" in self.propagate_revoke_to:
                p = self.policy_enrollments.lookup(credential_id)
                self.policy_enrollments.register(replace(p, enrolled=False))
        self.devices.delete_enrollment(enrollment_id)

    # -------------------------------------------------------------------- the pipeline
    def request(self, method, path, *, actor="anonymous", token=None, query=None, body=None, request_id=None):
        query = dict(query or {})
        request_id = request_id or f"req-{len(self.records) + 1:04d}-integration"
        template = next((t for t, rx in self._templates if rx.match(path)), None)
        record = StepRecord(method, path, template, actor)
        self.records.append(record)
        tenant_match = re.match(r"^/api/v1/tenants/([0-9a-f-]{36})/", path)
        plane = request_context.Plane.PRIVATE_USER_DEVICE if tenant_match else request_context.Plane.SHARED_CATALOG
        context = request_context.RequestContext(request_id=request_id, plane=plane,
                                                 tenant_id=tenant_match.group(1) if tenant_match else None)
        # 1. identity
        principal = None
        if token is not None:
            try:
                principal = PrincipalResolver(expected_issuer=ISSUER, expected_audience=AUDIENCE,
                                              keyring={k: SigningKeyRecord(k, v, self.clock() - timedelta(days=1),
                                                                           self.clock() + timedelta(days=1))
                                                       for k, v in self.keys.items()},
                                              identity_store=self.identity_store).resolve(token, now=self.clock())
                record.identity = principal.principal_type.value
            except IdentityResolutionError as error:
                record.identity = f"denied:{error.audit_reason}"
                record.policy = "skipped"
                return self._finish(record, request_id, Response(error.http_status, error.to_error_envelope(request_id)),
                                    problem_code=error.error_code)
        # 2. policy
        target_device = None
        if isinstance(body, dict) and isinstance(body.get("observations"), list) and body["observations"]:
            first = body["observations"][0]
            target_device = first.get("device_id") if isinstance(first, dict) else None
        if boundaries.match_route(method, path) is not None:
            if principal is None:
                record.policy = "deny:UAD_AUTH_UNAUTHENTICATED"
                return self._finish(record, request_id, self._problem(request_id, "UAD_AUTH_UNAUTHENTICATED"))
            engine = AuthorizationPolicyEngine(object_store=StubObjectStore(), membership_store=self.policy_members,
                                               enrollment_store=self.policy_enrollments, now=self.clock())
            try:
                engine.authorize_endpoint(principal=principal, method=method, path=path, context_tenant_id=context.tenant_id,
                                          target_device_id=target_device)
                record.policy = "allow"
            except PolicyDenied as denied:
                record.policy = f"deny:{denied.code}"
                return self._finish(record, request_id, Response(denied.http_status, denied.to_problem(request_id)))
        # 3. request against the spec
        operation = self._operation(template, method)
        if operation is not None:
            record.spec_request = self._check_request(operation, template, path, query, request_id)
        # 4. service
        response = self._dispatch(record, method, path, context, principal, query, body)
        return self._finish(record, request_id, response, operation=operation)

    def _problem(self, request_id, code):
        return Response(api_errors.ERROR_CATALOG[code].http_status,
                        api_errors.build_problem_document(request_id=request_id, code=code))

    def _operation(self, template, method):
        return None if template is None else self.spec["paths"][template].get(method.lower())

    def _check_request(self, operation, template, path, query, request_id):
        params = [openapi_lint.resolve(self.spec, p) for p in operation.get("parameters", [])]
        declared = {p["name"] for p in params if p["in"] == "query"}
        required = {p["name"] for p in params if p["in"] == "query" and p.get("required")}
        problems = []
        if set(query) - declared:
            problems.append(f"undeclared query {sorted(set(query) - declared)}")
        if required - set(query):
            problems.append(f"missing required query {sorted(required - set(query))}")
        if not any(p["in"] == "header" and p["name"] == "X-Request-Id" for p in params):
            problems.append("no X-Request-Id parameter")
        return "checked" if not problems else "violation:" + "; ".join(problems)

    def _finish(self, record, request_id, response, *, operation=None, problem_code=None):
        record.status = response.status
        body = response.body
        if response.status >= 400:
            record.code = body.get("code") or (body.get("error") or {}).get("code")
        operation = operation if operation is not None else self._operation(record.template, record.method)
        if operation is not None:
            record.spec_response = self._check_response(operation, response)
        if record.policy == "allow" and response.status in (401, 403):
            record.divergences.append(f"policy allowed but service answered {response.status} {record.code}")
        return response

    def _check_response(self, operation, response):
        status = str(response.status)
        declared = status if status in operation["responses"] else (status[0] + "XX" if status[0] + "XX" in operation["responses"] else None)
        if declared is None:
            return f"violation:status {status} not declared"
        if response.status < 400:
            return "checked"
        try:
            document = api_errors.validate_problem_document(response.body).to_dict()
        except Exception:                                         # noqa: BLE001 - any non-problem body is the finding
            body = response.body
            if "schema_version" in body and isinstance(body.get("error"), dict):
                return "violation:E13-02 legacy error envelope, not an RFC 9457 problem document"
            if isinstance(body.get("error"), dict) and "detail" in body["error"]:
                return "violation:#854 error shape, not an RFC 9457 problem document"
            return "violation:error body is not an E13-01 problem document"
        examples = operation["responses"][declared]["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]
        if document["code"] not in examples:
            return f"violation:code {document['code']} not among the operation's examples"
        return "checked"

    # -------------------------------------------------------------------- services
    use_principal_adapter = True

    def _member_principal(self, record, principal):
        """E13-02 principal_id is "user:<subject>"; E13-05/E13-07 look members up by UUID."""
        if (self.use_principal_adapter and isinstance(principal, InteractiveUserPrincipal)
                and principal.principal_id.startswith("user:")):
            record.adapters.append(ADAPTER_PRINCIPAL_ID)
            return replace(principal, principal_id=principal.subject_id)
        return principal

    def _dispatch(self, record, method, path, context, principal, query, body):
        segments = path.strip("/").split("/")
        if path.startswith("/api/v1/hardware/catalog") or path.startswith("/api/v1/software/catalog"):
            api, store = (hardware_api, self.hardware) if "hardware" in path else (software_api, self.software)
            record.service = api.SERVICE
            if principal is None:          # serve() needs a principal kind; it cannot answer an anonymous caller
                record.adapters.append(ADAPTER_ANONYMOUS_CATALOG)
                return self._problem(context.request_id, "UAD_AUTH_UNAUTHENTICATED")
            r = api.serve(store, method=method, path=path, context=context,
                          principal_kind=boundaries.PrincipalKind(principal.principal_type.value), scopes=set(principal.scopes),
                          secret=self.cursor_secret, query=query, now=self.now)
            return Response(r.http_status, r.document, r.headers)
        resource = segments[4] if len(segments) > 4 else None
        if resource == "enrollments":
            record.service = "e13-07-enrollments"
            caller = self._member_principal(record, principal) if principal is not None else None
            r = enrollments.serve(self.enrollment_store, method=method, path=path, context=context,
                                  cursor_secret=self.cursor_secret, principal=caller, query=query, body=body, now=self.now)
            if r.http_status == 200 and segments[-1] == "redeem":
                self._on_redeem(context.tenant_id, r.document, body)
            if r.http_status == 200 and segments[-1] == "revoke":
                self._propagate_revoke(segments[5])
            return Response(r.http_status, r.document, r.headers)
        if resource == "memberships":
            record.service = "e13-05-memberships"
            r = memberships.serve(self.membership_store, method=method, path=path, context=context,
                                  principal=self._member_principal(record, principal) if principal is not None else None,
                                  secret=self.cursor_secret,
                                  query=query, body=body, now=self.now)
            return Response(r.http_status, r.document, r.headers)
        if resource == "observations" and method == "POST":
            record.service = "854-ingest"
            record.adapters.append(ADAPTER_INGEST_PATH)
            endpoint = ingest_http.ObservationsEndpoint(_ResolvedPrincipal(principal), self.sink, self.clock)
            headers = {"Content-Type": "application/json", "Authorization": "Bearer resolved", "X-Request-Id": context.request_id}
            r = endpoint.handle("POST", headers, json.dumps(body).encode())
            if r.status == 202:
                self._on_receipt(record, r.body)
            return Response(r.status, r.body)
        if resource == "observations":
            record.service = "e13-08-observation-reads"
            store = observation_reads.ObservationReadStore([], self.receipts)
            r = observation_reads.serve(store, method=method, path=path, context=context, principal=principal,
                                        scopes=set(principal.scopes) if principal is not None else set(),
                                        secret=self.cursor_secret, query=query, now=self.now)
            return Response(r.http_status, r.document, r.headers)
        if resource == "devices" and method == "GET":
            record.service = "965-devices"
            listing = self.devices.list_devices(context.tenant_id, now=self.now)
            return Response(listing.http_status, listing.document, listing.headers)
        record.service = "none"
        return self._problem(context.request_id, "UAD_RESOURCE_NOT_FOUND")

    def _on_redeem(self, tenant_id, document, body):
        enrollment = document["enrollment"]
        self.devices.enroll(enrollment_id=enrollment["enrollment_id"], tenant_id=tenant_id, device_id=body["device_id"],
                            display_name=f"device-{body['device_id'][:8]}")
        self.last_credential = self.mint_collector_credential(tenant_id=tenant_id, device_id=body["device_id"],
                                                              enrollment_id=enrollment["enrollment_id"],
                                                              collector_type=enrollment["collector_type"])

    def _on_receipt(self, record, body):
        receipt = dict(body["receipt"], records=body["records"])
        try:
            observation_reads.ObservationReadStore([], [receipt])
        except observation_reads.ObservationContractError:
            receipt["received_at"] = receipt["received_at"].replace("+00:00", "Z")
            record.adapters.append(ADAPTER_RECEIPT_TIME)
        self.receipts.append(receipt)
        self.last_receipt = receipt

    # -------------------------------------------------------------------- batches
    def batch(self, tenant_id, device_id, numbers, *, changed=False):
        records = []
        for n in numbers:
            env = json.loads(json.dumps(self._envelope_template))
            env.update(tenant_id=tenant_id, device_id=device_id, source_record_id=f"integration-record-{n}",
                       observation_id=str(uuid.UUID(int=n)))
            env["idempotency_key"] = ingest_http.envelope_v2.idempotency_key(tenant_id, env["source_id"], env["source_record_id"])
            if changed:
                env["raw_value"] = {**env["raw_value"], "integration_changed": True}
            records.append(env)
        self.last_batch = {"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()), "observations": records}
        return self.last_batch

    # -------------------------------------------------------------------- reports
    def policy_spec_drift(self):
        """For every E13-01 route the spec states, its scope, principals and plane must be the matrix's."""
        findings = []
        for rule in boundaries.ROUTE_RULES:
            for method, access in rule.methods.items():
                op = self.spec["paths"].get(rule.template, {}).get(method.lower())
                if op is None:
                    findings.append(f"{method} {rule.template}: in the policy matrix, not in the spec")
                    continue
                if op.get("security") != [{"uadBearer": [access.scope]}]:
                    findings.append(f"{method} {rule.template}: spec scope {op.get('security')} != policy {access.scope}")
                if op.get("x-uad-principals") != sorted(p.value for p in access.principals):
                    findings.append(f"{method} {rule.template}: spec principals differ from policy")
                if op.get("x-uad-plane") != rule.plane.value:
                    findings.append(f"{method} {rule.template}: spec plane differs from policy")
        return findings

    def credential_authority_agreement(self):
        """A revoked enrollment must be revoked in both the identity store and the policy store."""
        disagreements = []
        for credential_id in self.collectors:
            identity = self.identity_store.lookup(credential_id)
            policy = self.policy_enrollments.lookup(credential_id)
            identity_active = identity is not None and not identity.revoked
            policy_active = policy is not None and policy.enrolled
            if identity_active != policy_active:
                disagreements.append(f"{credential_id}: identity active={identity_active}, policy active={policy_active}")
        return disagreements

    def membership_authority_agreement(self):
        """The E13-03 policy store and the E13-05 membership store must say the same."""
        disagreements = []
        for subject_id, m in self.members.items():
            policy = self.policy_members.lookup(subject_id)
            service = self.membership_store.get(m["tenant_id"], subject_id)
            policy_active = policy is not None and not policy.revoked
            service_active = service is not None and service.status == "active"
            if policy_active != service_active:
                disagreements.append(f"{m['name']}: policy active={policy_active}, membership service active={service_active}")
        return disagreements

    def coverage_gaps(self):
        exercised = {(r.method, r.template or self._generic(r.path)) for r in self.records}
        spec_ops = {(m.upper(), p) for p, item in self.spec["paths"].items() for m in item if m in ("get", "post", "put", "patch", "delete")}
        return {
            "exercised_without_spec_operation": sorted(f"{m} {t}" for m, t in exercised if (m, t) not in spec_ops),
            "exercised_without_policy_rule": sorted({f"{r.method} {r.template or self._generic(r.path)}" for r in self.records
                                                     if r.policy == "no_rule"}),
            "spec_operations_not_exercised": sorted(f"{m} {t}" for m, t in spec_ops - exercised),
            "spec_response_violations": sorted({f"{r.method} {r.template}: {r.spec_response[len('violation:'):]}"
                                                for r in self.records if r.spec_response.startswith("violation:")}),
            "adapters_used": sorted({a for r in self.records for a in r.adapters}),
            "divergences": sorted({f"{r.method} {r.template or self._generic(r.path)}: {d}" for r in self.records for d in r.divergences}),
            "flows_without_route": ["leave a tenant (E13-05 has GET and PATCH role only)",
                                    "issue a collector credential after redeem (E13-07 returns no credential)"],
            "state_not_carried": self._state_not_carried(),
        }

    def _state_not_carried(self):
        """Accepted ingest that no read model reflects: computed from the run, not assumed."""
        gaps = []
        accepted = self.sink.count()
        if accepted and not observation_reads.ObservationReadStore([], self.receipts).observations():
            gaps.append("#854 accepted rows are not E13-08 observations (no normalization stage; envelope "
                        f"schema_version {self._envelope_template['schema_version']} vs E13-08 "
                        f"{observation_reads.OBSERVATION_SCHEMA_VERSION})")
        if accepted:
            statuses = {item["status"] for tenant in self.fixture["tenants"].values()
                        for item in self.devices.list_devices(tenant["tenant_id"], now=self.now).document["items"]}
            if statuses and statuses <= {"unobserved"}:
                gaps.append("#854 ingest does not update #965 device status (devices stay unobserved)")
        return gaps

    def exercised(self):
        return {(r.method, r.template or self._generic(r.path)) for r in self.records}

    @staticmethod
    def _generic(path):
        path = re.sub(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "/{id}", path)
        return path


class _ResolvedPrincipal:
    """Hands the #854 endpoint the principal the pipeline already resolved (resolver interface)."""

    def __init__(self, principal):
        self.principal = principal

    def resolve(self, token, *, now=None):
        if self.principal is None:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "missing_token")
        return self.principal


def load_fixture(path=HERE / "testing-integration-fixtures.json"):
    return json.loads(Path(path).read_text(encoding="utf-8"))


# ------------------------------------------------------------------------ journeys
def _fill(value, harness, names):
    """Replace {A}/{B}, {device:X}, {var} placeholders and "$..." directives in a step."""
    if isinstance(value, str):
        for key, tenant in harness.fixture["tenants"].items():
            value = value.replace("{" + key + "}", tenant["tenant_id"])
        for key, device in harness.fixture["devices"].items():
            value = value.replace("{device:" + key + "}", device)
        for key, captured in names.items():
            value = value.replace("{" + key + "}", str(captured))
        return value
    if isinstance(value, dict):
        if "$batch" in value:
            spec = value["$batch"]
            tenant = harness.fixture["tenants"][spec["tenant"]]["tenant_id"]
            device = harness.fixture["devices"][spec["device"]]
            batch = harness.batch(tenant, device, spec["numbers"], changed=spec.get("changed", False))
            if "batch_version" in spec:
                batch["batch_version"] = spec["batch_version"]
            return batch
        if "$var" in value:
            return names[value["$var"]]
        return {k: _fill(v, harness, names) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, harness, names) for v in value]
    return value


def run_journey(harness, journey):
    """Run the steps; returns [(step, response, record)] and the captured names."""
    names, results = {}, []
    subjects = {m["name"]: m["subject_id"] for t in harness.fixture["tenants"].values() for m in t["members"]}
    for step in journey["steps"]:
        transition = step.get("transition")
        if transition:
            if "leave" in transition:
                harness.leave(subjects[transition["leave"]])
            if "demote" in transition:
                harness.demote(subjects[transition["demote"][0]], transition["demote"][1])
            if "advance" in transition:
                harness.advance(transition["advance"])
            if "revoke_session" in transition:
                harness.revoke_session(subjects[transition["revoke_session"]])
            if "request" not in step:
                results.append((step, None, None))
                continue
        token_spec, token = step.get("token"), None
        if token_spec:
            kind, _, rest = token_spec.partition(":")
            if kind == "user":
                name, _, scopes = rest.partition(":scopes=")
                token = harness.user_token(subjects[name], scopes.split(",") if scopes else None)
            elif kind == "collector":
                token = harness.collector_token(names[rest])
        request = step["request"]
        response = harness.request(request["method"], _fill(request["path"], harness, names), actor=step.get("as", "anonymous"),
                                   token=token, query=_fill(request.get("query", {}), harness, names),
                                   body=_fill(request.get("body"), harness, names))
        for name, source in (step.get("capture", {}) if response.status < 300 else {}).items():
            names[name] = {"token": lambda: response.body["token"],
                           "enrollment": lambda: response.body["enrollment"]["enrollment_id"],
                           "credential": lambda: harness.last_credential,
                           "receipt": lambda: harness.last_receipt["receipt_id"],
                           "batch": lambda: harness.last_batch}[source]()
        results.append((step, response, harness.records[-1]))
    return results, names


def outcome(response, record):
    """The comparable outcome of one step."""
    out = {"status": response.status, "code": record.code, "identity": record.identity, "policy": record.policy,
           "spec": record.spec_response}
    body = response.body
    if response.status == 202 and "receipt" in body:
        out["counts"] = body["receipt"]["counts"]
    if response.status == 200 and "items" in body and record.service == "965-devices":
        out["devices"] = len(body["items"])
    return out


def aggregate_gaps(harnesses):
    """The gap report over several runs: "not exercised" is computed against all of them."""
    spec = harnesses[0].spec
    spec_ops = {(m.upper(), p) for p, item in spec["paths"].items() for m in item if m in ("get", "post", "put", "patch", "delete")}
    exercised = set().union(*(h.exercised() for h in harnesses))
    report = {}
    for h in harnesses:
        for key, values in h.coverage_gaps().items():
            if key != "spec_operations_not_exercised":
                report.setdefault(key, set()).update(values)
    report["spec_operations_not_exercised"] = {f"{m} {t}" for m, t in spec_ops - exercised}
    return {key: sorted(values) for key, values in sorted(report.items())}
