"""Tests for collector ingestion authentication (#855). Synthetic data only.

Enrollments are made with the real #498 EnrollmentService (approve, marker,
redeem); assertions are real #913 signed tokens. Signing key bytes are made
at run time with secrets.token_bytes and never written anywhere; the fixture
names keys by kid only.
"""
from datetime import datetime, timedelta
import importlib.util
import io
import json
from pathlib import Path
import secrets
import sys
import tempfile

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "collector_ingest_auth.py"


def load_module(source=None, name="collector_ingest_auth"):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module   # dataclasses look the module up by name
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(MODULE)
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


auth = load_module()
ROOT = auth.ROOT
from services.api.auth.identity import SigningKeyRecord, sign_identity_token  # noqa: E402

FIXTURE_PATH = ROOT / "tests/fixtures/uad/e12/auth/collector/collector-auth-cases.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text())
BASE = datetime.fromisoformat(FIXTURE["base_time"])
NAMES = FIXTURE["names"]
KEYS = {kid: secrets.token_bytes(32) for kid in ("kid-active", "kid-other-bytes")}   # run-time only

_spec = importlib.util.spec_from_file_location("device_enrollment_498", ROOT / "schemas/user-data/device-enrollment/device_enrollment.py")
enrollment_498 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(enrollment_498)


def at(offset):
    return BASE + timedelta(seconds=offset)


def name(value):
    return NAMES[value[1:]] if isinstance(value, str) and value.startswith("@") else value


class World:
    """One enrollment service, credential store and authenticator, built from the fixture."""

    def __init__(self, module=auth):
        self.module = module
        roles = {(NAMES[e["tenant"]], NAMES[e["admin"]]): "admin" for e in FIXTURE["enrollments"]}
        self.next_devices, self.markers = [], 0
        self.enrollments = enrollment_498.EnrollmentService(roles, self._marker, lambda: self.next_devices.pop(0))
        self.store = module.CollectorCredentialStore(self.enrollments)
        for e in FIXTURE["enrollments"]:
            self.enroll(e["enrollment"], e["tenant"], e["admin"], e["device"], e["collector"], e["at"])
        for c in FIXTURE["credentials"]:
            self.store.issue(c["credential"], NAMES[c["tenant"]], c["enrollment"], c["scopes"], at(c["at"]), c["ttl"])
        keyring = {"kid-active": SigningKeyRecord("kid-active", KEYS["kid-active"], at(-86400), at(86400))}
        self.authenticator = module.CollectorIngestAuthenticator(
            store=self.store, keyring=keyring, expected_issuer=FIXTURE["issuer"], expected_audience=FIXTURE["audience"])

    def _marker(self):
        self.markers += 1
        return f"fake-enrollment-marker-{self.markers:04d}"

    def enroll(self, enrollment_id, tenant, admin, device, collector, offset, previous=None):
        tenant, admin, approval = NAMES[tenant], NAMES[admin], f"ap-{enrollment_id}"
        categories = ["hardware_inventory", "software_inventory"]
        self.enrollments.create_approval(tenant, approval, admin, [{"type": collector["type"], "versions": [collector["version"]]}],
                                         categories, at(offset + 600).isoformat(), at(offset).isoformat())
        if previous:
            self.enrollments.set_re_enrollment(tenant, approval, previous)
        marker = self.enrollments.issue_marker(tenant, approval)
        self.next_devices.append(NAMES[device])
        return self.enrollments.redeem(tenant, marker, collector, categories, enrollment_id, at(offset + 60).isoformat())

    def apply(self, step):
        op = step["op"]
        if op == "store_failure":
            self.store.fail_lookup = True
        elif op == "revoke":
            self.store.revoke(step["credential"], at(step["at"]))
        elif op == "enrollment_status":
            self.enrollments.set_status(NAMES[step["tenant"]], step["enrollment"], step["status"], "fixture", at(step["at"]).isoformat())
        elif op == "issue":
            self.store.issue(step["credential"], NAMES[step["tenant"]], step["enrollment"], step["scopes"], at(step["at"]), step["ttl"])
        elif op == "rotate":
            self.store.rotate(step["old"], step["new"], at(step["at"]), step["overlap"], step["ttl"])
        elif op == "re_enroll":
            self.enrollments.set_status(NAMES[step["tenant"]], step["old"], "revoked", "fixture", at(step["at"]).isoformat())
            old = self.enrollments._enrollment(NAMES[step["tenant"]], step["old"])
            self.enroll(step["new"], step["tenant"], step["admin"], step["device"], old["collector"], step["at"] + 10, previous=step["old"])
        else:
            raise AssertionError(f"unknown setup op {op}")

    def assertion(self, case):
        base = FIXTURE["baseline_assertion"]
        claims = {k: name(v) for k, v in {**base["claims"], **case.get("claims", {})}.items() if v is not None}
        claims.update(iss=FIXTURE["issuer"], aud=FIXTURE["audience"],
                      iat=int(at(claims["iat"]).timestamp()), exp=int(at(claims["exp"]).timestamp()))
        kid = case.get("kid", base["kid"])
        return sign_identity_token(claims, kid=kid, secret=KEYS[case.get("sign_with", "kid-active")])


def run_case(case, module=auth):
    """Returns (outcome dict, world, assertion string or None)."""
    world = World(module)
    for step in case.get("setup", []):
        world.apply(step)
    token = None if case.get("no_token") else world.assertion(case)
    header = f"Bearer {token}" if token else ""
    principal, denial = world.authenticator.authenticate(header, now=BASE, request_id=f"req-{case['name']}")
    if principal is not None:
        return {"outcome": "accepted", "tenant_id": principal.tenant_id, "device_id": principal.device_id}, world, token
    status, envelope = denial
    return {"outcome": "denied", "http_status": status, "code": envelope["error"]["code"],
            "audit_reason": world.authenticator.audit[-1]["reason"], "envelope": envelope}, world, token


def mismatches(case, module=auth):
    result, _, _ = run_case(case, module)
    expect = {k: name(v) for k, v in case["expect"].items()}
    return {k: (result.get(k), v) for k, v in expect.items() if result.get(k) != v}


# --- fixture rules (ST01) ----------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_case_has_an_explicit_expected_outcome():
    assert FIXTURE["synthetic"] is True
    names = [c["name"] for c in FIXTURE["cases"]]
    assert len(names) == len(set(names))
    for case in FIXTURE["cases"]:
        expect = case.get("expect")
        assert expect and expect.get("outcome") in ("accepted", "denied"), case["name"]
        assert case.get("change"), case["name"]
        if expect["outcome"] == "denied":
            assert {"http_status", "code", "audit_reason"} <= set(expect), case["name"]
        else:
            assert {"tenant_id", "device_id"} <= set(expect), case["name"]


def test_fixture_holds_no_key_material():
    text = FIXTURE_PATH.read_text()
    for key_bytes in KEYS.values():
        assert key_bytes.hex() not in text
    assert not any(k in json.dumps(FIXTURE) for k in ('"secret"', '"token"', '"password"', "BEGIN "))


def test_fixture_covers_the_required_scenarios():
    names = {c["name"] for c in FIXTURE["cases"]}
    required = {"expired-assertion", "rotation-overlap-old-accepted", "rotation-overlap-new-accepted", "wrong-device-claim",
                "revoked-enrollment", "revoked-credential", "wrong-tenant-claim", "cross-tenant-device-own-tenant"}
    assert required <= names, required - names


# --- every case gives its expected outcome -----------------------------------------------------------
@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
def test_case(case):
    assert mismatches(case) == {}


def test_every_401_has_the_same_generic_envelope_and_no_identifying_detail():
    envelopes = []
    for case in FIXTURE["cases"]:
        result, world, token = run_case(case)
        if result["outcome"] != "denied":
            continue
        envelope = dict(result["envelope"], request_id="-")
        if result["http_status"] == 401:
            envelopes.append(json.dumps(envelope, sort_keys=True))
        text = json.dumps(envelope)
        for leak in [result["audit_reason"], *NAMES.values(), "cred-", "kid-"] + ([token] if token else []):
            assert leak not in text, (case["name"], leak)
    assert len(set(envelopes)) == 1, set(envelopes)
    assert json.loads(envelopes[0])["error"] == {
        "code": "UAD_AUTH_UNAUTHENTICATED", "category": "authentication", "http_status": 401,
        "message": "Authentication credentials are missing or invalid.", "retryable": False, "details": {}}


def test_audit_log_has_the_reason_but_never_the_assertion_or_key_bytes():
    for case in FIXTURE["cases"]:
        result, world, token = run_case(case)
        log = json.dumps(world.authenticator.audit + world.store.log)
        if result["outcome"] == "denied":
            assert result["audit_reason"] in log
        if token:
            assert token not in log and token.split(".")[2] not in log
        for key_bytes in KEYS.values():
            assert key_bytes.hex() not in log


def test_principal_tenant_and_device_are_the_enrollments():
    case = next(c for c in FIXTURE["cases"] if c["name"] == "re-enrollment-new-credential-new-device")
    result, world, _ = run_case(case)
    record = world.enrollments._enrollment(NAMES["tenant_a"], "enr-a2")
    assert (result["tenant_id"], result["device_id"]) == (record["tenant_id"], record["device_id"])
    assert record["re_enrollment_of"] == "enr-a"
    assert not hasattr(world.store.credentials["cred-a3"], "device_id")   # the binding is never copied


# --- administrative refusals --------------------------------------------------------------------------
def test_administrative_refusals():
    world = World()
    tenant = NAMES["tenant_a"]
    refusals = {}

    def refused(label, call):
        try:
            call()
        except auth.CredentialError:
            refusals[label] = "CredentialError"

    refused("credential-lifetime-over-cap", lambda: world.store.issue("c1", tenant, "enr-a", ["ingest:write"], BASE, auth.MAX_CREDENTIAL_TTL_SECONDS + 1))
    refused("scope-not-grantable", lambda: world.store.issue("c2", tenant, "enr-a", ["catalog:write"], BASE, 600))
    refused("rotation-overlap-over-cap", lambda: world.store.rotate("cred-a", "c3", BASE, auth.MAX_ROTATION_OVERLAP_SECONDS + 1, 600))
    world.store.rotate("cred-a", "c4", BASE, 60, 600)
    refused("rotate-a-retired-credential", lambda: world.store.rotate("cred-a", "c5", BASE, 60, 600))
    world.enrollments.set_status(tenant, "enr-a", "suspended", "fixture", BASE.isoformat())
    refused("credential-for-suspended-enrollment", lambda: world.store.issue("c6", tenant, "enr-a", ["ingest:write"], BASE, 600))
    assert refusals == {r["name"]: r["expect"] for r in FIXTURE["administrative_refusals"]}
    with pytest.raises(auth.CredentialError):   # another tenant's enrollment is unknown, not borrowed
        world.store.issue("c8", tenant, "enr-b", ["ingest:write"], BASE, 600)


# --- the #854 endpoint, unchanged, with this resolver -------------------------------------------------
def test_plugs_into_the_854_observations_endpoint_and_writes_nothing_on_denial():
    spec = importlib.util.spec_from_file_location("observations_endpoint_855", ROOT / "services/ingest/http/observations/observations_endpoint.py")
    endpoint_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(endpoint_module)
    body = json.dumps({"batch_version": "1.0.0", "batch_id": "00000000-0000-4000-8000-0000000b0855", "observations": []}).encode()
    by_name = {c["name"]: c for c in FIXTURE["cases"]}
    for name_, status in (("revoked-enrollment", 401), ("cross-tenant-device-own-tenant", 401), ("expired-assertion", 401),
                          ("wrong-device-claim", 401), ("missing-ingest-scope", 403), ("baseline-accepted", 400)):
        world = World()
        for step in by_name[name_].get("setup", []):
            world.apply(step)
        with tempfile.TemporaryDirectory() as tmp:
            sink = endpoint_module.SqliteObservationSink(str(Path(tmp) / "obs.sqlite"))
            endpoint = endpoint_module.ObservationsEndpoint(world.authenticator, sink, lambda: BASE)
            headers = {"Content-Type": "application/json", "Authorization": f"Bearer {world.assertion(by_name[name_])}"}
            response = endpoint.handle("POST", headers, body)
            assert response.status == status, (name_, response.body)
            assert sink.count() == 0
            sink.db.close()
        if status != 400:   # 400 = authenticated, then refused for the empty batch
            assert response.body["error"]["code"] in ("UAD_AUTH_UNAUTHENTICATED", "UAD_AUTH_FORBIDDEN")


# --- negative controls: each check, removed, lets its case through -------------------------------------
MUTATIONS = [
    ('        if enrollment["status"] != ACTIVE_ENROLLMENT:\n', '        if False:\n', ["revoked-enrollment", "suspended-enrollment", "re-enrollment-old-credential"]),
    ('        if (principal.expires_at - principal.issued_at).total_seconds() > MAX_ASSERTION_TTL_SECONDS:   # 3\n',
     '        if False:\n', ["assertion-lifetime-too-long"]),
    ('        if not principal.scopes <= credential.scopes:', '        if False:', ["scope-exceeds-grant"]),
    ('        if credential.retire_at is not None and now >= credential.retire_at:\n', '        if False:\n',
     ["rotation-old-retire-instant", "rotation-revoking-new-does-not-revive-old"]),
    ('        if now >= credential.expires_at:\n', '        if False:\n', ["expired-credential"]),
    ('        if credential.revoked_at is not None and credential.revoked_at <= now:\n', '        if False:\n', ["revoked-credential", "rotation-new-revoked"]),
    ('        if enrollment["collector"].get("type") != principal.collector_type:', '        if False:', ["collector-type-mismatch"]),
    ('        if principal.issued_at > now + skew:', '        if False:', ["assertion-issued-in-future"]),
    ('        if now < credential.not_before or principal.issued_at < credential.not_before - skew:', '        if False:',
     ["assertion-older-than-credential"]),
]


@pytest.mark.parametrize("old, new, flipped", MUTATIONS, ids=[m[2][0] for m in MUTATIONS])
def test_negative_control_removing_a_check_breaks_its_cases(old, new, flipped):
    source = MODULE.read_text()
    assert source.count(old) == 1, old
    mutant = load_module(source.replace(old, new), name="collector_ingest_auth_mutant")
    by_name = {c["name"]: c for c in FIXTURE["cases"]}
    for case_name in flipped:
        assert mismatches(by_name[case_name], mutant) != {}, case_name


def test_unique_module_names():
    for filename in ("collector_ingest_auth.py", "test_ingest_auth_collector.py"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert found == [HERE / filename], found


def test_contract_lists_every_case_and_the_path_mapping():
    contract = (ROOT / "docs/architecture/contracts/e12-03-auth-collector.md").read_text()
    assert "`tests/contracts/uad/e12/auth/collector/`" in contract
    for case in FIXTURE["cases"]:
        assert f"`{case['name']}`" in contract, case["name"]
