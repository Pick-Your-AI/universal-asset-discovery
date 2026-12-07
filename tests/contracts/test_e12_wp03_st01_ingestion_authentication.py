"""Contract tests for UAD-E12-WP03-T01-ST01 (#875): offline ingestion authentication fixtures.

Exercises every synthetic case, administrative refusal, boundary negative control,
and check-removal negative control in ``tests/fixtures/uad/e12/auth/collector/``
against the parent T01 module (``services/ingest/auth/collector/collector_ingest_auth.py``).
100% offline, Python stdlib-only, synthetic data only.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import importlib.util
import json
from pathlib import Path
import secrets
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import SigningKeyRecord, sign_identity_token  # noqa: E402


def _load_module(path: Path, name: str, *, source: str | None = None):
    """Load a module via spec_from_file_location with sys.modules registered first."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(path)
        exec(compile(source, str(path), "exec"), module.__dict__)
    return module


AUTH_PATH = ROOT / "services/ingest/auth/collector/collector_ingest_auth.py"
ENROLLMENT_PATH = ROOT / "schemas/user-data/device-enrollment/device_enrollment.py"
ENDPOINT_PATH = ROOT / "services/ingest/http/observations/observations_endpoint.py"

auth_mod = _load_module(AUTH_PATH, "collector_ingest_auth_st01")
enrollment_mod = _load_module(ENROLLMENT_PATH, "device_enrollment_st01")
endpoint_mod = _load_module(ENDPOINT_PATH, "observations_endpoint_st01")

FIXTURE_DIR = ROOT / "tests/fixtures/uad/e12/auth/collector"
CASES_PATH = FIXTURE_DIR / "collector-auth-cases.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"

CASES_FIXTURE = json.loads(CASES_PATH.read_text(encoding="utf-8"))
NEGATIVE_CONTROLS = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))

BASE_TIME = datetime.fromisoformat(CASES_FIXTURE["base_time"])
NAMES = CASES_FIXTURE["names"]
RUNTIME_KEYS = {
    "kid-active": secrets.token_bytes(32),
    "kid-other-bytes": secrets.token_bytes(32),
}


def _at(offset_seconds: int) -> datetime:
    return BASE_TIME + timedelta(seconds=offset_seconds)


def _resolve_name(value):
    if isinstance(value, str) and value.startswith("@"):
        return NAMES[value[1:]]
    return value


class SyntheticAuthHarness:
    """Builds an isolated enrollment service, credential store, and authenticator from fixtures."""

    def __init__(self, module=auth_mod):
        self.module = module
        roles = {
            (NAMES[e["tenant"]], NAMES[e["admin"]]): "admin"
            for e in CASES_FIXTURE["enrollments"]
        }
        self._next_devices: list[str] = []
        self._marker_seq = 0
        self.enrollments = enrollment_mod.EnrollmentService(
            roles,
            self._next_marker,
            lambda: self._next_devices.pop(0),
        )
        self.store = module.CollectorCredentialStore(self.enrollments)
        for e in CASES_FIXTURE["enrollments"]:
            self.enroll(
                e["enrollment"],
                e["tenant"],
                e["admin"],
                e["device"],
                e["collector"],
                e["at"],
            )
        for c in CASES_FIXTURE["credentials"]:
            self.store.issue(
                c["credential"],
                NAMES[c["tenant"]],
                c["enrollment"],
                c["scopes"],
                _at(c["at"]),
                c["ttl"],
            )
        keyring = {
            "kid-active": SigningKeyRecord(
                "kid-active",
                RUNTIME_KEYS["kid-active"],
                _at(-86400),
                _at(86400),
            )
        }
        self.authenticator = module.CollectorIngestAuthenticator(
            store=self.store,
            keyring=keyring,
            expected_issuer=CASES_FIXTURE["issuer"],
            expected_audience=CASES_FIXTURE["audience"],
        )

    def _next_marker(self) -> str:
        self._marker_seq += 1
        return f"synthetic-enrollment-marker-{self._marker_seq:04d}"

    def enroll(self, enrollment_id, tenant_key, admin_key, device_key, collector, offset, previous=None):
        tenant = NAMES[tenant_key]
        admin = NAMES[admin_key]
        approval = f"ap-{enrollment_id}"
        categories = ["hardware_inventory", "software_inventory"]
        self.enrollments.create_approval(
            tenant,
            approval,
            admin,
            [{"type": collector["type"], "versions": [collector["version"]]}],
            categories,
            _at(offset + 600).isoformat(),
            _at(offset).isoformat(),
        )
        if previous:
            self.enrollments.set_re_enrollment(tenant, approval, previous)
        marker = self.enrollments.issue_marker(tenant, approval)
        self._next_devices.append(NAMES[device_key])
        return self.enrollments.redeem(
            tenant,
            marker,
            collector,
            categories,
            enrollment_id,
            _at(offset + 60).isoformat(),
        )

    def apply(self, step: dict) -> None:
        op = step["op"]
        if op == "store_failure":
            self.store.fail_lookup = True
        elif op == "revoke":
            self.store.revoke(step["credential"], _at(step["at"]))
        elif op == "enrollment_status":
            self.enrollments.set_status(
                NAMES[step["tenant"]],
                step["enrollment"],
                step["status"],
                "synthetic-fixture",
                _at(step["at"]).isoformat(),
            )
        elif op == "issue":
            self.store.issue(
                step["credential"],
                NAMES[step["tenant"]],
                step["enrollment"],
                step["scopes"],
                _at(step["at"]),
                step["ttl"],
            )
        elif op == "rotate":
            self.store.rotate(
                step["old"],
                step["new"],
                _at(step["at"]),
                step["overlap"],
                step["ttl"],
            )
        elif op == "re_enroll":
            self.enrollments.set_status(
                NAMES[step["tenant"]],
                step["old"],
                "revoked",
                "synthetic-fixture",
                _at(step["at"]).isoformat(),
            )
            old_record = self.enrollments._enrollment(NAMES[step["tenant"]], step["old"])
            self.enroll(
                step["new"],
                step["tenant"],
                step["admin"],
                step["device"],
                old_record["collector"],
                step["at"] + 10,
                previous=step["old"],
            )
        else:
            raise AssertionError(f"Unknown setup operation: {op}")

    def sign_case_token(self, case: dict) -> str:
        base = CASES_FIXTURE["baseline_assertion"]
        merged = {**base["claims"], **case.get("claims", {})}
        claims = {k: _resolve_name(v) for k, v in merged.items() if v is not None}
        claims["iss"] = CASES_FIXTURE["issuer"]
        claims["aud"] = CASES_FIXTURE["audience"]
        claims["iat"] = int(_at(claims["iat"]).timestamp())
        claims["exp"] = int(_at(claims["exp"]).timestamp())
        kid = case.get("kid", base["kid"])
        secret = RUNTIME_KEYS[case.get("sign_with", "kid-active")]
        return sign_identity_token(claims, kid=kid, secret=secret)


def _execute_case(case: dict, module=auth_mod) -> tuple[dict, SyntheticAuthHarness, str | None]:
    harness = SyntheticAuthHarness(module)
    for step in case.get("setup", []):
        harness.apply(step)
    token = None if case.get("no_token") else harness.sign_case_token(case)
    header = f"Bearer {token}" if token else ""
    principal, denial = harness.authenticator.authenticate(
        header,
        now=BASE_TIME,
        request_id=f"req-synthetic-{case['name']}",
    )
    if principal is not None:
        return (
            {
                "outcome": "accepted",
                "tenant_id": principal.tenant_id,
                "device_id": principal.device_id,
            },
            harness,
            token,
        )
    status, envelope = denial
    return (
        {
            "outcome": "denied",
            "http_status": status,
            "code": envelope["error"]["code"],
            "audit_reason": harness.authenticator.audit[-1]["reason"],
            "envelope": envelope,
        },
        harness,
        token,
    )


def _find_mismatches(case: dict, module=auth_mod) -> dict:
    actual, _, _ = _execute_case(case, module)
    expected = {k: _resolve_name(v) for k, v in case["expect"].items()}
    return {k: (actual.get(k), v) for k, v in expected.items() if actual.get(k) != v}


# --- ST01 fixture inventory, synthetic labels, and safety checks ---


def test_st01_fixture_files_exist_and_are_labeled_synthetic() -> None:
    assert CASES_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()
    assert CASES_FIXTURE["synthetic"] is True
    assert NEGATIVE_CONTROLS["synthetic"] is True
    assert "synthetic" in CASES_FIXTURE["note"].lower()
    assert "synthetic" in NEGATIVE_CONTROLS["note"].lower()
    assert CASES_FIXTURE["issuer"].endswith(".invalid")


def test_st01_fixtures_contain_no_secrets_or_key_bytes() -> None:
    for path, parsed in ((CASES_PATH, CASES_FIXTURE), (NEGATIVE_CONTROLS_PATH, NEGATIVE_CONTROLS)):
        raw = path.read_text(encoding="utf-8")
        for key_bytes in RUNTIME_KEYS.values():
            assert key_bytes.hex() not in raw
        dumped = json.dumps(parsed)
        for forbidden in ('"secret"', '"token"', '"password"', "BEGIN "):
            assert forbidden not in dumped, (path.name, forbidden)


def test_every_case_has_unique_name_and_explicit_expected_outcome() -> None:
    names = [c["name"] for c in CASES_FIXTURE["cases"]]
    assert len(names) == len(set(names))
    for case in CASES_FIXTURE["cases"]:
        assert case.get("change"), case["name"]
        expect = case.get("expect")
        assert expect and expect.get("outcome") in ("accepted", "denied"), case["name"]
        if expect["outcome"] == "accepted":
            assert {"tenant_id", "device_id"} <= set(expect), case["name"]
        else:
            assert {"http_status", "code", "audit_reason"} <= set(expect), case["name"]


def test_st01_required_scenario_groups_present() -> None:
    names = {c["name"] for c in CASES_FIXTURE["cases"]}
    short_lived = {
        "expired-assertion",
        "expired-assertion-within-skew",
        "assertion-lifetime-too-long",
        "assertion-at-lifetime-cap",
        "assertion-issued-in-future",
        "expired-credential",
        "assertion-older-than-credential",
    }
    rotation_overlap = {
        "rotation-overlap-old-accepted",
        "rotation-overlap-new-accepted",
        "rotation-old-last-second",
        "rotation-old-retire-instant",
        "rotation-revoking-new-does-not-revive-old",
        "rotation-new-revoked",
    }
    wrong_device_and_tenant = {
        "wrong-device-claim",
        "wrong-tenant-claim",
        "cross-tenant-device-own-tenant",
        "cross-tenant-device-foreign-tenant",
        "re-enrollment-old-credential",
        "re-enrollment-new-credential-old-device",
        "re-enrollment-new-credential-new-device",
    }
    required = short_lived | rotation_overlap | wrong_device_and_tenant
    assert required <= names, sorted(required - names)


# --- Execute every case against parent T01 module ---


@pytest.mark.parametrize("case", CASES_FIXTURE["cases"], ids=lambda c: c["name"])
def test_fixture_case_against_t01_authenticator(case: dict) -> None:
    assert _find_mismatches(case) == {}


def test_all_401_responses_share_generic_envelope_without_leaks() -> None:
    envelopes = set()
    for case in CASES_FIXTURE["cases"]:
        result, _, token = _execute_case(case)
        if result["outcome"] != "denied":
            continue
        envelope = dict(result["envelope"], request_id="-")
        serialized = json.dumps(envelope, sort_keys=True)
        if result["http_status"] == 401:
            envelopes.add(serialized)
        forbidden = [result["audit_reason"], *NAMES.values(), "cred-", "kid-"]
        if token:
            forbidden.append(token)
        for detail in forbidden:
            assert detail not in serialized, (case["name"], detail)
    assert len(envelopes) == 1
    expected_error = {
        "code": "UAD_AUTH_UNAUTHENTICATED",
        "category": "authentication",
        "http_status": 401,
        "message": "Authentication credentials are missing or invalid.",
        "retryable": False,
        "details": {},
    }
    assert json.loads(next(iter(envelopes)))["error"] == expected_error


def test_audit_log_records_reason_without_assertion_or_keys() -> None:
    for case in CASES_FIXTURE["cases"]:
        result, harness, token = _execute_case(case)
        audit_text = json.dumps(harness.authenticator.audit + harness.store.log)
        if result["outcome"] == "denied":
            assert result["audit_reason"] in audit_text
        if token:
            assert token not in audit_text
            assert token.split(".")[2] not in audit_text
        for key_bytes in RUNTIME_KEYS.values():
            assert key_bytes.hex() not in audit_text


def test_enrollment_is_sole_authority_for_tenant_and_device() -> None:
    case = next(
        c for c in CASES_FIXTURE["cases"] if c["name"] == "re-enrollment-new-credential-new-device"
    )
    result, harness, _ = _execute_case(case)
    record = harness.enrollments._enrollment(NAMES["tenant_a"], "enr-a2")
    assert (result["tenant_id"], result["device_id"]) == (record["tenant_id"], record["device_id"])
    assert not hasattr(harness.store.credentials["cred-a3"], "device_id")


# --- Administrative refusals and negative controls ---


def test_administrative_refusals_from_fixture() -> None:
    harness = SyntheticAuthHarness()
    tenant = NAMES["tenant_a"]
    observed: dict[str, str] = {}

    def _expect_refusal(label: str, action) -> None:
        with pytest.raises(auth_mod.CredentialError):
            action()
        observed[label] = "CredentialError"

    _expect_refusal(
        "credential-lifetime-over-cap",
        lambda: harness.store.issue(
            "cred-synth-1", tenant, "enr-a", ["ingest:write"], BASE_TIME, auth_mod.MAX_CREDENTIAL_TTL_SECONDS + 1
        ),
    )
    _expect_refusal(
        "scope-not-grantable",
        lambda: harness.store.issue("cred-synth-2", tenant, "enr-a", ["catalog:write"], BASE_TIME, 600),
    )
    _expect_refusal(
        "rotation-overlap-over-cap",
        lambda: harness.store.rotate(
            "cred-a", "cred-synth-3", BASE_TIME, auth_mod.MAX_ROTATION_OVERLAP_SECONDS + 1, 600
        ),
    )
    harness.store.rotate("cred-a", "cred-synth-4", BASE_TIME, 60, 600)
    _expect_refusal(
        "rotate-a-retired-credential",
        lambda: harness.store.rotate("cred-a", "cred-synth-5", BASE_TIME, 60, 600),
    )
    harness.enrollments.set_status(tenant, "enr-a", "suspended", "synthetic-fixture", BASE_TIME.isoformat())
    _expect_refusal(
        "credential-for-suspended-enrollment",
        lambda: harness.store.issue("cred-synth-6", tenant, "enr-a", ["ingest:write"], BASE_TIME, 600),
    )
    assert observed == {r["name"]: r["expect"] for r in CASES_FIXTURE["administrative_refusals"]}


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS["mutation_controls"],
    ids=lambda m: m["name"],
)
def test_negative_control_mutation_flips_affected_cases(control: dict) -> None:
    source = AUTH_PATH.read_text(encoding="utf-8")
    target = control["target_snippet"]
    replacement = control["replacement_snippet"]
    assert source.count(target) == 1, control["name"]
    mutant = _load_module(
        AUTH_PATH,
        f"collector_ingest_auth_mutant_{control['name'].replace('-', '_')}",
        source=source.replace(target, replacement),
    )
    cases_by_name = {c["name"]: c for c in CASES_FIXTURE["cases"]}
    for case_name in control["affected_cases"]:
        assert _find_mismatches(cases_by_name[case_name], mutant) != {}, (
            control["name"],
            case_name,
        )


@pytest.mark.parametrize(
    "control",
    NEGATIVE_CONTROLS["boundary_negative_controls"],
    ids=lambda c: c["name"],
)
def test_boundary_negative_controls(control: dict) -> None:
    harness = SyntheticAuthHarness()
    tenant_a = NAMES["tenant_a"]
    op = control["op"]

    if op == "issue_foreign_enrollment":
        with pytest.raises(auth_mod.CredentialError):
            harness.store.issue("cred-synth-foreign", tenant_a, "enr-b", ["ingest:write"], BASE_TIME, 600)
    elif op == "rotate_revoked_credential":
        harness.store.revoke("cred-a", _at(-10))
        with pytest.raises(auth_mod.CredentialError):
            harness.store.rotate("cred-a", "cred-synth-rot-revoked", BASE_TIME, 60, 600)
    elif op == "rotate_expired_credential":
        harness.store.issue("cred-synth-exp", tenant_a, "enr-a", ["ingest:write"], _at(-600), 300)
        with pytest.raises(auth_mod.CredentialError):
            harness.store.rotate("cred-synth-exp", "cred-synth-rot-exp", BASE_TIME, 60, 600)
    elif op == "rotate_zero_overlap":
        harness.store.rotate("cred-a", "cred-a-zero", BASE_TIME, 0, 600)
        old_token = harness.sign_case_token({"claims": {"credential_id": "cred-a"}})
        new_token = harness.sign_case_token({"claims": {"credential_id": "cred-a-zero"}})
        old_principal, old_denial = harness.authenticator.authenticate(
            f"Bearer {old_token}",
            now=BASE_TIME,
            request_id="req-synthetic-zero-old",
        )
        assert old_principal is None and old_denial is not None
        assert harness.authenticator.audit[-1]["reason"] == control["expect"]["old_audit_reason"]
        new_principal, new_denial = harness.authenticator.authenticate(
            f"Bearer {new_token}",
            now=BASE_TIME,
            request_id="req-synthetic-zero-new",
        )
        assert new_denial is None and new_principal is not None
        assert (new_principal.tenant_id, new_principal.device_id) == (tenant_a, NAMES["device_a"])
    else:
        raise AssertionError(f"Unknown boundary negative control op: {op}")


def test_observations_endpoint_writes_nothing_on_auth_denial() -> None:
    body = json.dumps(
        {
            "batch_version": "1.0.0",
            "batch_id": "00000000-0000-4000-8000-0000000b0875",
            "observations": [],
        }
    ).encode("utf-8")
    cases_by_name = {c["name"]: c for c in CASES_FIXTURE["cases"]}
    checks = (
        ("expired-assertion", 401),
        ("wrong-device-claim", 401),
        ("cross-tenant-device-own-tenant", 401),
        ("revoked-enrollment", 401),
        ("rotation-old-retire-instant", 401),
        ("missing-ingest-scope", 403),
    )
    for case_name, expected_status in checks:
        harness = SyntheticAuthHarness()
        case = cases_by_name[case_name]
        for step in case.get("setup", []):
            harness.apply(step)
        with tempfile.TemporaryDirectory() as tmp:
            sink = endpoint_mod.SqliteObservationSink(str(Path(tmp) / "obs-synthetic.sqlite"))
            try:
                endpoint = endpoint_mod.ObservationsEndpoint(harness.authenticator, sink, lambda: BASE_TIME)
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {harness.sign_case_token(case)}",
                }
                response = endpoint.handle("POST", headers, body)
                assert response.status == expected_status, (case_name, response.body)
                assert sink.count() == 0
            finally:
                sink.db.close()


def test_contract_document_matches_every_fixture_case() -> None:
    contract = (ROOT / "docs/architecture/contracts/e12-03-auth-collector.md").read_text(encoding="utf-8")
    for case in CASES_FIXTURE["cases"]:
        assert f"`{case['name']}`" in contract, case["name"]
