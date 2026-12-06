"""Scoped user_data export (#520 / UAD-E07-WP15-T01). Standard library only, Python 3.12+.

Stdlib versioned contract, not a database binding; DDL, authorization and retention wiring
belong to the PostgreSQL/API owners. Builds on scoped user_data access (#519,
services/api/user-data/user-data-access/), whose membership check, visibility function and
field projection decide what may be exported.

Rules (all fail closed):
  1. ``request_export`` authorizes the claim and purpose through #519 and records a job.
  2. ``generate`` re-checks access at generation time with the #519 service on the server's
     clock: a membership revoked or changed since the request fails the job with no data; a
     device whose association was revoked since the request is no longer visible and is left
     out. Access is never taken from the request time.
  3. Device fields are the #519 projection for (role, purpose). Observations are exported only
     for visible devices, with the lineage allowlist below and the raw payload digest, never the
     raw payload. Members get device-level observations and their own, not other principals'.
     Any key that looks like a credential is never exported.
  4. Every left-out item is listed in ``omissions`` with a reason and count. More than
     ``max_records`` records gives an explicit ``truncated`` warning and omission.
  5. One manifest per export: contract version, tenant, requester, purpose, generation time,
     fields, counts, omissions, warnings, the audit correlation id, ``body_sha256`` (canonical
     export body) and ``manifest_sha256``. ``verify_export`` recomputes both.
  6. A job in another tenant gives the same ``not_found`` as a missing one.

Fixture tests verify contract mechanics only; they claim no policy or legal compliance.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]  # services/api/user-data/user-data-export -> repo root
CONTRACT_VERSION = "1.0.0"
OBSERVATION_FIELDS = ("observation_id", "device_uuid", "subject", "source_id", "source_record_id",
                      "observed_at", "ingested_at", "raw_sha256", "normalized_value")
CREDENTIAL_KEY = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|credential|private[_-]?key)")
DEFAULT_MAX_RECORDS = 500


def _load_access():
    name = "uad_user_data_access_for_export"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "services/api/user-data/user-data-access/user_data_access.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec so dataclasses resolve their module
        spec.loader.exec_module(module)
    return sys.modules[name]


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(value) -> str:
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


class ExportRefused(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(code)
        self.code, self.reason = code, reason


def _strip_credentials(value, omitted):
    if isinstance(value, dict):
        kept = {}
        for key, item in value.items():
            if CREDENTIAL_KEY.search(key):
                omitted.append(key)
                continue
            kept[key] = _strip_credentials(item, omitted)
        return kept
    if isinstance(value, list):
        return [_strip_credentials(item, omitted) for item in value]
    return value


class ExportService:
    def __init__(self, fixture: dict, clock, max_records: int = DEFAULT_MAX_RECORDS):
        self.access_mod = _load_access()
        self.fixture = copy.deepcopy(fixture)
        self.clock = clock
        self.max_records = max_records
        self.observations = copy.deepcopy(fixture["observations"])
        self.membership_changes: list[dict] = []
        self.association_revocations: list[dict] = []
        self.jobs: dict[str, dict] = {}
        self.audit: list[dict] = []

    def _access(self):
        service = self.access_mod.build_service(self.fixture, self.membership_changes, clock=self.clock)
        for revocation in self.association_revocations:
            for a in service.ledger.associations:
                if (a["tenant_id"], a["device_uuid"], a["account_id"]) == (revocation["tenant_id"], revocation["device_uuid"], revocation["account_id"]) \
                        and a["revoked_at"] is None:
                    a.update(revoked_at=revocation["at"], revoked_by=revocation["actor"], revoke_reason="revoked before export")
        return service

    def _authorize(self, service, claim, purpose):
        try:
            role, fields = service._authorize(claim, purpose)
        except self.access_mod.AccessDenied as denied:
            raise ExportRefused(denied.code, denied.reason)
        return role, fields

    def request_export(self, claim, purpose, job_id) -> dict:
        service = self._access()
        self._authorize(service, claim, purpose)
        if job_id in self.jobs:
            return {"job_id": job_id, "state": self.jobs[job_id]["state"]}
        self.jobs[job_id] = {"job_id": job_id, "claim": claim, "purpose": purpose, "requested_at": self.clock(),
                             "state": "pending", "export": None}
        self.audit.append({"event": "export_requested", "job_id": job_id, "tenant_id": claim.tenant_id, "at": self.clock()})
        return {"job_id": job_id, "state": "pending"}

    def _job(self, tenant_id, job_id):
        job = self.jobs.get(job_id)
        if job is None or job["claim"].tenant_id != tenant_id:
            raise ExportRefused("UAD_RESOURCE_NOT_FOUND", "job missing or in another tenant")
        return job

    def generate(self, tenant_id, job_id) -> dict:
        job = self._job(tenant_id, job_id)
        if job["state"] == "completed":
            return copy.deepcopy(job["export"])
        claim, purpose = job["claim"], job["purpose"]
        service = self._access()
        try:
            role, fields = self._authorize(service, claim, purpose)
        except ExportRefused:
            job["state"] = "failed_access_revoked"
            self.audit.append({"event": "export_failed", "job_id": job_id, "reason": "access_revoked", "at": self.clock()})
            raise
        visible = service._visible(claim, role)
        visible_ids = {d["device_uuid"] for d in visible}
        omissions = {}

        def omit(reason, count=1):
            if count:
                omissions[reason] = omissions.get(reason, 0) + count

        devices = []
        for record in visible:
            credentials = []
            projected = _strip_credentials(service._project(record, fields), credentials)
            omit("credential_fields", len(credentials))
            devices.append(projected)
        tenant_devices = {d["device_uuid"] for d in self.fixture["devices"] if d["tenant_id"] == claim.tenant_id}
        omit("devices_not_visible_to_requester", len(tenant_devices - visible_ids))
        observations = []
        for obs in sorted(self.observations, key=lambda o: o["observation_id"]):
            if obs["tenant_id"] != claim.tenant_id or obs["device_uuid"] not in visible_ids:
                continue
            if role == "member" and obs.get("principal_id") not in (None, claim.account_id):
                omit("other_principal_records")
                continue
            credentials = []
            cleaned = _strip_credentials({k: obs.get(k) for k in OBSERVATION_FIELDS}, credentials)
            omit("credential_fields", len(credentials) + sum(1 for k in obs if CREDENTIAL_KEY.search(k)))
            if "raw_value" in obs:
                omit("raw_payload_digest_only")
            observations.append(cleaned)
        warnings = []
        total = len(devices) + len(observations)
        if total > self.max_records:
            keep_obs = max(0, self.max_records - len(devices))
            omit("truncated_at_bound", len(observations) - keep_obs)
            observations = observations[:keep_obs]
            warnings.append(f"truncated: {total} records exceed the bound of {self.max_records}; narrow the scope")
        body = {"devices": devices, "observations": observations}
        correlation_id = f"export-audit/{job_id}/{len(self.audit) + 1}"
        manifest = {"contract_version": CONTRACT_VERSION, "export_id": job_id, "tenant_id": claim.tenant_id,
                    "requested_by": claim.account_id, "purpose": purpose, "role": role,
                    "requested_at": job["requested_at"], "generated_at": self.clock(),
                    "device_fields": list(fields), "observation_fields": list(OBSERVATION_FIELDS),
                    "counts": {"devices": len(devices), "observations": len(observations)},
                    "omissions": [{"reason": r, "count": c} for r, c in sorted(omissions.items())],
                    "warnings": warnings, "audit_correlation_id": correlation_id, "body_sha256": sha256(body)}
        manifest["manifest_sha256"] = sha256(manifest)
        export = {"manifest": manifest, "body": body}
        job.update(state="completed", export=export)
        self.audit.append({"event": "export_generated", "job_id": job_id, "correlation_id": correlation_id,
                           "body_sha256": manifest["body_sha256"], "at": self.clock()})
        return copy.deepcopy(export)


def verify_export(export: dict) -> list[str]:
    problems = []
    manifest = dict(export["manifest"])
    claimed = manifest.pop("manifest_sha256")
    if sha256(manifest) != claimed:
        problems.append("manifest hash does not match")
    if sha256(export["body"]) != manifest["body_sha256"]:
        problems.append("body hash does not match the manifest")
    if manifest["counts"] != {"devices": len(export["body"]["devices"]), "observations": len(export["body"]["observations"])}:
        problems.append("manifest counts do not match the body")
    return problems


def run_case(case: dict, fixture: dict) -> list[str]:
    access = _load_access()
    now = {"t": case.get("start_at", "2026-03-01T00:00:00Z")}
    service = ExportService(fixture, lambda: now["t"], case.get("max_records", DEFAULT_MAX_RECORDS))
    failures, exports = [], {}
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            op = step["op"]
            if "at" in step:
                now["t"] = step["at"]
            if op == "request":
                result = service.request_export(access.Claim(**step["claim"]), step["purpose"], step["job_id"])["state"]
            elif op == "generate":
                export = service.generate(step["tenant"], step["job_id"])
                exports[step["job_id"]] = export
                view = {"counts": export["manifest"]["counts"], "omissions": export["manifest"]["omissions"],
                        "warnings": export["manifest"]["warnings"], "device_fields": export["manifest"]["device_fields"],
                        "device_uuids": [d["device_uuid"] for d in export["body"]["devices"]],
                        "observation_ids": [o["observation_id"] for o in export["body"]["observations"]]}
                result = {k: view[k] for k in step.get("expect", view)}
            elif op == "change_membership":
                service.membership_changes.append(step["change"])
                result = None
            elif op == "revoke_association":
                service.association_revocations.append(step["revocation"])
                result = None
            elif op == "verify":
                result = verify_export(exports[step["job_id"]])
            elif op == "job_state":
                result = service.jobs[step["job_id"]]["state"]
            else:
                failures.append(f"{where}: unknown op")
                continue
        except ExportRefused as error:
            if step.get("expect_error") != error.code:
                failures.append(f"{where}: unexpected refusal {error.code} ({error.reason})")
            continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    for job_id, export in exports.items():
        text = json.dumps(export)
        for forbidden in case.get("never_exported", []):
            if forbidden in text:
                failures.append(f"{case['name']}: {forbidden!r} appears in export {job_id}")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case, fixture)]


if __name__ == "__main__":
    default = ROOT / "tests/fixtures/uad/tenant-device/user-data-export.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
