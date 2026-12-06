"""Six-stage ingest pipeline contract (UAD-E12-WP01-T01), executable model.

Contract: docs/architecture/contracts/e12-01-architecture-pipeline.md.
Standard library only (Python 3.12+). In-memory stores stand in for
PostgreSQL user_data and the queue; their durability rules are the contract.

  receive -> validate_seal -> persist_raw -> queue_publish -> normalize -> project

- persist_raw writes the sealed envelope, its idempotency index entry and an
  outbox row in one atomic step (transactional outbox).
- queue_publish is a relay from the outbox: at-least-once delivery.
- normalize and project are idempotent per envelope_id, so redelivery is safe.
- Tenant, device UUID and source namespace travel with every stage.
- The pipeline only accepts and emits observations. It has no path that
  starts, schedules or configures workloads on a device.
"""
from collections import deque
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import uuid

PIPELINE_VERSION = "1.0.0"
STAGES = ("receive", "validate_seal", "persist_raw", "queue_publish", "normalize", "project")
FAULT_POINTS = ("before_raw_persist", "after_raw_persist", "before_queue_publish",
                "after_queue_publish", "after_normalize")
MAX_ENVELOPE_BYTES = 262_144  # provisional bound, not measured
ROOT = Path(__file__).resolve().parents[4]
SCHEMA = json.loads((ROOT / "schemas/observations/v1.json").read_text())
# Keys that would turn an observation into an instruction. Rejected at any depth.
WORKLOAD_KEYS = frozenset({"command", "commands", "exec", "execute", "run", "start", "start_workload",
                           "workload", "attach_project", "project_url", "schedule", "enable_compute"})
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class Rejected(ValueError):
    def __init__(self, stage, reason):
        super().__init__(f"{stage}: {reason}")
        self.stage, self.reason = stage, reason


class PassiveBoundaryViolation(Rejected):
    pass


class SimulatedCrash(Exception):
    """Process death at a fault point. Only Durable state survives it."""


@dataclass(frozen=True)
class Source:
    source_id: str
    namespace: str          # source-specific namespace, e.g. "boinc"
    allowlist: frozenset    # permitted top-level raw_value keys
    passive: bool = True


@dataclass(frozen=True)
class Credential:
    credential_id: str
    tenant_id: str
    device_id: str
    revoked: bool = False


@dataclass(frozen=True)
class SealedEnvelope:
    envelope_id: str
    tenant_id: str
    device_id: str
    source_namespace: str
    source_id: str
    source_record_id: str
    observation_id: str
    observed_at: str
    ingested_at: str
    collector_version: str
    schema_version: str
    raw_value: object
    raw_sha256: str
    revision: int
    supersedes: str | None
    conflict: bool


@dataclass(frozen=True)
class Receipt:
    envelope_id: str
    status: str  # "stored" | "duplicate" | "conflict_preserved"


class Faults:
    def __init__(self, *points):
        unknown = set(points) - set(FAULT_POINTS)
        if unknown:
            raise ValueError(f"unknown fault points {sorted(unknown)}")
        self.armed = set(points)

    def check(self, point):
        if point in self.armed:
            self.armed.discard(point)
            raise SimulatedCrash(point)


class Queue:
    """At-least-once queue: unacknowledged messages come back after a restart."""

    def __init__(self):
        self.pending, self.inflight, self.published = deque(), {}, []

    def publish(self, message):
        self.pending.append(message)
        self.published.append(message)

    def receive(self):
        if not self.pending:
            return None
        message = self.pending.popleft()
        self.inflight[id(message)] = message
        return message

    def ack(self, message):
        self.inflight.pop(id(message), None)

    def recover(self):
        self.pending.extendleft(reversed(list(self.inflight.values())))
        self.inflight.clear()


@dataclass
class Durable:
    """State that survives a crash: user_data rows, outbox and queue."""
    raw: dict = field(default_factory=dict)          # envelope_id -> SealedEnvelope
    keys: dict = field(default_factory=dict)         # idempotency key -> [envelope_id, ...]
    outbox: dict = field(default_factory=dict)       # envelope_id -> "pending" | "published"
    queue: Queue = field(default_factory=Queue)
    observations: dict = field(default_factory=dict)  # envelope_id -> normalized observation
    projections: dict = field(default_factory=dict)  # (tenant, device, kind) -> projection


def _normalize_boinc(raw):
    return {"kind": "cpu", "product_display": raw.get("label"), "logical_processors": raw.get("logical_cpus")}


def _normalize_fah(raw):
    return {"kind": "cpu", "product_display": raw.get("label"), "logical_processors": raw.get("threads")}


NORMALIZERS = {"boinc": _normalize_boinc, "fah": _normalize_fah}
NORMALIZER_VERSION = "1.0.0"


def _keys_at_any_depth(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _keys_at_any_depth(child)
    elif isinstance(value, list):
        for child in value:
            yield from _keys_at_any_depth(child)


def canonical_sha256(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


class Pipeline:
    """One process. Construct a new one over the same Durable to model a restart."""

    def __init__(self, durable, sources, credentials, faults=None):
        for source in sources:
            if not source.passive:
                raise PassiveBoundaryViolation("receive", f"source {source.source_id} is not passive; "
                                               "compute participation needs a separate opt-in service")
            if source.namespace not in NORMALIZERS:
                raise Rejected("receive", f"no normalizer for namespace {source.namespace}")
        self.durable = durable
        self.sources = {s.source_id: s for s in sources}
        self.credentials = {c.credential_id: c for c in credentials}
        self.faults = faults or Faults()
        durable.queue.recover()  # restart: unacknowledged messages are redelivered

    # 1. receive --------------------------------------------------------------
    def submit(self, credential_id, body):
        if len(body) > MAX_ENVELOPE_BYTES:
            raise Rejected("receive", f"{len(body)} bytes > {MAX_ENVELOPE_BYTES}")
        credential = self.credentials.get(credential_id)
        if credential is None or credential.revoked:
            raise Rejected("receive", "unknown or revoked collector credential")
        try:
            envelope = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise Rejected("receive", f"not JSON: {error}") from None
        if not isinstance(envelope, dict):
            raise Rejected("receive", "envelope must be a JSON object")
        sealed_fields = self._validate_seal(credential, envelope)
        self.faults.check("before_raw_persist")
        receipt = self._persist_raw(**sealed_fields)
        self.faults.check("after_raw_persist")
        return receipt

    # 2. validate_seal ----------------------------------------------------------
    def _validate_seal(self, credential, env):
        stage = "validate_seal"
        missing = sorted(set(SCHEMA["required"]) - set(env))
        extra = sorted(set(env) - set(SCHEMA["properties"]))
        if missing or extra:
            raise Rejected(stage, f"missing {missing}, unexpected {extra}")
        if env["schema_version"] != SCHEMA["properties"]["schema_version"]["const"]:
            raise Rejected(stage, f"schema_version {env['schema_version']!r} is not supported")
        for name in ("source_id", "device_id", "observation_id"):
            if not isinstance(env[name], str) or not _UUID.fullmatch(env[name]):
                raise Rejected(stage, f"{name} is not a lowercase UUID")
        if env["device_id"] != credential.device_id:
            raise Rejected(stage, "device_id is not the device bound to this credential")
        source = self.sources.get(env["source_id"])
        if source is None:
            raise Rejected(stage, f"source {env['source_id']} is not registered")
        found = WORKLOAD_KEYS.intersection(_keys_at_any_depth([env["raw_value"], env["normalized_value"]]))
        if found:
            raise PassiveBoundaryViolation(stage, f"workload keys are not observations: {sorted(found)}")
        raw = env["raw_value"]
        if not isinstance(raw, dict):
            raise Rejected(stage, "raw_value must be an object")
        not_allowed = sorted(set(raw) - source.allowlist)
        if not_allowed:  # allowlist before the digest: nothing outside it is sealed
            raise Rejected(stage, f"raw_value keys not in the {source.namespace} allowlist: {not_allowed}")
        if not 1 <= len(env["source_record_id"]) <= 256:
            raise Rejected(stage, "source_record_id must be 1..256 characters")
        return dict(tenant_id=credential.tenant_id, device_id=credential.device_id,
                    source_namespace=source.namespace, source_id=source.source_id,
                    source_record_id=env["source_record_id"], observation_id=env["observation_id"],
                    observed_at=env["observed_at"], ingested_at=env["ingested_at"],
                    collector_version=env["collector_version"], schema_version=env["schema_version"],
                    raw_value=raw, raw_sha256=canonical_sha256(raw))

    # 3. persist_raw (atomic: envelope + index + outbox) ------------------------
    def _persist_raw(self, **f):
        d = self.durable
        key = (f["tenant_id"], f["source_namespace"], f["source_id"], f["source_record_id"])
        history = d.keys.get(key, [])
        for envelope_id in history:
            if d.raw[envelope_id].raw_sha256 == f["raw_sha256"]:
                return Receipt(envelope_id, "duplicate")
        previous = history[-1] if history else None
        envelope = SealedEnvelope(envelope_id=str(uuid.uuid4()), revision=len(history) + 1,
                                  supersedes=previous, conflict=previous is not None, **f)
        # One transaction in PostgreSQL; no fault point can split these writes.
        d.raw[envelope.envelope_id] = envelope
        d.keys[key] = history + [envelope.envelope_id]
        d.outbox[envelope.envelope_id] = "pending"
        return Receipt(envelope.envelope_id, "conflict_preserved" if envelope.conflict else "stored")

    # 4. queue_publish (outbox relay) --------------------------------------------
    def relay(self):
        d = self.durable
        for envelope_id in [e for e, state in d.outbox.items() if state == "pending"]:
            env = d.raw[envelope_id]
            self.faults.check("before_queue_publish")
            # Identifiers only; the raw payload stays in user_data.
            d.queue.publish({"kind": "observation", "envelope_id": envelope_id, "tenant_id": env.tenant_id,
                             "device_id": env.device_id, "source_namespace": env.source_namespace,
                             "pipeline_version": PIPELINE_VERSION})
            self.faults.check("after_queue_publish")
            d.outbox[envelope_id] = "published"

    # 5. normalize and 6. project ---------------------------------------------------
    def consume_one(self):
        d = self.durable
        message = d.queue.receive()
        if message is None:
            return False
        if message.get("kind") != "observation":
            raise PassiveBoundaryViolation("normalize", f"unexpected message kind {message.get('kind')!r}")
        env = d.raw[message["envelope_id"]]
        if env.envelope_id not in d.observations:
            normalized = NORMALIZERS[env.source_namespace](env.raw_value)
            unresolved = sorted(k for k, v in normalized.items() if v is None)
            d.observations[env.envelope_id] = {
                "envelope_id": env.envelope_id, "tenant_id": env.tenant_id, "device_id": env.device_id,
                "source_namespace": env.source_namespace, "source_id": env.source_id,
                "source_record_id": env.source_record_id, "revision": env.revision,
                "normalized_value": normalized, "unresolved": unresolved,
                "normalizer_version": NORMALIZER_VERSION}
        self.faults.check("after_normalize")
        self._project(d.observations[env.envelope_id])
        d.queue.ack(message)
        return True

    def _project(self, obs):
        d = self.durable
        key = (obs["tenant_id"], obs["device_id"], obs["normalized_value"]["kind"])
        proj = d.projections.setdefault(key, {"observations": {}, "latest_by_source": {}, "state": None})
        proj["observations"][obs["envelope_id"]] = obs  # history: every revision of every source
        source_key = (obs["source_namespace"], obs["source_id"], obs["source_record_id"])
        current = proj["latest_by_source"].get(source_key)
        if current is None or proj["observations"][current]["revision"] < obs["revision"]:
            proj["latest_by_source"][source_key] = obs["envelope_id"]
        values = {json.dumps(proj["observations"][e]["normalized_value"], sort_keys=True)
                  for e in proj["latest_by_source"].values()}
        proj["state"] = "consistent" if len(values) == 1 else "conflicting"

    def run_until_idle(self):
        self.relay()
        while self.consume_one():
            pass
