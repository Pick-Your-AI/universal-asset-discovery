"""Append-only raw observation envelopes for user_data (UAD-E14-WP12-T01).

Contract: docs/architecture/contracts/e14-12-raw-observations.md.
Standard library only (Python 3.12+).

Write path, in this order:
  1. size bound      payload bytes <= max_payload_bytes, checked before parsing
  2. intake allowlist the source must have an allowlist; top-level JSON keys
                      must all be in it; nothing is stripped
  3. digest sealing  SHA-256 of the exact payload bytes
  4. encryption      authenticated cipher; the associated data binds the
                      envelope ID, source binding, size and digest
  5. storage         ciphertext goes to a BlobStore (inline today, object
                      store later); the metadata row is append-only

Reads need a grant of the envelope's tenant that is not revoked, a key that
is not revoked, a valid authentication tag and a matching digest.
Redaction is the only change after sealing: it deletes the ciphertext,
keeps the metadata and digest, and calls the registered redaction hooks.
"""
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import secrets
import uuid

MAX_PAYLOAD_BYTES = 1_048_576  # provisional bound, not measured; see contract section 6
CONTENT_TYPE = "application/json"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class IntakeRejected(ValueError):
    pass


class PayloadTooLarge(IntakeRejected):
    pass


class AccessDenied(PermissionError):
    pass


class KeyRevoked(AccessDenied):
    pass


class IntegrityError(Exception):
    """Authentication tag or digest check failed: stored data was changed."""


class Redacted(LookupError):
    pass


# ---------------------------------------------------------------------------
# Cipher interface
# ---------------------------------------------------------------------------
class InsecureTestCipher:
    """Authenticated cipher for tests only. NOT FOR PRODUCTION.

    Encrypt-then-MAC from standard library primitives: a SHA-256 counter-mode
    keystream and an HMAC-SHA256 tag over (associated data, nonce,
    ciphertext). It exists because the standard library has no AEAD, and it
    has had no cryptographic review. Production uses a reviewed AEAD such as
    AES-256-GCM behind the same seal/open interface (contract section 4).
    """
    suite = "test-only-sha256ctr-hmacsha256"

    def __init__(self, keys):
        for key_id, key in keys.items():
            if len(key) != 32:
                raise ValueError(f"key {key_id}: 32 bytes required")
        self._keys = dict(keys)
        self._revoked = set()

    def revoke(self, key_id):
        self._revoked.add(key_id)

    def _subkeys(self, key_id):
        if key_id in self._revoked:
            raise KeyRevoked(f"key {key_id} is revoked")
        key = self._keys[key_id]
        return hmac.digest(key, b"enc", "sha256"), hmac.digest(key, b"mac", "sha256")

    @staticmethod
    def _keystream(enc_key, nonce, length):
        blocks = (hashlib.sha256(enc_key + nonce + i.to_bytes(8, "big")).digest()
                  for i in range((length + 31) // 32))
        return b"".join(blocks)[:length]

    @staticmethod
    def _tag(mac_key, aad, nonce, ciphertext):
        return hmac.digest(mac_key, len(aad).to_bytes(8, "big") + aad + nonce + ciphertext, "sha256")

    def seal(self, key_id, plaintext, aad):
        enc_key, mac_key = self._subkeys(key_id)
        nonce = secrets.token_bytes(16)
        body = bytes(a ^ b for a, b in zip(plaintext, self._keystream(enc_key, nonce, len(plaintext))))
        return nonce, body + self._tag(mac_key, aad, nonce, body)

    def open(self, key_id, nonce, ciphertext, aad):
        enc_key, mac_key = self._subkeys(key_id)
        body, tag = ciphertext[:-32], ciphertext[-32:]
        if len(ciphertext) < 32 or not hmac.compare_digest(tag, self._tag(mac_key, aad, nonce, body)):
            raise IntegrityError("authentication tag mismatch")
        return bytes(a ^ b for a, b in zip(body, self._keystream(enc_key, nonce, len(body))))


# ---------------------------------------------------------------------------
# Storage interface
# ---------------------------------------------------------------------------
class InlineBlobStore:
    """Ciphertext kept beside the metadata (the user_data.raw_observations.ciphertext
    column). An object-store backend implements the same put/get/delete."""
    backend = "postgres_inline"

    def __init__(self):
        self.blobs = {}

    def put(self, envelope_id, data):
        self.blobs[envelope_id] = bytes(data)
        return envelope_id

    def get(self, locator):
        return self.blobs[locator]

    def delete(self, locator):
        self.blobs.pop(locator, None)


# ---------------------------------------------------------------------------
# Envelopes and store
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SourceBinding:
    tenant_id: str
    device_id: str
    source_id: str
    source_record_id: str
    observed_at: datetime
    ingested_at: datetime
    collector_version: str
    schema_version: str


@dataclass(frozen=True)
class SealedEnvelope:
    envelope_id: str
    binding: SourceBinding
    content_type: str
    payload_size: int
    payload_sha256: str
    cipher_suite: str
    key_id: str
    nonce: bytes
    storage_backend: str
    locator: str | None
    sealed_at: datetime
    redacted_at: datetime | None = None
    redaction_reason: str | None = None


@dataclass(frozen=True)
class ReadGrant:
    grant_id: str
    tenant_id: str
    purpose: str


def associated_data(envelope_id, binding, content_type, payload_size, payload_sha256):
    """Bytes that the tag authenticates. Changing any of them makes open() fail."""
    fields_ = [envelope_id, binding.tenant_id, binding.device_id, binding.source_id,
               binding.source_record_id, binding.observed_at.astimezone(timezone.utc).isoformat(),
               binding.ingested_at.astimezone(timezone.utc).isoformat(), binding.collector_version,
               binding.schema_version, content_type, str(payload_size), payload_sha256]
    return json.dumps(fields_, separators=(",", ":")).encode()


def _validate(binding):
    for name in ("tenant_id", "device_id", "source_id"):
        if not _UUID.fullmatch(getattr(binding, name)):
            raise IntakeRejected(f"{name} is not a lowercase UUID")
    if not 1 <= len(binding.source_record_id) <= 256:
        raise IntakeRejected("source_record_id must be 1..256 characters")
    for name in ("observed_at", "ingested_at"):
        if getattr(binding, name).tzinfo is None:
            raise IntakeRejected(f"{name} must be timezone-aware")
    if not binding.collector_version or not binding.schema_version:
        raise IntakeRejected("collector_version and schema_version are required")


@dataclass
class RawObservationStore:
    cipher: object
    key_id: str
    blobs: object
    allowlists: dict  # source_id -> frozenset of permitted top-level JSON keys
    max_payload_bytes: int = MAX_PAYLOAD_BYTES
    now: object = field(default=lambda: datetime.now(timezone.utc))
    envelopes: dict = field(default_factory=dict)
    revoked_grants: set = field(default_factory=set)
    read_log: list = field(default_factory=list)       # (envelope_id, grant_id, purpose, at); no payload
    redaction_hooks: list = field(default_factory=list)  # callables(envelope, reason)

    def append(self, binding, payload, content_type=CONTENT_TYPE):
        if not isinstance(payload, (bytes, bytearray)):
            raise IntakeRejected("payload must be bytes")
        if len(payload) > self.max_payload_bytes:
            raise PayloadTooLarge(f"{len(payload)} bytes > {self.max_payload_bytes}")
        if not payload:
            raise IntakeRejected("empty payload")
        _validate(binding)
        if content_type != CONTENT_TYPE:
            raise IntakeRejected(f"content type {content_type!r} is not accepted")
        allowed = self.allowlists.get(binding.source_id)
        if allowed is None:
            raise IntakeRejected(f"source {binding.source_id} has no intake allowlist")
        try:
            document = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise IntakeRejected(f"payload is not JSON: {error}") from None
        if not isinstance(document, dict):
            raise IntakeRejected("payload must be a JSON object")
        extra = sorted(set(document) - allowed)
        if extra:
            raise IntakeRejected(f"keys not in the intake allowlist: {extra}")

        digest = hashlib.sha256(payload).hexdigest()
        for existing in self.envelopes.values():  # idempotent per tenant + source record
            b = existing.binding
            if (b.tenant_id, b.source_id, b.source_record_id) == \
               (binding.tenant_id, binding.source_id, binding.source_record_id):
                if existing.payload_sha256 == digest and b == binding:
                    return existing
                raise IntakeRejected("source record already sealed with different content")

        envelope_id = str(uuid.uuid4())
        aad = associated_data(envelope_id, binding, content_type, len(payload), digest)
        nonce, ciphertext = self.cipher.seal(self.key_id, bytes(payload), aad)
        locator = self.blobs.put(envelope_id, ciphertext)
        envelope = SealedEnvelope(envelope_id, binding, content_type, len(payload), digest,
                                  self.cipher.suite, self.key_id, nonce, self.blobs.backend,
                                  locator, self.now())
        self.envelopes[envelope_id] = envelope
        return envelope

    def revoke_grant(self, grant_id):
        self.revoked_grants.add(grant_id)

    def read(self, envelope_id, grant):
        envelope = self.envelopes[envelope_id]
        if grant.grant_id in self.revoked_grants:
            raise AccessDenied(f"grant {grant.grant_id} is revoked")
        if grant.tenant_id != envelope.binding.tenant_id:
            raise AccessDenied("grant is for another tenant")
        if envelope.redacted_at is not None:
            raise Redacted(f"envelope {envelope_id} was redacted: {envelope.redaction_reason}")
        return self._open(envelope, grant)

    def _open(self, envelope, grant):
        aad = associated_data(envelope.envelope_id, envelope.binding, envelope.content_type,
                              envelope.payload_size, envelope.payload_sha256)
        plaintext = self.cipher.open(envelope.key_id, envelope.nonce, self.blobs.get(envelope.locator), aad)
        if len(plaintext) != envelope.payload_size or \
           not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), envelope.payload_sha256):
            raise IntegrityError("payload digest mismatch")
        self.read_log.append((envelope.envelope_id, grant.grant_id, grant.purpose, self.now()))
        return plaintext

    def redact(self, envelope_id, reason):
        """Retention or deletion hook: drop the ciphertext, keep metadata and digest."""
        if not reason:
            raise ValueError("a redaction reason is required")
        envelope = self.envelopes[envelope_id]
        if envelope.redacted_at is not None:
            return envelope
        self.blobs.delete(envelope.locator)
        envelope = replace(envelope, locator=None, redacted_at=self.now(), redaction_reason=reason)
        self.envelopes[envelope_id] = envelope
        for hook in self.redaction_hooks:
            hook(envelope, reason)
        return envelope
