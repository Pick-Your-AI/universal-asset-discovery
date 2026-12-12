"""Pure-Python stdlib OIDC JWKS provider and RS256/ES256 JWT verifier.

Implements:
- Ephemeral NIST P-256 (``ES256``) and RSA-2048 PKCS#1 v1.5 (``RS256``) keypair
  generation, JWK export, JWS signing, and verification using only the Python
  3.12+ standard library.
- ``JwkKeyring`` with bounded key rollover windows (``not_before``,
  ``expires_at``, ``rollover_grace_seconds``).
- ``OidcStubProvider`` with ``/.well-known/openid-configuration``,
  ``/.well-known/jwks.json``, and ``/oauth/token`` plus ``ThreadingHTTPServer``.
- ``OidcJwtVerifier`` mirroring ``PrincipalResolver.resolve`` with a strict
  ``{"RS256", "ES256"}`` algorithm allowlist and fail-closed
  ``IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", ...)`` denials.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import re
import secrets
from typing import Any
from urllib.parse import parse_qsl
import uuid

from services.api.auth.identity.models import (
    ApiPrincipal,
    CollectorServicePrincipal,
    IdentityResolutionError,
    InteractiveUserPrincipal,
    PrincipalType,
    ensure_utc,
)
from services.api.auth.identity.resolver import (
    UUID_RE,
    IdentityStore,
)

ALLOWED_JWT_ALGS: frozenset[str] = frozenset({"RS256", "ES256"})
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_INTERACTIVE_ONLY_CLAIMS = frozenset({"session_id", "auth_method"})
_COLLECTOR_ONLY_CLAIMS = frozenset(
    {"collector_id", "device_id", "credential_id", "collector_type"}
)

# ---------------------------------------------------------------------------
# NIST P-256 (secp256r1) constants (FIPS 186-4 / SEC 2)
# ---------------------------------------------------------------------------

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G_JACOBIAN = (_P256_GX, _P256_GY, 1)

# DER DigestInfo prefix for SHA-256 (RFC 8017 Section 9.2 Notes 1)
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)

# Small primes up to 499 for fast trial division before Miller-Rabin
_SMALL_PRIMES: tuple[int, ...] = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
    239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317,
    331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
    421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499,
)

_EPHEMERAL_RSA_CACHE: dict[str, tuple["RsaPrivateKey", "RsaPublicKey"]] = {}


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url ASCII."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    """Decode an unpadded base64url segment strictly."""
    if not isinstance(segment, str) or not segment or not _B64URL_RE.fullmatch(segment):
        raise ValueError("invalid base64url segment")
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid base64url encoding") from exc


def _int_to_b64url(value: int, length: int | None = None) -> str:
    if length is None:
        length = max(1, (value.bit_length() + 7) // 8)
    return b64url_encode(value.to_bytes(length, "big"))


def _b64url_to_int(segment: str) -> int:
    return int.from_bytes(b64url_decode(segment), "big")


# ---------------------------------------------------------------------------
# P-256 Jacobian elliptic curve arithmetic
# ---------------------------------------------------------------------------

def _jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    p = _P256_P
    zz = (z1 * z1) % p
    # Since a = -3 mod p, M = 3 * (X1 - Z1^2) * (X1 + Z1^2)
    m = (3 * (x1 - zz) * (x1 + zz)) % p
    yy = (y1 * y1) % p
    s = (4 * x1 * yy) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _jac_add(
    p1: tuple[int, int, int], p2: tuple[int, int, int]
) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p = _P256_P
    z1z1 = (z1 * z1) % p
    z2z2 = (z2 * z2) % p
    u1 = (x1 * z2z2) % p
    u2 = (x2 * z1z1) % p
    s1 = (y1 * z2 * z2z2) % p
    s2 = (y2 * z1 * z1z1) % p
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)
    h = (u2 - u1) % p
    i = (4 * h * h) % p
    j = (h * i) % p
    r = (2 * (s2 - s1)) % p
    v = (u1 * i) % p
    x3 = (r * r - j - 2 * v) % p
    y3 = (r * (v - x3) - 2 * s1 * j) % p
    z3 = (((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h) % p
    return (x3, y3, z3)


def _jac_to_affine(pt: tuple[int, int, int]) -> tuple[int, int] | None:
    x, y, z = pt
    if z == 0:
        return None
    p = _P256_P
    z_inv = pow(z, p - 2, p)
    z_inv2 = (z_inv * z_inv) % p
    z_inv3 = (z_inv2 * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv3) % p)


def _jac_mul(k: int, pt: tuple[int, int, int]) -> tuple[int, int, int]:
    if k == 0 or pt[2] == 0:
        return (0, 1, 0)
    res = (0, 1, 0)
    addend = pt
    while k:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    return res


def _is_on_p256(x: int, y: int) -> bool:
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    lhs = (y * y) % _P256_P
    rhs = (x * x * x + _P256_A * x + _P256_B) % _P256_P
    return lhs == rhs


# ---------------------------------------------------------------------------
# Key models & JWK export
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EcPublicKey:
    """NIST P-256 public key for ES256 verification."""

    x: int
    y: int
    kid: str

    def __post_init__(self) -> None:
        if not _is_on_p256(self.x, self.y):
            raise ValueError("EC public key point is not on NIST P-256")
        if not isinstance(self.kid, str) or not self.kid:
            raise ValueError("kid must be a non-empty string")

    @property
    def alg(self) -> str:
        return "ES256"

    def to_jwk(self) -> dict[str, str]:
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": _int_to_b64url(self.x, 32),
            "y": _int_to_b64url(self.y, 32),
            "kid": self.kid,
            "alg": "ES256",
            "use": "sig",
        }

    def verify(self, signing_input: bytes, signature: bytes) -> bool:
        """Verify IEEE P1363 (r || s, 64 bytes) ES256 signature."""
        if not isinstance(signature, bytes) or len(signature) != 64:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if not (1 <= r < _P256_N and 1 <= s < _P256_N):
            return False
        digest = hashlib.sha256(signing_input).digest()
        e = int.from_bytes(digest, "big")
        w = pow(s, -1, _P256_N)
        u1 = (e * w) % _P256_N
        u2 = (r * w) % _P256_N
        pt = _jac_add(
            _jac_mul(u1, _P256_G_JACOBIAN),
            _jac_mul(u2, (self.x, self.y, 1)),
        )
        affine = _jac_to_affine(pt)
        if affine is None:
            return False
        return (affine[0] % _P256_N) == r


@dataclass(frozen=True)
class EcPrivateKey:
    """NIST P-256 private key for ES256 signing."""

    d: int
    public_key: EcPublicKey

    @property
    def kid(self) -> str:
        return self.public_key.kid

    @property
    def alg(self) -> str:
        return "ES256"

    def sign(self, signing_input: bytes) -> bytes:
        """Produce IEEE P1363 (r || s, 64 bytes) ES256 signature."""
        digest = hashlib.sha256(signing_input).digest()
        e = int.from_bytes(digest, "big")
        while True:
            k = secrets.randbelow(_P256_N - 1) + 1
            affine = _jac_to_affine(_jac_mul(k, _P256_G_JACOBIAN))
            if affine is None:
                continue
            r = affine[0] % _P256_N
            if r == 0:
                continue
            s = (pow(k, -1, _P256_N) * (e + r * self.d)) % _P256_N
            if s == 0:
                continue
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")


@dataclass(frozen=True)
class RsaPublicKey:
    """RSA-2048 public key for RS256 (PKCS#1 v1.5 + SHA-256) verification."""

    n: int
    e: int
    kid: str

    def __post_init__(self) -> None:
        if self.n.bit_length() < 2048 or self.e < 3 or (self.e & 1) == 0:
            raise ValueError("RSA public key must be at least 2048 bits with odd e >= 3")
        if not isinstance(self.kid, str) or not self.kid:
            raise ValueError("kid must be a non-empty string")

    @property
    def alg(self) -> str:
        return "RS256"

    def to_jwk(self) -> dict[str, str]:
        return {
            "kty": "RSA",
            "n": _int_to_b64url(self.n),
            "e": _int_to_b64url(self.e),
            "kid": self.kid,
            "alg": "RS256",
            "use": "sig",
        }

    def verify(self, signing_input: bytes, signature: bytes) -> bool:
        """Verify RSASSA-PKCS1-v1_5 SHA-256 signature with constant-time padding check."""
        em_len = (self.n.bit_length() + 7) // 8
        if not isinstance(signature, bytes) or len(signature) != em_len:
            return False
        s = int.from_bytes(signature, "big")
        if s >= self.n:
            return False
        m = pow(s, self.e, self.n)
        em = m.to_bytes(em_len, "big")
        digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
        ps_len = em_len - len(digest_info) - 3
        if ps_len < 8:
            return False
        expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
        return hmac.compare_digest(em, expected_em)


@dataclass(frozen=True)
class RsaPrivateKey:
    """RSA-2048 private key using CRT parameters for fast RS256 signing."""

    p: int
    q: int
    d: int
    dp: int
    dq: int
    qinv: int
    public_key: RsaPublicKey

    @property
    def kid(self) -> str:
        return self.public_key.kid

    @property
    def alg(self) -> str:
        return "RS256"

    def sign(self, signing_input: bytes) -> bytes:
        """Sign bytes using RSASSA-PKCS1-v1_5 with SHA-256."""
        em_len = (self.public_key.n.bit_length() + 7) // 8
        digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
        ps_len = em_len - len(digest_info) - 3
        if ps_len < 8:
            raise ValueError("RSA modulus too small for SHA-256 DigestInfo")
        em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
        m = int.from_bytes(em, "big")
        m1 = pow(m, self.dp, self.p)
        m2 = pow(m, self.dq, self.q)
        h = (self.qinv * (m1 - m2)) % self.p
        s = m2 + h * self.q
        return s.to_bytes(em_len, "big")


# ---------------------------------------------------------------------------
# Prime & keypair generation (dynamic, zero hardcoded secrets)
# ---------------------------------------------------------------------------

def _is_probable_prime(n: int, rounds: int = 20) -> bool:
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    top_mask = (1 << (bits - 1)) | (1 << (bits - 2)) | 1
    while True:
        cand = secrets.randbits(bits) | top_mask
        if any(cand % p == 0 for p in _SMALL_PRIMES):
            continue
        if _is_probable_prime(cand):
            return cand


def generate_es256_keypair(kid: str | None = None) -> tuple[EcPrivateKey, EcPublicKey]:
    """Generate a fresh ephemeral NIST P-256 (ES256) keypair."""
    resolved_kid = kid or f"es256-{uuid.uuid4().hex[:12]}"
    while True:
        d = secrets.randbelow(_P256_N - 1) + 1
        affine = _jac_to_affine(_jac_mul(d, _P256_G_JACOBIAN))
        if affine is not None:
            pub = EcPublicKey(x=affine[0], y=affine[1], kid=resolved_kid)
            return EcPrivateKey(d=d, public_key=pub), pub


def generate_rs256_keypair(
    kid: str | None = None, *, use_cache: bool = False
) -> tuple[RsaPrivateKey, RsaPublicKey]:
    """Generate a fresh ephemeral RSA-2048 (RS256) keypair dynamically at runtime.

    When ``use_cache=True``, reuses an in-process ephemerally generated keypair
    (still generated dynamically on first use, never hardcoded) while cloning it
    under the requested ``kid``.
    """
    resolved_kid = kid or f"rs256-{uuid.uuid4().hex[:12]}"
    if use_cache and "default" in _EPHEMERAL_RSA_CACHE:
        cached_priv, cached_pub = _EPHEMERAL_RSA_CACHE["default"]
        pub = RsaPublicKey(n=cached_pub.n, e=cached_pub.e, kid=resolved_kid)
        priv = RsaPrivateKey(
            p=cached_priv.p,
            q=cached_priv.q,
            d=cached_priv.d,
            dp=cached_priv.dp,
            dq=cached_priv.dq,
            qinv=cached_priv.qinv,
            public_key=pub,
        )
        return priv, pub

    e = 65537
    while True:
        p = _generate_prime(1024)
        if (p - 1) % e != 0:
            break
    while True:
        q = _generate_prime(1024)
        if q != p and (q - 1) % e != 0 and (p * q).bit_length() == 2048:
            break
    if p < q:
        p, q = q, p
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = pow(q, -1, p)
    pub = RsaPublicKey(n=n, e=e, kid=resolved_kid)
    priv = RsaPrivateKey(p=p, q=q, d=d, dp=dp, dq=dq, qinv=qinv, public_key=pub)
    if use_cache and "default" not in _EPHEMERAL_RSA_CACHE:
        _EPHEMERAL_RSA_CACHE["default"] = (priv, pub)
    return priv, pub


def public_key_from_jwk(jwk: Mapping[str, Any]) -> EcPublicKey | RsaPublicKey:
    """Reconstruct a public key object from a JWK dictionary."""
    if not isinstance(jwk, Mapping):
        raise ValueError("JWK must be a mapping")
    kid = jwk.get("kid")
    kty = jwk.get("kty")
    if not isinstance(kid, str) or not kid:
        raise ValueError("JWK missing kid")
    if kty == "EC":
        if jwk.get("crv") != "P-256":
            raise ValueError("unsupported EC curve")
        x_bytes = b64url_decode(str(jwk.get("x", "")))
        y_bytes = b64url_decode(str(jwk.get("y", "")))
        if len(x_bytes) != 32 or len(y_bytes) != 32:
            raise ValueError("invalid P-256 coordinate length")
        return EcPublicKey(
            x=int.from_bytes(x_bytes, "big"),
            y=int.from_bytes(y_bytes, "big"),
            kid=kid,
        )
    if kty == "RSA":
        n = _b64url_to_int(str(jwk.get("n", "")))
        e = _b64url_to_int(str(jwk.get("e", "")))
        return RsaPublicKey(n=n, e=e, kid=kid)
    raise ValueError(f"unsupported JWK kty {kty!r}")


# ---------------------------------------------------------------------------
# JWS / JWT signing and verification
# ---------------------------------------------------------------------------

def sign_jwt(
    claims: Mapping[str, Any],
    *,
    private_key: EcPrivateKey | RsaPrivateKey,
    kid: str | None = None,
    typ: str = "JWT",
    header_extra: Mapping[str, Any] | None = None,
) -> str:
    """Sign a JWT with RS256 or ES256."""
    header: dict[str, Any] = {
        "alg": private_key.alg,
        "typ": typ,
        "kid": kid or private_key.kid,
    }
    if header_extra:
        header.update(header_extra)
    header_b64 = b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_b64 = b64url_encode(
        json.dumps(dict(claims), separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = private_key.sign(signing_input)
    return f"{header_b64}.{payload_b64}.{b64url_encode(sig)}"


def verify_jws_signature(
    signing_input: bytes,
    signature: bytes,
    *,
    public_key: EcPublicKey | RsaPublicKey,
    alg: str,
) -> bool:
    """Verify a JWS signature under strict algorithm binding."""
    if alg not in ALLOWED_JWT_ALGS or alg != public_key.alg:
        return False
    return public_key.verify(signing_input, signature)


# ---------------------------------------------------------------------------
# JwkKeyring with rotation windows
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class JwkRecord:
    """Public (and optional signing) JWK entry with bounded rotation window."""

    kid: str
    alg: str
    public_key: EcPublicKey | RsaPublicKey
    not_before: datetime
    expires_at: datetime
    rollover_grace_seconds: int = 0
    private_key: EcPrivateKey | RsaPrivateKey | None = None

    def __post_init__(self) -> None:
        if self.alg not in ALLOWED_JWT_ALGS:
            raise ValueError(f"unsupported JWK alg {self.alg!r}")
        if self.public_key.alg != self.alg:
            raise ValueError("public_key.alg must match JwkRecord.alg")
        if self.public_key.kid != self.kid:
            raise ValueError("public_key.kid must match JwkRecord.kid")
        if self.private_key is not None and (
            self.private_key.alg != self.alg or self.private_key.kid != self.kid
        ):
            raise ValueError("private_key must match JwkRecord.alg and kid")
        object.__setattr__(self, "not_before", ensure_utc(self.not_before))
        object.__setattr__(self, "expires_at", ensure_utc(self.expires_at))

    def is_valid_at(self, now: datetime, max_rollover_grace_seconds: int) -> bool:
        """Return True iff key is active or within bounded rollover grace window."""
        if self.rollover_grace_seconds < 0:
            return False
        current = ensure_utc(now)
        effective_grace = min(self.rollover_grace_seconds, max_rollover_grace_seconds)
        window_end = self.expires_at + timedelta(seconds=effective_grace)
        return self.not_before <= current <= window_end

    def to_jwk(self) -> dict[str, str]:
        return self.public_key.to_jwk()


class JwkKeyring:
    """Thread-safe / immutable-record keyring supporting rotation and JWKS export."""

    def __init__(self, records: list[JwkRecord] | Mapping[str, JwkRecord] | None = None) -> None:
        self._records: dict[str, JwkRecord] = {}
        if isinstance(records, Mapping):
            for kid, rec in records.items():
                if rec.kid != kid:
                    raise ValueError(f"kid key mismatch: {kid!r} != {rec.kid!r}")
                self._records[kid] = rec
        elif records is not None:
            for rec in records:
                self._records[rec.kid] = rec

    def add(self, record: JwkRecord) -> None:
        self._records[record.kid] = record

    def get(self, kid: str) -> JwkRecord | None:
        return self._records.get(kid)

    def rotate(
        self,
        new_record: JwkRecord,
        *,
        retire_kid: str | None = None,
        now: datetime | None = None,
        grace_seconds: int = 300,
    ) -> None:
        """Install a new key and optionally put an existing key into rollover grace."""
        self._records[new_record.kid] = new_record
        if retire_kid is not None and retire_kid in self._records:
            old = self._records[retire_kid]
            cutoff = ensure_utc(now or datetime.now(timezone.utc))
            self._records[retire_kid] = JwkRecord(
                kid=old.kid,
                alg=old.alg,
                public_key=old.public_key,
                not_before=old.not_before,
                expires_at=min(old.expires_at, cutoff),
                rollover_grace_seconds=max(0, grace_seconds),
                private_key=None,
            )

    def active_signing_key(
        self, *, alg: str = "RS256", now: datetime | None = None
    ) -> JwkRecord:
        """Return the newest active signing key for ``alg``."""
        current = ensure_utc(now or datetime.now(timezone.utc))
        candidates = [
            rec
            for rec in self._records.values()
            if rec.alg == alg
            and rec.private_key is not None
            and rec.not_before <= current <= rec.expires_at
        ]
        if not candidates:
            raise KeyError(f"no active signing key for {alg}")
        return max(candidates, key=lambda rec: rec.not_before)

    def to_jwks(
        self,
        *,
        now: datetime | None = None,
        max_rollover_grace_seconds: int = 3600,
    ) -> dict[str, list[dict[str, str]]]:
        """Export currently valid public keys as a JWKS document."""
        if now is None:
            keys = [rec.to_jwk() for rec in self._records.values()]
        else:
            current = ensure_utc(now)
            keys = [
                rec.to_jwk()
                for rec in self._records.values()
                if rec.is_valid_at(current, max_rollover_grace_seconds)
            ]
        return {"keys": keys}


# ---------------------------------------------------------------------------
# OidcJwtVerifier (fail-closed PrincipalResolver equivalent for RS256/ES256)
# ---------------------------------------------------------------------------

def _is_numeric(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _timestamp_claim(value: Any) -> float | None:
    """Return a NumericDate claim as a finite, representable POSIX timestamp, else ``None``."""
    if not _is_numeric(value):
        return None
    try:
        ts = float(value)
        if not math.isfinite(ts):
            return None
        datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OverflowError, ValueError, OSError):
        return None
    return ts


class OidcJwtVerifier:
    """Verifies RS256/ES256 OIDC JWTs and translates them into typed API principals.

    Mirrors ``PrincipalResolver.resolve(token, *, now=None)`` with a strict
    ``{"RS256", "ES256"}`` allowlist (rejects ``alg=none`` and ``HS256``
    key-confusion) and fail-closed ``IdentityResolutionError`` denials that
    never leak ``audit_reason``.
    """

    def __init__(
        self,
        *,
        expected_issuer: str,
        expected_audience: str,
        keyring: JwkKeyring | Mapping[str, JwkRecord],
        identity_store: IdentityStore,
        max_clock_skew_seconds: int = 30,
        max_rollover_grace_seconds: int = 3600,
    ) -> None:
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self._keyring = (
            keyring if isinstance(keyring, JwkKeyring) else JwkKeyring(keyring)
        )
        self.identity_store = identity_store
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.max_rollover_grace_seconds = max_rollover_grace_seconds

    def resolve(self, token: str | None, *, now: datetime | None = None) -> ApiPrincipal:
        """Verify token integrity, rotation window, claims, and store state."""
        current_time = ensure_utc(now or datetime.now(timezone.utc))
        claims = self._verify_token(token, current_time)
        return self._translate_claims(claims)

    def _verify_token(self, token: str | None, now: datetime) -> dict[str, Any]:
        if not token or not isinstance(token, str):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "missing_token")
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "malformed_token")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(b64url_decode(header_b64).decode("utf-8"))
            claims = json.loads(b64url_decode(payload_b64).decode("utf-8"))
            provided_sig = b64url_decode(sig_b64)
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "token_decode_failed"
            ) from exc

        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "invalid_token_objects"
            )

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in ALLOWED_JWT_ALGS:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "unsupported_alg"
            )

        kid = header.get("kid")
        key_record = self._keyring.get(kid) if isinstance(kid, str) and kid else None
        if key_record is None:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "unknown_kid")
        if key_record.alg != alg:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "unsupported_alg"
            )
        if not key_record.is_valid_at(now, self.max_rollover_grace_seconds):
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "key_rollover_expired"
            )

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        if not verify_jws_signature(
            signing_input, provided_sig, public_key=key_record.public_key, alg=alg
        ):
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "invalid_signature"
            )

        if claims.get("iss") != self.expected_issuer:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "issuer_mismatch")

        aud = claims.get("aud")
        aud_valid = aud == self.expected_audience or (
            isinstance(aud, list) and self.expected_audience in aud
        )
        if not aud_valid:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "audience_mismatch"
            )

        exp = _timestamp_claim(claims.get("exp"))
        iat = _timestamp_claim(claims.get("iat"))
        if exp is None or iat is None:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "missing_temporal_claims"
            )

        now_ts = now.timestamp()
        if now_ts > exp + self.max_clock_skew_seconds:
            raise IdentityResolutionError("UAD_AUTH_UNAUTHENTICATED", "token_expired")

        if claims.get("nbf") is not None:
            nbf = _timestamp_claim(claims.get("nbf"))
            if nbf is None or now_ts + self.max_clock_skew_seconds < nbf:
                raise IdentityResolutionError(
                    "UAD_AUTH_UNAUTHENTICATED", "token_not_yet_valid"
                )

        return claims

    def _translate_claims(self, claims: dict[str, Any]) -> ApiPrincipal:
        raw_kind = claims.get("principal_type")
        try:
            principal_type = PrincipalType(raw_kind)
        except ValueError as exc:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "invalid_principal_type"
            ) from exc

        tenant_id = claims.get("tenant_id")
        if not isinstance(tenant_id, str) or not UUID_RE.fullmatch(tenant_id):
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "invalid_tenant_claim"
            )

        if "scopes" in claims:
            raw_scopes = claims["scopes"]
            if not isinstance(raw_scopes, list) or not all(
                isinstance(s, str) and s for s in raw_scopes
            ):
                raise IdentityResolutionError(
                    "UAD_AUTH_UNAUTHENTICATED", "invalid_scopes_claim"
                )
            scopes = frozenset(raw_scopes)
        elif "scope" in claims:
            raw_scope = claims["scope"]
            if not isinstance(raw_scope, str):
                raise IdentityResolutionError(
                    "UAD_AUTH_UNAUTHENTICATED", "invalid_scopes_claim"
                )
            scopes = frozenset(s for s in raw_scope.split() if s)
        else:
            scopes = frozenset()

        issued_at = datetime.fromtimestamp(float(claims["iat"]), tz=timezone.utc)
        expires_at = datetime.fromtimestamp(float(claims["exp"]), tz=timezone.utc)
        issuer = str(claims["iss"])
        audience = self.expected_audience

        if principal_type == PrincipalType.INTERACTIVE_USER:
            if any(k in claims for k in _COLLECTOR_ONLY_CLAIMS):
                raise IdentityResolutionError(
                    "UAD_AUTH_UNAUTHENTICATED", "mixed_principal_claims"
                )
            subject_id = claims.get("sub")
            session_id = claims.get("session_id")
            auth_method = claims.get("auth_method")
            if not all(
                isinstance(v, str) and v for v in (subject_id, session_id, auth_method)
            ):
                raise IdentityResolutionError(
                    "UAD_AUTH_UNAUTHENTICATED", "missing_interactive_claims"
                )
            record = self._lookup_and_verify_record(
                credential_id=str(session_id),
                expected_type=PrincipalType.INTERACTIVE_USER,
                expected_tenant_id=tenant_id,
                expected_subject_id=str(subject_id),
            )
            return InteractiveUserPrincipal(
                principal_id=f"user:{record.subject_id}",
                subject_id=str(subject_id),
                tenant_id=tenant_id,
                session_id=str(session_id),
                auth_method=str(auth_method),
                scopes=scopes,
                issuer=issuer,
                audience=audience,
                issued_at=issued_at,
                expires_at=expires_at,
            )

        if any(k in claims for k in _INTERACTIVE_ONLY_CLAIMS):
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "mixed_principal_claims"
            )
        collector_id = claims.get("collector_id")
        device_id = claims.get("device_id")
        credential_id = claims.get("credential_id")
        collector_type = claims.get("collector_type")
        if not all(
            isinstance(v, str) and v
            for v in (collector_id, device_id, credential_id, collector_type)
        ):
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "missing_collector_claims"
            )
        if not UUID_RE.fullmatch(str(device_id)):
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "invalid_device_uuid"
            )
        self._lookup_and_verify_record(
            credential_id=str(credential_id),
            expected_type=PrincipalType.COLLECTOR_SERVICE,
            expected_tenant_id=tenant_id,
            expected_device_id=str(device_id),
        )
        return CollectorServicePrincipal(
            principal_id=f"collector:{collector_id}",
            collector_id=str(collector_id),
            device_id=str(device_id),
            tenant_id=tenant_id,
            credential_id=str(credential_id),
            collector_type=str(collector_type),
            scopes=scopes,
            issuer=issuer,
            audience=audience,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def _lookup_and_verify_record(
        self,
        *,
        credential_id: str,
        expected_type: PrincipalType,
        expected_tenant_id: str,
        expected_subject_id: str | None = None,
        expected_device_id: str | None = None,
    ) -> Any:
        try:
            record = self.identity_store.lookup(credential_id)
        except Exception as exc:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "identity_lookup_failed"
            ) from exc

        if record is None:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "credential_not_found"
            )
        if record.revoked:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "credential_revoked"
            )
        if record.principal_type != expected_type:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "stored_principal_type_mismatch"
            )
        if record.tenant_id != expected_tenant_id:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "stored_tenant_mismatch"
            )
        if expected_subject_id is not None and record.subject_id != expected_subject_id:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "stored_subject_mismatch"
            )
        if expected_device_id is not None and record.device_id != expected_device_id:
            raise IdentityResolutionError(
                "UAD_AUTH_UNAUTHENTICATED", "stored_device_mismatch"
            )
        return record


# ---------------------------------------------------------------------------
# OidcStubProvider & HTTP handler
# ---------------------------------------------------------------------------

class OidcStubProvider:
    """Offline/loopback OIDC stub provider serving discovery, JWKS, and /oauth/token."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        keyring: JwkKeyring,
        clock: Callable[[], datetime] | None = None,
        token_ttl_seconds: int = 3600,
        clients: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.keyring = keyring
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.token_ttl_seconds = token_ttl_seconds
        self.clients: dict[str, dict[str, Any]] = {
            cid: dict(cfg) for cid, cfg in (clients or {}).items()
        }

    def register_client(self, client_id: str, claims: Mapping[str, Any], *, alg: str = "RS256") -> None:
        self.clients[client_id] = {"claims": dict(claims), "alg": alg}

    def discovery_document(self, base_url: str | None = None) -> dict[str, Any]:
        root = (base_url or self.issuer).rstrip("/")
        return {
            "issuer": self.issuer,
            "jwks_uri": f"{root}/.well-known/jwks.json",
            "token_endpoint": f"{root}/oauth/token",
            "id_token_signing_alg_values_supported": sorted(ALLOWED_JWT_ALGS),
            "response_types_supported": ["code", "token"],
            "subject_types_supported": ["public"],
            "grant_types_supported": ["client_credentials", "authorization_code"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
        }

    def jwks_document(self, *, now: datetime | None = None) -> dict[str, list[dict[str, str]]]:
        current = ensure_utc(now or self.clock())
        return self.keyring.to_jwks(now=current)

    def issue_token(
        self,
        claims: Mapping[str, Any],
        *,
        alg: str = "RS256",
        kid: str | None = None,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> str:
        if alg not in ALLOWED_JWT_ALGS:
            raise ValueError(f"unsupported JWT alg {alg!r}")
        current = ensure_utc(now or self.clock())
        if kid is not None:
            record = self.keyring.get(kid)
            if record is None or record.private_key is None or record.alg != alg:
                raise KeyError(f"signing key {kid!r} unavailable for {alg}")
        else:
            record = self.keyring.active_signing_key(alg=alg, now=current)
        assert record.private_key is not None
        iat = int(current.timestamp())
        ttl = self.token_ttl_seconds if ttl_seconds is None else ttl_seconds
        payload = {
            "iss": self.issuer,
            "aud": self.audience,
            "iat": iat,
            "nbf": iat,
            "exp": iat + ttl,
            **dict(claims),
        }
        return sign_jwt(payload, private_key=record.private_key, kid=record.kid)

    def _parse_token_request(
        self, body: bytes, content_type: str
    ) -> dict[str, Any] | None:
        media = content_type.split(";", 1)[0].strip().lower()
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if media == "application/json":
            try:
                parsed = json.loads(text) if text else {}
            except json.JSONDecodeError:
                return None
            return parsed if isinstance(parsed, dict) else None
        if media == "application/x-www-form-urlencoded" or not media:
            return dict(parse_qsl(text, keep_blank_values=False))
        return None

    def dispatch(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        """Pure in-process HTTP dispatch for OIDC discovery, JWKS, and /oauth/token."""
        norm_path = path.split("?", 1)[0].rstrip("/") or "/"
        upper_method = method.upper()
        lower_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        base_headers = {"Cache-Control": "no-store", "Content-Type": "application/json"}

        if norm_path == "/.well-known/openid-configuration":
            if upper_method != "GET":
                return self._json_response(405, {"error": "method_not_allowed"}, base_headers)
            return self._json_response(200, self.discovery_document(), base_headers)

        if norm_path == "/.well-known/jwks.json":
            if upper_method != "GET":
                return self._json_response(405, {"error": "method_not_allowed"}, base_headers)
            return self._json_response(200, self.jwks_document(), base_headers)

        if norm_path == "/oauth/token":
            if upper_method != "POST":
                return self._json_response(405, {"error": "method_not_allowed"}, base_headers)
            req = self._parse_token_request(
                body, lower_headers.get("content-type", "")
            )
            if req is None:
                return self._json_response(400, {"error": "invalid_request"}, base_headers)
            grant_type = req.get("grant_type")
            if grant_type not in {"client_credentials", "authorization_code"}:
                return self._json_response(400, {"error": "unsupported_grant_type"}, base_headers)
            client_id = req.get("client_id")
            if not isinstance(client_id, str) or client_id not in self.clients:
                return self._json_response(401, {"error": "invalid_client"}, base_headers)
            client_cfg = self.clients[client_id]
            alg = str(req.get("alg") or client_cfg.get("alg") or "RS256")
            if alg not in ALLOWED_JWT_ALGS:
                return self._json_response(400, {"error": "invalid_request"}, base_headers)
            claims = dict(client_cfg.get("claims", {}))
            try:
                token = self.issue_token(claims, alg=alg)
            except (KeyError, ValueError):
                return self._json_response(500, {"error": "server_error"}, base_headers)
            return self._json_response(
                200,
                {
                    "access_token": token,
                    "id_token": token,
                    "token_type": "Bearer",
                    "expires_in": self.token_ttl_seconds,
                },
                base_headers,
            )

        return self._json_response(404, {"error": "not_found"}, base_headers)

    @staticmethod
    def _json_response(
        status: int, payload: Mapping[str, Any], headers: dict[str, str]
    ) -> tuple[int, dict[str, str], bytes]:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        out_headers = {**headers, "Content-Length": str(len(raw))}
        return status, out_headers, raw


class OidcHttpHandler(BaseHTTPRequestHandler):
    """Stdlib HTTP request handler delegating to an ``OidcStubProvider``."""

    provider: OidcStubProvider

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        status, headers, payload = self.provider.dispatch(
            method, self.path, dict(self.headers.items()), body
        )
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: Any) -> None:
        return


def serve_oidc(
    provider: OidcStubProvider, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Create a ``ThreadingHTTPServer`` bound to ``provider``."""

    class _BoundHandler(OidcHttpHandler):
        pass

    _BoundHandler.provider = provider
    return ThreadingHTTPServer((host, port), _BoundHandler)
