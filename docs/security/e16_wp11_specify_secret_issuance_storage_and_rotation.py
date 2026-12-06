"""Secret issuance, storage, rotation, and redaction policy verifier (UAD-E16-WP11-T01 / #1213).

Stdlib-only Python 3.12+ implementation covering:
  - Canonical per-environment restricted secret reference parsing (`secretref://`).
  - Lifecycle & custody registry validation and strict dev/prod separation linter (ST01).
  - Role- and environment-scoped mock secret resolver with bounded rotation grace,
    revocation, expiry, backend failure handling, and non-echoing handles (T01).
  - Reason-code-only sanitized log and API error emitters plus report/telemetry
    secret-exposure scanner (ST02).
  - Normative markdown table parsers for doc-fixture parity.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import json
import logging
import re
from typing import Any


SECRET_REF_PATTERN = re.compile(
    r"^secretref://(?P<env_ns>[a-z0-9-]+)/(?P<class_slug>[a-z0-9-]+)/(?P<scope_id>[a-z0-9-]+)"
    r"(?:#(?P<version>[A-Za-z0-9._-]+))?$"
)

ENV_BY_NAMESPACE = {
    "local-test": "local_test",
    "staging": "staging",
    "production": "production",
}

FORBIDDEN_EXPOSURE_KEY_NAMES = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "private_key",
        "secret",
        "token",
        "credential",
        "authorization",
        "env_dump",
        "resolver_payload",
    }
)

RAW_SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"), "Stripe live key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
)


class SecretReasonCode(str, Enum):
    SECRET_ABSENT = "secret_absent"
    ACCESS_DENIED = "access_denied"
    ENVIRONMENT_MISMATCH = "environment_mismatch"
    SCOPE_MISMATCH = "scope_mismatch"
    SECRET_REVOKED = "secret_revoked"
    SECRET_EXPIRED = "secret_expired"
    ROTATION_GRACE_EXPIRED = "rotation_grace_expired"
    SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN = "shared_production_credential_forbidden"
    SECRET_EXPOSURE_DETECTED = "secret_exposure_detected"
    INVALID_SECRET_REF = "invalid_secret_ref"
    RESOLVER_UNAVAILABLE = "resolver_unavailable"


REASON_HTTP_STATUS: dict[SecretReasonCode, int] = {
    SecretReasonCode.SECRET_ABSENT: 403,
    SecretReasonCode.ACCESS_DENIED: 403,
    SecretReasonCode.ENVIRONMENT_MISMATCH: 403,
    SecretReasonCode.SCOPE_MISMATCH: 403,
    SecretReasonCode.SECRET_REVOKED: 403,
    SecretReasonCode.SECRET_EXPIRED: 403,
    SecretReasonCode.ROTATION_GRACE_EXPIRED: 403,
    SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN: 403,
    SecretReasonCode.SECRET_EXPOSURE_DETECTED: 422,
    SecretReasonCode.INVALID_SECRET_REF: 400,
    SecretReasonCode.RESOLVER_UNAVAILABLE: 503,
}


@dataclass(frozen=True)
class ParsedSecretRef:
    raw_ref: str
    base_ref: str
    environment: str
    environment_namespace: str
    secret_class: str
    scope_id: str
    pinned_version: str | None


class SecretResolutionError(Exception):
    """Fail-closed resolution error emitting reason code only."""

    def __init__(self, reason_code: SecretReasonCode) -> None:
        super().__init__(reason_code.value)
        self.reason_code = reason_code
        self.http_status = REASON_HTTP_STATUS[reason_code]

    def to_api_error(self) -> dict[str, Any]:
        """Return a sanitized API error containing the reason code only."""
        return {
            "code": self.reason_code.value,
            "status": self.http_status,
            "reason_code": self.reason_code.value,
            "details": {},
        }


class OpaqueSecretLease:
    """Non-echoing secret handle; str/repr/dict never expose the underlying value."""

    def __init__(
        self,
        *,
        secret_ref: str,
        secret_class: str,
        environment: str,
        version: str,
        sentinel_value: str,
    ) -> None:
        self.secret_ref = secret_ref
        self.secret_class = secret_class
        self.environment = environment
        self.version = version
        self._sentinel_value = sentinel_value

    def consume_in_memory(self) -> str:
        """Return the resolved sentinel for in-memory cryptographic/auth use only."""
        return self._sentinel_value

    def to_receipt(self) -> dict[str, Any]:
        """Return safe resolution metadata with zero secret material."""
        return {
            "resolved": True,
            "secret_ref": self.secret_ref,
            "secret_class": self.secret_class,
            "environment": self.environment,
            "version": self.version,
            "redacted_value": "[REDACTED]",
        }

    def __repr__(self) -> str:
        return (
            f"OpaqueSecretLease(secret_ref={self.secret_ref!r}, "
            f"version={self.version!r}, value='[REDACTED]')"
        )

    def __str__(self) -> str:
        return self.__repr__()


def _parse_utc(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_secret_ref(secret_ref: str) -> ParsedSecretRef:
    """Parse and validate a canonical `secretref://` URI."""
    if not isinstance(secret_ref, str):
        raise SecretResolutionError(SecretReasonCode.INVALID_SECRET_REF)
    match = SECRET_REF_PATTERN.fullmatch(secret_ref.strip())
    if not match:
        raise SecretResolutionError(SecretReasonCode.INVALID_SECRET_REF)
    env_ns = match.group("env_ns")
    if env_ns not in ENV_BY_NAMESPACE:
        raise SecretResolutionError(SecretReasonCode.INVALID_SECRET_REF)
    class_slug = match.group("class_slug")
    scope_id = match.group("scope_id")
    pinned_version = match.group("version")
    base_ref = f"secretref://{env_ns}/{class_slug}/{scope_id}"
    return ParsedSecretRef(
        raw_ref=secret_ref.strip(),
        base_ref=base_ref,
        environment=ENV_BY_NAMESPACE[env_ns],
        environment_namespace=env_ns,
        secret_class=class_slug.replace("-", "_"),
        scope_id=scope_id,
        pinned_version=pinned_version,
    )


class MockSecretResolver:
    """Offline permission-aware secret resolver with rotation and reason-code-only logging."""

    def __init__(
        self,
        *,
        records: list[dict[str, Any]],
        secret_classes: dict[str, dict[str, Any]],
        logger: logging.Logger | None = None,
    ) -> None:
        self._records: dict[str, dict[str, Any]] = {
            r["secret_ref"]: copy.deepcopy(r) for r in records
        }
        self._secret_classes = copy.deepcopy(secret_classes)
        self._logger = logger or logging.getLogger("uad.security.secrets")
        self.unavailable = False
        self.simulate_internal_exception = False

    def registered_sentinels(self) -> set[str]:
        """Collect all stored synthetic sentinels for leak verification in tests."""
        sentinels: set[str] = set()
        for record in self._records.values():
            for version in record.get("versions", []):
                val = version.get("fabricated_sentinel")
                if isinstance(val, str) and val:
                    sentinels.add(val)
        return sentinels

    def _emit_denied_log(self, reason_code: SecretReasonCode) -> None:
        # Sanitized log contains reason code only (ST02).
        self._logger.warning(json.dumps({"reason_code": reason_code.value}, sort_keys=True))

    def _fail(self, reason_code: SecretReasonCode) -> SecretResolutionError:
        self._emit_denied_log(reason_code)
        return SecretResolutionError(reason_code)

    def resolve(
        self,
        *,
        secret_ref: str,
        caller_role: str,
        caller_environment: str,
        caller_tenant_id: str | None = None,
        caller_device_id: str | None = None,
        at: str,
        purpose: str = "runtime",
    ) -> OpaqueSecretLease:
        """Resolve a restricted secret reference fail closed."""
        if self.unavailable or self.simulate_internal_exception:
            raise self._fail(SecretReasonCode.RESOLVER_UNAVAILABLE)

        try:
            parsed = parse_secret_ref(secret_ref)
        except SecretResolutionError as exc:
            raise self._fail(exc.reason_code) from None

        if parsed.secret_class not in self._secret_classes:
            raise self._fail(SecretReasonCode.INVALID_SECRET_REF)

        if caller_environment != parsed.environment:
            raise self._fail(SecretReasonCode.ENVIRONMENT_MISMATCH)

        record = self._records.get(parsed.base_ref)
        if record is None:
            raise self._fail(SecretReasonCode.SECRET_ABSENT)

        if record.get("environment") != caller_environment:
            raise self._fail(SecretReasonCode.ENVIRONMENT_MISMATCH)

        class_meta = self._secret_classes[parsed.secret_class]
        allowed_roles = set(record.get("allowed_roles", []))
        if caller_role != class_meta["holder_role"] or caller_role not in allowed_roles:
            raise self._fail(SecretReasonCode.ACCESS_DENIED)

        if class_meta.get("requires_tenant_device_scope"):
            if (
                caller_tenant_id != record.get("tenant_id")
                or caller_device_id != record.get("device_id")
            ):
                raise self._fail(SecretReasonCode.SCOPE_MISMATCH)

        versions = record.get("versions", [])
        target_version = None
        if parsed.pinned_version is not None:
            for item in versions:
                if item.get("version") == parsed.pinned_version:
                    target_version = item
                    break
            if target_version is None:
                raise self._fail(SecretReasonCode.SECRET_ABSENT)
        else:
            for item in versions:
                if item.get("state") == "active":
                    target_version = item
                    break
            if target_version is None:
                raise self._fail(SecretReasonCode.SECRET_ABSENT)

        state = target_version.get("state")
        if state == "revoked":
            raise self._fail(SecretReasonCode.SECRET_REVOKED)

        now_dt = _parse_utc(at)
        not_before = _parse_utc(target_version["not_before"])
        expires_at = _parse_utc(target_version["expires_at"])
        grace_seconds = int(target_version.get("grace_seconds", 0))

        if now_dt < not_before:
            raise self._fail(SecretReasonCode.SECRET_EXPIRED)

        if state == "active":
            if now_dt >= expires_at:
                raise self._fail(SecretReasonCode.SECRET_EXPIRED)
        elif state == "rotate_grace_verify_only":
            if purpose != "verify_only":
                raise self._fail(SecretReasonCode.ACCESS_DENIED)
            grace_end = expires_at + timedelta(seconds=grace_seconds)
            if now_dt >= grace_end:
                raise self._fail(SecretReasonCode.ROTATION_GRACE_EXPIRED)
        else:
            raise self._fail(SecretReasonCode.SECRET_ABSENT)

        sentinel_value = target_version.get("fabricated_sentinel", "")
        if not sentinel_value:
            raise self._fail(SecretReasonCode.SECRET_ABSENT)

        self._logger.info(
            json.dumps(
                {
                    "event": "secret_resolved",
                    "secret_class": parsed.secret_class,
                    "environment": parsed.environment,
                    "version": target_version["version"],
                },
                sort_keys=True,
            )
        )
        return OpaqueSecretLease(
            secret_ref=parsed.base_ref,
            secret_class=parsed.secret_class,
            environment=parsed.environment,
            version=target_version["version"],
            sentinel_value=sentinel_value,
        )

    def rotate(
        self,
        *,
        secret_ref: str,
        new_version: str,
        new_sentinel: str,
        not_before: str,
        expires_at: str,
        grace_seconds: int = 3600,
    ) -> None:
        """Rotate active secret version to `new_version` and place prior active into grace."""
        parsed = parse_secret_ref(secret_ref)
        record = self._records.get(parsed.base_ref)
        if record is None:
            raise SecretResolutionError(SecretReasonCode.SECRET_ABSENT)
        for item in record["versions"]:
            if item["state"] == "active":
                item["state"] = "rotate_grace_verify_only"
                item["expires_at"] = not_before
                item["grace_seconds"] = grace_seconds
        record["versions"].insert(
            0,
            {
                "version": new_version,
                "state": "active",
                "not_before": not_before,
                "expires_at": expires_at,
                "grace_seconds": grace_seconds,
                "fabricated_sentinel": new_sentinel,
            },
        )

    def revoke(self, *, secret_ref: str, version: str) -> None:
        """Mark a specific secret version revoked immediately."""
        parsed = parse_secret_ref(secret_ref)
        record = self._records.get(parsed.base_ref)
        if record is None:
            raise SecretResolutionError(SecretReasonCode.SECRET_ABSENT)
        for item in record["versions"]:
            if item["version"] == version:
                item["state"] = "revoked"
                return
        raise SecretResolutionError(SecretReasonCode.SECRET_ABSENT)


def lint_environment_separation(
    configs: list[dict[str, Any]],
    environment_profiles: dict[str, dict[str, Any]],
) -> tuple[bool, SecretReasonCode | None]:
    """Verify strict dev/staging/prod separation with zero shared production credentials."""
    prod_profile = environment_profiles.get("production", {})
    prod_issuers = {
        prod_profile.get("issuer_account"),
        prod_profile.get("kms_account"),
    } - {None, ""}
    seen_ref_envs: dict[str, set[str]] = {}

    for cfg in configs:
        env = cfg.get("environment", "")
        purpose = cfg.get("purpose", "")
        issuer_account = cfg.get("issuer_account", "")
        if env not in environment_profiles:
            return False, SecretReasonCode.ENVIRONMENT_MISMATCH

        is_nonprod_or_enrollment = env != "production" or purpose == "collector_enrollment"
        if is_nonprod_or_enrollment and env != "production" and issuer_account in prod_issuers:
            return False, SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN

        for ref in cfg.get("secret_refs", []):
            try:
                parsed = parse_secret_ref(ref)
            except SecretResolutionError as exc:
                return False, exc.reason_code

            if env != "production" and parsed.environment == "production":
                return False, SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN
            if parsed.environment != env:
                if parsed.environment == "production" or env == "production":
                    return False, SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN
                return False, SecretReasonCode.ENVIRONMENT_MISMATCH

            envs_for_ref = seen_ref_envs.setdefault(parsed.base_ref, set())
            envs_for_ref.add(env)
            if len(envs_for_ref) > 1:
                return False, SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN

    return True, None


def scan_artifact_for_secret_exposure(
    payload: Any,
    registered_sentinels: set[str] | frozenset[str] = frozenset(),
) -> tuple[bool, SecretReasonCode | None]:
    """Reject repos, local reports, telemetry, or error bodies carrying secret material."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in FORBIDDEN_EXPOSURE_KEY_NAMES:
                return False, SecretReasonCode.SECRET_EXPOSURE_DETECTED
            ok, reason = scan_artifact_for_secret_exposure(value, registered_sentinels)
            if not ok:
                return False, reason
    elif isinstance(payload, list):
        for item in payload:
            ok, reason = scan_artifact_for_secret_exposure(item, registered_sentinels)
            if not ok:
                return False, reason
    elif isinstance(payload, str):
        for sentinel in registered_sentinels:
            if sentinel and sentinel in payload:
                return False, SecretReasonCode.SECRET_EXPOSURE_DETECTED
        for pattern, _ in RAW_SECRET_PATTERNS:
            if pattern.search(payload):
                return False, SecretReasonCode.SECRET_EXPOSURE_DETECTED
    return True, None


def _parse_markdown_table(doc_text: str, marker: str, expected_cols: int) -> list[tuple[str, ...]]:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    block = doc_text.split(begin, 1)[1].split(end, 1)[0]
    rows: list[tuple[str, ...]] = []
    for idx, line in enumerate(block.strip().splitlines()):
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != expected_cols:
            continue
        if idx < 2 or cells[0].startswith("-"):
            continue
        rows.append(tuple(cells))
    return rows


def parse_secret_classes_table(doc_text: str) -> list[tuple[str, ...]]:
    """Parse the normative secret-classes table from `docs/security/secrets.md`."""
    return _parse_markdown_table(doc_text, "secret-classes", 8)


def parse_reason_codes_table(doc_text: str) -> list[tuple[str, ...]]:
    """Parse the normative reason-codes table from `docs/security/secrets.md`."""
    return _parse_markdown_table(doc_text, "reason-codes", 4)
